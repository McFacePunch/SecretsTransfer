//! The memory backend: one index behind one lock, and every blob in chunks
//! of one size that the store allocates and recycles itself.
//!
//! Everything here is lost when the process ends. Nothing live is ever
//! evicted: when the chunks are spent a put is refused, so a stored secret
//! leaves only by being read, destroyed or expiring.
//!
//! Three things to know:
//!
//! - An item has two deadlines, one on the monotonic clock and one on the
//!   wall clock. The put sets both, each one lifetime ahead, and the item is
//!   gone for every operation as soon as either has passed. The monotonic
//!   clock cannot be set, so no change of the time of day can draw a
//!   lifetime out. But it stands still while the host is suspended, as a
//!   sleeping laptop or a paused or hibernated virtual machine is, and by
//!   that clock alone a five-minute secret could be read hours later. The
//!   wall clock runs on through a suspension, or is put right after it, and
//!   is then past its deadline. That it can be set does no harm under this
//!   rule: set forward, it ends items early, and set back, it extends
//!   nothing, because the monotonic deadline still stands.
//! - The quota is there to bound the memory that the store takes, and
//!   counting the bytes of the blobs does not do that. If every blob were an
//!   allocation of its own length, a client would choose the size of each
//!   allocation and how long it lasts, and with those the pattern in which
//!   memory is taken and given back. No general allocator moves what it has
//!   handed out, so each of them can be made to hold far more than is in
//!   use. musl's, which the released binary uses, keeps the blocks of one
//!   size class in groups of up to 32, for every size below 128 KiB, and
//!   gives a group back to the system only when all of its blocks are free.
//!   Fill the quota with blobs of one class, let all but one in 32 expire,
//!   fill the quota that this frees with blobs of another class, and so on:
//!   each round holds most of a quota more, and no count of the bytes in
//!   use shows it.
//!
//!   So nothing that lives as long as an item is allocated in a size or in
//!   a number that a client chooses, except in pieces of one fixed size
//!   that the store recycles itself:
//!
//!   - A blob is kept in chunks of [`CHUNK_DATA`] bytes, linked into a
//!     list. An item is charged the chunks that it takes, [`CHUNK_BYTES`]
//!     for each, and every item takes at least one, an empty blob too.
//!   - The chunks that no item holds wait in a list of their own. A chunk
//!     is allocated only when that list is empty and fewer chunks exist
//!     than the quota allows, and a chunk that an item gives up goes to
//!     that list and not back to the allocator. So at every moment no more
//!     chunks exist than the quota allows, whatever clients do, and that
//!     holds with any allocator. A chunk belongs to that list or to exactly
//!     one item, and it is ownership that says which: there are no indices
//!     that could point at the wrong one.
//!   - Chunks are given back to the allocator at one moment only: when the
//!     store holds no item at all, the sweeper takes every one of them out
//!     of the pool and frees them. An instance that is idle then does not
//!     sit on the memory of an old peak. No chunk is in use at that moment,
//!     so nothing is freed that the bound counts on. The sweeper frees them
//!     once it has let go of the lock, so that no request waits for it: for
//!     the moment that this takes, the chunks that a put makes exist beside
//!     those that are not freed yet.
//!   - A chunk is not cleared when it passes from one item to the next. An
//!     item records the length of its blob and a read copies exactly that
//!     many bytes, so what an earlier item left further back in a chunk is
//!     never read. It is ciphertext in any case: the server never has a key.
//!
//!   The gauge `memory_store_bytes` is what the chunks in use are charged,
//!   and the quota gauge is what all the chunks that there can be are
//!   charged, so a full store shows the two equal. What is left of
//!   `ST_MEMORY_MAX_BYTES` below a whole chunk is not used.
//! - The index is a B-tree and not a hash map. A hash map keeps its items in
//!   one table, which is one allocation that doubles when it is full, with
//!   the old table and the new one side by side while the items move: an
//!   allocation whose size follows the number of items, and a client
//!   chooses that number. The nodes of a B-tree are of two fixed sizes and
//!   are never moved, and every node but the root holds at least 5 of the
//!   11 entries that it has room for. So the index takes a small and bounded
//!   number of bytes for each item, whatever was stored before, and there
//!   is nothing that would have to be made to fit.
//!
//!   The number of items is bounded as well, by the number of chunks.
//!   `Config::worst_case_memory_bytes` therefore counts the store by its
//!   chunks: each with what the allocator takes for it, and each with the
//!   most that the index takes for one item. The arithmetic is at the
//!   constants in `config.rs`.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use tokio::time::Instant;

use super::{StoreError, Taken};
use crate::{
    config::{MAX_SECRET_BYTES_CEILING, TRANSFER_BUFFER_MIN_BYTES},
    telemetry::{self, Metrics, StoreErrorKind, StoreOp},
    types::{Consumed, Reads, StoreKey},
};

/// How often expired items are dropped without anyone asking for them.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// How many bytes of a blob one chunk holds.
///
/// The number is chosen for the size of the chunk that it gives. With the
/// 8 bytes of its link a chunk is 2,024 bytes on a 64-bit target. musl's
/// allocator, which the released binary uses, keeps 4 bytes of its own with
/// every block, and 2,028 bytes fit its size class of 2,032. One byte more
/// of data, and a chunk, whose size is a multiple of 8, would be 2,032 bytes
/// and take a block of the next class, which has 2,336.
pub const CHUNK_DATA: usize = 2016;

/// One piece of a blob, and one link of a list: of the chunks of one item,
/// or of the chunks that no item holds.
struct Chunk {
    next: Option<Box<Chunk>>,
    data: [u8; CHUNK_DATA],
}

/// What one chunk takes, which is what an item is charged for it: the quota
/// is counted in these. (`as`, because a constant can be converted in no
/// other way, and no size is beyond a `u64`.)
pub const CHUNK_BYTES: u64 = size_of::<Chunk>() as u64;

// The arithmetic at `CHUNK_DATA`: a chunk and the 4 bytes of the allocator
// fit a block of 2,032 bytes.
const _: () = assert!(CHUNK_BYTES + 4 <= 2032);

impl Chunk {
    /// Writes `piece` to the front of the chunk. What an earlier item left
    /// behind it stays where it is: the module documentation says why that
    /// does no harm.
    fn fill(&mut self, piece: &[u8]) {
        // A piece is never longer than a chunk, so the zip covers all of it.
        for (to, from) in self.data.iter_mut().zip(piece) {
            *to = *from;
        }
    }
}

impl Drop for Chunk {
    /// Drops the chunks that follow this one in a loop. Left to itself, the
    /// drop of a chunk would call the drop of the next one from within, and
    /// so on down the list: one call inside the other for every chunk. The
    /// list of a blob of 100 MiB has 52,000 chunks and the free list of the
    /// default quota up to 130,000, which is more than a stack has room for.
    fn drop(&mut self) {
        // Every chunk comes through here once on its way back to the
        // allocator: the first of a list, and each one that follows it.
        // The tests count them, because nothing else shows what became of
        // a chunk that has left the pool.
        #[cfg(test)]
        tests::chunk_freed();
        let mut next = self.next.take();
        while let Some(mut chunk) = next {
            // This chunk is dropped at the end of the round, when nothing
            // follows it any more.
            next = chunk.next.take();
        }
    }
}

/// How many chunks a blob of `len` bytes takes: one for every
/// [`CHUNK_DATA`] bytes or part of them, and one for an empty blob.
fn chunks_for(len: usize) -> u64 {
    // Saturating: a blob can only ever be counted too high, never too low.
    u64::try_from(len.div_ceil(CHUNK_DATA).max(1)).unwrap_or(u64::MAX)
}

/// The least quota with which a store holds one blob of `len` bytes. The
/// settings are held to it for the largest blob that they allow.
pub fn quota_for(len: u64) -> u64 {
    // A length that this target has no `usize` for fits no store.
    usize::try_from(len)
        .map_or(u64::MAX, chunks_for)
        .saturating_mul(CHUNK_BYTES)
}

/// The chunks of a store: those that no item holds, and the count of all.
///
/// A chunk changes hands and is counted in the same step, one chunk at a
/// time, so the counters are right whenever anything looks at them.
struct Pool {
    /// The chunks that no item holds, as a list.
    free: Option<Box<Chunk>>,
    /// How many chunks the items hold. Never above `capacity`.
    used: u64,
    /// How many chunks exist: those of the items and those of `free`. Never
    /// above `capacity` either, which is what bounds the memory of the
    /// store.
    allocated: u64,
    /// The most chunks that may exist: the quota, in whole chunks.
    capacity: u64,
}

impl Pool {
    fn new(capacity: u64) -> Self {
        Self {
            free: None,
            used: 0,
            allocated: 0,
            capacity,
        }
    }

    /// Whether a blob of `len` bytes can be stored as things are.
    fn fits(&self, len: usize) -> bool {
        self.used
            .checked_add(chunks_for(len))
            .is_some_and(|used| used <= self.capacity)
    }

    /// One chunk for an item: a free one if there is one, and a new one if
    /// not. Only [`Pool::store`] calls this, once it has seen that the
    /// capacity allows as many more in use as it then takes.
    fn one(&mut self) -> Box<Chunk> {
        self.used += 1;
        if let Some(mut chunk) = self.free.take() {
            self.free = chunk.next.take();
            return chunk;
        }
        // No chunk is free, so every chunk that exists is in use, and one
        // more in use is one more that exists.
        self.allocated += 1;
        // The tests count what is made here against what is dropped.
        #[cfg(test)]
        tests::chunk_made();
        Box::new(Chunk {
            next: None,
            data: [0; CHUNK_DATA],
        })
    }

    /// Copies `blob` into chunks and hands out their list, or `None` if the
    /// blob takes more chunks than the capacity leaves.
    fn store(&mut self, blob: &[u8]) -> Option<Box<Chunk>> {
        if !self.fits(blob.len()) {
            return None;
        }
        // From the last piece to the first: each chunk is put in front of
        // those that follow it, so the list never has to be walked to its
        // end.
        let mut pieces = blob.chunks(CHUNK_DATA).rev();
        // An empty blob has no piece and takes this one chunk all the same.
        // That every item holds a chunk is what bounds the number of items.
        let mut head = self.one();
        head.fill(pieces.next().unwrap_or_default());
        for piece in pieces {
            let mut chunk = self.one();
            chunk.fill(piece);
            chunk.next = Some(head);
            head = chunk;
        }
        Some(head)
    }

    /// Takes back the chunks of an item that is gone. They stay allocated,
    /// for the next item that needs them.
    fn take_back(&mut self, head: Box<Chunk>) {
        let mut next = Some(head);
        while let Some(mut chunk) = next {
            next = chunk.next.take();
            // An item gives back what it took, so the counter covers it. A
            // counter that does not has drifted, and the quota is then no
            // longer what is enforced. A subtraction that stops at zero
            // would let that pass in silence. This one is checked, in
            // release builds too (`overflow-checks` in Cargo.toml): it
            // panics, which is logged with this place.
            self.used -= 1;
            chunk.next = self.free.take();
            self.free = Some(chunk);
        }
    }

    /// Every free chunk, for the caller to give back to the allocator: from
    /// here on they no longer exist for the pool. The sweeper asks for them
    /// when the store holds no item, and only then.
    fn release(&mut self) -> Option<Box<Chunk>> {
        self.allocated = self.used;
        self.free.take()
    }
}

/// Both clocks, read at one moment.
#[derive(Clone, Copy)]
struct Now {
    monotonic: Instant,
    wall: SystemTime,
}

/// Where a lifetime ends, on each clock. The module documentation says why
/// there are two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Deadline {
    monotonic: Instant,
    wall: SystemTime,
}

impl Deadline {
    /// `ttl` after `now` on both clocks. `None` if either of them cannot
    /// represent that.
    fn after(now: Now, ttl: Duration) -> Option<Self> {
        Some(Self {
            monotonic: now.monotonic.checked_add(ttl)?,
            wall: now.wall.checked_add(ttl)?,
        })
    }

    /// The lifetime that is left at `now`: the smaller of what the two clocks
    /// leave, and none at all once either of them has reached its deadline.
    /// Whatever is decided about expiry is decided from this one number, so
    /// no operation can look at one clock and forget the other.
    fn left(self, now: Now) -> Duration {
        let monotonic = self.monotonic.saturating_duration_since(now.monotonic);
        // An error is a wall clock that is past the deadline.
        let wall = self.wall.duration_since(now.wall).unwrap_or(Duration::ZERO);
        monotonic.min(wall)
    }

    /// Whether either clock has reached it.
    fn has_passed(self, now: Now) -> bool {
        self.left(now).is_zero()
    }
}

/// One entry of the index. It is kept as small as it can be, because the
/// memory that the index takes for each item follows from its size
/// (`MEMORY_INDEX_BYTES_PER_ITEM` in `config.rs`, and a test here).
struct Item {
    /// The blob, in chunks: the first of them, which leads to the others.
    head: Box<Chunk>,
    /// The length of the blob: that many bytes of the chunks are the
    /// item's, and a read copies no more.
    ///
    /// Four bytes are enough for every blob that the service takes, and
    /// with eight an item would be eight bytes larger. A blob that they
    /// cannot count is refused like one that there is no room for.
    len: u32,
    /// The read counter as the one byte every backend stores. All of them
    /// hand that byte to [`Reads::consume`], so the rule for what a reveal
    /// does to a counter exists exactly once.
    reads: u8,
    deadline: Deadline,
}

// The largest blob that the settings can allow has a length of 32 bits.
const _: () = assert!(MAX_SECRET_BYTES_CEILING >> 32 == 0);

impl Item {
    /// From the first of its two deadlines on, an item is gone for every
    /// operation.
    fn is_live(&self, now: Now) -> bool {
        !self.deadline.has_passed(now)
    }

    /// The blob, copied out of its chunks into one buffer of its own. The
    /// buffer has room for the blob, and for [`TRANSFER_BUFFER_MIN_BYTES`]
    /// where that is more: it lives for as long as the reveal that it is
    /// made for, and the constant says why no such buffer is a short one.
    fn blob(&self) -> Bytes {
        // The length was that of a buffer, so there is a `usize` for it.
        let len = usize::try_from(self.len).unwrap_or(usize::MAX);
        let mut blob = Vec::with_capacity(len.max(TRANSFER_BUFFER_MIN_BYTES));
        let mut chunk = Some(&*self.head);
        while let Some(this) = chunk {
            // What is still missing of the blob, or all of this chunk if
            // more than a chunk is missing.
            let missing = len - blob.len();
            blob.extend_from_slice(this.data.get(..missing).unwrap_or(&this.data));
            chunk = this.next.as_deref();
        }
        // The buffer keeps the room that it was given. Cut down to a short
        // blob, it would be moved into a small block of the allocator's.
        Bytes::from(blob)
    }
}

/// A stored counter was not a read count, and its item has been destroyed.
struct Corrupt;

/// The earlier of a bound on the next expiry and one more deadline, clock by
/// clock.
fn earlier(bound: Option<Deadline>, deadline: Deadline) -> Option<Deadline> {
    let Some(bound) = bound else {
        return Some(deadline);
    };
    Some(Deadline {
        monotonic: bound.monotonic.min(deadline.monotonic),
        wall: bound.wall.min(deadline.wall),
    })
}

/// Everything behind the lock. The whole logic of the store is here, in
/// plain synchronous methods, so the lock is never held across an `await`.
/// Each method reads the clocks itself, which means under the lock:
/// operations see time pass in the order in which they run.
///
/// A blob is copied into its chunks, and out of them, under the lock as
/// well. That is the simple way, and it holds the lock for as long as the
/// copy takes. Measured on macOS with a release build, that was 0.25 ms for
/// a put of 10 MiB and 0.2 ms for a take of it, and 4 ms and 3 to 4.5 ms
/// for 100 MiB. A put that has to make its chunks first took 0.5 to 1.5 ms
/// and 5 to 15 ms.
struct Inner {
    items: BTreeMap<StoreKey, Item>,
    /// The chunks: what the items of `items` hold of them, expired or not,
    /// is in use. An expired item holds its memory until it is dropped.
    pool: Pool,
    /// Nothing in `items` expires before this, on either clock, and it is
    /// `None` only while `items` is empty. Until one of the clocks reaches
    /// it there is nothing to drop, which is what lets a full store refuse a
    /// put without looking at every item it holds. A wall clock that jumps
    /// far enough forward to end an item is past this as well, so the look
    /// that follows such a jump is never skipped.
    ///
    /// It is a bound and not the minimum: its two halves need not belong to
    /// the same item, and taking out an item that set one of them leaves it
    /// early. That costs one look that finds nothing, after which it is
    /// exact again.
    next_expiry: Option<Deadline>,
    /// Reads the wall clock: `SystemTime::now` in every store that
    /// [`MemoryStore::new`] builds. It is a field for the unit tests, which
    /// bring a clock that they move themselves, because pausing the
    /// runtime's clock stops the monotonic one only.
    wall_clock: fn() -> SystemTime,
    metrics: &'static Metrics,
}

impl Inner {
    /// One reading of both clocks, for one operation.
    fn now(&self) -> Now {
        Now {
            monotonic: Instant::now(),
            wall: (self.wall_clock)(),
        }
    }

    /// The gauges are written here, under the lock. Written after it, two
    /// operations could publish in the wrong order and leave a stale value
    /// standing until the next change.
    fn publish(&self) {
        let items = u64::try_from(self.items.len()).unwrap_or(u64::MAX);
        self.metrics
            .memory_store_usage(self.pool.used.saturating_mul(CHUNK_BYTES), items);
    }

    /// Takes one item out and gives its chunks back to the pool. `false` if
    /// there is none under `key`.
    fn remove(&mut self, key: &StoreKey) -> bool {
        let Some(item) = self.items.remove(key) else {
            return false;
        };
        self.pool.take_back(item.head);
        self.publish();
        true
    }

    /// The unexpired item under `key`. An expired one is dropped on the way,
    /// which is how every operation comes to see it as absent.
    fn live(&mut self, key: &StoreKey, now: Now) -> Option<&mut Item> {
        if !self.items.get(key)?.is_live(now) {
            self.remove(key);
            self.metrics.memory_store_expired(1);
            return None;
        }
        self.items.get_mut(key)
    }

    /// Drops every expired item. That means looking at each item, so it is
    /// skipped while `next_expiry` says there is nothing to find.
    fn drop_expired(&mut self, now: Now) {
        if self.next_expiry.is_none_or(|next| !next.has_passed(now)) {
            return;
        }
        let Self { items, pool, .. } = self;
        let mut dropped = 0_u64;
        let mut next_expiry = None;
        let expired = items.extract_if(.., |_, item| {
            let live = item.is_live(now);
            if live {
                next_expiry = earlier(next_expiry, item.deadline);
            }
            !live
        });
        for (_, item) in expired {
            pool.take_back(item.head);
            dropped += 1;
        }
        self.next_expiry = next_expiry;
        self.metrics.memory_store_expired(dropped);
        self.publish();
    }

    fn put(
        &mut self,
        key: &StoreKey,
        blob: &[u8],
        reads: Reads,
        ttl: Duration,
    ) -> Result<(), StoreError> {
        let now = self.now();
        if self.live(key, now).is_some() {
            return Err(StoreError::Conflict);
        }
        // Only a lifetime that one of the clocks cannot represent fails here,
        // which is far more than the days the HTTP layer allows. It is
        // refused, because an item is never kept for another lifetime than
        // the one asked for.
        let deadline =
            Deadline::after(now, ttl).ok_or(StoreError::Unavailable(StoreErrorKind::Internal))?;
        // A blob whose length an item cannot record fits no store.
        let Ok(len) = u32::try_from(blob.len()) else {
            return Err(StoreError::Full);
        };
        if !self.pool.fits(blob.len()) {
            // Expired items are in nobody's way until their room is needed.
            self.drop_expired(now);
        }
        // Whatever is stored now is live, and a live item is never evicted.
        let Some(head) = self.pool.store(blob) else {
            return Err(StoreError::Full);
        };
        let item = Item {
            head,
            len,
            reads: reads.to_byte(),
            deadline,
        };
        // Nothing between the chunks being taken and the item being in can
        // fail. Chunks that are counted as in use while no item holds them
        // would be lost to the store.
        self.items.insert(*key, item);
        self.next_expiry = earlier(self.next_expiry, deadline);
        self.publish();
        Ok(())
    }

    fn take(&mut self, key: &StoreKey) -> Result<Option<Taken>, Corrupt> {
        let now = self.now();
        let Some(item) = self.live(key, now) else {
            return Ok(None);
        };
        let expires_in = item.deadline.left(now);
        match Reads::consume(item.reads) {
            Consumed::Left(left) => {
                // Only the counter changes: the deadlines stay where the put
                // set them, so reading an item never makes it live longer.
                item.reads = left.to_byte();
                Ok(Some(Taken {
                    blob: item.blob(),
                    remaining: Some(left),
                    expires_in,
                }))
            }
            Consumed::Last => {
                let blob = item.blob();
                self.remove(key);
                Ok(Some(Taken {
                    blob,
                    remaining: None,
                    expires_in,
                }))
            }
            Consumed::Invalid => {
                self.remove(key);
                Err(Corrupt)
            }
        }
    }

    fn delete(&mut self, key: &StoreKey) -> bool {
        let now = self.now();
        self.live(key, now).is_some() && self.remove(key)
    }

    /// One round of the sweeper. From a store that holds no item it hands
    /// out every chunk there is, for the caller to drop once the lock is
    /// released: giving the chunks of a full quota back to the allocator
    /// takes a while, and no request has to wait for it.
    fn sweep(&mut self) -> Option<Box<Chunk>> {
        self.drop_expired(self.now());
        if self.items.is_empty() {
            self.pool.release()
        } else {
            None
        }
    }

    fn live_items(&self) -> u64 {
        let now = self.now();
        let live = self.items.values().filter(|item| item.is_live(now)).count();
        u64::try_from(live).unwrap_or(u64::MAX)
    }
}

/// The memory backend. Its operations are reached through
/// [`Store`](super::Store).
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl MemoryStore {
    /// An empty store that keeps its blobs in as many chunks as
    /// `quota_bytes` holds, at [`CHUNK_BYTES`] each. Nothing is allocated
    /// and nothing is started here: a chunk is made when a put needs it,
    /// and the sweeper runs in
    /// [`Store::run_maintenance`](super::Store::run_maintenance).
    pub fn new(quota_bytes: u64) -> Self {
        Self::with(quota_bytes, telemetry::metrics(), SystemTime::now)
    }

    /// [`MemoryStore::new`] with its two fixed choices left open: the metrics
    /// that the store reports to and the wall clock that it reads.
    fn with(quota_bytes: u64, metrics: &'static Metrics, wall_clock: fn() -> SystemTime) -> Self {
        let pool = Pool::new(quota_bytes / CHUNK_BYTES);
        metrics.memory_store_quota(pool.capacity.saturating_mul(CHUNK_BYTES));
        Self {
            inner: Mutex::new(Inner {
                items: BTreeMap::new(),
                pool,
                next_expiry: None,
                wall_clock,
                metrics,
            }),
        }
    }

    /// Every method of [`Inner`] leaves the index and the counters of the
    /// pool in step with what is held, so the state behind a poisoned lock
    /// is as valid as any other. One panic must not turn every later request
    /// into another one.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn put(
        &self,
        key: &StoreKey,
        blob: Bytes,
        reads: Reads,
        ttl: Duration,
    ) -> Result<(), StoreError> {
        let stored = self.lock().put(key, &blob, reads, ttl);
        // The store has its own copy now, or wants none. The buffer is
        // given back here, after the lock: freeing a large one takes a
        // moment that no other request has to wait for.
        drop(blob);
        stored
    }

    pub(super) fn take(&self, key: &StoreKey) -> Option<Taken> {
        let taken = self.lock().take(key);
        taken.unwrap_or_else(|Corrupt| {
            // The one log line a store writes: nobody else can see this. It
            // is written after the lock is released, because a log line can
            // block on its output and the store must not wait with it.
            let item = Some(key.item_tag());
            telemetry::store_error(StoreOp::Take, StoreErrorKind::Corrupt, item);
            None
        })
    }

    pub(super) fn delete(&self, key: &StoreKey) -> bool {
        self.lock().delete(key)
    }

    /// Unexpired items, whether or not the sweeper has been round since.
    pub(super) fn live_items(&self) -> u64 {
        self.lock().live_items()
    }

    /// Drops expired items every [`SWEEP_INTERVAL`] and never returns. An
    /// item that nobody asks for again would otherwise keep its chunks, and
    /// with them its share of the quota, until a put ran out of room. A
    /// round that finds the store without an item also gives the chunks
    /// back to the allocator.
    pub(super) async fn sweep_forever(&self) {
        loop {
            tokio::time::sleep(SWEEP_INTERVAL).await;
            let released = self.lock().sweep();
            // The lock is free again by now, and a put that comes at this
            // moment makes new chunks: they exist beside the ones that are
            // freed here for as long as this takes.
            drop(released);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        collections::HashMap,
        sync::{Arc, TryLockError},
    };

    use super::*;
    use crate::{
        config::MEMORY_INDEX_BYTES_PER_ITEM,
        store::Store,
        types::{ReadCount, SecretId},
    };

    const HOUR: Duration = Duration::from_secs(3600);
    const MILLISECOND: Duration = Duration::from_millis(1);
    const ONCE: Reads = Reads::Limited(ReadCount::ONE);

    /// More than a test stores, for the tests that are not about the quota.
    const ROOMY: u64 = 1024 * 1024;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn limited(count: u8) -> Reads {
        Reads::Limited(ReadCount::new(count).unwrap())
    }

    /// The same key for the same number on every run.
    fn key(number: u32) -> StoreKey {
        SecretId::parse(&format!("{number:032x}"))
            .unwrap()
            .store_key()
    }

    fn blob(len: usize) -> Bytes {
        Bytes::from(vec![0xA5; len])
    }

    /// `len` bytes that differ from their neighbours and repeat after 251,
    /// which no chunk is a multiple of: a blob whose chunks come back in
    /// the wrong order, cut short or mixed with those of another is noticed.
    /// Blobs with different `first` bytes differ everywhere. No byte is
    /// above 250.
    fn pattern(len: usize, first: u8) -> Bytes {
        let period: Vec<u8> = (0..=250).collect();
        let mut bytes = Vec::with_capacity(len);
        let mut from = usize::from(first) % 251;
        while bytes.len() < len {
            let run = (251 - from).min(len - bytes.len());
            bytes.extend_from_slice(&period[from..from + run]);
            from = 0;
        }
        bytes.into()
    }

    /// How many chunks a blob of `len` bytes has to take, worked out apart
    /// from the store.
    fn chunks_needed(len: usize) -> u64 {
        let mut chunks = 1;
        let mut held = CHUNK_DATA;
        while held < len {
            chunks += 1;
            held += CHUNK_DATA;
        }
        chunks
    }

    /// What an item of `len` bytes has to cost.
    fn charge(len: usize) -> u64 {
        chunks_needed(len) * CHUNK_BYTES
    }

    thread_local! {
        /// The wall clock that the stores of `isolated` read, one for the
        /// thread of each test. It stands still until the test moves it.
        /// Pausing the runtime's clock stops the monotonic clock only, and
        /// the system's wall clock would run on beneath a test.
        static WALL_CLOCK: Cell<SystemTime> =
            Cell::new(SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000));
    }

    fn wall_clock() -> SystemTime {
        WALL_CLOCK.get()
    }

    /// The wall clock jumps forward, as it does when a suspended host wakes
    /// up. The monotonic clock knows nothing of it.
    fn wall_clock_forward(by: Duration) {
        WALL_CLOCK.set(wall_clock() + by);
    }

    /// The wall clock is set back, as a correction of the time of day does.
    fn wall_clock_back(by: Duration) {
        WALL_CLOCK.set(wall_clock() - by);
    }

    /// A store with metrics of its own, so that their values are its alone,
    /// and with the wall clock that the test moves.
    fn isolated(quota: u64) -> (MemoryStore, &'static Metrics) {
        let metrics: &'static Metrics = Box::leak(Box::new(Metrics::new()));
        (MemoryStore::with(quota, metrics, wall_clock), metrics)
    }

    /// One series of the exposition.
    fn sample(metrics: &Metrics, series: &str) -> u64 {
        let prefix = format!("secrets_transfer_{series} ");
        let text = metrics.render();
        let line = text.lines().find(|line| line.starts_with(&prefix)).unwrap();
        line[prefix.len()..].parse().unwrap()
    }

    /// Bytes charged, items held and items expired, as the metrics show them.
    fn gauges(metrics: &Metrics) -> (u64, u64, u64) {
        (
            sample(metrics, "memory_store_bytes"),
            sample(metrics, "memory_store_items"),
            sample(metrics, "memory_store_expired_total"),
        )
    }

    /// Bytes charged and items held, as the store itself has them.
    fn held(store: &MemoryStore) -> (u64, usize) {
        let inner = store.lock();
        (inner.pool.used * CHUNK_BYTES, inner.items.len())
    }

    /// The chunks of a list, counted link by link.
    fn linked(list: Option<&Chunk>) -> u64 {
        let mut chunks = 0;
        let mut chunk = list;
        while let Some(this) = chunk {
            chunks += 1;
            chunk = this.next.as_deref();
        }
        chunks
    }

    /// The chunks that the items hold and the chunks that are free, each
    /// counted link by link and not read off a counter. The counters have to
    /// say the same: every chunk that exists is in one of the two places,
    /// each item holds what its length takes, and no more chunks exist than
    /// the capacity allows.
    fn chunks(store: &MemoryStore) -> (u64, u64) {
        let inner = store.lock();
        let mut in_use = 0;
        for item in inner.items.values() {
            let held = linked(Some(&item.head));
            assert_eq!(held, chunks_needed(usize::try_from(item.len).unwrap()));
            in_use += held;
        }
        let free = linked(inner.pool.free.as_deref());
        assert_eq!(inner.pool.used, in_use);
        assert_eq!(inner.pool.allocated, in_use + free);
        assert!(inner.pool.allocated <= inner.pool.capacity);
        (in_use, free)
    }

    /// Whether somebody holds the lock of a store at this moment.
    fn is_held(lock: &Mutex<Inner>) -> bool {
        matches!(lock.try_lock(), Err(TryLockError::WouldBlock))
    }

    thread_local! {
        /// How many chunks this thread has got from the allocator.
        static CHUNKS_MADE: Cell<u64> = const { Cell::new(0) };
        /// How many chunks this thread has given back to the allocator.
        static CHUNKS_FREED: Cell<u64> = const { Cell::new(0) };
        /// The lock of the store that a test watches, if one does.
        static WATCHED_LOCK: Cell<Option<&'static Mutex<Inner>>> = const { Cell::new(None) };
        /// How many chunks this thread has given back while that lock was
        /// held.
        static CHUNKS_FREED_UNDER_THE_LOCK: Cell<u64> = const { Cell::new(0) };
    }

    /// The pool calls this for every chunk that it makes.
    pub(super) fn chunk_made() {
        CHUNKS_MADE.set(CHUNKS_MADE.get() + 1);
    }

    /// The drop of a chunk calls this: once for every chunk that goes back
    /// to the allocator, at the moment at which it goes.
    pub(super) fn chunk_freed() {
        CHUNKS_FREED.set(CHUNKS_FREED.get() + 1);
        if WATCHED_LOCK.get().is_some_and(is_held) {
            CHUNKS_FREED_UNDER_THE_LOCK.set(CHUNKS_FREED_UNDER_THE_LOCK.get() + 1);
        }
    }

    /// What this thread has counted from the moment at which a test began
    /// to count. No test is promised a thread that has counted nothing yet.
    struct Count {
        made: u64,
        freed: u64,
        freed_under_the_lock: u64,
    }

    impl Count {
        fn start() -> Self {
            Self {
                made: CHUNKS_MADE.get(),
                freed: CHUNKS_FREED.get(),
                freed_under_the_lock: CHUNKS_FREED_UNDER_THE_LOCK.get(),
            }
        }

        /// How many chunks were made since the start, and how many were
        /// given back to the allocator.
        fn now(&self) -> (u64, u64) {
            (
                CHUNKS_MADE.get() - self.made,
                CHUNKS_FREED.get() - self.freed,
            )
        }

        /// How many of them were given back while the lock that the test
        /// watches was held.
        fn freed_under_the_lock(&self) -> u64 {
            CHUNKS_FREED_UNDER_THE_LOCK.get() - self.freed_under_the_lock
        }
    }

    /// The lifetime that a read finds left. The items it is asked about
    /// allow any number of reads.
    fn left(store: &MemoryStore, key: &StoreKey) -> Duration {
        store.take(key).unwrap().expires_in
    }

    /// The log lines written on this thread while `events` runs, from any
    /// target and at any level, and for everything that was written whether
    /// the lock of `store` was free at that moment.
    fn logged(
        store: &Arc<MemoryStore>,
        events: impl FnOnce(),
    ) -> (Vec<serde_json::Value>, Vec<bool>) {
        #[derive(Clone)]
        struct Writer {
            store: Arc<MemoryStore>,
            text: Arc<Mutex<Vec<u8>>>,
            lock_was_free: Arc<Mutex<Vec<bool>>>,
        }

        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let free = !is_held(&self.store.inner);
                self.lock_was_free.lock().unwrap().push(free);
                self.text.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let writer = Writer {
            store: Arc::clone(store),
            text: Arc::default(),
            lock_was_free: Arc::default(),
        };
        let (text, lock_was_free) = (Arc::clone(&writer.text), Arc::clone(&writer.lock_was_free));
        let logger = telemetry::capture(move || writer.clone(), u32::MAX);
        tracing::subscriber::with_default(logger, events);
        let text = String::from_utf8(text.lock().unwrap().clone()).unwrap();
        let lines = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (lines, lock_was_free.lock().unwrap().clone())
    }

    #[test]
    fn a_counter_of_zero_destroys_the_item_and_reports_it_missing() {
        let (store, metrics) = isolated(ROOMY);
        let store = Arc::new(store);
        store.put(&key(1), blob(100), limited(3), HOUR).unwrap();
        store.put(&key(2), blob(50), ONCE, HOUR).unwrap();
        // No code writes this byte: it stands for a bug or a flipped bit.
        store.lock().items.get_mut(&key(1)).unwrap().reads = 0;

        // This is the one line a store ever writes, and it is written once.
        let (lines, lock_was_free) = logged(&store, || assert!(store.take(&key(1)).is_none()));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "take");
        assert_eq!(lines[0]["kind"], "corrupt");
        // And it names the item, by the tag that the rest of its life has.
        assert_eq!(lines[0]["item"], key(1).item_tag().to_string());
        // The store had let go of its lock when the line was written. A log
        // line can block on its output, and nothing that the store is asked
        // meanwhile is to wait for that.
        assert!(!lock_was_free.is_empty());
        assert!(lock_was_free.iter().all(|free| *free), "{lock_was_free:?}");

        // Destroyed, not kept for a later read: its chunk is free again and
        // its charge returned. It did not expire, so it is not counted as
        // that.
        assert_eq!(chunks(&store), (1, 1));
        assert_eq!(held(&store), (charge(50), 1));
        assert_eq!(gauges(metrics), (charge(50), 1, 0));
        // From here on it is missing like any other item, which is no news.
        let (lines, _) = logged(&store, || {
            assert!(store.take(&key(1)).is_none());
            assert!(!store.delete(&key(1)));
        });
        assert!(lines.is_empty(), "{lines:?}");

        // Nothing else was touched, and the key can be used again.
        assert_eq!(store.take(&key(2)).unwrap().blob, blob(50));
        store.put(&key(1), blob(7), ONCE, HOUR).unwrap();
        let taken = store.take(&key(1)).unwrap();
        assert_eq!(taken.blob, blob(7));
        assert_eq!(taken.remaining, None);
    }

    // ----- the two clocks -----

    /// The host was suspended: the monotonic clock has not moved at all, and
    /// the wall clock has. By the monotonic clock alone every one of these
    /// items would still be there.
    #[tokio::test(start_paused = true)]
    async fn an_item_is_gone_for_every_operation_once_the_wall_clock_is_past_its_deadline() {
        let (store, metrics) = isolated(ROOMY);
        let started = Instant::now();
        for number in 1..=4 {
            store
                .put(&key(number), blob(10), Reads::Unlimited, seconds(300))
                .unwrap();
        }

        // Just before the deadline everything is there.
        wall_clock_forward(seconds(300) - MILLISECOND);
        assert_eq!(store.live_items(), 4);
        assert_eq!(left(&store, &key(1)), MILLISECOND);

        // At the deadline itself nothing is: not to lose at shutdown, not to
        // read, not to destroy, and not in the way of a new item.
        wall_clock_forward(MILLISECOND);
        assert_eq!(store.live_items(), 0);
        assert!(store.take(&key(1)).is_none());
        assert!(!store.delete(&key(2)));
        store.put(&key(3), blob(20), ONCE, seconds(300)).unwrap();
        assert_eq!(store.take(&key(3)).unwrap().blob, blob(20));

        // Each of the three dropped the expired item that it met, and
        // counted it. The fourth is held until something asks for its room.
        assert!(store.lock().items.contains_key(&key(4)));
        assert_eq!(chunks(&store), (1, 3));
        assert_eq!(gauges(metrics), (charge(10), 1, 3));
        assert_eq!(Instant::now(), started);
    }

    #[tokio::test(start_paused = true)]
    async fn the_lifetime_left_is_the_smaller_of_what_the_two_clocks_leave() {
        let (store, _) = isolated(ROOMY);
        store
            .put(&key(1), blob(10), Reads::Unlimited, seconds(300))
            .unwrap();
        // Neither clock has moved: all of it is left.
        assert_eq!(left(&store, &key(1)), seconds(300));

        // A jump of the wall clock that stops short of the deadline takes
        // off as much as it jumped.
        wall_clock_forward(seconds(100));
        assert_eq!(left(&store, &key(1)), seconds(200));
        // Time on the monotonic clock changes nothing while that clock
        // still leaves more, and counts from the moment it leaves less.
        tokio::time::advance(seconds(60)).await;
        assert_eq!(left(&store, &key(1)), seconds(200));
        tokio::time::advance(seconds(190)).await;
        assert_eq!(left(&store, &key(1)), seconds(50));
        // And the other way round again.
        wall_clock_forward(seconds(170));
        assert_eq!(left(&store, &key(1)), seconds(30));

        // The first clock to get there ends the item. This time it is the
        // wall clock, with fifty seconds to go on the monotonic one.
        wall_clock_forward(seconds(30));
        assert!(store.take(&key(1)).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn setting_the_wall_clock_back_extends_nothing() {
        let (store, _) = isolated(ROOMY);
        for number in 1..=2 {
            store
                .put(&key(number), blob(10), Reads::Unlimited, seconds(100))
                .unwrap();
        }

        // By the wall clock alone the item would now last an hour longer.
        wall_clock_back(HOUR);
        assert_eq!(left(&store, &key(1)), seconds(100));
        tokio::time::advance(seconds(99)).await;
        assert_eq!(left(&store, &key(1)), seconds(1));
        assert_eq!(store.live_items(), 2);

        // It goes when the monotonic clock says so, for every operation.
        tokio::time::advance(seconds(1)).await;
        assert_eq!(store.live_items(), 0);
        assert!(store.take(&key(1)).is_none());
        assert!(!store.delete(&key(2)));
    }

    /// The rule is applied to the clocks as they stand when an operation
    /// runs. So a wall clock that went past a deadline and came back while
    /// nothing looked has ended nothing. That is no way to a longer
    /// lifetime: whatever the wall clock does, an item never has more left
    /// than the monotonic clock gives it.
    #[tokio::test(start_paused = true)]
    async fn a_wall_clock_that_comes_back_gives_no_more_than_the_monotonic_clock_leaves() {
        let (store, _) = isolated(ROOMY);
        store
            .put(&key(1), blob(10), Reads::Unlimited, seconds(100))
            .unwrap();
        tokio::time::advance(seconds(10)).await;

        // Forward, short of the deadline, and back again.
        wall_clock_forward(seconds(50));
        assert_eq!(left(&store, &key(1)), seconds(50));
        wall_clock_back(seconds(50));
        assert_eq!(left(&store, &key(1)), seconds(90));

        // Forward past the deadline, and back before anything looked.
        wall_clock_forward(seconds(500));
        wall_clock_back(seconds(500));
        assert_eq!(left(&store, &key(1)), seconds(90));

        // Forward past the deadline, and this time something looks: the
        // item is dropped, and no clock brings it back.
        wall_clock_forward(seconds(500));
        assert!(store.take(&key(1)).is_none());
        wall_clock_back(seconds(500));
        assert!(store.take(&key(1)).is_none());
        assert_eq!(held(&store), (0, 0));
    }

    /// A full store looks for expired items when a put needs their room. A
    /// wall clock that has just jumped must not be missed by the shortcut
    /// that spares it the look while nothing can have expired.
    #[tokio::test(start_paused = true)]
    async fn a_full_store_takes_a_put_as_soon_as_the_wall_clock_has_made_room() {
        // Room for two items of a hundred bytes.
        let (store, metrics) = isolated(2 * charge(100));
        let long = pattern(100, 1);
        let full = Err(StoreError::Full);
        // The item that lasts longer goes in first: the bound on the next
        // expiry has to move to the earlier wall deadline of the second.
        store.put(&key(1), long.clone(), ONCE, HOUR).unwrap();
        store
            .put(&key(2), pattern(100, 2), ONCE, seconds(300))
            .unwrap();
        assert_eq!(store.put(&key(3), pattern(100, 3), ONCE, HOUR), full);

        // A jump that stops short of the deadline makes no room.
        wall_clock_forward(seconds(300) - MILLISECOND);
        assert_eq!(store.put(&key(3), pattern(100, 3), ONCE, HOUR), full);
        assert_eq!(gauges(metrics), (2 * charge(100), 2, 0));

        // One that reaches it does, and the very next put gets in.
        wall_clock_forward(MILLISECOND);
        store.put(&key(3), pattern(100, 3), ONCE, HOUR).unwrap();
        assert!(!store.lock().items.contains_key(&key(2)));
        assert_eq!(gauges(metrics), (2 * charge(100), 2, 1));

        // The item that is still live was never a candidate.
        assert_eq!(store.put(&key(4), pattern(100, 4), ONCE, HOUR), full);
        assert_eq!(store.take(&key(1)).unwrap().blob, long);
        assert_eq!(store.take(&key(3)).unwrap().blob, pattern(100, 3));
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_drops_what_the_wall_clock_has_ended() {
        let (store, metrics) = isolated(ROOMY);
        let store = Arc::new(store);
        let sweeper = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.sweep_forever().await }
        });
        // The sweeper starts its first wait now, so it sweeps at 30 s, 60 s, ...
        tokio::task::yield_now().await;
        // The item that lasts longer goes in last this time: the bound on
        // the next expiry has to stay at the earlier wall deadline.
        store.put(&key(1), blob(100), ONCE, seconds(300)).unwrap();
        store.put(&key(2), blob(200), ONCE, HOUR).unwrap();

        // A sweep while both clocks are short of every deadline drops nothing.
        tokio::time::sleep(SWEEP_INTERVAL + MILLISECOND).await;
        assert_eq!(held(&store), (charge(100) + charge(200), 2));

        // The host is suspended for five minutes. On the monotonic clock
        // the first item has 270 seconds left, on the wall clock none. It is
        // held until the next sweep, and not beyond.
        wall_clock_forward(seconds(300));
        assert_eq!(store.live_items(), 1);
        assert_eq!(held(&store), (charge(100) + charge(200), 2));
        tokio::time::sleep(SWEEP_INTERVAL).await;
        assert_eq!(held(&store), (charge(200), 1));
        assert_eq!(gauges(metrics), (charge(200), 1, 1));
        assert!(!sweeper.is_finished());
    }

    /// The wall clock counts from 1970 and the monotonic clock from about
    /// the time the host started, so there are lifetimes that only the wall
    /// clock cannot represent. They are refused like those that neither can.
    #[tokio::test(start_paused = true)]
    async fn a_lifetime_that_only_the_wall_clock_cannot_represent_is_refused() {
        let (store, metrics) = isolated(ROOMY);
        let ttl = seconds(u64::try_from(i64::MAX).unwrap() - 1_000_000_000);
        assert!(Instant::now().checked_add(ttl).is_some());
        assert!(wall_clock().checked_add(ttl).is_none());

        for ttl in [ttl, Duration::MAX] {
            assert_eq!(
                store.put(&key(1), blob(10), ONCE, ttl),
                Err(StoreError::Unavailable(StoreErrorKind::Internal))
            );
        }
        // Nothing was stored and nothing was charged: not a chunk was made.
        assert_eq!(chunks(&store), (0, 0));
        assert_eq!(held(&store), (0, 0));
        assert_eq!(gauges(metrics), (0, 0, 0));
        assert_eq!(store.lock().next_expiry, None);
    }

    /// Every other test here stops the wall clock. This is the store that
    /// `main` builds, and it has to read the system's.
    #[test]
    fn a_store_built_with_new_reads_the_wall_clock_of_the_system() {
        let store = MemoryStore::new(ROOMY);
        store.put(&key(1), blob(10), ONCE, HOUR).unwrap();
        let deadline = store.lock().items[&key(1)].deadline.wall;
        let expected = SystemTime::now() + HOUR;
        // The two were read a moment apart. A minute is far more than that
        // moment, and far less than the distance to any other clock.
        let apart = match deadline.duration_since(expected) {
            Ok(later) => later,
            Err(earlier) => earlier.duration(),
        };
        assert!(apart < seconds(60), "{apart:?}");
    }

    /// The lifetime is raised in [`Store::put`], so this goes through it.
    /// It is here and not with the other tests of that interface because it
    /// needs a wall clock that stands still: on the system's, an item with
    /// a millisecond to live may be gone before the next line runs.
    #[tokio::test(start_paused = true)]
    async fn a_lifetime_below_a_millisecond_is_a_millisecond() {
        let store = Store::Memory(isolated(ROOMY).0);
        let expires_in =
            async |key: &StoreKey| store.take(key, || true).await.unwrap().unwrap().expires_in;
        for (number, ttl) in (1..).zip([Duration::ZERO, Duration::from_nanos(999_999)]) {
            let key = key(number);
            store
                .put(&key, blob(10), Reads::Unlimited, ttl, || true)
                .await
                .unwrap();
            assert_eq!(expires_in(&key).await, MILLISECOND);

            tokio::time::advance(MILLISECOND - Duration::from_nanos(1)).await;
            assert_eq!(expires_in(&key).await, Duration::from_nanos(1));
            tokio::time::advance(Duration::from_nanos(1)).await;
            assert!(store.take(&key, || true).await.unwrap().is_none());
            assert!(!store.delete(&key).await.unwrap());
        }

        // A millisecond or more is taken as it is.
        for (number, ttl) in (3..).zip([MILLISECOND, Duration::from_nanos(1_000_001), seconds(1)]) {
            let key = key(number);
            store
                .put(&key, blob(10), Reads::Unlimited, ttl, || true)
                .await
                .unwrap();
            assert_eq!(expires_in(&key).await, ttl);
        }
    }

    /// `GET /readyz` reads this flag. A memory store has nothing that could
    /// be down, and being full is not being down: a full store still serves
    /// every read.
    #[tokio::test(start_paused = true)]
    async fn a_memory_store_is_up_whatever_it_holds() {
        let store = Store::Memory(isolated(charge(10)).0);
        assert!(store.is_up());
        let stored = store.put(&key(1), blob(10), ONCE, HOUR, || true).await;
        stored.unwrap();
        assert_eq!(
            store.put(&key(2), blob(10), ONCE, HOUR, || true).await,
            Err(StoreError::Full)
        );
        assert!(store.is_up());
    }

    // ----- chunks -----

    /// The arithmetic at [`CHUNK_DATA`] is for these numbers, and so is
    /// every number about the memory store that the documentation gives.
    /// They are those of a 64-bit target, which is what the release is
    /// built for: with smaller pointers a chunk is smaller.
    #[test]
    fn a_chunk_holds_2016_bytes_and_takes_2024() {
        assert_eq!((CHUNK_DATA, CHUNK_BYTES), (2016, 2024));
        assert_eq!(size_of::<Chunk>(), 2024);
    }

    #[test]
    fn a_blob_takes_a_chunk_for_every_2016_bytes_or_part_of_them() {
        // An empty blob takes one as well.
        for (len, needed) in [
            (0, 1),
            (1, 1),
            (CHUNK_DATA - 1, 1),
            (CHUNK_DATA, 1),
            (CHUNK_DATA + 1, 2),
            (2 * CHUNK_DATA, 2),
            (2 * CHUNK_DATA + 1, 3),
            // The largest blob of the default settings, and the largest
            // that any settings allow.
            (10 * 1024 * 1024, 5202),
            (100 * 1024 * 1024, 52_013),
        ] {
            assert_eq!(chunks_for(len), needed, "{len}");
            assert_eq!(chunks_needed(len), needed, "{len}");
            let quota = quota_for(u64::try_from(len).unwrap());
            assert_eq!(quota, needed * CHUNK_BYTES, "{len}");

            // And that is what a store has to have for it, to the byte.
            if needed <= 3 {
                let (store, _) = isolated(quota);
                store.put(&key(1), pattern(len, 0), ONCE, HOUR).unwrap();
                assert_eq!(chunks(&store), (needed, 0));
                let (store, _) = isolated(quota - 1);
                assert_eq!(
                    store.put(&key(1), pattern(len, 0), ONCE, HOUR),
                    Err(StoreError::Full)
                );
                assert_eq!(chunks(&store), (0, 0));
            }
        }
        // A length beyond every quota is counted as that, and not wrapped.
        assert_eq!(quota_for(u64::MAX), u64::MAX);
    }

    /// Room is counted in chunks, to the chunk: an item that needs exactly
    /// the chunks that are free fits, and one that needs a single chunk more
    /// is refused. The chunks of expired items are taken back before a put
    /// is refused, and no chunk is made while one is free.
    #[tokio::test(start_paused = true)]
    async fn an_item_fits_if_the_chunks_that_are_left_hold_it_and_not_with_one_too_few() {
        // Five chunks. What the quota has beyond them is one byte short of a
        // sixth, and is no room at all.
        let (store, metrics) = isolated(6 * CHUNK_BYTES - 1);
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), 5 * CHUNK_BYTES);
        let full = Err(StoreError::Full);
        let (first, second, third) = (
            pattern(CHUNK_DATA + 1, 1),
            pattern(3 * CHUNK_DATA, 2),
            pattern(2 * CHUNK_DATA, 3),
        );

        // One byte more than a chunk holds takes two. Three are left.
        store.put(&key(1), first, ONCE, seconds(10)).unwrap();
        assert_eq!(chunks(&store), (2, 0));
        // One byte more than three chunks hold takes four. A put that is
        // refused takes no chunk and makes none.
        let too_long = pattern(3 * CHUNK_DATA + 1, 2);
        assert_eq!(store.put(&key(2), too_long, ONCE, HOUR), full);
        assert_eq!(chunks(&store), (2, 0));
        // What three chunks hold, to the byte, fits.
        store.put(&key(2), second.clone(), ONCE, HOUR).unwrap();
        assert_eq!(chunks(&store), (5, 0));
        assert_eq!(gauges(metrics), (5 * CHUNK_BYTES, 2, 0));
        // Now nothing fits, not even an empty blob: it takes a chunk too.
        assert_eq!(store.put(&key(3), Bytes::new(), ONCE, HOUR), full);

        // The first item expires, and nothing drops it until a put needs
        // room. Its two chunks are taken back then. For a blob that takes
        // three they are one too few all the same.
        tokio::time::advance(seconds(10)).await;
        assert_eq!(chunks(&store), (5, 0));
        let too_long = pattern(2 * CHUNK_DATA + 1, 3);
        assert_eq!(store.put(&key(3), too_long, ONCE, HOUR), full);
        assert_eq!(chunks(&store), (3, 2));
        assert_eq!(gauges(metrics), (3 * CHUNK_BYTES, 1, 1));
        // And for one that takes two they are enough. It is put into them:
        // no more chunks exist afterwards than did before.
        store.put(&key(3), third.clone(), ONCE, HOUR).unwrap();
        assert_eq!(chunks(&store), (5, 0));

        assert_eq!(store.take(&key(2)).unwrap().blob, second);
        assert_eq!(store.take(&key(3)).unwrap().blob, third);
        assert_eq!(chunks(&store), (0, 5));
    }

    /// A chunk is not cleared when it passes from one item to the next, so
    /// a short blob lies in front of what a longer one left behind. A read
    /// hands out the blob, and not a byte of what lies behind it.
    #[test]
    fn a_short_blob_in_chunks_that_held_a_longer_one_is_read_back_exactly() {
        // What the long blob consists of, and no other blob here has it.
        const LEFT_BEHIND: u8 = 0xFF;
        let (store, _) = isolated(3 * CHUNK_BYTES);
        let long = Bytes::from(vec![LEFT_BEHIND; 3 * CHUNK_DATA]);

        for len in [
            0,
            1,
            29,
            CHUNK_DATA - 1,
            CHUNK_DATA,
            CHUNK_DATA + 1,
            2 * CHUNK_DATA + 100,
        ] {
            // The long blob fills every chunk that the store can have, to
            // the last byte, and gives them up.
            store.put(&key(1), long.clone(), ONCE, HOUR).unwrap();
            assert!(store.take(&key(1)).unwrap().blob == long);
            assert_eq!(chunks(&store), (0, 3));

            let short = pattern(len, 9);
            store.put(&key(2), short.clone(), limited(2), HOUR).unwrap();
            {
                // It lies in the chunks that the long blob had: the store
                // has made no other. Behind its end, its last chunk still
                // holds what the long blob left there.
                let inner = store.lock();
                assert_eq!(inner.pool.allocated, 3);
                let mut last = &*inner.items[&key(2)].head;
                let mut before_the_last = 0;
                while let Some(next) = last.next.as_deref() {
                    last = next;
                    before_the_last += CHUNK_DATA;
                }
                let behind = &last.data[len - before_the_last..];
                assert!(behind.iter().all(|byte| *byte == LEFT_BEHIND), "{len}");
                assert_eq!(behind.is_empty(), len > 0 && len % CHUNK_DATA == 0);
            }

            // A read that leaves the item, and the read that takes it out.
            for _ in 0..2 {
                let taken = store.take(&key(2)).unwrap().blob;
                assert_eq!(taken.len(), len);
                assert!(taken == short, "{len}");
                assert!(!taken.contains(&LEFT_BEHIND), "{len}");
            }
            assert_eq!(chunks(&store), (0, 3));
        }
    }

    /// A read hands the blob out in a buffer that nobody else has a hold
    /// on, with room for the blob, and for `TRANSFER_BUFFER_MIN_BYTES`
    /// where that is more. The buffer lives for as long as its reveal is on
    /// its way to a client, and with that much room it lies in no group of
    /// small blocks of the allocator's: a buffer as short as its blob
    /// would, and so would one that was cut down to its blob afterwards. A
    /// longer blob has no more room than its length, which is what the
    /// in-flight budget counts a reveal as.
    #[test]
    fn a_read_hands_out_a_buffer_with_the_room_of_a_transfer() {
        assert_eq!(TRANSFER_BUFFER_MIN_BYTES, 131_072);
        let (store, _) = isolated(2 * 1024 * 1024);
        // An empty blob, the shortest that the service takes, one byte
        // below the least room, the least room, one byte above it, and far
        // more than that.
        for len in [0, 29, 131_071, 131_072, 131_073, 1_048_576] {
            let stored = pattern(len, 3);
            store
                .put(&key(1), stored.clone(), limited(2), HOUR)
                .unwrap();
            // A read that leaves the item, and the read that takes it out.
            for _ in 0..2 {
                let taken = store.take(&key(1)).unwrap().blob;
                assert!(taken == stored, "{len}");
                let buffer = taken
                    .try_into_mut()
                    .expect("the buffer of a read is shared with nobody");
                assert_eq!(buffer.capacity(), len.max(131_072), "{len}");
            }
        }
    }

    /// The pattern that a store with one allocation for each blob cannot
    /// stand (see the module documentation): rounds of items, each round of
    /// another size, of which one in 32 stays and the others expire. Here
    /// the store takes in every round exactly what its quota says is left,
    /// and at no moment do more chunks exist than the quota allows.
    #[tokio::test(start_paused = true)]
    async fn rounds_of_items_of_which_most_expire_take_no_more_chunks_than_the_quota_allows() {
        const CAPACITY: u64 = 2_000;
        let (store, metrics) = isolated(CAPACITY * CHUNK_BYTES);
        let full = Err(StoreError::Full);
        // What stays: the key, the length and the first byte of each.
        let mut staying = Vec::new();
        let mut chunks_that_stay = 0;
        let mut most_in_use = 0;
        let mut number = 0;

        // Four rounds in sizes of four neighbouring size classes of musl's
        // allocator, and two in sizes that fill their chunks exactly and
        // hardly at all.
        for len in [32_700, 26_150, 21_780, 18_660, 2 * CHUNK_DATA, 1] {
            let each = chunks_needed(len);
            // What the quota says: the chunks that are not held by what
            // stays, in items of this size.
            let room = (CAPACITY - chunks_that_stay) / each;
            let mut stored = 0;
            loop {
                let stays = stored % 32 == 0;
                let first = u8::try_from(number % 251).unwrap();
                let ttl = if stays { HOUR } else { seconds(60) };
                let put = store.put(&key(number), pattern(len, first), ONCE, ttl);
                if put == full {
                    break;
                }
                put.unwrap();
                if stays {
                    staying.push((number, len, first));
                    chunks_that_stay += each;
                }
                stored += 1;
                number += 1;
            }
            assert_eq!(stored, room, "items of {len} bytes");
            // The store is full to within one item, and its chunks are
            // within the quota: `chunks` looks at that.
            let (in_use, _) = chunks(&store);
            assert_eq!(in_use, chunks_that_stay + (room - room.div_ceil(32)) * each);
            assert!(in_use + each > CAPACITY, "items of {len} bytes");
            assert_eq!(sample(metrics, "memory_store_bytes"), in_use * CHUNK_BYTES);
            most_in_use = most_in_use.max(in_use);

            // A minute later all but one in 32 have expired, and the sweeper
            // takes their chunks back. They are free and not given back, as
            // long as an item is left: the chunks that exist are those of
            // the fullest moment so far, and no more were ever made.
            tokio::time::advance(seconds(60)).await;
            assert!(store.lock().sweep().is_none());
            let (in_use, free) = chunks(&store);
            assert_eq!(in_use, chunks_that_stay, "items of {len} bytes");
            assert_eq!(in_use + free, most_in_use, "items of {len} bytes");
        }

        // The last round filled the store to its last chunk. What stayed of
        // the six rounds is 102 items in six sizes, and every one of them
        // is what was put.
        assert_eq!(most_in_use, CAPACITY);
        assert_eq!((staying.len(), chunks_that_stay), (102, 368));
        for (number, len, first) in staying {
            let taken = store.take(&key(number)).unwrap().blob;
            assert!(taken == pattern(len, first), "item {number}");
        }
        assert_eq!(chunks(&store), (0, CAPACITY));
    }

    /// The chunks of a peak go back to the allocator when the store holds
    /// no item, and at no other moment: while an item is left, the chunks
    /// that are free wait for the next put.
    #[tokio::test(start_paused = true)]
    async fn the_sweeper_frees_the_chunks_once_the_store_holds_no_item() {
        let count = Count::start();
        let (store, metrics) = isolated(ROOMY);
        // The store is never dropped, so that its lock can be looked at
        // whenever this thread gives a chunk back to the allocator.
        let store: &'static MemoryStore = Box::leak(Box::new(store));
        WATCHED_LOCK.set(Some(&store.inner));
        let sweeper = tokio::spawn(store.sweep_forever());
        // The sweeper starts its first wait now, so it sweeps at 30 s, 60 s, ...
        tokio::task::yield_now().await;

        // A peak of twenty chunks: ten items of two each, of which one
        // lasts for fifty seconds and the others for ten.
        for number in 0..10 {
            let ttl = if number == 0 { 50 } else { 10 };
            let blob = pattern(CHUNK_DATA + 1, 0);
            store.put(&key(number), blob, ONCE, seconds(ttl)).unwrap();
        }
        assert_eq!(chunks(store), (20, 0));

        // The sweep at 30 seconds drops the nine that have expired. One
        // item is left, so their chunks stay: free, and not given back.
        tokio::time::sleep(SWEEP_INTERVAL + MILLISECOND).await;
        assert_eq!(chunks(store), (2, 18));
        assert_eq!(count.now(), (20, 0));
        // The next put is served from them.
        let blob = pattern(3 * CHUNK_DATA, 1);
        store.put(&key(10), blob, ONCE, seconds(10)).unwrap();
        assert_eq!(chunks(store), (5, 15));

        // The sweep at 60 seconds finds both items expired and drops them.
        // The store holds nothing then, and every chunk goes: out of the
        // pool, and back to the allocator.
        tokio::time::sleep(SWEEP_INTERVAL).await;
        assert_eq!(chunks(store), (0, 0));
        assert_eq!(store.lock().pool.allocated, 0);
        assert_eq!(count.now(), (20, 20));
        // The sweeper had let go of the lock before it gave them back.
        // Twenty chunks are soon freed, but those of a full quota take a
        // while, and no request is to wait for that.
        assert_eq!(count.freed_under_the_lock(), 0);
        assert_eq!(gauges(metrics), (0, 0, 11));

        // The store is none the worse for it: a put makes the chunks that
        // it needs.
        let blob = pattern(CHUNK_DATA + 1, 2);
        store.put(&key(11), blob.clone(), limited(2), HOUR).unwrap();
        store.put(&key(12), pattern(1, 3), ONCE, HOUR).unwrap();
        assert_eq!(chunks(store), (3, 0));
        assert!(store.delete(&key(12)));
        // A sweep with an item left hands out nothing. The chunk that is
        // free is still there afterwards.
        assert!(store.lock().sweep().is_none());
        assert_eq!(chunks(store), (2, 1));

        // A sweep of an empty store hands the chunks out, for its caller to
        // drop when the lock is free again. For the store they are gone,
        // and not one of them has gone back to the allocator yet.
        assert!(store.take(&key(11)).unwrap().blob == blob);
        assert!(store.take(&key(11)).unwrap().blob == blob);
        let released = store.lock().sweep();
        assert_eq!(linked(released.as_deref()), 3);
        assert_eq!(chunks(store), (0, 0));
        assert_eq!(store.lock().pool.allocated, 0);
        assert_eq!(count.now(), (23, 20));
        drop(released);
        assert_eq!(count.now(), (23, 23));
        // And an empty store that has no chunks has none to hand out.
        assert!(store.lock().sweep().is_none());
        assert!(!sweeper.is_finished());
        WATCHED_LOCK.set(None);
    }

    /// A chunk goes back to the allocator in the sweeper's round over a
    /// store without an item, and nowhere else. A request can leave the
    /// store without an item as well: a last read, a delete, a put that
    /// drops every item there was because all of them had expired, an
    /// operation that finds the last item expired. None of them frees a
    /// chunk. It would do so under the lock, with every other request
    /// waiting for it.
    #[tokio::test(start_paused = true)]
    async fn a_request_that_leaves_the_store_without_an_item_frees_no_chunk() {
        let count = Count::start();
        // Three chunks. An item here takes all of them, or one.
        let (store, _) = isolated(3 * CHUNK_BYTES);
        let whole = |first| pattern(3 * CHUNK_DATA, first);

        // A last read.
        store.put(&key(1), whole(1), ONCE, HOUR).unwrap();
        assert!(store.take(&key(1)).unwrap().blob == whole(1));
        assert_eq!(chunks(&store), (0, 3));
        // A delete.
        store.put(&key(2), whole(2), ONCE, HOUR).unwrap();
        assert!(store.delete(&key(2)));
        assert_eq!(chunks(&store), (0, 3));

        // A put that finds no room. It drops the one item there is, which
        // has expired, and is stored in one of its chunks: the other two
        // wait.
        store.put(&key(3), whole(3), ONCE, seconds(10)).unwrap();
        tokio::time::advance(seconds(10)).await;
        store
            .put(&key(4), pattern(1, 4), ONCE, seconds(10))
            .unwrap();
        assert_eq!(chunks(&store), (1, 2));
        // A read that finds the last item expired.
        tokio::time::advance(seconds(10)).await;
        assert!(store.take(&key(4)).is_none());
        assert_eq!(chunks(&store), (0, 3));

        // All of that was done with the three chunks that the first put
        // made, and none was given back.
        assert_eq!(count.now(), (3, 0));

        // The sweeper's round is what takes them away, all three.
        let released = store.lock().sweep();
        assert_eq!(linked(released.as_deref()), 3);
        assert_eq!(chunks(&store), (0, 0));
        drop(released);
        assert_eq!(count.now(), (3, 3));
    }

    /// The buffer that a put brings is given back when the store has let go
    /// of its lock, whether the blob was stored or refused. To give back
    /// the buffer of a large upload takes a moment, and no other request is
    /// to wait for that.
    #[test]
    fn the_buffer_of_a_put_is_given_back_when_the_lock_is_free() {
        /// The buffer of an upload. When it is given back, it notes whether
        /// the lock of the store was held at that moment.
        struct Watched {
            bytes: Bytes,
            store: Arc<MemoryStore>,
            under_the_lock: Arc<Mutex<Vec<bool>>>,
        }

        impl AsRef<[u8]> for Watched {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl Drop for Watched {
            fn drop(&mut self) {
                let held = is_held(&self.store.inner);
                self.under_the_lock.lock().unwrap().push(held);
            }
        }

        let (store, _) = isolated(ROOMY);
        let store = Arc::new(store);
        let under_the_lock = Arc::new(Mutex::new(Vec::new()));
        let buffer = |first: u8| {
            Bytes::from_owner(Watched {
                bytes: pattern(5000, first),
                store: Arc::clone(&store),
                under_the_lock: Arc::clone(&under_the_lock),
            })
        };

        // A put that is stored, and one that is refused: its key is taken.
        store.put(&key(1), buffer(1), ONCE, HOUR).unwrap();
        let refused = store.put(&key(1), buffer(2), ONCE, HOUR);
        assert_eq!(refused, Err(StoreError::Conflict));
        assert_eq!(*under_the_lock.lock().unwrap(), [false, false]);
        // The store has its own copy of the first.
        assert!(store.take(&key(1)).unwrap().blob == pattern(5000, 1));
    }

    /// The chunks of a list are dropped in a loop, and not each from within
    /// the drop of the one before it: a list of 20,000 goes on a stack of
    /// 64 KiB, which a call for each chunk would overflow many times over.
    /// That is the list of a blob of 40 MB. The largest blob has 52,000
    /// chunks, and the free list of a store with the default quota 130,000.
    #[test]
    fn a_long_list_of_chunks_is_dropped_on_a_small_stack() {
        let mut list = None;
        for _ in 0..20_000 {
            list = Some(Box::new(Chunk {
                next: list,
                data: [0; CHUNK_DATA],
            }));
        }
        assert_eq!(linked(list.as_deref()), 20_000);
        // The thread is a new one, so what it has counted when it ends is
        // this list: every chunk of it went back to the allocator, and not
        // the first one alone.
        let freed = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                drop(list);
                CHUNKS_FREED.get()
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(freed, 20_000);
    }

    // ----- accounting -----

    /// SplitMix64: small, seeded, and the same sequence on every run.
    struct Random(u64);

    impl Random {
        /// A number below `bound`.
        fn below(&mut self, bound: u32) -> u32 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut mixed = self.0;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            mixed ^= mixed >> 31;
            u32::try_from(mixed % u64::from(bound)).unwrap()
        }
    }

    /// What the model knows of an item.
    struct Modelled {
        len: usize,
        /// The first byte of its blob, which is `pattern(len, first)`.
        first: u8,
        reads: u8,
        deadline: Instant,
        wall_deadline: SystemTime,
        /// It was past a deadline when a step began. If it is live after
        /// that, the wall clock has been set back in between.
        lapsed: bool,
    }

    /// What everything in the model is charged, taken together.
    fn charged(model: &HashMap<u32, Modelled>) -> u64 {
        model.values().map(|item| charge(item.len)).sum()
    }

    /// A long random walk through every operation and both clocks, checked
    /// two ways after each step: the store's accounting against what it
    /// actually holds, and each result against a model that is told nothing
    /// about how the store works. The model has no chunks, no counter and
    /// no bound, and it states the rule of the two deadlines in its own
    /// words. It knows the bytes of every blob, and every blob that the
    /// store hands out has to be those bytes.
    ///
    /// What it does share with the store is when an expired item is seen to
    /// be expired, and is gone for good from then on: when an operation
    /// names it, when a put needs room, and in a sweep. That cannot be left
    /// out, because an item that expired unseen is there again once the
    /// wall clock is set back.
    ///
    /// The walk is as long as it is because of the gauge: to read it after
    /// every step, every metric is rendered after every step, which takes
    /// far longer than the step.
    #[tokio::test(start_paused = true)]
    async fn the_byte_counter_never_drifts_and_every_result_matches_the_model() {
        // Twelve chunks, which is room for about six of the items below.
        // What the quota has beyond them is less than a chunk, and no room.
        const QUOTA: u64 = 12 * CHUNK_BYTES + 1_000;
        const KEYS: u32 = 12;
        const LONGEST_TTL_SECS: u32 = 90;
        // The lengths around the bounds of a chunk. Half of the blobs have
        // one of these, and the other half any length up to three chunks.
        const AT_THE_BOUNDS: [usize; 8] = [
            0,
            1,
            CHUNK_DATA - 1,
            CHUNK_DATA,
            CHUNK_DATA + 1,
            2 * CHUNK_DATA - 1,
            2 * CHUNK_DATA,
            3 * CHUNK_DATA + 17,
        ];
        let count = Count::start();
        let (store, metrics) = isolated(QUOTA);
        let mut random = Random(0x5EED);
        let mut model: HashMap<u32, Modelled> = HashMap::new();
        let mut seen: HashMap<&str, u32> = HashMap::new();
        let mut most_chunks = 0;
        // The most chunks that were in use at once since the store last
        // gave its chunks back to the allocator.
        let mut most_in_use = 0;

        for _ in 0..40_000 {
            let (now, wall) = (Instant::now(), wall_clock());
            // The lifetime that an item has left, if it has any.
            let left = |item: &Modelled| {
                if now >= item.deadline || wall >= item.wall_deadline {
                    return None;
                }
                let on_the_wall_clock = item.wall_deadline.duration_since(wall).unwrap();
                Some((item.deadline - now).min(on_the_wall_clock))
            };
            for item in model.values_mut() {
                item.lapsed |= left(item).is_none();
            }
            let number = random.below(KEYS);
            let outcome = match random.below(12) {
                0..=3 => {
                    let len = match random.below(16) {
                        at @ 0..8 => AT_THE_BOUNDS[usize::try_from(at).unwrap()],
                        _ => usize::try_from(random.below(6_048)).unwrap(),
                    };
                    let first = u8::try_from(random.below(251)).unwrap();
                    let reads = [1, 2, 3, 255][usize::try_from(random.below(4)).unwrap()];
                    let ttl = seconds(u64::from(1 + random.below(LONGEST_TTL_SECS)));
                    // A put sees the item under its key, and every item
                    // when it needs room.
                    if model.get(&number).is_some_and(|item| left(item).is_none()) {
                        model.remove(&number);
                    }
                    let conflict = model.contains_key(&number);
                    let room_needed = !conflict && charged(&model) + charge(len) > QUOTA;
                    if room_needed {
                        model.retain(|_, item| left(item).is_some());
                    }
                    let expected = if conflict {
                        Err(StoreError::Conflict)
                    } else if charged(&model) + charge(len) > QUOTA {
                        Err(StoreError::Full)
                    } else {
                        Ok(())
                    };
                    let result = store.put(
                        &key(number),
                        pattern(len, first),
                        Reads::from_byte(reads).unwrap(),
                        ttl,
                    );
                    assert_eq!(result, expected);
                    match result {
                        Ok(()) => {
                            let item = Modelled {
                                len,
                                first,
                                reads,
                                deadline: now + ttl,
                                wall_deadline: wall + ttl,
                                lapsed: false,
                            };
                            model.insert(number, item);
                            if room_needed {
                                "put into room that expired items held"
                            } else {
                                "put"
                            }
                        }
                        Err(StoreError::Conflict) => "put on a live key",
                        Err(_) => "put into a full store",
                    }
                }
                4..=6 => {
                    let expected = model.get(&number).and_then(|item| {
                        let reads_left = match item.reads {
                            1 => None,
                            255 => Some(255),
                            more => Some(more - 1),
                        };
                        Some((reads_left, left(item)?))
                    });
                    let taken = store.take(&key(number));
                    let found = taken
                        .as_ref()
                        .map(|taken| (taken.remaining.map(Reads::to_byte), taken.expires_in));
                    assert_eq!(found, expected);
                    let outcome = match model.get(&number) {
                        None => "take of nothing",
                        Some(item) if left(item).is_some() && item.lapsed => {
                            "take of what a wall clock set back gave back"
                        }
                        Some(item) if left(item).is_some() && item.reads == 1 => "last take",
                        Some(item) if left(item).is_some() => "take with reads left",
                        Some(item) if now < item.deadline => "take of what the wall clock ended",
                        Some(_) => "take of what the monotonic clock ended",
                    };
                    // The bytes that were put, all of them, and nothing
                    // that another item left in a chunk.
                    if let (Some(taken), Some(item)) = (taken, model.get(&number)) {
                        assert_eq!(taken.blob.len(), item.len, "after {outcome}");
                        let put = pattern(item.len, item.first);
                        assert!(taken.blob == put, "after {outcome}");
                    }
                    match expected {
                        Some((Some(reads_left), _)) => {
                            model.get_mut(&number).unwrap().reads = reads_left;
                        }
                        // Read for the last time, or seen to have expired.
                        _ => {
                            model.remove(&number);
                        }
                    }
                    outcome
                }
                7 => {
                    // Destroyed, or seen to have expired: gone either way.
                    let removed = model.remove(&number);
                    let expected = removed.is_some_and(|item| left(&item).is_some());
                    assert_eq!(store.delete(&key(number)), expected);
                    if expected {
                        "delete"
                    } else {
                        "delete of nothing"
                    }
                }
                8 => {
                    tokio::time::advance(seconds(u64::from(random.below(20)))).await;
                    "time passes"
                }
                9 => {
                    wall_clock_forward(seconds(u64::from(random.below(40))));
                    "the wall clock jumps forward"
                }
                10 => {
                    wall_clock_back(seconds(u64::from(random.below(40))));
                    "the wall clock is set back"
                }
                _ => {
                    // A sweep of a store that holds nothing takes its
                    // chunks away as well, and they are freed here.
                    let released = store.lock().sweep();
                    model.retain(|_, item| left(item).is_some());
                    match released {
                        Some(_) if model.is_empty() => "sweep that frees the chunks",
                        Some(_) => panic!("chunks were freed with an item in the store"),
                        None => "sweep",
                    }
                }
            };
            *seen.entry(outcome).or_default() += 1;

            // Every chunk that exists is held by an item or is free, the
            // counters say what is where, and no more exist than the quota
            // allows: `chunks` looks at all of that.
            let (in_use, free) = chunks(&store);
            most_chunks = most_chunks.max(in_use + free);
            // A chunk is made only when none is free, and chunks go back
            // to the allocator in the sweep that finds the store without
            // an item and in no other step. So the chunks that exist are
            // those of the fullest moment since the last such sweep.
            if outcome == "sweep that frees the chunks" {
                most_in_use = 0;
            }
            most_in_use = most_in_use.max(in_use);
            assert_eq!(in_use + free, most_in_use, "after {outcome}");
            // And they are the chunks that the pool has made and that have
            // not gone back to the allocator: no chunk that left the pool
            // is still about.
            let (made, freed) = count.now();
            assert_eq!(made - freed, in_use + free, "after {outcome}");
            // The store has in use what the model's items are charged, and
            // the gauge shows that.
            assert_eq!(in_use * CHUNK_BYTES, charged(&model), "after {outcome}");
            let gauge = sample(metrics, "memory_store_bytes");
            assert_eq!(gauge, in_use * CHUNK_BYTES, "after {outcome}");
            let inner = store.lock();
            // The bound never lies: nothing expires before it, on either clock.
            for item in inner.items.values() {
                let bounded = inner.next_expiry.is_some_and(|next| {
                    next.monotonic <= item.deadline.monotonic && next.wall <= item.deadline.wall
                });
                assert!(bounded, "after {outcome}");
            }
            // The store holds what the model holds, and nothing else.
            assert_eq!(inner.items.len(), model.len(), "after {outcome}");
            for number in model.keys() {
                assert!(inner.items.contains_key(&key(*number)), "after {outcome}");
            }
        }

        // The walk went everywhere, many times.
        for outcome in [
            "put",
            "put into room that expired items held",
            "put on a live key",
            "put into a full store",
            "take with reads left",
            "last take",
            "take of nothing",
            "take of what the wall clock ended",
            "take of what the monotonic clock ended",
            "take of what a wall clock set back gave back",
            "delete",
            "delete of nothing",
            "time passes",
            "the wall clock jumps forward",
            "the wall clock is set back",
            "sweep",
        ] {
            let times = seen.get(outcome).copied().unwrap_or(0);
            assert!(times >= 100, "{outcome}: {times} times");
        }
        // A sweep seldom finds the store without an item, with twelve keys
        // in use.
        let times = seen
            .get("sweep that frees the chunks")
            .copied()
            .unwrap_or(0);
        assert!(times >= 10, "sweep that frees the chunks: {times} times");
        assert!(sample(metrics, "memory_store_expired_total") >= 100);
        // It filled the store to its last chunk, and never beyond it.
        assert_eq!(most_chunks, 12);

        // Once everything has expired and been swept, nothing is charged
        // and no chunk is left: not in the store, and not anywhere else.
        tokio::time::advance(seconds(u64::from(LONGEST_TTL_SECS))).await;
        store.lock().sweep();
        assert_eq!(held(&store), (0, 0));
        assert_eq!(chunks(&store), (0, 0));
        let (made, freed) = count.now();
        assert_eq!(made, freed);
        assert_eq!(store.lock().next_expiry, None);
        let (bytes, items, _) = gauges(metrics);
        assert_eq!((bytes, items), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn the_metrics_follow_the_store() {
        // Six chunks. What the quota has beyond them is less than a chunk,
        // and the quota that is shown is what can be filled.
        let quota = 6 * CHUNK_BYTES;
        let (store, metrics) = isolated(quota + 100);
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), quota);
        assert_eq!(gauges(metrics), (0, 0, 0));

        // Each item is counted with the chunks that it takes: one, and two.
        store.put(&key(1), blob(100), limited(2), HOUR).unwrap();
        assert_eq!(gauges(metrics), (CHUNK_BYTES, 1, 0));
        let two_chunks = blob(CHUNK_DATA + 44);
        store.put(&key(2), two_chunks, ONCE, HOUR).unwrap();
        let both = 3 * CHUNK_BYTES;
        assert_eq!(gauges(metrics), (both, 2, 0));
        // A refused put changes nothing. This one is a single byte too long
        // for the three chunks that are left.
        assert_eq!(
            store.put(&key(3), blob(3 * CHUNK_DATA + 1), ONCE, HOUR),
            Err(StoreError::Full)
        );
        assert_eq!(
            store.put(&key(1), blob(1), ONCE, HOUR),
            Err(StoreError::Conflict)
        );
        assert_eq!(gauges(metrics), (both, 2, 0));
        // Nor does a read that leaves the item where it is.
        assert!(store.take(&key(1)).is_some());
        assert_eq!(gauges(metrics), (both, 2, 0));
        // A last read and a delete give the room back.
        assert!(store.take(&key(1)).is_some());
        assert_eq!(gauges(metrics), (2 * CHUNK_BYTES, 1, 0));
        assert!(store.delete(&key(2)));
        assert_eq!(gauges(metrics), (0, 0, 0));

        // An expired item stays charged until something drops it, and is
        // counted then, whatever that something is.
        for number in 4..=8 {
            store
                .put(&key(number), blob(10), ONCE, seconds(10))
                .unwrap();
        }
        tokio::time::advance(seconds(10)).await;
        assert_eq!(gauges(metrics), (5 * CHUNK_BYTES, 5, 0));
        // A take.
        assert!(store.take(&key(4)).is_none());
        assert_eq!(gauges(metrics), (4 * CHUNK_BYTES, 4, 1));
        // A delete.
        assert!(!store.delete(&key(5)));
        assert_eq!(gauges(metrics), (3 * CHUNK_BYTES, 3, 2));
        // A put under the same key.
        store.put(&key(6), blob(0), ONCE, seconds(10)).unwrap();
        assert_eq!(gauges(metrics), (3 * CHUNK_BYTES, 3, 3));
        // A put that fits leaves expired items alone: they are in nobody's way.
        store.put(&key(9), blob(0), ONCE, seconds(10)).unwrap();
        assert_eq!(gauges(metrics), (4 * CHUNK_BYTES, 4, 3));
        // A put that needs their room drops all of them, and only them.
        // This one then fills the quota to the chunk.
        store
            .put(&key(10), blob(4 * CHUNK_DATA), ONCE, seconds(5))
            .unwrap();
        assert_eq!(gauges(metrics), (quota, 3, 5));
        assert_eq!(held(&store), (quota, 3));

        // The sweeper: the item with five seconds goes, the others stay.
        tokio::time::advance(seconds(5)).await;
        store.lock().sweep();
        assert_eq!(gauges(metrics), (2 * CHUNK_BYTES, 2, 6));
        tokio::time::advance(seconds(5)).await;
        store.lock().sweep();
        assert_eq!(gauges(metrics), (0, 0, 8));
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), quota);
    }

    /// This goes through [`Store::run_maintenance`], which is what the
    /// service runs: for a memory store it has to be the sweeper.
    #[tokio::test(start_paused = true)]
    async fn the_sweeper_frees_the_quota_every_30_seconds_without_any_access() {
        let (memory, metrics) = isolated(ROOMY);
        let store = Arc::new(Store::Memory(memory));
        let sweeper = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.run_maintenance().await }
        });
        let Store::Memory(memory) = &*store else {
            panic!("the store was made as a memory store");
        };
        // The sweeper starts its first wait now, so it sweeps at 30 s, 60 s, ...
        tokio::task::yield_now().await;
        memory.put(&key(1), blob(100), ONCE, seconds(10)).unwrap();
        memory.put(&key(2), blob(200), ONCE, seconds(40)).unwrap();

        // Just before the first sweep the first item has been dead for
        // twenty seconds, and is still held and charged: nothing asked for it.
        tokio::time::sleep(Duration::from_millis(29_999)).await;
        assert_eq!(held(memory), (charge(100) + charge(200), 2));
        // Just after it, the item is gone and its charge with it.
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(held(memory), (charge(200), 1));
        assert_eq!(gauges(metrics), (charge(200), 1, 1));

        // The same again one interval later, for the item that expired since.
        tokio::time::sleep(Duration::from_millis(29_998)).await;
        assert_eq!(held(memory), (charge(200), 1));
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(held(memory), (0, 0));
        assert_eq!(gauges(metrics), (0, 0, 2));
        // Maintenance never ends by itself.
        assert!(!sweeper.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn a_store_with_nothing_expired_is_not_searched() {
        let (store, _) = isolated(u64::MAX);
        let (start, wall_start) = (Instant::now(), wall_clock());
        let bound = |store: &MemoryStore| store.lock().next_expiry;
        // That many seconds after the start, on each clock.
        let after = |monotonic, wall| {
            Some(Deadline {
                monotonic: start + seconds(monotonic),
                wall: wall_start + seconds(wall),
            })
        };
        assert_eq!(bound(&store), None);

        // The bound is the earliest deadline, in whatever order items arrive.
        store.put(&key(2), blob(1), ONCE, seconds(20)).unwrap();
        assert_eq!(bound(&store), after(20, 20));
        store.put(&key(1), blob(1), ONCE, seconds(10)).unwrap();
        store.put(&key(3), blob(1), ONCE, seconds(50)).unwrap();
        assert_eq!(bound(&store), after(10, 10));

        // A search that drops something leaves the bound exact again.
        tokio::time::advance(seconds(10)).await;
        store.lock().sweep();
        assert_eq!(held(&store).1, 2);
        assert_eq!(bound(&store), after(20, 20));

        // Taking out the item that set the bound leaves the bound early.
        assert!(store.delete(&key(2)));
        assert_eq!(bound(&store), after(20, 20));
        // Before the bound nothing is searched. A search would have found
        // the one item that is left and moved the bound to its deadline.
        tokio::time::advance(seconds(9)).await;
        store.lock().sweep();
        assert_eq!(bound(&store), after(20, 20));
        // At the bound there is one search. It finds nothing to drop, and
        // the bound is exact again.
        tokio::time::advance(seconds(1)).await;
        store.lock().sweep();
        assert_eq!(held(&store).1, 1);
        assert_eq!(bound(&store), after(50, 50));

        // The same on the wall clock, which has stood still while the
        // monotonic clock went on by twenty seconds. Once it has jumped, an
        // item's two deadlines are no longer equally far from the start.
        wall_clock_forward(seconds(25));
        store.put(&key(4), blob(1), ONCE, seconds(15)).unwrap();
        assert_eq!(bound(&store), after(35, 40));
        // Nor do the two halves of the bound have to belong to one item:
        // with the wall clock set back, the next item is the earliest on
        // that clock and on that clock only.
        wall_clock_back(seconds(10));
        store.put(&key(5), blob(1), ONCE, seconds(22)).unwrap();
        assert_eq!(bound(&store), after(35, 37));

        // Taking that item out leaves the wall half of the bound early, and
        // a jump that stops short of it is followed by no search.
        assert!(store.delete(&key(5)));
        wall_clock_forward(seconds(21));
        store.lock().sweep();
        assert_eq!(bound(&store), after(35, 37));
        // A jump that reaches it is followed by one, which finds nothing.
        wall_clock_forward(seconds(1));
        store.lock().sweep();
        assert_eq!(held(&store).1, 2);
        assert_eq!(bound(&store), after(35, 40));
        // And one that reaches a deadline by a search that drops the item.
        wall_clock_forward(seconds(3));
        store.lock().sweep();
        assert_eq!(held(&store).1, 1);
        assert_eq!(bound(&store), after(50, 50));

        // The last item goes at its deadline, and an empty store has no bound.
        tokio::time::advance(seconds(30)).await;
        store.lock().sweep();
        assert_eq!(held(&store), (0, 0));
        assert_eq!(bound(&store), None);
    }

    /// `MEMORY_INDEX_BYTES_PER_ITEM` was worked out for an index whose
    /// entries have this size: the arithmetic is at the constant. With a
    /// larger key, or with one more field in [`Item`], the nodes of the
    /// index would be larger than the memory ceiling counts them. Whoever
    /// makes this fail has to do the arithmetic again, there and here.
    #[test]
    fn an_entry_of_the_index_is_no_larger_than_the_ceiling_was_worked_out_for() {
        const KEY: usize = 32;
        const ITEM: usize = 48;
        let (key, item) = (size_of::<StoreKey>(), size_of::<Item>());
        assert!(key <= KEY, "a key is {key} bytes");
        assert!(item <= ITEM, "an item is {item} bytes");

        // The arithmetic once more, so that the constant cannot be lowered
        // past it either. A leaf has the address of its parent, eleven keys
        // and eleven items, and two small numbers, in a multiple of eight
        // bytes. An inner node has the addresses of twelve children as well.
        let leaf = (8 + 11 * (KEY + ITEM) + 4_usize).next_multiple_of(8);
        let inner = leaf + 12 * 8;
        assert_eq!((leaf, inner), (896, 992));
        // A node for every five items, none larger than an inner one, and
        // a quarter more for the allocator.
        let worst_case = u64::try_from((inner * 5).div_ceil(5 * 4)).unwrap();
        assert_eq!(worst_case, 248);
        assert!(worst_case <= MEMORY_INDEX_BYTES_PER_ITEM);
    }

    /// `new` is what `main` calls, so the store it builds has to report to
    /// the metrics that `/metrics` serves. Every other test here gives its
    /// store metrics of its own and pins what the store does with them. This
    /// one pins which metrics `new` hands over, and it does so by identity:
    /// the values of the process-wide gauges belong to whichever test wrote
    /// them last.
    #[test]
    fn a_store_built_with_new_reports_to_the_process_wide_metrics() {
        let store = MemoryStore::new(123_456);
        assert!(std::ptr::eq(store.lock().metrics, telemetry::metrics()));
        // And the quota was declared there. Only a store built with `new`
        // does that, and only then does the exposition carry these series.
        let exposition = telemetry::metrics().render();
        assert!(exposition.contains("\nsecrets_transfer_memory_store_quota_bytes "));
    }

    /// Nothing in the store makes a counter drift, so the test does: it
    /// lowers the count of the chunks in use behind the store's back, as a
    /// bug in the accounting would. Taking back a chunk that the counter
    /// does not cover is then a panic. Stopping at zero instead would let
    /// the store carry on, in silence, with a quota it no longer enforces.
    #[tokio::test(start_paused = true)]
    async fn a_chunk_counter_that_has_drifted_is_a_panic_and_not_a_clamp() {
        let (store, _) = isolated(ROOMY);
        store.put(&key(1), blob(100), ONCE, HOUR).unwrap();
        store.put(&key(2), blob(100), ONCE, seconds(10)).unwrap();
        // The chunks that are counted as in use, and the items.
        let state = |store: &MemoryStore| {
            let inner = store.lock();
            (inner.pool.used, inner.items.len())
        };
        store.lock().pool.used = 0;

        // A last read. The item has left the index by then and is handed to
        // nobody, and the counter is where it was.
        let read_it = std::panic::catch_unwind(|| store.take(&key(1)));
        assert!(read_it.is_err());
        assert_eq!(state(&store), (0, 1));

        // The same when an item is dropped because it expired.
        tokio::time::advance(seconds(10)).await;
        let swept = std::panic::catch_unwind(|| store.lock().sweep());
        assert!(swept.is_err());
        assert_eq!(state(&store), (0, 0));
    }

    #[test]
    fn a_panic_under_the_lock_does_not_stop_the_store() {
        let (store, _) = isolated(ROOMY);
        let store = Arc::new(store);
        store.put(&key(1), blob(10), ONCE, HOUR).unwrap();

        let panicking = Arc::clone(&store);
        let panicked = std::thread::spawn(move || {
            let _held = panicking.lock();
            panic!("a panic while the store is locked");
        })
        .join();
        assert!(panicked.is_err());
        assert!(store.inner.is_poisoned());

        assert_eq!(store.take(&key(1)).unwrap().blob, blob(10));
        store.put(&key(2), blob(20), ONCE, HOUR).unwrap();
        assert_eq!(store.live_items(), 1);
        assert!(store.delete(&key(2)));
        assert_eq!(held(&store), (0, 0));
    }
}
