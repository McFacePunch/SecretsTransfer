//! The memory backend: one map behind one lock, bounded by a byte quota.
//!
//! Everything here is lost when the process ends. Nothing live is ever
//! evicted: when the quota is spent a put is refused, so a stored secret
//! leaves only by being read, destroyed or expiring.
//!
//! Two things to know:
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
//! - The quota is there to bound the memory that the store takes, and not
//!   only the bytes of the blobs. So every item is charged its length plus
//!   [`MEMORY_ITEM_OVERHEAD`], which covers what the smallest item can cost
//!   at the worst moment: while the map's table grows, the old table and the
//!   new one exist side by side. The arithmetic is at the constant. It
//!   counts on a table that was sized for the items it holds. A map keeps
//!   its table when its items go, so the store gives the table back itself,
//!   as soon as fewer than two thirds of the items it was sized for are
//!   left. Otherwise the table of a flood of small items that have all been
//!   destroyed would stand next to the large blobs that their share of the
//!   quota is spent on next.
//!
//!   One thing is beyond any charge: an allocator hands out more than it is
//!   asked for. The size classes of musl's allocator, which the released
//!   binary uses, are a quarter apart at the most, and a blob below 128 KiB
//!   takes the smallest class that holds it. So a store can take up to five
//!   quarters of its quota. A store full of 26 KiB blobs was measured at
//!   1.21 times its quota, and one full of 13 KiB blobs at 1.22 while its
//!   table grew. Five quarters is therefore what
//!   `Config::worst_case_memory_bytes` counts the quota as: the memory
//!   ceiling that an operator is shown has it in.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use tokio::time::Instant;

use super::{StoreError, Taken};
use crate::{
    config::MEMORY_ITEM_OVERHEAD,
    telemetry::{self, Metrics, StoreErrorKind, StoreOp},
    types::{Consumed, Reads, StoreKey},
};

/// How often expired items are dropped without anyone asking for them.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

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

struct Item {
    /// The buffer that was put, never a copy of it.
    blob: Bytes,
    /// The read counter as the one byte every backend stores. All of them
    /// hand that byte to [`Reads::consume`], so the rule for what a reveal
    /// does to a counter exists exactly once.
    reads: u8,
    deadline: Deadline,
    /// What this item holds of the quota: its length and the overhead.
    charge: u64,
}

impl Item {
    /// From the first of its two deadlines on, an item is gone for every
    /// operation.
    fn is_live(&self, now: Now) -> bool {
        !self.deadline.has_passed(now)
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
struct Inner {
    items: HashMap<StoreKey, Item>,
    /// The sum of the charges of everything in `items`, expired or not: an
    /// expired item holds its memory until it is dropped. Never above `quota`.
    used: u64,
    quota: u64,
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
    /// The most items that `items` has held since its table was last made
    /// to fit: what the table is sized for. See [`Inner::removed`].
    sized_for: usize,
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
        self.metrics.memory_store_usage(self.used, items);
    }

    /// What `used` becomes with `charge` more, if the quota allows it.
    fn used_with(&self, charge: u64) -> Option<u64> {
        self.used
            .checked_add(charge)
            .filter(|used| *used <= self.quota)
    }

    /// Takes one item out and gives its charge back to the quota.
    fn remove(&mut self, key: &StoreKey) -> Option<Item> {
        let item = self.items.remove(key)?;
        // The charge was added when the item went in, so the counter covers
        // it. A counter that does not has drifted, and the quota is then no
        // longer what is enforced. A subtraction that stops at zero would
        // let that pass in silence. This one is checked, in release builds
        // too (`overflow-checks` in Cargo.toml): it panics, which is logged
        // with this place, and it leaves the counter where it was.
        self.used -= item.charge;
        self.removed();
        self.publish();
        Some(item)
    }

    /// Makes the table fit the items that are left.
    fn fit(&mut self) {
        self.items.shrink_to_fit();
        self.sized_for = self.items.len();
    }

    /// Called whenever items have left the map. A map keeps its table when
    /// its items go, and the charge of an item pays for its own share of a
    /// table and no more (see the module documentation). So the table is
    /// given back once fewer than two thirds of the items it was sized for
    /// are left.
    ///
    /// Two thirds, because that keeps a table within what the charge was
    /// worked out for, which is 48/7 buckets for each item. A table of N
    /// buckets has held at least 7N/32 items: that is the fewest with which
    /// a map takes a table of that size. So it has at most 32/7 buckets for
    /// each of the items it was sized for, and half as many again for each
    /// of two thirds of them.
    ///
    /// Fitting a table means moving every item that is left, and those are
    /// fewer than twice as many as have gone since it was sized. So the
    /// work comes to a constant for each removal, however the removals
    /// arrive. The map's own `capacity` cannot stand in for the count kept
    /// here: the slots of removed items lower it.
    fn removed(&mut self) {
        let left = self.items.len();
        if left.saturating_mul(3) < self.sized_for.saturating_mul(2) {
            self.fit();
        }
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
        let Self { items, used, .. } = self;
        let mut dropped = 0_u64;
        let mut next_expiry = None;
        items.retain(|_, item| {
            let live = item.is_live(now);
            if live {
                next_expiry = earlier(next_expiry, item.deadline);
            } else {
                // Checked, for the reason given in `remove`.
                *used -= item.charge;
                dropped += 1;
            }
            live
        });
        self.next_expiry = next_expiry;
        self.removed();
        self.metrics.memory_store_expired(dropped);
        self.publish();
    }

    fn put(
        &mut self,
        key: &StoreKey,
        blob: Bytes,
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
        // Saturating: a charge can only ever be counted too high, never too low.
        let charge = u64::try_from(blob.len())
            .unwrap_or(u64::MAX)
            .saturating_add(MEMORY_ITEM_OVERHEAD);
        if self.used_with(charge).is_none() {
            // Expired items are in nobody's way until their room is needed.
            self.drop_expired(now);
        }
        // Whatever is stored now is live, and a live item is never evicted.
        let Some(used) = self.used_with(charge) else {
            return Err(StoreError::Full);
        };
        let item = Item {
            blob,
            reads: reads.to_byte(),
            deadline,
            charge,
        };
        self.items.insert(*key, item);
        // Raised only once the item is in, and nothing between the two can
        // fail. The other way round, an insert that panicked would leave
        // bytes charged for an item that is not there.
        self.used = used;
        self.sized_for = self.sized_for.max(self.items.len());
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
                    blob: item.blob.clone(),
                    remaining: Some(left),
                    expires_in,
                }))
            }
            Consumed::Last => Ok(self.remove(key).map(|item| Taken {
                blob: item.blob,
                remaining: None,
                expires_in,
            })),
            Consumed::Invalid => {
                self.remove(key);
                Err(Corrupt)
            }
        }
    }

    fn delete(&mut self, key: &StoreKey) -> bool {
        let now = self.now();
        self.live(key, now).is_some() && self.remove(key).is_some()
    }

    /// One round of the sweeper.
    fn sweep(&mut self) {
        self.drop_expired(self.now());
        // Whatever the removals since the last round have left of a table
        // that is larger than it has to be goes now. This does nothing
        // unless a table of half the size is enough.
        self.fit();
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
    /// An empty store that holds at most `quota_bytes`, where each item
    /// counts as its length plus [`MEMORY_ITEM_OVERHEAD`]. Nothing is
    /// started here: the sweeper runs in
    /// [`Store::run_maintenance`](super::Store::run_maintenance).
    pub fn new(quota_bytes: u64) -> Self {
        Self::with(quota_bytes, telemetry::metrics(), SystemTime::now)
    }

    /// [`MemoryStore::new`] with its two fixed choices left open: the metrics
    /// that the store reports to and the wall clock that it reads.
    fn with(quota_bytes: u64, metrics: &'static Metrics, wall_clock: fn() -> SystemTime) -> Self {
        metrics.memory_store_quota(quota_bytes);
        Self {
            inner: Mutex::new(Inner {
                items: HashMap::new(),
                used: 0,
                quota: quota_bytes,
                next_expiry: None,
                sized_for: 0,
                wall_clock,
                metrics,
            }),
        }
    }

    /// Every method of [`Inner`] leaves the map and its byte counter
    /// consistent at each step, so the state behind a poisoned lock is as
    /// valid as any other. One panic must not turn every later request into
    /// another one.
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
        self.lock().put(key, blob, reads, ttl)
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
    /// item that nobody asks for again would otherwise keep its memory, and
    /// its share of the quota, until a put ran out of room.
    pub(super) async fn sweep_forever(&self) {
        loop {
            tokio::time::sleep(SWEEP_INTERVAL).await;
            self.lock().sweep();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, sync::Arc};

    use super::*;
    use crate::{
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

    /// What an item of `len` bytes has to cost, worked out apart from the store.
    fn charge(len: usize) -> u64 {
        u64::try_from(len).unwrap() + MEMORY_ITEM_OVERHEAD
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
        (inner.used, inner.items.len())
    }

    /// The lifetime that a read finds left. The items it is asked about
    /// allow any number of reads.
    fn left(store: &MemoryStore, key: &StoreKey) -> Duration {
        store.take(key).unwrap().expires_in
    }

    /// The log lines written on this thread while `events` runs, from any
    /// target and at any level.
    fn logged(events: impl FnOnce()) -> Vec<serde_json::Value> {
        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let logger = telemetry::capture(move || writer.clone(), u32::MAX);
        tracing::subscriber::with_default(logger, events);
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn a_counter_of_zero_destroys_the_item_and_reports_it_missing() {
        let (store, metrics) = isolated(ROOMY);
        let secret = blob(100);
        store
            .put(&key(1), secret.clone(), limited(3), HOUR)
            .unwrap();
        store.put(&key(2), blob(50), ONCE, HOUR).unwrap();
        // No code writes this byte: it stands for a bug or a flipped bit.
        store.lock().items.get_mut(&key(1)).unwrap().reads = 0;

        // This is the one line a store ever writes, and it is written once.
        let lines = logged(|| assert!(store.take(&key(1)).is_none()));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "take");
        assert_eq!(lines[0]["kind"], "corrupt");
        // And it names the item, by the tag that the rest of its life has.
        assert_eq!(lines[0]["item"], key(1).item_tag().to_string());

        // Destroyed, not kept for a later read: the buffer is released and
        // its charge returned. It did not expire, so it is not counted as that.
        assert!(secret.is_unique());
        assert_eq!(held(&store), (charge(50), 1));
        assert_eq!(gauges(metrics), (charge(50), 1, 0));
        // From here on it is missing like any other item, which is no news.
        let lines = logged(|| {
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
        let blobs = [blob(10), blob(10), blob(10), blob(10)];
        for (number, blob) in (1..).zip(&blobs) {
            store
                .put(&key(number), blob.clone(), Reads::Unlimited, seconds(300))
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
        for released in &blobs[..3] {
            assert!(released.is_unique());
        }
        assert!(!blobs[3].is_unique());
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
        let (long, short) = (blob(100), blob(100));
        let full = Err(StoreError::Full);
        // The item that lasts longer goes in first: the bound on the next
        // expiry has to move to the earlier wall deadline of the second.
        store.put(&key(1), long.clone(), ONCE, HOUR).unwrap();
        store
            .put(&key(2), short.clone(), ONCE, seconds(300))
            .unwrap();
        assert_eq!(store.put(&key(3), blob(100), ONCE, HOUR), full);

        // A jump that stops short of the deadline makes no room.
        wall_clock_forward(seconds(300) - MILLISECOND);
        assert_eq!(store.put(&key(3), blob(100), ONCE, HOUR), full);
        assert_eq!(gauges(metrics), (2 * charge(100), 2, 0));

        // One that reaches it does, and the very next put gets in.
        wall_clock_forward(MILLISECOND);
        store.put(&key(3), blob(100), ONCE, HOUR).unwrap();
        assert!(short.is_unique());
        assert_eq!(gauges(metrics), (2 * charge(100), 2, 1));

        // The item that is still live was never a candidate.
        assert!(!long.is_unique());
        assert_eq!(store.put(&key(4), blob(100), ONCE, HOUR), full);
        assert_eq!(store.take(&key(1)).unwrap().blob, long);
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

        let secret = blob(10);
        for ttl in [ttl, Duration::MAX] {
            assert_eq!(
                store.put(&key(1), secret.clone(), ONCE, ttl),
                Err(StoreError::Unavailable(StoreErrorKind::Internal))
            );
        }
        // Nothing was stored and nothing was charged.
        assert!(secret.is_unique());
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
        let expires_in = async |key: &StoreKey| store.take(key).await.unwrap().unwrap().expires_in;
        for (number, ttl) in (1..).zip([Duration::ZERO, Duration::from_nanos(999_999)]) {
            let key = key(number);
            store
                .put(&key, blob(10), Reads::Unlimited, ttl)
                .await
                .unwrap();
            assert_eq!(expires_in(&key).await, MILLISECOND);

            tokio::time::advance(MILLISECOND - Duration::from_nanos(1)).await;
            assert_eq!(expires_in(&key).await, Duration::from_nanos(1));
            tokio::time::advance(Duration::from_nanos(1)).await;
            assert!(store.take(&key).await.unwrap().is_none());
            assert!(!store.delete(&key).await.unwrap());
        }

        // A millisecond or more is taken as it is.
        for (number, ttl) in (3..).zip([MILLISECOND, Duration::from_nanos(1_000_001), seconds(1)]) {
            let key = key(number);
            store
                .put(&key, blob(10), Reads::Unlimited, ttl)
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
        store.put(&key(1), blob(10), ONCE, HOUR).await.unwrap();
        assert_eq!(
            store.put(&key(2), blob(10), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        assert!(store.is_up());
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
    /// about how the store works. The model has no byte counter and no
    /// bound, and it states the rule of the two deadlines in its own words.
    ///
    /// What it does share with the store is when an expired item is seen to
    /// be expired, and is gone for good from then on: when an operation
    /// names it, when a put needs room, and in a sweep. That cannot be left
    /// out, because an item that expired unseen is there again once the
    /// wall clock is set back.
    #[tokio::test(start_paused = true)]
    async fn the_byte_counter_never_drifts_and_every_result_matches_the_model() {
        // Room for about six of the items below, whatever the overhead is.
        const QUOTA: u64 = 6 * MEMORY_ITEM_OVERHEAD + 2_400;
        const KEYS: u32 = 12;
        const LONGEST_TTL_SECS: u32 = 90;
        let (store, metrics) = isolated(QUOTA);
        let mut random = Random(0x5EED);
        let mut model: HashMap<u32, Modelled> = HashMap::new();
        let mut seen: HashMap<&str, u32> = HashMap::new();

        for _ in 0..80_000 {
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
                    let len = usize::try_from(random.below(700)).unwrap();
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
                        blob(len),
                        Reads::from_byte(reads).unwrap(),
                        ttl,
                    );
                    assert_eq!(result, expected);
                    match result {
                        Ok(()) => {
                            let item = Modelled {
                                len,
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
                        Some((item.len, reads_left, left(item)?))
                    });
                    let taken = store.take(&key(number)).map(|taken| {
                        (
                            taken.blob.len(),
                            taken.remaining.map(Reads::to_byte),
                            taken.expires_in,
                        )
                    });
                    assert_eq!(taken, expected);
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
                    match expected {
                        Some((_, Some(reads_left), _)) => {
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
                    store.lock().sweep();
                    model.retain(|_, item| left(item).is_some());
                    "sweep"
                }
            };
            *seen.entry(outcome).or_default() += 1;

            let inner = store.lock();
            let in_the_map: u64 = inner
                .items
                .values()
                .map(|item| charge(item.blob.len()))
                .sum();
            assert_eq!(inner.used, in_the_map, "after {outcome}");
            assert!(inner.used <= QUOTA, "after {outcome}");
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
        assert!(sample(metrics, "memory_store_expired_total") >= 100);

        // Once everything has expired and been swept, nothing is charged.
        tokio::time::advance(seconds(u64::from(LONGEST_TTL_SECS))).await;
        store.lock().sweep();
        assert_eq!(held(&store), (0, 0));
        assert_eq!(store.lock().next_expiry, None);
        let (bytes, items, _) = gauges(metrics);
        assert_eq!((bytes, items), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn the_metrics_follow_the_store() {
        // Room for six empty items, to the byte.
        let quota = 6 * charge(0);
        let (store, metrics) = isolated(quota);
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), quota);
        assert_eq!(gauges(metrics), (0, 0, 0));

        // Each item is counted with its overhead.
        store.put(&key(1), blob(100), limited(2), HOUR).unwrap();
        assert_eq!(gauges(metrics), (charge(100), 1, 0));
        store.put(&key(2), blob(44), ONCE, HOUR).unwrap();
        let both = charge(100) + charge(44);
        assert_eq!(gauges(metrics), (both, 2, 0));
        // A refused put changes nothing. This one is a single byte too long.
        let too_long = usize::try_from(quota - both - charge(0)).unwrap() + 1;
        assert_eq!(
            store.put(&key(3), blob(too_long), ONCE, HOUR),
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
        assert_eq!(gauges(metrics), (charge(44), 1, 0));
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
        assert_eq!(gauges(metrics), (5 * charge(10), 5, 0));
        // A take.
        assert!(store.take(&key(4)).is_none());
        assert_eq!(gauges(metrics), (4 * charge(10), 4, 1));
        // A delete.
        assert!(!store.delete(&key(5)));
        assert_eq!(gauges(metrics), (3 * charge(10), 3, 2));
        // A put under the same key.
        store.put(&key(6), blob(0), ONCE, seconds(10)).unwrap();
        assert_eq!(gauges(metrics), (2 * charge(10) + charge(0), 3, 3));
        // A put that fits leaves expired items alone: they are in nobody's way.
        store.put(&key(9), blob(0), ONCE, seconds(10)).unwrap();
        assert_eq!(gauges(metrics), (2 * charge(10) + 2 * charge(0), 4, 3));
        // A put that needs their room drops all of them, and only them.
        // This one then fills the quota to the byte.
        let the_rest = usize::try_from(quota - 3 * charge(0)).unwrap();
        store
            .put(&key(10), blob(the_rest), ONCE, seconds(5))
            .unwrap();
        assert_eq!(gauges(metrics), (quota, 3, 5));
        assert_eq!(held(&store), (quota, 3));

        // The sweeper: the item with five seconds goes, the others stay.
        tokio::time::advance(seconds(5)).await;
        store.lock().sweep();
        assert_eq!(gauges(metrics), (2 * charge(0), 2, 6));
        tokio::time::advance(seconds(5)).await;
        store.lock().sweep();
        assert_eq!(gauges(metrics), (0, 0, 8));
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), quota);
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_frees_the_quota_every_30_seconds_without_any_access() {
        let (store, metrics) = isolated(ROOMY);
        let store = Arc::new(store);
        let sweeper = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.sweep_forever().await }
        });
        // The sweeper starts its first wait now, so it sweeps at 30 s, 60 s, ...
        tokio::task::yield_now().await;
        store.put(&key(1), blob(100), ONCE, seconds(10)).unwrap();
        store.put(&key(2), blob(200), ONCE, seconds(40)).unwrap();

        // Just before the first sweep the first item has been dead for
        // twenty seconds, and is still held and charged: nothing asked for it.
        tokio::time::sleep(Duration::from_millis(29_999)).await;
        assert_eq!(held(&store), (charge(100) + charge(200), 2));
        // Just after it, the item is gone and its charge with it.
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(held(&store), (charge(200), 1));
        assert_eq!(gauges(metrics), (charge(200), 1, 1));

        // The same again one interval later, for the item that expired since.
        tokio::time::sleep(Duration::from_millis(29_998)).await;
        assert_eq!(held(&store), (charge(200), 1));
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(held(&store), (0, 0));
        assert_eq!(gauges(metrics), (0, 0, 2));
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

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_gives_back_the_table_of_a_flood_that_is_gone() {
        let (store, _) = isolated(u64::MAX);
        for number in 0..1_000 {
            let ttl = if number < 100 { HOUR } else { seconds(10) };
            store.put(&key(number), blob(0), ONCE, ttl).unwrap();
        }
        let capacity = |store: &MemoryStore| store.lock().items.capacity();
        assert!(capacity(&store) >= 1_000);

        // The flood expires. What stays gets a table of its own size.
        tokio::time::advance(seconds(10)).await;
        store.lock().sweep();
        assert_eq!(held(&store), (100 * charge(0), 100));
        assert!(capacity(&store) < 200, "{}", capacity(&store));
        for number in 0..100 {
            assert!(store.take(&key(number)).is_some());
        }

        // An empty store holds no table at all.
        store.lock().sweep();
        assert_eq!(capacity(&store), 0);
    }

    /// The sweeper comes round every thirty seconds, and the quota that a
    /// destroyed item gives back can be spent again at once. So the table
    /// of items that have gone is not left for the sweeper: no sweep runs
    /// in this test.
    #[tokio::test(start_paused = true)]
    async fn a_table_is_given_back_as_soon_as_most_of_its_items_have_gone() {
        let (store, _) = isolated(u64::MAX);
        let capacity = |store: &MemoryStore| store.lock().items.capacity();
        let sized_for = |store: &MemoryStore| store.lock().sized_for;
        for number in 0..1_000 {
            store.put(&key(number), blob(0), ONCE, HOUR).unwrap();
        }
        assert!(capacity(&store) >= 1_000);
        assert_eq!(sized_for(&store), 1_000);

        // A third of the items go, by a delete and by a last read in turn.
        // The table stays: fitting it at every removal would be work without
        // end. (A table that had been fitted to what is left would have room
        // for fewer than a thousand.)
        for number in 0..333 {
            if number % 2 == 0 {
                assert!(store.delete(&key(number)));
            } else {
                assert!(store.take(&key(number)).is_some());
            }
        }
        assert_eq!(held(&store).1, 667);
        assert!(capacity(&store) >= 1_000, "{}", capacity(&store));
        assert_eq!(sized_for(&store), 1_000);
        // One more, and fewer than two thirds are left: the table is made
        // to fit them.
        assert!(store.delete(&key(333)));
        assert_eq!(held(&store).1, 666);
        assert!(capacity(&store) < 1_000, "{}", capacity(&store));
        assert_eq!(sized_for(&store), 666);
        let fitted = capacity(&store);

        // From there it grows with its items again, and what it is sized
        // for is the most that it has held since.
        for number in 0..234 {
            store.put(&key(number), blob(0), ONCE, HOUR).unwrap();
        }
        assert_eq!(sized_for(&store), 900);
        for number in (0..234).chain(334..400) {
            assert!(store.delete(&key(number)));
        }
        assert_eq!((held(&store).1, sized_for(&store)), (600, 900));
        assert!(store.delete(&key(400)));
        assert_eq!((held(&store).1, sized_for(&store)), (599, 599));
        assert!(capacity(&store) <= fitted);

        // Every item destroyed: no table at all is left, and nothing was
        // lost on the way.
        for number in 401..1_000 {
            assert!(store.delete(&key(number)));
        }
        assert_eq!(held(&store), (0, 0));
        assert_eq!(capacity(&store), 0);
        assert_eq!(sized_for(&store), 0);
    }

    /// The same when the items go because they expired: together, dropped by
    /// the put that needs their room, or one at a time, as they are asked for.
    #[tokio::test(start_paused = true)]
    async fn a_table_is_given_back_when_its_items_expire_and_are_dropped() {
        // Room for a thousand of the smallest items, to the byte.
        let (store, metrics) = isolated(1_000 * charge(0));
        let capacity = |store: &MemoryStore| store.lock().items.capacity();
        for number in 0..1_000 {
            store.put(&key(number), blob(0), ONCE, seconds(10)).unwrap();
        }
        assert!(capacity(&store) >= 1_000);

        // They expire, and one blob takes the room of all of them. The put
        // drops them, and the table that held them goes with them.
        tokio::time::advance(seconds(10)).await;
        let large = usize::try_from(999 * charge(0)).unwrap();
        store.put(&key(1_000), blob(large), ONCE, HOUR).unwrap();
        assert_eq!(gauges(metrics), (1_000 * charge(0), 1, 1_000));
        assert!(capacity(&store) < 8, "{}", capacity(&store));
        assert_eq!(store.lock().sized_for, 1);
        assert_eq!(store.take(&key(1_000)).unwrap().blob.len(), large);
        assert_eq!(capacity(&store), 0);

        // Expired items that are dropped one by one, each by the read that
        // finds it.
        for number in 0..100 {
            store.put(&key(number), blob(0), ONCE, seconds(10)).unwrap();
        }
        tokio::time::advance(seconds(10)).await;
        for number in 0..100 {
            assert!(store.take(&key(number)).is_none());
        }
        assert_eq!(held(&store), (0, 0));
        assert_eq!(capacity(&store), 0);
    }

    /// [`MEMORY_ITEM_OVERHEAD`] was worked out for a map whose buckets have
    /// this size: the arithmetic is at the constant. With a larger key, or
    /// with one more field in [`Item`], a store full of the smallest items
    /// would take more memory than its quota says. Whoever makes this fail
    /// has to do the arithmetic again, there and here.
    #[test]
    fn a_map_bucket_is_no_larger_than_the_overhead_was_worked_out_for() {
        const BUCKET: usize = 112;
        let bucket = size_of::<(StoreKey, Item)>();
        assert!(bucket <= BUCKET, "a bucket is {bucket} bytes");

        // The arithmetic once more, so that the constant cannot be lowered
        // past it either: 48/7 buckets with a control byte each, what a
        // 29-byte blob takes beyond its length, and a shared header.
        let table_share = ((BUCKET + 1) * 48).div_ceil(7);
        let worst_case = u64::try_from(table_share + 24 + 53).unwrap();
        assert_eq!(worst_case, 852);
        assert!(worst_case <= MEMORY_ITEM_OVERHEAD);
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

    /// Nothing in the store makes the counter drift, so the test does: it
    /// lowers the counter behind the store's back, as a bug in the accounting
    /// would. Giving back a charge that the counter does not cover is then a
    /// panic. Stopping at zero instead would let the store carry on, in
    /// silence, with a quota it no longer enforces.
    #[tokio::test(start_paused = true)]
    async fn a_byte_counter_that_has_drifted_is_a_panic_and_not_a_clamp() {
        let (store, _) = isolated(ROOMY);
        let (read, expired) = (blob(100), blob(100));
        store.put(&key(1), read.clone(), ONCE, HOUR).unwrap();
        store
            .put(&key(2), expired.clone(), ONCE, seconds(10))
            .unwrap();
        let drifted = charge(100) - 1;
        store.lock().used = drifted;

        // A last read. The item has left the map by then and is handed to
        // nobody, and the counter is where it was.
        let read_it = std::panic::catch_unwind(|| store.take(&key(1)));
        assert!(read_it.is_err());
        assert!(read.is_unique());
        assert_eq!(held(&store), (drifted, 1));

        // The same when an item is dropped because it expired. This one is
        // still in the map: the sweep did not get as far as taking it out.
        tokio::time::advance(seconds(10)).await;
        let swept = std::panic::catch_unwind(|| store.lock().sweep());
        assert!(swept.is_err());
        assert!(!expired.is_unique());
        assert_eq!(held(&store), (drifted, 1));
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
