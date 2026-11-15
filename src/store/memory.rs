//! The memory backend: one map behind one lock, bounded by a byte quota.
//!
//! Everything here is lost when the process ends. Nothing live is ever
//! evicted: when the quota is spent a put is refused, so a stored secret
//! leaves only by being read, destroyed or expiring.
//!
//! Two limits to know:
//!
//! - Lifetimes run on the monotonic clock, so that no change of the wall
//!   clock can draw one out. That clock stands still while the host is
//!   suspended, as a sleeping laptop or a paused virtual machine is, and an
//!   item then outlives its stated expiry by the length of the suspension.
//!   Nothing is served during it, so no item is readable for longer than its
//!   sender allowed; but a store that expires on the wall clock, as Redis
//!   does, would have dropped it.
//! - The quota bounds what is charged, which is an estimate of the memory
//!   and not a measurement. [`MEMORY_ITEM_OVERHEAD`] stands for an item's
//!   place in the map's table at rest. While that table grows, the old and
//!   the new one exist side by side, and a store full of the smallest blobs
//!   can then hold about 1.3 times its quota.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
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

struct Item {
    /// The buffer that was put, never a copy of it.
    blob: Bytes,
    /// The read counter as the one byte every backend stores. All of them
    /// hand that byte to [`Reads::consume`], so the rule for what a reveal
    /// does to a counter exists exactly once.
    reads: u8,
    expires_at: Instant,
    /// What this item holds of the quota: its length and the overhead.
    charge: u64,
}

impl Item {
    /// From its deadline on, an item is gone for every operation.
    fn is_live(&self, now: Instant) -> bool {
        now < self.expires_at
    }
}

/// A stored counter was not a read count, and its item has been destroyed.
struct Corrupt;

/// The earlier of a bound on the next expiry and one more deadline.
fn earlier(bound: Option<Instant>, deadline: Instant) -> Option<Instant> {
    Some(bound.map_or(deadline, |bound| bound.min(deadline)))
}

/// Everything behind the lock. The whole logic of the store is here, in
/// plain synchronous methods, so the lock is never held across an `await`.
/// Each method reads the clock itself, which means under the lock: operations
/// see time pass in the order in which they run.
struct Inner {
    items: HashMap<StoreKey, Item>,
    /// The sum of the charges of everything in `items`, expired or not: an
    /// expired item holds its memory until it is dropped. Never above `quota`.
    used: u64,
    quota: u64,
    /// Nothing in `items` expires before this instant, and it is `None` only
    /// while `items` is empty. Until it is reached there is nothing to drop,
    /// which is what lets a full store refuse a put without looking at every
    /// item it holds.
    ///
    /// It is a bound and not the minimum: taking out the item that set it
    /// leaves it early. That costs one look that finds nothing, after which
    /// it is exact again.
    next_expiry: Option<Instant>,
    metrics: &'static Metrics,
}

impl Inner {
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
        self.publish();
        Some(item)
    }

    /// The unexpired item under `key`. An expired one is dropped on the way,
    /// which is how every operation comes to see it as absent.
    fn live(&mut self, key: &StoreKey, now: Instant) -> Option<&mut Item> {
        if !self.items.get(key)?.is_live(now) {
            self.remove(key);
            self.metrics.memory_store_expired(1);
            return None;
        }
        self.items.get_mut(key)
    }

    /// Drops every expired item. That means looking at each item, so it is
    /// skipped while `next_expiry` says there is nothing to find.
    fn drop_expired(&mut self, now: Instant) {
        if self.next_expiry.is_none_or(|next| now < next) {
            return;
        }
        let Self { items, used, .. } = self;
        let mut dropped = 0_u64;
        let mut next_expiry = None;
        items.retain(|_, item| {
            let live = item.is_live(now);
            if live {
                next_expiry = earlier(next_expiry, item.expires_at);
            } else {
                // Checked, for the reason given in `remove`.
                *used -= item.charge;
                dropped += 1;
            }
            live
        });
        self.next_expiry = next_expiry;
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
        let now = Instant::now();
        if self.live(key, now).is_some() {
            return Err(StoreError::Conflict);
        }
        // Only a lifetime the clock cannot represent fails here, which is far
        // more than the days the HTTP layer allows. It is refused, because an
        // item is never kept for another lifetime than the one asked for.
        let expires_at = now
            .checked_add(ttl)
            .ok_or(StoreError::Unavailable(StoreErrorKind::Internal))?;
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
            expires_at,
            charge,
        };
        self.items.insert(*key, item);
        // Raised only once the item is in, and nothing between the two can
        // fail. The other way round, an insert that panicked would leave
        // bytes charged for an item that is not there.
        self.used = used;
        self.next_expiry = earlier(self.next_expiry, expires_at);
        self.publish();
        Ok(())
    }

    fn take(&mut self, key: &StoreKey) -> Result<Option<Taken>, Corrupt> {
        let now = Instant::now();
        let Some(item) = self.live(key, now) else {
            return Ok(None);
        };
        let expires_in = item.expires_at.duration_since(now);
        match Reads::consume(item.reads) {
            Consumed::Left(left) => {
                // Only the counter changes: the deadline stays where the put
                // set it, so reading an item never makes it live longer.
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
        let now = Instant::now();
        self.live(key, now).is_some() && self.remove(key).is_some()
    }

    /// One round of the sweeper.
    fn sweep(&mut self) {
        self.drop_expired(Instant::now());
        // A map keeps its table when its items go. Left alone, the table of
        // a past flood of small items would stay allocated next to whatever
        // the quota is spent on afterwards. This does nothing unless a table
        // of half the size is enough.
        self.items.shrink_to_fit();
    }

    fn live_items(&self) -> u64 {
        let now = Instant::now();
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
        Self::with_metrics(quota_bytes, telemetry::metrics())
    }

    fn with_metrics(quota_bytes: u64, metrics: &'static Metrics) -> Self {
        metrics.memory_store_quota(quota_bytes);
        Self {
            inner: Mutex::new(Inner {
                items: HashMap::new(),
                used: 0,
                quota: quota_bytes,
                next_expiry: None,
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
            telemetry::store_error(StoreOp::Take, StoreErrorKind::Corrupt);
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
    use std::sync::Arc;

    use super::*;
    use crate::types::{ReadCount, SecretId};

    const HOUR: Duration = Duration::from_secs(3600);
    const ONCE: Reads = Reads::Limited(ReadCount::ONE);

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
        u64::try_from(len).unwrap() + 256
    }

    /// A store with metrics of its own, so that their values are its alone.
    fn isolated(quota: u64) -> (MemoryStore, &'static Metrics) {
        let metrics: &'static Metrics = Box::leak(Box::new(Metrics::new()));
        (MemoryStore::with_metrics(quota, metrics), metrics)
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
        let (store, metrics) = isolated(10_000);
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

    /// A long random walk through every operation, checked two ways after
    /// each step: the store's accounting against what it actually holds, and
    /// each result against a model that knows nothing about how the store
    /// works (it holds live items only, and keeps no byte count and no bound).
    #[tokio::test(start_paused = true)]
    async fn the_byte_counter_never_drifts_and_every_result_matches_the_model() {
        const QUOTA: u64 = 4_000;
        const KEYS: u32 = 12;
        const LONGEST_TTL_SECS: u32 = 90;
        let (store, metrics) = isolated(QUOTA);
        let mut random = Random(0x5EED);
        // Every live item: its length, its stored counter and its deadline.
        let mut model: HashMap<u32, (usize, u8, Instant)> = HashMap::new();
        let mut seen: HashMap<&str, u32> = HashMap::new();

        for _ in 0..30_000 {
            let now = Instant::now();
            model.retain(|_, (_, _, deadline)| now < *deadline);
            let number = random.below(KEYS);
            let outcome = match random.below(10) {
                0..=3 => {
                    let len = usize::try_from(random.below(700)).unwrap();
                    let reads = [1, 2, 3, 255][usize::try_from(random.below(4)).unwrap()];
                    let ttl = seconds(u64::from(1 + random.below(LONGEST_TTL_SECS)));
                    let live: u64 = model.values().map(|(len, ..)| charge(*len)).sum();
                    let expected = if model.contains_key(&number) {
                        Err(StoreError::Conflict)
                    } else if live + charge(len) > QUOTA {
                        Err(StoreError::Full)
                    } else {
                        Ok(())
                    };
                    let room_needed = held(&store).0 + charge(len) > QUOTA;
                    let result = store.put(
                        &key(number),
                        blob(len),
                        Reads::from_byte(reads).unwrap(),
                        ttl,
                    );
                    assert_eq!(result, expected);
                    match result {
                        Ok(()) => {
                            model.insert(number, (len, reads, now + ttl));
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
                    let expected = model.get(&number).map(|&(len, reads, deadline)| {
                        let left = match reads {
                            1 => None,
                            255 => Some(255),
                            more => Some(more - 1),
                        };
                        (len, left, deadline.duration_since(now))
                    });
                    let taken = store.take(&key(number)).map(|taken| {
                        (
                            taken.blob.len(),
                            taken.remaining.map(Reads::to_byte),
                            taken.expires_in,
                        )
                    });
                    assert_eq!(taken, expected);
                    match expected {
                        Some((_, Some(left), _)) => {
                            model.get_mut(&number).unwrap().1 = left;
                            "take with reads left"
                        }
                        Some((_, None, _)) => {
                            model.remove(&number);
                            "last take"
                        }
                        None => "take of nothing",
                    }
                }
                7 => {
                    let expected = model.remove(&number).is_some();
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
                _ => {
                    store.lock().sweep();
                    "sweep"
                }
            };
            *seen.entry(outcome).or_default() += 1;

            let inner = store.lock();
            let charged: u64 = inner
                .items
                .values()
                .map(|item| charge(item.blob.len()))
                .sum();
            assert_eq!(inner.used, charged, "after {outcome}");
            assert!(inner.used <= QUOTA, "after {outcome}");
            // The bound never lies: nothing expires before it.
            for item in inner.items.values() {
                let bounded = inner
                    .next_expiry
                    .is_some_and(|next| next <= item.expires_at);
                assert!(bounded, "after {outcome}");
            }
            // The store may hold expired items the model has forgotten, but
            // never the other way round.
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
            "delete",
            "delete of nothing",
            "time passes",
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
        let (store, metrics) = isolated(2_000);
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), 2_000);
        assert_eq!(gauges(metrics), (0, 0, 0));

        // Each item is counted with its overhead.
        store.put(&key(1), blob(100), limited(2), HOUR).unwrap();
        assert_eq!(gauges(metrics), (356, 1, 0));
        store.put(&key(2), blob(44), ONCE, HOUR).unwrap();
        assert_eq!(gauges(metrics), (656, 2, 0));
        // A refused put changes nothing.
        assert_eq!(
            store.put(&key(3), blob(1_089), ONCE, HOUR),
            Err(StoreError::Full)
        );
        assert_eq!(
            store.put(&key(1), blob(1), ONCE, HOUR),
            Err(StoreError::Conflict)
        );
        assert_eq!(gauges(metrics), (656, 2, 0));
        // Nor does a read that leaves the item where it is.
        assert!(store.take(&key(1)).is_some());
        assert_eq!(gauges(metrics), (656, 2, 0));
        // A last read and a delete give the room back.
        assert!(store.take(&key(1)).is_some());
        assert_eq!(gauges(metrics), (300, 1, 0));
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
        assert_eq!(gauges(metrics), (5 * 266, 5, 0));
        // A take.
        assert!(store.take(&key(4)).is_none());
        assert_eq!(gauges(metrics), (4 * 266, 4, 1));
        // A delete.
        assert!(!store.delete(&key(5)));
        assert_eq!(gauges(metrics), (3 * 266, 3, 2));
        // A put under the same key.
        store.put(&key(6), blob(0), ONCE, seconds(10)).unwrap();
        assert_eq!(gauges(metrics), (2 * 266 + 256, 3, 3));
        // A put that fits leaves expired items alone: they are in nobody's way.
        store.put(&key(9), blob(0), ONCE, seconds(10)).unwrap();
        assert_eq!(gauges(metrics), (2 * 266 + 2 * 256, 4, 3));
        // A put that needs their room drops all of them, and only them.
        store.put(&key(10), blob(1_232), ONCE, seconds(5)).unwrap();
        assert_eq!(gauges(metrics), (2_000, 3, 5));
        assert_eq!(held(&store), (2_000, 3));

        // The sweeper: the item with five seconds goes, the others stay.
        tokio::time::advance(seconds(5)).await;
        store.lock().sweep();
        assert_eq!(gauges(metrics), (2 * 256, 2, 6));
        tokio::time::advance(seconds(5)).await;
        store.lock().sweep();
        assert_eq!(gauges(metrics), (0, 0, 8));
        assert_eq!(sample(metrics, "memory_store_quota_bytes"), 2_000);
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_frees_the_quota_every_30_seconds_without_any_access() {
        let (store, metrics) = isolated(10_000);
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
        let start = Instant::now();
        let bound = |store: &MemoryStore| store.lock().next_expiry;
        assert_eq!(bound(&store), None);

        // The bound is the earliest deadline, in whatever order items arrive.
        store.put(&key(2), blob(1), ONCE, seconds(20)).unwrap();
        assert_eq!(bound(&store), Some(start + seconds(20)));
        store.put(&key(1), blob(1), ONCE, seconds(10)).unwrap();
        store.put(&key(3), blob(1), ONCE, seconds(50)).unwrap();
        assert_eq!(bound(&store), Some(start + seconds(10)));

        // A search that drops something leaves the bound exact again.
        tokio::time::advance(seconds(10)).await;
        store.lock().sweep();
        assert_eq!(held(&store).1, 2);
        assert_eq!(bound(&store), Some(start + seconds(20)));

        // Taking out the item that set the bound leaves the bound early.
        assert!(store.delete(&key(2)));
        assert_eq!(bound(&store), Some(start + seconds(20)));
        // Before the bound nothing is searched. A search would have found
        // the one item that is left and moved the bound to its deadline.
        tokio::time::advance(seconds(9)).await;
        store.lock().sweep();
        assert_eq!(bound(&store), Some(start + seconds(20)));
        // At the bound there is one search. It finds nothing to drop, and
        // the bound is exact again.
        tokio::time::advance(seconds(1)).await;
        store.lock().sweep();
        assert_eq!(held(&store).1, 1);
        assert_eq!(bound(&store), Some(start + seconds(50)));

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
        assert_eq!(held(&store), (100 * 256, 100));
        assert!(capacity(&store) < 200, "{}", capacity(&store));
        for number in 0..100 {
            assert!(store.take(&key(number)).is_some());
        }

        // An empty store holds no table at all.
        store.lock().sweep();
        assert_eq!(capacity(&store), 0);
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
        let (store, _) = isolated(10_000);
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
        let (store, _) = isolated(1_000);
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
