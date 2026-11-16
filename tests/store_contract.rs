#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! The store contract.
//!
//! The first part is what every backend must do. Each test there is a
//! function over a store that uses nothing but the public interface, and
//! `contract!` turns the list of them into one test per function and
//! backend. Today the only backend is the memory store; phase 5 adds a
//! `redis` module to the macro, built the same way around a factory that
//! connects to the server named by `TEST_REDIS_URL`.
//!
//! The second part, `memory_only`, pins what only the memory backend has: a
//! byte quota, a monotonic clock that a test can stop, and buffers that are
//! shared instead of copied. Its other clock, the wall clock, cannot be
//! reached from here. What a jump of that clock does to an item is pinned by
//! the unit tests in `src/store/memory.rs`, which bring a wall clock of
//! their own.

use std::{
    collections::HashSet,
    future::Future,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use secrets_transfer::{
    config::MEMORY_ITEM_OVERHEAD,
    store::{MemoryStore, Store, StoreError, Taken},
    telemetry::{self, StoreErrorKind},
    types::{ReadCount, Reads, SecretId, StoreKey},
};
use tokio::runtime::Handle;
use tracing::subscriber::DefaultGuard;

const HOUR: Duration = Duration::from_secs(60 * 60);
const ONCE: Reads = Reads::Limited(ReadCount::ONE);

/// Long after the shortest lifetime has run out, on any clock.
const SOON: Duration = Duration::from_millis(50);

/// More than a test run takes from one call to the next: the lifetime that a
/// take reports may fall this far short of what the test worked out, and no
/// further.
const SLACK: Duration = Duration::from_secs(60);

fn limited(count: u8) -> Reads {
    Reads::Limited(ReadCount::new(count).unwrap())
}

/// A key that no other test uses, whatever store the tests share.
fn fresh_key() -> StoreKey {
    SecretId::generate().unwrap().store_key()
}

/// `len` bytes that differ from their neighbours, so that a blob which comes
/// back cut short, shifted or mixed up is noticed.
fn pattern(len: usize) -> Bytes {
    let bytes: Vec<u8> = (0..len)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    bytes.into()
}

/// A take that has to find the item.
async fn take(store: &Store, key: &StoreKey) -> Taken {
    store
        .take(key)
        .await
        .unwrap()
        .expect("the item should be there")
}

/// Nothing to read and nothing to destroy.
async fn assert_gone(store: &Store, key: &StoreKey) {
    assert!(store.take(key).await.unwrap().is_none());
    assert!(!store.delete(key).await.unwrap());
}

/// What reached the log, in the bytes the production formatter wrote.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Nothing has been logged. A capture that is no longer listening would
    /// say the same, so a line is written now, and that one has to arrive.
    fn assert_silent(&self) {
        assert_eq!(self.text(), "");
        // Any line will do. This one counts nothing.
        telemetry::tls_loaded();
        assert!(self.text().contains("tls_loaded"), "nothing is listening");
    }
}

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Collects every line that is logged on this thread, from any target and at
/// any level, for as long as the guard is kept. A store's calls run on the
/// thread that awaits them, so this is where a line of theirs would land.
fn capture_log() -> (Log, DefaultGuard) {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
    (log, tracing::subscriber::set_default(subscriber))
}

/// How many threads race in each racing test, how often they set off
/// together, and how many items each of them goes through after every start.
///
/// A start by itself is not enough. It brings together only the threads that
/// hold a core at that instant, and with one item for each start they part
/// again after a single call. Measured with the stand-in of the test below,
/// 200 such starts caught it twice in a typical run on two cores, and not at
/// all in half of the runs on twelve cores that a hundred busy loops were
/// competing for. A lap keeps the threads inside the store together: with
/// these numbers the stand-in was caught at least 76 times in every run on
/// either machine.
///
/// That is for the unoptimised build that `cargo test` makes, where 90 races
/// in a row caught the stand-in on two, four and twelve busy cores. An
/// optimised build is through a lap ten times sooner and is caught far less
/// often: on a busy machine about one race in three caught nothing at all.
/// So one race that catches nothing says little, and the test below gives
/// the stand-in `CANARY_ROUNDS` of them.
///
/// The numbers suit a store that answers within nanoseconds. A backend over
/// the network pays a round trip for every call, and phase 5 may have to
/// make them an argument of `contract!`.
const RACERS: usize = 50;
const STARTS: usize = 128;
const LAP: usize = 64;
const ITEMS: usize = STARTS * LAP;

/// One race at a time: each of them wants every core there is.
static RACING: Mutex<()> = Mutex::new(());

/// Runs `operation(racer, item)` for every item on `RACERS` threads at once
/// and returns what each of them got: `results[racer][item]`.
///
/// The threads wait for each lap together, start it at the same instant and
/// go through its items in the same order. Tasks that are merely woken
/// together start one after another, and against a store that answers within
/// nanoseconds they would hardly ever meet. Whether these threads meet often
/// enough on the machine at hand is what
/// `the_race_catches_a_stand_in_that_looks_and_acts_in_two_steps` checks.
///
/// The calling thread waits here until the race is over, so the runtime has
/// to have worker threads of its own, as the `contract!` tests do.
fn race<T, F>(operation: impl Fn(usize, usize) -> F + Sync) -> Vec<Vec<T>>
where
    T: Send,
    F: Future<Output = T>,
{
    let _turn = RACING.lock().unwrap_or_else(PoisonError::into_inner);
    let runtime = Handle::current();
    let (at_the_line, started) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        let racers: Vec<_> = (0..RACERS)
            .map(|racer| {
                let (runtime, at_the_line, started, operation) =
                    (&runtime, &at_the_line, &started, &operation);
                scope.spawn(move || {
                    // Inside the runtime before the wait, so that nothing but
                    // the operation itself lies between the start and the store.
                    runtime.block_on(async {
                        let mut results = Vec::with_capacity(ITEMS);
                        for start in 0..STARTS {
                            at_the_line.fetch_add(1, Ordering::Release);
                            while started.load(Ordering::Acquire) <= start {
                                std::thread::yield_now();
                            }
                            for item in start * LAP..(start + 1) * LAP {
                                results.push(operation(racer, item).await);
                            }
                        }
                        results
                    })
                })
            })
            .collect();
        for start in 0..STARTS {
            // A lap starts when every thread stands at the line, the first
            // lap like every other. A thread that panicked never will, so
            // nobody waits for it: the others run to the end and the join
            // below fails.
            while at_the_line.load(Ordering::Acquire) < (start + 1) * RACERS
                && !racers.iter().any(|racer| racer.is_finished())
            {
                std::thread::yield_now();
            }
            started.store(start + 1, Ordering::Release);
        }
        racers
            .into_iter()
            .map(|racer| racer.join().unwrap())
            .collect()
    })
}

/// One key for each item of a race.
fn fresh_keys() -> Vec<StoreKey> {
    (0..ITEMS).map(|_| fresh_key()).collect()
}

/// A blob that belongs to one item of a race and to no other.
fn numbered(item: usize) -> Bytes {
    Bytes::copy_from_slice(&item.to_be_bytes())
}

/// How many races the stand-in of the test below gets to be caught in.
const CANARY_ROUNDS: usize = 5;

/// One race against a stand-in that does what a store must never do: it
/// looks under one lock and acts under the next. Returns how many of its
/// items were handed out more than once.
fn two_step_takes_caught() -> usize {
    let keys = fresh_keys();
    let present: Mutex<HashSet<StoreKey>> = Mutex::new(keys.iter().copied().collect());
    // A one-read take in two critical sections.
    let take = |item: usize| {
        let seen = present.lock().unwrap().contains(&keys[item]);
        if seen {
            present.lock().unwrap().remove(&keys[item]);
        }
        seen
    };
    let takes = race(|_, item| std::future::ready(take(item)));
    (0..ITEMS)
        .filter(|item| takes.iter().filter(|racer| racer[*item]).count() > 1)
        .count()
}

/// The racing tests prove something only where threads really meet inside
/// the store. This runs the same race against a stand-in that takes in two
/// steps. Where that goes unnoticed, the tests below would pass whatever the
/// store did.
///
/// A race that catches nothing can be the machine's doing and not the
/// harness's, and a test may fail only when the code is wrong. So the
/// stand-in gets `CANARY_ROUNDS` races: the first that catches it is enough,
/// and the test fails only if none did.
///
/// On a machine with a single core it returns at once. Threads run one at a
/// time there and hardly ever meet inside the store, so the racing tests
/// prove nothing on such a machine, however many rounds they get. CI runs on
/// more than one core, and that is where they have to pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_race_catches_a_stand_in_that_looks_and_acts_in_two_steps() {
    if std::thread::available_parallelism().is_ok_and(|cores| cores.get() == 1) {
        return;
    }
    let caught = (0..CANARY_ROUNDS).any(|_| two_step_takes_caught() > 0);
    assert!(
        caught,
        "no two-step take was caught in {CANARY_ROUNDS} races of {ITEMS} items: \
         the races prove nothing on this machine"
    );
}

/// Compiles only while what a take hands out has neither `Debug` nor
/// `Display`. With either of them a second `Ambiguous` impl would apply to
/// it, and the marker left open below could no longer be inferred. A blob
/// that can be formatted ends up in a panic message or a log line sooner or
/// later: an `unwrap_err` or an `assert_eq!` is enough.
#[test]
fn what_a_take_hands_out_cannot_be_formatted() {
    trait Ambiguous<Marker> {
        fn check() {}
    }
    enum ViaDebug {}
    enum ViaDisplay {}
    impl<T> Ambiguous<()> for T {}
    impl<T: std::fmt::Debug> Ambiguous<ViaDebug> for T {}
    impl<T: std::fmt::Display> Ambiguous<ViaDisplay> for T {}

    let _: fn() = <Taken as Ambiguous<_>>::check;
}

// ---------------------------------------------------------------------------
// Every backend
// ---------------------------------------------------------------------------

/// Large enough that no contract test meets the quota.
fn memory_store() -> Store {
    Store::Memory(MemoryStore::new(256 * 1024 * 1024))
}

/// One test per contract function and backend.
///
/// The memory backend runs the sequential tests on a paused clock, so the few
/// of them that let time pass do not wait for it, and the racing tests on a
/// runtime that has worker threads of its own (see `race`). A backend over
/// the network needs real time and worker threads for all of them.
macro_rules! contract {
    (sequential: [$($test:ident),+ $(,)?], racing: [$($race:ident),+ $(,)?] $(,)?) => {
        mod memory {
            $(
                #[tokio::test(start_paused = true)]
                async fn $test() {
                    super::$test(&super::memory_store()).await;
                }
            )+
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $race() {
                    super::$race(&super::memory_store()).await;
                }
            )+
        }
    };
}

contract! {
    sequential: [
        a_working_store_answers_a_ping_and_is_up,
        a_blob_comes_back_byte_for_byte,
        a_take_reports_the_reads_and_the_lifetime_that_are_left,
        a_one_read_item_is_delivered_once,
        an_n_read_item_is_delivered_exactly_n_times,
        an_unlimited_item_is_still_there_after_many_takes,
        nothing_but_the_put_sets_the_deadline,
        an_item_that_has_been_read_still_expires_when_its_put_said,
        delete_destroys_an_item_once,
        a_put_under_a_live_key_is_a_conflict_and_changes_nothing,
        a_key_is_free_again_once_its_item_is_gone,
        a_zero_ttl_is_the_shortest_lifetime_and_not_an_error,
        a_store_returns_results_and_writes_no_log_line,
    ],
    racing: [
        concurrent_takes_of_a_one_read_item_deliver_it_once,
        concurrent_takes_of_a_seven_read_item_deliver_it_seven_times,
        concurrent_puts_under_one_key_store_exactly_one,
        takes_racing_deletes_have_exactly_one_winner,
    ],
}

async fn a_working_store_answers_a_ping_and_is_up(store: &Store) {
    assert_eq!(store.ping().await, Ok(()));
    // The flag that `GET /readyz` reads cannot say otherwise of a store
    // that has just answered.
    assert!(store.is_up());
}

async fn a_blob_comes_back_byte_for_byte(store: &Store) {
    let every_byte_value: Vec<u8> = (0..=255).collect();
    let blobs = [
        Bytes::new(),
        Bytes::from_static(&[0]),
        Bytes::from(every_byte_value),
        // The smallest blob the API accepts.
        pattern(29),
        // Large, and not a round number of anything.
        pattern(3 * 1024 * 1024 + 7),
    ];
    for blob in blobs {
        let key = fresh_key();
        store.put(&key, blob.clone(), ONCE, HOUR).await.unwrap();
        let taken = take(store, &key).await;
        // Not `assert_eq`, which would print megabytes when it fails.
        assert!(taken.blob == blob, "{} bytes came back changed", blob.len());
        assert_gone(store, &key).await;
    }
}

async fn a_take_reports_the_reads_and_the_lifetime_that_are_left(store: &Store) {
    let cases = [
        (ONCE, None),
        (limited(2), Some(ONCE)),
        (limited(100), Some(limited(99))),
        (limited(254), Some(limited(253))),
        (Reads::Unlimited, Some(Reads::Unlimited)),
    ];
    for (reads, left) in cases {
        for ttl in [Duration::from_secs(90), HOUR, 7 * 24 * HOUR] {
            let key = fresh_key();
            store.put(&key, pattern(64), reads, ttl).await.unwrap();
            let taken = take(store, &key).await;
            assert_eq!(taken.remaining, left);
            // All of the lifetime, less the moment between the two calls.
            assert!(taken.expires_in <= ttl, "{:?}", taken.expires_in);
            assert!(taken.expires_in > ttl - SLACK, "{:?}", taken.expires_in);
            store.delete(&key).await.unwrap();
        }
    }
}

async fn a_one_read_item_is_delivered_once(store: &Store) {
    let key = fresh_key();
    // An item that was never stored is no error, it is just not there.
    assert!(store.take(&key).await.unwrap().is_none());

    store.put(&key, pattern(100), ONCE, HOUR).await.unwrap();
    let taken = take(store, &key).await;
    assert_eq!(taken.blob, pattern(100));
    assert_eq!(taken.remaining, None);
    // That read deleted it. There is no second one, however often it is
    // asked for, and nothing is left to destroy.
    assert!(store.take(&key).await.unwrap().is_none());
    assert!(!store.delete(&key).await.unwrap());
    assert!(store.take(&key).await.unwrap().is_none());
}

async fn an_n_read_item_is_delivered_exactly_n_times(store: &Store) {
    for reads in [2, 7, 254] {
        let key = fresh_key();
        let blob = pattern(usize::from(reads));
        store
            .put(&key, blob.clone(), limited(reads), HOUR)
            .await
            .unwrap();
        let mut lifetime_left = HOUR;
        for left in (1..reads).rev() {
            let taken = take(store, &key).await;
            assert_eq!(taken.blob, blob);
            assert_eq!(taken.remaining, Some(limited(left)));
            // A read never makes an item live longer.
            assert!(taken.expires_in <= lifetime_left);
            lifetime_left = taken.expires_in;
        }
        let last = take(store, &key).await;
        assert_eq!(last.blob, blob);
        assert_eq!(last.remaining, None);
        assert!(last.expires_in <= lifetime_left);
        // Nor have all those reads cut its lifetime short.
        assert!(last.expires_in > HOUR - SLACK, "{:?}", last.expires_in);
        assert_gone(store, &key).await;
    }
}

async fn an_unlimited_item_is_still_there_after_many_takes(store: &Store) {
    let key = fresh_key();
    store
        .put(&key, pattern(40), Reads::Unlimited, HOUR)
        .await
        .unwrap();
    // More takes than a counter byte could count.
    for _ in 0..600 {
        let taken = take(store, &key).await;
        assert_eq!(taken.blob, pattern(40));
        assert_eq!(taken.remaining, Some(Reads::Unlimited));
    }
    assert!(store.delete(&key).await.unwrap());
}

/// The deadline is where the put set it. A read that leaves reads behind
/// does not start the lifetime again, and neither does a put that is
/// refused. Time has to pass between the calls for that to show: what a take
/// reports is what is left at that moment, not what the item began with.
async fn nothing_but_the_put_sets_the_deadline(store: &Store) {
    for reads in [limited(3), Reads::Unlimited] {
        let key = fresh_key();
        store.put(&key, pattern(10), reads, HOUR).await.unwrap();

        tokio::time::sleep(SOON).await;
        let first = take(store, &key).await;
        assert!(first.expires_in <= HOUR - SOON, "{:?}", first.expires_in);
        assert!(first.expires_in > HOUR - SLACK, "{:?}", first.expires_in);
        // The very same put again. Had it got in, or had the read before it
        // started the hour again, the next read would find more time left
        // than the bound below allows.
        assert_eq!(
            store.put(&key, pattern(10), reads, HOUR).await,
            Err(StoreError::Conflict)
        );

        tokio::time::sleep(SOON).await;
        let second = take(store, &key).await;
        assert!(
            second.expires_in <= HOUR - 2 * SOON,
            "{:?}",
            second.expires_in
        );
        assert!(second.expires_in > HOUR - SLACK, "{:?}", second.expires_in);
        assert!(store.delete(&key).await.unwrap());
    }
}

/// An item that has been read goes when its put said it would, with reads to
/// spare, and it is gone then for a take and for a delete alike. Each of the
/// two is asked about an item of its own: whichever came second would find
/// that the first had cleared the expired item away.
async fn an_item_that_has_been_read_still_expires_when_its_put_said(store: &Store) {
    const LIFETIME: Duration = Duration::from_secs(2);
    for reads in [limited(3), Reads::Unlimited] {
        let (read, destroyed) = (fresh_key(), fresh_key());
        for key in [&read, &destroyed] {
            store.put(key, pattern(10), reads, LIFETIME).await.unwrap();
        }

        tokio::time::sleep(LIFETIME / 2).await;
        for key in [&read, &destroyed] {
            let taken = take(store, key).await;
            assert!(taken.remaining.is_some());
            assert!(taken.expires_in <= LIFETIME / 2, "{:?}", taken.expires_in);
        }

        // A lifetime that the read had started again would last for another
        // second from here.
        tokio::time::sleep(LIFETIME / 2 + SOON).await;
        assert!(store.take(&read).await.unwrap().is_none());
        assert!(!store.delete(&destroyed).await.unwrap());
    }
}

async fn delete_destroys_an_item_once(store: &Store) {
    // Nothing was ever there: nothing is destroyed.
    assert!(!store.delete(&fresh_key()).await.unwrap());

    // Whatever reads an item has left, it is gone at once and only once.
    for reads in [ONCE, limited(9), Reads::Unlimited] {
        let key = fresh_key();
        store.put(&key, pattern(10), reads, HOUR).await.unwrap();
        assert!(store.delete(&key).await.unwrap());
        assert!(!store.delete(&key).await.unwrap());
        assert!(store.take(&key).await.unwrap().is_none());
    }

    // The same for an item that has been read before.
    let key = fresh_key();
    store
        .put(&key, pattern(10), limited(3), HOUR)
        .await
        .unwrap();
    assert_eq!(take(store, &key).await.remaining, Some(limited(2)));
    assert!(store.delete(&key).await.unwrap());
    assert_gone(store, &key).await;

    // An item that has expired is not there to destroy either, though
    // nothing has asked for it since it was put.
    let key = fresh_key();
    store
        .put(&key, pattern(10), ONCE, Duration::from_millis(1))
        .await
        .unwrap();
    tokio::time::sleep(SOON).await;
    assert!(!store.delete(&key).await.unwrap());
}

async fn a_put_under_a_live_key_is_a_conflict_and_changes_nothing(store: &Store) {
    let key = fresh_key();
    store
        .put(&key, pattern(100), limited(4), HOUR)
        .await
        .unwrap();
    assert_eq!(take(store, &key).await.remaining, Some(limited(3)));

    // Neither other bytes, nor more reads, nor a shorter or a longer
    // lifetime, nor the very same item again gets in.
    let refused = [
        (pattern(5), Reads::Unlimited, Duration::ZERO),
        (pattern(5), ONCE, 7 * 24 * HOUR),
        (pattern(100), limited(4), HOUR),
    ];
    for (blob, reads, ttl) in refused {
        assert_eq!(
            store.put(&key, blob, reads, ttl).await,
            Err(StoreError::Conflict)
        );
    }

    // The first item is as it was: its bytes, its counter where it stood,
    // and its lifetime neither cut short nor drawn out.
    tokio::time::sleep(SOON).await;
    let taken = take(store, &key).await;
    assert_eq!(taken.blob, pattern(100));
    assert_eq!(taken.remaining, Some(limited(2)));
    assert!(taken.expires_in <= HOUR - SOON, "{:?}", taken.expires_in);
    assert!(taken.expires_in > HOUR - SLACK, "{:?}", taken.expires_in);
    assert_eq!(take(store, &key).await.remaining, Some(ONCE));
    let last = take(store, &key).await;
    assert_eq!(last.blob, pattern(100));
    assert_eq!(last.remaining, None);
    assert_gone(store, &key).await;
}

async fn a_key_is_free_again_once_its_item_is_gone(store: &Store) {
    let key = fresh_key();
    store.put(&key, pattern(1), ONCE, HOUR).await.unwrap();

    // Consumed.
    assert_eq!(take(store, &key).await.blob, pattern(1));
    store.put(&key, pattern(2), limited(2), HOUR).await.unwrap();
    let second = take(store, &key).await;
    assert_eq!(second.blob, pattern(2));
    assert_eq!(second.remaining, Some(ONCE));

    // Destroyed.
    assert!(store.delete(&key).await.unwrap());
    store
        .put(&key, pattern(3), Reads::Unlimited, Duration::from_millis(1))
        .await
        .unwrap();

    // Expired.
    tokio::time::sleep(SOON).await;
    store.put(&key, pattern(4), limited(2), HOUR).await.unwrap();
    let fourth = take(store, &key).await;
    assert_eq!(fourth.blob, pattern(4));
    assert_eq!(fourth.remaining, Some(ONCE));
    assert!(store.delete(&key).await.unwrap());
}

/// Redis cannot set an expiry of zero, so a lifetime below one millisecond
/// is one millisecond on every backend.
async fn a_zero_ttl_is_the_shortest_lifetime_and_not_an_error(store: &Store) {
    for ttl in [Duration::ZERO, Duration::from_nanos(1)] {
        let key = fresh_key();
        store
            .put(&key, pattern(10), Reads::Unlimited, ttl)
            .await
            .unwrap();
        tokio::time::sleep(SOON).await;
        assert_gone(store, &key).await;
        // And an item that has expired is no longer in the way.
        store.put(&key, pattern(11), ONCE, HOUR).await.unwrap();
        assert_eq!(take(store, &key).await.blob, pattern(11));
    }
}

/// A store returns what happened and leaves it to the HTTP layer to log it.
/// A store that wrote those lines as well would put every event into the log
/// twice, and into the counters that are raised along with the lines.
async fn a_store_returns_results_and_writes_no_log_line(store: &Store) {
    let (log, _capturing) = capture_log();
    let key = fresh_key();
    store.ping().await.unwrap();

    // A put, and a put that is refused.
    store
        .put(&key, pattern(40), limited(2), HOUR)
        .await
        .unwrap();
    assert_eq!(
        store.put(&key, pattern(40), ONCE, HOUR).await,
        Err(StoreError::Conflict)
    );
    // A read that leaves a read behind, the last read, and a miss.
    assert_eq!(take(store, &key).await.remaining, Some(ONCE));
    assert_eq!(take(store, &key).await.remaining, None);
    assert!(store.take(&key).await.unwrap().is_none());
    // An item that expired, found by a read.
    store
        .put(&key, pattern(40), ONCE, Duration::ZERO)
        .await
        .unwrap();
    tokio::time::sleep(SOON).await;
    assert_gone(store, &key).await;
    // A delete, and a delete of nothing.
    store
        .put(&key, pattern(40), Reads::Unlimited, HOUR)
        .await
        .unwrap();
    assert!(store.delete(&key).await.unwrap());
    assert!(!store.delete(&key).await.unwrap());

    log.assert_silent();
}

/// What the racers that got item number `item` were handed.
fn delivered(takes: &[Vec<Result<Option<Taken>, StoreError>>], item: usize) -> Vec<&Taken> {
    takes
        .iter()
        .filter_map(|racer| racer[item].as_ref().unwrap().as_ref())
        .collect()
}

async fn concurrent_takes_of_a_one_read_item_deliver_it_once(store: &Store) {
    let keys = fresh_keys();
    for (item, key) in keys.iter().enumerate() {
        store.put(key, numbered(item), ONCE, HOUR).await.unwrap();
    }
    let takes = race(|_, item| store.take(&keys[item]));
    for (item, key) in keys.iter().enumerate() {
        let delivered = delivered(&takes, item);
        assert_eq!(delivered.len(), 1, "item {item}");
        assert_eq!(delivered[0].blob, numbered(item));
        assert_eq!(delivered[0].remaining, None);
        assert_gone(store, key).await;
    }
}

async fn concurrent_takes_of_a_seven_read_item_deliver_it_seven_times(store: &Store) {
    let keys = fresh_keys();
    for (item, key) in keys.iter().enumerate() {
        store
            .put(key, numbered(item), limited(7), HOUR)
            .await
            .unwrap();
    }
    let takes = race(|_, item| store.take(&keys[item]));
    for (item, key) in keys.iter().enumerate() {
        let delivered = delivered(&takes, item);
        assert_eq!(delivered.len(), 7, "item {item}");
        assert!(delivered.iter().all(|taken| taken.blob == numbered(item)));
        // Each read found the counter exactly one lower than the read before
        // it did: no two of them saw the same value.
        let mut left: Vec<u8> = delivered
            .iter()
            .map(|taken| taken.remaining.map_or(0, Reads::to_byte))
            .collect();
        left.sort_unstable();
        assert_eq!(left, [0, 1, 2, 3, 4, 5, 6], "item {item}");
        assert_gone(store, key).await;
    }
}

async fn concurrent_puts_under_one_key_store_exactly_one(store: &Store) {
    let keys = fresh_keys();
    // Every racer puts a blob of its own under every key. The blobs are made
    // beforehand, so that a racer spends its lap in the store and not on them.
    let blobs: Vec<Bytes> = (0..RACERS).map(|racer| pattern(racer + 1)).collect();
    let puts = race(|racer, item| store.put(&keys[item], blobs[racer].clone(), ONCE, HOUR));
    for (item, key) in keys.iter().enumerate() {
        let winners: Vec<usize> = (0..RACERS)
            .filter(|racer| puts[*racer][item].is_ok())
            .collect();
        assert_eq!(winners.len(), 1, "item {item}");
        for racer in (0..RACERS).filter(|racer| *racer != winners[0]) {
            assert_eq!(puts[racer][item], Err(StoreError::Conflict), "item {item}");
        }
        // What is stored is what the winner put, whole.
        assert_eq!(take(store, key).await.blob, blobs[winners[0]]);
        assert_gone(store, key).await;
    }
}

async fn takes_racing_deletes_have_exactly_one_winner(store: &Store) {
    /// Whether this racer got the item. Half of them try to read it and the
    /// other half to destroy it.
    async fn read_or_destroy(store: &Store, key: &StoreKey, racer: usize) -> bool {
        if racer.is_multiple_of(2) {
            store.take(key).await.unwrap().is_some()
        } else {
            store.delete(key).await.unwrap()
        }
    }

    let keys = fresh_keys();
    for key in &keys {
        store.put(key, pattern(8), ONCE, HOUR).await.unwrap();
    }
    let wins = race(|racer, item| read_or_destroy(store, &keys[item], racer));
    for (item, key) in keys.iter().enumerate() {
        // The item was there, so somebody got it, and only one did: it was
        // read once, or it was destroyed before anyone could read it.
        let winners = wins.iter().filter(|racer| racer[item]).count();
        assert_eq!(winners, 1, "item {item}");
        assert_gone(store, key).await;
    }
}

// ---------------------------------------------------------------------------
// The memory backend only
// ---------------------------------------------------------------------------

mod memory_only {
    use super::*;

    /// What an item of `len` bytes costs against the quota.
    const fn charge(len: u64) -> u64 {
        len + MEMORY_ITEM_OVERHEAD
    }

    /// A blob of exactly the length that is charged `charge`.
    fn pattern_charged(charge: u64) -> Bytes {
        pattern(usize::try_from(charge - MEMORY_ITEM_OVERHEAD).unwrap())
    }

    /// More than any test here stores.
    const ROOMY: u64 = 1024 * 1024;

    fn with_quota(quota_bytes: u64) -> Store {
        Store::Memory(MemoryStore::new(quota_bytes))
    }

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    async fn advance(duration: Duration) {
        tokio::time::advance(duration).await;
    }

    /// What a take reports while the paused clock stands where it stood at
    /// the put: all of `ttl`, less the moment that the wall clock took from
    /// one call to the next. That clock cannot be stopped from here.
    fn assert_all_but_a_moment_is_left(expires_in: Duration, ttl: Duration) {
        assert!(expires_in <= ttl, "{expires_in:?}");
        assert!(expires_in > ttl - SLACK, "{expires_in:?}");
    }

    #[test]
    fn a_memory_store_is_built_without_a_runtime() {
        // There is no runtime yet, so this can neither need one nor spawn.
        let store = with_quota(ROOMY);
        assert_eq!(store.items_lost_at_shutdown(), Some(0));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let key = fresh_key();
        runtime.block_on(async {
            store.put(&key, pattern(10), ONCE, HOUR).await.unwrap();
            store
                .put(&fresh_key(), pattern(10), ONCE, HOUR)
                .await
                .unwrap();
            assert_eq!(take(&store, &key).await.blob, pattern(10));
        });
        // The store outlives the runtime it was used on.
        drop(runtime);
        assert_eq!(store.items_lost_at_shutdown(), Some(1));
    }

    // ----- expiry -----
    //
    // These tests stop the monotonic clock and move it by hand. The wall
    // clock runs on beneath them, and an item ends at the first deadline that
    // either clock reaches. That takes nothing from what is asserted here as
    // long as a test is not held up for longer than the lifetimes it works
    // with, which are ten seconds and more. A lifetime of milliseconds is
    // another matter: what the store makes of those is pinned in the unit
    // tests.

    #[tokio::test(start_paused = true)]
    async fn an_item_is_there_just_before_its_deadline_and_gone_at_it() {
        let store = with_quota(ROOMY);
        let (read, destroyed, reused) = (fresh_key(), fresh_key(), fresh_key());
        for key in [&read, &destroyed, &reused] {
            store
                .put(key, pattern(10), Reads::Unlimited, seconds(60))
                .await
                .unwrap();
        }

        advance(seconds(60) - Duration::from_nanos(1)).await;
        let taken = take(&store, &read).await;
        assert_eq!(taken.blob, pattern(10));
        assert_eq!(taken.expires_in, Duration::from_nanos(1));
        assert_eq!(store.items_lost_at_shutdown(), Some(3));

        // At the deadline itself, and for every operation: nothing to read,
        // nothing to destroy, and nothing in the way of a new item.
        advance(Duration::from_nanos(1)).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
        assert!(store.take(&read).await.unwrap().is_none());
        assert!(!store.delete(&destroyed).await.unwrap());
        store.put(&reused, pattern(11), ONCE, HOUR).await.unwrap();
        assert_eq!(take(&store, &reused).await.blob, pattern(11));
    }

    #[tokio::test(start_paused = true)]
    async fn the_lifetime_left_shrinks_as_time_passes() {
        let store = with_quota(ROOMY);
        let key = fresh_key();
        store
            .put(&key, pattern(10), Reads::Unlimited, seconds(100))
            .await
            .unwrap();
        assert_all_but_a_moment_is_left(take(&store, &key).await.expires_in, seconds(100));
        advance(seconds(30)).await;
        assert_eq!(take(&store, &key).await.expires_in, seconds(70));
        advance(Duration::from_millis(69_500)).await;
        assert_eq!(
            take(&store, &key).await.expires_in,
            Duration::from_millis(500)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_does_not_move_the_deadline() {
        let store = with_quota(ROOMY);
        let key = fresh_key();
        store
            .put(&key, pattern(10), limited(3), seconds(100))
            .await
            .unwrap();

        advance(seconds(40)).await;
        let first = take(&store, &key).await;
        assert_eq!(first.remaining, Some(limited(2)));
        assert_eq!(first.expires_in, seconds(60));

        advance(seconds(59)).await;
        let second = take(&store, &key).await;
        assert_eq!(second.remaining, Some(ONCE));
        assert_eq!(second.expires_in, seconds(1));

        // A hundred seconds after the put it is gone, with a read to spare.
        advance(seconds(1)).await;
        assert_gone(&store, &key).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_lifetime_the_clock_cannot_represent_is_refused() {
        let store = with_quota(charge(10));
        let key = fresh_key();
        let blob = pattern(10);
        assert_eq!(
            store.put(&key, blob.clone(), ONCE, Duration::MAX).await,
            Err(StoreError::Unavailable(StoreErrorKind::Internal))
        );
        // Nothing was stored and nothing was charged.
        assert!(blob.is_unique());
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
        assert_gone(&store, &key).await;
        store.put(&key, blob, ONCE, 30 * 24 * HOUR).await.unwrap();
        assert_all_but_a_moment_is_left(take(&store, &key).await.expires_in, 30 * 24 * HOUR);
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_drops_expired_items_that_nobody_asks_for() {
        // Room for three items of a hundred bytes, and not a byte more.
        let store = Arc::new(with_quota(3 * charge(100)));
        let sweeper = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.run_maintenance().await }
        });
        // The sweeper starts its first wait now, so it sweeps at 30 s, 60 s, ...
        tokio::task::yield_now().await;

        let (first, second, third) = (pattern(100), pattern(100), pattern(100));
        for (blob, ttl) in [(&first, 10), (&second, 10), (&third, 45)] {
            store
                .put(&fresh_key(), blob.clone(), ONCE, seconds(ttl))
                .await
                .unwrap();
        }

        // After 29 seconds two items have been dead for a while. Nothing has
        // asked for them, and the store still holds their buffers.
        tokio::time::sleep(seconds(29)).await;
        assert!(!first.is_unique());
        assert!(!second.is_unique());
        // The sweep at 30 seconds lets go of them, and of nothing else.
        tokio::time::sleep(seconds(2)).await;
        assert!(first.is_unique());
        assert!(second.is_unique());
        assert!(!third.is_unique());

        // Their room is free: two more items fit, and no third, because the
        // item that is still live keeps its place.
        for _ in 0..2 {
            store
                .put(&fresh_key(), pattern(100), ONCE, HOUR)
                .await
                .unwrap();
        }
        assert_eq!(
            store.put(&fresh_key(), Bytes::new(), ONCE, HOUR).await,
            Err(StoreError::Full)
        );

        // The next sweep, at 60 seconds, finds the item that expired at 45.
        tokio::time::sleep(seconds(28)).await;
        assert!(!third.is_unique());
        tokio::time::sleep(seconds(2)).await;
        assert!(third.is_unique());
        assert_eq!(store.items_lost_at_shutdown(), Some(2));
        // Maintenance never ends by itself.
        assert!(!sweeper.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn the_items_lost_at_shutdown_are_the_live_ones() {
        let store = with_quota(ROOMY);
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
        let (twice, once, destroyed) = (fresh_key(), fresh_key(), fresh_key());
        store
            .put(&twice, pattern(1), limited(2), seconds(10))
            .await
            .unwrap();
        store.put(&once, pattern(2), ONCE, HOUR).await.unwrap();
        store.put(&destroyed, pattern(3), ONCE, HOUR).await.unwrap();
        assert_eq!(store.items_lost_at_shutdown(), Some(3));

        // A read that leaves reads behind leaves the item.
        take(&store, &twice).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(3));
        take(&store, &once).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(2));
        assert!(store.delete(&destroyed).await.unwrap());
        assert_eq!(store.items_lost_at_shutdown(), Some(1));
        // An expired item is not lost at shutdown: it was gone already, even
        // though no sweeper has run and nothing has asked for it.
        advance(seconds(10)).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
    }

    // ----- quota -----

    #[tokio::test(start_paused = true)]
    async fn every_item_is_charged_its_length_plus_the_overhead() {
        // An empty blob costs the overhead and nothing else.
        let exact = with_quota(MEMORY_ITEM_OVERHEAD);
        exact
            .put(&fresh_key(), Bytes::new(), ONCE, HOUR)
            .await
            .unwrap();
        let short = with_quota(MEMORY_ITEM_OVERHEAD - 1);
        assert_eq!(
            short.put(&fresh_key(), Bytes::new(), ONCE, HOUR).await,
            Err(StoreError::Full)
        );

        // Three items of a hundred bytes need three times the charge of
        // one, whatever reads they allow.
        for (quota, fit) in [(3 * charge(100), 3), (3 * charge(100) - 1, 2)] {
            let store = with_quota(quota);
            let mut stored = 0;
            for reads in [ONCE, limited(200), Reads::Unlimited, ONCE] {
                match store.put(&fresh_key(), pattern(100), reads, HOUR).await {
                    Ok(()) => stored += 1,
                    Err(error) => assert_eq!(error, StoreError::Full),
                }
            }
            assert_eq!(stored, fit, "quota {quota}");
            assert_eq!(store.items_lost_at_shutdown(), Some(fit));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_item_that_exactly_fills_the_room_fits_and_one_byte_more_does_not() {
        let store = with_quota(charge(100) + charge(388));
        let (first, second) = (fresh_key(), fresh_key());
        store.put(&first, pattern(100), ONCE, HOUR).await.unwrap();
        // What is left is room for a blob of 388 bytes, to the byte.
        assert_eq!(
            store.put(&second, pattern(389), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        store.put(&second, pattern(388), ONCE, HOUR).await.unwrap();
        // Now there is no room at all, not even for nothing.
        assert_eq!(
            store.put(&fresh_key(), Bytes::new(), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        assert_eq!(take(&store, &first).await.blob, pattern(100));
        assert_eq!(take(&store, &second).await.blob, pattern(388));

        // The same for an item that has the store to itself.
        let alone = with_quota(charge(744));
        assert_eq!(
            alone.put(&first, pattern(745), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        alone.put(&first, pattern(744), ONCE, HOUR).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_store_refuses_the_put_and_leaves_everything_as_it_was() {
        // Room for the two items below, and one byte short of a third.
        let store = with_quota(charge(100) + charge(200) + charge(100) - 1);
        let (counted, unlimited, refused) = (fresh_key(), fresh_key(), fresh_key());
        store
            .put(&counted, pattern(100), limited(3), HOUR)
            .await
            .unwrap();
        store
            .put(&unlimited, pattern(200), Reads::Unlimited, seconds(90))
            .await
            .unwrap();
        assert_eq!(take(&store, &counted).await.remaining, Some(limited(2)));

        // This needs one byte more than is left.
        let blob = pattern(100);
        assert_eq!(
            store.put(&refused, blob.clone(), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        // Under a key that is taken it is a conflict, room or no room.
        assert_eq!(
            store.put(&counted, blob.clone(), ONCE, HOUR).await,
            Err(StoreError::Conflict)
        );

        // The refused item is nowhere, and its buffer is not kept.
        assert!(blob.is_unique());
        assert_gone(&store, &refused).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(2));
        // Nothing was evicted to make room, and nothing else changed: the
        // bytes, the counters and the lifetimes are what they were.
        let taken = take(&store, &counted).await;
        assert_eq!(taken.blob, pattern(100));
        assert_eq!(taken.remaining, Some(ONCE));
        assert_all_but_a_moment_is_left(taken.expires_in, HOUR);
        let taken = take(&store, &unlimited).await;
        assert_eq!(taken.blob, pattern(200));
        assert_eq!(taken.remaining, Some(Reads::Unlimited));
        assert_all_but_a_moment_is_left(taken.expires_in, seconds(90));
    }

    #[tokio::test(start_paused = true)]
    async fn room_comes_back_with_a_last_read_a_delete_and_an_expiry() {
        // Room for one item of a hundred bytes.
        let store = with_quota(charge(100));
        let (first, second, third, fourth) = (fresh_key(), fresh_key(), fresh_key(), fresh_key());
        let full = Err(StoreError::Full);
        store
            .put(&first, pattern(100), limited(2), HOUR)
            .await
            .unwrap();
        assert_eq!(store.put(&second, pattern(100), ONCE, HOUR).await, full);

        // A read that leaves reads behind frees nothing; the last one does.
        take(&store, &first).await;
        assert_eq!(store.put(&second, pattern(100), ONCE, HOUR).await, full);
        take(&store, &first).await;
        store.put(&second, pattern(100), ONCE, HOUR).await.unwrap();

        // A delete.
        assert_eq!(store.put(&third, pattern(100), ONCE, HOUR).await, full);
        assert!(store.delete(&second).await.unwrap());
        store
            .put(&third, pattern(100), ONCE, seconds(60))
            .await
            .unwrap();

        // An expiry, at the deadline and not before. No sweeper runs here:
        // the put that needs the room drops the expired item itself.
        advance(seconds(60) - Duration::from_nanos(1)).await;
        assert_eq!(store.put(&fourth, pattern(100), ONCE, HOUR).await, full);
        advance(Duration::from_nanos(1)).await;
        store.put(&fourth, pattern(100), ONCE, HOUR).await.unwrap();
        assert_eq!(take(&store, &fourth).await.blob, pattern(100));
    }

    #[tokio::test(start_paused = true)]
    async fn a_put_that_only_fits_once_expired_items_are_dropped_succeeds() {
        // Room for four items of a hundred bytes.
        let store = with_quota(4 * charge(100));
        let (short, also_short, long) = (pattern(100), pattern(100), pattern(100));
        let (long_key, fourth, large) = (fresh_key(), fresh_key(), fresh_key());
        store
            .put(&fresh_key(), short.clone(), ONCE, seconds(10))
            .await
            .unwrap();
        store
            .put(
                &fresh_key(),
                also_short.clone(),
                Reads::Unlimited,
                seconds(10),
            )
            .await
            .unwrap();
        store
            .put(&long_key, long.clone(), ONCE, seconds(100))
            .await
            .unwrap();

        // Two items expire. A put that fits as things are leaves them where
        // they are: they are in nobody's way.
        advance(seconds(10)).await;
        store.put(&fourth, pattern(100), ONCE, HOUR).await.unwrap();
        assert!(!short.is_unique());
        assert!(!also_short.is_unique());

        // The store is full now, and this needs the room of both expired
        // items, to the byte. No sweeper runs here: the put drops them.
        let two_rooms = pattern_charged(2 * charge(100));
        store
            .put(&large, two_rooms.clone(), ONCE, HOUR)
            .await
            .unwrap();
        assert!(short.is_unique());
        assert!(also_short.is_unique());

        // The live items were never candidates. Nothing has expired now, so
        // the store is simply full.
        assert!(!long.is_unique());
        assert_eq!(
            store.put(&fresh_key(), Bytes::new(), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        assert_eq!(take(&store, &long_key).await.blob, long);
        assert_eq!(take(&store, &fourth).await.blob, pattern(100));
        assert_eq!(take(&store, &large).await.blob, two_rooms);
    }

    /// Looking for room and taking it are one step: however many puts arrive
    /// at once, the quota is filled and never overfilled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_puts_fill_the_quota_and_never_overfill_it() {
        // One store for each item of the race, with room for three of the
        // fifty blobs that are put into it at once, each under its own key.
        let stores: Vec<Store> = (0..ITEMS).map(|_| with_quota(3 * charge(100))).collect();
        let keys: Vec<StoreKey> = (0..RACERS).map(|_| fresh_key()).collect();
        let blob = pattern(100);
        let puts = race(|racer, item| stores[item].put(&keys[racer], blob.clone(), ONCE, HOUR));
        for (item, store) in stores.iter().enumerate() {
            let stored = puts.iter().filter(|racer| racer[item].is_ok()).count();
            assert_eq!(stored, 3, "item {item}");
            for racer in puts.iter().filter(|racer| racer[item].is_err()) {
                assert_eq!(racer[item], Err(StoreError::Full), "item {item}");
            }
            assert_eq!(store.items_lost_at_shutdown(), Some(3), "item {item}");
        }
    }

    // ----- logging -----

    /// The shared part shows that a store is silent about what every backend
    /// does. This is the same for what only this one does: it refuses a put
    /// for want of room or of a clock that reaches far enough, and it drops
    /// expired items by itself.
    #[tokio::test(start_paused = true)]
    async fn refusing_a_put_and_dropping_expired_items_writes_no_log_line() {
        let (log, _capturing) = capture_log();
        // Room for one item of ten bytes.
        let store = Arc::new(with_quota(charge(10)));
        // The sweeper runs on this thread, like everything else here.
        let sweeper = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.run_maintenance().await }
        });
        tokio::task::yield_now().await;

        let (first, second) = (pattern(10), pattern(10));
        assert_eq!(
            store
                .put(&fresh_key(), pattern(10), ONCE, Duration::MAX)
                .await,
            Err(StoreError::Unavailable(StoreErrorKind::Internal))
        );
        store
            .put(&fresh_key(), first.clone(), ONCE, seconds(10))
            .await
            .unwrap();
        assert_eq!(
            store.put(&fresh_key(), pattern(10), ONCE, HOUR).await,
            Err(StoreError::Full)
        );
        // A put drops the expired item to make room, and the sweep at 30
        // seconds drops the one that took its place and expired at 20.
        tokio::time::sleep(seconds(10)).await;
        store
            .put(&fresh_key(), second.clone(), ONCE, seconds(10))
            .await
            .unwrap();
        assert!(first.is_unique());
        tokio::time::sleep(seconds(21)).await;
        assert!(second.is_unique());
        assert!(!sweeper.is_finished());

        log.assert_silent();
    }

    // ----- buffers -----

    #[tokio::test(start_paused = true)]
    async fn a_blob_is_shared_with_the_store_and_never_copied() {
        let store = with_quota(ROOMY);
        let key = fresh_key();
        let blob = pattern(4_096);
        store
            .put(&key, blob.clone(), limited(2), HOUR)
            .await
            .unwrap();
        // The store holds the buffer it was given.
        assert!(!blob.is_unique());

        // A read hands out the same buffer, and the store keeps its hold on
        // it while a read is left.
        let first = take(&store, &key).await;
        assert_eq!(first.blob.as_ptr(), blob.as_ptr());
        drop(first);
        assert!(!blob.is_unique());

        // The last read takes the buffer out of the store.
        let last = take(&store, &key).await;
        assert_eq!(last.blob.as_ptr(), blob.as_ptr());
        drop(last);
        assert!(blob.is_unique());

        // A refused put, a delete and an expiry let go of it as well.
        store.put(&key, blob.clone(), ONCE, HOUR).await.unwrap();
        assert_eq!(
            store.put(&key, blob.clone(), ONCE, HOUR).await,
            Err(StoreError::Conflict)
        );
        assert!(store.delete(&key).await.unwrap());
        assert!(blob.is_unique());
        store
            .put(&key, blob.clone(), ONCE, seconds(1))
            .await
            .unwrap();
        advance(seconds(1)).await;
        assert!(!blob.is_unique());
        assert!(store.take(&key).await.unwrap().is_none());
        assert!(blob.is_unique());
    }
}
