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
//! backend: the memory store, and the Redis store on the server that
//! `TEST_REDIS_URL` names.
//!
//! The second part, `memory_only`, pins what only the memory backend has: a
//! quota that is counted in chunks, a monotonic clock that a test can stop,
//! and blobs that are copied into the store and out of it. Its other clock,
//! the wall clock, cannot be reached from here. What a jump of that clock
//! does to an item is pinned by the unit tests in `src/store/memory.rs`,
//! which bring a wall clock of their own. So is what the sweeper drops and
//! when: an expired item is gone for every operation whether it was dropped
//! or not, and whether it is still held shows in the metrics alone, which
//! belong to the whole process here.
//!
//! The third part, `redis_only`, pins what only the Redis backend has: what
//! it stores on its server and what it makes of what it finds there, and
//! what it does when the server, the network or the server's ACL fail it.
//!
//! # The server of the Redis tests
//!
//! `TEST_REDIS_URL` is `redis://user:password@host:port`, for the user that
//! the service logs in as: the one that `deploy/compose/init.sh` makes, with
//! nothing but the keys and the commands of the service. The tests log in as
//! that user, as the service does, and a server whose ACL is too narrow for
//! the service fails them. The name is outside the `ST_` namespace on
//! purpose: a test run must not be able to pick up a setting of the service.
//!
//! One test needs a second user with fewer rights, and makes and removes
//! that user itself. For that it logs in as the user of
//! `TEST_REDIS_ADMIN_URL`, who may do anything, and does nothing else as
//! that user.
//!
//! Without a variable, the tests that need it say so in one line on stderr
//! and pass. Where `CI` is set they fail, so that CI can never pass for
//! having skipped them. Every test stores under keys that it drew at random
//! and removes nothing but those, so the server can be shared.

use std::{
    collections::HashSet,
    future::Future,
    io::{self, Write as _},
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use secrets_transfer::{
    config::{Config, RedisConfig},
    store::{
        MemoryStore, RedisStore, Store, StoreError, Taken,
        memory::{CHUNK_BYTES, CHUNK_DATA},
    },
    telemetry::{self, StoreErrorKind},
    types::{ReadCount, Reads, SecretId, StoreKey},
};
use tokio::runtime::Handle;
use tracing::subscriber::DefaultGuard;

mod hidden;

const HOUR: Duration = Duration::from_secs(60 * 60);
const ONCE: Reads = Reads::Limited(ReadCount::ONE);

/// Long after the shortest lifetime has run out, on any clock.
const SOON: Duration = Duration::from_millis(50);

/// Waits until `time` has passed on the clock of whatever store is under
/// test, so that a test can count on it: an item that is read after
/// `pass(time)` has at least `time` less to live than it had.
///
/// A server counts its lifetimes on a clock of its own, in whole
/// milliseconds, and no two clocks run at quite the same rate. A wait of
/// exactly `time` on the clock of the tests can be a millisecond short on
/// the server's. So the wait is a little longer than what is then counted
/// on, which wrongs no store: the memory store reads the very clock that
/// this waits on.
async fn pass(time: Duration) {
    tokio::time::sleep(time + time / 10 + Duration::from_millis(2)).await;
}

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

/// Whether whoever asked for a put or a take still waits for its result,
/// which a store may ask before it sends either. A test that awaits its
/// call does.
fn awaited() -> bool {
    true
}

/// A take that has to find the item.
async fn take(store: &Store, key: &StoreKey) -> Taken {
    store
        .take(key, awaited)
        .await
        .unwrap()
        .expect("the item should be there")
}

/// Nothing to read and nothing to destroy.
async fn assert_gone(store: &Store, key: &StoreKey) {
    assert!(store.take(key, awaited).await.unwrap().is_none());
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

/// How many threads race in each racing test.
const RACERS: usize = 50;

/// How long a race is: how often the racers set off together, and how many
/// items each of them goes through after every start.
#[derive(Clone, Copy)]
struct Race {
    starts: usize,
    lap: usize,
}

impl Race {
    /// How many items the race is run over.
    const fn items(self) -> usize {
        self.starts * self.lap
    }

    /// One key for each item of the race.
    fn fresh_keys(self) -> Vec<StoreKey> {
        (0..self.items()).map(|_| fresh_key()).collect()
    }
}

/// The race for a store that answers within nanoseconds.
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
const IN_PROCESS: Race = Race {
    starts: 128,
    lap: 64,
};

/// The race for a store that is asked over a network: 32 items in place of
/// 8192, because each of the 1600 calls is a round trip.
///
/// So few are enough because these racers do not have to meet by chance. A
/// call is a command on its way to the server and back, which takes a
/// thousand times as long as a thread needs to send the next one. So from
/// the first start on, the commands of all fifty racers are under way
/// together, and the server takes them one after the other, from whichever
/// racer they come. A take that looked in one command and acted in the next
/// would find the looks of the other racers between its two halves every
/// time, and not once in a thousand. `redis_only` has the stand-in that
/// shows it:
/// `the_race_over_a_network_catches_a_take_that_looks_and_acts_in_two_commands`.
const OVER_A_NETWORK: Race = Race { starts: 4, lap: 8 };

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
fn race<T, F>(length: Race, operation: impl Fn(usize, usize) -> F + Sync) -> Vec<Vec<T>>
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
                        let mut results = Vec::with_capacity(length.items());
                        for start in 0..length.starts {
                            at_the_line.fetch_add(1, Ordering::Release);
                            while started.load(Ordering::Acquire) <= start {
                                std::thread::yield_now();
                            }
                            for item in start * length.lap..(start + 1) * length.lap {
                                results.push(operation(racer, item).await);
                            }
                        }
                        results
                    })
                })
            })
            .collect();
        for start in 0..length.starts {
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
    let keys = IN_PROCESS.fresh_keys();
    let present: Mutex<HashSet<StoreKey>> = Mutex::new(keys.iter().copied().collect());
    // A one-read take in two critical sections.
    let take = |item: usize| {
        let seen = present.lock().unwrap().contains(&keys[item]);
        if seen {
            present.lock().unwrap().remove(&keys[item]);
        }
        seen
    };
    let takes = race(IN_PROCESS, |_, item| std::future::ready(take(item)));
    (0..IN_PROCESS.items())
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
        "no two-step take was caught in {CANARY_ROUNDS} races of {} items: \
         the races prove nothing on this machine",
        IN_PROCESS.items()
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

/// The variable that names the server of the Redis tests, as the user that
/// the service logs in as.
const SERVER: &str = "TEST_REDIS_URL";

/// The variable that names the same server for a user who may do anything.
const ADMINISTRATOR: &str = "TEST_REDIS_ADMIN_URL";

/// More time than any operation of a test takes, on a machine that is busy
/// with other things as well. No test that is given this much is about a
/// store that is slow, and none may fail because one was.
const PATIENCE: Duration = Duration::from_secs(30);

/// The URL that `variable` holds, or `None` where it is not set: then the
/// tests that asked for it have nothing to run against, and pass. That is
/// said once on stderr for each variable, and where `CI` is set it is a
/// failure, because a run that skipped these tests must not pass for a run
/// of them.
///
/// The URL holds a password. No message of a test repeats it.
fn url_of(variable: &'static str) -> Option<String> {
    static SAID: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    if let Some(url) = std::env::var(variable).ok().filter(|url| !url.is_empty()) {
        return Some(url);
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "{variable} is not set, and in CI the tests that need it must not be skipped"
    );
    let mut said = SAID.lock().unwrap_or_else(PoisonError::into_inner);
    if !said.contains(&variable) {
        said.push(variable);
        // Not through the macros that print: the test harness keeps their
        // output to itself for a test that passes, and this line is for
        // whoever reads the run.
        let _ = writeln!(
            io::stderr().lock(),
            "store_contract: {variable} is not set, so the tests that need it were skipped"
        );
    }
    None
}

/// The settings of a service whose store is the server at `url`, which is
/// verified against the certificates of `ca_file` if there is one.
fn redis_settings(url: &str, ca_file: Option<&Path>) -> RedisConfig {
    let mut settings = vec![("ST_REDIS_URL", url.to_owned())];
    if let Some(path) = ca_file {
        settings.push(("ST_REDIS_CA_FILE", path.to_str().unwrap().to_owned()));
    }
    // A setting that is refused is reported by its name and a fixed reason,
    // so this cannot show the URL either.
    let config = Config::load(None, settings).expect("the settings of a test");
    config.redis.expect("a Redis URL selects the Redis store")
}

/// The Redis backend on the server at `url`, with `timeout` for each of its
/// operations. It has to be made on the runtime that it is used on.
fn redis_store_at(url: &str, timeout: Duration) -> Store {
    Store::Redis(RedisStore::new(&redis_settings(url, None), timeout).expect("a store"))
}

/// The Redis backend for the contract, or `None` where no server is named.
fn redis_store() -> Option<Store> {
    Some(redis_store_at(&url_of(SERVER)?, PATIENCE))
}

/// One test per contract function and backend.
///
/// The memory backend runs the sequential tests on a paused clock, so the few
/// of them that let time pass do not wait for it, and the racing tests on a
/// runtime that has worker threads of its own (see `race`).
///
/// The Redis backend runs on the clock of the world, because a server's
/// clock cannot be stopped: its tests wait for the time that they let pass.
/// A sequential test has the one thread that it is started on, so whatever
/// the store logged is logged on that thread, where the test that listens
/// for it listens. Where no server is named there is nothing to test: see
/// `redis_store`.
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
                    super::$race(&super::memory_store(), super::IN_PROCESS).await;
                }
            )+
        }

        mod redis {
            $(
                #[tokio::test]
                async fn $test() {
                    if let Some(store) = super::redis_store() {
                        super::$test(&store).await;
                    }
                }
            )+
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $race() {
                    if let Some(store) = super::redis_store() {
                        super::$race(&store, super::OVER_A_NETWORK).await;
                    }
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
        store
            .put(&key, blob.clone(), ONCE, HOUR, awaited)
            .await
            .unwrap();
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
            store
                .put(&key, pattern(64), reads, ttl, awaited)
                .await
                .unwrap();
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
    assert!(store.take(&key, awaited).await.unwrap().is_none());

    store
        .put(&key, pattern(100), ONCE, HOUR, awaited)
        .await
        .unwrap();
    let taken = take(store, &key).await;
    assert_eq!(taken.blob, pattern(100));
    assert_eq!(taken.remaining, None);
    // That read deleted it. There is no second one, however often it is
    // asked for, and nothing is left to destroy.
    assert!(store.take(&key, awaited).await.unwrap().is_none());
    assert!(!store.delete(&key).await.unwrap());
    assert!(store.take(&key, awaited).await.unwrap().is_none());
}

async fn an_n_read_item_is_delivered_exactly_n_times(store: &Store) {
    for reads in [2, 7, 254] {
        let key = fresh_key();
        let blob = pattern(usize::from(reads));
        store
            .put(&key, blob.clone(), limited(reads), HOUR, awaited)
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
        .put(&key, pattern(40), Reads::Unlimited, HOUR, awaited)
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
        store
            .put(&key, pattern(10), reads, HOUR, awaited)
            .await
            .unwrap();

        pass(SOON).await;
        let first = take(store, &key).await;
        assert!(first.expires_in <= HOUR - SOON, "{:?}", first.expires_in);
        assert!(first.expires_in > HOUR - SLACK, "{:?}", first.expires_in);
        // The very same put again. Had it got in, or had the read before it
        // started the hour again, the next read would find more time left
        // than the bound below allows.
        assert_eq!(
            store.put(&key, pattern(10), reads, HOUR, awaited).await,
            Err(StoreError::Conflict)
        );

        pass(SOON).await;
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
///
/// The items that are counted and those that are not go through it side by
/// side: a store on a server lets no time pass without a wait for it, and
/// one wait is as good for all of them.
async fn an_item_that_has_been_read_still_expires_when_its_put_said(store: &Store) {
    const LIFETIME: Duration = Duration::from_secs(2);
    let mut items = Vec::new();
    for reads in [limited(3), Reads::Unlimited] {
        let (read, destroyed) = (fresh_key(), fresh_key());
        for key in [&read, &destroyed] {
            store
                .put(key, pattern(10), reads, LIFETIME, awaited)
                .await
                .unwrap();
        }
        items.push((read, destroyed));
    }

    pass(LIFETIME / 2).await;
    for (read, destroyed) in &items {
        for key in [read, destroyed] {
            let taken = take(store, key).await;
            assert!(taken.remaining.is_some());
            assert!(taken.expires_in <= LIFETIME / 2, "{:?}", taken.expires_in);
        }
    }

    // A lifetime that the read had started again would last for another
    // second from here.
    pass(LIFETIME / 2).await;
    for (read, destroyed) in &items {
        assert!(store.take(read, awaited).await.unwrap().is_none());
        assert!(!store.delete(destroyed).await.unwrap());
    }
}

async fn delete_destroys_an_item_once(store: &Store) {
    // Nothing was ever there: nothing is destroyed.
    assert!(!store.delete(&fresh_key()).await.unwrap());

    // Whatever reads an item has left, it is gone at once and only once.
    for reads in [ONCE, limited(9), Reads::Unlimited] {
        let key = fresh_key();
        store
            .put(&key, pattern(10), reads, HOUR, awaited)
            .await
            .unwrap();
        assert!(store.delete(&key).await.unwrap());
        assert!(!store.delete(&key).await.unwrap());
        assert!(store.take(&key, awaited).await.unwrap().is_none());
    }

    // The same for an item that has been read before.
    let key = fresh_key();
    store
        .put(&key, pattern(10), limited(3), HOUR, awaited)
        .await
        .unwrap();
    assert_eq!(take(store, &key).await.remaining, Some(limited(2)));
    assert!(store.delete(&key).await.unwrap());
    assert_gone(store, &key).await;

    // An item that has expired is not there to destroy either, though
    // nothing has asked for it since it was put.
    let key = fresh_key();
    store
        .put(&key, pattern(10), ONCE, Duration::from_millis(1), awaited)
        .await
        .unwrap();
    pass(SOON).await;
    assert!(!store.delete(&key).await.unwrap());
}

async fn a_put_under_a_live_key_is_a_conflict_and_changes_nothing(store: &Store) {
    let key = fresh_key();
    store
        .put(&key, pattern(100), limited(4), HOUR, awaited)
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
            store.put(&key, blob, reads, ttl, awaited).await,
            Err(StoreError::Conflict)
        );
    }

    // The first item is as it was: its bytes, its counter where it stood,
    // and its lifetime neither cut short nor drawn out.
    pass(SOON).await;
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
    store
        .put(&key, pattern(1), ONCE, HOUR, awaited)
        .await
        .unwrap();

    // Consumed.
    assert_eq!(take(store, &key).await.blob, pattern(1));
    store
        .put(&key, pattern(2), limited(2), HOUR, awaited)
        .await
        .unwrap();
    let second = take(store, &key).await;
    assert_eq!(second.blob, pattern(2));
    assert_eq!(second.remaining, Some(ONCE));

    // Destroyed.
    assert!(store.delete(&key).await.unwrap());
    store
        .put(
            &key,
            pattern(3),
            Reads::Unlimited,
            Duration::from_millis(1),
            awaited,
        )
        .await
        .unwrap();

    // Expired.
    pass(SOON).await;
    store
        .put(&key, pattern(4), limited(2), HOUR, awaited)
        .await
        .unwrap();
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
            .put(&key, pattern(10), Reads::Unlimited, ttl, awaited)
            .await
            .unwrap();
        pass(SOON).await;
        assert_gone(store, &key).await;
        // And an item that has expired is no longer in the way.
        store
            .put(&key, pattern(11), ONCE, HOUR, awaited)
            .await
            .unwrap();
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
        .put(&key, pattern(40), limited(2), HOUR, awaited)
        .await
        .unwrap();
    assert_eq!(
        store.put(&key, pattern(40), ONCE, HOUR, awaited).await,
        Err(StoreError::Conflict)
    );
    // A read that leaves a read behind, the last read, and a miss.
    assert_eq!(take(store, &key).await.remaining, Some(ONCE));
    assert_eq!(take(store, &key).await.remaining, None);
    assert!(store.take(&key, awaited).await.unwrap().is_none());
    // An item that expired, found by a read.
    store
        .put(&key, pattern(40), ONCE, Duration::ZERO, awaited)
        .await
        .unwrap();
    pass(SOON).await;
    assert_gone(store, &key).await;
    // A delete, and a delete of nothing.
    store
        .put(&key, pattern(40), Reads::Unlimited, HOUR, awaited)
        .await
        .unwrap();
    assert!(store.delete(&key).await.unwrap());
    assert!(!store.delete(&key).await.unwrap());

    log.assert_silent();
}

/// What the racers that got item number `item` were handed.
fn delivered(takes: &[Vec<Option<Taken>>], item: usize) -> Vec<&Taken> {
    takes
        .iter()
        .filter_map(|racer| racer[item].as_ref())
        .collect()
}

/// One take of a racer, which has to be answered. A racer whose store fails
/// it ends there, and its race with it: a store that has stopped answering
/// would otherwise be waited for once for every item of every racer, which
/// is hours before the test fails.
async fn take_in_a_race(store: &Store, key: &StoreKey) -> Option<Taken> {
    store.take(key, awaited).await.expect("a take of a race")
}

async fn concurrent_takes_of_a_one_read_item_deliver_it_once(store: &Store, length: Race) {
    let keys = length.fresh_keys();
    for (item, key) in keys.iter().enumerate() {
        store
            .put(key, numbered(item), ONCE, HOUR, awaited)
            .await
            .unwrap();
    }
    let takes = race(length, |_, item| take_in_a_race(store, &keys[item]));
    for (item, key) in keys.iter().enumerate() {
        let delivered = delivered(&takes, item);
        assert_eq!(delivered.len(), 1, "item {item}");
        assert_eq!(delivered[0].blob, numbered(item));
        assert_eq!(delivered[0].remaining, None);
        assert_gone(store, key).await;
    }
}

async fn concurrent_takes_of_a_seven_read_item_deliver_it_seven_times(store: &Store, length: Race) {
    let keys = length.fresh_keys();
    for (item, key) in keys.iter().enumerate() {
        store
            .put(key, numbered(item), limited(7), HOUR, awaited)
            .await
            .unwrap();
    }
    let takes = race(length, |_, item| take_in_a_race(store, &keys[item]));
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

async fn concurrent_puts_under_one_key_store_exactly_one(store: &Store, length: Race) {
    let keys = length.fresh_keys();
    // Every racer puts a blob of its own under every key. The blobs are made
    // beforehand, so that a racer spends its lap in the store and not on them.
    let blobs: Vec<Bytes> = (0..RACERS).map(|racer| pattern(racer + 1)).collect();
    let puts = race(length, |racer, item| {
        let put = store.put(&keys[item], blobs[racer].clone(), ONCE, HOUR, awaited);
        async move {
            let put = put.await;
            // Stored, or refused for the item that is there. A racer whose
            // store fails it ends here: see `take_in_a_race`.
            assert!(matches!(put, Ok(()) | Err(StoreError::Conflict)), "{put:?}");
            put
        }
    });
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

async fn takes_racing_deletes_have_exactly_one_winner(store: &Store, length: Race) {
    /// Whether this racer got the item. Half of them try to read it and the
    /// other half to destroy it.
    async fn read_or_destroy(store: &Store, key: &StoreKey, racer: usize) -> bool {
        if racer.is_multiple_of(2) {
            store.take(key, awaited).await.unwrap().is_some()
        } else {
            store.delete(key).await.unwrap()
        }
    }

    let keys = length.fresh_keys();
    for key in &keys {
        store
            .put(key, pattern(8), ONCE, HOUR, awaited)
            .await
            .unwrap();
    }
    let wins = race(length, |racer, item| {
        read_or_destroy(store, &keys[item], racer)
    });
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

    /// What an item of `len` bytes costs against the quota: a chunk for
    /// every [`CHUNK_DATA`] bytes or part of them, and one for an empty blob.
    fn charge(len: usize) -> u64 {
        let chunks = len.div_ceil(CHUNK_DATA).max(1);
        u64::try_from(chunks).unwrap() * CHUNK_BYTES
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
            store
                .put(&key, pattern(10), ONCE, HOUR, awaited)
                .await
                .unwrap();
            store
                .put(&fresh_key(), pattern(10), ONCE, HOUR, awaited)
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
                .put(key, pattern(10), Reads::Unlimited, seconds(60), awaited)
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
        assert!(store.take(&read, awaited).await.unwrap().is_none());
        assert!(!store.delete(&destroyed).await.unwrap());
        store
            .put(&reused, pattern(11), ONCE, HOUR, awaited)
            .await
            .unwrap();
        assert_eq!(take(&store, &reused).await.blob, pattern(11));
    }

    #[tokio::test(start_paused = true)]
    async fn the_lifetime_left_shrinks_as_time_passes() {
        let store = with_quota(ROOMY);
        let key = fresh_key();
        store
            .put(&key, pattern(10), Reads::Unlimited, seconds(100), awaited)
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
            .put(&key, pattern(10), limited(3), seconds(100), awaited)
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
            store
                .put(&key, blob.clone(), ONCE, Duration::MAX, awaited)
                .await,
            Err(StoreError::Unavailable(StoreErrorKind::Internal))
        );
        // Nothing was stored and nothing was charged.
        assert!(blob.is_unique());
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
        assert_gone(&store, &key).await;
        store
            .put(&key, blob, ONCE, 30 * 24 * HOUR, awaited)
            .await
            .unwrap();
        assert_all_but_a_moment_is_left(take(&store, &key).await.expires_in, 30 * 24 * HOUR);
    }

    /// The memory store answers every operation on the spot. No put and
    /// no take of it ever waits for a turn, so there is no moment at which
    /// whoever asked could have gone, and it asks nobody whether they
    /// still wait: what it is given to ask with is never called.
    #[tokio::test(start_paused = true)]
    async fn a_memory_store_never_asks_whether_anybody_still_waits() {
        fn never_asked() -> bool {
            panic!("the memory store asked whether anybody waits")
        }
        let store = with_quota(ROOMY);
        let key = fresh_key();
        let stored = store.put(&key, pattern(40), limited(2), HOUR, never_asked);
        stored.await.unwrap();
        let taken = store.take(&key, never_asked).await.unwrap().unwrap();
        assert_eq!(taken.blob, pattern(40));
        assert_eq!(taken.remaining, Some(ONCE));
        // Not where there is nothing to do either: a put that is refused,
        // and a take that finds nothing.
        let refused = store.put(&key, pattern(40), ONCE, HOUR, never_asked);
        assert_eq!(refused.await, Err(StoreError::Conflict));
        let missing = store.take(&fresh_key(), never_asked).await;
        assert!(missing.unwrap().is_none());
    }

    /// The sweeper comes round every thirty seconds, beside whatever else
    /// the store is asked to do. It takes nothing that is live, and it
    /// never ends by itself. (What it does drop cannot be seen from here:
    /// the unit tests of the store pin that.)
    #[tokio::test(start_paused = true)]
    async fn maintenance_takes_nothing_live_and_never_ends_by_itself() {
        // Room for three items of a hundred bytes, and not a byte more.
        let store = Arc::new(with_quota(3 * charge(100)));
        let sweeper = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.run_maintenance().await }
        });
        // The sweeper starts its first wait now, so it sweeps at 30 s, 60 s, ...
        tokio::task::yield_now().await;

        let third = fresh_key();
        for (key, ttl) in [(&fresh_key(), 10), (&fresh_key(), 10), (&third, 45)] {
            store
                .put(key, pattern(100), limited(2), seconds(ttl), awaited)
                .await
                .unwrap();
        }

        // After the sweep at 30 seconds two items have been dead for a
        // while and the third is as it was.
        tokio::time::sleep(seconds(31)).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(1));
        let taken = take(&store, &third).await;
        assert_eq!(taken.blob, pattern(100));
        assert_eq!(taken.expires_in, seconds(14));
        // The room of the two is free: two more items fit, and no third,
        // because the item that is still live keeps its place.
        for _ in 0..2 {
            store
                .put(&fresh_key(), pattern(100), ONCE, HOUR, awaited)
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .put(&fresh_key(), Bytes::new(), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );

        // The sweep at 60 seconds finds the item that expired at 45, and
        // leaves the two that have an hour.
        tokio::time::sleep(seconds(30)).await;
        assert_gone(&store, &third).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(2));
        store
            .put(&fresh_key(), pattern(100), ONCE, HOUR, awaited)
            .await
            .unwrap();
        // Maintenance never ends by itself.
        assert!(!sweeper.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn the_items_lost_at_shutdown_are_the_live_ones() {
        let store = with_quota(ROOMY);
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
        let (twice, once, destroyed) = (fresh_key(), fresh_key(), fresh_key());
        store
            .put(&twice, pattern(1), limited(2), seconds(10), awaited)
            .await
            .unwrap();
        store
            .put(&once, pattern(2), ONCE, HOUR, awaited)
            .await
            .unwrap();
        store
            .put(&destroyed, pattern(3), ONCE, HOUR, awaited)
            .await
            .unwrap();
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
    async fn every_item_is_charged_the_chunks_that_it_takes() {
        // An empty blob takes one chunk, and a quota that is a byte short of
        // a chunk holds nothing at all.
        let exact = with_quota(CHUNK_BYTES);
        exact
            .put(&fresh_key(), Bytes::new(), ONCE, HOUR, awaited)
            .await
            .unwrap();
        let short = with_quota(CHUNK_BYTES - 1);
        assert_eq!(
            short
                .put(&fresh_key(), Bytes::new(), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );

        // A chunk holds `CHUNK_DATA` bytes, and a byte more takes another.
        for (len, chunks) in [
            (1, 1),
            (CHUNK_DATA, 1),
            (CHUNK_DATA + 1, 2),
            (3 * CHUNK_DATA, 3),
            (3 * CHUNK_DATA + 1, 4),
        ] {
            assert_eq!(charge(len), chunks * CHUNK_BYTES, "{len} bytes");
            let exact = with_quota(charge(len));
            let key = fresh_key();
            exact
                .put(&key, pattern(len), ONCE, HOUR, awaited)
                .await
                .unwrap();
            // That was all the room there is.
            assert_eq!(
                exact
                    .put(&fresh_key(), Bytes::new(), ONCE, HOUR, awaited)
                    .await,
                Err(StoreError::Full),
                "{len} bytes"
            );
            assert_eq!(take(&exact, &key).await.blob, pattern(len));
            let short = with_quota(charge(len) - 1);
            assert_eq!(
                short
                    .put(&fresh_key(), pattern(len), ONCE, HOUR, awaited)
                    .await,
                Err(StoreError::Full),
                "{len} bytes"
            );
        }

        // Three items of a hundred bytes need three chunks, whatever reads
        // they allow.
        for (quota, fit) in [(3 * charge(100), 3), (3 * charge(100) - 1, 2)] {
            let store = with_quota(quota);
            let mut stored = 0;
            for reads in [ONCE, limited(200), Reads::Unlimited, ONCE] {
                match store
                    .put(&fresh_key(), pattern(100), reads, HOUR, awaited)
                    .await
                {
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
        // Three chunks.
        let store = with_quota(3 * CHUNK_BYTES);
        let (first, second) = (fresh_key(), fresh_key());
        store
            .put(&first, pattern(100), ONCE, HOUR, awaited)
            .await
            .unwrap();
        // What is left is two chunks: room for a blob of twice `CHUNK_DATA`
        // bytes, to the byte.
        assert_eq!(
            store
                .put(&second, pattern(2 * CHUNK_DATA + 1), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );
        store
            .put(&second, pattern(2 * CHUNK_DATA), ONCE, HOUR, awaited)
            .await
            .unwrap();
        // Now there is no room at all, not even for nothing.
        assert_eq!(
            store
                .put(&fresh_key(), Bytes::new(), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );
        assert_eq!(take(&store, &first).await.blob, pattern(100));
        assert_eq!(take(&store, &second).await.blob, pattern(2 * CHUNK_DATA));

        // The same for an item that has the store to itself.
        let alone = with_quota(CHUNK_BYTES);
        assert_eq!(
            alone
                .put(&first, pattern(CHUNK_DATA + 1), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );
        alone
            .put(&first, pattern(CHUNK_DATA), ONCE, HOUR, awaited)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_store_refuses_the_put_and_leaves_everything_as_it_was() {
        // Room for the two items below, and one byte short of a chunk for a
        // third.
        let store = with_quota(charge(100) + charge(200) + charge(100) - 1);
        let (counted, unlimited, refused) = (fresh_key(), fresh_key(), fresh_key());
        store
            .put(&counted, pattern(100), limited(3), HOUR, awaited)
            .await
            .unwrap();
        store
            .put(
                &unlimited,
                pattern(200),
                Reads::Unlimited,
                seconds(90),
                awaited,
            )
            .await
            .unwrap();
        assert_eq!(take(&store, &counted).await.remaining, Some(limited(2)));

        // This needs a chunk, and what is left is a byte short of one.
        let blob = pattern(100);
        assert_eq!(
            store.put(&refused, blob.clone(), ONCE, HOUR, awaited).await,
            Err(StoreError::Full)
        );
        // Under a key that is taken it is a conflict, room or no room.
        assert_eq!(
            store.put(&counted, blob.clone(), ONCE, HOUR, awaited).await,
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
            .put(&first, pattern(100), limited(2), HOUR, awaited)
            .await
            .unwrap();
        assert_eq!(
            store.put(&second, pattern(100), ONCE, HOUR, awaited).await,
            full
        );

        // A read that leaves reads behind frees nothing; the last one does.
        take(&store, &first).await;
        assert_eq!(
            store.put(&second, pattern(100), ONCE, HOUR, awaited).await,
            full
        );
        take(&store, &first).await;
        store
            .put(&second, pattern(100), ONCE, HOUR, awaited)
            .await
            .unwrap();

        // A delete.
        assert_eq!(
            store.put(&third, pattern(100), ONCE, HOUR, awaited).await,
            full
        );
        assert!(store.delete(&second).await.unwrap());
        store
            .put(&third, pattern(100), ONCE, seconds(60), awaited)
            .await
            .unwrap();

        // An expiry, at the deadline and not before. No sweeper runs here:
        // the put that needs the room drops the expired item itself.
        advance(seconds(60) - Duration::from_nanos(1)).await;
        assert_eq!(
            store.put(&fourth, pattern(100), ONCE, HOUR, awaited).await,
            full
        );
        advance(Duration::from_nanos(1)).await;
        store
            .put(&fourth, pattern(100), ONCE, HOUR, awaited)
            .await
            .unwrap();
        assert_eq!(take(&store, &fourth).await.blob, pattern(100));
    }

    #[tokio::test(start_paused = true)]
    async fn a_put_that_only_fits_once_expired_items_are_dropped_succeeds() {
        // Room for four items of a hundred bytes: four chunks.
        let store = with_quota(4 * charge(100));
        let (long_key, fourth, large) = (fresh_key(), fresh_key(), fresh_key());
        for reads in [ONCE, Reads::Unlimited] {
            store
                .put(&fresh_key(), pattern(100), reads, seconds(10), awaited)
                .await
                .unwrap();
        }
        store
            .put(&long_key, pattern(100), ONCE, seconds(100), awaited)
            .await
            .unwrap();

        // Two items expire. A put that fits as things are needs nothing of
        // theirs.
        advance(seconds(10)).await;
        store
            .put(&fourth, pattern(101), ONCE, HOUR, awaited)
            .await
            .unwrap();

        // The store is full now, and this needs the chunks of both expired
        // items, to the byte. No sweeper runs here: the put drops them.
        let two_chunks = pattern(2 * CHUNK_DATA);
        store
            .put(&large, two_chunks.clone(), ONCE, HOUR, awaited)
            .await
            .unwrap();

        // The live items were never candidates. Nothing has expired now, so
        // the store is simply full.
        assert_eq!(
            store
                .put(&fresh_key(), Bytes::new(), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );
        assert_eq!(take(&store, &long_key).await.blob, pattern(100));
        assert_eq!(take(&store, &fourth).await.blob, pattern(101));
        assert_eq!(take(&store, &large).await.blob, two_chunks);
    }

    /// Looking for room and taking it are one step: however many puts arrive
    /// at once, the quota is filled and never overfilled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_puts_fill_the_quota_and_never_overfill_it() {
        // One store for each item of the race, with room for three of the
        // fifty blobs that are put into it at once, each under its own key.
        let stores: Vec<Store> = (0..IN_PROCESS.items())
            .map(|_| with_quota(3 * charge(100)))
            .collect();
        let keys: Vec<StoreKey> = (0..RACERS).map(|_| fresh_key()).collect();
        let blob = pattern(100);
        let puts = race(IN_PROCESS, |racer, item| {
            stores[item].put(&keys[racer], blob.clone(), ONCE, HOUR, awaited)
        });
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

        assert_eq!(
            store
                .put(&fresh_key(), pattern(10), ONCE, Duration::MAX, awaited)
                .await,
            Err(StoreError::Unavailable(StoreErrorKind::Internal))
        );
        store
            .put(&fresh_key(), pattern(10), ONCE, seconds(10), awaited)
            .await
            .unwrap();
        assert_eq!(
            store
                .put(&fresh_key(), pattern(10), ONCE, HOUR, awaited)
                .await,
            Err(StoreError::Full)
        );
        // A put drops the expired item to make room: there is room for one
        // and no more. The sweep at 30 seconds drops the one that took its
        // place and expired at 20.
        tokio::time::sleep(seconds(10)).await;
        store
            .put(&fresh_key(), pattern(10), ONCE, seconds(10), awaited)
            .await
            .unwrap();
        tokio::time::sleep(seconds(21)).await;
        assert_eq!(store.items_lost_at_shutdown(), Some(0));
        assert!(!sweeper.is_finished());

        log.assert_silent();
    }

    // ----- buffers -----

    /// The store keeps a blob in chunks of its own. So it copies what a put
    /// brings and lets go of the buffer, and it hands out a buffer of its
    /// own for every read, which nobody else holds and which nothing that
    /// the store does later can change.
    #[tokio::test(start_paused = true)]
    async fn a_blob_is_copied_into_the_store_and_out_of_it() {
        let store = with_quota(ROOMY);
        let key = fresh_key();
        let len = 3 * CHUNK_DATA + 100;
        let blob = pattern(len);
        store
            .put(&key, blob.clone(), limited(2), HOUR, awaited)
            .await
            .unwrap();
        // The store has no hold on the buffer it was given.
        assert!(blob.is_unique());

        // Two reads that are both still held are two buffers, and neither
        // is the one that was put. The store has no hold on them either.
        let first = take(&store, &key).await.blob;
        let last = take(&store, &key).await.blob;
        assert!(first == blob && last == blob);
        assert_ne!(first.as_ptr(), blob.as_ptr());
        assert_ne!(first.as_ptr(), last.as_ptr());
        assert!(first.is_unique() && last.is_unique());

        // The last read took the item out. The next one of that size gets
        // its chunks, and what was read before is not changed by that.
        let other = Bytes::from(vec![0xEE; len]);
        store
            .put(&key, other.clone(), ONCE, HOUR, awaited)
            .await
            .unwrap();
        assert!(first == blob && last == blob);

        // A refused put lets go of its buffer as well, and so does one
        // whose item is destroyed or expires.
        assert_eq!(
            store.put(&key, blob.clone(), ONCE, HOUR, awaited).await,
            Err(StoreError::Conflict)
        );
        assert!(blob.is_unique());
        assert!(other.is_unique());
        assert!(take(&store, &key).await.blob == other);
    }
}

// ---------------------------------------------------------------------------
// The Redis backend only
// ---------------------------------------------------------------------------

mod redis_only {
    // The crate by its full name: `redis` alone is the module of the contract
    // tests of this backend.
    use ::redis::{
        AsyncConnectionConfig, Client, Cmd, FromRedisValue, IntoConnectionInfo as _,
        aio::MultiplexedConnection, cmd,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream},
        sync::watch,
        task::JoinHandle,
        time::Instant,
    };

    use super::*;

    /// No answer in time, for a command that was never sent.
    const TIMEOUT: StoreError = StoreError::Unavailable(StoreErrorKind::Timeout);
    const NO_CONNECTION: StoreError = StoreError::Unavailable(StoreErrorKind::Connection);
    /// No answer in time, and the connection lost, for a command that was
    /// sent: nothing is known of what became of it.
    const UNANSWERED: StoreError = StoreError::Unanswered(StoreErrorKind::Timeout);
    const CUT_OFF: StoreError = StoreError::Unanswered(StoreErrorKind::Connection);
    const REFUSED_FOR_GOOD: StoreError = StoreError::Fatal(StoreErrorKind::Auth);

    // ----- the server, and other ways to it -----

    /// The parts of the URL of the tests' server, so that a test can name
    /// the same server in another way: through a proxy of its own, with
    /// another password, or as another user.
    #[derive(Clone)]
    struct Address {
        user: String,
        password: String,
        host: String,
        port: u16,
    }

    impl Address {
        /// The parts of `redis://[user[:password]@]host[:port]`. Nothing
        /// here shows the URL when it does not have that form.
        fn of(url: &str) -> Self {
            let rest = url.strip_prefix("redis://").expect(
                "the tests of redis_only put a proxy of their own before the server and \
                 read what passes through it, so TEST_REDIS_URL has to begin with redis://",
            );
            let authority = rest.split('/').next().unwrap();
            let (login, endpoint) = authority.rsplit_once('@').unwrap_or(("", authority));
            let (user, password) = login.split_once(':').unwrap_or((login, ""));
            let (host, port) = match endpoint.rsplit_once(':') {
                Some((host, port)) if !port.ends_with(']') => (host, port.parse().unwrap()),
                _ => (endpoint, 6379),
            };
            Self {
                user: user.to_owned(),
                password: password.to_owned(),
                host: host.to_owned(),
                port,
            }
        }

        /// `user:password@`, or nothing for a server that asks for neither.
        fn login(&self) -> String {
            if self.user.is_empty() && self.password.is_empty() {
                String::new()
            } else {
                format!("{}:{}@", self.user, self.password)
            }
        }

        fn url(&self) -> String {
            format!("redis://{}{}:{}", self.login(), self.host, self.port)
        }

        /// The URL of this server for whoever is to reach it through what
        /// listens on `front`, in the clear.
        fn through(&self, front: SocketAddr) -> String {
            format!("redis://{}{front}", self.login())
        }

        /// A connection to the server itself.
        async fn connect(&self) -> TcpStream {
            let host = self.host.trim_matches(['[', ']']);
            TcpStream::connect((host, self.port))
                .await
                .expect("the tests' server should be there")
        }
    }

    /// The server of the tests, or `None` where none is named.
    fn server() -> Option<Address> {
        url_of(SERVER).map(|url| Address::of(&url))
    }

    /// The key that an item is stored under, as the tests work it out: this
    /// is the format, said a second time.
    fn stored_under(key: &StoreKey) -> String {
        format!("st1:{}", key.hex())
    }

    /// A connection of the tests' own, for what no store can be asked to
    /// do: to store what a store would never store, and to look at what is
    /// stored.
    #[derive(Clone)]
    struct Wire(MultiplexedConnection);

    impl Wire {
        /// Logs in as the user of `url`, with nothing but the login, as
        /// the store does: the application's user may send no greeting.
        async fn open(url: &str) -> Self {
            // None of the library's errors is shown. Their texts can
            // repeat what they are about.
            let server = url
                .into_connection_info()
                .unwrap_or_else(|_| panic!("the URL of a test should be one"));
            let quiet = server.redis_settings().clone().set_skip_set_lib_name();
            let client = Client::open(server.set_redis_settings(quiet))
                .unwrap_or_else(|_| panic!("the URL of a test should be one"));
            let patient = AsyncConnectionConfig::new()
                .set_connection_timeout(Some(PATIENCE))
                .set_response_timeout(Some(PATIENCE));
            let connection = client
                .get_multiplexed_async_connection_with_config(&patient)
                .await
                .unwrap_or_else(|_| panic!("the tests' server should take this login"));
            Self(connection)
        }

        /// One command and its reply, which has to be a `T`.
        async fn ask<T: FromRedisValue>(&mut self, command: &Cmd) -> T {
            command
                .query_async(&mut self.0)
                .await
                .unwrap_or_else(|_| panic!("the server refused a command of the test itself"))
        }

        /// Stores `value` as it is, for ever if no lifetime is given.
        async fn set(&mut self, key: &StoreKey, value: &[u8], lifetime: Option<Duration>) {
            let mut command = cmd("SET");
            command.arg(stored_under(key)).arg(value);
            if let Some(lifetime) = lifetime {
                command.arg("PX").arg(lifetime.as_millis() as u64);
            }
            self.ask::<()>(&command).await;
        }

        /// What is stored under the key of an item, counter and all.
        async fn get(&mut self, key: &StoreKey) -> Option<Vec<u8>> {
            self.ask(cmd("GET").arg(stored_under(key))).await
        }

        /// The milliseconds that the server gives the key: -1 for a key
        /// without a lifetime, -2 where there is no key.
        async fn pttl(&mut self, key: &StoreKey) -> i64 {
            self.ask(cmd("PTTL").arg(stored_under(key))).await
        }

        /// Whether there was a key to remove.
        async fn del(&mut self, key: &StoreKey) -> bool {
            self.ask::<i64>(cmd("DEL").arg(stored_under(key))).await == 1
        }
    }

    /// What a proxy has been told to do to what passes through it, and
    /// what it has seen pass.
    #[derive(Default)]
    struct Passage {
        /// How many of the next `PING`s are answered by closing their
        /// connection, unsent.
        pings_to_cut: AtomicUsize,
        /// Whether the connection of the next `EVAL` is closed in the place
        /// of that command's reply: when the server has carried it out.
        cut_the_next_reply: AtomicBool,
        /// The `PING`s that were passed on to the server.
        pings: AtomicUsize,
        /// The `EVAL`s that were passed on to the server.
        evals: AtomicUsize,
        /// How many connections the proxy has taken so far.
        connections: AtomicUsize,
        /// How many of the first of them are silent: they stay open, and
        /// nothing passes them any more, in either direction.
        silent: AtomicUsize,
    }

    /// Stands between a store and the tests' server, and does to the
    /// connection what a network does: it loses it, or holds up what
    /// crosses it. Otherwise it passes on every byte.
    ///
    /// It reads commands by looking for their names in what the store
    /// sends, which is good enough for the commands of these tests: none
    /// of them stores a blob that spells one.
    struct Proxy {
        address: SocketAddr,
        passage: Arc<Passage>,
        /// While this holds true, nothing that the server says is passed
        /// on.
        held: watch::Sender<bool>,
        accepting: JoinHandle<()>,
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.accepting.abort();
        }
    }

    impl Proxy {
        async fn before(server: &Address) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let passage = Arc::new(Passage::default());
            let (held, _) = watch::channel(false);
            let accepting = tokio::spawn({
                let (server, passage, held) = (server.clone(), Arc::clone(&passage), held.clone());
                async move {
                    while let Ok((store, _)) = listener.accept().await {
                        let (passage, held) = (Arc::clone(&passage), held.subscribe());
                        let number = passage.connections.fetch_add(1, Ordering::SeqCst);
                        let server = server.connect().await;
                        tokio::spawn(Self::pass_on(store, server, passage, held, number));
                    }
                }
            });
            Self {
                address,
                passage,
                held,
                accepting,
            }
        }

        /// One connection of the store, the one that the proxy took as
        /// its `number`th, for as long as both of its ends are there. To
        /// return is to close both.
        async fn pass_on(
            mut store: TcpStream,
            mut server: TcpStream,
            passage: Arc<Passage>,
            mut held: watch::Receiver<bool>,
            number: usize,
        ) {
            let holds = |said: &[u8], command: &[u8]| {
                said.windows(command.len()).any(|window| window == command)
            };
            // A connection that has gone silent takes what it is sent and
            // passes nothing on: it waits here, open, until the test ends.
            let silent = || number < passage.silent.load(Ordering::SeqCst);
            let (mut asked, mut answered) = (vec![0; 64 * 1024], vec![0; 64 * 1024]);
            let mut cut_at_the_reply = false;
            // What the server has said and the store has not been told.
            let mut waiting = Vec::new();
            loop {
                tokio::select! {
                    read = store.read(&mut asked) => {
                        let Ok(len @ 1..) = read else { return };
                        if silent() {
                            return std::future::pending().await;
                        }
                        let said = &asked[..len];
                        if holds(said, b"$4\r\nPING\r\n") {
                            let cut = passage.pings_to_cut.try_update(
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                                |left| left.checked_sub(1),
                            );
                            if cut.is_ok() {
                                return;
                            }
                            passage.pings.fetch_add(1, Ordering::SeqCst);
                        }
                        if holds(said, b"$4\r\nEVAL\r\n") {
                            passage.evals.fetch_add(1, Ordering::SeqCst);
                            cut_at_the_reply |=
                                passage.cut_the_next_reply.swap(false, Ordering::SeqCst);
                        }
                        if server.write_all(said).await.is_err() {
                            return;
                        }
                    }
                    read = server.read(&mut answered) => {
                        let Ok(len @ 1..) = read else { return };
                        if silent() {
                            return std::future::pending().await;
                        }
                        // The server has answered, so it has done what it
                        // was asked to do. The store never hears of it.
                        if cut_at_the_reply {
                            return;
                        }
                        waiting.extend_from_slice(&answered[..len]);
                    }
                    // Whatever is held up waits here, in its order, while
                    // the store's next commands go on to the server.
                    free = async { held.wait_for(|held| !*held).await.is_ok() },
                        if !waiting.is_empty() =>
                    {
                        if !free || store.write_all(&waiting).await.is_err() {
                            return;
                        }
                        waiting.clear();
                    }
                }
            }
        }

        fn cut_the_next_pings(&self, pings: usize) {
            self.passage.pings_to_cut.store(pings, Ordering::SeqCst);
        }

        fn cut_the_reply_of_the_next_take(&self) {
            self.passage
                .cut_the_next_reply
                .store(true, Ordering::SeqCst);
        }

        fn hold_what_the_server_says(&self, held: bool) {
            self.held.send_replace(held);
        }

        /// Every connection that the proxy has by now goes silent, as one
        /// does whose other end is gone without a word, or that crosses a
        /// device which has forgotten it. A connection that is made from
        /// now on passes like any other.
        fn silence_the_connections_so_far(&self) {
            let so_far = self.passage.connections.load(Ordering::SeqCst);
            self.passage.silent.store(so_far, Ordering::SeqCst);
        }

        fn pings(&self) -> usize {
            self.passage.pings.load(Ordering::SeqCst)
        }

        fn evals(&self) -> usize {
            self.passage.evals.load(Ordering::SeqCst)
        }
    }

    /// Which way a link is slow.
    #[derive(Clone, Copy)]
    enum Slow {
        /// What the store sends: a blob on its way to the server.
        ToTheServer,
        /// What the server says: a blob on its way back.
        ToTheStore,
    }

    /// Stands between a store and the tests' server as a link does that is
    /// slow in one direction: what goes that way passes at so many bytes a
    /// second, piece by piece, and what goes the other way passes as it
    /// comes. The two directions do not wait for each other, so a command
    /// reaches the server while a reply is still on its way back.
    struct SlowLink {
        address: SocketAddr,
        accepting: JoinHandle<()>,
    }

    impl Drop for SlowLink {
        fn drop(&mut self) {
            self.accepting.abort();
        }
    }

    impl SlowLink {
        async fn before(server: &Address, slow: Slow, bytes_per_second: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = server.clone();
            let accepting = tokio::spawn(async move {
                while let Ok((store, _)) = listener.accept().await {
                    let (from_the_store, to_the_store) = store.into_split();
                    let (from_the_server, to_the_server) = server.connect().await.into_split();
                    let (up, down) = match slow {
                        Slow::ToTheServer => (Some(bytes_per_second), None),
                        Slow::ToTheStore => (None, Some(bytes_per_second)),
                    };
                    tokio::spawn(Self::pass(from_the_store, to_the_server, up));
                    tokio::spawn(Self::pass(from_the_server, to_the_store, down));
                }
            });
            Self { address, accepting }
        }

        /// One direction of one connection, until either end of it is
        /// gone: each piece is passed on, and then waited for as long as it
        /// takes at `bytes_per_second`.
        async fn pass(
            mut from: tokio::net::tcp::OwnedReadHalf,
            mut to: tokio::net::tcp::OwnedWriteHalf,
            bytes_per_second: Option<usize>,
        ) {
            let mut piece = vec![0; 16 * 1024];
            loop {
                let Ok(len @ 1..) = from.read(&mut piece).await else {
                    return;
                };
                if to.write_all(&piece[..len]).await.is_err() {
                    return;
                }
                if let Some(rate) = bytes_per_second {
                    let seconds = len as f64 / rate as f64;
                    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
                }
            }
        }
    }

    // ----- what a test looks at -----

    /// The lines of the log in the order they were written, each as its
    /// event, and the operation and the kind of the error if it has them.
    fn events(log: &Log) -> Vec<(String, String, String)> {
        log.text()
            .lines()
            .map(|line| {
                let line: serde_json::Value = serde_json::from_str(line).unwrap();
                let text = |field: &str| line[field].as_str().unwrap_or("").to_owned();
                (text("event"), text("op"), text("kind"))
            })
            .collect()
    }

    /// One line of the log as `events` gives it.
    fn event(event: &str, op: &str, kind: &str) -> (String, String, String) {
        (event.to_owned(), op.to_owned(), kind.to_owned())
    }

    /// The tags of the items that the lines of the log name, in the order
    /// the lines were written. A line that names no item has none here.
    fn items(log: &Log) -> Vec<String> {
        log.text()
            .lines()
            .filter_map(|line| {
                let line: serde_json::Value = serde_json::from_str(line).unwrap();
                line["item"].as_str().map(str::to_owned)
            })
            .collect()
    }

    /// Waits until `holds` does, and fails when it has waited in vain.
    async fn until(what: &str, holds: impl Fn() -> bool) {
        let give_up = Instant::now() + PATIENCE;
        while !holds() {
            assert!(Instant::now() < give_up, "waited in vain for {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// What `%41` and its like stand for in a URL.
    fn percent_decoded(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut decoded = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let hex = text.get(at + 1..at + 3);
            match (
                bytes[at],
                hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()),
            ) {
                (b'%', Some(byte)) => {
                    decoded.push(byte);
                    at += 3;
                }
                (byte, _) => {
                    decoded.push(byte);
                    at += 1;
                }
            }
        }
        String::from_utf8_lossy(&decoded).into_owned()
    }

    /// Fails if `shown` gives away anything of the URLs of `logins`, as it
    /// stands in them or as the server is told it, or anything of the
    /// bytes in `stored`.
    ///
    /// What is long enough is looked for in every form that the shared
    /// search knows, piece by piece. A user name or a host of a few
    /// characters is looked for as it is: a piece of it would be found in
    /// any text.
    #[track_caller]
    fn assert_gives_nothing_away(shown: &str, logins: &[&Address], stored: &[&[u8]]) {
        let mut long: Vec<hidden::Hidden> = stored
            .iter()
            .map(|bytes| hidden::hidden("a value that was stored", bytes))
            .collect();
        for login in logins {
            let parts = [
                ("the user name of a URL", &login.user),
                ("the password of a URL", &login.password),
                ("the host of a URL", &login.host),
            ];
            for (what, part) in parts {
                for form in [part.clone(), percent_decoded(part)] {
                    if hidden::squeezed(&form).len() >= hidden::PIECE {
                        long.push(hidden::hidden(what, form.as_bytes()));
                    } else if !form.is_empty() {
                        assert!(!shown.contains(&form), "it holds {what}\n{shown}");
                    }
                }
            }
        }
        hidden::assert_holds_none(shown, &long);
    }

    // ----- what is stored, and what a take makes of what it finds -----

    /// What is on the server is what the format says: under the key of the
    /// item, the counter as one byte and then the blob, with the lifetime
    /// that the put asked for and no other.
    #[tokio::test]
    async fn an_item_is_one_key_whose_value_is_the_counter_and_the_blob() {
        let Some(server) = server() else { return };
        let store = redis_store_at(&server.url(), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let blob = pattern(300);
        let cases = [
            (ONCE, 1_u8, Duration::from_secs(90)),
            (limited(254), 254, HOUR),
            (Reads::Unlimited, 255, 7 * 24 * HOUR),
            // Rounded up to the millisecond: no item goes before its time.
            (limited(2), 2, Duration::from_nanos(90_000_000_001)),
        ];
        for (reads, counter, ttl) in cases {
            let key = fresh_key();
            store
                .put(&key, blob.clone(), reads, ttl, awaited)
                .await
                .unwrap();

            let stored = wire.get(&key).await.unwrap();
            assert_eq!(stored[0], counter);
            assert!(stored[1..] == blob[..]);
            let lifetime = wire.pttl(&key).await;
            let asked_for = i64::try_from(ttl.as_nanos().div_ceil(1_000_000)).unwrap();
            assert!(lifetime <= asked_for, "{lifetime} of {asked_for}");
            assert!(lifetime > asked_for - 60_000, "{lifetime} of {asked_for}");
            assert!(wire.del(&key).await);
        }
    }

    /// What no store would store, each with a lifetime or without one as
    /// said: a counter of zero, no counter at all, and items that would
    /// never expire. A counter that is wrong must never turn into reads,
    /// and an item must never outlive what its sender asked for, so each
    /// is destroyed by the take that finds it and handed to nobody.
    #[tokio::test]
    async fn what_is_no_item_is_destroyed_by_the_take_that_finds_it_and_reported_missing() {
        const BLOB: &[u8] = b"what-nobody-may-be-handed-0123456789";
        let Some(server) = server() else { return };
        let store = redis_store_at(&server.url(), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let with = |counter: &[u8]| [counter, BLOB].concat();
        let planted = [
            ("a counter of zero", with(&[0]), Some(HOUR)),
            ("a counter of zero and no blob", vec![0], Some(HOUR)),
            ("no counter at all", Vec::new(), Some(HOUR)),
            ("one read and no lifetime", with(&[1]), None),
            ("seven reads and no lifetime", with(&[7]), None),
            ("any number of reads and no lifetime", with(&[255]), None),
            ("no counter and no lifetime", Vec::new(), None),
        ];
        for (what, value, lifetime) in planted {
            let key = fresh_key();
            wire.set(&key, &value, lifetime).await;

            // Reported missing, and said once in the log: this is the one
            // thing about an item that only a store gets to see.
            let (log, capturing) = capture_log();
            assert!(
                matches!(store.take(&key, awaited).await, Ok(None)),
                "{what}"
            );
            assert_eq!(
                events(&log),
                [event("store_error", "take", "corrupt")],
                "{what}"
            );
            // The line says which value was destroyed, by the tag of its
            // item: nothing else ever does.
            assert_eq!(items(&log), [key.item_tag().to_string()], "{what}");
            assert_gives_nothing_away(&log.text(), &[&server], &[BLOB]);
            drop(capturing);

            // Destroyed, and not left for a later read.
            assert_eq!(wire.get(&key).await, None, "{what}");
            // From here on it is missing like any other item, which is no
            // news, and its key is free.
            let (log, _capturing) = capture_log();
            assert!(
                matches!(store.take(&key, awaited).await, Ok(None)),
                "{what}"
            );
            assert!(!store.delete(&key).await.unwrap(), "{what}");
            store
                .put(&key, pattern(9), ONCE, HOUR, awaited)
                .await
                .unwrap();
            assert_eq!(take(&store, &key).await.blob, pattern(9));
            log.assert_silent();
        }
    }

    /// A key of this service that holds another type than a string is no
    /// item either, and no command of the service can make one: somebody
    /// else has put it there. The take that finds it destroys it and
    /// reports it missing, like everything else that is no item. Left
    /// alone, it would fail every take of that key for as long as it is
    /// there, and without a lifetime that is for ever.
    ///
    /// The keys are planted as the user of `TEST_REDIS_ADMIN_URL`: the
    /// service's user may store nothing but strings.
    #[tokio::test]
    async fn a_key_of_another_type_is_destroyed_by_the_take_that_finds_it_and_reported_missing() {
        let (Some(server), Some(administrator)) = (server(), url_of(ADMINISTRATOR)) else {
            return;
        };
        let mut administrator = Wire::open(&administrator).await;
        let mut wire = Wire::open(&server.url()).await;
        let store = redis_store_at(&server.url(), PATIENCE);
        let planted: [(&str, &[&str]); 5] = [
            ("a list", &["LPUSH", "a"]),
            ("a hash", &["HSET", "a", "b"]),
            ("a set", &["SADD", "a"]),
            ("a sorted set", &["ZADD", "1", "a"]),
            ("a stream", &["XADD", "*", "a", "b"]),
        ];
        for (what, command) in planted {
            for lifetime in [None, Some(HOUR)] {
                let key = fresh_key();
                let mut plant = cmd(command[0]);
                plant.arg(stored_under(&key)).arg(&command[1..]);
                // Each of these answers with something else.
                administrator.ask::<::redis::Value>(&plant).await;
                if let Some(lifetime) = lifetime {
                    let seconds = lifetime.as_secs();
                    let set = administrator
                        .ask::<i64>(cmd("EXPIRE").arg(stored_under(&key)).arg(seconds))
                        .await;
                    assert_eq!(set, 1, "{what}");
                }

                let (log, capturing) = capture_log();
                assert!(
                    matches!(store.take(&key, awaited).await, Ok(None)),
                    "{what}"
                );
                assert_eq!(
                    events(&log),
                    [event("store_error", "take", "corrupt")],
                    "{what}"
                );
                assert_eq!(items(&log), [key.item_tag().to_string()], "{what}");
                drop(capturing);
                // Destroyed, and its key is free for an item.
                let left = administrator
                    .ask::<i64>(cmd("EXISTS").arg(stored_under(&key)))
                    .await;
                assert_eq!(left, 0, "{what}");
                store
                    .put(&key, pattern(9), ONCE, HOUR, awaited)
                    .await
                    .unwrap();
                assert_eq!(take(&store, &key).await.blob, pattern(9));
                assert_eq!(wire.get(&key).await, None, "{what}");
            }
        }
    }

    /// The counter on the server goes down by one for each read and stops
    /// existing with the last one, the counter for any number of reads
    /// never changes, and no read moves the moment at which the server
    /// will remove the item.
    #[tokio::test]
    async fn a_read_lowers_the_stored_counter_by_one_and_never_touches_the_lifetime() {
        let Some(server) = server() else { return };
        let store = redis_store_at(&server.url(), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let blob = pattern(64);
        let stored_with = |counter: u8| [&[counter][..], &blob[..]].concat();
        let cases = [
            (limited(254), vec![254, 253, 252]),
            (limited(3), vec![3, 2, 1]),
            (Reads::Unlimited, vec![255, 255, 255]),
        ];
        for (reads, counters) in cases {
            let key = fresh_key();
            store
                .put(&key, blob.clone(), reads, HOUR, awaited)
                .await
                .unwrap();
            let mut lifetime = wire.pttl(&key).await;
            for counter in counters {
                assert_eq!(wire.get(&key).await, Some(stored_with(counter)));
                pass(SOON).await;
                let taken = take(&store, &key).await;
                // The blob, without the byte that was stored before it.
                assert_eq!(taken.blob, blob);
                let left = match counter {
                    1 => None,
                    255 => Some(Reads::Unlimited),
                    more => Some(limited(more - 1)),
                };
                assert_eq!(taken.remaining, left);
                if left.is_none() {
                    // The last read took the item with it.
                    assert_eq!(wire.get(&key).await, None);
                    assert_eq!(wire.pttl(&key).await, -2);
                    break;
                }
                // The time that has passed is gone from the lifetime, and
                // the read has put none back: had it stored the value
                // again, the lifetime would be gone, and had it set one,
                // that would be the hour again.
                let after = wire.pttl(&key).await;
                assert!(after <= lifetime - 50, "{after} after {lifetime}");
                assert!(after > lifetime - 60_000, "{after} after {lifetime}");
                lifetime = after;
            }
            wire.del(&key).await;
        }
    }

    /// A put under a key that holds an item changes nothing on the server:
    /// not the bytes, not the counter where the reads so far have left it,
    /// and not the lifetime.
    #[tokio::test]
    async fn a_put_that_is_refused_leaves_what_is_stored_as_it_is() {
        let Some(server) = server() else { return };
        let store = redis_store_at(&server.url(), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let key = fresh_key();
        store
            .put(&key, pattern(100), limited(4), HOUR, awaited)
            .await
            .unwrap();
        assert_eq!(take(&store, &key).await.remaining, Some(limited(3)));
        let stored = wire.get(&key).await.unwrap();
        assert_eq!(stored[0], 3);
        let lifetime = wire.pttl(&key).await;

        pass(SOON).await;
        let refused = [
            (pattern(5), Reads::Unlimited, Duration::ZERO),
            (pattern(5), ONCE, Duration::from_secs(60)),
            (pattern(100), limited(4), 7 * 24 * HOUR),
        ];
        for (blob, reads, ttl) in refused {
            assert_eq!(
                store.put(&key, blob, reads, ttl, awaited).await,
                Err(StoreError::Conflict)
            );
        }

        assert_eq!(wire.get(&key).await, Some(stored));
        // Neither the minute nor the week of the puts that were refused,
        // and not the hour again either.
        let after = wire.pttl(&key).await;
        assert!(after <= lifetime - 50, "{after} after {lifetime}");
        assert!(after > lifetime - 60_000, "{after} after {lifetime}");
        assert!(wire.del(&key).await);
    }

    /// The largest blob that the service takes as it is set up out of the
    /// box. It comes back as it went in: every byte, and no counter before
    /// the first of them.
    #[tokio::test]
    async fn the_largest_blob_comes_back_byte_for_byte_and_without_its_counter() {
        let Some(server) = server() else { return };
        let store = redis_store_at(&server.url(), PATIENCE);
        let defaults = Config::load(None, [("ST_LISTEN", "127.0.0.1:8080")]).unwrap();
        let largest = usize::try_from(defaults.max_secret_bytes).unwrap();
        let blob = pattern(largest);
        let key = fresh_key();
        store
            .put(&key, blob.clone(), limited(2), HOUR, awaited)
            .await
            .unwrap();
        for left in [Some(ONCE), None] {
            let taken = take(&store, &key).await;
            assert_eq!(taken.blob.len(), largest);
            // Not `assert_eq`, which would print megabytes when it fails.
            assert!(taken.blob == blob, "the blob came back changed");
            assert_eq!(taken.remaining, left);
        }
        assert_gone(&store, &key).await;
    }

    // ----- many readers -----

    /// The same race as the contract's, with a connection of its own for
    /// every racer. There the fifty share the one connection of a store, as
    /// the requests of a service do. Here their commands reach the server
    /// by fifty ways, as those of several instances of the service would,
    /// and it is the server alone that puts them in an order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racers_with_a_connection_each_are_handed_an_item_as_often_as_it_allows() {
        let Some(server) = server() else { return };
        let stores: Vec<Store> = (0..RACERS)
            .map(|_| redis_store_at(&server.url(), PATIENCE))
            .collect();
        for (reads, allowed) in [(ONCE, 1), (limited(7), 7)] {
            let keys = OVER_A_NETWORK.fresh_keys();
            for (item, key) in keys.iter().enumerate() {
                stores[0]
                    .put(key, numbered(item), reads, HOUR, awaited)
                    .await
                    .unwrap();
            }
            let takes = race(OVER_A_NETWORK, |racer, item| {
                take_in_a_race(&stores[racer], &keys[item])
            });
            for (item, key) in keys.iter().enumerate() {
                let delivered = delivered(&takes, item);
                assert_eq!(delivered.len(), allowed, "item {item}");
                assert!(delivered.iter().all(|taken| taken.blob == numbered(item)));
                // No two of them saw the counter at the same value.
                let mut left: Vec<u8> = delivered
                    .iter()
                    .map(|taken| taken.remaining.map_or(0, Reads::to_byte))
                    .collect();
                left.sort_unstable();
                let expected: Vec<u8> = (0..allowed).map(|left| left as u8).collect();
                assert_eq!(left, expected, "item {item}");
                assert_gone(&stores[0], key).await;
            }
        }
    }

    /// The races over a network are short, and prove something only if a
    /// take that is not one step would be caught in them. This runs the
    /// race against a stand-in that takes in two commands, one to look and
    /// one to act, over one connection that all racers share.
    ///
    /// As with the stand-in of the in-process race, a race that catches
    /// nothing can be the machine's doing, so it gets `CANARY_ROUNDS` of
    /// them and fails only if none caught it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_race_over_a_network_catches_a_take_that_looks_and_acts_in_two_commands() {
        let Some(server) = server() else { return };
        let wire = Wire::open(&server.url()).await;
        let mut caught = false;
        for _ in 0..CANARY_ROUNDS {
            let keys = OVER_A_NETWORK.fresh_keys();
            for key in &keys {
                wire.clone().set(key, b"\x01once", Some(HOUR)).await;
            }
            let takes = race(OVER_A_NETWORK, |_, item| {
                let (mut wire, key) = (wire.clone(), &keys[item]);
                async move {
                    let seen = wire.get(key).await.is_some();
                    if seen {
                        wire.del(key).await;
                    }
                    seen
                }
            });
            caught |=
                (0..keys.len()).any(|item| takes.iter().filter(|racer| racer[item]).count() > 1);
            if caught {
                break;
            }
        }
        assert!(
            caught,
            "no take in two commands was caught in {CANARY_ROUNDS} races of {} items: \
             the races over a network prove nothing",
            OVER_A_NETWORK.items()
        );
    }

    // ----- one operation at a time -----

    /// Takes that are asked for at once, over a link on which a blob takes
    /// its time on the way back. The server carries a take out when it
    /// arrives, and answers in the order of arrival. Sent all at once, every
    /// one of them would delete its item at once, and the later ones would
    /// run out of time while their blobs waited behind those of the earlier
    /// ones: destroyed, and handed to nobody.
    ///
    /// So a take waits for its turn with nothing sent, and its time counts
    /// from its turn. Each of them ends in one of two ways: it hands out its
    /// item, or its turn did not come in time, and then its item is still
    /// there with its read.
    ///
    /// Here a blob takes half a second and a take has three, to wait and
    /// then to be answered. Of ten takes, six or seven have their turn.
    #[tokio::test]
    async fn takes_that_overlap_on_a_slow_link_wait_their_turn_and_none_is_lost() {
        const BLOB: usize = 256 * 1024;
        const BYTES_PER_SECOND: usize = 2 * BLOB;
        const LIMIT: Duration = Duration::from_secs(3);
        const TAKES: usize = 10;
        let Some(server) = server() else { return };
        let link = SlowLink::before(&server, Slow::ToTheStore, BYTES_PER_SECOND).await;
        let slow = Arc::new(redis_store_at(&server.through(link.address), LIMIT));
        let direct = redis_store_at(&server.url(), PATIENCE);
        let keys: Vec<StoreKey> = (0..TAKES).map(|_| fresh_key()).collect();
        let blob = pattern(BLOB);
        for key in &keys {
            direct
                .put(key, blob.clone(), ONCE, HOUR, awaited)
                .await
                .unwrap();
        }
        // The connection is made first, so that the time of the first take
        // is that of its blob.
        slow.ping().await.unwrap();

        let takes: Vec<JoinHandle<_>> = keys
            .iter()
            .map(|key| {
                let (slow, key) = (Arc::clone(&slow), *key);
                tokio::spawn(async move { slow.take(&key, awaited).await })
            })
            .collect();
        let mut handed_out = 0;
        for (key, taking) in keys.iter().zip(takes) {
            match taking.await.unwrap() {
                Ok(Some(taken)) => {
                    assert!(taken.blob == blob, "another blob than its own");
                    assert_eq!(taken.remaining, None);
                    assert_gone(&direct, key).await;
                    handed_out += 1;
                }
                // Its turn did not come in time, and nothing was sent for
                // it: the item is as it was.
                Err(never_sent) => {
                    assert_eq!(never_sent, TIMEOUT);
                    let kept = take(&direct, key).await;
                    assert!(kept.blob == blob, "another blob than its own");
                    assert_eq!(kept.remaining, None);
                }
                Ok(None) => panic!("an item that was stored is missing"),
            }
        }
        // More than the one that needs no turn, and not all: some waited
        // and were served, and some waited in vain.
        assert!((2..TAKES).contains(&handed_out), "{handed_out}");
    }

    /// A reply that arrives after its operation has given up is handed to
    /// nobody: not to the operation that comes next either, which would
    /// then be handed the blob of another item. The connection that owes
    /// the reply is given up with it, and what comes next has its own.
    ///
    /// And while the server says nothing, nothing more is asked of it: an
    /// operation that comes then is not sent, so it uses up no read.
    #[tokio::test]
    async fn a_reply_that_comes_late_is_handed_to_nobody_and_least_of_all_to_the_next_operation() {
        const LIMIT: Duration = Duration::from_secs(1);
        let Some(server) = server() else { return };
        let proxy = Proxy::before(&server).await;
        let store = redis_store_at(&server.through(proxy.address), LIMIT);
        let mut wire = Wire::open(&server.url()).await;
        let (first, second, third) = (fresh_key(), fresh_key(), fresh_key());
        let blob_of = |key: &StoreKey| Bytes::from(key.hex());
        for key in [&first, &second] {
            let two_reads = limited(2);
            store
                .put(key, blob_of(key), two_reads, HOUR, awaited)
                .await
                .unwrap();
        }

        // The take reaches the server, which carries it out, and its reply
        // is held up for longer than the take has.
        proxy.hold_what_the_server_says(true);
        assert_eq!(store.take(&first, awaited).await.err(), Some(UNANSWERED));
        assert_eq!(wire.get(&first).await.unwrap()[0], 1);
        // While that reply is still owed, the next take is not sent at all:
        // its item keeps both of its reads.
        assert_eq!(store.take(&second, awaited).await.err(), Some(TIMEOUT));
        assert_eq!(wire.get(&second).await.unwrap()[0], 2);

        // The reply is let go. Each operation from here on is answered as
        // itself: the take of another item with that item, a put and a
        // delete with what a put and a delete are answered.
        proxy.hold_what_the_server_says(false);
        let taken = take(&store, &second).await;
        assert_eq!(taken.blob, blob_of(&second));
        assert_eq!(taken.remaining, Some(ONCE));
        store
            .put(&third, blob_of(&third), ONCE, HOUR, awaited)
            .await
            .unwrap();
        assert!(store.delete(&third).await.unwrap());
        assert!(!store.delete(&third).await.unwrap());
        store.ping().await.unwrap();
        // And the read that nobody was handed is used: one is left.
        let last = take(&store, &first).await;
        assert_eq!(last.blob, blob_of(&first));
        assert_eq!(last.remaining, None);
        assert!(store.delete(&second).await.unwrap());
    }

    /// A connection that has gone silent, with nothing closed, is used once
    /// and no more: the operation that gets no reply on it gives it up, and
    /// the next one makes a new connection. A server that can be reached
    /// is so reached again without anybody's help.
    #[tokio::test]
    async fn a_connection_that_has_gone_silent_is_given_up_by_the_operation_that_finds_it_so() {
        const LIMIT: Duration = Duration::from_secs(1);
        let Some(server) = server() else { return };
        let proxy = Proxy::before(&server).await;
        let store = redis_store_at(&server.through(proxy.address), LIMIT);
        let key = fresh_key();
        store
            .put(&key, pattern(40), ONCE, HOUR, awaited)
            .await
            .unwrap();

        proxy.silence_the_connections_so_far();
        let started = Instant::now();
        assert_eq!(store.delete(&fresh_key()).await, Err(UNANSWERED));
        assert!(started.elapsed() >= LIMIT);
        // At once, on a connection of its own.
        let taken = take(&store, &key).await;
        assert_eq!(taken.blob, pattern(40));
        store.ping().await.unwrap();
        assert!(store.is_up());
    }

    /// A take whose requester has gone by the time its turn comes is not
    /// sent to the server: the item keeps the read that the take would
    /// have used up for nobody. The store says that it sent nothing for
    /// want of anybody waiting, which is no failure of the server.
    ///
    /// Here the reply to a first take is held up, a second take waits
    /// behind it, and whoever asked for the second leaves meanwhile.
    #[tokio::test]
    async fn a_take_that_nobody_waits_for_when_its_turn_comes_is_not_sent() {
        let Some(server) = server() else { return };
        let proxy = Proxy::before(&server).await;
        let store = redis_store_at(&server.through(proxy.address), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let (first, second) = (fresh_key(), fresh_key());
        for key in [&first, &second] {
            store
                .put(key, pattern(40), limited(2), HOUR, awaited)
                .await
                .unwrap();
        }

        proxy.hold_what_the_server_says(true);
        let waits = AtomicBool::new(true);
        let leaving = async {
            until("the first take to reach the server", || proxy.evals() == 1).await;
            waits.store(false, Ordering::SeqCst);
            proxy.hold_what_the_server_says(false);
        };
        // In the order in which they are written here: the first take has
        // the first turn, and the second waits for the next.
        let (taken, abandoned, ()) = tokio::join!(
            store.take(&first, awaited),
            store.take(&second, || waits.load(Ordering::SeqCst)),
            leaving
        );
        assert_eq!(taken.unwrap().unwrap().remaining, Some(ONCE));
        assert_eq!(abandoned.err(), Some(StoreError::Abandoned));
        // One take went to the server, and the second item has both of
        // its reads.
        assert_eq!(proxy.evals(), 1);
        assert_eq!(wire.get(&second).await.unwrap()[0], 2);
        assert!(store.is_up());
        for key in [&first, &second] {
            assert!(store.delete(key).await.unwrap());
        }
    }

    /// A put whose requester has gone by the time its turn comes is not
    /// sent to the server either: nothing is stored for somebody who is no
    /// longer there to be told under which id. The store says the same of
    /// it as of such a take.
    ///
    /// Here the reply to a take is held up, a put waits behind it, and
    /// whoever asked for the put leaves meanwhile.
    #[tokio::test]
    async fn a_put_that_nobody_waits_for_when_its_turn_comes_is_not_sent() {
        let Some(server) = server() else { return };
        let proxy = Proxy::before(&server).await;
        let store = redis_store_at(&server.through(proxy.address), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let (first, second) = (fresh_key(), fresh_key());
        store
            .put(&first, pattern(40), limited(2), HOUR, awaited)
            .await
            .unwrap();

        proxy.hold_what_the_server_says(true);
        let waits = AtomicBool::new(true);
        let leaving = async {
            until("the take to reach the server", || proxy.evals() == 1).await;
            waits.store(false, Ordering::SeqCst);
            proxy.hold_what_the_server_says(false);
        };
        let still_waits = || waits.load(Ordering::SeqCst);
        // In the order in which they are written here: the take has the
        // first turn, and the put waits for the next.
        let (taken, abandoned, ()) = tokio::join!(
            store.take(&first, awaited),
            store.put(&second, pattern(40), ONCE, HOUR, still_waits),
            leaving
        );
        assert_eq!(taken.unwrap().unwrap().remaining, Some(ONCE));
        assert_eq!(abandoned, Err(StoreError::Abandoned));
        // Nothing was stored under its key, and the store works on.
        assert_eq!(wire.get(&second).await, None);
        assert!(store.is_up());
        assert!(store.delete(&first).await.unwrap());
        assert!(!store.delete(&second).await.unwrap());
    }

    // ----- a network that fails -----

    /// A take whose reply never arrives is an error that says so: nothing
    /// is known of the take. Here the server has counted the read, and
    /// neither the store nor the library sends the command a second time
    /// to find out. A second take would use up a second read, or report as
    /// missing what the first one took.
    #[tokio::test]
    async fn a_take_whose_reply_is_lost_is_an_error_and_is_not_sent_again() {
        const BLOB: &[u8] = b"read-by-the-server-and-by-nobody-else";
        let Some(server) = server() else { return };
        let proxy = Proxy::before(&server).await;
        let store = redis_store_at(&server.through(proxy.address), PATIENCE);
        let mut wire = Wire::open(&server.url()).await;
        let (once, thrice) = (fresh_key(), fresh_key());
        let blob = Bytes::from_static(BLOB);
        store
            .put(&once, blob.clone(), ONCE, HOUR, awaited)
            .await
            .unwrap();
        store
            .put(&thrice, blob.clone(), limited(3), HOUR, awaited)
            .await
            .unwrap();

        let (log, _capturing) = capture_log();
        for (takes, key) in [(1, &once), (2, &thrice)] {
            proxy.cut_the_reply_of_the_next_take();
            let lost = store.take(key, awaited).await.err();
            assert_eq!(lost, Some(CUT_OFF));
            // The command went to the server once.
            assert_eq!(proxy.evals(), takes);
            assert_gives_nothing_away(&format!("{lost:?}"), &[&server], &[BLOB]);
        }
        // And the server carried it out once: the item with one read is
        // gone, and the item with three has two left.
        assert_eq!(wire.get(&once).await, None);
        assert_eq!(wire.get(&thrice).await.unwrap()[0], 2);

        // The next operation works without anybody's help: it makes a new
        // connection, and logs in on it.
        let taken = take(&store, &thrice).await;
        assert_eq!(taken.blob, blob);
        assert_eq!(taken.remaining, Some(ONCE));
        assert_eq!(proxy.evals(), 3);
        assert!(store.take(&once, awaited).await.unwrap().is_none());
        assert!(store.delete(&thrice).await.unwrap());
        // What became of these operations is for the request to log.
        log.assert_silent();
    }

    /// Accepts connections and never answers on any of them.
    async fn silent_listener() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let listening = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((connection, _)) = listener.accept().await {
                kept.push(connection);
            }
        });
        (address, listening)
    }

    /// A server that takes a connection and then says nothing holds up no
    /// operation for longer than the operation's own time, whatever the
    /// operation is waiting for: its turn on the connection, or the answer
    /// to what a new connection is told first, which is the login or a
    /// ping. The two are one wait, and the operation's limit is the time of
    /// both. And none of them is sent: a connection that has answered
    /// nothing is asked for nothing else.
    ///
    /// This needs no server but its own.
    #[tokio::test]
    async fn no_operation_waits_longer_than_its_limit_for_a_server_that_says_nothing() {
        const LIMIT: Duration = Duration::from_millis(500);
        // Well before the library gives up its attempt to connect, which
        // would otherwise be what ends these.
        const TOO_LATE: Duration = Duration::from_millis(2_500);
        let (address, _listening) = silent_listener().await;
        let nobody = Address {
            user: "somebody-who-is-not-there".to_owned(),
            password: "a-password-for-nobody-0123456789".to_owned(),
            host: address.ip().to_string(),
            port: address.port(),
        };
        let (log, _capturing) = capture_log();
        for url in [format!("redis://{address}"), nobody.url()] {
            let store = redis_store_at(&url, LIMIT);
            let key = fresh_key();
            let started = Instant::now();
            // All four at once. One has the connection for as long as its
            // limit, and the others wait as long for a turn. One of them
            // may have its turn just as it gives up, and has no time left
            // then for a connection of its own.
            let (put, taken, deleted, ping) = tokio::join!(
                store.put(&key, pattern(10), ONCE, HOUR, awaited),
                store.take(&key, awaited),
                store.delete(&key),
                store.ping(),
            );
            let waited = started.elapsed();
            let failures = [put.err(), taken.err(), deleted.err(), ping.err()];
            assert_eq!(failures, [Some(TIMEOUT); 4]);
            assert!(waited >= LIMIT, "{waited:?}");
            assert!(waited < TOO_LATE, "{waited:?}");
            // An operation that failed says nothing about the store: only
            // the monitor's pings do.
            assert!(store.is_up());
            assert_gives_nothing_away(&format!("{failures:?}"), &[&nobody], &[]);
        }
        log.assert_silent();
    }

    /// Where nothing listens, an operation fails at once and for now: the
    /// server may be there for the next one.
    ///
    /// This needs no server at all.
    #[tokio::test]
    async fn a_server_that_is_not_there_is_unavailable_and_not_refused_for_good() {
        // Port 0 is the one port that nothing can listen on, on any system
        // and whatever else runs on this machine: a connection to it fails
        // at once. A port that was merely found free could be taken a
        // moment later, by another test of this very file.
        let nobody = Address {
            user: "somebody-who-is-not-there".to_owned(),
            password: "a-password-for-nobody-0123456789".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 0,
        };
        let store = redis_store_at(&nobody.url(), PATIENCE);
        let key = fresh_key();
        let (log, _capturing) = capture_log();
        // The ping more than once: an attempt to connect that failed is
        // followed by another, for the next operation that asks.
        let failures = [
            store.ping().await.err(),
            store.ping().await.err(),
            store.ping().await.err(),
            store
                .put(&key, pattern(10), ONCE, HOUR, awaited)
                .await
                .err(),
            store.take(&key, awaited).await.err(),
            store.delete(&key).await.err(),
        ];
        assert_eq!(failures, [Some(NO_CONNECTION); 6]);
        assert!(store.is_up());
        assert_gives_nothing_away(&format!("{failures:?}"), &[&nobody], &[]);
        log.assert_silent();
    }

    // ----- a server that refuses -----

    /// A login that the server refuses is refused for good: the same login
    /// fares no better a moment later, so every operation fails as the
    /// first did, and the store's maintenance returns, which is what ends
    /// the service.
    #[tokio::test]
    async fn a_login_that_the_server_refuses_fails_every_operation_for_good() {
        let Some(server) = server() else { return };
        let wrong = Address {
            password: "not-the-password-of-this-user-0123456789".to_owned(),
            ..server.clone()
        };
        let store = redis_store_at(&wrong.url(), PATIENCE);
        let key = fresh_key();
        let (log, _capturing) = capture_log();
        let failures = [
            store.ping().await.err(),
            store
                .put(&key, pattern(10), ONCE, HOUR, awaited)
                .await
                .err(),
            store.take(&key, awaited).await.err(),
            store.delete(&key).await.err(),
        ];
        assert_eq!(failures, [Some(REFUSED_FOR_GOOD); 4]);
        tokio::time::timeout(PATIENCE, store.run_maintenance())
            .await
            .expect("the maintenance of a store that is refused for good should return");

        assert_gives_nothing_away(&format!("{failures:?}"), &[&wrong, &server], &[]);
        // The operations of a request are logged by the request, and the
        // monitor had no ping of its own to report.
        log.assert_silent();
    }

    /// The reference ACL allows no `SELECT`, so a URL that asks for another
    /// database than the first is refused when the connection is set up,
    /// for good and at the first operation: at the start of the service.
    #[tokio::test]
    async fn a_database_that_the_acl_does_not_let_the_user_select_is_refused_for_good() {
        let Some(server) = server() else { return };
        let store = redis_store_at(&format!("{}/1", server.url()), PATIENCE);
        let (log, _capturing) = capture_log();
        let failures = [
            store.ping().await.err(),
            store.take(&fresh_key(), awaited).await.err(),
        ];
        assert_eq!(failures, [Some(REFUSED_FOR_GOOD); 2]);
        assert_gives_nothing_away(&format!("{failures:?}"), &[&server], &[]);
        log.assert_silent();
    }

    /// A user whose ACL lacks one of the commands that the take script
    /// calls, or whose keys are not the keys of this service. The take is
    /// refused for good, by a name that says so, and nothing has been read
    /// or changed: the server answers a refusal inside a script under a
    /// code that says nothing, so the script asks before it reads.
    ///
    /// The users are made for this test and removed by it, as the user of
    /// `TEST_REDIS_ADMIN_URL`.
    #[tokio::test]
    async fn what_the_acl_refuses_the_take_script_is_refused_for_good_and_changes_nothing() {
        const BLOB: &[u8] = b"stored-and-then-refused-0123456789";
        let (Some(server), Some(administrator)) = (server(), url_of(ADMINISTRATOR)) else {
            return;
        };
        let mut administrator = Wire::open(&administrator).await;
        let mut wire = Wire::open(&server.url()).await;
        let store = redis_store_at(&server.url(), PATIENCE);
        let application = "+set +get +pttl +setrange +del +eval +ping";
        let cases = [
            // The reads that an item has decide which command its take
            // needs last: two reads are lowered, one is deleted.
            ("no SETRANGE", "~st1:*", "-setrange", limited(2)),
            ("no DEL", "~st1:*", "-del", ONCE),
            ("no GET", "~st1:*", "-get", ONCE),
            ("no PTTL", "~st1:*", "-pttl", limited(2)),
            ("no EVAL", "~st1:*", "-eval", ONCE),
            ("the keys of another service", "~st2:*", "+ping", ONCE),
            (
                "keys that it may only read",
                "%R~st1:*",
                "+ping",
                limited(2),
            ),
        ];
        for (what, keys, change, reads) in cases {
            let user = Address {
                user: format!("st-test-{}", fresh_key().hex().split_at(16).0),
                password: fresh_key().hex(),
                ..server.clone()
            };
            let mut rules = cmd("ACL");
            rules
                .arg("SETUSER")
                .arg(&user.user)
                .arg("on")
                .arg(format!(">{}", user.password))
                .arg(keys)
                .arg("resetchannels")
                .arg("-@all");
            for rule in application.split(' ').chain([change]) {
                rules.arg(rule);
            }
            administrator.ask::<()>(&rules).await;

            // The test runs in a task of its own, so that the user is
            // removed again whatever becomes of it.
            let tried = tokio::spawn({
                let (store, mut wire, user) = (
                    redis_store_at(&user.url(), PATIENCE),
                    wire.clone(),
                    user.clone(),
                );
                let service = server.clone();
                let key = fresh_key();
                async move {
                    wire.set(&key, &[&[reads.to_byte()], BLOB].concat(), Some(HOUR))
                        .await;
                    let stored = wire.get(&key).await;
                    let (log, _capturing) = capture_log();
                    let refused = store.take(&key, awaited).await.err();
                    assert_eq!(refused, Some(REFUSED_FOR_GOOD), "{what}");
                    // The item is as it was, for the user who may read it.
                    assert_eq!(wire.get(&key).await, stored, "{what}");
                    assert_gives_nothing_away(
                        &format!("{refused:?}\n{}", log.text()),
                        &[&user, &service],
                        &[BLOB],
                    );
                    log.assert_silent();
                    key
                }
            })
            .await;
            administrator
                .ask::<i64>(cmd("ACL").arg("DELUSER").arg(&user.user))
                .await;
            let key = tried.unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()));
            // And the service's own user is handed it still.
            let taken = take(&store, &key).await;
            assert_eq!(taken.blob, Bytes::from_static(BLOB), "{what}");
            wire.del(&key).await;
        }
    }

    // ----- the monitor -----

    /// The store of a test of the monitor: on the tests' server, through a
    /// proxy, with its connection made while the server still answers. An
    /// operation of it may take a minute, so that the two seconds of the
    /// monitor's ping cannot be taken for the limit of an operation.
    async fn watched(server: &Address) -> (Proxy, Arc<Store>) {
        let proxy = Proxy::before(server).await;
        let store = redis_store_at(&server.through(proxy.address), Duration::from_secs(60));
        store.ping().await.unwrap();
        assert!(store.is_up());
        (proxy, Arc::new(store))
    }

    /// The maintenance of `store`, as `main` runs it: in a task of its own.
    /// The tests of the monitor have one thread, so what that task logs is
    /// logged where the test listens.
    fn monitored(store: &Arc<Store>) -> JoinHandle<()> {
        let store = Arc::clone(store);
        tokio::spawn(async move { store.run_maintenance().await })
    }

    /// A server that takes the monitor's pings and does not answer them.
    /// The store is down after the second of them, and says so once. It is
    /// up with the first ping that is answered, and says that once.
    #[tokio::test]
    async fn the_monitor_says_once_that_the_store_is_down_and_once_that_it_is_up_again() {
        let Some(server) = server() else { return };
        let (proxy, store) = watched(&server).await;
        let (log, _capturing) = capture_log();

        proxy.hold_what_the_server_says(true);
        let started = Instant::now();
        let monitor = monitored(&store);
        until("the store to be down", || !store.is_up()).await;
        // A ping at once and one five seconds later, and two seconds for
        // the answer to each: seven seconds, and not the eight or more that
        // a second more between two pings, or for an answer, would make of
        // it. A machine that is busy has the second in between.
        let waited = started.elapsed();
        assert!(waited >= Duration::from_secs(7), "{waited:?}");
        assert!(waited < Duration::from_secs(8), "{waited:?}");
        // Two pings that failed, and not one, before the word.
        let down = [
            event("store_error", "ping", "timeout"),
            event("store_error", "ping", "timeout"),
            event("store_down", "", ""),
        ];
        assert_eq!(events(&log), down);

        proxy.hold_what_the_server_says(false);
        let answered = proxy.pings();
        until("the store to be up", || store.is_up()).await;
        // The first ping that was sent after the server spoke again.
        assert_eq!(proxy.pings(), answered + 1);
        let up_again = [&down[..], &[event("store_up", "", "")]].concat();
        assert_eq!(events(&log), up_again);
        // What succeeds from here on is no news.
        assert!(store.take(&fresh_key(), awaited).await.unwrap().is_none());
        assert_eq!(events(&log), up_again);

        assert!(!monitor.is_finished());
        monitor.abort();
        assert_gives_nothing_away(&log.text(), &[&server], &[]);
    }

    /// A store that is down is up again with the first operation of a
    /// request that succeeds: it does not have to wait for the monitor to
    /// come round. And while it was down, no operation was held back.
    #[tokio::test]
    async fn an_operation_of_a_request_that_succeeds_says_that_the_store_is_up_again() {
        let Some(server) = server() else { return };
        let (proxy, store) = watched(&server).await;
        let (log, _capturing) = capture_log();

        // Each of the next two pings finds its connection closed.
        proxy.cut_the_next_pings(2);
        let monitor = monitored(&store);
        until("the store to be down", || !store.is_up()).await;
        let down = [
            event("store_error", "ping", "connection"),
            event("store_error", "ping", "connection"),
            event("store_down", "", ""),
        ];
        assert_eq!(events(&log), down);

        // Down or not, the operation is tried, and it succeeds, on a
        // connection of its own.
        assert!(store.take(&fresh_key(), awaited).await.unwrap().is_none());
        assert!(store.is_up());
        let up_again = [&down[..], &[event("store_up", "", "")]].concat();
        assert_eq!(events(&log), up_again);
        assert!(!store.delete(&fresh_key()).await.unwrap());
        assert_eq!(events(&log), up_again);

        assert!(!monitor.is_finished());
        monitor.abort();
        assert_gives_nothing_away(&log.text(), &[&server], &[]);
    }

    /// One ping that fails is not a store that is down: a connection that
    /// was closed while nothing was sent costs the next command, and the
    /// command after that has a new one.
    #[tokio::test]
    async fn one_ping_that_fails_is_not_a_store_that_is_down() {
        let Some(server) = server() else { return };
        let (proxy, store) = watched(&server).await;
        let (log, _capturing) = capture_log();

        proxy.cut_the_next_pings(1);
        let before = proxy.pings();
        let monitor = monitored(&store);
        // The ping after the one that failed, five seconds later.
        until("the next ping to pass", || proxy.pings() > before).await;
        // And an operation behind it on the same connection: when this has
        // its reply, the monitor has had the one to its ping.
        assert!(store.take(&fresh_key(), awaited).await.unwrap().is_none());
        assert!(store.is_up());
        assert_eq!(events(&log), [event("store_error", "ping", "connection")]);

        assert!(!monitor.is_finished());
        monitor.abort();
        assert_gives_nothing_away(&log.text(), &[&server], &[]);
    }

    /// A blob that takes its time on the way to the server is not a store
    /// that is down. The monitor's ping takes its turn on the connection
    /// like every operation: it waits behind the blob, and is answered when
    /// the blob has arrived. Sent behind it at once, as it would be without
    /// a turn, it would have no answer for as long as the blob is on its
    /// way: here that is eight seconds, in which two pings would have
    /// failed and the store would have been called down.
    ///
    /// This test takes those eight seconds.
    #[tokio::test]
    async fn a_blob_that_takes_its_time_is_not_a_store_that_is_down() {
        const BLOB: usize = 1024 * 1024;
        const BYTES_PER_SECOND: usize = BLOB / 8;
        let Some(server) = server() else { return };
        let link = SlowLink::before(&server, Slow::ToTheServer, BYTES_PER_SECOND).await;
        let through = server.through(link.address);
        let store = Arc::new(redis_store_at(&through, Duration::from_secs(60)));
        store.ping().await.unwrap();
        let (log, _capturing) = capture_log();

        let key = fresh_key();
        let started = Instant::now();
        let putting = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.put(&key, pattern(BLOB), ONCE, HOUR, awaited).await }
        });
        // The monitor begins when the blob is on its way: its first ping is
        // due at once, and its second five seconds later.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let monitor = monitored(&store);
        putting.await.unwrap().unwrap();
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(7), "{took:?}");
        assert!(store.is_up());
        // An operation behind the ping that has waited: when this has its
        // reply, the ping has had its own.
        assert!(store.delete(&key).await.unwrap());
        assert!(store.is_up());
        assert!(!monitor.is_finished());
        monitor.abort();
        // Not a ping that failed, and not a store that was down and is up
        // again.
        log.assert_silent();
    }

    /// A connection that goes silent while nobody uses it costs the monitor
    /// one ping, and the store is not down for it: the ping that gets no
    /// reply gives the connection up, and the next one has a new one. On
    /// the old one it would wait in vain for as long as the process lives.
    ///
    /// This test takes the ten seconds from the first ping to the third.
    #[tokio::test]
    async fn a_silent_connection_costs_the_monitor_one_ping_and_is_replaced() {
        let Some(server) = server() else { return };
        let (proxy, store) = watched(&server).await;
        let (log, _capturing) = capture_log();
        let before = proxy.pings();
        let monitor = monitored(&store);
        // The first ping, on the connection as it is, and behind it the
        // monitor's four questions of a server behind a new connection: for
        // its limit, for its run id, for the settings of its persistence
        // and for its replicas. Five operations of the test's own take
        // their turns behind the ping, each of them behind one command of
        // the monitor at the most: when the fifth has its reply, the
        // monitor has had its five, and waits for nothing.
        until("the first ping", || proxy.pings() > before).await;
        for _ in 0..5 {
            assert!(store.take(&fresh_key(), awaited).await.unwrap().is_none());
        }
        proxy.silence_the_connections_so_far();
        // The second ping is sent into the silence, and the third is the
        // next that reaches the server.
        until("a ping on a new connection", || proxy.pings() > before + 1).await;
        // An operation behind it: when this has its reply, the monitor has
        // had the one to its ping.
        assert!(store.take(&fresh_key(), awaited).await.unwrap().is_none());
        assert!(store.is_up());
        assert_eq!(events(&log), [event("store_error", "ping", "timeout")]);
        assert!(!monitor.is_finished());
        monitor.abort();
        assert_gives_nothing_away(&log.text(), &[&server], &[]);
    }

    // ----- TLS -----

    /// A file of this test's own, which goes when the test is done.
    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn holding(text: &str) -> Self {
            let name = format!("st-store-contract-{}.pem", fresh_key().hex());
            let path = std::env::temp_dir().join(name);
            std::fs::write(&path, text).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// A certificate authority that nobody knows, and what it takes to
    /// issue a certificate in its name.
    struct Authority {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        certificate: rcgen::Certificate,
    }

    impl Authority {
        fn new() -> Self {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "the authority of a test");
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            Self {
                params,
                key,
                certificate,
            }
        }

        /// A certificate for the name `localhost`, and its key.
        fn issue(&self) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .signed_by(&key, &rcgen::Issuer::from_params(&self.params, &self.key))
                .unwrap();
            let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            (certificate.der().clone(), key)
        }
    }

    /// Speaks TLS to whoever connects, with a certificate of `authority`
    /// for `localhost`, and passes on to the tests' server, in the clear,
    /// what it is told: the server of the tests as it would be behind TLS.
    async fn behind_tls(server: &Address, authority: &Authority) -> (u16, JoinHandle<()>) {
        let (certificate, key) = authority.issue();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = server.clone();
        let accepting = tokio::spawn(async move {
            while let Ok((store, _)) = listener.accept().await {
                let (acceptor, server) = (acceptor.clone(), server.clone());
                tokio::spawn(async move {
                    // A client that does not trust the certificate ends
                    // the handshake, and that is the end of this.
                    let Ok(mut store) = acceptor.accept(store).await else {
                        return;
                    };
                    let mut server = server.connect().await;
                    let _ = tokio::io::copy_bidirectional(&mut store, &mut server).await;
                });
            }
        });
        (port, accepting)
    }

    /// `rediss://` takes a server for what it says it is only on the word
    /// of an authority: the one whose certificate the settings name, where
    /// they name one, and then no other. A server that no authority vouches
    /// for, or that is vouched for under another name, is not spoken to:
    /// neither the login nor a command is sent to it.
    #[tokio::test]
    async fn a_server_behind_tls_is_spoken_to_only_if_the_authority_of_the_settings_vouches_for_it()
    {
        let Some(server) = server() else { return };
        // The one provider of the process, as `main` installs it. An error
        // is another test that was first.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (authority, another) = (Authority::new(), Authority::new());
        let (port, _accepting) = behind_tls(&server, &authority).await;
        let its_own = TempFile::holding(&authority.certificate.pem());
        // The right certificate is in this file, behind one of another
        // authority: every certificate of a file counts.
        let both = TempFile::holding(&format!(
            "{}{}",
            another.certificate.pem(),
            authority.certificate.pem()
        ));
        let of_another = TempFile::holding(&another.certificate.pem());
        let store = |host: &str, ca_file: Option<&TempFile>| {
            let url = format!("rediss://{}{host}:{port}", server.login());
            let settings = redis_settings(&url, ca_file.map(|file| file.0.as_path()));
            Store::Redis(RedisStore::new(&settings, PATIENCE).expect("a store"))
        };

        // The front listens on one address, and the name that its
        // certificate is for has two on most hosts. An attempt to connect
        // takes one address of a name, and the next attempt after one that
        // found nothing takes the next.
        let addresses = tokio::net::lookup_host(("localhost", port)).await.unwrap();
        let addresses = addresses.count();

        // Vouched for by the authority of the settings: it is the server.
        for ca_file in [&its_own, &both] {
            let trusting = store("localhost", Some(ca_file));
            let key = fresh_key();
            let mut in_vain = 0;
            while trusting.ping().await == Err(NO_CONNECTION) {
                in_vain += 1;
                assert!(in_vain < addresses, "no address of the name is the front's");
            }
            trusting.ping().await.unwrap();
            trusting
                .put(&key, pattern(1_000), limited(2), HOUR, awaited)
                .await
                .unwrap();
            let taken = take(&trusting, &key).await;
            assert_eq!(taken.blob, pattern(1_000));
            assert_eq!(taken.remaining, Some(ONCE));
            assert!(trusting.delete(&key).await.unwrap());
        }

        let (log, _capturing) = capture_log();
        let refused = [
            // Not by the authorities of the web, which are what counts
            // where the settings name no file.
            ("localhost", None),
            // Not by the authority of the file.
            ("localhost", Some(&of_another)),
            // And not under this name: the certificate is for `localhost`.
            ("127.0.0.1", Some(&its_own)),
        ];
        for (host, ca_file) in refused {
            let distrusting = store(host, ca_file);
            // As often as the name has addresses, and once more: every
            // attempt that reaches the front ends at its certificate.
            for _ in 0..=addresses {
                assert_eq!(distrusting.ping().await, Err(NO_CONNECTION), "{host}");
            }
            assert_eq!(
                distrusting.take(&fresh_key(), awaited).await.err(),
                Some(NO_CONNECTION),
                "{host}"
            );
        }
        log.assert_silent();
    }
}
