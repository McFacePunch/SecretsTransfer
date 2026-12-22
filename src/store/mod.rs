//! The store: where ciphertext waits to be read.
//!
//! One small interface over every backend. Dispatch is a plain `match` on
//! [`Store`], so there is no trait object and nothing is boxed.
//!
//! What every backend guarantees (`tests/store_contract.rs` pins it):
//!
//! - **Put** stores an item only under a key that holds none. An expired item
//!   counts as none; a live one makes the put a [`StoreError::Conflict`] and
//!   stays exactly as it was.
//! - **Take** is one atomic step. It returns the blob and, in the same
//!   critical section, applies [`Reads::consume`] to the stored counter: the
//!   item is deleted at 1, decremented above 1 and left alone when unlimited.
//!   So an item is delivered at most as often as its sender allowed, under
//!   any interleaving. A counter that is not a read count destroys the item,
//!   which is then reported missing.
//! - **Expiry** is fixed by the put: a decrement never moves it. Once it is
//!   reached, the item is gone for every operation.
//! - **Delete** removes an item whatever reads it has left.
//! - Nothing is ever retried in here: a retried write is how a consumed
//!   secret comes back.
//! - A store returns typed results and writes no log line about a request's
//!   operation. The HTTP layer logs what happened to an item; the one
//!   exception is the corrupt counter above, which only the store gets to
//!   see.
//!
//! Where the backends differ:
//!
//! - The memory backend's items are lost with the process, and its
//!   operations answer at once. The Redis backend's items outlive the
//!   process, and each of its operations is a round trip to a server, which
//!   can fail: with [`StoreError::Unavailable`] while the server cannot be
//!   reached or cannot answer, with [`StoreError::Fatal`] when it refuses
//!   this service as it is set up, and with [`StoreError::Unanswered`] when
//!   the operation was sent and nothing came back that says what became of
//!   it. Only the last may have been carried out all the same.
//! - The Redis backend has one connection, and one operation at a time is
//!   on it: the others wait for their turn, each for as long as it may then
//!   take itself, and a connection that has to be made first is a part of
//!   that wait. So an operation takes up to twice the time that it is
//!   given, and one whose turn does not come in time was never sent.
//! - Whoever asked for a put or a take may have gone by the time its turn
//!   comes. So the Redis backend asks, at that moment, whether anybody
//!   still waits for the result, and sends nothing for an operation that
//!   nobody waits for ([`StoreError::Abandoned`]): a take that is sent then
//!   uses up a read which nobody is handed. The memory backend makes
//!   nothing wait, and asks nobody.
//! - The memory backend counts a lifetime itself, on two clocks, and a
//!   clock that is set back does not let an item live longer (see
//!   [`Store::put`]). The Redis backend hands the lifetime to its server,
//!   which keeps it as a moment on the wall clock of its host. So there an
//!   item is gone when its sender said only as long as that clock is not
//!   set back: a server whose clock is stepped back by an hour hands every
//!   item out for an hour longer.
//! - A store that has room for nothing more answers a put with
//!   [`StoreError::Full`]. The memory backend still answers a put under a
//!   key that is taken with [`StoreError::Conflict`] then. A full server
//!   refuses the command before it looks at the key, so there the answer is
//!   `Full`. Nothing is changed either way.
//! - The Redis backend watches over its server ([`Store::run_maintenance`])
//!   and says in the log when it is lost and when it is back. It also asks
//!   the server again, while the service runs, whether it still has a limit
//!   and evicts nothing, and ends the service with a server that does not.
//!   And it says in the log when the server was started anew, and when the
//!   settings of the server have come to be such that a secret which was
//!   read could come back.
//! - A memory store is there as soon as it is made. A server has to pass
//!   the checks of [`Store::open`] first: a service does not start with one
//!   that could drop a secret, or that it is not allowed to use as a store.

#[cfg(test)]
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering::Relaxed},
};
use std::time::Duration;

use bytes::Bytes;

use crate::{
    config::Config,
    telemetry::{StoreErrorKind, StoreWarning},
    types::{Reads, StoreKey},
};

pub mod memory;
pub mod redis;

pub use memory::MemoryStore;
pub use redis::{RedisStore, Refusal, Unfit};

/// The shortest lifetime an item can have. Redis cannot set an expiry of
/// zero, so no backend is asked for one: [`Store::put`] raises anything
/// shorter to this before it reaches a backend.
const MIN_TTL: Duration = Duration::from_millis(1);

/// The configured backend.
pub enum Store {
    /// Everything is held in this process and lost with it.
    Memory(MemoryStore),
    /// Everything is held by a Redis or Valkey server.
    Redis(RedisStore),
    /// No backend at all: every operation ends the way a test chose. The
    /// tests of the HTTP layer use it for the failures that no real backend
    /// produces on demand. Made by [`Store::failing`].
    #[cfg(test)]
    Failing(Failing),
}

/// How every operation of [`Store::Failing`] ends.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub enum Failure {
    /// With this error.
    Error(StoreError),
    /// With this error where whoever asked for a put or a take still waits
    /// for its result. Where nobody does, as an operation that was not
    /// sent for that reason ([`StoreError::Abandoned`]): what a store does
    /// whose operations wait for their turn.
    IfAwaited(StoreError),
    /// Not at all: only the caller's timeout ends the wait.
    Hang,
    /// In a panic.
    Panic,
}

#[cfg(test)]
impl Failure {
    async fn end<T>(self) -> Result<T, StoreError> {
        match self {
            Failure::Error(error) | Failure::IfAwaited(error) => Err(error),
            Failure::Hang => std::future::pending().await,
            Failure::Panic => panic!("the store was told to panic"),
        }
    }
}

/// The state of [`Store::Failing`]: how its operations end, how many of
/// them were asked for, and the buffer of the last put.
#[cfg(test)]
pub struct Failing {
    failure: Failure,
    calls: AtomicUsize,
    /// No backend keeps the buffer that a put hands it. This one does, so
    /// that a test can look at what the HTTP layer has made of an upload:
    /// nothing else ever gets to see that buffer.
    last_put: Mutex<Option<Bytes>>,
}

#[cfg(test)]
impl Failing {
    /// A put, a take or a delete: counted, and then ended as chosen.
    /// `awaited` is asked only where the choice depends on it.
    async fn call<T>(&self, awaited: impl FnOnce() -> bool) -> Result<T, StoreError> {
        self.calls.fetch_add(1, Relaxed);
        if matches!(self.failure, Failure::IfAwaited(_)) && !awaited() {
            return Err(StoreError::Abandoned);
        }
        self.failure.end().await
    }

    /// A put: its buffer is kept, and then it is a call like any other.
    async fn put(&self, blob: Bytes, awaited: impl FnOnce() -> bool) -> Result<(), StoreError> {
        *self.last_put.lock().unwrap() = Some(blob);
        self.call(awaited).await
    }
}

#[cfg(test)]
impl Store {
    /// A store without a backend, whose every operation ends in `failure`.
    pub fn failing(failure: Failure) -> Self {
        Store::Failing(Failing {
            failure,
            calls: AtomicUsize::new(0),
            last_put: Mutex::new(None),
        })
    }

    /// How many puts, takes and deletes a store without a backend was asked
    /// for. A caller that tries a failed operation a second time shows here,
    /// and nowhere else: its client gets the same answer either way.
    pub fn calls(&self) -> usize {
        match self {
            Store::Memory(_) | Store::Redis(_) => {
                panic!("only a store without a backend counts its calls")
            }
            Store::Failing(failing) => failing.calls.load(Relaxed),
        }
    }

    /// The buffer that the last put handed to a store without a backend.
    /// It is taken out of the store, so whoever asks has the only hold on
    /// it that the store had.
    pub fn buffer_of_the_last_put(&self) -> Option<Bytes> {
        match self {
            Store::Memory(_) | Store::Redis(_) => {
                panic!("only a store without a backend keeps the buffer of a put")
            }
            Store::Failing(failing) => failing.last_put.lock().unwrap().take(),
        }
    }
}

/// What one successful [`Store::take`] hands out.
///
/// There is deliberately no `Debug` and no `Display`: a blob belongs in no
/// log line and in no error. `tests/store_contract.rs` stops compiling if
/// either is added.
pub struct Taken {
    /// The stored bytes, exactly as they were put.
    pub blob: Bytes,
    /// The reads left after this one. `None` when this was the last one and
    /// the item is gone.
    pub remaining: Option<Reads>,
    /// The lifetime the item had left at that moment.
    pub expires_in: Duration,
}

/// Why a store operation did not do what was asked of it. It holds enums
/// only, so there is no text that could repeat a key, a blob or a
/// dependency's error message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The item does not fit, and nothing live is ever evicted to make room.
    Full,
    /// A live item already exists under this key.
    Conflict,
    /// This operation failed and was not carried out; a later one may
    /// succeed.
    Unavailable(StoreErrorKind),
    /// This operation was sent to the store, and what became of it is not
    /// known: no answer came in time, or the connection was lost, or what
    /// came was no answer. It may have been carried out all the same. A
    /// take may so have used a read that nobody was handed, and whoever
    /// asked for it has to put that on record. Only a store that is asked
    /// over a network has this to say.
    Unanswered(StoreErrorKind),
    /// The store cannot work as it is set up, and no later attempt will: the
    /// server refuses the login, or its ACL refuses a command or a key. The
    /// process cannot mend that, so it ends ([`Store::run_maintenance`]
    /// returns), and the checks of the process that is started in its place
    /// say what is wrong.
    Fatal(StoreErrorKind),
    /// This put or take was not sent to the store, because nobody waited
    /// for its result any more when its turn came. Nothing has failed:
    /// nothing was carried out, no read was used, and the store is as it
    /// was. Whoever asked has gone, so there is nobody to tell, and nothing
    /// for the log beyond the line of the request that was given up. Only
    /// a store whose operations wait for their turn has this to say.
    Abandoned,
}

impl Store {
    /// The store that the settings ask for, once it is fit to serve, and
    /// what its operator should know of it: the service writes each of
    /// those as a `store_warning` when it has started.
    ///
    /// The memory backend is made and is there. It always has one thing to
    /// say, which is that it keeps nothing beyond the end of its process.
    ///
    /// The Redis backend is made, which sends nothing, and then put through
    /// the checks of [`RedisStore::check`], which wait up to thirty seconds
    /// for a server that is not there yet. This has to run on the runtime
    /// that the store is then used on: its connection lives on the runtime
    /// that made it. `Err` says why the service does not
    /// start with the server, and nothing of the server or of the settings
    /// is in it.
    pub async fn open(config: &Config) -> Result<(Self, Vec<StoreWarning>), Unfit> {
        let Some(redis) = &config.redis else {
            let store = MemoryStore::new(config.memory_max_bytes);
            return Ok((Store::Memory(store), vec![StoreWarning::LostOnRestart]));
        };
        let store = RedisStore::new(redis, config.store_timeout())
            .map_err(|unusable| Unfit::Refused(Refusal::Settings(unusable)))?;
        let warnings = store.check().await?;
        Ok((Store::Redis(store), warnings))
    }

    /// Stores `blob` under `key`, to be taken `reads` times within `ttl`.
    ///
    /// The key must hold no item: a live one gives [`StoreError::Conflict`]
    /// and is left untouched, and an expired one counts as absent. An item
    /// that does not fit gives [`StoreError::Full`]. The item becomes
    /// unreadable `ttl` after this call, or one millisecond after it if `ttl`
    /// is shorter than that. The memory backend counts that time on two
    /// clocks, the monotonic one and the wall clock, and the item is gone as
    /// soon as either has counted it down. So neither a wall clock that is
    /// set back nor a host that is suspended, which stops the monotonic
    /// clock, keeps an item readable for longer: see [`memory`].
    ///
    /// The memory backend copies `blob` into chunks of its own, which is
    /// what the quota counts ([`memory`]), and lets go of the buffer before
    /// it returns, whether it has stored the item or refused it. Nothing of
    /// an item is ever in a buffer that a caller made.
    ///
    /// The Redis backend has the server count the lifetime, in whole
    /// milliseconds and rounded up. It copies `blob` into the command that
    /// it sends, and lets go of the buffer before that goes out.
    ///
    /// `awaited` says, when it is asked, whether whoever asked for this put
    /// still waits for its result. A caller that waits here itself says
    /// yes. One that works for somebody else, as the task of a request
    /// does, says what is true of that somebody at the moment it is asked:
    /// see [`Store::take`] for what a backend does with the answer.
    pub async fn put(
        &self,
        key: &StoreKey,
        blob: Bytes,
        reads: Reads,
        ttl: Duration,
        awaited: impl FnOnce() -> bool,
    ) -> Result<(), StoreError> {
        let ttl = ttl.max(MIN_TTL);
        match self {
            Store::Memory(store) => store.put(key, blob, reads, ttl),
            Store::Redis(store) => store.put(key, blob, reads, ttl, awaited).await,
            #[cfg(test)]
            Store::Failing(failing) => failing.put(blob, awaited).await,
        }
    }

    /// Consumes one read: returns the blob and, in the same atomic step,
    /// deletes the item if that was its last read or lowers its counter if
    /// not. `Ok(None)` means there is nothing to read: the item never
    /// existed, was consumed or destroyed, has expired, or was corrupt.
    ///
    /// No backend keeps a hold on the blob that it hands out, and from
    /// either the blob comes in a buffer that nobody else has a hold on,
    /// with room for `config::TRANSFER_BUFFER_MIN_BYTES` at the least,
    /// however short the blob is: a caller may keep it for as long as a
    /// client takes to read it, and the constant says why no such buffer is
    /// a short one. The memory backend makes the buffer for every read, as
    /// a copy of the blob out of its chunks. A blob that is longer than
    /// that room has a buffer of its own length. The Redis backend hands
    /// out the value that its server replied with, without the counter in
    /// its first byte, where the value is as long as that room or longer:
    /// the blob is not copied then, and lies in the buffer of the reply,
    /// which is that one byte longer. A shorter value it copies into a
    /// buffer with that room, and lets go of the value.
    ///
    /// `awaited` says, when it is asked, whether whoever asked for this
    /// take still waits for its result. The Redis backend asks once, when
    /// the turn of the take has come, immediately before its command is
    /// sent. A take that nobody waits for is then not sent, and ends with
    /// [`StoreError::Abandoned`]: sent, it would use up a read and hand the
    /// blob to nobody. Once the command is sent, nobody is asked again: the
    /// take goes to its end, and what it did is the caller's to put on
    /// record. The memory backend answers on the spot and never asks.
    pub async fn take(
        &self,
        key: &StoreKey,
        awaited: impl FnOnce() -> bool,
    ) -> Result<Option<Taken>, StoreError> {
        match self {
            Store::Memory(store) => Ok(store.take(key)),
            Store::Redis(store) => store.take(key, awaited).await,
            #[cfg(test)]
            Store::Failing(failing) => failing.call(awaited).await,
        }
    }

    /// Destroys the item. `true` only if a live item was removed by this
    /// call. A delete is sent whoever waits for it: an item that somebody
    /// wanted gone is to be gone.
    pub async fn delete(&self, key: &StoreKey) -> Result<bool, StoreError> {
        match self {
            Store::Memory(store) => Ok(store.delete(key)),
            Store::Redis(store) => store.delete(key).await,
            #[cfg(test)]
            Store::Failing(failing) => failing.call(|| true).await,
        }
    }

    /// Whether the store answers.
    pub async fn ping(&self) -> Result<(), StoreError> {
        match self {
            // The map is in this process: there is nothing to reach.
            Store::Memory(_) => Ok(()),
            Store::Redis(store) => store.ping().await,
            #[cfg(test)]
            Store::Failing(failing) => failing.failure.end().await,
        }
    }

    /// Whether the store is working, as far as this process knows. This is
    /// the flag that `GET /readyz` reads: it is answered from memory and
    /// never calls the store.
    ///
    /// No operation is held back because of it. Each one is tried, and
    /// succeeds or fails by itself.
    pub fn is_up(&self) -> bool {
        match self {
            // The map is in this process: it cannot be down while this runs.
            // A full store is up too, and serves every read.
            Store::Memory(_) => true,
            // What the monitor of `run_maintenance` and the operations of
            // the requests have found.
            Store::Redis(store) => store.is_up(),
            #[cfg(test)]
            Store::Failing(_) => false,
        }
    }

    /// What a backend does besides answering: the memory backend drops its
    /// expired items, and the Redis backend watches over its server.
    ///
    /// It does not return while the store can work, and `main` spawns it
    /// once and treats its end like the end of any other long-lived task.
    /// That is also how a store that can work no longer ends the service:
    /// the Redis backend's returns when an operation of it has failed with
    /// [`StoreError::Fatal`], whoever asked for that operation, when what
    /// answers its pings is no server of its kind, and when its server is
    /// no longer set up to keep every secret. It returns as well once the
    /// store was told that the process is ending
    /// ([`Store::send_nothing_more`]), when nobody watches it any more.
    pub async fn run_maintenance(&self) {
        match self {
            Store::Memory(store) => store.sweep_forever().await,
            Store::Redis(store) => store.monitor().await,
            #[cfg(test)]
            Store::Failing(_) => std::future::pending().await,
        }
    }

    /// Tells the store that the process is about to end: from now on it
    /// sends nothing that has not been sent yet.
    ///
    /// That is for the Redis backend, whose operations wait for their turn
    /// on one connection. One that is still waiting then ends at once with
    /// [`StoreError::Unavailable`], and so does every operation that is
    /// asked for later: sent now, it would be cut with the process before
    /// its answer came. The one that the server already has goes on to wait
    /// for its answer. The memory backend answers every operation on the
    /// spot and has nothing to hold back.
    pub fn send_nothing_more(&self) {
        match self {
            Store::Memory(_) => {}
            Store::Redis(store) => store.send_nothing_more(),
            #[cfg(test)]
            Store::Failing(_) => {}
        }
    }

    /// How many unexpired items stop existing when this process exits.
    /// `None` for a store that outlives the process.
    pub fn items_lost_at_shutdown(&self) -> Option<u64> {
        match self {
            Store::Memory(store) => Some(store.live_items()),
            Store::Redis(_) => None,
            #[cfg(test)]
            Store::Failing(_) => None,
        }
    }
}
