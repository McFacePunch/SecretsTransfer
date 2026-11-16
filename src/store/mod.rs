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
//! - A store returns typed results and writes no log line. The HTTP layer
//!   logs what happened to an item; the one exception is the corrupt counter
//!   above, which only the store gets to see.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use bytes::Bytes;

use crate::{
    telemetry::StoreErrorKind,
    types::{Reads, StoreKey},
};

pub mod memory;

pub use memory::MemoryStore;

/// The shortest lifetime an item can have. Redis cannot set an expiry of
/// zero, so no backend is asked for one: [`Store::put`] raises anything
/// shorter to this before it reaches a backend.
const MIN_TTL: Duration = Duration::from_millis(1);

/// The configured backend.
pub enum Store {
    /// Everything is held in this process and lost with it.
    Memory(MemoryStore),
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
    /// Not at all: only the caller's timeout ends the wait.
    Hang,
    /// In a panic.
    Panic,
}

#[cfg(test)]
impl Failure {
    async fn end<T>(self) -> Result<T, StoreError> {
        match self {
            Failure::Error(error) => Err(error),
            Failure::Hang => std::future::pending().await,
            Failure::Panic => panic!("the store was told to panic"),
        }
    }
}

/// The state of [`Store::Failing`]: how its operations end, and how many of
/// them were asked for.
#[cfg(test)]
pub struct Failing {
    failure: Failure,
    calls: AtomicUsize,
}

#[cfg(test)]
impl Failing {
    /// A put, a take or a delete: counted, and then ended as chosen.
    async fn call<T>(&self) -> Result<T, StoreError> {
        self.calls.fetch_add(1, Relaxed);
        self.failure.end().await
    }
}

#[cfg(test)]
impl Store {
    /// A store without a backend, whose every operation ends in `failure`.
    pub fn failing(failure: Failure) -> Self {
        Store::Failing(Failing {
            failure,
            calls: AtomicUsize::new(0),
        })
    }

    /// How many puts, takes and deletes a store without a backend was asked
    /// for. A caller that tries a failed operation a second time shows here,
    /// and nowhere else: its client gets the same answer either way.
    pub fn calls(&self) -> usize {
        match self {
            Store::Memory(_) => panic!("only a store without a backend counts its calls"),
            Store::Failing(failing) => failing.calls.load(Relaxed),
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

/// Why a store operation failed. It holds enums only, so there is no text
/// that could repeat a key, a blob or a dependency's error message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The item does not fit, and nothing live is ever evicted to make room.
    Full,
    /// A live item already exists under this key.
    Conflict,
    /// This operation failed; a later one may succeed. Over a network the
    /// operation may still have been carried out.
    Unavailable(StoreErrorKind),
    /// The store cannot work as it is set up, and no later attempt will.
    Fatal(StoreErrorKind),
}

impl Store {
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
    /// The memory backend keeps `blob` itself and counts its length against
    /// the quota, so `blob` has to be a buffer of its own, and no larger
    /// than its length. A slice of a larger buffer, such as a frame of a
    /// request body, keeps all of that buffer alive, and so does a buffer
    /// that was allocated with room to grow. The quota sees none of the
    /// rest.
    pub async fn put(
        &self,
        key: &StoreKey,
        blob: Bytes,
        reads: Reads,
        ttl: Duration,
    ) -> Result<(), StoreError> {
        let ttl = ttl.max(MIN_TTL);
        match self {
            Store::Memory(store) => store.put(key, blob, reads, ttl),
            #[cfg(test)]
            Store::Failing(failing) => failing.call().await,
        }
    }

    /// Consumes one read: returns the blob and, in the same atomic step,
    /// deletes the item if that was its last read or lowers its counter if
    /// not. `Ok(None)` means there is nothing to read: the item never
    /// existed, was consumed or destroyed, has expired, or was corrupt.
    pub async fn take(&self, key: &StoreKey) -> Result<Option<Taken>, StoreError> {
        match self {
            Store::Memory(store) => Ok(store.take(key)),
            #[cfg(test)]
            Store::Failing(failing) => failing.call().await,
        }
    }

    /// Destroys the item. `true` only if a live item was removed by this call.
    pub async fn delete(&self, key: &StoreKey) -> Result<bool, StoreError> {
        match self {
            Store::Memory(store) => Ok(store.delete(key)),
            #[cfg(test)]
            Store::Failing(failing) => failing.call().await,
        }
    }

    /// Whether the store answers.
    pub async fn ping(&self) -> Result<(), StoreError> {
        match self {
            // The map is in this process: there is nothing to reach.
            Store::Memory(_) => Ok(()),
            #[cfg(test)]
            Store::Failing(failing) => failing.failure.end().await,
        }
    }

    /// Whether the store is working, as far as this process knows. This is
    /// the flag that `GET /readyz` reads: it is answered from memory and
    /// never calls the store.
    pub fn is_up(&self) -> bool {
        match self {
            // The map is in this process: it cannot be down while this runs.
            // A full store is up too, and serves every read.
            Store::Memory(_) => true,
            #[cfg(test)]
            Store::Failing(_) => false,
        }
    }

    /// The backend's housekeeping. It never returns: `main` spawns it once
    /// and treats its end like the end of any other long-lived task.
    pub async fn run_maintenance(&self) {
        match self {
            Store::Memory(store) => store.sweep_forever().await,
            #[cfg(test)]
            Store::Failing(_) => std::future::pending().await,
        }
    }

    /// How many unexpired items stop existing when this process exits.
    /// `None` for a store that outlives the process.
    pub fn items_lost_at_shutdown(&self) -> Option<u64> {
        match self {
            Store::Memory(store) => Some(store.live_items()),
            #[cfg(test)]
            Store::Failing(_) => None,
        }
    }
}
