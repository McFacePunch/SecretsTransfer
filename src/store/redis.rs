//! The Redis and Valkey backend: the items are kept by a server, which
//! outlives this process and counts their lifetimes itself.
//!
//! An item is one key, `st1:` and the 64 hex characters of its [`StoreKey`].
//! Its value is one byte, the read counter, followed by the blob. Every key
//! is given its lifetime by the command that stores it, and it is the server
//! that removes it when that has run out: nothing here ever extends one.
//!
//! Four commands are all there is:
//!
//! - **put** is `SET key value NX PX milliseconds`, one command of the
//!   server's own. `NX` is what makes it refuse a key that is taken.
//! - **take** is one `EVAL` of the script in `take.lua`, which reads the
//!   value and lowers the counter, or deletes the item, in one step that no
//!   other command can come between.
//! - **delete** is `DEL key`.
//! - **ping** is `PING`.
//!
//! Before a service starts with a server, it puts the server through the
//! checks of [`RedisStore::check`]. They are made of the same four commands,
//! and ask two questions besides, `INFO` and `CONFIG GET`: a server that
//! could drop a secret to make room, or that the service may not use as it
//! has to, is one that the service does not start with. While the service
//! runs, what watches over the server asks the same two again
//! ([`RedisStore::monitor`]), and says what has changed.
//!
//! Four rules hold for all of them:
//!
//! - A command is sent once. Neither this module nor the client library
//!   sends it again, whatever became of it: a take that is repeated uses up a
//!   second read. A command whose reply never arrived may have been carried
//!   out all the same, and the caller is told so
//!   ([`StoreError::Unanswered`]). The one command that is ever sent again is
//!   the `PING` with which the checks wait for a server that is still
//!   starting, and that changes nothing.
//! - One command at a time is on the connection, and the next is sent when
//!   that one has its reply. The server carries a command out when it
//!   arrives and answers in the order of arrival. So a command that was sent
//!   behind others would be carried out at once, and its reply would wait
//!   behind theirs: a take could delete its item and then run out of time
//!   before a byte of it came back. An operation waits for its turn instead,
//!   with nothing sent, and for a connection where one has to be made
//!   first. The time that its reply has counts from the moment its command
//!   is sent: a take that had to share that time with a login would be
//!   carried out and then run out of time in the same way. And a put or a
//!   take that nobody waits for any more when its turn has come is not sent
//!   at all ([`StoreError::Abandoned`]).
//! - A reply is a [`Value`] as the wire had it, and is told apart by its
//!   shape. The library's typed decoding is not used: for a reply that it
//!   does not expect it builds an error message that quotes the reply, and a
//!   reply can be a stored value.
//! - Of an error of the library only the kind is looked at, and of an error
//!   reply only its code. Their texts are never formatted: they name the
//!   server and the user, and can quote whatever the server chose to say.
//!
//! [`RedisStore`] has no `Debug` for the same reason: the library's types
//! print the host and the user name.

use std::{
    io::{self, Write as _},
    net::{IpAddr, SocketAddr},
    ops::ControlFlow,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use bytes::Bytes;
use redis::{
    AsyncConnectionConfig, Client, Cmd, ConnectionAddr, ErrorKind, IntoConnectionInfo as _,
    RedisConnectionInfo, RedisError, RedisFuture, RedisWrite as _, TlsCertificates, Value,
    aio::MultiplexedConnection, io::AsyncDNSResolver,
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject as _},
};
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior, interval},
};

use super::{StoreError, Taken};
use crate::{
    config::{RedisConfig, TRANSFER_BUFFER_MIN_BYTES},
    telemetry::{self, StoreErrorKind, StoreOp, StoreWarning},
    tls::{self, Unread},
    types::{Consumed, ReadCount, Reads, SecretId, StoreKey},
};

/// What every key of this service begins with. The `1` is the version of the
/// storage format: a format that reads these keys differently takes another
/// prefix, and the ACL of the reference stack lets the service touch no key
/// outside this one.
const KEY_PREFIX: &str = "st1:";

/// The script behind [`RedisStore::take`]. It is sent whole with every take,
/// as plain `EVAL`. `EVALSHA` would send the forty characters of its hash
/// instead, and would fail on every server that does not have the script,
/// which is each one that has restarted: then the script has to be loaded
/// and the take sent a second time, and nothing here is sent a second time.
const TAKE: &str = include_str!("take.lua");

/// How long one attempt to connect may take, with the TLS handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How many commands may wait in the library's queue for the connection to
/// take them. The library's own number is fifty, and each place in that
/// queue is room for a copy of a blob, which stays there when the operation
/// that sent it has given up. One operation at a time has the connection
/// here, so one command is all that the library is ever handed, and room
/// for one is all that it is given.
const QUEUED_COMMANDS: usize = 1;

/// How often the monitor asks the server whether it is there.
const PING_INTERVAL: Duration = Duration::from_secs(5);

/// How long the monitor waits for the answer to a ping, and before that for
/// a connection where its ping needs a new one. This is far less than an
/// operation gets, which may carry the largest blob: a `PING` carries
/// nothing.
const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// How many pings of the monitor have to fail, one after the other, before
/// the store counts as down. One is not enough: a connection that the
/// server closed while nothing was sent costs the next command, and the
/// command after that has a new one.
const DOWN_AFTER: u32 = 2;

/// How many pings of the monitor are answered before it asks the server
/// once more for its limit, and for its other settings behind that: once a
/// minute. A limit can be taken from a server while it runs, and the
/// connection says nothing of that.
const CHECK_EVERY: u32 = 12;

/// How long a service that starts waits for a server that is not there yet,
/// or that is still loading its data, before it gives up. A server that is
/// started along with the service needs a moment, and a service that ended
/// at the first refused connection would be started over and over
/// meanwhile.
pub const START_UP_WAIT: Duration = Duration::from_secs(30);

/// The pause between two attempts to reach the server in that time.
const START_UP_PAUSE: Duration = Duration::from_millis(500);

/// What the probe of the checks stores: no secret, and no blob of a client.
const PROBE: &[u8] = b"secrets-transfer start-up probe";

/// The lifetime of the probe's item. It is more than the probe can take,
/// which is six operations of thirty seconds each at the most, so the item
/// never expires under the probe. And it is short: a service that is ended
/// in the middle of its probe leaves the item behind, and the server then
/// removes it soon.
const PROBE_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// The code of the error reply of a server that has reached `maxmemory` and
/// evicts nothing.
const OUT_OF_MEMORY: &str = "OOM";

/// The code of an error reply that has no code of its own: the server's
/// word for whatever it has no other word for.
const NO_CODE: &str = "ERR";

/// What some editors put at the start of a text file to say that it is
/// UTF-8. `tls.rs` says what it does to a PEM file that is read with it.
const BYTE_ORDER_MARK: &[u8] = &[0xef, 0xbb, 0xbf];

/// What a reply means to the command that it answers.
type Read<T> = fn(Value) -> Result<T, StoreError>;

/// Whether anybody waits for the result, for a command that is sent in its
/// turn whoever does: a delete, a ping, and every question and check.
const fn always() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Making a store
// ---------------------------------------------------------------------------

/// Why [`RedisStore::new`] made no store. Nothing has been sent to any
/// server by then, so none of these is a fault of the network. All are
/// errors of the settings, and each is one fixed case: of the URL and of the
/// file nothing is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// The file of `ST_REDIS_CA_FILE` cannot be opened or read: it is
    /// missing, it is no regular file, or it is not this user's to read.
    CaUnreadable,
    /// The file is larger than 1 MiB.
    CaTooLarge,
    /// The file is damaged as a PEM file.
    CaMalformed,
    /// The file holds no certificate. A client that trusted no authority
    /// could verify no server, and would only ever fail to connect.
    NoCertificate,
    /// A certificate of the file is one that the TLS library cannot take as
    /// an authority: it is damaged, or it is no X.509 certificate.
    CaInvalid,
    /// The client library does not take `ST_REDIS_URL`. `Config` has
    /// checked its shape, so this is what only the library looks at: a host
    /// that is the wildcard address `0.0.0.0` or `::`, or a user name or
    /// password whose percent-encoding does not spell UTF-8.
    Url,
}

/// The bytes of the file of `ST_REDIS_CA_FILE`, once it is known that the
/// TLS library can make authorities of what they hold.
///
/// The client library makes its own authorities of these bytes when its
/// client is built, and says of a file that it cannot use only that there
/// was an error. So the file is checked here first, where what is wrong
/// with it can be told apart.
fn authorities(path: &Path) -> Result<Vec<u8>, Unusable> {
    let file = tls::read(path).map_err(|unread| match unread {
        Unread::Unreadable => Unusable::CaUnreadable,
        Unread::TooLarge => Unusable::CaTooLarge,
    })?;
    let pem = file.strip_prefix(BYTE_ORDER_MARK).unwrap_or(&file);
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        // Neither error is looked at: the PEM parser quotes the line that
        // it could not read.
        let certificate = certificate.map_err(|_| Unusable::CaMalformed)?;
        roots.add(certificate).map_err(|_| Unusable::CaInvalid)?;
    }
    if roots.is_empty() {
        return Err(Unusable::NoCertificate);
    }
    Ok(pem.to_vec())
}

/// Whether `host`, as a URL names it, is this host and no other.
///
/// A name is not looked up, so only an address can say so, and the one name
/// that means this host by convention. Whatever else a name resolves to, a
/// connection to it is counted as one that leaves the host.
fn is_this_host(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(address) => address.to_canonical().is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

/// What a new connection is told before anything else where the URL asks
/// for it, in this order: the login, if the URL has a password, and the
/// database, if it names another than 0. The reply to each has to be `OK`.
///
/// This module says these itself, and the library is given nothing of them
/// to say. Left to send the login, the library makes of every error reply
/// to it that the password was refused. But a server answers a login with
/// an error for other reasons too: it has no place left for another
/// client, or it is busy. Sent from here, the reply is read by its code,
/// like the reply to every other command, and where the code does not say,
/// the server is asked ([`RedisStore::connect`]).
fn login(server: &RedisConnectionInfo) -> Vec<Cmd> {
    let mut login = Vec::new();
    if let Some(password) = server.password() {
        let mut auth = redis::cmd("AUTH");
        if let Some(user) = server.username() {
            auth.arg(user);
        }
        auth.arg(password);
        login.push(auth);
    }
    if server.db() != 0 {
        let mut select = redis::cmd("SELECT");
        select.arg(server.db());
        login.push(select);
    }
    login
}

/// Says `word` on a connection that is being greeted, and returns the
/// reply. The command of no operation has been handed to the connection by
/// then, so what fails here is the failure of a command that was never
/// sent.
async fn greet(connection: &mut MultiplexedConnection, word: &Cmd) -> Result<Value, StoreError> {
    let reply = connection.send_packed_command(word).await;
    reply.map_err(|error| lost(&error, StoreError::Unavailable))
}

/// What a store has of its settings: all of it that can be made without a
/// runtime, and nothing is sent to any server for it.
struct Named {
    /// The library's client for the address that the URL names, and for
    /// nothing else of the URL.
    client: Client,
    /// What every new connection is told first: see [`login`].
    login: Vec<Cmd>,
    /// Whether what is sent to the server leaves this host unencrypted.
    in_the_clear: bool,
}

/// The server that `redis` names, as a store has it.
fn named(redis: &RedisConfig) -> Result<Named, Unusable> {
    // The one place that takes the URL as text. From here on it exists
    // inside the library's client and in the login, and nowhere else, and
    // no error of the library is looked at for more than that it is one:
    // its text can repeat a part of the URL.
    let server = redis
        .url
        .expose()
        .into_connection_info()
        .map_err(|_| Unusable::Url)?;
    let in_the_clear = match server.addr() {
        ConnectionAddr::Tcp(host, _) => !is_this_host(host),
        // TLS, which `rediss://` asks for and nothing can switch off.
        _ => false,
    };
    let login = login(server.redis_settings());
    // The library is handed where the server is and how to verify it. It is
    // told of no login and of no database, and not to send its own name and
    // version (`CLIENT SETINFO`), so it sends nothing at all when it has
    // connected: the ACL of this service allows the commands that the
    // service needs, and nothing else.
    let silent = RedisConnectionInfo::default().set_skip_set_lib_name();
    let server = server.set_redis_settings(silent);
    let client = match &redis.ca_file {
        Some(path) => {
            let certificates = TlsCertificates {
                client_tls: None,
                root_cert: Some(authorities(path)?),
            };
            // The library has taken the URL by now, and what it is handed
            // here besides is the file. Should it ever refuse one that
            // passed the check above, that is a fault of the file still,
            // and is not reported as one of the URL.
            Client::build_with_tls(server, certificates).map_err(|_| Unusable::CaInvalid)?
        }
        None => Client::open(server).map_err(|_| Unusable::Url)?,
    };
    Ok(Named {
        client,
        login,
        in_the_clear,
    })
}

/// How the library is to go about a connection for a store whose operations
/// may take `timeout` each.
///
/// The library's own two timeouts are far too short for a value of
/// megabytes.
fn pacing(timeout: Duration) -> AsyncConnectionConfig {
    AsyncConnectionConfig::new()
        .set_connection_timeout(Some(CONNECT_TIMEOUT))
        .set_response_timeout(Some(timeout))
        .set_pipeline_buffer_size(QUEUED_COMMANDS)
}

/// The address that an attempt to connect takes, of those that a lookup of
/// the server's name has `found`, when `failed` attempts before it have
/// come to nothing: the first for as long as it works, and the next one
/// after every attempt that failed, round and round. `None` for a name that
/// has no address.
///
/// First and next are by the order of the addresses themselves, each of
/// them counted once, and not by the order in which the lookup found them:
/// see [`OneAddress`].
fn address_in_turn(mut found: Vec<SocketAddr>, failed: usize) -> Option<SocketAddr> {
    found.sort_unstable();
    found.dedup();
    found.get(failed.checked_rem(found.len())?).copied()
}

/// What looks the server's name up for the library, and hands it one of
/// the name's addresses for an attempt to connect.
///
/// Left to look the name up itself, the library connects to every address
/// of it at once, keeps the connection that is made first and drops the
/// others. A server that is reached at two of them, as one behind
/// `localhost` is at `127.0.0.1` and at `::1`, then has a connection that
/// says nothing beside every one that is used, with a handshake begun for
/// nothing where TLS is spoken.
///
/// So an attempt takes one address. An address that leads nowhere costs the
/// attempt that took it, and the next attempt takes the next address.
///
/// Which address is the next rests on the addresses alone: they are taken
/// in the order of their numbers, IPv4 before IPv6. It does not rest on the
/// order in which a lookup hands them out, which need not be the same
/// twice. A name server that has several addresses for a name gives them by
/// turns, or shuffled, and a turn that was counted along such an answer
/// could come to the address that just failed again and again, and leave
/// the one that answered. In their own order the turn is the same after
/// every lookup, for as long as the name has the same addresses. What the
/// order of an answer says of the addresses that this host would rather
/// use is given up for that.
struct OneAddress {
    /// See `RedisStore::failed_attempts`.
    failed_attempts: Arc<AtomicUsize>,
}

impl AsyncDNSResolver for OneAddress {
    fn resolve<'a, 'b: 'a>(
        &'a self,
        host: &'b str,
        port: u16,
    ) -> RedisFuture<'a, Box<dyn Iterator<Item = SocketAddr> + Send + 'a>> {
        Box::pin(async move {
            // As the library looks a name up itself. An error here is an
            // I/O error, like every other way in which a server cannot be
            // reached.
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
            // Counted as failed when it is handed its address, and not when
            // it has failed: an attempt that is given up from outside ends
            // without a word. `RedisStore::connect` takes this back for an
            // attempt that got its connection.
            let failed = self.failed_attempts.fetch_add(1, Relaxed);
            // A name without an address is a name that leads nowhere.
            let one = address_in_turn(found, failed)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            Ok(Box::new(std::iter::once(one)) as Box<dyn Iterator<Item = SocketAddr> + Send>)
        })
    }
}

// ---------------------------------------------------------------------------
// What the checks at start-up can find
// ---------------------------------------------------------------------------

/// A step of the checks that a server has to pass before the service starts
/// with it, in the order in which they are taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The connection, the login and a `PING`.
    Connect,
    /// `INFO memory`: whether the server has a limit, and keeps everything
    /// when it has reached it.
    Limit,
    /// The probe's `SET`, which is what stores a secret.
    Put,
    /// The probe's `EVAL` of the take script, which is what hands one out.
    Take,
    /// The probe's `DEL`, which is what destroys one.
    Delete,
}

impl Step {
    /// The name of the step, for whoever is told that it failed.
    pub const fn name(self) -> &'static str {
        match self {
            Step::Connect => "connect",
            Step::Limit => "INFO memory",
            Step::Put => "probe put",
            Step::Take => "probe take",
            Step::Delete => "probe delete",
        }
    }
}

/// Why the service does not start with the server that its settings name.
/// The two cases are told apart because they end a process differently: a
/// supervisor starts a service again that failed, and leaves one alone
/// whose settings were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// Somebody has to change something first: the settings, or how the
    /// server is set up. Another start would end as this one did.
    Refused(Refusal),
    /// The server failed the service in a way that may have passed by the
    /// next start.
    Failed(Failure),
}

/// What has to change before the service can start with a server. Each is
/// one fixed case: nothing of the URL, of a file or of what the server said
/// is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No store can be made of the settings.
    Settings(Unusable),
    /// The server does not let this service do what the step needs: it
    /// refuses the login, or its ACL refuses a command or a key. At
    /// [`Step::Connect`] that is also a password in the URL for a server
    /// that has none, a server in protected mode, which takes nobody from
    /// another host while it has no password, and a database number in the
    /// URL that the server does not have or that the ACL lets nobody
    /// select.
    Denied(Step),
    /// The server has no `maxmemory`. Nothing would stop it from growing
    /// until its host has no memory left.
    NoLimit,
    /// The server's `maxmemory-policy` is not `noeviction`: at its limit it
    /// would make room by deleting secrets that nobody has read yet, and
    /// tell no one.
    Evicts,
    /// The server's answer to `INFO memory` names neither of the two in a
    /// form that is known here, so neither can be checked.
    LimitUnknown,
}

/// What failed in the checks that is no fault of a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The server was not there, or was there and not ready, for all of
    /// [`START_UP_WAIT`]. The kind is that of the last attempt that says
    /// something of the server: see [`reason_so_far`].
    Absent(StoreErrorKind),
    /// The step failed.
    At(Step, StoreErrorKind),
    /// The server answered the step, and not as a store does: what was put
    /// was not what came back, or did not come back as often as it should.
    Wrong(Step),
}

/// What a failure of the store means where a check meets it at `step`.
fn unfit(step: Step, error: StoreError) -> Unfit {
    match error {
        // The login or the ACL. Neither is any different a moment later.
        StoreError::Fatal(StoreErrorKind::Auth) => Unfit::Refused(Refusal::Denied(step)),
        StoreError::Fatal(kind) | StoreError::Unavailable(kind) | StoreError::Unanswered(kind) => {
            Unfit::Failed(Failure::At(step, kind))
        }
        // The probe asks for a full store itself, before it comes here, and
        // it draws its key at random: neither is an answer to a check. Nor
        // is a command that was not sent because nobody waited for it: the
        // checks wait for every answer themselves.
        StoreError::Full | StoreError::Conflict | StoreError::Abandoned => {
            Unfit::Failed(Failure::Wrong(step))
        }
    }
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

/// Whether the store is working, as far as this process knows.
///
/// The monitor alone counts failures, and only those of its own pings: an
/// operation of a request that fails says nothing here, so that one slow
/// request cannot take an instance out of its balancer. What succeeds says
/// that the store is up: the monitor's ping, and an operation of a request
/// that was answered as soon as a ping has to be. A slower answer says
/// nothing either way. If it counted, a server that needs longer than a
/// ping may take would be down with every ping and up with every request,
/// by turns.
struct Health {
    /// The flag that `GET /readyz` reads. It is written only while
    /// `failed_pings` is locked.
    up: AtomicBool,
    /// The pings of the monitor that have failed since anything last
    /// succeeded.
    failed_pings: Mutex<u32>,
}

impl Health {
    /// A store is made before its start-up checks, and serves only after
    /// they have passed: it starts out up.
    fn new() -> Self {
        Self {
            up: AtomicBool::new(true),
            failed_pings: Mutex::new(0),
        }
    }

    fn is_up(&self) -> bool {
        self.up.load(Relaxed)
    }

    /// The count is a number that is valid whatever happened while it was
    /// locked, so a panic elsewhere must not end the monitor.
    ///
    /// The two lines below are written while this is held. Written after
    /// it, a change and the change back could reach the log, and the gauge
    /// that is set along with each line, in the wrong order, and the gauge
    /// would then say the opposite of the flag until the next change.
    fn failed_pings(&self) -> MutexGuard<'_, u32> {
        self.failed_pings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The server has answered.
    fn succeeded(&self) {
        let mut failed_pings = self.failed_pings();
        *failed_pings = 0;
        if !self.up.swap(true, Relaxed) {
            telemetry::store_up();
        }
    }

    /// A ping of the monitor got no answer.
    fn ping_failed(&self) {
        let mut failed_pings = self.failed_pings();
        *failed_pings = failed_pings.saturating_add(1);
        if *failed_pings >= DOWN_AFTER && self.up.swap(false, Relaxed) {
            telemetry::store_down();
        }
    }
}

/// How many pings of the monitor in a row have been answered with what is
/// no reply, now that one more has come to `outcome` after `before` of
/// them. In a row: whatever else becomes of a ping starts the count again,
/// an answer and every other failure alike.
fn garbled_in_a_row(before: u32, outcome: Result<(), StoreError>) -> u32 {
    match outcome {
        Err(
            StoreError::Unavailable(StoreErrorKind::Protocol)
            | StoreError::Unanswered(StoreErrorKind::Protocol),
        ) => before.saturating_add(1),
        _ => 0,
    }
}

/// Whether the monitor asks the server for its limit behind a ping that was
/// just answered: when the server behind a new connection has not been
/// asked yet, and when `answered` pings have been answered since it last
/// said, which is a minute's worth of them.
fn limit_is_due(unasked: bool, answered: u32) -> bool {
    unasked || answered >= CHECK_EVERY
}

/// What the monitor keeps from one of its pings to the next.
#[derive(Default)]
struct Watch {
    /// The pings in a row that were answered with what is no reply.
    garbled: u32,
    /// The pings that were answered since the server last said what its
    /// limit is.
    since_asked: u32,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// What an error of the client library means: one that came in the place of
/// a reply. Only its kind is looked at. `failed` is what the failure is to
/// its operation: [`StoreError::Unavailable`] where the operation's command
/// had not been handed to a connection yet, and [`StoreError::Unanswered`]
/// where it had.
///
/// An error reply of the server to a command is no such error. It arrives as
/// a reply, and [`refusal`] reads it.
fn lost(error: &RedisError, failed: fn(StoreErrorKind) -> StoreError) -> StoreError {
    match error.kind() {
        // The connection could not be made or was lost: the server is not
        // there, the name does not resolve, the TLS handshake failed, or
        // the connection was reset or closed.
        ErrorKind::Io => failed(StoreErrorKind::Connection),
        // What arrived is no reply.
        ErrorKind::Parse => failed(StoreErrorKind::Protocol),
        // The library is given no login to send and sends no command of its
        // own, so no error reply reaches it that it could report as an
        // error. Whatever else it says is nothing that this module knows
        // the way out of.
        _ => StoreError::Fatal(StoreErrorKind::Internal),
    }
}

/// What an error reply of the server means, by its code, which is its first
/// word. A command that was answered with one was not carried out.
///
/// The ACL's refusal is for good. The same user will be refused the same
/// command a moment later too, and somebody has to change the server or the
/// settings first.
fn refusal(code: &str) -> StoreError {
    match code {
        // The ACL refuses the command or the key, no login was sent to a
        // server that wants one, the login was refused, or the server takes
        // nobody without a password from another host (protected mode).
        "NOPERM" | "NOAUTH" | "WRONGPASS" | "DENIED" => StoreError::Fatal(StoreErrorKind::Auth),
        // `LOADING`, `BUSY`, `MISCONF`, `READONLY`, `OOM` wherever nothing
        // was to be stored, and `ERR` with whatever the server says under
        // it, such as that it has no place left for another client: the
        // server is there and cannot do this now. (What `ERR` means as the
        // answer to a login is not left at that: `RedisStore::connect`
        // asks.)
        _ => StoreError::Unavailable(StoreErrorKind::Server),
    }
}

/// What a reply means that is not one of the replies its command has. An
/// error reply is read by its code. Anything else is an answer that says
/// nothing of what became of the command.
fn unexpected(reply: &Value) -> StoreError {
    match reply {
        Value::ServerError(refused) => refusal(refused.code()),
        _ => StoreError::Unanswered(StoreErrorKind::Protocol),
    }
}

/// A failure as it is for an operation whose command was never handed to a
/// connection: whatever went wrong did so before that, and nothing of the
/// operation was carried out.
fn unsent(error: StoreError) -> StoreError {
    match error {
        StoreError::Unanswered(kind) => StoreError::Unavailable(kind),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Commands and their replies
// ---------------------------------------------------------------------------

/// The key that an item is stored under.
fn name(key: &StoreKey) -> String {
    format!("{KEY_PREFIX}{}", key.hex())
}

/// A lifetime in whole milliseconds, which is what the server counts in:
/// rounded up, so that no item goes before its time, and one at the least,
/// because the server takes no lifetime of zero. `None` if the number does
/// not fit.
fn whole_millis(ttl: Duration) -> Option<u64> {
    let millis = u64::try_from(ttl.as_nanos().div_ceil(1_000_000)).ok()?;
    Some(millis.max(1))
}

/// The command that stores `blob` under `key`.
///
/// The blob is taken and not borrowed, so that the caller's buffer is given
/// back here, before the command goes out: from then on the blob exists in
/// the command, and in the copies that the library makes of that on its way
/// to the socket.
fn set(key: &StoreKey, blob: Bytes, reads: Reads, ttl: Duration) -> Result<Cmd, StoreError> {
    // A lifetime that the server could not count is refused like one that
    // the memory backend's clocks cannot hold. An item is never kept for
    // another lifetime than the one that was asked for.
    let unrepresentable = StoreError::Unavailable(StoreErrorKind::Internal);
    let millis = whole_millis(ttl).ok_or(unrepresentable)?;
    // Room for all of it at once. A buffer that grew while the command is
    // put together would be copied as it grew, blob and all.
    let mut command = Cmd::with_capacity(6, blob.len().saturating_add(128));
    command.arg("SET").arg(name(key));
    {
        // The value is one argument, written in two pieces. Putting the
        // counter and the blob together first would be one more copy of
        // the blob.
        let mut value = command.writer_for_next_arg();
        value
            .write_all(&[reads.to_byte()])
            .and_then(|()| value.write_all(&blob))
            .map_err(|_| unrepresentable)?;
    }
    // `NX`: only if the key holds nothing. `PX`: the lifetime, without
    // which the server would keep the item for ever.
    command.arg("NX").arg("PX").arg(millis);
    Ok(command)
}

/// The reply to the `SET` of a put.
fn stored(reply: Value) -> Result<(), StoreError> {
    match reply {
        Value::Okay => Ok(()),
        // What `NX` answers for a key that holds a value. Nothing was
        // written.
        Value::Nil => Err(StoreError::Conflict),
        Value::ServerError(refused) if refused.code() == OUT_OF_MEMORY => Err(StoreError::Full),
        other => Err(unexpected(&other)),
    }
}

/// What the take script found under a key.
enum Found {
    /// Nothing: the item never existed, was read for the last time, was
    /// destroyed or has expired.
    Nothing,
    /// A value that was no item. The script has destroyed it.
    Corrupt,
    /// An item, and one read of it.
    Item(Taken),
}

/// The reply of the take script, which says what happened by its shape:
/// nil for nothing, the number 0 for a value that was no item, and for a
/// read the two of the stored value, as it was before this read, and the
/// milliseconds that it had left.
fn found(reply: Value) -> Result<Found, StoreError> {
    // The script has run, and what it did cannot be read off its reply.
    let unreadable = StoreError::Unanswered(StoreErrorKind::Protocol);
    let parts = match reply {
        Value::Nil => return Ok(Found::Nothing),
        Value::Int(0) => return Ok(Found::Corrupt),
        Value::Array(parts) => parts,
        other => return Err(unexpected(&other)),
    };
    let Ok([Value::BulkString(value), Value::Int(millis)]) = <[Value; 2]>::try_from(parts) else {
        return Err(unreadable);
    };
    // The rule for what a read does to a counter exists once, for every
    // backend. The script has applied it on the server, and here it says
    // what that left.
    let remaining = match value.first().copied().map(Reads::consume) {
        Some(Consumed::Last) => None,
        Some(Consumed::Left(left)) => Some(left),
        // The script hands out no value without a counter. A reply that
        // holds one is not the script's, and nothing of it is passed on.
        Some(Consumed::Invalid) | None => return Err(unreadable),
    };
    let millis = u64::try_from(millis).map_err(|_| unreadable)?;
    Ok(Found::Item(Taken {
        blob: blob_of(value),
        remaining,
        // The server counts in whole milliseconds, and says 0 of an item
        // in its last one. An item that was just read is not one with no
        // time left.
        expires_in: Duration::from_millis(millis.max(1)),
    }))
}

/// The blob of a read, out of the value that the server replied with: the
/// value without the counter in its first byte.
///
/// The value is an allocation of the client library's, of the length of
/// the value, and the blob lives for as long as its reveal is on its way to
/// a client. A value of [`TRANSFER_BUFFER_MIN_BYTES`] or more becomes the
/// blob as it is: nothing is copied, and the counter stays in front of the
/// blob, out of sight. A shorter value would be a short buffer with a life
/// that a client chooses, and the constant says why there is to be none. So
/// its blob is copied into a buffer with that much room, and the value is
/// given back here, at once.
fn blob_of(value: Vec<u8>) -> Bytes {
    if value.len() >= TRANSFER_BUFFER_MIN_BYTES {
        return Bytes::from(value).slice(1..);
    }
    let mut blob = Vec::with_capacity(TRANSFER_BUFFER_MIN_BYTES);
    // A value without a counter has no blob either.
    blob.extend_from_slice(value.get(1..).unwrap_or_default());
    // The buffer keeps its room: see `TRANSFER_BUFFER_MIN_BYTES`.
    Bytes::from(blob)
}

/// The reply to the `DEL` of a delete: how many keys were removed.
fn deleted(reply: Value) -> Result<bool, StoreError> {
    match reply {
        Value::Int(1) => Ok(true),
        Value::Int(0) => Ok(false),
        other => Err(unexpected(&other)),
    }
}

/// The reply to a `PING`.
fn answered(reply: Value) -> Result<(), StoreError> {
    match reply {
        Value::SimpleString(pong) if pong == "PONG" => Ok(()),
        other => Err(unexpected(&other)),
    }
}

/// The reply to the login and to the choice of a database.
fn agreed(reply: Value) -> Result<(), StoreError> {
    match reply {
        Value::Okay => Ok(()),
        other => Err(unexpected(&other)),
    }
}

/// The value of the line `name:value` in a reply to `INFO`, without what is
/// around it. The colon is what keeps `maxmemory_human` from being read as
/// `maxmemory`.
fn info_line<'info>(info: &'info [u8], name: &[u8]) -> Option<&'info [u8]> {
    info.split(|byte| *byte == b'\n').find_map(|line| {
        let value = line.strip_prefix(name)?.strip_prefix(b":")?;
        Some(value.trim_ascii())
    })
}

/// What `INFO memory` says of the two settings that decide whether a server
/// may hold secrets. `None` is a setting that the reply does not name, or
/// not in a form that is known here.
#[derive(Debug, PartialEq, Eq)]
struct Limit {
    /// `maxmemory` in bytes. 0 is no limit at all.
    maxmemory: Option<u64>,
    /// Whether `maxmemory_policy` is `noeviction`.
    keeps_everything: Option<bool>,
}

/// The reply to `INFO memory`: lines of a name, a colon and a value.
fn limit(reply: Value) -> Result<Limit, StoreError> {
    let info = match reply {
        Value::BulkString(info) => info,
        other => return Err(unexpected(&other)),
    };
    let bytes = |digits: &[u8]| {
        // Digits and nothing else: a parser of numbers takes a sign too.
        let plain = !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
        let digits = std::str::from_utf8(digits).ok().filter(|_| plain)?;
        digits.parse::<u64>().ok()
    };
    Ok(Limit {
        maxmemory: info_line(&info, b"maxmemory").and_then(bytes),
        keeps_everything: info_line(&info, b"maxmemory_policy")
            .map(|policy| policy == b"noeviction"),
    })
}

/// The command that asks a server for one section of what it says of
/// itself: `memory` is what [`limit`] reads, `server` what [`run_id`] reads,
/// and `replication` what [`stands_alone`] reads.
fn info(section: &str) -> Cmd {
    let mut info = redis::cmd("INFO");
    info.arg(section);
    info
}

/// The reply to `INFO memory`, as what is wrong with the server's limit, if
/// anything is: the question of the second check at the start, which the
/// monitor asks again while the service runs.
fn limit_refused(reply: Value) -> Result<Option<Refusal>, StoreError> {
    let found = limit(reply)?;
    Ok(match (found.maxmemory, found.keeps_everything) {
        (Some(0), _) => Some(Refusal::NoLimit),
        (_, Some(false)) => Some(Refusal::Evicts),
        (Some(_), Some(true)) => None,
        _ => Some(Refusal::LimitUnknown),
    })
}

/// The reply to `INFO replication`: whether the server stands alone, which
/// is that it is a primary and has no replica. Said the way round in which
/// a reply that does not say counts as a server that does not.
fn stands_alone(reply: Value) -> Result<bool, StoreError> {
    let info = match reply {
        Value::BulkString(info) => info,
        other => return Err(unexpected(&other)),
    };
    let primary = info_line(&info, b"role") == Some(b"master");
    let no_replica = info_line(&info, b"connected_slaves") == Some(b"0");
    Ok(primary && no_replica)
}

/// The reply to `INFO replication` as the monitor reads it while the
/// service runs: as [`stands_alone`] reads it, but for an error reply. To
/// the monitor that is an answer like any other, and no failure, least of
/// all one that is for good: a server that refuses the question does not
/// say that it stands alone.
fn alone_as_far_as_it_says(reply: Value) -> Result<bool, StoreError> {
    match reply {
        Value::ServerError(_) => Ok(false),
        other => stands_alone(other),
    }
}

/// The reply to `INFO server`, of which one line is read: the run id, a name
/// that a server draws for itself when it is started, and that no other
/// start of it draws again. `None` is a reply that names none. An error
/// reply is one of those and no failure: the id is asked for to tell a
/// server that was started anew, and nothing else depends on it.
///
/// The id is compared and never shown: it is in no log line and in no
/// error.
fn run_id(reply: Value) -> Result<Option<Vec<u8>>, StoreError> {
    let info = match reply {
        Value::BulkString(info) => info,
        Value::ServerError(_) => return Ok(None),
        other => return Err(unexpected(&other)),
    };
    let id = info_line(&info, b"run_id").filter(|id| !id.is_empty());
    Ok(id.map(<[u8]>::to_vec))
}

/// What a server's settings say of a secret that was read: whether a
/// restart of the server could bring it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Persistence {
    /// It could not. The server writes nothing to disk, or it writes every
    /// command to its log and syncs the log before it answers.
    Sound,
    /// It could. The server takes snapshots, each of which holds what was
    /// stored at its moment, or it keeps a log that it syncs later than it
    /// answers.
    CanRestore,
    /// The server does not say.
    Unknown,
}

impl Persistence {
    /// What the operator of the service is told of it, if anything.
    const fn warning(self) -> Option<StoreWarning> {
        match self {
            Persistence::Sound => None,
            Persistence::CanRestore => Some(StoreWarning::PersistenceCanRestore),
            Persistence::Unknown => Some(StoreWarning::PersistenceUnknown),
        }
    }
}

/// The settings of a server that decide whether it can bring back a secret
/// which was read: what [`persistence`] reads.
const PERSISTENCE_SETTINGS: [&str; 6] = [
    "save",
    "appendonly",
    "appendfsync",
    "no-appendfsync-on-rewrite",
    "shutdown-on-sigterm",
    "shutdown-on-sigint",
];

/// The command that asks a server for those settings, all in one.
fn config_get() -> Cmd {
    let mut settings = redis::cmd("CONFIG");
    settings.arg("GET").arg(&PERSISTENCE_SETTINGS);
    settings
}

/// Whether a server takes a snapshot when a signal tells it to stop, though
/// it has no rule for snapshots: `on_the_signal` is what the server is set
/// to do then, the value of `shutdown-on-sigterm` or of
/// `shutdown-on-sigint`. That is a list of words, and `save` is the one
/// that says so. `nosave` says the opposite, and `default`, `now`, `force`
/// and whatever else a server may have say nothing of it.
fn saves_when_stopped(on_the_signal: &[u8]) -> bool {
    let mut words = on_the_signal.split(u8::is_ascii_whitespace);
    words.any(|word| word == b"save")
}

/// The reply to the `CONFIG GET` of [`config_get`]: the names and the
/// values of the settings by turns, in whatever order the server has them.
///
/// An error reply is no failure here, and above all none that is for good.
/// The question is asked for a warning's sake, the ACL of a service need
/// not allow it, and a service that it is refused goes on to serve.
fn persistence(reply: Value) -> Result<Persistence, StoreError> {
    let settings = match reply {
        Value::Array(settings) => settings,
        Value::ServerError(_) => return Ok(Persistence::Unknown),
        other => return Err(unexpected(&other)),
    };
    let (pairs, _) = settings.as_chunks::<2>();
    let setting = |name: &str| {
        pairs.iter().find_map(|pair| match pair {
            [Value::BulkString(named), Value::BulkString(value)] if named == name.as_bytes() => {
                Some(value.as_slice())
            }
            _ => None,
        })
    };
    // A server that leaves one of them out is one that does not say.
    let [
        Some(snapshots),
        Some(log),
        Some(sync),
        Some(rewrite),
        Some(on_sigterm),
        Some(on_sigint),
    ] = PERSISTENCE_SETTINGS.map(setting)
    else {
        return Ok(Persistence::Unknown);
    };
    // Said the way round in which a value that is not known here counts as
    // one that can bring a secret back.
    let no_snapshots = snapshots.is_empty();
    // A log is synced before the server answers only where it is synced
    // with every command, and at all times: with `no-appendfsync-on-rewrite
    // yes` it is not synced for as long as the log is rewritten or a
    // snapshot is taken.
    let log_is_sound = log == b"no" || (sync == b"always" && rewrite == b"no");
    let no_snapshot_at_the_end = !saves_when_stopped(on_sigterm) && !saves_when_stopped(on_sigint);
    Ok(if no_snapshots && log_is_sound && no_snapshot_at_the_end {
        Persistence::Sound
    } else {
        Persistence::CanRestore
    })
}

/// Remembers `now` in the place of what was remembered, and says whether
/// that was something else. What is remembered for the first time has
/// changed nothing.
fn renewed<T: PartialEq>(remembered: &mut Option<T>, now: T) -> bool {
    let before = remembered.replace(now);
    before.is_some() && before != *remembered
}

/// What the server has last said of itself, wherever the monitor has to
/// tell what is new in what the server says next. Each is `None` until the
/// server was asked for the first time. None of it is ever logged, and none
/// of it leaves the store.
#[derive(Default)]
struct Told {
    /// The run id of the server: see [`run_id`]. Another one is another
    /// start of the server, or another server, and either has none of the
    /// secrets that a server without persistence held before. The monitor
    /// is the first to ask, and the first id is news to nobody.
    run_id: Option<Vec<u8>>,
    /// What its settings say of a secret that was read. The checks at the
    /// start are the first to ask, and what they find is theirs to report.
    persistence: Option<Persistence>,
    /// Whether it stands alone: see [`stands_alone`]. The checks at the
    /// start are the first to ask this as well.
    alone: Option<bool>,
}

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

/// The Redis and Valkey backend. Its operations are reached through
/// [`Store`](super::Store).
pub struct RedisStore {
    /// The library's client for the server of the settings: what a
    /// connection is made of. It is large, and a store takes as much room
    /// as the larger of the two backends, so it is kept behind a pointer.
    client: Box<Client>,
    /// What every new connection is told first: see [`login`].
    login: Vec<Cmd>,
    /// The one connection of this process, and the turn to use it: whoever
    /// holds the lock has the connection to itself, from its command to
    /// that command's reply. `None` is no connection, and the operation
    /// that finds none makes one.
    ///
    /// A connection is kept from one operation to the next only when it has
    /// answered, with a reply that its command has. One that failed, that
    /// owes a reply or that said something else is given up with everything
    /// of it: the next operation starts on a new one. So no reply that
    /// comes late can be taken for the reply to a later command, and a
    /// connection that has gone silent is used once and no more.
    ///
    /// A connection that is kept keeps what the library has allocated for
    /// it: a buffer for what is sent, of up to twice the largest command
    /// that it has carried, and a buffer for what is read, of up to four
    /// times the largest reply. Neither is made smaller or emptied while
    /// the connection lives, and on a server that works that is for as long
    /// as the process does. So a process that has stored and handed out
    /// blobs of the largest size can hold six times that size while it does
    /// nothing at all. What its two buffers hold then is the ciphertext of
    /// the blobs that it stored and of the blobs that it read last, as many
    /// of them as fit: a command or a reply overwrites what lay in its
    /// place before, and nothing else ever does. The memory ceiling counts
    /// both buffers as large as they can become
    /// (`Config::worst_case_memory_bytes`, which says how they grow).
    link: tokio::sync::Mutex<Option<MultiplexedConnection>>,
    /// How many attempts to connect have come to nothing so far. That is
    /// what says which address of the server's name the next attempt
    /// takes: see [`OneAddress`].
    failed_attempts: Arc<AtomicUsize>,
    /// How many replies the connection has handed to the commands of
    /// operations so far. The monitor tells by it whether the server has
    /// answered anybody while a ping of its own waited for its turn.
    replies: AtomicUsize,
    /// True from the moment a connection is made until the monitor has
    /// asked the server behind it for its limit: a new connection may lead
    /// to a server that was started anew, or to another one. And true
    /// again where one of the monitor's questions could not be asked.
    unasked: AtomicBool,
    /// What the server said when it was last asked: see [`Told`].
    told: Mutex<Told>,
    /// How long an operation may wait for its turn, and how long its
    /// command may then take: `Config::store_timeout`.
    timeout: Duration,
    /// Whether what is sent to the server leaves this host unencrypted.
    in_the_clear: bool,
    health: Health,
    /// Turns true when an operation has failed for good, and stays true.
    /// It is what ends [`RedisStore::monitor`].
    failed_for_good: watch::Sender<bool>,
    /// Turns true when the process begins to end, and stays true: see
    /// [`RedisStore::send_nothing_more`].
    ending: watch::Sender<bool>,
}

impl RedisStore {
    /// The store for the server that `redis` names. An operation of it
    /// waits for its turn for up to `timeout`, which is
    /// `Config::store_timeout`, and then takes no longer than that.
    ///
    /// Nothing is sent here. The connection is made when the first command
    /// needs it, so a server that is not there, a login that is refused and
    /// a command that the ACL does not allow are all found by the first
    /// operation and not by this: an `Err` is a fault of the settings alone
    /// (see [`Unusable`]).
    ///
    /// `rediss://` verifies the server's certificate, against the web's
    /// authorities that are compiled in, or against the certificates of
    /// `ST_REDIS_CA_FILE` and nothing else where that is set. There is no
    /// way to switch that off: the library takes `#insecure` at the end of
    /// a URL for it, `Config` refuses such a URL, and the code that it
    /// would need is not compiled in.
    pub fn new(redis: &RedisConfig, timeout: Duration) -> Result<Self, Unusable> {
        let Named {
            client,
            login,
            in_the_clear,
        } = named(redis)?;
        Ok(Self {
            client: Box::new(client),
            login,
            link: tokio::sync::Mutex::new(None),
            failed_attempts: Arc::default(),
            replies: AtomicUsize::new(0),
            unasked: AtomicBool::new(false),
            told: Mutex::default(),
            timeout,
            in_the_clear,
            health: Health::new(),
            failed_for_good: watch::Sender::new(false),
            ending: watch::Sender::new(false),
        })
    }

    /// Whether a store can be made of `redis`, as far as that shows without
    /// a server: the client library takes the URL, and the file of
    /// `ST_REDIS_CA_FILE` holds certificates that can be used.
    /// `secrets-transfer check` asks this, and connects to nothing.
    pub fn verify(redis: &RedisConfig) -> Result<(), Unusable> {
        named(redis).map(|_| ())
    }

    /// A new connection that has been greeted, and has answered. Until
    /// then nothing else is sent on it.
    ///
    /// The greeting is the login where the URL has one ([`login`]), and a
    /// `PING` where it has none. So every new connection has had an answer
    /// from its server before a command is sent on it that changes
    /// anything: a server that takes connections and answers nothing is
    /// sent no take.
    ///
    /// The library makes the connection, at one attempt and to one address
    /// ([`OneAddress`]), and does nothing more. An attempt that fails is
    /// not followed by another: the failure is reported at once, and the
    /// next attempt is that of whoever asks next. A connection that is lost
    /// is not replaced by the library either, whose own would not have been
    /// greeted: it is given up here with its first failure (see
    /// [`RedisStore::exchange`]), and the next operation makes a new one.
    ///
    /// Whatever fails here has failed before the command of an operation
    /// was handed to a connection: it is the failure of a command that was
    /// never sent.
    async fn connect(&self) -> Result<MultiplexedConnection, StoreError> {
        let failed_before = self.failed_attempts.load(Relaxed);
        let one_address = OneAddress {
            failed_attempts: Arc::clone(&self.failed_attempts),
        };
        let config = pacing(self.timeout).set_dns_resolver(one_address);
        let mut connection = self
            .client
            .get_multiplexed_async_connection_with_config(&config)
            .await
            .map_err(|error| lost(&error, StoreError::Unavailable))?;
        self.unasked.store(true, Relaxed);
        let ping = redis::cmd("PING");
        for word in &self.login {
            let reply = greet(&mut connection, word).await?;
            if matches!(&reply, Value::ServerError(refused) if refused.code() == NO_CODE) {
                // Two things come under this code that are not alike. A
                // server that has no place left for another client says so
                // when it takes the connection, before any word, and closes
                // it. Where the first word was on its way by then, the
                // library hands that on as the reply to it, which is how it
                // comes here. (Where it was not, the library drops what the
                // server said, and the word finds the connection closed.)
                // That passes. A server that has no password to check this
                // one against, or no database of this number, says so as
                // well, and that is for good. So the server is asked one
                // thing more on this connection, which changes nothing. An
                // answer is a server that is there and has a place for this
                // client, so it is the word that it refuses: for good, as
                // it is when the answer is that this user may not ask. If
                // nothing comes, or another error, the first error stands
                // as its code reads.
                let there = greet(&mut connection, &ping).await.and_then(answered);
                return Err(match there {
                    Ok(()) | Err(StoreError::Fatal(StoreErrorKind::Auth)) => {
                        StoreError::Fatal(StoreErrorKind::Auth)
                    }
                    Err(_) => StoreError::Unavailable(StoreErrorKind::Server),
                });
            }
            agreed(reply).map_err(unsent)?;
        }
        if self.login.is_empty() {
            let reply = greet(&mut connection, &ping).await?;
            answered(reply).map_err(unsent)?;
        }
        // This attempt has its connection, so the next one takes the
        // address that this one took.
        self.failed_attempts.store(failed_before, Relaxed);
        Ok(connection)
    }

    /// From now on no command of an operation is handed to a connection:
    /// the process is about to end. An operation that is waiting for its
    /// turn, or for a connection to be made, ends there and then as one
    /// that was not carried out, and so does every operation that is asked
    /// for from now on. The one whose command is on its way goes on to wait
    /// for its reply.
    ///
    /// Without this, an operation whose turn came while the process waits
    /// for the last of them would be sent with a moment left to live: a
    /// take would be carried out, and cut with the runtime before its reply
    /// was there.
    pub(super) fn send_nothing_more(&self) {
        self.ending.send_replace(true);
    }

    /// Returns when the store has been told to send nothing more.
    async fn told_to_send_nothing_more(&self) {
        // An error is a sender that is gone, and this one is a part of the
        // store that is borrowed here.
        let _ = self.ending.subscribe().wait_for(|ending| *ending).await;
    }

    /// The connection that an operation has for its turn: the one of
    /// `link`, taken out of it, or a new one where there is none, which has
    /// to have answered its greeting by `by`. A connection that is being
    /// made is waited for outside of the library's own timeouts.
    ///
    /// Nothing of the operation has been sent when this fails, and a
    /// connection that was not greeted in time is closed. So is one that
    /// was still being made when the process began to end.
    async fn greeted(
        &self,
        link: &mut Option<MultiplexedConnection>,
        by: Instant,
    ) -> Result<MultiplexedConnection, StoreError> {
        if let Some(connection) = link.take() {
            return Ok(connection);
        }
        let never_sent = Err(StoreError::Unavailable(StoreErrorKind::Timeout));
        tokio::select! {
            // The two ends of the wait are looked at first. The end of the
            // process: a connection that is there in the same moment is
            // not used any more. And the time, as in `exchange`: the
            // library's timeout for the reply to a greeting can run out in
            // the same turn of the clock.
            biased;
            () = self.told_to_send_nothing_more() => never_sent,
            () = tokio::time::sleep_until(by) => never_sent,
            connected = self.connect() => connected,
        }
    }

    /// Sends `command`, once, on `connection`, and returns its reply, which
    /// has until `deadline` to come.
    ///
    /// The connection is put into `link` when it has answered, and by
    /// nothing else. Whatever ends this in another way, a failure, the
    /// deadline or a caller that has gone away, leaves `link` empty and
    /// closes the connection: it may owe a reply.
    ///
    /// From here on nothing is known of a command that fails: it may never
    /// have left, and it may have been carried out.
    async fn exchange(
        &self,
        link: &mut Option<MultiplexedConnection>,
        mut connection: MultiplexedConnection,
        command: &Cmd,
        deadline: Instant,
    ) -> Result<Value, StoreError> {
        let reply = tokio::select! {
            // The deadline is looked at first. The library's timeout for a
            // reply is as long as an operation's and starts no earlier, so
            // the two can run out in one turn of the clock, and then it is
            // this one that answers: a wait that has reached its end is a
            // timeout, and not the lost connection that the library's own
            // timeout looks like.
            biased;
            () = tokio::time::sleep_until(deadline) => {
                return Err(StoreError::Unanswered(StoreErrorKind::Timeout));
            }
            // Not `query_async`: that would turn the reply into a type,
            // and say of a reply that does not fit what it was.
            reply = connection.send_packed_command(command) => {
                reply.map_err(|error| lost(&error, StoreError::Unanswered))?
            }
        };
        *link = Some(connection);
        self.replies.fetch_add(1, Relaxed);
        Ok(reply)
    }

    /// One operation: waits for its turn, sends `command`, once, and has
    /// `read` say what the reply means. `None` is an operation whose turn
    /// did not come.
    ///
    /// The turn is the connection to itself, and a connection that has
    /// answered its greeting. It is waited for as long as an operation of a
    /// request may take, and where a connection has to be made first, that
    /// has `limit` of this time and no more than is left of it. An
    /// operation whose turn has not come by then has sent nothing, and
    /// neither has one that was still waiting for it when the process
    /// began to end ([`RedisStore::send_nothing_more`]).
    ///
    /// The reply then has `limit`, counted from the moment at which the
    /// command is handed to the connection: what the turn took is not taken
    /// from it. A take that had to share its time with a login would be
    /// sent late, be carried out, and run out of time before its item came
    /// back. So an operation of a request, whose limit is the time of the
    /// turn, is over within twice that time, which is what a request waits
    /// for it (`Config::store_wait`).
    ///
    /// When the turn has come, `awaited` is asked whether anybody still
    /// waits for the result: once, and immediately before the command is
    /// handed to the connection. Where nobody does, the command is not
    /// sent. The turn is given up, the connection is kept for whoever comes
    /// next, and the operation ends with [`StoreError::Abandoned`]. That is
    /// said of no command that was handed to the connection: from the
    /// hand-over on nobody is asked any more, and the operation goes to its
    /// end.
    async fn in_its_turn<T>(
        &self,
        command: &Cmd,
        limit: Duration,
        read: Read<T>,
        awaited: impl FnOnce() -> bool,
    ) -> Option<Result<T, StoreError>> {
        let turn_ends = Instant::now() + self.timeout;
        let turn = tokio::select! {
            // Looked at first: once the process is ending, a turn that
            // comes in the same moment is not taken.
            biased;
            () = self.told_to_send_nothing_more() => None,
            turn = tokio::time::timeout_at(turn_ends, self.link.lock()) => turn.ok(),
        };
        let mut link = turn?;
        let greeted_by = turn_ends.min(Instant::now() + limit);
        let connection = self.greeted(&mut link, greeted_by).await;
        let handed_over = Instant::now();
        let outcome = match connection {
            // Asked here, once, and nowhere else. Nothing is waited for
            // between the answer and the hand-over of the command: the
            // question is as late as it can be, and behind a "no" nothing
            // is handed over.
            Ok(connection) if awaited() => {
                let deadline = handed_over + limit;
                let reply = self.exchange(&mut link, connection, command, deadline);
                reply.await.and_then(read)
            }
            Ok(connection) => {
                // Nothing was sent on it since it last answered: it owes no
                // reply, and serves the next operation as it would have
                // served this one.
                *link = Some(connection);
                Err(StoreError::Abandoned)
            }
            Err(never_sent) => Err(never_sent),
        };
        if matches!(outcome, Err(StoreError::Unanswered(_))) {
            // Also where a reply came and was none that the command has:
            // whatever sent it is not asked a second thing on this
            // connection.
            *link = None;
        }
        drop(link);
        match outcome {
            // See `Health` for why a slow answer does not count.
            Ok(_) if handed_over.elapsed() <= PING_TIMEOUT => self.health.succeeded(),
            Err(StoreError::Fatal(_)) => {
                self.failed_for_good.send_replace(true);
            }
            // Only the monitor counts failures. And an operation that was
            // not sent because nobody waited for it says nothing of the
            // server either way.
            _ => {}
        }
        Some(outcome)
    }

    /// One operation, as [`RedisStore::in_its_turn`] carries it out, for
    /// whoever has nothing else to say of a turn that did not come than of
    /// any other command that could not be sent in time: every operation of
    /// a request, and every check at the start.
    async fn ask<T>(
        &self,
        command: &Cmd,
        limit: Duration,
        read: Read<T>,
        awaited: impl FnOnce() -> bool,
    ) -> Result<T, StoreError> {
        let never_sent = Err(StoreError::Unavailable(StoreErrorKind::Timeout));
        self.in_its_turn(command, limit, read, awaited)
            .await
            .unwrap_or(never_sent)
    }

    pub(super) async fn put(
        &self,
        key: &StoreKey,
        blob: Bytes,
        reads: Reads,
        ttl: Duration,
        awaited: impl FnOnce() -> bool,
    ) -> Result<(), StoreError> {
        let command = set(key, blob, reads, ttl)?;
        self.ask(&command, self.timeout, stored, awaited).await
    }

    pub(super) async fn take(
        &self,
        key: &StoreKey,
        awaited: impl FnOnce() -> bool,
    ) -> Result<Option<Taken>, StoreError> {
        let mut command = redis::cmd("EVAL");
        // The script, and the one key that it may touch.
        command.arg(TAKE).arg(1).arg(name(key));
        match self.ask(&command, self.timeout, found, awaited).await? {
            Found::Item(taken) => Ok(Some(taken)),
            Found::Nothing => Ok(None),
            Found::Corrupt => {
                // The one line that a store writes about an item: nobody
                // else gets to see this, because the caller is told what it
                // is told of any item that is not there.
                let item = Some(key.item_tag());
                telemetry::store_error(StoreOp::Take, StoreErrorKind::Corrupt, item);
                Ok(None)
            }
        }
    }

    pub(super) async fn delete(&self, key: &StoreKey) -> Result<bool, StoreError> {
        let mut command = redis::cmd("DEL");
        command.arg(name(key));
        self.ask(&command, self.timeout, deleted, always).await
    }

    pub(super) async fn ping(&self) -> Result<(), StoreError> {
        let ping = redis::cmd("PING");
        self.ask(&ping, self.timeout, answered, always).await
    }

    pub(super) fn is_up(&self) -> bool {
        self.health.is_up()
    }

    /// Asks the server every five seconds whether it is there, and keeps
    /// the flag that `GET /readyz` reads: down after two pings in a row
    /// that got no answer, up again with the first answer. Between requests
    /// nothing else would notice a server that is gone, or a connection
    /// that it closed.
    ///
    /// A ping takes its turn on the connection like every operation. Behind
    /// a blob that is on its way it waits, for as long as an operation may
    /// take, and is no ping that failed: a transfer that takes its time is
    /// not a server that is gone. Nor is a ping one that failed whose turn
    /// did not come in all that time, behind commands that were answered
    /// one after the other: it was never sent, and a server that answers
    /// everybody else is not down. Such a ping counts as failed only where
    /// no command at all was answered while it waited, which is how a
    /// server that has gone silent under its requests is found.
    ///
    /// Requests are never held back because of the flag. Each of them is
    /// tried, and succeeds or fails by itself.
    ///
    /// The flag says that the server answers, and a ping is all that it
    /// rests on. A server that answers and stores nothing, as a replica
    /// does that takes no writes, is up by it: its requests fail one by
    /// one, each with its own line.
    ///
    /// The server is also asked for its limit again, as the checks at the
    /// start asked it: behind every new connection, which may lead to a
    /// server that was started anew or to another one, and once a minute.
    /// A server that has no limit any more, or that evicts, deletes secrets
    /// that nobody has read, and nothing else would ever say so.
    ///
    /// Behind that question the server is asked what an operator should
    /// hear of when it changes ([`RedisStore::ask_what_is_new`]): whether
    /// it is still the server that was started when it was last asked, and
    /// whether its settings have come to be such that a secret which was
    /// read could come back. What is new is said in a `store_warning`, and
    /// none of these questions can fail the store.
    ///
    /// This returns when the store cannot go on as it is, and the process
    /// that ends then is started again by its supervisor, whose checks at
    /// the start say what is wrong:
    ///
    /// - An operation has failed for good, the monitor's own or a
    ///   request's: the server refuses the login, or its ACL refuses a
    ///   command or a key.
    /// - The server is no longer set up to keep every secret.
    /// - Two pings in a row were answered with what is no reply at all.
    ///   That is no server of this kind: another service behind the port,
    ///   or a proxy that says in its own words that it has no server to
    ///   pass anything on to.
    ///
    /// It also returns, without a word, when the process begins to end
    /// ([`RedisStore::send_nothing_more`]): what becomes of a ping then is
    /// news to nobody.
    pub(super) async fn monitor(&self) {
        let watching = async {
            let mut failed_for_good = self.failed_for_good.subscribe();
            let mut pings = interval(PING_INTERVAL);
            // A ping that was due while the process stood still is not made
            // up for: one answer says how the server is now.
            pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut watch = Watch::default();
            loop {
                tokio::select! {
                    // Looked at first: a store that has failed for good is
                    // not asked again.
                    biased;
                    // An error is a sender that is gone, and this one is a
                    // part of the store that is borrowed here.
                    _ = failed_for_good.wait_for(|failed| *failed) => return,
                    _ = pings.tick() => {}
                }
                if self.ping_and_ask(&mut watch).await.is_break() {
                    return;
                }
            }
        };
        tokio::select! {
            // Looked at first, so that a ping which the end of the process
            // has kept from being sent is not taken for one that failed.
            biased;
            () = self.told_to_send_nothing_more() => {}
            () = watching => {}
        }
    }

    /// One ping of the monitor, and behind it the questions for the server
    /// where they are due. `Break` is the end of the monitor.
    async fn ping_and_ask(&self, watch: &mut Watch) -> ControlFlow<()> {
        let ping = redis::cmd("PING");
        let replies_before = self.replies.load(Relaxed);
        let outcome = match self
            .in_its_turn(&ping, PING_TIMEOUT, answered, always)
            .await
        {
            Some(outcome) => outcome,
            // Never sent, behind the commands of others. Where one of them
            // was answered while this ping waited, the server is there, and
            // a ping could add nothing to that.
            None if self.replies.load(Relaxed) != replies_before => {
                return ControlFlow::Continue(());
            }
            None => Err(StoreError::Unavailable(StoreErrorKind::Timeout)),
        };
        watch.garbled = garbled_in_a_row(watch.garbled, outcome);
        match outcome {
            Ok(()) => {
                watch.since_asked = watch.since_asked.saturating_add(1);
                // Taken before a question is sent: a connection that is
                // made while one is under way is then asked about by the
                // next ping.
                let new_connection = self.unasked.swap(false, Relaxed);
                if limit_is_due(new_connection, watch.since_asked) {
                    let memory = info("memory");
                    match self
                        .in_its_turn(&memory, PING_TIMEOUT, limit_refused, always)
                        .await
                    {
                        Some(Ok(None)) => {
                            watch.since_asked = 0;
                            return self.ask_what_is_new(new_connection).await;
                        }
                        Some(Ok(Some(_))) => {
                            let unfit = StoreErrorKind::Unfit;
                            telemetry::store_error(StoreOp::Check, unfit, None);
                            return ControlFlow::Break(());
                        }
                        Some(Err(StoreError::Fatal(kind))) => {
                            telemetry::store_error(StoreOp::Check, kind, None);
                            return ControlFlow::Break(());
                        }
                        // No answer: asked again with the next ping.
                        Some(Err(StoreError::Unavailable(kind) | StoreError::Unanswered(kind))) => {
                            telemetry::store_error(StoreOp::Check, kind, None);
                            self.unasked.store(true, Relaxed);
                        }
                        // Not asked, behind the commands of others: asked
                        // with the next ping, and nothing to report.
                        None => self.unasked.store(true, Relaxed),
                        // The question stores nothing, and is sent whoever
                        // waits for its answer.
                        Some(Err(
                            StoreError::Full | StoreError::Conflict | StoreError::Abandoned,
                        )) => {}
                    }
                }
            }
            // Nobody else sees what becomes of this ping, so the lines are
            // written here: a request's operation is logged by the request.
            Err(StoreError::Unavailable(kind) | StoreError::Unanswered(kind)) => {
                telemetry::store_error(StoreOp::Ping, kind, None);
                self.health.ping_failed();
                if watch.garbled >= DOWN_AFTER {
                    return ControlFlow::Break(());
                }
            }
            Err(StoreError::Fatal(kind)) => {
                telemetry::store_error(StoreOp::Ping, kind, None);
                return ControlFlow::Break(());
            }
            // A ping stores nothing, so no reply to it means that there is
            // no room, or that a key is taken. And it is sent whoever waits
            // for its answer.
            Err(StoreError::Full | StoreError::Conflict | StoreError::Abandoned) => {}
        }
        ControlFlow::Continue(())
    }

    /// What the server last said of itself. Each part of it is valid
    /// whatever happened while it was locked, so a panic elsewhere must not
    /// end the monitor.
    fn told(&self) -> MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the monitor asks the server behind a question for its limit
    /// that was answered well, each as a command of its own. `Break` is the
    /// end of the monitor.
    ///
    /// - Behind a new connection, `INFO server`, for the server's run id.
    ///   An id that is not the one of the answer before is a server that
    ///   was started anew in between, or another server: without
    ///   persistence, every secret that was waiting is gone. The connection
    ///   that was lost says no more of that than of any moment in which the
    ///   network failed, so it is said here, once, as the warning
    ///   `server_restarted`. The first id that a server names is remembered
    ///   and is news to nobody, and a server that names none is not known
    ///   to be another one.
    /// - `CONFIG GET` and `INFO replication`, as the checks at the start
    ///   ask them, and whenever the limit is asked for: settings can be
    ///   changed and a replica attached while the server runs, with nothing
    ///   said on the connection. A warning that the answer gives, and that
    ///   the answer before it did not give, is written. What the answer
    ///   before it gave as well was said then, by the monitor or by the
    ///   checks.
    ///
    /// The questions are asked for the log's sake, and nothing else rests
    /// on them: see [`RedisStore::enquire`] for what becomes of one that is
    /// not answered. The round ends with the first of those, so that a
    /// server which has stopped answering is asked nothing more until the
    /// next ping has found it there.
    async fn ask_what_is_new(&self, new_connection: bool) -> ControlFlow<()> {
        if new_connection {
            let server = info("server");
            let Some(named) = self.enquire(&server, run_id).await? else {
                return ControlFlow::Continue(());
            };
            if let Some(id) = named {
                let restarted = renewed(&mut self.told().run_id, id);
                if restarted {
                    telemetry::store_warning(StoreWarning::ServerRestarted);
                }
            }
        }
        let settings = config_get();
        let Some(found) = self.enquire(&settings, persistence).await? else {
            return ControlFlow::Continue(());
        };
        let changed = renewed(&mut self.told().persistence, found);
        if let Some(warning) = found.warning().filter(|_| changed) {
            telemetry::store_warning(warning);
        }
        let replication = info("replication");
        let Some(alone) = self.enquire(&replication, alone_as_far_as_it_says).await? else {
            return ControlFlow::Continue(());
        };
        let changed = renewed(&mut self.told().alone, alone);
        if changed && !alone {
            telemetry::store_warning(StoreWarning::Replication);
        }
        ControlFlow::Continue(())
    }

    /// One of the questions of [`RedisStore::ask_what_is_new`], with as
    /// long for its answer as a ping has. `Continue(None)` is a question
    /// that got no answer.
    ///
    /// That is no failure of anything, and it is not said in the log:
    /// nothing is known of the server that the ping before it has not just
    /// shown. What was remembered stays as it was, and the question is
    /// asked again behind the next ping that finds the server unasked.
    async fn enquire<T>(&self, question: &Cmd, read: Read<T>) -> ControlFlow<(), Option<T>> {
        match self.in_its_turn(question, PING_TIMEOUT, read, always).await {
            Some(Ok(answer)) => ControlFlow::Continue(Some(answer)),
            // Not asked, behind the commands of others.
            None => {
                self.unasked.store(true, Relaxed);
                ControlFlow::Continue(None)
            }
            // The connection that owed the answer is given up, or none
            // could be made for the question: the next one is new, and
            // what is behind a new connection is unasked.
            Some(Err(StoreError::Unavailable(_) | StoreError::Unanswered(_))) => {
                ControlFlow::Continue(None)
            }
            // No reply to one of these questions is read as a refusal. What
            // has failed for good is the login of a connection that the
            // question needed, or the library: either fails the store
            // whoever asks, and the monitor is the one to say so.
            Some(Err(StoreError::Fatal(kind))) => {
                telemetry::store_error(StoreOp::Check, kind, None);
                ControlFlow::Break(())
            }
            // No question stores anything, and each is sent whoever waits
            // for its answer.
            Some(Err(StoreError::Full | StoreError::Conflict | StoreError::Abandoned)) => {
                ControlFlow::Continue(None)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The checks at start-up
// ---------------------------------------------------------------------------

/// The limit of an attempt to reach the server that has all the time it can
/// use: what a connection and an answer take.
const WHOLE_ATTEMPT: Duration = CONNECT_TIMEOUT.saturating_add(PING_TIMEOUT);

/// The limit of one attempt to reach the server, when `left` is left of the
/// wait for it. An attempt is a connection and a ping, and each of the two
/// may take the limit. So the limit is half of what is left, and no attempt
/// lasts beyond the wait. It is never more than a connection and an answer
/// take.
fn attempt_limit(left: Duration) -> Duration {
    (left / 2).min(WHOLE_ATTEMPT)
}

/// Why the server could not be reached, as the wait for it stands now that
/// one more attempt has failed with `kind` under the limit `limit`, when
/// `before` is what the earlier attempts gave.
///
/// It is the kind of the latest attempt, with one exception. Towards the
/// end of the wait an attempt has less time than a connection takes, and
/// then it runs out of time whatever the server is like. Such a timeout
/// says nothing of the server, and does not take the place of what an
/// attempt found that had its time: a server that refuses every connection
/// is reported as one that could not be connected to, also when the last
/// attempt of the wait was cut short.
fn reason_so_far(
    before: Option<StoreErrorKind>,
    kind: StoreErrorKind,
    limit: Duration,
) -> StoreErrorKind {
    let cut_short = limit < WHOLE_ATTEMPT && kind == StoreErrorKind::Timeout;
    match before {
        Some(found) if cut_short => found,
        _ => kind,
    }
}

impl RedisStore {
    /// Puts the server through what the service needs of it, before the
    /// service listens anywhere. `Ok` is a server that the service starts
    /// with, and what its operator should know of it all the same.
    ///
    /// 1. The server is there: it takes the connection and the login, and
    ///    answers a `PING`. A server that is not there yet, that is still
    ///    loading its data or that cannot take the login just now is waited
    ///    for, for [`START_UP_WAIT`].
    /// 2. It has a limit and keeps everything at it: `maxmemory` is set, and
    ///    `maxmemory-policy` is `noeviction`. A server that evicts would
    ///    delete secrets that nobody has read yet, without a word. One
    ///    without a limit can be filled until its host has no memory left.
    /// 3. It lets this service do what a store does. A probe goes through
    ///    the operations that the requests use, on an item of its own, so
    ///    that a command or a key that the server's ACL refuses is found
    ///    here, and not by the first client.
    ///
    /// Only the first step waits. Whatever fails after it has failed, and
    /// nothing is asked a second time.
    pub async fn check(&self) -> Result<Vec<StoreWarning>, Unfit> {
        self.reach().await?;
        self.has_a_limit_and_keeps_everything().await?;
        let had_room = self.probe().await?;

        let mut warnings = Vec::new();
        if !had_room {
            warnings.push(StoreWarning::Full);
        }
        // Never a reason not to start: a question without an answer is a
        // warning that there was none.
        let settings = config_get();
        let asked = self.ask(&settings, self.timeout, persistence, always);
        let found = asked.await.unwrap_or(Persistence::Unknown);
        warnings.extend(found.warning());
        // A replica can bring a secret back as a file can: one that takes
        // the server's place may not have been told yet of a read. A
        // question without an answer counts as a server that has one.
        let copies = info("replication");
        let alone = self.ask(&copies, self.timeout, stands_alone, always).await == Ok(true);
        if !alone {
            warnings.push(StoreWarning::Replication);
        }
        if self.in_the_clear {
            warnings.push(StoreWarning::Plaintext);
        }
        // The monitor asks both questions again while the service runs, and
        // holds each answer against the one before it: these are the first.
        let mut told = self.told();
        told.persistence = Some(found);
        told.alone = Some(alone);
        Ok(warnings)
    }

    /// The first step: a `PING` that is answered.
    ///
    /// This is the one place where a command is sent again after it has
    /// failed. A `PING` changes nothing, however often the server gets it.
    async fn reach(&self) -> Result<(), Unfit> {
        let give_up = Instant::now() + START_UP_WAIT;
        let mut reason = None;
        loop {
            let left = give_up.saturating_duration_since(Instant::now());
            let limit = attempt_limit(left);
            let ping = redis::cmd("PING");
            let kind = match self.ask(&ping, limit, answered, always).await {
                Ok(()) => return Ok(()),
                // Not there, not there yet, or not ready.
                Err(StoreError::Unavailable(kind) | StoreError::Unanswered(kind)) => kind,
                // Refused: to wait would be to wait for nothing.
                Err(error) => return Err(unfit(Step::Connect, error)),
            };
            let found = reason_so_far(reason, kind, limit);
            reason = Some(found);
            tokio::time::sleep_until(give_up.min(Instant::now() + START_UP_PAUSE)).await;
            if Instant::now() >= give_up {
                return Err(Unfit::Failed(Failure::Absent(found)));
            }
        }
    }

    /// The second step: the server has a limit, and evicts nothing at it.
    async fn has_a_limit_and_keeps_everything(&self) -> Result<(), Unfit> {
        let memory = info("memory");
        match self.ask(&memory, self.timeout, limit_refused, always).await {
            Ok(None) => Ok(()),
            Ok(Some(refusal)) => Err(Unfit::Refused(refusal)),
            Err(error) => Err(unfit(Step::Limit, error)),
        }
    }

    /// The third step: one item of the probe's own, put with two reads,
    /// taken until it is gone, put once more and deleted. That is every
    /// command of this store on the path that it has in a request: the
    /// `SET`, the script where it lowers a counter, where it deletes the
    /// item and where it finds nothing, and the `DEL`.
    ///
    /// `Ok` says whether the server had room for the item. A server that is
    /// full is still one to start with: it serves every read, and reads
    /// are what make room. It has stored nothing then, so the probe goes on
    /// to find nothing, which still asks the ACL about every command.
    async fn probe(&self) -> Result<bool, Unfit> {
        let failed = Unfit::Failed(Failure::At(Step::Put, StoreErrorKind::Internal));
        let key = SecretId::generate().map_err(|_| failed)?.store_key();
        let two_reads = ReadCount::new(2).map(Reads::Limited).ok_or(failed)?;
        let stored = self.probe_put(&key, two_reads).await?;
        let probed = self.probe_on(&key, stored).await;
        if probed.is_err() {
            // A probe that failed half-way may have left its item behind.
            // It is removed here if it can be, and what becomes of that is
            // not looked at: the server removes it in five minutes anyway.
            let _ = self.delete(&key).await;
        }
        probed
    }

    /// The probe from its first take on. `stored` is whether the server
    /// had room for the probe's item.
    async fn probe_on(&self, key: &StoreKey, stored: bool) -> Result<bool, Unfit> {
        let one_read = Reads::Limited(ReadCount::ONE);
        // The read that lowers the counter, the read that deletes the item,
        // and a read that finds nothing.
        let reads = [
            stored.then_some(Some(one_read)),
            stored.then_some(None),
            None,
        ];
        for expected in reads {
            let taken = self.take(key, always).await;
            let taken = taken.map_err(|error| unfit(Step::Take, error))?;
            let found = taken.map(|taken| (taken.blob, taken.remaining));
            let expected = expected.map(|remaining| (Bytes::from_static(PROBE), remaining));
            if found != expected {
                return Err(Unfit::Failed(Failure::Wrong(Step::Take)));
            }
        }
        let stored_again = self.probe_put(key, one_read).await?;
        let deleted = self.delete(key).await;
        let deleted = deleted.map_err(|error| unfit(Step::Delete, error))?;
        if deleted != stored_again {
            return Err(Unfit::Failed(Failure::Wrong(Step::Delete)));
        }
        Ok(stored && stored_again)
    }

    /// Stores the probe's item, and says whether the server had room for it.
    async fn probe_put(&self, key: &StoreKey, reads: Reads) -> Result<bool, Unfit> {
        let blob = Bytes::from_static(PROBE);
        match self.put(key, blob, reads, PROBE_LIFETIME, always).await {
            Ok(()) => Ok(true),
            Err(StoreError::Full) => Ok(false),
            Err(error) => Err(unfit(Step::Put, error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use redis::{ParsingError, ServerErrorKind, parse_redis_value};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpSocket},
        task::JoinHandle,
    };

    use super::*;
    use crate::{
        config::Config,
        types::{ReadCount, SecretId},
    };

    const HOUR: Duration = Duration::from_secs(3600);
    const ONCE: Reads = Reads::Limited(ReadCount::ONE);
    /// A reply to a command that says nothing of what became of it.
    const PROTOCOL: StoreError = StoreError::Unanswered(StoreErrorKind::Protocol);
    const SERVER: StoreError = StoreError::Unavailable(StoreErrorKind::Server);
    /// No connection, for a command that was never sent.
    const NOT_REACHED: StoreError = StoreError::Unavailable(StoreErrorKind::Connection);
    /// The connection was lost with a command on it.
    const CUT_OFF: StoreError = StoreError::Unanswered(StoreErrorKind::Connection);
    const REFUSED_FOR_GOOD: StoreError = StoreError::Fatal(StoreErrorKind::Auth);

    /// More than an operation of these tests takes, on a busy machine.
    const PATIENCE: Duration = Duration::from_secs(30);

    /// More than a connection takes to reach a server of these tests when
    /// it is made at once, on a busy machine: a test waits this long where
    /// nothing can be waited for but the connection that must not come.
    const A_MOMENT: Duration = Duration::from_millis(200);

    /// The key of the item whose id is this text, the same on every run.
    fn key(id: &str) -> StoreKey {
        SecretId::parse(id).unwrap().store_key()
    }

    fn fresh_key() -> StoreKey {
        SecretId::generate().unwrap().store_key()
    }

    fn limited(count: u8) -> Reads {
        Reads::Limited(ReadCount::new(count).unwrap())
    }

    /// A reply as the library reads it off the wire.
    fn reply(wire: &[u8]) -> Value {
        parse_redis_value(wire).unwrap()
    }

    /// What a take found, in a form that can be compared: the blob is test
    /// data here, so it can be shown.
    #[derive(Debug, PartialEq)]
    enum Seen {
        Nothing,
        Corrupt,
        Item(Vec<u8>, Option<Reads>, Duration),
    }

    fn seen(reply: Value) -> Result<Seen, StoreError> {
        found(reply).map(|found| match found {
            Found::Nothing => Seen::Nothing,
            Found::Corrupt => Seen::Corrupt,
            Found::Item(taken) => {
                Seen::Item(taken.blob.to_vec(), taken.remaining, taken.expires_in)
            }
        })
    }

    /// The log lines written on this thread while `events` runs.
    fn logged(events: impl FnOnce()) -> Vec<serde_json::Value> {
        let log = Log::default();
        let logger = telemetry::capture(log.clone(), u32::MAX);
        tracing::subscriber::with_default(logger, events);
        log.lines()
    }

    /// What reached the log.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Log {
        fn lines(&self) -> Vec<serde_json::Value> {
            let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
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

    impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for Log {
        type Writer = Log;

        fn make_writer(&'writer self) -> Log {
            self.clone()
        }
    }

    // ----- what is sent -----

    #[test]
    fn an_item_is_stored_under_st1_and_the_64_hex_characters_of_its_key() {
        let key = key("000102030405060708090a0b0c0d0e0f");
        assert_eq!(
            name(&key),
            "st1:188582a916ae0688bd62977c7d4ce99fec4477e95181cd19938818378817c235"
        );
        let name = name(&fresh_key());
        let hex = name.strip_prefix("st1:").unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
    }

    #[test]
    fn a_lifetime_is_rounded_up_to_whole_milliseconds_and_is_one_at_the_least() {
        let nanos = Duration::from_nanos;
        let cases = [
            (Duration::ZERO, 1),
            (nanos(1), 1),
            (nanos(999_999), 1),
            (nanos(1_000_000), 1),
            (nanos(1_000_001), 2),
            (nanos(1_999_999), 2),
            (Duration::from_secs(90), 90_000),
            (Duration::from_secs(7 * 24 * 3600), 604_800_000),
            (Duration::from_millis(u64::MAX), u64::MAX),
        ];
        for (ttl, millis) in cases {
            assert_eq!(whole_millis(ttl), Some(millis), "{ttl:?}");
        }
        // More milliseconds than the number holds: refused, not cut down.
        for ttl in [Duration::from_millis(u64::MAX) + nanos(1), Duration::MAX] {
            assert_eq!(whole_millis(ttl), None, "{ttl:?}");
        }
    }

    /// The whole of a put, byte for byte as it goes to the server: the
    /// counter and the blob as one value, `NX` so that nothing is ever
    /// overwritten, and `PX` so that nothing is ever kept for good.
    #[test]
    fn a_put_is_one_set_with_nx_and_px() {
        let key = key("000102030405060708090a0b0c0d0e0f");
        let command = |blob: &'static [u8], reads, ttl| {
            set(&key, Bytes::from_static(blob), reads, ttl)
                .unwrap()
                .get_packed_command()
        };
        let sent = |value: &[u8], millis: &str| {
            let mut wire = b"*6\r\n$3\r\nSET\r\n$68\r\n".to_vec();
            wire.extend_from_slice(name(&key).as_bytes());
            wire.extend_from_slice(format!("\r\n${}\r\n", value.len()).as_bytes());
            wire.extend_from_slice(value);
            wire.extend_from_slice(b"\r\n$2\r\nNX\r\n$2\r\nPX\r\n");
            wire.extend_from_slice(format!("${}\r\n{millis}\r\n", millis.len()).as_bytes());
            wire
        };
        assert_eq!(command(b"blob", ONCE, HOUR), sent(b"\x01blob", "3600000"));
        assert_eq!(
            command(b"\x00\xff\r\n", limited(254), Duration::from_nanos(1)),
            sent(b"\xfe\x00\xff\r\n", "1")
        );
        // An empty blob is a value of the counter alone.
        assert_eq!(
            command(b"", Reads::Unlimited, Duration::from_millis(1_500)),
            sent(b"\xff", "1500")
        );
    }

    #[test]
    fn a_lifetime_that_the_server_cannot_count_is_refused_before_anything_is_sent() {
        let refused = set(
            &fresh_key(),
            Bytes::from_static(b"blob"),
            ONCE,
            Duration::MAX,
        );
        assert_eq!(
            refused.err(),
            Some(StoreError::Unavailable(StoreErrorKind::Internal))
        );
    }

    /// The script is sent as it is in its file, and the server looks for
    /// the line that lets it run on a full store at the very first byte.
    #[test]
    fn the_take_script_begins_with_the_line_that_lets_it_run_on_a_full_store() {
        assert!(TAKE.starts_with("#!lua flags=allow-oom\n"));
    }

    /// How the library is told to go about a connection, read back from
    /// what it was told. None of these shows in a test of a server that
    /// answers: the three seconds for a connection are what ends an attempt
    /// that hangs, and the room for one command is what keeps a blob from
    /// being held for every command that waits. What the library was told
    /// is shown by nothing but its `Debug`, which prints numbers and
    /// nothing of a URL.
    #[test]
    fn the_library_is_told_how_long_to_wait_and_to_queue_one_command() {
        let told = |timeout: Duration| format!("{:?}", pacing(timeout));
        let shown = told(HOUR);
        assert!(shown.contains("connection_timeout: Some(3s),"), "{shown}");
        assert!(shown.contains("response_timeout: Some(3600s),"), "{shown}");
        assert!(shown.contains("pipeline_buffer_size: Some(1),"), "{shown}");
        // The response timeout is the operation's, whatever that is.
        let shown = told(Duration::from_millis(7_500));
        assert!(shown.contains("connection_timeout: Some(3s),"), "{shown}");
        assert!(shown.contains("response_timeout: Some(7.5s),"), "{shown}");
    }

    /// The numbers of the monitor and of the wait at the start, written out
    /// a second time: each is a promise to whoever runs the service, and a
    /// test that took them from the constants would follow any change.
    #[test]
    fn the_times_of_the_monitor_and_of_the_start_are_what_the_service_promises() {
        assert_eq!(PING_INTERVAL, Duration::from_secs(5));
        assert_eq!(PING_TIMEOUT, Duration::from_secs(2));
        assert_eq!(DOWN_AFTER, 2);
        // Once a minute.
        assert_eq!(PING_INTERVAL * CHECK_EVERY, Duration::from_secs(60));
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(3));
        assert_eq!(START_UP_WAIT, Duration::from_secs(30));
        assert_eq!(START_UP_PAUSE, Duration::from_millis(500));
    }

    /// What a new connection is told first, word for word as it goes to the
    /// server: the login where the URL has a password, with the user name
    /// where it has one, and then the database where that is not the first.
    /// Where the URL has neither, there is nothing of the kind to say, and
    /// the connection is greeted with a `PING`: the test of a URL without
    /// a password, further down, shows that.
    #[test]
    fn a_new_connection_is_told_the_login_and_the_database_where_the_url_has_them() {
        let login_of = |url: &str| -> Vec<Vec<u8>> {
            let named = named(&settings(&[("ST_REDIS_URL", url)])).unwrap();
            named.login.iter().map(Cmd::get_packed_command).collect()
        };
        let wire = |words: &[&str]| -> Vec<u8> {
            let mut wire = format!("*{}\r\n", words.len()).into_bytes();
            for word in words {
                wire.extend_from_slice(format!("${}\r\n{word}\r\n", word.len()).as_bytes());
            }
            wire
        };
        assert_eq!(
            login_of("redis://the-user:the%40pass%3Aword@valkey:6379"),
            [wire(&["AUTH", "the-user", "the@pass:word"])]
        );
        assert_eq!(
            login_of("rediss://:the-password@valkey.internal/0"),
            [wire(&["AUTH", "the-password"])]
        );
        assert_eq!(
            login_of("redis://the-user:the-password@valkey:6379/3"),
            [
                wire(&["AUTH", "the-user", "the-password"]),
                wire(&["SELECT", "3"])
            ]
        );
        assert_eq!(login_of("redis://valkey:6379/7"), [wire(&["SELECT", "7"])]);
        for neither in ["redis://valkey:6379", "redis://valkey:6379/0"] {
            assert_eq!(login_of(neither), Vec::<Vec<u8>>::new(), "{neither}");
        }
    }

    /// The library is handed the address of the server and nothing of the
    /// login, so it has nothing to send when it connects: what its client
    /// shows of itself names no user, and has no password to hide.
    #[test]
    fn the_library_is_given_nothing_of_the_login() {
        let url = "redis://the-user:the-password@valkey.internal:6379/3";
        let named = named(&settings(&[("ST_REDIS_URL", url)])).unwrap();
        let known = named.client.get_connection_info().redis_settings();
        assert_eq!(known.username(), None);
        assert_eq!(known.password(), None);
        assert_eq!(known.db(), 0);
        assert!(known.skip_set_lib_name());
    }

    /// An attempt to connect takes one of the addresses that the server's
    /// name has: the first for as long as no attempt has failed, and the
    /// next one after each that did, round and round. A name without an
    /// address has none to take.
    ///
    /// First and next are by the addresses themselves, in whatever order a
    /// lookup has found them, and however often it has found one of them.
    /// A name server that has several addresses for a name hands them out
    /// in another order with every lookup. Counted along its answers, the
    /// attempt after one that failed could take the address that failed,
    /// and the attempt after one that was answered another address than
    /// the one that answered.
    #[test]
    fn an_attempt_to_connect_takes_the_address_after_the_ones_that_failed() {
        // In their own order: IPv4 before IPv6, and each by its numbers.
        let [first, second, third] = ["10.0.0.5:6379", "127.0.0.1:6379", "[::1]:6379"]
            .map(|address| address.parse::<SocketAddr>().unwrap());
        let found = [
            vec![first, second, third],
            vec![first, third, second],
            vec![second, first, third],
            vec![second, third, first],
            vec![third, first, second],
            vec![third, second, first],
            vec![third, second, third, first, second, third],
        ];
        for found in found {
            let taken = |failed| address_in_turn(found.clone(), failed);
            assert_eq!(taken(0), Some(first), "{found:?}");
            assert_eq!(taken(1), Some(second), "{found:?}");
            assert_eq!(taken(2), Some(third), "{found:?}");
            assert_eq!(taken(3), Some(first), "{found:?}");
            assert_eq!(taken(4), Some(second), "{found:?}");
            assert_eq!(taken(usize::MAX), Some(first), "{found:?}");
        }
        for failed in [0, 1, 7, usize::MAX] {
            assert_eq!(address_in_turn(vec![third], failed), Some(third));
            assert_eq!(address_in_turn(Vec::new(), failed), None);
        }
    }

    // ----- what a reply means -----

    #[test]
    fn the_reply_to_a_put_is_ok_nil_or_an_error() {
        assert_eq!(stored(reply(b"+OK\r\n")), Ok(()));
        // What `NX` says of a key that is taken, in either protocol.
        assert_eq!(stored(reply(b"$-1\r\n")), Err(StoreError::Conflict));
        assert_eq!(stored(reply(b"_\r\n")), Err(StoreError::Conflict));
        // A full store.
        let full = b"-OOM command not allowed when used memory > 'maxmemory'.\r\n";
        assert_eq!(stored(reply(full)), Err(StoreError::Full));
        // Any other error is told apart like everywhere else.
        assert_eq!(stored(reply(b"-NOPERM no\r\n")), Err(REFUSED_FOR_GOOD));
        assert_eq!(stored(reply(b"-READONLY no\r\n")), Err(SERVER));
        // And nothing else is a put that was carried out.
        for other in [
            &b":1\r\n"[..],
            b":0\r\n",
            b"+QUEUED\r\n",
            b"+ok\r\n",
            b"$2\r\nOK\r\n",
            b"*0\r\n",
            b"*1\r\n+OK\r\n",
        ] {
            assert_eq!(stored(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    #[test]
    fn the_reply_to_a_take_is_told_apart_by_its_shape() {
        assert_eq!(seen(reply(b"$-1\r\n")), Ok(Seen::Nothing));
        assert_eq!(seen(reply(b"_\r\n")), Ok(Seen::Nothing));
        assert_eq!(seen(reply(b":0\r\n")), Ok(Seen::Corrupt));

        let millis = Duration::from_millis;
        let cases: [(&[u8], Seen); 6] = [
            // The counter as it was before this read, and what that leaves.
            (
                b"*2\r\n$5\r\n\x03blob\r\n:1500\r\n",
                Seen::Item(b"blob".to_vec(), Some(limited(2)), millis(1_500)),
            ),
            (
                b"*2\r\n$5\r\n\x01blob\r\n:86400000\r\n",
                Seen::Item(b"blob".to_vec(), None, millis(86_400_000)),
            ),
            (
                b"*2\r\n$5\r\n\xffblob\r\n:7\r\n",
                Seen::Item(b"blob".to_vec(), Some(Reads::Unlimited), millis(7)),
            ),
            (
                b"*2\r\n$5\r\n\xfeblob\r\n:7\r\n",
                Seen::Item(b"blob".to_vec(), Some(limited(253)), millis(7)),
            ),
            // A value of the counter alone is an item with an empty blob.
            (
                b"*2\r\n$1\r\n\x02\r\n:7\r\n",
                Seen::Item(Vec::new(), Some(ONCE), millis(7)),
            ),
            // An item in its last millisecond still has time left.
            (
                b"*2\r\n$5\r\n\x02blob\r\n:0\r\n",
                Seen::Item(b"blob".to_vec(), Some(ONCE), millis(1)),
            ),
        ];
        for (wire, item) in cases {
            assert_eq!(seen(reply(wire)), Ok(item), "{wire:?}");
        }
    }

    /// Everything that is not one of the three shapes. Several of these are
    /// replies that a typed decoding takes for a value and a number, or for
    /// no value at all, and some hold bytes that look like a stored value:
    /// nothing of any of them is handed on.
    #[test]
    fn a_reply_to_a_take_of_any_other_shape_is_a_fault_of_the_protocol() {
        for other in [
            // A number that is not the one for a value that was destroyed.
            &b":1\r\n"[..],
            b":-1\r\n",
            // A value without a lifetime, or a lifetime without a value.
            b"$5\r\n\x01blob\r\n",
            b"+OK\r\n",
            b"+corrupt\r\n",
            b"*0\r\n",
            b"*1\r\n$5\r\n\x01blob\r\n",
            b"*3\r\n$5\r\n\x01blob\r\n:7\r\n:7\r\n",
            // No value where one belongs. A decoding into bytes would make
            // an empty value of the first of these.
            b"*2\r\n$-1\r\n:7\r\n",
            b"*2\r\n:1\r\n:7\r\n",
            b"*2\r\n*1\r\n$5\r\n\x01blob\r\n:7\r\n",
            // No number where one belongs. A decoding into a number would
            // read the digits of the first of these.
            b"*2\r\n$5\r\n\x01blob\r\n$1\r\n7\r\n",
            b"*2\r\n$5\r\n\x01blob\r\n+7\r\n",
            b"*2\r\n$5\r\n\x01blob\r\n$-1\r\n",
            // The two the wrong way round.
            b"*2\r\n:7\r\n$5\r\n\x01blob\r\n",
            // A value that the script hands to nobody: no counter, or a
            // counter of zero.
            b"*2\r\n$0\r\n\r\n:7\r\n",
            b"*2\r\n$5\r\n\x00blob\r\n:7\r\n",
            // A lifetime that the script hands to nobody: none at all, or
            // that of a key that is not there.
            b"*2\r\n$5\r\n\x01blob\r\n:-1\r\n",
            b"*2\r\n$5\r\n\x01blob\r\n:-2\r\n",
            // The same in the other protocol's types.
            b"~2\r\n$5\r\n\x01blob\r\n:7\r\n",
            b"%1\r\n$5\r\n\x01blob\r\n:7\r\n",
            b"#f\r\n",
        ] {
            assert_eq!(seen(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    #[test]
    fn an_error_reply_to_a_take_is_told_apart_by_its_code() {
        // A full store refuses a script that may not run on one. That is
        // nothing a take can report as a store without room.
        let full = b"-OOM command not allowed when used memory > 'maxmemory'.\r\n";
        assert_eq!(seen(reply(full)), Err(SERVER));
        assert_eq!(seen(reply(b"-ERR Error running script\r\n")), Err(SERVER));
        assert_eq!(seen(reply(b"-WRONGTYPE no\r\n")), Err(SERVER));
        // What the script itself says when the ACL allows it too little.
        let script = b"-NOPERM the ACL does not allow the take script its commands\r\n";
        assert_eq!(seen(reply(script)), Err(REFUSED_FOR_GOOD));
    }

    /// The blob of a read lies in a buffer that nobody else has a hold on,
    /// with room for `TRANSFER_BUFFER_MIN_BYTES` at the least: it lives for
    /// as long as its reveal is on its way to a client, and a shorter
    /// buffer would lie in a group of small blocks of the allocator's.
    ///
    /// A value of that length or more is such a buffer already. It is the
    /// reply's own, and the blob is that buffer, one byte in: a blob may be
    /// megabytes, and each copy of it is that much more memory for every
    /// read in progress. A shorter value is a buffer of its own length. Its
    /// blob is a copy, in a buffer with that much room and no more.
    #[test]
    fn the_blob_of_a_read_is_the_buffer_of_the_reply_or_a_copy_with_the_room_of_a_transfer() {
        assert_eq!(TRANSFER_BUFFER_MIN_BYTES, 131_072);
        // The value of a reply: a counter, and a blob of which no byte
        // repeats its neighbour.
        let value = |len: usize| -> Vec<u8> {
            let mut value: Vec<u8> = (0..=250).cycle().take(len).collect();
            value[0] = 2;
            value
        };
        let read = |value: Vec<u8>| {
            let reply = Value::Array(vec![Value::BulkString(value), Value::Int(60_000)]);
            let Ok(Found::Item(taken)) = found(reply) else {
                panic!("a read");
            };
            taken.blob
        };

        // The counter alone, a short value, and one byte below the room.
        for len in [1, 30, 4097, 131_071] {
            let value = value(len);
            let (sent, in_the_reply) = (value.clone(), value.as_ptr());
            let blob = read(value);
            assert!(blob == sent[1..], "{len}");
            assert_ne!(blob.as_ptr(), in_the_reply.wrapping_add(1), "{len}");
            let buffer = blob
                .try_into_mut()
                .expect("the buffer of a read is shared with nobody");
            assert_eq!(buffer.capacity(), 131_072, "{len}");
        }
        // A value of exactly that room, and one of far more.
        for len in [131_072, 1_048_577] {
            let value = value(len);
            let (sent, in_the_reply, room) = (value.clone(), value.as_ptr(), value.capacity());
            let blob = read(value);
            assert!(blob == sent[1..], "{len}");
            assert_eq!(blob.as_ptr(), in_the_reply.wrapping_add(1), "{len}");
            // All of the value's buffer behind the counter is the blob's,
            // and nobody else's.
            let buffer = blob
                .try_into_mut()
                .expect("the buffer of a read is shared with nobody");
            assert_eq!(buffer.capacity(), room - 1, "{len}");
        }
    }

    #[test]
    fn the_reply_to_a_delete_is_the_number_of_keys_that_went() {
        assert_eq!(deleted(reply(b":1\r\n")), Ok(true));
        assert_eq!(deleted(reply(b":0\r\n")), Ok(false));
        assert_eq!(deleted(reply(b"-NOPERM no\r\n")), Err(REFUSED_FOR_GOOD));
        assert_eq!(deleted(reply(b"-LOADING no\r\n")), Err(SERVER));
        // One key was named, so no other number is an answer.
        for other in [
            &b":2\r\n"[..],
            b":-1\r\n",
            b"+OK\r\n",
            b"$1\r\n1\r\n",
            b"$-1\r\n",
        ] {
            assert_eq!(deleted(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    #[test]
    fn the_reply_to_a_ping_is_pong() {
        assert_eq!(answered(reply(b"+PONG\r\n")), Ok(()));
        assert_eq!(answered(reply(b"-LOADING no\r\n")), Err(SERVER));
        assert_eq!(answered(reply(b"-NOAUTH no\r\n")), Err(REFUSED_FOR_GOOD));
        for other in [
            &b"+OK\r\n"[..],
            b"+pong\r\n",
            b"$4\r\nPONG\r\n",
            b":1\r\n",
            b"$-1\r\n",
        ] {
            assert_eq!(answered(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    #[test]
    fn an_error_reply_is_for_good_only_where_the_server_refuses_this_user() {
        for code in ["NOPERM", "NOAUTH", "WRONGPASS", "DENIED"] {
            assert_eq!(refusal(code), REFUSED_FOR_GOOD, "{code}");
        }
        // Whatever else a server says is how it is now, and may pass:
        // loading, busy with a script, unable to write to its disk, a
        // replica, full, or anything this module has never heard of.
        for code in [
            "LOADING",
            "BUSY",
            "MISCONF",
            "READONLY",
            "OOM",
            "ERR",
            "MASTERDOWN",
            "NOSCRIPT",
            "WRONGTYPE",
            "noperm",
            "",
        ] {
            assert_eq!(refusal(code), SERVER, "{code}");
        }
    }

    /// The errors that the library hands out in the place of a reply, made
    /// here as the library makes them. Each of them carries a text, as the
    /// library's do, and none of that is in what becomes of it. What it
    /// means depends on where it came: before the command of an operation
    /// was handed to a connection, when the operation was never sent, or
    /// after, when nothing is known of it.
    #[test]
    fn an_error_of_the_library_is_told_apart_by_its_kind_and_nothing_of_its_text_is_kept() {
        const TEXT: &str = "a-text-that-names-a-host-and-a-user";
        use StoreErrorKind::{Connection, Internal, Protocol};
        let detail = || TEXT.to_owned();
        let io_error = |kind: io::ErrorKind| RedisError::from(io::Error::new(kind, TEXT));
        let cases = [
            // The connection: refused, reset, closed, never made in time,
            // and a TLS handshake that failed, which is an I/O error too.
            (io_error(io::ErrorKind::ConnectionRefused), Some(Connection)),
            (io_error(io::ErrorKind::ConnectionReset), Some(Connection)),
            (io_error(io::ErrorKind::BrokenPipe), Some(Connection)),
            (io_error(io::ErrorKind::UnexpectedEof), Some(Connection)),
            (io_error(io::ErrorKind::TimedOut), Some(Connection)),
            (io_error(io::ErrorKind::InvalidData), Some(Connection)),
            (io_error(io::ErrorKind::Other), Some(Connection)),
            (
                RedisError::from(ParsingError::from(detail())),
                Some(Protocol),
            ),
            // What the library says of a login or of a choice of database
            // that it sent itself. It is given neither to send, so these
            // are as little expected as whatever else it may say, and
            // nothing here knows the way out of any of them.
            (
                RedisError::from((ErrorKind::AuthenticationFailed, "refused", detail())),
                None,
            ),
            (
                RedisError::from((
                    ErrorKind::Server(ServerErrorKind::ResponseError),
                    "refused",
                    detail(),
                )),
                None,
            ),
            (
                redis::make_extension_error("DENIED".to_owned(), Some(detail())),
                None,
            ),
            (
                RedisError::from((ErrorKind::InvalidClientConfig, "refused", detail())),
                None,
            ),
            (
                RedisError::from((ErrorKind::Client, "refused", detail())),
                None,
            ),
        ];
        for (error, kind) in cases {
            let shown = error.kind();
            let (unsent, sent) = match kind {
                Some(kind) => (StoreError::Unavailable(kind), StoreError::Unanswered(kind)),
                None => (StoreError::Fatal(Internal), StoreError::Fatal(Internal)),
            };
            assert_eq!(lost(&error, StoreError::Unavailable), unsent, "{shown:?}");
            assert_eq!(lost(&error, StoreError::Unanswered), sent, "{shown:?}");
            assert!(!format!("{unsent:?}{sent:?}").contains("text"), "{shown:?}");
        }
    }

    /// A reply that is none of its command's says nothing of what became
    /// of the command, unless it is an error reply: the server answers
    /// with one for what it has not carried out. And whatever fails before
    /// a command is handed to a connection is a failure of a command that
    /// was never sent.
    #[test]
    fn only_a_command_that_was_sent_and_not_refused_is_one_of_which_nothing_is_known() {
        assert_eq!(unexpected(&reply(b"+QUEUED\r\n")), PROTOCOL);
        assert_eq!(unexpected(&reply(b":7\r\n")), PROTOCOL);
        assert_eq!(unexpected(&reply(b"-LOADING no\r\n")), SERVER);
        assert_eq!(unexpected(&reply(b"-NOPERM no\r\n")), REFUSED_FOR_GOOD);

        use StoreErrorKind::{Connection, Protocol, Timeout};
        for kind in [Timeout, Connection, Protocol] {
            assert_eq!(
                unsent(StoreError::Unanswered(kind)),
                StoreError::Unavailable(kind)
            );
            assert_eq!(
                unsent(StoreError::Unavailable(kind)),
                StoreError::Unavailable(kind)
            );
        }
        for other in [
            StoreError::Full,
            StoreError::Conflict,
            SERVER,
            REFUSED_FOR_GOOD,
            StoreError::Fatal(StoreErrorKind::Internal),
        ] {
            assert_eq!(unsent(other), other);
        }
    }

    /// The reply to the login and to the choice of a database is `OK`, and
    /// an error reply is told apart by its code: a server that has no place
    /// left for another client is not one that refuses this user. By its
    /// code alone, that server and one that has no database of the number
    /// it was asked for say the same. What tells the two apart is whether
    /// the server answers on that connection afterwards, and the tests of a
    /// login that is answered with such an error show that.
    #[test]
    fn the_reply_to_the_login_is_ok_or_an_error_that_is_read_by_its_code() {
        assert_eq!(agreed(reply(b"+OK\r\n")), Ok(()));
        let wrong = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n";
        assert_eq!(agreed(reply(wrong)), Err(REFUSED_FOR_GOOD));
        let no_select = b"-NOPERM User the-user has no permissions to run the 'select' command\r\n";
        assert_eq!(agreed(reply(no_select)), Err(REFUSED_FOR_GOOD));
        for no_refusal_by_its_code in [
            NO_PLACE,
            b"-ERR DB index is out of range\r\n",
            b"-BUSY Redis is busy running a script. You can only call SCRIPT KILL or SHUTDOWN NOSAVE.\r\n",
            b"-LOADING Redis is loading the dataset in memory\r\n",
        ] {
            let read = agreed(reply(no_refusal_by_its_code));
            assert_eq!(read, Err(SERVER), "{no_refusal_by_its_code:?}");
        }
        for other in [&b"+PONG\r\n"[..], b":1\r\n", b"$2\r\nOK\r\n", b"$-1\r\n"] {
            assert_eq!(agreed(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    // ----- health -----

    /// The events of the log, by name.
    fn names(lines: &[serde_json::Value]) -> Vec<&str> {
        lines
            .iter()
            .map(|line| line["event"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn the_store_is_down_after_two_pings_in_a_row_that_failed_and_says_so_once() {
        let health = Health::new();
        assert!(health.is_up());

        // One ping that failed is not enough, and says nothing.
        let lines = logged(|| health.ping_failed());
        assert!(health.is_up());
        assert!(lines.is_empty(), "{lines:?}");

        // The second in a row is, and then no further one is news.
        let lines = logged(|| {
            health.ping_failed();
            assert!(!health.is_up());
            for _ in 0..5 {
                health.ping_failed();
            }
        });
        assert!(!health.is_up());
        assert_eq!(names(&lines), ["store_down"]);
        assert_eq!(lines[0]["level"], "ERROR");
    }

    #[test]
    fn the_store_is_up_with_the_first_answer_and_says_so_once() {
        let health = Health::new();
        logged(|| (0..2).for_each(|_| health.ping_failed()));
        assert!(!health.is_up());

        let lines = logged(|| {
            health.succeeded();
            assert!(health.is_up());
            for _ in 0..5 {
                health.succeeded();
            }
        });
        assert!(health.is_up());
        assert_eq!(names(&lines), ["store_up"]);

        // And down again takes two in a row again.
        let lines = logged(|| {
            health.ping_failed();
            assert!(health.is_up());
            health.ping_failed();
            assert!(!health.is_up());
        });
        assert_eq!(names(&lines), ["store_down"]);
    }

    #[test]
    fn an_answer_between_two_pings_that_failed_starts_the_count_again() {
        let health = Health::new();
        let lines = logged(|| {
            for _ in 0..10 {
                health.ping_failed();
                health.succeeded();
            }
        });
        assert!(health.is_up());
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// The pings that end the monitor are those that got no reply in a
    /// row. One that is answered starts the count again, and so does one
    /// that failed in any other way: neither is a server that is none.
    #[test]
    fn the_pings_without_a_reply_are_counted_only_while_they_come_in_a_row() {
        // To a ping, or to the greeting of the connection that it needed.
        let unsent = Err(StoreError::Unavailable(StoreErrorKind::Protocol));
        for garbled in [Err(PROTOCOL), unsent] {
            assert_eq!(garbled_in_a_row(0, garbled), 1);
            assert_eq!(garbled_in_a_row(1, garbled), 2);
            assert_eq!(garbled_in_a_row(u32::MAX, garbled), u32::MAX);
        }
        for other in [
            Ok(()),
            Err(NOT_REACHED),
            Err(CUT_OFF),
            Err(SERVER),
            Err(StoreError::Unavailable(StoreErrorKind::Timeout)),
            Err(StoreError::Unanswered(StoreErrorKind::Timeout)),
            Err(REFUSED_FOR_GOOD),
            Err(StoreError::Fatal(StoreErrorKind::Protocol)),
            Err(StoreError::Full),
            Err(StoreError::Conflict),
        ] {
            for before in [0, 1, 2, 7] {
                assert_eq!(garbled_in_a_row(before, other), 0, "{other:?}");
            }
        }
    }

    /// The server is asked for its limit behind the first ping on every
    /// new connection, and behind every twelfth ping that is answered,
    /// which is once a minute: a limit can be taken from a server while it
    /// runs, without a word on the connection.
    #[test]
    fn the_limit_is_asked_for_behind_a_new_connection_and_once_a_minute() {
        for answered in [0, 1, 11, 12, 100] {
            assert!(limit_is_due(true, answered), "{answered}");
        }
        for answered in [0, 1, 6, 11] {
            assert!(!limit_is_due(false, answered), "{answered}");
        }
        for answered in [12, 13, u32::MAX] {
            assert!(limit_is_due(false, answered), "{answered}");
        }
    }

    /// A store that has always been up says nothing about being up.
    #[test]
    fn a_store_that_works_says_nothing() {
        let health = Health::new();
        let lines = logged(|| (0..5).for_each(|_| health.succeeded()));
        assert!(lines.is_empty(), "{lines:?}");
    }

    // ----- a server of the tests' own -----

    /// What a scripted server does with each command: it is handed the
    /// words of the command.
    type Script = fn(&[Vec<u8>]) -> Then;

    /// What a scripted server does with a command.
    enum Then {
        /// It answers with these bytes.
        Say(&'static [u8]),
        /// It answers with these bytes, which its script has put together.
        Reply(Vec<u8>),
        /// It answers with these bytes after this long.
        After(Duration, &'static [u8]),
        /// It answers with these bytes and closes the connection.
        SayAndHangUp(&'static [u8]),
        /// It closes the connection without a word.
        HangUp,
    }

    /// What a server says to a new connection that it has no place for, as
    /// soon as it has taken it and whatever that connection sends. It then
    /// closes the connection.
    const NO_PLACE: &[u8] = b"-ERR max number of clients reached\r\n";

    /// A server that speaks just enough of the protocol to be told what a
    /// store sends: it takes commands, keeps each of them, and does with
    /// it what `script` says.
    struct Scripted {
        address: SocketAddr,
        received: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
        /// How many connections it has taken, whatever was said on them.
        connections: Arc<AtomicUsize>,
        /// Whether a command has arrived before the one before it, on the
        /// same connection, had been answered.
        overlapped: Arc<AtomicBool>,
        serving: Vec<JoinHandle<()>>,
    }

    impl Drop for Scripted {
        fn drop(&mut self) {
            self.serving.iter().for_each(JoinHandle::abort);
        }
    }

    impl Scripted {
        async fn new(script: Script) -> Self {
            Self::on(
                vec![TcpListener::bind("127.0.0.1:0").await.unwrap()],
                script,
            )
        }

        /// One server that listens wherever `listeners` do, as a server
        /// does that has more than one address. `address` is the first.
        fn on(listeners: Vec<TcpListener>, script: Script) -> Self {
            let address = listeners[0].local_addr().unwrap();
            let received = Arc::new(Mutex::new(Vec::new()));
            let connections = Arc::new(AtomicUsize::new(0));
            let overlapped = Arc::new(AtomicBool::new(false));
            let serving = listeners.into_iter().map(|listener| {
                let (received, overlapped) = (Arc::clone(&received), Arc::clone(&overlapped));
                let connections = Arc::clone(&connections);
                tokio::spawn(async move {
                    while let Ok((connection, _)) = listener.accept().await {
                        connections.fetch_add(1, Relaxed);
                        let (received, overlapped) =
                            (Arc::clone(&received), Arc::clone(&overlapped));
                        tokio::spawn(Self::serve(connection, script, received, overlapped));
                    }
                })
            });
            let serving = serving.collect();
            Self {
                address,
                received,
                connections,
                overlapped,
                serving,
            }
        }

        /// One connection, to its end.
        async fn serve(
            mut connection: tokio::net::TcpStream,
            script: Script,
            received: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
            overlapped: Arc<AtomicBool>,
        ) {
            let mut unread = Vec::new();
            let mut chunk = vec![0; 64 * 1024];
            loop {
                while let Some((command, len)) = Self::command(&unread) {
                    unread.drain(..len);
                    let then = script(&command);
                    received.lock().unwrap().push(command);
                    let (answer, hang_up) = match then {
                        Then::Say(answer) => (answer.to_vec(), false),
                        Then::Reply(answer) => (answer, false),
                        Then::After(wait, answer) => {
                            tokio::time::sleep(wait).await;
                            (answer.to_vec(), false)
                        }
                        Then::SayAndHangUp(answer) => (answer.to_vec(), true),
                        Then::HangUp => return,
                    };
                    // Whatever has arrived by now was sent before this
                    // command had its answer.
                    if let Ok(len @ 1..) = connection.try_read(&mut chunk) {
                        unread.extend_from_slice(&chunk[..len]);
                    }
                    if !unread.is_empty() {
                        overlapped.store(true, Relaxed);
                    }
                    if connection.write_all(&answer).await.is_err() || hang_up {
                        return;
                    }
                }
                match connection.read(&mut chunk).await {
                    Ok(len @ 1..) => unread.extend_from_slice(&chunk[..len]),
                    _ => return,
                }
            }
        }

        /// The number that begins at `at` behind the character `sign` and
        /// ends with the line, once the line has arrived. `at` is moved
        /// past it.
        fn number(unread: &[u8], at: &mut usize, sign: u8) -> Option<usize> {
            let rest = unread.get(*at..)?;
            let end = rest.windows(2).position(|pair| pair == b"\r\n")?;
            *at += end + 2;
            let digits = rest[..end].strip_prefix(&[sign])?;
            std::str::from_utf8(digits).ok()?.parse().ok()
        }

        /// The first command in `unread` and the bytes that it took, once
        /// all of it has arrived: an array of bulk strings.
        fn command(unread: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
            let mut at = 0;
            let mut parts = Vec::new();
            for _ in 0..Self::number(unread, &mut at, b'*')? {
                let len = Self::number(unread, &mut at, b'$')?;
                parts.push(unread.get(at..at + len)?.to_vec());
                unread.get(at + len..at + len + 2)?;
                at += len + 2;
            }
            Some((parts, at))
        }

        /// The commands that have arrived, each as its words. A word that
        /// is not text is shown as its length.
        fn received(&self) -> Vec<Vec<String>> {
            let received = self.received.lock().unwrap();
            received
                .iter()
                .map(|command| {
                    command
                        .iter()
                        .map(|word| match std::str::from_utf8(word) {
                            Ok(text) => text.to_owned(),
                            Err(_) => format!("<{} bytes>", word.len()),
                        })
                        .collect()
                })
                .collect()
        }

        /// The names of the commands that have arrived. An `INFO` is named
        /// with the part of what a server says of itself that it asks for.
        fn names(&self) -> Vec<String> {
            let received = self.received().into_iter();
            let name = |command: Vec<String>| match command[0].as_str() {
                "INFO" => command.join(" "),
                _ => command[0].clone(),
            };
            received.map(name).collect()
        }

        /// The store of a service whose settings name this server, with
        /// `login` before the address and `rest` behind it.
        fn store(&self, login: &str, rest: &str) -> RedisStore {
            self.store_with(login, rest, PATIENCE)
        }

        /// The same, with `timeout` for each of its operations.
        fn store_with(&self, login: &str, rest: &str, timeout: Duration) -> RedisStore {
            let url = format!("redis://{login}{}{rest}", self.address);
            RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), timeout).unwrap()
        }
    }

    /// The Redis settings of a service that is set up with `settings`.
    fn settings(settings: &[(&str, &str)]) -> RedisConfig {
        Config::load(None, settings.iter().copied())
            .unwrap()
            .redis
            .unwrap()
    }

    /// What a server says of its limit when it is set up as the reference
    /// stack sets its own up, and when it evicts.
    const KEEPS_EVERYTHING: &[u8] =
        b"$58\r\n# Memory\r\nmaxmemory:1048576\r\nmaxmemory_policy:noeviction\r\n\r\n";
    const EVICTS: &[u8] =
        b"$59\r\n# Memory\r\nmaxmemory:1048576\r\nmaxmemory_policy:allkeys-lru\r\n\r\n";

    /// The settings that a server is asked for, as the server of the
    /// reference stack has them: it writes nothing to disk.
    const WRITES_NOTHING: [(&str, &str); 6] = [
        ("save", ""),
        ("appendonly", "no"),
        ("appendfsync", "everysec"),
        ("no-appendfsync-on-rewrite", "no"),
        ("shutdown-on-sigterm", "default"),
        ("shutdown-on-sigint", "default"),
    ];

    /// The run id of a server of the tests, and the one that it has when
    /// it was started anew: forty hex characters, as a server draws them.
    const FIRST_RUN: &str = "3b1e6c0d9a7f4e25b8c1d0f3a6e59b7c2d4f8a10";
    const SECOND_RUN: &str = "c94d2f7a0b6e8135d7a2f9c4e1b0863f5a7d2e96";

    /// What a server whose run id is `id` says of itself in the reply to
    /// `INFO server`, between lines that look like the one that is read.
    fn info_server(id: &str) -> Vec<u8> {
        let lines = format!(
            "# Server\r\nredis_version:7.2.4\r\nrun_id_human:another\r\nrun_id:{id}\r\n\
             tcp_port:6379\r\nuptime_in_seconds:42\r\n"
        );
        bulk(lines.as_bytes())
    }

    /// What a server says in the reply to `INFO replication` that has
    /// `replicas` of them.
    fn info_replication(replicas: usize) -> Vec<u8> {
        let lines = format!("# Replication\r\nrole:master\r\nconnected_slaves:{replicas}\r\n");
        bulk(lines.as_bytes())
    }

    /// A server on which everything works and nothing is stored. Of itself
    /// it says what the server of the reference stack says.
    fn obliging(command: &[Vec<u8>]) -> Then {
        Then::Say(match command[0].as_slice() {
            b"AUTH" | b"SELECT" | b"SET" => b"+OK\r\n",
            b"PING" => b"+PONG\r\n",
            b"EVAL" => b"$-1\r\n",
            b"DEL" => b":0\r\n",
            b"INFO" => match command[1].as_slice() {
                b"memory" => KEEPS_EVERYTHING,
                b"server" => return Then::Reply(info_server(FIRST_RUN)),
                _ => return Then::Reply(info_replication(0)),
            },
            b"CONFIG" => return Then::Reply(settings_reply(&WRITES_NOTHING)),
            _ => b"-ERR unknown command\r\n",
        })
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Everything that a store ever sends, in the order it is sent: the
    /// login, and then one command for each operation. The reference ACL
    /// allows the service these commands and no others, so one command more
    /// than these, such as the greeting that the library sends when it is
    /// left to itself, would be refused on every connection.
    #[tokio::test]
    async fn a_store_sends_the_login_and_one_command_for_each_operation_and_nothing_else() {
        let server = Scripted::new(obliging).await;
        // The password is percent-encoded in a URL, and sent as it is.
        let store = server.store("the-user:the%40pass%3Aword@", "");
        // Nothing is sent before the first operation asks for a connection.
        // A store that connected when it is made would have sent its login
        // long before this wait is over.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(server.received(), Vec::<Vec<String>>::new());

        let key = key("000102030405060708090a0b0c0d0e0f");
        let name = name(&key);
        store.ping().await.unwrap();
        store
            .put(&key, Bytes::from_static(b"blob"), limited(3), HOUR, always)
            .await
            .unwrap();
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert!(!store.delete(&key).await.unwrap());

        assert_eq!(
            server.received(),
            [
                words(&["AUTH", "the-user", "the@pass:word"]),
                words(&["PING"]),
                words(&["SET", &name, "\x03blob", "NX", "PX", "3600000"]),
                // The script itself, whole, and the one key: not its hash.
                words(&["EVAL", TAKE, "1", &name]),
                words(&["DEL", &name]),
            ]
        );
    }

    /// The blob of a take as the library and a server make it: from the
    /// bytes of a reply to the buffer that is handed out. That buffer is
    /// nobody else's and has the room of a transfer, whatever the length of
    /// the value. And what the library makes of a long value is an
    /// allocation of exactly its length: the blob is that allocation behind
    /// the counter, and has no more room than the in-flight budget counts
    /// for its reveal.
    #[tokio::test]
    async fn a_take_hands_out_a_buffer_with_the_room_of_a_transfer() {
        static VALUE_LEN: AtomicUsize = AtomicUsize::new(0);
        fn holds_an_item(command: &[Vec<u8>]) -> Then {
            if command[0] != b"EVAL" {
                return obliging(command);
            }
            // The stored value, a counter and a blob, and what it has left.
            let mut value = vec![0xA5; VALUE_LEN.load(Relaxed)];
            value[0] = 2;
            let mut reply = format!("*2\r\n${}\r\n", value.len()).into_bytes();
            reply.extend_from_slice(&value);
            reply.extend_from_slice(b"\r\n:60000\r\n");
            Then::Reply(reply)
        }
        let server = Scripted::new(holds_an_item).await;
        let store = server.store("", "");
        // The length of a value, and the room of the buffer of its blob:
        // the counter alone, a short value, one byte below the least room,
        // exactly that room, and far more.
        for (len, room) in [
            (1, 131_072),
            (4097, 131_072),
            (131_071, 131_072),
            (131_072, 131_071),
            (1_048_577, 1_048_576),
        ] {
            VALUE_LEN.store(len, Relaxed);
            let taken = store.take(&fresh_key(), always).await.unwrap().unwrap();
            assert_eq!(taken.blob.len(), len - 1);
            assert!(taken.blob.iter().all(|byte| *byte == 0xA5), "{len}");
            assert_eq!(taken.remaining, Some(ONCE));
            let buffer = taken
                .blob
                .try_into_mut()
                .expect("the buffer of a read is shared with nobody");
            assert_eq!(buffer.capacity(), room, "{len}");
        }
    }

    /// A connection without a login is greeted with a `PING`, so that it
    /// has answered before a command is sent on it that changes anything.
    #[tokio::test]
    async fn a_url_without_a_password_greets_with_a_ping_and_one_with_a_database_selects_it() {
        let server = Scripted::new(obliging).await;
        let store = server.store("", "");
        assert!(!store.delete(&fresh_key()).await.unwrap());
        store.ping().await.unwrap();
        // Once for the connection, and not once for each operation.
        assert_eq!(server.names(), ["PING", "DEL", "PING"]);

        let server = Scripted::new(obliging).await;
        server
            .store("the-user:the-password@", "/3")
            .ping()
            .await
            .unwrap();
        assert_eq!(
            server.received(),
            [
                words(&["AUTH", "the-user", "the-password"]),
                words(&["SELECT", "3"]),
                words(&["PING"]),
            ]
        );
    }

    /// A full store, as a put and as the other operations meet it.
    #[tokio::test]
    async fn a_server_without_room_is_full_for_a_put_and_a_server_error_for_the_rest() {
        fn full(command: &[Vec<u8>]) -> Then {
            Then::Say(match command[0].as_slice() {
                b"AUTH" => b"+OK\r\n",
                _ => b"-OOM command not allowed when used memory > 'maxmemory'.\r\n",
            })
        }
        let server = Scripted::new(full).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let blob = Bytes::from_static(b"blob");
        assert_eq!(
            store.put(&key, blob, ONCE, HOUR, always).await,
            Err(StoreError::Full)
        );
        assert_eq!(store.take(&key, always).await.err(), Some(SERVER));
        assert_eq!(store.delete(&key).await, Err(SERVER));
        assert_eq!(store.ping().await, Err(SERVER));
        // A full store is a store that is there.
        assert!(store.is_up());
        // And one that answers: its connection is kept from one operation
        // to the next.
        assert_eq!(server.names(), ["AUTH", "SET", "EVAL", "DEL", "PING"]);
    }

    /// A value that was no item: the script has destroyed it, and says so
    /// with the number 0. The take reports the item missing, as it reports
    /// any item that is not there, and writes the one line that a store
    /// writes about an item. Nobody else gets to see what happened, so the
    /// line is all that says which value was destroyed, and it says so by
    /// the tag of the item. The number is an answer of the server like any
    /// other, so the next command goes out on the same connection.
    #[tokio::test]
    async fn a_value_that_was_no_item_is_reported_missing_and_said_once_in_the_log() {
        fn destroys_what_is_no_item(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"EVAL" => Then::Say(b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(destroys_what_is_no_item).await;
        let store = server.store("the-user:the-password@", "");
        let key = key("000102030405060708090a0b0c0d0e0f");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));

        assert!(matches!(store.take(&key, always).await, Ok(None)));
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["level"], "ERROR");
        assert_eq!(lines[0]["op"], "take");
        assert_eq!(lines[0]["kind"], "corrupt");
        assert_eq!(lines[0]["item"], key.item_tag().to_string());
        // The time, the level, the target and the event, and those three.
        assert_eq!(lines[0].as_object().unwrap().len(), 7, "{lines:?}");

        store.ping().await.unwrap();
        // No second login: the ping had the connection of the take.
        assert_eq!(server.names(), ["AUTH", "EVAL", "PING"]);
        assert_eq!(server.connections.load(Relaxed), 1);
    }

    /// The server takes the command and hangs up, as a server does that is
    /// stopped, or a network that drops the connection. The store reports
    /// that nothing is known of the command, and sends nothing a second
    /// time. The next operation makes a connection of its own, and logs in
    /// on it.
    #[tokio::test]
    async fn a_command_whose_connection_is_lost_is_sent_once() {
        fn hangs_up_on_a_take(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"EVAL" | b"SET" | b"DEL" => Then::HangUp,
                _ => obliging(command),
            }
        }
        let server = Scripted::new(hangs_up_on_a_take).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let name = name(&key);

        assert_eq!(store.take(&key, always).await.err(), Some(CUT_OFF));
        assert_eq!(server.received()[1..], [words(&["EVAL", TAKE, "1", &name])]);
        store.ping().await.unwrap();
        let blob = Bytes::from_static(b"blob");
        assert_eq!(
            store.put(&key, blob, ONCE, HOUR, always).await,
            Err(CUT_OFF)
        );
        store.ping().await.unwrap();
        assert_eq!(store.delete(&key).await, Err(CUT_OFF));
        store.ping().await.unwrap();

        assert_eq!(
            server.names(),
            [
                "AUTH", "EVAL", "AUTH", "PING", "SET", "AUTH", "PING", "DEL", "AUTH", "PING"
            ]
        );
        // None of it was the monitor's business.
        assert!(store.is_up());
    }

    /// What is not a reply at all, and a reply that belongs to no command
    /// of this store: nothing is known of the command that it came for. A
    /// greeting that is answered so is a failure of a command that was
    /// never sent.
    #[tokio::test]
    async fn a_reply_that_cannot_be_read_is_a_fault_of_the_protocol() {
        fn garbled(command: &[Vec<u8>]) -> Then {
            Then::Say(match command[0].as_slice() {
                b"AUTH" => b"+OK\r\n",
                b"PING" => b"?what\r\n",
                b"DEL" => b"+OK\r\n",
                _ => b"*2\r\n$5\r\n\x00blob\r\n:7\r\n",
            })
        }
        let server = Scripted::new(garbled).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        assert_eq!(store.take(&key, always).await.err(), Some(PROTOCOL));
        assert_eq!(store.delete(&key).await, Err(PROTOCOL));
        assert_eq!(store.ping().await, Err(PROTOCOL));
        // Whatever answered so is asked nothing else on that connection:
        // each of the three had a connection of its own.
        assert_eq!(
            server.names(),
            ["AUTH", "EVAL", "AUTH", "DEL", "AUTH", "PING"]
        );

        // Without a login, the greeting is the `PING`.
        let never_sent = StoreError::Unavailable(StoreErrorKind::Protocol);
        let store = server.store("", "");
        assert_eq!(store.delete(&key).await, Err(never_sent));
        assert_eq!(server.names().last().unwrap(), "PING");

        // The same where a greeting is answered with what is a reply, and
        // none that the greeting has: the command that waited behind it
        // never left, and is not one of which nothing is known.
        fn another_shape(command: &[Vec<u8>]) -> Then {
            Then::Say(match command[0].as_slice() {
                b"AUTH" => b":1\r\n",
                b"PING" => b"+OK\r\n",
                _ => b"$-1\r\n",
            })
        }
        let server = Scripted::new(another_shape).await;
        let store = server.store("the-user:the-password@", "");
        assert_eq!(store.take(&key, always).await.err(), Some(never_sent));
        assert_eq!(server.names(), ["AUTH"]);
        let store = server.store("", "");
        assert_eq!(store.take(&key, always).await.err(), Some(never_sent));
        assert_eq!(server.names(), ["AUTH", "PING"]);
    }

    /// One command at a time is on the connection: the next is sent when
    /// the one before it has its reply. A command that is sent behind
    /// another is carried out by the server at once, and its reply then
    /// waits its turn, which can take longer than the command has. So the
    /// wait is here, with nothing sent.
    #[tokio::test]
    async fn the_next_command_is_sent_when_the_one_before_it_has_its_reply() {
        const SLOW: Duration = Duration::from_millis(100);
        fn slow(command: &[Vec<u8>]) -> Then {
            match obliging(command) {
                Then::Say(answer) => Then::After(SLOW, answer),
                other => other,
            }
        }
        let server = Scripted::new(slow).await;
        let store = server.store("the-user:the-password@", "");
        let (key, blob) = (fresh_key(), Bytes::from_static(b"blob"));
        let started = Instant::now();
        let (put, taken, deleted, ping) = tokio::join!(
            store.put(&key, blob, ONCE, HOUR, always),
            store.take(&key, always),
            store.delete(&key),
            store.ping(),
        );
        // The login and four commands, one after the other.
        assert!(started.elapsed() >= 5 * SLOW, "{:?}", started.elapsed());
        assert_eq!(put, Ok(()));
        assert!(matches!(taken, Ok(None)));
        assert_eq!((deleted, ping), (Ok(false), Ok(())));
        assert_eq!(server.names().len(), 5);
        assert!(
            !server.overlapped.load(Relaxed),
            "a command was sent before the one before it was answered"
        );
    }

    /// An operation waits for its turn for as long as it may then take, and
    /// no longer. One whose turn has not come by then has sent nothing: it
    /// was not carried out, and says so.
    ///
    /// Here an operation has three seconds, and the server takes two for
    /// every delete. Two deletes and a take are asked for at once: the
    /// second delete has its turn after two seconds, and the take would
    /// have its turn after four.
    ///
    /// This test takes those four seconds.
    #[tokio::test]
    async fn an_operation_whose_turn_does_not_come_in_time_is_never_sent() {
        fn slow_to_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_secs(2), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_delete).await;
        let store = server.store_with("the-user:the-password@", "", Duration::from_secs(3));
        let key = fresh_key();
        let started = Instant::now();
        let asked = AtomicUsize::new(0);
        let awaited = || asked.fetch_add(1, Relaxed) == 0;
        // In the order in which they are written here: whoever asks first
        // has the first turn.
        let (first, second, never_sent) = tokio::join!(
            store.delete(&key),
            store.delete(&key),
            store.take(&key, awaited)
        );
        assert_eq!((first, second), (Ok(false), Ok(false)));
        assert_eq!(
            never_sent.err(),
            Some(StoreError::Unavailable(StoreErrorKind::Timeout))
        );
        assert!(started.elapsed() >= Duration::from_secs(4));
        assert_eq!(server.names(), ["AUTH", "DEL", "DEL"]);
        // Its turn never came, so nobody was asked whether they still
        // waited for it.
        assert_eq!(asked.load(Relaxed), 0);
        // And the store is as it was for the next one.
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert_eq!(server.names(), ["AUTH", "DEL", "DEL", "EVAL"]);
    }

    /// A connection that is slow to make takes nothing from the time of
    /// the command that waited for it. Here an operation has three seconds,
    /// and the server takes six tenths of that for every answer, the one to
    /// the login too. A take on a new connection is sent when the login is
    /// answered, and is handed its item when the server has taken its time
    /// once more. Were the two to share the three seconds, the take would
    /// be sent, the server would count the read, and the time would run out
    /// with the item on its way: read by the server, and handed to nobody.
    ///
    /// This test takes the three and a half seconds of the two answers.
    #[tokio::test]
    async fn the_time_of_a_command_counts_from_the_moment_at_which_it_is_sent() {
        const LIMIT: Duration = Duration::from_secs(3);
        const SLOW: Duration = Duration::from_millis(1_800);
        fn slow(command: &[Vec<u8>]) -> Then {
            let answer: &[u8] = match command[0].as_slice() {
                b"AUTH" => b"+OK\r\n",
                // One read of an item, which was its last.
                _ => b"*2\r\n$5\r\n\x01blob\r\n:60000\r\n",
            };
            Then::After(SLOW, answer)
        }
        let server = Scripted::new(slow).await;
        let store = server.store_with("the-user:the-password@", "", LIMIT);
        let started = Instant::now();
        let taken = store.take(&fresh_key(), always).await.unwrap().unwrap();
        assert_eq!(taken.blob, &b"blob"[..]);
        assert_eq!(taken.remaining, None);
        assert!(started.elapsed() >= 2 * SLOW, "{:?}", started.elapsed());
        assert_eq!(server.names(), ["AUTH", "EVAL"]);
    }

    /// The wait for the connection to be free and the making of a new one
    /// are one wait, with the one time that an operation may wait for its
    /// turn. So an operation of a request is over within twice its time,
    /// however it spent the first of the two, and a request can count on
    /// that.
    ///
    /// Here an operation has three seconds. A delete has the connection for
    /// six tenths of them, and is then answered with what is no reply to a
    /// delete, so its connection is given up. The take behind it has waited
    /// that long for its turn, and the login of the connection that it
    /// needs takes as long again: its turn is over before that is answered,
    /// and the take is never sent.
    ///
    /// This test takes those three seconds.
    #[tokio::test]
    async fn the_wait_for_a_turn_and_the_making_of_a_connection_are_one_wait() {
        const LIMIT: Duration = Duration::from_secs(3);
        const SLOW: Duration = Duration::from_millis(1_800);
        fn slow_from_the_delete_on(command: &[Vec<u8>]) -> Then {
            static LOGINS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            match command[0].as_slice() {
                // The login of the first connection is answered at once.
                b"AUTH" if LOGINS.fetch_add(1, Relaxed) == 0 => Then::Say(b"+OK\r\n"),
                b"AUTH" => Then::After(SLOW, b"+OK\r\n"),
                // No reply that a delete has.
                b"DEL" => Then::After(SLOW, b"+OK\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_from_the_delete_on).await;
        let store = server.store_with("the-user:the-password@", "", LIMIT);
        let key = fresh_key();
        let started = Instant::now();
        // In the order in which they are written here: whoever asks first
        // has the first turn.
        let (deleted, never_sent) = tokio::join!(store.delete(&key), store.take(&key, always));
        assert_eq!(deleted, Err(PROTOCOL));
        assert_eq!(
            never_sent.err(),
            Some(StoreError::Unavailable(StoreErrorKind::Timeout))
        );
        assert!(started.elapsed() >= LIMIT, "{:?}", started.elapsed());
        // The second login was sent, and nothing behind it.
        assert_eq!(server.names(), ["AUTH", "DEL", "AUTH"]);
    }

    /// The monitor gives a new connection the time that it gives the
    /// answer to a ping, and not the time of an operation, which may carry
    /// a blob. A server that takes connections and says nothing has so
    /// failed a ping after two seconds, whatever the settings give an
    /// operation: here that is thirty. Nothing was sent to it but the
    /// login.
    ///
    /// This test takes those two seconds.
    #[tokio::test]
    async fn a_ping_of_the_monitor_waits_for_a_new_connection_as_long_as_for_an_answer() {
        fn silent(command: &[Vec<u8>]) -> Then {
            let _ = command;
            Then::After(Duration::from_secs(3600), b"+OK\r\n")
        }
        let server = Scripted::new(silent).await;
        let store = Arc::new(server.store("the-user:the-password@", ""));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let started = Instant::now();
        let monitor = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.monitor().await }
        });
        // Half of what an operation has: a ping that waited for its
        // connection as an operation does would not have failed by then.
        let give_up = started + PATIENCE / 2;
        while log.lines().is_empty() {
            assert!(Instant::now() < give_up, "the ping still waits");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(started.elapsed() >= PING_TIMEOUT, "{:?}", started.elapsed());
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "ping");
        assert_eq!(lines[0]["kind"], "timeout");
        assert_eq!(server.names(), ["AUTH"]);
        // One ping that failed is not a store that is down.
        assert!(store.is_up());
        assert!(!monitor.is_finished());
        monitor.abort();
    }

    /// For its turn, a ping of the monitor waits like every operation: as
    /// long as an operation may take, which is far more than the ping has
    /// for its answer. Behind a command that takes its time it is no ping
    /// that failed. Here the server takes three seconds for a delete, and
    /// the monitor begins while that is under way: its ping is sent when
    /// the delete has its reply, and is answered.
    ///
    /// This test takes those three seconds.
    #[tokio::test]
    async fn a_ping_of_the_monitor_waits_for_its_turn_as_long_as_an_operation_may_take() {
        fn slow_to_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_secs(3), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_delete).await;
        let store = Arc::new(server.store("the-user:the-password@", ""));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let deleting = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.delete(&fresh_key()).await }
        });
        let sent = |name: &str| server.names().contains(&name.to_owned());
        let give_up = Instant::now() + PATIENCE;
        while !sent("DEL") {
            assert!(Instant::now() < give_up, "the delete was not sent");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let monitor = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.monitor().await }
        });
        assert_eq!(deleting.await.unwrap(), Ok(false));
        // The ping, and behind it the monitor's questions, to the last.
        while !sent("INFO replication") {
            assert!(Instant::now() < give_up, "the ping was not sent");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            server.names(),
            [
                "AUTH",
                "DEL",
                "PING",
                "INFO memory",
                "INFO server",
                "CONFIG",
                "INFO replication"
            ]
        );
        // No ping has failed.
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
        assert!(store.is_up());
        assert!(!monitor.is_finished());
        monitor.abort();
    }

    /// A ping whose turn does not come in all the time that an operation
    /// waits for one is never sent, and is no ping that failed where a
    /// command of somebody else was answered meanwhile: a queue of commands
    /// that are answered one after the other is not a server that is gone.
    /// Counted as one that failed, two such pings took an instance out of
    /// its balancer while every one of its requests succeeded.
    ///
    /// Here an operation has two seconds. A delete is answered after one,
    /// the delete behind it never, and the ping waits behind both: its
    /// turn would come after three seconds, and it gives up after two.
    ///
    /// This test takes those two seconds.
    #[tokio::test]
    async fn a_ping_that_waits_in_vain_behind_commands_that_are_answered_has_not_failed() {
        fn answers_the_first_delete(command: &[Vec<u8>]) -> Then {
            static DELETES: AtomicUsize = AtomicUsize::new(0);
            match command[0].as_slice() {
                b"DEL" if DELETES.fetch_add(1, Relaxed) == 0 => {
                    Then::After(Duration::from_secs(1), b":0\r\n")
                }
                b"DEL" => Then::After(Duration::from_secs(3600), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(answers_the_first_delete).await;
        let store = server.store_with("the-user:the-password@", "", Duration::from_secs(2));
        let key = fresh_key();
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let started = Instant::now();
        // In the order in which they are written here: whoever asks first
        // has the first turn.
        let deletes = async { tokio::join!(store.delete(&key), store.delete(&key)) };
        let went_on = tokio::select! {
            biased;
            _ = deletes => panic!("the second delete was answered"),
            round = store.ping_and_ask(&mut watch) => round.is_continue(),
        };
        assert!(went_on);
        assert!(started.elapsed() >= Duration::from_secs(2));
        // The first delete was answered, and the ping was never sent.
        assert_eq!(server.names(), ["AUTH", "DEL", "DEL"]);
        assert_eq!(store.replies.load(Relaxed), 1);
        // Nothing failed, and nothing is said.
        assert_eq!(*store.health.failed_pings(), 0);
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
        assert!(store.is_up());
    }

    /// The same ping behind a command that is not answered is one that
    /// failed: nothing at all was answered while it waited, and that is a
    /// server which has gone silent. Without this, a server that falls
    /// silent under its requests would be found only when a ping came to be
    /// sent.
    ///
    /// The server here answers the login after a moment, and no delete.
    #[tokio::test]
    async fn a_ping_that_waits_in_vain_behind_a_command_without_an_answer_has_failed() {
        fn answers_no_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                // So that the command's time begins well after the ping's
                // wait for its turn, and ends as much later.
                b"AUTH" => Then::After(Duration::from_millis(100), b"+OK\r\n"),
                b"DEL" => Then::After(Duration::from_secs(3600), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(answers_no_delete).await;
        let store = server.store_with("the-user:the-password@", "", Duration::from_millis(500));
        let key = fresh_key();
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let (deleted, round) = tokio::join!(store.delete(&key), store.ping_and_ask(&mut watch));
        assert_eq!(
            deleted,
            Err(StoreError::Unanswered(StoreErrorKind::Timeout))
        );
        assert!(round.is_continue());
        assert_eq!(server.names(), ["AUTH", "DEL"]);
        assert_eq!(*store.health.failed_pings(), 1);
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "ping");
        assert_eq!(lines[0]["kind"], "timeout");
    }

    /// The monitor asks the server for its limit behind the first ping on
    /// a new connection, and then behind every twelfth ping that is
    /// answered, which is once a minute: not behind every ping, and not
    /// behind every ping from the twelfth on.
    ///
    /// Behind each answer to that question it asks what an operator should
    /// hear of when it changes, every time for the settings of the
    /// server's persistence and for its replicas, and behind a new
    /// connection also for its run id, before the other two. Each is a
    /// command of its own, and the settings are asked for by their names,
    /// all in one command.
    ///
    /// The pings of the monitor are five seconds apart. Here they are sent
    /// one after the other, as the monitor sends each of them, without the
    /// wait in between.
    #[tokio::test]
    async fn the_monitor_asks_its_questions_behind_its_first_ping_and_behind_every_twelfth() {
        let server = Scripted::new(obliging).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let mut sent = vec!["AUTH"];
        for ping in 1..=26 {
            assert!(store.ping_and_ask(&mut watch).await.is_continue());
            sent.push("PING");
            if ping == 1 {
                sent.extend(["INFO memory", "INFO server", "CONFIG", "INFO replication"]);
            }
            if [13, 25].contains(&ping) {
                sent.extend(["INFO memory", "CONFIG", "INFO replication"]);
            }
            assert_eq!(server.names(), sent, "after ping {ping}");
        }
        let settings = [
            "CONFIG",
            "GET",
            "save",
            "appendonly",
            "appendfsync",
            "no-appendfsync-on-rewrite",
            "shutdown-on-sigterm",
            "shutdown-on-sigint",
        ];
        for asked in [4, 19, 34] {
            assert_eq!(server.received()[asked], words(&settings));
        }
        // A server that says the same every time gives nothing to say.
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
    }

    /// The answer to the monitor's question for the limit has the two
    /// seconds that the answer to a ping has, whatever the settings give an
    /// operation: here that is thirty. A question without an answer is
    /// said in the log, costs the store nothing, and is asked again behind
    /// the next ping.
    ///
    /// This test takes those two seconds.
    #[tokio::test]
    async fn the_question_for_the_limit_has_as_long_for_its_answer_as_a_ping() {
        fn answers_no_question(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"INFO" => Then::After(Duration::from_secs(3600), KEEPS_EVERYTHING),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(answers_no_question).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let started = Instant::now();
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        let took = started.elapsed();
        assert!(took >= PING_TIMEOUT, "{took:?}");
        // Half of what an operation has: a question that had the time of
        // an operation would still be waiting.
        assert!(took < PATIENCE / 2, "{took:?}");
        // And nothing is asked behind a question for the limit that was
        // not answered.
        assert_eq!(server.names(), ["AUTH", "PING", "INFO memory"]);
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "check");
        assert_eq!(lines[0]["kind"], "timeout");
        assert!(store.is_up());
        // Asked again behind the next ping, on the connection that this
        // one needs.
        assert!(store.unasked.load(Relaxed));
    }

    /// A question for the limit whose turn does not come in all the time
    /// that an operation waits for one is never sent, like a ping in its
    /// place. That is nothing to report: the ping before it was answered,
    /// so the server is there, and of its limit nothing new is known. The
    /// question is asked behind the next ping.
    ///
    /// Here an operation has three seconds, and the server takes two for
    /// every delete. The ping is answered at once, and the question behind
    /// it waits behind two deletes: its turn would come after four
    /// seconds, and it gives up after three.
    ///
    /// This test takes those four seconds.
    #[tokio::test]
    async fn a_question_for_the_limit_whose_turn_does_not_come_is_asked_behind_the_next_ping() {
        fn slow_to_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_secs(2), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_delete).await;
        let store = server.store_with("the-user:the-password@", "", Duration::from_secs(3));
        let key = fresh_key();
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        // In the order in which they are written here: the ping has the
        // first turn, and both deletes have asked for theirs by the time
        // that the question asks for its own.
        let deletes = async { tokio::join!(store.delete(&key), store.delete(&key)) };
        let (round, deleted) = tokio::join!(store.ping_and_ask(&mut watch), deletes);
        assert!(round.is_continue());
        assert_eq!(deleted, (Ok(false), Ok(false)));
        // The question was never sent, and nothing is said of that.
        assert_eq!(server.names(), ["AUTH", "PING", "DEL", "DEL"]);
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
        assert!(store.is_up());

        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(
            server.names(),
            [
                "AUTH",
                "PING",
                "DEL",
                "DEL",
                "PING",
                "INFO memory",
                "INFO server",
                "CONFIG",
                "INFO replication"
            ]
        );
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
    }

    /// A store that is told that its process is ending sends nothing more.
    /// The command that is on its way has its reply. An operation that
    /// waits for its turn ends there and then, as one that was not carried
    /// out, and so does every one that is asked for afterwards: sent now, a
    /// take would be carried out and cut with the process before its item
    /// came back. The monitor ends, and says nothing.
    ///
    /// This test takes the second that its server takes to answer a delete.
    #[tokio::test]
    async fn a_store_whose_process_is_ending_sends_nothing_more() {
        fn slow_to_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_secs(1), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_delete).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let never_sent = StoreError::Unavailable(StoreErrorKind::Timeout);
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        // Which of the two has ended first.
        let ended = Mutex::new(Vec::new());
        let deleting = async {
            let deleted = store.delete(&key).await;
            ended.lock().unwrap().push("the delete");
            deleted
        };
        let taking = async {
            let taken = store.take(&key, always).await.err();
            ended.lock().unwrap().push("the take");
            taken
        };
        let ending = async {
            let give_up = Instant::now() + PATIENCE;
            while !server.names().contains(&"DEL".to_owned()) {
                assert!(Instant::now() < give_up, "the delete was not sent");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            store.send_nothing_more();
        };
        // In the order in which they are written here: the delete has the
        // first turn, and the take waits for the next.
        let (deleted, taken, ()) = tokio::join!(deleting, taking, ending);
        assert_eq!(deleted, Ok(false));
        assert_eq!(taken, Some(never_sent));
        // The take did not wait for the turn that it would have had.
        assert_eq!(*ended.lock().unwrap(), ["the take", "the delete"]);

        let blob = Bytes::from_static(b"blob");
        assert_eq!(
            store.put(&key, blob, ONCE, HOUR, always).await,
            Err(never_sent)
        );
        assert_eq!(store.take(&key, always).await.err(), Some(never_sent));
        assert_eq!(store.delete(&key).await, Err(never_sent));
        assert_eq!(store.ping().await, Err(never_sent));
        assert_eq!(server.names(), ["AUTH", "DEL"]);
        tokio::time::timeout(PATIENCE, store.monitor())
            .await
            .expect("the monitor of a store whose process is ending should return");
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
    }

    /// The same for an operation that has its turn and waits for a
    /// connection to be made: it ends there and then, and the connection
    /// that was not greeted yet is never used. Here the server takes the
    /// connection and does not answer the login.
    #[tokio::test]
    async fn a_connection_that_is_being_made_when_the_process_ends_is_never_used() {
        fn silent(command: &[Vec<u8>]) -> Then {
            let _ = command;
            Then::After(Duration::from_secs(3600), b"+OK\r\n")
        }
        let server = Scripted::new(silent).await;
        let store = server.store("the-user:the-password@", "");
        let ending = async {
            let give_up = Instant::now() + PATIENCE;
            while server.names().is_empty() {
                assert!(Instant::now() < give_up, "the login was not sent");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            store.send_nothing_more();
        };
        let key = fresh_key();
        // Half of what an operation has: one that waited for its login to
        // be answered would not have ended by then.
        let ended = tokio::time::timeout(PATIENCE / 2, async {
            tokio::join!(store.take(&key, always), ending).0.err()
        });
        let never_sent = StoreError::Unavailable(StoreErrorKind::Timeout);
        assert_eq!(ended.await.expect("the take still waits"), Some(never_sent));
        assert_eq!(server.names(), ["AUTH"]);
    }

    /// A ping of the monitor that waits for its turn when the process
    /// begins to end is no ping that failed. The end of the process has
    /// kept it from being sent, which says nothing of the server: the
    /// monitor ends without a word, and has counted no failure. Taken for
    /// a ping that failed, it would be an error of the store in the log of
    /// a service that ends in good order.
    ///
    /// The end of the process ends the ping's wait and the monitor in the
    /// same moment, and which of two things is looked at first shows only
    /// where both have come about: were the order left to chance, every
    /// other monitor would get it right. So there are twenty of them here,
    /// one after the other. Each waits behind a delete that the server does
    /// not answer, which has the connection for as long as the test runs.
    #[tokio::test]
    async fn a_ping_that_waits_for_its_turn_when_the_process_ends_has_not_failed() {
        fn answers_no_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_secs(3600), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        for _ in 0..20 {
            let server = Scripted::new(answers_no_delete).await;
            let store = server.store("the-user:the-password@", "");
            let key = fresh_key();
            let ending = async {
                let give_up = Instant::now() + PATIENCE;
                while !server.names().contains(&"DEL".to_owned()) {
                    assert!(Instant::now() < give_up, "the delete was not sent");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                store.send_nothing_more();
            };
            let ended = async { tokio::join!(store.monitor(), ending) };
            tokio::select! {
                // In the order in which they are written here: the delete
                // has the first turn, and the monitor's ping waits for the
                // next from its first moment on.
                biased;
                _ = store.delete(&key) => panic!("the delete was answered"),
                ended = tokio::time::timeout(PATIENCE, ended) => {
                    ended.expect("the monitor of a store whose process is ending should return");
                }
            }
            // The ping was never sent, and is none that failed.
            assert_eq!(server.names(), ["AUTH", "DEL"]);
            assert_eq!(*store.health.failed_pings(), 0);
            assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
        }
    }

    /// A command that has no reply when its time is over is one of which
    /// nothing is known, and its connection is given up: the reply may
    /// still come, and on that connection it would come before the reply
    /// to whatever was sent next. The next operation has a connection of
    /// its own, and is handed its own reply.
    #[tokio::test]
    async fn a_connection_that_owes_a_reply_is_given_up_and_the_next_operation_has_its_own() {
        fn late_with_the_first_take(command: &[Vec<u8>]) -> Then {
            static TAKES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            match command[0].as_slice() {
                // A read of an item that the next command must not be
                // handed.
                b"EVAL" if TAKES.fetch_add(1, Relaxed) == 0 => Then::After(
                    Duration::from_millis(1_500),
                    b"*2\r\n$5\r\n\x01late\r\n:60000\r\n",
                ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(late_with_the_first_take).await;
        let store = server.store_with("the-user:the-password@", "", Duration::from_millis(500));
        let key = fresh_key();
        let unanswered = StoreError::Unanswered(StoreErrorKind::Timeout);
        assert_eq!(store.take(&key, always).await.err(), Some(unanswered));
        // At once, while the first reply is still owed: a miss, a delete of
        // nothing and a pong, each for the command that asked.
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert_eq!(store.delete(&key).await, Ok(false));
        assert_eq!(store.ping().await, Ok(()));
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert_eq!(
            server.names(),
            ["AUTH", "EVAL", "AUTH", "EVAL", "DEL", "PING", "EVAL"]
        );
        // An operation that failed says nothing about the store.
        assert!(store.is_up());
    }

    /// A command that has no reply when its time is over ends as that,
    /// every time: as a timeout, and never as the lost connection that the
    /// library's own timeout looks like. The two run out in the same turn
    /// of the clock, and it is the store's that is looked at first.
    ///
    /// Which of two things is looked at first shows only where both have
    /// come about, and a single take would be answered rightly every other
    /// time if the order were left to chance. So there are twenty of them
    /// here, each with a time of its own, against a server that answers
    /// everything but a take. Each has its connection made before it, by a
    /// ping, so that its time is that of its reply alone: a machine that
    /// is busy may cost a ping its few milliseconds, and the ping is then
    /// asked again.
    #[tokio::test]
    async fn a_command_that_runs_out_of_time_is_a_timeout_every_time() {
        fn answers_no_take(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"EVAL" => Then::After(Duration::from_secs(3600), b"$-1\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(answers_no_take).await;
        let unanswered = StoreError::Unanswered(StoreErrorKind::Timeout);
        for millis in 20..40 {
            let timeout = Duration::from_millis(millis);
            let store = server.store_with("the-user:the-password@", "", timeout);
            let connected = async { while store.ping().await.is_err() {} };
            tokio::time::timeout(PATIENCE, connected)
                .await
                .expect("the server answers a ping");
            let taken = store.take(&fresh_key(), always).await.err();
            assert_eq!(taken, Some(unanswered), "{millis}");
        }
    }

    /// The same for an operation whose caller has gone away while its
    /// command was on its way: a request that was cut off, or a process
    /// that is ending. Nobody is left to wait for the reply, and it is not
    /// kept for whoever comes next.
    #[tokio::test]
    async fn a_connection_whose_caller_has_gone_away_is_given_up_as_well() {
        fn late_with_the_first_take(command: &[Vec<u8>]) -> Then {
            static TAKES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            match command[0].as_slice() {
                b"EVAL" if TAKES.fetch_add(1, Relaxed) == 0 => Then::After(
                    Duration::from_millis(1_500),
                    b"*2\r\n$5\r\n\x01late\r\n:60000\r\n",
                ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(late_with_the_first_take).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        // The caller waits for less long than the server takes, and then
        // drops what it was waiting for.
        let gone = tokio::time::timeout(Duration::from_millis(500), store.take(&key, always)).await;
        assert!(gone.is_err(), "the server answered at once");
        assert_eq!(server.names(), ["AUTH", "EVAL"]);

        assert!(store.take(&key, always).await.unwrap().is_none());
        assert_eq!(store.delete(&key).await, Ok(false));
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert_eq!(
            server.names(),
            ["AUTH", "EVAL", "AUTH", "EVAL", "DEL", "EVAL"]
        );
    }

    /// A connection that is given up is closed there and then, whatever it
    /// still owes: when the store lets go of a connection, the library ends
    /// what carried it. One that stayed open until its reply had come would
    /// be one more client of the server for as long, and for good where no
    /// reply comes.
    ///
    /// The server here answers the login and nothing after it, and says
    /// when a connection has come to its end.
    #[tokio::test]
    async fn a_connection_that_is_given_up_is_closed_whatever_it_owes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ended, mut ends) = tokio::sync::mpsc::unbounded_channel();
        let serving = tokio::spawn(async move {
            while let Ok((mut connection, _)) = listener.accept().await {
                let ended = ended.clone();
                tokio::spawn(async move {
                    let mut said = vec![0; 64 * 1024];
                    if connection.read(&mut said).await.is_ok_and(|len| len > 0) {
                        let _ = connection.write_all(b"+OK\r\n").await;
                    }
                    while connection.read(&mut said).await.is_ok_and(|len| len > 0) {}
                    let _ = ended.send(());
                });
            }
        });
        let store = |timeout: Duration| {
            let url = format!("redis://the-user:the-password@{address}");
            RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), timeout).unwrap()
        };

        let key = fresh_key();

        // Given up because its command had no reply in time.
        let impatient = store(Duration::from_millis(500));
        let unanswered = StoreError::Unanswered(StoreErrorKind::Timeout);
        assert_eq!(impatient.take(&key, always).await.err(), Some(unanswered));
        tokio::time::timeout(PATIENCE, ends.recv())
            .await
            .expect("the connection is still open");

        // Given up because its caller went away.
        let patient = store(PATIENCE);
        let gone =
            tokio::time::timeout(Duration::from_millis(500), patient.take(&key, always)).await;
        assert!(gone.is_err(), "the server answered");
        tokio::time::timeout(PATIENCE, ends.recv())
            .await
            .expect("the connection is still open");
        serving.abort();
    }

    /// A server that takes connections and answers nothing is sent no
    /// command that could change anything: a new connection has to answer
    /// its greeting first. So a server that has come to a standstill holds
    /// at most the one command that was on its way when it did, and carries
    /// out no take of every request that came meanwhile when it moves again.
    #[tokio::test]
    async fn a_server_that_answers_nothing_is_sent_the_greeting_and_no_command() {
        fn silent(command: &[Vec<u8>]) -> Then {
            let _ = command;
            Then::After(Duration::from_secs(3600), b"+OK\r\n")
        }
        let never_sent = Some(StoreError::Unavailable(StoreErrorKind::Timeout));
        for (login, greeting) in [("the-user:the-password@", "AUTH"), ("", "PING")] {
            let server = Scripted::new(silent).await;
            let store = server.store_with(login, "", Duration::from_millis(500));
            let key = fresh_key();
            let asked = AtomicUsize::new(0);
            let awaited = || asked.fetch_add(1, Relaxed) < 2;
            assert_eq!(store.take(&key, awaited).await.err(), never_sent);
            let blob = Bytes::from_static(b"blob");
            assert_eq!(
                store.put(&key, blob, ONCE, HOUR, awaited).await.err(),
                never_sent
            );
            assert_eq!(store.delete(&key).await.err(), never_sent);
            // A connection for each, and on each the greeting alone.
            assert_eq!(server.names(), [greeting; 3]);
            // No connection was greeted, so no command was about to be
            // sent, and nobody was asked whether they still waited for it.
            assert_eq!(asked.load(Relaxed), 0);
        }
    }

    /// A server that is back is found by the very next operation: nothing
    /// of the connection that failed is kept, and so no failure of it
    /// either.
    #[tokio::test]
    async fn a_server_that_is_back_is_found_by_the_next_operation() {
        static BACK: AtomicBool = AtomicBool::new(false);
        fn away_and_back(command: &[Vec<u8>]) -> Then {
            if BACK.load(Relaxed) {
                obliging(command)
            } else {
                Then::HangUp
            }
        }
        let server = Scripted::new(away_and_back).await;
        let store = server.store("the-user:the-password@", "");
        for _ in 0..3 {
            assert_eq!(store.ping().await, Err(NOT_REACHED));
        }
        BACK.store(true, Relaxed);
        assert_eq!(store.ping().await, Ok(()));
        assert!(store.take(&fresh_key(), always).await.unwrap().is_none());
    }

    /// A connection is made by the operation that needs one, and by nothing
    /// else. One that is lost is followed by one new connection, when the
    /// next operation asks for it, and that one is greeted like the first.
    /// The library has a way of its own to replace a connection, which is
    /// not used: it does so at the moment at which a command fails, and the
    /// server is then reached by a connection that says nothing and that
    /// nobody uses, with a handshake where TLS is spoken.
    ///
    /// Here the server closes the connection behind its answer to a ping,
    /// which is a connection that is lost between two operations, and hangs
    /// up on a take, which is one that is lost in the middle of an
    /// operation.
    #[tokio::test]
    async fn a_connection_is_made_by_the_operation_that_needs_one_and_by_nothing_else() {
        fn loses_connections(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"PING" => Then::SayAndHangUp(b"+PONG\r\n"),
                b"EVAL" => Then::HangUp,
                _ => obliging(command),
            }
        }
        let server = Scripted::new(loses_connections).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        // The connections that the server has taken, and how many of them
        // were greeted: the login is the first that is said on each.
        let taken_and_greeted = || {
            let names = server.names();
            let logins = names.iter().filter(|name| *name == "AUTH").count();
            (server.connections.load(Relaxed), logins)
        };

        store.ping().await.unwrap();
        // The server has closed the connection, and nothing replaces it
        // for that.
        tokio::time::sleep(A_MOMENT).await;
        assert_eq!(taken_and_greeted(), (1, 1));
        // The operation that finds it closed is the one that it costs, and
        // nothing replaces it for that either.
        assert_eq!(store.delete(&key).await, Err(CUT_OFF));
        tokio::time::sleep(A_MOMENT).await;
        assert_eq!(taken_and_greeted(), (1, 1));
        // The next operation does, and is answered.
        assert_eq!(store.delete(&key).await, Ok(false));
        assert_eq!(taken_and_greeted(), (2, 2));

        // The same where the connection is lost with a command on it.
        assert_eq!(store.take(&key, always).await.err(), Some(CUT_OFF));
        tokio::time::sleep(A_MOMENT).await;
        assert_eq!(taken_and_greeted(), (2, 2));
        assert_eq!(store.delete(&key).await, Ok(false));
        tokio::time::sleep(A_MOMENT).await;
        assert_eq!(taken_and_greeted(), (3, 3));
        assert_eq!(
            server.names(),
            ["AUTH", "PING", "AUTH", "DEL", "EVAL", "AUTH", "DEL"]
        );
    }

    /// A server that refuses every connection is reported at once, as the
    /// failure of a command that was never sent: one attempt is made, and
    /// none after a pause. Whoever asks next tries anew, which the wait at
    /// the start does every half second, and a service that runs with its
    /// next operation and with its next ping.
    ///
    /// No server counts an attempt that it refused. What counts them here
    /// is what hands the library an address for each: an attempt that is
    /// made a second time, at once or after a pause, asks for an address a
    /// second time.
    #[tokio::test]
    async fn a_server_that_refuses_every_connection_is_reported_at_once() {
        // Port 0 is the one port that nothing can listen on.
        let url = "redis://the-user:the-password@127.0.0.1:0";
        let store = RedisStore::new(&settings(&[("ST_REDIS_URL", url)]), PATIENCE).unwrap();
        for attempts in 1..=3 {
            let started = Instant::now();
            assert_eq!(
                store.take(&fresh_key(), always).await.err(),
                Some(NOT_REACHED)
            );
            let took = started.elapsed();
            assert!(took < Duration::from_secs(1), "{took:?}");
            assert_eq!(store.failed_attempts.load(Relaxed), attempts);
        }
    }

    /// The addresses that the name `localhost` has, in the order in which a
    /// store takes the addresses of a name, each with a socket of its own:
    /// all on one port, and none of them listening yet. `None` is an
    /// address that this host has not.
    ///
    /// For as long as such a socket does not listen, nothing takes a
    /// connection at its address, and nothing else can come to listen
    /// there: no server of the tests beside this one either, each of which
    /// takes a port that is free.
    async fn on_every_address_of_localhost() -> Vec<Option<TcpSocket>> {
        let mut addresses: Vec<SocketAddr> = tokio::net::lookup_host(("localhost", 0))
            .await
            .unwrap()
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        // A port that one address has free may be taken on another: then
        // another port is tried.
        'ports: for _ in 0..100 {
            let mut port = 0;
            let mut sockets = Vec::new();
            for address in &addresses {
                let mut address = *address;
                address.set_port(port);
                let socket = if address.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                };
                match socket.and_then(|socket| socket.bind(address).map(|()| socket)) {
                    Ok(socket) => {
                        port = socket.local_addr().unwrap().port();
                        sockets.push(Some(socket));
                    }
                    Err(taken) if taken.kind() == io::ErrorKind::AddrInUse => continue 'ports,
                    Err(_) => sockets.push(None),
                }
            }
            return sockets;
        }
        panic!("no port is free on every address of localhost");
    }

    /// A server whose name has more than one address is connected to at
    /// one of them, and has one connection for each that the store makes.
    /// The library, left to look the name up itself, connects to all of the
    /// addresses at once and drops all but one of the connections: the
    /// server then takes a connection that says nothing beside each one
    /// that is greeted.
    ///
    /// The name is `localhost` here, which has the two loopback addresses
    /// on most hosts, and the server listens on each address that it has.
    /// Every ping costs the store its connection, so that it makes five,
    /// one after the other.
    #[tokio::test]
    async fn a_server_whose_name_has_two_addresses_is_connected_to_at_one_of_them() {
        fn loses_connections(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"PING" => Then::SayAndHangUp(b"+PONG\r\n"),
                _ => obliging(command),
            }
        }
        let sockets = on_every_address_of_localhost().await;
        let addresses = sockets.len();
        let listening = sockets.into_iter().flatten();
        let listening = listening.map(|socket| socket.listen(1024).unwrap());
        let server = Scripted::on(listening.collect(), loses_connections);
        let url = format!(
            "redis://the-user:the-password@localhost:{}",
            server.address.port()
        );
        let store = RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), PATIENCE).unwrap();
        // An address of the name that this host has not costs the attempt
        // that takes it, and none after it: see the next test.
        let mut in_vain = 0;
        while store.ping().await == Err(NOT_REACHED) {
            in_vain += 1;
            assert!(in_vain < addresses, "no address of the name was reached");
        }
        for made in 1..=5 {
            tokio::time::sleep(A_MOMENT).await;
            let greeted = server.names().iter().filter(|name| *name == "AUTH").count();
            assert_eq!((server.connections.load(Relaxed), greeted), (made, made));
            // The connection is closed behind the ping that made it. The
            // next operation finds it so, and the ping after that makes the
            // next one, at its first attempt.
            assert_eq!(store.delete(&fresh_key()).await, Err(CUT_OFF));
            assert_eq!(store.ping().await, Ok(()));
        }
    }

    /// An address of the server's name that leads nowhere costs the attempt
    /// that takes it, and the next attempt takes the next address: no
    /// attempt is made at an address that is known to lead nowhere while
    /// another one answers. Once an address has answered, it is the one
    /// that every later attempt takes.
    ///
    /// The name is `localhost` here, which has `127.0.0.1` and on most
    /// hosts `::1`, and a store takes them in that order. The server
    /// listens at the last address of the name that this host has, and at
    /// no other. Each address before it is held by a socket that does not
    /// listen: an attempt there is refused, or it is left without an answer
    /// and given up after its three seconds, which this test then takes.
    #[tokio::test]
    async fn an_address_that_leads_nowhere_costs_one_attempt_and_is_not_taken_again() {
        fn loses_connections(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"PING" => Then::SayAndHangUp(b"+PONG\r\n"),
                _ => obliging(command),
            }
        }
        let mut sockets = on_every_address_of_localhost().await;
        let before_it = sockets.iter().rposition(Option::is_some).unwrap();
        let listener = sockets[before_it].take().unwrap().listen(1024).unwrap();
        let server = Scripted::on(vec![listener], loses_connections);
        let url = format!(
            "redis://the-user:the-password@localhost:{}",
            server.address.port()
        );
        let store = RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), PATIENCE).unwrap();

        // One attempt for each address before the server's, in their turn.
        for _ in 0..before_it {
            assert_eq!(store.ping().await, Err(NOT_REACHED));
        }
        assert_eq!(store.ping().await, Ok(()));
        // Only the attempts that came to nothing have moved the store on
        // to another address.
        assert_eq!(store.failed_attempts.load(Relaxed), before_it);
        for made in 2..=4 {
            assert_eq!(store.delete(&fresh_key()).await, Err(CUT_OFF));
            // At the first attempt: the address is the one that answered.
            assert_eq!(store.ping().await, Ok(()));
            assert_eq!(store.failed_attempts.load(Relaxed), before_it);
            assert_eq!(server.connections.load(Relaxed), made);
        }
    }

    /// An attempt to connect that hangs is given up after three seconds,
    /// whatever time an operation has, and no second attempt follows it:
    /// the next one is that of whoever asks next.
    ///
    /// An attempt that fails is counted by no server, unless the server
    /// took its connection first. So the store is to speak TLS here, to a
    /// server that speaks none: the server takes the connection, the
    /// handshake that the attempt begins with gets no answer, and nothing
    /// of it is a command.
    ///
    /// This test takes those three seconds.
    #[tokio::test]
    async fn an_attempt_to_connect_that_hangs_is_given_up_after_three_seconds_and_not_made_again() {
        // The one provider of the process, as `main` installs it. An error
        // is another test that was first.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let server = Scripted::new(obliging).await;
        let url = format!("rediss://the-user:the-password@{}", server.address);
        let store = RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), PATIENCE).unwrap();
        let started = Instant::now();
        assert_eq!(store.ping().await, Err(NOT_REACHED));
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(3), "{took:?}");
        tokio::time::sleep(A_MOMENT).await;
        assert_eq!(server.connections.load(Relaxed), 1);
        assert_eq!(server.received(), Vec::<Vec<String>>::new());
    }

    /// The three refusals that a new connection or a command can meet. Each
    /// fails every operation for good and ends the monitor, which is what
    /// ends the service.
    #[tokio::test]
    async fn a_server_that_refuses_the_user_ends_the_monitor() {
        fn wrong_password(command: &[Vec<u8>]) -> Then {
            Then::Say(match command[0].as_slice() {
                b"AUTH" => b"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
                _ => b"+PONG\r\n",
            })
        }
        fn no_select(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"SELECT" => Then::Say(
                    b"-NOPERM User the-user has no permissions to run the 'select' command\r\n",
                ),
                _ => obliging(command),
            }
        }
        fn no_login(command: &[Vec<u8>]) -> Then {
            let _ = command;
            Then::Say(b"-NOAUTH Authentication required.\r\n")
        }
        let cases: [(Script, &str, &str); 3] = [
            (wrong_password, "the-user:the-password@", ""),
            (no_select, "the-user:the-password@", "/1"),
            (no_login, "", ""),
        ];
        for (script, login, rest) in cases {
            let server = Scripted::new(script).await;
            let store = server.store(login, rest);
            let log = Log::default();
            let _capturing =
                tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));

            let key = fresh_key();
            assert_eq!(store.take(&key, always).await.err(), Some(REFUSED_FOR_GOOD));
            assert_eq!(store.ping().await, Err(REFUSED_FOR_GOOD));
            // Refused at the greeting: the command itself was never sent.
            assert!(!server.names().contains(&"EVAL".to_owned()));
            // A store that failed says nothing of being down: the service
            // is about to end.
            assert!(store.is_up());
            tokio::time::timeout(PATIENCE, store.monitor())
                .await
                .expect("the monitor of a store that failed for good should return");
            // What the request's operations came to is for the request to
            // log, and the monitor sent no ping of its own.
            assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
        }
    }

    /// A server answers a login with an error for other reasons than that
    /// it refuses the user: here it has no place left for another client,
    /// which a server at `maxclients` says to a new connection before it
    /// closes it. That passes, and it is no fault of the settings. The
    /// operation is told that the store is not available, nothing ends, and
    /// the next one is tried like any other.
    ///
    /// The server of this test says so in answer to the login, which is how
    /// the store gets to read it where the login was on its way in time.
    /// The error has no code of its own, so the store asks the server one
    /// thing more on that connection. Nothing answers on a connection that
    /// is closed, and that is what says that the server has no place.
    #[tokio::test]
    async fn a_login_that_is_answered_with_another_error_than_a_refusal_is_not_for_good() {
        static CROWDED: AtomicBool = AtomicBool::new(true);
        fn crowded(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"AUTH" if CROWDED.load(Relaxed) => Then::SayAndHangUp(NO_PLACE),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(crowded).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        assert_eq!(store.take(&key, always).await.err(), Some(SERVER));
        assert_eq!(store.ping().await, Err(SERVER));
        // Nothing but the login reached the server, once for each of the
        // two.
        assert_eq!(server.names(), ["AUTH", "AUTH"]);
        // The monitor goes on: nothing can be waited for here but the end
        // that must not come.
        let running = tokio::time::timeout(Duration::from_millis(300), store.monitor()).await;
        assert!(running.is_err(), "the monitor has ended");

        CROWDED.store(false, Relaxed);
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert_eq!(store.ping().await, Ok(()));
    }

    /// A server at `maxclients` says that it has no place when it takes
    /// the connection, without waiting for a word, and closes it. Whether
    /// the store gets to read that is a matter of the moment. Where its
    /// first word was on its way, the library hands it what the server
    /// said as the reply to that word. Where it was not, the library drops
    /// what nobody had asked for, and the word then finds the connection
    /// closed. Either is a store that is not available just now, and
    /// neither is a refusal: nothing ends, and the next operation tries
    /// anew.
    ///
    /// The server here does what such a server does, for a store with a
    /// login and for one without, whose first word is a `PING`.
    #[tokio::test]
    async fn a_server_that_turns_a_client_away_as_it_connects_does_not_refuse_it_for_good() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            while let Ok((mut connection, _)) = listener.accept().await {
                // Said, and then closed: the connection is dropped here.
                let _ = connection.write_all(NO_PLACE).await;
            }
        });
        for login in ["the-user:the-password@", ""] {
            let url = format!("redis://{login}{address}");
            let store = RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), PATIENCE).unwrap();
            for _ in 0..20 {
                let turned_away = store.take(&fresh_key(), always).await.err();
                assert!(
                    matches!(turned_away, Some(SERVER | NOT_REACHED)),
                    "{turned_away:?}"
                );
            }
            // The monitor goes on: nothing can be waited for here but the
            // end that must not come.
            let running = tokio::time::timeout(Duration::from_millis(300), store.monitor()).await;
            assert!(running.is_err(), "the monitor has ended");
        }
        serving.abort();
    }

    /// A login that is answered with an error without a code of its own,
    /// by a server that then answers on the same connection: the server is
    /// there and has a place for this client, so it is the login that it
    /// refuses, and it will refuse it a moment later too. That is a
    /// password in the URL for a server that has none, and a database
    /// number that the server does not have. It is also a server that
    /// answers the question by refusing it to this user: a password
    /// without a user name, where nobody may do anything without a name.
    ///
    /// Each is refused for good after the login and one `PING`, with no
    /// command sent. The checks at the start refuse such a server at once,
    /// at their first step, where they would wait for thirty seconds for
    /// one that has no place; and the monitor ends, which ends a service
    /// that runs.
    #[tokio::test]
    async fn an_error_without_a_code_to_a_login_is_for_good_if_the_server_then_answers() {
        fn no_password(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"AUTH" => Then::Say(
                    b"-ERR AUTH <password> called without any password configured for the \
                      default user. Are you sure your configuration is correct?\r\n",
                ),
                _ => obliging(command),
            }
        }
        fn no_such_database(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"SELECT" => Then::Say(b"-ERR DB index is out of range\r\n"),
                _ => obliging(command),
            }
        }
        fn nobody_without_a_name(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"AUTH" => no_password(command),
                _ => Then::Say(b"-NOAUTH Authentication required.\r\n"),
            }
        }
        let cases: [(Script, &str, &str, &[&str]); 3] = [
            (no_password, ":the-password@", "", &["AUTH", "PING"]),
            (
                no_such_database,
                "the-user:the-password@",
                "/99",
                &["AUTH", "SELECT", "PING"],
            ),
            (
                nobody_without_a_name,
                ":the-password@",
                "",
                &["AUTH", "PING"],
            ),
        ];
        for (script, login, rest, sent) in cases {
            let server = Scripted::new(script).await;
            let store = server.store(login, rest);
            assert_eq!(
                store.take(&fresh_key(), always).await.err(),
                Some(REFUSED_FOR_GOOD)
            );
            assert_eq!(server.names(), sent);
            tokio::time::timeout(PATIENCE, store.monitor())
                .await
                .expect("the monitor of a store that failed for good should return");

            let server = Scripted::new(script).await;
            let started = Instant::now();
            let refused = server.store(login, rest).check().await;
            assert_eq!(refused, Err(Unfit::Refused(Refusal::Denied(Step::Connect))));
            assert!(started.elapsed() < START_UP_WAIT / 2);
            assert_eq!(server.names(), sent);
        }
    }

    /// The server is asked that one thing more only behind an error that
    /// has no code of its own. An error that has one is read by it, and
    /// passes: a server that is busy with a script says so to the choice of
    /// a database, and would answer a `PING` a moment later, when the
    /// script is done, as if nothing had been.
    ///
    /// And an answer to the question that is another error, or none that a
    /// `PING` has, is no answer: the first error stands as its code reads.
    #[tokio::test]
    async fn only_an_answer_of_the_server_makes_an_error_to_a_login_one_for_good() {
        fn busy(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"SELECT" => Then::Say(
                    b"-BUSY Valkey is busy running a script. You can only call SCRIPT KILL or \
                      SHUTDOWN NOSAVE.\r\n",
                ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(busy).await;
        let store = server.store("the-user:the-password@", "/3");
        assert_eq!(store.take(&fresh_key(), always).await.err(), Some(SERVER));
        assert_eq!(server.names(), ["AUTH", "SELECT"]);

        fn loading(command: &[Vec<u8>]) -> Then {
            Then::Say(match command[0].as_slice() {
                b"AUTH" => b"-ERR whatever a server has no other word for\r\n",
                _ => b"-LOADING Valkey is loading the dataset in memory\r\n",
            })
        }
        fn no_reply_to_the_question(command: &[Vec<u8>]) -> Then {
            Then::Say(match command[0].as_slice() {
                b"AUTH" => b"-ERR whatever a server has no other word for\r\n",
                _ => b"+OK\r\n",
            })
        }
        let scripts: [Script; 2] = [loading, no_reply_to_the_question];
        for script in scripts {
            let server = Scripted::new(script).await;
            let store = server.store("the-user:the-password@", "");
            assert_eq!(store.take(&fresh_key(), always).await.err(), Some(SERVER));
            assert_eq!(server.names(), ["AUTH", "PING"]);
            // Nothing ends: the monitor goes on, and nothing can be waited
            // for here but the end that must not come.
            let running = tokio::time::timeout(Duration::from_millis(300), store.monitor()).await;
            assert!(running.is_err(), "the monitor has ended");
        }
    }

    /// The monitor's own ping is refused, with no request anywhere: the
    /// monitor says so in the log, because nobody else can, and ends.
    #[tokio::test]
    async fn a_ping_of_the_monitor_that_is_refused_for_good_is_logged_and_ends_the_monitor() {
        fn no_ping(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"PING" => Then::Say(
                    b"-NOPERM User the-user has no permissions to run the 'ping' command\r\n",
                ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(no_ping).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));

        tokio::time::timeout(PATIENCE, store.monitor())
            .await
            .expect("the monitor should return");
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "ping");
        assert_eq!(lines[0]["kind"], "auth");
        // A ping is about no item.
        assert_eq!(lines[0].get("item"), None);
        // Nothing of the server's words is in the line.
        let line = lines[0].to_string();
        assert!(
            !line.contains("the-user") && !line.contains("permissions"),
            "{line}"
        );
    }

    /// The monitor ends when two of its pings in a row were answered with
    /// what is no reply at all, which is what ends the service: whatever
    /// listens there is no server of this kind, and a process that is
    /// started anew says so when it checks. That is so whether it is the
    /// ping that is answered so, or the login of the connection that the
    /// ping needs.
    ///
    /// One ping without a reply is no reason: the next has a new
    /// connection, is answered, and the monitor goes on. Nor are two pings
    /// that failed in any other way: a server that is not there is down,
    /// and the monitor goes on asking for it.
    ///
    /// This test takes the five seconds that lie between two pings.
    #[tokio::test]
    async fn two_pings_in_a_row_that_got_no_reply_at_all_end_the_monitor() {
        // What a proxy says that has no server to pass anything on to.
        const NO_REPLY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\n\r\n";
        fn no_reply_to_a_login(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"AUTH" => Then::Say(NO_REPLY),
                _ => obliging(command),
            }
        }
        fn no_reply_to_a_ping(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"PING" => Then::Say(NO_REPLY),
                _ => obliging(command),
            }
        }
        fn no_reply_to_the_first_ping(command: &[Vec<u8>]) -> Then {
            static PINGS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            match command[0].as_slice() {
                b"PING" if PINGS.fetch_add(1, Relaxed) == 0 => Then::Say(NO_REPLY),
                _ => obliging(command),
            }
        }
        fn hangs_up_on_a_ping(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"PING" => Then::HangUp,
                _ => obliging(command),
            }
        }
        let behind_a_proxy = Scripted::new(no_reply_to_a_login).await;
        let another_service = Scripted::new(no_reply_to_a_ping).await;
        let for_a_moment = Scripted::new(no_reply_to_the_first_ping).await;
        let not_there = Scripted::new(hangs_up_on_a_ping).await;
        let login = "the-user:the-password@";
        let lost_at_the_login = behind_a_proxy.store(login, "");
        let lost_at_the_ping = another_service.store(login, "");
        let found_again = for_a_moment.store(login, "");
        let down = not_there.store(login, "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));

        let started = Instant::now();
        let ended = async {
            tokio::join!(lost_at_the_login.monitor(), lost_at_the_ping.monitor());
        };
        // Nothing can be waited for here but the end that must not come:
        // these two monitors are looked at a moment after their second
        // ping.
        let a_moment_after = PING_INTERVAL + Duration::from_millis(500);
        let (ended, found_again_went_on, down_went_on) = tokio::join!(
            tokio::time::timeout(PATIENCE, ended),
            tokio::time::timeout(a_moment_after, found_again.monitor()),
            tokio::time::timeout(a_moment_after, down.monitor())
        );
        ended.expect("the monitors of the two stores that are lost for good should return");
        assert!(
            found_again_went_on.is_err(),
            "the monitor of a store that works has ended"
        );
        assert!(
            down_went_on.is_err(),
            "the monitor of a store that is down has ended"
        );
        assert!(started.elapsed() >= PING_INTERVAL);
        assert!(!lost_at_the_login.is_up() && !lost_at_the_ping.is_up());
        assert!(found_again.is_up());
        assert!(!down.is_up());

        // The login was sent once for each of the two pings, each on a
        // connection of its own, and nothing after it.
        assert_eq!(behind_a_proxy.names(), ["AUTH", "AUTH"]);
        // Two pings each of the two that are lost, one of the third, and
        // two of the server that hangs up: three stores are down by their
        // second ping, and none of them is up again.
        let lines = log.lines();
        let count = |event: &str| lines.iter().filter(|line| line["event"] == event).count();
        assert_eq!((count("store_down"), count("store_up")), (3, 0));
        let failed = |kind: &str| {
            let of_the_kind = |line: &&serde_json::Value| {
                line["event"] == "store_error" && line["op"] == "ping" && line["kind"] == kind
            };
            lines.iter().filter(of_the_kind).count()
        };
        assert_eq!((failed("protocol"), failed("connection")), (5, 2));
        assert_eq!(count("store_error"), 7);
        // Nothing of what was said in the place of a reply is in the log.
        assert!(
            !log.lines()
                .iter()
                .any(|line| line.to_string().contains("Gateway"))
        );
    }

    /// An operation of a request that succeeds says that the store is up
    /// only if it was answered as soon as a ping has to be. A server that
    /// takes longer than that for every answer would otherwise be down by
    /// every ping and up by every request, by turns, and its readiness
    /// with it.
    ///
    /// This test takes the two and a half seconds that such an answer
    /// takes.
    #[tokio::test]
    async fn a_slow_answer_does_not_say_that_the_store_is_up_and_a_prompt_one_does() {
        fn slow_to_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_millis(2_500), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_delete).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        (0..DOWN_AFTER).for_each(|_| store.health.ping_failed());
        assert!(!store.is_up());

        assert_eq!(store.delete(&key).await, Ok(false));
        assert!(!store.is_up());
        assert!(store.take(&key, always).await.unwrap().is_none());
        assert!(store.is_up());
        assert_eq!(names(&log.lines()), ["store_down", "store_up"]);
    }

    /// The monitor asks the server behind every new connection for its
    /// limit, as the checks at the start did: the server may have been
    /// started anew since, with other settings, or be another one. One
    /// that evicts, or has no limit, is one that the service would not
    /// have started with, and the service does not go on with it either:
    /// the monitor says so and ends, which ends the process, and the
    /// process that is started in its place names the reason.
    ///
    /// This test takes the five seconds that lie between two pings.
    #[tokio::test]
    async fn a_server_that_no_longer_keeps_everything_ends_the_monitor() {
        static CHANGED: AtomicBool = AtomicBool::new(false);
        fn changes(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"INFO" if CHANGED.load(Relaxed) => Then::Say(EVICTS),
                // The connection is lost with the next operation, as it is
                // when a server is started anew.
                b"DEL" => Then::HangUp,
                _ => obliging(command),
            }
        }
        let server = Scripted::new(changes).await;
        let store = Arc::new(server.store("the-user:the-password@", ""));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let monitor = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.monitor().await }
        });
        // The first ping, and the questions behind it, to the last: all
        // is well.
        let asked = || server.names().contains(&"INFO replication".to_owned());
        let give_up = Instant::now() + PATIENCE;
        while !asked() {
            assert!(Instant::now() < give_up, "the server was not asked");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let at_first = [
            "AUTH",
            "PING",
            "INFO memory",
            "INFO server",
            "CONFIG",
            "INFO replication",
        ];
        assert_eq!(server.names(), at_first);
        assert!(!monitor.is_finished());

        CHANGED.store(true, Relaxed);
        assert_eq!(store.delete(&fresh_key()).await, Err(CUT_OFF));
        tokio::time::timeout(PATIENCE, monitor)
            .await
            .expect("the monitor should end")
            .unwrap();
        // The next ping made a connection, and was followed by the
        // question for the limit, and by nothing behind that.
        let then = ["DEL", "AUTH", "PING", "INFO memory"];
        assert_eq!(server.names(), [&at_first[..], &then[..]].concat());
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["level"], "ERROR");
        assert_eq!(lines[0]["op"], "check");
        assert_eq!(lines[0]["kind"], "unfit");
        assert_eq!(lines[0].get("item"), None);
        // The server answered every ping: it was never down.
        assert!(store.is_up());
    }

    /// A question for the limit that gets no answer is no reason to end:
    /// only an answer that says so is. It is asked again with the next
    /// ping, and that one is then answered.
    ///
    /// This test takes the five seconds that lie between two pings.
    #[tokio::test]
    async fn a_question_for_the_limit_that_gets_no_answer_is_asked_again_with_the_next_ping() {
        fn loading_at_first(command: &[Vec<u8>]) -> Then {
            static ASKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            match command[0].as_slice() {
                b"INFO" if ASKED.fetch_add(1, Relaxed) == 0 => {
                    Then::Say(b"-LOADING Valkey is loading the dataset in memory\r\n")
                }
                _ => obliging(command),
            }
        }
        let server = Scripted::new(loading_at_first).await;
        let store = Arc::new(server.store("the-user:the-password@", ""));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let monitor = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.monitor().await }
        });
        // The second ping, and behind it every question, to the last.
        let give_up = Instant::now() + PATIENCE;
        while !server.names().contains(&"INFO replication".to_owned()) {
            assert!(Instant::now() < give_up, "the question was not asked again");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            server.names(),
            [
                "AUTH",
                "PING",
                "INFO memory",
                "PING",
                "INFO memory",
                "INFO server",
                "CONFIG",
                "INFO replication"
            ]
        );
        assert!(!monitor.is_finished());
        assert!(store.is_up());
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "check");
        assert_eq!(lines[0]["kind"], "server");
        monitor.abort();
    }

    /// A ping that was due while the process stood still is not made up for
    /// by pings in a row: one answer says how the server is now.
    ///
    /// The clock of this test is the runtime's, which is stopped: the
    /// server is one that nothing can listen on, so no ping waits for
    /// anything but the clock.
    #[tokio::test(start_paused = true)]
    async fn a_process_that_stood_still_is_not_followed_by_pings_in_a_row() {
        let url = "redis://the-user:the-password@127.0.0.1:0";
        let store =
            Arc::new(RedisStore::new(&settings(&[("ST_REDIS_URL", url)]), PATIENCE).unwrap());
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let pings = || {
            let lines = log.lines();
            let of_a_ping = |line: &&serde_json::Value| line["op"] == "ping";
            lines.iter().filter(of_a_ping).count()
        };
        let monitor = tokio::spawn({
            let store = Arc::clone(&store);
            async move { store.monitor().await }
        });
        // One ping at once, and the next five seconds later.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(pings(), 1);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(pings(), 2);

        // A minute in which nothing ran: twelve pings were due in it.
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(pings(), 3);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(pings(), 4);
        assert!(!monitor.is_finished());
        monitor.abort();
    }

    // ----- an operation that nobody waits for -----

    /// One read of an item, which was its last: what a server says to a
    /// take that it has carried out.
    const THE_LAST_READ: &[u8] = b"*2\r\n$5\r\n\x01blob\r\n:60000\r\n";

    /// Waits until the server has received a command of this name.
    async fn until_sent(server: &Scripted, name: &str) {
        let give_up = Instant::now() + PATIENCE;
        while !server.names().contains(&name.to_owned()) {
            assert!(Instant::now() < give_up, "{name} was not sent");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A put and a take ask, when their turn has come, whether anybody
    /// still waits for what they are about to do. Where nobody does, the
    /// command is not sent: the server has stored nothing and counted no
    /// read. The connection is kept for whoever comes next, and the store
    /// is neither better nor worse for it: such an operation is no answer
    /// of the server, and no failure of it.
    #[tokio::test]
    async fn a_put_or_a_take_that_nobody_waits_for_is_not_sent() {
        fn hands_out_a_last_read(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"EVAL" => Then::Say(THE_LAST_READ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(hands_out_a_last_read).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let blob = Bytes::from_static(b"blob");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        // A store that is down, so that an answer of the server would show.
        (0..DOWN_AFTER).for_each(|_| store.health.ping_failed());
        assert_eq!(names(&log.lines()), ["store_down"]);

        let nobody_waits = || false;
        let abandoned = Some(StoreError::Abandoned);
        assert_eq!(store.take(&key, nobody_waits).await.err(), abandoned);
        let put = store.put(&key, blob.clone(), ONCE, HOUR, nobody_waits);
        assert_eq!(put.await.err(), abandoned);
        // The connection was made and greeted, for the first of the two,
        // and neither command was sent on it.
        assert_eq!(server.names(), ["AUTH"]);
        assert_eq!(store.replies.load(Relaxed), 0);
        // No success, and no failure.
        assert!(!store.is_up());
        assert_eq!(*store.health.failed_pings(), DOWN_AFTER);
        assert!(!*store.failed_for_good.borrow());
        assert_eq!(names(&log.lines()), ["store_down"]);

        // The same two for somebody who waits are sent, on the connection
        // that the others have left as it was.
        let somebody_waits = || true;
        let taken = store.take(&key, somebody_waits).await.unwrap().unwrap();
        assert_eq!(taken.blob, &b"blob"[..]);
        assert!(store.is_up());
        let put = store.put(&key, blob, ONCE, HOUR, somebody_waits);
        assert_eq!(put.await, Ok(()));
        assert_eq!(server.names(), ["AUTH", "EVAL", "SET"]);
        assert_eq!(server.connections.load(Relaxed), 1);
    }

    /// The store asks once, and at the last moment: when the operation has
    /// its turn and a connection that has answered its greeting, with
    /// nothing left to do but to send the command. Asked any earlier, a
    /// requester that left while the operation waited would go unnoticed.
    ///
    /// Here the server takes half a second for a login, and a second for a
    /// delete, which it then answers with what is no reply to one. A take
    /// waits behind such a delete for its turn, and then for a connection
    /// of its own, because the one that answered so is given up.
    #[tokio::test]
    async fn the_store_asks_once_whether_anybody_waits_when_the_command_is_about_to_be_sent() {
        fn slow(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"AUTH" => Then::After(Duration::from_millis(500), b"+OK\r\n"),
                b"DEL" => Then::After(Duration::from_secs(1), b"+no reply to a delete\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        // What the server had been sent each time that the store asked.
        let asked = Mutex::new(Vec::new());
        let awaited = || {
            asked.lock().unwrap().push(server.names());
            true
        };
        // In the order in which they are written here: the delete has the
        // first turn. It is answered with what is no reply to a delete, so
        // its connection is given up, and the take makes its own.
        let (deleted, taken) = tokio::join!(store.delete(&key), store.take(&key, awaited));
        assert_eq!(deleted, Err(PROTOCOL));
        assert!(matches!(taken, Ok(None)));
        // Once, behind the login of the take's own connection, and before
        // its command.
        assert_eq!(*asked.lock().unwrap(), [["AUTH", "DEL", "AUTH"]]);
        assert_eq!(server.names(), ["AUTH", "DEL", "AUTH", "EVAL"]);
    }

    /// A take whose requester leaves while it waits for its turn is not
    /// sent when its turn comes: sent, it would use the read up for nobody,
    /// and whoever asked a second time, behind it, would find nothing.
    ///
    /// Here the server takes a second for a delete, and the requester of
    /// the take behind it leaves meanwhile.
    #[tokio::test]
    async fn a_take_whose_requester_leaves_while_it_waits_for_its_turn_is_not_sent() {
        fn slow_to_delete(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"DEL" => Then::After(Duration::from_secs(1), b":0\r\n"),
                b"EVAL" => Then::Say(THE_LAST_READ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_delete).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let waits = AtomicBool::new(true);
        let leaving = async {
            until_sent(&server, "DEL").await;
            waits.store(false, Relaxed);
        };
        // In the order in which they are written here: the delete has the
        // first turn, and the take waits for the next.
        let (deleted, taken, ()) = tokio::join!(
            store.delete(&key),
            store.take(&key, || waits.load(Relaxed)),
            leaving
        );
        assert_eq!(deleted, Ok(false));
        assert_eq!(taken.err(), Some(StoreError::Abandoned));
        assert_eq!(server.names(), ["AUTH", "DEL"]);
        // The read is there for whoever asks next, and waits.
        let taken = store.take(&key, always).await.unwrap().unwrap();
        assert_eq!(taken.blob, &b"blob"[..]);
        assert_eq!(server.names(), ["AUTH", "DEL", "EVAL"]);
    }

    /// Once the command has been handed to the connection, nobody is asked
    /// any more: the operation goes to its end, whoever is left to hear of
    /// it, and its caller is handed what it did. A take that the server
    /// has been sent may have used a read up, and that is not to be taken
    /// for a take that was never sent.
    ///
    /// Here the server takes half a second to hand an item out, and the
    /// requester leaves as soon as the take is on its way.
    #[tokio::test]
    async fn a_take_whose_requester_leaves_when_its_command_is_sent_goes_to_its_end() {
        fn slow_to_take(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"EVAL" => Then::After(Duration::from_millis(500), THE_LAST_READ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow_to_take).await;
        let store = server.store("the-user:the-password@", "");
        let key = fresh_key();
        let asked = AtomicUsize::new(0);
        let waits = AtomicBool::new(true);
        let awaited = || {
            asked.fetch_add(1, Relaxed);
            waits.load(Relaxed)
        };
        let leaving = async {
            until_sent(&server, "EVAL").await;
            waits.store(false, Relaxed);
        };
        let (taken, ()) = tokio::join!(store.take(&key, awaited), leaving);
        let taken = taken.unwrap().unwrap();
        assert_eq!(taken.blob, &b"blob"[..]);
        assert_eq!(taken.remaining, None);
        assert_eq!(asked.load(Relaxed), 1);
        assert_eq!(server.names(), ["AUTH", "EVAL"]);
    }

    /// "Not sent" is said of no command that the server was sent, however
    /// the moment at which a requester leaves falls: an operation that ends
    /// as abandoned has used nothing, and whoever asks again must find the
    /// item there.
    ///
    /// Sixty takes of an item each wait for their turn, on four threads.
    /// The requester of each leaves when the take before it has ended,
    /// which is the moment at which its own turn comes: for some the store
    /// asks first, and for some the requester has just gone. Whichever it
    /// was, the server is then asked whether it was sent the take.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_take_that_the_server_was_sent_is_said_to_have_been_abandoned() {
        const TAKES: usize = 60;
        fn hands_out_a_last_read(command: &[Vec<u8>]) -> Then {
            match command[0].as_slice() {
                b"EVAL" => Then::Say(THE_LAST_READ),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(hands_out_a_last_read).await;
        let store = Arc::new(server.store("the-user:the-password@", ""));
        let keys: Vec<StoreKey> = (0..TAKES).map(|_| fresh_key()).collect();
        let waits: Arc<Vec<AtomicBool>> =
            Arc::new((0..TAKES).map(|_| AtomicBool::new(true)).collect());
        store.ping().await.unwrap();

        let takes: Vec<JoinHandle<_>> = (0..TAKES)
            .map(|take| {
                let (store, waits, key) = (Arc::clone(&store), Arc::clone(&waits), keys[take]);
                tokio::spawn(async move {
                    let taken = store.take(&key, || waits[take].load(Relaxed)).await;
                    if let Some(of_the_next) = waits.get(take + 1) {
                        of_the_next.store(false, Relaxed);
                    }
                    taken.map(|taken| taken.is_some())
                })
            })
            .collect();
        let mut outcomes = Vec::new();
        for take in takes {
            outcomes.push(take.await.unwrap());
        }
        // Behind everything that was handed to the connection: when this
        // is answered, the server has had all of it.
        store.ping().await.unwrap();

        let received = server.received();
        let sent = |key: &StoreKey| {
            let takes_of_it =
                |command: &&Vec<String>| command[0] == "EVAL" && command[3] == name(key);
            received.iter().filter(takes_of_it).count()
        };
        for (key, outcome) in keys.iter().zip(outcomes) {
            match outcome {
                Err(StoreError::Abandoned) => assert_eq!(sent(key), 0),
                Ok(true) => assert_eq!(sent(key), 1),
                other => panic!("neither sent nor abandoned: {other:?}"),
            }
        }
    }

    // ----- the checks at start-up -----

    #[test]
    fn the_reply_to_info_memory_is_read_for_the_limit_and_for_what_happens_at_it() {
        let info = |lines: &str| {
            let wire = format!("${}\r\n{lines}\r\n", lines.len());
            limit(reply(wire.as_bytes()))
        };
        let found = |maxmemory, keeps_everything| {
            Ok(Limit {
                maxmemory,
                keeps_everything,
            })
        };
        // As a server writes it, with the lines that look like the two.
        let whole = "# Memory\r\nused_memory:1000000\r\nused_memory_human:976.56K\r\n\
                     maxmemory:268435456\r\nmaxmemory_human:256.00M\r\n\
                     maxmemory_policy:noeviction\r\nmem_fragmentation_ratio:1.20\r\n";
        assert_eq!(info(whole), found(Some(268_435_456), Some(true)));
        assert_eq!(
            info("maxmemory:0\r\nmaxmemory_policy:noeviction\r\n"),
            found(Some(0), Some(true))
        );
        for evicting in [
            "allkeys-lru",
            "allkeys-lfu",
            "allkeys-random",
            "volatile-lru",
            "volatile-lfu",
            "volatile-random",
            "volatile-ttl",
            "NOEVICTION",
            "noeviction-not",
            "",
        ] {
            let lines = format!("maxmemory:1\r\nmaxmemory_policy:{evicting}\r\n");
            assert_eq!(info(&lines), found(Some(1), Some(false)), "{evicting}");
        }
        // Lines that end as Unix ends them are read as well.
        assert_eq!(
            info("maxmemory_policy:noeviction\nmaxmemory:5\n"),
            found(Some(5), Some(true))
        );
        // What the reply does not name, or names in no form that is known,
        // is not known: no limit is made up, and none is taken on trust.
        assert_eq!(info("# Memory\r\nused_memory:1\r\n"), found(None, None));
        assert_eq!(info(""), found(None, None));
        assert_eq!(
            info("maxmemory_human:256.00M\r\nmaxmemory_policy:noeviction\r\n"),
            found(None, Some(true))
        );
        for no_number in [
            "",
            "256mb",
            "-1",
            "+5",
            "1.5",
            "0x10",
            "99999999999999999999",
        ] {
            let lines = format!("maxmemory:{no_number}\r\nmaxmemory_policy:noeviction\r\n");
            assert_eq!(info(&lines), found(None, Some(true)), "{no_number:?}");
        }

        // Another reply than text is no answer, and an error reply is told
        // apart by its code like everywhere else.
        for other in [&b"+OK\r\n"[..], b":0\r\n", b"*0\r\n", b"$-1\r\n"] {
            assert_eq!(limit(reply(other)), Err(PROTOCOL), "{other:?}");
        }
        assert_eq!(limit(reply(b"-NOPERM no\r\n")), Err(REFUSED_FOR_GOOD));
        assert_eq!(limit(reply(b"-LOADING no\r\n")), Err(SERVER));
    }

    /// The settings as `CONFIG GET` hands them out: names and values by
    /// turns.
    fn settings_reply(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut wire = format!("*{}\r\n", pairs.len() * 2);
        for (name, value) in pairs {
            for text in [name, value] {
                wire.push_str(&format!("${}\r\n{text}\r\n", text.len()));
            }
        }
        wire.into_bytes()
    }

    /// The six settings as a server has them that is set up as the
    /// reference stack sets its own up, but for `changed`.
    fn settings_but_for(
        changed: &[(&'static str, &'static str)],
    ) -> Vec<(&'static str, &'static str)> {
        let mut settings = WRITES_NOTHING.to_vec();
        for (name, value) in changed {
            let setting = settings.iter_mut().find(|(known, _)| known == name);
            setting.expect("one of the six settings").1 = value;
        }
        settings
    }

    #[test]
    fn the_reply_to_config_get_says_whether_a_restart_could_bring_a_secret_back() {
        use Persistence::{CanRestore, Sound, Unknown};
        let told = |changed: &[(&'static str, &'static str)]| {
            let mut pairs = settings_but_for(changed);
            // In the order that a server has them, which is not the order
            // they were asked for in.
            pairs.reverse();
            persistence(reply(&settings_reply(&pairs)))
        };
        let log = ("appendonly", "yes");
        let synced = ("appendfsync", "always");
        let cases: [(&[(&str, &str)], Persistence); 22] = [
            // Nothing is written to disk.
            (&[], Sound),
            (&[synced], Sound),
            (&[("appendfsync", "no")], Sound),
            // A log that is synced before the server answers.
            (&[log, synced], Sound),
            // A log that is synced later than that, or by nobody.
            (&[log], CanRestore),
            (&[log, ("appendfsync", "no")], CanRestore),
            // A log that is synced with every command, but for the time in
            // which it is rewritten. Without a log, that says nothing.
            (
                &[log, synced, ("no-appendfsync-on-rewrite", "yes")],
                CanRestore,
            ),
            (&[("no-appendfsync-on-rewrite", "yes")], Sound),
            // Snapshots, whatever else there is.
            (&[("save", "3600 1 300 100 60 10000")], CanRestore),
            (&[("save", "900 1"), log, synced], CanRestore),
            // A snapshot when the server is told to stop, by either signal,
            // and whatever stands beside the word that says so.
            (&[("shutdown-on-sigterm", "save")], CanRestore),
            (&[("shutdown-on-sigint", "save")], CanRestore),
            (&[("shutdown-on-sigterm", "save now")], CanRestore),
            (&[("shutdown-on-sigint", "force save")], CanRestore),
            (&[log, synced, ("shutdown-on-sigterm", "save")], CanRestore),
            // The words that say no such thing: the one that says the
            // opposite, though the word is in it, and those that are about
            // something else, one of a later server among them.
            (&[("shutdown-on-sigterm", "nosave")], Sound),
            (&[("shutdown-on-sigint", "nosave now force")], Sound),
            (
                &[
                    ("shutdown-on-sigterm", "now"),
                    ("shutdown-on-sigint", "force"),
                ],
                Sound,
            ),
            (&[("shutdown-on-sigterm", "safe failover")], Sound),
            (&[("shutdown-on-sigint", "")], Sound),
            // Values that nobody has heard of count as the worse case.
            (&[("appendonly", "maybe")], CanRestore),
            (
                &[log, synced, ("no-appendfsync-on-rewrite", "NO")],
                CanRestore,
            ),
        ];
        for (changed, expected) in cases {
            assert_eq!(told(changed), Ok(expected), "{changed:?}");
        }
        assert_eq!(
            told(&[("appendonly", "YES"), ("appendfsync", "ALWAYS")]),
            Ok(CanRestore)
        );

        // A setting that the reply does not name is not known, whichever of
        // the six it is, and neither is one that it names in another shape.
        for missing in 0..WRITES_NOTHING.len() {
            let mut pairs = WRITES_NOTHING.to_vec();
            let (name, _) = pairs.remove(missing);
            assert_eq!(
                persistence(reply(&settings_reply(&pairs))),
                Ok(Unknown),
                "{name}"
            );
        }
        // What a server answered that was asked for three of them.
        let three = &WRITES_NOTHING[..3];
        assert_eq!(persistence(reply(&settings_reply(three))), Ok(Unknown));
        assert_eq!(persistence(reply(b"*0\r\n")), Ok(Unknown));
        let mut odd = b"*12\r\n$4\r\nsave\r\n:0\r\n".to_vec();
        let others = settings_reply(&WRITES_NOTHING[1..]);
        odd.extend_from_slice(others.strip_prefix(b"*10\r\n").unwrap());
        assert_eq!(persistence(reply(&odd)), Ok(Unknown));
        // Every error reply is no answer and nothing worse: the ACL's
        // refusal, which fails any other command for good, among them.
        for refused in [
            &b"-NOPERM User the-user has no permissions to run the 'config|get' command\r\n"[..],
            b"-ERR unknown command 'CONFIG'\r\n",
            b"-LOADING no\r\n",
        ] {
            assert_eq!(persistence(reply(refused)), Ok(Unknown), "{refused:?}");
        }
        for other in [&b"+OK\r\n"[..], b":0\r\n", b"$4\r\nsave\r\n", b"$-1\r\n"] {
            assert_eq!(persistence(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    /// The question for those settings, word for word as it goes to the
    /// server: one command for all six.
    #[test]
    fn the_settings_of_a_servers_persistence_are_asked_for_in_one_command() {
        let asked = [
            "CONFIG",
            "GET",
            "save",
            "appendonly",
            "appendfsync",
            "no-appendfsync-on-rewrite",
            "shutdown-on-sigterm",
            "shutdown-on-sigint",
        ];
        let mut wire = format!("*{}\r\n", asked.len()).into_bytes();
        for word in asked {
            wire.extend_from_slice(format!("${}\r\n{word}\r\n", word.len()).as_bytes());
        }
        assert_eq!(config_get().get_packed_command(), wire);
    }

    /// A server says of itself who it is in one line of many, and names
    /// nobody where it has no such line. An error reply names nobody
    /// either, and is no failure: not the refusal of the ACL, which fails
    /// any command of a request for good.
    #[test]
    fn the_reply_to_info_server_is_read_for_the_run_id_and_for_nothing_else() {
        let info = |lines: &str| {
            let wire = format!("${}\r\n{lines}\r\n", lines.len());
            run_id(reply(wire.as_bytes()))
        };
        let named = |id: &str| Ok(Some(id.as_bytes().to_vec()));
        assert_eq!(run_id(reply(&info_server(FIRST_RUN))), named(FIRST_RUN));
        assert_eq!(run_id(reply(&info_server(SECOND_RUN))), named(SECOND_RUN));
        // Lines that end as Unix ends them are read as well.
        assert_eq!(info("tcp_port:6379\nrun_id:abc\n"), named("abc"));
        for nobody in [
            "# Server\r\nredis_version:7.2.4\r\ntcp_port:6379\r\n",
            "run_id:\r\n",
            "run_id: \r\n",
            "run_id_human:another\r\nmaster_run_id:abc\r\n",
            "",
        ] {
            assert_eq!(info(nobody), Ok(None), "{nobody:?}");
        }
        for refused in [
            &b"-NOPERM User the-user has no permissions to run the 'info' command\r\n"[..],
            b"-LOADING no\r\n",
            b"-ERR unknown section\r\n",
        ] {
            assert_eq!(run_id(reply(refused)), Ok(None), "{refused:?}");
        }
        for other in [&b"+OK\r\n"[..], b":0\r\n", b"*0\r\n", b"$-1\r\n"] {
            assert_eq!(run_id(reply(other)), Err(PROTOCOL), "{other:?}");
        }
    }

    /// What is remembered for the first time has changed nothing, and from
    /// then on only what is another thing than the one before it has.
    #[test]
    fn only_what_is_another_thing_than_the_one_remembered_is_new() {
        let mut remembered = None;
        assert!(!renewed(&mut remembered, "first"));
        assert_eq!(remembered, Some("first"));
        assert!(!renewed(&mut remembered, "first"));
        assert!(renewed(&mut remembered, "second"));
        assert_eq!(remembered, Some("second"));
        assert!(!renewed(&mut remembered, "second"));
        assert!(renewed(&mut remembered, "first"));
    }

    /// A refusal ends the start as an error of the settings. Whatever else
    /// fails is a failure, and names its step and its kind.
    #[test]
    fn a_failure_of_a_check_is_a_refusal_only_where_the_server_refuses_this_user() {
        use StoreErrorKind::{Auth, Connection, Internal, Protocol, Server, Timeout};
        let steps = [
            Step::Connect,
            Step::Limit,
            Step::Put,
            Step::Take,
            Step::Delete,
        ];
        for step in steps {
            assert_eq!(
                unfit(step, StoreError::Fatal(Auth)),
                Unfit::Refused(Refusal::Denied(step))
            );
            for kind in [Timeout, Connection, Server, Protocol, Internal] {
                let failed = Unfit::Failed(Failure::At(step, kind));
                assert_eq!(unfit(step, StoreError::Unavailable(kind)), failed);
            }
            // What the library gave up for another reason than a refusal
            // is nothing that the settings are known to be at fault for.
            assert_eq!(
                unfit(step, StoreError::Fatal(Internal)),
                Unfit::Failed(Failure::At(step, Internal))
            );
            for no_answer in [StoreError::Full, StoreError::Conflict] {
                assert_eq!(unfit(step, no_answer), Unfit::Failed(Failure::Wrong(step)));
            }
        }
        let names = steps.map(Step::name);
        assert_eq!(
            names,
            [
                "connect",
                "INFO memory",
                "probe put",
                "probe take",
                "probe delete"
            ]
        );
    }

    /// How a server of the checks' own is set up: what it says of itself,
    /// and what it refuses.
    #[derive(Clone, Copy)]
    struct Setup {
        maxmemory: &'static str,
        policy: &'static str,
        save: &'static str,
        appendonly: &'static str,
        appendfsync: &'static str,
        /// Its `no-appendfsync-on-rewrite`.
        rewrite: &'static str,
        /// Its `shutdown-on-sigterm` and its `shutdown-on-sigint`.
        on_sigterm: &'static str,
        on_sigint: &'static str,
        /// The commands that its ACL refuses the user.
        refused: &'static [&'static str],
        /// The commands that it takes and does not answer. An `INFO` is
        /// named here with the part that it asks for: `INFO replication`.
        unanswered: &'static [&'static str],
        /// Whether it is out of memory.
        full: bool,
        /// How many `PING`s it answers by saying that it is loading.
        loading: usize,
        /// Whether it says that it has stored what it has not.
        forgets: bool,
        /// Whether its scripts fail.
        broken_scripts: bool,
        /// Whether it says that nothing was there to delete, and deletes
        /// nothing.
        deletes_nothing: bool,
        /// What it says that it is, and how many replicas it says it has.
        role: &'static str,
        replicas: &'static str,
        /// How many logins it answers by saying that it has no place left
        /// for another client, and by closing the connection.
        crowded: usize,
        /// The run id that it says is its own. None at all is a server
        /// that names none.
        run_id: &'static str,
    }

    /// As the reference stack sets its server up.
    const REFERENCE: Setup = Setup {
        maxmemory: "268435456",
        policy: "noeviction",
        save: "",
        appendonly: "no",
        appendfsync: "everysec",
        rewrite: "no",
        on_sigterm: "default",
        on_sigint: "default",
        refused: &[],
        unanswered: &[],
        full: false,
        loading: 0,
        forgets: false,
        broken_scripts: false,
        deletes_nothing: false,
        role: "master",
        replicas: "0",
        crowded: 0,
        run_id: FIRST_RUN,
    };

    const PASSWORD: &str = "the-password";

    /// How such a server is set up at the moment, what it holds, and what
    /// it was sent.
    struct Held {
        setup: Setup,
        /// How often it has lost every connection that it had: a
        /// connection that it took before the last of those times is one
        /// that it has no more.
        losses: usize,
        /// The values by their keys, each a counter and a blob.
        items: std::collections::HashMap<Vec<u8>, Vec<u8>>,
        commands: Vec<Vec<String>>,
        pings: usize,
        logins: usize,
    }

    /// A server that does what a server does as far as the checks go: it
    /// keeps what it is told to store, hands it out as the take script
    /// does, and answers for its settings as it is set up.
    struct Server {
        address: SocketAddr,
        held: Arc<Mutex<Held>>,
        serving: JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.serving.abort();
        }
    }

    fn bulk(bytes: &[u8]) -> Vec<u8> {
        let mut wire = format!("${}\r\n", bytes.len()).into_bytes();
        wire.extend_from_slice(bytes);
        wire.extend_from_slice(b"\r\n");
        wire
    }

    impl Server {
        async fn new(setup: Setup) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let held = Arc::new(Mutex::new(Held {
                setup,
                losses: 0,
                items: std::collections::HashMap::new(),
                commands: Vec::new(),
                pings: 0,
                logins: 0,
            }));
            let serving = tokio::spawn({
                let held = Arc::clone(&held);
                async move {
                    while let Ok((mut connection, _)) = listener.accept().await {
                        let held = Arc::clone(&held);
                        let taken_after = held.lock().unwrap().losses;
                        tokio::spawn(async move {
                            let mut unread = Vec::new();
                            let mut chunk = vec![0; 64 * 1024];
                            loop {
                                while let Some((command, len)) = Scripted::command(&unread) {
                                    unread.drain(..len);
                                    let answer = {
                                        let mut held = held.lock().unwrap();
                                        // What is sent on a connection
                                        // that the server has no more
                                        // finds it closed.
                                        if held.losses != taken_after {
                                            return;
                                        }
                                        Self::answer(&mut held, &command)
                                    };
                                    // A client that there is no place for
                                    // is told so, and then hung up on.
                                    let hang_up = answer == NO_PLACE;
                                    if connection.write_all(&answer).await.is_err() || hang_up {
                                        return;
                                    }
                                }
                                match connection.read(&mut chunk).await {
                                    Ok(len @ 1..) => unread.extend_from_slice(&chunk[..len]),
                                    _ => return,
                                }
                            }
                        });
                    }
                }
            });
            Self {
                address,
                held,
                serving,
            }
        }

        /// Starts the server anew, set up as `setup`: it holds nothing any
        /// more, and has none of the connections that it had.
        fn restart(&self, setup: Setup) {
            let mut held = self.held.lock().unwrap();
            held.setup = setup;
            held.losses += 1;
            held.items.clear();
        }

        /// Loses every connection that the server has, as a network does
        /// that fails for a moment. The server is as it was.
        fn lose_its_connections(&self) {
            self.held.lock().unwrap().losses += 1;
        }

        /// Sets the server up as `setup` while it runs, as its
        /// administrator can: its connections stay, and so does what it
        /// holds.
        fn set_up(&self, setup: Setup) {
            self.held.lock().unwrap().setup = setup;
        }

        fn answer(held: &mut Held, command: &[Vec<u8>]) -> Vec<u8> {
            let setup = held.setup;
            let words: Vec<String> = command
                .iter()
                .map(|word| String::from_utf8_lossy(word).into_owned())
                .collect();
            let name = words[0].to_ascii_uppercase();
            let asked = match name.as_str() {
                "INFO" => words.join(" "),
                _ => name.clone(),
            };
            held.commands.push(words);
            if setup.unanswered.contains(&asked.as_str()) {
                return Vec::new();
            }
            if setup.refused.contains(&name.as_str()) {
                let name = name.to_ascii_lowercase();
                let refusal = format!(
                    "-NOPERM User the-user has no permissions to run the '{name}' command\r\n"
                );
                return refusal.into_bytes();
            }
            if name == "AUTH" {
                held.logins += 1;
            }
            match name.as_str() {
                // What a server at `maxclients` says to a new connection,
                // here in answer to its first command.
                "AUTH" if held.logins <= setup.crowded => NO_PLACE.to_vec(),
                "AUTH" if command.last().unwrap() == PASSWORD.as_bytes() => b"+OK\r\n".to_vec(),
                "AUTH" => {
                    b"-WRONGPASS invalid username-password pair or user is disabled.\r\n".to_vec()
                }
                "PING" => {
                    held.pings += 1;
                    if held.pings <= setup.loading {
                        b"-LOADING Valkey is loading the dataset in memory\r\n".to_vec()
                    } else {
                        b"+PONG\r\n".to_vec()
                    }
                }
                "INFO" if command[1] == b"replication" => bulk(
                    format!(
                        "# Replication\r\nrole:{}\r\nconnected_slaves:{}\r\n\
                         master_failover_state:no-failover\r\n",
                        setup.role, setup.replicas
                    )
                    .as_bytes(),
                ),
                "INFO" if command[1] == b"server" && setup.run_id.is_empty() => {
                    bulk(b"# Server\r\nredis_version:7.2.4\r\ntcp_port:6379\r\n")
                }
                "INFO" if command[1] == b"server" => info_server(setup.run_id),
                "INFO" => bulk(
                    format!(
                        "# Memory\r\nused_memory:1000000\r\nmaxmemory:{}\r\n\
                         maxmemory_human:256.00M\r\nmaxmemory_policy:{}\r\n",
                        setup.maxmemory, setup.policy
                    )
                    .as_bytes(),
                ),
                // Each setting that it is asked for by name, in the order
                // of their names, which is not the order of the question.
                "CONFIG" => {
                    let mut settings = vec![
                        ("save", setup.save),
                        ("appendonly", setup.appendonly),
                        ("appendfsync", setup.appendfsync),
                        ("no-appendfsync-on-rewrite", setup.rewrite),
                        ("shutdown-on-sigterm", setup.on_sigterm),
                        ("shutdown-on-sigint", setup.on_sigint),
                    ];
                    settings.retain(|(name, _)| command[2..].contains(&name.as_bytes().to_vec()));
                    settings.sort_unstable();
                    settings_reply(&settings)
                }
                "SET" if setup.full => {
                    b"-OOM command not allowed when used memory > 'maxmemory'.\r\n".to_vec()
                }
                "SET" if held.items.contains_key(&command[1]) => b"$-1\r\n".to_vec(),
                "SET" => {
                    if !setup.forgets {
                        held.items.insert(command[1].clone(), command[2].clone());
                    }
                    b"+OK\r\n".to_vec()
                }
                "EVAL" if setup.broken_scripts => b"-ERR Error running script\r\n".to_vec(),
                // What the script says when the ACL allows it too little.
                "EVAL"
                    if ["GET", "PTTL", "SETRANGE", "DEL"]
                        .iter()
                        .any(|inner| setup.refused.contains(inner)) =>
                {
                    b"-NOPERM the ACL does not allow the take script its commands\r\n".to_vec()
                }
                "EVAL" => {
                    let key = &command[3];
                    let Some(value) = held.items.get_mut(key) else {
                        return b"$-1\r\n".to_vec();
                    };
                    let mut answer = b"*2\r\n".to_vec();
                    answer.extend_from_slice(&bulk(value));
                    answer.extend_from_slice(b":299990\r\n");
                    match value[0] {
                        1 => drop(held.items.remove(key)),
                        255 => {}
                        _ => value[0] -= 1,
                    }
                    answer
                }
                "DEL" if setup.deletes_nothing => b":0\r\n".to_vec(),
                "DEL" => match held.items.remove(&command[1]) {
                    Some(_) => b":1\r\n".to_vec(),
                    None => b":0\r\n".to_vec(),
                },
                _ => b"-ERR unknown command\r\n".to_vec(),
            }
        }

        /// The store of a service whose settings name this server, as the
        /// user whose password is `password`.
        fn store(&self, password: &str) -> RedisStore {
            let url = format!("redis://the-user:{password}@{}", self.address);
            RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), PATIENCE).unwrap()
        }

        /// What the checks make of this server.
        async fn checked(&self) -> Result<Vec<StoreWarning>, Unfit> {
            self.store(PASSWORD).check().await
        }

        /// The names of the commands that have arrived. An `INFO` is named
        /// with the part of what a server says of itself that it asks for.
        fn commands(&self) -> Vec<String> {
            let held = self.held.lock().unwrap();
            let name = |command: &Vec<String>| match command[0].as_str() {
                "INFO" => command.join(" "),
                _ => command[0].clone(),
            };
            held.commands.iter().map(name).collect()
        }
    }

    /// The checks, command for command, on a server that is set up as the
    /// reference stack sets its own up: the login, the `PING`, the question
    /// for the limit, the probe with every path of the take script, and
    /// the questions for the persistence and for replicas. Nothing of the
    /// probe is left on the server, and there is nothing to warn of.
    #[tokio::test]
    async fn the_checks_put_a_server_through_every_command_of_the_service() {
        let server = Server::new(REFERENCE).await;
        assert_eq!(server.checked().await, Ok(Vec::new()));

        let held = server.held.lock().unwrap();
        let key = held.commands[3][1].clone();
        assert!(key.starts_with("st1:") && key.len() == 68, "{key}");
        let value = |reads: u8| String::from_utf8([&[reads], PROBE].concat()).unwrap();
        assert_eq!(
            held.commands,
            [
                words(&["AUTH", "the-user", PASSWORD]),
                words(&["PING"]),
                words(&["INFO", "memory"]),
                // Five minutes, and two reads.
                words(&["SET", &key, &value(2), "NX", "PX", "300000"]),
                // One read left, none left, and nothing there.
                words(&["EVAL", TAKE, "1", &key]),
                words(&["EVAL", TAKE, "1", &key]),
                words(&["EVAL", TAKE, "1", &key]),
                words(&["SET", &key, &value(1), "NX", "PX", "300000"]),
                words(&["DEL", &key]),
                words(&[
                    "CONFIG",
                    "GET",
                    "save",
                    "appendonly",
                    "appendfsync",
                    "no-appendfsync-on-rewrite",
                    "shutdown-on-sigterm",
                    "shutdown-on-sigint",
                ]),
                words(&["INFO", "replication"]),
            ]
        );
        assert!(held.items.is_empty());
    }

    /// Each probe has a key of its own, drawn at random: two services that
    /// start at once do not take each other's item.
    #[tokio::test]
    async fn every_probe_has_a_key_of_its_own() {
        let server = Server::new(REFERENCE).await;
        let store = server.store(PASSWORD);
        store.check().await.unwrap();
        store.check().await.unwrap();
        let held = server.held.lock().unwrap();
        let keys: Vec<&String> = held
            .commands
            .iter()
            .filter(|command| command[0] == "SET")
            .map(|command| &command[1])
            .collect();
        assert_eq!(keys.len(), 4);
        assert_eq!(keys[0], keys[1]);
        assert_eq!(keys[2], keys[3]);
        assert_ne!(keys[0], keys[2]);
    }

    /// A server that is still loading its data says so to every `PING`. It
    /// is asked again until it is done, and the service then starts.
    #[tokio::test]
    async fn a_server_that_is_still_loading_its_data_is_waited_for() {
        let server = Server::new(Setup {
            loading: 2,
            ..REFERENCE
        })
        .await;
        let started = Instant::now();
        assert_eq!(server.checked().await, Ok(Vec::new()));
        // Two pauses, one after each `PING` that was turned away.
        assert!(started.elapsed() >= 2 * START_UP_PAUSE);
        let pings = server
            .commands()
            .iter()
            .filter(|name| *name == "PING")
            .count();
        assert_eq!(pings, 3);
    }

    /// A server that is not there is waited for, for thirty seconds and no
    /// longer, and that it was not there is no fault of a setting.
    ///
    /// The clock of this test is the runtime's, which is stopped and moves
    /// only where the checks wait: the thirty seconds take no time here.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_is_not_there_is_waited_for_and_then_given_up() {
        // Port 0 is the one port that nothing can listen on.
        let url = "redis://the-user:the-password@127.0.0.1:0";
        let store = RedisStore::new(&settings(&[("ST_REDIS_URL", url)]), PATIENCE).unwrap();
        let started = Instant::now();
        let given_up = store.check().await;
        assert_eq!(started.elapsed(), START_UP_WAIT);
        assert_eq!(START_UP_WAIT, Duration::from_secs(30));
        assert!(
            matches!(given_up, Err(Unfit::Failed(Failure::Absent(_)))),
            "{given_up:?}"
        );
    }

    /// An attempt to reach the server is a connection and a ping, and each
    /// of the two may take the attempt's limit. That is what a connection
    /// and an answer take, and towards the end of the wait it is half of
    /// what is left: no attempt lasts beyond the wait.
    #[test]
    fn an_attempt_to_reach_the_server_does_not_last_beyond_the_wait_for_it() {
        let millis = Duration::from_millis;
        assert_eq!(attempt_limit(START_UP_WAIT), millis(5_000));
        assert_eq!(attempt_limit(millis(10_000)), millis(5_000));
        assert_eq!(attempt_limit(millis(9_000)), millis(4_500));
        assert_eq!(attempt_limit(millis(500)), millis(250));
        assert_eq!(attempt_limit(Duration::ZERO), Duration::ZERO);
        for left in [1, 499, 9_999, 10_001, 30_000, 3_600_000] {
            let left = millis(left);
            assert!(2 * attempt_limit(left) <= left, "{left:?}");
        }
    }

    /// The reason that the wait for a server ends with is what its latest
    /// attempt found, unless that attempt was one of the last, which have
    /// less time than a connection takes, and ran out of it: then it is
    /// what an attempt found that had its time. Without that, a server
    /// which refuses every connection was reported as one that timed out,
    /// on the systems where a refused connection takes a moment to fail.
    #[test]
    fn an_attempt_that_the_end_of_the_wait_cut_short_does_not_say_why_the_server_is_absent() {
        use StoreErrorKind::{Connection, Server, Timeout};
        let whole = attempt_limit(START_UP_WAIT);
        let short = attempt_limit(Duration::from_millis(300));
        assert_eq!(whole, WHOLE_ATTEMPT);
        assert!(short < whole);

        // The first attempt always says, whatever it found.
        for kind in [Connection, Timeout, Server] {
            assert_eq!(reason_so_far(None, kind, whole), kind);
            assert_eq!(reason_so_far(None, kind, short), kind);
        }
        // A timeout of an attempt that had its time is a server that does
        // not answer, and that is the reason from then on.
        assert_eq!(reason_so_far(Some(Connection), Timeout, whole), Timeout);
        // A timeout of an attempt that was cut short says nothing.
        assert_eq!(reason_so_far(Some(Connection), Timeout, short), Connection);
        assert_eq!(reason_so_far(Some(Server), Timeout, short), Server);
        assert_eq!(reason_so_far(Some(Timeout), Timeout, short), Timeout);
        // Anything else that a short attempt found, it did find.
        assert_eq!(reason_so_far(Some(Timeout), Connection, short), Connection);
        assert_eq!(reason_so_far(Some(Connection), Server, short), Server);
        // An attempt is cut short only where less than two whole attempts
        // are left of the wait.
        assert_eq!(attempt_limit(2 * WHOLE_ATTEMPT), WHOLE_ATTEMPT);
        assert!(attempt_limit(2 * WHOLE_ATTEMPT - Duration::from_millis(1)) < WHOLE_ATTEMPT);
    }

    /// A login that is refused is refused for good, and nothing is waited
    /// for: thirty seconds of asking again would find the same.
    #[tokio::test]
    async fn a_login_that_the_server_refuses_ends_the_checks_at_once() {
        let server = Server::new(REFERENCE).await;
        let started = Instant::now();
        let refused = server.store("another-password").check().await;
        assert_eq!(refused, Err(Unfit::Refused(Refusal::Denied(Step::Connect))));
        assert!(started.elapsed() < START_UP_WAIT / 2);
        // Nothing but the login was sent, and that once.
        assert_eq!(server.commands(), ["AUTH"]);
    }

    /// A server that answers the login with another error than a refusal
    /// is waited for like one that is not there yet: here it has no place
    /// left for another client, twice, and then it has. That is no fault of
    /// the settings, and no reason to tell a supervisor that the service
    /// must not be started again. It closes the connection behind what it
    /// says, so the one thing more that the store asks then gets no answer.
    #[tokio::test]
    async fn a_server_that_has_no_place_for_another_client_is_waited_for() {
        let server = Server::new(Setup {
            crowded: 2,
            ..REFERENCE
        })
        .await;
        let started = Instant::now();
        assert_eq!(server.checked().await, Ok(Vec::new()));
        // Two pauses, one after each login that was turned away.
        assert!(started.elapsed() >= 2 * START_UP_PAUSE);
        assert!(started.elapsed() < START_UP_WAIT / 2);
        assert_eq!(server.commands()[..4], ["AUTH", "AUTH", "AUTH", "PING"]);
    }

    /// Everything that the checks refuse a server for, each with the step
    /// that found it, and each at the first command that shows it: no
    /// command of a later step is sent to a server that failed an earlier
    /// one. The one command that follows a probe which failed is the `DEL`
    /// that removes what the probe had stored.
    #[tokio::test]
    async fn a_server_that_is_not_set_up_for_the_service_is_refused_with_the_step_that_found_it() {
        let denied = |step| Unfit::Refused(Refusal::Denied(step));
        let cases: [(Setup, Unfit, &[&str]); 13] = [
            (
                Setup {
                    refused: &["PING"],
                    ..REFERENCE
                },
                denied(Step::Connect),
                &["AUTH", "PING"],
            ),
            (
                Setup {
                    refused: &["INFO"],
                    ..REFERENCE
                },
                denied(Step::Limit),
                &["PING", "INFO memory"],
            ),
            (
                Setup {
                    maxmemory: "0",
                    ..REFERENCE
                },
                Unfit::Refused(Refusal::NoLimit),
                &["PING", "INFO memory"],
            ),
            (
                Setup {
                    policy: "allkeys-lru",
                    ..REFERENCE
                },
                Unfit::Refused(Refusal::Evicts),
                &["PING", "INFO memory"],
            ),
            (
                Setup {
                    policy: "volatile-ttl",
                    ..REFERENCE
                },
                Unfit::Refused(Refusal::Evicts),
                &["PING", "INFO memory"],
            ),
            // Without a limit nothing is ever evicted, and the service is
            // still told the first of the two that it finds.
            (
                Setup {
                    maxmemory: "0",
                    policy: "allkeys-lru",
                    ..REFERENCE
                },
                Unfit::Refused(Refusal::NoLimit),
                &["PING", "INFO memory"],
            ),
            (
                Setup {
                    maxmemory: "256mb",
                    ..REFERENCE
                },
                Unfit::Refused(Refusal::LimitUnknown),
                &["PING", "INFO memory"],
            ),
            (
                Setup {
                    refused: &["SET"],
                    ..REFERENCE
                },
                denied(Step::Put),
                &["INFO memory", "SET"],
            ),
            (
                Setup {
                    refused: &["EVAL"],
                    ..REFERENCE
                },
                denied(Step::Take),
                &["SET", "EVAL", "DEL"],
            ),
            // The commands of the script: it asks for all of them before
            // it reads, so each is missed by the first take.
            (
                Setup {
                    refused: &["SETRANGE"],
                    ..REFERENCE
                },
                denied(Step::Take),
                &["SET", "EVAL", "DEL"],
            ),
            (
                Setup {
                    refused: &["DEL"],
                    ..REFERENCE
                },
                denied(Step::Take),
                &["SET", "EVAL", "DEL"],
            ),
            (
                Setup {
                    refused: &["GET"],
                    ..REFERENCE
                },
                denied(Step::Take),
                &["SET", "EVAL", "DEL"],
            ),
            (
                Setup {
                    refused: &["PTTL"],
                    ..REFERENCE
                },
                denied(Step::Take),
                &["SET", "EVAL", "DEL"],
            ),
        ];
        for (setup, refused, last) in cases {
            let server = Server::new(setup).await;
            assert_eq!(server.checked().await, Err(refused));
            let commands = server.commands();
            assert!(
                commands.ends_with(&words(last)),
                "{refused:?}: {commands:?}"
            );
            // What the probe had stored is gone again, wherever the user
            // may remove it.
            let left = server.held.lock().unwrap().items.len();
            let may_not_delete = setup.refused.contains(&"DEL");
            assert_eq!(left, usize::from(may_not_delete), "{refused:?}");
        }
    }

    /// A server that fails a check without refusing anything has failed
    /// it, with the step and the kind: that may pass, and is no error of
    /// the settings. So has one whose answers are not those of a store.
    #[tokio::test]
    async fn a_server_that_fails_the_probe_has_failed_and_is_not_refused() {
        let server = Server::new(Setup {
            broken_scripts: true,
            ..REFERENCE
        })
        .await;
        let failed = Unfit::Failed(Failure::At(Step::Take, StoreErrorKind::Server));
        assert_eq!(server.checked().await, Err(failed));
        // The item that the probe had stored is removed again.
        assert!(server.commands().ends_with(&words(&["SET", "EVAL", "DEL"])));
        assert!(server.held.lock().unwrap().items.is_empty());

        // It says that it has stored the item, and has nothing to hand out.
        let server = Server::new(Setup {
            forgets: true,
            ..REFERENCE
        })
        .await;
        let wrong = Unfit::Failed(Failure::Wrong(Step::Take));
        assert_eq!(server.checked().await, Err(wrong));
        assert!(server.commands().ends_with(&words(&["SET", "EVAL", "DEL"])));

        // It has stored the item, and says that there was none to delete.
        let server = Server::new(Setup {
            deletes_nothing: true,
            ..REFERENCE
        })
        .await;
        let wrong = Unfit::Failed(Failure::Wrong(Step::Delete));
        assert_eq!(server.checked().await, Err(wrong));
        assert!(server.commands().ends_with(&words(&["SET", "DEL", "DEL"])));
    }

    /// What the checks find that the service starts with all the same:
    /// each is a warning, and none of them ends the start.
    #[tokio::test]
    async fn what_an_operator_should_know_of_a_server_is_a_warning_and_no_refusal() {
        use StoreWarning::{Full, PersistenceCanRestore, PersistenceUnknown, Replication};
        let cases: [(Setup, &[StoreWarning]); 17] = [
            (
                Setup {
                    save: "3600 1 300 100 60 10000",
                    ..REFERENCE
                },
                &[PersistenceCanRestore],
            ),
            // A log that is synced with every command is not synced while
            // it is rewritten, where the server is set so.
            (
                Setup {
                    appendonly: "yes",
                    appendfsync: "always",
                    rewrite: "yes",
                    ..REFERENCE
                },
                &[PersistenceCanRestore],
            ),
            // A snapshot when the server is told to stop, by either signal.
            (
                Setup {
                    on_sigterm: "save",
                    ..REFERENCE
                },
                &[PersistenceCanRestore],
            ),
            (
                Setup {
                    appendonly: "yes",
                    appendfsync: "always",
                    on_sigint: "save now",
                    ..REFERENCE
                },
                &[PersistenceCanRestore],
            ),
            // And none where it is set to take none then.
            (
                Setup {
                    on_sigterm: "nosave",
                    on_sigint: "nosave now force",
                    ..REFERENCE
                },
                &[],
            ),
            // A server that names no run id is one to start with like any
            // other: the checks do not ask for it.
            (
                Setup {
                    run_id: "",
                    ..REFERENCE
                },
                &[],
            ),
            (
                Setup {
                    appendonly: "yes",
                    ..REFERENCE
                },
                &[PersistenceCanRestore],
            ),
            (
                Setup {
                    appendonly: "yes",
                    appendfsync: "no",
                    ..REFERENCE
                },
                &[PersistenceCanRestore],
            ),
            // A log that is synced with every command brings nothing back.
            (
                Setup {
                    appendonly: "yes",
                    appendfsync: "always",
                    ..REFERENCE
                },
                &[],
            ),
            (
                Setup {
                    refused: &["CONFIG"],
                    ..REFERENCE
                },
                &[PersistenceUnknown],
            ),
            // A server without room serves every read, and reads are what
            // make room.
            (
                Setup {
                    full: true,
                    ..REFERENCE
                },
                &[Full],
            ),
            (
                Setup {
                    full: true,
                    save: "900 1",
                    ..REFERENCE
                },
                &[Full, PersistenceCanRestore],
            ),
            (
                Setup {
                    full: true,
                    refused: &["CONFIG"],
                    ..REFERENCE
                },
                &[Full, PersistenceUnknown],
            ),
            // A replica can take the server's place before it has been told
            // of a read, whether the server has one or is one.
            (
                Setup {
                    replicas: "1",
                    ..REFERENCE
                },
                &[Replication],
            ),
            (
                Setup {
                    replicas: "2",
                    save: "900 1",
                    ..REFERENCE
                },
                &[PersistenceCanRestore, Replication],
            ),
            (
                Setup {
                    role: "slave",
                    ..REFERENCE
                },
                &[Replication],
            ),
            // A server that does not say counts as one that has one.
            (
                Setup {
                    role: "",
                    full: true,
                    ..REFERENCE
                },
                &[Full, Replication],
            ),
        ];
        for (setup, warnings) in cases {
            let server = Server::new(setup).await;
            assert_eq!(server.checked().await.as_deref(), Ok(warnings));
            // Full or not, every command of the service was tried.
            let commands = server.commands();
            assert_eq!(
                commands[3..],
                [
                    "SET",
                    "EVAL",
                    "EVAL",
                    "EVAL",
                    "SET",
                    "DEL",
                    "CONFIG",
                    "INFO replication"
                ],
                "{warnings:?}"
            );
        }
    }

    #[test]
    fn the_reply_to_info_replication_says_whether_the_server_stands_alone() {
        let info = |lines: &str| {
            let wire = format!("${}\r\n{lines}\r\n", lines.len());
            stands_alone(reply(wire.as_bytes()))
        };
        // As the four servers that are supported write it.
        let whole = "# Replication\r\nrole:master\r\nconnected_slaves:0\r\n\
                     master_failover_state:no-failover\r\nmaster_repl_offset:0\r\n";
        assert_eq!(info(whole), Ok(true));
        assert_eq!(info("connected_slaves:0\nrole:master\n"), Ok(true));
        for not_alone in [
            "role:master\r\nconnected_slaves:1\r\n",
            "role:master\r\nconnected_slaves:12\r\n",
            "role:slave\r\nconnected_slaves:0\r\n",
            "role:slave\r\nmaster_host:10.0.0.5\r\nconnected_slaves:0\r\n",
            "role:replica\r\nconnected_slaves:0\r\n",
            // What does not say counts as a server that does not.
            "role:master\r\n",
            "connected_slaves:0\r\n",
            "role:MASTER\r\nconnected_slaves:0\r\n",
            "role:master\r\nconnected_slaves:00\r\n",
            "role:master\r\nconnected_slaves:\r\n",
            "master_role:master\r\nmy_connected_slaves:0\r\n",
            "# Replication\r\n",
            "",
        ] {
            assert_eq!(info(not_alone), Ok(false), "{not_alone:?}");
        }
        for other in [&b"+OK\r\n"[..], b":0\r\n", b"*0\r\n", b"$-1\r\n"] {
            assert_eq!(stands_alone(reply(other)), Err(PROTOCOL), "{other:?}");
        }
        assert_eq!(
            stands_alone(reply(b"-NOPERM no\r\n")),
            Err(REFUSED_FOR_GOOD)
        );
        assert_eq!(stands_alone(reply(b"-LOADING no\r\n")), Err(SERVER));
    }

    /// The one question of the checks that an ACL may refuse. The refusal
    /// is a warning and nothing else: it does not fail the store for good,
    /// which would end the monitor, and the service with it.
    #[tokio::test]
    async fn a_question_for_the_persistence_that_is_refused_does_not_fail_the_store() {
        let server = Server::new(Setup {
            refused: &["CONFIG"],
            ..REFERENCE
        })
        .await;
        let store = server.store(PASSWORD);
        let warned = store.check().await;
        assert_eq!(warned, Ok(vec![StoreWarning::PersistenceUnknown]));
        assert!(store.is_up());
        // Nothing can be waited for here but the end that must not come.
        let running = tokio::time::timeout(Duration::from_millis(300), store.monitor()).await;
        assert!(running.is_err(), "the monitor has ended");
        store.ping().await.unwrap();
    }

    /// A question of the checks that gets no answer at all is never a
    /// reason not to start, and it is a warning: of settings that are not
    /// known, and of a replica, which a server that does not say that it
    /// stands alone counts as having. What the checks so made of the
    /// server is also what they hand on to the monitor, which holds the
    /// server's next answers against it.
    ///
    /// Here the server answers again when the monitor asks, and has
    /// nothing to warn of: that is no news.
    ///
    /// This test takes the second that its store has for an answer, once
    /// for each of the two questions.
    #[tokio::test]
    async fn a_question_of_the_checks_that_gets_no_answer_is_a_warning_and_no_failure() {
        const LIMIT: Duration = Duration::from_secs(1);
        let cases: [(&'static [&'static str], StoreWarning, Persistence, bool); 2] = [
            (
                &["CONFIG"],
                StoreWarning::PersistenceUnknown,
                Persistence::Unknown,
                true,
            ),
            (
                &["INFO replication"],
                StoreWarning::Replication,
                Persistence::Sound,
                false,
            ),
        ];
        for (unanswered, warning, persistence, alone) in cases {
            let server = Server::new(Setup {
                unanswered,
                ..REFERENCE
            })
            .await;
            let url = format!("redis://the-user:{PASSWORD}@{}", server.address);
            let store = RedisStore::new(&settings(&[("ST_REDIS_URL", &url)]), LIMIT).unwrap();
            let started = Instant::now();
            assert_eq!(store.check().await, Ok(vec![warning]), "{unanswered:?}");
            // The answer was waited for, for as long as the store waits.
            assert!(started.elapsed() >= LIMIT, "{unanswered:?}");
            let handed_on = {
                let told = store.told();
                (told.persistence, told.alone)
            };
            assert_eq!(handed_on, (Some(persistence), Some(alone)));

            server.set_up(REFERENCE);
            let log = Log::default();
            let _capturing =
                tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
            let mut watch = Watch::default();
            assert!(store.ping_and_ask(&mut watch).await.is_continue());
            // Every question of the round was asked, and answered.
            let round = words(&[
                "PING",
                "INFO memory",
                "INFO server",
                "CONFIG",
                "INFO replication",
            ]);
            assert!(server.commands().ends_with(&round), "{unanswered:?}");
            assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
            assert!(store.is_up());
        }
    }

    /// Whether a connection leaves this host is told by the address in the
    /// URL, which is not looked up. Only an address of this host itself
    /// says that it does not, and the name that means this host.
    #[test]
    fn only_a_loopback_address_and_localhost_are_this_host() {
        for here in [
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "localhost",
            "LOCALHOST",
        ] {
            assert!(is_this_host(here), "{here}");
        }
        for elsewhere in [
            "valkey",
            "valkey.internal",
            "localhost.example.com",
            "not-localhost",
            "10.0.0.5",
            "192.168.1.10",
            "169.254.0.1",
            "0.0.0.0",
            "128.0.0.1",
            "::",
            "::2",
            "fe80::1",
            "2001:db8::1",
            "::ffff:10.0.0.5",
            // No address as it is written here, whatever a resolver makes
            // of it.
            "127.1",
            "2130706433",
            "",
        ] {
            assert!(!is_this_host(elsewhere), "{elsewhere}");
        }
    }

    /// A store knows whether what it sends leaves this host unencrypted,
    /// from the URL alone, and the checks say so in a warning.
    ///
    /// No server of a test is on another host, so the two halves are held
    /// apart here: what a URL makes of a store, and what the checks make
    /// of such a store.
    #[tokio::test]
    async fn a_connection_that_leaves_this_host_unencrypted_is_warned_of() {
        let in_the_clear = |url: &str| {
            let made = RedisStore::new(&settings(&[("ST_REDIS_URL", url)]), PATIENCE);
            made.unwrap().in_the_clear
        };
        for (url, leaves_unencrypted) in [
            ("redis://127.0.0.1:6379", false),
            ("redis://the-user:the-password@127.0.0.1:6379/0", false),
            ("redis://[::1]:6379", false),
            ("redis://localhost", false),
            ("redis://valkey:6379", true),
            ("redis://the-user:the-password@valkey.internal:6379", true),
            ("redis://10.0.0.5:6379", true),
            ("redis://[2001:db8::1]:6379", true),
            // TLS, wherever the server is.
            ("rediss://valkey.internal:6380", false),
            ("rediss://10.0.0.5", false),
            ("rediss://127.0.0.1", false),
        ] {
            assert_eq!(in_the_clear(url), leaves_unencrypted, "{url}");
        }

        let server = Server::new(Setup {
            save: "900 1",
            ..REFERENCE
        })
        .await;
        let mut store = server.store(PASSWORD);
        assert!(!store.in_the_clear);
        store.in_the_clear = true;
        // The last of the warnings, behind what the server itself gave
        // reason for.
        assert_eq!(
            store.check().await,
            Ok(vec![
                StoreWarning::PersistenceCanRestore,
                StoreWarning::Plaintext
            ])
        );
    }

    /// The store that the settings ask for, as the service gets it: a
    /// memory store that says what it is, a server that has passed its
    /// checks, or the reason why there is none.
    #[tokio::test]
    async fn the_store_of_the_settings_is_opened_with_its_checks_and_its_warnings() {
        use super::super::Store;

        let config = Config::load(None, [("ST_MEMORY_MAX_BYTES", "20971520")]).unwrap();
        let (store, warnings) = Store::open(&config).await.ok().unwrap();
        assert!(matches!(store, Store::Memory(_)));
        assert_eq!(warnings, [StoreWarning::LostOnRestart]);
        assert_eq!(store.items_lost_at_shutdown(), Some(0));

        let opened = async |setup: Setup| {
            let server = Server::new(setup).await;
            let url = format!("redis://the-user:{PASSWORD}@{}", server.address);
            let config = Config::load(None, [("ST_REDIS_URL", url)]).unwrap();
            Store::open(&config).await
        };
        let (store, warnings) = opened(Setup {
            appendonly: "yes",
            ..REFERENCE
        })
        .await
        .ok()
        .unwrap();
        assert!(matches!(store, Store::Redis(_)));
        assert_eq!(warnings, [StoreWarning::PersistenceCanRestore]);
        assert_eq!(store.items_lost_at_shutdown(), None);
        assert!(store.is_up());

        let refused = opened(Setup {
            maxmemory: "0",
            ..REFERENCE
        })
        .await;
        assert_eq!(refused.err(), Some(Unfit::Refused(Refusal::NoLimit)));

        // Settings that no store can be made of are refused before any
        // server is asked.
        let config = Config::load(None, [("ST_REDIS_URL", "redis://0.0.0.0:6379")]).unwrap();
        let unusable = Unfit::Refused(Refusal::Settings(Unusable::Url));
        assert_eq!(Store::open(&config).await.err(), Some(unusable));
    }

    // ----- what the monitor says of a server that has changed -----

    /// The reasons of the warnings that were logged, in their order.
    fn warned(log: &Log) -> Vec<String> {
        let lines = log.lines();
        let warnings = lines.iter().filter(|line| line["event"] == "store_warning");
        let reason = |line: &serde_json::Value| {
            assert_eq!(line["level"], "WARN");
            // The time, the level, the target, the event and the reason.
            assert_eq!(line.as_object().unwrap().len(), 5, "{line}");
            line["reason"].as_str().unwrap().to_owned()
        };
        warnings.map(reason).collect()
    }

    /// A server that was started anew has lost every secret that was
    /// waiting, unless it keeps them on disk. All that the store sees of it
    /// is a connection that was lost, as one is lost when a network fails
    /// for a moment. So the monitor asks the server behind every new
    /// connection who it is, and says once that it is another one than
    /// before. The first server that it meets is news to nobody, and
    /// neither is the same server behind another connection.
    ///
    /// What a server calls itself is in no line.
    #[tokio::test]
    async fn a_server_that_was_started_anew_is_said_once_behind_its_new_connection() {
        static RUN: Mutex<&str> = Mutex::new(FIRST_RUN);
        fn started_anew(command: &[Vec<u8>]) -> Then {
            match (command[0].as_slice(), command.get(1).map(Vec::as_slice)) {
                (b"INFO", Some(b"server")) => Then::Reply(info_server(&RUN.lock().unwrap())),
                // The connection is lost with the next operation, as it is
                // when a server is started anew.
                (b"DEL", _) => Then::HangUp,
                _ => obliging(command),
            }
        }
        let server = Scripted::new(started_anew).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let lose_the_connection =
            async || assert_eq!(store.delete(&fresh_key()).await, Err(CUT_OFF));

        // The first server that the store meets.
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        // The same one behind another connection: nothing but the
        // connection was lost.
        lose_the_connection().await;
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());

        // Started anew.
        *RUN.lock().unwrap() = SECOND_RUN;
        lose_the_connection().await;
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(warned(&log), ["server_restarted"]);
        // Said once: not again by the next ping on that connection, and
        // not again behind the next connection to that server.
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        lose_the_connection().await;
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(warned(&log), ["server_restarted"]);

        // And said again when it is started once more, whatever it calls
        // itself then: it is held against the one before it.
        *RUN.lock().unwrap() = FIRST_RUN;
        lose_the_connection().await;
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(warned(&log), ["server_restarted", "server_restarted"]);

        // Each time the server was asked behind the question for its
        // limit, in a command of its own, and before the other questions.
        let behind_a_new_connection = [
            "AUTH",
            "PING",
            "INFO memory",
            "INFO server",
            "CONFIG",
            "INFO replication",
        ];
        assert!(server.names().ends_with(&words(&behind_a_new_connection)));
        let asked_who = server
            .names()
            .into_iter()
            .filter(|name| name == "INFO server");
        assert_eq!(asked_who.count(), 5);
        // Nothing else was said, nothing failed, and neither name is in
        // the log.
        let lines = log.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(store.is_up());
        let text: String = lines.iter().map(serde_json::Value::to_string).collect();
        assert!(!text.contains(FIRST_RUN) && !text.contains(SECOND_RUN));
    }

    /// A server that does not say who it is has not said that it is another
    /// one. A reply without a run id, an error reply, a reply that is none
    /// to the question and no reply at all leave everything as it was:
    /// nothing is written, nothing has failed, and the id that was
    /// remembered is the one that the next answer is held against.
    ///
    /// This test takes the two seconds that an answer of the server has.
    #[tokio::test]
    async fn a_server_that_does_not_say_who_it_is_is_not_taken_for_another_one() {
        static SAYS: AtomicUsize = AtomicUsize::new(0);
        fn reticent(command: &[Vec<u8>]) -> Then {
            let asked = (command[0].as_slice(), command.get(1).map(Vec::as_slice));
            match (asked, SAYS.load(Relaxed)) {
                ((b"DEL", _), _) => Then::HangUp,
                ((b"INFO", Some(b"server")), 0) => Then::Reply(info_server(FIRST_RUN)),
                // No line that names it.
                ((b"INFO", Some(b"server")), 1) => Then::Reply(bulk(
                    b"# Server\r\nredis_version:7.2.4\r\ntcp_port:6379\r\n",
                )),
                // What fails a command of a request for good.
                ((b"INFO", Some(b"server")), 2) => Then::Say(
                    b"-NOPERM User the-user has no permissions to run the 'info' command\r\n",
                ),
                // What is no reply to the question.
                ((b"INFO", Some(b"server")), 3) => Then::Say(b"+OK\r\n"),
                // Nothing at all.
                ((b"INFO", Some(b"server")), 4) => {
                    Then::After(Duration::from_secs(3600), b"+OK\r\n")
                }
                ((b"INFO", Some(b"server")), _) => Then::Reply(info_server(SECOND_RUN)),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(reticent).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let lose_the_connection =
            async || assert_eq!(store.delete(&fresh_key()).await, Err(CUT_OFF));
        let nothing_is_said_and_nothing_has_failed = || {
            assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
            assert!(store.is_up());
            assert_eq!(*store.health.failed_pings(), 0);
            assert!(!*store.failed_for_good.borrow());
        };
        let rest_of_the_round = words(&["INFO server", "CONFIG", "INFO replication"]);

        // It says who it is.
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        // A reply that names nobody, and a refusal: the monitor goes on to
        // its other questions.
        for says in [1, 2] {
            SAYS.store(says, Relaxed);
            lose_the_connection().await;
            assert!(store.ping_and_ask(&mut watch).await.is_continue());
            assert!(server.names().ends_with(&rest_of_the_round), "{says}");
            nothing_is_said_and_nothing_has_failed();
        }
        // What is no reply to the question, and no reply at all: the
        // connection is given up, as after any command that ends so, and
        // nothing more is asked on it.
        SAYS.store(3, Relaxed);
        lose_the_connection().await;
        for says in [3, 4] {
            SAYS.store(says, Relaxed);
            let connections = server.connections.load(Relaxed);
            let started = Instant::now();
            assert!(store.ping_and_ask(&mut watch).await.is_continue());
            assert_eq!(server.names().last().unwrap(), "INFO server", "{says}");
            // The ping had a connection of its own, because the one before
            // it was given up.
            assert_eq!(server.connections.load(Relaxed), connections + 1);
            // No reply at all is waited for as long as the reply to a ping.
            assert!(says == 3 || started.elapsed() >= PING_TIMEOUT);
            nothing_is_said_and_nothing_has_failed();
        }

        // Another server: it is held against the one that said who it was,
        // which none of the answers in between has taken the place of.
        SAYS.store(5, Relaxed);
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(warned(&log), ["server_restarted"]);
        assert_eq!(log.lines().len(), 1);
    }

    /// A question of the monitor whose turn does not come in all the time
    /// that an operation waits for one is never sent, and nothing is said
    /// of that. It is asked behind the next ping: of the server behind this
    /// connection, not everything has been asked yet.
    ///
    /// Here an operation has five seconds. The server takes half a second
    /// for its answer to the question for the limit and three seconds for
    /// every delete, and two deletes are asked for while that question is
    /// on its way. The question behind it, for the server's run id, would
    /// have its turn after six seconds, and gives up after five.
    ///
    /// This test takes the seven seconds of the two deletes and the two
    /// answers.
    #[tokio::test]
    async fn a_question_of_the_monitor_whose_turn_does_not_come_is_asked_behind_the_next_ping() {
        fn slow(command: &[Vec<u8>]) -> Then {
            match (command[0].as_slice(), command.get(1).map(Vec::as_slice)) {
                (b"INFO", Some(b"memory")) => {
                    Then::After(Duration::from_millis(500), KEEPS_EVERYTHING)
                }
                (b"DEL", _) => Then::After(Duration::from_secs(3), b":0\r\n"),
                _ => obliging(command),
            }
        }
        let server = Scripted::new(slow).await;
        let store = server.store_with("the-user:the-password@", "", Duration::from_secs(5));
        let key = fresh_key();
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        // Both deletes ask for their turn while the question for the limit
        // has the connection: they have it next, one after the other.
        let deletes = async {
            until_sent(&server, "INFO memory").await;
            tokio::join!(store.delete(&key), store.delete(&key))
        };
        let (round, deleted) = tokio::join!(store.ping_and_ask(&mut watch), deletes);
        assert!(round.is_continue());
        assert_eq!(deleted, (Ok(false), Ok(false)));
        let so_far = ["AUTH", "PING", "INFO memory", "DEL", "DEL"];
        assert_eq!(server.names(), so_far);
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());

        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        let then = [
            "PING",
            "INFO memory",
            "INFO server",
            "CONFIG",
            "INFO replication",
        ];
        assert_eq!(server.names(), [&so_far[..], &then[..]].concat());
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
    }

    /// A question of the monitor that the server refuses is answered: the
    /// server does not say. For the settings of its persistence that is the
    /// warning that they are not known, as it is at the start, and for its
    /// replicas the warning that it may have one. It is not the refusal for
    /// good that it is to a command of a request: the monitor goes on, and
    /// the store has not failed.
    #[tokio::test]
    async fn a_question_of_the_monitor_that_the_server_refuses_fails_nothing() {
        static REFUSES: AtomicBool = AtomicBool::new(false);
        fn refuses_to_say(command: &[Vec<u8>]) -> Then {
            let refuses = REFUSES.load(Relaxed);
            match (command[0].as_slice(), command.get(1).map(Vec::as_slice)) {
                (b"DEL", _) => Then::HangUp,
                (b"INFO", Some(b"memory")) => obliging(command),
                (b"INFO" | b"CONFIG", _) if refuses => {
                    Then::Say(b"-NOPERM User the-user has no permissions to run this command\r\n")
                }
                _ => obliging(command),
            }
        }
        let server = Scripted::new(refuses_to_say).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        // It says everything, and there is nothing to warn of.
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());

        REFUSES.store(true, Relaxed);
        assert_eq!(store.delete(&fresh_key()).await, Err(CUT_OFF));
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        // Every question was asked, each refusal notwithstanding.
        let round = words(&[
            "AUTH",
            "PING",
            "INFO memory",
            "INFO server",
            "CONFIG",
            "INFO replication",
        ]);
        assert!(server.names().ends_with(&round));
        assert_eq!(warned(&log), ["persistence_unknown", "replication"]);
        assert_eq!(log.lines().len(), 2);
        assert!(store.is_up());
        assert!(!*store.failed_for_good.borrow());

        // What it refuses to say again is nothing new.
        for _ in 0..CHECK_EVERY {
            assert!(store.ping_and_ask(&mut watch).await.is_continue());
        }
        assert!(
            server
                .names()
                .ends_with(&words(&["CONFIG", "INFO replication"]))
        );
        assert_eq!(log.lines().len(), 2);
        // The monitor goes on: nothing can be waited for here but the end
        // that must not come.
        let running = tokio::time::timeout(Duration::from_millis(300), store.monitor()).await;
        assert!(running.is_err(), "the monitor has ended");
    }

    /// The one way in which a question of the monitor ends it is no doing
    /// of the question: it needs a connection, and the server refuses the
    /// login of that connection for good, as it would refuse it to whoever
    /// came next. The monitor says so, because nobody else can.
    ///
    /// Here the server takes a second for its answer to the question for
    /// the limit, and a take is asked for meanwhile. The server hangs up on
    /// the take, and from then on it refuses the user.
    #[tokio::test]
    async fn a_question_of_the_monitor_whose_connection_is_refused_for_good_ends_it() {
        static REFUSES: AtomicBool = AtomicBool::new(false);
        fn turns_the_user_away(command: &[Vec<u8>]) -> Then {
            match (command[0].as_slice(), command.get(1).map(Vec::as_slice)) {
                (b"AUTH", _) if REFUSES.load(Relaxed) => {
                    Then::Say(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
                }
                (b"INFO", Some(b"memory")) => Then::After(Duration::from_secs(1), KEEPS_EVERYTHING),
                (b"EVAL", _) => Then::HangUp,
                _ => obliging(command),
            }
        }
        let server = Scripted::new(turns_the_user_away).await;
        let store = server.store("the-user:the-password@", "");
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let taking = async {
            until_sent(&server, "INFO memory").await;
            REFUSES.store(true, Relaxed);
            store.take(&fresh_key(), always).await.err()
        };
        let (round, taken) = tokio::join!(store.ping_and_ask(&mut watch), taking);
        assert_eq!(taken, Some(CUT_OFF));
        assert!(round.is_break());
        // The login of the connection that the question needed, and no
        // question behind it.
        assert_eq!(
            server.names(),
            ["AUTH", "PING", "INFO memory", "EVAL", "AUTH"]
        );
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["event"], "store_error");
        assert_eq!(lines[0]["op"], "check");
        assert_eq!(lines[0]["kind"], "auth");
        tokio::time::timeout(PATIENCE, store.monitor())
            .await
            .expect("the monitor of a store that failed for good should return");
    }

    /// What the checks at the start found of the server's persistence and
    /// of its replicas is what the monitor holds the server's next answers
    /// against, and each answer after that is held against the one before
    /// it. A warning that an answer gives and the one before it did not
    /// give is written, once: settings can be changed and a replica
    /// attached while a server runs, and nothing on the connection says so.
    /// The server is asked once a minute, which is behind every twelfth
    /// ping.
    ///
    /// The pings of the monitor are five seconds apart. Here they are sent
    /// one after the other, without the wait in between.
    #[tokio::test]
    async fn what_a_server_has_come_to_be_since_it_was_last_asked_is_said_once() {
        let server = Server::new(REFERENCE).await;
        let store = server.store(PASSWORD);
        assert_eq!(store.check().await, Ok(Vec::new()));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let questions = || {
            let commands = server.commands();
            commands.iter().filter(|name| *name == "CONFIG").count()
        };
        let mut ping = async || assert!(store.ping_and_ask(&mut watch).await.is_continue());
        // The first ping of the monitor finds the connection of the checks,
        // and asks what the checks asked: the answers are the same.
        ping().await;
        assert_eq!(questions(), 2);

        // The server is given a rule for snapshots while it runs. Nobody
        // asks before the minute is over.
        let snapshots = Setup {
            save: "900 1",
            ..REFERENCE
        };
        server.set_up(snapshots);
        for _ in 1..CHECK_EVERY {
            ping().await;
        }
        assert_eq!(questions(), 2);
        assert_eq!(log.lines(), Vec::<serde_json::Value>::new());
        ping().await;
        assert_eq!(questions(), 3);
        assert_eq!(warned(&log), ["persistence_can_restore"]);
        // Said once: a minute later the answer is the same.
        for _ in 0..CHECK_EVERY {
            ping().await;
        }
        assert_eq!(questions(), 4);
        assert_eq!(warned(&log), ["persistence_can_restore"]);

        // What was asked for, word for word as at the start, and the
        // replicas behind it.
        let commands = server.held.lock().unwrap().commands.clone();
        let asked: Vec<&Vec<String>> = commands.iter().rev().take(2).collect();
        assert_eq!(*asked[0], words(&["INFO", "replication"]));
        assert_eq!(asked[1][..3], words(&["CONFIG", "GET", "save"]));
        assert_eq!(asked[1].len(), 8);

        // What the server is set up as from one minute to the next, and
        // what is new in each.
        let mut expected = vec!["persistence_can_restore"];
        let steps: [(Setup, &[&str]); 6] = [
            // A replica is attached, and the snapshots stay as they are.
            (
                Setup {
                    replicas: "1",
                    ..snapshots
                },
                &["replication"],
            ),
            // Put right again: there is nothing to say.
            (REFERENCE, &[]),
            // Wrong again, in another way: said again.
            (
                Setup {
                    appendonly: "yes",
                    ..REFERENCE
                },
                &["persistence_can_restore"],
            ),
            // Another reason for the same warning is no other warning.
            (
                Setup {
                    on_sigterm: "save",
                    ..REFERENCE
                },
                &[],
            ),
            // The user may no longer ask, and the server is a replica now.
            (
                Setup {
                    refused: &["CONFIG"],
                    role: "slave",
                    ..REFERENCE
                },
                &["persistence_unknown", "replication"],
            ),
            // It may ask again, and what the server answers is no better.
            (
                Setup {
                    save: "60 1",
                    role: "slave",
                    ..REFERENCE
                },
                &["persistence_can_restore"],
            ),
        ];
        for (setup, new) in steps {
            server.set_up(setup);
            for _ in 0..CHECK_EVERY {
                ping().await;
            }
            expected.extend(new);
            assert_eq!(warned(&log), expected);
        }
        // Nothing else was said, and nothing of it was a failure.
        assert_eq!(log.lines().len(), expected.len());
        assert!(store.is_up());
        assert!(!*store.failed_for_good.borrow());
        // One connection all along: none of this was said on it.
        let logins = server
            .commands()
            .iter()
            .filter(|name| *name == "AUTH")
            .count();
        assert_eq!(logins, 1);
    }

    /// What the checks at the start found is what the monitor's first
    /// answers are held against. A server that is given a rule for
    /// snapshots and a replica between its checks and the monitor's first
    /// ping is said then, and is not taken for a server that has always
    /// been so.
    #[tokio::test]
    async fn the_first_answers_to_the_monitor_are_held_against_those_to_the_checks() {
        let server = Server::new(REFERENCE).await;
        let store = server.store(PASSWORD);
        assert_eq!(store.check().await, Ok(Vec::new()));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        server.set_up(Setup {
            save: "900 1",
            replicas: "2",
            ..REFERENCE
        });
        let mut watch = Watch::default();
        assert!(store.ping_and_ask(&mut watch).await.is_continue());
        assert_eq!(warned(&log), ["persistence_can_restore", "replication"]);
        // Who the server is, it says for the first time: that is no news.
        assert_eq!(log.lines().len(), 2);
    }

    /// The server is asked the same behind every new connection, at once
    /// and not a minute later: it may have come back from a restart set up
    /// in another way. What the checks at the start have said already, of
    /// its persistence and of its replicas, is not said again, and a
    /// warning that the server gave reason for before its restart is not
    /// said again for another reason.
    ///
    /// A ping that finds its connection lost says so, as it always has.
    #[tokio::test]
    async fn a_server_that_comes_back_set_up_otherwise_is_said_behind_its_new_connection() {
        let server = Server::new(Setup {
            save: "900 1",
            replicas: "1",
            ..REFERENCE
        })
        .await;
        let store = server.store(PASSWORD);
        let found = store.check().await;
        let both = vec![
            StoreWarning::PersistenceCanRestore,
            StoreWarning::Replication,
        ];
        assert_eq!(found, Ok(both));
        let log = Log::default();
        let _capturing =
            tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
        let mut watch = Watch::default();
        let mut ping = async || assert!(store.ping_and_ask(&mut watch).await.is_continue());
        // What the monitor wrote, without the pings that found a
        // connection lost.
        let said = || {
            let lines = log.lines();
            let lost = lines
                .iter()
                .filter(|line| line["event"] == "store_error")
                .inspect(|line| {
                    assert_eq!(
                        (&line["op"], &line["kind"]),
                        (&"ping".into(), &"connection".into())
                    )
                })
                .count();
            assert_eq!(lines.len(), lost + warned(&log).len(), "{lines:?}");
            warned(&log)
        };

        // The first ping asks what the checks asked, and is told the same,
        // of the snapshots and of the replica: the checks have said both.
        ping().await;
        assert_eq!(said(), [] as [&str; 0]);
        // The connection is lost and nothing else: the same server says
        // the same behind the next one.
        server.lose_its_connections();
        ping().await;
        ping().await;
        assert_eq!(said(), [] as [&str; 0]);

        // Started anew, with a log that is synced once a second in the
        // place of the snapshots, and with its replica as before.
        server.restart(Setup {
            run_id: SECOND_RUN,
            appendonly: "yes",
            replicas: "1",
            ..REFERENCE
        });
        ping().await;
        ping().await;
        assert_eq!(said(), ["server_restarted"]);

        // Once more, as the reference stack sets its own up: it is another
        // server again, and there is nothing else to say of it.
        server.restart(REFERENCE);
        ping().await;
        ping().await;
        assert_eq!(said(), ["server_restarted", "server_restarted"]);

        // And once more, with a replica, and for a user who may not ask
        // for the settings: both are news of a server that had neither.
        server.restart(Setup {
            run_id: SECOND_RUN,
            refused: &["CONFIG"],
            replicas: "1",
            ..REFERENCE
        });
        ping().await;
        ping().await;
        assert_eq!(
            said()[2..],
            ["server_restarted", "persistence_unknown", "replication"]
        );
        // Behind each new connection the whole round, and at once.
        let round = words(&[
            "AUTH",
            "PING",
            "INFO memory",
            "INFO server",
            "CONFIG",
            "INFO replication",
        ]);
        assert!(server.commands().ends_with(&round));
        assert!(store.is_up());
        assert!(!*store.failed_for_good.borrow());
    }

    /// A question that got no answer at all changes nothing and writes
    /// nothing: what the server did not say is not taken for something that
    /// it said, and what was remembered is what its next answer is held
    /// against. That holds for the question for its settings and for the
    /// one for its replicas, which is the last of the round.
    ///
    /// Here the server gets a rule for snapshots, or a replica, and stops
    /// answering the question that would say so. The warning comes when it
    /// answers again.
    ///
    /// This test takes the two seconds that an answer of the server has,
    /// once for each of the two questions.
    #[tokio::test]
    async fn a_question_of_the_monitor_that_gets_no_answer_changes_nothing() {
        let snapshots = Setup {
            save: "900 1",
            ..REFERENCE
        };
        let a_replica = Setup {
            replicas: "1",
            ..REFERENCE
        };
        let cases: [(Setup, &'static [&'static str], &str); 2] = [
            (snapshots, &["CONFIG"], "persistence_can_restore"),
            (a_replica, &["INFO replication"], "replication"),
        ];
        for (changed, unanswered, warning) in cases {
            let question = unanswered[0];
            let server = Server::new(REFERENCE).await;
            let store = server.store(PASSWORD);
            assert_eq!(store.check().await, Ok(Vec::new()));
            let log = Log::default();
            let _capturing =
                tracing::subscriber::set_default(telemetry::capture(log.clone(), u32::MAX));
            let mut watch = Watch::default();
            let mut ping = async || assert!(store.ping_and_ask(&mut watch).await.is_continue());
            ping().await;

            server.set_up(Setup {
                unanswered,
                ..changed
            });
            let started = Instant::now();
            for _ in 0..CHECK_EVERY {
                ping().await;
            }
            assert!(started.elapsed() >= PING_TIMEOUT, "{question}");
            // Nothing was said, nothing is counted as a failure, nothing
            // was asked behind the question that got no answer, and what
            // the checks found is still what is remembered.
            assert_eq!(log.lines(), Vec::<serde_json::Value>::new(), "{question}");
            assert_eq!(server.commands().last().unwrap(), question);
            assert!(store.is_up());
            assert_eq!(*store.health.failed_pings(), 0);
            assert!(store.told().persistence == Some(Persistence::Sound));
            assert!(store.told().alone == Some(true));

            // The connection that owed the answer was given up, so the
            // next ping has a new one, and behind a new connection the
            // server is asked everything. Now it answers.
            server.set_up(changed);
            ping().await;
            assert_eq!(warned(&log), [warning]);
            assert_eq!(log.lines().len(), 1);
            let logins = server
                .commands()
                .iter()
                .filter(|name| *name == "AUTH")
                .count();
            assert_eq!(logins, 2, "{question}");
        }
    }

    // ----- the settings -----

    /// A file of a test's own, which goes when the test is done.
    struct TempFile(PathBuf);

    impl TempFile {
        fn holding(bytes: &[u8]) -> Self {
            let name = format!("st-redis-store-{}.pem", fresh_key().hex());
            let path = std::env::temp_dir().join(name);
            std::fs::write(&path, bytes).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// The certificate of an authority that a test made up, as PEM.
    fn authority() -> String {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .pem()
    }

    fn certificates_in(pem: &[u8]) -> usize {
        let certificates: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem).collect();
        certificates.unwrap().len()
    }

    #[test]
    fn the_certificates_of_the_ca_file_are_taken_whole_and_in_any_number() {
        let (one, other) = (authority(), authority());
        let file = TempFile::holding(one.as_bytes());
        assert_eq!(authorities(&file.0), Ok(one.clone().into_bytes()));

        // Several authorities in one file, and what else a PEM file may
        // hold between them.
        let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let several = format!("a line of text\n{one}{key}\n{other}");
        let file = TempFile::holding(several.as_bytes());
        assert_eq!(certificates_in(&authorities(&file.0).unwrap()), 2);

        // The mark that some editors put first would cost the certificate
        // behind it, without a word.
        let marked = [BYTE_ORDER_MARK, one.as_bytes()].concat();
        assert_eq!(certificates_in(&marked), 0);
        let file = TempFile::holding(&marked);
        assert_eq!(authorities(&file.0), Ok(one.into_bytes()));
    }

    #[test]
    fn a_ca_file_that_cannot_be_used_is_refused_with_the_reason() {
        let missing = std::env::temp_dir().join(format!("st-no-such-{}", fresh_key().hex()));
        assert_eq!(authorities(&missing), Err(Unusable::CaUnreadable));
        // No regular file.
        assert_eq!(
            authorities(&std::env::temp_dir()),
            Err(Unusable::CaUnreadable)
        );

        let too_large = TempFile::holding(&vec![b'\n'; 1024 * 1024 + 1]);
        assert_eq!(authorities(&too_large.0), Err(Unusable::CaTooLarge));

        let empty = TempFile::holding(b"");
        assert_eq!(authorities(&empty.0), Err(Unusable::NoCertificate));
        let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let only_a_key = TempFile::holding(key.as_bytes());
        assert_eq!(authorities(&only_a_key.0), Err(Unusable::NoCertificate));
        let not_pem = TempFile::holding(b"this is no certificate\n");
        assert_eq!(authorities(&not_pem.0), Err(Unusable::NoCertificate));

        // A section that is no base64, with a marker in it that the PEM
        // parser would quote.
        let damaged = "-----BEGIN CERTIFICATE-----\nnot*base64*MARKER\n-----END CERTIFICATE-----\n";
        let damaged = TempFile::holding(damaged.as_bytes());
        assert_eq!(authorities(&damaged.0), Err(Unusable::CaMalformed));
        // A section that never ends, behind a certificate that is whole.
        let cut_off = format!("{}-----BEGIN CERTIFICATE-----\nAAAA\n", authority());
        let cut_off = TempFile::holding(cut_off.as_bytes());
        assert_eq!(authorities(&cut_off.0), Err(Unusable::CaMalformed));

        // Good PEM around bytes that are no certificate.
        let no_certificate = "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n";
        let no_certificate = TempFile::holding(no_certificate.as_bytes());
        assert_eq!(authorities(&no_certificate.0), Err(Unusable::CaInvalid));
    }

    /// The failures of the settings as `new` reports them. No store is
    /// made for any of them, so none of them waits for a connection that
    /// could never be trusted.
    #[tokio::test]
    async fn a_store_is_not_made_from_settings_that_cannot_work() {
        let made = |url: &str, ca_file: Option<&TempFile>| {
            let mut named = vec![("ST_REDIS_URL", url)];
            if let Some(file) = ca_file {
                named.push(("ST_REDIS_CA_FILE", file.0.to_str().unwrap()));
            }
            RedisStore::new(&settings(&named), PATIENCE).map(|_| ())
        };
        let (good, empty) = (
            TempFile::holding(authority().as_bytes()),
            TempFile::holding(b""),
        );
        assert_eq!(made("redis://valkey.internal:6379", None), Ok(()));
        assert_eq!(made("rediss://valkey.internal:6379", None), Ok(()));
        assert_eq!(made("rediss://valkey.internal:6379", Some(&good)), Ok(()));
        assert_eq!(
            made("rediss://valkey.internal:6379", Some(&empty)),
            Err(Unusable::NoCertificate)
        );

        // What `Config` lets through and the library does not: an address
        // that is every address, and a password that is no text.
        for url in [
            "redis://0.0.0.0:6379",
            "redis://[::]:6379",
            "redis://the-user:%ff%fe@valkey.internal:6379",
            "redis://%ff:the-password@valkey.internal:6379",
        ] {
            assert_eq!(made(url, None), Err(Unusable::Url), "{url}");
        }
    }

    /// What the library refuses when it is handed the file of authorities
    /// is reported as a fault of that file, and never as one of the URL,
    /// which the library has taken by then. As the library is today, it
    /// refuses no file that the check of the store has passed. So what it
    /// is made to refuse here is a URL that asks for no TLS, with such a
    /// file: settings that `Config` never lets through, and that only a
    /// test can make.
    #[test]
    fn what_the_library_refuses_with_a_file_of_authorities_is_a_fault_of_the_file() {
        let good = TempFile::holding(authority().as_bytes());
        let mut made_by_hand = settings(&[("ST_REDIS_URL", "redis://valkey.internal:6379")]);
        made_by_hand.ca_file = Some(good.0.clone());
        assert_eq!(named(&made_by_hand).err(), Some(Unusable::CaInvalid));
        assert_eq!(RedisStore::verify(&made_by_hand), Err(Unusable::CaInvalid));
        // Without the file, the same URL is one that a store is made of.
        made_by_hand.ca_file = None;
        assert_eq!(RedisStore::verify(&made_by_hand), Ok(()));
    }

    /// Compiles only while the store has no `Debug`. With one, a second
    /// `Ambiguous` impl would apply to it, and the marker left open below
    /// could no longer be inferred. What the library's client prints of
    /// itself for debugging is the host and the user name of the URL.
    #[test]
    fn the_store_cannot_be_formatted() {
        trait Ambiguous<Marker> {
            fn check() {}
        }
        enum ViaDebug {}
        impl<T> Ambiguous<()> for T {}
        impl<T: std::fmt::Debug> Ambiguous<ViaDebug> for T {}

        let _: fn() = <RedisStore as Ambiguous<_>>::check;
    }

    /// A store is made without a runtime, and without a word to any
    /// server: its connection is made by the first operation, on the
    /// runtime that the operation runs on.
    #[test]
    fn a_store_is_made_without_a_runtime_and_connects_when_it_is_first_asked() {
        let nowhere = settings(&[("ST_REDIS_URL", "redis://127.0.0.1:0")]);
        let store = RedisStore::new(&nowhere, HOUR).ok().unwrap();
        assert!(store.is_up());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(runtime.block_on(store.ping()), Err(NOT_REACHED));
    }
}
