//! Logging and metrics: the only module that writes a log line.
//!
//! "Secrets are never logged" is enforced by shape, not by care:
//!
//! - Every event is one typed function here. The inputs are numbers, `bool`,
//!   addresses, enums with fixed labels, the two opaque hex tokens
//!   ([`ItemTag`], [`RequestId`]) and the fixed sentence of a configuration
//!   error ([`Reason`]). None is a string, not even a `&'static str`, because
//!   safe code can turn run-time text into one. So there is no parameter
//!   that could carry an id, a body, a header, a path, a file name or an
//!   error message.
//! - Clippy's `disallowed-macros` bans the logging macros in the whole crate,
//!   this module included (see `emit!` for how lines are built instead).
//! - The subscriber admits only this crate's own target, so no dependency can
//!   log at any level.
//! - The tests read the source. Every place this module writes a line must
//!   be a listed event whose inputs come from a closed list of types, and no
//!   other module may name the tracing crates or the standard streams
//!   (`main.rs` prints the command-line output). Nor may a module name the
//!   file system or the starting of processes unless it is one of the few
//!   that have a use for them, and the two that read files name the file
//!   system in the ways that read alone, so that nothing is written past
//!   the log.
//!
//! Metrics are counted in the same functions, so a line that is suppressed or
//! deliberately not written is still counted. A line that the log stream
//! does not take is counted as well, and that count is the one sign of it:
//! see `LogStream`. What is published of the metrics is numbers under fixed
//! names and fixed labels: see [`Metrics::render`].

use std::{
    fmt::{self, Write as _},
    io,
    net::SocketAddr,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::time::Instant;
use tracing::{
    Event, Level, Metadata, Subscriber, Value, callsite::DefaultCallsite, field, metadata::Kind,
};
use tracing_subscriber::{
    Layer,
    fmt::MakeWriter,
    layer::{Context, SubscriberExt},
};

use crate::{
    config::{Backend, Key, LoggableClient, Reason},
    types::{ItemTag, Reads, RequestId, write_hex},
};

/// The target of every event this crate emits, and the only one admitted in
/// production.
const TARGET: &str = "secrets_transfer";

/// How many high-volume lines each budget lets through per second. The rest
/// are counted and reported by `log_suppressed`, so a flood can neither bury
/// the audit trail nor fill a disk.
///
/// `request`, `reveal_miss`, `rate_limited`, `connection_dropped` and
/// `store_full` share one budget: each is the line of something that a
/// client can cause at will. `store_error` has another to itself. A store
/// that fails does so at request rate, so its lines need a bound too, but
/// no flood of requests may hide a failing store, and neither may the
/// creates that a full store refuses.
///
/// The audit trail is the lines of what was done to a secret, which have no
/// budget. Each of them says by itself who asked ([`Requester`]), because
/// the `request` line that says so as well is one that a flood removes.
pub const LOG_LINES_PER_SECOND: u32 = 100;

const BUDGET_WINDOW: Duration = Duration::from_secs(1);

/// How often `client_ip_unresolved` writes its line while the condition
/// lasts. Once per process would be spent on the first day and say nothing
/// about a proxy that breaks a month later.
const UNRESOLVED_WARNING_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Every JSON key that may appear in a log line. The log-hygiene tests fail on
/// any other key, so a new field has to be added here on purpose.
pub const LOG_KEYS: &[&str] = &[
    // Written by the formatter.
    "timestamp",
    "level",
    "target",
    // Every event.
    "event",
    // startup
    "version",
    "assets_sha256",
    "listen",
    "tls",
    "redirect_listen",
    "metrics_listen",
    "trusted_proxies",
    "per_client_limits",
    "create_restricted",
    "store",
    "store_tls",
    "memory_max_bytes",
    "max_secret_bytes",
    "max_inflight_bytes",
    "default_ttl_secs",
    "max_ttl_secs",
    "default_reads",
    "max_reads",
    "allow_unlimited_reads",
    "upload_bytes_per_hour",
    "reveals_per_min",
    "max_connections",
    "log_client_ip",
    "hsts",
    "memory_ceiling_bytes",
    // config_error (`line` is shared with panic, `reason` with
    // tls_reload_failed, store_warning and connection_dropped)
    "key",
    "line",
    "reason",
    // request (`request_id` and `client` are shared with secret_created,
    // secret_revealed, secret_deleted and store_unanswered, and `client`
    // with rate_limited)
    "request_id",
    "method",
    "route",
    "status",
    "error",
    "duration_ms",
    "bytes_in",
    "bytes_out",
    "client",
    // secret_created, secret_revealed, reveal_miss, secret_deleted (`item`
    // is shared with store_error and store_unanswered)
    "item",
    "size",
    "ttl_secs",
    "reads",
    "remaining",
    "delivered",
    // rate_limited
    "limit",
    // connection_dropped (with `reason`)
    "peer",
    // store_error, store_unanswered
    "op",
    "kind",
    // log_suppressed
    "lines",
    // shutdown_complete
    "items_dropped",
    // panic
    "file",
];

/// Writes one log line: `emit!(LEVEL, "event_name", field = value, ...)`.
///
/// This does by hand what `tracing::event!` does, because the tracing macros
/// are banned crate-wide by clippy's `disallowed-macros` and that ban cannot
/// be lifted for one module: clippy reports those macros at the crate root,
/// where only a crate-wide `allow` would reach. So every line is built from a
/// static list of field names and a matching list of typed values, and there
/// is no way to pass a format string.
macro_rules! emit {
    ($level:ident, $event:literal $(, $name:ident = $value:expr)* $(,)?) => {{
        static CALLSITE: DefaultCallsite = DefaultCallsite::new(&METADATA);
        static METADATA: Metadata<'static> = tracing::metadata! {
            name: $event,
            target: TARGET,
            level: Level::$level,
            fields: &["event" $(, stringify!($name))*],
            callsite: &CALLSITE,
            kind: Kind::EVENT,
        };
        write(
            &METADATA,
            &[Some(&$event as &dyn Value) $(, Some(&$value as &dyn Value))*],
        );
    }};
}

/// Hands one event to the current subscriber. `values` must line up with the
/// metadata's field names, which `emit!` guarantees by construction.
fn write(metadata: &'static Metadata<'static>, values: &[Option<&dyn Value>]) {
    tracing::dispatcher::get_default(|dispatch| {
        if dispatch.enabled(metadata) {
            // `value_set_all` is hidden from tracing's documentation because it
            // exists for the macros, but it is the only constructor there is.
            let values = metadata.fields().value_set_all(values);
            dispatch.event(&Event::new(metadata, &values));
        }
    });
}

/// An enum whose values are fixed strings: the only kind of text a caller can
/// put into a log line or a metric label.
macro_rules! labelled {
    (
        $(#[$meta:meta])*
        $visibility:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident => $label:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $visibility enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// Every value, in exposition order.
            $visibility const ALL: &'static [Self] = &[$(Self::$variant,)+];

            $visibility const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }
    };
}

labelled! {
    /// Where a request was routed. The set is fixed, so neither the access log
    /// nor a metric label can carry a client-chosen path.
    pub enum Route {
        /// Pages, assets, `robots.txt` and the favicon.
        Static => "static",
        Config => "/api/v1/config",
        Create => "/api/v1/secrets",
        Reveal => "/api/v1/secrets/reveal",
        Delete => "/api/v1/secrets/delete",
        Healthz => "/healthz",
        Readyz => "/readyz",
        /// No route matched.
        Unmatched => "unmatched",
    }
}

labelled! {
    /// The request method as logged. Method tokens are client-controlled text,
    /// so anything unusual is `OTHER`.
    pub enum Method {
        Get => "GET",
        Head => "HEAD",
        Post => "POST",
        Put => "PUT",
        Delete => "DELETE",
        Options => "OPTIONS",
        Patch => "PATCH",
        Other => "OTHER",
    }
}

impl From<&axum::http::Method> for Method {
    fn from(method: &axum::http::Method) -> Self {
        use axum::http::Method as Http;
        match *method {
            Http::GET => Method::Get,
            Http::HEAD => Method::Head,
            Http::POST => Method::Post,
            Http::PUT => Method::Put,
            Http::DELETE => Method::Delete,
            Http::OPTIONS => Method::Options,
            Http::PATCH => Method::Patch,
            _ => Method::Other,
        }
    }
}

labelled! {
    enum StatusClass {
        Success => "2xx",
        Redirect => "3xx",
        ClientError => "4xx",
        ServerError => "5xx",
        Cancelled => "cancelled",
    }
}

labelled! {
    /// The two directions a blob travels. The rate limits and the in-flight
    /// budget are both split this way.
    pub enum Flow {
        Upload => "upload",
        /// Reveals; for rate limiting also deletes, which share the limit.
        Reveal => "reveal",
    }
}

labelled! {
    /// What was asked of the store: the three operations of the requests,
    /// and the two questions of what watches over a server.
    pub enum StoreOp {
        Put => "put",
        Take => "take",
        Delete => "delete",
        /// Whether the server is there.
        Ping => "ping",
        /// Whether the server is still one that the service would start
        /// with: asked again while the service runs.
        Check => "check",
    }
}

labelled! {
    /// Why a store operation failed. Stores classify their errors into one of
    /// these; the dependency's own error text is never formatted.
    pub enum StoreErrorKind {
        /// No answer within the operation timeout. The command may still have run.
        Timeout => "timeout",
        /// Could not connect, or the connection was lost.
        Connection => "connection",
        /// The server answered with an error (loading, read-only, script failure, ...).
        Server => "server",
        /// The reply did not have the expected shape.
        Protocol => "protocol",
        /// Authentication or permissions.
        Auth => "auth",
        /// A stored value was malformed and has been destroyed.
        Corrupt => "corrupt",
        /// A freshly generated id already existed.
        Conflict => "conflict",
        /// The store task itself failed.
        Internal => "internal",
        /// The server is no longer set up as a store of secrets has to be:
        /// it has no memory limit, or it evicts what it holds.
        Unfit => "unfit",
    }
}

labelled! {
    /// What the operator of a service should know of its store, and that
    /// does not keep the service from starting or from going on: the
    /// `reason` of `store_warning`. The memory backend always has the
    /// first. The others are what the Redis backend finds on its server
    /// (`store/redis.rs`). The checks at the start find all of them but the
    /// last. What watches over the server while the service runs finds the
    /// last, and those about persistence and replication where the server
    /// has come to give reason for them since.
    pub enum StoreWarning {
        /// The secrets are kept in this process: every one that is still
        /// waiting is lost when the process ends.
        LostOnRestart => "lost_on_restart",
        /// The server has no room: until reads and expiries have made some,
        /// every create is refused.
        Full => "full",
        /// The server writes what it holds to disk in a way that can bring
        /// a secret back which was read already, when the server is
        /// started again: it takes snapshots, or it keeps a log that is
        /// not synced with every command.
        PersistenceCanRestore => "persistence_can_restore",
        /// Whether the server does that could not be found out: its ACL
        /// does not allow `CONFIG GET`, or the question got no answer.
        PersistenceUnknown => "persistence_unknown",
        /// The connection to the server is not encrypted, and the server is
        /// not on this host: `redis://` to what is no loopback address.
        Plaintext => "plaintext",
        /// The server has replicas, or is one, or does not say: a replica
        /// that takes its place may not have been told yet of a read, and
        /// hands the secret out once more.
        Replication => "replication",
        /// The server behind a new connection is not the one that was
        /// asked before: it was started anew, or another one has taken its
        /// place. A server without persistence has lost every secret that
        /// was waiting. Never said at the start of the service.
        ServerRestarted => "server_restarted",
    }
}

labelled! {
    /// The API's error codes: the `error` member of an error response, and
    /// of the request's log line.
    pub enum ErrorCode {
        BadRequest => "bad_request",
        Forbidden => "forbidden",
        CreateNotAllowed => "create_not_allowed",
        NotFound => "not_found",
        MethodNotAllowed => "method_not_allowed",
        Timeout => "timeout",
        LengthRequired => "length_required",
        TooLarge => "too_large",
        UnsupportedMediaType => "unsupported_media_type",
        RateLimited => "rate_limited",
        Busy => "busy",
        Unavailable => "unavailable",
        StorageFull => "storage_full",
        Internal => "internal",
    }
}

labelled! {
    /// How a connection ended when it did not end well.
    ///
    /// The log does not show all of these. A connection can end in its TLS
    /// handshake, before a word of HTTP is spoken. A request that is not
    /// HTTP is answered by the HTTP library itself, below the application,
    /// and a connection can end before its request has reached the
    /// application. None of them has a `request` line. So every connection
    /// that ends in a failure is counted, under one of these kinds and
    /// never by the text of an error. Three of the kinds are written to the
    /// log as well: see [`ConnectionFailure::logged_as`].
    pub enum ConnectionFailure {
        /// The TLS handshake failed: the client spoke no TLS or none that
        /// is served here, it did not accept the certificate, or it went
        /// away before the handshake was done. Whoever only opens the port
        /// and closes it again, as a balancer's probe does, is counted
        /// here: why a handshake failed is not looked into.
        TlsHandshake => "tls_handshake",
        /// The TLS handshake was not done in the time that it may take.
        TlsHandshakeTimeout => "tls_handshake_timeout",
        /// The request head was not HTTP/1.1. It was answered with a bare 400.
        Malformed => "malformed",
        /// The request head was larger than a head may be. It was answered
        /// with a bare 431.
        HeadTooLarge => "head_too_large",
        /// The request head did not arrive in time.
        HeadTimeout => "head_timeout",
        /// The client closed the connection in the middle of a message, or
        /// before its request was answered.
        Incomplete => "incomplete",
        /// The connection reached its total deadline and was cut.
        Deadline => "deadline",
        /// Anything else: as a rule an I/O error, such as a connection that
        /// was reset while its response was written.
        Other => "other",
    }
}

labelled! {
    /// Why a listener let go of a connection that held one of its places
    /// and made no use of it: the `reason` of `connection_dropped`.
    ///
    /// A listener has a fixed number of places, and these are the four
    /// ways in which a client is seen to sit on them. The counters say how
    /// often each happens, and only a line can say from where.
    pub enum ConnectionDrop {
        /// The client had as many connections open as one client may have,
        /// and this one was closed as soon as it was accepted.
        ClientCap => "client_cap",
        /// The TLS handshake was not done in the time that it may take.
        TlsHandshakeTimeout => "tls_handshake_timeout",
        /// The request head did not arrive in time.
        HeadTimeout => "head_timeout",
        /// The connection reached its total deadline and was cut.
        Deadline => "deadline",
    }
}

impl ConnectionFailure {
    /// The reason under which a connection that ended in this failure is
    /// written to the log, if it is: `None` for a failure that is counted
    /// and nothing else.
    ///
    /// Written are the three that are a time limit running out, each under
    /// the word that it is counted under. A connection that ends so has
    /// held its place for as long as it could. Not written is what anyone
    /// who passes by does to an open port, and what a network does to a
    /// connection: a handshake that fails, a request that is no HTTP, a
    /// client that goes away, a reset. A line for each of those would be
    /// noise that says nothing about the listener's places.
    pub const fn logged_as(self) -> Option<ConnectionDrop> {
        match self {
            ConnectionFailure::TlsHandshakeTimeout => Some(ConnectionDrop::TlsHandshakeTimeout),
            ConnectionFailure::HeadTimeout => Some(ConnectionDrop::HeadTimeout),
            ConnectionFailure::Deadline => Some(ConnectionDrop::Deadline),
            ConnectionFailure::TlsHandshake
            | ConnectionFailure::Malformed
            | ConnectionFailure::HeadTooLarge
            | ConnectionFailure::Incomplete
            | ConnectionFailure::Other => None,
        }
    }
}

labelled! {
    /// Why a certificate and its key could not be loaded: the `reason` of
    /// `tls_reload_failed`, and what `tls.rs` returns when the two files do
    /// not make a pair that can be served.
    ///
    /// The set is closed and every label is fixed text. The PEM parser and
    /// the TLS library describe what they could not read by quoting it, and
    /// that can be bytes of a key file. So `tls.rs` sorts their errors into
    /// one of these by their kind and drops them, and nothing of either
    /// file can reach a log line.
    pub enum TlsFailure {
        /// The certificate file cannot be opened or read: it is missing, it
        /// is no regular file (a directory, a pipe, a device), or it is not
        /// this user's to read.
        CertUnreadable => "cert_unreadable",
        /// The certificate file is larger than 1 MiB, or the certificates
        /// in it come to more than 32 KiB. No server's certificates do.
        CertTooLarge => "cert_too_large",
        /// The certificate file is damaged as a PEM file: a section begins
        /// badly, has no end, or holds text that is not base64.
        CertMalformed => "cert_malformed",
        /// The certificate file holds no certificate.
        NoCertificate => "no_certificate",
        /// The first certificate of the file, which is the server's own, is
        /// not a certificate that the TLS library can read.
        CertInvalid => "cert_invalid",
        /// The key file cannot be opened or read.
        KeyUnreadable => "key_unreadable",
        /// The key file is larger than 1 MiB.
        KeyTooLarge => "key_too_large",
        /// The key file is damaged as a PEM file. A key that was encrypted
        /// in the old way, with lines of text above the base64, is one case.
        KeyMalformed => "key_malformed",
        /// The key file holds no private key in a form that is not
        /// encrypted (PKCS#8, SEC1 or PKCS#1).
        NoKey => "no_key",
        /// The key cannot be used. It is of a kind that the TLS library
        /// does not support (an RSA key of fewer than 2048 bits is one), or
        /// its bytes are not what its PEM label says.
        KeyInvalid => "key_invalid",
        /// The key is not the key of the first certificate. A reload sees
        /// this for a moment when a renewal has replaced one of the two
        /// files and not yet the other.
        KeyMismatch => "key_mismatch",
        /// A reload has not ended after thirty seconds: the file system
        /// does not answer. The load is still waited for, and whatever
        /// comes of it is logged when it ends. Only a reload says this.
        Stalled => "stalled",
        /// The load itself failed, which is a fault of this program and not
        /// of a file: it panicked, or no thread could be started for it.
        Internal => "internal",
    }
}

labelled! {
    /// Which of its three forms `ST_TRUSTED_PROXIES` takes.
    pub enum ProxyMode {
        Unset => "unset",
        None => "none",
        List => "list",
    }
}

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A response was produced. `error` is its error code, if it is an error.
    Response {
        status: u16,
        error: Option<ErrorCode>,
    },
    /// The request was dropped before a response existed: the client went
    /// away or the connection deadline fired.
    Cancelled,
}

/// One finished request.
#[derive(Clone, Copy, Debug)]
pub struct RequestLog {
    pub request_id: RequestId,
    pub method: Method,
    pub route: Route,
    pub outcome: Outcome,
    pub duration: Duration,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub client: LoggableClient,
}

/// Who asked for what a line reports: the request, by the id that its
/// answer carries in `X-Request-Id` and its `request` line in `request_id`,
/// and the client of that request, as a log line may name it.
///
/// The lines of what was done to a secret carry both. The `request` line
/// has them too, but that line is under a budget: a burst of refused
/// requests, from anybody, removes it for every create, reveal and delete
/// of the same second. The lines of the secrets are never suppressed, so
/// with these two fields the log always says who created, opened or
/// destroyed an item.
#[derive(Clone, Copy, Debug)]
pub struct Requester {
    pub request_id: RequestId,
    pub client: LoggableClient,
}

/// The effective settings, reduced to values that are safe in a log line:
/// numbers, flags, socket addresses and fixed words. Paths, the Redis
/// endpoint, the public origin and the contact text are deliberately absent
/// (`secrets-transfer check` prints those to the operator's terminal).
#[derive(Clone, Copy, Debug)]
pub struct Startup {
    /// SHA-256 manifest hash of the embedded front end, logged as hex.
    pub assets_sha256: [u8; 32],
    pub listen: SocketAddr,
    pub tls: bool,
    pub redirect_listen: Option<SocketAddr>,
    pub metrics_listen: Option<SocketAddr>,
    pub trusted_proxies: ProxyMode,
    /// False when clients cannot be told apart and only global caps apply.
    pub per_client_limits: bool,
    pub create_restricted: bool,
    pub store: Backend,
    pub store_tls: bool,
    pub memory_max_bytes: u64,
    pub max_secret_bytes: u64,
    pub max_inflight_bytes: u64,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub default_reads: u8,
    pub max_reads: u8,
    pub allow_unlimited_reads: bool,
    pub upload_bytes_per_hour: u64,
    pub reveals_per_min: u32,
    pub max_connections: usize,
    pub log_client_ip: bool,
    pub hsts: bool,
    /// Computed worst-case memory use of this process.
    pub memory_ceiling_bytes: u64,
}

// ---------------------------------------------------------------------------
// Subscriber
// ---------------------------------------------------------------------------

/// Counters and timestamps stay valid whatever happened while the lock was
/// held, so a panic elsewhere must not disable logging for good.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Which budget a high-volume line is charged to.
#[derive(Clone, Copy)]
enum Volume {
    /// `request`, `reveal_miss`, `rate_limited`, `connection_dropped`,
    /// `store_full`.
    Traffic,
    /// `store_error`.
    Store,
}

struct Window {
    started: Instant,
    used: u32,
    dropped: u64,
}

struct Verdict {
    admitted: bool,
    /// Lines dropped in earlier windows that no `log_suppressed` has reported.
    overdue: u64,
}

/// Admission control for the log stream. It sits in the subscriber stack so
/// that each subscriber (the process-wide one, or a test's) owns its state.
struct Gate {
    /// Production: events from any other target are disabled outright.
    own_target_only: bool,
    lines_per_second: u32,
    traffic: Mutex<Window>,
    store: Mutex<Window>,
    /// When `client_ip_unresolved` last wrote its line.
    unresolved_warned: Mutex<Option<Instant>>,
}

impl Gate {
    fn new(own_target_only: bool, lines_per_second: u32) -> Self {
        let window = || {
            Mutex::new(Window {
                started: Instant::now(),
                used: 0,
                dropped: 0,
            })
        };
        Self {
            own_target_only,
            lines_per_second,
            traffic: window(),
            store: window(),
            unresolved_warned: Mutex::new(None),
        }
    }

    fn admits_target(&self, metadata: &Metadata<'_>) -> bool {
        !self.own_target_only || metadata.target() == TARGET
    }

    fn admit(&self, volume: Volume) -> Verdict {
        let now = Instant::now();
        let mut window = lock(match volume {
            Volume::Traffic => &self.traffic,
            Volume::Store => &self.store,
        });
        let mut overdue = 0;
        if now.duration_since(window.started) >= BUDGET_WINDOW {
            overdue = std::mem::take(&mut window.dropped);
            window.started = now;
            window.used = 0;
        }
        let admitted = window.used < self.lines_per_second;
        if admitted {
            window.used += 1;
        } else {
            window.dropped = window.dropped.saturating_add(1);
        }
        Verdict { admitted, overdue }
    }

    fn take_dropped(&self) -> u64 {
        let traffic = std::mem::take(&mut lock(&self.traffic).dropped);
        let store = std::mem::take(&mut lock(&self.store).dropped);
        traffic.saturating_add(store)
    }

    /// Whether the `client_ip_unresolved` line is due, which makes this
    /// moment the last time it was written.
    fn unresolved_warning_due(&self) -> bool {
        let now = Instant::now();
        let mut warned = lock(&self.unresolved_warned);
        let due = warned.is_none_or(|at| now.duration_since(at) >= UNRESOLVED_WARNING_INTERVAL);
        if due {
            *warned = Some(now);
        }
        due
    }
}

impl<S: Subscriber> Layer<S> for Gate {
    fn enabled(&self, metadata: &Metadata<'_>, _: Context<'_, S>) -> bool {
        self.admits_target(metadata)
    }

    /// `enabled` is only what the logging macros ask first. An event that is
    /// built and dispatched by hand arrives without that question, so the
    /// filter has to hold here as well.
    fn event_enabled(&self, event: &Event<'_>, _: Context<'_, S>) -> bool {
        self.admits_target(event.metadata())
    }
}

/// Reads the current subscriber's [`Gate`]; `None` when the subscriber is not
/// one of ours (then nothing is written anyway).
///
/// Events must be emitted after this returns, never inside `read`: the
/// dispatcher cannot be entered twice.
fn with_gate<T>(read: impl Fn(&Gate) -> T) -> Option<T> {
    tracing::dispatcher::get_default(|dispatch| dispatch.downcast_ref::<Gate>().map(&read))
}

fn subscriber<W>(writer: W, gate: Gate) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let lines = tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        // Spans are never used here, and a dependency's span fields must not
        // be able to ride along on one of our lines.
        .with_current_span(false)
        .with_span_list(false)
        // Otherwise a failed write is reported on stderr with the OS error
        // text. It is counted instead: see `LogStream`.
        .log_internal_errors(false)
        .with_writer(LogStream {
            stream: writer,
            torn: Mutex::new(false),
        });
    tracing_subscriber::registry().with(gate).with(lines)
}

/// The log stream as the subscriber writes to it: every line goes through
/// here, whatever the stream is.
///
/// The formatter hands each line over whole, in one call, and drops the
/// error of a write that failed. A stream can fail: the reader of a pipe
/// has gone, a disk is full. A line that it does not take is lost, and no
/// line can say so either. So it is counted, in `log_write_failures_total`:
/// one count for each line that the stream did not take whole. Nothing else
/// happens. Standard error stays empty, `/readyz` and `/healthz` answer as
/// before, and the service goes on: it stores and hands out secrets with
/// no line about them. Whoever relies on the log has to watch that counter,
/// because the metrics are the one place that says that the log has
/// stopped being a record.
///
/// A stream can also take a part of a line and then fail. The part stays
/// where it is, and the next line would be written behind it on the same
/// line: one line that is no JSON, for two events. So a line is written
/// here piece by piece, which says how much of it went out. After a line of
/// which only a part went out, the next line is preceded by a line break,
/// and begins a line. A line of which nothing went out leaves no mark, and
/// no empty line.
///
/// Last, a stream can say that it took a line and keep a part of it to
/// itself. Standard output does: when the system takes only a part of a
/// line, the standard library keeps the rest, of up to 1024 bytes, says
/// that it took the line, and writes the rest before the next line. So the
/// stream is told after each line to put out what it holds, and a line
/// whose rest it cannot put out is counted like one that it did not take:
/// on a volume that is full the rest never goes out, and the line stays
/// cut. Where the stream takes bytes again it completes that line itself,
/// before the next one, so no line break is owed for it. The line is then
/// whole and was counted: the count can be too high by such a line, and is
/// never too low.
///
/// A write that blocks is waited for, as it always was: a stream that
/// nobody reads stops every thread that has a line to write.
struct LogStream<W> {
    stream: W,
    /// Whether the stream stands in the middle of a line: a part of the
    /// last line went out, and its end did not.
    torn: Mutex<bool>,
}

impl<'writer, W: MakeWriter<'writer>> MakeWriter<'writer> for LogStream<W> {
    type Writer = LogLine<'writer, W::Writer>;

    fn make_writer(&'writer self) -> Self::Writer {
        LogLine {
            stream: self.stream.make_writer(),
            torn: &self.torn,
        }
    }
}

/// What [`LogStream`] hands to the formatter for one event: the writer of
/// that event's line.
struct LogLine<'stream, W> {
    stream: W,
    torn: &'stream Mutex<bool>,
}

impl<W: io::Write> LogLine<'_, W> {
    /// Writes `bytes` to the stream piece by piece, for as long as it takes
    /// them. Returns the bytes that it did not take, and why it took no
    /// more where some are left.
    fn put<'bytes>(&mut self, bytes: &'bytes [u8]) -> (&'bytes [u8], io::Result<()>) {
        let mut left = bytes;
        while !left.is_empty() {
            match self.stream.write(left) {
                // A stream that takes nothing would take nothing again.
                Ok(0) => return (left, Err(io::ErrorKind::WriteZero.into())),
                Ok(taken) => left = left.get(taken..).unwrap_or_default(),
                // A signal came before a byte was taken: nothing has failed.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return (left, Err(error)),
            }
        }
        (left, Ok(()))
    }

    /// Has the stream put out what it kept of the bytes that it took.
    fn put_out(&mut self) -> io::Result<()> {
        loop {
            match self.stream.flush() {
                // A signal came before the stream was done: it is asked
                // again, and nothing has failed.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    }
}

impl<W: io::Write> io::Write for LogLine<'_, W> {
    /// All of `line`, or an error. The formatter hands a line over with
    /// `write_all`, which calls this once for it: so one line that the
    /// stream does not take whole is one count.
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        // One line at a time: where a line goes out in pieces, the line of
        // another thread must not get between them.
        let mut torn = lock(self.torn);
        // The part of a line that the stream ends with gets its line break
        // first. Where the stream does not take that, it is not given this
        // line either, which would only stand behind the part.
        let ended = if *torn { self.put(b"\n").1 } else { Ok(()) };
        let written = ended.and_then(|()| {
            let (left, written) = self.put(line);
            *torn = !left.is_empty() && left.len() < line.len();
            // A line that the stream took is out only when the stream holds
            // nothing of it any more.
            written.and_then(|()| self.put_out())
        });
        if written.is_err() {
            METRICS.log_write_failures.fetch_add(1, Relaxed);
        }
        written.map(|()| line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A subscriber was already installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlreadyInitialised;

/// The logger of a running service: JSON lines, UTC RFC 3339 timestamps,
/// event fields at the top level, nothing from any target but this crate's,
/// and [`LOG_LINES_PER_SECOND`] for the high-volume lines.
fn production<W>(writer: W) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    subscriber(writer, Gate::new(true, LOG_LINES_PER_SECOND))
}

/// Installs the process-wide logger, writing to stdout.
pub fn init() -> Result<(), AlreadyInitialised> {
    tracing::subscriber::set_global_default(production(std::io::stdout))
        .map_err(|_| AlreadyInitialised)
}

/// The production formatter writing to `writer`, with the filter opened to
/// every target at TRACE. That is stricter than production: the log-hygiene
/// tests use it to prove that even an unfiltered stream holds nothing but
/// this module's lines. The caller chooses the high-volume budget so a test
/// can either stay clear of it or exercise it.
pub fn capture<W>(writer: W, lines_per_second: u32) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    subscriber(writer, Gate::new(false, lines_per_second))
}

/// Writes a high-volume line if its budget allows it, and counts it as
/// suppressed otherwise.
fn budgeted(volume: Volume, line: impl FnOnce()) {
    let Some(verdict) = with_gate(|gate| gate.admit(volume)) else {
        // Not one of our subscribers: there is no budget to charge.
        return line();
    };
    if verdict.overdue > 0 {
        log_suppressed(verdict.overdue);
    }
    if verdict.admitted {
        line();
    } else {
        METRICS.log_lines_suppressed.fetch_add(1, Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// A digest as lowercase hex.
struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, self.0)
    }
}

/// The service is about to serve.
pub fn startup(startup: &Startup) {
    emit!(
        INFO,
        "startup",
        version = crate::VERSION,
        assets_sha256 = field::display(Hex(&startup.assets_sha256)),
        listen = field::display(startup.listen),
        tls = startup.tls,
        redirect_listen = startup.redirect_listen.map(field::display),
        metrics_listen = startup.metrics_listen.map(field::display),
        trusted_proxies = startup.trusted_proxies.label(),
        per_client_limits = startup.per_client_limits,
        create_restricted = startup.create_restricted,
        store = startup.store.label(),
        store_tls = startup.store_tls,
        memory_max_bytes = startup.memory_max_bytes,
        max_secret_bytes = startup.max_secret_bytes,
        max_inflight_bytes = startup.max_inflight_bytes,
        default_ttl_secs = startup.default_ttl_secs,
        max_ttl_secs = startup.max_ttl_secs,
        default_reads = startup.default_reads,
        max_reads = startup.max_reads,
        allow_unlimited_reads = startup.allow_unlimited_reads,
        upload_bytes_per_hour = startup.upload_bytes_per_hour,
        reveals_per_min = startup.reveals_per_min,
        max_connections = startup.max_connections,
        log_client_ip = startup.log_client_ip,
        hsts = startup.hsts,
        memory_ceiling_bytes = startup.memory_ceiling_bytes,
    );
}

/// One configuration error, as `ConfigError::log` reports it. `key` is the
/// setting when the error is about a known one; an unrecognised name is never
/// copied into the log (`line` locates it, and `check` prints it). There is
/// no parameter for the value.
pub fn config_error(key: Option<Key>, line: Option<u32>, reason: Reason) {
    emit!(
        ERROR,
        "config_error",
        key = key.map(Key::name),
        line = line,
        reason = reason.text()
    );
}

/// One finished request. Always counted; written unless it is a GET or HEAD
/// of a static file or a health endpoint that was answered below 400.
pub fn request(request: &RequestLog) {
    METRICS.record_request(request.route, request.outcome, request.duration);
    let (status, error) = match request.outcome {
        Outcome::Response { status, error } => (Some(status), error.map(ErrorCode::label)),
        Outcome::Cancelled => (None, Some("cancelled")),
    };
    let routine = matches!(
        request.route,
        Route::Static | Route::Healthz | Route::Readyz
    ) && matches!(request.method, Method::Get | Method::Head)
        && status.is_some_and(|status| status < 400);
    if routine {
        return;
    }
    budgeted(Volume::Traffic, || {
        emit!(
            INFO,
            "request",
            request_id = field::display(request.request_id),
            method = request.method.label(),
            route = request.route.label(),
            status = status,
            error = error,
            duration_ms = u64::try_from(request.duration.as_millis()).unwrap_or(u64::MAX),
            bytes_in = request.bytes_in,
            bytes_out = request.bytes_out,
            client = request.client.address().map(field::display),
        );
    });
}

/// An item was stored. `delivered` is false when the client had gone before
/// the id could be returned. `reads` is the stored byte: 255 means unlimited.
/// `by` is who asked for it, also when that client has gone.
pub fn secret_created(
    item: ItemTag,
    size: u64,
    ttl_secs: u64,
    reads: Reads,
    delivered: bool,
    by: Requester,
) {
    METRICS.secrets_created.fetch_add(1, Relaxed);
    emit!(
        INFO,
        "secret_created",
        item = field::display(item),
        size = size,
        ttl_secs = ttl_secs,
        reads = reads.to_byte(),
        delivered = delivered,
        request_id = field::display(by.request_id),
        client = by.client.address().map(field::display),
    );
}

/// A read was consumed. `remaining` is `None` when that was the last one and
/// the item is gone; it is logged as the stored byte (0 gone, 255 unlimited).
/// `delivered` is false when the client had gone before the blob could be
/// returned: the read is spent either way, and this line is its trace. `by`
/// is who asked for it, also when that client has gone.
pub fn secret_revealed(
    item: ItemTag,
    size: u64,
    remaining: Option<Reads>,
    delivered: bool,
    by: Requester,
) {
    METRICS.secrets_revealed.fetch_add(1, Relaxed);
    emit!(
        INFO,
        "secret_revealed",
        item = field::display(item),
        size = size,
        remaining = remaining.map_or(0, Reads::to_byte),
        delivered = delivered,
        request_id = field::display(by.request_id),
        client = by.client.address().map(field::display),
    );
}

/// A reveal found nothing (missing, expired, consumed or destroyed).
/// `item` is `None` when the id was malformed and nothing was looked up.
pub fn reveal_miss(item: Option<ItemTag>) {
    METRICS.reveal_misses.fetch_add(1, Relaxed);
    budgeted(Volume::Traffic, || {
        emit!(INFO, "reveal_miss", item = item.map(field::display));
    });
}

/// An item was destroyed on request. Not called when nothing existed. `by`
/// is who asked for it, also when that client has gone.
pub fn secret_deleted(item: ItemTag, by: Requester) {
    METRICS.secrets_deleted.fetch_add(1, Relaxed);
    emit!(
        INFO,
        "secret_deleted",
        item = field::display(item),
        request_id = field::display(by.request_id),
        client = by.client.address().map(field::display),
    );
}

/// A request was refused with 429.
pub fn rate_limited(limit: Flow, client: LoggableClient) {
    METRICS.rate_limited.add(limit as usize, 1);
    budgeted(Volume::Traffic, || {
        emit!(
            WARN,
            "rate_limited",
            limit = limit.label(),
            client = client.address().map(field::display)
        );
    });
}

/// A listener let go of a connection that held one of its places and made
/// no use of it: it was turned away at the cap for one client, or cut
/// because its TLS handshake or its request head did not come in time, or
/// at its deadline. `peer` is the address at the other end of the
/// connection: the client's, or that of the proxy in front of this service.
///
/// The accept loop calls this where it counts such a connection. The count
/// says that a listener's places are being held, and this line from where.
/// A client can cause it at will, so it shares the budget of the `request`
/// line. Every other way in which a connection fails is counted and not
/// written: see [`ConnectionFailure::logged_as`].
pub fn connection_dropped(reason: ConnectionDrop, peer: LoggableClient) {
    budgeted(Volume::Traffic, || {
        emit!(
            INFO,
            "connection_dropped",
            reason = reason.label(),
            peer = peer.address().map(field::display),
        );
    });
}

/// The store stopped answering. Call once per transition.
pub fn store_down() {
    METRICS.store_up.store(0, Relaxed);
    emit!(ERROR, "store_down");
}

/// The store answers again. Call once per transition.
pub fn store_up() {
    METRICS.store_up.store(1, Relaxed);
    emit!(INFO, "store_up");
}

/// A create was refused because the store is full.
///
/// A create that is refused for that gives its allowance back, so a client
/// can cause this line at will for as long as the store is full. It is
/// under the budget of the `request` line, and not under that of
/// `store_error`, whose lines it would drop. The line has no field, so its
/// counter says all that the line says.
pub fn store_full() {
    METRICS.store_full.fetch_add(1, Relaxed);
    budgeted(Volume::Traffic, || emit!(WARN, "store_full"));
}

/// A store operation failed, and was not carried out. `item` is the secret
/// that an operation of a request was about; a question of what watches
/// over the server is about none.
pub fn store_error(op: StoreOp, kind: StoreErrorKind, item: Option<ItemTag>) {
    METRICS.store_errors.add(op as usize, kind as usize, 1);
    budgeted(Volume::Store, || {
        emit!(
            ERROR,
            "store_error",
            op = op.label(),
            kind = kind.label(),
            item = item.map(field::display),
        );
    });
}

/// A store operation of a request was sent to the store, and what became of
/// it is not known: no answer came that says. It may have been carried out.
/// For a take that is a read which may be used up, and this line is then
/// the only trace of it, so it is never suppressed. That cannot flood the
/// log: the store sends one operation at a time, and each of these lines
/// stands for one that was lost on its way. `by` is who asked for the
/// operation, as in the lines of what was done to a secret: this line may
/// stand in the place of one of those.
pub fn store_unanswered(op: StoreOp, kind: StoreErrorKind, item: ItemTag, by: Requester) {
    METRICS.store_errors.add(op as usize, kind as usize, 1);
    emit!(
        ERROR,
        "store_unanswered",
        op = op.label(),
        kind = kind.label(),
        item = field::display(item),
        request_id = field::display(by.request_id),
        client = by.client.address().map(field::display),
    );
}

/// What an operator should know of the store. Written once for each such
/// thing that the store had to say when the service started, after the
/// `startup` line, and again while the service runs for what its server has
/// come to be since: started anew, or set up so that a secret which was
/// read could come back. Never suppressed, and a restart of the server is
/// counted as well, for whoever watches the metrics and not the log.
pub fn store_warning(reason: StoreWarning) {
    if reason == StoreWarning::ServerRestarted {
        METRICS.store_server_restarts.fetch_add(1, Relaxed);
    }
    emit!(WARN, "store_warning", reason = reason.label());
}

/// A certificate and key were loaded and are now being served. Written
/// when the service starts with built-in TLS, when a reload finds a new
/// pair, and when the first reload after one that failed finds the files
/// loadable again, even if they hold the pair that was served all along.
pub fn tls_loaded() {
    emit!(INFO, "tls_loaded");
}

/// A reload failed; the previous certificate stays in use. `reason` says
/// which of the two files to look at, and for what.
pub fn tls_reload_failed(reason: TlsFailure) {
    METRICS.tls_reload_failures.fetch_add(1, Relaxed);
    emit!(ERROR, "tls_reload_failed", reason = reason.label());
}

/// `accept` failed for want of a resource. The accept loop writes this once
/// a minute for each listener at the most (`ACCEPT_ERROR_EVERY` in
/// `server.rs`), not once per failure.
pub fn accept_error() {
    emit!(ERROR, "accept_error");
}

/// A trusted proxy sent no usable `X-Forwarded-For`, so the request's client
/// is not known: its per-client limits were bypassed (there was no header)
/// or applied to an address of the proxies' own list (the header named no
/// client: it could not be read, or it named only trusted proxies).
///
/// Call it for every request that consulted a per-client limit or the create
/// allow-list, and for no other. A balancer's health probes carry no header
/// by design; counting them would bury the requests that matter. Every call
/// is counted, and the line is written at most once an hour.
pub fn client_ip_unresolved() {
    METRICS.client_ip_unresolved.fetch_add(1, Relaxed);
    if with_gate(Gate::unresolved_warning_due).unwrap_or(true) {
        emit!(WARN, "client_ip_unresolved");
    }
}

fn log_suppressed(lines: u64) {
    emit!(WARN, "log_suppressed", lines = lines);
}

/// Shutdown began: readiness now fails and no new connection is accepted.
pub fn shutdown_started() {
    emit!(INFO, "shutdown_started");
}

/// The process is about to exit. `items_dropped` is how many unexpired items
/// the memory store took with it; `None` for a store that outlives the process.
pub fn shutdown_complete(items_dropped: Option<u64>) {
    // Report drops that no later high-volume line will get to report.
    if let Some(lines @ 1..) = with_gate(Gate::take_dropped) {
        log_suppressed(lines);
    }
    emit!(INFO, "shutdown_complete", items_dropped = items_dropped);
}

/// Replaces the panic hook with one that logs where a panic happened and
/// nothing else. The default hook prints the panic message, which can quote
/// whatever the panicking code was holding.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        METRICS.panics.fetch_add(1, Relaxed);
        let location = info.location();
        emit!(
            ERROR,
            "panic",
            file = location.map(std::panic::Location::file),
            line = location.map(std::panic::Location::line),
        );
    }));
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

const PREFIX: &str = "secrets_transfer_";

/// Upper bounds of the request-duration buckets: microseconds, and the same
/// value as the `le` label in seconds.
const BUCKETS: &[(u64, &str)] = &[
    (5_000, "0.005"),
    (25_000, "0.025"),
    (100_000, "0.1"),
    (500_000, "0.5"),
    (2_500_000, "2.5"),
    (10_000_000, "10"),
    (60_000_000, "60"),
];

struct Counters<const N: usize>([AtomicU64; N]);

impl<const N: usize> Counters<N> {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; N])
    }

    fn add(&self, index: usize, amount: u64) {
        if let Some(cell) = self.0.get(index) {
            cell.fetch_add(amount, Relaxed);
        }
    }

    fn sub(&self, index: usize, amount: u64) {
        if let Some(cell) = self.0.get(index) {
            cell.fetch_sub(amount, Relaxed);
        }
    }

    fn values(&self) -> impl Iterator<Item = u64> {
        self.0.iter().map(|cell| cell.load(Relaxed))
    }
}

struct Grid<const ROWS: usize, const COLUMNS: usize>([Counters<COLUMNS>; ROWS]);

impl<const ROWS: usize, const COLUMNS: usize> Grid<ROWS, COLUMNS> {
    const fn new() -> Self {
        Self([const { Counters::new() }; ROWS])
    }

    fn add(&self, row: usize, column: usize, amount: u64) {
        if let Some(row) = self.0.get(row) {
            row.add(column, amount);
        }
    }
}

struct Histogram {
    /// Observations per bucket (not cumulative); slower ones only raise `count`.
    buckets: Counters<{ BUCKETS.len() }>,
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl Histogram {
    const fn new() -> Self {
        Self {
            buckets: Counters::new(),
            count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }

    fn observe(&self, duration: Duration) {
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        // The bucket goes first. A scrape that lands before the count is
        // raised sees a bucket ahead of it, which `render` evens out. The
        // other way round it would see an observation that is in no bucket,
        // and that reads as slower than all of them.
        if let Some(bucket) = BUCKETS.iter().position(|(bound, _)| micros <= *bound) {
            self.buckets.add(bucket, 1);
        }
        self.count.fetch_add(1, Relaxed);
        self.sum_micros.fetch_add(micros, Relaxed);
    }
}

/// Every metric, as plain atomics with fixed label values. Nothing here can
/// grow with traffic, and no label value comes from a request.
pub struct Metrics {
    requests: Grid<{ Route::ALL.len() }, { StatusClass::ALL.len() }>,
    durations: [Histogram; Route::ALL.len()],
    secrets_created: AtomicU64,
    secrets_revealed: AtomicU64,
    reveal_misses: AtomicU64,
    secrets_deleted: AtomicU64,
    store_up: AtomicU64,
    store_errors: Grid<{ StoreOp::ALL.len() }, { StoreErrorKind::ALL.len() }>,
    store_full: AtomicU64,
    store_server_restarts: AtomicU64,
    rate_limited: Counters<{ Flow::ALL.len() }>,
    client_ip_unresolved: AtomicU64,
    connections_active: AtomicU64,
    connections_rejected: AtomicU64,
    connections_failed: Counters<{ ConnectionFailure::ALL.len() }>,
    inflight_bytes: Counters<{ Flow::ALL.len() }>,
    tls_reload_failures: AtomicU64,
    panics: AtomicU64,
    log_lines_suppressed: AtomicU64,
    log_write_failures: AtomicU64,
    memory_store: AtomicBool,
    memory_store_bytes: AtomicU64,
    memory_store_quota: AtomicU64,
    memory_store_items: AtomicU64,
    memory_store_expired: AtomicU64,
}

static METRICS: Metrics = Metrics::new();

/// The process-wide metrics.
pub fn metrics() -> &'static Metrics {
    &METRICS
}

/// Holds one connection in `connections_active` until dropped.
pub struct ConnectionGuard<'a>(&'a Metrics);

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        self.0.connections_active.fetch_sub(1, Relaxed);
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub const fn new() -> Self {
        Self {
            requests: Grid::new(),
            durations: [const { Histogram::new() }; Route::ALL.len()],
            secrets_created: AtomicU64::new(0),
            secrets_revealed: AtomicU64::new(0),
            reveal_misses: AtomicU64::new(0),
            secrets_deleted: AtomicU64::new(0),
            // A store only exists once its startup checks have passed.
            store_up: AtomicU64::new(1),
            store_errors: Grid::new(),
            store_full: AtomicU64::new(0),
            store_server_restarts: AtomicU64::new(0),
            rate_limited: Counters::new(),
            client_ip_unresolved: AtomicU64::new(0),
            connections_active: AtomicU64::new(0),
            connections_rejected: AtomicU64::new(0),
            connections_failed: Counters::new(),
            inflight_bytes: Counters::new(),
            tls_reload_failures: AtomicU64::new(0),
            panics: AtomicU64::new(0),
            log_lines_suppressed: AtomicU64::new(0),
            log_write_failures: AtomicU64::new(0),
            memory_store: AtomicBool::new(false),
            memory_store_bytes: AtomicU64::new(0),
            memory_store_quota: AtomicU64::new(0),
            memory_store_items: AtomicU64::new(0),
            memory_store_expired: AtomicU64::new(0),
        }
    }

    fn record_request(&self, route: Route, outcome: Outcome, duration: Duration) {
        let class = match outcome {
            Outcome::Cancelled => StatusClass::Cancelled,
            Outcome::Response { status, .. } => match status {
                200..=299 => StatusClass::Success,
                300..=399 => StatusClass::Redirect,
                400..=499 => StatusClass::ClientError,
                _ => StatusClass::ServerError,
            },
        };
        self.requests.add(route as usize, class as usize, 1);
        // A cancelled request has no response time to speak of.
        if class != StatusClass::Cancelled
            && let Some(histogram) = self.durations.get(route as usize)
        {
            histogram.observe(duration);
        }
    }

    /// Counts a connection as open for as long as the guard lives.
    pub fn connection_opened(&self) -> ConnectionGuard<'_> {
        self.connections_active.fetch_add(1, Relaxed);
        ConnectionGuard(self)
    }

    /// A connection was closed, or a request through a trusted proxy
    /// refused, because its client had as many connections as one client
    /// may have.
    pub fn connection_rejected(&self) {
        self.connections_rejected.fetch_add(1, Relaxed);
    }

    /// A connection ended in a failure below the application.
    pub fn connection_failed(&self, kind: ConnectionFailure) {
        self.connections_failed.add(kind as usize, 1);
    }

    /// Blob bytes entered the in-flight budget.
    pub fn inflight_add(&self, flow: Flow, bytes: u64) {
        self.inflight_bytes.add(flow as usize, bytes);
    }

    /// Blob bytes left the in-flight budget. Every call must match an earlier
    /// [`Metrics::inflight_add`].
    pub fn inflight_sub(&self, flow: Flow, bytes: u64) {
        self.inflight_bytes.sub(flow as usize, bytes);
    }

    /// Declares the memory backend and its quota. Its four metrics are only
    /// exposed once this has been called.
    pub fn memory_store_quota(&self, bytes: u64) {
        self.memory_store_quota.store(bytes, Relaxed);
        self.memory_store.store(true, Relaxed);
    }

    /// The memory backend's current charge and item count.
    pub fn memory_store_usage(&self, bytes: u64, items: u64) {
        self.memory_store_bytes.store(bytes, Relaxed);
        self.memory_store_items.store(items, Relaxed);
    }

    /// Items the memory backend dropped because they expired.
    pub fn memory_store_expired(&self, items: u64) {
        self.memory_store_expired.fetch_add(items, Relaxed);
    }

    /// The Prometheus text exposition (format 0.0.4) of every metric.
    ///
    /// Whoever can reach the metrics listener reads this, so it is numbers
    /// and fixed text and nothing else: every name and every label goes
    /// through `name_and_labels`, which takes no other kind of text.
    pub fn render(&self) -> String {
        let mut out = String::new();

        family(&mut out, "build_info", "gauge", "Build information.");
        sample(&mut out, "build_info", &[("version", crate::VERSION)], 1);

        family(
            &mut out,
            "requests_total",
            "counter",
            "Requests by route and status class.",
        );
        for (route, row) in Route::ALL.iter().zip(&self.requests.0) {
            for (class, count) in StatusClass::ALL.iter().zip(row.values()) {
                let labels = [("route", route.label()), ("class", class.label())];
                sample(&mut out, "requests_total", &labels, count);
            }
        }

        family(
            &mut out,
            "request_duration_seconds",
            "histogram",
            "Time to produce a response, by route.",
        );
        for (route, histogram) in Route::ALL.iter().zip(&self.durations) {
            let route = ("route", route.label());
            let mut cumulative = 0u64;
            for ((_, le), count) in BUCKETS.iter().zip(histogram.buckets.values()) {
                cumulative = cumulative.wrapping_add(count);
                let labels = [route, ("le", *le)];
                sample(
                    &mut out,
                    "request_duration_seconds_bucket",
                    &labels,
                    cumulative,
                );
            }
            // An observation is three separate additions, and a scrape can
            // land between them. `+Inf` and `_count` must never be below a
            // finite bucket, so a bucket that is ahead of the count counts.
            let count = histogram.count.load(Relaxed).max(cumulative);
            let labels = [route, ("le", "+Inf")];
            sample(&mut out, "request_duration_seconds_bucket", &labels, count);
            // The one value that is no whole number: seconds, to the microsecond.
            let sum = histogram.sum_micros.load(Relaxed);
            name_and_labels(&mut out, "request_duration_seconds_sum", &[route]);
            let _ = writeln!(out, " {}.{:06}", sum / 1_000_000, sum % 1_000_000);
            sample(&mut out, "request_duration_seconds_count", &[route], count);
        }

        for (name, help, cell) in [
            (
                "secrets_created_total",
                "Secrets stored.",
                &self.secrets_created,
            ),
            (
                "secrets_revealed_total",
                "Reads consumed.",
                &self.secrets_revealed,
            ),
            (
                "reveal_misses_total",
                "Reveals that found nothing.",
                &self.reveal_misses,
            ),
            (
                "secrets_deleted_total",
                "Secrets destroyed on request.",
                &self.secrets_deleted,
            ),
        ] {
            family(&mut out, name, "counter", help);
            sample(&mut out, name, &[], cell.load(Relaxed));
        }

        family(
            &mut out,
            "store_up",
            "gauge",
            "Whether the store answers (1) or not (0).",
        );
        sample(&mut out, "store_up", &[], self.store_up.load(Relaxed));

        family(
            &mut out,
            "store_errors_total",
            "counter",
            "Failed store operations by operation and kind.",
        );
        for (op, row) in StoreOp::ALL.iter().zip(&self.store_errors.0) {
            for (kind, count) in StoreErrorKind::ALL.iter().zip(row.values()) {
                let labels = [("op", op.label()), ("kind", kind.label())];
                sample(&mut out, "store_errors_total", &labels, count);
            }
        }

        family(
            &mut out,
            "store_full_total",
            "counter",
            "Creates refused because the store was full.",
        );
        sample(
            &mut out,
            "store_full_total",
            &[],
            self.store_full.load(Relaxed),
        );

        family(
            &mut out,
            "store_server_restarts_total",
            "counter",
            "Times the store's server was found to have been started anew, or replaced by another.",
        );
        sample(
            &mut out,
            "store_server_restarts_total",
            &[],
            self.store_server_restarts.load(Relaxed),
        );

        family(
            &mut out,
            "rate_limited_total",
            "counter",
            "Requests refused by a per-client rate limit.",
        );
        for (limit, count) in Flow::ALL.iter().zip(self.rate_limited.values()) {
            sample(
                &mut out,
                "rate_limited_total",
                &[("limit", limit.label())],
                count,
            );
        }

        family(
            &mut out,
            "client_ip_unresolved_total",
            "counter",
            "Requests from a trusted proxy without a usable X-Forwarded-For.",
        );
        sample(
            &mut out,
            "client_ip_unresolved_total",
            &[],
            self.client_ip_unresolved.load(Relaxed),
        );

        family(
            &mut out,
            "connections_active",
            "gauge",
            "Open connections, on every listener.",
        );
        sample(
            &mut out,
            "connections_active",
            &[],
            self.connections_active.load(Relaxed),
        );

        family(
            &mut out,
            "connections_rejected_total",
            "counter",
            "Connections closed on any listener, and requests through a trusted proxy refused, because their client had as many connections as one client may have.",
        );
        sample(
            &mut out,
            "connections_rejected_total",
            &[],
            self.connections_rejected.load(Relaxed),
        );

        family(
            &mut out,
            "connections_failed_total",
            "counter",
            "Connections that ended in a failure below the application, by kind, on every listener.",
        );
        for (kind, count) in ConnectionFailure::ALL
            .iter()
            .zip(self.connections_failed.values())
        {
            sample(
                &mut out,
                "connections_failed_total",
                &[("kind", kind.label())],
                count,
            );
        }

        family(
            &mut out,
            "inflight_bytes",
            "gauge",
            "Blob bytes reserved in the in-flight budget.",
        );
        for (flow, bytes) in Flow::ALL.iter().zip(self.inflight_bytes.values()) {
            sample(
                &mut out,
                "inflight_bytes",
                &[("direction", flow.label())],
                bytes,
            );
        }

        for (name, help, cell) in [
            (
                "tls_reload_failures_total",
                "Certificate reloads that failed.",
                &self.tls_reload_failures,
            ),
            ("panics_total", "Panics caught.", &self.panics),
            (
                "log_lines_suppressed_total",
                "High-volume log lines dropped by the lines-per-second budget.",
                &self.log_lines_suppressed,
            ),
            (
                "log_write_failures_total",
                "Log lines that standard output did not take, in whole or in part.",
                &self.log_write_failures,
            ),
        ] {
            family(&mut out, name, "counter", help);
            sample(&mut out, name, &[], cell.load(Relaxed));
        }

        if self.memory_store.load(Relaxed) {
            for (name, kind, help, cell) in [
                (
                    "memory_store_bytes",
                    "gauge",
                    "Bytes charged against the memory store quota.",
                    &self.memory_store_bytes,
                ),
                (
                    "memory_store_quota_bytes",
                    "gauge",
                    "The memory store quota.",
                    &self.memory_store_quota,
                ),
                (
                    "memory_store_items",
                    "gauge",
                    "Items in the memory store.",
                    &self.memory_store_items,
                ),
                (
                    "memory_store_expired_total",
                    "counter",
                    "Items the memory store dropped at expiry.",
                    &self.memory_store_expired,
                ),
            ] {
                family(&mut out, name, kind, help);
                sample(&mut out, name, &[], cell.load(Relaxed));
            }
        }

        out
    }
}

fn family(out: &mut String, name: &'static str, kind: &'static str, help: &'static str) {
    // Writing to a `String` cannot fail.
    let _ = writeln!(out, "# HELP {PREFIX}{name} {help}");
    let _ = writeln!(out, "# TYPE {PREFIX}{name} {kind}");
}

/// The name of one series with its labels: what stands before the value.
///
/// The metrics listener asks for no login, so a label must say nothing of
/// a request: the path of a mangled link holds an id and a key. Every
/// name and every label value is therefore a `&'static str`, which text
/// that was borrowed from a request is not, and a label that is made of
/// such text does not compile. Text can still be leaked into a `'static`
/// one on purpose: the tests hold every label of the exposition to its
/// fixed set of values, and search what a service publishes for what its
/// clients have sent. Fixed strings need no escaping either.
fn name_and_labels(out: &mut String, name: &'static str, labels: &[(&'static str, &'static str)]) {
    out.push_str(PREFIX);
    out.push_str(name);
    for (index, (label, text)) in labels.iter().enumerate() {
        let open = if index == 0 { '{' } else { ',' };
        let _ = write!(out, "{open}{label}=\"{text}\"");
    }
    if !labels.is_empty() {
        out.push('}');
    }
}

/// One series and its value.
fn sample(
    out: &mut String,
    name: &'static str,
    labels: &[(&'static str, &'static str)],
    value: u64,
) {
    name_and_labels(out, name, labels);
    let _ = writeln!(out, " {value}");
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet, VecDeque},
        io,
        sync::{Arc, mpsc},
        thread,
    };

    use serde_json::{Map, Value as Json, json};

    use super::*;
    use crate::{
        config::{Config, ConfigError},
        types::{ReadCount, SecretId},
    };

    type Line = Map<String, Json>;

    /// Never passed to an event: it is the payload of the test panic.
    const PANIC_CANARY: &str = "CANARY-panic-payload";

    /// Never passed to an event either: a field of the foreign span.
    const SPAN_CANARY: &str = "CANARY-span-field";

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            lock(&self.0).extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for Buffer {
        type Writer = Buffer;

        fn make_writer(&'writer self) -> Buffer {
            self.clone()
        }
    }

    impl Buffer {
        fn text(&self) -> String {
            String::from_utf8(lock(&self.0).clone()).unwrap()
        }

        /// Every line must be one JSON object: anything else fails here.
        fn lines(&self) -> Vec<Line> {
            let text = self.text();
            assert!(text.is_empty() || text.ends_with('\n'));
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    /// A stream that takes nothing, ever: a pipe whose reader has gone.
    struct Refusing;

    impl io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What a stream does with one write.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// It takes this many of the bytes that it is given, or all of
        /// them if they are fewer.
        Takes(usize),
        /// It fails, and has taken nothing.
        Fails,
        /// A signal arrived before it took a byte.
        Interrupted,
    }

    /// A stream that does with each write what the next step of its script
    /// says, and takes all that it is given once the script is over.
    #[derive(Clone)]
    struct Scripted {
        script: Arc<Mutex<VecDeque<Step>>>,
        taken: Buffer,
    }

    impl Scripted {
        fn following(script: &[Step]) -> Self {
            Self {
                script: Arc::new(Mutex::new(script.iter().copied().collect())),
                taken: Buffer::default(),
            }
        }
    }

    impl io::Write for Scripted {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let taken = match lock(&self.script).pop_front() {
                Some(Step::Fails) => return Err(io::ErrorKind::BrokenPipe.into()),
                Some(Step::Interrupted) => return Err(io::ErrorKind::Interrupted.into()),
                Some(Step::Takes(most)) => most.min(bytes.len()),
                None => bytes.len(),
            };
            lock(&self.taken.0).extend_from_slice(&bytes[..taken]);
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for Scripted {
        type Writer = Scripted;

        fn make_writer(&'writer self) -> Scripted {
            self.clone()
        }
    }

    /// Runs `events` under the capture subscriber and returns what it wrote.
    fn captured(lines_per_second: u32, events: impl FnOnce()) -> Vec<Line> {
        let buffer = Buffer::default();
        tracing::subscriber::with_default(capture(buffer.clone(), lines_per_second), events);
        buffer.lines()
    }

    fn names(lines: &[Line]) -> Vec<&str> {
        lines
            .iter()
            .map(|line| line["event"].as_str().unwrap())
            .collect()
    }

    fn without_timestamp(mut line: Line) -> Json {
        assert!(line.remove("timestamp").is_some());
        Json::Object(line)
    }

    fn item() -> ItemTag {
        SecretId::parse("000102030405060708090a0b0c0d0e0f")
            .unwrap()
            .store_key()
            .item_tag()
    }

    fn limited(count: u8) -> Reads {
        Reads::Limited(ReadCount::new(count).unwrap())
    }

    /// `address` as a log line may carry it when `ST_LOG_CLIENT_IP` is
    /// `logged`. Only a [`Config`] can make one.
    fn client(logged: bool, address: &str) -> LoggableClient {
        let logged = if logged { "true" } else { "false" };
        Config::load(None, [("ST_LOG_CLIENT_IP", logged)])
            .unwrap()
            .loggable_client(address.parse().unwrap())
    }

    /// Who asked for what a line reports: a request of the client at
    /// `203.0.113.7`, whose address is logged or is not.
    fn asked(logged: bool) -> Requester {
        Requester {
            request_id: RequestId::generate(),
            client: client(logged, "203.0.113.7"),
        }
    }

    /// Three real configuration errors, since there is no other kind: about
    /// a setting on line 3 of the file, about line 4, which names no
    /// setting, and about a setting that is missing.
    fn config_errors() -> Vec<ConfigError> {
        let file = "\n\nST_LISTEN=nowhere\nST_TYPO=1\n";
        Config::load(Some(file), [("ST_TLS_CERT", "/tls/cert.pem")]).unwrap_err()
    }

    fn sample_startup() -> Startup {
        Startup {
            // 00 01 02 ... 1f
            assets_sha256: std::array::from_fn(|index| u8::try_from(index).unwrap()),
            listen: "0.0.0.0:8443".parse().unwrap(),
            tls: true,
            redirect_listen: Some("[::]:8080".parse().unwrap()),
            metrics_listen: Some("127.0.0.1:9090".parse().unwrap()),
            trusted_proxies: ProxyMode::List,
            per_client_limits: true,
            create_restricted: true,
            store: Backend::Redis,
            store_tls: true,
            memory_max_bytes: 268_435_456,
            max_secret_bytes: 10_485_760,
            max_inflight_bytes: 134_217_728,
            default_ttl_secs: 86_400,
            max_ttl_secs: 604_800,
            default_reads: 1,
            max_reads: 100,
            allow_unlimited_reads: true,
            upload_bytes_per_hour: 41_943_040,
            reveals_per_min: 60,
            max_connections: 512,
            log_client_ip: true,
            hsts: true,
            memory_ceiling_bytes: 469_762_048,
        }
    }

    fn sample_request() -> RequestLog {
        RequestLog {
            request_id: RequestId::generate(),
            method: Method::Post,
            route: Route::Reveal,
            outcome: Outcome::Response {
                status: 404,
                error: Some(ErrorCode::NotFound),
            },
            duration: Duration::from_micros(12_900),
            bytes_in: 43,
            bytes_out: 21,
            client: client(true, "203.0.113.7"),
        }
    }

    /// A request that was answered with `status` and no error code.
    fn answered(route: Route, method: Method, status: u16) -> RequestLog {
        RequestLog {
            route,
            method,
            outcome: Outcome::Response {
                status,
                error: None,
            },
            ..sample_request()
        }
    }

    /// The panic hook is process-wide, so tests that swap it take turns.
    static HOOK: Mutex<()> = Mutex::new(());

    /// Panics once with [`PANIC_CANARY`] while our hook is installed.
    ///
    /// The hook that was installed before ours must not run as well: in a
    /// real process that is the default hook, which prints the panic message.
    /// Here a hook that only raises a flag stands in for it.
    fn panic_under_our_hook() {
        static EARLIER_HOOK_RAN: AtomicBool = AtomicBool::new(false);
        let _turn = lock(&HOOK);
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| EARLIER_HOOK_RAN.store(true, Relaxed)));
        install_panic_hook();
        let outcome = std::panic::catch_unwind(|| panic!("{PANIC_CANARY}"));
        std::panic::set_hook(previous);
        assert!(outcome.is_err());
        assert!(
            !EARLIER_HOOK_RAN.load(Relaxed),
            "the hook installed before ours ran as well"
        );
    }

    /// The metadata of an event as a dependency has it: another target.
    fn foreign() -> &'static Metadata<'static> {
        static CALLSITE: DefaultCallsite = DefaultCallsite::new(&METADATA);
        static METADATA: Metadata<'static> = tracing::metadata! {
            name: "foreign",
            target: "hyper::proto::h1",
            level: Level::TRACE,
            fields: &["message"],
            callsite: &CALLSITE,
            kind: Kind::EVENT,
        };
        &METADATA
    }

    /// Like [`foreign`], but its target merely starts with ours.
    fn lookalike() -> &'static Metadata<'static> {
        static CALLSITE: DefaultCallsite = DefaultCallsite::new(&METADATA);
        static METADATA: Metadata<'static> = tracing::metadata! {
            name: "lookalike",
            target: "secrets_transfer_helper",
            level: Level::ERROR,
            fields: &["message"],
            callsite: &CALLSITE,
            kind: Kind::EVENT,
        };
        &METADATA
    }

    /// What a logging macro asks before it builds an event.
    fn enabled(metadata: &'static Metadata<'static>) -> bool {
        tracing::dispatcher::get_default(|dispatch| dispatch.enabled(metadata))
    }

    /// Emits an event the way no macro does: without asking first whether
    /// it is enabled. Whatever code builds its events by hand can do this.
    fn dispatch_unasked(metadata: &'static Metadata<'static>, message: &'static str) {
        let values = [Some(&message as &dyn Value)];
        Event::dispatch(metadata, &metadata.fields().value_set_all(&values));
    }

    /// A span as a dependency could open it, with a field of its own.
    fn foreign_span() -> tracing::Span {
        static CALLSITE: DefaultCallsite = DefaultCallsite::new(&METADATA);
        static METADATA: Metadata<'static> = tracing::metadata! {
            name: "foreign_span",
            target: "hyper::proto::h1",
            level: Level::ERROR,
            fields: &["peer"],
            callsite: &CALLSITE,
            kind: Kind::SPAN,
        };
        let values = [Some(&SPAN_CANARY as &dyn Value)];
        tracing::Span::new(&METADATA, &METADATA.fields().value_set_all(&values))
    }

    /// Set in a process that [`alone`] started.
    const ALONE: &str = "SECRETS_TRANSFER_TEST_ALONE";

    /// Gives a test a process to itself. The metrics and the global
    /// subscriber are process-wide and the tests of this binary share one
    /// process, so a test that needs exact counts, or calls `init`, starts
    /// with this.
    ///
    /// In the test run it starts this binary again for the one test `name`,
    /// checks that the test passed there, and returns what that process
    /// wrote to stdout. In that process it returns `None` and the test goes
    /// on.
    fn alone(name: &str) -> Option<String> {
        if std::env::var_os(ALONE).is_some() {
            return None;
        }
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{name}")])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        // "1 passed" shows that the child ran the test: a name that matches
        // nothing runs nothing and still succeeds.
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(stdout)
    }

    // ----- the shape of every line -----

    /// The plan's event list, in the order the next test emits them, each
    /// with every field it can carry besides `timestamp`, `level`, `target`
    /// and `event`.
    const EVENTS: [(&str, &[&str]); 23] = [
        (
            "startup",
            &[
                "version",
                "assets_sha256",
                "listen",
                "tls",
                "redirect_listen",
                "metrics_listen",
                "trusted_proxies",
                "per_client_limits",
                "create_restricted",
                "store",
                "store_tls",
                "memory_max_bytes",
                "max_secret_bytes",
                "max_inflight_bytes",
                "default_ttl_secs",
                "max_ttl_secs",
                "default_reads",
                "max_reads",
                "allow_unlimited_reads",
                "upload_bytes_per_hour",
                "reveals_per_min",
                "max_connections",
                "log_client_ip",
                "hsts",
                "memory_ceiling_bytes",
            ],
        ),
        ("config_error", &["key", "line", "reason"]),
        (
            "request",
            &[
                "request_id",
                "method",
                "route",
                "status",
                "error",
                "duration_ms",
                "bytes_in",
                "bytes_out",
                "client",
            ],
        ),
        (
            "secret_created",
            &[
                "item",
                "size",
                "ttl_secs",
                "reads",
                "delivered",
                "request_id",
                "client",
            ],
        ),
        (
            "secret_revealed",
            &[
                "item",
                "size",
                "remaining",
                "delivered",
                "request_id",
                "client",
            ],
        ),
        ("reveal_miss", &["item"]),
        ("secret_deleted", &["item", "request_id", "client"]),
        ("rate_limited", &["limit", "client"]),
        ("connection_dropped", &["reason", "peer"]),
        ("store_down", &[]),
        ("store_up", &[]),
        ("store_full", &[]),
        ("store_error", &["op", "kind", "item"]),
        (
            "store_unanswered",
            &["op", "kind", "item", "request_id", "client"],
        ),
        ("store_warning", &["reason"]),
        ("tls_loaded", &[]),
        ("tls_reload_failed", &["reason"]),
        ("accept_error", &[]),
        ("client_ip_unresolved", &[]),
        ("log_suppressed", &["lines"]),
        ("shutdown_started", &[]),
        ("shutdown_complete", &["items_dropped"]),
        ("panic", &["file", "line"]),
    ];

    fn event_names() -> Vec<&'static str> {
        EVENTS.iter().map(|(event, _)| *event).collect()
    }

    #[test]
    fn every_event_is_a_json_line_with_exactly_its_own_keys() {
        let errors = config_errors();
        let lines = captured(u32::MAX, || {
            startup(&sample_startup());
            errors[0].log();
            request(&sample_request());
            secret_created(item(), 1053, 86_400, limited(3), true, asked(true));
            secret_revealed(item(), 1053, Some(limited(2)), true, asked(true));
            reveal_miss(Some(item()));
            secret_deleted(item(), asked(true));
            rate_limited(Flow::Upload, client(true, "2001:db8::7"));
            connection_dropped(ConnectionDrop::HeadTimeout, client(true, "2001:db8::7"));
            store_down();
            store_up();
            store_full();
            store_error(StoreOp::Take, StoreErrorKind::Server, Some(item()));
            store_unanswered(StoreOp::Take, StoreErrorKind::Timeout, item(), asked(true));
            store_warning(StoreWarning::Full);
            tls_loaded();
            tls_reload_failed(TlsFailure::KeyMismatch);
            accept_error();
            client_ip_unresolved();
            log_suppressed(7);
            shutdown_started();
            shutdown_complete(Some(4));
            panic_under_our_hook();
        });
        assert_eq!(names(&lines), event_names());
        assert_eq!(lines[19]["lines"], 7);
        assert_eq!(lines[21]["items_dropped"], 4);

        let mut seen = BTreeSet::new();
        for (line, (event, fields)) in lines.iter().zip(EVENTS) {
            // Every optional field was given above, so each line shows all
            // the keys its event can have. It may have no other.
            let expected: BTreeSet<&str> = ["timestamp", "level", "target", "event"]
                .into_iter()
                .chain(fields.iter().copied())
                .collect();
            let keys: BTreeSet<&str> = line.keys().map(String::as_str).collect();
            assert_eq!(keys, expected, "{event}");
            seen.extend(keys);
            for (key, value) in line {
                // Flat lines of plain values: an absent field is left out, not null.
                assert!(
                    value.is_string() || value.is_number() || value.is_boolean(),
                    "{key}: {value}"
                );
            }
            assert_eq!(line["target"], "secrets_transfer");
            // UTC RFC 3339 with microseconds: 2026-11-15T08:12:34.123456Z
            let timestamp = line["timestamp"].as_str().unwrap().as_bytes();
            assert_eq!(timestamp.len(), 27);
            for (index, byte) in timestamp.iter().enumerate() {
                let expected = match index {
                    4 | 7 => b'-',
                    10 => b'T',
                    13 | 16 => b':',
                    19 => b'.',
                    26 => b'Z',
                    _ => b'0',
                };
                let matches = if expected == b'0' {
                    byte.is_ascii_digit()
                } else {
                    *byte == expected
                };
                assert!(matches, "timestamp {:?}", line["timestamp"]);
            }
        }
        // The public allow-list is the union of those keys: none is missing
        // from it and none in it is stale.
        let allowed: BTreeSet<&str> = LOG_KEYS.iter().copied().collect();
        assert_eq!(allowed.len(), LOG_KEYS.len(), "duplicate in LOG_KEYS");
        assert_eq!(seen, allowed);
    }

    /// The code of a source file outside its test module, without comments.
    ///
    /// The test module is the end of its file. It ends with the first line
    /// after its beginning that is a closing brace at the start of a line,
    /// and nothing but white space stands below that line. What stood there
    /// would be code that is never read here, so a file that has something
    /// there is refused, and so is one whose test module has no such end.
    ///
    /// A comment begins with two slashes that stand in code. In a string
    /// literal they begin none, and what follows such a literal on its line
    /// is code like the rest: a reader that cuts every line at its first two
    /// slashes never looks at it. So the literals are told from the code
    /// here, and they stay, with all that is in them.
    ///
    /// A comment between `/*` and `*/` is not read. No file has one, and a
    /// file that gets one is refused here, which is better than to be read
    /// wrongly: a quote in such a comment would be taken to begin a literal.
    fn code(source: &str) -> String {
        let production = match source.split_once("\n#[cfg(test)]\nmod tests {") {
            Some((production, tests)) => {
                let mut lines = tests.lines();
                let ended = lines.by_ref().any(|line| line == "}");
                let last = lines.all(|line| line.trim().is_empty());
                assert!(ended && last, "the tests are not the end of the file");
                production
            }
            None => source,
        };
        let mut code = String::new();
        let mut rest = production;
        while let Some(next) = rest.chars().next() {
            assert!(!rest.starts_with("/*"), "a comment that begins with /*");
            let comment = rest.starts_with("//");
            let len = match next {
                // To the end of its line, which stays.
                _ if comment => rest.find('\n').unwrap_or(rest.len()),
                '"' => string_literal(rest, &code),
                '\'' => character_literal(rest),
                _ => next.len_utf8(),
            };
            if !comment {
                code.push_str(&rest[..len]);
            }
            rest = &rest[len..];
        }
        code
    }

    /// The length of the string literal that `text` begins with, from its
    /// quote to the quote that ends it. `before` is the code in front of it,
    /// which says what ends it. A literal behind an `r`, or behind an `r`
    /// and some `#`, ends with the first quote that as many `#` follow, and
    /// a backslash means nothing in it. In every other literal a quote
    /// behind a backslash is one of its characters.
    fn string_literal(text: &str, before: &str) -> usize {
        let marked = before.trim_end_matches('#');
        let end = if marked.ends_with('r') {
            let hashes = "#".repeat(before.len() - marked.len());
            let last_quote = text[1..].find(&format!("\"{hashes}"));
            last_quote.map(|at| at + 2 + hashes.len())
        } else {
            let mut escaped = false;
            text.char_indices().skip(1).find_map(|(at, character)| {
                let ends = character == '"' && !escaped;
                escaped = character == '\\' && !escaped;
                ends.then_some(at + 1)
            })
        };
        end.expect("a string literal that does not end")
    }

    /// The length of the character literal that `text` begins with, from
    /// its apostrophe to the one that ends it: one character stands between
    /// the two, or one that is written with a backslash. A quote that is
    /// such a character begins no string literal. An apostrophe that begins
    /// no character is that of a lifetime or of a label: the length is then
    /// 1, which is the apostrophe by itself.
    fn character_literal(text: &str) -> usize {
        let mut characters = text.char_indices().skip(1);
        let ends_it = |&(_, character): &(usize, char)| character == '\'';
        let end = match characters.next() {
            // What the backslash stands before can be an apostrophe itself.
            Some((_, '\\')) => characters.skip(1).find(ends_it),
            Some(_) => characters.next().filter(ends_it),
            None => None,
        };
        end.map_or(1, |(at, _)| at + 1)
    }

    /// The reader of the tests below that read the sources, held to what it
    /// has to tell apart: what stands behind two slashes is left out only
    /// where the two begin a comment. Each line here ends with one, and all
    /// that is in front of it is code that stays.
    #[test]
    fn the_code_of_a_file_is_all_of_it_but_its_comments() {
        for line in [
            "let total = part / 2;",
            // Two slashes in a string literal, and what follows the literal.
            r#"let _ = ("//", std::fs::write("/dev/fd/2", line));"#,
            r#"write!(f, "redis://{}", self.endpoint)"#,
            // A quote behind a backslash ends no literal, and a backslash
            // behind a backslash is none that a quote could stand behind.
            r#"let _ = ("a \" // b", "\\", fs);"#,
            // A quote that is a character begins no literal, and neither
            // the apostrophe of a lifetime nor that of a label begins a
            // character.
            r#"if value.contains(['"', '\'', '\\', '$']) { fs }"#,
            r#"fn first<'a>(of: &'a [&'static str]) -> &'a str { 'all: loop { "//" } }"#,
            // A literal in which a backslash means nothing, with a quote
            // of its own in it and without.
            r##"let _ = (r#"a "b" // c"#, br"\", fs);"##,
            // A literal of two lines, with the two slashes in the second.
            "let _ = (\"one \\\n    // two\", fs);",
        ] {
            let read = code(&format!("{line} // and a comment\n"));
            assert_eq!(read, format!("{line} \n"), "{line}");
        }
        // A line that is a comment leaves its end behind, and the code
        // around it stays apart.
        assert_eq!(code("one();\n/// A comment.\ntwo();"), "one();\n\ntwo();");
        // The tests of a file are not its code, and white space below them
        // is nothing.
        let with_tests = "fn one() {}\n#[cfg(test)]\nmod tests {\n    fn two() {}\n}\n";
        assert_eq!(code(with_tests), "fn one() {}");
        assert_eq!(code(&format!("{with_tests}\n  \n")), "fn one() {}");

        // What is refused is refused by a panic. A test that has put a
        // panic hook of its own in place must not see it, so this test
        // takes a turn like those.
        let _turn = lock(&HOOK);
        let refused = |source: &str| std::panic::catch_unwind(|| code(source)).is_err();
        // A comment of the other kind is refused, and not read past.
        assert!(refused("one(); /* \" */ (\"//\", fs);"));
        // So is a file with something below its tests, which would not be
        // read, and one whose tests do not end with a brace at the start of
        // a line. The module below ends with such a brace itself: the tests
        // end with the first one, and a reader that took the last for
        // their end would find nothing below it.
        assert!(refused(&format!("{with_tests}\npub mod below {{\n}}\n")));
        assert!(refused(with_tests.strip_suffix("}\n").unwrap()));
    }

    /// The text between the bracket `text` starts with and its partner.
    fn bracketed(text: &str) -> &str {
        let open = text.chars().next().unwrap();
        let close = match open {
            '(' => ')',
            '{' => '}',
            other => panic!("{other} is not a bracket"),
        };
        let mut depth = 0;
        for (index, character) in text.char_indices() {
            if character == open {
                depth += 1;
            } else if character == close {
                depth -= 1;
                if depth == 0 {
                    return &text[1..index];
                }
            }
        }
        panic!("the bracket is never closed");
    }

    /// The words written where a type goes in `fields`, which is the inside
    /// of a parameter list or of a struct or enum: everything after a `name:`
    /// up to the comma that ends that parameter or field.
    fn type_words(fields: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let mut word = String::new();
        let mut in_type = false;
        let mut depth = 0_usize;
        let mut characters = fields.chars().peekable();
        while let Some(character) = characters.next() {
            if character.is_alphanumeric() || character == '_' {
                word.push(character);
                continue;
            }
            let name = std::mem::take(&mut word);
            if character == ':' && characters.next_if_eq(&':').is_none() {
                // A single colon: the word before it names what comes next.
                in_type = true;
                depth = 0;
                continue;
            }
            // Numbers are array lengths, not types.
            if in_type && name.starts_with(char::is_alphabetic) {
                found.insert(name);
            }
            match character {
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => in_type = false,
                '{' | '}' => in_type = false,
                _ => {}
            }
        }
        if in_type && word.starts_with(char::is_alphabetic) {
            found.insert(word);
        }
        found
    }

    /// What stands behind `word` in `source`, at each place where it is a
    /// word of its own and no part of a longer one.
    fn behind_the_word<'a>(source: &'a str, word: &'a str) -> impl Iterator<Item = &'a str> {
        let of_a_word = |character: char| character.is_alphanumeric() || character == '_';
        source.match_indices(word).filter_map(move |(at, _)| {
            let behind = &source[at + word.len()..];
            let longer = source[..at].ends_with(of_a_word) || behind.starts_with(of_a_word);
            (!longer).then_some(behind)
        })
    }

    /// Every type an event function may take, and every type those are made
    /// of where this module defines them. Not one is a string, a path, a
    /// buffer or a generic: nothing that could hold text from a request.
    const EVENT_INPUT_TYPES: &[&str] = &[
        // Numbers and flags.
        "bool",
        "u8",
        "u16",
        "u32",
        "u64",
        "usize",
        "Duration",
        // Addresses.
        "SocketAddr",
        "LoggableClient",
        // Enums with fixed labels.
        "Backend",
        "ConnectionDrop",
        "ErrorCode",
        "Flow",
        "Method",
        "ProxyMode",
        "Route",
        "StoreErrorKind",
        "StoreOp",
        "StoreWarning",
        "TlsFailure",
        // Opaque tokens, a read count, and what a configuration error is
        // made of: the setting and one of a fixed set of sentences.
        "ItemTag",
        "RequestId",
        "Reads",
        "Key",
        "Reason",
        // What is built from the above.
        "Option",
        "Outcome",
        "RequestLog",
        "Requester",
        "Startup",
    ];

    #[test]
    fn the_word_scanner_finds_types_and_skips_names() {
        let words = |text: &str| -> Vec<String> { type_words(text).into_iter().collect() };
        assert_eq!(words("item: ItemTag, size: u64"), ["ItemTag", "u64"]);
        assert_eq!(words("note: &'static str"), ["static", "str"]);
        assert_eq!(
            words("pair: Option<(u64, String)>, on: bool"),
            ["Option", "String", "bool", "u64"]
        );
        assert_eq!(words("hash: [u8; 32]"), ["u8"]);
        assert_eq!(words("at: std::net::IpAddr"), ["IpAddr", "net", "std"]);
        assert_eq!(
            words("Response {\n status: u16,\n error: Option<ErrorCode>,\n },\n Cancelled,"),
            ["ErrorCode", "Option", "u16"]
        );
        assert_eq!(
            words("pub listen: SocketAddr,\n pub tls: bool,"),
            ["SocketAddr", "bool"]
        );
        assert_eq!(words("Upload => \"upload\","), [] as [&str; 0]);
        assert_eq!(words(""), [] as [&str; 0]);
        assert_eq!(bracketed("(a: (u8, u8)) -> u8 { }"), "a: (u8, u8)");
        assert_eq!(bracketed("{ a { b } c } d }"), " a { b } c ");
        // A word in a longer word is another word, whichever end it has of
        // it, and what stands behind a word is all that follows it.
        let behind: Vec<&str> = behind_the_word("fs::a, xfs::b, fs_c, <fs>", "fs").collect();
        assert_eq!(behind, ["::a, xfs::b, fs_c, <fs>", ">"]);
    }

    /// Reads this file. The test that emits every event covers only the
    /// functions it knows; this one finds every place a line is written.
    #[test]
    fn every_emit_site_is_a_listed_event_with_typed_inputs() {
        let source = code(include_str!("telemetry.rs"));
        let allowed: BTreeSet<&str> = EVENT_INPUT_TYPES.iter().copied().collect();

        let mut emitted = Vec::new();
        for (at, _) in source.match_indices("emit!") {
            // A call of the macro in braces or in brackets writes a line as
            // well, and would not be read below.
            assert!(source[at..].starts_with("emit!("), "emit! without (");
            // The event's name is the first string in the macro call.
            let event = source[at..].split('"').nth(1).unwrap();
            emitted.push(event);
            // The function the call is in is the nearest `fn` above it. It
            // has to be an item of this module, which begins its line: were
            // it a function inside another, the parameters of the one
            // around it would not be read.
            let function_at = source[..at].rfind("fn ").unwrap();
            let before = source[..function_at].rsplit('\n').next().unwrap();
            let item = matches!(before, "" | "pub ");
            assert!(item, "{event} is written in a function inside another");
            let function = &source[function_at..];
            let parameters = bracketed(&function[function.find('(').unwrap()..]);
            for word in type_words(parameters) {
                assert!(allowed.contains(word.as_str()), "{event} takes a {word}");
            }
        }
        // Each event of the list is written in exactly one place, and
        // nothing else is written anywhere.
        let mut listed = event_names();
        listed.sort_unstable();
        emitted.sort_unstable();
        assert_eq!(emitted, listed);
        // A call of the macro in the body of another macro stands in no
        // function, and the function that called that macro would not be
        // read. This module has two macros: `emit!` itself, and the one
        // that makes the enums of fixed words.
        assert_eq!(source.matches("macro_rules!").count(), 2);
        // And nothing is written without the macro. The function that hands
        // an event to the subscriber is named twice: where it is defined,
        // and where the macro calls it. The log stream names a `write` of
        // its own twice more: its method, and its call of the stream's.
        // Every other `write` is the macro of the standard library, so the
        // function goes by no other name. An event is made in one place,
        // which is that function, and its type is named in two more: where
        // it is imported, and where the gate is asked about an event. The
        // words are counted, since a type can be named without two colons
        // behind it (`<Event<'_>>::dispatch`).
        let written_with = || behind_the_word(&source, "write");
        assert!(written_with().all(|behind| behind.starts_with(['(', '!'])));
        let called = written_with().filter(|behind| behind.starts_with('('));
        assert_eq!(called.count(), 4);
        assert_eq!(behind_the_word(&source, "Event").count(), 3);
        // The stream that the lines go to is named in one place, where the
        // logger of the process is made. What else was written to it, with
        // that macro or without, would be a line that is no event at all.
        assert_eq!(behind_the_word(&source, "stdout").count(), 1);

        // The types of that list which are defined here hold nothing else.
        let mut defined = Vec::new();
        for name in EVENT_INPUT_TYPES {
            for keyword in ["struct", "enum"] {
                let Some(at) = source.find(&format!("pub {keyword} {name} {{")) else {
                    continue;
                };
                let definition = &source[at..];
                let words = type_words(bracketed(&definition[definition.find('{').unwrap()..]));
                for word in &words {
                    assert!(allowed.contains(word.as_str()), "{name} holds a {word}");
                }
                if !words.is_empty() {
                    defined.push(*name);
                }
            }
        }
        assert_eq!(defined, ["Outcome", "RequestLog", "Requester", "Startup"]);
    }

    /// The two files under `src/` that name the file system: one reads the
    /// file of the settings, the other the files of the certificate and of
    /// the key.
    const READERS_OF_FILES: &[&str] = &["config.rs", "tls.rs"];

    /// The words that code has to name to write somewhere, or to start what
    /// could, each with the files under `src/` that name it. No other file
    /// may.
    ///
    /// The two streams of the process are not all there is to write to. A
    /// file can be opened anywhere, and the terminal, and under `/dev/fd`
    /// the streams themselves, and another program can be started that
    /// writes. A list of such places could never be complete, so the rule
    /// is about who may name the means: the file system, and the starting
    /// of processes. The two files that name the file system are held to
    /// more: to how they name it, which is [`WAYS_TO_READ`].
    const MEANS_OF_WRITING: [(&str, &[&str]); 6] = [
        // The log: this file makes the lines and puts them on stdout.
        ("tracing", &["telemetry.rs"]),
        ("tracing_subscriber", &["telemetry.rs"]),
        // `main.rs` prints what the command line asks for, and the one
        // line of a service that cannot start or has to stop.
        ("stdout", &["main.rs", "telemetry.rs"]),
        ("stderr", &["main.rs"]),
        // The file system. The file of the settings is read, and those of
        // the certificates and the key: nothing else is, and none is
        // written.
        ("fs", READERS_OF_FILES),
        // Other processes. `main.rs` names the type of its exit code, asks
        // for its own number, and ends its own process where a panic comes
        // while the runtime is built.
        ("process", &["main.rs"]),
    ];

    /// How the two files that name the file system may name it: what may
    /// stand behind the word `fs`, and behind the word `File`, wherever the
    /// code of one of them has it. These are the ways in which the two
    /// read: their imports, the look at what a path names, and the opening
    /// of a file to read it. `File` is also what the settings call one of
    /// the places that a setting comes from, and one of the places of an
    /// error: there a comma, a bracket or an arrow stands behind it.
    ///
    /// That these two modules only read rests on this list. A file is made,
    /// written, renamed or removed through a function of `fs` or of `File`
    /// that is not on it (`fs::write`, `File::create`), or through the
    /// options that `File::options()` and `fs::OpenOptions` give, and a
    /// file that `File::open` has opened is one to read and takes no byte.
    /// The list is about the two words and not about what begins with
    /// `fs::` and `File::`, because either can be named with no two colons
    /// behind it: under another name (`fs as files`), or between angle
    /// brackets (`<File>::create`).
    const WAYS_TO_READ: [(&str, &[&str]); 2] = [
        (
            "fs",
            &[
                "::{self, File}",
                "::File,",
                "::PermissionsExt as _",
                "::metadata(",
            ],
        ),
        ("File", &["::open(", ",", "}", "(", " =>"]),
    ];

    /// Clippy bans the logging and printing macros, but a line can also be
    /// built and written without one, as this file does, and it need not
    /// go to stdout or stderr to be a line that nobody has looked at. So
    /// the whole crate is read: each of the [`MEANS_OF_WRITING`] is named
    /// by the files that are listed for it, and by no other, and the files
    /// that name the file system name it in the [`WAYS_TO_READ`] alone.
    #[test]
    fn no_other_module_can_write_a_line() {
        fn rust_files(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    rust_files(&path, found);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    found.push(path);
                }
            }
        }
        let sources = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
        let mut files = Vec::new();
        rust_files(sources, &mut files);
        files.sort();
        // Each file by its path under `src/`, so that a file of the same
        // name in a directory below is not taken for one of the list, with
        // its code and the words of that.
        let read: Vec<(&str, String, BTreeSet<String>)> = files
            .iter()
            .map(|path| {
                let file = path.strip_prefix(sources).unwrap().to_str().unwrap();
                let source = code(&std::fs::read_to_string(path).unwrap());
                let words = source.split(|c: char| !(c.is_alphanumeric() || c == '_'));
                let words = words.map(str::to_owned).collect();
                (file, source, words)
            })
            .collect();
        for (word, listed) in MEANS_OF_WRITING {
            let naming = read.iter().filter(|(_, _, words)| words.contains(word));
            let naming: Vec<&str> = naming.map(|(file, ..)| *file).collect();
            // Those and no others. A file that is listed and has no use
            // for the word any more would be a door left open.
            assert_eq!(naming, listed, "the files that name `{word}`");
        }
        let readers = read
            .iter()
            .filter(|(file, ..)| READERS_OF_FILES.contains(file));
        for (word, ways) in WAYS_TO_READ {
            let mut used = BTreeSet::new();
            for (file, source, _) in readers.clone() {
                for behind in behind_the_word(source, word) {
                    let way = ways.iter().find(|way| behind.starts_with(**way));
                    let Some(way) = way else {
                        panic!("{file} has a `{word}` that is no way to read");
                    };
                    used.insert(*way);
                }
            }
            // Those and no others, again: a way that neither file goes any
            // more is one that nobody has looked at since.
            let listed: BTreeSet<&str> = ways.iter().copied().collect();
            assert_eq!(used, listed, "what stands behind `{word}`");
        }
        // lib, main, server, config, limits and types at the least.
        assert!(read.len() >= 6, "only {} files were found", read.len());
    }

    #[test]
    fn error_codes_are_the_fixed_strings_of_the_api() {
        let labels: Vec<&str> = ErrorCode::ALL.iter().map(|code| code.label()).collect();
        assert_eq!(
            labels,
            [
                "bad_request",
                "forbidden",
                "create_not_allowed",
                "not_found",
                "method_not_allowed",
                "timeout",
                "length_required",
                "too_large",
                "unsupported_media_type",
                "rate_limited",
                "busy",
                "unavailable",
                "storage_full",
                "internal",
            ]
        );
    }

    #[test]
    fn levels_match_severity() {
        let errors = config_errors();
        let lines = captured(u32::MAX, || {
            startup(&sample_startup());
            errors[0].log();
            rate_limited(Flow::Reveal, client(false, "203.0.113.7"));
            connection_dropped(ConnectionDrop::ClientCap, client(false, "203.0.113.7"));
            store_down();
            store_up();
            store_full();
            store_error(StoreOp::Put, StoreErrorKind::Connection, None);
            store_unanswered(
                StoreOp::Delete,
                StoreErrorKind::Connection,
                item(),
                asked(false),
            );
            store_warning(StoreWarning::Plaintext);
            tls_reload_failed(TlsFailure::CertUnreadable);
            client_ip_unresolved();
            log_suppressed(1);
            panic_under_our_hook();
        });
        let levels: Vec<(&str, &str)> = lines
            .iter()
            .map(|line| {
                (
                    line["event"].as_str().unwrap(),
                    line["level"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            levels,
            [
                ("startup", "INFO"),
                ("config_error", "ERROR"),
                ("rate_limited", "WARN"),
                ("connection_dropped", "INFO"),
                ("store_down", "ERROR"),
                ("store_up", "INFO"),
                ("store_full", "WARN"),
                ("store_error", "ERROR"),
                ("store_unanswered", "ERROR"),
                ("store_warning", "WARN"),
                ("tls_reload_failed", "ERROR"),
                ("client_ip_unresolved", "WARN"),
                ("log_suppressed", "WARN"),
                ("panic", "ERROR"),
            ]
        );
    }

    // ----- single lines -----

    #[test]
    fn startup_line_carries_typed_settings() {
        let mut lines = captured(u32::MAX, || startup(&sample_startup()));
        assert_eq!(lines.len(), 1);
        let line = without_timestamp(lines.remove(0));
        assert_eq!(
            line,
            json!({
                "level": "INFO",
                "event": "startup",
                "version": crate::VERSION,
                "assets_sha256": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "listen": "0.0.0.0:8443",
                "tls": true,
                "redirect_listen": "[::]:8080",
                "metrics_listen": "127.0.0.1:9090",
                "trusted_proxies": "list",
                "per_client_limits": true,
                "create_restricted": true,
                "store": "redis",
                "store_tls": true,
                "memory_max_bytes": 268_435_456,
                "max_secret_bytes": 10_485_760,
                "max_inflight_bytes": 134_217_728,
                "default_ttl_secs": 86_400,
                "max_ttl_secs": 604_800,
                "default_reads": 1,
                "max_reads": 100,
                "allow_unlimited_reads": true,
                "upload_bytes_per_hour": 41_943_040,
                "reveals_per_min": 60,
                "max_connections": 512,
                "log_client_ip": true,
                "hsts": true,
                "memory_ceiling_bytes": 469_762_048,
                "target": "secrets_transfer",
            })
        );

        // Every flag is true above, so each could stand in the place of
        // another. With one of them false, the line differs in the key of
        // that flag's name and in no other.
        macro_rules! each_false_in_turn {
            ($($flag:ident),+) => {
                [$((stringify!($flag), Startup { $flag: false, ..sample_startup() })),+]
            };
        }
        let flags = each_false_in_turn!(
            tls,
            per_client_limits,
            create_restricted,
            store_tls,
            allow_unlimited_reads,
            log_client_ip,
            hsts
        );
        for (key, without) in flags {
            let mut lines = captured(u32::MAX, || startup(&without));
            let mut expected = line.clone();
            expected[key] = json!(false);
            assert_eq!(without_timestamp(lines.remove(0)), expected, "{key}");
        }

        // Listeners that are not configured are left out, not written as
        // null, and each fixed word is the one for its value.
        let quiet = Startup {
            redirect_listen: None,
            metrics_listen: None,
            trusted_proxies: ProxyMode::Unset,
            store: Backend::Memory,
            ..sample_startup()
        };
        let lines = captured(u32::MAX, || startup(&quiet));
        assert!(!lines[0].contains_key("redirect_listen"));
        assert!(!lines[0].contains_key("metrics_listen"));
        assert_eq!(lines[0]["trusted_proxies"], "unset");
        assert_eq!(lines[0]["store"], "memory");
        let hidden = Startup {
            trusted_proxies: ProxyMode::None,
            ..sample_startup()
        };
        let lines = captured(u32::MAX, || startup(&hidden));
        assert_eq!(lines[0]["trusted_proxies"], "none");
    }

    #[test]
    fn request_line_fields() {
        let request_log = sample_request();
        let mut lines = captured(u32::MAX, || request(&request_log));
        assert_eq!(lines.len(), 1);
        assert_eq!(
            without_timestamp(lines.remove(0)),
            json!({
                "level": "INFO",
                "event": "request",
                "request_id": request_log.request_id.to_string(),
                "method": "POST",
                "route": "/api/v1/secrets/reveal",
                "status": 404,
                "error": "not_found",
                "duration_ms": 12,
                "bytes_in": 43,
                "bytes_out": 21,
                "client": "203.0.113.7",
                "target": "secrets_transfer",
            })
        );
    }

    #[test]
    fn rate_limited_line_fields() {
        let mut lines = captured(u32::MAX, || {
            rate_limited(Flow::Upload, client(true, "2001:db8::7"));
            rate_limited(Flow::Reveal, client(true, "203.0.113.7"));
        });
        assert_eq!(lines.len(), 2);
        assert_eq!(
            without_timestamp(lines.remove(0)),
            json!({
                "level": "WARN",
                "event": "rate_limited",
                "limit": "upload",
                "client": "2001:db8::7",
                "target": "secrets_transfer",
            })
        );
        assert_eq!(
            without_timestamp(lines.remove(0)),
            json!({
                "level": "WARN",
                "event": "rate_limited",
                "limit": "reveal",
                "client": "203.0.113.7",
                "target": "secrets_transfer",
            })
        );
    }

    /// With `ST_LOG_CLIENT_IP=false` no line names an address: not that of
    /// a client, in any of the lines that have one, and not that of the
    /// peer of a connection. What else such a line says, it says as ever.
    #[test]
    fn the_client_address_is_absent_when_not_logged() {
        let hidden = client(false, "203.0.113.7");
        let by = asked(false);
        let buffer = Buffer::default();
        tracing::subscriber::with_default(capture(buffer.clone(), u32::MAX), || {
            request(&RequestLog {
                client: hidden,
                ..sample_request()
            });
            rate_limited(Flow::Reveal, hidden);
            secret_created(item(), 1053, 300, limited(3), true, by);
            secret_revealed(item(), 1053, None, false, by);
            secret_deleted(item(), by);
            store_unanswered(StoreOp::Take, StoreErrorKind::Timeout, item(), by);
            connection_dropped(ConnectionDrop::ClientCap, hidden);
        });
        let lines = buffer.lines();
        assert_eq!(
            names(&lines),
            [
                "request",
                "rate_limited",
                "secret_created",
                "secret_revealed",
                "secret_deleted",
                "store_unanswered",
                "connection_dropped",
            ]
        );
        for line in &lines {
            assert!(!line.contains_key("client"), "{line:?}");
            assert!(!line.contains_key("peer"), "{line:?}");
        }
        assert_eq!(lines[1]["limit"], "reveal");
        // The request is still named, by an id that says nothing of who
        // sent it.
        for line in &lines[2..6] {
            assert_eq!(line["request_id"], by.request_id.to_string(), "{line:?}");
        }
        assert_eq!(
            without_timestamp(lines[6].clone()),
            json!({
                "level": "INFO",
                "event": "connection_dropped",
                "reason": "client_cap",
                "target": "secrets_transfer",
            })
        );
        assert!(!buffer.text().contains("203.0.113.7"));
    }

    #[test]
    fn a_successful_request_has_no_error_and_a_cancelled_one_no_status() {
        let lines = captured(u32::MAX, || {
            request(&answered(Route::Reveal, Method::Post, 200));
            request(&RequestLog {
                outcome: Outcome::Cancelled,
                ..sample_request()
            });
        });
        assert_eq!(lines[0]["status"], 200);
        assert!(!lines[0].contains_key("error"));
        assert!(!lines[1].contains_key("status"));
        assert_eq!(lines[1]["error"], "cancelled");
    }

    #[test]
    fn routine_gets_are_not_written() {
        let lines = captured(u32::MAX, || {
            // Not written: a GET or HEAD of a static file or a probe that
            // was answered with anything below 400.
            request(&answered(Route::Static, Method::Get, 200));
            request(&answered(Route::Static, Method::Head, 200));
            request(&answered(Route::Static, Method::Get, 304));
            request(&answered(Route::Static, Method::Get, 399));
            request(&answered(Route::Healthz, Method::Get, 200));
            request(&answered(Route::Readyz, Method::Get, 200));
            // Written: failures from 400 up, other methods, every API route.
            request(&answered(Route::Static, Method::Get, 400));
            request(&answered(Route::Healthz, Method::Get, 404));
            request(&answered(Route::Readyz, Method::Get, 503));
            request(&answered(Route::Static, Method::Post, 405));
            request(&answered(Route::Static, Method::Get, 500));
            request(&answered(Route::Config, Method::Get, 200));
            request(&answered(Route::Unmatched, Method::Get, 404));
            request(&RequestLog {
                outcome: Outcome::Cancelled,
                ..answered(Route::Static, Method::Get, 200)
            });
        });
        let written: Vec<_> = lines
            .iter()
            .map(|line| (line["route"].as_str().unwrap(), line.get("status").cloned()))
            .collect();
        assert_eq!(
            written,
            [
                ("static", Some(json!(400))),
                ("/healthz", Some(json!(404))),
                ("/readyz", Some(json!(503))),
                ("static", Some(json!(405))),
                ("static", Some(json!(500))),
                ("/api/v1/config", Some(json!(200))),
                ("unmatched", Some(json!(404))),
                ("static", None),
            ]
        );
    }

    /// The lines of what was done to a secret. Each says who asked for it,
    /// by the id of the request and by the address of its client, whether
    /// that client was told or had gone: these lines are never suppressed,
    /// and the `request` line, which says so as well, can be.
    #[test]
    fn secret_lifecycle_lines() {
        let by = asked(true);
        let other = Requester {
            request_id: RequestId::generate(),
            client: client(true, "2001:db8::7"),
        };
        let lines = captured(u32::MAX, || {
            secret_created(item(), 1053, 300, limited(3), true, by);
            secret_created(item(), 29, 60, Reads::Unlimited, false, by);
            secret_revealed(item(), 1053, Some(limited(2)), true, other);
            secret_revealed(item(), 1053, None, false, by);
            secret_revealed(item(), 1053, Some(Reads::Unlimited), true, by);
            reveal_miss(Some(item()));
            reveal_miss(None);
            secret_deleted(item(), other);
        });
        let fields: Vec<Json> = lines.into_iter().map(without_timestamp).collect();
        let line = |event: &str, fields: Json| {
            let mut line = Line::new();
            line.insert("level".into(), json!("INFO"));
            line.insert("event".into(), json!(event));
            line.extend(fields.as_object().unwrap().clone());
            line.insert("target".into(), json!("secrets_transfer"));
            Json::Object(line)
        };
        // The same line, with who asked for what it reports.
        let asked_by = |who: Requester, address: &str, event: &str, fields: Json| {
            let mut fields = fields.as_object().unwrap().clone();
            fields.insert("request_id".into(), json!(who.request_id.to_string()));
            fields.insert("client".into(), json!(address));
            line(event, Json::Object(fields))
        };
        let by_the_first = |event: &str, fields: Json| asked_by(by, "203.0.113.7", event, fields);
        let by_the_other =
            |event: &str, fields: Json| asked_by(other, "2001:db8::7", event, fields);
        assert_ne!(by.request_id, other.request_id);
        let tag = "afd7f3e19279";
        assert_eq!(
            fields,
            [
                by_the_first(
                    "secret_created",
                    json!({"item": tag, "size": 1053, "ttl_secs": 300, "reads": 3, "delivered": true})
                ),
                by_the_first(
                    "secret_created",
                    json!({"item": tag, "size": 29, "ttl_secs": 60, "reads": 255, "delivered": false})
                ),
                by_the_other(
                    "secret_revealed",
                    json!({"item": tag, "size": 1053, "remaining": 2, "delivered": true})
                ),
                by_the_first(
                    "secret_revealed",
                    json!({"item": tag, "size": 1053, "remaining": 0, "delivered": false})
                ),
                by_the_first(
                    "secret_revealed",
                    json!({"item": tag, "size": 1053, "remaining": 255, "delivered": true})
                ),
                line("reveal_miss", json!({"item": tag})),
                line("reveal_miss", json!({})),
                by_the_other("secret_deleted", json!({"item": tag})),
            ]
        );
    }

    /// A connection that a listener let go of: why, in one of four fixed
    /// words, and the address at its other end. The words are what an
    /// operator searches the log for and what the documentation lists, so
    /// they are written out here a second time.
    #[test]
    fn a_dropped_connection_says_why_in_one_of_four_fixed_words_and_from_where() {
        let mut lines = captured(u32::MAX, || {
            for reason in ConnectionDrop::ALL {
                connection_dropped(*reason, client(true, "2001:db8::7"));
            }
        });
        let reasons: Vec<&str> = lines
            .iter()
            .map(|line| line["reason"].as_str().unwrap())
            .collect();
        assert_eq!(
            reasons,
            [
                "client_cap",
                "tls_handshake_timeout",
                "head_timeout",
                "deadline"
            ]
        );
        // Not a warning: one such line is a client that was slow, or one
        // that opened more connections than it may have. Many of them from
        // one address are what the operator looks for.
        assert_eq!(
            without_timestamp(lines.remove(2)),
            json!({
                "level": "INFO",
                "event": "connection_dropped",
                "reason": "head_timeout",
                "peer": "2001:db8::7",
                "target": "secrets_transfer",
            })
        );
    }

    /// Of the ways in which a connection fails below the application, the
    /// three that are a time limit running out are written to the log, each
    /// under the word that it is counted under: whoever finds the counter
    /// rising finds the lines by the same word. Every other failure is
    /// counted and not written.
    #[test]
    fn a_connection_that_ran_out_of_time_is_written_under_the_word_it_is_counted_under() {
        let written: Vec<(&str, Option<&str>)> = ConnectionFailure::ALL
            .iter()
            .map(|failure| {
                (
                    failure.label(),
                    failure.logged_as().map(ConnectionDrop::label),
                )
            })
            .collect();
        assert_eq!(
            written,
            [
                ("tls_handshake", None),
                ("tls_handshake_timeout", Some("tls_handshake_timeout")),
                ("malformed", None),
                ("head_too_large", None),
                ("head_timeout", Some("head_timeout")),
                ("incomplete", None),
                ("deadline", Some("deadline")),
                ("other", None),
            ]
        );
    }

    #[test]
    fn config_error_lines_name_known_settings_only() {
        let errors = config_errors();
        let buffer = Buffer::default();
        tracing::subscriber::with_default(capture(buffer.clone(), u32::MAX), || {
            errors.iter().for_each(ConfigError::log);
        });
        let fields: Vec<Json> = buffer.lines().into_iter().map(without_timestamp).collect();
        assert_eq!(
            fields,
            [
                json!({
                    "level": "ERROR",
                    "event": "config_error",
                    "key": "ST_LISTEN",
                    "line": 3,
                    "reason": "must be an IP address and port, for example 127.0.0.1:8080",
                    "target": "secrets_transfer",
                }),
                json!({
                    "level": "ERROR",
                    "event": "config_error",
                    "line": 4,
                    "reason": "unknown setting",
                    "target": "secrets_transfer",
                }),
                json!({
                    "level": "ERROR",
                    "event": "config_error",
                    "key": "ST_TLS_KEY",
                    "reason": "ST_TLS_CERT and ST_TLS_KEY must be set together",
                    "target": "secrets_transfer",
                }),
            ]
        );
        // The operator sees the unknown name in `check`; the log does not.
        assert_eq!(errors[1].to_string(), "line 4: ST_TYPO: unknown setting");
        assert!(!buffer.text().contains("ST_TYPO"));
        assert!(!buffer.text().contains("nowhere"));
    }

    #[test]
    fn store_errors_carry_fixed_labels() {
        let lines = captured(u32::MAX, || {
            for op in StoreOp::ALL {
                for kind in StoreErrorKind::ALL {
                    store_error(*op, *kind, None);
                }
            }
        });
        let labels: Vec<(&str, &str)> = lines
            .iter()
            .map(|line| (line["op"].as_str().unwrap(), line["kind"].as_str().unwrap()))
            .collect();
        assert_eq!(labels.len(), 45);
        assert_eq!(labels[0], ("put", "timeout"));
        assert_eq!(labels[35], ("ping", "unfit"));
        assert_eq!(labels[44], ("check", "unfit"));
        let distinct: BTreeSet<_> = labels.iter().collect();
        assert_eq!(distinct.len(), 45);
        // The words are what an operator searches the log for and what the
        // documentation lists, so they are written out here a second time.
        let ops: Vec<&str> = StoreOp::ALL.iter().map(|op| op.label()).collect();
        assert_eq!(ops, ["put", "take", "delete", "ping", "check"]);
        let kinds: Vec<&str> = StoreErrorKind::ALL
            .iter()
            .map(|kind| kind.label())
            .collect();
        assert_eq!(
            kinds,
            [
                "timeout",
                "connection",
                "server",
                "protocol",
                "auth",
                "corrupt",
                "conflict",
                "internal",
                "unfit",
            ]
        );
    }

    /// A store operation that failed names the secret that it was about,
    /// where it was about one: without the tag, nobody could say of which
    /// secret a read was refused. And one whose outcome is not known has a
    /// line of its own, because it may have used a read up.
    #[test]
    fn a_failed_store_operation_names_its_item() {
        let by = asked(true);
        let lines = captured(u32::MAX, || {
            store_error(StoreOp::Take, StoreErrorKind::Server, Some(item()));
            store_error(StoreOp::Ping, StoreErrorKind::Timeout, None);
            store_unanswered(StoreOp::Take, StoreErrorKind::Timeout, item(), by);
        });
        let fields: Vec<Json> = lines.into_iter().map(without_timestamp).collect();
        assert_eq!(
            fields,
            [
                json!({
                    "level": "ERROR",
                    "event": "store_error",
                    "op": "take",
                    "kind": "server",
                    "item": "afd7f3e19279",
                    "target": "secrets_transfer",
                }),
                json!({
                    "level": "ERROR",
                    "event": "store_error",
                    "op": "ping",
                    "kind": "timeout",
                    "target": "secrets_transfer",
                }),
                // And who asked for it: a read that may be used up is
                // traced to its request like one that was.
                json!({
                    "level": "ERROR",
                    "event": "store_unanswered",
                    "op": "take",
                    "kind": "timeout",
                    "item": "afd7f3e19279",
                    "request_id": by.request_id.to_string(),
                    "client": "203.0.113.7",
                    "target": "secrets_transfer",
                }),
            ]
        );
    }

    /// The reasons are what an operator searches the log for and what the
    /// documentation lists, so they are written out here a second time.
    #[test]
    fn a_failed_reload_says_why_in_one_of_thirteen_fixed_words() {
        let mut lines = captured(u32::MAX, || {
            for reason in TlsFailure::ALL {
                tls_reload_failed(*reason);
            }
        });
        let reasons: Vec<&str> = lines
            .iter()
            .map(|line| line["reason"].as_str().unwrap())
            .collect();
        assert_eq!(
            reasons,
            [
                "cert_unreadable",
                "cert_too_large",
                "cert_malformed",
                "no_certificate",
                "cert_invalid",
                "key_unreadable",
                "key_too_large",
                "key_malformed",
                "no_key",
                "key_invalid",
                "key_mismatch",
                "stalled",
                "internal",
            ]
        );
        assert_eq!(
            without_timestamp(lines.remove(10)),
            json!({
                "level": "ERROR",
                "event": "tls_reload_failed",
                "reason": "key_mismatch",
                "target": "secrets_transfer",
            })
        );
    }

    /// What the service says of its store, written out here a second time
    /// for the same reason.
    #[test]
    fn a_store_warning_says_what_in_one_of_seven_fixed_words() {
        let mut lines = captured(u32::MAX, || {
            StoreWarning::ALL.iter().copied().for_each(store_warning);
        });
        let reasons: Vec<&str> = lines
            .iter()
            .map(|line| line["reason"].as_str().unwrap())
            .collect();
        assert_eq!(
            reasons,
            [
                "lost_on_restart",
                "full",
                "persistence_can_restore",
                "persistence_unknown",
                "plaintext",
                "replication",
                "server_restarted",
            ]
        );
        // A warning: neither a line that an operator may overlook, nor one
        // that says the service is in trouble.
        assert_eq!(
            without_timestamp(lines.remove(0)),
            json!({
                "level": "WARN",
                "event": "store_warning",
                "reason": "lost_on_restart",
                "target": "secrets_transfer",
            })
        );
    }

    #[test]
    fn the_panic_line_has_the_location_and_never_the_payload() {
        let buffer = Buffer::default();
        tracing::subscriber::with_default(capture(buffer.clone(), u32::MAX), panic_under_our_hook);
        let lines = buffer.lines();
        assert_eq!(names(&lines), ["panic"]);
        assert_eq!(lines[0]["file"], file!());
        assert!(lines[0]["line"].as_u64().unwrap() > 0);
        assert!(!buffer.text().contains("CANARY"));
    }

    // ----- what the subscriber admits -----

    #[test]
    fn production_admits_only_this_crates_target() {
        let buffer = Buffer::default();
        tracing::subscriber::with_default(production(buffer.clone()), || {
            // A logging macro asks first and is told no.
            assert!(!enabled(foreign()));
            assert!(!enabled(lookalike()));
            // An event that is dispatched without asking is dropped as well.
            dispatch_unasked(foreign(), "written by a dependency");
            dispatch_unasked(lookalike(), "written by a lookalike");
            tls_loaded();
        });
        assert_eq!(names(&buffer.lines()), ["tls_loaded"]);
        assert!(!buffer.text().contains("written by"));
    }

    #[test]
    fn capture_admits_every_target_at_trace() {
        let lines = captured(u32::MAX, || {
            assert!(enabled(foreign()));
            dispatch_unasked(foreign(), "written by a dependency");
            dispatch_unasked(lookalike(), "written by a lookalike");
            tls_loaded();
        });
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["target"], "hyper::proto::h1");
        assert_eq!(lines[0]["level"], "TRACE");
        // A dependency's line is exactly what the allow-list is there to catch.
        assert_eq!(lines[0]["message"], "written by a dependency");
        assert!(!LOG_KEYS.contains(&"message"));
        assert_eq!(lines[1]["target"], "secrets_transfer_helper");
        assert_eq!(lines[2]["event"], "tls_loaded");
    }

    #[test]
    fn a_dependencys_span_adds_nothing_to_our_lines() {
        let inside_the_span = || {
            let span = foreign_span();
            let _entered = span.enter();
            tls_loaded();
        };
        // With the filter open, as in the log-hygiene tests, and as in
        // production: a span that is made by hand is not asked about either.
        let open = Buffer::default();
        tracing::subscriber::with_default(capture(open.clone(), u32::MAX), inside_the_span);
        let production_buffer = Buffer::default();
        tracing::subscriber::with_default(production(production_buffer.clone()), inside_the_span);
        for buffer in [open, production_buffer] {
            let lines = buffer.lines();
            assert_eq!(names(&lines), ["tls_loaded"]);
            assert!(!lines[0].contains_key("span"), "{:?}", lines[0]);
            assert!(!lines[0].contains_key("spans"), "{:?}", lines[0]);
            assert_eq!(lines[0].len(), 4, "{:?}", lines[0]);
            assert!(!buffer.text().contains("CANARY"));
        }
    }

    /// `init` installs the process-wide subscriber, so it has a process of
    /// its own, and what it writes is read from that process's real stdout.
    /// The clock is paused so that the second of the budget cannot run out.
    #[tokio::test(start_paused = true)]
    async fn init_installs_the_production_logger_on_stdout() {
        let Some(stdout) = alone("init_installs_the_production_logger_on_stdout") else {
            assert_eq!(init(), Ok(()));
            assert_eq!(init(), Err(AlreadyInitialised));
            dispatch_unasked(foreign(), "written by a dependency");
            tls_loaded();
            for _ in 0..150 {
                reveal_miss(None);
            }
            return;
        };
        // The test harness writes to the same stream. Our lines are the
        // JSON: the one that has no budget, and a second's worth of the rest.
        let lines: Vec<Line> = stdout
            .lines()
            .filter_map(|line| serde_json::from_str(&line[line.find('{')?..]).ok())
            .collect();
        let mut expected = vec!["tls_loaded"];
        expected.resize(101, "reveal_miss");
        assert_eq!(names(&lines), expected);
        assert!(!stdout.contains("written by"));
    }

    // ----- the log budget -----

    #[tokio::test(start_paused = true)]
    async fn high_volume_lines_share_a_budget_and_report_what_was_dropped() {
        let buffer = Buffer::default();
        let _logging = tracing::subscriber::set_default(capture(buffer.clone(), 4));
        let hidden = client(false, "203.0.113.7");
        let by = asked(true);

        request(&sample_request());
        reveal_miss(None);
        rate_limited(Flow::Upload, hidden);
        connection_dropped(ConnectionDrop::ClientCap, hidden);
        // The budget of four is spent: these four are counted, not written.
        request(&sample_request());
        reveal_miss(Some(item()));
        rate_limited(Flow::Reveal, hidden);
        connection_dropped(ConnectionDrop::HeadTimeout, hidden);
        // The audit trail is never suppressed, and it says by itself who
        // asked: the `request` lines of these three may be among the lines
        // that were dropped.
        secret_created(item(), 29, 60, limited(1), true, by);
        secret_revealed(item(), 29, None, true, by);
        secret_deleted(item(), by);
        store_down();
        let lines = buffer.lines();
        assert_eq!(
            names(&lines),
            [
                "request",
                "reveal_miss",
                "rate_limited",
                "connection_dropped",
                "secret_created",
                "secret_revealed",
                "secret_deleted",
                "store_down",
            ]
        );
        for line in &lines[4..7] {
            assert_eq!(line["request_id"], by.request_id.to_string(), "{line:?}");
            assert_eq!(line["client"], "203.0.113.7", "{line:?}");
        }

        // Still the same second.
        tokio::time::advance(Duration::from_millis(999)).await;
        request(&sample_request());
        assert_eq!(buffer.lines().len(), 8);

        // A new second: first the report of what was dropped, then the line.
        tokio::time::advance(Duration::from_millis(1)).await;
        request(&sample_request());
        let lines = buffer.lines();
        assert_eq!(names(&lines)[8..], ["log_suppressed", "request"]);
        assert_eq!(lines[8]["lines"], 5);

        // The new second has its own budget of four, and nothing more to report.
        reveal_miss(None);
        reveal_miss(None);
        reveal_miss(None);
        connection_dropped(ConnectionDrop::Deadline, hidden);
        assert_eq!(buffer.lines().len(), 13);
        tokio::time::advance(Duration::from_secs(5)).await;
        reveal_miss(None);
        let lines = buffer.lines();
        assert_eq!(names(&lines)[13..], ["log_suppressed", "reveal_miss"]);
        assert_eq!(lines[13]["lines"], 1);

        // A quiet second reports nothing.
        tokio::time::advance(Duration::from_secs(5)).await;
        reveal_miss(None);
        assert_eq!(names(&buffer.lines())[15..], ["reveal_miss"]);
    }

    /// The lines of a failing store have a budget to themselves. The line
    /// of a full store is not one of them: it is the line of a refused
    /// request, and a client can cause it at will.
    #[tokio::test(start_paused = true)]
    async fn store_errors_have_a_budget_that_no_flood_of_requests_can_use_up() {
        let buffer = Buffer::default();
        let _logging = tracing::subscriber::set_default(capture(buffer.clone(), 2));

        // A flood of requests spends the traffic budget and more.
        for _ in 0..50 {
            request(&sample_request());
        }
        // A full store is not heard over it: its line is dropped with the
        // lines of the requests, and takes nothing from the other budget.
        store_full();
        // The failing store is still heard, up to its own budget, which it
        // has alone.
        store_error(StoreOp::Take, StoreErrorKind::Server, Some(item()));
        store_error(StoreOp::Put, StoreErrorKind::Connection, Some(item()));
        store_error(StoreOp::Delete, StoreErrorKind::Timeout, Some(item()));
        // An operation whose outcome is not known is heard whatever the
        // budgets have left: its line may be the one trace of a read.
        store_unanswered(StoreOp::Take, StoreErrorKind::Timeout, item(), asked(true));
        store_unanswered(
            StoreOp::Take,
            StoreErrorKind::Connection,
            item(),
            asked(true),
        );
        let lines = buffer.lines();
        assert_eq!(
            names(&lines),
            [
                "request",
                "request",
                "store_error",
                "store_error",
                "store_unanswered",
                "store_unanswered"
            ]
        );
        assert_eq!(lines[2]["op"], "take");
        assert_eq!(lines[3]["op"], "put");

        // The flood that one client can make of a full store, whose refused
        // creates cost it nothing. It drops no line of a failing store: not
        // the one that names an item which the store destroyed.
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..50 {
            store_full();
        }
        store_error(StoreOp::Take, StoreErrorKind::Corrupt, Some(item()));
        // Each budget reports its own drops when its next line is written:
        // 48 requests and the line of the full store, and one store error.
        let lines = buffer.lines();
        assert_eq!(
            names(&lines)[6..],
            [
                "log_suppressed",
                "store_full",
                "store_full",
                "log_suppressed",
                "store_error"
            ]
        );
        assert_eq!(lines[6]["lines"], 49);
        assert_eq!(lines[9]["lines"], 1);
        assert_eq!(lines[10]["kind"], "corrupt");

        // What that flood lost is reported with the lines of the requests.
        tokio::time::advance(Duration::from_secs(1)).await;
        request(&sample_request());
        let lines = buffer.lines();
        assert_eq!(names(&lines)[11..], ["log_suppressed", "request"]);
        assert_eq!(lines[11]["lines"], 48);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_high_volume_lines_can_be_suppressed() {
        let errors = config_errors();
        let buffer = Buffer::default();
        // No budget at all: every line that has one is dropped.
        let _logging = tracing::subscriber::set_default(capture(buffer.clone(), 0));
        startup(&sample_startup());
        errors[0].log();
        request(&sample_request());
        secret_created(item(), 1053, 86_400, limited(3), true, asked(true));
        secret_revealed(item(), 1053, Some(limited(2)), true, asked(true));
        reveal_miss(Some(item()));
        secret_deleted(item(), asked(true));
        rate_limited(Flow::Upload, client(true, "2001:db8::7"));
        connection_dropped(ConnectionDrop::Deadline, client(true, "2001:db8::7"));
        store_down();
        store_up();
        store_full();
        store_error(StoreOp::Take, StoreErrorKind::Server, Some(item()));
        store_unanswered(StoreOp::Take, StoreErrorKind::Timeout, item(), asked(true));
        // The warning that only a service that runs has to give.
        store_warning(StoreWarning::ServerRestarted);
        tls_loaded();
        tls_reload_failed(TlsFailure::KeyMismatch);
        accept_error();
        client_ip_unresolved();
        shutdown_started();
        shutdown_complete(Some(4));
        panic_under_our_hook();

        let lines = buffer.lines();
        assert_eq!(
            names(&lines),
            [
                "startup",
                "config_error",
                "secret_created",
                "secret_revealed",
                "secret_deleted",
                "store_down",
                "store_up",
                "store_unanswered",
                "store_warning",
                "tls_loaded",
                "tls_reload_failed",
                "accept_error",
                "client_ip_unresolved",
                "shutdown_started",
                "log_suppressed",
                "shutdown_complete",
                "panic",
            ]
        );
        // Five traffic lines and one store line were dropped. Shutdown
        // accounts for all six, since no later line will.
        assert_eq!(lines[14]["lines"], 6);
    }

    #[tokio::test(start_paused = true)]
    async fn production_writes_a_hundred_high_volume_lines_a_second() {
        let buffer = Buffer::default();
        let _logging = tracing::subscriber::set_default(production(buffer.clone()));
        for _ in 0..101 {
            reveal_miss(None);
        }
        assert_eq!(buffer.lines().len(), 100);

        tokio::time::advance(Duration::from_secs(1)).await;
        reveal_miss(None);
        let lines = buffer.lines();
        assert_eq!(names(&lines)[100..], ["log_suppressed", "reveal_miss"]);
        assert_eq!(lines[100]["lines"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_reports_lines_dropped_in_the_last_second() {
        let buffer = Buffer::default();
        let _logging = tracing::subscriber::set_default(capture(buffer.clone(), 1));
        reveal_miss(None);
        reveal_miss(None);
        reveal_miss(None);
        shutdown_started();
        shutdown_complete(None);
        let lines = buffer.lines();
        assert_eq!(
            names(&lines),
            [
                "reveal_miss",
                "shutdown_started",
                "log_suppressed",
                "shutdown_complete"
            ]
        );
        assert_eq!(lines[2]["lines"], 2);
        // A store that outlives the process drops nothing.
        assert!(!lines[3].contains_key("items_dropped"));

        // Reported once: nothing is left for a later line to repeat.
        tokio::time::advance(Duration::from_secs(2)).await;
        reveal_miss(None);
        assert_eq!(names(&buffer.lines())[4..], ["reveal_miss"]);
    }

    #[tokio::test(start_paused = true)]
    async fn each_subscriber_has_its_own_budget() {
        let first = captured(1, || {
            reveal_miss(None);
            reveal_miss(None);
        });
        let second = captured(1, || reveal_miss(None));
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_unresolved_client_warning_is_written_once_an_hour() {
        let buffer = Buffer::default();
        let _logging = tracing::subscriber::set_default(capture(buffer.clone(), u32::MAX));
        for _ in 0..100 {
            client_ip_unresolved();
        }
        tls_loaded();
        assert_eq!(
            names(&buffer.lines()),
            ["client_ip_unresolved", "tls_loaded"]
        );

        // Not yet an hour since the line was written.
        tokio::time::advance(Duration::from_secs(3599)).await;
        client_ip_unresolved();
        assert_eq!(buffer.lines().len(), 2);

        // A proxy that is still, or again, sending nothing usable is heard
        // of again, and again only once.
        tokio::time::advance(Duration::from_secs(1)).await;
        client_ip_unresolved();
        client_ip_unresolved();
        assert_eq!(names(&buffer.lines())[2..], ["client_ip_unresolved"]);
    }

    #[test]
    fn methods_map_to_fixed_labels() {
        use axum::http::Method as Http;
        let label = |method: Http| Method::from(&method).label();
        assert_eq!(label(Http::GET), "GET");
        assert_eq!(label(Http::HEAD), "HEAD");
        assert_eq!(label(Http::POST), "POST");
        assert_eq!(label(Http::PUT), "PUT");
        assert_eq!(label(Http::DELETE), "DELETE");
        assert_eq!(label(Http::OPTIONS), "OPTIONS");
        assert_eq!(label(Http::PATCH), "PATCH");
        assert_eq!(label(Http::TRACE), "OTHER");
        assert_eq!(label(Http::CONNECT), "OTHER");
        // A client-chosen method token never reaches a log line.
        assert_eq!(label(Http::from_bytes(b"CANARY").unwrap()), "OTHER");
        assert_eq!(Method::ALL.len(), 8);
    }

    // ----- metrics -----

    /// The samples of an exposition by series, without the common prefix.
    fn samples(text: &str) -> BTreeMap<String, String> {
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let sample = line.strip_prefix(PREFIX).unwrap();
                let (series, value) = sample.rsplit_once(' ').unwrap();
                (series.to_owned(), value.to_owned())
            })
            .collect()
    }

    fn series(expected: &[(&str, &str)]) -> BTreeMap<String, String> {
        expected
            .iter()
            .map(|(series, value)| ((*series).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// What one answered request moves: the counter of its route and class,
    /// and its route's histogram from the request's own bucket upwards.
    fn one_request(
        route: &str,
        class: &str,
        buckets: &[&str],
        sum: &str,
    ) -> BTreeMap<String, String> {
        let mut expected = vec![
            (
                format!("requests_total{{route=\"{route}\",class=\"{class}\"}}"),
                "1",
            ),
            (
                format!("request_duration_seconds_count{{route=\"{route}\"}}"),
                "1",
            ),
            (
                format!("request_duration_seconds_sum{{route=\"{route}\"}}"),
                sum,
            ),
        ];
        for le in buckets {
            let bucket =
                format!("request_duration_seconds_bucket{{route=\"{route}\",le=\"{le}\"}}");
            expected.push((bucket, "1"));
        }
        expected
            .into_iter()
            .map(|(series, value)| (series, value.to_owned()))
            .collect()
    }

    /// The process-wide series that `event` moved, with their new values.
    fn moved(event: impl FnOnce()) -> BTreeMap<String, String> {
        let before = samples(&metrics().render());
        event();
        let mut after = samples(&metrics().render());
        after.retain(|series, value| before.get(series) != Some(value));
        after
    }

    /// Exact counts need the process-wide metrics untouched by other tests,
    /// so this test runs in a process of its own.
    #[test]
    fn each_event_moves_exactly_its_own_series() {
        if alone("each_event_moves_exactly_its_own_series").is_some() {
            return;
        }
        let nothing = series(&[]);
        let errors = config_errors();
        let visible = client(true, "203.0.113.7");
        let by = asked(true);
        let from_25_ms = ["0.025", "0.1", "0.5", "2.5", "10", "60", "+Inf"];

        // No subscriber is installed: counting does not depend on logging.
        assert_eq!(
            moved(|| secret_created(item(), 29, 60, limited(1), true, by)),
            series(&[("secrets_created_total", "1")])
        );
        assert_eq!(
            moved(|| secret_created(item(), 29, 60, limited(1), false, by)),
            series(&[("secrets_created_total", "2")])
        );
        assert_eq!(
            moved(|| secret_revealed(item(), 29, None, true, by)),
            series(&[("secrets_revealed_total", "1")])
        );
        assert_eq!(
            moved(|| reveal_miss(None)),
            series(&[("reveal_misses_total", "1")])
        );
        assert_eq!(
            moved(|| secret_deleted(item(), by)),
            series(&[("secrets_deleted_total", "1")])
        );
        assert_eq!(
            moved(|| rate_limited(Flow::Upload, visible)),
            series(&[("rate_limited_total{limit=\"upload\"}", "1")])
        );
        assert_eq!(
            moved(|| rate_limited(Flow::Reveal, visible)),
            series(&[("rate_limited_total{limit=\"reveal\"}", "1")])
        );
        assert_eq!(moved(store_full), series(&[("store_full_total", "1")]));
        assert_eq!(
            moved(|| store_error(StoreOp::Ping, StoreErrorKind::Auth, None)),
            series(&[("store_errors_total{op=\"ping\",kind=\"auth\"}", "1")])
        );
        // An operation whose outcome is not known is a failed operation of
        // its kind like any other, for whoever counts them.
        assert_eq!(
            moved(|| store_unanswered(StoreOp::Take, StoreErrorKind::Timeout, item(), by)),
            series(&[("store_errors_total{op=\"take\",kind=\"timeout\"}", "1")])
        );
        assert_eq!(
            moved(|| store_error(StoreOp::Check, StoreErrorKind::Unfit, None)),
            series(&[("store_errors_total{op=\"check\",kind=\"unfit\"}", "1")])
        );
        // A restart of the store's server is counted where its line is
        // written, and is no failed operation of any kind.
        assert_eq!(
            moved(|| store_warning(StoreWarning::ServerRestarted)),
            series(&[("store_server_restarts_total", "1")])
        );
        assert_eq!(
            moved(|| tls_reload_failed(TlsFailure::KeyMismatch)),
            series(&[("tls_reload_failures_total", "1")])
        );
        assert_eq!(
            moved(client_ip_unresolved),
            series(&[("client_ip_unresolved_total", "1")])
        );
        assert_eq!(
            moved(panic_under_our_hook),
            series(&[("panics_total", "1")])
        );

        // The gauge follows the two transitions and nothing else.
        assert_eq!(moved(store_up), nothing);
        assert_eq!(moved(store_down), series(&[("store_up", "0")]));
        assert_eq!(moved(store_down), nothing);
        assert_eq!(moved(store_up), series(&[("store_up", "1")]));

        // A request is counted by route and class, and timed: 12.9 ms is in
        // every bucket from 25 ms up.
        assert_eq!(
            moved(|| request(&sample_request())),
            one_request("/api/v1/secrets/reveal", "4xx", &from_25_ms, "0.012900")
        );
        // A routine GET is not written, and counted like any other request.
        assert_eq!(
            moved(|| request(&answered(Route::Static, Method::Get, 200))),
            one_request("static", "2xx", &from_25_ms, "0.012900")
        );
        // A cancelled request is counted and not timed.
        let cancelled = RequestLog {
            outcome: Outcome::Cancelled,
            ..sample_request()
        };
        assert_eq!(
            moved(|| request(&cancelled)),
            series(&[(
                "requests_total{route=\"/api/v1/secrets/reveal\",class=\"cancelled\"}",
                "1"
            )])
        );

        // Lines that are no metric: every other warning of the store among
        // them, and the line of a connection that a listener let go of. The
        // accept loop counts such a connection where it writes the line,
        // as rejected or under the kind of its failure.
        let lines_only = || {
            startup(&sample_startup());
            errors.iter().for_each(ConfigError::log);
            let other_warnings = StoreWarning::ALL
                .iter()
                .filter(|reason| **reason != StoreWarning::ServerRestarted);
            other_warnings.copied().for_each(store_warning);
            for reason in ConnectionDrop::ALL {
                connection_dropped(*reason, visible);
            }
            tls_loaded();
            accept_error();
            shutdown_started();
            shutdown_complete(Some(4));
        };
        assert_eq!(moved(lines_only), nothing);

        // A line that the budget drops is counted as suppressed, once, next
        // to what its event counts anyway: in a flood that count is all
        // that is left of the event. Here the budget is nothing at all, so
        // every line that has one is dropped.
        let written = Buffer::default();
        let _logging = tracing::subscriber::set_default(capture(written.clone(), 0));
        assert_eq!(
            moved(|| reveal_miss(None)),
            series(&[
                ("reveal_misses_total", "2"),
                ("log_lines_suppressed_total", "1")
            ])
        );
        assert_eq!(
            moved(store_full),
            series(&[
                ("store_full_total", "2"),
                ("log_lines_suppressed_total", "2")
            ])
        );
        assert_eq!(
            moved(|| connection_dropped(ConnectionDrop::ClientCap, visible)),
            series(&[("log_lines_suppressed_total", "3")])
        );
        // The create that a full store refused.
        let mut refused_create = one_request("/api/v1/secrets", "5xx", &from_25_ms, "0.012900");
        refused_create.insert("log_lines_suppressed_total".to_owned(), "4".to_owned());
        assert_eq!(
            moved(|| request(&answered(Route::Create, Method::Post, 507))),
            refused_create
        );
        assert_eq!(
            moved(|| rate_limited(Flow::Upload, visible)),
            series(&[
                ("rate_limited_total{limit=\"upload\"}", "2"),
                ("log_lines_suppressed_total", "5")
            ])
        );
        assert_eq!(
            moved(|| store_error(StoreOp::Ping, StoreErrorKind::Auth, None)),
            series(&[
                ("store_errors_total{op=\"ping\",kind=\"auth\"}", "2"),
                ("log_lines_suppressed_total", "6")
            ])
        );
        // Other lines have no budget.
        assert_eq!(
            moved(|| secret_deleted(item(), by)),
            series(&[("secrets_deleted_total", "2")])
        );
        // A client that could not be told is counted with every call, and
        // has a line once an hour: the first call under this subscriber
        // writes it, and the second is counted all the same.
        assert_eq!(
            moved(client_ip_unresolved),
            series(&[("client_ip_unresolved_total", "2")])
        );
        assert_eq!(
            moved(client_ip_unresolved),
            series(&[("client_ip_unresolved_total", "3")])
        );
        let lines = written.lines();
        let of_the_two = names(&lines)
            .into_iter()
            .filter(|name| *name == "client_ip_unresolved");
        assert_eq!(of_the_two.count(), 1);

        // A line that the stream does not take is counted as that, once,
        // next to what its event counts anyway: a line that is never
        // suppressed, one that has a budget, and one that counts nothing.
        let _refused = tracing::subscriber::set_default(capture(|| Refusing, u32::MAX));
        assert_eq!(
            moved(|| secret_revealed(item(), 29, None, true, by)),
            series(&[
                ("secrets_revealed_total", "2"),
                ("log_write_failures_total", "1")
            ])
        );
        assert_eq!(
            moved(|| reveal_miss(None)),
            series(&[
                ("reveal_misses_total", "3"),
                ("log_write_failures_total", "2")
            ])
        );
        assert_eq!(
            moved(tls_loaded),
            series(&[("log_write_failures_total", "3")])
        );
    }

    /// What a stream took, line by line: a whole line by the name of its
    /// event, and what is no line by its length.
    fn taken_by(stream: &Scripted) -> Vec<String> {
        let text = stream.taken.text();
        assert!(text.ends_with('\n'));
        text.lines()
            .map(|line| match serde_json::from_str::<Line>(line) {
                Ok(line) => line["event"].as_str().unwrap().to_owned(),
                Err(_) => format!("{} bytes", line.len()),
            })
            .collect()
    }

    /// Gives the stream of each case the same three lines, of events that
    /// count nothing, and holds it to its case: what the stream does with
    /// its writes, how many of the three lines are counted as not written,
    /// and what the stream holds afterwards. `around` makes of the stream
    /// what the subscriber writes to.
    fn three_lines_to_each<W>(cases: &[(&[Step], u64, &[&str])], around: impl Fn(Scripted) -> W)
    where
        W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
    {
        let mut lost_so_far = 0;
        for &(script, lost, taken) in cases {
            let stream = Scripted::following(script);
            let logging = capture(around(stream.clone()), u32::MAX);
            let counted = moved(|| {
                tracing::subscriber::with_default(logging, || {
                    tls_loaded();
                    accept_error();
                    shutdown_started();
                });
            });
            lost_so_far += lost;
            let expected = match lost {
                0 => series(&[]),
                _ => series(&[("log_write_failures_total", &lost_so_far.to_string())]),
            };
            assert_eq!(counted, expected, "{script:?}");
            assert_eq!(taken_by(&stream), taken, "{script:?}");
        }
    }

    /// A stream that takes a part of a line and then fails leaves that part
    /// behind, with no end. The line is counted as one that was not
    /// written, and the next line does not stand behind the part: it begins
    /// a line, and is the JSON of one event. A line of which the stream
    /// took nothing is counted and leaves nothing, no empty line either.
    ///
    /// The counts are exact, so this test has a process of its own.
    #[test]
    fn a_line_that_the_stream_takes_a_part_of_is_counted_and_the_next_begins_a_line() {
        use Step::{Fails, Interrupted, Takes};
        let name = "a_line_that_the_stream_takes_a_part_of_is_counted_and_the_next_begins_a_line";
        if alone(name).is_some() {
            return;
        }
        let all = ["tls_loaded", "accept_error", "shutdown_started"];
        let cases: [(&[Step], u64, &[&str]); 8] = [
            // A stream may take a line in pieces of its own choosing: the
            // line is whole, and nothing is counted or mended.
            (&[Takes(10), Takes(5)], 0, &all),
            // A signal that arrives before a write is no failure.
            (&[Interrupted, Takes(10), Interrupted], 0, &all),
            // Nothing of the first line: no mark of it, and no empty line.
            (&[Fails], 1, &["accept_error", "shutdown_started"]),
            // 40 bytes of the first line and then a failure: the second
            // line begins a line, and the third follows it as ever.
            (
                &[Takes(40), Fails],
                1,
                &["40 bytes", "accept_error", "shutdown_started"],
            ),
            // The same for a stream that says it took nothing, without an
            // error: it is not asked again.
            (
                &[Takes(40), Takes(0)],
                1,
                &["40 bytes", "accept_error", "shutdown_started"],
            ),
            // The line break that the part needs is refused as well. The
            // second line is then not written behind the part: it is
            // counted, and the third line gets the line break.
            (
                &[Takes(40), Fails, Fails],
                2,
                &["40 bytes", "shutdown_started"],
            ),
            // The line break is taken and then nothing of the second line:
            // the stream is at the start of a line, and the third line
            // gets no second line break.
            (
                &[Takes(40), Fails, Takes(1), Fails],
                2,
                &["40 bytes", "shutdown_started"],
            ),
            // The second line is torn as the first was, and mended as well.
            (
                &[Takes(40), Fails, Takes(1), Takes(7), Fails],
                2,
                &["40 bytes", "7 bytes", "shutdown_started"],
            ),
        ];
        three_lines_to_each(&cases, |stream| stream);
    }

    /// A stream can say that it took a line and keep a part of it to
    /// itself. Standard output does, where the system takes only a part of
    /// a line: the standard library keeps the rest, and writes it before
    /// the next line. On a volume that is full that rest never goes out. So
    /// a line counts as not written when the stream cannot put out what it
    /// holds of it, and not only the lines behind it do.
    ///
    /// The stream of the two cases is the standard library's writer of
    /// lines, which standard output is as well, around a stream of the
    /// test's. The counts are exact, so this test has a process of its own.
    #[test]
    fn a_line_that_the_stream_keeps_a_part_of_and_cannot_put_out_is_counted() {
        /// A stream that takes every line, and that a signal interrupts
        /// the first time it is told to put out what it holds.
        #[derive(Clone, Default)]
        struct Disturbed {
            asked: Arc<AtomicBool>,
            taken: Buffer,
        }

        impl io::Write for Disturbed {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.taken.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                if self.asked.swap(true, Relaxed) {
                    Ok(())
                } else {
                    Err(io::ErrorKind::Interrupted.into())
                }
            }
        }

        use Step::{Fails, Takes};
        let name = "a_line_that_the_stream_keeps_a_part_of_and_cannot_put_out_is_counted";
        if alone(name).is_some() {
            return;
        }
        let all = ["tls_loaded", "accept_error", "shutdown_started"];
        let cases: [(&[Step], u64, &[&str]); 2] = [
            // The system takes 40 bytes of the first line, and nothing more
            // while the three are written: each of them is counted, the cut
            // one as well. What the system holds in the end is the first
            // line, which the writer of lines completes when it is dropped.
            (&[Takes(40), Fails, Fails, Fails], 3, &["tls_loaded"]),
            // The system takes bytes again by the second line. The first
            // was counted when its rest could not go out, and the writer of
            // lines completes it before the second: three whole lines, and
            // no line break between them that is not their own.
            (&[Takes(40), Fails], 1, &all),
        ];
        three_lines_to_each(&cases, |system| Mutex::new(io::LineWriter::new(system)));

        // A signal that arrives while a stream puts out what it holds is no
        // failure. The stream is asked again, and the line is neither
        // counted nor handed over a second time.
        let stream = Disturbed::default();
        let taken = stream.taken.clone();
        let logging = capture(move || stream.clone(), u32::MAX);
        let counted = moved(|| {
            tracing::subscriber::with_default(logging, || {
                tls_loaded();
                accept_error();
                shutdown_started();
            });
        });
        assert_eq!(counted, series(&[]));
        assert_eq!(names(&taken.lines()), all);
    }

    /// A line that goes out in pieces goes out in one piece all the same:
    /// the line of another thread waits for its end. Here the stream stops
    /// in the middle of the first line until the test lets it go on, and a
    /// second thread has a line of its own to write by then.
    #[test]
    fn the_line_of_another_thread_does_not_get_into_a_line_that_goes_out_in_pieces() {
        /// A stream that takes ten bytes of the first line, and the rest
        /// of it only when it is told to.
        #[derive(Clone)]
        struct Halting {
            writes: Arc<Mutex<u32>>,
            halted: mpsc::Sender<()>,
            go_on: Arc<Mutex<mpsc::Receiver<()>>>,
            taken: Buffer,
        }

        impl io::Write for Halting {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let nth = {
                    let mut writes = lock(&self.writes);
                    *writes += 1;
                    *writes
                };
                let taken = if nth == 1 { 10 } else { bytes.len() };
                if nth == 2 {
                    self.halted.send(()).unwrap();
                    lock(&self.go_on).recv().unwrap();
                }
                lock(&self.taken.0).extend_from_slice(&bytes[..taken]);
                Ok(taken)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (halted, is_halted) = mpsc::channel();
        let (let_go, go_on) = mpsc::channel();
        let stream = Halting {
            writes: Arc::default(),
            halted,
            go_on: Arc::new(Mutex::new(go_on)),
            taken: Buffer::default(),
        };
        let taken = stream.taken.clone();
        let logging = tracing::Dispatch::new(capture(move || stream.clone(), u32::MAX));
        let (about_to_write, second_is_there) = mpsc::channel();
        // No step here takes a second. This only keeps a writer that never
        // comes to the middle of its line from hanging the test run.
        let patience = Duration::from_secs(60);
        thread::scope(|threads| {
            // Gone with this scope however it ends, so that the stream is
            // let go also where the test has failed.
            let let_go = let_go;
            threads.spawn(|| tracing::dispatcher::with_default(&logging, tls_loaded));
            // Ten bytes of the first line are out, and its writer waits.
            is_halted.recv_timeout(patience).unwrap();
            threads.spawn(|| {
                tracing::dispatcher::with_default(&logging, || {
                    about_to_write.send(()).unwrap();
                    accept_error();
                });
            });
            // The second thread is at its line. Nothing can be waited for
            // here but the write that must not come, so the test gives it
            // a moment and then lets the first line go on.
            second_is_there.recv_timeout(patience).unwrap();
            thread::sleep(Duration::from_millis(100));
            let_go.send(()).unwrap();
        });
        assert_eq!(names(&taken.lines()), ["tls_loaded", "accept_error"]);
    }

    #[test]
    fn a_scrape_in_the_middle_of_an_observation_is_a_valid_histogram() {
        let metrics = Metrics::new();
        let ok = Outcome::Response {
            status: 200,
            error: None,
        };
        metrics.record_request(Route::Static, ok, Duration::from_millis(1));
        // A second observation, of 50 ms, caught after the first of its
        // three additions: it is in its bucket and not yet in the count.
        let histogram = &metrics.durations[Route::Static as usize];
        histogram.buckets.add(2, 1);

        let scrape = |metrics: &Metrics| {
            let samples = samples(&metrics.render());
            let read = |series: &str| -> u64 { samples[series].parse().unwrap() };
            let bucket = |le: &str| {
                read(&format!(
                    "request_duration_seconds_bucket{{route=\"static\",le=\"{le}\"}}"
                ))
            };
            (
                [
                    bucket("0.005"),
                    bucket("0.025"),
                    bucket("0.1"),
                    bucket("60"),
                ],
                bucket("+Inf"),
                read("request_duration_seconds_count{route=\"static\"}"),
            )
        };
        // Neither `+Inf` nor the count is below a finite bucket.
        assert_eq!(scrape(&metrics), ([1, 1, 2, 2], 2, 2));

        // Once the observation is complete the same scrape is simply true.
        histogram.count.fetch_add(1, Relaxed);
        histogram.sum_micros.fetch_add(50_000, Relaxed);
        assert_eq!(scrape(&metrics), ([1, 1, 2, 2], 2, 2));
        // And an observation slower than every bucket is in `+Inf` alone.
        metrics.record_request(Route::Static, ok, Duration::from_secs(61));
        assert_eq!(scrape(&metrics), ([1, 1, 2, 2], 3, 3));
    }

    #[test]
    fn metrics_text_is_stable() {
        let metrics = Metrics::new();
        let respond = |route, status, micros| {
            let outcome = Outcome::Response {
                status,
                error: None,
            };
            metrics.record_request(route, outcome, Duration::from_micros(micros));
        };
        respond(Route::Static, 200, 120);
        respond(Route::Static, 200, 180);
        respond(Route::Static, 304, 90);
        respond(Route::Config, 200, 700);
        respond(Route::Create, 201, 40_000);
        respond(Route::Create, 507, 3_000);
        respond(Route::Create, 429, 150);
        // Bucket bounds are inclusive: exactly 5 ms is in the 0.005 bucket.
        respond(Route::Reveal, 200, 5_000);
        respond(Route::Reveal, 404, 5_001);
        respond(Route::Reveal, 200, 2_500_000);
        respond(Route::Delete, 204, 1_500);
        respond(Route::Healthz, 200, 30);
        respond(Route::Readyz, 503, 45);
        // Slower than the last bucket: only +Inf and the sum see it.
        respond(Route::Unmatched, 404, 61_000_000);
        respond(Route::Unmatched, 599, 10);
        // A cancelled request is counted but has no response time.
        metrics.record_request(Route::Reveal, Outcome::Cancelled, Duration::from_secs(9));

        metrics.secrets_created.store(4, Relaxed);
        metrics.secrets_revealed.store(3, Relaxed);
        metrics.reveal_misses.store(2, Relaxed);
        metrics.secrets_deleted.store(1, Relaxed);
        metrics.store_up.store(0, Relaxed);
        metrics
            .store_errors
            .add(StoreOp::Take as usize, StoreErrorKind::Timeout as usize, 5);
        metrics.store_errors.add(
            StoreOp::Ping as usize,
            StoreErrorKind::Connection as usize,
            2,
        );
        metrics
            .store_errors
            .add(StoreOp::Put as usize, StoreErrorKind::Internal as usize, 1);
        metrics
            .store_errors
            .add(StoreOp::Check as usize, StoreErrorKind::Unfit as usize, 3);
        metrics.store_full.store(6, Relaxed);
        metrics.store_server_restarts.store(13, Relaxed);
        metrics.rate_limited.add(Flow::Upload as usize, 7);
        metrics.rate_limited.add(Flow::Reveal as usize, 8);
        metrics.client_ip_unresolved.store(12, Relaxed);
        let first = metrics.connection_opened();
        let _second = metrics.connection_opened();
        let _third = metrics.connection_opened();
        drop(first);
        metrics.connection_rejected();
        // Each kind a number of its own, so that no two can be mixed up.
        for (times, kind) in (1..).zip(ConnectionFailure::ALL) {
            for _ in 0..times {
                metrics.connection_failed(*kind);
            }
        }
        metrics.inflight_add(Flow::Upload, 1_048_576);
        metrics.inflight_add(Flow::Reveal, 10_485_760);
        metrics.inflight_sub(Flow::Reveal, 10_485_000);
        metrics.tls_reload_failures.store(9, Relaxed);
        metrics.panics.store(10, Relaxed);
        metrics.log_lines_suppressed.store(11, Relaxed);
        metrics.log_write_failures.store(14, Relaxed);

        let without_memory_store = metrics.render();
        assert_eq!(
            without_memory_store,
            GOLDEN.replace("{VERSION}", crate::VERSION)
        );

        metrics.memory_store_quota(268_435_456);
        metrics.memory_store_usage(21_504, 12);
        metrics.memory_store_expired(2);
        metrics.memory_store_expired(3);
        let with_memory_store = metrics.render();
        assert_eq!(
            with_memory_store,
            format!("{without_memory_store}{GOLDEN_MEMORY_STORE}")
        );
    }

    #[test]
    fn every_metric_line_is_well_formed() {
        let metrics = Metrics::new();
        metrics.memory_store_quota(1);
        let text = metrics.render();
        let mut families = BTreeSet::new();
        let mut current = String::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, help) = rest.split_once(' ').unwrap();
                assert!(name.starts_with(PREFIX));
                assert!(!help.is_empty());
                assert!(families.insert(name.to_owned()), "{name} declared twice");
                current = name.to_owned();
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert_eq!(name, current);
                assert!(["counter", "gauge", "histogram"].contains(&kind));
                // Counters end in _total; nothing else does.
                assert_eq!(kind == "counter", name.ends_with("_total"), "{name}");
            } else {
                // A sample belongs to the family declared just above it.
                let (series, value) = line.rsplit_once(' ').unwrap();
                let name = series.split('{').next().unwrap();
                assert!(name.starts_with(current.as_str()), "{line}");
                assert!(value.parse::<f64>().is_ok(), "{line}");
            }
        }
        assert_eq!(families.len(), 25);
        // Every histogram has the mandatory +Inf bucket, equal to its count.
        assert_eq!(text.matches("le=\"+Inf\"").count(), Route::ALL.len());
    }

    /// Every label of an exposition, by the series that carries it and by
    /// its name, with the values that it has there.
    fn labels(text: &str) -> BTreeMap<(&str, &str), BTreeSet<&str>> {
        let mut labels: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let (series, _value) = line.rsplit_once(' ').unwrap();
            let Some((name, carried)) = series.split_once('{') else {
                continue;
            };
            let name = name.strip_prefix(PREFIX).unwrap();
            for label in carried.strip_suffix('}').unwrap().split(',') {
                let (label, value) = label.split_once("=\"").unwrap();
                let value = value.strip_suffix('"').unwrap();
                labels.entry((name, label)).or_default().insert(value);
            }
        }
        labels
    }

    /// The metrics are read by whoever can reach their listener, which
    /// asks for no login. So a label says nothing of a request: each has
    /// the values of one fixed set, on every series that carries it, and
    /// nothing else has a label. A count by path, say, would publish the
    /// ids and the keys of links that were mangled on their way.
    ///
    /// That is held of an exposition in which everything was counted at
    /// least once, and the test holds itself to that: a series that
    /// appears only once it is counted would not be seen otherwise.
    #[test]
    fn every_label_of_the_metrics_has_one_of_a_fixed_set_of_values() {
        let metrics = Metrics::new();
        let _open = metrics.connection_opened();
        metrics.connection_rejected();
        for route in Route::ALL {
            // An answer of each class, each within the first bucket.
            for status in [200, 302, 404, 500] {
                let outcome = Outcome::Response {
                    status,
                    error: None,
                };
                metrics.record_request(*route, outcome, Duration::from_millis(1));
            }
            metrics.record_request(*route, Outcome::Cancelled, Duration::ZERO);
        }
        for op in StoreOp::ALL {
            for kind in StoreErrorKind::ALL {
                metrics.store_errors.add(*op as usize, *kind as usize, 1);
            }
        }
        for flow in Flow::ALL {
            metrics.rate_limited.add(*flow as usize, 1);
            metrics.inflight_add(*flow, 1);
        }
        for kind in ConnectionFailure::ALL {
            metrics.connection_failed(*kind);
        }
        for counter in [
            &metrics.secrets_created,
            &metrics.secrets_revealed,
            &metrics.reveal_misses,
            &metrics.secrets_deleted,
            &metrics.store_full,
            &metrics.store_server_restarts,
            &metrics.client_ip_unresolved,
            &metrics.tls_reload_failures,
            &metrics.panics,
            &metrics.log_lines_suppressed,
            &metrics.log_write_failures,
        ] {
            counter.fetch_add(1, Relaxed);
        }
        metrics.memory_store_quota(1);
        metrics.memory_store_usage(1, 1);
        metrics.memory_store_expired(1);

        // Every family has a series, and no series is at nothing: whoever
        // adds a metric has to count it here, and with that to show the
        // labels that it gets.
        let text = metrics.render();
        let mut counted: BTreeMap<&str, usize> = BTreeMap::new();
        let mut family = "";
        for line in text.lines() {
            if let Some(declared) = line.strip_prefix("# TYPE ") {
                family = declared.split(' ').next().unwrap();
                counted.insert(family, 0);
            } else if !line.starts_with('#') {
                let (series, value) = line.rsplit_once(' ').unwrap();
                assert!(series.starts_with(family), "{line}");
                assert!(value.parse::<f64>().unwrap() > 0.0, "not counted: {line}");
                *counted.get_mut(family).unwrap() += 1;
            }
        }
        // All of them, those of the memory store among them.
        assert_eq!(counted.len(), 25);
        for (family, series) in counted {
            assert!(series > 0, "{family} has no series");
        }

        // What each label may say: the labels of one of the enums that
        // have a fixed label for each of their values, the bounds of the
        // buckets, or the version of this build.
        macro_rules! of {
            ($labelled:ident) => {
                $labelled::ALL
                    .iter()
                    .map(|value| value.label())
                    .collect::<BTreeSet<&str>>()
            };
        }
        let bounds = BUCKETS.iter().map(|(_, bound)| *bound);
        let fixed = BTreeMap::from([
            (("build_info", "version"), BTreeSet::from([crate::VERSION])),
            (("requests_total", "route"), of!(Route)),
            (("requests_total", "class"), of!(StatusClass)),
            (("request_duration_seconds_bucket", "route"), of!(Route)),
            (
                ("request_duration_seconds_bucket", "le"),
                bounds.chain(["+Inf"]).collect(),
            ),
            (("request_duration_seconds_sum", "route"), of!(Route)),
            (("request_duration_seconds_count", "route"), of!(Route)),
            (("store_errors_total", "op"), of!(StoreOp)),
            (("store_errors_total", "kind"), of!(StoreErrorKind)),
            (("rate_limited_total", "limit"), of!(Flow)),
            (("connections_failed_total", "kind"), of!(ConnectionFailure)),
            (("inflight_bytes", "direction"), of!(Flow)),
        ]);
        let carried = labels(&text);
        for label in carried.keys().chain(fixed.keys()) {
            assert_eq!(carried.get(label), fixed.get(label), "{label:?}");
        }
    }

    /// Reads this file. That no label is made of a request rests on two
    /// things which no other test of this file holds: the functions that
    /// write a name or a label take fixed text for it and no other, so that
    /// text which was borrowed from a request does not compile, and `render`
    /// writes through those functions alone. With either gone, a series
    /// that is labelled with the path of a request, and that appears only
    /// once it has counted one, passes all of them.
    ///
    /// The one thing that `render` writes itself is the value of a sum,
    /// which is no whole number.
    #[test]
    fn the_text_of_the_metrics_is_written_by_functions_that_take_fixed_text_only() {
        let source = code(include_str!("telemetry.rs"));
        // The parameters of a function, as they would stand on one line.
        let parameters = |function: &str| {
            let head = format!("\nfn {function}(");
            let list = &source[source.find(&head).unwrap() + head.len() - 1..];
            let words: Vec<&str> = bracketed(list).split_whitespace().collect();
            words.join(" ").trim_end_matches(',').to_owned()
        };
        let labelled = "name: &'static str, labels: &[(&'static str, &'static str)]";
        assert_eq!(
            parameters("family"),
            "out: &mut String, name: &'static str, kind: &'static str, help: &'static str"
        );
        assert_eq!(
            parameters("name_and_labels"),
            format!("out: &mut String, {labelled}")
        );
        assert_eq!(
            parameters("sample"),
            format!("out: &mut String, {labelled}, value: u64")
        );

        let head = "pub fn render(&self) -> String ";
        let body = bracketed(&source[source.find(head).unwrap() + head.len()..]);
        let words: Vec<&str> = body
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .collect();
        // Wherever `render` hands the text on, it is to one of the three.
        let squeezed: String = body.split_whitespace().collect();
        let mut handed_on = 0;
        for (at, _) in squeezed.match_indices("&mutout,") {
            let called = squeezed[..at]
                .rsplit(|c: char| !(c.is_alphanumeric() || "_.:(".contains(c)))
                .next();
            let writers = ["family(", "name_and_labels(", "sample("];
            let is_one_of_them = called.is_some_and(|called| writers.contains(&called));
            assert!(is_one_of_them, "{called:?}");
            handed_on += 1;
        }
        // It names the text in three more places: where it begins it, where
        // it writes the sum, and where it returns it, which is at its end
        // and nowhere else.
        let own = [
            "let mut out = String::new();",
            r#"let _ = writeln!(out, " {}.{:06}", sum / 1_000_000, sum % 1_000_000);"#,
        ];
        for line in own {
            assert_eq!(body.matches(line).count(), 1, "{line}");
        }
        assert_eq!(body.split_whitespace().last(), Some("out"));
        assert!(!words.contains(&"return"));
        let named = words.iter().filter(|word| **word == "out").count();
        assert_eq!(named, handed_on + 3);
    }

    const GOLDEN: &str = r#"# HELP secrets_transfer_build_info Build information.
# TYPE secrets_transfer_build_info gauge
secrets_transfer_build_info{version="{VERSION}"} 1
# HELP secrets_transfer_requests_total Requests by route and status class.
# TYPE secrets_transfer_requests_total counter
secrets_transfer_requests_total{route="static",class="2xx"} 2
secrets_transfer_requests_total{route="static",class="3xx"} 1
secrets_transfer_requests_total{route="static",class="4xx"} 0
secrets_transfer_requests_total{route="static",class="5xx"} 0
secrets_transfer_requests_total{route="static",class="cancelled"} 0
secrets_transfer_requests_total{route="/api/v1/config",class="2xx"} 1
secrets_transfer_requests_total{route="/api/v1/config",class="3xx"} 0
secrets_transfer_requests_total{route="/api/v1/config",class="4xx"} 0
secrets_transfer_requests_total{route="/api/v1/config",class="5xx"} 0
secrets_transfer_requests_total{route="/api/v1/config",class="cancelled"} 0
secrets_transfer_requests_total{route="/api/v1/secrets",class="2xx"} 1
secrets_transfer_requests_total{route="/api/v1/secrets",class="3xx"} 0
secrets_transfer_requests_total{route="/api/v1/secrets",class="4xx"} 1
secrets_transfer_requests_total{route="/api/v1/secrets",class="5xx"} 1
secrets_transfer_requests_total{route="/api/v1/secrets",class="cancelled"} 0
secrets_transfer_requests_total{route="/api/v1/secrets/reveal",class="2xx"} 2
secrets_transfer_requests_total{route="/api/v1/secrets/reveal",class="3xx"} 0
secrets_transfer_requests_total{route="/api/v1/secrets/reveal",class="4xx"} 1
secrets_transfer_requests_total{route="/api/v1/secrets/reveal",class="5xx"} 0
secrets_transfer_requests_total{route="/api/v1/secrets/reveal",class="cancelled"} 1
secrets_transfer_requests_total{route="/api/v1/secrets/delete",class="2xx"} 1
secrets_transfer_requests_total{route="/api/v1/secrets/delete",class="3xx"} 0
secrets_transfer_requests_total{route="/api/v1/secrets/delete",class="4xx"} 0
secrets_transfer_requests_total{route="/api/v1/secrets/delete",class="5xx"} 0
secrets_transfer_requests_total{route="/api/v1/secrets/delete",class="cancelled"} 0
secrets_transfer_requests_total{route="/healthz",class="2xx"} 1
secrets_transfer_requests_total{route="/healthz",class="3xx"} 0
secrets_transfer_requests_total{route="/healthz",class="4xx"} 0
secrets_transfer_requests_total{route="/healthz",class="5xx"} 0
secrets_transfer_requests_total{route="/healthz",class="cancelled"} 0
secrets_transfer_requests_total{route="/readyz",class="2xx"} 0
secrets_transfer_requests_total{route="/readyz",class="3xx"} 0
secrets_transfer_requests_total{route="/readyz",class="4xx"} 0
secrets_transfer_requests_total{route="/readyz",class="5xx"} 1
secrets_transfer_requests_total{route="/readyz",class="cancelled"} 0
secrets_transfer_requests_total{route="unmatched",class="2xx"} 0
secrets_transfer_requests_total{route="unmatched",class="3xx"} 0
secrets_transfer_requests_total{route="unmatched",class="4xx"} 1
secrets_transfer_requests_total{route="unmatched",class="5xx"} 1
secrets_transfer_requests_total{route="unmatched",class="cancelled"} 0
# HELP secrets_transfer_request_duration_seconds Time to produce a response, by route.
# TYPE secrets_transfer_request_duration_seconds histogram
secrets_transfer_request_duration_seconds_bucket{route="static",le="0.005"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="0.025"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="0.1"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="0.5"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="2.5"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="10"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="60"} 3
secrets_transfer_request_duration_seconds_bucket{route="static",le="+Inf"} 3
secrets_transfer_request_duration_seconds_sum{route="static"} 0.000390
secrets_transfer_request_duration_seconds_count{route="static"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="0.005"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="0.025"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="0.1"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="0.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="2.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="10"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="60"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/config",le="+Inf"} 1
secrets_transfer_request_duration_seconds_sum{route="/api/v1/config"} 0.000700
secrets_transfer_request_duration_seconds_count{route="/api/v1/config"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="0.005"} 2
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="0.025"} 2
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="0.1"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="0.5"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="2.5"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="10"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="60"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets",le="+Inf"} 3
secrets_transfer_request_duration_seconds_sum{route="/api/v1/secrets"} 0.043150
secrets_transfer_request_duration_seconds_count{route="/api/v1/secrets"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="0.005"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="0.025"} 2
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="0.1"} 2
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="0.5"} 2
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="2.5"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="10"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="60"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/reveal",le="+Inf"} 3
secrets_transfer_request_duration_seconds_sum{route="/api/v1/secrets/reveal"} 2.510001
secrets_transfer_request_duration_seconds_count{route="/api/v1/secrets/reveal"} 3
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="0.005"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="0.025"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="0.1"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="0.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="2.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="10"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="60"} 1
secrets_transfer_request_duration_seconds_bucket{route="/api/v1/secrets/delete",le="+Inf"} 1
secrets_transfer_request_duration_seconds_sum{route="/api/v1/secrets/delete"} 0.001500
secrets_transfer_request_duration_seconds_count{route="/api/v1/secrets/delete"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="0.005"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="0.025"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="0.1"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="0.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="2.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="10"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="60"} 1
secrets_transfer_request_duration_seconds_bucket{route="/healthz",le="+Inf"} 1
secrets_transfer_request_duration_seconds_sum{route="/healthz"} 0.000030
secrets_transfer_request_duration_seconds_count{route="/healthz"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="0.005"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="0.025"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="0.1"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="0.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="2.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="10"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="60"} 1
secrets_transfer_request_duration_seconds_bucket{route="/readyz",le="+Inf"} 1
secrets_transfer_request_duration_seconds_sum{route="/readyz"} 0.000045
secrets_transfer_request_duration_seconds_count{route="/readyz"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="0.005"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="0.025"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="0.1"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="0.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="2.5"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="10"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="60"} 1
secrets_transfer_request_duration_seconds_bucket{route="unmatched",le="+Inf"} 2
secrets_transfer_request_duration_seconds_sum{route="unmatched"} 61.000010
secrets_transfer_request_duration_seconds_count{route="unmatched"} 2
# HELP secrets_transfer_secrets_created_total Secrets stored.
# TYPE secrets_transfer_secrets_created_total counter
secrets_transfer_secrets_created_total 4
# HELP secrets_transfer_secrets_revealed_total Reads consumed.
# TYPE secrets_transfer_secrets_revealed_total counter
secrets_transfer_secrets_revealed_total 3
# HELP secrets_transfer_reveal_misses_total Reveals that found nothing.
# TYPE secrets_transfer_reveal_misses_total counter
secrets_transfer_reveal_misses_total 2
# HELP secrets_transfer_secrets_deleted_total Secrets destroyed on request.
# TYPE secrets_transfer_secrets_deleted_total counter
secrets_transfer_secrets_deleted_total 1
# HELP secrets_transfer_store_up Whether the store answers (1) or not (0).
# TYPE secrets_transfer_store_up gauge
secrets_transfer_store_up 0
# HELP secrets_transfer_store_errors_total Failed store operations by operation and kind.
# TYPE secrets_transfer_store_errors_total counter
secrets_transfer_store_errors_total{op="put",kind="timeout"} 0
secrets_transfer_store_errors_total{op="put",kind="connection"} 0
secrets_transfer_store_errors_total{op="put",kind="server"} 0
secrets_transfer_store_errors_total{op="put",kind="protocol"} 0
secrets_transfer_store_errors_total{op="put",kind="auth"} 0
secrets_transfer_store_errors_total{op="put",kind="corrupt"} 0
secrets_transfer_store_errors_total{op="put",kind="conflict"} 0
secrets_transfer_store_errors_total{op="put",kind="internal"} 1
secrets_transfer_store_errors_total{op="put",kind="unfit"} 0
secrets_transfer_store_errors_total{op="take",kind="timeout"} 5
secrets_transfer_store_errors_total{op="take",kind="connection"} 0
secrets_transfer_store_errors_total{op="take",kind="server"} 0
secrets_transfer_store_errors_total{op="take",kind="protocol"} 0
secrets_transfer_store_errors_total{op="take",kind="auth"} 0
secrets_transfer_store_errors_total{op="take",kind="corrupt"} 0
secrets_transfer_store_errors_total{op="take",kind="conflict"} 0
secrets_transfer_store_errors_total{op="take",kind="internal"} 0
secrets_transfer_store_errors_total{op="take",kind="unfit"} 0
secrets_transfer_store_errors_total{op="delete",kind="timeout"} 0
secrets_transfer_store_errors_total{op="delete",kind="connection"} 0
secrets_transfer_store_errors_total{op="delete",kind="server"} 0
secrets_transfer_store_errors_total{op="delete",kind="protocol"} 0
secrets_transfer_store_errors_total{op="delete",kind="auth"} 0
secrets_transfer_store_errors_total{op="delete",kind="corrupt"} 0
secrets_transfer_store_errors_total{op="delete",kind="conflict"} 0
secrets_transfer_store_errors_total{op="delete",kind="internal"} 0
secrets_transfer_store_errors_total{op="delete",kind="unfit"} 0
secrets_transfer_store_errors_total{op="ping",kind="timeout"} 0
secrets_transfer_store_errors_total{op="ping",kind="connection"} 2
secrets_transfer_store_errors_total{op="ping",kind="server"} 0
secrets_transfer_store_errors_total{op="ping",kind="protocol"} 0
secrets_transfer_store_errors_total{op="ping",kind="auth"} 0
secrets_transfer_store_errors_total{op="ping",kind="corrupt"} 0
secrets_transfer_store_errors_total{op="ping",kind="conflict"} 0
secrets_transfer_store_errors_total{op="ping",kind="internal"} 0
secrets_transfer_store_errors_total{op="ping",kind="unfit"} 0
secrets_transfer_store_errors_total{op="check",kind="timeout"} 0
secrets_transfer_store_errors_total{op="check",kind="connection"} 0
secrets_transfer_store_errors_total{op="check",kind="server"} 0
secrets_transfer_store_errors_total{op="check",kind="protocol"} 0
secrets_transfer_store_errors_total{op="check",kind="auth"} 0
secrets_transfer_store_errors_total{op="check",kind="corrupt"} 0
secrets_transfer_store_errors_total{op="check",kind="conflict"} 0
secrets_transfer_store_errors_total{op="check",kind="internal"} 0
secrets_transfer_store_errors_total{op="check",kind="unfit"} 3
# HELP secrets_transfer_store_full_total Creates refused because the store was full.
# TYPE secrets_transfer_store_full_total counter
secrets_transfer_store_full_total 6
# HELP secrets_transfer_store_server_restarts_total Times the store's server was found to have been started anew, or replaced by another.
# TYPE secrets_transfer_store_server_restarts_total counter
secrets_transfer_store_server_restarts_total 13
# HELP secrets_transfer_rate_limited_total Requests refused by a per-client rate limit.
# TYPE secrets_transfer_rate_limited_total counter
secrets_transfer_rate_limited_total{limit="upload"} 7
secrets_transfer_rate_limited_total{limit="reveal"} 8
# HELP secrets_transfer_client_ip_unresolved_total Requests from a trusted proxy without a usable X-Forwarded-For.
# TYPE secrets_transfer_client_ip_unresolved_total counter
secrets_transfer_client_ip_unresolved_total 12
# HELP secrets_transfer_connections_active Open connections, on every listener.
# TYPE secrets_transfer_connections_active gauge
secrets_transfer_connections_active 2
# HELP secrets_transfer_connections_rejected_total Connections closed on any listener, and requests through a trusted proxy refused, because their client had as many connections as one client may have.
# TYPE secrets_transfer_connections_rejected_total counter
secrets_transfer_connections_rejected_total 1
# HELP secrets_transfer_connections_failed_total Connections that ended in a failure below the application, by kind, on every listener.
# TYPE secrets_transfer_connections_failed_total counter
secrets_transfer_connections_failed_total{kind="tls_handshake"} 1
secrets_transfer_connections_failed_total{kind="tls_handshake_timeout"} 2
secrets_transfer_connections_failed_total{kind="malformed"} 3
secrets_transfer_connections_failed_total{kind="head_too_large"} 4
secrets_transfer_connections_failed_total{kind="head_timeout"} 5
secrets_transfer_connections_failed_total{kind="incomplete"} 6
secrets_transfer_connections_failed_total{kind="deadline"} 7
secrets_transfer_connections_failed_total{kind="other"} 8
# HELP secrets_transfer_inflight_bytes Blob bytes reserved in the in-flight budget.
# TYPE secrets_transfer_inflight_bytes gauge
secrets_transfer_inflight_bytes{direction="upload"} 1048576
secrets_transfer_inflight_bytes{direction="reveal"} 760
# HELP secrets_transfer_tls_reload_failures_total Certificate reloads that failed.
# TYPE secrets_transfer_tls_reload_failures_total counter
secrets_transfer_tls_reload_failures_total 9
# HELP secrets_transfer_panics_total Panics caught.
# TYPE secrets_transfer_panics_total counter
secrets_transfer_panics_total 10
# HELP secrets_transfer_log_lines_suppressed_total High-volume log lines dropped by the lines-per-second budget.
# TYPE secrets_transfer_log_lines_suppressed_total counter
secrets_transfer_log_lines_suppressed_total 11
# HELP secrets_transfer_log_write_failures_total Log lines that standard output did not take, in whole or in part.
# TYPE secrets_transfer_log_write_failures_total counter
secrets_transfer_log_write_failures_total 14
"#;

    const GOLDEN_MEMORY_STORE: &str = r#"# HELP secrets_transfer_memory_store_bytes Bytes charged against the memory store quota.
# TYPE secrets_transfer_memory_store_bytes gauge
secrets_transfer_memory_store_bytes 21504
# HELP secrets_transfer_memory_store_quota_bytes The memory store quota.
# TYPE secrets_transfer_memory_store_quota_bytes gauge
secrets_transfer_memory_store_quota_bytes 268435456
# HELP secrets_transfer_memory_store_items Items in the memory store.
# TYPE secrets_transfer_memory_store_items gauge
secrets_transfer_memory_store_items 12
# HELP secrets_transfer_memory_store_expired_total Items the memory store dropped at expiry.
# TYPE secrets_transfer_memory_store_expired_total counter
secrets_transfer_memory_store_expired_total 5
"#;
}
