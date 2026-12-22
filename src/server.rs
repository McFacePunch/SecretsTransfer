//! Accept loop: HTTP/1.1 only, one request per connection, optional TLS.
//!
//! Deliberate properties (see the plan, section 5):
//! - No HTTP/2 code path exists (hyper's `http1` builder only; ALPN `http/1.1`).
//! - Keep-alive is off, so every connection carries exactly one exchange and
//!   has one total deadline. There is no idle pool to tune or to race against
//!   a reverse proxy's keep-alive.
//! - Connections are capped by a semaphore taken *before* `accept`, so at the
//!   cap the kernel backlog absorbs the burst instead of this process.
//! - On every listener one client may hold its share of the places: an
//!   eighth, which is 64 connections with the default settings of the
//!   application's listener, and never fewer than 8 where the listener has
//!   as many (`limits::connections_per_client`). One more is closed as soon
//!   as it is accepted, before anything is read from it or written to it.
//!   Where the share is every place of the listener, none is closed for
//!   that: a connection is counted for its client only once it has a place.
//! - A TLS handshake has a time limit of its own, and the time that a
//!   connection may take begins when its handshake is done.
//! - The first read of a connection waits for what the system says of the
//!   socket. A client that left while its connection waited to be accepted
//!   is then seen to have left, and its request is not served.
//! - `writev(true)` keeps hyper in its queue write strategy: a response body
//!   is held (not copied) until written, which is what lets an in-flight
//!   permit travel inside the response bytes. That holds over TLS as well:
//!   the TLS stream takes vectored writes, and the TLS library keeps an
//!   encrypted copy of 64 KiB of a body at the most, never of all of it.
//! - The buffer that a connection reads into is held to the size of the
//!   largest request head, so what a connection takes besides its blob
//!   bytes is small and is counted (`config::CONNECTION_MEMORY_BYTES`).
//! - A connection that ends badly below the application is counted by kind
//!   (`telemetry::ConnectionFailure`). No text of an error is ever looked at.
//! - A connection that held a place and made no use of it has a line in the
//!   log as well, with the address of its peer: one that is turned away at
//!   its client's cap, and one that is cut because its handshake or its
//!   request head did not come in time, or at its deadline
//!   (`telemetry::connection_dropped`). Without the line, a listener whose
//!   places are all held that way would show no sign of who holds them.
//! - At shutdown a connection that has sent nothing is closed at once, and
//!   one that has begun a request is given the time to finish it.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::Arc,
    time::Duration,
};

use axum::{Router, extract::ConnectInfo, middleware::AddExtension};
use hyper::{
    rt::{Read, Write},
    server::conn::http1,
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::ServerConfig;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::Instant,
};
use tokio_rustls::TlsAcceptor;
use tower_service::Service as _;

use crate::{
    config::{
        ClientLogging, Config, LoggableClient, METRICS_CONNECTIONS, REDIRECT_CONNECTIONS,
        REQUEST_HEAD_TIMEOUT,
    },
    limits::{ClientCounters, CounterGuard, TrustedProxies},
    telemetry::{self, ConnectionDrop, ConnectionFailure},
};

/// How long a TLS handshake may take.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest request head. This service sets no cookies and has no long
/// paths, so what a browser sends it is a fraction of this.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// The most header lines that a request head may have, however short they
/// are: to one more, hyper answers 431 by itself. It is hyper's own number,
/// written out because the memory ceiling counts on it
/// (`Config::worst_case_memory_bytes`: every header name that is no
/// standard one is a block of its own). It is also the most that hyper
/// parses without an allocation: for a larger number it allocates the table
/// of the lines with every request.
const MAX_HEADER_LINES: usize = 100;

/// hyper refuses a read buffer that may not grow to this, with a panic.
const MIN_READ_BUFFER_BYTES: usize = 8192;

/// How long shutdown waits for the requests in progress.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the loop waits after `accept` has failed for want of a resource,
/// before it asks again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How long a listener says nothing more of an `accept` that fails for want
/// of a resource, once it has logged one: it writes one `accept_error` line
/// in this time at the most, whatever it accepts in between.
///
/// The line is held to a time, and not to a run of failures, because a
/// process at its descriptor limit does not fail in one run. Every
/// descriptor that a closing connection gives back goes to the next
/// connection of the queue: that `accept` succeeds, and the one after it
/// fails again. A line for every such turn would be ten lines a second for
/// as long as the process stays at its limit. Once a minute is often enough
/// to show that a shortage lasts, and fills no disk.
const ACCEPT_ERROR_EVERY: Duration = Duration::from_secs(60);

/// How long a connection of those two listeners may take once its request
/// head has arrived. Neither reads a request body, and what they answer is
/// a redirect of a few bytes or one page of metrics.
const SMALL_ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-listener limits. All of them are hard bounds.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum simultaneously open connections on this listener.
    pub max_connections: usize,
    /// Maximum time for the TLS handshake.
    pub tls_handshake: Duration,
    /// Maximum time to receive the request head.
    pub request_head: Duration,
    /// Maximum size of the request head.
    pub max_header_bytes: usize,
    /// Maximum time for everything that follows the TLS handshake, if there
    /// is one (head + request + response).
    pub connection_total: Duration,
    /// How long shutdown waits for in-flight exchanges.
    pub drain: Duration,
}

impl Limits {
    /// The limits of the listener that serves the application.
    pub fn from_config(config: &Config) -> Self {
        Self {
            max_connections: config.max_connections,
            tls_handshake: TLS_HANDSHAKE_TIMEOUT,
            request_head: REQUEST_HEAD_TIMEOUT,
            max_header_bytes: MAX_HEADER_BYTES,
            connection_total: config.connection_deadline(),
            drain: DRAIN_TIMEOUT,
        }
    }

    /// The limits of the listener that redirects to HTTPS. How many
    /// connections it may have, and how many the listener for the metrics,
    /// is written down in `config.rs`, where the memory ceiling counts them.
    pub fn redirect() -> Self {
        Self::small_answers(REDIRECT_CONNECTIONS)
    }

    /// The limits of the listener that the metrics are read from.
    pub fn metrics() -> Self {
        Self::small_answers(METRICS_CONNECTIONS)
    }

    /// The limits of a listener with few connections and short exchanges:
    /// the head has the time and the size that it has everywhere, and the
    /// connection as a whole not much more.
    fn small_answers(max_connections: usize) -> Self {
        Self {
            max_connections,
            tls_handshake: TLS_HANDSHAKE_TIMEOUT,
            request_head: REQUEST_HEAD_TIMEOUT,
            max_header_bytes: MAX_HEADER_BYTES,
            connection_total: REQUEST_HEAD_TIMEOUT.saturating_add(SMALL_ANSWER_TIMEOUT),
            drain: DRAIN_TIMEOUT,
        }
    }

    /// How far hyper may let the buffer grow that a connection reads into:
    /// to the size of the largest head.
    ///
    /// hyper's own bound is about 400 KiB. A connection keeps buffers of
    /// that size for as long as a request body arrives fast enough to fill
    /// them, also the body of an upload that was refused and is only read
    /// away, and no budget counts them. A head has to fit and nothing else:
    /// a body is handed on piece by piece, whatever the size of the pieces.
    ///
    /// The buffer grows in steps, and a step can overshoot the bound by
    /// what the buffer held before. So a buffer, and with it a piece of a
    /// body, stays below twice this number.
    fn read_buffer_bytes(&self) -> usize {
        self.max_header_bytes.max(MIN_READ_BUFFER_BYTES)
    }
}

/// The current TLS configuration; replaced atomically on certificate reload.
pub type TlsConfig = watch::Receiver<Arc<ServerConfig>>;

/// The cap on the connections that one client may have open at once on a
/// listener ([`serve_with_client_cap`]), and what the listener may say of a
/// connection that it let go of.
pub struct ClientCap {
    /// Whose connections are not a client's own. A proxy carries the
    /// requests of many clients, so its connections are not counted against
    /// it here: the application counts the clients that it names, request
    /// by request (`app.rs`). With `none` nobody can be told apart, and
    /// nobody is counted. Every listener of a service is given the
    /// `ST_TRUSTED_PROXIES` of its settings here.
    pub proxies: TrustedProxies,
    /// How many connections each client has open, and how many it may
    /// have: a share of the listener's places
    /// (`limits::connections_per_client`). The listener of the application
    /// is given the instance that the application counts with, so that a
    /// client is held to one number however its requests arrive. Every
    /// other listener has an instance of its own: what a client has open
    /// on one listener is not held against it on another.
    pub connections: Arc<ClientCounters>,
    /// Whether a line of the log may carry the address of a peer
    /// (`ST_LOG_CLIENT_IP`).
    pub logging: ClientLogging,
}

impl ClientCap {
    /// The slot of a connection from `peer`, or `None` if the client has as
    /// many connections as one client may have. A peer that is not counted
    /// gets a slot that holds nothing.
    fn admit(&self, peer: IpAddr) -> Option<CounterGuard> {
        self.connections.try_acquire(self.proxies.peer_client(peer))
    }

    /// The address at the other end of a connection, as a line of the log
    /// may carry it: the client's, or that of the proxy that a client came
    /// through. It is written in canonical form, as the client of a
    /// `request` line is, so that a peer has one spelling in the log
    /// whatever kind of address the listener has.
    fn named(&self, peer: IpAddr) -> LoggableClient {
        self.logging.loggable(peer.to_canonical())
    }
}

/// What a connection holds until it ends, however it ends: its place among
/// its client's connections, its count in the gauge, and its place among
/// the listener's connections.
///
/// They are given back in the order in which they stand here, which is the
/// order in which the fields of a value are dropped. The accept loop waits
/// for a place of the listener and is woken in the moment in which one
/// comes back, on whatever thread it runs. The client's slot is back by
/// then. So a connection that had to wait for a place is never turned away
/// for the connection that made room for it, and where a client's share is
/// every place of the listener, nobody is turned away at the cap
/// (`limits::connections_per_client`). The gauge stands between the two:
/// when every place is back, the gauge is back as well, and when the gauge
/// shows that a connection has gone, its client can have another.
struct Held {
    _slot: CounterGuard,
    _open: telemetry::ConnectionGuard<'static>,
    _permit: OwnedSemaphorePermit,
}

/// The application as one connection is served it: every request carries
/// the address of the connection's peer.
type Application = TowerToHyperService<AddExtension<Router, ConnectInfo<SocketAddr>>>;

/// Whether a failed `accept` says something about the one connection that
/// was next in the queue, and nothing about this process: the peer gave up
/// before its connection was taken. The queue is one entry shorter for it,
/// so the next call can follow at once. Waiting instead would let anyone
/// slow the loop down by opening connections and resetting them.
fn is_about_one_connection(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

/// What a listener remembers of the times that `accept` failed for want of
/// a resource: when it last said so. Every such failure is waited out. It
/// is logged unless this listener logged one less than
/// [`ACCEPT_ERROR_EVERY`] before it, so a shortage that lasts is said once
/// a minute. A connection that is accepted in between changes nothing about
/// that: the loop reports its failures here, and nothing else. Every
/// listener has its own.
#[derive(Debug, Default)]
struct Accepting {
    /// When this listener last wrote an `accept_error` line.
    logged: Option<Instant>,
}

impl Accepting {
    /// Deals with an `accept` that failed, and returns when the loop may ask
    /// again.
    async fn failed(&mut self, error: &io::Error) {
        if is_about_one_connection(error) {
            return;
        }
        // Typically EMFILE or ENFILE: this process or the host is out of
        // file descriptors. Linux leaves the connection in the queue, so
        // asking again at once would spin. macOS closes the connection that
        // it had no descriptor for, so every attempt there ends one that
        // was waiting. Either way the loop waits, and it does not log every
        // attempt, which would fill the disk at ten lines a second.
        let now = Instant::now();
        let due = |logged| now.duration_since(logged) >= ACCEPT_ERROR_EVERY;
        if self.logged.is_none_or(due) {
            self.logged = Some(now);
            telemetry::accept_error();
        }
        tokio::time::sleep(ACCEPT_BACKOFF).await;
    }
}

/// The HTTP/1.1 settings of every connection of a listener.
fn protocol(limits: &Limits) -> http1::Builder {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(limits.request_head)
        .max_header_size(limits.max_header_bytes)
        .max_headers(MAX_HEADER_LINES)
        .max_buf_size(limits.read_buffer_bytes())
        .keep_alive(false)
        // hyper's default, written out because it is a choice. A client that
        // closes its sending side while its request is in progress is taken
        // to have left: the request is dropped at once and gives back what
        // it held, and a store operation that had begun is logged as not
        // delivered. With `true` a client that has left would go unnoticed
        // until its answer could not be written. The price is that a client
        // which sends a request and then closes its sending side gets no
        // answer. Browsers, proxies and the reference client do not do that,
        // and over TLS 1.2 no client can: there, closing one side closes
        // both.
        .half_close(false)
        .writev(true);
    http
}

/// The kind under which a connection that hyper gave up is counted. Only
/// the kind of the error is asked for: its text can quote the request.
fn failure_of(error: &hyper::Error) -> ConnectionFailure {
    if error.is_parse_too_large() {
        ConnectionFailure::HeadTooLarge
    } else if error.is_parse() {
        ConnectionFailure::Malformed
    } else if error.is_timeout() {
        ConnectionFailure::HeadTimeout
    } else if error.is_incomplete_message() {
        ConnectionFailure::Incomplete
    } else {
        ConnectionFailure::Other
    }
}

/// Serves one connection to its end.
///
/// When `closing` turns true, shutdown has begun. A connection that has
/// sent nothing by then is closed. One that has begun a request, if only
/// with the first bytes of its head, goes on: the head has its own timeout,
/// and the request is finished and answered.
async fn converse<I>(
    http: &http1::Builder,
    io: I,
    application: Application,
    mut closing: watch::Receiver<bool>,
) -> hyper::Result<()>
where
    I: Read + Write + Unpin,
{
    let mut connection = pin!(http.serve_connection(io, application));
    tokio::select! {
        // The connection first: it reads what has arrived before shutdown
        // is looked at, so that a request which has begun is not taken for
        // none.
        biased;
        ended = connection.as_mut() => return ended,
        // An error means that the loop itself is gone, which is shutdown too.
        _ = closing.wait_for(|closing| *closing) => {}
    }
    connection.as_mut().graceful_shutdown();
    connection.await
}

/// The HTTP exchange of one connection, within the time that it may take
/// in all. A connection that is not done by then is cut: dropping it closes
/// the socket. Returns how the connection failed, if it did.
async fn exchange<I>(
    http: &http1::Builder,
    io: I,
    application: Application,
    closing: watch::Receiver<bool>,
    limits: &Limits,
) -> Option<ConnectionFailure>
where
    I: Read + Write + Unpin,
{
    let conversation = converse(http, io, application, closing);
    match tokio::time::timeout(limits.connection_total, conversation).await {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(failure_of(&error)),
        Err(_) => Some(ConnectionFailure::Deadline),
    }
}

/// Everything that happens on one connection once it is accepted: the TLS
/// handshake, if the listener has TLS, and then the HTTP exchange. Returns
/// how the connection failed, if it did.
///
/// The handshake has its own time, and the time of the exchange begins when
/// the handshake is done. One clock for both would let a client that
/// dawdles through its handshake cut into the time of its own upload, and
/// the handshake needs the shorter leash anyway: until it is done, the
/// client has shown nothing for the connection that it holds.
async fn connection<S>(
    stream: S,
    tls: Option<Arc<ServerConfig>>,
    http: &http1::Builder,
    application: Application,
    mut closing: watch::Receiver<bool>,
    limits: &Limits,
) -> Option<ConnectionFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(config) = tls else {
        return exchange(http, TokioIo::new(stream), application, closing, limits).await;
    };
    let handshake = TlsAcceptor::from(config).accept(stream);
    let stream = tokio::select! {
        // The handshake first, as in `converse`: one that is done when
        // shutdown begins is a connection like any other.
        biased;
        done = tokio::time::timeout(limits.tls_handshake, handshake) => match done {
            Ok(Ok(stream)) => stream,
            // Why it failed is not asked. The error of a handshake quotes
            // what the client sent, and no kind of it would be acted on.
            Ok(Err(_)) => return Some(ConnectionFailure::TlsHandshake),
            Err(_) => return Some(ConnectionFailure::TlsHandshakeTimeout),
        },
        // Shutdown has begun. A connection that is still in its handshake
        // has begun no request, so it is closed, and that is no failure.
        _ = closing.wait_for(|closing| *closing) => return None,
    };
    exchange(http, TokioIo::new(stream), application, closing, limits).await
}

/// The accept loop of one listener: serves `app` on `listener` until
/// `shutdown` resolves, then drains. The listener is closed, and the
/// requests in progress get `limits.drain` to finish.
///
/// `tls` is `None` for plain HTTP (behind a TLS-terminating proxy, on
/// loopback, and on the two listeners that speak nothing else). With TLS,
/// every connection is served with the configuration that is current when
/// it is accepted.
///
/// On top of `limits`, no client has more connections open than `clients`
/// lets one client have. A connection beyond that is closed as soon as it
/// is accepted, with nothing written to it, counted as rejected, and
/// logged. Every listener of the service is served so: a listener without
/// this cap is one whose places a single address can hold.
pub async fn serve_with_client_cap(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsConfig>,
    clients: ClientCap,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let http = protocol(&limits);
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let mut make = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut shutdown = pin!(shutdown);
    let mut accepting = Accepting::default();
    // Turns true when shutdown begins. Every connection watches it.
    let (closing, _) = watch::channel(false);

    loop {
        let permit = tokio::select! {
            biased;
            () = &mut shutdown => break,
            permit = permits.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let (tcp, peer) = tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(connection) => connection,
                Err(error) => {
                    accepting.failed(&error).await;
                    continue;
                }
            },
        };
        let _ = tcp.set_nodelay(true);
        let from = clients.named(peer.ip());

        let Some(slot) = clients.admit(peer.ip()) else {
            // The client has as many connections as one client may have.
            // This one ends here: the socket is dropped, which closes it,
            // and the permit goes back with it. Nothing was read and
            // nothing is written, so turning a client away costs next to
            // nothing, however often it comes: a count, and a line of the
            // log for as long as the budget of such lines lasts.
            telemetry::metrics().connection_rejected();
            telemetry::connection_dropped(ConnectionDrop::ClientCap, from);
            continue;
        };

        // The runtime takes a socket that it has just accepted to be
        // readable, and reads it before the system has said anything about
        // it. But what the system says is also how a client is seen to have
        // closed its sending side, and hyper takes a client for gone only if
        // that was seen. A request that is in its connection already when
        // the connection is accepted, as it is whenever a connection had to
        // wait for a place, would be served although its client has left by
        // then, and a reveal that is served to nobody uses up a read. So the
        // socket is registered anew: its first read then waits for the
        // system's word, which tells both.
        let tcp = match tcp.into_std().and_then(TcpStream::from_std) {
            Ok(tcp) => tcp,
            // The runtime could not take the socket, which is this
            // process's trouble like an `accept` that fails.
            Err(error) => {
                accepting.failed(&error).await;
                continue;
            }
        };

        let application = match make.call(peer).await {
            Ok(service) => TowerToHyperService::new(service),
            Err(never) => match never {},
        };
        let tls_config = tls.as_ref().map(|rx| rx.borrow().clone());
        let http = http.clone();
        let closing = closing.subscribe();

        tokio::spawn(async move {
            // Kept until the task ends, however it ends, and then given
            // back in the order that `Held` says: the client's slot before
            // the place of the listener.
            let _held = Held {
                _slot: slot,
                _open: telemetry::metrics().connection_opened(),
                _permit: permit,
            };
            let ended = connection(tcp, tls_config, &http, application, closing, &limits);
            if let Some(failure) = ended.await {
                telemetry::metrics().connection_failed(failure);
                // A connection that was cut for want of time held its
                // place to the last: the log says from where.
                if let Some(reason) = failure.logged_as() {
                    telemetry::connection_dropped(reason, from);
                }
            }
        });
    }

    drop(listener);
    // Connections that have no request yet are closed now, and the others
    // finish theirs: see `converse`.
    closing.send_replace(true);
    // Every in-flight connection holds one permit: all permits back means drained.
    let all = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(limits.drain, permits.acquire_many(all)).await;
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };

    use axum::{extract::Request, routing::post};
    use http_body_util::BodyExt as _;
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    };
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
        net::TcpStream,
        sync::oneshot,
        task::JoinHandle,
        time::Instant,
    };
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::{
        app::{AppState, router},
        config::CONNECTION_MEMORY_BYTES,
        limits::{Cidr, Client},
        store::{MemoryStore, Store},
    };

    /// No step below takes a second. This only keeps a broken one from
    /// hanging the test run.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// Longer than any test waits. A listener whose head timeout is this
    /// closes no connection for want of a request, so whatever a test sees
    /// closed was closed for another reason.
    const NEVER: Duration = Duration::from_secs(60 * 60);

    const HEALTH_CHECK: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n";

    /// The head of an upload of 64 bytes, and the first four of them.
    const UPLOAD_BEGUN: &[u8] = b"POST /api/v1/secrets HTTP/1.1\r\nHost: test\r\n\
        Content-Type: application/octet-stream\r\nContent-Length: 64\r\n\r\n\x01abc";

    fn settings(settings: &[(&str, &str)]) -> Config {
        Config::load(None, settings.iter().copied()).unwrap()
    }

    /// The application with the default settings and a store of its own.
    fn application() -> Router {
        let config = settings(&[]);
        let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
        router(AppState::new(config, store))
    }

    /// One series of the process-wide metrics, as a scrape shows it.
    fn scraped(series: &str) -> u64 {
        let text = telemetry::metrics().render();
        let prefix = format!("secrets_transfer_{series} ");
        let line = text.lines().find(|line| line.starts_with(&prefix)).unwrap();
        line[prefix.len()..].parse().unwrap()
    }

    /// The gauge of open connections.
    fn open_connections() -> u64 {
        scraped("connections_active")
    }

    /// How many connections were counted as having failed in this way.
    fn counted_as(kind: &str) -> u64 {
        scraped(&format!("connections_failed_total{{kind=\"{kind}\"}}"))
    }

    /// The connection gauge and the failure counters belong to the process.
    /// The tests that open connections to a listener compare them exactly,
    /// so they take turns.
    static SERVING: Mutex<()> = Mutex::new(());

    /// Runs `test` when it is its turn, on a runtime of one thread.
    ///
    /// The turn is given up after the runtime has ended, and with the
    /// runtime every connection that the test left open: also those of a
    /// test that failed. So no test finds the gauge moved by the one before
    /// it, and a test that fails does not make the next one fail.
    fn in_turn(test: impl Future<Output = ()>) {
        // A test that failed while it had its turn is no reason for the
        // others to fail.
        let _turn = SERVING.lock().unwrap_or_else(PoisonError::into_inner);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(test);
    }

    /// A listener on a loopback port that the system picks.
    struct Listening {
        address: SocketAddr,
        stop: oneshot::Sender<()>,
        serving: JoinHandle<()>,
    }

    /// A listener of these tests waits at shutdown for as long as a
    /// connection is open, and not for the twenty seconds of the service: a
    /// connection that never gave back its place among the listener's
    /// connections would otherwise go unnoticed, for the price of a test
    /// that takes twenty seconds longer.
    fn without_giving_up(limits: Limits) -> Limits {
        Limits {
            drain: NEVER,
            ..limits
        }
    }

    /// A listener for `app` as the service runs one where clients connect
    /// themselves: each peer is a client, and may hold its share of the
    /// places that `limits` gives the listener.
    async fn listen(app: Router, limits: Limits) -> Listening {
        listen_to(app, limits, TrustedProxies::Unset).await
    }

    /// The same, with `proxies` to say which peers are no clients: those
    /// are not counted.
    async fn listen_to(app: Router, limits: Limits, proxies: TrustedProxies) -> Listening {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let clients = ClientCap {
            proxies,
            connections: Arc::new(ClientCounters::connections(limits.max_connections)),
            logging: settings(&[]).client_logging(),
        };
        let stopped = async move {
            let _ = stopped.await;
        };
        let serving = tokio::spawn(serve_with_client_cap(
            listener,
            app,
            None,
            clients,
            without_giving_up(limits),
            stopped,
        ));
        Listening {
            address,
            stop,
            serving,
        }
    }

    /// Reads until the server closes the connection, which it does after
    /// every response.
    async fn read_to_close(stream: &mut TcpStream) -> Vec<u8> {
        let mut received = Vec::new();
        tokio::time::timeout(PATIENCE, stream.read_to_end(&mut received))
            .await
            .expect("the server answers")
            .unwrap();
        received
    }

    /// Waits until `holds`. What a test waits for here happens within
    /// milliseconds or not at all.
    async fn until(what: &str, holds: impl Fn() -> bool) {
        let waiting = async {
            while !holds() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(PATIENCE, waiting)
            .await
            .unwrap_or_else(|_| panic!("never happened: {what}"));
    }

    // ----- the limits -----

    /// The numbers of the plan's table of limits, written out a second time.
    #[test]
    fn the_limits_are_the_plans_and_the_settings() {
        let config = settings(&[]);
        let limits = Limits::from_config(&config);
        assert_eq!(limits.max_connections, 512);
        assert_eq!(limits.tls_handshake, Duration::from_secs(10));
        assert_eq!(limits.request_head, Duration::from_secs(10));
        assert_eq!(limits.max_header_bytes, 16 * 1024);
        // The head, the largest upload and its short answer: 10 + 210 + 30.
        assert_eq!(limits.connection_total, Duration::from_secs(250));
        assert_eq!(limits.drain, Duration::from_secs(20));

        // What the operator sets is what the listener gets.
        let config = settings(&[("ST_MAX_CONNECTIONS", "7"), ("ST_MAX_SECRET_BYTES", "29")]);
        let limits = Limits::from_config(&config);
        assert_eq!(limits.max_connections, 7);
        assert_eq!(limits.connection_total, Duration::from_millis(85_003));
    }

    /// The two listeners beside the application's have few connections and
    /// short ones, and nothing that an operator sets changes that. A head
    /// has the time and the size that it has on every listener.
    #[test]
    fn the_listeners_for_redirects_and_metrics_have_small_limits_of_their_own() {
        for (limits, connections) in [(Limits::redirect(), 64), (Limits::metrics(), 16)] {
            assert_eq!(limits.max_connections, connections);
            assert_eq!(limits.request_head, Duration::from_secs(10));
            assert_eq!(limits.max_header_bytes, 16 * 1024);
            assert_eq!(limits.read_buffer_bytes(), 16 * 1024);
            // The head, and ten seconds for an answer of a few kilobytes.
            assert_eq!(limits.connection_total, Duration::from_secs(20));
            // The time for the head is the shorter one, so a head that does
            // not arrive is counted as that.
            assert!(limits.request_head < limits.connection_total);
            assert_eq!(limits.drain, Duration::from_secs(20));
        }
    }

    #[test]
    fn the_read_buffer_is_bounded_by_the_largest_head() {
        let limits = Limits::from_config(&settings(&[]));
        assert_eq!(limits.read_buffer_bytes(), 16 * 1024);

        // hyper panics when it is given less than it can work with, so a
        // listener with a small head never asks for less.
        let with_head = |max_header_bytes| Limits {
            max_header_bytes,
            ..limits
        };
        assert_eq!(with_head(8193).read_buffer_bytes(), 8193);
        assert_eq!(with_head(8192).read_buffer_bytes(), 8192);
        assert_eq!(with_head(8191).read_buffer_bytes(), 8192);
        assert_eq!(with_head(0).read_buffer_bytes(), 8192);
        for head in [0, 1, 8191, 16 * 1024, usize::MAX] {
            let _ = protocol(&with_head(head));
        }
    }

    /// What the TLS library holds of a record that it has read: the record
    /// with its header, which is also the most that one read decrypts.
    const LARGEST_RECORD_BYTES: u64 = 16_384 + 2048 + 5;

    /// How far the TLS library lets the buffer grow that it reads records
    /// into: to the size of the largest handshake message that it takes,
    /// while the pieces of such a message are put together. A client can
    /// send one in pieces at any time, also in the middle of its upload.
    const ARRIVED_RECORDS_BYTES: u64 = 64 * 1024;

    /// How much of what a connection is given to send the TLS library
    /// encrypts ahead: its own bound, which nothing here raises.
    const ENCRYPTED_AHEAD_BYTES: u64 = 64 * 1024;

    /// What is counted for the headers and the checksums of the records
    /// that are waiting to be sent: 29 bytes for each at the most, and a
    /// body that is sent without a pause is cut into records of 16 KiB.
    const RECORD_HEADERS_BYTES: u64 = 1024;

    /// The memory ceiling that an operator is shown counts every connection
    /// with `CONNECTION_MEMORY_BYTES`. The arithmetic is at that constant,
    /// and is done here a second time. A read buffer of the HTTP library is
    /// below twice the bound that hyper is given, and every buffer may be
    /// rounded up by a quarter. A connection has four read buffers while a
    /// body arrives, and what is encrypted ahead while a blob is sent,
    /// never both: so there are two cases, and each has to fit. Whoever
    /// lets a buffer grow further has to do the sums again, there and here.
    #[test]
    fn the_allowance_for_a_connection_covers_its_buffers() {
        let limits = Limits::from_config(&settings(&[]));
        let rounded_up = |bytes: u64| bytes + bytes / 4;
        let read_buffer = rounded_up(2 * u64::try_from(limits.read_buffer_bytes()).unwrap());
        assert_eq!(read_buffer, 40 * 1024);
        // The buffer for the response head, the parsed headers, the futures
        // of the request; and the keys and the state of a TLS connection.
        let (rest_of_http, state_of_tls) = (32 * 1024, 16 * 1024);
        // What the TLS library holds of what a client sends, at any time:
        // the records that have arrived, and what one read decrypted.
        let arrived = ARRIVED_RECORDS_BYTES + LARGEST_RECORD_BYTES;

        // A body arrives.
        let without_tls = 4 * read_buffer + rest_of_http;
        assert_eq!(without_tls, 192 * 1024);
        let a_body_arrives = without_tls + rounded_up(arrived) + state_of_tls;
        assert_eq!(a_body_arrives, 317_958);

        // A blob is sent. The request is done with: one read buffer that it
        // arrived in, and one for what its client sends after it.
        let without_tls = 2 * read_buffer + rest_of_http;
        assert_eq!(without_tls, 112 * 1024);
        let sent_ahead = ENCRYPTED_AHEAD_BYTES + RECORD_HEADERS_BYTES;
        let a_blob_is_sent = without_tls + rounded_up(arrived + sent_ahead) + state_of_tls;
        assert_eq!(a_blob_is_sent, 319_238);

        assert_eq!(CONNECTION_MEMORY_BYTES, 384 * 1024);
        assert!(a_body_arrives <= CONNECTION_MEMORY_BYTES);
        assert!(a_blob_is_sent <= CONNECTION_MEMORY_BYTES);
    }

    // ----- what a connection gives back -----

    /// A connection gives its client's slot back before its place among the
    /// listener's connections. The accept loop waits for that place, and the
    /// semaphore wakes whoever waits for a permit from within the drop of
    /// the permit that is given back. So the waker of this test is woken as
    /// the loop is, and asks at that moment whether the client could have a
    /// connection.
    #[test]
    fn a_connection_gives_its_clients_slot_back_before_its_place() {
        use std::task::{Context, Wake, Waker};

        /// Notes, whenever it is woken, whether the client's slot was free.
        struct Probe {
            counters: Arc<ClientCounters>,
            client: Client,
            slot_was_free: Mutex<Vec<bool>>,
        }

        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                let free = self.counters.try_acquire(self.client).is_some();
                self.slot_was_free.lock().unwrap().push(free);
            }
        }

        // The gauge that a connection is counted in belongs to the process.
        let _turn = SERVING.lock().unwrap_or_else(PoisonError::into_inner);
        // A listener of one place, which is also all that one client has.
        let places = Arc::new(Semaphore::new(1));
        let counters = Arc::new(ClientCounters::connections(1));
        let client = TrustedProxies::Unset.peer_client("203.0.113.7".parse().unwrap());
        let held = Held {
            _slot: counters.try_acquire(client).unwrap(),
            _open: telemetry::metrics().connection_opened(),
            _permit: Arc::clone(&places).try_acquire_owned().unwrap(),
        };
        assert!(counters.try_acquire(client).is_none());

        // The loop waits for the place.
        let probe = Arc::new(Probe {
            counters: Arc::clone(&counters),
            client,
            slot_was_free: Mutex::default(),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut context = Context::from_waker(&waker);
        let mut place = pin!(Arc::clone(&places).acquire_owned());
        assert!(place.as_mut().poll(&mut context).is_pending());

        // The connection ends. The loop is woken once, for the place that
        // it then has, and the client's slot was free by then.
        drop(held);
        assert_eq!(*probe.slot_was_free.lock().unwrap(), [true]);
        assert!(place.as_mut().poll(&mut context).is_ready());
    }

    // ----- accept errors -----

    /// Only a failure that is the peer's doing is passed over. One that this
    /// process has to wait out must not be taken for it: the loop would then
    /// ask again at once, and spin.
    #[test]
    fn only_a_peer_that_gave_up_is_no_reason_to_wait() {
        use io::ErrorKind::{
            ConnectionAborted, ConnectionRefused, ConnectionReset, Interrupted, InvalidInput,
            Other, OutOfMemory, WouldBlock,
        };
        for kind in [ConnectionAborted, ConnectionReset, ConnectionRefused] {
            assert!(is_about_one_connection(&io::Error::from(kind)), "{kind:?}");
        }
        // Out of file descriptors, for the host and for this process: ENFILE
        // and EMFILE, which are 23 and 24 on Linux, macOS and the BSDs.
        for errno in [23, 24] {
            let error = io::Error::from_raw_os_error(errno);
            assert!(!is_about_one_connection(&error), "{error:?}");
        }
        for kind in [Other, OutOfMemory, WouldBlock, Interrupted, InvalidInput] {
            assert!(!is_about_one_connection(&io::Error::from(kind)), "{kind:?}");
        }
    }

    /// What reached the log, in the bytes the production formatter wrote.
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What one of the tests below has seen so far: the lines that were
    /// logged, and the time that has passed on the paused clock.
    struct Seen {
        log: Log,
        began: Instant,
        _logging: tracing::subscriber::DefaultGuard,
    }

    impl Seen {
        /// From here on every line that is logged on this thread is caught,
        /// which is the thread of everything that such a test does.
        fn begin() -> Self {
            let log = Log::default();
            let writer = log.clone();
            let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
            Self {
                log,
                began: Instant::now(),
                _logging: tracing::subscriber::set_default(subscriber),
            }
        }

        /// How many `accept_error` lines there are, and how many
        /// milliseconds have passed: those that the loop was made to wait,
        /// and those that the test let pass besides.
        fn so_far(&self) -> (usize, u128) {
            let text = String::from_utf8(self.log.0.lock().unwrap().clone()).unwrap();
            for line in text.lines() {
                assert!(line.contains(r#""event":"accept_error""#), "{line}");
                assert!(line.contains(r#""level":"ERROR""#), "{line}");
            }
            (text.lines().count(), self.began.elapsed().as_millis())
        }
    }

    /// EMFILE: this process has no descriptor for the connection.
    fn out_of_descriptors() -> io::Error {
        io::Error::from_raw_os_error(24)
    }

    /// Every failure of `accept` that is about one connection, one after
    /// the other.
    async fn peers_give_up(accepting: &mut Accepting) {
        use io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
        for kind in [ConnectionAborted, ConnectionReset, ConnectionRefused] {
            accepting.failed(&io::Error::from(kind)).await;
        }
    }

    /// What the loop does about an `accept` that fails for want of a
    /// resource: it waits a tenth of a second, every time, and it says so
    /// once a minute.
    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_is_waited_out_every_time_and_logged_once_a_minute() {
        let seen = Seen::begin();
        let mut accepting = Accepting::default();

        // The first failure is logged at once, and then waited out: its
        // line is there when the wait has only begun.
        {
            let error = out_of_descriptors();
            let mut failed = pin!(accepting.failed(&error));
            std::future::poll_fn(|context| {
                assert!(failed.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert_eq!(seen.so_far(), (1, 0));
            failed.await;
        }
        assert_eq!(seen.so_far(), (1, 100));

        // Every further one is waited out like the first, and for a minute
        // none is logged: here 599 of them without a pause, of the host
        // (ENFILE) and of this process (EMFILE), the last one a tenth of a
        // second before the minute is over.
        for errno in [23, 24].into_iter().cycle().take(599) {
            accepting.failed(&io::Error::from_raw_os_error(errno)).await;
        }
        assert_eq!(seen.so_far(), (1, 60_000));

        // A shortage that lasts is said once a minute: sixty seconds after
        // the line, the next failure is logged like the first.
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 60_100));

        // Connections that are accepted in between change nothing. The loop
        // tells this state of a failed `accept` and of nothing else, so
        // there is nothing to call here for a connection that it took: all
        // that the state has of twenty seconds of them is that no failure
        // came. (In `tests/cli.rs` the loop itself takes connections
        // between two shortages.)
        tokio::time::sleep(Duration::from_millis(19_900)).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 80_100));

        // The minute is counted from the line, to the millisecond, and not
        // from the failure that came last. One millisecond before it is
        // over, a failure is not logged.
        tokio::time::sleep(Duration::from_millis(39_899)).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 120_099));
        // The next one is, a tenth of a second after that one.
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (3, 120_199));

        // The minute begins with the line as it was written, and not at
        // the moment that a line was due. Most of the time no `accept`
        // fails, and here none does until the last line is two and a half
        // minutes old: the next failure is logged, and the one after it is
        // not. Counted from when a line was due, the silence would leave
        // lines owing, and every failure would be logged until they were
        // made up for: ten lines a second.
        tokio::time::sleep(Duration::from_millis(149_900)).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (4, 270_199));
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (4, 270_299));
        // Nor are the minutes those of a clock that began with the first
        // line. Half a minute after the late line the fifth of those is
        // over, and a failure is not logged.
        tokio::time::sleep(Duration::from_millis(30_000)).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (4, 300_399));
        // The late line has its minute like every other. A tenth of a
        // second before that is over a failure is not logged, and the next
        // one is, sixty seconds after the line.
        tokio::time::sleep(Duration::from_millis(29_600)).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (4, 330_099));
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (5, 330_199));
    }

    /// A failure that is about one connection says nothing about this
    /// process. It is neither logged nor waited for, and the minute of the
    /// line neither begins nor ends with it.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_gave_up_is_neither_logged_nor_waited_for_nor_counted() {
        let seen = Seen::begin();
        let mut accepting = Accepting::default();

        // Neither logged nor waited for, however many of them there are.
        peers_give_up(&mut accepting).await;
        assert_eq!(seen.so_far(), (0, 0));
        // And no minute has begun with them: the first failure for want of
        // a resource is logged.
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (1, 100));

        // They do not end the minute: the process is as short of
        // descriptors as before, and has said so.
        peers_give_up(&mut accepting).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (1, 200));

        // Nor do they begin it anew. Those that come a tenth of a second
        // before the minute is over do not keep the next failure from being
        // logged, sixty seconds after the line.
        tokio::time::sleep(Duration::from_millis(59_700)).await;
        peers_give_up(&mut accepting).await;
        assert_eq!(seen.so_far(), (1, 59_900));
        // When the minute is over, the next line is for the next failure
        // for want of a resource, and for no other. A peer that gives up
        // then is passed over as before, and the line is still to come.
        tokio::time::sleep(Duration::from_millis(100)).await;
        peers_give_up(&mut accepting).await;
        assert_eq!(seen.so_far(), (1, 60_000));
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 60_100));
    }

    /// Every listener says for itself that it cannot accept, and counts a
    /// minute of its own from its own line: what one of these states has
    /// logged is nothing to another. (That the loop of every listener has
    /// such a state of its own is seen in `tests/cli.rs`, where the three
    /// listeners of one process are out of descriptors together.)
    #[tokio::test(start_paused = true)]
    async fn every_listener_has_a_minute_of_its_own() {
        let seen = Seen::begin();
        let (mut one, mut other) = (Accepting::default(), Accepting::default());

        one.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (1, 100));
        // Half a minute later the other listener fails for the first time.
        // That is its own first failure, and is logged.
        tokio::time::sleep(Duration::from_millis(29_900)).await;
        other.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 30_100));
        // From then on each has said so, and neither says it again.
        one.failed(&out_of_descriptors()).await;
        other.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 30_300));

        // A minute after the first line, the minute of the one listener is
        // over, and that of the other is not.
        tokio::time::sleep(Duration::from_millis(29_700)).await;
        other.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (2, 60_100));
        one.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (3, 60_200));
        // And half a minute later it is the other way round.
        tokio::time::sleep(Duration::from_millis(29_800)).await;
        one.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (3, 90_100));
        other.failed(&out_of_descriptors()).await;
        assert_eq!(seen.so_far(), (4, 90_200));
    }

    // ----- one connection, over a pipe within this process -----

    /// One connection as the loop serves it, with the test at the other end
    /// of a pipe. Nothing here counts or logs: the pipe is for what
    /// `converse` does with a connection and for how its end is told apart.
    struct Piped {
        client: DuplexStream,
        closing: watch::Sender<bool>,
        served: JoinHandle<hyper::Result<()>>,
    }

    impl Piped {
        /// What the server sent up to the end of the connection, and how
        /// the connection is counted.
        async fn end(mut self) -> (String, Option<ConnectionFailure>) {
            let mut answer = Vec::new();
            // An error is a pipe that the server dropped without closing it.
            let _ = self.client.read_to_end(&mut answer).await;
            self.ended(answer).await
        }

        /// How the connection is counted when the client closes its side
        /// altogether and reads nothing.
        async fn hang_up(self) -> Option<ConnectionFailure> {
            let Self {
                client,
                closing,
                served,
            } = self;
            drop(client);
            let ended = served.await.unwrap();
            // Kept until here: to the connection, a loop that is gone is
            // shutdown.
            drop(closing);
            ended.as_ref().err().map(failure_of)
        }

        async fn ended(self, answer: Vec<u8>) -> (String, Option<ConnectionFailure>) {
            let ended = self.served.await.unwrap();
            let answer = String::from_utf8(answer).unwrap();
            let status = answer.lines().next().unwrap_or_default().to_owned();
            (status, ended.as_ref().err().map(failure_of))
        }
    }

    /// The application as the loop hands it to one connection.
    async fn connected() -> Application {
        let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        let mut make = application().into_make_service_with_connect_info::<SocketAddr>();
        match make.call(peer).await {
            Ok(service) => TowerToHyperService::new(service),
            Err(never) => match never {},
        }
    }

    /// Serves one connection of `limits` over a pipe, to a client that has
    /// already sent `sent`.
    async fn piped(limits: Limits, sent: &[u8]) -> Piped {
        // Room for everything a test sends before the server reads.
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(sent).await.unwrap();
        let application = connected().await;
        let (closing, closed) = watch::channel(false);
        let served = tokio::spawn(async move {
            let http = protocol(&limits);
            converse(&http, TokioIo::new(server), application, closed).await
        });
        Piped {
            client,
            closing,
            served,
        }
    }

    fn default_limits() -> Limits {
        Limits::from_config(&settings(&[]))
    }

    /// What hyper answers by itself, and what it gives up without an
    /// answer: each ends its connection in an error, and each error is
    /// counted under the one kind that says what happened.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_ends_badly_is_told_by_its_kind() {
        use ConnectionFailure::{HeadTimeout, HeadTooLarge, Incomplete, Malformed, Other};
        let limits = default_limits();

        // An exchange that is completed is no failure.
        let (status, failure) = piped(limits, HEALTH_CHECK).await.end().await;
        assert_eq!((status.as_str(), failure), ("HTTP/1.1 200 OK", None));

        // Not HTTP/1.1: hyper answers 400 below the application.
        for request in [
            &b"GARBAGE\r\n\r\n"[..],
            b"GET / HTTP/9.9\r\nHost: test\r\n\r\n",
            b"GET /a b HTTP/1.1\r\nHost: test\r\n\r\n",
            b"GET / HTTP/1.1\r\nno colon\r\n\r\n",
            b"POST /api/v1/secrets HTTP/1.1\r\nContent-Length: +64\r\n\r\n",
        ] {
            let (status, failure) = piped(limits, request).await.end().await;
            assert_eq!(status, "HTTP/1.1 400 Bad Request");
            assert_eq!(failure, Some(Malformed));
        }
        // An HTTP/2 preface is not HTTP/1.1 either, and gets no answer.
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let (status, failure) = piped(limits, preface).await.end().await;
        assert_eq!((status.as_str(), failure), ("", Some(Malformed)));

        // A head of a hundred header lines is served, however short they
        // are. One line more is a head that is too large, although it has
        // less than a kilobyte.
        let with_lines = |count: usize| {
            let mut head = b"GET /healthz HTTP/1.1\r\nHost: test\r\n".to_vec();
            for line in 1..count {
                head.extend_from_slice(format!("X-{line}: a\r\n").as_bytes());
            }
            head.extend_from_slice(b"\r\n");
            head
        };
        assert!(with_lines(101).len() < 1024);
        let (status, failure) = piped(limits, &with_lines(100)).await.end().await;
        assert_eq!((status.as_str(), failure), ("HTTP/1.1 200 OK", None));
        let (status, failure) = piped(limits, &with_lines(101)).await.end().await;
        assert_eq!(status, "HTTP/1.1 431 Request Header Fields Too Large");
        assert_eq!(failure, Some(HeadTooLarge));

        // A head of the largest size that a head may have is served: the
        // read buffer, which is held to the same size, takes all of it.
        let complete = |len: usize| {
            let mut head = b"GET /healthz HTTP/1.1\r\nX-Long: ".to_vec();
            head.resize(len - 4, b'a');
            head.extend_from_slice(b"\r\n\r\n");
            head
        };
        let largest = complete(limits.max_header_bytes);
        let (status, failure) = piped(limits, &largest).await.end().await;
        assert_eq!((status.as_str(), failure), ("HTTP/1.1 200 OK", None));
        // One byte more is too large, and so is a head that has not ended
        // when it is as large as a head may be.
        let mut head = b"GET / HTTP/1.1\r\nX-Long: ".to_vec();
        head.resize(limits.max_header_bytes, b'a');
        for too_large in [&complete(limits.max_header_bytes + 1), &head] {
            let (status, failure) = piped(limits, too_large).await.end().await;
            assert_eq!(status, "HTTP/1.1 431 Request Header Fields Too Large");
            assert_eq!(failure, Some(HeadTooLarge));
        }
        // One byte less is still waited for, and then it is the time that
        // runs out.
        head.pop();

        // A head that does not arrive in time, in part or at all: the
        // connection is closed without an answer when the time is up.
        for sent in [&head[..], b"GET /healthz HT", b""] {
            let started = Instant::now();
            let (status, failure) = piped(limits, sent).await.end().await;
            assert_eq!((status.as_str(), failure), ("", Some(HeadTimeout)));
            assert_eq!(started.elapsed(), limits.request_head);
        }

        // A client that goes away in the middle of its head.
        let failure = piped(limits, b"GET /healthz HT").await.hang_up().await;
        assert_eq!(failure, Some(Incomplete));
        // One that goes away without a word has done nothing wrong: that is
        // how a balancer checks that the port is open.
        let failure = piped(limits, b"").await.hang_up().await;
        assert_eq!(failure, None);

        // A client that closes its sending side before it has its answer is
        // taken to have left, and gets none (see `protocol`).
        let mut connection = piped(limits, HEALTH_CHECK).await;
        connection.client.shutdown().await.unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!((status.as_str(), failure), ("", Some(Incomplete)));

        // A client that goes away while its upload is in progress: the
        // application's answer has nowhere to go.
        let failure = piped(limits, UPLOAD_BEGUN).await.hang_up().await;
        assert_eq!(failure, Some(Other));
        // The same client, had it only closed its sending side, would have
        // been told what was wrong with its upload, and that is no failure
        // of the connection.
        let mut connection = piped(limits, UPLOAD_BEGUN).await;
        connection.client.shutdown().await.unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!(
            (status.as_str(), failure),
            ("HTTP/1.1 400 Bad Request", None)
        );
    }

    /// Shutdown waits for requests, not for connections. A connection that
    /// has sent nothing has no request to wait for.
    #[tokio::test(start_paused = true)]
    async fn at_shutdown_a_connection_without_a_request_is_closed_at_once() {
        let limits = default_limits();
        let started = Instant::now();

        // Nothing sent: closed, without an answer and without an error.
        let connection = piped(limits, b"").await;
        tokio::task::yield_now().await;
        assert!(!connection.served.is_finished());
        connection.closing.send(true).unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!((status.as_str(), failure), ("", None));

        // The same for a connection that is served when shutdown has begun
        // already, and for one whose loop is gone altogether.
        let connection = piped(limits, b"").await;
        connection.closing.send(true).unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!((status.as_str(), failure), ("", None));
        let Piped {
            mut client,
            closing,
            served,
        } = piped(limits, b"").await;
        drop(closing);
        assert!(served.await.unwrap().is_ok());
        assert_eq!(client.read_to_end(&mut Vec::new()).await.unwrap(), 0);

        // None of them waited for the time that a head is given.
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// A request that has begun when shutdown begins is finished and
    /// answered, whether it has got as far as its body or only to the first
    /// bytes of its head.
    #[tokio::test(start_paused = true)]
    async fn at_shutdown_a_request_that_has_begun_is_finished() {
        let limits = default_limits();

        // Half a head. The rest arrives after shutdown has begun.
        let (half, rest) = HEALTH_CHECK.split_at(9);
        let mut connection = piped(limits, half).await;
        tokio::task::yield_now().await;
        connection.closing.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(!connection.served.is_finished());
        connection.client.write_all(rest).await.unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!((status.as_str(), failure), ("HTTP/1.1 200 OK", None));

        // Half a head that was sent before the connection was first looked
        // at, with shutdown begun already: what has arrived is read first.
        let mut connection = piped(limits, half).await;
        connection.closing.send(true).unwrap();
        connection.client.write_all(rest).await.unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!((status.as_str(), failure), ("HTTP/1.1 200 OK", None));

        // An upload whose body is on its way.
        let mut connection = piped(limits, UPLOAD_BEGUN).await;
        tokio::task::yield_now().await;
        connection.closing.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(!connection.served.is_finished());
        connection.client.write_all(&[0xa5; 60]).await.unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!((status.as_str(), failure), ("HTTP/1.1 201 Created", None));

        // Half a head that is never finished is given the time of a head,
        // and no more.
        let started = Instant::now();
        let connection = piped(limits, half).await;
        connection.closing.send(true).unwrap();
        let (status, failure) = connection.end().await;
        assert_eq!(status, "");
        assert_eq!(failure, Some(ConnectionFailure::HeadTimeout));
        assert_eq!(started.elapsed(), limits.request_head);
    }

    // ----- one connection with TLS, over a pipe within this process -----

    /// A certificate for `localhost` that a test makes for itself, in
    /// memory: what a listener serves with it, and a client that trusts it
    /// and nothing else.
    struct Identity {
        served: Arc<ServerConfig>,
        certificate: CertificateDer<'static>,
    }

    impl Identity {
        fn new() -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut served = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certificate.der().clone()], key)
                .unwrap();
            served.alpn_protocols = vec![b"http/1.1".to_vec()];
            Self {
                served: Arc::new(served),
                certificate: certificate.der().clone(),
            }
        }

        /// A client that trusts this certificate and offers `protocols`.
        fn client(&self, protocols: &[&str]) -> TlsConnector {
            let mut trusted = RootCertStore::empty();
            trusted.add(self.certificate.clone()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(trusted)
                .with_no_client_auth();
            config.alpn_protocols = protocols
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect();
            TlsConnector::from(Arc::new(config))
        }
    }

    type Encrypted = tokio_rustls::client::TlsStream<DuplexStream>;

    /// One connection of a listener with TLS, from the moment it is
    /// accepted, with the test at the other end of a pipe. As with
    /// [`Piped`], nothing here counts or logs.
    struct Secured {
        client: DuplexStream,
        closing: watch::Sender<bool>,
        served: JoinHandle<Option<ConnectionFailure>>,
    }

    impl Secured {
        /// The connection of a listener that serves with `identity`, to a
        /// client that has sent nothing yet.
        async fn accepted(limits: Limits, identity: &Identity) -> Self {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let config = Arc::clone(&identity.served);
            let application = connected().await;
            let (closing, closed) = watch::channel(false);
            let served = tokio::spawn(async move {
                let http = protocol(&limits);
                connection(server, Some(config), &http, application, closed, &limits).await
            });
            Self {
                client,
                closing,
                served,
            }
        }

        /// How the connection is counted, once the server has ended it.
        async fn ended(self) -> Option<ConnectionFailure> {
            let Self {
                client,
                closing,
                served,
            } = self;
            let ended = tokio::time::timeout(PATIENCE, served)
                .await
                .expect("the server ends the connection")
                .unwrap();
            // Kept until here: neither a client that left nor a loop that
            // is gone has ended it.
            drop((client, closing));
            ended
        }
    }

    /// Completes the handshake of `client` as the client that it is.
    async fn handshake(client: &TlsConnector, pipe: DuplexStream) -> io::Result<Encrypted> {
        let name = ServerName::try_from("localhost").unwrap();
        client.connect(name, pipe).await
    }

    /// What the server sent up to the end of the connection, as the client
    /// decrypts it. An error is a connection that was cut.
    async fn answer(stream: &mut Encrypted) -> String {
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer).await;
        let answer = String::from_utf8(answer).unwrap();
        answer.lines().next().unwrap_or_default().to_owned()
    }

    /// The allowance for a connection, and the budget for blobs in flight,
    /// rest on two bounds of the TLS library as it is built into this
    /// service: of a body that is handed to it, it encrypts 64 KiB ahead
    /// and takes no more until that is sent, and of what a client sends, it
    /// decrypts what one read brought and reads no more until that is
    /// taken. A version of the library that held more would have to be
    /// counted, or held back.
    #[tokio::test]
    async fn the_tls_library_holds_no_more_of_a_body_than_the_allowance_counts() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWrite};

        let identity = Identity::new();
        let client = identity.client(&["http/1.1"]);
        // Both ends of a connection over a pipe that takes `room` bytes.
        let connect = async |room: usize| {
            let (near, far) = tokio::io::duplex(room);
            let accepting = TlsAcceptor::from(Arc::clone(&identity.served)).accept(far);
            let (server, client) = tokio::join!(accepting, handshake(&client, near));
            (server.unwrap(), client.unwrap())
        };

        // A pipe that takes next to nothing: what the server writes stays
        // with the server.
        let (mut server, _client) = connect(1024).await;

        // A megabyte in one buffer, handed over the way hyper hands a blob
        // over, to a client that reads nothing.
        assert!(server.is_write_vectored());
        let body = vec![0x5a_u8; 1024 * 1024];
        let offer = |server: &mut tokio_rustls::server::TlsStream<DuplexStream>| {
            let buffers = [io::IoSlice::new(&body)];
            let mut taken = None;
            let mut server = std::pin::Pin::new(server);
            let waker = std::task::Waker::noop();
            let mut context = std::task::Context::from_waker(waker);
            if let std::task::Poll::Ready(written) =
                server.as_mut().poll_write_vectored(&mut context, &buffers)
            {
                taken = Some(written.unwrap());
            }
            taken
        };
        // It is offered until no more of it is taken: about 64 KiB, and
        // what little the pipe took in the meantime.
        let mut taken = 0;
        let mut offers = 0;
        while let Some(more) = offer(&mut server) {
            taken += u64::try_from(more).unwrap();
            offers += 1;
            assert!(offers < 64, "the body is taken without an end");
        }
        assert!(taken > ENCRYPTED_AHEAD_BYTES - 2048, "{taken}");
        assert!(taken < ENCRYPTED_AHEAD_BYTES + 2048, "{taken}");
        let unsent = server.get_mut().1.process_new_packets().unwrap();
        let unsent = u64::try_from(unsent.tls_bytes_to_write()).unwrap();
        assert!(unsent >= ENCRYPTED_AHEAD_BYTES, "{unsent}");
        assert!(
            unsent <= ENCRYPTED_AHEAD_BYTES + RECORD_HEADERS_BYTES,
            "{unsent}"
        );

        // The other direction, on a pipe that takes all that the client
        // sends: a megabyte, of which the server asks for the first piece
        // and takes none.
        let (mut server, mut client) = connect(2 * 1024 * 1024).await;
        client.write_all(&body).await.unwrap();
        client.flush().await.unwrap();
        for _ in 0..3 {
            let piece = server.fill_buf().await.unwrap().len();
            assert!(piece > 0);
            let waiting = server.get_mut().1.process_new_packets().unwrap();
            let waiting = u64::try_from(waiting.plaintext_bytes_to_read()).unwrap();
            assert!(waiting >= u64::try_from(piece).unwrap());
            assert!(waiting <= LARGEST_RECORD_BYTES, "{waiting}");
        }
    }

    /// A handshake that fails and one that is not done in time are told
    /// apart, and that is all that is asked of either.
    #[tokio::test(start_paused = true)]
    async fn a_tls_handshake_that_fails_or_is_not_done_in_time_is_counted_as_such() {
        use ConnectionFailure::{TlsHandshake, TlsHandshakeTimeout};
        let limits = default_limits();
        let identity = Identity::new();
        let started = Instant::now();

        // A client that speaks no TLS: a request in plain HTTP.
        let mut connection = Secured::accepted(limits, &identity).await;
        connection.client.write_all(HEALTH_CHECK).await.unwrap();
        assert_eq!(connection.ended().await, Some(TlsHandshake));

        // A client that only opens the port and closes it again.
        let Secured {
            client,
            closing: _closing,
            served,
        } = Secured::accepted(limits, &identity).await;
        drop(client);
        assert_eq!(served.await.unwrap(), Some(TlsHandshake));

        // A client that trusts another certificate, and one that speaks
        // nothing but HTTP/2: each gives the handshake up, or is refused.
        let stranger = Identity::new();
        for client in [stranger.client(&["http/1.1"]), identity.client(&["h2"])] {
            let Secured {
                client: pipe,
                closing: _closing,
                served,
            } = Secured::accepted(limits, &identity).await;
            assert!(handshake(&client, pipe).await.is_err());
            assert_eq!(served.await.unwrap(), Some(TlsHandshake));
        }
        // None of them took any time.
        assert_eq!(started.elapsed(), Duration::ZERO);

        // A client that says nothing, and one that begins a handshake and
        // does not go on with it: each is cut when the time of a handshake
        // is over, and no later.
        let record_begun: &[u8] = &[0x16, 0x03, 0x01, 0x00, 0xf0, 0x01, 0x00];
        for sent in [&b""[..], record_begun] {
            let started = Instant::now();
            let mut connection = Secured::accepted(limits, &identity).await;
            connection.client.write_all(sent).await.unwrap();
            assert_eq!(connection.ended().await, Some(TlsHandshakeTimeout));
            assert_eq!(started.elapsed(), limits.tls_handshake);
            assert_eq!(limits.tls_handshake, Duration::from_secs(10));
        }
    }

    /// Over TLS a request is served as it is without, and what hyper makes
    /// of a connection is counted as it is without.
    #[tokio::test(start_paused = true)]
    async fn over_tls_a_request_is_served_and_a_failure_is_told_by_its_kind() {
        let limits = default_limits();
        let identity = Identity::new();
        let client = identity.client(&["http/1.1"]);
        let started = Instant::now();

        let Secured {
            client: pipe,
            closing: _closing,
            served,
        } = Secured::accepted(limits, &identity).await;
        let mut stream = handshake(&client, pipe).await.unwrap();
        stream.write_all(HEALTH_CHECK).await.unwrap();
        assert_eq!(answer(&mut stream).await, "HTTP/1.1 200 OK");
        assert_eq!(served.await.unwrap(), None);

        // What is no HTTP is answered by hyper, inside the TLS connection.
        let Secured {
            client: pipe,
            closing: _closing,
            served,
        } = Secured::accepted(limits, &identity).await;
        let mut stream = handshake(&client, pipe).await.unwrap();
        stream.write_all(b"GARBAGE\r\n\r\n").await.unwrap();
        assert_eq!(answer(&mut stream).await, "HTTP/1.1 400 Bad Request");
        assert_eq!(served.await.unwrap(), Some(ConnectionFailure::Malformed));
        assert_eq!(started.elapsed(), Duration::ZERO);

        // A head that does not arrive has the time of a head, which begins
        // when the handshake is done.
        let Secured {
            client: pipe,
            closing: _closing,
            served,
        } = Secured::accepted(limits, &identity).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut stream = handshake(&client, pipe).await.unwrap();
        let handshake_done = Instant::now();
        stream.write_all(b"GET /healthz HT").await.unwrap();
        assert_eq!(answer(&mut stream).await, "");
        assert_eq!(served.await.unwrap(), Some(ConnectionFailure::HeadTimeout));
        assert_eq!(handshake_done.elapsed(), limits.request_head);
    }

    /// The handshake has its own time. The time that the connection may
    /// take in all is for what follows, and begins when the handshake is
    /// done.
    #[tokio::test(start_paused = true)]
    async fn the_time_of_a_connection_begins_when_its_tls_handshake_is_done() {
        let limits = Limits {
            request_head: NEVER,
            connection_total: Duration::from_secs(5),
            ..default_limits()
        };
        let identity = Identity::new();
        let started = Instant::now();
        let Secured {
            client: pipe,
            closing: _closing,
            served,
        } = Secured::accepted(limits, &identity).await;

        // The client takes longer over its handshake than the whole
        // exchange may take, and less long than a handshake may.
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert!(Duration::from_secs(7) > limits.connection_total);
        assert!(Duration::from_secs(7) < limits.tls_handshake);
        let mut stream = handshake(&identity.client(&["http/1.1"]), pipe)
            .await
            .expect("the handshake is not cut short by the time of the exchange");
        assert_eq!(started.elapsed(), Duration::from_secs(7));

        // Half a head, and then nothing. With a head timeout of an hour,
        // only the deadline of the connection ends this.
        stream.write_all(b"GET /healthz HT").await.unwrap();
        let ended = tokio::time::timeout(PATIENCE, served)
            .await
            .expect("a connection has a deadline")
            .unwrap();
        assert_eq!(ended, Some(ConnectionFailure::Deadline));
        assert_eq!(started.elapsed(), Duration::from_secs(7 + 5));
        assert_eq!(answer(&mut stream).await, "");
    }

    /// Shutdown waits for requests. A connection that is still in its
    /// handshake has begun none, and one whose handshake is done is treated
    /// like any connection without TLS.
    #[tokio::test(start_paused = true)]
    async fn at_shutdown_a_connection_in_its_tls_handshake_is_closed_at_once() {
        let limits = default_limits();
        let identity = Identity::new();
        let client = identity.client(&["http/1.1"]);
        let started = Instant::now();

        // Nothing sent, and the first bytes of a handshake sent: closed,
        // without a word and without a failure to count.
        let record_begun: &[u8] = &[0x16, 0x03, 0x01, 0x00, 0xf0, 0x01, 0x00];
        for sent in [&b""[..], record_begun] {
            let mut connection = Secured::accepted(limits, &identity).await;
            connection.client.write_all(sent).await.unwrap();
            tokio::task::yield_now().await;
            assert!(!connection.served.is_finished());
            connection.closing.send(true).unwrap();
            let Secured {
                mut client,
                closing: _closing,
                served,
            } = connection;
            assert_eq!(served.await.unwrap(), None);
            let mut sent_back = Vec::new();
            let _ = client.read_to_end(&mut sent_back).await;
            assert_eq!(sent_back, b"");
        }

        // The handshake is done and no request has begun: closed as well.
        let Secured {
            client: pipe,
            closing,
            served,
        } = Secured::accepted(limits, &identity).await;
        let mut stream = handshake(&client, pipe).await.unwrap();
        closing.send(true).unwrap();
        assert_eq!(served.await.unwrap(), None);
        assert_eq!(answer(&mut stream).await, "");

        // The handshake is done and a request has begun: it is finished
        // and answered.
        let (half, rest) = HEALTH_CHECK.split_at(9);
        let Secured {
            client: pipe,
            closing,
            served,
        } = Secured::accepted(limits, &identity).await;
        let mut stream = handshake(&client, pipe).await.unwrap();
        stream.write_all(half).await.unwrap();
        tokio::task::yield_now().await;
        closing.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(!served.is_finished());
        stream.write_all(rest).await.unwrap();
        assert_eq!(answer(&mut stream).await, "HTTP/1.1 200 OK");
        assert_eq!(served.await.unwrap(), None);

        // None of that waited for a timeout.
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    // ----- a listener, on a socket -----

    /// One listener from its first connection to its last: a request is
    /// served with the address of its peer, every connection carries one
    /// request and is counted while it is open, and at shutdown the listener
    /// closes at once, the connections that have no request are closed, and
    /// the request in progress is still finished.
    #[test]
    fn a_listener_serves_counts_and_drains() {
        in_turn(async {
            let limits = Limits {
                request_head: NEVER,
                ..default_limits()
            };
            let idle = open_connections();
            let malformed = counted_as("malformed");
            let listening = listen(application(), limits).await;
            let address = listening.address;

            // An upload that waits to be asked for its body. The server asks
            // once the handler reads, so from then on a request is in progress.
            let mut upload = TcpStream::connect(address).await.unwrap();
            let head = "POST /api/v1/secrets HTTP/1.1\r\nHost: test\r\n\
                    Content-Type: application/octet-stream\r\nContent-Length: 64\r\n\
                    Expect: 100-continue\r\n\r\n";
            upload.write_all(head.as_bytes()).await.unwrap();
            let mut interim = [0_u8; 25];
            tokio::time::timeout(PATIENCE, upload.read_exact(&mut interim))
                .await
                .expect("the server asks for the body")
                .unwrap();
            assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
            assert_eq!(open_connections(), idle + 1);

            // The application answers 500 to a request without a peer address,
            // so this answer shows that the loop attached one.
            let mut probe = TcpStream::connect(address).await.unwrap();
            probe.write_all(HEALTH_CHECK).await.unwrap();
            // One request to a connection: the answer says so, and the server
            // closes after it. With a head timeout of an hour, nothing else
            // could have ended this read.
            let answer = read_to_close(&mut probe).await;
            assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert!(answer.ends_with(b"\r\n\r\nok\n"));
            let answer = String::from_utf8(answer).unwrap().to_lowercase();
            assert!(answer.contains("\r\nconnection: close\r\n"), "{answer}");

            // A request that is no HTTP is answered below the application. It
            // has no line in the log, and is counted.
            let mut garbled = TcpStream::connect(address).await.unwrap();
            garbled.write_all(b"GARBAGE\r\n\r\n").await.unwrap();
            let answer = read_to_close(&mut garbled).await;
            assert!(answer.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
            until("the malformed request is counted", || {
                counted_as("malformed") == malformed + 1
            })
            .await;

            // Two connections that send nothing, as a browser opens them ahead
            // of time. They are open, and nothing but shutdown will end them.
            let mut waiting = [
                TcpStream::connect(address).await.unwrap(),
                TcpStream::connect(address).await.unwrap(),
            ];
            until("the connections are accepted", || {
                open_connections() == idle + 3
            })
            .await;

            // Shutdown: the connections without a request are closed, with
            // nothing sent on them.
            listening.stop.send(()).unwrap();
            for connection in &mut waiting {
                assert_eq!(read_to_close(connection).await, b"");
            }
            // No new connection is taken. A connection that arrived before the
            // loop saw the signal is never accepted either, so the refusal comes
            // within a few attempts.
            let refused = async {
                loop {
                    match TcpStream::connect(address).await {
                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => break,
                        _ => tokio::time::sleep(Duration::from_millis(5)).await,
                    }
                }
            };
            tokio::time::timeout(PATIENCE, refused)
                .await
                .expect("the listener is closed at shutdown");

            // The upload is still in progress, and is waited for.
            assert!(!listening.serving.is_finished());
            let mut blob = [0xa5_u8; 64];
            blob[0] = 0x01;
            upload.write_all(&blob).await.unwrap();
            let answer = read_to_close(&mut upload).await;
            assert!(answer.starts_with(b"HTTP/1.1 201 Created\r\n"));

            tokio::time::timeout(PATIENCE, listening.serving)
                .await
                .expect("the loop ends once nothing is in progress")
                .unwrap();
            assert_eq!(open_connections(), idle);
            // None of that was a failure but the one request that was no HTTP.
            assert_eq!(counted_as("malformed"), malformed + 1);
        });
    }

    /// A connection has one deadline for everything. When it is reached the
    /// connection is cut, whatever it was doing, and counted.
    #[test]
    fn a_connection_that_reaches_its_deadline_is_cut_and_counted() {
        in_turn(async {
            let limits = Limits {
                request_head: NEVER,
                connection_total: Duration::from_millis(200),
                ..default_limits()
            };
            let (idle, cut) = (open_connections(), counted_as("deadline"));
            let listening = listen(application(), limits).await;

            // Half a head, and then nothing: only the deadline can end this,
            // and it is counted from the moment the connection is taken, which
            // is no earlier than the moment it is asked for.
            let started = std::time::Instant::now();
            let mut slow = TcpStream::connect(listening.address).await.unwrap();
            slow.write_all(b"GET /healthz HT").await.unwrap();
            assert_eq!(read_to_close(&mut slow).await, b"");
            assert!(started.elapsed() >= limits.connection_total);
            until("the cut is counted", || counted_as("deadline") == cut + 1).await;
            until("the connection is gone", || open_connections() == idle).await;

            // A request within the deadline is served as ever.
            let mut probe = TcpStream::connect(listening.address).await.unwrap();
            probe.write_all(HEALTH_CHECK).await.unwrap();
            assert!(
                read_to_close(&mut probe)
                    .await
                    .starts_with(b"HTTP/1.1 200 OK\r\n")
            );
            listening.stop.send(()).unwrap();
            tokio::time::timeout(PATIENCE, listening.serving)
                .await
                .expect("the loop ends")
                .unwrap();
            assert_eq!(counted_as("deadline"), cut + 1);
        });
    }

    /// One client may hold its share of a listener's places. One more
    /// connection is closed as soon as it is accepted, with nothing sent on
    /// it, and is served as soon as another has gone. Here that is 64 of the
    /// 512 places that the listener of the application has by default, 9 of
    /// 72, and 8 of 16: an eighth of so few places would be fewer than a
    /// browser needs to load a page.
    #[test]
    fn a_client_at_its_cap_is_turned_away_as_soon_as_it_connects() {
        in_turn(async {
            for (places, cap) in [(512, 64), (72, 9), (16, 8)] {
                // Nothing but the cap closes a connection here for want of
                // a request.
                let limits = Limits {
                    max_connections: places,
                    request_head: NEVER,
                    ..default_limits()
                };
                let idle = open_connections();
                let rejected = scraped("connections_rejected_total");
                let listening = listen(application(), limits).await;
                let address = listening.address;

                // As many connections as one client may have. They send
                // nothing, and stay open.
                let mut held = Vec::new();
                for _ in 0..cap {
                    held.push(TcpStream::connect(address).await.unwrap());
                }
                until("the connections are accepted", || {
                    open_connections() == idle + cap
                })
                .await;

                // One more: accepted and closed, without a byte and without
                // a place among the open ones. It sends nothing itself, so
                // that it is closed in good order and not reset.
                for _ in 0..3 {
                    let mut refused = TcpStream::connect(address).await.unwrap();
                    assert_eq!(read_to_close(&mut refused).await, b"");
                }
                // Other tests of this process may count at the same time,
                // so this is a lower bound.
                assert!(scraped("connections_rejected_total") >= rejected + 3);
                // The client has its share and no more: every other place
                // of the listener is free for somebody else.
                assert_eq!(open_connections(), idle + cap);
                assert!(cap < u64::try_from(places).unwrap());

                // One of them goes, and the next connection is served.
                drop(held.pop());
                until("the connection that left is gone", || {
                    open_connections() == idle + cap - 1
                })
                .await;
                let mut probe = TcpStream::connect(address).await.unwrap();
                probe.write_all(HEALTH_CHECK).await.unwrap();
                let answer = read_to_close(&mut probe).await;
                assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));

                drop(held);
                listening.stop.send(()).unwrap();
                tokio::time::timeout(PATIENCE, listening.serving)
                    .await
                    .expect("the loop ends")
                    .unwrap();
                assert_eq!(open_connections(), idle);
            }
        });
    }

    /// Where a client's share is every place of a listener, which it is of
    /// a listener with eight places or fewer, the cap turns nobody away. A
    /// client that has every place has no more than its share, and its next
    /// connection is not taken while it has them: it waits, as every
    /// connection does at the listener's own limit, and is served when
    /// another has gone.
    #[test]
    fn where_the_share_is_every_place_a_client_waits_for_one() {
        in_turn(async {
            for places in [8_usize, 5, 1] {
                let all = u64::try_from(places).unwrap();
                // Nothing closes a connection here for want of a request.
                let limits = Limits {
                    max_connections: places,
                    request_head: NEVER,
                    ..default_limits()
                };
                let idle = open_connections();
                let listening = listen(application(), limits).await;
                let address = listening.address;

                // Every place of the listener, held by this one client with
                // connections that say nothing.
                let mut held = Vec::new();
                for _ in 0..places {
                    held.push(TcpStream::connect(address).await.unwrap());
                }
                until("every place is taken", || open_connections() == idle + all).await;

                // One more, with a whole request. Had it been turned away at
                // the cap, it would be closed without an answer.
                let mut waiting = TcpStream::connect(address).await.unwrap();
                waiting.write_all(HEALTH_CHECK).await.unwrap();
                assert_eq!(open_connections(), idle + all);
                drop(held.pop());
                let answer = read_to_close(&mut waiting).await;
                assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{places}");

                drop(held);
                listening.stop.send(()).unwrap();
                tokio::time::timeout(PATIENCE, listening.serving)
                    .await
                    .expect("the loop ends")
                    .unwrap();
                assert_eq!(open_connections(), idle);
            }
        });
    }

    /// The peer of a connection is named in the log by its canonical
    /// address, as the client of a request is: an IPv4 client of a listener
    /// on an IPv6 address has one spelling there, and not two. Where the
    /// operator has chosen not to record addresses, it is not named at all.
    #[test]
    fn a_peer_is_named_by_its_canonical_address_where_addresses_are_logged() {
        let cap = |of: &[(&str, &str)]| ClientCap {
            proxies: TrustedProxies::Unset,
            connections: Arc::new(ClientCounters::connections(512)),
            logging: settings(of).client_logging(),
        };
        let named = |cap: &ClientCap, peer: &str| {
            let name = cap.named(peer.parse().unwrap()).address();
            name.map(|address| address.to_string())
        };
        let logged = cap(&[]);
        for (peer, name) in [
            ("203.0.113.7", "203.0.113.7"),
            ("::ffff:203.0.113.7", "203.0.113.7"),
            ("2001:db8::7", "2001:db8::7"),
            ("::1", "::1"),
        ] {
            assert_eq!(named(&logged, peer).as_deref(), Some(name));
        }
        let hidden = cap(&[("ST_LOG_CLIENT_IP", "false")]);
        for peer in ["203.0.113.7", "::ffff:203.0.113.7", "2001:db8::7"] {
            assert_eq!(named(&hidden, peer), None);
        }
    }

    /// The connections of a proxy carry the requests of many clients, and
    /// behind a balancer that names nobody no client can be told from
    /// another. Neither is capped when it connects: only the places of the
    /// listener bound them.
    #[test]
    fn a_proxy_and_the_peers_behind_a_balancer_are_not_capped_per_client() {
        in_turn(async {
            const MORE_THAN_THE_CAP: u64 = 66;
            let limits = Limits {
                request_head: NEVER,
                ..default_limits()
            };
            let this_host = TrustedProxies::List(vec![Cidr::parse("127.0.0.0/8").unwrap()]);
            for proxies in [this_host, TrustedProxies::None] {
                let listening = listen_to(application(), limits, proxies).await;
                let idle = open_connections();
                let mut held = Vec::new();
                for _ in 0..MORE_THAN_THE_CAP {
                    held.push(TcpStream::connect(listening.address).await.unwrap());
                }
                until("all of them are accepted and stay open", || {
                    open_connections() == idle + MORE_THAN_THE_CAP
                })
                .await;
                // And the last of them is served like the first.
                let mut last = held.pop().unwrap();
                last.write_all(HEALTH_CHECK).await.unwrap();
                let answer = read_to_close(&mut last).await;
                assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));

                drop(held);
                listening.stop.send(()).unwrap();
                tokio::time::timeout(PATIENCE, listening.serving)
                    .await
                    .expect("the loop ends")
                    .unwrap();
                assert_eq!(open_connections(), idle);
            }
        });
    }

    /// The pieces in which a request body reaches a handler are cut from
    /// the connection's read buffer, so none is larger than that buffer can
    /// be: below twice the bound that hyper is given (see
    /// `Limits::read_buffer_bytes`). Without that bound a piece is as large
    /// as hyper's own, which is about 400 KiB.
    #[test]
    fn no_piece_of_a_request_body_is_larger_than_the_read_buffer() {
        in_turn(async {
            const BODY_BYTES: usize = 4 * 1024 * 1024;
            let limits = default_limits();
            let (largest, total) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let sink = {
                let (largest, total) = (Arc::clone(&largest), Arc::clone(&total));
                move |request: Request| {
                    let (largest, total) = (Arc::clone(&largest), Arc::clone(&total));
                    async move {
                        // The client is given time to fill the socket, so that
                        // a buffer of any size could be filled in one read.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let mut body = request.into_body();
                        while let Some(frame) = body.frame().await {
                            if let Ok(piece) = frame.unwrap().into_data() {
                                largest.fetch_max(piece.len(), Relaxed);
                                total.fetch_add(piece.len(), Relaxed);
                            }
                        }
                        "read"
                    }
                }
            };
            let listening = listen(Router::new().route("/sink", post(sink)), limits).await;

            let mut client = TcpStream::connect(listening.address).await.unwrap();
            let head = format!(
                "POST /sink HTTP/1.1\r\nHost: test\r\nContent-Length: {BODY_BYTES}\r\n\r\n"
            );
            client.write_all(head.as_bytes()).await.unwrap();
            client.write_all(&vec![0x5a; BODY_BYTES]).await.unwrap();
            let answer = read_to_close(&mut client).await;
            assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert!(answer.ends_with(b"\r\n\r\nread"));

            assert_eq!(total.load(Relaxed), BODY_BYTES);
            let largest = largest.load(Relaxed);
            assert!(largest < 2 * limits.read_buffer_bytes(), "{largest}");
            // The buffer was put to use, and not merely never filled.
            assert!(largest > MIN_READ_BUFFER_BYTES, "{largest}");
            listening.stop.send(()).unwrap();
            tokio::time::timeout(PATIENCE, listening.serving)
                .await
                .expect("the loop ends")
                .unwrap();
        });
    }
}
