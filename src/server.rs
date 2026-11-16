//! Accept loop: HTTP/1.1 only, one request per connection, optional TLS.
//!
//! Deliberate properties (see the plan, section 5):
//! - No HTTP/2 code path exists (hyper's `http1` builder only; ALPN `http/1.1`).
//! - Keep-alive is off, so every connection carries exactly one exchange and
//!   has one total deadline. There is no idle pool to tune or to race against
//!   a reverse proxy's keep-alive.
//! - Connections are capped by a semaphore taken *before* `accept`, so at the
//!   cap the kernel backlog absorbs the burst instead of this process.
//! - `writev(true)` keeps hyper in its queue write strategy: a response body
//!   is held (not copied) until written, which is what lets an in-flight
//!   permit travel inside the response bytes.
//! - The buffer that a connection reads into is held to the size of the
//!   largest request head, so what a connection takes besides its blob
//!   bytes is small and is counted (`config::CONNECTION_MEMORY_BYTES`).
//! - A connection that ends badly below the application is counted by kind
//!   (`telemetry::ConnectionFailure`). No text of an error is ever looked at.
//! - At shutdown a connection that has sent nothing is closed at once, and
//!   one that has begun a request is given the time to finish it.

use std::{future::Future, io, net::SocketAddr, pin::pin, sync::Arc, time::Duration};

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
    net::TcpListener,
    sync::{Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;
use tower_service::Service as _;

use crate::{
    config::{Config, REQUEST_HEAD_TIMEOUT},
    telemetry::{self, ConnectionFailure},
};

/// How long a TLS handshake may take.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest request head. This service sets no cookies and has no long
/// paths, so what a browser sends it is a fraction of this.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// hyper refuses a read buffer that may not grow to this, with a panic.
const MIN_READ_BUFFER_BYTES: usize = 8192;

/// How long shutdown waits for the requests in progress.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the loop waits after `accept` has failed for want of a resource,
/// before it asks again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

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
    /// Maximum lifetime of a connection (head + request + response).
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

/// Whether `accept` is failing at the moment. A run of failures is one
/// episode: it is waited out, and it gets one log line, not one for every
/// attempt. An episode ends with the next connection that is accepted.
#[derive(Debug, Default)]
struct Accepting {
    failing: bool,
}

impl Accepting {
    fn succeeded(&mut self) {
        self.failing = false;
    }

    /// Deals with an `accept` that failed, and returns when the loop may ask
    /// again.
    async fn failed(&mut self, error: &io::Error) {
        if is_about_one_connection(error) {
            return;
        }
        // Typically EMFILE or ENFILE: this process or the host is out of
        // file descriptors. The connection stays in the queue, so asking
        // again at once would spin, and logging every attempt would fill
        // the disk at ten lines a second.
        if !self.failing {
            self.failing = true;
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
        .max_buf_size(limits.read_buffer_bytes())
        .keep_alive(false)
        // hyper's default, written out because it is a choice. A client that
        // closes its sending side while its request is in progress is taken
        // to have left: the request is dropped at once and gives back what
        // it held, and a store operation that had begun is logged as not
        // delivered. With `true` a client that has left would go unnoticed
        // until its answer could not be written. The price is that a client
        // which sends a request and then closes its sending side gets no
        // answer. Browsers, proxies and the reference client do not do that.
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

/// Serve `app` on `listener` until `shutdown` resolves, then drain: the
/// listener is closed, and the requests in progress get `limits.drain` to
/// finish.
///
/// `tls` is `None` for plain HTTP (behind a TLS-terminating proxy, or loopback).
pub async fn serve(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsConfig>,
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
                Ok(connection) => {
                    accepting.succeeded();
                    connection
                }
                Err(error) => {
                    accepting.failed(&error).await;
                    continue;
                }
            },
        };
        let _ = tcp.set_nodelay(true);

        let application = match make.call(peer).await {
            Ok(service) => TowerToHyperService::new(service),
            Err(never) => match never {},
        };
        let tls_config = tls.as_ref().map(|rx| rx.borrow().clone());
        let http = http.clone();
        let closing = closing.subscribe();

        tokio::spawn(async move {
            let _permit = permit;
            // Declared after the permit and therefore dropped before it:
            // when every permit is back, the gauge is back as well.
            let _open = telemetry::metrics().connection_opened();
            let exchange = async {
                match tls_config {
                    None => converse(&http, TokioIo::new(tcp), application, closing).await,
                    Some(config) => {
                        let handshake = TlsAcceptor::from(config).accept(tcp);
                        if let Ok(Ok(stream)) =
                            tokio::time::timeout(limits.tls_handshake, handshake).await
                        {
                            converse(&http, TokioIo::new(stream), application, closing).await
                        } else {
                            // No HTTP was spoken, so there is no kind of
                            // HTTP failure to count this under.
                            Ok(())
                        }
                    }
                }
            };
            // One total deadline per connection; dropping the future closes the socket.
            let failure = match tokio::time::timeout(limits.connection_total, exchange).await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(failure_of(&error)),
                Err(_) => Some(ConnectionFailure::Deadline),
            };
            if let Some(failure) = failure {
                telemetry::metrics().connection_failed(failure);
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
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use axum::{extract::Request, routing::post};
    use http_body_util::BodyExt as _;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
        net::TcpStream,
        sync::{Mutex, oneshot},
        task::JoinHandle,
        time::Instant,
    };

    use super::*;
    use crate::{
        app::{AppState, router},
        config::CONNECTION_MEMORY_BYTES,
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
    /// The tests that open connections through [`serve`] compare them
    /// exactly, so they take turns.
    static SERVING: Mutex<()> = Mutex::const_new(());

    /// A listener on a loopback port that the system picks.
    struct Listening {
        address: SocketAddr,
        stop: oneshot::Sender<()>,
        serving: JoinHandle<()>,
    }

    async fn listen(app: Router, limits: Limits) -> Listening {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let serving = tokio::spawn(serve(listener, app, None, limits, async move {
            let _ = stopped.await;
        }));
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
        // The head, the largest upload and its short answer: 10 + 205 + 30.
        assert_eq!(limits.connection_total, Duration::from_secs(245));
        assert_eq!(limits.drain, Duration::from_secs(20));

        // What the operator sets is what the listener gets.
        let config = settings(&[("ST_MAX_CONNECTIONS", "7"), ("ST_MAX_SECRET_BYTES", "29")]);
        let limits = Limits::from_config(&config);
        assert_eq!(limits.max_connections, 7);
        assert_eq!(limits.connection_total, Duration::from_millis(85_001));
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

    /// The memory ceiling that an operator is shown counts every connection
    /// with `CONNECTION_MEMORY_BYTES`. The arithmetic is at that constant:
    /// four read buffers at once, each below twice the bound that hyper is
    /// given and rounded up by a quarter at the most, and 32 KiB for
    /// everything else. Whoever lets the read buffer grow further has to do
    /// it again, there and here.
    #[test]
    fn the_allowance_for_a_connection_covers_its_buffers() {
        let limits = Limits::from_config(&settings(&[]));
        let largest_buffer = 2 * u64::try_from(limits.read_buffer_bytes()).unwrap();
        let worst_case = 4 * (largest_buffer + largest_buffer / 4) + 32 * 1024;
        assert_eq!(worst_case, 192 * 1024);
        assert!(worst_case <= CONNECTION_MEMORY_BYTES);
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

    /// What the loop does about each failed `accept`: a run of failures is
    /// waited out, a tenth of a second at a time, and logged once.
    #[tokio::test(start_paused = true)]
    async fn a_run_of_accept_failures_is_waited_out_and_logged_once() {
        // Every line that is logged on this thread, which is the thread of
        // everything this test does.
        let log = Log::default();
        let writer = log.clone();
        let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
        let _logging = tracing::subscriber::set_default(subscriber);
        let started = Instant::now();
        // How many `accept_error` lines there are, and how long the loop
        // has been made to wait, in tenths of a second.
        let so_far = || {
            let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            for line in text.lines() {
                assert!(line.contains(r#""event":"accept_error""#), "{line}");
                assert!(line.contains(r#""level":"ERROR""#), "{line}");
            }
            (text.lines().count(), started.elapsed().as_millis() / 100)
        };
        let out_of_descriptors = || io::Error::from_raw_os_error(24);
        let peer_gave_up = [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionRefused,
        ];

        // The first failure of a run is logged and waited out. Every
        // further one is waited out like the first, and says nothing.
        let mut accepting = Accepting::default();
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(so_far(), (1, 1));
        assert_eq!(started.elapsed(), Duration::from_millis(100));
        for errno in [24, 23, 24, 24] {
            accepting.failed(&io::Error::from_raw_os_error(errno)).await;
        }
        assert_eq!(so_far(), (1, 5));
        // A peer that gave up is neither waited for nor logged, and it does
        // not end the run: the process is as short of descriptors as before.
        for kind in peer_gave_up {
            accepting.failed(&io::Error::from(kind)).await;
        }
        assert_eq!(so_far(), (1, 5));
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(so_far(), (1, 6));

        // A connection that is accepted ends the run, and the next failure
        // begins another one, with a line of its own.
        accepting.succeeded();
        accepting.failed(&out_of_descriptors()).await;
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(so_far(), (2, 8));
        accepting.succeeded();
        accepting.succeeded();
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(so_far(), (3, 9));

        // Peers that give up begin no run, however many of them there are.
        let mut accepting = Accepting::default();
        for kind in peer_gave_up {
            accepting.failed(&io::Error::from(kind)).await;
        }
        assert_eq!(so_far(), (3, 9));
        accepting.failed(&out_of_descriptors()).await;
        assert_eq!(so_far(), (4, 10));
        assert_eq!(started.elapsed(), Duration::from_secs(1));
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

    /// Serves one connection of `limits` over a pipe, to a client that has
    /// already sent `sent`.
    async fn piped(limits: Limits, sent: &[u8]) -> Piped {
        // Room for everything a test sends before the server reads.
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(sent).await.unwrap();
        let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        let mut make = application().into_make_service_with_connect_info::<SocketAddr>();
        let application = match make.call(peer).await {
            Ok(service) => TowerToHyperService::new(service),
            Err(never) => match never {},
        };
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

    // ----- a listener, on a socket -----

    /// One listener from its first connection to its last: a request is
    /// served with the address of its peer, every connection carries one
    /// request and is counted while it is open, and at shutdown the listener
    /// closes at once, the connections that have no request are closed, and
    /// the request in progress is still finished.
    #[tokio::test]
    async fn a_listener_serves_counts_and_drains() {
        let _turn = SERVING.lock().await;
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
    }

    /// A connection has one deadline for everything. When it is reached the
    /// connection is cut, whatever it was doing, and counted.
    #[tokio::test]
    async fn a_connection_that_reaches_its_deadline_is_cut_and_counted() {
        let _turn = SERVING.lock().await;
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
    }

    /// The pieces in which a request body reaches a handler are cut from
    /// the connection's read buffer, so none is larger than that buffer can
    /// be: below twice the bound that hyper is given (see
    /// `Limits::read_buffer_bytes`). Without that bound a piece is as large
    /// as hyper's own, which is about 400 KiB.
    #[tokio::test]
    async fn no_piece_of_a_request_body_is_larger_than_the_read_buffer() {
        const BODY_BYTES: usize = 4 * 1024 * 1024;
        let _turn = SERVING.lock().await;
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
        let head =
            format!("POST /sink HTTP/1.1\r\nHost: test\r\nContent-Length: {BODY_BYTES}\r\n\r\n");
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
    }
}
