#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! The accept loop, on sockets.
//!
//! Every test here runs `server::serve_with_client_cap` on a loopback port
//! that the system picks, as the binary runs it, and is a client of it: in
//! raw HTTP/1.1 where the listener is plain, and through a TLS client where
//! it has a certificate. A certificate is made when its test runs, in a
//! directory of the test's own outside this checkout, which the test
//! removes again, and it is loaded by `tls::load`: what a listener serves
//! here is what the service would serve.
//!
//! What time it is, is the real time, and a test never says that something
//! happened soon enough: only that it happened, and that it did not happen
//! before its time. Where a test is about a limit, the listener has that
//! limit made small, and nothing on such a listener has to be in time. A
//! limit that the settings make and that cannot be small is reached with
//! [`leap`].
//!
//! The metrics belong to the process, and so do its file descriptors, so
//! the tests take turns ([`in_turn`]), and none leaves a connection behind.
//! Each runs on a runtime of one thread, which is the test's own thread: the
//! lines that a test's listeners log are the lines of that thread, and where
//! a test says that the server cannot have looked at something yet, that is
//! why.

mod hidden;

use std::{
    future::Future,
    io::{self, Read as _, Write as _},
    net::SocketAddr,
    os::unix::fs::DirBuilderExt as _,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::Router;
use bytes::Bytes;
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, HandshakeKind, ProtocolVersion,
    RootCertStore, SupportedProtocolVersion,
    pki_types::{CertificateDer, ServerName},
    version::{TLS12, TLS13},
};
use secrets_transfer::{
    app::{AppState, router},
    config::{ClientLogging, Config, TlsFiles},
    limits::{ClientCounters, TrustedProxies},
    listeners,
    server::{ClientCap, Limits, TlsConfig, serve_with_client_cap},
    store::{MemoryStore, Store},
    telemetry,
    tls::{self, Reloader},
    types::{ReadCount, Reads, SecretId},
};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{Notify, oneshot},
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsConnector;
use tracing::subscriber::DefaultGuard;

// ---------------------------------------------------------------------------
// Time, turns and counts
// ---------------------------------------------------------------------------

/// No step below takes this long. It only keeps a broken one from hanging
/// the test run.
const PATIENCE: Duration = Duration::from_secs(60);

/// Longer than any test waits. A limit that is set to this ends nothing, so
/// whatever a test sees ended was ended by something else.
const NEVER: Duration = Duration::from_secs(60 * 60);

/// How many connections one client may have on a listener that has the 512
/// places of the default settings: an eighth of them.
const CAP: u64 = 64;

/// The connection gauge and the counters of failed and rejected connections
/// belong to the process, and the tests compare them exactly. A test with
/// sixty-five clients also has well over a hundred sockets open, in a
/// process that may have 256. So the tests take turns.
static SERVING: Mutex<()> = Mutex::new(());

/// Runs `test` when it is its turn, on a runtime of one thread, which is
/// the thread of the caller.
///
/// The turn is given up after the runtime has ended, and with the runtime
/// every connection that the test left open: also those of a test that
/// failed. So no test finds the gauge moved by the one before it, and a test
/// that fails does not make the next one fail.
fn in_turn(test: impl Future<Output = ()>) {
    // A test that failed while it had its turn is no reason for the others
    // to fail.
    let _turn = SERVING.lock().unwrap_or_else(PoisonError::into_inner);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(test);
}

/// Moves the clock of this test's runtime forward by `time`, in one step.
///
/// This is for a deadline that the settings make and that cannot be made
/// small. The clock is stopped for the leap and for nothing else. A clock
/// that is left stopped moves on by itself, to the next timer, whenever no
/// task can run, and a task that waits for a socket cannot: on such a clock
/// a timeout can come before bytes that are on their way.
///
/// Every timer that falls within the leap is due at once. So a test leaps
/// only when the deadline it means is the one that is running, and never
/// from inside a wait of its own.
async fn leap(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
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

/// One series of the process-wide metrics, as a scrape shows it.
fn scraped(series: &str) -> u64 {
    let text = telemetry::metrics().render();
    let prefix = format!("secrets_transfer_{series} ");
    let line = text
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no series {series}"));
    line[prefix.len()..].parse().unwrap()
}

/// The gauge of open connections, on every listener of this process.
fn open_connections() -> u64 {
    scraped("connections_active")
}

/// How many connections were counted as having failed in this way.
fn counted_as(kind: &str) -> u64 {
    scraped(&format!("connections_failed_total{{kind=\"{kind}\"}}"))
}

/// How many connections and requests were turned away because their client
/// had as many as one client may have.
fn turned_away() -> u64 {
    scraped("connections_rejected_total")
}

/// The bytes of the blobs that are on their way to clients.
fn on_their_way_out() -> u64 {
    scraped("inflight_bytes{direction=\"reveal\"}")
}

// ---------------------------------------------------------------------------
// The log
// ---------------------------------------------------------------------------

/// What reached the log, in the bytes the production formatter wrote.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Collects every line that is logged on this thread, from any target
    /// and at any level, for as long as the guard is kept. The thread is
    /// the one that everything of a test runs on.
    fn capture() -> (Self, DefaultGuard) {
        Self::capture_within(u32::MAX)
    }

    /// The same, with `lines_per_second` for the lines that have a budget:
    /// with none at all, every such line is dropped.
    fn capture_within(lines_per_second: u32) -> (Self, DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = telemetry::capture(move || writer.clone(), lines_per_second);
        (log, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// The lines of one event. Every line has to be a JSON object.
    fn events(&self, event: &str) -> Vec<Value> {
        self.text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|line| line["event"] == event)
            .collect()
    }

    /// The names of the events that were logged, in order.
    fn names(&self) -> Vec<String> {
        self.text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .map(|line| line["event"].as_str().unwrap().to_owned())
            .collect()
    }

    /// The connections that a listener let go of, as the log has them, in
    /// their order: the reason of each `connection_dropped` line and the
    /// peer that it names, if it names one. Every such line is held here
    /// to what it is: a line at INFO with those two fields and no other.
    fn dropped(&self) -> Vec<(String, Option<String>)> {
        let lines = self.events("connection_dropped");
        let dropped = lines.iter().map(|line| {
            assert_eq!(line["level"], "INFO", "{line}");
            let mut fields: Vec<&str> = line
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            fields.retain(|field| !["timestamp", "level", "target", "event"].contains(field));
            let peer = line
                .get("peer")
                .map(|peer| peer.as_str().unwrap().to_owned());
            let expected: &[&str] = if peer.is_some() {
                &["peer", "reason"]
            } else {
                &["reason"]
            };
            fields.sort_unstable();
            assert_eq!(fields, expected, "{line}");
            (line["reason"].as_str().unwrap().to_owned(), peer)
        });
        dropped.collect()
    }

    /// How many of those lines give `reason`, each of which has to name
    /// this host as the peer: every connection of these tests comes from it.
    fn dropped_for(&self, reason: &str) -> usize {
        let dropped = self.dropped();
        let for_it = dropped.iter().filter(|(given, _)| given == reason);
        for_it
            .inspect(|(_, peer)| assert_eq!(peer.as_deref(), Some("127.0.0.1")))
            .count()
    }
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// One instance of the application: its settings and its state.
struct Instance {
    config: Config,
    state: Arc<AppState>,
}

impl Instance {
    fn new(settings: &[(&str, &str)]) -> Self {
        let config = Config::load(None, settings.iter().copied()).unwrap();
        let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
        let state = AppState::new(config.clone(), store);
        Self { config, state }
    }

    fn router(&self) -> Router {
        router(Arc::clone(&self.state))
    }

    /// The limits that the service gives the listener of this instance.
    fn limits(&self) -> Limits {
        Limits::from_config(&self.config)
    }

    /// What the service tells the listener of this instance about its
    /// clients: whose connections are a proxy's, the count that the
    /// application counts with as well, and whether a line of the log may
    /// carry an address.
    fn clients(&self) -> ClientCap {
        ClientCap {
            proxies: self.config.trusted_proxies.clone(),
            connections: self.state.connections(),
            logging: self.config.client_logging(),
        }
    }

    /// Puts `blob` into the store, to be read `reads` times, and returns the
    /// id that opens it. The item lives for a day: longer than any [`leap`].
    async fn stored(&self, blob: &[u8], reads: Reads) -> String {
        let id = SecretId::generate().unwrap();
        let lifetime = Duration::from_secs(24 * 60 * 60);
        let blob = Bytes::copy_from_slice(blob);
        let store = self.state.store();
        store
            .put(&id.store_key(), blob, reads, lifetime, || true)
            .await
            .unwrap();
        id.expose_hex()
    }

    /// How many items the store holds.
    fn items(&self) -> u64 {
        self.state.store().items_lost_at_shutdown().unwrap()
    }
}

/// A listener on a loopback port that the system picks.
struct Listening {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    serving: JoinHandle<()>,
}

/// What a listener is told of its clients where a test is about something
/// else than the cap for one client: that nobody can be told apart, as it
/// is behind a balancer that names nobody. Every connection of these tests
/// comes from this host. A listener that took this host for one client
/// would turn away what a test has to see it serve, or leave in its queue.
fn nobody_is_counted(limits: &Limits) -> ClientCap {
    ClientCap {
        proxies: TrustedProxies::None,
        connections: Arc::new(ClientCounters::connections(limits.max_connections)),
        logging: addresses_are_logged(),
    }
}

/// What a listener is told of its clients where this host is to be one: a
/// client that connects itself, and that may hold its share of the places
/// that `limits` gives the listener.
fn this_host_is_a_client(limits: &Limits) -> ClientCap {
    ClientCap {
        proxies: TrustedProxies::Unset,
        ..nobody_is_counted(limits)
    }
}

/// `ST_LOG_CLIENT_IP` as it is unless an operator says otherwise: a line of
/// the log may carry an address.
fn addresses_are_logged() -> ClientLogging {
    Config::load(None, [] as [(&str, &str); 0])
        .unwrap()
        .client_logging()
}

/// Serves `app` the way the binary does: with a certificate if `tls` is
/// one, and with the cap on each client's connections that `clients` is.
/// Without one, nobody is counted: see [`nobody_is_counted`].
///
/// In one thing such a listener is not the binary's: at shutdown it waits
/// for its connections without an end, where the service gives up after
/// twenty seconds. A connection that never gave back its place among the
/// listener's connections is then a listener that never ends, and its test
/// fails. With the twenty seconds it would only be a test that takes twenty
/// seconds longer.
async fn listen(
    app: Router,
    tls: Option<TlsConfig>,
    clients: Option<ClientCap>,
    limits: Limits,
) -> Listening {
    let limits = Limits {
        drain: NEVER,
        ..limits
    };
    listen_and_give_up_as_told(app, tls, clients, limits).await
}

/// The same, for the test that is about the wait at shutdown: here it is as
/// long as `limits` says.
async fn listen_and_give_up_as_told(
    app: Router,
    tls: Option<TlsConfig>,
    clients: Option<ClientCap>,
    limits: Limits,
) -> Listening {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let stopped = async move {
        let _ = stopped.await;
    };
    let clients = clients.unwrap_or_else(|| nobody_is_counted(&limits));
    let serving = tokio::spawn(serve_with_client_cap(
        listener, app, tls, clients, limits, stopped,
    ));
    Listening {
        address,
        stop,
        serving,
    }
}

impl Listening {
    /// Tells the listener to stop, and waits until its connections are done.
    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(PATIENCE, self.serving)
            .await
            .expect("the loop ends once nothing is in progress")
            .unwrap();
    }
}

/// Waits until nothing listens at `address` any more. A connection that
/// arrived before the listener was closed is never taken either, so the
/// refusal comes within a few attempts.
async fn refuses_connections(address: SocketAddr) {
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
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

/// A directory of one test's own, under the system's directory for
/// temporary files and so outside this checkout. It is removed with
/// everything in it when the test is done with it, also when the test fails.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut tag = [0_u8; 8];
        aws_lc_rs::rand::fill(&mut tag).unwrap();
        let tag: String = tag.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("secrets-transfer-server-{tag}"));
        // The files are keys, if only those of a test: nobody else's to
        // read. And the directory must be new.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }

    /// Where the two files of a pair are, or will be.
    fn files(&self) -> TlsFiles {
        TlsFiles {
            cert: self.0.join("cert.pem"),
            key: self.0.join("key.pem"),
        }
    }

    /// What is this directory's alone: the last part of its name, which no
    /// line of a log may hold. Where the files of a certificate are is
    /// nobody's business but the operator's.
    fn tag(&self) -> hidden::Hidden {
        let name = self.0.file_name().unwrap().to_str().unwrap();
        let (_, tag) = name.rsplit_once('-').unwrap();
        hidden::hidden("the directory of the certificate files", tag.as_bytes())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A key and a certificate for `localhost` that is signed with that key. A
/// client that trusts this certificate accepts a server that presents it,
/// and no other server.
struct Identity {
    key: rcgen::KeyPair,
    certificate: rcgen::Certificate,
}

impl Identity {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Self { key, certificate }
    }

    fn der(&self) -> &CertificateDer<'static> {
        self.certificate.der()
    }

    /// Everything of this pair that no line of a log may hold.
    fn hidden(&self, whose: &str) -> [hidden::Hidden; 4] {
        hidden::pair(
            whose,
            &self.certificate.pem(),
            self.certificate.der(),
            &self.key.serialize_pem(),
            &self.key.serialize_der(),
        )
    }

    /// Writes the certificate and the key to `files`, in place of what was
    /// there: first the one and then the other, as a renewal does.
    fn write(&self, files: &TlsFiles) {
        std::fs::write(&files.cert, self.certificate.pem()).unwrap();
        std::fs::write(&files.key, self.key.serialize_pem()).unwrap();
    }

    /// What a listener serves that was started with this certificate and
    /// its key in its two files. The files are loaded the way the service
    /// loads them, and are not looked at again.
    fn served(&self) -> TlsConfig {
        let scratch = Scratch::new();
        let files = scratch.files();
        self.write(&files);
        let loaded = tls::load(&files).expect("a certificate and its key load");
        Reloader::new(files, loaded).1
    }
}

/// TLS 1.3 and 1.2: what a client speaks unless a test says otherwise.
const BOTH_VERSIONS: &[&SupportedProtocolVersion] = &[&TLS13, &TLS12];

/// What a client is that trusts the certificates of `trusted` and nothing
/// else, speaks `versions` of TLS and offers `protocols`.
fn client_config(
    trusted: &[&Identity],
    versions: &[&'static SupportedProtocolVersion],
    protocols: &[&str],
) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    for identity in trusted {
        roots.add(identity.der().clone()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = protocols
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    config
}

/// Such a client. Every call makes one that has met no server yet, so no
/// two of them share a session.
fn tls_client(
    trusted: &[&Identity],
    versions: &[&'static SupportedProtocolVersion],
    protocols: &[&str],
) -> TlsConnector {
    TlsConnector::from(Arc::new(client_config(trusted, versions, protocols)))
}

type Encrypted = tokio_rustls::client::TlsStream<TcpStream>;

/// The handshake of `client` on a connection that is open already. An error
/// is a handshake that failed, on either side.
async fn handshake(client: &TlsConnector, connection: TcpStream) -> io::Result<Encrypted> {
    let name = ServerName::try_from("localhost").unwrap();
    tokio::time::timeout(PATIENCE, client.connect(name, connection))
        .await
        .expect("a handshake ends, one way or the other")
}

/// A new connection of `client` to `address`, with its handshake done.
async fn secured(client: &TlsConnector, address: SocketAddr) -> io::Result<Encrypted> {
    handshake(client, TcpStream::connect(address).await?).await
}

/// What the TLS library said when it gave a handshake up.
fn refusal(gave_up: io::Result<Encrypted>) -> rustls::Error {
    let error = gave_up.expect_err("the handshake is given up");
    let said = error.get_ref().and_then(|said| said.downcast_ref());
    rustls::Error::clone(said.expect("the TLS library gave it up"))
}

/// The certificate that the listener at `address` presents to a new
/// connection of a client that trusts all of `trusted`.
async fn presented(address: SocketAddr, trusted: &[&Identity]) -> CertificateDer<'static> {
    let client = tls_client(trusted, BOTH_VERSIONS, &["http/1.1"]);
    let stream = secured(&client, address).await.unwrap();
    let chain = stream.get_ref().1.peer_certificates().unwrap();
    assert_eq!(chain.len(), 1);
    chain[0].clone()
}

// ---------------------------------------------------------------------------
// Requests and answers
// ---------------------------------------------------------------------------

const HEALTH_CHECK: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n";

/// A blob of `len` bytes that the server accepts: the version byte, then
/// bytes that differ from their neighbours.
fn blob(len: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..len)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    bytes[0] = 0x01;
    bytes
}

/// The body of a request for the item `id`.
fn id_body(id: &str) -> String {
    format!(r#"{{"id":"{id}"}}"#)
}

/// The head of a reveal whose body has `length` bytes, with the header
/// lines of `more`.
fn reveal_head(length: usize, more: &str) -> String {
    format!(
        "POST /api/v1/secrets/reveal HTTP/1.1\r\nHost: test\r\n{more}\
         Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
    )
}

/// A reveal of the item `id`, as a client sends it.
fn reveal(id: &str) -> Vec<u8> {
    let body = id_body(id);
    format!("{}{body}", reveal_head(body.len(), "")).into_bytes()
}

/// The head of an upload of `length` bytes, with the header lines of `more`.
fn upload_head(query: &str, length: usize, more: &str) -> String {
    format!(
        "POST /api/v1/secrets{query} HTTP/1.1\r\nHost: test\r\n{more}\
         Content-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n"
    )
}

/// An upload of `blob`, as a client sends it.
fn upload(blob: &[u8]) -> Vec<u8> {
    let mut request = upload_head("", blob.len(), "").into_bytes();
    request.extend_from_slice(blob);
    request
}

/// A header line that makes a client hold its body back until the server
/// asks for it.
const WAITS_TO_BE_ASKED: &str = "Expect: 100-continue\r\n";

/// Returns once the server has asked for the body of the request whose head
/// was sent with [`WAITS_TO_BE_ASKED`]. It asks when the handler first
/// reads, so from then on the request is in progress.
async fn asked_for_the_body<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut interim = [0_u8; 25];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut interim))
        .await
        .expect("the server asks for the body")
        .unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
}

/// What comes on a connection up to its end. The end may be an error: a
/// connection that the server cut or reset, or one that it closed without a
/// word of TLS. What had come by then is what the server sent.
async fn read_to_close<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut received = Vec::new();
    let _ = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut received))
        .await
        .expect("the server ends the connection");
    received
}

/// One answer in HTTP.
struct Wire {
    status: u16,
    /// The header lines as they were sent, in lower case.
    head: String,
    body: Vec<u8>,
}

impl Wire {
    fn parse(received: &[u8]) -> Self {
        let end = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a complete response head");
        let head = String::from_utf8(received[..end].to_vec())
            .unwrap()
            .to_lowercase();
        let status = head
            .strip_prefix("http/1.1 ")
            .and_then(|rest| rest.get(..3))
            .expect("a status line")
            .parse()
            .unwrap();
        Self {
            status,
            head,
            body: received[end + 4..].to_vec(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        let mut values = self
            .head
            .lines()
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix(": "));
        let value = values.next();
        assert!(values.next().is_none(), "{name} is sent twice");
        value
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    /// The answer is the application's refusal `code` and nothing else.
    #[track_caller]
    fn assert_error(&self, status: u16, code: &str) {
        assert_eq!(
            (self.status, String::from_utf8_lossy(&self.body).as_ref()),
            (status, format!(r#"{{"error":"{code}"}}"#).as_str())
        );
        assert_eq!(self.header("content-type"), Some("application/json"));
        // Every answer of the application says which request it is to.
        assert_eq!(self.header("x-request-id").map(str::len), Some(16));
    }

    /// The answer is the HTTP library's own, from below the application:
    /// a status and nothing with it. The application never saw the request,
    /// so nothing of the application is on the answer.
    #[track_caller]
    fn assert_bare(&self, status: u16) {
        assert_eq!((self.status, &self.body[..]), (status, &b""[..]));
        for of_the_application in [
            "x-request-id",
            "content-security-policy",
            "cache-control",
            "content-type",
        ] {
            assert_eq!(self.header(of_the_application), None, "{}", self.head);
        }
    }
}

/// Sends `request` whole on `stream` and returns the answer, which ends
/// with the connection.
async fn exchange_on<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &[u8]) -> Wire {
    stream.write_all(request).await.unwrap();
    Wire::parse(&read_to_close(stream).await)
}

/// Sends `request` on a connection of its own, in plain HTTP.
async fn exchange(address: SocketAddr, request: &[u8]) -> Wire {
    let mut stream = TcpStream::connect(address).await.unwrap();
    exchange_on(&mut stream, request).await
}

/// Sends `request` on a connection of its own, of `client`.
async fn exchange_tls(client: &TlsConnector, address: SocketAddr, request: &[u8]) -> Wire {
    let mut stream = secured(client, address).await.unwrap();
    exchange_on(&mut stream, request).await
}

// ---------------------------------------------------------------------------
// The request head
// ---------------------------------------------------------------------------

/// A request reaches the application as a complete head of HTTP/1.1, of no
/// more than the size and the number of header lines that a head may have,
/// that arrived in time. Anything else ends below the application: without
/// an answer, or with the bare answer of the HTTP library. Each is counted
/// under what was wrong with it. For a request that is no HTTP, or too
/// large, that count is the only trace there is. The head that did not come
/// in time held a place of the listener for as long as it could, and has a
/// line in the log that says from where.
#[test]
fn a_head_that_is_late_too_large_or_no_http_never_reaches_the_application() {
    in_turn(async {
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[]);
        let idle = open_connections();
        let late = counted_as("head_timeout");
        let too_large = counted_as("head_too_large");
        let malformed = counted_as("malformed");

        // A head that stops halfway, on a listener whose heads have a quarter
        // of a second. Its connections have five seconds: a head that were
        // not cut for its own time would be cut for that of its connection,
        // and be counted as that. (The time of the head is the first to be
        // looked at, so it is the one that counts whenever both are up.)
        let limits = Limits {
            request_head: Duration::from_millis(250),
            connection_total: Duration::from_secs(5),
            ..instance.limits()
        };
        let cut_later = counted_as("deadline");
        let hasty = listen(instance.router(), None, None, limits).await;
        let started = std::time::Instant::now();
        let mut halfway = TcpStream::connect(hasty.address).await.unwrap();
        halfway
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: te")
            .await
            .unwrap();
        assert_eq!(read_to_close(&mut halfway).await, b"");
        assert!(started.elapsed() >= limits.request_head);
        hasty.stop().await;
        assert_eq!(
            (counted_as("head_timeout"), counted_as("deadline")),
            (late + 1, cut_later)
        );

        // The rest on a listener with the limits of the settings, where a head
        // has ten seconds. A request that is in order is answered by the
        // application, and says so.
        let limits = instance.limits();
        let listening = listen(instance.router(), None, None, limits).await;
        let served = exchange(listening.address, HEALTH_CHECK).await;
        assert_eq!((served.status, &served.body[..]), (200, &b"ok\n"[..]));
        assert_eq!(served.header("x-request-id").map(str::len), Some(16));
        assert!(served.header("content-security-policy").is_some());

        // A head that has not ended when the 16 KiB that a head may have are
        // used up. It is sent to exactly that length: the server has then read
        // all of it, and the answer is not lost to a connection reset.
        let mut head = b"GET /healthz HTTP/1.1\r\nHost: test\r\nX-Long: ".to_vec();
        head.resize(limits.max_header_bytes, b'a');
        assert_eq!(head.len(), 16 * 1024);
        exchange(listening.address, &head).await.assert_bare(431);
        until("the head that was too large is counted", || {
            counted_as("head_too_large") == too_large + 1
        })
        .await;

        // A head may have a hundred header lines, however short they are.
        // With a hundred it is served. With one more it gets the same bare
        // answer and is counted in the same way, in under a kilobyte.
        let with_lines = |count: usize| {
            let mut head = b"GET /healthz HTTP/1.1\r\nHost: test\r\n".to_vec();
            for line in 1..count {
                head.extend_from_slice(format!("X-{line}: a\r\n").as_bytes());
            }
            head.extend_from_slice(b"\r\n");
            head
        };
        assert!(with_lines(101).len() < 1024);
        let served = exchange(listening.address, &with_lines(100)).await;
        assert_eq!((served.status, &served.body[..]), (200, &b"ok\n"[..]));
        exchange(listening.address, &with_lines(101))
            .await
            .assert_bare(431);
        until("the head of too many lines is counted", || {
            counted_as("head_too_large") == too_large + 2
        })
        .await;

        // A request line that is none.
        let garbled = exchange(listening.address, b"GARBAGE\r\n\r\n").await;
        garbled.assert_bare(400);
        until("the request that was no HTTP is counted", || {
            counted_as("malformed") == malformed + 1
        })
        .await;

        listening.stop().await;
        assert_eq!(open_connections(), idle);
        assert_eq!(counted_as("head_timeout"), late + 1);
        assert_eq!(counted_as("head_too_large"), too_large + 2);
        // None of the four reached the application, so none has the line of
        // a request in the log, and the health checks that were served are
        // not written either. The one line is that of the head that was late.
        assert_eq!(log.names(), ["connection_dropped"]);
        let late_head = ("head_timeout".to_owned(), Some("127.0.0.1".to_owned()));
        assert_eq!(log.dropped(), [late_head]);
    });
}

// ---------------------------------------------------------------------------
// A body that does not arrive
// ---------------------------------------------------------------------------

/// An upload has the time that its declared length gives it. One whose body
/// has not arrived by then is told so, in the API's own words, and its
/// connection is closed.
///
/// The time is 46 seconds here, and the settings make it no shorter. So the
/// clock is set forward to shortly before it, and the rest is waited for.
#[test]
fn an_upload_whose_body_does_not_arrive_is_told_so_and_its_connection_is_closed() {
    in_turn(async {
        /// How long before the deadline the clock is set down.
        const SHORT_OF_IT: Duration = Duration::from_millis(400);
        const DECLARED: usize = 65_536;
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[]);
        let idle = open_connections();
        let listening = listen(instance.router(), None, None, instance.limits()).await;
        // 20 seconds for a request, 30 more for an upload, and one for 64 KiB
        // at the slowest speed that is served.
        let deadline = instance.config.upload_deadline(65_536);
        assert_eq!(deadline, Duration::from_secs(51));

        // The upload is admitted and asked for its body, of which a thousand
        // bytes come and no more.
        let sent = std::time::Instant::now();
        let mut upload = TcpStream::connect(listening.address).await.unwrap();
        let head = upload_head("", DECLARED, WAITS_TO_BE_ASKED);
        upload.write_all(head.as_bytes()).await.unwrap();
        asked_for_the_body(&mut upload).await;
        upload.write_all(&blob(DECLARED)[..1000]).await.unwrap();

        leap(deadline - SHORT_OF_IT).await;
        let wire = Wire::parse(&read_to_close(&mut upload).await);
        // The time of the upload began no earlier than the upload, and what was
        // left of it after the leap was waited for in full.
        assert!(sent.elapsed() >= SHORT_OF_IT);
        wire.assert_error(408, "timeout");
        assert_eq!(wire.header("connection"), Some("close"));

        // It is on record as what it was, and nothing was stored.
        let lines = log.events("request");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["route"], "/api/v1/secrets");
        assert_eq!(lines[0]["status"], 408);
        assert_eq!(lines[0]["error"], "timeout");
        assert_eq!(lines[0]["bytes_in"], 1000);
        assert_eq!(log.names(), ["request"]);
        assert_eq!(instance.items(), 0);

        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// The connections of a listener
// ---------------------------------------------------------------------------

/// A listener serves as many connections at a time as its limit says. One
/// more is not turned away: it is left where it is until another has gone,
/// and is served then.
#[test]
fn a_listener_serves_no_more_connections_at_a_time_than_its_limit() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let idle = open_connections();
        let two_at_a_time = Limits {
            max_connections: 2,
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };

        // Two connections that say nothing, on a listener that waits an hour
        // for a head: they stay. A third client sends a whole request.
        let listening = listen(instance.router(), None, None, two_at_a_time).await;
        let mut silent = vec![
            TcpStream::connect(listening.address).await.unwrap(),
            TcpStream::connect(listening.address).await.unwrap(),
        ];
        until("both are taken", || open_connections() == idle + 2).await;
        let mut third = TcpStream::connect(listening.address).await.unwrap();
        third.write_all(HEALTH_CHECK).await.unwrap();
        // It is not among the connections that are served. (That it gets no
        // answer for as long as the two stay is measured below, where their
        // staying has an end that can be waited for.)
        assert_eq!(open_connections(), idle + 2);
        // One of the two goes, and the third is served.
        drop(silent.pop());
        let answer = read_to_close(&mut third).await;
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        drop(silent);
        listening.stop().await;
        assert_eq!(open_connections(), idle);

        // The same on a listener that waits 300 ms for a head. The two are cut
        // when that time is up, and no sooner, and until one of them is cut the
        // third has no answer: connections are taken in the order they arrive,
        // so the two had the listener to themselves.
        let limits = Limits {
            request_head: Duration::from_millis(300),
            ..two_at_a_time
        };
        let late = counted_as("head_timeout");
        let listening = listen(instance.router(), None, None, limits).await;
        let started = std::time::Instant::now();
        let mut silent = [
            TcpStream::connect(listening.address).await.unwrap(),
            TcpStream::connect(listening.address).await.unwrap(),
        ];
        let mut third = TcpStream::connect(listening.address).await.unwrap();
        third.write_all(HEALTH_CHECK).await.unwrap();
        let answer = read_to_close(&mut third).await;
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(started.elapsed() >= limits.request_head);
        for connection in &mut silent {
            assert_eq!(read_to_close(connection).await, b"");
        }
        until("the two that said nothing are counted", || {
            counted_as("head_timeout") == late + 2
        })
        .await;
        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

/// The cap for one client turns nobody away where a client's share is every
/// place of the listener, which it is with eight places or fewer: a client
/// that holds them all has no more than its share, and what it opens beyond
/// them waits to be taken, as at the limit of any listener. Behind a proxy
/// the same holds for the requests of one client: the one beyond the places
/// is no request yet, and is not answered `busy`.
#[test]
fn where_a_clients_share_is_every_place_nobody_is_turned_away_at_the_cap() {
    in_turn(async {
        const PLACES: u64 = 8;
        let (log, _logging) = Log::capture();
        let idle = open_connections();
        let before = turned_away();

        // This host is a client that connects itself.
        let instance = Instance::new(&[("ST_MAX_CONNECTIONS", "8")]);
        let patient = Limits {
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };
        assert_eq!(patient.max_connections, 8);
        let clients = Some(instance.clients());
        let listening = listen(instance.router(), None, clients, patient).await;
        let held = saying_nothing(listening.address, PLACES).await;
        until("every place is taken", || {
            open_connections() == idle + PLACES
        })
        .await;
        // Three more of the same client, each with a whole request. A
        // connection that is turned away at the cap is closed without an
        // answer: these are left where they are, and answered once the
        // places are free.
        let mut waiting = saying_nothing(listening.address, 3).await;
        for connection in &mut waiting {
            connection.write_all(HEALTH_CHECK).await.unwrap();
        }
        assert_eq!(open_connections(), idle + PLACES);
        drop(held);
        for connection in &mut waiting {
            assert_eq!(Wire::parse(&read_to_close(connection).await).status, 200);
        }
        listening.stop().await;

        // This host is the proxy, and names one client in every request:
        // uploads that are refused for their lifetime and then read away
        // while their bodies do not come, one on every place.
        let instance = Instance::new(&[
            ("ST_MAX_CONNECTIONS", "8"),
            ("ST_TRUSTED_PROXIES", "127.0.0.1"),
        ]);
        let clients = Some(instance.clients());
        let listening = listen(instance.router(), None, clients, patient).await;
        let named = "X-Forwarded-For: 192.0.2.1\r\n";
        let mut held = saying_nothing(listening.address, PLACES).await;
        for connection in &mut held {
            let head = upload_head("?ttl=1", 1000, named);
            connection.write_all(head.as_bytes()).await.unwrap();
        }
        until("every place is taken", || {
            open_connections() == idle + PLACES
        })
        .await;
        // One request more of that client waits for a place like any other
        // connection, and is served when one of the eight has gone.
        let asking = format!("GET /healthz HTTP/1.1\r\nHost: test\r\n{named}\r\n");
        let mut ninth = TcpStream::connect(listening.address).await.unwrap();
        ninth.write_all(asking.as_bytes()).await.unwrap();
        assert_eq!(open_connections(), idle + PLACES);
        drop(held.pop());
        assert_eq!(Wire::parse(&read_to_close(&mut ninth).await).status, 200);
        drop(held);
        listening.stop().await;

        // Nobody was turned away, on either listener, and no line says so.
        assert_eq!(turned_away(), before);
        assert_eq!(log.dropped(), []);
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// The connections of one client
// ---------------------------------------------------------------------------

/// As many connections to `address` as one client may have, which say
/// nothing.
async fn connections(address: SocketAddr) -> Vec<TcpStream> {
    saying_nothing(address, CAP).await
}

/// `count` connections to `address`, which say nothing.
async fn saying_nothing(address: SocketAddr, count: u64) -> Vec<TcpStream> {
    let mut opened = Vec::new();
    for _ in 0..count {
        opened.push(TcpStream::connect(address).await.unwrap());
    }
    opened
}

/// Takes every place that one client has, on a listener that keeps a
/// connection for as long as it likes to say nothing: 64 connections are
/// taken and stay, and one more is closed as soon as it is accepted,
/// without a byte, and is counted. The 64 are returned.
///
/// With a place that was not given back, fewer than 64 would be taken.
async fn every_place_of_the_client(address: SocketAddr, idle: u64) -> Vec<TcpStream> {
    let before = turned_away();
    let held = connections(address).await;
    until("the connections of the client are all taken", || {
        open_connections() == idle + CAP
    })
    .await;
    assert_eq!(turned_away(), before);
    // It sends nothing itself, so it is closed in good order and not reset.
    let mut one_more = TcpStream::connect(address).await.unwrap();
    assert_eq!(read_to_close(&mut one_more).await, b"");
    assert_eq!(turned_away(), before + 1);
    assert_eq!(open_connections(), idle + CAP);
    held
}

/// A handler that ends its connection's task the hard way. The panic is
/// started without the hook that prints one, so a test that passes prints
/// nothing.
async fn panics() -> &'static str {
    std::panic::resume_unwind(Box::new(()))
}

/// One client may have 64 connections of a listener that has the 512 places
/// of the default settings, and a connection gives its place back when it
/// ends, however it ends: answered, given up by its client, cut for a head
/// that did not come, cut at its deadline, or in a panic. Every listener
/// here counts with the same counters, as the listener of the application
/// and the application do, so a place that one of them kept would be missed
/// on the next.
#[test]
fn a_clients_place_is_given_back_however_its_connection_ends() {
    in_turn(async {
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[]);
        let idle = open_connections();
        let places = instance.limits().max_connections;
        let counters = Arc::new(ClientCounters::connections(places));
        let capped = |app: Router, limits: Limits| {
            let clients = ClientCap {
                connections: Arc::clone(&counters),
                ..this_host_is_a_client(&limits)
            };
            listen(app, None, Some(clients), limits)
        };
        // Nothing ends on this listener for want of time.
        let patient = Limits {
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };
        let listening = capped(instance.router(), patient).await;
        let address = listening.address;

        // Answered. When the first of the 64 has had its answer, a new
        // connection has a place.
        let mut held = every_place_of_the_client(address, idle).await;
        let mut first = held.pop().unwrap();
        assert_eq!(exchange_on(&mut first, HEALTH_CHECK).await.status, 200);
        until("the connection that was answered is gone", || {
            open_connections() == idle + CAP - 1
        })
        .await;
        assert_eq!(exchange(address, HEALTH_CHECK).await.status, 200);
        for mut connection in held {
            assert_eq!(exchange_on(&mut connection, HEALTH_CHECK).await.status, 200);
        }
        until("the connections that were answered are gone", || {
            open_connections() == idle
        })
        .await;

        // Given up by the client, without a word.
        drop(every_place_of_the_client(address, idle).await);
        until("the connections that were given up are gone", || {
            open_connections() == idle
        })
        .await;

        // Cut for a head that did not come, and cut at the deadline of the
        // connection. Only a connection that was given a place is counted as
        // cut, so the counts show that all 64 were given one.
        let for_a_head = Limits {
            request_head: Duration::from_millis(150),
            ..patient
        };
        let at_the_deadline = Limits {
            connection_total: Duration::from_millis(150),
            ..patient
        };
        for (limits, kind) in [(for_a_head, "head_timeout"), (at_the_deadline, "deadline")] {
            let cut = counted_as(kind);
            let hasty = capped(instance.router(), limits).await;
            for mut connection in connections(hasty.address).await {
                assert_eq!(read_to_close(&mut connection).await, b"");
            }
            until("every connection that was cut is counted", || {
                counted_as(kind) == cut + CAP
            })
            .await;
            hasty.stop().await;
            assert_eq!(open_connections(), idle);
        }

        // In a panic. The application catches what its handlers do, so this is
        // a handler without the application around it.
        let broken = capped(Router::new().fallback(panics), patient).await;
        for _ in 0..3 {
            let mut connection = TcpStream::connect(broken.address).await.unwrap();
            connection.write_all(HEALTH_CHECK).await.unwrap();
            assert_eq!(read_to_close(&mut connection).await, b"");
        }
        until("the connections that panicked are gone", || {
            open_connections() == idle
        })
        .await;
        broken.stop().await;

        // After all of that the client has its 64 places, and no more.
        drop(every_place_of_the_client(address, idle).await);
        listening.stop().await;
        assert_eq!(open_connections(), idle);

        // What the log has of all that: a line for each connection that was
        // turned away at the cap, one for each of the three times that the
        // client was at it, and a line for each that was cut for want of
        // time. A connection that was answered, one that its client gave
        // up, and one that ended in a panic have none.
        assert_eq!(log.dropped_for("client_cap"), 3);
        assert_eq!(log.dropped_for("head_timeout"), 64);
        assert_eq!(log.dropped_for("deadline"), 64);
        assert_eq!(log.names().len(), 3 + 64 + 64, "{:?}", log.names());
    });
}

/// The same on a listener with TLS. A client at its cap is turned away
/// before a word of TLS is spoken, and a connection gives its place back
/// when it is answered, when its handshake fails and when its handshake is
/// not done in time.
#[test]
fn over_tls_a_clients_place_is_given_back_however_its_connection_ends() {
    in_turn(async {
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let places = instance.limits().max_connections;
        let counters = Arc::new(ClientCounters::connections(places));
        let capped = |limits: Limits| {
            let clients = ClientCap {
                connections: Arc::clone(&counters),
                ..this_host_is_a_client(&limits)
            };
            let tls = Some(identity.served());
            listen(instance.router(), tls, Some(clients), limits)
        };
        // Nothing ends on this listener for want of time, a handshake included.
        let patient = Limits {
            tls_handshake: NEVER,
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };
        let listening = capped(patient).await;
        let address = listening.address;
        let client = tls_client(&[&identity], BOTH_VERSIONS, &["http/1.1"]);

        // Answered. A handshake is done only on a connection that was given a
        // place, so these 64 have theirs.
        let before = turned_away();
        let mut held = Vec::new();
        for _ in 0..CAP {
            held.push(secured(&client, address).await.unwrap());
        }
        assert_eq!(open_connections(), idle + CAP);
        // One more is closed before a word of TLS: no alert, nothing. And the
        // handshake of a client that begins one there comes to nothing.
        let mut one_more = TcpStream::connect(address).await.unwrap();
        assert_eq!(read_to_close(&mut one_more).await, b"");
        assert!(secured(&client, address).await.is_err());
        assert_eq!(turned_away(), before + 2);
        for mut stream in held {
            assert_eq!(exchange_on(&mut stream, HEALTH_CHECK).await.status, 200);
        }
        until("the connections that were answered are gone", || {
            open_connections() == idle
        })
        .await;

        // A handshake that fails: 64 clients that speak no TLS.
        let failed = counted_as("tls_handshake");
        for mut connection in connections(address).await {
            connection.write_all(HEALTH_CHECK).await.unwrap();
            let answer = read_to_close(&mut connection).await;
            assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");
        }
        until("every handshake that failed is counted", || {
            counted_as("tls_handshake") == failed + CAP
        })
        .await;

        // A handshake that is not done in time: 64 clients that say nothing.
        let late = counted_as("tls_handshake_timeout");
        let hasty = capped(Limits {
            tls_handshake: Duration::from_millis(150),
            ..patient
        })
        .await;
        for mut connection in connections(hasty.address).await {
            assert_eq!(read_to_close(&mut connection).await, b"");
        }
        until("every handshake that was late is counted", || {
            counted_as("tls_handshake_timeout") == late + CAP
        })
        .await;
        hasty.stop().await;

        // After all of that the client has its 64 places, and no more. A
        // connection that says nothing is in its handshake here, and stays.
        drop(every_place_of_the_client(address, idle).await);
        listening.stop().await;
        assert_eq!(open_connections(), idle);

        // What the log has of all that: the three connections that were
        // turned away at the cap, and the 64 whose handshake was not done
        // in time. A handshake that fails is what anybody does to an open
        // port who speaks something else: it is counted and not written.
        assert_eq!(log.dropped_for("client_cap"), 3);
        assert_eq!(log.dropped_for("tls_handshake_timeout"), 64);
        assert_eq!(log.names().len(), 3 + 64, "{:?}", log.names());
    });
}

/// Behind a trusted proxy the 64 are a client's requests in progress. The
/// proxy's own connections are not capped, since they carry everybody's
/// requests: what one client has in progress is counted by the application,
/// with the counters that the accept loop counts with. The request beyond
/// the 64 is answered at once, and nothing of it is read.
#[test]
fn behind_a_proxy_a_request_beyond_the_64_of_its_client_is_turned_away_unread() {
    in_turn(async {
        // The proxy is this host: the peer of every connection here.
        let instance = Instance::new(&[("ST_TRUSTED_PROXIES", "127.0.0.1")]);
        let idle = open_connections();
        let clients = Some(instance.clients());
        let listening = listen(instance.router(), None, clients, instance.limits()).await;
        let address = listening.address;
        let before = turned_away();
        let naming = |client: &str| format!("X-Forwarded-For: {client}\r\n");
        let asking = |client: &str| {
            format!(
                "GET /healthz HTTP/1.1\r\nHost: test\r\n{}\r\n",
                naming(client)
            )
        };

        // A request that stays in progress and holds nothing but its client's
        // place: an upload that is refused for its lifetime, and is then read
        // away while its body does not come. One more of them than one client
        // may have, each watched for its answer.
        let held = upload_head("?ttl=1", 1000, &naming("192.0.2.1"));
        let mut uploads = JoinSet::new();
        let mut handles = Vec::new();
        for _ in 0..=CAP {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(held.as_bytes()).await.unwrap();
            handles.push(uploads.spawn(async move { read_to_close(&mut stream).await }));
        }
        // Whichever of them the application gets to last finds the 64 others
        // in progress. It is answered at once, though its body is still to
        // come: its connection was taken like every other, and its request was
        // not.
        let answered = tokio::time::timeout(PATIENCE, uploads.join_next())
            .await
            .expect("one request more than the client may have is answered at once")
            .unwrap()
            .unwrap();
        let turned_back = Wire::parse(&answered);
        turned_back.assert_error(503, "busy");
        assert_eq!(turned_back.header("retry-after"), Some("2"));
        assert_eq!(turned_away(), before + 1);
        until("the connection of the answered request is gone", || {
            open_connections() == idle + CAP
        })
        .await;
        assert_eq!(uploads.len(), 64);

        // With its 64 in progress the client is turned away whatever it asks
        // for: a page, and an upload that would be stored if it were read.
        let page = exchange(address, asking("192.0.2.1").as_bytes()).await;
        page.assert_error(503, "busy");
        let wanted = upload_head("", 1000, &naming("192.0.2.1"));
        let unread = exchange(address, wanted.as_bytes()).await;
        unread.assert_error(503, "busy");
        assert_eq!(turned_away(), before + 3);
        // Another client is served through the same proxy, and so is a request
        // of the proxy's own that names nobody.
        assert_eq!(
            exchange(address, asking("192.0.2.2").as_bytes())
                .await
                .status,
            200
        );
        assert_eq!(exchange(address, HEALTH_CHECK).await.status, 200);
        let mut stored = upload_head("", 64, &naming("192.0.2.2")).into_bytes();
        stored.extend_from_slice(&blob(64));
        assert_eq!(exchange(address, &stored).await.status, 201);

        // One of the 64 is given up, and the client is served again.
        let in_progress = handles.iter().find(|upload| !upload.is_finished());
        in_progress.unwrap().abort();
        until("the request that was given up is gone", || {
            open_connections() == idle + CAP - 1
        })
        .await;
        assert_eq!(
            exchange(address, asking("192.0.2.1").as_bytes())
                .await
                .status,
            200
        );
        assert_eq!(turned_away(), before + 3);

        // The rest are given up as well.
        uploads.shutdown().await;
        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

/// Behind a balancer that names nobody, no client can be told from another,
/// so nobody is counted: not when a connection is accepted, and not when
/// its request names a client after all.
#[test]
fn behind_a_balancer_that_names_nobody_no_client_is_held_to_64() {
    in_turn(async {
        let instance = Instance::new(&[("ST_TRUSTED_PROXIES", "none")]);
        let idle = open_connections();
        let before = turned_away();
        let clients = Some(instance.clients());
        let listening = listen(instance.router(), None, clients, instance.limits()).await;
        let address = listening.address;

        // One more request than one client may have, all with the same name in
        // them and all of the kind that stays in progress. Every connection is
        // taken, and every request stays.
        let named = "X-Forwarded-For: 192.0.2.1\r\n";
        let mut held = Vec::new();
        for _ in 0..=CAP {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let head = upload_head("?ttl=1", 1000, named);
            stream.write_all(head.as_bytes()).await.unwrap();
            held.push(stream);
        }
        until("all sixty-five are taken", || {
            open_connections() == idle + CAP + 1
        })
        .await;
        // And one more with that name is served.
        let asking = format!("GET /healthz HTTP/1.1\r\nHost: test\r\n{named}\r\n");
        assert_eq!(exchange(address, asking.as_bytes()).await.status, 200);
        assert_eq!(open_connections(), idle + CAP + 1);
        assert_eq!(turned_away(), before);

        drop(held);
        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// The connections that a listener lets go of
// ---------------------------------------------------------------------------

/// A listener has a fixed number of places, and a client can sit on them
/// without ever sending a request. Every connection that a listener lets go
/// of for that has a line in the log, `connection_dropped`, which says why
/// and names the address at the other end: one that is turned away because
/// its client has as many as one client may have, one whose request head
/// or whose TLS handshake does not come in time, and one that is cut at its
/// deadline. The line is written where the connection is counted, and the
/// count alone would not say who it was.
///
/// Every other way in which a connection ends below the application is
/// counted and not written: a request that is no HTTP, a head that is too
/// large, a client that goes away, a handshake that fails. That is what
/// anybody does to an open port, and a line for each would be noise.
///
/// The address is hidden where the operator has said so, as the client of
/// a request is, and the line is under a budget, as the line of a request
/// is: a client can cause either at will.
#[test]
fn a_connection_that_held_a_place_for_nothing_is_logged_with_its_reason_and_its_peer() {
    in_turn(async {
        const A_MOMENT: Duration = Duration::from_millis(200);
        /// What one client may hold of sixteen places: an eighth of them
        /// would be two, and a client is never given fewer than eight.
        const SHARE: u64 = 8;
        let (log, logging) = Log::capture();
        let instance = Instance::new(&[("ST_MAX_CONNECTIONS", "16")]);
        let identity = Identity::new();
        let idle = open_connections();
        let from_this_host = |reason: &str| (reason.to_owned(), Some("127.0.0.1".to_owned()));
        // Nothing ends on a listener of these limits for want of time.
        let patient = Limits {
            tls_handshake: NEVER,
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };
        assert_eq!(patient.max_connections, 16);
        let plain =
            |limits: Limits| listen(instance.router(), None, Some(instance.clients()), limits);
        let with_tls = |limits: Limits| {
            let tls = Some(identity.served());
            listen(instance.router(), tls, Some(instance.clients()), limits)
        };

        // ----- turned away at the cap for one client -----
        let turned_away_before = turned_away();
        let listening = plain(patient).await;
        let address = listening.address;
        let held = saying_nothing(address, SHARE).await;
        until("the eight of the client are taken", || {
            open_connections() == idle + SHARE
        })
        .await;
        // A connection that is taken and kept has no line.
        assert_eq!(log.text(), "");
        let mut ninth = TcpStream::connect(address).await.unwrap();
        assert_eq!(read_to_close(&mut ninth).await, b"");
        assert_eq!(turned_away(), turned_away_before + 1);
        assert_eq!(log.dropped(), [from_this_host("client_cap")]);
        drop(held);
        until("the eight are gone", || open_connections() == idle).await;

        // ----- counted and not written -----
        let (malformed, too_large, left) = (
            counted_as("malformed"),
            counted_as("head_too_large"),
            counted_as("incomplete"),
        );
        // What is no HTTP, and a head that has not ended when it is as large
        // as a head may be: each is answered by the HTTP library.
        exchange(address, b"GARBAGE\r\n\r\n").await.assert_bare(400);
        let mut head = b"GET /healthz HTTP/1.1\r\nHost: test\r\nX-Long: ".to_vec();
        head.resize(patient.max_header_bytes, b'a');
        exchange(address, &head).await.assert_bare(431);
        until("the two that were answered are gone", || {
            open_connections() == idle
        })
        .await;
        // A client that goes away in the middle of its head, and one that
        // goes away without a word.
        let mut halfway = TcpStream::connect(address).await.unwrap();
        halfway.write_all(b"GET /healthz HT").await.unwrap();
        drop(halfway);
        drop(TcpStream::connect(address).await.unwrap());
        until("the three that ended badly are counted", || {
            let counted = (
                counted_as("malformed"),
                counted_as("head_too_large"),
                counted_as("incomplete"),
            );
            counted == (malformed + 1, too_large + 1, left + 1)
        })
        .await;
        // Every connection has ended when the listener has.
        listening.stop().await;
        assert_eq!(log.dropped(), [from_this_host("client_cap")]);

        // ----- cut because no request head came in time -----
        let late = counted_as("head_timeout");
        let listening = plain(Limits {
            request_head: A_MOMENT,
            ..patient
        })
        .await;
        let mut silent = TcpStream::connect(listening.address).await.unwrap();
        assert_eq!(read_to_close(&mut silent).await, b"");
        until("the head that did not come is counted", || {
            counted_as("head_timeout") == late + 1
        })
        .await;
        listening.stop().await;
        assert_eq!(log.dropped().last(), Some(&from_this_host("head_timeout")));

        // ----- cut at the deadline of the connection -----
        let cut = counted_as("deadline");
        let listening = plain(Limits {
            connection_total: A_MOMENT,
            ..patient
        })
        .await;
        let mut slow = TcpStream::connect(listening.address).await.unwrap();
        slow.write_all(b"GET /healthz HT").await.unwrap();
        assert_eq!(read_to_close(&mut slow).await, b"");
        until("the cut is counted", || counted_as("deadline") == cut + 1).await;
        listening.stop().await;
        assert_eq!(log.dropped().last(), Some(&from_this_host("deadline")));

        // ----- cut because the TLS handshake was not done in time -----
        let (late, failed) = (
            counted_as("tls_handshake_timeout"),
            counted_as("tls_handshake"),
        );
        let listening = with_tls(Limits {
            tls_handshake: A_MOMENT,
            ..patient
        })
        .await;
        let mut silent = TcpStream::connect(listening.address).await.unwrap();
        assert_eq!(read_to_close(&mut silent).await, b"");
        until("the handshake that was late is counted", || {
            counted_as("tls_handshake_timeout") == late + 1
        })
        .await;
        // A handshake that fails, here because the client speaks no TLS, is
        // counted and not written.
        let mut speaks_no_tls = TcpStream::connect(listening.address).await.unwrap();
        speaks_no_tls.write_all(HEALTH_CHECK).await.unwrap();
        let answer = read_to_close(&mut speaks_no_tls).await;
        assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");
        until("the handshake that failed is counted", || {
            counted_as("tls_handshake") == failed + 1
        })
        .await;
        listening.stop().await;

        // Four connections were let go of for holding a place, and the log
        // has those four lines and no other.
        let reasons = [
            "client_cap",
            "head_timeout",
            "deadline",
            "tls_handshake_timeout",
        ];
        assert_eq!(log.dropped(), reasons.map(from_this_host));
        assert_eq!(log.names(), ["connection_dropped"; 4]);
        drop(logging);

        // ----- an operator who records no addresses -----
        // The same connections are logged and counted as before, and no line
        // says from where.
        let (log, logging) = Log::capture();
        let private = Instance::new(&[("ST_MAX_CONNECTIONS", "16"), ("ST_LOG_CLIENT_IP", "false")]);
        let (turned_away_before, late) = (turned_away(), counted_as("head_timeout"));
        let unnamed =
            |limits: Limits| listen(private.router(), None, Some(private.clients()), limits);
        let listening = unnamed(patient).await;
        let held = saying_nothing(listening.address, SHARE).await;
        let mut ninth = TcpStream::connect(listening.address).await.unwrap();
        assert_eq!(read_to_close(&mut ninth).await, b"");
        assert_eq!(turned_away(), turned_away_before + 1);
        drop(held);
        listening.stop().await;
        let listening = unnamed(Limits {
            request_head: A_MOMENT,
            ..patient
        })
        .await;
        let mut silent = TcpStream::connect(listening.address).await.unwrap();
        assert_eq!(read_to_close(&mut silent).await, b"");
        until("the head that did not come is counted", || {
            counted_as("head_timeout") == late + 1
        })
        .await;
        listening.stop().await;
        let nobody = |reason: &str| (reason.to_owned(), None);
        assert_eq!(log.dropped(), ["client_cap", "head_timeout"].map(nobody));
        assert!(!log.text().contains("127.0.0.1"), "{}", log.text());
        drop(logging);

        // ----- a log whose budget is used up -----
        // The line has the budget of the lines that a client can cause at
        // will. Here that budget is nothing at all: the connection is turned
        // away and counted as ever, and nothing is written.
        let (log, _logging) = Log::capture_within(0);
        let turned_away_before = turned_away();
        let listening = plain(patient).await;
        let held = saying_nothing(listening.address, SHARE).await;
        let mut ninth = TcpStream::connect(listening.address).await.unwrap();
        assert_eq!(read_to_close(&mut ninth).await, b"");
        assert_eq!(turned_away(), turned_away_before + 1);
        drop(held);
        listening.stop().await;
        assert_eq!(log.text(), "");
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// A blob that is not read
// ---------------------------------------------------------------------------

/// A blob on its way out stays counted until it is written, also when the
/// connection has TLS: the TLS library encrypts 64 KiB of it ahead and
/// takes no more, so the rest is held where the budget counts it. A client
/// that asks for a blob and does not read it holds those bytes until its
/// connection has had the time that a connection may take, and gives them
/// back when it is cut.
///
/// That time is minutes, and the settings make it no shorter. So the
/// reader stalls for as long as the test looks at it, and then the clock is
/// set forward by that time.
#[test]
fn over_tls_a_blob_that_is_not_read_stays_counted_until_its_connection_is_cut() {
    in_turn(async {
        const LARGEST: usize = 16 * 1024 * 1024;
        // Room in flight for one blob of the largest size in each direction,
        // and no limit on how often this test may ask.
        let instance = Instance::new(&[
            ("ST_MAX_SECRET_BYTES", "16777216"),
            ("ST_MAX_INFLIGHT_BYTES", "33554432"),
            ("ST_REVEALS_PER_MIN", "0"),
        ]);
        let identity = Identity::new();
        let idle = open_connections();
        let cut = counted_as("deadline");
        let limits = instance.limits();
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, limits).await;
        let address = listening.address;
        let client = tls_client(&[&identity], BOTH_VERSIONS, &["http/1.1"]);
        let large = instance.stored(&blob(LARGEST), Reads::Unlimited).await;
        let small = instance.stored(&blob(64), Reads::Unlimited).await;
        assert_eq!(on_their_way_out(), 0);

        // A client that asks for the large blob, reads the first line of the
        // answer and then nothing more. Its socket takes 64 KiB, and the
        // server's a few megabytes at the most: of sixteen megabytes, most
        // stay with the server.
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(64 * 1024).unwrap();
        let connection = socket.connect(address).await.unwrap();
        let mut stalled = handshake(&client, connection).await.unwrap();
        stalled.write_all(&reveal(&large)).await.unwrap();
        let mut status_line = [0_u8; 15];
        tokio::time::timeout(PATIENCE, stalled.read_exact(&mut status_line))
            .await
            .expect("the server answers")
            .unwrap();
        assert_eq!(&status_line, b"HTTP/1.1 200 OK");

        // All of it is still counted, though the handler of that request
        // returned long ago, and nothing else can go out, however small it is.
        assert_eq!(on_their_way_out(), u64::try_from(LARGEST).unwrap());
        for _ in 0..3 {
            let refused = exchange_tls(&client, address, &reveal(&small)).await;
            refused.assert_error(503, "busy");
            assert_eq!(refused.header("retry-after"), Some("2"));
        }
        assert_eq!(open_connections(), idle + 1);

        // The time that a connection may take in all is over. The connection
        // is cut, and the bytes are back.
        leap(limits.connection_total).await;
        until("the connection of the reader is cut", || {
            counted_as("deadline") == cut + 1
        })
        .await;
        assert_eq!(on_their_way_out(), 0);
        let revealed = exchange_tls(&client, address, &reveal(&small)).await;
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == blob(64));

        // What the reader then finds is a blob that breaks off.
        let rest = read_to_close(&mut stalled).await;
        assert!(rest.len() < LARGEST, "{}", rest.len());
        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// A client that leaves
// ---------------------------------------------------------------------------

/// A client that closes its sending side while its request is in progress
/// is taken to have left, and its request is dropped where it stands. Here
/// that is before the application has seen it: the client gave up while the
/// listener had no place for it. When its connection is taken at last, it
/// gets no answer, nothing is logged, and the read that it asked for is not
/// used. A secret is not spent on a client that has gone.
///
/// The server sees that such a client has left only because the accept loop
/// makes the first read of a connection wait for what the system says of
/// the socket (`server.rs`). What becomes of a read that had begun when its
/// request was dropped is the last test of this section.
///
/// The request and the end of the client's sending are two pieces of data,
/// and both have to have arrived when the connection is taken. That cannot
/// be waited for, since nobody reads the connection, so the test gives them
/// a moment. Should the end not have arrived all the same, the request is
/// served like any other, and the test tries again with another item.
#[test]
fn a_client_that_gave_up_waiting_for_a_place_is_not_answered_and_uses_no_read() {
    in_turn(async {
        const ATTEMPTS: usize = 10;
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[("ST_REVEALS_PER_MIN", "0")]);
        let idle = open_connections();
        // One connection at a time, and none ends for want of time.
        let limits = Limits {
            max_connections: 1,
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };
        let listening = listen(instance.router(), None, None, limits).await;
        let address = listening.address;
        let content = blob(1024);

        let mut left_unanswered = None;
        for _ in 0..ATTEMPTS {
            let id = instance
                .stored(&content, Reads::Limited(ReadCount::ONE))
                .await;
            let left = counted_as("incomplete");
            let lines = log.names().len();

            // A connection that says nothing has the listener's one place.
            let holder = TcpStream::connect(address).await.unwrap();
            until("the place is taken", || open_connections() == idle + 1).await;
            // A client asks for the item, closes its sending side, and waits
            // for a place that it does not get.
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(&reveal(&id)).await.unwrap();
            stream.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(open_connections(), idle + 1);

            // The place becomes free, and the connection is taken.
            drop(holder);
            let answer = read_to_close(&mut stream).await;
            until("both connections are gone", || open_connections() == idle).await;
            let logged = log.names().split_off(lines);

            if answer.is_empty() && logged.is_empty() {
                // The request never reached the application: it is counted
                // as a client that left, and the item has its read.
                assert_eq!(counted_as("incomplete"), left + 1);
                assert_eq!(instance.items(), 1);
                left_unanswered = Some(id);
                break;
            }
            // The connection was taken before the end had arrived, and the
            // request was served. Whatever became of the answer, the read
            // was used and is on record.
            let used = logged.iter().filter(|event| *event == "secret_revealed");
            assert_eq!(used.count(), 1, "{logged:?}");
            assert_eq!(instance.items(), 0);
        }
        let id = left_unanswered.expect("in no attempt had the client left when it was served");

        // The same request from a client that stays is answered with the blob:
        // the one read of the item was still there, and is used now.
        let revealed = exchange(address, &reveal(&id)).await;
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == content);
        assert_eq!(revealed.header("x-reads-remaining"), Some("0"));
        let used = log.events("secret_revealed").pop().unwrap();
        assert_eq!(used["delivered"], true);
        assert_eq!(instance.items(), 0);

        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

/// Sends `request` on a connection whose handshake is done and, in the same
/// piece of data, the message of TLS that says the client will send no
/// more. Returns what the server answered in HTTP.
///
/// That the two travel together is the point: the server has the goodbye
/// when it has the request. A client that says goodbye a moment later may
/// have its answer by then, and what this is about could not be seen.
async fn request_and_goodbye(stream: Encrypted, request: &[u8]) -> Vec<u8> {
    let (mut connection, mut session) = stream.into_inner();
    connection.set_nodelay(true).unwrap();
    session.writer().write_all(request).unwrap();
    session.send_close_notify();
    let mut records = Vec::new();
    while session.wants_write() {
        session.write_tls(&mut records).unwrap();
    }
    connection.write_all(&records).await.unwrap();

    // What the server still sent, decrypted. It ends its side without a
    // word of TLS, as it does with a connection that failed, and the TLS
    // library calls that an error: what had come by then is the answer.
    let received = read_to_close(&mut connection).await;
    let mut encrypted = &received[..];
    while !encrypted.is_empty() && session.read_tls(&mut encrypted).is_ok() {
        if session.process_new_packets().is_err() {
            break;
        }
    }
    let mut answer = Vec::new();
    let _ = session.reader().read_to_end(&mut answer);
    answer
}

/// The same over TLS for a client that leaves with its request, on a
/// connection that the server was already serving. Over TLS a client closes
/// its sending side with a message of its own, which can travel with the
/// request: nothing has to be given a moment here, and nothing has to be
/// tried twice.
#[test]
fn over_tls_a_client_that_leaves_with_its_request_is_not_answered_and_uses_no_read() {
    in_turn(async {
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let left = counted_as("incomplete");
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, instance.limits()).await;
        let content = blob(1024);
        let id = instance
            .stored(&content, Reads::Limited(ReadCount::ONE))
            .await;

        // In TLS 1.3 a client may close one side alone. In TLS 1.2 the message
        // closes both, and is answered the same way.
        for version in [&TLS13, &TLS12] {
            let client = tls_client(&[&identity], &[version], &["http/1.1"]);
            let stream = secured(&client, listening.address).await.unwrap();
            let answer = request_and_goodbye(stream, &reveal(&id)).await;
            assert_eq!(answer, b"", "{}", String::from_utf8_lossy(&answer));
        }
        until("both are counted as clients that left", || {
            counted_as("incomplete") == left + 2
        })
        .await;
        until("their connections are gone", || open_connections() == idle).await;
        // Neither request reached the application.
        assert_eq!(log.text(), "");
        assert_eq!(instance.items(), 1);

        // The same request from a client that stays is answered with the blob:
        // the one read of the item was still there, and is used now.
        let client = tls_client(&[&identity], BOTH_VERSIONS, &["http/1.1"]);
        let revealed = exchange_tls(&client, listening.address, &reveal(&id)).await;
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == content);
        assert_eq!(revealed.header("x-reads-remaining"), Some("0"));
        let used = log.events("secret_revealed");
        assert_eq!(used.len(), 1, "{used:?}");
        assert_eq!(used[0]["delivered"], true);
        assert_eq!(instance.items(), 0);

        listening.stop().await;
        assert_eq!(open_connections(), idle);
        assert_eq!(counted_as("incomplete"), left + 2);
    });
}

/// A read that has begun is finished and is on record, also when its
/// request is dropped before the blob can be handed over: the item is gone,
/// nobody has the blob, and the log says so (`delivered` is false). A view
/// is never used without a trace.
///
/// The request is dropped here by the deadline of its connection, in the
/// very step in which its body arrives and its read begins. A client that
/// leaves cannot be made to do this on a socket: the server notices that it
/// has left either before the application has the request, which is the
/// two tests before this one, or after the store has answered, and the
/// memory store answers at once. So the test makes the two meet. It sends
/// the body and then keeps this thread, which is the only one the server
/// has, for long enough that the body has arrived, and sets the clock
/// forward to the deadline before it lets the server look. The server then
/// finds the body and the deadline together.
///
/// Whether the body has arrived cannot be waited for, since to wait is to
/// let the server look. Should it not have arrived, the request is dropped
/// with nothing read, the item is as it was, and the test tries again.
///
/// (A request can also be dropped when the store has answered and the
/// answer has not been taken yet. The log says the same of it, and the test
/// of that is with the handlers, in `api.rs`.)
#[test]
fn a_read_whose_request_is_cut_off_is_still_used_and_is_logged_as_not_delivered() {
    in_turn(async {
        const ATTEMPTS: usize = 10;
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[("ST_REVEALS_PER_MIN", "0")]);
        let idle = open_connections();
        // A connection has seven seconds here, and its request has the
        // twenty of the settings. The leap below is of eight: it ends the
        // connection, and it does not end the request for as long as what an
        // attempt does before its leap takes less than the seven seconds
        // that the connection gives it, which is a thousand times what it
        // takes.
        let limits = Limits {
            connection_total: Duration::from_secs(7),
            ..instance.limits()
        };
        let beyond_the_deadline = limits.connection_total + Duration::from_secs(1);
        let of_the_request = instance.config.request_deadline();
        assert!(limits.connection_total + beyond_the_deadline <= of_the_request);
        let listening = listen(instance.router(), None, None, limits).await;
        let content = blob(1024);

        let mut dropped_with_its_read_begun = false;
        for _ in 0..ATTEMPTS {
            let id = instance
                .stored(&content, Reads::Limited(ReadCount::ONE))
                .await;
            let cut = counted_as("deadline");
            let lines = log.names().len();

            // The head of the request, and the server asks for the body: the
            // handler waits for it.
            let body = id_body(&id);
            let mut stream = TcpStream::connect(listening.address).await.unwrap();
            let head = reveal_head(body.len(), WAITS_TO_BE_ASKED);
            stream.write_all(head.as_bytes()).await.unwrap();
            asked_for_the_body(&mut stream).await;

            // The body, and time for it to arrive while the server cannot look.
            // Then the clock is set to a second beyond the deadline of the
            // connection: a timer is due at the first whole millisecond after
            // its time, and this one has to be due when the server looks.
            assert_eq!(stream.try_write(body.as_bytes()).unwrap(), body.len());
            std::thread::sleep(Duration::from_millis(20));
            leap(beyond_the_deadline).await;

            // The connection is cut, and nothing came on it.
            assert_eq!(read_to_close(&mut stream).await, b"");
            until("the cut is counted", || counted_as("deadline") == cut + 1).await;
            until("the connection is gone", || open_connections() == idle).await;
            let logged = log.names().split_off(lines);
            let request = log.events("request").pop().expect("a request was logged");
            assert_eq!(request["route"], "/api/v1/secrets/reveal");
            assert_eq!(request["error"], "cancelled");
            assert_eq!(request.get("status"), None);

            // The connection that was cut has its line as well: it held its
            // place to the last, and the log says from where.
            let cut_off = ("deadline".to_owned(), Some("127.0.0.1".to_owned()));
            assert_eq!(log.dropped().last(), Some(&cut_off));

            if request["bytes_in"] == 0 {
                // The body had not arrived. Nothing was read and nothing is
                // used: the item is still there for whoever asks next.
                assert_eq!(logged, ["request", "connection_dropped"]);
                let revealed = exchange(listening.address, &reveal(&id)).await;
                assert_eq!(revealed.status, 200);
                assert!(revealed.body == content);
                continue;
            }

            // The handler had the body and had begun the read when it was
            // dropped. The read was finished without it.
            assert_eq!(request["bytes_in"], body.len());
            assert_eq!(logged, ["request", "connection_dropped", "secret_revealed"]);
            let used = log.events("secret_revealed").pop().unwrap();
            assert_eq!(used["delivered"], false);
            assert_eq!(used["remaining"], 0);
            assert_eq!(used["size"], 1024);
            // Who used the view up is on record, though that request got no
            // answer and no id to quote: the line of the read names the
            // request by the id of its own line, and its client.
            assert_eq!(used["request_id"], request["request_id"]);
            assert_eq!(used["client"], "127.0.0.1");
            // The item is gone, and the blob that nobody took holds nothing:
            // the next reveal is a miss, and not `busy`.
            assert_eq!(instance.items(), 0);
            assert_eq!(on_their_way_out(), 0);
            let gone = exchange(listening.address, &reveal(&id)).await;
            gone.assert_error(404, "not_found");
            dropped_with_its_read_begun = true;
            break;
        }
        assert!(
            dropped_with_its_read_begun,
            "in {ATTEMPTS} attempts the body never arrived before the server looked"
        );

        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

/// A listener with a certificate serves in TLS 1.3 and in TLS 1.2, speaks
/// HTTP/1.1 and says so, and has nothing for a client that speaks only
/// HTTP/2 or no TLS at all. A handshake that fails is counted.
#[test]
fn over_tls_a_request_is_answered_in_tls_1_3_and_1_2_and_in_http_1_1_alone() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let failed = counted_as("tls_handshake");
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, instance.limits()).await;
        let address = listening.address;
        // More than four records of TLS, in either direction.
        let content = blob(70_000);

        for (version, number) in [
            (&TLS13, ProtocolVersion::TLSv1_3),
            (&TLS12, ProtocolVersion::TLSv1_2),
        ] {
            // A client that speaks HTTP/1.1, alone or among others, is told
            // that HTTP/1.1 it is, and is served.
            for offered in [&["http/1.1"][..], &["h2", "http/1.1"]] {
                let client = tls_client(&[&identity], &[version], offered);
                let mut stream = secured(&client, address).await.unwrap();
                let (_, session) = stream.get_ref();
                assert_eq!(session.protocol_version(), Some(number));
                assert_eq!(session.alpn_protocol(), Some(&b"http/1.1"[..]));
                let chain = session.peer_certificates().unwrap();
                assert_eq!(chain, std::slice::from_ref(identity.der()));
                // The answer ends with the message of TLS that says so, which
                // is how a client tells an answer from one that was cut off.
                stream.write_all(HEALTH_CHECK).await.unwrap();
                let mut answer = Vec::new();
                tokio::time::timeout(PATIENCE, stream.read_to_end(&mut answer))
                    .await
                    .expect("the server answers")
                    .expect("the server says that it has sent everything");
                let health = Wire::parse(&answer);
                assert_eq!((health.status, &health.body[..]), (200, &b"ok\n"[..]));
            }

            // A secret, from its upload to its only read.
            let client = tls_client(&[&identity], &[version], &["http/1.1"]);
            let created = exchange_tls(&client, address, &upload(&content)).await;
            assert_eq!(created.status, 201);
            let id = created.json()["id"].as_str().unwrap().to_owned();
            let revealed = exchange_tls(&client, address, &reveal(&id)).await;
            assert_eq!(revealed.status, 200);
            assert!(revealed.body == content);
            assert_eq!(revealed.header("x-reads-remaining"), Some("0"));

            // A client that speaks only HTTP/2 is refused in the handshake,
            // and is told why.
            let only_h2 = tls_client(&[&identity], &[version], &["h2"]);
            assert_eq!(
                refusal(secured(&only_h2, address).await),
                rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol)
            );
        }
        until("the two handshakes that were refused are counted", || {
            counted_as("tls_handshake") == failed + 2
        })
        .await;

        // A client that speaks no TLS gets no answer in HTTP, and its
        // connection is closed. What comes back, if anything does, is the few
        // bytes of an alert of TLS.
        let mut plain = TcpStream::connect(address).await.unwrap();
        plain.write_all(HEALTH_CHECK).await.unwrap();
        let answer = read_to_close(&mut plain).await;
        assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");
        assert!(answer.len() <= 7, "{answer:?}");
        until("the handshake that was none is counted", || {
            counted_as("tls_handshake") == failed + 3
        })
        .await;

        listening.stop().await;
        assert_eq!(open_connections(), idle);
        assert_eq!(counted_as("tls_handshake"), failed + 3);
    });
}

/// A client that has met a server before can take the handshake up where
/// the last one ended, and in TLS 1.3 it may then send data with its first
/// message, if the server said that it takes such data. Whoever recorded
/// that message can send it again, and a reveal that is sent again uses up
/// a read. This service never says so: a session is resumed, and nothing is
/// taken before the handshake is done.
#[test]
fn over_tls_a_session_that_is_resumed_may_send_nothing_early() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, instance.limits()).await;
        // A client that would send early if it were allowed to.
        let mut config = client_config(&[&identity], &[&TLS13], &["http/1.1"]);
        config.enable_early_data = true;
        let client = TlsConnector::from(Arc::new(config));

        // A first connection, read to its end: the client then has what it
        // needs to resume.
        let first = exchange_tls(&client, listening.address, HEALTH_CHECK).await;
        assert_eq!(first.status, 200);

        // The second is resumed, and the client has no leave to send early.
        let connection = TcpStream::connect(listening.address).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut may_send_early = None;
        let asking = |session: &mut ClientConnection| {
            may_send_early = Some(session.early_data().is_some());
        };
        let mut stream = client.connect_with(name, connection, asking).await.unwrap();
        assert_eq!(may_send_early, Some(false));
        let resumed = stream.get_ref().1.handshake_kind();
        assert_eq!(resumed, Some(HandshakeKind::Resumed));
        assert_eq!(exchange_on(&mut stream, HEALTH_CHECK).await.status, 200);

        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

/// A handshake has a time of its own, and a head that follows it has the
/// time of a head. A client that says nothing is cut when the one is up,
/// and a client that completes its handshake and then says nothing when the
/// other is. Neither gets a byte, and each is counted as what it was.
#[test]
fn over_tls_a_client_that_says_nothing_is_cut_when_its_time_is_up() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let (late, without_a_head) = (
            counted_as("tls_handshake_timeout"),
            counted_as("head_timeout"),
        );
        // Nothing but the limit that each listener is about ends a connection.
        let patient = Limits {
            tls_handshake: NEVER,
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };

        // A quarter of a second for the handshake. One client says nothing at
        // all, and one begins a handshake and does not go on with it.
        let limits = Limits {
            tls_handshake: Duration::from_millis(250),
            ..patient
        };
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, limits).await;
        let started = std::time::Instant::now();
        let mut silent = TcpStream::connect(listening.address).await.unwrap();
        let mut begun = TcpStream::connect(listening.address).await.unwrap();
        // The first bytes of a record that holds a handshake message.
        let _ = begun
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0xf0, 0x01, 0x00])
            .await;
        for connection in [&mut silent, &mut begun] {
            assert_eq!(read_to_close(connection).await, b"");
        }
        assert!(started.elapsed() >= limits.tls_handshake);
        until("both are counted as handshakes that were late", || {
            counted_as("tls_handshake_timeout") == late + 2
        })
        .await;
        listening.stop().await;

        // A quarter of a second for the head, and an hour for the handshake.
        // The time of the head begins when the handshake is done, which is no
        // earlier than the moment the client has sent the last of it: the
        // server runs on this thread, and has not looked at it by then.
        let limits = Limits {
            request_head: Duration::from_millis(250),
            ..patient
        };
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, limits).await;
        let client = tls_client(&[&identity], BOTH_VERSIONS, &["http/1.1"]);
        let mut quiet = secured(&client, listening.address).await.unwrap();
        let handshake_done = std::time::Instant::now();
        assert_eq!(read_to_close(&mut quiet).await, b"");
        assert!(handshake_done.elapsed() >= limits.request_head);
        until("it is counted as a head that was late", || {
            counted_as("head_timeout") == without_a_head + 1
        })
        .await;
        listening.stop().await;

        assert_eq!(open_connections(), idle);
        assert_eq!(counted_as("tls_handshake_timeout"), late + 2);
    });
}

/// The time that a connection may take in all is for what follows the
/// handshake, and begins when the handshake is done. A client that dawdles
/// through its handshake for longer than that is not cut for it, and then
/// has the whole of the time for its request.
#[test]
fn over_tls_the_time_of_a_connection_begins_when_its_handshake_is_done() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let cut = counted_as("deadline");
        // A quarter of a second for the connection, the ten seconds of the
        // settings for the handshake, and an hour for the head: only the
        // deadline of the connection ends what follows.
        let limits = Limits {
            request_head: NEVER,
            connection_total: Duration::from_millis(250),
            ..instance.limits()
        };
        assert_eq!(limits.tls_handshake, Duration::from_secs(10));
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, limits).await;
        let client = tls_client(&[&identity], BOTH_VERSIONS, &["http/1.1"]);

        // The client opens its connection and lets twice the time of a
        // connection go by before it begins its handshake. The handshake is
        // done all the same.
        let connection = TcpStream::connect(listening.address).await.unwrap();
        tokio::time::sleep(2 * limits.connection_total).await;
        let mut stream = handshake(&client, connection)
            .await
            .expect("the handshake is not cut short by the time of the exchange");
        // The server runs on this thread, and has not seen the end of the
        // handshake yet.
        let handshake_done = std::time::Instant::now();

        // Half a head, and then nothing: the connection is cut when its time is
        // up, counted from here.
        stream.write_all(b"GET /healthz HT").await.unwrap();
        assert_eq!(read_to_close(&mut stream).await, b"");
        assert!(handshake_done.elapsed() >= limits.connection_total);
        until("it is counted as cut at its deadline", || {
            counted_as("deadline") == cut + 1
        })
        .await;

        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// A certificate that is renewed
// ---------------------------------------------------------------------------

/// A certificate is renewed by replacing the two files and telling the
/// reloader. Connections that are accepted from then on are served with
/// the new one, and a connection from before goes on with the one it has.
/// Files that do not load change nothing but the log, which says what is
/// wrong with them in a fixed word, and the next pair that loads is served.
#[test]
fn a_renewed_certificate_is_served_to_new_connections_and_a_bad_file_changes_nothing() {
    in_turn(async {
        /// Stands in the key file that is damaged, and must not be in the log.
        const CANARY: &str = "CANARY-w4Nq8Zt1Lk6Vb3Xs9Rm2Jc7Hd5Fp0Gy";
        let (log, _logging) = Log::capture();
        let instance = Instance::new(&[]);
        let idle = open_connections();
        let failures = scraped("tls_reload_failures_total");
        let scratch = Scratch::new();
        let files = scratch.files();
        let (first, second, third) = (Identity::new(), Identity::new(), Identity::new());
        let all = [&first, &second, &third];

        // The service as it starts: the pair is loaded, and from then on a
        // reloader keeps what the accept loop serves in step with the files.
        first.write(&files);
        let loaded = tls::load(&files).unwrap();
        let (reloader, served) = Reloader::new(files.clone(), loaded);
        let mut watched = served.clone();
        let told = Arc::new(Notify::new());
        let reloading = tokio::spawn(reloader.run(Arc::clone(&told)));
        // A connection is kept for as long as it likes to say nothing.
        let limits = Limits {
            request_head: NEVER,
            connection_total: NEVER,
            ..instance.limits()
        };
        let listening = listen(instance.router(), Some(served), None, limits).await;
        let address = listening.address;
        assert_eq!(&presented(address, &all).await, first.der());

        // A connection from before the renewal: its handshake is done, and its
        // request is still to come.
        let trusting = tls_client(&all, BOTH_VERSIONS, &["http/1.1"]);
        let mut early = secured(&trusting, address).await.unwrap();

        // Renewed: both files are replaced, and then the reloader is told.
        second.write(&files);
        told.notify_one();
        tokio::time::timeout(PATIENCE, watched.changed())
            .await
            .expect("a reloader that is told loads the files")
            .unwrap();
        assert_eq!(log.names(), ["tls_loaded"]);
        assert_eq!(&presented(address, &all).await, second.der());
        // Only the new certificate is served now.
        let old_alone = tls_client(&[&first], BOTH_VERSIONS, &["http/1.1"]);
        assert!(secured(&old_alone, address).await.is_err());
        // The connection from before is still the one it was, and is served.
        let chain = early.get_ref().1.peer_certificates().unwrap();
        assert_eq!(chain, std::slice::from_ref(first.der()));
        assert_eq!(exchange_on(&mut early, HEALTH_CHECK).await.status, 200);

        // A key file that is damaged: the first line of the third key, cut
        // short, with the canary in it. The PEM parser quotes such a line in
        // what it says of it.
        third.write(&files);
        let key = third.key.serialize_pem();
        let (first_line, rest) = key.split_once('\n').unwrap();
        let cut_short = first_line.trim_end_matches('-');
        let damaged = format!("{cut_short} {CANARY}---\n{rest}");
        std::fs::write(&files.key, damaged).unwrap();
        // The reloader loads on a thread of its own, and the log that is
        // watched here is the log of this one. So the pair is loaded here as
        // well, where a line that the loader wrote would show.
        let refused = tls::load(&files).expect_err("a damaged key file does not load");
        assert_eq!(refused.label(), "key_malformed");
        assert_eq!(log.names(), ["tls_loaded"]);
        told.notify_one();
        until("the reload that failed is logged", || {
            log.names().len() == 2
        })
        .await;
        let failed = log.events("tls_reload_failed").pop().unwrap();
        assert_eq!(failed["reason"], "key_malformed");
        assert_eq!(failed["level"], "ERROR");
        assert_eq!(scraped("tls_reload_failures_total"), failures + 1);
        // What was served before is served still.
        assert!(!watched.has_changed().unwrap());
        assert_eq!(&presented(address, &all).await, second.der());
        let health = exchange_tls(&trusting, address, HEALTH_CHECK).await;
        assert_eq!(health.status, 200);

        // Repaired: the key has followed its certificate, and the reloader is
        // told again.
        third.write(&files);
        told.notify_one();
        tokio::time::timeout(PATIENCE, watched.changed())
            .await
            .expect("a pair that is repaired is loaded")
            .unwrap();
        assert_eq!(&presented(address, &all).await, third.der());
        let health = exchange_tls(&trusting, address, HEALTH_CHECK).await;
        assert_eq!(health.status, 200);

        assert_eq!(
            log.names(),
            ["tls_loaded", "tls_reload_failed", "tls_loaded"]
        );
        // Nothing of the damaged file is in a line, in whatever form, nothing
        // of the three pairs, and not where the files are.
        let mut kept_out = vec![
            hidden::hidden("the damaged key file", CANARY.as_bytes()),
            scratch.tag(),
        ];
        for (identity, whose) in [
            (&first, "the first"),
            (&second, "the second"),
            (&third, "the third"),
        ] {
            kept_out.extend(identity.hidden(whose));
        }
        hidden::assert_holds_none(&log.text(), &kept_out);

        reloading.abort();
        listening.stop().await;
        assert_eq!(open_connections(), idle);
    });
}

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------

/// Shutdown gives the requests in progress the time of the drain, and no
/// more. A request that is not done by then does not keep the listener
/// from ending: the loop returns, and what is still open is for the end of
/// the process to cut.
#[test]
fn shutdown_waits_for_a_request_for_as_long_as_the_drain_and_no_longer() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let idle = open_connections();
        let limits = Limits {
            drain: Duration::from_millis(300),
            ..instance.limits()
        };
        let listening = listen_and_give_up_as_told(instance.router(), None, None, limits).await;
        let address = listening.address;

        // An upload that has been asked for its body, and does not send it.
        let mut upload = TcpStream::connect(address).await.unwrap();
        let head = upload_head("", 64, WAITS_TO_BE_ASKED);
        upload.write_all(head.as_bytes()).await.unwrap();
        asked_for_the_body(&mut upload).await;

        let asked = std::time::Instant::now();
        listening.stop.send(()).unwrap();
        tokio::time::timeout(PATIENCE, listening.serving)
            .await
            .expect("the loop does not wait for a request without an end")
            .unwrap();
        // It waited for the request, for as long as the drain.
        assert!(asked.elapsed() >= limits.drain);
        refuses_connections(address).await;

        // It gave the request up, and did not end it. In the service the end
        // of the process cuts such a connection. Here its task lives on in the
        // runtime of this test: the connection is still open, and the request
        // can still be finished.
        assert_eq!(open_connections(), idle + 1);
        upload.write_all(&blob(64)).await.unwrap();
        let answer = Wire::parse(&read_to_close(&mut upload).await);
        assert_eq!(answer.status, 201);
        until("the connection is gone", || open_connections() == idle).await;
    });
}

/// At shutdown a listener with TLS finishes the request that is in
/// progress, and closes what has none: a connection whose handshake is
/// done and one that is still in its handshake. Neither of those is a
/// failure, and the loop ends as soon as the request is answered.
#[test]
fn over_tls_shutdown_finishes_the_request_in_progress_and_closes_the_rest() {
    in_turn(async {
        let instance = Instance::new(&[]);
        let identity = Identity::new();
        let idle = open_connections();
        let failed = |kinds: [&str; 3]| kinds.map(counted_as);
        let kinds = ["tls_handshake", "tls_handshake_timeout", "incomplete"];
        let before = failed(kinds);
        // Nothing here ends for want of time, the wait at shutdown included:
        // an hour for each.
        let limits = Limits {
            tls_handshake: NEVER,
            request_head: NEVER,
            connection_total: NEVER,
            drain: NEVER,
            ..instance.limits()
        };
        let tls = Some(identity.served());
        let listening = listen(instance.router(), tls, None, limits).await;
        let address = listening.address;
        let client = tls_client(&[&identity], BOTH_VERSIONS, &["http/1.1"]);

        // An upload that has been asked for its body: a request in progress.
        let mut upload = secured(&client, address).await.unwrap();
        let head = upload_head("", 64, WAITS_TO_BE_ASKED);
        upload.write_all(head.as_bytes()).await.unwrap();
        asked_for_the_body(&mut upload).await;
        // A connection whose handshake is done and that has sent no request,
        // and one that has not begun its handshake.
        let mut quiet = secured(&client, address).await.unwrap();
        let mut unsecured = TcpStream::connect(address).await.unwrap();
        until("all three are taken", || open_connections() == idle + 3).await;

        listening.stop.send(()).unwrap();
        // The two without a request are closed, with nothing sent on them: no
        // answer in HTTP on the one, and not a byte on the other.
        assert_eq!(read_to_close(&mut quiet).await, b"");
        assert_eq!(read_to_close(&mut unsecured).await, b"");
        refuses_connections(address).await;

        // The upload is still in progress, and is waited for.
        assert!(!listening.serving.is_finished());
        upload.write_all(&blob(64)).await.unwrap();
        let answer = Wire::parse(&read_to_close(&mut upload).await);
        assert_eq!(answer.status, 201);
        // The wait at shutdown is an hour, so this returns because nothing is
        // in progress any more.
        tokio::time::timeout(PATIENCE, listening.serving)
            .await
            .expect("the loop ends once nothing is in progress")
            .unwrap();
        assert_eq!(open_connections(), idle);
        assert_eq!(failed(kinds), before);
    });
}

// ---------------------------------------------------------------------------
// The listeners for redirects and for metrics
// ---------------------------------------------------------------------------

/// The two listeners that an operator can add run on the same accept loop,
/// in plain HTTP, each with limits of its own. What they answer on a socket
/// is what their routers answer, and each serves its own small number of
/// connections at a time, of which one client may hold eight.
#[test]
fn the_listeners_for_redirects_and_metrics_answer_on_sockets_within_their_own_limits() {
    in_turn(async {
        const ORIGIN: &str = "https://secrets.example.com";
        let (log, _logging) = Log::capture();
        let idle = open_connections();

        // As the service runs them, where clients connect themselves.
        let served = |app: Router, limits: Limits| {
            listen(app, None, Some(this_host_is_a_client(&limits)), limits)
        };
        let redirect = served(listeners::redirect(ORIGIN), Limits::redirect()).await;
        let metrics = served(listeners::metrics(), Limits::metrics()).await;
        // A page is sent on to the public origin, whatever host and whatever
        // query the request names.
        let asked = b"GET /s?next=//elsewhere.example/ HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n";
        let sent_on = exchange(redirect.address, asked).await;
        assert_eq!((sent_on.status, &sent_on.body[..]), (308, &b""[..]));
        assert_eq!(
            sent_on.header("location"),
            Some("https://secrets.example.com/s")
        );
        assert_eq!(sent_on.header("cache-control"), Some("no-store"));
        assert_eq!(sent_on.header("connection"), Some("close"));
        assert_eq!(sent_on.header("x-request-id"), None);
        // A POST is never sent on.
        let posted = b"POST /s HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\nbody";
        let not_found = exchange(redirect.address, posted).await;
        assert_eq!((not_found.status, &not_found.body[..]), (404, &b""[..]));
        assert_eq!(not_found.header("location"), None);

        // The metrics are served where the operator put them. The connection
        // of the scrape is the one that is open on any listener.
        let scrape = exchange(
            metrics.address,
            b"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n",
        )
        .await;
        assert_eq!(scrape.status, 200);
        assert_eq!(
            scrape.header("content-type"),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        let exposition = String::from_utf8(scrape.body).unwrap();
        let open_now = format!("\nsecrets_transfer_connections_active {}\n", idle + 1);
        assert!(exposition.contains(&open_now), "{exposition}");
        let elsewhere = exchange(metrics.address, HEALTH_CHECK).await;
        assert_eq!((elsewhere.status, &elsewhere.body[..]), (404, &b""[..]));
        redirect.stop().await;
        metrics.stop().await;

        // Each serves its own number of connections at a time: 64 and 16,
        // whatever the settings say. As many clients as that say nothing, and
        // one more sends a whole request. A head has 300 ms here in place of
        // its ten seconds, so the silent ones are cut then, and no sooner, and
        // until one of them is cut the request has no answer. (All of them
        // come from this host, so these listeners count nobody: see `listen`.)
        for (app, of_the_service, at_a_time) in [
            (listeners::redirect(ORIGIN), Limits::redirect(), 64),
            (listeners::metrics(), Limits::metrics(), 16),
        ] {
            assert_eq!(of_the_service.max_connections, at_a_time);
            let limits = Limits {
                request_head: Duration::from_millis(300),
                ..of_the_service
            };
            let late = counted_as("head_timeout");
            let listening = listen(app, None, None, limits).await;
            let started = std::time::Instant::now();
            let mut silent = Vec::new();
            for _ in 0..at_a_time {
                silent.push(TcpStream::connect(listening.address).await.unwrap());
            }
            let mut one_more = TcpStream::connect(listening.address).await.unwrap();
            one_more.write_all(HEALTH_CHECK).await.unwrap();
            let answer = Wire::parse(&read_to_close(&mut one_more).await);
            assert_eq!(answer.status, 404);
            assert!(started.elapsed() >= limits.request_head);
            for connection in &mut silent {
                assert_eq!(read_to_close(connection).await, b"");
            }
            let cut = u64::try_from(at_a_time).unwrap();
            until("every silent connection is counted", || {
                counted_as("head_timeout") == late + cut
            })
            .await;
            listening.stop().await;
        }
        assert_eq!(open_connections(), idle);
        // Each of those 80 connections held a place to the last, and is in
        // the log for it.
        assert_eq!(log.dropped_for("head_timeout"), 64 + 16);

        // That was behind a balancer that names nobody, where no client can
        // be told from another. Where this host is one client, it may hold
        // its share of each listener's places, and no more: 8 of the 64,
        // which are an eighth, and 8 of the 16, because a client is never
        // given fewer where a listener has as many. The connection after
        // those is closed as soon as it is accepted, without a byte, is
        // counted and is in the log, and the rest of the listener's places
        // stay free for everybody else. Nothing here ends for want of a
        // request.
        for (app, of_the_service, share) in [
            (listeners::redirect(ORIGIN), Limits::redirect(), 8),
            (listeners::metrics(), Limits::metrics(), 8),
        ] {
            let limits = Limits {
                request_head: NEVER,
                connection_total: NEVER,
                ..of_the_service
            };
            let (before, logged) = (turned_away(), log.dropped_for("client_cap"));
            let clients = Some(this_host_is_a_client(&limits));
            let listening = listen(app, None, clients, limits).await;
            let mut held = Vec::new();
            for _ in 0..share {
                held.push(TcpStream::connect(listening.address).await.unwrap());
            }
            until("the share of the client is taken", || {
                open_connections() == idle + share
            })
            .await;
            assert_eq!(turned_away(), before);
            for beyond in 1..=3 {
                let mut one_more = TcpStream::connect(listening.address).await.unwrap();
                assert_eq!(read_to_close(&mut one_more).await, b"");
                assert_eq!(turned_away(), before + beyond);
            }
            assert_eq!(open_connections(), idle + share);
            assert_eq!(log.dropped_for("client_cap"), logged + 3);
            // One of them goes, and the client is served again.
            drop(held.pop());
            until("the connection that left is gone", || {
                open_connections() == idle + share - 1
            })
            .await;
            let answer = exchange(listening.address, HEALTH_CHECK).await;
            assert_eq!(answer.status, 404);
            drop(held);
            listening.stop().await;
            assert_eq!(turned_away(), before + 3);
        }
        assert_eq!(open_connections(), idle);
    });
}
