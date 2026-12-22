#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! The HTTP application, as a client sees it.
//!
//! Every test talks to the router that the service runs, built from settings
//! that are loaded the way the service loads them, with the memory store
//! behind it. The peer address is attached to each request the way the
//! accept loop attaches it. All but the last section hand their requests to
//! the router directly; the last one sends them over a socket, through the
//! accept loop that the service runs. What needs a store that fails, or a
//! look at the log, is tested next to the code, in `src/app.rs` and
//! `src/api.rs`.
//!
//! [`Service::respond`] checks the fixed response headers on every single
//! response that a test here is handed, so there is no kind of response
//! whose headers go unchecked.

use std::{
    collections::{HashSet, VecDeque},
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Request, Response, StatusCode},
};
use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::Frame;
use secrets_transfer::{
    app::{AppState, router},
    config::Config,
    server::{ClientCap, Limits, serve_with_client_cap},
    store::{MemoryStore, Store, memory::CHUNK_BYTES},
    telemetry,
    types::SecretId,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::Instant,
};
use tower::ServiceExt as _;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The peer of a request unless a test says otherwise.
const CLIENT: &str = "203.0.113.7";

/// Another client, where a test needs two.
const OTHER_CLIENT: &str = "198.51.100.9";

const OCTET_STREAM: &str = "application/octet-stream";
const JSON: &str = "application/json";

/// Far longer than any deadline of the service.
const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The headers of plan section 9, written out here a second time: every
/// response must carry exactly these, each exactly once.
const FIXED_HEADERS: [(&str, &str); 9] = [
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    ),
    ("x-robots-tag", "noindex, nofollow"),
    ("cache-control", "no-store, no-transform"),
];

/// Every header a response may carry at all. Anything else, such as a CORS
/// header or a cookie, fails the test that receives it.
const KNOWN_HEADERS: [&str; 17] = [
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "x-frame-options",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "permissions-policy",
    "x-robots-tag",
    "cache-control",
    "strict-transport-security",
    "x-request-id",
    "content-type",
    "content-length",
    "allow",
    "retry-after",
    "x-reads-remaining",
    "x-expires-in",
];

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        let mut values = self.headers.get_all(name).iter();
        let value = values.next()?;
        assert!(values.next().is_none(), "{name} is sent more than once");
        Some(value.to_str().unwrap())
    }

    fn json(&self) -> Value {
        assert_eq!(self.header("content-type"), Some(JSON));
        serde_json::from_slice(&self.body).unwrap()
    }

    fn number(&self, name: &str) -> u64 {
        self.header(name).unwrap().parse().unwrap()
    }

    fn request_id(&self) -> &str {
        self.header("x-request-id").unwrap()
    }

    /// The response is this error and nothing else.
    #[track_caller]
    fn assert_error(&self, status: u16, code: &str) {
        assert_eq!(
            (
                self.status.as_u16(),
                String::from_utf8_lossy(&self.body).into_owned()
            ),
            (status, format!(r#"{{"error":"{code}"}}"#)),
        );
        assert_eq!(self.header("content-type"), Some(JSON));
        let retry_after = match code {
            "busy" => Some("2"),
            "unavailable" => Some("5"),
            // Checked where it is produced: the value is the limiter's.
            "rate_limited" => self.header("retry-after"),
            _ => None,
        };
        assert_eq!(self.header("retry-after"), retry_after);
        assert!(status != 405 || self.headers.contains_key("allow"));
    }
}

/// One instance of the application.
struct Service {
    router: Router,
    config: Config,
    state: Arc<AppState>,
}

fn instance(settings: &[(&str, &str)]) -> Service {
    let config = Config::load(None, settings.iter().copied()).unwrap();
    let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
    let state = AppState::new(config.clone(), store);
    Service {
        router: router(Arc::clone(&state)),
        config,
        state,
    }
}

/// A request from `peer`, as the accept loop hands it to the router.
fn from(peer: &str, method: &str, uri: &str) -> axum::http::request::Builder {
    let peer: IpAddr = peer.parse().unwrap();
    Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(SocketAddr::new(peer, 40_000)))
}

fn get(uri: &str) -> Request<Body> {
    from(CLIENT, "GET", uri).body(Body::empty()).unwrap()
}

/// A create as the committed clients send it.
fn create_from(peer: &str, query: &str, blob: &[u8]) -> Request<Body> {
    from(peer, "POST", &format!("/api/v1/secrets{query}"))
        .header("content-type", OCTET_STREAM)
        .header("content-length", blob.len())
        .body(Body::from(blob.to_vec()))
        .unwrap()
}

/// A reveal or a delete with `body` as it is.
fn post_json(peer: &str, path: &str, body: &str) -> Request<Body> {
    from(peer, "POST", path)
        .header("content-type", JSON)
        .header("content-length", body.len())
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn id_body(id: &str) -> String {
    format!(r#"{{"id":"{id}"}}"#)
}

/// A blob of `len` bytes that the server accepts: the version byte, then
/// bytes that differ from their neighbours, so that a blob which comes back
/// cut short, shifted or mixed up is noticed.
fn blob(len: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..len)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    bytes[0] = 0x01;
    bytes
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// An id that is well formed and names nothing.
const NO_SUCH_ID: &str = "00112233445566778899aabbccddeeff";

impl Service {
    /// Sends one request and checks what every response has to have.
    async fn respond<B>(&self, request: Request<B>) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<axum::BoxError>,
    {
        // On the paused clock of the tests whose request never ends, this is
        // what ends the wait if the service's own deadline does not.
        let response = tokio::time::timeout(A_DAY, self.router.clone().oneshot(request))
            .await
            .expect("the service answers")
            .unwrap();
        let headers = response.headers();
        for (name, value) in FIXED_HEADERS {
            let values: Vec<&HeaderValue> = headers.get_all(name).iter().collect();
            assert_eq!(values, [value], "{name}");
        }
        let hsts: Vec<&HeaderValue> = headers
            .get_all("strict-transport-security")
            .iter()
            .collect();
        if self.config.hsts() {
            assert_eq!(hsts, ["max-age=63072000"]);
        } else {
            assert!(hsts.is_empty(), "HSTS is sent without TLS or a proxy");
        }
        let request_ids: Vec<&HeaderValue> = headers.get_all("x-request-id").iter().collect();
        assert_eq!(request_ids.len(), 1);
        assert!(is_lower_hex(request_ids[0].to_str().unwrap(), 16));
        for name in headers.keys() {
            assert!(
                KNOWN_HEADERS.contains(&name.as_str()),
                "unexpected header {name}"
            );
        }
        response
    }

    async fn send<B>(&self, request: Request<B>) -> Reply
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<axum::BoxError>,
    {
        let (head, body) = self.respond(request).await.into_parts();
        // A copy: the buffer of a revealed blob holds its in-flight permit
        // and its transfer slot for as long as it lives.
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        if let Some(length) = head.headers.get("content-length") {
            // HEAD announces the length of the body it leaves out.
            let announced: usize = length.to_str().unwrap().parse().unwrap();
            assert!(body.is_empty() || body.len() == announced);
        }
        Reply {
            status: head.status,
            headers: head.headers,
            body,
        }
    }

    async fn create(&self, query: &str, blob: &[u8]) -> Reply {
        self.send(create_from(CLIENT, query, blob)).await
    }

    /// Creates and returns the id. The create has to succeed.
    async fn created(&self, query: &str, blob: &[u8]) -> String {
        let reply = self.create(query, blob).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
        let id = reply.json()["id"].as_str().unwrap().to_owned();
        assert!(is_lower_hex(&id, 32), "{id}");
        id
    }

    async fn reveal(&self, id: &str) -> Reply {
        self.send(post_json(CLIENT, "/api/v1/secrets/reveal", &id_body(id)))
            .await
    }

    async fn delete(&self, id: &str) -> Reply {
        self.send(post_json(CLIENT, "/api/v1/secrets/delete", &id_body(id)))
            .await
    }

    /// Starts a request and returns while it is still in progress.
    fn start<B>(&self, request: Request<B>) -> JoinHandle<Response<Body>>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<axum::BoxError>,
    {
        let router = self.router.clone();
        tokio::spawn(async move { router.oneshot(request).await.unwrap() })
    }
}

/// Lets the other tasks run until `done` holds. The tests run on one thread,
/// so a started request only moves while the test waits.
async fn until(done: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("what the test waits for never happened");
}

/// What a [`Piped`] body was asked for.
#[derive(Default)]
struct Asked {
    polls: AtomicUsize,
    bytes: AtomicUsize,
}

impl Asked {
    fn polls(&self) -> usize {
        self.polls.load(Relaxed)
    }

    fn bytes(&self) -> usize {
        self.bytes.load(Relaxed)
    }
}

/// A request body that the test feeds piece by piece, and that records what
/// the server asked of it. It ends when the sender is dropped.
struct Piped {
    pieces: mpsc::UnboundedReceiver<Bytes>,
    asked: Arc<Asked>,
}

impl hyper::body::Body for Piped {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.asked.polls.fetch_add(1, Relaxed);
        self.pieces.poll_recv(cx).map(|piece| {
            piece.map(|piece| {
                self.asked.bytes.fetch_add(piece.len(), Relaxed);
                Ok(Frame::data(piece))
            })
        })
    }
}

/// A request body of exactly these frames. An `Err` among them is a
/// connection that broke at that point.
struct Frames(VecDeque<Result<Frame<Bytes>, io::Error>>);

impl hyper::body::Body for Frames {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(self.0.pop_front())
    }
}

fn data(bytes: &[u8]) -> Result<Frame<Bytes>, io::Error> {
    Ok(Frame::data(Bytes::copy_from_slice(bytes)))
}

fn trailers() -> Result<Frame<Bytes>, io::Error> {
    let mut fields = HeaderMap::new();
    fields.insert("x-checksum", HeaderValue::from_static("CANARY-trailer"));
    Ok(Frame::trailers(fields))
}

/// The text of this error must never reach a client.
fn broken() -> Result<Frame<Bytes>, io::Error> {
    Err(io::Error::other("CANARY-body-error"))
}

fn pipe() -> (mpsc::UnboundedSender<Bytes>, Piped, Arc<Asked>) {
    let (feed, pieces) = mpsc::unbounded_channel();
    let asked = Arc::new(Asked::default());
    let body = Piped {
        pieces,
        asked: Arc::clone(&asked),
    };
    (feed, body, asked)
}

/// What a [`Tracked`] body knows of the pieces it has handed out.
#[derive(Default)]
struct Pieces {
    /// Those that are still alive somewhere.
    alive: AtomicUsize,
    /// How many were alive each time the next one was asked for.
    alive_when_asked: Mutex<Vec<usize>>,
}

impl Pieces {
    fn alive(&self) -> usize {
        self.alive.load(Relaxed)
    }

    fn alive_when_asked(&self) -> Vec<usize> {
        self.alive_when_asked.lock().unwrap().clone()
    }
}

/// One piece of a [`Tracked`] body. It is counted until it is dropped.
struct Piece {
    bytes: Vec<u8>,
    pieces: Arc<Pieces>,
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        self.pieces.alive.fetch_sub(1, Relaxed);
    }
}

/// A request body that knows which of its pieces are still held: whoever
/// keeps a piece, or a slice of one, keeps it alive.
struct Tracked {
    left: VecDeque<Vec<u8>>,
    pieces: Arc<Pieces>,
}

impl hyper::body::Body for Tracked {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let alive = self.pieces.alive();
        self.pieces.alive_when_asked.lock().unwrap().push(alive);
        let Some(bytes) = self.left.pop_front() else {
            return Poll::Ready(None);
        };
        self.pieces.alive.fetch_add(1, Relaxed);
        let piece = Piece {
            bytes,
            pieces: Arc::clone(&self.pieces),
        };
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_owner(piece)))))
    }
}

/// A create of `blob`, sent in pieces of `piece_len` bytes that are tracked.
fn tracked_create(query: &str, blob: &[u8], piece_len: usize) -> (Request<Tracked>, Arc<Pieces>) {
    let pieces = Arc::new(Pieces::default());
    let body = Tracked {
        left: blob.chunks(piece_len).map(<[u8]>::to_vec).collect(),
        pieces: Arc::clone(&pieces),
    };
    let request = from(CLIENT, "POST", &format!("/api/v1/secrets{query}"))
        .header("content-type", OCTET_STREAM)
        .header("content-length", blob.len())
        .body(body)
        .unwrap();
    (request, pieces)
}

/// A create whose body the test feeds. `declared` is what `Content-Length`
/// says, whatever is fed.
fn piped_create(peer: &str, query: &str, declared: usize, body: Piped) -> Request<Piped> {
    from(peer, "POST", &format!("/api/v1/secrets{query}"))
        .header("content-type", OCTET_STREAM)
        .header("content-length", declared)
        .body(body)
        .unwrap()
}

/// A create with its whole body ready to be read, which records whether the
/// server read it.
fn recorded_create(query: &str, declared: usize, body: &[u8]) -> (Request<Piped>, Arc<Asked>) {
    let (feed, piped, asked) = pipe();
    feed.send(Bytes::copy_from_slice(body)).unwrap();
    // Dropping the sender ends the body after that one piece.
    (piped_create(CLIENT, query, declared, piped), asked)
}

/// An upload that has been admitted and waits for the rest of its body. It
/// holds its in-flight bytes, its transfer slot and its reservation until
/// the test finishes or drops it.
struct Pending {
    feed: mpsc::UnboundedSender<Bytes>,
    response: JoinHandle<Response<Body>>,
    rest: Vec<u8>,
}

impl Pending {
    /// Sends the rest of the body and returns the status of the answer.
    async fn finish(self) -> StatusCode {
        self.feed.send(Bytes::from(self.rest)).unwrap();
        drop(self.feed);
        self.response.await.unwrap().status()
    }

    /// The client goes away in the middle of its upload.
    async fn abandon(self) {
        self.response.abort();
        let _ = self.response.await;
    }
}

impl Service {
    /// Starts an upload of `len` bytes from `peer` and stops after the first
    /// byte, once the server is waiting for more.
    async fn pending_upload(&self, peer: &str, len: usize) -> Pending {
        self.pending_upload_naming(peer, None, len).await
    }

    /// The same, as a proxy passes it on that names `client` in
    /// `X-Forwarded-For`, if it names anyone.
    async fn pending_upload_naming(
        &self,
        peer: &str,
        client: Option<&'static str>,
        len: usize,
    ) -> Pending {
        let (feed, body, asked) = pipe();
        let mut rest = blob(len);
        let first = rest.remove(0);
        feed.send(Bytes::from(vec![first])).unwrap();
        let request = piped_create(peer, "", len, body);
        let request = match client {
            Some(client) => naming(request, client),
            None => request,
        };
        let response = self.start(request);
        until(|| asked.bytes() == 1 && asked.polls() >= 2).await;
        Pending {
            feed,
            response,
            rest,
        }
    }
}

fn web_file(path: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("web").join(path)).unwrap()
}

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JAVASCRIPT: &str = "text/javascript; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";

/// Where each file of the front end is served: the address, the file below
/// `web/`, and its content type. The sixteenth file is the 404 page.
const FILES: [(&str, &str, &str); 15] = [
    ("/", "index.html", HTML),
    ("/s", "s.html", HTML),
    ("/generate", "generate.html", HTML),
    ("/about", "about.html", HTML),
    ("/robots.txt", "robots.txt", TEXT),
    ("/favicon.ico", "favicon.ico", "image/x-icon"),
    ("/assets/app.css", "assets/app.css", CSS),
    ("/assets/crypto.mjs", "assets/crypto.mjs", JAVASCRIPT),
    ("/assets/api.mjs", "assets/api.mjs", JAVASCRIPT),
    ("/assets/ui.mjs", "assets/ui.mjs", JAVASCRIPT),
    ("/assets/create.mjs", "assets/create.mjs", JAVASCRIPT),
    ("/assets/reveal.mjs", "assets/reveal.mjs", JAVASCRIPT),
    ("/assets/generate.mjs", "assets/generate.mjs", JAVASCRIPT),
    (
        "/assets/favicon-32x32.png",
        "assets/favicon-32x32.png",
        "image/png",
    ),
    (
        "/assets/apple-touch-icon.png",
        "assets/apple-touch-icon.png",
        "image/png",
    ),
];

/// The routes that are read, besides the files.
const READ_ROUTES: [&str; 3] = ["/api/v1/config", "/healthz", "/readyz"];

/// The routes that change something.
const WRITE_ROUTES: [&str; 3] = [
    "/api/v1/secrets",
    "/api/v1/secrets/reveal",
    "/api/v1/secrets/delete",
];

// ---------------------------------------------------------------------------
// Pages, assets and the fallbacks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_file_is_served_byte_for_byte_with_its_type() {
    let service = instance(&[]);
    let mut served = HashSet::new();
    for (uri, file, content_type) in FILES {
        let reply = service.send(get(uri)).await;
        assert_eq!(reply.status, StatusCode::OK, "{uri}");
        assert_eq!(reply.header("content-type"), Some(content_type), "{uri}");
        assert!(reply.body == web_file(file), "{uri} is not {file}");
        assert_eq!(reply.number("content-length"), reply.body.len() as u64);
        served.insert(file);
    }
    // With the 404 page, that is every file under `web/`.
    let not_found = service.send(get("/no-such-page")).await;
    assert!(not_found.body == web_file("404.html"));
    served.insert("404.html");
    assert_eq!(served.len(), 16);
    let on_disk = std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("web/assets"))
        .unwrap()
        .count();
    assert_eq!(on_disk, 9);
}

#[tokio::test]
async fn head_answers_like_get_without_the_body() {
    let service = instance(&[]);
    let uris = FILES
        .iter()
        .map(|(uri, _, _)| *uri)
        .chain(READ_ROUTES)
        .chain(["/no-such-page", "/api/v1/no-such-route"]);
    for uri in uris {
        let got = service.send(get(uri)).await;
        let head = service
            .send(from(CLIENT, "HEAD", uri).body(Body::empty()).unwrap())
            .await;
        assert_eq!(head.status, got.status, "{uri}");
        assert!(head.body.is_empty(), "{uri}");
        assert!(!got.body.is_empty(), "{uri}");
        assert_eq!(head.header("content-type"), got.header("content-type"));
        assert_eq!(head.number("content-length"), got.body.len() as u64);
    }
}

#[tokio::test]
async fn an_unknown_path_gets_the_page_or_the_api_error() {
    let service = instance(&[]);
    let page = web_file("404.html");
    // Someone following a link: the page.
    for uri in [
        "/no-such-page",
        "/api",
        "/apiary",
        "/assets/no-such-file.mjs",
    ] {
        let reply = service.send(get(uri)).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(reply.header("content-type"), Some(HTML), "{uri}");
        assert!(reply.body == page, "{uri}");
    }
    // A client of the API: the API's error.
    for uri in [
        "/api/",
        "/api/v1",
        "/api/v1/",
        "/api/v2/config",
        "/api/v1/no",
    ] {
        service.send(get(uri)).await.assert_error(404, "not_found");
    }
    // Anything that is not a read is a client of the API wherever it points.
    for method in [
        "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "PURGE",
    ] {
        for uri in ["/no-such-page", "/api/v1/no-such-route", "/index.html"] {
            let request = from(CLIENT, method, uri).body(Body::empty()).unwrap();
            service.send(request).await.assert_error(404, "not_found");
        }
    }
}

/// The router matches a path as it is written and nothing that merely
/// resembles it: no trailing slash, no other case, no dot segments and no
/// percent-encoding is undone.
#[tokio::test]
async fn near_misses_of_a_path_are_unmatched() {
    let service = instance(&[]);
    let page = web_file("404.html");
    let pages = [
        "/s/",
        "//",
        "//s",
        "/S",
        "/%73",
        "/s%2F",
        "/s%00",
        "/s;v=1",
        "/index.html",
        "/s.html",
        "/404.html",
        "/about/",
        "/About",
        "/generate.html",
        "/assets",
        "/assets/",
        "/assets/../index.html",
        "/assets/./app.css",
        "/assets//app.css",
        "/assets/app.css/",
        "/assets/APP.CSS",
        "/assets/app%2Ecss",
        "/assets/app.css%20",
        "/web/index.html",
        "/robots.txt/",
        "/favicon.ico/",
        "/healthz/",
        "/Healthz",
        "/readyz/",
        "/.well-known/security.txt",
    ];
    for uri in pages {
        let reply = service.send(get(uri)).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{uri}");
        assert!(reply.body == page, "{uri} is served");
    }
    let api = [
        "/api/v1/config/",
        "/api/v1/Config",
        "/api/v1/%63onfig",
        "/api/v1//config",
        "/api/v1/secrets/",
        "/api/v1/secrets/reveal/",
        "/api/v1/secrets/00112233445566778899aabbccddeeff",
        "/api/v1/../v1/config",
    ];
    for uri in api {
        service.send(get(uri)).await.assert_error(404, "not_found");
        let post = post_json(CLIENT, uri, &id_body(NO_SUCH_ID));
        service.send(post).await.assert_error(404, "not_found");
    }
    // Forms of a request target that are not a path at all.
    for (method, uri) in [("OPTIONS", "*"), ("CONNECT", "example.com:443")] {
        let request = from(CLIENT, method, uri).body(Body::empty()).unwrap();
        service.send(request).await.assert_error(404, "not_found");
    }
}

#[tokio::test]
async fn a_query_string_changes_nothing_outside_create() {
    let service = instance(&[]);
    for uri in [
        "/?ttl=1",
        "/s?id=00112233445566778899aabbccddeeff",
        "/about?",
    ] {
        assert_eq!(service.send(get(uri)).await.status, StatusCode::OK, "{uri}");
    }
    let plain = service.send(get("/api/v1/config")).await.json();
    let with_query = service.send(get("/api/v1/config?max_bytes=1&x")).await;
    assert_eq!(with_query.json(), plain);
    // Reveal and delete take their id from the body alone.
    let id = service.created("?reads=1", &blob(64)).await;
    let other = service.created("?reads=1", &blob(64)).await;
    let path = format!("/api/v1/secrets/delete?id={other}");
    let reply = service.send(post_json(CLIENT, &path, &id_body(&id))).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(service.reveal(&other).await.status, StatusCode::OK);
    service.reveal(&id).await.assert_error(404, "not_found");
}

#[tokio::test]
async fn another_method_on_a_known_path_gets_405_with_allow() {
    let service = instance(&[]);
    let read: Vec<&str> = FILES
        .iter()
        .map(|(uri, _, _)| *uri)
        .chain(READ_ROUTES)
        .collect();
    assert_eq!(read.len() + WRITE_ROUTES.len(), 21);
    let odd = [
        "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PURGE",
    ];
    for uri in read {
        for method in odd.into_iter().chain(["POST"]) {
            let request = from(CLIENT, method, uri).body(Body::empty()).unwrap();
            let reply = service.send(request).await;
            reply.assert_error(405, "method_not_allowed");
            assert_eq!(reply.header("allow"), Some("GET,HEAD"), "{method} {uri}");
        }
    }
    for uri in WRITE_ROUTES {
        for method in odd.into_iter().chain(["GET"]) {
            let request = from(CLIENT, method, uri).body(Body::empty()).unwrap();
            let reply = service.send(request).await;
            reply.assert_error(405, "method_not_allowed");
            assert_eq!(reply.header("allow"), Some("POST"), "{method} {uri}");
        }
        // HEAD is refused like GET, and has no body to show for it.
        let request = from(CLIENT, "HEAD", uri).body(Body::empty()).unwrap();
        let reply = service.send(request).await;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(reply.header("allow"), Some("POST"));
        assert!(reply.body.is_empty());
    }
}

/// A browser asks with `OPTIONS` before it lets a page of another site send
/// one of the API's content types. The answer grants nothing.
#[tokio::test]
async fn a_preflight_is_refused_without_any_cors_header() {
    let service = instance(&[]);
    for uri in WRITE_ROUTES {
        for site in [None, Some("cross-site"), Some("same-origin")] {
            let mut request = from(CLIENT, "OPTIONS", uri)
                .header("origin", "https://attacker.example")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type");
            if let Some(site) = site {
                request = request.header("sec-fetch-site", site);
            }
            let reply = service.send(request.body(Body::empty()).unwrap()).await;
            // Refused by the gate when the browser says where it comes
            // from, and by the route in every case.
            match site {
                Some("cross-site") => reply.assert_error(403, "forbidden"),
                _ => reply.assert_error(405, "method_not_allowed"),
            }
            let cors = reply
                .headers
                .keys()
                .any(|name| name.as_str().starts_with("access-control-"));
            assert!(!cors);
        }
    }
}

#[tokio::test]
async fn health_and_readiness_answer_ok() {
    let service = instance(&[]);
    for uri in ["/healthz", "/readyz"] {
        let reply = service.send(get(uri)).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.header("content-type"), Some(TEXT));
        assert_eq!(reply.body, b"ok\n");
    }
    // Liveness does not depend on readiness.
    service.state.start_draining();
    assert_eq!(service.send(get("/healthz")).await.status, StatusCode::OK);
    service
        .send(get("/readyz"))
        .await
        .assert_error(503, "unavailable");
    // Draining stops nothing else: requests in progress are finished.
    let id = service.created("", &blob(64)).await;
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_request_gets_a_request_id_of_its_own() {
    let service = instance(&[]);
    let mut seen = HashSet::new();
    for uri in ["/", "/", "/api/v1/config", "/no-such-page", "/api/v1/no"] {
        let reply = service.send(get(uri)).await;
        assert!(is_lower_hex(reply.request_id(), 16));
        assert!(seen.insert(reply.request_id().to_owned()));
    }
    let reply = service.reveal(NO_SUCH_ID).await;
    assert!(seen.insert(reply.request_id().to_owned()));
    // A request cannot choose its id.
    let request = from(CLIENT, "GET", "/")
        .header("x-request-id", "0123456789abcdef")
        .body(Body::empty())
        .unwrap();
    assert_ne!(service.send(request).await.request_id(), "0123456789abcdef");
}

/// `Service::send` checks the headers of whatever it receives against
/// `Config::hsts`. This test makes sure both answers of that question occur,
/// on a page, on an API answer and on an error each.
#[tokio::test]
async fn hsts_is_sent_exactly_when_tls_or_a_proxy_is_declared() {
    let cases: [(&[(&str, &str)], bool); 5] = [
        (&[], false),
        (&[("ST_LISTEN", "127.0.0.1:9000")], false),
        (&[("ST_TRUSTED_PROXIES", "none")], true),
        (
            &[
                ("ST_LISTEN", "0.0.0.0:8080"),
                ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
            ],
            true,
        ),
        (
            &[
                ("ST_TLS_CERT", "/etc/tls/cert.pem"),
                ("ST_TLS_KEY", "/etc/tls/key.pem"),
            ],
            true,
        ),
    ];
    for (settings, expected) in cases {
        let service = instance(settings);
        assert_eq!(service.config.hsts(), expected);
        for uri in ["/", "/assets/app.css", "/api/v1/config", "/healthz", "/no"] {
            let reply = service.send(get(uri)).await;
            assert_eq!(
                reply.header("strict-transport-security"),
                expected.then_some("max-age=63072000"),
            );
        }
        let id = service.created("", &blob(29)).await;
        let reply = service.reveal(&id).await;
        assert_eq!(reply.status, StatusCode::OK);
        let again = service.reveal(&id).await;
        again.assert_error(404, "not_found");
        for reply in [reply, again, service.delete(&id).await] {
            assert_eq!(
                reply.headers.contains_key("strict-transport-security"),
                expected
            );
        }
    }
}

/// A handler's own header of a fixed name does not survive next to the
/// fixed one. Only the content type and the length differ between a page
/// and an error.
#[tokio::test]
async fn a_page_and_an_error_carry_the_same_fixed_headers() {
    let service = instance(&[]);
    let names = |reply: &Reply| -> Vec<String> {
        let mut names: Vec<String> = reply.headers.keys().map(ToString::to_string).collect();
        names.sort();
        names
    };
    let page = service.send(get("/")).await;
    let error = service.send(get("/api/v1/no")).await;
    let asset = service.send(get("/assets/crypto.mjs")).await;
    assert_eq!(names(&page), names(&error));
    assert_eq!(names(&page), names(&asset));
    assert_eq!(names(&page).len(), FIXED_HEADERS.len() + 3);
}

// ---------------------------------------------------------------------------
// GET /api/v1/config
// ---------------------------------------------------------------------------

#[tokio::test]
async fn config_reports_the_defaults() {
    let service = instance(&[]);
    let reply = service.send(get("/api/v1/config")).await;
    assert_eq!(reply.status, StatusCode::OK);
    let body = reply.json();
    let assets = body["assets"].as_str().unwrap().to_owned();
    assert!(is_lower_hex(&assets, 64));
    assert_eq!(
        body,
        json!({
            "max_bytes": 10_485_760,
            "ttl": {"min": 60, "default": 86_400, "max": 604_800},
            "reads": {"default": 1, "max": 100, "unlimited": true},
            "create_allowed": true,
            "logs_client_ip": true,
            "contact": null,
            "version": env!("CARGO_PKG_VERSION"),
            "assets": assets,
        })
    );
    // The members come in the documented order, and there are no others.
    let text = String::from_utf8(reply.body).unwrap();
    let order = [
        "max_bytes",
        "ttl",
        "reads",
        "create_allowed",
        "logs_client_ip",
        "contact",
        "version",
        "assets",
    ];
    let positions: Vec<usize> = order
        .iter()
        .map(|member| text.find(&format!("\"{member}\":")).unwrap())
        .collect();
    assert!(positions.is_sorted());
}

#[tokio::test]
async fn config_reports_the_operators_settings() {
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "4096"),
        ("ST_MEMORY_MAX_BYTES", "1048576"),
        ("ST_DEFAULT_TTL_SECS", "300"),
        ("ST_MAX_TTL_SECS", "3600"),
        ("ST_DEFAULT_READS", "3"),
        ("ST_MAX_READS", "9"),
        ("ST_ALLOW_UNLIMITED_READS", "false"),
        ("ST_LOG_CLIENT_IP", "false"),
        (
            "ST_CONTACT",
            "ops@example.org, \u{201c}quoted\u{201d} </script>",
        ),
    ]);
    let body = service.send(get("/api/v1/config")).await.json();
    assert_eq!(body["max_bytes"], 4096);
    assert_eq!(body["ttl"], json!({"min": 60, "default": 300, "max": 3600}));
    assert_eq!(
        body["reads"],
        json!({"default": 3, "max": 9, "unlimited": false})
    );
    assert_eq!(body["logs_client_ip"], false);
    // The text is data: it arrives as it was set, as one JSON string.
    assert_eq!(
        body["contact"],
        "ops@example.org, \u{201c}quoted\u{201d} </script>"
    );
}

/// The value is the one that the documented shell command prints for this
/// checkout, worked out here from the files on disk.
#[tokio::test]
async fn config_names_the_embedded_front_end() {
    use aws_lc_rs::digest::{SHA256, digest};
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    let mut paths: Vec<&str> = FILES.iter().map(|(_, file, _)| *file).collect();
    paths.push("404.html");
    paths.sort_unstable();
    let manifest: String = paths
        .iter()
        .map(|path| {
            format!(
                "{}  {path}\n",
                hex(digest(&SHA256, &web_file(path)).as_ref())
            )
        })
        .collect();
    let expected = hex(digest(&SHA256, manifest.as_bytes()).as_ref());

    let service = instance(&[]);
    let body = service.send(get("/api/v1/config")).await.json();
    assert_eq!(body["assets"], expected);
    assert_eq!(hex(&secrets_transfer::assets::manifest_sha256()), expected);
}

// ---------------------------------------------------------------------------
// Create: one test for each step's refusal
// ---------------------------------------------------------------------------

/// Small sizes, so that the tests of the bounds stay cheap. The hourly
/// upload limit is off: its default would be four uploads of this size, and
/// the tests that are about that limit set it themselves.
const SMALL: [(&str, &str); 4] = [
    ("ST_MAX_SECRET_BYTES", "1024"),
    ("ST_MAX_INFLIGHT_BYTES", "2048"),
    ("ST_MEMORY_MAX_BYTES", "1048576"),
    ("ST_UPLOAD_BYTES_PER_HOUR", "0"),
];

/// `base` with `more` after it. A setting that is in both has the value of
/// `more`: of two values for one name, the loader keeps the later.
fn with<'a>(base: &[(&'a str, &'a str)], more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    base.iter().chain(more).copied().collect()
}

/// Checks the `X-Expires-In` of an item with `lifetime` seconds that was
/// created at `created`, on a clock that the test has not moved since.
///
/// The store counts a lifetime on the wall clock as well, and no test can
/// stop that one. Should the thread have been held up for whole seconds
/// between the create and the reveal, the report is short by as many. On a
/// test that runs as it should, this is equality.
#[track_caller]
fn assert_fresh(reply: &Reply, lifetime: u64, created: std::time::Instant) {
    let left = reply.number("x-expires-in");
    let late = lifetime.checked_sub(left).expect("more than the lifetime");
    assert!(late <= created.elapsed().as_secs(), "{left} of {lifetime}");
}

#[tokio::test]
async fn create_stores_the_blob_and_reveal_returns_the_same_bytes() {
    let service = instance(&SMALL);
    for len in [29, 30, 100, 1023, 1024] {
        let sent = blob(len);
        let reply = service.create("?ttl=3600&reads=1", &sent).await;
        assert_eq!(reply.status, StatusCode::CREATED);
        let body = reply.json();
        let id = body["id"].as_str().unwrap();
        assert!(is_lower_hex(id, 32));
        assert_eq!(body, json!({"id": id, "expires_in": 3600}));
        // Exactly the two members, in this order and with no white space.
        assert_eq!(
            String::from_utf8(reply.body).unwrap(),
            format!(r#"{{"id":"{id}","expires_in":3600}}"#)
        );

        let revealed = service.reveal(id).await;
        assert_eq!(revealed.status, StatusCode::OK);
        assert_eq!(revealed.header("content-type"), Some(OCTET_STREAM));
        assert!(revealed.body == sent, "{len} bytes came back changed");
        assert_eq!(revealed.number("content-length"), len as u64);
    }
    // Ids are drawn at random: no two creates share one.
    let first = service.created("", &blob(29)).await;
    let second = service.created("", &blob(29)).await;
    assert_ne!(first, second);
}

#[tokio::test]
async fn create_step_1_requires_the_octet_stream_type() {
    let service = instance(&SMALL);
    let content = blob(64);
    let refused = [
        None,
        Some("application/json"),
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        Some("multipart/form-data; boundary=x"),
        Some("application/octet-streams"),
        Some("application/octet"),
        Some("application/octet-stream, text/plain"),
        Some("text/plain; application/octet-stream"),
        Some("application / octet-stream"),
        Some(""),
        Some(";"),
    ];
    for content_type in refused {
        let mut request = from(CLIENT, "POST", "/api/v1/secrets").header("content-length", 64);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let request = request.body(Body::from(content.clone())).unwrap();
        let reply = service.send(request).await;
        reply.assert_error(415, "unsupported_media_type");
    }
    // Two content types are no content type.
    let request = from(CLIENT, "POST", "/api/v1/secrets")
        .header("content-length", 64)
        .header("content-type", OCTET_STREAM)
        .header("content-type", OCTET_STREAM)
        .body(Body::from(content.clone()))
        .unwrap();
    let reply = service.send(request).await;
    reply.assert_error(415, "unsupported_media_type");

    // The media type is compared without regard to case, and parameters
    // and the white space around it do not matter.
    let accepted = [
        "application/octet-stream",
        "Application/Octet-Stream",
        "APPLICATION/OCTET-STREAM",
        "application/octet-stream; charset=binary",
        "application/octet-stream;x=y;z",
        "application/octet-stream ; x=y",
        " application/octet-stream\t",
    ];
    for content_type in accepted {
        let request = from(CLIENT, "POST", "/api/v1/secrets")
            .header("content-length", 64)
            .header("content-type", content_type)
            .body(Body::from(content.clone()))
            .unwrap();
        let reply = service.send(request).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{content_type:?}");
    }
}

/// The application's own rule for the length of an upload: one
/// `Content-Length` line that is a plain number. The requests are handed to
/// the router here. On a connection the HTTP library judges the header
/// first: it folds lines that agree into one, does not read a line behind a
/// `Transfer-Encoding` line, and answers the other forms itself, so that
/// most of what is refused here never reaches the application
/// (`on_a_socket_the_http_library_judges_content_length_first` has what a
/// client meets). This rule is what stands should the library's change.
#[tokio::test]
async fn create_step_2_requires_a_plain_content_length() {
    let service = instance(&SMALL);
    let content = blob(64);
    let lengths: [&[&str]; 9] = [
        &[],
        &[""],
        &["+64"],
        &["64 "],
        &["0x40"],
        &["64.0"],
        &["64, 64"],
        &["64 64"],
        // Two lengths are no length, even when they agree.
        &["64", "64"],
    ];
    for lengths in lengths {
        let mut request =
            from(CLIENT, "POST", "/api/v1/secrets").header("content-type", OCTET_STREAM);
        for length in lengths {
            request = request.header("content-length", *length);
        }
        let request = request.body(Body::from(content.clone())).unwrap();
        let reply = service.send(request).await;
        reply.assert_error(411, "length_required");
    }
    // Leading zeros are still a plain number.
    let request = from(CLIENT, "POST", "/api/v1/secrets")
        .header("content-type", OCTET_STREAM)
        .header("content-length", "0064")
        .body(Body::from(content))
        .unwrap();
    assert_eq!(service.send(request).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn create_step_3_bounds_the_declared_length() {
    let service = instance(&SMALL);
    service
        .create("", &blob(1025))
        .await
        .assert_error(413, "too_large");
    service
        .create("", &blob(4096))
        .await
        .assert_error(413, "too_large");
    assert_eq!(
        service.create("", &blob(1024)).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        service.create("", &blob(29)).await.status,
        StatusCode::CREATED
    );
    service
        .create("", &blob(28))
        .await
        .assert_error(400, "bad_request");
    service
        .create("", &blob(1))
        .await
        .assert_error(400, "bad_request");
    let empty = from(CLIENT, "POST", "/api/v1/secrets")
        .header("content-type", OCTET_STREAM)
        .header("content-length", 0)
        .body(Body::empty())
        .unwrap();
    service.send(empty).await.assert_error(400, "bad_request");
    // What counts is the declared length, whatever the body holds, and a
    // length with more digits than a number can have is still too large.
    // That is the application's own rule, for a request that is handed to
    // the router. On a connection the HTTP library judges the header first
    // and, in a request without `Transfer-Encoding`, answers the largest
    // numbers itself
    // (`on_a_socket_the_http_library_judges_content_length_first`).
    for declared in ["1025", "99999999999", "18446744073709551616"] {
        let request = from(CLIENT, "POST", "/api/v1/secrets")
            .header("content-type", OCTET_STREAM)
            .header("content-length", declared)
            .body(Body::from(blob(64)))
            .unwrap();
        service.send(request).await.assert_error(413, "too_large");
    }
}

#[tokio::test]
async fn create_step_4_bounds_the_lifetime() {
    let service = instance(&with(
        &SMALL,
        &[("ST_MAX_TTL_SECS", "3600"), ("ST_DEFAULT_TTL_SECS", "600")],
    ));
    let content = blob(64);
    for (ttl, accepted) in [
        ("0", false),
        ("1", false),
        ("59", false),
        ("60", true),
        ("61", true),
        ("0060", true),
        ("3599", true),
        ("3600", true),
        ("3601", false),
        ("86400", false),
        ("18446744073709551615", false),
        ("18446744073709551616", false),
        ("99999999999999999999999999", false),
    ] {
        let reply = service.create(&format!("?ttl={ttl}"), &content).await;
        if accepted {
            assert_eq!(reply.status, StatusCode::CREATED, "ttl={ttl}");
            let expected: u64 = ttl.parse().unwrap();
            assert_eq!(reply.json()["expires_in"], expected);
        } else {
            reply.assert_error(400, "bad_request");
        }
    }
    // The ceiling is the operator's: with the default it is seven days.
    let service = instance(&SMALL);
    let reply = service.create("?ttl=604800", &content).await;
    assert_eq!(reply.json()["expires_in"], 604_800);
    let reply = service.create("?ttl=604801", &content).await;
    reply.assert_error(400, "bad_request");
}

#[tokio::test]
async fn create_step_4_bounds_the_reads() {
    let content = blob(64);
    let default = instance(&SMALL);
    let wide = instance(&with(&SMALL, &[("ST_MAX_READS", "254")]));
    let strict = instance(&with(&SMALL, &[("ST_ALLOW_UNLIMITED_READS", "false")]));
    let cases = [
        // reads, with the defaults, with a maximum of 254, without unlimited
        ("0", false, false, false),
        ("1", true, true, true),
        ("2", true, true, true),
        ("100", true, true, true),
        ("101", false, true, false),
        ("254", false, true, false),
        ("255", false, false, false),
        ("256", false, false, false),
        ("unlimited", true, true, false),
    ];
    for (reads, by_default, when_wide, when_strict) in cases {
        for (service, accepted) in [
            (&default, by_default),
            (&wide, when_wide),
            (&strict, when_strict),
        ] {
            let reply = service.create(&format!("?reads={reads}"), &content).await;
            if !accepted {
                reply.assert_error(400, "bad_request");
                continue;
            }
            assert_eq!(reply.status, StatusCode::CREATED, "reads={reads}");
            // What was asked for is what was stored.
            let id = reply.json()["id"].as_str().unwrap().to_owned();
            let revealed = service.reveal(&id).await;
            let remaining = match reads {
                "unlimited" => "unlimited".to_owned(),
                count => (count.parse::<u32>().unwrap() - 1).to_string(),
            };
            assert_eq!(revealed.header("x-reads-remaining"), Some(&*remaining));
        }
    }
}

#[tokio::test]
async fn create_step_4_takes_the_operators_defaults_for_what_is_absent() {
    let content = blob(64);
    let service = instance(&with(
        &SMALL,
        &[("ST_DEFAULT_TTL_SECS", "120"), ("ST_DEFAULT_READS", "3")],
    ));
    for (query, expires_in, remaining) in [
        ("", 120, "2"),
        ("?", 120, "2"),
        ("?ttl=600", 600, "2"),
        ("?reads=7", 120, "6"),
        ("?reads=unlimited", 120, "unlimited"),
        ("?reads=7&ttl=600", 600, "6"),
        ("?ttl=600&reads=7", 600, "6"),
    ] {
        let created = std::time::Instant::now();
        let reply = service.create(query, &content).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{query}");
        assert_eq!(reply.json()["expires_in"], expires_in, "{query}");
        let id = reply.json()["id"].as_str().unwrap().to_owned();
        let revealed = service.reveal(&id).await;
        assert_eq!(revealed.header("x-reads-remaining"), Some(remaining));
        assert_fresh(&revealed, expires_in, created);
    }
    // And with nothing configured: one read, one day.
    let service = instance(&SMALL);
    let reply = service.create("", &content).await;
    assert_eq!(reply.json()["expires_in"], 86_400);
    let id = reply.json()["id"].as_str().unwrap().to_owned();
    let revealed = service.reveal(&id).await;
    assert_eq!(revealed.header("x-reads-remaining"), Some("0"));
}

#[tokio::test]
async fn create_step_4_refuses_every_other_query() {
    let service = instance(&SMALL);
    let content = blob(64);
    let refused = [
        // repeated
        "?ttl=60&ttl=60",
        "?ttl=60&ttl=61",
        "?reads=1&reads=1",
        "?ttl=60&reads=1&ttl=60",
        "?reads=1&ttl=60&reads=2",
        // unknown
        "?id=1",
        "?ttl=60&x=1",
        "?x=1&ttl=60",
        "?TTL=60",
        "?Reads=1",
        "?ttl_secs=60",
        "?expires=60",
        // empty
        "?ttl=",
        "?reads=",
        "?ttl=&reads=1",
        "?ttl=60&reads=",
        "?=60",
        "?ttl",
        "?reads",
        "?&",
        "?ttl=60&",
        "?&ttl=60",
        "?ttl=60&&reads=1",
        // percent-encoded
        "?ttl=%36%30",
        "?ttl=6%30",
        "?t%74l=60",
        "?reads=%31",
        "?reads=unlimite%64",
        "?ttl%3D60",
        // not a plain number, or not the word
        "?ttl=+60",
        "?ttl=-60",
        "?ttl=60.0",
        "?ttl=6e1",
        "?ttl=0x3c",
        "?ttl=60s",
        "?ttl=1h",
        "?ttl=60=60",
        "?ttl=60;reads=1",
        "?ttl=60,reads=1",
        "?reads=+1",
        "?reads=1.0",
        "?reads=one",
        "?reads=Unlimited",
        "?reads=UNLIMITED",
        "?reads=unlimited1",
        "?reads=-1",
        "?reads=1&ttl=abc",
        "?ttl=abc&reads=1",
        "?ttl=60&reads=many",
        "?reads=many&ttl=60",
    ];
    for query in refused {
        let reply = service.create(query, &content).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
        reply.assert_error(400, "bad_request");
    }
    // A refused create stores nothing and costs nothing: the next one works.
    assert_eq!(
        service.create("?ttl=60&reads=1", &content).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn create_step_5_asks_the_allow_list() {
    let service = instance(&with(
        &SMALL,
        &[("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24,2001:db8:1::/48")],
    ));
    let content = blob(64);
    for (peer, allowed) in [
        ("192.0.2.1", true),
        ("192.0.2.255", true),
        ("192.0.3.1", false),
        ("203.0.113.7", false),
        ("2001:db8:1::7", true),
        ("2001:db8:2::7", false),
        // An IPv4 client on a dual-stack listener is that IPv4 client.
        ("::ffff:192.0.2.1", true),
        ("::ffff:203.0.113.7", false),
    ] {
        let reply = service.send(create_from(peer, "", &content)).await;
        let config = service
            .send(
                from(peer, "GET", "/api/v1/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .json();
        assert_eq!(config["create_allowed"], allowed, "{peer}");
        if allowed {
            assert_eq!(reply.status, StatusCode::CREATED, "{peer}");
        } else {
            reply.assert_error(403, "create_not_allowed");
        }
    }
    // Opening is never restricted: anyone with the link can reveal or destroy.
    let allowed = create_from("192.0.2.1", "?reads=2", &content);
    let id = service.send(allowed).await.json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reveal = post_json("203.0.113.7", "/api/v1/secrets/reveal", &id_body(&id));
    assert_eq!(service.send(reveal).await.status, StatusCode::OK);
    let delete = post_json("203.0.113.7", "/api/v1/secrets/delete", &id_body(&id));
    assert_eq!(service.send(delete).await.status, StatusCode::NO_CONTENT);
}

#[tokio::test(start_paused = true)]
async fn create_step_6_limits_upload_bytes_per_hour() {
    // Two uploads an hour: a small one is charged as 64 KiB.
    let service = instance(&with(&SMALL, &[("ST_UPLOAD_BYTES_PER_HOUR", "131072")]));
    let content = blob(64);
    assert_eq!(
        service.create("", &content).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        service.create("", &content).await.status,
        StatusCode::CREATED
    );
    let reply = service.create("", &content).await;
    reply.assert_error(429, "rate_limited");
    // The bucket earns one upload in half an hour.
    assert_eq!(reply.number("retry-after"), 1800);
    // Another client has a budget of its own.
    let other = create_from(OTHER_CLIENT, "", &content);
    assert_eq!(service.send(other).await.status, StatusCode::CREATED);

    tokio::time::advance(Duration::from_secs(1799)).await;
    let reply = service.create("", &content).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        service.create("", &content).await.status,
        StatusCode::CREATED
    );
    service
        .create("", &content)
        .await
        .assert_error(429, "rate_limited");
}

#[tokio::test(start_paused = true)]
async fn a_failed_create_gives_its_reservation_back_and_a_stored_one_keeps_it() {
    // One upload an hour.
    let service = instance(&with(&SMALL, &[("ST_UPLOAD_BYTES_PER_HOUR", "65536")]));
    let content = blob(64);
    let mut wrong_version = content.clone();
    wrong_version[0] = 0x02;
    // Each of these got past the rate limit and failed afterwards. If any
    // of them had kept its reservation, the next one would be refused.
    for _ in 0..3 {
        let reply = service.create("", &wrong_version).await;
        reply.assert_error(400, "bad_request");
        // Shorter than declared.
        let request = from(CLIENT, "POST", "/api/v1/secrets")
            .header("content-type", OCTET_STREAM)
            .header("content-length", 65)
            .body(Body::from(content.clone()))
            .unwrap();
        service.send(request).await.assert_error(400, "bad_request");
    }
    // Refusals before the rate limit never touched it.
    service
        .create("?ttl=1", &content)
        .await
        .assert_error(400, "bad_request");
    service
        .create("", &blob(2000))
        .await
        .assert_error(413, "too_large");

    assert_eq!(
        service.create("", &content).await.status,
        StatusCode::CREATED
    );
    // That one is stored, so its charge stands: for an hour.
    let reply = service.create("", &content).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 3600);
    // And a refusal by the limit is not itself charged.
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(
        service.create("", &content).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn the_upload_limit_can_be_turned_off() {
    let service = instance(&with(&SMALL, &[("ST_UPLOAD_BYTES_PER_HOUR", "0")]));
    for _ in 0..50 {
        assert_eq!(
            service.create("", &blob(1024)).await.status,
            StatusCode::CREATED
        );
    }
}

#[tokio::test]
async fn create_step_7_limits_transfers_per_client() {
    // Room for eight uploads in flight, so that the budget is not what stops.
    let service = instance(&with(&SMALL, &[("ST_MAX_INFLIGHT_BYTES", "16384")]));
    let mut pending = Vec::new();
    for _ in 0..4 {
        pending.push(service.pending_upload(CLIENT, 1024).await);
    }
    // A fifth transfer of this client is refused, upload or reveal.
    let reply = service.create("", &blob(64)).await;
    reply.assert_error(503, "busy");
    // Another client is not held back by it.
    let other = create_from(OTHER_CLIENT, "", &blob(64));
    let id = service.send(other).await.json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    service.reveal(&id).await.assert_error(503, "busy");

    // A slot comes back when its upload ends, however it ends.
    assert_eq!(pending.pop().unwrap().finish().await, StatusCode::CREATED);
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
    pending.pop().unwrap().abandon().await;
    assert_eq!(
        service.create("", &blob(64)).await.status,
        StatusCode::CREATED
    );
    // Two are still in progress, so two more fit and a third does not.
    pending.push(service.pending_upload(CLIENT, 1024).await);
    pending.push(service.pending_upload(CLIENT, 1024).await);
    service
        .create("", &blob(64))
        .await
        .assert_error(503, "busy");
    for upload in pending {
        assert_eq!(upload.finish().await, StatusCode::CREATED);
    }
}

/// A create that is refused for want of a slot had its reservation by then
/// (step 6 comes before step 7), and gives it back: only a secret that is
/// stored counts against the hour.
#[tokio::test(start_paused = true)]
async fn a_create_that_finds_no_free_slot_is_not_charged() {
    // Five uploads an hour, and room in flight for all of them, so that the
    // slots are what refuses.
    let service = instance(&with(
        &SMALL,
        &[
            ("ST_UPLOAD_BYTES_PER_HOUR", "327680"),
            ("ST_MAX_INFLIGHT_BYTES", "16384"),
        ],
    ));
    let mut pending = Vec::new();
    for _ in 0..4 {
        pending.push(service.pending_upload(CLIENT, 1024).await);
    }
    // Each of these takes the hour's fifth upload and finds no slot. Had
    // one of them kept what it took, the next would be told to slow down.
    for _ in 0..3 {
        let reply = service.create("", &blob(64)).await;
        reply.assert_error(503, "busy");
    }
    for upload in pending {
        assert_eq!(upload.finish().await, StatusCode::CREATED);
    }
    // Four are stored now, so a fifth is the last of the hour.
    assert_eq!(
        service.create("", &blob(64)).await.status,
        StatusCode::CREATED
    );
    service
        .create("", &blob(64))
        .await
        .assert_error(429, "rate_limited");
}

#[tokio::test]
async fn create_step_8_limits_the_bytes_in_flight() {
    // Half of the budget is for uploads: 2048 bytes.
    let service = instance(&with(&SMALL, &[("ST_MAX_INFLIGHT_BYTES", "4096")]));
    let first = service.pending_upload(CLIENT, 1000).await;
    let second = service.pending_upload(OTHER_CLIENT, 1000).await;
    // 48 bytes are left. What an upload reserves is the length that it
    // declares, and not the largest that it could have: 48 bytes fit, and
    // one byte more does not.
    let fits = create_from("192.0.2.3", "", &blob(48));
    assert_eq!(service.send(fits).await.status, StatusCode::CREATED);
    let third = create_from("192.0.2.3", "", &blob(49));
    service.send(third).await.assert_error(503, "busy");
    // An upload that is stored returns its bytes.
    assert_eq!(second.finish().await, StatusCode::CREATED);
    let fits = create_from("192.0.2.3", "", &blob(1024));
    assert_eq!(service.send(fits).await.status, StatusCode::CREATED);
    // An upload that is given up returns its bytes as well.
    let abandoned = service.pending_upload("192.0.2.4", 1024).await;
    let full = create_from("192.0.2.3", "", &blob(29));
    service.send(full).await.assert_error(503, "busy");
    abandoned.abandon().await;
    let fits = create_from("192.0.2.3", "", &blob(1024));
    assert_eq!(service.send(fits).await.status, StatusCode::CREATED);
    assert_eq!(first.finish().await, StatusCode::CREATED);
}

#[tokio::test]
async fn create_step_9_does_not_trust_the_declared_length() {
    let service = instance(&SMALL);
    let declare = |declared: usize, body: Vec<u8>| {
        from(CLIENT, "POST", "/api/v1/secrets")
            .header("content-type", OCTET_STREAM)
            .header("content-length", declared)
            .body(Body::from(body))
            .unwrap()
    };
    // Shorter than declared, by one byte and by all of them.
    for (declared, sent) in [(100, 99), (100, 29), (100, 1), (100, 0), (1024, 1023)] {
        let body = blob(declared)[..sent].to_vec();
        let reply = service.send(declare(declared, body)).await;
        reply.assert_error(400, "bad_request");
    }
    // Longer than declared, by one byte and by many.
    for (declared, sent) in [(100, 101), (29, 30), (100, 1024), (100, 5000)] {
        let reply = service.send(declare(declared, blob(sent))).await;
        reply.assert_error(400, "bad_request");
    }
    // The same when the surplus arrives as a piece of its own.
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(blob(100))).unwrap();
    feed.send(Bytes::from_static(b"x")).unwrap();
    feed.send(Bytes::from_static(b"never read")).unwrap();
    drop(feed);
    let reply = service.send(piped_create(CLIENT, "", 100, body)).await;
    reply.assert_error(400, "bad_request");
    assert_eq!(asked.bytes(), 101);

    // Exactly as declared, in one piece or in many.
    assert_eq!(
        service.send(declare(100, blob(100))).await.status,
        StatusCode::CREATED
    );
    let (feed, body, _) = pipe();
    let sent = blob(100);
    for piece in sent.chunks(7) {
        feed.send(Bytes::copy_from_slice(piece)).unwrap();
        feed.send(Bytes::new()).unwrap();
    }
    drop(feed);
    let reply = service.send(piped_create(CLIENT, "", 100, body)).await;
    let id = reply.json()["id"].as_str().unwrap().to_owned();
    assert!(service.reveal(&id).await.body == sent);
}

/// Nothing of the request is kept for the secret. A piece of its body is a
/// slice of a read buffer of the connection, and holding one would keep
/// that whole buffer: each piece is let go of before the next is asked
/// for, and none is alive when the upload is answered. The store has the
/// blob in memory of its own by then. What a read hands out of it is one
/// buffer that nobody shares. It holds the blob, which is what the
/// in-flight budget counts a reveal as, and has the room that the buffer
/// of every transfer has: 128 KiB at the least, however short the blob
/// (`config::TRANSFER_BUFFER_MIN_BYTES` says why).
#[tokio::test]
async fn create_step_9_keeps_no_piece_of_the_request_once_the_blob_is_stored() {
    let service = instance(&SMALL);
    let sent = blob(1000);
    // In one piece, in two, and in many.
    for piece_len in [1000, 999, 500, 7] {
        let (request, pieces) = tracked_create("?reads=1", &sent, piece_len);
        let reply = service.send(request).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{piece_len}");
        // Every piece was dropped before the next was asked for, and none
        // is alive now that the upload is answered: the store has none.
        let asked = pieces.alive_when_asked();
        assert_eq!(asked.len(), sent.len().div_ceil(piece_len) + 1);
        assert!(asked.iter().all(|alive| *alive == 0), "{asked:?}");
        assert_eq!(pieces.alive(), 0, "{piece_len}");

        // What the store hands out is a buffer that nobody shares, with
        // the room of a transfer around a blob of 1000 bytes.
        let id = reply.json()["id"].as_str().unwrap().to_owned();
        let key = SecretId::parse(&id).unwrap().store_key();
        let stored = service
            .state
            .store()
            .take(&key, || true)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.blob == sent);
        let buffer = stored
            .blob
            .try_into_mut()
            .expect("the buffer of a read is shared with nobody");
        assert_eq!(buffer.len(), sent.len(), "{piece_len}");
        assert_eq!(buffer.capacity(), 131_072, "{piece_len}");
    }
}

#[tokio::test]
async fn create_step_10_requires_the_version_byte() {
    let service = instance(&SMALL);
    for first in [0x00, 0x02, 0x10, 0x31, 0x7f, 0x80, 0xff] {
        let mut content = blob(64);
        content[0] = first;
        let reply = service.create("", &content).await;
        reply.assert_error(400, "bad_request");
    }
    // Only the first byte is looked at.
    let mut content = vec![0xff; 64];
    content[0] = 0x01;
    let id = service.created("", &content).await;
    assert!(service.reveal(&id).await.body == content);
}

/// A body that breaks off with an error is refused like one that ends
/// early, and what the error said stays here.
#[tokio::test(start_paused = true)]
async fn a_body_that_fails_is_a_bad_request() {
    // One upload an hour, so that a reservation that is not returned shows.
    let service = instance(&with(&SMALL, &[("ST_UPLOAD_BYTES_PER_HOUR", "65536")]));
    let content = blob(100);
    let bodies = [
        vec![broken()],
        vec![data(&content[..50]), broken()],
        vec![data(&content), broken()],
    ];
    for frames in bodies {
        let request = from(CLIENT, "POST", "/api/v1/secrets")
            .header("content-type", OCTET_STREAM)
            .header("content-length", 100)
            .body(Frames(frames.into()))
            .unwrap();
        let reply = service.send(request).await;
        reply.assert_error(400, "bad_request");
    }
    // The same while a refused upload is read away: the refusal stands.
    let request = from(CLIENT, "POST", "/api/v1/secrets?ttl=1")
        .header("content-type", OCTET_STREAM)
        .header("content-length", 100)
        .body(Frames(vec![data(&content[..50]), broken()].into()))
        .unwrap();
    service.send(request).await.assert_error(400, "bad_request");

    for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
        let body = id_body(NO_SUCH_ID);
        for frames in [
            vec![broken()],
            vec![data(&body.as_bytes()[..20]), broken()],
            vec![data(body.as_bytes()), broken()],
        ] {
            let request = from(CLIENT, "POST", path)
                .header("content-type", JSON)
                .body(Frames(frames.into()))
                .unwrap();
            service.send(request).await.assert_error(400, "bad_request");
        }
    }
    // None of the failed uploads kept its reservation.
    assert_eq!(
        service.create("", &content).await.status,
        StatusCode::CREATED
    );
}

/// Trailers are not part of a blob or of an id: they are passed over.
#[tokio::test]
async fn trailers_of_a_request_are_ignored() {
    let service = instance(&SMALL);
    let content = blob(100);
    let frames = vec![
        trailers(),
        data(&content[..40]),
        trailers(),
        data(&content[40..]),
        trailers(),
    ];
    let request = from(CLIENT, "POST", "/api/v1/secrets?reads=2")
        .header("content-type", OCTET_STREAM)
        .header("content-length", 100)
        .body(Frames(frames.into()))
        .unwrap();
    let reply = service.send(request).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let id = reply.json()["id"].as_str().unwrap().to_owned();

    let body = id_body(&id);
    let frames = vec![
        data(&body.as_bytes()[..9]),
        trailers(),
        data(&body.as_bytes()[9..]),
    ];
    let request = from(CLIENT, "POST", "/api/v1/secrets/reveal")
        .header("content-type", JSON)
        .body(Frames(frames.into()))
        .unwrap();
    let reply = service.send(request).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body == content);
}

/// The hourly limit counts the bytes that an upload declares, and at least
/// 64 KiB for each.
#[tokio::test(start_paused = true)]
async fn an_upload_is_charged_what_it_declares() {
    // 256 KiB an hour, which is four of the smallest charge.
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "262144"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "262144"),
    ]);
    // Two uploads that are the hour's bytes to the byte.
    assert_eq!(
        service.create("", &blob(131_073)).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        service.create("", &blob(131_071)).await.status,
        StatusCode::CREATED
    );
    // The smallest blob there is costs 64 KiB, which takes a quarter of an
    // hour to come back.
    let reply = service.create("", &blob(29)).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 900);

    // Counted at their smallest, four uploads fit in the hour.
    for _ in 0..4 {
        let request = create_from(OTHER_CLIENT, "", &blob(29));
        assert_eq!(service.send(request).await.status, StatusCode::CREATED);
    }
    let request = create_from(OTHER_CLIENT, "", &blob(29));
    service
        .send(request)
        .await
        .assert_error(429, "rate_limited");
    // A refused upload that declared a lot is refunded all of it.
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "262144"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "262144"),
    ]);
    let mut wrong_version = blob(262_144);
    wrong_version[0] = 0x00;
    for _ in 0..3 {
        let reply = service.create("", &wrong_version).await;
        reply.assert_error(400, "bad_request");
    }
    assert_eq!(
        service.create("", &blob(262_144)).await.status,
        StatusCode::CREATED
    );
}

/// A full store takes nothing more and gives nothing up: creates are
/// refused with `507` until a read, a delete or an expiry has made room.
#[tokio::test(start_paused = true)]
async fn a_full_store_refuses_creates_and_serves_everything_else() {
    // Room for exactly two blobs of the largest size, which take a chunk
    // each, and three uploads an hour: a refused upload that kept its
    // reservation would show.
    let quota = (2 * CHUNK_BYTES).to_string();
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "1024"),
        ("ST_MAX_INFLIGHT_BYTES", "2048"),
        ("ST_MEMORY_MAX_BYTES", &quota),
        ("ST_UPLOAD_BYTES_PER_HOUR", "196608"),
    ]);
    let sent = blob(1024);
    let first = service.created("?ttl=7200&reads=1", &sent).await;
    let second = service.created("?ttl=7200&reads=unlimited", &sent).await;
    for _ in 0..5 {
        let reply = service.create("", &sent).await;
        reply.assert_error(507, "storage_full");
        // Not even the smallest blob fits.
        let reply = service.create("", &blob(29)).await;
        reply.assert_error(507, "storage_full");
    }
    // What is stored is served as before, and reading it is what makes room.
    assert!(service.reveal(&second).await.body == sent);
    assert!(service.reveal(&first).await.body == sent);
    let third = service.created("?ttl=7200", &sent).await;
    // That was the hour's third upload that is stored. The ten that were
    // refused cost nothing, or the limit would have refused this one.
    let reply = service.create("", &sent).await;
    reply.assert_error(429, "rate_limited");

    // A delete makes room, and so does an expiry.
    tokio::time::advance(Duration::from_secs(3600)).await;
    let reply = service.create("", &sent).await;
    reply.assert_error(507, "storage_full");
    assert_eq!(service.delete(&third).await.status, StatusCode::NO_CONTENT);
    let fourth = service.created("?ttl=60", &sent).await;
    let reply = service.create("", &sent).await;
    reply.assert_error(507, "storage_full");
    tokio::time::advance(Duration::from_secs(60)).await;
    service.reveal(&fourth).await.assert_error(404, "not_found");
    let reply = service.create("", &sent).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    // The item that was there all along is still there.
    assert!(service.reveal(&second).await.body == sent);
}

// ---------------------------------------------------------------------------
// Create: the order of the steps
// ---------------------------------------------------------------------------

/// Each request here fails two neighbouring steps at once, and the earlier
/// one decides the answer.
#[tokio::test(start_paused = true)]
async fn the_first_failing_step_of_a_create_decides_the_answer() {
    let service = instance(&with(
        &SMALL,
        &[
            ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
            ("ST_CREATE_ALLOW_CIDRS", "203.0.113.0/24,2001:db8::1/128"),
        ],
    ));
    let build = |peer: &str, query: &str, content_type: Option<&str>, length: Option<&str>| {
        let mut request = from(peer, "POST", &format!("/api/v1/secrets{query}"));
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        if let Some(length) = length {
            request = request.header("content-length", length);
        }
        request.body(Body::from(blob(64))).unwrap()
    };
    let stream = Some(OCTET_STREAM);
    let outsider = "198.51.100.1";

    // 1 before 2, 3 and 4: the wrong type, whatever else is wrong.
    for length in [None, Some("2000"), Some("10"), Some("64")] {
        let reply = service
            .send(build(outsider, "?ttl=1", Some("text/plain"), length))
            .await;
        reply.assert_error(415, "unsupported_media_type");
    }
    // 2 before 4 and 5: no length, a bad query, a client that may not create.
    let reply = service.send(build(outsider, "?ttl=1", stream, None)).await;
    reply.assert_error(411, "length_required");
    // 3 before 4 and 5: too large, a bad query, a client that may not create.
    let reply = service
        .send(build(outsider, "?ttl=1", stream, Some("2000")))
        .await;
    reply.assert_error(413, "too_large");
    // 3 (too small) and 4 before 5: `bad_request`, not `create_not_allowed`.
    let reply = service.send(build(outsider, "", stream, Some("28"))).await;
    reply.assert_error(400, "bad_request");
    let reply = service
        .send(build(outsider, "?ttl=1", stream, Some("64")))
        .await;
    reply.assert_error(400, "bad_request");
    // 5 on its own.
    let reply = service.send(build(outsider, "", stream, Some("64"))).await;
    reply.assert_error(403, "create_not_allowed");

    // 5 before 6. The limit is counted for a whole IPv6 /64 and the
    // allow-list admits one address of it. That address uses the budget up;
    // its neighbour is then told that it may not create, not to slow down.
    let reply = service
        .send(build("2001:db8::1", "", stream, Some("64")))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let reply = service
        .send(build("2001:db8::1", "", stream, Some("64")))
        .await;
    reply.assert_error(429, "rate_limited");
    let reply = service
        .send(build("2001:db8::2", "", stream, Some("64")))
        .await;
    reply.assert_error(403, "create_not_allowed");

    // 4 before 6: a bad query from a client whose budget is used up.
    let reply = service
        .send(build("2001:db8::1", "?reads=0", stream, Some("64")))
        .await;
    reply.assert_error(400, "bad_request");
    // 3 before 6, both ways.
    let reply = service
        .send(build("2001:db8::1", "", stream, Some("2000")))
        .await;
    reply.assert_error(413, "too_large");
    let reply = service
        .send(build("2001:db8::1", "", stream, Some("28")))
        .await;
    reply.assert_error(400, "bad_request");
}

/// 6 before 7 and 8: a client that has used up its hourly bytes is told so,
/// even while its transfer slots and the in-flight budget are used up too.
#[tokio::test(start_paused = true)]
async fn the_rate_limit_is_asked_before_the_slots_and_the_budget() {
    // Four uploads an hour, and room in flight for exactly four.
    let service = instance(&with(
        &SMALL,
        &[
            ("ST_UPLOAD_BYTES_PER_HOUR", "262144"),
            ("ST_MAX_INFLIGHT_BYTES", "8192"),
        ],
    ));
    let mut pending = Vec::new();
    for _ in 0..4 {
        pending.push(service.pending_upload(CLIENT, 1024).await);
    }
    // All three are exhausted now. The answer is the rate limit's.
    let reply = service.create("", &blob(1024)).await;
    reply.assert_error(429, "rate_limited");
    // 7 or 8 for a client with bytes left: the budget is full.
    let other = create_from(OTHER_CLIENT, "", &blob(1024));
    service.send(other).await.assert_error(503, "busy");
    // 8 before 9 and 10: the body, which is wrong in every way, is not judged.
    let request = from(OTHER_CLIENT, "POST", "/api/v1/secrets")
        .header("content-type", OCTET_STREAM)
        .header("content-length", 1024)
        .body(Body::from(vec![0xff; 10]))
        .unwrap();
    service.send(request).await.assert_error(503, "busy");
    for upload in pending {
        upload.abandon().await;
    }
    // Abandoned uploads stored nothing and are refunded: all four fit again.
    for _ in 0..4 {
        assert_eq!(
            service.create("", &blob(1024)).await.status,
            StatusCode::CREATED
        );
    }
    service
        .create("", &blob(1024))
        .await
        .assert_error(429, "rate_limited");
}

/// 9 before 10: a body that is too short is refused for that, and its first
/// byte makes no difference. Both are `bad_request`; what tells them apart
/// is that the short body is never stored, whatever it starts with.
#[tokio::test]
async fn a_short_body_is_refused_whatever_it_starts_with() {
    let service = instance(&SMALL);
    for first in [0x01, 0x02] {
        let mut content = blob(63);
        content[0] = first;
        let request = from(CLIENT, "POST", "/api/v1/secrets")
            .header("content-type", OCTET_STREAM)
            .header("content-length", 64)
            .body(Body::from(content))
            .unwrap();
        service.send(request).await.assert_error(400, "bad_request");
    }
}

// ---------------------------------------------------------------------------
// Create: nothing is read before the upload is admitted
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refusals_by_the_head_alone_never_touch_the_body() {
    let service = instance(&SMALL);
    let content = blob(64);
    // 415
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(content.clone())).unwrap();
    let request = from(CLIENT, "POST", "/api/v1/secrets")
        .header("content-type", "text/plain")
        .header("content-length", 64)
        .body(body)
        .unwrap();
    let reply = service.send(request).await;
    reply.assert_error(415, "unsupported_media_type");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
    // 411
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(content.clone())).unwrap();
    let request = from(CLIENT, "POST", "/api/v1/secrets")
        .header("content-type", OCTET_STREAM)
        .body(body)
        .unwrap();
    service
        .send(request)
        .await
        .assert_error(411, "length_required");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
    // 413
    let (request, asked) = recorded_create("", 1025, &blob(1025));
    service.send(request).await.assert_error(413, "too_large");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
    // 403 from the gate, and 405.
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(content.clone())).unwrap();
    let request = from(CLIENT, "POST", "/api/v1/secrets")
        .header("content-type", OCTET_STREAM)
        .header("content-length", 64)
        .header("sec-fetch-site", "cross-site")
        .body(body)
        .unwrap();
    service.send(request).await.assert_error(403, "forbidden");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(content)).unwrap();
    let request = from(CLIENT, "PUT", "/api/v1/secrets")
        .header("content-type", OCTET_STREAM)
        .header("content-length", 64)
        .body(body)
        .unwrap();
    service
        .send(request)
        .await
        .assert_error(405, "method_not_allowed");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
}

/// The settings for the tests of the refusals of steps 3 to 8: one upload an
/// hour, room in flight for one upload of the largest size, and an
/// allow-list.
const TIGHT: [(&str, &str); 5] = [
    ("ST_MAX_SECRET_BYTES", "1024"),
    ("ST_MAX_INFLIGHT_BYTES", "2048"),
    ("ST_MEMORY_MAX_BYTES", "1048576"),
    ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
    ("ST_CREATE_ALLOW_CIDRS", "203.0.113.0/24,198.51.100.0/24"),
];

/// A refused upload of an acceptable length is read to its end and dropped,
/// so that a browser gets the answer and not a broken connection. With
/// `Expect: 100-continue` the client has not sent the body yet, and it is
/// left alone.
#[tokio::test(start_paused = true)]
async fn refusals_of_steps_3_to_8_read_the_body_away_first() {
    let service = instance(&TIGHT);
    let outsider = "192.0.2.1";

    // (what refuses, the peer, the query, the declared length, the answer)
    let refusals = [
        ("3: too small", CLIENT, "", 28, (400, "bad_request")),
        ("4: the query", CLIENT, "?ttl=1", 1024, (400, "bad_request")),
        (
            "5: the allow-list",
            outsider,
            "",
            1024,
            (403, "create_not_allowed"),
        ),
    ];
    for (step, peer, query, declared, (status, code)) in refusals {
        for expect in [None, Some("100-continue"), Some("100-Continue")] {
            let (feed, body, asked) = pipe();
            // In three pieces, and with more behind them than was declared.
            let content = blob(declared.max(29));
            let (start, end) = content[..declared].split_at(declared / 2);
            feed.send(Bytes::copy_from_slice(start)).unwrap();
            feed.send(Bytes::copy_from_slice(end)).unwrap();
            feed.send(Bytes::from_static(b"not part of the body"))
                .unwrap();
            let mut request = piped_create(peer, query, declared, body);
            if let Some(expect) = expect {
                request
                    .headers_mut()
                    .insert("expect", HeaderValue::from_static(expect));
            }
            let reply = service.send(request).await;
            reply.assert_error(status, code);
            match expect {
                // Read up to the declared length, and not a piece further.
                None => assert_eq!((asked.polls(), asked.bytes()), (2, declared), "{step}"),
                Some(_) => assert_eq!((asked.polls(), asked.bytes()), (0, 0), "{step}"),
            }
        }
    }

    // 6: the rate limit, once the one upload of the hour is used.
    assert_eq!(
        service.create("", &blob(1024)).await.status,
        StatusCode::CREATED
    );
    let (request, asked) = recorded_create("", 1024, &blob(1024));
    service
        .send(request)
        .await
        .assert_error(429, "rate_limited");
    assert_eq!(asked.bytes(), 1024);
    let (mut request, asked) = recorded_create("", 1024, &blob(1024));
    request
        .headers_mut()
        .insert("expect", HeaderValue::from_static("100-continue"));
    service
        .send(request)
        .await
        .assert_error(429, "rate_limited");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));

    // 8: the in-flight budget, while another upload holds all of it.
    let holder = service.pending_upload(OTHER_CLIENT, 1024).await;
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(blob(1000))).unwrap();
    drop(feed);
    let request = piped_create("198.51.100.77", "", 1000, body);
    service.send(request).await.assert_error(503, "busy");
    assert_eq!(asked.bytes(), 1000);
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(blob(1000))).unwrap();
    let mut request = piped_create("198.51.100.77", "", 1000, body);
    request
        .headers_mut()
        .insert("expect", HeaderValue::from_static("100-continue"));
    service.send(request).await.assert_error(503, "busy");
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
    drop(feed);
    assert_eq!(holder.finish().await, StatusCode::CREATED);
}

/// A refused upload is left unread for its `Expect` only where its body is
/// held back, and the HTTP library holds a body back for a request above
/// HTTP/1.0 whose last `Expect` line is `100-continue`, and for no other.
/// A request in HTTP/1.0 is never asked for its body, and neither is one
/// whose last such line says something else: their bodies are on their way,
/// and are read away like that of a request without the header.
#[tokio::test]
async fn a_refused_upload_is_left_unread_only_where_its_body_is_held_back() {
    use axum::http::Version;
    let service = instance(&SMALL);
    let declared = 1024;
    // (the version, the lines of `Expect`, whether the body is held back)
    let cases: [(Version, &[&'static str], bool); 9] = [
        (Version::HTTP_11, &["100-continue"], true),
        (Version::HTTP_11, &["100-Continue"], true),
        (Version::HTTP_11, &["200-ok", "100-continue"], true),
        (Version::HTTP_11, &[], false),
        (Version::HTTP_11, &["200-ok"], false),
        (Version::HTTP_11, &["100-continue", "200-ok"], false),
        (Version::HTTP_11, &["100-continue, 200-ok"], false),
        (Version::HTTP_10, &["100-continue"], false),
        (Version::HTTP_10, &[], false),
    ];
    for (version, lines, held_back) in cases {
        let (feed, body, asked) = pipe();
        feed.send(Bytes::from(blob(declared))).unwrap();
        let mut request = piped_create(CLIENT, "?ttl=1", declared, body);
        *request.version_mut() = version;
        for line in lines {
            request
                .headers_mut()
                .append("expect", HeaderValue::from_static(line));
        }
        let reply = service.send(request).await;
        reply.assert_error(400, "bad_request");
        let read = if held_back { 0 } else { declared };
        assert_eq!(asked.bytes(), read, "{version:?} {lines:?}");
    }
}

/// 7: the transfer slots, while four uploads of the client are in progress.
#[tokio::test]
async fn a_client_without_a_free_slot_has_its_body_read_away() {
    let service = instance(&with(&SMALL, &[("ST_MAX_INFLIGHT_BYTES", "16384")]));
    let mut pending = Vec::new();
    for _ in 0..4 {
        pending.push(service.pending_upload(CLIENT, 1024).await);
    }
    let (request, asked) = recorded_create("", 500, &blob(500));
    service.send(request).await.assert_error(503, "busy");
    assert_eq!(asked.bytes(), 500);
    for upload in pending {
        assert_eq!(upload.finish().await, StatusCode::CREATED);
    }
}

/// While a refused upload is being read away it holds nothing: not a byte
/// of the in-flight budget, not a transfer slot, and not its reservation.
#[tokio::test(start_paused = true)]
async fn a_refused_upload_holds_nothing_while_its_body_is_read_away() {
    let service = instance(&TIGHT);
    // Another client's upload holds the whole in-flight budget.
    let holder = service.pending_upload(OTHER_CLIENT, 1024).await;

    // Five uploads of one client are refused for that (step 8), after each
    // took a reservation and a slot, and now wait for their bodies.
    let mut refused = Vec::new();
    for _ in 0..5 {
        let (feed, body, asked) = pipe();
        feed.send(Bytes::from(blob(10))).unwrap();
        let response = service.start(piped_create(CLIENT, "", 1024, body));
        until(|| asked.bytes() == 10 && asked.polls() >= 2).await;
        refused.push((feed, response));
    }
    // The fifth was not refused by the hourly limit (429), which allows one
    // upload: the four before it had given their reservations back. Nor is
    // this sixth one.
    let (request, asked) = recorded_create("", 1024, &blob(1024));
    service.send(request).await.assert_error(503, "busy");
    assert_eq!(asked.bytes(), 1024);

    // The budget is free again once its holder is done, although the five
    // are still being read away: none of them holds a byte of it.
    assert_eq!(holder.finish().await, StatusCode::CREATED);
    let id = service
        .send(create_from(
            "198.51.100.10",
            "?reads=unlimited",
            &blob(1024),
        ))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // And none of them holds a transfer slot: the client can reveal, which
    // takes a slot of the same four.
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);

    // Each of them gets its answer when its body has ended.
    for (feed, response) in refused {
        drop(feed);
        let response = response.await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

/// A refused upload is read away piece by piece, and each piece is let go
/// before the next is asked for. One that kept them until the answer would
/// hold a whole upload in memory for which nothing was reserved.
#[tokio::test(start_paused = true)]
async fn a_refused_upload_keeps_no_piece_of_its_body() {
    let service = instance(&TIGHT);
    let content = blob(1000);
    // The hour's one upload is used, so that the rate limit refuses too.
    assert_eq!(
        service.create("", &blob(64)).await.status,
        StatusCode::CREATED
    );
    let refusals = [
        ("?ttl=1", (400, "bad_request")),
        ("?reads=0", (400, "bad_request")),
        ("", (429, "rate_limited")),
    ];
    for (query, (status, code)) in refusals {
        for piece_len in [1000, 100, 7] {
            let (request, pieces) = tracked_create(query, &content, piece_len);
            let reply = service.send(request).await;
            reply.assert_error(status, code);
            // All of it was asked for, one piece at a time. (What comes
            // after the declared length is not asked for, and that includes
            // the end of the body.)
            let asked = pieces.alive_when_asked();
            assert_eq!(asked.len(), content.len().div_ceil(piece_len));
            assert!(asked.iter().all(|alive| *alive == 0), "{asked:?}");
            assert_eq!(pieces.alive(), 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Reveal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_one_time_secret_is_revealed_once() {
    let service = instance(&[]);
    let sent = blob(1053);
    let id = service.created("?ttl=3600&reads=1", &sent).await;
    let first = service.reveal(&id).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.header("content-type"), Some(OCTET_STREAM));
    assert!(first.body == sent);
    // The last read: nothing is left, and the item is gone.
    assert_eq!(first.header("x-reads-remaining"), Some("0"));
    assert_eq!(first.header("x-expires-in"), Some("0"));

    for _ in 0..3 {
        service.reveal(&id).await.assert_error(404, "not_found");
    }
    // Destroying what is gone is confirmed all the same.
    assert_eq!(service.delete(&id).await.status, StatusCode::NO_CONTENT);
}

#[tokio::test(start_paused = true)]
async fn a_secret_with_n_reads_counts_down_and_is_gone() {
    let service = instance(&[]);
    let sent = blob(200);
    let created = std::time::Instant::now();
    let id = service.created("?ttl=600&reads=5", &sent).await;
    for left in [4, 3, 2, 1] {
        let reply = service.reveal(&id).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.body == sent);
        assert_eq!(reply.number("x-reads-remaining"), left);
        assert_fresh(&reply, 600, created);
    }
    let last = service.reveal(&id).await;
    assert!(last.body == sent);
    assert_eq!(last.header("x-reads-remaining"), Some("0"));
    assert_eq!(last.header("x-expires-in"), Some("0"));
    service.reveal(&id).await.assert_error(404, "not_found");

    // The largest count there is.
    let service = instance(&[("ST_MAX_READS", "254")]);
    let id = service.created("?reads=254", &sent).await;
    assert_eq!(service.reveal(&id).await.number("x-reads-remaining"), 253);
}

#[tokio::test(start_paused = true)]
async fn an_unlimited_secret_is_revealed_until_it_expires() {
    let service = instance(&[("ST_REVEALS_PER_MIN", "0")]);
    let sent = blob(64);
    let id = service.created("?ttl=60&reads=unlimited", &sent).await;
    for _ in 0..300 {
        let reply = service.reveal(&id).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.header("x-reads-remaining"), Some("unlimited"));
    }
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(service.reveal(&id).await.body == sent);
    tokio::time::advance(Duration::from_secs(1)).await;
    service.reveal(&id).await.assert_error(404, "not_found");
}

/// The lifetime that is left, in whole seconds and rounded up: 0 is only
/// ever said of an item that is gone.
#[tokio::test(start_paused = true)]
async fn reveal_reports_the_lifetime_that_is_left() {
    let service = instance(&[]);
    let created = std::time::Instant::now();
    let id = service.created("?ttl=100&reads=unlimited", &blob(64)).await;
    assert_fresh(&service.reveal(&id).await, 100, created);
    // From here on the paused clock is the one that is ahead, and it says
    // exactly how much is left: 89.5 seconds now.
    tokio::time::advance(Duration::from_millis(10_500)).await;
    assert_eq!(service.reveal(&id).await.number("x-expires-in"), 90);
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(service.reveal(&id).await.number("x-expires-in"), 89);
    tokio::time::advance(Duration::from_millis(88_999)).await;
    // One millisecond.
    assert_eq!(service.reveal(&id).await.number("x-expires-in"), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    service.reveal(&id).await.assert_error(404, "not_found");

    // A read that leaves reads behind reports the lifetime, the last one 0.
    let id = service.created("?ttl=100&reads=2", &blob(64)).await;
    tokio::time::advance(Duration::from_secs(40)).await;
    let first = service.reveal(&id).await;
    assert_eq!(first.number("x-expires-in"), 60);
    assert_eq!(first.number("x-reads-remaining"), 1);
    let last = service.reveal(&id).await;
    assert_eq!(last.number("x-expires-in"), 0);
    assert_eq!(last.number("x-reads-remaining"), 0);
}

/// Nothing tells a missing id from an expired one, a consumed one, a
/// destroyed one or one that is no id at all: the status, the body and every
/// header but the request id are the same.
#[tokio::test(start_paused = true)]
async fn every_kind_of_miss_gets_the_identical_answer() {
    let service = instance(&[("ST_REVEALS_PER_MIN", "0")]);
    let comparable = |reply: Reply| {
        let mut headers: Vec<(String, String)> = reply
            .headers
            .iter()
            .filter(|(name, _)| *name != "x-request-id")
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect();
        headers.sort();
        (reply.status, headers, reply.body)
    };
    let missing = service.reveal(NO_SUCH_ID).await;
    missing.assert_error(404, "not_found");
    let missing = comparable(missing);
    assert_eq!(missing.1.len(), FIXED_HEADERS.len() + 2);

    let consumed = service.created("?reads=1", &blob(64)).await;
    assert_eq!(service.reveal(&consumed).await.status, StatusCode::OK);
    let destroyed = service.created("?reads=5", &blob(64)).await;
    assert_eq!(
        service.delete(&destroyed).await.status,
        StatusCode::NO_CONTENT
    );
    let expired = service.created("?ttl=60&reads=unlimited", &blob(64)).await;
    tokio::time::advance(Duration::from_secs(60)).await;
    for id in [&consumed, &destroyed, &expired] {
        assert!(comparable(service.reveal(id).await) == missing);
    }

    let malformed = [
        "",
        "0",
        "00112233445566778899aabbccddeef",
        "00112233445566778899aabbccddeeff0",
        "00112233445566778899AABBCCDDEEFF",
        "00112233445566778899aabbccddeefg",
        " 0112233445566778899aabbccddeeff",
        "00112233445566778899aabbccddeef ",
        "0x112233445566778899aabbccddeeff",
        "00112233-4455-6677-8899-aabbccdd",
        "../../../../../../../etc/passwd!",
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
    ];
    for id in malformed {
        let reply = service.reveal(id).await;
        assert!(comparable(reply) == missing, "{id:?} is told apart");
    }
    // An id may be written with JSON escapes: it is the string that counts.
    let live = service.created("?reads=1", &blob(64)).await;
    let escaped = format!(r#"{{"id":"\u00{:02x}{}"}}"#, live.as_bytes()[0], &live[1..]);
    let request = post_json(CLIENT, "/api/v1/secrets/reveal", &escaped);
    assert_eq!(service.send(request).await.status, StatusCode::OK);
}

/// An id has exactly one spelling. Any other spelling of a live id names
/// nothing: it opens nothing and it destroys nothing.
#[tokio::test]
async fn another_spelling_of_a_live_id_names_nothing() {
    let service = instance(&[]);
    let sent = blob(64);
    let id = service.created("?reads=1", &sent).await;
    let spellings = [
        id.to_uppercase(),
        format!(" {id}"),
        format!("{id} "),
        format!("{id}\n"),
        format!("0x{id}"),
        format!("{id}0"),
        id[..31].to_owned(),
        id[1..].to_owned(),
    ];
    for spelling in spellings {
        // One id in millions has no letter in it, and is its own upper case.
        if spelling == id {
            continue;
        }
        let body = json!({ "id": spelling }).to_string();
        let reply = service
            .send(post_json(CLIENT, "/api/v1/secrets/reveal", &body))
            .await;
        reply.assert_error(404, "not_found");
        let reply = service
            .send(post_json(CLIENT, "/api/v1/secrets/delete", &body))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{spelling:?}");
    }
    // The item is untouched: its one read is still there.
    let reply = service.reveal(&id).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body == sent);
}

/// What can be refused before the secret is touched is refused before it:
/// none of these requests costs a read.
#[tokio::test(start_paused = true)]
async fn a_refused_reveal_does_not_consume_a_read() {
    // Two reveals a minute, and room in flight for one blob of any size.
    let service = instance(&with(&SMALL, &[("ST_REVEALS_PER_MIN", "2")]));
    let sent = blob(1024);
    let id = service.created("?reads=1", &sent).await;
    let body = id_body(&id);
    let path = "/api/v1/secrets/reveal";

    // 1: the content type.
    for content_type in [None, Some("text/plain"), Some(OCTET_STREAM)] {
        let mut request = from(CLIENT, "POST", path).header("content-length", body.len());
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let reply = service
            .send(request.body(Body::from(body.clone())).unwrap())
            .await;
        reply.assert_error(415, "unsupported_media_type");
    }
    // 2: the size of the body.
    let padded = format!("{body}{}", " ".repeat(257 - body.len()));
    let reply = service.send(post_json(CLIENT, path, &padded)).await;
    reply.assert_error(413, "too_large");
    // 3: the shape of the body.
    let reply = service
        .send(post_json(
            CLIENT,
            path,
            &format!(r#"{{"id":"{id}","x":1}}"#),
        ))
        .await;
    reply.assert_error(400, "bad_request");
    // The cross-site gate, the method and the path.
    let mut request = post_json(CLIENT, path, &body);
    request
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    service.send(request).await.assert_error(403, "forbidden");
    let request = from(CLIENT, "GET", path)
        .header("content-type", JSON)
        .body(Body::from(body.clone()))
        .unwrap();
    service
        .send(request)
        .await
        .assert_error(405, "method_not_allowed");
    let reply = service
        .send(post_json(CLIENT, "/api/v1/secrets/reveal/", &body))
        .await;
    reply.assert_error(404, "not_found");

    // 6: the in-flight budget, while another blob is on its way out.
    let other = service.created("?reads=1", &sent).await;
    let outbound = service
        .respond(post_json(OTHER_CLIENT, path, &id_body(&other)))
        .await;
    assert_eq!(outbound.status(), StatusCode::OK);
    let reply = service.send(post_json(CLIENT, path, &body)).await;
    reply.assert_error(503, "busy");
    drop(outbound);

    // 4: the rate limit. The refusal for the budget above was counted, as
    // every well-formed reveal is, so the limit of two is used up now.
    let reply = service
        .send(post_json(CLIENT, path, &id_body(NO_SUCH_ID)))
        .await;
    reply.assert_error(404, "not_found");
    let reply = service.send(post_json(CLIENT, path, &body)).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 30);

    // After all of that the one read is still there.
    tokio::time::advance(Duration::from_secs(30)).await;
    let reply = service.send(post_json(CLIENT, path, &body)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body == sent);
    assert_eq!(reply.header("x-reads-remaining"), Some("0"));
}

#[tokio::test]
async fn reveal_and_delete_step_1_require_json() {
    let service = instance(&[]);
    for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
        let body = id_body(NO_SUCH_ID);
        for content_type in [
            None,
            Some(""),
            Some("text/plain"),
            Some("text/json"),
            Some("application/jsonp"),
            Some("application/x-www-form-urlencoded"),
            Some("text/plain; application/json"),
            Some("application/json, text/plain"),
        ] {
            let mut request = from(CLIENT, "POST", path).header("content-length", body.len());
            if let Some(content_type) = content_type {
                request = request.header("content-type", content_type);
            }
            let reply = service
                .send(request.body(Body::from(body.clone())).unwrap())
                .await;
            reply.assert_error(415, "unsupported_media_type");
        }
        for content_type in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
        ] {
            let request = from(CLIENT, "POST", path)
                .header("content-length", body.len())
                .header("content-type", content_type)
                .body(Body::from(body.clone()))
                .unwrap();
            let status = service.send(request).await.status;
            assert!(matches!(status.as_u16(), 404 | 204), "{content_type}");
        }
    }
}

/// Step 1 comes before step 2, and before the body: a request of the wrong
/// type is refused for that, whatever length it declares, and nothing of
/// its body is read.
#[tokio::test]
async fn reveal_and_delete_judge_the_content_type_before_the_body() {
    let service = instance(&[]);
    for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
        // No length, one that fits, and one that is too large by itself.
        for declared in [None, Some("41"), Some("100000")] {
            let (feed, body, asked) = pipe();
            feed.send(Bytes::from(" ".repeat(1000))).unwrap();
            let mut request = from(CLIENT, "POST", path).header("content-type", "text/plain");
            if let Some(declared) = declared {
                request = request.header("content-length", declared);
            }
            let reply = service.send(request.body(body).unwrap()).await;
            reply.assert_error(415, "unsupported_media_type");
            assert_eq!((asked.polls(), asked.bytes()), (0, 0), "{declared:?}");
        }
    }
}

#[tokio::test]
async fn reveal_and_delete_step_2_cap_the_body_at_256_bytes() {
    let service = instance(&[]);
    let id = service.created("?reads=unlimited", &blob(64)).await;
    let padded = |len: usize| {
        let body = id_body(&id);
        format!("{body}{}", " ".repeat(len - body.len()))
    };
    for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
        // A declared length above the cap: refused without a look at the body.
        for declared in ["257", "1000", "99999999999999", "18446744073709551616"] {
            let (feed, body, asked) = pipe();
            feed.send(Bytes::from(padded(256))).unwrap();
            let request = from(CLIENT, "POST", path)
                .header("content-type", JSON)
                .header("content-length", declared)
                .body(body)
                .unwrap();
            service.send(request).await.assert_error(413, "too_large");
            assert_eq!((asked.polls(), asked.bytes()), (0, 0));
        }
        // No declared length, or one that understates: the cap still holds,
        // and reading stops with the piece that crosses it.
        for declared in [None, Some("41"), Some("256")] {
            let (feed, body, asked) = pipe();
            feed.send(Bytes::from(padded(200))).unwrap();
            feed.send(Bytes::from(" ".repeat(57))).unwrap();
            feed.send(Bytes::from(" ".repeat(100_000))).unwrap();
            drop(feed);
            let mut request = from(CLIENT, "POST", path).header("content-type", JSON);
            if let Some(declared) = declared {
                request = request.header("content-length", declared);
            }
            let reply = service.send(request.body(body).unwrap()).await;
            reply.assert_error(413, "too_large");
            assert_eq!(asked.bytes(), 257);
        }
        // 257 bytes in one piece.
        let reply = service.send(post_json(CLIENT, path, &padded(257))).await;
        reply.assert_error(413, "too_large");
    }
    // Exactly 256 bytes are read and understood, with or without a length.
    let reply = service
        .send(post_json(CLIENT, "/api/v1/secrets/reveal", &padded(256)))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let request = from(CLIENT, "POST", "/api/v1/secrets/reveal")
        .header("content-type", JSON)
        .body(Body::from(padded(256)))
        .unwrap();
    assert_eq!(service.send(request).await.status, StatusCode::OK);
    let reply = service
        .send(post_json(CLIENT, "/api/v1/secrets/delete", &padded(256)))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    service.reveal(&id).await.assert_error(404, "not_found");
}

#[tokio::test]
async fn reveal_and_delete_step_3_require_exactly_the_id_object() {
    let service = instance(&[]);
    let id = service.created("?reads=1", &blob(64)).await;
    let bodies = [
        String::new(),
        " ".to_owned(),
        "null".to_owned(),
        "true".to_owned(),
        "42".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        format!(r#""{id}""#),
        format!(r#"["{id}"]"#),
        format!(r#"{{"id":["{id}"]}}"#),
        format!(r#"{{"id":{{"id":"{id}"}}}}"#),
        r#"{"id":null}"#.to_owned(),
        r#"{"id":1}"#.to_owned(),
        r#"{"id":true}"#.to_owned(),
        format!(r#"{{"ID":"{id}"}}"#),
        format!(r#"{{"Id":"{id}"}}"#),
        format!(r#"{{"id":"{id}","id":"{id}"}}"#),
        format!(r#"{{"id":"{id}","key":"x"}}"#),
        format!(r#"{{"key":"x","id":"{id}"}}"#),
        format!(r#"{{"id":"{id}"}}{{"id":"{id}"}}"#),
        format!(r#"{{"id":"{id}"}} x"#),
        format!(r#"{{"id":"{id}""#),
        format!(r#"{{"id":"{id}}}"#),
        format!(r#"{{'id':'{id}'}}"#),
        format!(r#"{{id:"{id}"}}"#),
        format!("id={id}"),
        format!("\u{feff}{}", id_body(&id)),
        format!("{}\0", id_body(&id)),
    ];
    for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
        for body in &bodies {
            let reply = service.send(post_json(CLIENT, path, body)).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body:?}");
            reply.assert_error(400, "bad_request");
        }
        // Bytes that are not UTF-8.
        let request = from(CLIENT, "POST", path)
            .header("content-type", JSON)
            .body(Body::from(b"{\"id\":\"\xff\xfe\"}".to_vec()))
            .unwrap();
        service.send(request).await.assert_error(400, "bad_request");
    }
    // None of them reached the item, and white space around the object is
    // no reason to refuse it.
    let spaced = format!(" \n\t{{ \"id\" : \"{id}\" }}\r\n ");
    let reply = service
        .send(post_json(CLIENT, "/api/v1/secrets/reveal", &spaced))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

/// Reveal and delete share one limit, and every request that got as far as
/// its id counts against it, whether or not the id names anything.
#[tokio::test(start_paused = true)]
async fn reveal_and_delete_step_4_share_one_rate_limit() {
    let service = instance(&[("ST_REVEALS_PER_MIN", "3")]);
    let id = service.created("?reads=unlimited", &blob(64)).await;
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
    assert_eq!(
        service.delete(NO_SUCH_ID).await.status,
        StatusCode::NO_CONTENT
    );
    service
        .reveal("not an id")
        .await
        .assert_error(404, "not_found");
    // The fourth, whichever of the two it is.
    let reply = service.reveal(&id).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 20);
    let reply = service.delete(&id).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 20);
    // Refused requests were not counted, and the item was not destroyed.
    tokio::time::advance(Duration::from_secs(19)).await;
    let reply = service.delete(&id).await;
    reply.assert_error(429, "rate_limited");
    assert_eq!(reply.number("retry-after"), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
    service.delete(&id).await.assert_error(429, "rate_limited");

    // Requests that are refused before the limit do not count against it.
    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..10 {
        let reply = service
            .send(post_json(CLIENT, "/api/v1/secrets/reveal", "{}"))
            .await;
        reply.assert_error(400, "bad_request");
    }
    for _ in 0..3 {
        assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
    }
    service.reveal(&id).await.assert_error(429, "rate_limited");
    // Another client is not held back, and uploads have a limit of their own.
    let other = post_json(OTHER_CLIENT, "/api/v1/secrets/reveal", &id_body(&id));
    assert_eq!(service.send(other).await.status, StatusCode::OK);
    assert_eq!(
        service.create("", &blob(64)).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn the_reveal_limit_can_be_turned_off() {
    let service = instance(&[("ST_REVEALS_PER_MIN", "0")]);
    for _ in 0..200 {
        service
            .reveal(NO_SUCH_ID)
            .await
            .assert_error(404, "not_found");
    }
}

// ---------------------------------------------------------------------------
// Reveal: the in-flight budget and the transfer slots
// ---------------------------------------------------------------------------

/// The blob that a reveal hands out holds its bytes of the in-flight budget
/// until the response body is dropped, which is when hyper has written it
/// or has given the connection up.
#[tokio::test]
async fn a_revealed_blob_holds_its_bytes_until_the_body_is_dropped() {
    // Half of the budget is for reveals: exactly one blob of the largest size.
    let service = instance(&SMALL);
    let large = service.created("?reads=unlimited", &blob(1024)).await;
    let waiting = service.created("?reads=1", &blob(64)).await;
    let path = "/api/v1/secrets/reveal";

    let outbound = service
        .respond(post_json(CLIENT, path, &id_body(&large)))
        .await;
    assert_eq!(outbound.status(), StatusCode::OK);
    // Its handler has returned long ago. The body is what holds the bytes.
    for _ in 0..3 {
        service.reveal(&waiting).await.assert_error(503, "busy");
    }
    // Reading the body does not release it either: the bytes are still held
    // by whoever holds the buffer.
    let buffer = outbound.into_body().collect().await.unwrap().to_bytes();
    service.reveal(&waiting).await.assert_error(503, "busy");
    assert_eq!(buffer.len(), 1024);
    drop(buffer);
    // The refusals above did not cost the waiting secret its one read.
    let reply = service.reveal(&waiting).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("x-reads-remaining"), Some("0"));
}

/// Every reveal that is on its way has the blob in a buffer of its own: the
/// store copies it out of its chunks for each read. The in-flight budget
/// counts a blob once for each reveal of it that is on its way, and that is
/// the memory in use: as many buffers as reveals, each holding the blob.
/// The body that goes out is such a buffer in one piece, and nothing that
/// happens to the item afterwards changes it.
#[tokio::test]
async fn a_revealed_blob_is_a_buffer_of_its_own_for_every_reveal() {
    let service = instance(&[]);
    let sent = blob(4096);
    let id = service.created("?reads=unlimited", &sent).await;
    let reveal = async || {
        let request = post_json(CLIENT, "/api/v1/secrets/reveal", &id_body(&id));
        let response = service.respond(request).await;
        assert_eq!(response.status(), StatusCode::OK);
        // A body of one piece is collected into that piece, as it is.
        response.into_body().collect().await.unwrap().to_bytes()
    };

    // Two reveals, both still held when they are compared: one buffer
    // could not be in two places.
    let (first, second) = (reveal().await, reveal().await);
    assert!(first == sent && second == sent);
    assert_ne!(first.as_ptr(), second.as_ptr());

    // The item is destroyed, and another one is stored that takes over
    // what the store kept it in. What is on its way stays what it was.
    assert_eq!(service.delete(&id).await.status, StatusCode::NO_CONTENT);
    let other = vec![0x01; 4096];
    service.created("", &other).await;
    assert!(first == sent && second == sent);
}

/// A reveal reserves room for the largest blob there can be, because it
/// cannot know the size before the store answers, and gives back what the
/// blob does not need.
#[tokio::test]
async fn a_revealed_blob_holds_no_more_than_its_own_size() {
    // 1124 bytes for reveals: the largest blob and 100 bytes.
    let service = instance(&with(&SMALL, &[("ST_MAX_INFLIGHT_BYTES", "2248")]));
    let small = service.created("?reads=unlimited", &blob(100)).await;
    let large = service.created("?reads=unlimited", &blob(1024)).await;
    let path = "/api/v1/secrets/reveal";

    let held = service
        .respond(post_json(CLIENT, path, &id_body(&small)))
        .await;
    // 1024 bytes are free while the small blob is out, so any blob fits.
    let reply = service.reveal(&large).await;
    assert_eq!(reply.status, StatusCode::OK);
    // One more byte out, and the largest reservation no longer fits.
    let small_101 = service.created("?reads=1", &blob(101)).await;
    let also_held = service
        .respond(post_json(OTHER_CLIENT, path, &id_body(&small_101)))
        .await;
    assert_eq!(also_held.status(), StatusCode::OK);
    service.reveal(&large).await.assert_error(503, "busy");
    drop(held);
    service.reveal(&large).await.assert_error(503, "busy");
    drop(also_held);
    assert_eq!(service.reveal(&large).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_revealed_blob_holds_its_transfer_slot_until_the_body_is_dropped() {
    let service = instance(&[]);
    let id = service.created("?reads=unlimited", &blob(64)).await;
    let path = "/api/v1/secrets/reveal";
    let mut outbound = Vec::new();
    for _ in 0..4 {
        let response = service
            .respond(post_json(CLIENT, path, &id_body(&id)))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        outbound.push(response);
    }
    // Four blobs of this client are on their way: a fifth transfer waits.
    service.reveal(&id).await.assert_error(503, "busy");
    service
        .create("", &blob(64))
        .await
        .assert_error(503, "busy");
    // Another client is served, and so is whatever transfers nothing.
    let other = post_json(OTHER_CLIENT, path, &id_body(&id));
    assert_eq!(service.send(other).await.status, StatusCode::OK);
    assert_eq!(
        service.delete(NO_SUCH_ID).await.status,
        StatusCode::NO_CONTENT
    );
    service
        .reveal("not an id")
        .await
        .assert_error(404, "not_found");

    outbound.pop();
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
    assert_eq!(
        service.create("", &blob(64)).await.status,
        StatusCode::CREATED
    );
    // A miss gives its slot back at once: there is no body to hold it.
    for _ in 0..10 {
        service
            .reveal(NO_SUCH_ID)
            .await
            .assert_error(404, "not_found");
    }
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// What the cap on one client's transfers is worth
// ---------------------------------------------------------------------------
//
// A client can begin a transfer and then stall it: ask for a blob and not
// read it, or declare an upload and not send it. Such a transfer holds its
// bytes of the in-flight budget until a deadline cuts it. The two tests
// below pin, for the default settings, how far the cap of four transfers
// for one client keeps that from shutting everyone else out: one client
// cannot do it, and two can. That two can is a limit of the service, which
// `AppState::transfers` (`src/app.rs`) describes. It is pinned here so that
// what is written about it changes together with the numbers.

/// The budget for reveals is 64 MiB, and the largest blob is 10 MiB.
#[tokio::test]
async fn one_client_cannot_use_up_the_budget_for_reveals_and_two_can() {
    let service = instance(&[]);
    let largest = blob(usize::try_from(service.config.max_secret_bytes).unwrap());
    let large = service.created("?reads=unlimited", &largest).await;
    let small = service.created("?reads=unlimited", &blob(64)).await;
    let reveal = |peer, id: &str| post_json(peer, "/api/v1/secrets/reveal", &id_body(id));
    let bystander = "192.0.2.1";

    // One client asks for the largest blob as often as it may, and reads
    // none of the answers.
    let mut unread = Vec::new();
    for _ in 0..4 {
        let response = service.respond(reveal(CLIENT, &large)).await;
        assert_eq!(response.status(), StatusCode::OK);
        unread.push(response);
    }
    let fifth = service.send(reveal(CLIENT, &small)).await;
    fifth.assert_error(503, "busy");
    // 24 MiB are left, so everyone else is served, with the largest blob too.
    for id in [&small, &large] {
        let reply = service.send(reveal(bystander, id)).await;
        assert_eq!(reply.status, StatusCode::OK);
    }

    // A second client does the same, and two of its four transfers are
    // enough: 4 MiB are left, and a reveal reserves room for the largest
    // blob before the store has said how large the item is. Nobody is
    // handed anything now, however small.
    for _ in 0..2 {
        let response = service.respond(reveal(OTHER_CLIENT, &large)).await;
        assert_eq!(response.status(), StatusCode::OK);
        unread.push(response);
    }
    for id in [&small, &large] {
        let reply = service.send(reveal(bystander, id)).await;
        reply.assert_error(503, "busy");
    }
    // Uploads have a budget of their own.
    let upload = create_from(bystander, "", &blob(64));
    assert_eq!(service.send(upload).await.status, StatusCode::CREATED);

    // One blob fewer on its way, and reveals are served again.
    unread.pop();
    let reply = service.send(reveal(bystander, &small)).await;
    assert_eq!(reply.status, StatusCode::OK);
}

/// The budget for uploads is 64 MiB as well. What an upload holds of it is
/// the length that it declares, from before the first byte of its body.
#[tokio::test]
async fn one_client_cannot_use_up_the_budget_for_uploads_and_two_can() {
    let service = instance(&[]);
    let largest = blob(usize::try_from(service.config.max_secret_bytes).unwrap());
    let bystander = "192.0.2.1";
    // An upload that declares the largest size and sends nothing. Its body
    // stays open for as long as the sender that is returned is kept.
    let declare = async |peer| {
        let (body_sender, body, asked) = pipe();
        let response = service.start(piped_create(peer, "", largest.len(), body));
        until(|| asked.polls() > 0).await;
        (body_sender, response)
    };

    // One client begins the four uploads that it may have in progress.
    let mut stalled = Vec::new();
    for _ in 0..4 {
        stalled.push(declare(CLIENT).await);
    }
    // 24 MiB are left, so everyone else can upload, the largest blob too.
    let reply = service.send(create_from(bystander, "", &largest)).await;
    assert_eq!(reply.status, StatusCode::CREATED);

    // A second client does the same, and two of its four transfers are
    // enough: 4 MiB are left, and the largest blob no longer fits, whoever
    // sends it.
    for _ in 0..2 {
        stalled.push(declare(OTHER_CLIENT).await);
    }
    let reply = service.send(create_from(bystander, "", &largest)).await;
    reply.assert_error(503, "busy");
    // What is left is still there for a blob that fits in it, and reveals
    // have a budget of their own.
    let reply = service.send(create_from(bystander, "", &blob(64))).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let id = reply.json()["id"].as_str().unwrap().to_owned();
    let reveal = post_json(bystander, "/api/v1/secrets/reveal", &id_body(&id));
    assert_eq!(service.send(reveal).await.status, StatusCode::OK);

    // One of the uploads ends, short of what it declared, and the largest
    // blob is taken again.
    let (body_sender, response) = stalled.pop().unwrap();
    drop(body_sender);
    assert_eq!(response.await.unwrap().status(), StatusCode::BAD_REQUEST);
    let reply = service.send(create_from(bystander, "", &largest)).await;
    assert_eq!(reply.status, StatusCode::CREATED);
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

#[tokio::test]
async fn delete_confirms_whether_or_not_there_was_an_item() {
    let service = instance(&[]);
    let existing = service.created("?reads=unlimited", &blob(64)).await;
    let malformed = [
        "",
        "not an id",
        "00112233445566778899AABBCCDDEEFF",
        "00112233445566778899aabbccddeeff00",
    ];
    for id in [existing.as_str(), NO_SUCH_ID].into_iter().chain(malformed) {
        let reply = service.delete(id).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{id:?}");
        assert!(reply.body.is_empty());
        assert!(!reply.headers.contains_key("content-type"));
    }
    // It is gone, whatever reads it had left, and stays gone.
    service
        .reveal(&existing)
        .await
        .assert_error(404, "not_found");
    assert_eq!(
        service.delete(&existing).await.status,
        StatusCode::NO_CONTENT
    );
    // Only the item that was named is destroyed.
    let kept = service.created("?reads=2", &blob(64)).await;
    let destroyed = service.created("?reads=2", &blob(64)).await;
    assert_eq!(
        service.delete(&destroyed).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(service.reveal(&kept).await.status, StatusCode::OK);
    service
        .reveal(&destroyed)
        .await
        .assert_error(404, "not_found");
}

// ---------------------------------------------------------------------------
// The cross-site gate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn requests_from_other_sites_cannot_change_anything() {
    let service = instance(&[]);
    let id = service.created("?reads=unlimited", &blob(64)).await;
    let site = |mut request: Request<Body>, sites: &[&'static str]| {
        for site in sites {
            request
                .headers_mut()
                .append("sec-fetch-site", HeaderValue::from_static(site));
        }
        request
    };
    let refused: [&[&str]; 9] = [
        &["cross-site"],
        &["same-site"],
        &["Same-Origin"],
        &["SAME-ORIGIN"],
        &["same-origin "],
        &["same-origin, none"],
        &[""],
        &["anything-else"],
        // One line that says otherwise is enough.
        &["same-origin", "cross-site"],
    ];
    for sites in refused {
        let create = site(create_from(CLIENT, "", &blob(64)), sites);
        service.send(create).await.assert_error(403, "forbidden");
        let reveal = site(
            post_json(CLIENT, "/api/v1/secrets/reveal", &id_body(&id)),
            sites,
        );
        service.send(reveal).await.assert_error(403, "forbidden");
        let delete = site(
            post_json(CLIENT, "/api/v1/secrets/delete", &id_body(&id)),
            sites,
        );
        service.send(delete).await.assert_error(403, "forbidden");
        // The gate is asked before the router: whatever is not a read.
        for (method, uri) in [
            ("POST", "/"),
            ("PUT", "/no-such-page"),
            ("DELETE", "/api/v1/config"),
        ] {
            let request = site(
                from(CLIENT, method, uri).body(Body::empty()).unwrap(),
                sites,
            );
            service.send(request).await.assert_error(403, "forbidden");
        }
    }
    let accepted: [&[&str]; 4] = [&[], &["same-origin"], &["none"], &["none", "same-origin"]];
    for sites in accepted {
        let create = site(create_from(CLIENT, "", &blob(64)), sites);
        assert_eq!(service.send(create).await.status, StatusCode::CREATED);
        let reveal = site(
            post_json(CLIENT, "/api/v1/secrets/reveal", &id_body(&id)),
            sites,
        );
        assert_eq!(service.send(reveal).await.status, StatusCode::OK);
    }
    // Reading is never refused: a link has to work from anywhere.
    for sites in refused {
        for method in ["GET", "HEAD"] {
            for uri in ["/", "/s", "/assets/app.css", "/api/v1/config", "/healthz"] {
                let request = site(
                    from(CLIENT, method, uri).body(Body::empty()).unwrap(),
                    sites,
                );
                assert_eq!(service.send(request).await.status, StatusCode::OK);
            }
        }
    }
    // None of the refused requests destroyed the item.
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
}

/// The gate is for every method that is no read, whatever its name, on the
/// paths that the service has and on those that it has not: each is
/// refused where it comes from another site, from a page under a DNS name
/// over plain HTTP, or with `null` for its origin.
#[tokio::test]
async fn the_gate_refuses_every_method_that_is_no_read() {
    let service = instance(&[]);
    let methods = [
        "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PURGE",
    ];
    let paths = [
        "/",
        "/s",
        "/assets/app.css",
        "/healthz",
        "/api/v1/config",
        "/api/v1/secrets",
        "/api/v1/secrets/reveal",
        "/api/v1/secrets/delete",
        "/no-such-page",
        "/api/v1/no-such-route",
    ];
    let refused = [
        ("sec-fetch-site", "cross-site"),
        ("origin", "http://rebind.example"),
        ("origin", "null"),
    ];
    for method in methods {
        for path in paths {
            for (name, value) in refused {
                let request = from(CLIENT, method, path)
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap();
                let reply = service.send(request).await;
                assert_eq!(
                    reply.status,
                    StatusCode::FORBIDDEN,
                    "{method} {path} {name}"
                );
                reply.assert_error(403, "forbidden");
            }
        }
    }
}

/// A page that a browser loaded over plain HTTP under a DNS name can have
/// made that name point here afterwards (DNS rebinding), and its requests
/// are then requests to its own origin for the browser. What such a page
/// sends to change something is refused by its `Origin`. So is `null`,
/// which a page can have its browser send in the place of its origin.
///
/// A host that is an address, `localhost` or a name under it has no name
/// that could be rebound, an origin over HTTPS is held by its certificate,
/// and a client that is no browser sends no `Origin` at all: those pass.
#[tokio::test]
async fn a_page_under_a_name_over_plain_http_cannot_change_anything() {
    let service = instance(&[]);
    let items = || service.state.store().items_lost_at_shutdown().unwrap();
    // An item with one read: a reveal that got through would use it up.
    let id = service.created("?reads=1", &blob(64)).await;
    let from_origins = |mut request: Request<Body>, origins: &[&'static [u8]]| {
        for origin in origins {
            request
                .headers_mut()
                .append("origin", HeaderValue::from_bytes(origin).unwrap());
        }
        request
    };
    // The lines of a request's header, for the message of a test that fails.
    let shown = |origins: &[&[u8]]| -> String {
        let lines = origins.iter().map(|origin| String::from_utf8_lossy(origin));
        lines.collect::<Vec<_>>().join(" | ")
    };
    // What is refused whole, and what is refused with something else that
    // passes. A value is bytes: some of them are no text.
    let refused: [&[&[u8]]; 42] = [
        &[b"null"],
        &[b"http://rebind.example"],
        &[b"http://rebind.example:8080"],
        &[b"HTTP://Rebind.Example"],
        // A name is not `localhost` or an address for beginning like one.
        &[b"http://localhost.rebind.example"],
        &[b"http://127.0.0.1.rebind.example:8080"],
        &[b"http://[::1].rebind.example"],
        &[b"http://notlocalhost"],
        &[b"http://localhost.."],
        // Nor for ending like a name under `localhost`: a name is letters,
        // digits, hyphens, underscores and dots, and what has anything else
        // in it names another host, or none.
        &[b"http://evil.example/.localhost"],
        &[b"http://evil.example?.localhost"],
        &[b"http://evil.example/x.localhost:80"],
        &[b"http://user@x.localhost"],
        &[b"http://a b.localhost"],
        // An address is one in dotted form, and nothing stands before it.
        &[b"http://2130706433"],
        &[b"http://0x7f.0.0.1"],
        &[b"http://127.1"],
        &[b"http://::1"],
        &[b"http://[rebind.example]"],
        &[b"http://[rebind.example]:8080"],
        &[b"http://[localhost]"],
        &[b"http://[]"],
        &[b"http://user@127.0.0.1"],
        &[b"http://localhost:8080@rebind.example"],
        // What follows a host is a port, and a port is a number.
        &[b"http://localhost:"],
        &[b"http://localhost:80a"],
        &[b"http://localhost:+80"],
        &[b"http://localhost:65536"],
        &[b"http://127.0.0.1:"],
        &[b"http://127.0.0.1:65536"],
        &[b"http://[::1]:8080x"],
        &[b"http://127.0.0.1:8080/"],
        // No host at all.
        &[b"http://"],
        &[b"http://:8080"],
        // Bytes that are no text name no address and no `localhost`.
        &[b"http://\xff\xfe"],
        &[b"http://localhost\xff"],
        &[b"http://127.0.0.1:8080\x80"],
        // Blanks around a value do not hide what it is. (The HTTP library
        // takes them off a header line before the application sees it.)
        &[b" null"],
        &[b"null\t"],
        &[b"  http://rebind.example "],
        // One line that is refused is enough.
        &[b"https://example.org", b"http://rebind.example"],
        &[b"http://127.0.0.1:8080", b"null"],
    ];
    for origins in refused {
        let create = from_origins(create_from(CLIENT, "", &blob(64)), origins);
        service.send(create).await.assert_error(403, "forbidden");
        for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
            let request = from_origins(post_json(CLIENT, path, &id_body(&id)), origins);
            service.send(request).await.assert_error(403, "forbidden");
        }
        // The gate is asked before the router: whatever is not a read.
        for (method, uri) in [("POST", "/"), ("PUT", "/no-such-page")] {
            let request = from_origins(
                from(CLIENT, method, uri).body(Body::empty()).unwrap(),
                origins,
            );
            service.send(request).await.assert_error(403, "forbidden");
        }
        // Reading is never refused: a link has to work from anywhere, and
        // the configuration is public.
        for method in ["GET", "HEAD"] {
            for uri in ["/", "/s", "/assets/api.mjs", "/api/v1/config", "/healthz"] {
                let request = from_origins(
                    from(CLIENT, method, uri).body(Body::empty()).unwrap(),
                    origins,
                );
                assert_eq!(service.send(request).await.status, StatusCode::OK);
            }
        }
    }
    // None of the refused requests changed anything: nothing was stored
    // beside the one item, and that item still has its one read.
    assert_eq!(items(), 1);

    let accepted: [&[&[u8]]; 24] = [
        &[],
        &[b"https://example.org"],
        &[b"https://rebind.example:8443"],
        &[b"http://127.0.0.1:8080"],
        &[b"http://127.0.0.1"],
        &[b"HTTP://192.0.2.7:8080"],
        &[b"http://[::1]:8080"],
        &[b"http://[::1]"],
        &[b"http://[2001:db8::7]:8080"],
        &[b"http://localhost"],
        &[b"http://localhost:8080"],
        &[b"http://LOCALHOST:8080"],
        &[b"http://app.localhost:3000"],
        &[b"http://my_app.localhost:3000"],
        &[b"http://dev-2.app.localhost"],
        &[b"http://localhost.:8080"],
        &[b"http://App.Localhost."],
        &[b"http://localhost:65535"],
        &[b" http://127.0.0.1:8080 "],
        // What does not begin with `http://` is no page of this kind, and
        // neither is a value of nothing.
        &[b""],
        &[b"  "],
        &[b"NULL"],
        &[b"moz-extension://0d2f4a6c-8e1b-4f3a-9c5d-7b6e8a1f2c3d"],
        &[b"http://localhost:8080", b"https://example.org"],
    ];
    for origins in accepted {
        let create = from_origins(create_from(CLIENT, "?reads=1", &blob(64)), origins);
        let reply = service.send(create).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", shown(origins));
        let made = reply.json()["id"].as_str().unwrap().to_owned();
        assert_eq!(items(), 2, "{}", shown(origins));
        // Its one read is handed out, and then there is nothing to destroy:
        // the delete is answered as every delete that was carried out is.
        for (path, status) in [
            ("/api/v1/secrets/reveal", StatusCode::OK),
            ("/api/v1/secrets/delete", StatusCode::NO_CONTENT),
        ] {
            let request = from_origins(post_json(CLIENT, path, &id_body(&made)), origins);
            assert_eq!(
                service.send(request).await.status,
                status,
                "{}",
                shown(origins)
            );
        }
        assert_eq!(items(), 1, "{}", shown(origins));
    }
    // The item of the refused requests is read now, once.
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
    service.reveal(&id).await.assert_error(404, "not_found");
}

// ---------------------------------------------------------------------------
// Who the client is
// ---------------------------------------------------------------------------

fn forwarded(mut request: Request<Body>, lines: &[&'static str]) -> Request<Body> {
    for line in lines {
        request
            .headers_mut()
            .append("x-forwarded-for", HeaderValue::from_static(line));
    }
    request
}

/// Without a trusted proxy the peer is the client, and what it writes into
/// `X-Forwarded-For` changes nothing.
#[tokio::test(start_paused = true)]
async fn an_untrusted_peer_cannot_name_another_client() {
    let service = instance(&[("ST_REVEALS_PER_MIN", "2")]);
    let reveal = |peer: &str, lines: &[&'static str]| {
        forwarded(
            post_json(peer, "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID)),
            lines,
        )
    };
    let reply = service.send(reveal(CLIENT, &["192.0.2.1"])).await;
    reply.assert_error(404, "not_found");
    let reply = service.send(reveal(CLIENT, &["192.0.2.2"])).await;
    reply.assert_error(404, "not_found");
    // A third name does not buy a third request.
    for lines in [&["192.0.2.3"][..], &["192.0.2.4", "192.0.2.5"], &[]] {
        let reply = service.send(reveal(CLIENT, lines)).await;
        reply.assert_error(429, "rate_limited");
    }
    // And naming someone does not use up their requests.
    let reply = service.send(reveal("192.0.2.1", &[])).await;
    reply.assert_error(404, "not_found");
}

/// Behind a trusted proxy the client is the last `X-Forwarded-For` entry
/// that is not itself a trusted proxy.
#[tokio::test(start_paused = true)]
async fn behind_a_trusted_proxy_the_client_is_the_forwarded_address() {
    let service = instance(&[
        ("ST_LISTEN", "0.0.0.0:8080"),
        ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
        ("ST_REVEALS_PER_MIN", "2"),
        ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24"),
    ]);
    let proxy = "10.0.0.1";
    let reveal = |peer: &str, lines: &[&'static str]| {
        forwarded(
            post_json(peer, "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID)),
            lines,
        )
    };
    // Each client has its own two requests a minute, through the one proxy.
    for client in ["192.0.2.1", "192.0.2.2", "203.0.113.50"] {
        for _ in 0..2 {
            let reply = service.send(reveal(proxy, &[client])).await;
            reply.assert_error(404, "not_found");
        }
        let reply = service.send(reveal(proxy, &[client])).await;
        reply.assert_error(429, "rate_limited");
    }
    // What a client wrote further left is not looked at.
    let reply = service
        .send(reveal(proxy, &["192.0.2.99, 192.0.2.1"]))
        .await;
    reply.assert_error(429, "rate_limited");
    let reply = service
        .send(reveal(proxy, &["192.0.2.1, 192.0.2.99"]))
        .await;
    reply.assert_error(404, "not_found");
    // Several header lines are one list, in the order they arrived, and a
    // second proxy at the end of it is skipped.
    let reply = service
        .send(reveal(proxy, &["192.0.2.98", "192.0.2.1", "10.0.0.2"]))
        .await;
    reply.assert_error(429, "rate_limited");
    let reply = service
        .send(reveal(proxy, &["192.0.2.1", "192.0.2.97", "10.0.0.2"]))
        .await;
    reply.assert_error(404, "not_found");

    // The allow-list sees the same client.
    let config = |peer: &str, lines: &[&'static str]| {
        forwarded(
            from(peer, "GET", "/api/v1/config")
                .body(Body::empty())
                .unwrap(),
            lines,
        )
    };
    let allowed = |reply: Reply| reply.json()["create_allowed"].as_bool().unwrap();
    assert!(allowed(service.send(config(proxy, &["192.0.2.1"])).await));
    assert!(!allowed(
        service.send(config(proxy, &["203.0.113.50"])).await
    ));
    assert!(!allowed(
        service
            .send(config(proxy, &["192.0.2.1, 203.0.113.50"]))
            .await
    ));
    // A proxy that names nobody: nobody is admitted.
    assert!(!allowed(service.send(config(proxy, &[])).await));
    assert!(!allowed(service.send(config(proxy, &["10.0.0.3"])).await));
    assert!(!allowed(
        service.send(config(proxy, &["192.0.2.1, garbage"])).await
    ));
    let create = forwarded(create_from(proxy, "", &blob(64)), &["192.0.2.1"]);
    assert_eq!(service.send(create).await.status, StatusCode::CREATED);
    let create = forwarded(create_from(proxy, "", &blob(64)), &["203.0.113.50"]);
    service
        .send(create)
        .await
        .assert_error(403, "create_not_allowed");
    let create = forwarded(create_from(proxy, "", &blob(64)), &[]);
    service
        .send(create)
        .await
        .assert_error(403, "create_not_allowed");

    // A peer that is not the proxy is its own client, whatever it claims:
    // it is not admitted as the address it names, and limited as itself.
    let outsider = "198.51.100.1";
    assert!(!allowed(
        service.send(config(outsider, &["192.0.2.1"])).await
    ));
    let create = forwarded(create_from(outsider, "", &blob(64)), &["192.0.2.1"]);
    service
        .send(create)
        .await
        .assert_error(403, "create_not_allowed");
    for lines in [&["192.0.2.50"][..], &["192.0.2.51"]] {
        let reply = service.send(reveal(outsider, lines)).await;
        reply.assert_error(404, "not_found");
    }
    let reply = service.send(reveal(outsider, &["192.0.2.52"])).await;
    reply.assert_error(429, "rate_limited");
    let reply = service.send(reveal(proxy, &["192.0.2.50"])).await;
    reply.assert_error(404, "not_found");
}

/// A header that names only addresses of the proxies' list still names a
/// client: the last of them that the walk reaches, the leftmost. Such a
/// request has the limits of one client. Only a request without the header
/// has none.
#[tokio::test(start_paused = true)]
async fn a_header_of_trusted_addresses_does_not_switch_the_limits_off() {
    let service = instance(&[
        ("ST_LISTEN", "0.0.0.0:8080"),
        ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
        ("ST_REVEALS_PER_MIN", "2"),
        ("ST_MAX_SECRET_BYTES", "65536"),
        ("ST_MAX_INFLIGHT_BYTES", "1048576"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "327680"),
    ]);
    let proxy = "10.0.0.1";
    let reveal = |lines: &[&'static str]| {
        forwarded(
            post_json(proxy, "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID)),
            lines,
        )
    };
    // The client is inside the list, as it is where the list is wider than
    // the proxies: two reveals a minute, and the third is refused, also
    // through a second proxy and whatever stands to the right of it.
    let reply = service.send(reveal(&["10.1.2.3"])).await;
    reply.assert_error(404, "not_found");
    let reply = service.send(reveal(&["10.1.2.3, 10.0.0.2"])).await;
    reply.assert_error(404, "not_found");
    for lines in [&["10.1.2.3"][..], &["10.1.2.3", "10.0.0.3", "10.0.0.2"]] {
        let reply = service.send(reveal(lines)).await;
        reply.assert_error(429, "rate_limited");
    }
    // Another address inside the list is another client.
    let reply = service.send(reveal(&["10.1.2.4"])).await;
    reply.assert_error(404, "not_found");
    // And so is the proxy's own, where it is all that the header names.
    for _ in 0..2 {
        let reply = service.send(reveal(&["10.0.0.1"])).await;
        reply.assert_error(404, "not_found");
    }
    let reply = service.send(reveal(&["10.0.0.1"])).await;
    reply.assert_error(429, "rate_limited");

    // The allowance for uploads is that client's as well: five of the
    // largest size in an hour here, and the sixth is refused.
    let upload = |lines: &[&'static str]| forwarded(create_from(proxy, "", &blob(65_536)), lines);
    for _ in 0..5 {
        let reply = service.send(upload(&["10.1.2.3"])).await;
        assert_eq!(reply.status, StatusCode::CREATED);
    }
    let reply = service.send(upload(&["10.1.2.3, 10.0.0.2"])).await;
    reply.assert_error(429, "rate_limited");
    let reply = service.send(upload(&["10.1.2.4"])).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    // And its four transfers: a fifth upload in progress is turned away.
    let mut pending = Vec::new();
    for _ in 0..4 {
        pending.push(
            service
                .pending_upload_naming(proxy, Some("10.1.2.5"), 64)
                .await,
        );
    }
    let fifth = forwarded(create_from(proxy, "", &blob(64)), &["10.1.2.5"]);
    service.send(fifth).await.assert_error(503, "busy");
    for upload in pending {
        assert_eq!(upload.finish().await, StatusCode::CREATED);
    }

    // Without the header nobody is named, and nothing is counted for a
    // client: more reveals than a minute allows, and all of them answered.
    for _ in 0..5 {
        let reply = service.send(reveal(&[])).await;
        reply.assert_error(404, "not_found");
    }
}

/// A header value that is not text is still an entry: it stops the walk, and
/// the limits fall on the proxy's address instead of being switched off.
#[tokio::test(start_paused = true)]
async fn an_unreadable_forwarded_entry_does_not_switch_the_limits_off() {
    let service = instance(&[
        ("ST_LISTEN", "0.0.0.0:8080"),
        ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
        ("ST_REVEALS_PER_MIN", "2"),
    ]);
    let reveal = |value: &'static [u8]| {
        let mut request = post_json("10.0.0.1", "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID));
        request
            .headers_mut()
            .append("x-forwarded-for", HeaderValue::from_bytes(value).unwrap());
        request
    };
    // Bytes that are no UTF-8, and text that is no address.
    for value in [&b"192.0.2.1, \xff\xfe"[..], b"192.0.2.2, unknown"] {
        let reply = service.send(reveal(value)).await;
        reply.assert_error(404, "not_found");
    }
    // Both were counted for the proxy, so the third is refused, whatever
    // name it carries to the left of the unreadable one.
    let reply = service.send(reveal(b"192.0.2.3, \xff")).await;
    reply.assert_error(429, "rate_limited");
    // A request with a readable client is that client's.
    let reply = service.send(reveal(b"192.0.2.3")).await;
    reply.assert_error(404, "not_found");
}

/// With `none` no client can be told from another: the per-client limits do
/// not apply, and only the global bounds do.
#[tokio::test]
async fn without_client_addresses_only_the_global_bounds_apply() {
    let service = instance(&[
        ("ST_LISTEN", "0.0.0.0:8080"),
        ("ST_TRUSTED_PROXIES", "none"),
        ("ST_REVEALS_PER_MIN", "1"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "10485760"),
        ("ST_MAX_INFLIGHT_BYTES", "20971520"),
    ]);
    for _ in 0..5 {
        let request = forwarded(
            post_json("10.0.0.1", "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID)),
            &["192.0.2.1"],
        );
        service.send(request).await.assert_error(404, "not_found");
    }
    // More than four transfers of the one peer, and more than the hourly bytes.
    let mut pending = Vec::new();
    for _ in 0..6 {
        pending.push(service.pending_upload("10.0.0.1", 64).await);
    }
    for upload in pending {
        assert_eq!(upload.finish().await, StatusCode::CREATED);
    }
    for _ in 0..3 {
        let reply = service
            .send(create_from("10.0.0.1", "", &blob(5_000_000)))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED);
    }
    // The in-flight budget is global and still holds.
    let first = service.pending_upload("10.0.0.1", 10_485_760).await;
    let reply = service.send(create_from("10.0.0.1", "", &blob(64))).await;
    reply.assert_error(503, "busy");
    first.abandon().await;
}

// ---------------------------------------------------------------------------
// The connections of one client, behind a trusted proxy
// ---------------------------------------------------------------------------
//
// One client may have an eighth of the connections that the listener serves
// at a time: 64 with the default settings, which are those of these tests.
// Where clients connect themselves, the accept loop counts them. A trusted
// proxy's connections are not counted there, because they carry the
// requests of many clients, so the application counts what arrives through
// them: one request is one connection, and it is counted for the client
// that the proxy names.

/// An instance behind one proxy.
const BEHIND_A_PROXY: [(&str, &str); 2] = [
    ("ST_LISTEN", "0.0.0.0:8080"),
    ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
];

const PROXY: &str = "10.0.0.1";

/// How many connections one client may have, with the default settings.
const CAP: usize = 64;

/// What a request that is held in progress declares as its length.
const HELD_BYTES: usize = 1000;

/// A request that stays in progress for as long as a test likes: an upload
/// that is refused as soon as its head is read, for a lifetime that no item
/// may have, and that is then read away while its body does not arrive. It
/// holds no transfer slot and no bytes in flight, and nothing but the cap
/// on its client's connections counts it.
///
/// The clock of the tests that hold requests is paused. It moves only when
/// nothing is left to do, which is never the case while a test goes on, so
/// no deadline ends a request that a test holds.
struct Held {
    feed: mpsc::UnboundedSender<Bytes>,
    response: JoinHandle<Response<Body>>,
}

impl Held {
    /// The body arrives after all, and the request is answered.
    async fn finish(self) {
        self.feed.send(Bytes::from(blob(HELD_BYTES))).unwrap();
        drop(self.feed);
        let status = self.response.await.unwrap().status();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// The client goes away, and its request is dropped where it stands.
    async fn abandon(self) {
        self.response.abort();
        let _ = self.response.await;
    }
}

/// `request` as a proxy passes it on that names `client`.
fn naming<B>(mut request: Request<B>, client: &'static str) -> Request<B> {
    let client = HeaderValue::from_static(client);
    request.headers_mut().insert("x-forwarded-for", client);
    request
}

/// A request without a body from `peer`.
fn bare(peer: &str, method: &str, uri: &str) -> Request<Body> {
    from(peer, method, uri).body(Body::empty()).unwrap()
}

impl Service {
    /// Starts a request from `peer` that stays in progress, and returns once
    /// the server waits for its body. `client` is whom the peer names in
    /// `X-Forwarded-For`, if it names anyone.
    async fn hold(&self, peer: &str, client: Option<&'static str>) -> Held {
        let (feed, body, asked) = pipe();
        let request = piped_create(peer, "?ttl=1", HELD_BYTES, body);
        let request = match client {
            Some(client) => naming(request, client),
            None => request,
        };
        let response = self.start(request);
        // A request that was turned away would never ask for its body.
        until(|| asked.polls() >= 1).await;
        Held { feed, response }
    }

    /// As many requests in progress as one client may have connections.
    async fn hold_all(&self, peer: &str, client: Option<&'static str>) -> Vec<Held> {
        let mut held = Vec::new();
        for _ in 0..CAP {
            held.push(self.hold(peer, client).await);
        }
        held
    }
}

/// How often a connection or a request was turned away for its client's
/// connections, in this process so far.
fn turned_away() -> u64 {
    let text = telemetry::metrics().render();
    let line = text
        .lines()
        .find(|line| line.starts_with("secrets_transfer_connections_rejected_total "))
        .unwrap();
    line.rsplit_once(' ').unwrap().1.parse().unwrap()
}

#[tokio::test(start_paused = true)]
async fn behind_a_proxy_one_client_has_64_requests_in_progress_and_no_more() {
    let service = instance(&BEHIND_A_PROXY);
    let client = "192.0.2.1";
    let mut held = service.hold_all(PROXY, Some(client)).await;
    let before = turned_away();

    // One more. It is an upload that would be stored: it is answered at
    // once all the same, and not a byte of its body is asked for.
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(blob(1000))).unwrap();
    drop(feed);
    let upload = naming(piped_create(PROXY, "", 1000, body), client);
    let reply = service.send(upload).await;
    reply.assert_error(503, "busy");
    assert_eq!(reply.header("retry-after"), Some("2"));
    assert_eq!((asked.polls(), asked.bytes()), (0, 0));
    // Whatever the client asks for, and however its address is written.
    for (method, uri) in [
        ("GET", "/"),
        ("HEAD", "/healthz"),
        ("GET", "/api/v1/config"),
        ("GET", "/no-such-page"),
    ] {
        let reply = service.send(naming(bare(PROXY, method, uri), client)).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(reply.header("retry-after"), Some("2"));
    }
    let reveal = post_json(PROXY, "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID));
    let reply = service.send(naming(reveal, "::ffff:192.0.2.1")).await;
    reply.assert_error(503, "busy");
    // What the client wrote to the left of its own address is not looked
    // at, and a second proxy to the right of it is passed over.
    for written in ["203.0.113.200, 192.0.2.1", "192.0.2.1, 10.0.0.3, 10.0.0.2"] {
        let reply = service.send(naming(bare(PROXY, "GET", "/"), written)).await;
        reply.assert_error(503, "busy");
    }
    // Each of them was counted. Other tests of this process may count at
    // the same time, so this is a lower bound.
    assert!(turned_away() >= before + 8);

    // Another client is served meanwhile, through the same proxy.
    let other = "192.0.2.2";
    let reply = service.send(naming(bare(PROXY, "GET", "/"), other)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let create = naming(create_from(PROXY, "", &blob(64)), other);
    assert_eq!(service.send(create).await.status, StatusCode::CREATED);
    let reply = service
        .send(naming(bare(PROXY, "GET", "/"), "192.0.2.1, 192.0.2.2"))
        .await;
    assert_eq!(reply.status, StatusCode::OK);

    // One of the 64 ends, and the client is served again: one request at a
    // time, each of which gives its place back when it is answered.
    held.pop().unwrap().finish().await;
    for _ in 0..3 {
        let reply = service.send(naming(bare(PROXY, "GET", "/"), client)).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let create = naming(create_from(PROXY, "", &blob(64)), client);
    assert_eq!(service.send(create).await.status, StatusCode::CREATED);
    // With 64 in progress again, the next is turned away again.
    held.push(service.hold(PROXY, Some(client)).await);
    let reply = service.send(naming(bare(PROXY, "GET", "/"), client)).await;
    reply.assert_error(503, "busy");

    for request in held {
        request.finish().await;
    }
}

/// A request that is dropped with its connection gives its place back like
/// one that is answered.
#[tokio::test(start_paused = true)]
async fn a_request_that_is_cancelled_gives_its_place_back() {
    let service = instance(&BEHIND_A_PROXY);
    let client = "192.0.2.1";
    let page = || naming(bare(PROXY, "GET", "/"), client);
    let mut held = service.hold_all(PROXY, Some(client)).await;
    service.send(page()).await.assert_error(503, "busy");

    // One client goes away in the middle of its request.
    held.pop().unwrap().abandon().await;
    assert_eq!(service.send(page()).await.status, StatusCode::OK);
    held.push(service.hold(PROXY, Some(client)).await);
    service.send(page()).await.assert_error(503, "busy");

    // All of them go, and all 64 places are there again.
    for request in held {
        request.abandon().await;
    }
    let held = service.hold_all(PROXY, Some(client)).await;
    service.send(page()).await.assert_error(503, "busy");
    for request in held {
        request.abandon().await;
    }
    assert_eq!(service.send(page()).await.status, StatusCode::OK);
}

/// A peer that is no proxy is a client itself. Its connections are counted
/// where they are accepted, so its requests are not counted here again,
/// however many there are.
#[tokio::test(start_paused = true)]
async fn a_request_whose_peer_is_no_proxy_takes_no_place_in_the_application() {
    let outsider = "198.51.100.1";
    for settings in [&BEHIND_A_PROXY[..], &[]] {
        let service = instance(settings);
        // More requests in progress than one client may have connections,
        // and one that claims to be someone else.
        let mut held = service.hold_all(outsider, None).await;
        for _ in 0..6 {
            held.push(service.hold(outsider, Some("192.0.2.1")).await);
        }
        assert_eq!(held.len(), CAP + 6);
        let reply = service.send(bare(outsider, "GET", "/")).await;
        assert_eq!(reply.status, StatusCode::OK);
        for request in held {
            request.finish().await;
        }
    }

    // None of them was counted for the address either. Through the proxy,
    // the same address still has all of its 64 places, and no more.
    let service = instance(&BEHIND_A_PROXY);
    let direct = service.hold_all(outsider, None).await;
    let proxied = service.hold_all(PROXY, Some("198.51.100.1")).await;
    let page = naming(bare(PROXY, "GET", "/"), "198.51.100.1");
    service.send(page).await.assert_error(503, "busy");
    assert_eq!(
        service.send(bare(outsider, "GET", "/")).await.status,
        StatusCode::OK
    );
    for request in direct.into_iter().chain(proxied) {
        request.finish().await;
    }
}

/// Where no client is named there is nobody to count a request for: a
/// proxy that sends no header at all, and every peer of an instance behind
/// a balancer that names nobody. A proxy whose header names only other
/// proxies has named an address all the same, the leftmost of them, and
/// its requests are counted for that address like any client's: its
/// requests in progress, and its reveals in a minute.
#[tokio::test(start_paused = true)]
async fn a_request_that_names_no_client_is_not_counted() {
    let mut settings = BEHIND_A_PROXY.to_vec();
    settings.push(("ST_REVEALS_PER_MIN", "2"));
    let service = instance(&settings);
    let reveal = |named: Option<&'static str>| {
        let request = post_json(PROXY, "/api/v1/secrets/reveal", &id_body(NO_SUCH_ID));
        match named {
            Some(named) => naming(request, named),
            None => request,
        }
    };
    // Without the header: one more request in progress than one client may
    // have, and the next is served. So are more reveals than one client may
    // send in a minute.
    let mut held = service.hold_all(PROXY, None).await;
    held.push(service.hold(PROXY, None).await);
    let reply = service.send(bare(PROXY, "GET", "/")).await;
    assert_eq!(reply.status, StatusCode::OK);
    for _ in 0..5 {
        let reply = service.send(reveal(None)).await;
        reply.assert_error(404, "not_found");
    }

    // With a header of trusted addresses: as many requests in progress as
    // one client may have, and the next is turned away, also with one more
    // proxy to the right. And two reveals a minute: the third is refused.
    for named in ["10.0.0.2", "10.0.0.3, 10.0.0.2"] {
        let leftmost = named.split(", ").next().unwrap();
        for _ in 0..2 {
            let reply = service.send(reveal(Some(named))).await;
            reply.assert_error(404, "not_found");
        }
        for written in [named, leftmost] {
            let reply = service.send(reveal(Some(written))).await;
            reply.assert_error(429, "rate_limited");
        }
        let counted = service.hold_all(PROXY, Some(named)).await;
        for written in [named, leftmost] {
            let reply = service.send(naming(bare(PROXY, "GET", "/"), written)).await;
            reply.assert_error(503, "busy");
        }
        // Another address of the list is another client, and the requests
        // without a header are still nobody's.
        let reply = service
            .send(naming(bare(PROXY, "GET", "/"), "10.0.0.9"))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{named}");
        let reply = service.send(bare(PROXY, "GET", "/")).await;
        assert_eq!(reply.status, StatusCode::OK, "{named}");
        let reply = service.send(reveal(None)).await;
        reply.assert_error(404, "not_found");
        for request in counted {
            request.finish().await;
        }
        let reply = service.send(naming(bare(PROXY, "GET", "/"), named)).await;
        assert_eq!(reply.status, StatusCode::OK, "{named}");
    }
    for request in held {
        request.finish().await;
    }

    let service = instance(&[
        ("ST_LISTEN", "0.0.0.0:8080"),
        ("ST_TRUSTED_PROXIES", "none"),
    ]);
    let mut held = service.hold_all(PROXY, Some("192.0.2.1")).await;
    held.push(service.hold(PROXY, Some("192.0.2.1")).await);
    held.push(service.hold(PROXY, None).await);
    let reply = service
        .send(naming(bare(PROXY, "GET", "/"), "192.0.2.1"))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    for request in held {
        request.finish().await;
    }
}

/// A header that a proxy sends and that cannot be read does not switch the
/// cap off. Its requests are counted for the proxy itself, as they are for
/// every other limit, whatever they claim to the left of what is unreadable.
#[tokio::test(start_paused = true)]
async fn an_unreadable_forwarded_entry_is_counted_for_the_proxy() {
    let service = instance(&BEHIND_A_PROXY);
    let mut held = Vec::new();
    for unreadable in ["192.0.2.1, unknown", "192.0.2.2, unknown", "unknown"] {
        for _ in 0..CAP / 4 {
            held.push(service.hold(PROXY, Some(unreadable)).await);
        }
    }
    for _ in held.len()..CAP {
        held.push(service.hold(PROXY, Some("192.0.2.3, 10.0.0.2:x")).await);
    }
    assert_eq!(held.len(), CAP);
    let reply = service
        .send(naming(bare(PROXY, "GET", "/"), "192.0.2.4, unknown"))
        .await;
    reply.assert_error(503, "busy");
    // A request whose client can be read is that client's.
    let reply = service
        .send(naming(bare(PROXY, "GET", "/"), "192.0.2.1"))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    for request in held {
        request.finish().await;
    }
}

// ---------------------------------------------------------------------------
// Deadlines
// ---------------------------------------------------------------------------

/// An upload whose body never ends is answered with `408` when the time for
/// its declared length is up, and gives back everything it held.
#[tokio::test(start_paused = true)]
async fn an_upload_that_never_finishes_times_out_and_is_refunded() {
    // One upload an hour, and room in flight for one.
    let service = instance(&[
        ("ST_UPLOAD_BYTES_PER_HOUR", "10485760"),
        ("ST_MAX_INFLIGHT_BYTES", "20971520"),
    ]);
    // With the default settings a request has 20 s, an upload 30 s more,
    // and its body the time it takes at 64 KiB/s: 16 s for 1 MiB.
    let (feed, body, asked) = pipe();
    feed.send(Bytes::from(blob(1000))).unwrap();
    let started = Instant::now();
    let reply = service
        .send(piped_create(CLIENT, "", 1_048_576, body))
        .await;
    reply.assert_error(408, "timeout");
    assert_eq!(started.elapsed(), Duration::from_secs(20 + 30 + 16));
    assert_eq!(asked.bytes(), 1000);
    drop(feed);

    // The largest upload there can be has 160 s for its 10 MiB.
    let (feed, body, _) = pipe();
    let started = Instant::now();
    let reply = service
        .send(piped_create(CLIENT, "", 10_485_760, body))
        .await;
    reply.assert_error(408, "timeout");
    assert_eq!(started.elapsed(), Duration::from_secs(20 + 30 + 160));
    drop(feed);

    // Neither of them was stored, so neither was charged, and neither still
    // holds a byte in flight: an upload of the whole hourly budget and of
    // the whole in-flight budget succeeds.
    let reply = service.create("", &blob(10_485_760)).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    service
        .create("", &blob(64))
        .await
        .assert_error(429, "rate_limited");
}

#[tokio::test(start_paused = true)]
async fn a_request_that_is_no_upload_has_the_request_deadline() {
    let service = instance(&[]);
    let id = service.created("?reads=1", &blob(64)).await;
    for path in ["/api/v1/secrets/reveal", "/api/v1/secrets/delete"] {
        let (feed, body, _) = pipe();
        feed.send(Bytes::from(id_body(&id))).unwrap();
        let request = from(CLIENT, "POST", path)
            .header("content-type", JSON)
            .body(body)
            .unwrap();
        let started = Instant::now();
        service.send(request).await.assert_error(408, "timeout");
        assert_eq!(started.elapsed(), Duration::from_secs(20));
        drop(feed);
    }
    // An upload that is refused is read away within the deadline that its
    // declared length gives it, and no longer.
    let (feed, body, _) = pipe();
    let started = Instant::now();
    let reply = service
        .send(piped_create(CLIENT, "?ttl=1", 1_048_576, body))
        .await;
    reply.assert_error(408, "timeout");
    assert_eq!(started.elapsed(), Duration::from_secs(20 + 30 + 16));
    drop(feed);
    // Nothing above touched the item.
    assert_eq!(service.reveal(&id).await.status, StatusCode::OK);
}

/// A request that is answered in time is not cut short by the clock: time
/// that passes afterwards belongs to nobody.
#[tokio::test(start_paused = true)]
async fn a_slow_upload_within_its_deadline_is_stored() {
    let service = instance(&[]);
    let (feed, body, asked) = pipe();
    let sent = blob(1_048_576);
    let response = service.start(piped_create(CLIENT, "", sent.len(), body));
    // A piece a second for half a minute: longer than a request that is no
    // upload may take, and less than half of what this one may.
    for piece in sent.chunks(sent.len() / 30 + 1) {
        feed.send(Bytes::copy_from_slice(piece)).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(asked.bytes(), sent.len());
    drop(feed);
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let created: Value = serde_json::from_slice(&body).unwrap();
    let reply = service.reveal(created["id"].as_str().unwrap()).await;
    assert!(reply.body == sent);
}

// ---------------------------------------------------------------------------
// On a socket
// ---------------------------------------------------------------------------
//
// What the tests above cannot see is how the application and hyper work
// together on a connection: a refused upload has to be read away so that the
// client gets its answer, a client that waits for `100 Continue` has to be
// answered without one, and a blob on its way out has to stay counted until
// it is written. The connections here are served by the accept loop that the
// service runs, with the limits that the service gives it.

/// Serves `service` on a loopback port that the system picks, as the binary
/// would: the accept loop of the listener that clients reach, with the
/// limits of the instance's settings.
async fn listen(service: &Service) -> SocketAddr {
    listen_with(service, Limits::from_config(&service.config)).await
}

/// The same with limits that a test has changed.
async fn listen_with(service: &Service, limits: Limits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = service.router.clone();
    let clients = ClientCap {
        proxies: service.config.trusted_proxies.clone(),
        connections: service.state.connections(),
        logging: service.config.client_logging(),
    };
    // Never asked to stop: the loop ends with the runtime of its test.
    let stop = std::future::pending();
    tokio::spawn(serve_with_client_cap(
        listener, app, None, clients, limits, stop,
    ));
    address
}

/// No exchange below takes a second. This only keeps a broken one from
/// hanging the test run.
const PATIENCE: Duration = Duration::from_secs(60);

/// What came back on a connection, up to its end.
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
}

/// Reads until the server closes the connection, which it does after every
/// response. An error means that the connection was cut instead.
async fn read_to_close(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut received = Vec::new();
    tokio::time::timeout(PATIENCE, stream.read_to_end(&mut received))
        .await
        .expect("the server answers")?;
    Ok(received)
}

/// Sends `request` whole and returns what came back.
async fn exchange(address: SocketAddr, request: &[u8]) -> Wire {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    Wire::parse(&read_to_close(&mut stream).await.unwrap())
}

/// A browser sends its upload without waiting to hear whether it is wanted.
/// The server refuses this one as soon as it has seen the query, and still
/// takes all sixteen megabytes off the connection: the client can finish
/// sending, and then reads the whole answer on a connection that is closed
/// in good order. (Without that it sees the connection reset, which is what
/// happens to the upload that is too large, by intent.)
#[tokio::test]
async fn on_a_socket_a_refused_upload_is_read_away_and_then_answered() {
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "16777216"),
        ("ST_MAX_INFLIGHT_BYTES", "33554432"),
    ]);
    let address = listen(&service).await;
    let content = blob(16 * 1024 * 1024);
    let head = format!(
        "POST /api/v1/secrets?ttl=1 HTTP/1.1\r\nHost: test\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        content.len()
    );
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    // More than any socket buffer holds: this returns only if the server
    // reads what it has already decided to refuse.
    tokio::time::timeout(PATIENCE, stream.write_all(&content))
        .await
        .expect("the server reads the body")
        .unwrap();
    let wire = Wire::parse(&read_to_close(&mut stream).await.unwrap());
    assert_eq!(wire.status, 400);
    assert_eq!(wire.body, br#"{"error":"bad_request"}"#);
    assert_eq!(wire.header("content-type"), Some(JSON));
    assert_eq!(wire.header("content-length"), Some("23"));
    assert_eq!(wire.header("connection"), Some("close"));

    // The same upload with a query that is in order is stored.
    let head = head.replace("?ttl=1 ", "?ttl=60 ");
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&content).await.unwrap();
    let wire = Wire::parse(&read_to_close(&mut stream).await.unwrap());
    assert_eq!(wire.status, 201);
    let created: Value = serde_json::from_slice(&wire.body).unwrap();
    let revealed = service.reveal(created["id"].as_str().unwrap()).await;
    assert!(revealed.body == content);
}

/// A client that sends `Expect: 100-continue` holds its body back until the
/// server asks for it. A refusal must reach it without that request, and an
/// upload that is admitted must be asked for.
#[tokio::test]
async fn on_a_socket_100_continue_is_sent_only_for_an_upload_that_is_admitted() {
    // One upload an hour.
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "65536"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
    ]);
    let address = listen(&service).await;
    let content = blob(1000);
    let head = |query: &str, content_type: &str| {
        format!(
            "POST /api/v1/secrets{query} HTTP/1.1\r\nHost: test\r\nContent-Type: {content_type}\r\n\
             Content-Length: 1000\r\nExpect: 100-continue\r\n\r\n"
        )
    };

    // Refused by the head alone, and refused by a step that would read the
    // body away if it had been sent: the answer comes at once, with no
    // `100 Continue` before it, and no body was ever sent.
    for (query, content_type, status, code) in [
        ("", "text/plain", 415, "unsupported_media_type"),
        ("?ttl=1", OCTET_STREAM, 400, "bad_request"),
        ("?reads=0", OCTET_STREAM, 400, "bad_request"),
    ] {
        let wire = exchange(address, head(query, content_type).as_bytes()).await;
        assert_eq!(wire.status, status, "{query}");
        assert_eq!(wire.body, format!(r#"{{"error":"{code}"}}"#).into_bytes());
    }

    // Admitted: the server asks for the body, and stores it when it comes.
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(head("?ttl=60", OCTET_STREAM).as_bytes())
        .await
        .unwrap();
    let mut interim = [0_u8; 25];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut interim))
        .await
        .expect("the server asks for the body")
        .unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    stream.write_all(&content).await.unwrap();
    let wire = Wire::parse(&read_to_close(&mut stream).await.unwrap());
    assert_eq!(wire.status, 201);

    // That was the hour's one upload. The next is refused by the rate limit
    // before its body is asked for.
    let wire = exchange(address, head("?ttl=60", OCTET_STREAM).as_bytes()).await;
    assert_eq!(wire.status, 429);
    assert_eq!(wire.body, br#"{"error":"rate_limited"}"#);
    assert!(wire.header("retry-after").is_some());
}

/// The length gate of a create rests on `Content-Length`. A chunked body
/// has none, also when the request carries one next to it: hyper removes a
/// length that the encoding overrides, and the create is refused unread.
#[tokio::test]
async fn on_a_socket_a_chunked_upload_has_no_length() {
    let service = instance(&[]);
    let address = listen(&service).await;
    let chunks = "1d\r\n\u{1}aaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n0\r\n\r\n";
    for length in [
        "",
        "Content-Length: 29\r\n",
        "Content-Length: 99999999999\r\n",
    ] {
        let request = format!(
            "POST /api/v1/secrets HTTP/1.1\r\nHost: test\r\nContent-Type: application/octet-stream\r\n\
             {length}Transfer-Encoding: chunked\r\n\r\n{chunks}"
        );
        let wire = exchange(address, request.as_bytes()).await;
        assert_eq!(wire.status, 411, "{length:?}");
        assert_eq!(wire.body, br#"{"error":"length_required"}"#);
    }
    // A reveal may come chunked: its body is capped, not measured.
    let id = service.created("?reads=1", &blob(64)).await;
    let body = id_body(&id);
    let request = format!(
        "POST /api/v1/secrets/reveal HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n\
         Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    let wire = exchange(address, request.as_bytes()).await;
    assert_eq!(wire.status, 200);
    assert!(wire.body == blob(64));
    assert_eq!(wire.header("x-reads-remaining"), Some("0"));
}

/// On a connection the HTTP library judges `Content-Length` before the
/// application sees the request. Lines that give the same number reach the
/// application as one line, and the upload is stored. In a request without
/// `Transfer-Encoding`, a value that is no plain number, lines that differ,
/// and the largest numbers never reach the application: the library answers
/// them itself, with a status and nothing else. A number over the size cap
/// that the library takes is the application's to refuse.
#[tokio::test]
async fn on_a_socket_the_http_library_judges_content_length_first() {
    let service = instance(&[]);
    let address = listen(&service).await;
    let items = || service.state.store().items_lost_at_shutdown().unwrap();
    let content = blob(64);
    // An upload of those 64 bytes under these `Content-Length` lines, sent
    // whole, as a client sends it.
    let upload = |lengths: &[&str]| {
        let mut request = String::from(
            "POST /api/v1/secrets HTTP/1.1\r\nHost: test\r\n\
             Content-Type: application/octet-stream\r\n",
        );
        for length in lengths {
            request.push_str("Content-Length: ");
            request.push_str(length);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        let mut request = request.into_bytes();
        request.extend_from_slice(&content);
        request
    };

    // Stored: lines that agree, also where they spell the number in two
    // ways, and a number with a blank behind it, which is no part of the
    // value on a connection.
    let stored: [&[&str]; 5] = [
        &["64", "64"],
        &["64", "64", "64"],
        &["64", "064"],
        &["64 "],
        &["64\t"],
    ];
    for lengths in stored {
        let wire = exchange(address, &upload(lengths)).await;
        assert_eq!(wire.status, 201, "{lengths:?}");
        let created: Value = serde_json::from_slice(&wire.body).unwrap();
        let revealed = service.reveal(created["id"].as_str().unwrap()).await;
        assert!(revealed.body == content, "{lengths:?}");
    }
    assert_eq!(items(), 0);

    // Answered by the library: a status, and nothing of the application.
    let answered_below: [(&[&str], u16); 9] = [
        (&["+64"], 400),
        (&["0x40"], 400),
        (&["64.0"], 400),
        (&["64, 64"], 400),
        (&["64 64"], 400),
        (&[""], 400),
        (&["64", "65"], 400),
        // One more than a number of 64 bits can be, and the largest that
        // one can be.
        (&["18446744073709551616"], 400),
        (&["18446744073709551615"], 431),
    ];
    for (lengths, status) in answered_below {
        let wire = exchange(address, &upload(lengths)).await;
        assert_eq!(
            (wire.status, &wire.body[..]),
            (status, &b""[..]),
            "{lengths:?}"
        );
        for of_the_application in ["x-request-id", "content-security-policy", "content-type"] {
            assert_eq!(wire.header(of_the_application), None, "{lengths:?}");
        }
    }

    // A number over the size cap that the library takes: the application
    // refuses it, in its own words.
    let wire = exchange(address, &upload(&["99999999999"])).await;
    assert_eq!(wire.status, 413);
    assert_eq!(wire.body, br#"{"error":"too_large"}"#);
    assert_eq!(wire.header("x-request-id").map(str::len), Some(16));
    // Nothing of what was refused is in the store.
    assert_eq!(items(), 0);
}

/// What a response looks like once hyper has written it: every one closes
/// its connection, `HEAD` announces the length and sends no body, and `204`
/// has neither.
#[tokio::test]
async fn on_a_socket_responses_are_framed_as_they_should_be() {
    let service = instance(&[]);
    let address = listen(&service).await;
    let page = web_file("index.html");

    let wire = exchange(address, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").await;
    assert_eq!(wire.status, 200);
    assert!(wire.body == page);
    assert_eq!(
        wire.header("content-length"),
        Some(&*page.len().to_string())
    );
    assert_eq!(wire.header("connection"), Some("close"));
    assert_eq!(wire.header("transfer-encoding"), None);
    for (name, value) in FIXED_HEADERS {
        assert_eq!(wire.header(name), Some(&*value.to_lowercase()), "{name}");
    }

    let wire = exchange(address, b"HEAD / HTTP/1.1\r\nHost: test\r\n\r\n").await;
    assert_eq!(wire.status, 200);
    assert_eq!(
        wire.header("content-length"),
        Some(&*page.len().to_string())
    );
    assert!(wire.body.is_empty());

    let body = id_body(NO_SUCH_ID);
    let request = format!(
        "POST /api/v1/secrets/delete HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let wire = exchange(address, request.as_bytes()).await;
    assert_eq!(wire.status, 204);
    assert_eq!(wire.header("content-length"), None);
    assert_eq!(wire.header("content-type"), None);
    assert!(wire.body.is_empty());
    assert_eq!(wire.header("connection"), Some("close"));
    assert_eq!(wire.header("x-request-id").map(str::len), Some(16));

    // A request target that is no path at all still gets the API's answer.
    let wire = exchange(address, b"OPTIONS * HTTP/1.1\r\nHost: test\r\n\r\n").await;
    assert_eq!(wire.status, 404);
    assert_eq!(wire.body, br#"{"error":"not_found"}"#);
}

/// Asks for the blob `id` over a socket, reads the first line of the answer
/// and then nothing more. The socket takes a few hundred kilobytes: of a
/// blob that is much larger, most is still with hyper.
async fn stalled_reveal(address: SocketAddr, id: &str) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    let mut stream = socket.connect(address).await.unwrap();
    let body = id_body(id);
    let request = format!(
        "POST /api/v1/secrets/reveal HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut status_line = [0_u8; 15];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut status_line))
        .await
        .expect("the server answers")
        .unwrap();
    assert_eq!(&status_line, b"HTTP/1.1 200 OK");
    stream
}

/// A blob on its way out stays counted until hyper has written it, because
/// hyper holds the buffer itself and never a copy of it (`writev(true)` in
/// the accept loop). A client that asks for a blob and then does not read
/// holds those bytes of the budget. It gives them back when it goes, and at
/// the latest when its connection has had the time that a connection may
/// take.
#[tokio::test]
async fn on_a_socket_a_blob_that_is_not_read_stays_counted_until_its_connection_ends() {
    const LARGEST: usize = 16 * 1024 * 1024;
    // Room in flight for one blob of the largest size in each direction, and
    // no limit on how often this test may ask.
    let service = instance(&[
        ("ST_MAX_SECRET_BYTES", "16777216"),
        ("ST_MAX_INFLIGHT_BYTES", "33554432"),
        ("ST_REVEALS_PER_MIN", "0"),
    ]);
    let large = service.created("?reads=unlimited", &blob(LARGEST)).await;
    let small = service.created("?reads=unlimited", &blob(64)).await;
    let released = async || {
        while service.reveal(&small).await.status != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };

    // The whole blob is still counted while its reader stays, so nothing
    // else can go out, however small it is. The handler of that reveal
    // returned long ago.
    let address = listen(&service).await;
    let stalled = stalled_reveal(address, &large).await;
    for _ in 0..3 {
        service.reveal(&small).await.assert_error(503, "busy");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The reader goes away. hyper drops the buffer with the connection, and
    // the bytes are back.
    drop(stalled);
    tokio::time::timeout(PATIENCE, released())
        .await
        .expect("the bytes of a blob come back when its reader is gone");

    // A reader that stays is cut when its connection has had its time, and
    // not before: until then nothing else goes out.
    let limits = Limits {
        connection_total: Duration::from_millis(300),
        ..Limits::from_config(&service.config)
    };
    let address = listen_with(&service, limits).await;
    let started = std::time::Instant::now();
    let mut stalled = stalled_reveal(address, &large).await;
    tokio::time::timeout(PATIENCE, released())
        .await
        .expect("the bytes of a blob come back when its connection is cut");
    assert!(started.elapsed() >= limits.connection_total);
    // What the reader then finds is a blob that breaks off.
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(PATIENCE, stalled.read_to_end(&mut rest))
        .await
        .expect("a connection that was cut has an end");
    assert!(rest.len() < LARGEST, "{}", rest.len());
}
