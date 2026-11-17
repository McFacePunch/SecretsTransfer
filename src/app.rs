//! The HTTP application: the state all requests share, the route table, the
//! layers around every handler, and the handlers that need no store.
//!
//! Everything a client can reach is one row of the table `ROUTES`. No route
//! has a path parameter, so a path that is logged or counted is one of a
//! fixed set and never text that a client chose.

use std::{
    any::Any,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{
            AtomicBool, AtomicU64, AtomicUsize,
            Ordering::{Relaxed, SeqCst},
        },
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, HttpBody as _},
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{Extensions, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
    routing::{MethodRouter, get, post},
};
use bytes::Bytes;
use tokio::{sync::Notify, time::Instant};
use tower_http::catch_panic::CatchPanicLayer;

use crate::{
    api::{self, ApiError},
    assets::{self, Asset},
    config::Config,
    limits::{self, Client, ClientCounters, CounterGuard, Inflight, RateLimits, Resolved},
    store::Store,
    telemetry::{self, ErrorCode, Outcome, RequestLog, Requester, Route},
    types::RequestId,
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// What all requests share: the settings, the store and the limits.
pub struct AppState {
    pub(crate) config: Config,
    pub(crate) store: Store,
    pub(crate) rate_limits: RateLimits,
    /// Blob transfers in progress, counted per client.
    ///
    /// What the cap on them is worth. A transfer that is begun and then
    /// stalled (a blob that is asked for and not read, an upload that is
    /// declared and not sent) holds its bytes of its pool of `inflight`
    /// until a deadline cuts it. One client cannot use up a pool that way
    /// where the pool holds at least five blobs of the largest size, and
    /// with the default settings it holds 6.4. A few clients together can.
    /// With the default settings two are enough: six such transfers of the
    /// largest size leave room for less than one more, and a reveal
    /// reserves room for one before the store has said how large the item
    /// is. So in the pool for reveals nobody else is handed anything then,
    /// and in the pool for uploads only what fits in the rest is still
    /// taken, for as long as the two keep it up.
    ///
    /// No cap on a client ends that: the budget is memory, and addresses
    /// are cheap. What an operator can do is make it take more clients, by
    /// letting a pool hold more blobs of the largest size
    /// (`ST_MAX_INFLIGHT_BYTES` against `ST_MAX_SECRET_BYTES`), or keep
    /// strangers from it with `ST_CREATE_ALLOW_CIDRS`: a client that may
    /// not create is never admitted as an upload, and has no large blob of
    /// its own to ask for. Two tests in `tests/api.rs` hold the numbers of
    /// this comment to the code.
    pub(crate) transfers: ClientCounters,
    pub(crate) inflight: Inflight,
    /// Connections in progress, counted per client. One client may have its
    /// share of the `ST_MAX_CONNECTIONS` that the listener of the
    /// application serves at a time: an eighth, which is 64 with the default
    /// settings, and never fewer than 8 where the listener has as many
    /// (`limits::connections_per_client`).
    ///
    /// Two places count with this one instance, so that the number is the
    /// same however a client's requests arrive. The accept loop counts the
    /// connections of every peer that is a client itself (`server.rs`). A
    /// trusted proxy is no client: its connections carry the requests of
    /// many, and are not counted there. What it carries is counted here,
    /// request by request, for the client that the proxy names: see
    /// [`AppState::proxied_slot`]. A connection carries one request, so
    /// both count the same thing.
    connections: Arc<ClientCounters>,
    /// The store operations of requests that are in progress.
    store_tasks: Arc<StoreTasks>,
    /// Set once shutdown has begun.
    draining: AtomicBool,
}

/// The store operations of requests that are in progress. Each runs in a
/// task of its own (`api::in_task`), which does not end with its request,
/// so the end of the process has to wait for them itself: a task that is
/// cut with the runtime never writes its line.
#[derive(Default)]
struct StoreTasks {
    running: AtomicUsize,
    /// Told whenever the last of them has ended.
    none_left: Notify,
    /// Set when the end of the process begins to wait for them. From then
    /// on none is begun, so what is waited for can only become less.
    refused: AtomicBool,
}

/// One store operation in progress: counted from when this is made until it
/// is dropped, however its task ends.
pub(crate) struct StoreTask(Arc<StoreTasks>);

impl Drop for StoreTask {
    fn drop(&mut self) {
        if self.0.running.fetch_sub(1, SeqCst) == 1 {
            self.0.none_left.notify_waiters();
        }
    }
}

impl AppState {
    /// The state of one instance: the limits are built from the settings
    /// here, and start out unused.
    pub fn new(config: Config, store: Store) -> Arc<Self> {
        Arc::new(Self {
            rate_limits: RateLimits::new(config.upload_bytes_per_hour, config.reveals_per_min),
            transfers: ClientCounters::transfers(),
            inflight: Inflight::new(
                config.inflight_upload_bytes(),
                config.inflight_reveal_bytes(),
                config.max_secret_bytes,
            ),
            connections: Arc::new(ClientCounters::connections(config.max_connections)),
            store_tasks: Arc::default(),
            draining: AtomicBool::new(false),
            config,
            store,
        })
    }

    /// The store, for the process to run its maintenance and to ask at
    /// shutdown what is lost with it.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Shutdown has begun: `GET /readyz` fails from now on, so a balancer
    /// stops sending requests while those in progress are finished.
    pub fn start_draining(&self) {
        self.draining.store(true, Relaxed);
    }

    /// Counts one more store operation in progress, for as long as what
    /// this returns is kept. `None` once the end of the process waits for
    /// those that are in progress: then no further one may begin.
    pub(crate) fn store_task(&self) -> Option<StoreTask> {
        // Counted first and asked second. Whoever waits for the count sets
        // the flag before it reads the count, so an operation that was not
        // refused is one that the wait has seen.
        self.store_tasks.running.fetch_add(1, SeqCst);
        let counted = StoreTask(Arc::clone(&self.store_tasks));
        let refused = self.store_tasks.refused.load(SeqCst);
        (!refused).then_some(counted)
    }

    /// From now on no store operation of a request is begun: the process is
    /// about to end. The listeners have closed by then, but a request that
    /// outlasted the time they gave it runs on until the runtime ends. A
    /// take that it began now would be cut a moment later with its command
    /// on its way: a read used up, and nobody handed the secret. Such a
    /// request is told that the store is not available, and nothing is sent
    /// for it.
    ///
    /// The same goes for an operation that was begun in time and that the
    /// store has not sent yet, because it waits for its turn there: the
    /// store is told to send nothing more, and such an operation ends as
    /// one that was not carried out.
    pub fn refuse_store_tasks(&self) {
        self.store_tasks.refused.store(true, SeqCst);
        self.store.send_nothing_more();
    }

    /// Returns once no store operation of a request is in progress. The end
    /// of the process waits here, for as long as it can afford to, when its
    /// listeners have closed and their requests are done or were given up.
    pub async fn store_tasks_done(&self) {
        loop {
            // Made before the count is read: from the moment it is made, it
            // is told of every task that ends as the last one, also of one
            // that ends between the reading and the wait.
            let none_left = self.store_tasks.none_left.notified();
            if self.store_tasks.running.load(SeqCst) == 0 {
                return;
            }
            none_left.await;
        }
    }

    /// The count of each client's connections, for the accept loop of the
    /// listener that serves this application: it has to count with the
    /// instance that the application counts with.
    pub fn connections(&self) -> Arc<ClientCounters> {
        Arc::clone(&self.connections)
    }

    /// The place among its client's connections that a request takes when
    /// it arrives through a trusted proxy, or `None` if the client has as
    /// many as one client may have.
    ///
    /// Without this, one client behind a proxy could occupy every
    /// connection of the listener. The proxy's connections are not capped
    /// when they are accepted, a proxy passes a slow request body on as it
    /// arrives, and an upload that is refused is read away for as long as
    /// its deadline allows, which is minutes. Such a request holds no
    /// transfer slot and no bytes in flight, so nothing else would end it.
    ///
    /// A request from a peer that is no proxy takes nothing here: its
    /// connection was counted when it was accepted, and a client is never
    /// counted twice. Nor does a request that a proxy passes on without an
    /// `X-Forwarded-For`, or any request under `ST_TRUSTED_PROXIES=none`:
    /// there is nobody to count it for. Where the proxy's header is there
    /// and names no client, because it cannot be read or names only trusted
    /// proxies, the request is counted for the address inside their list
    /// that every other limit of that request falls on
    /// (`limits::resolve_client`).
    fn proxied_slot(&self, peer: IpAddr, client: &Resolved) -> Option<CounterGuard> {
        let counted = match self.config.trusted_proxies.peer_client(peer) {
            // The peer is a client itself, and the accept loop has counted
            // its connection.
            Client::Known(_) => Client::Unknown,
            // The peer is a proxy, or a balancer that names nobody: the
            // request is counted for whom it was resolved to, if anyone.
            Client::Unknown => client.client,
        };
        self.connections.try_acquire(counted)
    }
}

/// What the outermost layer worked out about a request, for its handler.
#[derive(Clone)]
pub(crate) struct RequestContext {
    /// Whom the request comes from, as far as that can be known.
    pub(crate) client: Resolved,
    /// The request and its client as the lines of the log name them: the
    /// id that the answer carries in `X-Request-Id`, and the client of the
    /// `request` line. What the request does to a secret is logged with
    /// both.
    pub(crate) requester: Requester,
    body_bytes_read: Arc<AtomicU64>,
}

impl RequestContext {
    /// The context of a request. Every route is inside the layer that puts
    /// it there, so a request without one is a fault in the wiring and not
    /// in the request: a handler must not guess who is asking.
    pub(crate) fn of(extensions: &Extensions) -> Result<&Self, ApiError> {
        extensions
            .get::<Self>()
            .ok_or(ApiError::from(ErrorCode::Internal))
    }

    /// Counts body bytes that a handler has taken from the connection, for
    /// the access log.
    pub(crate) fn body_bytes_read(&self, bytes: u64) {
        self.body_bytes_read.fetch_add(bytes, Relaxed);
    }

    /// A handler calls this once, at the point where it first asks a
    /// per-client limit or the allow-list about this client. A client that
    /// a trusted proxy did not name is reported there and nowhere else, so
    /// that a balancer's health probes, which name nobody by design, do not
    /// bury the requests that matter.
    pub(crate) fn asked_about_client(&self) {
        if self.client.unresolved {
            telemetry::client_ip_unresolved();
        }
    }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// What answers a route.
#[derive(Clone, Copy)]
enum Target {
    /// One file of the front end.
    File(&'static Asset),
    Config,
    Healthz,
    Readyz,
    Create,
    Reveal,
    Delete,
}

/// Every route there is. The router is built from this table and the access
/// log takes a route's label from it, so the two cannot drift apart.
static ROUTES: &[(&str, Target)] = &[
    ("/", Target::File(&assets::INDEX)),
    ("/s", Target::File(&assets::REVEAL)),
    ("/generate", Target::File(&assets::GENERATE)),
    ("/about", Target::File(&assets::ABOUT)),
    ("/robots.txt", Target::File(&assets::ROBOTS)),
    ("/favicon.ico", Target::File(&assets::FAVICON)),
    ("/assets/app.css", Target::File(&assets::APP_CSS)),
    ("/assets/crypto.mjs", Target::File(&assets::CRYPTO_MJS)),
    ("/assets/api.mjs", Target::File(&assets::API_MJS)),
    ("/assets/ui.mjs", Target::File(&assets::UI_MJS)),
    ("/assets/create.mjs", Target::File(&assets::CREATE_MJS)),
    ("/assets/reveal.mjs", Target::File(&assets::REVEAL_MJS)),
    ("/assets/generate.mjs", Target::File(&assets::GENERATE_MJS)),
    (
        "/assets/favicon-32x32.png",
        Target::File(&assets::FAVICON_32),
    ),
    (
        "/assets/apple-touch-icon.png",
        Target::File(&assets::APPLE_TOUCH_ICON),
    ),
    ("/api/v1/config", Target::Config),
    ("/healthz", Target::Healthz),
    ("/readyz", Target::Readyz),
    ("/api/v1/secrets", Target::Create),
    ("/api/v1/secrets/reveal", Target::Reveal),
    ("/api/v1/secrets/delete", Target::Delete),
];

impl Target {
    /// The route's name in the access log and in the metrics.
    const fn label(self) -> Route {
        match self {
            Target::File(_) => Route::Static,
            Target::Config => Route::Config,
            Target::Healthz => Route::Healthz,
            Target::Readyz => Route::Readyz,
            Target::Create => Route::Create,
            Target::Reveal => Route::Reveal,
            Target::Delete => Route::Delete,
        }
    }

    /// The route's handler under the methods it answers. What is read
    /// answers GET and, without the body, HEAD; what changes something
    /// answers POST.
    fn methods(self) -> MethodRouter<Arc<AppState>> {
        match self {
            Target::File(file) => get(move || async move { serve(StatusCode::OK, file) }),
            Target::Config => get(api::config),
            Target::Healthz => get(healthz),
            Target::Readyz => get(readyz),
            Target::Create => post(api::create),
            Target::Reveal => post(api::reveal),
            Target::Delete => post(api::delete),
        }
    }
}

/// The paths of the pages, in the order of the table: what a link to this
/// service can name. The listener that redirects to HTTPS redirects these
/// and nothing else.
pub(crate) fn pages() -> impl Iterator<Item = &'static str> {
    ROUTES.iter().filter_map(|(path, target)| match target {
        Target::File(file) if file.path.ends_with(".html") => Some(*path),
        _ => None,
    })
}

/// The label of the route that the router matched. Anything that is not a
/// row of the table is `unmatched`, whatever its path says.
fn label(request: &Request) -> Route {
    request
        .extensions()
        .get::<MatchedPath>()
        .and_then(|matched| ROUTES.iter().find(|(path, _)| *path == matched.as_str()))
        .map_or(Route::Unmatched, |(_, target)| target.label())
}

/// The application: every route, inside every layer.
pub fn router(state: Arc<AppState>) -> Router {
    let routes = ROUTES.iter().fold(Router::new(), |router, (path, target)| {
        router.route(path, target.methods())
    });
    layered(routes, state)
}

/// Puts the fallbacks and the layers around `routes`. A tuple of layers
/// runs outermost first, and the fallbacks are set before the layers are
/// applied so that their responses pass through all of them like any other.
fn layered(routes: Router<Arc<AppState>>, state: Arc<AppState>) -> Router {
    routes
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(unmatched)
        .layer((
            middleware::from_fn_with_state(Arc::clone(&state), context),
            // The stock handler of this layer logs the panic message. This
            // one never looks at it.
            CatchPanicLayer::custom(panicked),
            middleware::from_fn_with_state(Arc::clone(&state), deadline),
            middleware::from_fn(cross_site_gate),
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Layers
// ---------------------------------------------------------------------------

/// The headers of every response, whatever it is: a page, a blob or an
/// error. A header of the same name that a handler set is replaced.
///
/// The policy allows the pages their own scripts, styles, images and API
/// calls and nothing else: no inline code, no other origin, no framing, and
/// no way to turn text into script (`trusted-types 'none'`).
static FIXED_HEADERS: [(HeaderName, HeaderValue); 9] = [
    (
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
             require-trusted-types-for 'script'; trusted-types 'none'",
        ),
    ),
    (
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    ),
    (
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    ),
    (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    ),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    ),
    (
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    ),
    (
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    ),
    // `no-transform`: a proxy may not rewrite the pages, so the bytes that
    // arrive are the bytes of the repository.
    (
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-transform"),
    ),
];

/// Two years. Sent only when [`Config::hsts`] says so.
static STRICT_TRANSPORT_SECURITY: HeaderValue = HeaderValue::from_static("max-age=63072000");

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// What is logged as the client of a request that arrived without a peer
/// address. The accept loop attaches one to every connection, so this is
/// only ever seen if that wiring is broken.
const NO_PEER: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// The access-log line of one request. It is written when this is dropped,
/// and it says `cancelled` unless a response was recorded first. A request
/// whose future is dropped half-way, because the client went away or the
/// connection ran out of time, is therefore logged like any other.
struct AccessLine {
    line: RequestLog,
    started: Instant,
    body_bytes_read: Arc<AtomicU64>,
}

impl Drop for AccessLine {
    fn drop(&mut self) {
        self.line.duration = self.started.elapsed();
        self.line.bytes_in = self.body_bytes_read.load(Relaxed);
        telemetry::request(&self.line);
    }
}

/// The outermost layer: works out who is asking, and puts the fixed headers
/// and the request id on whatever comes back.
async fn context(State(state): State<Arc<AppState>>, mut request: Request, next: Next) -> Response {
    let request_id = RequestId::generate();
    let body_bytes_read = Arc::new(AtomicU64::new(0));
    // The peer of the connection, and the client that the request is from.
    let asking = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| {
            // Every `X-Forwarded-For` line goes to the resolver as the bytes
            // that arrived, in the order they arrived. Leaving one out, or
            // reading them as text first, would change which entry is the
            // last one, and that is the one a proxy vouches for.
            let forwarded_for = request.headers().get_all("x-forwarded-for");
            let client = limits::resolve_client(
                peer.ip(),
                forwarded_for.iter().map(HeaderValue::as_bytes),
                &state.config.trusted_proxies,
            );
            (peer.ip(), client)
        });
    // The body of a response to HEAD is cut off further out.
    let head = request.method() == Method::HEAD;
    // One value for every line that names this request: its own, and those
    // of what it does to a secret.
    let requester = Requester {
        request_id,
        client: state
            .config
            .loggable_client(asking.map_or(NO_PEER, |(_, client)| client.address)),
    };
    let mut access = AccessLine {
        line: RequestLog {
            request_id: requester.request_id,
            method: telemetry::Method::from(request.method()),
            route: label(&request),
            outcome: Outcome::Cancelled,
            duration: Duration::ZERO,
            bytes_in: 0,
            bytes_out: 0,
            client: requester.client,
        },
        started: Instant::now(),
        body_bytes_read: Arc::clone(&body_bytes_read),
    };

    let mut response = match asking {
        Some((peer, client)) => match state.proxied_slot(peer, &client) {
            // The slot is held for as long as the request is in progress:
            // until its handler has answered, or until this future is
            // dropped with the connection.
            Some(_slot) => {
                request.extensions_mut().insert(RequestContext {
                    client,
                    requester,
                    body_bytes_read,
                });
                next.run(request).await
            }
            // The client has as many requests in progress as it may have
            // connections. It is answered at once, and its request is
            // dropped as it came: reading the body away first, as a refused
            // upload is read away elsewhere, would keep this request in
            // progress for as long as its client cared to send, and that is
            // what the cap is there to end.
            None => {
                telemetry::metrics().connection_rejected();
                ApiError::from(ErrorCode::Busy).into_response()
            }
        },
        None => ApiError::from(ErrorCode::Internal).into_response(),
    };

    let headers = response.headers_mut();
    for (name, value) in &FIXED_HEADERS {
        headers.insert(name, value.clone());
    }
    if state.config.hsts() {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            STRICT_TRANSPORT_SECURITY.clone(),
        );
    }
    // Sixteen hex characters are always a valid header value.
    if let Ok(value) = HeaderValue::try_from(request_id.to_string()) {
        headers.insert(&X_REQUEST_ID, value);
    }

    access.line.outcome = Outcome::Response {
        status: response.status().as_u16(),
        error: response.extensions().get::<ErrorCode>().copied(),
    };
    // Every body this application makes is one buffer of known length.
    access.line.bytes_out = if head {
        0
    } else {
        response.body().size_hint().lower()
    };
    response
}

/// A panic below this layer becomes a `500` like any other. The payload is
/// dropped unread: it can quote whatever the panicking code was holding.
fn panicked(_payload: Box<dyn Any + Send + 'static>) -> Response {
    ApiError::from(ErrorCode::Internal).into_response()
}

/// Gives every request a deadline. An upload gets the time its declared
/// length needs at the slowest speed that is still served.
async fn deadline(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let limit = match label(&request) {
        // Without a usable length the create is refused at once, and the
        // deadline of an empty upload is plenty for that.
        Route::Create => {
            let declared = api::declared_length(request.headers()).unwrap_or(0);
            state.config.upload_deadline(declared)
        }
        _ => state.config.request_deadline(),
    };
    match tokio::time::timeout(limit, next.run(request)).await {
        Ok(response) => response,
        Err(_) => ApiError::from(ErrorCode::Timeout).into_response(),
    }
}

/// Refuses requests that a browser sent on behalf of another site.
///
/// Browsers say where a request comes from in `Sec-Fetch-Site`. Anything
/// that changes state must come from this origin's own pages (`same-origin`)
/// or from the user directly (`none`). A client that is not a browser sends
/// no such header and is not held back: the header protects a browser's
/// user, and such a client has none. Reading is never refused, because a
/// link to this site has to work from anywhere.
///
/// That header says nothing where a browser reaches this service over plain
/// HTTP: the quick start on loopback, or an application port that can be
/// reached beside its proxy. A page of another site can make its own name
/// resolve to such an instance once the page is loaded (DNS rebinding). Its
/// requests are then same-origin for the browser, which marks them
/// `same-origin`, or does not mark them at all. Nothing here reads `Host`
/// to tell, by design: links are built in the browser, and a balancer in
/// front adds no header. But a browser also names, in `Origin`, the page
/// that a request which changes state comes from, and such a page still has
/// the name it was loaded under. So every `Origin` line has to pass
/// [`may_change_state`] as well. A request without the header passes: a
/// client that is no browser sends none.
///
/// The pages of this service pass wherever they work. Over plain HTTP a
/// browser lets a page encrypt at a loopback address and under `localhost`
/// only, and both pass. And what they send is their real origin: they ask
/// through `fetch` in its default mode (`web/assets/api.mjs` sets none),
/// in which a browser names the origin of the page whatever its referrer
/// policy is.
///
/// What stays open to a page that has rebound its name is reading: `GET`,
/// and with it the configuration, which is public.
async fn cross_site_gate(request: Request, next: Next) -> Response {
    let reads = matches!(*request.method(), Method::GET | Method::HEAD);
    let headers = request.headers();
    let own_pages = headers
        .get_all("sec-fetch-site")
        .iter()
        .all(|site| site == "same-origin" || site == "none");
    let own_name = headers
        .get_all(header::ORIGIN)
        .iter()
        .all(|origin| may_change_state(origin.as_bytes()));
    if reads || (own_pages && own_name) {
        next.run(request).await
    } else {
        ApiError::from(ErrorCode::Forbidden).into_response()
    }
}

/// Whether a request with this `Origin` may change state.
///
/// Refused is an origin over plain HTTP whose host is a DNS name: such a
/// name is what a page of another site can make point here. An origin over
/// HTTPS cannot be rebound past the certificate. A host that is an IP
/// address has no name to rebind, and `localhost` and the names under it
/// are the browser's own machine. Anything else that does not begin with
/// `http://` is no page of this kind.
///
/// `null` is refused too, because a page can have its browser send that in
/// the place of its origin. By the Fetch standard a request in a mode other
/// than `cors` with the referrer policy `no-referrer` carries `Origin: null`
/// also when it stays on the page's own origin, and Firefox sends it so. A
/// rule that let it pass would hold nobody.
fn may_change_state(origin: &[u8]) -> bool {
    const PLAIN_HTTP: &[u8] = b"http://";
    // The HTTP library hands a value over without the blanks around it.
    // This rule does not rest on that: a value that it did not know for
    // what it is would pass.
    let origin = origin.trim_ascii();
    if origin == b"null" {
        return false;
    }
    let Some((scheme, authority)) = origin.split_at_checked(PLAIN_HTTP.len()) else {
        return true;
    };
    if !scheme.eq_ignore_ascii_case(PLAIN_HTTP) {
        return true;
    }
    std::str::from_utf8(authority)
        .is_ok_and(|authority| is_address(authority) || is_under_localhost(authority))
}

/// Whether `authority`, the `host` or `host:port` of an origin, gives the
/// host as an address: IPv4 in dotted form, or IPv6 in brackets.
fn is_address(authority: &str) -> bool {
    let in_brackets = authority
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    authority.parse::<Ipv4Addr>().is_ok()
        || authority.parse::<SocketAddr>().is_ok()
        || in_brackets.is_some_and(|address| address.parse::<Ipv6Addr>().is_ok())
}

/// Whether `authority` gives the host as `localhost` or as a name under it,
/// in any mix of upper and lower case, with or without the one dot that may
/// end a name.
fn is_under_localhost(authority: &str) -> bool {
    let (name, port) = match authority.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (authority, None),
    };
    // What follows the name is a port, and a port is a number in digits:
    // the parser of the number alone would also take a sign.
    let nothing_else_follows = port.is_none_or(|port| {
        port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
    });
    // A name is letters, digits, hyphens, underscores and dots. What has
    // anything else in it (a slash, a question mark, an at sign, a blank)
    // gives no host by its last label, whatever that label is.
    let nothing_else_within = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    let name = name.strip_suffix('.').unwrap_or(name);
    let last_label = name.rsplit('.').next().unwrap_or(name);
    nothing_else_follows && nothing_else_within && last_label.eq_ignore_ascii_case("localhost")
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// A response whose body is one buffer.
pub(crate) fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

/// An embedded file, byte for byte.
fn serve(status: StatusCode, file: &'static Asset) -> Response {
    respond(status, file.content_type, Bytes::from_static(file.bytes))
}

fn ok() -> Response {
    respond(
        StatusCode::OK,
        "text/plain; charset=utf-8",
        Bytes::from_static(b"ok\n"),
    )
}

/// Liveness: the process is serving.
async fn healthz() -> Response {
    ok()
}

/// Readiness: this instance should be sent requests. It reads two flags and
/// never calls the store, so a probe costs nothing and cannot hang.
async fn readyz(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    if state.store.is_up() && !state.draining.load(Relaxed) {
        Ok(ok())
    } else {
        Err(ErrorCode::Unavailable.into())
    }
}

/// A route exists, but not for this method. The router adds the `Allow`
/// header that names the methods the route does answer.
async fn method_not_allowed() -> ApiError {
    ErrorCode::MethodNotAllowed.into()
}

/// No route matched. Someone who followed a link in a browser gets the 404
/// page; everything else is a client of the API and gets the API's error.
async fn unmatched(method: Method, uri: Uri) -> Response {
    let page = matches!(method, Method::GET | Method::HEAD) && !uri.path().starts_with("/api/");
    if page {
        let mut response = serve(StatusCode::NOT_FOUND, &assets::NOT_FOUND);
        response.extensions_mut().insert(ErrorCode::NotFound);
        response
    } else {
        ApiError::from(ErrorCode::NotFound).into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        convert::Infallible,
        future::Future,
        io,
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll},
    };

    use axum::{body::HttpBody, http::HeaderMap};
    use http_body_util::BodyExt as _;
    use hyper::body::Frame;
    use serde_json::Value;
    use tower::ServiceExt as _;
    use tracing::subscriber::DefaultGuard;

    use super::*;
    use crate::{
        store::{Failure, MemoryStore, StoreError},
        telemetry::StoreErrorKind,
    };

    /// Never passed to anything but a panic: it must not come back out.
    const PANIC_CANARY: &str = "CANARY-panic-payload";

    const PEER: &str = "203.0.113.7";

    /// Far longer than any deadline of the service.
    const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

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
        /// Collects every line that is logged on this thread, from any
        /// target and at any level, for as long as the guard is kept. The
        /// tests run on a runtime of one thread, so that is every line that
        /// a request and the tasks it starts write.
        fn capture() -> (Self, DefaultGuard) {
            let log = Self::default();
            let writer = log.clone();
            let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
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

        /// The access-log line of the one request that was logged.
        fn request(&self) -> Value {
            let mut lines = self.events("request");
            assert_eq!(lines.len(), 1, "{lines:?}");
            lines.remove(0)
        }
    }

    /// Settings as the environment gives them: names and values.
    type Settings<'a> = &'a [(&'a str, &'a str)];

    fn state_with(settings: Settings, store: Option<Store>) -> Arc<AppState> {
        let config = Config::load(None, settings.iter().copied()).unwrap();
        let store =
            store.unwrap_or_else(|| Store::Memory(MemoryStore::new(config.memory_max_bytes)));
        AppState::new(config, store)
    }

    fn app(settings: Settings) -> Router {
        router(state_with(settings, None))
    }

    /// A request as the accept loop hands it over: with the peer's address.
    fn from(peer: &str, method: &str, uri: &str) -> axum::http::request::Builder {
        let peer = SocketAddr::new(peer.parse().unwrap(), 40_000);
        Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(peer))
    }

    fn empty(method: &str, uri: &str) -> Request {
        from(PEER, method, uri).body(Body::empty()).unwrap()
    }

    fn reveal_of(peer: &str, id: &str) -> Request {
        from(peer, "POST", "/api/v1/secrets/reveal")
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"id":"{id}"}}"#)))
            .unwrap()
    }

    const NO_SUCH_ID: &str = "00112233445566778899aabbccddeeff";

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn text(&self) -> &str {
            std::str::from_utf8(&self.body).unwrap()
        }

        fn header(&self, name: &str) -> &str {
            self.headers[name].to_str().unwrap()
        }

        /// The response passed the outermost layer: it has every fixed
        /// header and a request id.
        #[track_caller]
        fn assert_layered(&self) {
            for (name, value) in &FIXED_HEADERS {
                assert_eq!(self.headers.get(name), Some(value), "{name}");
            }
            assert_eq!(self.header("x-request-id").len(), 16);
        }

        #[track_caller]
        fn assert_error(&self, status: u16, code: &str) {
            assert_eq!(self.status.as_u16(), status);
            assert_eq!(self.text(), format!(r#"{{"error":"{code}"}}"#));
            assert_eq!(self.header("content-type"), "application/json");
            self.assert_layered();
        }
    }

    async fn send<B>(router: &Router, request: Request<B>) -> Reply
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        B::Error: Into<axum::BoxError>,
    {
        // On the paused clock of the tests whose request never ends, this is
        // what ends the wait if the service's own deadline does not.
        let response = tokio::time::timeout(A_DAY, router.clone().oneshot(request))
            .await
            .expect("the service answers")
            .unwrap();
        let (head, body) = response.into_parts();
        Reply {
            status: head.status,
            headers: head.headers,
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        }
    }

    /// Polls `future` once and drops it, the way a request's future is
    /// dropped when its connection goes away.
    async fn poll_once_and_drop(future: impl Future) {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            let _ = future.as_mut().poll(cx);
            Poll::Ready(())
        })
        .await;
    }

    /// A request body that hands out one piece and then never ends.
    struct Stalled(Option<Bytes>);

    impl HttpBody for Stalled {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            match self.0.take() {
                Some(piece) => Poll::Ready(Some(Ok(Frame::data(piece)))),
                None => Poll::Pending,
            }
        }
    }

    // ----- the route table -----

    #[tokio::test]
    async fn every_row_of_the_table_answers_and_is_labelled_as_itself() {
        let router = app(&[]);
        let mut paths = BTreeSet::new();
        for (path, target) in ROUTES {
            assert!(paths.insert(*path), "{path} is listed twice");
            let (own, other) = match target {
                Target::File(_) | Target::Config | Target::Healthz | Target::Readyz => {
                    ("GET", "POST")
                }
                Target::Create | Target::Reveal | Target::Delete => ("POST", "GET"),
            };
            // Under its own method the route's handler answers, and not one
            // of the fallbacks. What is read answers 200; a POST without a
            // content type is refused by its handler with 415.
            let reply = send(&router, empty(own, path)).await;
            let expected = if own == "GET" { 200 } else { 415 };
            assert_eq!(reply.status.as_u16(), expected, "{own} {path}");

            // Under another method it is refused, and the line that is
            // logged names the route: the files as `static`, and every
            // other route by its own path.
            let (log, _guard) = Log::capture();
            let reply = send(&router, empty(other, path)).await;
            reply.assert_error(405, "method_not_allowed");
            let label = match target {
                Target::File(_) => "static",
                _ => *path,
            };
            let line = log.request();
            assert_eq!(line["route"], label, "{path}");
            assert_eq!(line["status"], 405);
            assert_eq!(line["error"], "method_not_allowed");
        }
        assert_eq!(ROUTES.len(), 21);
    }

    #[test]
    fn every_file_but_the_404_page_has_exactly_one_route() {
        let mut routed = Vec::new();
        for (path, target) in ROUTES {
            let Target::File(file) = target else {
                continue;
            };
            routed.push(file.path);
            // A page has an address of its own. Everything else is served
            // under the path it has in `web/`, where the pages expect it.
            if !file.path.ends_with(".html") {
                assert_eq!(*path, format!("/{}", file.path));
            }
        }
        let mut embedded: Vec<&str> = assets::ALL
            .iter()
            .map(|file| file.path)
            .filter(|path| *path != assets::NOT_FOUND.path)
            .collect();
        routed.sort_unstable();
        embedded.sort_unstable();
        assert_eq!(routed, embedded);
        assert_eq!(routed.len(), 15);

        let pages: Vec<(&str, &str)> = ROUTES
            .iter()
            .filter_map(|(path, target)| match target {
                Target::File(file) if file.path.ends_with(".html") => Some((*path, file.path)),
                _ => None,
            })
            .collect();
        assert_eq!(
            pages,
            [
                ("/", "index.html"),
                ("/s", "s.html"),
                ("/generate", "generate.html"),
                ("/about", "about.html"),
            ]
        );
    }

    /// A request that matches no row is `unmatched`, and its path, which
    /// the client chose, is nowhere in the log.
    #[tokio::test]
    async fn what_matches_no_row_is_logged_as_unmatched() {
        let router = app(&[]);
        for (method, uri, status) in [
            ("GET", "/CANARY-path?CANARY-query", 404),
            ("POST", "/api/v1/CANARY-path", 404),
            ("GET", "/s/", 404),
            ("CANARY-METHOD", "/api/v1/secrets/CANARY-path", 404),
        ] {
            let (log, _guard) = Log::capture();
            let reply = send(&router, empty(method, uri)).await;
            assert_eq!(reply.status.as_u16(), status);
            reply.assert_layered();
            let line = log.request();
            assert_eq!(line["route"], "unmatched");
            assert_eq!(line["status"], status);
            // The page and the API's error are one kind of miss in the log.
            assert_eq!(line["error"], "not_found");
            assert!(!log.text().contains("CANARY"), "{}", log.text());
        }
    }

    // ----- readiness -----

    #[tokio::test]
    async fn readiness_fails_when_the_store_is_down_or_the_process_is_draining() {
        let down = StoreError::Unavailable(StoreErrorKind::Connection);
        let store = Store::failing(Failure::Error(down));
        let without_store = router(state_with(&[], Some(store)));
        let reply = send(&without_store, empty("GET", "/readyz")).await;
        reply.assert_error(503, "unavailable");
        assert_eq!(reply.header("retry-after"), "5");
        // The process itself is alive all the same, and serves its pages.
        let reply = send(&without_store, empty("GET", "/healthz")).await;
        assert_eq!(reply.status, 200);
        assert_eq!(send(&without_store, empty("GET", "/")).await.status, 200);

        let state = state_with(&[], None);
        let draining = router(Arc::clone(&state));
        let reply = send(&draining, empty("GET", "/readyz")).await;
        assert_eq!((reply.status.as_u16(), reply.text()), (200, "ok\n"));
        state.start_draining();
        let reply = send(&draining, empty("GET", "/readyz")).await;
        reply.assert_error(503, "unavailable");
        let reply = send(&draining, empty("HEAD", "/readyz")).await;
        assert_eq!(reply.status.as_u16(), 503);
        let reply = send(&draining, empty("GET", "/healthz")).await;
        assert_eq!(reply.status, 200);
    }

    /// Readiness reads flags. A store that never answers cannot hold it up.
    #[tokio::test(start_paused = true)]
    async fn readiness_never_calls_the_store() {
        for failure in [Failure::Hang, Failure::Panic] {
            let app = router(state_with(&[], Some(Store::failing(failure))));
            let started = Instant::now();
            let reply = send(&app, empty("GET", "/readyz")).await;
            reply.assert_error(503, "unavailable");
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }

    // ----- the layers -----

    #[tokio::test]
    async fn a_panic_in_a_handler_is_a_500_with_every_header_and_a_log_line() {
        async fn panics() {
            panic!("{PANIC_CANARY}");
        }
        let routes = Router::new()
            .route("/panics", get(panics))
            .route("/api/v1/secrets", post(panics));
        let router = layered(routes, state_with(&[("ST_TRUSTED_PROXIES", "none")], None));

        for (method, uri, route) in [
            // A route that the table does not have is not named in the log.
            ("GET", "/panics", "unmatched"),
            ("POST", "/api/v1/secrets", "/api/v1/secrets"),
        ] {
            let (log, _guard) = Log::capture();
            let reply = send(&router, empty(method, uri)).await;
            reply.assert_error(500, "internal");
            // With every header: this one is sent because a proxy is declared.
            assert_eq!(
                reply.header("strict-transport-security"),
                "max-age=63072000"
            );
            let line = log.request();
            assert_eq!(line["status"], 500);
            assert_eq!(line["error"], "internal");
            assert_eq!(line["route"], route);
            assert_eq!(line["request_id"], reply.header("x-request-id"));
            // What the panic said is in no response and in no line.
            assert!(!reply.text().contains("CANARY"));
            assert!(!log.text().contains("CANARY"), "{}", log.text());
        }
        // The next request is served as if nothing had happened.
        let reply = send(&router, empty("GET", "/no-such-page")).await;
        assert_eq!(reply.status, 404);
    }

    // ----- the connections of a client behind a proxy -----

    /// An instance behind one proxy.
    const BEHIND_A_PROXY: Settings<'static> = &[
        ("ST_LISTEN", "0.0.0.0:8080"),
        ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
    ];

    const PROXY: &str = "10.0.0.1";

    /// A request as a proxy passes it on that names `client`.
    fn through_proxy(method: &str, uri: &str, client: &'static str) -> Request {
        from(PROXY, method, uri)
            .header("x-forwarded-for", client)
            .body(Body::empty())
            .unwrap()
    }

    /// A request that is turned away because its client has as many
    /// requests in progress as it may have connections is logged like any
    /// other: it was a request, and its client is named.
    ///
    /// How many that is follows the places of the application's listener,
    /// as it does for a client that connects itself: an eighth of
    /// `ST_MAX_CONNECTIONS`, which is 64 with the default settings and 9
    /// of 72, and never fewer than 8, which it is of 16.
    #[tokio::test(start_paused = true)]
    async fn a_request_beyond_its_clients_connections_is_answered_at_once_and_logged() {
        for (places, cap) in [("512", 64), ("72", 9), ("16", 8)] {
            let mut settings = BEHIND_A_PROXY.to_vec();
            settings.push(("ST_MAX_CONNECTIONS", places));
            let router = app(&settings);
            let client = "192.0.2.44";
            // As many requests in progress as one client may have
            // connections: uploads that are refused for their lifetime and
            // then read away, while their bodies do not arrive. Each is
            // polled once, which takes it as far as the wait for its body,
            // and is then kept.
            let mut held = Vec::new();
            for _ in 0..cap {
                let request = from(PROXY, "POST", "/api/v1/secrets?ttl=1")
                    .header("x-forwarded-for", client)
                    .header("content-type", "application/octet-stream")
                    .header("content-length", 100)
                    .body(Stalled(Some(Bytes::from_static(&[1; 10]))))
                    .unwrap();
                let mut pending = Box::pin(router.clone().oneshot(request));
                std::future::poll_fn(|cx| {
                    assert!(pending.as_mut().poll(cx).is_pending(), "{places}");
                    Poll::Ready(())
                })
                .await;
                held.push(pending);
            }

            let (log, guard) = Log::capture();
            let started = Instant::now();
            let request = from(PROXY, "POST", "/api/v1/secrets?ttl=60")
                .header("x-forwarded-for", client)
                .header("content-type", "application/octet-stream")
                .header("content-length", 100)
                .body(Stalled(Some(Bytes::from_static(&[1; 10]))))
                .unwrap();
            let reply = send(&router, request).await;
            reply.assert_error(503, "busy");
            assert_eq!(reply.header("retry-after"), "2");
            // At once: its body would never have ended.
            assert_eq!(started.elapsed(), Duration::ZERO);
            let line = log.request();
            assert_eq!(line["status"], 503);
            assert_eq!(line["error"], "busy");
            assert_eq!(line["method"], "POST");
            assert_eq!(line["route"], "/api/v1/secrets");
            assert_eq!(line["client"], client);
            assert_eq!(line["bytes_in"], 0);
            assert_eq!(line["request_id"], reply.header("x-request-id"));
            drop(guard);
            // Another client that the same proxy names has a share of its
            // own.
            let reply = send(&router, through_proxy("GET", "/healthz", "192.0.2.45")).await;
            assert_eq!(reply.status, 200, "{places}");

            // The requests in progress are dropped, as they are when their
            // connections go, and the client is served again.
            drop(held);
            let reply = send(&router, through_proxy("GET", "/healthz", client)).await;
            assert_eq!(reply.status, 200, "{places}");
        }
    }

    /// A request whose handler panics gives its place among its client's
    /// connections back like any other.
    #[tokio::test]
    async fn a_request_whose_handler_panics_gives_its_place_back() {
        async fn panics() {
            panic!("{PANIC_CANARY}");
        }
        let routes = Router::new().route("/panics", get(panics));
        let state = state_with(BEHIND_A_PROXY, None);
        let cap = limits::connections_per_client(state.config.max_connections);
        assert_eq!(cap, 64);
        let router = layered(routes, state);
        let client = "192.0.2.44";
        // More of them than one client may have connections. Had any kept
        // its place, the last ones would be turned away with a 503.
        for _ in 0..cap + 6 {
            let reply = send(&router, through_proxy("GET", "/panics", client)).await;
            reply.assert_error(500, "internal");
        }
        let reply = send(&router, through_proxy("GET", "/no-such-page", client)).await;
        assert_eq!(reply.status, 404);
    }

    /// What a handler sets under the name of a fixed header is replaced by
    /// the fixed value, not sent next to it.
    #[tokio::test]
    async fn the_fixed_headers_replace_what_a_handler_set() {
        async fn loose() -> impl axum::response::IntoResponse {
            let headers = [
                ("cache-control", "public, max-age=31536000"),
                ("content-security-policy", "default-src *"),
                ("x-frame-options", "ALLOWALL"),
                ("x-content-type-options", "sniff"),
                ("strict-transport-security", "max-age=1"),
                ("x-request-id", "chosen-by-the-handler"),
            ];
            (headers, "served")
        }
        let routes = Router::new().route("/loose", get(loose));
        let router = layered(routes, state_with(&[("ST_TRUSTED_PROXIES", "none")], None));
        let reply = send(&router, empty("GET", "/loose")).await;
        assert_eq!((reply.status.as_u16(), reply.text()), (200, "served"));
        let sent = |name: &str| -> Vec<&str> {
            let values = reply.headers.get_all(name).iter();
            values.map(|value| value.to_str().unwrap()).collect()
        };
        for (name, value) in &FIXED_HEADERS {
            assert_eq!(sent(name.as_str()), [value.to_str().unwrap()], "{name}");
        }
        assert_eq!(sent("strict-transport-security"), ["max-age=63072000"]);
        let request_ids = sent("x-request-id");
        assert_eq!(request_ids.len(), 1);
        assert_ne!(request_ids[0], "chosen-by-the-handler");
    }

    #[tokio::test]
    async fn a_request_without_a_peer_address_is_a_500() {
        let router = app(&[]);
        let (log, _guard) = Log::capture();
        for uri in ["/", "/api/v1/config", "/healthz", "/no-such-page"] {
            let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
            let reply = send(&router, request).await;
            reply.assert_error(500, "internal");
        }
        let lines = log.events("request");
        assert_eq!(lines.len(), 4);
        for line in lines {
            assert_eq!(line["status"], 500);
            assert_eq!(line["error"], "internal");
            // Nobody's address: there was none to log.
            assert_eq!(line["client"], "0.0.0.0");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_is_dropped_is_logged_as_cancelled() {
        let router = app(&[]);
        let (log, _guard) = Log::capture();
        // An upload that stops after ten bytes, and whose client then goes.
        let request = from(PEER, "POST", "/api/v1/secrets?ttl=60")
            .header("content-type", "application/octet-stream")
            .header("content-length", 100)
            .body(Stalled(Some(Bytes::from_static(&[1; 10]))))
            .unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        let started = Instant::now();
        let mut pending = Box::pin(router.clone().oneshot(request));
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // Nothing is logged while the request is in progress.
        assert_eq!(log.text(), "");
        tokio::time::advance(Duration::from_millis(2500)).await;
        assert_eq!(started.elapsed(), Duration::from_millis(2500));
        drop(pending);

        let line = log.request();
        assert_eq!(line["error"], "cancelled");
        // There was no response, so there is no status.
        assert_eq!(line.get("status"), None);
        assert_eq!(line["route"], "/api/v1/secrets");
        assert_eq!(line["method"], "POST");
        assert_eq!(line["bytes_in"], 10);
        assert_eq!(line["bytes_out"], 0);
        assert_eq!(line["duration_ms"], 2500);
        assert_eq!(line["client"], PEER);

        // What the upload held went back with it: the whole in-flight
        // budget for uploads is free for the next one.
        let router = app(&[
            ("ST_MAX_SECRET_BYTES", "1024"),
            ("ST_MAX_INFLIGHT_BYTES", "2048"),
            ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
        ]);
        for _ in 0..3 {
            let request = from(PEER, "POST", "/api/v1/secrets")
                .header("content-type", "application/octet-stream")
                .header("content-length", 1024)
                .body(Stalled(Some(Bytes::from_static(&[1; 10]))))
                .unwrap();
            poll_once_and_drop(router.clone().oneshot(request)).await;
        }
        let request = from(PEER, "POST", "/api/v1/secrets")
            .header("content-type", "application/octet-stream")
            .header("content-length", 1024)
            .body(Body::from(vec![1; 1024]))
            .unwrap();
        assert_eq!(send(&router, request).await.status, 201);
    }

    /// One line a request, with what the request was and what became of it.
    #[tokio::test(start_paused = true)]
    async fn the_access_log_line_describes_the_request() {
        let router = app(&[]);
        let blob = [1_u8; 100];
        let create = |peer: &str| {
            from(peer, "POST", "/api/v1/secrets?ttl=60&reads=2")
                .header("content-type", "application/octet-stream")
                .header("content-length", 100)
                .body(Body::from(blob.to_vec()))
                .unwrap()
        };

        let (log, guard) = Log::capture();
        let reply = send(&router, create(PEER)).await;
        assert_eq!(reply.status, 201);
        let created: Value = serde_json::from_slice(&reply.body).unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let line = log.request();
        let mut fields: Vec<&str> = line
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "bytes_in",
                "bytes_out",
                "client",
                "duration_ms",
                "event",
                "level",
                "method",
                "request_id",
                "route",
                "status",
                "target",
                "timestamp",
            ]
        );
        assert_eq!(line["method"], "POST");
        assert_eq!(line["route"], "/api/v1/secrets");
        assert_eq!(line["status"], 201);
        assert_eq!(line["bytes_in"], 100);
        assert_eq!(line["bytes_out"], reply.body.len());
        assert_eq!(line["client"], PEER);
        assert_eq!(line["duration_ms"], 0);
        // The id of the line is the id that the client was given.
        assert_eq!(line["request_id"], reply.header("x-request-id"));
        // And neither says anything of the secret's id or of the query.
        assert!(!log.text().contains(&id));
        assert!(!log.text().contains("ttl=60"));
        drop(guard);

        // A reveal: the body that was read, and the blob that goes out.
        let (log, guard) = Log::capture();
        let reply = send(&router, reveal_of(PEER, &id)).await;
        assert_eq!(reply.body, blob);
        let line = log.request();
        assert_eq!(line["route"], "/api/v1/secrets/reveal");
        assert_eq!(
            (&line["status"], &line["bytes_in"]),
            (&200.into(), &41.into())
        );
        assert_eq!(line["bytes_out"], 100);
        assert_eq!(line.get("error"), None);
        assert!(!log.text().contains(&id));
        drop(guard);

        // An error: its code. A body that was refused unread: no bytes in.
        let (log, guard) = Log::capture();
        let request = from(PEER, "POST", "/api/v1/secrets")
            .header("content-type", "application/octet-stream")
            .header("content-length", 99_999_999)
            .body(Body::from(blob.to_vec()))
            .unwrap();
        let reply = send(&router, request).await;
        reply.assert_error(413, "too_large");
        let line = log.request();
        assert_eq!(line["status"], 413);
        assert_eq!(line["error"], "too_large");
        assert_eq!(line["bytes_in"], 0);
        assert_eq!(line["bytes_out"], reply.body.len());
        drop(guard);

        // A body that was read away before the refusal: its bytes.
        let (log, guard) = Log::capture();
        let request = from(PEER, "POST", "/api/v1/secrets?ttl=1")
            .header("content-type", "application/octet-stream")
            .header("content-length", 100)
            .body(Body::from(blob.to_vec()))
            .unwrap();
        send(&router, request)
            .await
            .assert_error(400, "bad_request");
        let line = log.request();
        assert_eq!(
            (&line["error"], &line["bytes_in"]),
            (&"bad_request".into(), &100.into())
        );
        drop(guard);

        // HEAD: the response has headers and no body.
        let (log, guard) = Log::capture();
        let got = send(&router, empty("GET", "/api/v1/config")).await;
        let head = send(&router, empty("HEAD", "/api/v1/config")).await;
        assert!(head.body.is_empty() && got.body.len() > 100);
        let lines = log.events("request");
        assert_eq!(lines[0]["method"], "GET");
        assert_eq!(lines[0]["bytes_out"], got.body.len());
        assert_eq!(lines[1]["method"], "HEAD");
        assert_eq!(lines[1]["bytes_out"], 0);
        assert_eq!(lines[1]["status"], 200);
        drop(guard);

        // The 404 page: its size, and the same code as the API's 404.
        let (log, guard) = Log::capture();
        let reply = send(&router, empty("GET", "/no-such-page")).await;
        let line = log.request();
        assert_eq!(line["bytes_out"], assets::NOT_FOUND.bytes.len());
        assert_eq!(reply.body, assets::NOT_FOUND.bytes);
        assert_eq!(line["error"], "not_found");
        drop(guard);

        // A request that ran into its deadline: how long it was given.
        let (log, guard) = Log::capture();
        let request = from(PEER, "POST", "/api/v1/secrets/delete")
            .header("content-type", "application/json")
            .body(Stalled(Some(Bytes::from_static(b"{"))))
            .unwrap();
        send(&router, request).await.assert_error(408, "timeout");
        let line = log.request();
        assert_eq!(line["status"], 408);
        assert_eq!(line["error"], "timeout");
        assert_eq!(line["duration_ms"], 20_000);
        assert_eq!(line["bytes_in"], 1);
        drop(guard);

        // Pages, assets and health checks that are served are counted and
        // not written.
        let (log, guard) = Log::capture();
        for uri in ["/", "/s", "/assets/app.css", "/healthz", "/readyz"] {
            assert_eq!(send(&router, empty("GET", uri)).await.status, 200);
            assert_eq!(send(&router, empty("HEAD", uri)).await.status, 200);
        }
        assert_eq!(log.text(), "");
        drop(guard);
    }

    #[tokio::test(start_paused = true)]
    async fn the_client_address_is_logged_only_if_the_operator_wants_it() {
        for (setting, logged) in [("true", true), ("false", false)] {
            let router = app(&[("ST_LOG_CLIENT_IP", setting), ("ST_REVEALS_PER_MIN", "1")]);
            let (log, _guard) = Log::capture();
            for _ in 0..2 {
                send(&router, reveal_of("2001:db8::7", NO_SUCH_ID)).await;
            }
            let requests = log.events("request");
            let limited = log.events("rate_limited");
            assert_eq!((requests.len(), limited.len()), (2, 1));
            for line in requests.iter().chain(&limited) {
                if logged {
                    assert_eq!(line["client"], "2001:db8::7");
                } else {
                    assert_eq!(line.get("client"), None);
                }
            }
            assert_eq!(log.text().contains("2001:db8"), logged);
        }
    }

    /// Behind a proxy the line names the client that the proxy vouches for,
    /// in canonical form, and never the text of the header.
    #[tokio::test]
    async fn the_logged_client_is_the_resolved_one() {
        let router = app(&[
            ("ST_LISTEN", "0.0.0.0:8080"),
            ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
        ]);
        for (peer, forwarded, client) in [
            ("10.0.0.1", Some("CANARY, 192.0.2.44"), "192.0.2.44"),
            ("10.0.0.1", Some("192.0.2.44 , 10.0.0.2"), "192.0.2.44"),
            ("10.0.0.1", Some("::ffff:192.0.2.44"), "192.0.2.44"),
            ("10.0.0.1", Some("192.0.2.44, CANARY"), "10.0.0.1"),
            ("10.0.0.1", None, "10.0.0.1"),
            // A header of trusted proxies only: the leftmost of them.
            ("10.0.0.1", Some("10.0.0.2"), "10.0.0.2"),
            (
                "10.0.0.1",
                Some("10.1.2.3 , 10.0.0.3, 10.0.0.2"),
                "10.1.2.3",
            ),
            ("10.0.0.1", Some("CANARY, 10.0.0.3, 10.0.0.2"), "10.0.0.3"),
            ("::ffff:10.0.0.1", Some("192.0.2.44"), "192.0.2.44"),
            ("198.51.100.1", Some("192.0.2.44"), "198.51.100.1"),
            ("::ffff:198.51.100.1", None, "198.51.100.1"),
        ] {
            let (log, _guard) = Log::capture();
            let mut request = reveal_of(peer, NO_SUCH_ID);
            if let Some(forwarded) = forwarded {
                let value = HeaderValue::from_static(forwarded);
                request.headers_mut().insert("x-forwarded-for", value);
            }
            let reply = send(&router, request).await;
            reply.assert_error(404, "not_found");
            assert_eq!(log.request()["client"], client, "{peer} {forwarded:?}");
            assert!(!log.text().contains("CANARY"));
        }
    }

    /// The warning about a proxy that names no client is for the requests
    /// that needed to know the client, and for no others.
    #[tokio::test]
    async fn an_unresolved_client_is_reported_where_a_limit_asked_about_it() {
        let settings = [
            ("ST_LISTEN", "0.0.0.0:8080"),
            ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
        ];
        let restricted = [
            ("ST_LISTEN", "0.0.0.0:8080"),
            ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
            ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24"),
        ];
        let proxy = "10.0.0.1";
        let create = |peer: &str, query: &str, length: usize| {
            from(peer, "POST", &format!("/api/v1/secrets{query}"))
                .header("content-type", "application/octet-stream")
                .header("content-length", length)
                .body(Body::from(vec![1; length]))
                .unwrap()
        };
        let delete = |peer: &str, body: &'static str| {
            from(peer, "POST", "/api/v1/secrets/delete")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        let config = |peer: &str| {
            from(peer, "GET", "/api/v1/config")
                .body(Body::empty())
                .unwrap()
        };
        let health = |peer: &str| from(peer, "GET", "/healthz").body(Body::empty()).unwrap();
        // A request whose header names nobody but trusted proxies.
        let naming_proxies = |mut request: Request| {
            let proxies = HeaderValue::from_static("10.0.0.3, 10.0.0.2");
            request.headers_mut().insert("x-forwarded-for", proxies);
            request
        };
        let page = |peer: &str| from(peer, "GET", "/").body(Body::empty()).unwrap();
        let missing = |peer: &str| {
            from(peer, "GET", "/no-such-page")
                .body(Body::empty())
                .unwrap()
        };

        // (the settings, the request from the proxy, whether it is reported)
        let cases: [(Settings, Request, bool); 17] = [
            // A balancer's probes and the pages ask nothing about the client.
            (&settings, health(proxy), false),
            (&settings, page(proxy), false),
            (&settings, missing(proxy), false),
            // Without an allow-list the settings are the same for everyone.
            (&settings, config(proxy), false),
            (&restricted, config(proxy), true),
            // The per-client limits of a create, a reveal and a delete.
            (&settings, create(proxy, "", 64), true),
            (&restricted, create(proxy, "", 64), true),
            (&settings, reveal_of(proxy, NO_SUCH_ID), true),
            (&settings, delete(proxy, r#"{"id":"x"}"#), true),
            // Requests that are refused before any limit is asked.
            (&settings, create(proxy, "?ttl=1", 64), false),
            (&settings, create(proxy, "", 20), false),
            (&settings, delete(proxy, "{}"), false),
            // A header that names only trusted proxies names no client
            // either. Its request is held to the limits of one of them, and
            // is reported like the request without a header.
            (&settings, naming_proxies(health(proxy)), false),
            (&settings, naming_proxies(create(proxy, "", 64)), true),
            (
                &settings,
                naming_proxies(reveal_of(proxy, NO_SUCH_ID)),
                true,
            ),
            (&restricted, naming_proxies(config(proxy)), true),
            // A peer that is no proxy is the client, and that is known.
            (&settings, reveal_of("198.51.100.1", NO_SUCH_ID), false),
        ];
        for (index, (settings, request, reported)) in cases.into_iter().enumerate() {
            let router = app(settings);
            let (log, _guard) = Log::capture();
            send(&router, request).await;
            let lines = log.events("client_ip_unresolved").len();
            assert_eq!(lines, usize::from(reported), "case {index}");
        }

        // A request is reported once, however many limits it asks.
        let router = app(&restricted);
        let (log, _guard) = Log::capture();
        let before = unresolved_count();
        let mut request = create(proxy, "", 64);
        let garbage = HeaderValue::from_static("192.0.2.1, garbage");
        request.headers_mut().insert("x-forwarded-for", garbage);
        send(&router, request)
            .await
            .assert_error(403, "create_not_allowed");
        // Other tests of this process may count at the same time, so this
        // is a lower bound; the line is this thread's alone.
        assert!(unresolved_count() > before);
        assert_eq!(log.events("client_ip_unresolved").len(), 1);
    }

    fn unresolved_count() -> u64 {
        let text = telemetry::metrics().render();
        let line = text
            .lines()
            .find(|line| line.starts_with("secrets_transfer_client_ip_unresolved_total "))
            .unwrap();
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_by_a_rate_limit_is_logged_with_its_limit() {
        let router = app(&[
            ("ST_MAX_SECRET_BYTES", "1024"),
            ("ST_MAX_INFLIGHT_BYTES", "2048"),
            ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
            ("ST_REVEALS_PER_MIN", "1"),
        ]);
        let create = || {
            from(PEER, "POST", "/api/v1/secrets")
                .header("content-type", "application/octet-stream")
                .header("content-length", 64)
                .body(Body::from(vec![1; 64]))
                .unwrap()
        };
        let (log, _guard) = Log::capture();
        assert_eq!(send(&router, create()).await.status, 201);
        assert_eq!(log.events("rate_limited"), [] as [Value; 0]);
        send(&router, create())
            .await
            .assert_error(429, "rate_limited");
        let lines = log.events("rate_limited");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["limit"], "upload");
        assert_eq!(lines[0]["client"], PEER);
        assert_eq!(lines[0]["level"], "WARN");

        send(&router, reveal_of(PEER, NO_SUCH_ID)).await;
        assert_eq!(log.events("rate_limited").len(), 1);
        let reply = send(&router, reveal_of(PEER, NO_SUCH_ID)).await;
        reply.assert_error(429, "rate_limited");
        let lines = log.events("rate_limited");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["limit"], "reveal");
        // The refused reveal looked nothing up, so it missed nothing.
        assert_eq!(log.events("reveal_miss").len(), 1);
    }
}
