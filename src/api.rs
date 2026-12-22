//! The API: create, reveal and delete, the instance's public settings, and
//! the one shape that every error has.
//!
//! Three rules run through this file:
//!
//! - A request is judged before it costs anything. Whatever can be told from
//!   the request head is checked before a byte of the body is read, and
//!   every refusal that does not need the secret comes before the secret is
//!   touched. A refused reveal therefore never uses up a read.
//! - A store operation, once it is sent to the store, is finished and logged
//!   whether or not the client is still there. One that still waits for its
//!   turn at the store when its client has gone is not sent at all, unless
//!   it is a delete (see [`in_task`]).
//! - Nothing but fixed text reaches a client: no text of a dependency, of a
//!   parser or of a panic. Bodies are parsed here by hand for that reason,
//!   not by extractors that answer for themselves.

use std::{fmt, future::Future, sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http_body_util::BodyExt as _;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as _, MapAccess, Visitor},
};
use tokio::sync::oneshot;

use crate::{
    app::{self, AppState, RequestContext},
    assets,
    config::{Config, MIN_SECRET_BYTES, MIN_TTL_SECS, TRANSFER_BUFFER_MIN_BYTES},
    limits::{CounterGuard, InflightPermit, RetryAfter, UploadReservation},
    store::StoreError,
    telemetry::{self, ErrorCode, Flow, Requester, StoreErrorKind, StoreOp},
    types::{ItemTag, Reads, SecretId, StoreKey, write_hex},
};

/// The first byte of every blob: the version of the format. The server
/// checks this byte and the length, and nothing else of a blob.
const BLOB_VERSION: u8 = 0x01;

/// The largest body of a reveal or a delete. `{"id":"<32 hex>"}` is 41 bytes.
const MAX_ID_BODY_BYTES: u64 = 256;

const JSON: &str = "application/json";
const OCTET_STREAM: &str = "application/octet-stream";

static X_READS_REMAINING: HeaderName = HeaderName::from_static("x-reads-remaining");
static X_EXPIRES_IN: HeaderName = HeaderName::from_static("x-expires-in");

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// `Retry-After` of `503 busy`: transfers in progress end within seconds.
const BUSY_RETRY_SECS: u64 = 2;

/// `Retry-After` of `503 unavailable`: the store is given a moment.
const UNAVAILABLE_RETRY_SECS: u64 = 5;

/// An error response: a status and the body `{"error":"<code>"}`.
///
/// There is no field that could hold a message, so an error cannot quote a
/// request, a dependency or a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ApiError {
    code: ErrorCode,
    retry_after: Option<u64>,
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        let retry_after = match code {
            ErrorCode::Busy => Some(BUSY_RETRY_SECS),
            ErrorCode::Unavailable => Some(UNAVAILABLE_RETRY_SECS),
            _ => None,
        };
        Self { code, retry_after }
    }
}

/// A rate limit's refusal: `429` with the wait that the limiter worked out.
impl From<RetryAfter> for ApiError {
    fn from(RetryAfter(seconds): RetryAfter) -> Self {
        Self {
            code: ErrorCode::RateLimited,
            retry_after: Some(seconds),
        }
    }
}

const fn status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::BadRequest => StatusCode::BAD_REQUEST,
        ErrorCode::Forbidden | ErrorCode::CreateNotAllowed => StatusCode::FORBIDDEN,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        ErrorCode::Timeout => StatusCode::REQUEST_TIMEOUT,
        ErrorCode::LengthRequired => StatusCode::LENGTH_REQUIRED,
        ErrorCode::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::Busy | ErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::StorageFull => StatusCode::INSUFFICIENT_STORAGE,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // A label is a fixed lowercase word, so it needs no escaping.
        let body = format!(r#"{{"error":"{}"}}"#, self.code.label());
        let mut response = app::respond(status(self.code), JSON, body.into());
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        // For the access log, which has no other way to tell two errors
        // with one status apart.
        response.extensions_mut().insert(self.code);
        response
    }
}

fn json(status: StatusCode, body: &impl Serialize) -> Result<Response, ApiError> {
    let body = serde_json::to_vec(body).map_err(|_| ErrorCode::Internal)?;
    Ok(app::respond(status, JSON, body.into()))
}

// ---------------------------------------------------------------------------
// Reading a request
// ---------------------------------------------------------------------------

/// A whole number written in decimal digits and nothing else. `u64::from_str`
/// alone would also take a leading `+`.
///
/// A number with more digits than a `u64` holds is still a number, and it
/// counts as the largest there is: every limit it is held against refuses
/// it for being too large, and not for being no number.
fn decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let digits = std::str::from_utf8(text).ok()?;
    Some(digits.parse().unwrap_or(u64::MAX))
}

/// Whether the request has one `Content-Type` and it names `expected`. Media
/// types compare without regard to case, and parameters such as
/// `; charset=utf-8` are ignored.
///
/// Both types that the API takes make a browser ask for permission before a
/// page of another site may send them (a CORS preflight), and that request
/// is never granted. So this check is also what keeps other sites' pages
/// from calling the API.
fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let media_type = value
        .as_bytes()
        .split(|byte| *byte == b';')
        .next()
        .unwrap_or_default();
    media_type
        .trim_ascii()
        .eq_ignore_ascii_case(expected.as_bytes())
}

/// The length that the request declares for its body: its one
/// `Content-Length`, if that is a plain number. The length cannot be slipped
/// past this by sending `Transfer-Encoding` as well, because hyper removes
/// `Content-Length` from such a request.
///
/// On a connection hyper judges the header before the application does.
/// What reaches the application has no `Content-Length` or one. Lines that
/// give the same number are folded into one. A line behind a
/// `Transfer-Encoding` line is not read, whatever it says, and is not
/// handed on. A request with any other form of the header is answered by
/// hyper and never reaches the application. The rule here is the
/// application's own, and holds whatever it is handed.
pub(crate) fn declared_length(headers: &HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    decimal(value.as_bytes())
}

/// Whether the client waits for `100 Continue` before it sends its body.
/// hyper sends that when the body is first asked for, so a request that is
/// refused without touching the body never has its body sent at all.
///
/// The head is read here as hyper reads it, because a body is held back
/// only where hyper says so: for a request above HTTP/1.0 whose last
/// `Expect` line is `100-continue`, the whole value, in any letter case.
/// The body of every other request is on its way whatever its head says of
/// waiting, and a refusal that left it unread would break the client's
/// sending.
fn expects_continue(version: Version, headers: &HeaderMap) -> bool {
    let last = headers.get_all(header::EXPECT).iter().next_back();
    version > Version::HTTP_10
        && last.is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

fn size(bytes: &Bytes) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// The next piece of the body, or `None` at its end. Every piece that is
/// taken is counted for the access log, whatever becomes of it.
async fn next_chunk(body: &mut Body, context: &RequestContext) -> Result<Option<Bytes>, ApiError> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ErrorCode::BadRequest)?;
        // What is not data is trailers, and no request here has a use for them.
        if let Ok(chunk) = frame.into_data() {
            context.body_bytes_read(size(&chunk));
            return Ok(Some(chunk));
        }
    }
    Ok(None)
}

/// Reads a body of exactly `declared` bytes into one buffer of its own,
/// which nobody else has a hold on.
///
/// That is one copy of the body, and it is needed. A piece as hyper hands
/// it out is a slice of a read buffer of the connection, and one that was
/// passed on would hold all of that buffer until the store was done with
/// it. No store keeps the buffer that it is given: the memory backend
/// copies it into its chunks and the Redis backend into its command, and
/// each lets go of it then.
///
/// The buffer has room for the declared length, and for
/// [`TRANSFER_BUFFER_MIN_BYTES`] where that is more: the constant says why
/// a short upload is not given a short buffer. What is written of it is the
/// declared length, which the in-flight budget has counted for this upload
/// and which the memory ceiling counts the buffer as.
///
/// The declared length is not taken on trust: a body that ends early, goes
/// on for longer or fails is refused.
async fn read_exactly(
    mut body: Body,
    declared: u64,
    context: &RequestContext,
) -> Result<Bytes, ApiError> {
    let mut buffer = Vec::new();
    // The length is within the size cap and within the in-flight budget by
    // now. Should the allocation fail all the same, that is this request's
    // problem and not the end of the process.
    usize::try_from(declared)
        .ok()
        .map(|declared| declared.max(TRANSFER_BUFFER_MIN_BYTES))
        .and_then(|room| buffer.try_reserve_exact(room).ok())
        .ok_or(ErrorCode::Busy)?;
    let mut missing = declared;
    while let Some(chunk) = next_chunk(&mut body, context).await? {
        missing = missing
            .checked_sub(size(&chunk))
            .ok_or(ErrorCode::BadRequest)?;
        buffer.extend_from_slice(&chunk);
    }
    if missing != 0 {
        return Err(ErrorCode::BadRequest.into());
    }
    // The buffer keeps the room that it was given. Cut down to a short
    // blob, it would be moved into a small block of the allocator's.
    Ok(Bytes::from(buffer))
}

/// Reads a body of at most [`MAX_ID_BODY_BYTES`], whatever length was
/// declared, if any.
async fn read_capped(mut body: Body, context: &RequestContext) -> Result<Vec<u8>, ApiError> {
    let mut buffer = Vec::new();
    let mut room = MAX_ID_BODY_BYTES;
    while let Some(chunk) = next_chunk(&mut body, context).await? {
        room = room.checked_sub(size(&chunk)).ok_or(ErrorCode::TooLarge)?;
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

/// Takes up to `declared` bytes of the body off the connection and keeps
/// none of them.
///
/// hyper closes a connection whose request body was left unread, and a
/// browser that is still sending then reports a broken connection instead of
/// the answer. So a refused upload is read to its end first, and only then
/// answered. Each piece is dropped before the next one is asked for, so no
/// part of the body is ever held here: the reading costs the read buffer of
/// its connection, which the memory ceiling counts with the connection
/// (`config::CONNECTION_MEMORY_BYTES`), and nothing else.
async fn discard(mut body: Body, declared: u64, context: &RequestContext) {
    let mut left = declared;
    while left > 0 {
        let Ok(Some(chunk)) = next_chunk(&mut body, context).await else {
            return;
        };
        left = left.saturating_sub(size(&chunk));
    }
}

// ---------------------------------------------------------------------------
// GET /api/v1/config
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct Settings<'a> {
    max_bytes: u64,
    ttl: TtlBounds,
    reads: ReadBounds,
    create_allowed: bool,
    logs_client_ip: bool,
    contact: Option<&'a str>,
    version: &'static str,
    assets: String,
}

#[derive(Serialize)]
struct TtlBounds {
    min: u64,
    default: u64,
    max: u64,
}

#[derive(Serialize)]
struct ReadBounds {
    default: u8,
    max: u8,
    unlimited: bool,
}

/// What a client needs to know before it creates: the bounds, the defaults,
/// and whether it may create at all. This is data for the pages; they are
/// the same bytes on every instance and learn everything else from here.
pub(crate) async fn config(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let context = RequestContext::of(request.extensions())?;
    let config = &state.config;
    if config.create_allow.is_some() {
        context.asked_about_client();
    }
    let mut assets = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_hex(&mut assets, &assets::manifest_sha256());
    json(
        StatusCode::OK,
        &Settings {
            max_bytes: config.max_secret_bytes,
            ttl: TtlBounds {
                min: MIN_TTL_SECS,
                default: config.default_ttl_secs,
                max: config.max_ttl_secs,
            },
            reads: ReadBounds {
                default: config.default_reads.get(),
                max: config.max_reads.get(),
                unlimited: config.allow_unlimited_reads,
            },
            create_allowed: config.may_create(&context.client),
            logs_client_ip: config.log_client_ip,
            contact: config.contact.as_deref(),
            version: crate::VERSION,
            assets,
        },
    )
}

// ---------------------------------------------------------------------------
// POST /api/v1/secrets
// ---------------------------------------------------------------------------

/// What an upload holds once it is admitted, and what it was asked to be.
struct Upload {
    ttl_secs: u64,
    reads: Reads,
    reservation: UploadReservation,
    slot: CounterGuard,
    permit: InflightPermit,
}

#[derive(Serialize)]
struct Created {
    id: String,
    expires_in: u64,
}

/// The `ttl` and `reads` of a create. Each may be given once, as it is
/// written and not percent-encoded, and nothing else may be given.
fn lifetime_and_reads(query: Option<&str>, config: &Config) -> Result<(u64, Reads), ApiError> {
    let mut ttl = None;
    let mut reads = None;
    let parameters = query
        .filter(|query| !query.is_empty())
        .into_iter()
        .flat_map(|query| query.split('&'));
    for parameter in parameters {
        match parameter.split_once('=') {
            Some(("ttl", value)) if ttl.is_none() => {
                ttl = Some(decimal(value.as_bytes()).ok_or(ErrorCode::BadRequest)?);
            }
            Some(("reads", value)) if reads.is_none() => {
                reads = Some(Reads::parse(value).ok_or(ErrorCode::BadRequest)?);
            }
            _ => return Err(ErrorCode::BadRequest.into()),
        }
    }
    let ttl = ttl.unwrap_or(config.default_ttl_secs);
    let reads = reads.unwrap_or(Reads::Limited(config.default_reads));
    if config.allows_ttl(ttl) && config.allows_reads(reads) {
        Ok((ttl, reads))
    } else {
        Err(ErrorCode::BadRequest.into())
    }
}

/// Steps 3 to 8 of a create: everything that can refuse an upload of an
/// acceptable declared length before its body is read. What it has taken
/// when it refuses is given back before it returns.
fn admit(
    state: &AppState,
    context: &RequestContext,
    query: Option<&str>,
    declared: u64,
) -> Result<Upload, ApiError> {
    if declared < MIN_SECRET_BYTES {
        return Err(ErrorCode::BadRequest.into());
    }
    let (ttl_secs, reads) = lifetime_and_reads(query, &state.config)?;
    context.asked_about_client();
    let client = &context.client;
    if !state.config.may_create(client) {
        return Err(ErrorCode::CreateNotAllowed.into());
    }
    let reservation = state
        .rate_limits
        .reserve_upload(client.client, declared)
        .inspect_err(|_| {
            telemetry::rate_limited(Flow::Upload, state.config.loggable_client(client.address));
        })?;
    let slot = state
        .transfers
        .try_acquire(client.client)
        .ok_or(ErrorCode::Busy)?;
    let permit = state.inflight.try_upload(declared).ok_or(ErrorCode::Busy)?;
    Ok(Upload {
        ttl_secs,
        reads,
        reservation,
        slot,
        permit,
    })
}

/// Stores a blob and answers with its new id.
pub(crate) async fn create(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (head, body) = request.into_parts();
    let context = RequestContext::of(&head.extensions)?;
    if !has_media_type(&head.headers, OCTET_STREAM) {
        return Err(ErrorCode::UnsupportedMediaType.into());
    }
    let declared = declared_length(&head.headers).ok_or(ErrorCode::LengthRequired)?;
    if declared > state.config.max_secret_bytes {
        return Err(ErrorCode::TooLarge.into());
    }
    // From here on the body is no larger than a blob may be, so a refusal
    // can afford to take it off the connection before it answers.
    let upload = match admit(&state, context, head.uri.query(), declared) {
        Ok(upload) => upload,
        Err(refusal) => {
            if !expects_continue(head.version, &head.headers) {
                discard(body, declared, context).await;
            }
            return Err(refusal);
        }
    };
    let blob = read_exactly(body, declared, context).await?;
    if blob.first() != Some(&BLOB_VERSION) {
        return Err(ErrorCode::BadRequest.into());
    }
    let id = SecretId::generate().map_err(|_| ErrorCode::Internal)?;
    let expires_in = upload.ttl_secs;
    let receipt = put(state, context.requester, id.store_key(), blob, upload).await?;
    // The one place an id leaves the server, and only now that it is stored.
    let id = id.expose_hex();
    let response = json(StatusCode::CREATED, &Created { id, expires_in })?;
    receipt.delivered();
    Ok(response)
}

// ---------------------------------------------------------------------------
// POST /api/v1/secrets/reveal and /api/v1/secrets/delete
// ---------------------------------------------------------------------------

/// The body of a reveal or a delete: a JSON object with the one member
/// `id`, which is a string.
///
/// It is read by hand because a derived reader takes more than that: it
/// would also accept the array `["<id>"]` in place of the object.
struct IdBody(String);

impl<'de> Deserialize<'de> for IdBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;

        impl<'de> Visitor<'de> for Object {
            type Value = IdBody;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with the one member id")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<IdBody, A::Error> {
                let mut id = None;
                while let Some(name) = members.next_key::<String>()? {
                    if name != "id" || id.is_some() {
                        return Err(A::Error::custom("not the one member id"));
                    }
                    id = Some(members.next_value::<String>()?);
                }
                id.map(IdBody).ok_or_else(|| A::Error::custom("no id"))
            }
        }

        deserializer.deserialize_map(Object)
    }
}

/// Steps 1 to 4 of reveal and delete, which are the same for both: the body
/// is read and understood, and the request is counted against the limit that
/// the two share. `None` is an id that is none.
async fn requested_id(
    state: &AppState,
    context: &RequestContext,
    headers: &HeaderMap,
    body: Body,
) -> Result<Option<SecretId>, ApiError> {
    if !has_media_type(headers, JSON) {
        return Err(ErrorCode::UnsupportedMediaType.into());
    }
    if declared_length(headers).is_some_and(|declared| declared > MAX_ID_BODY_BYTES) {
        return Err(ErrorCode::TooLarge.into());
    }
    let body = read_capped(body, context).await?;
    // The parser's own message would quote the body, so it is dropped.
    let IdBody(id) = serde_json::from_slice(&body).map_err(|_| ErrorCode::BadRequest)?;
    context.asked_about_client();
    let client = &context.client;
    state.rate_limits.reveal(client.client).inspect_err(|_| {
        telemetry::rate_limited(Flow::Reveal, state.config.loggable_client(client.address));
    })?;
    Ok(SecretId::parse(&id))
}

/// A blob on its way to a client, and what it holds until it has gone.
///
/// The response body is made of this, so the in-flight bytes and the
/// client's transfer slot are given back when hyper has written the blob or
/// has dropped it with the connection, and not when the handler returns.
struct Outbound {
    blob: Bytes,
    _permit: InflightPermit,
    _slot: CounterGuard,
}

impl AsRef<[u8]> for Outbound {
    fn as_ref(&self) -> &[u8] {
        &self.blob
    }
}

/// One read of an item, as the store task hands it to the handler.
struct Revealed {
    body: Bytes,
    remaining: Option<Reads>,
    expires_in: Duration,
    receipt: Receipt,
}

/// Whole seconds, rounded up: only an item that is gone has 0 left.
fn whole_seconds(time: Duration) -> u64 {
    time.as_secs()
        .saturating_add(u64::from(time.subsec_nanos() > 0))
}

/// Hands out a blob and uses up one read.
pub(crate) async fn reveal(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (head, body) = request.into_parts();
    let context = RequestContext::of(&head.extensions)?;
    let not_found = ApiError::from(ErrorCode::NotFound);
    let Some(id) = requested_id(&state, context, &head.headers, body).await? else {
        telemetry::reveal_miss(None);
        return Err(not_found);
    };
    let slot = state
        .transfers
        .try_acquire(context.client.client)
        .ok_or(ErrorCode::Busy)?;
    let permit = state.inflight.try_reveal().ok_or(ErrorCode::Busy)?;
    // Only now is the secret touched: nothing above has used up a read.
    let revealed = take(state, context.requester, id.store_key(), slot, permit)
        .await?
        .ok_or(not_found)?;

    let (remaining, expires_in) = match revealed.remaining {
        // That was the last read, and the item no longer exists.
        None => (HeaderValue::from_static("0"), 0),
        Some(Reads::Unlimited) => (
            HeaderValue::from_static("unlimited"),
            whole_seconds(revealed.expires_in),
        ),
        Some(Reads::Limited(left)) => (
            HeaderValue::from(u64::from(left.get())),
            whole_seconds(revealed.expires_in),
        ),
    };
    let mut response = app::respond(StatusCode::OK, OCTET_STREAM, revealed.body);
    let headers = response.headers_mut();
    headers.insert(&X_READS_REMAINING, remaining);
    headers.insert(&X_EXPIRES_IN, HeaderValue::from(expires_in));
    revealed.receipt.delivered();
    Ok(response)
}

/// Destroys an item. The answer is the same whether or not there was one.
pub(crate) async fn delete(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (head, body) = request.into_parts();
    let context = RequestContext::of(&head.extensions)?;
    if let Some(id) = requested_id(&state, context, &head.headers, body).await? {
        // An error here is passed on: `204` is a promise that the item is
        // gone, and without the store's word for it that cannot be said.
        remove(state, context.requester, id.store_key()).await?;
    }
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    Ok(response)
}

// ---------------------------------------------------------------------------
// Store calls
// ---------------------------------------------------------------------------

/// What a store operation did to a secret, and the line that says so.
///
/// The line also says whether the client was told (`delivered`), and that
/// is not known where the answer is sent: an answer can be sent to a request
/// that is still there and that is dropped before it looks, because its
/// client has left or its deadline has come. So the line travels with the
/// answer and is written when this is dropped, which happens exactly once,
/// by whoever ends up with it. The handler confirms it when the response is
/// made. Dropped unconfirmed, it says that nobody was told: by the store
/// task, when nobody was left to send the answer to, or with the request,
/// when that was dropped with the answer waiting for it.
///
/// Whoever was told or not, the line says who asked (`by`): it is the one
/// line of a create or a reveal that no flood of other lines can remove.
#[must_use = "a receipt that is dropped unconfirmed says that the client was not told"]
struct Receipt {
    of: Done,
    by: Requester,
    delivered: bool,
}

/// What a store operation did to a secret.
enum Done {
    Created {
        item: ItemTag,
        size: u64,
        ttl_secs: u64,
        reads: Reads,
    },
    Revealed {
        item: ItemTag,
        size: u64,
        remaining: Option<Reads>,
    },
}

impl Receipt {
    fn of(of: Done, by: Requester) -> Self {
        Self {
            of,
            by,
            delivered: false,
        }
    }

    /// The response is made from the answer: the client is being told.
    fn delivered(mut self) {
        self.delivered = true;
    }
}

impl Drop for Receipt {
    fn drop(&mut self) {
        match self.of {
            Done::Created {
                item,
                size,
                ttl_secs,
                reads,
            } => telemetry::secret_created(item, size, ttl_secs, reads, self.delivered, self.by),
            Done::Revealed {
                item,
                size,
                remaining,
            } => telemetry::secret_revealed(item, size, remaining, self.delivered, self.by),
        }
    }
}

/// Runs one store operation in a task of its own and waits for what the
/// task sends back.
///
/// The task does not end with the request. When the client disconnects or
/// the deadline fires, this future is dropped, and the operation goes on to
/// its end all the same. What it did to a secret is on record whoever is
/// left to hear of it: see [`Receipt`]. A read that the store has counted
/// is therefore always logged, even when nobody received it.
///
/// That holds from the moment at which the operation is sent to the store.
/// A store on a server makes an operation wait for its turn first, and a
/// take that is sent when its turn comes, for a recipient who gave up
/// meanwhile, uses up a read for nobody: the recipient's second attempt,
/// which waits behind it, then finds nothing. So a put and a take give the
/// store a way to ask, when their turn has come, whether their request
/// still waits. It does for as long as the receiving end of the task's
/// answer exists, which goes with the request. An operation that nobody
/// waits for is not sent (`StoreError::Abandoned`), and the line of the
/// request that was given up is all there is to say of it. A delete is sent
/// whoever waits: what somebody wanted gone is to be gone.
///
/// The one thing that could still cut the task short is the end of the
/// process. So the task is counted for as long as it exists, and a service
/// that shuts down waits for the count to reach zero before it ends its
/// runtime (`AppState::store_tasks_done`). Once it waits, no further task is
/// begun: the request is told that the store is not available, and nothing
/// is asked of the store for it.
///
/// That wait has an end, and the store may take longer to answer than the
/// process has. A task that is cut then, with the runtime, says so as it
/// goes: see [`Unfinished`].
async fn in_task<T, W, F>(
    state: Arc<AppState>,
    op: StoreOp,
    item: ItemTag,
    by: Requester,
    work: W,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    W: FnOnce(Arc<AppState>, oneshot::Sender<Result<T, ApiError>>) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    let (answer, answered) = oneshot::channel();
    let Some(counted) = state.store_task() else {
        return Err(ErrorCode::Unavailable.into());
    };
    let work = work(state, answer);
    tokio::spawn(async move {
        // Declared before the work is awaited, and so given up after all
        // of it is gone, whether the work ended, panicked or was dropped
        // with the runtime. Whoever waits for the count then has every line
        // that the work writes in the log: also that of a receipt which
        // found nobody left to take it, and that of work which was cut.
        let _counted = counted;
        let unfinished = Unfinished { op, item, by };
        work.await;
        std::mem::forget(unfinished);
    });
    // An error is a task that ended without an answer: it panicked, or it
    // was cut with the runtime. Its own last line says so.
    answered
        .await
        .unwrap_or_else(|_| Err(ErrorCode::Internal.into()))
}

/// The store operation of a task that has not come to its end. When this is
/// dropped, the task is gone in the middle of its work, and the line that
/// says so is written: nothing else would ever tell of a take that the store
/// was sent and that nobody waited for.
///
/// A task ends so in two ways. It panicked, and then nothing says how far
/// its operation had come. Or the process ended while the store still owed
/// the answer: the task was cut with the runtime, when the time that the
/// end of a process has for its store operations was over. The store holds
/// back by then whatever it had not sent (`AppState::refuse_store_tasks`),
/// so an operation that is cut there is one that was on its way.
///
/// The line says who asked for the operation, like every line of what was
/// done to a secret: the request is long gone by then, and this is where
/// its id and its client are kept.
struct Unfinished {
    op: StoreOp,
    item: ItemTag,
    by: Requester,
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        let kind = if std::thread::panicking() {
            StoreErrorKind::Internal
        } else {
            StoreErrorKind::Timeout
        };
        telemetry::store_unanswered(self.op, kind, self.item, self.by);
    }
}

/// One call of the store for the item `item`, with its failure logged and
/// turned into the answer for the client. Nothing is ever tried again: a
/// write that is repeated is how a secret that was read comes back.
///
/// The line of a failure names the item. Where the operation was sent and
/// nothing says what became of it, the line is one that is never suppressed
/// (`store_unanswered`): a take may then have used up a read that nobody was
/// handed, and this line is all that is ever known of it. So it says who
/// asked as well (`by`).
///
/// The call is given the time that an operation has in all: for its turn,
/// and for itself (`Config::store_wait`). A store keeps to that by itself,
/// and this bound is for one that does not.
async fn call<T>(
    state: &AppState,
    op: StoreOp,
    item: ItemTag,
    by: Requester,
    operation: impl Future<Output = Result<T, StoreError>>,
) -> Result<T, ApiError> {
    let code = match tokio::time::timeout(state.config.store_wait(), operation).await {
        Ok(Ok(done)) => return Ok(done),
        Ok(Err(StoreError::Full)) => {
            telemetry::store_full();
            ErrorCode::StorageFull
        }
        // The id was drawn at random a moment ago. If it is taken, the
        // random numbers are not what they should be.
        Ok(Err(StoreError::Conflict)) => {
            telemetry::store_error(op, StoreErrorKind::Conflict, Some(item));
            ErrorCode::Internal
        }
        Ok(Err(StoreError::Unavailable(kind) | StoreError::Fatal(kind))) => {
            telemetry::store_error(op, kind, Some(item));
            ErrorCode::Unavailable
        }
        // Not sent, because the request that asked for it had gone when
        // its turn at the store came. Nothing failed and nothing was used,
        // so there is no line and no count of an error: the line of the
        // request that was given up is the record. The answer goes to
        // nobody.
        Ok(Err(StoreError::Abandoned)) => ErrorCode::Unavailable,
        Ok(Err(StoreError::Unanswered(kind))) => {
            telemetry::store_unanswered(op, kind, item, by);
            return Err(outcome_unknown(op));
        }
        // Cut off in the middle: what the store had done by then is as
        // little known as when it says so itself.
        Err(_) => {
            telemetry::store_unanswered(op, StoreErrorKind::Timeout, item, by);
            return Err(outcome_unknown(op));
        }
    };
    Err(code.into())
}

/// The answer to a request whose store operation was sent, when nothing
/// says what became of it: `503 unavailable`.
///
/// For a create and a delete that comes with `Retry-After`, as it does
/// wherever the store was not reached at all: neither loses anything by
/// being sent again. A reveal does. Its take may have been carried out, and
/// a second one then uses up a second view, or finds nothing where the
/// first took the last. So the answer to a reveal invites nobody to send it
/// again, neither a client nor a proxy on the way: it has no `Retry-After`.
fn outcome_unknown(op: StoreOp) -> ApiError {
    let mut unavailable = ApiError::from(ErrorCode::Unavailable);
    if op == StoreOp::Take {
        unavailable.retry_after = None;
    }
    unavailable
}

/// Stores `blob`. The task owns everything the upload holds, and settles it
/// before it answers: a client that has its answer has its budgets back.
/// The answer of a secret that is stored is the receipt for it.
async fn put(
    state: Arc<AppState>,
    by: Requester,
    key: StoreKey,
    blob: Bytes,
    upload: Upload,
) -> Result<Receipt, ApiError> {
    let item = key.item_tag();
    in_task(state, StoreOp::Put, item, by, |state, answer| async move {
        let Upload {
            ttl_secs,
            reads,
            reservation,
            slot,
            permit,
        } = upload;
        let size = size(&blob);
        let ttl = Duration::from_secs(ttl_secs);
        let awaited = || !answer.is_closed();
        let storing = state.store.put(&key, blob, reads, ttl, awaited);
        let stored = call(&state, StoreOp::Put, item, by, storing).await;
        match stored {
            // Only a secret that is stored counts against the hourly limit.
            Ok(()) => reservation.keep(),
            Err(_) => drop(reservation),
        }
        // The store has the blob now, or nobody has.
        drop((slot, permit));
        let created = stored.map(|()| {
            let done = Done::Created {
                item,
                size,
                ttl_secs,
                reads,
            };
            Receipt::of(done, by)
        });
        // If nobody is left to take the answer, it comes back in the error
        // and is dropped here, and its receipt says that nobody was told.
        let _ = answer.send(created);
    })
    .await
}

/// Takes one read of the item. The permit and the slot travel with the blob
/// if there is one, and are given back here if there is none.
async fn take(
    state: Arc<AppState>,
    by: Requester,
    key: StoreKey,
    slot: CounterGuard,
    mut permit: InflightPermit,
) -> Result<Option<Revealed>, ApiError> {
    let item = key.item_tag();
    in_task(state, StoreOp::Take, item, by, |state, answer| async move {
        let awaited = || !answer.is_closed();
        let taking = state.store.take(&key, awaited);
        match call(&state, StoreOp::Take, item, by, taking).await {
            Ok(Some(taken)) => {
                let size = size(&taken.blob);
                // The permit was taken for the largest blob there can be.
                permit.trim(size);
                let done = Done::Revealed {
                    item,
                    size,
                    remaining: taken.remaining,
                };
                let revealed = Revealed {
                    body: Bytes::from_owner(Outbound {
                        blob: taken.blob,
                        _permit: permit,
                        _slot: slot,
                    }),
                    remaining: taken.remaining,
                    expires_in: taken.expires_in,
                    receipt: Receipt::of(done, by),
                };
                // If nobody is left to receive it, the blob comes back in
                // the error and is dropped here, with all that it holds,
                // and its receipt says that nobody has it.
                let _ = answer.send(Ok(Some(revealed)));
            }
            Ok(None) => {
                drop((slot, permit));
                let _ = answer.send(Ok(None));
                telemetry::reveal_miss(Some(item));
            }
            Err(error) => {
                drop((slot, permit));
                let _ = answer.send(Err(error));
            }
        }
    })
    .await
}

/// Destroys the item, if there is one.
async fn remove(state: Arc<AppState>, by: Requester, key: StoreKey) -> Result<(), ApiError> {
    let (op, item) = (StoreOp::Delete, key.item_tag());
    in_task(state, op, item, by, |state, answer| async move {
        let deleted = call(&state, op, item, by, state.store.delete(&key)).await;
        let _ = answer.send(deleted.map(|_| ()));
        if deleted == Ok(true) {
            telemetry::secret_deleted(item, by);
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::{io, net::SocketAddr, pin::Pin, sync::Mutex, task::Poll};

    use axum::{Router, extract::ConnectInfo};
    use serde_json::Value;
    use tokio::time::Instant;
    use tower::ServiceExt as _;
    use tracing::subscriber::DefaultGuard;

    use super::*;
    use crate::{
        app::router,
        store::{Failure, MemoryStore, Store},
    };

    const PEER: &str = "203.0.113.7";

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
        /// tests run on a runtime of one thread, so that includes the lines
        /// of the store tasks.
        fn capture() -> (Self, DefaultGuard) {
            let log = Self::default();
            let writer = log.clone();
            let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
            (log, tracing::subscriber::set_default(subscriber))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn lines(&self) -> Vec<Value> {
            self.text()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        /// The lines of one event, each without the three fields that
        /// every line has.
        fn events(&self, event: &str) -> Vec<Value> {
            let mut lines = self.lines();
            lines.retain(|line| line["event"] == event);
            for line in &mut lines {
                let fields = line.as_object_mut().unwrap();
                for common in ["timestamp", "level", "target", "event"] {
                    assert!(fields.remove(common).is_some());
                }
            }
            lines
        }

        /// The names of the events that were logged, in order, without the
        /// access-log lines.
        fn names(&self) -> Vec<String> {
            self.lines()
                .iter()
                .map(|line| line["event"].as_str().unwrap().to_owned())
                .filter(|event| event != "request")
                .collect()
        }
    }

    /// The state of an instance with these settings. Its store is the
    /// memory store, or one that fails in the given way.
    fn state(settings: &[(&str, &str)], failure: Option<Failure>) -> Arc<AppState> {
        let config = Config::load(None, settings.iter().copied()).unwrap();
        let store = match failure {
            Some(failure) => Store::failing(failure),
            None => Store::Memory(MemoryStore::new(config.memory_max_bytes)),
        };
        AppState::new(config, store)
    }

    /// The application over such a state.
    fn app(settings: &[(&str, &str)], failure: Option<Failure>) -> Router {
        router(state(settings, failure))
    }

    /// Room in flight for one upload and one reveal, and one upload an hour:
    /// whatever a request fails to give back is missed by the next one.
    const TIGHT: [(&str, &str); 4] = [
        ("ST_MAX_SECRET_BYTES", "1024"),
        ("ST_MAX_INFLIGHT_BYTES", "2048"),
        ("ST_MEMORY_MAX_BYTES", "1048576"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
    ];

    const AN_ID: &str = "00112233445566778899aabbccddeeff";

    fn post(path: &str, content_type: &str, body: Vec<u8>) -> Request {
        let peer = SocketAddr::new(PEER.parse().unwrap(), 40_000);
        Request::builder()
            .method("POST")
            .uri(path)
            .extension(ConnectInfo(peer))
            .header("content-type", content_type)
            .header("content-length", body.len())
            .body(Body::from(body))
            .unwrap()
    }

    fn blob(len: usize) -> Vec<u8> {
        let mut blob = vec![0xa5; len];
        blob[0] = BLOB_VERSION;
        blob
    }

    fn create(query: &str, len: usize) -> Request {
        post(&format!("/api/v1/secrets{query}"), OCTET_STREAM, blob(len))
    }

    fn reveal(id: &str) -> Request {
        let body = format!(r#"{{"id":"{id}"}}"#);
        post("/api/v1/secrets/reveal", JSON, body.into_bytes())
    }

    fn delete(id: &str) -> Request {
        let body = format!(r#"{{"id":"{id}"}}"#);
        post("/api/v1/secrets/delete", JSON, body.into_bytes())
    }

    /// The three operations on the store, each with the request that causes
    /// it and with its name in the log.
    fn operations() -> [(&'static str, Request); 3] {
        [
            ("put", create("", 64)),
            ("take", reveal(AN_ID)),
            ("delete", delete(AN_ID)),
        ]
    }

    struct Reply {
        status: u16,
        /// What the answer says in `X-Request-Id`.
        request_id: String,
        retry_after: Option<String>,
        reads_remaining: Option<String>,
        body: Vec<u8>,
    }

    impl Reply {
        fn text(&self) -> &str {
            std::str::from_utf8(&self.body).unwrap()
        }

        #[track_caller]
        fn assert_error(&self, status: u16, code: &str) {
            assert_eq!(
                (self.status, self.text()),
                (status, &*format!(r#"{{"error":"{code}"}}"#))
            );
        }

        fn id(&self) -> String {
            assert_eq!(self.status, 201, "{}", self.text());
            let body: Value = serde_json::from_slice(&self.body).unwrap();
            body["id"].as_str().unwrap().to_owned()
        }
    }

    async fn send(app: &Router, request: Request) -> Reply {
        let response = app.clone().oneshot(request).await.unwrap();
        let header = |name: &str| {
            let value = response.headers().get(name)?;
            Some(value.to_str().unwrap().to_owned())
        };
        // Whatever the store did, the answer passed the outermost layer.
        assert_eq!(header("x-request-id").unwrap().len(), 16);
        assert_eq!(header("cache-control").unwrap(), "no-store, no-transform");
        assert!(header("content-security-policy").is_some());
        Reply {
            status: response.status().as_u16(),
            request_id: header("x-request-id").unwrap(),
            retry_after: header("retry-after"),
            reads_remaining: header("x-reads-remaining"),
            // A copy: the buffer of a blob holds its permit and its slot.
            body: response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        }
    }

    /// Polls `future` once and drops it, the way a request's future is
    /// dropped when its connection goes away.
    async fn poll_once_and_drop(future: impl Future) {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    /// Polls `future` once and keeps it: a request that has got as far as
    /// the wait for its store task, and whose connection is still there.
    async fn begun<F: Future>(future: F) -> Pin<Box<F>> {
        let mut future = Box::pin(future);
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        future
    }

    // ----- errors -----

    /// The table of the API, written out a second time.
    #[tokio::test]
    async fn every_code_has_its_status_and_its_retry_after() {
        let table = [
            (ErrorCode::BadRequest, 400, "bad_request", None),
            (ErrorCode::Forbidden, 403, "forbidden", None),
            (ErrorCode::CreateNotAllowed, 403, "create_not_allowed", None),
            (ErrorCode::NotFound, 404, "not_found", None),
            (ErrorCode::MethodNotAllowed, 405, "method_not_allowed", None),
            (ErrorCode::Timeout, 408, "timeout", None),
            (ErrorCode::LengthRequired, 411, "length_required", None),
            (ErrorCode::TooLarge, 413, "too_large", None),
            (
                ErrorCode::UnsupportedMediaType,
                415,
                "unsupported_media_type",
                None,
            ),
            (ErrorCode::RateLimited, 429, "rate_limited", None),
            (ErrorCode::Internal, 500, "internal", None),
            (ErrorCode::Busy, 503, "busy", Some("2")),
            (ErrorCode::Unavailable, 503, "unavailable", Some("5")),
            (ErrorCode::StorageFull, 507, "storage_full", None),
        ];
        let listed: Vec<ErrorCode> = table.iter().map(|row| row.0).collect();
        for code in ErrorCode::ALL {
            assert!(listed.contains(code), "{code:?} is not in the table");
        }
        assert_eq!(table.len(), ErrorCode::ALL.len());

        for (code, status, label, retry_after) in table {
            let response = ApiError::from(code).into_response();
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers()["content-type"], "application/json");
            let wait = response.headers().get("retry-after");
            assert_eq!(wait.map(|wait| wait.to_str().unwrap()), retry_after);
            // The code travels with the response, for the access log.
            assert_eq!(response.extensions().get::<ErrorCode>(), Some(&code));
            assert_eq!(response.headers().len(), 1 + usize::from(wait.is_some()));
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, format!(r#"{{"error":"{label}"}}"#));
        }

        // A rate limit's refusal carries the limiter's own wait.
        for seconds in [1, 17, 3600] {
            let response = ApiError::from(RetryAfter(seconds)).into_response();
            assert_eq!(response.status().as_u16(), 429);
            assert_eq!(
                response.headers()["retry-after"],
                seconds.to_string().as_str()
            );
            assert_eq!(
                response.extensions().get::<ErrorCode>(),
                Some(&ErrorCode::RateLimited)
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, r#"{"error":"rate_limited"}"#);
        }
    }

    /// The handlers take the client's identity from the outermost layer.
    /// Where that layer is missing they answer `500` and guess nothing.
    #[tokio::test]
    async fn a_handler_outside_the_layers_answers_500() {
        use axum::routing::{get, post};
        let bare = Router::new()
            .route("/api/v1/config", get(config))
            .route("/api/v1/secrets", post(super::create))
            .route("/api/v1/secrets/reveal", post(super::reveal))
            .route("/api/v1/secrets/delete", post(super::delete))
            .with_state(state(&[], None));
        let get_config = Request::builder()
            .uri("/api/v1/config")
            .body(Body::empty())
            .unwrap();
        for request in [get_config, create("", 64), reveal(AN_ID), delete(AN_ID)] {
            let response = bare.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status().as_u16(), 500);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, r#"{"error":"internal"}"#);
        }
    }

    // ----- reading a request -----

    #[test]
    fn a_number_is_decimal_digits_and_nothing_else() {
        assert_eq!(decimal(b"0"), Some(0));
        assert_eq!(decimal(b"60"), Some(60));
        assert_eq!(decimal(b"007"), Some(7));
        assert_eq!(decimal(b"18446744073709551615"), Some(u64::MAX));
        // Too large for a `u64` is the largest there is, not nothing.
        assert_eq!(decimal(b"18446744073709551616"), Some(u64::MAX));
        assert_eq!(decimal(&[b'9'; 300]), Some(u64::MAX));
        for text in [
            &b""[..],
            b"+1",
            b"-1",
            b" 1",
            b"1 ",
            b"1.0",
            b"1e3",
            b"0x10",
            b"1_000",
            b"1,000",
            b"18446744073709551616x",
            "\u{661}".as_bytes(),
            b"\xff",
        ] {
            assert_eq!(decimal(text), None, "{text:?}");
        }
    }

    #[test]
    fn the_declared_length_is_the_one_plain_content_length() {
        let headers = |lengths: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for length in lengths {
                headers.append(header::CONTENT_LENGTH, HeaderValue::from_static(length));
            }
            headers
        };
        assert_eq!(declared_length(&headers(&["0"])), Some(0));
        assert_eq!(declared_length(&headers(&["1053"])), Some(1053));
        assert_eq!(declared_length(&headers(&[])), None);
        assert_eq!(declared_length(&headers(&["10", "10"])), None);
        assert_eq!(declared_length(&headers(&["10, 10"])), None);
        assert_eq!(declared_length(&headers(&["ten"])), None);
        assert_eq!(declared_length(&headers(&["-1"])), None);
    }

    #[test]
    fn a_client_that_waits_for_100_continue_is_recognised() {
        let headers = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::EXPECT, HeaderValue::from_static(value));
            }
            headers
        };
        let waits = |lines: &[&'static str]| expects_continue(Version::HTTP_11, &headers(lines));
        assert!(waits(&["100-continue"]));
        // hyper compares the token without regard to case, and so does this.
        assert!(waits(&["100-Continue"]));
        assert!(!waits(&[]));
        assert!(!waits(&["100"]));
        assert!(!waits(&["200-ok"]));
        // Of several lines hyper goes by the last, and it takes a line as
        // one value: a list is no `100-continue`.
        assert!(waits(&["200-ok", "100-continue"]));
        assert!(!waits(&["100-continue", "200-ok"]));
        assert!(!waits(&["100-continue, 200-ok"]));
        assert!(!waits(&["200-ok, 100-continue"]));
        // In HTTP/1.0 there is no interim answer, and hyper sends none:
        // whatever such a request says, its body is on its way.
        assert!(!expects_continue(
            Version::HTTP_10,
            &headers(&["100-continue"])
        ));
    }

    /// A request body in the pieces that a test has cut it into.
    struct Pieces(std::collections::VecDeque<Bytes>);

    impl hyper::body::Body for Pieces {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            let piece = self.0.pop_front();
            Poll::Ready(piece.map(|piece| Ok(hyper::body::Frame::data(piece))))
        }
    }

    /// What a create hands to the store is one buffer that nobody else has
    /// a hold on, with room for the length that the upload declared, and
    /// for `TRANSFER_BUFFER_MIN_BYTES` where that is more. That room is
    /// what keeps the buffer of a short upload out of the allocator's
    /// groups of small blocks: a buffer that never had it, or that was cut
    /// down to its blob afterwards, would lie in one. And a long upload has
    /// no more room than its length, which is what the in-flight budget
    /// has counted for it. Nor is the buffer a piece of the request body. A
    /// piece is a slice of a read buffer of the connection, and would keep
    /// all of that buffer for as long as the store takes.
    ///
    /// Only a store without a backend lets a test see that buffer. The
    /// real ones copy the blob out of it and let go of it.
    #[tokio::test]
    async fn the_store_is_handed_one_buffer_with_the_room_of_a_transfer() {
        let state = state(&[], Some(Failure::Error(StoreError::Full)));
        let app = router(Arc::clone(&state));
        assert_eq!(TRANSFER_BUFFER_MIN_BYTES, 131_072);
        // The shortest blob there is, one byte below the least room, the
        // least room, and far more than that.
        for declared in [29, 131_071, 131_072, 1_048_576] {
            // Every piece of a body is a slice of this one buffer, as the
            // pieces of a real body are slices of a read buffer. The test
            // keeps its hold on it, so a piece that was handed on would be
            // shared.
            let sent = Bytes::from(blob(declared));
            // In one piece, in two, and in many.
            for piece_len in [declared, declared - 1, 4099, 7] {
                let cuts = (0..sent.len()).step_by(piece_len);
                let pieces = cuts.map(|from| sent.slice(from..sent.len().min(from + piece_len)));
                let peer = SocketAddr::new(PEER.parse().unwrap(), 40_000);
                let request = Request::builder()
                    .method("POST")
                    .uri("/api/v1/secrets")
                    .extension(ConnectInfo(peer))
                    .header("content-type", OCTET_STREAM)
                    .header("content-length", sent.len())
                    .body(Body::new(Pieces(pieces.collect())))
                    .unwrap();
                send(&app, request).await.assert_error(507, "storage_full");

                let handed = state.store().buffer_of_the_last_put().unwrap();
                assert!(handed == sent, "{declared} in pieces of {piece_len}");
                let buffer = handed
                    .try_into_mut()
                    .expect("the buffer of an upload is shared with nobody");
                assert_eq!(
                    buffer.capacity(),
                    declared.max(131_072),
                    "{declared} in pieces of {piece_len}"
                );
            }
        }
    }

    #[test]
    fn a_lifetime_is_rounded_up_to_whole_seconds() {
        assert_eq!(whole_seconds(Duration::ZERO), 0);
        assert_eq!(whole_seconds(Duration::from_nanos(1)), 1);
        assert_eq!(whole_seconds(Duration::from_millis(999)), 1);
        assert_eq!(whole_seconds(Duration::from_secs(1)), 1);
        assert_eq!(whole_seconds(Duration::new(1, 1)), 2);
        assert_eq!(whole_seconds(Duration::from_millis(59_500)), 60);
        assert_eq!(whole_seconds(Duration::from_secs(604_800)), 604_800);
        assert_eq!(whole_seconds(Duration::MAX), u64::MAX);
    }

    // ----- the events of a secret's life -----

    #[tokio::test]
    async fn every_step_of_a_secrets_life_is_logged_under_one_tag() {
        let app = app(&[], None);
        let (log, _guard) = Log::capture();

        let stored = send(&app, create("?ttl=600&reads=2", 1053)).await;
        let id = stored.id();
        let created = log.events("secret_created");
        assert_eq!(created.len(), 1);
        let item = created[0]["item"].as_str().unwrap().to_owned();
        // Besides what was done, the line says who asked for it: the
        // request, by the id that its answer carries, and its client.
        assert_eq!(
            created[0],
            serde_json::json!({
                "item": item, "size": 1053, "ttl_secs": 600, "reads": 2, "delivered": true,
                "request_id": stored.request_id, "client": PEER,
            })
        );
        // The tag opens nothing: it is no part of the id, nor the id of it.
        assert!(item.len() == 12 && item.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!id.contains(&item));

        let first = send(&app, reveal(&id)).await;
        let second = send(&app, reveal(&id)).await;
        assert_eq!((first.status, second.status), (200, 200));
        assert_ne!(first.request_id, second.request_id);
        assert_eq!(
            log.events("secret_revealed"),
            [
                serde_json::json!({
                    "item": item, "size": 1053, "remaining": 1, "delivered": true,
                    "request_id": first.request_id, "client": PEER,
                }),
                serde_json::json!({
                    "item": item, "size": 1053, "remaining": 0, "delivered": true,
                    "request_id": second.request_id, "client": PEER,
                }),
            ]
        );
        // A miss of an id that is one names the item it looked for; a miss
        // of anything else looked for nothing.
        send(&app, reveal(&id)).await.assert_error(404, "not_found");
        send(&app, reveal("no id"))
            .await
            .assert_error(404, "not_found");
        assert_eq!(
            log.events("reveal_miss"),
            [serde_json::json!({"item": item}), serde_json::json!({})]
        );

        // Unlimited reads are the byte 255, and a delete is logged only
        // when it destroyed something.
        let other = send(&app, create("?reads=unlimited", 29)).await.id();
        assert_eq!(send(&app, reveal(&other)).await.status, 200);
        let destroyed = send(&app, delete(&other)).await;
        assert_eq!(destroyed.status, 204);
        assert_eq!(send(&app, delete(&other)).await.status, 204);
        assert_eq!(send(&app, delete("no id")).await.status, 204);
        let created = log.events("secret_created");
        let other_item = created[1]["item"].as_str().unwrap().to_owned();
        assert_ne!(other_item, item);
        assert_eq!(created[1]["reads"], 255);
        assert_eq!(created[1]["ttl_secs"], 86_400);
        assert_eq!(log.events("secret_revealed")[2]["remaining"], 255);
        // The line of the delete that destroyed the item names that
        // request, and not one of the two that found nothing.
        assert_eq!(
            log.events("secret_deleted"),
            [serde_json::json!({
                "item": other_item, "request_id": destroyed.request_id, "client": PEER,
            })]
        );

        assert_eq!(
            log.names(),
            [
                "secret_created",
                "secret_revealed",
                "secret_revealed",
                "reveal_miss",
                "reveal_miss",
                "secret_created",
                "secret_revealed",
                "secret_deleted",
            ]
        );
        // No line holds an id, whole or in part.
        let text = log.text();
        for id in [&id, &other] {
            assert!(!text.contains(&id[..16]) && !text.contains(&id[16..]));
        }
        // And each of those lines is of the request whose own line has the
        // same id: one `request` line, of the route that does such a thing.
        let requests = log.events("request");
        for (event, route) in [
            ("secret_created", "/api/v1/secrets"),
            ("secret_revealed", "/api/v1/secrets/reveal"),
            ("secret_deleted", "/api/v1/secrets/delete"),
        ] {
            for line in log.events(event) {
                let own: Vec<&Value> = requests
                    .iter()
                    .filter(|request| request["request_id"] == line["request_id"])
                    .collect();
                assert_eq!(own.len(), 1, "{event}");
                assert_eq!(own[0]["route"], route);
                assert_eq!(own[0]["client"], line["client"]);
            }
        }
    }

    /// What was done to a secret is on record with who asked for it,
    /// whatever becomes of the `request` lines. Those are under a budget
    /// that every refused request of anybody uses up, and here the log has
    /// no budget at all: not one `request` line is written. The lines of
    /// the create, the reveal and the delete are, and each names its
    /// request, by the id that the client was given, and its client.
    #[tokio::test(start_paused = true)]
    async fn the_lines_of_a_secret_say_who_asked_when_no_request_line_is_written() {
        // Behind a proxy the client is the one that the proxy names.
        let behind_a_proxy = [
            ("ST_LISTEN", "0.0.0.0:8080"),
            ("ST_TRUSTED_PROXIES", "203.0.113.0/24"),
        ];
        let not_logged = [("ST_LOG_CLIENT_IP", "false")];
        let named = "198.51.100.9";
        let defaults: &[(&str, &str)] = &[];
        for (settings, client) in [
            (defaults, Some(PEER)),
            (&behind_a_proxy[..], Some(named)),
            (&not_logged[..], None),
        ] {
            let app = app(settings, None);
            let log = Log::default();
            let writer = log.clone();
            let subscriber = telemetry::capture(move || writer.clone(), 0);
            let _guard = tracing::subscriber::set_default(subscriber);
            let through = |mut request: Request| {
                let forwarded = HeaderValue::from_static("192.0.2.200, 198.51.100.9");
                request.headers_mut().insert("x-forwarded-for", forwarded);
                request
            };

            let stored = send(&app, through(create("?reads=unlimited", 64))).await;
            let id = stored.id();
            let opened = send(&app, through(reveal(&id))).await;
            let destroyed = send(&app, through(delete(&id))).await;
            assert_eq!((opened.status, destroyed.status), (200, 204));

            assert_eq!(
                log.names(),
                ["secret_created", "secret_revealed", "secret_deleted"]
            );
            assert_eq!(log.events("request"), [] as [Value; 0]);
            let lines = log.lines();
            for (line, answer) in lines.iter().zip([&stored, &opened, &destroyed]) {
                assert_eq!(line["request_id"], answer.request_id, "{line}");
                assert_eq!(line.get("client"), client.map(Value::from).as_ref());
            }
            assert_eq!(log.text().contains(PEER), client == Some(PEER));
            assert_eq!(log.text().contains(named), client == Some(named));
            // What the client wrote into the header itself is nowhere.
            assert!(!log.text().contains("192.0.2.200"));
        }
    }

    // ----- a store that fails -----

    /// The tag of the item that [`AN_ID`] is the id of.
    fn the_item() -> String {
        let id = SecretId::parse(AN_ID).unwrap();
        id.store_key().item_tag().to_string()
    }

    /// The one line of a store operation that failed, of the event `event`,
    /// as it has to be for the operation `op` and the kind `kind`. It names
    /// the item: for a reveal and a delete that is the item of the id that
    /// was asked for, and for a create it is that of an id which the
    /// service drew and told nobody.
    ///
    /// The line of an operation of which nothing is known says who asked
    /// for it as well, like the lines of what was done to a secret: the
    /// request, whose id `request_id` is, and its client. The line of one
    /// that was not carried out does not, and nothing is lost with that:
    /// no secret was touched.
    #[track_caller]
    fn assert_names_its_item(log: &Log, event: &str, op: &str, kind: &str, request_id: &str) {
        let lines = log.events(event);
        assert_eq!(lines.len(), 1, "{op} {kind}");
        let item = lines[0]["item"].as_str().unwrap();
        assert!(item.len() == 12 && item.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let expected = if event == "store_unanswered" {
            serde_json::json!({
                "op": op, "kind": kind, "item": item, "request_id": request_id, "client": PEER,
            })
        } else {
            serde_json::json!({"op": op, "kind": kind, "item": item})
        };
        assert_eq!(lines[0], expected, "{op} {kind}");
        if op != "put" {
            assert_eq!(item, the_item(), "{op} {kind}");
        }
    }

    /// Every failure of the store, for every operation: the answer, the one
    /// line that is logged for it, and that nothing is said to have happened
    /// to a secret. The line names the item that the operation was about,
    /// and it is another line where the operation was sent and nothing says
    /// what became of it: a read may then be used up.
    ///
    /// `503 unavailable` comes with `Retry-After`, but for the one case in
    /// which trying again can cost something: a reveal whose take was sent
    /// and not answered. Sent again, it uses a second view, or finds
    /// nothing where the first take has used the last.
    #[tokio::test]
    async fn a_failing_store_is_answered_by_the_kind_of_its_failure() {
        use StoreErrorKind::{Auth, Connection, Protocol, Server, Timeout};
        let not_carried_out = "store_error";
        let nobody_knows = "store_unanswered";
        let failures = [
            (StoreError::Full, 507, "storage_full", None),
            (
                StoreError::Conflict,
                500,
                "internal",
                Some((not_carried_out, "conflict")),
            ),
            (
                StoreError::Unavailable(Connection),
                503,
                "unavailable",
                Some((not_carried_out, "connection")),
            ),
            (
                StoreError::Unavailable(Server),
                503,
                "unavailable",
                Some((not_carried_out, "server")),
            ),
            (
                StoreError::Unavailable(Timeout),
                503,
                "unavailable",
                Some((not_carried_out, "timeout")),
            ),
            (
                StoreError::Fatal(Auth),
                503,
                "unavailable",
                Some((not_carried_out, "auth")),
            ),
            (
                StoreError::Fatal(Protocol),
                503,
                "unavailable",
                Some((not_carried_out, "protocol")),
            ),
            (
                StoreError::Unanswered(Timeout),
                503,
                "unavailable",
                Some((nobody_knows, "timeout")),
            ),
            (
                StoreError::Unanswered(Connection),
                503,
                "unavailable",
                Some((nobody_knows, "connection")),
            ),
            (
                StoreError::Unanswered(Protocol),
                503,
                "unavailable",
                Some((nobody_knows, "protocol")),
            ),
        ];
        for (error, status, code, line) in failures {
            let app = app(&[], Some(Failure::Error(error)));
            for (op, request) in operations() {
                let (log, _guard) = Log::capture();
                let reply = send(&app, request).await;
                reply.assert_error(status, code);
                let may_have_used_a_view =
                    op == "take" && matches!(error, StoreError::Unanswered(_));
                let invites = code == "unavailable" && !may_have_used_a_view;
                let retry_after = invites.then_some("5");
                assert_eq!(reply.retry_after.as_deref(), retry_after, "{error:?} {op}");
                match line {
                    Some((event, kind)) => {
                        assert_eq!(log.names(), [event], "{error:?} {op}");
                        assert_names_its_item(&log, event, op, kind, &reply.request_id);
                    }
                    None => assert_eq!(log.names(), ["store_full"], "{error:?} {op}"),
                }
                // The request's own line carries the same code.
                let request = &log.events("request")[0];
                assert_eq!(
                    (&request["status"], &request["error"]),
                    (&status.into(), &code.into())
                );
            }
        }
    }

    /// A put or a take whose request has gone when the store comes to send
    /// it is not sent, where the store is one that makes its operations
    /// wait: nobody is left to hand the secret to, and a take would use a
    /// view up for nobody. The store is told who waits by the answer of the
    /// task, whose receiving end goes with the request.
    ///
    /// Nothing has failed then, and nothing was used. So no line of the
    /// store is written, which is also every count of an error of the store:
    /// they are counted where their lines are written. The line of the
    /// request that was given up is the record. And whatever an upload held
    /// is given back, as by every put that stored nothing.
    #[tokio::test]
    async fn a_put_or_a_take_whose_request_has_gone_is_not_sent_and_is_no_failure() {
        let down = StoreError::Unavailable(StoreErrorKind::Connection);
        let state = state(&TIGHT, Some(Failure::IfAwaited(down)));
        let app = router(Arc::clone(&state));
        // More often than there is room in flight, than one client has
        // slots, and than the hour has uploads.
        for round in 1..=6 {
            let (log, _guard) = Log::capture();
            poll_once_and_drop(app.clone().oneshot(create("", 1024))).await;
            poll_once_and_drop(app.clone().oneshot(reveal(AN_ID))).await;
            // The two store tasks run to their end.
            tokio::task::yield_now().await;
            assert_eq!(state.store().calls(), 2 * round);
            assert_eq!(log.names(), [] as [&str; 0]);
            let given_up = log.events("request");
            assert_eq!(given_up.len(), 2);
            for line in given_up {
                assert_eq!(line["error"], "cancelled");
            }
        }

        // The same store for a request that waits: its operation is sent,
        // and what became of it is on record and in the answer. That
        // either gets as far as the store shows that the six before it
        // have given everything back.
        for (op, request) in [("put", create("", 1024)), ("take", reveal(AN_ID))] {
            let (log, _guard) = Log::capture();
            let reply = send(&app, request).await;
            reply.assert_error(503, "unavailable");
            assert_eq!(reply.retry_after.as_deref(), Some("5"));
            assert_eq!(log.names(), ["store_error"]);
            assert_names_its_item(&log, "store_error", op, "connection", &reply.request_id);
        }
        assert_eq!(state.store().calls(), 14);
    }

    /// The answer of an operation that was not sent for want of anybody to
    /// wait for it, should it ever reach somebody: the store was not
    /// reached, so it is `503 unavailable` like every operation that was
    /// not carried out, with the invitation to try again, and with no line
    /// of a failure.
    #[tokio::test]
    async fn an_operation_that_was_not_sent_because_nobody_waited_is_no_error_of_the_store() {
        let app = app(&[], Some(Failure::Error(StoreError::Abandoned)));
        for (op, request) in operations() {
            let (log, _guard) = Log::capture();
            let reply = send(&app, request).await;
            reply.assert_error(503, "unavailable");
            assert_eq!(reply.retry_after.as_deref(), Some("5"), "{op}");
            assert_eq!(log.names(), [] as [&str; 0], "{op}");
        }
    }

    /// The line of an operation of which nothing is known is written
    /// whatever the budget of the log has left: for a take it may be all
    /// that is ever known of a read. The line of an operation that was not
    /// carried out can be dropped, like every line that a client can cause
    /// at will.
    #[tokio::test]
    async fn the_line_of_a_take_that_may_have_used_a_read_is_never_suppressed() {
        let unanswered = StoreError::Unanswered(StoreErrorKind::Timeout);
        let not_sent = StoreError::Unavailable(StoreErrorKind::Timeout);
        for (error, written) in [(unanswered, 3), (not_sent, 0)] {
            let app = app(&[], Some(Failure::Error(error)));
            let log = Log::default();
            let writer = log.clone();
            // A log without any budget: whatever has one is dropped.
            let subscriber = telemetry::capture(move || writer.clone(), 0);
            let _guard = tracing::subscriber::set_default(subscriber);
            let mut answered = Vec::new();
            for _ in 0..3 {
                let reply = send(&app, reveal(AN_ID)).await;
                reply.assert_error(503, "unavailable");
                answered.push(reply.request_id);
            }
            let lines = log.lines();
            assert_eq!(lines.len(), written, "{error:?}");
            for (line, request_id) in lines.iter().zip(&answered) {
                assert_eq!(line["event"], "store_unanswered");
                assert_eq!(line["op"], "take");
                assert_eq!(line["item"], the_item());
                // No `request` line was written here, and this one says
                // by itself who asked.
                assert_eq!(line["request_id"], *request_id);
                assert_eq!(line["client"], PEER);
            }
        }
    }

    /// A store keeps to its own time, and this is what becomes of one that
    /// does not: the call is given up when the time is over that an
    /// operation has in all, for its turn and for itself. Nothing is known
    /// of the operation then, and the line says so. For a reveal that is a
    /// take which may have used a view, so its answer invites nobody to
    /// send it again.
    #[tokio::test(start_paused = true)]
    async fn a_store_that_does_not_answer_is_given_up_after_the_time_of_an_operation() {
        let app = app(&[], Some(Failure::Hang));
        for (op, request) in operations() {
            let (log, _guard) = Log::capture();
            let started = Instant::now();
            let reply = send(&app, request).await;
            reply.assert_error(503, "unavailable");
            let retry_after = (op != "take").then_some("5");
            assert_eq!(reply.retry_after.as_deref(), retry_after, "{op}");
            // 5 s, and the largest blob at 4 MiB/s: 2.5 s for 10 MiB. And
            // as long again for a turn. That is before the request's own
            // deadline, so the client is told.
            assert_eq!(started.elapsed(), Duration::from_secs(15), "{op}");
            assert_eq!(log.names(), ["store_unanswered"]);
            assert_names_its_item(&log, "store_unanswered", op, "timeout", &reply.request_id);
        }
    }

    #[tokio::test]
    async fn a_store_task_that_panics_is_a_500() {
        let app = app(&[], Some(Failure::Panic));
        for (op, request) in operations() {
            let (log, _guard) = Log::capture();
            let reply = send(&app, request).await;
            reply.assert_error(500, "internal");
            assert_eq!(reply.retry_after, None);
            // Whatever else is running in this process may have the panic
            // hook that logs a line of its own at this moment. How far the
            // operation had come when its task panicked is not known.
            assert_names_its_item(&log, "store_unanswered", op, "internal", &reply.request_id);
            let request = &log.events("request")[0];
            assert_eq!(request["error"], "internal");
            assert!(!log.text().contains("told to panic"));
        }
    }

    /// Nothing is ever tried again, whatever went wrong: a write that is
    /// repeated is how a secret that was read comes back. A client cannot
    /// tell, because a second attempt fails like the first. So the count is
    /// taken where the attempts arrive, in the store.
    #[tokio::test(start_paused = true)]
    async fn a_store_call_that_fails_is_made_exactly_once() {
        use StoreErrorKind::{Auth, Connection, Timeout};
        let failures = [
            Failure::Error(StoreError::Full),
            Failure::Error(StoreError::Conflict),
            Failure::Error(StoreError::Unavailable(Connection)),
            Failure::Error(StoreError::Unanswered(Timeout)),
            Failure::Error(StoreError::Fatal(Auth)),
            Failure::Hang,
            Failure::Panic,
        ];
        for failure in failures {
            let state = state(&[], Some(failure));
            let app = router(Arc::clone(&state));
            assert_eq!(state.store().calls(), 0);
            for (asked, (op, request)) in (1..).zip(operations()) {
                let reply = send(&app, request).await;
                assert!(reply.status >= 500, "{failure:?} {op}");
                assert_eq!(state.store().calls(), asked, "{failure:?} {op}");
            }
        }
    }

    /// Whatever a request held, a store call that fails gives it back before
    /// the client has its answer: the in-flight bytes, the transfer slot,
    /// and for an upload its reservation, which only a stored secret keeps.
    #[tokio::test(start_paused = true)]
    async fn a_failed_store_call_gives_everything_back() {
        let unavailable = StoreError::Unavailable(StoreErrorKind::Connection);
        let unanswered = StoreError::Unanswered(StoreErrorKind::Connection);
        let failures = [
            (Failure::Error(StoreError::Full), 507, "storage_full"),
            (Failure::Error(StoreError::Conflict), 500, "internal"),
            (Failure::Error(unavailable), 503, "unavailable"),
            (Failure::Error(unanswered), 503, "unavailable"),
            (Failure::Hang, 503, "unavailable"),
            (Failure::Panic, 500, "internal"),
        ];
        for (failure, status, code) in failures {
            let app = app(&TIGHT, Some(failure));
            // More requests than there are transfer slots, each as large as
            // the whole budget in flight and the whole hour's uploads.
            for _ in 0..6 {
                let reply = send(&app, create("", 1024)).await;
                reply.assert_error(status, code);
                let reply = send(&app, reveal(AN_ID)).await;
                reply.assert_error(status, code);
            }
        }
    }

    /// A delete is confirmed only on the store's word.
    #[tokio::test]
    async fn a_delete_is_confirmed_only_if_the_store_confirmed_it() {
        let down = StoreError::Unavailable(StoreErrorKind::Connection);
        let failing = app(&[], Some(Failure::Error(down)));
        send(&failing, delete(AN_ID))
            .await
            .assert_error(503, "unavailable");
        // An id that is none never reaches the store, so there is nothing
        // that could fail.
        assert_eq!(send(&failing, delete("no id")).await.status, 204);
        send(&failing, reveal("no id"))
            .await
            .assert_error(404, "not_found");

        let working = app(&[], None);
        let id = send(&working, create("", 64)).await.id();
        for id in [&id, AN_ID, "no id"] {
            let reply = send(&working, delete(id)).await;
            assert_eq!((reply.status, reply.text()), (204, ""));
        }
        send(&working, reveal(&id))
            .await
            .assert_error(404, "not_found");
    }

    // ----- a client that goes away -----

    /// The store operation of a request that is dropped runs to its end and
    /// is logged, with `delivered` false. Here it is a create: the request
    /// is dropped while its store task waits to run.
    #[tokio::test(start_paused = true)]
    async fn a_create_whose_request_is_dropped_is_still_stored_and_logged() {
        let state = state(&TIGHT, None);
        let app = router(Arc::clone(&state));
        let items = || state.store().items_lost_at_shutdown().unwrap();

        let (log, guard) = Log::capture();
        poll_once_and_drop(app.clone().oneshot(create("?ttl=60&reads=3", 1024))).await;
        assert_eq!((items(), log.names().len()), (0, 0));
        tokio::task::yield_now().await;
        assert_eq!(items(), 1);
        let created = log.events("secret_created");
        assert_eq!(created.len(), 1);
        let item = created[0]["item"].clone();
        // The requester has gone, and the line still says who it was: the
        // request whose own line says that it was given up, and its client.
        let given_up = &log.events("request")[0];
        assert_eq!(given_up["error"], "cancelled");
        assert_eq!(
            created[0],
            serde_json::json!({
                "item": item, "size": 1024, "ttl_secs": 60, "reads": 3, "delivered": false,
                "request_id": given_up["request_id"], "client": PEER,
            })
        );
        drop(guard);

        // It is stored, so it is charged: the hour's one upload is used,
        // though nobody was told the id. What it held in flight is free, or
        // this upload would be refused as `busy` before the limit was asked.
        let reply = send(&app, create("", 1024)).await;
        reply.assert_error(429, "rate_limited");
        assert_eq!(reply.retry_after.as_deref(), Some("3600"));
    }

    /// A read that nobody received is still a read that was used, and it
    /// is on record.
    #[tokio::test]
    async fn a_reveal_whose_request_is_dropped_still_uses_the_read_and_is_logged() {
        let app = app(&TIGHT, None);
        let id = send(&app, create("?reads=1", 1024)).await.id();
        let (log, guard) = Log::capture();
        poll_once_and_drop(app.clone().oneshot(reveal(&id))).await;
        assert_eq!(log.names().len(), 0);
        tokio::task::yield_now().await;
        let revealed = log.events("secret_revealed");
        assert_eq!(revealed.len(), 1);
        assert_eq!(revealed[0]["delivered"], false);
        assert_eq!(revealed[0]["remaining"], 0);
        assert_eq!(revealed[0]["size"], 1024);
        // Who used the read up is on record, though nobody was handed it.
        let given_up = &log.events("request")[0];
        assert_eq!(given_up["error"], "cancelled");
        assert_eq!(revealed[0]["request_id"], given_up["request_id"]);
        assert_eq!(revealed[0]["client"], PEER);
        drop(guard);
        // The read is gone, and the blob that nobody took holds nothing:
        // the next reveal is a miss, not `busy`, however often it is tried.
        for _ in 0..6 {
            let reply = send(&app, reveal(&id)).await;
            reply.assert_error(404, "not_found");
        }
    }

    /// The store can answer a request that is still there and that is then
    /// dropped before it looks: its client has closed its sending side, or
    /// its connection has run out of time. The answer was sent, and nobody
    /// took it. For a reveal that is a read which is used and a blob which
    /// nobody has, and the log must not say that it was delivered.
    #[tokio::test]
    async fn a_reveal_that_is_dropped_with_its_answer_waiting_is_logged_as_not_delivered() {
        let app = app(&TIGHT, None);
        let id = send(&app, create("?reads=1", 1024)).await.id();
        let (log, guard) = Log::capture();
        let waiting = begun(app.clone().oneshot(reveal(&id))).await;
        // The store task runs to its end: the read is taken, and the blob
        // is sent to a request that is there to take it.
        tokio::task::yield_now().await;
        // The blob waits for the request with all that it holds: there is
        // no room in flight for another one.
        send(&app, reveal(AN_ID)).await.assert_error(503, "busy");
        // Whether it is delivered is not known yet, and nothing says so.
        assert_eq!(log.names(), [] as [&str; 0]);

        drop(waiting);
        assert_eq!(log.names(), ["secret_revealed"]);
        let cancelled = log.events("request").pop().unwrap();
        assert_eq!(cancelled["error"], "cancelled");
        assert_eq!(
            log.events("secret_revealed"),
            [serde_json::json!({
                "item": log.events("secret_revealed")[0]["item"],
                "size": 1024,
                "remaining": 0,
                "delivered": false,
                "request_id": cancelled["request_id"],
                "client": PEER,
            })]
        );
        drop(guard);
        // The read is gone, and the blob that nobody took holds nothing:
        // the next reveal is a miss, not `busy`, however often it is tried.
        for _ in 0..6 {
            let reply = send(&app, reveal(&id)).await;
            reply.assert_error(404, "not_found");
        }
    }

    /// The same for a create: the secret is stored, its id was on its way to
    /// a request that was dropped before it took it, and nobody knows the id.
    #[tokio::test]
    async fn a_create_that_is_dropped_with_its_answer_waiting_is_logged_as_not_delivered() {
        let state = state(&TIGHT, None);
        let app = router(Arc::clone(&state));
        let items = || state.store().items_lost_at_shutdown().unwrap();
        let (log, _guard) = Log::capture();
        let waiting = begun(app.clone().oneshot(create("?ttl=60&reads=3", 1024))).await;
        // The store task runs to its end: the secret is stored, and the
        // answer is sent to a request that is there to take it.
        tokio::task::yield_now().await;
        assert_eq!(items(), 1);
        assert_eq!(log.names(), [] as [&str; 0]);

        drop(waiting);
        let created = log.events("secret_created");
        assert_eq!(created.len(), 1);
        let cancelled = &log.events("request")[0];
        assert_eq!(cancelled["error"], "cancelled");
        assert_eq!(
            created[0],
            serde_json::json!({
                "item": created[0]["item"],
                "size": 1024,
                "ttl_secs": 60,
                "reads": 3,
                "delivered": false,
                "request_id": cancelled["request_id"],
                "client": PEER,
            })
        );
    }

    #[tokio::test]
    async fn a_delete_whose_request_is_dropped_still_destroys_and_is_logged() {
        let app = app(&[], None);
        let id = send(&app, create("?reads=unlimited", 64)).await.id();
        let (log, _guard) = Log::capture();
        poll_once_and_drop(app.clone().oneshot(delete(&id))).await;
        assert_eq!(log.names().len(), 0);
        // The delete runs before the take that this reveal then waits for.
        assert_eq!(send(&app, reveal(&id)).await.status, 404);
        assert_eq!(log.names(), ["secret_deleted", "reveal_miss"]);
        // Who destroyed the item is on record: the request that was given
        // up, which is the first of the two that were logged.
        let given_up = &log.events("request")[0];
        assert_eq!(given_up["error"], "cancelled");
        let deleted = &log.events("secret_deleted")[0];
        assert_eq!(deleted["request_id"], given_up["request_id"]);
        assert_eq!(deleted["client"], PEER);
    }

    // ----- what the end of the process waits for -----

    /// Whether no store operation of a request is in progress at this
    /// moment: what the end of the process waits for, asked once and not
    /// waited for.
    fn no_store_task_is_left(state: &AppState) -> bool {
        let done = std::pin::pin!(state.store_tasks_done());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        done.poll(&mut context).is_ready()
    }

    /// A store operation is counted from the moment its request asks for
    /// it, before its task has run at all, and for as long as the task is
    /// there: its request may be long gone. The end of the process waits
    /// for exactly that, and for every one of them.
    #[tokio::test(start_paused = true)]
    async fn a_store_operation_is_counted_until_its_task_has_ended() {
        let state = state(&[], Some(Failure::Hang));
        let app = router(Arc::clone(&state));
        assert!(no_store_task_is_left(&state));

        // The store never answers, so each operation lasts for the fifteen
        // seconds that one may take in all. The second begins six seconds
        // after the first.
        let started = Instant::now();
        for (_, request) in operations() {
            poll_once_and_drop(app.clone().oneshot(request)).await;
            assert!(!no_store_task_is_left(&state));
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
        // The first has ended by now, and the other two have not.
        assert_eq!(started.elapsed(), Duration::from_secs(18));
        assert!(!no_store_task_is_left(&state));
        state.store_tasks_done().await;
        // The last of the three began after twelve seconds.
        assert_eq!(started.elapsed(), Duration::from_secs(27));
        assert!(no_store_task_is_left(&state));
    }

    /// Once the end of the process waits for the store operations that are
    /// in progress, no other is begun: a request that is still running then
    /// is told that the store is not available, and the store is asked for
    /// nothing. A take that began in that moment would be cut with the
    /// runtime, with its command on its way and no line to say so.
    #[tokio::test(start_paused = true)]
    async fn no_store_operation_is_begun_once_the_end_of_the_process_waits_for_them() {
        let state = state(&[], Some(Failure::Hang));
        let app = router(Arc::clone(&state));
        // One that is in progress when the wait begins is waited for.
        poll_once_and_drop(app.clone().oneshot(reveal(AN_ID))).await;
        tokio::task::yield_now().await;
        assert_eq!(state.store().calls(), 1);

        state.refuse_store_tasks();
        let (log, _guard) = Log::capture();
        for (op, request) in operations() {
            let started = Instant::now();
            let reply = send(&app, request).await;
            reply.assert_error(503, "unavailable");
            // Nothing was sent, a take as little as the others: each may
            // be tried again.
            assert_eq!(reply.retry_after.as_deref(), Some("5"), "{op}");
            // At once, and without a word to the store.
            assert_eq!(started.elapsed(), Duration::ZERO, "{op}");
            assert_eq!(state.store().calls(), 1, "{op}");
        }
        // Nothing was done to any secret, and no store operation failed:
        // each request has its own line, and that is all.
        assert_eq!(log.names(), [] as [&str; 0]);
        assert_eq!(log.events("request").len(), 3);
        // What the wait is for has not grown: the one operation that was
        // in progress, and it ends when that does.
        assert!(!no_store_task_is_left(&state));
        state.store_tasks_done().await;
        assert!(no_store_task_is_left(&state));
    }

    /// A store operation that the store has not answered when the process
    /// ends is cut with the runtime, and says so as it goes: nothing is
    /// known of it, and for a take that is a read which may be used up. The
    /// wait at the end of a process is shorter than the store may take to
    /// answer, and without this line such a read would leave no trace.
    ///
    /// An operation whose task had not begun when the runtime ended has
    /// asked the store for nothing, and has nothing to say.
    #[test]
    fn a_store_operation_that_is_cut_with_the_runtime_says_that_nothing_is_known_of_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let state = state(&[], Some(Failure::Hang));
        let app = router(Arc::clone(&state));
        let (log, _guard) = Log::capture();
        for (_, request) in operations() {
            runtime.block_on(async {
                poll_once_and_drop(app.clone().oneshot(request)).await;
                // The task of the operation gets to run, and asks the store.
                tokio::task::yield_now().await;
            });
        }
        assert_eq!(state.store().calls(), 3);
        // A fourth, whose task never runs.
        runtime.block_on(poll_once_and_drop(app.clone().oneshot(reveal(AN_ID))));
        assert_eq!(log.names(), [] as [&str; 0]);

        // The end of the process.
        drop(runtime);
        assert_eq!(log.names(), ["store_unanswered"; 3]);
        // In whatever order the runtime let go of the three.
        let mut lines = log.events("store_unanswered");
        lines.sort_by_key(|line| line["op"].as_str().map(str::to_owned));
        // Each says who asked for it, though its request has long gone:
        // the request of its route whose own line says that it was given
        // up, and the client of that request.
        let given_up = log.events("request");
        assert_eq!(given_up.len(), 4);
        let routes = [
            "/api/v1/secrets/delete",
            "/api/v1/secrets",
            "/api/v1/secrets/reveal",
        ];
        for ((line, op), route) in lines.iter().zip(["delete", "put", "take"]).zip(routes) {
            assert_eq!(line["op"], op);
            assert_eq!(line["kind"], "timeout");
            assert_eq!(line["item"].as_str().map(str::len), Some(12));
            // The first request of that route: the fourth request, whose
            // task never ran, is a second reveal.
            let request = given_up.iter().find(|request| request["route"] == route);
            assert_eq!(line["request_id"], request.unwrap()["request_id"], "{op}");
            assert_eq!(line["client"], PEER, "{op}");
        }
        assert_eq!(
            (&lines[0]["item"], &lines[2]["item"]),
            (&the_item().into(), &the_item().into())
        );
        assert_eq!(state.store().calls(), 3);
    }

    /// The same for a store that works: the gate is what refuses, not the
    /// store, and nothing is stored or read behind it.
    #[tokio::test]
    async fn a_request_that_comes_after_the_end_has_begun_changes_nothing_in_the_store() {
        let state = state(&TIGHT, None);
        let app = router(Arc::clone(&state));
        let items = || state.store().items_lost_at_shutdown().unwrap();
        let id = send(&app, create("?reads=1", 1024)).await.id();
        assert_eq!(items(), 1);

        state.refuse_store_tasks();
        // More often than there is room in flight for a blob: whatever a
        // request held when it was refused, it has given back.
        for _ in 0..6 {
            send(&app, reveal(&id))
                .await
                .assert_error(503, "unavailable");
            send(&app, delete(&id))
                .await
                .assert_error(503, "unavailable");
        }
        // The secret is as it was, with its one read.
        assert_eq!(items(), 1);
    }

    /// An operation that the store answers at once is no longer counted
    /// when its request has its answer.
    #[tokio::test]
    async fn a_store_operation_that_has_been_answered_is_no_longer_counted() {
        let state = state(&[], None);
        let app = router(Arc::clone(&state));
        let id = send(&app, create("", 64)).await.id();
        assert!(no_store_task_is_left(&state));
        assert_eq!(send(&app, reveal(&id)).await.status, 200);
        assert!(no_store_task_is_left(&state));
        assert_eq!(send(&app, delete(&id)).await.status, 204);
        assert!(no_store_task_is_left(&state));
    }

    /// A task that panics is gone, and is not waited for.
    #[tokio::test]
    async fn a_store_task_that_panics_is_no_longer_counted() {
        let state = state(&[], Some(Failure::Panic));
        let app = router(Arc::clone(&state));
        for (_, request) in operations() {
            send(&app, request).await.assert_error(500, "internal");
            assert!(no_store_task_is_left(&state));
        }
    }

    /// Nor is one that went with its runtime, which is how a task ends
    /// that the process did not wait for any longer.
    #[test]
    fn a_store_task_that_is_dropped_with_its_runtime_is_no_longer_counted() {
        let state = state(&[], Some(Failure::Hang));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let app = router(Arc::clone(&state));
            for (_, request) in operations() {
                poll_once_and_drop(app.clone().oneshot(request)).await;
            }
            // Each task has begun, and waits for a store that says nothing.
            tokio::task::yield_now().await;
            assert_eq!(state.store().calls(), 3);
            assert!(!no_store_task_is_left(&state));
        });
        drop(runtime);
        assert!(no_store_task_is_left(&state));
    }

    /// A request whose client is still there is told `delivered`, and one
    /// that fails is not logged as a secret at all.
    #[tokio::test]
    async fn a_failed_create_is_not_logged_as_a_secret() {
        let app = app(&TIGHT, None);
        let (log, _guard) = Log::capture();
        let mut wrong_version = blob(64);
        wrong_version[0] = 0x02;
        let request = post("/api/v1/secrets", OCTET_STREAM, wrong_version);
        send(&app, request).await.assert_error(400, "bad_request");
        send(&app, create("?ttl=1", 64))
            .await
            .assert_error(400, "bad_request");
        assert_eq!(log.names(), [] as [&str; 0]);
        let reply = send(&app, create("", 64)).await;
        assert_eq!(reply.status, 201);
        assert_eq!(reply.reads_remaining, None);
        assert_eq!(log.names(), ["secret_created"]);
    }
}
