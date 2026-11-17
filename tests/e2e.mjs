// End-to-end test: the real binary, driven the way a client drives it.
//
//   node tests/e2e.mjs
//
// Without E2E_ORIGIN the test starts the binary itself (tests/support.mjs says how it is found):
// one main instance with the per-client limits switched off, and short-lived instances with
// small limits for the checks that need them. Each gets a clean environment and a port that the
// system picks, and everything it writes to standard output and standard error is collected.
// Each has a listener for its metrics as well (ST_METRICS_LISTEN), and what it has counted is
// read there before it is ended.
// All of them keep their secrets in memory: the Redis backend is tested by the Rust tests
// (tests/store_contract.rs, tests/cli.rs), against a real server.
// With E2E_ORIGIN the test talks to the instance that already runs at that origin. It then runs
// sections B to F only and says what it skips: the rest needs the server's output or settings.
//
// With E2E_TLS_CERT and E2E_TLS_KEY (tests/support.mjs) the instances that the test starts serve
// TLS themselves, with the binary's own TLS, and are reached as https://localhost:<port>. Every
// check of the plain run is made over TLS, the answers of every instance carry
// Strict-Transport-Security, every instance says tls_loaded after its startup line, the secret
// numbers of the keys are among the values that no output may hold (section H), and section T
// is added. The certificates are throwaway ones from a CA of one's own. In a new, empty
// directory:
//
//   openssl req -newkey rsa:2048 -nodes -keyout ca.key -out ca.csr -subj "/CN=throwaway test CA"
//   printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext
//   openssl x509 -req -in ca.csr -signkey ca.key -days 2 -extfile ca.ext -out ca.pem
//   printf 'subjectAltName=DNS:localhost\n' > leaf.ext
//   for name in first renewed; do
//     openssl req -newkey rsa:2048 -nodes -keyout $name.key -out $name.csr -subj "/CN=localhost"
//     openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out $name.pem
//   done
//
// and then, in the checkout, with the path of that directory as $tls:
//
//   E2E_TLS_CERT=$tls/first.pem E2E_TLS_KEY=$tls/first.key \
//   E2E_TLS_RENEWED_CERT=$tls/renewed.pem E2E_TLS_RENEWED_KEY=$tls/renewed.key \
//   NODE_EXTRA_CA_CERTS=$tls/ca.pem node tests/e2e.mjs
//
// The second certificate is what a renewal brings: the instance of one check is started with
// the first, is given the second in its place, and is sent SIGHUP. It comes in two files of
// its own, like the first, because that is what a renewal is: the test can then put the new
// pair where the old one was in one step, as a renewal should, and tell the two certificates
// apart on the wire. NODE_EXTRA_CA_CERTS is how Node comes to accept them, and the only way.
//
//   A  the binary: --version, the hash of the embedded pages against web/, and the defaults of
//      the plan as "check" prints them
//   B  static files: every file under web/, byte for byte, with its content type; the 404 page
//   C  response headers: the set of the plan, on every kind of response
//   D  the reference client (examples/st.mjs), as a library and as a command. What it stores is
//      opened a second time here, with node:crypto and nothing of web/assets/crypto.mjs, and it
//      is given a file that another client sealed under a hostile name
//   E  the API with raw requests: every refusal, and what a refusal must not change
//   F  real time: an item with ttl=60 counts down and is gone after its 60 seconds
//   G  limits and bounds, each on an instance of its own: 429 for reveals and for uploads, 507,
//      403 create_not_allowed with every form of X-Forwarded-For, the bounds an operator sets,
//      and the connections that one client may hold of those that the instance serves
//   H  the server's output: JSON lines only, each with the fields of its event and no other,
//      the events that must occur, a request line for every answer, for every create, reveal
//      and delete the line that says who asked for it, no id, key, link, secret or canary in
//      any line, in any encoding, none in the metrics either, and no file in the directory it
//      ran in
//   I  the end: SIGTERM gives exit code 0, a wrong setting 2, a taken port 1
//   T  only with E2E_TLS_CERT and E2E_TLS_KEY, what the binary's own TLS has to do: TLS 1.3 and
//      1.2 and nothing older; the certificate that it was given; HTTP/1.1 as the only protocol,
//      so that a client which offers only h2 is refused in the handshake; no HTTP answer to a
//      client that speaks no TLS, which is counted and not logged; the listener that sends
//      plain HTTP on to HTTPS (ST_HTTP_REDIRECT_LISTEN), with nothing of a request in where it
//      sends; and a renewed certificate after SIGHUP, served by the process that was there.
//      And what the reference client has to do about a certificate: it sends no request to an
//      instance whose certificate it has no reason to believe (no CA named for it, or the
//      instance asked under a name that the certificate is not for), and none to an https
//      address while the environment switches the checking of certificates off
//
// Rules this file keeps:
// - Nothing secret is printed. A failure never shows a link, a key, an id or content: values
//   are compared, and a message says that they differed and how long they were. A name that
//   the server chose (of a header, of a field in its log) is printed only if it is on a fixed
//   list: an id would pass for a name by its looks.
// - The source is ASCII. Characters outside it are written as escapes, the one that reverses
//   the direction of text among them: it must not be able to hide what a line says.
// - Nothing waits a fixed time where an event can be awaited, and every wait has a timeout.
//   The waits for real time are those of section F: its item is created first, looked at a
//   second time a few seconds later, and checked last. A slow run does not lose the check that
//   the item counts down: it is made early, and what cannot be checked fails.
// - When the instance under test has ended, or has left three requests in a row without an
//   answer, the run gives up: the checks that are left fail at once and wait for nothing.
// - Requests go one after the other and at most 25 a second. A client may have four transfers
//   in progress, and the server writes at most 100 access-log lines a second: this test stays
//   below both, so every request has its log line and section H can hold the log to account.
// - Against E2E_ORIGIN the default limits apply (60 reveals or deletes a minute, 40 MiB of
//   uploads an hour). A run sends at most 40 requests to reveal and delete and is charged at
//   most 20 MiB; the last check holds the run to that.

import { spawn } from 'node:child_process';
import { X509Certificate, createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, renameSync, symlinkSync } from 'node:fs';
import net from 'node:net';
import { join } from 'node:path';
import tls from 'node:tls';

import { destroy, receive, send } from '../examples/st.mjs';
import {
  Failure,
  Hidden,
  PIECE,
  ROOT,
  TimedOut,
  WEB,
  bytesOf,
  check,
  cleanUp,
  createRun,
  describeBinary,
  describeError,
  errorCode,
  fail,
  filesIn,
  findBinary,
  givenOrigin,
  givenRenewedTls,
  givenTls,
  runBinary,
  sha256Hex,
  startInstance,
  tempDir,
  tlsSettings,
  trackProcess,
  untilClock,
  withTimeout,
} from './support.mjs';

// ---------------------------------------------------------------------------------------------
// What the specification fixes
// ---------------------------------------------------------------------------------------------

const KIB = 1024;
const MIB = 1024 * KIB;

// Plan, "Response headers": every response the router produces carries these, with these values.
const FIXED_HEADERS = [
  [
    'content-security-policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
      "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
  ],
  ['x-content-type-options', 'nosniff'],
  ['referrer-policy', 'no-referrer'],
  ['x-frame-options', 'DENY'],
  ['cross-origin-opener-policy', 'same-origin'],
  ['cross-origin-resource-policy', 'same-origin'],
  ['permissions-policy', 'camera=(), microphone=(), geolocation=()'],
  ['x-robots-tag', 'noindex, nofollow'],
  ['cache-control', 'no-store, no-transform'],
];
const STRICT_TRANSPORT_SECURITY = 'max-age=63072000';

// Every header the service itself sends. An instance that this test started may send no other:
// a new header has to be added here on purpose. (Behind E2E_ORIGIN a proxy may add its own.)
const KNOWN_HEADERS = new Set([
  ...FIXED_HEADERS.map(([name]) => name),
  'strict-transport-security',
  'x-request-id',
  'content-type',
  'content-length',
  'connection',
  'date',
  'allow',
  'retry-after',
  'x-reads-remaining',
  'x-expires-in',
]);

// Names of headers that a message of this test may print, beside those above: what servers
// and proxies commonly send. The name of any other header was chosen by the other side and is
// not printed, only counted: a name can be made of anything, an id of this run included.
const HEADERS_WITH_A_NAME = new Set([
  ...KNOWN_HEADERS,
  'set-cookie',
  'content-encoding',
  'transfer-encoding',
  'access-control-allow-origin',
  'access-control-allow-credentials',
  'access-control-allow-headers',
  'access-control-allow-methods',
  'access-control-expose-headers',
  'access-control-max-age',
  'server',
  'via',
  'vary',
  'age',
  'etag',
  'expires',
  'pragma',
  'last-modified',
  'accept-ranges',
  'keep-alive',
  'location',
  'alt-svc',
  'content-disposition',
  'content-language',
  'x-powered-by',
  'x-xss-protection',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-cache',
]);

// docs/PROTOCOL.md, "Error codes".
const ERROR_CODES = new Set([
  'bad_request',
  'forbidden',
  'create_not_allowed',
  'not_found',
  'method_not_allowed',
  'timeout',
  'length_required',
  'too_large',
  'unsupported_media_type',
  'rate_limited',
  'busy',
  'unavailable',
  'storage_full',
  'internal',
]);

const CONFIG = '/api/v1/config';
const CREATE = '/api/v1/secrets';
const REVEAL = '/api/v1/secrets/reveal';
const DELETE = '/api/v1/secrets/delete';
const API_ROUTES = new Set([CONFIG, CREATE, REVEAL, DELETE, '/healthz', '/readyz']);

const OCTETS = ['Content-Type', 'application/octet-stream'];
const JSON_TYPE = ['Content-Type', 'application/json'];

// The content type of each kind of file under web/.
const CONTENT_TYPES = {
  html: 'text/html; charset=utf-8',
  css: 'text/css; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8',
  txt: 'text/plain; charset=utf-8',
  ico: 'image/x-icon',
  png: 'image/png',
};

// Section H: every one of these events has to occur in the run, on some instance. The list is
// spelled out so that the check cannot pass because nothing was written.
const EVENTS_OF_A_RUN = [
  'startup',
  'store_warning',
  'request',
  'secret_created',
  'secret_revealed',
  'reveal_miss',
  'secret_deleted',
  'rate_limited',
  'connection_dropped',
  'store_full',
  'shutdown_started',
  'shutdown_complete',
];
// Events that mean the service itself was in trouble. None may occur.
const EVENTS_OF_TROUBLE = ['panic', 'store_error', 'store_unanswered', 'store_down', 'accept_error', 'tls_reload_failed'];
// Every event of the plan ("Logging and observability"). The name of an event is printed in
// a message only if it is one of these: the service wrote it, and could have written anything.
const EVENTS_OF_THE_PLAN = new Set([
  ...EVENTS_OF_A_RUN,
  ...EVENTS_OF_TROUBLE,
  'config_error',
  'store_up',
  'tls_loaded',
  'client_ip_unresolved',
  'log_suppressed',
]);
/** The name of an event for a message, if the plan has such an event. */
const eventName = (value) => (EVENTS_OF_THE_PLAN.has(value) ? value : 'an event that the plan does not have');

// What the smallest upload costs of a client's hourly allowance (src/limits.rs). Only the
// budget of a run against E2E_ORIGIN is counted with it.
const SMALLEST_UPLOAD_CHARGE = 64 * KIB;
const MOST_REVEALS_AND_DELETES = 40;
const MOST_UPLOAD_BYTES = 20 * MIB;

// The request head may be this long (plan, "Server": 16 KiB).
const LARGEST_HEAD = 16 * KIB;

// Against E2E_ORIGIN some checks ask less: one client's allowance for reveals and deletes has
// to last for the run, and a proxy in front may answer some requests itself. The line of every
// such check ends with this, so that the smaller check is not taken for the whole one.
const REDUCED = 'reduced: E2E_ORIGIN';

// ---------------------------------------------------------------------------------------------
// The state of one run
// ---------------------------------------------------------------------------------------------

const run = createRun('end-to-end test: the real binary, driven the way a client drives it');
const hidden = new Hidden(); // what no server output may hold
const requestIds = new Set(); // every X-Request-Id of the run
const complaints = []; // what was wrong with answers that only the reference client saw
const outputs = []; // what every process of the run wrote: {name, stdout, stderr, directory, instance?, seen?}
const started = []; // the name of every instance that was started: each has to be in `outputs` in the end
const spent = { requests: 0, revealsAndDeletes: 0, uploadBytes: 0 };
// The certificate and the key with which the instances of this run serve TLS themselves
// (E2E_TLS_CERT, E2E_TLS_KEY), and the pair of the renewal; both null in a run over plain HTTP.
let ownTls = null;
let renewedTls = null;

/**
 * Whether an instance of this test's own sends Strict-Transport-Security when it was told of
 * no proxy in front of it: only where it serves TLS itself (plan, "Response headers").
 */
const hstsByItself = () => (ownTls === null ? 'absent' : 'present');

// ---------------------------------------------------------------------------------------------
// Pace
// ---------------------------------------------------------------------------------------------

const REQUESTS_PER_SECOND = 25;
const lately = [];

/** Resolves when `count` more requests may be sent without passing 25 in any one second. */
async function pace(count = 1) {
  for (let sent = 0; sent < count; sent += 1) {
    for (;;) {
      const now = performance.now();
      while (lately.length > 0 && now - lately[0] >= 1000) lately.shift();
      if (lately.length < REQUESTS_PER_SECOND) break;
      await untilClock(lately[0] + 1000);
    }
    lately.push(performance.now());
  }
}

// ---------------------------------------------------------------------------------------------
// HTTP, byte for byte
// ---------------------------------------------------------------------------------------------
//
// Every raw request of this test is written to a connection of its own and its answer is read
// from that connection as the bytes that came. So the test decides what is sent (a body that is
// declared and never sent, a head of exactly 16 KiB, two requests in one write) and sees what
// was answered (every header line, once for each time it came).

/**
 * Where requests go, and what is expected of every answer from there.
 *
 * @param {string} origin
 * @param {{name: string, own: boolean, hsts: 'absent' | 'present' | 'either', logsClients?: boolean,
 *   instance?: object, main?: boolean}} facts
 *   `own`: the test started this instance, so nothing stands between it and the test.
 *   `hsts`: whether its answers carry Strict-Transport-Security.
 *   `logsClients`: false for an instance that runs with ST_LOG_CLIENT_IP=false.
 *   `instance`: the process, where the test started it.
 *   `main`: the whole run depends on it. When it is gone, the run gives up.
 */
function clientOf(origin, { name, own, hsts, logsClients = true, instance = null, main = false }) {
  const url = new URL(origin);
  const secure = url.protocol === 'https:';
  const host = url.hostname.replace(/^\[|\]$/g, '');
  return {
    origin,
    name,
    own,
    hsts,
    secure,
    host,
    // Where a connection of this test is made to. An instance of its own that serves TLS is
    // known by the name in its certificate, localhost, and listens on 127.0.0.1 and nowhere
    // else: the name may be looked up as ::1 first, so the connection is made to the address.
    connectTo: own && secure ? '127.0.0.1' : host,
    port: Number(url.port) || (secure ? 443 : 80),
    authority: url.host,
    // The X-Forwarded-For header of every request, for an instance that trusts this test as
    // its proxy. That is how one test process acts as several clients.
    forwardedFor: null,
    // The client address that the instance's log has to name for these requests: none if the
    // instance is told not to log addresses, or is not ours to read the log of.
    address: own && logsClients ? '127.0.0.1' : undefined,
    // `silent`: how many requests in a row were left without an answer.
    shared: { seen: [], hsts: null, instance, main, silent: 0, lastUpload: null },
    /** The same instance, asked on behalf of the client at `address`. */
    as(address) {
      return { ...this, forwardedFor: address, address: own && logsClients ? address : undefined };
    },
  };
}

function parseHead(bytes, label) {
  const end = bytes.indexOf('\r\n\r\n');
  if (end < 0) return null;
  const [first, ...rest] = bytes.subarray(0, end).toString('latin1').split('\r\n');
  const status = /^HTTP\/(1\.[01]) ([0-9]{3})(?: .*)?$/.exec(first);
  check(status, `what came back for ${label} does not start like an HTTP/1.1 response`);
  const headers = rest.map((line) => {
    const colon = line.indexOf(':');
    check(colon > 0, `the answer to ${label} has a header line without a name`);
    return [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()];
  });
  return { version: status[1], status: Number(status[2]), headers, size: end + 4 };
}

// The body of a chunked answer, which only a proxy in front of the service sends.
function dechunk(bytes, label) {
  const parts = [];
  let at = 0;
  for (;;) {
    const lineEnd = bytes.indexOf('\r\n', at);
    if (lineEnd < 0) return null;
    const size = Number.parseInt(bytes.subarray(at, lineEnd).toString('latin1').split(';')[0].trim(), 16);
    check(Number.isInteger(size) && size >= 0, `the chunked answer to ${label} is malformed`);
    at = lineEnd + 2;
    if (size === 0) {
      // Trailers, if there are any, and then an empty line.
      for (;;) {
        const trailerEnd = bytes.indexOf('\r\n', at);
        if (trailerEnd < 0) return null;
        const empty = trailerEnd === at;
        at = trailerEnd + 2;
        if (empty) return { body: Buffer.concat(parts), used: at };
      }
    }
    if (bytes.length < at + size + 2) return null;
    parts.push(bytes.subarray(at, at + size));
    at += size + 2;
  }
}

/** The answer to one request, put together from the pieces in which it arrives. */
class Incoming {
  #method;
  #label;
  #head = null;
  #pending = Buffer.alloc(0);
  #parts = [];
  #size = 0;

  constructor(method, label) {
    this.#method = method;
    this.#label = label;
    this.answer = null;
    this.extra = 0; // bytes that came after the answer was complete
  }

  /** Takes a piece. True once the answer is complete. */
  take(piece) {
    if (this.answer) {
      this.extra += piece.length;
      return true;
    }
    let body = piece;
    if (!this.#head) {
      this.#pending = Buffer.concat([this.#pending, piece]);
      for (;;) {
        const head = parseHead(this.#pending, this.#label);
        if (!head) {
          check(this.#pending.length <= 64 * KIB, `the head of the answer to ${this.#label} is longer than 64 KiB`);
          return false;
        }
        this.#pending = this.#pending.subarray(head.size);
        // 1xx is an interim answer. The real one follows.
        if (head.status >= 200) {
          this.#head = head;
          break;
        }
      }
      body = this.#pending;
    }
    this.#parts.push(body);
    this.#size += body.length;
    return this.#complete(false);
  }

  /** The connection has ended. True if the answer is complete with that. */
  ended() {
    return this.answer !== null || (this.#head !== null && this.#complete(true));
  }

  get bytes() {
    return this.#head ? this.#size : this.#pending.length;
  }

  #complete(ended) {
    const head = this.#head;
    const value = (name) => head.headers.find(([header]) => header === name)?.[1] ?? null;
    let body;
    let used;
    if (this.#method === 'HEAD' || head.status === 204 || head.status === 304) {
      body = Buffer.alloc(0);
      used = 0;
    } else if (/\bchunked\b/i.test(value('transfer-encoding') ?? '')) {
      const whole = dechunk(Buffer.concat(this.#parts), this.#label);
      if (!whole) return false;
      ({ body, used } = whole);
    } else if (value('content-length') !== null) {
      check(/^[0-9]{1,12}$/.test(value('content-length')), `the Content-Length of the answer to ${this.#label} is no number`);
      used = Number(value('content-length'));
      if (this.#size < used) return false;
      body = Buffer.concat(this.#parts).subarray(0, used);
    } else if (ended) {
      body = Buffer.concat(this.#parts);
      used = this.#size;
    } else {
      return false;
    }
    this.extra = this.#size - used;
    this.answer = { status: head.status, version: head.version, headers: head.headers, body };
    return true;
  }
}

// The codes with which Node refuses a certificate.
const CERTIFICATE_ERRORS = new Set([
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'HOSTNAME_MISMATCH',
]);

/**
 * Sends one request on a connection of its own and resolves with the answer.
 *
 * @param {object} target from clientOf()
 * @param {object} request
 * @param {string} request.label what the request is, for messages. Never an id or a canary.
 * @param {string} [request.method]
 * @param {string} [request.path] the request target as it is written into the request line
 * @param {[string, string][]} [request.headers] sent in this order, after Host
 * @param {Uint8Array | string | null} [request.body] sent with the head, in one write. A
 *   Content-Length is added unless `headers` has one or a Transfer-Encoding. A request with a
 *   Content-Length header and no body declares a body and never sends it.
 * @param {number | null} [request.endAfter] send only this many bytes of the body and then
 *   close the sending side: a body that ends before its declared length
 * @param {string | null} [request.host] the Host header; null for none
 * @param {Uint8Array | null} [request.bytes] send exactly these bytes instead: for what is
 *   not a well-formed request
 * @param {object | null} [request.handshake] over TLS, what the handshake is held to beyond
 *   what every connection of this test asks for: minVersion and maxVersion, ALPNProtocols
 * @param {object | null} [request.over] a connection from openConnection(), which is made
 *   already: the request is sent over it, and it is closed with the answer like any other
 * @param {number} [request.timeout]
 * @returns {Promise<{status: number, version: string, headers: [string, string][], body: Buffer,
 *   extra: number, closedByServer: boolean, protocol: string | null, alpn: string | null}>}
 *   header names in lower case, in the order they came; over TLS, `protocol` is the version of
 *   TLS that was agreed on ("TLSv1.3") and `alpn` the protocol, if one was
 */
function exchange(target, request) {
  const { label, method = 'GET', path = '/', headers = [], body = null, endAfter = null, bytes = null, handshake = null, over = null, timeout = 20_000 } = request;
  const host = request.host === undefined ? target.authority : request.host;
  let message = bytes;
  if (message === null) {
    const payload = body === null ? null : Buffer.from(body);
    const names = new Set(headers.map(([name]) => name.toLowerCase()));
    const lines = [`${method} ${path} HTTP/1.1`];
    if (host !== null) lines.push(`Host: ${host}`);
    if (target.forwardedFor !== null && !names.has('x-forwarded-for')) lines.push(`X-Forwarded-For: ${target.forwardedFor}`);
    for (const [name, value] of headers) lines.push(`${name}: ${value}`);
    if (payload !== null && !names.has('content-length') && !names.has('transfer-encoding')) {
      lines.push(`Content-Length: ${payload.length}`);
    }
    const head = Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1');
    message = payload === null ? head : Buffer.concat([head, endAfter === null ? payload : payload.subarray(0, endAfter)]);
  }

  // The reading side stays open when the sending side is closed, so that the answer to a body
  // that ended early can still be read.
  const options = { host: target.connectTo, port: target.port, allowHalfOpen: true };
  // The certificate is checked whatever the environment says (NODE_TLS_REJECT_UNAUTHORIZED):
  // this test never talks to a server that nobody vouches for.
  const socket =
    over ??
    (target.secure
      ? tls.connect({
        ...options,
        servername: net.isIP(target.host) ? undefined : target.host,
        ALPNProtocols: ['http/1.1'],
        ...handshake,
        rejectUnauthorized: true,
      })
      : net.connect(options));
  const incoming = new Incoming(method, label);
  let linger = null;
  const agreed = { protocol: null, alpn: null };
  const answered = new Promise((resolve, reject) => {
    const done = (closedByServer) => resolve({ ...incoming.answer, extra: incoming.extra, closedByServer, ...agreed });
    const send = () => {
      if (target.secure && socket.authorized !== true) {
        reject(new Failure(`a TLS connection to ${target.name} was made without its certificate being accepted: nothing is sent over it`));
        return;
      }
      if (target.secure) {
        agreed.protocol = socket.getProtocol();
        agreed.alpn = socket.alpnProtocol || null;
      }
      if (endAfter === null) socket.write(message);
      else socket.end(message);
    };
    if (over === null) socket.once(target.secure ? 'secureConnect' : 'connect', send);
    socket.on('data', (piece) => {
      try {
        if (!incoming.take(piece)) return;
        // An instance of our own closes the connection after its one answer, and the test
        // waits to see that. Behind E2E_ORIGIN a proxy may keep the connection open.
        if (!target.own) {
          done(false);
          return;
        }
        linger ??= setTimeout(() => {
          const kept = `${target.name} left the connection open after its answer to ${label}`;
          reject(new Failure(`${kept}: it answers one request per connection`));
        }, 5000);
      } catch (error) {
        reject(error);
      }
    });
    socket.on('end', () => {
      try {
        if (incoming.ended()) done(true);
        else reject(new Failure(`the connection was closed before the answer to ${label} was complete (${incoming.bytes} bytes came)`));
      } catch (error) {
        reject(error);
      }
    });
    socket.on('error', (error) => {
      const code = errorCode(error);
      if (CERTIFICATE_ERRORS.has(code)) {
        reject(new Failure(`the certificate of ${target.name} was not accepted (${code}); a private CA is named with NODE_EXTRA_CA_CERTS`));
      } else {
        reject(new Failure(`the connection for ${label} failed (${code})`));
      }
    });
    // A connection that was made before has nothing to wait for. If the server has closed it
    // meanwhile, that was said before anyone listened here, and no answer will come.
    if (over !== null) {
      if (over.destroyed || over.readableEnded || !over.writable) reject(new Failure(`${target.name} closed the connection for ${label} before the request was sent over it`));
      else send();
    }
  });
  return withTimeout(answered, timeout, `the answer to ${label}`).finally(() => {
    clearTimeout(linger);
    socket.destroy();
  });
}

/**
 * A TLS connection to `target` on which the handshake is done and nothing was sent: for a
 * request that follows later (`over`, in exchange()). `handshake` holds the handshake to more
 * than every connection of this test asks for, as in exchange(). The certificate is checked
 * as on every connection. Whoever opens one destroys it, whatever becomes of it.
 */
async function openConnection(target, what, handshake = null) {
  await pace();
  const socket = tls.connect({
    host: target.connectTo,
    port: target.port,
    allowHalfOpen: true,
    servername: net.isIP(target.host) ? undefined : target.host,
    ALPNProtocols: ['http/1.1'],
    ...handshake,
    rejectUnauthorized: true,
  });
  const made = new Promise((resolve, reject) => {
    socket.once('secureConnect', () => {
      if (socket.authorized === true) resolve(socket);
      else reject(new Failure(`${what} was made without the certificate of ${target.name} being accepted`));
    });
    // What goes wrong with it later is seen by the request that is sent over it.
    socket.on('error', (error) => reject(new Failure(`${what} could not be made (${errorCode(error)})`)));
  });
  return withTimeout(made, 15_000, what).catch((error) => {
    socket.destroy();
    throw error;
  });
}

/**
 * The name of a response header, for a message: the name itself only if it is one of a fixed
 * list. Whether a name "looks harmless" is no test: 32 hex characters do, and they can be the
 * id of an item that is still live.
 */
const printableName = (name) => (HEADERS_WITH_A_NAME.has(name) ? name : `a header whose name is not shown, ${name.length} characters long`);

/**
 * What every response of the service must be like, whatever it answers: the headers of the
 * plan, a request id that was not used before, no cookie, no CORS header, no encoding.
 *
 * @param {object} target
 * @param {string} label
 * @param {{value: (name: string) => string | null, count: (name: string) => number | null, names: string[]}} view
 *   `value`: the header, several of one name joined with ", "; `count`: how often it came, or
 *   null where that cannot be known
 * @returns {string} the request id
 */
function checkEnvelope(target, label, view) {
  for (const [name, value] of FIXED_HEADERS) {
    const got = view.value(name);
    check(got !== null, `the answer to ${label} has no ${name} header`);
    check(view.count(name) === null || view.count(name) === 1, `the answer to ${label} has ${view.count(name)} ${name} headers`);
    check(
      got === value,
      `the ${name} header of the answer to ${label} is not the one of the plan (${got.length} characters, not ${value.length})`,
    );
  }
  const requestId = view.value('x-request-id');
  check(
    requestId !== null && /^[0-9a-f]{16}$/.test(requestId),
    `the answer to ${label} has no X-Request-Id of 16 lowercase hex characters`,
  );
  check(!requestIds.has(requestId), `the X-Request-Id of the answer to ${label} was used before in this run`);
  requestIds.add(requestId);

  const hsts = view.value('strict-transport-security');
  if (target.hsts === 'present') {
    // Which of the two it is: a header that is missing, or one that says something else.
    check(hsts !== null, `the answer to ${label} has no Strict-Transport-Security: ${STRICT_TRANSPORT_SECURITY}`);
    check(
      hsts === STRICT_TRANSPORT_SECURITY,
      `the answer to ${label} has another Strict-Transport-Security than ${STRICT_TRANSPORT_SECURITY}: a value of ${hsts.length} characters`,
    );
  } else if (target.hsts === 'absent') {
    check(hsts === null, `the answer to ${label} carries Strict-Transport-Security, on plain HTTP on loopback with no proxy declared`);
  } else {
    // Plain HTTP at E2E_ORIGIN: the instance sends the header if it was told of a proxy in
    // front, and then on every response.
    check(
      hsts === null || hsts === STRICT_TRANSPORT_SECURITY,
      `the Strict-Transport-Security of the answer to ${label} is not ${STRICT_TRANSPORT_SECURITY}`,
    );
    target.shared.hsts ??= hsts === null ? 'without' : 'with';
    check(
      target.shared.hsts === (hsts === null ? 'without' : 'with'),
      `the answer to ${label} is ${hsts === null ? 'without' : 'with'} Strict-Transport-Security, ` +
        `and earlier answers were ${target.shared.hsts} it`,
    );
  }

  for (const name of view.names) {
    check(name !== 'set-cookie', `the answer to ${label} sets a cookie`);
    check(!name.startsWith('access-control-'), `the answer to ${label} carries a CORS header (${printableName(name)})`);
    check(name !== 'content-encoding', `the answer to ${label} is encoded (Content-Encoding): the service sends its bytes as they are`);
    if (target.own) {
      check(KNOWN_HEADERS.has(name), `the answer to ${label} carries a header that the service is not known to send (${printableName(name)})`);
    }
  }
  if (target.own) check(view.value('connection') === 'close', `the answer to ${label} does not say Connection: close`);
  return requestId;
}

/** The error code in a JSON error body, if it is one of the API's. */
function codeOf(body) {
  try {
    const value = JSON.parse(body.toString('utf8'));
    return typeof value?.error === 'string' && ERROR_CODES.has(value.error) ? value.error : null;
  } catch {
    return null;
  }
}

/** A status and, if the body names one of the API's error codes, that code: for messages. */
const said = (answer) => {
  const code = answer.status >= 400 && answer.method !== 'HEAD' ? codeOf(answer.body) : null;
  return code === null ? String(answer.status) : `${answer.status} ${code}`;
};

/**
 * Why nothing more is asked of `target`, or null if it can be asked: the instance has ended
 * without being told to, or it has left three requests in a row without an answer. Asking on
 * would cost the time limit of every request that is left, one after the other. Where the
 * whole run depends on the instance, the run gives up with this.
 */
function unreachable(target) {
  const { instance, main, silent } = target.shared;
  let gone = null;
  if (instance?.ended && !instance.stopping) {
    gone = `${target.name} has ended (exit code ${instance.ended.code}, signal ${instance.ended.signal})`;
  } else if (silent >= 3) {
    gone = `${target.name} left three requests in a row without an answer, and is not asked again`;
  }
  if (gone !== null && main) run.giveUp(gone);
  return gone;
}

/** Resolves when the clock has reached `at`. Fails as soon as the run has given up: nothing is waited for then. */
async function untilClockOrGone(at, what) {
  for (;;) {
    if (run.givenUp !== null) fail(`${what} was not waited for: ${run.givenUp}`);
    const left = at - performance.now();
    if (left <= 0) return;
    await untilClock(performance.now() + Math.min(left, 250));
  }
}

/**
 * Sends one request (see exchange()) and holds its answer to what every answer must be like.
 * `bare: true` is for the answers that the HTTP library gives below the application: they
 * carry none of the application's headers.
 */
async function ask(target, request) {
  const gone = unreachable(target);
  if (gone !== null) fail(`${gone}: ${request.label} was not sent`);
  await pace();
  const method = request.method ?? 'GET';
  const route = (request.path ?? '/').split(/[?#]/)[0];
  spent.requests += 1;
  if (method === 'POST' && (route === REVEAL || route === DELETE)) spent.revealsAndDeletes += 1;
  let got;
  try {
    got = await exchange(target, request);
    target.shared.silent = 0;
  } catch (error) {
    if (error instanceof TimedOut) target.shared.silent += 1;
    throw error;
  }
  const answer = {
    label: request.label,
    method,
    ...got,
    /** Every value of the header, in the order they came. */
    all: (name) => got.headers.filter(([header]) => header === name).map(([, value]) => value),
    /** The header's one value, or null. A header that came twice fails the check. */
    get(name) {
      const values = this.all(name);
      check(values.length <= 1, `the answer to ${request.label} has ${values.length} ${name} headers`);
      return values[0] ?? null;
    },
    text: () => got.body.toString('utf8'),
    json() {
      try {
        return JSON.parse(got.body.toString('utf8'));
      } catch {
        return fail(`the body of the answer to ${request.label} is not JSON (${got.body.length} bytes)`);
      }
    },
  };
  check(got.extra === 0, `${got.extra} bytes followed the answer to ${request.label}`);
  // An instance of our own that serves TLS speaks HTTP/1.1 and nothing else, and says so in
  // the handshake to every client that offers it, as every request of this test does.
  if (target.own && target.secure && !(request.handshake && 'ALPNProtocols' in request.handshake)) {
    check(got.alpn === 'http/1.1', `the connection for ${request.label} was made without http/1.1 being agreed on in the handshake (ALPN)`);
  }
  if (request.bare) {
    const names = got.headers.map(([name]) => name);
    check(
      !names.some((name) => name === 'set-cookie' || name.startsWith('access-control-')),
      `the answer to ${request.label} sets a cookie or carries a CORS header`,
    );
    return answer;
  }

  const requestId = checkEnvelope(target, request.label, {
    value: (name) => (answer.all(name).length === 0 ? null : answer.all(name).join(', ')),
    count: (name) => answer.all(name).length,
    names: got.headers.map(([name]) => name),
  });
  if (target.own) {
    check(got.version === '1.1', `the answer to ${request.label} is HTTP/${got.version}`);
    const length = answer.get('content-length');
    if (got.status === 204) check(length === null, `the 204 for ${request.label} has a Content-Length`);
    else check(length !== null, `the answer to ${request.label} has no Content-Length`);
  }
  // For the comparison with the instance's log, once it has ended. An error's code is known
  // from a JSON body and, for the 404 page, from the status.
  let error = null;
  if (got.status >= 400) {
    if (method === 'HEAD') error = undefined;
    else error = answer.get('content-type') === 'application/json' ? codeOf(got.body) : got.status === 404 ? 'not_found' : undefined;
  }
  target.shared.seen.push({
    label: request.label,
    requestId,
    method,
    route,
    status: got.status,
    error,
    size: method === 'HEAD' ? 0 : got.body.length,
    client: target.address,
  });
  return answer;
}

// ---------------------------------------------------------------------------------------------
// The API, in raw requests
// ---------------------------------------------------------------------------------------------

const bodyCanary = hidden.canary('the body of an upload');
let blobCount = 0;

/** A blob the server accepts: the version byte, a canary, and random bytes up to `size`. */
function blobOf(size = 1053, version = 0x01) {
  const blob = randomBytes(size);
  if (size > 0) blob[0] = version;
  if (size > bodyCanary.length) blob.write(bodyCanary, 1, 'latin1');
  else if (size > PIECE) hidden.hide(`the body of a small upload (${(blobCount += 1)})`, blob.subarray(1));
  return blob;
}

/** A well-formed id that the server never gave out. It is hidden like a real one. */
function unknownId(place = 'an id that was never stored') {
  const id = randomBytes(16).toString('hex');
  hidden.id(`${place} (${(blobCount += 1)})`, id);
  return id;
}

/** POST /api/v1/secrets with `blob` as the body. `query` is the query string, from the "?" on. */
function upload(target, blob, { query, headers = [], label, timeout }) {
  return ask(target, { label, method: 'POST', path: `${CREATE}${query}`, headers: [OCTETS, ...headers], body: blob, timeout });
}

/** Holds `answer` to be the 201 of a create, hides the new id and returns it. */
function storedBy(answer, place, blob) {
  check(answer.status === 201, () => `${answer.label} was answered ${said(answer)}, not 201`);
  check(answer.get('content-type') === 'application/json', `the 201 for ${answer.label} is not application/json`);
  const body = answer.json();
  check(
    typeof body?.id === 'string' && /^[0-9a-f]{32}$/.test(body.id),
    `the 201 for ${answer.label} has no id of 32 lowercase hex characters`,
  );
  check(Number.isSafeInteger(body.expires_in) && body.expires_in >= 0, `the 201 for ${answer.label} has no whole expires_in`);
  check(
    answer.text() === `{"id":"${body.id}","expires_in":${body.expires_in}}`,
    `the 201 for ${answer.label} is not exactly {"id":"<id>","expires_in":<seconds>} (${answer.body.length} bytes)`,
  );
  hidden.id(`the id of ${place}`, body.id);
  spent.uploadBytes += Math.max(blob.length, SMALLEST_UPLOAD_CHARGE);
  return { id: body.id, expiresIn: body.expires_in };
}

/** POST of {"id": ...} to reveal or delete. */
function postId(target, path, id, { headers = [], label }) {
  return ask(target, { label, method: 'POST', path, headers: [JSON_TYPE, ...headers], body: JSON.stringify({ id }) });
}

/** Holds `answer` to be the error `status` with the body {"error":"<code>"}. */
function refused(answer, status, code) {
  check(answer.status === status, () => `${answer.label} was answered ${said(answer)}, not ${status} ${code}`);
  check(answer.get('content-type') === 'application/json', `the ${status} for ${answer.label} is not application/json`);
  check(
    answer.text() === `{"error":"${code}"}`,
    () => `${answer.label} was answered ${said(answer)}, not with the body {"error":"${code}"} (${answer.body.length} bytes came)`,
  );
  return answer;
}

// How long a refusal from the head of a request may take. The server decides it when the head
// is in: milliseconds. One that waits for the body would wait for longer than this.
const HEAD_PATIENCE = 10_000;
// The largest body that is sent a second time only to say what became of it.
const LARGEST_SECOND_TRY = 16 * MIB;
/** A body of `bytes` bytes for refusedFromItsHead(), or null if that is too much to send. */
const announced = (bytes) => () => (bytes <= LARGEST_SECOND_TRY ? blobOf(bytes) : null);

/**
 * Sends a request of which the head is all that is sent, and holds the answer to be the
 * refusal `status` `code`: an answer shows that the server refused before it read a body.
 *
 * A server that wrongly accepts such a request waits for the body, and no answer comes. A
 * timeout alone would not say what was accepted. So the request is then sent once more, with
 * the body that `whole()` gives (the headers stay as they are), and what that was answered
 * goes into the message of the failure.
 *
 * Against E2E_ORIGIN the head says "Connection: close". A proxy may stand in between there,
 * and one that speaks HTTP/1.1 to its clients may hold an answer back until the body has come
 * that the head announced, unless the client has said that it will not use the connection
 * again (Caddy does: deploy/compose/Caddyfile). The answer then still shows what it is to
 * show: the server gave it from the head, and no body was ever sent.
 *
 * @param {() => Uint8Array | string | null} whole the body that the head announces, made only
 *   if it is needed; null where it is too large to be sent just to say what became of it
 */
async function refusedFromItsHead(target, request, status, code, whole) {
  let answer;
  try {
    const head = target.own ? request : { ...request, headers: [...(request.headers ?? []), ['Connection', 'close']] };
    answer = await ask(target, { timeout: HEAD_PATIENCE, ...head });
  } catch (error) {
    if (!(error instanceof TimedOut)) throw error;
    let outcome = 'the body it announces is too large to send it a second time';
    const body = whole();
    if (body !== null) {
      try {
        const again = await ask(target, { ...request, body, label: `${request.label}, sent a second time with its body`, timeout: 60_000 });
        outcome = `sent a second time with its body, it was answered ${said(again)}`;
      } catch {
        outcome = 'sent a second time with its body, it got no answer either';
      }
    }
    return fail(
      `${request.label} was not refused from its head: no answer came within ${HEAD_PATIENCE} ms, as if the server waited for the body ` +
        `(${outcome}). It has to be answered ${status} ${code} before a body is read`,
    );
  }
  return refused(answer, status, code);
}

/** `bytes` as the body of a request with Transfer-Encoding: chunked, in one chunk. */
const chunkedBody = (bytes) => Buffer.concat([Buffer.from(`${bytes.length.toString(16)}\r\n`, 'latin1'), bytes, Buffer.from('\r\n0\r\n\r\n', 'latin1')]);

/**
 * Holds `answer` to be a reveal that handed out exactly `blob`. `remaining` and `expiresIn`,
 * where given, are what X-Reads-Remaining and X-Expires-In must say. Returns X-Expires-In.
 */
function handedOut(answer, blob, { remaining, expiresIn } = {}) {
  check(answer.status === 200, () => `${answer.label} was answered ${said(answer)}, not 200`);
  check(answer.get('content-type') === 'application/octet-stream', `the 200 for ${answer.label} is not application/octet-stream`);
  check(
    answer.body.equals(blob),
    () => `${answer.label} handed out other bytes than were stored (${answer.body.length} bytes, stored ${blob.length})`,
  );
  const views = answer.get('x-reads-remaining');
  check(views !== null && /^(?:unlimited|[0-9]{1,3})$/.test(views), `the 200 for ${answer.label} has no usable X-Reads-Remaining`);
  if (remaining !== undefined) check(views === String(remaining), `${answer.label}: X-Reads-Remaining is ${views}, not ${remaining}`);
  const left = answer.get('x-expires-in');
  check(left !== null && /^[0-9]{1,9}$/.test(left), `the 200 for ${answer.label} has no usable X-Expires-In`);
  if (expiresIn !== undefined) check(Number(left) === expiresIn, `${answer.label}: X-Expires-In is ${left}, not ${expiresIn}`);
  return Number(left);
}

/**
 * Holds two answers to be the same for a client: status, body, and every header but the
 * request id and the date, which is the second the answer was written.
 */
function sameAnswer(target, answer, reference, what) {
  check(answer.status === reference.status, () => `${what}: answered ${said(answer)}, and the reference ${said(reference)}`);
  check(answer.body.equals(reference.body), `${what}: the bodies differ (${answer.body.length} and ${reference.body.length} bytes)`);
  const comparable = (response) => {
    const lines = response.headers.filter(([name]) => name !== 'x-request-id' && name !== 'date').map(
      ([name, value]) => `${name}: ${value}`,
    );
    // A proxy may send the same headers in another order.
    return target.own ? lines : lines.sort();
  };
  const [ours, theirs] = [comparable(answer), comparable(reference)];
  const at = ours.findIndex((line, index) => line !== theirs[index]);
  const differs = at >= 0 || ours.length !== theirs.length;
  check(!differs, () => {
    const line = ours[at] ?? theirs[ours.length] ?? ours[theirs.length] ?? '';
    return `${what}: the headers differ at ${printableName(line.split(':')[0])} (${ours.length} and ${theirs.length} headers)`;
  });
  check(answer.all('date').length === reference.all('date').length, `${what}: one answer has a Date header and the other has none`);
}

// ---------------------------------------------------------------------------------------------
// The blob and the frame, written a second time
// ---------------------------------------------------------------------------------------------
//
// From docs/PROTOCOL.md and with node:crypto, with nothing of web/assets/crypto.mjs. The
// reference client seals and opens with crypto.mjs, and a round trip through one piece of code
// proves little: it passes when nothing is encrypted at all, as long as both ends agree. So
// every blob that the reference client stores is opened here as well, and the reference
// client is given a blob that was sealed here.

const keysOfTheRun = new Set(); // the key of every link
const ivsOfTheRun = new Set(); // the IV of every blob that this test saw go out

/** A frame (docs/PROTOCOL.md, "The frame"): kind | N | name | L | content | zeros up to a multiple of 1024. */
function frameOf(kind, name, content) {
  const nameBytes = Buffer.from(name, 'utf8');
  if (nameBytes.length > 255) throw new Error('test bug: a name of more than 255 bytes does not fit a frame');
  const frame = Buffer.alloc(Math.ceil((6 + nameBytes.length + content.length) / 1024) * 1024);
  frame[0] = kind;
  frame[1] = nameBytes.length;
  nameBytes.copy(frame, 2);
  frame.writeUInt32BE(content.length, 2 + nameBytes.length);
  Buffer.from(content).copy(frame, 6 + nameBytes.length);
  return frame;
}

/** A frame as a version 1 blob under a new key: AES-256-GCM, the version byte as additional data. */
function sealFrame(frame) {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.of(0x01));
  const blob = Buffer.concat([Buffer.of(0x01), iv, cipher.update(frame), cipher.final(), cipher.getAuthTag()]);
  return { blob, key: key.toString('base64url') };
}

/** The check value of a link: the first two bytes of SHA-256 over "<id>.<key>", in hex. */
const checkValue = (id, key) => createHash('sha256').update(`${id}.${key}`, 'ascii').digest('hex').slice(0, 4);

/**
 * Opens `blob` under `key` as docs/PROTOCOL.md, "Opening", says it, and returns what stands in
 * the frame: {kind, name, content}, name and content as bytes, the name as it was written.
 */
function openedHere(blob, key, place) {
  check(blob.length >= 29 && blob[0] === 0x01, `${place}: the blob is shorter than 29 bytes or does not start with the version byte (${blob.length} bytes)`);
  check(
    blob.length > 29 && (blob.length - 29) % 1024 === 0,
    `${place}: the blob is ${blob.length} bytes long, and a frame that is padded as the format says gives 29 bytes and a multiple of 1024`,
  );
  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(key, 'base64url'), blob.subarray(1, 13), { authTagLength: 16 });
  decipher.setAAD(Buffer.of(0x01));
  decipher.setAuthTag(blob.subarray(blob.length - 16));
  let frame;
  try {
    frame = Buffer.concat([decipher.update(blob.subarray(13, blob.length - 16)), decipher.final()]);
  } catch {
    return fail(
      `${place}: the blob does not open with AES-256-GCM under the key of its link ` +
        '(the IV in bytes 1 to 12, the version byte as additional data, the tag in the last 16 bytes)',
    );
  }
  const kind = frame[0];
  const nameLength = frame[1];
  check(kind === 0 || kind === 1, `${place}: the frame is of a kind that is neither text nor file`);
  check(6 + nameLength <= frame.length, `${place}: the name does not fit the frame`);
  const end = 6 + nameLength + frame.readUInt32BE(2 + nameLength);
  check(
    end <= frame.length && frame.length === Math.ceil(end / 1024) * 1024,
    `${place}: the frame is ${frame.length} bytes long for ${end} bytes of head, name and content`,
  );
  check(frame.subarray(end).every((byte) => byte === 0), `${place}: the padding of the frame is not all zero bytes`);
  return { kind, name: frame.subarray(2, 2 + nameLength), content: frame.subarray(6 + nameLength, end) };
}

/**
 * Holds the blob that the reference client uploaded last to be `item` and nothing else, sealed
 * under `key` (the key of the link that it returned), with an IV that this run has not seen.
 *
 * @param {{kind: 'text', text: string} | {kind: 'file', name: string, data: Uint8Array}} item
 *   for a file, `name` is the name as the sending side has to clean it
 */
function sealedAsTheFormatSays(target, key, item, place) {
  const blob = target.shared.lastBlob;
  check(blob, `${place}: the reference client uploaded no blob`);
  target.shared.lastBlob = null;
  const iv = blob.subarray(1, 13).toString('hex');
  check(!ivsOfTheRun.has(iv), `${place}: the IV of the blob was used before in this run; every blob has to get a new one`);
  ivsOfTheRun.add(iv);
  check(new Set(blob.subarray(1, 13)).size >= 4, `${place}: the IV of the blob has fewer than four different bytes: it does not come from a random number generator`);

  const expected = item.kind === 'text'
    ? { kind: 0, name: Buffer.alloc(0), content: Buffer.from(item.text, 'utf8') }
    : { kind: 1, name: Buffer.from(item.name, 'utf8'), content: Buffer.from(item.data) };
  // Nothing of the content stands in the blob as it is.
  const { content } = expected;
  for (const at of [0, Math.floor(content.length / 2), content.length - PIECE]) {
    if (at < 0 || content.length < PIECE) continue;
    check(!blob.includes(content.subarray(at, at + PIECE)), `${place}: the blob holds ${PIECE} bytes of the content as they are: it was not encrypted`);
  }
  const opened = openedHere(blob, key, place);
  check(opened.kind === expected.kind, `${place}: the frame is of kind ${opened.kind}, and ${expected.kind} was sent`);
  check(
    opened.name.equals(expected.name),
    `${place}: the name in the frame is not the cleaned name of the file (${opened.name.length} bytes, expected ${expected.name.length})`,
  );
  check(
    opened.content.equals(expected.content),
    `${place}: the content in the frame is not what was sent (${opened.content.length} bytes, sent ${expected.content.length})`,
  );
}

// ---------------------------------------------------------------------------------------------
// The reference client
// ---------------------------------------------------------------------------------------------

const CLIENT_PATIENCE = 30_000;

/**
 * A fetch for examples/st.mjs: the global one, paced and counted like every request of this
 * test, with the client's address if the target has one. What is wrong with an answer cannot
 * be thrown from in here (the client would take it for a network failure), so it is noted in
 * `complaints`, and the runner fails the check that was running.
 */
function clientFetch(target) {
  return async (url, init = {}) => {
    const { pathname } = new URL(url);
    const method = init.method ?? 'GET';
    const label = `${method} ${API_ROUTES.has(pathname) ? pathname : 'of another path'} by the reference client`;
    const gone = unreachable(target);
    if (gone !== null) {
      complaints.push(`${gone}: ${label} was not sent`);
      throw new Failure(gone);
    }
    await pace();
    spent.requests += 1;
    if (method === 'POST' && (pathname === REVEAL || pathname === DELETE)) spent.revealsAndDeletes += 1;
    const creates = method === 'POST' && pathname === CREATE && init.body instanceof Uint8Array;
    if (creates) {
      // The ciphertext: the server holds it, and must not log it either.
      const blob = Buffer.from(init.body);
      hidden.hide(`a blob that the reference client stored (${(blobCount += 1)}, its start)`, blob.subarray(1, 25));
      hidden.hide(`a blob that the reference client stored (${blobCount}, its end)`, blob.subarray(blob.length - 24));
      target.shared.lastUpload = blob.length;
      // Kept until the link is known: the blob is then opened with its key (sealedAsTheFormatSays()).
      target.shared.lastBlob = blob;
    }
    const headers = target.forwardedFor === null ? init.headers : { ...init.headers, 'X-Forwarded-For': target.forwardedFor };
    // The client sets no time limit of its own. A request that gets no answer is given up here.
    const patience = AbortSignal.timeout(CLIENT_PATIENCE);
    const response = await fetch(url, { ...init, headers, signal: patience }).catch((error) => {
      if (patience.aborted) {
        complaints.push(`timed out after ${CLIENT_PATIENCE} ms waiting for the answer to ${label}`);
        target.shared.silent += 1;
      }
      throw error;
    });
    target.shared.silent = 0;
    if (creates && response.status === 201) spent.uploadBytes += Math.max(init.body.length, SMALLEST_UPLOAD_CHARGE);
    try {
      check(response.headers.getSetCookie().length === 0, `the answer to ${label} sets a cookie`);
      const requestId = checkEnvelope(target, label, {
        value: (name) => response.headers.get(name),
        count: () => null,
        names: [...response.headers.keys()],
      });
      target.shared.seen.push({
        label,
        requestId,
        method,
        route: pathname,
        status: response.status,
        error: undefined,
        size: undefined,
        client: target.address,
      });
    } catch (error) {
      complaints.push(error instanceof Failure ? error.message : `an answer to ${label} could not be looked at`);
    }
    return response;
  };
}

/** What `promise` rejects with, or null if it resolves. */
async function rejection(promise) {
  try {
    await promise;
    return null;
  } catch (error) {
    return error;
  }
}

// The names and the codes of the errors that the reference client and its two modules throw.
const CLIENT_ERROR_NAMES = new Set(['ApiError', 'ClientError', 'CryptoError', 'Failure', 'Error', 'TypeError', 'RangeError', 'AbortError', 'TimeoutError']);
const CLIENT_ERROR_CODES = new Set([
  ...ERROR_CODES,
  'network',
  'bad_response',
  'bad_link',
  'bad_version',
  'corrupt',
  'bad_origin',
  'bad_ttl',
  'bad_reads',
  'bad_item',
  'empty',
  'input',
  'output',
  'unconfirmed',
]);

/** Holds `error` to be the reference client's report of one API error. */
function failedAs(error, name, code, what) {
  check(error !== null, `${what} succeeded; it has to fail as ${code}`);
  // Printed only if it is one of the names and codes that the clients have: see printableName().
  const safe = (value, known) => (known.has(value) ? value : 'something else');
  check(
    error?.name === name && error.code === code,
    () => `${what} failed as ${safe(error?.name, CLIENT_ERROR_NAMES)} ${safe(error?.code, CLIENT_ERROR_CODES)}, not as ${name} ${code}`,
  );
  return error;
}

/**
 * Holds `link` to be a version 1 link to this instance, with a check value that an independent
 * SHA-256 confirms, and hides its id, its key and the link itself.
 */
function studyLink(link, target, place) {
  check(typeof link === 'string', `${place}: no link came back`);
  const start = `${target.origin}/s#1.`;
  check(link.startsWith(start), `${place} does not start with the origin of the instance and /s#1. (${link.length} characters)`);
  const parts = /^([0-9a-f]{32})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{4})$/.exec(link.slice(start.length));
  check(parts, `${place} is not <id>.<key>.<check> after /s#1. (${link.length} characters)`);
  const [, id, key, digits] = parts;
  hidden.id(`the id in ${place}`, id);
  hidden.hide(`the key in ${place}`, key);
  hidden.hide(`the bytes of the key in ${place}`, Buffer.from(key, 'base64url'));
  hidden.hide(`${place}, from the # on`, link.slice(link.indexOf('#')));
  check(digits === checkValue(id, key), `the check value of ${place} is not the first two bytes of SHA-256 over "<id>.<key>"`);
  // A key seals one blob. Two links with one key, or a key of a few different bytes, mean
  // that the keys do not come from a random number generator.
  check(!keysOfTheRun.has(key), `the key in ${place} is the key of an earlier link of this run: every item has to get a new one`);
  keysOfTheRun.add(key);
  check(new Set(Buffer.from(key, 'base64url')).size >= 9, `the key in ${place} has fewer than nine different bytes: it does not come from a random number generator`);
  return { id, key };
}

/** The environment that the reference client is run in as a command: nothing of this process's but the CA file. */
function clientEnvironment() {
  // The command runs in another directory: for the instances of this run the file is named in full.
  const authorities = ownTls?.authorities ?? process.env.NODE_EXTRA_CA_CERTS;
  return authorities ? { NODE_EXTRA_CA_CERTS: authorities } : {};
}

/**
 * Runs examples/st.mjs as a command, with `input` on its standard input, in a directory of its
 * own. `environment` is the whole of its environment: that of clientEnvironment(), unless a
 * check is about what the command does in another one.
 */
async function runClient(args, input, directory, environment = clientEnvironment()) {
  await pace(3);
  const child = trackProcess(
    spawn(process.execPath, [join(ROOT, 'examples', 'st.mjs'), ...args], {
      cwd: directory,
      env: environment,
      stdio: ['pipe', 'pipe', 'pipe'],
    }),
  );
  const stdout = [];
  const stderr = [];
  child.stdout.on('data', (piece) => stdout.push(piece));
  child.stderr.on('data', (piece) => stderr.push(piece));
  child.stdin.on('error', () => {}); // The command may end before it has read its input.
  child.stdin.end(input);
  const ended = new Promise((resolve, reject) => {
    child.on('error', () => reject(new Failure(`the reference client could not be started as a command`)));
    child.on('close', (code) => resolve(code));
  });
  const what = `the command "st.mjs ${args[0]}"`;
  const code = await withTimeout(ended, 30_000, `${what} to end`).catch((error) => {
    child.kill('SIGKILL');
    throw error;
  });
  return { what, code, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr).toString('utf8') };
}

/** What a command wrote to standard error, if nothing in it has to stay out of a public log. */
function shown(stderr) {
  // Nothing that is hidden, and nothing that is as long as an id or a key or starts like the
  // fragment of a link: the command may have failed before this test learned its link.
  const shaped = /[0-9a-f]{32}|[A-Za-z0-9_-]{43}|#1\.[0-9a-f]{6}/i.test(stderr);
  const clean = !shaped && hidden.foundIn(stderr).length === 0 && /^[\x20-\x7e\n]*$/.test(stderr) && stderr.length <= 400;
  return clean ? JSON.stringify(stderr) : `${stderr.length} characters that are not shown`;
}

// ---------------------------------------------------------------------------------------------
// A: the binary
// ---------------------------------------------------------------------------------------------

/** Every file under web/, by its path below web/, in byte-wise order of the paths. */
function webFiles() {
  const found = [];
  const walk = (directory, prefix) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (entry.isDirectory()) walk(join(directory, entry.name), `${prefix}${entry.name}/`);
      else found.push(`${prefix}${entry.name}`);
    }
  };
  walk(WEB, '');
  return found.sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
}

/**
 * The manifest hash of web/, computed here and with nothing of the server: SHA-256 over one
 * line for each file, "<sha256 of the file, hex><two spaces><path below web/>\n", in byte-wise
 * order of the paths.
 */
function manifestHash(files) {
  const lines = files.map((file) => `${sha256Hex(readFileSync(join(WEB, file)))}  ${file}\n`);
  return sha256Hex(Buffer.from(lines.join(''), 'utf8'));
}

async function versionOf(binary) {
  const ran = await runBinary(binary, ['--version'], { what: 'the binary with --version' });
  outputs.push({ name: 'the binary with --version', stdout: ran.stdout, stderr: ran.stderr, directory: ran.directory });
  check(ran.code === 0 && ran.signal === null, `--version ended with exit code ${ran.code} and signal ${ran.signal}`);
  check(ran.stderr === '', `--version wrote ${ran.stderr.length} bytes to standard error`);
  const printed = /^secrets-transfer ([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*)\nassets sha256:([0-9a-f]{64})\n$/.exec(ran.stdout);
  check(printed, '--version does not print "secrets-transfer <version>", then "assets sha256:<64 hex>", and nothing else');
  return { version: printed[1], assets: printed[2] };
}

// ---------------------------------------------------------------------------------------------
// B: static files
// ---------------------------------------------------------------------------------------------

/** The path a file of web/ is served at; null for the 404 page, which has none. */
function routeOf(file) {
  if (file === 'index.html') return '/';
  if (file === '404.html') return null;
  if (!file.includes('/') && file.endsWith('.html')) return `/${file.slice(0, -'.html'.length)}`;
  return `/${file}`;
}

const contentTypeOf = (file) => CONTENT_TYPES[file.slice(file.lastIndexOf('.') + 1)];

function sameFile(body, file, label) {
  const bytes = readFileSync(join(WEB, file));
  check(body.equals(bytes), () => {
    let at = 0;
    while (at < body.length && at < bytes.length && body[at] === bytes[at]) at += 1;
    return `the body of ${label} differs from web/${file} at byte ${at} (${body.length} bytes, the file has ${bytes.length})`;
  });
}

// What a browser sends with every request. The service must not compress for it.
const AS_A_BROWSER = [
  ['Accept', '*/*'],
  ['Accept-Encoding', 'gzip, deflate, br, zstd'],
];

async function staticFiles(target, files) {
  let served = 0;
  for (const file of files) {
    const route = routeOf(file);
    if (route === null) continue;
    const type = contentTypeOf(file);
    check(type !== undefined, `this test does not know the content type of web/${file}`);
    const size = readFileSync(join(WEB, file)).length;

    const got = await ask(target, { label: `GET ${route}`, path: route, headers: AS_A_BROWSER });
    check(got.status === 200, () => `GET ${route} was answered ${said(got)}: web/${file} is not served there`);
    check(got.get('content-type') === type, `GET ${route} is not served as ${type}`);
    sameFile(got.body, file, `GET ${route}`);

    const head = await ask(target, { label: `HEAD ${route}`, method: 'HEAD', path: route, headers: AS_A_BROWSER });
    check(head.status === 200, `HEAD ${route} was answered ${head.status}`);
    check(head.get('content-type') === type, `HEAD ${route} is not answered as ${type}`);
    check(head.get('content-length') === String(size), `HEAD ${route} does not give the length of web/${file}`);
    served += 1;
  }
  check(served >= 15, `only ${served} files under web/ have a route`);
  return `${served} files`;
}

async function notFoundPage(target) {
  check(contentTypeOf('404.html') === CONTENT_TYPES.html, 'web/404.html is not a page');
  const size = readFileSync(join(WEB, '404.html')).length;
  const unknown = [
    ['/index.html', 'GET /index.html'],
    ['/s.html', 'GET /s.html'],
    ['/s/', 'GET /s/'],
    ['/S', 'GET /S'],
    ['/404.html', 'GET /404.html'],
    ['/assets/', 'GET /assets/'],
    ['/assets/app.css/', 'GET /assets/app.css/'],
    ['/api', 'GET /api'],
    [`/${hidden.canary('an unknown path')}`, 'GET of a path that nothing is served at'],
    [`/assets/${hidden.canary('an unknown path under /assets/')}.mjs`, 'GET of an unknown path under /assets/'],
  ];
  for (const [path, label] of unknown) {
    const got = await ask(target, { label, path, headers: AS_A_BROWSER });
    check(got.status === 404, () => `${label} was answered ${said(got)}, not with the 404 page`);
    check(got.get('content-type') === CONTENT_TYPES.html, `the 404 for ${label} is not a page`);
    sameFile(got.body, '404.html', label);
  }
  const head = await ask(target, {
    label: 'HEAD of a path that nothing is served at',
    method: 'HEAD',
    path: `/${hidden.canary('an unknown path, asked with HEAD')}`,
  });
  check(head.status === 404 && head.get('content-type') === CONTENT_TYPES.html, `a HEAD of an unknown path was answered ${head.status}`);
  check(head.get('content-length') === String(size), 'a HEAD of an unknown path does not give the length of web/404.html');
  return `${unknown.length + 1} paths`;
}

// ---------------------------------------------------------------------------------------------
// C: response headers
// ---------------------------------------------------------------------------------------------

// ask() holds every answer of the run to the headers of the plan. This check names the six
// kinds of response that the task lists and counts what was looked at, so that it cannot pass
// because nothing was asked.
async function headersOnEveryKind(target) {
  const kinds = [
    ['a page', { label: 'GET /', path: '/' }, 200, CONTENT_TYPES.html],
    ['an asset', { label: 'GET /assets/app.css', path: '/assets/app.css' }, 200, CONTENT_TYPES.css],
    ['an API success', { label: `GET ${CONFIG}`, path: CONFIG }, 200, 'application/json'],
    [
      'an API error',
      {
        label: `POST ${REVEAL} of an id that was never stored`,
        method: 'POST',
        path: REVEAL,
        headers: [JSON_TYPE],
        body: JSON.stringify({ id: unknownId() }),
      },
      404,
      'application/json',
    ],
    ['the 404 page', { label: 'GET /no-such-page', path: '/no-such-page' }, 404, CONTENT_TYPES.html],
    ['a 405', { label: `GET ${CREATE}`, path: CREATE }, 405, 'application/json'],
  ];
  const before = requestIds.size;
  for (const [kind, request, status, type] of kinds) {
    const got = await ask(target, request);
    check(got.status === status, () => `${request.label}, which stands for ${kind}, was answered ${said(got)}, not ${status}`);
    check(got.get('content-type') === type, `${request.label}, which stands for ${kind}, is not ${type}`);
    // Spelled out once more, so that this check holds whatever ask() comes to do.
    for (const [name, value] of FIXED_HEADERS) {
      check(got.get(name) === value, `${kind} (${request.label}) lacks ${name} as the plan has it`);
    }
    check(/^[0-9a-f]{16}$/.test(got.get('x-request-id') ?? ''), `${kind} (${request.label}) has no X-Request-Id`);
    check(got.all('set-cookie').length === 0, `${kind} sets a cookie`);
    check(!got.headers.some(([name]) => name.startsWith('access-control-')), `${kind} carries a CORS header`);
    const hsts = got.get('strict-transport-security');
    if (target.hsts === 'present') check(hsts === STRICT_TRANSPORT_SECURITY, `${kind} has no Strict-Transport-Security`);
    if (target.hsts === 'absent') check(hsts === null, `${kind} carries Strict-Transport-Security on plain HTTP on loopback`);
  }
  check(requestIds.size === before + kinds.length, 'the six answers did not bring six new request ids');
  const policy = target.hsts === 'either' ? `on ${target.shared.hsts === 'with' ? 'all' : 'none'} of them` : target.hsts;
  return `${kinds.length} kinds of response, ${FIXED_HEADERS.length + 1} headers each, Strict-Transport-Security ${policy}`;
}

// ---------------------------------------------------------------------------------------------
// D: the reference client
// ---------------------------------------------------------------------------------------------

const describeViews = (value) => (value === 'unlimited' || Number.isSafeInteger(value) ? String(value) : 'nothing usable');

async function textRoundTrip(target) {
  const client = { fetch: clientFetch(target) };
  const text = `p\u00e4ss \u2713 \u79d8\u5bc6 ${hidden.canary('the text of the one-view secret')}\n second line\ttab`;
  hidden.hide('the text of the one-view secret, as its bytes', text);
  const sent = await send(target.origin, { kind: 'text', text }, { ttl: 300, reads: 1, ...client });
  const { key } = studyLink(sent.link, target, 'the link of the one-view text');
  check(sent.expiresIn === 300, `the server gave the text ${sent.expiresIn} seconds, not the 300 asked for`);
  sealedAsTheFormatSays(target, key, { kind: 'text', text }, 'the blob of the one-view text');

  const got = await receive(sent.link, client);
  check(got.item.kind === 'text', 'what came back for a text is not a text');
  check(
    got.item.text === text,
    () => `the text that came back is not the text that was sent (${got.item.text.length} characters, sent ${text.length})`,
  );
  check(got.remaining === 0, `the only view of a link left ${describeViews(got.remaining)} views, not 0`);
  check(got.expiresIn === 0, `the only view of a link left ${got.expiresIn} seconds, not 0`);

  // One view burns: the same link, a moment later.
  failedAs(await rejection(receive(sent.link, client)), 'ApiError', 'not_found', 'the second receive of a one-view link');
  return sent.link;
}

async function fileRoundTrip(target) {
  const client = { fetch: clientFetch(target) };
  const data = new Uint8Array(randomBytes(200_003));
  for (const [what, at] of [['start', 0], ['middle', 100_000], ['end', data.length - 24]]) {
    hidden.hide(`the content of the file (its ${what})`, data.subarray(at, at + 24));
  }
  const word = hidden.canary('the name of the file');
  // A path, a character that reverses what follows on screen, a character Windows reserves and
  // a space at the end: the sanitiser of the format takes all four out.
  const name = `..\\../${word} re\u202eport?.txt `;
  const safeName = `${word} report.txt`;
  const sent = await send(target.origin, { kind: 'file', name, data }, { ttl: 300, reads: 1, ...client });
  const { key } = studyLink(sent.link, target, 'the link of the file');
  // The sending side cleans the name before it is encrypted: the frame holds the cleaned one.
  sealedAsTheFormatSays(target, key, { kind: 'file', name: safeName, data }, 'the blob of the file');

  const got = await receive(sent.link, client);
  check(got.item.kind === 'file', 'what came back for a file is not a file');
  check(got.item.name !== name, 'the name of the file came back as it was sent: the sanitiser changed nothing');
  check(
    got.item.name === safeName,
    () => `the name of the file is not the sanitised one (${got.item.name.length} characters, expected ${safeName.length})`,
  );
  check(
    got.item.data instanceof Uint8Array && Buffer.from(got.item.data).equals(Buffer.from(data)),
    () => `the bytes of the file that came back are not the bytes that were sent (${got.item.data?.length} bytes, sent ${data.length})`,
  );
  check(got.remaining === 0, `the only view of the file left ${describeViews(got.remaining)} views, not 0`);
  return `${data.length} bytes; the blob opens with node:crypto under the key of the link, as the frame of the format`;
}

/**
 * The receiving side must not trust the name in a frame: the sender is not trusted, and what
 * the sending side of this code base cleans, another client need not. So the frame is made
 * here, with a name that no sanitiser has seen, sealed here and stored by a request of this
 * test. The reference client has to give the file out under the cleaned name as a library. As a
 * command it has to report that name and save the file under a name of its own making: a name
 * that passes the sanitiser can still be one that other programs load by name.
 */
async function fileFromAnotherClient(target) {
  const client = { fetch: clientFetch(target) };
  const word = hidden.canary('the name of the file that another client sealed');
  // A path up and out with both separators, the character that reverses what follows on
  // screen (so that "fdp.bin" reads as "nib.pdf"), a control character, and dots and a space
  // at the end. By the rules of docs/PROTOCOL.md, "File names": the separators, U+202E and
  // U+0007 go, and then the dots and the space at both ends.
  const name = `../..\\.ssh/${word} \u202efdp.\u0007bin. .`;
  const cleaned = `ssh${word} fdp.bin`;
  hidden.hide('the name of the file that another client sealed, as it stands in the frame', name);
  const data = randomBytes(3000);
  hidden.hide('the content of the file that another client sealed (its start)', data.subarray(0, 24));
  hidden.hide('the content of the file that another client sealed (its end)', data.subarray(data.length - 24));
  const { blob, key } = sealFrame(frameOf(1, name, data));
  // Two views: one for the library, one for the command.
  const stored = storedBy(
    await upload(target, blob, { query: '?ttl=300&reads=2', label: `POST ${CREATE} of a file that this test sealed under a hostile name` }),
    'the file that another client sealed',
    blob,
  );
  const link = `${target.origin}/s#1.${stored.id}.${key}.${checkValue(stored.id, key)}`;
  studyLink(link, target, 'the link of the file that another client sealed');

  const got = await receive(link, client);
  check(got.item.kind === 'file', 'what receive() gave out for a file that another client sealed is not a file');
  check(got.item.name !== name, 'receive() gave out the name as it stands in the frame: the receiving side cleaned nothing');
  check(
    got.item.name === cleaned,
    () => `receive() did not give out the cleaned name of the file (${got.item.name.length} characters, expected ${cleaned.length})`,
  );
  check(
    got.item.data instanceof Uint8Array && Buffer.from(got.item.data).equals(data),
    () => `receive() did not give out the bytes that were sealed (${got.item.data?.length} bytes, sealed ${data.length})`,
  );
  check(got.remaining === 1, `the first of two views left ${describeViews(got.remaining)} views, not 1`);

  // The command saves a file in the directory it runs in, as st-received-<12 hex digits>.bin.
  // That directory lies two levels below one of this test's own, so that a file written
  // through "../.." would still land where it is seen, and removed.
  const outer = tempDir('secrets-transfer-e2e-');
  const directory = join(outer, 'a', 'b');
  mkdirSync(directory, { recursive: true });
  const ran = await runClient(['receive', '-'], `${link}\n`, directory);
  spent.revealsAndDeletes += 1;
  check(ran.code === 0, () => `${ran.what} of a file ended with exit code ${ran.code} and wrote ${shown(ran.stderr)}`);
  check(ran.stdout.length === 0, `${ran.what} of a file wrote ${ran.stdout.length} bytes to standard output`);
  const left = filesIn(outer);
  check(
    left.length === 1 && /^a\/b\/st-received-[0-9a-f]{12}\.bin$/.test(left[0]),
    () => {
      const inPlace = left.filter((file) => file.startsWith('a/b/') && !file.slice(4).includes('/')).length;
      return `${ran.what} of a file left ${left.length} files, ${inPlace} of them in the directory it ran in, and not the one file under a name of the client's own making`;
    },
  );
  const saved = bytesOf(join(outer, left[0]));
  check(saved !== null && saved.equals(data), `the file that ${ran.what} saved does not have the bytes that were sealed (${saved?.length} bytes, sealed ${data.length})`);
  // Its notes, in this order: the cleaned name that the sender gave the file, where the file
  // went, and the views. The first two are known to the letter, and no other holds anything
  // of the run.
  const notes = ran.stderr.split('\n').filter((line) => line !== '');
  check(notes.every((line) => line.startsWith('st: ')), `${ran.what} of a file wrote a line to standard error that is not one of its notes`);
  const named = `st: the sender named the file "${cleaned}"`;
  const savedTo = `st: saved the file to ${join(outer, left[0])}`;
  check(notes[0] === named, `${ran.what} of a file did not first report the cleaned name that the sender gave the file`);
  check(notes[1] === savedTo, `${ran.what} of a file did not note, after the name, where it saved the file`);
  const leaked = hidden.foundIn(notes.filter((line) => line !== named && line !== savedTo).join('\n'));
  check(leaked.length === 0, `${ran.what} of a file wrote to standard error: ${leaked.join('; ')}`);
  check(notes.length === 3 && notes[2] === 'st: that was the last view; the secret is now destroyed', `${ran.what} of a file did not end its ${notes.length} notes with the one that this was the last view`);
  return `a name of ${name.length} characters in the frame; receive() gives the file out under the cleaned name of ${cleaned.length}, and "receive -" reports that name and saves exactly one file, under a name of its own making`;
}

async function threeViews(target) {
  const client = { fetch: clientFetch(target) };
  const text = `three views ${hidden.canary('the text of the three-view secret')}`;
  const sent = await send(target.origin, { kind: 'text', text }, { ttl: 300, reads: 3, ...client });
  const { key } = studyLink(sent.link, target, 'the link with three views');
  sealedAsTheFormatSays(target, key, { kind: 'text', text }, 'the blob of the three-view text');
  let before = 300;
  for (const left of [2, 1, 0]) {
    const got = await receive(sent.link, client);
    check(
      got.item.kind === 'text' && got.item.text === text,
      `a view of the three-view link did not bring the text (view with ${left} left)`,
    );
    check(got.remaining === left, `a view of the three-view link left ${describeViews(got.remaining)} views, not ${left}`);
    if (left === 0) {
      check(got.expiresIn === 0, `the last view left ${got.expiresIn} seconds, not 0`);
    } else {
      check(
        Number.isSafeInteger(got.expiresIn) && got.expiresIn <= before && got.expiresIn > 300 - 120,
        `a view of a link with 300 seconds left ${got.expiresIn} seconds`,
      );
      before = got.expiresIn;
    }
  }
  failedAs(await rejection(receive(sent.link, client)), 'ApiError', 'not_found', 'the fourth receive of a three-view link');
  return { size: target.shared.lastUpload };
}

async function manyViewsAndDestroy(target, config) {
  const client = { fetch: clientFetch(target) };
  // Unlimited where the instance allows it. Otherwise as many views as this check uses and one more.
  const reads = config.reads.unlimited ? 'unlimited' : 4;
  check(reads === 'unlimited' || config.reads.max >= 4, 'the instance allows neither unlimited views nor four');
  const text = `many views ${hidden.canary('the text of the secret that is destroyed')}`;
  const sent = await send(target.origin, { kind: 'text', text }, { ttl: 300, reads, ...client });
  const { key } = studyLink(sent.link, target, 'the link that is destroyed');
  sealedAsTheFormatSays(target, key, { kind: 'text', text }, 'the blob of the text that is destroyed');
  let before = 300;
  // Against E2E_ORIGIN two views: the requests to reveal and delete are counted there.
  const views = target.own ? 3 : 2;
  for (let view = 1; view <= views; view += 1) {
    const got = await receive(sent.link, client);
    check(got.item.kind === 'text' && got.item.text === text, `view ${view} of the link did not bring the text`);
    check(
      got.remaining === (reads === 'unlimited' ? 'unlimited' : reads - view),
      `view ${view} of ${reads} left ${describeViews(got.remaining)} views`,
    );
    check(
      Number.isSafeInteger(got.expiresIn) && got.expiresIn <= before && got.expiresIn > 300 - 120,
      `view ${view} of a link with 300 seconds left ${got.expiresIn} seconds`,
    );
    before = got.expiresIn;
  }
  await destroy(sent.link, client);
  failedAs(await rejection(receive(sent.link, client)), 'ApiError', 'not_found', 'a receive after destroy');
  // The second destroy finds nothing, and that is not an error.
  await destroy(sent.link, client);
  return { size: target.shared.lastUpload, reads, views };
}

async function clientAsACommand(target) {
  const directory = tempDir('secrets-transfer-e2e-');
  const text = `from a pipe ${hidden.canary('the text that the command sends')}\nsecond line \u00fc\n`;
  const lines = (stderr) => stderr.split('\n').filter((line) => line !== '');
  const quiet = (ran) => {
    const leaked = hidden.foundIn(ran.stderr);
    check(leaked.length === 0, `${ran.what} wrote to standard error: ${leaked.join('; ')}`);
    check(
      lines(ran.stderr).every((line) => line.startsWith('st: ')),
      `${ran.what} wrote a line to standard error that is not one of its notes`,
    );
  };

  const sent = await runClient(['send', target.origin, '--ttl', '300', '--reads', '2'], text, directory);
  check(sent.code === 0, () => `${sent.what} ended with exit code ${sent.code} and wrote ${shown(sent.stderr)}`);
  const printed = sent.stdout.toString('utf8');
  check(
    printed.endsWith('\n') && printed.indexOf('\n') === printed.length - 1,
    `${sent.what} did not print exactly one line (${printed.length} characters)`,
  );
  const link = printed.slice(0, -1);
  studyLink(link, target, 'the link that the command printed');
  spent.uploadBytes += SMALLEST_UPLOAD_CHARGE;
  quiet(sent);

  // The link goes in on standard input, so it is in no process list.
  const got = await runClient(['receive', '-'], `${link}\n`, directory);
  check(got.code === 0, () => `${got.what} ended with exit code ${got.code} and wrote ${shown(got.stderr)}`);
  check(
    got.stdout.equals(Buffer.from(text, 'utf8')),
    `${got.what} did not print the text exactly (${got.stdout.length} bytes, sent ${Buffer.byteLength(text)})`,
  );
  quiet(got);
  check(/views left: 1\b/.test(got.stderr), `${got.what} did not report that one view is left`);
  spent.revealsAndDeletes += 1;

  const destroyed = await runClient(['destroy', '-'], `${link}\n`, directory);
  check(destroyed.code === 0, () => `${destroyed.what} ended with exit code ${destroyed.code} and wrote ${shown(destroyed.stderr)}`);
  check(destroyed.stdout.length === 0, `${destroyed.what} wrote to standard output`);
  quiet(destroyed);
  spent.revealsAndDeletes += 1;

  const gone = await runClient(['receive', '-'], `${link}\n`, directory);
  check(gone.code === 1, `${gone.what} of a destroyed link ended with exit code ${gone.code}, not 1`);
  check(gone.stdout.length === 0, `${gone.what} of a destroyed link wrote to standard output`);
  quiet(gone);
  check(lines(gone.stderr).length === 1, `${gone.what} of a destroyed link wrote ${lines(gone.stderr).length} lines to standard error`);
  spent.revealsAndDeletes += 1;
  check(readdirSync(directory).length === 0, 'the commands left a file behind');
  return 'send, receive, destroy, receive';
}

// ---------------------------------------------------------------------------------------------
// E: the API with raw requests
// ---------------------------------------------------------------------------------------------

/** A Content-Length for a body that is declared and never sent. */
const declares = (bytes) => ['Content-Length', String(bytes)];

async function wrongContentTypes(target) {
  // The three types a page of another site may send without asking first (a "simple" request)
  // are among them: refusing them is what keeps such pages from calling the API.
  const wrong = {
    [CREATE]: [
      'application/json',
      'text/plain',
      'application/x-www-form-urlencoded',
      'multipart/form-data; boundary=x',
      'application/octet-streamx',
      'application',
    ],
    [REVEAL]: [
      'application/octet-stream',
      'text/plain',
      'application/x-www-form-urlencoded',
      'multipart/form-data; boundary=x',
      'application/jsonx',
      'text/json',
    ],
    [DELETE]: ['text/plain', 'application/octet-stream', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x'],
  };
  let count = 0;
  for (const [path, types] of Object.entries(wrong)) {
    // The head is all that is sent. It announces the body that the route takes, so that only
    // the type is wrong; a server that accepts the type is then given that body, to say so.
    const whole = path === CREATE ? () => blobOf() : () => JSON.stringify({ id: unknownId() });
    const length = declares(path === CREATE ? 1053 : 41);
    // Against E2E_ORIGIN one wrong type for each route: the requests to reveal and delete are counted.
    for (const type of target.own ? types : types.slice(0, 1)) {
      await refusedFromItsHead(
        target,
        { label: `POST ${path} as ${type}`, method: 'POST', path, headers: [['Content-Type', type], length] },
        415,
        'unsupported_media_type',
        whole,
      );
      count += 1;
    }
    if (!target.own) continue;
    await refusedFromItsHead(
      target,
      { label: `POST ${path} without a Content-Type`, method: 'POST', path, headers: [length] },
      415,
      'unsupported_media_type',
      whole,
    );
    const right = path === CREATE ? OCTETS : JSON_TYPE;
    await refusedFromItsHead(
      target,
      { label: `POST ${path} with two Content-Type headers`, method: 'POST', path, headers: [right, right, length] },
      415,
      'unsupported_media_type',
      whole,
    );
    count += 2;
  }
  return target.own ? `${count} requests, no body sent` : `${count} requests, no body sent; one wrong type for each route (${REDUCED})`;
}

async function uploadsWithoutLength(target) {
  // Each head is all that is sent: the server refuses before it reads a body. One that takes
  // a chunked upload waits for the chunks instead; it is then sent them, to say what it does.
  const chunked = ['Transfer-Encoding', 'chunked'];
  const inChunks = () => chunkedBody(blobOf());
  await refusedFromItsHead(
    target,
    { label: `POST ${CREATE} with a chunked body`, method: 'POST', path: `${CREATE}?ttl=60&reads=1`, headers: [OCTETS, chunked] },
    411,
    'length_required',
    inChunks,
  );
  // The other two only where nothing stands in between: a proxy may give a request that has
  // no length one of its own.
  if (!target.own) return `1 request, no body sent; the two other forms of a missing length are not asked (${REDUCED})`;
  // No length at all is no body at all: there is nothing to wait for, and nothing to send after it.
  refused(
    await ask(target, {
      label: `POST ${CREATE} with no length at all`,
      method: 'POST',
      path: `${CREATE}?ttl=60&reads=1`,
      headers: [OCTETS],
    }),
    411,
    'length_required',
  );
  // A Content-Length next to Transfer-Encoding does not count as one.
  await refusedFromItsHead(
    target,
    {
      label: `POST ${CREATE} with a chunked body and a Content-Length`,
      method: 'POST',
      path: `${CREATE}?ttl=60&reads=1`,
      headers: [OCTETS, declares(1053), chunked],
    },
    411,
    'length_required',
    inChunks,
  );
  return '3 requests, no body sent';
}

async function uploadsTooLarge(target, config) {
  const over = [config.max_bytes + 1];
  if (target.own) over.push(config.max_bytes * 16, 2 ** 40);
  for (const bytes of over) {
    // Only the head is sent. An answer shows that the server did not wait for the body.
    await refusedFromItsHead(
      target,
      {
        label: `POST ${CREATE} that declares ${bytes} bytes and sends none`,
        method: 'POST',
        path: `${CREATE}?ttl=60&reads=1`,
        headers: [OCTETS, declares(bytes)],
      },
      413,
      'too_large',
      announced(bytes),
    );
  }
  return target.own ? `${over.length} requests, no body sent` : `${over.length} request, no body sent; one length above the limit (${REDUCED})`;
}

async function blobsTooSmallOrWrong(target, config) {
  const cases = [
    ['a blob of 28 bytes', blobOf(28)],
    ['a blob whose first byte is 0x02', blobOf(1053, 0x02)],
  ];
  if (target.own) {
    cases.push(['a blob of one byte', blobOf(1)], ['an empty body', blobOf(0)], ['a blob whose first byte is 0x00', blobOf(1053, 0x00)], [
      'a blob whose first byte is 0xff',
      blobOf(2077, 0xff),
    ]);
  }
  for (const [what, blob] of cases) {
    refused(await upload(target, blob, { query: '?ttl=60&reads=1', label: `POST ${CREATE} of ${what}` }), 400, 'bad_request');
  }

  // The other side of the limit, and the defaults: 29 bytes with no query are stored with the
  // operator's lifetime and views, and come back as they went.
  const smallest = blobOf(29);
  const stored = storedBy(
    await upload(target, smallest, { query: '', label: `POST ${CREATE} of 29 bytes without a query` }),
    'the smallest blob',
    smallest,
  );
  check(
    stored.expiresIn === config.ttl.default,
    `an upload without ttl got ${stored.expiresIn} seconds, not the default of ${config.ttl.default}`,
  );
  const left = config.reads.default - 1;
  const view = await postId(target, REVEAL, stored.id, { label: `POST ${REVEAL} of the smallest blob` });
  const seconds = handedOut(view, smallest, { remaining: left });
  if (left === 0) {
    check(seconds === 0, `the last view answered X-Expires-In: ${seconds}, not 0`);
    refused(await postId(target, REVEAL, stored.id, { label: `POST ${REVEAL} of the smallest blob, again` }), 404, 'not_found');
  } else {
    check(
      seconds <= config.ttl.default && seconds > config.ttl.default - 120,
      `a view right after the upload left ${seconds} seconds of ${config.ttl.default}`,
    );
    // It would stay for the default lifetime otherwise.
    const gone = await postId(target, DELETE, stored.id, { label: `POST ${DELETE} of the smallest blob` });
    check(gone.status === 204, () => `the delete was answered ${said(gone)}, not 204`);
  }
  return `${cases.length} refused, 29 bytes stored and handed out${target.own ? '' : ` (${REDUCED})`}`;
}

async function malformedQueries(target, config) {
  const queries = [
    ['an unknown parameter', '?ttl=60&reads=1&x=1'],
    ['an unknown parameter alone', `?${hidden.canary('the name of an unknown query parameter')}=1`],
    ['ttl twice', '?ttl=60&ttl=60'],
    ['reads twice', '?reads=1&ttl=60&reads=1'],
    ['an empty ttl', '?ttl=&reads=1'],
    ['an empty reads', '?ttl=60&reads='],
    ['a percent-encoded ttl', '?ttl=%36%30&reads=1'],
    ['a percent-encoded reads', '?ttl=60&reads=%31'],
    ['ttl=59', '?ttl=59&reads=1'],
    ['a ttl above the maximum', `?ttl=${config.ttl.max + 1}&reads=1`],
    ['reads=0', '?ttl=60&reads=0'],
    ['reads=255', '?ttl=60&reads=255'],
  ];
  if (target.own) {
    queries.push(
      ['a percent-encoded name', '?%74tl=60&reads=1'],
      ['a parameter without a value', '?ttl&reads=1'],
      ['an empty parameter', '?ttl=60&&reads=1'],
      ['an "&" at the end', '?ttl=60&reads=1&'],
      ['ttl=0', '?ttl=0&reads=1'],
      ['a negative ttl', '?ttl=-60&reads=1'],
      ['a ttl with a plus sign', '?ttl=+60&reads=1'],
      ['a ttl with a decimal point', '?ttl=60.0&reads=1'],
      ['a ttl with an exponent', '?ttl=6e1&reads=1'],
      ['a ttl in hex', '?ttl=0x3c&reads=1'],
      ['a ttl with a space', '?ttl=60%20&reads=1'],
      ['a ttl of 30 digits', `?ttl=${'9'.repeat(30)}&reads=1`],
      ['reads=256', '?ttl=60&reads=256'],
      ['reads above the maximum', `?ttl=60&reads=${config.reads.max + 1}`],
      ['reads=-1', '?ttl=60&reads=-1'],
      ['reads=1.0', '?ttl=60&reads=1.0'],
      ['reads=Unlimited', '?ttl=60&reads=Unlimited'],
      ['reads=unlimited%20', '?ttl=60&reads=unlimited%20'],
      ['a canary as ttl', `?ttl=${hidden.canary('the value of ttl in a refused query')}&reads=1`],
    );
  }
  for (const [what, query] of queries) {
    // The body is sent in full: the server takes a refused upload off the connection before
    // it answers, so that a browser sees the error and not a broken connection.
    refused(await upload(target, blobOf(), { query, label: `POST ${CREATE} with ${what}` }), 400, 'bad_request');
  }
  return `${queries.length} queries${target.own ? '' : ` (${REDUCED})`}`;
}

// docs/PROTOCOL.md, "Spelling": what the server accepts beyond what the committed clients send,
// and a client may rely on.
async function acceptedSpellings(target) {
  // reads before ttl, leading zeros, a media type in another case and with a parameter.
  const blob = blobOf();
  const answer = await upload(target, blob, {
    query: '?reads=002&ttl=0090',
    headers: [],
    label: `POST ${CREATE} with reads before ttl and leading zeros`,
  });
  const stored = storedBy(answer, 'the blob of the spelling check', blob);
  check(stored.expiresIn === 90, `ttl=0090 gave ${stored.expiresIn} seconds, not 90`);

  // A reveal without a Content-Length (a chunked body), JSON with white space, a media type in
  // another case and with a parameter.
  const body = ` { "id" : "${stored.id}" }\n`;
  const view = await ask(target, {
    label: `POST ${REVEAL} with a chunked body, white space in the JSON and "Application/JSON; charset=utf-8"`,
    method: 'POST',
    path: REVEAL,
    headers: [['Content-Type', 'Application/JSON; charset=utf-8'], ['Transfer-Encoding', 'chunked']],
    body: `${Buffer.byteLength(body).toString(16)}\r\n${body}\r\n0\r\n\r\n`,
  });
  handedOut(view, blob, { remaining: 1 });

  const other = blobOf();
  const second = await ask(target, {
    label: `POST ${CREATE} as "APPLICATION/Octet-Stream; charset=binary"`,
    method: 'POST',
    path: `${CREATE}?ttl=60&reads=1`,
    headers: [['Content-Type', 'APPLICATION/Octet-Stream; charset=binary']],
    body: other,
  });
  storedBy(second, 'the blob with the media type in capitals', other);
  return '3 requests';
}

async function bodyEndsEarly(target) {
  const blob = blobOf();
  // 500 of the 1053 declared bytes, and then the sending side is closed. The connection stays
  // open for the answer. Over the TLS of an instance of our own that is the alert with which
  // a client says that it will send no more, and the connection is held to TLS 1.3, which
  // lets a side that has said so go on reading.
  const answer = await ask(target, {
    label: `POST ${CREATE} whose body ends after 500 of 1053 declared bytes`,
    method: 'POST',
    path: `${CREATE}?ttl=60&reads=1`,
    headers: [OCTETS],
    body: blob,
    endAfter: 500,
    handshake: target.secure ? { minVersion: 'TLSv1.3' } : null,
  });
  refused(answer, 400, 'bad_request');
  return target.secure ? 'over TLS 1.3, after the alert that closes the sending side' : undefined;
}

async function malformedIdBodies(target) {
  const id = unknownId('an id in a body that is not the one object');
  const cases = [['an array in place of the object', `["${id}"]`]];
  if (target.own) {
    cases.push(
      ['a number as id', '{"id":5}'],
      ['null as id', '{"id":null}'],
      ['a second member', `{"id":"${id}","note":"${hidden.canary('a second member in the body of a reveal')}"}`],
      ['id twice', `{"id":"${id}","id":"${id}"}`],
      ['an empty object', '{}'],
      ['the id alone, as a JSON string', `"${id}"`],
      ['null', 'null'],
      ['no body', ''],
      ['text that is not JSON', hidden.canary('a body of a reveal that is not JSON')],
      ['bytes that are not UTF-8', Buffer.from([0x7b, 0x22, 0x69, 0x64, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d])],
      ['JSON with text after it', `{"id":"${id}"} x`],
    );
  }
  let count = 0;
  for (const path of target.own ? [REVEAL, DELETE] : [REVEAL]) {
    for (const [what, body] of cases) {
      refused(
        await ask(target, { label: `POST ${path} with ${what}`, method: 'POST', path, headers: [JSON_TYPE], body }),
        400,
        'bad_request',
      );
      count += 1;
    }
  }
  // The cap of 256 bytes: one byte more is refused from its declared length alone, and a body
  // without a declared length when it has grown past the cap.
  await refusedFromItsHead(
    target,
    { label: `POST ${REVEAL} that declares 257 bytes and sends none`, method: 'POST', path: REVEAL, headers: [JSON_TYPE, declares(257)] },
    413,
    'too_large',
    () => `{"id":"${'a'.repeat(248)}"}`,
  );
  count += 1;
  if (target.own) {
    const long = `{"id":"${'a'.repeat(248)}"}`; // 257 bytes
    refused(
      await ask(target, {
        label: `POST ${DELETE} with a chunked body of 257 bytes`,
        method: 'POST',
        path: DELETE,
        headers: [JSON_TYPE, ['Transfer-Encoding', 'chunked']],
        body: `${long.length.toString(16)}\r\n${long}\r\n0\r\n\r\n`,
      }),
      413,
      'too_large',
    );
    // Exactly 256 bytes are read, and are an id that is none: the answer of a missing id.
    refused(
      await ask(target, {
        label: `POST ${REVEAL} with a body of exactly 256 bytes`,
        method: 'POST',
        path: REVEAL,
        headers: [JSON_TYPE],
        body: `{"id":"${'a'.repeat(247)}"}`,
      }),
      404,
      'not_found',
    );
    count += 2;
  }
  return `${count} requests${target.own ? '' : ` (${REDUCED})`}`;
}

/**
 * Missing, used-up and malformed ids must be one answer to a client: the same status, the same
 * body and the same headers. Returns the answer for a missing id, to compare the expired one
 * with at the end of the run.
 */
async function malformedIds(target, usedUpId) {
  const hex = unknownId('the id that the malformed ones are made from');
  const shapes = [
    ['in upper case', hex.toUpperCase()],
    ['one character short', hex.slice(1)],
    ['one character long', `${hex}0`],
    ['with a letter that is no hex digit', `g${hex.slice(1)}`],
    ['empty', ''],
    ['with a space at the end', `${hex} `],
    ['with a line break at the end', `${hex}\n`],
    ['with 0x in front', `0x${hex}`],
    ['written like a UUID', `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`],
    ['in full-width digits', '\uff10\uff11'.repeat(16)],
    ['of 200 characters', 'a'.repeat(200)],
    ['of 32 dots', '.'.repeat(32)],
    ['that is a canary', hidden.canary('a malformed id')],
  ];
  // Against E2E_ORIGIN the requests to reveal and delete are counted: fewer shapes there.
  const [forReveal, forDelete] = target.own ? [shapes, shapes] : [shapes.slice(0, 3), shapes.slice(0, 1)];

  const missing = refused(
    await postId(target, REVEAL, unknownId(), { label: `POST ${REVEAL} of an id that was never stored` }),
    404,
    'not_found',
  );
  for (const [what, id] of forReveal) {
    const answer = await postId(target, REVEAL, id, { label: `POST ${REVEAL} of an id ${what}` });
    sameAnswer(target, answer, missing, `a reveal of an id ${what}, against a reveal of an id that was never stored`);
  }
  // An id that the server did give out, and whose one view is used.
  const usedUp = await postId(target, REVEAL, usedUpId, { label: `POST ${REVEAL} of an id whose one view is used` });
  sameAnswer(target, usedUp, missing, 'a reveal of an id whose one view is used, against a reveal of an id that was never stored');

  const nothing = await postId(target, DELETE, unknownId(), { label: `POST ${DELETE} of an id that was never stored` });
  check(
    nothing.status === 204 && nothing.body.length === 0,
    () => `a delete of an id that was never stored was answered ${said(nothing)}, not 204`,
  );
  for (const [what, id] of forDelete) {
    const answer = await postId(target, DELETE, id, { label: `POST ${DELETE} of an id ${what}` });
    sameAnswer(target, answer, nothing, `a delete of an id ${what}, against a delete of an id that was never stored`);
  }
  const detail = `${forReveal.length + 1} reveals and ${forDelete.length} deletes, each the same answer as for a missing id`;
  return { missing, detail: target.own ? detail : `${detail} (${REDUCED})` };
}

async function crossSitePosts(target) {
  const site = (value) => ['Sec-Fetch-Site', value];
  const blob = blobOf();
  const stored = storedBy(
    await upload(target, blob, { query: '?ttl=300&reads=1', label: `POST ${CREATE} of the blob for the cross-site check` }),
    'the blob of the cross-site check',
    blob,
  );

  // Refused before the handler runs, so the head is all that is sent.
  let count = 0;
  for (const value of ['cross-site', 'same-site']) {
    await refusedFromItsHead(
      target,
      {
        label: `POST ${CREATE} with Sec-Fetch-Site: ${value}`,
        method: 'POST',
        path: `${CREATE}?ttl=60&reads=1`,
        headers: [OCTETS, declares(1053), site(value)],
      },
      403,
      'forbidden',
      () => blobOf(),
    );
    count += 1;
  }
  const others = target.own
    ? [
      [REVEAL, 'cross-site'],
      [REVEAL, 'same-site'],
      [DELETE, 'cross-site'],
      [DELETE, 'same-site'],
      [REVEAL, hidden.canary('the value of a Sec-Fetch-Site header')],
    ]
    : [[REVEAL, 'cross-site'], [DELETE, 'same-site']];
  for (const [path, value] of others) {
    const label = `POST ${path} with Sec-Fetch-Site: ${/^[a-z-]{1,12}$/.test(value) ? value : 'something else'}`;
    refused(
      await ask(target, { label, method: 'POST', path, headers: [JSON_TYPE, site(value)], body: JSON.stringify({ id: stored.id }) }),
      403,
      'forbidden',
    );
    count += 1;
  }

  // Reading is never refused: a link to this site has to work from anywhere.
  const page = await ask(target, { label: 'GET /s with Sec-Fetch-Site: cross-site', path: '/s', headers: [site('cross-site')] });
  check(page.status === 200, `a page asked for from another site was answered ${page.status}`);

  // The refusals used nothing and destroyed nothing: the one view is still there, for the
  // site's own pages.
  const view = await postId(target, REVEAL, stored.id, {
    headers: [site('same-origin')],
    label: `POST ${REVEAL} with Sec-Fetch-Site: same-origin`,
  });
  handedOut(view, blob, { remaining: 0 });
  const own = blobOf();
  storedBy(
    await upload(target, own, {
      query: '?ttl=60&reads=1',
      headers: [site('same-origin')],
      label: `POST ${CREATE} with Sec-Fetch-Site: same-origin`,
    }),
    'the blob stored with Sec-Fetch-Site: same-origin',
    own,
  );
  if (target.own) {
    // "none" is the user: an address typed in, a bookmark.
    const typed = await postId(target, DELETE, unknownId(), { headers: [site('none')], label: `POST ${DELETE} with Sec-Fetch-Site: none` });
    check(typed.status === 204, () => `a delete with Sec-Fetch-Site: none was answered ${said(typed)}`);
  }
  return `${count} refused, and the view they asked for was still there${target.own ? '' : ` (${REDUCED})`}`;
}

/**
 * A page that a browser loaded over plain HTTP under a DNS name can have made that name point
 * at the instance afterwards (DNS rebinding), and the browser then takes its requests for
 * requests to its own origin. What such a page sends to change something is refused by the
 * Origin that its browser puts on the request, and so is "Origin: null", which a page can have
 * its browser send in the place of its origin. A page at an address or at localhost has no name
 * that could be made to point elsewhere, and an origin over HTTPS is held by its certificate.
 */
async function postsOfAPageUnderAName(target) {
  const origin = (value) => ['Origin', value];

  // Refused before the handler runs, so the head is all that is sent.
  let count = 0;
  for (const [what, value] of [
    ['the Origin of a page under a name over plain HTTP', 'http://rebind.example:8080'],
    ['Origin: null', 'null'],
  ]) {
    await refusedFromItsHead(
      target,
      { label: `POST ${CREATE} with ${what}`, method: 'POST', path: `${CREATE}?ttl=60&reads=1`, headers: [OCTETS, declares(1053), origin(value)] },
      403,
      'forbidden',
      () => blobOf(),
    );
    count += 1;
  }
  // An origin over HTTPS is no such page: its upload is stored.
  const own = blobOf();
  storedBy(
    await upload(target, own, {
      query: '?ttl=60&reads=1',
      headers: [origin('https://secrets.example')],
      label: `POST ${CREATE} with an Origin over HTTPS`,
    }),
    'the blob stored with an Origin over HTTPS',
    own,
  );
  if (!target.own) return `${count} uploads refused and one stored; reveal and delete are not asked with an Origin (${REDUCED})`;

  const blob = blobOf();
  const stored = storedBy(
    await upload(target, blob, { query: '?ttl=300&reads=1', label: `POST ${CREATE} of the blob for the Origin check` }),
    'the blob of the Origin check',
    blob,
  );
  for (const [path, value] of [
    [REVEAL, 'null'],
    [REVEAL, `http://${hidden.canary('the host of an Origin header that is refused')}.example`],
    [REVEAL, 'http://localhost.rebind.example'],
    [DELETE, 'null'],
    [DELETE, 'HTTP://Rebind.Example:8080'],
  ]) {
    const label = `POST ${path} with ${value === 'null' ? 'Origin: null' : 'the Origin of a page under a name over plain HTTP'}`;
    refused(
      await ask(target, { label, method: 'POST', path, headers: [JSON_TYPE, origin(value)], body: JSON.stringify({ id: stored.id }) }),
      403,
      'forbidden',
    );
    count += 1;
  }

  // Reading is never refused: a link to this site has to work from anywhere.
  const page = await ask(target, { label: 'GET /s with Origin: null', path: '/s', headers: [origin('null')] });
  check(page.status === 200, `a page asked for with Origin: null was answered ${page.status}`);

  // The refusals used nothing and destroyed nothing: the one view is still there, for a page
  // that was loaded from an address. And a page at localhost may destroy.
  const view = await postId(target, REVEAL, stored.id, {
    headers: [origin('http://127.0.0.1:8080')],
    label: `POST ${REVEAL} with the Origin of a page at an address`,
  });
  handedOut(view, blob, { remaining: 0 });
  const local = await postId(target, DELETE, unknownId(), {
    headers: [origin('http://localhost:8080')],
    label: `POST ${DELETE} with the Origin of a page at localhost`,
  });
  check(local.status === 204, () => `a delete with the Origin of a page at localhost was answered ${said(local)}`);
  return `${count} refused, and the view they asked for was still there`;
}

async function wrongMethods(target) {
  const allowed = (answer) => new Set((answer.get('allow') ?? '').split(',').map((method) => method.trim()).filter(Boolean));
  const sameSet = (set, methods) => set.size === methods.length && methods.every((method) => set.has(method));
  const cases = [
    ['GET', CREATE, ['POST']],
    ['GET', REVEAL, ['POST']],
    ['GET', DELETE, ['POST']],
    ['POST', CONFIG, ['GET', 'HEAD']],
    ['POST', '/', ['GET', 'HEAD']],
    ['OPTIONS', CREATE, ['POST']],
    ['OPTIONS', REVEAL, ['POST']],
    ['OPTIONS', '/', ['GET', 'HEAD']],
  ];
  if (target.own) {
    cases.push(
      ['PUT', CREATE, ['POST']],
      ['DELETE', CREATE, ['POST']],
      ['PATCH', REVEAL, ['POST']],
      ['HEAD', DELETE, ['POST']],
      ['DELETE', '/s', ['GET', 'HEAD']],
      ['POST', '/healthz', ['GET', 'HEAD']],
      ['POST', '/assets/app.css', ['GET', 'HEAD']],
      ['OPTIONS', DELETE, ['POST']],
      ['OPTIONS', CONFIG, ['GET', 'HEAD']],
    );
  }
  for (const [method, path, methods] of cases) {
    const answer = await ask(target, { label: `${method} ${path}`, method, path });
    if (method === 'HEAD') check(answer.status === 405, `HEAD ${path} was answered ${answer.status}, not 405`);
    else refused(answer, 405, 'method_not_allowed');
    check(sameSet(allowed(answer), methods), `the 405 for ${method} ${path} does not name ${methods.join(' and ')} in its Allow header`);
  }
  // What a browser asks before a page of another site may send JSON: it is never granted.
  const preflight = await ask(target, {
    label: `OPTIONS ${REVEAL} as a CORS preflight`,
    method: 'OPTIONS',
    path: REVEAL,
    headers: [
      ['Origin', 'https://other.example'],
      ['Access-Control-Request-Method', 'POST'],
      ['Access-Control-Request-Headers', 'content-type'],
    ],
  });
  refused(preflight, 405, 'method_not_allowed');
  check(!preflight.headers.some(([name]) => name.startsWith('access-control-')), 'a CORS preflight was granted something');
  return `${cases.length + 1} requests${target.own ? '' : ` (${REDUCED})`}`;
}

async function unknownApiPathsAndHealth(target) {
  const paths = [
    ['GET', '/api/', 'GET /api/'],
    ['GET', '/api/v1', 'GET /api/v1'],
    ['GET', '/api/v1/', 'GET /api/v1/'],
    ['GET', '/api/v2/config', 'GET /api/v2/config'],
    ['GET', '/api/v1/config/', 'GET /api/v1/config/'],
    ['GET', `/api/v1/${hidden.canary('an unknown path under /api/')}`, 'GET of an unknown path under /api/v1/'],
    // No route has a path parameter. An id in a path opens nothing (and H: it is not logged).
    ['GET', `${CREATE}/${unknownId('an id in a path')}`, `GET ${CREATE}/<an id>`],
    ['POST', `${REVEAL}/${unknownId('an id in the path of a POST')}`, `POST ${REVEAL}/<an id>`],
    // Outside /api/ only GET and HEAD get the page.
    ['POST', `/${hidden.canary('an unknown path that is posted to')}`, 'POST of a path that nothing is served at'],
    ['DELETE', '/no-such-page', 'DELETE /no-such-page'],
  ];
  for (const [method, path, label] of paths) {
    refused(await ask(target, { label, method, path }), 404, 'not_found');
  }
  const head = await ask(target, { label: 'HEAD /api/v1/no-such-route', method: 'HEAD', path: '/api/v1/no-such-route' });
  check(head.status === 404 && head.get('content-type') === 'application/json', `HEAD of an unknown API path was answered ${head.status}`);

  for (const path of ['/healthz', '/readyz']) {
    const got = await ask(target, { label: `GET ${path}`, path });
    check(got.status === 200, () => `GET ${path} was answered ${said(got)}, not 200`);
    const asked = await ask(target, { label: `HEAD ${path}`, method: 'HEAD', path });
    check(asked.status === 200, `HEAD ${path} was answered ${asked.status}, not 200`);
  }
  // Query strings are ignored everywhere but on create.
  const config = await ask(target, { label: `GET ${CONFIG} with a query`, path: `${CONFIG}?${hidden.canary('a query on the config')}=1` });
  check(config.status === 200, `GET ${CONFIG} with a query was answered ${config.status}`);
  const headOfConfig = await ask(target, { label: `HEAD ${CONFIG}`, method: 'HEAD', path: CONFIG });
  check(
    headOfConfig.status === 200 && headOfConfig.get('content-type') === 'application/json',
    `HEAD ${CONFIG} was answered ${headOfConfig.status}`,
  );
  return `${paths.length + 1} unknown paths, 2 health checks`;
}

// What only an instance of our own can be asked: there is no proxy in between that would
// answer in its place.
async function belowTheApplication(target) {
  // One request per connection: of two requests in one write, the first is answered, and then
  // the connection is closed. exchange() fails if anything follows the first answer.
  const two = Buffer.from(
    `GET /healthz HTTP/1.1\r\nHost: ${target.authority}\r\n\r\nGET /readyz HTTP/1.1\r\nHost: ${target.authority}\r\n\r\n`,
    'latin1',
  );
  const first = await ask(target, { label: 'two requests in one write', path: '/healthz', bytes: two });
  check(
    first.status === 200 && first.closedByServer,
    'of two requests on one connection, the first was not answered and the connection closed',
  );

  // What is not HTTP is answered by the HTTP library: a bare 400, with none of the
  // application's headers and no request id (docs/PROTOCOL.md says so). H: nothing of it is logged.
  const noise = hidden.canary('a request that is not HTTP');
  const bare = await ask(target, {
    label: 'bytes that are not HTTP',
    bare: true,
    bytes: Buffer.from(`${noise} /${noise} NOT-HTTP\r\nX-${noise}: ${noise}\r\n\r\n`, 'latin1'),
  });
  check(
    bare.status === 400 && bare.body.length === 0,
    `bytes that are not HTTP were answered ${bare.status} with ${bare.body.length} bytes`,
  );
  check(
    bare.get('x-request-id') === null && bare.get('content-security-policy') === null,
    'the answer to bytes that are not HTTP came from the application',
  );

  // The request head: 16 KiB are served, and a head that has not ended by then is refused
  // with a bare 431. The second head is cut at exactly 16 KiB, so the server has read all
  // that was sent when it answers, and closes without a reset.
  const filler = (start, end) => `${start}${'a'.repeat(LARGEST_HEAD - start.length - end.length)}${end}`;
  const start = `GET /healthz HTTP/1.1\r\nHost: ${target.authority}\r\nX-${hidden.canary('the name of a header in a head of 16 KiB')}: `;
  const whole = await ask(target, {
    label: 'a request head of exactly 16 KiB',
    path: '/healthz',
    bytes: Buffer.from(filler(start, '\r\n\r\n'), 'latin1'),
  });
  check(whole.status === 200, `a request head of exactly 16 KiB was answered ${whole.status}`);
  const cut = await ask(target, {
    label: 'a request head that has not ended after 16 KiB',
    bare: true,
    bytes: Buffer.from(filler(start, ''), 'latin1'),
  });
  check(cut.status === 431 && cut.body.length === 0, `a request head that has not ended after 16 KiB was answered ${cut.status}`);
  check(cut.get('x-request-id') === null, 'the 431 came from the application');
  return '4 connections';
}

// A canary in every place of a request that a client controls. No answer may differ for it,
// and section H looks for every one of them in what the instance wrote.
async function canariesEverywhere(target) {
  const own = `X-${hidden.canary("the name of a header of the client's own")}`;
  const address = '2001:db8:a1b2:c3d4:e5f6:a7b8:c9d0:e1f2';
  hidden.hide('an address in an X-Forwarded-For header that no proxy vouches for', address);
  const planted = [
    ['Cookie', `session=${hidden.canary('a Cookie header')}; theme=dark`],
    ['Authorization', `Bearer ${hidden.canary('an Authorization header')}`],
    ['Referer', `https://${hidden.canary('a Referer header')}.example/s?from=mail`],
    ['User-Agent', `e2e/${hidden.canary('a User-Agent header')} (test)`],
    ['X-Forwarded-For', `${hidden.canary('an X-Forwarded-For header')}, ${address}`],
    ['X-Forwarded-Host', `${hidden.canary('an X-Forwarded-Host header')}.example`],
    ['Forwarded', `for=${hidden.canary('a Forwarded header')};proto=https`],
    ['X-Real-IP', hidden.canary('an X-Real-IP header')],
    ['Origin', `https://${hidden.canary('an Origin header')}.example`],
    ['Accept', `text/${hidden.canary('an Accept header')}`],
    ['Accept-Language', hidden.canary('an Accept-Language header')],
    ['X-Request-Id', hidden.canary('an X-Request-Id header of the client')],
    ['Accept-Encoding', `gzip, ${hidden.canary('an Accept-Encoding header')}`],
    ['If-None-Match', `"${hidden.canary('an If-None-Match header')}"`],
    ['Range', `${hidden.canary('a Range header')}=0-1`],
    ['Via', `1.1 ${hidden.canary('a Via header')}`],
    ['From', `${hidden.canary('a From header')}@example.org`],
    ['X-Forwarded-Proto', hidden.canary('an X-Forwarded-Proto header')],
    ['X-Client-IP', hidden.canary('an X-Client-IP header')],
    ['True-Client-IP', hidden.canary('a True-Client-IP header')],
    ['CF-Connecting-IP', hidden.canary('a CF-Connecting-IP header')],
    ['Traceparent', `00-${hidden.canary('a Traceparent header')}-01`],
    ['X-Correlation-Id', hidden.canary('an X-Correlation-Id header')],
    ['Sec-CH-UA', `"${hidden.canary('a Sec-CH-UA header')}";v="1"`],
    ['Sec-Fetch-Dest', hidden.canary('a Sec-Fetch-Dest header')],
    ['Sec-Fetch-Mode', hidden.canary('a Sec-Fetch-Mode header')],
    [own, hidden.canary("the value of a header of the client's own")],
  ];
  const query = () => `${hidden.canary('the name of a query parameter')}=${hidden.canary('the value of a query parameter')}`;
  const page = (label, path, status) => ({ label, path, headers: planted, expect: status });
  // A method token is upper case by custom. It is hidden as it is sent.
  const ownMethod = `E2E${hidden.canary("a method of the client's own")}`.toUpperCase();
  hidden.hide("a method of the client's own, as it was sent", ownMethod);

  const blob = blobOf();
  const stored = storedBy(
    await upload(target, blob, { query: '?ttl=300&reads=2', headers: planted, label: `POST ${CREATE} with canaries in its headers` }),
    'the blob stored with canaries in the headers',
    blob,
  );
  const fakeId = unknownId('an id in a fragment that a broken client sends');
  const fakeKey = `${hidden.canary('a key in a fragment that a broken client sends')}AAAAAAAAAAA`;
  const fakeLink = `/s#1.${fakeId}.${fakeKey}.0000`;
  const requests = [
    page('GET / with canaries', `/?${query()}`, 200),
    page('GET /assets/app.css with canaries', `/assets/app.css?v=${hidden.canary('a query on an asset')}`, 200),
    page(`GET ${CONFIG} with canaries`, `${CONFIG}?${query()}`, 200),
    page(
      'GET of an unknown path with canaries',
      `/${hidden.canary('an unknown path, with canaries in the headers')}/%2e%2e/x?${query()}`,
      404,
    ),
    page(
      'GET of an unknown API path with canaries',
      `/api/v1/${hidden.canary('an unknown API path, with canaries in the headers')}?${query()}`,
      404,
    ),
    // A client that is broken enough to send the fragment of a link gets the page, and the
    // fragment goes nowhere.
    page('GET /s with a fragment in the request line', fakeLink, 200),
    {
      label: `POST ${CREATE} with a canary in the query`,
      method: 'POST',
      path: `${CREATE}?ttl=60&reads=1&${query()}`,
      headers: [OCTETS, ...planted],
      body: blobOf(),
      expect: 400,
    },
    {
      label: `POST ${REVEAL} with canaries`,
      method: 'POST',
      path: `${REVEAL}?${query()}`,
      headers: [JSON_TYPE, ...planted],
      body: JSON.stringify({ id: stored.id }),
      expect: 200,
    },
    {
      label: `POST ${REVEAL} of an unknown id with canaries`,
      method: 'POST',
      path: REVEAL,
      headers: [['Content-Type', `application/json; note=${hidden.canary('a parameter of a Content-Type')}`], ...planted],
      body: JSON.stringify({ id: unknownId() }),
      expect: 404,
    },
    {
      label: `POST ${DELETE} with canaries`,
      method: 'POST',
      path: `${DELETE}?${query()}`,
      headers: [JSON_TYPE, ...planted],
      body: JSON.stringify({ id: stored.id }),
      expect: 204,
    },
    { label: `OPTIONS ${CREATE} with canaries`, method: 'OPTIONS', path: `${CREATE}?${query()}`, headers: planted, expect: 405 },
    {
      label: 'HEAD of an unknown path with canaries',
      method: 'HEAD',
      path: `/${hidden.canary('an unknown path, asked with HEAD and canaries')}`,
      headers: planted,
      expect: 404,
    },
    // A method of the client's own invention: the log knows it as OTHER.
    { label: 'a request with a method of its own', method: ownMethod, path: CONFIG, headers: planted, expect: 405 },
    // The server never reads Host: links are built in the browser.
    {
      label: `GET ${CONFIG} with a Host of the client's choosing`,
      path: CONFIG,
      host: `${hidden.canary('a Host header')}.example`,
      headers: planted,
      expect: 200,
    },
  ];
  for (const { expect, ...request } of requests) {
    const answer = await ask(target, request);
    check(answer.status === expect, () => `${request.label} was answered ${said(answer)}, not ${expect}`);
    check(
      hidden.foundIn(answer.headers.map(([name, value]) => `${name}: ${value}`).join('\n')).length === 0,
      `the headers of the answer to ${request.label} repeat something the client sent`,
    );
    if (request.label.startsWith(`POST ${REVEAL} with`)) handedOut(answer, blob, { remaining: 1 });
    else check(hidden.foundIn(answer.text()).length === 0, `the body of the answer to ${request.label} repeats something the client sent`);
  }
  return `${requests.length + 1} requests, ${planted.length} headers each`;
}

async function largestBlob(target, config) {
  // Exactly max_bytes: the largest blob there is. One view.
  const blob = blobOf(config.max_bytes);
  const stored = storedBy(
    await upload(target, blob, { query: '?ttl=60&reads=1', label: `POST ${CREATE} of exactly max_bytes`, timeout: 60_000 }),
    'the largest blob',
    blob,
  );
  const view = await ask(target, {
    label: `POST ${REVEAL} of the largest blob`,
    method: 'POST',
    path: REVEAL,
    headers: [JSON_TYPE],
    body: JSON.stringify({ id: stored.id }),
    timeout: 60_000,
  });
  handedOut(view, blob, { remaining: 0, expiresIn: 0 });
  return `${config.max_bytes} bytes stored and handed out`;
}

// ---------------------------------------------------------------------------------------------
// F: real time
// ---------------------------------------------------------------------------------------------

const LIFETIME = 60; // seconds: the shortest the server accepts

async function expiringItem(target, config) {
  // Unlimited views where the instance allows them, else enough for the views of this section.
  const reads = config.reads.unlimited ? 'unlimited' : 4;
  check(
    reads === 'unlimited' || config.reads.max >= 4,
    'the instance allows neither unlimited views nor four: this section needs one of them',
  );
  const blob = blobOf();
  const answer = await upload(target, blob, {
    query: `?ttl=${LIFETIME}&reads=${reads}`,
    label: `POST ${CREATE} of the item that is left to expire`,
  });
  // From here on the item has less than its 60 seconds: the server set the deadline before it answered.
  const created = performance.now();
  const stored = storedBy(answer, 'the item that is left to expire', blob);
  check(stored.expiresIn === LIFETIME, `ttl=${LIFETIME} gave ${stored.expiresIn} seconds`);
  const view = await postId(target, REVEAL, stored.id, { label: `POST ${REVEAL} of the item that is left to expire, at once` });
  const age = (performance.now() - created) / 1000;
  const first = handedOut(view, blob, { remaining: reads === 'unlimited' ? 'unlimited' : reads - 1 });
  // The seconds that are left, rounded up: 60 at once, and never more than was asked for.
  check(
    first <= LIFETIME && Math.abs(first - (LIFETIME - age)) <= 2,
    `a view ${age.toFixed(1)} seconds after the upload answered X-Expires-In: ${first}, with ttl=${LIFETIME}`,
  );
  return { ...stored, blob, created, first, last: first, reads, views: 1 };
}

/** The seconds since the item of section F was stored. */
const ageOf = (item) => (performance.now() - item.created) / 1000;

// The item is looked at a second time when it is this old. X-Expires-In is the time that is
// left, rounded up: 60 at first, and 57 by now. The look is this early so that the check does
// not hang on how long the rest of the run takes: a run that needs more than the item's 60
// seconds to get to its end has still seen the item count down.
const SECOND_LOOK = 3; // seconds
// The item can be looked at until it is this old: five seconds clear of its end.
const LAST_LOOK = LIFETIME - 5;

/** One more view of the item: X-Expires-In has gone down since the view before, and is the time that is left. */
async function expiringItemAgain(target, item, when) {
  const view = await postId(target, REVEAL, item.id, { label: `POST ${REVEAL} of the item that is left to expire, ${when}` });
  const age = ageOf(item);
  item.views += 1;
  const left = handedOut(view, item.blob, { remaining: item.reads === 'unlimited' ? 'unlimited' : item.reads - item.views });
  check(left < item.last, `X-Expires-In did not go down: ${item.last} at the view before, ${left} after ${age.toFixed(1)} seconds`);
  check(
    left >= 1 && Math.abs(left - (LIFETIME - age)) <= 2,
    `X-Expires-In is ${left} when ${age.toFixed(1)} of the ${LIFETIME} seconds have passed`,
  );
  const before = item.last;
  item.last = left;
  return `X-Expires-In ${before} at the view before, ${left} after ${age.toFixed(1)} s`;
}

async function expiringItemSoon(target, item) {
  await untilClockOrGone(item.created + SECOND_LOOK * 1000, 'the second look at the item');
  // Whatever kept the run from getting here in time: the check was not made, and that is a failure.
  check(
    ageOf(item) <= LAST_LOOK,
    `the run took ${ageOf(item).toFixed(0)} s to get here, and the item has ${LIFETIME}: it was not seen to count down`,
  );
  return expiringItemAgain(target, item, 'a few seconds later');
}

async function expiringItemLater(target, item) {
  // Late in the item's life and ten seconds clear of its end.
  await untilClockOrGone(item.created + (LIFETIME - 10) * 1000, 'the last look at the item');
  return expiringItemAgain(target, item, 'late in its life');
}

async function expiringItemGone(target, item, missing) {
  // Half a second past the 60: the server counted from before its answer, this test from after it.
  await untilClockOrGone(item.created + LIFETIME * 1000 + 500, `the end of the item's ${LIFETIME} seconds`);
  const answer = await postId(target, REVEAL, item.id, { label: `POST ${REVEAL} of the item, after its ${LIFETIME} seconds` });
  const age = ageOf(item);
  refused(answer, 404, 'not_found');
  // An expired id is the same answer as one that never was.
  if (!missing) return `gone ${age.toFixed(1)} s after it was stored; not compared with an id that never was, because that check failed`;
  sameAnswer(target, answer, missing, 'a reveal of an expired id, against a reveal of an id that was never stored');
  return `gone ${age.toFixed(1)} s after it was stored`;
}

// ---------------------------------------------------------------------------------------------
// G: limits, each on an instance of its own
// ---------------------------------------------------------------------------------------------

// Addresses for documentation (RFC 5737), as clients behind the proxy that this test plays.
const CLIENT_A = '198.51.100.11';
const CLIENT_B = '198.51.100.22';
const INSIDE_THE_ALLOW_LIST = '192.0.2.44';

/** A whole number of seconds in Retry-After, from 1 to `most`. */
function retryAfter(answer, most) {
  const value = answer.get('retry-after');
  check(value !== null && /^[1-9][0-9]{0,8}$/.test(value), `the 429 for ${answer.label} has no Retry-After of whole seconds`);
  check(Number(value) <= most, `the 429 for ${answer.label} says Retry-After: ${value}, and the limit refills within ${most} seconds`);
  return Number(value);
}

/**
 * Holds the startup line of an instance to say of the instance what a check has seen it do:
 * "tls", whether it serves TLS itself, as it does where it was given a certificate; and "hsts",
 * whether its answers carry Strict-Transport-Security, as every answer that the check got was
 * held to (`hsts`).
 */
function startupSaysWhatWasSeen(instance, hsts) {
  const { name, startup } = instance;
  const said = (value) => (typeof value === 'boolean' ? String(value) : 'something that is neither true nor false');
  check(
    startup.tls === instance.tls,
    `the startup line of ${name} says "tls": ${said(startup.tls)}, and the instance serves ${instance.tls ? 'TLS itself' : 'plain HTTP'}`,
  );
  check(
    startup.hsts === hsts,
    `the startup line of ${name} says "hsts": ${said(startup.hsts)}, and its answers ${hsts ? 'carry' : 'carry no'} Strict-Transport-Security`,
  );
}

/**
 * Starts an instance for one check, runs `body` against it, reads its metrics, ends it with
 * SIGTERM and keeps what it wrote and what it counted for section H. What its startup line
 * says of TLS and of Strict-Transport-Security is held to what `body` saw (the main instance
 * is held to the same where it is started). Section I, for this instance: SIGTERM must give
 * exit code 0.
 */
async function onInstance(binary, name, settings, facts, body) {
  const instance = await startInstance(binary, { ...METRICS_LISTENER, ...settings }, { name });
  started.push(name);
  const target = clientOf(instance.origin, { name, own: true, hsts: facts.hsts, logsClients: facts.logsClients, instance });
  let broken = null;
  let detail;
  try {
    detail = await body(instance, target);
    startupSaysWhatWasSeen(instance, facts.hsts === 'present');
  } catch (error) {
    broken = error;
  }
  // Now that the instance was sent all that it is sent. Where this fails, section H says
  // that the metrics of the instance were not searched.
  let metrics = null;
  try {
    metrics = await metricsOf(instance, target);
  } catch (error) {
    broken ??= error;
  }
  let ended = null;
  try {
    ended = await instance.stop();
  } catch (error) {
    broken ??= error;
  }
  // Whatever happened, what the instance wrote is kept: section H looks at all of it.
  outputs.push({
    name,
    instance,
    stdout: instance.stdout(),
    stderr: instance.stderr(),
    metrics,
    directory: instance.directory,
    seen: target.shared.seen,
    clients: facts.clients ?? ['127.0.0.1'],
  });
  if (broken) throw broken;
  check(
    ended.code === 0 && ended.signal === null,
    `${name} ended with exit code ${ended.code} and signal ${ended.signal} after SIGTERM, not with exit code 0`,
  );
  return detail;
}

async function revealLimit(binary) {
  const settings = { ST_REVEALS_PER_MIN: '3', ST_UPLOAD_BYTES_PER_HOUR: '0', ST_TRUSTED_PROXIES: '127.0.0.1/32' };
  const facts = { hsts: 'present', clients: [CLIENT_A, CLIENT_B] };
  return onInstance(binary, 'the instance with ST_REVEALS_PER_MIN=3', settings, facts, async (instance, proxy) => {
    // Only the last entry is the proxy's word. What stands to its left was written by the
    // client, and is never looked at (H: nor logged).
    const claimed = '2001:db8:1111:2222:3333:4444:5555:6666';
    hidden.hide('an address in X-Forwarded-For to the left of the one the proxy wrote', claimed);
    const left = `${hidden.canary('an entry of X-Forwarded-For to the left of the one the proxy wrote')}, ${claimed}`;
    const a = proxy.as(CLIENT_A);
    const b = proxy.as(CLIENT_B);
    const withLeft = { ...a, forwardedFor: `${left}, ${CLIENT_A}` };

    const blob = blobOf();
    const stored = storedBy(
      await upload(a, blob, { query: '?ttl=300&reads=1', label: `POST ${CREATE} of the one-view blob` }),
      'the one-view blob behind the reveal limit',
      blob,
    );

    // Three requests are the minute's allowance, whatever they ask for and find.
    refused(
      await postId(withLeft, REVEAL, unknownId(), { label: `the first of client A: POST ${REVEAL} of an unknown id` }),
      404,
      'not_found',
    );
    const second = await postId(a, DELETE, unknownId(), { label: `the second of client A: POST ${DELETE} of an unknown id` });
    check(second.status === 204, () => `the second request of client A was answered ${said(second)}, not 204`);
    refused(await postId(a, REVEAL, 'not-an-id', { label: `the third of client A: POST ${REVEAL} of a malformed id` }), 404, 'not_found');

    // The fourth is refused, and so is a delete after it: the two share the limit. The limit
    // gives back one request every 20 seconds.
    const mark = instance.mark();
    const fourth = refused(
      await postId(a, REVEAL, stored.id, { label: `the fourth of client A: POST ${REVEAL} of the stored id` }),
      429,
      'rate_limited',
    );
    const wait = retryAfter(fourth, 20);
    const fifth = refused(
      await postId(a, DELETE, stored.id, { label: `the fifth of client A: POST ${DELETE} of the stored id` }),
      429,
      'rate_limited',
    );
    retryAfter(fifth, 20);
    const logged = await instance.waitForLine((json) => json?.event === 'rate_limited' && json.limit === 'reveal', {
      from: mark,
      what: 'a rate_limited line for a reveal',
    });
    check(logged.json.client === CLIENT_A, 'the rate_limited line does not name the client that was limited');

    // Neither refusal used the view or destroyed the item: another client reads it, once.
    handedOut(await postId(b, REVEAL, stored.id, { label: `client B: POST ${REVEAL} of the stored id` }), blob, {
      remaining: 0,
      expiresIn: 0,
    });
    refused(await postId(b, REVEAL, stored.id, { label: `client B: POST ${REVEAL} of the stored id, again` }), 404, 'not_found');
    check(
      instance.startup.reveals_per_min === 3 && instance.startup.hsts === true,
      'the startup line does not show the settings of this instance',
    );
    return `429 on the fourth, Retry-After: ${wait}; the view was still there for another client`;
  });
}

async function uploadLimit(binary) {
  // Two uploads an hour: the smallest upload counts as 64 KiB.
  const settings = {
    ST_UPLOAD_BYTES_PER_HOUR: '131072',
    ST_MAX_SECRET_BYTES: '65536',
    ST_REVEALS_PER_MIN: '0',
    ST_TRUSTED_PROXIES: '127.0.0.1/32',
  };
  const facts = { hsts: 'present', clients: [CLIENT_A, CLIENT_B] };
  return onInstance(binary, 'the instance with ST_UPLOAD_BYTES_PER_HOUR=131072', settings, facts, async (instance, proxy) => {
    const a = proxy.as(CLIENT_A);
    const b = proxy.as(CLIENT_B);
    const query = '?ttl=300&reads=1';
    // An upload that is refused costs nothing: this one first, and two more still fit.
    refused(
      await upload(a, blobOf(1053, 0x02), { query, label: `client A: POST ${CREATE} of a blob with a wrong first byte` }),
      400,
      'bad_request',
    );
    const first = blobOf();
    const stored = storedBy(
      await upload(a, first, { query, label: `the first upload of client A` }),
      'the first blob behind the upload limit',
      first,
    );
    const second = blobOf();
    storedBy(await upload(a, second, { query, label: `the second upload of client A` }), 'the second blob behind the upload limit', second);

    const mark = instance.mark();
    const third = refused(await upload(a, blobOf(), { query, label: `the third upload of client A` }), 429, 'rate_limited');
    // The allowance of an hour refills in an hour, and one upload is half of it here.
    const wait = retryAfter(third, 1800);
    const logged = await instance.waitForLine((json) => json?.event === 'rate_limited' && json.limit === 'upload', {
      from: mark,
      what: 'a rate_limited line for an upload',
    });
    check(logged.json.client === CLIENT_A, 'the rate_limited line does not name the client that was limited');

    // The reference client reports the same refusal by its code, with the wait.
    const reported = failedAs(
      await rejection(
        send(proxy.origin, { kind: 'text', text: `over the limit ${hidden.canary('the text of an upload over the limit')}` }, {
          ttl: 300,
          reads: 1,
          fetch: clientFetch(a),
        }),
      ),
      'ApiError',
      'rate_limited',
      'a send over the upload limit',
    );
    check(
      reported.status === 429 && Number.isSafeInteger(reported.retryAfter) && reported.retryAfter >= 1,
      'the reference client did not report the 429 with its Retry-After',
    );

    // The limit is one client's: another one uploads, and what was stored is still there.
    const other = blobOf();
    storedBy(
      await upload(b, other, { query, label: `the first upload of client B` }),
      'the blob of client B behind the upload limit',
      other,
    );
    handedOut(await postId(a, REVEAL, stored.id, { label: `client A: POST ${REVEAL} of its first upload` }), first, { remaining: 0 });
    return `429 on the third upload, Retry-After: ${wait}`;
  });
}

async function storeFull(binary) {
  // Room for three blobs of 1053 bytes: the store keeps a blob in chunks that hold 2016 bytes
  // and counts 2024 bytes for each, and 6072 bytes are three of them. That is also what the
  // largest secret of these settings takes.
  const settings = { ST_MEMORY_MAX_BYTES: '6072', ST_MAX_SECRET_BYTES: '4096', ST_UPLOAD_BYTES_PER_HOUR: '0', ST_REVEALS_PER_MIN: '0' };
  return onInstance(binary, 'the instance with ST_MEMORY_MAX_BYTES=6072', settings, { hsts: hstsByItself() }, async (instance, target) => {
    const query = '?ttl=300&reads=1';
    const kept = [];
    for (const nth of ['first', 'second', 'third']) {
      const blob = blobOf();
      const stored = storedBy(
        await upload(target, blob, { query, label: `POST ${CREATE}, the ${nth} of three that fit` }),
        `the ${nth} blob in the small store`,
        blob,
      );
      kept.push({ ...stored, blob });
    }
    const mark = instance.mark();
    refused(await upload(target, blobOf(), { query, label: `POST ${CREATE} into the full store` }), 507, 'storage_full');
    await instance.waitForLine('store_full', { from: mark });
    // The reference client reports it by its code.
    const reported = failedAs(
      await rejection(
        send(target.origin, { kind: 'text', text: `no room ${hidden.canary('the text of an upload into a full store')}` }, {
          ttl: 300,
          reads: 1,
          fetch: clientFetch(target),
        }),
      ),
      'ApiError',
      'storage_full',
      'a send into the full store',
    );
    check(reported.status === 507, 'the reference client did not report the status 507');

    // Nothing was evicted to make room: the first item is read, and that read makes room.
    handedOut(await postId(target, REVEAL, kept[0].id, { label: `POST ${REVEAL} of the first blob, with the store full` }), kept[0].blob, {
      remaining: 0,
    });
    const next = blobOf();
    storedBy(
      await upload(target, next, { query, label: `POST ${CREATE} into the room that the read made` }),
      'the blob that took the room of the first',
      next,
    );
    refused(await upload(target, blobOf(), { query, label: `POST ${CREATE} into the store that is full again` }), 507, 'storage_full');
    for (const [nth, item] of [['second', kept[1]], ['third', kept[2]]]) {
      handedOut(await postId(target, REVEAL, item.id, { label: `POST ${REVEAL} of the ${nth} blob, with the store full` }), item.blob, {
        remaining: 0,
      });
    }
    // One item is left when the instance ends, and its last line has to say so.
    instance.left = 1;
    return '507 on the fourth upload; the three stored blobs were read afterwards';
  });
}

// Plan, "Client IP": the client is the first entry of X-Forwarded-For, read from the right, that
// is not a trusted proxy. Each row: what the header lines hold, the lines, the client that the
// instance has to make of them, and whether that client is inside 192.0.2.0/24.
const FORWARDED_FOR = [
  ['an address with a port', ['192.0.2.50:4711'], '192.0.2.50', true],
  ['an IPv4 address in its IPv6 form', ['::ffff:192.0.2.51'], '192.0.2.51', true],
  ['an address, and then the proxy itself', ['192.0.2.52, 127.0.0.1'], '192.0.2.52', true],
  // What cannot be read stops the walk at the proxy: nobody is taken for an allowed client.
  ['an address, and then an entry that is none', ['192.0.2.53, not-an-address'], '127.0.0.1', false],
  ['an entry that is none, and then an address', ['not-an-address, 192.0.2.54'], '192.0.2.54', true],
  ['two lines, with the allowed address in the last', ['198.51.100.1', '192.0.2.55'], '192.0.2.55', true],
  ['two lines, with the allowed address in the first', ['192.0.2.56', '198.51.100.2'], '198.51.100.2', false],
  // The entry to the left is the client's own claim. It must not get the client in.
  ['an allowed address that the client wrote itself', ['192.0.2.57, 198.51.100.3'], '198.51.100.3', false],
];

async function createAllowList(binary) {
  const settings = {
    ST_CREATE_ALLOW_CIDRS: '192.0.2.0/24',
    ST_TRUSTED_PROXIES: '127.0.0.1/32',
    ST_UPLOAD_BYTES_PER_HOUR: '0',
    ST_REVEALS_PER_MIN: '0',
  };
  const clients = [CLIENT_A, INSIDE_THE_ALLOW_LIST, '127.0.0.1', ...FORWARDED_FOR.map(([, , client]) => client)];
  const facts = { hsts: 'present', clients };
  return onInstance(binary, 'the instance with ST_CREATE_ALLOW_CIDRS=192.0.2.0/24', settings, facts, async (instance, proxy) => {
    const outside = proxy.as(CLIENT_A);
    const inside = proxy.as(INSIDE_THE_ALLOW_LIST);
    const query = '?ttl=300&reads=1';
    const allowedFor = async (target, who) => {
      const config = await ask(target, { label: `GET ${CONFIG} for ${who}`, path: CONFIG });
      check(config.status === 200, `GET ${CONFIG} for ${who} was answered ${config.status}`);
      return config.json().create_allowed;
    };

    check(
      (await allowedFor(outside, 'a client outside the list')) === false,
      'the config says "create_allowed": true to a client outside ST_CREATE_ALLOW_CIDRS',
    );
    refused(await upload(outside, blobOf(), { query, label: `POST ${CREATE} by a client outside the list` }), 403, 'create_not_allowed');
    // The reference client asks first, and uploads nothing.
    const before = spent.requests;
    failedAs(
      await rejection(
        send(proxy.origin, { kind: 'text', text: `not allowed ${hidden.canary('the text of a send that is not allowed')}` }, {
          ttl: 300,
          reads: 1,
          fetch: clientFetch(outside),
        }),
      ),
      'ClientError',
      'create_not_allowed',
      'a send by a client outside the list',
    );
    check(spent.requests === before + 1, 'the reference client sent more than the one request for the config');

    check(
      (await allowedFor(inside, 'a client inside the list')) === true,
      'the config says "create_allowed": false to a client inside ST_CREATE_ALLOW_CIDRS',
    );
    const blob = blobOf();
    const stored = storedBy(
      await upload(inside, blob, { query, label: `POST ${CREATE} by a client inside the list` }),
      'the blob of the client inside the allow-list',
      blob,
    );
    // Opening is never restricted.
    handedOut(await postId(outside, REVEAL, stored.id, { label: `POST ${REVEAL} by a client outside the list` }), blob, { remaining: 0 });

    // A request that the proxy put no client address on is nobody's: it may not create.
    check(
      (await allowedFor(proxy, 'a request without X-Forwarded-For')) === false,
      'the config says "create_allowed": true to a client that the proxy did not name',
    );
    refused(await upload(proxy, blobOf(), { query, label: `POST ${CREATE} without X-Forwarded-For` }), 403, 'create_not_allowed');
    // The log warns of it, once.
    await instance.waitForLine('client_ip_unresolved', { what: 'the warning that a trusted proxy named no client' });
    check(instance.startup.create_restricted === true, 'the startup line does not say that creating is restricted');

    // Who the client is, for every form the header takes. The answer shows it here, and the
    // log is held to the same client in section H.
    for (const [what, lines, client, allowed] of FORWARDED_FOR) {
      const who = { ...proxy, forwardedFor: null, address: client };
      const config = await ask(who, {
        label: `GET ${CONFIG} with X-Forwarded-For: ${what}`,
        path: CONFIG,
        headers: lines.map((line) => ['X-Forwarded-For', line]),
      });
      check(
        config.status === 200 && config.json().create_allowed === allowed,
        `with X-Forwarded-For holding ${what}, the config says "create_allowed": ${!allowed}`,
      );
    }
    const forms = `${FORWARDED_FOR.length} forms of X-Forwarded-For`;
    return `403 for a client outside the list and for one that the proxy did not name; 201 inside it; ${forms}`;
  });
}

async function operatorBounds(binary) {
  // Every bound a sender meets, set away from its default, and the two settings about what the
  // instance tells and records: a contact, and no client addresses in the log.
  const contact = `${hidden.canary('the contact of an instance')}@example.org`;
  const settings = {
    ST_MAX_SECRET_BYTES: '2048',
    ST_DEFAULT_TTL_SECS: '120',
    ST_MAX_TTL_SECS: '600',
    ST_DEFAULT_READS: '2',
    ST_MAX_READS: '5',
    ST_ALLOW_UNLIMITED_READS: 'false',
    ST_LOG_CLIENT_IP: 'false',
    ST_CONTACT: contact,
    ST_UPLOAD_BYTES_PER_HOUR: '0',
    ST_REVEALS_PER_MIN: '0',
  };
  const facts = { hsts: hstsByItself(), logsClients: false, clients: [] };
  return onInstance(binary, 'the instance with bounds of its own', settings, facts, async (instance, target) => {
    const config = studyConfig(await ask(target, { label: `GET ${CONFIG}`, path: CONFIG }));
    const told = {
      max_bytes: 2048,
      ttl: { min: 60, default: 120, max: 600 },
      reads: { default: 2, max: 5, unlimited: false },
      logs_client_ip: false,
      contact,
    };
    for (const [name, value] of Object.entries(told)) {
      check(JSON.stringify(config[name]) === JSON.stringify(value), `the config does not tell the ${name} that was set`);
    }

    // The defaults are the operator's: an upload without a query lives 120 seconds and has two views.
    const plain = blobOf();
    const stored = storedBy(
      await upload(target, plain, { query: '', label: `POST ${CREATE} without a query` }),
      'the blob stored with the defaults of the operator',
      plain,
    );
    check(stored.expiresIn === 120, `an upload without ttl got ${stored.expiresIn} seconds, not the 120 that were set`);
    const left = handedOut(
      await postId(target, REVEAL, stored.id, { label: `POST ${REVEAL} of the blob stored with the defaults` }),
      plain,
      { remaining: 1 },
    );
    check(left <= 120 && left > 60, `a view right after the upload left ${left} seconds of 120`);

    // The bounds themselves are allowed, and one more is not.
    const most = blobOf(2048);
    const atTheBounds = storedBy(
      await upload(target, most, { query: '?ttl=600&reads=5', label: `POST ${CREATE} at every bound` }),
      'the blob stored at every bound',
      most,
    );
    check(atTheBounds.expiresIn === 600, `ttl=600 gave ${atTheBounds.expiresIn} seconds`);
    const beyond = [
      ['a ttl above the maximum that was set', '?ttl=601&reads=1'],
      ['more reads than were set', '?ttl=60&reads=6'],
      ['unlimited reads, which are switched off', '?ttl=60&reads=unlimited'],
    ];
    for (const [what, query] of beyond) {
      refused(await upload(target, blobOf(), { query, label: `POST ${CREATE} with ${what}` }), 400, 'bad_request');
    }
    await refusedFromItsHead(
      target,
      {
        label: `POST ${CREATE} that declares 2049 bytes and sends none`,
        method: 'POST',
        path: `${CREATE}?ttl=60&reads=1`,
        headers: [OCTETS, declares(2049)],
      },
      413,
      'too_large',
      announced(2049),
    );

    // The reference client asks for the bounds first, and sends nothing that they refuse. One
    // block of 1024 bytes fits beside the 29 bytes around it, and holds 1018 bytes of text.
    const client = { fetch: clientFetch(target) };
    const before = spent.requests;
    failedAs(
      await rejection(send(target.origin, { kind: 'text', text: 'x' }, { ttl: 60, reads: 'unlimited', ...client })),
      'ClientError',
      'bad_reads',
      'a send with unlimited views',
    );
    failedAs(
      await rejection(send(target.origin, { kind: 'text', text: 'x' }, { ttl: 601, reads: 1, ...client })),
      'ClientError',
      'bad_ttl',
      'a send with a ttl above the maximum',
    );
    failedAs(
      await rejection(send(target.origin, { kind: 'text', text: 'x'.repeat(1019) }, { ttl: 60, reads: 1, ...client })),
      'ClientError',
      'too_large',
      'a send of a text of 1019 bytes',
    );
    check(spent.requests === before + 3, 'the reference client sent more than the request for the config, three times');
    const fits = `${hidden.canary('a text that fills the one block exactly')}${'x'.repeat(1018 - 32)}`;
    const sent = await send(target.origin, { kind: 'text', text: fits }, { ...client });
    studyLink(sent.link, target, 'the link of the text that fills the one block');
    check(sent.expiresIn === 120, `a send without ttl got ${sent.expiresIn} seconds, not the 120 that were set`);
    const got = await receive(sent.link, client);
    check(
      got.item.kind === 'text' && got.item.text === fits && got.remaining === 1,
      'the text that fills the one block did not come back with one view left',
    );

    check(
      instance.startup.log_client_ip === false && instance.startup.allow_unlimited_reads === false && instance.startup.max_reads === 5,
      'the startup line does not show the settings of this instance',
    );
    // Three items are left: two with a view each, and the one at the bounds.
    instance.left = 3;
    return 'the config tells them, the API holds uploads to them, and the reference client asks first';
  });
}

/**
 * G: one client may hold an eighth of the connections that an instance serves at a time, at
 * least eight and at most 64. With ST_MAX_CONNECTIONS=16 that is eight: a browser loads a page
 * over up to six connections at a time, and the two that an eighth of sixteen would be are
 * too few for that. Eight connections of this test that say nothing are taken and kept. A
 * ninth is closed as soon as it is taken, with not a byte on it, and the instance writes a
 * line for it: why, and from where.
 *
 * (With a cap of 64 for one client whatever the instance serves, this one client held all
 * sixteen places with connections that say nothing, and nobody was ever turned away.)
 */
async function connectionShare(binary) {
  const name = 'the instance with ST_MAX_CONNECTIONS=16';
  return onInstance(binary, name, { ST_MAX_CONNECTIONS: '16' }, { hsts: hstsByItself() }, async (instance, target) => {
    check(instance.startup.max_connections === 16, 'the startup line does not show the settings of this instance');
    const sockets = [];
    /** A connection on which this test sends nothing: resolves with what is seen of it, once it stands. */
    const silent = (what) =>
      new Promise((resolve, reject) => {
        const socket = net.connect({ host: target.connectTo, port: target.port });
        sockets.push(socket);
        const seen = { bytes: 0, closed: false, whenClosed: null };
        seen.whenClosed = new Promise((closed) => {
          socket.once('close', () => {
            seen.closed = true;
            closed();
          });
        });
        socket.on('data', (piece) => {
          seen.bytes += piece.length;
        });
        socket.once('connect', () => resolve(seen));
        // Before the connection stands, an error is a connection that could not be made. After
        // that it is the server's way to close one, which the system may report as a reset.
        socket.once('error', (error) => reject(new Failure(`the connection for ${what} failed (${errorCode(error)})`)));
      });
    try {
      await pace(9);
      const mark = instance.mark();
      // Connections are taken, and counted for their client, in the order in which they were
      // made: the ninth finds the eight before it.
      const held = [];
      for (let number = 1; number <= 8; number += 1) held.push(await silent(`connection ${number} of the eight of this client`));
      const ninth = await silent('one connection more than this client may have');
      await withTimeout(ninth.whenClosed, 15_000, `${name} to close a connection beyond the eight of its client`);
      check(ninth.bytes === 0, `${ninth.bytes} bytes came on the connection that was one too many: it is closed without a word`);
      const line = await instance.waitForLine('connection_dropped', { from: mark, what: 'the line of the connection that was turned away' });
      check(
        line.json.reason === 'client_cap' && line.json.peer === '127.0.0.1' && line.json.level === 'INFO',
        'the connection_dropped line does not say, at INFO, that a connection of this host was turned away at the cap for one client',
      );
      // The eight before it are the client's own, and stay: the instance gives a connection
      // ten seconds to say something. Had one of them been closed, that would have been seen
      // before the ninth was, and before its line came.
      const closed = held.filter((each) => each.closed).length;
      check(closed === 0 && held.every((each) => each.bytes === 0), `${closed} of the client's eight connections were closed with the ninth`);
      check(instance.events('connection_dropped').length === 1, 'the instance wrote more than one line for the one connection that it turned away');
    } finally {
      for (const socket of sockets) socket.destroy();
    }
    return 'eight connections of one client were kept, the ninth was closed without a byte, and its line names the reason and the peer';
  });
}

// ---------------------------------------------------------------------------------------------
// T: what only an instance that serves TLS itself has
// ---------------------------------------------------------------------------------------------

const TLS_VERSIONS = { 'TLSv1.3': 'TLS 1.3', 'TLSv1.2': 'TLS 1.2', 'TLSv1.1': 'TLS 1.1', TLSv1: 'TLS 1.0' };

// The fatal alerts that this test names (RFC 8446, 6.2, and RFC 7301 for the last).
const ALERTS = { 40: 'handshake_failure', 70: 'protocol_version', 120: 'no_application_protocol' };
const alertName = (number) => (ALERTS[number] ? `${ALERTS[number]} (${number})` : `number ${number}`);

/**
 * The number of the fatal alert that the other side ended a handshake with, or null if `error`
 * is not of such an end. OpenSSL closes the text of that error with "SSL alert number <n>" in
 * every version, while the code of the error is spelled differently from one version to the
 * next. Only the number is taken from the text; nothing of the text is printed.
 */
function alertIn(error) {
  const number = /\bSSL alert number ([0-9]{1,3})\b/.exec(typeof error?.message === 'string' ? error.message : '');
  return number ? Number(number[1]) : null;
}

/**
 * One TLS handshake with `target` and nothing after it, and how it ended:
 *   {done: true, protocol, alpn, certificate}   it was completed: the version of TLS and the
 *       protocol that were agreed on, and the server's own certificate (DER)
 *   {done: false, alert, code}   it was not: `alert` is the number of the fatal alert that the
 *       server sent, or null if it ended in another way, and `code` is for a message
 * `options` hold the handshake to more than every connection of this test asks for. The
 * certificate is checked as on every connection, whatever they say.
 */
async function handshakeWith(target, options, what) {
  await pace();
  let socket;
  try {
    socket = tls.connect({
      host: target.connectTo,
      port: target.port,
      servername: net.isIP(target.host) ? undefined : target.host,
      ALPNProtocols: ['http/1.1'],
      ...options,
      rejectUnauthorized: true,
    });
  } catch (error) {
    // This Node does not know what it was asked to offer.
    return { done: false, alert: null, code: errorCode(error) };
  }
  const ended = new Promise((resolve, reject) => {
    socket.once('secureConnect', () => {
      if (socket.authorized !== true) {
        reject(new Failure(`a TLS connection to ${target.name} was made without its certificate being accepted`));
        return;
      }
      resolve({
        done: true,
        protocol: socket.getProtocol(),
        alpn: socket.alpnProtocol || null,
        certificate: socket.getPeerX509Certificate()?.raw ?? null,
      });
    });
    socket.once('error', (error) => {
      const code = errorCode(error);
      if (CERTIFICATE_ERRORS.has(code)) {
        reject(new Failure(`the certificate of ${target.name} was not accepted (${code}); a private CA is named with NODE_EXTRA_CA_CERTS`));
      } else {
        resolve({ done: false, alert: alertIn(error), code });
      }
    });
    socket.once('close', () => resolve({ done: false, alert: null, code: 'the connection was closed without a word' }));
  });
  return withTimeout(ended, 15_000, what).finally(() => socket.destroy());
}

/** How a handshake that was not completed ended, for a message. */
const refusalOf = (made) => (made.alert === null ? `without an alert from the server: ${made.code}` : `with the alert ${alertName(made.alert)}`);

async function tlsVersions(target) {
  // The two versions that are served: a handshake that is held to each, and then a whole
  // request over such a connection, which the application answers like any other.
  for (const version of ['TLSv1.3', 'TLSv1.2']) {
    const name = TLS_VERSIONS[version];
    const held = { minVersion: version, maxVersion: version };
    const made = await handshakeWith(target, held, `a handshake of ${name}`);
    check(made.done, () => `${target.name} did not complete a handshake of ${name} (it ended ${refusalOf(made)}): it has to serve TLS 1.3 and TLS 1.2`);
    check(made.protocol === version, `a handshake that this test held to ${name} was completed as ${TLS_VERSIONS[made.protocol] ?? 'something else'}`);
    const answer = await ask(target, { label: `GET ${CONFIG} over ${name}`, path: CONFIG, handshake: held });
    check(answer.status === 200, () => `GET ${CONFIG} over ${name} was answered ${said(answer)}, not 200`);
    check(answer.protocol === version, `the request that this test held to ${name} went over ${TLS_VERSIONS[answer.protocol] ?? 'something else'}`);
  }
  // And nothing older. At the level that OpenSSL starts with, a client does not offer these
  // versions at all: it would refuse by itself, and the server would not have been asked.
  // SECLEVEL=0 makes this client offer them, and the refusal then has to be the server's:
  // that is seen in the alert, which only the server can have sent.
  for (const version of ['TLSv1.1', 'TLSv1']) {
    const name = TLS_VERSIONS[version];
    const made = await handshakeWith(target, { minVersion: version, maxVersion: version, ciphers: 'DEFAULT@SECLEVEL=0' }, `a handshake of ${name}`);
    check(!made.done, `${target.name} completed a handshake of ${name}: it has to serve TLS 1.3 and TLS 1.2 and nothing older`);
    check(
      made.alert !== null,
      `a handshake of ${name} ended ${refusalOf(made)}. Either this Node cannot offer ${name}, or the server gave no answer: it was not seen to refuse ${name}`,
    );
    // No version in common, said in one of the two ways that a server has for it.
    check(made.alert === 70 || made.alert === 40, `${target.name} refused a handshake of ${name} with the alert ${alertName(made.alert)}, not with protocol_version or handshake_failure`);
  }
  return 'a handshake and a request over TLS 1.3 and over TLS 1.2; TLS 1.1 and TLS 1.0 were offered and refused by the server with a fatal alert';
}

async function certificateServed(target) {
  const made = await handshakeWith(target, {}, `a handshake with ${target.name}`);
  check(made.done, () => `${target.name} did not complete a handshake (it ended ${refusalOf(made)})`);
  check(
    made.certificate !== null && made.certificate.equals(ownTls.served),
    () => `${target.name} presents another certificate than the first one of E2E_TLS_CERT, which it was given (${made.certificate?.length ?? 0} bytes, and the one of the file has ${ownTls.served.length})`,
  );
  return `${ownTls.served.length} bytes, the same as the first certificate of the file`;
}

async function onlyHttpOnePointOne(target) {
  // The service speaks no HTTP/2. A client that will speak nothing else has to be told in the
  // handshake: once the connection stands, it could only be answered in a protocol that it
  // did not ask for.
  const only = await handshakeWith(target, { ALPNProtocols: ['h2'] }, 'a handshake that offers only h2');
  check(
    !only.done,
    `${target.name} completed a handshake with a client that offers only h2${only.alpn === 'h2' ? ', and agreed on h2' : ''}: it speaks HTTP/1.1 and nothing else, and has to refuse`,
  );
  check(only.alert === 120, () => `a handshake that offers only h2 ended ${refusalOf(only)}, not with the alert no_application_protocol`);
  // What a browser offers: h2 first, and http/1.1 after it.
  const both = await handshakeWith(target, { ALPNProtocols: ['h2', 'http/1.1'] }, 'a handshake that offers h2 and http/1.1');
  check(both.done, () => `${target.name} did not complete a handshake with a client that offers h2 and http/1.1 (it ended ${refusalOf(both)})`);
  check(both.alpn === 'http/1.1', `with a client that offers h2 and http/1.1, ${target.name} agreed on ${both.alpn === 'h2' ? 'h2' : 'no protocol, or on another one'}, not on http/1.1`);
  return 'h2 alone is refused with no_application_protocol; h2 and http/1.1 together give http/1.1';
}

/**
 * Writes `bytes` to the port of `target` as they are, with no TLS around them, and resolves
 * with what came back by the time the server closed the connection.
 */
async function inTheClear(target, bytes, what) {
  await pace();
  const socket = net.connect({ host: target.connectTo, port: target.port });
  const pieces = [];
  const closed = new Promise((resolve, reject) => {
    socket.once('connect', () => socket.write(bytes));
    socket.on('data', (piece) => pieces.push(piece));
    socket.once('end', resolve);
    socket.once('error', (error) => {
      // A server that closes while bytes of the client are unread may be seen to reset the
      // connection. It is closed all the same, and what came before that is kept.
      if (error?.code === 'ECONNRESET' || error?.code === 'EPIPE') resolve();
      else reject(new Failure(`the connection for ${what} failed (${errorCode(error)})`));
    });
  });
  await withTimeout(closed, 15_000, `${target.name} to close the connection of ${what}`).finally(() => socket.destroy());
  return Buffer.concat(pieces);
}

/** A listener of `instance` that speaks plain HTTP beside the application: where it is, from the startup line. */
function sideListener(instance, field, what) {
  const listen = instance.startup[field];
  check(
    typeof listen === 'string' && /^127\.0\.0\.1:[0-9]{1,5}$/.test(listen) && !listen.endsWith(':0') && listen !== instance.listen,
    `the startup line of ${instance.name} does not name, as "${field}", the address and the port that ${what} got`,
  );
  return clientOf(`http://${listen}`, { name: `${what} of ${instance.name}`, own: true, hsts: 'absent' });
}

/** What `metrics`, the metrics listener of an instance, serves at this moment: the text of Prometheus. */
async function scrape(metrics) {
  const answer = await ask(metrics, { label: 'GET /metrics', path: '/metrics', bare: true });
  check(
    answer.status === 200 && answer.get('content-type') === 'text/plain; version=0.0.4; charset=utf-8',
    `GET /metrics was answered ${answer.status} by ${metrics.name}, or not as the text of Prometheus`,
  );
  return answer.text();
}

/**
 * What `instance` has counted, as its metrics listener serves it at this moment. The listener
 * asks for no login, so this is given out like the log, and section H searches it like the
 * two streams. It is read when the instance was sent all that it is sent, and it has to be
 * the count of just that: of every answer, at the least, that this test got from the instance
 * through `target`.
 */
async function metricsOf(instance, target) {
  const text = await scrape(sideListener(instance, 'metrics_listen', 'the metrics listener'));
  let requests = 0;
  for (const [, count] of text.matchAll(/^secrets_transfer_requests_total\{[^}\n]*\} ([0-9]{1,15})$/gm)) requests += Number(count);
  const answers = target.shared.seen.length;
  check(requests >= answers, `the metrics of ${instance.name} count ${requests} requests, and this test got ${answers} answers from it`);
  return text;
}

/** How many connections failed in their TLS handshake, as the metrics listener counts them. */
async function failedHandshakes(metrics) {
  const count = /^secrets_transfer_connections_failed_total\{kind="tls_handshake"\} ([0-9]{1,15})$/m.exec(await scrape(metrics));
  check(count, 'the metrics do not count the connections that failed in their TLS handshake (secrets_transfer_connections_failed_total{kind="tls_handshake"})');
  return Number(count[1]);
}

/**
 * Resolves when every line that `instance` has written until now has come, with the place of
 * the last of them. Nothing tells when a line has come that was written a moment ago, nor
 * that a line which is never written is not on its way. So a request that is logged is sent,
 * and its line is waited for: the lines come in the order in which they were written.
 * `from` is a place before which the line is not looked for; `when` says what the request
 * comes after, for its label.
 */
async function caughtUp(instance, target, from, when) {
  const probe = refused(await postId(target, REVEAL, unknownId(), { label: `POST ${REVEAL} of an unknown id, ${when}` }), 404, 'not_found');
  const id = probe.get('x-request-id');
  const line = await instance.waitForLine((json) => json?.event === 'request' && json.request_id === id, {
    from,
    what: 'the request line of a reveal that was sent to see the end of the log',
  });
  return line.index;
}

/**
 * Holds `instance` to have written no line for `what`, which happened below its application
 * since the place `mark` in its output: a place that caughtUp() gave, and one further. Between
 * that place and the line of one more request that is logged, nothing may stand but the miss
 * that this request is.
 */
async function quietSince(instance, target, mark, what) {
  const end = await caughtUp(instance, target, mark, `which follows ${what}`);
  const between = instance.lines.slice(mark, end);
  const own = between.some((each) => each.json?.event === 'reveal_miss') ? 1 : 0;
  check(between.length === own, () => {
    const first = between.find((each) => each.json?.event !== 'reveal_miss') ?? between[0];
    const stray = between.length - own;
    return (
      `${instance.name} wrote ${stray} ${stray === 1 ? 'line' : 'lines'} for ${what}, the first of the event ${eventName(first.json?.event)}: ` +
      'of what happens below the application the log has no line'
    );
  });
}

// The one line that the reference client writes to standard error when it gives up before any
// request (examples/st.mjs): for a server that it cannot reach, which is also what a
// certificate that Node refuses comes to, and for an environment in which Node would refuse none.
const CLIENT_SAYS = {
  unreached: 'the server could not be reached',
  unchecked:
    'NODE_TLS_REJECT_UNAUTHORIZED=0 is set, which switches the checking of certificates off: unset it ' +
    '(a private CA is named with NODE_EXTRA_CA_CERTS); nothing was requested',
};

/**
 * Runs the reference client as a command that is to store a text at `origin`, with
 * `environment` as the whole of its environment, and holds it to have given up before any
 * request: exit code 1, no link on standard output, `sentence` as its one line on standard
 * error, and no line for it in the log of `instance`, which `target` asks. `what` names the
 * run for messages. With the environment of clientEnvironment() and the origin of the
 * instance, the same command stores its text: section D runs it so.
 */
async function sendIsGivenUp(instance, target, origin, environment, sentence, what) {
  const mark = (await caughtUp(instance, target, instance.mark(), `which is sent before ${what}`)) + 1;
  const text = `never sent ${hidden.canary(`the text of ${what}`)}\n`;
  const ran = await runClient(['send', origin, '--ttl', '300'], text, tempDir('secrets-transfer-e2e-'), environment);
  check(ran.code === 1, () => `${what}: ${ran.what} ended with exit code ${ran.code}, not 1, and wrote ${shown(ran.stderr)}`);
  check(ran.stdout.length === 0, `${what}: ${ran.what} wrote ${ran.stdout.length} bytes to standard output, where only a link is ever written`);
  check(
    ran.stderr === `st: ${sentence}\n`,
    () => `${what}: ${ran.what} did not write "st: ${sentence}" to standard error, and nothing else: it wrote ${shown(ran.stderr)}`,
  );
  await quietSince(instance, target, mark, what);
}

async function clientWithoutTheAuthority(instance, target) {
  // Node knows the CA of this run through NODE_EXTRA_CA_CERTS and in no other way. A client
  // that is not told of it has no reason to believe the certificate, and has to turn away
  // in the handshake, before it has sent a request.
  await sendIsGivenUp(instance, target, target.origin, {}, CLIENT_SAYS.unreached, 'a reference client that is not told of the CA');
  return `exit code 1 and "st: ${CLIENT_SAYS.unreached}"; no line in the log of the instance`;
}

async function clientUnderAnotherName(instance, target) {
  // The same instance, asked by its address. The certificate is for the name localhost, so
  // the CA vouches for nothing here.
  check(
    new X509Certificate(ownTls.served).checkIP('127.0.0.1') === undefined,
    'the first certificate of E2E_TLS_CERT is also for the address 127.0.0.1, so the instance has no name left under which it must be refused: make one with subjectAltName=DNS:localhost and nothing more',
  );
  const origin = `https://127.0.0.1:${target.port}`;
  await sendIsGivenUp(instance, target, origin, clientEnvironment(), CLIENT_SAYS.unreached, 'a reference client that asks the instance by its address');
  return `at ${origin}: exit code 1 and "st: ${CLIENT_SAYS.unreached}"; no line in the log of the instance`;
}

async function clientWithCheckingSwitchedOff(instance, target) {
  // With this variable at 0 Node accepts any certificate: the one of this instance too, of
  // which the client is told nothing here. The client has to end before Node gets to it. It
  // writes its own sentence and no other line: had Node made a TLS connection, Node's own
  // warning about the variable would stand beside it.
  const environment = { NODE_TLS_REJECT_UNAUTHORIZED: '0' };
  await sendIsGivenUp(instance, target, target.origin, environment, CLIENT_SAYS.unchecked, 'a reference client with the checking of certificates switched off');
  return 'exit code 1 and the sentence that names the variable, with no warning of Node beside it; no line in the log of the instance';
}

async function withoutTls(binary) {
  const name = 'the instance that is spoken to without TLS';
  return onInstance(binary, name, MAIN_SETTINGS, { hsts: 'present' }, async (instance, target) => {
    const metrics = sideListener(instance, 'metrics_listen', 'the metrics listener');
    const mark = (await caughtUp(instance, target, 0, 'which is sent first')) + 1;
    // The count before, read when the request above has been answered: between this count
    // and the next there is no connection but the one without TLS, and those to the metrics.
    const before = await failedHandshakes(metrics);

    // What a browser sends that was given http:// and the port of HTTPS.
    const request =
      `GET /${hidden.canary('the path of a request that was sent to the TLS port without TLS')} HTTP/1.1\r\nHost: ${target.authority}\r\n` +
      `Cookie: session=${hidden.canary('a Cookie header that was sent to the TLS port without TLS')}\r\n\r\n`;
    const what = 'a request in plain HTTP on the TLS port';
    const came = await inTheClear(target, Buffer.from(request, 'latin1'), what);
    // No answer in HTTP, to a client that would have sent its request, and with it whatever
    // it holds for this host, in the clear. What may come is the server's word, in TLS, that
    // this was no handshake: one fatal alert, which is seven bytes.
    check(!came.includes('HTTP/'), `${what} was answered in HTTP (${came.length} bytes came): a client that speaks no TLS gets no answer`);
    const alert = came.length === 7 && came[0] === 0x15 && came[5] === 2;
    check(came.length === 0 || alert, `${what} was answered with ${came.length} bytes that are neither nothing nor one fatal alert of TLS`);

    // Counted, as a handshake that failed. The service counts a connection when it has closed
    // it, which this client may see a moment before: the count is read until it shows.
    let counted = before;
    for (let read = 0; read < 50 && counted === before; read += 1) counted = await failedHandshakes(metrics);
    check(
      counted === before + 1,
      `after ${what} the metrics count ${counted - before} more connections that failed in their TLS handshake, not one more (${before} before, ${counted} now)`,
    );

    // And not logged: there was no request.
    await quietSince(instance, target, mark, what);
    // One connection failed in its handshake, and the count went up by one. It stays there:
    // the request that was just answered over TLS is not such a connection, and neither are
    // the reads of the count. One that counts those in place of the connection without TLS
    // shows one more at the right moment, and more from then on.
    const later = await failedHandshakes(metrics);
    check(
      later === counted,
      `after ${what} the metrics counted one connection that failed in its TLS handshake, and the count has moved on since, with no such connection: ` +
        `only a request was answered over TLS, and the count was read (${before} before, ${counted} then, ${later} now)`,
    );
    return `${alert ? 'answered with one fatal TLS alert' : 'closed without a byte'} and nothing in HTTP; counted once among the failed handshakes, and nothing else was; no line in the log`;
  });
}

// Where the redirect listener of this test sends. To the listener it is a setting and nothing
// more: nothing is served there, and no redirect is followed.
const PUBLIC_ORIGIN = 'https://secrets.example.org:8443';

async function redirectListener(binary, files) {
  // The pages are the HTML files of web/, but the one that is shown for what is not there.
  const pages = files.filter((file) => !file.includes('/') && file.endsWith('.html') && file !== '404.html').map(routeOf);
  check(pages.length >= 4 && pages.includes('/') && pages.includes('/s'), 'web/ does not hold the pages that the redirect listener is asked for');
  const name = 'the instance with ST_HTTP_REDIRECT_LISTEN';
  const settings = { ST_HTTP_REDIRECT_LISTEN: '127.0.0.1:0', ST_PUBLIC_ORIGIN: PUBLIC_ORIGIN, ...MAIN_SETTINGS };
  return onInstance(binary, name, settings, { hsts: 'present' }, async (instance, target) => {
    const plain = sideListener(instance, 'redirect_listen', 'the redirect listener');
    const mark = (await caughtUp(instance, target, 0, 'which is sent first')) + 1;
    const asked = (request) => ask(plain, { bare: true, ...request });

    /** Holds an answer to have the headers `names` and no other, to be empty, and to repeat nothing that was sent. */
    const bareAnswer = (answer, names, kind) => {
      const got = answer.headers.map(([header]) => header);
      const extra = got.find((header) => !names.includes(header));
      const missing = names.find((header) => !got.includes(header));
      check(extra === undefined, () => `the answer to ${answer.label} carries ${printableName(extra)}: ${kind} of this listener has ${names.join(', ')} and nothing else`);
      check(missing === undefined && got.length === names.length, `the answer to ${answer.label} does not have each of ${names.join(', ')} once`);
      check(
        answer.get('connection') === 'close' && answer.get('content-length') === '0' && answer.body.length === 0,
        `the answer to ${answer.label} is not an empty one that closes its connection (${answer.body.length} bytes came)`,
      );
      const repeated = hidden.foundIn(answer.headers.map(([header, value]) => `${header}: ${value}`).join('\n'));
      check(repeated.length === 0, `the answer to ${answer.label} repeats something that the client sent`);
    };
    /** Holds an answer to be the redirect to the page `path` at the public origin, and nothing more. */
    const sentOn = (answer, path) => {
      const location = `${PUBLIC_ORIGIN}${path}`;
      check(answer.status === 308, `${answer.label} was answered ${answer.status}, not 308`);
      const got = answer.get('location');
      check(
        got === location,
        `the redirect for ${answer.label} does not send to ${location}: its Location is ${got === null ? 'missing' : `another address, of ${got.length} characters`}`,
      );
      check(answer.get('cache-control') === 'no-store', `the redirect for ${answer.label} does not say Cache-Control: no-store`);
      bareAnswer(answer, ['cache-control', 'connection', 'content-length', 'date', 'location'], 'a redirect');
    };
    const notThere = (answer) => {
      check(answer.status === 404, `${answer.label} was answered ${answer.status}, not 404: the listener sends on a GET or a HEAD of a page, and has nothing else`);
      bareAnswer(answer, ['connection', 'content-length', 'date'], 'a 404');
    };

    // Every page, read with GET and with HEAD.
    let redirects = 0;
    for (const path of pages) {
      for (const method of ['GET', 'HEAD']) {
        sentOn(await asked({ label: `${method} ${path} on the redirect listener`, method, path }), path);
        redirects += 1;
      }
    }

    // Where it sends is made of the setting and of the page, and of nothing that a client
    // wrote: not the Host that the client names, not a query, not a host in the request line
    // or in a header that names one, and not the fragment of a link that a broken client sends.
    const evil = () => `${hidden.canary('a host that a client names to the redirect listener')}.example`;
    const fragment = `#1.${unknownId('an id in a fragment that is sent to the redirect listener')}.${hidden.canary('a key in a fragment that is sent to the redirect listener')}AAAAAAAAAAA.0000`;
    const word = () => hidden.canary('a query that is sent to the redirect listener');
    const hostile = [
      ["with a Host of the client's choosing", '/s', { path: '/s', host: `${evil()}:8443` }],
      ['without a Host', '/s', { path: '/s', host: null }],
      ['with a query', '/s', { path: `/s?next=//${evil()}/&${word()}=1` }],
      ['with an empty query', '/', { path: '/?' }],
      ['with another host in the request line', '/s', { path: `http://${evil()}/s` }],
      ['with another host and a query in the request line', '/about', { path: `https://${evil()}:8443/about?${word()}` }],
      ['with the fragment of a link in the request line', '/s', { path: `/s${fragment}` }],
      [
        'with headers that name another host',
        '/generate',
        {
          path: '/generate',
          headers: [
            ['X-Forwarded-Host', evil()],
            ['Forwarded', `host=${evil()};proto=http`],
            ['X-Forwarded-Proto', 'http'],
            ['Origin', `http://${evil()}`],
            ['Referer', `http://${evil()}/s?${word()}`],
          ],
        },
      ],
    ];
    for (const [what, path, request] of hostile) {
      check(pages.includes(path), `test bug: ${path} is no page`);
      sentOn(await asked({ label: `GET ${path} ${what}, on the redirect listener`, ...request }), path);
      redirects += 1;
    }

    // Everything else is not there: a page that is not read but written to (a POST that was
    // sent on would be sent again, body and all, by a client that follows a 308), the API,
    // the files and the health checks of the application, and what is nearly a page.
    const others = pages.map((path) => ['POST', path]);
    others.push(['PUT', '/s'], ['DELETE', '/'], ['PATCH', '/about'], ['OPTIONS', '/s']);
    for (const path of [CONFIG, CREATE, REVEAL, DELETE]) others.push(['GET', path], ['POST', path]);
    others.push(['HEAD', CONFIG], ['HEAD', '/healthz']);
    const nearly = ['/healthz', '/readyz', '/metrics', '/assets/app.css', '/favicon.ico', '/robots.txt', '/404.html', '/index.html', '/s.html', '/s/', '//s', '/S', '/%73', '/about/', '/sx'];
    for (const path of nearly) others.push(['GET', path]);
    for (const [method, path] of others) notThere(await asked({ label: `${method} ${path} on the redirect listener`, method, path }));
    // With a body, as a client sends them that was given http:// where it should have https://,
    // and a path that nothing is served at anywhere.
    const more = [
      [`POST ${REVEAL} with an id in its body`, { path: REVEAL, headers: [JSON_TYPE], body: JSON.stringify({ id: unknownId('an id that is posted to the redirect listener') }) }],
      [`POST ${CREATE} with a blob`, { path: `${CREATE}?ttl=60&reads=1`, headers: [OCTETS], body: blobOf(64) }],
      ['POST /s with a body', { path: '/s', headers: [JSON_TYPE], body: JSON.stringify({ note: hidden.canary('a body that is posted to a page on the redirect listener') }) }],
      ['GET of a path that nothing is served at', { method: 'GET', path: `/${hidden.canary('an unknown path on the redirect listener')}?${word()}` }],
    ];
    for (const [what, request] of more) notThere(await asked({ label: `${what}, on the redirect listener`, method: 'POST', ...request }));

    // The listener shares nothing with the application: no request of these has a line.
    await quietSince(instance, target, mark, 'the requests to the redirect listener');
    const refusals = others.length + more.length;
    return `${redirects} redirects, each to its page at ${PUBLIC_ORIGIN} and none with anything of its request in it; ${refusals} other requests, each a 404 with nothing in it; no line in the log`;
  });
}

async function renewedOnHangup(binary) {
  // The instance is given its two files through a link, "live", to the directory that holds
  // them. A renewal makes a new link and renames it over the old one: at no moment do the two
  // paths name a certificate and a key that do not belong together.
  const directory = tempDir('secrets-transfer-e2e-');
  for (const [pair, files] of [['first', ownTls], ['renewed', renewedTls]]) {
    mkdirSync(join(directory, pair));
    symlinkSync(files.cert, join(directory, pair, 'cert.pem'));
    symlinkSync(files.key, join(directory, pair, 'key.pem'));
  }
  symlinkSync('first', join(directory, 'live'));
  const name = 'the instance whose certificate is renewed';
  const settings = { ST_TLS_CERT: join(directory, 'live', 'cert.pem'), ST_TLS_KEY: join(directory, 'live', 'key.pem'), ...MAIN_SETTINGS };
  return onInstance(binary, name, settings, { hsts: 'present' }, async (instance, target) => {
    // What it presents before the renewal. (That an instance presents the certificate it was
    // given is a check of its own, on the main instance: here it is the change that counts.)
    const first = await handshakeWith(target, {}, `a handshake with ${name}, before the renewal`);
    check(first.done, () => `${name} did not complete a handshake (it ended ${refusalOf(first)})`);
    check(first.certificate !== null, `${name} presented no certificate`);

    // What the process holds: an item with one view, stored before the renewal.
    const blob = blobOf();
    const stored = storedBy(
      await upload(target, blob, { query: '?ttl=300&reads=1', label: `POST ${CREATE} of the blob that is stored before the renewal` }),
      'the blob stored before the certificate was renewed',
      blob,
    );
    // Every line that the instance has written is in by now, the tls_loaded line of its start
    // among them: the one that is waited for below is the one of the reload.
    const mark = (await caughtUp(instance, target, 0, 'before the renewal')) + 1;
    // And a connection that is open while the certificate changes: its handshake is done,
    // with the first certificate, and its request follows after the reload. (The instance
    // gives a connection ten seconds for its request: the reload takes a moment of them.)
    // It is held to TLS 1.2, so that it is open on both sides when the signal is sent. A
    // handshake of TLS 1.2 ends with a message of the server (a whole one does, and this is
    // one: no session is offered that could be taken up again): when this side sees it done,
    // the server has done its part. One of TLS 1.3 ends with a message of the client, which
    // the server may not have read when the signal comes: a reload that closes what is open
    // would then pass by a connection that was not yet open to it.
    // An instance with which no connection of TLS 1.2 can be made fails the check of the
    // versions for that. This check is then made with a connection of whatever version is
    // served, and its line says so.
    const stays = `a connection to ${name} that stays open over the reload`;
    const open = await openConnection(target, stays, { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }).catch((error) => {
      if (!(error instanceof Failure)) throw error;
      return openConnection(target, stays);
    });
    const kept =
      open.getProtocol() === 'TLSv1.2'
        ? 'one of TLS 1.2, open on both sides when the signal was sent'
        : `one of ${TLS_VERSIONS[open.getProtocol()] ?? 'another version'}, as none of TLS 1.2 could be made: the server may not have been done with its handshake when the signal was sent`;
    try {
      symlinkSync('renewed', join(directory, 'next'));
      renameSync(join(directory, 'next'), join(directory, 'live'));
      check(instance.signal('SIGHUP'), `SIGHUP could not be sent to ${name}`);
      try {
        await instance.waitForLine('tls_loaded', { from: mark });
      } catch (error) {
        if (!(error instanceof TimedOut)) throw error;
        fail(`no tls_loaded line came within ten seconds of SIGHUP: ${name} did not load the renewed certificate and key, or does not say that it did`);
      }
      // One more tls_loaded line than an instance writes that is never told of a renewal:
      // section H counts them, whatever becomes of this check from here on.
      instance.reloads = 1;

      // The next connection gets the renewed certificate.
      const second = await handshakeWith(target, {}, `a handshake with ${name}, after the renewal`);
      check(second.done, () => `after SIGHUP ${name} did not complete a handshake (it ended ${refusalOf(second)})`);
      check(
        second.certificate !== null && !second.certificate.equals(first.certificate),
        `after SIGHUP, and after its tls_loaded line, ${name} still presents the certificate that it presented before, to a connection that was made afterwards`,
      );
      check(
        second.certificate.equals(renewedTls.served),
        `after SIGHUP ${name} presents another certificate than before, but not the one of E2E_TLS_RENEWED_CERT, which the renewal put in its place`,
      );

      // By the process that was there: it has not ended, it has started once, the connection
      // that was open is answered, and what it stored is still there.
      check(instance.ended === null, `${name} ended on SIGHUP`);
      const starts = instance.events('startup').length;
      check(starts === 1, `${name} wrote ${starts} startup lines: on SIGHUP it started anew, where a reload goes on with the process that is there`);
      check(
        !open.destroyed && open.writable && !open.readableEnded,
        `the connection to ${name} that was open before SIGHUP was closed over the reload: a reload leaves the connections that are open as they are`,
      );
      const late = await ask(target, { label: `GET ${CONFIG} on the connection that was open over the reload`, path: CONFIG, over: open });
      check(late.status === 200, () => `a request on the connection that was open over the reload was answered ${said(late)}, not 200`);
      handedOut(await postId(target, REVEAL, stored.id, { label: `POST ${REVEAL} of the blob that was stored before the renewal` }), blob, { remaining: 0 });
    } finally {
      open.destroy();
    }
    return `the next connection was served the renewed certificate, by the same process: one startup line, the connection that was open (${kept}) was answered, and what was stored before was still there`;
  });
}

// ---------------------------------------------------------------------------------------------
// I: the service that does not start
// ---------------------------------------------------------------------------------------------

async function wrongSetting(binary, known) {
  const value = hidden.canary('the value of a setting that is refused');
  const name = `ST_${hidden.canary('the name of a setting that does not exist')}`.toUpperCase();
  hidden.hide('the name of a setting that does not exist, as it was set', name);
  const ran = await runBinary(binary, [], {
    settings: { ST_LISTEN: '127.0.0.1:0', ST_MAX_READS: value, [name]: hidden.canary('the value of a setting that does not exist') },
    what: 'the service with a wrong setting',
  });
  outputs.push({ name: 'the service with a wrong setting', stdout: ran.stdout, stderr: ran.stderr, directory: ran.directory });
  check(
    ran.code === 2 && ran.signal === null,
    `the service ended with exit code ${ran.code} and signal ${ran.signal} for a wrong setting, not with exit code 2`,
  );
  check(ran.stderr === '', `the service wrote ${ran.stderr.length} bytes to standard error for a wrong setting`);
  const lines = ran.stdout.split('\n').filter((line) => line !== '').map((line) => {
    try {
      return JSON.parse(line);
    } catch {
      return fail('the service wrote a line that is not JSON for a wrong setting');
    }
  });
  check(
    lines.length === 2 && lines.every((line) => line?.event === 'config_error'),
    `the service wrote ${lines.length} lines for two wrong settings, and they are not two config_error events`,
  );
  lines.forEach((line, index) => lineHasItsFields(line, `line ${index + 1} of the service with a wrong setting`, known));
  const named = lines.filter((line) => line.key === 'ST_MAX_READS');
  check(
    named.length === 1 && typeof named[0].reason === 'string' && named[0].reason.length > 0,
    'no config_error line names ST_MAX_READS and gives a reason',
  );
  check(
    lines.filter((line) => line.key === undefined || line.key === null).length === 1,
    'the config_error line for an unknown name has a key',
  );
  const leaked = hidden.foundIn(ran.stdout);
  check(leaked.length === 0, `the config_error lines hold ${leaked.join('; ')}`);
  return 'exit code 2, two config_error lines, the key and not the value';
}

async function takenPort(binary) {
  // This test holds the port while the service asks for it.
  const holder = net.createServer();
  await new Promise((resolve, reject) => {
    holder.once('error', reject);
    holder.listen(0, '127.0.0.1', resolve);
  });
  let ran;
  try {
    ran = await runBinary(binary, [], {
      settings: { ST_LISTEN: `127.0.0.1:${holder.address().port}` },
      what: 'the service on a taken port',
    });
  } finally {
    await new Promise((resolve) => holder.close(resolve));
  }
  outputs.push({ name: 'the service on a taken port', stdout: ran.stdout, stderr: ran.stderr, directory: ran.directory });
  check(
    ran.code === 1 && ran.signal === null,
    `the service ended with exit code ${ran.code} and signal ${ran.signal} on a taken port, not with exit code 1`,
  );
  const said = ran.stderr.split('\n').filter((line) => line !== '');
  check(
    said.length === 1 && ran.stderr.endsWith('\n'),
    `the service wrote ${said.length} lines to standard error on a taken port, not one`,
  );
  check(
    said[0].includes('ST_LISTEN') && !/[0-9]{4,}/.test(said[0]),
    'the line on standard error does not name ST_LISTEN, or it repeats the address',
  );
  check(!ran.stdout.includes('"startup"'), 'the service wrote a startup line although it could not listen');
  return 'exit code 1, one line on standard error';
}

// ---------------------------------------------------------------------------------------------
// H: the server's output
// ---------------------------------------------------------------------------------------------

/** Waits for the lines that one item must leave in the log, and holds them to what happened. */
async function lifeInTheLog(instance, from, { size, ttl, reads, views, destroyed }) {
  const created = await instance.waitForLine('secret_created', { from });
  const item = created.json.item;
  check(typeof item === 'string' && /^[0-9a-f]{12}$/.test(item), 'a secret_created line has no item tag of 12 hex characters');
  check(
    created.json.size === size && created.json.ttl_secs === ttl && created.json.reads === reads && created.json.delivered === true,
    `the secret_created line does not say size ${size}, ttl_secs ${ttl}, reads ${reads}, delivered`,
  );
  let at = created.index + 1;
  for (const remaining of views) {
    const viewed = await instance.waitForLine((json) => json?.event === 'secret_revealed' && json.item === item, {
      from: at,
      what: `a secret_revealed line with ${remaining} remaining`,
    });
    check(
      viewed.json.remaining === remaining && viewed.json.size === size && viewed.json.delivered === true,
      `a secret_revealed line does not say remaining ${remaining}, size ${size}, delivered`,
    );
    at = viewed.index + 1;
  }
  if (destroyed) {
    const deleted = await instance.waitForLine((json) => json?.event === 'secret_deleted' && json.item === item, {
      from: at,
      what: 'the secret_deleted line of the item',
    });
    at = deleted.index + 1;
  }
  // The view after the last one, and the receive after the destroy.
  await instance.waitForLine((json) => json?.event === 'reveal_miss' && json.item === item, {
    from: at,
    what: 'the reveal_miss line of the item',
  });
  return item;
}

/** Every line is one JSON object with an "event"; nothing is on standard error. */
function linesAreEvents(output) {
  const { name, instance } = output;
  check(output.stderr === '', `${name} wrote ${output.stderr.length} bytes to standard error`);
  check(output.stdout.endsWith('\n'), `the output of ${name} does not end with a complete line`);
  instance.lines.forEach((line, index) => {
    check(line.json !== null, `line ${index + 1} of ${name} is not a JSON object (${line.text.length} characters)`);
    check(typeof line.json.event === 'string' && /^[a-z_]{1,40}$/.test(line.json.event), `line ${index + 1} of ${name} has no "event"`);
    check(line.json.level !== 'ERROR', `line ${index + 1} of ${name} (${eventName(line.json.event)}) is an error`);
  });
  const events = instance.lines.map((line) => line.json.event);
  check(
    events[0] === 'startup' && events.filter((event) => event === 'startup').length === 1,
    `${name} did not write exactly one startup line, first`,
  );
  check(
    events.at(-2) === 'shutdown_started' && events.at(-1) === 'shutdown_complete',
    `${name} did not end with shutdown_started and shutdown_complete`,
  );
  if (ownTls !== null) {
    // An instance that serves TLS itself says that its certificate and key are loaded: right
    // after its startup line, and once more for every renewal that it was told of.
    const loads = events.filter((event) => event === 'tls_loaded').length;
    const renewals = instance.reloads ?? 0;
    check(events[1] === 'tls_loaded', `the line after the startup line of ${name}, which serves TLS itself, is not its tls_loaded event`);
    check(
      loads === 1 + renewals,
      `${name} wrote ${loads} tls_loaded lines: one for its start and one for each of its ${renewals} renewals make ${1 + renewals}`,
    );
  }
  // An instance of this test keeps its secrets in its own memory, and says once, when it has
  // started, that a restart loses them: after its startup line, and after the tls_loaded line
  // where it has one. The store has nothing else to warn of here.
  const warnings = instance.lines.filter((line) => line.json.event === 'store_warning');
  check(
    warnings.length === 1 && events[ownTls === null ? 1 : 2] === 'store_warning' && warnings[0].json.reason === 'lost_on_restart',
    `${name} did not say exactly once, right after it had started, that its store loses its secrets with a restart (store_warning, lost_on_restart)`,
  );
  for (const event of EVENTS_OF_TROUBLE) check(!events.includes(event), `${name} logged ${event}`);
  // This test paces itself below the log's budget. A suppressed line would make the
  // comparison of answers and log lines, and the search for canaries, say less than they claim.
  check(!events.includes('log_suppressed'), `${name} suppressed log lines: this test sent more than the log's budget allows`);
  return events;
}

/** The names of the settings: every "ST_NAME=" line of the commented example, set or not. */
function settingNames() {
  const example = readFileSync(join(ROOT, 'deploy', 'systemd', 'config.env.example'), 'utf8');
  const names = new Set(Array.from(example.matchAll(/^#?(ST_[A-Z_]+)=/gm), (match) => match[1]));
  check(names.size >= 20 && names.has('ST_LISTEN'), 'deploy/systemd/config.env.example does not list the settings');
  return names;
}

const METHODS_IN_THE_LOG = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']);

// What an answered POST has done to a secret, by its route: the status that says so, and the
// event of the line that the log then has for it.
const DONE_TO_A_SECRET = new Map([
  [CREATE, { status: 201, event: 'secret_created' }],
  [REVEAL, { status: 200, event: 'secret_revealed' }],
  [DELETE, { status: 204, event: 'secret_deleted' }],
]);

/**
 * Every event that an instance of this run can log (plan, "Logging and observability"), with
 * the fields a line of it always has and the fields it may have, and for each field what a
 * value of it looks like. No field is free text: what a client sends has no place to go.
 *
 * @param {Set<string>} routes what "route" may say: the fixed set of route names
 * @param {Set<string>} settings what "key" may say: the names of the settings
 */
function knownLogLines(routes, settings) {
  const whole = (value) => Number.isSafeInteger(value) && value >= 0;
  const flag = (value) => typeof value === 'boolean';
  const oneOf = (...values) => (value) => values.includes(value);
  const shaped = (pattern) => (value) => typeof value === 'string' && pattern.test(value);
  const counter = (value) => Number.isInteger(value) && value >= 0 && value <= 255; // 255: unlimited
  const address = (value) => typeof value === 'string' && net.isIP(value) !== 0;
  const listener = shaped(/^(?:[0-9.]{7,15}|\[[0-9a-f:]{2,39}\]):[0-9]{1,5}$/);
  const tag = shaped(/^[0-9a-f]{12}$/);
  const requestId = shaped(/^[0-9a-f]{16}$/);
  return {
    common: {
      timestamp: shaped(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$/),
      level: oneOf('INFO', 'WARN', 'ERROR'),
      target: oneOf('secrets_transfer'),
      event: shaped(/^[a-z_]{1,40}$/),
    },
    events: {
      startup: [
        {
          version: shaped(/^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$/),
          assets_sha256: shaped(/^[0-9a-f]{64}$/),
          listen: listener,
          tls: flag,
          trusted_proxies: oneOf('unset', 'none', 'list'),
          per_client_limits: flag,
          create_restricted: flag,
          store: oneOf('memory', 'redis'),
          store_tls: flag,
          memory_max_bytes: whole,
          max_secret_bytes: whole,
          max_inflight_bytes: whole,
          default_ttl_secs: whole,
          max_ttl_secs: whole,
          default_reads: counter,
          max_reads: counter,
          allow_unlimited_reads: flag,
          upload_bytes_per_hour: whole,
          reveals_per_min: whole,
          max_connections: whole,
          log_client_ip: flag,
          hsts: flag,
          memory_ceiling_bytes: whole,
        },
        { redirect_listen: listener, metrics_listen: listener },
      ],
      request: [
        {
          request_id: requestId,
          method: (value) => METHODS_IN_THE_LOG.has(value) || value === 'OTHER',
          route: (value) => routes.has(value),
          duration_ms: whole,
          bytes_in: whole,
          bytes_out: whole,
        },
        {
          status: (value) => Number.isInteger(value) && value >= 100 && value <= 599,
          error: (value) => ERROR_CODES.has(value) || value === 'cancelled',
          client: address,
        },
      ],
      // What was done to a secret says who asked for it: the request, by its id, and its
      // client, where the instance logs addresses.
      secret_created: [{ item: tag, size: whole, ttl_secs: whole, reads: counter, delivered: flag, request_id: requestId }, { client: address }],
      secret_revealed: [{ item: tag, size: whole, remaining: counter, delivered: flag, request_id: requestId }, { client: address }],
      reveal_miss: [{}, { item: tag }],
      secret_deleted: [{ item: tag, request_id: requestId }, { client: address }],
      rate_limited: [{ limit: oneOf('upload', 'reveal') }, { client: address }],
      // A connection that the instance let go of because it held a place and made no use of
      // it: why, in one of four fixed words, and the address at its other end.
      connection_dropped: [{ reason: oneOf('client_cap', 'tls_handshake_timeout', 'head_timeout', 'deadline') }, { peer: address }],
      // What the store of an instance has to say when the instance starts. The instances of
      // this test keep their secrets in memory, and that store has this one thing to say.
      store_warning: [{ reason: oneOf('lost_on_restart') }, {}],
      store_full: [{}, {}],
      client_ip_unresolved: [{}, {}],
      shutdown_started: [{}, {}],
      shutdown_complete: [{}, { items_dropped: whole }],
      // A reason is one of the fixed sentences of the service: plain text of one line.
      config_error: [{ reason: shaped(/^[\x20-\x7e]{1,300}$/) }, { key: (value) => settings.has(value), line: whole }],
      // Only an instance that was given a certificate has this event: in a run over plain
      // HTTP it is an event that this test does not know, like any other that is not here.
      ...(ownTls === null ? {} : { tls_loaded: [{}, {}] }),
    },
  };
}

/** Holds one parsed log line to the fields of its event: no other field, and each of its kind. */
function lineHasItsFields(json, where, known) {
  // The name of a field is printed only if some event has a field of that name. Any other
  // name was made up by the service, of whatever it had at hand: it is counted, not shown.
  const fields = new Set(Object.keys(known.common));
  for (const [always, sometimes] of Object.values(known.events)) for (const name of [...Object.keys(always), ...Object.keys(sometimes)]) fields.add(name);
  const printable = (name) => (fields.has(name) ? name : `one that no event has (a name of ${name.length} characters)`);
  const event = json?.event;
  check(
    typeof event === 'string' && Object.hasOwn(known.events, event),
    `${where} is of an event that this test does not know: ${typeof event === 'string' ? `${eventName(event)} (a name of ${event.length} characters)` : 'it has no name'}`,
  );
  const [always, sometimes] = known.events[event];
  const kinds = { ...known.common, ...always, ...sometimes };
  for (const [name, value] of Object.entries(json)) {
    check(Object.hasOwn(kinds, name), `${where} (${event}) has a field that its event does not have: ${printable(name)}`);
    check(kinds[name](value), `the field ${name} of ${where} (${event}) does not look like a value of its kind`);
  }
  for (const name of [...Object.keys(known.common), ...Object.keys(always)]) {
    check(Object.hasOwn(json, name), `${where} (${event}) lacks the field ${name}`);
  }
}

/**
 * Every answer that this test got from `instance` against the instance's log: a request that
 * the log leaves out (a page or a health check that was served) has no line, and every other
 * one has exactly one, under its request id, with the method, the route, the status, the error
 * code and the client that the test saw.
 */
function answersAgainstTheLog(output, staticRoutes) {
  const { name, instance, seen } = output;
  const lines = new Map();
  for (const line of instance.events('request')) lines.set(line.request_id, [...(lines.get(line.request_id) ?? []), line]);
  // What was done to a secret is logged under the id of the request that asked for it.
  const done = new Map();
  for (const { event } of DONE_TO_A_SECRET.values()) {
    for (const line of instance.events(event)) done.set(line.request_id, [...(done.get(line.request_id) ?? []), line]);
  }
  let compared = 0;
  let traced = 0;
  for (const answer of seen) {
    // What a request did to a secret has a line of its own, which no budget of the log can
    // remove, and that line names the request and its client as the request line does. A
    // create that was answered 201 has stored and a reveal that was answered 200 has used a
    // view: each has exactly one such line. A delete that was answered 204 has one if it
    // found an item to destroy. No other answer has any.
    const did = done.get(answer.requestId) ?? [];
    const does = answer.method === 'POST' ? DONE_TO_A_SECRET.get(answer.route) : undefined;
    if (does !== undefined && answer.status === does.status) {
      check(
        does.event === 'secret_deleted' ? did.length <= 1 : did.length === 1,
        `${answer.label} has ${did.length} lines in the log of ${name} that say what it did to a secret`,
      );
      for (const line of did) {
        check(line.event === does.event, `the line of what ${answer.label} did to a secret is of another event than ${does.event}`);
        check(line.client === answer.client, `the ${does.event} line of ${answer.label} does not name the client that asked`);
        traced += 1;
      }
    } else {
      check(did.length === 0, `${answer.label} did nothing to a secret, and ${did.length} lines in the log of ${name} say that it did`);
    }
    const logged = lines.get(answer.requestId) ?? [];
    const reading = answer.method === 'GET' || answer.method === 'HEAD';
    const served = staticRoutes.has(answer.route) || answer.route === '/healthz' || answer.route === '/readyz';
    const quiet = reading && served && answer.status < 400;
    if (quiet) {
      check(logged.length === 0, `${answer.label} was served and has a request line in the log of ${name}: the plan leaves those out`);
      continue;
    }
    check(logged.length === 1, `${answer.label} has ${logged.length} request lines in the log of ${name}, not one`);
    const [line] = logged;
    const method = METHODS_IN_THE_LOG.has(answer.method) ? answer.method : 'OTHER';
    check(
      line.method === method && line.status === answer.status,
      `the request line of ${answer.label} does not say ${method} and ${answer.status}`,
    );
    if (answer.error !== undefined) {
      check((line.error ?? null) === answer.error, `the request line of ${answer.label} does not name the error that was answered`);
    }
    if (API_ROUTES.has(answer.route)) {
      check(line.route === answer.route, `the request line of ${answer.label} does not name its route`);
    } else if (!staticRoutes.has(answer.route)) {
      check(line.route === 'unmatched', `the request line of ${answer.label}, which matched no route, does not say "unmatched"`);
    }
    if (answer.size !== undefined) {
      check(
        line.bytes_out === answer.size,
        `the request line of ${answer.label} does not give the ${answer.size} bytes that were answered`,
      );
    }
    check(line.client === answer.client, `the request line of ${answer.label} does not name the client that asked`);
    compared += 1;
  }
  return { compared, traced };
}

/**
 * Nothing that the run gave out holds a piece of a hidden value: neither stream of any process,
 * and not the metrics of any instance. On a failure: where, never what.
 */
function nothingHidden() {
  const found = [];
  let bytes = 0;
  for (const output of outputs) {
    const given = [['standard output', output.stdout], ['standard error', output.stderr]];
    if (output.instance) {
      // "Nothing found" is said of all that an instance gave out, or not at all.
      if (typeof output.metrics === 'string') given.push(['the text of the metrics', output.metrics]);
      else found.push(`the metrics of ${output.name} were not read, so the search is not over all that it gave out`);
    }
    for (const [which, text] of given) {
      bytes += text.length;
      const what = hidden.foundIn(text);
      if (what.length === 0) continue;
      // Which lines, so that the leak can be looked for: by number and event, never by content.
      // (A line of the metrics has no event, and is known by its number alone.)
      const places = [];
      text.split('\n').forEach((line, index) => {
        if (hidden.foundIn(line).length === 0) return;
        const event = /"event":"([a-z_]{1,40})"/.exec(line)?.[1];
        places.push(`line ${index + 1}${event ? ` (${eventName(event)})` : ''}`);
      });
      const more = what.length > 6 ? `; and ${what.length - 6} more` : '';
      found.push(`${which} of ${output.name} holds ${what.slice(0, 6).join('; ')}${more} [${places.slice(0, 5).join(', ')}]`);
    }
  }
  check(found.length === 0, () => found.join('\n      '));
  const scraped = outputs.filter((output) => output.instance).length;
  return `${hidden.size} values, each in up to 11 forms and as a whole number where it has 8 or 16 bytes, in ${bytes} bytes: the output of ${outputs.length} processes and the metrics of ${scraped} instances`;
}

/**
 * The service writes to its two streams and nowhere else (plan, "Logging": no log file). Every
 * process of the run was started in a new, empty directory, and that directory has to be empty
 * still. What was written there is searched like the streams, to say what it holds; the names
 * of the files are not printed, because the service chose them.
 */
function nothingOnDisk() {
  const found = [];
  for (const output of outputs) {
    const files = filesIn(output.directory);
    if (files.length === 0) continue;
    const holds = new Set();
    let size = 0;
    for (const file of files) {
      const bytes = bytesOf(join(output.directory, file));
      if (bytes === null) continue;
      size += bytes.length;
      for (const what of hidden.foundInBytes(bytes)) holds.add(what);
    }
    const what = [...holds];
    const held = what.length === 0 ? '' : `; what it wrote there holds ${what.slice(0, 4).join('; ')}${what.length > 4 ? `; and ${what.length - 4} more` : ''}`;
    found.push(`${output.name} wrote ${files.length} ${files.length === 1 ? 'file' : 'files'} (${size} bytes) into the directory it ran in${held}`);
  }
  check(found.length === 0, () => found.join('\n      '));
  return `${outputs.length} processes, each started in an empty directory of its own`;
}

/** The search itself, on values that are known to be there: so that "nothing found" means something. */
function searchFindsWhatIsThere() {
  const probe = new Hidden();
  const canary = probe.canary('a canary');
  const id = randomBytes(16).toString('hex');
  probe.id('an id', id);
  const line = (text) =>
    `{"timestamp":"2026-01-02T03:04:05.678901Z","level":"INFO","event":"request","note":"${text}","target":"secrets_transfer"}`;
  const finds = (text, what) => check(probe.foundIn(line(text)).length > 0, `the search does not find ${what}`);
  const bytes = Buffer.from(canary, 'latin1');
  // Bytes as they are formatted for debugging, in hex: a list of numbers of two digits.
  const asHexNumbers = (some) => `[${Array.from(some, (byte) => byte.toString(16).padStart(2, '0')).join(', ')}]`;
  finds(canary, 'a canary as it is');
  finds(canary.toUpperCase(), 'a canary in upper case');
  finds(canary.toLowerCase(), 'a canary in lower case');
  finds(canary.slice(7, 7 + PIECE), 'a piece of a canary');
  finds(canary.slice(0, PIECE), 'the first piece of a canary');
  finds(canary.slice(-PIECE), 'the last piece of a canary');
  finds(canary.match(/.{4}/g).join('-'), 'a canary with dashes in it');
  finds(bytes.toString('hex'), 'a canary in hex');
  finds(bytes.toString('hex').toUpperCase(), 'a canary in upper-case hex');
  finds(Array.from(bytes, (byte) => `%${byte.toString(16)}`).join(''), 'a percent-encoded canary');
  finds(`[${Array.from(bytes).join(', ')}]`, 'the bytes of a canary as decimal numbers');
  finds(asHexNumbers(bytes.subarray(0, 10)), 'ten bytes of a canary as hex numbers');
  for (const before of ['', 'x', 'xy', 'xyz', 'Cookie: session=']) {
    finds(Buffer.from(`${before}${canary}; path=/`).toString('base64'), `a canary in base64, ${before.length} bytes into what was encoded`);
    finds(Buffer.from(`${before}${canary}; path=/`).toString('base64url'), `a canary in URL-safe base64, ${before.length} bytes in`);
  }
  finds(id, 'an id');
  finds(id.toUpperCase(), 'an id in upper case');
  finds(id.slice(0, PIECE), 'the first piece of an id');
  finds(id.slice(-PIECE), 'the last piece of an id');
  finds([id.slice(0, 8), id.slice(8, 12), id.slice(12, 16), id.slice(16, 20), id.slice(20)].join('-'), 'an id that is written like a UUID');
  finds(Buffer.from(id, 'hex').toString('base64'), 'the bytes of an id in base64');
  finds(Buffer.from(id, 'latin1').toString('base64url'), 'an id in URL-safe base64');
  finds(`[${Array.from(Buffer.from(id, 'hex')).join(', ')}]`, 'the bytes of an id as decimal numbers');
  finds(asHexNumbers(Buffer.from(id, 'hex')), 'the bytes of an id as hex numbers');
  // Sixteen bytes are also one whole number to a program that holds them as that, read from
  // the first byte on or from the last, and a number is written in decimal.
  finds(BigInt(`0x${id}`).toString(), 'an id as one whole number');
  finds(BigInt(`0x${Buffer.from(id, 'hex').reverse().toString('hex')}`).toString(), 'an id as one whole number, its last byte first');
  // One character less than a piece is not reported. The characters around it are chosen so
  // that they do not happen to complete the piece.
  const other = (character) => (character.toLowerCase() === 'x' ? 'y' : 'x');
  const short = `${other(canary[4])}${canary.slice(5, 5 + PIECE - 1)}${other(canary[5 + PIECE - 1])}`;
  check(probe.foundIn(line(short)).length === 0, 'the search reports a piece that is shorter than a piece');
  check(probe.foundIn(line('nothing of it here, 0123456789abcdef')).length === 0, 'the search finds a value in a line that holds none');
  // The description of what was found never is the value.
  check(!probe.foundIn(line(canary)).join(' ').includes(canary.slice(0, PIECE)), 'the search reports the value itself');

  // Whole numbers, of sixteen bytes and of eight. These values and their numbers are written
  // out in the test of the other search as well (tests/log_hygiene.rs), which has to find the
  // same, and to call it the same.
  const sixteen = 'fedcba98765432100123456789abcdef';
  const eight = '8899aabbccddeeff';
  const numbers = new Hidden();
  numbers.hide('sixteen bytes', Buffer.from(sixteen, 'hex'));
  numbers.hide('eight bytes', Buffer.from(eight, 'hex'));
  const reports = (text, form) => {
    const found = numbers.foundIn(text);
    return found.length === 1 && found[0] === form;
  };
  for (const [number, form] of [
    ['338770000845734292516042252062085074415', 'sixteen bytes (as one whole number)'],
    ['318753391026855559373308068574770420990', 'sixteen bytes (as one whole number, its last byte first)'],
    ['9843086184167632639', 'eight bytes (as one whole number)'],
    ['18441921395520346504', 'eight bytes (as one whole number, its last byte first)'],
  ]) {
    check(reports(line(number), form), `the search does not find ${form}, and that alone`);
    // As a number stands in a line of JSON, and with its digits in groups of three.
    check(reports(`{"size":${number},"reads":1}`, form), `the search does not find ${form} where a line has it as a number`);
    check(reports(line(number.match(/.{1,3}/g).join(',')), form), `the search does not find ${form} with its digits in groups`);
    // By any twelve of its digits, and not by eleven.
    check(reports(line(number.slice(0, PIECE)), form) && reports(line(number.slice(-PIECE)), form), `the search does not find ${form} by ${PIECE} of its digits`);
    check(numbers.foundIn(line(number.slice(0, PIECE - 1))).length === 0, `the search reports ${form} for ${PIECE - 1} digits`);
  }
  // Eight bytes are hidden for the number that they are. Their hex has a piece and is found,
  // and so have the numbers of the single bytes here; their base64 has none, and is not
  // looked for.
  check(reports(line(eight), 'eight bytes (in hex)'), 'the search does not find eight bytes in hex');
  check(
    reports(line(`[${Array.from(Buffer.from(eight, 'hex')).join(', ')}]`), 'eight bytes (as decimal numbers)'),
    'the search does not find eight bytes as the decimal numbers of the single bytes',
  );
  check(numbers.foundIn(line(Buffer.from(eight, 'hex').toString('base64'))).length === 0, 'the search reports eight bytes for their base64, which is shorter than a piece');
  // That is for bytes. Text of eight characters could not be found as text, and is refused.
  let taken = true;
  try {
    numbers.hide('text of eight characters', 'abcdefgh');
  } catch {
    taken = false;
  }
  check(!taken, 'the search takes text of eight characters to hide, which it could not find as text');
  // A number of fewer digits than a piece has is not looked for: such a number is in any
  // line. Here it is 2164392959, the first byte first.
  const small = new Hidden();
  small.hide('a small number', Buffer.from('000000000000000000000000810203ff', 'hex'));
  check(small.foundIn(line('2164392959')).length === 0, 'the search reports a number of ten digits');
  const backwards = small.foundIn(line('338968766600981323716796789322147692544'));
  check(
    backwards.length === 1 && backwards[0] === 'a small number (as one whole number, its last byte first)',
    'the search does not find sixteen bytes as one whole number, the last byte first, where the number is a small one the other way round',
  );

  // Text. The password, the texts and their spellings below are written out in the test of the
  // other search as well, which has to find the same, and to call it the same.
  /** Whether the search for what `kept` holds reports `forms` for `text`, and nothing else. */
  const only = (kept, text, ...forms) => {
    const found = kept.foundIn(text);
    return found.length === forms.length && forms.every((form) => found.includes(form));
  };
  const hide = (place, text) => {
    const kept = new Hidden();
    kept.hide(place, text);
    return kept;
  };
  // What stands in a URL is percent-encoded there: a password with a character in it that a
  // URL has another use for, above all. It is found as a URL spells it, in either case of the
  // hex, in a URL, and by a piece of it from where it was cut off.
  const password = 'p@ss:w/rd?of#a%server&more=+ok';
  const encoded = 'p%40ss%3Aw%2Frd%3Fof%23a%25server%26more%3D%2Bok';
  check(encodeURIComponent(password) === encoded, 'the password of this check is not spelled here as a URL spells it');
  const secret = hide('a password', password);
  const asAUrlHasIt = 'a password (percent-encoded)';
  check(
    only(secret, line(encoded), asAUrlHasIt) && only(secret, line(encoded.toLowerCase()), asAUrlHasIt),
    'the search does not find a percent-encoded password, and as that alone, in either case of its hex',
  );
  check(only(secret, line(`redis://the-user:${encoded}@valkey.internal:6379/0`), asAUrlHasIt), 'the search does not find a percent-encoded password in a URL');
  check(only(secret, line(encoded.slice(0, 20)), asAUrlHasIt), 'the search does not find a percent-encoded password by a piece of it');
  check(only(secret, line(encoded.slice(0, 9))), 'the search reports a percent-encoded password for nine characters of it');
  // As it is, it is found as that: by its letters and digits, and by its characters as they
  // are written. In another case it is the same by its letters and digits alone.
  check(only(secret, line(password), 'a password (as it is)', 'a password (as written)'), 'the search does not find a password as it is and as written');
  check(only(secret, line(password.toUpperCase()), 'a password (as it is)'), 'the search does not find a password in upper case as it is, and as that alone');
  // Text of letters and digits is its own percent-encoding, and is found as it is wherever it
  // is written: it is not reported a second time for either.
  check(only(probe, line(canary), 'a canary (as it is)'), 'the search does not find a canary as it is, and as that alone');
  // Text is compared by its letters and digits, and some text has fewer of them than a piece,
  // or is not ASCII. Such text is found as it is written, character for character, and by
  // nothing else. One of the texts is as long as a piece and no longer: the shortest that can
  // be found so.
  const notAscii = 'p\u00e4ssw\u00f6rter f\u00fcr die \u00dcbergabe';
  for (const [place, text] of [
    ['a text of punctuation and few letters', '--a-b-c-d-e-f--'],
    ['an address with dots', '198.51.100.11'],
    ['an address of twelve characters', '198.51.100.7'],
    ['a text that is not ASCII', notAscii],
  ]) {
    const kept = hide(place, text);
    const asWritten = `${place} (as written)`;
    check(only(kept, line(text), asWritten), `the search does not find ${place} as written, and as that alone`);
    // By any twelve of its characters, and not by eleven.
    check(
      only(kept, line(text.slice(0, PIECE)), asWritten) && only(kept, line(text.slice(-PIECE)), asWritten),
      `the search does not find ${place} by ${PIECE} of its characters`,
    );
    check(only(kept, line(text.slice(0, PIECE - 1))), `the search reports ${place} for ${PIECE - 1} of its characters`);
  }
  // Another address that begins with eleven of its characters is not it.
  check(only(hide('an address with dots', '198.51.100.11'), line('198.51.100.22')), 'the search reports an address for another one that begins with eleven of its characters');
  // What is not ASCII is found percent-encoded as well, as a URL spells its bytes.
  const spelled = 'p%C3%A4ssw%C3%B6rter%20f%C3%BCr%20die%20%C3%9Cbergabe';
  check(encodeURIComponent(notAscii) === spelled, 'the text of this check that is not ASCII is not spelled here as a URL spells it');
  check(
    only(hide('a text that is not ASCII', notAscii), line(spelled), 'a text that is not ASCII (percent-encoded)'),
    'the search does not find percent-encoded text that is not ASCII, and as that alone',
  );
  // A text that is not ASCII can have the bytes of a piece in fewer characters than a piece
  // has. It is taken, and is not looked for as it is written: it is found by its bytes alone,
  // here as a URL spells them.
  const fewCharacters = 'J\u00f6rg M\u00fcller';
  const shortText = hide('a short text that is not ASCII', fewCharacters);
  check(only(shortText, line(fewCharacters)), 'the search reports a text of eleven characters as written, which has no piece');
  check(
    only(shortText, line('J%C3%B6rg%20M%C3%BCller'), 'a short text that is not ASCII (percent-encoded)'),
    'the search does not find a percent-encoded short text that is not ASCII, and as that alone',
  );
  return 'a value is found as it is, as written, in hex, as decimal numbers, percent-encoded, as a whole number and in base64, by any 12 characters';
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

/** The instance's public settings, each of the type that docs/PROTOCOL.md gives it. */
function studyConfig(answer) {
  check(answer.status === 200 && answer.get('content-type') === 'application/json', () => `GET ${CONFIG} was answered ${said(answer)}`);
  const config = answer.json();
  const whole = (value) => Number.isSafeInteger(value) && value >= 1;
  check(whole(config?.max_bytes), 'the config has no max_bytes');
  check(
    config.ttl?.min === 60 && whole(config.ttl.default) && whole(config.ttl.max) && config.ttl.default <= config.ttl.max,
    'the config has no usable ttl bounds',
  );
  check(
    whole(config.reads?.default) && whole(config.reads.max) && config.reads.max <= 254 && typeof config.reads.unlimited === 'boolean',
    'the config has no usable bounds for reads',
  );
  check(
    typeof config.create_allowed === 'boolean' && typeof config.logs_client_ip === 'boolean',
    'the config lacks create_allowed or logs_client_ip',
  );
  check(config.contact === null || typeof config.contact === 'string', 'the contact in the config is neither text nor null');
  // The version is printed in the first lines of a run against E2E_ORIGIN, so it is held to
  // the shape of one, as tests/browser.mjs holds it: text of the instance's own choosing (a
  // line break, an escape sequence, a line that reads like a result) does not get there.
  check(
    typeof config.version === 'string' && /^[0-9A-Za-z.+_-]{1,40}$/.test(config.version) && typeof config.assets === 'string' && /^[0-9a-f]{64}$/.test(config.assets),
    'the config has no version of the shape of one (letters, digits, ".", "+", "_" and "-", at most 40), or no manifest hash',
  );
  return config;
}

/**
 * Asks the instance for its public settings. `problem` is what was wrong with the answer, if
 * anything was. `config` is null only if the settings could not be read at all: when the
 * answer is wrong in some other way (a header, say), the run goes on with the settings it has
 * and every later check reports what it sees.
 */
async function settingsOf(target) {
  const request = { label: `GET ${CONFIG}`, path: CONFIG };
  try {
    return { config: studyConfig(await ask(target, request)), problem: null };
  } catch (problem) {
    try {
      const again = await exchange(target, request);
      const text = () => again.body.toString('utf8');
      const answer = { ...again, label: request.label, method: 'GET', get: () => 'application/json', text, json: () => JSON.parse(text()) };
      return { config: studyConfig(answer), problem };
    } catch {
      return { config: null, problem };
    }
  }
}

// Every instance of this run has a listener for its metrics, on a port that the system picks.
const METRICS_LISTENER = { ST_METRICS_LISTEN: '127.0.0.1:0' };
const MAIN_SETTINGS = { ST_UPLOAD_BYTES_PER_HOUR: '0', ST_REVEALS_PER_MIN: '0', ...METRICS_LISTENER };

// Plan, "Configuration": every setting that has a value when nobody sets it, as "check" prints
// it. The allowance for uploads is four times the largest secret.
const DEFAULTS_OF_THE_PLAN = {
  ST_MEMORY_MAX_BYTES: '268435456',
  ST_MAX_SECRET_BYTES: '10485760',
  ST_MAX_INFLIGHT_BYTES: '134217728',
  ST_DEFAULT_TTL_SECS: '86400',
  ST_MAX_TTL_SECS: '604800',
  ST_DEFAULT_READS: '1',
  ST_MAX_READS: '100',
  ST_ALLOW_UNLIMITED_READS: 'true',
  ST_UPLOAD_BYTES_PER_HOUR: '41943040',
  ST_REVEALS_PER_MIN: '60',
  ST_MAX_CONNECTIONS: '512',
  ST_LOG_CLIENT_IP: 'true',
};

async function main() {
  const origin = givenOrigin();
  ownTls = givenTls();
  renewedTls = givenRenewedTls();
  const own = origin === null;
  const binary = own ? findBinary() : null;
  const files = webFiles();
  const staticRoutes = new Set(files.map(routeOf).filter((route) => route !== null));
  const manifest = manifestHash(files);
  // What a log line may hold. A page is logged under "static", or under its route.
  const known = own ? knownLogLines(new Set([...API_ROUTES, ...staticRoutes, 'static', 'unmatched']), settingNames()) : null;
  const skipped = "sections A, G, H and I need a binary of the test's own and are skipped";
  run.note(own ? `binary: ${describeBinary(binary)}` : `instance: ${origin} (E2E_ORIGIN); ${skipped}`);
  if (ownTls !== null) {
    run.note(
      'the instances serve TLS themselves, with the certificate and the key of E2E_TLS_CERT and E2E_TLS_KEY, and are reached as https://localhost:<port>; ' +
        'section T is added, and every answer has to carry Strict-Transport-Security',
    );
    // The key is the one secret that the service itself is given. No line that it writes may
    // hold a piece of it, in any form: its numbers are searched for like every hidden value.
    for (const [pair, variable] of [[ownTls, 'E2E_TLS_KEY'], [renewedTls, 'E2E_TLS_RENEWED_KEY']]) {
      pair.secrets.forEach((bytes, index) => hidden.hide(`the private key of ${variable} (number ${index + 1} of its secret ones)`, bytes));
    }
  }
  if (!own) {
    // What a line that ends with "reduced: E2E_ORIGIN" has left out.
    run.note(
      `against E2E_ORIGIN some checks of sections D and E ask less, and their lines end with "${REDUCED}": one client's allowance there ` +
        `has to last (at most ${MOST_REVEALS_AND_DELETES} requests to reveal and delete, ${MOST_UPLOAD_BYTES / MIB} MiB of uploads), ` +
        'and a proxy in front may answer for the instance. Fewer wrong content types, queries, bodies, id shapes and methods are sent; ' +
        'the headers of an answer are not held to a closed list; its HTTP version, Content-Length and Connection are not looked at',
    );
  }

  // What was wrong with an answer that only the reference client saw could not be thrown where
  // it was seen (see clientFetch). It fails the check that was running.
  const step = async (name, body, options) => {
    complaints.length = 0;
    const passed = await run.check(
      name,
      async () => {
        const detail = await body();
        check(complaints.length === 0, () => complaints.splice(0).join('\n      '));
        return detail;
      },
      options,
    );
    for (const complaint of complaints.splice(0)) run.note(`and: ${complaint}`);
    return passed;
  };

  await step('H  the search for hidden values finds a value in every form', searchFindsWhatIsThere);

  // --- A, and the instance under test -------------------------------------------------------
  let instance = null;
  let target = null;
  let config = null;
  if (own) {
    let printed = null;
    await step('A  --version names the version and the hash of the pages, and that hash is the one of web/', async () => {
      printed = await versionOf(binary);
      check(
        printed.assets === manifest,
        'the hash that --version prints is not the manifest hash of web/ in this checkout: the binary carries other pages',
      );
      return `version ${printed.version}, ${files.length} files`;
    });
    await step('A  the service starts on a port that the system picks, with the defaults of the plan in its config', async () => {
      instance = await startInstance(binary, MAIN_SETTINGS, { name: 'the main instance' });
      started.push('the main instance');
      target = clientOf(instance.origin, { name: 'the main instance', own: true, hsts: hstsByItself(), instance, main: true });
      // The whole run depends on this instance. If it ends before it is told to, nothing
      // that is left can pass, and nothing is waited for any more.
      const running = instance;
      running.whenEnded.then((ended) => {
        if (!running.stopping && !over) run.giveUp(`the main instance ended in the middle of the run (exit code ${ended.code}, signal ${ended.signal})`);
      });
      const told = await settingsOf(target);
      config = told.config;
      if (told.problem) throw told.problem;
      const { startup } = instance;
      check(
        /^127\.0\.0\.1:[0-9]{1,5}$/.test(instance.listen) && !instance.listen.endsWith(':0'),
        'the startup line does not name a loopback address and the port that was picked',
      );
      // With a certificate and a key the instance says that it serves TLS, and with it
      // Strict-Transport-Security. Without them it says neither.
      const served = ownTls !== null;
      check(
        startup.tls === served && startup.hsts === served && startup.trusted_proxies === 'unset' && startup.store === 'memory',
        served
          ? 'the startup line does not show TLS of its own ("tls": true), Strict-Transport-Security ("hsts": true), no proxy and the memory store'
          : 'the startup line does not show plain HTTP, no proxy and the memory store',
      );
      check(
        startup.upload_bytes_per_hour === 0 && startup.reveals_per_min === 0,
        'the startup line does not show the two limits switched off',
      );
      // The defaults of the plan, as a client is told them.
      const defaults = {
        max_bytes: 10 * MIB,
        ttl: { min: 60, default: 86_400, max: 604_800 },
        reads: { default: 1, max: 100, unlimited: true },
        create_allowed: true,
        logs_client_ip: true,
        contact: null,
      };
      for (const [name, value] of Object.entries(defaults)) {
        check(
          JSON.stringify(config[name]) === JSON.stringify(value),
          `the config of an instance without settings does not have the default ${name}`,
        );
      }
      check(
        Object.keys(config).sort().join(' ') === [...Object.keys(defaults), 'version', 'assets'].sort().join(' '),
        'the config has other members than docs/PROTOCOL.md lists',
      );
      return served ? `listening on ${instance.listen} with TLS of its own, reached as ${instance.origin}` : `listening on ${instance.listen}`;
    });
    if (config === null) {
      run.note('the service did not start, or does not tell its settings: nothing else can be checked');
      if (instance) {
        outputs.push({
          name: 'the main instance',
          instance,
          stdout: instance.stdout(),
          stderr: instance.stderr(),
          directory: instance.directory,
          seen: [],
          clients: ['127.0.0.1'],
        });
      }
      return run.finish();
    }
    await step('A  the startup line and GET /api/v1/config name the version and the hash that --version prints', () => {
      check(printed !== null, '--version did not print them, so there is nothing to compare with');
      const { startup } = instance;
      check(
        startup.version === printed.version && config.version === printed.version,
        'the startup line, the config and --version do not name one version',
      );
      check(
        startup.assets_sha256 === printed.assets && config.assets === printed.assets,
        'the startup line or the config names another manifest hash than --version',
      );
      check(config.assets === manifest, 'the manifest hash in the config is not the one of web/ in this checkout');
    });
    await step('A  "check" prints the settings in effect and the memory ceiling of the startup line', async () => {
      // The settings of the main instance, with its certificate and key where it has them.
      const settings = { ...MAIN_SETTINGS, ...tlsSettings(), ST_LISTEN: '127.0.0.1:0' };
      const ran = await runBinary(binary, ['check'], { settings, what: 'the binary with "check"' });
      outputs.push({ name: 'the binary with "check"', stdout: ran.stdout, stderr: ran.stderr, directory: ran.directory });
      check(
        ran.code === 0 && ran.stderr === '',
        `"check" ended with exit code ${ran.code} and wrote ${ran.stderr.length} bytes to standard error`,
      );
      const lines = ran.stdout.split('\n');
      for (const [name, value] of Object.entries(settings)) {
        check(lines.includes(`${name}=${value} (env)`), `"check" does not print ${name} as it was set`);
      }
      const ceiling = /^memory ceiling: ([0-9]+) bytes$/m.exec(ran.stdout);
      check(
        ceiling !== null && Number(ceiling[1]) === instance.startup.memory_ceiling_bytes,
        'the memory ceiling that "check" prints is not the one in the startup line',
      );
      return `memory ceiling ${ceiling[1]} bytes`;
    });
    // Every instance of this run is started with the two limits for one client set, to some
    // value or to none. What the service does when nobody sets anything is asked here.
    await step('A  "check" without settings prints the defaults of the plan: the limits for one client, the sizes and the caps', async () => {
      const ran = await runBinary(binary, ['check'], { settings: { ST_LISTEN: '127.0.0.1:0' }, what: 'the binary with "check" and no settings' });
      outputs.push({ name: 'the binary with "check" and no settings', stdout: ran.stdout, stderr: ran.stderr, directory: ran.directory });
      check(
        ran.code === 0 && ran.stderr === '',
        `"check" ended with exit code ${ran.code} and wrote ${ran.stderr.length} bytes to standard error`,
      );
      const lines = ran.stdout.split('\n');
      for (const [name, value] of Object.entries(DEFAULTS_OF_THE_PLAN)) {
        check(lines.includes(`${name}=${value} (default)`), `"check" does not print ${name}=${value} as the default: the plan has it so`);
      }
      return `${Object.keys(DEFAULTS_OF_THE_PLAN).length} settings, among them ${DEFAULTS_OF_THE_PLAN.ST_REVEALS_PER_MIN} reveals a minute and ${DEFAULTS_OF_THE_PLAN.ST_UPLOAD_BYTES_PER_HOUR} bytes of uploads an hour`;
    });
  } else {
    run.skip('A  the binary: --version and the hash of the embedded pages', 'E2E_ORIGIN: there is no binary to run');
    const hsts = origin.startsWith('https:') ? 'present' : 'either';
    target = clientOf(origin, { name: 'the instance at E2E_ORIGIN', own: false, hsts, main: true });
    await step('   the instance at E2E_ORIGIN answers, lets this client create, and carries the pages of this checkout', async () => {
      const told = await settingsOf(target);
      config = told.config;
      if (told.problem) throw told.problem;
      check(config.create_allowed, 'this client may not create on the instance: every section needs to');
      check(
        config.max_bytes >= 256 * KIB && config.reads.max >= 3 && config.ttl.max >= 300,
        'the instance takes less than 256 KiB, 3 views or 300 seconds: this test needs all three',
      );
      check(
        config.assets === manifest,
        'the manifest hash in the config is not the one of web/ in this checkout: the instance carries other pages',
      );
      return `version ${config.version}`;
    });
    if (config === null || !config.create_allowed) {
      run.note('the instance does not tell its settings, or does not let this client create: nothing else can be checked');
      return run.finish();
    }
  }

  // --- F starts: its item has to be the oldest thing of the run ------------------------------
  let expiring = null;
  await step('F  an item stored with ttl=60 reports its 60 seconds (it is looked at again after section B, and at the end of the run)', async () => {
    expiring = await expiringItem(target, config);
  });

  // --- B, C -----------------------------------------------------------------------------------
  await step(
    'B  every file under web/ is served byte for byte at its route, with its content type, for GET and HEAD',
    () => staticFiles(target, files),
  );
  await step('B  an unknown path gets the 404 page with status 404', () => notFoundPage(target));
  // --- F, the second look: here, and not at the end, so that no run is too slow for it ---------
  const counting = `F  ${SECOND_LOOK} seconds later the item is still there, and its X-Expires-In has gone down with the clock`;
  if (expiring) await step(counting, () => expiringItemSoon(target, expiring));
  else await step(counting, () => fail('the item could not be stored, so it was not seen to count down'));
  await step(
    'C  the headers of the plan on a page, an asset, an API success, an API error, the 404 page and a 405',
    () => headersOnEveryKind(target),
  );

  // --- D --------------------------------------------------------------------------------------
  let burnt = null;
  await step('D  reference client: a text round trip; the one view burns the link', async () => {
    burnt = await textRoundTrip(target);
  });
  await step('D  reference client: a file round trip with random bytes and a name that the sanitiser changes', () => fileRoundTrip(target));
  await step(
    'D  reference client: a file that another client sealed under a hostile name is given out under the cleaned name, and saved under a name that the client makes itself',
    () => fileFromAnotherClient(target),
  );
  let mark = instance?.mark();
  let three = null;
  await step('D  reference client: three views count down 2, 1, 0, and then the link is gone', async () => {
    three = await threeViews(target);
  });
  // What the log has to say of the two items in the end: looked at when the instance has ended
  // and every line is in.
  const followed = [];
  if (own && three) {
    const from = mark;
    await step('H  the log follows the three-view item by one tag: stored, viewed with 2, 1, 0 left, missed', async () => {
      const item = await lifeInTheLog(instance, from, { size: three.size, ttl: 300, reads: 3, views: [2, 1, 0], destroyed: false });
      followed.push({ what: 'the item that was read to its end', item, deletions: 0 });
    });
  }
  mark = instance?.mark();
  let many = null;
  await step(
    'D  reference client: a link survives several views; destroy, then not found; destroying twice is not an error',
    async () => {
      many = await manyViewsAndDestroy(target, config);
      const allowed = many.reads === 'unlimited' ? 'unlimited views' : `${many.reads} views: the instance allows no unlimited ones`;
      return `${allowed}; ${many.views} of them used${own ? '' : ` (${REDUCED})`}`;
    },
  );
  if (own && many) {
    const from = mark;
    await step('H  the log follows the destroyed item: unlimited views are "reads": 255, then one secret_deleted line', async () => {
      const item = await lifeInTheLog(instance, from, { size: many.size, ttl: 300, reads: 255, views: [255, 255, 255], destroyed: true });
      // The second destroy found nothing, and must not be logged as a deletion.
      followed.push({ what: 'the item that was destroyed, and then destroyed again', item, deletions: 1 });
    });
  }
  await step('D  reference client as a command: send, receive and destroy over pipes', () => clientAsACommand(target));

  // --- E --------------------------------------------------------------------------------------
  await step('E  415 for a wrong content type on each POST route', () => wrongContentTypes(target));
  await step('E  411 for an upload without a Content-Length', () => uploadsWithoutLength(target));
  await step('E  413 for a declared length above max_bytes, answered without the body being sent', () => uploadsTooLarge(target, config));
  await step(
    'E  400 for a blob of 28 bytes and for a wrong first byte; 29 bytes without a query get the defaults',
    () => blobsTooSmallOrWrong(target, config),
  );
  await step(
    'E  400 for every query that is not ttl and reads within bounds, once each, as written',
    () => malformedQueries(target, config),
  );
  await step('E  the spellings a client may rely on are accepted', () => acceptedSpellings(target));
  if (target.secure && !own) {
    run.skip(
      'E  400 for a body that ends before its declared length',
      'E2E_ORIGIN is https: what stands in front ends TLS, and a sending side that closes early does not pass through it',
    );
  } else {
    await step('E  400 for a body that ends before its declared length', () => bodyEndsEarly(target));
  }
  await step('E  400 for a reveal or delete whose body is not the one object, 413 above 256 bytes', () => malformedIdBodies(target));
  let missing = null;
  if (burnt) {
    await step('E  malformed and used-up ids are answered exactly like an id that never was', async () => {
      const result = await malformedIds(target, studyLinkAgain(burnt));
      missing = result.missing;
      return result.detail;
    });
  } else {
    run.skip(
      'E  malformed and used-up ids are answered exactly like an id that never was',
      'the text round trip failed, so there is no used-up id',
    );
  }
  await step(
    'E  POSTs with Sec-Fetch-Site: cross-site or same-site get 403 and change nothing; same-origin passes',
    () => crossSitePosts(target),
  );
  await step(
    'E  POSTs with the Origin of a page under a name over plain HTTP, or with Origin: null, get 403 and change nothing',
    () => postsOfAPageUnderAName(target),
  );
  await step('E  405 with Allow for a wrong method; OPTIONS gets 405 and grants nothing', () => wrongMethods(target));
  await step(
    'E  unknown paths under /api/ get the JSON not_found; /healthz and /readyz answer 200',
    () => unknownApiPathsAndHealth(target),
  );
  if (own) {
    await step(
      'E  one request per connection; what is not HTTP gets a bare 400, a head over 16 KiB a bare 431',
      () => belowTheApplication(target),
    );
    await step('E  canaries in every place of a request that a client controls change no answer', () => canariesEverywhere(target));
    await step('E  a blob of exactly max_bytes is stored and handed out', () => largestBlob(target, config), { timeout: 180_000 });
  } else {
    run.skip(
      'E  one request per connection; what is not HTTP gets a bare 400, a head over 16 KiB a bare 431',
      'E2E_ORIGIN: a proxy in front would answer in the instance\'s place',
    );
    run.skip(
      'E  canaries in every place of a request that a client controls change no answer',
      'E2E_ORIGIN: the canaries are looked for in the server\'s output',
    );
    run.skip(
      'E  a blob of exactly max_bytes is stored and handed out',
      'E2E_ORIGIN: it would use most of the upload allowance of this address',
    );
  }

  // --- G, I -----------------------------------------------------------------------------------
  if (own) {
    await step(
      'G  ST_REVEALS_PER_MIN=3: the fourth reveal or delete gets 429 with Retry-After and uses no view',
      () => revealLimit(binary),
    );
    await step(
      'G  ST_UPLOAD_BYTES_PER_HOUR: the upload that exceeds it gets 429; a refused upload costs nothing',
      () => uploadLimit(binary),
    );
    await step(
      'G  ST_MEMORY_MAX_BYTES: 507 storage_full when the store is full, and what is stored stays readable',
      () => storeFull(binary),
    );
    await step(
      'G  ST_CREATE_ALLOW_CIDRS=192.0.2.0/24: 403 create_not_allowed and "create_allowed": false outside it',
      () => createAllowList(binary),
    );
    await step(
      'G  the bounds an operator sets (size, lifetime, views) are told, enforced, and asked for by the reference client',
      () => operatorBounds(binary),
    );
    await step(
      'G  ST_MAX_CONNECTIONS=16: one client holds eight connections; a ninth is closed unanswered, and the log says why and from where',
      () => connectionShare(binary),
    );
    // --- T: only where the instances serve TLS themselves ---------------------------------------
    if (ownTls !== null) {
      await step(
        'T  TLS 1.3 and TLS 1.2 are served, each with an answer of the application; TLS 1.1 and TLS 1.0 are refused in the handshake',
        () => tlsVersions(target),
      );
      await step('T  the certificate that is presented is the one that the instance was given (E2E_TLS_CERT)', () => certificateServed(target));
      await step(
        'T  HTTP/1.1 is the only protocol: a client that offers only h2 is refused in the handshake, one that offers both gets http/1.1',
        () => onlyHttpOnePointOne(target),
      );
      await step(
        'T  the reference client turns away from a certificate that no CA of its own vouches for (NODE_EXTRA_CA_CERTS not set), before any request',
        () => clientWithoutTheAuthority(instance, target),
      );
      await step(
        'T  the reference client turns away from the instance under a name that its certificate is not for (its address), before any request',
        () => clientUnderAnotherName(instance, target),
      );
      await step(
        'T  the reference client does not run with the checking of certificates switched off (NODE_TLS_REJECT_UNAUTHORIZED=0): its own sentence, and no request',
        () => clientWithCheckingSwitchedOff(instance, target),
      );
      await step(
        'T  plain HTTP on the TLS port gets no answer in HTTP; it is counted as a failed handshake, and not logged as a request',
        () => withoutTls(binary),
      );
      await step(
        'T  ST_HTTP_REDIRECT_LISTEN: a GET or HEAD of a page gets 308 to that page at ST_PUBLIC_ORIGIN, with nothing of the request in it; everything else is 404',
        () => redirectListener(binary, files),
      );
      await step(
        'T  SIGHUP after a renewal: the next connection is served the renewed certificate, by the process that was there',
        () => renewedOnHangup(binary),
      );
    }
    await step(
      'I  a wrong setting: exit code 2 and a config_error line that names the setting and not its value',
      () => wrongSetting(binary, known),
    );
    await step('I  a port that is taken: exit code 1 and one line on standard error', () => takenPort(binary));
  } else {
    run.skip(
      'G  the limits (429 for reveals and for uploads, 507, 403 create_not_allowed)',
      'E2E_ORIGIN: each needs an instance with settings of its own',
    );
    run.skip('I  a wrong setting gives exit code 2, a taken port exit code 1', 'E2E_ORIGIN: there is no binary to run');
  }

  // --- F ends ---------------------------------------------------------------------------------
  if (expiring) {
    const late = 'F  late in its life the item is still there, and its X-Expires-In has gone down further';
    const took = `the run took ${ageOf(expiring).toFixed(0)} s to get here, and the item has ${LIFETIME}`;
    if (ageOf(expiring) <= LAST_LOOK) {
      await step(late, () => expiringItemLater(target, expiring));
    } else if (own) {
      // Nothing stands between this test and its own instance: a run that slow is broken.
      await step(late, () => fail(`${took}: against an instance of its own, this test is never that slow`));
    } else {
      // A slow way to the instance at E2E_ORIGIN. That the item counts down was checked early.
      run.skip(late, `${took}; that X-Expires-In goes down with the clock was checked earlier, after section B`);
    }
    await step(
      'F  the item is gone after its 60 seconds, and is answered like an id that never was',
      () => expiringItemGone(target, expiring, missing),
    );
  } else {
    run.skip('F  the item is still there late in its life and gone after its 60 seconds', 'it could not be stored');
  }

  // --- I and H: the end of the main instance, and what every instance wrote --------------------
  if (own) {
    // Read last, when the instance was sent everything that this run sends it.
    let counted = null;
    await step('H  the main instance serves its metrics, which count the requests of this run', async () => {
      counted = await metricsOf(instance, target);
      return `${counted.length} bytes`;
    });
    // These last checks run although the run may have given up: they need nothing but what
    // was written until now.
    const always = { always: true };
    await step(
      'I  SIGTERM ends the main instance with exit code 0',
      async () => {
        const before = instance.ended;
        let ended;
        try {
          ended = await instance.stop();
        } finally {
          // Whatever happened: what the instance wrote is kept, and section H looks at it. An
          // instance that had to be killed has written all it will write by now.
          outputs.push({
            name: 'the main instance',
            instance,
            stdout: instance.stdout(),
            stderr: instance.stderr(),
            metrics: counted,
            directory: instance.directory,
            seen: target.shared.seen,
            clients: ['127.0.0.1'],
          });
        }
        check(before === null, `the main instance had ended before it was told to (exit code ${ended.code}, signal ${ended.signal})`);
        check(
          ended.code === 0 && ended.signal === null,
          `the main instance ended with exit code ${ended.code} and signal ${ended.signal} after SIGTERM, not with exit code 0`,
        );
      },
      always,
    );
    const instances = outputs.filter((output) => output.instance);
    await step('H  every line on standard output is one JSON object with an "event"; standard error is empty', () => {
      if (ownTls === null) {
        check(instances.length === 7, `${instances.length} instances were started and ended, not the main one and six for the limits`);
      } else {
        check(instances.length === 10, `${instances.length} instances were started and ended, not the main one, six for the limits and three for section T`);
      }
      // With TLS of their own the instances have one more event that has to occur.
      const expected = ownTls === null ? EVENTS_OF_A_RUN : [...EVENTS_OF_A_RUN, 'tls_loaded'];
      const occurred = new Set();
      let lines = 0;
      for (const output of instances) {
        for (const event of linesAreEvents(output)) occurred.add(event);
        lines += output.instance.lines.length;
        // The addresses in the log are the clients that asked, and no others.
        for (const line of output.instance.lines) {
          if ('client' in line.json) {
            check(
              output.clients.includes(line.json.client),
              `a line of ${output.name} (${eventName(line.json.event)}) names a client that asked nothing`,
            );
          }
          // The other end of every connection of this run is this host, whoever a request
          // on it was said to come from.
          if ('peer' in line.json) {
            check(
              line.json.peer === '127.0.0.1',
              `a line of ${output.name} (${eventName(line.json.event)}) names a peer that made no connection`,
            );
          }
        }
        const last = output.instance.lines.at(-1).json;
        check(Number.isSafeInteger(last.items_dropped), `the last line of ${output.name} does not say how many items were lost`);
        if (output.instance.left !== undefined) {
          check(
            last.items_dropped === output.instance.left,
            `the last line of ${output.name} does not count the ${output.instance.left} item that was left`,
          );
        }
      }
      for (const event of expected) check(occurred.has(event), `no instance logged the event ${event}`);
      for (const { what, item, deletions } of followed) {
        const logged = instance.events('secret_deleted').filter((line) => line.item === item).length;
        check(logged === deletions, `${what} has ${logged} secret_deleted lines in the log, not ${deletions}`);
      }
      return `${lines} lines of ${instances.length} instances; all ${expected.length} expected events occurred`;
    }, always);
    await step('H  every line has the fields of its event and no other, and no field is free text', () => {
      let fields = 0;
      for (const output of instances) {
        output.instance.lines.forEach((line, index) => {
          lineHasItsFields(line.json, `line ${index + 1} of ${output.name}`, known);
          fields += Object.keys(line.json).length;
        });
      }
      return `${fields} fields`;
    }, always);
    await step('H  the flags of every startup line say what the settings of its instance say', () => {
      const said = (value) => (typeof value === 'boolean' ? String(value) : 'something that is neither true nor false');
      for (const { name, instance } of instances) {
        // The whole environment that the instance was started in, and the line that it wrote.
        const { settings, startup } = instance;
        const on = (setting) => (settings[setting] ?? DEFAULTS_OF_THE_PLAN[setting]) === 'true';
        const tls = 'ST_TLS_CERT' in settings;
        const flags = {
          tls,
          // One client is told from another unless the instance is told that nothing names them.
          per_client_limits: settings.ST_TRUSTED_PROXIES !== 'none',
          create_restricted: 'ST_CREATE_ALLOW_CIDRS' in settings,
          store_tls: (settings.ST_REDIS_URL ?? '').startsWith('rediss:'),
          allow_unlimited_reads: on('ST_ALLOW_UNLIMITED_READS'),
          log_client_ip: on('ST_LOG_CLIENT_IP'),
          // With TLS of its own, or where it is told what stands in front of it.
          hsts: tls || 'ST_TRUSTED_PROXIES' in settings,
        };
        for (const [flag, set] of Object.entries(flags)) {
          check(
            startup[flag] === set,
            `the startup line of ${name} says "${flag}": ${said(startup[flag])}, and with the settings of the instance that is ${set}`,
          );
        }
      }
      return `7 flags of each of ${instances.length} instances`;
    }, always);
    await step('H  every answer has its line in the log: one for each request id, with what was answered', () => {
      let compared = 0;
      let traced = 0;
      for (const output of instances) {
        const found = answersAgainstTheLog(output, staticRoutes);
        compared += found.compared;
        traced += found.traced;
      }
      check(compared >= 200, `only ${compared} answers were compared with the log`);
      check(traced >= 20, `only ${traced} creates, reveals and deletes were compared with the lines of what they did to a secret`);
      return `${compared} answers against their request lines, and ${traced} of them against the line that says who created, opened or destroyed`;
    }, always);
    await step('H  no id, key, link, secret, file name or canary is in any line of either stream or in the metrics, in any encoding', () => {
      // "Nothing found" is said of the whole run only: of every instance that was started.
      const unseen = started.filter((name) => !outputs.some((output) => output.name === name));
      check(unseen.length === 0, `what ${unseen.join(' and ')} wrote was not kept, so the search would not be over the whole run`);
      check(hidden.size >= 150, `only ${hidden.size} values were hidden`);
      return nothingHidden();
    }, always);
    await step('H  no process of the run wrote a file: the directory that each was started in is still empty', nothingOnDisk, always);
  } else {
    run.skip(
      'H  the server\'s output and its metrics: JSON lines, the expected events, no id, key, link, secret or canary in any line or in what is counted',
      'E2E_ORIGIN: neither the output of the instance nor the listener of its metrics is in reach',
    );
  }

  await step('   every X-Request-Id of the run is 16 hex characters and came once; the run stayed within its allowance', () => {
    check(requestIds.size >= 100, `only ${requestIds.size} request ids were seen`);
    if (!own) {
      check(
        spent.revealsAndDeletes <= MOST_REVEALS_AND_DELETES,
        `the run sent ${spent.revealsAndDeletes} requests to reveal and delete; against E2E_ORIGIN it may send ${MOST_REVEALS_AND_DELETES}`,
      );
      check(
        spent.uploadBytes <= MOST_UPLOAD_BYTES,
        `the run was charged ${spent.uploadBytes} bytes of uploads; against E2E_ORIGIN it may use ${MOST_UPLOAD_BYTES}`,
      );
    }
    const requests = `${spent.requests} requests, ${spent.revealsAndDeletes} of them to reveal and delete`;
    return `${requestIds.size} request ids; ${requests}; uploads charged as ${spent.uploadBytes} bytes`;
  });
  return run.finish();
}

/** The id in a link that studyLink() has accepted before. */
function studyLinkAgain(link) {
  return /#1\.([0-9a-f]{32})\./.exec(link)[1];
}

let over = false; // the checks are over: what ends from here on is ended by the test
let exitCode = 1;
try {
  exitCode = await main();
} catch (error) {
  process.stdout.write(`FAIL  the test could not run\n      ${describeError(error)}\n`);
} finally {
  over = true;
  await cleanUp();
}
process.exitCode = exitCode;
// Nothing should be open any more. If something is, the test still ends, and says so.
setTimeout(() => {
  process.stdout.write('note: something was still open ten seconds after the last check; ending the process\n');
  process.exit(exitCode);
}, 10_000).unref();
