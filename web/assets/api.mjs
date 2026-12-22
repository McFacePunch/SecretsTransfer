// The SecretsTransfer HTTP API, version 1. Every network request the front end makes goes through
// this module and through the one base URL given to createApi(). Nothing here retries: a repeated
// reveal would use up a second view, and a repeated create would store a second copy.
//
//   GET  /api/v1/config                                    -> 200 JSON
//   POST /api/v1/secrets?ttl=<seconds>&reads=<n|unlimited>  body: the blob -> 201 {"id","expires_in"}
//   POST /api/v1/secrets/reveal   body {"id"}              -> 200 the blob, X-Reads-Remaining, X-Expires-In
//   POST /api/v1/secrets/delete   body {"id"}              -> 204
//
// Ids travel only in JSON bodies, never in a path or a query string.

const SERVER_CODES = new Set([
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

// For error responses that did not come from the application itself, such as a proxy's own page.
const STATUS_CODES = new Map([
  [413, 'too_large'],
  [429, 'rate_limited'],
  [502, 'unavailable'],
  [503, 'unavailable'],
  [504, 'timeout'],
]);

// Failures of a reveal after which the server has certainly not handed the secret out. The
// server refuses with these before it looks a secret up, "not_found" means that there was
// nothing to hand out, and a malformed id is refused in this module without any request.
const REVEAL_USED_NOTHING = new Set([
  'not_found',
  'rate_limited',
  'busy',
  'bad_request',
  'forbidden',
  'method_not_allowed',
  'unsupported_media_type',
  'length_required',
  'too_large',
]);

const ID_PATTERN = /^[0-9a-f]{32}$/;
const REQUEST_ID_PATTERN = /^[0-9A-Za-z_-]{1,64}$/;

// What a reveal answers with: the blob. Every blob of version 1 starts with this byte, the
// smallest one has 29 bytes (version, IV and tag around nothing), and it comes as this type.
const BLOB_VERSION = 0x01;
const BLOB_MIN_BYTES = 29;
const BLOB_TYPE = 'application/octet-stream';

/**
 * Every failure of an API call. `code` is one of the server's error codes, or:
 *   network       the request or the response did not get through
 *   bad_response  the answer was not what the API promises
 * `status` is the HTTP status (0 when there was none), `retryAfter` is a number of seconds or
 * null, and `requestId` is the server's X-Request-Id or null. The message is the code.
 */
export class ApiError extends Error {
  constructor(code, { status = 0, retryAfter = null, requestId = null } = {}) {
    super(code);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
    this.requestId = requestId;
  }
}

/**
 * True when a failed revealSecret() certainly did not use up a view. After every other failure
 * (no answer, an answer that broke off, a timeout, a fault on the server, an answer that is not
 * the API's) the server may have handed the secret out, so a view may be gone. The reveal page
 * and the reference client both ask this one function before they tell the recipient.
 *
 * @param {unknown} error what revealSecret() rejected with
 * @returns {boolean}
 */
export function revealUsedNothing(error) {
  return error instanceof ApiError && REVEAL_USED_NOTHING.has(error.code);
}

/**
 * @param {string} baseUrl '' in the browser (same origin); an origin for other clients
 * @param {typeof fetch} fetchImpl
 */
export function createApi(baseUrl = '', fetchImpl = globalThis.fetch) {
  let base = String(baseUrl);
  while (base.endsWith('/')) base = base.slice(0, -1);

  async function call(path, init = {}) {
    try {
      // Called as a plain function on purpose: fetch refuses to run as a method of another object.
      return await fetchImpl(base + path, {
        cache: 'no-store',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        ...init,
      });
    } catch {
      throw new ApiError('network');
    }
  }

  function postId(path, id) {
    if (typeof id !== 'string' || !ID_PATTERN.test(id)) throw new ApiError('bad_request');
    return call(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });
  }

  return {
    /** The instance's limits and defaults, with the field names the server uses. */
    async getConfig() {
      const response = await call('/api/v1/config');
      if (response.status !== 200) throw await failure(response);
      const config = readConfig(await readJson(response));
      if (!config) throw unexpected(response);
      return config;
    },

    /**
     * Stores a blob from seal().
     * @param {Uint8Array} blob
     * @param {{ttl: number, reads: number | 'unlimited'}} options seconds to live; views allowed
     * @returns {Promise<{id: string, expiresIn: number}>}
     */
    async createSecret(blob, { ttl, reads } = {}) {
      const readsOk = reads === 'unlimited' || (Number.isSafeInteger(reads) && reads >= 1 && reads <= 254);
      if (!(blob instanceof Uint8Array) || !Number.isSafeInteger(ttl) || ttl < 1 || !readsOk) {
        throw new ApiError('bad_request');
      }
      const response = await call(`/api/v1/secrets?ttl=${ttl}&reads=${reads}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: blob,
      });
      if (response.status !== 201) throw await failure(response);
      const body = await readJson(response);
      const expiresIn = body ? body.expires_in : null;
      if (!body || typeof body.id !== 'string' || !ID_PATTERN.test(body.id) || !isCount(expiresIn)) {
        throw unexpected(response);
      }
      return { id: body.id, expiresIn };
    },

    /**
     * Fetches a blob and uses up one view. `remaining` is a number (0 means this was the last
     * view and the secret is destroyed), 'unlimited', or null when the server did not say.
     * `expiresIn` is in seconds, or null when the server did not say.
     * @param {string} id
     * @returns {Promise<{blob: Uint8Array, remaining: number | 'unlimited' | null, expiresIn: number | null}>}
     */
    async revealSecret(id) {
      const response = await postId('/api/v1/secrets/reveal', id);
      if (response.status !== 200) throw await failure(response);
      let blob;
      try {
        blob = new Uint8Array(await response.arrayBuffer());
      } catch {
        throw new ApiError('network', { status: response.status, requestId: requestIdOf(response) });
      }
      // A 200 can be somebody else's answer: the sign-in page of a proxy, a gateway that says
      // 200 to everything, an empty body. Only what can never open is refused here, so that no
      // header costs a view that is already used: a body that is shorter than any blob, and a
      // body with another first byte unless it came as the API sends a blob. That one is a
      // blob of another version, and open() says so.
      if (blob.length < BLOB_MIN_BYTES || (blob[0] !== BLOB_VERSION && mediaTypeOf(response) !== BLOB_TYPE)) {
        throw unexpected(response);
      }
      return {
        blob,
        remaining: readsRemaining(response.headers.get('x-reads-remaining')),
        expiresIn: seconds(response.headers.get('x-expires-in')),
      };
    },

    /**
     * Destroys a secret. Resolves when the server confirms, whether or not the secret existed.
     * @param {string} id
     * @returns {Promise<void>}
     */
    async deleteSecret(id) {
      const response = await postId('/api/v1/secrets/delete', id);
      if (response.status !== 204) throw await failure(response);
    },
  };
}

async function failure(response) {
  const body = await readJson(response);
  let code = body && typeof body.error === 'string' && SERVER_CODES.has(body.error) ? body.error : null;
  if (!code && response.status >= 400) code = STATUS_CODES.get(response.status) ?? null;
  return new ApiError(code ?? 'bad_response', {
    status: response.status,
    retryAfter: seconds(response.headers.get('retry-after')),
    requestId: requestIdOf(response),
  });
}

function unexpected(response) {
  return new ApiError('bad_response', { status: response.status, requestId: requestIdOf(response) });
}

async function readJson(response) {
  try {
    const value = await response.json();
    return value !== null && typeof value === 'object' ? value : null;
  } catch {
    return null;
  }
}

function requestIdOf(response) {
  const value = response.headers.get('x-request-id');
  return value !== null && REQUEST_ID_PATTERN.test(value) ? value : null;
}

// The media type of an answer: its Content-Type without parameters, in lower case.
function mediaTypeOf(response) {
  return (response.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
}

function seconds(value) {
  return value !== null && /^\d{1,9}$/.test(value) ? Number(value) : null;
}

function readsRemaining(value) {
  if (value === 'unlimited') return 'unlimited';
  return value !== null && /^\d{1,3}$/.test(value) ? Number(value) : null;
}

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

// A copy with only the documented fields, each checked, so the pages never act on a surprise.
function readConfig(body) {
  if (!body) return null;
  const { ttl, reads } = body;
  const positive = (value) => Number.isSafeInteger(value) && value >= 1;
  if (!positive(body.max_bytes)) return null;
  if (!ttl || !positive(ttl.min) || !positive(ttl.default) || !positive(ttl.max)) return null;
  if (!reads || !positive(reads.default) || !positive(reads.max) || typeof reads.unlimited !== 'boolean') return null;
  if (typeof body.create_allowed !== 'boolean' || typeof body.logs_client_ip !== 'boolean') return null;
  const contact = body.contact ?? null;
  if (contact !== null && typeof contact !== 'string') return null;
  return {
    max_bytes: body.max_bytes,
    ttl: { min: ttl.min, default: ttl.default, max: ttl.max },
    reads: { default: reads.default, max: reads.max, unlimited: reads.unlimited },
    create_allowed: body.create_allowed,
    logs_client_ip: body.logs_client_ip,
    contact,
    version: typeof body.version === 'string' ? body.version : null,
    assets: typeof body.assets === 'string' ? body.assets : null,
  };
}
