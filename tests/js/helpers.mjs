// Shared by the tests. Nothing in this file imports the code under test.
//
// The blob format is implemented here a second time, on node:crypto instead of WebCrypto, so
// the tests compare two independent implementations. There is also an in-memory stand-in for
// the server's HTTP API, usable as a fetch function or behind a real loopback port.

import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));
export const WEB = fileURLToPath(new URL('../../web/', import.meta.url));

/** A fresh import of a module, so that code that runs when a page script loads runs again. */
let importCount = 0;
export function freshImport(relativeToRoot) {
  importCount += 1;
  return import(`${new URL(`../../${relativeToRoot}`, import.meta.url).href}?fresh=${importCount}`);
}

export const hex = (bytes) => Buffer.from(bytes).toString('hex');
export const unhex = (text) => new Uint8Array(Buffer.from(text, 'hex'));
export const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
export const unb64url = (text) => new Uint8Array(Buffer.from(text, 'base64url'));
export const utf8 = (text) => new Uint8Array(Buffer.from(text, 'utf8'));

/**
 * Builds a plaintext frame by hand:
 *   kind | name length | name | data length (u32 BE) | data | zeros to a multiple of 1024
 * `nameLength`, `dataLength` and `frameLength` override the honest values, to build frames
 * that lie about themselves.
 */
export function buildFrame({ kind, name = new Uint8Array(0), data = new Uint8Array(0), nameLength, dataLength, frameLength }) {
  const used = 6 + name.length + data.length;
  const total = frameLength ?? Math.ceil(used / 1024) * 1024;
  if (total < used) throw new Error('test bug: frameLength is smaller than the content');
  const frame = Buffer.alloc(total);
  frame[0] = kind;
  frame[1] = nameLength ?? name.length;
  frame.set(name, 2);
  frame.writeUInt32BE(dataLength ?? data.length, 2 + name.length);
  frame.set(data, 6 + name.length);
  return new Uint8Array(frame);
}

/** Encrypts a frame into a blob with node:crypto: version | IV | ciphertext | tag. */
export function nodeSeal(frame, keyBytes, iv, { version = 1, aad = Uint8Array.of(1) } = {}) {
  const cipher = createCipheriv('aes-256-gcm', keyBytes, iv, { authTagLength: 16 });
  if (aad !== null) cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(frame), cipher.final()]);
  return new Uint8Array(Buffer.concat([Buffer.of(version), iv, body, cipher.getAuthTag()]));
}

/** Decrypts a version 1 blob with node:crypto and returns the frame. Throws when it does not authenticate. */
export function nodeOpen(blob, keyBytes) {
  const decipher = createDecipheriv('aes-256-gcm', keyBytes, blob.subarray(1, 13), { authTagLength: 16 });
  decipher.setAAD(blob.subarray(0, 1));
  decipher.setAuthTag(blob.subarray(blob.length - 16));
  return new Uint8Array(Buffer.concat([decipher.update(blob.subarray(13, blob.length - 16)), decipher.final()]));
}

/** The link's check digits, computed with node:crypto. */
export function nodeCheck(id, key) {
  return createHash('sha256').update(`${id}.${key}`, 'ascii').digest('hex').slice(0, 4);
}

/** A fresh key as bytes and as the 43-character text that goes in a link. */
export function newKey() {
  const bytes = new Uint8Array(randomBytes(32));
  return { bytes, text: b64url(bytes) };
}

/** Resolves once `condition()` is true; fails if that has not happened after ten seconds. */
export async function until(condition, what = 'the expected state') {
  const deadline = Date.now() + 10000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
}

export const DEFAULT_CONFIG = Object.freeze({
  max_bytes: 10485760,
  ttl: { min: 60, default: 86400, max: 604800 },
  reads: { default: 1, max: 100, unlimited: true },
  create_allowed: true,
  logs_client_ip: true,
  contact: null,
  version: '0.2.0',
  assets: 'ab'.repeat(32),
});

/**
 * An in-memory stand-in for the server's API with the same contract.
 *   server.fetch        a fetch function for createApi() or for globalThis.fetch
 *   server.listen()     the same behaviour behind a real loopback HTTP port
 *   server.requests     every request seen: {method, path, query, headers, body}
 *   server.store        id -> {blob, reads, ttl}   (reads 255 means unlimited)
 *   server.failNext(n)  makes the next n API calls fail with the given status and code
 * `expiresIn` turns the requested lifetime into the one the server grants and reports. The
 * real server reports the lifetime it stored, which a client must not assume is what it asked for.
 */
export function fakeServer(configOverrides = {}, { expiresIn = (ttl) => ttl } = {}) {
  const config = { ...DEFAULT_CONFIG, ...configOverrides };
  const store = new Map();
  const requests = [];
  let failure = null;

  const json = (status, value, headers = {}) => ({
    status,
    headers: { 'content-type': 'application/json', ...headers },
    body: Buffer.from(JSON.stringify(value)),
  });
  const error = (status, code, headers = {}) => json(status, { error: code }, headers);

  function idFrom(request) {
    if (request.headers['content-type'] !== 'application/json') return { reply: error(415, 'unsupported_media_type') };
    if (request.body.length > 256) return { reply: error(413, 'too_large') };
    try {
      const { id } = JSON.parse(request.body.toString('utf8'));
      return { id: typeof id === 'string' ? id : '' };
    } catch {
      return { reply: error(400, 'bad_request') };
    }
  }

  function route(request) {
    const { method, path } = request;
    if (path === '/api/v1/config') {
      return method === 'GET' ? json(200, config) : error(405, 'method_not_allowed');
    }
    if (!path.startsWith('/api/v1/secrets')) return error(404, 'not_found');
    if (method !== 'POST') return error(405, 'method_not_allowed');
    if (failure && failure.count > 0) {
      failure.count -= 1;
      const headers = failure.retryAfter === undefined ? {} : { 'retry-after': String(failure.retryAfter) };
      return error(failure.status, failure.code, headers);
    }

    if (path === '/api/v1/secrets') {
      // The checks come in the order of the real server (docs/PROTOCOL.md, section 8).
      if (request.headers['content-type'] !== 'application/octet-stream') return error(415, 'unsupported_media_type');
      if (request.body.length > config.max_bytes) return error(413, 'too_large');
      if (request.body.length < 29) return error(400, 'bad_request');
      const query = new URLSearchParams(request.query);
      const ttl = Number(query.get('ttl'));
      const readsText = query.get('reads') ?? '';
      const reads = readsText === 'unlimited' ? 255 : Number(readsText);
      const readsOk = readsText === 'unlimited' ? config.reads.unlimited : Number.isInteger(reads) && reads >= 1 && reads <= config.reads.max;
      if (!/^\d+$/.test(query.get('ttl') ?? '') || ttl < config.ttl.min || ttl > config.ttl.max || !readsOk) {
        return error(400, 'bad_request');
      }
      if (!config.create_allowed) return error(403, 'create_not_allowed');
      if (request.body[0] !== 1) return error(400, 'bad_request');
      const id = randomBytes(16).toString('hex');
      const granted = expiresIn(ttl);
      store.set(id, { blob: Buffer.from(request.body), reads, ttl: granted });
      return json(201, { id, expires_in: granted });
    }

    if (path === '/api/v1/secrets/reveal') {
      const { id, reply } = idFrom(request);
      if (reply) return reply;
      const item = store.get(id);
      if (!item) return error(404, 'not_found');
      let remaining = 'unlimited';
      // Like the real server: 0 once this view has destroyed the item.
      let left = item.ttl;
      if (item.reads !== 255) {
        item.reads -= 1;
        remaining = String(item.reads);
        if (item.reads === 0) {
          store.delete(id);
          left = 0;
        }
      }
      return {
        status: 200,
        headers: {
          'content-type': 'application/octet-stream',
          'x-reads-remaining': remaining,
          'x-expires-in': String(left),
        },
        body: item.blob,
      };
    }

    if (path === '/api/v1/secrets/delete') {
      const { id, reply } = idFrom(request);
      if (reply) return reply;
      store.delete(id);
      return { status: 204, headers: {}, body: null };
    }

    return error(404, 'not_found');
  }

  function handle(request) {
    requests.push(request);
    const reply = route(request);
    reply.headers['x-request-id'] = randomBytes(8).toString('hex');
    return reply;
  }

  async function fetch(url, init = {}) {
    const target = new URL(String(url), 'http://same-origin.test');
    const headers = Object.fromEntries(new Headers(init.headers ?? {}).entries());
    let body = Buffer.alloc(0);
    if (typeof init.body === 'string') body = Buffer.from(init.body, 'utf8');
    else if (init.body instanceof Uint8Array) body = Buffer.from(init.body);
    else if (init.body !== undefined && init.body !== null) throw new TypeError('test server: unsupported body type');
    const reply = handle({
      method: init.method ?? 'GET',
      path: target.pathname,
      query: target.search,
      headers,
      body,
      init,
      url: String(url),
    });
    return new Response(reply.body, { status: reply.status, headers: reply.headers });
  }

  async function listen() {
    const server = createServer(async (incoming, outgoing) => {
      const chunks = [];
      for await (const chunk of incoming) chunks.push(chunk);
      const target = new URL(incoming.url, 'http://loopback.test');
      const reply = handle({
        method: incoming.method,
        path: target.pathname,
        query: target.search,
        headers: incoming.headers,
        body: Buffer.concat(chunks),
        url: incoming.url,
      });
      // Like the real server: one request per connection.
      outgoing.writeHead(reply.status, { ...reply.headers, connection: 'close' });
      outgoing.end(reply.body ?? undefined);
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
      origin: `http://127.0.0.1:${server.address().port}`,
      close: () => new Promise((resolve) => server.close(resolve)),
    };
  }

  return {
    config,
    store,
    requests,
    fetch,
    listen,
    failNext(status, code, { count = 1, retryAfter } = {}) {
      failure = { status, code, count, retryAfter };
    },
  };
}
