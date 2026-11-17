// api.mjs against a fake fetch: the exact shape of every request, how answers are read, how
// failures are mapped, and that nothing is ever sent twice.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import * as apiModule from '../../web/assets/api.mjs';
import { ApiError, createApi, revealUsedNothing } from '../../web/assets/api.mjs';
import { DEFAULT_CONFIG } from './helpers.mjs';

const ID = '00112233445566778899aabbccddeeff';
const REQUEST_ID = '0123456789abcdef';
// The type a reveal is answered with. A body of zero bytes is no blob of version 1, so a
// fixture that answers with one needs it to be taken for a blob at all.
const BLOB_TYPE = { 'content-type': 'application/octet-stream' };

/**
 * A fetch that records its calls and answers with whatever `respond` returns (a Response, or
 * something to throw). It also notes how it was called, because the real fetch refuses to run
 * as a method of another object.
 */
function recorder(respond) {
  const calls = [];
  function fake(url, init) {
    calls.push({ url, init, calledBare: this === undefined });
    const answer = respond(url, init, calls.length);
    return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
  }
  return { fetch: fake, calls };
}

const jsonResponse = (status, value, headers = {}) =>
  new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json', 'x-request-id': REQUEST_ID, ...headers } });

const failsWith = (promise, expected) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof ApiError, `expected an ApiError, got ${error?.name}`);
    assert.equal(error.name, 'ApiError');
    assert.equal(error.message, error.code, 'the message carries only the code');
    for (const [field, value] of Object.entries(expected)) {
      assert.equal(error[field], value, field);
    }
    return true;
  });

test('the module exports createApi, ApiError and revealUsedNothing', () => {
  assert.deepEqual(Object.keys(apiModule).sort(), ['ApiError', 'createApi', 'revealUsedNothing']);
  assert.deepEqual(Object.keys(createApi('', () => {})).sort(), ['createSecret', 'deleteSecret', 'getConfig', 'revealSecret']);
});

test('revealUsedNothing() is true only for failures that certainly left the views alone', async () => {
  // Every code a failed reveal can carry, and whether the secret may have been handed out.
  // The server refuses with the first group before it looks a secret up.
  const usedNothing = ['not_found', 'rate_limited', 'busy', 'bad_request', 'forbidden', 'method_not_allowed', 'unsupported_media_type', 'length_required', 'too_large'];
  const mayHaveUsedAView = ['network', 'bad_response', 'timeout', 'unavailable', 'internal', 'storage_full', 'create_not_allowed'];
  for (const code of usedNothing) assert.equal(revealUsedNothing(new ApiError(code)), true, code);
  for (const code of mayHaveUsedAView) assert.equal(revealUsedNothing(new ApiError(code)), false, code);

  // Anything else is uncertain too: an unknown code, or something that is not an ApiError at all.
  const notFoundLookalike = new Error('not_found');
  notFoundLookalike.code = 'not_found';
  for (const other of [new ApiError('something_new'), new ApiError('constructor'), new ApiError(''), notFoundLookalike, { code: 'not_found' }, new TypeError('offline'), 'not_found', null, undefined]) {
    assert.equal(revealUsedNothing(other), false);
  }

  // As revealSecret() really reports them. A body that breaks off after status 200 is the
  // clearest case of a used view; an id refused before any request is the clearest unused one.
  const failure = (fetch, id = ID) => createApi('', fetch).revealSecret(id).catch((error) => error);
  const answers = [
    [() => jsonResponse(404, { error: 'not_found' }), true],
    [() => jsonResponse(429, { error: 'rate_limited' }, { 'retry-after': '5' }), true],
    [() => jsonResponse(503, { error: 'busy' }), true],
    [() => jsonResponse(503, { error: 'unavailable' }), false],
    [() => jsonResponse(408, { error: 'timeout' }), false],
    [() => jsonResponse(500, { error: 'internal' }), false],
    [() => new Response('<html>Bad Gateway</html>', { status: 502 }), false],
    [() => new Response('<html>Gateway Timeout</html>', { status: 504 }), false],
    [() => new Response('<html>Server Error</html>', { status: 500 }), false],
    [() => new Response('<html>Not Found</html>', { status: 404 }), false],
    [() => new Response(null, { status: 204 }), false],
    [() => new TypeError('fetch failed'), false],
    [() => new Response(new ReadableStream({ start: (controller) => controller.error(new Error('reset')) }), { status: 200 }), false],
  ];
  for (const [respond, expected] of answers) {
    const error = await failure(recorder(respond).fetch);
    assert.ok(error instanceof ApiError);
    assert.equal(revealUsedNothing(error), expected, `${error.code} ${error.status}`);
  }
  const unsent = recorder(() => jsonResponse(200, {}));
  assert.equal(revealUsedNothing(await failure(unsent.fetch, 'not-an-id')), true);
  assert.equal(unsent.calls.length, 0);
});

test('getConfig() sends one plain GET and returns the documented fields', async () => {
  const { fetch, calls } = recorder(() => jsonResponse(200, { ...DEFAULT_CONFIG, contact: 'ops@example.org', extra: 'ignored' }));
  const config = await createApi('', fetch).getConfig();
  assert.deepEqual(config, { ...DEFAULT_CONFIG, contact: 'ops@example.org' });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/config');
  assert.equal(calls[0].init.method ?? 'GET', 'GET');
  assert.equal(calls[0].init.body, undefined);
  assert.equal(calls[0].init.headers, undefined);
  assert.ok(calls[0].calledBare, 'fetch is called as a plain function');
});

test('every request refuses caches and redirects and sends no referrer', async () => {
  const { fetch, calls } = recorder((url) => {
    if (url.endsWith('/config')) return jsonResponse(200, DEFAULT_CONFIG);
    if (url.endsWith('/reveal')) return new Response(new Uint8Array(1053), { status: 200, headers: BLOB_TYPE });
    if (url.endsWith('/delete')) return new Response(null, { status: 204 });
    return jsonResponse(201, { id: ID, expires_in: 60 });
  });
  const api = createApi('', fetch);
  await api.getConfig();
  await api.createSecret(new Uint8Array(1053), { ttl: 60, reads: 1 });
  await api.revealSecret(ID);
  await api.deleteSecret(ID);
  assert.equal(calls.length, 4);
  for (const { init, calledBare } of calls) {
    assert.equal(init.cache, 'no-store');
    assert.equal(init.redirect, 'error');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.equal(init.credentials, undefined, 'the browser default: same-origin only');
    assert.equal(init.mode, undefined);
    assert.equal(init.signal, undefined);
    assert.ok(calledBare);
  }
});

test('the base URL is used for every call, without doubling slashes', async () => {
  for (const base of ['https://secrets.example', 'https://secrets.example/', 'http://127.0.0.1:8080']) {
    const { fetch, calls } = recorder((url) => (url.endsWith('/config') ? jsonResponse(200, DEFAULT_CONFIG) : new Response(null, { status: 204 })));
    const api = createApi(base, fetch);
    await api.getConfig();
    await api.deleteSecret(ID);
    const origin = base.replace(/\/$/, '');
    assert.deepEqual(calls.map((call) => call.url), [`${origin}/api/v1/config`, `${origin}/api/v1/secrets/delete`]);
  }
});

test('createSecret() posts the blob as application/octet-stream with ttl and reads in the query', async () => {
  const blob = Uint8Array.from({ length: 1053 }, (_, i) => i % 256);
  const { fetch, calls } = recorder(() => jsonResponse(201, { id: ID, expires_in: 3600 }));
  const result = await createApi('', fetch).createSecret(blob, { ttl: 3600, reads: 1 });
  assert.deepEqual(result, { id: ID, expiresIn: 3600 });
  assert.equal(calls.length, 1);
  const { url, init } = calls[0];
  assert.equal(url, '/api/v1/secrets?ttl=3600&reads=1');
  assert.equal(init.method, 'POST');
  assert.deepEqual(init.headers, { 'Content-Type': 'application/octet-stream' });
  assert.ok(init.body instanceof Uint8Array, 'a byte array, so the browser sends a Content-Length');
  assert.deepEqual(Buffer.from(init.body), Buffer.from(blob));
});

test('createSecret() spells out the reads it was given', async () => {
  for (const [reads, text] of [[1, '1'], [2, '2'], [100, '100'], [254, '254'], ['unlimited', 'unlimited']]) {
    const { fetch, calls } = recorder(() => jsonResponse(201, { id: ID, expires_in: 60 }));
    await createApi('', fetch).createSecret(new Uint8Array(1053), { ttl: 60, reads });
    assert.equal(calls[0].url, `/api/v1/secrets?ttl=60&reads=${text}`);
  }
});

test('createSecret() refuses bad arguments without sending anything', async () => {
  const blob = new Uint8Array(1053);
  const bad = [
    [blob, { ttl: 0, reads: 1 }],
    [blob, { ttl: -60, reads: 1 }],
    [blob, { ttl: 60.5, reads: 1 }],
    [blob, { ttl: '60', reads: 1 }],
    [blob, { ttl: NaN, reads: 1 }],
    [blob, { ttl: Infinity, reads: 1 }],
    [blob, { reads: 1 }],
    [blob, { ttl: 60, reads: 0 }],
    [blob, { ttl: 60, reads: 255 }],
    [blob, { ttl: 60, reads: 1.5 }],
    [blob, { ttl: 60, reads: '1' }],
    [blob, { ttl: 60, reads: 'forever' }],
    [blob, { ttl: 60, reads: 'unlimited&ttl=999999' }],
    [blob, { ttl: 60 }],
    [blob, undefined],
    [Array.from(blob), { ttl: 60, reads: 1 }],
    ['a string', { ttl: 60, reads: 1 }],
    [null, { ttl: 60, reads: 1 }],
    [blob.buffer, { ttl: 60, reads: 1 }],
  ];
  for (const [body, options] of bad) {
    const { fetch, calls } = recorder(() => jsonResponse(201, { id: ID, expires_in: 60 }));
    await failsWith(createApi('', fetch).createSecret(body, options), { code: 'bad_request', status: 0 });
    assert.equal(calls.length, 0);
  }
});

test('revealSecret() posts the id as JSON and never puts it in the address', async () => {
  const blob = Uint8Array.from({ length: 1053 }, (_, i) => (i * 7) % 256);
  const { fetch, calls } = recorder(() => new Response(blob, {
    status: 200,
    headers: { 'content-type': 'application/octet-stream', 'x-reads-remaining': '2', 'x-expires-in': '86399', 'x-request-id': REQUEST_ID },
  }));
  const result = await createApi('https://secrets.example', fetch).revealSecret(ID);
  assert.ok(result.blob instanceof Uint8Array);
  assert.deepEqual(Buffer.from(result.blob), Buffer.from(blob));
  assert.equal(result.remaining, 2);
  assert.equal(result.expiresIn, 86399);
  assert.equal(calls.length, 1);
  const { url, init } = calls[0];
  assert.equal(url, 'https://secrets.example/api/v1/secrets/reveal');
  assert.ok(!url.includes(ID));
  assert.equal(init.method, 'POST');
  assert.deepEqual(init.headers, { 'Content-Type': 'application/json' });
  assert.equal(init.body, `{"id":"${ID}"}`);
});

test('revealSecret() reads X-Reads-Remaining and X-Expires-In', async () => {
  const cases = [
    [{ 'x-reads-remaining': '0', 'x-expires-in': '10' }, 0, 10],
    [{ 'x-reads-remaining': '1', 'x-expires-in': '1' }, 1, 1],
    [{ 'x-reads-remaining': '253', 'x-expires-in': '604800' }, 253, 604800],
    [{ 'x-reads-remaining': 'unlimited', 'x-expires-in': '0' }, 'unlimited', 0],
    [{ 'X-Reads-Remaining': '7', 'X-Expires-In': '42' }, 7, 42],
    // A missing or unreadable header never costs the recipient the secret they just used a view on.
    [{}, null, null],
    [{ 'x-reads-remaining': '', 'x-expires-in': '' }, null, null],
    [{ 'x-reads-remaining': 'many', 'x-expires-in': 'soon' }, null, null],
    [{ 'x-reads-remaining': '-1', 'x-expires-in': '-5' }, null, null],
    [{ 'x-reads-remaining': '1.5', 'x-expires-in': '1e3' }, null, null],
    [{ 'x-reads-remaining': 'Unlimited', 'x-expires-in': ' 60s' }, null, null],
  ];
  for (const [headers, remaining, expiresIn] of cases) {
    const { fetch } = recorder(() => new Response(new Uint8Array(1053), { status: 200, headers: { ...BLOB_TYPE, ...headers } }));
    const result = await createApi('', fetch).revealSecret(ID);
    assert.equal(result.remaining, remaining, JSON.stringify(headers));
    assert.equal(result.expiresIn, expiresIn, JSON.stringify(headers));
    assert.equal(result.blob.length, 1053);
  }
});

test('revealSecret() takes a 200 for the blob unless it can never be one', async () => {
  const bytes = (length, first) => {
    const body = new Uint8Array(length).fill(0xa5);
    if (length > 0) body[0] = first;
    return body;
  };
  const answer = (body, type) => () => new Response(body, { status: 200, headers: { ...(type === null ? {} : { 'content-type': type }), 'x-reads-remaining': '0', 'x-request-id': REQUEST_ID } });

  // Somebody else's answer: the sign-in page of a proxy, a gateway that says 200 to everything,
  // an empty body, a body that is shorter than the smallest blob.
  const refused = [
    ['an HTML page', answer('<html><body>Please sign in</body></html>', 'text/html; charset=utf-8')],
    ['a JSON body', answer('{"error":"not_found"}', 'application/json')],
    ['a JSON body of the size of a blob', answer(JSON.stringify({ error: 'not_found', padding: 'x'.repeat(1053) }), 'application/json')],
    ['an empty body', answer(new Uint8Array(0), 'application/octet-stream')],
    ['an empty body without a type', answer(null, null)],
    ['28 bytes that start like a blob', answer(bytes(28, 0x01), 'application/octet-stream')],
    ['28 bytes that start like a blob, without a type', answer(bytes(28, 0x01), null)],
    ['one byte', answer(bytes(1, 0x01), 'application/octet-stream')],
    ['another first byte without a type', answer(bytes(1053, 0x02), null)],
    ['another first byte as text/plain', answer(bytes(1053, 0x02), 'text/plain')],
    ['another first byte as binary/octet-stream', answer(bytes(1053, 0x00), 'binary/octet-stream')],
    ['another first byte, the type only as a prefix', answer(bytes(1053, 0x02), 'application/octet-streamx')],
    ['another first byte, the type only as a parameter', answer(bytes(1053, 0x02), 'text/html; application/octet-stream')],
    ['another first byte, the type beside another one', answer(bytes(1053, 0x02), 'text/html, application/octet-stream')],
  ];
  for (const [what, respond] of refused) {
    const { fetch, calls } = recorder(respond);
    const error = await createApi('', fetch).revealSecret(ID).catch((failure) => failure);
    assert.ok(error instanceof ApiError, what);
    assert.deepEqual([error.code, error.status, error.requestId, error.retryAfter], ['bad_response', 200, REQUEST_ID, null], what);
    assert.equal(revealUsedNothing(error), false, `${what}: nothing says what became of the request`);
    assert.equal(calls.length, 1, `${what}: not asked again`);
  }

  // Everything else is handed on, and open() decides. A body that starts with the version
  // byte is a blob whatever its type is or is not: a proxy that drops or rewrites the header
  // must not cost the recipient a view that is already used.
  const taken = [
    ['the smallest blob', bytes(29, 0x01), 'application/octet-stream'],
    ['a blob without a type', bytes(1053, 0x01), null],
    ['a blob as text/plain', bytes(1053, 0x01), 'text/plain; charset=utf-8'],
    ['a blob as binary/octet-stream', bytes(1053, 0x01), 'binary/octet-stream'],
    ['a blob as text/html', bytes(1053, 0x01), 'text/html'],
    // A blob of another version, sent as the API sends a blob: open() reports bad_version.
    ['version 2', bytes(1053, 0x02), 'application/octet-stream'],
    ['version 0, the type in another case and with a parameter', bytes(29, 0x00), 'Application/Octet-Stream; charset=binary'],
    ['version 255, the type with spaces around it', bytes(29, 0xff), ' application/octet-stream ;x=y'],
  ];
  for (const [what, body, type] of taken) {
    const { fetch } = recorder(answer(body, type));
    const result = await createApi('', fetch).revealSecret(ID);
    assert.deepEqual(Buffer.from(result.blob), Buffer.from(body), what);
    assert.equal(result.remaining, 0, what);
  }
});

test('deleteSecret() posts the id as JSON and resolves on 204', async () => {
  const { fetch, calls } = recorder(() => new Response(null, { status: 204, headers: { 'x-request-id': REQUEST_ID } }));
  assert.equal(await createApi('', fetch).deleteSecret(ID), undefined);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/secrets/delete');
  assert.equal(calls[0].init.method, 'POST');
  assert.deepEqual(calls[0].init.headers, { 'Content-Type': 'application/json' });
  assert.equal(calls[0].init.body, `{"id":"${ID}"}`);
});

test('deleteSecret() fails when the server could not confirm', async () => {
  const { fetch, calls } = recorder(() => jsonResponse(503, { error: 'unavailable' }, { 'retry-after': '5' }));
  await failsWith(createApi('', fetch).deleteSecret(ID), { code: 'unavailable', status: 503, retryAfter: 5, requestId: REQUEST_ID });
  assert.equal(calls.length, 1, 'not retried');
});

test('a malformed id is refused without sending anything', async () => {
  const bad = ['', ID.slice(1), `${ID}0`, ID.toUpperCase(), `g${ID.slice(1)}`, ` ${ID}`, `${ID}\n`, null, undefined, 42, { id: ID }];
  for (const id of bad) {
    for (const method of ['revealSecret', 'deleteSecret']) {
      const { fetch, calls } = recorder(() => new Response(null, { status: 204 }));
      await failsWith(createApi('', fetch)[method](id), { code: 'bad_request', status: 0 });
      assert.equal(calls.length, 0);
    }
  }
});

test('every server error code is carried through, with status, Retry-After and request id', async () => {
  const cases = [
    [400, 'bad_request'],
    [403, 'forbidden'],
    [403, 'create_not_allowed'],
    [404, 'not_found'],
    [405, 'method_not_allowed'],
    [408, 'timeout'],
    [411, 'length_required'],
    [413, 'too_large'],
    [415, 'unsupported_media_type'],
    [429, 'rate_limited'],
    [503, 'busy'],
    [503, 'unavailable'],
    [507, 'storage_full'],
    [500, 'internal'],
  ];
  const blob = new Uint8Array(1053);
  const calls = {
    getConfig: (api) => api.getConfig(),
    createSecret: (api) => api.createSecret(blob, { ttl: 60, reads: 1 }),
    revealSecret: (api) => api.revealSecret(ID),
    deleteSecret: (api) => api.deleteSecret(ID),
  };
  for (const [status, code] of cases) {
    for (const [name, call] of Object.entries(calls)) {
      const { fetch, calls: seen } = recorder(() => jsonResponse(status, { error: code }, { 'retry-after': '30' }));
      await failsWith(call(createApi('', fetch)), { code, status, retryAfter: 30, requestId: REQUEST_ID });
      assert.equal(seen.length, 1, `${name} is not retried after ${code}`);
    }
  }
});

test('Retry-After is a whole number of seconds or nothing', async () => {
  const cases = [['0', 0], ['1', 1], ['120', 120], ['3600', 3600], [null, null], ['', null], ['soon', null], ['-1', null], ['1.5', null], ['Wed, 21 Oct 2026 07:28:00 GMT', null], ['12 seconds', null]];
  for (const [header, expected] of cases) {
    const headers = header === null ? {} : { 'retry-after': header };
    const { fetch } = recorder(() => jsonResponse(429, { error: 'rate_limited' }, headers));
    await failsWith(createApi('', fetch).revealSecret(ID), { code: 'rate_limited', status: 429, retryAfter: expected });
  }
});

test('an error that did not come from the application is mapped by its status, or reported as unexpected', async () => {
  const page = (status, headers = {}) => new Response('<html><body>Bad Gateway</body></html>', { status, headers: { 'content-type': 'text/html', ...headers } });
  const cases = [
    [() => page(502), 'unavailable', 502],
    [() => page(503, { 'retry-after': '7' }), 'unavailable', 503],
    [() => page(504), 'timeout', 504],
    [() => page(413), 'too_large', 413],
    [() => page(429), 'rate_limited', 429],
    [() => page(500), 'bad_response', 500],
    [() => page(404), 'bad_response', 404],
    [() => page(400), 'bad_response', 400],
    [() => page(401), 'bad_response', 401],
    [() => jsonResponse(500, { error: 'something_new' }), 'bad_response', 500],
    [() => jsonResponse(500, { error: 42 }), 'bad_response', 500],
    [() => jsonResponse(500, { message: 'no error field' }), 'bad_response', 500],
    [() => jsonResponse(404, ['not_found']), 'bad_response', 404],
    [() => jsonResponse(404, 'not_found'), 'bad_response', 404],
    [() => jsonResponse(400, { error: 'constructor' }), 'bad_response', 400],
    [() => new Response(null, { status: 500 }), 'bad_response', 500],
  ];
  for (const [respond, code, status] of cases) {
    const { fetch, calls } = recorder(respond);
    await failsWith(createApi('', fetch).revealSecret(ID), { code, status });
    assert.equal(calls.length, 1);
  }
  const { fetch } = recorder(() => page(503, { 'retry-after': '7' }));
  await failsWith(createApi('', fetch).deleteSecret(ID), { code: 'unavailable', retryAfter: 7 });
});

test('a success status the API does not promise is an error', async () => {
  const blob = new Uint8Array(1053);
  const cases = [
    [(api) => api.getConfig(), () => jsonResponse(201, DEFAULT_CONFIG)],
    [(api) => api.getConfig(), () => new Response(null, { status: 204 })],
    [(api) => api.createSecret(blob, { ttl: 60, reads: 1 }), () => jsonResponse(200, { id: ID, expires_in: 60 })],
    [(api) => api.createSecret(blob, { ttl: 60, reads: 1 }), () => new Response(null, { status: 204 })],
    [(api) => api.revealSecret(ID), () => new Response(null, { status: 204 })],
    [(api) => api.revealSecret(ID), () => new Response(blob, { status: 206 })],
    [(api) => api.deleteSecret(ID), () => jsonResponse(200, {})],
    [(api) => api.deleteSecret(ID), () => jsonResponse(202, {})],
  ];
  for (const [call, respond] of cases) {
    const { fetch, calls } = recorder(respond);
    await failsWith(call(createApi('', fetch)), { code: 'bad_response' });
    assert.equal(calls.length, 1);
  }
});

test('a success whose body is not what the API promises is an error', async () => {
  const blob = new Uint8Array(1053);
  const createBodies = [
    {},
    { id: ID },
    { expires_in: 60 },
    { id: ID.toUpperCase(), expires_in: 60 },
    { id: ID.slice(2), expires_in: 60 },
    { id: 42, expires_in: 60 },
    { id: ID, expires_in: '60' },
    { id: ID, expires_in: -1 },
    { id: ID, expires_in: 1.5 },
    { id: ID, expires_in: null },
    [ID, 60],
    'ok',
    null,
  ];
  for (const body of createBodies) {
    const { fetch } = recorder(() => jsonResponse(201, body));
    await failsWith(createApi('', fetch).createSecret(blob, { ttl: 60, reads: 1 }), { code: 'bad_response', status: 201, requestId: REQUEST_ID });
  }
  const notJson = recorder(() => new Response('<html>welcome to the hotel wifi</html>', { status: 201 }));
  await failsWith(createApi('', notJson.fetch).createSecret(blob, { ttl: 60, reads: 1 }), { code: 'bad_response' });

  const configBodies = [
    {},
    { ...DEFAULT_CONFIG, max_bytes: '10485760' },
    { ...DEFAULT_CONFIG, max_bytes: 0 },
    { ...DEFAULT_CONFIG, ttl: null },
    { ...DEFAULT_CONFIG, ttl: { min: 60, max: 600 } },
    { ...DEFAULT_CONFIG, ttl: { min: 60, default: 0, max: 600 } },
    { ...DEFAULT_CONFIG, reads: { default: 1, max: 100 } },
    { ...DEFAULT_CONFIG, reads: { default: 1, max: 100, unlimited: 'yes' } },
    { ...DEFAULT_CONFIG, create_allowed: 'true' },
    { ...DEFAULT_CONFIG, logs_client_ip: 1 },
    { ...DEFAULT_CONFIG, contact: 42 },
    { ...DEFAULT_CONFIG, contact: { email: 'ops@example.org' } },
    [],
    'config',
    null,
  ];
  for (const body of configBodies) {
    const { fetch } = recorder(() => jsonResponse(200, body));
    await failsWith(createApi('', fetch).getConfig(), { code: 'bad_response', status: 200 });
  }
});

test('getConfig() treats a missing contact, version or assets value as absent', async () => {
  const { contact, version, assets, ...required } = DEFAULT_CONFIG;
  assert.equal(contact, null);
  const { fetch } = recorder(() => jsonResponse(200, required));
  assert.deepEqual(await createApi('', fetch).getConfig(), { ...required, contact: null, version: null, assets: null });
  assert.equal(typeof version, 'string');
  assert.equal(typeof assets, 'string');
});

test('a failed fetch becomes the code "network" and is not retried', async () => {
  const blob = new Uint8Array(1053);
  const calls = [
    (api) => api.getConfig(),
    (api) => api.createSecret(blob, { ttl: 60, reads: 1 }),
    (api) => api.revealSecret(ID),
    (api) => api.deleteSecret(ID),
  ];
  for (const call of calls) {
    const rejecting = recorder(() => new TypeError('fetch failed'));
    await failsWith(call(createApi('', rejecting.fetch)), { code: 'network', status: 0, retryAfter: null, requestId: null });
    assert.equal(rejecting.calls.length, 1, 'one attempt only');

    let attempts = 0;
    const throwing = () => {
      attempts += 1;
      throw new Error('boom: this text must not leak');
    };
    await failsWith(call(createApi('', throwing)), { code: 'network' });
    assert.equal(attempts, 1, 'one attempt only');
  }
});

test('a reveal whose body breaks off is a network failure, not a retry', async () => {
  const broken = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(100));
      controller.error(new Error('connection reset'));
    },
  });
  const { fetch, calls } = recorder(() => new Response(broken, { status: 200, headers: { 'x-reads-remaining': '0', 'x-request-id': REQUEST_ID } }));
  await failsWith(createApi('', fetch).revealSecret(ID), { code: 'network', status: 200, requestId: REQUEST_ID });
  assert.equal(calls.length, 1);
});

test('the request id is kept only when it looks like one', async () => {
  const cases = [[REQUEST_ID, REQUEST_ID], ['req-ABC_123', 'req-ABC_123'], ['', null], ['<script>', null], ['a b', null], ['x'.repeat(65), null]];
  for (const [header, expected] of cases) {
    const { fetch } = recorder(() => new Response(JSON.stringify({ error: 'internal' }), { status: 500, headers: { 'x-request-id': header } }));
    await failsWith(createApi('', fetch).getConfig(), { code: 'internal', requestId: expected });
  }
  const none = recorder(() => new Response(JSON.stringify({ error: 'internal' }), { status: 500 }));
  await failsWith(createApi('', none.fetch).getConfig(), { code: 'internal', requestId: null });
});

test('createApi() uses the global fetch when none is given', async () => {
  const original = globalThis.fetch;
  const { fetch, calls } = recorder(() => jsonResponse(200, DEFAULT_CONFIG));
  globalThis.fetch = fetch;
  try {
    await createApi().getConfig();
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/config');
});
