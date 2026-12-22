// The reference client, examples/st.mjs: its exported functions against a fake fetch, and its
// command line as a real child process against a loopback stand-in for the server.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, open as openFile, readFile, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, dirname, join, sep } from 'node:path';
import { Readable } from 'node:stream';
import { after, before, test } from 'node:test';

import * as clientModule from '../../examples/st.mjs';
import { ClientError, destroy, main, printable, receive, send } from '../../examples/st.mjs';
import { ApiError } from '../../web/assets/api.mjs';
import { makeLink, parseLink } from '../../web/assets/crypto.mjs';
import { ROOT, buildFrame, fakeServer, hex, newKey, nodeSeal, utf8 } from './helpers.mjs';

const ORIGIN = 'https://secrets.example';
const LINK = /^https?:\/\/[^/]+\/s#1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{4}$/;
const posts = (server) => server.requests.filter((request) => request.method === 'POST').map((request) => request.path + request.query);

// Some environments switch the checking of certificates off for every Node process (CI images,
// old shell profiles), and the client then asks no https address for anything. The tests of
// this file make no TLS connection: the https origin above is only ever asked through a
// stand-in fetch. So that setting is taken out for the whole file, and with it for the
// commands that st() starts, and the tests about it set it themselves.
const tlsSetting = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
before(() => {
  delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
});
after(() => {
  if (tlsSetting !== undefined) process.env.NODE_TLS_REJECT_UNAUTHORIZED = tlsSetting;
});

const failsWith = (promise, type, code) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof type, `expected ${type.name}, got ${error?.name}: ${error?.message}`);
    assert.equal(error.code, code);
    return true;
  });

// ---------------------------------------------------------------------------------------------
// send(), receive(), destroy()
// ---------------------------------------------------------------------------------------------

test('send() then receive() round trips a text, once', async () => {
  const server = fakeServer();
  const { link, expiresIn } = await send(ORIGIN, { kind: 'text', text: 'the launch code' }, { fetch: server.fetch });
  assert.match(link, LINK);
  assert.ok(link.startsWith(`${ORIGIN}/s#1.`));
  assert.equal(expiresIn, 86400);
  assert.deepEqual(posts(server), ['/api/v1/secrets?ttl=86400&reads=1'], 'the instance defaults are used');
  assert.ok(server.requests.every((request) => request.url.startsWith(`${ORIGIN}/api/v1/`)), 'every request goes to the given origin');

  const first = await receive(link, { fetch: server.fetch });
  assert.deepEqual(first.item, { kind: 'text', text: 'the launch code' });
  assert.equal(first.remaining, 0);
  assert.equal(first.expiresIn, 0, 'the last view leaves no lifetime');

  await failsWith(receive(link, { fetch: server.fetch }), ApiError, 'not_found');

  const { key } = await parseLink(link);
  for (const request of server.requests) {
    const everything = `${request.url} ${JSON.stringify(request.headers)} ${request.body.toString('latin1')}`;
    assert.ok(!everything.includes(key), 'the key is in no request');
    assert.ok(!everything.includes('launch code'), 'the text is in no request');
  }
});

test('send() passes the chosen lifetime and views, and files keep their name and bytes', async () => {
  const server = fakeServer();
  const data = Uint8Array.from({ length: 4000 }, (_, i) => (i * 3) % 256);
  const { link } = await send(`${ORIGIN}/`, { kind: 'file', name: 'keys.tar.gz', data }, { ttl: 600, reads: 3, fetch: server.fetch });
  assert.deepEqual(posts(server), ['/api/v1/secrets?ttl=600&reads=3']);

  const { item, remaining } = await receive(link, { fetch: server.fetch });
  assert.equal(item.kind, 'file');
  assert.equal(item.name, 'keys.tar.gz');
  assert.equal(hex(item.data), hex(data));
  assert.equal(remaining, 2);

  const unlimited = await send(ORIGIN, { kind: 'text', text: 'again and again' }, { reads: 'unlimited', fetch: server.fetch });
  assert.equal(posts(server)[2], '/api/v1/secrets?ttl=86400&reads=unlimited');
  assert.equal((await receive(unlimited.link, { fetch: server.fetch })).remaining, 'unlimited');
  assert.equal((await receive(unlimited.link, { fetch: server.fetch })).remaining, 'unlimited');
});

test('send() refuses what the instance would refuse, before anything is uploaded', async () => {
  const text = { kind: 'text', text: 'x' };
  const cases = [
    [{ create_allowed: false }, text, {}, 'create_not_allowed'],
    [{}, text, { ttl: 59 }, 'bad_ttl'],
    [{}, text, { ttl: 604801 }, 'bad_ttl'],
    [{}, text, { ttl: 3600.5 }, 'bad_ttl'],
    [{}, text, { ttl: '3600' }, 'bad_ttl'],
    [{}, text, { reads: 0 }, 'bad_reads'],
    [{}, text, { reads: 101 }, 'bad_reads'],
    [{}, text, { reads: 2.5 }, 'bad_reads'],
    [{}, text, { reads: 'lots' }, 'bad_reads'],
    [{ reads: { default: 1, max: 100, unlimited: false } }, text, { reads: 'unlimited' }, 'bad_reads'],
    [{}, { kind: 'text', text: '' }, {}, 'empty'],
    [{}, { kind: 'file', name: 'empty.bin', data: new Uint8Array(0) }, {}, 'empty'],
    [{}, { kind: 'text' }, {}, 'bad_item'],
    [{}, null, {}, 'bad_item'],
    [{ max_bytes: 29 + 1024 }, { kind: 'text', text: 'a'.repeat(1019) }, {}, 'too_large'],
    [{ max_bytes: 29 + 1024 }, { kind: 'file', name: 'a.bin', data: new Uint8Array(1014) }, {}, 'too_large'],
  ];
  for (const [config, item, options, code] of cases) {
    const server = fakeServer(config);
    await failsWith(send(ORIGIN, item, { ...options, fetch: server.fetch }), ClientError, code);
    assert.deepEqual(posts(server), [], code);
    assert.equal(server.store.size, 0);
  }
  // Exactly at the limit is fine.
  const server = fakeServer({ max_bytes: 29 + 1024 });
  await send(ORIGIN, { kind: 'text', text: 'a'.repeat(1018) }, { fetch: server.fetch });
  await send(ORIGIN, { kind: 'file', name: 'a.bin', data: new Uint8Array(1013) }, { fetch: server.fetch });
  assert.equal(server.store.size, 2);
});

test('the largest secret the default limit allows goes through, byte for byte', async () => {
  const server = fakeServer();
  const name = 'backup.tar';
  const limit = 10484730; // maxPlaintextBytes(10485760)
  const data = new Uint8Array(limit - name.length);
  for (let i = 0; i < data.length; i += 4099) data[i] = i % 251;
  data[data.length - 1] = 0xa5;

  const { link } = await send(ORIGIN, { kind: 'file', name, data }, { fetch: server.fetch });
  const upload = server.requests.at(-1);
  assert.equal(upload.body.length, 29 + 10239 * 1024, 'the frame fills the last whole block under the limit');
  assert.ok(upload.body.length <= server.config.max_bytes);

  const { item } = await receive(link, { fetch: server.fetch });
  assert.equal(item.name, name);
  assert.equal(item.data.length, data.length);
  assert.ok(Buffer.from(item.data).equals(Buffer.from(data)));

  // One byte more is refused here, before the server has to refuse it.
  await failsWith(send(ORIGIN, { kind: 'file', name, data: new Uint8Array(data.length + 1) }, { fetch: server.fetch }), ClientError, 'too_large');
  await failsWith(send(ORIGIN, { kind: 'text', text: 'a'.repeat(limit + 1) }, { fetch: server.fetch }), ClientError, 'too_large');
  assert.equal(posts(server).filter((post) => post.startsWith('/api/v1/secrets?')).length, 1, 'only the one that fits was uploaded');
});

test('send() refuses an origin that is not a plain web origin, without any request', async () => {
  const server = fakeServer();
  for (const origin of ['', 'secrets.example', 'ftp://secrets.example', 'file:///etc/passwd', 'https://secrets.example/app', 'https://secrets.example/?x=1', 'https://secrets.example/#frag', 'https://user:pw@secrets.example', 'not a url', null, undefined]) {
    await failsWith(send(origin, { kind: 'text', text: 'x' }, { fetch: server.fetch }), ClientError, 'bad_origin');
  }
  assert.equal(server.requests.length, 0);
});

test('receive() and destroy() refuse a damaged link without any request', async () => {
  const server = fakeServer();
  const { link } = await send(ORIGIN, { kind: 'text', text: 'intact' }, { fetch: server.fetch });
  const sent = server.requests.length;
  const damaged = [
    link.slice(0, -1),
    link.slice(0, -4) + (link.endsWith('0000') ? '1111' : '0000'),
    link.replace('#1.', '#'),
    link.replace('#1.', '#2.'),
    link.split('#')[0],
    link.replace('https://', 'ftp://'),
    link.replace('https://', ''),
    '',
    'not a link',
    null,
    undefined,
  ];
  for (const candidate of damaged) {
    const failure = await receive(candidate, { fetch: server.fetch }).catch((error) => error);
    assert.ok(failure instanceof ClientError);
    assert.equal(failure.code, 'bad_link');
    assert.ok(typeof candidate !== 'string' || candidate.length < 20 || !failure.message.includes(candidate.slice(-20)), 'the message does not repeat the link');
    await failsWith(destroy(candidate, { fetch: server.fetch }), ClientError, 'bad_link');
  }
  assert.equal(server.requests.length, sent);
  assert.equal(server.store.size, 1, 'the secret is untouched');
  // Text after the check digits is tolerated, as in the browser.
  assert.equal((await receive(`${link}.`, { fetch: server.fetch })).item.text, 'intact');
});

// What the client says when the environment has switched the checking of certificates off.
const CHECKING_IS_OFF =
  'NODE_TLS_REJECT_UNAUTHORIZED=0 is set, which switches the checking of certificates off: unset it ' +
  '(a private CA is named with NODE_EXTRA_CA_CERTS); nothing was requested';

/** Sets NODE_TLS_REJECT_UNAUTHORIZED for the rest of the test `t`, or unsets it with `undefined`. */
function withTlsSetting(t, value) {
  const before = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  t.after(() => {
    if (before === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = before;
  });
  if (value === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = value;
}

test('no https address is asked for anything while the checking of certificates is switched off', async (t) => {
  const server = fakeServer();
  let asked = 0;
  const fetch = (url, init) => {
    asked += 1;
    return server.fetch(url, init);
  };
  const item = { kind: 'text', text: 'not over a connection that nobody vouches for' };
  withTlsSetting(t, undefined);
  const { link } = await send(ORIGIN, item, { reads: 7, fetch });
  const plain = await send('http://secrets.example', item, { reads: 5, fetch });
  const { id, key } = await parseLink(link);
  const sent = asked;

  // With the variable at 0 Node accepts any certificate. Nothing is sent to an https address
  // then: not for the limits of the instance, not for the secret, not to destroy it.
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  for (const attempt of [() => send(ORIGIN, item, { fetch }), () => send(`${ORIGIN}/`, item, { fetch }), () => receive(link, { fetch }), () => destroy(link, { fetch })]) {
    const failure = await attempt().catch((error) => error);
    assert.ok(failure instanceof ClientError, `expected a ClientError, got ${failure?.name}`);
    assert.equal(failure.code, 'tls_unchecked');
    assert.equal(failure.message, CHECKING_IS_OFF);
    assert.ok(!failure.message.includes(key) && !failure.message.includes(id) && !failure.message.includes('secrets.example'), 'the message repeats nothing of the address');
  }
  assert.equal(asked, sent, 'nothing was requested');
  assert.equal(server.store.size, 2);
  assert.equal(server.store.get(id).reads, 7, 'no view was used');

  // What is wrong with the input is still said first: these never get as far as a request.
  await failsWith(send('https://secrets.example/app', item, { fetch }), ClientError, 'bad_origin');
  await failsWith(receive(link.slice(0, -1), { fetch }), ClientError, 'bad_link');
  await failsWith(destroy(link.slice(0, -1), { fetch }), ClientError, 'bad_link');
  assert.equal(asked, sent);

  // An http address has no certificate to check, and is not affected.
  assert.match((await send('http://secrets.example', item, { fetch })).link, /^http:\/\/secrets\.example\/s#1\./);
  assert.equal((await receive(plain.link, { fetch })).item.text, item.text);
  assert.equal(await destroy(plain.link, { fetch }), undefined);

  // Only the value 0 switches the checking off, so only that value is refused. Node compares
  // the whole value: with a blank beside the 0 it checks certificates as ever.
  for (const value of ['1', '', '00', 'false', 'off', ' 0', '0 ']) {
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = value;
    assert.equal((await receive(link, { fetch })).item.text, item.text, JSON.stringify(value));
  }
  delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  assert.equal(await destroy(link, { fetch }), undefined);
});

test('destroy() removes the secret, and reports when the server cannot confirm', async () => {
  const server = fakeServer();
  const { link } = await send(ORIGIN, { kind: 'text', text: 'take it back' }, { reads: 5, fetch: server.fetch });
  assert.equal(server.store.size, 1);

  server.failNext(503, 'unavailable', { retryAfter: 4 });
  const failure = await destroy(link, { fetch: server.fetch }).catch((error) => error);
  assert.ok(failure instanceof ApiError);
  assert.equal(failure.code, 'unavailable');
  assert.equal(failure.retryAfter, 4);
  assert.equal(server.store.size, 1);

  assert.equal(await destroy(link, { fetch: server.fetch }), undefined);
  assert.equal(server.store.size, 0);
  assert.equal(await destroy(link, { fetch: server.fetch }), undefined, 'destroying twice is fine');
  await failsWith(receive(link, { fetch: server.fetch }), ApiError, 'not_found');
});

test('receive() reports a key that does not match', async () => {
  const server = fakeServer();
  const first = await send(ORIGIN, { kind: 'text', text: 'one' }, { fetch: server.fetch });
  const second = await send(ORIGIN, { kind: 'text', text: 'two' }, { fetch: server.fetch });
  const a = await parseLink(first.link);
  const b = await parseLink(second.link);
  // The first secret's id with the second secret's key, and check digits that fit the pair.
  const mixed = await makeLink(ORIGIN, a.id, b.key);
  const failure = await receive(mixed, { fetch: server.fetch }).catch((error) => error);
  assert.equal(failure.name, 'CryptoError');
  assert.equal(failure.code, 'corrupt');
});

test('the client exports exactly its documented interface', () => {
  assert.deepEqual(Object.keys(clientModule).sort(), ['ClientError', 'destroy', 'main', 'printable', 'receive', 'send']);
});

test('printable() shows control characters as escapes and leaves everything else alone', () => {
  const esc = '\u{1b}';
  const bel = '\u{07}';
  // What a hostile sender would try: wipe the line, set the window title, replace the clipboard.
  const hostile = `password: hunter2\r${esc}[2K${esc}]0;pwned${bel}${esc}]52;c;ZXZpbA==${bel}fake\n`;
  assert.deepEqual(printable(hostile), {
    text: 'password: hunter2\\x0d\\x1b[2K\\x1b]0;pwned\\x07\\x1b]52;c;ZXZpbA==\\x07fake\n',
    replaced: 6,
  });

  // Every C0 control except tab and line feed, DEL, and every C1 control.
  for (let code = 0; code <= 0x9f; code += 1) {
    const char = String.fromCharCode(code);
    const isControl = (code < 0x20 && code !== 0x09 && code !== 0x0a) || (code >= 0x7f && code <= 0x9f);
    const expected = isControl ? `a\\x${code.toString(16).padStart(2, '0')}b` : `a${char}b`;
    assert.deepEqual(printable(`a${char}b`), { text: expected, replaced: isControl ? 1 : 0 }, `U+${code.toString(16)}`);
  }
  // The result never holds a control character that a terminal would act on.
  const everything = Array.from({ length: 0x100 }, (_, code) => String.fromCharCode(code)).join('');
  assert.doesNotMatch(printable(everything).text, /[\0-\x08\x0b-\x1f\x7f-\x9f]/);
  assert.equal(printable(everything).replaced, 32 - 2 + 1 + 32);

  // A carriage return directly before a line feed is a line ending and stays. Any other
  // carriage return would let the text overwrite the line it is on.
  assert.deepEqual(printable('one\r\ntwo\r\n'), { text: 'one\r\ntwo\r\n', replaced: 0 });
  assert.deepEqual(printable('one\rtwo'), { text: 'one\\x0dtwo', replaced: 1 });
  assert.deepEqual(printable('one\r'), { text: 'one\\x0d', replaced: 1 });
  assert.deepEqual(printable('one\r\r\n'), { text: 'one\\x0d\r\n', replaced: 1 });
  assert.deepEqual(printable('one\n\rtwo'), { text: 'one\n\\x0dtwo', replaced: 1 });

  // Ordinary text, in any script, is untouched.
  for (const text of ['', 'hunter2', 'tab\tand\nnewline\n', 'p\u{E4}ssw\u{F6}rd \u{2713} \u{79D8}\u{5BC6} \u{1F510}', '\u{A0}\u{AD}\u{2028}\u{FEFF}', 'a literal \\x1b stays as typed']) {
    assert.deepEqual(printable(text), { text, replaced: 0 });
  }
});

// ---------------------------------------------------------------------------------------------
// The command line
// ---------------------------------------------------------------------------------------------

const ST = join(ROOT, 'examples', 'st.mjs');
let server;
let listener;
let scratch;

before(async () => {
  server = fakeServer();
  listener = await server.listen();
  scratch = await mkdtemp(join(tmpdir(), 'st-test-'));
});

after(async () => {
  await listener.close();
  await rm(scratch, { recursive: true, force: true });
});

/**
 * Runs the client and resolves to {code, stdout, stderr}, whatever the exit code. `env` is put
 * on top of this process's environment for it.
 */
function st(args, { cwd = scratch, input, env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, [ST, ...args], { cwd, env: { ...process.env, ...env }, encoding: 'utf8', timeout: 30000 }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') reject(error);
      else resolve({ code: error ? error.code : 0, stdout, stderr });
    });
    // A child that has read what it needs may close its input before all of it is written.
    child.stdin.on('error', () => {});
    child.stdin.end(input ?? '');
  });
}

/**
 * Runs the command line inside this process, with streams of its own, and resolves to
 * {code, stdout, stderr}. `tty` says whether its output streams claim to be a terminal, and
 * `stdin` replaces the input stream that is otherwise made from `input`.
 */
async function stHere(args, { tty = false, input = '', stdin, fetch } = {}) {
  const sink = () => {
    const chunks = [];
    return { isTTY: tty, write: (chunk) => chunks.push(String(chunk)) > 0, text: () => chunks.join('') };
  };
  const stdout = sink();
  const stderr = sink();
  const code = await main(args, { stdin: stdin ?? Readable.from(input === '' ? [] : [Buffer.from(input)]), stdout, stderr, fetch });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

async function freshDirectory(name) {
  const path = join(scratch, name);
  await rm(path, { recursive: true, force: true });
  await mkdir(path);
  return path;
}

// The name the client gives a file that it saves: of its own making, with twelve random digits.
const RECEIVED = /^st-received-[0-9a-f]{12}\.bin$/;

/**
 * A working directory and a temporary directory for the client, both empty and both this
 * test's own. `cwd` lies two levels below `outer`, so that a file written through "../.." would
 * still land where it is seen. `env` makes `tmp` the temporary directory of a child process.
 */
async function rooms(name) {
  const outer = await realpath(await freshDirectory(name));
  const cwd = join(outer, 'a', 'b');
  const tmp = join(outer, 'tmp');
  await mkdir(cwd, { recursive: true });
  await mkdir(tmp);
  return { outer, cwd, tmp, env: { TMPDIR: tmp } };
}

/** Everything below `directory`, files and directories, by its path below it. */
const tree = async (directory) => (await readdir(directory, { recursive: true })).map((path) => path.split(sep).join('/')).sort();

/** Stores a file under the name `stored`, as a client would that cleans no name, and returns its link. */
async function storedAs(stored, data, { reads = 1, into = server, origin = listener.origin } = {}) {
  const key = newKey();
  const id = randomBytes(16).toString('hex');
  const frame = buildFrame({ kind: 1, name: utf8(stored), data });
  into.store.set(id, { blob: Buffer.from(nodeSeal(frame, key.bytes, new Uint8Array(12).fill(9))), reads, ttl: 600 });
  return makeLink(origin, id, key.text);
}

/** An origin on this machine that nothing is listening on. */
async function closedOrigin() {
  const probe = createServer();
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  return `http://127.0.0.1:${port}`;
}

test('cli: send prints only the link on stdout, and receive prints only the text', async () => {
  const sent = await st(['send', listener.origin, '--text', 'open sesame']);
  assert.equal(sent.code, 0, sent.stderr);
  assert.match(sent.stdout, /^http:\/\/127\.0\.0\.1:\d+\/s#1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{4}\n$/);
  const link = sent.stdout.trim();
  const { id, key } = await parseLink(link);
  assert.ok(!sent.stderr.includes(key) && !sent.stderr.includes(id) && !sent.stderr.includes('#1.'), 'nothing about the link on stderr');
  assert.match(sent.stderr, /^st: stored; expires in 86400 seconds\n$/);

  const got = await st(['receive', link]);
  assert.equal(got.code, 0, got.stderr);
  assert.equal(got.stdout, 'open sesame', 'exactly the text: nothing added');
  assert.equal(got.stderr, 'st: that was the last view; the secret is now destroyed\n');

  const again = await st(['receive', link]);
  assert.equal(again.code, 1);
  assert.equal(again.stdout, '');
  assert.equal(again.stderr, 'st: this secret does not exist, has expired, or was already viewed\n');
});

test('cli: send reads the secret from standard input when no --text or --file is given', async () => {
  const sent = await st(['send', listener.origin, '--reads', '2', '--ttl', '600'], { input: 'piped in\nwith two lines\n' });
  assert.equal(sent.code, 0, sent.stderr);
  assert.match(sent.stderr, /expires in 600 seconds/);
  const got = await st(['receive', sent.stdout.trim()]);
  assert.equal(got.stdout, 'piped in\nwith two lines\n');
  assert.equal(got.stderr, 'st: views left: 1\n');

  const empty = await st(['send', listener.origin], { input: '' });
  assert.equal(empty.code, 1);
  assert.equal(empty.stdout, '');
  assert.match(empty.stderr, /nothing to send/);

  const binary = await st(['send', listener.origin], { input: Buffer.from([0xff, 0xfe, 0x00]) });
  assert.equal(binary.code, 1);
  assert.match(binary.stderr, /not valid UTF-8 text; send binary data with --file/);
});

test('cli: a text that starts with a dash is given as --text=...', async () => {
  const sent = await st(['send', listener.origin, '--text=--not-an-option']);
  assert.equal(sent.code, 0, sent.stderr);
  assert.equal((await st(['receive', sent.stdout.trim()])).stdout, '--not-an-option');
});

test('cli: a file is saved under a name that the client makes itself, and the name from the sender is only reported', async () => {
  const source = await freshDirectory('source');
  const { cwd, tmp, env } = await rooms('inbox');
  const bytes = Buffer.from(Uint8Array.from({ length: 2500 }, (_, i) => (i * 11) % 256));
  await writeFile(join(source, 'budget 2026.xlsx'), bytes);

  const sent = await st(['send', listener.origin, '--file', join(source, 'budget 2026.xlsx'), '--reads', '3']);
  assert.equal(sent.code, 0, sent.stderr);
  const link = sent.stdout.trim();

  const saved = [];
  for (const views of ['st: views left: 2', 'st: views left: 1', 'st: that was the last view; the secret is now destroyed']) {
    const got = await st(['receive', link], { cwd, env });
    assert.equal(got.code, 0, got.stderr);
    assert.equal(got.stdout, '', 'file contents never go to the terminal');
    // Two lines for the file, in this order: the name that the sender gave it, and where it is.
    const lines = got.stderr.split('\n');
    assert.equal(lines.length, 4, got.stderr);
    assert.equal(lines[0], 'st: the sender named the file "budget 2026.xlsx"');
    assert.ok(lines[1].startsWith('st: saved the file to '), lines[1]);
    const path = lines[1].slice('st: saved the file to '.length);
    assert.equal(dirname(path), cwd, 'in the directory it was received in');
    assert.match(basename(path), RECEIVED);
    assert.deepEqual(lines.slice(2), [views, '']);
    assert.deepEqual(await readFile(path), bytes);
    saved.push(basename(path));
  }
  // Three views, three files, each under a name of its own. Nothing was written over, nothing
  // carries the sender's name, and nothing went to the temporary directory.
  assert.equal(new Set(saved).size, 3);
  assert.deepEqual((await readdir(cwd)).sort(), saved.slice().sort());
  assert.deepEqual(await readdir(tmp), []);
});

test('cli: no name that a sender chose becomes a file, whatever a tool or a shell would make of it', async () => {
  const data = utf8('# chosen by the sender\n');
  // The name in the frame, and the name that is reported: the sanitised one. Tools load the
  // first five by name, and a shell reads the next three as options and as a home directory.
  const names = [
    ['../../outside.txt', 'outside.txt'],
    ['build.rs', 'build.rs'],
    ['conftest.py', 'conftest.py'],
    ['Makefile', 'Makefile'],
    ['sitecustomize.py', 'sitecustomize.py'],
    ['-rf', 'rf'],
    ['--help', 'help'],
    ['~', 'download.bin'],
    [`invoice.pdf${' '.repeat(60)}.exe`, 'invoice.pdf .exe'],
    ['a\u{1b}[2Kb\rc\u{202e}d".txt', 'a[2Kbcd.txt'],
  ];
  for (const [index, [stored, reported]] of names.entries()) {
    const what = JSON.stringify(stored).slice(0, 30);
    const { outer, cwd, env } = await rooms(`sender-name-${index}`);
    const got = await st(['receive', await storedAs(stored, data)], { cwd, env });
    assert.equal(got.code, 0, `${what}: ${got.stderr}`);
    assert.equal(got.stdout, '', what);
    const [file] = await readdir(cwd);
    assert.match(file, RECEIVED, what);
    assert.deepEqual(await tree(outer), ['a', 'a/b', `a/b/${file}`, 'tmp'], `${what}: one new file, where it was received, and under no name of the sender's`);
    assert.deepEqual(await readFile(join(cwd, file)), Buffer.from(data), what);
    // Secrets are written for their owner only, whatever the umask would allow.
    if (process.platform !== 'win32') assert.equal((await stat(join(cwd, file))).mode & 0o777, 0o600, what);
    // The name is reported between quotes that no sanitised name can hold, before the path.
    assert.ok(!reported.includes('"'), what);
    assert.equal(got.stderr, `st: the sender named the file "${reported}"\nst: saved the file to ${join(cwd, file)}\nst: that was the last view; the secret is now destroyed\n`, what);
    assert.doesNotMatch(got.stderr, /[\0-\x09\x0b-\x1f\x7f-\x9f\u{202a}-\u{202e}\u{2066}-\u{2069}]/u, `${what}: no control or direction character reaches the terminal`);
  }

  // --out stays the way to choose a name: the stored name plays no part in it.
  const { outer, cwd, env } = await rooms('sender-name-out');
  const chosen = join(cwd, 'chosen.bin');
  const saved = await st(['receive', await storedAs('../../outside.txt', data), '--out', chosen], { cwd, env });
  assert.equal(saved.code, 0, saved.stderr);
  assert.equal(saved.stderr, `st: saved to ${chosen}\nst: that was the last view; the secret is now destroyed\n`);
  assert.deepEqual(await tree(outer), ['a', 'a/b', 'a/b/chosen.bin', 'tmp']);
  assert.deepEqual(await readFile(chosen), Buffer.from(data));
  if (process.platform !== 'win32') assert.equal((await stat(chosen)).mode & 0o777, 0o600);
});

test('cli: a name that is taken is never written over: another is drawn, and then the next directory is tried', async (t) => {
  const fake = fakeServer();
  const { cwd, tmp } = await rooms('taken');
  const data = Uint8Array.from({ length: 3000 }, (_, i) => (i * 17) % 256);
  const newLink = () => storedAs('report.pdf', data, { into: fake, origin: ORIGIN });
  const nameOf = (digits) => `st-received-${Buffer.from(digits).toString('hex')}.bin`;
  const TAKEN = Uint8Array.of(0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f);
  const FREE = Uint8Array.of(0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5);
  assert.equal(nameOf(TAKEN), 'st-received-0a1b2c3d4e5f.bin');
  const mine = 'my own file, not to be replaced';
  await writeFile(join(cwd, nameOf(TAKEN)), mine);
  // How often the client draws a name in one directory before it goes on to the next
  // (SAVE_ATTEMPTS in examples/st.mjs).
  const ATTEMPTS = 4;

  // The six bytes of a name come from crypto.getRandomValues. Here they come from `draws`,
  // and its last entry is given again and again.
  const random = globalThis.crypto.getRandomValues;
  let draws = [];
  let drawn = 0;
  const receiveWith = async (given, link) => {
    draws = given.slice();
    drawn = 0;
    const mocked = t.mock.method(globalThis.crypto, 'getRandomValues', function drawName(array) {
      if (array.length !== 6) return random.call(this, array);
      drawn += 1;
      array.set(draws.length > 1 ? draws.shift() : draws[0]);
      return array;
    });
    try {
      return await stHere(['receive', link], { fetch: fake.fetch });
    } finally {
      mocked.mock.restore();
    }
  };

  const home = process.cwd();
  const temporary = process.env.TMPDIR;
  t.after(() => {
    process.chdir(home);
    if (temporary === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = temporary;
  });
  process.chdir(cwd);
  process.env.TMPDIR = tmp;

  // Twice the name that is taken, then one that is free.
  const first = await receiveWith([TAKEN, TAKEN, FREE], await newLink());
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.stderr, `st: the sender named the file "report.pdf"\nst: saved the file to ${join(cwd, nameOf(FREE))}\nst: that was the last view; the secret is now destroyed\n`);
  assert.equal(drawn, 3, 'a name was drawn until one was free');
  assert.deepEqual(await readFile(join(cwd, nameOf(FREE))), Buffer.from(data));
  assert.equal(await readFile(join(cwd, nameOf(TAKEN)), 'utf8'), mine);
  assert.deepEqual(await readdir(tmp), []);

  // Always the name that is taken: after a few attempts the temporary directory is tried,
  // where that name is free.
  const second = await receiveWith([TAKEN], await newLink());
  assert.equal(second.code, 0, second.stderr);
  assert.equal(second.stderr, `st: the sender named the file "report.pdf"\nst: saved the file to ${join(tmp, nameOf(TAKEN))}\nst: that was the last view; the secret is now destroyed\n`);
  assert.equal(drawn, ATTEMPTS + 1);
  assert.deepEqual(await readFile(join(tmp, nameOf(TAKEN))), Buffer.from(data));
  assert.equal(await readFile(join(cwd, nameOf(TAKEN)), 'utf8'), mine);

  // Taken in both directories: the client gives up and says so. Nothing is written over.
  await writeFile(join(tmp, nameOf(TAKEN)), mine);
  const third = await receiveWith([TAKEN], await newLink());
  assert.equal(third.code, 1);
  assert.equal(third.stdout, '');
  assert.equal(third.stderr, 'st: the sender named the file "report.pdf"\nst: the secret was fetched but the file could not be saved\n');
  assert.equal(drawn, 2 * ATTEMPTS);
  assert.equal(await readFile(join(cwd, nameOf(TAKEN)), 'utf8'), mine);
  assert.equal(await readFile(join(tmp, nameOf(TAKEN)), 'utf8'), mine);
  assert.deepEqual((await readdir(cwd)).sort(), [nameOf(TAKEN), nameOf(FREE)].sort());
  assert.deepEqual(await readdir(tmp), [nameOf(TAKEN)]);
});

test('cli: when the working directory cannot be written to, the file goes to the temporary directory', async (t) => {
  const { cwd, tmp, env } = await rooms('read-only');
  const data = utf8('saved somewhere, because the view is used');
  await chmod(cwd, 0o500);
  t.after(() => chmod(cwd, 0o700));
  // An administrator writes where the permissions say no: there is nothing to see then.
  const probe = await openFile(join(cwd, 'probe'), 'wx').catch(() => null);
  if (probe !== null) {
    await probe.close();
    t.skip('this user can write to a directory that is not writable');
    return;
  }

  const got = await st(['receive', await storedAs('notes.txt', data)], { cwd, env });
  assert.equal(got.code, 0, got.stderr);
  assert.equal(got.stdout, '');
  const [file] = await readdir(tmp);
  assert.match(file, RECEIVED);
  assert.equal(got.stderr, `st: the sender named the file "notes.txt"\nst: saved the file to ${join(tmp, file)}\nst: that was the last view; the secret is now destroyed\n`);
  assert.deepEqual(await readdir(tmp), [file]);
  assert.deepEqual(await readdir(cwd), []);
  assert.deepEqual(await readFile(join(tmp, file)), Buffer.from(data));
  assert.equal((await stat(join(tmp, file))).mode & 0o777, 0o600);
});

test('cli: when the working directory is gone, the file goes to the temporary directory', async (t) => {
  const fake = fakeServer();
  const { outer, cwd, tmp } = await rooms('gone');
  const data = utf8('saved somewhere, because the view is used');
  const link = await storedAs('notes.txt', data, { into: fake, origin: ORIGIN });
  const home = process.cwd();
  const temporary = process.env.TMPDIR;
  t.after(() => {
    process.chdir(home);
    if (temporary === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = temporary;
  });
  process.chdir(cwd);
  process.env.TMPDIR = tmp;
  // The directory that the client runs in is removed under it.
  await rm(cwd, { recursive: true });

  const got = await stHere(['receive', link], { fetch: fake.fetch });
  process.chdir(home);
  assert.equal(got.code, 0, got.stderr);
  const [file] = await readdir(tmp);
  assert.match(file, RECEIVED);
  assert.equal(got.stderr, `st: the sender named the file "notes.txt"\nst: saved the file to ${join(tmp, file)}\nst: that was the last view; the secret is now destroyed\n`);
  assert.deepEqual(await tree(outer), ['a', 'tmp', `tmp/${file}`]);
  assert.deepEqual(await readFile(join(tmp, file)), Buffer.from(data));
});

test('cli: a file over the instance limit is refused before it is read or uploaded', async () => {
  const small = fakeServer({ max_bytes: 29 + 2048 });
  const smallListener = await small.listen();
  try {
    const source = await freshDirectory('too-large');
    await writeFile(join(source, 'fits.bin'), Buffer.alloc(2034, 7)); // 2042 allowed, minus 8 bytes of name
    await writeFile(join(source, 'over.bin'), Buffer.alloc(2035, 7));
    await writeFile(join(source, 'huge.bin'), Buffer.alloc(300000, 7));

    for (const name of ['over.bin', 'huge.bin']) {
      const refused = await st(['send', smallListener.origin, '--file', join(source, name)]);
      assert.equal(refused.code, 1, name);
      assert.equal(refused.stdout, '');
      assert.equal(refused.stderr, 'st: the secret is larger than this instance accepts\n');
    }
    assert.deepEqual(posts(small), [], 'nothing was uploaded');

    // The size alone decides: a file that is too large is refused without being opened.
    await chmod(join(source, 'huge.bin'), 0o000);
    const unopened = await st(['send', smallListener.origin, '--file', join(source, 'huge.bin')]);
    assert.equal(unopened.stderr, 'st: the secret is larger than this instance accepts\n');
    await chmod(join(source, 'huge.bin'), 0o600);

    const sent = await st(['send', smallListener.origin, '--file', join(source, 'fits.bin')]);
    assert.equal(sent.code, 0, sent.stderr);
    assert.equal(small.store.size, 1);
    assert.equal(small.requests.at(-1).body.length, 29 + 2048);

    const directory = await st(['send', smallListener.origin, '--file', source]);
    assert.equal(directory.code, 1);
    assert.equal(directory.stderr, 'st: the file given with --file cannot be read\n');
  } finally {
    await smallListener.close();
  }
});

test('cli: --out claims its file before a view is used, and never overwrites', async () => {
  const inbox = await freshDirectory('out');
  const sent = await st(['send', listener.origin, '--text', 'written to a file', '--reads', '2']);
  const link = sent.stdout.trim();
  const { id } = await parseLink(link);

  // An existing file: refused before anything is requested.
  const taken = join(inbox, 'taken.txt');
  await writeFile(taken, 'already here');
  const requestsBefore = server.requests.length;
  const refused = await st(['receive', link, '--out', taken]);
  assert.equal(refused.code, 1);
  assert.equal(refused.stderr, 'st: the --out file already exists; nothing was requested\n');
  assert.equal(server.requests.length, requestsBefore, 'no request was made');
  assert.equal(server.store.get(id).reads, 2, 'no view was used');
  assert.equal(await readFile(taken, 'utf8'), 'already here');

  // A directory that does not exist: also refused before anything is requested.
  const nowhere = await st(['receive', link, '--out', join(inbox, 'missing', 'x.txt')]);
  assert.equal(nowhere.code, 1);
  assert.equal(nowhere.stderr, 'st: the --out file cannot be created; nothing was requested\n');
  assert.equal(server.store.get(id).reads, 2);

  const target = join(inbox, 'secret.txt');
  const saved = await st(['receive', link, '--out', target]);
  assert.equal(saved.code, 0, saved.stderr);
  assert.equal(saved.stdout, '');
  assert.match(saved.stderr, /^st: saved to .*secret\.txt\nst: views left: 1\n$/);
  assert.equal(await readFile(target, 'utf8'), 'written to a file');

  // When the secret turns out to be gone, the claimed file is removed again.
  await st(['destroy', link]);
  const gone = join(inbox, 'gone.txt');
  const missing = await st(['receive', link, '--out', gone]);
  assert.equal(missing.code, 1);
  assert.match(missing.stderr, /does not exist, has expired, or was already viewed/);
  assert.deepEqual((await readdir(inbox)).sort(), ['secret.txt', 'taken.txt']);
});

test('cli: destroy removes the secret', async () => {
  const sent = await st(['send', listener.origin, '--text', 'changed my mind', '--reads', 'unlimited']);
  const link = sent.stdout.trim();
  const { id } = await parseLink(link);
  assert.ok(server.store.has(id));
  const destroyed = await st(['destroy', link]);
  assert.equal(destroyed.code, 0);
  assert.equal(destroyed.stdout, '');
  assert.equal(destroyed.stderr, 'st: destroyed\n');
  assert.ok(!server.store.has(id));
  assert.equal((await st(['receive', link])).code, 1);
});

test('cli: a damaged link is refused without a request and without being repeated', async () => {
  const sent = await st(['send', listener.origin, '--text', 'handle with care']);
  const link = sent.stdout.trim();
  const { id, key } = await parseLink(link);
  const requestsBefore = server.requests.length;
  for (const damaged of [link.slice(0, -2), link.replace('#1.', '#'), `${link.slice(0, -4)}${link.endsWith('ffff') ? '0000' : 'ffff'}`]) {
    for (const command of ['receive', 'destroy']) {
      const result = await st([command, damaged]);
      assert.equal(result.code, 1);
      assert.equal(result.stdout, '');
      assert.equal(result.stderr, 'st: the link is incomplete or damaged; nothing was requested\n');
      assert.ok(!result.stderr.includes(key) && !result.stderr.includes(id));
    }
  }
  assert.equal(server.requests.length, requestsBefore);
  assert.ok(server.store.has(id));
});

test('cli: failures are plain sentences with exit code 1, and never contain the key', async () => {
  const sent = await st(['send', listener.origin, '--text', 'careful', '--reads', '9']);
  const link = sent.stdout.trim();
  const { key } = await parseLink(link);

  const cases = [
    [429, 'rate_limited', { retryAfter: 17 }, 'st: the server is limiting requests from this network; try again in 17 seconds\n'],
    [503, 'busy', {}, 'st: the server is busy\n'],
    [500, 'internal', {}, 'st: the server ran into a problem; a view may have been used\n'],
    [403, 'forbidden', {}, 'st: the server did not accept the request (forbidden)\n'],
  ];
  for (const [status, code, options, sentence] of cases) {
    server.failNext(status, code, options);
    const result = await st(['receive', link]);
    assert.equal(result.code, 1, code);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, sentence);
    assert.ok(!result.stderr.includes(key));
  }

  server.failNext(503, 'unavailable');
  const unconfirmed = await st(['destroy', link]);
  assert.equal(unconfirmed.code, 1);
  assert.equal(unconfirmed.stderr, 'st: the server could not confirm that the secret was destroyed; try again\n');

  server.failNext(507, 'storage_full');
  const full = await st(['send', listener.origin, '--text', 'no room']);
  assert.equal(full.code, 1);
  assert.equal(full.stdout, '', 'no link is printed for a secret that was not stored');
  assert.equal(full.stderr, 'st: this instance has no room for new secrets right now\n');

  const offline = await st(['send', await closedOrigin(), '--text', 'nobody home']);
  assert.equal(offline.code, 1);
  assert.equal(offline.stdout, '');
  assert.equal(offline.stderr, 'st: the server could not be reached\n');

  const badOrigin = await st(['send', 'secrets.example', '--text', 'x']);
  assert.equal(badOrigin.code, 1);
  assert.match(badOrigin.stderr, /^st: the origin must look like/);

  const missingFile = await st(['send', listener.origin, '--file', join(scratch, 'no-such-file.bin')]);
  assert.equal(missingFile.code, 1);
  assert.equal(missingFile.stderr, 'st: the file given with --file cannot be read\n');

  const tooLong = await st(['send', listener.origin, '--text', 'x', '--ttl', '999999999']);
  assert.equal(tooLong.code, 1);
  assert.equal(tooLong.stderr, 'st: --ttl must be from 60 to 604800 seconds on this instance\n');
});

test('cli: with the checking of certificates switched off, an https address gets one sentence and no request', async (t) => {
  const fake = fakeServer();
  let asked = 0;
  const fetch = (url, init) => {
    asked += 1;
    return fake.fetch(url, init);
  };
  withTlsSetting(t, undefined);
  const { link } = await send(ORIGIN, { kind: 'text', text: 'still there afterwards' }, { reads: 3, fetch });
  const { id, key } = await parseLink(link);
  const sent = asked;
  const inbox = await freshDirectory('unchecked');

  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const runs = [
    [['send', ORIGIN, '--text', 'never sent'], ''],
    [['send', ORIGIN], 'never read from standard input, and never sent'],
    [['receive', link], ''],
    [['receive', '-'], `${link}\n`],
    [['receive', link, '--out', join(inbox, 'never.txt')], ''],
    [['destroy', link], ''],
    [['destroy', '-'], `${link}\n`],
  ];
  for (const [args, input] of runs) {
    const result = await stHere(args, { input, fetch });
    assert.equal(result.code, 1, args[0]);
    assert.equal(result.stdout, '', args[0]);
    assert.equal(result.stderr, `st: ${CHECKING_IS_OFF}\n`, args[0]);
    assert.ok(!result.stderr.includes(key) && !result.stderr.includes(id), args[0]);
  }
  assert.equal(asked, sent, 'nothing was requested');
  assert.equal(fake.store.get(id).reads, 3, 'no view was used, and nothing was destroyed');
  assert.deepEqual(await readdir(inbox), [], 'the --out file that was claimed is removed again');

  // The same as a command of its own, with the variable in its environment. Nothing listens at
  // this address, and the client does not get as far as finding that out: a connection that
  // Node made would also have put Node's own warning about the variable on standard error.
  const origin = (await closedOrigin()).replace('http://', 'https://');
  const child = await st(['send', origin, '--text', 'never sent'], { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } });
  assert.deepEqual(child, { code: 1, stdout: '', stderr: `st: ${CHECKING_IS_OFF}\n` });

  // An http address is not affected, in this process or in a command of its own.
  const plain = await stHere(['send', 'http://secrets.example', '--text', 'over plain http'], { fetch });
  assert.equal(plain.code, 0, plain.stderr);
  assert.equal((await stHere(['receive', plain.stdout.trim()], { fetch })).stdout, 'over plain http');
  const loopback = await st(['send', listener.origin, '--text', 'to the loopback listener'], { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } });
  assert.equal(loopback.code, 0, loopback.stderr);
  assert.equal(loopback.stderr, 'st: stored; expires in 86400 seconds\n');
});

test('cli: wrong usage prints the usage text with exit code 2 and repeats no argument', async () => {
  const canary = 'CANARY-ARGUMENT-7f3a';
  const wrong = [
    [],
    ['frobnicate'],
    ['send'],
    ['send', listener.origin, '--text', canary, '--file', canary],
    ['send', listener.origin, 'extra-positional', '--text', canary],
    ['send', listener.origin, '--text', canary, '--ttl', 'soon'],
    ['send', listener.origin, '--text', canary, '--ttl', '-5'],
    ['send', listener.origin, '--text', canary, '--reads', 'many'],
    ['send', listener.origin, '--text', canary, '--reads', '1.5'],
    ['send', listener.origin, '--text', canary, `--${canary}`],
    ['send', listener.origin, '--text'],
    ['receive'],
    ['receive', canary, canary],
    ['receive', canary, '--out'],
    ['destroy'],
    ['destroy', canary, '--force'],
  ];
  const requestsBefore = server.requests.length;
  for (const args of wrong) {
    const result = await st(args);
    assert.equal(result.code, 2, JSON.stringify(args));
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /^Usage:\n {2}node examples\/st\.mjs send <origin>/);
    assert.ok(!result.stderr.includes(canary), 'arguments are not echoed');
  }
  assert.equal(server.requests.length, requestsBefore, 'nothing was requested');

  const help = await st(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /^Usage:/);
  assert.equal(help.stderr, '');
  // The usage text says how to keep a link out of the process list, and what a terminal gets.
  assert.match(help.stdout, /^ {2}node examples\/st\.mjs receive <link \| -> \[--out <path>\]$/m);
  assert.match(help.stdout, /^ {2}node examples\/st\.mjs destroy <link \| ->$/m);
  assert.match(help.stdout, /write - in its place, and the link is read\nfrom the first line of standard input/);
  assert.match(help.stdout, /shown as escapes such as \\x1b/);
  // And what becomes of a file: a name of the client's own making, and where.
  assert.match(help.stdout, /A file is saved in the current directory\n {9}as st-received-<12 random hex digits>\.bin, or in the temporary directory if that\n {9}fails\./);
  assert.match(help.stdout, /The name that the sender gave the file is reported and not used/);
  assert.match(help.stdout, /--out chooses the\n {9}path\. Existing files are never overwritten\./);
  assert.doesNotMatch(help.stdout, /[^\n\x20-\x7e]/, 'the usage text itself holds no control character');
});

test('cli: receive and destroy read the link from standard input when given "-"', async () => {
  const sent = await st(['send', listener.origin, '--text', 'kept out of the process list', '--reads', '4']);
  const link = sent.stdout.trim();
  const { id, key } = await parseLink(link);

  const got = await st(['receive', '-'], { input: `${link}\n` });
  assert.equal(got.code, 0, got.stderr);
  assert.equal(got.stdout, 'kept out of the process list');
  assert.equal(got.stderr, 'st: views left: 3\n', 'no prompt when the input is not a terminal');

  // Without a line ending, with a Windows line ending and spaces around it, and with more
  // lines after it: the link is the first line and nothing else is looked at.
  assert.equal((await st(['receive', '-'], { input: link })).stderr, 'st: views left: 2\n');
  const second = await st(['receive', '-'], { input: `  ${link} \r\nnothing after the first line matters\n` });
  assert.equal(second.stdout, 'kept out of the process list');
  assert.equal(second.stderr, 'st: views left: 1\n');

  // A byte-order mark, which an editor or a shell may put at the start of what is piped in,
  // is no part of the link either.
  const marked = await st(['send', listener.origin, '--text', 'behind a byte-order mark']);
  const behind = await st(['receive', '-'], { input: `\u{FEFF}${marked.stdout}` });
  assert.equal(behind.code, 0, behind.stderr);
  assert.equal(behind.stdout, 'behind a byte-order mark');

  // What is not a link on the first line is refused without a request and is never repeated.
  const requestsBefore = server.requests.length;
  for (const input of ['', '\n', 'not a link\n', `${link.slice(0, -2)}\n`, `\n${link}\n`, `-\n`, 'x'.repeat(300000)]) {
    for (const command of ['receive', 'destroy']) {
      const result = await st([command, '-'], { input });
      assert.equal(result.code, 1, JSON.stringify(input.slice(0, 12)));
      assert.equal(result.stdout, '');
      assert.equal(result.stderr, 'st: the link is incomplete or damaged; nothing was requested\n');
      assert.ok(!result.stderr.includes(key) && !result.stderr.includes(id));
    }
  }
  assert.equal(server.requests.length, requestsBefore, 'nothing was requested');
  assert.equal(server.store.get(id).reads, 1, 'and no view was used');

  // --out works together with it, and so does destroy.
  const target = join(await freshDirectory('stdin-link'), 'from-stdin.txt');
  const saved = await st(['receive', '-', '--out', target], { input: `${link}\n` });
  assert.equal(saved.code, 0, saved.stderr);
  assert.equal(await readFile(target, 'utf8'), 'kept out of the process list');

  const again = await st(['send', listener.origin, '--text', 'destroyed through standard input', '--reads', 'unlimited']);
  const other = await parseLink(again.stdout.trim());
  const destroyed = await st(['destroy', '-'], { input: again.stdout });
  assert.equal(destroyed.code, 0, destroyed.stderr);
  assert.equal(destroyed.stderr, 'st: destroyed\n');
  assert.ok(!server.store.has(other.id));
});

// The time limit is for the day this breaks: a client that waits for the end of an input that
// never ends would otherwise stop the whole run instead of failing this test.
test('cli: a link typed at a terminal is taken as soon as its line is complete', { timeout: 30000 }, async () => {
  const fake = fakeServer();
  const { link } = await send(ORIGIN, { kind: 'text', text: 'pasted, then Enter' }, { reads: 2, fetch: fake.fetch });
  // A terminal hands over one line at a time and stays open. This input never ends.
  const terminal = (...lines) => {
    const stream = new Readable({ read() {} });
    stream.isTTY = true;
    for (const line of lines) stream.push(Buffer.from(line));
    return stream;
  };

  const stdin = terminal(`${link}\n`);
  const got = await stHere(['receive', '-'], { stdin, fetch: fake.fetch });
  assert.equal(got.code, 0, got.stderr);
  assert.equal(got.stdout, 'pasted, then Enter');
  assert.equal(got.stderr, 'st: reading the link from standard input; paste it and press Enter\nst: views left: 1\n');
  assert.ok(stdin.destroyed, 'the client stopped reading after the first line');

  // A line that arrives in pieces is put together before it is used.
  const slow = terminal(link.slice(0, 30));
  setTimeout(() => slow.push(Buffer.from(`${link.slice(30)}\n`)), 25);
  const pieces = await stHere(['destroy', '-'], { stdin: slow, fetch: fake.fetch });
  assert.equal(pieces.code, 0, pieces.stderr);
  assert.equal(pieces.stderr, 'st: reading the link from standard input; paste it and press Enter\nst: destroyed\n');
  assert.equal(fake.store.size, 0);

  // A link given as an argument still works, and prompts for nothing.
  const { link: direct } = await send(ORIGIN, { kind: 'text', text: 'as an argument' }, { fetch: fake.fetch });
  const plain = await stHere(['receive', direct], { stdin: terminal(), fetch: fake.fetch });
  assert.equal(plain.stdout, 'as an argument');
  assert.equal(plain.stderr, 'st: that was the last view; the secret is now destroyed\n');

  // Input without a line ending is not read without end: a link is short, and the client
  // gives up on anything longer. This input would go on for eight megabytes.
  let produced = 0;
  const flood = new Readable({
    read() {
      if (produced >= 8 * 1024 * 1024) {
        this.push(null);
        return;
      }
      produced += 1024;
      this.push(Buffer.alloc(1024, 0x78));
    },
  });
  const flooded = await stHere(['receive', '-'], { stdin: flood, fetch: fake.fetch });
  assert.equal(flooded.code, 1);
  assert.equal(flooded.stdout, '');
  assert.equal(flooded.stderr, 'st: the link is incomplete or damaged; nothing was requested\n');
  assert.ok(flood.destroyed, 'the client stopped reading');
  assert.ok(produced <= 256 * 1024, `the client stopped after ${produced} bytes`);
});

test('cli: on a terminal the control characters of a text are shown instead of sent', async () => {
  const fake = fakeServer();
  const esc = '\u{1b}';
  const bel = '\u{07}';
  const hostile = `password: hunter2\r${esc}[2K${esc}]0;pwned${bel}${esc}]52;c;ZXZpbA==${bel}fake\n`;
  const { link } = await send(ORIGIN, { kind: 'text', text: hostile }, { reads: 3, fetch: fake.fetch });

  const onTerminal = await stHere(['receive', link], { tty: true, fetch: fake.fetch });
  assert.equal(onTerminal.code, 0, onTerminal.stderr);
  assert.equal(onTerminal.stdout, 'password: hunter2\\x0d\\x1b[2K\\x1b]0;pwned\\x07\\x1b]52;c;ZXZpbA==\\x07fake\n');
  assert.doesNotMatch(onTerminal.stdout + onTerminal.stderr, /[\0-\x08\x0b-\x1f\x7f-\x9f]/, 'no control character reaches the terminal');
  assert.equal(
    onTerminal.stderr,
    'st: control characters in the text are shown as \\xNN escapes (6 replaced); use --out or a pipe to get the exact text\nst: views left: 2\n',
  );

  // A pipe gets the text exactly, and so does a file, even while standard output is a terminal.
  const piped = await stHere(['receive', link], { tty: false, fetch: fake.fetch });
  assert.equal(piped.stdout, hostile);
  assert.equal(piped.stderr, 'st: views left: 1\n');
  const target = join(await freshDirectory('terminal'), 'exact.txt');
  const saved = await stHere(['receive', link, '--out', target], { tty: true, fetch: fake.fetch });
  assert.equal(saved.code, 0, saved.stderr);
  assert.equal(saved.stdout, '');
  assert.doesNotMatch(saved.stderr, /control characters/);
  assert.equal(await readFile(target, 'utf8'), hostile);

  // Harmless text is printed as it is, with a line ending added only where one is missing.
  for (const [text, shown] of [['plain\ttext\r\nwith two lines', 'plain\ttext\r\nwith two lines\n'], ['ends with a newline\n', 'ends with a newline\n'], ['p\u{E4}ss \u{1F510}', 'p\u{E4}ss \u{1F510}\n']]) {
    const sent = await send(ORIGIN, { kind: 'text', text }, { fetch: fake.fetch });
    const result = await stHere(['receive', sent.link], { tty: true, fetch: fake.fetch });
    assert.equal(result.stdout, shown);
    assert.equal(result.stderr, 'st: that was the last view; the secret is now destroyed\n');
  }
});

test('cli: a failed receive says whether a view may have been used', async () => {
  const fake = fakeServer();
  const { link } = await send(ORIGIN, { kind: 'text', text: 'still here, or not' }, { reads: 'unlimited', fetch: fake.fetch });
  const { key } = await parseLink(link);
  const WARNING = '; a view may have been used';
  const refused = (code) => `the server did not accept the request (${code})`;

  // Every error code of the API. The server refuses with the first group before it looks a
  // secret up; after the others it may already have handed the secret out.
  const codes = [
    [400, 'bad_request', refused('bad_request'), false],
    [403, 'forbidden', refused('forbidden'), false],
    [404, 'not_found', 'this secret does not exist, has expired, or was already viewed', false],
    [405, 'method_not_allowed', refused('method_not_allowed'), false],
    [411, 'length_required', refused('length_required'), false],
    [413, 'too_large', 'the secret is larger than this instance accepts', false],
    [415, 'unsupported_media_type', refused('unsupported_media_type'), false],
    [429, 'rate_limited', 'the server is limiting requests from this network', false],
    [503, 'busy', 'the server is busy', false],
    [403, 'create_not_allowed', 'creating secrets is restricted on this instance', true],
    [408, 'timeout', 'the request took too long', true],
    [500, 'internal', 'the server ran into a problem', true],
    [503, 'unavailable', 'the service is temporarily unavailable', true],
    [507, 'storage_full', 'this instance has no room for new secrets right now', true],
  ];
  for (const [status, code, sentence, mayBeUsed] of codes) {
    fake.failNext(status, code);
    const result = await stHere(['receive', link], { fetch: fake.fetch });
    assert.equal(result.code, 1, code);
    assert.equal(result.stdout, '', code);
    assert.equal(result.stderr, `st: ${sentence}${mayBeUsed ? WARNING : ''}\n`, code);
  }
  // When to try again comes before the warning.
  fake.failNext(503, 'unavailable', { retryAfter: 5 });
  assert.equal((await stHere(['receive', link], { fetch: fake.fetch })).stderr, `st: the service is temporarily unavailable; try again in 5 seconds${WARNING}\n`);
  fake.failNext(429, 'rate_limited', { retryAfter: 5 });
  assert.equal((await stHere(['receive', link], { fetch: fake.fetch })).stderr, 'st: the server is limiting requests from this network; try again in 5 seconds\n');

  // Answers that are not the API's own, no answer at all, and an answer that breaks off.
  const proxyPage = (status) => async () => new Response('<html><body>from a proxy</body></html>', { status, headers: { 'content-type': 'text/html' } });
  const brokenOff = async () =>
    new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(100));
          controller.error(new Error('connection reset'));
        },
      }),
      { status: 200, headers: { 'x-reads-remaining': '0' } },
    );
  const offline = async () => {
    throw new TypeError(`fetch failed for ${link}`);
  };
  const others = [
    [proxyPage(502), `st: the service is temporarily unavailable${WARNING}\n`],
    [proxyPage(504), `st: the request took too long${WARNING}\n`],
    [proxyPage(500), `st: the server gave an unexpected answer${WARNING}\n`],
    [proxyPage(404), `st: the server gave an unexpected answer${WARNING}\n`],
    [proxyPage(429), 'st: the server is limiting requests from this network\n'],
    [offline, `st: the server could not be reached${WARNING}\n`],
    [brokenOff, 'st: the server sent the secret but the download broke off; that view has been used\n'],
  ];
  for (const [fetch, expected] of others) {
    const result = await stHere(['receive', link], { fetch });
    assert.equal(result.code, 1, expected);
    assert.equal(result.stdout, '', expected);
    assert.equal(result.stderr, expected);
    assert.ok(!result.stderr.includes(key), 'the key is never printed');
  }

  // A damaged link and a key that does not fit keep their own sentences.
  assert.equal((await stHere(['receive', link.slice(0, -1)], { fetch: fake.fetch })).stderr, 'st: the link is incomplete or damaged; nothing was requested\n');
  const mixed = await makeLink(ORIGIN, (await parseLink(link)).id, newKey().text);
  assert.equal((await stHere(['receive', mixed], { fetch: fake.fetch })).stderr, 'st: the key in the link does not match the stored secret; a view may have been used\n');

  // With --out, the file that was claimed is removed again after any of these failures.
  const inbox = await freshDirectory('failed-receive');
  fake.failNext(500, 'internal');
  const withOut = await stHere(['receive', link, '--out', join(inbox, 'never.txt')], { fetch: fake.fetch });
  assert.equal(withOut.stderr, `st: the server ran into a problem${WARNING}\n`);
  assert.deepEqual(await readdir(inbox), []);

  // destroy and send say nothing about views: their failures did not ask for the secret.
  fake.failNext(500, 'internal');
  assert.equal((await stHere(['destroy', link], { fetch: fake.fetch })).stderr, 'st: the server ran into a problem\n');
  fake.failNext(500, 'internal');
  assert.equal((await stHere(['send', ORIGIN, '--text', 'x'], { fetch: fake.fetch })).stderr, 'st: the server ran into a problem\n');
});

test('cli: a 200 that cannot be the secret is an unexpected answer, and a blob opens whatever its type', async () => {
  const fake = fakeServer();
  const UNEXPECTED = 'st: the server gave an unexpected answer; a view may have been used\n';
  const blobType = { 'content-type': 'application/octet-stream' };

  // Something in front answers by itself, with status 200: the server never sees the request.
  const { link } = await send(ORIGIN, { kind: 'text', text: 'untouched behind the proxy' }, { fetch: fake.fetch });
  const { id, key } = await parseLink(link);
  const answers = [
    ['the sign-in page of a proxy', () => new Response('<html><body>Please sign in</body></html>', { status: 200, headers: { 'content-type': 'text/html' } })],
    ['a JSON body', () => new Response('{"error":"not_found"}', { status: 200, headers: { 'content-type': 'application/json' } })],
    ['an empty body', () => new Response(null, { status: 200, headers: blobType })],
    ['28 bytes', () => new Response(new Uint8Array(28).fill(1), { status: 200, headers: blobType })],
  ];
  const inbox = await freshDirectory('not-a-blob');
  for (const [what, respond] of answers) {
    const result = await stHere(['receive', link], { fetch: async () => respond() });
    assert.equal(result.code, 1, what);
    assert.equal(result.stdout, '', what);
    assert.equal(result.stderr, UNEXPECTED, what);
    assert.ok(!result.stderr.includes(key) && !result.stderr.includes(id), what);
    // With --out, the file that was claimed is removed again.
    const withOut = await stHere(['receive', link, '--out', join(inbox, 'never.txt')], { fetch: async () => respond() });
    assert.equal(withOut.stderr, UNEXPECTED, what);
    assert.deepEqual(await readdir(inbox), [], what);
  }
  assert.equal(fake.store.get(id).reads, 1, 'the item is untouched');
  assert.equal((await stHere(['receive', link], { fetch: fake.fetch })).stdout, 'untouched behind the proxy');

  // The blob behind something that drops or rewrites its type: the view is used, so it is opened.
  const through = [
    ['no header at all', () => ({})],
    ['text/plain', (headers) => ({ ...headers, 'content-type': 'text/plain; charset=utf-8' })],
    ['binary/octet-stream', (headers) => ({ ...headers, 'content-type': 'binary/octet-stream' })],
  ];
  for (const [what, change] of through) {
    const sent = await send(ORIGIN, { kind: 'text', text: `opened all the same: ${what}` }, { fetch: fake.fetch });
    const fetch = async (url, init) => {
      const response = await fake.fetch(url, init);
      return new Response(await response.arrayBuffer(), { status: response.status, headers: change(Object.fromEntries(response.headers)) });
    };
    const result = await stHere(['receive', sent.link], { fetch });
    assert.equal(result.code, 0, `${what}: ${result.stderr}`);
    assert.equal(result.stdout, `opened all the same: ${what}`);
  }

  // A blob of another version, sent as the API sends a blob, keeps its own sentence. Without
  // the type nothing says that it is a blob at all.
  const other = newKey();
  const otherId = randomBytes(16).toString('hex');
  const future = nodeSeal(buildFrame({ kind: 0, data: utf8('from the future') }), other.bytes, new Uint8Array(12).fill(3), { version: 2, aad: Uint8Array.of(2) });
  fake.store.set(otherId, { blob: Buffer.from(future), reads: 2, ttl: 600 });
  const futureLink = await makeLink(ORIGIN, otherId, other.text);
  assert.equal((await stHere(['receive', futureLink], { fetch: fake.fetch })).stderr, 'st: the secret was stored in a format this client cannot read; a view may have been used\n');
  const untyped = async (url, init) => new Response(await (await fake.fetch(url, init)).arrayBuffer(), { status: 200 });
  assert.equal((await stHere(['receive', futureLink], { fetch: untyped })).stderr, UNEXPECTED);
  // So an answer that is refused in this way is not always somebody else's. This one was the
  // blob, changed on its way, and the server has counted a view for it as for the one before.
  assert.ok(!fake.store.has(otherId), 'both views are used');
});

test('cli: a download that breaks off on a real connection is reported as a used view', async () => {
  // A server on a real socket that promises 1053 bytes, sends 100 and closes the connection.
  const sockets = createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', () => {
      socket.end(`HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1053\r\nX-Reads-Remaining: 0\r\nConnection: close\r\n\r\n${'x'.repeat(100)}`);
    });
  });
  await new Promise((resolve) => sockets.listen(0, '127.0.0.1', resolve));
  try {
    const link = await makeLink(`http://127.0.0.1:${sockets.address().port}`, 'ab'.repeat(16), newKey().text);
    const result = await st(['receive', link]);
    assert.equal(result.code, 1);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, 'st: the server sent the secret but the download broke off; that view has been used\n');
  } finally {
    await new Promise((resolve) => sockets.close(resolve));
  }
});

test('cli: a file is not called saved when flushing or closing it fails', async (t) => {
  const fake = fakeServer();
  const inbox = await freshDirectory('flush');
  // Some file systems report a failed write only at fsync or at close. FileHandle is not
  // exported by node:fs/promises, so its prototype is taken from a real handle. sync() lives
  // on the prototype; close() is each handle's own, so it is replaced from inside sync().
  const probe = await openFile(join(inbox, 'probe'), 'w');
  const handles = Object.getPrototypeOf(probe);
  const realSync = handles.sync;
  await probe.close();
  await rm(join(inbox, 'probe'));
  const failure = (code) => Object.assign(new Error(`${code}: made up for this test`), { code });
  const failingSync = async function failingSync() {
    throw failure('EIO');
  };
  const failingClose = async function syncThenFailingClose() {
    await realSync.call(this);
    const realClose = this.close;
    let closes = 0;
    this.close = async () => {
      closes += 1;
      await realClose();
      if (closes === 1) throw failure('EDQUOT');
    };
  };
  const newLink = async (item) => (await send(ORIGIN, item, { fetch: fake.fetch })).link;

  // --out: the write itself works, then the flush or the close fails.
  for (const [what, implementation] of [['fsync', failingSync], ['close', failingClose]]) {
    const link = await newLink({ kind: 'text', text: `lost at ${what}` });
    const sync = t.mock.method(handles, 'sync', implementation);
    let result;
    try {
      result = await stHere(['receive', link, '--out', join(inbox, `${what}.txt`)], { fetch: fake.fetch });
    } finally {
      sync.mock.restore();
    }
    assert.equal(sync.mock.callCount(), 1, `${what}: the file was flushed before it was called saved`);
    assert.equal(result.code, 1, what);
    assert.equal(result.stdout, '', what);
    assert.equal(result.stderr, 'st: the secret was fetched but could not be written to the --out file\n', what);
  }

  // Without --out the file goes to the current directory. When that copy cannot be flushed it
  // is removed again and the temporary directory is tried, because the view has been used.
  const name = 'flushed.bin';
  const data = Uint8Array.from({ length: 3000 }, (_, i) => (i * 17) % 256);
  const { cwd, tmp } = await rooms('flush-without-out');
  const received = async (directory) => (await readdir(directory)).filter((entry) => RECEIVED.test(entry));
  const home = process.cwd();
  const temporary = process.env.TMPDIR;
  t.after(() => {
    process.chdir(home);
    if (temporary === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = temporary;
  });
  process.chdir(cwd);
  process.env.TMPDIR = tmp;
  try {
    for (const [what, implementation] of [['fsync', failingSync], ['close', failingClose]]) {
      const link = await newLink({ kind: 'file', name, data });
      let failures = 0;
      const sync = t.mock.method(handles, 'sync', function failOnce() {
        failures += 1;
        return failures === 1 ? implementation.call(this) : realSync.call(this);
      });
      let result;
      try {
        result = await stHere(['receive', link], { fetch: fake.fetch });
      } finally {
        sync.mock.restore();
      }
      assert.equal(sync.mock.callCount(), 2, `${what}: one attempt in each directory`);
      assert.equal(result.code, 0, `${what}: ${result.stderr}`);
      const [fallback, ...others] = await received(tmp);
      assert.deepEqual(others, [], what);
      assert.equal(result.stderr, `st: the sender named the file "${name}"\nst: saved the file to ${join(tmp, fallback)}\nst: that was the last view; the secret is now destroyed\n`, what);
      assert.deepEqual(await readFile(join(tmp, fallback)), Buffer.from(data), what);
      assert.deepEqual(await readdir(cwd), [], `${what}: the copy that could not be flushed is gone`);
      await rm(join(tmp, fallback));
    }

    // When no directory works, the client says so instead of claiming a save.
    const link = await newLink({ kind: 'file', name, data });
    const sync = t.mock.method(handles, 'sync', failingSync);
    let result;
    try {
      result = await stHere(['receive', link], { fetch: fake.fetch });
    } finally {
      sync.mock.restore();
    }
    assert.equal(sync.mock.callCount(), 2);
    assert.equal(result.code, 1);
    assert.equal(result.stderr, `st: the sender named the file "${name}"\nst: the secret was fetched but the file could not be saved\n`);
    assert.deepEqual(await readdir(cwd), []);
    assert.deepEqual(await readdir(tmp), []);
  } finally {
    process.chdir(home);
  }
});
