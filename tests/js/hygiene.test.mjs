// What seal(), open(), makeLink(), parseLink() and sanitizeFileName() leave behind when they
// are done, and what the create page and the reference client leave behind when they have
// measured a secret against the limit of an instance.
//
// No test can look into memory. A test can keep hold of every buffer that this code hands to
// WebCrypto, takes from it, encodes or overwrites, and look at that buffer when the call is
// over: by then a key, a plaintext or the name of a file that the code owns has to be zero.
// The spies below do that. They call the real functions and change nothing.
//
// The spies see an array where it reaches one of those calls, and nowhere else. They cannot
// tell the array that held a key from a copy of it that is overwritten in its place, and an
// array that reaches none of the calls is not seen at all. So the last test of this file reads
// the source: it lists every line of crypto.mjs that names the bytes of a key, and fails when
// one of those lines changes or another line names them. That is a list and no proof: what
// decodeKey() and encodeKey() do with the bytes inside themselves is seen by the spies alone.
//
// A string cannot be overwritten in JavaScript, so for a text and for the 43 characters of a
// key there is nothing to look at here. What the reveal page does about those, and about the
// bytes of a file that it shows, is held by static.test.mjs and pages.test.mjs.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';

import { ClientError, send } from '../../examples/st.mjs';
import { contentProblem } from '../../web/assets/create.mjs';
import { CryptoError, makeLink, maxPlaintextBytes, open, parseLink, sanitizeFileName, seal, utf8Length } from '../../web/assets/crypto.mjs';
import { ROOT, WEB, b64url, buildFrame, fakeServer, hex, newKey, nodeSeal, utf8 } from './helpers.mjs';

const ID = '00112233445566778899aabbccddeeff';
const ORIGIN = 'https://secrets.example';
const isZero = (bytes) => bytes.every((byte) => byte === 0);

/**
 * Watches what crypto.mjs does with buffers, for the rest of the test `t`. `bytes` is always
 * the very buffer that the code used, and `held` is a copy of what was in it at that moment.
 *
 *   imports    every key given to crypto.subtle.importKey: {bytes, held, key}, `key` being the
 *              CryptoKey that came of it
 *   encrypted  every plaintext given to crypto.subtle.encrypt: {bytes, held, key}
 *   decrypted  every plaintext that crypto.subtle.decrypt gave out: {bytes, held, key}
 *   encoded    every array that a TextEncoder made: {text, bytes}
 *   zeroed     every Uint8Array that was filled with zeros: {bytes, held}
 *
 * `failing` names one of importKey and encrypt: that step then fails in place of doing its
 * work, after it was seen.
 */
function watch(t, { failing = null } = {}) {
  const seen = { imports: [], encrypted: [], decrypted: [], encoded: [], zeroed: [] };
  const { subtle } = globalThis.crypto;
  const real = {
    importKey: subtle.importKey,
    encrypt: subtle.encrypt,
    decrypt: subtle.decrypt,
    encode: TextEncoder.prototype.encode,
    fill: Uint8Array.prototype.fill,
  };
  const fails = (step) => (failing === step ? Promise.reject(new Error(`the test makes ${step} fail`)) : null);
  t.mock.method(subtle, 'importKey', async function importKey(format, bytes, ...rest) {
    const entry = { bytes, held: Uint8Array.from(bytes), key: null };
    seen.imports.push(entry);
    entry.key = await (fails('importKey') ?? real.importKey.call(this, format, bytes, ...rest));
    return entry.key;
  });
  t.mock.method(subtle, 'encrypt', function encrypt(algorithm, key, bytes) {
    seen.encrypted.push({ bytes, held: Uint8Array.from(bytes), key });
    return fails('encrypt') ?? real.encrypt.call(this, algorithm, key, bytes);
  });
  t.mock.method(subtle, 'decrypt', async function decrypt(algorithm, key, data) {
    const plain = await real.decrypt.call(this, algorithm, key, data);
    // A view of the buffer that the caller gets: what the caller writes into it shows here.
    seen.decrypted.push({ bytes: new Uint8Array(plain), held: new Uint8Array(plain.slice(0)), key });
    return plain;
  });
  t.mock.method(TextEncoder.prototype, 'encode', function encode(text) {
    const bytes = real.encode.call(this, text);
    seen.encoded.push({ text, bytes });
    return bytes;
  });
  t.mock.method(Uint8Array.prototype, 'fill', function fill(...values) {
    if (values.length === 1 && values[0] === 0) seen.zeroed.push({ bytes: this, held: Uint8Array.from(this) });
    return real.fill.apply(this, values);
  });
  return seen;
}

/**
 * Holds an array with the 32 bytes of `key` to have been overwritten since this was last
 * asked, and to be zero now. For the calls that decode a key and give its bytes to nobody:
 * the bytes are seen only at the moment they are overwritten.
 */
function keyWasOverwritten(seen, key, what) {
  const decoded = seen.zeroed.splice(0).filter((each) => hex(each.held) === hex(key.bytes));
  assert.ok(decoded.length > 0, `${what}: the decoded key is overwritten`);
  assert.ok(decoded.every((each) => isZero(each.bytes)), `${what}: the decoded key is zero afterwards`);
}

/**
 * Holds every array that a TextEncoder made since this was last asked to be zero now, and each
 * of `texts` to be among what was encoded. For a secret text, for the name of a file and for
 * the text of a key: the strings themselves stay as they are.
 */
function nothingEncodedIsLeft(seen, texts, what) {
  const made = seen.encoded.splice(0);
  for (const text of texts) {
    assert.ok(made.some((each) => each.text === text), `${what}: a text of ${text.length} characters was encoded, as the test expects`);
  }
  const left = made.filter((each) => !isZero(each.bytes));
  assert.equal(left.length, 0, `${what}: ${left.length} of the ${made.length} arrays that the encoder made are not zero afterwards`);
}

/** The same key spelled with a last character that no encoder writes: it decodes to the same 32 bytes. */
function spelledOtherwise(key) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  return key.text.slice(0, 42) + alphabet[alphabet.indexOf(key.text[42]) + 1];
}

const rejectsWith = (promise, code) => assert.rejects(promise, (error) => error instanceof CryptoError && error.code === code);

test('seal() overwrites its key bytes, its frame and its copy of the text', async (t) => {
  const seen = watch(t);
  const text = 'a text that must not linger';
  const { blob, key } = await seal({ kind: 'text', text });

  assert.equal(seen.imports.length, 1, 'the key is given to WebCrypto once');
  assert.equal(b64url(seen.imports[0].held), key, 'and it is the key of the link');
  assert.ok(isZero(seen.imports[0].bytes), 'the key bytes are zero afterwards');

  assert.equal(seen.encrypted.length, 1);
  assert.equal(hex(seen.encrypted[0].held), hex(buildFrame({ kind: 0, data: utf8(text) })), 'what is encrypted is the frame');
  assert.ok(isZero(seen.encrypted[0].bytes), 'the frame is zero afterwards');
  nothingEncodedIsLeft(seen, [text], 'seal() of a text');

  // What was handed out is not touched: it is the ciphertext, and it still opens.
  assert.deepEqual(await open(blob, key), { kind: 'text', text });
});

test('seal() of a file overwrites its key bytes, its frame and its copies of the name, and leaves the bytes of the file to their owner', async (t) => {
  const seen = watch(t);
  const data = Uint8Array.from({ length: 1500 }, (_, i) => (i % 255) + 1);
  const before = hex(data);
  const { key } = await seal({ kind: 'file', name: 'notes.txt', data });

  assert.equal(b64url(seen.imports[0].held), key);
  assert.ok(isZero(seen.imports[0].bytes), 'the key bytes are zero afterwards');
  assert.equal(hex(seen.encrypted[0].held), hex(buildFrame({ kind: 1, name: utf8('notes.txt'), data })));
  assert.ok(isZero(seen.encrypted[0].bytes), 'the frame is zero afterwards');
  // The name is encrypted with the file. It was encoded for the frame, and to be measured.
  nothingEncodedIsLeft(seen, ['notes.txt'], 'seal() of a file');
  // The caller gave these bytes and may still need them: the create page overwrites them itself.
  assert.equal(hex(data), before, 'the bytes of the file are as they were');
});

// Whichever of its two steps in WebCrypto fails: by then the key is made and the frame is built.
for (const failing of ['importKey', 'encrypt']) {
  test(`seal() overwrites its key bytes, its frame and its copy of the text also when ${failing} fails`, async (t) => {
    const seen = watch(t, { failing });
    const text = 'sealed by nobody';
    await assert.rejects(seal({ kind: 'text', text }), { message: `the test makes ${failing} fail` });

    assert.equal(seen.imports.length, 1);
    assert.ok(isZero(seen.imports[0].bytes), 'the key bytes are zero afterwards');
    // Where the key could not be imported, the frame never got as far as WebCrypto. It is
    // found among what was overwritten.
    const frame = seen.zeroed.filter((each) => hex(each.held) === hex(buildFrame({ kind: 0, data: utf8(text) })));
    assert.ok(frame.length > 0, 'the frame is overwritten');
    assert.ok(frame.every((each) => isZero(each.bytes)), 'the frame is zero afterwards');
    nothingEncodedIsLeft(seen, [text], `seal() when ${failing} fails`);
  });
}

test('open() overwrites its key bytes, the decrypted frame and its copy of the name', async (t) => {
  const text = 'read once, then gone from here';
  const data = Uint8Array.from({ length: 1500 }, (_, i) => (i % 255) + 1);
  const sealedText = await seal({ kind: 'text', text });
  const sealedFile = await seal({ kind: 'file', name: 'notes.txt', data });
  const seen = watch(t);

  assert.deepEqual(await open(sealedText.blob, sealedText.key), { kind: 'text', text });
  assert.equal(seen.imports.length, 1, 'the key is given to WebCrypto once');
  assert.equal(b64url(seen.imports[0].held), sealedText.key);
  assert.ok(isZero(seen.imports[0].bytes), 'the key bytes are zero afterwards');
  assert.equal(seen.decrypted.length, 1);
  assert.equal(hex(seen.decrypted[0].held), hex(buildFrame({ kind: 0, data: utf8(text) })), 'what was decrypted is the frame');
  assert.ok(isZero(seen.decrypted[0].bytes), 'the frame is zero afterwards');
  nothingEncodedIsLeft(seen, [], 'open() of a text');

  // The bytes of a file are handed out as a copy, which is the caller's from then on.
  const item = await open(sealedFile.blob, sealedFile.key);
  assert.ok(isZero(seen.imports[1].bytes), 'the key bytes are zero afterwards');
  assert.equal(hex(seen.decrypted[1].held), hex(buildFrame({ kind: 1, name: utf8('notes.txt'), data })));
  assert.ok(isZero(seen.decrypted[1].bytes), 'the frame is zero afterwards');
  assert.equal(hex(item.data), hex(data), 'what was handed out is whole');
  // The name is handed out as a string. The copy that was encoded to measure it is zero.
  assert.equal(item.name, 'notes.txt');
  nothingEncodedIsLeft(seen, ['notes.txt'], 'open() of a file');
});

test('open() overwrites them also when it refuses the blob', async (t) => {
  const { blob } = await seal({ kind: 'text', text: 'not for this key' });
  const seen = watch(t);

  // A key that does not fit: it was imported, and nothing was decrypted.
  const wrong = newKey();
  await rejectsWith(open(blob, wrong.text), 'corrupt');
  assert.equal(hex(seen.imports[0].held), hex(wrong.bytes));
  assert.ok(isZero(seen.imports[0].bytes), 'the key bytes are zero after a failed decryption');
  assert.equal(seen.decrypted.length, 0);

  // A frame that decrypts and breaks the rules of the format: it was plaintext all the same.
  const key = newKey();
  const frame = buildFrame({ kind: 7, data: utf8('of no kind that the format has') });
  await rejectsWith(open(nodeSeal(frame, key.bytes, new Uint8Array(12).fill(5)), key.text), 'corrupt');
  assert.ok(isZero(seen.imports[1].bytes), 'the key bytes are zero after a frame was refused');
  assert.equal(hex(seen.decrypted[0].held), hex(frame));
  assert.ok(isZero(seen.decrypted[0].bytes), 'a frame that was refused is zero afterwards');

  // Refused for its looks, before any decryption: the key was decoded by then all the same.
  seen.zeroed.length = 0;
  const unknown = nodeSeal(frame, key.bytes, new Uint8Array(12), { version: 2, aad: Uint8Array.of(2) });
  for (const [refused, code] of [[unknown, 'bad_version'], [blob.subarray(0, 28), 'corrupt'], [new Uint8Array(0), 'corrupt'], ['not bytes', 'corrupt']]) {
    await rejectsWith(open(refused, key.text), code);
    keyWasOverwritten(seen, key, `open() of a blob that is refused as ${code}`);
  }
});

test('open() overwrites the key bytes when the key cannot be imported', async (t) => {
  const { blob, key } = await seal({ kind: 'text', text: 'never decrypted' });
  const seen = watch(t, { failing: 'importKey' });
  await rejectsWith(open(blob, key), 'corrupt');
  assert.equal(b64url(seen.imports[0].held), key);
  assert.ok(isZero(seen.imports[0].bytes));
});

test('the AES key of seal() can only encrypt, the one of open() can only decrypt, and neither can be exported', async (t) => {
  const seen = watch(t);
  const { blob, key } = await seal({ kind: 'text', text: 'under a key that stays inside WebCrypto' });
  await open(blob, key);
  assert.equal(seen.imports.length, 2);
  const [sealing, opening] = seen.imports.map((each) => each.key);
  for (const [what, aesKey, usage] of [['seal()', sealing, 'encrypt'], ['open()', opening, 'decrypt']]) {
    assert.equal(aesKey.type, 'secret', what);
    assert.deepEqual(aesKey.algorithm, { name: 'AES-GCM', length: 256 }, what);
    assert.deepEqual(aesKey.usages, [usage], `${what}: the key has the one use that it is needed for`);
    assert.equal(aesKey.extractable, false, `${what}: the key cannot be exported`);
    await assert.rejects(globalThis.crypto.subtle.exportKey('raw', aesKey), DOMException, `${what}: WebCrypto does not give the key out`);
  }
  // These two did the work: nothing was encrypted or decrypted under another key object.
  assert.ok(seen.encrypted.length === 1 && seen.encrypted[0].key === sealing);
  assert.ok(seen.decrypted.length === 1 && seen.decrypted[0].key === opening);
});

test('makeLink() and parseLink() overwrite the key bytes that they decode, and the text with the key in it that they hash', async (t) => {
  const key = newKey();
  const seen = watch(t);
  // The check value is a hash over this text. Its encoded form holds the 43 characters of the key.
  const hashed = `${ID}.${key.text}`;

  const link = await makeLink(ORIGIN, ID, key.text);
  keyWasOverwritten(seen, key, 'makeLink()');
  nothingEncodedIsLeft(seen, [hashed], 'makeLink()');
  assert.deepEqual(await parseLink(link), { id: ID, key: key.text });
  keyWasOverwritten(seen, key, 'parseLink()');
  nothingEncodedIsLeft(seen, [hashed], 'parseLink()');

  // A link with a wrong check value is refused after its key was decoded and its text hashed.
  const wrongCheck = link.slice(0, -4) + (link.endsWith('0000') ? '1111' : '0000');
  assert.equal(await parseLink(wrongCheck), null);
  keyWasOverwritten(seen, key, 'parseLink() of a link with a wrong check value');
  nothingEncodedIsLeft(seen, [hashed], 'parseLink() of a link with a wrong check value');
});

test('the text with the key in it is overwritten also when it cannot be hashed', async (t) => {
  const key = newKey();
  const link = await makeLink(ORIGIN, ID, key.text);
  const seen = watch(t);
  t.mock.method(globalThis.crypto.subtle, 'digest', () => Promise.reject(new Error('the test makes digest fail')));
  await assert.rejects(makeLink(ORIGIN, ID, key.text), { message: 'the test makes digest fail' });
  nothingEncodedIsLeft(seen, [`${ID}.${key.text}`], 'makeLink() when the hash fails');
  await assert.rejects(parseLink(link), { message: 'the test makes digest fail' });
  nothingEncodedIsLeft(seen, [`${ID}.${key.text}`], 'parseLink() when the hash fails');
});

test('a key in a spelling that is refused is overwritten as well', async (t) => {
  // The last character of a key carries two bits that mean nothing. With one of them set the
  // text decodes to the 32 bytes of the key and is refused: those bytes are a key all the same.
  const key = newKey();
  const other = spelledOtherwise(key);
  assert.equal(hex(Buffer.from(other, 'base64url')), hex(key.bytes));
  const { blob } = await seal({ kind: 'text', text: 'refused for its spelling' });
  const seen = watch(t);

  await rejectsWith(makeLink(ORIGIN, ID, other), 'bad_link');
  keyWasOverwritten(seen, key, 'makeLink() with a key in another spelling');
  assert.equal(await parseLink(`${ORIGIN}/s#1.${ID}.${other}.0000`), null);
  keyWasOverwritten(seen, key, 'parseLink() with a key in another spelling');
  await rejectsWith(open(blob, other), 'bad_link');
  keyWasOverwritten(seen, key, 'open() with a key in another spelling');
});

test('sanitizeFileName() leaves no encoded copy of a name, also of one that it has to shorten', (t) => {
  const seen = watch(t);
  // A name is encoded to be measured: once if it has no more than 100 characters, and a
  // longer one after it was cut to 100, and again for every character that is cut after that.
  assert.equal(sanitizeFileName('notes.txt'), 'notes.txt');
  nothingEncodedIsLeft(seen, ['notes.txt'], 'a name that fits');

  // 120 characters of three bytes each and an extension: cut to 100 characters, which are 292
  // bytes, and then to the 87 characters that fit in 255 bytes.
  const long = `${'\u{6587}'.repeat(120)}.txt`;
  const hundred = `${'\u{6587}'.repeat(96)}.txt`;
  const cut = `${'\u{6587}'.repeat(83)}.txt`;
  assert.equal(sanitizeFileName(long), cut);
  nothingEncodedIsLeft(seen, [hundred, cut], 'a name that is shortened');
});

// A text is measured against the limit of an instance before it is sealed, and so is the name
// of a file, which takes room beside the file's bytes. To be measured in bytes, each is encoded
// once more, outside seal(): by utf8Length() of crypto.mjs, which overwrites what it encoded.
// The tests below hold that for the function, for the create page and for the reference
// client, and the test after them holds that neither has an encoder of its own.

test('utf8Length() leaves no encoded copy of what it measures', (t) => {
  const seen = watch(t);
  for (const text of ['a text that is only measured', 'notes.txt', '\u{79D8}\u{5BC6} \u{1F510}']) {
    assert.equal(utf8Length(text), utf8(text).length);
    nothingEncodedIsLeft(seen, [text], 'utf8Length()');
  }
});

test('the create page leaves no encoded copy of a text or of a file name that it measures', (t) => {
  const seen = watch(t);
  const limit = maxPlaintextBytes(29 + 2048);
  assert.equal(limit, 2042);

  const fits = 'a text that the form may send';
  assert.equal(contentProblem({ kind: 'text', text: fits }, limit), null);
  nothingEncodedIsLeft(seen, [fits], 'contentProblem() of a text that fits');
  // 1,022 characters of two bytes: within the limit by its characters, and over it in bytes.
  const tooLong = '\u{E9}'.repeat(1022);
  assert.match(contentProblem({ kind: 'text', text: tooLong }, limit), /too long/);
  nothingEncodedIsLeft(seen, [tooLong], 'contentProblem() of a text that is too long');

  // Of a file the page has the name and the size. The name is encoded to be measured.
  assert.equal(contentProblem({ kind: 'file', file: { name: 'notes.txt', size: 100 } }, limit), null);
  nothingEncodedIsLeft(seen, ['notes.txt'], 'contentProblem() of a file that fits');
  assert.match(contentProblem({ kind: 'file', file: { name: 'notes.txt', size: 5000 } }, limit), /too large/);
  nothingEncodedIsLeft(seen, ['notes.txt'], 'contentProblem() of a file that is too large');
});

test('the reference client leaves no encoded copy of a text or of a file name that it measures', async (t) => {
  const server = fakeServer({ max_bytes: 29 + 2048 });
  const options = { fetch: server.fetch };
  const tooLarge = (error) => error instanceof ClientError && error.code === 'too_large';
  // An address in plain HTTP. The client asks no https address for anything while the
  // environment switches the checking of certificates off (NODE_TLS_REJECT_UNAUTHORIZED=0), as
  // some environments do, and this test is not about that.
  const instance = 'http://secrets.example';
  const seen = watch(t);

  // Refused for its size, before anything is sealed: all that was encoded was encoded to be
  // measured.
  const tooLong = '\u{E9}'.repeat(1022);
  await assert.rejects(send(instance, { kind: 'text', text: tooLong }, options), tooLarge);
  nothingEncodedIsLeft(seen, [tooLong], 'send() of a text that is too long');
  await assert.rejects(send(instance, { kind: 'file', name: 'notes.txt', data: new Uint8Array(5000) }, options), tooLarge);
  nothingEncodedIsLeft(seen, ['notes.txt'], 'send() of a file that is too large');
  assert.equal(seen.imports.length, 0, 'nothing was sealed');
  assert.equal(server.store.size, 0);

  // Sent: measured first, then sealed, and the link made.
  const text = 'a text that the client sends';
  await send(instance, { kind: 'text', text }, options);
  nothingEncodedIsLeft(seen, [text], 'send() of a text');
  await send(instance, { kind: 'file', name: 'notes.txt', data: Uint8Array.of(1, 2, 3) }, options);
  nothingEncodedIsLeft(seen, ['notes.txt'], 'send() of a file');
  assert.equal(server.store.size, 2);
});

test('the pages and the reference client have one encoder between them, the one of crypto.mjs', () => {
  // An array that another encoder made would be a copy of a text that nothing overwrites, and
  // the spies see it only where a test happens to make the call. So the source is read, without
  // its comments: the one encoder is made in crypto.mjs, and no other module names one.
  const modules = readdirSync(join(WEB, 'assets'))
    .filter((name) => name.endsWith('.mjs'))
    .map((name) => join(WEB, 'assets', name));
  assert.ok(modules.length >= 6);
  for (const path of [...modules, join(ROOT, 'examples', 'st.mjs')]) {
    const code = readFileSync(path, 'utf8').replace(/\s*\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
    const naming = code.split('\n').map((line) => line.trim()).filter((line) => /TextEncoder|encodeInto/.test(line));
    const expected = path.endsWith(join('assets', 'crypto.mjs')) ? ['const utf8 = new TextEncoder();'] : [];
    assert.deepEqual(naming, expected, relative(ROOT, path));
  }
});

test('crypto.mjs has the bytes of a key in the lines listed here, and in no other', () => {
  // What the spies cannot see is read from the source, without its comments. These are all
  // the lines that name the bytes of a key, or the function that decodes them. One more would
  // be a second holder of the bytes, a copy of them, or a decoded key that nothing overwrites.
  const code = readFileSync(join(WEB, 'assets', 'crypto.mjs'), 'utf8').replace(/\s*\/\/.*$/gm, '');
  const naming = code.split('\n').map((line) => line.trim()).filter((line) => /\b(?:keyBytes|decodeKey)\b/.test(line));
  assert.deepEqual(naming, [
    // seal(): made, filled at random, given to WebCrypto, written out as the text for the link, overwritten.
    'const keyBytes = new Uint8Array(KEY_BYTES);',
    'crypto.getRandomValues(keyBytes);',
    "const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);",
    'return { blob, key: encodeKey(keyBytes) };',
    'keyBytes.fill(0);',
    // open(): decoded, given to WebCrypto, overwritten.
    'const keyBytes = decodeKey(key);',
    "const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);",
    'keyBytes.fill(0);',
    // makeLink() and parseLink(): decoded to see that the key is one, and overwritten in that same statement.
    'decodeKey(key).fill(0);',
    'decodeKey(key).fill(0);',
    'function decodeKey(text) {',
  ]);
});
