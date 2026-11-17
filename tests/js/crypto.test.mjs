// seal() and open(): round trips, the exact byte layout, fixed vectors made by an independent
// implementation, and every way a blob must be refused.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import * as cryptoModule from '../../web/assets/crypto.mjs';
import { CryptoError, maxPlaintextBytes, open, seal, utf8Length } from '../../web/assets/crypto.mjs';
import { b64url, buildFrame, hex, newKey, nodeOpen, nodeSeal, unb64url, unhex, utf8 } from './helpers.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

const rejectsWith = (promise, code) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof CryptoError, `expected a CryptoError, got ${error?.name}`);
    assert.equal(error.code, code);
    assert.equal(error.message, code, 'the message carries only the code');
    return true;
  });

/** A blob encrypted with node:crypto under a new key, from a hand-made frame. */
function handMade(frame, options) {
  const key = newKey();
  const iv = Uint8Array.from({ length: 12 }, (_, i) => i + 1);
  return { blob: nodeSeal(frame, key.bytes, iv, options), key: key.text };
}

test('the module exports exactly its documented interface', () => {
  assert.deepEqual(Object.keys(cryptoModule).sort(), [
    'CryptoError',
    'makeLink',
    'maxPlaintextBytes',
    'open',
    'parseLink',
    'sanitizeFileName',
    'seal',
    'utf8Length',
  ]);
});

test('text round trips exactly', async () => {
  const texts = [
    'hunter2',
    '',
    ' leading and trailing spaces ',
    'line one\nline two\r\n\ttabbed',
    'p\u{E4}ssw\u{F6}rd \u{2713} \u{79D8}\u{5BC6} \u{1F510}',
    '\u{FEFF}starts with a byte-order mark',
    'a'.repeat(5000),
  ];
  for (const text of texts) {
    const { blob, key } = await seal({ kind: 'text', text });
    assert.deepEqual(await open(blob, key), { kind: 'text', text });
  }
});

test('files round trip exactly, with their names', async () => {
  const everyByte = Uint8Array.from({ length: 256 }, (_, i) => i);
  const cases = [
    { name: 'notes.txt', data: everyByte },
    { name: 'r\u{E9}sum\u{E9} \u{1F600}.pdf', data: utf8('%PDF-1.7') },
    { name: 'empty.bin', data: new Uint8Array(0) },
    { name: 'big.bin', data: Uint8Array.from({ length: 70000 }, (_, i) => (i * 31) % 251) },
  ];
  for (const { name, data } of cases) {
    const before = data.slice();
    const { blob, key } = await seal({ kind: 'file', name, data });
    const item = await open(blob, key);
    assert.equal(item.kind, 'file');
    assert.equal(item.name, name);
    assert.ok(item.data instanceof Uint8Array);
    assert.deepEqual(hex(item.data), hex(before));
    assert.deepEqual(hex(data), hex(before), 'seal() leaves the caller\u{2019}s bytes alone');
  }
});

test('open() accepts an ArrayBuffer as well as a Uint8Array', async () => {
  const { blob, key } = await seal({ kind: 'text', text: 'from a fetch' });
  const copy = blob.buffer.slice(blob.byteOffset, blob.byteOffset + blob.byteLength);
  assert.deepEqual(await open(copy, key), { kind: 'text', text: 'from a fetch' });
});

test('the frame is padded to a multiple of 1024 and the blob is 29 bytes longer', async () => {
  for (const size of [0, 1, 17, 1017, 1018, 1019, 2042, 2043, 5000]) {
    const { blob } = await seal({ kind: 'text', text: 'x'.repeat(size) });
    const frameBytes = Math.ceil((6 + size) / 1024) * 1024;
    assert.equal(blob.length, 29 + frameBytes, `text of ${size} bytes`);
    assert.equal((blob.length - 29) % 1024, 0);
  }
  // Files: the name is stored as it is given here (none of these is changed by the sanitiser)
  // and counts toward the frame. 85 three-byte characters are 255 bytes, the most the one
  // length byte can say; 43 of them are 129 bytes, just past where a signed byte would wrap.
  const longest = '\u{6F22}'.repeat(85);
  const cases = [
    ['n'.repeat(9), 0],
    ['n'.repeat(9), 1009],
    ['n'.repeat(9), 1010],
    ['\u{6F22}'.repeat(43), 889],
    ['\u{6F22}'.repeat(43), 890],
    [longest, 0],
    [longest, 763],
    [longest, 764],
    [longest, 3000],
  ];
  for (const [name, size] of cases) {
    const stored = utf8(name);
    const data = Uint8Array.from({ length: size }, (_, i) => (i * 5 + 1) % 256);
    const { blob, key } = await seal({ kind: 'file', name, data });
    const what = `a name of ${stored.length} bytes with ${size} bytes of data`;
    assert.equal(blob.length, 29 + Math.ceil((6 + stored.length + size) / 1024) * 1024, what);
    // The frame itself, read with the independent implementation.
    const frame = nodeOpen(blob, unb64url(key));
    assert.equal(frame[1], stored.length, `${what}: the length byte`);
    assert.equal(hex(frame.subarray(2, 2 + stored.length)), hex(stored), `${what}: the name`);
    assert.equal(hex(frame), hex(buildFrame({ kind: 1, name: stored, data })), what);
    const item = await open(blob, key);
    assert.equal(item.name, name, what);
    assert.equal(hex(item.data), hex(data), what);
  }
  assert.equal(utf8(longest).length, 255);
  // Short secrets of different lengths are indistinguishable by size.
  const a = await seal({ kind: 'text', text: 'pw' });
  const b = await seal({ kind: 'text', text: 'a much longer password than the other one' });
  assert.equal(a.blob.length, b.blob.length);
});

test('the key and the IV are exactly what crypto.getRandomValues gave, and nothing else is random', async (t) => {
  // A stand-in random source with known output. If seal() took its key or IV from anywhere
  // else, or used only part of these bytes, the blob below could not come out the same.
  const keyBytes = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) % 256);
  const iv = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);
  const supplies = [keyBytes, iv];
  const asked = [];
  t.mock.method(globalThis.crypto, 'getRandomValues', (array) => {
    asked.push({ type: array.constructor.name, length: array.length });
    const supply = supplies[asked.length - 1];
    if (supply === undefined || supply.length !== array.length) throw new Error('test: an unexpected request for random bytes');
    array.set(supply);
    return array;
  });

  const text = 'the same bytes in, the same blob out';
  const sealedText = await seal({ kind: 'text', text });
  assert.deepEqual(asked, [{ type: 'Uint8Array', length: 32 }, { type: 'Uint8Array', length: 12 }], 'one request for the key, one for the IV');
  assert.equal(sealedText.key, b64url(keyBytes));
  assert.equal(hex(sealedText.blob.subarray(1, 13)), hex(iv));
  assert.equal(hex(sealedText.blob), hex(nodeSeal(buildFrame({ kind: 0, data: utf8(text) }), keyBytes, iv)));

  // Every call asks again: the same two requests, never bytes kept from an earlier call.
  asked.length = 0;
  const data = Uint8Array.from({ length: 1500 }, (_, i) => i % 256);
  const sealedFile = await seal({ kind: 'file', name: 'report.pdf', data });
  assert.deepEqual(asked, [{ type: 'Uint8Array', length: 32 }, { type: 'Uint8Array', length: 12 }]);
  assert.equal(sealedFile.key, b64url(keyBytes));
  assert.equal(hex(sealedFile.blob), hex(nodeSeal(buildFrame({ kind: 1, name: utf8('report.pdf'), data }), keyBytes, iv)));
});

test('every blob starts with the version byte, and no key or IV is ever reused', async () => {
  const keys = new Set();
  const ivs = new Set();
  const blobs = new Set();
  for (let i = 0; i < 64; i += 1) {
    const { blob, key } = await seal({ kind: 'text', text: 'the same input every time' });
    assert.equal(blob[0], 0x01);
    assert.match(key, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(unb64url(key).length, 32);
    keys.add(key);
    ivs.add(hex(blob.subarray(1, 13)));
    blobs.add(hex(blob));
  }
  assert.equal(keys.size, 64);
  assert.equal(ivs.size, 64);
  assert.equal(blobs.size, 64);
});

test('fixed vectors made with node:crypto open to the expected items', async () => {
  assert.ok(vectors.blobs.length >= 6);
  for (const vector of vectors.blobs) {
    const item = await open(unhex(vector.blob_hex), vector.key);
    if (vector.item.kind === 'text') {
      assert.deepEqual(item, vector.item, vector.name);
    } else {
      assert.equal(item.kind, 'file', vector.name);
      assert.equal(item.name, vector.item.name, vector.name);
      assert.equal(hex(item.data), vector.item.data_hex, vector.name);
    }
  }
});

test('the fixed vectors are exactly what node:crypto produces from their stated inputs', () => {
  for (const vector of vectors.blobs) {
    assert.equal(b64url(unhex(vector.key_hex)), vector.key, vector.name);
    const frame =
      vector.item.kind === 'text'
        ? buildFrame({ kind: 0, data: utf8(vector.item.text) })
        : buildFrame({ kind: 1, name: utf8(vector.stored_name), data: unhex(vector.item.data_hex) });
    assert.equal(frame.length, vector.frame_bytes, vector.name);
    assert.equal(hex(nodeSeal(frame, unhex(vector.key_hex), unhex(vector.iv_hex))), vector.blob_hex, vector.name);
  }
});

test('a blob from seal() decrypts with node:crypto to the documented frame, byte for byte', async () => {
  const text = 'cross-checked \u{2713}';
  const sealedText = await seal({ kind: 'text', text });
  assert.equal(
    hex(nodeOpen(sealedText.blob, unb64url(sealedText.key))),
    hex(buildFrame({ kind: 0, data: utf8(text) })),
  );

  const data = Uint8Array.from({ length: 1500 }, (_, i) => 255 - (i % 256));
  const sealedFile = await seal({ kind: 'file', name: 'report.pdf', data });
  assert.equal(
    hex(nodeOpen(sealedFile.blob, unb64url(sealedFile.key))),
    hex(buildFrame({ kind: 1, name: utf8('report.pdf'), data })),
  );
});

test('seal() stores a file name already sanitised', async () => {
  const { blob, key } = await seal({ kind: 'file', name: '../../etc/pass\u{202E}wd', data: Uint8Array.of(1) });
  const frame = nodeOpen(blob, unb64url(key));
  assert.equal(Buffer.from(frame.subarray(2, 2 + frame[1])).toString('utf8'), 'etcpasswd');

  // A hyphen at the start and a run of blanks go the same way, before the name is encrypted.
  const option = await seal({ kind: 'file', name: `-rf  \u{A0}\u{3164} notes.txt`, data: Uint8Array.of(1) });
  const stored = nodeOpen(option.blob, unb64url(option.key));
  assert.equal(Buffer.from(stored.subarray(2, 2 + stored[1])).toString('utf8'), 'rf notes.txt');
});

test('a flipped bit anywhere in the blob is refused', async () => {
  const { blob, key } = await seal({ kind: 'text', text: 'tamper with me' });
  const flipped = (index, bit) => {
    const copy = blob.slice();
    copy[index] ^= 1 << bit;
    return copy;
  };
  for (let bit = 0; bit < 8; bit += 1) {
    await rejectsWith(open(flipped(0, bit), key), 'bad_version');
  }
  const last = blob.length - 1;
  const places = {
    iv: [1, 6, 12],
    ciphertext: [13, 14, 500, last - 16],
    tag: [last - 15, last - 7, last],
  };
  for (const [part, indexes] of Object.entries(places)) {
    for (const index of indexes) {
      for (const bit of [0, 7]) {
        await rejectsWith(open(flipped(index, bit), key), 'corrupt');
      }
    }
    assert.ok(indexes.length > 0, part);
  }
  assert.deepEqual(await open(blob, key), { kind: 'text', text: 'tamper with me' }, 'the untouched blob still opens');
});

test('a wrong key is refused with the same code as tampering', async () => {
  const { blob, key } = await seal({ kind: 'text', text: 'not for you' });
  const other = await seal({ kind: 'text', text: 'not for you' });
  assert.notEqual(other.key, key);
  await rejectsWith(open(blob, other.key), 'corrupt');
  await rejectsWith(open(blob, newKey().text), 'corrupt');
});

test('a malformed key is refused before anything else', async () => {
  const { blob, key } = await seal({ kind: 'text', text: 'key shapes' });
  const nonCanonical = key.slice(0, 42) + 'B'; // stray bits in the last character
  assert.notEqual(nonCanonical, key);
  const bad = [
    '',
    key.slice(0, 42),
    `${key}A`,
    `${key}=`,
    key.replace(/.$/, '+'),
    key.replace(/.$/, '/'),
    key.replace(/^./, ' '),
    nonCanonical,
    null,
    undefined,
    42,
    unb64url(key),
  ];
  for (const candidate of bad) {
    await rejectsWith(open(blob, candidate), 'bad_link');
  }
});

test('a truncated or extended blob is refused', async () => {
  const { blob, key } = await seal({ kind: 'text', text: 'cut short' });
  assert.equal(blob.length, 1053);
  await rejectsWith(open(new Uint8Array(0), key), 'corrupt');
  for (const length of [1, 2, 12, 13, 28, 29, 30, 45, 1024, 1037, 1052]) {
    await rejectsWith(open(blob.subarray(0, length), key), 'corrupt');
  }
  const longer = new Uint8Array(blob.length + 1);
  longer.set(blob);
  await rejectsWith(open(longer, key), 'corrupt');
  const padded = new Uint8Array(blob.length + 1024);
  padded.set(blob);
  await rejectsWith(open(padded, key), 'corrupt');
});

test('something that is not bytes is refused', async () => {
  const { blob, key } = await seal({ kind: 'text', text: 'types' });
  for (const notBytes of [null, undefined, 'a string', hex(blob), Array.from(blob), { length: 1053 }]) {
    await rejectsWith(open(notBytes, key), 'corrupt');
  }
});

test('an unknown version is refused before decrypting', async () => {
  const frame = buildFrame({ kind: 0, data: utf8('from the future') });
  // These authenticate under their own version byte: only the version check can refuse them.
  for (const version of [0, 2, 3, 255]) {
    const { blob, key } = handMade(frame, { version, aad: Uint8Array.of(version) });
    await rejectsWith(open(blob, key), 'bad_version');
  }
  const { blob, key } = handMade(frame);
  assert.deepEqual(await open(blob, key), { kind: 'text', text: 'from the future' }, 'the same frame as version 1 opens');
});

test('the version byte is authenticated as additional data', async () => {
  const frame = buildFrame({ kind: 0, data: utf8('aad') });
  // Blobs that carry version byte 1 but were sealed with other additional data, or with none.
  for (const aad of [null, new Uint8Array(0), Uint8Array.of(0), Uint8Array.of(2), Uint8Array.of(1, 1)]) {
    const { blob, key } = handMade(frame, { version: 1, aad });
    await rejectsWith(open(blob, key), 'corrupt');
  }
});

test('an unknown kind is refused', async () => {
  for (const kind of [2, 3, 0x7f, 0x80, 255]) {
    const { blob, key } = handMade(buildFrame({ kind, data: utf8('what am I') }));
    await rejectsWith(open(blob, key), 'corrupt');
  }
});

test('a frame whose length is not a multiple of 1024 is refused', async () => {
  for (const frameLength of [0, 6, 16, 1000, 1023, 1025, 1536, 2047]) {
    const frame = frameLength === 0 ? new Uint8Array(0) : buildFrame({ kind: 0, data: utf8('x'), frameLength: Math.max(frameLength, 7) });
    const { blob, key } = handMade(frame);
    await rejectsWith(open(blob, key), 'corrupt');
  }
});

test('non-zero padding is refused', async () => {
  const data = utf8('padded');
  const end = 6 + data.length;
  for (const index of [end, end + 1, 512, 1023]) {
    for (const value of [1, 0x80, 0xff]) {
      const frame = buildFrame({ kind: 0, data });
      frame[index] = value;
      const { blob, key } = handMade(frame);
      await rejectsWith(open(blob, key), 'corrupt');
    }
  }
  // The same in the second block of a longer frame, and for a file.
  const long = buildFrame({ kind: 1, name: utf8('f.bin'), data: new Uint8Array(1500) });
  long[2047] = 1;
  const sealed = handMade(long);
  await rejectsWith(open(sealed.blob, sealed.key), 'corrupt');
});

test('a length that overruns the frame is refused', async () => {
  const data = utf8('short');
  for (const dataLength of [1019, 1020, 2048, 0x7fffffff, 0xffffffff]) {
    const { blob, key } = handMade(buildFrame({ kind: 0, data, dataLength }));
    await rejectsWith(open(blob, key), 'corrupt');
  }
  // A file whose name and data lengths together run past the end.
  const name = utf8('n'.repeat(255));
  const overrun = handMade(buildFrame({ kind: 1, name, data, dataLength: 1024 - 6 - 255 + 1 }));
  await rejectsWith(open(overrun.blob, overrun.key), 'corrupt');
  // The largest honest length is fine: content that fills the frame exactly.
  const full = handMade(buildFrame({ kind: 0, data: utf8('z'.repeat(1018)) }));
  assert.equal((await open(full.blob, full.key)).text.length, 1018);
});

test('invalid UTF-8 is refused, in text and in a file name', async () => {
  const invalid = [
    Uint8Array.of(0xff),
    Uint8Array.of(0x61, 0x80),
    Uint8Array.of(0xe2, 0x82), // cut off in the middle of a character
    Uint8Array.of(0xc0, 0xaf), // overlong form of "/"
    Uint8Array.of(0xed, 0xa0, 0x80), // a UTF-16 surrogate
    Uint8Array.of(0xf4, 0x90, 0x80, 0x80), // beyond U+10FFFF
  ];
  for (const bytes of invalid) {
    const asText = handMade(buildFrame({ kind: 0, data: bytes }));
    await rejectsWith(open(asText.blob, asText.key), 'corrupt');
    const asName = handMade(buildFrame({ kind: 1, name: bytes, data: utf8('fine') }));
    await rejectsWith(open(asName.blob, asName.key), 'corrupt');
  }
  // Bytes that are not text are fine as file content.
  const asData = handMade(buildFrame({ kind: 1, name: utf8('raw.bin'), data: Uint8Array.of(0xff, 0xc0, 0xaf) }));
  assert.equal(hex((await open(asData.blob, asData.key)).data), 'ffc0af');
});

test('a name on a text item is refused', async () => {
  const withName = handMade(buildFrame({ kind: 0, name: utf8('x.txt'), data: utf8('text with a name') }));
  await rejectsWith(open(withName.blob, withName.key), 'corrupt');
  const lengthOnly = handMade(buildFrame({ kind: 0, data: utf8('abcdef'), nameLength: 1 }));
  await rejectsWith(open(lengthOnly.blob, lengthOnly.key), 'corrupt');
});

test('hand-made frames that follow the rules are accepted', async () => {
  // A file without a name gets the fallback name.
  const unnamed = handMade(buildFrame({ kind: 1, data: Uint8Array.of(9, 8, 7) }));
  const item = await open(unnamed.blob, unnamed.key);
  assert.equal(item.name, 'download.bin');
  assert.equal(hex(item.data), '090807');

  // A stored name is sanitised on the way out, whatever the sender put in it.
  const hostile = handMade(buildFrame({ kind: 1, name: utf8('..\\..\\Start Menu\\run\u{202E}cod.exe'), data: Uint8Array.of(1) }));
  assert.equal((await open(hostile.blob, hostile.key)).name, 'Start Menuruncod.exe');

  // A name that a shell would read as an option, and a run of blanks that would push the real
  // ending of a name out of sight.
  const option = handMade(buildFrame({ kind: 1, name: utf8(`--force invoice.pdf${' '.repeat(60)}\u{3164}.exe`), data: Uint8Array.of(1) }));
  assert.equal((await open(option.blob, option.key)).name, 'force invoice.pdf .exe');

  // That includes names that only become a Windows device name once the hyphens and tildes at
  // their start are gone, and device names in front of a run of blanks.
  for (const [stored, opened] of [['-nul.txt', '_nul.txt'], ['~-nul.txt', '_nul.txt'], [`nul${' '.repeat(200)}.txt`, '_nul .txt']]) {
    const device = handMade(buildFrame({ kind: 1, name: utf8(stored), data: Uint8Array.of(1) }));
    assert.equal((await open(device.blob, device.key)).name, opened);
  }

  // Content that ends exactly at a block boundary has no padding at all.
  const exact = handMade(buildFrame({ kind: 1, name: utf8('a.bin'), data: new Uint8Array(2048 - 6 - 5).fill(0xee) }));
  assert.equal((await open(exact.blob, exact.key)).data.length, 2037);
});

test('padding beyond the next multiple of 1024 is refused', async () => {
  // The padding is defined exactly, so an item has one encoding and every client accepts the
  // same frames. Whole extra blocks of zeros authenticate and are still not a valid frame.
  const text = utf8('padded generously');
  for (const frameLength of [2048, 3072, 4096, 65536]) {
    const roomy = handMade(buildFrame({ kind: 0, data: text, frameLength }));
    await rejectsWith(open(roomy.blob, roomy.key), 'corrupt');
  }
  const empty = handMade(buildFrame({ kind: 0, frameLength: 2048 }));
  await rejectsWith(open(empty.blob, empty.key), 'corrupt');
  // One extra block after content that fills its last block completely.
  const full = handMade(buildFrame({ kind: 0, data: utf8('z'.repeat(1018)), frameLength: 2048 }));
  await rejectsWith(open(full.blob, full.key), 'corrupt');
  const file = handMade(buildFrame({ kind: 1, name: utf8('f.bin'), data: new Uint8Array(1500), frameLength: 3072 }));
  await rejectsWith(open(file.blob, file.key), 'corrupt');

  // The same contents in frames of exactly the right length open.
  const snug = handMade(buildFrame({ kind: 0, data: text }));
  assert.deepEqual(await open(snug.blob, snug.key), { kind: 'text', text: 'padded generously' });
  const snugFile = handMade(buildFrame({ kind: 1, name: utf8('f.bin'), data: new Uint8Array(1500) }));
  assert.equal((await open(snugFile.blob, snugFile.key)).data.length, 1500);
});

test('seal() refuses things that are not items', async () => {
  for (const notAnItem of [null, undefined, 'text', {}, { kind: 'text' }, { kind: 'text', text: 5 }, { kind: 'file', name: 'a', data: [1, 2] }, { kind: 'other', text: 'x' }]) {
    await assert.rejects(seal(notAnItem), TypeError);
  }
});

test('maxPlaintextBytes() is the largest content that still fits the blob limit', async () => {
  assert.equal(maxPlaintextBytes(10485760), 10484730);
  assert.equal(maxPlaintextBytes(29 + 1024), 1018);
  assert.equal(maxPlaintextBytes(29 + 1023), 0);
  assert.equal(maxPlaintextBytes(29 + 2047), 1018);
  assert.equal(maxPlaintextBytes(29 + 2048), 2042);
  for (const useless of [0, 28, 29, -5, NaN, Infinity, undefined, '10485760']) {
    assert.equal(maxPlaintextBytes(useless), 0);
  }

  for (const limit of [29 + 1024, 29 + 2048, 5000, 10000]) {
    const most = maxPlaintextBytes(limit);
    const fits = await seal({ kind: 'text', text: 'a'.repeat(most) });
    assert.ok(fits.blob.length <= limit, `${most} bytes fit in ${limit}`);
    const tooMuch = await seal({ kind: 'text', text: 'a'.repeat(most + 1) });
    assert.ok(tooMuch.blob.length > limit, `${most + 1} bytes do not fit in ${limit}`);

    // A file's name counts against the same allowance.
    const name = 'data.bin';
    const fileFits = await seal({ kind: 'file', name, data: new Uint8Array(most - name.length) });
    assert.ok(fileFits.blob.length <= limit);
    const fileTooBig = await seal({ kind: 'file', name, data: new Uint8Array(most - name.length + 1) });
    assert.ok(fileTooBig.blob.length > limit);
  }
});

test('utf8Length() is the number of bytes that a text takes in a frame', () => {
  // One, two, three and four bytes for a character, and three for half of a pair, which is
  // encoded as the replacement character.
  for (const [text, bytes] of [
    ['', 0],
    ['hunter2', 7],
    ['\u{E9}', 2],
    ['\u{6587}', 3],
    ['\u{1F510}', 4],
    ['\u{D83D}', 3],
    ['p\u{E4}ssw\u{F6}rd \u{2713} \u{79D8}\u{5BC6} \u{1F510}', 26],
    ['a'.repeat(5000), 5000],
  ]) {
    assert.equal(utf8Length(text), bytes, JSON.stringify(text).slice(0, 40));
    assert.equal(utf8Length(text), utf8(text).length);
  }
});
