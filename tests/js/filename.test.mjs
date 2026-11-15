// sanitizeFileName(): what a name loses before it is encrypted and again after it is decrypted.
//
// Special characters are written as \u{...} escapes or built from code points, never typed,
// so this file itself stays plain ASCII.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sanitizeFileName } from '../../web/assets/crypto.mjs';

const chr = (codePoint) => String.fromCodePoint(codePoint);
const bytes = (text) => new TextEncoder().encode(text).length;
const chars = (text) => Array.from(text).length;

// The rule for Windows device names, written a second time and in a different way: the part
// before the first dot, without the spaces at its end, in upper case, is one of these.
const DEVICES = new Set(['CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$']);
for (const digit of ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', chr(0xb9), chr(0xb2), chr(0xb3)]) {
  DEVICES.add(`COM${digit}`);
  DEVICES.add(`LPT${digit}`);
}
const isDevice = (name) => DEVICES.has(name.split('.')[0].trimEnd().toUpperCase());

test('ordinary names are kept as they are', () => {
  for (const name of ['notes.txt', 'Quarterly report (final) v2.pdf', 'archive.tar.gz', 'no-extension', 'a', "it's fine & dandy, really!.md", 'under_score-dash+plus=eq.txt', '100% done #1 @home.txt']) {
    assert.equal(sanitizeFileName(name), name);
  }
});

test('ordinary Unicode names are kept as they are', () => {
  const names = [
    'r\u{E9}sum\u{E9}.pdf',
    '\u{79D8}\u{5BC6}\u{306E}\u{66F8}\u{985E}.docx',
    '\u{43F}\u{430}\u{440}\u{43E}\u{43B}\u{44C}.txt',
    '\u{645}\u{644}\u{641}.txt',
    'party \u{1F389}.png',
    'family \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}.jpg', // joined with zero-width joiners
  ];
  for (const name of names) {
    assert.equal(sanitizeFileName(name), name);
  }
});

test('path separators are removed, so no name can leave its directory', () => {
  assert.equal(sanitizeFileName('a/b\\c.txt'), 'abc.txt');
  assert.equal(sanitizeFileName('/etc/passwd'), 'etcpasswd');
  assert.equal(sanitizeFileName('../../../etc/passwd'), 'etcpasswd');
  assert.equal(sanitizeFileName('..\\..\\Windows\\System32\\drivers\\etc\\hosts'), 'WindowsSystem32driversetchosts');
  assert.equal(sanitizeFileName('C:\\Users\\me\\secret.txt'), 'CUsersmesecret.txt');
  assert.equal(sanitizeFileName('....//....//x'), 'x');
  for (const name of ['a/b', '..', '../x', '/', '\\', 'x/../../y']) {
    const clean = sanitizeFileName(name);
    assert.ok(!clean.includes('/') && !clean.includes('\\') && !clean.startsWith('.'), JSON.stringify(clean));
  }
});

test('control characters are removed', () => {
  const controls = [];
  for (let code = 0; code <= 0x1f; code += 1) controls.push(code);
  for (let code = 0x7f; code <= 0x9f; code += 1) controls.push(code);
  for (const code of controls) {
    assert.equal(sanitizeFileName(`be${chr(code)}fore.txt`), 'before.txt', `U+${code.toString(16)}`);
  }
  assert.equal(sanitizeFileName('line\r\nbreak\ttab\0nul.txt'), 'linebreaktabnul.txt');
  // Line and paragraph separators and the byte-order mark behave like controls.
  for (const code of [0x2028, 0x2029, 0xfeff]) {
    assert.equal(sanitizeFileName(`be${chr(code)}fore.txt`), 'before.txt', `U+${code.toString(16)}`);
  }
});

test('bidirectional controls are removed, so an extension cannot be disguised', () => {
  const bidi = [0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069];
  for (const code of bidi) {
    assert.equal(sanitizeFileName(`be${chr(code)}fore.txt`), 'before.txt', `U+${code.toString(16)}`);
  }
  // "invoice" + right-to-left override + "fdp.exe" shows as "invoiceexe.pdf" in many places.
  assert.equal(sanitizeFileName(`invoice${chr(0x202e)}fdp.exe`), 'invoicefdp.exe');
});

test('lone surrogates are removed and real pairs are kept', () => {
  assert.equal(sanitizeFileName(`a${String.fromCharCode(0xd800)}b${String.fromCharCode(0xdfff)}c.txt`), 'abc.txt');
  assert.equal(sanitizeFileName('a\u{1F600}b.txt'), 'a\u{1F600}b.txt');
});

test('the characters Windows reserves are removed', () => {
  assert.equal(sanitizeFileName('a<b>c:d"e|f?g*h.txt'), 'abcdefgh.txt');
  assert.equal(sanitizeFileName('what?.txt'), 'what.txt');
  assert.equal(sanitizeFileName('stream.txt:hidden'), 'stream.txthidden');
  assert.equal(sanitizeFileName('<>:"|?*'), 'download.bin');
});

test('leading dots and spaces are removed, so no name is hidden or relative', () => {
  assert.equal(sanitizeFileName('.bashrc'), 'bashrc');
  assert.equal(sanitizeFileName('...hidden'), 'hidden');
  assert.equal(sanitizeFileName(' . . spaced.txt'), 'spaced.txt');
  assert.equal(sanitizeFileName('.htaccess'), 'htaccess');
  assert.equal(sanitizeFileName(`${chr(0xa0)}.nbsp.txt`), 'nbsp.txt');
});

test('trailing dots and spaces are removed', () => {
  assert.equal(sanitizeFileName('name.'), 'name');
  assert.equal(sanitizeFileName('name...'), 'name');
  assert.equal(sanitizeFileName('name.txt   '), 'name.txt');
  assert.equal(sanitizeFileName('name.txt . . '), 'name.txt');
  assert.equal(sanitizeFileName('  both ends.txt  '), 'both ends.txt');
  assert.equal(sanitizeFileName('inner  spaces.and.dots.txt'), 'inner  spaces.and.dots.txt');
});

test('names that are devices on Windows are defused', () => {
  for (const name of ['CON', 'con', 'PRN', 'AUX', 'NUL', 'COM1', 'com9', 'LPT1', 'lpt0', 'nul.txt', 'CON.tar.gz', 'Aux.h']) {
    assert.equal(sanitizeFileName(name), `_${name}`);
  }
  for (const name of ['console.log', 'CONNECT.txt', 'nullable.rs', 'com10.txt', 'lpt.txt', 'my-con', 'aux1']) {
    assert.equal(sanitizeFileName(name), name);
  }
});

test('device names are also caught with spaces before the dot, superscript digits and console names', () => {
  const superscripts = [chr(0xb9), chr(0xb2), chr(0xb3)];
  const devices = [
    'con .txt',
    'NUL  .tar.gz',
    'aux .',
    `prn${chr(0xa0)}.log`,
    'CONIN$',
    'conout$',
    'ConIn$.txt',
    'CONOUT$ .log',
    'COM0',
    'lpt9.dat',
    ...superscripts.map((digit) => `COM${digit}`),
    ...superscripts.map((digit) => `lpt${digit}.txt`),
    'nul..txt',
    `con${chr(0x131)}n$`, // a dotless i, which becomes "I" in upper case
  ];
  for (const name of devices) {
    const clean = sanitizeFileName(name);
    assert.ok(clean.startsWith('_'), JSON.stringify(name));
    assert.ok(!isDevice(clean), JSON.stringify(name));
    assert.equal(sanitizeFileName(clean), clean, JSON.stringify(name));
  }
  assert.equal(sanitizeFileName('con .txt'), '_con .txt');
  assert.equal(sanitizeFileName(`COM${chr(0xb9)}`), `_COM${chr(0xb9)}`);
  assert.equal(sanitizeFileName('CONIN$'), '_CONIN$');
  assert.equal(sanitizeFileName('aux .'), '_aux');

  // Names that only look similar are left alone.
  const fine = ['con1', 'conin', 'CONIN$$', 'conout', 'com', 'COM10', `com${chr(0x2074)}`, 'lpt', 'nul_.txt', 'nul-1.txt', 'a.nul', 'x con.txt', 'con x.txt', '$conin', '_nul'];
  for (const name of fine) {
    assert.equal(sanitizeFileName(name), name, JSON.stringify(name));
  }
});

test('a name that is cut down to a device name is defused as well', () => {
  // None of these is a device name as it stands. Each becomes one when it is shortened,
  // because what made it a different name is cut away.
  const cases = [
    [`con${' '.repeat(120)}x`, '_con'],
    [`lpt1${' '.repeat(96)}z`, '_lpt1'],
    [`aux${' '.repeat(100)}y.txt`, '_aux.txt'],
    [`COM${chr(0xb2)}${' '.repeat(100)}q.cfg`, `_COM${chr(0xb2)}.cfg`],
    [`nul${chr(0x3000).repeat(90)}x`, '_nul'], // 94 characters, cut by the limit of 255 bytes
  ];
  for (const [name, expected] of cases) {
    assert.ok(!isDevice(name), `${JSON.stringify(name.slice(0, 8))} is not a device name before the cut`);
    assert.equal(sanitizeFileName(name), expected);
    assert.equal(sanitizeFileName(expected), expected, 'and a second pass changes nothing');
  }
  // Long runs of spaces before the dot: device names before the cut and after it.
  assert.equal(sanitizeFileName(`nul${' '.repeat(200)}.txt`), '_nul.txt');
  assert.equal(sanitizeFileName(`conout$${' '.repeat(100)}.${'e'.repeat(15)}`), `_conout$.${'e'.repeat(15)}`);

  // A device name that is already as long as a name may be: the "_" in front pushes it over
  // the limit, so it is cut again, and it still starts with the "_".
  const full = `nul.${'a'.repeat(96)}`;
  assert.equal(chars(full), 100);
  assert.equal(sanitizeFileName(full), `_nul.${'a'.repeat(95)}`);
  const fullWithExtension = `aux.${'b'.repeat(92)}.txt`;
  assert.equal(chars(fullWithExtension), 100);
  assert.equal(sanitizeFileName(fullWithExtension), `_aux.${'b'.repeat(91)}.txt`);
  const wide = `nul.${chr(0x6f22).repeat(83)}`; // 253 bytes: one more still fits
  assert.equal(bytes(wide), 253);
  assert.equal(sanitizeFileName(wide), `_${wide}`);
  const wider = `con.${chr(0x6f22).repeat(83)}ab`; // 255 bytes: one more does not
  assert.equal(bytes(wider), 255);
  assert.equal(sanitizeFileName(wider), `_con.${chr(0x6f22).repeat(83)}a`);
  for (const name of [full, fullWithExtension, wide, wider]) {
    const clean = sanitizeFileName(name);
    assert.ok(chars(clean) <= 100 && bytes(clean) <= 255 && !isDevice(clean));
    assert.equal(sanitizeFileName(clean), clean);
  }
});

test('over-long names are cut to 100 characters, keeping a short extension', () => {
  const long = `${'a'.repeat(300)}.pdf`;
  const clean = sanitizeFileName(long);
  assert.equal(chars(clean), 100);
  assert.equal(clean, `${'a'.repeat(96)}.pdf`);

  assert.equal(sanitizeFileName('b'.repeat(100)), 'b'.repeat(100));
  assert.equal(sanitizeFileName('b'.repeat(101)), 'b'.repeat(100));
  assert.equal(sanitizeFileName(`${'c'.repeat(96)}.txt`), `${'c'.repeat(96)}.txt`, 'exactly 100 is kept');
  assert.equal(sanitizeFileName(`${'c'.repeat(97)}.txt`), `${'c'.repeat(96)}.txt`);

  // An "extension" longer than 16 characters is not treated as one.
  const odd = `${'d'.repeat(120)}.${'e'.repeat(40)}`;
  assert.equal(sanitizeFileName(odd), 'd'.repeat(100));

  // The cut never leaves a trailing dot or space behind.
  assert.equal(sanitizeFileName(`${'f'.repeat(99)}. more`), 'f'.repeat(99));
  assert.equal(sanitizeFileName(`${'g'.repeat(95)} ${'h'.repeat(50)}.pdf`), `${'g'.repeat(95)}.pdf`);
});

test('names are also cut to 255 bytes of UTF-8, on a character boundary', () => {
  const kanji = `${chr(0x6f22).repeat(120)}.txt`; // 3 bytes each
  const cleanKanji = sanitizeFileName(kanji);
  assert.ok(bytes(cleanKanji) <= 255);
  assert.ok(chars(cleanKanji) <= 100);
  assert.ok(cleanKanji.endsWith('.txt'));
  assert.equal(cleanKanji, `${chr(0x6f22).repeat(83)}.txt`);

  const emoji = chr(0x1f600).repeat(100); // 4 bytes each, 2 UTF-16 units each
  const cleanEmoji = sanitizeFileName(emoji);
  assert.equal(cleanEmoji, chr(0x1f600).repeat(63));
  assert.equal(bytes(cleanEmoji), 252);

  const exact = chr(0xe9).repeat(100); // 2 bytes each: 200 bytes, 100 characters
  assert.equal(sanitizeFileName(exact), exact);
});

test('a name with nothing left falls back to download.bin', () => {
  for (const name of ['', '.', '..', '...', '   ', ' . . ', '/', '\\', '//', '?', '<>', '\0', chr(0x202e), `${chr(0x202e)}/..`, '\t\n']) {
    assert.equal(sanitizeFileName(name), 'download.bin', JSON.stringify(name));
  }
  for (const notText of [undefined, null, 42, {}, [], true]) {
    assert.equal(sanitizeFileName(notText), 'download.bin');
  }
});

test('very long and awkward input is handled in linear time', () => {
  // Each of these would take minutes with a regular expression that backtracks over a long
  // run of dots or spaces. The bound is generous: the real time is a few milliseconds.
  const awkward = [
    `x${' .'.repeat(200000)}x`,
    `${'.'.repeat(400000)}`,
    `${' '.repeat(400000)}x`,
    `x${'.'.repeat(400000)}`,
    `${'a.'.repeat(200000)}`,
    `${'a'.repeat(400000)}.txt`,
    `${'/'.repeat(400000)}x`,
    `${chr(0x202e).repeat(200000)}x${' '.repeat(200000)}.y${'.'.repeat(1000)}`,
  ];
  const started = performance.now();
  for (const name of awkward) {
    const clean = sanitizeFileName(name);
    assert.ok(clean.length > 0 && chars(clean) <= 100 && bytes(clean) <= 255);
    assert.equal(sanitizeFileName(clean), clean);
  }
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 5000, `took ${Math.round(elapsed)} ms`);
});

test('sanitising twice changes nothing more, and the result always meets the rules', () => {
  const awkward = [
    'notes.txt',
    '../../etc/passwd',
    `invoice${chr(0x202e)}fdp.exe`,
    ' . con . ',
    '.CON',
    'nul',
    `${'x'.repeat(300)}.pdf`,
    `${'x'.repeat(99)}. .pdf`,
    `${chr(0x6f22).repeat(200)}`,
    `${chr(0x1f600).repeat(99)}.${chr(0x1f600).repeat(5)}`,
    `${'y'.repeat(98)} .`,
    `a${'.'.repeat(150)}b`,
    `${'z'.repeat(50)}.${'w'.repeat(16)}${' '.repeat(60)}`,
    'COM1' + '.'.repeat(120) + 'txt',
    // Device names that show up only after the cut, or only under the wider rule.
    `nul${' '.repeat(200)}.txt`,
    `con${' '.repeat(120)}x`,
    `aux${' '.repeat(100)}y.txt`,
    `nul${chr(0x3000).repeat(90)}x`,
    'con .txt',
    `COM${chr(0xb9)}`,
    `lpt${chr(0xb3)} .txt`,
    'CONIN$',
    'conout$.log',
    `nul.${'a'.repeat(96)}`,
    `con.${chr(0x6f22).repeat(83)}ab`,
    `PRN${'.'.repeat(300)}`,
    '_nul',
    '__con',
    '',
  ];
  for (const name of awkward) {
    const once = sanitizeFileName(name);
    assert.equal(sanitizeFileName(once), once, JSON.stringify(name.slice(0, 20)));
    assert.ok(once.length > 0);
    assert.ok(chars(once) <= 100, 'at most 100 characters');
    assert.ok(bytes(once) <= 255, 'at most 255 bytes');
    assert.doesNotMatch(once, /[\p{Cc}\p{Cs}\p{Bidi_Control}\/\\<>:"|?*]/u);
    assert.doesNotMatch(once, /^[\s.]/u);
    assert.doesNotMatch(once, /[\s.]$/u);
    assert.ok(!isDevice(once), `${JSON.stringify(once.slice(0, 20))} is not a device name`);
  }
});

test('whatever goes in, the result is never a device name and never changes on a second pass', () => {
  // Names put together from the pieces that matter here: device names, spaces, dots, long
  // runs that force a cut, wide characters that force a cut by bytes, and short extensions.
  const starts = ['nul', 'CON', 'aux', 'com1', `LPT${chr(0xb2)}`, 'conin$', 'CONOUT$', 'prn', 'nu', 'cons', '_nul', ' nul', '.con'];
  const middles = ['', ' ', '  ', '.', ' .', '. ', ' x', 'x', ' '.repeat(97), ' '.repeat(120), '.'.repeat(120), 'a'.repeat(97), chr(0x3000).repeat(90), chr(0x6f22).repeat(84), `${' '.repeat(95)}.`];
  const ends = ['', '.txt', ' .txt', '.tar.gz', 'x', ' x.cfg', '.', ' ', `.${'e'.repeat(15)}`, `.${'e'.repeat(16)}`, `${chr(0x6f22)}.x`];
  let checked = 0;
  for (const start of starts) {
    for (const middle of middles) {
      for (const end of ends) {
        const name = start + middle + end;
        const once = sanitizeFileName(name);
        const where = JSON.stringify([start, middle.slice(0, 4), middle.length, end]);
        assert.ok(!isDevice(once), where);
        assert.equal(sanitizeFileName(once), once, where);
        assert.ok(once.length > 0 && chars(once) <= 100 && bytes(once) <= 255, where);
        assert.doesNotMatch(once, /^[\s.]|[\s.]$/u, where);
        checked += 1;
      }
    }
  }
  assert.equal(checked, starts.length * middles.length * ends.length);
});
