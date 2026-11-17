// sanitizeFileName(): what a name loses before it is encrypted and again after it is decrypted.
//
// Special characters are written as \u{...} escapes or built from code points, never typed,
// so this file itself stays plain ASCII.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { sanitizeFileName } from '../../web/assets/crypto.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

const chr = (codePoint) => String.fromCodePoint(codePoint);
const bytes = (text) => new TextEncoder().encode(text).length;
const chars = (text) => Array.from(text).length;

// The five characters that are drawn as a blank without being white space.
const BLANK_BUT_NOT_SPACE = [0x115f, 0x1160, 0x2800, 0x3164, 0xffa0];
// Everything a name may hold of blanks afterwards: single spaces between other characters.
const BLANK_LEFT = /[^\S ]|[\u{115F}\u{1160}\u{2800}\u{3164}\u{FFA0}]| {2}/u;

// The rule for Windows device names, written a second time and in a different way: the part
// before the first dot, without the spaces at its end, in upper case, is one of these.
const DEVICES = new Set(['CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$']);
for (const digit of ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', chr(0xb9), chr(0xb2), chr(0xb3)]) {
  DEVICES.add(`COM${digit}`);
  DEVICES.add(`LPT${digit}`);
}
const isDevice = (name) => DEVICES.has(name.split('.')[0].trimEnd().toUpperCase());

/** What the rules promise of every result, whatever went in. */
function holdsThePromises(clean, where) {
  assert.ok(clean.length > 0, `${where}: never empty`);
  assert.ok(chars(clean) <= 100, `${where}: at most 100 characters`);
  assert.ok(bytes(clean) <= 255, `${where}: at most 255 bytes`);
  assert.ok(!isDevice(clean), `${where}: never a device name`);
  assert.equal(sanitizeFileName(clean), clean, `${where}: unchanged when the rules are applied again`);
  assert.doesNotMatch(clean, /[\p{Cc}\p{Cs}\p{Bidi_Control}\/\\<>:"|?*]/u, where);
  assert.doesNotMatch(clean, /^[\s.~-]/u, `${where}: no dot, blank, hyphen or tilde at the start`);
  assert.doesNotMatch(clean, /[\s.]$/u, `${where}: no dot or blank at the end`);
  assert.doesNotMatch(clean, BLANK_LEFT, `${where}: no blank but single spaces`);
}

test('ordinary names are kept as they are', () => {
  const names = [
    'notes.txt',
    'Quarterly report (final) v2.pdf',
    'archive.tar.gz',
    'no-extension',
    'a',
    "it's fine & dandy, really!.md",
    'under_score-dash+plus=eq.txt',
    '100% done #1 @home.txt',
    'draft - second version.txt',
    'report~1.doc',
    '_-starts with an underscore.txt',
  ];
  for (const name of names) {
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
    '\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}.txt', // a zero-width non-joiner inside a Persian word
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

test('a run of blanks becomes one space, so the name that is shown is the name that is saved', () => {
  const nbsp = chr(0xa0);
  const ideographic = chr(0x3000);
  // A page shows this run as one space, and a file list cuts the name before its real ending.
  assert.equal(sanitizeFileName(`invoice.pdf${' '.repeat(60)}.exe`), 'invoice.pdf .exe');
  assert.equal(sanitizeFileName('inner  spaces.and.dots.txt'), 'inner spaces.and.dots.txt');
  assert.equal(sanitizeFileName('one two  three   four.txt'), 'one two three four.txt');
  assert.equal(sanitizeFileName(`a${nbsp.repeat(4)}b.txt`), 'a b.txt');
  assert.equal(sanitizeFileName(`a${ideographic}b.txt`), 'a b.txt');
  assert.equal(sanitizeFileName(`a${ideographic.repeat(3)}b.txt`), 'a b.txt');
  // A single blank that is not U+0020 becomes one all the same.
  assert.equal(sanitizeFileName(`a${nbsp}b.txt`), 'a b.txt');
  // Every white-space character that a name can still hold at this point.
  const white = [0x20, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x202f, 0x205f, 0x3000];
  for (const code of [...white, ...BLANK_BUT_NOT_SPACE]) {
    const blank = chr(code);
    const where = `U+${code.toString(16)}`;
    assert.equal(sanitizeFileName(`a${blank}b.txt`), 'a b.txt', `${where} alone`);
    assert.equal(sanitizeFileName(`a${blank.repeat(7)}b.txt`), 'a b.txt', `${where} in a run`);
    assert.equal(sanitizeFileName(`a ${blank} b.txt`), 'a b.txt', `${where} between spaces`);
    assert.equal(sanitizeFileName(`${blank}name.txt${blank}`), 'name.txt', `${where} at both ends`);
    assert.equal(sanitizeFileName(blank), 'download.bin', `${where} and nothing else`);
    assert.equal(sanitizeFileName(blank.repeat(40)), 'download.bin', `a run of ${where} and nothing else`);
  }
  const mix = ` ${nbsp}${chr(0x3164)}${chr(0x2800)}${ideographic}${chr(0x115f)}${chr(0x1160)}${chr(0xffa0)}${chr(0x2003)} `;
  assert.equal(sanitizeFileName(`a${mix}b.txt`), 'a b.txt');
  assert.equal(sanitizeFileName(mix), 'download.bin');
  // Blanks that only stand side by side once an unsafe character between them is gone.
  assert.equal(sanitizeFileName(`a ${chr(0x202e)} b.txt`), 'a b.txt');
  assert.equal(sanitizeFileName('a \t b.txt'), 'a b.txt');
  assert.equal(sanitizeFileName(`a${nbsp}/${chr(0x3164)}b.txt`), 'a b.txt');
});

test('characters without width are kept: scripts and emoji need them', () => {
  // U+200C and U+200D join and separate letters, U+200B and U+2060 allow and forbid a line
  // break, U+00AD is a soft hyphen. None of them is a blank, and none ends a run of blanks.
  for (const code of [0x200b, 0x200c, 0x200d, 0x2060, 0xad]) {
    const mark = chr(code);
    const where = `U+${code.toString(16)}`;
    assert.equal(sanitizeFileName(`a${mark}b.txt`), `a${mark}b.txt`, where);
    assert.equal(sanitizeFileName(`a${mark}${mark}b.txt`), `a${mark}${mark}b.txt`, where);
    assert.equal(sanitizeFileName(`a ${mark} b.txt`), `a ${mark} b.txt`, `${where} between two spaces`);
    assert.equal(sanitizeFileName(`${mark}a.txt${mark}`), `${mark}a.txt${mark}`, `${where} at both ends`);
  }
});

test('leading dots, blanks, hyphens and tildes are removed', () => {
  // A name that starts with a dot is hidden, or relative.
  assert.equal(sanitizeFileName('.bashrc'), 'bashrc');
  assert.equal(sanitizeFileName('...hidden'), 'hidden');
  assert.equal(sanitizeFileName(' . . spaced.txt'), 'spaced.txt');
  assert.equal(sanitizeFileName('.htaccess'), 'htaccess');
  assert.equal(sanitizeFileName(`${chr(0xa0)}.nbsp.txt`), 'nbsp.txt');
  // A shell reads a name that starts with a hyphen as an option, and a tilde as a home directory.
  assert.equal(sanitizeFileName('-rf'), 'rf');
  assert.equal(sanitizeFileName('--help'), 'help');
  assert.equal(sanitizeFileName('~root'), 'root');
  assert.equal(sanitizeFileName('. -x'), 'x');
  assert.equal(sanitizeFileName('-o ProxyCommand=sh'), 'o ProxyCommand=sh');
  assert.equal(sanitizeFileName('--output=report.pdf'), 'output=report.pdf');
  assert.equal(sanitizeFileName('~/.ssh/config'), 'sshconfig');
  assert.equal(sanitizeFileName('-~.-~ - name.txt'), 'name.txt');
  assert.equal(sanitizeFileName(`${chr(0x3164)}-rf`), 'rf');
  // Every mix of the four at the start goes, in any order.
  for (const start of ['-', '~', '--', '~~', '-~', '~-', '.-', '-.', ' -', '- ', '~.~', ' . - ~ ']) {
    assert.equal(sanitizeFileName(`${start}name.txt`), 'name.txt', JSON.stringify(start));
  }
});

test('hyphens and tildes stay everywhere but at the start', () => {
  for (const name of ['a-b', 'a~b', 'name-', 'name~', 'backup.tar~', 'x.-y', 'x.~y', 'a -b', 'a ~b', 'a--b.txt', '_-x', '_~', 'report-.txt', 'report~.txt']) {
    assert.equal(sanitizeFileName(name), name, JSON.stringify(name));
  }
  assert.equal(sanitizeFileName('-a-'), 'a-');
  assert.equal(sanitizeFileName('~a~'), 'a~');
  assert.equal(sanitizeFileName('--a--.txt'), 'a--.txt');
});

test('trailing dots and spaces are removed', () => {
  assert.equal(sanitizeFileName('name.'), 'name');
  assert.equal(sanitizeFileName('name...'), 'name');
  assert.equal(sanitizeFileName('name.txt   '), 'name.txt');
  assert.equal(sanitizeFileName('name.txt . . '), 'name.txt');
  assert.equal(sanitizeFileName('  both ends.txt  '), 'both ends.txt');
  assert.equal(sanitizeFileName(`name.txt${chr(0x3164)}.${chr(0x2800)}`), 'name.txt');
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
    `nul${chr(0x3164)}.txt`,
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
  assert.equal(sanitizeFileName('NUL  .tar.gz'), '_NUL .tar.gz');
  assert.equal(sanitizeFileName(`prn${chr(0xa0)}.log`), '_prn .log');
  assert.equal(sanitizeFileName(`COM${chr(0xb9)}`), `_COM${chr(0xb9)}`);
  assert.equal(sanitizeFileName('CONIN$'), '_CONIN$');
  assert.equal(sanitizeFileName('aux .'), '_aux');
  // However long the run of blanks before the dot is: one space is left of it, and Windows
  // does not count that space.
  assert.equal(sanitizeFileName(`nul${' '.repeat(200)}.txt`), '_nul .txt');
  assert.equal(sanitizeFileName(`conout$${chr(0x3000).repeat(100)}.${'e'.repeat(15)}`), `_conout$ .${'e'.repeat(15)}`);

  // Names that only look similar are left alone.
  const fine = ['con1', 'conin', 'CONIN$$', 'conout', 'com', 'COM10', `com${chr(0x2074)}`, 'lpt', 'nul_.txt', 'nul-1.txt', 'a.nul', 'x con.txt', 'con x.txt', '$conin', '_nul', 'con-', 'nul~.txt'];
  for (const name of fine) {
    assert.equal(sanitizeFileName(name), name, JSON.stringify(name));
  }
  // A run of blanks no longer hides what follows the device's letters: this is "con x".
  assert.equal(sanitizeFileName(`con${' '.repeat(120)}x`), 'con x');
  assert.equal(sanitizeFileName(`aux${' '.repeat(100)}y.txt`), 'aux y.txt');
});

test('a name that only becomes a device name when its start is cut is defused as well', () => {
  // None of these is a device name as it stands: "-nul" is an ordinary name to Windows. Each
  // becomes one when the hyphens, tildes, dots and blanks at its start are gone.
  const cases = [
    ['-con', '_con'],
    ['~nul', '_nul'],
    ['--aux', '_aux'],
    ['~nul.txt', '_nul.txt'],
    ['-CON.tar.gz', '_CON.tar.gz'],
    ['.-~ LPT1', '_LPT1'],
    ['-com1 .log', '_com1 .log'],
    [`~COM${chr(0xb2)}.cfg`, `_COM${chr(0xb2)}.cfg`],
    ['--conin$', '_conin$'],
    [`-prn${' '.repeat(150)}.txt`, '_prn .txt'],
  ];
  for (const [name, expected] of cases) {
    assert.ok(!isDevice(name), `${JSON.stringify(name.slice(0, 8))} is not a device name before the cut`);
    assert.equal(sanitizeFileName(name), expected);
    assert.equal(sanitizeFileName(expected), expected, 'and a second pass changes nothing');
  }

  // A device name that is already as long as a name may be: the "_" in front pushes it over
  // the limit, so it is cut again, and it still starts with the "_".
  const full = `nul.${'a'.repeat(96)}`;
  assert.equal(chars(full), 100);
  assert.equal(sanitizeFileName(full), `_nul.${'a'.repeat(95)}`);
  assert.equal(sanitizeFileName(`-${full}`), `_nul.${'a'.repeat(95)}`);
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
  assert.equal(sanitizeFileName(`${'k'.repeat(99)} ${'m'.repeat(20)}`), 'k'.repeat(99));
  assert.equal(sanitizeFileName(`${'k'.repeat(99)}${chr(0x3164).repeat(30)}${'m'.repeat(20)}`), 'k'.repeat(99));

  // The start is cut before the length is looked at: what is left decides.
  assert.equal(sanitizeFileName(`-${'a'.repeat(300)}`), 'a'.repeat(100));
  assert.equal(sanitizeFileName(`~${'x'.repeat(300)}.pdf`), `${'x'.repeat(96)}.pdf`);
  assert.equal(sanitizeFileName(`${'-'.repeat(50)}${'b'.repeat(100)}`), 'b'.repeat(100), 'exactly 100 are left, and kept');
  assert.equal(sanitizeFileName(`${'~'.repeat(50)}${'c'.repeat(96)}.txt`), `${'c'.repeat(96)}.txt`);

  // A run of blanks counts as its one space, and the extension behind it is still found.
  assert.equal(sanitizeFileName(`${'n'.repeat(60)}${' '.repeat(200)}${'o'.repeat(30)}.pdf`), `${'n'.repeat(60)} ${'o'.repeat(30)}.pdf`);
  assert.equal(sanitizeFileName(`${'n'.repeat(120)}${chr(0x3164)}.pdf`), `${'n'.repeat(96)}.pdf`);
  // A blank inside what would be an extension: it is none, so the name is cut as a whole.
  assert.equal(sanitizeFileName(`${'p'.repeat(120)}.p${chr(0x3164)}f`), 'p'.repeat(100));
});

test('names are also cut to 255 bytes of UTF-8, on a character boundary', () => {
  const kanji = `${chr(0x6f22).repeat(120)}.txt`; // 3 bytes each
  const cleanKanji = sanitizeFileName(kanji);
  assert.ok(bytes(cleanKanji) <= 255);
  assert.ok(chars(cleanKanji) <= 100);
  assert.ok(cleanKanji.endsWith('.txt'));
  assert.equal(cleanKanji, `${chr(0x6f22).repeat(83)}.txt`);
  assert.equal(sanitizeFileName(`--${kanji}`), cleanKanji);

  const emoji = chr(0x1f600).repeat(100); // 4 bytes each, 2 UTF-16 units each
  const cleanEmoji = sanitizeFileName(emoji);
  assert.equal(cleanEmoji, chr(0x1f600).repeat(63));
  assert.equal(bytes(cleanEmoji), 252);

  const exact = chr(0xe9).repeat(100); // 2 bytes each: 200 bytes, 100 characters
  assert.equal(sanitizeFileName(exact), exact);
});

test('a name with nothing left falls back to download.bin', () => {
  const nothing = ['', '.', '..', '...', '   ', ' . . ', '/', '\\', '//', '?', '<>', '\0', chr(0x202e), `${chr(0x202e)}/..`, '\t\n', '-', '~', '--', '~~', '-.-', '~.~', ' - ', '.-~', '-/~', `${chr(0xa0)}-${chr(0x3164)}`];
  for (const name of nothing) {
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
    `${'-'.repeat(400000)}x`,
    `${'~.'.repeat(200000)}x`,
    `x${chr(0x3164).repeat(400000)}y`,
    `x${` ${chr(0xa0)}`.repeat(200000)}`,
    `${'x '.repeat(200000)}`,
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
    // Device names behind a run of blanks, behind a hyphen, and under the wider rule.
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
    '-nul',
    `~con.${'a'.repeat(96)}`,
    // Hyphens, tildes and blanks at the ends and at the place of the cut.
    '-rf',
    '--help',
    '~',
    '~root',
    '-.-',
    '. -x',
    `-${'q'.repeat(99)} -`,
    `${'r'.repeat(99)} ${'-'.repeat(20)}.txt`,
    `${'s'.repeat(98)}${chr(0x3164).repeat(40)}~.txt`,
    `${chr(0x2800)}-${chr(0xa0)}~${'t'.repeat(120)}${chr(0xffa0)}`,
    `invoice.pdf${' '.repeat(60)}.exe`,
    '',
  ];
  for (const name of awkward) {
    holdsThePromises(sanitizeFileName(name), JSON.stringify(name.slice(0, 20)));
  }
});

test('whatever goes in, the result is never a device name and never changes on a second pass', () => {
  // Names put together from the pieces that matter here: device names, hyphens and tildes,
  // blanks, dots, long runs that force a cut, wide characters that force a cut by bytes, and
  // short extensions.
  const starts = ['nul', 'CON', 'aux', 'com1', `LPT${chr(0xb2)}`, 'conin$', 'CONOUT$', 'prn', 'nu', 'cons', '_nul', ' nul', '.con', '-nul', '~CON', '--', `${chr(0x3164)}-aux`, '-'];
  const middles = ['', ' ', '  ', '.', ' .', '. ', ' x', 'x', '-', '~', ' -', ' '.repeat(97), ' '.repeat(120), '.'.repeat(120), 'a'.repeat(97), chr(0x3000).repeat(90), chr(0x6f22).repeat(84), `${' '.repeat(95)}.`, chr(0x3164).repeat(120), `${chr(0xa0)}${chr(0x2800)}`, '-'.repeat(120)];
  const ends = ['', '.txt', ' .txt', '.tar.gz', 'x', ' x.cfg', '.', ' ', '-', '~', ' -', '.-', `.${'e'.repeat(15)}`, `.${'e'.repeat(16)}`, `${chr(0x6f22)}.x`, `${chr(0x3164)}.txt`];
  let checked = 0;
  for (const start of starts) {
    for (const middle of middles) {
      for (const end of ends) {
        holdsThePromises(sanitizeFileName(start + middle + end), JSON.stringify([start, middle.slice(0, 4), middle.length, end]));
        checked += 1;
      }
    }
  }
  assert.equal(checked, starts.length * middles.length * ends.length);
});

// ---------------------------------------------------------------------------------------------
// The rules of docs/PROTOCOL.md, section 7, written a second time
// ---------------------------------------------------------------------------------------------
//
// From the document alone, step by step, on a list of characters, with every code point
// spelled out: no \s and no \p classes, and nothing of crypto.mjs. Where the two differ, either
// the code or the document is wrong.

const range = (first, last) => Array.from({ length: last - first + 1 }, (_, i) => first + i);
const REMOVED = new Set([
  ...range(0x00, 0x1f),
  ...range(0x7f, 0x9f),
  ...Array.from('/\\<>:"|?*', (char) => char.codePointAt(0)),
  0x061c,
  0x200e,
  0x200f,
  ...range(0x202a, 0x202e),
  ...range(0x2066, 0x2069),
  0x2028,
  0x2029,
  ...range(0x206a, 0x206f),
  0xfeff,
]);
const BLANKS = new Set([0x20, 0xa0, 0x1680, ...range(0x2000, 0x200a), 0x202f, 0x205f, 0x3000, ...BLANK_BUT_NOT_SPACE]);
const isSurrogate = (code) => code >= 0xd800 && code <= 0xdfff;
const utf8Length = (list) => Buffer.byteLength(list.join(''), 'utf8');

// Step 5. After step 3 the only white space in a name is U+0020.
function shortenedByTheDocument(list) {
  if (list.length <= 100 && utf8Length(list) <= 255) return list;
  let extension = [];
  const dot = list.lastIndexOf('.');
  const after = dot < 0 ? [] : list.slice(dot + 1);
  if (after.length >= 1 && after.length <= 15 && !after.includes(' ')) extension = list.slice(dot);
  const rest = list.slice(0, list.length - extension.length).slice(0, 100 - extension.length);
  while (rest.length > 1 && utf8Length([...rest, ...extension]) > 255) rest.pop();
  while (rest.length > 0 && (rest[0] === '.' || rest[0] === ' ')) rest.shift();
  while (rest.length > 0 && (rest.at(-1) === '.' || rest.at(-1) === ' ')) rest.pop();
  return [...rest, ...extension];
}

function byTheDocument(name) {
  // Step 1.
  if (typeof name !== 'string') return 'download.bin';
  // Step 2. Array.from() gives an unpaired surrogate as an item of its own.
  const kept = Array.from(name).filter((char) => !REMOVED.has(char.codePointAt(0)) && !isSurrogate(char.codePointAt(0)));
  // Step 3.
  const spaced = [];
  for (const char of kept) {
    if (!BLANKS.has(char.codePointAt(0))) spaced.push(char);
    else if (spaced.at(-1) !== ' ') spaced.push(' ');
  }
  // Step 4.
  let start = 0;
  let end = spaced.length;
  while (start < end && ['.', ' ', '-', '~'].includes(spaced[start])) start += 1;
  while (end > start && ['.', ' '].includes(spaced[end - 1])) end -= 1;
  // Step 5.
  let list = shortenedByTheDocument(spaced.slice(start, end));
  // Step 6.
  const dot = list.indexOf('.');
  const head = list.slice(0, dot < 0 ? list.length : dot);
  while (head.at(-1) === ' ') head.pop();
  if (DEVICES.has(head.join('').toUpperCase())) list = shortenedByTheDocument(['_', ...list]);
  // Step 7.
  return list.length === 0 ? 'download.bin' : list.join('');
}

test('the document and the code agree on every character of the Basic Multilingual Plane', () => {
  for (let code = 0; code <= 0xffff; code += 1) {
    const char = String.fromCharCode(code);
    const where = `U+${code.toString(16)}`;
    let inside = `a${char}b`;
    if (REMOVED.has(code) || isSurrogate(code)) inside = 'ab';
    else if (BLANKS.has(code)) inside = 'a b';
    assert.equal(sanitizeFileName(`a${char}b`), inside, `${where} inside a name`);
    for (const name of [char, `${char}x${char}`, `${char}${char}x.y${char}${char}`]) {
      assert.equal(sanitizeFileName(name), byTheDocument(name), `${where}, ${name.length} characters`);
    }
  }
  // Above it nothing is removed and nothing is a blank.
  for (const code of [0x10000, 0x1f600, 0x1d173, 0xe0001, 0xe0020, 0xe007f, 0xf0000, 0x10ffff]) {
    assert.equal(sanitizeFileName(`a${chr(code)}b`), `a${chr(code)}b`, `U+${code.toString(16)}`);
    assert.equal(byTheDocument(`a${chr(code)}b`), `a${chr(code)}b`, `U+${code.toString(16)}`);
  }
});

test('the document and the code agree at the bounds: 100 characters, 255 bytes, extensions of 15 and 16', () => {
  const tails = ['', '.t', `.${'e'.repeat(15)}`, `.${'e'.repeat(16)}`, `.${chr(0x1f600).repeat(15)}`, ' .x', '.x ', '..x', '-', ' -.x', `${chr(0x3164)}.x`];
  for (const unit of ['a', chr(0xe9), chr(0x6f22), chr(0x1f600)]) {
    for (const count of [84, 85, 86, 99, 100, 101, 127, 128, 254, 255, 256]) {
      for (const front of ['', '-', '~.', 'nul.']) {
        for (const tail of tails) {
          const name = front + unit.repeat(count) + tail;
          const where = `${JSON.stringify(front)} + ${count} x U+${unit.codePointAt(0).toString(16)} + ${JSON.stringify(tail)}`;
          assert.equal(sanitizeFileName(name), byTheDocument(name), where);
          holdsThePromises(sanitizeFileName(name), where);
        }
      }
    }
  }
});

test('the document and the code agree on generated names', () => {
  // A small generator with a fixed seed: the same names on every run.
  let state = 0x2545f491;
  const next = (below) => {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    return state % below;
  };
  const pieces = [
    ...['a', 'B', '_', '$', '.', '.', ' ', ' ', '-', '-', '~', '~'],
    ...[0xa0, 0x3000, 0x2003, 0x115f, 0x1160, 0x2800, 0x3164, 0xffa0].map(chr),
    ...['/', '\\', ':', '?', '*', '<', '"', '|', '\0', '\t', '\n'],
    ...[0x7f, 0x85, 0x202e, 0x200f, 0x2066, 0x61c, 0x2028, 0xfeff, 0x206a].map(chr),
    ...[0x200b, 0x200c, 0x200d, 0x2060, 0xad, 0x1f600, 0x6f22, 0xe9].map(chr),
    ...[String.fromCharCode(0xd800), String.fromCharCode(0xdc00)],
    ...['con', 'CON', 'nul', 'aux', 'prn', 'COM1', 'lpt9', `com${chr(0xb9)}`, `LPT${chr(0xb3)}`, 'conin$', 'CONOUT$', `con${chr(0x131)}n$`],
    ...['.txt', '.tar.gz', '.exe', `.${'e'.repeat(15)}`, `.${chr(0x1f600).repeat(15)}`],
    ...['x'.repeat(40), chr(0x6f22).repeat(30), chr(0x1f600).repeat(30), ' '.repeat(50), '.'.repeat(50), '-'.repeat(40), chr(0x3164).repeat(40)],
  ];
  for (let round = 0; round < 30000; round += 1) {
    let name = '';
    const count = 1 + next(9);
    for (let i = 0; i < count; i += 1) name += pieces[next(pieces.length)];
    const clean = sanitizeFileName(name);
    const where = `name ${round}`;
    assert.equal(clean, byTheDocument(name), where);
    holdsThePromises(clean, where);
  }
});

test('the names that docs/PROTOCOL.md gives as examples come out as it says', () => {
  // The intruders of its first paragraph.
  assert.equal(sanitizeFileName('../../x'), 'x');
  assert.equal(sanitizeFileName(`exe${chr(0x202e)}txt.pdf`), 'exetxt.pdf');
  // What the rules do not promise.
  assert.equal(sanitizeFileName('photo.jpg.exe'), 'photo.jpg.exe');
  assert.equal(sanitizeFileName(`a${chr(0x200b)}b.txt`), `a${chr(0x200b)}b.txt`);
  assert.equal(sanitizeFileName(`a${chr(0x2060)}b.txt`), `a${chr(0x2060)}b.txt`);
  assert.equal(sanitizeFileName(`invoice.pdf${' '.repeat(80)}.exe`), 'invoice.pdf .exe');
  // Step 6: a dotless i becomes "I" in upper case.
  assert.equal(sanitizeFileName(`con${chr(0x131)}n$`), `_con${chr(0x131)}n$`);
  // Step 7.
  assert.equal(sanitizeFileName(''), 'download.bin');
  // Its two vectors, and the third file among them, by the name that each stores.
  const files = vectors.blobs.filter((vector) => vector.item.kind === 'file');
  assert.deepEqual(files.map((vector) => vector.name), ['file-basic', 'file-unsafe-name', 'file-without-name']);
  for (const vector of files) {
    assert.equal(sanitizeFileName(vector.stored_name), vector.item.name, vector.name);
    assert.equal(byTheDocument(vector.stored_name), vector.item.name, vector.name);
  }
  assert.equal(sanitizeFileName(`..\\..\\docs/re${chr(0x202e)}port?.txt `), 'docsreport.txt');
});
