// generatePassword(): the pure function behind the generator page. Importing the page module
// here, where there is no document, must only define things.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { CHARSETS, MAX_LENGTH, MIN_LENGTH, generatePassword } from '../../web/assets/generate.mjs';

const ALL = ['lower', 'upper', 'digits', 'symbols'];
const subsets = [];
for (let mask = 1; mask < 16; mask += 1) subsets.push(ALL.filter((_, bit) => mask & (1 << bit)));

test('the character sets are what the page says they are', () => {
  assert.equal(CHARSETS.lower, 'abcdefghijklmnopqrstuvwxyz');
  assert.equal(CHARSETS.upper, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  assert.equal(CHARSETS.digits, '0123456789');
  assert.match(CHARSETS.symbols, /^[!-\/:-@\[-`{-~]+$/, 'printable ASCII punctuation only');
  const everything = ALL.map((name) => CHARSETS[name]).join('');
  assert.equal(new Set(everything).size, everything.length, 'no character appears twice');
  assert.equal(MIN_LENGTH, 8);
  assert.equal(MAX_LENGTH, 128);
});

test('the length is honoured', () => {
  for (let length = MIN_LENGTH; length <= MAX_LENGTH; length += 1) {
    assert.equal(generatePassword(length, ALL).length, length);
  }
});

test('only the selected sets are used, and each of them at least once', () => {
  for (const sets of subsets) {
    const allowed = sets.map((name) => CHARSETS[name]).join('');
    for (const length of [8, 9, 20, 128]) {
      for (let round = 0; round < 40; round += 1) {
        const password = generatePassword(length, sets);
        assert.equal(password.length, length);
        for (const char of password) {
          assert.ok(allowed.includes(char), `"${char}" is not in ${sets.join('+')}`);
        }
        for (const name of sets) {
          assert.ok(Array.from(password).some((char) => CHARSETS[name].includes(char)), `nothing from ${name}`);
        }
      }
    }
  }
});

test('the shortest password with every set still contains every set', () => {
  for (let round = 0; round < 2000; round += 1) {
    const password = generatePassword(8, ALL);
    for (const name of ALL) {
      assert.ok(Array.from(password).some((char) => CHARSETS[name].includes(char)));
    }
  }
});

test('passwords do not repeat', () => {
  const seen = new Set();
  for (let round = 0; round < 500; round += 1) seen.add(generatePassword(20, ALL));
  assert.equal(seen.size, 500);
});

test('invalid lengths and sets are refused', () => {
  for (const length of [0, 7, 129, 1000, -8, 8.5, NaN, Infinity, '20', null, undefined]) {
    assert.throws(() => generatePassword(length, ALL), RangeError);
  }
  for (const sets of [[], ['vowels'], ['lower', 'nope'], ['constructor'], ['__proto__'], 'lower', null, undefined, {}]) {
    assert.throws(() => generatePassword(20, sets), RangeError);
  }
  // Naming a set twice is the same as naming it once.
  assert.match(generatePassword(12, ['digits', 'digits']), /^[0-9]{12}$/);
});

test('no character is over- or under-represented', () => {
  // 128 characters with all four sets: a password without one of the sets is so unlikely that
  // the "at least one of each" rule does not shift the frequencies. With 2,000 passwords every
  // character is expected about 3,000 times, with a standard deviation near 55. The bounds
  // below are about eight standard deviations wide, so an honest generator never fails, while
  // the classic "byte % size" mistake makes some characters a third more common and fails.
  const alphabet = ALL.map((name) => CHARSETS[name]).join('');
  const counts = new Map(Array.from(alphabet, (char) => [char, 0]));
  const passwords = 2000;
  for (let round = 0; round < passwords; round += 1) {
    for (const char of generatePassword(128, ALL)) counts.set(char, counts.get(char) + 1);
  }
  const expected = (passwords * 128) / alphabet.length;
  let chiSquare = 0;
  for (const [char, count] of counts) {
    assert.ok(Math.abs(count - expected) < expected * 0.15, `"${char}" appeared ${count} times, expected about ${Math.round(expected)}`);
    chiSquare += (count - expected) ** 2 / expected;
  }
  // With one degree of freedom fewer than there are characters (about 85), chance alone gives
  // a value near 85 with a standard deviation of about 13.
  assert.ok(chiSquare < 220, `chi-square ${chiSquare.toFixed(1)} is far above what chance explains`);
});

test('single sets are uniform too', () => {
  for (const name of ALL) {
    const set = CHARSETS[name];
    const counts = new Map(Array.from(set, (char) => [char, 0]));
    const draws = 400 * 128;
    for (let round = 0; round < 400; round += 1) {
      for (const char of generatePassword(128, [name])) counts.set(char, counts.get(char) + 1);
    }
    const expected = draws / set.length;
    for (const [char, count] of counts) {
      assert.ok(Math.abs(count - expected) < expected * 0.2, `${name}: "${char}" appeared ${count} times, expected about ${Math.round(expected)}`);
    }
  }
});

test('bytes that would favour the first characters are thrown away', () => {
  // With only digits, 250 to 255 must be discarded: 256 is not a multiple of 10.
  const feed = (values) => {
    let next = 0;
    return (bytes) => {
      for (let i = 0; i < bytes.length; i += 1) {
        bytes[i] = values[next % values.length];
        next += 1;
      }
    };
  };
  assert.equal(generatePassword(8, ['digits'], feed([250, 251, 252, 253, 254, 255, 0, 11, 22, 33, 44, 55, 66, 77])), '01234567');
  assert.equal(generatePassword(8, ['digits'], feed([249, 255, 240])), '90909090');
  // 26 letters: 234 is the first byte that must go (234 = 9 * 26).
  assert.equal(generatePassword(8, ['lower'], feed([233, 234, 255, 0, 25, 26])), 'zazazaza');
});

test('the random bytes that a password is made of are overwritten', () => {
  // The bytes are the password in another form. generatePassword() asks for them in arrays of
  // its own, and every one of those is zero when it is done: when a password came of them, and
  // when none did.
  const given = [];
  let last = 0;
  const counting = (bytes) => {
    given.push(bytes);
    for (let i = 0; i < bytes.length; i += 1) {
      last = (last + 37) % 256;
      bytes[i] = last;
    }
  };
  assert.equal(generatePassword(20, ALL, counting).length, 20);
  assert.ok(given.length > 0, 'the bytes came from the source that was handed in');
  assert.ok(given.every((bytes) => bytes.every((byte) => byte === 0)), 'the bytes of a password are zero afterwards');

  // A source that gives nothing usable: every array it filled is zero when the attempt ends.
  given.length = 0;
  const stuck = (bytes) => {
    given.push(bytes);
    bytes.fill(255);
  };
  assert.throws(() => generatePassword(20, ['digits'], stuck), /random source/);
  assert.ok(given.length > 0);
  assert.ok(given.every((bytes) => bytes.every((byte) => byte === 0)), 'the bytes of a failed attempt are zero afterwards');
});

test('a broken random source is an error, not an endless loop or a weak password', () => {
  const stuck = (value) => (bytes) => bytes.fill(value);
  assert.throws(() => generatePassword(20, ['digits'], stuck(255)), /random source/);
  // Always the same accepted byte: a password of one repeated character can never contain
  // all four sets, so this must give up rather than return it.
  assert.throws(() => generatePassword(20, ALL, stuck(0)), /random source/);
  // With one set selected the same source is technically valid output.
  assert.equal(generatePassword(8, ['lower'], stuck(0)), 'aaaaaaaa');
});
