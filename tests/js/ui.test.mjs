// The pure parts of ui.mjs and create.mjs: words, sizes, durations, and the decisions the
// create form makes. Importing both where there is no document must only define things.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ApiError } from '../../web/assets/api.mjs';
import { contentProblem, expiryChoices, readsFromForm, viewChoices } from '../../web/assets/create.mjs';
import { CryptoError, maxPlaintextBytes } from '../../web/assets/crypto.mjs';
import { canEncrypt, dateAfter, errorMessage, formatBytes, formatDateTime, formatDuration, linkSummary, remainingNotice } from '../../web/assets/ui.mjs';

const SERVER_CODES = ['bad_request', 'forbidden', 'create_not_allowed', 'not_found', 'method_not_allowed', 'timeout', 'length_required', 'too_large', 'unsupported_media_type', 'rate_limited', 'busy', 'unavailable', 'storage_full', 'internal'];
const CLIENT_CODES = ['network', 'bad_response', 'bad_link', 'bad_version', 'corrupt'];
const FALLBACK = errorMessage(new Error('anything'));

test('every error code has its own fixed sentence', () => {
  for (const code of [...SERVER_CODES, ...CLIENT_CODES]) {
    const sentence = errorMessage(new ApiError(code));
    assert.notEqual(sentence, FALLBACK, code);
    assert.match(sentence, /^[A-Z].*\.$/, code);
    assert.ok(!sentence.includes(code) || !code.includes('_'), `the raw code "${code}" is not shown`);
  }
  assert.equal(errorMessage(new ApiError('not_found')), 'This secret does not exist, has expired, or was already viewed.');
  assert.match(errorMessage(new CryptoError('corrupt')), /key in this link does not match/);
  assert.match(errorMessage(new ApiError('create_not_allowed')), /restricted on this instance/);
});

test('error text itself is never shown, only the sentence for its code', () => {
  const leaky = new Error('SECRET-IN-MESSAGE');
  leaky.code = 'internal';
  leaky.stack = 'SECRET-IN-STACK';
  assert.ok(!errorMessage(leaky).includes('SECRET'));
  for (const strange of [null, undefined, 'a string', 42, {}, { code: 42 }, { code: 'no_such_code' }, { code: '__proto__' }, { code: 'constructor' }, new TypeError('SECRET'), new DOMException('SECRET', 'NotReadableError')]) {
    assert.equal(errorMessage(strange), FALLBACK);
  }
});

test('errors that pass with time say when to try again', () => {
  assert.match(errorMessage(new ApiError('rate_limited', { retryAfter: 30 })), /Try again in 30 seconds\.$/);
  assert.match(errorMessage(new ApiError('rate_limited', { retryAfter: 1800 })), /Try again in 30 minutes\.$/);
  assert.match(errorMessage(new ApiError('busy', { retryAfter: 1 })), /Try again in 1 second\.$/);
  assert.match(errorMessage(new ApiError('busy')), /Try again in a moment\.$/);
  assert.match(errorMessage(new ApiError('rate_limited', { retryAfter: 0 })), /Try again in a moment\.$/);
  assert.match(errorMessage(new ApiError('unavailable', { retryAfter: 90 })), /Try again in 1 minute 30 seconds\./);
  // Codes that waiting does not fix say nothing about waiting, whatever the header said.
  assert.doesNotMatch(errorMessage(new ApiError('not_found', { retryAfter: 30 })), /Try again in/);
  assert.doesNotMatch(errorMessage(new ApiError('too_large', { retryAfter: 30 })), /Try again in/);
});

test('server-side faults end with the request id for the operator, other errors do not', () => {
  assert.match(errorMessage(new ApiError('internal', { requestId: '0123456789abcdef' })), /\(Reference: 0123456789abcdef\)$/);
  assert.match(errorMessage(new ApiError('unavailable', { requestId: 'abc', retryAfter: 5 })), /Try again in 5 seconds\. \(Reference: abc\)$/);
  assert.doesNotMatch(errorMessage(new ApiError('internal')), /Reference/);
  assert.doesNotMatch(errorMessage(new ApiError('not_found', { requestId: '0123456789abcdef' })), /Reference/);
  assert.doesNotMatch(errorMessage(new ApiError('rate_limited', { requestId: '0123456789abcdef' })), /Reference/);
});

test('formatBytes() rounds down and uses familiar units', () => {
  const cases = [
    [0, '0 bytes'],
    [1, '1 byte'],
    [2, '2 bytes'],
    [1023, '1023 bytes'],
    [1024, '1 KB'],
    [1536, '1.5 KB'],
    [1048575, '1023 KB'],
    [1048576, '1 MB'],
    [10484730, '9.9 MB'],
    [10485760, '10 MB'],
    [104857600, '100 MB'],
    [157286400, '150 MB'],
    [1073741824, '1 GB'],
    [1610612736, '1.5 GB'],
  ];
  for (const [bytes, text] of cases) assert.equal(formatBytes(bytes), text);
  for (const useless of [-1, NaN, Infinity, undefined, null, '5']) assert.equal(formatBytes(useless), '');
  // The largest plaintext under the default limit never reads as more than it is.
  assert.equal(formatBytes(maxPlaintextBytes(10485760)), '9.9 MB');
});

test('formatDuration() uses at most two neighbouring units', () => {
  const cases = [
    [0, '0 seconds'],
    [1, '1 second'],
    [30, '30 seconds'],
    [60, '1 minute'],
    [90, '1 minute 30 seconds'],
    [300, '5 minutes'],
    [3599, '59 minutes 59 seconds'],
    [3600, '1 hour'],
    [3601, '1 hour'],
    [5400, '1 hour 30 minutes'],
    [86399, '23 hours 59 minutes'],
    [86400, '1 day'],
    [90000, '1 day 1 hour'],
    [86460, '1 day'],
    [604800, '7 days'],
    [2592000, '30 days'],
    [59.6, '1 minute'],
  ];
  for (const [seconds, text] of cases) assert.equal(formatDuration(seconds), text, String(seconds));
  for (const useless of [-5, NaN, undefined, null]) assert.equal(formatDuration(useless), '0 seconds');
});

test('dates are the visitor\u{2019}s local time, a number of seconds from now', () => {
  const now = Date.UTC(2026, 10, 15, 12, 0, 0);
  assert.equal(dateAfter(3600, now).getTime(), now + 3600000);
  const expected = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(now));
  assert.equal(formatDateTime(new Date(now)), expected);
  assert.ok(expected.length > 5);
});

test('linkSummary() says when the link expires and how often it opens', () => {
  const now = Date.UTC(2026, 10, 15, 12, 0, 0);
  const at = (seconds) => formatDateTime(new Date(now + seconds * 1000));
  assert.equal(linkSummary(86400, 1, now), `This link expires in 1 day (${at(86400)}) and can be opened once.`);
  assert.equal(linkSummary(300, 2, now), `This link expires in 5 minutes (${at(300)}) and can be opened 2 times.`);
  assert.equal(linkSummary(3600, 100, now), `This link expires in 1 hour (${at(3600)}) and can be opened 100 times.`);
  assert.equal(linkSummary(604800, 'unlimited', now), `This link expires in 7 days (${at(604800)}) and can be opened any number of times until then.`);
});

test('remainingNotice() states exactly one of: last view, views left, available until', () => {
  const now = Date.UTC(2026, 10, 15, 12, 0, 0);
  assert.deepEqual(remainingNotice(0, 500, now), { state: 'last', text: 'This was the last view. The secret is now destroyed.' });
  assert.deepEqual(remainingNotice(1, 500, now), { state: 'count', text: '1 view is left.' });
  assert.deepEqual(remainingNotice(2, 500, now), { state: 'count', text: '2 views are left.' });
  assert.deepEqual(remainingNotice(253, null, now), { state: 'count', text: '253 views are left.' });
  assert.deepEqual(remainingNotice('unlimited', 3600, now), {
    state: 'until',
    text: `This secret stays available until ${formatDateTime(new Date(now + 3600000))}.`,
  });
  assert.deepEqual(remainingNotice('unlimited', null, now), { state: 'until', text: 'This secret stays available until it expires.' });
  for (const unknown of [null, undefined, -1, 1.5, '3', NaN]) {
    assert.equal(remainingNotice(unknown, 500, now).state, 'unknown');
  }
});

test('canEncrypt() needs a secure context and WebCrypto', () => {
  const subtle = { encrypt() {} };
  const getRandomValues = () => {};
  assert.equal(canEncrypt({ isSecureContext: true, crypto: { subtle, getRandomValues } }), true);
  assert.equal(canEncrypt({ isSecureContext: false, crypto: { subtle, getRandomValues } }), false);
  assert.equal(canEncrypt({ crypto: { subtle, getRandomValues } }), false);
  assert.equal(canEncrypt({ isSecureContext: true, crypto: { getRandomValues } }), false);
  assert.equal(canEncrypt({ isSecureContext: true, crypto: { subtle } }), false);
  assert.equal(canEncrypt({ isSecureContext: true }), false);
  assert.equal(canEncrypt({}), false);
});

test('expiryChoices() offers the standard lifetimes the operator allows', () => {
  assert.deepEqual(expiryChoices({ min: 60, default: 86400, max: 604800 }), { options: [300, 3600, 86400, 604800], selected: 86400 });
  assert.deepEqual(expiryChoices({ min: 60, default: 3600, max: 86400 }), { options: [300, 3600, 86400], selected: 3600 });
  assert.deepEqual(expiryChoices({ min: 3600, default: 86400, max: 2592000 }), { options: [3600, 86400, 604800], selected: 86400 });
  assert.deepEqual(expiryChoices({ min: 300, default: 300, max: 300 }), { options: [300], selected: 300 });
  // Bounds are inclusive.
  assert.deepEqual(expiryChoices({ min: 3600, default: 3600, max: 86400 }).options, [3600, 86400]);
  assert.deepEqual(expiryChoices({ min: 3601, default: 7200, max: 86399 }).options, [7200]);
});

test('expiryChoices() offers and preselects an operator default that is not a standard lifetime', () => {
  // The default takes its place among the standard lifetimes. It is never rounded to one of
  // them: not up, which would make secrets live longer than the operator chose, and not down.
  assert.deepEqual(expiryChoices({ min: 60, default: 432000, max: 604800 }), { options: [300, 3600, 86400, 432000, 604800], selected: 432000 });
  assert.deepEqual(expiryChoices({ min: 60, default: 43200, max: 604800 }), { options: [300, 3600, 43200, 86400, 604800], selected: 43200 });
  assert.deepEqual(expiryChoices({ min: 60, default: 600, max: 604800 }), { options: [300, 600, 3600, 86400, 604800], selected: 600 });
  assert.deepEqual(expiryChoices({ min: 60, default: 60, max: 604800 }), { options: [60, 300, 3600, 86400, 604800], selected: 60 });
  assert.deepEqual(expiryChoices({ min: 60, default: 1209600, max: 2592000 }), { options: [300, 3600, 86400, 604800, 1209600], selected: 1209600 });
  assert.deepEqual(expiryChoices({ min: 3600, default: 7200, max: 86400 }), { options: [3600, 7200, 86400], selected: 7200 });
  // Whatever the settings: the selection is offered, lies within the bounds, is the default
  // itself whenever the default is allowed, and the options are in ascending order without repeats.
  const values = [1, 60, 299, 300, 301, 1950, 3600, 43200, 86400, 500000, 604800, 604801, 2592000];
  for (const min of values) {
    for (const max of values.filter((value) => value >= min)) {
      for (const wanted of values) {
        const { options, selected } = expiryChoices({ min, default: wanted, max });
        const where = JSON.stringify({ min, default: wanted, max });
        assert.ok(options.includes(selected), where);
        assert.ok(options.every((seconds) => seconds >= min && seconds <= max), where);
        assert.deepEqual(options, [...new Set(options)].sort((a, b) => a - b), where);
        if (wanted >= min && wanted <= max) assert.equal(selected, wanted, where);
        assert.ok(selected <= Math.max(wanted, min), `${where}: never longer than the default, unless the minimum forces it`);
        for (const step of [300, 3600, 86400, 604800]) {
          assert.equal(options.includes(step), step >= min && step <= max, `${where}: standard lifetime ${step}`);
        }
      }
    }
  }
});

test('expiryChoices() falls back to the operator default when no standard lifetime is allowed', () => {
  assert.deepEqual(expiryChoices({ min: 600, default: 900, max: 1800 }), { options: [900], selected: 900 });
  assert.deepEqual(expiryChoices({ min: 60, default: 120, max: 240 }), { options: [120], selected: 120 });
  // A default outside its own bounds is pulled inside them.
  assert.deepEqual(expiryChoices({ min: 600, default: 5000, max: 1800 }), { options: [1800], selected: 1800 });
  assert.deepEqual(expiryChoices({ min: 600, default: 1, max: 1800 }), { options: [600], selected: 600 });
});

test('viewChoices() follows the operator\u{2019}s read settings', () => {
  assert.deepEqual(viewChoices({ default: 1, max: 100, unlimited: true }), { max: 100, allowCount: true, allowUnlimited: true, selected: 'once', count: 2 });
  assert.deepEqual(viewChoices({ default: 5, max: 100, unlimited: false }), { max: 100, allowCount: true, allowUnlimited: false, selected: 'count', count: 5 });
  assert.deepEqual(viewChoices({ default: 1, max: 1, unlimited: false }), { max: 1, allowCount: false, allowUnlimited: false, selected: 'once', count: 2 });
  assert.deepEqual(viewChoices({ default: 50, max: 10, unlimited: true }), { max: 10, allowCount: true, allowUnlimited: true, selected: 'count', count: 10 });
  // The API never takes more than 254.
  assert.equal(viewChoices({ default: 1, max: 1000, unlimited: false }).max, 254);
  assert.equal(viewChoices({ default: 1, max: 100, unlimited: 'yes' }).allowUnlimited, false);
});

test('readsFromForm() turns the access choice into the reads to request', () => {
  const choices = viewChoices({ default: 1, max: 100, unlimited: true });
  assert.deepEqual(readsFromForm('once', '', choices), { reads: 1 });
  assert.deepEqual(readsFromForm('once', '50', choices), { reads: 1 });
  assert.deepEqual(readsFromForm('count', '2', choices), { reads: 2 });
  assert.deepEqual(readsFromForm('count', ' 100 ', choices), { reads: 100 });
  assert.deepEqual(readsFromForm('unlimited', '7', choices), { reads: 'unlimited' });
  for (const bad of ['', '1', '0', '101', '-3', '2.5', '1e2', 'ten', '0x10', '9999']) {
    const result = readsFromForm('count', bad, choices);
    assert.equal(result.reads, undefined, bad);
    assert.equal(result.message, 'Enter a number of views from 2 to 100.');
  }
  // A choice the operator does not allow, or one that does not exist, is the safest one: once.
  const strict = viewChoices({ default: 1, max: 1, unlimited: false });
  assert.deepEqual(readsFromForm('unlimited', '', strict), { reads: 1 });
  assert.deepEqual(readsFromForm('count', '5', strict), { reads: 1 });
  assert.deepEqual(readsFromForm('whatever', '5', choices), { reads: 1 });
});

test('contentProblem() refuses empty input and anything over the limit', () => {
  const limit = maxPlaintextBytes(29 + 2048);
  assert.equal(limit, 2042);

  assert.equal(contentProblem({ kind: 'text', text: 'hunter2' }, limit), null);
  assert.equal(contentProblem({ kind: 'text', text: ' x ' }, limit), null);
  for (const empty of ['', ' ', '\n', ' \t\r\n ']) {
    assert.equal(contentProblem({ kind: 'text', text: empty }, limit), 'Enter the text you want to share.');
  }
  assert.equal(contentProblem({ kind: 'text', text: 'a'.repeat(2042) }, limit), null);
  assert.match(contentProblem({ kind: 'text', text: 'a'.repeat(2043) }, limit), /too long.*up to 1\.9 KB/);
  // Bytes count, not characters: 1,021 two-byte characters fit, 1,022 do not.
  assert.equal(contentProblem({ kind: 'text', text: '\u{E9}'.repeat(1021) }, limit), null);
  assert.match(contentProblem({ kind: 'text', text: '\u{E9}'.repeat(1022) }, limit), /too long/);

  assert.equal(contentProblem({ kind: 'file', file: null }, limit), 'Choose the file you want to share.');
  assert.equal(contentProblem({ kind: 'file', file: { name: 'empty.txt', size: 0 } }, limit), 'This file is empty.');
  assert.equal(contentProblem({ kind: 'file', file: { name: 'a.bin', size: 1 } }, limit), null);
  // The name is stored too, so it takes room: 2042 - 5 bytes of name.
  assert.equal(contentProblem({ kind: 'file', file: { name: 'a.bin', size: 2037 } }, limit), null);
  assert.match(contentProblem({ kind: 'file', file: { name: 'a.bin', size: 2038 } }, limit), /too large \(1\.9 KB\).*up to 1\.9 KB/);
  assert.match(contentProblem({ kind: 'file', file: { name: 'movie.mkv', size: 5 * 1024 * 1024 * 1024 } }, limit), /too large \(5 GB\)/);
});
