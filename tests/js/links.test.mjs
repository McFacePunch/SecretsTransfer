// makeLink() and parseLink(): <origin>/s#1.<id>.<key>.<check>

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { CryptoError, makeLink, parseLink, seal } from '../../web/assets/crypto.mjs';
import { nodeCheck } from './helpers.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const { id, key, check, link, origin } = vectors.links[0];
const fragment = link.slice(link.indexOf('#'));

const rejectsBadLink = (promise) =>
  assert.rejects(promise, (error) => error instanceof CryptoError && error.code === 'bad_link');

/** Replaces one character with a different one from the same alphabet. */
function alter(text, index, alphabet) {
  const replacement = text[index] === alphabet[0] ? alphabet[1] : alphabet[0];
  return text.slice(0, index) + replacement + text.slice(index + 1);
}

test('makeLink() then parseLink() round trips', async () => {
  for (let i = 0; i < 20; i += 1) {
    const sealed = await seal({ kind: 'text', text: `secret ${i}` });
    const someId = i.toString(16).padStart(2, '0').repeat(16);
    const made = await makeLink('https://secrets.example', someId, sealed.key);
    assert.match(made, /^https:\/\/secrets\.example\/s#1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{4}$/);
    assert.deepEqual(await parseLink(made), { id: someId, key: sealed.key });
    // The page hands over location.hash, which starts at the "#".
    assert.deepEqual(await parseLink(made.slice(made.indexOf('#'))), { id: someId, key: sealed.key });
  }
});

test('the check digits are the first two bytes of SHA-256 over "<id>.<key>"', async () => {
  for (const vector of vectors.links) {
    assert.equal(nodeCheck(vector.id, vector.key), vector.check);
    assert.equal(await makeLink(vector.origin, vector.id, vector.key), vector.link);
    assert.deepEqual(await parseLink(vector.link), { id: vector.id, key: vector.key });
  }
});

test('makeLink() tolerates a trailing slash on the origin and refuses malformed parts', async () => {
  assert.equal(await makeLink(`${origin}/`, id, key), link);
  assert.equal(await makeLink(`${origin}///`, id, key), link);
  await rejectsBadLink(makeLink(origin, id.toUpperCase(), key));
  await rejectsBadLink(makeLink(origin, id.slice(1), key));
  await rejectsBadLink(makeLink(origin, `${id}0`, key));
  await rejectsBadLink(makeLink(origin, id, key.slice(1)));
  await rejectsBadLink(makeLink(origin, id, `${key}A`));
  await rejectsBadLink(makeLink(origin, id, key.replace(/.$/, '+')));
  await rejectsBadLink(makeLink(origin, null, key));
  await rejectsBadLink(makeLink(null, id, key));
});

test('a wrong check is refused', async () => {
  for (let index = 0; index < 4; index += 1) {
    const wrong = alter(check, index, '0123456789abcdef');
    assert.equal(await parseLink(`${origin}/s#1.${id}.${key}.${wrong}`), null);
  }
  const upperCheck = check.toUpperCase();
  assert.notEqual(upperCheck, check, 'the example check has letters in it');
  assert.equal(await parseLink(`${origin}/s#1.${id}.${key}.${upperCheck}`), null);
});

test('a link whose id or key was altered no longer matches its check', async () => {
  for (const index of [0, 15, 31]) {
    const otherId = alter(id, index, '0123456789abcdef');
    assert.notEqual(nodeCheck(otherId, key), check, 'the fixed example really changes the check');
    assert.equal(await parseLink(`#1.${otherId}.${key}.${check}`), null);
  }
  for (const index of [0, 20, 41]) {
    const otherKey = alter(key, index, 'ABCDEFGH');
    assert.notEqual(nodeCheck(id, otherKey), check, 'the fixed example really changes the check');
    assert.equal(await parseLink(`#1.${id}.${otherKey}.${check}`), null);
  }
});

test('wrong lengths are refused', async () => {
  const bad = [
    `#1.${id.slice(1)}.${key}.${check}`,
    `#1.${id}0.${key}.${check}`,
    `#1.${id}.${key.slice(1)}.${check}`,
    `#1.${id}.${key}A.${check}`,
    `#1.${id}.${key}.${check.slice(1)}`,
    `#1.${id}.${key}.`,
    `#1.${id}.${key}`,
    `#1.${id}.`,
    `#1.${id}`,
    '#1.',
    '#',
    '',
  ];
  for (const candidate of bad) {
    assert.equal(await parseLink(candidate), null, candidate.slice(0, 12));
  }
});

test('an uppercase or non-hex id is refused', async () => {
  const upper = id.toUpperCase();
  assert.notEqual(upper, id);
  // Even with check digits that match the uppercase spelling.
  assert.equal(await parseLink(`#1.${upper}.${key}.${nodeCheck(upper, key)}`), null);
  assert.equal(await parseLink(`#1.${upper}.${key}.${check}`), null);
  const notHex = `g${id.slice(1)}`;
  assert.equal(await parseLink(`#1.${notHex}.${key}.${nodeCheck(notHex, key)}`), null);
});

test('a key outside the alphabet, or with stray bits in its last character, is refused', async () => {
  for (const badKey of [key.replace(/.$/, '+'), key.replace(/.$/, '/'), key.replace(/.$/, '='), key.replace(/^./, '.'), key.replace(/^./, '%')]) {
    assert.equal(await parseLink(`#1.${id}.${badKey}.${nodeCheck(id, badKey)}`), null);
  }
  // "B" can never end the 43-character form of 32 bytes. The check digits here are correct
  // for this spelling, so only the key rule refuses it.
  const stray = `${key.slice(0, 42)}B`;
  assert.equal(await parseLink(`#1.${id}.${stray}.${nodeCheck(id, stray)}`), null);
});

test('text after the check is ignored', async () => {
  const tails = ['', '.', ',', ')', ' ', ' and then some words', '?utm_source=mail', '&x=1', '#again', '%20', '\n', 'ffff', '.extra.parts'];
  for (const tail of tails) {
    assert.deepEqual(await parseLink(link + tail), { id, key }, JSON.stringify(tail));
    assert.deepEqual(await parseLink(fragment + tail), { id, key }, JSON.stringify(tail));
  }
});

test('a missing or different version prefix is refused', async () => {
  const bad = [
    `#${id}.${key}.${check}`,
    `#.${id}.${key}.${check}`,
    `#2.${id}.${key}.${check}`,
    `#0.${id}.${key}.${check}`,
    `#11.${id}.${key}.${check}`,
    `#1${id}.${key}.${check}`,
    `#1-${id}.${key}.${check}`,
    `# 1.${id}.${key}.${check}`,
    `#x1.${id}.${key}.${check}`,
    `1.${id}.${key}.${check}`,
    `${origin}/s?1.${id}.${key}.${check}`,
    `${origin}/s/1.${id}.${key}.${check}`,
  ];
  for (const candidate of bad) {
    assert.equal(await parseLink(candidate), null, candidate.slice(0, 12));
  }
});

test('only the fragment matters, and it starts at the first "#"', async () => {
  assert.deepEqual(await parseLink(`https://other.example:8443/anything/at/all?q=1${fragment}`), { id, key });
  assert.equal(await parseLink(`${origin}/s#junk${fragment}`), null);
});

test('things that are not strings are refused', async () => {
  for (const notText of [null, undefined, 42, {}, [], new URL(link)]) {
    assert.equal(await parseLink(notText), null);
  }
});
