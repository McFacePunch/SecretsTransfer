// The page scripts, run as they are served, against the real HTML files and an in-memory
// stand-in for the server. See dom.mjs for what the stand-in browser models. These tests pin
// down the behaviour that matters most: what is sent, when, and what stays on the page.

import assert from 'node:assert/strict';
import { resolveObjectURL } from 'node:buffer';
import { test } from 'node:test';

import { createApi } from '../../web/assets/api.mjs';
import { makeLink, open, parseLink, seal } from '../../web/assets/crypto.mjs';
import { loadPage } from './dom.mjs';
import { buildFrame, fakeServer, freshImport, hex, newKey, nodeSeal, until, utf8 } from './helpers.mjs';

const ORIGIN = 'https://secrets.test';
const NOT_FOUND = 'This secret does not exist, has expired, or was already viewed.';

/** Stores a secret on the stand-in server the way a sender would, and returns its link. */
async function stored(server, item, { ttl = 3600, reads = 1 } = {}) {
  const { blob, key } = await seal(item);
  const { id } = await createApi('', server.fetch).createSecret(blob, { ttl, reads });
  const link = await makeLink(ORIGIN, id, key);
  return { id, key, link, hash: link.slice(link.indexOf('#')) };
}

async function openRevealPage(options) {
  const page = loadPage('s.html', { path: '/s', ...options });
  await freshImport('web/assets/reveal.mjs');
  await until(() => !page.byId('checking').visible, 'the reveal page to finish checking the link');
  return page;
}

async function openCreatePage(options) {
  const page = loadPage('index.html', { path: '/', ...options });
  await freshImport('web/assets/create.mjs');
  return page;
}

/** Presses a button the way a user could: it has to be visible and enabled. */
async function press(page, id) {
  assert.ok(page.byId(id).usable, `#${id} can be pressed`);
  await page.byId(id).click();
}

const statusOf = (page) => page.byId('status').textContent;
const isError = (page) => page.byId('status').classList.contains('is-error');

/** A promise and the function that settles it, for holding something back until the test lets it go. */
function latch() {
  let release;
  const released = new Promise((resolve) => {
    release = resolve;
  });
  return { released, release };
}

/**
 * A fetch that hands every request to the server at once but holds back the answers to one
 * path until release() is called: the request has arrived, its answer is still on the way.
 */
function holding(server, path) {
  const hold = latch();
  let held = 0;
  const fetch = async (url, init) => {
    const answer = await server.fetch(url, init).then(
      (response) => () => response,
      (error) => () => {
        throw error;
      },
    );
    if (new URL(String(url), ORIGIN).pathname === path) {
      held += 1;
      await hold.released;
    }
    return answer();
  };
  return { fetch, release: hold.release, held: () => held };
}

/**
 * Makes one crypto.subtle method wait, each call until release() is called. `finished` counts
 * the calls that have handed their result back. restore() puts the real method back.
 */
function holdSubtle(t, method) {
  const hold = latch();
  const real = globalThis.crypto.subtle[method];
  let calls = 0;
  let finished = 0;
  const mocked = t.mock.method(globalThis.crypto.subtle, method, async function held(...args) {
    calls += 1;
    await hold.released;
    try {
      return await real.apply(this, args);
    } finally {
      finished += 1;
    }
  });
  return { release: hold.release, calls: () => calls, finished: () => finished, restore: () => mocked.mock.restore() };
}

/**
 * A clock that only the test moves, for the rest of the test `t`: setTimeout and clearTimeout
 * are replaced, and a timer runs when advance() has brought the time to it, and never by
 * itself. Put it in place when the page has loaded: until() waits on the real clock.
 */
function ownClock(t) {
  const waiting = new Set();
  let now = 0;
  t.mock.method(globalThis, 'setTimeout', (callback, delay) => {
    const timer = { callback, delay, due: now + delay };
    waiting.add(timer);
    return timer;
  });
  t.mock.method(globalThis, 'clearTimeout', (timer) => {
    waiting.delete(timer);
  });
  return {
    /** The delays that the timers which are still waiting were set with, in the order in which they were set. */
    delays: () => Array.from(waiting, (timer) => timer.delay),
    /** Moves the time on by `ms` milliseconds and runs the timers that are due by then, the earliest first. */
    advance(ms) {
      now += ms;
      for (const timer of [...waiting].sort((a, b) => a.due - b.due)) {
        if (timer.due <= now && waiting.delete(timer)) timer.callback();
      }
    },
  };
}

/**
 * Keeps every array that Uint8Array.prototype.slice hands out, for the rest of the test `t`:
 * {bytes, held}, the array itself and a copy of what it held when it was made. open() makes the
 * bytes of a file that way, as a copy of its own for whoever asked. So the test holds the very
 * array that the page holds, and can look at it when the page has let go of it.
 */
function keepCopies(t) {
  const kept = [];
  const real = Uint8Array.prototype.slice;
  t.mock.method(Uint8Array.prototype, 'slice', function slice(...range) {
    const bytes = real.apply(this, range);
    kept.push({ bytes, held: Uint8Array.from(bytes) });
    return bytes;
  });
  return kept;
}

/** The reveal page after it was left: nothing of the secret, nothing to press, only the notice. */
function assertRevealPageCleared(page, what) {
  assert.equal(page.byId('secret-text').value, '', what);
  assert.equal(page.byId('file-name').textContent, '', what);
  assert.equal(page.byId('file-size').textContent, '', what);
  assert.equal(page.byId('remaining').textContent, '', what);
  for (const id of ['checking', 'missing', 'damaged', 'ready', 'result', 'progress']) {
    assert.ok(!page.byId(id).visible, `${what}: #${id} is hidden`);
  }
  assert.ok(page.byId('cleared').visible, what);
  assert.equal(statusOf(page), '', what);
  assert.ok(!isError(page), what);
  assert.deepEqual(page.usableButtons(), [], what);
}

// ---------------------------------------------------------------------------------------------
// s.html
// ---------------------------------------------------------------------------------------------

test('reveal: the address is scrubbed first, and nothing is requested until Reveal is pressed', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'hunter2' });
  const sentBefore = server.requests.length;

  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });

  // The very first thing that happened: the fragment was still there, then the address was replaced.
  assert.deepEqual(page.events[0], { type: 'replaceState', state: null, unused: '', url: '/s', hashBefore: secret.hash });
  assert.equal(page.location.hash, '');
  assert.equal(page.location.pathname, '/s');

  // The page explains and waits. No request of any kind has been made.
  assert.ok(page.byId('ready').visible);
  assert.deepEqual(page.usableButtons(), ['reveal']);
  assert.deepEqual(page.requests(), []);
  assert.equal(server.requests.length, sentBefore);
  assert.ok(server.store.has(secret.id), 'opening the page used nothing');

  await press(page, 'reveal');

  assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal']);
  assert.equal(page.byId('reveal').disabled, true, 'the button disabled itself');
  assert.equal(page.byId('secret-text').value, 'hunter2');
  assert.ok(page.byId('text-result').visible);
  assert.ok(!page.byId('file-result').visible);
  assert.ok(!page.byId('ready').visible);
  assert.equal(page.byId('remaining').textContent, 'This was the last view. The secret is now destroyed.');
  assert.equal(page.byId('remaining').dataset.state, 'last');
  assert.ok(!page.byId('destroy').visible, 'nothing is left to destroy');
  assert.deepEqual(page.usableButtons(), ['copy-text']);
  assert.equal(statusOf(page), 'Decrypted in your browser.');
  assert.equal(page.document.activeElement, page.byId('result-title'));
  assert.ok(!server.store.has(secret.id), 'the one view is used');

  // The server saw the id in a JSON body and never saw the key anywhere.
  const reveal = server.requests[server.requests.length - 1];
  assert.equal(reveal.path, '/api/v1/secrets/reveal');
  assert.equal(reveal.query, '');
  assert.equal(reveal.headers['content-type'], 'application/json');
  assert.equal(reveal.body.toString('utf8'), `{"id":"${secret.id}"}`);
  for (const request of server.requests) {
    const everything = `${request.url} ${JSON.stringify(request.headers)} ${request.body.toString('latin1')}`;
    assert.ok(!everything.includes(secret.key), 'the key is in no request');
  }

  await press(page, 'copy-text');
  assert.deepEqual(page.copied, ['hunter2']);
  assert.equal(statusOf(page), 'Text copied.');

  // Leaving the page wipes it.
  await page.fire('pagehide');
  assert.equal(page.byId('secret-text').value, '');
  assert.equal(page.byId('remaining').textContent, '');
  assert.ok(!page.byId('result').visible);
  assert.ok(page.byId('cleared').visible);
  assert.deepEqual(page.usableButtons(), []);
  assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal'], 'still exactly one request');
});

test('reveal: a damaged or missing link shows a fixed message, sends nothing and offers nothing', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'still here afterwards' });
  const sentBefore = server.requests.length;
  const { hash } = secret;
  const wrongCheck = hash.slice(0, -4) + (hash.endsWith('0000') ? '1111' : '0000');
  const damaged = [
    '#1.',
    hash.slice(0, -1),
    hash.slice(0, 40),
    wrongCheck,
    hash.replace('#1.', '#'),
    hash.replace('#1.', '#2.'),
    hash.replace(secret.id, secret.id.toUpperCase()),
    hash.replace(secret.key, secret.key.slice(1)),
    `#${secret.id}`,
    '#about',
  ];
  // No link at all: what a reload of this page, or coming back to it, looks like.
  const missing = ['', '#', '#main'];
  for (const candidate of [...damaged, ...missing]) {
    const page = await openRevealPage({ hash: candidate, fetch: server.fetch });
    const [shown, other] = missing.includes(candidate) ? ['missing', 'damaged'] : ['damaged', 'missing'];
    assert.equal(page.events[0].type, 'replaceState', 'the address is scrubbed even then');
    assert.ok(page.byId(shown).visible, JSON.stringify(candidate.slice(0, 8)));
    assert.ok(!page.byId(other).visible, JSON.stringify(candidate.slice(0, 8)));
    assert.ok(!page.byId('ready').visible);
    assert.ok(!page.byId('result').visible);
    assert.deepEqual(page.usableButtons(), [], 'nothing to click');
    assert.deepEqual(page.requests(), [], 'nothing sent');
    await page.byId('reveal').click(); // even a click that could not happen does nothing
    assert.deepEqual(page.requests(), []);
    // Leaving clears these messages too.
    await page.fire('pagehide');
    assert.ok(!page.byId(shown).visible);
  }
  const anyPage = await openRevealPage({ hash: '', fetch: server.fetch });
  assert.match(anyPage.byId('damaged').textContent, /incomplete or damaged\. Nothing was requested and no view was used\./);
  assert.match(anyPage.byId('missing').textContent, /no secret link in this address, so nothing was requested/);
  assert.equal(server.requests.length, sentBefore);
  assert.ok(server.store.has(secret.id), 'no view was used');
});

test('reveal: a new link opened in the same tab makes the page start over', async () => {
  const server = fakeServer();
  const first = await stored(server, { kind: 'text', text: 'first' });
  const second = await stored(server, { kind: 'text', text: 'second' });
  const page = await openRevealPage({ hash: first.hash, fetch: server.fetch });
  await press(page, 'reveal');
  assert.equal(page.byId('secret-text').value, 'first');

  // The skip link, or an emptied fragment, is not a new link: nothing happens.
  for (const harmless of ['#main', '']) {
    page.location.hash = harmless;
    await page.fire('hashchange');
    assert.ok(!page.events.some((event) => event.type === 'reload'));
    assert.equal(page.byId('secret-text').value, 'first');
  }

  // The browser only changes the fragment for this; the page asks for a full reload, which
  // runs the first statements again: they take the new fragment and scrub it.
  page.location.hash = second.hash;
  await page.fire('hashchange');
  assert.deepEqual(page.events.filter((event) => event.type === 'reload'), [{ type: 'reload', hash: second.hash }]);
  assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal'], 'the reload itself is all that happens');
});

test('reveal: a secret with views left says how many, and Destroy now removes it', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'three looks' }, { reads: 3 });

  const first = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  await press(first, 'reveal');
  assert.equal(first.byId('secret-text').value, 'three looks');
  assert.equal(first.byId('remaining').textContent, '2 views are left.');
  assert.equal(first.byId('remaining').dataset.state, 'count');
  assert.deepEqual(first.usableButtons(), ['copy-text', 'destroy']);

  const second = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  await press(second, 'reveal');
  assert.equal(second.byId('remaining').textContent, '1 view is left.');

  await press(second, 'destroy');
  assert.deepEqual(second.requests(), ['POST /api/v1/secrets/reveal', 'POST /api/v1/secrets/delete']);
  assert.ok(!server.store.has(secret.id));
  assert.equal(second.byId('remaining').dataset.state, 'destroyed');
  assert.match(second.byId('remaining').textContent, /now destroyed/);
  assert.equal(statusOf(second), 'The secret was destroyed.');
  assert.deepEqual(second.usableButtons(), ['copy-text']);
  assert.equal(second.byId('secret-text').value, 'three looks', 'what was revealed stays readable');

  // The third view is gone.
  const third = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  await press(third, 'reveal');
  assert.equal(statusOf(third), NOT_FOUND);
  assert.ok(isError(third));
  assert.ok(!third.byId('ready').visible);
  assert.ok(!third.byId('result').visible);
  assert.deepEqual(third.usableButtons(), []);
});

test('reveal: an unlimited secret says until when it is available', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'read me often' }, { reads: 'unlimited', ttl: 7200 });
  for (let visit = 0; visit < 3; visit += 1) {
    const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
    await press(page, 'reveal');
    assert.equal(page.byId('secret-text').value, 'read me often');
    assert.equal(page.byId('remaining').dataset.state, 'until');
    assert.match(page.byId('remaining').textContent, /^This secret stays available until .+\.$/);
    assert.deepEqual(page.usableButtons(), ['copy-text', 'destroy']);
  }
  assert.ok(server.store.has(secret.id));
});

test('reveal: a file is shown by name and size and leaves only through the Download button, and the address of a download is handed back', async (t) => {
  const server = fakeServer();
  const data = Uint8Array.from({ length: 3000 }, (_, i) => (i * 13) % 256);
  const secret = await stored(server, { kind: 'file', name: 'quarterly report.pdf', data });
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });

  await press(page, 'reveal');
  assert.ok(page.byId('file-result').visible);
  assert.ok(!page.byId('text-result').visible);
  assert.equal(page.byId('file-name').textContent, 'quarterly report.pdf');
  assert.equal(page.byId('file-size').textContent, '2.9 KB');
  assert.equal(page.byId('secret-text').value, '');
  assert.deepEqual(page.usableButtons(), ['download']);
  assert.equal(page.created.length, 0, 'nothing was downloaded without a click');

  // From here on the test moves the clock, and sees every address that is handed back. No
  // timer of the page is a real one, so none is left running if a line below fails.
  const clock = ownClock(t);
  const revoked = t.mock.method(URL, 'revokeObjectURL');
  const handedBack = () => revoked.mock.calls.map((call) => call.arguments[0]);

  await press(page, 'download');
  assert.equal(page.created.length, 1);
  const anchor = page.created[0];
  assert.equal(anchor.tagName, 'a');
  assert.equal(anchor.download, 'quarterly report.pdf');
  assert.equal(anchor.clicks, 1);
  assert.equal(anchor.parent, null, 'the helper link is removed again');
  assert.match(anchor.href, /^blob:/);
  const blob = resolveObjectURL(anchor.href);
  assert.ok(blob, 'the address is not revoked right away');
  assert.equal(blob.type, 'application/octet-stream');
  assert.equal(hex(new Uint8Array(await blob.arrayBuffer())), hex(data));
  assert.equal(statusOf(page), 'Download started.');
  assert.deepEqual(clock.delays(), [60_000], 'one timer waits, for 60 seconds');

  // A second download, 20 seconds later, has an address and 60 seconds of its own.
  clock.advance(20_000);
  await press(page, 'download');
  const [first, second] = page.created.map((each) => each.href);
  assert.equal(first, anchor.href);
  assert.notEqual(second, first);
  assert.deepEqual(clock.delays(), [60_000, 60_000]);

  // An address has to last while the browser reads the file from it: Safari cancels a download
  // whose address disappears too early. Just before its 60 seconds are over the first one is
  // still there. Then it is handed back, so that the copy of the file behind it can go.
  clock.advance(39_999);
  assert.ok(resolveObjectURL(first) && resolveObjectURL(second));
  assert.deepEqual(handedBack(), []);
  clock.advance(1);
  assert.equal(resolveObjectURL(first), undefined, 'the first address is handed back when its 60 seconds are over');
  assert.ok(resolveObjectURL(second), 'the second address has 20 seconds left');
  clock.advance(19_999);
  assert.ok(resolveObjectURL(second));
  clock.advance(1);
  assert.equal(resolveObjectURL(second), undefined);
  assert.deepEqual(handedBack(), [first, second], 'each address was handed back once');
  assert.deepEqual(clock.delays(), [], 'no timer is left');

  // Leaving the page hands back at once what is still out, and forgets the file.
  await press(page, 'download');
  clock.advance(1000);
  await press(page, 'download');
  const [third, fourth] = page.created.slice(2).map((each) => each.href);
  assert.ok(resolveObjectURL(third) && resolveObjectURL(fourth));
  await page.fire('pagehide');
  assert.equal(resolveObjectURL(third), undefined);
  assert.equal(resolveObjectURL(fourth), undefined);
  assert.deepEqual(handedBack(), [first, second, third, fourth], 'every address was handed back, and each of them once');
  assert.deepEqual(clock.delays(), [], 'no timer is left behind');
  assert.equal(page.byId('file-name').textContent, '');
  assert.deepEqual(page.usableButtons(), []);
  // The file is forgotten in that same moment, although addresses were still out.
  await page.byId('download').dispatch('click');
  assert.equal(page.created.length, 4, 'a click that still reached the button downloads nothing');

  // That was all. No timer runs later, a page that is left a second time (a browser may keep
  // a page that was left, and bring it back) hands nothing back twice, and nothing can be
  // downloaded any more.
  clock.advance(600_000);
  await page.fire('pagehide');
  assert.deepEqual(handedBack(), [first, second, third, fourth]);
  await page.byId('download').dispatch('click');
  assert.equal(page.created.length, 4, 'nor does a click on a page that was left twice');
});

test('reveal: the bytes of a file are overwritten when the page is left, also when they were decrypted after that', async (t) => {
  const server = fakeServer();
  const data = Uint8Array.from({ length: 3000 }, (_, i) => (i % 255) + 1);
  const shown = await stored(server, { kind: 'file', name: 'shown.bin', data });
  const late = await stored(server, { kind: 'file', name: 'late.bin', data });
  const kept = keepCopies(t);
  /** Every copy of the bytes of the file that was made since this was last asked: the one that open() hands out, at least. */
  const copies = (what) => {
    const made = kept.splice(0).filter((each) => hex(each.held) === hex(data));
    assert.ok(made.length > 0, `${what}: open() made a copy of the bytes of the file, and the test holds it`);
    return made.map((each) => each.bytes);
  };
  const isZero = (bytes) => bytes.every((byte) => byte === 0);

  // A file that is on the page: the page holds its bytes for the download, until it is left.
  const page = await openRevealPage({ hash: shown.hash, fetch: server.fetch });
  await press(page, 'reveal');
  const onThePage = copies('a file that is shown');
  assert.ok(onThePage.some((bytes) => hex(bytes) === hex(data)), 'the page holds the bytes while it shows the file');
  await page.fire('pagehide');
  assert.ok(onThePage.every(isZero), 'every copy of the bytes is zero once the page was left');

  // A file whose decryption ends when the page was left already: it never gets onto the page,
  // and its bytes are overwritten as they arrive.
  const left = await openRevealPage({ hash: late.hash, fetch: server.fetch });
  const hold = holdSubtle(t, 'decrypt');
  const pressed = left.byId('reveal').click();
  await until(() => hold.calls() === 1, 'the decryption to start');
  await left.fire('pagehide');
  hold.release();
  await pressed;
  assert.equal(hold.finished(), 1);
  assert.ok(copies('a file that is decrypted after the page was left').every(isZero), 'the bytes are zero although the page never showed them');
  assertRevealPageCleared(left, 'a file that is decrypted after the page was left');
});

test('reveal: a hostile file name is shown and used only in its sanitised form', async (t) => {
  const server = fakeServer();
  const key = newKey();
  const frame = buildFrame({ kind: 1, name: utf8('..\\..\\Desktop/invoice\u{202E}fdp.exe'), data: utf8('MZ') });
  const id = 'ab'.repeat(16);
  server.store.set(id, { blob: Buffer.from(nodeSeal(frame, key.bytes, new Uint8Array(12).fill(7))), reads: 1, ttl: 600 });
  const link = await makeLink(ORIGIN, id, key.text);

  const page = await openRevealPage({ hash: link.slice(link.indexOf('#')), fetch: server.fetch });
  t.after(() => page.fire('pagehide'));
  await press(page, 'reveal');
  assert.equal(page.byId('file-name').textContent, 'Desktopinvoicefdp.exe');
  await press(page, 'download');
  assert.equal(page.created[0].download, 'Desktopinvoicefdp.exe');
});

test('reveal: a secret that is gone gets the fixed sentence and nothing to click', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'gone' });
  server.store.clear();
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  await press(page, 'reveal');
  assert.equal(statusOf(page), NOT_FOUND);
  assert.ok(isError(page));
  assert.deepEqual(page.usableButtons(), []);
  assert.ok(!page.byId('progress').visible);
});

test('reveal: a refusal that used nothing can be tried again by hand', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'second try' });
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });

  server.failNext(429, 'rate_limited', { retryAfter: 30 });
  await press(page, 'reveal');
  assert.match(statusOf(page), /Try again in 30 seconds\.$/);
  assert.doesNotMatch(statusOf(page), /view has been used/);
  assert.ok(isError(page));
  assert.ok(server.store.has(secret.id));
  assert.deepEqual(page.usableButtons(), ['reveal'], 'the button is back, and nothing was retried automatically');
  assert.equal(page.document.activeElement, page.byId('reveal'), 'and it has the keyboard focus again');
  assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal']);

  server.failNext(503, 'busy', { retryAfter: 2 });
  await press(page, 'reveal');
  assert.match(statusOf(page), /busy.*Try again in 2 seconds\.$/);
  assert.doesNotMatch(statusOf(page), /view has been used/);

  await press(page, 'reveal');
  assert.equal(page.byId('secret-text').value, 'second try');
  assert.equal(page.requests().length, 3);
});

test('reveal: after an uncertain failure the page says a view may have been used', async () => {
  const server = fakeServer();
  for (const [status, code] of [[500, 'internal'], [503, 'unavailable'], [408, 'timeout']]) {
    const secret = await stored(server, { kind: 'text', text: 'maybe' });
    const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
    server.failNext(status, code);
    await press(page, 'reveal');
    assert.match(statusOf(page), /If the server had already released the secret, that view has been used\.$/, code);
    assert.deepEqual(page.usableButtons(), ['reveal']);
  }

  // The connection failing is uncertain too: the request may have arrived.
  const secret = await stored(server, { kind: 'text', text: 'offline' });
  const page = await openRevealPage({ hash: secret.hash, fetch: () => Promise.reject(new TypeError('offline')) });
  await press(page, 'reveal');
  assert.match(statusOf(page), /^The server could not be reached\..*that view has been used\.$/);
  assert.doesNotMatch(statusOf(page), /offline/, 'error text is never shown');
});

test('reveal: a key that does not match is reported honestly and ends the page', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'not with that key' }, { reads: 5 });
  const other = await seal({ kind: 'text', text: 'x' });
  const forged = await makeLink(ORIGIN, secret.id, other.key);

  const page = await openRevealPage({ hash: forged.slice(forged.indexOf('#')), fetch: server.fetch });
  await press(page, 'reveal');
  assert.equal(
    statusOf(page),
    'The key in this link does not match the stored secret, so it cannot be decrypted. A view may have been used. Ask the sender for a new link.',
  );
  assert.ok(isError(page));
  assert.ok(!page.byId('result').visible);
  assert.equal(page.byId('secret-text').value, '');
  assert.deepEqual(page.usableButtons(), []);
  assert.equal(server.store.get(secret.id).reads, 4, 'the view really was used');
});

test('reveal: a blob in an unknown format is reported and nothing is shown', async () => {
  const server = fakeServer();
  const key = newKey();
  const id = 'cd'.repeat(16);
  const blob = nodeSeal(buildFrame({ kind: 0, data: utf8('from the future') }), key.bytes, new Uint8Array(12).fill(3), { version: 2, aad: Uint8Array.of(2) });
  server.store.set(id, { blob: Buffer.from(blob), reads: 2, ttl: 600 });
  const link = await makeLink(ORIGIN, id, key.text);
  // It comes as the API sends a blob, so it is known to be one, of another version.
  let type = null;
  const watching = async (url, init) => {
    const response = await server.fetch(url, init);
    type = response.headers.get('content-type');
    return response;
  };
  const page = await openRevealPage({ hash: link.slice(link.indexOf('#')), fetch: watching });
  await press(page, 'reveal');
  assert.equal(type, 'application/octet-stream');
  assert.match(statusOf(page), /^This secret was stored in a format this page cannot read\. A view may have been used\./);
  assert.deepEqual(page.usableButtons(), []);

  // Without that type nothing says that these bytes are a blob at all: the page does not
  // name a cause that it cannot know, and Reveal stays.
  const untyped = async (url, init) => {
    const response = await server.fetch(url, init);
    return new Response(await response.arrayBuffer(), { status: response.status });
  };
  const other = await openRevealPage({ hash: link.slice(link.indexOf('#')), fetch: untyped });
  await press(other, 'reveal');
  assert.match(statusOf(other), /^The server gave an answer this page does not understand\. Try again later\. If the server had already released the secret, that view has been used\.$/);
  assert.deepEqual(other.usableButtons(), ['reveal']);
  // So an answer that is refused in this way is not always somebody else's. This one was the
  // blob, changed on its way, and the server has counted a view for it as for the one before.
  assert.ok(!server.store.has(id), 'both views are used');
});

test('reveal: a missing views header never costs the recipient the secret', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'headers stripped by a proxy' });
  const stripping = async (url, init) => {
    const response = await server.fetch(url, init);
    return new Response(await response.arrayBuffer(), { status: response.status });
  };
  const page = await openRevealPage({ hash: secret.hash, fetch: stripping });
  await press(page, 'reveal');
  assert.equal(page.byId('secret-text').value, 'headers stripped by a proxy');
  assert.equal(page.byId('remaining').dataset.state, 'unknown');
  assert.ok(page.byId('destroy').usable);
});

test('reveal: a blob is opened whatever Content-Type came with it', async () => {
  // The view is used by the time the answer arrives. A proxy that gives the answer another
  // type must not cost the recipient that view.
  for (const type of ['text/plain; charset=utf-8', 'binary/octet-stream', 'text/html']) {
    const server = fakeServer();
    const secret = await stored(server, { kind: 'text', text: 'the type was rewritten on the way' });
    const retyping = async (url, init) => {
      const response = await server.fetch(url, init);
      const headers = new Headers(response.headers);
      headers.set('content-type', type);
      return new Response(await response.arrayBuffer(), { status: response.status, headers });
    };
    const page = await openRevealPage({ hash: secret.hash, fetch: retyping });
    await press(page, 'reveal');
    assert.equal(page.byId('secret-text').value, 'the type was rewritten on the way', type);
    assert.equal(page.byId('remaining').dataset.state, 'last', type);
    assert.ok(!server.store.has(secret.id), `${type}: the view was used, and the secret was shown for it`);
  }
});

test('reveal: a 200 that cannot be the secret is not taken for it, and Reveal stays', async () => {
  const blobType = { 'content-type': 'application/octet-stream' };
  const answers = [
    ['the sign-in page of a proxy', () => new Response('<html><body>Please sign in</body></html>', { status: 200, headers: { 'content-type': 'text/html' } })],
    ['a JSON body', () => new Response('{"error":"not_found"}', { status: 200, headers: { 'content-type': 'application/json' } })],
    ['an empty body', () => new Response(null, { status: 200, headers: blobType })],
    ['28 bytes', () => new Response(new Uint8Array(28).fill(1), { status: 200, headers: blobType })],
  ];
  for (const [what, respond] of answers) {
    const server = fakeServer();
    const secret = await stored(server, { kind: 'text', text: 'untouched behind the proxy' });
    // Something in front answers by itself, so the server never sees the request.
    let inTheWay = true;
    const fetch = (url, init) => (inTheWay ? Promise.resolve(respond()) : server.fetch(url, init));
    const page = await openRevealPage({ hash: secret.hash, fetch });
    await press(page, 'reveal');
    assert.equal(
      statusOf(page),
      'The server gave an answer this page does not understand. Try again later. If the server had already released the secret, that view has been used.',
      what,
    );
    assert.ok(isError(page), what);
    assert.deepEqual(page.usableButtons(), ['reveal'], `${what}: Reveal can be pressed again`);
    assert.equal(page.document.activeElement, page.byId('reveal'), what);
    assert.ok(page.byId('ready').visible && !page.byId('result').visible, what);
    assert.equal(page.byId('secret-text').value, '', what);
    assert.ok(!page.byId('progress').visible, what);
    assert.ok(server.store.has(secret.id), `${what}: the item is untouched`);

    // The page still holds the key: with nothing in the way, the same page opens the secret.
    inTheWay = false;
    await press(page, 'reveal');
    assert.equal(page.byId('secret-text').value, 'untouched behind the proxy', what);
    assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal', 'POST /api/v1/secrets/reveal'], `${what}: one request for each press`);
  }
});

test('reveal: without a secure context the page fails closed', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'not over plain http' });
  const page = loadPage('s.html', { path: '/s', hash: secret.hash, fetch: server.fetch, secure: false });
  await freshImport('web/assets/reveal.mjs');
  await until(() => page.byId('unsupported').visible, 'the unsupported message');
  assert.equal(page.events[0].type, 'replaceState');
  assert.ok(!page.byId('app').visible);
  assert.deepEqual(page.usableButtons(), []);
  assert.deepEqual(page.requests(), []);
  assert.ok(server.store.has(secret.id));
});

test('reveal: if the address cannot be scrubbed the page refuses to go on', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'address bar stays dirty' });
  const page = loadPage('s.html', { path: '/s', hash: secret.hash, fetch: server.fetch });
  globalThis.history.replaceState = () => {
    throw new Error('not allowed here');
  };
  await freshImport('web/assets/reveal.mjs');
  await until(() => page.byId('unsupported').visible, 'the unsupported message');
  assert.ok(!page.byId('app').visible);
  assert.deepEqual(page.usableButtons(), []);
  assert.deepEqual(page.requests(), []);
});

test('reveal: leaving before the click forgets the key, and a late click does nothing', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'never opened' });
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  await page.fire('pagehide');
  assert.ok(page.byId('cleared').visible);
  assert.deepEqual(page.usableButtons(), []);
  await page.byId('reveal').click();
  assert.deepEqual(page.requests(), []);
  assert.ok(server.store.has(secret.id));
});

test('reveal: two clicks can never become two requests', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'two views, one click each' }, { reads: 2 });
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  const button = page.byId('reveal');
  // Run the handler twice in the same turn, as if the button had not been disabled in time.
  await Promise.all([button.dispatch('click'), button.dispatch('click')]);
  assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal']);
  assert.equal(server.store.get(secret.id).reads, 1);
  assert.equal(page.byId('secret-text').value, 'two views, one click each');
});

test('reveal: leaving while the link is still being checked offers nothing afterwards', async (t) => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'never offered' });
  // The check digits are a hash of the link. Hold the hash back, so the page is left before it is done.
  const hold = holdSubtle(t, 'digest');
  const page = loadPage('s.html', { path: '/s', hash: secret.hash, fetch: server.fetch });
  await freshImport('web/assets/reveal.mjs');
  await until(() => hold.calls() === 1, 'the check of the link to start');
  assert.equal(page.events[0].type, 'replaceState', 'the address was scrubbed before the check began');
  assert.ok(page.byId('checking').visible);

  await page.fire('pagehide');
  hold.release();
  await until(() => hold.finished() === 1, 'the check of the link to finish');
  await new Promise((resolve) => setImmediate(resolve));

  assertRevealPageCleared(page, 'left during the check');
  assert.ok(page.byId('reveal').disabled, 'the button was never enabled');
  await page.byId('reveal').dispatch('click'); // even a click that reached the page would do nothing
  assert.deepEqual(page.requests(), []);
  assert.ok(server.store.has(secret.id), 'no view was used');
});

test('reveal: leaving while the request is on its way leaves the page cleared, whatever the answer', async () => {
  const outcomes = [
    ['the secret arrives', () => {}],
    ['the secret is gone', (server, id) => server.store.delete(id)],
    ['the server fails', (server) => server.failNext(500, 'internal')],
    ['the server refuses', (server) => server.failNext(429, 'rate_limited', { retryAfter: 9 })],
  ];
  for (const [what, arrange] of outcomes) {
    const server = fakeServer();
    const secret = await stored(server, { kind: 'text', text: 'arrives after the page was left' }, { reads: 2 });
    const gate = holding(server, '/api/v1/secrets/reveal');
    const page = await openRevealPage({ hash: secret.hash, fetch: gate.fetch });
    arrange(server, secret.id);

    const pressed = page.byId('reveal').click();
    await until(() => gate.held() === 1, 'the reveal request to reach the server');
    assert.ok(page.byId('progress').visible, what);
    assert.deepEqual(page.usableButtons(), [], `${what}: nothing can be pressed while waiting`);

    await page.fire('pagehide');
    assertRevealPageCleared(page, `${what}, before the answer`);
    gate.release();
    await pressed;

    assertRevealPageCleared(page, what);
    assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal'], what);
    // Pressing again is impossible, and would do nothing: the page has forgotten the link.
    await page.byId('reveal').dispatch('click');
    assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal'], what);
  }

  // The same when the connection fails instead of answering.
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'the line dropped' });
  const hold = latch();
  let asked = 0;
  const dropping = async () => {
    asked += 1;
    await hold.released;
    throw new TypeError('connection lost');
  };
  const page = await openRevealPage({ hash: secret.hash, fetch: dropping });
  const pressed = page.byId('reveal').click();
  await until(() => asked === 1, 'the reveal request to start');
  await page.fire('pagehide');
  hold.release();
  await pressed;
  assertRevealPageCleared(page, 'the connection fails');
});

test('reveal: leaving while the secret is being decrypted shows nothing of it', async (t) => {
  const server = fakeServer();
  const data = Uint8Array.from({ length: 2000 }, (_, i) => (i * 3) % 256);
  const text = await stored(server, { kind: 'text', text: 'decrypted after the page was left' });
  const file = await stored(server, { kind: 'file', name: 'late.bin', data });
  // A third secret, opened with a key that does not fit: its decryption fails after the page was left.
  const other = await stored(server, { kind: 'text', text: 'with another key' });
  const forged = await makeLink(ORIGIN, other.id, text.key);

  for (const [what, hash] of [['a text', text.hash], ['a file', file.hash], ['a key that does not fit', forged.slice(forged.indexOf('#'))]]) {
    const page = await openRevealPage({ hash, fetch: server.fetch });
    const hold = holdSubtle(t, 'decrypt');
    try {
      const pressed = page.byId('reveal').click();
      await until(() => hold.calls() === 1, 'the decryption to start');
      assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal'], what);
      assert.equal(statusOf(page), 'Decrypting in your browser\u{2026}', what);

      await page.fire('pagehide');
      hold.release();
      await pressed;
      assert.equal(hold.finished(), 1, what);
    } finally {
      hold.restore();
    }
    assertRevealPageCleared(page, what);
    assert.ok(!page.byId('text-result').visible && !page.byId('file-result').visible, what);
    assert.equal(page.created.length, 0, `${what}: nothing was offered for download`);
  }
  assert.equal(server.store.size, 0, 'all three views were used: the answers had arrived');
});

test('reveal: leaving while Destroy is on its way leaves the page cleared', async () => {
  for (const confirmed of [true, false]) {
    const what = confirmed ? 'destroyed' : 'not confirmed';
    const server = fakeServer();
    const secret = await stored(server, { kind: 'text', text: 'seen, then destroyed' }, { reads: 3 });
    const gate = holding(server, '/api/v1/secrets/delete');
    const page = await openRevealPage({ hash: secret.hash, fetch: gate.fetch });
    await press(page, 'reveal');
    assert.equal(page.byId('secret-text').value, 'seen, then destroyed');

    if (!confirmed) server.failNext(503, 'unavailable');
    const pressed = page.byId('destroy').click();
    await until(() => gate.held() === 1, 'the destroy request to reach the server');
    assert.ok(!page.byId('destroy').usable, 'Destroy cannot be pressed twice');
    await page.fire('pagehide');
    gate.release();
    await pressed;

    assertRevealPageCleared(page, what);
    assert.notEqual(page.byId('remaining').dataset.state, 'destroyed', what);
    assert.equal(server.store.has(secret.id), !confirmed, what);
  }
});

test('reveal: when Destroy cannot be confirmed the page says so and the button stays', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'still there' }, { reads: 3 });
  let online = true;
  const flaky = (url, init) => (online ? server.fetch(url, init) : Promise.reject(new TypeError('offline')));
  const page = await openRevealPage({ hash: secret.hash, fetch: flaky });
  await press(page, 'reveal');
  assert.equal(page.byId('remaining').textContent, '2 views are left.');

  const stillThere = (what) => {
    assert.ok(isError(page), what);
    assert.ok(server.store.has(secret.id), `${what}: the secret is still stored`);
    assert.deepEqual(page.usableButtons(), ['copy-text', 'destroy'], `${what}: Destroy can be pressed again`);
    assert.equal(page.document.activeElement, page.byId('destroy'), `${what}: and has the keyboard focus`);
    assert.ok(!page.byId('progress').visible, what);
    assert.equal(page.byId('remaining').textContent, '2 views are left.', `${what}: nothing claims the secret is gone`);
    assert.equal(page.byId('remaining').dataset.state, 'count', what);
    assert.equal(page.byId('secret-text').value, 'still there', what);
  };

  // 503 unavailable is the server saying that it could not confirm the destruction.
  server.failNext(503, 'unavailable', { retryAfter: 5 });
  await press(page, 'destroy');
  assert.match(statusOf(page), /^The secret may not have been destroyed\. The service is temporarily unavailable\. Try again in 5 seconds\./);
  stillThere('503 unavailable');

  server.failNext(500, 'internal');
  await press(page, 'destroy');
  assert.match(statusOf(page), /^The secret may not have been destroyed\. The server ran into a problem\./);
  stillThere('500 internal');

  online = false;
  await press(page, 'destroy');
  assert.match(statusOf(page), /^The secret may not have been destroyed\. The server could not be reached\./);
  assert.doesNotMatch(statusOf(page), /offline/);
  stillThere('no connection');
  online = true;

  await press(page, 'destroy');
  assert.ok(!server.store.has(secret.id));
  assert.equal(statusOf(page), 'The secret was destroyed.');
  assert.ok(!isError(page));
  assert.equal(page.byId('remaining').dataset.state, 'destroyed');
  assert.deepEqual(page.usableButtons(), ['copy-text']);
  assert.deepEqual(
    page.requests(),
    ['POST /api/v1/secrets/reveal', 'POST /api/v1/secrets/delete', 'POST /api/v1/secrets/delete', 'POST /api/v1/secrets/delete', 'POST /api/v1/secrets/delete'],
    'one request per press: nothing is retried automatically',
  );
});

test('reveal: Copy text copies exactly what was sent, line endings included', async () => {
  const server = fakeServer();
  const text = 'first line\r\nsecond line\rthird line\nlast line\r\n';
  const secret = await stored(server, { kind: 'text', text });
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch });
  await press(page, 'reveal');
  // A textarea shows every line ending as a line feed, and that is what its value reads as.
  assert.equal(page.byId('secret-text').value, 'first line\nsecond line\nthird line\nlast line\n');

  await press(page, 'copy-text');
  assert.deepEqual(page.copied, [text], 'the clipboard gets the text as it was decrypted');
  assert.equal(statusOf(page), 'Text copied.');

  // Once the page is cleared there is nothing left to copy.
  await page.fire('pagehide');
  await page.byId('copy-text').dispatch('click');
  assert.deepEqual(page.copied, [text]);
  assert.equal(statusOf(page), '');
});

test('reveal: when the clipboard is not available the revealed text is selected instead', async () => {
  const server = fakeServer();
  const secret = await stored(server, { kind: 'text', text: 'copy me by hand' });
  const page = await openRevealPage({ hash: secret.hash, fetch: server.fetch, clipboard: false });
  await press(page, 'reveal');
  await press(page, 'copy-text');
  assert.match(statusOf(page), /^Copying is not available in this browser\./);
  assert.ok(isError(page));
  assert.equal(page.document.activeElement, page.byId('secret-text'));
  assert.equal(page.byId('secret-text').selections, 1);
});

test('reveal: every kind of failure says whether a view may have been used', async () => {
  const USED = / If the server had already released the secret, that view has been used\.$/;
  const server = fakeServer();
  const check = async (what, fetch, arrange, mayBeUsed) => {
    const secret = await stored(server, { kind: 'text', text: 'was a view used?' });
    const page = await openRevealPage({ hash: secret.hash, fetch });
    arrange();
    await press(page, 'reveal');
    assert.ok(isError(page), what);
    assert.notEqual(statusOf(page).replace(USED, ''), '', `${what}: the failure itself is described`);
    assert.equal(USED.test(statusOf(page)), mayBeUsed, `${what}: ${statusOf(page)}`);
    assert.deepEqual(page.usableButtons(), ['reveal'], `${what}: the button is back`);
    assert.ok(!page.byId('result').visible, what);
    assert.deepEqual(page.requests(), ['POST /api/v1/secrets/reveal'], `${what}: nothing was retried`);
  };

  // Every error code of the API. The server refuses with the first group before it looks a
  // secret up; after the others it may already have handed the secret out.
  const codes = [
    [400, 'bad_request', false],
    [403, 'forbidden', false],
    [405, 'method_not_allowed', false],
    [411, 'length_required', false],
    [413, 'too_large', false],
    [415, 'unsupported_media_type', false],
    [429, 'rate_limited', false],
    [503, 'busy', false],
    [403, 'create_not_allowed', true],
    [408, 'timeout', true],
    [500, 'internal', true],
    [503, 'unavailable', true],
    [507, 'storage_full', true],
  ];
  for (const [status, code, mayBeUsed] of codes) {
    await check(code, server.fetch, () => server.failNext(status, code), mayBeUsed);
  }

  // Answers that are not the API's own, and no answer at all.
  const htmlPage = (status) => () => Promise.resolve(new Response('<html><body>from a proxy</body></html>', { status, headers: { 'content-type': 'text/html' } }));
  const brokenOff = () =>
    Promise.resolve(
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(100));
            controller.error(new Error('connection reset'));
          },
        }),
        { status: 200, headers: { 'x-reads-remaining': '0' } },
      ),
    );
  const others = [
    ['a 502 page from a proxy', htmlPage(502), true],
    ['a 504 page from a proxy', htmlPage(504), true],
    ['a 500 page that is not the API\u{2019}s', htmlPage(500), true],
    ['a 404 page that is not the API\u{2019}s', htmlPage(404), true],
    ['a success status the API never uses', () => Promise.resolve(new Response(null, { status: 204 })), true],
    ['a proxy\u{2019}s own rate limit', htmlPage(429), false],
    ['a proxy\u{2019}s own size limit', htmlPage(413), false],
    ['no connection', () => Promise.reject(new TypeError('offline')), true],
    ['an answer that breaks off after it began', brokenOff, true],
  ];
  for (const [what, fetch, mayBeUsed] of others) {
    await check(what, fetch, () => {}, mayBeUsed);
  }

  // "Not found" used nothing either, and ends the page: there is nothing to try again.
  const gone = await stored(server, { kind: 'text', text: 'gone' });
  const page = await openRevealPage({ hash: gone.hash, fetch: server.fetch });
  server.failNext(404, 'not_found');
  await press(page, 'reveal');
  assert.equal(statusOf(page), NOT_FOUND);
  assert.deepEqual(page.usableButtons(), []);
});

// ---------------------------------------------------------------------------------------------
// index.html
// ---------------------------------------------------------------------------------------------

test('create: the form follows the instance, refuses empty input, and the link opens the secret', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch });
  assert.ok(page.byId('compose').disabled, 'the form is locked until the limits are known');
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);

  const expiry = page.byId('expiry');
  assert.deepEqual(expiry.children.map((option) => [option.value, option.textContent]), [['300', '5 minutes'], ['3600', '1 hour'], ['86400', '1 day'], ['604800', '7 days']]);
  assert.equal(expiry.value, '86400', 'the operator default is preselected');
  assert.ok(page.byId('views-once').checked);
  assert.ok(page.byId('views-count-row').visible);
  assert.ok(page.byId('views-unlimited-row').visible);
  assert.equal(page.byId('views-number').max, '100');
  assert.equal(page.byId('views-range').textContent, '(2 to 100)');
  assert.match(page.byId('file-hint').textContent, /^Up to 9\.9 MB\./);
  assert.ok(page.byId('text-panel').visible);
  assert.ok(!page.byId('file-panel').visible);
  assert.equal(page.document.querySelector('.site-nav a[aria-current="page"]').getAttribute('href'), '/');

  // Empty input never reaches the server.
  for (const empty of ['', '   ', '\n\t']) {
    page.byId('secret-text').value = empty;
    await press(page, 'create');
    assert.equal(statusOf(page), 'Enter the text you want to share.');
    assert.ok(isError(page));
    assert.equal(page.document.activeElement, page.byId('secret-text'));
  }
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);

  const text = 'correct horse battery staple';
  page.byId('secret-text').value = text;
  await press(page, 'create');

  assert.deepEqual(page.requests(), ['GET /api/v1/config', 'POST /api/v1/secrets?ttl=86400&reads=1']);
  assert.ok(page.byId('result').visible);
  assert.ok(!page.byId('compose').visible);
  assert.ok(!page.byId('progress').visible);
  assert.equal(page.byId('secret-text').value, '', 'the secret is cleared from the form');
  assert.equal(page.document.activeElement, page.byId('result-title'));
  assert.match(page.byId('summary').textContent, /^This link expires in 1 day \(.+\) and can be opened once\.$/);
  assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy']);

  // The link is built from this origin, the server's id and the key, and it opens the secret.
  const link = page.byId('link').value;
  assert.match(link, /^https:\/\/secrets\.test\/s#1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{4}$/);
  const { id, key } = await parseLink(link);
  assert.deepEqual(await open(server.store.get(id).blob, key), { kind: 'text', text });

  // What went to the server: ciphertext as application/octet-stream, and never the key or the text.
  const upload = server.requests[server.requests.length - 1];
  assert.equal(upload.headers['content-type'], 'application/octet-stream');
  assert.equal(upload.body.length, 1053);
  assert.equal(upload.body[0], 1);
  for (const request of server.requests) {
    const everything = `${request.url} ${JSON.stringify(request.headers)} ${request.body.toString('latin1')}`;
    assert.ok(!everything.includes(key), 'the key is in no request');
    assert.ok(!everything.includes(text), 'the text is in no request');
  }

  await press(page, 'copy-link');
  assert.deepEqual(page.copied, [link]);
  assert.equal(statusOf(page), 'Link copied.');

  await press(page, 'destroy');
  assert.equal(page.requests()[page.requests().length - 1], 'POST /api/v1/secrets/delete');
  assert.ok(!server.store.has(id));
  assert.equal(page.byId('link').value, '');
  assert.ok(page.byId('compose').visible);
  assert.ok(!page.byId('result').visible);
  assert.equal(statusOf(page), 'The secret was destroyed. Its link no longer works.');
});

test('create: a file with a chosen lifetime and number of views', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');

  page.byId('kind-file').checked = true;
  await page.byId('kind-file').dispatch('change');
  assert.ok(page.byId('file-panel').visible);
  assert.ok(!page.byId('text-panel').visible);

  await press(page, 'create');
  assert.equal(statusOf(page), 'Choose the file you want to share.');

  const bytes = Uint8Array.from({ length: 5000 }, (_, i) => (i * 7) % 256);
  const handedOut = [];
  const file = {
    name: 'report.pdf',
    size: bytes.length,
    async arrayBuffer() {
      const copy = bytes.slice().buffer;
      handedOut.push(copy);
      return copy;
    },
  };
  page.byId('secret-file').files = [file];
  page.byId('expiry').value = '3600';
  page.byId('views-number').focus();
  assert.ok(page.byId('views-once').checked, 'passing through the number field changes nothing');
  page.byId('views-number').value = '5';
  await page.byId('views-number').dispatch('input');
  assert.ok(page.byId('views-count').checked, 'changing the number selects that choice');
  assert.ok(!page.byId('views-once').checked);

  await press(page, 'create');
  assert.equal(page.requests()[page.requests().length - 1], 'POST /api/v1/secrets?ttl=3600&reads=5');
  const { id, key } = await parseLink(page.byId('link').value);
  const item = await open(server.store.get(id).blob, key);
  assert.equal(item.kind, 'file');
  assert.equal(item.name, 'report.pdf');
  assert.equal(hex(item.data), hex(bytes));
  assert.match(page.byId('summary').textContent, /^This link expires in 1 hour \(.+\) and can be opened 5 times\.$/);
  assert.equal(page.byId('secret-file').files.length, 0, 'the file is cleared from the form');
  assert.equal(handedOut.length, 1);
  assert.ok(new Uint8Array(handedOut[0]).every((byte) => byte === 0), 'the page\u{2019}s copy of the file is wiped');
  const upload = server.requests[server.requests.length - 1];
  assert.ok(!upload.body.toString('latin1').includes('report.pdf'), 'the file name is not sent in the clear');

  // "Create another" brings back an empty form and forgets the link.
  await press(page, 'new-secret');
  assert.equal(page.byId('link').value, '');
  assert.ok(page.byId('compose').visible);
  assert.ok(!page.byId('result').visible);
  assert.ok(server.store.has(id), 'the secret itself stays');
});

test('create: unlimited views, and a number outside the allowed range', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'for the whole team';

  page.byId('views-count').checked = true;
  for (const bad of ['', '1', '101', '2.5', 'many']) {
    page.byId('views-number').value = bad;
    await press(page, 'create');
    assert.equal(statusOf(page), 'Enter a number of views from 2 to 100.');
  }
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);

  page.byId('views-unlimited').checked = true;
  page.byId('expiry').value = '604800';
  await press(page, 'create');
  assert.equal(page.requests()[1], 'POST /api/v1/secrets?ttl=604800&reads=unlimited');
  assert.match(page.byId('summary').textContent, /expires in 7 days \(.+\) and can be opened any number of times until then\.$/);
});

test('create: a file over the limit is refused before it is read or sent', async () => {
  const server = fakeServer({ max_bytes: 29 + 4096 });
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  assert.match(page.byId('file-hint').textContent, /^Up to 3\.9 KB\./);

  page.byId('kind-file').checked = true;
  await page.byId('kind-file').dispatch('change');
  let reads = 0;
  const file = (size) => ({
    name: 'big.bin',
    size,
    async arrayBuffer() {
      reads += 1;
      return new ArrayBuffer(size);
    },
  });
  page.byId('secret-file').files = [file(4084)]; // 4090 allowed, minus 7 bytes of name
  await press(page, 'create');
  assert.match(statusOf(page), /^This file is too large \(3\.9 KB\)\. This instance accepts files up to 3\.9 KB\.$/);
  assert.equal(reads, 0);
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);

  page.byId('secret-file').files = [file(0)];
  await press(page, 'create');
  assert.equal(statusOf(page), 'This file is empty.');

  page.byId('secret-file').files = [file(4083)];
  await press(page, 'create');
  assert.equal(page.requests().length, 2, 'the largest file that fits is sent');
  assert.ok(page.byId('result').visible);
  assert.equal(server.requests[server.requests.length - 1].body.length, 29 + 4096);

  // Too much text is refused the same way.
  await press(page, 'new-secret');
  page.byId('kind-text').checked = true;
  await page.byId('kind-text').dispatch('change');
  page.byId('secret-text').value = 'a'.repeat(4091);
  await press(page, 'create');
  assert.match(statusOf(page), /^This text is too long\./);
  assert.equal(page.requests().length, 2);
});

test('create: when creating is restricted the page says so and shows no form', async () => {
  const server = fakeServer({ create_allowed: false });
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => page.byId('restricted').visible, 'the restricted notice');
  assert.match(page.byId('restricted').textContent, /Creating secrets is restricted on this instance/);
  assert.ok(page.byId('compose').disabled);
  assert.ok(!page.byId('compose').visible, 'a form that can never be used is not shown');
  for (const id of ['secret-text', 'secret-file', 'expiry', 'views-once', 'create']) {
    assert.ok(!page.byId(id).visible, `#${id} is not shown`);
  }
  assert.equal(statusOf(page), '');
  assert.deepEqual(page.usableButtons(), []);
  page.byId('secret-text').value = 'cannot be sent';
  await page.byId('create').click();
  await page.byId('create').dispatch('click'); // even a click that reached the page sends nothing
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);

  // Leaving the page and coming back to it does not bring the form back.
  await page.fire('pagehide');
  assert.ok(!page.byId('compose').visible);
  assert.ok(page.byId('restricted').visible);
  assert.equal(page.byId('secret-text').value, '');
  assert.deepEqual(page.usableButtons(), []);
});

test('create: the form is shown, locked, until the instance has answered', async () => {
  // Before the configuration is known nobody can tell whether creating is restricted, so the
  // form is there (locked) and only goes away if the answer says so.
  const hold = latch();
  const server = fakeServer({ create_allowed: false });
  const slow = async (url, init) => {
    await hold.released;
    return server.fetch(url, init);
  };
  const page = await openCreatePage({ fetch: slow });
  assert.ok(page.byId('compose').visible);
  assert.ok(page.byId('compose').disabled);
  assert.ok(!page.byId('restricted').visible);
  assert.equal(statusOf(page), 'Loading\u{2026}');
  // Leaving at this point keeps the locked form: nothing is known yet.
  await page.fire('pagehide');
  assert.ok(page.byId('compose').visible);
  assert.ok(page.byId('compose').disabled);
  hold.release();
  await until(() => page.byId('restricted').visible, 'the restricted notice');
  assert.ok(!page.byId('compose').visible);
});

test('create: the form follows unusual operator settings', async () => {
  const server = fakeServer({ ttl: { min: 600, default: 900, max: 1800 }, reads: { default: 3, max: 10, unlimited: false }, contact: '  ops@example.org <b>not markup</b>  ' });
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  assert.deepEqual(page.byId('expiry').children.map((option) => [option.value, option.textContent]), [['900', '15 minutes']]);
  assert.ok(page.byId('views-count').checked);
  assert.equal(page.byId('views-number').value, '3');
  assert.equal(page.byId('views-range').textContent, '(2 to 10)');
  assert.ok(!page.byId('views-unlimited-row').visible);
  assert.ok(page.byId('contact').visible);
  assert.equal(page.byId('contact').textContent, 'Operator contact: ops@example.org <b>not markup</b>');

  page.byId('secret-text').value = 'short lived';
  await press(page, 'create');
  assert.equal(page.requests()[1], 'POST /api/v1/secrets?ttl=900&reads=3');

  const single = fakeServer({ reads: { default: 1, max: 1, unlimited: false } });
  const strict = await openCreatePage({ fetch: single.fetch });
  await until(() => !strict.byId('compose').disabled, 'the form to unlock');
  assert.ok(strict.byId('views-once').checked);
  assert.ok(!strict.byId('views-count-row').visible);
  assert.ok(!strict.byId('views-unlimited-row').visible);
  assert.ok(!strict.byId('contact').visible, 'no contact line without a contact');
});

test('create: every failure gets its fixed sentence and leaves the form ready to try again', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'try, try again';

  const cases = [
    [507, 'storage_full', {}, /^This instance has no room for new secrets right now\. Try again later\./],
    [429, 'rate_limited', { retryAfter: 120 }, /Try again in 2 minutes\.$/],
    [503, 'busy', { retryAfter: 3 }, /^The server is busy right now\. Try again in 3 seconds\.$/],
    [503, 'unavailable', {}, /^The service is temporarily unavailable\. Try again in a moment\./],
    [413, 'too_large', {}, /^This is larger than this instance accepts\.$/],
    [403, 'create_not_allowed', {}, /^Creating secrets is restricted on this instance\.$/],
    [500, 'internal', {}, /^The server ran into a problem\. Try again later\. \(Reference: [0-9a-f]{16}\)$/],
    [408, 'timeout', {}, /^The request took too long and was stopped\. Try again in a moment\./],
  ];
  for (const [status, code, options, sentence] of cases) {
    server.failNext(status, code, options);
    await press(page, 'create');
    assert.match(statusOf(page), sentence, code);
    assert.ok(isError(page));
    assert.ok(!page.byId('result').visible);
    assert.ok(!page.byId('progress').visible);
    assert.ok(!page.byId('compose').disabled);
    assert.equal(page.document.activeElement, page.byId('create'), 'the keyboard focus is back on the button');
    assert.equal(page.byId('secret-text').value, 'try, try again', 'the text is kept for the next try');
  }
  assert.equal(page.requests().length, 1 + cases.length, 'one request per press: nothing is retried automatically');
  assert.equal(server.store.size, 0);

  await press(page, 'create');
  assert.ok(page.byId('result').visible);
  assert.equal(server.store.size, 1);
});

test('create: when the server cannot be reached the page says so and offers to try again', async () => {
  const server = fakeServer();
  let online = false;
  const flaky = (url, init) => (online ? server.fetch(url, init) : Promise.reject(new TypeError('offline')));
  const page = await openCreatePage({ fetch: flaky });
  await until(() => page.byId('retry').visible, 'the retry button');
  assert.equal(statusOf(page), 'The server could not be reached. Check your connection and try again.');
  assert.ok(page.byId('compose').disabled);
  assert.deepEqual(page.usableButtons(), ['retry']);
  assert.deepEqual(page.requests(), ['GET /api/v1/config'], 'no automatic retry');

  online = true;
  await press(page, 'retry');
  assert.ok(!page.byId('compose').disabled);
  assert.ok(!page.byId('retry').visible);
  assert.equal(statusOf(page), '');

  // A failed upload: the connection drops after the form was filled in.
  page.byId('secret-text').value = 'typed while online';
  online = false;
  await press(page, 'create');
  assert.equal(statusOf(page), 'The server could not be reached. Check your connection and try again.');
  assert.equal(page.byId('secret-text').value, 'typed while online');
});

test('create: leaving the page clears the secret and the link', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'typed but never sent';
  await page.fire('pagehide');
  assert.equal(page.byId('secret-text').value, '');

  page.byId('secret-text').value = 'sent this time';
  await press(page, 'create');
  assert.notEqual(page.byId('link').value, '');
  await page.fire('pagehide');
  assert.equal(page.byId('link').value, '');
  assert.equal(page.byId('summary').textContent, '');
  assert.ok(!page.byId('result').visible);
});

test('create: leaving while the upload is on its way shows no link when the answer arrives', async () => {
  const outcomes = [
    ['the upload succeeds', () => {}, 1],
    ['the server fails', (server) => server.failNext(500, 'internal'), 0],
    ['the server refuses', (server) => server.failNext(429, 'rate_limited', { retryAfter: 30 }), 0],
  ];
  for (const [what, arrange, storedItems] of outcomes) {
    const server = fakeServer();
    const gate = holding(server, '/api/v1/secrets');
    const page = await openCreatePage({ fetch: gate.fetch });
    await until(() => !page.byId('compose').disabled, 'the form to unlock');
    page.byId('secret-text').value = 'typed, sent, and then the page was left';
    arrange(server);

    const pressed = page.byId('create').click();
    await until(() => gate.held() === 1, 'the upload to reach the server');
    assert.deepEqual(page.usableButtons(), [], `${what}: the form is locked while the upload runs`);
    assert.ok(page.byId('progress').visible, what);

    await page.fire('pagehide');
    assert.equal(page.byId('secret-text').value, '', `${what}: the text is cleared at once`);
    gate.release();
    await pressed;

    assert.equal(page.byId('link').value, '', `${what}: no link`);
    assert.equal(page.byId('summary').textContent, '', what);
    assert.ok(!page.byId('result').visible, what);
    assert.ok(page.byId('compose').visible, what);
    assert.ok(!page.byId('compose').disabled, `${what}: the empty form can be used if the page comes back`);
    assert.ok(!page.byId('progress').visible, what);
    assert.equal(page.byId('secret-text').value, '', what);
    assert.equal(statusOf(page), '', `${what}: nothing is reported on a page that was left`);
    assert.ok(!isError(page), what);
    assert.equal(server.store.size, storedItems, what);
    assert.equal(page.requests().length, 2, `${what}: nothing was sent again`);
    // Destroy now belongs to a link that is no longer shown: it does nothing.
    await page.byId('destroy').dispatch('click');
    assert.equal(page.requests().length, 2, what);
  }
});

test('create: two clicks can never become two uploads', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'stored once';
  const button = page.byId('create');
  // Run the handler twice in the same turn, as if the form had not been locked in time.
  await Promise.all([button.dispatch('click'), button.dispatch('click')]);
  assert.deepEqual(page.requests(), ['GET /api/v1/config', 'POST /api/v1/secrets?ttl=86400&reads=1']);
  assert.equal(server.store.size, 1, 'one copy is stored');
  assert.ok(page.byId('result').visible);
  const { id } = await parseLink(page.byId('link').value);
  assert.ok(server.store.has(id), 'and the link is the link to that copy');
});

test('create: when Destroy cannot be confirmed the page says so and keeps the link', async () => {
  const server = fakeServer();
  let online = true;
  const flaky = (url, init) => (online ? server.fetch(url, init) : Promise.reject(new TypeError('offline')));
  const page = await openCreatePage({ fetch: flaky });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'take it back, if the server lets me';
  await press(page, 'create');
  const link = page.byId('link').value;
  const { id } = await parseLink(link);

  const stillThere = (what) => {
    assert.ok(isError(page), what);
    assert.ok(server.store.has(id), `${what}: the secret is still stored`);
    assert.ok(page.byId('result').visible, what);
    assert.ok(!page.byId('compose').visible, what);
    assert.equal(page.byId('link').value, link, `${what}: the link is still shown`);
    assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy'], `${what}: Destroy can be pressed again`);
    assert.equal(page.document.activeElement, page.byId('destroy'), `${what}: and has the keyboard focus`);
    assert.ok(!page.byId('progress').visible, what);
  };

  // 503 unavailable is the server saying that it could not confirm the destruction.
  server.failNext(503, 'unavailable', { retryAfter: 5 });
  await press(page, 'destroy');
  assert.match(statusOf(page), /^The secret may not have been destroyed\. The service is temporarily unavailable\. Try again in 5 seconds\./);
  stillThere('503 unavailable');

  online = false;
  await press(page, 'destroy');
  assert.match(statusOf(page), /^The secret may not have been destroyed\. The server could not be reached\./);
  stillThere('no connection');
  online = true;

  await press(page, 'destroy');
  assert.ok(!server.store.has(id));
  assert.equal(statusOf(page), 'The secret was destroyed. Its link no longer works.');
  assert.ok(!isError(page));
  assert.equal(page.byId('link').value, '');
  assert.ok(page.byId('compose').visible);
  assert.deepEqual(page.requests().slice(2), ['POST /api/v1/secrets/delete', 'POST /api/v1/secrets/delete', 'POST /api/v1/secrets/delete'], 'one request per press');
});

test('create: while Destroy is on its way the page cannot be emptied, so no answer to it is dropped', async () => {
  // How the request ends, what the server is told to answer, and the sentence that must follow.
  const outcomes = [
    ['503 unavailable', (server) => server.failNext(503, 'unavailable', { retryAfter: 5 }), /^The secret may not have been destroyed\. The service is temporarily unavailable\. Try again in 5 seconds\./],
    ['500 internal', (server) => server.failNext(500, 'internal'), /^The secret may not have been destroyed\. The server ran into a problem\./],
    ['a lost connection', null, /^The secret may not have been destroyed\. The server could not be reached\./],
    ['destroyed', () => {}, null],
  ];
  for (const [what, arrange, sentence] of outcomes) {
    const server = fakeServer();
    const gate = holding(server, '/api/v1/secrets/delete');
    // A connection that is lost: the request starts, waits like the others, and never arrives.
    const hold = latch();
    let started = 0;
    const lost = async (url, init) => {
      if (new URL(String(url), ORIGIN).pathname !== '/api/v1/secrets/delete') return server.fetch(url, init);
      started += 1;
      await hold.released;
      throw new TypeError('connection lost');
    };
    const [fetch, waiting, release] = arrange === null ? [lost, () => started, hold.release] : [gate.fetch, gate.held, gate.release];

    const page = await openCreatePage({ fetch });
    await until(() => !page.byId('compose').disabled, 'the form to unlock');
    page.byId('secret-text').value = 'sent to the wrong person';
    await press(page, 'create');
    const link = page.byId('link').value;
    const { id } = await parseLink(link);
    assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy'], what);

    if (arrange !== null) arrange(server);
    const pressed = page.byId('destroy').click();
    await until(() => waiting() === 1, 'the destroy request to start');
    // Until the answer is here nothing can empty the page: not Destroy once more, and not
    // "Create another", which would take the link away and with it the place for the answer.
    assert.ok(page.byId('new-secret').disabled, what);
    assert.deepEqual(page.usableButtons(), ['copy-link'], what);
    await page.byId('new-secret').click(); // as a user: a button that is disabled ignores the click
    assert.equal(page.byId('link').value, link, `${what}: the link stays where it is`);
    assert.ok(page.byId('result').visible && !page.byId('compose').visible, what);
    assert.ok(page.byId('progress').visible, what);
    release();
    await pressed;

    assert.ok(!page.byId('progress').visible, what);
    assert.ok(!page.byId('new-secret').disabled, `${what}: "Create another" is usable again`);
    if (sentence === null) {
      // A success is confirmed as it always was, and the next link has all its buttons.
      assert.equal(statusOf(page), 'The secret was destroyed. Its link no longer works.');
      assert.ok(!isError(page));
      assert.ok(!server.store.has(id));
      assert.equal(page.byId('link').value, '');
      assert.ok(page.byId('compose').visible && !page.byId('result').visible);
      page.byId('secret-text').value = 'the next one';
      await press(page, 'create');
      assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy']);
    } else {
      assert.match(statusOf(page), sentence, what);
      assert.ok(isError(page), what);
      assert.ok(server.store.has(id), `${what}: the secret is still stored`);
      assert.equal(page.byId('link').value, link, `${what}: the link that still works is still shown`);
      assert.ok(page.byId('result').visible && !page.byId('compose').visible, what);
      assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy'], `${what}: Destroy can be pressed again`);
      assert.equal(page.document.activeElement, page.byId('destroy'), `${what}: and has the keyboard focus`);
      // One more press is one more request, with an answer of its own.
      await press(page, 'destroy');
      if (arrange === null) assert.match(statusOf(page), sentence, `${what}, pressed again`);
      else assert.equal(statusOf(page), 'The secret was destroyed. Its link no longer works.', `${what}, pressed again`);
    }
  }
});

test('create: leaving while Destroy is on its way leaves the empty form and reports nothing', async () => {
  for (const confirmed of [true, false]) {
    const what = confirmed ? 'destroyed' : 'not confirmed';
    const server = fakeServer();
    const gate = holding(server, '/api/v1/secrets/delete');
    const page = await openCreatePage({ fetch: gate.fetch });
    await until(() => !page.byId('compose').disabled, 'the form to unlock');
    page.byId('secret-text').value = 'created, then destroyed on the way out';
    await press(page, 'create');
    const { id } = await parseLink(page.byId('link').value);

    if (!confirmed) server.failNext(503, 'unavailable');
    const pressed = page.byId('destroy').click();
    await until(() => gate.held() === 1, 'the destroy request to reach the server');
    assert.ok(!page.byId('destroy').usable, 'Destroy cannot be pressed twice');
    await page.fire('pagehide');
    gate.release();
    await pressed;

    assert.equal(statusOf(page), '', what);
    assert.ok(!isError(page), what);
    assert.equal(page.byId('link').value, '', what);
    assert.ok(!page.byId('result').visible, what);
    assert.ok(page.byId('compose').visible, what);
    assert.ok(!page.byId('progress').visible, what);
    assert.notEqual(page.document.activeElement, page.byId('destroy'), `${what}: the hidden button is not given the focus`);
    assert.equal(server.store.has(id), !confirmed, what);
    // The form is there for the next secret, and its link will have all three buttons.
    page.byId('secret-text').value = 'created after coming back';
    await press(page, 'create');
    assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy'], what);
  }
});

test('create: on a page that the browser kept, the answer to an earlier Destroy does not free "Create another" while a later one waits', async () => {
  const server = fakeServer();
  // Every destroy request waits for a word of its own from the test. The server then says
  // that it could not confirm: neither secret is known to be gone.
  const answers = [];
  const fetch = async (url, init) => {
    if (new URL(String(url), ORIGIN).pathname !== '/api/v1/secrets/delete') return server.fetch(url, init);
    await new Promise((resolve) => {
      answers.push(resolve);
    });
    server.failNext(503, 'unavailable', { retryAfter: 5 });
    return server.fetch(url, init);
  };
  const page = await openCreatePage({ fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');

  page.byId('secret-text').value = 'the first secret';
  await press(page, 'create');
  const first = await parseLink(page.byId('link').value);
  const firstPressed = page.byId('destroy').click();
  await until(() => answers.length === 1, 'the first destroy request to start');
  assert.deepEqual(page.usableButtons(), ['copy-link']);

  // The page is left while that request waits, and the browser brings it back as it kept it
  // (the back/forward cache): the empty form, and a request that is still on its way.
  await page.fire('pagehide');
  await page.fire('pageshow', { persisted: true });
  page.byId('secret-text').value = 'the second secret';
  await press(page, 'create');
  const link = page.byId('link').value;
  const second = await parseLink(link);
  assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy'], 'the next link has all its buttons, although the first destroy is not answered yet');

  const secondPressed = page.byId('destroy').click();
  await until(() => answers.length === 2, 'the second destroy request to start');
  assert.deepEqual(page.usableButtons(), ['copy-link']);

  // The answer to the first destroy arrives. It belongs to a page that was left: it is not
  // reported, and it gives no button back. "Create another" would empty the page, and the
  // answer to the second destroy would then be dropped without a word.
  answers[0]();
  await firstPressed;
  assert.ok(page.byId('new-secret').disabled, '"Create another" waits for the answer to the second destroy');
  assert.deepEqual(page.usableButtons(), ['copy-link']);
  assert.equal(statusOf(page), 'Destroying the secret\u{2026}');
  assert.equal(page.byId('link').value, link);

  answers[1]();
  await secondPressed;
  assert.match(statusOf(page), /^The secret may not have been destroyed\. The service is temporarily unavailable\. Try again in 5 seconds\./);
  assert.ok(isError(page));
  assert.equal(page.byId('link').value, link, 'the link that still works is still shown');
  assert.deepEqual(page.usableButtons(), ['copy-link', 'new-secret', 'destroy']);
  assert.ok(server.store.has(first.id) && server.store.has(second.id), 'both secrets are still stored');
});

test('create: the summary states the lifetime the server reports, not the one that was asked for', async () => {
  // The server answers with the lifetime it really stored. Here that is ten minutes less.
  const server = fakeServer({}, { expiresIn: (ttl) => ttl - 600 });
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'shorter than requested';
  page.byId('expiry').value = '3600';
  await press(page, 'create');
  assert.equal(page.requests()[1], 'POST /api/v1/secrets?ttl=3600&reads=1');
  assert.match(page.byId('summary').textContent, /^This link expires in 50 minutes \(.+\) and can be opened once\.$/);
});

test('create: an operator default that is not a standard lifetime is offered and preselected', async () => {
  const server = fakeServer({ ttl: { min: 60, default: 432000, max: 604800 } });
  const page = await openCreatePage({ fetch: server.fetch });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  const expiry = page.byId('expiry');
  assert.deepEqual(
    expiry.children.map((option) => [option.value, option.textContent, option.selected]),
    [['300', '5 minutes', false], ['3600', '1 hour', false], ['86400', '1 day', false], ['432000', '5 days', true], ['604800', '7 days', false]],
  );
  assert.equal(expiry.value, '432000', 'five days, not the seven days next to it');
  page.byId('secret-text').value = 'kept for five days';
  await press(page, 'create');
  assert.equal(page.requests()[1], 'POST /api/v1/secrets?ttl=432000&reads=1');
  assert.match(page.byId('summary').textContent, /^This link expires in 5 days \(/);
});

test('create: without a secure context nothing works and nothing is requested', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch, secure: false });
  assert.ok(page.byId('unsupported').visible);
  assert.ok(!page.byId('app').visible);
  assert.deepEqual(page.usableButtons(), []);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(page.requests(), []);
});

test('create: form state that the browser brought back after a reload is not trusted', async () => {
  // The configuration never arrives in this test, so the form must stay locked.
  const page = loadPage('index.html', { path: '/', fetch: () => new Promise(() => {}) });
  page.byId('compose').disabled = false; // what some browsers restore after a reload
  page.byId('secret-text').value = 'typed before the reload';
  await freshImport('web/assets/create.mjs');
  assert.ok(page.byId('compose').disabled, 'locked again until the limits are known');
  assert.deepEqual(page.usableButtons(), []);
  await page.byId('create').click();
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);
});

test('create: when the clipboard is not available the link is selected instead', async () => {
  const server = fakeServer();
  const page = await openCreatePage({ fetch: server.fetch, clipboard: false });
  await until(() => !page.byId('compose').disabled, 'the form to unlock');
  page.byId('secret-text').value = 'copy me by hand';
  await press(page, 'create');
  const selectionsBefore = page.byId('link').selections;
  await press(page, 'copy-link');
  assert.match(statusOf(page), /^Copying is not available in this browser\./);
  assert.ok(isError(page));
  assert.equal(page.document.activeElement, page.byId('link'));
  assert.ok(page.byId('link').selections > selectionsBefore);
});

// ---------------------------------------------------------------------------------------------
// generate.html
// ---------------------------------------------------------------------------------------------

test('generate: a password appears at once and follows the controls', async () => {
  const server = fakeServer({ contact: 'ops@example.org' });
  const page = loadPage('generate.html', { path: '/generate', fetch: server.fetch });
  await freshImport('web/assets/generate.mjs');

  const password = page.byId('password');
  assert.equal(password.value.length, 20);
  assert.deepEqual(page.usableButtons(), ['copy-password', 'regenerate']);
  assert.equal(page.document.querySelector('.site-nav a[aria-current="page"]').getAttribute('href'), '/generate');

  const first = password.value;
  await press(page, 'regenerate');
  assert.notEqual(password.value, first);
  assert.equal(statusOf(page), 'New password generated.');

  await press(page, 'copy-password');
  assert.deepEqual(page.copied, [password.value]);
  assert.equal(statusOf(page), 'Password copied.');

  // Length: the box and the slider stay in step, and out-of-range values snap into range.
  page.byId('length').value = '64';
  await page.byId('length').dispatch('change');
  assert.equal(password.value.length, 64);
  assert.equal(page.byId('length-slider').value, '64');
  page.byId('length-slider').value = '128';
  await page.byId('length-slider').dispatch('input');
  assert.equal(password.value.length, 128);
  assert.equal(page.byId('length').value, '128');
  for (const [typed, becomes] of [['500', 128], ['3', 8], ['', 8], ['abc', 8], ['12.5', 8]]) {
    page.byId('length').value = typed;
    await page.byId('length').dispatch('change');
    assert.equal(password.value.length, becomes, `"${typed}"`);
    assert.equal(page.byId('length').value, String(becomes));
  }
  // While typing, an unfinished number changes nothing.
  page.byId('length').value = '1';
  await page.byId('length').dispatch('input');
  assert.equal(password.value.length, 8);
  page.byId('length').value = '16';
  await page.byId('length').dispatch('input');
  assert.equal(password.value.length, 16);

  // Character sets: regenerates on change, and the last one cannot be switched off.
  for (const name of ['lower', 'upper', 'symbols']) {
    page.byId(`set-${name}`).checked = false;
    await page.byId(`set-${name}`).dispatch('change');
  }
  assert.match(password.value, /^[0-9]{16}$/);
  page.byId('set-digits').checked = false;
  await page.byId('set-digits').dispatch('change');
  assert.ok(page.byId('set-digits').checked, 'the last set stays selected');
  assert.equal(statusOf(page), 'At least one kind of character has to stay selected.');
  assert.match(password.value, /^[0-9]{16}$/);
  page.byId('set-upper').checked = true;
  await page.byId('set-upper').dispatch('change');
  assert.match(password.value, /^[0-9A-Z]{16}$/);
  assert.equal(statusOf(page), '');

  // The only request this page ever makes is for the footer's contact line.
  await until(() => page.byId('contact').visible, 'the contact line');
  assert.equal(page.byId('contact').textContent, 'Operator contact: ops@example.org');
  assert.deepEqual(page.requests(), ['GET /api/v1/config']);

  // Leaving clears the password; coming back to a kept page makes a new one.
  await page.fire('pagehide');
  assert.equal(password.value, '');
  await page.fire('pageshow', { persisted: true });
  assert.equal(password.value.length, 16);
});

test('generate: without a secure context no password is made', async () => {
  const page = loadPage('generate.html', { path: '/generate', secure: false });
  await freshImport('web/assets/generate.mjs');
  assert.ok(page.byId('unsupported').visible);
  assert.ok(!page.byId('app').visible);
  assert.equal(page.byId('password').value, '');
  assert.deepEqual(page.usableButtons(), []);
  assert.deepEqual(page.requests(), []);
});

test('generate: Copy copies only a password, and says so when there is none', async (t) => {
  const page = loadPage('generate.html', { path: '/generate', fetch: fakeServer().fetch });
  // A broken random source: the same byte for ever. No password with all four sets comes of it.
  const broken = t.mock.method(globalThis.crypto, 'getRandomValues', (bytes) => bytes.fill(0));
  await freshImport('web/assets/generate.mjs');
  const password = page.byId('password');
  assert.equal(password.value, '');
  assert.equal(statusOf(page), 'A password could not be generated in this browser.');
  assert.ok(isError(page));
  assert.deepEqual(page.usableButtons(), ['copy-password', 'regenerate']);

  // Nothing is written to the clipboard, and nothing is called copied.
  await press(page, 'copy-password');
  assert.deepEqual(page.copied, [], 'the clipboard is left as it was');
  assert.equal(statusOf(page), 'There is no password to copy.');
  assert.ok(isError(page));
  await press(page, 'regenerate');
  assert.equal(statusOf(page), 'A password could not be generated in this browser.');
  await press(page, 'copy-password');
  assert.deepEqual(page.copied, []);
  assert.equal(statusOf(page), 'There is no password to copy.');

  // With the random source back, a password is made and copied as ever.
  broken.mock.restore();
  await press(page, 'regenerate');
  assert.equal(password.value.length, 20);
  const made = password.value;
  await press(page, 'copy-password');
  assert.deepEqual(page.copied, [made]);
  assert.equal(statusOf(page), 'Password copied.');
  assert.ok(!isError(page));

  // A page that was left holds no password, so there is nothing to copy there either.
  await page.fire('pagehide');
  assert.equal(password.value, '');
  await press(page, 'copy-password');
  assert.deepEqual(page.copied, [made]);
  assert.equal(statusOf(page), 'There is no password to copy.');
  assert.ok(isError(page));
});

// ---------------------------------------------------------------------------------------------
// about.html and 404.html
// ---------------------------------------------------------------------------------------------

test('about: says what this instance records, from its configuration', async () => {
  const withIp = loadPage('about.html', { path: '/about', fetch: fakeServer({ logs_client_ip: true, contact: 'security@example.org' }).fetch });
  await freshImport('web/assets/ui.mjs');
  await until(() => withIp.byId('instance-facts').visible, 'the instance facts');
  assert.ok(withIp.byId('records-with-ip').visible);
  assert.ok(!withIp.byId('records-without-ip').visible);
  // It speaks of the log of the service itself, and ends with the one that it cannot see.
  assert.match(
    withIp.byId('records-with-ip').textContent,
    /^This service keeps a log line for requests, for connections that it turns away or cuts off, and for each secret .* which this page cannot describe\.$/,
  );
  assert.ok(!withIp.byId('instance-loading').visible);
  assert.ok(!withIp.byId('instance-error').visible);
  assert.equal(withIp.byId('fact-size').textContent, '9.9 MB');
  assert.equal(withIp.byId('fact-lifetime').textContent, '7 days');
  assert.equal(withIp.byId('fact-views').textContent, '100, or unlimited until the link expires');
  assert.equal(withIp.byId('fact-version').textContent, '0.2.0');
  assert.equal(withIp.byId('fact-assets').textContent, 'ab'.repeat(32));
  assert.equal(withIp.byId('contact').textContent, 'Operator contact: security@example.org');
  assert.equal(withIp.document.querySelector('.site-nav a[aria-current="page"]').getAttribute('href'), '/about');
  assert.deepEqual(withIp.requests(), ['GET /api/v1/config']);

  const withoutIp = loadPage('about.html', { path: '/about', fetch: fakeServer({ logs_client_ip: false, reads: { default: 1, max: 5, unlimited: false }, version: '<1>', assets: 'nope' }).fetch });
  await freshImport('web/assets/ui.mjs');
  await until(() => withoutIp.byId('instance-facts').visible, 'the instance facts');
  assert.ok(withoutIp.byId('records-without-ip').visible);
  assert.ok(!withoutIp.byId('records-with-ip').visible);
  assert.match(
    withoutIp.byId('records-without-ip').textContent,
    /^This service keeps a log line for requests, for connections that it turns away or cuts off, and for each secret .* The service itself is set up .* which this page cannot describe\.$/,
  );
  assert.equal(withoutIp.byId('fact-views').textContent, '5');
  assert.ok(!withoutIp.byId('fact-version-row').visible, 'a version that does not look like one is not shown');
  assert.ok(!withoutIp.byId('fact-assets-row').visible);
  assert.ok(!withoutIp.byId('contact').visible);
});

test('about: says so when the configuration cannot be loaded', async () => {
  const page = loadPage('about.html', { path: '/about', fetch: () => Promise.reject(new TypeError('offline')) });
  await freshImport('web/assets/ui.mjs');
  await until(() => page.byId('instance-error').visible, 'the error notice');
  assert.ok(!page.byId('instance-loading').visible);
  assert.ok(!page.byId('records-with-ip').visible);
  assert.ok(!page.byId('records-without-ip').visible);
  assert.ok(!page.byId('instance-facts').visible);
});

test('a contact is shown cut to 200 characters, on each page that shows one', async () => {
  // The server refuses a contact of more than 200 characters when it starts. The pages do not
  // rely on that: they take the blanks off the ends of what they are given and cut it to 200.
  // They count as the server does, in characters: one outside the basic plane is two units
  // of a string and one character. 200 of those are shown whole, and of 201 the last is cut.
  const key = '\u{1F511}';
  assert.equal(key.length, 2);
  const contacts = [
    [`  ${'a'.repeat(199)}b${'c'.repeat(100)}  `, `${'a'.repeat(199)}b`],
    [key.repeat(200), key.repeat(200)],
    [key.repeat(201), key.repeat(200)],
    // The cut falls between two characters, wherever the units of a string would put it.
    [`a${key.repeat(200)}`, `a${key.repeat(199)}`],
  ];
  const pages = [
    ['index.html', '/', 'web/assets/create.mjs'],
    ['generate.html', '/generate', 'web/assets/generate.mjs'],
    ['about.html', '/about', 'web/assets/ui.mjs'],
  ];
  for (const [file, path, script] of pages) {
    for (const [contact, shown] of contacts) {
      const page = loadPage(file, { path, fetch: fakeServer({ contact }).fetch });
      await freshImport(script);
      await until(() => page.byId('contact').visible, `${file}: the contact line`);
      const what = `${file}: a contact of ${Array.from(contact.trim()).length} characters`;
      assert.equal(page.byId('contact').textContent, `Operator contact: ${shown}`, what);
    }
  }
});

test('each page says that it is still loading until its script has run', async () => {
  // The page, the line, the page's script, and how to tell that the script has finished starting.
  const pages = [
    ['index.html', '/', 'waiting', 'web/assets/create.mjs', (page) => !page.byId('compose').disabled],
    ['generate.html', '/generate', 'waiting', 'web/assets/generate.mjs', (page) => page.byId('contact').visible],
    ['s.html', '/s', 'checking', 'web/assets/reveal.mjs', (page) => page.byId('missing').visible],
    ['about.html', '/about', 'instance-loading', 'web/assets/ui.mjs', (page) => page.byId('instance-facts').visible],
  ];
  for (const [file, path, id, script, started] of pages) {
    // As served. This is all there is when the script cannot run: a request that failed or
    // was blocked, a browser that does not know the syntax, or scripting switched off.
    const page = loadPage(file, { path, fetch: fakeServer({ contact: 'ops@example.org' }).fetch });
    assert.ok(page.byId(id).visible, `${file}: #${id} shows before the script runs`);
    assert.match(page.byId(id).textContent, /If this message stays, reload the page\. This (?:page|part) needs a current browser with JavaScript switched on\.$/, file);
    assert.deepEqual(page.usableButtons(), [], `${file}: nothing can be pressed without the script`);

    await freshImport(script);
    await until(() => started(page), `${file}: the script to finish starting`);
    assert.ok(!page.byId(id).visible, `${file}: #${id} is hidden once the script has run`);
  }
  // The create page and the generator hide the line as their very first step, before they
  // wait for anything: here the server never answers.
  for (const [file, path, id, script] of pages.slice(0, 2)) {
    const page = loadPage(file, { path, fetch: () => new Promise(() => {}) });
    await freshImport(script);
    assert.ok(!page.byId(id).visible, `${file}: hidden as soon as the script starts`);
  }
  // A browser that cannot encrypt gets the fixed message instead, not both.
  for (const [file, path, id, script] of pages.slice(0, 3)) {
    const page = loadPage(file, { path, secure: false });
    await freshImport(script);
    await until(() => page.byId('unsupported').visible, `${file}: the unsupported message`);
    assert.ok(!page.byId(id).visible, file);
  }
});

test('ui.mjs only acts on its own when a page loads it directly', async () => {
  for (const file of ['index.html', 's.html', 'generate.html', '404.html']) {
    const page = loadPage(file, { fetch: fakeServer().fetch });
    await freshImport('web/assets/ui.mjs');
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(page.requests(), [], file);
    assert.deepEqual(page.events, [], file);
  }
});

test('the static 404 page parses, has a way home and runs no script', () => {
  const page = loadPage('404.html', { path: '/nowhere' });
  assert.equal(page.document.querySelector('script'), null);
  assert.ok(page.document.querySelectorAll('main a').some((link) => link.getAttribute('href') === '/'));
});

test('the reveal page and the 404 page have no contact line, and link to /about, which shows the contact', async () => {
  // Neither can know the contact: the reveal page asks the server nothing before the click,
  // and the 404 page runs no script. A line that nothing fills would never be shown.
  const server = fakeServer({ contact: 'ops@example.org' });
  const reveal = await openRevealPage({ hash: '', fetch: server.fetch });
  const notFound = loadPage('404.html', { path: '/nowhere', fetch: server.fetch });
  for (const [name, page] of [['s.html', reveal], ['404.html', notFound]]) {
    assert.ok(page.document.getElementById('contact') === null, `${name} has no contact line`);
    assert.ok(page.document.querySelectorAll('footer a').some((link) => link.getAttribute('href') === '/about'), `${name}: the footer links to /about`);
    assert.deepEqual(page.requests(), [], `${name}: the configuration is not asked for`);
  }
  const about = loadPage('about.html', { path: '/about', fetch: server.fetch });
  await freshImport('web/assets/ui.mjs');
  await until(() => about.byId('contact').visible, 'the contact line of the about page');
  assert.equal(about.byId('contact').textContent, 'Operator contact: ops@example.org');
});
