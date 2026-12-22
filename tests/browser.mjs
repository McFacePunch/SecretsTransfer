// Browser test: the pages in a real browser, used the way a person uses them.
//
//   node tests/browser.mjs
//
// Headless Chrome is started with a fresh profile and driven over the DevTools protocol with
// Node's own WebSocket. Without E2E_ORIGIN the test starts the binary itself (tests/support.mjs
// says how it is found); with E2E_ORIGIN it uses the instance that already runs at that origin.
// Every flow goes through the forms and buttons of the pages: text is typed, choices are made
// with the mouse and the keyboard, buttons are clicked, links are opened in a new tab. The
// test reads the page (what a person would see) and never calls a function of its modules.
//
//   a  text: created on /, opened from its link in a new tab, revealed: the text that was typed
//   b  nothing leaves early: no reveal request before the click on Reveal, exactly one after it.
//      One link is opened and left alone for at least ten seconds, with the pointer over the
//      button and the keyboard on it: nothing is asked for until the click. A text is typed
//      into the create page, key by key, and left there as long, and so is a file that is
//      chosen in another tab: nothing is sent until the click on "Create link", and the
//      instance stores nothing meanwhile. Every request that is not a GET has a click of this
//      test that explains it, in every tab; a tab that is left alone asks the network for
//      nothing at all; and the log of the instance has the requests that this test saw or
//      sent, and no other.
//   c  the fragment: gone from the address and from the history once the page has loaded, and
//      still gone after the reveal, after a download, after "Destroy now" and when the tab is
//      closed; nothing of it in history.state, window.name or the title. A page of each kind
//      stays open for at least ten seconds after it has shown what it shows (a text, a file
//      and its download, a count of views, an expiry, "destroyed", "gone", the link on the
//      create page, a password on the generator): the address stays as it was, the page
//      shows what it showed, and nothing is asked for.
//      A second link is opened in a tab that shows a secret already. The browser loads
//      nothing for that (only the fragment of the address has changed), so the page has to
//      load itself again: then this fragment is gone like the first, from the address and
//      from every entry of the history, nothing is asked for until the click, and one click
//      shows the second secret.
//      No request address holds a key or an id (ids travel in request bodies only), and no
//      request body holds a key, a link or anything of a secret: what a create uploads opens
//      here, with node:crypto under the key of its link, as the frame of what was typed or
//      chosen, and as nothing more.
//      What the page can change is looked at. Chrome also keeps the address as it was first
//      opened, for itself (the "userTypedURL" of the history entry, and its own history of
//      visited addresses) and for the document, for as long as that exists (the name of
//      performance.getEntriesByType('navigation')[0], and navigation.activation.entry.url,
//      which only script of the page's own origin can read); no page can change that.
//      DevTools does not tell of what a page sends at the moment it is left. Chrome writes
//      every request down itself as well (--log-net-log), and that file is read when Chrome
//      has ended: every request to the instance is one that DevTools told of, to a path that
//      the pages ask for and without a query, and no address or request head holds a key or
//      an id.
//   d  file: random bytes under an awkward name come back byte for byte, under the cleaned
//      name; and a file that another client sealed under a hostile name is shown, offered and
//      saved under the cleaned name (the sender is the party that is not trusted)
//   e  burn: a one-view link, opened a second time, shows the "gone" message and no content
//   f  three views: the page reports two left, one left, then the last view
//   g  unlimited: the page reports that the secret stays available until its expiry
//   h  destroy: "Destroy now" on the result of a create, and then the link is "gone"
//   i  damaged links: refused by the page, Reveal cannot be used, nothing is requested, also
//      not when they are left open for the rest of the run
//   j  expired: an item with the shortest lifetime, stored first, is "gone" after its 60 seconds
//   k  a refusal by the server reaches the user as its message: 429 for an upload over the limit
//   l  /generate makes a password of the chosen length from the chosen sets; /about shows the
//      limits, the version and the fingerprint of the pages
//   m  across the whole run: nothing in the console or the browser's log, no exception, no
//      violation of the Content-Security-Policy or of Trusted Types, every request to the
//      instance's own origin, to a path that a page has a reason to ask for, and answered by
//      the instance, no window, worker or other target that this test did not open, no script
//      that Chrome tells of in the world of a page but the modules of the pages (what the
//      browser runs in an isolated world, where no page can put a script, is counted and held
//      to nothing), no cookie, nothing stored
//   n  only where the instances serve TLS themselves (E2E_TLS_CERT and E2E_TLS_KEY, see below):
//      TLS is what makes the create page a secure context, also under a name that is no
//      loopback name, and Chrome calls its connection secure, with the certificate that the
//      instance was given
//   o  only where the instances of this test serve plain HTTP (no E2E_TLS_CERT, no E2E_ORIGIN):
//      under a name that is no loopback name the pages that encrypt (create, reveal and the
//      generator) are no secure context. Each shows its fixed message and offers no button,
//      the reveal page takes a whole link out of its address all the same, none asks the API
//      for anything (the log of the instance has no request from that time), and the item
//      behind the link still has its view afterwards. (Chrome notes in its log that such a
//      page came with a header which counts in a secure context only. Check m lets that
//      entry pass for these pages, and for no other.)
//
// Environment variables (none starts with ST_: that namespace is the server's settings):
//   SECRETS_TRANSFER_BIN, E2E_ORIGIN   see tests/support.mjs
//   E2E_TLS_CERT, E2E_TLS_KEY          see tests/support.mjs, and below
//   CHROME_BIN                         the browser. Default: Chrome or Chromium where they are
//                                      usually installed on macOS and Linux.
//
// With E2E_ORIGIN the test runs everything but k and o and compares the fingerprint on /about
// with GET /api/v1/config, because there is no binary to ask. The instance has the default
// limits for one client (60 reveals or deletes a minute, 40 MiB of uploads an hour) and
// tests/e2e.mjs has used a part of them, so a run sends at most 20 requests to reveal and
// delete and is charged at most 10 MiB of uploads. A check at the end holds every run to that.
//
// The item of check j lives 60 seconds. The create page offers that only where it is the
// operator's default, so the instance that this test starts is told to make it the default,
// and the item goes through the form like every other. Where the form starts at 5 minutes (an
// instance with default settings at E2E_ORIGIN), this one item is stored by a request of the
// test itself, sealed with the code below; its link is opened in the browser all the same.
// More items are sealed here and stored by a request of the test, on every instance: the
// link that is left alone (so that the pages also open what another implementation sealed),
// the file under a hostile name, which the pages' own sending side would never write, and
// the two links that are opened in one tab. The link of check o, which is opened without a
// secure context, is stored that way too. Those two checks are about opening a link, and not
// about making one.
//
// An https origin with a certificate from a private CA: Node verifies the certificate (the CA
// is named with NODE_EXTRA_CA_CERTS, and in no other way), and Chrome is then told to accept
// the one public key that Node has verified (--ignore-certificate-errors-spki-list). Chrome
// accepts nothing else that it would not accept anyway. Certificate checking is never off.
//
// With E2E_TLS_CERT and E2E_TLS_KEY (tests/support.mjs) the instances that the test starts serve
// TLS themselves, with the binary's own TLS, and every check runs against
// https://localhost:<port>. Chrome comes to accept the certificate in the way that was just
// said, and reaches the instances at 127.0.0.1, where they listen. A throwaway CA and a
// certificate for localhost are made with these commands, in a new, empty directory
// (tests/e2e.mjs has them too, with a second certificate that this test does not use):
//
//   openssl req -newkey rsa:2048 -nodes -keyout ca.key -out ca.csr -subj "/CN=throwaway test CA"
//   printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext
//   openssl x509 -req -in ca.csr -signkey ca.key -days 2 -extfile ca.ext -out ca.pem
//   printf 'subjectAltName=DNS:localhost\n' > leaf.ext
//   openssl req -newkey rsa:2048 -nodes -keyout first.key -out first.csr -subj "/CN=localhost"
//   openssl x509 -req -in first.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out first.pem
//
// and then, in the checkout, with the path of that directory as $tls:
//
//   E2E_TLS_CERT=$tls/first.pem E2E_TLS_KEY=$tls/first.key NODE_EXTRA_CA_CERTS=$tls/ca.pem node tests/browser.mjs
//
// In that run four things are asked beyond the checks of the plain one. Every page has to
// come with Strict-Transport-Security (check m). Check k, the upload that the server refuses
// within the size cap, is held to have gone over TLS. And a page is shown to be a secure
// context because of TLS, not because of where it comes from (check n): a page at
// http://127.0.0.1 or at https://localhost is a secure context for the address alone, so
// isSecureContext says nothing about TLS there. The create page is therefore opened once more
// under a name that is no loopback name, which Chrome is told to find at the address of the
// instance (--host-resolver-rules; no other program knows the name). There TLS is the only
// reason that is left, and Chrome reports the connection of that page as secure.
//
// The fourth is the certificate. Chrome accepts the public key that it was told of in any
// certificate, whatever name and dates stand in it (under the second name it accepts one for
// localhost), so its word that a connection is secure does not say which certificate came.
// In this run the certificate is known: tests/support.mjs has held the first one of
// E2E_TLS_CERT to be for localhost, in its time and signed by the CA. So Chrome is asked which
// certificate it was served for every page that it loads from an instance, and that has to
// be this one, byte for byte (checks n and k for their own pages, check m for every page).
// Chrome keeps the certificate of a page only, and an instance answers every request over a
// connection of its own. Of the certificate of any such connection Chrome says whom it is
// for, who issued it and from when to when it is valid, and that has to be what it says of
// the certificate of the pages (check k for the refusal, check m for every answer).
//
// Rules this file keeps:
// - Nothing secret is printed: no link, key, id, text of a secret or generated password. Values
//   are compared, and a message says that they differed and how long they were. Text that the
//   browser or a page wrote is printed only if it holds none of the values of the run, and
//   nothing that is as long as an id or a key.
// - The source is ASCII. Characters outside it are written as escapes.
// - Nothing waits a fixed time where an event can be awaited, and every wait has a timeout.
//   The waits for real time are those of check j (its item is stored first and looked at
//   last) and of the tabs that are left alone, which sit while the run waits for j.
// - Chrome talks to the instance and to nobody else: every other name is made unresolvable,
//   and the services that would phone home are switched off.
// - Chrome, the instances, the profile, Chrome's log of the network, the downloads and the
//   files to upload are gone when the test ends, also when it fails or is interrupted
//   (tests/support.mjs). One trace stays, on macOS only: the system writes a line for every
//   download of a browser into the user's list of quarantine events
//   (~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2), with the time and the
//   name of the browser and nothing else: no address, no title, no file name. A run adds a
//   few such lines. No switch of Chrome prevents that, and this test does not edit that file.
// - When Chrome or the instance is gone, or does not answer any more, the run gives up: the
//   checks that are left fail at once and wait for nothing.

import { isUtf8 } from 'node:buffer';
import { execFileSync, spawn } from 'node:child_process';
import { X509Certificate, createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { accessSync, closeSync, constants, mkdirSync, openSync, readFileSync, readdirSync, readlinkSync, rmSync, statSync, watch, writeFileSync } from 'node:fs';
import net from 'node:net';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, isAbsolute, join, resolve } from 'node:path';
import tls from 'node:tls';

import {
  Failure,
  Hidden,
  PIECE,
  TimedOut,
  atExit,
  check,
  cleanUp,
  createRun,
  describeBinary,
  describeError,
  errorCode,
  fail,
  findBinary,
  givenOrigin,
  givenTls,
  runBinary,
  startInstance,
  tempDir,
  trackProcess,
  untilClock,
  withTimeout,
} from './support.mjs';

// ---------------------------------------------------------------------------------------------
// What the specification and the pages fix
// ---------------------------------------------------------------------------------------------

const KIB = 1024;
const MIB = 1024 * KIB;

// Plan, "Response headers". tests/e2e.mjs holds every response to it on the wire; here it is
// the policy that the browser must have been given for every page it showed.
const CONTENT_SECURITY_POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
// And what an instance that serves TLS itself adds to every answer.
const STRICT_TRANSPORT_SECURITY = 'max-age=63072000';

const CONFIG = '/api/v1/config';
const CREATE = '/api/v1/secrets';
const REVEAL = '/api/v1/secrets/reveal';
const DELETE = '/api/v1/secrets/delete';

// The sentences of the pages (web/assets/ui.mjs, reveal.mjs, create.mjs) that this test looks for.
const SAYS = {
  lastView: 'This was the last view. The secret is now destroyed.',
  viewsLeft: (count) => (count === 1 ? '1 view is left.' : `${count} views are left.`),
  until: /^This secret stays available until (.+)\.$/,
  gone: 'This secret does not exist, has expired, or was already viewed.',
  decrypted: 'Decrypted in your browser.',
  downloadStarted: 'Download started.',
  destroyedOnCreate: 'The secret was destroyed. Its link no longer works.',
  destroyedOnReveal: 'The secret was destroyed.',
  destroyedNotice: 'The secret is now destroyed. This link no longer works for anyone.',
  // The sentence for rate_limited, with the wait that the server's Retry-After gives.
  rateLimited: /^Too many requests came from your network\. Try again in [0-9]+ (?:second|minute|hour|day)s?(?: [0-9]+ (?:second|minute|hour)s?)?\.$/,
  network: 'The server could not be reached. Check your connection and try again.',
  // The fixed message of the three pages that encrypt, which stands in their HTML.
  unsupported: 'This page needs a secure (HTTPS) connection and a current browser, because encryption happens in your browser. Nothing was sent.',
};

// The character sets of the generator (web/assets/generate.mjs), by the name of their checkbox.
const CHARACTER_SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?',
};

const LIFETIME = 60; // seconds: the shortest lifetime the server accepts
const SHORT = 300; // seconds: the lifetime of every other item, "5 minutes" on the create page

// What the smallest upload costs of a client's hourly allowance (src/limits.rs), and what a run
// may use of the allowances of one client at E2E_ORIGIN.
const SMALLEST_UPLOAD_CHARGE = 64 * KIB;
const MOST_REVEALS_AND_DELETES = 20;
const MOST_UPLOAD_BYTES = 10 * MIB;

// A file name that the pages must clean before they show it or save under it: dots and spaces
// at both ends, a character that reverses the direction of text, a control character, and
// every character that Windows reserves but "/", which no file name on this side can hold.
// What is left has letters outside ASCII that no file system changes on its way.
const AWKWARD_NAME = '. .\u202eQ3 <draft>: "plan" |a?b*c\\d\u0007 \u00f8\u5831\u544a.tar.bin. .';
const CLEANED_NAME = 'Q3 draft plan abcd \u00f8\u5831\u544a.tar.bin';

// The address that this test gives its own expressions in a page, so that they can be told
// from scripts of the page (check m).
const OWN_SCRIPTS = 'secrets-transfer-test://look/';

// A tab that is left alone sits for at least this long before it is looked at again.
const LEFT_ALONE = 10; // seconds

// The paths that a page of the instance has a reason to GET (check m): the pages, their
// modules, style and images, and the settings of the instance.
const PAGES = new Set(['/', '/s', '/generate', '/about']);
const isAsked = (path) => PAGES.has(path) || path === '/favicon.ico' || path === '/api/v1/config' || /^\/assets\/[a-z0-9-]+\.(?:mjs|css|png)$/.test(path);

// What the default limits for one client are (plan, "Configuration"): the instance of this
// test runs on them, as the instance at E2E_ORIGIN does.
const DEFAULT_REVEALS_PER_MIN = 60;
const DEFAULT_UPLOAD_BYTES_PER_HOUR = 40 * MIB;

// A name that is no loopback name, and that only the Chrome of this test knows: it is told
// to find the name at 127.0.0.1 (--host-resolver-rules), so nobody is asked for it. Under
// this name a page is a secure context for one reason only, which is TLS, and without TLS
// it is none. (".test" is kept for names that are nobody's: RFC 6761.)
const NOT_LOOPBACK = 'not-loopback.test';

// What Chrome writes into its log for a page that came over plain HTTP from a name that is no
// loopback name: it has left a header of the answer out of account, because that header
// counts in a secure context only. The page has no part in the entry. Check o asks for such
// pages, and check m lets the entry pass for them and for no other page.
const HEADER_IGNORED_WITHOUT_A_SECURE_CONTEXT = /^The Cross-Origin-Opener-Policy header has been ignored, because the URL's origin was untrustworthy\./;

// ---------------------------------------------------------------------------------------------
// The state of one run
// ---------------------------------------------------------------------------------------------

const run = createRun('browser test: the pages in headless Chrome, used through their forms and buttons');
const hidden = new Hidden(); // the values of the run that no output of this test may hold
const tabs = []; // every tab of the run, open or closed
const visits = []; // every time a link was opened on the reveal page
const knownIds = new Set(); // the id of every link of the run
const keysOfTheRun = new Set(); // the key of every link of the run
const ivsOfTheRun = new Set(); // the IV of every blob that a page uploaded
const lingering = []; // tabs that stay open over several checks; closed before the checks of the whole run
const kept = []; // pages that stay open, untouched, after they have shown what they show: {tab, what, time, again}
const direct = []; // what this test asked of an instance itself, not through a page: {site, method, path, status}
const stored = []; // every item that an instance took in this run: {site, bytes}
const spent = { uploadBytes: 0 };
let downloadsAskedFor = 0;

/**
 * Notes whether an instance answered when it was waited for: a page that was loaded, a request
 * of this test, the answer to a click. An instance that has stopped answering costs the time
 * limit of everything that is left; after three waits in a row that ran out, the run gives up.
 */
function waitedFor(site, answered) {
  site.silent = answered ? 0 : (site.silent ?? 0) + 1;
  if (site.silent >= 3 && site.main) run.giveUp('three times in a row the instance was waited for and did not answer');
}

// ---------------------------------------------------------------------------------------------
// What may be printed
// ---------------------------------------------------------------------------------------------

/**
 * Text that the browser or a page wrote, for a message: on one line and cut to 300 characters,
 * or only its length if it holds a value of the run or anything that is shaped like a link.
 */
function sayable(text) {
  const line = String(text).replace(/\s+/g, ' ').trim();
  if (hidden.foundIn(line).length > 0) return `${line.length} characters that are not shown, because they hold a value of this run`;
  // Not every value of a run is known here when a text is printed: a link that a page made
  // and this test never got to read is not. So nothing is shown that is shaped like one.
  if (/#1\.[0-9a-f]{6}|[0-9a-f]{32}|[A-Za-z0-9_-]{43}/i.test(line)) return `${line.length} characters that are not shown, because something in them is as long as an id or a key`;
  return JSON.stringify(line.length > 300 ? `${line.slice(0, 300)}...` : line);
}

/**
 * A sentence that a page shows in its status line, for a message. The pages have a fixed set
 * of sentences, and none has a word as long as a key, an id or a canary of this test.
 */
function sentence(text) {
  const line = String(text).replace(/\s+/g, ' ').trim();
  if (line === '') return 'no message';
  if (/\S{21,}/.test(line) || line.length > 300) return `a text of ${line.length} characters that is none of the page's sentences`;
  return sayable(line);
}

/** An error text of Chrome's network stack ("net::ERR_CONNECTION_REFUSED"), or a stand-in for it. */
const netError = (text) => (/^net::[A-Z0-9_]{1,60}$/.test(text) ? text : 'an error that is not one of the network stack');

const safeCode = (error) => errorCode(error);

/**
 * A word of Chrome's own vocabulary ("error", "network", "kInlineViolation"), or a stand-in for
 * it. Its words have no digits and are short: an id or a key does not pass for one.
 */
const word = (value) => (typeof value === 'string' && /^[A-Za-z][A-Za-z_-]{0,39}$/.test(value) ? value : 'something unnamed');

const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

// ---------------------------------------------------------------------------------------------
// The link and the blob, written a second time
// ---------------------------------------------------------------------------------------------
//
// From docs/PROTOCOL.md and with node:crypto, with nothing of web/assets/crypto.mjs. It is
// used in both directions. What the pages upload is opened with it: a round trip through the
// pages' own code alone passes when nothing is encrypted at all, as long as both ends agree.
// And what it seals, the pages have to open: a text, a file whose frame carries a name that
// the pages' own sending side would never write, and (where the form offers no lifetime of 60
// seconds) the item that is left to expire.

/** The check value of a link: the first two bytes of SHA-256 over "<id>.<key>", in hex. */
const checkValue = (id, key) => createHash('sha256').update(`${id}.${key}`, 'ascii').digest('hex').slice(0, 4);

/** A frame (docs/PROTOCOL.md, "The frame"): kind | N | name | L | content | zeros up to a multiple of 1024. */
function frameOf(kind, name, content) {
  const nameBytes = Buffer.from(name, 'utf8');
  if (nameBytes.length > 255) throw new Error('test bug: a name of more than 255 bytes does not fit a frame');
  const frame = Buffer.alloc(Math.ceil((6 + nameBytes.length + content.length) / 1024) * 1024);
  frame[0] = kind;
  frame[1] = nameBytes.length;
  nameBytes.copy(frame, 2);
  frame.writeUInt32BE(content.length, 2 + nameBytes.length);
  Buffer.from(content).copy(frame, 6 + nameBytes.length);
  return frame;
}

/** A frame as a version 1 blob under a new key: AES-256-GCM, the version byte as additional data. */
function sealFrame(frame) {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.of(0x01));
  const blob = Buffer.concat([Buffer.of(0x01), iv, cipher.update(frame), cipher.final(), cipher.getAuthTag()]);
  return { blob, key: key.toString('base64url') };
}

/**
 * Opens `blob` under `key` as docs/PROTOCOL.md, "Opening", says it, and returns what stands in
 * the frame: {kind, name, content}, name and content as bytes, the name as it was written.
 */
function openedHere(blob, key, place) {
  check(blob.length >= 29 && blob[0] === 0x01, `${place}: what was uploaded is shorter than 29 bytes or does not start with the version byte (${blob.length} bytes)`);
  check(
    blob.length > 29 && (blob.length - 29) % 1024 === 0,
    `${place}: what was uploaded is ${blob.length} bytes long, and a frame that is padded as the format says gives 29 bytes and a multiple of 1024`,
  );
  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(key, 'base64url'), blob.subarray(1, 13), { authTagLength: 16 });
  decipher.setAAD(Buffer.of(0x01));
  decipher.setAuthTag(blob.subarray(blob.length - 16));
  let frame;
  try {
    frame = Buffer.concat([decipher.update(blob.subarray(13, blob.length - 16)), decipher.final()]);
  } catch {
    return fail(
      `${place}: what was uploaded does not open with AES-256-GCM under the key of the link ` +
        '(the IV in bytes 1 to 12, the version byte as additional data, the tag in the last 16 bytes)',
    );
  }
  const kind = frame[0];
  const nameLength = frame[1];
  check(kind === 0 || kind === 1, `${place}: the frame is of a kind that is neither text nor file`);
  check(6 + nameLength <= frame.length, `${place}: the name does not fit the frame`);
  const end = 6 + nameLength + frame.readUInt32BE(2 + nameLength);
  check(
    end <= frame.length && frame.length === Math.ceil(end / 1024) * 1024,
    `${place}: the frame is ${frame.length} bytes long for ${end} bytes of head, name and content`,
  );
  check(frame.subarray(end).every((byte) => byte === 0), `${place}: the padding of the frame is not all zero bytes`);
  return { kind, name: frame.subarray(2, 2 + nameLength), content: frame.subarray(6 + nameLength, end) };
}

/**
 * Holds what a create page uploaded (`blob`) to be the item of `spec` and nothing else: as
 * long as the format makes it, with an IV that this run has not seen, with nothing of the
 * content in it as it is, and, where the link is known (`key`), opening under its key as the
 * frame of what was typed or chosen.
 *
 * @param {object} spec as for fillForm(): {text} or {file: {bytes}, cleanedName}, and blobBytes
 */
function sealedAsTheFormatSays(blob, key, spec, place) {
  check(blob.length === spec.blobBytes, `${place}: ${blob.length} bytes were uploaded, and the format makes ${spec.blobBytes} of what was shared`);
  const iv = blob.subarray(1, 13).toString('hex');
  check(!ivsOfTheRun.has(iv), `${place}: the IV of what was uploaded was used before in this run; every blob has to get a new one`);
  ivsOfTheRun.add(iv);
  check(new Set(blob.subarray(1, 13)).size >= 4, `${place}: the IV of what was uploaded has fewer than four different bytes: it does not come from a random number generator`);
  const expected = spec.file
    ? { kind: 1, name: Buffer.from(spec.cleanedName, 'utf8'), content: spec.file.bytes }
    : { kind: 0, name: Buffer.alloc(0), content: Buffer.from(spec.text, 'utf8') };
  const { content } = expected;
  for (const at of [0, Math.floor(content.length / 2), content.length - PIECE]) {
    if (at < 0 || content.length < PIECE) continue;
    check(!blob.includes(content.subarray(at, at + PIECE)), `${place}: what was uploaded holds ${PIECE} bytes of the content as they are: it was not encrypted`);
  }
  if (key === null) return;
  const opened = openedHere(blob, key, place);
  check(opened.kind === expected.kind, `${place}: the frame is of kind ${opened.kind}, and ${expected.kind} was shared`);
  check(
    opened.name.equals(expected.name),
    `${place}: the name in the frame is not the cleaned name of the file (${opened.name.length} bytes, expected ${expected.name.length})`,
  );
  check(
    opened.content.equals(expected.content),
    `${place}: the content in the frame is not what was shared (${opened.content.length} bytes, shared ${expected.content.length})`,
  );
}

/** The length of the blob that holds `contentBytes` of content under a name of `nameBytes`. */
const blobLength = (contentBytes, nameBytes = 0) => 29 + Math.ceil((6 + nameBytes + contentBytes) / 1024) * 1024;

/** The most content that fits a blob of at most `maxBytes` (docs/PROTOCOL.md, "Sizes"). */
const largestContent = (maxBytes) => Math.floor((maxBytes - 29) / 1024) * 1024 - 6;

/**
 * Holds `link` to be a version 1 link to `site`, with a check value that the SHA-256 of this
 * file confirms, and hides its id, its key and its fragment from every message.
 */
function studyLink(link, site, place) {
  check(typeof link === 'string' && link !== '', `${place}: the page shows no link`);
  const start = `${site.origin}/s#1.`;
  check(link.startsWith(start), `${place} does not start with the origin of the instance and /s#1. (${link.length} characters)`);
  const parts = /^([0-9a-f]{32})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{4})$/.exec(link.slice(start.length));
  check(parts, `${place} is not <id>.<key>.<check> after /s#1. (${link.length} characters)`);
  const [, id, key, digits] = parts;
  hidden.id(`the id in ${place}`, id);
  hidden.hide(`the key in ${place}`, key);
  hidden.hide(`the bytes of the key in ${place}`, Buffer.from(key, 'base64url'));
  hidden.hide(`${place}, from the # on`, link.slice(link.indexOf('#')));
  knownIds.add(id);
  check(digits === checkValue(id, key), `the check value of ${place} is not the first two bytes of SHA-256 over "<id>.<key>"`);
  // A key seals one blob. Two links with one key, or a key of a few different bytes, mean
  // that the keys do not come from a random number generator.
  check(!keysOfTheRun.has(key), `the key in ${place} is the key of an earlier link of this run: every item has to get a new one`);
  keysOfTheRun.add(key);
  check(new Set(Buffer.from(key, 'base64url')).size >= 9, `the key in ${place} has fewer than nine different bytes: it does not come from a random number generator`);
  return { link, id, key, digits };
}

/** A text for a secret: a canary that occurs nowhere else, and `rest` after it. */
function secretText(place, rest = '') {
  return `${hidden.canary(`the text of ${place}`)}${rest}`;
}

// ---------------------------------------------------------------------------------------------
// What the pages show, read back
// ---------------------------------------------------------------------------------------------

/**
 * The bytes that a size on a page can stand for. The pages round down to one decimal below
 * 100 and to whole numbers from there, so that a limit never reads larger than it is: the
 * result is the range [low, high) of sizes that are shown as `text`, or null.
 */
function sizeShown(text) {
  const exact = /^([0-9]+) bytes?$/.exec(text);
  if (exact) return { low: Number(exact[1]), high: Number(exact[1]) + 1 };
  const parts = /^([0-9]+)(?:\.([0-9]))? (KB|MB|GB|TB)$/.exec(text);
  if (!parts) return null;
  const unit = 1024 ** (['KB', 'MB', 'GB', 'TB'].indexOf(parts[3]) + 1);
  const tenths = Number(parts[1]) * 10 + Number(parts[2] ?? 0);
  const step = Number(parts[1]) < 100 ? 1 : 10;
  return { low: (tenths * unit) / 10, high: ((tenths + step) * unit) / 10 };
}

/**
 * The seconds that a length of time on a page can stand for. The pages name at most two
 * neighbouring units and leave out what is smaller: the result is the range [low, high).
 */
function durationShown(text) {
  const sizes = { day: 86_400, hour: 3600, minute: 60, second: 1 };
  const parts = text.split(' ');
  if (parts.length % 2 !== 0 || parts.length === 0 || parts.length > 4) return null;
  let low = 0;
  let last = 0;
  for (let at = 0; at < parts.length; at += 2) {
    const unit = /^(day|hour|minute|second)s?$/.exec(parts[at + 1]);
    if (!/^[0-9]{1,6}$/.test(parts[at]) || !unit) return null;
    last = sizes[unit[1]];
    low += Number(parts[at]) * last;
  }
  return { low, high: low + last };
}

// A function for expressions in a page: whether the element with this id is shown.
const SHOWN = `const shown = (id) => { const element = document.getElementById(id); return element !== null && !element.closest('[hidden]') && element.getClientRects().length > 0; };`;
const isError = `document.getElementById('status').classList.contains('is-error')`;

// ---------------------------------------------------------------------------------------------
// Chrome
// ---------------------------------------------------------------------------------------------

function isProgram(path) {
  try {
    accessSync(path, constants.X_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** The browser to test with: CHROME_BIN, or Chrome or Chromium where they are usually installed. */
function findChrome() {
  const named = process.env.CHROME_BIN;
  if (named) {
    check(isProgram(named), 'CHROME_BIN does not name a program that can be run');
    return resolve(named);
  }
  const candidates = [];
  if (process.platform === 'darwin') {
    for (const applications of ['/Applications', join(homedir(), 'Applications')]) {
      candidates.push(
        join(applications, 'Google Chrome.app', 'Contents', 'MacOS', 'Google Chrome'),
        join(applications, 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
        join(applications, 'Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing'),
      );
    }
  }
  const names = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'chrome'];
  for (const directory of (process.env.PATH ?? '').split(delimiter)) {
    if (directory !== '') candidates.push(...names.map((name) => join(directory, name)));
  }
  candidates.push('/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/opt/google/chrome/chrome');
  const found = candidates.find(isProgram);
  check(found !== undefined, 'no Chrome or Chromium was found in the usual places or on the PATH: set CHROME_BIN to the browser to test with');
  return found;
}

/** Events as they come, and a way to wait for one. */
class EventLog {
  #waiting = new Set();
  #broken = null;

  constructor() {
    this.all = [];
  }

  add(event) {
    const index = this.all.push(event) - 1;
    for (const waiter of this.#waiting) waiter.look(event, index);
  }

  /** The number of events so far, for `next({from})`. */
  mark() {
    return this.all.length;
  }

  /** Nothing more will come: every wait fails with `failure`, now and from here on. */
  end(failure) {
    this.#broken ??= failure;
    for (const waiter of this.#waiting) waiter.gone(this.#broken);
  }

  /**
   * Resolves with the first event from `from` on that `test` accepts, also one that comes later.
   *
   * @param {(event: {method: string, params: any}) => boolean} test
   * @param {{from?: number, timeout?: number, what: string}} options
   */
  next(test, { from = 0, timeout = 20_000, what }) {
    for (let index = from; index < this.all.length; index += 1) {
      if (test(this.all[index])) return Promise.resolve(this.all[index]);
    }
    if (this.#broken) return Promise.reject(this.#broken);
    let waiter;
    const found = new Promise((done, failed) => {
      waiter = {
        look: (event, index) => {
          if (index >= from && test(event)) done(event);
        },
        gone: failed,
      };
      this.#waiting.add(waiter);
    });
    return withTimeout(found, timeout, what).finally(() => this.#waiting.delete(waiter));
  }
}

/**
 * The DevTools connection to one Chrome: commands, the events of the browser and of each tab,
 * and every target that Chrome has.
 *
 * Chrome is asked to tell of every target (Target.setDiscoverTargets) and to attach to each new
 * one before it runs (Target.setAutoAttach with waitForDebuggerOnStart). A tab that this test
 * opens is claimed by it. Whatever else appears (a window that a page opened, a worker) is a
 * "stranger": its requests are recorded from the first one, it is let run, and check m fails
 * for it. Nothing can ask the network from a place that this test does not see.
 */
class Devtools {
  #socket;
  #next = 1;
  #pending = new Map();
  #sessions = new Map();
  #ended = null;
  #opening = false; // this test has asked for a tab, and Chrome has not yet said which target it is
  #parked = new Map(); // targets that attached meanwhile: one of them is the tab
  #arrived = new Set(); // told when a target is parked
  #silent = 0; // commands in a row that Chrome left without an answer

  constructor(socket) {
    this.#socket = socket;
    this.events = new EventLog(); // what belongs to no tab: downloads, targets
    this.targets = new Map(); // every target Chrome told of: id -> {type, urls, openerId, parent}
    this.ours = new Set(); // the ids of the tabs that this test opened
    this.baseline = new Set(); // the ids of what was there before this test opened anything
    this.strangers = []; // the sessions of everything else
    socket.addEventListener('message', (message) => this.#take(message.data));
    socket.addEventListener('close', () => this.end(new Failure('the DevTools connection to Chrome was closed')));
    socket.addEventListener('error', () => this.end(new Failure('the DevTools connection to Chrome broke')));
  }

  static connect(address) {
    const socket = new WebSocket(address);
    const opened = new Promise((done, failed) => {
      socket.addEventListener('open', () => done(new Devtools(socket)), { once: true });
      socket.addEventListener('error', () => failed(new Failure('no DevTools connection to Chrome could be made')), { once: true });
    });
    return withTimeout(opened, 15_000, 'the DevTools connection to Chrome').catch((error) => {
      socket.close();
      throw error;
    });
  }

  #take(data) {
    let message;
    try {
      message = JSON.parse(data);
    } catch {
      return;
    }
    if (message.id !== undefined) {
      const waiter = this.#pending.get(message.id);
      if (!waiter) return;
      this.#pending.delete(message.id);
      this.#silent = 0;
      if (message.error) waiter.failed(new Failure(`Chrome refused ${waiter.method} (${sayable(message.error.message ?? 'no reason given')})`));
      else waiter.done(message.result);
    } else if (message.sessionId !== undefined) {
      this.#sessions.get(message.sessionId)?.take(message);
    } else {
      if (message.method === 'Target.targetCreated' || message.method === 'Target.targetInfoChanged') this.#noteTarget(message.params.targetInfo, null);
      if (message.method === 'Target.attachedToTarget') this.attached(message.params, null);
      this.events.add(message);
    }
  }

  #noteTarget(info, parent) {
    const known = this.targets.get(info.targetId) ?? { type: info.type, urls: [], openerId: null, parent: null };
    known.type = info.type;
    known.openerId = info.openerId ?? known.openerId;
    known.parent = parent ?? known.parent;
    if (typeof info.url === 'string' && info.url !== '' && !known.urls.includes(info.url)) known.urls.push(info.url);
    this.targets.set(info.targetId, known);
  }

  /**
   * Chrome attached to a target: at the top (`parent` null), or below a tab (a worker, a frame
   * in a process of its own). While this test waits for a tab of its own, a new page without
   * an opener is held back: the answer to Target.createTarget says which one is the tab.
   */
  attached(params, parent) {
    this.#noteTarget(params.targetInfo, parent);
    const { targetInfo } = params;
    if (parent === null && this.#opening && targetInfo.type === 'page' && !targetInfo.openerId) {
      this.#parked.set(targetInfo.targetId, params);
      for (const tell of this.#arrived) tell();
      return;
    }
    this.#stranger(params, parent);
  }

  #stranger(params, parent) {
    const stranger = new Session(this, params.sessionId);
    stranger.targetId = params.targetInfo.targetId;
    stranger.parent = parent;
    this.#sessions.set(params.sessionId, stranger);
    this.strangers.push(stranger);
    // Its requests are recorded from the first one on, and then it is let run. Some kinds of
    // target have no network of their own to switch on: that is their answer, and it is fine.
    stranger.send('Network.enable', { maxPostDataSize: MOST_BODY_IN_AN_EVENT }).catch(() => {});
    stranger.send('Runtime.runIfWaitingForDebugger').catch(() => {});
  }

  /** From here on Chrome tells of every target, and attaches to each new one before it runs. */
  async watchTargets() {
    const { targetInfos } = await this.send('Target.getTargets');
    for (const info of targetInfos) this.baseline.add(info.targetId);
    await this.send('Target.setDiscoverTargets', { discover: true });
    await this.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  }

  /** A new tab of this test: its target, and the session that Chrome attached to it. It waits to be let run. */
  async newPage() {
    if (this.#opening) throw new Error('test bug: tabs are opened one after the other');
    this.#opening = true;
    try {
      const { targetId } = await this.send('Target.createTarget', { url: 'about:blank' });
      this.ours.add(targetId);
      if (!this.#parked.has(targetId)) {
        let tell;
        const there = new Promise((done) => {
          tell = () => {
            if (this.#parked.has(targetId)) done();
          };
          this.#arrived.add(tell);
        });
        await withTimeout(there, 15_000, 'Chrome to attach to the tab that this test opened').finally(() => this.#arrived.delete(tell));
      }
      const { sessionId } = this.#parked.get(targetId);
      this.#parked.delete(targetId);
      return { targetId, sessionId };
    } finally {
      this.#opening = false;
      // Whatever else came up in that moment is not a tab of this test.
      for (const params of this.#parked.values()) this.#stranger(params, null);
      this.#parked.clear();
    }
  }

  /** Every command that waits and every wait for an event fails with `failure`. */
  end(failure) {
    if (this.#ended) return;
    this.#ended = failure;
    for (const waiter of this.#pending.values()) waiter.failed(failure);
    this.#pending.clear();
    this.events.end(failure);
    for (const session of this.#sessions.values()) session.log.end(failure);
  }

  get ended() {
    return this.#ended !== null;
  }

  adopt(tab) {
    this.#sessions.set(tab.sessionId, tab);
  }

  /** Sends one command and resolves with its result. */
  send(method, params = {}, { sessionId, timeout = 30_000 } = {}) {
    if (this.#ended) return Promise.reject(this.#ended);
    const id = this.#next;
    this.#next += 1;
    const answered = new Promise((done, failed) => this.#pending.set(id, { done, failed, method }));
    this.#socket.send(JSON.stringify({ id, method, params, sessionId }));
    return withTimeout(answered, timeout, `Chrome to answer ${method}`)
      .catch((error) => {
        // A browser that has stopped answering costs the time limit of every command that is
        // left. After three in a row the run gives up.
        if (error instanceof TimedOut) {
          this.#silent += 1;
          if (this.#silent >= 3) {
            run.giveUp('Chrome left three commands in a row without an answer');
            this.end(new Failure('Chrome does not answer any more'));
          }
        }
        throw error;
      })
      .finally(() => this.#pending.delete(id));
  }

  close() {
    this.end(new Failure('the DevTools connection to Chrome was closed by the test'));
    try {
      this.#socket.close();
    } catch {
      // It is closed already.
    }
  }
}

const lowerCased = (headers) => Object.fromEntries(Object.entries(headers ?? {}).map(([name, value]) => [name.toLowerCase(), String(value)]));

/**
 * The certificate of a connection as Chrome describes it with an answer that came over TLS:
 * whom it is for, who issued it, and from when to when it is valid. One text, which is
 * compared with that of another answer and never shown. Null for an answer without TLS.
 */
function certificateDescribed(details) {
  if (details === null || typeof details !== 'object') return null;
  return JSON.stringify([details.subjectName ?? null, details.sanList ?? null, details.issuer ?? null, details.validFrom ?? null, details.validTo ?? null]);
}

// The body of a request comes with the event that announces it up to this size: enough for
// {"id": ...} and for the blob of a text. A larger one is asked for once, when it is looked at.
const MOST_BODY_IN_AN_EVENT = 2048;

/**
 * The bytes of a request body as Network.getRequestPostData answers for it. A current Chrome
 * says how it wrote the body down: in base64, or as the text it is. An older one gives text
 * without saying so, made by this rule: a body that is valid UTF-8 is decoded as such, and of
 * any other body every byte becomes the character with that number. The rule is undone here.
 * It cannot be undone for every text (two different bodies can give the same one), but it can
 * for ciphertext, which is never valid UTF-8, and that is what a body is held to be.
 */
function bodyAsBytes({ postData, base64Encoded }) {
  if (base64Encoded === true) return Buffer.from(postData, 'base64');
  if (base64Encoded === false) return Buffer.from(postData, 'utf8');
  let bytewise = true;
  for (let at = 0; at < postData.length && bytewise; at += 1) bytewise = postData.charCodeAt(at) <= 0xff;
  if (bytewise) {
    const bytes = Buffer.from(postData, 'latin1');
    if (!isUtf8(bytes)) return bytes;
  }
  return Buffer.from(postData, 'utf8');
}

/**
 * One target as Chrome reports it over a session of its own: its events, and the requests
 * among them. A tab of this test is a Tab, which adds what the test does with it; anything
 * else that Chrome attached to (a stranger) is no more than this.
 */
class Session {
  #bodies = new Map(); // request id -> the bytes of its body, or null if Chrome could not give them

  constructor(devtools, sessionId) {
    this.devtools = devtools;
    this.sessionId = sessionId;
    this.log = new EventLog();
  }

  send(method, params = {}, timeout = 30_000) {
    return this.devtools.send(method, params, { sessionId: this.sessionId, timeout });
  }

  take(message) {
    this.log.add(message);
  }

  /** The events of one kind, as their parameters. */
  events(method) {
    return this.log.all.filter((event) => event.method === method).map((event) => event.params);
  }

  /**
   * Every request of the target, in the order they were made:
   *   {id, at, url, method, type, initiator, hasBody, body, status, headers, failure, answeredBy}
   * `at` is where the request stands among the events of the session; `initiator` is the kind
   * of thing that asked for it ("parser", "script", "other" for the browser itself); `body` is
   * the bytes of the request body (undefined while a large one has not been collected, null
   * if Chrome cannot give it); `status` and `headers` (names in lower case) are those of the
   * answer; `failure` is {text, blocked} for a request that got none; `answeredBy` names what
   * answered in place of the server, if something did (the browser's memory, a service worker).
   * An answer also has `security` (what Chrome calls its connection: "secure" for TLS that it
   * accepts), `tls` (the version, "TLS 1.3", or null), `remote` (the address it came from) and
   * `presented` (the certificate of its connection, see certificateDescribed()).
   */
  requests() {
    const list = [];
    const latest = new Map();
    this.log.all.forEach(({ method, params }, at) => {
      if (method === 'Network.requestWillBeSent') {
        const sent = params.request;
        this.#bodyFromEvent(params);
        const request = {
          id: params.requestId,
          at,
          url: sent.url,
          method: sent.method,
          type: params.type ?? 'Other',
          initiator: params.initiator?.type ?? null,
          hasBody: sent.hasPostData === true,
          body: this.#bodies.get(params.requestId),
          status: null,
          headers: null,
          failure: null,
          answeredBy: null,
        };
        // A request that follows a redirect comes under the id of the one that was redirected,
        // and brings that one's answer with it.
        const redirected = latest.get(params.requestId);
        if (redirected && params.redirectResponse) {
          redirected.status = params.redirectResponse.status;
          redirected.headers = lowerCased(params.redirectResponse.headers);
        }
        list.push(request);
        latest.set(params.requestId, request);
      } else if (method === 'Network.responseReceived') {
        const request = latest.get(params.requestId);
        if (request) {
          request.status = params.response.status;
          request.headers = lowerCased(params.response.headers);
          request.security = params.response.securityState;
          // Where the answer came from, and over which version of TLS, if over any.
          request.remote = typeof params.response.remoteIPAddress === 'string' ? `${params.response.remoteIPAddress}:${params.response.remotePort}` : null;
          request.tls = typeof params.response.securityDetails?.protocol === 'string' ? params.response.securityDetails.protocol : null;
          request.presented = certificateDescribed(params.response.securityDetails);
          if (params.response.fromServiceWorker === true) request.answeredBy = 'by a service worker';
          else if (params.response.fromPrefetchCache === true) request.answeredBy = 'from what the browser had fetched ahead';
        }
      } else if (method === 'Network.requestServedFromCache') {
        const request = latest.get(params.requestId);
        if (request) request.answeredBy = "from the browser's memory";
      } else if (method === 'Network.loadingFailed') {
        const request = latest.get(params.requestId);
        if (request) request.failure = { text: params.errorText ?? '', blocked: params.blockedReason ?? null };
      }
    });
    return list;
  }

  // A small body comes with the event, as the bytes it is.
  #bodyFromEvent(params) {
    const entries = params.request.postDataEntries;
    if (this.#bodies.has(params.requestId) || !Array.isArray(entries) || entries.length === 0) return;
    if (!entries.every((entry) => typeof entry.bytes === 'string')) return;
    this.#bodies.set(params.requestId, Buffer.concat(entries.map((entry) => Buffer.from(entry.bytes, 'base64'))));
  }

  /**
   * Asks Chrome for every request body that did not come with its event. Chrome keeps the
   * bodies of a page until another page is loaded in the tab, or the tab is closed: this is
   * called before either, and whenever a body is to be looked at.
   */
  async collectBodies() {
    for (const { method, params } of [...this.log.all]) {
      if (method !== 'Network.requestWillBeSent' || params.request.hasPostData !== true) continue;
      this.#bodyFromEvent(params);
      if (this.#bodies.has(params.requestId)) continue;
      try {
        const got = await this.send('Network.getRequestPostData', { requestId: params.requestId }, 60_000);
        this.#bodies.set(params.requestId, bodyAsBytes(got));
      } catch {
        this.#bodies.set(params.requestId, null);
      }
    }
  }
}

/**
 * The kind of world that Chrome's description of an execution context stands for (its
 * "auxData": {isDefault, type, frameId}): 'page' for the world of a page itself, 'isolated' for
 * an isolated world, and null for everything else. That is no description at all, the world
 * of a worklet ("worker"), a type that this test does not know, and a description that
 * contradicts itself. See Tab.scripts().
 */
function worldDescribed(description) {
  if (description === null || typeof description !== 'object') return null;
  if (description.type === 'default' && description.isDefault === true) return 'page';
  if (description.type === 'isolated' && description.isDefault === false) return 'isolated';
  return null;
}

/**
 * One tab of this test, and everything Chrome told of it: its requests and their answers, what
 * was written to the console and to the browser's log, exceptions, issues, and the scripts
 * that ran, each with the world that it ran in.
 */
class Tab extends Session {
  #evaluations = 0;

  constructor(devtools, targetId, sessionId, site, purpose) {
    super(devtools, sessionId);
    this.targetId = targetId;
    this.site = site;
    this.purpose = purpose;
    this.number = tabs.push(this);
    this.allowed = []; // refusals that a check expects the server to answer: {status, path, seen}
    this.explained = []; // the requests that a click of this test has to send: {path, what, from}
    this.alone = []; // the times for which the tab was left alone: {what, from, to, since, until}
    this.beforeClose = []; // what is still to be looked at when the tab is closed
    this.served = new Map(); // the certificate that Chrome was served for each page, see load(): where its request stands -> {der, described}
    this.atOrigin = false; // whether a page of the instance was loaded
    this.given = new Set(); // the addresses that this tab gave its own expressions, see evaluate()
    this.storage = undefined; // [localStorage.length, sessionStorage.length] when it was closed
    this.closed = false;
    this.leftAt = null; // where the events of the tab stood when Chrome was asked to close it
    this.gone = undefined; // whether Chrome told that the tab was gone, once it was closed
  }

  /** Opens a new tab and switches on everything that this test watches, before the tab runs. */
  static async open(devtools, site, purpose) {
    const { targetId, sessionId } = await devtools.newPage();
    const tab = new Tab(devtools, targetId, sessionId, site, purpose);
    devtools.adopt(tab);
    // Runtime before Debugger: should Chrome already know of a script when the two are
    // enabled, it tells of that script at once, and its world has to be described by then
    // (see scripts()). In a tab that has run nothing yet the order of the two changes
    // nothing: Chrome describes a world when it makes it.
    for (const domain of ['Page', 'Runtime', 'Log', 'Audits', 'Debugger']) await tab.send(`${domain}.enable`);
    // A "debugger" statement in a page must not stop it for ever.
    await tab.send('Debugger.setSkipAllPauses', { skip: true });
    await tab.send('Network.enable', { maxPostDataSize: MOST_BODY_IN_AN_EVENT });
    await tab.send('Page.setLifecycleEventsEnabled', { enabled: true });
    // Whatever the page starts below itself (a worker, a frame in a process of its own) is
    // attached to before it runs, like every target at the top.
    await tab.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    // Every tab is one that its user looks at: without this, a tab behind another one is
    // hidden, and Chrome slows its timers down.
    await tab.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    await tab.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 1000, deviceScaleFactor: 1, mobile: false });
    await tab.send('Page.setInterceptFileChooserDialog', { enabled: true });
    await tab.send('Runtime.runIfWaitingForDebugger');
    return tab;
  }

  take(message) {
    this.log.add(message);
    // A dialog would hold the page until someone answers it. No page has one: it is closed,
    // and check m reports it.
    if (message.method === 'Page.javascriptDialogOpening') this.send('Page.handleJavaScriptDialog', { accept: false }).catch(() => {});
    if (message.method === 'Inspector.targetCrashed') this.log.end(new Failure(`the tab for ${this.purpose} crashed`));
    if (message.method === 'Target.attachedToTarget') this.devtools.attached(message.params, this);
  }

  /**
   * Every script of the tab that Chrome told of, in the order in which it told of them:
   *   {url, isModule, world}
   * `world` is 'page' for a script that ran in the world of a page, 'isolated' for one that
   * ran in an isolated world, and null where Chrome does not say clearly that it was the one
   * or the other.
   *
   * Every frame has one world that is the page's own. Whatever a page can make run, runs there
   * (the scripts of its markup and what they import, text that is evaluated, an address that
   * starts with "javascript:"), or in a worklet or a worker. Beside that world Chrome keeps
   * isolated worlds for a frame: they see the same document, and share no object of JavaScript
   * with the page. No page can make such a world or put a script into one. The browser itself
   * can, an extension can, and so can whoever drives the browser over DevTools; this test
   * does not, and it starts Chrome without extensions. So a script in an isolated world is
   * the browser's own and says nothing about the pages. Chrome has one for its reading mode,
   * a script without an address: versions 158 and 159 run it in the pages that they show,
   * and version 157 does where the feature ReadAnythingOmniboxChip is switched on. This test
   * does not switch that feature off: the next version may bring the next such script, and
   * the check has to hold in a browser that runs them.
   *
   * Chrome says twice in which world a script ran. A script comes with the number of its
   * execution context, and Chrome describes every context of the tab when it makes it
   * (Runtime.executionContextCreated; those that are there already, when the Runtime domain
   * is enabled). And the script comes with that description itself
   * ("executionContextAuxData"). A script is taken to be in a world only if both accounts say
   * so: its context was described in this tab before the script came and has not been taken
   * back since, and the script's own event says the same of it. Where they do not (a context
   * that was never described here, or only after the script, or that is gone; a description
   * that this test cannot read; two accounts that differ), `world` is null, and check m holds
   * the script like one of the page. A script is left out of that only if it is known to be in
   * an isolated world.
   *
   * Chrome does not tell of every script that runs. Version 157 was seen to tell of none that
   * is parsed in a context which it has taken back: text that a page evaluates with the eval
   * or the Function of a frame that it has removed, or with the eval of a frame that has gone
   * on to another page. And it told of none that was parsed as a page was left (text that a
   * listener for "pagehide" evaluates), whether the tab was closed or went on to another
   * page. Such a script is not in this list, and check m cannot hold it.
   *
   * The events are read in their order, because a number does not stand for one context for
   * good. A tab that goes on to a page of another site gets another process, which numbers
   * its contexts from 1 again: the number that the world of the first page had can be that
   * of an isolated world of the second. In between Chrome takes all contexts back
   * (Runtime.executionContextsCleared).
   */
  scripts() {
    const list = [];
    const described = new Map(); // the contexts of the tab at this point of its events: number -> what Chrome said of it
    for (const { method, params } of this.log.all) {
      if (method === 'Runtime.executionContextCreated') {
        if (Number.isInteger(params.context?.id)) described.set(params.context.id, params.context.auxData);
      } else if (method === 'Runtime.executionContextsCleared') {
        described.clear();
      } else if (method === 'Runtime.executionContextDestroyed') {
        // Chrome names the context that is gone by its number. Where it does not, none
        // counts as described any more.
        if (Number.isInteger(params.executionContextId)) described.delete(params.executionContextId);
        else described.clear();
      } else if (method === 'Debugger.scriptParsed') {
        const byItsContext = worldDescribed(described.get(params.executionContextId));
        const byItself = worldDescribed(params.executionContextAuxData);
        list.push({ url: params.url, isModule: params.isModule, world: byItsContext === byItself ? byItself : null });
      }
    }
    return list;
  }

  /**
   * Reads something off the page: `expression` runs in the page and its value comes back. The
   * expressions of this test read the document and nothing else; none calls into a module.
   */
  async evaluate(expression, { awaitPromise = false, timeout = 15_000, what = 'a look at the page' } = {}) {
    this.#evaluations += 1;
    const address = `${OWN_SCRIPTS}${this.number}/${this.#evaluations}`;
    this.given.add(address);
    const tagged = `${expression}\n//# sourceURL=${address}`;
    const answer = await this.send('Runtime.evaluate', { expression: tagged, awaitPromise, returnByValue: true }, timeout + 5000);
    if (answer.exceptionDetails) {
      const kind = answer.exceptionDetails.exception?.className;
      fail(`${what} failed in the page (${typeof kind === 'string' && /^[A-Za-z]{1,40}$/.test(kind) ? kind : 'an exception'})`);
    }
    return answer.result.value;
  }

  /**
   * Resolves when `condition` (an expression, which may use shown()) holds in the page. The
   * page is not asked again and again: a MutationObserver tells when something changed.
   */
  async until(condition, what, timeout = 20_000) {
    const held = await this.evaluate(
      `new Promise((resolve) => {
        ${SHOWN}
        const holds = () => { try { return Boolean(${condition}); } catch { return false; } };
        if (holds()) { resolve(true); return; }
        let timer = null;
        const observer = new MutationObserver(() => { if (holds()) done(true); });
        const done = (value) => { observer.disconnect(); clearTimeout(timer); resolve(value); };
        timer = setTimeout(() => done(holds()), ${timeout});
        observer.observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
      })`,
      { awaitPromise: true, timeout: timeout + 5000, what: `the wait for ${what}` },
    );
    check(held === true, `timed out after ${timeout} ms waiting for ${what}`);
  }

  /**
   * Opens `url` the way an address is opened in the address bar, and waits until the page has
   * loaded. With `idle`, also until Chrome reports that the page has been done with the
   * network for half a second: whatever a page asks for by itself, it has asked by then.
   *
   * An address that differs from the one of the page in the tab only in its fragment loads
   * nothing: the browser stays in the document that it has. The reveal page answers a new
   * fragment by loading itself again, and for such an address that load is the one that is
   * waited for. A page that stays as it is fails here, when the time is up.
   *
   * Where the instance serves TLS itself, the certificate that Chrome was served for the page
   * is noted in `served`, while the tab shows the page: the bytes of it (`der`), and what
   * Chrome says of it with the answer (`described`, see certificateDescribed()). The checks n,
   * k and m hold what was noted (see notAsGiven()); nothing is held here.
   */
  async load(url, { what, idle = false, timeout = 30_000 }) {
    // Chrome forgets the bodies of the requests of the page that is replaced.
    await this.collectBodies();
    const from = this.log.mark();
    try {
      const answer = await this.send('Page.navigate', { url });
      if (answer.errorText) fail(`${what} could not be loaded (${netError(answer.errorText)})`);
      // Chrome names the loader of the document that it loads, and none where it stays in the
      // document that it has. The load that the page then starts itself is the first one that
      // begins from here on. (Events of the load before it can still come in, and none of
      // them is the beginning of a load.)
      const begun = (event) => event.method === 'Page.lifecycleEvent' && event.params.name === 'init';
      const loaderId = answer.loaderId ?? (await this.log.next(begun, { from, timeout, what: `${what} to load itself again for the new fragment of its address` })).params.loaderId;
      const reached = (name) => (event) => event.method === 'Page.lifecycleEvent' && event.params.name === name && event.params.loaderId === loaderId;
      await this.log.next(reached('load'), { from, timeout, what: `${what} to load` });
      if (idle) await this.log.next(reached('networkIdle'), { from, timeout, what: `${what} to be done with the network` });
      waitedFor(this.site, true);
    } catch (error) {
      if (error instanceof TimedOut) waitedFor(this.site, false);
      throw error;
    }
    this.atOrigin = true;
    const page = this.requests().findLast((request) => request.type === 'Document');
    if (page && this.site.servesTls === true) this.served.set(page.at, { der: await certificateOfPage(this), described: page.presented ?? null });
    check(page?.status === 200, `${what} was answered ${page?.status ?? 'not at all'}, not 200`);
  }

  /** What load() noted of the certificate for the page that the tab loaded last; undefined if it noted nothing. */
  get lastServed() {
    return [...this.served.values()].at(-1);
  }

  /** Where a click on the element with this id lands: the middle of it, scrolled into view. Fails if it cannot be clicked. */
  async locate(id, what = `the element "${id}"`) {
    const spot = await this.evaluate(
      `(() => {
        const element = document.getElementById(${JSON.stringify(id)});
        if (element === null) return { problem: 'is not on the page' };
        if (element.closest('[hidden]')) return { problem: 'is hidden' };
        if (element.matches(':disabled')) return { problem: 'is disabled' };
        element.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
        const box = element.getBoundingClientRect();
        if (box.width === 0 || box.height === 0) return { problem: 'takes no room on the page' };
        const x = box.x + box.width / 2;
        const y = box.y + box.height / 2;
        const hit = document.elementFromPoint(x, y);
        if (hit !== element && !element.contains(hit)) return { problem: 'lies under something else' };
        return { x, y };
      })()`,
      { what: `the look for ${what}` },
    );
    check(spot.problem === undefined, `${what} cannot be clicked: it ${spot.problem}`);
    return { x: spot.x, y: spot.y };
  }

  /**
   * Moves the pointer over the element with this id, from beside it, without pressing
   * anything, and returns where it stands. When this returns, the page has seen the pointer
   * and Chrome has told of everything that the page did about it.
   */
  async pointAt(id, what) {
    const at = await this.locate(id, what);
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: Math.max(0, at.x - 200), y: Math.max(0, at.y - 60) });
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', ...at });
    // One trip to the page and back: what the page sent because of the pointer is in the log by now.
    await this.evaluate('0');
    return at;
  }

  /** Presses and releases the left button where the pointer stands. */
  async pressAt(at) {
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', ...at, button: 'left', buttons: 1, clickCount: 1 });
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', ...at, button: 'left', buttons: 0, clickCount: 1 });
  }

  /** A real click with the mouse, in the middle of the element with this id. */
  async click(id, what = `the element "${id}"`) {
    const at = await this.locate(id, what);
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', ...at });
    await this.pressAt(at);
  }

  /** Types `text` into what has the keyboard, the way an input method or a paste enters text. */
  insert(text) {
    return this.send('Input.insertText', { text });
  }

  /** Presses and releases the key for one letter or digit. */
  async press(character) {
    const upper = character.toUpperCase();
    const key = {
      key: character,
      code: /[0-9]/.test(character) ? `Digit${character}` : `Key${upper}`,
      windowsVirtualKeyCode: upper.charCodeAt(0),
      nativeVirtualKeyCode: upper.charCodeAt(0),
    };
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', ...key, text: character, unmodifiedText: character });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key });
  }

  /** Presses and releases the Tab key: the keyboard moves on to the next thing that takes it. */
  async pressTab() {
    const key = { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 };
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', ...key });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key });
  }

  /** "Select all" in the field that has the keyboard, whatever the shortcut is on this system. */
  async selectAll() {
    const key = { key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65, nativeVirtualKeyCode: 65 };
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', ...key, commands: ['selectAll'] });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key });
  }

  /** The requests to the path `path` with the method POST. */
  posts(path) {
    return this.requests().filter((request) => request.method === 'POST' && pathOf(request.url) === path);
  }

  /** A check expects the server to refuse one POST to `path` with `status`. */
  allow(status, path) {
    this.allowed.push({ status, path, seen: false });
  }

  /**
   * The click that follows has to send one POST to `path`, and it is the only reason for one:
   * check b holds every request of the tab that is not a GET against these, in their order.
   * `what` names the click.
   */
  explain(path, what) {
    const reason = { path, what, from: this.log.mark() };
    this.explained.push(reason);
    return reason;
  }

  /**
   * From here on the tab is left alone: nobody clicks or types in it, and its page has no
   * reason to ask the network for anything, not the API and not a file either. That lasts
   * until over() is called with what this returns, or until the tab is closed. `what` says
   * what the page was showing, for messages: "the text secret stood on the reveal page".
   * Check b holds every such time against the requests of the tab.
   */
  untouched(what) {
    const time = { what, from: this.log.mark(), to: null, since: performance.now(), until: null };
    this.alone.push(time);
    return time;
  }

  /** The tab is touched again: the time for which it was left alone is over. */
  over(time) {
    if (time.to !== null) return;
    time.to = this.log.mark();
    time.until = performance.now();
  }

  /**
   * What the tab asked the network for while it was left alone: nothing, if the page is as it
   * has to be. Chrome's own request for the icon of the page is not the page's doing.
   */
  sentWhile(time) {
    const to = time.to ?? Infinity;
    return this.requests().filter((request) => request.at >= time.from && request.at < to && !isChromesIconRequest(request));
  }

  /** What DevTools told of that the tab asked the network for once it was asked to close: nothing, if the page is as it has to be. */
  sentAsItWasLeft() {
    if (this.leftAt === null) return [];
    return this.requests().filter((request) => request.at >= this.leftAt && !isChromesIconRequest(request));
  }

  /**
   * Closes the tab, and waits until Chrome tells that it is gone. What its page had stored
   * by then is kept for check m.
   *
   * A page is told when it is left ("pagehide"), and what it sends at that moment (a beacon,
   * a request that is marked to outlive its page) is not among the requests of the tab:
   * DevTools does not tell of it, whether the tab is closed or goes somewhere else first. Two
   * other accounts have it. The instance writes a line for every request to its API and for
   * every request that it refuses, but none for a page or a file that it served: check b
   * holds the log of an instance of this test against what was seen. And Chrome writes down
   * every request that it makes, whatever it is for (--log-net-log): the last check of the
   * run reads that file, also where the instance is not this test's own. By the time Chrome
   * tells that the tab is gone, its page has been told that it is left. Should a Chrome tell
   * of such a request after all, it is one that the tab made after it was asked to close,
   * and check b has a finding for each of those (see sentAsItWasLeft()).
   */
  async close() {
    if (this.closed) return;
    this.closed = true;
    for (const look of this.beforeClose) await look().catch(() => {});
    await this.collectBodies().catch(() => {});
    if (this.atOrigin) {
      this.storage = await this.evaluate('[localStorage.length, sessionStorage.length]', { what: 'the look at what the page has stored' }).catch(() => null);
    }
    // The looks above were trips to the page and back: what the page had sent is in by now.
    for (const time of this.alone) this.over(time);
    this.leftAt = this.log.mark();
    const from = this.devtools.events.mark();
    const asked = await this.devtools.send('Target.closeTarget', { targetId: this.targetId }).then(() => true, () => false);
    this.gone =
      asked &&
      (await this.devtools.events
        .next((event) => event.method === 'Target.targetDestroyed' && event.params.targetId === this.targetId, { from, timeout: 10_000, what: 'a closed tab to be gone' })
        .then(() => true, () => false));
  }
}

/**
 * Whether a request is Chrome's own for the icon of a site: it asks for one of the icons that
 * the pages name, once for each origin, a moment after the first page from there has loaded,
 * and the page has no part in when. What a script or the markup of a page asks for is of
 * another kind and has another initiator, and a request to another path, or with a query, is
 * no such request either: nothing that a page chose can ride on this one.
 */
const ICONS = new Set(['/favicon.ico', '/assets/favicon-32x32.png', '/assets/apple-touch-icon.png']);
function isChromesIconRequest(request) {
  if (request.method !== 'GET' || request.type !== 'Other' || request.initiator !== 'other') return false;
  try {
    const url = new URL(request.url);
    return ICONS.has(url.pathname) && url.search === '';
  } catch {
    return false;
  }
}

/** The path of a request address, or null for an address that has none to speak of. */
function pathOf(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.pathname : null;
  } catch {
    return null;
  }
}

/**
 * The certificate that Chrome was served for the page that `tab` shows: the first one of the
 * chain that Chrome keeps for that page, as the bytes that came (DER). Null if Chrome keeps
 * none for it, or does not give it.
 */
async function certificateOfPage(tab) {
  try {
    const { tableNames } = await tab.send('Network.getCertificate', { origin: tab.site.origin });
    return Array.isArray(tableNames) && typeof tableNames[0] === 'string' ? Buffer.from(tableNames[0], 'base64') : null;
  } catch (error) {
    if (!(error instanceof Failure)) throw error;
    return null; // Chrome refused, or did not answer: said by whoever holds the certificate.
  }
}

/** Whether what Tab.load() noted for a page (`noted`) is the first certificate of E2E_TLS_CERT, byte for byte. */
const isAsGiven = (noted) => noted !== undefined && noted.der !== null && noted.der.equals(givenTls().served);

/**
 * What is wrong with the certificate that Chrome was served for a page, as Tab.load() noted
 * it (`noted`), or null if it is the first certificate of E2E_TLS_CERT, byte for byte: the
 * one that the instance was given, and that tests/support.mjs has held to be for localhost,
 * in its time and signed by the CA of NODE_EXTRA_CA_CERTS.
 *
 * Chrome's own word that a connection is secure does not say this. Chrome was told to accept
 * the public key of that certificate, and it accepts that key in any certificate, whatever
 * name and dates stand in it: name and dates are judged by Node, on Node's connections. So
 * for the connections of Chrome the certificate itself is held, to the one that was judged.
 * `where` names the page for the finding.
 */
function notAsGiven(noted, where) {
  if (isAsGiven(noted)) return null;
  const given = givenTls().served;
  if (noted === undefined) return `Chrome was not asked which certificate it was served for ${where}`;
  if (noted.der === null) return `Chrome does not give the certificate that it was served for ${where} (Network.getCertificate)`;
  // What came instead, as far as two questions tell, each with a yes or a no: nothing of its text is shown.
  let came = 'what came is nothing that Node reads as a certificate';
  try {
    const certificate = new X509Certificate(noted.der);
    const now = Date.now();
    const named = certificate.checkHost('localhost') !== undefined;
    const inItsTime = Date.parse(certificate.validFrom) <= now && now < Date.parse(certificate.validTo);
    came = `what came is ${named ? 'for the name localhost' : 'not for the name localhost'} and ${inItsTime ? 'valid at this time' : 'not valid at this time'}`;
  } catch {
    // Said above.
  }
  return `Chrome was served another certificate for ${where} than the first one of E2E_TLS_CERT, which the instance was given: ${came} (${noted.der.length} bytes, and the one of the file has ${given.length})`;
}

/**
 * Ends every process whose command line names something inside `directory`: the directory of
 * one run, which no other process on the system names. Chrome's helpers name their profile,
 * and its crash handler names the place for its reports. The handler is not in Chrome's
 * process group and outlives Chrome by a moment, in which it would make its directory again
 * after it was removed.
 */
function endProcessesNaming(directory) {
  let listing = '';
  try {
    listing = execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8', maxBuffer: 64 * MIB, timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'] });
  } catch {
    return; // No ps here, or not this kind of ps: the process group is all that can be ended.
  }
  for (const line of listing.split('\n')) {
    const pid = Number.parseInt(line, 10);
    if (!line.includes(`${directory}/`) || !Number.isSafeInteger(pid) || pid <= 1 || pid === process.pid) continue;
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // It has ended by itself.
    }
  }
}

/**
 * Starts headless Chrome with a new profile and connects to it. Chrome picks the port of its
 * DevTools connection itself and writes where it listens into its profile.
 *
 * @param {string} program
 * @param {string | null} pin for an https origin: the public key that Node verified, as the
 *   base64 of the SHA-256 of its SubjectPublicKeyInfo
 * @param {string[]} hosts the hosts that Chrome may look up: those of the instances. Every
 *   other name is made unresolvable
 * @param {[string, string][]} [found] names that Chrome is told to find at an address, each
 *   with that address: such a name is not looked up at all
 */
async function startChrome(program, pin, hosts, found = []) {
  // A short name: Chrome keeps a socket in its profile, and the path of a socket is limited.
  const root = tempDir('st-browser-');
  const directories = {
    profile: join(root, 'profile'),
    downloads: join(root, 'downloads'),
    files: join(root, 'files'),
    home: join(root, 'home'),
    crashes: join(root, 'crashes'),
  };
  for (const directory of Object.values(directories)) mkdirSync(directory);
  const netLog = join(root, 'net-log.json');

  const flags = [
    '--headless=new',
    // Chrome's own account of the network: every request that it makes, for whatever reason,
    // with its address and its head, and without the bytes that went either way. The file
    // lies in the directory of this run and is removed with it: the links that this test
    // opens stand in it whole.
    `--log-net-log=${netLog}`,
    '--remote-debugging-port=0',
    `--user-data-dir=${directories.profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-sync',
    '--disable-default-apps',
    '--disable-breakpad',
    // On macOS, Chrome otherwise wakes the system's updater twenty seconds after it starts:
    // processes that are not this test's, and that outlive it.
    '--disable-updater-scheduler',
    '--mute-audio',
    // Straight to the instance, as Node goes, whatever proxy this system is set up with.
    '--no-proxy-server',
    // Not the keychain or the wallet of whoever runs the test.
    '--use-mock-keychain',
    '--password-store=basic',
    '--window-size=1280,1000',
    // The browser itself talks to the instance and to nobody else. The switches above do not
    // keep a current Chrome off the network: it asks its maker's servers about the forms of
    // the pages it shows, and fetches models and hints. So the services that do that are
    // switched off, and whatever still tries finds no address: every name but the instance's
    // resolves to nothing.
    '--disable-features=OptimizationGuideModelDownloading,OptimizationHintsFetching,OptimizationHints,AutofillServerCommunication',
    // The first rule that fits a name counts, and a name that is excluded is under no rule.
    `--host-resolver-rules=${[...found.map(([name, address]) => `MAP ${name} ${address}`), 'MAP * ~NOTFOUND', ...hosts.map((host) => `EXCLUDE ${host}`)].join(' , ')}`,
  ];
  const notes = [];
  // Chrome accepts the certificate with this one public key and no other that it would not
  // accept by itself. The switch counts only together with a profile of its own, as here.
  if (pin !== null) flags.push(`--ignore-certificate-errors-spki-list=${pin}`);
  if (process.platform === 'linux') {
    // In a container /dev/shm is often too small for a browser.
    flags.push('--disable-dev-shm-usage');
    if (process.getuid?.() === 0) {
      // Chrome does not start as root with its sandbox. The pages it loads are those of the instance under test.
      flags.push('--no-sandbox');
      notes.push('the test runs as root, so Chrome runs without its sandbox');
    }
  }
  // Nothing of the developer's environment but what a program needs to run at all. The home
  // directory is an empty one, so Chrome reads no settings and no certificates of the
  // developer's, and it is told to keep what it would write on a crash inside this run's
  // directory instead of with the developer's own Chrome.
  const environment = { HOME: directories.home, BREAKPAD_DUMP_LOCATION: directories.crashes };
  for (const name of ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR', 'USER', 'LOGNAME']) {
    if (process.env[name] !== undefined) environment[name] = process.env[name];
  }

  // Chrome says where its DevTools connection listens in a file in its profile. The file is
  // waited for by watching the directory. Chrome's standard error goes to a file too, and
  // not to a pipe: processes that Chrome starts inherit it and can outlive Chrome (on macOS
  // it wakes the system's updater now and then), and a pipe would tie them to this test.
  const said = join(directories.profile, 'DevToolsActivePort');
  const address = () => {
    try {
      const [port, path] = readFileSync(said, 'utf8').split('\n');
      return /^[0-9]{1,5}$/.test(port) && /^\/devtools\/browser\/[0-9a-f-]{1,80}$/.test(path ?? '') ? `ws://127.0.0.1:${port}${path}` : null;
    } catch {
      return null; // Not written yet.
    }
  };
  const errors = join(root, 'chrome-stderr');
  const written = () => {
    // Read only when Chrome did not come up: before any page was loaded, it holds nothing of a run.
    try {
      const lines = readFileSync(errors, 'utf8').split('\n').map((line) => line.trim()).filter((line) => /^[\x20-\x7e]+$/.test(line));
      const last = lines.slice(-3).map((line) => line.slice(0, 200)).join(' | ');
      return last === '' ? '' : `: ${last}`;
    } catch {
      return '';
    }
  };
  let child = null;
  let ended = null;
  let gone = null;
  let watcher = null;
  let up = false;
  const output = openSync(errors, 'w');
  const listening = new Promise((done, failed) => {
    const look = () => {
      const found = address();
      if (found !== null) done(found);
    };
    // The directory is watched before Chrome is started, so that no change to it is missed.
    watcher = watch(directories.profile, look);
    watcher.on('error', (error) => failed(new Failure(`the profile of Chrome could not be watched (${safeCode(error)})`)));
    // In a process group of its own, so that its helpers can be ended with it.
    child = trackProcess(spawn(program, [...flags, 'about:blank'], { env: environment, stdio: ['ignore', 'ignore', output], detached: true }), { group: true });
    gone = new Promise((left) => {
      child.once('exit', (code, signal) => {
        ended = { code, signal };
        left();
        if (!up) failed(new Failure(`Chrome ended before it listened (exit code ${code}, signal ${signal})${written()}. CHROME_BIN names the browser to test with`));
      });
    });
    child.on('error', (error) => failed(new Failure(`Chrome could not be started (${safeCode(error)}). CHROME_BIN names the browser to test with`)));
  });
  closeSync(output); // Chrome has its own.
  // The end of everything that Chrome started, however the test ends, and however early.
  const endAll = () => {
    try {
      if (child?.pid !== undefined) process.kill(-child.pid, 'SIGKILL');
    } catch {
      // The group is gone.
    }
    endProcessesNaming(root);
    // Chrome keeps its lock in a directory of its own, outside the profile, in whatever
    // temporary directory it chose, and has a link to it in the profile. It removes the
    // directory when it ends in an orderly way. When it was killed the directory stays, and
    // is removed here: while the profile, and with it the link, is still there. Only a
    // directory with the name that Chrome gives its lock is removed.
    try {
      const lock = dirname(readlinkSync(join(directories.profile, 'SingletonSocket')));
      if (isAbsolute(lock) && /^\.?(?:com\.google|org\.chromium)\.[a-z.]+\.[A-Za-z0-9]{6}$/i.test(basename(lock))) {
        rmSync(lock, { recursive: true, force: true });
      }
    } catch {
      // No such link: Chrome has removed its lock itself, or never made one.
    }
  };
  atExit(endAll);
  let listeningAt;
  try {
    listeningAt = await withTimeout(listening, 60_000, 'Chrome to say where its DevTools connection listens');
    up = true;
  } catch (error) {
    child?.kill('SIGKILL');
    // What Chrome wrote may say why it does not come up.
    throw error instanceof Failure && error.message.startsWith('timed out') ? new Failure(`${error.message}${written()}`) : error;
  } finally {
    watcher?.close();
  }

  const devtools = await Devtools.connect(listeningAt);
  let ending = false;
  child.once('exit', (code, signal) => {
    // Without Chrome nothing that is left can pass, and nothing is waited for any more.
    if (!ending) run.giveUp(`Chrome ended in the middle of the run (exit code ${code}, signal ${signal})`);
    devtools.end(new Failure(`Chrome ended in the middle of the run (exit code ${code}, signal ${signal})`));
  });
  const { product } = await devtools.send('Browser.getVersion');
  await devtools.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: directories.downloads, eventsEnabled: true });
  await devtools.watchTargets();
  return {
    devtools,
    directories,
    notes,
    product: typeof product === 'string' && /^[A-Za-z]+\/[0-9.]+$/.test(product) ? product : 'a browser that does not say what it is',
    /**
     * Ends Chrome in an orderly way: it then removes its own lock and finishes its log of the
     * network. Returns {orderly, netLog}: whether Chrome ended by itself when it was asked
     * to, and its log of the network as readNetLog() gives it.
     */
    async end() {
      ending = true;
      const ran = ended === null;
      if (ran) {
        await devtools.send('Browser.close', {}, { timeout: 5000 }).catch(() => {});
        await withTimeout(gone, 10_000, 'Chrome to end').catch(() => {});
      }
      devtools.close();
      const orderly = ran && ended !== null && ended.signal === null;
      // Chrome leaves the writing of that log to a helper, which may be a moment behind it.
      let read = readNetLog(netLog);
      const patience = performance.now() + 3000;
      while (orderly && read?.whole !== true && performance.now() < patience) {
        await untilClock(performance.now() + 100);
        read = readNetLog(netLog);
      }
      // Its helpers and its crash handler have to be gone before the directories are removed.
      // (If Chrome itself has not ended by now, cleanUp() ends it.)
      if (ended !== null) endAll();
      return { orderly, netLog: read };
    },
  };
}

/**
 * Chrome's log of the network (--log-net-log) as far as it can be read: {log, whole}. `whole`
 * is false for a file that Chrome did not finish: of such a file everything up to its last
 * whole entry is read. Null for a file that is not there or is not what Chrome writes.
 */
function readNetLog(path) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return null;
  }
  const usable = (log) =>
    log !== null && typeof log === 'object' && Array.isArray(log.events) && log.constants !== null && typeof log.constants === 'object' &&
    log.constants.logEventTypes !== null && typeof log.constants.logEventTypes === 'object';
  try {
    const log = JSON.parse(text);
    return usable(log) ? { log, whole: true } : null;
  } catch {
    // Not finished. Every entry stands on a line of its own, and all but the last end with a comma.
    const end = text.lastIndexOf('},\n');
    if (end < 0) return null;
    try {
      const log = JSON.parse(`${text.slice(0, end + 1)}]}`);
      return usable(log) ? { log, whole: false } : null;
    } catch {
      return null;
    }
  }
}

// ---------------------------------------------------------------------------------------------
// The instance, asked directly
// ---------------------------------------------------------------------------------------------

// The codes with which Node refuses a certificate.
const CERTIFICATE_ERRORS = new Set([
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'HOSTNAME_MISMATCH',
]);

/**
 * Connects to an https origin once, with Node's own checks of the certificate (the chain to a
 * CA that Node trusts, the name, the dates), and returns what names the public key of the
 * certificate that the server presented: the base64 of the SHA-256 of its SubjectPublicKeyInfo.
 *
 * @param {string} origin
 * @param {{where?: string, server?: string, connectTo?: string | null}} [of] how the origin
 *   and its server are named in a message; `connectTo`: the address to connect to where the
 *   name of the origin is not to be looked up (an instance of this test listens on 127.0.0.1
 *   and is known by the name in its certificate, which may be looked up as ::1 first)
 */
function verifiedPublicKey(origin, { where = 'E2E_ORIGIN', server = 'the server at E2E_ORIGIN', connectTo = null } = {}) {
  const url = new URL(origin);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  // The certificate is checked whatever the environment says: with NODE_TLS_REJECT_UNAUTHORIZED=0
  // Node would connect to anybody, and Chrome would then be told to accept that anybody's key.
  // (givenOrigin() has refused that setting before anything was sent; this is the second lock.)
  const socket = tls.connect({
    host: connectTo ?? host,
    port: Number(url.port) || 443,
    servername: net.isIP(host) ? undefined : host,
    ALPNProtocols: ['http/1.1'],
    rejectUnauthorized: true,
  });
  const verified = new Promise((done, failed) => {
    // "secureConnect" comes only for a certificate that Node accepts: nothing here asks Node
    // to go on without one.
    socket.once('secureConnect', () => {
      try {
        check(
          socket.authorized === true,
          `Node made a TLS connection to ${where} without accepting its certificate. Something has switched the checking of certificates off ` +
            '(NODE_TLS_REJECT_UNAUTHORIZED=0 does): this test does not run that way. A private CA is named with NODE_EXTRA_CA_CERTS',
        );
        const certificate = socket.getPeerX509Certificate();
        check(certificate !== undefined, `${server} presented no certificate`);
        const publicKey = certificate.publicKey.export({ type: 'spki', format: 'der' });
        done(createHash('sha256').update(publicKey).digest('base64'));
      } catch (error) {
        failed(error);
      }
    });
    socket.once('error', (error) => {
      const code = safeCode(error);
      if (CERTIFICATE_ERRORS.has(code)) {
        failed(new Failure(`Node does not accept the certificate of ${where} (${code}). A certificate from a private CA is accepted when NODE_EXTRA_CA_CERTS names that CA, and in no other way`));
      } else {
        failed(new Failure(`no TLS connection could be made to ${where} (${code})`));
      }
    });
  });
  return withTimeout(verified, 15_000, `a TLS connection to ${where}`).finally(() => socket.destroy());
}

/**
 * GET /api/v1/config, asked by Node: the public settings of the instance. `asked` is where the
 * request is noted: check b holds the log of an instance against everything it was asked.
 */
async function settingsOf(origin, name, asked) {
  let response;
  try {
    response = await fetch(`${origin}${CONFIG}`, { cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15_000) });
  } catch (error) {
    return fail(`${name} did not answer GET ${CONFIG} (${safeCode(error?.cause ?? error)})`);
  }
  asked.push({ method: 'GET', path: CONFIG, status: response.status });
  check(response.status === 200, `${name} answered GET ${CONFIG} with ${response.status}`);
  const config = await response.json().catch(() => null);
  const whole = (value) => Number.isSafeInteger(value) && value >= 1;
  check(
    config !== null && typeof config === 'object' && whole(config.max_bytes) && whole(config.ttl?.min) && whole(config.ttl?.default) && whole(config.ttl?.max),
    `the config of ${name} has no usable size or lifetimes`,
  );
  check(whole(config.reads?.max) && typeof config.reads.unlimited === 'boolean', `the config of ${name} has no usable bounds for views`);
  check(typeof config.create_allowed === 'boolean' && typeof config.logs_client_ip === 'boolean', `the config of ${name} lacks create_allowed or logs_client_ip`);
  check(
    typeof config.version === 'string' && /^[0-9A-Za-z.+_-]{1,40}$/.test(config.version) && typeof config.assets === 'string' && /^[0-9a-f]{64}$/.test(config.assets),
    `the config of ${name} has no version or no fingerprint of the pages`,
  );
  return config;
}

/** An instance as the checks know it: where it is, what it says of itself, and what belongs to it. */
async function siteAt(fields, name) {
  const asked = [];
  // `servesTls`: an instance of this test that was given a certificate, and serves TLS itself.
  const site = { ...fields, servesTls: fields.instance?.tls === true, config: await settingsOf(fields.origin, name, asked), silent: 0 };
  for (const request of asked) direct.push({ site, ...request });
  return site;
}

/** What --version prints: the version, and the fingerprint of the pages in the binary. */
async function versionOf(binary) {
  const ran = await runBinary(binary, ['--version'], { what: 'the binary with --version' });
  check(ran.code === 0 && ran.stderr === '', `--version ended with exit code ${ran.code} and wrote ${ran.stderr.length} bytes to standard error`);
  const printed = /^secrets-transfer ([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*)\nassets sha256:([0-9a-f]{64})\n$/.exec(ran.stdout);
  check(printed, '--version does not print "secrets-transfer <version>", then "assets sha256:<64 hex>", and nothing else');
  return { version: printed[1], assets: printed[2] };
}

/**
 * Seals `frame` here and stores it by a request of this test, with one view. That is how an
 * item gets onto the instance that the pages did not make: sealed by another implementation
 * of the format, with a frame that the pages' sending side would not write, or with a
 * lifetime that the form of this instance does not offer. Returns its link.
 */
async function storeDirectly(site, place, frame, lifetime) {
  const { blob, key } = sealFrame(frame);
  let response;
  try {
    response = await fetch(`${site.origin}${CREATE}?ttl=${lifetime}&reads=1`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: blob,
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  } catch (error) {
    waitedFor(site, false);
    return fail(`the instance did not answer the upload of ${place} (${safeCode(error?.cause ?? error)})`);
  }
  waitedFor(site, true);
  const storedAt = performance.now();
  direct.push({ site, method: 'POST', path: CREATE, status: response.status });
  check(response.status === 201, `the upload of ${place} was answered ${response.status}, not 201`);
  stored.push({ site, bytes: blob.length });
  const body = await response.json().catch(() => null);
  check(typeof body?.id === 'string' && /^[0-9a-f]{32}$/.test(body.id) && body.expires_in === lifetime, `the 201 for ${place} has no id, or not ${lifetime} seconds`);
  spent.uploadBytes += site.main ? Math.max(blob.length, SMALLEST_UPLOAD_CHARGE) : 0;
  const link = `${site.origin}/s#1.${body.id}.${key}.${checkValue(body.id, key)}`;
  return { ...studyLink(link, site, `the link of ${place}`), storedAt };
}

/** The frame of a text. */
const textFrame = (text) => frameOf(0, '', Buffer.from(text, 'utf8'));

// ---------------------------------------------------------------------------------------------
// The create page
// ---------------------------------------------------------------------------------------------

/**
 * Opens the create page in `tab` and waits until its form can be used. With `idle`, also
 * until the page has been done with the network for half a second: that is asked for the
 * first page that Chrome loads from an origin, after which it fetches the icon of the site,
 * and for a page that is then left alone.
 */
async function openCreatePage(tab, site, { idle = false } = {}) {
  await tab.load(`${site.origin}/`, { what: 'the create page', idle });
  await tab.until(`!document.getElementById('compose').disabled || shown('unsupported') || shown('restricted') || ${isError}`, 'the form of the create page');
  const page = await tab.evaluate(`(() => { ${SHOWN} return {
    unsupported: shown('unsupported'), restricted: shown('restricted'), failed: ${isError},
    status: document.getElementById('status').textContent, secure: globalThis.isSecureContext === true,
  }; })()`);
  check(page.secure, 'the create page is not in a secure context, so it has no WebCrypto');
  check(!page.unsupported, 'the create page says that this browser cannot encrypt');
  check(!page.restricted, 'the create page says that creating is restricted for this client');
  check(!page.failed, () => `the create page could not load the settings of the instance: it shows ${sentence(page.status)}`);
}

/**
 * Picks a lifetime in the "Expires after" list with the keyboard: the list has the keyboard,
 * and the first character of the entry is typed until the list stands on it. Returns the
 * entry as the page words it ("5 minutes").
 */
async function chooseLifetime(tab, seconds) {
  const read = () =>
    tab.evaluate(`(() => { const list = document.getElementById('expiry'); return {
      value: list.value, entries: Array.from(list.options, (option) => ({ value: option.value, label: option.textContent })),
    }; })()`);
  let list = await read();
  const wanted = list.entries.find((entry) => entry.value === String(seconds));
  check(wanted !== undefined, `the create page offers no lifetime of ${seconds} seconds`);
  check(/^[0-9a-z]/i.test(wanted.label), `the entry for ${seconds} seconds does not start with a letter or a digit`);
  if (list.value !== wanted.value) {
    await tab.evaluate(`document.getElementById('expiry').focus()`);
    // Entries that start alike are stepped through one by one.
    for (let typed = 0; typed < list.entries.length && list.value !== wanted.value; typed += 1) {
      await tab.press(wanted.label[0]);
      list = await read();
    }
  }
  check(list.value === wanted.value, `typing "${wanted.label[0]}" into the list of lifetimes did not select ${sayable(wanted.label)}`);
  return wanted.label;
}

/**
 * Fills the form of the create page in `tab`.
 *
 * @param {object} spec
 * @param {string} [spec.text] typed into the text field
 * @param {number} [spec.keyed] so many characters at the start of the text, letters and digits,
 *   are typed key by key; the rest, or all of it, is entered the way a paste enters text
 * @param {{path: string, name: string, bytes: Buffer}} [spec.file] chosen through the file input
 * @param {number} spec.lifetime seconds, one of the entries of the list
 * @param {'once' | 'unlimited' | number} spec.views
 * @returns {Promise<string>} the lifetime as the page words it
 */
async function fillForm(tab, spec) {
  if (spec.file) {
    const { path, name, bytes } = spec.file;
    if (!(await tab.evaluate(`document.getElementById('kind-file').checked`))) await tab.click('kind-file', 'the choice "File"');
    await tab.until(`shown('file-panel')`, 'the file field');
    // The click opens the dialog in which a person picks a file. Chrome hands the dialog to
    // this test, and the test answers it with the file.
    const from = tab.log.mark();
    await tab.click('secret-file', 'the file field');
    const dialog = await tab.log.next((event) => event.method === 'Page.fileChooserOpened', { from, what: 'the dialog for choosing a file' });
    check(Number.isInteger(dialog.params.backendNodeId), 'Chrome does not say which field the dialog for choosing a file belongs to');
    await tab.send('DOM.setFileInputFiles', { files: [path], backendNodeId: dialog.params.backendNodeId });
    const chosen = await tab.evaluate(`(() => { const files = document.getElementById('secret-file').files; return {
      count: files.length, size: files.length > 0 ? files[0].size : null, name: files.length > 0 ? files[0].name : null,
    }; })()`);
    check(chosen.count === 1 && chosen.size === bytes.length, `the file field holds ${chosen.count} files, of ${chosen.size} bytes, after a file of ${bytes.length} bytes was chosen`);
    check(chosen.name === name, `the browser gave the page another file name than the file has (${chosen.name?.length} characters, not ${name.length})`);
  } else {
    if (!(await tab.evaluate(`document.getElementById('kind-text').checked`))) await tab.click('kind-text', 'the choice "Text"');
    await tab.click('secret-text', 'the text field');
    const keyed = spec.keyed ?? 0;
    for (const character of spec.text.slice(0, keyed)) await tab.press(character);
    if (keyed < spec.text.length) await tab.insert(spec.text.slice(keyed));
    const typed = await tab.evaluate(`document.getElementById('secret-text').value`);
    check(typed === spec.text, `the text field does not hold the text as it was typed (${typed.length} characters, typed ${spec.text.length})`);
  }

  const label = await chooseLifetime(tab, spec.lifetime);

  if (spec.views === 'once') {
    if (!(await tab.evaluate(`document.getElementById('views-once').checked`))) await tab.click('views-once', 'the choice "Once"');
  } else if (spec.views === 'unlimited') {
    check(await tab.evaluate(`(() => { ${SHOWN} return shown('views-unlimited'); })()`), 'the create page does not offer views without a limit');
    await tab.click('views-unlimited', 'the choice "Any number of times"');
  } else {
    // Typing a number is what chooses "a set number of times".
    await tab.click('views-number', 'the number of views');
    await tab.selectAll();
    await tab.insert(String(spec.views));
  }
  const choice = await tab.evaluate(`({
    views: document.querySelector('input[name="views"]:checked')?.value ?? null, number: document.getElementById('views-number').value,
  })`);
  const wanted = typeof spec.views === 'number' ? 'count' : spec.views;
  check(choice.views === wanted, `the form stands on "${['once', 'count', 'unlimited'].includes(choice.views) ? choice.views : 'something else'}" for the views, not on "${wanted}"`);
  if (typeof spec.views === 'number') check(choice.number === String(spec.views), 'the number of views is not the one that was typed');
  return label;
}

/**
 * Clicks "Create link" and waits for the link or for a message. Returns {refused: <the
 * message>} if the page shows an error, else the link, studied, and when it was shown.
 *
 * @param {object} spec as for fillForm(), and `place`: what the link is, for messages
 * @param {string} label the lifetime as the page words it
 */
async function pressCreate(tab, site, spec, label, { patience = 30_000 } = {}) {
  // Nothing has left the page yet: not the text as it was typed, not the file as it was chosen.
  const early = tab.requests().filter((request) => request.method !== 'GET').length - (tab.explained.length);
  check(early === 0, `the create page had sent ${plural(early, 'request')} other than a GET before "Create link" was clicked for ${spec.place}`);
  const before = tab.posts(CREATE).length;
  tab.explain(CREATE, 'the click on "Create link"');
  await tab.click('create', 'the button "Create link"');
  await answerTo(tab, `shown('result') || ${isError}`, 'the link, or a message of the page', patience);
  const page = await tab.evaluate(`(() => { ${SHOWN} return {
    result: shown('result'), failed: ${isError}, status: document.getElementById('status').textContent,
    link: document.getElementById('link').value, summary: document.getElementById('summary').textContent,
    text: document.getElementById('secret-text').value, files: document.getElementById('secret-file').files.length,
    form: shown('compose'),
  }; })()`);
  const storedAt = performance.now();
  await tab.collectBodies();
  const sent = tab.posts(CREATE).slice(before);
  const reads = spec.views === 'once' ? '1' : String(spec.views);
  check(sent.length === 1, `the click on "Create link" sent ${plural(sent.length, 'upload')}`);
  check(
    new URL(sent[0].url).search === `?ttl=${spec.lifetime}&reads=${reads}`,
    `the upload of ${spec.place} did not ask for ttl=${spec.lifetime} and reads=${reads}, as the form was filled in`,
  );
  const blob = sent[0].body;
  check(Buffer.isBuffer(blob), `Chrome does not give what was uploaded for ${spec.place}, so it cannot be looked at`);
  if (!page.result) {
    // No link, so no key: the upload is held to its length and to holding nothing in clear.
    sealedAsTheFormatSays(blob, null, spec, `the upload of ${spec.place}`);
    // With what Chrome says of the connection that the refusal came over.
    return { refused: page.status, status: sent[0].status, shownAt: storedAt, security: sent[0].security, tls: sent[0].tls ?? null, presented: sent[0].presented ?? null };
  }

  check(sent[0].status === 201, `the upload of ${spec.place} was answered ${sent[0].status}, not 201`);
  stored.push({ site, bytes: blob.length });
  spent.uploadBytes += tab.site.main ? Math.max(spec.blobBytes, SMALLEST_UPLOAD_CHARGE) : 0;
  const studied = studyLink(page.link, site, `the link of ${spec.place}`);
  // What went to the server, opened here: the frame of what was typed or chosen, encrypted
  // under the key that is in the link and nowhere else.
  sealedAsTheFormatSays(blob, studied.key, spec, `the upload of ${spec.place}`);
  const views = spec.views === 'once' ? 'once' : spec.views === 'unlimited' ? 'any number of times until then' : `${spec.views} times`;
  check(
    page.summary.startsWith(`This link expires in ${label} (`) && page.summary.endsWith(`) and can be opened ${views}.`),
    () => `the sentence under the link of ${spec.place} does not name the lifetime that was chosen (${sentence(label)}) and "can be opened ${views}": it is ${sentence(page.summary)}`,
  );
  check(page.text === '' && page.files === 0 && !page.form, `the form still shows or holds what was shared, beside the link of ${spec.place}`);
  return { ...studied, storedAt };
}

/** Waits for what a page shows once the instance has answered a click: see waitedFor(). */
async function answerTo(tab, condition, what, patience) {
  try {
    await tab.until(condition, what, patience);
    waitedFor(tab.site, true);
  } catch (error) {
    if (error instanceof Failure && error.message.startsWith('timed out')) waitedFor(tab.site, false);
    throw error;
  }
}

/** The create page from opening it to the link: for every item that the server accepts. `options` are those of openCreatePage(). */
async function createSecret(tab, site, spec, options) {
  await openCreatePage(tab, site, options);
  const label = await fillForm(tab, spec);
  const made = await pressCreate(tab, site, spec, label);
  check(made.refused === undefined, () => `${spec.place} was not stored: the create page shows ${sentence(made.refused)}`);
  return made;
}

/** What a create of a text is, for createSecret(). */
const textItem = (place, text, lifetime, views) => ({ place, text, lifetime, views, blobBytes: blobLength(Buffer.byteLength(text, 'utf8')) });

/** Hides the start, the middle and the end of the content of a file: no request may hold them, nor a message. */
function hideContent(place, bytes) {
  for (const [part, at] of [['start', 0], ['middle', Math.floor(bytes.length / 2)], ['end', bytes.length - 24]]) {
    if (at >= 0 && at + 24 <= bytes.length) hidden.hide(`the content of ${place} (its ${part})`, bytes.subarray(at, at + 24));
  }
}

/** A file of random bytes in the directory for uploads, and what a create of it is. */
function fileItem(place, directory, name, cleanedName, size, lifetime, views) {
  const bytes = randomBytes(size);
  hideContent(place, bytes);
  const path = join(directory, name);
  writeFileSync(path, bytes);
  return { place, file: { path, name, bytes }, cleanedName, lifetime, views, blobBytes: blobLength(size, Buffer.byteLength(cleanedName, 'utf8')) };
}

// ---------------------------------------------------------------------------------------------
// The reveal page
// ---------------------------------------------------------------------------------------------

/**
 * Opens `link` in a new tab, waits until the reveal page has looked at it (see followLink()),
 * and holds the page to be one that can decrypt.
 *
 * @param {(purpose: string, site: object) => Promise<Tab>} open
 * @param {{link: string}} item
 * @param {string} what for messages: "the text link"
 */
async function openLink(open, site, item, what) {
  const visit = await followLink(await open(`the reveal page for ${what}`, site), item, what);
  check(visit.page.secure, `the reveal page for ${what} is not in a secure context`);
  check(!visit.page.unsupported, `the reveal page for ${what} says that this browser cannot encrypt`);
  return visit;
}

/**
 * Opens `link` in `tab`, which may show a page already, and waits until the reveal page has
 * looked at the link and has been done with the network for half a second. What checks b and
 * c need is noted in `visits`: what the page had asked for by then, and what was left of the
 * address. A visit begins at `from` among the events of its tab, and ends where the next link
 * is opened in the same tab.
 */
async function followLink(tab, item, what) {
  const visit = { what, tab, from: tab.log.mark(), loaded: false, clicked: false, looks: [], lookFailed: false };
  visits.push(visit);
  await tab.load(item.link, { what: `the reveal page for ${what}`, idle: true });
  await tab.until(`document.getElementById('checking').hidden || shown('unsupported')`, `the reveal page to have looked at ${what}`);
  visit.page = await readRevealPage(tab);
  // For check c: what is left of the address now, and again when the tab is closed, whatever
  // was done with it in between.
  visit.looks.push(await addressOf(tab, 'once the page had loaded'));
  tab.beforeClose.push(async () => {
    try {
      visit.looks.push(await addressOf(tab, 'when the tab was closed'));
    } catch {
      visit.lookFailed = true;
    }
  });
  // For check b: what the page had sent before anyone clicked.
  visit.before = { reveals: revealsOf(visit).length, api: requestsOf(visit).filter((request) => pathOf(request.url)?.startsWith('/api/')).length };
  visit.loaded = true;
  return visit;
}

/** The requests of a visit: those of its tab from the moment its link was opened until the next link was opened in the same tab. */
function requestsOf(visit) {
  const next = visits.find((other) => other.tab === visit.tab && other.from > visit.from);
  return visit.tab.requests().filter((request) => request.at >= visit.from && request.at < (next?.from ?? Infinity));
}

/** The requests to reveal among them. */
const revealsOf = (visit) => requestsOf(visit).filter((request) => request.method === 'POST' && pathOf(request.url) === REVEAL);

/** What the reveal page shows before a click: which of its notices, and whether "Reveal secret" can be used. */
function readRevealPage(tab) {
  return tab.evaluate(`(() => { ${SHOWN} const button = document.getElementById('reveal'); return {
    ready: shown('ready'), damaged: shown('damaged'), missing: shown('missing'), unsupported: shown('unsupported'),
    reveal: { shown: shown('reveal'), disabled: button.disabled }, result: shown('result'),
    usable: Array.from(document.querySelectorAll('main button')).filter((each) => !each.closest('[hidden]') && !each.matches(':disabled')).length,
    held: document.getElementById('secret-text').value.length + document.getElementById('file-name').textContent.length,
    status: document.getElementById('status').textContent, secure: globalThis.isSecureContext === true,
  }; })()`);
}

/**
 * What is left of the address of a page, in every place where a page can keep it: the address
 * itself, the entries of the history (the address and the title of each), history.state,
 * window.name and the title, and what the browser shows for the tab. Of a history entry,
 * "url" is what the page has made of its address. Chrome also keeps the address as it was
 * first asked for: in the history entry ("userTypedURL"), and for as long as the document
 * exists in the name of performance.getEntriesByType('navigation')[0] and in
 * navigation.activation.entry.url. No page can change those: they are not looked at.
 */
async function addressOf(tab, when) {
  const page = await tab.evaluate(
    `(() => {
      let state = null;
      if (history.state !== null && history.state !== undefined) {
        try { state = JSON.stringify(history.state) ?? String(history.state); } catch { state = 'something that cannot be written down'; }
      }
      return { href: location.href, state, name: window.name, title: document.title };
    })()`,
    { what: `the look at the address ${when}` },
  );
  const history = await tab.send('Page.getNavigationHistory');
  const target = await tab.devtools.send('Target.getTargetInfo', { targetId: tab.targetId });
  return {
    when,
    at: performance.now(),
    ...page,
    entries: history.entries.map((entry) => ({ url: entry.url, title: entry.title })),
    tab: { url: target.targetInfo.url, title: target.targetInfo.title },
  };
}

/**
 * What is wrong with one look at the address of a page (see addressOf()): nothing, if the
 * address is `address` and no more, in every place where a page can keep one. `page` names
 * the page for the findings ("the reveal page"); `title` is the title that it had when it
 * was first looked at.
 */
function wrongWithAddress(look, address, page, title) {
  const wrong = [];
  if (look.href !== address) wrong.push(`location.href is not the address of ${page} without a fragment`);
  if (look.entries.some((entry) => entry.url.includes('#'))) wrong.push('an entry of the history has an address with a fragment');
  if (look.tab.url !== address) wrong.push(`the address that the browser shows for the tab is not ${page} without a fragment`);
  if (look.entries.length < 2) wrong.push(`the history has ${plural(look.entries.length, 'entry', 'entries')}, so there was nothing to look at`);
  if (look.state !== null) wrong.push('history.state holds something');
  if (look.name !== '') wrong.push('window.name holds something');
  if (look.title !== title) wrong.push('the title of the page is not the one it had when it was first looked at');
  // Without the moment of the look: a number of many digits is no part of what the page keeps.
  const all = JSON.stringify({ ...look, at: undefined });
  const found = hidden.foundIn(all);
  if (found.length > 0) wrong.push(`the address, the history, history.state, window.name or the title holds ${found[0]}`);
  else if (/#1\.[0-9a-f]{6}/.test(all)) wrong.push('the address, the history, history.state, window.name or the title holds what looks like the fragment of a link');
  return wrong;
}

// What a page shows, as one text that is compared with what it showed before, and never
// printed: which of its parts are shown, and what stands in them.
const PAGE_AS_TEXT = (parts, fields) => `(() => { ${SHOWN}
  const read = (id) => { const element = document.getElementById(id); return element === null ? null : 'value' in element ? element.value : element.textContent; };
  return JSON.stringify({
    shown: ${JSON.stringify(parts)}.filter(shown), failed: ${isError},
    fields: ${JSON.stringify(fields)}.map(read), state: document.getElementById('remaining')?.dataset.state ?? null,
  });
})()`;
const revealPageAsText = (tab) =>
  tab.evaluate(
    PAGE_AS_TEXT(
      ['unsupported', 'checking', 'missing', 'damaged', 'ready', 'reveal', 'result', 'text-result', 'file-result', 'copy-text', 'download', 'destroy', 'progress', 'cleared'],
      ['status', 'remaining', 'secret-text', 'file-name', 'file-size'],
    ),
    { what: 'the look at what the reveal page shows' },
  );
const createPageAsText = (tab) =>
  tab.evaluate(
    PAGE_AS_TEXT(
      ['unsupported', 'waiting', 'restricted', 'compose', 'text-panel', 'file-panel', 'result', 'copy-link', 'new-secret', 'destroy', 'progress', 'retry'],
      ['status', 'link', 'summary', 'secret-text'],
    ),
    { what: 'the look at what the create page shows' },
  );
const generatorPageAsText = (tab) =>
  tab.evaluate(PAGE_AS_TEXT(['unsupported', 'waiting', 'copy-password', 'regenerate'], ['status', 'password', 'length', 'length-slider']), {
    what: 'the look at what the generator page shows',
  });

/**
 * `tab` stays open when the check that used it is over, with what its page shows now, and
 * nobody touches it from here on. The check of the pages that stayed open comes back to it
 * after the wait for j: `again(seconds)` looks at the page once more and returns what is
 * wrong with it by then. `what` says what the page was showing, for messages. The tab was
 * opened with openToStay().
 */
function keep(tab, what, again) {
  kept.push({ tab, what, time: tab.untouched(what), again });
}

/**
 * The reveal page of `visit` stays open (see keep()): later it has to show what it shows now,
 * at the same bare address, with nothing in history.state or window.name.
 */
async function keepRevealPage(visit, what) {
  const { tab } = visit;
  const before = await revealPageAsText(tab);
  keep(tab, `${what} (${visit.what})`, async (seconds) => {
    const look = await addressOf(tab, `${seconds.toFixed(0)} s later, while ${what}`);
    visit.looks.push(look);
    const wrong = wrongWithAddress(look, `${tab.site.origin}/s`, 'the reveal page', visit.looks[0].title);
    if ((await revealPageAsText(tab)) !== before) wrong.push('the page no longer shows what it showed');
    return wrong;
  });
}

/**
 * A page that is not a reveal page stays open with what it shows (see keep()): the create
 * page with a link, the generator with a password. Its address is looked at like that of a
 * reveal page: such a page has no reason to change its address, and what it shows must not
 * get into it. `path` is where the page lives, `page` names it for messages, and `asText`
 * reads what it shows.
 */
async function keepPage(tab, what, path, page, asText) {
  const address = `${tab.site.origin}${path}`;
  const first = await addressOf(tab, 'at first');
  const wrong = wrongWithAddress(first, address, page, first.title);
  check(wrong.length === 0, () => `${what}: ${wrong[0]}`);
  const before = await asText(tab);
  keep(tab, what, async (seconds) => {
    const look = await addressOf(tab, `${seconds.toFixed(0)} s later, while ${what}`);
    const later = wrongWithAddress(look, address, page, first.title);
    if ((await asText(tab)) !== before) later.push('the page no longer shows what it showed');
    return later;
  });
}

/** Clicks "Reveal secret" and waits for the secret or for a message. Returns what the page shows. */
async function pressReveal(visit, { patience = 30_000 } = {}) {
  const { tab, what, page } = visit;
  check(page.ready && page.reveal.shown && !page.reveal.disabled, `the reveal page for ${what} does not offer "Reveal secret"`);
  // First the pointer comes over the button, and what the page has sent by then is noted
  // for check b: a page must not take the pointer for the click. Then the button is pressed.
  const at = await tab.pointAt('reveal', 'the button "Reveal secret"');
  visit.pointed = { reveals: revealsOf(visit).length };
  tab.explain(REVEAL, 'the click on "Reveal secret"');
  await tab.pressAt(at);
  visit.clicked = true;
  await answerTo(tab, `shown('result') || ${isError}`, `the secret of ${what}, or a message of the page`, patience);
  const shown = await tab.evaluate(`(() => { ${SHOWN} const text = (id) => document.getElementById(id).textContent; return {
    result: shown('result'), failed: ${isError}, status: text('status'),
    remaining: text('remaining'), state: document.getElementById('remaining').dataset.state ?? null,
    text: shown('text-result') ? document.getElementById('secret-text').value : null,
    file: shown('file-result') ? { name: text('file-name'), size: text('file-size') } : null,
    held: document.getElementById('secret-text').value.length + text('file-name').length,
    ready: shown('ready'), destroy: shown('destroy'), href: location.href,
  }; })()`);
  // The secret is on the page, or the answer that there is none: the address has to be as
  // bare as it was before.
  visit.answeredAt = performance.now();
  visit.looks.push(await addressOf(tab, 'after the click on "Reveal secret"'));
  return shown;
}

/** Holds what the reveal page shows to be the secret, with `notice` as its word on the views. */
function wasShown(shown, what, notice, state) {
  check(shown.result && !shown.failed, () => `the reveal page for ${what} shows no secret: it shows ${sentence(shown.status)}`);
  check(shown.status === SAYS.decrypted, () => `after the reveal of ${what} the status line is ${sentence(shown.status)}`);
  check(shown.state === state && (typeof notice === 'string' ? shown.remaining === notice : notice.test(shown.remaining)), () => {
    const expected = typeof notice === 'string' ? `"${notice}"` : 'that the secret stays available until a time';
    return `the reveal page for ${what} does not say ${expected}: it says ${sentence(shown.remaining)}`;
  });
  // "Destroy now" is offered for as long as there is something to destroy.
  check(shown.destroy === (state !== 'last'), `the reveal page for ${what} ${shown.destroy ? 'offers' : 'does not offer'} "Destroy now"`);
  check(!shown.ready, `the reveal page for ${what} still offers "Reveal secret" beside the secret`);
}

/** Holds what the reveal page shows to be the "gone" message, and nothing of a secret. */
function wasGone(shown, what) {
  check(!shown.result, `the reveal page for ${what} shows a secret; the link has to be gone`);
  check(shown.failed && shown.status === SAYS.gone, () => `the reveal page for ${what} does not show the "gone" message: it shows ${sentence(shown.status)}`);
  check(shown.text === null && shown.file === null && shown.held === 0, `the reveal page for ${what} holds content beside the "gone" message`);
  check(!shown.ready, `the reveal page for ${what} still offers "Reveal secret" beside the "gone" message`);
}

// ---------------------------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------------------------

/** Runs `body` with a function that opens tabs, and closes every tab it opened, whatever happens. */
async function withTabs(devtools, body) {
  const opened = [];
  const open = async (purpose, site) => {
    const tab = await Tab.open(devtools, site, purpose);
    opened.push(tab);
    return tab;
  };
  try {
    return await body(open);
  } finally {
    for (const tab of opened) await tab.close();
  }
}

/** Opens a tab that stays open when the check that opened it is over. closeLingering() closes it. */
async function openToStay(devtools, purpose, site) {
  const tab = await Tab.open(devtools, site, purpose);
  lingering.push(tab);
  return tab;
}

async function closeLingering() {
  for (const tab of lingering.splice(0)) await tab.close();
}

/** Resolves when the clock has reached `at`. Fails as soon as the run has given up: nothing is waited for then. */
async function untilClockOrGone(at, what) {
  for (;;) {
    if (run.givenUp !== null) fail(`${what} was not waited for: ${run.givenUp}`);
    const left = at - performance.now();
    if (left <= 0) return;
    await untilClock(performance.now() + Math.min(left, 250));
  }
}

/**
 * n, only where the instance serves TLS itself: the create page is a secure context because
 * of TLS, and not because of where it comes from.
 *
 * At https://localhost a page is a secure context twice over. A browser takes every page from
 * a loopback name or address for one, with TLS or without (which is why a run over plain HTTP
 * works at all), and it takes a page that came over TLS for one. isSecureContext does not say
 * which of the two it was. So the page is opened under `elsewhere`: the same instance under a
 * name that is no loopback name, where only the second reason is left. Chrome finds that name
 * at the address of the instance because it was started with a rule that says so, and it
 * accepts the certificate, which is for localhost, because of the one public key that it was
 * told to accept. What Chrome says of the connection is held as well: secure, over a version
 * of TLS that the instance serves, and to the address of the instance. And because Chrome
 * accepts that key in any certificate, the certificate that it was served for the page is
 * held to be the one that the instance was given (see notAsGiven()).
 */
async function secureByTls(devtools, site, elsewhere) {
  return withTabs(devtools, async (open) => {
    const tab = await open('the create page under a name that is no loopback name', elsewhere);
    // It fails here if the page is no secure context, says that it cannot encrypt, or cannot
    // read the settings of the instance.
    await openCreatePage(tab, elsewhere, { idle: true });
    const page = await tab.evaluate(
      `({ secure: globalThis.isSecureContext === true, origin: location.origin, host: location.hostname, encrypt: typeof globalThis.crypto?.subtle?.encrypt })`,
    );
    check(page.origin === elsewhere.origin && page.host === NOT_LOOPBACK, `the page that was opened under the name ${NOT_LOOPBACK} is not at that name`);
    check(page.secure && page.encrypt === 'function', `under the name ${NOT_LOOPBACK}, which is no loopback name, the create page is no secure context, or has no WebCrypto`);
    const answer = tab.requests().findLast((request) => request.type === 'Document');
    check(answer?.security === 'secure', `Chrome does not call the connection of the page at ${NOT_LOOPBACK} secure (it calls it ${word(answer?.security)})`);
    check(answer.tls === 'TLS 1.3' || answer.tls === 'TLS 1.2', `Chrome does not say that the page at ${NOT_LOOPBACK} came over TLS 1.3 or TLS 1.2`);
    check(answer.remote === site.instance.listen, `the page at ${NOT_LOOPBACK} did not come from the address of the instance`);
    const wrong = notAsGiven(tab.lastServed, `the page at ${NOT_LOOPBACK}`);
    check(wrong === null, () => wrong);
    return `at ${elsewhere.origin}, where no loopback name or address stands, the create page is a secure context with WebCrypto; Chrome calls the connection secure, ${answer.tls} with the instance at ${answer.remote}, and was served the certificate of E2E_TLS_CERT for it`;
  });
}

/**
 * o, only where the instance serves plain HTTP: without TLS, under a name that is no loopback
 * name, a page is no secure context, and the three pages that encrypt have to say so and do
 * nothing else. (At http://127.0.0.1 a browser takes every page for a secure context, which
 * is why a run over plain HTTP works at all. So the pages are opened under `outside`: the
 * same instance under a name that Chrome finds at its address because it was started with a
 * rule that says so.)
 *
 * Each page shows its fixed message and offers nothing. The reveal page is given a link
 * that is whole, and still takes it out of its address. None asks the API for anything:
 * the log of the instance has no request between the upload of the item and its reveal. That
 * reveal follows at the origin of the instance, and shows that the item still had its view.
 */
async function noSecureContextWithoutTls(devtools, site, outside) {
  const place = 'the secret behind the link that is opened without a secure context';
  const text = secretText(place);
  const from = site.instance.mark();
  const item = await storeDirectly(site, place, textFrame(text), SHORT);
  const uploaded = await site.instance.waitForLine((json) => json?.event === 'request' && json.route === CREATE, { from, what: 'the request line of the upload' });
  return withTabs(devtools, async (open) => {
    for (const [path, name] of [['/', 'the create page'], ['/s', 'the reveal page'], ['/generate', 'the generator page']]) {
      const what = `${name} without a secure context`;
      const tab = await open(what, outside);
      if (path === '/s') {
        const visit = await followLink(tab, { link: `${outside.origin}/s${item.link.slice(item.link.indexOf('#'))}` }, 'a link that is opened without a secure context');
        const wrong = wrongWithAddress(visit.looks[0], `${outside.origin}/s`, 'the reveal page', visit.looks[0].title);
        check(wrong.length === 0, () => `${what}: ${wrong[0]}`);
      } else {
        await tab.load(`${outside.origin}${path}`, { what, idle: true });
      }
      const page = await tab.evaluate(`(() => { ${SHOWN} return {
        secure: globalThis.isSecureContext === true, host: location.hostname, app: shown('app'),
        says: shown('unsupported') ? document.getElementById('unsupported').textContent : null,
        usable: Array.from(document.querySelectorAll('main button')).filter((each) => !each.closest('[hidden]') && !each.matches(':disabled')).length,
      }; })()`);
      check(page.host === NOT_LOOPBACK && !page.secure, `${what} is not at the name ${NOT_LOOPBACK}, or is a secure context there`);
      check(page.says === SAYS.unsupported, () => `${what} does not show the fixed message of a page that cannot encrypt: it shows ${page.says === null ? 'no such message' : sentence(page.says)}`);
      check(!page.app && page.usable === 0, `${what} still shows what it works with, or offers ${plural(page.usable, 'button')}`);
      const asked = tab.requests().filter((request) => request.method !== 'GET' || pathOf(request.url)?.startsWith('/api/'));
      check(asked.length === 0, () => `${what} asked for more than its own files: ${requestsNamed(asked, outside.origin)}`);
      // Closed here, and not when the check is over: what a page sends as it is left is
      // then in the log of the instance before the reveal that follows.
      await tab.close();
    }

    // Nothing was used up: at the origin of the instance the link opens, and it is the last view.
    const visit = await openLink(open, site, item, 'the link that was opened without a secure context before');
    const shown = await pressReveal(visit);
    wasShown(shown, 'the link that was opened without a secure context before', SAYS.lastView, 'last');
    check(shown.text === text, `the link does not show the text that this test sealed (${shown.text?.length} characters, sealed ${text.length})`);
    // The server's own account. It writes a line for every request to its API, in the order
    // of its answers: whatever the three pages asked for, to the moment they were closed,
    // stands before the line of this reveal.
    const revealed = await site.instance.waitForLine((json) => json?.event === 'request' && json.route === REVEAL, { from: uploaded.index + 1, what: 'the request line of the reveal' });
    const between = site.instance.lines.slice(uploaded.index + 1, revealed.index).filter((line) => line.json?.event === 'request').length;
    check(between === 0, `the log of the instance has ${plural(between, 'request line')} between the upload of the item and its reveal: a page without a secure context asked the API for something`);
    return `at ${outside.origin} the create page, the reveal page (with a whole link, which it took out of its address) and the generator show the fixed message and offer no button; none asked for more than its own files, and the log of the instance has no request from that time; the link then opened at ${site.origin} with its one view`;
  });
}

/** j, first part: the item that is left to expire. Through the form where the form offers 60 seconds. */
async function expiringItem(devtools, site) {
  const place = 'the item that is left to expire';
  if (site.config.ttl.default !== LIFETIME) {
    // The form offers 5 minutes, 1 hour, 1 day, 7 days and the operator's default.
    const item = await storeDirectly(site, place, textFrame(secretText(place)), LIFETIME);
    return { item, how: 'stored by a request of this test: the create page of this instance offers no lifetime under 5 minutes' };
  }
  return withTabs(devtools, async (open) => {
    const tab = await open('the create page', site);
    const item = await createSecret(tab, site, textItem(place, secretText(place), LIFETIME, 'once'));
    return { item, how: 'stored through the create page, which offers "1 minute" on this instance' };
  });
}

/** a: text, from the create page to the reveal page. */
async function textRoundTrip(devtools, site) {
  const place = 'the text secret';
  // Lines, a tab, what would be markup if a page treated it as such, letters outside ASCII,
  // a character outside the basic plane, and spaces at the end.
  const text = secretText(place, '\nsecond line\twith a tab <b>&amp;</b> <script>x</script> "double" \'single\' \\ \u00e9\u00df \u4e2d\u6587 \u{1f510}  two spaces at the end  ');
  // Both tabs stay open when this check is over: the create page with the link that it
  // shows, and the reveal page with the text (see keep()).
  const stay = (purpose, of) => openToStay(devtools, purpose, of);
  const creating = await stay('the create page for the text secret', site);
  const item = await createSecret(creating, site, textItem(place, text, SHORT, 'once'));
  await keepPage(creating, 'the link of the text secret stood on the create page', '/', 'the create page', createPageAsText);
  const visit = await openLink(stay, site, item, 'the text link');
  const shown = await pressReveal(visit);
  wasShown(shown, 'the text link', SAYS.lastView, 'last');
  check(shown.text !== null && shown.file === null, 'the reveal page shows the text secret as a file');
  check(shown.text === text, `the text that is shown is not the text that was typed (${shown.text.length} characters, typed ${text.length})`);
  await keepRevealPage(visit, 'the text secret stood on the reveal page');
  return { item, detail: `${text.length} characters, the same after the reveal; the page says that this was the last view; what was uploaded opens with node:crypto under the key of the link; both tabs stay open` };
}

/** e: the link of check a, a second time. Its tab stays open with the "gone" message (see keep()). */
async function burnt(devtools, site, item) {
  const visit = await openLink((purpose, of) => openToStay(devtools, purpose, of), site, item, 'the text link, opened a second time');
  // A link that was used looks like any other until it is asked for.
  visit.tab.allow(404, REVEAL);
  wasGone(await pressReveal(visit), 'the text link, opened a second time');
  await keepRevealPage(visit, 'the "gone" message stood on the reveal page');
  return 'the "gone" message, nothing of the secret, and nothing left to click; its tab stays open';
}

/**
 * c, a second link in a tab that shows a secret already. For an address that differs from
 * the one of the page only in its fragment a browser loads nothing: the reveal page stays,
 * and the new link stands in its address, key and all. The page has to notice that and load
 * itself again, so that its first statements take this fragment out of the address like the
 * one before it. Both secrets are sealed by this test: the check is about opening links.
 */
async function secondLinkInOneTab(devtools, site) {
  const names = ['the first of two links in one tab', 'the second of two links in one tab'];
  const texts = names.map((name) => secretText(`the secret behind ${name}`));
  const items = [];
  for (const [nth, name] of names.entries()) items.push(await storeDirectly(site, `the secret behind ${name}`, textFrame(texts[nth]), SHORT));
  return withTabs(devtools, async (open) => {
    const first = await openLink(open, site, items[0], names[0]);
    const shown = await pressReveal(first);
    wasShown(shown, names[0], SAYS.lastView, 'last');
    check(shown.text === texts[0], `${names[0]} does not show the text that this test sealed (${shown.text?.length} characters, sealed ${texts[0].length})`);

    // What a person does who pastes another link into the address bar of this tab.
    const { tab } = first;
    const documents = () => tab.requests().filter((request) => request.type === 'Document').length;
    const before = documents();
    const second = await followLink(tab, items[1], names[1]);
    check(documents() === before + 1, `for the second link the tab loaded ${plural(documents() - before, 'page')}: the reveal page has to load itself again, once`);
    const { page } = second;
    check(page.ready && page.reveal.shown && !page.reveal.disabled && !page.result, () => `with the second link the reveal page does not start over and offer "Reveal secret": it shows ${sentence(page.status)}`);
    check(page.held === 0, 'with the second link in its address the reveal page still holds the first secret');
    const address = `${site.origin}/s`;
    const title = first.looks[0].title;
    const wrong = wrongWithAddress(second.looks[0], address, 'the reveal page', title);
    check(wrong.length === 0, () => `once the page had loaded for the second link: ${wrong[0]}`);
    check(second.before.api === 0, `the reveal page had sent ${plural(second.before.api, 'request')} to the API for the second link before anyone clicked "Reveal secret"`);

    const again = await pressReveal(second);
    wasShown(again, names[1], SAYS.lastView, 'last');
    check(again.text === texts[1], `the click did not bring the second secret (${again.text?.length} characters, sealed ${texts[1].length})`);
    check(revealsOf(second).length === 1, `the click on "Reveal secret" for the second link sent ${plural(revealsOf(second).length, 'request')} to reveal`);
    const after = wrongWithAddress(second.looks.at(-1), address, 'the reveal page', title);
    check(after.length === 0, () => `after the reveal of the second link: ${after[0]}`);
    return `the reveal page loaded itself again for the second link; the address and all ${second.looks[0].entries.length} entries of the history are /s without a fragment; nothing was asked of the API before the click, and the one click showed the second secret`;
  });
}

/**
 * Clicks "Download file" on a reveal page that shows a file, and holds the download to be
 * `bytes` under the name `name`: as Chrome was given it, and as it was saved.
 */
async function download(devtools, site, directories, visit, name, bytes, what) {
  const before = new Set(readdirSync(directories.downloads));
  const from = devtools.events.mark();
  downloadsAskedFor += 1;
  await visit.tab.click('download', 'the button "Download file"');
  const begun = await devtools.events.next((event) => event.method === 'Browser.downloadWillBegin', { from, what: 'the download to begin' });
  const { guid } = begun.params;
  const ended = await devtools.events.next(
    (event) => event.method === 'Browser.downloadProgress' && event.params.guid === guid && event.params.state !== 'inProgress',
    { from, timeout: 60_000, what: 'the download to end' },
  );
  check(ended.params.state === 'completed', `the download of ${what} ended as "${word(ended.params.state)}", not as completed`);
  check(begun.params.url.startsWith(`blob:${site.origin}/`), `the download of ${what} does not come from a blob: address of the page`);
  check(
    begun.params.suggestedFilename === name,
    `Chrome was given another name for the download of ${what} than the cleaned name (${begun.params.suggestedFilename.length} characters, not ${name.length})`,
  );
  const saved = readdirSync(directories.downloads).filter((file) => !before.has(file));
  check(saved.length === 1, `the directory for downloads has ${plural(saved.length, 'new file')} after one download`);
  check(saved[0] === name, `${what} is not saved under the cleaned name (${saved[0].length} characters, not ${name.length})`);
  const got = readFileSync(join(directories.downloads, saved[0]));
  check(got.equals(bytes), `the file that was downloaded for ${what} does not have the bytes that were shared (${got.length} bytes, shared ${bytes.length})`);
  const after = await visit.tab.evaluate(`({ status: document.getElementById('status').textContent, href: location.href })`);
  // Not "where it was": where it has to be. The address of the reveal page is /s and nothing else.
  check(after.href === `${site.origin}/s`, `after the download of ${what} the address of the page is not the reveal page without a fragment`);
  check(after.status === SAYS.downloadStarted, () => `after the click on "Download file" the status line is ${sentence(after.status)}`);
  visit.looks.push(await addressOf(visit.tab, 'after the download'));
}

/** d: a file, from the file input to the download. */
async function fileRoundTrip(devtools, site, directories) {
  const place = 'the file secret';
  const room = largestContent(site.config.max_bytes) - Buffer.byteLength(CLEANED_NAME, 'utf8');
  check(room >= 4 * KIB, 'the instance takes files of less than 4 KiB: this check needs more');
  // Not a multiple of 1024, so that the padding of the frame is in play.
  const size = Math.min(MIB + 7, room);
  const spec = fileItem(place, directories.files, AWKWARD_NAME, CLEANED_NAME, size, SHORT, 'once');
  return withTabs(devtools, async (open) => {
    const item = await createSecret(await open('the create page', site), site, spec);
    // The reveal page stays open when this check is over, with the file that was downloaded from it (see keep()).
    const visit = await openLink((purpose, of) => openToStay(devtools, purpose, of), site, item, 'the file link');
    const shown = await pressReveal(visit);
    wasShown(shown, 'the file link', SAYS.lastView, 'last');
    check(shown.file !== null && shown.text === null, 'the reveal page shows the file secret as text');
    // The name is shown before anything is saved, and it is the cleaned one.
    check(shown.file.name === CLEANED_NAME, `the file name that is shown is not the cleaned name (${shown.file.name.length} characters, not ${CLEANED_NAME.length})`);
    const range = sizeShown(shown.file.size);
    check(range !== null && range.low <= size && size < range.high, () => `the size that is shown, ${sayable(shown.file.size)}, is not the size of the file (${size} bytes)`);
    await download(devtools, site, directories, visit, CLEANED_NAME, spec.file.bytes, 'the file secret');
    await keepRevealPage(visit, 'the file secret stood on the reveal page, after its download');
    return `${size} bytes under a name of ${AWKWARD_NAME.length} characters; downloaded with the same bytes under the cleaned name of ${CLEANED_NAME.length}; the tab stays open`;
  });
}

/**
 * d, the other side: the name in a frame is the sender's word, and the sender is not trusted.
 * The create page cleans a name before it is encrypted, so a file that went through it shows
 * nothing about the page that receives. Here the frame is made by this test, with a name that
 * no sanitiser has seen, sealed with node:crypto and stored by a request of this test. The
 * reveal page has to show it, offer it and save it under the cleaned name.
 */
async function fileFromAnotherClient(devtools, site, directories) {
  const place = 'the file that another client sealed';
  const mark = hidden.canary(`the name of ${place}`);
  // A path up and out with both separators, the character that reverses what follows on
  // screen (so that "fdp.bin" reads as "nib.pdf"), a control character, and dots and a space
  // at the end. By the rules of docs/PROTOCOL.md, "File names": the separators, U+202E and
  // U+0007 go, and then the dots and the space at both ends.
  const name = `../..\\.ssh/${mark} \u202efdp.\u0007bin. .`;
  const cleaned = `ssh${mark} fdp.bin`;
  hidden.hide(`the name of ${place}, as it stands in the frame`, name);
  const bytes = randomBytes(3000);
  hideContent(place, bytes);
  const item = await storeDirectly(site, place, frameOf(1, name, bytes), SHORT);
  return withTabs(devtools, async (open) => {
    const visit = await openLink(open, site, item, 'the link of the file that another client sealed');
    const shown = await pressReveal(visit);
    wasShown(shown, 'the link of the file that another client sealed', SAYS.lastView, 'last');
    check(shown.file !== null && shown.text === null, 'the reveal page shows the file that another client sealed as text');
    check(shown.file.name !== name, 'the reveal page shows the name as it stands in the frame: the receiving side cleaned nothing');
    check(shown.file.name === cleaned, `the file name that the reveal page shows is not the cleaned name (${shown.file.name.length} characters, not ${cleaned.length})`);
    await download(devtools, site, directories, visit, cleaned, bytes, 'the file that another client sealed');
    return `a name of ${name.length} characters in the frame, sealed with node:crypto; the reveal page shows it, offers it and saves it under the cleaned name of ${cleaned.length}`;
  });
}

/**
 * What a person does who has a page open and does not click: the pointer wanders over the
 * page and comes to rest on the element with the id `rest` (if the page shows it), and the
 * Tab key moves the keyboard through the page, until it is on that element or `presses` are
 * used up. No button is pressed, and no key but Tab. Returns whether the keyboard is on `rest`.
 */
async function idleWith(tab, rest, presses = 12) {
  const shows = await tab.evaluate(`(() => { ${SHOWN} return shown(${JSON.stringify(rest)}) && !document.getElementById(${JSON.stringify(rest)}).matches(':disabled'); })()`);
  await tab.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 40, y: 40 });
  await tab.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 400, y: 300 });
  if (shows) await tab.pointAt(rest, `the element "${rest}"`);
  let on = false;
  for (let pressed = 0; pressed < presses && !on; pressed += 1) {
    await tab.pressTab();
    on = (await tab.evaluate('document.activeElement === null ? null : document.activeElement.id')) === rest;
  }
  return on;
}

/** i: one character of the key changed, and one of the check value. The tabs stay open for the second part. */
async function damagedLinks(devtools, site) {
  const place = 'the secret behind the damaged links';
  const item = await withTabs(devtools, async (open) => createSecret(await open('the create page', site), site, textItem(place, secretText(place), SHORT, 'once')));
  const prefix = `${site.origin}/s#1.${item.id}.`;
  // Another character in the middle of the key. One time in 65536 the check value of the
  // changed key is the same, and the link is then not damaged at all: such a change is passed over.
  const at = 20;
  const other = Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_').find((character) => {
    const changed = `${item.key.slice(0, at)}${character}${item.key.slice(at + 1)}`;
    return character !== item.key[at] && checkValue(item.id, changed) !== item.digits;
  });
  const changedKey = `${item.key.slice(0, at)}${other}${item.key.slice(at + 1)}`;
  const changedDigits = `${item.digits.slice(0, 3)}${item.digits[3] === '0' ? '1' : '0'}`;
  const damaged = [
    ['a link with one character of its key changed', `${prefix}${changedKey}.${item.digits}`],
    ['a link with one character of its check value changed', `${prefix}${item.key}.${changedDigits}`],
  ];
  const left = { item, visits: [], since: null };
  const open = (purpose, of) => openToStay(devtools, purpose, of);
  for (const [what, link] of damaged) {
    hidden.hide(`${what}, from the # on`, link.slice(link.indexOf('#')));
    hidden.hide(`the key in ${what}`, link.split('.').at(-2));
    const visit = await openLink(open, site, { link }, what);
    left.visits.push(visit);
    refusedAsDamaged(visit, 'at once');
    // And then what a person does who looks at the page and wonders: the pointer, the Tab key.
    await idleWith(visit.tab, 'reveal');
    visit.alone = visit.tab.untouched(`${what} stood on the reveal page`);
  }
  left.since = performance.now();
  return { left, detail: 'both are called damaged, offer no button and send nothing; their tabs stay open, and are looked at again at the end of the run' };
}

/** Holds a reveal page to refuse its link as damaged, and to have asked the server for nothing. */
function refusedAsDamaged(visit, when) {
  const { page, tab, what } = visit;
  check(page.damaged && !page.ready && !page.missing && !page.result, `the reveal page does not call ${what} damaged (${when})`);
  check(!page.reveal.shown && page.reveal.disabled, `the reveal page leaves "Reveal secret" within reach for ${what} (${when})`);
  check(page.usable === 0, `the reveal page offers ${plural(page.usable, 'button')} for ${what} (${when})`);
  check(page.held === 0, `the reveal page holds content for ${what} (${when})`);
  const asked = tab.requests().filter((request) => pathOf(request.url)?.startsWith('/api/') || request.method !== 'GET');
  check(asked.length === 0, `the reveal page sent ${plural(asked.length, 'request')} to the API for ${what} (${when})`);
}

/** i, second part: the damaged links have been open for a while. Still nothing; and the link as it was made has its view. */
async function damagedLinksLater(devtools, site, left) {
  await untilClockOrGone(left.since + LEFT_ALONE * 1000, `the ${LEFT_ALONE} seconds for which the damaged links are left open`);
  const sat = (performance.now() - left.since) / 1000;
  for (const visit of left.visits) {
    visit.page = await readRevealPage(visit.tab);
    refusedAsDamaged(visit, `after ${sat.toFixed(0)} s`);
    // Not the API, and nothing else either: the page has been left alone.
    const sent = visit.tab.sentWhile(visit.alone);
    check(sent.length === 0, () => `the reveal page asked the network for something in the ${sat.toFixed(0)} s for which ${visit.what} stood on it: ${requestsNamed(sent, site.origin)}`);
    visit.looks.push(await addressOf(visit.tab, `after ${sat.toFixed(0)} s`));
  }
  // Nothing was used up: the link as it was made still has its one view.
  await withTabs(devtools, async (open) => {
    const visit = await openLink(open, site, left.item, 'the link that the damaged ones were made from');
    wasShown(await pressReveal(visit), 'the link that the damaged ones were made from', SAYS.lastView, 'last');
  });
  return `open for ${sat.toFixed(0)} s, with the pointer and the Tab key on them: still called damaged, no button, nothing sent; the link as it was made still had its one view`;
}

/**
 * b, the link that nobody clicks: a secret that this test sealed (so the pages also open what
 * another implementation of the format made) is stored with one view, and its link is opened
 * and left alone, with the pointer on "Reveal secret" and the keyboard on it. The tab stays
 * open while the run goes on.
 */
async function leaveAlone(devtools, site) {
  const place = 'the secret that is left alone';
  const text = secretText(place, ' \u00fc sealed with node:crypto');
  const item = await storeDirectly(site, place, textFrame(text), SHORT);
  const visit = await openLink((purpose, of) => openToStay(devtools, purpose, of), site, item, 'the link that nobody clicks');
  check(visit.page.ready && visit.page.reveal.shown && !visit.page.reveal.disabled, 'the reveal page does not offer "Reveal secret" for the link that nobody clicks');
  const focused = await idleWith(visit.tab, 'reveal');
  // What the pointer and the keyboard may already have set off is said first: it is the finding.
  const sent = visit.tab.requests().filter((request) => request.method !== 'GET' || pathOf(request.url)?.startsWith('/api/'));
  check(sent.length === 0, `the reveal page sent ${plural(sent.length, 'request')} to the API when the pointer came over "Reveal secret" and the keyboard came to it, and nobody clicked`);
  check(focused, 'the Tab key did not bring the keyboard to "Reveal secret" within twelve presses');
  const hovered = await visit.tab.evaluate(`document.getElementById('reveal').matches(':hover')`);
  check(hovered, 'the pointer is not over "Reveal secret"');
  return { visit, item, text, time: visit.tab.untouched('a link stood on the reveal page and nobody had clicked "Reveal secret"') };
}

/** b, second part: nothing was asked for while nobody clicked; then the click brings the secret. */
async function leftAlone(devtools, site, left) {
  const { visit, text, time } = left;
  await untilClockOrGone(time.since + LEFT_ALONE * 1000, `the ${LEFT_ALONE} seconds for which a link is left alone`);
  const sat = (performance.now() - time.since) / 1000;
  const page = await readRevealPage(visit.tab);
  visit.page = page;
  const sent = visit.tab.requests().filter((request) => request.method !== 'GET' || pathOf(request.url)?.startsWith('/api/'));
  check(
    sent.length === 0,
    `the reveal page sent ${plural(sent.length, 'request')} to the API in ${sat.toFixed(0)} s, with the pointer over "Reveal secret" and the keyboard on it, and nobody clicked`,
  );
  // Not the API, and nothing else either.
  const asked = visit.tab.sentWhile(time);
  check(asked.length === 0, () => `the reveal page asked the network for something in the ${sat.toFixed(0)} s for which it was left alone: ${requestsNamed(asked, site.origin)}`);
  check(page.ready && !page.result && page.held === 0, `after ${sat.toFixed(0)} s without a click the reveal page no longer waits for one: it shows ${sentence(page.status)}`);
  let witness = 'E2E_ORIGIN: not compared with the log of the instance';
  if (site.instance) {
    // The server's own count: a request line for every reveal that a click of this run sent, and no other.
    const clicks = visits.filter((each) => each.clicked && each.tab.site === site).length;
    const lines = await requestLines(site.instance, REVEAL, clicks);
    check(lines === clicks, `the log of the instance has ${lines} requests to reveal, and ${plural(clicks, 'click')} on "Reveal secret" were made so far`);
    witness = `the log of the instance has no request to reveal but the ${clicks} that were clicked for`;
  }
  visit.looks.push(await addressOf(visit.tab, `after ${sat.toFixed(0)} s without a click`));
  visit.tab.over(time);
  const shown = await pressReveal(visit);
  wasShown(shown, 'the link that nobody clicked', SAYS.lastView, 'last');
  check(shown.text === text, `the click did not bring the text that this test sealed (${shown.text?.length} characters, sealed ${text.length})`);
  return `open for ${sat.toFixed(0)} s with the pointer over "Reveal secret" and the keyboard on it: nothing was asked for; ${witness}; then the click showed the text, which this test had sealed with node:crypto`;
}

/**
 * b, what nobody sends: a text is typed into the form of the create page, its first
 * characters key by key and the rest the way a paste enters text, the lifetime and the views
 * are chosen, and "Create link" is not clicked. In a second tab a file is chosen, and
 * "Create link" is not clicked either. Both tabs stay open while the run goes on. A page
 * that sends what stands in its form before anyone asks it to (as it is typed or chosen, or
 * some seconds later, the way a page that keeps drafts does) is found here.
 */
async function typeAndLeave(devtools, site, directories) {
  /** Opens the create page in a tab that stays, fills in its form, and leaves it at that. */
  const fillAndLeave = async (spec, purpose, standing) => {
    const tab = await openToStay(devtools, purpose, site);
    await openCreatePage(tab, site, { idle: true });
    const before = tab.log.mark();
    const label = await fillForm(tab, spec);
    // What filling the form in may already have set off is said first: it is the finding.
    const sent = tab.requests().filter((request) => request.at >= before && !isChromesIconRequest(request));
    check(sent.length === 0, () => `the create page asked the network for something while its form was filled in, and nobody clicked "Create link": ${requestsNamed(sent, site.origin)}`);
    return { tab, spec, label, time: tab.untouched(`${standing} stood in the form of the create page and nobody had clicked "Create link"`) };
  };
  const place = 'the draft that is typed and left unsent';
  const keyed = hidden.canary(`the text of ${place}`);
  const text = { ...textItem(place, `${keyed} typed key by key, and then this was pasted \u00e4\u4e2d\n`, SHORT, 'once'), keyed: keyed.length };
  const typed = await fillAndLeave(text, 'the create page with a text that nobody sends', 'a text');
  const file = fileItem('the file that is chosen and never sent', directories.files, 'unsent.bin', 'unsent.bin', 3 * KIB + 5, SHORT, 'once');
  const chosen = await fillAndLeave(file, 'the create page with a file that nobody sends', 'a file');
  return { ...typed, chosen };
}

/** The number of items that an instance of this test stored and that this test does not know of, by their sizes. */
function storedUnknown(site) {
  const known = stored.filter((item) => item.site === site).map((item) => item.bytes);
  let unknown = 0;
  for (const line of site.instance.events('secret_created')) {
    const at = known.indexOf(line.size);
    if (at < 0) unknown += 1;
    else known.splice(at, 1);
  }
  return unknown;
}

/**
 * b, second part: nothing left the create page while the text stood in its form; the form
 * still holds it; then the click on "Create link" uploads it, sealed like every other item,
 * and its link shows the text.
 */
async function typedAndLeft(devtools, site, left) {
  const { tab, spec, label, time, chosen } = left;
  await untilClockOrGone(chosen.time.since + LEFT_ALONE * 1000, `the ${LEFT_ALONE} seconds for which a text and a file are left in the form`);
  const sat = (performance.now() - chosen.time.since) / 1000;
  const read = (from) =>
    from.evaluate(`(() => { ${SHOWN} const files = document.getElementById('secret-file').files; return {
      text: document.getElementById('secret-text').value, files: files.length, size: files.length > 0 ? files[0].size : null,
      form: shown('compose') && !document.getElementById('compose').disabled,
      result: shown('result'), failed: ${isError}, status: document.getElementById('status').textContent,
    }; })()`);
  const page = await read(tab);
  const other = await read(chosen.tab);
  // After those trips to the pages and back: what the pages have sent is in by now.
  for (const [each, standing] of [[left, 'a text'], [chosen, 'a file']]) {
    const sent = each.tab.sentWhile(each.time);
    check(sent.length === 0, () => `the create page asked the network for something in the ${sat.toFixed(0)} s for which ${standing} stood in its form and nobody clicked "Create link": ${requestsNamed(sent, site.origin)}`);
    const early = each.tab.requests().filter((request) => request.method !== 'GET');
    check(early.length === 0, () => `the create page with ${standing} in its form sent ${requestsNamed(early, site.origin)} before anyone clicked "Create link"`);
  }
  let witness = 'E2E_ORIGIN: not compared with what the instance stored';
  if (site.instance) {
    const unknown = storedUnknown(site);
    check(unknown === 0, `the instance stored ${plural(unknown, 'item')} that this test does not know of, while a text and a file stood in the form of the create page and nobody had clicked "Create link"`);
    witness = `the instance stored no item but the ${stored.filter((item) => item.site === site).length} that this test knows of`;
  }
  check(!page.result && !page.failed && page.form, () => `after ${sat.toFixed(0)} s without a click the create page no longer offers its form: it shows ${sentence(page.status)}`);
  check(page.text === spec.text, `after ${sat.toFixed(0)} s the form no longer holds the text as it was typed (${page.text.length} characters, typed ${spec.text.length})`);
  // The file stays where it is, to the end: it is in its field when its tab is closed.
  check(!other.result && !other.failed && other.form, () => `after ${sat.toFixed(0)} s without a click the create page with the file no longer offers its form: it shows ${sentence(other.status)}`);
  check(other.files === 1 && other.size === chosen.spec.file.bytes.length, `after ${sat.toFixed(0)} s the file field holds ${other.files} files, of ${other.size} bytes: the file of ${chosen.spec.file.bytes.length} bytes was chosen`);
  tab.over(time);
  const made = await pressCreate(tab, site, spec, label);
  check(made.refused === undefined, () => `${spec.place} was not stored: the create page shows ${sentence(made.refused)}`);
  await withTabs(devtools, async (open) => {
    const visit = await openLink(open, site, made, 'the link of the text that was left unsent');
    const shown = await pressReveal(visit);
    wasShown(shown, 'the link of the text that was left unsent', SAYS.lastView, 'last');
    check(shown.text === spec.text, `the link does not show the text that was typed (${shown.text?.length} characters, typed ${spec.text.length})`);
  });
  // And a text that is never sent at all: typed into the form once more, and still there
  // when the tab is closed. A page that sends what is in its form as it is left has stored
  // an item that this test does not know of, and has sent a request that DevTools does not
  // tell of: check b finds the one in the log of the instance, and the last check of the run
  // the other in Chrome's own log of the network.
  await tab.click('new-secret', 'the button "Create another"');
  await tab.until(`shown('compose') && !document.getElementById('compose').disabled && !shown('result')`, 'the form to come back');
  const never = secretText('the draft that is in the form when its tab is closed', ' never sent');
  await tab.click('secret-text', 'the text field');
  await tab.insert(never);
  const held = await tab.evaluate(`document.getElementById('secret-text').value`);
  check(held === never, `the text field does not hold the second text as it was typed (${held.length} characters, typed ${never.length})`);
  return (
    `a text in the form for ${sat.toFixed(0)} s, ${spec.keyed} characters typed key by key and ${spec.text.length - spec.keyed} pasted, and a file of ${chosen.spec.file.bytes.length} bytes in the form of another tab: nothing was asked for; ${witness}; ` +
    'then the click uploaded the text, sealed, and its link showed it; the file, and another text, are in their forms when the tabs are closed'
  );
}

/**
 * c, the pages that stayed open: each was left alone with what it showed (see keep()) while
 * the run went on and waited for j. A page that waits a moment before it puts the link back
 * into its address, or sends something off, has done so by now: every page has to show what
 * it showed, at the address it had, and to have asked the network for nothing.
 */
async function keptPagesLater() {
  // Every page that stayed is given its time and is looked at, however few they are.
  if (kept.length > 0) {
    const latest = Math.max(...kept.map((each) => each.time.since));
    await untilClockOrGone(latest + LEFT_ALONE * 1000, `the ${LEFT_ALONE} seconds for which a page stays open after it has shown what it shows`);
  }
  const findings = new Findings();
  let least = Infinity;
  for (const each of kept) {
    const sat = (performance.now() - each.time.since) / 1000;
    least = Math.min(least, sat);
    let wrong;
    try {
      wrong = await each.again(sat);
    } catch (error) {
      if (!(error instanceof Failure)) throw error;
      wrong = [error.message];
    }
    // After the look, which was a trip to the page and back: what the page has sent is in by now.
    const sent = each.tab.sentWhile(each.time);
    if (sent.length > 0) wrong.unshift(`the page asked the network for something while nobody touched it: ${requestsNamed(sent, each.tab.site.origin)}`);
    for (const problem of wrong) findings.add(`${each.what}, ${sat.toFixed(0)} s later`, problem);
  }
  findings.none();
  check(kept.length >= 3, `only ${plural(kept.length, 'page')} stayed open after the check that used it: too few to say`);
  const reveals = kept.filter((each) => visits.some((visit) => visit.tab === each.tab)).length;
  return (
    `${kept.length} pages stayed open and untouched for ${least.toFixed(0)} s or more, ${reveals} reveal pages and ${kept.length - reveals} others (the create page with a link, the generator with a password): ` +
    'each shows what it showed, at the address it had, with nothing in history.state or window.name, and none asked the network for anything'
  );
}

/** f: three views. */
async function threeViews(devtools, site) {
  const place = 'the secret with three views';
  const text = secretText(place);
  return withTabs(devtools, async (open) => {
    const item = await createSecret(await open('the create page', site), site, textItem(place, text, SHORT, 3));
    const views = [
      ['the first of three views', SAYS.viewsLeft(2), 'count'],
      ['the second of three views', SAYS.viewsLeft(1), 'count'],
      ['the third of three views', SAYS.lastView, 'last'],
    ];
    for (const [what, notice, state] of views) {
      // The tab of the first view stays open when this check is over, with a secret that has views left (see keep()).
      const first = what === views[0][0];
      const visit = await openLink(first ? (purpose, of) => openToStay(devtools, purpose, of) : open, site, item, what);
      const shown = await pressReveal(visit);
      wasShown(shown, what, notice, state);
      check(shown.text === text, `${what} does not show the text that was typed (${shown.text?.length} characters, typed ${text.length})`);
      if (first) await keepRevealPage(visit, 'a secret with views left stood on the reveal page');
      else await visit.tab.close();
    }
    return `"${SAYS.viewsLeft(2)}", "${SAYS.viewsLeft(1)}", then the last view; the tab of the first view stays open`;
  });
}

/** g: views without a limit, until the expiry. */
async function unlimitedViews(devtools, site) {
  const place = 'the secret with unlimited views';
  const text = secretText(place);
  return withTabs(devtools, async (open) => {
    const item = await createSecret(await open('the create page', site), site, textItem(place, text, SHORT, 'unlimited'));
    // The moment the item expires, on the clock that the browser also reads.
    const expiry = Date.now() - (performance.now() - item.storedAt) + SHORT * 1000;
    // Both tabs stay open when this check is over (see keep()): the first with a secret that
    // stays available, the second with the same secret after "Destroy now".
    const stay = (purpose, of) => openToStay(devtools, purpose, of);
    let last = null;
    for (const what of ['the first view of the unlimited link', 'the second view of the unlimited link']) {
      const visit = await openLink(stay, site, item, what);
      const shown = await pressReveal(visit);
      wasShown(shown, what, SAYS.until, 'until');
      check(shown.text === text, `${what} does not show the text that was typed (${shown.text?.length} characters, typed ${text.length})`);
      // The time that the page names is the expiry, as this browser writes a date and a time
      // in its own language: the page adds the seconds that the server says are left to now.
      const named = SAYS.until.exec(shown.remaining)[1];
      const moments = [-3000, -2000, -1000, 0, 1000, 2000].map((shift) => expiry + shift);
      const written = await visit.tab.evaluate(
        `(() => { const format = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
          return ${JSON.stringify(moments)}.map((moment) => format.format(new Date(moment))); })()`,
      );
      check(written.includes(named), `${what}: the time until which the secret is said to stay is not its expiry, ${SHORT} seconds after it was stored`);
      if (last === null) await keepRevealPage(visit, 'a secret that stays available stood on the reveal page');
      last = visit;
    }
    // It is still there after two views, so it can be destroyed from the reveal page. That
    // also leaves nothing behind on the instance.
    last.tab.explain(DELETE, 'the click on "Destroy now" of the reveal page');
    await last.tab.click('destroy', 'the button "Destroy now" of the reveal page');
    await last.tab.until(`document.getElementById('remaining').dataset.state === 'destroyed' || ${isError}`, 'the answer to "Destroy now"');
    const after = await last.tab.evaluate(`(() => { ${SHOWN} return {
      status: document.getElementById('status').textContent, remaining: document.getElementById('remaining').textContent, destroy: shown('destroy'),
    }; })()`);
    check(after.status === SAYS.destroyedOnReveal && after.remaining === SAYS.destroyedNotice, () => `after "Destroy now" the reveal page shows ${sentence(after.status)}`);
    check(!after.destroy, 'the reveal page still offers "Destroy now" for a secret that is destroyed');
    const deleted = last.tab.posts(DELETE);
    check(deleted.length === 1 && deleted[0].status === 204, `"Destroy now" on the reveal page sent ${plural(deleted.length, 'request')}, answered ${deleted[0]?.status}`);
    check(deleted[0].body?.toString('utf8') === JSON.stringify({ id: item.id }), '"Destroy now" on the reveal page did not send the id of its link, and nothing else, in the body');
    last.looks.push(await addressOf(last.tab, 'after "Destroy now"'));
    await keepRevealPage(last, 'a secret stood on the reveal page after "Destroy now"');
    return 'both views say that the secret stays available until its expiry, and name that time; then destroyed from the reveal page; both tabs stay open';
  });
}

/** h: "Destroy now" on the result of a create. */
async function destroyNow(devtools, site) {
  const place = 'the secret that its sender destroys';
  return withTabs(devtools, async (open) => {
    const tab = await open('the create page', site);
    const item = await createSecret(tab, site, textItem(place, secretText(place), SHORT, 'once'));
    tab.explain(DELETE, 'the click on "Destroy now" of the create page');
    await tab.click('destroy', 'the button "Destroy now" of the create page');
    await tab.until(`!shown('result') || ${isError}`, 'the answer to "Destroy now"');
    const after = await tab.evaluate(`(() => { ${SHOWN} return {
      status: document.getElementById('status').textContent, failed: ${isError}, result: shown('result'),
      link: document.getElementById('link').value.length, form: shown('compose') && !document.getElementById('compose').disabled,
    }; })()`);
    check(!after.failed && after.status === SAYS.destroyedOnCreate, () => `after "Destroy now" the create page shows ${sentence(after.status)}`);
    check(!after.result && after.link === 0 && after.form, 'after "Destroy now" the create page still shows the link, or does not offer its form again');
    const deleted = tab.posts(DELETE);
    check(deleted.length === 1 && deleted[0].status === 204, `"Destroy now" sent ${plural(deleted.length, 'request')}, answered ${deleted[0]?.status}`);
    check(deleted[0].body?.toString('utf8') === JSON.stringify({ id: item.id }), '"Destroy now" did not send the id of its link, and nothing else, in the body');

    const visit = await openLink(open, site, item, 'the link of the destroyed secret');
    visit.tab.allow(404, REVEAL);
    wasGone(await pressReveal(visit), 'the link of the destroyed secret');
    return 'the create page confirms it and offers its form again; the link then shows the "gone" message';
  });
}

/** l, first half: the password generator. */
async function generator(devtools, site) {
  // The tab stays open when this check is over, with the password that it shows (see keep()).
  const tab = await openToStay(devtools, 'the generator page', site);
  await tab.load(`${site.origin}/generate`, { what: 'the generator page', idle: true });
  await tab.until(`!document.getElementById('regenerate').disabled || shown('unsupported')`, 'the generator');
  const read = () =>
    tab.evaluate(`({
      password: document.getElementById('password').value, length: document.getElementById('length').value,
      slider: document.getElementById('length-slider').value, status: document.getElementById('status').textContent,
      sets: ['lower', 'upper', 'digits', 'symbols'].filter((name) => document.getElementById('set-' + name).checked),
    })`);
  /** Holds a password to have the length and the sets that the page stands on. */
  const holds = (seen, length, sets, when) => {
    if (seen.password.length >= 12) hidden.hide('a generated password', seen.password);
    check(seen.length === String(length) && seen.slider === String(length), `${when}, the length field and the slider do not both stand on ${length}`);
    check(seen.sets.join(' ') === sets.join(' '), `${when}, the chosen sets are not ${sets.join(', ')}`);
    const characters = Array.from(seen.password);
    check(characters.length === length, `${when}, the password has ${characters.length} characters, not ${length}`);
    const all = sets.map((name) => CHARACTER_SETS[name]).join('');
    check(characters.every((character) => all.includes(character)), `${when}, the password has a character that is in none of the chosen sets`);
    for (const name of sets) {
      check(characters.some((character) => CHARACTER_SETS[name].includes(character)), `${when}, the password has no character of the chosen set "${name}"`);
    }
  };

  const first = await read();
  holds(first, 20, ['lower', 'upper', 'digits', 'symbols'], 'as the page opens');

  // The length, typed; the sets, clicked away.
  await tab.click('length', 'the length field');
  await tab.selectAll();
  await tab.insert('37');
  await tab.click('set-lower', 'the choice "Lowercase letters"');
  await tab.click('set-symbols', 'the choice "Symbols"');
  const chosen = await read();
  holds(chosen, 37, ['upper', 'digits'], 'with 37 characters of uppercase letters and digits chosen');

  await tab.click('regenerate', 'the button "Regenerate"');
  const again = await read();
  holds(again, 37, ['upper', 'digits'], 'after "Regenerate"');
  check(again.password !== chosen.password, '"Regenerate" left the password as it was');

  // The length, chosen on the slider: a click in its middle.
  await tab.click('length-slider', 'the slider for the length');
  const slid = await read();
  check(/^[0-9]{1,3}$/.test(slid.length) && slid.length !== '37', 'a click on the slider did not change the length');
  holds(slid, Number(slid.length), ['upper', 'digits'], 'with the length chosen on the slider');

  // A password is made in the page and stays there.
  const sent = tab.requests().filter((request) => request.method !== 'GET');
  check(sent.length === 0, `the generator page sent ${plural(sent.length, 'request')} that is not a GET`);
  await keepPage(tab, 'a password stood on the generator page', '/generate', 'the generator page', generatorPageAsText);
  return `20 characters of all four sets at first; 37 and then ${slid.length} of uppercase letters and digits as chosen; the tab stays open`;
}

/** l, second half: what /about says of the instance. */
async function aboutPage(devtools, site) {
  const { config } = site;
  return withTabs(devtools, async (open) => {
    const tab = await open('the about page', site);
    await tab.load(`${site.origin}/about`, { what: 'the about page', idle: true });
    await tab.until(`shown('instance-facts') || shown('instance-error')`, 'the facts of the instance on the about page');
    const facts = await tab.evaluate(`(() => { ${SHOWN} const text = (id) => document.getElementById(id).textContent; return {
      loaded: shown('instance-facts'), size: text('fact-size'), lifetime: text('fact-lifetime'), views: text('fact-views'),
      version: shown('fact-version-row') ? text('fact-version') : null, assets: shown('fact-assets-row') ? text('fact-assets') : null,
      withAddress: shown('records-with-ip'), withoutAddress: shown('records-without-ip'),
    }; })()`);
    check(facts.loaded, 'the about page could not load the settings of the instance');

    const largest = largestContent(config.max_bytes);
    const size = sizeShown(facts.size);
    check(size !== null && size.low <= largest && largest < size.high, () => `the largest secret on the about page, ${sayable(facts.size)}, is not what max_bytes allows (${largest} bytes)`);
    const lifetime = durationShown(facts.lifetime);
    check(
      lifetime !== null && lifetime.low <= config.ttl.max && config.ttl.max < lifetime.high,
      () => `the longest lifetime on the about page, ${sayable(facts.lifetime)}, is not the one of the config (${config.ttl.max} seconds)`,
    );
    const views = Math.min(config.reads.max, 254);
    check(
      facts.views === (config.reads.unlimited ? `${views}, or unlimited until the link expires` : String(views)),
      () => `the views on the about page, ${sayable(facts.views)}, are not those of the config (${views}, unlimited: ${config.reads.unlimited})`,
    );
    check(
      facts.withAddress === config.logs_client_ip && facts.withoutAddress === !config.logs_client_ip,
      'the about page does not say whether this instance records addresses as the config says it',
    );
    // The version and the fingerprint: of the binary itself where there is one to ask.
    const { version, assets } = site.printed ?? config;
    const source = site.printed ? '--version' : `GET ${CONFIG}`;
    check(facts.version === version, `the version on the about page is not the one that ${source} gives`);
    check(facts.assets !== null && /^[0-9a-f]{64}$/.test(facts.assets), 'the about page shows no fingerprint of 64 hex characters');
    check(facts.assets === assets, `the fingerprint of the pages on the about page is not the one that ${source} gives`);
    const sent = tab.requests().filter((request) => request.method !== 'GET');
    check(sent.length === 0, `the about page sent ${plural(sent.length, 'request')} that is not a GET`);
    return `${facts.size}, ${facts.lifetime}, ${views} views; version ${version} and the fingerprint as ${site.printed ? '--version prints them' : `${source} gives them (E2E_ORIGIN: there is no binary to ask)`}`;
  });
}

/**
 * k: on an instance whose hourly allowance for uploads is one upload of the largest size, a
 * first upload is stored and a second one of nearly the largest size is refused with 429. The
 * server decides that from the head of the request, while the megabytes of the body are on
 * their way, and takes the body off the connection before it answers, so that the answer
 * reaches the client instead of a broken connection.
 *
 * Two things are held. What the user sees: the page shows the sentence for rate_limited with
 * the time to wait, not the sentence for a server that could not be reached. And the server's
 * own account: its log notes the refusal when it is decided, and its request line counts every
 * byte of the body as taken. The second matters by itself: Chrome can often still read an
 * answer that is followed by a reset, and other clients cannot.
 */
async function refusalReachesTheUser(devtools, binary, directories, sites) {
  const name = 'the instance with a small ST_UPLOAD_BYTES_PER_HOUR';
  const instance = await startInstance(binary, { ST_UPLOAD_BYTES_PER_HOUR: String(10 * MIB) }, { name });
  try {
    const site = await siteAt({ origin: instance.origin, main: false, instance, name }, name);
    sites.push(site); // Check m looks at what the browser holds for this origin too.
    check(instance.startup.upload_bytes_per_hour === site.config.max_bytes, `${name} does not allow exactly one upload of the largest size an hour`);
    // The first upload takes a megabyte of the allowance. What is left is too little for the
    // second one for the next minutes, however slowly this test goes on: the allowance comes
    // back at 10 MiB an hour.
    const first = fileItem('the first upload', directories.files, 'first.bin', 'first.bin', MIB, SHORT, 'once');
    const size = largestContent(site.config.max_bytes) - KIB;
    const second = fileItem('the upload over the limit', directories.files, 'second.bin', 'second.bin', size, SHORT, 'once');
    check(second.blobBytes > site.config.max_bytes - first.blobBytes, 'test bug: the second upload fits the allowance that the first one leaves');

    const detail = await withTabs(devtools, async (open) => {
      const tab = await open(`the create page of ${name}`, site);
      await createSecret(tab, site, first, { idle: true });
      await tab.click('new-secret', 'the button "Create another"');
      await tab.until(`shown('compose') && !document.getElementById('compose').disabled && !shown('result')`, 'the form to come back');

      const label = await fillForm(tab, second);
      const mark = instance.mark();
      tab.allow(429, CREATE);
      const began = performance.now();
      const made = await pressCreate(tab, site, second, label, { patience: 120_000 });
      check(made.refused !== undefined, 'the upload over the limit was stored');
      const took = Math.round(made.shownAt - began);
      check(made.refused !== SAYS.network, 'the page reports a broken connection for the upload over the limit: the answer of the server did not reach it');
      check(SAYS.rateLimited.test(made.refused), () => `the page does not show the message for rate_limited with the time to wait: it shows ${sentence(made.refused)}`);
      check(made.status === 429, `Chrome got the status ${made.status} for the upload over the limit, not 429`);
      // Where the instance serves TLS itself, the megabytes went up, and the refusal came
      // back, over a connection that Chrome calls secure.
      const overTls = site.origin.startsWith('https:');
      if (overTls) {
        check(
          made.security === 'secure' && (made.tls === 'TLS 1.3' || made.tls === 'TLS 1.2'),
          `the refusal of the upload over the limit did not come over TLS 1.3 or 1.2 on a connection that Chrome calls secure (it calls it ${word(made.security)})`,
        );
        // Which certificate that connection had, "secure" does not say (see notAsGiven()).
        // The page of this instance came with the one that the instance was given, byte for
        // byte. Of a connection that brought no page Chrome keeps no certificate, and says
        // only what stands in it: that has to be what it says of the certificate of the page.
        const noted = tab.lastServed;
        const wrong = notAsGiven(noted, `the create page of ${name}`);
        check(wrong === null, () => wrong);
        check(
          made.presented !== null && made.presented === noted.described,
          'the refusal of the upload over the limit came over a connection with another certificate than the page that sent the upload: ' +
            'Chrome says other things of it (whom it is for, who issued it, or from when to when it is valid)',
        );
      }
      const page = await tab.evaluate(`(() => { ${SHOWN} return { form: shown('compose') && !document.getElementById('compose').disabled, busy: shown('progress') }; })()`);
      check(page.form && !page.busy, 'after the refusal the form cannot be used again');

      // The server's own account: refused by the limit for uploads, which it notes when it
      // decides, and then the whole body taken off the connection before the answer went out.
      const limited = await instance.waitForLine((json) => json?.event === 'rate_limited' && json.limit === 'upload', {
        from: mark,
        what: 'a rate_limited line for an upload',
      });
      const line = await instance.waitForLine((json) => json?.event === 'request' && json.route === CREATE && json.status === 429, {
        from: mark,
        what: 'the request line of the refused upload',
      });
      check(line.json.error === 'rate_limited' && limited.index < line.index, 'the log does not show the upload refused as rate_limited before it was answered');
      check(
        line.json.bytes_in === second.blobBytes,
        `the server took ${line.json.bytes_in} bytes of the refused upload off the connection; the browser sent ${second.blobBytes}`,
      );
      const how = overTls ? `, over ${made.tls} with the instance itself, which presented the certificate of E2E_TLS_CERT` : '';
      return `the second upload, ${second.blobBytes} bytes, got 429 after ${took} ms with all of its bytes taken${how}; the page shows the message for rate_limited`;
    });
    // Its tab is closed, and everything it was asked is in: the instance's own account of
    // the two uploads, and of nothing else.
    await logHasWhatWasAsked(devtools, site);
    return detail;
  } finally {
    await instance.stop().catch(() => {});
  }
}

/** j, second part: the item of the start, after its 60 seconds. */
async function expired(devtools, site, item) {
  // Half a second past the 60: the server counted from before its answer, this test from after it.
  await untilClockOrGone(item.storedAt + LIFETIME * 1000 + 500, `the end of the ${LIFETIME} seconds of the first item`);
  return withTabs(devtools, async (open) => {
    const visit = await openLink(open, site, item, 'the link of the expired item');
    visit.tab.allow(404, REVEAL);
    const shown = await pressReveal(visit);
    const age = (performance.now() - item.storedAt) / 1000;
    wasGone(shown, 'the link of the expired item');
    return `the "gone" message ${age.toFixed(1)} s after the item was stored with ${LIFETIME} seconds to live`;
  });
}

// ---------------------------------------------------------------------------------------------
// What holds across the whole run
// ---------------------------------------------------------------------------------------------

/**
 * What a check over the whole run found wrong, and where. The same finding in twenty tabs is
 * said once, with the number of places and the first of them.
 */
class Findings {
  #places = new Map();

  /** @param {string | null} where the tab or the link; null for what belongs to no place */
  add(where, what) {
    const places = this.#places.get(what) ?? [];
    if (where !== null) places.push(where);
    this.#places.set(what, places);
  }

  /** Fails with every kind of finding, one on a line, if there is any. */
  none() {
    const lines = Array.from(this.#places, ([what, places]) => {
      if (places.length === 0) return what;
      return places.length === 1 ? `${places[0]}: ${what}` : `${what} (${places.length} times, first: ${places[0]})`;
    });
    const most = 15;
    const said = lines.length > most ? [...lines.slice(0, most), `and ${lines.length - most} more kinds of finding`] : lines;
    check(lines.length === 0, () => said.join('\n      '));
  }
}

// Names for a message: a method and a path as a request had them, if they are among those
// that the pages and the API have. Anything else was made up by whoever sent the request.
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']);
const methodName = (method) => (METHODS.has(method) ? method : 'a method of its own');
const API_PATHS = new Set([CONFIG, CREATE, REVEAL, DELETE]);
const pathName = (path) => (path !== null && (API_PATHS.has(path) || isAsked(path)) ? path : 'another path');

/**
 * Requests of a tab, for a message: how many there are, and the method of the first and the
 * path that it went to at `origin`, the origin of the instance of that tab.
 */
function requestsNamed(requests, origin) {
  const [first] = requests;
  const to = first.url.startsWith(`${origin}/`) ? pathName(pathOf(first.url)) : 'an address that is not the instance\'s';
  return `${plural(requests.length, 'request')}, the first a ${methodName(first.method)} to ${to}`;
}

/** Whether Chrome reports `url` as a part of itself: a page cannot open or become such a thing. */
const ofChromeItself = (url) => /^(?:chrome|chrome-extension|chrome-untrusted|devtools):\/\//.test(url);

/** The targets that are neither tabs of this test nor parts of Chrome itself: [{id, target, opener}]. */
function foreignTargets(devtools) {
  const foreign = [];
  for (const [id, target] of devtools.targets) {
    if (devtools.ours.has(id) || devtools.baseline.has(id)) continue;
    // Chrome's own: its component extensions run service workers, which come and go.
    const own = target.openerId === null && target.parent === null && target.urls.length > 0 && target.urls.every(ofChromeItself);
    if (own) continue;
    const opener = tabs.find((tab) => tab.targetId === target.openerId) ?? target.parent ?? null;
    foreign.push({ id, target, opener });
  }
  return foreign;
}

/** Whether a session that Chrome attached by itself belongs to Chrome: what was there at the start, and its component extensions. */
function isChromesOwn(devtools, stranger) {
  const known = devtools.targets.get(stranger.targetId);
  if (devtools.baseline.has(stranger.targetId)) return true;
  return known !== undefined && known.openerId === null && known.parent === null && known.urls.length > 0 && known.urls.every(ofChromeItself);
}

const TARGET_KINDS = { page: 'window', worker: 'worker', service_worker: 'service worker', shared_worker: 'shared worker', iframe: 'frame' };
const targetKind = (type) => TARGET_KINDS[type] ?? 'target of another kind';

/** The number of request lines for `route` in the log of `instance`, once there are `atLeast`. */
async function requestLines(instance, route, atLeast) {
  // A request line is written when its answer has gone out: the last one may be a moment behind.
  const count = () => instance.events('request').filter((line) => line.route === route).length;
  while (count() < atLeast) {
    await instance.waitForLine(() => true, { from: instance.mark(), timeout: 5000, what: `the ${atLeast} request lines for ${route} (there are ${count()})` });
  }
  return count();
}

/**
 * The server's own account, for an instance of this test: its log has a request line for
 * every request to the API that this test saw a page send or sent itself, with the method,
 * the route and the status, and no other line; and it stored the items that this test knows
 * of, by their sizes, and no other. Whatever reached the API of the instance from a place
 * that this test does not watch would stand here, and so would every request that the
 * instance refused. A page or a file that it served would not: the instance writes no line
 * for those. Chrome's own log of the network has them, and the last check of the run reads it.
 */
async function logHasWhatWasAsked(devtools, site) {
  const { instance } = site;
  const count = (counts, key) => counts.set(key, (counts.get(key) ?? 0) + 1);
  const seen = new Map();
  let total = 0;
  const note = (method, path, status) => {
    // A page or an asset that was served has no line (plan, "Logging"). Of one whose answer
    // Chrome did not report, nothing can be said here: check m looks at what Chrome blocked.
    const quiet = (method === 'GET' || method === 'HEAD') && !path?.startsWith('/api/') && (status === null || status < 400);
    if (quiet) return;
    count(seen, `${methodName(method)} ${API_PATHS.has(path) ? path : 'another path'} ${status ?? 'unanswered'}`);
    total += 1;
  };
  // The instance is asked under its origin, and one that serves TLS itself also under a second
  // name (see secureByTls()): what was asked of it there stands in the same log.
  const origins = [site.origin, ...(site.also ?? [])];
  for (const session of [...tabs, ...devtools.strangers]) {
    for (const request of session.requests()) {
      if (origins.some((origin) => request.url.startsWith(`${origin}/`))) note(request.method, pathOf(request.url), request.status);
    }
  }
  for (const request of direct) if (request.site === site) note(request.method, request.path, request.status);

  // A request line is written when its answer has gone out: the last one may be a moment
  // behind. If the lines do not come, the comparison below says which are missing.
  const lines = () => instance.events('request');
  const patience = performance.now() + 5000;
  while (lines().length < total && performance.now() < patience && !instance.ended) {
    await instance.waitForLine(() => true, { from: instance.mark(), timeout: Math.max(1, patience - performance.now()), what: 'another line of the log' }).catch(() => {});
  }
  const logged = new Map();
  for (const line of lines()) count(logged, `${methodName(line.method)} ${API_PATHS.has(line.route) ? line.route : 'another path'} ${Number.isInteger(line.status) ? line.status : 'unanswered'}`);
  const findings = new Findings();
  for (const key of new Set([...seen.keys(), ...logged.keys()])) {
    const [inLog, bySight] = [logged.get(key) ?? 0, seen.get(key) ?? 0];
    if (inLog !== bySight) findings.add(null, `the log of the instance has ${plural(inLog, 'request line')} for "${key}", and this test saw or sent ${plural(bySight, 'such request')}`);
  }
  const sizes = (list) => list.slice().sort((a, b) => a - b).join(' ');
  const taken = instance.events('secret_created').map((line) => line.size);
  const known = stored.filter((item) => item.site === site).map((item) => item.bytes);
  if (sizes(taken) !== sizes(known)) {
    findings.add(null, `the instance stored ${plural(taken.length, 'item')} (${taken.reduce((sum, size) => sum + size, 0)} bytes), and this test knows of ${known.length} (${known.reduce((sum, size) => sum + size, 0)} bytes)`);
  }
  findings.none();
  return `${lines().length} request lines for the ${total} requests that this test saw or sent, and ${taken.length} items stored`;
}

/** b: no reveal request before the click, exactly one after it; no request that no click explains. */
async function nothingLeftEarly(devtools, site) {
  const findings = new Findings();
  const seen = visits.filter((visit) => visit.loaded);
  let clicks = 0;
  let requests = 0;
  for (const visit of seen) {
    const reveals = revealsOf(visit).length;
    requests += reveals;
    if (visit.before.reveals !== 0) {
      findings.add(visit.what, `the page had sent ${plural(visit.before.reveals, 'request')} to reveal before anyone clicked "Reveal secret"`);
    } else if (visit.before.api !== 0) {
      findings.add(visit.what, `the page had sent ${plural(visit.before.api, 'request')} to the API before anyone clicked`);
    } else if (visit.pointed && visit.pointed.reveals !== 0) {
      findings.add(visit.what, 'the page asked for the secret when the pointer came over "Reveal secret", before the button was pressed');
    }
    if (visit.clicked) clicks += 1;
    const expected = visit.clicked ? 1 : 0;
    if (visit.before.reveals === 0 && reveals !== expected) {
      findings.add(visit.what, `${plural(reveals, 'request')} to reveal by the time the tab was closed or went on to another link, after ${plural(expected, 'click')} on "Reveal secret"`);
    }
  }

  // Every tab: what is not a GET has a click of this test behind it, one request for one
  // click, in their order, and after the click. So nothing was sent as a text was typed or a
  // file was chosen, nothing by a page that was only opened, and nothing beside what a click
  // asked for.
  let explained = 0;
  for (const tab of tabs) {
    const sent = tab.requests().filter((request) => request.method !== 'GET');
    for (let nth = 0; nth < Math.max(sent.length, tab.explained.length); nth += 1) {
      const request = sent[nth];
      const reason = tab.explained[nth];
      if (!request) {
        findings.add(tab.purpose, `${reason.what} sent no request`);
      } else if (!reason) {
        findings.add(tab.purpose, `a ${methodName(request.method)} request to ${pathName(pathOf(request.url))} that no click of this test explains`);
      } else if (request.method !== 'POST' || pathOf(request.url) !== reason.path) {
        findings.add(tab.purpose, `a ${methodName(request.method)} request to ${pathName(pathOf(request.url))} where ${reason.what} explains a POST to ${reason.path}`);
      } else if (request.at < reason.from) {
        findings.add(tab.purpose, `a POST to ${reason.path} was sent before ${reason.what}`);
      } else {
        explained += 1;
      }
    }
  }
  for (const stranger of devtools.strangers) {
    if (isChromesOwn(devtools, stranger)) continue;
    const sent = stranger.requests().filter((request) => request.method !== 'GET').length;
    if (sent > 0) findings.add(stranger.parent?.purpose ?? null, `${plural(sent, 'request')} other than a GET came from a target that this test did not open`);
  }

  // Every tab that was left alone: a link that nobody clicked, a damaged link, a text or a
  // file in the form that nobody sent, a page that had shown what it shows. While nobody
  // touched it, it asked the network for nothing at all, not for a page or a file either;
  // and it was left alone for long enough to say so.
  let times = 0;
  let least = Infinity;
  for (const tab of tabs) {
    // What a page sends as it is left is for the last check of the run, which reads Chrome's
    // own log of the network. If DevTools tells of such a request, it is a finding here.
    const leaving = tab.sentAsItWasLeft();
    if (leaving.length > 0) findings.add(tab.purpose, `the page asked the network for something as it was left: ${requestsNamed(leaving, tab.site.origin)}`);
    for (const time of tab.alone) {
      times += 1;
      const sent = tab.sentWhile(time);
      if (sent.length > 0) findings.add(tab.purpose, `the page asked the network for something while ${time.what}: ${requestsNamed(sent, tab.site.origin)}`);
      if (time.until === null) {
        findings.add(tab.purpose, 'the tab that was left alone was never closed, so it was not looked at to its end');
        continue;
      }
      const lasted = (time.until - time.since) / 1000;
      least = Math.min(least, lasted);
      if (lasted < LEFT_ALONE) findings.add(tab.purpose, `the tab was left alone for ${lasted.toFixed(1)} s (${time.what}): that is less than the ${LEFT_ALONE} s after which this test says that a page keeps still`);
    }
  }
  findings.none();
  check(clicks >= 5, `only ${plural(clicks, 'visit')} to the reveal page got as far as the click: too few to say`);
  check(requests === clicks, `the browser sent ${plural(requests, 'request')} to reveal for ${plural(clicks, 'click')}`);
  check(times >= 5, `only ${plural(times, 'tab')} were left alone: too few to say`);
  let witness = 'E2E_ORIGIN: not compared with the log of the instance';
  if (site.instance) witness = `the log of the instance has ${await logHasWhatWasAsked(devtools, site)}`;
  return (
    `${seen.length} visits to the reveal page: nothing was asked of the API before a click, and each of the ${clicks} clicks sent one request; ` +
    `in ${tabs.length} tabs, each of the ${explained} requests that are no GET follows the click that explains it; ` +
    `${times} times a tab was left alone, for ${least.toFixed(0)} s or more, and asked the network for nothing; ${witness}`
  );
}

/** c: the fragment stays gone, and no request holds a key, an id out of place, or anything of a secret. */
function fragmentGone(devtools) {
  const findings = new Findings();
  const seen = visits.filter((visit) => visit.loaded);
  let looks = 0;
  // A look just after the answer says little: a page can wait a moment before it puts the
  // link back, and no tab used to stay open for longer than a second after its reveal. So
  // some stay (see keep()), and are looked at again when they have sat: `late` counts the
  // pages whose last look came at least LEFT_ALONE seconds after their answer was shown.
  let late = 0;
  for (const visit of seen) {
    const address = `${visit.tab.site.origin}/s`;
    if (visit.lookFailed || visit.looks.length < 2) findings.add(visit.what, 'the address could not be looked at a second time before the tab was closed');
    for (const look of visit.looks) {
      looks += 1;
      for (const wrong of wrongWithAddress(look, address, 'the reveal page', visit.looks[0].title)) findings.add(`${visit.what}, ${look.when}`, wrong);
    }
    const sat = visit.answeredAt === undefined ? 0 : (visit.looks.at(-1).at - visit.answeredAt) / 1000;
    if (sat >= LEFT_ALONE) late += 1;
    else if (kept.some((each) => each.tab === visit.tab)) findings.add(visit.what, `the tab was to stay open, and its last look came ${sat.toFixed(1)} s after the answer was shown: less than ${LEFT_ALONE} s`);
  }

  // Every request of every tab, and of whatever else Chrome attached to: its address as it
  // went out, the head that Chrome sent, and its body.
  let addresses = 0;
  let heads = 0;
  let ids = 0;
  let uploads = 0;
  const foreign = foreignTargets(devtools);
  // A part of Chrome itself (a component extension) is searched for the values of the run like
  // everything else, and held to nothing more: what it asks for is none of the pages' doing.
  const sessions = [
    ...tabs.map((tab) => ({ session: tab, where: tab.purpose, origin: tab.site.origin, chromes: false })),
    ...devtools.strangers.map((stranger) => ({ session: stranger, where: 'a target that this test did not open', origin: null, chromes: isChromesOwn(devtools, stranger) })),
  ];
  for (const { session, where, origin, chromes } of sessions) {
    for (const request of session.requests()) {
      if (ofChromeItself(request.url) || request.url.startsWith('data:')) continue;
      addresses += 1;
      const found = hidden.foundIn(request.url);
      // Behind the origin, which may have a long name of its own, nothing is as long as an
      // id or a key: the paths are short and fixed, and the address of a blob has dashes.
      const behind = origin !== null && request.url.startsWith(`${origin}/`) ? request.url.slice(origin.length) : request.url;
      if (found.length > 0) {
        findings.add(where, `a request address holds ${found[0]}`);
      } else if (!chromes && (/[0-9a-f]{32}/i.test(behind) || /[A-Za-z0-9_-]{43}/.test(behind))) {
        findings.add(where, 'a request address holds something that is as long as an id or a key');
      }
      if (chromes || (!request.hasBody && request.body === undefined)) continue;
      const path = pathOf(request.url);
      if (!Buffer.isBuffer(request.body)) {
        findings.add(where, `the body of a ${methodName(request.method)} request to ${pathName(path)} could not be read, so it was not looked at`);
        continue;
      }
      // Where an id belongs: alone in the body of a POST to reveal or delete.
      if (request.method === 'POST' && (path === REVEAL || path === DELETE)) {
        let id = null;
        try {
          const body = JSON.parse(request.body.toString('utf8'));
          if (Object.keys(body).join() === 'id' && typeof body.id === 'string' && request.body.toString('utf8') === JSON.stringify({ id: body.id })) id = body.id;
        } catch {
          // Reported below.
        }
        if (id !== null && knownIds.has(id)) ids += 1;
        else findings.add(where, `the body of a request to ${path} is not {"id": <the id of a link of this run>} and nothing else`);
        continue;
      }
      // Every other body is ciphertext, or should be: no key, no link, no id, no text of a
      // secret, no name and no content of a file is in it, in any written form or as bytes.
      uploads += 1;
      const held = hidden.foundInBytes(request.body);
      if (held.length > 0) findings.add(where, `the body of a ${methodName(request.method)} request to ${pathName(path)} holds ${held[0]}${held.length > 1 ? ` and ${held.length - 1} more of the values of this run` : ''}`);
    }
    for (const { headers } of session.events('Network.requestWillBeSentExtraInfo')) {
      heads += 1;
      const found = hidden.foundIn(Object.entries(headers ?? {}).map(([name, value]) => `${name}: ${value}`).join('\n'));
      if (found.length > 0) findings.add(where, `the head of a request holds ${found[0]}`);
    }
  }
  // A window that a page asked for, and whatever came of it: its address may be all it took.
  for (const tab of tabs) {
    for (const asked of tab.events('Page.windowOpen')) {
      const found = hidden.foundIn(String(asked.url));
      if (found.length > 0) findings.add(tab.purpose, `the address of a window that the page asked for holds ${found[0]}`);
    }
  }
  for (const { target, opener } of foreign) {
    for (const url of target.urls) {
      const found = hidden.foundIn(url);
      if (found.length > 0) findings.add(opener?.purpose ?? null, `the address of a ${targetKind(target.type)} that this test did not open holds ${found[0]}`);
    }
  }
  findings.none();
  check(seen.length >= 5, `only ${plural(seen.length, 'link')} were opened: too few to say`);
  check(late >= 3, `only ${plural(late, 'reveal page')} stayed open for ${LEFT_ALONE} s after the answer was shown: too few to say that the fragment stays gone`);
  check(knownIds.size >= 5 && ids >= 5, `only ${ids} requests carried an id: too few to say`);
  check(uploads >= 5, `only ${plural(uploads, 'upload')} were looked into: too few to say`);
  return (
    `${seen.length} links opened, the address looked at ${looks} times (once loaded, after the click, after a download, after "Destroy now", when the tab was closed; ` +
    `for ${late} pages the last look came ${LEFT_ALONE} s or more after the answer was shown): ` +
    'always /s without a fragment, in location.href, for the tab and in the history, with nothing in history.state, window.name or the title; ' +
    `none of ${addresses} request addresses and ${heads} request heads holds a key or an id of the ${knownIds.size} links; ${ids} ids went in request bodies; ` +
    `the ${uploads} other request bodies hold no key, link, id, text or file content, and what the create pages uploaded opened with node:crypto under ${ivsOfTheRun.size} different IVs`
  );
}

/**
 * m, the scripts of one tab: {counted, isolated, wrong}.
 *
 * What ran in the world of a page is a module of the pages or an expression of this test.
 * Every other script that Chrome tells of there is wrong, and `wrong` has a sentence for
 * each: an inline script, text that was evaluated, a script from another address, a script
 * under /assets/ that is not a module. The first three are what the Content-Security-Policy
 * of the pages forbids: here they are looked for from the other side, among what ran (as far
 * as Chrome tells of it, see Tab.scripts()). `counted` is the number of scripts that were
 * held to this, without the expressions of this test.
 *
 * An expression of this test is known by the address that the tab gave it (Tab.evaluate()),
 * and it comes once. The beginning of such an address is not enough: text that a page
 * evaluates can give itself any address (a "sourceURL" comment). A script under an address
 * of this kind that the tab did not give, or that comes a second time, is held and is wrong.
 *
 * A script that ran in an isolated world is not held to it: no page can put a script there
 * (see Tab.scripts()), so it says nothing about the pages, and a browser that runs scripts of
 * its own in every page would fail every run. Such scripts are not passed over in silence
 * either: `isolated` is their number, and check m says it. Only a script that is known to be
 * in an isolated world is left out. Where Chrome does not say clearly in which world a script
 * ran, the script is held like one of the page, and the sentence about it says so.
 */
function scriptsThatRan(tab) {
  const { origin } = tab.site;
  const ran = { counted: 0, isolated: 0, wrong: [] };
  const own = new Set(); // the addresses of this test's own expressions that have come
  for (const script of tab.scripts()) {
    if (script.world === 'isolated') {
      ran.isolated += 1;
      continue;
    }
    if (tab.given.has(script.url) && !own.has(script.url)) {
      own.add(script.url);
      continue;
    }
    ran.counted += 1;
    const module = script.url.startsWith(`${origin}/assets/`) && /^[a-z0-9-]+\.mjs$/.test(script.url.slice(`${origin}/assets/`.length));
    if (module && script.isModule === true) continue;
    let kind = 'a script from an address that is not a module under /assets/';
    if (script.url === '') kind = 'a script without an address (text that was evaluated)';
    else if (script.url.startsWith(OWN_SCRIPTS)) kind = 'a script that gives itself the address of an expression of this test';
    else if (PAGES.has(pathOf(script.url)) && script.url.startsWith(`${origin}/`)) kind = `a script inside the page at ${pathOf(script.url)} (inline)`;
    else if (module) kind = 'a script under /assets/ that is not a module';
    ran.wrong.push(`${kind} ran${script.world === null ? ", in a world that Chrome describes neither as the page's own nor as an isolated one" : ''}`);
  }
  return ran;
}

/** m: what the browser noticed, where the requests went, what ran, what is stored. */
async function acrossTheRun(devtools, sites) {
  const findings = new Findings();
  const counted = { requests: 0, answered: 0, pages: 0, certificates: 0, described: 0, scripts: 0, isolated: 0, refusals: 0, ignored: 0, stores: 0, own: 0 };

  // Where the instances serve TLS themselves: what Chrome says of the certificate that they
  // were given (see certificateDescribed()), taken from the pages for which it was served
  // that certificate, byte for byte. Every answer comes over a connection of its own, and
  // Chrome keeps the certificate of a page only: of the certificate of every other answer
  // it has to say the same.
  const asGiven = new Set();
  for (const tab of tabs) {
    if (tab.site.servesTls !== true) continue;
    for (const noted of tab.served.values()) {
      if (noted.described !== null && isAsGiven(noted)) asGiven.add(noted.described);
    }
  }

  for (const tab of tabs) {
    const { origin } = tab.site;
    const where = tab.purpose;
    const requests = tab.requests();
    counted.requests += requests.length;

    for (const call of tab.events('Runtime.consoleAPICalled')) {
      const text = (call.args ?? []).map((argument) => argument.value ?? argument.description ?? '').join(' ');
      findings.add(where, `the page wrote to the console (${word(call.type)}): ${sayable(text)}`);
    }
    for (const thrown of tab.events('Runtime.exceptionThrown')) {
      const details = thrown.exceptionDetails ?? {};
      findings.add(where, `an exception that nothing caught: ${sayable(details.exception?.description ?? details.text ?? '')}`);
    }
    for (const { entry } of tab.events('Log.entryAdded')) {
      // Chrome notes every request that was answered with an error. Those that a check
      // expected are no finding; each expectation stands for one of them.
      const request = entry.source === 'network' ? requests.find((each) => each.id === entry.networkRequestId) : undefined;
      const expected = request && tab.allowed.find((allowed) => !allowed.seen && allowed.status === request.status && allowed.path === pathOf(request.url));
      if (expected) {
        expected.seen = true;
        counted.refusals += 1;
      } else if (tab.site.insecure === true && HEADER_IGNORED_WITHOUT_A_SECURE_CONTEXT.test(entry.text)) {
        // Chrome's own word that the page is no secure context, where check o asked for
        // a page that is none.
        counted.ignored += 1;
      } else {
        findings.add(where, `the browser's log has an entry (${word(entry.level)}, from ${word(entry.source)}): ${sayable(entry.text)}`);
      }
    }
    for (const { issue } of tab.events('Audits.issueAdded')) {
      const policy = issue.details?.contentSecurityPolicyIssueDetails;
      const more = policy ? ` (${word(policy.violatedDirective)}, ${word(policy.contentSecurityPolicyViolationType)})` : '';
      findings.add(where, `Chrome raised the issue ${word(issue.code)}${more}`);
    }
    for (const dialog of tab.events('Page.javascriptDialogOpening')) {
      findings.add(where, `the page opened a dialog (${word(dialog.type)})`);
    }
    // No page of the instance opens a window, whatever came of the attempt.
    for (const asked of tab.events('Page.windowOpen')) {
      let to = 'an address that is no URL';
      try {
        to = sayable(new URL(asked.url).origin);
      } catch {
        // Said above.
      }
      findings.add(where, `the page asked the browser for a new window, at ${to}`);
    }
    for (const kind of ['Network.webSocketCreated', 'Network.webTransportCreated']) {
      if (tab.events(kind).length > 0) findings.add(where, `the page opened a connection that is no HTTP request (${kind === 'Network.webSocketCreated' ? 'a WebSocket' : 'a WebTransport session'})`);
    }

    for (const request of requests) {
      // A download of the reveal page is the one request that is not to the server: it reads
      // the page's own blob.
      const toInstance = request.url.startsWith(`${origin}/`);
      if (!toInstance && !request.url.startsWith(`blob:${origin}/`)) {
        let other = 'an address that is no URL';
        try {
          other = sayable(new URL(request.url).origin);
        } catch {
          // Said above.
        }
        findings.add(where, `a request went to ${other}, not to the instance${request.failure?.blocked ? ` (the browser blocked it: ${word(request.failure.blocked)})` : ''}`);
      } else if (request.failure?.blocked) {
        findings.add(where, `the browser blocked a request to the instance (${word(request.failure.blocked)})`);
      } else if (toInstance) {
        // Every request of a page goes to the instance and gets its answer from there. One that
        // fails or is given up, or that something else answers, is none that the pages make;
        // and it can stand in DevTools' account without standing in Chrome's log of the
        // network, where the last check of the run counts the one against the other.
        if (request.failure) findings.add(where, `a request to the instance failed or was given up (${netError(request.failure.text)})`);
        else if (request.status === null) findings.add(where, 'a request to the instance was not answered by the time the tab was closed');
        else if (request.answeredBy !== null) findings.add(where, `a request to the instance was answered ${request.answeredBy}, not by the instance`);
        else {
          counted.answered += 1;
          // With no page that came with the certificate of the file there is nothing to hold
          // the other answers to: the pages are findings then, each of them (below).
          if (tab.site.servesTls === true && asGiven.size > 0) {
            const said = request.presented ?? null;
            if (said === null) {
              findings.add(where, 'Chrome says nothing of the certificate of a connection that brought an answer of the instance');
            } else if (!asGiven.has(said)) {
              findings.add(
                where,
                'an answer of the instance came over a connection with another certificate than the one that the instance was given: ' +
                  'Chrome says other things of it than of the certificate of the pages (whom it is for, who issued it, or from when to when it is valid)',
              );
            } else {
              counted.described += 1;
            }
          }
        }
      }
      // What a page reads, it reads from a path that the pages have a reason to ask for, as it is.
      if (toInstance && request.method === 'GET') {
        const url = new URL(request.url);
        if (!isAsked(url.pathname)) findings.add(where, 'a GET went to a path that no page of the instance has a reason to ask for');
        else if (url.search !== '') findings.add(where, `a GET to ${url.pathname} carries a query string`);
      }
      if (request.type === 'Document' && request.status !== null) {
        counted.pages += 1;
        const path = pathOf(request.url);
        const page = PAGES.has(path) ? path : 'another path';
        const policy = request.headers['content-security-policy'];
        if (policy !== CONTENT_SECURITY_POLICY) {
          findings.add(where, `the page at ${page} came with ${policy === undefined ? 'no Content-Security-Policy' : `another Content-Security-Policy than the plan's (${policy.length} characters, not ${CONTENT_SECURITY_POLICY.length})`}`);
        }
        if (origin.startsWith('https:') && request.security !== 'secure') findings.add(where, `Chrome does not call the connection for the page at ${page} secure`);
        if (tab.site.servesTls === true) {
          // An instance that serves TLS itself sends Strict-Transport-Security with every answer
          // (tests/e2e.mjs holds that on the wire): the browser was given it with every page.
          const transport = request.headers['strict-transport-security'];
          if (transport === undefined) {
            findings.add(where, `the page at ${page} came without Strict-Transport-Security: ${STRICT_TRANSPORT_SECURITY}, from an instance that serves TLS itself`);
          } else if (transport !== STRICT_TRANSPORT_SECURITY) {
            findings.add(where, `the page at ${page} came with another Strict-Transport-Security than ${STRICT_TRANSPORT_SECURITY} (a value of ${transport.length} characters), from an instance that serves TLS itself`);
          }
          // And what Chrome calls secure there is a connection with the public key that it was
          // told to accept, in whatever certificate: the certificate that it was served for
          // the page has to be the one that the instance was given, byte for byte.
          const wrong = notAsGiven(tab.served.get(request.at), `the page at ${page}`);
          if (wrong === null) counted.certificates += 1;
          else findings.add(where, wrong);
        }
      }
    }
    for (const received of tab.events('Network.responseReceivedExtraInfo')) {
      if (Object.keys(received.headers ?? {}).some((name) => name.toLowerCase() === 'set-cookie')) findings.add(where, `an answer of the instance sets a cookie`);
    }

    // Every script of the tab that Chrome told of: the modules of the pages, and the
    // expressions of this test. What ran in an isolated world is counted apart, and said
    // with what was counted.
    const ran = scriptsThatRan(tab);
    counted.scripts += ran.counted;
    counted.isolated += ran.isolated;
    for (const wrong of ran.wrong) findings.add(where, wrong);

    // A closed tab is gone: a page cannot hold its tab open, and what it does as it is left
    // is done by the time Chrome tells that the tab is gone.
    if (tab.closed && tab.gone === false) findings.add(where, 'Chrome did not close the tab, or did not tell within ten seconds that it was gone');

    if (tab.atOrigin) {
      if (tab.storage === null || tab.storage === undefined) {
        findings.add(where, `what the page had stored could not be read${tab.closed ? '' : ' (the tab was never closed)'}`);
      } else {
        counted.stores += 1;
        if (tab.storage[0] !== 0) findings.add(where, `localStorage holds ${plural(tab.storage[0], 'entry', 'entries')}`);
        if (tab.storage[1] !== 0) findings.add(where, `sessionStorage holds ${plural(tab.storage[1], 'entry', 'entries')}`);
      }
    }
  }

  // Every target that Chrome has had since this test connected. Its own tabs, what was there
  // before, and the parts of Chrome itself are accounted for. Anything else was started by a
  // page: a window, a worker, a service worker. No page of the instance has a reason to.
  for (const { target, opener } of foreignTargets(devtools)) {
    let at = 'no address';
    if (target.urls.length > 0) {
      try {
        at = sayable(new URL(target.urls.at(-1)).origin);
      } catch {
        at = 'an address that is no URL';
      }
    }
    findings.add(opener?.purpose ?? null, `a ${targetKind(target.type)} that this test did not open (at ${at})`);
  }
  for (const [id, target] of devtools.targets) {
    if (!devtools.ours.has(id) && !devtools.baseline.has(id) && target.urls.length > 0 && target.urls.every(ofChromeItself)) counted.own += 1;
  }
  for (const stranger of devtools.strangers) {
    // What a target that a page started asked the network for, wherever that went.
    if (isChromesOwn(devtools, stranger)) continue;
    for (const request of stranger.requests()) {
      if (ofChromeItself(request.url) || request.url.startsWith('data:')) continue;
      let other = 'an address that is no URL';
      try {
        other = sayable(new URL(request.url).origin);
      } catch {
        // Said above.
      }
      findings.add(stranger.parent?.purpose ?? null, `a target that this test did not open sent a request to ${other}`);
    }
  }

  const begun = devtools.events.all.filter((event) => event.method === 'Browser.downloadWillBegin').length;
  if (begun !== downloadsAskedFor) findings.add(null, `${plural(begun, 'download')} began, and "Download file" was clicked ${plural(downloadsAskedFor, 'time')}`);

  // What the browser holds for the instance now that every tab is closed.
  const { cookies } = await devtools.send('Storage.getCookies');
  const hosts = new Set(sites.map((site) => new URL(site.origin).hostname));
  const ours = cookies.filter((cookie) => hosts.has(String(cookie.domain).replace(/^\./, '')));
  if (ours.length > 0) findings.add(null, `the browser holds ${plural(ours.length, 'cookie')} for the instance`);
  const tab = await Tab.open(devtools, sites[0], 'an empty tab');
  try {
    for (const site of sites) {
      const held = await tab.send('Storage.getUsageAndQuota', { origin: site.origin });
      if (held.usage !== 0) {
        const kinds = (held.usageBreakdown ?? []).filter((kind) => kind.usage > 0).map((kind) => word(kind.storageType)).join(', ');
        findings.add(null, `the browser holds ${held.usage} bytes of stored data for the instance (${kinds || 'of no kind that it names'})`);
      }
    }
  } finally {
    await tab.close();
  }

  // The instances that this test started: each ran in an empty directory, and wrote nothing there.
  for (const site of sites) {
    const left = site.instance?.filesLeft() ?? [];
    if (left.length > 0) findings.add(null, `${site.name ?? 'the instance'} wrote ${plural(left.length, 'file')} into the directory it ran in: it has to write to its two streams and nowhere else`);
  }

  findings.none();
  check(counted.pages >= 10 && counted.scripts >= 30 && counted.stores >= 10, `only ${counted.pages} pages, ${counted.scripts} scripts and ${counted.stores} closed tabs were looked at: too few to say`);
  const passed = [];
  if (counted.refusals > 0) passed.push(`the ${plural(counted.refusals, 'refusal')} that the checks expected`);
  if (counted.ignored > 0) passed.push(`Chrome's own word, ${plural(counted.ignored, 'time')}, that a page without a secure context came with a header that counts only in one`);
  const logged = passed.length === 0 ? 'nothing in its log' : `nothing in its log but ${passed.join(' and ')}`;
  // With no finding, a request that the instance did not answer is the read of a blob of the page itself.
  const blobs = counted.requests - counted.answered;
  // Only where the instances serve TLS themselves: with no finding, that is every page and every answer.
  const overTls =
    counted.certificates === 0
      ? ''
      : `, each with Strict-Transport-Security; Chrome was served the certificate of E2E_TLS_CERT for each of the ${counted.certificates} pages, ` +
        `and says of the certificate of every one of the ${counted.described} answers what it says of that one`;
  return (
    `${tabs.length - 1} tabs: nothing in the console, no exception, ${logged}, no issue; ` +
    `${counted.requests} requests, all to the instance and to paths that its pages ask for, ${blobs === 0 ? 'and all answered by it' : `${counted.answered} answered by it and ${blobs} for a blob of the page itself (a download)`}; ${counted.pages} pages under the policy of the plan${overTls}; ` +
    `no window, worker or other target but the tabs of this test (${devtools.targets.size} targets in all, ${counted.own} of them Chrome's own); ` +
    `${counted.scripts} scripts, all modules under /assets/ (and ${counted.isolated} more in isolated worlds, where no page can put a script); ` +
    `${plural(begun, 'download')}; no cookie, nothing in localStorage or sessionStorage (${counted.stores} tabs), no other stored data`
  );
}

/**
 * c, from Chrome's own log of the network (--log-net-log), which is read when Chrome has ended.
 *
 * DevTools tells of the requests of a page while the page is there. Of what a page sends at
 * the moment it is left it does not tell, and the instance writes no line for a page or a
 * file that it served: a page could send a key off in the address of such a request as its
 * tab is closed, and neither account would have it. Chrome's log has an entry for every
 * request that Chrome starts, whoever asked for it, with its address, and one for every
 * request head that it sends.
 *
 * Held here: every request to an instance is one that DevTools told of (as many for each
 * method and address), goes to a path that the pages ask for, and carries no query but the
 * lifetime and the views of an upload; no page asked for an address anywhere else; and no
 * address and no request head holds a value of the run. The fragment of an address is left
 * out: Chrome notes the address of a link as this test opened it, and a fragment is never sent.
 *
 * @param {{orderly: boolean, netLog: {log: object, whole: boolean} | null}} ended from chrome.end()
 */
function networkAsChromeLoggedIt(ended, devtools, sites) {
  check(ended !== null && ended.orderly, 'Chrome did not end by itself when it was asked to, so its log of the network is not complete: it was not looked at');
  check(ended.netLog !== null, 'the log of the network that Chrome was asked to write (--log-net-log) is not there, or is not what Chrome writes: it could not be read');
  check(ended.netLog.whole, 'Chrome did not finish its log of the network, so what the last pages sent as they were left may be missing from it: it was not looked at');
  const { events, constants } = ended.netLog.log;
  const started = constants.logEventTypes.URL_REQUEST_START_JOB;
  check(Number.isInteger(started), "Chrome's log of the network has no kind of entry named URL_REQUEST_START_JOB: this test does not know how to read it");
  const headKinds = new Set(
    Object.entries(constants.logEventTypes)
      .filter(([name, number]) => name.endsWith('SEND_REQUEST_HEADERS') && Number.isInteger(number))
      .map(([, number]) => number),
  );

  const origins = new Set(sites.map((site) => site.origin));
  // One request at an instance, by Chrome's account or by DevTools': its method and its address
  // without the fragment, and how it is named in a message.
  const requests = new Map();
  const note = (method, url, account) => {
    const key = `${method} ${url.origin}${url.pathname}${url.search}`;
    const known = requests.get(key) ?? { name: `${methodName(method)} ${pathName(url.pathname)}${url.search === '' ? '' : ' with a query'}`, logged: 0, told: 0 };
    known[account] += 1;
    requests.set(key, known);
  };
  const overTheNetwork = (url) => ['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol);

  // Chrome's account. What is wrong with one request is said after what is wrong with the two
  // accounts as a whole, so it is collected first: [which value, or null; what is wrong].
  const wrong = [];
  const counted = { instance: 0, elsewhere: 0, uploads: 0, heads: 0 };
  for (const event of events) {
    if (headKinds.has(event.type)) {
      counted.heads += 1;
      const found = hidden.foundIn(JSON.stringify(event.params ?? null));
      if (found.length > 0) wrong.push([found[0], 'a request head that Chrome sent holds a value of this run']);
      continue;
    }
    if (event.type !== started || typeof event.params?.url !== 'string') continue;
    let url;
    try {
      url = new URL(event.params.url);
    } catch {
      wrong.push([null, 'Chrome started a request for an address that is no URL']);
      continue;
    }
    if (!overTheNetwork(url)) continue;
    const method = typeof event.params.method === 'string' ? event.params.method : '';
    // As Chrome wrote it, up to the fragment.
    const found = hidden.foundIn(event.params.url.split('#', 1)[0]);
    if (!origins.has(url.origin)) {
      counted.elsewhere += 1;
      if (found.length > 0) wrong.push([found[0], 'the address of a request that Chrome started to another host holds a value of this run']);
      // Chrome's own requests have no page behind them. One that a page of an instance asked for has.
      if (origins.has(event.params.initiator)) wrong.push([null, `a page of the instance had Chrome ask for an address at ${sayable(url.origin)}`]);
      continue;
    }
    counted.instance += 1;
    note(method, url, 'logged');
    const named = `a ${methodName(method)} to ${pathName(url.pathname)}`;
    const behind = `${url.pathname}${url.search}`;
    if (found.length > 0) wrong.push([found[0], `the address of ${named} holds a value of this run`]);
    else if (/[0-9a-f]{32}/i.test(behind) || /[A-Za-z0-9_-]{43}/.test(behind)) wrong.push([null, `the address of ${named} holds something that is as long as an id or a key`]);
    if (method === 'GET') {
      if (!isAsked(url.pathname)) wrong.push([null, 'a GET went to a path that no page of the instance has a reason to ask for']);
      else if (url.search !== '') wrong.push([null, `${named} carries a query string`]);
    } else if (method === 'POST' && url.pathname === CREATE) {
      counted.uploads += 1;
      if (!/^\?ttl=[0-9]{1,9}&reads=(?:[0-9]{1,3}|unlimited)$/.test(url.search)) wrong.push([null, `the query of ${named} is not the lifetime and the views of an upload and nothing else`]);
    } else if (method === 'POST' && (url.pathname === REVEAL || url.pathname === DELETE)) {
      if (url.search !== '') wrong.push([null, `${named} carries a query string`]);
    } else {
      wrong.push([null, `${named} was sent, which no page of the instance has a reason to send`]);
    }
  }

  // DevTools' account: every request that it told of, in a tab of this test or anywhere else.
  let told = 0;
  for (const session of [...tabs, ...devtools.strangers]) {
    for (const request of session.requests()) {
      let url;
      try {
        url = new URL(request.url);
      } catch {
        continue;
      }
      if (!overTheNetwork(url) || !origins.has(url.origin)) continue;
      url.hash = '';
      told += 1;
      note(request.method, url, 'told');
    }
  }

  // The two accounts, one against the other: by the kind of request, how many of them only one has.
  const apart = new Map();
  for (const { name, logged, told: bySight } of requests.values()) {
    if (logged === bySight) continue;
    const kind = apart.get(name) ?? { untold: 0, unlogged: 0 };
    kind.untold += Math.max(0, logged - bySight);
    kind.unlogged += Math.max(0, bySight - logged);
    apart.set(name, kind);
  }
  const findings = new Findings();
  for (const [name, { untold, unlogged }] of apart) {
    if (untold > 0) findings.add(null, `Chrome made ${plural(untold, 'request')} for "${name}" that DevTools did not tell of: what a page sends at the moment it is left is such a request`);
    if (unlogged > 0) findings.add(null, `DevTools told of ${plural(unlogged, 'request')} for "${name}" that Chrome's own log of the network does not have`);
  }
  for (const [value, what] of wrong) findings.add(value, what);
  findings.none();
  check(counted.heads > 0, "Chrome's log of the network names no request head (no entry of a kind that ends in SEND_REQUEST_HEADERS), so none was looked at");
  check(counted.instance === told && told >= 50, `Chrome's log of the network has ${counted.instance} requests to the instance and DevTools told of ${told}: too few, or not the same, to say`);
  return (
    `${counted.instance} requests to the instance in Chrome's own log, the same ${told} that DevTools told of, so none was sent behind its back as a page was left; ` +
    `each to a path that the pages ask for, none with a query but the ${plural(counted.uploads, 'upload')} (lifetime and views); ` +
    `no key, id or other value of the run in an address or in one of the ${counted.heads} request heads; ` +
    `${counted.elsewhere} more requests were Chrome's own, to hosts that this test keeps it from finding`
  );
}

/** The run stays within what one client may do on an instance with the default limits. */
function allowance() {
  let revealsAndDeletes = 0;
  for (const tab of tabs) {
    if (tab.site.main) revealsAndDeletes += tab.posts(REVEAL).length + tab.posts(DELETE).length;
  }
  check(
    revealsAndDeletes <= MOST_REVEALS_AND_DELETES,
    `the run sent ${revealsAndDeletes} requests to reveal and delete; it may send ${MOST_REVEALS_AND_DELETES}, to stay within the limits of an instance at E2E_ORIGIN`,
  );
  check(
    spent.uploadBytes <= MOST_UPLOAD_BYTES,
    `the run was charged ${spent.uploadBytes} bytes of uploads; it may use ${MOST_UPLOAD_BYTES}, to stay within the limits of an instance at E2E_ORIGIN`,
  );
  return `${revealsAndDeletes} requests to reveal and delete (at most ${MOST_REVEALS_AND_DELETES}); uploads charged as ${spent.uploadBytes} bytes (at most ${MOST_UPLOAD_BYTES})`;
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

async function main() {
  const origin = givenOrigin();
  // The certificate and the key with which the instances of this run serve TLS themselves
  // (E2E_TLS_CERT, E2E_TLS_KEY); null in a run over plain HTTP, and with E2E_ORIGIN.
  const ownTls = givenTls();
  const own = origin === null;
  let binary = null;
  let program = null;
  const found = await run.check(own ? '   the binary and the browser are found' : '   the browser is found', () => {
    binary = own ? findBinary() : null;
    program = findChrome();
  });
  if (!found) return run.finish();
  run.note(own ? `binary: ${describeBinary(binary)}` : `instance: ${origin} (E2E_ORIGIN); check k needs an instance with settings of its own and is skipped`);
  run.note(`browser: ${program}`);
  if (ownTls !== null) {
    run.note('the instances serve TLS themselves, with the certificate and the key of E2E_TLS_CERT and E2E_TLS_KEY, and are reached as https://localhost:<port>; check n is added');
  }

  // --- the instance ---------------------------------------------------------------------------
  // The main instance has every default but one: its create page preselects a lifetime of 60
  // seconds, the shortest there is, so that check j can go through the form. The default
  // limits for one client apply, as they do at E2E_ORIGIN.
  let site = null;
  let pin = null;
  const serving = await run.check(
    own ? '   the instance starts on a port that the system picks, and tells its settings' : '   the instance at E2E_ORIGIN answers and lets this client create',
    async () => {
      if (own) {
        const printed = await versionOf(binary);
        const instance = await startInstance(binary, { ST_DEFAULT_TTL_SECS: String(LIFETIME) }, { name: 'the main instance' });
        // The whole run depends on this instance. If it ends before the run does, nothing
        // that is left can pass, and nothing is waited for any more.
        instance.whenEnded.then((ended) => {
          if (!instance.stopping && !finished) run.giveUp(`the main instance ended in the middle of the run (exit code ${ended.code}, signal ${ended.signal})`);
        });
        if (ownTls !== null) {
          // First of all the certificate, as Node sees it, on a connection to the address
          // that the instance listens on: nothing else is sent before that.
          pin = await verifiedPublicKey(instance.origin, { where: 'the main instance', server: 'the main instance', connectTo: '127.0.0.1' });
          check(
            pin === createHash('sha256').update(ownTls.publicKey).digest('base64'),
            'the main instance does not present the certificate of E2E_TLS_CERT, which it was given: the public key that Node verified is another one',
          );
          check(
            instance.startup.tls === true && instance.startup.hsts === true,
            'the startup line of the main instance does not say that it serves TLS itself ("tls": true), with Strict-Transport-Security ("hsts": true)',
          );
        }
        site = await siteAt({ origin: instance.origin, main: true, instance, printed, name: 'the main instance' }, 'the main instance');
        // Nobody set the two limits for one client: they are the defaults of the plan.
        check(
          instance.startup.reveals_per_min === DEFAULT_REVEALS_PER_MIN && instance.startup.upload_bytes_per_hour === DEFAULT_UPLOAD_BYTES_PER_HOUR,
          `the startup line of an instance without limits of its own does not show the defaults: ${DEFAULT_REVEALS_PER_MIN} reveals a minute and ${DEFAULT_UPLOAD_BYTES_PER_HOUR} bytes of uploads an hour`,
        );
      } else {
        // First of all the certificate, as Node sees it: nothing else is sent before that.
        if (origin.startsWith('https:')) pin = await verifiedPublicKey(origin);
        site = await siteAt({ origin, main: true, instance: null, printed: null, name: 'the instance at E2E_ORIGIN' }, 'the instance at E2E_ORIGIN');
      }
      const { config } = site;
      check(config.create_allowed, 'this client may not create on the instance: every check needs to');
      check(
        config.ttl.min === LIFETIME && config.ttl.max >= SHORT && config.max_bytes >= 64 * KIB,
        'the instance does not take lifetimes from 60 to 300 seconds and 64 KiB: this test needs both',
      );
      const certificate = pin === null ? '' : '; Node accepts its certificate, and Chrome will accept that public key';
      const limits = own ? `; the default limits for one client, ${DEFAULT_REVEALS_PER_MIN} reveals a minute and ${DEFAULT_UPLOAD_BYTES_PER_HOUR / MIB} MiB of uploads an hour` : '';
      return `${site.origin}, version ${config.version}${certificate}${limits}`;
    },
  );
  if (!serving) return run.finish();

  // --- Chrome ---------------------------------------------------------------------------------
  let chrome = null;
  const browsing = await run.check('   Chrome starts headless with a new profile, and the create page is in a secure context', async () => {
    if (ownTls === null) {
      // The only names that Chrome may look up: the instance's. (An instance of this test's own
      // is at 127.0.0.1, and for check o Chrome is told that one more name is found there.)
      chrome = await startChrome(program, pin, [...new Set([new URL(site.origin).hostname, ...(own ? ['127.0.0.1'] : [])])], own ? [[NOT_LOOPBACK, '127.0.0.1']] : []);
    } else {
      // An instance that serves TLS itself is known by the name in its certificate, and for
      // check n by one more name. Chrome is told that both are at 127.0.0.1, where the
      // instances listen, and looks up no name at all.
      chrome = await startChrome(program, pin, ['127.0.0.1'], [['localhost', '127.0.0.1'], [NOT_LOOPBACK, '127.0.0.1']]);
    }
    for (const note of chrome.notes) run.note(note);
    await withTabs(chrome.devtools, async (open) => {
      const tab = await open('the create page, opened first', site);
      await openCreatePage(tab, site, { idle: true });
      const page = await tab.evaluate(`({ secure: globalThis.isSecureContext === true, origin: location.origin })`);
      check(page.secure && page.origin === site.origin, 'the create page is not a secure context at the origin of the instance');
    });
    return chrome.product;
  });
  if (!browsing) {
    await chrome?.end();
    return run.finish();
  }
  const { devtools, directories } = chrome;
  const sites = [site]; // check k adds its instance
  // For check n, the main instance under a name that is no loopback name. What Chrome asks
  // of it there stands in the log of the main instance, and is counted with it.
  let elsewhere = null;
  if (ownTls !== null) {
    const name = 'the main instance under a name that is no loopback name';
    elsewhere = { origin: `https://${NOT_LOOPBACK}:${new URL(site.origin).port}`, main: false, instance: null, printed: null, name, servesTls: true, config: site.config, silent: 0 };
    site.also = [elsewhere.origin];
    sites.push(elsewhere);
  }
  // For check o, the main instance under that name where it serves plain HTTP: no secure
  // context is left there. What Chrome asks of it stands in the log of the main instance too.
  let outside = null;
  if (own && ownTls === null) {
    const name = 'the main instance under a name that is no loopback name, over plain HTTP';
    outside = { origin: `http://${NOT_LOOPBACK}:${new URL(site.origin).port}`, main: false, instance: null, printed: null, name, servesTls: false, insecure: true, config: site.config, silent: 0 };
    site.also = [outside.origin];
    sites.push(outside);
  }

  let ended = null;
  try {
    // --- j starts: its item has to be the oldest thing of the run ------------------------------
    let expiring = null;
    await run.check(`   an item with a lifetime of ${LIFETIME} seconds is stored first (check j opens its link at the end)`, async () => {
      const first = await expiringItem(devtools, site);
      expiring = first.item;
      return first.how;
    });

    // --- b starts: a text is typed, and sits in the form while the run goes on ----------------------
    let typed = null;
    await run.check('   a text is typed into the create page, key by key, a file is chosen in another tab, and "Create link" is not clicked (check b looks at both again at the end)', async () => {
      typed = await typeAndLeave(devtools, site, directories);
      return 'the forms are filled in and nothing was asked for; both tabs stay open';
    });

    // --- n: only where the instances serve TLS themselves ---------------------------------------
    if (elsewhere !== null) {
      await run.check(
        'n  TLS makes the create page a secure context: it is one under a name that is no loopback name, and Chrome calls its connection secure',
        () => secureByTls(devtools, site, elsewhere),
      );
    }

    // --- o: only where the instances of this test serve plain HTTP ---------------------------------
    const unsecured = 'o  without TLS, under a name that is no loopback name, the pages that encrypt are no secure context: each shows its fixed message, offers nothing and asks the API for nothing';
    if (outside !== null) {
      await run.check(unsecured, () => noSecureContextWithoutTls(devtools, site, outside));
    } else if (ownTls !== null) {
      run.skip(unsecured, 'E2E_TLS_CERT: the instances serve TLS themselves, and give plain HTTP no answer');
    } else {
      run.skip(unsecured, 'E2E_ORIGIN: it needs an instance at 127.0.0.1 that serves plain HTTP, which Chrome is told to find under another name');
    }

    // --- a to i, l ------------------------------------------------------------------------------
    let viewed = null;
    await run.check('a  text: created on /, opened from its link in a new tab, revealed: the text that was typed, and the last view', async () => {
      const done = await textRoundTrip(devtools, site);
      viewed = done.item;
      return done.detail;
    });
    if (viewed) {
      await run.check('e  burn: the one-view link, opened a second time, shows the "gone" message and no content', () => burnt(devtools, site, viewed));
    } else {
      await run.check('e  burn: the one-view link, opened a second time, shows the "gone" message and no content', () =>
        fail('check a left no link that was viewed once, so there is nothing to open a second time'),
      );
    }
    await run.check(
      'd  file: random bytes under an awkward name, chosen through the file input, are downloaded byte for byte under the cleaned name',
      () => fileRoundTrip(devtools, site, directories),
    );
    await run.check(
      'd  a file that another client sealed under a hostile name: the reveal page shows it, offers it and saves it under the cleaned name',
      () => fileFromAnotherClient(devtools, site, directories),
    );
    let damaged = null;
    await run.check(
      'i  damaged links (one character of the key changed; one of the check value): refused, Reveal cannot be used, nothing is requested',
      async () => {
        const opened = await damagedLinks(devtools, site);
        damaged = opened.left;
        return opened.detail;
      },
    );
    let alone = null;
    await run.check('   a link is opened and left alone, with the pointer over "Reveal secret" and the keyboard on it (check b looks at it again at the end)', async () => {
      alone = await leaveAlone(devtools, site);
      return 'it holds a text that this test sealed with node:crypto; its tab stays open';
    });
    const three = 'f  three views: the page reports two left, one left, then the last view';
    if (site.config.reads.max >= 3) await run.check(three, () => threeViews(devtools, site));
    else run.skip(three, 'the instance allows fewer than three views');
    const unlimited = 'g  unlimited: the page reports that the secret stays available until its expiry';
    if (site.config.reads.unlimited) await run.check(unlimited, () => unlimitedViews(devtools, site));
    else run.skip(unlimited, 'the instance does not allow views without a limit');
    await run.check('h  destroy: "Destroy now" on the result of a create, after which the link shows the "gone" message', () => destroyNow(devtools, site));
    await run.check(
      'c  a second link, opened in a tab that shows a secret: the page loads itself again, the new fragment is gone from the address and the history, and nothing is asked for until the click',
      () => secondLinkInOneTab(devtools, site),
    );
    await run.check('l  /generate makes a password of the chosen length from the chosen sets; /about shows the limits, the version and the fingerprint', async () => {
      const made = await generator(devtools, site);
      const told = await aboutPage(devtools, site);
      return `${made}; ${told}`;
    });

    // --- k --------------------------------------------------------------------------------------
    const refusal = 'k  a refusal by the server reaches the user as its message: 429 for an upload over the limit shows the message for rate_limited';
    if (own) {
      await run.check(refusal, () => refusalReachesTheUser(devtools, binary, directories, sites), { timeout: 240_000 });
    } else {
      run.skip(refusal, 'E2E_ORIGIN: it needs an instance with a small ST_UPLOAD_BYTES_PER_HOUR');
    }

    // --- j ends ---------------------------------------------------------------------------------
    const gone = `j  expired: the link of the item that was stored first shows the "gone" message once its ${LIFETIME} seconds are over`;
    if (expiring) {
      const left = (expiring.storedAt + LIFETIME * 1000 - performance.now()) / 1000;
      if (left > 1 && run.givenUp === null) run.note(`waiting ${left.toFixed(0)} s for the ${LIFETIME} seconds of the first item to pass`);
      await run.check(gone, () => expired(devtools, site, expiring), { timeout: 180_000 });
    } else {
      await run.check(gone, () => fail('the item could not be stored at the start of the run'));
    }

    // --- b and i, the tabs that were left alone: they have sat while the run waited for j -----------
    const unclicked = `b  the link that nobody clicked: nothing was asked for in at least ${LEFT_ALONE} s with the pointer and the keyboard on "Reveal secret"; then the click reveals`;
    if (alone) await run.check(unclicked, () => leftAlone(devtools, site, alone));
    else await run.check(unclicked, () => fail('the link could not be opened and left alone'));
    const stillDamaged = `i  the damaged links, left open for at least ${LEFT_ALONE} s: still refused, and still nothing requested`;
    if (damaged) await run.check(stillDamaged, () => damagedLinksLater(devtools, site, damaged));
    else await run.check(stillDamaged, () => fail('the damaged links could not be opened and left open'));
    const unsent = `b  the text and the file that nobody sent: nothing was asked for in at least ${LEFT_ALONE} s while they stood in the form of the create page; then the click on "Create link" uploads the text`;
    if (typed) await run.check(unsent, () => typedAndLeft(devtools, site, typed));
    else await run.check(unsent, () => fail('the text and the file could not be left in the form'));
    await run.check(
      `c  the pages that stayed open for at least ${LEFT_ALONE} s after they had shown what they show: each shows the same, at the same address, and asked for nothing`,
      () => keptPagesLater(),
    );
    await closeLingering().catch(() => {});

    // --- b, c, m: the whole run -------------------------------------------------------------------
    await run.check(
      'b  nothing leaves early: no request to reveal before the click on "Reveal secret" and exactly one after it; every request that is no GET follows the click that explains it',
      () => nothingLeftEarly(devtools, site),
    );
    await run.check(
      'c  the fragment: gone from the address and the history, and it stays gone; no request address holds a key or an id, and no request body anything of a secret',
      () => fragmentGone(devtools),
      { timeout: 240_000 },
    );
    await run.check(
      'm  across the whole run: no console message, exception or violation; every request to the instance; no window or worker; no script but the modules; no cookie, nothing stored',
      () => acrossTheRun(devtools, sites),
    );
    await run.check('   the run stayed within what one client may do under the default limits, with room for tests/e2e.mjs before it', allowance);
  } finally {
    finished = true;
    await closeLingering().catch(() => {});
    ended = await chrome.end();
  }

  // --- c, the last check, from what Chrome itself wrote down: its log of the network is whole once it has ended ---
  await run.check(
    "c  Chrome's own log of the network, read when Chrome has ended: every request to the instance is one that DevTools told of, to a path that the pages ask for; no address or request head holds a key or an id",
    () => networkAsChromeLoggedIt(ended, devtools, sites),
  );
  return run.finish();
}

let finished = false; // the checks are over: what ends from here on is ended by the test
let exitCode = 1;
try {
  exitCode = await main();
} catch (error) {
  process.stdout.write(`FAIL  the test could not run\n      ${describeError(error)}\n`);
} finally {
  finished = true;
  await cleanUp();
}
process.exitCode = exitCode;
// Nothing should be open any more. If something is, the test still ends, and says so.
setTimeout(() => {
  process.stdout.write('note: something was still open ten seconds after the last check; ending the process\n');
  process.exit(exitCode);
}, 10_000).unref();
