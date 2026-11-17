// The reveal page: check the link, wait for the click, fetch, decrypt, show, forget.

import { createApi, revealUsedNothing } from './api.mjs';
import { open, parseLink, sanitizeFileName } from './crypto.mjs';
import { byId, copyField, errorMessage, failClosed, formatBytes, guardPage, remainingNotice, setBusy, setStatus } from './ui.mjs';

// The imports above only define things. These two statements are the first that do anything:
// the fragment, which holds the key, moves into memory and leaves the address bar before the
// link is even looked at, and long before any request.
let fragment = location.hash;
const scrubbed = scrubAddress();

const REVOKE_AFTER_MS = 60_000;

const api = createApi();
let link = null; // {id, key} from the link; the key is dropped as soon as it has been used
let secret = null; // the decrypted item while it is on the page
let revealing = false; // true while a reveal request is on its way: a second one must never start
let wiped = false;
const downloads = new Map(); // object URL -> the timer that will revoke it

start();

function scrubAddress() {
  try {
    history.replaceState(null, '', '/s');
    return true;
  } catch {
    return false;
  }
}

async function start() {
  addEventListener('pagehide', wipe);
  // Opening another link in a tab that already shows this page changes only the fragment, and
  // the browser does not load the page again for that. Reloading starts over at the first
  // statements above, which take the new fragment and scrub it like any other. "#main" is
  // where the skip link goes, not a link to a secret.
  addEventListener('hashchange', () => {
    if (location.hash !== '' && location.hash !== '#main') location.reload();
  });
  if (!scrubbed) failClosed();
  if (!scrubbed || !guardPage()) {
    fragment = null;
    return;
  }
  const hadLink = !['', '#', '#main'].includes(fragment);
  let parsed;
  try {
    parsed = await parseLink(fragment);
  } catch {
    // The browser could not even hash the link: treat it like a browser that cannot encrypt.
    fragment = null;
    failClosed();
    return;
  }
  fragment = null;
  if (wiped) return;
  byId('checking').hidden = true;
  if (!parsed) {
    // Nothing is sent and nothing is offered: a damaged or missing link cannot use up a view.
    byId(hadLink ? 'damaged' : 'missing').hidden = false;
    return;
  }
  link = parsed;
  byId('reveal').addEventListener('click', onReveal);
  byId('copy-text').addEventListener('click', onCopy);
  byId('download').addEventListener('click', onDownload);
  byId('destroy').addEventListener('click', onDestroy);
  byId('reveal').disabled = false;
  byId('ready').hidden = false;
}

// The first and only place a reveal request starts: a click on the button.
async function onReveal() {
  if (revealing || !link || link.key === null) return;
  revealing = true;
  const button = byId('reveal');
  button.disabled = true;
  setBusy(true);
  setStatus('Fetching the encrypted secret\u{2026}');
  let answer;
  try {
    answer = await api.revealSecret(link.id);
  } catch (error) {
    revealing = false;
    if (wiped) return;
    setBusy(false);
    if (error.code === 'not_found') {
      link = null;
      byId('ready').hidden = true;
      setStatus(errorMessage(error), 'error');
      return;
    }
    // Unless the server certainly handed nothing out, the page says that a view may be gone.
    const used = revealUsedNothing(error) ? '' : ' If the server had already released the secret, that view has been used.';
    setStatus(errorMessage(error) + used, 'error');
    button.disabled = false;
    button.focus();
    return;
  }
  if (wiped) return;

  setStatus('Decrypting in your browser\u{2026}');
  const { id, key } = link;
  link = { id, key: null };
  let item;
  try {
    item = await open(answer.blob, key);
  } catch (error) {
    if (wiped) return;
    link = null;
    setBusy(false);
    byId('ready').hidden = true;
    setStatus(`${errorMessage(error)} A view may have been used. Ask the sender for a new link.`, 'error');
    return;
  }
  if (wiped) {
    if (item.kind === 'file') item.data.fill(0);
    return;
  }
  setBusy(false);
  byId('ready').hidden = true;
  showSecret(item, answer);
}

function showSecret(item, answer) {
  if (item.kind === 'file') {
    // open() already sanitised the name. It is done again here, next to where it is used.
    secret = { kind: 'file', name: sanitizeFileName(item.name), data: item.data };
    byId('file-name').textContent = secret.name;
    byId('file-size').textContent = formatBytes(secret.data.length);
    byId('file-result').hidden = false;
  } else {
    // The text is kept beside the field, for copying: a textarea turns every line ending into
    // a line feed, so its value is not always the text that was sent.
    secret = { kind: 'text', text: item.text };
    byId('secret-text').value = item.text;
    byId('text-result').hidden = false;
  }
  const notice = remainingNotice(answer.remaining, answer.expiresIn);
  byId('remaining').textContent = notice.text;
  byId('remaining').dataset.state = notice.state;
  byId('destroy').disabled = false;
  byId('destroy').hidden = notice.state === 'last';
  byId('result').hidden = false;
  setStatus('Decrypted in your browser.', 'ok');
  byId('result-title').focus();
}

// Copies the text exactly as it was decrypted.
async function onCopy() {
  if (!secret || secret.kind !== 'text') return;
  await copyField(byId('secret-text'), 'Text copied.', secret.text);
}

// A file leaves the page only through this click, always as a download, never opened in place.
function onDownload() {
  if (!secret || secret.kind !== 'file') return;
  const url = URL.createObjectURL(new Blob([secret.data], { type: 'application/octet-stream' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = secret.name;
  anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  // Not revoked right away: Safari cancels a download whose address disappears too early.
  downloads.set(url, setTimeout(() => {
    downloads.delete(url);
    URL.revokeObjectURL(url);
  }, REVOKE_AFTER_MS));
  setStatus('Download started.', 'ok');
}

async function onDestroy() {
  if (!link) return;
  const button = byId('destroy');
  button.disabled = true;
  setBusy(true);
  setStatus('Destroying the secret\u{2026}');
  try {
    await api.deleteSecret(link.id);
  } catch (error) {
    if (wiped) return;
    setBusy(false);
    setStatus(`The secret may not have been destroyed. ${errorMessage(error)}`, 'error');
    button.disabled = false;
    button.focus();
    return;
  }
  if (wiped) return;
  setBusy(false);
  button.hidden = true;
  byId('remaining').textContent = 'The secret is now destroyed. This link no longer works for anyone.';
  byId('remaining').dataset.state = 'destroyed';
  setStatus('The secret was destroyed.', 'ok');
  byId('result-title').focus();
}

// Runs when the page is left (closed, navigated away from, or put into the back/forward cache):
// the page drops what it holds itself, which is the revealed text, the file bytes and the key.
// JavaScript cannot overwrite a string, so for text and key this means dropping every reference.
function wipe() {
  wiped = true;
  fragment = null;
  link = null;
  if (secret && secret.kind === 'file') secret.data.fill(0);
  secret = null;
  for (const [url, timer] of downloads) {
    clearTimeout(timer);
    URL.revokeObjectURL(url);
  }
  downloads.clear();
  byId('secret-text').value = '';
  byId('file-name').textContent = '';
  byId('file-size').textContent = '';
  byId('remaining').textContent = '';
  for (const id of ['checking', 'missing', 'damaged', 'ready', 'result']) byId(id).hidden = true;
  setBusy(false);
  setStatus('');
  byId('cleared').hidden = false;
}
