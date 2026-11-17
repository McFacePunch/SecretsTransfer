// Shared helpers for the pages: the status line, copying, the fixed sentence for every error
// code, sizes, durations and dates, the check that this browser can encrypt, and the footer
// contact line. The pages are static. Run-time values are only ever written as plain text.
//
// about.html has no controller of its own. It loads this module directly, and the last lines of
// this file fill that page in.

import { createApi } from './api.mjs';
import { maxPlaintextBytes } from './crypto.mjs';

export const byId = (id) => document.getElementById(id);

// ---------------------------------------------------------------------------------------------
// Words: pure functions, tested in Node.
// ---------------------------------------------------------------------------------------------

const SENTENCES = new Map([
  ['network', 'The server could not be reached. Check your connection and try again.'],
  ['bad_response', 'The server gave an answer this page does not understand. Try again later.'],
  ['bad_request', 'The server did not accept this request. Reload the page and try again.'],
  ['forbidden', 'The server refused this request.'],
  ['create_not_allowed', 'Creating secrets is restricted on this instance.'],
  ['not_found', 'This secret does not exist, has expired, or was already viewed.'],
  ['method_not_allowed', 'The server did not accept this request. Reload the page and try again.'],
  ['timeout', 'The request took too long and was stopped.'],
  ['length_required', 'The server did not accept this upload. Reload the page and try again.'],
  ['too_large', 'This is larger than this instance accepts.'],
  ['unsupported_media_type', 'The server did not accept this request. Reload the page and try again.'],
  ['rate_limited', 'Too many requests came from your network.'],
  ['busy', 'The server is busy right now.'],
  ['unavailable', 'The service is temporarily unavailable.'],
  ['storage_full', 'This instance has no room for new secrets right now. Try again later.'],
  ['internal', 'The server ran into a problem. Try again later.'],
  ['bad_link', 'This link is incomplete or damaged.'],
  ['bad_version', 'This secret was stored in a format this page cannot read.'],
  ['corrupt', 'The key in this link does not match the stored secret, so it cannot be decrypted.'],
]);
const FALLBACK_SENTENCE = 'Something went wrong. Reload the page and try again.';

// Codes that pass with time: the sentence ends with when to try again.
const PASSING = new Set(['timeout', 'rate_limited', 'busy', 'unavailable']);

// Codes an operator may want to look up in the logs: the sentence ends with the request id.
const REFERENCED = new Set(['bad_response', 'bad_request', 'forbidden', 'timeout', 'unavailable', 'storage_full', 'internal']);

/**
 * The fixed sentence for an error from api.mjs or crypto.mjs. Error text itself is never shown:
 * only the error's code is read, and unknown codes get a general sentence.
 */
export function errorMessage(error) {
  const code = typeof error?.code === 'string' ? error.code : '';
  let text = SENTENCES.get(code) ?? FALLBACK_SENTENCE;
  if (PASSING.has(code)) {
    const wait = Number.isFinite(error.retryAfter) && error.retryAfter > 0;
    text += wait ? ` Try again in ${formatDuration(error.retryAfter)}.` : ' Try again in a moment.';
  }
  if (REFERENCED.has(code) && typeof error.requestId === 'string') text += ` (Reference: ${error.requestId})`;
  return text;
}

/** A size for people: "1 byte", "512 bytes", "3.4 KB", "9.9 MB". Rounds down, so a limit never reads larger than it is. */
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return bytes === 1 ? '1 byte' : `${Math.floor(bytes)} bytes`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 100 ? Math.floor(value * 10) / 10 : Math.floor(value)} ${units[unit]}`;
}

/** A length of time for people, in at most two neighbouring units: "5 minutes", "1 day", "1 hour 30 minutes". */
export function formatDuration(totalSeconds) {
  let rest = Number.isFinite(totalSeconds) ? Math.max(0, Math.round(totalSeconds)) : 0;
  const parts = [];
  for (const [name, size] of [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]]) {
    const count = Math.floor(rest / size);
    rest -= count * size;
    if (count > 0) parts.push(`${count} ${name}${count === 1 ? '' : 's'}`);
    else if (parts.length > 0) break;
    if (parts.length === 2) break;
  }
  return parts.length > 0 ? parts.join(' ') : '0 seconds';
}

/** A date and time in the visitor's own locale and time zone. */
export function formatDateTime(date) {
  try {
    return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
  } catch {
    return date.toLocaleString();
  }
}

/** The moment a number of seconds from now. The server reports lifetimes as seconds, never as clock times. */
export function dateAfter(seconds, now = Date.now()) {
  return new Date(now + seconds * 1000);
}

/** One sentence for the sender: when the new link expires and how often it can be opened. */
export function linkSummary(expiresIn, reads, now = Date.now()) {
  const when = `${formatDuration(expiresIn)} (${formatDateTime(dateAfter(expiresIn, now))})`;
  let views = `${reads} times`;
  if (reads === 1) views = 'once';
  if (reads === 'unlimited') views = 'any number of times until then';
  return `This link expires in ${when} and can be opened ${views}.`;
}

/**
 * What to tell the recipient after a reveal. `state` is one of:
 *   last     that was the last view and the secret is destroyed
 *   count    a number of views is left
 *   until    unlimited views until the expiry time
 *   unknown  the server did not say
 */
export function remainingNotice(remaining, expiresIn, now = Date.now()) {
  if (remaining === 0) {
    return { state: 'last', text: 'This was the last view. The secret is now destroyed.' };
  }
  if (Number.isSafeInteger(remaining) && remaining > 0) {
    return { state: 'count', text: remaining === 1 ? '1 view is left.' : `${remaining} views are left.` };
  }
  if (remaining === 'unlimited') {
    const until = Number.isFinite(expiresIn) ? formatDateTime(dateAfter(expiresIn, now)) : 'it expires';
    return { state: 'until', text: `This secret stays available until ${until}.` };
  }
  return { state: 'unknown', text: 'The server did not say how many views are left.' };
}

/** True when this context has what encryption needs: a secure origin and WebCrypto. */
export function canEncrypt(scope = globalThis) {
  return (
    scope.isSecureContext === true &&
    typeof scope.crypto?.subtle?.encrypt === 'function' &&
    typeof scope.crypto?.getRandomValues === 'function'
  );
}

// ---------------------------------------------------------------------------------------------
// The page: thin DOM helpers.
// ---------------------------------------------------------------------------------------------

/** Writes to the page's one live status line. `tone` is 'info', 'ok' or 'error'. */
export function setStatus(message = '', tone = 'info') {
  const region = byId('status');
  region.textContent = message;
  region.classList.toggle('is-error', tone === 'error');
  region.classList.toggle('is-ok', tone === 'ok');
}

/** Shows or hides the page's progress bar. */
export function setBusy(busy) {
  byId('progress').hidden = !busy;
}

/**
 * Fails closed: without a secure origin and WebCrypto the page shows its fixed message and
 * hides everything that could be used.
 */
export function guardPage() {
  if (canEncrypt()) return true;
  failClosed();
  return false;
}

export function failClosed() {
  byId('app').hidden = true;
  byId('unsupported').hidden = false;
}

/**
 * Copies a field's value to the clipboard, or `text` when the caller holds the exact text and
 * the field only shows it. Call it directly from a click handler: browsers only allow the
 * clipboard during a user action. When the clipboard is not available the field's text is left
 * selected and the status line says so.
 */
export async function copyField(field, doneMessage, text = field.value) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(doneMessage, 'ok');
    return true;
  } catch {
    field.focus();
    field.select();
    setStatus('Copying is not available in this browser. The text is selected so that you can copy it yourself.', 'error');
    return false;
  }
}

/**
 * Fills the footer's contact line when the operator configured one. The server takes a contact
 * of up to 200 characters, and what is shown is cut by characters as well. A string counts in
 * units of which a character outside the basic plane has two: cut by those, such a contact
 * would be shown shorter than it was set, and the cut could fall inside a character.
 */
export function showContact(config) {
  const line = byId('contact');
  const contact = typeof config?.contact === 'string' ? Array.from(config.contact.trim()).slice(0, 200).join('') : '';
  if (!line || contact === '') return;
  line.textContent = `Operator contact: ${contact}`;
  line.hidden = false;
}

/** Marks the navigation link of the page being shown. */
export function markCurrentPage() {
  for (const link of document.querySelectorAll('.site-nav a')) {
    if (link.getAttribute('href') === location.pathname) link.setAttribute('aria-current', 'page');
  }
}

// ---------------------------------------------------------------------------------------------
// about.html
// ---------------------------------------------------------------------------------------------

async function startAboutPage() {
  markCurrentPage();
  let config;
  try {
    config = await createApi().getConfig();
  } catch {
    byId('instance-loading').hidden = true;
    byId('instance-error').hidden = false;
    return;
  }
  showContact(config);
  byId('instance-loading').hidden = true;
  byId(config.logs_client_ip ? 'records-with-ip' : 'records-without-ip').hidden = false;

  byId('fact-size').textContent = formatBytes(maxPlaintextBytes(config.max_bytes));
  byId('fact-lifetime').textContent = formatDuration(config.ttl.max);
  const views = Math.min(config.reads.max, 254);
  byId('fact-views').textContent = config.reads.unlimited ? `${views}, or unlimited until the link expires` : `${views}`;
  if (config.version !== null && /^[0-9A-Za-z.+_-]{1,40}$/.test(config.version)) {
    byId('fact-version').textContent = config.version;
    byId('fact-version-row').hidden = false;
  }
  if (config.assets !== null && /^[0-9a-f]{64}$/.test(config.assets)) {
    byId('fact-assets').textContent = config.assets;
    byId('fact-assets-row').hidden = false;
  }
  byId('instance-facts').hidden = false;
}

if (typeof document !== 'undefined' && document.querySelector('script[src="/assets/ui.mjs"]')) {
  startAboutPage();
}
