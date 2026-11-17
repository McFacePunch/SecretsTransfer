// The create page: encrypt a text or a file in the browser, upload only the ciphertext, show
// the link. The decisions are pure functions at the top (tested in Node); the page code below
// them only moves values between the form and those functions.

import { createApi } from './api.mjs';
import { CryptoError, makeLink, maxPlaintextBytes, sanitizeFileName, seal } from './crypto.mjs';
import {
  byId,
  copyField,
  errorMessage,
  formatBytes,
  formatDuration,
  guardPage,
  linkSummary,
  markCurrentPage,
  setBusy,
  setStatus,
  showContact,
} from './ui.mjs';

const EXPIRY_STEPS = [300, 3600, 86400, 604800];
const READS_CEILING = 254;

/**
 * The lifetimes to offer, in seconds: 5 minutes, 1 hour, 1 day and 7 days, as far as the operator
 * allows them, and the operator's default, which is the one preselected. A default that is not
 * one of the four is offered as it is, in its place among them: the form never starts on a
 * lifetime the operator did not choose, and in particular never on a longer one.
 */
export function expiryChoices(ttl) {
  const selected = Math.min(Math.max(ttl.default, ttl.min), ttl.max);
  const options = EXPIRY_STEPS.filter((seconds) => seconds >= ttl.min && seconds <= ttl.max);
  if (!options.includes(selected)) {
    options.push(selected);
    options.sort((a, b) => a - b);
  }
  return { options, selected };
}

/** Which access choices to offer and which one starts selected. */
export function viewChoices(reads) {
  const max = Math.min(reads.max, READS_CEILING);
  const preferred = Math.min(Math.max(reads.default, 1), max);
  return {
    max,
    allowCount: max >= 2,
    allowUnlimited: reads.unlimited === true,
    selected: preferred >= 2 ? 'count' : 'once',
    count: Math.max(2, preferred),
  };
}

/** Turns the access part of the form into `{reads}`, or into `{message}` when it cannot be used. */
export function readsFromForm(choice, countText, choices) {
  if (choice === 'unlimited' && choices.allowUnlimited) return { reads: 'unlimited' };
  if (choice === 'count' && choices.allowCount) {
    const text = String(countText).trim();
    const count = /^\d{1,3}$/.test(text) ? Number(text) : NaN;
    if (count >= 2 && count <= choices.max) return { reads: count };
    return { message: `Enter a number of views from 2 to ${choices.max}.` };
  }
  return { reads: 1 };
}

/**
 * The reason the content cannot be sent, or null when it can. Empty input never reaches the
 * server, and neither does anything over the instance's limit.
 *
 * @param {{kind: 'text', text: string} | {kind: 'file', file: {name: string, size: number} | null}} content
 * @param {number} limit from maxPlaintextBytes()
 */
export function contentProblem(content, limit) {
  const utf8Length = (text) => new TextEncoder().encode(text).length;
  if (content.kind === 'text') {
    if (content.text.trim() === '') return 'Enter the text you want to share.';
    if (content.text.length > limit || utf8Length(content.text) > limit) {
      return `This text is too long. This instance accepts up to ${formatBytes(limit)}.`;
    }
    return null;
  }
  if (!content.file) return 'Choose the file you want to share.';
  if (content.file.size === 0) return 'This file is empty.';
  const room = limit - utf8Length(sanitizeFileName(content.file.name));
  if (content.file.size > room) {
    return `This file is too large (${formatBytes(content.file.size)}). This instance accepts files up to ${formatBytes(Math.max(0, room))}.`;
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------------------------

const api = createApi();
let config = null;
let choices = null;
let limit = 0;
let createdId = null;
let generation = 0;

function start() {
  // The page's own text says that it is still loading, for the case that this never runs.
  byId('waiting').hidden = true;
  markCurrentPage();
  if (!guardPage()) return;
  byId('kind-text').addEventListener('change', showKind);
  byId('kind-file').addEventListener('change', showKind);
  // Changing the number chooses "a set number of times". Only a change does: moving through
  // the field with the keyboard must not alter the choice.
  byId('views-number').addEventListener('input', () => {
    byId('views-count').checked = true;
  });
  byId('create').addEventListener('click', onCreate);
  byId('retry').addEventListener('click', loadConfig);
  byId('link').addEventListener('focus', () => byId('link').select());
  byId('copy-link').addEventListener('click', () => copyField(byId('link'), 'Link copied.'));
  byId('destroy').addEventListener('click', onDestroy);
  byId('new-secret').addEventListener('click', () => {
    resetPage();
    byId('kind-text').focus();
  });
  // Leaving the page clears the secret and the link from it.
  addEventListener('pagehide', resetPage);
  // Some browsers bring back the state of form controls after a reload: start from a known one.
  byId('compose').disabled = true;
  showKind();
  loadConfig();
}

function showKind() {
  const file = byId('kind-file').checked;
  byId('file-panel').hidden = !file;
  byId('text-panel').hidden = file;
}

async function loadConfig() {
  byId('retry').hidden = true;
  setStatus('Loading\u{2026}');
  try {
    config = await api.getConfig();
  } catch (error) {
    setStatus(errorMessage(error), 'error');
    byId('retry').hidden = false;
    return;
  }
  setStatus('');
  showContact(config);
  if (!config.create_allowed) {
    // The notice takes the place of the form: a form that can never be used is not shown.
    byId('compose').hidden = true;
    byId('restricted').hidden = false;
    return;
  }
  limit = maxPlaintextBytes(config.max_bytes);
  choices = viewChoices(config.reads);

  const expiry = expiryChoices(config.ttl);
  byId('expiry').replaceChildren(
    ...expiry.options.map((seconds) => {
      const option = document.createElement('option');
      option.value = String(seconds);
      option.textContent = formatDuration(seconds);
      option.selected = seconds === expiry.selected;
      return option;
    }),
  );

  byId('views-count-row').hidden = !choices.allowCount;
  byId('views-unlimited-row').hidden = !choices.allowUnlimited;
  byId('views-number').max = String(choices.max);
  byId('views-number').value = String(choices.count);
  byId('views-range').textContent = `(2 to ${choices.max})`;
  byId(choices.selected === 'count' ? 'views-count' : 'views-once').checked = true;
  byId('file-hint').textContent = `Up to ${formatBytes(limit)}. The file name is encrypted together with the contents.`;
  byId('compose').disabled = false;
}

function readForm() {
  const refuse = (message, focusId) => {
    setStatus(message, 'error');
    byId(focusId).focus();
    return null;
  };
  const isFile = byId('kind-file').checked;
  const content = isFile
    ? { kind: 'file', file: byId('secret-file').files[0] ?? null }
    : { kind: 'text', text: byId('secret-text').value };
  const problem = contentProblem(content, limit);
  if (problem) return refuse(problem, isFile ? 'secret-file' : 'secret-text');
  const choice = document.querySelector('input[name="views"]:checked')?.value ?? 'once';
  const views = readsFromForm(choice, byId('views-number').value, choices);
  if (views.message) return refuse(views.message, 'views-number');
  return { content, ttl: Number(byId('expiry').value), reads: views.reads };
}

async function onCreate() {
  const compose = byId('compose');
  if (compose.disabled) return;
  const input = readForm();
  if (!input) return;
  const mine = generation;
  compose.disabled = true;
  setBusy(true);
  let fileBytes = null;
  let created = false;
  try {
    let item = input.content;
    if (item.kind === 'file') {
      setStatus('Reading the file\u{2026}');
      try {
        fileBytes = new Uint8Array(await item.file.arrayBuffer());
      } catch {
        setStatus('The file could not be read. Choose it again.', 'error');
        return;
      }
      item = { kind: 'file', name: item.file.name, data: fileBytes };
    }
    setStatus('Encrypting in your browser\u{2026}');
    const { blob, key } = await seal(item);
    if (blob.length > config.max_bytes) throw new CryptoError('too_large');
    setStatus('Uploading the encrypted secret\u{2026}');
    const { id, expiresIn } = await api.createSecret(blob, { ttl: input.ttl, reads: input.reads });
    const link = await makeLink(location.origin, id, key);
    if (mine !== generation) return;
    showResult(link, id, expiresIn, input.reads);
    created = true;
  } catch (error) {
    if (mine === generation) setStatus(errorMessage(error), 'error');
  } finally {
    if (fileBytes) fileBytes.fill(0);
    setBusy(false);
    compose.disabled = false;
    // Locking the form took the keyboard focus off the button: after a failure, put it back.
    if (!created && mine === generation) byId('create').focus();
  }
}

function showResult(link, id, expiresIn, reads) {
  createdId = id;
  byId('secret-text').value = '';
  byId('secret-file').value = '';
  byId('link').value = link;
  byId('summary').textContent = linkSummary(expiresIn, reads);
  byId('destroy').disabled = false;
  byId('compose').hidden = true;
  byId('result').hidden = false;
  setStatus('');
  byId('result-title').focus();
}

async function onDestroy() {
  if (createdId === null) return;
  const mine = generation;
  const button = byId('destroy');
  button.disabled = true;
  // "Create another" empties the page, and an answer that comes to an emptied page is dropped
  // without a word: also the answer that the secret may still be there. So it waits as well.
  byId('new-secret').disabled = true;
  setBusy(true);
  setStatus('Destroying the secret\u{2026}');
  try {
    await api.deleteSecret(createdId);
  } catch (error) {
    if (mine !== generation) return;
    setStatus(`The secret may not have been destroyed. ${errorMessage(error)}`, 'error');
    button.disabled = false;
    button.focus();
    return;
  } finally {
    setBusy(false);
    // Only the answer that the page still waits for gives the button back. A browser may keep
    // a page that was left and bring it back: the answer to a destroy from before that must
    // not free the button while a later destroy is on its way.
    if (mine === generation) byId('new-secret').disabled = false;
  }
  if (mine !== generation) return;
  resetPage();
  setStatus('The secret was destroyed. Its link no longer works.', 'ok');
  byId('kind-text').focus();
}

// Back to the empty form: nothing secret stays on the page.
function resetPage() {
  generation += 1;
  createdId = null;
  byId('link').value = '';
  byId('summary').textContent = '';
  byId('secret-text').value = '';
  byId('secret-file').value = '';
  byId('destroy').disabled = false;
  byId('new-secret').disabled = false;
  byId('result').hidden = true;
  // Where creating is restricted there is no form to go back to.
  byId('compose').hidden = config !== null && !config.create_allowed;
  setStatus('');
}

if (typeof document !== 'undefined') start();
