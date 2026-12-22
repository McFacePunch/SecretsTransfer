// The password generator page, and the pure function behind it. Importing this file where
// there is no document (the Node tests do) only defines things.

import { createApi } from './api.mjs';
import { byId, copyField, guardPage, markCurrentPage, setStatus, showContact } from './ui.mjs';

export const CHARSETS = Object.freeze({
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?',
});
export const MIN_LENGTH = 8;
export const MAX_LENGTH = 128;

const MAX_ROUNDS = 1000;

/**
 * Makes a password that is uniformly random among all strings of the given length that use
 * only the chosen character sets and contain at least one character from each of them.
 *
 * @param {number} length 8 to 128
 * @param {string[]} sets one or more of 'lower', 'upper', 'digits', 'symbols'
 * @param {(bytes: Uint8Array) => unknown} fillRandom fills the array with random bytes
 * @returns {string}
 */
export function generatePassword(length, sets, fillRandom = (bytes) => crypto.getRandomValues(bytes)) {
  if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
    throw new RangeError('length must be a whole number from 8 to 128');
  }
  const chosen = Array.isArray(sets) ? [...new Set(sets)] : [];
  if (chosen.length === 0 || chosen.some((name) => !Object.hasOwn(CHARSETS, name))) {
    throw new RangeError('sets must name at least one character set');
  }
  const alphabet = chosen.map((name) => CHARSETS[name]).join('');
  // Draw whole passwords until one has every chosen set in it. Keeping or patching a password
  // that misses a set would make some passwords more likely than others; starting over does not.
  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    const password = draw(length, alphabet, fillRandom);
    if (chosen.every((name) => Array.from(password).some((char) => CHARSETS[name].includes(char)))) {
      return password;
    }
  }
  throw new Error('the random source is not producing usable values');
}

// `count` characters, each uniformly random from `alphabet`.
function draw(count, alphabet, fillRandom) {
  // 256 is rarely a multiple of the alphabet size, so "byte % size" on every byte would favour
  // the first characters. Bytes at or above the largest multiple of the size are thrown away.
  const size = alphabet.length;
  const limit = 256 - (256 % size);
  let out = '';
  for (let round = 0; round < MAX_ROUNDS && out.length < count; round += 1) {
    const bytes = new Uint8Array(2 * (count - out.length));
    fillRandom(bytes);
    for (const byte of bytes) {
      if (byte < limit && out.length < count) out += alphabet[byte % size];
    }
    bytes.fill(0);
  }
  if (out.length < count) throw new Error('the random source is not producing usable values');
  return out;
}

function start() {
  // The page's own text says that it is still loading, for the case that this never runs.
  byId('waiting').hidden = true;
  markCurrentPage();
  if (!guardPage()) return;

  const output = byId('password');
  const lengthBox = byId('length');
  const slider = byId('length-slider');
  const boxes = {
    lower: byId('set-lower'),
    upper: byId('set-upper'),
    digits: byId('set-digits'),
    symbols: byId('set-symbols'),
  };
  let length = 20;

  function regenerate() {
    const sets = Object.keys(boxes).filter((name) => boxes[name].checked);
    try {
      output.value = generatePassword(length, sets);
      return true;
    } catch {
      output.value = '';
      setStatus('A password could not be generated in this browser.', 'error');
      return false;
    }
  }

  // Accepts a whole number from 8 to 128. With `settle`, anything else snaps to the nearest valid value.
  function useLength(text, settle) {
    const value = /^\d{1,4}$/.test(text.trim()) ? Number(text.trim()) : NaN;
    if (value >= MIN_LENGTH && value <= MAX_LENGTH) length = value;
    else if (!settle) return;
    else if (value < MIN_LENGTH) length = MIN_LENGTH;
    else if (value > MAX_LENGTH) length = MAX_LENGTH;
    if (settle || lengthBox.value.trim() !== String(length)) lengthBox.value = String(length);
    slider.value = String(length);
    regenerate();
  }

  lengthBox.addEventListener('input', () => useLength(lengthBox.value, false));
  lengthBox.addEventListener('change', () => useLength(lengthBox.value, true));
  slider.addEventListener('input', () => {
    lengthBox.value = slider.value;
    useLength(slider.value, true);
  });
  for (const box of Object.values(boxes)) {
    box.addEventListener('change', () => {
      if (Object.values(boxes).some((other) => other.checked)) {
        setStatus('');
        regenerate();
      } else {
        box.checked = true;
        setStatus('At least one kind of character has to stay selected.', 'error');
      }
    });
  }
  byId('regenerate').addEventListener('click', () => {
    if (regenerate()) setStatus('New password generated.', 'ok');
  });
  // The field is empty when no password could be made. Then nothing is written to the
  // clipboard, and nothing is called copied.
  byId('copy-password').addEventListener('click', async () => {
    if (output.value === '') {
      setStatus('There is no password to copy.', 'error');
      return;
    }
    await copyField(output, 'Password copied.');
  });
  output.addEventListener('focus', () => output.select());

  // Leaving the page clears the password. Coming back to a page the browser kept makes a new one.
  addEventListener('pagehide', () => {
    output.value = '';
  });
  addEventListener('pageshow', (event) => {
    if (event.persisted) regenerate();
  });

  useLength(lengthBox.value, true);
  byId('regenerate').disabled = false;
  byId('copy-password').disabled = false;

  // Only for the footer's contact line; the generator itself never talks to the server.
  createApi().getConfig().then(showContact, () => {});
}

if (typeof document !== 'undefined') start();
