// SecretsTransfer link and blob format, version 1.
//
// This file is pure: no DOM, no network, no storage. The pages, the Node tests and the
// reference client (examples/st.mjs) all import this same file.
//
// Link    <origin>/s#1.<id>.<key>.<check>
//           id     32 lowercase hex characters, chosen by the server
//           key    43 characters of unpadded base64url: 32 random bytes that never leave the client
//           check  4 lowercase hex characters: the first two bytes of SHA-256 over "<id>.<key>"
//
// Blob    0x01 | 12-byte IV | AES-256-GCM ciphertext | 16-byte tag
//           The additional authenticated data is the single version byte 0x01.
//
// Frame   kind (0 text, 1 file) | N | N bytes of file name | L (4 bytes, big-endian) |
//         L bytes of content | zero bytes up to the next multiple of 1024
//           The frame is the plaintext. The padding hides the exact length of short secrets.
//           It ends at that multiple: open() refuses a frame with more padding than that, so
//           that every item has exactly one encoding.
//
// There is deliberately no way to encrypt with a caller-supplied key or IV: seal() makes both
// itself on every call, so a key can never be used twice.

const VERSION = 0x01;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const BLOB_OVERHEAD = 1 + IV_BYTES + TAG_BYTES;
const FRAME_BLOCK = 1024;
const FRAME_HEADER = 6;
const KIND_TEXT = 0x00;
const KIND_FILE = 0x01;
const CONTENT_MAX_BYTES = 0xffffffff;

const NAME_MAX_CHARS = 100;
const NAME_MAX_BYTES = 255;
const NAME_FALLBACK = 'download.bin';

const ID_PATTERN = /^[0-9a-f]{32}$/;
const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const LINK_PATTERN = /^#1\.([0-9a-f]{32})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{4})/;

// Removed from every file name: control characters (Cc: C0, DEL and C1); lone surrogates (Cs);
// the bidirectional controls, which can make "exe.txt" read as "txt.exe"; line and paragraph
// separators (Zl, Zp); the deprecated format characters U+206A to U+206F; the byte-order mark;
// both path separators; and the characters Windows reserves.
const NAME_UNSAFE = /[\p{Cc}\p{Cs}\p{Bidi_Control}\p{Zl}\p{Zp}\u{206A}-\u{206F}\u{FEFF}\/\\<>:"|?*]/gu;
// A run of blanks, which becomes one space: white space, and the five characters that are drawn
// as a blank without being white space (four Hangul fillers and the empty Braille pattern). A
// page shows a run of spaces as one space, and a list of files cuts a long name short: with a
// run in it, the name that is shown would not be the name that is saved.
const NAME_BLANKS = /[\s\u{115F}\u{1160}\u{2800}\u{3164}\u{FFA0}]+/gu;
// One character that may not start a name, and one that may not end it. A shell reads a hyphen
// at the start of a name as an option, and a tilde there as a home directory.
const NAME_START = /[\s.~-]/u;
const NAME_END = /[\s.]/u;
// The names Windows opens as devices instead of files, in upper case. The digit after COM and
// LPT may also be a superscript one, two or three.
const NAME_DEVICE = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u{B9}\u{B2}\u{B3}])$/u;
const NAME_EXTENSION = /\.[^\s.]{1,15}$/u;

const ADDITIONAL_DATA = new Uint8Array([VERSION]);
const utf8 = new TextEncoder();

/**
 * The only error this module throws on purpose. `code` is one of:
 *   bad_link     the id or key does not have the v1 shape
 *   bad_version  the blob was written in a format this code does not know
 *   corrupt      the blob cannot be opened with this key (wrong key, damage and tampering are
 *                deliberately one code) or its contents are malformed
 *   too_large    the content does not fit the format
 * The message is the code, so no input ever ends up in error text.
 */
export class CryptoError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CryptoError';
    this.code = code;
  }
}

/**
 * Encrypts one item under a fresh random key and a fresh random IV.
 *
 * @param {{kind: 'text', text: string} | {kind: 'file', name: string, data: Uint8Array}} item
 * @returns {Promise<{blob: Uint8Array, key: string}>} the bytes to upload and the key for the link
 */
export async function seal(item) {
  const frame = buildFrame(item);
  const keyBytes = new Uint8Array(KEY_BYTES);
  const iv = new Uint8Array(IV_BYTES);
  try {
    crypto.getRandomValues(keyBytes);
    crypto.getRandomValues(iv);
    const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: ADDITIONAL_DATA, tagLength: TAG_BYTES * 8 },
        aesKey,
        frame,
      ),
    );
    const blob = new Uint8Array(1 + IV_BYTES + sealed.length);
    blob[0] = VERSION;
    blob.set(iv, 1);
    blob.set(sealed, 1 + IV_BYTES);
    return { blob, key: encodeKey(keyBytes) };
  } finally {
    frame.fill(0);
    keyBytes.fill(0);
  }
}

/**
 * Decrypts a blob. Every failure after the version check is the single code `corrupt`.
 * A file's name comes back already sanitised.
 *
 * @param {Uint8Array | ArrayBuffer} blob
 * @param {string} key the 43-character key from the link
 * @returns {Promise<{kind: 'text', text: string} | {kind: 'file', name: string, data: Uint8Array}>}
 */
export async function open(blob, key) {
  const keyBytes = decodeKey(key);
  let frame = null;
  try {
    const bytes = blob instanceof ArrayBuffer ? new Uint8Array(blob) : blob;
    if (!(bytes instanceof Uint8Array) || bytes.length < 1) throw new CryptoError('corrupt');
    if (bytes[0] !== VERSION) throw new CryptoError('bad_version');
    if (bytes.length < BLOB_OVERHEAD) throw new CryptoError('corrupt');
    try {
      const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
      frame = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: bytes.subarray(1, 1 + IV_BYTES),
            additionalData: ADDITIONAL_DATA,
            tagLength: TAG_BYTES * 8,
          },
          aesKey,
          bytes.subarray(1 + IV_BYTES),
        ),
      );
    } catch {
      throw new CryptoError('corrupt');
    }
    return parseFrame(frame);
  } finally {
    keyBytes.fill(0);
    if (frame) frame.fill(0);
  }
}

/**
 * Builds the link for a stored secret.
 *
 * @param {string} origin for example the value of location.origin
 * @param {string} id the id the server returned
 * @param {string} key the key seal() returned
 * @returns {Promise<string>}
 */
export async function makeLink(origin, id, key) {
  if (typeof origin !== 'string' || typeof id !== 'string' || !ID_PATTERN.test(id)) {
    throw new CryptoError('bad_link');
  }
  decodeKey(key).fill(0);
  return `${withoutTrailingSlashes(origin)}/s#1.${id}.${key}.${await checkDigits(id, key)}`;
}

/**
 * Reads the id and key out of a link or out of its fragment. Text after the check digits is
 * ignored. Returns null for anything that is not a complete, undamaged v1 link.
 *
 * @param {string} hashOrUrl a whole link, or the fragment including its leading "#"
 * @returns {Promise<{id: string, key: string} | null>}
 */
export async function parseLink(hashOrUrl) {
  if (typeof hashOrUrl !== 'string') return null;
  const start = hashOrUrl.indexOf('#');
  if (start < 0) return null;
  const match = LINK_PATTERN.exec(hashOrUrl.slice(start));
  if (!match) return null;
  const [, id, key, check] = match;
  try {
    decodeKey(key).fill(0);
  } catch {
    return null;
  }
  if ((await checkDigits(id, key)) !== check) return null;
  return { id, key };
}

/**
 * Cleans a file name before it is shown or saved under. Used on both sides: before a name is
 * encrypted and again after it is decrypted, because the sender is not trusted.
 * It removes paths, control and direction characters and the characters Windows reserves,
 * turns every run of blanks into one space, and takes dots, hyphens and tildes off the start.
 * The result is never empty, at most 100 characters and at most 255 bytes of UTF-8, never the
 * name of a Windows device, and the same when it is put through this function again.
 * It does not make a name trustworthy: "photo.jpg.exe" passes unchanged.
 *
 * @param {unknown} name
 * @returns {string}
 */
export function sanitizeFileName(name) {
  const text = (typeof name === 'string' ? name : '').replace(NAME_UNSAFE, '').replace(NAME_BLANKS, ' ');
  let clean = capFileName(trimName(text));
  // Looked at last, on the name as it would be saved: "-nul" is no device name, and "nul",
  // which is left of it, is one. The "_" in front keeps the result from ever being one.
  if (isDeviceName(clean)) clean = capFileName(`_${clean}`);
  return clean || NAME_FALLBACK;
}

/**
 * The most content bytes that fit in a blob of at most `maxBlobBytes`: the largest frame (a
 * multiple of 1024) that fits beside the 29 bytes of blob overhead, minus the 6 fixed frame
 * header bytes. A file's name, in UTF-8, counts against the same allowance.
 *
 * @param {number} maxBlobBytes the server's `max_bytes`
 * @returns {number}
 */
export function maxPlaintextBytes(maxBlobBytes) {
  if (typeof maxBlobBytes !== 'number' || !Number.isFinite(maxBlobBytes)) return 0;
  const frameBytes = Math.floor((maxBlobBytes - BLOB_OVERHEAD) / FRAME_BLOCK) * FRAME_BLOCK;
  return Math.min(Math.max(0, frameBytes - FRAME_HEADER), CONTENT_MAX_BYTES);
}

/**
 * The length of a text in UTF-8, in bytes, for a text that is secret: the text of a secret, or
 * the name of a file, which is encrypted with the file and is as secret as the file. Measuring
 * makes an encoded copy of the text, and that copy is overwritten here before it is let go.
 * The pages and the reference client measure through this function: none of them has an
 * encoder of its own, whose copy would stay.
 *
 * @param {string} text
 * @returns {number}
 */
export function utf8Length(text) {
  const bytes = utf8.encode(text);
  const { length } = bytes;
  bytes.fill(0);
  return length;
}

function buildFrame(item) {
  let kind;
  let name;
  let content;
  if (item && item.kind === 'text' && typeof item.text === 'string') {
    kind = KIND_TEXT;
    name = new Uint8Array(0);
    content = utf8.encode(item.text);
  } else if (item && item.kind === 'file' && item.data instanceof Uint8Array) {
    kind = KIND_FILE;
    name = utf8.encode(sanitizeFileName(item.name));
    content = item.data;
  } else {
    throw new TypeError('seal() takes {kind: "text", text} or {kind: "file", name, data}');
  }
  try {
    if (content.length > CONTENT_MAX_BYTES) throw new CryptoError('too_large');
    const used = FRAME_HEADER + name.length + content.length;
    const frame = new Uint8Array(Math.ceil(used / FRAME_BLOCK) * FRAME_BLOCK);
    frame[0] = kind;
    frame[1] = name.length;
    frame.set(name, 2);
    new DataView(frame.buffer).setUint32(2 + name.length, content.length, false);
    frame.set(content, FRAME_HEADER + name.length);
    return frame;
  } finally {
    // The encoded text and the encoded name are this function's own copies of what is secret.
    // A file's bytes belong to the caller.
    name.fill(0);
    if (kind === KIND_TEXT) content.fill(0);
  }
}

function parseFrame(frame) {
  if (frame.length === 0 || frame.length % FRAME_BLOCK !== 0) throw new CryptoError('corrupt');
  const kind = frame[0];
  const nameLength = frame[1];
  if (kind !== KIND_TEXT && kind !== KIND_FILE) throw new CryptoError('corrupt');
  if (kind === KIND_TEXT && nameLength !== 0) throw new CryptoError('corrupt');
  const contentStart = FRAME_HEADER + nameLength;
  if (contentStart > frame.length) throw new CryptoError('corrupt');
  const contentLength = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(2 + nameLength, false);
  const contentEnd = contentStart + contentLength;
  if (contentEnd > frame.length) throw new CryptoError('corrupt');
  // The padding goes up to the next multiple of 1024 and no further, so that an item has
  // exactly one encoding and every client accepts the same frames.
  if (frame.length !== Math.ceil(contentEnd / FRAME_BLOCK) * FRAME_BLOCK) throw new CryptoError('corrupt');
  for (let i = contentEnd; i < frame.length; i += 1) {
    if (frame[i] !== 0) throw new CryptoError('corrupt');
  }
  try {
    // Strict decoding: invalid UTF-8 is an error, and a leading U+FEFF is kept as content.
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    if (kind === KIND_TEXT) {
      return { kind: 'text', text: decoder.decode(frame.subarray(contentStart, contentEnd)) };
    }
    const name = sanitizeFileName(decoder.decode(frame.subarray(2, 2 + nameLength)));
    return { kind: 'file', name, data: frame.slice(contentStart, contentEnd) };
  } catch {
    throw new CryptoError('corrupt');
  }
}

function capFileName(name) {
  const fits = (text) => Array.from(text).length <= NAME_MAX_CHARS && utf8Length(text) <= NAME_MAX_BYTES;
  if (fits(name)) return name;
  // Shorten the part before a short extension, so the file still opens with the right program.
  const found = NAME_EXTENSION.exec(name);
  const extension = found !== null && found.index > 0 ? found[0] : '';
  const stem = Array.from(name.slice(0, name.length - extension.length)).slice(0, NAME_MAX_CHARS - Array.from(extension).length);
  while (stem.length > 1 && utf8Length(stem.join('') + extension) > NAME_MAX_BYTES) stem.pop();
  return trimName(stem.join('')) + extension;
}

// True for a name Windows would open as a device: "nul", "NUL.txt", "con .tar.gz", "COM1".
// Only the part before the first dot counts, without the white space at its end, in any mix of
// upper and lower case. This errs on the side of calling a name a device.
function isDeviceName(name) {
  const dot = name.indexOf('.');
  let end = dot < 0 ? name.length : dot;
  while (end > 0 && NAME_END.test(name[end - 1])) end -= 1;
  return NAME_DEVICE.test(name.slice(0, end).toUpperCase());
}

// Drops dots, white space, hyphens and tildes from the start, and dots and white space from the
// end. Written as two loops because the obvious regular expression for the end takes quadratic
// time on a long run of dots in the middle of a name.
function trimName(text) {
  let start = 0;
  let end = text.length;
  while (start < end && NAME_START.test(text[start])) start += 1;
  while (end > start && NAME_END.test(text[end - 1])) end -= 1;
  return text.slice(start, end);
}

function withoutTrailingSlashes(text) {
  let end = text.length;
  while (end > 0 && text[end - 1] === '/') end -= 1;
  return text.slice(0, end);
}

async function checkDigits(id, key) {
  // The text that is hashed holds the key, so its encoded copy is overwritten like the bytes of a key.
  const encoded = utf8.encode(`${id}.${key}`);
  try {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoded));
    return hexByte(digest[0]) + hexByte(digest[1]);
  } finally {
    encoded.fill(0);
  }
}

function hexByte(byte) {
  return byte.toString(16).padStart(2, '0');
}

// base64url without padding, for exactly one size: a 32-byte key is 43 characters.
function encodeKey(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

// Strict: exact length, the base64url alphabet only, and no stray bits in the last character,
// so one key has exactly one spelling.
function decodeKey(text) {
  if (typeof text !== 'string' || !KEY_PATTERN.test(text)) throw new CryptoError('bad_link');
  const binary = atob(`${text.replaceAll('-', '+').replaceAll('_', '/')}=`);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  if (bytes.length !== KEY_BYTES || encodeKey(bytes) !== text) {
    bytes.fill(0);
    throw new CryptoError('bad_link');
  }
  return bytes;
}
