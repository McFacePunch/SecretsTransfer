#!/usr/bin/env node
// SecretsTransfer reference client. No dependencies; Node 22 or newer.
//
//   node examples/st.mjs send <origin> [--text <text> | --file <path>] [--ttl <seconds>] [--reads <n|unlimited>]
//   node examples/st.mjs receive <link | -> [--out <path>]
//   node examples/st.mjs destroy <link | ->
//
// It uses the same crypto.mjs and api.mjs as the web pages, but from your own copy of the code:
// nothing the server sends is ever run. It is also the worked example for anyone writing
// another client: send(), receive() and destroy() below are the whole protocol.
//
// The key and the link are printed in exactly one place: the single line `send` writes to
// standard output. No message, error or log line ever contains them.

import { realpathSync } from 'node:fs';
import { open as openFile, readFile, stat, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { ApiError, createApi, revealUsedNothing } from '../web/assets/api.mjs';
import { CryptoError, makeLink, maxPlaintextBytes, open, parseLink, sanitizeFileName, seal } from '../web/assets/crypto.mjs';

const USAGE = `Usage:
  node examples/st.mjs send <origin> [--text <text> | --file <path>] [--ttl <seconds>] [--reads <n|unlimited>]
  node examples/st.mjs receive <link | -> [--out <path>]
  node examples/st.mjs destroy <link | ->

send     encrypts locally, uploads the ciphertext and prints the link (and nothing else) on
         standard output. Without --text or --file the secret is read from standard input,
         which also keeps it out of the process list and the shell history.
receive  prints a text secret on standard output. A file is saved in the current directory
         as st-received-<12 random hex digits>.bin, or in the temporary directory if that
         fails. The name that the sender gave the file is reported and not used: the sender
         is not trusted, and other programs load files by their names. --out chooses the
         path. Existing files are never overwritten.
         What is left of the link's views is reported on standard error. On a terminal,
         control characters in a text are shown as escapes such as \\x1b, because a sender
         could use them to rewrite the screen. A pipe or --out gets the text exactly.
destroy  deletes the secret from the server.

<origin> is the address of the instance, for example https://secrets.example
<link> is the whole link. Whoever has it can open the secret, and a command line shows in
the process list and stays in the shell history: write - in its place, and the link is read
from the first line of standard input instead.
An option value that starts with a dash is written as --text=-value`;

/** A failure this client detected itself. `code` is stable; `message` is safe to print. */
export class ClientError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientError';
    this.code = code;
  }
}

/**
 * Encrypts one item locally, stores the ciphertext and returns the link.
 *
 * @param {string} origin the instance, for example "https://secrets.example"
 * @param {{kind: 'text', text: string} | {kind: 'file', name: string, data: Uint8Array}} item
 * @param {{ttl?: number, reads?: number | 'unlimited', fetch?: typeof fetch}} [options]
 *   seconds to live and views allowed (the instance's defaults when left out)
 * @returns {Promise<{link: string, expiresIn: number}>}
 */
export async function send(origin, item, options = {}) {
  return upload(await connect(origin, options), item);
}

/**
 * Fetches and decrypts the secret behind a link. This uses up one view. A damaged link is
 * refused before anything is requested. After a failure, revealUsedNothing() from api.mjs
 * says whether the view is certainly still there.
 *
 * @param {string} link
 * @param {{fetch?: typeof fetch}} [options]
 * @returns {Promise<{item: {kind: 'text', text: string} | {kind: 'file', name: string, data: Uint8Array},
 *   remaining: number | 'unlimited' | null, expiresIn: number | null}>}
 *   `remaining` 0 means this was the last view and the secret is destroyed
 */
export async function receive(link, options = {}) {
  const { base, id, key } = await readLink(link);
  const { blob, remaining, expiresIn } = await createApi(base, options.fetch).revealSecret(id);
  const item = await open(blob, key);
  return { item, remaining, expiresIn };
}

/**
 * Deletes the secret behind a link from the server. Resolves when the server confirms, whether
 * or not the secret still existed.
 *
 * @param {string} link
 * @param {{fetch?: typeof fetch}} [options]
 * @returns {Promise<void>}
 */
export async function destroy(link, options = {}) {
  const { base, id } = await readLink(link);
  await createApi(base, options.fetch).deleteSecret(id);
}

// Every C0 control except tab and line feed, DEL, and every C1 control. A carriage return
// counts unless a line feed follows it directly: that pair is an ordinary line ending.
const TERMINAL_CONTROLS = /\r(?!\n)|[\0-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

/**
 * A text in a form that is safe to show on a terminal. A terminal obeys control sequences, and
 * the sender of a secret is not trusted: with them a text could erase or rewrite what is on
 * the screen, set the window title or, on some terminals, replace the clipboard. Every control
 * character is therefore replaced by a visible escape such as \x1b. Tabs and line endings stay.
 *
 * @param {string} text
 * @returns {{text: string, replaced: number}} what to show, and how many characters were replaced
 */
export function printable(text) {
  let replaced = 0;
  const shown = text.replace(TERMINAL_CONTROLS, (control) => {
    replaced += 1;
    return `\\x${control.charCodeAt(0).toString(16).padStart(2, '0')}`;
  });
  return { text: shown, replaced };
}

// The first half of a send: ask the instance for its limits, and settle the lifetime and the
// number of views. Nothing secret is involved yet.
async function connect(origin, options) {
  const base = originOf(origin);
  const api = createApi(base, options.fetch);
  const config = await api.getConfig();
  if (!config.create_allowed) {
    throw new ClientError('create_not_allowed', 'creating secrets is restricted on this instance');
  }
  const ttl = options.ttl ?? config.ttl.default;
  if (!Number.isSafeInteger(ttl) || ttl < config.ttl.min || ttl > config.ttl.max) {
    throw new ClientError('bad_ttl', `--ttl must be from ${config.ttl.min} to ${config.ttl.max} seconds on this instance`);
  }
  const reads = options.reads ?? config.reads.default;
  const mostReads = Math.min(config.reads.max, 254);
  if (reads === 'unlimited' ? !config.reads.unlimited : !Number.isSafeInteger(reads) || reads < 1 || reads > mostReads) {
    const unlimited = config.reads.unlimited ? ' or the word unlimited' : '';
    throw new ClientError('bad_reads', `--reads must be from 1 to ${mostReads}${unlimited} on this instance`);
  }
  return { base, api, ttl, reads, limit: maxPlaintextBytes(config.max_bytes) };
}

// The second half: check the size, encrypt, upload the ciphertext, build the link.
async function upload({ base, api, ttl, reads, limit }, item) {
  const isText = item?.kind === 'text' && typeof item.text === 'string';
  const isFile = item?.kind === 'file' && item.data instanceof Uint8Array;
  if (!isText && !isFile) throw new ClientError('bad_item', 'there is nothing to send');
  const utf8Length = (text) => new TextEncoder().encode(text).length;
  const size = isText ? utf8Length(item.text) : item.data.length;
  const nameBytes = isText ? 0 : utf8Length(sanitizeFileName(item.name));
  if (size === 0) throw new ClientError('empty', 'there is nothing to send: the secret is empty');
  if (size + nameBytes > limit) throw tooLarge();

  // A fresh key and IV are made inside seal(). Only `blob`, the ciphertext, goes to the server.
  // The key goes into the link and nowhere else.
  const { blob, key } = await seal(item);
  const { id, expiresIn } = await api.createSecret(blob, { ttl, reads });
  return { link: await makeLink(base, id, key), expiresIn };
}

function tooLarge() {
  return new ClientError('too_large', 'the secret is larger than this instance accepts');
}

function originOf(text) {
  let url = null;
  try {
    url = new URL(text);
  } catch {
    // Reported below without echoing the input.
  }
  const isWeb = url !== null && (url.protocol === 'https:' || url.protocol === 'http:');
  if (!isWeb || url.pathname !== '/' || url.search !== '' || url.hash !== '' || url.username !== '' || url.password !== '') {
    throw new ClientError('bad_origin', 'the origin must look like https://host or https://host:port');
  }
  return checkedOrigin(url);
}

async function readLink(link) {
  let url = null;
  try {
    url = new URL(link);
  } catch {
    // Reported below without echoing the input: it may contain a key.
  }
  const isWeb = url !== null && (url.protocol === 'https:' || url.protocol === 'http:');
  const parsed = isWeb ? await parseLink(url.hash) : null;
  if (!parsed) throw new ClientError('bad_link', 'the link is incomplete or damaged; nothing was requested');
  return { base: checkedOrigin(url), id: parsed.id, key: parsed.key };
}

// The origin of an address that may be asked. With NODE_TLS_REJECT_UNAUTHORIZED=0 in the
// environment (some CI images and old shell profiles set it) Node accepts any certificate. The
// key would stay here all the same, but whoever sits on the path would get ids and ciphertext,
// and could destroy secrets or use up their views. So no https address is asked for anything
// while it is set. Every request of this client goes to an origin that came through here.
function checkedOrigin(url) {
  if (url.protocol === 'https:' && process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    throw new ClientError(
      'tls_unchecked',
      'NODE_TLS_REJECT_UNAUTHORIZED=0 is set, which switches the checking of certificates off: unset it ' +
        '(a private CA is named with NODE_EXTRA_CA_CERTS); nothing was requested',
    );
  }
  return url.origin;
}

// ---------------------------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------------------------

class UsageError extends Error {}

const SENTENCES = {
  network: 'the server could not be reached',
  bad_response: 'the server gave an unexpected answer',
  not_found: 'this secret does not exist, has expired, or was already viewed',
  create_not_allowed: 'creating secrets is restricted on this instance',
  too_large: 'the secret is larger than this instance accepts',
  rate_limited: 'the server is limiting requests from this network',
  busy: 'the server is busy',
  unavailable: 'the service is temporarily unavailable',
  storage_full: 'this instance has no room for new secrets right now',
  timeout: 'the request took too long',
  internal: 'the server ran into a problem',
  bad_link: 'the link is incomplete or damaged',
  bad_version: 'the secret was stored in a format this client cannot read; a view may have been used',
  corrupt: 'the key in the link does not match the stored secret; a view may have been used',
};

// A whole link is far shorter than this. Reading one from standard input stops at the end of
// the first line, or here.
const LINK_INPUT_BYTES = 4096;

// Never prints an error's own text or stack: either could carry input, and input can be a link.
function describe(error) {
  if (error instanceof ClientError) return error.message;
  if (error instanceof ApiError || error instanceof CryptoError) {
    const sentence = Object.hasOwn(SENTENCES, error.code) ? SENTENCES[error.code] : `the server did not accept the request (${error.code})`;
    return Number.isFinite(error.retryAfter) ? `${sentence}; try again in ${error.retryAfter} seconds` : sentence;
  }
  const kind = typeof error?.name === 'string' && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'unknown';
  return `unexpected failure (${kind})`;
}

// A failed receive may still have cost a view. Unless the server certainly handed nothing out,
// the message says so. A damaged link (nothing was requested) and a failed decryption (its
// sentence says it already) pass through as they are. Only a body that broke off is known to
// be the secret on its way. A whole answer with status 200 that is not a blob is as a rule
// somebody else's. It can also be what is left of the blob after something on the way cut or
// changed it: nothing says which, or what became of the request.
function withViewsWarning(error) {
  if (!(error instanceof ApiError) || revealUsedNothing(error)) return error;
  if (error.code === 'network' && error.status === 200) {
    return new ClientError(error.code, 'the server sent the secret but the download broke off; that view has been used');
  }
  return new ClientError(error.code, `${describe(error)}; a view may have been used`);
}

function readOptions(args, options) {
  let parsed;
  try {
    parsed = parseArgs({ args, options, allowPositionals: true, strict: true });
  } catch {
    throw new UsageError();
  }
  if (parsed.positionals.length !== 1) throw new UsageError();
  return { values: parsed.values, target: parsed.positionals[0] };
}

async function readSecret(run) {
  if (run.stdin.isTTY) run.note('reading the secret from standard input; finish with Ctrl-D');
  const chunks = [];
  for await (const chunk of run.stdin) chunks.push(chunk);
  return Buffer.concat(chunks);
}

// "-" in place of a link means: the link is the first line of standard input. A link given
// that way appears in no process list and in no shell history.
async function linkFrom(target, run) {
  if (target !== '-') return target;
  if (run.stdin.isTTY) run.note('reading the link from standard input; paste it and press Enter');
  const chunks = [];
  let size = 0;
  for await (const chunk of run.stdin) {
    const bytes = Buffer.from(chunk);
    chunks.push(bytes);
    size += bytes.length;
    if (bytes.includes(0x0a) || size >= LINK_INPUT_BYTES) break;
  }
  const [line] = Buffer.concat(chunks).toString('utf8').split('\n', 1);
  return line.trim();
}

async function cliSend(args, run) {
  const text = { type: 'string' };
  const { values, target } = readOptions(args, { text, file: text, ttl: text, reads: text });
  if (values.text !== undefined && values.file !== undefined) throw new UsageError();
  const options = { fetch: run.fetch };
  if (values.ttl !== undefined) {
    if (!/^\d{1,9}$/.test(values.ttl)) throw new UsageError();
    options.ttl = Number(values.ttl);
  }
  if (values.reads !== undefined) {
    if (values.reads !== 'unlimited' && !/^\d{1,3}$/.test(values.reads)) throw new UsageError();
    options.reads = values.reads === 'unlimited' ? 'unlimited' : Number(values.reads);
  }

  // The instance is asked for its limits first, so a file that is too large is never read and
  // a secret is never typed in for a server that cannot be reached.
  const session = await connect(target, options);

  let item;
  if (values.file !== undefined) {
    let size = -1;
    try {
      const info = await stat(values.file);
      if (info.isFile()) size = info.size;
    } catch {
      // Reported below.
    }
    if (size < 0) throw new ClientError('input', 'the file given with --file cannot be read');
    if (size > session.limit) throw tooLarge();
    try {
      item = { kind: 'file', name: basename(values.file), data: await readFile(values.file) };
    } catch {
      throw new ClientError('input', 'the file given with --file cannot be read');
    }
  } else if (values.text !== undefined) {
    item = { kind: 'text', text: values.text };
  } else {
    try {
      item = { kind: 'text', text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await readSecret(run)) };
    } catch {
      throw new ClientError('input', 'standard input is not valid UTF-8 text; send binary data with --file');
    }
  }

  const { link, expiresIn } = await upload(session, item);
  run.stdout.write(`${link}\n`);
  run.note(`stored; expires in ${expiresIn} seconds`);
}

async function cliReceive(args, run) {
  const { values, target } = readOptions(args, { out: { type: 'string' } });
  const link = await linkFrom(target, run);

  // With --out, the file is claimed before a view is used, so a secret is never fetched and
  // then lost because it could not be written. "wx" fails if the path already exists.
  let claimed = null;
  if (values.out !== undefined) {
    try {
      claimed = await openFile(values.out, 'wx', 0o600);
    } catch (error) {
      const why = error?.code === 'EEXIST' ? 'already exists' : 'cannot be created';
      throw new ClientError('output', `the --out file ${why}; nothing was requested`);
    }
  }

  let result;
  try {
    result = await receive(link, { fetch: run.fetch });
  } catch (error) {
    if (claimed) {
      await claimed.close().catch(() => {});
      await unlink(values.out).catch(() => {});
    }
    throw withViewsWarning(error);
  }

  const { item, remaining, expiresIn } = result;
  if (claimed) {
    try {
      await claimed.writeFile(item.kind === 'text' ? item.text : item.data);
      await flushAndClose(claimed);
    } catch {
      await claimed.close().catch(() => {});
      throw new ClientError('output', 'the secret was fetched but could not be written to the --out file');
    }
    run.note(`saved to ${values.out}`);
  } else if (item.kind === 'text') {
    printText(item.text, run);
  } else {
    // The name is the sender's word. It is shown, between quotes that no sanitised name can
    // hold, and it decides nothing: the file gets a name of this client's own making.
    run.note(`the sender named the file "${sanitizeFileName(item.name)}"`);
    run.note(`saved the file to ${await saveNew(item.data)}`);
  }

  if (remaining === 0) run.note('that was the last view; the secret is now destroyed');
  else if (remaining === 'unlimited') run.note(`unlimited views until it expires${expiresIn === null ? '' : ` in ${expiresIn} seconds`}`);
  else if (remaining === null) run.note('the server did not say how many views are left');
  else run.note(`views left: ${remaining}`);
}

// A pipe or a file gets a text secret exactly as it is. A terminal gets it with its control
// characters made visible, and a note that says so.
function printText(text, run) {
  if (!run.stdout.isTTY) {
    run.stdout.write(text);
    return;
  }
  const shown = printable(text);
  run.stdout.write(shown.text.endsWith('\n') ? shown.text : `${shown.text}\n`);
  if (shown.replaced > 0) {
    run.note(`control characters in the text are shown as \\xNN escapes (${shown.replaced} replaced); use --out or a pipe to get the exact text`);
  }
}

// Some file systems report a failed write only when the data is flushed or the file is closed:
// network shares, quotas, some full disks. Nothing is called saved before both have worked.
async function flushAndClose(handle) {
  await handle.sync();
  await handle.close();
}

// How many names are drawn in one directory, each when the one before it was taken.
const SAVE_ATTEMPTS = 4;

// Saves a received file under a name of this client's own making, st-received-<12 random hex
// digits>.bin, without ever replacing a file: the create is exclusive, and a name that is
// taken is answered with another one. The sender's name is no part of the path. The sender is
// not trusted, and a name that passes the sanitiser can still be one that other programs load
// by name (build.rs beside a Cargo.toml, conftest.py, Makefile). If the current directory
// cannot be written to, the system's temporary directory is tried, because by now a view has
// been used.
async function saveNew(data) {
  const directories = [tmpdir()];
  try {
    directories.unshift(process.cwd());
  } catch {
    // The current directory no longer exists: only the temporary directory is left.
  }
  for (const directory of directories) {
    for (let attempt = 0; attempt < SAVE_ATTEMPTS; attempt += 1) {
      const digits = Buffer.from(crypto.getRandomValues(new Uint8Array(6))).toString('hex');
      const path = join(directory, `st-received-${digits}.bin`);
      let created;
      try {
        created = await openFile(path, 'wx', 0o600);
      } catch (error) {
        if (error?.code === 'EEXIST') continue;
        break;
      }
      try {
        await created.writeFile(data);
        await flushAndClose(created);
        return path;
      } catch {
        // This file is ours (it was created just above), so removing the partial copy is safe.
        await created.close().catch(() => {});
        await unlink(path).catch(() => {});
        break;
      }
    }
  }
  throw new ClientError('output', 'the secret was fetched but the file could not be saved');
}

async function cliDestroy(args, run) {
  const { target } = readOptions(args, {});
  const link = await linkFrom(target, run);
  try {
    await destroy(link, { fetch: run.fetch });
  } catch (error) {
    if (error?.code !== 'unavailable') throw error;
    throw new ClientError('unconfirmed', 'the server could not confirm that the secret was destroyed; try again');
  }
  run.note('destroyed');
}

/**
 * Runs the command line and resolves to the exit code: 0 done, 1 failed, 2 wrong usage.
 *
 * @param {string[]} args the arguments after the script's name
 * @param {{stdin?: object, stdout?: object, stderr?: object, fetch?: typeof fetch}} [io]
 *   where to read and write and how to reach the server: by default the process's own three
 *   streams and the global fetch. Whether standard output is a terminal is read from its
 *   `isTTY`.
 */
export async function main(args, io = {}) {
  const stderr = io.stderr ?? process.stderr;
  const run = {
    stdin: io.stdin ?? process.stdin,
    stdout: io.stdout ?? process.stdout,
    fetch: io.fetch,
    note: (message) => stderr.write(`st: ${message}\n`),
  };
  const [command, ...rest] = args;
  try {
    if (command === 'send') await cliSend(rest, run);
    else if (command === 'receive') await cliReceive(rest, run);
    else if (command === 'destroy') await cliDestroy(rest, run);
    else if (command === 'help' || command === '--help' || command === '-h') run.stdout.write(`${USAGE}\n`);
    else throw new UsageError();
    return 0;
  } catch (error) {
    if (error instanceof UsageError) {
      stderr.write(`${USAGE}\n`);
      return 2;
    }
    run.note(describe(error));
    return 1;
  }
}

function runAsScript() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (runAsScript()) process.exitCode = await main(process.argv.slice(2));
