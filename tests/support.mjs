// Shared by tests/e2e.mjs and tests/browser.mjs. Node 22 built-ins only.
//
// What is here:
//   - the runner that prints one line for each check, and the rule for what a failure may print;
//   - finding the binary, starting instances of it, and collecting everything they write;
//   - the search for values that must never be in a server's output (ids, keys, canaries);
//   - the end of every run: no process and no temporary directory is left behind.
//
// Environment variables (none starts with ST_: that namespace is the server's settings):
//   SECRETS_TRANSFER_BIN  the binary to test. Default: target/release/secrets-transfer under the
//                         repository root, or else the single target/*/release/secrets-transfer.
//                         The default must be the build of the sources as they are: a binary
//                         that is older than a source file is refused, and so is the standard
//                         path beside a newer build for another target.
//   E2E_ORIGIN            test the instance that already runs at this origin instead of starting
//                         one. Whatever needs the server's output or its settings is then skipped.
//   E2E_TLS_CERT, E2E_TLS_KEY
//                         every instance that the test starts serves TLS itself, with the
//                         binary's own TLS (ST_TLS_CERT, ST_TLS_KEY), and is reached as
//                         https://localhost:<port>. The two name a certificate chain and its
//                         key: PEM files, the first certificate for the name localhost. Both
//                         or neither, and not together with E2E_ORIGIN. NODE_EXTRA_CA_CERTS
//                         then has to name the CA that signed the certificate.
//   E2E_TLS_RENEWED_CERT, E2E_TLS_RENEWED_KEY
//                         a second certificate for localhost from the same CA, and its key:
//                         what a renewal brings. tests/e2e.mjs needs the two in a run with
//                         E2E_TLS_CERT and E2E_TLS_KEY, for the reload on SIGHUP, and says how
//                         such files are made; tests/browser.mjs does not look at them.
// Node's own NODE_EXTRA_CA_CERTS is the only way a private certificate becomes acceptable.
// The tests themselves never switch certificate checking off, and a run against an https
// origin refuses to start where the environment switches it off
// (NODE_TLS_REJECT_UNAUTHORIZED=0). One run of the reference client is given that variable at
// 0 on purpose, against the test's own instance on loopback (tests/e2e.mjs, section T): the
// client has to end without asking anything, and a client that asked would do so unchecked.
//
// Importing this file installs handlers for SIGINT, SIGTERM, SIGHUP and for the end of the
// process. They kill every process that was started through this file and remove every directory
// that tempDir() made. One end has no handler: the test itself is killed outright (SIGKILL: out
// of memory, a hard time limit). For that one a small watcher process waits on a pipe that only
// this process holds open, and does the same when the pipe closes without a word.

import { isUtf8 } from 'node:buffer';
import { spawn } from 'node:child_process';
import { X509Certificate, createHash, createPrivateKey, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The repository root and the directory of the pages, as absolute paths. */
export const ROOT = resolve(fileURLToPath(new URL('../', import.meta.url)));
export const WEB = join(ROOT, 'web');

// ---------------------------------------------------------------------------------------------
// Failures, and what may be printed
// ---------------------------------------------------------------------------------------------
//
// The output of a failing run is public (a CI log). So a failure never prints a link, a key, an
// id or the content of a secret. Values are compared, and a message says only that they differed
// and how long they were. The runner prints the message of a Failure, which the test wrote
// itself, and of any other error only its name, its code and where it was thrown: the message of
// an error that the test did not write can quote its input.
//
// A name that somebody else chose (a header of a response, a field of a log line, the name or
// the code of an error) is printed only if it has the shape of the names that are expected
// there, or is on a fixed list. A pattern as loose as "letters and digits" is not enough: an
// id is letters and digits, and so is a key.

/** A check that did not hold. The message is written by the test and holds nothing secret. */
export class Failure extends Error {
  constructor(message) {
    super(message);
    this.name = 'Failure';
  }
}

/** Fails the running check. */
export function fail(message) {
  throw new Failure(message);
}

/** Fails the running check unless `condition` holds. `message` may be a function that builds it. */
export function check(condition, message) {
  if (!condition) throw new Failure(typeof message === 'function' ? message() : message);
}

// The name of an error class: "TypeError", "AbortError", "ApiError".
const ERROR_NAME = /^(?:[A-Z][A-Za-z]{0,30})?(?:Error|Exception)$/;
// The code of an error: Node's ("ECONNRESET", "ERR_INVALID_URL", "UND_ERR_SOCKET",
// "CERT_HAS_EXPIRED") and the lower-case words of the API and of the clients ("not_found").
// No part is long enough for an id, a key or a canary, and the lower-case form has no digits.
const ERROR_CODE = /^(?:E[A-Z]{2,20}|[A-Z]{2,12}(?:_[A-Z0-9]{1,20}){1,6}|[a-z]{2,12}(?:_[a-z]{2,12}){0,3})$/;
const THIS_FILE = fileURLToPath(import.meta.url);

/** The code of an error if it has the shape of one, for a message; else `otherwise`. */
export function errorCode(error, otherwise = 'no code') {
  return typeof error?.code === 'string' && ERROR_CODE.test(error.code) ? error.code : otherwise;
}

/** Where an error was thrown: the first lines of its stack that name a place, without the message. */
function thrownAt(error, most) {
  if (typeof error?.stack !== 'string') return [];
  return error.stack
    .split('\n')
    .filter((line) => /^\s+at /.test(line) && !line.includes('node:internal'))
    .filter((line) => !(line.includes(THIS_FILE) && /\bat (?:check|fail) /.test(line)))
    .slice(0, most)
    .map((line) => line.trim());
}

/** What the runner prints about an error: see the rule above. */
export function describeError(error) {
  if (error instanceof Failure) {
    const [place] = thrownAt(error, 1);
    return place ? `${error.message}\n      ${place}` : error.message;
  }
  const said = [`unexpected ${typeof error?.name === 'string' && ERROR_NAME.test(error.name) ? error.name : 'error'}`];
  for (const source of [error, error?.cause]) {
    const code = errorCode(source, null);
    if (code !== null) said.push(`code ${code}`);
  }
  if (Number.isInteger(error?.status)) said.push(`status ${error.status}`);
  said.push('its message is withheld, because an error that the test did not write can quote a secret');
  return [said.join(', '), ...thrownAt(error, 4)].join('\n      ');
}

/** `promise`, or a Failure that names `what` if it has not settled after `ms` milliseconds. */
export function withTimeout(promise, ms, what) {
  let timer;
  const expiry = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new TimedOut(`timed out after ${ms} ms waiting for ${what}`)), ms);
  });
  return Promise.race([promise, expiry]).finally(() => clearTimeout(timer));
}

/** The Failure of withTimeout(): something did not come in time. */
export class TimedOut extends Failure {}

/** Resolves when the monotonic clock (performance.now()) has reached `at`. */
export function untilClock(at) {
  return new Promise((done) => {
    const wait = () => {
      const left = at - performance.now();
      if (left <= 0) done();
      else setTimeout(wait, Math.min(left, 1000));
    };
    wait();
  });
}

// ---------------------------------------------------------------------------------------------
// The runner
// ---------------------------------------------------------------------------------------------

/**
 * Runs checks one after the other and prints a line for each:
 *   ok    <name> (<detail>, <ms> ms)      FAIL  <name>      skip  <name> (<reason>)
 * A check that fails does not stop the run. `finish()` prints the totals and returns the exit
 * code: 0 only if no check failed.
 *
 * `giveUp(reason)` is for what no later check can get around: the instance under test or the
 * browser is gone, or does not answer any more. Every check from then on fails at once, with
 * the reason, instead of waiting out its own time limits one after the other.
 */
export function createRun(title) {
  const started = performance.now();
  const failures = [];
  let passed = 0;
  let skipped = 0;
  let givenUp = null;
  const print = (line) => process.stdout.write(`${line}\n`);
  print(title);
  return {
    /**
     * @param {string} name
     * @param {() => (void | string | Promise<void | string>)} body may return a detail for the line
     * @param {{timeout?: number, always?: boolean}} [options] the most the whole check may
     *   take; `always`: it runs although the run was given up (a check of what was written
     *   until then, which needs nothing that is gone)
     * @returns {Promise<boolean>} whether it passed
     */
    async check(name, body, { timeout = 120_000, always = false } = {}) {
      if (givenUp !== null && !always) {
        failures.push(name);
        print(`FAIL  ${name}\n      not run: ${givenUp}`);
        return false;
      }
      const began = performance.now();
      try {
        const detail = await withTimeout(Promise.resolve().then(body), timeout, `the check "${name}"`);
        const took = `${Math.round(performance.now() - began)} ms`;
        passed += 1;
        print(`ok    ${name} (${typeof detail === 'string' && detail ? `${detail}, ` : ''}${took})`);
        return true;
      } catch (error) {
        failures.push(name);
        print(`FAIL  ${name}\n      ${describeError(error)}`);
        return false;
      }
    },
    /** Says on standard output that a check did not run, and why. */
    skip(name, why) {
      skipped += 1;
      print(`skip  ${name} (${why})`);
    },
    note(text) {
      print(`      ${text}`);
    },
    /** From here on every check fails at once: `reason` says what is gone. The first reason stays. */
    giveUp(reason) {
      if (givenUp !== null) return;
      givenUp = reason;
      print(`      giving up: ${reason}`);
    },
    get givenUp() {
      return givenUp;
    },
    get failed() {
      return failures.length;
    },
    finish() {
      const seconds = ((performance.now() - started) / 1000).toFixed(1);
      for (const name of failures) print(`failed: ${name}`);
      print(`${failures.length === 0 ? 'PASS' : 'FAIL'}: ${passed} passed, ${failures.length} failed, ${skipped} skipped in ${seconds} s`);
      return failures.length === 0 ? 0 : 1;
    },
  };
}

// ---------------------------------------------------------------------------------------------
// The end of a run
// ---------------------------------------------------------------------------------------------

const processes = new Set(); // started here and not yet seen to end
const directories = new Set(); // made by tempDir()
const lastSteps = new Set(); // registered with atExit()

// The watcher: one small shell process for each run that started anything. It reads lines from
// a pipe whose other end only this process holds:
//   p <pid>   a process to end          g <pid>   a process group to end
//   x <pid>   that process has ended    d <dir>   a directory to remove
//   r <dir>   that directory is gone    done      all is cleaned up: end, and do nothing
// When the pipe closes and nobody said "done", this process was killed outright. The watcher
// then ends what is left of the processes, ends whatever still names a directory of the browser
// in its command line (Chrome's helpers and its crash handler), and removes the directories,
// and with them the profile of the browser, which holds whole links. It waits on a read and
// costs nothing while the test runs. It removes only directories of the two names that
// tempDir() gives out, and Chrome's own lock directory if the profile points to one.
const WATCHER = `set -f
pids=''
groups=''
dirs=''
nl='
'
while IFS= read -r line; do
  value=\${line#? }
  case $line in
    'p '*) pids="$pids $value" ;;
    'g '*) groups="$groups $value" ;;
    'x '*)
      rest=''
      for each in $pids; do [ "$each" = "$value" ] || rest="$rest $each"; done
      pids=$rest
      rest=''
      for each in $groups; do [ "$each" = "$value" ] || rest="$rest $each"; done
      groups=$rest ;;
    'd '*) dirs="$dirs$value$nl" ;;
    'r '*)
      rest=''
      IFS=$nl
      for each in $dirs; do [ "$each" = "$value" ] || rest="$rest$each$nl"; done
      unset IFS
      dirs=$rest ;;
    done) exit 0 ;;
  esac
done
for pid in $pids; do
  case $pid in '' | *[!0-9]*) continue ;; esac
  kill -KILL "$pid" 2>/dev/null
done
for group in $groups; do
  case $group in '' | *[!0-9]*) continue ;; esac
  kill -KILL -- "-$group" 2>/dev/null
done
IFS=$nl
for dir in $dirs; do
  unset IFS
  case $dir in /*/secrets-transfer-* | /*/st-browser-*) ;; *) continue ;; esac
  [ -d "$dir" ] || continue
  lock=''
  case $dir in
    */st-browser-*)
      ps -axo pid=,command= 2>/dev/null | while read -r pid command; do
        case $command in *"$dir/"*) kill -KILL "$pid" 2>/dev/null ;; esac
      done
      lock=$(readlink "$dir/profile/SingletonSocket" 2>/dev/null) ;;
  esac
  rm -rf -- "$dir" 2>/dev/null
  if [ -e "$dir" ]; then
    sleep 1
    rm -rf -- "$dir" 2>/dev/null
  fi
  lock=\${lock%/*}
  case \${lock##*/} in
    com.google.*.?????? | .com.google.*.?????? | org.chromium.*.?????? | .org.chromium.*.??????)
      case $lock in /*) rm -rf -- "$lock" 2>/dev/null ;; esac ;;
  esac
done
exit 0
`;

let watcher; // undefined: not started yet; null: it could not be started, or was told "done"

function tellWatcher(line) {
  if (watcher === undefined) {
    try {
      // A session of its own, so that no signal for this test reaches it; nothing of this
      // process but the pipe; the root as its directory, so that it holds none of ours.
      const child = spawn('/bin/sh', ['-c', WATCHER], {
        cwd: '/',
        detached: true,
        env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' },
        stdio: ['pipe', 'ignore', 'ignore'],
      });
      child.on('error', () => {
        watcher = null; // No shell here: the handlers below are all there is.
      });
      child.stdin.on('error', () => {});
      child.unref();
      child.stdin.unref?.();
      watcher = child;
    } catch {
      watcher = null;
    }
  }
  try {
    // A line is far below the size of a pipe's buffer: it is with the kernel when write() returns.
    watcher?.stdin.write(`${line}\n`);
  } catch {
    // The watcher is gone. The handlers below still do their part.
  }
}

function killEverything() {
  for (const child of processes) {
    try {
      child.kill('SIGKILL');
    } catch {
      // It is gone already.
    }
  }
  for (const step of lastSteps) {
    try {
      step();
    } catch {
      // The other steps still run.
    }
  }
  for (const directory of directories) {
    try {
      // A process that was killed a moment ago may still be writing: try a few times.
      rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Nothing more can be done from here.
    }
  }
  directories.clear();
  // Nothing is left for the watcher to do.
  if (watcher) {
    tellWatcher('done');
    watcher = null;
  }
}

process.on('exit', killEverything);
for (const [signal, number] of [['SIGINT', 2], ['SIGTERM', 15], ['SIGHUP', 1]]) {
  process.on(signal, () => {
    process.stdout.write(`\ninterrupted by ${signal}: ending every process this test started\n`);
    killEverything();
    process.exit(128 + number);
  });
}
for (const event of ['uncaughtException', 'unhandledRejection']) {
  process.on(event, (error) => {
    process.stdout.write(`FAIL  the test itself broke (${event})\n      ${describeError(error)}\n`);
    killEverything();
    process.exit(1);
  });
}

/**
 * Has `child` killed when the test ends, however it ends, unless it has ended by then.
 * `group`: the child leads a process group of its own (it was started detached), and the
 * whole group is ended with it if the test is killed outright.
 */
export function trackProcess(child, { group = false } = {}) {
  processes.add(child);
  if (child.pid !== undefined) tellWatcher(`${group ? 'g' : 'p'} ${child.pid}`);
  child.once('close', () => {
    processes.delete(child);
    if (child.pid !== undefined) tellWatcher(`x ${child.pid}`);
  });
  // A process that could not be started never closes.
  child.on('error', () => {
    if (child.pid === undefined) processes.delete(child);
  });
  return child;
}

/** Registers a synchronous step for the end of the process, however it ends. */
export function atExit(step) {
  lastSteps.add(step);
}

/**
 * A new, empty directory that is removed when the test ends, however it ends. The prefix is
 * one of the two that the watcher removes: "secrets-transfer-..." or "st-browser-...".
 */
export function tempDir(prefix = 'secrets-transfer-test-') {
  if (!/^(?:secrets-transfer|st-browser)-[a-z0-9-]*$/.test(prefix)) throw new Error('test bug: tempDir() takes a prefix that starts with secrets-transfer- or st-browser-');
  const directory = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  directories.add(directory);
  tellWatcher(`d ${directory}`);
  return directory;
}

/** Every file below `directory`, by its path below it. Empty for a directory that is gone. */
export function filesIn(directory) {
  const found = [];
  const walk = (at, prefix) => {
    let entries = [];
    try {
      entries = readdirSync(at, { withFileTypes: true });
    } catch {
      return; // Not there, or not to be read: nothing is listed.
    }
    for (const entry of entries) {
      if (entry.isDirectory()) walk(join(at, entry.name), `${prefix}${entry.name}/`);
      else found.push(`${prefix}${entry.name}`);
    }
  };
  walk(directory, '');
  return found.sort();
}

/**
 * The orderly end of a run: every process that still runs is asked to stop (SIGTERM), killed
 * if it has not ended after five seconds, and the temporary directories are removed. Call it
 * in a `finally`. The handlers above cover the ends that are not orderly.
 */
export async function cleanUp() {
  const ended = (child) => new Promise((done) => child.once('close', done));
  await Promise.all(
    [...processes].map(async (child) => {
      const gone = ended(child);
      child.kill('SIGTERM');
      try {
        await withTimeout(gone, 5000, 'a process to end');
      } catch {
        child.kill('SIGKILL');
        await withTimeout(gone, 5000, 'a killed process to end').catch(() => {});
      }
    }),
  );
  killEverything();
}

// ---------------------------------------------------------------------------------------------
// The binary and its instances
// ---------------------------------------------------------------------------------------------

function isFile(path) {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

const modified = (path) => statSync(path).mtimeMs;

/** Every file under `directory`, as absolute paths. Empty if there is no such directory. */
function filesUnder(directory) {
  return filesIn(directory).map((file) => join(directory, file));
}

const BUILD = 'cargo build --release --locked';

/**
 * The binary under test: SECRETS_TRANSFER_BIN, or the release build of this checkout.
 *
 * The release build is target/release/secrets-transfer, or else the single
 * target/<target>/release/secrets-transfer (cargo builds there when it is given a target).
 * What is found has to be the build of the sources as they are, because a run against an old
 * server passes and proves nothing:
 *   - the standard path is not taken beside a build for a target that is newer than it;
 *   - no file under src/ or web/, and neither Cargo.toml nor Cargo.lock, is newer than the binary.
 * A binary that is named with SECRETS_TRANSFER_BIN is taken as it is: whoever names it knows
 * what it is.
 *
 * @param {string} [root] the checkout
 */
export function findBinary(root = ROOT) {
  const named = process.env.SECRETS_TRANSFER_BIN;
  if (named) {
    check(isFile(named), 'SECRETS_TRANSFER_BIN does not name a file');
    return resolve(named);
  }
  const shown = (path) => relative(root, path);
  const standard = join(root, 'target', 'release', 'secrets-transfer');
  let targets = [];
  try {
    targets = readdirSync(join(root, 'target'));
  } catch {
    // No target directory: nothing was built.
  }
  const others = targets.map((target) => join(root, 'target', target, 'release', 'secrets-transfer')).filter(isFile);
  let binary;
  if (isFile(standard)) {
    binary = standard;
    const newer = others.find((other) => modified(other) > modified(standard));
    check(
      newer === undefined,
      () => `${shown(standard)} is older than ${shown(newer)}: remove the one that is not to be tested, or set SECRETS_TRANSFER_BIN to the one that is`,
    );
  } else {
    check(others.length > 0, `no binary: run "${BUILD}", or set SECRETS_TRANSFER_BIN`);
    check(others.length === 1, 'more than one target/*/release/secrets-transfer: set SECRETS_TRANSFER_BIN to the one to test');
    [binary] = others;
  }
  const sources = [...filesUnder(join(root, 'src')), ...filesUnder(join(root, 'web')), join(root, 'Cargo.toml'), join(root, 'Cargo.lock')].filter(isFile);
  const built = modified(binary);
  const changed = sources.filter((source) => modified(source) > built).sort((a, b) => modified(b) - modified(a));
  check(changed.length === 0, () => {
    const more = changed.length > 1 ? ` (and ${changed.length - 1} more of the sources)` : '';
    return `${shown(changed[0])}${more} was changed after ${shown(binary)} was built: run "${BUILD}", or set SECRETS_TRANSFER_BIN to the binary to test`;
  });
  return binary;
}

/** A binary for the first lines of a run: its path, and when it was built. */
export function describeBinary(binary) {
  let built = 'at a time that cannot be read';
  try {
    built = new Date(modified(binary)).toISOString().replace(/\.\d+Z$/, 'Z');
  } catch {
    // Said above.
  }
  return `${binary} (built ${built})`;
}

const CHECKING_IS_OFF =
  'NODE_TLS_REJECT_UNAUTHORIZED=0 is set, which switches the checking of certificates off: unset it. ' +
  'A certificate from a private CA is accepted when NODE_EXTRA_CA_CERTS names that CA, and in no other way';

/**
 * The origin of E2E_ORIGIN, or null when the variable is not set and the test starts its own
 * instance.
 */
export function givenOrigin() {
  const given = process.env.E2E_ORIGIN;
  if (!given) return null;
  let url = null;
  try {
    url = new URL(given);
  } catch {
    // Reported below.
  }
  const plain = url !== null && (url.protocol === 'http:' || url.protocol === 'https:');
  check(
    plain && url.pathname === '/' && url.search === '' && url.hash === '' && url.username === '' && url.password === '',
    'E2E_ORIGIN must look like https://host or http://host:port',
  );
  // Node takes any certificate when this is set: the test would then vouch for an instance
  // that nobody vouches for. Nothing is sent before this is seen.
  check(url.protocol !== 'https:' || process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0', CHECKING_IS_OFF);
  return url.origin;
}

// ---------------------------------------------------------------------------------------------
// Instances that serve TLS themselves
// ---------------------------------------------------------------------------------------------
//
// With E2E_TLS_CERT and E2E_TLS_KEY every instance that startInstance() starts is given the two
// files as ST_TLS_CERT and ST_TLS_KEY and is reached as https://localhost:<port>. What is wrong
// with the variables or with the files is said before anything is started, in one line that
// names what to set. The files are looked at here only to say that early: whether a certificate
// is accepted is decided on every connection, by Node and by the CA of NODE_EXTRA_CA_CERTS.

/** The certificates of the PEM file that the environment variable `variable` names, in the order of the file. */
function certificatesOf(variable) {
  let text;
  try {
    text = readFileSync(process.env[variable], 'latin1');
  } catch {
    return fail(`${variable} does not name a file that can be read`);
  }
  const sections = text.match(/-----BEGIN CERTIFICATE-----[^-]*-----END CERTIFICATE-----/g) ?? [];
  check(sections.length > 0, `${variable} names a file without a certificate in PEM: no section of it begins with -----BEGIN CERTIFICATE-----`);
  return sections.map((section) => {
    try {
      return new X509Certificate(section);
    } catch {
      return fail(`${variable} names a file with a certificate that cannot be read`);
    }
  });
}

/**
 * The certificate chain and the key that two environment variables name, held to be a pair
 * that an instance can serve and that Node then accepts under the name localhost:
 *
 *   cert, key   the two files, as absolute paths
 *   served      the first certificate of the chain, which is the one a server presents (DER)
 *   publicKey   the public key of that certificate (the DER of its SubjectPublicKeyInfo)
 *   secrets     the numbers of the private key that are secret, as bytes: no output of a
 *               server may hold them, and a test searches for them as for every hidden value
 *
 * @param {X509Certificate[]} authorities the certificates of NODE_EXTRA_CA_CERTS
 */
function pairOf(certVariable, keyVariable, authorities) {
  const chain = certificatesOf(certVariable);
  const [own] = chain;
  let key;
  let numbers;
  try {
    key = createPrivateKey(readFileSync(process.env[keyVariable]));
    numbers = key.export({ format: 'jwk' });
  } catch {
    // Nothing of the reason is repeated: its text is not this test's, and it is about a key.
    return fail(`${keyVariable} does not name a file with a private key in PEM that is not encrypted (an RSA or an elliptic-curve key)`);
  }
  check(own.checkPrivateKey(key), `${keyVariable} does not name the key of the first certificate of ${certVariable}: name the key that the certificate was made for`);
  check(
    own.checkHost('localhost') !== undefined,
    `the first certificate of ${certVariable} is not for the name localhost, under which the instances are reached: make one with subjectAltName=DNS:localhost`,
  );
  const now = Date.now();
  check(
    Date.parse(own.validFrom) <= now && now < Date.parse(own.validTo),
    `the first certificate of ${certVariable} is not valid at this time (it has expired, or its time has not come): make a new one`,
  );
  check(
    chain.some((certificate) => authorities.some((authority) => certificate.checkIssued(authority) && certificate.verify(authority.publicKey))),
    `no certificate of ${certVariable} is signed by a CA in the file that NODE_EXTRA_CA_CERTS names: set NODE_EXTRA_CA_CERTS to the CA that signed the certificate`,
  );
  // Of an RSA key the private exponent, the primes and what is derived from them; of a key on
  // a curve its one secret number. (The modulus and the public point are in the certificate.)
  const secrets = ['d', 'p', 'q', 'dp', 'dq', 'qi']
    .filter((name) => typeof numbers[name] === 'string')
    .map((name) => Buffer.from(numbers[name], 'base64url'))
    .filter((bytes) => bytes.length >= PIECE);
  check(secrets.length > 0, `${keyVariable} names a key of a kind that this test cannot take apart: it takes RSA and elliptic-curve keys`);
  return {
    cert: resolve(process.env[certVariable]),
    key: resolve(process.env[keyVariable]),
    served: own.raw,
    publicKey: own.publicKey.export({ type: 'spki', format: 'der' }),
    secrets,
  };
}

let ownTls; // undefined: the environment was not looked at yet; null: the instances serve plain HTTP

/**
 * The certificate and the key of E2E_TLS_CERT and E2E_TLS_KEY, with which the instances of this
 * run serve TLS themselves (see pairOf() for what is returned, and `authorities` is the file of
 * NODE_EXTRA_CA_CERTS as an absolute path), or null when the variables are not set and the
 * instances serve plain HTTP on loopback.
 */
export function givenTls() {
  if (ownTls !== undefined) return ownTls;
  const [cert, key] = [process.env.E2E_TLS_CERT, process.env.E2E_TLS_KEY];
  if (!cert && !key) {
    ownTls = null;
    return ownTls;
  }
  check(
    cert && key,
    `${cert ? 'E2E_TLS_CERT' : 'E2E_TLS_KEY'} is set and ${cert ? 'E2E_TLS_KEY' : 'E2E_TLS_CERT'} is not: set both, ` +
      'to a certificate chain for the name localhost and to its key (PEM files), or neither',
  );
  check(
    !process.env.E2E_ORIGIN,
    'E2E_TLS_CERT and E2E_TLS_KEY are for the instances that the test starts itself, and E2E_ORIGIN names one that runs already: unset E2E_ORIGIN, or the other two',
  );
  // As for an https origin: with this set, Node would take any certificate from the instances.
  check(process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0', CHECKING_IS_OFF);
  check(
    process.env.NODE_EXTRA_CA_CERTS,
    'E2E_TLS_CERT and E2E_TLS_KEY are set and NODE_EXTRA_CA_CERTS is not: set it to the CA that signed the certificate (a PEM file). ' +
      'Node reads it when it starts, and a certificate from a private CA is accepted in no other way',
  );
  const pair = pairOf('E2E_TLS_CERT', 'E2E_TLS_KEY', certificatesOf('NODE_EXTRA_CA_CERTS'));
  ownTls = { ...pair, authorities: resolve(process.env.NODE_EXTRA_CA_CERTS) };
  return ownTls;
}

/**
 * The second certificate and its key, of E2E_TLS_RENEWED_CERT and E2E_TLS_RENEWED_KEY: what a
 * renewal puts in the place of the pair that givenTls() returns. A test that asks for it needs
 * it in every run with E2E_TLS_CERT and E2E_TLS_KEY; null in a run without them.
 */
export function givenRenewedTls() {
  const first = givenTls();
  const [cert, key] = [process.env.E2E_TLS_RENEWED_CERT, process.env.E2E_TLS_RENEWED_KEY];
  if (first === null) {
    check(
      !cert && !key,
      'E2E_TLS_RENEWED_CERT and E2E_TLS_RENEWED_KEY belong to a run with E2E_TLS_CERT and E2E_TLS_KEY: set those two as well, or unset these',
    );
    return null;
  }
  check(
    cert && key,
    'with E2E_TLS_CERT and E2E_TLS_KEY this test also needs E2E_TLS_RENEWED_CERT and E2E_TLS_RENEWED_KEY: set them to a second certificate ' +
      'for localhost from the same CA and to its key. The reload of the certificate on SIGHUP is tested with them',
  );
  const renewed = pairOf('E2E_TLS_RENEWED_CERT', 'E2E_TLS_RENEWED_KEY', certificatesOf('NODE_EXTRA_CA_CERTS'));
  check(
    !renewed.served.equals(first.served),
    'E2E_TLS_RENEWED_CERT names the certificate of E2E_TLS_CERT: the reload is tested with a second certificate, so make one more',
  );
  return renewed;
}

/**
 * The settings with which an instance serves TLS itself, in a run with E2E_TLS_CERT and
 * E2E_TLS_KEY: startInstance() adds them. None in any other run.
 */
export function tlsSettings() {
  const pair = givenTls();
  return pair === null ? {} : { ST_TLS_CERT: pair.cert, ST_TLS_KEY: pair.key };
}

// The environment of everything that is started from the binary: the settings the test chose
// and nothing else. Nothing of the developer's environment reaches the server.
function settingsOnly(settings) {
  for (const [name, value] of Object.entries(settings)) {
    if (!name.startsWith('ST_') || typeof value !== 'string') {
      throw new Error(`test bug: ${name} is not a server setting with a text value`);
    }
  }
  return { ...settings };
}

function collected(chunks) {
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Runs the binary to its end and returns what it wrote: for `--version`, for `check`, and for
 * a service that must refuse to start. It runs in a new, empty directory, and `left` lists
 * what it left there: the service writes to its two streams and nowhere else.
 *
 * @param {string} binary
 * @param {string[]} args
 * @param {{settings?: Record<string, string>, timeout?: number, what?: string}} [options]
 *   `settings` is the whole environment of the process
 * @returns {Promise<{code: number | null, signal: string | null, stdout: string, stderr: string,
 *   directory: string, left: string[]}>}
 */
export function runBinary(binary, args = [], { settings = {}, timeout = 15_000, what = 'the binary' } = {}) {
  const directory = tempDir('secrets-transfer-cwd-');
  const child = trackProcess(spawn(binary, args, { cwd: directory, env: settingsOnly(settings), stdio: ['ignore', 'pipe', 'pipe'] }));
  const stdout = [];
  const stderr = [];
  child.stdout.on('data', (chunk) => stdout.push(chunk));
  child.stderr.on('data', (chunk) => stderr.push(chunk));
  const ended = new Promise((done, failed) => {
    child.on('error', (error) => failed(new Failure(`${what} could not be started (${errorCode(error)})`)));
    child.once('close', (code, signal) =>
      done({ code, signal, stdout: collected(stdout), stderr: collected(stderr), directory, left: filesIn(directory) }),
    );
  });
  return withTimeout(ended, timeout, `${what} to end`).catch((error) => {
    child.kill('SIGKILL');
    throw error;
  });
}

/**
 * One running instance of the service, and everything it has written so far.
 *
 *   origin, listen       where it serves: read from its `startup` line, never chosen by the test
 *   tls                  whether it was given a certificate and a key, and is reached over https
 *   startup              that line, parsed
 *   signal(name)         sends it a signal that does not end it (SIGHUP)
 *   directory            the new, empty directory it runs in; filesLeft() lists what is in it
 *   lines                every complete line of standard output: {text, json}; `json` is the
 *                        parsed line if it is a JSON object, and null otherwise
 *   stdout(), stderr()   both streams as text
 *   events(name)         the parsed lines whose "event" is `name`
 *   mark()               the number of lines so far, for `waitForLine({from})`
 *   waitForLine(...)     resolves with the first line that matches, also one that comes later
 *   stop()               SIGTERM, then resolves with {code, signal} when it has ended
 *   ended                {code, signal} once it has ended, null before
 *   whenEnded            resolves with that when it ends
 *   stopping             true once stop() was called: an end from then on is the test's doing
 */
let unheeded = false; // an instance of this run did not end in time when it was told to

class Instance {
  #child;
  #pending = Buffer.alloc(0);
  #stdout = [];
  #stderr = [];
  #waiting = new Set();
  #closed;

  constructor(child, name, settings, directory) {
    this.#child = child;
    this.name = name;
    this.settings = settings;
    this.directory = directory;
    this.lines = [];
    this.ended = null;
    this.stopping = false;
    this.origin = null;
    this.listen = null;
    this.tls = false;
    this.startup = null;
    this.spawnError = null;
    child.stdout?.on('data', (chunk) => this.#read(chunk));
    child.stderr?.on('data', (chunk) => this.#stderr.push(chunk));
    this.#closed = new Promise((done) => {
      const end = (code, signal) => {
        if (this.ended) return;
        this.ended = { code, signal };
        for (const waiter of this.#waiting) waiter.gone();
        done(this.ended);
      };
      child.once('close', end);
      child.on('error', (error) => {
        this.spawnError = errorCode(error);
        if (child.pid === undefined) end(null, null);
      });
    });
    this.whenEnded = this.#closed;
  }

  #read(chunk) {
    this.#stdout.push(chunk);
    this.#pending = Buffer.concat([this.#pending, chunk]);
    for (let end = this.#pending.indexOf(0x0a); end >= 0; end = this.#pending.indexOf(0x0a)) {
      const text = this.#pending.subarray(0, end).toString('utf8');
      this.#pending = this.#pending.subarray(end + 1);
      let json = null;
      try {
        const value = JSON.parse(text);
        if (value !== null && typeof value === 'object' && !Array.isArray(value)) json = value;
      } catch {
        // Not JSON: kept as text, for the check that every line is JSON.
      }
      const line = { text, json };
      const index = this.lines.push(line) - 1;
      for (const waiter of this.#waiting) waiter.look(line, index);
    }
  }

  stdout() {
    return collected(this.#stdout);
  }

  stderr() {
    return collected(this.#stderr);
  }

  events(name) {
    return this.lines.filter((line) => line.json?.event === name).map((line) => line.json);
  }

  mark() {
    return this.lines.length;
  }

  /** Sends `signal` to the process and waits for nothing. False if the process has ended, or the signal could not be sent. */
  signal(signal) {
    return !this.ended && this.#child.kill(signal);
  }

  /** The files in the directory that the instance runs in, by their paths below it. */
  filesLeft() {
    return filesIn(this.directory);
  }

  /**
   * @param {string | ((json: object | null, text: string) => boolean)} match an event name, or a test
   * @param {{from?: number, timeout?: number, what?: string}} [options] `from` is a mark():
   *   lines before it are not looked at
   * @returns {Promise<{index: number, json: object | null, text: string}>}
   */
  waitForLine(match, { from = 0, timeout = 10_000, what = typeof match === 'string' ? `a "${match}" line` : 'a line' } = {}) {
    const matches = typeof match === 'string' ? (json) => json?.event === match : match;
    for (let index = from; index < this.lines.length; index += 1) {
      const line = this.lines[index];
      if (matches(line.json, line.text)) return Promise.resolve({ index, ...line });
    }
    let waiter;
    const found = new Promise((done, failed) => {
      waiter = {
        look: (line, index) => {
          if (index >= from && matches(line.json, line.text)) done({ index, ...line });
        },
        gone: () => failed(new Failure(`${this.name} ended before ${what} appeared in its output`)),
      };
      if (this.ended) waiter.gone();
      else this.#waiting.add(waiter);
    });
    return withTimeout(found, timeout, `${what} in the output of ${this.name}`).finally(() => this.#waiting.delete(waiter));
  }

  /**
   * Sends `signal` (SIGTERM unless told otherwise) and waits for the end of the process. If it
   * has not ended in time it is killed, and the Failure is thrown once it is gone: what it
   * wrote until then is complete, and can be looked at.
   */
  async stop({ signal = 'SIGTERM', timeout = 30_000 } = {}) {
    this.stopping = true;
    if (!this.ended) this.#child.kill(signal);
    // The time is for an instance that finishes what it has in hand. Once an instance of this
    // run has let it pass, the binary does not heed the signal, and the next ones get five seconds.
    const patience = unheeded ? Math.min(timeout, 5000) : timeout;
    try {
      return await withTimeout(this.#closed, patience, `${this.name} to end after ${signal}`);
    } catch (error) {
      unheeded = true;
      this.#child.kill('SIGKILL');
      await withTimeout(this.#closed, 5000, `${this.name} to end after it was killed`).catch(() => {});
      throw error;
    }
  }
}

/**
 * Starts the service and waits for its `startup` line.
 *
 * The process gets a clean environment: `settings` (names and text values, all ST_*) and
 * ST_LISTEN=127.0.0.1:0, so the system picks a free port. The address is read from the "listen"
 * field of the `startup` event, which is the first line the service writes. It runs in a new,
 * empty directory, so that a file it writes is seen (it has to write none) and does not land
 * in the checkout.
 *
 * In a run with E2E_TLS_CERT and E2E_TLS_KEY the instance is also given that certificate and
 * key (ST_TLS_CERT, ST_TLS_KEY), and its origin is https://localhost:<the port it listens on>:
 * the name that the certificate is for. `settings` may name two files of its own in their
 * place, for a check that replaces them while the instance runs.
 *
 * @param {string} binary
 * @param {Record<string, string>} [settings]
 * @param {{name?: string, timeout?: number}} [options] `name` is used in messages
 * @returns {Promise<Instance>}
 */
export async function startInstance(binary, settings = {}, { name = 'the instance', timeout = 15_000 } = {}) {
  if ('ST_LISTEN' in settings) throw new Error('test bug: startInstance() chooses ST_LISTEN itself');
  const tls = givenTls() !== null;
  if (!tls && ('ST_TLS_CERT' in settings || 'ST_TLS_KEY' in settings)) {
    throw new Error('test bug: an instance is given a certificate only in a run with E2E_TLS_CERT and E2E_TLS_KEY');
  }
  const environment = { ...tlsSettings(), ...settingsOnly(settings), ST_LISTEN: '127.0.0.1:0' };
  const directory = tempDir('secrets-transfer-cwd-');
  const child = trackProcess(spawn(binary, [], { cwd: directory, env: environment, stdio: ['ignore', 'pipe', 'pipe'] }));
  const instance = new Instance(child, name, environment, directory);
  let first;
  try {
    first = await instance.waitForLine(() => true, { timeout, what: 'the first line on standard output' });
  } catch (error) {
    if (instance.spawnError) fail(`${name} could not be started (${instance.spawnError})`);
    if (instance.ended) {
      const { code, signal } = instance.ended;
      fail(`${name} ended at once (exit code ${code}, signal ${signal}) and wrote ${instance.stderr().length} bytes to standard error`);
    }
    child.kill('SIGKILL');
    throw error;
  }
  const startup = first.json;
  check(startup?.event === 'startup', `the first line that ${name} wrote is not its startup event`);
  check(
    typeof startup.listen === 'string' && /^(?:[0-9.]+|\[[0-9a-f:]+\]):[0-9]{1,5}$/.test(startup.listen),
    `the startup event of ${name} has no usable "listen" address`,
  );
  instance.startup = startup;
  instance.listen = startup.listen;
  instance.tls = tls;
  // Under the name of the certificate, not under the address: the address is in no certificate.
  instance.origin = tls ? `https://localhost:${startup.listen.slice(startup.listen.lastIndexOf(':') + 1)}` : `http://${startup.listen}`;
  return instance;
}

// ---------------------------------------------------------------------------------------------
// Values that must not be in a server's output
// ---------------------------------------------------------------------------------------------
//
// The search is the one of tests/log_hygiene.rs (tests/hidden/mod.rs), with the same names for
// what it finds: a form that is added to one of the two belongs in the other. A value is looked
// for as it is, in hex, as the decimal numbers of its bytes, as the one whole number that eight
// or sixteen bytes are, and in base64 in both alphabets wherever it stands in what was encoded.
// A value that is text, which is to say that its bytes are UTF-8, is also looked for as it is
// written and as a URL spells it, percent-encoded.
// Each of these forms counts as found when any PIECE characters of it are in the text, so a
// value that was cut short on its way into a line is found as well. Text forms are compared
// without regard to case and with everything left out that is neither a letter nor a digit: an
// id written with dashes, bytes printed as a list of numbers and a percent-encoded path are
// found like the plain value. Two forms are compared with the text as it stands, character for
// character. One is base64, which means something only in its own letters. The other is the
// value as it is written, for the text that a comparison of letters and digits cannot find:
// text with fewer of them than a piece has, such as an address, and text that is not ASCII.
// That takes a piece of the text itself, which is PIECE characters. A text that is not ASCII can
// have the bytes of a piece in fewer characters than that: it is taken, is not looked for as it
// is written, and is found by its bytes alone, in hex, as their decimal numbers, percent-encoded
// and in base64.
//
// In one count the two searches differ. A character is here what JavaScript counts as one, and
// a character outside the Basic Multilingual Plane is two of those, where the other search
// counts it as one. So a run of such characters is found as written here when it is half as
// long as it has to be there.

/** The length of a piece: long enough that none occurs by chance. */
export const PIECE = 12;

const LETTERS_AND_DIGITS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

function base64(bytes, urlSafe) {
  const text = Buffer.from(bytes).toString(urlSafe ? 'base64url' : 'base64');
  return text.replace(/=+$/, '');
}

/**
 * The base64 characters that `bytes` produce wherever they stand in a longer run of bytes: one
 * text for each of the three positions they can have within a group of three. The characters
 * at either end that also depend on the neighbouring bytes are left out.
 */
export function base64AtAnyAlignment(bytes, urlSafe = false) {
  return [0, 1, 2].map((before) => {
    const shifted = Buffer.concat([Buffer.alloc(before), Buffer.from(bytes)]);
    return base64(shifted, urlSafe).slice(Math.ceil((8 * before) / 6), Math.floor((8 * shifted.length) / 6));
  });
}

/** `text` in lower case, without everything that is neither an ASCII letter nor a digit. */
function squeezed(text) {
  return text.replace(/[^A-Za-z0-9]+/g, '').toLowerCase();
}

/**
 * `bytes` as a URL spells them where they are a part of it: a letter, a digit and each of
 * `-._~` as it is, and every other byte as a percent sign and two hex digits.
 */
function percentEncoded(bytes) {
  const spelled = (byte) => {
    const character = String.fromCharCode(byte);
    return /[A-Za-z0-9._~-]/.test(character) ? character : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
  };
  return Array.from(bytes, spelled).join('');
}

/**
 * `bytes` as one whole number in decimal, the first of them the highest: what is printed of an
 * id that a program holds as one 128-bit number, or of a request's random value as one of 64.
 */
function wholeNumber(bytes) {
  return BigInt(`0x${bytes.toString('hex')}`).toString();
}

// A log line starts with the time it was written, and the digits of a time are the only long
// run of digits in a line. They are taken out before the search, so that the decimal form of a
// value cannot be "found" in a time by chance. Only text of exactly this shape is taken out.
const TIMESTAMP = /"timestamp":"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z"/g;

/** A new canary: 32 letters and digits that occur nowhere else. */
export function newCanary() {
  let text = '';
  for (const byte of randomBytes(48)) {
    // Bytes that would favour the first letters of the alphabet are skipped.
    if (byte < 248 && text.length < 32) text += LETTERS_AND_DIGITS[byte % 62];
  }
  return text.length === 32 ? text : newCanary();
}

/** The values of one run that no server output may hold, each with the place it belongs to. */
export class Hidden {
  #values = [];
  #pieces = null;

  /**
   * @param {string} place what the value is, for the message of a failure: "the id of the file link"
   * @param {string | Uint8Array} value at least PIECE bytes, or the eight bytes of a number.
   *   Eight bytes are hidden for the number that they are: of such a value every form is
   *   looked for that has a piece, as its hex always has, and what is too short to be told
   *   apart, its base64 among it, is left out. They have to be given as bytes: text of eight
   *   characters would not be looked for as text, and is refused like any other short one.
   *   Text is looked for as it is written from PIECE characters on. Text that is not ASCII can
   *   have its PIECE bytes in fewer characters: it is taken here, and is then looked for by
   *   its bytes alone
   */
  hide(place, value) {
    const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : Buffer.from(value);
    const number = typeof value !== 'string' && bytes.length === 8;
    if (bytes.length < PIECE && !number) throw new Error(`test bug: ${place} is too short to be told apart`);
    this.#values.push({ place, bytes });
    this.#pieces = null;
  }

  /** Makes a canary for `place`, hides it and returns it. */
  canary(place) {
    const canary = newCanary();
    this.hide(place, canary);
    return canary;
  }

  /** An id: neither its 32 characters nor the 16 bytes they stand for may be in the output. */
  id(place, id) {
    this.hide(place, id);
    if (/^[0-9a-f]{32}$/.test(id)) this.hide(`the bytes of ${place}`, Buffer.from(id, 'hex'));
  }

  get size() {
    return this.#values.length;
  }

  #index() {
    if (this.#pieces) return this.#pieces;
    const asWritten = new Map();
    const squeezedText = new Map();
    const add = (pieces, form, what) => {
      for (let at = 0; at + PIECE <= form.length; at += 1) {
        const piece = form.slice(at, at + PIECE);
        if (!pieces.has(piece)) pieces.set(piece, what);
      }
    };
    for (const { place, bytes } of this.#values) {
      const text = isUtf8(bytes) ? bytes.toString('utf8') : null;
      if (bytes.every((byte) => byte < 0x80)) add(squeezedText, squeezed(bytes.toString('latin1')), [place, 'as it is']);
      // Text is also looked for as it is written, character for character. That finds what the
      // comparison of letters and digits cannot: text that has fewer of them than a piece, such
      // as an address, and text that is not ASCII. Text of letters and digits alone is found as
      // it is wherever it is written, and is not looked for twice. Text of fewer characters than
      // a piece has none to be found by, and is not looked for so.
      if (text !== null && /[^A-Za-z0-9]/.test(text)) add(asWritten, text, [place, 'as written']);
      add(squeezedText, bytes.toString('hex'), [place, 'in hex']);
      add(squeezedText, Array.from(bytes).join(''), [place, 'as decimal numbers']);
      // Text that stands in a URL is percent-encoded there, and may be copied from it as that:
      // the password of a server is the case in point. For letters and digits alone that is
      // the text as it is, and where nothing of it stays as it is, it is the hex: a piece of
      // either keeps the name that it has, and is not looked for twice.
      if (text !== null) add(squeezedText, squeezed(percentEncoded(bytes)), [place, 'percent-encoded']);
      // Eight bytes and sixteen are what a program can hold as one whole number, read from the
      // first byte on or from the last, and a number is written in decimal. That has no piece
      // in common with the hex of the bytes, nor with the numbers of the single bytes. A number
      // of fewer digits than a piece has is left out, as every form is that is so short: so
      // small a number is in any log, as a count or as a size.
      if (bytes.length === 8 || bytes.length === 16) {
        add(squeezedText, wholeNumber(bytes), [place, 'as one whole number']);
        add(squeezedText, wholeNumber(Buffer.from(bytes).reverse()), [place, 'as one whole number, its last byte first']);
      }
      for (const text of base64AtAnyAlignment(bytes, false)) add(asWritten, text, [place, 'in base64']);
      for (const text of base64AtAnyAlignment(bytes, true)) add(asWritten, text, [place, 'in URL-safe base64']);
    }
    this.#pieces = { asWritten, squeezedText };
    return this.#pieces;
  }

  /**
   * The hidden values of which `text` holds a piece: each as its place and the form it was
   * found in, never as the value.
   *
   * @param {string} text
   * @returns {string[]}
   */
  foundIn(text) {
    const { asWritten, squeezedText } = this.#index();
    const found = new Set();
    const search = (haystack, pieces) => {
      for (let at = 0; at + PIECE <= haystack.length; at += 1) {
        const what = pieces.get(haystack.slice(at, at + PIECE));
        if (what !== undefined) found.add(`${what[0]} (${what[1]})`);
      }
    };
    search(text, asWritten);
    search(squeezed(text.replace(TIMESTAMP, '"timestamp":""')), squeezedText);
    return [...found];
  }

  /**
   * The same for bytes that are not text: the body of a request, a file. A value is looked for
   * in every written form, as in foundIn(), and also as the bytes it is, wherever they stand.
   *
   * @param {Uint8Array} bytes
   * @returns {string[]}
   */
  foundInBytes(bytes) {
    const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const { asWritten, squeezedText } = this.#index();
    const found = new Set();
    const places = new Set();
    const search = (haystack, pieces, form) => {
      for (let at = 0; at + PIECE <= haystack.length; at += 1) {
        const what = pieces.get(haystack.slice(at, at + PIECE));
        if (what === undefined || places.has(what[0])) continue;
        places.add(what[0]);
        found.add(`${what[0]} (${form ?? what[1]})`);
      }
    };
    // As text, in every written form.
    const text = buffer.toString('latin1');
    search(text, asWritten);
    search(squeezed(text), squeezedText);
    // And as the bytes themselves: their base64 holds the base64 of every value that stands in them.
    search(buffer.toString('base64'), asWritten, 'as its bytes');
    return [...found];
  }
}

/** SHA-256 as lowercase hex. */
export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

/** The whole content of a file as bytes, or null if it cannot be read. */
export function bytesOf(path) {
  try {
    return readFileSync(path);
  } catch {
    return null;
  }
}
