// Guards over the files in web/ exactly as they are served. They fail on anything the page's
// Content-Security-Policy would block, on anything that would reach another host, and on
// anything that would make the five pages drift apart.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';

import { ROOT, WEB } from './helpers.mjs';

const EXPECTED_FILES = [
  '404.html',
  'about.html',
  'assets/api.mjs',
  'assets/app.css',
  'assets/apple-touch-icon.png',
  'assets/create.mjs',
  'assets/crypto.mjs',
  'assets/favicon-32x32.png',
  'assets/generate.mjs',
  'assets/reveal.mjs',
  'assets/ui.mjs',
  'favicon.ico',
  'generate.html',
  'index.html',
  'robots.txt',
  's.html',
];
const SOURCE_LINK = 'https://github.com/McFacePunch/SecretsTransfer';
const PAGES = ['index.html', 's.html', 'generate.html', 'about.html', '404.html'];
const PAGE_SCRIPTS = {
  'index.html': ['/assets/create.mjs'],
  's.html': ['/assets/reveal.mjs'],
  'generate.html': ['/assets/generate.mjs'],
  'about.html': ['/assets/ui.mjs'],
  '404.html': [],
};

function listFiles(directory) {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    return statSync(path).isDirectory() ? listFiles(path) : [relative(WEB, path).split('\\').join('/')];
  });
}

// Finder's own bookkeeping file is not part of the site (and is ignored by git).
const files = listFiles(WEB).filter((name) => !name.endsWith('.DS_Store')).sort();
const textFiles = files.filter((name) => /\.(html|css|mjs|txt)$/.test(name));
const read = (name) => readFileSync(join(WEB, name), 'utf8');
const lineOf = (text, index) => text.slice(0, index).split('\n').length;

/** Fails with file and line for every match of `pattern` in the given files. */
function forbid(names, pattern, what) {
  const found = [];
  for (const name of names) {
    const text = read(name);
    for (const match of text.matchAll(pattern)) {
      found.push(`${name}:${lineOf(text, match.index)}: ${what}: ${JSON.stringify(match[0].slice(0, 60))}`);
    }
  }
  assert.deepEqual(found, []);
}

const tagsOf = (html) => Array.from(html.matchAll(/<([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>/g), (match) => ({ tag: match[1].toLowerCase(), attributes: match[2], index: match.index }));
const attribute = (attributes, name) => new RegExp(`(?:^|\\s)${name}\\s*=\\s*"([^"]*)"`, 'i').exec(attributes)?.[1] ?? null;

test('web/ holds exactly the files the server embeds', () => {
  assert.deepEqual(files, EXPECTED_FILES);
});

test('text files are plain ASCII with Unix line endings', () => {
  // Nothing invisible can hide in the source this way: no bidirectional controls, no
  // look-alike letters, no zero-width characters. Other characters are written as escapes.
  forbid(textFiles, /[^\n\x20-\x7e]/g, 'a character outside printable ASCII');
  for (const name of textFiles) {
    assert.ok(read(name).endsWith('\n'), `${name} ends with a newline`);
  }
});

test('the reference client and the tests are plain ASCII too', () => {
  const others = [
    join(ROOT, 'examples', 'st.mjs'),
    ...readdirSync(join(ROOT, 'tests', 'js')).map((name) => join(ROOT, 'tests', 'js', name)),
  ];
  for (const path of others) {
    const text = readFileSync(path, 'utf8');
    const at = text.search(/[^\n\x20-\x7e]/);
    assert.equal(at, -1, `${relative(ROOT, path)}:${at < 0 ? 0 : lineOf(text, at)} has a character outside printable ASCII`);
  }
});

// Two of the rules below, kept here so that one test can apply them to the files and another
// can check that they catch what they are for.
const NEWER_HTML_SINKS = /setHTMLUnsafe|parseHTMLUnsafe|\.\s*setHTML\s*\(/g;
const SCRIPT_ELEMENT_FROM_SCRIPT = /createElement(?:NS)?\s*\([^)]*["'`]script["'`]/gi;

test('nothing builds HTML or code from strings', () => {
  // Every one of these throws under "require-trusted-types-for 'script'; trusted-types 'none'".
  forbid(textFiles, /innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|DOMParser|srcdoc/g, 'an HTML-string sink');
  forbid(textFiles, NEWER_HTML_SINKS, 'an HTML-string sink');
  forbid(textFiles, /document\s*\.\s*write/g, 'document.write');
  forbid(textFiles, /\beval\s*\(/g, 'eval');
  forbid(textFiles, /new\s+Function\b|\bFunction\s*\(/g, 'the Function constructor');
  forbid(textFiles, /set(?:Timeout|Interval)\s*\(\s*["'`]/g, 'a timer given a string');
  forbid(textFiles, /javascript:/gi, 'a javascript: address');
  forbid(textFiles, /\bimport\s*\(/g, 'a dynamic import');
  forbid(textFiles, /trustedTypes|createPolicy/g, 'a Trusted Types policy (none is allowed)');
  // A script element made by script is a code sink too: its text and its src are both guarded.
  // The only scripts are the ones written in the HTML.
  forbid(textFiles, SCRIPT_ELEMENT_FROM_SCRIPT, 'a script element built by script');
});

test('the rules for newer HTML sinks and for script elements catch what they are for', () => {
  for (const sample of ['el.setHTMLUnsafe(text)', 'Document.parseHTMLUnsafe(text)', 'el.setHTML(text)', 'el . setHTML (text)']) {
    assert.equal(Array.from(sample.matchAll(NEWER_HTML_SINKS)).length, 1, sample);
  }
  for (const sample of ["document.createElement('script')", 'document.createElement( "SCRIPT" )', "document.createElementNS(namespace, 'script')", 'document.createElement(`script`)']) {
    assert.equal(Array.from(sample.matchAll(SCRIPT_ELEMENT_FROM_SCRIPT)).length, 1, sample);
  }
  // What the pages really do is left alone.
  for (const sample of ["document.createElement('option')", "document.createElement('a')", "byId('description')"]) {
    assert.equal(Array.from(sample.matchAll(SCRIPT_ELEMENT_FROM_SCRIPT)).length, 0, sample);
    assert.equal(Array.from(sample.matchAll(NEWER_HTML_SINKS)).length, 0, sample);
  }
});

test('nothing uses Math.random', () => {
  // Keys, IVs and passwords come from crypto.getRandomValues. crypto.test.mjs and
  // generate.test.mjs check what is done with it; this keeps the weak source out altogether.
  forbid(textFiles, /Math\s*\.\s*random/g, 'Math.random');
  assert.doesNotMatch(readFileSync(join(ROOT, 'examples', 'st.mjs'), 'utf8'), /Math\s*\.\s*random/, 'examples/st.mjs');
});

test('nothing stores anything in the browser or runs in the background', () => {
  forbid(textFiles, /localStorage|sessionStorage|indexedDB|document\s*\.\s*cookie|cookieStore|\bcaches\s*\./g, 'browser storage');
  forbid(textFiles, /serviceWorker|new\s+(?:Shared)?Worker\b|importScripts|Worklet/g, 'a worker');
});

test('the only address outside this origin is the one link to the source', () => {
  const found = [];
  for (const name of textFiles) {
    for (const match of read(name).matchAll(/https?:\/\/[^\s"'<>)]*/gi)) found.push(`${name}: ${match[0]}`);
  }
  assert.deepEqual(found, [`about.html: ${SOURCE_LINK}`]);
  forbid(textFiles, /(?:["'(=]|\s)\/\/[a-z0-9]/gi, 'a protocol-relative address');
  forbid(textFiles, /\b(?:wss?|ftp|blob|file|mailto|tel):(?!\s)[^\s"']/gi, 'an address with another scheme');
  forbid(textFiles.filter((name) => name.endsWith('.css')), /@import|url\s*\(/gi, 'a stylesheet that loads something');
});

test('there are no data: URIs', () => {
  forbid(textFiles, /\bdata:(?:[a-z]+\/[a-z0-9.+-]+)?(?:;[a-z0-9=-]+)*,/gi, 'a data: URI');
  forbid(textFiles, /(?:src|href|url|action|poster|srcset)\s*[=(]\s*["']?\s*data:/gi, 'a data: URI');
});

test('all network access goes through api.mjs', () => {
  const others = textFiles.filter((name) => name !== 'assets/api.mjs');
  forbid(others, /\bfetch\s*\(|fetchImpl/g, 'a fetch outside api.mjs');
  forbid(textFiles, /XMLHttpRequest|WebSocket|EventSource|sendBeacon|RTCPeerConnection|WebTransport/g, 'another way to reach the network');
  forbid(textFiles, /<(?:form|iframe|frame|object|embed|base|audio|video|source|track)\b|\bping\s*=|http-equiv/gi, 'markup that loads or submits');
  // api.mjs builds every address from the one base it was given.
  const api = read('assets/api.mjs');
  assert.equal(Array.from(api.matchAll(/fetchImpl\s*\(/g)).length, 1, 'one place calls fetch');
  assert.match(api, /fetchImpl\(base \+ path,/);
});

test('pages have no inline script, no inline style and no inline event handlers', () => {
  const html = textFiles.filter((name) => name.endsWith('.html'));
  forbid(html, /<style\b/gi, 'a style element');
  forbid(html, /<[^>]*\sstyle\s*=/gi, 'a style attribute');
  forbid(html, /<[^>]*\son[a-z]+\s*=/gi, 'an inline event handler');
  for (const name of html) {
    const text = read(name);
    for (const { tag, attributes } of tagsOf(text)) {
      if (tag !== 'script') continue;
      assert.equal(attribute(attributes, 'type'), 'module', `${name}: every script is a module`);
      assert.match(attribute(attributes, 'src') ?? '', /^\/assets\/[a-z]+\.mjs$/, `${name}: every script has a same-origin src`);
    }
    assert.doesNotMatch(text, /<script\b[^>]*>[^<]*[^<\s][^<]*<\/script>/i, `${name}: script elements are empty`);
  }
});

test('scripts never touch inline styles or handler properties', () => {
  const scripts = textFiles.filter((name) => name.endsWith('.mjs'));
  forbid(scripts, /\.style\b|cssText|["']style["']/g, 'an inline style from script');
  forbid(scripts, /\.on[a-z]+\s*=[^=]/g, 'an event handler property');
  forbid(scripts, /setAttribute\(\s*["']on/g, 'an event handler attribute');
  forbid(scripts, /\bwindow\s*\.\s*open\b|\.location\s*=|location\s*\.\s*(?:href|assign|replace)\b/g, 'a navigation from script');
});

test('every address in the pages is root-relative and points at a file that exists', () => {
  const known = new Set(['/', '/s', '/generate', '/about', '/favicon.ico', '/robots.txt', ...files.filter((name) => name.startsWith('assets/')).map((name) => `/${name}`)]);
  for (const name of PAGES) {
    for (const { tag, attributes } of tagsOf(read(name))) {
      for (const which of ['href', 'src']) {
        const value = attribute(attributes, which);
        if (value === null || value === SOURCE_LINK) continue;
        if (value.startsWith('#')) continue;
        assert.ok(known.has(value), `${name}: <${tag} ${which}="${value}"> is not a known same-origin address`);
      }
    }
  }
  // Scripts import each other by relative path, and only files that exist.
  for (const name of textFiles.filter((file) => file.endsWith('.mjs'))) {
    for (const match of read(name).matchAll(/\bfrom\s+['"]([^'"]+)['"]/g)) {
      assert.match(match[1], /^\.\/[a-z]+\.mjs$/, `${name} imports ${match[1]}`);
      assert.ok(files.includes(`assets/${match[1].slice(2)}`), `${name} imports a file that exists`);
    }
  }
});

test('each page loads its own controller and preloads only modules it uses', () => {
  for (const name of PAGES) {
    const tags = tagsOf(read(name));
    const scripts = tags.filter(({ tag }) => tag === 'script').map(({ attributes }) => attribute(attributes, 'src'));
    assert.deepEqual(scripts, PAGE_SCRIPTS[name], name);
    const stylesheets = tags.filter(({ tag, attributes }) => tag === 'link' && attribute(attributes, 'rel') === 'stylesheet').map(({ attributes }) => attribute(attributes, 'href'));
    assert.deepEqual(stylesheets, ['/assets/app.css'], name);
    const preloads = tags.filter(({ tag, attributes }) => tag === 'link' && attribute(attributes, 'rel') === 'modulepreload').map(({ attributes }) => attribute(attributes, 'href'));
    if (scripts.length === 0) assert.deepEqual(preloads, [], name);
    for (const href of preloads) assert.match(href, /^\/assets\/(crypto|api|ui)\.mjs$/, name);
  }
});

// The footer's line for the operator's contact. It is empty and hidden in the HTML, and only a
// script that has asked the server for its configuration can fill and show it.
const CONTACT_LINE = '  <p id="contact" hidden></p>\n';

/** True when the module does more with showContact() than import or define it. */
function fillsTheContactLine(script) {
  const code = read(script)
    .replace(/^import\s[^;]*;\s*$/gm, '')
    .replace('export function showContact(', '');
  return /\bshowContact\b/.test(code);
}

test('the header and the footer are the same on all five pages, but for the contact line', () => {
  const part = (html, tag) => {
    const matches = Array.from(html.matchAll(new RegExp(`<${tag}\\b[\\s\\S]*?</${tag}>`, 'g')), (match) => match[0]);
    assert.equal(matches.length, 1, `exactly one <${tag}>`);
    return matches[0];
  };
  const reference = read('index.html');
  const header = part(reference, 'header');
  const footer = part(reference, 'footer');
  assert.match(header, /<a class="brand" href="\/">.*SecretsTransfer<\/a>/);
  for (const [href, label] of [['/', 'Create'], ['/generate', 'Generate password'], ['/about', 'About']]) {
    assert.ok(header.includes(`<a href="${href}">${label}</a>`), `navigation to ${label}`);
  }
  assert.match(footer, /open source under the MIT licence/);
  // Every page links to /about, where the contact is shown.
  assert.match(footer, /<a href="\/about">How it works<\/a>/);
  assert.ok(footer.endsWith(`</p>\n${CONTACT_LINE}</footer>`), 'the contact line is the last line of the footer');
  const withoutContact = footer.replace(CONTACT_LINE, '');
  for (const name of PAGES) {
    const html = read(name);
    const expected = html.includes('id="contact"') ? footer : withoutContact;
    assert.equal(part(html, 'header'), header, `${name}: header`);
    assert.equal(part(html, 'footer'), expected, `${name}: footer`);
    // The lines around them too: the skip link before the header, and the document's end.
    assert.ok(html.includes(`<body>\n<a class="skip-link" href="#main">Skip to content</a>\n${header}\n<main id="main">`), `${name}: start of body`);
    assert.ok(html.endsWith(`</main>\n${expected}\n</body>\n</html>\n`), `${name}: end of body`);
  }
});

test('a page carries the contact line exactly when its script fills it', () => {
  // A line that no script fills would never be shown. The reveal page asks the server nothing
  // before the click, and the 404 page runs no script: neither can know the contact.
  const carrying = [];
  for (const name of PAGES) {
    const carries = read(name).includes('id="contact"');
    const fills = PAGE_SCRIPTS[name].some((script) => fillsTheContactLine(script.slice(1)));
    assert.equal(carries, fills, `${name}: ${fills ? 'its script fills a contact line that the page does not have' : 'no script of the page fills its contact line'}`);
    if (carries) carrying.push(name);
  }
  assert.deepEqual(carrying, ['index.html', 'generate.html', 'about.html']);
  // The rule tells the scripts apart: the reveal page's has no use for the contact, and the
  // three others ask for the configuration, which holds it.
  assert.equal(fillsTheContactLine('assets/reveal.mjs'), false);
  for (const script of ['assets/create.mjs', 'assets/generate.mjs', 'assets/ui.mjs']) {
    assert.equal(fillsTheContactLine(script), true, script);
    assert.match(read(script), /getConfig\(\)/, `${script} asks for the configuration`);
  }
});

test('the about page speaks of the log of the service itself, and of the one a proxy in front keeps', () => {
  const html = read('about.html');
  const PROXY = 'A proxy or load balancer that the operator runs in front of the service keeps a log of its own, which may record IP addresses and which this page cannot describe.';
  const paragraphs = {};
  for (const id of ['records-with-ip', 'records-without-ip']) {
    const found = new RegExp(`^  <p id="${id}" hidden>(.*)</p>$`, 'm').exec(html);
    assert.ok(found, `about.html: #${id} is one hidden paragraph`);
    [, paragraphs[id]] = found;
    // The service can only speak for itself: what it writes, and what its own logs hold.
    // A request, a connection that was turned away or cut off, and what a request did to a secret:
    // each has a line.
    assert.ok(
      paragraphs[id].startsWith('This service keeps a log line for requests, for connections that it turns away or cuts off, and for each secret that is created, opened or destroyed: '),
      id,
    );
    // The lines about a secret also hold how long it may live and how often it opens.
    assert.ok(paragraphs[id].includes(', sizes and durations, the lifetime and the number of views of a secret, '), id);
    assert.ok(paragraphs[id].includes(' Its logs never contain secrets, links, keys or file names. '), id);
    assert.ok(paragraphs[id].endsWith(` ${PROXY}`), `${id}: its last sentence is about the log that the service cannot see`);
    assert.doesNotMatch(paragraphs[id], /[Tt]his instance|\. Logs never|\. It is set up/, `${id}: nothing is claimed for the instance as a whole`);
  }
  // The address is recorded for a request and for such a connection alike, or for neither.
  assert.match(paragraphs['records-with-ip'], /, and <strong>the IP address the request or the connection came from<\/strong>\. Its logs never/);
  assert.doesNotMatch(paragraphs['records-with-ip'], /not to record/);
  assert.match(paragraphs['records-without-ip'], /\. The service itself is set up <strong>not to record IP addresses<\/strong>\. Its logs never/);
  assert.doesNotMatch(paragraphs['records-without-ip'], /the IP address the/);
  // The two say the same of everything but the address.
  const common = (text) =>
    text
      .replace(', a short tag', ', and a short tag')
      .replace(', and <strong>the IP address the request or the connection came from</strong>.', '.')
      .replace('. The service itself is set up <strong>not to record IP addresses</strong>.', '.');
  assert.equal(common(paragraphs['records-with-ip']), common(paragraphs['records-without-ip']));
});

test('every page has the required head, one main landmark and a noscript line', () => {
  for (const name of PAGES) {
    const html = read(name);
    assert.ok(html.startsWith('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'), `${name}: doctype, language and charset first`);
    for (const required of [
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      '<meta name="robots" content="noindex,nofollow">',
      '<meta name="referrer" content="no-referrer">',
      '<link rel="icon" href="/favicon.ico" sizes="any">',
      '<link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32x32.png">',
      '<link rel="apple-touch-icon" href="/assets/apple-touch-icon.png">',
      '<noscript><p class="notice notice-error">JavaScript is required because encryption happens in your browser.</p></noscript>',
    ]) {
      assert.ok(html.includes(required), `${name}: ${required}`);
    }
    assert.match(html, /<title>[^<]+ - SecretsTransfer<\/title>/, `${name}: title`);
    assert.equal(Array.from(html.matchAll(/<main\b/g)).length, 1, `${name}: one main`);
    assert.equal(Array.from(html.matchAll(/<h1\b/g)).length, 1, `${name}: one h1`);
    assert.equal(Array.from(html.matchAll(/role="status"/g)).length <= 1, true, `${name}: at most one status region`);
    const ids = Array.from(html.matchAll(/\sid="([^"]+)"/g), (match) => match[1]);
    assert.equal(new Set(ids).size, ids.length, `${name}: ids are unique`);
  }
  for (const name of ['index.html', 's.html', 'generate.html']) {
    assert.match(read(name), /<p id="status" class="status" role="status" aria-live="polite"><\/p>/, `${name}: the live status region`);
    assert.match(read(name), /<p id="unsupported" class="notice notice-error" hidden>/, `${name}: the fixed message for browsers that cannot encrypt`);
  }
});

test('every form control has a real label', () => {
  for (const name of PAGES) {
    const html = read(name);
    const labelled = new Set(Array.from(html.matchAll(/<label\b[^>]*\sfor="([^"]+)"/g), (match) => match[1]));
    for (const { tag, attributes } of tagsOf(html)) {
      if (!['input', 'select', 'textarea'].includes(tag)) continue;
      const id = attribute(attributes, 'id');
      assert.ok(id !== null && labelled.has(id), `${name}: <${tag} id="${id}"> has a label`);
    }
    for (const { tag, attributes } of tagsOf(html)) {
      if (tag === 'button') assert.equal(attribute(attributes, 'type'), 'button', `${name}: buttons never submit`);
      if (tag === 'img') assert.notEqual(attribute(attributes, 'alt'), null, `${name}: images have alt text`);
    }
  }
});

test('secret fields opt out of autocomplete, spellcheck, capitalisation and translation', () => {
  const expectations = {
    'index.html': ['secret-text', 'link'],
    's.html': ['secret-text'],
    'generate.html': ['password'],
  };
  for (const [name, ids] of Object.entries(expectations)) {
    const tags = tagsOf(read(name));
    for (const id of ids) {
      const field = tags.find(({ attributes }) => attribute(attributes, 'id') === id);
      assert.ok(field, `${name}: #${id} exists`);
      for (const [key, value] of [['autocomplete', 'off'], ['spellcheck', 'false'], ['autocapitalize', 'off'], ['autocorrect', 'off'], ['translate', 'no']]) {
        assert.equal(attribute(field.attributes, key), value, `${name}: #${id} ${key}`);
      }
    }
  }
});

test('the decrypted file name is closed to page translation', () => {
  // A browser's page translation can send the text of a page to the vendor's service, and can
  // show a name that differs from the one the file is saved under. The file name is the one
  // secret value that sits in the page as ordinary text instead of in a form field.
  const holder = tagsOf(read('s.html')).find(({ attributes }) => attribute(attributes, 'id') === 'file-name');
  assert.ok(holder, 's.html: #file-name exists');
  assert.equal(attribute(holder.attributes, 'translate'), 'no');
  assert.match(read('assets/reveal.mjs'), /byId\('file-name'\)\.textContent = secret\.name;/, 'and that is where the name is written');
});

test('a file name goes through the sanitiser once more where it is shown and where it is reported', () => {
  // open() has sanitised the name already, so no test of behaviour can tell whether the page
  // and the reference client do it again, next to where they use the name. Section 7 of
  // docs/PROTOCOL.md says that they do, and that is read here, from the source.
  assert.match(
    read('assets/reveal.mjs'),
    /secret = \{ kind: 'file', name: sanitizeFileName\(item\.name\), data: item\.data \};\s*byId\('file-name'\)\.textContent = secret\.name;/,
    'the reveal page shows the name that it sanitised itself',
  );
  assert.match(read('assets/reveal.mjs'), /anchor\.download = secret\.name;/, 'and saves the file under that same name');
  assert.match(
    readFileSync(join(ROOT, 'examples', 'st.mjs'), 'utf8'),
    /run\.note\(`the sender named the file "\$\{sanitizeFileName\(item\.name\)\}"`\);/,
    'the reference client reports the name that it sanitised itself',
  );
});

test('the static text promises no default that an operator can change', () => {
  // The pages are the same bytes on every instance, and the number of views a new secret
  // starts with is the operator's setting. The form shows it; fixed text must not guess it.
  const html = textFiles.filter((name) => name.endsWith('.html'));
  forbid(html, /by default|the default of|default is|defaults? to/gi, 'a claim about a default');
  assert.match(read('index.html'), /<p class="lead">[^<]*you choose how long it lasts and how often it can be opened\.<\/p>/);
  assert.match(read('about.html'), /choose one view when you can/);
});

test('each page with a script says what is wrong when its script never runs', () => {
  // When the module cannot run (a failed or blocked request, an engine that does not know the
  // syntax, scripting switched off) only the HTML is there. Each of these lines is visible in
  // the HTML, and is hidden by the page's own script: at once, or as soon as it has its answer.
  const lines = {
    'index.html': ['waiting', 'assets/create.mjs', /function start\(\) \{\n(?:\s*\/\/[^\n]*\n)*\s*byId\('waiting'\)\.hidden = true;/],
    'generate.html': ['waiting', 'assets/generate.mjs', /function start\(\) \{\n(?:\s*\/\/[^\n]*\n)*\s*byId\('waiting'\)\.hidden = true;/],
    's.html': ['checking', 'assets/reveal.mjs', /byId\('checking'\)\.hidden = true;/],
    'about.html': ['instance-loading', 'assets/ui.mjs', /byId\('instance-loading'\)\.hidden = true;/],
  };
  for (const [name, [id, script, hides]] of Object.entries(lines)) {
    const html = read(name);
    const line = new RegExp(`<p id="${id}" class="hint">([^<]*)</p>`).exec(html);
    assert.ok(line, `${name}: #${id} is visible in the HTML as served`);
    assert.match(line[1], /If this message stays, reload the page\. This (?:page|part) needs a current browser with JavaScript switched on\.$/, name);
    assert.match(read(script), hides, `${script} hides #${id}`);
  }
});

test('the reveal page takes the fragment and scrubs the address before anything else', () => {
  const source = read('assets/reveal.mjs');
  // Drop comments and the import statements (imports are hoisted and only define things).
  const code = source
    .replace(/^\s*\/\/.*$/gm, '')
    .replace(/^import\s[^;]*;\s*$/gm, '')
    .trim();
  assert.ok(code.startsWith('let fragment = location.hash;\nconst scrubbed = scrubAddress();'), 'the first two statements');
  assert.match(source, /function scrubAddress\(\) \{\s*try \{\s*history\.replaceState\(null, '', '\/s'\);/);
  assert.equal(Array.from(source.matchAll(/=\s*location\.hash/g)).length, 1, 'the fragment is copied exactly once');
  assert.equal(Array.from(source.matchAll(/revealSecret\(/g)).length, 1, 'one place asks for the secret');
  // A new link opened in the same tab makes the page start over, so that it is scrubbed too.
  assert.match(source, /addEventListener\('hashchange', \(\) => \{\s*if \(location\.hash !== '' && location\.hash !== '#main'\) location\.reload\(\);\s*\}\);/);
});

test('the reveal page lets go of the fragment and of the key as soon as each has been used', () => {
  // The fragment and the key are strings. A string cannot be overwritten, and no test can see
  // whether one is still held: all that a page can do is to drop every reference to it, and
  // that is read here, from the source. (The bytes of a file can be overwritten, and
  // pages.test.mjs looks at the very arrays.)
  const code = read('assets/reveal.mjs').replace(/\s*\/\/.*$/gm, '');
  const assigned = (name) => Array.from(code.matchAll(new RegExp(`\\b${name} = ([^;]+);`, 'g')), (match) => match[1]);
  const mentions = (name) => Array.from(code.matchAll(new RegExp(`\\b${name}\\b`, 'g'))).length;

  // The fragment is what the address held, and after that nothing. It is dropped on every
  // way out of the check of the link, and when the page is left while that check still runs.
  assert.deepEqual(assigned('fragment'), ['location.hash', 'null', 'null', 'null', 'null']);
  assert.match(code, /if \(!scrubbed \|\| !guardPage\(\)\) \{\s*fragment = null;\s*return;\s*\}/, 'a page that cannot go on drops the fragment');
  assert.match(
    code,
    /parsed = await parseLink\(fragment\);\s*\} catch \{\s*fragment = null;\s*failClosed\(\);\s*return;\s*\}\s*fragment = null;/,
    'the fragment is dropped as soon as the link has been looked at, whatever came of that',
  );
  assert.match(code, /function wipe\(\) \{\s*wiped = true;\s*fragment = null;\s*link = null;/, 'leaving the page drops the fragment and the link');
  // Beside those five places it is named twice: to tell a link from none, and for parseLink().
  assert.match(code, /\.includes\(fragment\)/);
  assert.equal(mentions('fragment'), 7, 'nothing else gets to see the fragment');

  // The key stays in `link` from the check of the link to the one decryption. What the page
  // keeps after that is the link without its key, for "Destroy now", or nothing.
  assert.deepEqual([...new Set(assigned('link'))].sort(), ['null', 'parsed', '{ id, key: null }']);
  assert.match(
    code,
    /answer = await api\.revealSecret\(link\.id\);[\s\S]*\sconst \{ id, key \} = link;\s*link = \{ id, key: null \};\s*let item;\s*try \{\s*item = await open\(answer\.blob, key\);/,
    'the key leaves `link` when the answer is here, before the decryption that is its one use',
  );
  assert.equal(Array.from(code.matchAll(/\bopen\(/g)).length, 1, 'one place decrypts');
  // Beside those three places the key is named once: a link without its key reveals nothing.
  assert.match(code, /if \(revealing \|\| !link \|\| link\.key === null\) return;/);
  assert.equal(mentions('key'), 4, 'nothing else gets to see the key');

  // The key is held by one object, which `parsed` names first and `link` after it. A second
  // name for that object, a list that takes it, or a function that closes over it would keep
  // the key for as long as the page lives, whatever becomes of `link`. So every mention of
  // the two names is counted as well.
  assert.match(code, /let parsed;\s*try \{\s*parsed = await parseLink\(fragment\);/);
  assert.match(code, /if \(!parsed\) \{[^}]*\}\s*link = parsed;/);
  assert.equal(mentions('parsed'), 4, 'the parsed link is named where it is made, where it is looked at and where `link` takes it');
  // Twelve are the variable. Two are the word in sentences of the page.
  assert.equal(Array.from(code.matchAll(/(?:a new|This) link\b/g)).length, 2);
  assert.equal(mentions('link'), 14, 'nothing else gets to hold the link while the key is in it');
});

test('robots.txt disallows everything', () => {
  assert.equal(read('robots.txt'), 'User-agent: *\nDisallow: /\n');
});

test('the about page states the honest limits and avoids the claim it must not make', () => {
  const about = read('about.html').replace(/\s+/g, ' ');
  assert.match(about, /The server delivers the code your browser runs/);
  assert.match(about, /could serve altered code/);
  assert.match(about, /Stored secrets are therefore unreadable/);
  assert.match(about, /examples\/st\.mjs/);
  assert.ok(about.includes(`<a href="${SOURCE_LINK}"`));
  for (const name of textFiles) {
    assert.doesNotMatch(read(name), /compromise[^.]*reveals nothing|zero[- ]knowledge|military[- ]grade|unbreakable|100% secure/i, name);
  }
});
