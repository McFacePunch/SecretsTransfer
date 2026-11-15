// A very small stand-in for a browser, built from the real HTML files, so that the page scripts
// can run in Node exactly as they are served. It models only what those scripts use: elements
// by id, the hidden and disabled attributes (inherited from ancestors), values (a textarea
// gives its line endings back as line feeds, as in a browser), radio groups, selects, class
// lists, listeners, the clipboard, the address bar and history.
//
// It is deliberately strict where that catches mistakes: asking for an id that the page does
// not have returns null, as in a browser, so a script that expects a missing element fails.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { WEB } from './helpers.mjs';

const VOID_TAGS = new Set(['meta', 'link', 'input', 'img', 'br', 'hr']);
const TOKEN = /<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-zA-Z0-9]+)\s*>|<([a-zA-Z][a-zA-Z0-9]*)((?:\s+[^\s=>\/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*\/?>|([^<]+)/g;
const ATTRIBUTE = /([^\s=>\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;

class FakeElement {
  constructor(page, tagName, attributes = {}) {
    this.page = page;
    this.tagName = tagName;
    this.attributes = new Map(Object.entries(attributes));
    this.parent = null;
    this.children = [];
    this.listeners = new Map();
    this.textContent = '';
    this.dataset = {};
    this.hidden = this.attributes.has('hidden');
    this.disabled = this.attributes.has('disabled');
    this.clicks = 0;
    this.selections = 0;
    this._checked = this.attributes.has('checked');
    this._value = this.attributes.get('value') ?? '';
    this._files = [];
    const classes = new Set((this.attributes.get('class') ?? '').split(/\s+/).filter(Boolean));
    this.classList = {
      contains: (name) => classes.has(name),
      add: (name) => classes.add(name),
      remove: (name) => classes.delete(name),
      toggle: (name, force) => {
        const on = force === undefined ? !classes.has(name) : Boolean(force);
        if (on) classes.add(name);
        else classes.delete(name);
        return on;
      },
    };
  }

  get id() {
    return this.attributes.get('id') ?? '';
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  get checked() {
    return this._checked;
  }

  set checked(on) {
    this._checked = Boolean(on);
    if (!this._checked || this.getAttribute('type') !== 'radio') return;
    for (const other of this.page.all()) {
      if (other !== this && other.getAttribute('type') === 'radio' && other.getAttribute('name') === this.getAttribute('name')) {
        other._checked = false;
      }
    }
  }

  get value() {
    // Like a browser: reading a textarea's value gives every line ending as a line feed,
    // whatever was put in.
    if (this.tagName === 'textarea') return this._value.replace(/\r\n?/g, '\n');
    if (this.tagName !== 'select') return this._value;
    const chosen = this.children.find((option) => option.selected) ?? this.children[0];
    return chosen ? chosen._value : '';
  }

  set value(text) {
    if (this.tagName === 'select') {
      for (const option of this.children) option.selected = option._value === String(text);
      return;
    }
    this._value = String(text);
    if (this.getAttribute('type') === 'file' && this._value === '') this._files = [];
  }

  get files() {
    return this._files;
  }

  set files(list) {
    this._files = list;
  }

  append(...nodes) {
    for (const node of nodes) {
      node.parent = this;
      this.children.push(node);
    }
  }

  replaceChildren(...nodes) {
    for (const child of this.children) child.parent = null;
    this.children = [];
    this.append(...nodes);
  }

  remove() {
    if (!this.parent) return;
    this.parent.children = this.parent.children.filter((child) => child !== this);
    this.parent = null;
  }

  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(listener);
  }

  /** Runs the listeners and resolves when the asynchronous ones have finished too. */
  dispatch(type, detail = {}) {
    const listeners = this.listeners.get(type) ?? [];
    return Promise.all(listeners.map((listener) => listener({ type, target: this, ...detail })));
  }

  /** Like a browser: a disabled control, or one inside a disabled fieldset, ignores clicks. */
  click() {
    for (let node = this; node; node = node.parent) {
      if (node.disabled && (node === this || node.tagName === 'fieldset')) return Promise.resolve([]);
    }
    this.clicks += 1;
    return this.dispatch('click');
  }

  focus() {
    this.page.document.activeElement = this;
    this.dispatch('focus');
  }

  select() {
    this.selections += 1;
  }

  /** Shown to the user: neither this element nor any ancestor is hidden. */
  get visible() {
    for (let node = this; node; node = node.parent) {
      if (node.hidden) return false;
    }
    return true;
  }

  /** Usable: visible, and neither disabled itself nor inside a disabled fieldset. */
  get usable() {
    if (!this.visible) return false;
    for (let node = this; node; node = node.parent) {
      if (node.disabled && (node === this || node.tagName === 'fieldset')) return false;
    }
    return true;
  }
}

function matchesCompound(element, compound) {
  const pattern = /^([a-z0-9]+)?((?:\.[a-z0-9_-]+|\[[a-z-]+="[^"]*"\]|:checked)*)$/i;
  const parts = pattern.exec(compound);
  if (!parts) throw new Error(`the fake DOM does not understand the selector "${compound}"`);
  if (parts[1] && element.tagName !== parts[1].toLowerCase()) return false;
  for (const piece of parts[2].match(/\.[a-z0-9_-]+|\[[a-z-]+="[^"]*"\]|:checked/gi) ?? []) {
    if (piece === ':checked') {
      if (!element.checked) return false;
    } else if (piece.startsWith('.')) {
      if (!element.classList.contains(piece.slice(1))) return false;
    } else {
      const [, name, value] = /^\[([a-z-]+)="([^"]*)"\]$/i.exec(piece);
      if (element.getAttribute(name) !== value) return false;
    }
  }
  return true;
}

function matchesSelector(element, selector) {
  const compounds = selector.trim().split(/\s+/);
  if (!matchesCompound(element, compounds[compounds.length - 1])) return false;
  let node = element.parent;
  for (let i = compounds.length - 2; i >= 0; i -= 1) {
    while (node && !matchesCompound(node, compounds[i])) node = node.parent;
    if (!node) return false;
    node = node.parent;
  }
  return true;
}

/**
 * Loads one of the pages and installs the globals a page script expects. Returns handles for
 * the test: the document, the fake address bar, what was copied, and what happened in order.
 *
 * @param {string} file for example 's.html'
 * @param {{hash?: string, path?: string, fetch?: Function, secure?: boolean, clipboard?: boolean}} options
 */
export function loadPage(file, { hash = '', path = '/', fetch, secure = true, clipboard = true } = {}) {
  const events = [];
  const page = {
    events,
    copied: [],
    created: [],
    windowListeners: new Map(),
    all() {
      const found = [];
      const walk = (node) => {
        found.push(node);
        node.children.forEach(walk);
      };
      walk(page.root);
      return found;
    },
  };

  const root = new FakeElement(page, '#document');
  page.root = root;
  const stack = [root];
  for (const token of readFileSync(join(WEB, file), 'utf8').matchAll(TOKEN)) {
    const [, closing, opening, attributeText, text] = token;
    const top = stack[stack.length - 1];
    if (closing) {
      const tag = closing.toLowerCase();
      if (top.tagName !== tag) throw new Error(`${file}: </${tag}> closes <${top.tagName}>`);
      stack.pop();
    } else if (opening) {
      const attributes = {};
      for (const [, name, quoted, single, bare] of (attributeText ?? '').matchAll(ATTRIBUTE)) {
        attributes[name.toLowerCase()] = quoted ?? single ?? bare ?? '';
      }
      const element = new FakeElement(page, opening.toLowerCase(), attributes);
      top.append(element);
      if (!VOID_TAGS.has(element.tagName)) stack.push(element);
    } else if (text && top !== root) {
      top.textContent += text;
    }
  }
  if (stack.length !== 1) throw new Error(`${file}: <${stack[stack.length - 1].tagName}> is never closed`);

  const document = {
    activeElement: null,
    body: page.all().find((element) => element.tagName === 'body'),
    getElementById: (id) => page.all().find((element) => element.id === id) ?? null,
    querySelector: (selector) => page.all().find((element) => matchesSelector(element, selector)) ?? null,
    querySelectorAll: (selector) => page.all().filter((element) => matchesSelector(element, selector)),
    createElement(tagName) {
      const element = new FakeElement(page, tagName.toLowerCase());
      page.created.push(element);
      return element;
    },
  };
  page.document = document;
  page.byId = (id) => {
    const element = document.getElementById(id);
    if (!element) throw new Error(`${file} has no element with id "${id}"`);
    return element;
  };

  const location = {
    hash,
    pathname: path,
    origin: 'https://secrets.test',
    reload() {
      events.push({ type: 'reload', hash: location.hash });
    },
  };
  const history = {
    replaceState(state, unused, url) {
      events.push({ type: 'replaceState', state, unused, url, hashBefore: location.hash });
      location.pathname = url;
      location.hash = '';
    },
  };
  page.location = location;

  const wrappedFetch = (url, init) => {
    events.push({ type: 'fetch', url: String(url), method: init?.method ?? 'GET' });
    if (!fetch) return Promise.reject(new TypeError('this page was loaded without a server'));
    return fetch(url, init);
  };

  const navigator = clipboard
    ? {
        clipboard: {
          async writeText(text) {
            page.copied.push(text);
          },
        },
      }
    : {};

  const define = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  define('document', document);
  define('location', location);
  define('history', history);
  define('navigator', navigator);
  define('isSecureContext', secure);
  define('fetch', wrappedFetch);
  define('addEventListener', (type, listener) => {
    if (!page.windowListeners.has(type)) page.windowListeners.set(type, []);
    page.windowListeners.get(type).push(listener);
  });

  /** Fires a window event such as pagehide. */
  page.fire = (type, detail = {}) => Promise.all((page.windowListeners.get(type) ?? []).map((listener) => listener({ type, ...detail })));

  /** The buttons a user could press right now, inside <main>. */
  page.usableButtons = () => page.all().filter((element) => element.tagName === 'button' && element.usable).map((element) => element.id);

  /** The requests the page has made so far, as "METHOD path". */
  page.requests = () => events.filter((event) => event.type === 'fetch').map((event) => `${event.method} ${event.url}`);

  return page;
}
