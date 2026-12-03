// @ts-nocheck -- plain browser JS served as-is by the core
// spotify-page: the Spotify accounts of this system (list, remove) and, inside the
// "Gerät hinzufügen" dialog, the sign-in (spotify-add-page): Client ID, open the
// Spotify address, paste the address the browser ends on. The plugin stays
// authoritative for every check. DOM is built with createElement/textContent only.
const PLUGIN_ID = 'spotify';
const REFRESH_MS = 5000;

// --- texts ---------------------------------------------------------------------
// Inside the sandbox frame of market plugins the page has an opaque origin: it
// cannot fetch /api and cannot submit forms. Texts therefore come from
// window.smarthome.t (the bridge knows the plugin's translations); only
// outside the sandbox the config-schema endpoint is the fallback.

let texts = {};

async function loadTexts() {
  if (window.origin === 'null') return; // sandboxed: no fetch of /api possible
  try {
    const res = await fetch(`/api/v1/admin/plugins/${PLUGIN_ID}/config-schema`, { credentials: 'same-origin' });
    if (!res.ok) return;
    const tr = (await res.json()).translations || {};
    const lang = (document.documentElement.lang || 'de').slice(0, 2);
    texts = { ...(tr.de || {}), ...(tr[lang] || {}) };
  } catch {
    texts = {};
  }
}

/** The text for key, or undefined if neither the bridge nor the fallback knows it. */
function lookup(key) {
  const t = window.smarthome && window.smarthome.t;
  if (typeof t === 'function') {
    const v = t(key);
    if (typeof v === 'string' && v !== '' && v !== key) return v;
  }
  return texts[key];
}

function tr(key, params) {
  let msg = lookup(key);
  if (msg === undefined) msg = key;
  if (params) msg = msg.replace(/\{(\w+)\}/g, (whole, name) => (name in params ? String(params[name]) : whole));
  return msg;
}

const call = (action, payload) => window.smarthome.pluginAction(PLUGIN_ID, action, payload || {});

/** The plugin's own error code ("plugin_duplicate" -> "duplicate"). */
function errorCode(e) {
  const code = e && e.code ? String(e.code) : '';
  return code.startsWith('plugin_') ? code.slice('plugin_'.length) : code;
}

function errorText(e) {
  const code = errorCode(e);
  const known = code ? lookup(`spotify.err.${code}`) : undefined;
  if (known !== undefined) return known;
  return e && e.message ? e.message : String(e);
}

// --- DOM -----------------------------------------------------------------------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  node.append(...children);
  return node;
}

function button(label, onClick, className = '') {
  const b = el('button', { type: 'button', textContent: label, className });
  b.addEventListener('click', onClick);
  return b;
}

const style = `
  :host { display: block; padding: 1rem; font-family: inherit; }
  h2 { margin: 0 0 .75rem; font-size: 1.25rem; }
  h3 { margin: 1rem 0 .5rem; font-size: 1rem; }

  section { border: 1px solid var(--color-border, #8884); border-radius: .5rem; padding: .75rem; margin-block: .75rem; }
  .row { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
  .meta { color: var(--color-text-muted, #888); font-size: .85rem; }
  .error { color: var(--color-problem, #c00); }
  .ok { color: var(--color-accent, #080); }
  .notice { border: 1px solid var(--color-warn, #b80); border-radius: .5rem; padding: .6rem .75rem; background: color-mix(in srgb, var(--color-warn, #b80) 15%, transparent); }
  .table-wrap { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .35rem .6rem; border-bottom: 1px solid var(--color-border, #8883); white-space: nowrap; }
  td.actions { display: flex; gap: .5rem; align-items: center; }
  details { margin-block: .75rem; }
  summary { cursor: pointer; font-weight: 600; margin-bottom: .5rem; }
  label.field { display: grid; gap: .35rem; margin-block: .6rem; max-width: 28rem; }
  /* Same look as the app's controls: the theme tokens reach into the shadow DOM. */
  input, select {
    font: inherit; padding: var(--space-2, .5rem) var(--space-3, .75rem); min-height: var(--control-height, 2.5rem); box-sizing: border-box;
    border-radius: var(--radius-m, .625rem); border: 1px solid var(--color-border, #8884);
    background: var(--color-surface-raised, #fff); color: var(--color-text, inherit); max-width: 100%;
  }
  input[aria-invalid="true"] { border-color: var(--color-problem, #c00); }
  input:focus-visible, select:focus-visible { outline: 2px solid var(--color-accent, #0c625c); outline-offset: 1px; }
  button {
    font: inherit; font-weight: 600; cursor: pointer; padding: var(--space-1, .25rem) var(--space-3, .75rem); min-height: 2rem;
    border-radius: var(--radius-m, .625rem); border: 1px solid var(--color-border, #8884);
    background: var(--color-surface-raised, #fff); color: var(--color-text, inherit);
  }
  button:hover:not(:disabled) { border-color: color-mix(in srgb, var(--color-text, #000) 30%, var(--color-border, #8884)); }
  button:focus-visible { outline: 2px solid var(--color-accent, #0c625c); outline-offset: 2px; }
  button:disabled { opacity: .55; cursor: default; }
  button.primary, button.danger { min-height: var(--control-height, 2.5rem); padding-inline: var(--space-4, 1rem); border-color: transparent; }
  button.primary { background: var(--color-accent, #0c625c); color: var(--color-accent-text, #fff); }
  button.danger { background: var(--color-problem, #c0392b); color: #fff; }
`;


const CLIENT_ID_RE = /^[0-9a-fA-F]{32}$/;
const PRODUCTS = ['premium', 'free', 'unknown'];
const STATUSES = ['ok', 'starting', 'reauth_required', 'unreachable', 'rate_limited'];

/** Accounts sorted by name (case-insensitive, natural numbers), then ID. */
function sortedByName(list) {
  const collator = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });
  return [...list].sort((a, b) => collator.compare(a.name, b.name) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

function messageNodes(message) {
  if (!message) return [];
  return [el('p', { className: message.kind, role: message.kind === 'error' ? 'alert' : 'status', textContent: message.text })];
}

class SpotifyPage extends HTMLElement {
  data = null; // {accounts, client_id}
  message = null; // {kind: 'error' | 'ok', text}
  confirmId = null; // account waiting for the removal confirmation

  async connectedCallback() {
    this.attachShadow({ mode: 'open' });
    await loadTexts();
    await this.refresh();
    this.timer = setInterval(() => this.refresh(true), REFRESH_MS);
  }

  disconnectedCallback() {
    clearInterval(this.timer);
  }

  async refresh(quiet = false) {
    try {
      this.data = await call('list');
      if (!quiet) this.message = this.message && this.message.kind === 'ok' ? this.message : null;
    } catch (e) {
      if (!quiet) this.message = { kind: 'error', text: `${tr('spotify.ui.error')}: ${errorText(e)}` };
    }
    this.render();
  }

  render() {
    const parts = [el('style', { textContent: style }), ...messageNodes(this.message)];
    if (this.data) parts.push(this.table(sortedByName(this.data.accounts)));
    parts.push(el('p', {}, button(tr('spotify.ui.refresh'), () => this.refresh())));
    this.shadowRoot.replaceChildren(...parts);
  }

  statusText(a) {
    if (a.status === 'ok' && a.playing) return tr('spotify.ui.status.playing');
    return STATUSES.includes(a.status) ? tr(`spotify.ui.status.${a.status}`) : a.status;
  }

  table(list) {
    if (list.length === 0) return el('p', { className: 'meta', textContent: tr('spotify.ui.empty') });
    const th = (k) => el('th', { textContent: tr(k) });
    const rows = list.map((a) => {
      const product = PRODUCTS.includes(a.product) ? a.product : 'unknown';
      const status = el('td', { textContent: this.statusText(a) });
      if (a.status === 'reauth_required') status.append(el('div', { className: 'meta', textContent: tr('spotify.ui.reauth_hint') }));
      return el('tr', {}, el('td', { textContent: a.name }), el('td', { textContent: tr(`spotify.ui.product.${product}`) }), status,
        el('td', { textContent: String(a.devices || 0) }), el('td', { className: 'actions' }, ...this.actionsOf(a)));
    });
    return el('div', { className: 'table-wrap' }, el('table', {},
      el('thead', {}, el('tr', {}, th('spotify.ui.col.name'), th('spotify.ui.col.product'), th('spotify.ui.col.status'),
        th('spotify.ui.col.devices'), el('th'))),
      el('tbody', {}, ...rows)));
  }

  actionsOf(a) {
    if (this.confirmId === a.id) {
      return [el('span', { textContent: tr('spotify.ui.remove_confirm', { name: a.name }) }),
        button(tr('spotify.ui.remove_yes'), () => this.remove(a), 'danger'),
        button(tr('spotify.ui.remove_no'), () => { this.confirmId = null; this.render(); })];
    }
    return [button(tr('spotify.ui.remove'), () => { this.confirmId = a.id; this.render(); })];
  }

  async remove(a) {
    this.confirmId = null;
    this.message = null;
    try {
      await call('remove', { id: a.id });
      this.message = { kind: 'ok', text: tr('spotify.ui.removed', { name: a.name }) };
    } catch (e) {
      this.message = { kind: 'error', text: errorText(e) };
    }
    await this.refresh(true);
  }
}

if (!customElements.get('spotify-page')) customElements.define('spotify-page', SpotifyPage);

/**
 * The "Gerät hinzufügen" dialog. No <form>: the sandbox frame does not allow
 * submitting, so the buttons and Enter call the steps directly. The address
 * is opened with window.smarthome.openExternal (a link with target=_blank does
 * not work in the sandbox); it stays visible as a read-only field with a copy
 * button, also for cores without openExternal.
 */
class SpotifyAddPage extends HTMLElement {
  clientId = '';
  step = 1; // 1: Client ID, 2: sign in and paste
  session = '';
  authorizeUrl = '';
  redirectUri = 'http://127.0.0.1:8888/callback';
  pasted = '';
  busy = false;
  message = null;
  clientError = '';
  openNote = '';

  async connectedCallback() {
    this.attachShadow({ mode: 'open' });
    await loadTexts();
    try {
      const d = await call('list');
      if (d.redirect_uri) this.redirectUri = d.redirect_uri;
      if (d.client_id && this.clientId === '') this.clientId = d.client_id;
    } catch {
      // The Client ID is simply not prefilled.
    }
    this.render();
  }

  input(id, value, onInput, onEnter, props = {}) {
    const input = el('input', { id, type: 'text', value, autocomplete: 'off', spellcheck: false, ...props });
    input.disabled = this.busy;
    input.addEventListener('input', () => onInput(input.value));
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') { ev.preventDefault(); onEnter(); }
    });
    return input;
  }

  render() {
    const parts = [el('style', { textContent: style }), ...messageNodes(this.message),
      el('p', { className: 'meta', textContent: tr('spotify.add.intro') }),
      el('h3', { textContent: tr('spotify.add.step1') })];
    const cid = this.input('f-client-id', this.clientId, (v) => { this.clientId = v; }, () => this.begin(), { maxLength: 64, placeholder: '0123456789abcdef0123456789abcdef' });
    if (this.clientError) cid.setAttribute('aria-invalid', 'true');
    parts.push(el('label', { className: 'field', htmlFor: 'f-client-id' }, el('span', { className: 'meta', textContent: tr('spotify.add.client_id') }), cid,
      ...(this.clientError ? [el('span', { className: 'error', role: 'alert', textContent: this.clientError })] : [])));
    parts.push(el('p', { className: 'meta', textContent: tr('spotify.add.redirect_hint', { uri: this.redirectUri }) }));
    if (this.step === 1) {
      parts.push(el('div', { className: 'row' }, this.busyButton('spotify.add.prepare', 'spotify.add.preparing', () => this.begin())));
    } else {
      parts.push(...this.stepTwo());
    }
    this.shadowRoot.replaceChildren(...parts);
  }

  busyButton(label, busyLabel, onClick) {
    const b = button(tr(this.busy ? busyLabel : label), onClick, 'primary');
    b.disabled = this.busy;
    return b;
  }

  stepTwo() {
    const canOpen = !!(window.smarthome && typeof window.smarthome.openExternal === 'function');
    const openBtn = canOpen ? button(tr('spotify.add.open_link'), () => this.openAuthorize(), 'primary') : null;
    const openNote = el('span', { className: 'error', role: 'status', textContent: this.openNote });
    const urlField = el('input', { id: 'f-url', type: 'text', value: this.authorizeUrl, readOnly: true });
    urlField.addEventListener('focus', () => urlField.select());
    const copyNote = el('span', { className: 'ok', role: 'status' });
    const copy = button(tr('spotify.add.copy'), () => {
      urlField.select();
      try {
        copyNote.textContent = document.execCommand('copy') ? tr('spotify.add.copied') : '';
      } catch {
        copyNote.textContent = '';
      }
    });
    const paste = this.input('f-redirect', this.pasted, (v) => { this.pasted = v; }, () => this.finish(), { placeholder: `${this.redirectUri}?code=…&state=…` });
    return [
      el('h3', { textContent: tr('spotify.add.step2') }),
      el('p', { className: 'meta', textContent: tr(canOpen ? 'spotify.add.open_hint' : 'spotify.add.open_manual') }),
      ...(canOpen ? [el('div', { className: 'row' }, openBtn, openNote)] : []),
      el('label', { className: 'field', htmlFor: 'f-url' }, el('span', { className: 'meta', textContent: tr('spotify.add.url_label') }), urlField),
      el('div', { className: 'row' }, copy, copyNote),
      el('h3', { textContent: tr('spotify.add.step3') }),
      el('p', { className: 'meta', textContent: tr('spotify.add.paste_hint', { uri: this.redirectUri }) }),
      el('label', { className: 'field', htmlFor: 'f-redirect' }, el('span', { className: 'meta', textContent: tr('spotify.add.redirect_url') }), paste),
      el('div', { className: 'row' }, this.busyButton('spotify.add.submit', 'spotify.add.busy', () => this.finish()),
        button(tr('spotify.add.restart'), () => { this.step = 1; this.session = ''; this.authorizeUrl = ''; this.openNote = ''; this.pasted = ''; this.message = null; this.render(); }))
    ];
  }

  /** Opens the sign-in address in a new tab (the core asks the user first). */
  async openAuthorize() {
    this.openNote = '';
    try {
      const r = await window.smarthome.openExternal(this.authorizeUrl);
      if (!r || r.opened === false) this.openNote = tr('spotify.add.open_declined');
    } catch (e) {
      const code = e && e.code ? String(e.code) : '';
      if (code === 'gesture_required') this.openNote = tr('spotify.add.open_gesture_required');
      else if (code === 'rate_limited') this.openNote = tr('spotify.add.open_rate_limited');
      else this.openNote = tr('spotify.add.open_failed');
    }
    this.render();
  }

  async begin() {
    if (this.busy) return;
    this.message = null;
    this.clientError = '';
    const cid = this.clientId.trim();
    if (!CLIENT_ID_RE.test(cid)) {
      this.clientError = tr('spotify.val.client_id');
      this.render();
      return;
    }
    this.busy = true;
    this.render();
    try {
      const r = await call('begin', { client_id: cid });
      this.session = r.session;
      this.authorizeUrl = r.authorize_url;
      if (r.redirect_uri) this.redirectUri = r.redirect_uri;
      this.step = 2;
    } catch (e) {
      this.message = { kind: 'error', text: errorText(e) };
    }
    this.busy = false;
    this.render();
  }

  async finish() {
    if (this.busy) return;
    this.message = null;
    if (this.pasted.trim() === '') {
      this.message = { kind: 'error', text: tr('spotify.val.redirect_url') };
      this.render();
      return;
    }
    this.busy = true;
    this.render();
    try {
      const r = await call('finish', { session: this.session, redirect_url: this.pasted.trim() });
      let text = tr(r.replaced ? 'spotify.add.success_replaced' : 'spotify.add.success', { name: r.name });
      if (r.product === 'free') text += ` ${tr('spotify.add.free_note')}`;
      this.message = { kind: 'ok', text };
      this.step = 1;
      this.session = '';
      this.authorizeUrl = '';
      this.openNote = '';
      this.pasted = '';
    } catch (e) {
      this.message = { kind: 'error', text: errorText(e) };
      if (['no_session', 'invalid_code', 'access_denied'].includes(errorCode(e))) {
        this.step = 1; // the code or session is used up: start over
        this.session = '';
        this.pasted = '';
      }
    }
    this.busy = false;
    this.render();
  }
}

if (!customElements.get('spotify-add-page')) customElements.define('spotify-add-page', SpotifyAddPage);
