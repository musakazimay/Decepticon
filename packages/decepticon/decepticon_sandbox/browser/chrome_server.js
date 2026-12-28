#!/usr/bin/env node
/**
 * Workspace-scoped Chrome/Patchright provider daemon.
 *
 * Launched by ``decepticon_sandbox.browser.providers.chrome.ChromeProvider``.
 * One persistent headful Chrome context serves one engagement workspace; the
 * daemon speaks the provider-neutral browser contract over a bearer-token
 * loopback HTTP channel. Network authority stays with the sandbox OpenShell
 * policy compiled from plan/roe.json: this process adds no URL allow/deny list
 * and never proxies the control channel.
 */

'use strict';

const crypto = require('node:crypto');
const http = require('node:http');

const { chromiumOptions } = require('../web/templates/chromium_options');

const ACTIONS = [
  'navigate', 'back', 'forward', 'reload', 'snapshot', 'markdown', 'links',
  'forms', 'search_text', 'click', 'fill', 'type_text', 'press', 'select',
  'fill_form', 'scroll', 'wait', 'evaluate', 'network_list', 'console_list',
  'cookies_get', 'cookie_set', 'cookies_clear', 'storage_export',
  'storage_import', 'tab_new', 'tab_list', 'tab_switch', 'tab_close',
  'screenshot', 'pdf', 'close', 'capabilities', 'captcha_detect',
  'captcha_inject',
];

const CAPTCHA_TYPES = new Set(['turnstile', 'recaptcha_v2', 'recaptcha_v3', 'hcaptcha']);
const TURNSTILE_WIDGETS_ATTR = 'data-decepticon-turnstile-widgets';

const MAX_BODY_BYTES = 32 * 1024 * 1024;
const MAX_LOG_ENTRIES = 500;
const DEFAULT_ACTION_TIMEOUT_MS = 30000;
const DEFAULT_NAVIGATION_TIMEOUT_MS = 45000;

class BrowserActionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserActionError';
    this.code = code;
  }
}

function invalidRequest(message) {
  return new BrowserActionError('invalid_request', message);
}

function timeoutError(message) {
  return new BrowserActionError('timeout', message);
}

function actionFailed(message) {
  return new BrowserActionError('action_failed', message);
}

let context = null;
let contextClosed = false;
let automation = 'playwright';
let headless = false;
let server = null;
let shuttingDown = false;

const tabs = new Map(); // tab id -> Page
const pageIds = new Map(); // Page -> tab id
let nextTabNumber = 1;
let activeTabId = null;

const networkEntries = [];
const networkByRequest = new WeakMap();
const consoleEntries = [];

function numberOr(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function actionTimeout(args, fallback = DEFAULT_ACTION_TIMEOUT_MS) {
  if (args && args.timeout_ms !== undefined && args.timeout_ms !== null) {
    return numberOr(args.timeout_ms, fallback);
  }
  if (args && args.timeout_s !== undefined && args.timeout_s !== null) {
    return numberOr(Number(args.timeout_s) * 1000, fallback);
  }
  return fallback;
}

function mapWaitUntil(value) {
  const normalized = String(value || 'domcontentloaded').toLowerCase();
  if (normalized === 'load' || normalized === 'domcontentloaded' || normalized === 'networkidle' || normalized === 'networkidle0') {
    return normalized === 'networkidle0' ? 'networkidle' : normalized;
  }
  if (normalized === 'commit') return 'commit';
  return 'domcontentloaded';
}

function withTimeout(promise, timeoutMs, label) {
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(timeoutError(`${label} timed out after ${timeoutMs}ms`)),
      timeoutMs
    );
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

function describePage(page, response) {
  return (async () => {
    let title = '';
    try { title = await page.title(); } catch (_error) { /* page can close during navigation */ }
    let status = 0;
    try { status = response ? response.status() : 0; } catch (_error) { /* optional */ }
    return `URL: ${page.url()}\nTitle: ${title}\nStatus: ${status}`;
  })();
}

async function pageTitle(page) {
  try { return await page.title(); } catch (_error) { return ''; }
}

function trimLog(entries) {
  if (entries.length > MAX_LOG_ENTRIES) {
    entries.splice(0, entries.length - MAX_LOG_ENTRIES);
  }
}

function firstOpenTabId() {
  for (const [id, page] of tabs.entries()) {
    if (!page.isClosed()) return id;
  }
  return null;
}

function registerPage(page) {
  if (!page || pageIds.has(page)) return pageIds.get(page) || null;
  const id = `t${nextTabNumber++}`;
  pageIds.set(page, id);
  tabs.set(id, page);
  if (!activeTabId) activeTabId = id;

  page.on('console', (message) => {
    consoleEntries.push({
      type: message.type(),
      text: message.text(),
      url: page.url(),
      time: Date.now(),
    });
    trimLog(consoleEntries);
  });
  page.on('pageerror', (error) => {
    consoleEntries.push({
      type: 'pageerror',
      text: String(error && error.message ? error.message : error),
      url: page.url(),
      time: Date.now(),
    });
    trimLog(consoleEntries);
  });
  page.on('close', () => {
    if (pageIds.get(page) === id) {
      tabs.delete(id);
      pageIds.delete(page);
      if (activeTabId === id) {
        activeTabId = firstOpenTabId();
      }
    }
  });
  return id;
}

async function ensurePage() {
  if (activeTabId) {
    const current = tabs.get(activeTabId);
    if (current && !current.isClosed()) return current;
  }
  for (const [id, page] of tabs.entries()) {
    if (!page.isClosed()) {
      activeTabId = id;
      return page;
    }
  }
  if (!context) throw actionFailed('browser context is not running');
  const page = await context.newPage();
  registerPage(page);
  activeTabId = pageIds.get(page) || null;
  return page;
}

async function resetStartupPages() {
  // Reuse only a fresh about:blank startup page. A restored/navigated profile
  // page must not become the daemon's active target or keep running hidden
  // requests before the agent asks for navigation.
  const existing = context.pages().filter((page) => !page.isClosed());
  const blank = existing.find((page) => page.url() === 'about:blank') || null;
  let active = blank;
  if (!active) {
    // Open the replacement before closing restored pages so headful Chrome
    // cannot exit when its last window closes.
    active = await context.newPage();
  }
  for (const page of existing) {
    if (page !== active) {
      try { await page.close(); } catch (_error) { /* already gone */ }
    }
  }
  registerPage(active);
  activeTabId = pageIds.get(active) || null;
}

function attachNetworkLogging(ctx) {
  ctx.on('request', (request) => {
    const entry = {
      method: request.method(),
      url: request.url(),
      resourceType: request.resourceType(),
      status: null,
      failed: false,
      error: null,
      time: Date.now(),
    };
    networkEntries.push(entry);
    networkByRequest.set(request, entry);
    trimLog(networkEntries);
  });
  ctx.on('response', (response) => {
    const entry = networkByRequest.get(response.request());
    if (entry) entry.status = response.status();
  });
  ctx.on('requestfailed', (request) => {
    const entry = networkByRequest.get(request);
    if (!entry) return;
    entry.failed = true;
    const failure = request.failure();
    entry.error = failure && failure.errorText ? failure.errorText : 'request failed';
  });
}

async function installCaptchaBridge(ctx) {
  if (typeof ctx.addInitScript !== 'function') return;
  await ctx.addInitScript(() => {
    try {
      const ATTR = 'data-decepticon-turnstile-widgets';
      if (window.__decepticonTurnstileBridgeInstalled) return;
      if (window.turnstile && window.turnstile.__decepticonBridge) return;
      window.__decepticonTurnstileBridgeInstalled = true;
      const records = new Map();
      const state = { real: null };
      let nextId = 1;
      const publish = () => {
        try {
          if (!document.documentElement) return;
          const widgets = [];
          for (const rec of records.values()) {
            widgets.push({
              id: rec.id,
              sitekey: rec.sitekey,
              action: rec.action,
              cdata: rec.cdata,
              pagedata: rec.pagedata,
              is_invisible: rec.is_invisible,
              is_enterprise: rec.is_enterprise,
            });
          }
          document.documentElement.setAttribute(ATTR, JSON.stringify(widgets));
        } catch (_error) { /* DOM may not be ready yet */ }
      };
      const capture = (container, options) => {
        const opts = options && typeof options === 'object' ? options : {};
        const sitekey = typeof opts.sitekey === 'string' ? opts.sitekey : '';
        const action = typeof opts.action === 'string' ? opts.action : '';
        const cdata = typeof opts.cdata === 'string' ? opts.cdata : '';
        const pagedata = typeof opts.pagedata === 'string'
          ? opts.pagedata
          : (typeof opts['page-data'] === 'string' ? opts['page-data'] : '');
        const size = typeof opts.size === 'string' ? opts.size.toLowerCase() : '';
        const record = {
          id: `dcpt-ts-${nextId++}`,
          container: container || null,
          sitekey,
          action,
          cdata,
          pagedata,
          is_invisible: size === 'invisible' || opts.invisible === true,
          is_enterprise: opts.enterprise === true,
          callback: typeof opts.callback === 'function' ? opts.callback : null,
          expiredCallback: typeof opts['expired-callback'] === 'function'
            ? opts['expired-callback']
            : (typeof opts.expiredCallback === 'function' ? opts.expiredCallback : null),
          lastToken: '',
        };
        if (container && container.setAttribute) {
          try {
            if (sitekey) container.setAttribute('data-sitekey', sitekey);
            if (action) container.setAttribute('data-action', action);
            if (cdata) container.setAttribute('data-cdata', cdata);
            if (pagedata) container.setAttribute('data-pagedata', pagedata);
            if (record.is_invisible) container.setAttribute('data-size', 'invisible');
            container.setAttribute('data-decepticon-turnstile-id', record.id);
          } catch (_error) { /* non-element container */ }
        }
        records.set(record.id, record);
        publish();
        return record;
      };
      const injectIntoRecords = (token, sitekey) => {
        const called = [];
        const errors = [];
        if (!records.size) return { called, errors };
        let matched = false;
        for (const rec of records.values()) {
          if (sitekey && rec.sitekey !== sitekey) continue;
          matched = true;
          rec.lastToken = token;
          if (typeof rec.callback === 'function') {
            try {
              rec.callback(token);
              if (!called.includes('turnstile.render.callback')) {
                called.push('turnstile.render.callback');
              }
            } catch (error) {
              errors.push(`turnstile.render.callback: ${error && error.message ? error.message : String(error)}`);
            }
          } else {
            errors.push(`turnstile.render.callback: no callback captured for ${rec.id}`);
          }
        }
        if (!matched) errors.push('turnstile.render.callback: no captured widget matched the sitekey');
        return { called, errors };
      };
      const stub = {
        __decepticonBridge: true,
        render(container, options) {
          return capture(container, options).id;
        },
        reset(id) {
          const rec = records.get(id);
          if (!rec) return;
          rec.lastToken = '';
          if (rec.expiredCallback) {
            try { rec.expiredCallback(); } catch (_error) { /* widget callback error */ }
          }
        },
        remove(id) {
          const rec = records.get(id);
          if (rec && rec.container && rec.container.removeAttribute) {
            try {
              for (const name of [
                'data-sitekey', 'data-action', 'data-cdata', 'data-pagedata',
                'data-size', 'data-decepticon-turnstile-id',
              ]) rec.container.removeAttribute(name);
            } catch (_error) { /* non-element container */ }
          }
          records.delete(id);
          publish();
        },
        execute(id) {
          const rec = records.get(id);
          if (!rec || !rec.callback || !rec.lastToken) return Promise.resolve('');
          try { rec.callback(rec.lastToken); } catch (_error) { /* widget callback error */ }
          return Promise.resolve(rec.lastToken);
        },
        getResponse(id) {
          const rec = id ? records.get(id) : Array.from(records.values())[0];
          return rec ? rec.lastToken : '';
        },
        isExpired() {
          return false;
        },
        ready(callback) {
          if (typeof callback === 'function') {
            try { callback(); } catch (_error) { /* widget callback error */ }
          }
        },
        __decepticonInject(token, sitekey) {
          return injectIntoRecords(token, sitekey);
        },
      };
      const wrapReal = (real) => {
        if (!real || typeof real.render !== 'function' || real.__decepticonWrapped) return real;
        try {
          const originalRender = real.render.bind(real);
          real.render = function wrappedRender(container, options) {
            capture(container, options);
            return originalRender(container, options);
          };
          Object.defineProperty(real, '__decepticonWrapped', {
            value: true,
            configurable: true,
          });
        } catch (_error) { /* non-extensible real API */ }
        return real;
      };
      try {
        Object.defineProperty(window, 'turnstile', {
          configurable: true,
          enumerable: true,
          get() { return state.real || stub; },
          set(value) {
            if (value && value !== stub && typeof value === 'object') {
              state.real = wrapReal(value);
            }
          },
        });
      } catch (_error) {
        try { window.turnstile = stub; } catch (_ignored) { /* page locked window */ }
      }
      // reCAPTCHA pages normally load google.com/recaptcha/api.js, which an
      // engagement-scoped OpenShell policy blocks along with other third-party
      // origins. Provide a main-world compatible API so page scripts can
      // render/execute widgets and read the injected token, and publish the
      // captured widget metadata for the isolated-world detector.
      const RECAPTCHA_ATTR = 'data-decepticon-recaptcha-widgets';
      const recaptchaRecords = new Map();
      const recaptchaState = { real: null };
      let nextRecaptchaId = 1;
      const publishRecaptcha = () => {
        try {
          if (!document.documentElement) return;
          const widgets = [];
          for (const rec of recaptchaRecords.values()) {
            widgets.push({
              id: rec.id,
              kind: rec.kind,
              sitekey: rec.sitekey,
              action: rec.action,
              is_invisible: rec.is_invisible,
              is_enterprise: rec.is_enterprise,
            });
          }
          document.documentElement.setAttribute(RECAPTCHA_ATTR, JSON.stringify(widgets));
        } catch (_error) { /* DOM may not be ready yet */ }
      };
      const captureRecaptcha = (container, options, kind) => {
        const opts = options && typeof options === 'object' ? options : {};
        if (typeof container === 'string') {
          try {
            container = container.charAt(0) === '#'
              ? document.getElementById(container.slice(1))
              : (document.getElementById(container) || document.querySelector(container));
          } catch (_error) { container = null; }
        }
        const attrSitekey = container && container.getAttribute
          ? container.getAttribute('data-sitekey')
          : '';
        const sitekey = typeof opts.sitekey === 'string' && opts.sitekey
          ? opts.sitekey
          : (attrSitekey || '');
        const action = typeof opts.action === 'string' ? opts.action : '';
        const size = typeof opts.size === 'string' ? opts.size.toLowerCase() : '';
        const resolvedKind = kind === 'recaptcha_v3' ? 'recaptcha_v3' : 'recaptcha_v2';
        let record = null;
        for (const candidate of recaptchaRecords.values()) {
          if ((container && candidate.container === container) ||
              (sitekey && candidate.sitekey === sitekey &&
               candidate.kind === resolvedKind &&
               (!container || !candidate.container))) {
            record = candidate;
            break;
          }
        }
        if (!record) {
          record = {
            id: `dcpt-rc-${nextRecaptchaId++}`,
            container: container || null,
            kind: resolvedKind,
            sitekey,
            action: '',
            is_invisible: false,
            is_enterprise: false,
            callback: null,
            expiredCallback: null,
            lastToken: '',
          };
          recaptchaRecords.set(record.id, record);
        }
        if (sitekey) record.sitekey = sitekey;
        if (action) record.action = action;
        record.kind = resolvedKind;
        if (typeof opts.callback === 'function') record.callback = opts.callback;
        const expired = typeof opts['expired-callback'] === 'function'
          ? opts['expired-callback']
          : (typeof opts.expiredCallback === 'function' ? opts.expiredCallback : null);
        if (expired) record.expiredCallback = expired;
        record.is_invisible = record.is_invisible ||
          size === 'invisible' || opts.invisible === true || resolvedKind === 'recaptcha_v3';
        record.is_enterprise = record.is_enterprise || opts.enterprise === true;
        if (container && container.setAttribute) {
          try {
            if (record.sitekey) container.setAttribute('data-sitekey', record.sitekey);
            if (record.action) container.setAttribute('data-action', record.action);
            if (record.is_invisible) container.setAttribute('data-size', 'invisible');
            container.setAttribute('data-decepticon-recaptcha-id', record.id);
          } catch (_error) { /* non-element container */ }
        }
        publishRecaptcha();
        return record;
      };
      // When api.js is blocked there is no automatic reCAPTCHA rendering, so
      // capture DOM-declared widgets lazily before reading or injecting tokens.
      const discoverRecaptchaWidgets = () => {
        if (!document || typeof document.querySelectorAll !== 'function') return;
        let elements;
        try {
          elements = document.querySelectorAll(
            '.g-recaptcha[data-sitekey], [data-sitekey][id^="g-recaptcha"], ' +
            '[data-sitekey][id*="recaptcha"], [data-sitekey][class*="recaptcha"]'
          );
        } catch (_error) { return; }
        for (const element of elements) {
          try {
            const existing = element.getAttribute('data-decepticon-recaptcha-id');
            if (existing && recaptchaRecords.has(existing)) continue;
            const sitekey = element.getAttribute('data-sitekey');
            if (!sitekey) continue;
            const size = (element.getAttribute('data-size') || '').toLowerCase();
            captureRecaptcha(element, {
              sitekey,
              action: element.getAttribute('data-action') || '',
              size,
              invisible: size === 'invisible',
            }, 'recaptcha_v2');
          } catch (_error) { /* malformed widget element */ }
        }
      };
      const recaptchaRecordFor = (idOrSitekey) => {
        discoverRecaptchaWidgets();
        if (idOrSitekey === undefined || idOrSitekey === null || idOrSitekey === '') {
          return recaptchaRecords.values().next().value || null;
        }
        if (recaptchaRecords.has(idOrSitekey)) return recaptchaRecords.get(idOrSitekey);
        for (const rec of recaptchaRecords.values()) {
          if (rec.sitekey === idOrSitekey ||
              (rec.container && rec.container === idOrSitekey)) return rec;
        }
        return null;
      };
      const injectRecaptchaRecords = (token, sitekey) => {
        discoverRecaptchaWidgets();
        const called = [];
        const errors = [];
        if (!recaptchaRecords.size) return { called, errors };
        let matched = false;
        for (const rec of recaptchaRecords.values()) {
          if (sitekey && rec.sitekey !== sitekey) continue;
          matched = true;
          rec.lastToken = token;
          if (typeof rec.callback === 'function') {
            try {
              rec.callback(token);
              if (!called.includes('grecaptcha.callback')) called.push('grecaptcha.callback');
            } catch (error) {
              errors.push(`grecaptcha.callback: ${error && error.message ? error.message : String(error)}`);
            }
          }
        }
        if (!matched) errors.push('grecaptcha.callback: no captured widget matched the sitekey');
        return { called, errors };
      };
      const recaptchaStub = {
        __decepticonBridge: true,
        render(container, options) {
          return captureRecaptcha(container, options, 'recaptcha_v2').id;
        },
        execute(containerOrSitekey, options) {
          let record = null;
          const opts = options && typeof options === 'object' ? options : {};
          if (containerOrSitekey && typeof containerOrSitekey === 'object') {
            const merged = Object.assign({}, containerOrSitekey);
            record = captureRecaptcha(null, merged, 'recaptcha_v3');
          } else if (typeof containerOrSitekey === 'string' &&
                     recaptchaRecords.has(containerOrSitekey)) {
            record = recaptchaRecords.get(containerOrSitekey);
          } else if (typeof containerOrSitekey === 'string' && containerOrSitekey) {
            const merged = Object.assign({}, opts, { sitekey: containerOrSitekey });
            record = captureRecaptcha(null, merged, 'recaptcha_v3');
          } else {
            record = recaptchaRecordFor();
          }
          const token = record ? record.lastToken : '';
          if (record && token && typeof record.callback === 'function') {
            try { record.callback(token); } catch (_error) { /* widget callback error */ }
          }
          return Promise.resolve(token);
        },
        reset(idOrSitekey) {
          const record = recaptchaRecordFor(idOrSitekey);
          if (!record) return;
          record.lastToken = '';
          if (record.expiredCallback) {
            try { record.expiredCallback(); } catch (_error) { /* widget callback error */ }
          }
        },
        getResponse(idOrSitekey) {
          const record = recaptchaRecordFor(idOrSitekey);
          return record ? record.lastToken : '';
        },
        ready(callback) {
          if (typeof callback === 'function') {
            try { callback(); } catch (_error) { /* widget callback error */ }
          }
        },
        __decepticonInject(token, sitekey) {
          return injectRecaptchaRecords(token, sitekey);
        },
      };
      recaptchaStub.enterprise = recaptchaStub;
      const wrapRealRecaptcha = (real) => {
        if (!real || typeof real !== 'object' || real.__decepticonWrapped) return real;
        try {
          if (typeof real.render === 'function') {
            const originalRender = real.render.bind(real);
            real.render = function wrappedRecaptchaRender(container, options) {
              captureRecaptcha(container, options, 'recaptcha_v2');
              return originalRender(container, options);
            };
          }
          if (typeof real.execute === 'function') {
            const originalExecute = real.execute.bind(real);
            real.execute = function wrappedRecaptchaExecute(sitekey, options) {
              if (typeof sitekey === 'string' && sitekey) {
                captureRecaptcha(null, Object.assign({}, options || {}, { sitekey }), 'recaptcha_v3');
              }
              return originalExecute(sitekey, options);
            };
          }
          Object.defineProperty(real, '__decepticonWrapped', {
            value: true,
            configurable: true,
          });
          if (real.enterprise && real.enterprise !== real && typeof real.enterprise === 'object') {
            wrapRealRecaptcha(real.enterprise);
          }
        } catch (_error) { /* non-extensible real API */ }
        return real;
      };
      try {
        Object.defineProperty(window, 'grecaptcha', {
          configurable: true,
          enumerable: true,
          get() { return recaptchaState.real || recaptchaStub; },
          set(value) {
            if (value && value !== recaptchaStub && typeof value === 'object') {
              recaptchaState.real = wrapRealRecaptcha(value);
            }
          },
        });
      } catch (_error) {
        try { window.grecaptcha = recaptchaStub; } catch (_ignored) { /* page locked window */ }
      }
      // Page CSP commonly blocks inline <script> elements, and Patchright runs
      // page.evaluate() in an isolated world. The isolated world therefore sets
      // a request attribute and dispatches a DOM event; this main-world listener
      // invokes the captured callbacks synchronously and publishes the result on
      // a one-shot attribute.
      const REQUEST_ATTR = 'data-decepticon-captcha-request';
      const EVENT_NAME = 'decepticon-captcha-bridge';
      document.addEventListener(EVENT_NAME, () => {
        let payload = null;
        try {
          const raw = document.documentElement && document.documentElement.getAttribute(REQUEST_ATTR);
          if (!raw) return;
          document.documentElement.removeAttribute(REQUEST_ATTR);
          payload = JSON.parse(raw);
        } catch (_error) { return; }
        if (!payload || typeof payload.resultKey !== 'string') return;
        const called = [];
        const errors = [];
        const addCalled = (name) => {
          if (typeof name === 'string' && name && !called.includes(name)) called.push(name);
        };
        if (payload.type === 'turnstile') {
          try {
            const outcome = injectIntoRecords(payload.token, payload.sitekey || '');
            for (const name of outcome.called || []) addCalled(name);
            for (const message of outcome.errors || []) errors.push(message);
          } catch (error) {
            errors.push(`turnstile bridge: ${error && error.message ? error.message : String(error)}`);
          }
        } else if (payload.type === 'recaptcha_v2' || payload.type === 'recaptcha_v3') {
          try {
            const outcome = injectRecaptchaRecords(payload.token, payload.sitekey || '');
            for (const name of outcome.called || []) addCalled(name);
            for (const message of outcome.errors || []) errors.push(message);
          } catch (error) {
            errors.push(`grecaptcha bridge: ${error && error.message ? error.message : String(error)}`);
          }
        }
        for (const name of Array.isArray(payload.names) ? payload.names : []) {
          try {
            const fn = window[name];
            if (typeof fn === 'function') {
              fn(payload.token);
              addCalled(name);
            }
          } catch (error) {
            errors.push(`${name}: ${error && error.message ? error.message : String(error)}`);
          }
        }
        try {
          document.documentElement.setAttribute(payload.resultKey, JSON.stringify({
            callbacks_called: called,
            callback_errors: errors,
          }));
        } catch (_error) { /* DOM unavailable while navigating */ }
      });
    } catch (_error) { /* never break page scripts */ }
  });
}

async function launchBrowser() {
  let chromium;
  try {
    ({ chromium } = require('patchright'));
    automation = 'patchright';
  } catch (_patchrightError) {
    ({ chromium } = require('playwright'));
    automation = 'playwright';
  }

  const profileDir = process.env.DECEPTICON_CHROME_PROFILE;
  if (!profileDir) throw new Error('DECEPTICON_CHROME_PROFILE is required');
  headless = process.env.DECEPTICON_CHROME_HEADLESS === '1';

  // Patchright best practice: persistent context, real window (no_viewport),
  // no custom UA/headers/fingerprint injection. chromiumOptions() preserves
  // the OpenShell-compatible no-sandbox/zygote/shm flags and explicit binary.
  const options = {
    ...chromiumOptions(),
    headless,
    viewport: null,
  };
  context = await chromium.launchPersistentContext(profileDir, options);
  context.on('close', () => { contextClosed = true; });
  context.on('page', (page) => {
    if (!pageIds.has(page)) registerPage(page);
  });
  attachNetworkLogging(context);
  await installCaptchaBridge(context);
  await resetStartupPages();
}

function buildSnapshot(maxChars) {
  return ensurePage().then((page) => page.evaluate(() => {
    const selector = [
      'a[href]', 'button', 'input', 'select', 'textarea',
      '[role="button"]', '[role="link"]', '[role="textbox"]',
      '[contenteditable="true"]', '[tabindex]:not([tabindex="-1"])',
    ].join(',');
    for (const previous of document.querySelectorAll('[data-decepticon-ref]')) {
      previous.removeAttribute('data-decepticon-ref');
    }
    const elements = [];
    let index = 0;
    for (const element of document.querySelectorAll(selector)) {
      const tag = element.tagName.toLowerCase();
      if (tag === 'input' && (element.getAttribute('type') || '').toLowerCase() === 'hidden') {
        continue;
      }
      const style = window.getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      if (style.display === 'none' || style.visibility === 'hidden' || rect.width === 0 || rect.height === 0) {
        continue;
      }
      index += 1;
      const ref = `e${index}`;
      element.setAttribute('data-decepticon-ref', ref);
      const text = (element.innerText || element.value || element.getAttribute('aria-label') ||
        element.getAttribute('title') || element.getAttribute('placeholder') ||
        element.getAttribute('name') || '').trim().replace(/\s+/g, ' ').slice(0, 200);
      const info = {
        ref,
        tag,
        text,
      };
      if (element.id) info.id = element.id;
      if (element.getAttribute('name')) info.name = element.getAttribute('name');
      if (element.getAttribute('aria-label')) info.aria_label = element.getAttribute('aria-label');
      if (tag === 'a') info.href = element.getAttribute('href');
      if (tag === 'input' || tag === 'textarea' || tag === 'select') {
        info.type = element.getAttribute('type') || tag;
        if (element.disabled) info.disabled = true;
        if (element.required) info.required = true;
        if (tag === 'select') info.value = element.value;
        else if (element.type === 'checkbox' || element.type === 'radio') info.checked = element.checked;
        else if (element.value) info.value = element.value;
      }
      elements.push(info);
    }
    return {
      url: location.href,
      title: document.title,
      elements,
      text: document.body ? document.body.innerText : '',
    };
  })).then((data) => {
    const lines = [`URL: ${data.url}`, `Title: ${data.title}`, 'Elements:'];
    if (!data.elements.length) lines.push('(none)');
    for (const item of data.elements) {
      const parts = [`ref=${item.ref}`, `tag=${item.tag}`, `text=${JSON.stringify(item.text)}`];
      if (item.id) parts.push(`id=${JSON.stringify(item.id)}`);
      if (item.name) parts.push(`name=${JSON.stringify(item.name)}`);
      if (item.aria_label) parts.push(`aria-label=${JSON.stringify(item.aria_label)}`);
      if (item.type) parts.push(`type=${JSON.stringify(item.type)}`);
      if (item.href) parts.push(`href=${JSON.stringify(item.href)}`);
      if (Object.prototype.hasOwnProperty.call(item, 'value')) parts.push(`value=${JSON.stringify(item.value)}`);
      if (Object.prototype.hasOwnProperty.call(item, 'checked')) parts.push(`checked=${item.checked}`);
      if (item.disabled) parts.push('disabled');
      if (item.required) parts.push('required');
      lines.push(parts.join(' '));
    }
    lines.push('', 'Visible text:', data.text || '');
    const joined = lines.join('\n');
    return maxChars > 0 ? joined.slice(0, maxChars) : joined;
  });
}

function pageMarkdown(page) {
  return page.evaluate(() => {
    function children(node) {
      return Array.from(node.childNodes).map(convert).join('');
    }
    function convert(node) {
      if (node.nodeType === Node.TEXT_NODE) {
        return (node.textContent || '').replace(/\s+/g, ' ');
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return '';
      const tag = node.tagName.toLowerCase();
      if (['script', 'style', 'noscript', 'template', 'svg'].includes(tag)) return '';
      if (/^h[1-6]$/.test(tag)) {
        const level = Number(tag[1]);
        return `\n${'#'.repeat(level)} ${(node.innerText || '').trim()}\n`;
      }
      if (tag === 'a') {
        const text = (node.innerText || '').trim();
        const href = node.getAttribute('href') || '';
        if (text && href) return `[${text}](${href})`;
        return text || href;
      }
      if (tag === 'br') return '\n';
      if (tag === 'li') return `\n- ${children(node).trim()}\n`;
      if (['p', 'div', 'section', 'article', 'header', 'footer', 'main', 'tr', 'blockquote', 'pre'].includes(tag)) {
        const body = children(node).trim();
        return body ? `\n${body}\n` : '';
      }
      if (tag === 'input' || tag === 'textarea' || tag === 'select') {
        const label = node.getAttribute('aria-label') || node.getAttribute('name') ||
          node.getAttribute('id') || tag;
        const value = tag === 'select' ? node.value : (node.value || node.getAttribute('placeholder') || '');
        return `[${label}: ${value}]`;
      }
      if (tag === 'img') {
        return `![${node.getAttribute('alt') || ''}](${node.getAttribute('src') || ''})`;
      }
      return children(node);
    }
    const parts = [];
    if (document.title) parts.push(`# ${document.title}`);
    if (document.body) parts.push(convert(document.body));
    return parts.join('\n').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  });
}

async function requireLocator(page, args) {
  let selector;
  let label;
  if (typeof args.ref === 'string' && args.ref) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(args.ref)) {
      throw invalidRequest('invalid element ref');
    }
    selector = `[data-decepticon-ref="${args.ref}"]`;
    label = `ref ${args.ref}`;
  } else if (typeof args.selector === 'string' && args.selector) {
    selector = args.selector;
    label = `selector ${args.selector}`;
  } else {
    throw invalidRequest('pass `ref` (from browser_snapshot) or `selector`');
  }
  const locator = page.locator(selector).first();
  let count = 0;
  try {
    count = await locator.count();
  } catch (error) {
    throw invalidRequest(`invalid selector: ${error && error.message ? error.message : error}`);
  }
  if (!count) throw actionFailed(`element not found: ${label}`);
  return { locator, label, selector };
}

function requireSelector(args, name = 'selector') {
  const value = args[name];
  if (typeof value !== 'string' || !value) {
    throw invalidRequest(`\`${name}\` is required`);
  }
  return value;
}

function requireText(args, name) {
  const value = args[name];
  if (typeof value !== 'string') throw invalidRequest(`\`${name}\` is required`);
  return value;
}

async function wakeTurnstileWidgets(active, sitekey) {
  const deadline = Date.now() + 2500;
  let prompted = false;
  while (Date.now() < deadline) {
    const outcome = await active.evaluate((wanted) => {
      const hasContainer = Boolean(document.querySelector(
        '.turnstile, .cf-turnstile, [class*="turnstile"], [id*="turnstile"], [aria-label="Bot verification"]'
      ));
      let bridge = [];
      try {
        const raw = document.documentElement.getAttribute('data-decepticon-turnstile-widgets');
        if (raw) bridge = JSON.parse(raw);
      } catch (_error) { bridge = []; }
      const bridgeReady = Array.isArray(bridge) && bridge.some(
        (item) => item && item.sitekey && (!wanted || item.sitekey === wanted)
      );
      const domReady = Array.from(document.querySelectorAll('[data-sitekey]')).some(
        (element) => element.getAttribute('data-sitekey') &&
          (!wanted || element.getAttribute('data-sitekey') === wanted)
      );
      return {
        hasContainer,
        ready: domReady || bridgeReady,
        bridgeFound: Array.isArray(bridge) && bridge.length > 0,
      };
    }, sitekey);
    if (outcome.ready) return true;
    if (!outcome.hasContainer && !outcome.bridgeFound) return false;
    if (!prompted) {
      prompted = true;
      await active.evaluate(() => {
        try {
          const containers = Array.from(document.querySelectorAll(
            '.turnstile, .cf-turnstile, [class*="turnstile"], [id*="turnstile"], [aria-label="Bot verification"]'
          ));
          for (const element of containers) {
            if (typeof element.scrollIntoView === 'function') {
              element.scrollIntoView({ block: 'center', inline: 'nearest' });
            }
            const form = element.closest && element.closest('form');
            if (form && typeof form.dispatchEvent === 'function') {
              form.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
            }
          }
          if (!containers.length) {
            for (const form of Array.from(document.querySelectorAll('form'))) {
              if (typeof form.dispatchEvent === 'function') {
                form.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
              }
            }
          }
        } catch (_error) { /* page may block focus/scroll */ }
      });
    }
    await new Promise((resolve) => setTimeout(resolve, 120));
  }
  return false;
}

async function wakeRecaptchaWidgets(active, sitekey) {
  const deadline = Date.now() + 2500;
  let prompted = false;
  while (Date.now() < deadline) {
    const outcome = await active.evaluate((wanted) => {
      const hasContainer = Boolean(document.querySelector(
        '.g-recaptcha, [data-decepticon-recaptcha-id], ' +
        '[data-sitekey][id^="g-recaptcha"], [data-sitekey][id*="recaptcha"], ' +
        'script[src*="recaptcha"]'
      ));
      let bridge = [];
      try {
        const raw = document.documentElement.getAttribute('data-decepticon-recaptcha-widgets');
        if (raw) bridge = JSON.parse(raw);
      } catch (_error) { bridge = []; }
      const bridgeReady = Array.isArray(bridge) && bridge.some(
        (item) => item && item.sitekey && (!wanted || item.sitekey === wanted)
      );
      const domReady = Array.from(document.querySelectorAll('[data-sitekey]')).some((element) => {
        const key = element.getAttribute('data-sitekey');
        if (!key || (wanted && key !== wanted)) return false;
        const text = `${(element.className && String(element.className)) || ''} ${element.id || ''}`;
        return Boolean(element.hasAttribute && element.hasAttribute('data-decepticon-recaptcha-id')) ||
          /recaptcha/i.test(text) ||
          Boolean(element.closest && element.closest('.g-recaptcha'));
      });
      return {
        hasContainer,
        ready: domReady || bridgeReady,
        bridgeFound: Array.isArray(bridge) && bridge.length > 0,
      };
    }, sitekey);
    if (outcome.ready) return true;
    if (!outcome.hasContainer && !outcome.bridgeFound) return false;
    if (!prompted) {
      prompted = true;
      await active.evaluate(() => {
        try {
          const containers = Array.from(document.querySelectorAll(
            '.g-recaptcha, .h-captcha, [data-sitekey][id*="recaptcha"]'
          ));
          for (const element of containers) {
            if (typeof element.scrollIntoView === 'function') {
              element.scrollIntoView({ block: 'center', inline: 'nearest' });
            }
            const form = element.closest && element.closest('form');
            if (form && typeof form.dispatchEvent === 'function') {
              form.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
            }
          }
          if (!containers.length) {
            for (const form of Array.from(document.querySelectorAll('form'))) {
              if (typeof form.dispatchEvent === 'function') {
                form.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
              }
            }
          }
        } catch (_error) { /* page may block focus/scroll */ }
      });
    }
    await new Promise((resolve) => setTimeout(resolve, 120));
  }
  return false;
}

async function detectCaptchas(active, args) {
  const wanted = typeof args.type === 'string' && args.type ? args.type : null;
  if (wanted && !CAPTCHA_TYPES.has(wanted)) throw invalidRequest(`unsupported captcha type: ${wanted}`);
  if (!wanted || wanted === 'turnstile') await wakeTurnstileWidgets(active, '');
  if (!wanted || wanted === 'recaptcha_v2' || wanted === 'recaptcha_v3') {
    await wakeRecaptchaWidgets(active, '');
  }
  return active.evaluate((wantedType) => {
    const scripts = Array.from(document.scripts).map((script) => script.src || '');
    const frames = Array.from(document.querySelectorAll('iframe')).map((frame) => frame.src || '');
    const hasScript = (pattern) => scripts.some((src) => pattern.test(src));
    const hasFrame = (pattern) => frames.some((src) => pattern.test(src));
    const captchas = [];
    const seen = new Set();
    const add = (type, element, extra) => {
      if (wantedType && type !== wantedType) return;
      const sitekey = (extra && extra.sitekey) || (element && element.getAttribute ? element.getAttribute('data-sitekey') : '') || '';
      if (!sitekey) return;
      const elementId = element && element.id ? element.id : '';
      const key = `${type}:${sitekey}:${elementId}`;
      if (seen.has(key)) return;
      seen.add(key);
      const info = { type, sitekey, page_url: location.href, title: document.title };
      if (element && element.getAttribute) {
        const callback = element.getAttribute('data-callback');
        if (callback) info.callback = callback;
        const action = element.getAttribute('data-action');
        if (action) info.action = action;
        const cdata = element.getAttribute('data-cdata');
        if (cdata) info.cdata = cdata;
        const pagedata = element.getAttribute('data-pagedata');
        if (pagedata) info.pagedata = pagedata;
        if ((element.getAttribute('data-size') || '').toLowerCase() === 'invisible') info.is_invisible = true;
      }
      if (extra) {
        if (extra.callback && !info.callback) info.callback = extra.callback;
        if (extra.action && !info.action) info.action = extra.action;
        if (extra.cdata && !info.cdata) info.cdata = extra.cdata;
        if (extra.pagedata && !info.pagedata) info.pagedata = extra.pagedata;
        if (extra.is_invisible) info.is_invisible = true;
        if (extra.is_enterprise) info.is_enterprise = true;
      }
      captchas.push(info);
    };

    for (const el of document.querySelectorAll('.cf-turnstile[data-sitekey], [data-sitekey][class*="turnstile"], [data-sitekey][id*="turnstile"]')) {
      add('turnstile', el);
    }
    const recaptchaScripts = scripts.filter((src) => /recaptcha\/(api|enterprise)\.js/.test(src));
    for (const el of document.querySelectorAll('.g-recaptcha[data-sitekey], [data-sitekey][id^="g-recaptcha"], [data-sitekey][id*="recaptcha"]')) {
      const text = `${(el.className && String(el.className)) || ''} ${el.id || ''}`;
      const action = el.getAttribute('data-action');
      const renderedV3 = recaptchaScripts.some((src) => /[?&]render=/.test(src)) && !/g-recaptcha/i.test(text);
      add(action || renderedV3 ? 'recaptcha_v3' : 'recaptcha_v2', el, {
        is_enterprise: scripts.some((src) => /recaptcha\/enterprise\.js/.test(src)),
      });
    }
    for (const src of recaptchaScripts) {
      try {
        const url = new URL(src, location.href);
        const sitekey = url.searchParams.get('render');
        if (sitekey && sitekey !== 'explicit') {
          add('recaptcha_v3', null, {
            sitekey,
            is_enterprise: /recaptcha\/enterprise\.js/.test(src),
          });
        }
      } catch (_error) { /* ignore malformed script URL */ }
    }
    for (const el of document.querySelectorAll('.h-captcha[data-sitekey], [data-sitekey][class*="h-captcha"], [data-sitekey][id*="hcaptcha"]')) {
      add('hcaptcha', el);
    }
    for (const el of document.querySelectorAll('[data-sitekey]')) {
      const sitekey = el.getAttribute('data-sitekey');
      if (!sitekey) continue;
      const text = `${(el.className && String(el.className)) || ''} ${el.id || ''}`;
      if (/hcaptcha/i.test(text) || hasScript(/hcaptcha\.com/i) || hasFrame(/hcaptcha\.com/i)) add('hcaptcha', el);
      else if (/turnstile/i.test(text) || hasScript(/challenges\.cloudflare\.com\/turnstile/i) || hasFrame(/challenges\.cloudflare\.com/i)) add('turnstile', el);
      else if (hasScript(/recaptcha/i) || hasFrame(/recaptcha/i)) {
        const action = el.getAttribute('data-action');
        const renderedV3 = recaptchaScripts.some((src) => /[?&]render=/.test(src)) && !/g-recaptcha/i.test(text);
        add(action || renderedV3 ? 'recaptcha_v3' : 'recaptcha_v2', el);
      }
    }
    // Turnstile components that render through JS (Svelte/React/Vue) pass the
    // sitekey to turnstile.render(). The main-world bridge mirrors options onto
    // the container and publishes them here; fall back to inline page config
    // when the lazy widget has not rendered yet.
    try {
      const raw = document.documentElement.getAttribute('data-decepticon-turnstile-widgets');
      const widgets = raw ? JSON.parse(raw) : [];
      if (Array.isArray(widgets)) {
        for (const item of widgets) {
          if (!item || typeof item.sitekey !== 'string' || !item.sitekey) continue;
          if (captchas.some((entry) => entry.type === 'turnstile' && entry.sitekey === item.sitekey)) {
            continue;
          }
          add('turnstile', null, {
            sitekey: item.sitekey,
            action: typeof item.action === 'string' ? item.action : '',
            cdata: typeof item.cdata === 'string' ? item.cdata : '',
            pagedata: typeof item.pagedata === 'string' ? item.pagedata : '',
            is_invisible: item.is_invisible === true,
            is_enterprise: item.is_enterprise === true,
          });
        }
      }
    } catch (_error) { /* malformed bridge metadata */ }
    try {
      const raw = document.documentElement.getAttribute('data-decepticon-recaptcha-widgets');
      const widgets = raw ? JSON.parse(raw) : [];
      if (Array.isArray(widgets)) {
        for (const item of widgets) {
          if (!item || typeof item.sitekey !== 'string' || !item.sitekey) continue;
          const kind = item.kind === 'recaptcha_v3' ? 'recaptcha_v3' : 'recaptcha_v2';
          if (captchas.some((entry) => entry.type === kind && entry.sitekey === item.sitekey)) {
            continue;
          }
          add(kind, null, {
            sitekey: item.sitekey,
            action: typeof item.action === 'string' ? item.action : '',
            is_invisible: item.is_invisible === true,
            is_enterprise: item.is_enterprise === true,
          });
        }
      }
    } catch (_error) { /* malformed bridge metadata */ }
    const hasTurnstileContainer = Boolean(document.querySelector(
      '.turnstile, .cf-turnstile, [class*="turnstile"], [id*="turnstile"], [aria-label="Bot verification"]'
    ));
    if (hasTurnstileContainer && !captchas.some((entry) => entry.type === 'turnstile')) {
      const configPattern = /["']?turnstile_site_key["']?\s*[:=]\s*["']([^"'\s]{1,1024})["']|["']?turnstileSiteKey["']?\s*[:=]\s*["']([^"'\s]{1,1024})["']/i;
      for (const script of Array.from(document.scripts)) {
        if (script.src) continue;
        const match = configPattern.exec(script.textContent || '');
        if (match) {
          add('turnstile', null, { sitekey: match[1] || match[2] });
          break;
        }
      }
    }
    const fieldNames = Array.from(document.querySelectorAll(
      'textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"], ' +
      'textarea[name="cf-turnstile-response"], input[name="cf-turnstile-response"], ' +
      'textarea[name="h-captcha-response"], input[name="h-captcha-response"]'
    )).map((field) => field.getAttribute('name')).filter(Boolean);
    return {
      found: captchas.length > 0,
      page_url: location.href,
      response_fields: Array.from(new Set(fieldNames)),
      captchas,
      captcha: captchas[0] || null,
    };
  }, wanted);
}

async function injectCaptchaToken(active, args) {
  const type = args.type;
  if (!CAPTCHA_TYPES.has(type)) throw invalidRequest(`unsupported captcha type: ${String(type)}`);
  const token = args.token;
  if (typeof token !== 'string' || !token || token.length > 32768) {
    throw invalidRequest('captcha token must be a non-empty bounded string');
  }
  const sitekey = typeof args.sitekey === 'string' ? args.sitekey : '';
  if (type === 'turnstile') await wakeTurnstileWidgets(active, sitekey);
  if (type === 'recaptcha_v2' || type === 'recaptcha_v3') {
    await wakeRecaptchaWidgets(active, sitekey);
  }
  return active.evaluate(({ captchaType, captchaToken, wantedSitekey }) => {
    const fieldNames = {
      turnstile: ['cf-turnstile-response', 'g-recaptcha-response'],
      recaptcha_v2: ['g-recaptcha-response'],
      recaptcha_v3: ['g-recaptcha-response'],
      hcaptcha: ['h-captcha-response', 'g-recaptcha-response'],
    }[captchaType] || [];
    const widgetSelectors = {
      turnstile: '.cf-turnstile[data-sitekey], [data-sitekey][class*="turnstile"], [data-sitekey][id*="turnstile"]',
      recaptcha_v2: '.g-recaptcha[data-sitekey], [data-sitekey][id^="g-recaptcha"], [data-sitekey][id*="recaptcha"]',
      recaptcha_v3: '.g-recaptcha[data-sitekey], [data-sitekey][id^="g-recaptcha"], [data-sitekey][id*="recaptcha"]',
      hcaptcha: '.h-captcha[data-sitekey], [data-sitekey][class*="h-captcha"], [data-sitekey][id*="hcaptcha"]',
    }[captchaType] || '[data-sitekey]';
    let widget = null;
    for (const el of document.querySelectorAll(widgetSelectors)) {
      if (!wantedSitekey || el.getAttribute('data-sitekey') === wantedSitekey) {
        widget = el;
        break;
      }
    }
    if (!widget && wantedSitekey) {
      for (const el of document.querySelectorAll('[data-sitekey]')) {
        if (el.getAttribute('data-sitekey') === wantedSitekey) {
          widget = el;
          break;
        }
      }
    }
    const setFieldValue = (field) => {
      const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value');
      if (descriptor && descriptor.set) descriptor.set.call(field, captchaToken);
      else field.value = captchaToken;
      field.setAttribute('value', captchaToken);
      field.dispatchEvent(new Event('input', { bubbles: true }));
      field.dispatchEvent(new Event('change', { bubbles: true }));
    };
    const injectedFields = [];
    const parent = widget && widget.parentElement ? widget.parentElement : document.body;
    for (const name of fieldNames) {
      let field = document.querySelector(`textarea[name="${name}"], input[name="${name}"]`);
      if (!field) {
        field = document.createElement('textarea');
        field.name = name;
        field.id = name;
        field.style.display = 'none';
        parent.appendChild(field);
      }
      setFieldValue(field);
      injectedFields.push(name);
    }
    // Patchright runs page.evaluate in an isolated world and the page CSP can
    // block inline script elements. Ask the main-world bridge installed at
    // document start to invoke widget callbacks via a synchronous DOM event.
    let callbacksCalled = [];
    const callbackErrors = [];
    const callbackNames = [];
    const addCallback = (name) => {
      if (typeof name === 'string' && name && !callbackNames.includes(name)) callbackNames.push(name);
    };
    if (widget) addCallback(widget.getAttribute('data-callback'));
    if (captchaType === 'turnstile') {
      addCallback('tsCallback');
      addCallback('onTurnstileSuccess');
    }
    if (callbackNames.length || captchaType === 'turnstile' ||
        captchaType === 'recaptcha_v2' || captchaType === 'recaptcha_v3') {
      const probeKey = `data-captcha-callbacks-${Math.random().toString(36).slice(2)}`;
      const requestKey = 'data-decepticon-captcha-request';
      const payload = JSON.stringify({
        names: callbackNames,
        token: captchaToken,
        sitekey: wantedSitekey,
        type: captchaType,
        resultKey: probeKey,
      });
      let raw = null;
      try {
        document.documentElement.setAttribute(requestKey, payload);
        document.dispatchEvent(new Event('decepticon-captcha-bridge'));
        raw = document.documentElement.getAttribute(probeKey);
        document.documentElement.removeAttribute(probeKey);
        document.documentElement.removeAttribute(requestKey);
      } catch (_error) {
        raw = null;
      }
      if (raw === null) {
        callbackErrors.push('captcha main-world bridge is unavailable or blocked');
      } else {
        try {
          const outcome = JSON.parse(raw);
          callbacksCalled = Array.isArray(outcome.callbacks_called) ? outcome.callbacks_called : [];
          callbackErrors.push(...(Array.isArray(outcome.callback_errors) ? outcome.callback_errors : []));
        } catch (_error) {
          callbackErrors.push('callback invocation returned malformed data');
        }
      }
    }
    return {
      injected: true,
      type: captchaType,
      page_url: location.href,
      fields: injectedFields,
      callbacks_called: callbacksCalled,
      callback_errors: callbackErrors,
    };
  }, { captchaType: type, captchaToken: token, wantedSitekey: sitekey });
}

function formatResult(result) {
  if (typeof result === 'string') return result;
  if (result === undefined) return 'undefined';
  if (result === null) return 'null';
  try {
    return JSON.stringify(result, null, 2);
  } catch (_error) {
    return String(result);
  }
}

async function dispatch(action, args) {
  const page = async () => ensurePage();
  const timeout = actionTimeout(args);

  switch (action) {
    case 'capabilities':
      return { ok: true, text: JSON.stringify([...ACTIONS].sort()), artifacts: [] };
    case 'navigate': {
      const url = requireText(args, 'url');
      const active = await page();
      const response = await active.goto(url, {
        waitUntil: mapWaitUntil(args.wait_until),
        timeout: actionTimeout(args, DEFAULT_NAVIGATION_TIMEOUT_MS),
      });
      return { ok: true, text: await describePage(active, response), artifacts: [] };
    }
    case 'back': {
      const active = await page();
      const response = await active.goBack({ waitUntil: 'domcontentloaded', timeout: actionTimeout(args, DEFAULT_NAVIGATION_TIMEOUT_MS) });
      return { ok: true, text: await describePage(active, response), artifacts: [] };
    }
    case 'forward': {
      const active = await page();
      const response = await active.goForward({ waitUntil: 'domcontentloaded', timeout: actionTimeout(args, DEFAULT_NAVIGATION_TIMEOUT_MS) });
      return { ok: true, text: await describePage(active, response), artifacts: [] };
    }
    case 'reload': {
      const active = await page();
      const response = await active.reload({ waitUntil: 'domcontentloaded', timeout: actionTimeout(args, DEFAULT_NAVIGATION_TIMEOUT_MS) });
      return { ok: true, text: await describePage(active, response), artifacts: [] };
    }
    case 'snapshot': {
      const maxChars = typeof args.max_chars === 'number' ? args.max_chars : 16000;
      return { ok: true, text: await buildSnapshot(maxChars), artifacts: [] };
    }
    case 'markdown': {
      const text = await pageMarkdown(await page());
      const maxChars = typeof args.max_chars === 'number' ? args.max_chars : 40000;
      return { ok: true, text: maxChars > 0 ? text.slice(0, maxChars) : text, artifacts: [] };
    }
    case 'links': {
      const limit = Math.max(1, Math.min(1000, numberOr(args.limit, 200)));
      const internalOnly = args.internal_only === true;
      const active = await page();
      const links = await active.evaluate(({ limitValue, internal }) => {
        const host = location.hostname;
        const seen = new Set();
        const output = [];
        for (const anchor of document.querySelectorAll('a[href]')) {
          const href = anchor.href;
          if (!href || seen.has(href)) continue;
          if (internal) {
            try {
              if (new URL(href).hostname !== host) continue;
            } catch (_error) {
              continue;
            }
          }
          seen.add(href);
          const text = (anchor.innerText || anchor.getAttribute('aria-label') || '')
            .trim().replace(/\s+/g, ' ').slice(0, 200);
          output.push({ text, href });
          if (output.length >= limitValue) break;
        }
        return output;
      }, { limitValue: limit, internal: internalOnly });
      const lines = links.map((link, index) => `${index + 1}. ${link.text || '(no text)'} -> ${link.href}`);
      return { ok: true, text: `Found ${links.length} link(s):\n${lines.join('\n')}`.trim(), artifacts: [] };
    }
    case 'forms': {
      const active = await page();
      const forms = await active.evaluate(() => Array.from(document.forms).map((form, index) => ({
        index: index + 1,
        id: form.id || null,
        name: form.getAttribute('name') || null,
        action: form.getAttribute('action') || '',
        method: (form.getAttribute('method') || 'get').toLowerCase(),
        inputs: Array.from(form.elements).filter((element) => {
          const tag = element.tagName.toLowerCase();
          return tag === 'input' || tag === 'select' || tag === 'textarea' || tag === 'button';
        }).map((element) => ({
          tag: element.tagName.toLowerCase(),
          type: element.getAttribute('type') || element.tagName.toLowerCase(),
          id: element.id || null,
          name: element.getAttribute('name') || null,
          placeholder: element.getAttribute('placeholder') || null,
          required: Boolean(element.required),
          disabled: Boolean(element.disabled),
        })),
      })));
      return { ok: true, text: formatResult(forms), artifacts: [] };
    }
    case 'search_text': {
      const query = requireText(args, 'query');
      const caseSensitive = args.case_sensitive === true;
      const limit = Math.max(1, Math.min(100, numberOr(args.limit, 20)));
      const contextChars = Math.max(0, Math.min(1000, numberOr(args.context_chars, 80)));
      const active = await page();
      const pageText = await active.evaluate(() => (document.body ? document.body.innerText : ''));
      const haystack = caseSensitive ? pageText : pageText.toLowerCase();
      const needle = caseSensitive ? query : query.toLowerCase();
      const matches = [];
      let start = 0;
      while (matches.length < limit && needle) {
        const found = haystack.indexOf(needle, start);
        if (found < 0) break;
        const before = pageText.slice(Math.max(0, found - contextChars), found);
        const after = pageText.slice(found + needle.length, found + needle.length + contextChars);
        matches.push({ index: found, context: `${before}${pageText.slice(found, found + needle.length)}${after}`.replace(/\s+/g, ' ').trim() });
        start = found + Math.max(1, needle.length);
      }
      if (!matches.length) return { ok: true, text: `No matches for ${JSON.stringify(query)}`, artifacts: [] };
      const lines = matches.map((match, index) => `match ${index + 1} @${match.index}: ${match.context}`);
      return { ok: true, text: lines.join('\n'), artifacts: [] };
    }
    case 'click': {
      const active = await page();
      const { locator, label } = await requireLocator(active, args);
      await locator.click({ timeout });
      return { ok: true, text: `clicked ${label}`, artifacts: [] };
    }
    case 'fill': {
      const active = await page();
      const { locator, label } = await requireLocator(active, args);
      const value = args.value === undefined ? '' : String(args.value);
      await locator.fill(value, { timeout });
      return { ok: true, text: `filled ${label}`, artifacts: [] };
    }
    case 'type_text': {
      const active = await page();
      const { locator, label } = await requireLocator(active, args);
      const text = args.text === undefined ? '' : String(args.text);
      if (typeof locator.pressSequentially === 'function') {
        await locator.pressSequentially(text, { timeout });
      } else {
        await locator.type(text, { timeout });
      }
      return { ok: true, text: `typed ${text.length} character(s) into ${label}`, artifacts: [] };
    }
    case 'press': {
      const active = await page();
      const key = requireText(args, 'key');
      if (typeof args.selector === 'string' && args.selector) {
        const { locator } = await requireLocator(active, { selector: args.selector });
        await locator.press(key, { timeout });
        return { ok: true, text: `pressed ${key} on selector ${args.selector}`, artifacts: [] };
      }
      await active.keyboard.press(key);
      return { ok: true, text: `pressed ${key}`, artifacts: [] };
    }
    case 'select': {
      const active = await page();
      const selector = requireSelector(args);
      const value = requireText(args, 'value');
      const { locator } = await requireLocator(active, { selector });
      try {
        await locator.selectOption(value, { timeout });
      } catch (_error) {
        await locator.selectOption({ label: value }, { timeout });
      }
      return { ok: true, text: `selected ${JSON.stringify(value)} in ${selector}`, artifacts: [] };
    }
    case 'fill_form': {
      if (!Array.isArray(args.fields)) throw invalidRequest('`fields` must be an array');
      const active = await page();
      let filled = 0;
      for (const field of args.fields) {
        if (!field || typeof field !== 'object') throw invalidRequest('each form field must be an object');
        const { locator } = await requireLocator(active, field);
        const value = field.value === undefined ? '' : String(field.value);
        const kind = field.type || 'text';
        if (kind === 'check') {
          if (!(await locator.isChecked())) await locator.check({ timeout });
        } else if (kind === 'uncheck') {
          if (await locator.isChecked()) await locator.uncheck({ timeout });
        } else if (kind === 'select') {
          try {
            await locator.selectOption(value, { timeout });
          } catch (_error) {
            await locator.selectOption({ label: value }, { timeout });
          }
        } else {
          await locator.fill(value, { timeout });
        }
        filled += 1;
      }
      let submitted = false;
      if (args.submit_ref || args.submit_selector) {
        const submitTarget = {};
        if (args.submit_ref) submitTarget.ref = args.submit_ref;
        if (args.submit_selector) submitTarget.selector = args.submit_selector;
        const { locator } = await requireLocator(active, submitTarget);
        await locator.click({ timeout });
        submitted = true;
      }
      return { ok: true, text: `filled ${filled} field(s)${submitted ? ' and submitted' : ''}`, artifacts: [] };
    }
    case 'scroll': {
      const active = await page();
      if (args.ref || args.selector) {
        const { locator } = await requireLocator(active, args);
        await locator.scrollIntoViewIfNeeded({ timeout });
      } else {
        const direction = String(args.direction || 'down');
        const amount = numberOr(args.amount, 600);
        await active.evaluate(({ dir, step }) => {
          if (dir === 'top') window.scrollTo(0, 0);
          else if (dir === 'bottom') window.scrollTo(0, Math.max(document.body ? document.body.scrollHeight : 0, document.documentElement ? document.documentElement.scrollHeight : 0));
          else if (dir === 'up') window.scrollBy(0, -step);
          else if (dir === 'left') window.scrollBy(-step, 0);
          else if (dir === 'right') window.scrollBy(step, 0);
          else window.scrollBy(0, step);
        }, { dir: direction, step: amount });
      }
      const position = await active.evaluate(() => ({ x: window.scrollX, y: window.scrollY }));
      return { ok: true, text: `scroll position x=${position.x} y=${position.y}`, artifacts: [] };
    }
    case 'wait': {
      const active = await page();
      const waitMs = actionTimeout(args, 30000);
      if (typeof args.selector === 'string' && args.selector) {
        await active.waitForSelector(args.selector, { timeout: waitMs });
        return { ok: true, text: `selector appeared: ${args.selector}`, artifacts: [] };
      }
      if (typeof args.text === 'string' && args.text) {
        await active.waitForFunction((needle) => {
          const body = document.body ? document.body.innerText : '';
          return body.includes(needle);
        }, args.text, { timeout: waitMs });
        return { ok: true, text: `text appeared: ${args.text}`, artifacts: [] };
      }
      if (typeof args.function === 'string' && args.function) {
        const deadline = Date.now() + waitMs;
        let lastError = null;
        for (;;) {
          let value = false;
          try {
            value = await active.evaluate(args.function);
            lastError = null;
          } catch (error) {
            lastError = error && error.message ? error.message : String(error);
          }
          if (value) return { ok: true, text: 'wait function became truthy', artifacts: [] };
          if (Date.now() >= deadline) {
            const suffix = lastError ? ` (last error: ${lastError})` : '';
            throw timeoutError(`wait function timed out after ${waitMs}ms${suffix}`);
          }
          await new Promise((resolve) => setTimeout(resolve, Math.min(200, Math.max(1, deadline - Date.now()))));
        }
      }
      throw invalidRequest('wait needs one of `selector`, `text` or `function`');
    }
    case 'evaluate': {
      const expression = requireText(args, 'expression');
      if (!expression.trim()) throw invalidRequest('`expression` is required');
      const active = await page();
      const timeoutMs = actionTimeout(args, 30000);
      const result = await withTimeout(active.evaluate(expression), timeoutMs, 'evaluate');
      return { ok: true, text: formatResult(result), artifacts: [] };
    }
    case 'network_list': {
      return { ok: true, text: formatResult(networkEntries.slice(-200)), artifacts: [] };
    }
    case 'console_list': {
      return { ok: true, text: formatResult(consoleEntries.slice(-200)), artifacts: [] };
    }
    case 'cookies_get': {
      let cookies = await context.cookies();
      if (typeof args.domain === 'string' && args.domain) {
        const wanted = args.domain.replace(/^\./, '').toLowerCase();
        cookies = cookies.filter((cookie) => {
          const domain = String(cookie.domain || '').replace(/^\./, '').toLowerCase();
          return domain === wanted || domain.endsWith(`.${wanted}`);
        });
      }
      return { ok: true, text: formatResult(cookies), artifacts: [] };
    }
    case 'cookie_set': {
      const name = requireText(args, 'name');
      const value = requireText(args, 'value');
      const domain = requireText(args, 'domain');
      const path = typeof args.path === 'string' && args.path ? args.path : '/';
      await context.addCookies([{
        name,
        value,
        domain,
        path,
        secure: Boolean(args.secure),
        httpOnly: Boolean(args.http_only),
      }]);
      return { ok: true, text: `cookie set: ${name}`, artifacts: [] };
    }
    case 'cookies_clear': {
      await context.clearCookies();
      return { ok: true, text: 'cookies cleared', artifacts: [] };
    }
    case 'tab_new': {
      const newPage = await context.newPage();
      const id = registerPage(newPage) || pageIds.get(newPage);
      activeTabId = id;
      let text = `opened tab ${id}`;
      if (typeof args.url === 'string' && args.url) {
        const response = await newPage.goto(args.url, {
          waitUntil: 'domcontentloaded',
          timeout: actionTimeout(args, DEFAULT_NAVIGATION_TIMEOUT_MS),
        });
        text = `opened tab ${id}\n${await describePage(newPage, response)}`;
      }
      return { ok: true, text, artifacts: [] };
    }
    case 'tab_list': {
      const rows = [];
      for (const [id, tabPage] of tabs.entries()) {
        if (tabPage.isClosed()) continue;
        rows.push({
          id,
          active: id === activeTabId,
          url: tabPage.url(),
          title: await pageTitle(tabPage),
        });
      }
      return { ok: true, text: formatResult(rows), artifacts: [] };
    }
    case 'tab_switch': {
      const id = requireText(args, 'tab_id');
      const tabPage = tabs.get(id);
      if (!tabPage || tabPage.isClosed()) throw actionFailed(`unknown tab: ${id}`);
      activeTabId = id;
      await tabPage.bringToFront();
      return { ok: true, text: `switched to tab ${id}: ${tabPage.url()}`, artifacts: [] };
    }
    case 'tab_close': {
      const id = typeof args.tab_id === 'string' && args.tab_id ? args.tab_id : activeTabId;
      if (!id) return { ok: true, text: 'no tab to close', artifacts: [] };
      const tabPage = tabs.get(id);
      if (!tabPage || tabPage.isClosed()) throw actionFailed(`unknown tab: ${id}`);
      const openTabs = Array.from(tabs.values()).filter((openPage) => !openPage.isClosed());
      let replacementId = null;
      if (openTabs.length <= 1) {
        // Keep a fresh about:blank window so headful Chrome stays alive after
        // its last agent-visible tab closes.
        const fresh = await context.newPage();
        replacementId = registerPage(fresh) || pageIds.get(fresh);
      }
      await tabPage.close();
      tabs.delete(id);
      pageIds.delete(tabPage);
      if (replacementId) activeTabId = replacementId;
      else if (activeTabId === id) activeTabId = firstOpenTabId();
      return { ok: true, text: `closed tab ${id}`, artifacts: [] };
    }
    case 'screenshot': {
      const active = await page();
      let buffer;
      if (args.width && args.height) {
        try {
          buffer = await active.screenshot({
            type: 'png',
            clip: { x: 0, y: 0, width: Math.floor(numberOr(args.width, 0)), height: Math.floor(numberOr(args.height, 0)) },
            timeout,
          });
        } catch (_clipError) {
          buffer = await active.screenshot({ type: 'png', timeout });
        }
      } else {
        buffer = await active.screenshot({ type: 'png', timeout });
      }
      return {
        ok: true,
        text: 'screenshot captured',
        artifacts: [{ kind: 'screenshot', mimeType: 'image/png', data: buffer.toString('base64'), bytes: buffer.length }],
      };
    }
    case 'pdf': {
      const active = await page();
      const buffer = await active.pdf({
        landscape: Boolean(args.landscape),
        printBackground: Boolean(args.print_background),
        format: 'A4',
        timeout,
      });
      return {
        ok: true,
        text: 'pdf exported',
        artifacts: [{ kind: 'pdf', mimeType: 'application/pdf', data: buffer.toString('base64'), bytes: buffer.length }],
      };
    }
    case 'close': {
      // Headful Chrome exits when its last window closes, so open the
      // replacement about:blank tab before closing the existing pages.
      const existing = context.pages().filter((openPage) => !openPage.isClosed());
      const fresh = await context.newPage();
      const freshId = registerPage(fresh) || pageIds.get(fresh);
      activeTabId = freshId;
      for (const openPage of existing) {
        if (openPage === fresh) continue;
        try { await openPage.close(); } catch (_error) { /* already gone */ }
      }
      for (const [id, tabPage] of Array.from(tabs.entries())) {
        if (tabPage !== fresh && tabPage.isClosed()) {
          tabs.delete(id);
          pageIds.delete(tabPage);
        }
      }
      activeTabId = freshId;
      networkEntries.length = 0;
      consoleEntries.length = 0;
      return { ok: true, text: 'closed', artifacts: [] };
    }
    case 'captcha_detect': {
      const active = await page();
      return { ok: true, text: JSON.stringify(await detectCaptchas(active, args)), artifacts: [] };
    }
    case 'captcha_inject': {
      const active = await page();
      return { ok: true, text: JSON.stringify(await injectCaptchaToken(active, args)), artifacts: [] };
    }
    case '_storage_state': {
      return { ok: true, text: JSON.stringify(await context.storageState()), artifacts: [] };
    }
    case '_set_storage_state': {
      const state = args.state;
      if (!state || typeof state !== 'object') throw invalidRequest('`state` must be an object');
      const cookies = Array.isArray(state.cookies) ? state.cookies : [];
      const origins = Array.isArray(state.origins) ? state.origins : [];
      if (typeof context.setStorageState === 'function') {
        await context.setStorageState({ cookies, origins });
        return { ok: true, text: 'storage state restored', artifacts: [] };
      }
      // Legacy Playwright fallback: cookies apply immediately; localStorage is
      // injected on the next document for its exact origin.
      if (cookies.length) await context.addCookies(cookies);
      for (const origin of origins) {
        const storageOrigin = origin && origin.origin;
        if (!storageOrigin || !Array.isArray(origin.localStorage)) continue;
        const items = origin.localStorage
          .filter((item) => item && typeof item.name === 'string')
          .map((item) => ({
            name: item.name,
            value: item.value === undefined ? '' : String(item.value),
          }));
        if (!items.length || typeof context.addInitScript !== 'function') continue;
        await context.addInitScript(({ originToMatch, entries }) => {
          if (location.origin !== originToMatch) return;
          try {
            for (const entry of entries) window.localStorage.setItem(entry.name, entry.value);
          } catch (_error) { /* storage unavailable for this document */ }
        }, { originToMatch: storageOrigin, entries: items });
      }
      return { ok: true, text: 'storage state restored', artifacts: [] };
    }
    default:
      throw new BrowserActionError('unsupported_action', `chrome provider does not implement ${action}`);
  }
}

function classifyError(error) {
  if (error instanceof BrowserActionError && error.code) {
    return { error_code: error.code, error: error.message };
  }
  const message = String(error && error.message ? error.message : error);
  if (error && (error.name === 'TimeoutError' || /Timeout .* exceeded|timed out/i.test(message))) {
    return { error_code: 'timeout', error: message };
  }
  return { error_code: 'action_failed', error: message };
}

async function handleAction(action, args) {
  try {
    if (typeof action !== 'string' || !action) throw invalidRequest('action is required');
    const result = await dispatch(action, args);
    return {
      ok: true,
      text: result.text || '',
      artifacts: result.artifacts || [],
    };
  } catch (error) {
    const classified = classifyError(error);
    return { ok: false, error_code: classified.error_code, error: classified.error };
  }
}

function sendJson(response, statusCode, payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  response.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  });
  response.end(body);
}

function authorized(request, token) {
  const header = request.headers.authorization || '';
  const expected = `Bearer ${token}`;
  const left = Buffer.from(header);
  const right = Buffer.from(expected);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    request.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(invalidRequest('request body too large'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => resolve(Buffer.concat(chunks)));
    request.on('error', reject);
  });
}

function healthPayload() {
  const healthy = Boolean(context) && !contextClosed;
  return {
    ok: healthy,
    automation,
    pid: process.pid,
    headless,
    error: healthy ? '' : 'browser context is not running',
  };
}

function startServer(token) {
  server = http.createServer(async (request, response) => {
    try {
      if (!authorized(request, token)) {
        sendJson(response, 401, { ok: false, error_code: 'unauthorized', error: 'unauthorized' });
        return;
      }
      const path = (request.url || '').split('?')[0];
      if (request.method === 'GET' && path === '/health') {
        const payload = healthPayload();
        sendJson(response, payload.ok ? 200 : 503, payload);
        return;
      }
      if (request.method === 'POST' && path === '/action') {
        let payload;
        try {
          const raw = await readBody(request);
          payload = JSON.parse(raw.toString('utf8') || '{}');
        } catch (error) {
          sendJson(response, 400, { ok: false, error_code: 'invalid_request', error: String(error && error.message ? error.message : error) });
          return;
        }
        if (!payload || typeof payload !== 'object' || typeof payload.action !== 'string') {
          sendJson(response, 400, { ok: false, error_code: 'invalid_request', error: 'request must be an object with an action' });
          return;
        }
        const args = payload.args && typeof payload.args === 'object' && !Array.isArray(payload.args) ? payload.args : {};
        const result = await handleAction(payload.action, args);
        sendJson(response, 200, result);
        return;
      }
      sendJson(response, 404, { ok: false, error_code: 'not_found', error: 'not found' });
    } catch (error) {
      if (!response.headersSent) {
        sendJson(response, 500, { ok: false, error_code: 'action_failed', error: String(error && error.message ? error.message : error) });
      } else {
        try { response.end(); } catch (_ignored) { /* connection gone */ }
      }
    }
  });
  const port = Number(process.env.DECEPTICON_CHROME_PORT || '0');
  if (!Number.isInteger(port) || port <= 0) throw new Error('DECEPTICON_CHROME_PORT is required');
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
}

async function stop() {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    if (server) {
      const closed = new Promise((resolve) => server.close(() => resolve()));
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      await closed;
    }
  } catch (_error) { /* ignore */ }
  try {
    if (context) await context.close();
  } catch (_error) { /* ignore */ }
}

async function main() {
  const token = process.env.DECEPTICON_CHROME_TOKEN || '';
  if (!token) throw new Error('DECEPTICON_CHROME_TOKEN is required');
  // The control token is only for the loopback daemon; never pass it into the
  // Chrome process environment via chromiumOptions().
  delete process.env.DECEPTICON_CHROME_TOKEN;
  await launchBrowser();
  await startServer(token);
  console.error(
    `chrome provider ready pid=${process.pid} port=${process.env.DECEPTICON_CHROME_PORT} ` +
    `automation=${automation} headless=${headless}`
  );
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    stop().finally(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  });
}

main().catch(async (error) => {
  console.error(error && error.stack ? error.stack : String(error));
  try {
    if (context) await context.close();
  } catch (_closeError) { /* ignore */ }
  process.exit(1);
});
