import fs from 'node:fs';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

export function makeCtx(tag) {
const EVENTS = [];
const FETCHES = [];
const origin = 'https://www.southwest.com';
const loc = { href: origin + '/', origin, protocol: 'https:', host: 'www.southwest.com', hostname: 'www.southwest.com', port: '', pathname: '/', search: '', hash: '', toString() { return this.href; } };

class MockEvent { initCustomEvent(n, b, c, d) { this.type = n; this.detail = d; EVENTS.push({ n, d }); } }
const LISTENERS = new Map();
function addL(t, fn) { if (!fn) return; const a = LISTENERS.get(t) || []; a.push(fn); LISTENERS.set(t, a); }
function removeL(t, fn) { const a = LISTENERS.get(t); if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } }
function fire(ev) { const a = LISTENERS.get(ev.type) || []; for (const fn of a.slice()) { try { fn.call(sandbox, ev); } catch (e) { console.log('LISTENER ERR', ev.type, String(e && e.stack || e).split('\n').slice(0, 6).join(' | ')); } } return true; }
const noop = () => {};
const __mkEl = (tag) => {
  const t = { style: {}, setAttribute: noop, getAttribute: () => null, appendChild: noop, append: noop, addEventListener: noop, removeEventListener: noop, getContext: () => null, src: '', innerHTML: '', textContent: '', width: 0, height: 0 };
  if (tag === 'a') {
    let cur = '';
    Object.defineProperty(t, 'href', { configurable: true, enumerable: true,
      get() { return cur; },
      set(v) { cur = String(v); } });
    const parse = () => { try { return new URL(cur, 'https://www.southwest.com/'); } catch(e) { return null; } };
    for (const k of ['protocol','host','hostname','port','pathname','search','hash','origin']) {
      Object.defineProperty(t, k, { configurable: true, enumerable: true, get() { const u = parse(); return u ? (u[k] === undefined ? '' : u[k]) : ''; } });
    }
  }
  return t;
};
const el = () => __mkEl('div');
const document = {
  currentScript: { src: origin + '/assets/app/scripts/swa-common.js', nonce: 'z8og6tjUBBG78u9LRVMMH9GE' },
  cookie: '', location: loc, referrer: '', readyState: 'complete', hidden: false, visibilityState: 'visible',
  documentElement: { lang: 'en', getAttribute: () => null, hasAttribute: () => false, setAttribute: noop, style: {} },
  body: { appendChild: noop, append: noop, removeChild: noop, style: {} },
  head: { appendChild: noop, append: noop },
  createEvent: () => new MockEvent(), createElement: (t) => __mkEl(String(t)), createElementNS: (ns, t) => __mkEl(String(t)),
  createTextNode: t => ({ textContent: t }), createDocumentFragment: () => ({ appendChild: noop }),
  getElementsByTagName: () => [], getElementsByClassName: () => [], getElementById: () => null,
  querySelector: () => null, querySelectorAll: () => [], addEventListener: addL, removeEventListener: removeL, hasFocus: () => true,
};
const nav = {
  userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
  appName: 'Netscape', appVersion: '5.0 (Windows NT 10.0; Win64; x64)', platform: 'Win32', language: 'zh-CN', languages: ['zh-CN', 'zh', 'en'],
  hardwareConcurrency: 8, deviceMemory: 8, webdriver: false, maxTouchPoints: 0, vendor: 'Google Inc.', plugins: [], mimeTypes: [],
  cookieEnabled: true, onLine: true, pdfViewerEnabled: false, productSub: '20030107',
  userAgentData: { brands: [{ brand: 'Chromium', version: '146' }, { brand: 'Not-A.Brand', version: '24' }, { brand: 'Google Chrome', version: '146' }], mobile: false, platform: 'Windows', getHighEntropyValues: async () => ({ architecture: 'x86', bitness: '64', platformVersion: '15.0.0' }) },
  sendBeacon: () => true, permissions: { query: async () => ({ state: 'prompt' }) }
};
const XHRCALLS = [];
class XHR {
  constructor() { this.readyState = 0; this.status = 0; this._headers = {}; this._url = ''; }
  open(m, u) { this._m = m; this._url = u; this.readyState = 1; }
  setRequestHeader(k, v) { this._headers[k] = v; XHRCALLS.push({ k, v: String(v).slice(0, 80), url: this._url }); }
  send(b) { this.readyState = 4; this.status = 404; XHRCALLS.push({ send: true, url: this._url, headers: Object.keys(this._headers).slice(0, 20) }); }
  abort() {} addEventListener() {} removeEventListener() {} getResponseHeader() { return null; } getAllResponseHeaders() { return ''; }
}
XHR.prototype.DONE = 4;
class MWorker { postMessage() {} terminate() {} addEventListener() {} }
class MockBlob { constructor(p) { this.parts = p; } }

const fetchStub = async (input, init) => {
  const rec = { input: typeof input === 'string' ? input : String(input && input.url), init: init ? { method: init.method, headers: init.headers, body: typeof init.body === 'string' ? init.body.slice(0, 80) : init.body, mode: init.mode, credentials: init.credentials } : null };
  FETCHES.push(rec);
  return { ok: true, status: 200, text: async () => '', json: async () => ({}), headers: { get: () => null } };
};

const mockConsole = { log(){}, info(){}, warn(){}, error(){}, debug(){} };
const base = {
  console: mockConsole, document, location: loc, navigator: nav,
  screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
  innerWidth: 1920, innerHeight: 1080, outerWidth: 1920, outerHeight: 1080, devicePixelRatio: 1,
  XMLHttpRequest: XHR, Worker: MWorker, SharedWorker: MWorker,
  WebAssembly, TextEncoder, TextDecoder, URL, Blob: MockBlob, crypto: webcrypto,
  performance: { now: () => 12345.6, timeOrigin: 1699999987655, getEntriesByType: () => [] },
  setTimeout, clearTimeout, setInterval, clearInterval,
  addEventListener: addL, removeEventListener: removeL, dispatchEvent: fire,
  requestAnimationFrame: () => 1, cancelAnimationFrame: noop, queueMicrotask,
  matchMedia: () => ({ matches: false, addListener: noop, removeListener: noop, addEventListener: noop, removeEventListener: noop }),
  getComputedStyle: () => ({ getPropertyValue: () => '' }),
  atob: s => Buffer.from(s, 'base64').toString('binary'), btoa: s => Buffer.from(s, 'binary').toString('base64'),
  history: { length: 1, pushState: noop, replaceState: noop },
  localStorage: { getItem: () => null, setItem: noop }, sessionStorage: { getItem: () => null, setItem: noop },
  Event: class { constructor(t, i) { this.type = t; Object.assign(this, i || {}); } },
  CustomEvent: class { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
  MutationObserver: class { observe() {} disconnect() {} },
  Image: class { constructor() { this.width = 300; this.height = 150; } addEventListener() {} },
  CSS: { supports: () => false },
  fetch: fetchStub,
  Headers: class Headers {
    constructor(init) {
      this._h = new Map();
      if (init) {
        if (init instanceof Headers) { for (const [k, v] of init._h) this._h.set(k, v); }
        else if (Array.isArray(init)) { for (const [k, v] of init) this._h.set(String(k).toLowerCase(), String(v)); }
        else { for (const k of Object.keys(init)) this._h.set(String(k).toLowerCase(), String(init[k])); }
      }
    }
    append(k, v) { k = String(k).toLowerCase(); v = String(v); const cur = this._h.get(k); this._h.set(k, cur === undefined ? v : cur + ', ' + v); }
    delete(k) { return this._h.delete(String(k).toLowerCase()); }
    get(k) { const v = this._h.get(String(k).toLowerCase()); return v === undefined ? null : v; }
    has(k) { return this._h.has(String(k).toLowerCase()); }
    set(k, v) { this._h.set(String(k).toLowerCase(), String(v)); }
    entries() { return this._h.entries(); }
    keys() { return this._h.keys(); }
    values() { return this._h.values(); }
    forEach(cb, thisArg) { for (const [k, v] of this._h) cb.call(thisArg, v, k, this); }
    get [Symbol.iterator]() { return this._h.entries.bind(this._h); }
  },
  Request: class Request {
    constructor(u, i) {
      this.url = typeof u === 'string' ? u : (u && u.url) || String(u);
      i = i || {};
      const m = (i.method || 'GET');
      this.method = ['POST','PUT','DELETE','PATCH','OPTIONS','HEAD','GET'].includes(String(m).toUpperCase()) ? String(m).toUpperCase() : String(m);
      this.headers = new sandbox.Headers(i.headers);
      this.body = i.body;
      this.mode = i.mode || undefined;
      this.credentials = i.credentials || undefined;
      this.cache = i.cache || 'default';
      this.redirect = i.redirect || 'follow';
      this.referrer = i.referrer || 'about:client';
      this.integrity = i.integrity || '';
      this.keepalive = !!i.keepalive;
      this.signal = i.signal || undefined;
    }
    clone() { return new sandbox.Request(this.url, { method: this.method, headers: this.headers }); }
  },
};
const sandbox = {}; Object.assign(sandbox, base);
const domClasses = ['Node','Element','HTMLElement','HTMLIFrameElement','HTMLAnchorElement','HTMLAreaElement','HTMLInputElement','HTMLFormElement','HTMLScriptElement','HTMLCanvasElement','HTMLImageElement','HTMLMediaElement','HTMLVideoElement','HTMLAudioElement','HTMLDivElement','HTMLBodyElement','HTMLDocument','HTMLHtmlElement','HTMLLinkElement','HTMLMetaElement','HTMLSelectElement','HTMLTextAreaElement','HTMLButtonElement','HTMLStyleElement','HTMLTableElement','SVGElement','SVGUseElement','SVGTextPathElement','SVGComponentTransferFunctionElement','SVGGradientElement','SVGPathSeg','SVGFECompositeElement','SVGFEBlendElement','SVGFETurbulenceElement','SVGFEMorphologyElement','SVGFEDisplacementMapElement','SVGFEGaussianBlurElement','SVGPreserveAspectRatio','SVGTransform','SVGLength','SVGLengthList','SVGViewElement','SVGNumber','SVGAnimatedString','SVGSVGElement','CanvasRenderingContext2D','WebGLRenderingContext','WebGL2RenderingContext','WebGLDebugRendererInfo','WebGLDebugShaders','WebGLBuffer','WebGLProgram','WebGLShader','WebGLTexture','WebGLUniformLocation','WebGLActiveInfo','WebGLRenderbuffer','WebGLFramebuffer','AudioContext','OfflineAudioContext','OffscreenCanvas','ImageData','Path2D','PerformanceObserver','ResizeObserver','IntersectionObserver','MutationObserver','WebSocket','MessageChannel','BroadcastChannel','IDBFactory','IDBDatabase','IDBOpenDBRequest','IDBTransaction','IDBRequest','IDBKeyRange','Storage','DOMException','NodeFilter','CSSPrimitiveValue','CSSStyleDeclaration','CSSStyleRule','CSSStyleSheet','CSSRule','FontFace','FontFaceSet','FileReader','File','Blob','MediaQueryList','BatteryManager','NetworkInformation','Geolocation','PaymentRequest','Credential','PublicKeyCredential','NavigatorUAData','Document','Window','Screen','Navigator','Location','History','Performance','Crypto','Storage','WindowEventHandlers','DocumentFragment','ShadowRoot','XMLDocument','HTMLCollection','NodeList','Attr','CharacterData','Text','Comment','ProcessingInstruction','DocumentType','HTMLUnknownElement','HTMLSlotElement','CSSImportRule','CSSMediaRule','CSSFontFaceRule','CSSKeyframesRule','CSSNamespaceRule','CSSPageRule','CSSConditionRule','CSSSupportsRule','MediaList','Plugin','PluginArray','MimeType','MimeTypeArray','GeolocationCoordinates','GeolocationPosition','GeolocationPositionError','PushManager','Notification','MediaDevices','MediaStream','RTCPeerConnection','SpeechSynthesis','SpeechSynthesisVoice','WebAssembly','WebAssembly.Module'];
for (const n of domClasses) { if (!(n in sandbox)) sandbox[n] = class {}; }
sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox; sandbox.top = sandbox; sandbox.parent = sandbox; sandbox.frames = sandbox;
URL.createObjectURL = () => 'blob:mock/1'; URL.revokeObjectURL = noop;

// deterministic PRNG shared with Python
let __rng = 0x9E3779B9 >>> 0;
function __nextByte() {
  __rng ^= __rng << 13; __rng >>>= 0;
  __rng ^= __rng >>> 17; __rng >>>= 0;
  __rng ^= __rng << 5; __rng >>>= 0;
  return __rng & 0xFF;
}
function __detBytes(n) { const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = __nextByte(); return b; }
try {
  webcrypto.getRandomValues = function(arr) {
    const bytes = new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
    for (let i = 0; i < bytes.length; i++) bytes[i] = __nextByte();
    return arr;
  };
  webcrypto.randomUUID = function() {
    const b = __detBytes(16);
    b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
    return h.slice(0,8)+'-'+h.slice(8,12)+'-'+h.slice(12,16)+'-'+h.slice(16,20)+'-'+h.slice(20,32);
  };
} catch (e) { console.log('crypto patch err', e.message); }
const ctx = vm.createContext(sandbox);
{ const CM = vm.runInContext('Math', ctx); CM.random = function(){ return 0.5; }; }
vm.runInContext(`(function(){
  var __RD = Date; var FIXED = 1700000000000;
  function FD(){
    if (!(this instanceof FD)) return new __RD(FIXED).toString();
    if (arguments.length === 0) return new __RD(FIXED);
    var a = [null].concat(Array.prototype.slice.call(arguments));
    return new (Function.prototype.bind.apply(__RD, a))();
  }
  FD.prototype = __RD.prototype; FD.now = function(){ return FIXED; };
  FD.parse = __RD.parse; FD.UTC = __RD.UTC;
  Date = FD;
})();`, ctx);
  return ctx;
}
export { vm, fs };