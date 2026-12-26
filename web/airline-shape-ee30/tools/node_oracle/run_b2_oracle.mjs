import { makeCtx, vm, fs } from './dual_base.mjs';
import path from 'node:path';

const [bundleArg, eventsArg, outArg] = process.argv.slice(2);
if (!bundleArg || !eventsArg) {
  console.error('usage: node run_b2_oracle.mjs <challenge-common.js> <events.json> [outDir]');
  process.exit(1);
}
const BASE = path.dirname(path.resolve(bundleArg));
const OUT = path.resolve(outArg || '.');
fs.mkdirSync(OUT, { recursive: true });
const ctx = makeCtx('new');
const evs = JSON.parse(fs.readFileSync(eventsArg, 'utf8'));
let ev = null;
for (const e of evs) {
  const d = e.detail;
  if (Array.isArray(d) && d.length >= 9 && typeof d[0] === 'string' && d[0].length > 50 && String(d[8]).includes('challenge-common')) { ev = e; break; }
}
if (!ev) throw new Error('event not found');
const lit = JSON.stringify(ev.detail).replace(/\{"__u":1\}/g, 'void 0');
console.log('event type', ev.type, 'detail len', ev.detail.length, 'lit head', lit.slice(0, 80));

vm.runInContext(`
  globalThis.__reg = [];
  var __origAdd = addEventListener;
  addEventListener = function(t, fn, o) { __reg.push({t: String(t), fn: fn}); return undefined; };
  var __origDAdd = document.addEventListener;
  document.addEventListener = function(t, fn, o) { __reg.push({t: String(t), fn: fn, d: 1}); return undefined; };
  globalThis.__tr = [];
  globalThis.__vs = function(v) {
    if (v === undefined) return 'u';
    if (v === null) return 'n';
    var t = typeof v;
    if (t === 'number') return 'd' + String(v);
    if (t === 'string') return 's' + v.length + ':' + v.slice(0, 20).replace(/\\n/g, ' ').replace(/"/g, "'");
    if (t === 'boolean') return v ? 'bt' : 'bf';
    if (t === 'function') return 'f';
    try { if (Array.isArray(v)) return 'A' + v.length; } catch (e) {}
    return 'o';
  };
  globalThis.__top3 = function(wt) {
    if (!wt) return '-';
    var n = wt.length, out = [];
    for (var k = 1; k <= 3; k++) out.push(__vs(wt[n - k]));
    return out.join('~');
  };
  globalThis.__origFetch2 = fetch;
  globalThis.__fc = [];
  fetch = function(u, i) {
    try {
      var hs = {};
      var hsrc = (i && i.headers) ? i.headers : (u && u.headers ? u.headers : null);
      if (hsrc) {
        if (typeof hsrc.forEach === 'function') { hsrc.forEach(function(v, k){ hs[String(k).toLowerCase()] = String(v); }); }
        else { for (var k in hsrc) hs[String(k).toLowerCase()] = String(hsrc[k]); }
      }
      __fc.push({u: (u && u.url) ? String(u.url) : String(u), hs: hs, body: (i && i.body != null) ? String(i.body) : (u && u.body != null ? String(u.body) : null)});
    } catch (e) { __fc.push({err: String(e)}); }
    return __origFetch2(u, i);
  };
`, ctx);

let t = fs.readFileSync(bundleArg, 'utf8');
const anchor = '];function q(D,s,l,g){"use strict";';
if (t.split(anchor).length - 1 !== 1) throw new Error('anchor count ' + (t.split(anchor).length - 1));
t = t.replace(anchor, '];for(var __wi=0;__wi<DI.length;++__wi){(function(__i,__f){DI[__i]=function(){if(globalThis.__tr){var __a=[];for(var __k=1;__k<arguments.length;++__k){var __v=arguments[__k];__a.push(typeof __v==="number"?__v:typeof __v);}var __c=arguments[0];var __n=(__c&&__c.wt)?__c.wt.length:-1;globalThis.__tr.push(__i+"|"+__a.join(",")+"|"+__n+"|"+(__c&&__c.wt?__top3(__c.wt):"-"));}return __f.apply(this,arguments)}})(__wi,DI[__wi]);}function q(D,s,l,g){"use strict";');
try {
  vm.runInContext(t, ctx, { filename: path.basename(bundleArg), timeout: 60000 });
  console.log('EVAL OK');
} catch (e) {
  console.log('EVAL ERR', e && e.name, e && e.message);
}
const bootTr = vm.runInContext('__tr.slice()', ctx);
fs.writeFileSync(path.join(OUT, 'node_b2_boot_trace.json'), JSON.stringify(bootTr));
console.log('boot trace', bootTr.length);
vm.runInContext('__tr = [];', ctx);
const regTypes = vm.runInContext('__reg.map(function(x){return x.t+(x.d?"@doc":"");})', ctx);
console.log('registered', JSON.stringify(regTypes.slice(0, 30)));
vm.runInContext('globalThis.__det = ' + lit + ';', ctx);
vm.runInContext(`
  var __fired = 0;
  for (var __i = 0; __i < __reg.length; ++__i) {
    if (__reg[__i].t === ${JSON.stringify(ev.type)}) {
      try { __reg[__i].fn.call(globalThis, {type: ${JSON.stringify(ev.type)}, detail: __det}); __fired++; } catch (e) { globalThis.__lerr = String(e && e.stack || e); }
    }
  }
  globalThis.__fired = __fired;
`, ctx);
console.log('fired', vm.runInContext('__fired', ctx), 'lerr', vm.runInContext('typeof __lerr!=="undefined"?__lerr.slice(0,300):""', ctx));
const evTr = vm.runInContext('__tr.slice()', ctx);
fs.writeFileSync(path.join(OUT, 'node_b2_trace_listener.json'), JSON.stringify(evTr));
console.log('listener trace', evTr.length);
vm.runInContext('__tr = [];', ctx);
try {
  vm.runInContext(`fetch('https://www.example.com/api/security/v4/security/token', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{"a":1}'});`, ctx);
} catch (e) { console.log('FETCH ERR', e && e.name, e && e.message); }
const ft = vm.runInContext('__tr.slice()', ctx);
fs.writeFileSync(path.join(OUT, 'node_b2_trace_fetch.json'), JSON.stringify(ft));
const fc = vm.runInContext('__fc', ctx);
fs.writeFileSync(path.join(OUT, 'node_b2_fetch_calls.json'), JSON.stringify(fc));
console.log('fetch trace', ft.length, 'fc', fc.length);
process.exit(0);
