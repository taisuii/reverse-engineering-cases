"""Pure-Python interpreter for the swa-common VMP (research use).

Loads the decoded program image + handler table extracted statically from
swa-common.js (vm_388.js). Implements:
  - VM memory + state dispatch (mem[178693 + state*470 + op*2])
  - operand stack / call stack / slot cells (Lu/LE)
  - closure creation m()/e()/y() with Lh metadata
  - control pseudo-ops 203..234
  - real JS handler semantics (ported from LF)
"""
import json, base64, sys, math, re, struct

import os as _os
ROOT = _os.path.dirname(_os.path.abspath(__file__)) + _os.sep
BASE = 178759
ROW = 474
MEM_SIZE = 196608

mem = bytearray(open(ROOT + 'program.bin', 'rb').read())
if len(mem) < MEM_SIZE:
    mem += bytes(MEM_SIZE - len(mem))
G = json.load(open(ROOT + 'G.json', encoding='utf-8'))
OPS = json.load(open(ROOT + 'opcodes.json', encoding='utf-8'))
LH = json.load(open(ROOT + 'Lh.json', encoding='utf-8'))
HLEN = {int(k): v['len'] for k, v in OPS.items()}
READS = {int(k): [(r['w'], r['off']) for r in v['reads']] for k, v in OPS.items()}

UNDEF = object()          # JS undefined
_HOOK = None
_CTRL_HOOK = None
_CUR_L8 = 0
TRY_LOG = []
def is_undef(v): return v is UNDEF

def LM(s):
    s2 = s.replace('-', '+').replace('_', '/')
    return list(base64.b64decode(s2 + '=' * ((-len(s2)) % 4)))

_j = {}
def xdecode(key_idx, val_idx):
    key = f'{key_idx},{val_idx}'
    if key in _j:
        return _j[key]
    h = LM(G[val_idx]); k = LM(G[key_idx])
    n = (k[0] + h[0]) & 255
    out = ''.join(chr(h[i] ^ k[i] ^ n) for i in range(1, len(h)))
    _j[key] = out
    return out

# ---------------- Lu: slot environment ----------------
class Cell:
    __slots__ = ('v',)
    def __init__(self): self.v = UNDEF

class Lu:
    __slots__ = ('z',)
    def __init__(self, z=None): self.z = {} if z is None else z
    def E(self, k): self.z[k] = Cell()
    def J(self, k): return self.z[k].v
    def El(self, k, v):
        c = self.z.get(k)
        if c is None:            # JS: this.z[k].v=... on undefined would throw
            raise VMError(f'El on undeclared slot {k}')
        c.v = v
    def e(self): return Lu(dict(self.z))

# ---------------- LE: execution context ----------------
class Ctx:
    __slots__ = ('EF', 'c', 'M', 's', 'd', 'EI', 'Eb', 'vm')
    def __init__(self, ptr, state, slots, this=UNDEF, vm=None):
        self.vm = vm
        self.Eb = this
        self.EF = EFList()      # operand stack
        self.c = []       # call stack (return/exception values)
        self.M = slots
        self.s = ptr
        self.d = state
        self.EI = WIN if (this is UNDEF or this is None) else this

class VMError(Exception): pass
class _VMThrow(Exception):
    def __init__(self, value):
        self.value = value
        super().__init__('VM throw')

def _exc_to_jsval(ex):
    if isinstance(ex, _VMThrow): return ex.value
    msg = str(ex)
    nm = 'TypeError' if isinstance(ex, VMError) else 'Error'
    for cand in ('TypeError', 'ReferenceError', 'RangeError', 'SyntaxError', 'URIError', 'EvalError', 'Error'):
        pref = cand + ': '
        if msg.startswith(pref):
            nm = cand; msg = msg[len(pref):]; break
    return _mk_error(nm, msg)

class EFList(list):
    def __setitem__(self, i, v):
        if isinstance(i, int) and i >= len(self):
            self.extend([UNDEF] * (i - len(self)))
            self.append(v)
            return
        super().__setitem__(i, v)

_CLOSERS = []
def m(vm, L, d, kte, Q):
    U = LH[L]
    return e(vm, d, kte, Q, U.get('a', []), U.get('w', []), U.get('Y', []), U.get('f'), U.get('H'))

def e(vm, z, o, L, aList, wList, yList, fSlot, hSlot):
    n = Lu()
    for b in wList:
        if b in L.z:
            n.z[b] = L.z[b]
    meta = dict(a=aList, w=wList, Y=yList, f=fSlot, H=hSlot)
    h = VMClosure(vm, z, o, n, meta)
    if hSlot is not None:
        n.E(hSlot); n.El(hSlot, h)
    _CLOSERS.append(h)
    return h

class VMClosure:
    __slots__ = ('vm', 'ptr', 'state', 'env', 'meta', 'attrs')
    def __init__(self, vm, ptr, state, env, meta):
        self.vm = vm; self.ptr = ptr; self.state = state
        self.env = env; self.meta = meta; self.attrs = {}
    def __call__(self, args=(), this=UNDEF):
        meta = self.meta
        slots = self.env.e()
        for i in meta['a']:
            slots.E(i)
        if meta['f'] is not None:
            slots.E(meta['f']); slots.El(meta['f'], JsArguments(args, callee=self))
        y = meta['Y']
        for i, p in enumerate(y):
            slots.El(p, args[i] if i < len(args) else UNDEF)
        ctx = Ctx(self.ptr, self.state, slots, this, self.vm)
        r = _execute(self.vm, ctx)
        return r

# ---------------- helpers ----------------
def u8(p, off): return mem[p + off]
def u16(p, off): return mem[p + off] | (mem[p + off + 1] << 8)
def u24(p, off): return mem[p + off] | (mem[p + off + 1] << 8) | (mem[p + off + 2] << 16)
def u32(p, off): return int.from_bytes(mem[p + off:p + off + 4], 'little')

def js_truthy(v):
    if v is UNDEF or v is None or v is False: return False
    if isinstance(v, (int, float)): return v == v and v != 0
    if isinstance(v, str): return len(v) > 0
    return True

def js_to_num(v):
    if v is UNDEF: return float('nan')
    if v is None: return 0.0
    if v is True: return 1.0
    if v is False: return 0.0
    if isinstance(v, (int, float)): return v
    if isinstance(v, str):
        s = v.strip()
        try: return float(s) if s else 0.0
        except ValueError: return float('nan')
    if isinstance(v, DateObj): return v.ms
    return float('nan')

EC = {0: {}, 1: [], 2: True, 3: False, 4: UNDEF, 5: None, 6: 2e308}

# ---------------- handlers (ported from LF) ----------------
def h100(c, n, h, R):
    b = c.M.J(n); c.M.El(h, b); c.EF.append(c.M.J(R))

def h140(c, k):
    c.EF.append(c.M.J(k))

def h124(c, k):
    c.EF.append(c.M.J(k))

def h130(c):
    obj = c.EF[-3]; key = c.EF[-2]; val = c.EF[-1]
    _setprop(obj, key, val)
    del c.EF[-2:]

def _setprop(obj, key, val):
    if isinstance(obj, WindowObj): obj.attrs[key] = val
    elif isinstance(obj, dict): obj[key] = val
    elif isinstance(obj, JsArguments):
        i = _num_index(key)
        if i is not None: _aset(obj, i, val)
    elif isinstance(obj, list):
        i = int(key)
        while len(obj) <= i: obj.append(UNDEF)
        obj[i] = val
    else:
        setattr(obj, key, val)

def h178(c):
    c.EF.append(c.EF[-1])

def h164(c, k):
    c.M.El(k, c.EF[-1]); c.EF.pop()

def h145(c, U, L):
    b = c.EF[-1]; c.M.El(U, b); c.EF[-1] = b; c.EF.append(c.M.J(L))

def h51(c, U, L):
    R = G[L]
    b = c.EF[-1]; c.M.El(U, b); c.EF[-1] = b; c.EF.append(R)

def h82(c):
    v = js_to_num(c.EF[-2]) - js_to_num(c.EF[-1]); c.EF[-2] = v; c.EF.pop()

def h89(c, z, n, h):
    R = c.EF[-1]; c.M.El(z, R); b = c.M.J(n); c.M.El(h, b); c.EF.pop()

def h102(c):
    c.EF.pop()

def h113(c):
    c.EF[-2] = _jseq(c.EF[-2], c.EF[-1]); c.EF.pop()

import time as _time
from datetime import datetime as _dt, timezone as _tz, timedelta as _td

class DateObj:
    __slots__ = ('ms',)
    def __init__(self, ms): self.ms = float(ms)
    def __repr__(self): return f'<Date {self.ms}>'

def _date_now():
    return 1700000000000.0

def _date_parse(sv):
    import re as _re
    try:
        sv = _tostr(sv).strip()
    except Exception:
        return float('nan')
    if not sv: return float('nan')
    try:
        m = _re.match(r'^(\d{4})-(\d{2})-(\d{2})$', sv)
        if m:
            return float(int(_dt(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=_tz.utc).timestamp() * 1000))
        s2 = sv[:-1] + '+00:00' if (sv.endswith('Z') or sv.endswith('z')) else sv
        if _re.match(r'^\d{4}-\d{2}-\d{2}[T ]', s2):
            dt = _dt.fromisoformat(s2)
            if dt.tzinfo is None: dt = dt.replace(tzinfo=_TZ_SH)
            return float(int(dt.timestamp() * 1000))
    except Exception:
        pass
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(sv)
        if dt is not None:
            if dt.tzinfo is None: dt = dt.replace(tzinfo=_tz.utc)
            return float(int(dt.timestamp() * 1000))
    except Exception:
        pass
    fmts = ['%b %d %Y', '%b %d, %Y', '%B %d %Y', '%B %d, %Y', '%d %b %Y', '%d %B %Y',
            '%m/%d/%Y', '%m/%d/%Y %H:%M:%S', '%m/%d/%Y %I:%M:%S %p', '%Y/%m/%d', '%Y/%m/%d %H:%M:%S',
            '%b %d %Y %H:%M:%S', '%B %d %Y %H:%M:%S', '%a %b %d %Y %H:%M:%S', '%a, %d %b %Y %H:%M:%S GMT',
            '%Y-%m-%d %H:%M:%S', '%b %d %Y %H:%M', '%B %d %Y %H:%M']
    for f in fmts:
        try:
            dt = _dt.strptime(sv, f)
            if '%Z' in f or f.endswith('GMT'):
                dt = dt.replace(tzinfo=_tz.utc)
            else:
                dt = dt.replace(tzinfo=_TZ_SH)
            return float(int(dt.timestamp() * 1000))
        except Exception:
            continue
    return float('nan')

def _date_from_parts(args):
    try:
        vals = [js_to_num(x) for x in args]
        y = int(vals[0]) if vals else 1970
        if 0 <= y <= 99: y += 1900
        mo = int(vals[1]) + 1 if len(vals) > 1 else 1
        d = int(vals[2]) if len(vals) > 2 else 1
        hh = int(vals[3]) if len(vals) > 3 else 0
        mm = int(vals[4]) if len(vals) > 4 else 0
        ss = int(vals[5]) if len(vals) > 5 else 0
        ms_ = int(vals[6]) if len(vals) > 6 else 0
        dt = _dt(y, mo, d, 0, 0, 0, tzinfo=_TZ_SH)
        base = dt.timestamp() * 1000
        return base + hh * 3600000 + mm * 60000 + ss * 1000 + ms_
    except Exception:
        return float('nan')

def _date_utc(args):
    return float(int(_date_from_parts(args)))

class JsDateCtor:
    def __init__(self):
        self.proto = {}
        self.real = False
    def __call__(self, *args):
        if not args:
            return _date_local_str(DateObj(_date_now()))
        return _tostr(args[0])
    def construct(self, args):
        if self.real:
            if not args:
                return DateObj(_date_now())
            if len(args) == 1:
                a0 = args[0]
                if isinstance(a0, DateObj): return DateObj(a0.ms)
                if isinstance(a0, str): return DateObj(_date_parse(a0))
                return DateObj(js_to_num(a0))
            return DateObj(_date_from_parts(args))
        # harness Date is wrapper FD: new FD(args) -> new (Function.prototype.bind.apply(RealDate, [null, ...args]))()
        if not args:
            return DateObj(_date_now())
        a = [None] + list(args)
        bindfn = js_get(FP, 'bind')
        applyfn = js_get(bindfn, 'apply')
        bound = _call_with_this(applyfn, bindfn, [REAL_DATE, a])
        return _construct(bound, [])

from zoneinfo import ZoneInfo as _ZoneInfo
_TZ_SH = _ZoneInfo('Asia/Shanghai')
_EPOCH_UTC = _dt(1970, 1, 1, tzinfo=_tz.utc)
_WDAY_EN = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
_MON_EN = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
def _date_dt(o):
    if o.ms != o.ms: raise ValueError('Invalid Date')
    return _EPOCH_UTC + _td(milliseconds=o.ms)
def _date_local(o):
    return _date_dt(o).astimezone(_TZ_SH)
def _date_tz_str(d):
    off = d.utcoffset() or _td(0)
    tm = int(off.total_seconds() // 60)
    sign = '+' if tm >= 0 else '-'
    tm = abs(tm)
    return 'GMT' + sign + f'{tm // 60:02d}{tm % 60:02d}'
def _date_local_str(o):
    if o.ms != o.ms: return 'Invalid Date'
    d = _date_local(o)
    return (f'{_WDAY_EN[d.weekday()]} {_MON_EN[d.month - 1]} {d.day:02d} {d.year:04d} '
            f'{d.hour:02d}:{d.minute:02d}:{d.second:02d} {_date_tz_str(d)} (中国标准时间)')

def _obj_tostring_tag(v):
    if v is UNDEF: return 'undefined'
    if v is None: return 'null'
    if isinstance(v, WindowObj): return '[object global]'
    if isinstance(v, list): return '[object Array]'
    if isinstance(v, JsArguments): return '[object Arguments]'
    if isinstance(v, JsError): return '[object Error]'
    if isinstance(v, JsTypedArray): return '[object ' + v.kind + 'Array]'
    if isinstance(v, DateObj): return '[object Date]'
    if isinstance(v, RegExpObj): return '[object RegExp]'
    if isinstance(v, str): return '[object String]'
    if isinstance(v, bool): return '[object Boolean]'
    if isinstance(v, (int, float)): return '[object Number]'
    if callable(v) or isinstance(v, (JSNative, JSBound, VMClosure)): return '[object Function]'
    if isinstance(v, HostObj):
        if v.name.endswith('.instance'):
            base = v.name[:-9]
            if base in _SPECIAL_TAGS: return '[object ' + _SPECIAL_TAGS[base] + ']'
        return '[object Object]'
    return '[object Object]'

def _date_req(this, name='toString'):
    if not isinstance(this, DateObj):
        raise VMError('TypeError: Method Date.prototype.' + name + ' called on incompatible receiver ' + _obj_tostring_tag(this))
    return this

def _date_iso(t):
    try:
        return _date_dt(t).strftime('%Y-%m-%dT%H:%M:%S.') + f'{int(t.ms) % 1000:03d}Z'
    except Exception:
        raise VMError('RangeError: Invalid time value')

def _date_set(t, args, y=None, mo=None, d=None, h=None, mi=None, se=None, ms_=None):
    dt = _date_dt(t)
    vals = {}
    def gv(i, dv):
        v = js_to_num(args[i]) if i < len(args) else dv
        return v if v == v else dv
    if y is None: yy = dt.year
    else: yy = int(gv(y, dt.year))
    mm = dt.month - 1 if mo is None else int(gv(mo, dt.month - 1))
    dd = dt.day if d is None else int(gv(d, dt.day))
    hh = dt.hour if h is None else int(gv(h, dt.hour))
    m2 = dt.minute if mi is None else int(gv(mi, dt.minute))
    s2 = dt.second if se is None else int(gv(se, dt.second))
    mss = int(t.ms) % 1000 if ms_ is None else int(gv(ms_, int(t.ms) % 1000))
    try:
        base = _dt(yy, mm + 1, dd, hh, m2, s2, tzinfo=_tz.utc)
        while mss < 0: mss += 1000; base -= _td(seconds=1)
        while mss >= 1000: mss -= 1000; base += _td(seconds=1)
        t.ms = base.timestamp() * 1000 + mss
    except Exception:
        t.ms = float('nan')
    return t.ms

def _mk_date_methods():
    def w(name, fn):
        def inv(this, a):
            t = _date_req(this, name)
            return fn(t, a)
        return JSNative(name, inv)
    M = {}
    M['getTime'] = w('getTime', lambda t, a: t.ms)
    M['valueOf'] = w('valueOf', lambda t, a: t.ms)
    M['getTimezoneOffset'] = w('getTimezoneOffset', lambda t, a: -float((_date_local(t).utcoffset() or _td(0)).total_seconds()) / 60.0)
    M['toString'] = w('toString', lambda t, a: _date_local_str(t))
    M['toDateString'] = w('toDateString', lambda t, a: ('Invalid Date' if t.ms != t.ms else (lambda d: f'{_WDAY_EN[d.weekday()]} {_MON_EN[d.month - 1]} {d.day:02d} {d.year:04d}')(_date_local(t))))
    M['toTimeString'] = w('toTimeString', lambda t, a: ('Invalid Date' if t.ms != t.ms else (lambda d: f'{d.hour:02d}:{d.minute:02d}:{d.second:02d} {_date_tz_str(d)} (中国标准时间)')(_date_local(t))))
    M['toISOString'] = w('toISOString', lambda t, a: _date_iso(t))
    M['toJSON'] = w('toJSON', lambda t, a: _date_iso(t))
    M['toUTCString'] = w('toUTCString', lambda t, a: _date_dt(t).strftime('%a, %d %b %Y %H:%M:%S GMT'))
    M['toGMTString'] = M['toUTCString']
    M['toLocaleString'] = w('toLocaleString', lambda t, a: _date_dt(t).strftime('%m/%d/%Y, %I:%M:%S %p'))
    M['toLocaleDateString'] = w('toLocaleDateString', lambda t, a: _date_dt(t).strftime('%m/%d/%Y'))
    M['toLocaleTimeString'] = w('toLocaleTimeString', lambda t, a: _date_dt(t).strftime('%I:%M:%S %p'))
    M['getUTCFullYear'] = w('getUTCFullYear', lambda t, a: float(_date_dt(t).year))
    M['getUTCMonth'] = w('getUTCMonth', lambda t, a: float(_date_dt(t).month - 1))
    M['getUTCDate'] = w('getUTCDate', lambda t, a: float(_date_dt(t).day))
    M['getUTCDay'] = w('getUTCDay', lambda t, a: float((_date_dt(t).weekday() + 1) % 7))
    M['getUTCHours'] = w('getUTCHours', lambda t, a: float(_date_dt(t).hour))
    M['getUTCMinutes'] = w('getUTCMinutes', lambda t, a: float(_date_dt(t).minute))
    M['getUTCSeconds'] = w('getUTCSeconds', lambda t, a: float(_date_dt(t).second))
    M['getUTCMilliseconds'] = w('getUTCMilliseconds', lambda t, a: float(int(t.ms) % 1000))
    M['getFullYear'] = w('getFullYear', lambda t, a: float(_date_local(t).year))
    M['getMonth'] = w('getMonth', lambda t, a: float(_date_local(t).month - 1))
    M['getDate'] = w('getDate', lambda t, a: float(_date_local(t).day))
    M['getDay'] = w('getDay', lambda t, a: float((_date_local(t).weekday() + 1) % 7))
    M['getHours'] = w('getHours', lambda t, a: float(_date_local(t).hour))
    M['getMinutes'] = w('getMinutes', lambda t, a: float(_date_local(t).minute))
    M['getSeconds'] = w('getSeconds', lambda t, a: float(_date_local(t).second))
    M['getMilliseconds'] = w('getMilliseconds', lambda t, a: float(int(t.ms) % 1000))
    M['getYear'] = w('getYear', lambda t, a: float(_date_dt(t).year - 1900))
    M['setTime'] = w('setTime', lambda t, a: (setattr(t, 'ms', js_to_num(a[0]) if a else float('nan')) or t.ms))
    M['setMilliseconds'] = w('setMilliseconds', lambda t, a: _date_set(t, a, ms_=0))
    M['setUTCMilliseconds'] = M['setMilliseconds']
    M['setSeconds'] = w('setSeconds', lambda t, a: _date_set(t, a, se=0))
    M['setUTCSeconds'] = M['setSeconds']
    M['setMinutes'] = w('setMinutes', lambda t, a: _date_set(t, a, mi=0, se=(1 if len(a) > 1 else None)))
    M['setUTCMinutes'] = M['setMinutes']
    M['setHours'] = w('setHours', lambda t, a: _date_set(t, a, h=0, mi=(1 if len(a) > 1 else None), se=(2 if len(a) > 2 else None)))
    M['setUTCHours'] = M['setHours']
    M['setDate'] = w('setDate', lambda t, a: _date_set(t, a, d=0))
    M['setUTCDate'] = M['setDate']
    M['setMonth'] = w('setMonth', lambda t, a: _date_set(t, a, mo=0, d=(1 if len(a) > 1 else None)))
    M['setUTCMonth'] = M['setMonth']
    M['setFullYear'] = w('setFullYear', lambda t, a: _date_set(t, a, y=0, mo=(1 if len(a) > 1 else None), d=(2 if len(a) > 2 else None)))
    M['setUTCFullYear'] = M['setFullYear']
    return M

_DATE_METHODS = {}

def _date_method(o, k):
    return _DATE_METHODS.get(k, UNDEF)

def _err_tostring(e):
    nm = e.get('name', 'Error'); msg = e.get('message', '')
    nm = 'Error' if nm is UNDEF else _tostr(nm)
    msg = '' if msg is UNDEF else _tostr(msg)
    if not nm: return msg
    if not msg: return nm
    return nm + ': ' + msg
def _attr_get(o, k):
    val = o.attrs[k]
    if isinstance(val, Accessor):
        return UNDEF if (val.get is UNDEF or val.get is None) else _call_with_this(val.get, o, [])
    return val
def js_get(o, k):
    if o is UNDEF or o is None:
        raise VMError("TypeError: Cannot read properties of " + ('undefined' if o is UNDEF else 'null') + " (reading '" + _tostr(k) + "')")
    if isinstance(o, JsPromise):
        return _promise_prop(o, k)
    if isinstance(o, JsSubtle):
        if k in ('digest',) or hasattr(o, str(k)):
            v = getattr(o, str(k), UNDEF)
            return v
        return UNDEF
    if isinstance(o, HostObj):
        if k in o.attrs: return _attr_get(o, k)
        if k == '__proto__': return HOST_PROTO_OBJ
        if k in PLAIN_PROTO: return PLAIN_PROTO[k]
        HOST_ACCESS.append((o.name, k))
        return UNDEF
    if isinstance(o, JsTypedArray):
        return _ta_get(o, k)
    if isinstance(o, JsArrayBuffer):
        if k == 'byteLength': return len(o.data)
        if k == 'slice':
            return JSNative('slice', lambda this, a: JsArrayBuffer(0))
        return UNDEF
    if isinstance(o, JsTypedArrayCtor):
        if k == 'BYTES_PER_ELEMENT': return o.bpe
        if k == 'prototype': return TA_PROTO
        if k == 'from': return JSNative('from', lambda this, a: o.from_values(a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF, a[2] if len(a) > 2 else UNDEF))
        if k == 'of': return JSNative('of', lambda this, a: _ta_from_values(o.kind, list(a)))
    if isinstance(o, JsArrayBufferCtor):
        if k == 'isView': return lambda x=UNDEF: isinstance(x, JsTypedArray)
    if isinstance(o, JsArrayCtor):
        if k == 'isArray': return lambda x=UNDEF: isinstance(x, list)
        if k == 'from':
            def _arr_from(this, a):
                if not a: return []
                src = a[0]
                fn = a[1] if len(a) > 1 else UNDEF
                ta = a[2] if len(a) > 2 else UNDEF
                if isinstance(src, JsTypedArray): vals = [src.get(i) for i in range(src.length)]
                elif isinstance(src, (list, str)): vals = list(src)
                elif isinstance(src, dict):
                    ln = js_get(src, 'length'); vals = [js_get(src, str(i)) for i in range(int(js_to_num(ln)))] if ln is not UNDEF else []
                else: vals = []
                if fn is not UNDEF and fn is not None:
                    vals = [_call_with_this(fn, ta, [v, i]) for i, v in enumerate(vals)]
                return vals
            return JSNative('from', _arr_from)
        if k == 'of': return JSNative('of', lambda this, a: list(a))
    if isinstance(o, WindowObj):
        if k in o.attrs: return _attr_get(o, k)
        if k in HOST and HOST[k] is not None: return HOST[k]
        if isinstance(k, str) and k and k[0].isupper():
            if k in DOM_CLASSES: return _host_lookup(k)
            return UNDEF
        return UNDEF
    if isinstance(o, JsObjectCtor):
        if k in OBJ_METHODS: return OBJ_METHODS[k]
    if isinstance(o, _QObj):
        d = getattr(FP, '__dict__', {}) or {}
        if k in d: return d[k]
        if k == 'toString': return d.get('toString', NAT_TOSTR)
        if k == 'call': return NAT_CALL
        if k == 'apply': return NAT_APPLY
        if k == 'bind': return NAT_BIND
        if k == 'valueOf': return PLAIN_PROTO.get('valueOf')
        if k == 'hasOwnProperty': return PLAIN_PROTO.get('hasOwnProperty')
        if k == 'name': return 'Q'
        if k == 'length': return 4
        if k == 'prototype': return QOBJ_PROTO
        if k in PLAIN_PROTO: return PLAIN_PROTO[k]
        return UNDEF
    if o is FP:
        d = getattr(o, '__dict__', None) or {}
        if k in d: return d[k]
        if k == 'call': return NAT_CALL
        if k == 'apply': return NAT_APPLY
        if k == 'bind': return NAT_BIND
        if k == 'toString': return NAT_TOSTR
        if k == 'length': return 0
        if k == 'name': return ''
        if k == 'constructor': return HOST.get('Function', UNDEF)
        return UNDEF
    if isinstance(o, JsDateCtor):
        if k == 'now': return JSNative('now', lambda this, a: _date_now())
        if k == 'parse': return JSNative('parse', lambda this, a: _date_parse(a[0] if a else UNDEF))
        if k == 'UTC': return JSNative('UTC', lambda this, a: _date_utc(a))
        if k == 'prototype': return o.proto
        return UNDEF
    if isinstance(o, DateObj):
        return _date_method(o, k)
    if isinstance(o, (JSNative, JSBound, VMClosure, JsCtor, JsEventCtor, JsArrayCtor, JsStringCtorT, JsNumberCtorT, JsRegExpCtorT)) or callable(o) or isinstance(o, JsFunctionCtor):
        if hasattr(o, 'attrs') and k in o.attrs: return _attr_get(o, k)
        if k == '__proto__': return FUNC_PROTO_OBJ
        if isinstance(o, JsStringCtorT):
            if k == 'fromCharCode': return JSNative('fromCharCode', lambda this, a: _u16_str([int(js_to_num(x)) & 0xFFFF for x in a]))
            if k == 'fromCodePoint': return JSNative('fromCodePoint', lambda this, a: ''.join(chr(int(js_to_num(x))) for x in a))
        if isinstance(o, JsNumberCtorT):
            if k == 'isInteger': return JSNative('isInteger', lambda this, a: isinstance(a[0], (int, float)) and not isinstance(a[0], bool) and float(a[0]).is_integer())
            if k == 'isNaN': return JSNative('isNaN', lambda this, a: isinstance(a[0], float) and a[0] != a[0])
            if k == 'isFinite': return JSNative('isFinite', lambda this, a: isinstance(a[0], (int, float)) and not isinstance(a[0], bool) and math.isfinite(a[0]))
            if k == 'parseInt': return JSNative('parseInt', lambda this, a: _h_parse_int(a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF))
            if k == 'parseFloat': return JSNative('parseFloat', lambda this, a: _h_parse_float(a[0] if a else UNDEF))
        if k == 'prototype' and isinstance(o, VMClosure):
            pr = {'constructor': o}; o.attrs['prototype'] = pr; return pr
        if k == 'call': return FP.__dict__.get('call', NAT_CALL)
        if k == 'apply': return FP.__dict__.get('apply', NAT_APPLY)
        if k == 'bind': return FP.__dict__.get('bind', NAT_BIND)
        if k == 'toString': return (NAT_TOSTR_HOST if (type(o).__name__ == 'function') else FP.__dict__.get('toString', NAT_TOSTR))
        if k == 'prototype':
            if isinstance(o, JsFunctionCtor): return o.proto
            if isinstance(o, JsCtor): return o.proto
            if isinstance(o, JsEventCtor): return o.proto
            if isinstance(o, (JsArrayCtor, JsStringCtorT, JsNumberCtorT, JsRegExpCtorT)): return o.proto
            if isinstance(o, (JsTypedArrayCtor, JsArrayBufferCtor)): return TA_PROTO if isinstance(o, JsTypedArrayCtor) else {}
            return UNDEF
        if k in PLAIN_PROTO: return PLAIN_PROTO[k]
        if k == 'length': return 0
        if k == 'name': return ''
        if k == 'constructor': return HOST.get('Function', UNDEF)
    if isinstance(o, JsError):
        if k in o: return o[k]
        if k == 'toString': return _method_obj('error', 'toString', lambda this, a: _err_tostring(this))
        if k == 'valueOf': return PLAIN_PROTO.get('valueOf')
        if k in PLAIN_PROTO: return PLAIN_PROTO[k]
        return UNDEF
    if isinstance(o, dict):
        if k == '__proto__':
            if '__proto__' in o: return o['__proto__']
            return None if isinstance(o, NullProtoDict) else (None if o is PLAIN_PROTO else PLAIN_PROTO)
        cur = o
        while isinstance(cur, dict):
            if k in cur and k != '__proto__':
                val = cur[k]
                if isinstance(val, Accessor):
                    return UNDEF if val.get is UNDEF else _call_with_this(val.get, o, [])
                return val
            cur = cur.get('__proto__')
        if isinstance(o, NullProtoDict): return UNDEF
        if k == 'hasOwnProperty':
            return JSNative('hasOwnProperty', lambda this, a: _obj_hasOwn(this, a[0] if a else UNDEF))
        if k == 'toString':
            return JSNative('toString', lambda this, a: _obj_tostring_tag(this))
        if k == 'valueOf':
            return JSNative('valueOf', lambda this, a: this)
        if k == 'isPrototypeOf':
            return JSNative('isPrototypeOf', lambda this, a: False)
        if k == 'propertyIsEnumerable':
            return JSNative('propertyIsEnumerable', lambda this, a: _obj_hasOwn(this, a[0] if a else UNDEF))
        return UNDEF
    if isinstance(o, JsArguments):
        if k == 'length': return len(o.items)
        i = _num_index(k)
        if i is not None: return o.items[i] if i < len(o.items) else UNDEF
        if k == 'callee': return o.callee
        if k == 'toString': return _method_obj('objproto', 'toString', lambda this, a: '[object Arguments]')
        if k == 'hasOwnProperty': return _method_obj('objproto', 'hasOwnProperty', lambda this, a: _obj_hasOwnProp(this, a[0] if a else UNDEF))
        return UNDEF
    if isinstance(o, list):
        if k == '__proto__': return ARRAY_PROTO_OBJ
        if k == 'length': return len(o)
        if isinstance(k, (int, float)) or (isinstance(k, str) and k.isdigit()):
            i = int(k)
            return o[i] if 0 <= i < len(o) else UNDEF
        m = _LIST_METHODS.get(k)
        if m:
            return _method_obj('list', str(k), lambda this, a, _m=m: _m(this, *a))
        return UNDEF
    if isinstance(o, str):
        return _js_str_prop(o, k)
    if isinstance(o, (int, float)) and not isinstance(o, bool):
        return _js_num_prop(o, k)
    if isinstance(o, bool):
        if k == 'toString': return lambda: 'true' if o else 'false'
        if k == 'valueOf': return lambda: o
        return UNDEF
    if isinstance(o, RegExpObj):
        if k == 'test': return lambda x: _re_test(o, x)
        if k == 'exec': return lambda x: _re_exec(o, x)
        if k == 'source': return o.pattern
        if k == 'flags': return o.flags
        if k == 'lastIndex': return 0
        return UNDEF
    return UNDEF

def _bind(obj, fn):
    def call(*a): return fn(obj, *a)
    return call

def _arr_push(a, *vals):
    for v in vals:
        if isinstance(a, JsArguments): a.items.append(v)
        else: a.append(v)
    return _alen(a)
def _arr_pop(a):
    if isinstance(a, JsArguments):
        return a.items.pop() if a.items else UNDEF
    return a.pop() if a else UNDEF
def _arr_shift(a):
    if isinstance(a, JsArguments):
        return a.items.pop(0) if a.items else UNDEF
    return a.pop(0) if a else UNDEF
def _arr_unshift(a, *vals):
    if isinstance(a, JsArguments):
        for i, v in enumerate(vals): a.items.insert(i, v)
        return len(a.items)
    for i, v in enumerate(vals): a.insert(i, v)
    return len(a)
def _arr_slice(a, s=0, e=UNDEF):
    n = _alen(a)
    s = int(js_to_num(s)) if s is not UNDEF else 0
    e = n if e is UNDEF else int(js_to_num(e))
    if s < 0: s += n
    if e < 0: e += n
    s = max(0, min(s, n)); e = max(0, min(e, n))
    return [_aget(a, i) for i in range(s, e)]
def _arr_join(a, sep=','):
    sep = ',' if sep is UNDEF else _tostr(sep)
    parts = []
    for i in range(_alen(a)):
        v = _aget(a, i)
        parts.append('' if v is UNDEF or v is None else _tostr(v))
    return sep.join(parts)
def _arr_indexOf(a, v, fromIdx=0):
    n = _alen(a)
    st = int(js_to_num(fromIdx)) if fromIdx is not UNDEF else 0
    if st < 0: st = max(0, n + st)
    for i in range(st, n):
        x = _aget(a, i)
        if x is v or x == v: return i
    return -1
def _arr_splice(a, s, n=UNDEF, *items):
    n0 = _alen(a); s = int(js_to_num(s)) if s is not UNDEF else 0
    if s < 0: s += n0
    s = max(0, min(s, n0))
    cnt = n0 - s if n is UNDEF else max(0, min(int(js_to_num(n)), n0 - s))
    removed = [_aget(a, i) for i in range(s, s + cnt)]
    if isinstance(a, JsArguments): a.items[s:s + cnt] = list(items)
    else: a[s:s + cnt] = list(items)
    return removed
def _arr_concat(a, *others):
    r = _alist(a)
    for o in others:
        if isinstance(o, (list, JsArguments)): r.extend(_alist(o))
        else: r.append(o)
    return r
def _arr_map(a, fn=UNDEF, thisArg=UNDEF):
    return [_call_with_this(fn, thisArg, [_aget(a, i), i, a]) for i in range(_alen(a))]
def _arr_foreach(a, fn=UNDEF, thisArg=UNDEF):
    for i in range(_alen(a)):
        _call_with_this(fn, thisArg, [_aget(a, i), i, a])
    return UNDEF
def _arr_filter(a, fn=UNDEF, thisArg=UNDEF):
    return [_aget(a, i) for i in range(_alen(a)) if js_truthy(_call_with_this(fn, thisArg, [_aget(a, i), i, a]))]
def _arr_some(a, fn=UNDEF, thisArg=UNDEF):
    for i in range(_alen(a)):
        if js_truthy(_call_with_this(fn, thisArg, [_aget(a, i), i, a])): return True
    return False
def _arr_every(a, fn=UNDEF, thisArg=UNDEF):
    for i in range(_alen(a)):
        if not js_truthy(_call_with_this(fn, thisArg, [_aget(a, i), i, a])): return False
    return True
def _arr_find(a, fn=UNDEF, thisArg=UNDEF):
    for i in range(_alen(a)):
        if js_truthy(_call_with_this(fn, thisArg, [_aget(a, i), i, a])): return _aget(a, i)
    return UNDEF
def _arr_findIndex(a, fn=UNDEF, thisArg=UNDEF):
    for i in range(_alen(a)):
        if js_truthy(_call_with_this(fn, thisArg, [_aget(a, i), i, a])): return i
    return -1
def _arr_reduce(a, fn=UNDEF, acc0=UNDEF):
    n = _alen(a)
    if n == 0 and acc0 is UNDEF: raise VMError('TypeError: Reduce of empty array with no initial value')
    if acc0 is UNDEF: acc = _aget(a, 0); start = 1
    else: acc = acc0; start = 0
    for i in range(start, n):
        acc = _call(fn, [acc, _aget(a, i), i, a])
    return acc
def _arr_reduceRight(a, fn=UNDEF, acc0=UNDEF):
    n = _alen(a)
    if n == 0 and acc0 is UNDEF: raise VMError('TypeError: Reduce of empty array with no initial value')
    if acc0 is UNDEF: acc = _aget(a, n - 1); rng = range(n - 2, -1, -1)
    else: acc = acc0; rng = range(n - 1, -1, -1)
    for i in rng: acc = _call(fn, [acc, _aget(a, i), i, a])
    return acc
def _arr_includes(a, v=UNDEF, fromIdx=0):
    n = _alen(a)
    st = int(js_to_num(fromIdx)) if fromIdx is not UNDEF else 0
    if st < 0: st = max(0, n + st)
    for i in range(st, n):
        x = _aget(a, i)
        if x is v or x == v: return True
        if isinstance(x, float) and isinstance(v, float) and x != x and v != v: return True
    return False
def _arr_lastIndexOf(a, v=UNDEF, fromIdx=UNDEF):
    n = _alen(a)
    st = (n - 1) if fromIdx is UNDEF else int(js_to_num(fromIdx))
    if st < 0: st += n
    for i in range(min(st, n - 1), -1, -1):
        x = _aget(a, i)
        if x is v or x == v: return i
    return -1
def _arr_reverse(a):
    if isinstance(a, JsArguments): a.items.reverse()
    else: a.reverse()
    return a
def _arr_sort(a, cmp=UNDEF):
    import functools
    if isinstance(a, JsArguments): lst = a.items[:]
    else: lst = a
    if cmp is UNDEF or cmp is None:
        lst.sort(key=lambda x: _tostr(x))
    else:
        lst.sort(key=functools.cmp_to_key(lambda x, y: int(js_to_num(_call(cmp, [x, y])))))
    if isinstance(a, JsArguments): a.items[:] = lst
    return a
def _arr_fill(a, v=UNDEF, start=0, end=UNDEF):
    n = _alen(a); s = int(start) if start is not UNDEF else 0; e = n if end is UNDEF else int(end)
    if s < 0: s += n
    if e < 0: e += n
    for i in range(max(0, s), min(n, e)): _aset(a, i, v)
    return a
def _arr_flat(a, depth=1):
    out = []
    def rec(lst, d):
        for x in lst:
            if isinstance(x, list) and d > 0: rec(x, d - 1)
            else: out.append(x)
    rec(_alist(a), int(depth) if depth is not UNDEF else 1)
    return out
def _arr_flatMap(a, fn=UNDEF, thisArg=UNDEF):
    out = []
    for i in range(_alen(a)):
        r = _call_with_this(fn, thisArg, [_aget(a, i), i, a])
        if isinstance(r, list): out.extend(r)
        else: out.append(r)
    return out
def _arr_at(a, i=0):
    n = _alen(a); i = int(js_to_num(i)) if i is not UNDEF else 0
    if i < 0: i += n
    return _aget(a, i) if 0 <= i < n else UNDEF
def _arr_toString(a):
    parts = []
    for i in range(_alen(a)):
        v = _aget(a, i)
        parts.append('' if v is UNDEF or v is None else _tostr(v))
    return ','.join(parts)
def _u16_units(s):
    b = s.encode('utf-16-le', 'surrogatepass')
    return [b[i] | (b[i + 1] << 8) for i in range(0, len(b), 2)]
def _u16_str(units):
    b = bytearray()
    for u in units:
        b.append(u & 0xFF); b.append((u >> 8) & 0xFF)
    return bytes(b).decode('utf-16-le', 'surrogatepass')
def _js_strlen(s): return len(s.encode('utf-16-le', 'surrogatepass')) >> 1
def _str_charCodeAt(s, i=0):
    i = int(js_to_num(i)) if not isinstance(i, bool) else 0
    u = _u16_units(s)
    return u[i] if 0 <= i < len(u) else float('nan')
def _str_charAt(s, i=0):
    i = int(js_to_num(i)) if not isinstance(i, bool) else 0
    u = _u16_units(s)
    return _u16_str([u[i]]) if 0 <= i < len(u) else ''
def _str_codePointAt(s, i=0):
    i = int(js_to_num(i)) if not isinstance(i, bool) else 0
    u = _u16_units(s)
    if not (0 <= i < len(u)): return UNDEF
    c = u[i]
    if 0xD800 <= c <= 0xDBFF and i + 1 < len(u) and 0xDC00 <= u[i + 1] <= 0xDFFF:
        return 0x10000 + ((c - 0xD800) << 10) + (u[i + 1] - 0xDC00)
    return c
def _str_at(s, i=0):
    i = int(js_to_num(i)) if not isinstance(i, bool) else 0
    u = _u16_units(s)
    if i < 0: i += len(u)
    return _u16_str([u[i]]) if 0 <= i < len(u) else UNDEF
def _str_substring(s, a=0, b=UNDEF):
    u = _u16_units(s); n = len(u); a = int(a)
    b = n if b is UNDEF else int(b)
    a = max(0, min(a, n)); b = max(0, min(b, n))
    if a > b: a, b = b, a
    return _u16_str(u[a:b])
def _str_substr(s, a=0, b=UNDEF):
    u = _u16_units(s); n = len(u); a = int(a)
    if a < 0: a = max(0, n + a)
    ln = n - a if b is UNDEF else int(b)
    return _u16_str(u[a:a + max(0, ln)])
def _str_slice(s, a=0, b=UNDEF):
    u = _u16_units(s); n = len(u); a = int(a)
    b = n if b is UNDEF else int(b)
    if a < 0: a += n
    if b < 0: b += n
    return _u16_str(u[max(0, a):max(0, b)])
def _str_indexOf(s, sub, start=0):
    u = _u16_units(s); v = _u16_units(str(sub)); st = int(js_to_num(start))
    if st < 0: st = 0
    if not v: return st if st <= len(u) else len(u)
    for i in range(st, len(u) - len(v) + 1):
        if u[i:i + len(v)] == v: return i
    return -1
def _str_lastIndexOf(s, sub, start=UNDEF):
    u = _u16_units(s); v = _u16_units(str(sub))
    st = len(u) if start is UNDEF else min(int(js_to_num(start)), len(u) - len(v))
    if st < 0: return -1
    for i in range(st, -1, -1):
        if u[i:i + len(v)] == v: return i
    return -1
def _str_toUpperCase(s): return s.upper()
def _str_toLowerCase(s): return s.lower()
def _str_split(s, sep=UNDEF, limit=UNDEF):
    if sep is UNDEF: parts = [s]
    elif sep == '': parts = [_u16_str([c]) for c in _u16_units(s)]
    else: parts = s.split(str(sep))
    return parts if limit is UNDEF else parts[:int(limit)]
def _str_concat(s, *a): return s + ''.join(str(x) for x in a)

_LIST_METHODS = {'push': _arr_push, 'pop': _arr_pop, 'shift': _arr_shift,
                 'unshift': _arr_unshift, 'slice': _arr_slice, 'join': _arr_join,
                 'indexOf': _arr_indexOf, 'splice': _arr_splice, 'concat': _arr_concat,
                 'map': _arr_map, 'forEach': _arr_foreach, 'filter': _arr_filter,
                 'some': _arr_some, 'every': _arr_every, 'find': _arr_find,
                 'findIndex': _arr_findIndex, 'reduce': _arr_reduce,
                 'reduceRight': _arr_reduceRight, 'includes': _arr_includes,
                 'lastIndexOf': _arr_lastIndexOf, 'reverse': _arr_reverse,
                 'sort': _arr_sort, 'fill': _arr_fill, 'flat': _arr_flat,
                 'flatMap': _arr_flatMap, 'at': _arr_at, 'toString': _arr_toString}
_STR_METHODS = {'charCodeAt': _str_charCodeAt, 'charAt': _str_charAt,
                'substring': _str_substring, 'substr': _str_substr,
                'codePointAt': _str_codePointAt, 'at': _str_at,
                'slice': _str_slice, 'indexOf': _str_indexOf,
                'toUpperCase': _str_toUpperCase, 'toLowerCase': _str_toLowerCase,
                'split': _str_split, 'concat': _str_concat}

def h119(c):
    o = c.EF[-2]; k = c.EF[-1]
    c.EF[-2] = js_get(o, k)
    c.EF.pop()

def h14(c):
    fn = c.EF[-3]
    c.EF[-3] = _call(fn, [c.EF[-2], c.EF[-1]], c)
    del c.EF[-2:]

def h3(c):
    c.EF[-1] = _call(c.EF[-1], [], c)

def h135(c, k):
    ptr = c.EF[-1]; state = c.EF[-2]
    c.EF[-2] = m(c.vm, k, int(ptr), int(state), c.M)
    c.EF.pop()

def h25(c, U, L):
    c.EF.append([]); c.EF.append(U); c.EF.append(G[L])



class JsFunctionProto:
    def __call__(self, *a): return UNDEF
FP = JsFunctionProto()
FP_OWN_KEYS = ['length', 'name', 'arguments', 'caller', 'constructor', 'apply', 'bind', 'call', 'toString']

class JSNative:
    def __init__(self, name, invoke):
        self.name = name; self.invoke = invoke
    def __repr__(self): return f'<native {self.name}>'
    def __call__(self, *a): raise VMError('native called without this: ' + self.name)

_METHOD_OBJ = {}
def _method_obj(kind, name, invoke):
    key = (kind, name)
    o = _METHOD_OBJ.get(key)
    if o is None:
        o = JSNative(name, invoke)
        _METHOD_OBJ[key] = o
    return o

class JsArguments:
    __slots__ = ('items', 'callee')
    def __init__(self, items=(), callee=UNDEF):
        self.items = list(items); self.callee = callee
    def __len__(self): return len(self.items)
    def __iter__(self): return iter(self.items)
    def __getitem__(self, i): return self.items[i]
    def __repr__(self): return f'<Arguments {len(self.items)}>'

def _alen(o):
    return len(o.items) if isinstance(o, JsArguments) else len(o)
def _aget(o, i):
    if isinstance(o, JsArguments): return o.items[i] if 0 <= i < len(o.items) else UNDEF
    return o[i]
def _aset(o, i, v):
    if isinstance(o, JsArguments):
        if 0 <= i < len(o.items): o.items[i] = v
        elif i == len(o.items): o.items.append(v)
        return
    o[i] = v
def _alist(o):
    return list(o.items) if isinstance(o, JsArguments) else list(o)

class JSBound:
    __slots__ = ('fn', 'thisArg', 'pre')
    def __init__(self, fn, thisArg, pre):
        self.fn = fn; self.thisArg = thisArg; self.pre = list(pre)
    def __repr__(self): return f'<bound {self.fn!r}>'

_CUR_H = [None]
_CALL_ERR_MSG = {
    37: 'k.EF[(k.EF.length - 2)][k.EF[(k.EF.length - 1)]] is not a function',
    38: 't[a] is not a function',
}
def _call_with_this(fn, this, args):
    if isinstance(fn, VMClosure):
        return fn(args, this)
    if isinstance(fn, JSBound):
        return _call_with_this(fn.fn, fn.thisArg, fn.pre + list(args))
    if isinstance(fn, JSNative):
        return fn.invoke(this, list(args))
    if isinstance(fn, HostObj) and fn.callable_ is not None:
        return fn.callable_(this, list(args))
    if callable(fn):
        return fn(*args)
    hh = _CUR_H[0]
    msg = _CALL_ERR_MSG.get(hh)
    if msg is None: msg = f'{fn!r} is not a function'
    raise VMError('TypeError: ' + msg)

def _nat_call_invoke(this, args):
    if not args: return _call_with_this(this, UNDEF, [])
    return _call_with_this(this, args[0], args[1:])
def _nat_apply_invoke(this, args):
    thisArg = args[0] if args else UNDEF
    arr = args[1] if len(args) > 1 else []
    if arr is UNDEF or arr is None: arr = []
    if not isinstance(arr, list):
        try: arr = list(arr)
        except Exception: arr = []
    return _call_with_this(this, thisArg, arr)
def _nat_bind_invoke(this, args):
    thisArg = args[0] if args else UNDEF
    return JSBound(this, thisArg, args[1:])
class JsError(dict):
    pass

def _mk_error(name, msg):
    m = '' if msg is UNDEF else _tostr(msg)
    e = JsError()
    e['name'] = name; e['message'] = m; e['stack'] = name + ': ' + m + '\n    at z (swa-common.js:1:1)'
    return e

def _nat_tostr_invoke(this, args):
    if isinstance(this, _QObj):
        return _QOBJ_SRC
    if len(args) == 1 and isinstance(args[0], _QObj):
        return _QOBJ_SRC
    if isinstance(this, JSNative) and this.name:
        return 'function ' + this.name + '() { [native code] }'
    if isinstance(this, JSBound):
        return 'function () { [native code] }'
    if isinstance(this, VMClosure):
        return 'function () { [native code] }'
    nm = getattr(this, 'name', None)
    if isinstance(nm, str) and nm:
        return 'function ' + nm + '() { [native code] }'
    return 'function () { [native code] }'

NAT_CALL = JSNative('call', _nat_call_invoke)
NAT_APPLY = JSNative('apply', _nat_apply_invoke)
NAT_BIND = JSNative('bind', _nat_bind_invoke)
NAT_TOSTR = JSNative('toString', _nat_tostr_invoke)
NAT_TOSTR_HOST = JSNative('toString', _nat_tostr_invoke)

def _call(fn, args, c=None):
    return _call_with_this(fn, UNDEF, args)

def xdecode_raw(key_s, val_s):
    h = LM(val_s); k = LM(key_s)
    n = (k[0] + h[0]) & 255
    return ''.join(chr(h[i] ^ k[i] ^ n) for i in range(1, len(h)))

def h63(c, q):
    key = c.EF[-1]
    z = f'{key},{q}'
    v = _j.get(z)
    if v is None:
        v = _j[z] = xdecode_raw(key, G[q])
    c.EF[-1] = v

def h138(c, O, o, U, L):
    h = c.EF[-1]; c.M.El(O, h)
    c.EF[-1] = o; c.EF.append(L); c.EF.append(U)

def h183(c, U):
    c.EF.append(G[U])


def _num(v): return js_to_num(v)
_SPECIAL_TAGS = {'Map': 'Map', 'Set': 'Set', 'WeakMap': 'WeakMap', 'WeakSet': 'WeakSet', 'Promise': 'Promise', 'DataView': 'DataView', 'SharedArrayBuffer': 'SharedArrayBuffer', 'Iterator': 'Iterator', 'FinalizationRegistry': 'FinalizationRegistry', 'WeakRef': 'WeakRef', 'Intl': 'Intl'}
def _tostr(v):
    if v is UNDEF: return 'undefined'
    if v is None: return 'null'
    if v is True: return 'true'
    if v is False: return 'false'
    if isinstance(v, float) and v.is_integer(): return str(int(v))
    if isinstance(v, JsError):
        nm = v.get('name', 'Error'); msg = v.get('message', '')
        return nm if not msg else nm + ': ' + msg
    if isinstance(v, WindowObj): return '[object global]'
    if isinstance(v, HostObj):
        if v.name.endswith('.instance'):
            base = v.name[:-9]
            if base in _SPECIAL_TAGS: return '[object ' + _SPECIAL_TAGS[base] + ']'
        return '[object Object]'
    if isinstance(v, JsArguments): return '[object Arguments]'
    if isinstance(v, JsTypedArray): return ','.join(_tostr(v.get(i)) for i in range(v.length))
    if isinstance(v, DateObj): return _date_local_str(v)
    if isinstance(v, RegExpObj): return '/' + v.pattern + '/' + (v.flags or '')
    if isinstance(v, list): return ','.join('' if x is UNDEF or x is None else _tostr(x) for x in v)
    if isinstance(v, dict): return '[object Object]'
    if callable(v) or isinstance(v, (JSNative, JSBound, VMClosure)):
        pv = _to_primitive(v, 'string')
        if isinstance(pv, str): return pv
        return _tostr(pv) if pv is not v else _nat_tostr_invoke(v, [])
    return str(v)
def _to_primitive(v, hint='default'):
    if v is UNDEF or v is None or isinstance(v, (bool, int, float, str)): return v
    if isinstance(v, DateObj) and hint == 'default': hint = 'string'
    order = ('toString', 'valueOf') if hint == 'string' else ('valueOf', 'toString')
    for nm in order:
        f = js_get(v, nm)
        if f is not UNDEF and f is not None and (isinstance(f, (VMClosure, JSNative, JSBound)) or callable(f)):
            r = _call_with_this(f, v, [])
            if r is UNDEF or r is None or isinstance(r, (bool, int, float, str)): return r
    raise VMError('TypeError: Cannot convert object to primitive value')
def _jsadd(a, b):
    pa = _to_primitive(a, 'default')
    pb = _to_primitive(b, 'default')
    if isinstance(pa, str) or isinstance(pb, str): return _tostr(pa) + _tostr(pb)
    return _num(pa) + _num(pb)
def _int32(v):
    x = int(_num(v)) & 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x
def _uint32(v): return int(_num(v)) & 0xFFFFFFFF

def _jseq(a, b):
    if a is UNDEF or a is None or b is UNDEF or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    return a is b

def _jeq(a, b):
    if a is b: return True
    if (a is None or a is UNDEF) or (b is None or b is UNDEF):
        return (a is None or a is UNDEF) and (b is None or b is UNDEF)
    if isinstance(a, bool): return _jeq(_num(a), b)
    if isinstance(b, bool): return _jeq(a, _num(b))
    if isinstance(a, (int, float)) and isinstance(b, (int, float, str)):
        try:
            na = _num(a); nb = _num(b)
            return not (na != na or nb != nb) and na == nb
        except Exception: return False
    if isinstance(b, (int, float)) and isinstance(a, (int, float, str)):
        try:
            na = _num(a); nb = _num(b)
            return not (na != na or nb != nb) and na == nb
        except Exception: return False
    if isinstance(a, str) and isinstance(b, str): return a == b
    if not isinstance(a, (type(None), bool, int, float, str)) and a is not UNDEF:
        try: pa = _to_primitive(a, 'default')
        except Exception: pa = a
        if pa is not a: return _jeq(pa, b)
    if not isinstance(b, (type(None), bool, int, float, str)) and b is not UNDEF:
        try: pb = _to_primitive(b, 'default')
        except Exception: pb = b
        if pb is not b: return _jeq(a, pb)
    return a is b

def _jsdiv(a, b):
    a = js_to_num(a); b = js_to_num(b)
    if b == 0:
        if a != a or a == 0: return float('nan')
        return float('inf') if (a > 0) == (math.copysign(1.0, b) > 0) else float('-inf')
    try: return a / b
    except Exception: return float('nan')
def h2(c):
    c.EF[-2] = _jsdiv(c.EF[-2], c.EF[-1]); c.EF.pop()
def h5(c):
    c.EF[-2] = _num(c.EF[-2]) <= _num(c.EF[-1]); c.EF.pop()
def h16(c):
    c.EF[-2] = _jsadd(c.EF[-2], c.EF[-1]); c.EF.pop()
def h20(c):
    c.EF[-2] = _int32(c.EF[-2]) >> (_uint32(c.EF[-1]) & 31); c.EF.pop()
def h21(c, k):
    c.EF[-1] = not js_truthy(c.M.J(k))
def h38(c):
    c.EF[-1] = ~_int32(c.EF[-1])
def h53(c):
    c.EF[-2] = _jsadd(c.EF[-2], c.EF[-1]); c.EF.pop()
def h56(c):
    c.EF[-2] = _jsadd(c.EF[-2], c.EF[-1]); c.EF.pop()
def h61(c):
    c.EF[-2] = _int32(_int32(c.EF[-2]) << (_uint32(c.EF[-1]) & 31)); c.EF.pop()
def h106(c, U, L):
    c.EF.append(_uint32(c.M.J(U)) >> (_uint32(L) & 31))
def h114(c):
    c.EF[-2] = _uint32(c.EF[-2]) >> (_uint32(c.EF[-1]) & 31); c.EF.pop()
def h121(c):
    c.EF[-2] = _int32(_int32(c.EF[-2]) | _int32(c.EF[-1])); c.EF.pop()
def h123(c):
    c.EF[-2] = _int32(_int32(c.EF[-2]) & _int32(c.EF[-1])); c.EF.pop()
def h126(c):
    c.EF[-2] = _int32(_int32(c.EF[-2]) ^ _int32(c.EF[-1])); c.EF.pop()
def h157(c):
    c.EF[-2] = _num(c.EF[-2]) * _num(c.EF[-1]); c.EF.pop()
def h159(c):
    c.EF[-1] = -_num(c.EF[-1])
def h165(c):
    import math as _m
    a = _num(c.EF[-2]); b = _num(c.EF[-1])
    c.EF[-2] = _m.fmod(a, b) if b != 0 else float('nan'); c.EF.pop()
def h170(c):
    c.EF[-2] = not _jseq(c.EF[-2], c.EF[-1]); c.EF.pop()
def h181(c):
    c.EF[-2] = not _jeq(c.EF[-2], c.EF[-1]); c.EF.pop()
def h198(c):
    c.EF[-2] = _jeq(c.EF[-2], c.EF[-1]); c.EF.pop()
def h101(c):
    c.EF[-2] = _num(c.EF[-2]) >= _num(c.EF[-1]); c.EF.pop()
def h185(c):
    c.EF[-2] = _num(c.EF[-2]) < _num(c.EF[-1]); c.EF.pop()
def h200(c):
    c.EF[-2] = _num(c.EF[-2]) > _num(c.EF[-1]); c.EF.pop()
def h196(c):
    c.EF[-1] = not js_truthy(c.EF[-1])
def h104(c):
    c.EF.append(c.EI)
def h184(c):
    c.EF.append(c.Eb)
def h178(c):
    c.EF.append(c.EF[-1])
def h164(c, k):
    c.M.El(k, c.EF[-1]); c.EF.pop()
def h160(c, k):
    c.M.El(k, c.EF[-1]); c.EF.pop()
def h124(c, k):
    c.EF.append(c.M.J(k))
def h140(c, k):
    c.EF.append(c.M.J(k))
def h183(c, k):
    c.EF.append(G[k])
def h163(c, R, b):
    d = c.M.J(R); c.M.El(b, d); c.EF.append(d)
def h187(c, U, L):
    c.EF.append(_num(c.M.J(U)) < _num(c.M.J(L)))
def h81(c, U, L):
    b = c.EF[-1]; c.M.El(U, b); d = c.EF[-2]; c.EF[-2] = _num(d) >= _num(L); c.EF.pop()
def h11(c, R):
    b = c.EF[-2]; d = c.EF[-1]; Q = _int32(b) ^ _int32(d); c.M.El(R, Q); c.EF[-2] = Q; c.EF.pop()
def h19(c, n, h, R):
    b = c.EF[-1]; c.M.El(n, b); c.M.El(R, h); c.EF.pop()
def h49(c, o, z, n):
    h = c.EF[-1]; c.M.El(o, h); R = c.EF[-2]; c.M.El(z, R); b = c.EF[-3]; c.M.El(n, b); del c.EF[-3:]
def h55(c, h, R):
    b = c.EF[-1]; c.M.El(R, _int32(b) | _int32(h)); c.EF.pop()
def h57(c, o, z):
    n = c.EF[-2]; h = c.EF[-1]; R = _int32(n) & _int32(h); b = c.M.J(o)
    c.EF[-2] = R; c.EF[-1] = b; c.EF.append(z)
def h40(c, n, h):
    R = c.EF[-2]; b = c.EF[-1]; d = _int32(R) | _int32(b); c.M.El(n, d); c.EF[-2] = c.M.J(h); c.EF.pop()
def h83(c, h, R):
    b = c.EF[-1]; c.M.El(h, b); c.M.El(R, []); c.EF.pop()
def h84(c, h, R):
    b = c.EF[-1]; c.M.El(h, b); c.EF[-1] = b; c.EF.append(R)
def h29(c, h, R):
    c.EF.append(h); c.EF.append([]); c.EF.append(R)
def h34(c, n, h):
    R = c.EF[-1]; c.M.El(n, R); c.EF[-1] = []; c.EF.append(h)
def h60(c, h, R):
    c.EF.append([]); c.EF.append(h); c.EF.append(R)
def h144(c, h, R):
    c.EF.append([]); c.EF.append(h); c.EF.append(c.M.J(R))
def h25(c, h, R):
    c.EF.append([]); c.EF.append(h); c.EF.append(G[R])
def h191(c, R, b):
    c.M.El(R, []); c.EF.append(c.M.J(b))
def h94(c, b):
    d = c.EF[-1]; c.M.El(b, d); c.EF.append(d)
def h143(c, n, h):
    R = c.EF[-1]; c.M.El(n, R); c.EF[-1] = None; c.EF.append(c.M.J(h))
def h173(c, R, b):
    d = c.EF[-1]; c.M.El(R, d); c.M.El(b, d); c.EF.pop()
def h177(c, z, n, h):
    R = c.EF[-1]; c.M.El(z, R); c.EF[-1] = n; c.EF.append(c.M.J(h))
def h155(c, k):
    del c.EF[k:]
def h26(c, b):
    d = c.EF[-1]; c.M.El(b, d); c.EF[-1] = (d is None or d is UNDEF)
def h46(c, b):
    d = c.M.J(b); c.EF.append(not (d is None or d is UNDEF))
def h90(c, b):
    Q = c.M.J(b); c.EF.append(not _jseq(Q, None))
def h41(c, h, R):
    b = c.M.J(h); c.EF.append(b); c.EF.append(_jseq(b, G[R]))
def _typeof(v):
    if v is UNDEF: return 'undefined'
    if isinstance(v, _QObj): return 'function'
    if v is None: return 'object'
    if isinstance(v, bool): return 'boolean'
    if isinstance(v, (int, float)): return 'number'
    if isinstance(v, str): return 'string'
    if callable(v): return 'function'
    return 'object'
def h31(c, h, R):
    hh = G[h]; b = c.M.J(R); c.EF.append(hh); c.EF.append(_typeof(b))
def h80(c):
    c.EF[-1] = _typeof(c.EF[-1])
def h9(c, k):
    name = G[k]
    if name in HOST and HOST[name] is not None:
        c.EF.append(_typeof(HOST[name]))
    elif isinstance(WIN.attrs.get(name, None), object) and name in WIN.attrs:
        c.EF.append(_typeof(WIN.attrs[name]))
    else:
        c.EF.append('undefined')
def h74(c, n, h):
    R = c.EF[-2]; b = c.EF[-1]; d = js_get(R, b); c.M.El(n, d); c.EF[-2] = c.M.J(h); c.EF.pop()
def h110(c, n, h):
    b = c.M.J(n); R = c.EF[-1]; d = js_get(R, b); c.M.El(h, d); c.EF.pop()
def h146(c, h, R):
    b = c.EF[-1]; d = js_get(b, h); c.M.El(R, d); c.EF.pop()
def h186(c, o, z):
    n = c.EF[-2]; h = c.EF[-1]; R = js_get(n, h); b = c.M.J(o)
    c.EF[-2] = R; c.EF[-1] = b; c.EF.append(z)
def h39(c, o, z):
    n = c.EF[-2]; h = c.EF[-1]; R = js_get(n, h); b = c.M.J(o)
    c.EF[-2] = R; c.EF[-1] = b; c.EF.append(c.M.J(z))
def h194(c, z, n, h):
    R = c.EF[-1]; c.M.El(z, R); c.EF[-1] = G[n]; c.EF.append(c.M.J(h))
def h192(c, h, R):
    b = c.M.J(h); c.EF[-1] = b; c.EF.append(b); c.EF.append(G[R])
def h22(c, h, R):
    b = c.M.J(h); c.EF[-1] = b; c.EF.append(R)
def h78(c, h, R):
    b = c.M.J(h); c.EF[-1] = b; c.EF.append(c.M.J(R))
def h129(c, z, n, h):
    R = c.M.J(z); c.EF[-1] = R; c.EF.append(h); c.EF.append(n)
def h151(c, Q, U, L):
    c.EF.extend([Q, U, L])
def h111(c, z, n, h):
    R = c.M.J(z); c.EF.append(R); c.EF.append(n); c.EF.append(c.M.J(h))
def h152(c, o, z, n):
    h = c.M.J(o); R = c.M.J(z); c.EF.append(h); c.EF.append(R); c.EF.append(G[n])
def h147(c, o, z, n):
    h = c.M.J(o); R = c.M.J(z); c.EF.append(h); c.EF.append(R); c.EF.append(G[n])
def h162(c, q, O, o, z):
    n = c.M.J(q); h = c.M.J(O); c.EF.extend([n, h, o, z])
def h10(c, q, O, o, z):
    n = c.EF[-1]; c.M.El(q, n); h = c.M.J(O); c.EF[-1] = h; c.EF.append(z); c.EF.append(o)
def h42(c, q, O, o, z):
    n = c.M.J(q); c.M.El(O, n); h = c.M.J(o); c.EF.append(h); c.EF.append(c.M.J(z))
def h28(c, z, n, h):
    R = c.EF[-1]; b = _jsadd(R, z); c.M.El(n, b); c.EF[-1] = c.M.J(h)
def h30(c, R, b):
    d = c.M.J(R); c.EF.append(_jsadd(d, b))
def h167(c, o, z, n):
    h = c.EF[-1]; c.M.El(o, h); R = c.M.J(z); c.EF[-1] = R; c.EF.append(c.M.J(n))
def h182(c, Q, U, L):
    c.M.El(U, Q); c.EF.append(c.M.J(L))
def h169(c, h, R):
    b = c.M.J(h); d = c.M.J(R); c.EF.append(js_get(b, d))
def h107(c, U, L):
    n = G[U]; h = G[L]; R = c.EF[-1]; b = js_get(R, n); c.EF[-1] = b; c.EF.append(h)
def h12(c, L):
    R = G[L]; b = c.EF[-1]; d = js_get(b, R); c.EF[-1] = d; c.EF.append(d)
def h118(c, h, L):
    R = G[L]; b = c.EF[-1]; c.M.El(h, b); d = c.EF[-2]; c.EF[-2] = js_get(d, R); c.EF.pop()
def h43(c, U, h):
    n = G[U]; R = c.EF[-1]; b = js_get(R, n); c.EF[-1] = R; c.EF.append(b); c.EF.append(c.M.J(h))
def h98(c, R, b):
    d = c.M.J(R); c.EF.append(js_get(d, b))


# ---------------- host globals (Ld) ----------------
class HostObj:
    def __init__(self, name, attrs=None, callable_=None):
        self.name = name; self.attrs = attrs or {}; self.callable_ = callable_
    def __repr__(self): return f'<HostObj {self.name}>'

HOST_ACCESS = []
class WindowObj:
    def __init__(self): self.attrs = {}
    def __repr__(self): return '<Window>'
WIN = WindowObj()
WIN_OWN_KEYS = ["Object", "Function", "Array", "Number", "parseFloat", "parseInt", "Infinity", "NaN", "undefined", "Boolean", "String", "Symbol", "Date", "Promise", "RegExp", "Error", "AggregateError", "EvalError", "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError", "globalThis", "JSON", "Math", "Intl", "ArrayBuffer", "Atomics", "Uint8Array", "Int8Array", "Uint16Array", "Int16Array", "Uint32Array", "Int32Array", "BigUint64Array", "BigInt64Array", "Uint8ClampedArray", "Float32Array", "Float64Array", "DataView", "Map", "BigInt", "Set", "Iterator", "WeakMap", "WeakSet", "Proxy", "Reflect", "FinalizationRegistry", "WeakRef", "decodeURI", "decodeURIComponent", "encodeURI", "encodeURIComponent", "escape", "unescape", "eval", "isFinite", "isNaN", "console", "SuppressedError", "DisposableStack", "AsyncDisposableStack", "Float16Array", "SharedArrayBuffer", "WebAssembly", "fetch", "document", "location", "navigator", "screen", "innerWidth", "innerHeight", "outerWidth", "outerHeight", "devicePixelRatio", "XMLHttpRequest", "Worker", "SharedWorker", "TextEncoder", "TextDecoder", "URL", "Blob", "crypto", "performance", "setTimeout", "clearTimeout", "setInterval", "clearInterval", "addEventListener", "removeEventListener", "dispatchEvent", "requestAnimationFrame", "cancelAnimationFrame", "queueMicrotask", "matchMedia", "getComputedStyle", "atob", "btoa", "history", "localStorage", "sessionStorage", "Event", "CustomEvent", "MutationObserver", "Image", "CSS", "Request", "Headers", "Node", "Element", "HTMLElement", "HTMLIFrameElement", "HTMLAnchorElement", "HTMLAreaElement", "HTMLInputElement", "HTMLFormElement", "HTMLScriptElement", "HTMLCanvasElement", "HTMLImageElement", "HTMLMediaElement", "HTMLVideoElement", "HTMLAudioElement", "HTMLDivElement", "HTMLBodyElement", "HTMLDocument", "HTMLHtmlElement", "HTMLLinkElement", "HTMLMetaElement", "HTMLSelectElement", "HTMLTextAreaElement", "HTMLButtonElement", "HTMLStyleElement", "HTMLTableElement", "SVGElement", "SVGUseElement", "SVGTextPathElement", "SVGComponentTransferFunctionElement", "SVGGradientElement", "SVGPathSeg", "SVGFECompositeElement", "SVGFEBlendElement", "SVGFETurbulenceElement", "SVGFEMorphologyElement", "SVGFEDisplacementMapElement", "SVGFEGaussianBlurElement", "SVGPreserveAspectRatio", "SVGTransform", "SVGLength", "SVGLengthList", "SVGViewElement", "SVGNumber", "SVGAnimatedString", "SVGSVGElement", "CanvasRenderingContext2D", "WebGLRenderingContext", "WebGL2RenderingContext", "WebGLDebugRendererInfo", "WebGLDebugShaders", "WebGLBuffer", "WebGLProgram", "WebGLShader", "WebGLTexture", "WebGLUniformLocation", "WebGLActiveInfo", "WebGLRenderbuffer", "WebGLFramebuffer", "AudioContext", "OfflineAudioContext", "OffscreenCanvas", "ImageData", "Path2D", "PerformanceObserver", "ResizeObserver", "IntersectionObserver", "WebSocket", "MessageChannel", "BroadcastChannel", "IDBFactory", "IDBDatabase", "IDBOpenDBRequest", "IDBTransaction", "IDBRequest", "IDBKeyRange", "Storage", "DOMException", "NodeFilter", "CSSPrimitiveValue", "CSSStyleDeclaration", "CSSStyleRule", "CSSStyleSheet", "CSSRule", "FontFace", "FontFaceSet", "FileReader", "File", "MediaQueryList", "BatteryManager", "NetworkInformation", "Geolocation", "PaymentRequest", "Credential", "PublicKeyCredential", "NavigatorUAData", "Document", "Window", "Screen", "Navigator", "Location", "History", "Performance", "Crypto", "WindowEventHandlers", "DocumentFragment", "ShadowRoot", "XMLDocument", "HTMLCollection", "NodeList", "Attr", "CharacterData", "Text", "Comment", "ProcessingInstruction", "DocumentType", "HTMLUnknownElement", "HTMLSlotElement", "CSSImportRule", "CSSMediaRule", "CSSFontFaceRule", "CSSKeyframesRule", "CSSNamespaceRule", "CSSPageRule", "CSSConditionRule", "CSSSupportsRule", "MediaList", "Plugin", "PluginArray", "MimeType", "MimeTypeArray", "GeolocationCoordinates", "GeolocationPosition", "GeolocationPositionError", "PushManager", "Notification", "MediaDevices", "MediaStream", "RTCPeerConnection", "SpeechSynthesis", "SpeechSynthesisVoice", "WebAssembly.Module", "window", "self", "top", "parent", "frames", "__tr"]
WIN_OWN_KEYS_SET = set(WIN_OWN_KEYS)
DOM_CLASSES = set(['Attr', 'AudioContext', 'BatteryManager', 'Blob', 'BroadcastChannel', 'CSSConditionRule', 'CSSFontFaceRule', 'CSSImportRule', 'CSSKeyframesRule', 'CSSMediaRule', 'CSSNamespaceRule', 'CSSPageRule', 'CSSPrimitiveValue', 'CSSRule', 'CSSStyleDeclaration', 'CSSStyleRule', 'CSSStyleSheet', 'CSSSupportsRule', 'CanvasRenderingContext2D', 'CharacterData', 'Comment', 'Credential', 'Crypto', 'DOMException', 'Document', 'DocumentFragment', 'DocumentType', 'Element', 'File', 'FileReader', 'FontFace', 'FontFaceSet', 'Geolocation', 'GeolocationCoordinates', 'GeolocationPosition', 'GeolocationPositionError', 'HTMLAnchorElement', 'HTMLAreaElement', 'HTMLAudioElement', 'HTMLBodyElement', 'HTMLButtonElement', 'HTMLCanvasElement', 'HTMLCollection', 'HTMLDivElement', 'HTMLDocument', 'HTMLElement', 'HTMLFormElement', 'HTMLHtmlElement', 'HTMLIFrameElement', 'HTMLImageElement', 'HTMLInputElement', 'HTMLLinkElement', 'HTMLMediaElement', 'HTMLMetaElement', 'HTMLScriptElement', 'HTMLSelectElement', 'HTMLSlotElement', 'HTMLStyleElement', 'HTMLTableElement', 'HTMLTextAreaElement', 'HTMLUnknownElement', 'HTMLVideoElement', 'History', 'IDBDatabase', 'IDBFactory', 'IDBKeyRange', 'IDBOpenDBRequest', 'IDBRequest', 'IDBTransaction', 'ImageData', 'IntersectionObserver', 'Location', 'MediaDevices', 'MediaList', 'MediaQueryList', 'MediaStream', 'MessageChannel', 'MimeType', 'MimeTypeArray', 'MutationObserver', 'Navigator', 'NavigatorUAData', 'NetworkInformation', 'Node', 'NodeFilter', 'NodeList', 'Notification', 'OfflineAudioContext', 'OffscreenCanvas', 'Path2D', 'PaymentRequest', 'Performance', 'PerformanceObserver', 'Plugin', 'PluginArray', 'ProcessingInstruction', 'PublicKeyCredential', 'PushManager', 'RTCPeerConnection', 'ResizeObserver', 'SVGAnimatedString', 'SVGComponentTransferFunctionElement', 'SVGElement', 'SVGFEBlendElement', 'SVGFECompositeElement', 'SVGFEDisplacementMapElement', 'SVGFEGaussianBlurElement', 'SVGFEMorphologyElement', 'SVGFETurbulenceElement', 'SVGGradientElement', 'SVGLength', 'SVGLengthList', 'SVGNumber', 'SVGPathSeg', 'SVGPreserveAspectRatio', 'SVGSVGElement', 'SVGTextPathElement', 'SVGTransform', 'SVGUseElement', 'SVGViewElement', 'Screen', 'ShadowRoot', 'SpeechSynthesis', 'SpeechSynthesisVoice', 'Storage', 'Text', 'WebAssembly', 'WebAssembly.Module', 'WebGL2RenderingContext', 'WebGLActiveInfo', 'WebGLBuffer', 'WebGLDebugRendererInfo', 'WebGLDebugShaders', 'WebGLFramebuffer', 'WebGLProgram', 'WebGLRenderbuffer', 'WebGLRenderingContext', 'WebGLShader', 'WebGLTexture', 'WebGLUniformLocation', 'WebSocket', 'Window', 'WindowEventHandlers', 'XMLDocument'])

class JsMath:
    pass
def _math_unary(fn):
    def call(x=float('nan')):
        try: return float(fn(js_to_num(x)))
        except (ValueError, OverflowError): return float('nan')
    return call
def _math_fround(x=float('nan')):
    v = js_to_num(x)
    try: return struct.unpack('<f', struct.pack('<f', v))[0]
    except (OverflowError, ValueError): return float('inf') if v > 0 else float('-inf')
def _math_min(*a):
    xs = [js_to_num(x) for x in a]
    if not xs: return float('inf')
    if any(x != x for x in xs): return float('nan')
    return min(xs)
def _math_max(*a):
    xs = [js_to_num(x) for x in a]
    if not xs: return float('-inf')
    if any(x != x for x in xs): return float('nan')
    return max(xs)
def _math_round(x=float('nan')):
    v = js_to_num(x)
    if v != v or v in (float('inf'), float('-inf')): return v
    return float(math.floor(v + 0.5))
def _math_imul(a=0, b=0):
    return _int32((_int32(a) * _int32(b)) & 0xFFFFFFFF)
def _math_atan2(y=float('nan'), x=float('nan')):
    return math.atan2(js_to_num(y), js_to_num(x))
def _math_pow(a=float('nan'), b=float('nan')):
    try: return float(js_to_num(a) ** js_to_num(b))
    except (ValueError, OverflowError, ZeroDivisionError): return float('nan')
_MATH_RAW = {
    'floor': lambda x=0: float(math.floor(js_to_num(x))) if js_to_num(x) == js_to_num(x) and abs(js_to_num(x)) != float('inf') else js_to_num(x),
    'ceil': lambda x=0: float(math.ceil(js_to_num(x))) if js_to_num(x) == js_to_num(x) and abs(js_to_num(x)) != float('inf') else js_to_num(x),
    'round': _math_round,
    'trunc': lambda x=0: float(math.trunc(js_to_num(x))) if js_to_num(x) == js_to_num(x) and abs(js_to_num(x)) != float('inf') else js_to_num(x),
    'fround': _math_fround,
    'sign': lambda x=0: (js_to_num(x) if js_to_num(x) != js_to_num(x) else (0.0 if js_to_num(x) == 0 else (1.0 if js_to_num(x) > 0 else -1.0))),
    'min': _math_min,
    'max': _math_max,
    'abs': lambda x=0: abs(js_to_num(x)),
    'pow': _math_pow,
    'sqrt': _math_unary(math.sqrt),
    'cbrt': lambda x=0: (math.copysign(abs(js_to_num(x)) ** (1.0/3.0), js_to_num(x)) if js_to_num(x) == js_to_num(x) else float('nan')),
    'exp': _math_unary(math.exp),
    'expm1': _math_unary(math.expm1),
    'log': _math_unary(math.log),
    'log1p': _math_unary(math.log1p),
    'log2': _math_unary(math.log2),
    'log10': _math_unary(math.log10),
    'sin': _math_unary(math.sin),
    'cos': _math_unary(math.cos),
    'tan': _math_unary(math.tan),
    'asin': _math_unary(math.asin),
    'acos': _math_unary(math.acos),
    'atan': _math_unary(math.atan),
    'atan2': _math_atan2,
    'sinh': _math_unary(math.sinh),
    'cosh': _math_unary(math.cosh),
    'tanh': _math_unary(math.tanh),
    'asinh': _math_unary(math.asinh),
    'acosh': _math_unary(math.acosh),
    'atanh': _math_unary(math.atanh),
    'hypot': lambda *a: math.hypot(*[js_to_num(x) for x in a]),
    'clz32': lambda x=0: float(32 - _uint32(x).bit_length()) if _uint32(x) else 32.0,
    'imul': _math_imul,
    'random': lambda: 0.5,
    'PI': math.pi, 'E': math.e, 'LN2': math.log(2), 'LN10': math.log(10),
    'LOG2E': 1.0 / math.log(2), 'LOG10E': 1.0 / math.log(10),
    'SQRT1_2': math.sqrt(0.5), 'SQRT2': math.sqrt(2),
}

def _math_f16round(x=float('nan')):
    v = js_to_num(x)
    try: return struct.unpack('<e', struct.pack('<e', v))[0]
    except (OverflowError, ValueError):
        if v != v: return float('nan')
        return float('inf') if v > 0 else float('-inf')
def _math_fn(name, fn):
    return JSNative(name, lambda this, a, _f=fn: _f(*a))
_MATH_ORDER_FN = ["abs","acos","acosh","asin","asinh","atan","atanh","atan2","ceil","cbrt","expm1","clz32","cos","cosh","exp","floor","fround","hypot","imul","log","log1p","log2","log10","max","min","pow","random","round","sign","sin","sinh","sqrt","tan","tanh","trunc"]
_MATH_ORDER_CONST = ["E","LN10","LN2","LOG10E","LOG2E","PI","SQRT1_2","SQRT2"]
_MATH_RAW['f16round'] = _math_f16round
MATH = {}
for _n in _MATH_ORDER_FN:
    MATH[_n] = _math_fn(_n, _MATH_RAW[_n])
for _n in _MATH_ORDER_CONST:
    MATH[_n] = _MATH_RAW[_n]
MATH['f16round'] = _math_fn('f16round', _MATH_RAW['f16round'])
def _json_str_ser(x, stack=None):
    # returns JS JSON.stringify JSON text for value, or UNDEF if value is not serializable (undefined/function/symbol)
    if x is UNDEF: return UNDEF
    if isinstance(x, float) and x != x: return 'null'
    # toJSON (Date etc. handled below; general objects with toJSON)
    if isinstance(x, DateObj):
        if x.ms != x.ms: return 'null'
        return json.dumps(_date_iso(x), ensure_ascii=False)
    if isinstance(x, (VMClosure, JSNative, JSBound, JsCtor, JsEventCtor, JsFunctionCtor, JsArrayCtor, JsStringCtorT, JsNumberCtorT, JsRegExpCtorT, JsTypedArrayCtor, JsArrayBufferCtor, JsObjectCtor, JsDateCtor)) or callable(x):
        return UNDEF
    if x is None: return 'null'
    if x is True: return 'true'
    if x is False: return 'false'
    if isinstance(x, (int, float)):
        fx = float(x)
        if fx != fx or fx in (float('inf'), float('-inf')): return 'null'
        if fx == 0: return '0'
        if fx == int(fx) and abs(fx) < 1e21: return str(int(fx))
        return _tostr(fx)
    if isinstance(x, str): return json.dumps(x, ensure_ascii=False)
    if isinstance(x, list):
        parts = []
        for e in x:
            r = _json_str_ser(e)
            parts.append('null' if r is UNDEF else r)
        return '[' + ','.join(parts) + ']'
    if isinstance(x, JsArguments):
        d = {str(i): e for i, e in enumerate(x.items)}
        return _json_str_ser(d)
    if isinstance(x, dict):
        kv = []
        for k, val in x.items():
            if k == '__proto__': continue
            if isinstance(val, Accessor):
                val = _call_with_this(val.get, x, []) if val.get not in (UNDEF, None) else UNDEF
            if isinstance(val, (VMClosure, JSNative, JSBound)) or callable(val): continue
            r = _json_str_ser(val)
            if r is UNDEF: continue
            kv.append(json.dumps(str(k), ensure_ascii=False) + ':' + r)
        return '{' + ','.join(kv) + '}'
    if isinstance(x, HostObj):
        return _json_str_ser(dict(x.attrs))
    return 'null'

def _json_stringify(v, *a):
    r = _json_str_ser(v)
    return UNDEF if r is UNDEF else r

JSON_OBJ = {
    'parse': lambda s, *a: json.loads(s),
    'stringify': _json_stringify,
}
def _to_plain(v):
    if v is UNDEF: return None
    if isinstance(v, dict): return {str(k): _to_plain(x) for k, x in v.items()}
    if isinstance(v, list): return [_to_plain(x) for x in v]
    if isinstance(v, JsArguments): return {str(i): _to_plain(x) for i, x in enumerate(v.items)}
    return v

class NullProtoDict(dict):
    pass

def _req_obj(o):
    if o is UNDEF or o is None:
        raise VMError('TypeError: Cannot convert undefined or null to object')
    return o
def _obj_hasOwn(o, k):
    _req_obj(o)
    if isinstance(o, JsTypedArray):
        i = _num_index(k)
        return i is not None and i < o.length
    if isinstance(o, HostObj): return k in o.attrs
    if isinstance(o, WindowObj): return (k in WIN_OWN_KEYS_SET) or (k in o.attrs) or (k in HOST and HOST[k] is not None) or (isinstance(k, str) and k in DOM_CLASSES)
    if isinstance(o, dict): return k in o and k != '__proto__'
    if isinstance(o, JsArguments):
        i = _num_index(k)
        if i is not None: return i < len(o.items)
        return k in ('length', 'callee')
    if isinstance(o, list): return str(k) == str(int(k)) and int(k) < len(o) if str(k).lstrip('-').isdigit() else (k == 'length')
    if isinstance(o, str): return k == 'length' or (str(k).isdigit() and int(k) < len(o))
    if isinstance(o, (JsCtor, JsEventCtor, JsFunctionCtor, JsArrayCtor, JsStringCtorT, JsNumberCtorT, JsRegExpCtorT, JsTypedArrayCtor, JsArrayBufferCtor, JsObjectCtor, VMClosure)):
        if hasattr(o, 'attrs') and k in o.attrs: return True
        return k in ('prototype', 'length', 'name')
    if o is FP:
        return k in FP_OWN_KEYS or k in getattr(o, '__dict__', {})
    if isinstance(o, (JSNative, JSBound)) or callable(o):
        if hasattr(o, 'attrs') and k in o.attrs: return True
        return k in ('length', 'name')
    return False
def _obj_keys(o):
    _req_obj(o)
    if isinstance(o, JsTypedArray): return [str(i) for i in range(o.length)]
    if isinstance(o, HostObj): return list(o.attrs.keys())
    if isinstance(o, (dict,)): return [k for k in o.keys() if k != '__proto__']
    if isinstance(o, JsArguments): return [str(i) for i in range(len(o.items))]
    if isinstance(o, list): return list(range(len(o)))
    if isinstance(o, str): return list(range(len(o)))
    if isinstance(o, WindowObj):
        out = list(WIN_OWN_KEYS)
        for kk in o.attrs.keys():
            if kk not in WIN_OWN_KEYS_SET: out.append(kk)
        return out
    if isinstance(o, (JsCtor, JsEventCtor, JsFunctionCtor, JsArrayCtor, JsStringCtorT, JsNumberCtorT, JsRegExpCtorT, JsTypedArrayCtor, JsArrayBufferCtor, JsObjectCtor, VMClosure)):
        keys = ['length', 'name', 'prototype']
        if isinstance(o, JsObjectCtor):
            keys += [kk for kk in OBJ_METHODS.keys() if kk not in keys]
        return keys
    if o is FP: return list(FP_OWN_KEYS)
    if isinstance(o, (JSNative, JSBound)) or callable(o): return ['length', 'name']
    return []
def _obj_assign(t, *srcs):
    for src in srcs:
        if isinstance(src, dict):
            for k, v in src.items(): js_set(t, k, v)
        elif isinstance(src, WindowObj):
            for k, v in src.attrs.items(): js_set(t, k, v)
    return t
def _obj_defineProperty(o, k, desc):
    d = desc if isinstance(desc, dict) else {}
    is_acc = ('get' in d) or ('set' in d)
    if isinstance(o, dict) and is_acc:
        o[k] = Accessor(d.get('get', UNDEF), d.get('set', UNDEF)); return o
    if is_acc and hasattr(o, 'attrs') and isinstance(o.attrs, dict):
        o.attrs[k] = Accessor(d.get('get', UNDEF), d.get('set', UNDEF)); return o
    if 'value' in d:
        js_set(o, k, d['value']); return o
    # attribute-only descriptor (e.g. {writable:false}): keep existing value
    if isinstance(o, VMClosure) or hasattr(o, 'attrs') and not isinstance(o, dict):
        if k not in o.attrs:
            try: js_get(o, k)
            except Exception: pass
            if k not in o.attrs: o.attrs[k] = UNDEF
        return o
    if isinstance(o, dict):
        if k not in o: o[k] = UNDEF
    return o
def _obj_getOwnPropertyDescriptor(o, k):
    _req_obj(o)
    if isinstance(o, dict) and o is PLAIN_PROTO and k == '__proto__':
        def _g(this, a):
            try: return _obj_getProto(this)
            except Exception: return None
        def _s(this, a):
            if isinstance(this, dict) and a: this['__proto__'] = a[0]
            return UNDEF
        return {'get': JSNative('get __proto__', _g), 'set': JSNative('set __proto__', _s), 'enumerable': False, 'configurable': True}
    if not _obj_hasOwn(o, k): return UNDEF
    if isinstance(o, dict) and isinstance(o.get(k), Accessor):
        return {'get': o[k].get, 'set': o[k].set, 'enumerable': True, 'configurable': True}
    if hasattr(o, 'attrs') and isinstance(o.attrs, dict) and isinstance(o.attrs.get(k), Accessor):
        ac = o.attrs[k]
        return {'get': ac.get, 'set': ac.set, 'enumerable': True, 'configurable': True}
    return {'value': js_get(o, k), 'writable': True, 'enumerable': True, 'configurable': True}
def _obj_create(proto=None, props=UNDEF):
    if proto is None or proto is UNDEF: out = NullProtoDict()
    elif isinstance(proto, dict): out = {'__proto__': proto}
    else: out = {}
    if isinstance(props, dict):
        for k in list(props.keys()):
            _obj_defineProperty(out, k, props[k])
    elif isinstance(props, HostObj):
        for k in list(props.attrs.keys()):
            _obj_defineProperty(out, k, props.attrs[k])
    return out
def _obj_freeze(o): return o
PLAIN_PROTO = {'__proto__': None}
ARRAY_PROTO_OBJ = {'__proto__': PLAIN_PROTO}
FUNC_PROTO_OBJ = {'__proto__': PLAIN_PROTO}
HOST_PROTO_OBJ = {'__proto__': None}

def _obj_getProto(o):
    _req_obj(o)
    if isinstance(o, WindowObj): return WIN_PROTO1
    if isinstance(o, NullProtoDict): return None
    if isinstance(o, HostObj):
        return o.attrs.get('__proto__', HOST_PROTO_OBJ) if '__proto__' in o.attrs else HOST_PROTO_OBJ
    if isinstance(o, dict):
        if '__proto__' in o: return o['__proto__']
        return None if o is PLAIN_PROTO else PLAIN_PROTO
    if isinstance(o, JsArguments): return PLAIN_PROTO
    if isinstance(o, list): return ARRAY_PROTO_OBJ
    if isinstance(o, (JsTypedArray, JsArrayBuffer)): return PLAIN_PROTO
    if isinstance(o, (VMClosure, JSNative, JSBound, JsCtor, JsEventCtor, JsArrayCtor, JsStringCtorT, JsNumberCtorT, JsRegExpCtorT, JsTypedArrayCtor, JsArrayBufferCtor, JsObjectCtor, JsFunctionCtor)):
        if hasattr(o, 'attrs') and isinstance(getattr(o, 'attrs'), dict) and '__proto__' in o.attrs: return o.attrs['__proto__']
        return FUNC_PROTO_OBJ
    if isinstance(o, (int, float, str, bool)): return PLAIN_PROTO
    return PLAIN_PROTO
def _obj_toString(o): return '[object Object]'
def _obj_hasOwnProp(o, k): return _obj_hasOwn(o, k)

def _obj_setProto(o, proto=UNDEF):
    if isinstance(o, dict): o['__proto__'] = proto
    elif isinstance(o, HostObj):
        if isinstance(o.attrs, dict): o.attrs['__proto__'] = proto
    elif hasattr(o, 'attrs') and isinstance(getattr(o, 'attrs'), dict):
        o.attrs['__proto__'] = proto
    return o
def _obj_getOwnPropertyNames(o): return _obj_keys(o)
def _obj_defineProperties(o, props=UNDEF):
    if isinstance(props, dict):
        for k in list(props.keys()): _obj_defineProperty(o, k, props[k])
    return o
def _obj_is(a=UNDEF, b=UNDEF):
    if isinstance(a, float) and isinstance(b, float) and a != a and b != b: return True
    if isinstance(a, bool) != isinstance(b, bool): return False
    return a is b or a == b
OBJ_METHODS = {
    'keys': lambda o=UNDEF: _obj_keys(o),
    'values': lambda o=UNDEF: [js_get(o, k) for k in _obj_keys(o)],
    'entries': lambda o=UNDEF: [[k, js_get(o, k)] for k in _obj_keys(o)],
    'assign': _obj_assign,
    'defineProperty': _obj_defineProperty,
    'defineProperties': _obj_defineProperties,
    'getOwnPropertyDescriptor': _obj_getOwnPropertyDescriptor,
    'getOwnPropertyNames': _obj_getOwnPropertyNames,
    'create': _obj_create,
    'freeze': _obj_freeze,
    'seal': _obj_freeze,
    'preventExtensions': _obj_freeze,
    'is': _obj_is,
    'hasOwn': lambda o=UNDEF, k=UNDEF: _obj_hasOwn(o, k),
    'getPrototypeOf': _obj_getProto,
    'setPrototypeOf': _obj_setProto,
    'prototype': {'hasOwnProperty': JSNative('hasOwnProperty', lambda this, a: _obj_hasOwnProp(this, a[0] if a else UNDEF)), 'toString': JSNative('toString', lambda this, a: _obj_tostring_tag(this))},
}
PLAIN_PROTO['hasOwnProperty'] = OBJ_METHODS['prototype']['hasOwnProperty']
PLAIN_PROTO['toString'] = OBJ_METHODS['prototype']['toString']
PLAIN_PROTO['valueOf'] = JSNative('valueOf', lambda this, a: this)
PLAIN_PROTO['isPrototypeOf'] = JSNative('isPrototypeOf', lambda this, a: False)
PLAIN_PROTO['propertyIsEnumerable'] = JSNative('propertyIsEnumerable', lambda this, a: False)
WIN_PROTO1 = {'__proto__': PLAIN_PROTO, 'constructor': JSNative('', lambda this, a: UNDEF)}
OBJ_METHODS['prototype'] = PLAIN_PROTO

class Accessor:
    __slots__ = ('get', 'set')
    def __init__(self, get=UNDEF, set=UNDEF):
        self.get = get; self.set = set
    def __repr__(self): return '<accessor>'

class JsObjectCtor:
    def __call__(self, v=UNDEF):
        return {} if v is UNDEF or v is None else v
class JsBooleanCtor:
    def __call__(self, v=UNDEF): return js_truthy(v)
class JsFunctionCtor:
    def __init__(self): self.proto = FP
    def __call__(self, *a):
        return JSNative('anonymous', lambda this, args: UNDEF)
class JsNumber:
    def __call__(self, v=0): return js_to_num(v)
    def isInteger(self, v):
        x = js_to_num(v)
        return isinstance(x, (int, float)) and float(x).is_integer()
    def isNaN(self, v): return js_to_num(v) != js_to_num(v)
class JsString:
    def __call__(self, v=''): return _tostr(v) if v is not UNDEF else ''
    def fromCharCode(self, *a): return ''.join(chr(int(js_to_num(x)) & 0xFFFF) for x in a)

LU_OBJ = []
MISSING_HOST = set()
FUNC_CALLS = []
def _js_function(*a):
    FUNC_CALLS.append(a)
    def dummy(*x): return None
    return dummy

def _add_event_listener(*a):
    if len(a) >= 2:
        name, fn = a[0], a[1]
        for (n0, f0) in EVENT_LOG:
            if n0 == name and (f0 is fn or f0 == fn):
                return UNDEF
        EVENT_LOG.append((name, fn))
    return UNDEF

def _create_event(kind):
    ev = HostObj('event', {'type': '', 'detail': None, 'bubbles': False, 'cancelable': False})
    def initCustomEvent(typ=None, bubbles=False, cancelable=False, detail=None):
        ev.attrs['type'] = typ
        ev.attrs['bubbles'] = bubbles
        ev.attrs['cancelable'] = cancelable
        ev.attrs['detail'] = detail
        return UNDEF
    def initEvent(typ=None, bubbles=False, cancelable=False):
        ev.attrs['type'] = typ; ev.attrs['bubbles'] = bubbles; ev.attrs['cancelable'] = cancelable
        return UNDEF
    def preventDefault(): ev.attrs['defaultPrevented'] = True; return UNDEF
    def stopPropagation(): return UNDEF
    def stopImmediatePropagation(): return UNDEF
    ev.attrs['initCustomEvent'] = initCustomEvent
    ev.attrs['initEvent'] = initEvent
    ev.attrs['preventDefault'] = preventDefault
    ev.attrs['stopPropagation'] = stopPropagation
    ev.attrs['stopImmediatePropagation'] = stopImmediatePropagation
    ev.attrs['kind'] = kind
    return ev

def _dispatch_event(ev):
    if isinstance(ev, HostObj):
        typ = ev.attrs.get('type', '')
    elif isinstance(ev, dict):
        typ = ev.get('type', '')
    else:
        typ = ''
    snapshot = list(EVENT_LOG)
    for (name, fn) in snapshot:
        if name == typ:
            try:
                _call_with_this(fn, WIN, [ev])
            except VMError as ex:
                raise
    return True

def _make_event_obj(kind, typ=UNDEF, init=UNDEF):
    attrs = {'type': '' if typ is UNDEF or typ is None else str(typ), 'bubbles': False,
             'cancelable': False, 'composed': False, 'detail': None, 'defaultPrevented': False,
             'timeStamp': 0.0, 'target': None, 'currentTarget': None, 'isTrusted': False}
    if isinstance(init, dict):
        for kk in ('bubbles', 'cancelable', 'composed', 'detail'):
            if kk in init: attrs[kk] = init[kk]
    ev = HostObj(kind, attrs)
    def initCustomEvent(t=None, bubbles=False, cancelable=False, detail=None):
        ev.attrs['type'] = t; ev.attrs['bubbles'] = bubbles; ev.attrs['cancelable'] = cancelable; ev.attrs['detail'] = detail; return UNDEF
    def initEvent(t=None, bubbles=False, cancelable=False):
        ev.attrs['type'] = t; ev.attrs['bubbles'] = bubbles; ev.attrs['cancelable'] = cancelable; return UNDEF
    def preventDefault(): ev.attrs['defaultPrevented'] = True; return UNDEF
    def stopPropagation(): return UNDEF
    def stopImmediatePropagation(): return UNDEF
    ev.attrs['initCustomEvent'] = initCustomEvent
    ev.attrs['initEvent'] = initEvent
    ev.attrs['preventDefault'] = preventDefault
    ev.attrs['stopPropagation'] = stopPropagation
    ev.attrs['stopImmediatePropagation'] = stopImmediatePropagation
    return ev

class JsEventCtor:
    def __init__(self, name):
        self.name = name; self.proto = {}
    def __call__(self, typ=UNDEF, init=UNDEF):
        return _make_event_obj(self.name, typ, init)
    def __repr__(self): return f'<Ctor {self.name}>'


def _jsm(name, fn):
    return JSNative(name, lambda this, args: fn(this, *args))

def _a_push(a, *vals):
    for v in vals: a.append(v)
    return len(a)
def _a_pop(a): return a.pop() if a else UNDEF
def _a_shift(a): return a.pop(0) if a else UNDEF
def _a_unshift(a, *vals):
    for i, v in enumerate(vals): a.insert(i, v)
    return len(a)
def _a_slice(a, s=0, e=UNDEF):
    n = len(a)
    s = int(js_to_num(s)) if s is not UNDEF else 0
    e = n if e is UNDEF else int(js_to_num(e))
    if s < 0: s += n
    if e < 0: e += n
    return a[max(0, s):max(0, e)]
def _a_splice(a, s=0, dc=UNDEF, *items):
    n0 = len(a); s = int(js_to_num(s))
    if s < 0: s += n0
    dc = (n0 - s) if dc is UNDEF else int(js_to_num(dc))
    removed = a[s:s + dc]
    a[s:s + dc] = list(items)
    return removed
def _a_join(a, sep=','):
    sep = ',' if sep is UNDEF else _tostr(sep)
    return sep.join('' if (v is UNDEF or v is None) else _tostr(v) for v in a)
def _a_indexOf(a, v, from_=0):
    start = int(js_to_num(from_)) if from_ is not UNDEF else 0
    for i in range(max(0, start), len(a)):
        if a[i] is v or a[i] == v: return i
    return -1
def _a_concat(a, *others):
    r = list(a)
    for o in others:
        if isinstance(o, list): r.extend(o)
        else: r.append(o)
    return r
def _a_reverse(a): a.reverse(); return a
def _a_sort(a, cmp=UNDEF):
    import functools
    if cmp is UNDEF or cmp is None:
        a.sort(key=lambda x: _tostr(x))
    else:
        def c(x, y):
            r = _call_with_this(cmp, UNDEF, [x, y])
            return -1 if js_to_num(r) < 0 else (1 if js_to_num(r) > 0 else 0)
        a.sort(key=functools.cmp_to_key(c))
    return a
def _a_map(a, fn, thisArg=UNDEF):
    return [_call_with_this(fn, thisArg, [v, i, a]) for i, v in enumerate(a)]
def _a_filter(a, fn, thisArg=UNDEF):
    return [v for i, v in enumerate(a) if js_truthy(_call_with_this(fn, thisArg, [v, i, a]))]
def _a_forEach(a, fn, thisArg=UNDEF):
    for i, v in enumerate(a): _call_with_this(fn, thisArg, [v, i, a])
    return UNDEF
def _a_some(a, fn, thisArg=UNDEF):
    return any(js_truthy(_call_with_this(fn, thisArg, [v, i, a])) for i, v in enumerate(a))
def _a_every(a, fn, thisArg=UNDEF):
    return all(js_truthy(_call_with_this(fn, thisArg, [v, i, a])) for i, v in enumerate(a))
def _a_reduce(a, fn, *init):
    it = iter(a)
    if init: acc = init[0]
    else:
        try: acc = next(it)
        except StopIteration: return UNDEF
    for i, v in enumerate(it):
        acc = _call_with_this(fn, UNDEF, [acc, v, i, a])
    return acc

ARRAY_PROTO = []
def _s_charCodeAt(s, i=0): return _str_charCodeAt(s, i)
def _s_charAt(s, i=0): return _str_charAt(s, i)
def _s_substring(s, a=0, b=UNDEF): return _str_substring(s, a, b)
def _s_slice(s, a=0, b=UNDEF): return _str_slice(s, a, b)
def _s_indexOf(s, sub, start=0): return _str_indexOf(s, sub, start)
def _s_split(s, sep=UNDEF, lim=UNDEF): return _str_split(s, sep, lim)
def _s_replace(s, a, b, *r): return _js_replace(s, a, b)
def _s_trim(s): return s.strip()
def _s_toString(s): return s
def _s_valueOf(s): return s
STRING_PROTO = {
    'charCodeAt': _jsm('charCodeAt', _s_charCodeAt), 'charAt': _jsm('charAt', _s_charAt),
    'substring': _jsm('substring', _s_substring), 'substr': _jsm('substr', _s_substring),
    'slice': _jsm('slice', _s_slice), 'indexOf': _jsm('indexOf', _s_indexOf),
    'split': _jsm('split', _s_split), 'replace': _jsm('replace', _s_replace),
    'toUpperCase': _jsm('toUpperCase', lambda s: s.upper()),
    'toLowerCase': _jsm('toLowerCase', lambda s: s.lower()),
    'trim': _jsm('trim', _s_trim), 'toString': _jsm('toString', _s_toString),
    'valueOf': _jsm('valueOf', _s_valueOf),
    'startsWith': _jsm('startsWith', lambda s, x, *a: s.startswith(_tostr(x))),
    'endsWith': _jsm('endsWith', lambda s, x, *a: s.endswith(_tostr(x))),
    'includes': _jsm('includes', lambda s, x, *a: _tostr(x) in s),
    'concat': _jsm('concat', lambda s, *a: s + ''.join(_tostr(x) for x in a)),
    'repeat': _jsm('repeat', lambda s, n=0: s * int(js_to_num(n))),
    'match': _jsm('match', lambda s, r: _js_match(s, r)),
    'toString': _jsm('toString', _s_toString),
}
NUMBER_PROTO = {
    'toString': _jsm('toString', lambda x, radix=UNDEF: _num_tostring(x, radix)),
    'toFixed': _jsm('toFixed', lambda x, n=0: _num_tofixed(x, n)),
    'toPrecision': _jsm('toPrecision', lambda x, n=UNDEF: _num_toprecision(x, n)),
    'valueOf': _jsm('valueOf', lambda x: js_to_num(x)),
}
REGEXP_PROTO = {
    'test': _jsm('test', lambda r, x: _re_test(r, x)),
    'exec': _jsm('exec', lambda r, x: _re_exec(r, x)),
    'toString': _jsm('toString', lambda r: f'/{r.pattern}/{r.flags}'),
}
OBJECT_PROTO = {
    'hasOwnProperty': _jsm('hasOwnProperty', _obj_hasOwnProp),
    'toString': _jsm('toString', lambda o: '[object Object]'),
    'valueOf': _jsm('valueOf', lambda o: o),
}

class JsArrayCtor:
    def __init__(self): self.proto = ARRAY_PROTO
    def __call__(self, *a):
        if len(a) == 1 and isinstance(a[0], (int, float)):
            return [UNDEF] * int(a[0])
        return list(a)
class JsStringCtorT:
    def __init__(self): self.proto = STRING_PROTO
    def __call__(self, v=''): return _tostr(v) if v is not UNDEF else ''
    def fromCharCode(self, *a): return ''.join(chr(int(js_to_num(x)) & 0xFFFF) for x in a)
class JsNumberCtorT:
    def __init__(self): self.proto = NUMBER_PROTO
    def __call__(self, v=0): return js_to_num(v)
    def isInteger(self, v): return float(js_to_num(v)).is_integer()
    def isNaN(self, v): x = js_to_num(v); return x != x
class JsRegExpCtorT:
    def __init__(self): self.proto = REGEXP_PROTO
    def __call__(self, p='', f=''): return RegExpObj(p, f)


# ---------------- typed arrays / ArrayBuffer / Reflect ----------------
_TA_KINDS = {
    'Int8': (1, 'b'), 'Uint8': (1, 'B'), 'Uint8Clamped': (1, 'B'),
    'Int16': (2, 'h'), 'Uint16': (2, 'H'), 'Int32': (4, 'i'), 'Uint32': (4, 'I'),
    'Float32': (4, 'f'), 'Float64': (8, 'd'),
}
_TA_CTORS = {}

def _num_index(k):
    if isinstance(k, bool): return None
    if isinstance(k, int): return k if k >= 0 else None
    if isinstance(k, float):
        return int(k) if k >= 0 and k == int(k) else None
    if isinstance(k, str) and k.isdigit(): return int(k)
    return None

class JsArrayBuffer:
    __slots__ = ('data',)
    def __init__(self, n=0):
        self.data = bytearray(max(0, int(n)))
    def __repr__(self): return f'<ArrayBuffer {len(self.data)}>'

class JsArrayBufferCtor:
    def __call__(self, n=0):
        return JsArrayBuffer(js_to_num(n) if n is not UNDEF else 0)
    def isView(self, v=UNDEF):
        return isinstance(v, JsTypedArray)

class JsTypedArray:
    __slots__ = ('buf', 'off', 'length', 'kind', 'bpe', 'fmt')
    def __init__(self, kind, buf, off, length):
        self.kind = kind; self.buf = buf; self.off = off; self.length = length
        self.bpe, self.fmt = _TA_KINDS[kind]
    def get(self, i):
        d = self.buf.data; p = self.off + i * self.bpe
        if self.bpe == 1: return d[p]
        return struct.unpack_from('<' + self.fmt, d, p)[0]
    def set(self, i, v):
        x = js_to_num(v)
        if self.kind == 'Uint8Clamped':
            if x != x: x = 0
            x = 0 if x < 0 else (255 if x > 255 else int(x + 0.5))
        elif self.bpe == 1:
            x = int(x) & 0xFF
        elif self.fmt in ('h', 'H', 'i', 'I'):
            x = int(x)
            if self.fmt == 'H': x &= 0xFFFF
            elif self.fmt == 'I': x &= 0xFFFFFFFF
            elif self.fmt == 'h': x = ((x + 0x8000) & 0xFFFF) - 0x8000
            elif self.fmt == 'i': x = ((x + 0x80000000) & 0xFFFFFFFF) - 0x80000000
        d = self.buf.data; p = self.off + i * self.bpe
        if self.bpe == 1: d[p] = x
        else: struct.pack_into('<' + self.fmt, d, p, float(x) if self.fmt in ('f', 'd') else x)
    def __repr__(self): return f'<{self.kind}Array({self.length})>'

def _ta_from_values(kind, vals):
    bpe, fmt = _TA_KINDS[kind]
    n = len(vals)
    t = JsTypedArray(kind, JsArrayBuffer(n * bpe), 0, n)
    for i, v in enumerate(vals): t.set(i, v)
    return t

def _ta_set_m(this, args):
    if not args or not isinstance(this, JsTypedArray): return UNDEF
    src = args[0]; off = int(js_to_num(args[1])) if len(args) > 1 else 0
    if isinstance(src, JsTypedArray):
        for i in range(src.length):
            if 0 <= off + i < this.length: this.set(off + i, src.get(i))
    elif isinstance(src, (list, tuple)):
        for i, v in enumerate(src):
            if 0 <= off + i < this.length: this.set(off + i, v)
    return UNDEF

def _ta_subarray_m(this, args):
    if not isinstance(this, JsTypedArray): return UNDEF
    n = this.length
    a = int(js_to_num(args[0])) if len(args) > 0 and args[0] is not UNDEF else 0
    b = int(js_to_num(args[1])) if len(args) > 1 and args[1] is not UNDEF else n
    if a < 0: a += n
    if b < 0: b += n
    a = max(0, min(a, n)); b = max(0, min(b, n))
    if b < a: b = a
    return JsTypedArray(this.kind, this.buf, this.off + a * this.bpe, b - a)

def _ta_slice_m(this, args):
    if not isinstance(this, JsTypedArray): return UNDEF
    n = this.length
    a = int(js_to_num(args[0])) if len(args) > 0 and args[0] is not UNDEF else 0
    b = int(js_to_num(args[1])) if len(args) > 1 and args[1] is not UNDEF else n
    if a < 0: a += n
    if b < 0: b += n
    a = max(0, min(a, n)); b = max(0, min(b, n))
    if b < a: b = a
    return _ta_from_values(this.kind, [this.get(i) for i in range(a, b)])

def _ta_fill_m(this, args):
    if not isinstance(this, JsTypedArray): return UNDEF
    val = args[0] if args else 0
    n = this.length
    a = int(js_to_num(args[1])) if len(args) > 1 and args[1] is not UNDEF else 0
    b = int(js_to_num(args[2])) if len(args) > 2 and args[2] is not UNDEF else n
    if a < 0: a += n
    if b < 0: b += n
    for i in range(max(0, a), min(b, n)): this.set(i, val)
    return this

def _ta_foreach_m(this, args):
    if not isinstance(this, JsTypedArray) or not args: return UNDEF
    fn = args[0]; ta = args[1] if len(args) > 1 else UNDEF
    for i in range(this.length):
        _call_with_this(fn, ta, [this.get(i), i, this])
    return UNDEF

def _ta_map_m(this, args):
    if not isinstance(this, JsTypedArray) or not args: return UNDEF
    fn = args[0]; ta = args[1] if len(args) > 1 else UNDEF
    out = []
    for i in range(this.length):
        out.append(_call_with_this(fn, ta, [this.get(i), i, this]))
    return _ta_from_values(this.kind, out)

def _ta_indexof_m(this, args):
    if not isinstance(this, JsTypedArray): return -1
    x = js_to_num(args[0]) if args else 0
    for i in range(this.length):
        if js_to_num(this.get(i)) == x: return i
    return -1

def _ta_includes_m(this, args):
    if not isinstance(this, JsTypedArray): return False
    x = js_to_num(args[0]) if args else 0
    for i in range(this.length):
        v = js_to_num(this.get(i))
        if v == x or (v != v and x != x): return True
    return False

def _ta_join_m(this, args):
    if not isinstance(this, JsTypedArray): return ''
    sep = _tostr(args[0]) if args and args[0] is not UNDEF else ','
    return sep.join(_tostr(this.get(i)) for i in range(this.length))

def _ta_toString_m(this, args):
    if not isinstance(this, JsTypedArray): return ''
    return ','.join(_tostr(this.get(i)) for i in range(this.length))

def _ta_reverse_m(this, args):
    if isinstance(this, JsTypedArray):
        i, j = 0, this.length - 1
        while i < j:
            a, b = this.get(i), this.get(j); this.set(i, b); this.set(j, a); i += 1; j -= 1
    return this

TA_PROTO = {
    'set': JSNative('set', _ta_set_m),
    'subarray': JSNative('subarray', _ta_subarray_m),
    'slice': JSNative('slice', _ta_slice_m),
    'fill': JSNative('fill', _ta_fill_m),
    'forEach': JSNative('forEach', _ta_foreach_m),
    'map': JSNative('map', _ta_map_m),
    'indexOf': JSNative('indexOf', _ta_indexof_m),
    'includes': JSNative('includes', _ta_includes_m),
    'join': JSNative('join', _ta_join_m),
    'toString': JSNative('toString', _ta_toString_m),
    'reverse': JSNative('reverse', _ta_reverse_m),
}

class JsTypedArrayCtor:
    def __init__(self, kind):
        self.kind = kind
        self.bpe, self.fmt = _TA_KINDS[kind]
        _TA_CTORS[kind] = self
    def __repr__(self): return f'<Ctor {self.kind}Array>'
    def __call__(self, *args):
        kind = self.kind; bpe = self.bpe
        if not args or args[0] is UNDEF:
            return JsTypedArray(kind, JsArrayBuffer(0), 0, 0)
        a0 = args[0]
        if isinstance(a0, JsArrayBuffer):
            off = int(js_to_num(args[1])) if len(args) > 1 and args[1] is not UNDEF else 0
            if len(args) > 2 and args[2] is not UNDEF:
                n = int(js_to_num(args[2]))
            else:
                n = max(0, (len(a0.data) - off) // bpe)
            return JsTypedArray(kind, a0, off, n)
        if isinstance(a0, JsTypedArray):
            return _ta_from_values(kind, [a0.get(i) for i in range(a0.length)])
        if isinstance(a0, (int, float)) and not isinstance(a0, bool):
            n = max(0, int(a0))
            return JsTypedArray(kind, JsArrayBuffer(n * bpe), 0, n)
        if isinstance(a0, list):
            return _ta_from_values(kind, list(a0))
        if isinstance(a0, dict):
            ln = js_get(a0, 'length') if isinstance(a0, dict) else UNDEF
            if ln is not UNDEF and ln is not None:
                n = int(js_to_num(ln))
                return _ta_from_values(kind, [js_get(a0, str(i)) for i in range(n)])
        return JsTypedArray(kind, JsArrayBuffer(0), 0, 0)
    def from_values(self, src=UNDEF, mapfn=UNDEF, thisArg=UNDEF):
        if src is UNDEF or src is None: vals = []
        elif isinstance(src, JsTypedArray): vals = [src.get(i) for i in range(src.length)]
        elif isinstance(src, list): vals = list(src)
        elif isinstance(src, str): vals = [ord(c) for c in src]
        else:
            try: vals = list(src)
            except Exception: vals = []
        if mapfn is not UNDEF and mapfn is not None:
            vals = [_call_with_this(mapfn, thisArg, [v, i]) for i, v in enumerate(vals)]
        return _ta_from_values(self.kind, vals)

def _ta_get(o, k):
    if k == 'length': return o.length
    if k == 'byteLength': return o.length * o.bpe
    if k == 'byteOffset': return o.off
    if k == 'buffer': return o.buf
    if k == 'BYTES_PER_ELEMENT': return o.bpe
    if k == 'constructor': return _TA_CTORS.get(o.kind, UNDEF)
    i = _num_index(k)
    if i is not None:
        return o.get(i) if 0 <= i < o.length else UNDEF
    return TA_PROTO.get(k, UNDEF)

REFLECT = {
    'apply': lambda fn=UNDEF, thisArg=UNDEF, args=UNDEF: _call_with_this(fn, thisArg, list(args) if isinstance(args, (list, tuple)) else []),
    'construct': lambda target=UNDEF, args=UNDEF, newTarget=UNDEF: _construct(target, list(args) if isinstance(args, (list, tuple)) else []),
    'get': lambda obj=UNDEF, key=UNDEF, *r: js_get(obj, key),
    'set': lambda obj=UNDEF, key=UNDEF, val=UNDEF, *r: (js_set(obj, key, val), True)[1],
    'has': lambda obj=UNDEF, key=UNDEF: _obj_hasOwn(obj, key),
    'ownKeys': lambda obj=UNDEF: _obj_keys(obj),
    'defineProperty': lambda obj=UNDEF, key=UNDEF, desc=UNDEF: (_obj_defineProperty(obj, key, desc), True)[1],
    'deleteProperty': lambda obj=UNDEF, key=UNDEF: (obj.pop(key, None) if isinstance(obj, dict) else None, True)[1],
    'getPrototypeOf': lambda obj=UNDEF, *r: _obj_getProto(obj),
    'setPrototypeOf': lambda obj=UNDEF, proto=UNDEF, *r: (_obj_setProto(obj, proto), True)[1],
}



HOST_CALLS = []
def _host_fetch(input=UNDEF, init=UNDEF):
    HOST_CALLS.append(('fetch', input, init))
    def _txt(this, a): return JsPromise('fulfilled', '')
    def _jsn(this, a): return JsPromise('fulfilled', {})
    resp = HostObj('Response', {'ok': True, 'status': 200, 'statusText': 'OK', 'text': JSNative('text', _txt), 'json': JSNative('json', _jsn), 'headers': HostObj('Headers.instance', {'get': JSNative('get', lambda this, a: None)})})
    return JsPromise('fulfilled', resp)

import os as _os, hashlib as _hashlib
class JsPromise:
    __slots__ = ('state', 'value', 'cbs')
    def __init__(self, state='fulfilled', value=UNDEF):
        self.state = state; self.value = value; self.cbs = []
    def _settle(self, state, value):
        if self.state != 'pending': return
        self.state = state; self.value = value
        cbs = self.cbs[:]; self.cbs = []
        for cb in cbs:
            if state == 'fulfilled': _schedule_micro(lambda cb=cb: cb(self.value))
    def resolve(self, v):
        if isinstance(v, JsPromise):
            v.then(lambda x: self._settle('fulfilled', x), lambda e: self._settle('rejected', e)); return
        self._settle('fulfilled', v)
    def reject(self, e): self._settle('rejected', e)

def _schedule_micro(fn):
    MICROTASKS.append(fn)

MICROTASKS = []

def _then_this(p, onFul=UNDEF, onRej=UNDEF):
    out = JsPromise('pending', UNDEF)
    def run():
        try:
            if p.state == 'fulfilled':
                if onFul is UNDEF or onFul is None: out.resolve(p.value)
                else: out.resolve(_call_with_this(onFul, UNDEF, [p.value]))
            else:
                if onRej is UNDEF or onRej is None: out.reject(p.value)
                else: out.resolve(_call_with_this(onRej, UNDEF, [p.value]))
        except Exception as ex:
            out.reject(ex)
    if p.state == 'pending': p.cbs.append(run)
    else: _schedule_micro(run)
    return out

def _promise_prop(p, k):
    if isinstance(p, JsPromise):
        if k == 'then': return JSNative('then', lambda this, a: _then_this(this if isinstance(this, JsPromise) else p, a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF))
        if k == 'catch': return JSNative('catch', lambda this, a: _then_this(this if isinstance(this, JsPromise) else p, UNDEF, a[0] if a else UNDEF))
        if k == 'finally':
            def fin(this, a):
                fn = a[0] if a else UNDEF
                def w(v):
                    if fn is not UNDEF and fn is not None: _call_with_this(fn, UNDEF, [])
                    return v
                return _then_this(this if isinstance(this, JsPromise) else p, JSNative('fin', lambda t, ar: w(ar[0] if ar else UNDEF)))
            return JSNative('finally', fin)
        return UNDEF
    return UNDEF

def _resolved_promise(v): return JsPromise('fulfilled', v)

_RNG = [0x9E3779B9]
def _next_byte():
    x = _RNG[0]
    x = (x ^ (x << 13)) & 0xFFFFFFFF
    x = (x ^ (x >> 17)) & 0xFFFFFFFF
    x = (x ^ (x << 5)) & 0xFFFFFFFF
    _RNG[0] = x
    return x & 0xFF

def _det_bytes(n):
    return bytes(_next_byte() for _ in range(n))

def _crypto_get_random_values(arr=UNDEF):
    if isinstance(arr, JsTypedArray):
        n = arr.bpe * arr.length
        b = _det_bytes(n)
        arr.buf.data[arr.off:arr.off + n] = b
    return arr

def _crypto_random_uuid(*a):
    b = bytearray(_det_bytes(16))
    b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80
    h = b.hex()
    return f'{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}'

def _to_bytes_val(v):
    if isinstance(v, JsTypedArray):
        return bytes(v.buf.data[v.off:v.off + v.bpe * v.length])
    if isinstance(v, JsArrayBuffer):
        return bytes(v.data)
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str): return v.encode('utf-8')
    if isinstance(v, list): return bytes(int(js_to_num(x)) & 255 for x in v)
    return b''

def _subtle_digest(algo=UNDEF, data=UNDEF):
    if isinstance(algo, dict): algo = algo.get('name', 'SHA-256')
    name = str(algo).upper().replace('-', '')
    algmap = {'SHA256': 'sha256', 'SHA384': 'sha384', 'SHA512': 'sha512', 'SHA1': 'sha1'}
    h = _hashlib.new(algmap.get(name, 'sha256'), _to_bytes_val(data)).digest()
    ab = JsArrayBuffer(len(h)); ab.data[:] = h
    return _resolved_promise(ab)

class JsSubtle:
    pass
_SUBTLE = JsSubtle()
def _subtle_stub(this, a): return _resolved_promise(UNDEF)
for _m in ('encrypt', 'decrypt', 'sign', 'verify', 'generateKey', 'deriveKey', 'deriveBits', 'importKey', 'exportKey', 'wrapKey', 'unwrapKey'):
    setattr(_SUBTLE, _m, JSNative(_m, _subtle_stub))
_SUBTLE.digest = JSNative('digest', lambda this, a: _subtle_digest(a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF))
_SUBTLE_PROTO = {'digest': _SUBTLE.digest}

import base64 as _b64
def _atob(sv):
    sv = _tostr(sv)
    try:
        return _b64.b64decode(sv + '=' * ((-len(sv)) % 4)).decode('latin-1')
    except Exception:
        return ''
def _btoa(sv):
    sv = _tostr(sv)
    try:
        return _b64.b64encode(sv.encode('latin-1')).decode('ascii')
    except Exception:
        return ''


import urllib.parse as _up
def _h_parse_int(a0=UNDEF, a1=UNDEF):
    t = _tostr(a0).lstrip()
    sign = 1
    if t[:1] == '-': sign = -1; t = t[1:]
    elif t[:1] == '+': t = t[1:]
    r = 0 if a1 is UNDEF else int(js_to_num(a1))
    if r != 0:
        if r < 2 or r > 36: return float('nan')
        if r == 16 and t[:2].lower() == '0x': t = t[2:]
    else:
        if t[:2].lower() == '0x': r = 16; t = t[2:]
        else: r = 10
    digits = '0123456789abcdefghijklmnopqrstuvwxyz'
    n = 0; any_ = False
    for ch in t.lower():
        d = digits.find(ch)
        if d < 0 or d >= r: break
        any_ = True; n = n * r + d
    if not any_: return float('nan')
    return float(sign * n)
def _h_parse_float(a0=UNDEF):
    t = _tostr(a0).lstrip()
    m = re.match(r'^[+-]?(Infinity|(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?)', t)
    if not m: return float('nan')
    x = m.group(0)
    if x in ('Infinity', '+Infinity'): return float('inf')
    if x == '-Infinity': return float('-inf')
    try: return float(x)
    except Exception: return float('nan')
def _h_is_nan(a0=UNDEF):
    x = js_to_num(a0); return x != x
def _h_is_finite(a0=UNDEF):
    try: return math.isfinite(js_to_num(a0))
    except Exception: return False
def _h_encode_uri_component(a0=UNDEF):
    return _up.quote(_tostr(a0), safe="-_.!~*'()")
def _h_encode_uri(a0=UNDEF):
    return _up.quote(_tostr(a0), safe="-_.!~*'();,/?:@&=+$#")
_URI_RESERVED = set(';,/?:@&=+$#')
def _h_decode_uri_component(a0=UNDEF):
    try: return _up.unquote(_tostr(a0))
    except Exception: raise VMError('URIError: URI malformed')
def _h_decode_uri(a0=UNDEF):
    s0 = _tostr(a0)
    try: s = _up.unquote(s0)
    except Exception: raise VMError('URIError: URI malformed')
    if s == s0 or '%' not in s0: return s
    # re-escape reserved chars that were percent-encoded
    out = []; i = 0
    while i < len(s0):
        if s0[i] == '%' and i + 3 <= len(s0):
            try:
                b = bytearray()
                j = i
                while j + 3 <= len(s0) and s0[j] == '%':
                    b.append(int(s0[j+1:j+3], 16)); j += 3
                dec = b.decode('utf-8')
                for ch in dec:
                    if ch in _URI_RESERVED:
                        for byt in ch.encode('utf-8'):
                            out.append('%%%02X' % byt)
                    else:
                        out.append(ch)
                i = j; continue
            except Exception:
                pass
        out.append(s0[i]); i += 1
    return ''.join(out)

HOST = {
    'Boolean': JsBooleanCtor(),
    'Math': MATH,
    'JSON': JSON_OBJ,
    'Number': JsNumberCtorT(),
    'String': JsStringCtorT(),
    'Object': JsObjectCtor(),
    'Array': JsArrayCtor(),
    'RegExp': JsRegExpCtorT(),
    'ArrayBuffer': JsArrayBufferCtor(),
    'Uint8Array': JsTypedArrayCtor('Uint8'),
    'Int8Array': JsTypedArrayCtor('Int8'),
    'Uint8ClampedArray': JsTypedArrayCtor('Uint8Clamped'),
    'Int16Array': JsTypedArrayCtor('Int16'),
    'Uint16Array': JsTypedArrayCtor('Uint16'),
    'Int32Array': JsTypedArrayCtor('Int32'),
    'Uint32Array': JsTypedArrayCtor('Uint32'),
    'Float32Array': JsTypedArrayCtor('Float32'),
    'Float64Array': JsTypedArrayCtor('Float64'),
    'Reflect': REFLECT,
    'addEventListener': _add_event_listener,
    'Function': JsFunctionCtor(),
    'removeEventListener': lambda *a: UNDEF,
    'dispatchEvent': _dispatch_event,
    'CustomEvent': JsEventCtor('CustomEvent'),
    'Event': JsEventCtor('Event'),
    'window': WIN,
    'self': WIN,
    'globalThis': WIN,
    'top': WIN,
    'parent': WIN,
    'frames': WIN,
    'document': HostObj('document', {'createEvent': lambda kind=None: _make_event_obj(str(kind), '', {}), 'createElement': lambda tag=None: HostObj('el:' + str(tag), {}), 'getElementsByTagName': lambda t=None: [], 'querySelector': lambda s=None: None, 'querySelectorAll': lambda s=None: [], 'cookie': '', 'referrer': '', 'title': 'Southwest Airlines', 'readyState': 'complete', 'documentElement': HostObj('html', {}), 'body': HostObj('body', {}), 'head': HostObj('head', {}), 'currentScript': HostObj('script', {'src': 'https://www.southwest.com/assets/app/scripts/swa-common.js', 'nonce': 'z8og6tjUBBG78u9LRVMMH9GE'}), 'location': HostObj('location', {'href': 'https://www.southwest.com/', 'hostname': 'www.southwest.com', 'protocol': 'https:', 'pathname': '/'}), 'scripts': [], 'visibilityState': 'visible', 'addEventListener': _add_event_listener, 'removeEventListener': lambda *a: UNDEF}),
    'navigator': HostObj('navigator', {}),
    'location': HostObj('location', {}),
    'screen': HostObj('screen', {}),
    'localStorage': HostObj('localStorage', {'getItem': lambda *a: None, 'setItem': lambda *a: UNDEF}),
    'sessionStorage': HostObj('sessionStorage', {'getItem': lambda *a: None, 'setItem': lambda *a: UNDEF}),
    'performance': HostObj('performance', {'now': lambda *a: 12345.6, 'getEntriesByType': lambda *a: [], 'timeOrigin': 1699999987655}),
    'crypto': HostObj('crypto', {'getRandomValues': lambda *a: _crypto_get_random_values(a[0] if a else UNDEF), 'randomUUID': lambda *a: _crypto_random_uuid(), 'subtle': _SUBTLE}),
    'fetch': _host_fetch,
    'setTimeout': lambda *a: HostObj('Timeout', {}),
    'clearTimeout': lambda *a: UNDEF,
    'setInterval': lambda *a: HostObj('Timeout', {}),
    'clearInterval': lambda *a: UNDEF,
    'requestAnimationFrame': lambda *a: 1,
    'cancelAnimationFrame': lambda *a: UNDEF,
    'queueMicrotask': lambda *a: UNDEF,
    'console': HostObj('console', {'log': lambda *a: UNDEF, 'info': lambda *a: UNDEF, 'warn': lambda *a: UNDEF, 'error': lambda *a: UNDEF, 'debug': lambda *a: UNDEF}),
    'matchMedia': lambda *a: HostObj('MediaQueryList', {'matches': False, 'addListener': lambda *x: UNDEF, 'removeListener': lambda *x: UNDEF, 'addEventListener': lambda *x: UNDEF, 'removeEventListener': lambda *x: UNDEF}),
    'getComputedStyle': lambda *a: HostObj('CSSStyleDeclaration', {'getPropertyValue': lambda *x: ''}),
    'atob': lambda *a: _atob(a[0] if a else ''),
    'btoa': lambda *a: _btoa(a[0] if a else ''),
    'isFinite': _h_is_finite,
    'isNaN': _h_is_nan,
    'parseFloat': _h_parse_float,
    'parseInt': _h_parse_int,
    'encodeURI': _h_encode_uri,
    'encodeURIComponent': _h_encode_uri_component,
    'decodeURI': _h_decode_uri,
    'decodeURIComponent': _h_decode_uri_component,
    'history': HostObj('History', {'length': 1, 'pushState': lambda *x: UNDEF, 'replaceState': lambda *x: UNDEF}),
}

HOST['undefined'] = UNDEF
HOST['NaN'] = float('nan')
HOST['Infinity'] = float('inf')

MISSING_HOST = set()
EVENT_LOG = []

class JsCtor:
    def __init__(self, name):
        self.name = name; self.proto = {}
    def __call__(self, *a): return HostObj(self.name + '.instance', {})
    def __repr__(self): return f'<Ctor {self.name}>'

HOST['Date'] = JsDateCtor()
REAL_DATE = JsDateCtor(); REAL_DATE.real = True
_DATE_METHODS.update(_mk_date_methods())
_ = HOST['Date']
_.proto = dict(_DATE_METHODS)
_.proto['constructor'] = _
_.proto['__proto__'] = PLAIN_PROTO
_XHR_CTOR = JsCtor('XMLHttpRequest')
_XHR_PROTO = {
    'constructor': _XHR_CTOR,
    'open': JSNative('open', lambda this, a: UNDEF),
    'setRequestHeader': JSNative('setRequestHeader', lambda this, a: UNDEF),
    'send': JSNative('send', lambda this, a: UNDEF),
    'abort': JSNative('abort', lambda this, a: UNDEF),
    'addEventListener': JSNative('addEventListener', lambda this, a: UNDEF),
    'removeEventListener': JSNative('removeEventListener', lambda this, a: UNDEF),
    'getResponseHeader': JSNative('getResponseHeader', lambda this, a: None),
    'getAllResponseHeaders': JSNative('getAllResponseHeaders', lambda this, a: ''),
    'DONE': 4,
}
_XHR_CTOR.proto = _XHR_PROTO
HOST['XMLHttpRequest'] = _XHR_CTOR

class JsErrorCtor:
    def __init__(self, name):
        self.name = name; self.proto = {'name': name, 'message': ''}
    def __call__(self, *a):
        return _mk_error(self.name, a[0] if a else UNDEF)
    def __repr__(self): return f'<Ctor {self.name}>'

for _en in ('Error', 'TypeError', 'ReferenceError', 'RangeError', 'SyntaxError', 'URIError', 'EvalError'):
    HOST[_en] = JsErrorCtor(_en)

def _build_lu():
    L = []
    L.append(HOST['ReferenceError'])
    L.append(HOST['TypeError'])
    L.append(HOST['Object'])
    L.append(HOST['RegExp'])
    L.append(HOST['Number'])
    L.append(HOST['String'])
    L.append(HOST['Array'])
    L.append(NAT_BIND)
    L.append(NAT_CALL)
    L.append(NAT_APPLY)
    for _nm in ('push', 'pop', 'slice', 'splice', 'join', 'map'):
        _m = _LIST_METHODS[_nm]
        L.append(_method_obj('list', _nm, lambda this, a, _mm=_m: _mm(this, *a)))
    L.append(_method_obj('objproto', 'hasOwnProperty', lambda this, a: _obj_hasOwnProp(this, a[0] if a else UNDEF)))
    L.append(JSNative('stringify', lambda this, a: JSON_OBJ['stringify'](a[0] if a else UNDEF) if a else UNDEF))
    L.append(JSNative('getOwnPropertyDescriptor', lambda this, a: _obj_getOwnPropertyDescriptor(a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF)))
    L.append(JSNative('defineProperty', lambda this, a: (_obj_defineProperty(a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF, a[2] if len(a) > 2 else UNDEF), a[0] if a else UNDEF)[1]))
    L.append(_method_obj('strctor', 'fromCharCode', lambda this, a: _u16_str([int(js_to_num(x)) & 0xFFFF for x in a])))
    L.append(JSNative('min', lambda this, a: MATH['min'](*a)))
    L.append(JSNative('floor', lambda this, a: MATH['floor'](*a)))
    L.append(JSNative('create', lambda this, a: _obj_create(a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF)))
    _m = _STR_METHODS['indexOf']
    L.append(_method_obj('str', 'indexOf', lambda this, a, _mm=_m: _mm(this if isinstance(this, str) else _tostr(this), *a)))
    _m = _STR_METHODS['charAt']
    L.append(_method_obj('str', 'charAt', lambda this, a, _mm=_m: _mm(this if isinstance(this, str) else _tostr(this), *a)))
    L.append(HOST['Uint8Array'])
    return L
LU_OBJ = _build_lu()

_URL_STUB = JsCtor('URL')
_URL_STUB.createObjectURL = lambda *a: 'blob:mock/1'
_URL_STUB.revokeObjectURL = lambda *a: UNDEF
def _hdr_lower(k):
    return (k if isinstance(k, str) else _tostr(k)).lower()
def _hdr_str(v):
    return v if isinstance(v, str) else _tostr(v)
def _mk_headers_obj(init=UNDEF):
    h = HostObj('Headers.instance', {})
    store = {}
    h.attrs['_h'] = store
    try:
        if isinstance(init, HostObj) and isinstance(init.attrs.get('_h'), dict):
            for k, v in init.attrs['_h'].items(): store[k] = v
        elif isinstance(init, list):
            for pair in init:
                if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                    store[_hdr_lower(pair[0])] = _hdr_str(pair[1])
        elif isinstance(init, dict):
            for k, v in init.items():
                if k == '__proto__': continue
                store[_hdr_lower(k)] = _hdr_str(v)
        elif isinstance(init, HostObj):
            for k, v in list(init.attrs.items()):
                if isinstance(v, (JSNative, VMClosure, Accessor)) or (isinstance(k, str) and k.startswith('_')): continue
                store[_hdr_lower(k)] = _hdr_str(v)
    except Exception:
        pass
    def _append(this, a):
        if len(a) >= 2:
            k = _hdr_lower(a[0]); v = _hdr_str(a[1])
            store[k] = (store[k] + ', ' + v) if k in store else v
        return UNDEF
    def _delete(this, a):
        if not a: return False
        return store.pop(_hdr_lower(a[0]), None) is not None
    def _get(this, a):
        if not a: return None
        return store.get(_hdr_lower(a[0]), None)
    def _has(this, a):
        return bool(a) and (_hdr_lower(a[0]) in store)
    def _set(this, a):
        if len(a) >= 2: store[_hdr_lower(a[0])] = _hdr_str(a[1])
        return UNDEF
    def _entries(this, a): return [[k, v] for k, v in store.items()]
    def _keys(this, a): return [k for k in store.keys()]
    def _values(this, a): return [v for v in store.values()]
    def _foreach(this, a):
        if not a: return UNDEF
        cb = a[0]; thisArg = a[1] if len(a) > 1 else UNDEF
        for k, v in list(store.items()):
            _call_with_this(cb, thisArg, [v, k, h])
        return UNDEF
    h.attrs['append'] = JSNative('append', _append)
    h.attrs['delete'] = JSNative('delete', _delete)
    h.attrs['get'] = JSNative('get', _get)
    h.attrs['has'] = JSNative('has', _has)
    h.attrs['set'] = JSNative('set', _set)
    h.attrs['entries'] = JSNative('entries', _entries)
    h.attrs['keys'] = JSNative('keys', _keys)
    h.attrs['values'] = JSNative('values', _values)
    h.attrs['forEach'] = JSNative('forEach', _foreach)
    return h
class JsRequestCtor(JsCtor):
    def __init__(self): super().__init__('Request')
    def __call__(self, u=UNDEF, i=UNDEF):
        h = HostObj('Request.instance', {})
        if isinstance(u, str): url = u
        elif u is UNDEF: url = 'undefined'
        elif u is None: url = 'null'
        elif isinstance(u, (HostObj, dict)):
            try: uv = js_get(u, 'url')
            except Exception: uv = UNDEF
            url = _tostr(uv) if js_truthy(uv) else _tostr(u)
        else: url = _tostr(u)
        h.attrs['url'] = url
        def _ig(k):
            if i is UNDEF or i is None: return UNDEF
            try: return js_get(i, k)
            except Exception: return UNDEF
        m = _ig('method')
        if not js_truthy(m): m = 'GET'
        sm = _hdr_str(m).upper()
        method = sm if sm in ('POST','PUT','DELETE','PATCH','OPTIONS','HEAD','GET') else _hdr_str(m)
        headers = _mk_headers_obj(_ig('headers'))
        h.attrs['method'] = method
        h.attrs['headers'] = headers
        h.attrs['body'] = _ig('body')
        mv = _ig('mode'); h.attrs['mode'] = mv if js_truthy(mv) else UNDEF
        cv = _ig('credentials'); h.attrs['credentials'] = cv if js_truthy(cv) else UNDEF
        kv = _ig('cache'); h.attrs['cache'] = kv if js_truthy(kv) else 'default'
        rv = _ig('redirect'); h.attrs['redirect'] = rv if js_truthy(rv) else 'follow'
        rf = _ig('referrer'); h.attrs['referrer'] = rf if js_truthy(rf) else 'about:client'
        iv = _ig('integrity'); h.attrs['integrity'] = iv if js_truthy(iv) else ''
        h.attrs['keepalive'] = js_truthy(_ig('keepalive'))
        sg = _ig('signal'); h.attrs['signal'] = sg if js_truthy(sg) else UNDEF
        def _clone(this, a):
            return JsRequestCtor()(url, {'method': method, 'headers': headers})
        h.attrs['clone'] = JSNative('clone', _clone)
        return h
class JsHeadersCtor(JsCtor):
    def __init__(self): super().__init__('Headers')
    def __call__(self, i=UNDEF):
        return _mk_headers_obj(i)
CLASS_STUBS = {
    'innerWidth': 1920, 'innerHeight': 1080, 'outerWidth': 1920, 'outerHeight': 1080, 'devicePixelRatio': 1,
    'Worker': JsCtor('Worker'), 'SharedWorker': JsCtor('SharedWorker'),
    'WebAssembly': HostObj('WebAssembly', {'Module': JsCtor('Module'), 'Instance': JsCtor('Instance'), 'Memory': JsCtor('Memory'), 'compile': lambda *a: UNDEF, 'instantiate': lambda *a: UNDEF}),
    'TextEncoder': JsCtor('TextEncoder'), 'TextDecoder': JsCtor('TextDecoder'),
    'URL': _URL_STUB,
    'Blob': JsCtor('Blob'),
    'MutationObserver': JsCtor('MutationObserver'), 'Image': JsCtor('Image'),
    'CSS': HostObj('CSS', {'supports': lambda *a: False}),
    'Request': JsRequestCtor(), 'Headers': JsHeadersCtor(),
}
HOST.update(CLASS_STUBS)
_EXTRA_GLOBALS = {}

_EXTRA_GLOBALS['Symbol'] = JsCtor('Symbol')
_EXTRA_GLOBALS['AggregateError'] = JsCtor('AggregateError')
_EXTRA_GLOBALS['Intl'] = HostObj('Intl', {})
_EXTRA_GLOBALS['Atomics'] = HostObj('Atomics', {})
_EXTRA_GLOBALS['BigUint64Array'] = JsCtor('BigUint64Array')
_EXTRA_GLOBALS['BigInt64Array'] = JsCtor('BigInt64Array')
_EXTRA_GLOBALS['DataView'] = JsCtor('DataView')
_EXTRA_GLOBALS['Map'] = JsCtor('Map')
_EXTRA_GLOBALS['BigInt'] = JsCtor('BigInt')
_EXTRA_GLOBALS['Set'] = JsCtor('Set')
_EXTRA_GLOBALS['Iterator'] = JsCtor('Iterator')
_EXTRA_GLOBALS['WeakMap'] = JsCtor('WeakMap')
_EXTRA_GLOBALS['WeakSet'] = JsCtor('WeakSet')
_EXTRA_GLOBALS['Proxy'] = JsCtor('Proxy')
_EXTRA_GLOBALS['FinalizationRegistry'] = JsCtor('FinalizationRegistry')
_EXTRA_GLOBALS['WeakRef'] = JsCtor('WeakRef')
_EXTRA_GLOBALS['escape'] = lambda *a: ''
_EXTRA_GLOBALS['unescape'] = lambda *a: ''
_EXTRA_GLOBALS['eval'] = lambda *a: UNDEF
_EXTRA_GLOBALS['SuppressedError'] = JsCtor('SuppressedError')
_EXTRA_GLOBALS['DisposableStack'] = JsCtor('DisposableStack')
_EXTRA_GLOBALS['AsyncDisposableStack'] = JsCtor('AsyncDisposableStack')
_EXTRA_GLOBALS['Float16Array'] = JsCtor('Float16Array')
_EXTRA_GLOBALS['SharedArrayBuffer'] = JsCtor('SharedArrayBuffer')
HOST.update(_EXTRA_GLOBALS)


_noop_u = lambda *a: UNDEF
from urllib.parse import urlsplit as _urlsplit
def _anchor_fields(href):
    try:
        h = href if isinstance(href, str) else _tostr(href)
    except Exception:
        h = ''
    try:
        u = _urlsplit(h, 'https://www.southwest.com/')
    except Exception:
        return {'protocol': '', 'host': '', 'hostname': '', 'port': '', 'pathname': '', 'search': '', 'hash': '', 'origin': ''}
    scheme = (u.scheme or '').lower()
    hostname = u.hostname or ''
    try: port = u.port
    except Exception: port = None
    if port is None or (scheme == 'https' and port == 443) or (scheme == 'http' and port == 80):
        port_s = ''
    else:
        port_s = str(port)
    host = hostname + ((':' + port_s) if port_s else '')
    path = u.path or '/'
    return {
        'protocol': (scheme + ':') if scheme else '', 'host': host, 'hostname': hostname, 'port': port_s,
        'pathname': path, 'search': ('?' + u.query) if u.query else '', 'hash': ('#' + u.fragment) if u.fragment else '',
        'origin': (scheme + '://' + host) if scheme else '',
    }
def _mk_el_stub(tag=None):
    t = HostObj('el', {
        'style': {}, 'setAttribute': _noop_u, 'getAttribute': lambda *a: None,
        'appendChild': _noop_u, 'append': _noop_u, 'addEventListener': _noop_u,
        'removeEventListener': _noop_u, 'getContext': lambda *a: None, 'src': '',
        'innerHTML': '', 'textContent': '', 'width': 0, 'height': 0,
    })
    if tag == 'a':
        state = {'href': ''}
        t.attrs['_AH'] = state
        def _href_get(this, a):
            return state['href']
        def _href_set(this, a):
            if a:
                v = a[0]
                state['href'] = v if isinstance(v, str) else _tostr(v)
            return UNDEF
        t.attrs['href'] = Accessor(JSNative('get href', _href_get), JSNative('set href', _href_set))
        for _fld in ('protocol','host','hostname','port','pathname','search','hash','origin'):
            def _mkget(_f):
                return JSNative('get ' + _f, lambda this, a, _ff=_f: _anchor_fields(state['href'])[_ff])
            t.attrs[_fld] = Accessor(_mkget(_fld), UNDEF)
    return t
def _mk_document_stub():
    return HostObj('document', {
        'currentScript': HostObj('script', {'src': 'https://www.southwest.com/assets/app/scripts/swa-common.js', 'nonce': 'z8og6tjUBBG78u9LRVMMH9GE'}),
        'cookie': '', 'location': HostObj('location', {'href': 'https://www.southwest.com/', 'origin': 'https://www.southwest.com', 'protocol': 'https:', 'host': 'www.southwest.com', 'hostname': 'www.southwest.com', 'port': '', 'pathname': '/', 'search': '', 'hash': ''}),
        'referrer': '', 'readyState': 'complete', 'hidden': False, 'visibilityState': 'visible',
        'documentElement': HostObj('html', {'lang': 'en', 'getAttribute': lambda *a: None, 'hasAttribute': lambda *a: False, 'setAttribute': _noop_u, 'style': {}}),
        'body': HostObj('body', {'appendChild': _noop_u, 'append': _noop_u, 'removeChild': _noop_u, 'style': {}}),
        'head': HostObj('head', {'appendChild': _noop_u, 'append': _noop_u}),
        'createEvent': lambda kind=None: _make_event_obj(str(kind), '', {}),
        'createElement': lambda tag=None: _mk_el_stub(tag if isinstance(tag, str) else (None if tag is None else _tostr(tag))),
        'createElementNS': lambda ns=None, tag=None: _mk_el_stub(tag if isinstance(tag, str) else (None if tag is None else _tostr(tag))),
        'createTextNode': lambda t=None: HostObj('text', {'textContent': t}),
        'createDocumentFragment': lambda *a: HostObj('fragment', {'appendChild': _noop_u}),
        'getElementsByTagName': lambda *a: [], 'getElementsByClassName': lambda *a: [],
        'getElementById': lambda *a: None, 'querySelector': lambda *a: None, 'querySelectorAll': lambda *a: [],
        'addEventListener': _add_event_listener, 'removeEventListener': lambda *a: UNDEF,
        'hasFocus': lambda *a: True,
    })
HOST['document'] = _mk_document_stub()
HOST['location'] = HostObj('location', {'href': 'https://www.southwest.com/', 'origin': 'https://www.southwest.com', 'protocol': 'https:', 'host': 'www.southwest.com', 'hostname': 'www.southwest.com', 'port': '', 'pathname': '/', 'search': '', 'hash': ''})
HOST['location'].attrs['toString'] = lambda *a: 'https://www.southwest.com/'
if 'location' in HOST['document'].attrs and isinstance(HOST['document'].attrs['location'], HostObj):
    HOST['document'].attrs['location'].attrs['toString'] = lambda *a: 'https://www.southwest.com/'
HOST['screen'] = HostObj('screen', {'width': 1920, 'height': 1080, 'availWidth': 1920, 'availHeight': 1040, 'colorDepth': 24, 'pixelDepth': 24})
HOST['navigator'] = HostObj('navigator', {
    'userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
    'appName': 'Netscape', 'appVersion': '5.0 (Windows NT 10.0; Win64; x64)', 'platform': 'Win32',
    'language': 'zh-CN', 'languages': ['zh-CN', 'zh', 'en'], 'hardwareConcurrency': 8, 'deviceMemory': 8,
    'webdriver': False, 'maxTouchPoints': 0, 'vendor': 'Google Inc.', 'plugins': [], 'mimeTypes': [],
    'cookieEnabled': True, 'onLine': True, 'pdfViewerEnabled': False, 'productSub': '20030107',
    'userAgentData': HostObj('NavigatorUAData', {
        'brands': [HostObj('brand', {'brand': 'Chromium', 'version': '146'}), HostObj('brand', {'brand': 'Not-A.Brand', 'version': '24'}), HostObj('brand', {'brand': 'Google Chrome', 'version': '146'})],
        'mobile': False, 'platform': 'Windows',
        'getHighEntropyValues': lambda *a: JsPromise('fulfilled', HostObj('hints', {'architecture': 'x86', 'bitness': '64', 'platformVersion': '15.0.0'})),
    }),
    'sendBeacon': lambda *a: True,
    'permissions': HostObj('Permissions', {'query': lambda *a: JsPromise('fulfilled', HostObj('PermissionStatus', {'state': 'prompt'}))}),
})

def _host_lookup(name):
    if name in HOST and HOST[name] is not None:
        return HOST[name]
    if name and name[0].isupper():
        c = JsCtor(name); HOST[name] = c
        return c
    MISSING_HOST.add(name)
    raise VMError(f'MISSING HOST GLOBAL {name!r}')

def h180(c, L):
    U = G[L]
    c.EF.append(_host_lookup(U))

def h156(c, U, L):
    R = G[U]; b = G[L]
    d = _host_lookup(R)
    c.EF.append(js_get(d, b))

def h24(c):
    c.EF[-1] = js_to_num(c.EF[-1])


def _construct(fn, args):
    if isinstance(fn, JSBound):
        return _construct(fn.fn, list(fn.pre) + list(args))
    if isinstance(fn, JsDateCtor):
        return fn.construct(args)
    if isinstance(fn, VMClosure):
        proto = js_get(fn, 'prototype')
        inst = {'__proto__': proto} if isinstance(proto, dict) else {}
        r = fn(args, inst)
        if isinstance(r, (dict, list, HostObj)): return r
        return inst
    if callable(fn):
        return fn(*args)
    raise VMError(f'not a constructor: {fn!r}')

def h70(c):
    L = c.EF[-2]; c.EF[-2] = _call(L, [c.EF[-1]], c); c.EF.pop()
def h115(c, Q, U, L):
    R = c.M.J(Q); fn = c.EF[-1]; c.EF[-1] = _call(fn, [R, U, L], c)
def h122(c):
    fn = c.EF[-4]; a1, a2, a3 = c.EF[-3], c.EF[-2], c.EF[-1]
    c.EF[-4] = _call(fn, [a1, a2, a3], c); del c.EF[-3:]
def h142(c, K, q, O):
    n = _call(c.EF[-2], [c.EF[-1]], c); c.M.El(K, n)
    c.EF[-2] = c.M.J(q); c.EF[-1] = c.M.J(O)
def h65(c, U, L):
    R = c.M.J(U); b = c.M.J(L); n = c.EF[-2]; h = c.EF[-1]
    c.EF[-2] = _call(n, [h, R, b], c); c.EF.pop()
def h54(c, K, q, O):
    n = c.M.J(K); h = c.M.J(q); R = c.M.J(O); o = c.EF[-2]; z = c.EF[-1]
    c.EF[-2] = _call(o, [z, n, h, R], c); c.EF.pop()
def h36(c, D, K, q):
    n = c.M.J(D); h = c.M.J(K); O = c.EF[-3]; o = c.EF[-2]; z = c.EF[-1]
    R = _call(O, [o, z, n, h], c); c.M.El(q, R); del c.EF[-3:]
def h68(c):
    L = c.EF[-7]; args = c.EF[-6:]
    c.EF[-7] = _call(L, args, c); del c.EF[-6:]
def h85(c):
    L = c.EF[-4]; c.EF[-4] = _construct(L, [c.EF[-3], c.EF[-2], c.EF[-1]]); del c.EF[-3:]
def h193(c):
    L = c.EF[-3]; c.EF[-3] = _construct(L, [c.EF[-2], c.EF[-1]]); del c.EF[-2:]
def h105(c):
    L = c.EF[-1]; c.EF[-1] = _construct(L, [])
def h7(c):
    L = c.EF[-2]; c.EF[-2] = _construct(L, [c.EF[-1]]); c.EF.pop()
def h86(c, b):
    d = _int32(c.EF[-1]) ^ _int32(c.M.J(b)); R = c.EF[-2]
    c.EF[-2] = _call(R, [d], c); c.EF.pop()
def h48(c, L):
    n = c.EF[-2]; h = c.EF[-1]; b = _int32(n) ^ _int32(h); R = c.EF[-3]
    d = _call(R, [b], c); c.M.El(L, d); del c.EF[-3:]
def h87(c, U, L):
    h = c.EF[-2]; R = c.EF[-1]; b = _call(h, [R], c)
    c.M.El(U, b); c.EF[-2] = c.M.J(L); c.EF.pop()
def h18(c, U, L):
    R = c.M.J(U); b = c.M.J(L); h = c.EF[-1]; c.EF[-1] = _call(h, [R, b], c)
def h202(c, U, L):
    R = c.M.J(U); b = c.M.J(L); c.EF.append(_call(R, [b], c))
def h37(c):
    o = c.EF[-2]; k = c.EF[-1]; m = js_get(o, k)
    c.EF[-2] = _call_with_this(m, o, []); c.EF.pop()
def h69(c, L):
    b = G[L]; d = c.EF[-1]; m = js_get(d, b); _call_with_this(m, d, []); c.EF.pop()
def h133(c, L):
    Q = L
    n = len(c.EF)
    thisArg = c.EF[-(2 + Q)]
    fn = c.EF[-(1 + Q)]
    args = c.EF[-Q:] if Q > 0 else []
    if not isinstance(fn, VMClosure) and not callable(fn):
        raise VMError(f'h133 Q={Q} len={n} this={type(thisArg).__name__} fn={repr(fn)[:80]} tail={[repr(x)[:40] for x in c.EF[-5:]]}')
    c.EF[-(2 + Q)] = _call_with_this(fn, thisArg, list(args))
    del c.EF[-(1 + Q):]
def h75(c, O, o):
    z = c.EF[-2]; n = c.EF[-1]
    R = m(c.vm, O, int(n), int(z), c.M)
    h = c.EF[-3]
    b = _call(h, [R], c)
    c.EF[-3] = c.M.J(o); del c.EF[-2:]
def h112(c):
    z = c.EF[-3]; n = c.EF[-2]; O = c.EF[-1]
    c.EF[-3] = m(c.vm, int(O), int(z), int(n), c.M); del c.EF[-2:]
def h4(c):
    v = c.EF[-1]
    if v is None or v is UNDEF: raise VMError(f'TypeError: {v} is not an object')
    c.EF[-1] = v

def h79(c):
    c.EF.append(lambda s: _str_charCodeAt(s, 0))
def h67(c):
    def poison():
        raise VMError('poison function called (null[0])')
    c.EF.append(poison)


def js_set(o, k, v):
    if o is UNDEF or o is None:
        raise VMError("TypeError: Cannot set properties of " + ('undefined' if o is UNDEF else 'null') + " (setting '" + _tostr(k) + "')")
    if isinstance(o, VMClosure):
        cur = o.attrs.get(k)
        if isinstance(cur, Accessor):
            if cur.set is not UNDEF and cur.set is not None: _call_with_this(cur.set, o, [v])
        else:
            o.attrs[k] = v
    elif isinstance(o, HostObj):
        cur = o.attrs.get(k)
        if isinstance(cur, Accessor):
            if cur.set is not UNDEF and cur.set is not None: _call_with_this(cur.set, o, [v])
        else:
            o.attrs[k] = v
    elif isinstance(o, WindowObj):
        cur = o.attrs.get(k)
        if isinstance(cur, Accessor):
            if cur.set is not UNDEF and cur.set is not None: _call_with_this(cur.set, o, [v])
        else:
            o.attrs[k] = v
    elif isinstance(o, dict):
        cur = o
        while isinstance(cur, dict):
            if k in cur and isinstance(cur[k], Accessor):
                if cur[k].set is not UNDEF and cur[k].set is not None:
                    _call_with_this(cur[k].set, o, [v]); return
                cur = cur.get('__proto__'); continue
            break
        o[k] = v
    elif isinstance(o, JsArguments):
        i = _num_index(k)
        if i is not None: _aset(o, i, v)
    elif isinstance(o, list):
        i = int(k)
        while len(o) <= i: o.append(UNDEF)
        o[i] = v
    elif isinstance(o, JsTypedArray):
        i = _num_index(k)
        if i is not None and 0 <= i < o.length: o.set(i, v)
    elif isinstance(o, JsArrayBuffer):
        pass
    elif hasattr(o, '__dict__'):
        try: setattr(o, str(k), v)
        except Exception: pass
    # primitives/strings: ignore write (JS sloppy mode)

def xdec(key, val_idx):
    z = f'{key},{val_idx}'
    v = _j.get(z)
    if v is None:
        v = _j[z] = xdecode_raw(key, G[val_idx])
    return v

# ---- assignments / defineProperty ----
def h52(c):
    js_set(c.EF[-3], c.EF[-2], c.EF[-1]); del c.EF[-3:]
def h66(c):
    js_set(c.EF[-3], c.EF[-2], c.EF[-1]); del c.EF[-3:]
def h47(c):
    L = c.EF[-1]; js_set(c.EF[-3], c.EF[-2], L); c.EF[-3] = L; del c.EF[-2:]
def h189(c, h):
    R = c.EF[-1]; Q = _int32(R) ^ _int32(h)
    js_set(c.EF[-3], c.EF[-2], Q); del c.EF[-3:]
def h120(c, z, n):
    h = c.EF[-3]; R = c.EF[-2]; b = c.EF[-1]
    js_set(h, R, b)
    d = c.M.J(z); c.M.El(n, d); del c.EF[-3:]
def h158(c, n, h):
    d = c.M.J(n); R = c.EF[-2]; b = c.EF[-1]
    js_set(R, b, d); c.EF[-2] = c.M.J(h); c.EF.pop()
def h50(c):
    o = c.EF[-2]; k = c.EF[-1]
    if isinstance(o, dict): o.pop(k, None)
    elif isinstance(o, list):
        try: o[int(k)] = UNDEF
        except Exception: pass
    c.EF[-2] = True; c.EF.pop()
def h125(c, z, n):
    h = c.EF[-3]; R = c.EF[-2]; b = c.EF[-1]
    js_set(h, R, b)
    Q = len(c.EF) - 3
    c.EF[Q] = h; c.EF[Q + 1] = z; c.EF[Q + 2] = c.M.J(n)
def h27(c, n, h):
    R = c.EF[-3]; b = c.EF[-2]; d = c.EF[-1]
    js_set(R, b, d); js_set(R, n, h)
    c.EF[-3] = R; del c.EF[-2:]
def h32(c, h):
    R = c.EF[-2]; b = c.EF[-1]
    js_set(R, b, h)
    d = c.EF[-4]; Q = c.EF[-3]
    js_set(d, Q, R)
    c.EF[-4] = d; del c.EF[-3:]
def h97(c, z, n):
    b = c.M.J(z); h = c.EF[-2]; R = c.EF[-1]
    js_set(h, R, b)
    Q = len(c.EF) - 2
    c.EF[Q] = h; c.EF[Q + 1] = n
def h15(c, z, n, h):
    R = c.EF[-1]; js_set(R, z, n)
    c.EF[-1] = R; c.EF.append(h)
def h77(c, n, h):
    R = c.EF[-3]; b = c.EF[-2]; d = c.EF[-1]
    js_set(R, b, d); c.M.El(n, R)
    c.EF[-3] = c.M.J(h); del c.EF[-2:]
def h149(c, o, z, n):
    h = c.EF[-2]; R = c.EF[-1]
    js_set(h, R, o)
    d = len(c.EF) - 2
    c.EF[d] = h; c.EF[d + 1] = z; c.EF[d + 2] = n
def h190(c, o, z, n):
    h149(c, o, z, n)
def h166(c, d, S, T):
    i = G[d]
    I = c.EF[-3]; B = c.EF[-2]; V = c.EF[-1]
    js_set(I, B, V)
    J = xdec(i, S)
    o = len(c.EF) - 3
    c.EF[o] = I; c.EF[o + 1] = J; c.EF[o + 2] = T
def h103(c, U, R):
    h = G[U]; d = c.M.J(R); b = c.EF[-1]
    js_set(b, h, d); c.EF[-1] = b
def h134(c, R, b):
    d = c.EF[-1]; js_set(d, R, b); c.EF[-1] = d
def h201(c, z, n):
    b = c.M.J(z); d = _int32(b) & _int32(n)
    h = c.EF[-2]; R = c.EF[-1]
    js_set(h, R, d); c.EF[-2] = h; c.EF.pop()
def h197(c, L):
    O = c.EF[-4]; o = c.EF[-3]; z = c.EF[-2]; n = c.EF[-1]
    b = _call_with_this(O, UNDEF, [o, z, n])
    h = c.EF[-6]; R = c.EF[-5]
    js_set(h, R, b)
    Q = len(c.EF) - 6
    c.EF[Q] = h; c.EF[Q + 1] = L; del c.EF[-(4):]
def h92(c, L):
    n = L
    h = c.EF[-2]; R = c.EF[-1]; Q = _int32(h) & _int32(R)
    b = c.EF[-4]; d = c.EF[-3]
    js_set(b, d, Q); c.M.El(n, b); del c.EF[-4:]
def h95(c, q, O):
    o = c.EF[-5]; z = c.EF[-4]; n = c.EF[-3]; h = c.EF[-2]; R = c.EF[-1]
    b = _call_with_this(o, UNDEF, [z, n, h, R])
    c.M.El(q, b); c.EF[-5] = c.M.J(O); del c.EF[-4:]

# ---- xdecode family ----
def h188(c, U):
    I = U
    key = c.EF[-1]
    K = xdec(key, I)
    V = c.EF[-2]
    q = _call_with_this(_RegExp_ctor, UNDEF, [K, V])
    J = c.EF[-4]; D2 = c.EF[-3]
    js_set(J, D2, q); c.EF[-4] = J; del c.EF[-3:]
def h199(c, I, B):
    key = c.EF[-1]
    D = xdec(key, I)
    K = c.M.J(B)
    J = c.EF[-2]
    js_set(J, D, K); c.EF[-2] = J; c.EF.pop()
def h148(c, I, B):
    key = c.EF[-1]
    D = xdec(key, I)
    K = c.M.J(B)
    J = c.EF[-2]
    js_set(J, D, K); del c.EF[-2:]
def h139(c, T, U):
    I = G[U]
    key = c.EF[-1]
    J = xdec(key, T)
    V = c.EF[-2]
    js_set(V, J, None)
    c.EF[-2] = V; c.EF[-1] = I
def h195(c, Q, J):
    V = G[Q]; D = c.EF[-1]
    dec = xdec(V, J)
    c.EF[-1] = D; c.EF.append(D); c.EF.append(dec)
def h33(c, d, B, U):
    I = G[d]; V = G[U]
    dec = xdec(I, B)
    c.EF.append(dec); c.EF.append(V)
def h59(c, d, Q, J):
    B = G[d]; V = G[Q]
    dec = xdec(V, J)
    c.EF.append(B); c.EF.append(dec)
def h6(c, I, B):
    key = c.EF[-1]
    D = xdec(key, I)
    J = c.EF[-2]; K = js_get(J, D)
    c.M.El(B, K); del c.EF[-2:]
def h45(c, Q, B):
    I = G[Q]
    V = c.EF[-2]; J = c.EF[-1]; D = js_get(V, J)
    dec = xdec(I, B)
    c.EF[-2] = js_get(D, dec); c.EF.pop()
def h72(c, Q, B):
    I = G[Q]
    dec = xdec(I, B)
    V = c.EF[-1]; D = js_get(V, dec)
    c.EF[-1] = D; c.EF.append(D)
def h108(c, d, T, U):
    S = G[d]; I = G[U]
    V = xdec(S, T)
    B = c.EF[-1]; J = js_get(B, V)
    c.EF[-1] = J; c.EF.append(I)
def h13(c, Q, B):
    I = G[Q]; D = xdec(I, B)
    V = c.EF[-2]; J = c.EF[-1]
    c.EF[-2] = _call_with_this(V, UNDEF, [J, D]); c.EF.pop()
def h44(c, I, Q, V):
    B = G[Q]
    D = xdec(B, V)
    J = c.EF[-1]
    js_set(J, I, D); c.EF[-1] = J
def h35(c, Q, J):
    V = G[Q]; D = c.Eb
    dec = xdec(V, J)
    c.EF.append(D); c.EF.append(dec)
def h91(c, d, T, I):
    S = G[d]
    V = xdec(S, T)
    B = c.EF[-1]; J = js_get(B, V)
    c.EF[-1] = J; c.EF.append(c.M.J(I))
def h17(c, b, d, Q, U):
    P = G[b]
    B = xdec(P, d)
    I = c.EF[-1]; V = js_get(I, B)
    c.EF[-1] = V; c.EF.append(U); c.EF.append(Q)
def h8(c, Q, J):
    V = G[Q]
    K = xdec(V, J)
    D = c.EF[-1]
    fn = js_get(D, K)
    c.EF[-1] = _call_with_this(fn, D, [])
def h76(c, d, T, I):
    S = G[d]
    J = xdec(S, T)
    B = c.EF[-2]; V = c.EF[-1]
    js_set(B, V, J); c.EF[-2] = B; c.EF[-1] = I
def h128(c, T, Q, B):
    I = G[Q]
    key = c.EF[-1]
    J = xdec(key, T)
    D = xdec(I, B)
    c.EF[-1] = _call_with_this(REGEXP, UNDEF, [D, J])
def h131(c, d, Q, V):
    I = G[d]
    if I not in HOST: raise VMError(f'ReferenceError: {I} is not defined')
    J = HOST[I]
    B = G[Q]
    dec = xdec(B, V)
    c.EF.append(J); c.EF.append(dec)
def h137(c, I, Q, V):
    B = G[Q]
    J = c.M.J(I)
    dec = xdec(B, V)
    c.EF.append(J); c.EF.append(dec)
def h141(c, I, Q, V):
    h137(c, I, Q, V)
def h150(c, d, I, B):
    T = G[d]
    V = xdec(T, I)
    c.EF.append(V); c.EF.append([]); c.EF.append(B)
def h96(c, i, Q, T):
    S = G[Q]
    V = xdec(c.EF[-1], i)
    B = c.EF[-2]; J = js_get(B, V)
    b = xdec(S, T)
    c.EF[-2] = J; c.EF[-1] = b

def _RegExp_ctor(*a):
    return RE_OBJ(a)
def _Li(x, y=None):
    return RE_OBJ((x, y))
class RegExpObj:
    def __init__(self, pattern='', flags=''):
        if isinstance(pattern, RegExpObj):
            flags = pattern.flags; pattern = pattern.pattern
        self.pattern = '' if pattern is None else str(pattern)
        self.flags = '' if flags is None or flags is UNDEF else str(flags)
    def __repr__(self): return f'RegExp({self.pattern!r},{self.flags!r})'
def _re_test(r, x): return _js_match(str(x), r) is not None
def _re_exec(r, x):
    m = _js_match(str(x), r)
    return m if m is not None else None
def RE_OBJ(a):
    if isinstance(a, (tuple, list)):
        return RegExpObj(*a) if len(a) > 1 else RegExpObj(a[0] if a else '')
    return RegExpObj(a)
REGEXP = lambda *a: RE_OBJ(a)


def h0(c, S, Q, I):
    T = G[Q]
    B = c.EF[-3]; V = c.EF[-2]; J = c.EF[-1]
    js_set(B, V, J)
    K = xdec(T, I)
    o = len(c.EF) - 3
    c.EF[o] = B; c.EF[o + 1] = S; c.EF[o + 2] = K
def h1(c, q, O):
    o = c.EF[-2]; z = c.EF[-1]; R = _int32(o) & _int32(z)
    n = c.EF[-4]; h = c.EF[-3]
    js_set(n, h, R)
    b = c.M.J(q)
    Q = len(c.EF) - 4
    c.EF[Q] = b; c.EF[Q + 1] = O
    del c.EF[-(2):]

def h64(c, U):
    c.EF.append(RegExpObj(G[U]))

def h117(c, B, Q, J):
    c.M.El(B, c.EF[-1])
    c.EF[-1] = xdec(G[Q], J)


_DIGITS = '0123456789abcdefghijklmnopqrstuvwxyz'
def _num_tostring(v, radix=UNDEF):
    x = js_to_num(v)
    if radix is UNDEF or radix is None or int(js_to_num(radix)) == 10:
        if x != x: return 'NaN'
        if x == float('inf'): return 'Infinity'
        if x == float('-inf'): return '-Infinity'
        if x == 0: return '0'
        if float(x).is_integer():
            ai = int(x)
            if abs(ai) < 1e21: return str(ai)
        r = repr(float(x))
        if r.endswith('.0'): r = r[:-2]
        return r
    r = int(js_to_num(radix))
    if r < 2 or r > 36: raise VMError('RangeError radix')
    if x != x: return 'NaN'
    neg = x < 0
    x = abs(x)
    ip = int(x)
    fp = x - ip
    if ip == 0: digs = '0'
    else:
        ds = []
        while ip > 0:
            ds.append(_DIGITS[ip % r]); ip //= r
        digs = ''.join(reversed(ds))
    if fp > 0:
        fs = []
        for _ in range(52):
            fp *= r
            d = int(fp)
            fs.append(_DIGITS[d])
            fp -= d
            if fp <= 1e-15: break
        digs += '.' + ''.join(fs)
    return ('-' if neg else '') + digs

def _num_tofixed(v, n=0):
    return f'{float(js_to_num(v)):.{int(js_to_num(n))}f}'
def _num_toprecision(v, n=UNDEF):
    x = float(js_to_num(v))
    if n is UNDEF: return _num_tostring(v)
    return f'{x:.{int(js_to_num(n))}g}'
def _num_valueof(v): return js_to_num(v)

def _js_num_prop(x, k):
    if k == 'toString': return lambda radix=UNDEF: _num_tostring(x, radix)
    if k == 'toFixed': return lambda n=0: _num_tofixed(x, n)
    if k == 'toPrecision': return lambda n=UNDEF: _num_toprecision(x, n)
    if k == 'valueOf': return lambda: js_to_num(x)
    if k == 'toExponential': return lambda n=UNDEF: repr(float(js_to_num(x)))
    return UNDEF

def _js_str_prop(s, k):
    m = _STR_METHODS.get(k)
    if m: return _method_obj('str', str(k), lambda this, a, _m=m, _s=s: _m(this if isinstance(this, str) else _s, *a))
    if k == 'length': return _js_strlen(s)
    if k == 'lastIndexOf': return JSNative('lastIndexOf', lambda this, a: _str_lastIndexOf(this if isinstance(this, str) else s, a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF))
    if k == 'trim': return JSNative('trim', lambda this, a: (this if isinstance(this, str) else s).strip())
    if k == 'valueOf' or k == 'toString': return JSNative(str(k), lambda this, a: this if isinstance(this, str) else s)
    if k == 'endsWith': return JSNative('endsWith', lambda this, a: (this if isinstance(this, str) else s).endswith(str(a[0] if a else UNDEF)))
    if k == 'startsWith': return JSNative('startsWith', lambda this, a: (this if isinstance(this, str) else s).startswith(str(a[0] if a else UNDEF)))
    if k == 'includes': return JSNative('includes', lambda this, a: str(a[0] if a else UNDEF) in (this if isinstance(this, str) else s))
    if k == 'replace': return JSNative('replace', lambda this, a: _js_replace(this if isinstance(this, str) else s, a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF))
    if k == 'replaceAll': return JSNative('replaceAll', lambda this, a: _js_replace(this if isinstance(this, str) else s, a[0] if a else UNDEF, a[1] if len(a) > 1 else UNDEF, True))
    if k == 'match': return JSNative('match', lambda this, a: _js_match(this if isinstance(this, str) else s, a[0] if a else UNDEF))
    if k == 'repeat': return JSNative('repeat', lambda this, a: (this if isinstance(this, str) else s) * int(js_to_num(a[0] if a else 0)))
    if k == 'padStart': return JSNative('padStart', lambda this, a: (this if isinstance(this, str) else s).rjust(int(js_to_num(a[0] if a else 0)), str(a[1] if len(a) > 1 else ' ')[:1] or ' '))
    if k == 'padEnd': return JSNative('padEnd', lambda this, a: (this if isinstance(this, str) else s).ljust(int(js_to_num(a[0] if a else 0)), str(a[1] if len(a) > 1 else ' ')[:1] or ' '))
    if k == 'normalize': return JSNative('normalize', lambda this, a: this if isinstance(this, str) else s)
    try:
        i = int(k)
        u = _u16_units(s)
        return _u16_str([u[i]]) if 0 <= i < len(u) else UNDEF
    except Exception:
        return UNDEF

def _js_replace(s, a, b, all_=False):
    if isinstance(a, RegExpObj):
        pat = a.pattern
        flags = a.flags or ''
        all_ = all_ or ('g' in flags)
        try: rx = re.compile(pat, (re.I if 'i' in flags else 0) | (re.M if 'm' in flags else 0) | (re.S if 's' in flags else 0))
        except Exception: rx = None
        rep = b if isinstance(b, str) else str(b)
        def rfun(m):
            if callable(rep): return _call_with_this(rep, UNDEF, [m.group(0)])
            out = ''
            for i, ch in enumerate(rep):
                if ch == '$' and i + 1 < len(rep):
                    nx = rep[i + 1]
                    if nx == '&': out += m.group(0)
                    elif nx.isdigit(): out += (m.group(int(nx)) or '') if int(nx) <= (m.lastindex or 0) else ''
                    else: out += '$' + nx
                    continue
                out += ch
            return out
        return rx.sub(rfun, s, count=0 if all_ else 1) if rx else s
    a = str(a)
    if all_: return s.replace(a, str(b))
    return s.replace(a, str(b), 1)

def _js_match(s, re_):
    if isinstance(re_, str):
        i = s.find(re_)
        return [re_] if i >= 0 else None
    if isinstance(re_, RegExpObj):
        try:
            fl = re_.flags or ''
            flags = (re.I if 'i' in fl else 0) | (re.M if 'm' in fl else 0) | (re.S if 's' in fl else 0)
            if 'g' in fl:
                out = [m.group(0) for m in re.finditer(re_.pattern, s, flags)]
                return out if out else None
            m = re.search(re_.pattern, s, flags)
        except Exception:
            return None
        if not m: return None
        return [m.group(0)]
    return None

def h153(c, R):
    b = c.EF[-2]; d = c.EF[-1]; Q = js_get(b, d)
    c.M.El(R, Q); c.EF[-2] = Q; c.EF.pop()

def h174(c):
    k = c.EF[-2]; o = c.EF[-1]
    if isinstance(o, dict): r = k in o
    elif isinstance(o, JsArguments):
        i = _num_index(k); r = (i is not None and i < len(o.items)) or k in ('length', 'callee')
    elif isinstance(o, list):
        try: r = (str(k).lstrip('-').isdigit() and 0 <= int(k) < len(o)) or k == 'length' or k in ('push','pop','slice','join','indexOf','concat','map','filter','forEach')
        except Exception: r = False
    elif isinstance(o, WindowObj): r = (k in o.attrs) or (k in HOST) or (isinstance(k, str) and k in DOM_CLASSES)
    elif isinstance(o, HostObj): r = k in o.attrs
    elif isinstance(o, (str,)): r = k == 'length' or (str(k).isdigit() and int(k) < len(o))
    else: r = False
    c.EF[-2] = r; c.EF.pop()
def _instanceof(o, ctor):
    if isinstance(ctor, JsArrayCtor): return isinstance(o, list)
    if isinstance(ctor, JsObjectCtor): return isinstance(o, (dict, list, HostObj, WindowObj)) or callable(o)
    if isinstance(ctor, JsFunctionCtor): return isinstance(o, (VMClosure, JSNative, JSBound, JsCtor)) or callable(o)
    if isinstance(ctor, (JsStringCtorT, JsString)): return isinstance(o, str)
    if isinstance(ctor, (JsNumberCtorT, JsNumber)): return isinstance(o, (int, float)) and not isinstance(o, bool)
    if isinstance(ctor, JsRegExpCtorT): return isinstance(o, RegExpObj)
    if isinstance(ctor, JsTypedArrayCtor): return isinstance(o, JsTypedArray) and o.kind == ctor.kind
    if isinstance(ctor, JsArrayBufferCtor): return isinstance(o, JsArrayBuffer)
    if isinstance(ctor, JsDateCtor): return isinstance(o, DateObj)
    if isinstance(ctor, JsRequestCtor): return isinstance(o, HostObj) and o.name == 'Request.instance'
    if isinstance(ctor, JsHeadersCtor): return isinstance(o, HostObj) and o.name == 'Headers.instance'
    if isinstance(ctor, JsErrorCtor):
        if not isinstance(o, JsError): return False
        if ctor.name == 'Error': return True
        return getattr(o, 'name', None) == ctor.name or o.get('name') == ctor.name
    if isinstance(ctor, JsCtor):
        if isinstance(o, HostObj): return o.name == ctor.name + '.instance' or o.name == ctor.name
        return False
    # VM closure / bound / native: walk __proto__ chain against ctor.prototype
    if isinstance(ctor, (VMClosure, JSBound, JSNative)):
        try: proto = js_get(ctor, 'prototype')
        except Exception: proto = UNDEF
        if proto is UNDEF or proto is None: return False
        cur = o
        for _ in range(64):
            if cur is proto: return True
            nxt = _obj_getProto(cur)
            if nxt is None or nxt is UNDEF or nxt is cur: return False
            cur = nxt
        return False
    if not callable(ctor) and not isinstance(ctor, JsCtor):
        raise VMError("TypeError: Right-hand side of 'instanceof' is not callable")
    return False
def h179(c):
    ctor = c.EF[-1]; o = c.EF[-2]
    c.EF[-2] = _instanceof(o, ctor); c.EF.pop()
def h23(c):
    o = c.EF[-1]; out = []
    if isinstance(o, dict): out = list(o.keys())
    elif isinstance(o, JsArguments): out = [str(i) for i in range(len(o.items))]
    elif isinstance(o, list): out = [str(i) for i in range(len(o))]
    elif isinstance(o, str): out = [str(i) for i in range(len(o))]
    elif isinstance(o, WindowObj): out = list(o.attrs.keys()) + list(HOST.keys())
    elif isinstance(o, HostObj): out = list(o.attrs.keys())
    c.EF[-1] = out

def h99(c):
    pat = c.EF[-1]; flags = c.EF[-2]
    c.EF[-2] = RegExpObj(pat, flags); c.EF.pop()

class _QObj:
    def __repr__(self): return '<Q iife>'
_QOBJ_SRC = open(ROOT + 'qobj_src.txt', encoding='utf-8').read()
QOBJ = _QObj()
QOBJ_PROTO = {'constructor': QOBJ}
def h176(c):
    c.EF.append(QOBJ)


def h58(c, z, n, h):
    R = c.M.J(n); c.EF.append(z); c.EF.append(R); c.EF.append(c.M.J(h))
def h62(c):
    raise _VMThrow(c.EF.pop())
def h71(c, O, o, z):
    n = c.EF[-1]; c.M.El(O, n)
    h = c.M.J(o); R = c.M.J(z); d = h
    c.EF[-1] = _call_with_this(d, UNDEF, [R])
def h73(c, z, L):
    n = G[L]; b = c.M.J(z); h = c.EF[-2]; R = c.EF[-1]
    js_set(h, R, b)
    Q = len(c.EF) - 2
    c.EF[Q] = h; c.EF[Q + 1] = n
def h88(c, d, Q, U):
    V = xdec(G[d], Q)
    c.EF.append(V); c.EF.append(c.M.J(U))
def h93(c, b, d, Q, U):
    S = G[b]; T = d; I = Q; B = U
    V = xdec(S, T)
    c.EF.append(V); c.EF.append(B); c.EF.append(I)
def h109(c, o, z, n):
    h = c.EF[-1]; R = _jsadd(h, o)
    d = len(c.EF) - 1
    c.EF[d] = R; c.EF.append(n); c.EF.append(z)
def h116(c):
    L = c.EF[-12]
    c.EF[-12] = _construct(L, c.EF[-11:]); del c.EF[-11:]
def h127(c):
    c.EF.append(LU_OBJ)
def h132(c):
    L = c.EF[-8]
    c.EF[-8] = _call_with_this(L, UNDEF, c.EF[-7:]); del c.EF[-7:]
def h136(c, n, h):
    R = c.EF[-1]; b = js_get(R, n)
    c.EF[-1] = b; c.EF.append(c.M.J(h))
def h154(c, R):
    b = c.EF[-1]; Q = js_get(b, R); d = c.EF[-2]
    c.EF[-2] = _jsadd(d, Q); c.EF.pop()
def h161(c, R, b):
    d = c.M.J(b); c.EF.append(_int32(R) & _int32(d))
def h168(c, K, q, O):
    h = c.M.J(K); o = c.EF[-3]; z = c.EF[-2]; n = c.EF[-1]
    R = _call_with_this(o, UNDEF, [z, n, h, q])
    c.M.El(O, R); del c.EF[-3:]
def h171(c):
    L = c.EF[-5]
    c.EF[-5] = _call_with_this(L, UNDEF, c.EF[-4:]); del c.EF[-4:]
def h172(c, n, h):
    R = c.M.J(n); b = c.M.J(h)
    c.EF.append(R); c.EF.append(b); c.EF.append(b)
_LK_B = [UNDEF]
def h175(c, U):
    # LF[175] calls LK(): on first call it builds the worker source string
    # "(" + Q + ")(self,96022,8," + JSON.stringify(Lh[483].a) + ")";
    # ToPrimitive(Q) reaches the VM-overridden Function.prototype.toString closure.
    if _LK_B[0] is UNDEF:
        try:
            vo = js_get(QOBJ, 'valueOf')
            r = _call_with_this(vo, QOBJ, []) if (vo is not UNDEF and vo is not None) else QOBJ
            if isinstance(r, (int, float, str, bool)) or r is None or r is UNDEF:
                sv = r
            else:
                ts = js_get(QOBJ, 'toString')
                sv = _call_with_this(ts, QOBJ, [])
            _LK_B[0] = {'src_head': '(' + _tostr(sv) + ')(self,96022,8,'}
        except Exception:
            _LK_B[0] = False
    if _LK_B[0] is False:
        c.EF[-4] = False
        del c.EF[-3:]
        return
    c.EF[-4] = True
    del c.EF[-3:]

_OLD_HANDLERS = {
            58: h58, 62: h62, 71: h71, 73: h73, 88: h88, 93: h93, 109: h109, 116: h116, 127: h127, 132: h132, 136: h136, 154: h154, 161: h161, 168: h168, 171: h171, 172: h172, 175: h175, 176: h176, 99: h99, 174: h174, 179: h179, 23: h23, 153: h153, 117: h117, 64: h64, 0: h0, 1: h1, 52: h52, 66: h66, 47: h47, 189: h189, 120: h120, 158: h158, 50: h50, 125: h125, 27: h27, 32: h32, 97: h97, 15: h15, 77: h77, 149: h149, 190: h190, 166: h166, 103: h103, 134: h134, 201: h201, 197: h197, 92: h92, 95: h95, 188: h188, 199: h199, 148: h148, 139: h139, 195: h195, 33: h33, 59: h59, 6: h6, 45: h45, 72: h72, 108: h108, 13: h13, 44: h44, 35: h35, 91: h91, 17: h17, 8: h8, 76: h76, 128: h128, 131: h131, 137: h137, 141: h141, 150: h150, 96: h96, 79: h79, 67: h67, 70: h70, 115: h115, 122: h122, 142: h142, 65: h65, 54: h54, 36: h36, 68: h68, 85: h85, 193: h193, 105: h105, 7: h7, 86: h86, 48: h48, 87: h87, 18: h18, 202: h202, 37: h37, 69: h69, 133: h133, 75: h75, 112: h112, 4: h4, 180: h180, 156: h156, 24: h24, 2: h2, 5: h5, 16: h16, 20: h20, 21: h21, 38: h38, 53: h53, 56: h56,
            61: h61, 106: h106, 114: h114, 121: h121, 123: h123, 126: h126,
            157: h157, 159: h159, 165: h165, 170: h170, 181: h181, 198: h198,
            101: h101, 185: h185, 200: h200, 196: h196, 104: h104, 184: h184,
            160: h160, 163: h163, 187: h187, 81: h81, 11: h11, 19: h19,
            49: h49, 55: h55, 57: h57, 40: h40, 83: h83, 84: h84, 29: h29,
            34: h34, 60: h60, 144: h144, 191: h191, 94: h94, 143: h143,
            173: h173, 177: h177, 155: h155, 26: h26, 46: h46, 90: h90,
            41: h41, 31: h31, 80: h80, 9: h9, 74: h74, 110: h110, 146: h146,
            186: h186, 39: h39, 194: h194, 192: h192, 22: h22, 78: h78,
            129: h129, 151: h151, 111: h111, 152: h152, 147: h147, 162: h162,
            10: h10, 42: h42, 28: h28, 30: h30, 167: h167, 182: h182,
            169: h169, 107: h107, 12: h12, 118: h118, 43: h43, 98: h98,
            100: h100, 140: h140, 130: h130, 178: h178, 164: h164, 145: h145,
            82: h82, 89: h89, 102: h102, 113: h113, 124: h124, 51: h51,
            119: h119, 14: h14, 3: h3, 135: h135, 25: h25, 63: h63, 138: h138, 183: h183}

import new_custom as _new_custom
import custom2 as _custom2
_CUSTOM1 = _new_custom.build(sys.modules[__name__])
_CUSTOM2 = _custom2.build(sys.modules[__name__])
_HMAP1 = json.load(open(ROOT + 'hmap1.json', encoding='utf-8'))
_HMAP2 = json.load(open(ROOT + 'hmap2.json', encoding='utf-8'))
_B1 = {}
for _k, _e in _HMAP1.items():
    _i = int(_k)
    if 'old' in _e:
        _B1[_i] = _OLD_HANDLERS[_e['old']]
    else:
        _B1[_i] = _CUSTOM1[_e['custom']]
HANDLERS = {}
for _k, _e in _HMAP2.items():
    _i = int(_k)
    if 'b1' in _e:
        HANDLERS[_i] = _B1[_e['b1']]
    elif 'old' in _e:
        HANDLERS[_i] = _OLD_HANDLERS[_e['old']]
    elif 'c2' in _e:
        HANDLERS[_i] = _CUSTOM2[_e['c2']]
    else:
        raise SystemExit('bad hmap2 entry ' + _k)


def _imms(ptr, h):
    out = []
    for w, off in READS.get(h, []):
        if w == 32: out.append(u32(ptr, off) & 0xFFFFFF)
        elif w == 24: out.append(u24(ptr, off))
        elif w == 16: out.append(u16(ptr, off))
        else: out.append(u8(ptr, off))
    return out

# ---------------- interpreter ----------------
def _f64_at(addr):
    return struct.unpack_from('<d', mem, addr)[0]

def _ef_c(ctx, U):
    c = ctx.c
    if U > len(c):
        raise VMError('RangeError: Invalid array length')
    k = c[-1]
    del c[len(c) - U:]
    if c:
        c[-1] = k

def _execute(vm, ctx, limit=400000, trace=None):
    # Faithful port of mod01.wasm func 13 D(p0=ptr, p1=state, p2=ctx)
    p0 = ctx.s; p1 = ctx.d
    l4 = l5 = l6 = l7 = 0
    l8 = 0
    l9 = l10 = l11 = l12 = l13 = l14 = l15 = l16 = l17 = l18 = l19 = l20 = 0
    l21 = 0
    l22 = l23 = l24 = l25 = l26 = l27 = 0
    l28 = 0; l29 = 0; l30 = 0
    g0 = 0
    steps = 0

    def b2():
        nonlocal g0, l7, l8, l6, p0, p1, l28, l21, l24, l27
        if g0:
            g0 = 0
            l7 = 0
            l8 -= 1
            if l8 == 0:
                p0 = l9; p1 = l10; l6 = l21 - l11; l28 = l28 - l12
            elif l8 == 1:
                p0 = l13; p1 = l14; l6 = l21 - l15; l28 = l28 - l16
            elif l8 == 2:
                p0 = l17; p1 = l18; l6 = l21 - l19; l28 = l28 - l20
            else:
                raise VMError('wasm trap B125')
            if l6 != l21:
                if l21 == 1:
                    if l24: l7 = l7 + 1
                elif l21 == 2:
                    if l27: l7 = 1
                    if l6 == 0:
                        if l24: l7 = l7 + 1
                else:
                    raise VMError('wasm trap B131')
                l21 = l6
                if l7:
                    _ef_c(ctx, l7)
            l21 += 1
            if l21 == 1: l24 = 1
            elif l21 == 2: l27 = 1
            else: raise VMError('wasm trap B138')

    while steps < limit:
        steps += 1
        ptr = p0; state = p1
        op = mem[ptr]
        row = BASE + state * ROW + op * 2
        h = mem[row]; ns = mem[row + 1]
        p1 = ns
        if trace:
            trace(steps, ptr, state, op, h)
        if _HOOK is not None:
            ctx.s = p0; ctx.d = p1
            global _CUR_L8
            _CUR_L8 = l8
            _HOOK(steps, ptr, state, op, h, ctx)
        # ---- control pseudo-ops (bundle2 mod01, 202..236) ----
        if h == 202:            # truthy -> jump far else p0+=5
            if js_truthy(ctx.EF.pop()):
                p1 = u8(ptr, 4); p0 = u32(ptr, 1) & 0xFFFFFF
            else:
                p0 = ptr + 5
            continue
        if h == 203:            # truthy -> p0+=3 else jump8
            if js_truthy(ctx.EF.pop()):
                p0 = ptr + 3
            else:
                p1 = u8(ptr, 2); p0 = u8(ptr, 1)
            continue
        if h == 204:            # p0 += 1; l21 -= 1; finally/return machinery
            p0 = ptr + 1
            l21 -= 1
            if l21 == 0:
                if l24: _ef_c(ctx, 1)
            elif l21 == 1:
                if l27: _ef_c(ctx, 1)
            else:
                raise VMError('wasm trap 204')
            continue
        if h == 205:            # truthy -> jump8 else p0+=3
            if js_truthy(ctx.EF.pop()):
                p1 = u8(ptr, 2); p0 = u8(ptr, 1)
            else:
                p0 = ptr + 3
            continue
        if h == 206:            # call u16
            l4 = u16(ptr, 1); l5 = u8(ptr, 3); p0 = ptr + 4
            l8 += 1
            if l8 == 1: l9 = l4; l10 = l5; l11 = 0; l12 = 0
            elif l8 == 2: l13 = l4; l14 = l5; l15 = 0; l16 = 0
            elif l8 == 3: l17 = l4; l18 = l5; l19 = 0; l20 = 0
            else: raise VMError('wasm trap 206')
            continue
        if h == 207:            # push {}
            ctx.EF.append({}); p0 = ptr + 1; continue
        if h == 208:            # try-enter far
            l4 = u32(ptr, 1) & 0xFFFFFF; l5 = u8(ptr, 4); p0 = ptr + 5
            if _CTRL_HOOK: _CTRL_HOOK('208', ptr, l4, l5, l28, l8, l12, l16, l20, ctx)
            l28 += 1; l29 = p0; l30 = p1
            if l8 == 1: l12 += 1
            elif l8 == 2: l16 += 1
            elif l8 == 3: l20 += 1
            elif l8 != 0: raise VMError('wasm trap 208')
            p1 = l5; p0 = l4
            continue
        if h == 209:            # push undefined
            ctx.EF.append(EC[4]); p0 = ptr + 1; continue
        if h == 210:            # push f64 table[imm8]
            addr = (u8(ptr, 1) << 3) + 177319
            ctx.EF.append(_f64_at(addr))
            p0 = ptr + 2; continue
        if h == 211:            # push null
            ctx.EF.append(EC[5]); p0 = ptr + 1; continue
        if h == 212:            # truthy -> jump16 else p0+=4
            if js_truthy(ctx.EF.pop()):
                p1 = u8(ptr, 3); p0 = u16(ptr, 1)
            else:
                p0 = ptr + 4
            continue
        if h == 213:            # indirect jump from two stack values
            p0 = int(js_to_num(ctx.EF.pop()))
            p1 = int(js_to_num(ctx.EF.pop()))
            continue
        if h == 214:            # l21 += 1 frame setup
            p0 = ptr + 1
            l21 += 1
            if l21 == 1: l22 = p0; l23 = p1; l24 = 0
            elif l21 == 2: l25 = p0; l26 = p1; l27 = 0
            else: raise VMError('wasm trap 214')
            l8 -= 1
            if l8 == 0: p0 = l9; p1 = l10
            elif l8 == 1: p0 = l13; p1 = l14
            elif l8 == 2: p0 = l17; p1 = l18
            else: raise VMError('wasm trap 214b')
            continue
        if h == 215:            # push 2e308
            ctx.EF.append(EC[6]); p0 = ptr + 1; continue
        if h == 216:            # unreachable
            raise VMError('wasm trap 216 (unreachable)')
        if h == 217:            # jump far
            p1 = u8(ptr, 4); p0 = u32(ptr, 1) & 0xFFFFFF; continue
        if h == 218:            # return stack top
            return ctx.EF.pop()
        if h == 219:            # push float(u16)
            ctx.EF.append(float(u16(ptr, 1))); p0 = ptr + 3; continue
        if h == 220:            # truthy -> p0+=5 else jump far
            if js_truthy(ctx.EF.pop()):
                p0 = ptr + 5
            else:
                p1 = u8(ptr, 4); p0 = u32(ptr, 1) & 0xFFFFFF
            continue
        if h == 221:            # slot[u8] = call-stack pop
            ctx.M.El(u8(ptr, 1), ctx.c.pop() if ctx.c else UNDEF)
            l21 -= 1
            p0 = ptr + 2; continue
        if h == 222:            # p0 += 1; l8 -= 1
            p0 = ptr + 1; l8 -= 1; continue
        if h == 223:            # jump16
            p1 = u8(ptr, 3); p0 = u16(ptr, 1); continue
        if h == 224:            # push []
            ctx.EF.append([]); p0 = ptr + 1; continue
        if h == 225:            # l21 -= 1 throw/restore machinery
            l21 -= 1
            if l21 == 0:
                if l24:
                    if l8:
                        g0 = 1; b2()
                    else:
                        raise _VMThrow(ctx.c.pop() if ctx.c else UNDEF)
                else:
                    p0 = l22; p1 = l23
            elif l21 == 1:
                if l27:
                    if l8:
                        g0 = 1; b2()
                    else:
                        raise _VMThrow(ctx.c.pop() if ctx.c else UNDEF)
                else:
                    p0 = l25; p1 = l26
            else:
                raise VMError('wasm trap 225')
            continue
        if h == 226:            # truthy -> p0+=4 else jump16
            if js_truthy(ctx.EF.pop()):
                p0 = ptr + 4
            else:
                p1 = u8(ptr, 3); p0 = u16(ptr, 1)
            continue
        if h == 227:            # call u24
            l4 = u32(ptr, 1) & 0xFFFFFF; l5 = u8(ptr, 4); p0 = ptr + 5
            l8 += 1
            if l8 == 1: l9 = l4; l10 = l5; l11 = 0; l12 = 0
            elif l8 == 2: l13 = l4; l14 = l5; l15 = 0; l16 = 0
            elif l8 == 3: l17 = l4; l18 = l5; l19 = 0; l20 = 0
            else: raise VMError('wasm trap 227')
            continue
        if h == 228:            # l28 -= 1; restore l29/l30
            if _CTRL_HOOK: _CTRL_HOOK('228', ptr, l29, l30, l28, l8, l12, l16, l20, ctx)
            l28 -= 1
            p0 = l29; p1 = l30
            if l8 == 1: l12 -= 1
            elif l8 == 2: l16 -= 1
            elif l8 == 3: l20 -= 1
            elif l8 != 0: raise VMError('wasm trap 228')
            continue
        if h == 229:            # store8 mem[u24] = u8
            mem[u32(ptr, 1) & 0xFFFFFF] = u8(ptr, 4)
            p0 = ptr + 5; continue
        if h == 230:            # push true
            ctx.EF.append(EC[2]); p0 = ptr + 1; continue
        if h == 231:            # push float(u32 & mask)
            ctx.EF.append(float(u32(ptr, 1) & 0xFFFFFF)); p0 = ptr + 4; continue
        if h == 232:            # unconditional jump8
            p1 = u8(ptr, 2); p0 = u8(ptr, 1); continue
        if h == 233:            # push false
            ctx.EF.append(EC[3]); p0 = ptr + 1; continue
        if h == 234 or h == 235:  # return undefined
            return UNDEF
        if h == 236:            # push float(u8)
            ctx.EF.append(float(u8(ptr, 1))); p0 = ptr + 2; continue
        # ---- JS handler (0..201) ----
        fn = HANDLERS.get(h)
        if fn is None:
            raise VMError(f'UNSUPPORTED h={h} at ptr={ptr} state={state} op={op} stack={len(ctx.EF)}')
        args = _imms(ptr, h)
        p0 = ptr + HLEN[h]
        _CUR_H[0] = h
        if l8:
            try:
                fn(ctx, *args)
            except _VMThrow as ex:
                g0 = 1; ctx.c.append(ex.value)
            except Exception as ex:
                g0 = 1; ctx.c.append(_exc_to_jsval(ex))
            b2()
        else:
            fn(ctx, *args)
        continue
    raise VMError(f'step limit {limit} at ptr={p0} state={p1}')

class VM:
    def __init__(self):
        self.globals = {}

if __name__ == '__main__':
    vm = VM()
    for entry in [(0, 0), (110466, 4), (81316, 6), (70553, 4)]:
        print(f'\n=== entry {entry}')
        try:
            r = _execute(vm, Ctx(entry[0], entry[1], Lu(), vm=vm))
            print('RESULT:', repr(r))
        except VMError as ex:
            print('VMError:', ex)
