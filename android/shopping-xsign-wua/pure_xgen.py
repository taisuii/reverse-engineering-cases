#!/usr/bin/env python
"""Pure-Python local generator for MTOP x-sign / x-mini-wua / x-sgext / wua / x-gst.

Stdlib only (bundled des_pure / aes_pure). No native .so, no unidbg, no RPC.
"""
import base64
import copy
import hashlib
import json
import os
import re
import struct
import time
import urllib.parse

from des_pure import DESCipher
import input_builder
import wua_long as _wua_long

WUA_DES_KEY = b"639d7z1a"
XSGEXT_MAGIC = bytes.fromhex("a103156b0a05b1264609100a00")
XS_A = "azYBCM007x"
XSGEXT_TAIL11 = bytes.fromhex("bba0444a352344451b4569")
MINI_WUA_TAIL22_TEMPLATE = (
    0, 2, 0xff, 0xff, 0x24, 0xe0, 0, 0, 0x34, 0x06,
    0, 0, 0, 0, 6, 0, 1, 0, 0, 8, 0, 4,
)
DEFAULT_CTX_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "samples", "device_ctx.example.json"
)


def _u32be(v):
    return struct.pack(">I", int(v) & 0xffffffff)


def _u32le(v):
    return struct.pack("<I", int(v) & 0xffffffff)


class PureXGen:
    def __init__(self, ctx=None):
        if ctx is None:
            with open(DEFAULT_CTX_PATH, encoding="utf-8") as f:
                ctx = json.load(f)
        elif isinstance(ctx, str):
            with open(ctx, encoding="utf-8") as f:
                ctx = json.load(f)
        self.ctx = copy.deepcopy(ctx)
        self._des = DESCipher(WUA_DES_KEY)
        self.L = int(self.ctx.get("start_L", 300))
        self.wua_counter = int(self.ctx.get("start_wua_counter", 1)) & 0xff
        self._ext_n = int(self.ctx.get("start_xmw_ext_seq", 0))
        self.sgext_call_n = 0

    @staticmethod
    def _b64d(s):
        return base64.b64decode(str(s) + "=" * ((4 - len(str(s)) % 4) % 4))

    def _sgext_full_fields(self, L):
        tpl = self.ctx.get("sgext_tpl_fields") or []
        n = self.sgext_call_n
        self.sgext_call_n += 1
        now_ms = int(time.time() * 1000)
        b_base = 0
        for k, v in tpl:
            if str(k) == "b":
                m = re.match(r"^(.*-3-\d+&)(\d+)(&)(\d+)(&.*)$", str(v))
                if m:
                    b_base = int(m.group(2))
        f14_tpl = next((str(v) for k, v in tpl if str(k) == "14"), "")
        f14_parts = f14_tpl.split("&") if f14_tpl else []
        tpl_end = 0
        for p in f14_parts:
            raw = self._b64d(p)
            j = 0
            while j <= len(raw) - 8:
                if raw[j + 4:j + 8] == b"\xa2\x01\x00\x00":
                    val = int.from_bytes(raw[j:j + 8], "little")
                    if 1700000000000 <= val <= 1900000000000:
                        tpl_end = max(tpl_end, val)
                        j += 8
                        continue
                j += 1
        delta = now_ms - tpl_end if tpl_end else 0
        out = []
        for k, v in tpl:
            k, v = str(k), str(v)
            if k == "b":
                m = re.match(r"^(.*-3-\d+&)(\d+)(&)(\d+)(&.*)$", v)
                if m:
                    c2 = 20 + (os.urandom(1)[0] % 80)
                    v = m.group(1) + str(int(m.group(2)) + n) + m.group(3) + str(c2) + m.group(5)
            elif k == "f":
                m = re.match(r"^(.*-)(\d+)$", v)
                if m:
                    v = m.group(1) + str(int(m.group(2)) + n)
            elif k == "23":
                m = re.match(r"^(\d+&-1\.0000&0&0&0&)(\d+)(&0&0&0&0&)(\d+)$", v)
                if m:
                    v = m.group(1) + str(int(m.group(2)) + n) + m.group(3) + str(int(m.group(4)) + n)
            elif k == "28":
                raw = bytearray(self._b64d(v))
                raw[1] = 0x7f
                raw[2] = (raw[2] + n) & 0xff
                raw[3:5] = os.urandom(2)
                v = base64.b64encode(bytes(raw)).decode()
            elif k == "31":
                v = base64.b64encode(b"\x01" + os.urandom(2) + b"\x03" + os.urandom(4)).decode()
            elif k == "32":
                v = base64.b64encode(os.urandom(10)).decode()
            elif k == "34":
                tail_len = 12 + (os.urandom(1)[0] & 3)
                raw = (
                    b"\x02\x05" + os.urandom(4)
                    + bytes.fromhex("00040004000000000004") + os.urandom(tail_len)
                )
                v = base64.b64encode(raw).decode()
            elif k == "14" and f14_parts:
                new_parts = []
                for idx, p in enumerate(f14_parts):
                    raw = bytearray(self._b64d(p))
                    if idx == 0:
                        raw[6] = (b_base + n) & 0xff
                    j = 0
                    while j <= len(raw) - 8:
                        if raw[j + 4:j + 8] == b"\xa2\x01\x00\x00":
                            val = int.from_bytes(raw[j:j + 8], "little")
                            if 1700000000000 <= val <= 1900000000000:
                                raw[j:j + 8] = (val + delta).to_bytes(8, "little")
                                j += 8
                                continue
                        j += 1
                    new_parts.append(base64.b64encode(bytes(raw)).decode())
                v = "&".join(new_parts)
            out.append((k, v))
        return out

    def x_gst(self):
        ctx = self.ctx
        head = bytes.fromhex(ctx.get("gst_head_hex", ""))
        tail = bytes.fromhex(ctx.get("gst_tail_hex", ""))
        if len(head) != 2 or len(tail) != 2:
            h0 = os.urandom(1)[0]
            t0 = os.urandom(1)[0]
            head = bytes([h0, h0 ^ 0x0c])
            tail = bytes([t0, t0 ^ 0x0d])
        return base64.b64encode(head + os.urandom(40) + tail).decode("ascii")

    def _next_L(self):
        self.L += 1
        return self.L

    def _auto_xmw_ext(self, ts_sec):
        self._ext_n += 1
        n = self._ext_n
        seq = (0x10 + n) & 0xff
        c11 = (8 + n) & 0xff
        c16 = (0x0c4e + n * 0x101) & 0xffff
        c18 = (0x0c4b00 + n * 0x101) & 0xffffff
        evt_ts = int(self.ctx.get("xmw_ext_evt_ts", 0x6b2d24e4)) & 0xffffffff
        return (
            bytes([0x28, 0xff, 0x1f, 0x07, 0x00, 0x43, 0x00, 0x02, 0x00, seq, 0x00, c11, 0x00])
            + struct.pack(">H", c16)
            + b"\x00\x43\x00" + c18.to_bytes(3, "big")
            + b"\x01" + _u32be(evt_ts) + _u32be(ts_sec)
            + bytes([0x01, 0, 0, 0, 0, 0, 0, 0x03, 0x0c, 0x00])
        )

    def x_mini_wua(self, ts_sec=None, include_eeid=True, ext=None):
        ctx = self.ctx
        if ts_sec is None:
            ts_sec = int(time.time())
        self.wua_counter = (self.wua_counter + 1) & 0xff
        eeid = bytes.fromhex(ctx.get("eeid_hex", "")) if include_eeid else b""
        bool7 = bytes.fromhex(ctx.get("wua_bool7_hex", "01208500804100"))
        nib11 = bytes.fromhex(ctx.get("wua_nib11_hex", "002d340001000000040000"))
        hdr10 = int(ctx.get("wua_hdr10", 0x3f)) if include_eeid and eeid else 0x3e
        if ext is None:
            ext = self._auto_xmw_ext(ts_sec) if ctx.get("xmw_ext_auto") else bytes.fromhex(ctx.get("wua_ext_hex", ""))
        assert len(ext) <= 255

        r = os.urandom(7)
        hdr = bytes([r[0], 0x04, 0x21, r[1], r[2], r[3], r[4], r[5], r[6], 0x00, hdr10, 0x05, 0x00, 0x00])
        f32_tail = bytearray.fromhex(ctx["wua_f32_tail_hex"]) if ctx.get("wua_f32_tail_hex") else bytearray(MINI_WUA_TAIL22_TEMPLATE)
        f32_tail[20] = os.urandom(1)[0]
        f32_tail[8:10] = struct.pack(">H", int(ctx.get("pid", 0)) & 0xffff)
        f32 = b"\x01\x09\x23\x50\x00" + bytes([self.wua_counter]) + _u32be(ts_sec) + bytes(f32_tail)

        out = bytearray(hdr)
        for comp in (eeid, bool7, nib11, f32, ext):
            out.append(len(comp) & 0xff)
            out.extend(comp)

        for i in range(5, len(out)):
            out[i] ^= out[3 + ((~i) & 1)]
        pad = (-(len(out) - 2)) % 8
        if pad:
            out.extend(bytes([pad]) * pad)

        n = (len(out) - 2) // 8
        j = out[0] % n
        body = bytearray(out[:2])
        for idx in range(n):
            blk = bytes(out[2 + idx * 8:10 + idx * 8])
            if idx == j:
                body.extend(b ^ out[0] for b in blk)
            else:
                body.extend(self._des.encrypt_block(blk))
        return "a" + base64.b64encode(bytes(body)).decode("ascii")

    def x_sgext(self, L, k_odd=None, k_even=None):
        ctx = self.ctx
        if k_odd is None or k_even is None:
            rb = os.urandom(2)
            k_odd = rb[0] if k_odd is None else k_odd
            k_even = rb[1] if k_even is None else k_even
        head = list(ctx["sgext_head"])
        head[1] = str(ctx.get("pid", "13318"))
        head[2] = str(L)
        head[4] = str(ctx.get("session_ts", int(time.time())))
        rest = ctx.get("sgext_anon", "AwwAAAABAx8AHgAL")
        fields = ctx.get("sgext_fields")
        full = False
        if not fields and ctx.get("sgext_full_fields") and ctx.get("sgext_tpl_fields"):
            fields = self._sgext_full_fields(L)
            full = True
        for k, v in (fields or []):
            rest += "_" + str(k) + "_" + str(v)
        if full and ctx.get("sgext_tpl_trailing"):
            rest += "_"
        text = "#".join(head) + "_" + rest
        plain = XSGEXT_MAGIC + text.encode("latin1")
        masked = bytes(b ^ (k_even if i % 2 == 0 else k_odd) for i, b in enumerate(plain))
        raw = bytes([0x24, int(ctx.get("sgext_variant", 20)), k_odd, k_even]) + masked
        return base64.b64encode(raw).decode("ascii")

    def x_sign(self, inp, x_mini_wua, x_sgext, L, key0=None, key1=None, m_tail9=b"\x00" * 9, wua=None):
        ctx = self.ctx
        md5_src = f"{inp}&{x_mini_wua}&{wua}&{x_sgext}" if wua else f"{inp}&{x_mini_wua}&&{x_sgext}"
        m_head = hashlib.md5(md5_src.encode("latin1")).digest()
        m_const41 = bytes.fromhex(ctx["m_const41_hex"])
        hdr8 = bytes.fromhex(ctx.get("m_hdr8_hex", "dc3a2d6b79ecf295"))
        umt_raw = base64.b64decode(ctx["x_umt"] + "=" * ((4 - len(ctx["x_umt"]) % 4) % 4))
        m_mid = hdr8 + umt_raw + XSGEXT_TAIL11
        assert len(m_const41) == 41 and len(m_mid) == 43 and len(m_tail9) == 9
        M = m_head + m_const41 + _u32le(L) + m_mid + m_tail9
        sha9 = hashlib.sha1(M).digest()[1:10]
        if key0 is None or key1 is None:
            kb = os.urandom(2)
            key0 = kb[0] if key0 is None else key0
            key1 = kb[1] if key1 is None else key1
        t65 = sha9 + M[57:113]
        xored = bytes(t65[i] ^ (key0 if i % 2 == 0 else key1) for i in range(65))
        partB = b"\x00\x0b" + bytes([key0, key1]) + xored
        return XS_A + base64.b64encode(partB).decode("ascii")

    def build_input(self, api, v, data, ts=None, use_wua=False, **extra):
        ctx = self.ctx
        if ts is None:
            ts = str(int(time.time()))
        p = {
            "utdid": extra.get("utdid", ctx["utdid"]),
            "uid": extra.get("uid", ""),
            "reqbiz-ext": extra.get("reqbiz-ext", ""),
            "appKey": ctx["app_key"],
            "data": data,
            "t": str(ts),
            "api": api,
            "v": v,
            "sid": extra.get("sid", ""),
            "ttid": ctx["ttid"],
            "deviceId": ctx["device_id"],
            "lat": extra.get("lat", ""),
            "lng": extra.get("lng", ""),
            "extdata": ctx.get("extdata", "openappkey=DEFAULT_AUTH"),
            "x-features": ctx.get("x_features", "27"),
        }
        return input_builder.build_input(p, p["appKey"], use_wua=use_wua), str(ts)

    def wua_long(self, ts_us=None, counter=None, k0=None, k1=None):
        return _wua_long.encode_token(self.ctx, ts_us=ts_us, counter=counter, k0=k0, k1=k1)["wua"]

    def generate(self, api, v, data, ts=None, L=None, include_eeid=True,
                 include_wua=False, include_gst=False, host=None, **extra):
        ext = extra.pop("ext", None)
        inp, ts_str = self.build_input(api, v, data, ts=ts, use_wua=False, **extra)
        if L is None:
            L = self._next_L()
        else:
            self.L = max(self.L, int(L))
        xmw = self.x_mini_wua(ts_sec=int(ts_str), include_eeid=include_eeid, ext=ext)
        xsg = self.x_sgext(L)
        wua = self.wua_long() if include_wua else None
        xs = self.x_sign(inp, xmw, xsg, L, wua=wua)
        toks = {"x-sign": xs, "x-sgext": xsg, "x-mini-wua": xmw, "x-umt": self.ctx["x_umt"]}
        gst = self.x_gst() if include_gst else None
        if gst:
            toks["x-gst"] = gst
        headers = self.http_headers(api, v, data, ts_str, toks, **extra)
        target_host = host or self.ctx.get("mtop_host") or os.environ.get("MTOP_HOST", "mtop.example.com")
        out = {
            "INPUT": inp, "t": ts_str, "L": L, "tokens": toks,
            "headers": headers, "api": api, "v": v, "data": data,
            "url": "https://%s/gw/%s/%s/" % (target_host, api.lower(), v),
        }
        if gst:
            out["x-gst"] = gst
        if wua:
            out["wua"] = wua
        return out

    def http_headers(self, api, v, data, ts_str, toks, **extra):
        ctx = self.ctx
        h = dict(ctx.get("static_headers", {}))
        h["x-t"] = str(ts_str)
        h["x-appkey"] = ctx["app_key"]
        h["x-utdid"] = urllib.parse.quote_plus(extra.get("utdid", ctx["utdid"]), safe="*")
        h["x-devid"] = ctx["device_id"]
        h["x-ttid"] = urllib.parse.quote_plus(ctx["ttid"], safe="*")
        h["x-extdata"] = urllib.parse.quote_plus(ctx.get("extdata", "openappkey=DEFAULT_AUTH"), safe="*")
        h["x-features"] = ctx.get("x_features", "27")
        h["Content-Type"] = "application/x-www-form-urlencoded"
        for hk in ("sid", "uid"):
            val = extra.get(hk)
            if val is not None and str(val) != "":
                h["x-" + hk] = urllib.parse.quote_plus(str(val), safe="*")
        for k, val in toks.items():
            h[k] = urllib.parse.quote_plus(val, safe="*")
        return h
