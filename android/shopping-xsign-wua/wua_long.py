"""Pure-Python long WUA (`wua` / FKr2_...) codec (SG 6.8.261102, stdlib + aes_pure).

Layers:
  base = EEID(98B) + header22(22B) + b"80\\0" + b"0\\0"
       + f"{ts_us}:{counter}\\0" + b"\\0"*8
       + f"{pkg}\\0{app_ver}\\0{sg_ver}\\0" + b"\\0"*11
  p    = [k0, k1] + magic3(62 7b 1d) + XOR(base[i], k0 if i%2==0 else k1)
  seen = b"\\x00\\x00\\x00\\x02" + zlib.compress(p, 6)
  key = iv = md5(wua_uuid.encode("utf-8")).hexdigest()[:16].encode("ascii")
  wua  = "FKr2_" + base64(AES-128-CBC-PKCS7(key, iv, seen))
"""
import base64
import hashlib
import os
import random
import re
import time
import zlib

from aes_pure import AES128, pkcs7_pad, pkcs7_unpad

TOKEN_PREFIX = "FKr2_"
AES_PT_PREFIX = b"\x00\x00\x00\x02"
DEFAULT_MAGIC = bytes.fromhex("627b1d")
DEFAULT_HEADER22 = "01208500804100002233000100000004000000000000"


def key_iv_from_uuid(uuid_str: str):
    k = hashlib.md5(uuid_str.encode("utf-8")).hexdigest()[:16].encode("ascii")
    return k, k


def _xor_mask(data: bytes, k0: int, k1: int) -> bytes:
    return bytes(b ^ (k0 if i % 2 == 0 else k1) for i, b in enumerate(data))


def build_base(ctx: dict, ts_us=None, counter=None):
    if ts_us is None:
        ts_us = int(time.time() * 1_000_000)
    if counter is None:
        counter = random.randrange(0, 100000)
    blob = bytes.fromhex(ctx.get("eeid_hex", ""))
    header = bytes.fromhex(ctx.get("wua_header_hex", DEFAULT_HEADER22))
    assert len(blob) == 98 and len(header) == 22
    pkg = ctx.get("wua_pkg", "com.example.shopping").encode("ascii")
    app_ver = ctx.get("wua_app_ver", "10.70.20").encode("ascii")
    sg_ver = ctx.get("wua_sg_ver", "6.4.225").encode("ascii")
    base = (
        blob + header + b"80\x00" + b"0\x00"
        + ("%d:%d" % (int(ts_us), int(counter))).encode("ascii") + b"\x00" + b"\x00" * 8
        + pkg + b"\x00" + app_ver + b"\x00" + sg_ver + b"\x00" + b"\x00" * 11
    )
    return base, int(ts_us), int(counter)


def encode_token(ctx: dict, ts_us=None, counter=None, k0=None, k1=None) -> dict:
    base, ts_us, counter = build_base(ctx, ts_us=ts_us, counter=counter)
    if k0 is None or k1 is None:
        rb = os.urandom(2)
        k0 = rb[0] if k0 is None else k0
        k1 = rb[1] if k1 is None else k1
    magic = bytes.fromhex(ctx.get("wua_magic_hex", DEFAULT_MAGIC.hex()))
    if len(magic) != 3:
        raise ValueError("wua_magic_hex must be 3 bytes")
    p = bytes([k0 & 0xff, k1 & 0xff]) + magic + _xor_mask(base, k0 & 0xff, k1 & 0xff)
    seen_plain = AES_PT_PREFIX + zlib.compress(p, 6)
    key, iv = key_iv_from_uuid(ctx["wua_uuid"])
    raw = AES128(key).cbc_encrypt(pkcs7_pad(seen_plain), iv)
    return {
        "wua": TOKEN_PREFIX + base64.b64encode(raw).decode("ascii"),
        "timestamp_us": ts_us,
        "counter": counter,
        "k0": k0,
        "k1": k1,
        "base": base,
        "payload": p,
    }


def decode_token(token: str, uuid_str: str) -> dict:
    body = token[len(TOKEN_PREFIX):] if token.startswith(TOKEN_PREFIX) else token
    raw = base64.b64decode(body + "=" * ((4 - len(body) % 4) % 4))
    key, iv = key_iv_from_uuid(uuid_str)
    seen_plain = pkcs7_unpad(AES128(key).cbc_decrypt(raw, iv))
    if seen_plain[:4] != AES_PT_PREFIX:
        raise ValueError("bad AES plaintext prefix: %s" % seen_plain[:4].hex())
    p = zlib.decompress(seen_plain[4:])
    if len(p) < 5:
        raise ValueError("short payload")
    k0, k1, magic = p[0], p[1], p[2:5]
    base = _xor_mask(p[5:], k0, k1)
    m = re.search(rb"80\x000\x00(\d+):(\d+)\x00", base)
    if not m:
        raise ValueError("timestamp/counter field not found")
    after = base[m.end():]
    parts = after[8:].split(b"\x00")
    hstart = m.start() - 22
    return {
        "raw": raw,
        "k0": k0,
        "k1": k1,
        "magic": magic,
        "base": base,
        "device_blob": base[:hstart],
        "header": base[hstart:hstart + 22],
        "timestamp_us": int(m.group(1)),
        "counter": int(m.group(2)),
        "pkg": parts[0].decode("ascii", "replace"),
        "app_ver": parts[1].decode("ascii", "replace"),
        "sg_ver": parts[2].decode("ascii", "replace"),
    }
