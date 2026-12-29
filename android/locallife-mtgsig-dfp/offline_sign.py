#!/usr/bin/env python3
"""Offline regeneration of mtgsig for a captured runtime snapshot.

All local cryptographic steps are implemented here:
  - a5: custom RC4 over native-compatible deflate(JSON)
  - a9: CRC32-derived key + CBC (aes_cbc / custom_b4 / custom_bc)
  - a2: HMAC-SHA1(key36, canonical request+fields JSON) + white-box formula
  - a7: supplied cached DFP XID value (server-issued; not locally generated)
  - a10: supplied value (or computed from a process seed)

A snapshot is extracted from one captured mtgsig (`extract_snapshot`) and
contains the runtime environment JSON for a5/a9 plus a1/a7/a8/a10.  The
canonical HMAC key is the fixed 36-byte key material XORed bytewise with the
a10 middle number.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
import zlib

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
import a2_model
import a9_cipher

A0 = "3.0"
A3 = 26
A6 = 0
X0 = 1
A5_MASK = bytes.fromhex("b28abb58702b4dabdc3a23ea96333069")
A2_HMAC_KEY_BASE = a2_model.HMAC_KEY_BASE
A10_FIXED_PREFIX = "6,"
A10_FIXED_SUFFIX = ",1.1.1"


def native_deflate(data: bytes) -> bytes:
    """Python zlib level 9 matches native payload; native sets FLEVEL=2 (0x9c)."""
    out = bytearray(zlib.compress(data, 9))
    if len(out) >= 2 and out[0] == 0x78:
        out[1] = 0x9C
    return bytes(out)


def a5_decode(sig):
    t = (str(sig["a1"]) + str(sig["a3"]) + str(sig["a4"])).encode()
    k = bytes(t[i] ^ A5_MASK[i % 16] for i in range(len(t)))
    ct = base64.b64decode(sig["a5"])
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + k[i % len(k)] + i) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for c in ct:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def a5_encode(json_bytes: bytes, a1: str, a3: int, a4: int) -> str:
    compressed = native_deflate(json_bytes)
    t = (str(a1) + str(a3) + str(a4)).encode()
    k = bytes(t[i] ^ A5_MASK[i % 16] for i in range(len(t)))
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + k[i % len(k)] + i) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for c in compressed:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xFF])
    return base64.b64encode(bytes(out)).decode("ascii")


def a9_encode_from_json(fingerprint_json: bytes, variant: str = "aes_cbc") -> str:
    return a9_cipher.a9_encode(native_deflate(fingerprint_json), variant=variant)


def a2_hmac_key(a10: str) -> bytes:
    return a2_model.hmac_key_from_a10(a10)


def _compact_json(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_query(query: str) -> str:
    """Native sorts query parameters by key (raw names, preserving encoding)."""
    if not query:
        return ""
    parts = query.split("&")
    parts.sort(key=lambda p: (p.split("=", 1)[0], p))
    return "&".join(parts)


def _request_prefix(method: str, url: str, body) -> bytes:
    u = urllib.parse.urlsplit(url)
    path = u.path or "/"
    query = canonical_query(u.query)
    m = method.upper()
    if isinstance(body, str):
        body_bytes = body.encode("utf-8")
    elif body is None:
        body_bytes = b""
    else:
        body_bytes = bytes(body)
    if m == "GET":
        body_bytes = b""
    return (m + " " + path + " " + query).encode("utf-8") + body_bytes


def build_hmac_msg(method: str, url: str, body, fields: dict) -> bytes:
    return _request_prefix(method, url, body) + _compact_json(fields)


def sign_offline(method, url, body, snapshot, a4=None, a5_json=None, a9_json=None,
                 a9_variant=None, a10=None, a10_seed_time=None, update_a5_b2=None,
                 a2_b2=None):
    """Generate mtgsig offline from a runtime snapshot.

    snapshot: dict with a1, a7, a8, a10 and a9_variant/a5_json/a9_json (or
              raw hex under a5_json_hex/a9_json_hex).

    update_a5_b2: replace b2 inside the a5 environment JSON (and use it for a2).
    a2_b2:        use this b2 for the a2 mix only, leaving a5's b2 untouched.
                  Needed when concurrent requests make the cached a5 snapshot's
                  b2 lag the live counter that a2 actually used.
    """
    a1 = snapshot["a1"]
    a7 = snapshot["a7"]
    a8 = snapshot["a8"]
    a3 = int(snapshot.get("a3", A3))
    if a4 is None:
        a4 = int(time.time())
    if a10 is None:
        a10 = snapshot.get("a10")
    if a10 is None and a10_seed_time is not None:
        a10 = a10_from_seed(a10_seed_time)
    if a10 is None:
        raise ValueError("a10 or a10_seed_time required")

    if a5_json is None:
        if snapshot.get("a5_json_hex"):
            a5_json = bytes.fromhex(snapshot["a5_json_hex"])
        else:
            a5_json = snapshot["a5_json"]
    if isinstance(a5_json, dict):
        if update_a5_b2 is not None:
            a5_json = dict(a5_json)
            a5_json["b2"] = int(update_a5_b2)
        a5_bytes = _compact_json(a5_json)
    elif isinstance(a5_json, str):
        a5_bytes = a5_json.encode("utf-8")
    else:
        a5_bytes = bytes(a5_json)

    if a9_json is None:
        if snapshot.get("a9_json_hex"):
            a9_json = bytes.fromhex(snapshot["a9_json_hex"])
        else:
            a9_json = snapshot["a9_json"]
    if isinstance(a9_json, dict):
        a9_bytes = _compact_json(a9_json)
    elif isinstance(a9_json, str):
        a9_bytes = a9_json.encode("utf-8")
    else:
        a9_bytes = bytes(a9_json)
    if a9_variant is None:
        a9_variant = snapshot.get("a9_variant", "aes_cbc")

    a5 = a5_encode(a5_bytes, a1, a3, a4)
    a9 = a9_encode_from_json(a9_bytes, variant=a9_variant)

    fields = {
        "a0": A0,
        "a1": a1,
        "a3": a3,
        "a4": int(a4),
        "a5": a5,
        "a6": A6,
        "a7": a7,
        "a8": a8,
        "a9": a9,
        "a10": a10,
        "x0": X0,
    }
    key = a2_hmac_key(a10)
    msg = build_hmac_msg(method, url, body, fields)
    sc = a2_model.hmac_sha1_seed(key, msg)
    a5_obj = json.loads(a5_bytes)
    if a2_b2 is not None:
        b2 = int(a2_b2)
    elif update_a5_b2 is not None:
        b2 = int(update_a5_b2)
    else:
        b2 = int(a5_obj.get("b2", 0))
    a2 = a2_model.predict_a2_from_seed(sc, b2)
    final = dict(fields)
    final["a2"] = a2
    return final


def mtgsig_string(fields: dict) -> str:
    order = ["a0", "a1", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "x0", "a2"]
    return json.dumps({k: fields[k] for k in order}, separators=(",", ":"), ensure_ascii=False)


def extract_snapshot(sig) -> dict:
    a5_comp = a5_decode(sig)
    a5_json = zlib.decompress(a5_comp)
    d9 = a9_cipher.a9_decode(sig["a9"])
    return {
        "a1": sig["a1"],
        "a3": int(sig.get("a3", A3)),
        "a7": sig["a7"],
        "a8": sig["a8"],
        "a10": sig["a10"],
        "a9_variant": d9["variant"],
        "a5_json_hex": a5_json.hex(),
        "a9_json_hex": d9["json"].hex(),
        "a5_json": json.loads(a5_json),
        "a9_json": json.loads(d9["json"]),
    }


def bionic_srand(seed):
    st = [0] * 31
    st[0] = seed & 0xFFFFFFFF
    for i in range(1, 31):
        v = (16807 * st[i - 1]) % 2147483647
        st[i] = v or 2147483647
    rp, fp, deg = 0, 3, 31
    for _ in range(310):
        st[fp] = (st[rp] + st[fp]) & 0xFFFFFFFF
        rp = (rp + 1) % deg
        fp = (fp + 1) % deg
    return [st, rp, fp]


def bionic_random(st):
    v = (st[0][st[1]] + st[0][st[2]]) & 0xFFFFFFFF
    st[0][st[2]] = v
    st[1] = (st[1] + 1) % 31
    st[2] = (st[2] + 1) % 31
    return v >> 1


def a10_from_seed(seed_time: int) -> str:
    n = bionic_random(bionic_srand(seed_time)) % 254 + 1
    return f"6,{n},1.1.1"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", help="JSON snapshot from extract_snapshot")
    ap.add_argument("--extract", help="extract snapshot from a captured mtgsig JSON")
    ap.add_argument("--out", help="write snapshot JSON or mtgsig JSON")
    ap.add_argument("--method", default="POST")
    ap.add_argument("--url", default="https://test.example.com/api/test")
    ap.add_argument("--body", default="")
    ap.add_argument("--a4", type=int)
    ap.add_argument("--a10-seed-time", type=int)
    ap.add_argument("--a5-b2", type=int)
    ap.add_argument("--a2-b2", type=int, help="b2 used by the a2 mix only")
    args = ap.parse_args()

    if args.extract:
        sig = json.load(open(args.extract, encoding="utf-8"))
        if "sig" in sig:
            sig = sig["sig"]
        snap = extract_snapshot(sig)
        txt = json.dumps(snap, ensure_ascii=False, indent=1)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(txt)
        else:
            print(txt)
        return

    if not args.snapshot:
        ap.error("--snapshot or --extract required")
    snap = json.load(open(args.snapshot, encoding="utf-8"))
    fields = sign_offline(args.method, args.url, args.body, snap,
                          a4=args.a4, a10_seed_time=args.a10_seed_time,
                          update_a5_b2=args.a5_b2, a2_b2=args.a2_b2)
    txt = mtgsig_string(fields)
    if args.out:
        open(args.out, "w", encoding="utf-8").write(txt)
    else:
        print(txt)



if __name__ == "__main__":
    main()
