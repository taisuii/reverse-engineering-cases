"""Offline reproduction of shopping app (<bundle-id> 16.2.50) jdgs header fields.

Derived from device analysis on iPhone X (iOS 15.6), 2026-12-21.
Shares the VM helpers / F2 / T byte maps across the same SDK family, using target-specific
appkey, SDK version, KEY36 and C20.
"""
import base64
import hashlib
import hmac
import json
import random
import zlib
from urllib.parse import urlparse

APPKEY = "3e70a034-5048-40a7-96a7-29d8a1edfb06"
SDK_VERSION = "3.0.69_1"
PROTO_VERSION = "3.0"

KEY36 = bytes.fromhex(
    "1d500704510400701e7601037e6f0700510f1d7f7056051d067d517b5774232757541e04"
)
K0 = bytes.fromhex(
    "f89652bcc3c97e2695a005e15567e69c2429a029041bb8fcfffb8f82581f9467"
)
K1 = bytes.fromhex(
    "af69ec96e20ce070277989d813e2e312088dde675c6d9c00b1bd6128f4087064"
)
K2 = bytes.fromhex(
    "66a1b84b39803955c3f8769e516ee0c984a472779cfe48ff39f51644a810aa7b"
)
C20 = bytes.fromhex("6cf34597f42814f421288440104342a17035d425")


def _mix(x: bytes, a: bytes, b: bytes) -> bytes:
    return bytes(((v + a[i]) & 0xFF) ^ b[i] for i, v in enumerate(x))


def F2(x: bytes) -> bytes:
    return _mix(x, K0[:16], K0[16:])


def T(x: bytes) -> bytes:
    return _mix(x, K1, K2)


def _form_decode(s: str) -> bytes:
    out = bytearray()
    i = 0
    b = s.encode("utf-8")
    while i < len(b):
        c = b[i]
        if c == 0x2B:  # '+'
            out.append(0x20)
            i += 1
        elif c == 0x25 and i + 2 < len(b):  # '%'
            out.append(int(b[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(c)
            i += 1
    return bytes(out)


def _form_encode(data: bytes) -> str:
    safe = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._"
    out = []
    for c in data:
        if c in safe:
            out.append(chr(c))
        elif c == 0x20:
            out.append("+")
        else:
            out.append("%%%02X" % c)
    return "".join(out)


def canonical_query(query: str) -> str:
    if not query:
        return ""
    items = []
    for seg in query.split("&"):
        if seg == "":
            continue
        parts = seg.split("=")
        key = _form_decode(parts[0])
        val = _form_decode(parts[1]) if len(parts) > 1 else b""
        items.append(_form_encode(key) + "=" + _form_encode(val))
    items.sort(key=lambda s: s.encode("utf-8"))
    return "&".join(items)


def canonical_string(url: str, body: bytes, content_type: str = "application/json",
                     method: str = "POST", uppercase: bool = False) -> str:
    u = urlparse(url)
    q = canonical_query(u.query)
    method = method.upper()
    if not body:
        return f"{method} {u.path} {q}"
    digest = hashlib.sha256(body).hexdigest()
    if uppercase:
        digest = digest.upper()
    ctype = (content_type or "").lower()
    if ctype.startswith("application/x-www-form-urlencoded"):
        return f"{method} {u.path} {digest}=&{q}" if q else f"{method} {u.path} {digest}="
    return f"{method} {u.path} {q}{digest}"


def compute_b5(url: str, body: bytes, content_type: str = "application/json",
               method: str = "POST", uppercase: bool = False) -> str:
    s = canonical_string(url, body, content_type, method, uppercase).encode("utf-8")
    msg = F2(hashlib.md5(s).digest())
    return T(hmac.new(KEY36, msg, hashlib.sha256).digest()).hex()


def partial_json(b4: str, b5: str, b7) -> str:
    return ('{"b1":"%s","b2":"%s","b3":"%s","b4":"%s","b5":"%s","b7":"%s"}'
            % (APPKEY, SDK_VERSION, PROTO_VERSION, b4, b5, b7))


def compute_b6(b4: str, b5: str, b7) -> str:
    p = partial_json(b4, b5, b7).encode("utf-8")
    msg = F2(hashlib.md5(p).digest())
    return T(hmac.new(KEY36, msg, hashlib.sha256).digest()).hex()


def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for c in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def rc4_key_from_b7(b7: int) -> bytes:
    le = int(b7).to_bytes(8, "little")
    return bytes(le[i % 8] ^ C20[i] for i in range(20))


def b4_plaintext(e1: str, e2: str, e3: int, e4: str, e5: str, e6: str) -> bytes:
    obj = {"e1": e1, "e2": e2, "e3": e3, "e5": e5, "e4": e4, "e6": e6}
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def encrypt_b4(plaintext: bytes, b7: int) -> str:
    comp = bytearray(zlib.compress(plaintext, 9))
    comp[0], comp[1] = 0x78, 0x9C
    raw = rc4(rc4_key_from_b7(b7), bytes(comp))
    return base64.b64encode(raw).decode("ascii")


def decrypt_b4(b4: str, b7: int) -> tuple[bytes, bytes]:
    raw = base64.b64decode(b4)
    comp = rc4(rc4_key_from_b7(b7), raw)
    return zlib.decompress(comp), comp


def build_signature(url: str, body: bytes, b7: int, env: dict,
                    content_type: str = "application/json", method: str = "POST",
                    uppercase: bool = False, e3: int | None = None,
                    e4: str | None = None, e6: str | None = None) -> dict:
    """Build the jdgs dict. `env` holds device constants: e1, e2, e4, e5, e6.

    e3 defaults to b7 plus a uniform 16-bit jitter in [-65536, 65535].
    Returned key order matches the app: b1,b2,b3,b4,b5,b7,b6.
    """
    if e3 is None:
        e3 = int(b7) + random.randint(-65536, 65535)
    e4 = e4 if e4 is not None else env["e4"]
    e6 = e6 if e6 is not None else env["e6"]
    pt = b4_plaintext(env["e1"], env["e2"], e3, e4, env["e5"], e6)
    b4 = encrypt_b4(pt, b7)
    b5 = compute_b5(url, body, content_type, method, uppercase)
    b6 = compute_b6(b4, b5, b7)
    return {
        "b1": APPKEY, "b2": SDK_VERSION, "b3": PROTO_VERSION,
        "b4": b4, "b5": b5, "b7": str(b7), "b6": b6,
    }


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

    verified = 0
    env_ref = None
    for fn in ("jd_samples_events.json", "jd_edge_events.json"):
        try:
            d = json.load(open(fn, encoding="utf-8"))
        except FileNotFoundError:
            continue
        events = sorted(d["events"], key=lambda e: e["seq"])
        for idx in range(0, len(events), 6):
            chunk = events[idx:idx + 6]
            if [e.get("operation") for e in chunk] != ["md5wrap", "mix3", "hexenc",
                                                       "md5wrap", "mix3", "hexenc"]:
                continue
            sample = d["samples"][idx // 6]

            def reg(e, k):
                return int(e["payload"]["rawRegisters"][k], 16)

            def mem(e, r):
                m = [m for m in e["payload"]["memory"] if m.get("register") == r][0]
                return bytes.fromhex(m["hex"])

            s_cap = mem(chunk[0], "x0")[:reg(chunk[0], "x1")]
            body = bytes.fromhex(sample["body_hex"])
            s_exp = canonical_string(sample["url"], body, sample.get("content_type", ""),
                                     sample.get("method", "POST"),
                                     sample.get("uppercase", False)).encode("utf-8")
            assert s_cap == s_exp, (fn, idx, s_cap, s_exp)

            p_cap = mem(chunk[3], "x0")[:reg(chunk[3], "x1")]
            pj = json.loads(p_cap)
            b4, b5, b6, b7 = pj["b4"], pj["b5"], pj["b6"] if "b6" in pj else None, int(pj["b7"])
            b5 = sample["b5"]
            b6 = sample["b6"]
            assert b5 == compute_b5(sample["url"], body, sample.get("content_type", ""),
                                    sample.get("method", "POST"),
                                    sample.get("uppercase", False))
            assert b6 == compute_b6(b4, b5, b7)
            assert p_cap.decode("utf-8") == partial_json(b4, b5, b7)

            pt, _ = decrypt_b4(b4, b7)
            parsed = json.loads(pt)
            assert parsed["e3"] != 0
            assert list(parsed.keys()) == ["e1", "e2", "e3", "e5", "e4", "e6"]
            assert encrypt_b4(pt, b7) == b4
            env = {k: parsed[k] for k in ("e1", "e4", "e5", "e6")}
            if env_ref is None:
                env_ref = env
            assert env == env_ref
            verified += 1
    print("Full-chain samples verified:", verified)

    import os
    sample_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "samples", "oracle_samples.json")
    if os.path.exists(sample_path):
        data = json.load(open(sample_path, encoding="utf-8"))
        checked = 0
        for sample in data.get("samples", []):
            body = bytes.fromhex(sample["body_hex"])
            got = compute_b5(sample["url"], body, sample.get("content_type", ""),
                             sample.get("method", "POST"),
                             sample.get("uppercase", False))
            assert got == sample["b5"], (sample["url"], got, sample["b5"])
            checked += 1
        env = {"e1": "e1-placeholder", "e2": "e2-placeholder",
               "e4": "e4-placeholder", "e5": "e5-placeholder",
               "e6": "AAAAAAAAAAAAAAAAAAAAAA=="}
        sig = build_signature("https://api.example.com/client.action?functionId=demo",
                              b'{"demo":1}', 1797850000000, env,
                              "application/x-www-form-urlencoded", "POST")
        pt, _ = decrypt_b4(sig["b4"], 1797850000000)
        assert json.loads(pt)["e4"] == env["e4"]
        assert compute_b6(sig["b4"], sig["b5"], 1797850000000) == sig["b6"]
        print("Public oracle samples b5 verified:", checked)
        print("Synthetic b4/b6 roundtrip verified: True")
