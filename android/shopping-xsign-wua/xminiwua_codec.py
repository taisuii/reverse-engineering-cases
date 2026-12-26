"""Pure-Python x-mini-wua container codec (SG 6.8.261102, stdlib + des_pure only).

Format:
  token = 'a' + base64(body)
  body  = [2B prefix][n * 8B blocks]
  Block j = body[0] % n is XORed with body[0]; all other blocks use DES-ECB(b"639d7z1a").
  Before encryption, bytes [5:] are XORed with alternating body[3] (odd) / body[4] (even).
  Plaintext = 14B header + 5 length-prefixed TLVs: EEID, bool7, nib11, fixed32, ext.
"""
import base64
from des_pure import DESCipher

KEY = b"639d7z1a"
PREFIX = b"a"
_DES = DESCipher(KEY)


def _xor_stream(buf: bytearray) -> None:
    for i in range(5, len(buf)):
        buf[i] ^= buf[3 + ((~i) & 1)]


def decode(token: str) -> dict:
    if not token.startswith("a"):
        raise ValueError("unexpected token prefix")
    raw = bytearray(base64.b64decode(token[1:]))
    if len(raw) < 10 or (len(raw) - 2) % 8:
        raise ValueError("bad body length %d" % len(raw))
    n = (len(raw) - 2) // 8
    j = raw[0] % n
    out = bytearray(raw[:2])
    for idx in range(n):
        blk = bytes(raw[2 + idx * 8:10 + idx * 8])
        if idx == j:
            out.extend(b ^ raw[0] for b in blk)
        else:
            out.extend(_DES.decrypt_block(blk))
    pad = out[-1]
    if 1 <= pad <= 7 and out[-pad:] == bytes([pad]) * pad:
        out = out[:-pad]
    _xor_stream(out)
    if len(out) < 14:
        raise ValueError("short plaintext")
    hdr = bytes(out[:14])
    pos, comps = 14, []
    for _ in range(5):
        if pos >= len(out):
            raise ValueError("truncated component")
        ln = out[pos]
        pos += 1
        if pos + ln > len(out):
            raise ValueError("component overruns body")
        comps.append(bytes(out[pos:pos + ln]))
        pos += ln
    if pos != len(out):
        raise ValueError("trailing bytes %d" % (len(out) - pos))
    return {
        "header": hdr,
        "eeid": comps[0],
        "bool7": comps[1],
        "nib11": comps[2],
        "fixed32": comps[3],
        "ext": comps[4],
        "plain_len": len(out),
    }


def encode_parts(header: bytes, eeid=b"", bool7=b"", nib11=b"", fixed32=b"", ext=b"") -> bytes:
    if len(header) != 14:
        raise ValueError("header must be 14 bytes")
    comps = [eeid, bool7, nib11, fixed32, ext]
    if any(len(c) > 255 for c in comps):
        raise ValueError("component too long")
    plain = bytearray(header)
    for c in comps:
        plain.append(len(c))
        plain.extend(c)
    return bytes(plain)


def encrypt_plain(plain: bytes) -> str:
    out = bytearray(plain)
    _xor_stream(out)
    pad = (-(len(out) - 2)) % 8
    if pad:
        out.extend(bytes([pad]) * pad)
    n = (len(out) - 2) // 8
    j = out[0] % n
    raw = bytearray(out[:2])
    for idx in range(n):
        blk = bytes(out[2 + idx * 8:10 + idx * 8])
        if idx == j:
            raw.extend(b ^ out[0] for b in blk)
        else:
            raw.extend(_DES.encrypt_block(blk))
    return (PREFIX + base64.b64encode(bytes(raw))).decode("ascii")


def encode(parts: dict) -> str:
    plain = encode_parts(
        parts["header"],
        parts.get("eeid", b""),
        parts.get("bool7", b""),
        parts.get("nib11", b""),
        parts.get("fixed32", b""),
        parts.get("ext", b""),
    )
    return encrypt_plain(plain)
