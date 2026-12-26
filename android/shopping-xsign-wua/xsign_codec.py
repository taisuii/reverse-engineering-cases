"""Pure-Python x-sign codec (SG 6.8.261102, clean two-part Base64 model).

Format:
  x-sign = 'azYBCM007x' + base64(partB)      (10 + 92 = 102 chars, no '=')
  partB  = 00 0b + [key0, key1] + XOR(sha1(M)[1:10] + M[57:113], repeating [key0, key1])

M (113B) layout:
  [0:16]    MD5(INPUT + '&' + x-mini-wua + ('&' + wua + '&' | '&&') + x-sgext)
  [16:57]   41B fixed constant (8B hex + 33B ASCII)
  [57:61]   u32_le(L)  (same L as x-sgext head[2])
  [61:104]  8B hdr8 + 24B b64decode(x-umt) + 11B tail11
  [104:113] 9B context tail
"""
import base64
import hashlib
import os
import struct

XS_A = "azYBCM007x"
CONST_16_24 = bytes.fromhex("bfe77da2a27fafab")
CONST_24_57 = b"Kf2438a7500e0d6ac7535327b67b67b8e"
HDR8_B = bytes.fromhex("dc3a2d6b79ecf295")
TAIL11 = bytes.fromhex("bba0444a352344451b4569")
DEFAULT_HDR2 = b"\x00\x0b"


def compute_M_head(inp: str, x_mini_wua: str, x_sgext: str, wua: str = None) -> bytes:
    src = f"{inp}&{x_mini_wua}&{wua}&{x_sgext}" if wua else f"{inp}&{x_mini_wua}&&{x_sgext}"
    return hashlib.md5(src.encode("latin1")).digest()


def compute_M_mid61_104(x_umt: str, hdr8: bytes = HDR8_B) -> bytes:
    umt = base64.b64decode(x_umt + "=" * ((4 - len(x_umt) % 4) % 4))
    return hdr8 + umt + TAIL11


def build_M(m_head: bytes, L: int, m_mid61_104: bytes, m_tail104_113: bytes) -> bytes:
    assert len(m_head) == 16 and len(m_mid61_104) == 43 and len(m_tail104_113) == 9
    return m_head + CONST_16_24 + CONST_24_57 + struct.pack("<I", L & 0xffffffff) + m_mid61_104 + m_tail104_113


def encode_xsign_from_M(M: bytes, key0=None, key1=None, hdr2: bytes = DEFAULT_HDR2) -> str:
    assert len(M) == 113
    sha9 = hashlib.sha1(M).digest()[1:10]
    if key0 is None or key1 is None:
        kb = os.urandom(2)
        key0 = kb[0] if key0 is None else key0
        key1 = kb[1] if key1 is None else key1
    t65 = sha9 + M[57:113]
    xored = bytes(t65[i] ^ (key0 if i % 2 == 0 else key1) for i in range(65))
    partB = hdr2 + bytes([key0, key1]) + xored
    assert len(partB) == 69
    return XS_A + base64.b64encode(partB).decode("ascii")


def decode_xsign_clean(xs: str) -> dict:
    if not xs.startswith(XS_A):
        raise ValueError("unexpected x-sign prefix")
    pB = base64.b64decode(xs[10:])
    if len(pB) != 69:
        raise ValueError("partB length %d != 69" % len(pB))
    key0, key1 = pB[2], pB[3]
    t65 = bytes(pB[4 + i] ^ (key0 if i % 2 == 0 else key1) for i in range(65))
    return {
        "hdr2": bytes(pB[:2]),
        "key0": key0,
        "key1": key1,
        "sha9": t65[:9],
        "m_tail56": t65[9:],
    }


def verify_xsign(xs: str, inp: str, xmw: str, xsg: str, wua: str = None) -> bool:
    d = decode_xsign_clean(xs)
    m_head = compute_M_head(inp, xmw, xsg, wua=wua)
    M = m_head + CONST_16_24 + CONST_24_57 + d["m_tail56"]
    return hashlib.sha1(M).digest()[1:10] == d["sha9"]
