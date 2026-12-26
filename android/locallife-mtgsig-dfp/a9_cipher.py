"""Recovered a9 payload cipher and key schedule (LocalLife 12.71.402 / libsecguard).

a9 field layout:
    S (8 lowercase hex ASCII chars) || base64(ciphertext)
where:
    compressed = zlib_deflate(device_fingerprint_json)
    S          = "%08x" % CRC32(compressed)
    key16      = (S + "MXMYBS@H") XOR b28abb58702b4dabdc3a23ea96333069
    ciphertext = CBC_encrypt(compressed, key16, iv="0102030405060708")

`base64.b64decode(a9)` equals `base64_decode(S) || ciphertext` because the
first 8 base64 chars encode exactly 6 bytes; that historical 6-byte prefix is
just base64_decode(S), not a separate header.

Three equivalent block-cipher implementations are selected at runtime by
libsecguard (all share key/IV/PKCS#7/layout):
    aes_cbc   : standard AES-128-CBC
    custom_b4 : custom 128-bit cipher with base-table seed p1=0xB4
    custom_bc : custom 128-bit cipher with base-table seed p1=0xBC

`ciphertext` is:
    PKCS#7-padded(compressed)
    -> CBC encrypt (one of the above)
    -> IV = ASCII b"0102030405060708"

Native context (size 0x10b8):
    +0x0000  IV / CBC chaining value (16 bytes)
    +0x0010  4 keyed T-tables, 256 little-endian u32 each (0x1000 bytes)
    +0x1010  40 expanded key words (160 bytes: whitening + 16 half-round keys + final)
    +0x10b0  mode flag (u32, 1 for CBC)

Native entry points:
    0x11890c base T-table builder from fixed BSS S-boxes B0/B1
    0x118b70 key schedule: key16 -> tables + 40 words (flat/VM protected)
    0x118ec0 key-word helper (mode 2)
    0x118ac8 setup(ctx, key16, iv16, mode=1, flag=0/1); flag selects p1 0xB4/0xBC
    0x11959c custom 16-byte block encrypt
    0x11a6b8 CBC encrypt(ctx, in, len, out, outcap, flags)
    0x1311bc/0x1313e0/0x131b50 standard AES-128 key schedule/block/CBC

The fixed B0/B1 permutations live in .bss at libsecguard+0x269a6d /
+0x269b6d and are initialized once at load from rodata 0x264871 / 0x2648b1
by 0x11ab50.  They are library-version constants, independent of the key.
"""
import base64
import struct
import zlib

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Fixed BSS S-box permutations (evidence/bss_sboxes.bin).
B0 = bytes.fromhex(
    "a967b3e804fda3769a928078e4ddd1380dc6359818f7ec6c43753726fa139448"
    "f2d08b308454df23195b3d59f3aea2826301832ed9519b7ca6eba5be160ce361"
    "c08c3af5732c250bbb4e896b536ab4f1e1e6bd45e2f4b666cc950356d41c1ed7"
    "fbc38eb5e9cfbfbaea7739af33c96271817909ad24cdf9d8e5c5b94d440886e7"
    "a11daaed0670b2d2417ba01131c2279020f660ff965cb1ab9e9c521b5f930aef"
    "918549ee2d4f8f3b47876d46d63e69642acecb2ffc97057aac7fd51a4b0ea75a"
    "28143f29883c4c02b8dab017551f8a7d57c78d74b7c49f727e152212580799346"
    "e50de6865bcdbf8c8a82b40dcfe32a4ca1021f0d35d0f006f9d36424a5ec1e0"
)
B1 = bytes.fromhex(
    "75f3c6f4db7bfbc84ad3e66b457de84bd632d8fd3771f1e1300ff81b87fa063f"
    "5ebaae5b8a00bc9d6dc1b10e805dd2d5a0840714b5902ca3b2734c5492743651"
    "38b0bd5afc6062966c42f7107c28278c13959cc724463b70cae385cb11d093b8"
    "a68320ff9f77c3cc036f08bf40e72be2790caa82413aeab9e49aa4977eda7a17"
    "6694a11d3df0deb30b72a71cefd1533e8f33265fec762a498188ee21c41aebd9"
    "c53999cdad318b011823dd1f4e2df9484ff2658e785c58198de59857677f0564"
    "af63b6fef5b73ca5cee96844e04d4369292eac1559a80a9e6e47df34356acfdc"
    "22c9c09b89d4edab12a20d52bb022fa9d7611eb45004f6c2162586565509be91"
)
DEFAULT_IV = b"0102030405060708"
A9_MASK = bytes.fromhex("b28abb58702b4dabdc3a23ea96333069")
A9_KEY_SUFFIX = b"MXMYBS@H"


def a9_state_hex(compressed: bytes) -> str:
    return "%08x" % (zlib.crc32(compressed) & 0xFFFFFFFF)


def a9_key_from_state(state8: str) -> bytes:
    src = state8.lower().encode("ascii")
    if len(src) != 8:
        raise ValueError("a9 state must be 8 hex chars")
    return bytes(a ^ b for a, b in zip(src + A9_KEY_SUFFIX, A9_MASK))


def a9_key_from_compressed(compressed: bytes) -> bytes:
    return a9_key_from_state(a9_state_hex(compressed))


A9_VARIANTS = ("aes_cbc", "custom_b4", "custom_bc")
_A9_P1 = {"custom_b4": 0xB4, "custom_bc": 0xBC}


def _cbc_encrypt(variant: str, key: bytes, data: bytes) -> bytes:
    if variant == "aes_cbc":
        return AES.new(key, AES.MODE_CBC, DEFAULT_IV).encrypt(pad(data, 16))
    if variant in _A9_P1:
        return A9Cipher.from_key(key, p1=_A9_P1[variant]).cbc_encrypt(data)
    raise ValueError(f"unknown a9 variant: {variant}")


def _cbc_decrypt(variant: str, key: bytes, ct: bytes) -> bytes:
    if variant == "aes_cbc":
        return unpad(AES.new(key, AES.MODE_CBC, DEFAULT_IV).decrypt(ct), 16)
    if variant in _A9_P1:
        return A9Cipher.from_key(key, p1=_A9_P1[variant]).cbc_decrypt(ct, unpad_result=True)
    raise ValueError(f"unknown a9 variant: {variant}")


def a9_encode(compressed: bytes, variant: str = "custom_b4") -> str:
    state = a9_state_hex(compressed)
    key = a9_key_from_state(state)
    return state + base64.b64encode(_cbc_encrypt(variant, key, compressed)).decode("ascii")


def a9_decode(a9: str, variant: str = None):
    if len(a9) < 16:
        raise ValueError("a9 too short")
    state = a9[:8]
    key = a9_key_from_state(state)
    ct = base64.b64decode(a9[8:])
    variants = (variant,) if variant else A9_VARIANTS
    last_err = None
    for v in variants:
        try:
            compressed = _cbc_decrypt(v, key, ct)
            data = zlib.decompress(compressed)
            return {
                "variant": v,
                "state": state,
                "key": key,
                "ciphertext": ct,
                "compressed": compressed,
                "crc32": zlib.crc32(compressed) & 0xFFFFFFFF,
                "json": data,
            }
        except Exception as e:
            last_err = e
    raise ValueError(f"a9 decode failed for variants {variants}: {last_err}")


def _rol32(x, r):
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


def _ror32(x, r):
    return ((x >> r) | (x << (32 - r))) & 0xFFFFFFFF


def _base_tables(b0=B0, b1=B1, p1=0xB4):
    p0 = 0
    tabs = [bytearray(0x400) for _ in range(4)]
    for i in range(256):
        # First half of 0x1189bc: source sbox0 -> tables at +0xc00 and +0x400.
        b = b0[i]
        w14 = (p1 if (b & 1) else p0) ^ (b >> 1)
        w15 = (p1 if (w14 & 1) else p0) ^ b ^ (w14 >> 1)
        w14 ^= w15
        w16 = ((w15 << 16) | (b << 24) | w14) & 0xFFFFFFFF
        w12 = (w15 | (b << 8) | (w15 << 24)) & 0xFFFFFFFF
        w12 = (w12 | (w14 << 16)) & 0xFFFFFFFF
        w14 = (w16 | ((w14 << 8) & 0xFFFFFFFF)) & 0xFFFFFFFF
        struct.pack_into("<I", tabs[3], i * 4, w12)
        struct.pack_into("<I", tabs[1], i * 4, w14)

        # Second half: source sbox1 -> tables at +0x800 and +0x000.
        b = b1[i]
        w12 = (p1 if (b & 1) else p0) ^ (b >> 1)
        w13 = (p1 if (w12 & 1) else p0) ^ b ^ (w12 >> 1)
        w12 ^= w13
        w14 = (w13 | (b << 16)) & 0xFFFFFFFF
        w11 = (b | ((w13 & 0xFFFFFF) << 8)) & 0xFFFFFFFF
        w13 = (w14 | ((w12 << 24) & 0xFFFFFFFF)) & 0xFFFFFFFF
        w11 = (w11 | ((w12 << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
        w13 = (w13 | ((w12 << 8) & 0xFFFFFFFF)) & 0xFFFFFFFF
        w11 = (w11 | ((w12 << 24) & 0xFFFFFFFF)) & 0xFFFFFFFF
        struct.pack_into("<I", tabs[2], i * 4, w13)
        struct.pack_into("<I", tabs[0], i * 4, w11)
    return b"".join(tabs)


def _key_helper(idx: int, shifted_key: bytes, base: bytes, b0=B0, b1=B1) -> int:
    """Native 0x118ec0 mode-2 key-word helper."""
    e = bytearray(0x44)
    e[: len(shifted_key)] = shifted_key
    t = [list(struct.unpack_from("<256I", base, k * 0x400)) for k in range(4)]
    k0, k1, k2, k3 = e[0], e[1], e[2], e[3]
    k8, k9, k10, k11 = e[8], e[9], e[10], e[11]
    i0 = idx
    idx_t0 = k0 ^ b0[k8 ^ b0[i0]]
    idx_t1 = k1 ^ b0[k9 ^ b1[i0]]
    idx_t2 = k2 ^ b1[k10 ^ b0[i0]]
    idx_t3 = k3 ^ b1[k11 ^ b1[i0]]
    return t[0][idx_t0] ^ t[1][idx_t1] ^ t[2][idx_t2] ^ t[3][idx_t3]


def expand_key_words(key16: bytes, base: bytes, b0=B0, b1=B1):
    """Native 0x118b70 key expansion -> 40 u32 words (ctx+0x1010..0x10af)."""
    keypad = key16 + b"\x00" * (0x44 - 16)
    raw = []
    for idx in range(40):
        shifted = keypad if idx % 2 == 0 else keypad[4:]
        raw.append(_key_helper(idx, shifted, base, b0, b1))
    words = []
    for k in range(20):
        a, b = raw[2 * k], raw[2 * k + 1]
        r = _rol32(b, 8)
        w0 = (a + r) & 0xFFFFFFFF
        w1 = _ror32((w0 + r) & 0xFFFFFFFF, 23)
        words.extend((w0, w1))
    return words


def _lfsr_pass(buf: bytearray, top_start: int):
    for top in range(top_start, top_start - 8, -1):
        t = buf[top]
        b0, b1, b2, b3 = buf[top - 4], buf[top - 3], buf[top - 2], buf[top - 1]
        l27 = 0x14D if (t & 0x80) else 0
        l28 = 0xA6 if (t & 1) else 0
        mid = l27 ^ ((t << 1) & 0xFFFFFFFF)
        w14 = l28 ^ (t >> 1) ^ mid
        buf[top - 4] = (b0 ^ t) & 0xFF
        buf[top - 3] = (b1 ^ w14) & 0xFF
        buf[top - 2] = (b2 ^ mid) & 0xFF
        buf[top - 1] = (b3 ^ w14) & 0xFF


def key_masks(key16: bytes) -> bytes:
    """Native 0x118d20 loops -> 12 mask bytes used by table builder."""
    buf = bytearray(20)
    buf[4:12] = key16[8:16]
    _lfsr_pass(buf, 11)
    buf[8:12] = b"\x00" * 4
    buf[12:20] = key16[0:8]
    _lfsr_pass(buf, 19)
    return bytes(buf)


def derive_keyed_tables(key16: bytes, base: bytes, b0=B0, b1=B1) -> bytes:
    masks = key_masks(key16)
    m0, m1, m2, m3 = masks[0:4]
    m8, m9, m10, m11 = masks[8:12]
    bt = [list(struct.unpack_from("<256I", base, k * 0x400)) for k in range(4)]
    out = bytearray(0x1000)
    for i in range(256):
        p0 = m0 ^ b0[b0[i] ^ m8]
        p1 = m1 ^ b0[b1[i] ^ m9]
        p2 = m2 ^ b1[b0[i] ^ m10]
        p3 = m3 ^ b1[b1[i] ^ m11]
        struct.pack_into("<I", out, i * 4, bt[0][p0])
        struct.pack_into("<I", out, 0x400 + i * 4, bt[1][p1])
        struct.pack_into("<I", out, 0x800 + i * 4, bt[2][p2])
        struct.pack_into("<I", out, 0xC00 + i * 4, bt[3][p3])
    return bytes(out)


def build_context(key16: bytes, iv: bytes = DEFAULT_IV, p1: int = 0xB4) -> bytes:
    base = _base_tables(p1=p1)
    ctx = bytearray(0x10B8)
    ctx[0:16] = iv
    ctx[0x10:0x1010] = derive_keyed_tables(key16, base)
    struct.pack_into("<40I", ctx, 0x1010, *expand_key_words(key16, base))
    struct.pack_into("<I", ctx, 0x10B0, 1)
    return bytes(ctx)


class A9Cipher:
    def __init__(self, context: bytes):
        """`context` is the 0x10b8-byte native context (or starts with the IV)."""
        if len(context) >= 0x10B8:
            self.iv = context[:16]
            base = context[0x10:0x10 + 0x10A0]
        elif len(context) == 0x10A0:
            self.iv = None
            base = context
        else:
            raise ValueError("context must be 0x10a0 (table base) or 0x10b8+ bytes")
        self.base = base
        self.tables = [
            list(struct.unpack_from("<256I", base, t * 0x400)) for t in range(4)
        ]
        self._kinit = list(struct.unpack_from("<4I", base, 0x1000))
        self._kfinal = list(struct.unpack_from("<4I", base, 0x1010))
        self._rounds = [
            struct.unpack_from("<2I", base, 0x1020 + 8 * i) for i in range(16)
        ]

    @classmethod
    def from_key(cls, key16: bytes, iv: bytes = DEFAULT_IV, p1: int = 0xB4):
        return cls(build_context(key16, iv, p1=p1))

    def _sbox_word(self, w: int) -> int:
        t = self.tables
        return (
            t[0][w & 0xFF]
            ^ t[1][(w >> 8) & 0xFF]
            ^ t[2][(w >> 16) & 0xFF]
            ^ t[3][(w >> 24) & 0xFF]
        )

    def encrypt_block(self, block: bytes) -> bytes:
        assert len(block) == 16
        w = list(struct.unpack("<4I", block))
        for i in range(4):
            w[i] ^= self._kinit[i]

        for r in range(16):
            if r % 2 == 0:
                a, b, c, d = w[0], w[1], w[2], w[3]
            else:
                a, b, c, d = w[2], w[3], w[0], w[1]
            sa = self._sbox_word(a if r == 0 else _ror32(a, 1))
            sb = self._sbox_word(_rol32(b, 8))
            mix1 = (sa + sb) & 0xFFFFFFFF
            mix2 = (sa + 2 * sb) & 0xFFFFFFFF
            k0, k1 = self._rounds[r]
            m1 = (mix1 + k0) & 0xFFFFFFFF
            m2 = (mix2 + k1) & 0xFFFFFFFF
            nc = ((_ror32(c, 1) if r >= 2 else c) ^ m1) & 0xFFFFFFFF
            nd = (_ror32(d, 31) ^ m2) & 0xFFFFFFFF
            if r % 2 == 0:
                w[2], w[3] = nc, nd
            else:
                w[0], w[1] = nc, nd

        out = [
            self._kfinal[0] ^ _ror32(w[2], 1),
            self._kfinal[1] ^ w[3],
            self._kfinal[2] ^ _ror32(w[0], 1),
            self._kfinal[3] ^ w[1],
        ]
        return struct.pack("<4I", *(x & 0xFFFFFFFF for x in out))

    def decrypt_block(self, block: bytes) -> bytes:
        assert len(block) == 16
        o = list(struct.unpack("<4I", block))
        w = [0] * 4
        w[2] = _rol32(o[0] ^ self._kfinal[0], 1)
        w[3] = (o[1] ^ self._kfinal[1]) & 0xFFFFFFFF
        w[0] = _rol32(o[2] ^ self._kfinal[2], 1)
        w[1] = (o[3] ^ self._kfinal[3]) & 0xFFFFFFFF

        for r in range(15, -1, -1):
            if r % 2 == 0:
                a, b = w[0], w[1]
                dst = (2, 3)
            else:
                a, b = w[2], w[3]
                dst = (0, 1)
            sa = self._sbox_word(a if r == 0 else _ror32(a, 1))
            sb = self._sbox_word(_rol32(b, 8))
            mix1 = (sa + sb) & 0xFFFFFFFF
            mix2 = (sa + 2 * sb) & 0xFFFFFFFF
            k0, k1 = self._rounds[r]
            m1 = (mix1 + k0) & 0xFFFFFFFF
            m2 = (mix2 + k1) & 0xFFFFFFFF
            nc, nd = w[dst[0]], w[dst[1]]
            oc = (nc ^ m1) & 0xFFFFFFFF
            oc = _rol32(oc, 1) if r >= 2 else oc
            od = _ror32((nd ^ m2) & 0xFFFFFFFF, 1)
            w[dst[0]], w[dst[1]] = oc, od

        for i in range(4):
            w[i] ^= self._kinit[i]
        return struct.pack("<4I", *(x & 0xFFFFFFFF for x in w))

    def cbc_encrypt(self, data: bytes) -> bytes:
        assert self.iv is not None
        data = pad(data, 16)
        prev = self.iv
        out = bytearray()
        for off in range(0, len(data), 16):
            blk = bytes(x ^ y for x, y in zip(data[off:off + 16], prev))
            prev = self.encrypt_block(blk)
            out += prev
        return bytes(out)

    def cbc_decrypt(self, data: bytes, unpad_result: bool = True) -> bytes:
        assert self.iv is not None and len(data) % 16 == 0
        prev = self.iv
        out = bytearray()
        for off in range(0, len(data), 16):
            blk = data[off:off + 16]
            plain = self.decrypt_block(blk)
            out += bytes(x ^ y for x, y in zip(plain, prev))
            prev = blk
        out = bytes(out)
        return unpad(out, 16) if unpad_result else out


