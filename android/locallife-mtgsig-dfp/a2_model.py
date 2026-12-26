"""Recovered mtgsig a2 construction (LocalLife 12.71.402 / libsecguard).

Pipeline observed in libsecguard.so:
  SC (20 bytes) = HMAC-SHA1(key36, msg) at libsecguard+0x6ee20
  T1 (16 bytes) = AES-128-ECB(key, SC[0:16])
  a2            = mix(SC, T1, b2)   (32 lowercase hex chars)
"""
import hashlib
import hmac

from Crypto.Cipher import AES

AES_KEY = bytes.fromhex("4a3268447037444d5035596f34774731")
# 36-byte key material recovered from live HMAC entries; every byte is XORed
# with the middle number of a10 ("6,<n>,1.1.1").
HMAC_KEY_BASE = bytes.fromhex(
    "7b2b010d2071505514557b59604458530e04440e2227494354515e380c5a7e5e172e1810"
)
C_HALF1 = bytes.fromhex("2a221bf067b269a6")
K_HALF2 = bytes([0x21, 0x3E, 0xC1, 0x12, 0xCF, 0x66, 0xBE, 0xB2])
# masks[j][i]: bits of S[i] XORed into output byte a2[8+j]
MASKS = [
    [0xFF, 0xFF, 0xFF, 0x81, 0x3C, 0x99, 0x24, 0xFF],
    [0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF],
    [0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00],
    [0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x7E, 0x7E, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x00, 0xBD, 0xBD, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0xDB, 0xDB, 0x00],
]


def aes_ecb_encrypt_block(block16: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_ECB).encrypt(block16)


def mix_a2(sc: bytes, t1: bytes, b2: int) -> bytes:
    """Exact model recovered from 128 bit-probes + 8 random samples.

    Only SC[0:8] and T1[0:8] contribute.  S[i] = (SC[i] + T1[i]) mod 256.
    """
    S = [(sc[i] + t1[i]) & 0xFF for i in range(8)]
    out = bytearray(16)
    for i in range(8):
        out[i] = S[i] ^ C_HALF1[i]
    for j in range(8):
        x = K_HALF2[j]
        for i in range(8):
            x ^= S[i] & MASKS[j][i]
        out[8 + j] = x
    out[8] ^= b2 & 0xFF
    out[9] ^= b2 & 0xFF
    return bytes(out)


def predict_a2(sc: bytes, t1: bytes, b2: int) -> str:
    return mix_a2(sc, t1, b2).hex()


def predict_a2_from_seed(sc: bytes, b2: int) -> str:
    return mix_a2(sc, aes_ecb_encrypt_block(sc[:16]), b2).hex()


def hmac_key_middle(mid: int) -> bytes:
    return bytes(b ^ (mid & 0xFF) for b in HMAC_KEY_BASE)


def hmac_key_from_a10(a10: str) -> bytes:
    return hmac_key_middle(int(a10.split(",")[1]))


def hmac_sha1_seed(key: bytes, msg: bytes) -> bytes:
    """Native 0x6ee20 is HMAC-SHA1 (20B digest used as SC)."""
    return hmac.new(key, msg, hashlib.sha1).digest()


def predict_a2_from_hmac(key: bytes, msg: bytes, b2: int) -> str:
    return predict_a2_from_seed(hmac_sha1_seed(key, msg), b2)


if __name__ == "__main__":
    sc = bytes(range(20))
    t1 = aes_ecb_encrypt_block(sc[:16])
    assert predict_a2(sc, t1, 49) == "2e40f6e0a1c4fa1f36b2308919300e73"
    assert hmac_key_from_a10("6,213,1.1.1").hex() == \
        "aefed4d8f5a48580c180ae8cb5918d86dbd191dbf7f29c9681848bedd98fab8bc2fbcdc5"
    print("a2_model self-test OK")
