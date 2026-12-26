#!/usr/bin/env python3
"""Offline generator for LocalLife DFP (/api/ristretto) fingerPrintData.

Chain:
  session key K (16B) --XOR MASK--> base (16B, big-endian integer)
  seg1 = RSA-1024(base, e=65537, N) big-endian 128B
  seg2 = PKCS7-CBC( variant, K, IV=0102030405060708, native_zlib(inner) )
  fingerPrintData = b64(seg1) + b64(seg2)
  outer = TLV MTG envelope {fingerPrintData, encryptVersion=3, src=0}
"""
import base64
import os
import struct
import sys
import time
import zlib
from pathlib import Path

import a9_cipher
from ristretto_tlv import decode_request, encode_request
from Crypto.Cipher import AES

RSA_N = int('d37e339a9ec8713df249ccb6eb191bc17ca3f3a8e3096cb97c0691f2844a5257'
            '8884692bf96b35ec3cfea357d51816601dd89679bc9b65cf3aeefe73c2dc9865'
            '061ffee2895a3f0a2fc95f63e34c14a3e428569c65b0c76d666a42564e2fee53'
            '04d18d47e6057b7bab822abd47859d054ed4ef3664a871bdf13e91f90c72a6cb', 16)
RSA_E = 65537
MASK = bytes.fromhex('b28abb58702b4dabdc3a23ea96333069')
IV = b'0102030405060708'
VARIANT_BY_MOD = {1: 'custom_b4', 2: 'aes_cbc', 0: 'custom_bc'}


def variant_for_a10(a10: str) -> str:
    n = int(a10.split(',')[1])
    return VARIANT_BY_MOD[n % 3]


def pad_pkcs7(data: bytes, bs: int = 16) -> bytes:
    p = bs - (len(data) % bs)
    return data + bytes([p]) * p


def unpad_pkcs7(data: bytes, bs: int = 16) -> bytes:
    p = data[-1]
    if p < 1 or p > bs or data[-p:] != bytes([p]) * p:
        raise ValueError('bad pkcs7 padding')
    return data[:-p]


def native_deflate(data: bytes) -> bytes:
    out = bytearray(zlib.compress(data, 9))
    if len(out) >= 2 and out[0] == 0x78:
        out[1] = 0x9C
    return bytes(out)


def zlib_inflate(data: bytes) -> bytes:
    return zlib.decompress(data)


def seg1_for_key(key16: bytes) -> bytes:
    base = bytes(a ^ b for a, b in zip(key16, MASK))
    return pow(int.from_bytes(base, 'big'), RSA_E, RSA_N).to_bytes(128, 'big')


def base_for_key(key16: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(key16, MASK))


def seg2_encrypt(key16: bytes, inner: bytes, variant: str = 'custom_b4') -> bytes:
    comp = native_deflate(inner)
    if variant == 'aes_cbc':
        return AES.new(key16, AES.MODE_CBC, IV).encrypt(pad_pkcs7(comp))
    if variant == 'custom_b4':
        return a9_cipher.A9Cipher.from_key(key16, IV, p1=0xB4).cbc_encrypt(comp)
    if variant == 'custom_bc':
        return a9_cipher.A9Cipher.from_key(key16, IV, p1=0xBC).cbc_encrypt(comp)
    raise ValueError('variant ' + variant)


def seg2_decrypt(key16: bytes, seg2: bytes, variant: str = 'custom_b4') -> bytes:
    if variant == 'aes_cbc':
        comp = unpad_pkcs7(AES.new(key16, AES.MODE_CBC, IV).decrypt(seg2))
    elif variant == 'custom_b4':
        comp = a9_cipher.A9Cipher.from_key(key16, IV, p1=0xB4).cbc_decrypt(seg2, unpad_result=True)
    elif variant == 'custom_bc':
        comp = a9_cipher.A9Cipher.from_key(key16, IV, p1=0xBC).cbc_decrypt(seg2, unpad_result=True)
    else:
        raise ValueError('variant ' + variant)
    return zlib_inflate(comp)


def build_fp(key16: bytes, inner: bytes, variant: str = 'custom_b4'):
    seg1 = seg1_for_key(key16)
    seg2 = seg2_encrypt(key16, inner, variant)
    fp = base64.b64encode(seg1) + base64.b64encode(seg2)
    return fp, seg1, seg2


def build_body(key16: bytes, inner: bytes, variant: str = 'custom_b4') -> bytes:
    fp, seg1, seg2 = build_fp(key16, inner, variant)
    return encode_request([
        ('fingerPrintData', fp),
        ('encryptVersion', '3'),
        ('src', '0'),
    ])


def refresh_inner(inner: bytes, now_ms: int = None, new_nonce: bool = True, delta_ms: int = 937) -> bytes:
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    dec = decode_request(inner)
    fields = list(dec['fields'].items())
    out = []
    for k, v in fields:
        if k == 'm150':
            v = str(now_ms).encode()
        elif k == 'm315':
            v = str(now_ms - delta_ms).encode()
        elif k == 'm324' and new_nonce:
            v = os.urandom(16).hex().encode() + b'00'
        out.append((k, v))
    return encode_request(out)

