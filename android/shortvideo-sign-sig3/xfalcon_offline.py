#!/usr/bin/env python3
"""某短视频 App __NS_xfalcon 纯离线生成（Android 14.11.30.51813 实测）。

输入 data 是 native 调用参数 path + plaintext（plaintext 为 sig 明文，不含 sig 与 __NS* 参数）；
直接调用 generate(path_plus_plaintext_bytes)。
"""
import argparse
import struct
import sys

IV = [0xA92157F6, 0xA9A24FF4, 0x9138D3FD, 0x2A2193F3,
      0x2ADEF3F4, 0x9876EF16, 0x9ABED34F, 0x9103DE12]
SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]

PREFIX = (b"HUDR_sFnX+n5uAUNVsMPNK3DOP5wnti1Lc8Axjy5z88T61HnYFbU7AVCHwP+lb8Hy/qs"
          b"HxDf0BxAEKYwban0c3c2UudMbtfUw83YXD2e1MDHB/6rY82DbSMQRAAIIqvNINxtidv"
          b"FyH1q4qvqzDxtgvQysP2T53V5vvw==")
MASK = bytes.fromhex("22eb4780e3d2bb812cd359eaac729710")
P_HEAD = bytes.fromhex("4b54c9abab77585a3a250077585a3a25000107020037df98acba")
P_TAIL = bytes.fromhex("1eae285989015a563eda7b563efb")


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _g(v, a, b, c, d, x, y):
    v[a] = (v[a] + v[b] + x) & 0xFFFFFFFF
    v[d] = _rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF
    v[b] = _rotr(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + y) & 0xFFFFFFFF
    v[d] = _rotr(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF
    v[b] = _rotr(v[b] ^ v[c], 7)


def _compress(h, mw, t0, last):
    v = h[:] + IV[:]
    v[12] ^= t0 & 0xFFFFFFFF
    if last:
        v[14] ^= 0xFFFFFFFF
    for r in range(10):
        s = SIGMA[r]
        _g(v, 0, 4, 8, 12, mw[s[0]], mw[s[1]])
        _g(v, 1, 5, 9, 13, mw[s[2]], mw[s[3]])
        _g(v, 2, 6, 10, 14, mw[s[4]], mw[s[5]])
        _g(v, 3, 7, 11, 15, mw[s[6]], mw[s[7]])
        _g(v, 0, 5, 10, 15, mw[s[8]], mw[s[9]])
        _g(v, 1, 6, 11, 12, mw[s[10]], mw[s[11]])
        _g(v, 2, 7, 8, 13, mw[s[12]], mw[s[13]])
        _g(v, 3, 4, 9, 14, mw[s[14]], mw[s[15]])
    return [(h[i] ^ v[i] ^ v[i + 8]) & 0xFFFFFFFF for i in range(8)]


def phase1(data: bytes) -> str:
    b = data + PREFIX
    nw = (len(b) + 3) // 4
    words = list(struct.unpack("<%dI" % nw, b + b"\0" * (nw * 4 - len(b))))
    h = IV[:]
    h[0] ^= 0x01010020
    full = (nw - 1) // 64
    pos = 0
    for k in range(full):
        mw = [0] * 16
        for i, w in enumerate(words[pos:pos + 64]):
            mw[i % 16] ^= w
        h = _compress(h, mw, 64 * (k + 1), False)
        pos += 64
    mw = [0] * 16
    for i, w in enumerate(words[pos:]):
        mw[i % 16] ^= w
    h = _compress(h, mw, nw, True)
    return "".join("%08x" % w for w in h)


def generate(data: bytes) -> str:
    s = phase1(data).encode()
    d = bytes(s[i] ^ MASK[i] for i in range(16))
    p = P_HEAD + d[:4] + P_TAIL
    k = (-sum(p)) & 0xFF
    tail = bytes(b ^ k for b in p) + bytes([k])
    return (PREFIX + b"$TE_" + tail.hex().encode()).decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", help="path string")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        import json, os
        here = os.path.dirname(os.path.abspath(__file__))
        samples = json.load(open(os.path.join(here, "samples", "xfalcon_samples.json"), encoding="utf-8"))
        ok = True
        for path, suffix in samples.items():
            got = generate(path.encode()).split("$TE_")[1]
            hit = got == suffix
            ok &= hit
            print("%s %r len=%d" % ("PASS" if hit else "FAIL", path, len(path)))
        sys.exit(0 if ok else 1)
    if not a.path:
        ap.print_help()
        sys.exit(2)
    print(generate(a.path.encode()))


if __name__ == "__main__":
    main()
