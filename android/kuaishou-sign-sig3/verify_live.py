#!/usr/bin/env python3
"""快手 sig / __NS_sig3 抓包重放验证。

离线部分（默认）：用 samples/live_request_894204.json 里的真实请求（URL + URL-encoded body）
重算 sig 明文与 __NS_sig3 的 hash，和抓包值比对。
加 --live：从本机直接重放请求，对照原始 sig3、离线生成 sig3、篡改 sig3 / sig 的响应。

用法：
  python verify_live.py            # 离线自检
  python verify_live.py --live     # 线上对照（会真实请求接口）
"""
import argparse
import json
import os
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kuaishou_sig
import kuaishou_sig3


def load_request():
    d = json.load(open(os.path.join(HERE, "samples", "live_request_894204.json"), encoding="utf-8"))
    u = urllib.parse.urlsplit(d["url"])
    q = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    qd = dict(q)
    form = urllib.parse.parse_qsl(d["body"], keep_blank_values=True)
    return d, u, q, qd, form


def check_offline():
    d, u, q, qd, form = load_request()
    params = [(k, v) for k, v in q if k != "sig"] + form
    pt = kuaishou_sig.build_plaintext(params)
    sig = kuaishou_sig.calc_sig(pt)
    ok_sig = sig == qd["sig"]
    print("plaintext len:", len(pt))
    print("sig: %s (captured %s) %s" % (sig, qd["sig"], "OK" if ok_sig else "MISMATCH"))

    inp = u.path + qd["sig"]
    h = kuaishou_sig3.calc_hash(inp.encode())
    dec = kuaishou_sig3.decode_sig3(qd["__NS_sig3"])
    ok_sig3 = h == dec["hash"]
    print("calc_hash(path+sig): %08x (captured sig3 hash %08x) %s" % (h, dec["hash"], "OK" if ok_sig3 else "MISMATCH"))
    print("captured sig3 decoded:", json.dumps({k: ("%08x" % v if k in ("seed", "hash") else v) for k, v in dec.items()}))
    return ok_sig and ok_sig3


def build_url(u, q, new_sig3, new_sig=None):
    out = []
    for k, v in q:
        if k == "__NS_sig3":
            v = new_sig3
        elif k == "sig" and new_sig is not None:
            v = new_sig
        out.append((k, v))
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, urllib.parse.urlencode(out), u.fragment))


def post(url, body):
    req = urllib.request.Request(url, data=body.encode(), method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "kwai-android",
        "Accept": "*/*",
    })
    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl.create_default_context()) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def encode_blob(seed, counter, h, time_sec, version=0x27, flags=0):
    blob = bytearray(24)
    blob[0:2] = b"AQ"
    blob[2:4] = struct.pack("<H", version)
    blob[4:8] = struct.pack("<I", seed)
    blob[8:12] = struct.pack("<I", counter)
    blob[12:16] = struct.pack("<I", h)
    blob[16:20] = struct.pack("<I", time_sec)
    blob[20] = flags
    blob[21] = 0x0d
    blob[22] = 0x00
    cs = (-sum(blob[:23])) & 0xff
    blob[23] = cs
    for i in range(23):
        blob[i] ^= cs ^ i
    return blob.hex()


def check_live():
    d, u, q, qd, form = load_request()
    url, body = d["url"], d["body"]
    sig, orig_sig3 = qd["sig"], qd["__NS_sig3"]
    inp = u.path + sig
    now = int(time.time())
    off1 = kuaishou_sig3.build_sig3(inp.encode(), seed=0x12345678, counter=1, time_sec=now)
    off2 = kuaishou_sig3.build_sig3(inp.encode(), counter=1, time_sec=now)
    bad_nibble = orig_sig3[:-1] + ("0" if orig_sig3[-1] != "0" else "1")
    dec = kuaishou_sig3.decode_sig3(orig_sig3)
    bad_hash = encode_blob(dec["seed"], dec["counter"], dec["hash"] ^ 1, dec["time"])
    bad_sig = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    nosig3 = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path,
                                      urllib.parse.urlencode([(k, v) for k, v in q if k != "__NS_sig3"]), u.fragment))
    cases = [
        ("baseline_captured", url, True),
        ("offline_sig3_seed_0x12345678_ctr1_time_now", build_url(u, q, off1), True),
        ("offline_sig3_seed_from_process_start_ctr1_time_now", build_url(u, q, off2), True),
        ("tampered_sig3_last_nibble", build_url(u, q, bad_nibble), False),
        ("tampered_sig3_hash_xor1", build_url(u, q, bad_hash), False),
        ("tampered_sig", build_url(u, q, orig_sig3, new_sig=bad_sig), False),
        ("missing_sig3", nosig3, False),
    ]
    ok = True
    for name, u_, expect_ok in cases:
        st, resp = post(u_, body)
        try:
            rj = json.loads(resp)
        except Exception:
            rj = {}
        result = rj.get("result")
        hit = (result == 1) if expect_ok else (result == 50)
        ok &= hit
        print("%-52s http=%s result=%s %s %s" % (
            name, st, result, "OK" if hit else "UNEXPECTED", rj.get("error_msg") or ""))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="向真实接口重放请求（会发网络请求）")
    a = ap.parse_args()
    ok = check_offline()
    if a.live:
        ok &= check_live()
    print("verify_live:", "OK" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
