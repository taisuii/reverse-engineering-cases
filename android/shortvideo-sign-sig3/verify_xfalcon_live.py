#!/usr/bin/env python3
"""__NS_xfalcon 离线生成与真实请求重放验证。"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sig_offline
import sig3_offline
import xfalcon_offline


def load_request():
    d = json.load(open(os.path.join(HERE, "samples", "live_request_894204.json"), encoding="utf-8"))
    u = urllib.parse.urlsplit(d["url"])
    q = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    qd = dict(q)
    form = urllib.parse.parse_qsl(d["body"], keep_blank_values=True)
    return d, u, q, qd, form


def build_plaintext(q, form):
    return sig_offline.build_plaintext(
        [(k, v) for k, v in q if k not in ("sig", "__NS_xfalcon", "__NS_sig3")] + form)


def build_url(u, q, updates):
    out = []
    for k, v in q:
        out.append((k, updates.get(k, v)))
    for k, v in updates.items():
        if k not in dict(q):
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    a = ap.parse_args()
    d, u, q, qd, form = load_request()
    pt = build_plaintext(q, form)
    sig = sig_offline.calc_sig(pt)
    print("plaintext len:", len(pt), "sig match:", sig == qd["sig"])
    inp = u.path + pt
    xf = xfalcon_offline.generate(inp.encode())
    print("xfalcon offline == captured:", xf == qd["__NS_xfalcon"])
    print("xfalcon suffix:", xf.split("$TE_")[1])
    if not a.live:
        return
    now = int(time.time())
    sig3 = sig3_offline.build_sig3((u.path + sig).encode(), seed=0x12345678, counter=1, time_sec=now)
    updates = {"sig": sig, "__NS_sig3": sig3, "__NS_xfalcon": xf}
    cases = [
        ("captured_baseline", d["url"]),
        ("all_offline_signatures", build_url(u, q, updates)),
    ]
    out = {"offline_match": xf == qd["__NS_xfalcon"], "plaintext_len": len(pt),
           "sig": sig, "sig3": sig3, "xfalcon": xf, "cases": []}
    for name, url in cases:
        st, resp = post(url, d["body"])
        try:
            rj = json.loads(resp)
        except Exception:
            rj = {}
        rec = {"case": name, "http": st, "result": rj.get("result"),
               "error_msg": rj.get("error_msg"), "response": resp[:1000]}
        out["cases"].append(rec)
        print("%-24s http=%s result=%s %s" % (name, st, rj.get("result"), rj.get("error_msg") or ""))
    json.dump(out, open(os.path.join(HERE, "samples", "xfalcon_live_verify.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
