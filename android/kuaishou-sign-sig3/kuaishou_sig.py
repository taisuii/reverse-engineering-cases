#!/usr/bin/env python3
"""快手 App 请求签名参数 sig 计算（Android 14.11.30.51813 实测）。

sig = md5(plaintext + "382700b563f4")

plaintext 构造（nbn.g.b）：
  - 取请求 URL query 参数（表单请求还会合并 form body 参数，见 nbn.b）
  - 过滤掉名字以 "__NS" 开头的参数（ada.k$a）
  - 按 key 字典序排序（Java String.compareTo，区分大小写）
  - 每项拼成 "key=value"，然后直接首尾相接（无 & 分隔符）

用法：
  python kuaishou_sig.py --selftest
  python kuaishou_sig.py --url 'https://az3-api.ksapisrv.com/rest/n/feed/photo/info?earphoneMode=1&...'
  python kuaishou_sig.py --params '{"kpn":"KUAISHOU","ver":"14.11"}'
"""
import argparse
import hashlib
import json
import sys
from urllib.parse import urlsplit, parse_qsl, unquote_plus

SALT = "382700b563f4"
SKIP_PREFIX = "__NS"


def build_plaintext(params):
    """params: iterable of (key, value) pairs; returns signing plaintext."""
    items = []
    for k, v in params:
        if k.startswith(SKIP_PREFIX):
            continue
        items.append((k, "" if v is None else str(v)))
    items.sort(key=lambda kv: kv[0])
    return "".join(f"{k}={v}" for k, v in items)


def calc_sig(plaintext: str) -> str:
    return hashlib.md5((plaintext + SALT).encode("utf-8")).hexdigest()


def params_from_url(url: str):
    q = urlsplit(url).query
    # okhttp queryParameter 对同名参数只取第一个；这里同样只保留首个
    seen, out = set(), []
    for k, v in parse_qsl(q, keep_blank_values=True):
        if k not in seen:
            seen.add(k)
            out.append((k, v))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url")
    ap.add_argument("--params", help="JSON object or list of [k,v] pairs")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        # 真机样本：samples/sig_samples.json（ADH java_hook 捕获的 CPU.getClock 输入/输出）
        import os
        here = os.path.dirname(os.path.abspath(__file__))
        samples = json.load(open(os.path.join(here, "samples", "sig_samples.json"), encoding="utf-8"))
        ok = True
        for s in samples:
            got = calc_sig(s["plaintext"])
            hit = got == s["sig"]
            ok &= hit
            print(f"{'PASS' if hit else 'FAIL'} capture {s['captureId']} len={len(s['plaintext'])} sig={got} want={s['sig']}")
        sys.exit(0 if ok else 1)

    if a.url:
        params = params_from_url(a.url)
    elif a.params:
        data = json.loads(a.params)
        params = data.items() if isinstance(data, dict) else data
    else:
        ap.print_help()
        sys.exit(2)

    pt = build_plaintext(params)
    print("plaintext:", pt)
    print("sig:", calc_sig(pt))


if __name__ == "__main__":
    main()
