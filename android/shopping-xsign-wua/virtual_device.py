#!/usr/bin/env python
"""Generate a fresh virtual-device context (utdid / EEID / wua_uuid / optional x_umt).

Usage:
  python virtual_device.py --out local_virt_ctx.json
  python virtual_device.py --base local_ctx.json --out local_virt_ctx.json --host <MTOP_HOST> --register --verify
"""
import argparse
import base64
import copy
import json
import os
import random
import string
import time
import urllib.parse
import uuid

import pure_xgen

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BASE = os.path.join(HERE, "samples", "device_ctx.example.json")


def make_virtual_ctx(base: dict, fresh_umid: bool = False, seed=None) -> dict:
    ctx = copy.deepcopy(base)
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits
    ctx["utdid"] = "a" + "".join(rng.choice(alphabet) for _ in range(23))
    ctx["eeid_hex"] = (b"\x33\x58\x00" + bytes(rng.randrange(256) for _ in range(95))).hex()
    ctx["wua_uuid"] = str(uuid.uuid4())
    if fresh_umid:
        ctx["x_umt"] = base64.b64encode(bytes(rng.randrange(256) for _ in range(24))).decode("ascii").rstrip("=")
    ctx["pid"] = rng.randrange(16000, 30000)
    ctx["start_L"] = rng.randrange(80, 400)
    ctx["session_ts"] = str(int(time.time()))
    ctx["start_xmw_ext_seq"] = rng.randrange(2, 30)
    ctx["xmw_ext_auto"] = True
    return ctx


def register_device(ctx: dict, host: str, brand: str = "Generic", model: str = "Model01", timeout: int = 20):
    import requests
    data = {
        "new_device": "true",
        "device_global_id": ctx["utdid"],
        "c0": brand, "c1": model,
        "c2": "", "c3": "", "c4": "", "c5": "", "c6": "",
    }
    data_s = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    gen = pure_xgen.PureXGen(ctx)
    req = gen.generate("mtop.sys.newdeviceid", "4.0", data_s, include_eeid=True, host=host)
    r = requests.post(req["url"], data={"data": data_s}, headers=req["headers"], timeout=timeout)
    j = r.json()
    ret = (j.get("ret") or [""])[0]
    dev = ((j.get("data") or {}).get("device_id") or "") if isinstance(j.get("data"), dict) else ""
    return r.status_code, ret, dev


def verify_wua(ctx: dict, host: str, api: str, timeout: int = 20):
    import requests
    gen = pure_xgen.PureXGen(ctx)
    data = '{"source":"coldStart"}'
    req = gen.generate(api, "1.0", data, include_wua=True, host=host)
    url = req["url"] + "?wua=" + urllib.parse.quote(req["wua"], safe="")
    r = requests.post(url, data={"data": data}, headers=req["headers"], timeout=timeout)
    j = r.json()
    return r.status_code, (j.get("ret") or [""])[0], bool(j.get("data"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--out", default="")
    ap.add_argument("--host", default=os.environ.get("MTOP_HOST", ""))
    ap.add_argument("--verify-api", default=os.environ.get("WUA_VERIFY_API", ""))
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--fresh-umid", action="store_true")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()

    base = json.load(open(args.base, encoding="utf-8"))
    ctx = make_virtual_ctx(base, fresh_umid=args.fresh_umid, seed=args.seed)
    summary = {
        "utdid_len": len(ctx["utdid"]),
        "eeid_len": len(bytes.fromhex(ctx["eeid_hex"])),
        "eeid_magic": ctx["eeid_hex"][:6],
        "wua_uuid_version": uuid.UUID(ctx["wua_uuid"]).version,
        "fresh_umid": bool(args.fresh_umid),
    }
    if args.register:
        if not args.host:
            raise SystemExit("pass --host or set MTOP_HOST for --register")
        st, ret, dev = register_device(ctx, args.host)
        summary["register"] = {"http": st, "ret": ret, "device_id_len": len(dev)}
        if st == 200 and ret.startswith("SUCCESS") and dev:
            ctx["device_id"] = dev
    if args.verify:
        if not (args.host and args.verify_api):
            raise SystemExit("pass --host and --verify-api for --verify")
        st, ret, has_data = verify_wua(ctx, args.host, args.verify_api)
        summary["verify"] = {"http": st, "ret": ret, "has_data": has_data}
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(ctx, f, ensure_ascii=False, indent=2)
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
