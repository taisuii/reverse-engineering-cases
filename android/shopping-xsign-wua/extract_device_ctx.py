#!/usr/bin/env python
"""Extract device-registration identity materials from a rooted Android device.

Reads only via `adb exec-out su -c cat ...` + pure-Python AES-128-CBC (no native .so / RPC):
  utdid     : shared_prefs/Alvin2.xml (UTDID2)
  device_id : shared_prefs/MtopConfigStore.xml (MTOPSDK_DEVICEID_STORE.<appKey>deviceId)
  x_umt     : files/.uu212/ut_u211 cross-checked with .4jjd AES-128-CBC KV record
  eeid(98B) : files/.4jjd 384B slots (magic 33 58 00) corroborated by ut_u211 x-mini-wua TLV1
  bool7 / nib11 / fixed32 template : decoded from ut_u211 cached x-mini-wua

Usage:
  python extract_device_ctx.py --pkg <TARGET_PKG> --serial <ADB_SERIAL> --base samples/device_ctx.example.json --out local_ctx.json
"""
import argparse
import base64
import json
import os
import re
import subprocess
import urllib.parse

from aes_pure import AES128
import xminiwua_codec as px

SG_STORE_KEY = b"3d318bdc2603c531"
SG_STORE_IV = b"2ab0c8cd2eb2e682"


def _adb_cat(serial: str, path: str) -> bytes:
    cmd = ["adb"] + (["-s", serial] if serial else []) + ["exec-out", "su -c 'cat \"%s\" 2>/dev/null'" % path]
    return subprocess.run(cmd, capture_output=True, timeout=30).stdout


def _adb_su(serial: str, shell_cmd: str) -> str:
    cmd = ["adb"] + (["-s", serial] if serial else []) + ["shell", "su -c '%s'" % shell_cmd]
    return subprocess.run(cmd, capture_output=True, timeout=60).stdout.decode("utf-8", "replace")


def scan_sg_records(raw: bytes, key: bytes = SG_STORE_KEY, iv: bytes = SG_STORE_IV, max_blocks: int = 12):
    """Scan 16B-aligned AES-128-CBC PKCS#7 records in SG .4jjd files."""
    aes = AES128(key)
    out_recs = []
    for off in range(0, len(raw) - 16, 16):
        c0 = raw[off:off + 16]
        p0 = bytes(x ^ y for x, y in zip(aes.decrypt_block(c0), iv))
        if not all(32 <= ch < 127 for ch in p0[:8]):
            continue
        buf = bytearray()
        prev = iv
        for b in range(max_blocks):
            if off + 16 * (b + 1) > len(raw):
                break
            c = raw[off + 16 * b:off + 16 * b + 16]
            buf.extend(bytes(x ^ y for x, y in zip(aes.decrypt_block(c), prev)))
            prev = c
            pad = buf[-1]
            if 1 <= pad <= 16 and buf[-pad:] == bytes([pad]) * pad:
                pt = bytes(buf[:-pad])
                if pt.endswith(b"\x00"):
                    pt = pt[:-1]
                out_recs.append((off, pt))
                break
    return out_recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pkg", default=os.environ.get("TARGET_PKG", ""), required=not os.environ.get("TARGET_PKG"))
    ap.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL", ""))
    ap.add_argument("--base", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples", "device_ctx.example.json"))
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    ctx = json.load(open(args.base, encoding="utf-8"))
    app_dir = "/data/user/0/%s" % args.pkg

    alvin = _adb_cat(args.serial, app_dir + "/shared_prefs/Alvin2.xml").decode("utf-8", "ignore")
    m = re.search(r'name="UTDID2"[^>]*>([^<]+)<', alvin)
    assert m, "UTDID2 not found in Alvin2.xml"
    utdid = m.group(1).strip()

    mtop = _adb_cat(args.serial, app_dir + "/shared_prefs/MtopConfigStore.xml").decode("utf-8", "ignore")
    dm = re.search(r'name="MTOPSDK_DEVICEID_STORE\.[^"]*?deviceId"[^>]*>([^<]+)<', mtop)
    assert dm, "deviceId not found in MtopConfigStore.xml"
    device_id = dm.group(1).strip()

    raw_ut = _adb_cat(args.serial, app_dir + "/files/.uu212/ut_u211").decode("latin1")
    parts = urllib.parse.unquote(raw_ut).split("&")
    assert len(parts) >= 4, "unexpected ut_u211 structure"
    d_xmw = px.decode(parts[1])
    eeid_cached = bytes(d_xmw["eeid"])
    xumt_cached = parts[3]

    listing = _adb_su(args.serial, "find %s/files/.4jjd -type f 2>/dev/null" % app_dir)
    eeid_from_jjd, umts_in_jjd = set(), set()
    for p in (l.strip() for l in listing.splitlines() if l.strip().startswith("/")):
        data = _adb_cat(args.serial, p)
        if not data:
            continue
        for _off, pt in scan_sg_records(data):
            if len(pt) == 32 and re.fullmatch(rb"[A-Za-z0-9+/=]{32}", pt):
                umts_in_jjd.add(pt.decode("ascii"))
            if len(pt) == 132:
                try:
                    cand = base64.b64decode(pt, validate=True)
                    if len(cand) == 98 and cand[:3] == b"\x33\x58\x00":
                        eeid_from_jjd.add(cand)
                except Exception:
                    pass

    assert eeid_cached in eeid_from_jjd, "active EEID not corroborated in .4jjd"
    assert xumt_cached in umts_in_jjd, "x_umt not found in .4jjd"

    ctx.update({
        "utdid": utdid,
        "device_id": device_id,
        "x_umt": xumt_cached,
        "eeid_hex": eeid_cached.hex(),
        "wua_pkg": args.pkg,
        "wua_f32_tail_hex": d_xmw["fixed32"][10:].hex(),
        "wua_bool7_hex": d_xmw["bool7"].hex(),
        "wua_nib11_hex": d_xmw["nib11"].hex(),
    })

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(ctx, f, ensure_ascii=False, indent=2)

    print(json.dumps({
        "utdid_len": len(utdid),
        "device_id_len": len(device_id),
        "eeid_len": len(eeid_cached),
        "eeid_slots_in_jjd": len(eeid_from_jjd),
        "eeid_corroborated": True,
        "x_umt_corroborated": True,
    }))


if __name__ == "__main__":
    main()
