#!/usr/bin/env python
"""Offline self-test suite for pure-Python x-sign / x-mini-wua / x-sgext / wua / x-gst.

Stdlib only (no external packages required for offline checks).

Usage:
  python verify_offline.py
"""
import base64
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from aes_pure import AES128
from des_pure import DESCipher
import input_builder
from pure_xgen import PureXGen
import virtual_device
import wua_long
import xminiwua_codec
import xsgext_codec
import xsign_codec


def main():
    fails = 0

    def check(cond: bool, label: str):
        nonlocal fails
        if not cond:
            fails += 1
        print(f"[{'PASS' if cond else 'FAIL'}] {label}")

    # 1. DES & AES-128 NIST KAT
    des_kat = DESCipher(bytes.fromhex("133457799BBCDFF1")).encrypt_block(bytes.fromhex("0123456789ABCDEF"))
    check(des_kat.hex() == "85e813540f0ab405", "pure-Python DES NIST KAT")

    aes_kat = AES128(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).encrypt_block(
        bytes.fromhex("00112233445566778899aabbccddeeff")
    )
    check(aes_kat.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a", "pure-Python AES-128 NIST KAT")

    # 2. INPUT 22-field formula (normal vs use_wua empty extdata edge case)
    p = {
        "utdid": "aDEMO0000000000000000001", "uid": None, "reqbiz-ext": None,
        "data": '{"k":"v"}', "t": "1700000000", "api": "mtop.sys.newDeviceId", "v": "4.0",
        "sid": None, "ttid": "000000@shopping_android_10.70.20",
        "deviceId": "DEV00000000000000000000000000000000000000001",
        "extdata": "", "x-features": "27",
    }
    inp_norm = input_builder.build_input(p, "00000000", use_wua=False)
    inp_wua = input_builder.build_input(p, "00000000", use_wua=True)
    md5_expected = hashlib.md5(b'{"k":"v"}').hexdigest()
    check(
        inp_norm.split("&")[4] == md5_expected
        and inp_norm.split("&")[6] == "mtop.sys.newdeviceid"
        and inp_wua.count("&") == inp_norm.count("&") + 1,
        "INPUT 22-field formula (lowercase api, md5(data), use_wua extra '&')",
    )

    # 3. Full PureXGen generation + independent codec decode & verification (ordinary + WUA + gst)
    gen = PureXGen()
    eeid_expect = bytes.fromhex(gen.ctx["eeid_hex"])
    ok_norm = 0
    for i in range(8):
        t = str(1798200000 + i)
        req = gen.generate("mtop.sys.newdeviceid", "4.0", '{"new_device":"true"}', ts=t, include_gst=True)
        toks = req["tokens"]
        dw = xminiwua_codec.decode(toks["x-mini-wua"])
        ds = xsgext_codec.decode(toks["x-sgext"])
        graw = base64.b64decode(toks["x-gst"])
        if (
            dw["eeid"] == eeid_expect
            and len(dw["eeid"]) == 98
            and len(dw["ext"]) == 40
            and len(toks["x-mini-wua"]) == 281
            and xminiwua_codec.encode(dw) == toks["x-mini-wua"]
            and ds["head"][2] == str(req["L"])
            and ds["trailing"]
            and len(ds["fields"]) == 22
            and xsgext_codec.encode(ds) == toks["x-sgext"]
            and len(toks["x-sign"]) == 102
            and xsign_codec.verify_xsign(toks["x-sign"], req["INPUT"], toks["x-mini-wua"], toks["x-sgext"])
            and len(graw) == 44 and (graw[0] ^ graw[1]) == 0x0c and (graw[42] ^ graw[43]) == 0x0d
        ):
            ok_norm += 1
    check(ok_norm == 8, f"ordinary mode x-mini-wua(281c/EEID+ext)/x-sgext(22f)/x-sign/x-gst: {ok_norm}/8")

    # 4. Long WUA + WUA-mode x-sign self-check
    req_w = gen.generate("home.location", "1.0", '{"source":"coldStart"}', include_wua=True)
    toks_w = req_w["tokens"]
    dw_long = wua_long.decode_token(req_w["wua"], gen.ctx["wua_uuid"])
    wua_ok = (
        req_w["wua"].startswith("FKr2_")
        and dw_long["device_blob"] == eeid_expect
        and dw_long["header"].hex() == gen.ctx["wua_header_hex"]
        and dw_long["pkg"] == gen.ctx["wua_pkg"]
        and xsign_codec.verify_xsign(
            toks_w["x-sign"], req_w["INPUT"], toks_w["x-mini-wua"], toks_w["x-sgext"], wua=req_w["wua"]
        )
        and not xsign_codec.verify_xsign(
            toks_w["x-sign"], req_w["INPUT"], toks_w["x-mini-wua"], toks_w["x-sgext"], wua=None
        )
    )
    check(wua_ok, f"WUA mode (len={len(req_w['wua'])}, EEID=98B) + WUA-mode x-sign positive/negative verify")

    # 5. Virtual device context generation & full signing
    vctx = virtual_device.make_virtual_ctx(gen.ctx, fresh_umid=True, seed=42)
    vgen = PureXGen(vctx)
    vreq = vgen.generate("mtop.sys.newdeviceid", "4.0", '{"new_device":"true"}', include_wua=True)
    v_ok = (
        len(vctx["utdid"]) == 24
        and vctx["eeid_hex"].startswith("335800")
        and len(bytes.fromhex(vctx["eeid_hex"])) == 98
        and vctx["utdid"] != gen.ctx["utdid"]
        and xsign_codec.verify_xsign(
            vreq["tokens"]["x-sign"], vreq["INPUT"], vreq["tokens"]["x-mini-wua"],
            vreq["tokens"]["x-sgext"], wua=vreq["wua"],
        )
    )
    check(v_ok, "virtual device context synthesis + full WUA signing verify")

    print("ALL PASS" if fails == 0 else f"{fails} FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
