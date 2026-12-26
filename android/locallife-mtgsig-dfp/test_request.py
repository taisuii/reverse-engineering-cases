#!/usr/bin/env python3
"""Offline self-test & optional live request demo for mtgsig + DFP body generation.

Usage:
  python test_request.py                          # offline self-test (no network)
  python test_request.py --live --host <HOST>     # send to target endpoint
"""
import argparse
import base64
import http.client
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / 'samples'
sys.path.insert(0, str(HERE))

import dfp_offline as dfp
import offline_sign
import ristretto_tlv

DEFAULT_HOST = os.environ.get('TARGET_HOST', 'api.example.com')
DEFAULT_PATH = os.environ.get('TARGET_PATH', '/api/dfp')


def post(host, path, body, mtgsig):
    if isinstance(mtgsig, dict):
        mtgsig = json.dumps(mtgsig, separators=(',', ':'))
    c = http.client.HTTPSConnection(host, timeout=25)
    c.request('POST', path, body=body,
              headers={'Content-Type': 'application/octet-stream', 'mtgsig': mtgsig})
    r = c.getresponse()
    return r.status, json.loads(r.read().decode('utf-8'))


class Device:
    """State for one device/session backed by a sanitized template."""

    def __init__(self, host=DEFAULT_HOST, path=DEFAULT_PATH):
        self.host = host
        self.path = path
        self.snapshot = json.loads((SAMPLES / 'device_template.json').read_text(encoding='utf-8'))
        self.inner = (SAMPLES / 'inner_envelope.bin').read_bytes()
        self.a10 = self.snapshot['a10']
        self.xid = '1:' + base64.urlsafe_b64encode(b'\x03\x04' + b'\x00' * 130).decode().rstrip('=')
        self.body = None

    def bootstrap_xid(self):
        s = self.snapshot
        header = {'a0': '3.0', 'a1': s['a1'], 'a3': s['a3'], 'a10': s['a10'], 'x0': 1}
        _, resp = post(self.host, self.path, (SAMPLES / 'bootstrap_body.bin').read_bytes(), header)
        if resp.get('code') != 0:
            raise RuntimeError(resp)
        self.xid = resp['data']['result']
        print('bootstrap_xid() ->', self.xid)
        return self.xid

    def make_dfp_body(self):
        now_ms = int(time.time() * 1000)
        self.a10 = offline_sign.a10_from_seed(now_ms // 1000)
        inner = dfp.refresh_inner(self.inner, now_ms)
        self.body = dfp.build_body(
            os.urandom(16), inner, dfp.variant_for_a10(self.a10))
        return self.body

    def sign(self, method, url, body):
        if not self.xid:
            raise RuntimeError('bootstrap_xid() first')
        snap = dict(self.snapshot, a7=self.xid)
        fields = offline_sign.sign_offline(
            method, url, body, snap, a4=int(time.time()), a10=self.a10)
        return offline_sign.mtgsig_string(fields)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--live', action='store_true')
    ap.add_argument('--host', default=DEFAULT_HOST)
    ap.add_argument('--path', default=DEFAULT_PATH)
    args = ap.parse_args()

    url = f'https://{args.host}{args.path}'
    dev = Device(host=args.host, path=args.path)
    if args.live:
        dev.bootstrap_xid()
        body = dev.make_dfp_body()
        status, resp = post(args.host, args.path, body, dev.sign('POST', url, body))
        print('HTTP', status, 'code', resp.get('code'),
              'result_len', len((resp.get('data') or {}).get('result', '')))
    else:
        body = dev.make_dfp_body()
        dec = ristretto_tlv.decode_request(body)
        sig = json.loads(dev.sign('POST', url, body))
        assert 'fingerPrintData' in dec['fields'] and len(sig['a2']) == 32
        print('OFFLINE OK: body_len=%d a10=%s a2=%s' % (len(body), sig['a10'], sig['a2']))
