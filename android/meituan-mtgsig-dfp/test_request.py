#!/usr/bin/env python3
"""Meituan mtgsig + DFP live test: device -> body -> mtgsig -> POST."""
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

URL = 'https://msp.meituan.com/api/ristretto'


def post(body, mtgsig):
    if isinstance(mtgsig, dict):
        mtgsig = json.dumps(mtgsig, separators=(',', ':'))
    c = http.client.HTTPSConnection('msp.meituan.com', timeout=25)
    c.request('POST', '/api/ristretto', body=body,
              headers={'Content-Type': 'application/octet-stream', 'mtgsig': mtgsig})
    r = c.getresponse()
    return r.status, json.loads(r.read().decode('utf-8'))


class Device:
    """State for one device/session. Template is from the captured OnePlus phone."""

    def __init__(self):
        self.snapshot = json.loads((SAMPLES / 'device_template.json').read_text(encoding='utf-8'))
        self.inner = (SAMPLES / 'inner_envelope.bin').read_bytes()
        self.a10 = self.snapshot['a10']
        self.xid = None
        self.body = None

    def bootstrap_xid(self):
        s = self.snapshot
        header = {'a0': '3.0', 'a1': s['a1'], 'a3': s['a3'], 'a10': s['a10'], 'x0': 1}
        _, resp = post((SAMPLES / 'bootstrap_body.bin').read_bytes(), header)
        if resp.get('code') != 0:
            raise RuntimeError(resp)
        self.xid = resp['data']['result']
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
    dev = Device()
    dev.bootstrap_xid()                 # 取服务端签发的初始 XID（a7）
    body = dev.make_dfp_body()          # 新 K + 当前 a10 + 刷新 inner
    status, resp = post(body, dev.sign('POST', URL, body))
    print('HTTP', status, 'code', resp.get('code'),
          'result_len', len((resp.get('data') or {}).get('result', '')))
    if status == 200 and resp.get('code') == 0:
        dev.xid = resp['data']['result']  # 下次请求的 a7
