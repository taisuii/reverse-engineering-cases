"""Pure-Python generator for Airline Shape headers (challenge-common bundle2 build).

Usage:
  python generate_headers.py EVENT.json [--url URL] [--method POST] [--body BODY] [--json]

EVENT.json may be:
  - {"type": "...", "detail": [...]} (an event object), or
  - a list of captured events; the Shape signing event is selected automatically.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'vm_bundle2'))
from sign2 import run_event  # noqa: E402


def pick_event(data):
    if isinstance(data, dict) and 'type' in data and 'detail' in data:
        return data
    if isinstance(data, list):
        for e in data:
            d = e.get('detail') if isinstance(e, dict) else None
            if isinstance(d, list) and len(d) >= 9 and isinstance(d[0], str) and len(d[0]) > 50 and 'challenge-common' in str(d[-1]):
                return e
        for e in data:
            d = e.get('detail') if isinstance(e, dict) else None
            if isinstance(d, list) and len(d) >= 9 and isinstance(d[0], str) and len(d[0]) > 50:
                return e
    raise SystemExit('could not find Shape signing event in input')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('event_file')
    ap.add_argument('--url', default='https://www.example.com/api/security/v4/security/token')
    ap.add_argument('--method', default='POST')
    ap.add_argument('--body', default='{"a":1}')
    ap.add_argument('--json', action='store_true', help='print JSON object instead of key=value lines')
    a = ap.parse_args()
    data = json.load(open(a.event_file, encoding='utf-8'))
    ev = pick_event(data)
    hdrs = run_event(ev['type'], ev['detail'], url=a.url, method=a.method, body=a.body)
    out = {k.lower(): v for k, v in hdrs.items() if str(k).lower().startswith('ee30zvqlwf-')}
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        for k in sorted(out):
            print(f'{k}: {out[k]}')


if __name__ == '__main__':
    main()
