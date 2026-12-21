import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import vmpy4 as v

TOKEN_URL = 'https://www.southwest.com/api/security/v4/security/token'


def run_event(event_type, detail, url=TOKEN_URL, method='POST', headers=None, body='{"a":1}', limit=1500000):
    vm = v.VM()
    v._execute(vm, v.Ctx(0, 0, v.Lu(), vm=vm), limit=limit)
    _, listener = v.EVENT_LOG[-1]
    det = []
    for x in detail:
        if isinstance(x, dict) and x.get('__u'):
            det.append(v.UNDEF)
        elif isinstance(x, dict) and '__obj' in x:
            det.append(x)
        else:
            det.append(x)
    listener([{'type': event_type, 'detail': det}], this=v.WIN)
    fetchfn = v.WIN.attrs.get('fetch')
    init = {'method': method, 'headers': headers or {'Content-Type': 'application/json'}, 'body': body}
    v._call_with_this(fetchfn, v.UNDEF, [url, init])
    req = v.HOST_CALLS[0][1]
    return dict(req.attrs['headers'].attrs['_h'])
