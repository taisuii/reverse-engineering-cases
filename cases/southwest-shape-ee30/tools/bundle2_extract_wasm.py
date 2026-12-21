import re, base64, os, hashlib
BASE = r'C:\Users\diiho\AppData\Local\Temp\wdh-southwest'
OUT = os.path.join(BASE, 'bundle2')
s = open(os.path.join(BASE, 'live_swa_common_2.js'), encoding='utf-8-sig').read()
BS = chr(92)


def unesc(q):
    return q.encode('utf-8').decode('unicode_escape')


STR_RE = re.compile('"((?:[^"' + BS + BS + ']|' + BS + BS + '.)*)"')

for m in STR_RE.finditer(s):
    q = m.group(1)
    if 'AGFz' not in q or len(q) < 500:
        continue
    raw = unesc(q)
    b = ''.join(raw.split())
    try:
        data = base64.b64decode(b + '=' * ((-len(b)) % 4))
    except Exception as e:
        print('decode err', e)
        continue
    if data[:4] != b'\0asm':
        continue
    fn = os.path.join(OUT, 'wasm_%d_%d.wasm' % (m.start(), len(data)))
    open(fn, 'wb').write(data)
    print('wasm @', m.start(), 'bytes', len(data), 'sha', hashlib.sha256(data).hexdigest()[:12], fn)

i = s.find('new WebAssembly.Memory', 152000)
seg = s[i:i + 2000]
print('mem seg head:', seg[:200])
m2 = re.search('"((?:[^"' + BS + BS + ']|' + BS + BS + '.){1000,})"', seg)
print('long string in seg', bool(m2), len(m2.group(1)) if m2 else None)
if m2:
    raw = unesc(m2.group(1))
    b = ''.join(raw.split())
    data = base64.b64decode(b + '=' * ((-len(b)) % 4))
    print('program bytes', len(data), 'head', data[:32].hex(), 'sha', hashlib.sha256(data).hexdigest()[:12])
    open(os.path.join(OUT, 'program2.bin'), 'wb').write(data)

for fn in ['wasm_new/chk_402768_1823.wasm', 'wasm_new/chk_405303_2998.wasm']:
    d = open(os.path.join(BASE, fn), 'rb').read()
    print('bundle1 wasm', fn, len(d), hashlib.sha256(d).hexdigest()[:12])
