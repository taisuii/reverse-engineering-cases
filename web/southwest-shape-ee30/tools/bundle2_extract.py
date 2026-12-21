import re, os, json, subprocess

BASE = r'C:\Users\diiho\AppData\Local\Temp\wdh-southwest'
SRC = os.path.join(BASE, 'live_swa_common_2.js')
OUT = os.path.join(BASE, 'bundle2')
os.makedirs(OUT, exist_ok=True)
s = open(SRC, encoding='utf-8-sig').read()

BS = chr(92)

def extract_array(start_idx):
    # start_idx points at '['
    i = start_idx
    depth = 0
    in_str = None
    esc = False
    rxp = False
    while i < len(s):
        c = s[i]
        if in_str:
            if esc:
                esc = False
            elif c == BS:
                esc = True
            elif c == in_str:
                in_str = None
        else:
            if c in ('"', "'", '`'):
                in_str = c
            elif c == '[':
                depth += 1
            elif c == ']':
                depth -= 1
                if depth == 0:
                    return s[start_idx:i + 1]
        i += 1
    raise ValueError('unterminated')

def find_var_array(name):
    m = re.search(r'var ' + re.escape(name) + r'=\[', s)
    assert m, name
    st = s.index('[', m.start())
    return extract_array(st)

T_text = find_var_array('T')
Dn_text = find_var_array('Dn')
DI_text = find_var_array('DI')
print('lens T', len(T_text), 'Dn', len(Dn_text), 'DI', len(DI_text))

open(os.path.join(OUT, 'T.js'), 'w', encoding='utf-8').write('module.exports=' + T_text)
open(os.path.join(OUT, 'Dn.js'), 'w', encoding='utf-8').write('module.exports=' + Dn_text)

# Splitting DI functions at top level of the array
body = DI_text[1:-1]
funcs = []
i = 0
n = len(body)
while i < n:
    while i < n and body[i] in ', \n\r\t':
        i += 1
    if i >= n:
        break
    if not body.startswith('function', i):
        raise ValueError('expected function at %d: %r' % (i, body[i:i + 40]))
    start = i
    # find body start
    j = body.index('{', i)
    depth = 0
    in_str = None
    esc = False
    k = j
    while k < n:
        c = body[k]
        if in_str:
            if esc:
                esc = False
            elif c == BS:
                esc = True
            elif c == in_str:
                in_str = None
        else:
            if c in ('"', "'", '`'):
                in_str = c
            elif c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    k += 1
                    break
        k += 1
    funcs.append(body[start:k])
    i = k
print('handlers', len(funcs))
json.dump(funcs, open(os.path.join(OUT, 'LF2.json'), 'w', encoding='utf-8'))

# evaluate T and Dn in node
node = r'''
const fs=require('fs');
const vm=require('vm');
function load(p){ const sb={module:{exports:null}}; vm.runInNewContext(fs.readFileSync(p,'utf8'), sb, {timeout:10000}); return sb.module.exports; }
const T = load(process.argv[2]);
const Dn = load(process.argv[3]);
fs.writeFileSync(process.argv[4], JSON.stringify(T));
fs.writeFileSync(process.argv[5], JSON.stringify(Dn));
console.log('T', T.length, 'Dn', Dn.length);
const keys = {};
for (const e of Dn) for (const k of Object.keys(e)) keys[k]=(keys[k]||0)+1;
console.log('Dn keys', JSON.stringify(keys));
console.log('sample0', JSON.stringify(Dn[0]));
console.log('sample416', JSON.stringify(Dn[416]));
'''
open(os.path.join(OUT, 'eval_tables.cjs'), 'w', encoding='utf-8').write(node)
subprocess.check_call(['node', os.path.join(OUT, 'eval_tables.cjs'),
                       os.path.join(OUT, 'T.js'), os.path.join(OUT, 'Dn.js'),
                       os.path.join(OUT, 'T.json'), os.path.join(OUT, 'Dn.json')])
