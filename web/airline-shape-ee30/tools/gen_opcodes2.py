import os
import re, json, os
BASE = os.environ.get('WDH_WORK_DIR', './work')
SRC = os.path.join(BASE, 'bundle2', 'mod01.c')
lines = open(SRC, encoding='utf-8').read().split('\n')
si = None
for i, l in enumerate(lines):
    if 'switch (var_i0)' in l and len(re.findall(r'case \d+: goto var_B', '\n'.join(lines[i:i + 300]))) > 180:
        si = i
        break
assert si is not None
cases = {}
for l in lines[si + 1:si + 400]:
    m = re.match(r'\s*case (\d+): goto (var_B\d+);', l)
    if m:
        cases[int(m.group(1))] = m.group(2)
    elif 'default' in l or '}' in l:
        break
print('cases', len(cases), min(cases), max(cases))
labs = [(i, m.group(1)) for i, l in enumerate(lines) for m in [re.match(r'^\s*(var_B\d+):', l)] if m]
blocks = {}
for k, (i, lab) in enumerate(labs):
    end = labs[k + 1][0] if k + 1 < len(labs) else len(lines)
    blocks[lab] = '\n'.join(lines[i:end])

out = {}
for h in sorted(cases):
    b = blocks[cases[h]]
    # length: last pattern p0 = i0 where i0 = const + p0
    m = re.findall(r'var_i0 = (\d+)u;\s*\n\s*var_i1 = var_p0;\s*\n\s*var_i0 \+= var_i1;\s*\n\s*var_p0 = var_i0;', b)
    ln = int(m[-1]) if m else None
    reads = []
    for mm in re.finditer(r'var_i(\d) = i32_load(8_u|16_u)?_default32\(instance->w2c_\w+, \(u64\)\(var_i(\d)\)(?: \+ (\d+)u)?\)', b):
        kind = mm.group(2) or ''
        width = 8 if kind == '8_u' else 16 if kind == '16_u' else 32
        reads.append({'w': width, 'off': int(mm.group(4) or 0), 'arg': int(mm.group(1))})
    # keep reads in argument order (var_i1..var_iN)
    reads_sorted = sorted(reads, key=lambda r: r['arg'])
    out[h] = {'len': ln, 'reads': [{'w': r['w'], 'off': r['off']} for r in reads_sorted], 'block': cases[h]}
    if ln is None:
        print('MISSING LEN', h, cases[h], re.sub(r'\s+', ' ', b)[:200])
json.dump({str(k): {'len': v['len'], 'reads': v['reads']} for k, v in out.items()},
          open(os.path.join(BASE, 'bundle2', 'opcodes2.json'), 'w', encoding='utf-8'), indent=1)
print('written', len(out))
from collections import Counter
print('lens', Counter(v['len'] for v in out.values()))
for h in range(0, 12):
    print(h, out[h])
