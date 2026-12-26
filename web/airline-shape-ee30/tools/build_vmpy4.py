import os
import json, os, sys, shutil, re

BASE = os.environ.get('WDH_WORK_DIR', './work')
NEWVM = os.path.join(BASE, 'newvm')
B2 = os.path.join(BASE, 'bundle2')
OUT = os.path.join(NEWVM, 'b2')
os.makedirs(OUT, exist_ok=True)

# ---- data files ----
shutil.copy(os.path.join(B2, 'program2.bin'), os.path.join(OUT, 'program.bin'))
shutil.copy(os.path.join(B2, 'T.json'), os.path.join(OUT, 'G.json'))
shutil.copy(os.path.join(B2, 'opcodes2.json'), os.path.join(OUT, 'opcodes.json'))
shutil.copy(os.path.join(NEWVM, 'hmap.json'), os.path.join(OUT, 'hmap1.json'))
shutil.copy(os.path.join(B2, 'hmap2.json'), os.path.join(OUT, 'hmap2.json'))
shutil.copy(os.path.join(NEWVM, 'new_custom.py'), os.path.join(OUT, 'new_custom.py'))
shutil.copy(os.path.join(B2, 'custom2.py'), os.path.join(OUT, 'custom2.py'))
shutil.copy(os.path.join(BASE, 'iife2_src_orig.txt'), os.path.join(OUT, 'qobj_src.txt'))

# Dn -> Lh mapping
Dn = json.load(open(os.path.join(B2, 'Dn.json'), encoding='utf-8'))
Lh = []
for e in Dn:
    d = {'a': e.get('g', []), 'w': e.get('L', []), 'Y': e.get('N', [])}
    if 'J' in e: d['f'] = e['J']
    if 'M' in e: d['H'] = e['M']
    Lh.append(d)
json.dump(Lh, open(os.path.join(OUT, 'Lh.json'), 'w', encoding='utf-8'))
print('Lh written', len(Lh))

# ---- vmpy4.py ----
src = open(os.path.join(NEWVM, 'vmpy3.py'), encoding='utf-8').read()
assert 'BASE = 178896\nROW = 462' in src
src = src.replace('BASE = 178896\nROW = 462', 'BASE = 178759\nROW = 474')
old_ov = """HLEN[0] = 8; READS[0] = [(8, 1), (16, 2), (16, 4), (16, 6)]
HLEN[1] = 4; READS[1] = [(8, 1), (16, 2)]
HLEN[2] = 3; READS[2] = [(16, 1)]
"""
assert old_ov in src
src = src.replace(old_ov, '')

# handler map block
hs = src.index('import new_custom as _new_custom')
he = src.index('\n\ndef _imms', hs)
new_h = """import new_custom as _new_custom
import custom2 as _custom2
_CUSTOM1 = _new_custom.build(sys.modules[__name__])
_CUSTOM2 = _custom2.build(sys.modules[__name__])
_HMAP1 = json.load(open(ROOT + 'hmap1.json', encoding='utf-8'))
_HMAP2 = json.load(open(ROOT + 'hmap2.json', encoding='utf-8'))
_B1 = {}
for _k, _e in _HMAP1.items():
    _i = int(_k)
    if 'old' in _e:
        _B1[_i] = _OLD_HANDLERS[_e['old']]
    else:
        _B1[_i] = _CUSTOM1[_e['custom']]
HANDLERS = {}
for _k, _e in _HMAP2.items():
    _i = int(_k)
    if 'b1' in _e:
        HANDLERS[_i] = _B1[_e['b1']]
    elif 'old' in _e:
        HANDLERS[_i] = _OLD_HANDLERS[_e['old']]
    elif 'c2' in _e:
        HANDLERS[_i] = _CUSTOM2[_e['c2']]
    else:
        raise SystemExit('bad hmap2 entry ' + _k)
"""
src = src[:hs] + new_h + src[he:]

# pseudo block
ps = src.index('        # ---- control pseudo-ops (new mod01) ----')
pe = src.index('        # ---- JS handler (0..202) ----')
new_pseudo = open(os.path.join(B2, 'pseudo_block2.txt'), encoding='utf-8').read()
src = src[:ps] + new_pseudo + src[pe:]
src = src.replace('        # ---- JS handler (0..202) ----', '        # ---- JS handler (0..201) ----')

open(os.path.join(OUT, 'vmpy4.py'), 'w', encoding='utf-8').write(src)
print('vmpy4.py written', len(src))
