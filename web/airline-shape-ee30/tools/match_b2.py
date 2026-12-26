import os
import json, os, sys
from collections import defaultdict
BASE = os.environ.get('WDH_WORK_DIR', './work')
sys.path.insert(0, BASE)
import fingerprint_lf as F

b1 = json.load(open(os.path.join(BASE, 'new_LF_real.json'), encoding='utf-8'))
b2 = json.load(open(os.path.join(BASE, 'bundle2', 'LF2.json'), encoding='utf-8'))

G1 = {'J':'StrTab','p':'DecCache','oZ':'DecB64','oh':'FromCh','oa':'DefProp','oK':'GlobalObj',
      'oJ':'Object','oG':'RegExp','oM':'Number','oo':'Builtins','od':'Apply','os':'WorkerStart',
      'w':'MakeClosure','ol':'RefErr','ok':'TypeErr','K':'IifeFn','f':'WorkerStack','A':'Worker',
      'e':'PushHelper','oi':'StringCtor','ot':'Other1'}
G2 = {'T':'StrTab','N':'DecCache','DY':'DecB64','Dj':'FromCh','Dd':'DefProp','Dg':'GlobalObj',
      'DT':'Object','DS':'RegExp','DZ':'Number','DD':'Builtins','DO':'Apply','DA':'WorkerStart',
      'q':'MakeClosure','Dh':'RefErr','Dz':'TypeErr','g':'IifeFn','s':'WorkerStack','x':'Worker',
      'e':'PushHelper'}
P1 = {'fz':'Stack','K':'Env','e':'EnvGet','fI':'EnvSet','fO':'RawThis','fG':'BoxedThis',
      'fn':'StackPush','fT':'StackSlice','fL':'StackSplice'}
P2 = {'wt':'Stack','u':'Env','C':'EnvGet','ws':'EnvSet','wS':'RawThis','wf':'BoxedThis',
      'wX':'StackPush','we':'StackSlice','wy':'StackSplice'}

def canon(src, GM, PM):
    toks = F.tokenize(src)
    params, body = F.func_body(toks)
    loc = F.find_locals(params, body)
    # nested function params also locals
    for idx in range(len(toks)):
        if toks[idx] == ('id', 'function'):
            j = idx + 1
            if j < len(toks) and toks[j][0] == 'id': j += 1
            if j < len(toks) and toks[j] == ('p', '('):
                j += 1
                while j < len(toks) and toks[j] != ('p', ')'):
                    if toks[j][0] == 'id': loc.add(toks[j][1])
                    j += 1
    labels = set()
    for _i in range(len(toks) - 1):
        if toks[_i][0] == 'id' and toks[_i + 1] == ('p', ':'):
            labels.add(toks[_i][1])
    out = [('params', len(params))]
    lmap = {}
    prevdot = False
    start = len(toks) - len(body)
    for i in range(start, len(toks)):
        kind, val = toks[i]
        if kind == 'id':
            if prevdot:
                out.append(('prop', PM.get(val, val)))
            elif val in F.KW:
                out.append(('kw', val))
            elif val in loc:
                if val not in lmap: lmap[val] = len(lmap)
                out.append(('loc', lmap[val]))
            elif val in labels:
                out.append(('label', val))
            else:
                out.append(('glob', GM.get(val, 'UNK_' + val)))
        else:
            out.append((kind, val))
        prevdot = (kind == 'p' and val == '.')
    return tuple(out)

osig = [canon(s, G1, P1) for s in b1]
nsig = [canon(s, G2, P2) for s in b2]

og = defaultdict(list)
for j, s in enumerate(osig): og[s].append(j)
match = {}
used = set()
dups = []
unmatched = []
for i, s in enumerate(nsig):
    cands = [j for j in og.get(s, []) if j not in used]
    if cands:
        match[i] = cands[0]; used.add(cands[0])
    elif og.get(s):
        match[i] = og[s][0]; dups.append(i)
    else:
        unmatched.append(i)
print('b2', len(b2), 'b1', len(b1))
print('matched', len(match), 'dups', dups, 'unmatched', len(unmatched))
print('unmatched b2:', unmatched)
print('unused b1:', [j for j in range(len(b1)) if j not in used])
# Show unmatched with free globals
for i in unmatched:
    s = b2[i]
    gs = sorted(set(v for k, v in nsig[i] if k == 'glob' and str(v).startswith('UNK_')))
    print('--- b2', i, 'unk', gs)
    print('   ', s[:420])
json.dump({str(k): v for k, v in match.items()}, open(os.path.join(BASE, 'bundle2', 'match_b2.json'), 'w'))
