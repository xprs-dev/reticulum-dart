# Writes test/fixtures/stamps_rns_1_6_2.json from a Reticulum checkout:
#   python3 -I tool/stamp_vectors.py <Reticulum>/RNS/Stamps.py > test/fixtures/stamps_rns_1_6_2.json
# It runs the cost, target, value and validity functions of RNS/Stamps.py
# themselves (extracted, with stubs for RNS), so the Dart port is checked
# against the reference, not against a re-reading of it.
import sys, re, hashlib, json, os, types, math
from bisect import bisect_right
src = open(sys.argv[1]).read()
def grab(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % name, src, re.S | re.M)
    return m.group(0)
ns = {'bisect_right': bisect_right, 'math': math, 'sha256': lambda b: hashlib.sha256(b).digest()}
RNS = types.SimpleNamespace(Identity=types.SimpleNamespace(full_hash=lambda b: hashlib.sha256(b).digest()),
                            Transport=types.SimpleNamespace(STAMP_COST_CAP=100))
ns['RNS'] = RNS
for c in ('MANTISSA_BITS','COST_FP_BITS','COST_FP'):
    m = re.search(r'^%s\s*=\s*(.+)$' % c, src, re.M); exec('%s = %s' % (c, m.group(1).split('#')[0]), ns)
m = re.search(r'^TAB = \((.*?)\)\s*$', src, re.S | re.M); ns['TAB'] = tuple(int(v,16) for v in re.findall(r'0x[0-9a-fA-F]+', m.group(1)))
for f in ('cost_to_fp','fp_to_bytes','cost_to_bytes','fp_from_bytes','cost_from_fp','cost_from_bytes','quantize_cost','target_from_fp','stamp_value','stamp_valid'):
    exec(grab(f), ns)
rnd = __import__('random').Random(7)
out = {'targets': [], 'values': [], 'valid': []}
for cost in (0, 0.5, 1, 7.25, 12.5, 15.8, 23.5, 25.0, 31.99, 64, 100):
    out['targets'].append([cost, ns['cost_to_fp'](cost), str(ns['target_from_fp'](ns['cost_to_fp'](cost))), list(ns['cost_to_bytes'](cost))])
for i in range(300):
    wb = bytes(rnd.randrange(256) for _ in range(rnd.choice([0, 32, 90, 100])))
    st = bytes(rnd.randrange(256) for _ in range(14))
    out['values'].append([wb.hex(), st.hex(), ns['stamp_value'](wb, st)])
    c = rnd.choice([0.5, 1.0, 2.25, 3.0, 4.75])
    out['valid'].append([wb.hex(), st.hex(), c, ns['stamp_valid'](st, c, wb)])
json.dump(out, sys.stdout)
