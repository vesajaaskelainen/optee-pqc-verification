#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Compare TEE_* constant values across GP TEE Internal Core API spec texts and OP-TEE libutee.
# usage: gpconst.py <dir with specs/gp-<ver>.txt> <optee_os/lib/libutee/include>
#
# Spec texts: pdftotext -layout of the GlobalPlatform PDFs (not in this
# repository). Heuristic: check reported differences against the text.

import re, sys, glob, collections
S = sys.argv[1]; os_inc = sys.argv[2]
vers = ['1.2.1', '1.3', '1.3.1', '1.4']
rx = re.compile(r'\b(TEE_[A-Z0-9_]+)\s+(0x[0-9A-Fa-f]{8})\b')
spec = {}
for v in vers:
    d = collections.defaultdict(set)
    for ln in open(f'{S}/specs/gp-{v}.txt', errors='replace'):
        for m in rx.finditer(ln):
            d[m.group(1)].add(int(m.group(2), 16))
    spec[v] = d
op = {}
drx = re.compile(r'#define\s+(TEE_[A-Z0-9_]+)\s+\(?\s*(0x[0-9A-Fa-f]+)')
for f in glob.glob(f'{os_inc}/*.h'):
    for ln in open(f):
        m = drx.search(ln)
        if m: op.setdefault(m.group(1), int(m.group(2), 16))
names = sorted(set().union(*[spec[v].keys() for v in vers]))
def fmt(s): return '/'.join(f'{x:#010x}' for x in sorted(s)) if s else '-'
out = collections.defaultdict(list)
for n in names:
    first = next(v for v in vers if n in spec[v])
    vals = [fmt(spec[v].get(n, set())) for v in vers]
    inop = n in op
    # value changes between versions where present
    present = [spec[v][n] for v in vers if n in spec[v]]
    changed = any(p != present[0] for p in present)
    if changed: out['changed'].append((n, vals, fmt({op[n]}) if inop else 'missing'))
    if not inop:
        out['missing-new14' if first == '1.4' else f'missing-since-{first}'].append((n, vals))
    elif op[n] not in spec['1.4'].get(n, {op[n]}):
        out['op-differs-from-1.4'].append((n, vals, fmt({op[n]})))
    if n not in spec['1.4']:
        out['dropped-in-1.4'].append((n, vals, 'op' if inop else '-'))
for k in sorted(out):
    print(f'## {k} ({len(out[k])})')
    for r in out[k]: print('  ', r[0], ' '.join(r[1]), *r[2:])
