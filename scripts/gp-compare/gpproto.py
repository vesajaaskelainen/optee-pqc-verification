#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Compare the TEE_* function prototypes of two GP spec texts (or a spec text and a C header).
# usage: gpproto.py <a.txt|a.h> <b.txt|b.h>
#
# Spec texts: pdftotext -layout of the GlobalPlatform PDFs (not in this
# repository). Heuristic: check reported differences against the text.

import re,sys
RET=r'(?:void\s*\*?|TEE_Result|uint32_t|uint64_t|int32_t|int|bool|size_t|TEE_[A-Za-z]+|void\*|char\s*\*)'
def protos(path):
    t=open(path,errors='replace').read()
    # drop page headers/footers lines heuristically: lines with "Copyright" or "GlobalPlatform"
    lines=[l for l in t.split('\n') if 'Copyright' not in l and 'GlobalPlatform Technology' not in l and not re.match(r'\s*\d+\s*/\s*\d+\s*$',l)]
    t='\n'.join(lines)
    out={}
    for m in re.finditer(r'(?m)^\s*('+RET+r')\s+(TEE_[A-Za-z0-9_]+)\s*\(([^;{}]*?)\)\s*;',t):
        ret,name,args=m.group(1),m.group(2),m.group(3)
        if len(args)>800: continue
        args=re.sub(r'\[[a-zA-Z]+(?:\s*opt)?\]','',args)
        args=re.sub(r'\s+',' ',args).strip()
        args=re.sub(r'\s*\*\s*','*',args); args=re.sub(r'\s*,\s*',', ',args)
        # keep types only: drop the last identifier of each parameter
        ps=[]
        for a in args.split(','):
            a=a.strip()
            if a in ('void',''): ps.append(a); continue
            a2=re.sub(r'(\*?)\s*[A-Za-z_][A-Za-z0-9_]*(\[\])?$',r'\1',a)
            ps.append(a2.replace(' *','*').strip())
        sig=re.sub(r'\s+','',ret)+' '+name+'('+', '.join(ps)+')'
        out.setdefault(name,set()).add(sig)
    return out
a=protos(sys.argv[1]); b=protos(sys.argv[2])
print(f"functions: {len(a)} in A, {len(b)} in B")
for n in sorted(set(a)|set(b)):
    if n not in a: print("NEW   ", n, '|', ' / '.join(sorted(b[n])))
    elif n not in b: print("GONE  ", n, '|', ' / '.join(sorted(a[n])))
    elif a[n]!=b[n]: print("CHANGED", n, '\n   A:', ' / '.join(sorted(a[n])), '\n   B:', ' / '.join(sorted(b[n])))
