#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Compare typedef struct/union/enum definitions of two GP spec texts.
# usage: gpstructs.py <a.txt> <b.txt>
#
# Spec texts: pdftotext -layout of the GlobalPlatform PDFs (not in this
# repository). Heuristic: check reported differences against the text.

import re,sys
def structs(path):
    t=open(path,errors='replace').read()
    t='\n'.join(l for l in t.split('\n') if 'Copyright' not in l and 'GlobalPlatform Technology' not in l and not re.search(r'Page \d+|^\s*\d+\s*$|Public Release|GPD_SPE_010',l))
    out={}
    for m in re.finditer(r'typedef\s+(struct|union|enum)\s*\w*\s*\{',t):
        i=m.end(); depth=1
        while depth and i<len(t):
            if t[i]=='{': depth+=1
            elif t[i]=='}': depth-=1
            i+=1
        body=t[m.end():i-1]
        mm=re.match(r'\s*(\w+)\s*;',t[i:i+80])
        if not mm: continue
        name=mm.group(1)
        body=re.sub(r'/\*.*?\*/','',body,flags=re.S); body=re.sub(r'//[^\n]*','',body)
        body=re.sub(r'\[(in|out|inout|inbuf|outbuf|ctx)[^\]]*\]','',body)
        body=re.sub(r'\s+',' ',body).strip(); body=re.sub(r'\s*([;{}*,])\s*',r'\1',body)
        out.setdefault(name,set()).add(m.group(1)+'{'+body+'}')
    return out
a=structs(sys.argv[1]); b=structs(sys.argv[2])
print('parsed',len(a),len(b))
for n in sorted(set(a)|set(b)):
    if n not in a: print('NEW',n,'|',' / '.join(b[n])[:250])
    elif n not in b: print('GONE',n,'|',' / '.join(a[n])[:250])
    elif a[n]!=b[n]: print('CHANGED',n,'\n  1.3.1:',' / '.join(sorted(a[n]))[:500],'\n  1.4  :',' / '.join(sorted(b[n]))[:500])
    else: print('same',n)
