#!/usr/bin/env python3
"""Compare how two optee_os trees decode every TEE_ALG_* identifier.

usage: alg-decode-compare.py <optee_os old> <optee_os new>

Builds, for each tree, a host program that includes its utee_defines.h
and prints TEE_ALG_GET_CLASS / _MAIN_ALG / _CHAIN_MODE / _DIGEST_HASH /
_INTERNAL_HASH / _KEY_TYPE and TEE_ALG_GET_DIGEST_SIZE of every
identifier defined with a numeric value in the new tree's
tee_api_defines.h and tee_api_defines_extensions.h (identifiers missing
from the old tree are skipped there). Prints the fields that differ,
grouped, and exits 1 if any differ.

Written for the table-driven decoder (optee_os gp14-alg-decoder,
2026-12-07): the old tree is the bit-field decoding, the new one the
list; every difference must be an intended one.
"""
import collections
import os
import re
import subprocess
import sys
import tempfile

FIELDS = ['class', 'main', 'chain', 'dhash', 'ihash', 'ktype', 'dsize']


def ids(tree):
    inc = os.path.join(tree, 'lib/libutee/include')
    out = {}
    for f in ('tee_api_defines.h', 'tee_api_defines_extensions.h'):
        for line in open(os.path.join(inc, f)):
            m = re.match(r'#define\s+(TEE_ALG_\w+)\s+(0x[0-9A-Fa-f]+)', line)
            if m:
                out.setdefault(m.group(1), int(m.group(2), 16))
    return out


def dump(tree, names, tmp):
    src = os.path.join(tmp, 'dump.c')
    exe = os.path.join(tmp, 'dump')
    with open(src, 'w') as f:
        f.write('#include <stdio.h>\n#include <stdbool.h>\n'
                '#include <utee_defines.h>\nint main(void)\n{\n')
        for n in names:
            f.write('\tprintf("%s %%x %%x %%x %%x %%x %%x %%zu\\n", '
                    '(unsigned)TEE_ALG_GET_CLASS({n}), '
                    '(unsigned)TEE_ALG_GET_MAIN_ALG({n}), '
                    '(unsigned)TEE_ALG_GET_CHAIN_MODE({n}), '
                    '(unsigned)TEE_ALG_GET_DIGEST_HASH({n}), '
                    '(unsigned)TEE_ALG_GET_INTERNAL_HASH({n}), '
                    '(unsigned)TEE_ALG_GET_KEY_TYPE({n}, false), '
                    '(size_t)TEE_ALG_GET_DIGEST_SIZE({n}));\n'
                    .replace('{n}', n) % n)
        f.write('\treturn 0;\n}\n')
    incs = ['lib/libutee/include', 'lib/libutils/ext/include',
            'lib/libutils/isoc/include']
    subprocess.run(['gcc', '-Wall', '-o', exe, src] +
                   ['-I' + os.path.join(tree, i) for i in incs], check=True)
    res = {}
    for line in subprocess.run([exe], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        p = line.split()
        res[p[0]] = p[1:]
    return res


def main():
    old_tree, new_tree = sys.argv[1:3]
    new_ids = ids(new_tree)
    old_ids = ids(old_tree)
    names = sorted(new_ids, key=lambda n: (new_ids[n], n))
    with tempfile.TemporaryDirectory() as tmp:
        new = dump(new_tree, names, tmp)
        old = dump(old_tree, [n for n in names if n in old_ids], tmp)
    groups = collections.defaultdict(list)
    for n in names:
        if n not in old:
            continue
        diff = tuple('%s %s->%s' % (f, a, b) if f in ('class',) else f
                     for f, a, b in zip(FIELDS, old[n], new[n]) if a != b)
        if diff:
            groups[diff].append(n)
    print('%d identifiers, %d decode differently' %
          (len(names), sum(len(v) for v in groups.values())))
    for k, v in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print('- %s: %s' % (', '.join(k), ' '.join(
            x[len('TEE_ALG_'):] for x in v)))
    sys.exit(1 if groups else 0)


if __name__ == '__main__':
    main()
