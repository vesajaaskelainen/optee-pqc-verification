#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""PKCS#11 TA memory per token object, from scripts/guest/pkcs11-objcost.sh.

usage: objcost-report.py <secure console log> <guest log> [heap size kB]

The temporary PQCMEM probe restarts at each C_InitToken, whose label
("objcost <kind>" or "objcap <kind>") names the measurement, and prints
heap_cur after each command. pkcs11-tool ends each run with a session
close (command 7 or 8): the heap in use there, run after run, is what the
token keeps. The first close of a measurement follows C_InitPIN; the next
ones follow the creation of object 1, 2, ...
"""
import re
import statistics
import sys

CLOSE = {0x7, 0x8}


def sections(path):
    cur = None
    out = {}
    for line in open(path, errors='replace'):
        m = re.search(r'PQCMEM reset label (\S+) (\S+)', line)
        if m:
            cur = (m.group(1), m.group(2))
            out[cur] = []
            continue
        m = re.search(r'PQCMEM cmd (0x[0-9a-f]+|0)(?: rc (?:0x[0-9a-f]+|0))? heap_cur (\d+) heap_max '
                      r'(\d+) stack_below_entry (\d+) stack_max (\d+)',
                      line)
        if m and cur:
            out[cur].append(tuple(int(x, 0) for x in m.groups()))
    return out


def main():
    secs = sections(sys.argv[1])
    guest = open(sys.argv[2], errors='replace').read()
    heap_kb = sys.argv[3] if len(sys.argv) > 3 else '?'
    print(f'Heap {heap_kb} kB\n')
    print('| Kind | Objects | Heap kept per object (bytes) | Base after '
          'C_InitPIN (bytes) | Peak heap | Peak stack |')
    print('|---|---|---|---|---|---|')
    for (what, kind), rows in secs.items():
        if what != 'objcost':
            continue
        closes = [r[1] for r in rows if r[0] in CLOSE]
        if len(closes) < 2:
            print(f'| {kind} | 0 | - | - | - | - |')
            continue
        steps = [b - a for a, b in zip(closes, closes[1:])]
        per = statistics.median(steps)
        print(f'| {kind} | {len(steps)} | {per:.0f} (min {min(steps)}, '
              f'max {max(steps)}) | {closes[0]} | '
              f'{max(r[2] for r in rows)} | {max(r[4] for r in rows)} |')
    print()
    for (what, kind), rows in secs.items():
        if what != 'objcap':
            continue
        closes = [r[1] for r in rows if r[0] in CLOSE]
        res = re.findall(rf'== cap {kind} (.*)', guest)
        print(f'- capacity {kind}: ' + '; '.join(res))
        if closes:
            print(f'  heap in use at the last close {closes[-1]}, '
                  f'peak {max(r[2] for r in rows)}, '
                  f'stack peak {max(r[4] for r in rows)}')


if __name__ == '__main__':
    main()
