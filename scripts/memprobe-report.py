#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Peak PKCS#11 TA heap and stack per workload, from a run of
# scripts/guest/pkcs11-memprobe.sh on an image with the temporary PQCMEM
# probe in the TA.
#
# usage: memprobe-report.py <secure console log> <guest run log>
#
# The probe restarts its measurement at each C_InitToken ("PQCMEM reset").
# Each workload of pkcs11-algmem.sh, pkcs11-idevid.sh and
# pkcs11-provider.sh initializes the token once, so the n-th segment belongs
# to the n-th "== start" line of the guest log; all segments after those
# belong to the xtest run, which initializes the token many times.

import re
import sys

probe = re.compile(r'PQCMEM cmd (0x[0-9a-f]+) heap_cur (\d+) heap_max (\d+) '
                   r'stack_below_entry (\d+) stack_max (\d+)')


def segments(path):
    segs = []
    cur = None
    with open(path, errors='replace') as f:
        for line in f:
            if 'PQCMEM reset' in line:
                label = line.split('PQCMEM reset label', 1)[-1].strip()
                cur = {'heap': 0, 'stack': 0, 'cmds': 0, 'base': None,
                       'label': label}
                segs.append(cur)
                continue
            m = probe.search(line)
            if not m or cur is None:
                continue
            heap_cur, heap_max, stack_max = (int(m.group(2)),
                                             int(m.group(3)),
                                             int(m.group(5)))
            if cur['base'] is None:
                cur['base'] = heap_cur
            cur['heap'] = max(cur['heap'], heap_max)
            cur['stack'] = max(cur['stack'], stack_max)
            cur['cmds'] += 1
    return segs


def workloads(path):
    names, rcs = [], {}
    with open(path, errors='replace') as f:
        for line in f:
            line = line.replace('\r', '').strip()
            m = re.match(r'== end (\S+) rc=(\d+)', line)
            if m:
                names.append(m.group(1))
                rcs[m.group(1)] = m.group(2)
    return names, rcs


def main():
    segs = segments(sys.argv[1])
    names, rcs = workloads(sys.argv[2])
    single = [n for n in names if n != 'xtest-pkcs11']
    print('| Workload | rc | Peak heap (bytes) | Peak heap (KiB) '
          '| Stack below entry (bytes) | Commands |')
    print('|---|---|---|---|---|---|')
    for i, name in enumerate(single):
        if i >= len(segs):
            print(f'| {name} | {rcs.get(name, "?")} | no data | | | |')
            continue
        s = segs[i]
        print(f'| {name} | {rcs.get(name, "?")} | {s["heap"]} '
              f'| {s["heap"] / 1024:.1f} | {s["stack"]} | {s["cmds"]} |')
    # The xtest cases: segments grouped by the last "mark <case>" label
    groups, order, mark = {}, [], None
    for s in segs[len(single):]:
        if s['label'].startswith('mark '):
            mark = s['label'][5:]
            order.append(mark)
            groups[mark] = []
        if mark:
            groups[mark].append(s)
    for mark in order:
        g = groups[mark]
        heap = max(s['heap'] for s in g)
        stack = max(s['stack'] for s in g)
        print(f'| xtest {mark} | | {heap} | {heap / 1024:.1f} | {stack} '
              f'| {sum(s["cmds"] for s in g)} |')


if __name__ == '__main__':
    main()
