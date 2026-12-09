#!/usr/bin/env python3
"""PKCS#11 3.2 mechanisms against the OP-TEE PKCS#11 TA and its tests.

usage: pkcs11-mechanisms.py pkcs11t.h spec.txt token_capabilities.c \
           pkcs11_ta.h pkcs11_*.c > table.md

e.g., from the top of this repository, with the OASIS specification
texts in $SPECS (not in this repository):
  s=$SPECS/OASIS/PKCS11/3.2
  pdftotext -layout $s/pkcs11-spec-v3.2-os.pdf "$TMPDIR/spec.txt"
  scripts/pkcs11-mechanisms.py $s/pkcs11t.h "$TMPDIR/spec.txt" \
      qemu_v8/optee_os/ta/pkcs11/src/token_capabilities.c \
      qemu_v8/optee_os/ta/pkcs11/include/pkcs11_ta.h \
      qemu_v8/optee_test/host/xtest/pkcs11_*.c > docs/pkcs11-mechanisms.md

- pkcs11t.h: the OASIS 3.2 header, the list of mechanisms;
- spec.txt: pdftotext -layout of pkcs11-spec-v3.2.pdf, for the sections
  (a "denoted CKM_x" sentence, else a section's "Mechanisms:" list, else
  a row of its table of functions);
- token_capabilities.c: what the token offers (C_GetMechanismList), with
  the #if conditions of its table;
- pkcs11_ta.h: what the TA knows by identifier;
- the optee_test pkcs11 sources: a CKM_ use counts for the next
  ADBG_CASE_DEFINE(pkcs11, N) after it (tables come before their test).
"""
import collections
import re
import sys

spec, caps, ta_h = sys.argv[2:5]
tests = sys.argv[5:]

# Mechanisms of the 3.2 header, in its order; aliases share a value
hdr = sys.argv[1]
seen = collections.OrderedDict()
value_of = {}
first_of_value = {}
deprecated = set()
for line in open(hdr):
    m = re.match(r'#define\s+(CKM_[A-Z0-9_]+)\s+(\S+)', line)
    if not m or m.group(1) == 'CKM_VENDOR_DEFINED':
        continue
    name, val = m.group(1), m.group(2)
    seen[name] = None
    value_of[name] = val
    first_of_value.setdefault(val, name)
    if 'eprecated' in line:
        deprecated.add(name)

# Defined in the 3.2 specification text: "denoted CKM_x", in a 6.x section
section = {}
cand = collections.defaultdict(list)
cur = ''
text = open(spec).read()
for line in text.split('\n'):
    h = re.match(r'^\s*\d+\s+(6\.\d+)(\.\d+)*\s+(\S.{2,70})$', line)
    if h and not re.search(r'\.{4,}', line):
        cur = h.group(1)
        title = h.group(3).strip()
        if not h.group(2):
            sec_title = title
            section_title = {}
        cur = h.group(1) + ' ' + sec_title
    for m in re.finditer(r'denoted\s+(CKM_[A-Z0-9_]+)', line):
        cand[m.group(1)].append((0, cur))
    # The "Mechanisms:" list of a section, then its table of functions
    d = re.match(r'^\s*\d+\s+(CKM_[A-Z0-9_]+)\s*$', line)
    if d and cur:
        cand[d.group(1)].append((1, cur))
    d = re.match(r'^\s+(CKM_[A-Z0-9_]+)\s+✓', line)
    if d and cur:
        cand[d.group(1)].append((2, cur))
for k, v in cand.items():
    section[k] = min(v, key=lambda x: x[0])[1]
in_spec = set(re.findall(r'\bCKM_[A-Z0-9_]+\b', text))

# Offered by the token: the second table, with its #ifdef conditions
src = open(caps).read()
offer = src[src.index('TA_MECHANISM('):]
offered = {}
cond = []
for line in offer.split('\n'):
    s = line.strip()
    if s.startswith('#ifdef') or s.startswith('#if '):
        cond.append(s.split(None, 1)[1])
    elif s.startswith('#ifndef'):
        cond.append('!' + s.split(None, 1)[1])
    elif s.startswith('#else') and cond:
        cond[-1] = 'not (' + cond[-1] + ')'
    elif s.startswith('#endif') and cond:
        cond.pop()
    m = re.search(r'TA_MECHANISM\(PKCS11_(CKM_[A-Z0-9_]+)', s)
    if m:
        offered[m.group(1)] = ' && '.join(cond)
    if s.startswith('};'):
        break

known = set(re.findall(r'PKCS11_(CKM_[A-Z0-9_]+)\s*=', open(ta_h).read()))

# Tests: a CKM_ use belongs to the next test case defined after it
used = collections.defaultdict(set)
for t in tests:
    lines = open(t).read().split('\n')
    pending = []
    for line in lines:
        for m in re.finditer(r'\bCKM_[A-Z0-9_]+\b', line):
            pending.append(m.group(0))
        c = re.search(r'ADBG_CASE_DEFINE\(pkcs11,\s*(\d+)', line)
        if c:
            for p in pending:
                used[p].add(int(c.group(1)))
            pending = []

rows = []
for name in seen:
    alias = first_of_value[value_of[name]]
    sup = 'yes' if name in offered else ('known' if name in known else 'no')
    if name in offered and offered[name]:
        sup = 'if ' + offered[name]
    t = ', '.join(str(x) for x in sorted(used.get(name, ())))
    note = []
    if name in deprecated:
        note.append('deprecated')
    if alias != name:
        note.append('= ' + alias)
    if name not in section:
        note.append('not in 3.2 text' if name not in in_spec
                    else 'only mentioned')
    rows.append((section.get(name, ''), name, sup, t, '; '.join(note)))

offer_kinds = ('no', 'known')


def is_offered(r):
    return r[2] not in offer_kinds


def secnum(sec):
    m = re.match(r'6\.(\d+)', sec)
    return int(m.group(1)) if m else 999


current = [r for r in rows if r[0]]
historical = [r for r in rows if not r[0]]
n_off = sum(1 for r in rows if is_offered(r))
n_tested = sum(1 for r in rows if is_offered(r) and r[3])

print('## Summary by section of the 3.2 specification')
print()
print('| Section | In 3.2 | Offered | Offered without a test |')
print('|---|---|---|---|')
bysec = collections.OrderedDict()
for r in sorted(current, key=lambda r: secnum(r[0])):
    bysec.setdefault(r[0], []).append(r)
for sec, rs in bysec.items():
    off = [r for r in rs if is_offered(r)]
    nt = [r[1] for r in off if not r[3]]
    print('| %s | %d | %d | %s |' % (sec, len(rs), len(off),
                                     ', '.join('`%s`' % x for x in nt)))
print()
print('## Mechanisms of the 3.2 specification')
print()
print('| Section | Mechanism | Offered | Tests (pkcs11) | Note |')
print('|---|---|---|---|---|')
for r in sorted(current, key=lambda r: secnum(r[0])):
    print('| %s | `%s` | %s | %s | %s |' % r)
print()
print('## In pkcs11t.h only (historical mechanisms)')
print()
print('Not described in the 3.2 specification text (the historical '
      'mechanisms document covers most); offered by the TA:')
print()
for r in historical:
    if is_offered(r):
        print('- `%s`: %s, tests %s%s' % (r[1], r[2], r[3] or 'none',
                                          ' (' + r[4] + ')' if r[4] else ''))
print()
print('Not offered: ' + ', '.join('`%s`' % r[1] for r in historical
                                    if not is_offered(r)) + '.')
print()
print('%d mechanisms in pkcs11t.h, %d in the 3.2 text, %d offered, %d of '
      'those used by a test.' % (len(rows), len(current), n_off, n_tested),
      file=sys.stderr)
untested = [r[1] for r in rows if is_offered(r) and not r[3]]
print('Offered, no test: ' + ', '.join(untested), file=sys.stderr)
