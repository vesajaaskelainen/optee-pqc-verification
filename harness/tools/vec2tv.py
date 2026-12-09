#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Convert ACVP, Wycheproof and CCTV vectors into the harness record format.

The harness (C) consumes a flat text format so that it needs no JSON parser:

    op <name>
    src <origin and test id>
    <field> <value>          (hex for byte strings, decimal for integers)
    ...
    <blank line>

Fields understood per op are documented in src/vectors.c. HashML-DSA
pre-hashing is done here with Python's hashlib (OpenSSL), independently of
the code under test, so the harness only ever sees the digest.

Usage: vec2tv.py <vectors dir> <output dir>
"""
import hashlib
import json
import os
import sys

PREHASH = {  # ACVP name -> (enum mldsa_prehash value, hashlib callable)
    'SHA2-224': (1, lambda m: hashlib.sha224(m).digest()),
    'SHA2-256': (2, lambda m: hashlib.sha256(m).digest()),
    'SHA2-384': (3, lambda m: hashlib.sha384(m).digest()),
    'SHA2-512': (4, lambda m: hashlib.sha512(m).digest()),
    'SHA2-512/224': (5, lambda m: hashlib.new('sha512_224', m).digest()),
    'SHA2-512/256': (6, lambda m: hashlib.new('sha512_256', m).digest()),
    'SHA3-224': (7, lambda m: hashlib.sha3_224(m).digest()),
    'SHA3-256': (8, lambda m: hashlib.sha3_256(m).digest()),
    'SHA3-384': (9, lambda m: hashlib.sha3_384(m).digest()),
    'SHA3-512': (10, lambda m: hashlib.sha3_512(m).digest()),
    'SHAKE-128': (11, lambda m: hashlib.shake_128(m).digest(32)),
    'SHAKE-256': (12, lambda m: hashlib.shake_256(m).digest(64)),
}


class Writer:
    def __init__(self, path):
        self.f = open(path, 'w')
        self.n = 0

    def rec(self, op, src, **fields):
        self.f.write('op %s\nsrc %s\n' % (op, src))
        for k, v in fields.items():
            if v is None:
                continue
            if isinstance(v, bool):
                v = int(v)
            self.f.write('%s %s\n' % (k, v if v != '' else '-'))
        self.f.write('\n')
        self.n += 1

    def close(self):
        self.f.close()
        return self.n


def ps_num(name):  # 'ML-KEM-768' -> 768
    return int(name.rsplit('-', 1)[1])


def load(path):
    with open(path) as f:
        return json.load(f)


def acvp(vec, out):
    base = os.path.join(vec, 'acvp')
    w = Writer(os.path.join(out, 'acvp_mlkem.tv'))
    j = load(os.path.join(base, 'ML-KEM-keyGen-FIPS203/internalProjection.json'))
    for g in j['testGroups']:
        for t in g['tests']:
            w.rec('mlkem_keygen', 'acvp-keygen/%d' % t['tcId'],
                  ps=ps_num(g['parameterSet']), seed=t['d'] + t['z'],
                  ek=t['ek'], dk=t['dk'])
    j = load(os.path.join(base, 'ML-KEM-encapDecap-FIPS203/internalProjection.json'))
    for g in j['testGroups']:
        ps = ps_num(g['parameterSet'])
        for t in g['tests']:
            src = 'acvp-%s/%d' % (g['function'], t['tcId'])
            if g['function'] == 'encapsulation':
                w.rec('mlkem_encaps', src, ps=ps, ek=t['ek'], m=t['m'],
                      ct=t['c'], ss=t['k'], expect='ok')
            elif g['function'] == 'decapsulation':
                # Implicit rejection: modified ciphertexts still decapsulate
                w.rec('mlkem_decaps', src, ps=ps, dk=t['dk'], ct=t['c'],
                      ss=t['k'], expect='ok')
            elif g['function'] == 'encapsulationKeyCheck':
                w.rec('mlkem_check_ek', src, ps=ps, ek=t['ek'],
                      expect='ok' if t['testPassed'] else 'reject')
            elif g['function'] == 'decapsulationKeyCheck':
                w.rec('mlkem_check_dk', src, ps=ps, dk=t['dk'],
                      expect='ok' if t['testPassed'] else 'reject')
            else:
                raise ValueError(g['function'])
    print('acvp_mlkem.tv: %d' % w.close())

    w = Writer(os.path.join(out, 'acvp_mldsa.tv'))
    skipped = 0
    j = load(os.path.join(base, 'ML-DSA-keyGen-FIPS204/internalProjection.json'))
    for g in j['testGroups']:
        for t in g['tests']:
            w.rec('mldsa_keygen', 'acvp-keygen/%d' % t['tcId'],
                  ps=ps_num(g['parameterSet']), seed=t['seed'], pk=t['pk'],
                  sk=t['sk'])
    for fn in ('sigGen', 'sigVer'):
        j = load(os.path.join(base, 'ML-DSA-%s-FIPS204/internalProjection.json' % fn))
        for g in j['testGroups']:
            ps = ps_num(g['parameterSet'])
            internal = g['signatureInterface'] == 'internal'
            extmu = bool(g.get('externalMu'))
            for t in g['tests']:
                src = 'acvp-%s/%d' % (fn, t['tcId'])
                if internal and not extmu:
                    # Raw M' interface: not exposed by GP / PKCS#11
                    w.rec('skip', src, reason='internal-interface')
                    skipped += 1
                    continue
                prehash = 0
                if extmu:
                    msg = t['mu']
                elif g['preHash'] == 'preHash':
                    prehash, h = PREHASH[t['hashAlg']]
                    msg = h(bytes.fromhex(t['message'])).hex()
                else:
                    msg = t['message']
                common = dict(ps=ps, msg=msg, ctx=t.get('context', ''),
                              prehash=prehash, extmu=extmu)
                if fn == 'sigGen':
                    w.rec('mldsa_sign', src, sk=t['sk'], pk=t['pk'],
                          det=g['deterministic'], rnd=t.get('rnd'),
                          sig=t['signature'], expect='ok', **common)
                else:
                    w.rec('mldsa_verify', src, pk=t['pk'],
                          sig=t['signature'],
                          expect='ok' if t['testPassed'] else 'reject',
                          **common)
    print('acvp_mldsa.tv: %d (%d skipped: internal interface)' %
          (w.close(), skipped))

    # SLH-DSA: enum slhdsa_param_set is the order of FIPS 205 table 2
    sets = ['SLH-DSA-%s-%d%s' % (h, b, v) for b in (128, 192, 256)
            for v in 'sf' for h in ('SHA2', 'SHAKE')]
    w = Writer(os.path.join(out, 'acvp_slhdsa.tv'))
    skipped = 0
    j = load(os.path.join(base, 'SLH-DSA-keyGen-FIPS205/internalProjection.json'))
    for g in j['testGroups']:
        ps = sets.index(g['parameterSet']) + 1
        for t in g['tests']:
            w.rec('slhdsa_keygen', 'acvp-slhdsa-keygen/%d' % t['tcId'],
                  ps=ps, rnd=t['skSeed'] + t['skPrf'] + t['pkSeed'],
                  sk=t['sk'], pk=t['pk'])
    for fn in ('sigGen', 'sigVer'):
        j = load(os.path.join(base, 'SLH-DSA-%s-FIPS205/internalProjection.json' % fn))
        for g in j['testGroups']:
            ps = sets.index(g['parameterSet']) + 1
            for t in g['tests']:
                src = 'acvp-slhdsa-%s/%d' % (fn, t['tcId'])
                if g['signatureInterface'] == 'internal':
                    # Raw M' interface: not exposed by GP / PKCS#11
                    w.rec('skip', src, reason='internal-interface')
                    skipped += 1
                    continue
                prehash = 0
                msg = t['message']
                if g['preHash'] == 'preHash':
                    prehash, h = PREHASH[t['hashAlg']]
                    msg = h(bytes.fromhex(msg)).hex()
                common = dict(ps=ps, msg=msg, ctx=t.get('context', ''),
                              prehash=prehash)
                if fn == 'sigGen':
                    w.rec('slhdsa_sign', src, sk=t['sk'], pk=t['pk'],
                          det=g['deterministic'],
                          rnd=t.get('additionalRandomness'),
                          sig=t['signature'], expect='ok', **common)
                else:
                    w.rec('slhdsa_verify', src, pk=t['pk'],
                          sig=t['signature'],
                          expect='ok' if t['testPassed'] else 'reject',
                          **common)
    print('acvp_slhdsa.tv: %d (%d skipped: internal interface)' %
          (w.close(), skipped))


def wycheproof(vec, out):
    base = os.path.join(vec, 'wycheproof')
    w = Writer(os.path.join(out, 'wycheproof_mlkem.tv'))
    for ps in (512, 768, 1024):
        def tests(kind):
            j = load(os.path.join(base, 'mlkem_%d_%s.json' % (ps, kind)))
            for g in j['testGroups']:
                for t in g['tests']:
                    yield g, t
        for g, t in tests('keygen_seed_test'):
            w.rec('mlkem_keygen', 'wp-mlkem%d-keygen/%d' % (ps, t['tcId']),
                  ps=ps, seed=t['seed'], ek=t['ek'], dk=t['dk'])
        for g, t in tests('test'):
            # seed -> keygen (ek compared if given) -> decaps c -> K.
            # 'invalid' cases have a malformed ciphertext / ek.
            w.rec('mlkem_seed_decaps', 'wp-mlkem%d/%d' % (ps, t['tcId']),
                  ps=ps, seed=t['seed'], ek=t.get('ek'), ct=t['c'],
                  ss=t['K'], expect='ok' if t['result'] == 'valid'
                  else 'reject')
        for g, t in tests('encaps_test'):
            w.rec('mlkem_encaps', 'wp-mlkem%d-encaps/%d' % (ps, t['tcId']),
                  ps=ps, ek=t['ek'], m=t['m'], ct=t.get('c'),
                  ss=t.get('K'), expect='ok' if t['result'] == 'valid'
                  else 'reject')
        for g, t in tests('semi_expanded_decaps_test'):
            w.rec('mlkem_decaps', 'wp-mlkem%d-decaps/%d' % (ps, t['tcId']),
                  ps=ps, dk=t['dk'], ct=t['c'], ss=t.get('K'),
                  expect='ok' if t['result'] == 'valid' else 'reject')
    print('wycheproof_mlkem.tv: %d' % w.close())

    w = Writer(os.path.join(out, 'wycheproof_mldsa.tv'))
    for ps in (44, 65, 87):
        for kind in ('sign_seed_test', 'sign_noseed_test', 'verify_test'):
            j = load(os.path.join(base, 'mldsa_%d_%s.json' % (ps, kind)))
            for g in j['testGroups']:
                for t in g['tests']:
                    src = 'wp-mldsa%d-%s/%d' % (ps, kind, t['tcId'])
                    expect = 'ok' if t['result'] == 'valid' else 'reject'
                    extmu = 'msg' not in t
                    msg = t['mu'] if extmu else t['msg']
                    common = dict(ps=ps, msg=msg, ctx=t.get('ctx', ''),
                                  prehash=0, extmu=extmu)
                    if kind == 'verify_test':
                        w.rec('mldsa_verify', src, pk=g['publicKey'],
                              sig=t['sig'], expect=expect, **common)
                        continue
                    rnd = t.get('rnd')
                    w.rec('mldsa_sign', src,
                          seed=g.get('privateSeed'),
                          sk=g.get('privateKey'), pk=g['publicKey'],
                          det=rnd is None, rnd=rnd, sig=t['sig'],
                          expect=expect, **common)
    print('wycheproof_mldsa.tv: %d' % w.close())


def cctv(vec, out):
    base = os.path.join(vec, 'cctv')
    w = Writer(os.path.join(out, 'cctv_mlkem.tv'))
    for ps in (512, 768, 1024):
        def kv(path):
            rec = {}
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    k, v = [x.strip() for x in line.split('=', 1)]
                    if k in rec:
                        yield rec
                        rec = {}
                    rec[k] = v
            if rec:
                yield rec
        for n, r in enumerate(kv(os.path.join(base, 'mlkem_strcmp_%d.txt' % ps))):
            w.rec('mlkem_decaps', 'cctv-strcmp-%d/%d' % (ps, n), ps=ps,
                  dk=r['dk'], ct=r['c'], ss=r['K'], expect='ok')
        for n, r in enumerate(kv(os.path.join(base, 'mlkem_unluckysample_%d.txt' % ps))):
            # The ek/dk in these files were derived from d with the FIPS
            # 203 *draft* K-PKE.KeyGen (G(d) instead of G(d || k)); OpenSSL
            # 3.5 and mlkem-native agree on a different ek for the same d.
            # The unlucky rho is embedded in ek, so encaps/decaps with the
            # given keys still exercise the long SampleNTT path; only the
            # keygen expectation is stale and is not used.
            w.rec('mlkem_encaps', 'cctv-unlucky-%d/%d' % (ps, n), ps=ps,
                  ek=r['ek'], m=r['m'], ct=r['c'], ss=r['K'], expect='ok')
            w.rec('mlkem_decaps', 'cctv-unlucky-%d/%d' % (ps, n), ps=ps,
                  dk=r['dk'], ct=r['c'], ss=r['K'], expect='ok')
        with open(os.path.join(base, 'mlkem_modulus_%d.txt' % ps)) as f:
            for n, line in enumerate(x.strip() for x in f if x.strip()):
                w.rec('mlkem_check_ek', 'cctv-modulus-%d/%d' % (ps, n),
                      ps=ps, ek=line, expect='reject')
                w.rec('mlkem_encaps', 'cctv-modulus-%d/%d' % (ps, n),
                      ps=ps, ek=line, expect='reject')
    print('cctv_mlkem.tv: %d' % w.close())


def main():
    vec, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    acvp(vec, out)
    wycheproof(vec, out)
    cctv(vec, out)


if __name__ == '__main__':
    main()
