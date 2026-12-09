#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Mutation testing: does the harness catch deliberately planted defects?

A passing test suite is only evidence if it can fail. Each mutation below
plants one realistic defect into a scratch copy of the code under test
(OP-TEE glue, OP-TEE configuration, or vendored library), rebuilds the
harness against that copy and runs the suites. A mutation must be
"killed" (some suite fails); a surviving mutation means a gap in the
verification and is reported.

Usage: mutation-test.py <optee_os> [mutation-name...]
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# name, file (relative to optee_os), old, new, what it models
MUTATIONS = [
    ('glue-sign-ignores-ctx', 'core/crypto/mldsa.c',
     '''		pre_len = ops->prefix(pre, NULL, 0, params->ctx,
				      params->ctx_len, MLD_PREHASH_NONE);''',
     '''		pre_len = ops->prefix(pre, NULL, 0, NULL, 0,
				      MLD_PREHASH_NONE);''',
     'signing drops the context string'),
    ('glue-det-uses-rng', 'core/crypto/mldsa.c',
     'if (!params->deterministic) {', 'if (1) {',
     'deterministic signing draws randomness anyway'),
    ('glue-decaps-short-ct', 'core/crypto/mlkem.c',
     'ct_len != ops->ct_size', 'ct_len < ops->ct_size',
     'decapsulation accepts over-long ciphertexts'),
    ('glue-kem-no-ek-match', 'core/crypto/mlkem.c',
     'if (memcmp(key->dk.data + ek_offs, key->ek.data, ops->ek_size))',
     'if (0)', 'ML-KEM key pair import does not tie ek to dk'),
    ('glue-dsa-no-pk-match', 'core/crypto/mldsa.c',
     'if (!res && memcmp(pk, key->pk.data, ops->pk_size))', 'if (0)',
     'ML-DSA key pair import does not tie pk to sk'),
    ('glue-oom-as-badparam', 'core/crypto/mldsa.c',
     '''	case MLD_ERR_OUT_OF_MEMORY:
		return TEE_ERROR_OUT_OF_MEMORY;''',
     '''	case MLD_ERR_OUT_OF_MEMORY:
		return TEE_ERROR_BAD_PARAMETERS;''',
     'out-of-memory reported as a bad parameter'),
    ('glue-sig-len-unchecked', 'core/crypto/mldsa.c',
     '''	if (sig_len != ops->sig_size)
		return TEE_ERROR_SIGNATURE_INVALID;''', '',
     'verification ignores the signature length'),
    ('config-no-reduce-ram', 'core/lib/mldsa-native/mldsa_optee_config.h',
     '#define MLD_CONFIG_REDUCE_RAM', '/* REDUCE_RAM dropped */',
     'configuration regression: 100+ KiB heap for ML-DSA-87 signing'),
    ('config-stack-alloc', 'core/lib/mlkem-native/mlkem_optee_config.h',
     '#define MLK_CONFIG_CUSTOM_ALLOC_FREE', '/* custom alloc dropped */',
     'configuration regression: ML-KEM working memory on the stack'),
    ('lib-kem-no-modulus-check', 'core/lib/mlkem-native/mlkem/src/kem.c',
     'ret = mlk_ct_memcmp(pk, p_reencoded, MLKEM_POLYVECBYTES) ? MLK_ERR_INVALID_PK',
     'ret = 0 ? MLK_ERR_INVALID_PK',
     'FIPS 203 7.2 modulus check missing'),
    ('lib-kem-no-implicit-reject', 'core/lib/mlkem-native/mlkem/src/kem.c',
     'mlk_ct_cmov_zero(buf, kr, MLKEM_SYMBYTES, fail);',
     'mlk_ct_cmov_zero(buf, kr, MLKEM_SYMBYTES, 0);',
     'implicit rejection disabled'),
    ('lib-kem-matrix-order', 'core/lib/mlkem-native/mlkem/src/indcpa.c',
     'x = (uint8_t)((i + j) / MLKEM_K);', 'x = (uint8_t)((i + j) % MLKEM_K);',
     'wrong matrix sampling order (cf. the FIPS 203 ipd i/j swap)'),
    ('lib-dsa-sign-no-z-norm', 'core/lib/mldsa-native/mldsa/src/sign.c',
     'z_invalid = mld_poly_chknorm(z, MLDSA_GAMMA1 - MLDSA_BETA);',
     'z_invalid = 0;', 'signing skips the z rejection check'),
    ('lib-dsa-verify-no-z-norm', 'core/lib/mldsa-native/mldsa/src/sign.c',
     'if (mld_polyvecl_chknorm(z, MLDSA_GAMMA1 - MLDSA_BETA))',
     'if (0 && mld_polyvecl_chknorm(z, MLDSA_GAMMA1 - MLDSA_BETA))',
     'verification skips the ||z|| bound'),
    ('lib-dsa-hint-count', 'core/lib/mldsa-native/mldsa/src/packing.c',
     'if (new_hint_count < old_hint_count || new_hint_count > MLDSA_OMEGA)',
     'if (new_hint_count > MLDSA_OMEGA + 1)',
     'malformed hint encodings accepted'),
    ('lib-dsa-sk-s1-range', 'core/lib/mldsa-native/mldsa/src/sign.c',
     'chk1 = mld_polyvecl_chknorm(s1, MLDSA_ETA + 1) & 0xFF;', 'chk1 = 0;',
     'secret key s1 range check missing'),
]

# SLH-DSA (core/crypto/slhdsa.c and the vendored slhdsa-c)
MUTATIONS += [
    ('glue-slh-sign-ignores-ctx', 'core/crypto/slhdsa.c',
     'len = slh_sign(sig, msg, msg_len, params->ctx, params->ctx_len,',
     'len = slh_sign(sig, msg, msg_len, NULL, 0,',
     'SLH-DSA signing drops the context string'),
    ('glue-slh-det-uses-rng', 'core/crypto/slhdsa.c',
     'if (!params->deterministic) {', 'if (1) {',
     'deterministic SLH-DSA signing draws randomness anyway'),
    ('glue-slh-addrnd-2n', 'core/crypto/slhdsa.c',
     'res = crypto_rng_read(addrnd, key->pk.len / 2);',
     'res = crypto_rng_read(addrnd, key->pk.len);',
     'hedged signing draws 2n random bytes instead of n'),
    ('glue-slh-ph-domain', 'core/crypto/slhdsa.c',
     'mp[n++] = 1;', 'mp[n++] = 0;',
     "HashSLH-DSA M' with the pure domain separator"),
    ('glue-slh-ph-oid', 'core/crypto/slhdsa.c',
     '[MLDSA_PREHASH_SHA256] = { PH_OID(0x01), 32 },',
     '[MLDSA_PREHASH_SHA256] = { PH_OID(0x02), 32 },',
     'HashSLH-DSA with SHA-256 names the OID of SHA-384'),
    ('glue-slh-ph-len-unchecked', 'core/crypto/slhdsa.c',
     '	    msg_len != slhdsa_prehashes[p->prehash].digest_size)',
     '	    0)',
     'HashSLH-DSA accepts a digest of the wrong length'),
    ('glue-slh-no-root-check', 'core/crypto/slhdsa.c',
     '!consttime_memcmp(pk, key->pk.data, key->pk.len))', '1)',
     'SLH-DSA key pair import does not check the root'),
    ('glue-slh-param-swap', 'core/crypto/slhdsa.c',
     '[SLHDSA_SHA2_128F] = &slh_dsa_sha2_128f,',
     '[SLHDSA_SHA2_128F] = &slh_dsa_shake_128f,',
     'SLH-DSA-SHA2-128f mapped to the SHAKE parameter set'),
    ('lib-slh-wots-chain', 'core/lib/slhdsa-c/slhdsa/slh_dsa.c',
     'prm->chain(var, tmp + tmp_sz, sig + tmp_sz, vm[i], t - vm[i]);',
     'prm->chain(var, tmp + tmp_sz, sig + tmp_sz, vm[i],\n'
     '           t - vm[i] - (vm[i] < t));',
     'WOTS+ public key from a signature one chain step short'),
    ('lib-slh-verify-accepts', 'core/lib/slhdsa-c/slhdsa/slh_dsa.c',
     'return memcmp(node, var->pk_root, prm->n) == 0;', 'return 1;',
     'SLH-DSA verification accepts any signature'),
    ('lib-slh-ht-leaf-mask', 'core/lib/slhdsa-c/slhdsa/slh_dsa.c',
     'i_leaf = i_tree & ((1 << prm->hp) - 1);',
     'i_leaf = i_tree & ((1 << prm->hp) - 2);',
     'hypertree signing picks the wrong leaf above layer 0'),
]

SUITES = [
    ['vectors'],          # file arguments appended below
    ['accumulated'],
    ['--iters', '20', 'openssl'],
    ['robustness'],
]


# A suite that does not finish in this time is stuck: a planted defect
# can turn a loop count negative (unsigned), which never ends
SUITE_TIMEOUT = 1200


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, **kw)


def run_suite(cmd):
    """The return code of a suite, 'timeout' if it did not finish"""
    try:
        return run(cmd, timeout=SUITE_TIMEOUT).returncode
    except subprocess.TimeoutExpired:
        return 'timeout'


def main():
    sys.stdout.reconfigure(line_buffering=True)
    optee_os = os.path.abspath(sys.argv[1])
    only = set(sys.argv[2:])
    tv = sorted(os.path.join(HERE, 'build/tv', f)
                for f in os.listdir(os.path.join(HERE, 'build/tv')))
    survived = []
    for name, rel, old, new, what in MUTATIONS:
        if only and name not in only:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            for d in ('core/crypto', 'core/include', 'core/lib/mlkem-native',
                      'core/lib/mldsa-native', 'core/lib/slhdsa-c'):
                shutil.copytree(os.path.join(optee_os, d),
                                os.path.join(tmp, d))
            path = os.path.join(tmp, rel)
            src = open(path).read()
            if src.count(old) < 1:
                print('%-28s ERROR: mutation point not found' % name)
                survived.append(name)
                continue
            open(path, 'w').write(src.replace(old, new, 1))
            build = os.path.join(tmp, 'build')
            r = run(['make', '-s', '-j8', '-C', HERE, 'OPTEE_OS=' + tmp,
                     'BUILD=' + build, build + '/pqc-harness'])
            if r.returncode:
                print('%-28s killed (build fails)' % name)
                continue
            killed_by = []
            for s in SUITES:
                args = s + (tv if s == ['vectors'] else [])
                rc = run_suite([build + '/pqc-harness'] + args)
                if rc == 'timeout':
                    killed_by.append(s[-1] + ' (timeout)')
                elif rc:
                    killed_by.append(s[-1])
            if killed_by:
                print('%-28s killed by %-34s (%s)' %
                      (name, ', '.join(killed_by), what))
            else:
                print('%-28s SURVIVED (%s)' % (name, what))
                survived.append(name)
    print('\n%d mutations, %d survived%s' %
          (len(MUTATIONS) if not only else len(only), len(survived),
           ': ' + ', '.join(survived) if survived else ''))
    return 1 if survived else 0


if __name__ == '__main__':
    sys.exit(main())
