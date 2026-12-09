#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Generate optee_test's host/xtest/regression_4000_pqc_data.h, a curated
# subset of the NIST ACVP ML-DSA / ML-KEM vectors in the format the xtest
# cases use. Input: the .tv records produced by vec2tv.py (from the pinned
# vectors, see fetch-vectors.sh). The output names each vector's source so
# that it can be traced back to the ACVP file.
#
# usage: tv2xtest.py <acvp_mldsa.tv> <acvp_mlkem.tv> <out.h>
#        tv2xtest.py --slhdsa <acvp_slhdsa.tv> <out.h>
#
# The second form writes host/xtest/regression_4000_slhdsa_data.h.

import hashlib
import sys

ACVP_COMMIT = '975de31eb83d87039ec88934fdc47d8c312b892d'

# enum mldsa_prehash (vec2tv.py PREHASH) -> GP algorithm. SHA-512/224 and
# SHA-512/256 have no GP algorithm ID and are left out.
PREHASH_ALG = {
    0: '0',
    1: 'TEE_ALG_SHA224',
    2: 'TEE_ALG_SHA256',
    3: 'TEE_ALG_SHA384',
    4: 'TEE_ALG_SHA512',
    7: 'TEE_ALG_SHA3_224',
    8: 'TEE_ALG_SHA3_256',
    9: 'TEE_ALG_SHA3_384',
    10: 'TEE_ALG_SHA3_512',
    11: 'TEE_ALG_SHAKE128',
    12: 'TEE_ALG_SHAKE256',
}


def records(path):
    rec = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip('\n')
            if not line:
                if rec:
                    yield rec
                rec = {}
                continue
            k, _, v = line.partition(' ')
            rec[k] = v
    if rec:
        yield rec


def first(recs, pred):
    # The smallest matching record, to keep the generated header small
    m = [r for r in recs if pred(r)]
    return min(m, key=lambda r: sum(len(v) for v in r.values()),
               default=None)


def ident(r, prefix):
    return prefix + '_' + r['src'].replace('acvp-', '').replace('/', '_') \
        .replace('-', '_').lower()


def c_bytes(name, hexstr):
    if hexstr in ('', '-'):
        return None
    b = bytes.fromhex(hexstr)
    out = ['static const uint8_t %s[] __unused_vector = {' % name]
    for i in range(0, len(b), 12):
        out.append('\t' + ', '.join('0x%02x' % x for x in b[i:i + 12]) +
                   ',')
    out.append('};')
    return '\n'.join(out)


def ref(arrays, name, hexstr):
    a = c_bytes(name, hexstr)
    if a is None:
        return 'NULL, 0'
    arrays.append(a)
    return '%s, sizeof(%s)' % (name, name)


def sha256(hexstr):
    return hashlib.sha256(bytes.fromhex(hexstr)).hexdigest()


def mldsa(path, arrays):
    recs = list(records(path))
    keygen, sig = [], []

    def sign_rec(ps, p):
        return first(recs, lambda r: r['op'] == 'mldsa_sign' and
                     r['ps'] == ps and r['det'] == '1' and
                     r['extmu'] == '0' and r['expect'] == 'ok' and p(r))

    for ps in ('44', '65', '87'):
        keygen.append(first(recs, lambda r: r['op'] == 'mldsa_keygen' and
                            r['ps'] == ps))
        # Pure ML-DSA with a context string
        sig.append(sign_rec(ps, lambda r: r['ctx'] != '-' and
                            r['prehash'] == '0'))
    # HashML-DSA, the messages are the hashes. One with SHA-2: these are
    # the hashes the PKCS#11 TA takes for CKM_HASH_ML_DSA.
    sig.append(sign_rec('44', lambda r: r['prehash'] in
                        ('2', '4', '8', '11', '12')))
    sig.append(sign_rec('44', lambda r: r['prehash'] in ('2', '4')))
    # An invalid signature
    sig.append(first(recs, lambda r: r['op'] == 'mldsa_verify' and
                     r['ps'] == '44' and r['extmu'] == '0' and
                     r['prehash'] == '0' and r['expect'] == 'reject'))

    out = ['static const struct xtest_mldsa_keygen_vector\n'
           'mldsa_keygen_vectors[] __unused_vector = {']
    for r in keygen:
        n = ident(r, 'mldsa')
        out.append('\t{ /* %s */ .ps = %s,' % (r['src'], r['ps']))
        out.append('\t  .seed = %s,' % ref(arrays, n + '_seed', r['seed']))
        out.append('\t  .pk_sha256 = %s },' %
                   ref(arrays, n + '_pk_sha256', sha256(r['pk'])))
    out.append('};\n')

    out.append('static const struct xtest_mldsa_sig_vector\n'
               'mldsa_sig_vectors[] __unused_vector = {')
    for r in sig:
        n = ident(r, 'mldsa')
        valid = r['expect'] == 'ok'
        out.append('\t{ /* %s */ .ps = %s, .valid = %s,' %
                   (r['src'], r['ps'], 'true' if valid else 'false'))
        out.append('\t  .prehash = %s,' % PREHASH_ALG[int(r['prehash'])])
        out.append('\t  .sk = %s,' % ref(arrays, n + '_sk', r.get('sk', '')))
        out.append('\t  .pk = %s,' % ref(arrays, n + '_pk', r['pk']))
        out.append('\t  .msg = %s,' % ref(arrays, n + '_msg', r['msg']))
        out.append('\t  .ctx = %s,' % ref(arrays, n + '_ctx', r['ctx']))
        if valid:
            out.append('\t  .sig_sha256 = %s },' %
                       ref(arrays, n + '_sig_sha256', sha256(r['sig'])))
        else:
            out.append('\t  .sig = %s },' % ref(arrays, n + '_sig', r['sig']))
    out.append('};\n')

    # External mu (FIPS 204 Algorithms 7 and 8 with mu given): msg is mu.
    # A deterministic signature for each parameter set, a rejected one.
    mu = []
    for ps in ('44', '65', '87'):
        mu.append(first(recs, lambda r: r['op'] == 'mldsa_sign' and
                        r['ps'] == ps and r['det'] == '1' and
                        r['extmu'] == '1' and r['expect'] == 'ok'))
    mu.append(first(recs, lambda r: r['op'] == 'mldsa_verify' and
                    r['ps'] == '44' and r['extmu'] == '1' and
                    r['expect'] == 'reject'))
    out.append('static const struct xtest_mldsa_sig_vector\n'
               'mldsa_mu_vectors[] __unused_vector = {')
    for r in mu:
        n = ident(r, 'mldsa')
        valid = r['expect'] == 'ok'
        out.append('\t{ /* %s, external mu */ .ps = %s, .valid = %s,' %
                   (r['src'], r['ps'], 'true' if valid else 'false'))
        out.append('\t  .external_mu = true,')
        out.append('\t  .sk = %s,' % ref(arrays, n + '_sk', r.get('sk', '')))
        out.append('\t  .pk = %s,' % ref(arrays, n + '_pk', r['pk']))
        out.append('\t  .msg = %s,' % ref(arrays, n + '_mu', r['msg']))
        if valid:
            out.append('\t  .sig_sha256 = %s },' %
                       ref(arrays, n + '_sig_sha256', sha256(r['sig'])))
        else:
            out.append('\t  .sig = %s },' % ref(arrays, n + '_sig', r['sig']))
    out.append('};\n')
    return '\n'.join(out)


EK_SIZE = {'512': 800, '768': 1184, '1024': 1568}


def ek_of_dk(ps, dk):
    # FIPS 203: dk = dk_PKE || ek || H(ek) || z
    b = bytes.fromhex(dk)
    n = EK_SIZE[ps]
    return b[len(b) - n - 64:len(b) - 64].hex()


def mlkem(path, arrays):
    recs = list(records(path))
    keygen, decaps, check = [], [], []
    for ps in ('512', '768', '1024'):
        keygen.append(first(recs, lambda r: r['op'] == 'mlkem_keygen' and
                            r['ps'] == ps))
        decaps.append(first(recs, lambda r: r['op'] == 'mlkem_decaps' and
                            r['ps'] == ps and r['expect'] == 'ok'))
    for op in ('mlkem_check_ek', 'mlkem_check_dk'):
        check.append(first(recs, lambda r: r['op'] == op and
                           r['expect'] == 'reject'))

    out = ['static const struct xtest_mlkem_keygen_vector\n'
           'mlkem_keygen_vectors[] __unused_vector = {']
    for r in keygen:
        n = ident(r, 'mlkem')
        out.append('\t{ /* %s */ .ps = %s,' % (r['src'], r['ps']))
        out.append('\t  .seed = %s,' % ref(arrays, n + '_seed', r['seed']))
        out.append('\t  .ek_sha256 = %s,' %
                   ref(arrays, n + '_ek_sha256', sha256(r['ek'])))
        out.append('\t  .dk_sha256 = %s },' %
                   ref(arrays, n + '_dk_sha256', sha256(r['dk'])))
    out.append('};\n')

    out.append('static const struct xtest_mlkem_decaps_vector\n'
               'mlkem_decaps_vectors[] __unused_vector = {')
    for r in decaps:
        n = ident(r, 'mlkem')
        out.append('\t{ /* %s */ .ps = %s,' % (r['src'], r['ps']))
        out.append('\t  .dk = %s,' % ref(arrays, n + '_dk', r['dk']))
        out.append('\t  .ek = %s,' %
                   ref(arrays, n + '_ek', ek_of_dk(r['ps'], r['dk'])))
        out.append('\t  .ct = %s,' % ref(arrays, n + '_ct', r['ct']))
        out.append('\t  .ss = %s },' % ref(arrays, n + '_ss', r['ss']))
    out.append('};\n')

    out.append('static const struct xtest_mlkem_check_vector\n'
               'mlkem_check_vectors[] __unused_vector = {')
    for r in check:
        n = ident(r, 'mlkem')
        out.append('\t{ /* %s, invalid */ .ps = %s,' % (r['src'], r['ps']))
        if r['op'] == 'mlkem_check_dk':
            out.append('\t  .dk = %s,' % ref(arrays, n + '_dk', r['dk']))
            ek = ek_of_dk(r['ps'], r['dk'])
        else:
            ek = r['ek']
        out.append('\t  .ek = %s },' % ref(arrays, n + '_ek', ek))
    out.append('};\n')
    return '\n'.join(out)


SLHDSA_SETS = ['SLHDSA_%s_%d%s' % (h, b, v) for b in (128, 192, 256)
               for v in 'SF' for h in ('SHA2', 'SHAKE')]


def slhdsa_main(path, out_path):
    recs = list(records(path))
    arrays = []
    keygen, sig = [], []

    def sign_rec(ps, p):
        return first(recs, lambda r: r['op'] == 'slhdsa_sign' and
                     r['ps'] == ps and r['det'] == '1' and p(r))

    for ps in range(1, 13):
        ps = str(ps)
        keygen.append(first(recs, lambda r: r['op'] == 'slhdsa_keygen' and
                            r['ps'] == ps))
        # Pure SLH-DSA with a context string
        sig.append(sign_rec(ps, lambda r: r['ctx'] != '-' and
                            r['prehash'] == '0'))
    # HashSLH-DSA with a hash GP names, on the fast sets: SHA-2 on a SHA2
    # set and SHAKE on a SHAKE set, and the other way round
    sig.append(sign_rec('3', lambda r: r['prehash'] in ('2', '4')))
    sig.append(sign_rec('4', lambda r: r['prehash'] in ('11', '12')))
    sig.append(sign_rec('3', lambda r: r['prehash'] in ('8', '10', '12')))
    # A valid signature and invalid ones of the smallest set: one of the
    # right length, and the smallest
    def verify_rec(p):
        return first(recs, lambda r: r['op'] == 'slhdsa_verify' and
                     r['ps'] == '1' and r['prehash'] == '0' and p(r))
    sig.append(verify_rec(lambda r: r['expect'] == 'ok'))
    sig.append(verify_rec(lambda r: r['expect'] == 'reject' and
                          len(r['sig']) == 2 * 7856))
    sig.append(verify_rec(lambda r: r['expect'] == 'reject'))

    out = ['static const struct xtest_slhdsa_keygen_vector\n'
           'slhdsa_keygen_vectors[] __unused_vector = {']
    for r in keygen:
        n = ident(r, 'slhdsa').replace('slhdsa_slhdsa_', 'slhdsa_')
        out.append('\t{ /* %s */ .ps = %s,' %
                   (r['src'], SLHDSA_SETS[int(r['ps']) - 1]))
        out.append('\t  .sk = %s,' % ref(arrays, n + '_sk', r['sk']))
        out.append('\t  .pk = %s },' % ref(arrays, n + '_pk', r['pk']))
    out.append('};\n')

    out.append('static const struct xtest_slhdsa_sig_vector\n'
               'slhdsa_sig_vectors[] __unused_vector = {')
    for r in sig:
        n = ident(r, 'slhdsa').replace('slhdsa_slhdsa_', 'slhdsa_')
        sign = r['op'] == 'slhdsa_sign'
        out.append('\t{ /* %s */ .ps = %s, .sign = %s, .valid = %s,' %
                   (r['src'], SLHDSA_SETS[int(r['ps']) - 1],
                    'true' if sign else 'false',
                    'true' if r['expect'] == 'ok' else 'false'))
        out.append('\t  .prehash = %s,' % PREHASH_ALG[int(r['prehash'])])
        if sign:
            out.append('\t  .sk = %s,' % ref(arrays, n + '_sk', r['sk']))
        out.append('\t  .pk = %s,' % ref(arrays, n + '_pk', r['pk']))
        out.append('\t  .msg = %s,' % ref(arrays, n + '_msg', r['msg']))
        out.append('\t  .ctx = %s,' % ref(arrays, n + '_ctx', r['ctx']))
        if sign:
            out.append('\t  .sig_len = %d,' % (len(r['sig']) // 2))
            out.append('\t  .sig_sha256 = %s },' %
                       ref(arrays, n + '_sig_sha256', sha256(r['sig'])))
        else:
            out.append('\t  .sig = %s },' % ref(arrays, n + '_sig', r['sig']))
    out.append('};\n')

    with open(out_path, 'w') as f:
        f.write('/* SPDX-License-Identifier: BSD-2-Clause */\n')
        f.write('/*\n * Generated by tv2xtest.py --slhdsa, do not edit.\n *\n'
                ' * Subset of the NIST ACVP-Server SLH-DSA vectors\n'
                ' * (https://github.com/usnistgov/ACVP-Server, %s):\n'
                ' * a key pair and a deterministic signature with a context\n'
                ' * for each parameter set, the smallest of each kind, and\n'
                ' * HashSLH-DSA and verification vectors. Comments name the\n'
                ' * ACVP test case of each vector.\n */\n' % ACVP_COMMIT)
        f.write('#ifndef XTEST_REGRESSION_4000_SLHDSA_DATA_H\n'
                '#define XTEST_REGRESSION_4000_SLHDSA_DATA_H\n\n'
                '#include <stdbool.h>\n#include <stddef.h>\n'
                '#include <stdint.h>\n\n'
                '/* Each test uses only some of the vectors */\n'
                '#define __unused_vector __attribute__((unused))\n\n'
                '/* The parameter sets of FIPS 205 table 2 */\n')
        for i, name in enumerate(SLHDSA_SETS):
            f.write('#define %s\t%d\n' % (name, i + 1))
        f.write('\n/* sk is SK.seed || SK.prf || PK.seed || PK.root */\n'
                'struct xtest_slhdsa_keygen_vector {\n'
                '\tuint32_t ps;\n'
                '\tconst uint8_t *sk;\n\tsize_t sk_len;\n'
                '\tconst uint8_t *pk;\n\tsize_t pk_len;\n'
                '};\n\n'
                '/*\n'
                ' * sign: signing deterministically gives a signature of\n'
                ' * sig_len bytes with digest sig_sha256. Otherwise sig\n'
                ' * verifies if valid and fails to verify if not.\n'
                ' */\n'
                'struct xtest_slhdsa_sig_vector {\n'
                '\tuint32_t ps;\n\tbool sign;\n\tbool valid;\n'
                '\tuint32_t prehash;\t/* hash TEE_ALG_* or 0 */\n'
                '\tconst uint8_t *sk;\n\tsize_t sk_len;\n'
                '\tconst uint8_t *pk;\n\tsize_t pk_len;\n'
                '\tconst uint8_t *msg;\n\tsize_t msg_len;\n'
                '\tconst uint8_t *ctx;\n\tsize_t ctx_len;\n'
                '\tconst uint8_t *sig_sha256;\n\tsize_t sig_sha256_len;\n'
                '\tconst uint8_t *sig;\n\tsize_t sig_len;\n'
                '};\n\n')
        f.write('\n\n'.join(arrays) + '\n\n')
        f.write('\n'.join(out))
        f.write('#endif /* XTEST_REGRESSION_4000_SLHDSA_DATA_H */\n')


def main():
    if sys.argv[1] == '--slhdsa':
        slhdsa_main(sys.argv[2], sys.argv[3])
        return
    arrays = []
    tables = mldsa(sys.argv[1], arrays) + '\n' + mlkem(sys.argv[2], arrays)
    with open(sys.argv[3], 'w') as f:
        f.write('/* SPDX-License-Identifier: BSD-2-Clause */\n')
        f.write('/*\n * Generated by tv2xtest.py, do not edit.\n *\n'
                ' * Subset of the NIST ACVP-Server ML-DSA and ML-KEM vectors\n'
                ' * (https://github.com/usnistgov/ACVP-Server, %s),\n'
                ' * the smallest of each kind. Comments name\n'
                ' * the ACVP test case of each vector.\n */\n' % ACVP_COMMIT)
        f.write('#ifndef XTEST_REGRESSION_4000_PQC_DATA_H\n'
                '#define XTEST_REGRESSION_4000_PQC_DATA_H\n\n'
                '#include <stdbool.h>\n#include <stddef.h>\n'
                '#include <stdint.h>\n\n'
                '/* Each test uses only some of the vectors */\n'
                '#define __unused_vector __attribute__((unused))\n\n'
                'struct xtest_mldsa_keygen_vector {\n'
                '\tuint32_t ps;\n'
                '\tconst uint8_t *seed;\n\tsize_t seed_len;\n'
                '\tconst uint8_t *pk_sha256;\n\tsize_t pk_sha256_len;\n'
                '};\n\n'
                '/*\n'
                ' * valid: signing deterministically gives a signature with\n'
                ' * digest sig_sha256. Otherwise sig must fail to verify.\n'
                ' * external_mu: msg is the 64-byte mu of FIPS 204.\n'
                ' */\n'
                'struct xtest_mldsa_sig_vector {\n'
                '\tuint32_t ps;\n\tbool valid;\n'
                '\tbool external_mu;\n'
                '\tuint32_t prehash;\t/* hash TEE_ALG_* or 0 */\n'
                '\tconst uint8_t *sk;\n\tsize_t sk_len;\n'
                '\tconst uint8_t *pk;\n\tsize_t pk_len;\n'
                '\tconst uint8_t *msg;\n\tsize_t msg_len;\n'
                '\tconst uint8_t *ctx;\n\tsize_t ctx_len;\n'
                '\tconst uint8_t *sig_sha256;\n\tsize_t sig_sha256_len;\n'
                '\tconst uint8_t *sig;\n\tsize_t sig_len;\n'
                '};\n\n'
                'struct xtest_mlkem_keygen_vector {\n'
                '\tuint32_t ps;\n'
                '\tconst uint8_t *seed;\n\tsize_t seed_len;\n'
                '\tconst uint8_t *ek_sha256;\n\tsize_t ek_sha256_len;\n'
                '\tconst uint8_t *dk_sha256;\n\tsize_t dk_sha256_len;\n'
                '};\n\n'
                '/* Expanded key pair: decapsulating ct gives ss */\n'
                'struct xtest_mlkem_decaps_vector {\n'
                '\tuint32_t ps;\n'
                '\tconst uint8_t *dk;\n\tsize_t dk_len;\n'
                '\tconst uint8_t *ek;\n\tsize_t ek_len;\n'
                '\tconst uint8_t *ct;\n\tsize_t ct_len;\n'
                '\tconst uint8_t *ss;\n\tsize_t ss_len;\n'
                '};\n\n'
                '/*\n'
                ' * A key that must be refused on populate: a public key\n'
                ' * (dk == NULL) or a key pair, FIPS 203 sections 7.2, 7.3\n'
                ' */\n'
                'struct xtest_mlkem_check_vector {\n'
                '\tuint32_t ps;\n'
                '\tconst uint8_t *dk;\n\tsize_t dk_len;\n'
                '\tconst uint8_t *ek;\n\tsize_t ek_len;\n'
                '};\n\n')
        f.write('\n\n'.join(arrays) + '\n\n')
        f.write(tables)
        f.write('#endif /* XTEST_REGRESSION_4000_PQC_DATA_H */\n')


if __name__ == '__main__':
    main()
