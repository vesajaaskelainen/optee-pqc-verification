# SLH-DSA (FIPS 205) for OP-TEE: implementation survey

2026-12-05. SLH-DSA is the stateless hash-based signature of FIPS 205: its
security rests only on the hash function (SHA-2 or SHAKE), the most
conservative post-quantum signature, and is in GP TEE Internal Core API
v1.4 (`TEE_ALG_SLHDSA` 0x50000108, `TEE_TYPE_SLHDSA*`) and PKCS#11 v3.2
(`CKK_SLH_DSA`, `CKM_SLH_DSA_KEY_PAIR_GEN`, `CKM_SLH_DSA`,
`CKM_HASH_SLH_DSA*`, 13 mechanisms). Signatures are large (7856 bytes for
128s to 49856 for 256f) and signing is slow, verification fast: a fit for
code, firmware and long-lived document signatures.

## Candidates

| Implementation | FIPS 205 | Parameter sets | License | Fit for the OP-TEE core | Notes |
|---|---|---|---|---|---|
| **PQ Code Package `slhdsa-c`** (github.com/pq-code-package/slhdsa-c) | yes: pure, internal and HashSLH-DSA (prehash with SHA-2, SHA-3, SHAKE) | all 12, chosen at run time | Apache-2.0 OR ISC OR MIT | good: portable C90, self-contained (own SHA-2 / SHA-3), no dynamic allocation, a few KB of stack, RBG callback | **"work in progress … do not currently recommend relying on this library in a production environment"**; no release or tag yet; passes the 1248 NIST ACVP cases; constant-time tests in CI (valgrind, October 2026); CBMC proofs started (most open). Derived from SLotH (M.-J. Saarinen). liboqs vendors it for its SLH-DSA. Same project and process as the vendored mlkem-native / mldsa-native. |
| SLotH (github.com/slh-dsa/sloth) | yes | all | MIT | research driver code | the origin of slhdsa-c, donated and relicensed there; use slhdsa-c instead |
| liboqs `slh_dsa` | yes | all | MIT (its copy of slhdsa-c) | no: a copy of slhdsa-c inside a large library | confirms slhdsa-c as the ecosystem's C implementation |
| SPHINCS+ reference (github.com/sphincs/sphincsplus) | **no**: round-3 SPHINCS+, before FIPS 205 changed the message hashing and domain separation | — | CC0 / MIT | no | signatures are not FIPS 205 signatures |
| OpenSSL 3.5 | yes | all 12 | Apache-2.0 | no: not vendorable into the core | **use as the independent cross-check** of test vectors (local OpenSSL 3.5.5 lists the 12 SLH-DSA algorithms) |
| AWS-LC, BoringSSL | yes | SLH-DSA-SHA2-128s (and few others) | Apache-2.0 / ISC | no: part of a full TLS library, few parameter sets | — |
| LibTomCrypt, mbedTLS | no | — | — | — | neither has SLH-DSA (mbedTLS has LMS) |

## Recommendation

Use **slhdsa-c**, imported like mlkem-native and mldsa-native
(`scripts/import-pqcp.sh`: pinned upstream commit, vendored unmodified so
upstream's ACVP / constant-time / CBMC results apply, OP-TEE glue next to
it), behind `CFG_CRYPTO_SLHDSA ?= n`.

- Pin a commit now and move to the first release when it comes; the
  production warning means the PR should wait for, or at least name,
  that release.
- Randomness: the keygen RBG callback and the optional `addrnd` of hedged
  signing take `crypto_rng_read()`; deterministic signing (FIPS 205
  `addrnd` = PK.seed) is what PKCS#11 v3.2 and GP may ask for (to check).
- Speed: slhdsa-c hashes in portable C. Signing with the s parameter sets
  takes seconds on Cortex-A cores; the f sets sign faster with larger
  signatures. OP-TEE's Arm CE SHA-256 / SHA-3 could speed it up later,
  but only by modifying the vendored code, which the proof argument
  discourages; measure first under QEMU and on hardware.
- Memory: no allocation, small stack; signatures up to 49856 bytes go
  through TA memory and the PKCS#11 TA heap (128 kB in `pqc`).
- Later: SP 800-230 (additional SLH-DSA parameter sets for limited
  numbers of signatures, slhdsa-c issue #46) would suit firmware and TA
  signing, with much smaller signatures.

## Status (2026-12-05)

All four steps are done and merged into `pqc` on 2026-12-06 (the upstreaming plan
PR 9f), PKCS#11 included (pkcs11 test 1061; `CKM_SLH_DSA` single part,
pure SLH-DSA messages up to `CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE`). At the
GP stage:

- slhdsa-c imported at dbfe42e6b026, unmodified; it builds with OP-TEE's
  warnings and `-Werror` on arm64 and arm32.
- Host harness (`harness/`): all 912 ACVP vectors of the external
  interface pass through `core/crypto/slhdsa.c` (keygen 120, sigGen 416:
  pure and HashSLH-DSA with all 12 pre-hashes, deterministic and hedged,
  sigVer 504), also under ASan/UBSan; the 336 internal-interface vectors
  are skipped as GP and PKCS#11 do not expose it. OpenSSL 3.5
  differential: identical keys and deterministic and hedged signatures
  for all 12 sets, cross verification, corruption rejected. Robustness:
  misuse, RNG and allocation failure; no heap use, stack at most 3.6 KiB
  (x86-64), within the 6 KiB budget for the core.
- xtest 4033 (GP API): ACVP key pairs and deterministic signatures of all
  12 sets inside the TEE, HashSLH-DSA, generated keys, public key copy,
  protection, persistence, refused parameters. About 1 minute under QEMU
  v8.

## Order of work

1. Import slhdsa-c (pinned) and a core API (`crypto_acipher_slhdsa_*`)
   following ML-DSA's; keygen, sign (pure, with context, and HashSLH-DSA),
   verify, for all 12 parameter sets.
2. GP API: `TEE_TYPE_SLHDSA_KEYPAIR` / `_PUBLIC_KEY`, `TEE_ALG_SLHDSA`,
   attributes and parameters of v1.4, with the defects below resolved
   the way ML-DSA's were.
3. PKCS#11: `CKK_SLH_DSA` with `CKA_PARAMETER_SET` (`CKP_SLH_DSA_*`),
   the 13 mechanisms, sharing the ML-DSA code for context and prehash
   parameters.
4. Tests: NIST ACVP vectors (a subset), cross-checked with OpenSSL 3.5,
   in xtest regression and pkcs11.

## GP v1.4 defects found (gp-1.4-delta.md section 2, items 27-31)

- The object type table gives `TEE_TYPE_SLHDSA` key sizes 128, 192 or
  256, but key generation says "keySize SHALL be 0".
- `TEE_ATTR_SLHDSA_FAST` is said to use the F sets "optimized for key
  size" and `TEE_ATTR_SLHDSA_SMALL` the S sets "optimized for speed": the
  other way round (FIPS 205: f is fast signing, s small signatures; key
  sizes are the same).
- `TEE_TYPE_SLHDSA_KEYPAIR` (0xA1000052) has no attribute list, and no
  attributes exist for the private key (FIPS 205 SK.seed, SK.prf): a
  key pair cannot be populated, stored or exported as specified.
- `TEE_ATTR_SLHDSA_ROOT` (0xC0000B01) is marked Protected, but PK.root
  is half of the public key; it and `TEE_ATTR_SLHDSA_PUBLIC_SEED`
  (0xF0000D03) are listed as Value attributes of binary data (the value
  bit is set in 0xF0000D03, not in 0xC0000B01).
- Key generation names the root `TEE_SLHDSA_HBS_ROOT`, not
  `TEE_ATTR_SLHDSA_ROOT`.

Resolve as for ML-DSA: OP-TEE reference attributes for the private seed
and PRF key and a public root, keyed on the parameter set, recorded as
an OP-TEE interpretation until GP answers.
