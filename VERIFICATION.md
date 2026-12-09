# Verification of PQC support in OP-TEE

Goal: every piece proposed upstream comes with evidence that it is correct,
interoperable and robust. The evidence must also be reproducible by
reviewers. The verification is layered: each layer catches a different
class of defect, and the layers run on different targets.

| Layer | What it shows | Where | Status |
|---|---|---|---|
| 0. Supply chain | The vendored libraries are byte-identical to pinned upstream releases, so upstream's CBMC / HOL-Light proofs apply | `scripts/import-pqcp.sh verify` | done |
| 0b. Build matrix | Every commit of the series builds on its own with `CFG_WERROR=y` for arm64, arm32 and RV64 (portable C on all; no native backends enabled) | `scripts/build-matrix.sh` | done |
| 1. Known answers | Matches NIST ACVP, C2SP Wycheproof and CCTV vectors through the *OP-TEE code* (config + glue) | host harness | done (SLH-DSA: ACVP, 2026-12-06) |
| 2. Accumulated | Matches 10k–1M-iteration accumulated hashes (CCTV ML-DSA, Go crypto/mlkem ML-KEM) | host harness | done |
| 3. Differential | Byte-exact agreement with OpenSSL 3.5 on random inputs | host harness | done (SLH-DSA included) |
| 4. Robustness | Misuse, RNG / allocation failure injection, leaks, heap / stack budgets | host harness | done |
| 5. Sanitizers | No memory errors / UB (ASan + UBSan, valgrind) | host harness | done |
| 6. Mutation | The layers above catch planted defects (27/27 killed) | host harness | done (SLH-DSA: 11/11, 2026-12-06) |
| 7. In-TEE functional | GP API objects / operations, syscall ABI, negative cases, attribute protection | xtest 4022 (ML-DSA), 4023 (ML-KEM), 4025 (persistent keys), 4033 (SLH-DSA) in QEMU | arm64 + armv7 done |
| 8. In-TEE cross-library | TEE results checked against OpenSSL 3.6.2 on the normal-world side: same keys from the same seeds, byte-identical deterministic signatures, signatures and shared secrets accepted both ways | xtest 4024 in QEMU | arm64 + armv7 done |
| 9. PKCS#11 interop | OpenSSL + pkcs11-provider, pkcs11-tool (and kryoptic as a reference token) ↔ libckteec ↔ PKCS#11 TA | QEMU, `scripts/qemu-run.sh` + `scripts/guest/*.sh`; pkcs11 1035 / 1036 (ML-DSA / ML-KEM), 1061 (SLH-DSA) | done for ML-KEM / ML-DSA; SLH-DSA through xtest only (no client tool has SLH-DSA mechanisms yet) |

## Host harness (`harness/`)

The harness compiles the code under test **from the optee_os tree, unmodified**:

- `core/lib/ml{kem,dsa}-native` with OP-TEE's configuration headers
- `core/crypto/ml{kem,dsa}.c`, the glue that backs the GP layer

Only the OP-TEE services this code calls are replaced by shims (`harness/shim`):

| Service | Shim behaviour |
|---|---|
| `crypto_rng_read()` | Each test queues the exact bytes the code must draw: seed, m, rnd, and the PCT's 32 bytes when configured. Strict mode fails the test on any extra RNG use. |
| `memalign` / `malloc` / `free` | Accounting, poisoning and per-allocation failure injection |
| `memzero_explicit()` | Plain host implementation |

It builds OP-TEE's default configuration (REDUCE_RAM, keygen PCTs on). `CONFIG=` selects the alternative.

```sh
cd harness
make check             # vectors, accumulated, OpenSSL differential, robustness
make check CONFIG=     # same without REDUCE_RAM / PCTs
make check-asan        # under ASan + UBSan
make check-valgrind    # vectors under valgrind memcheck
make check-full        # + ML-DSA 10k and ML-KEM 1M accumulated runs
make mutation          # mutation testing of the harness itself
make verify-import     # vendored libraries == pinned upstream
```

The test vectors are fetched by `fetch-vectors.sh` from pinned commits and checked against `vectors/SHA256SUMS`.

### Results (2026-11-27, optee_os `pqc` branch)

| Suite | Result |
|---|---|
| Vectors | ML-KEM 7164/7164; ML-DSA 1618/1618, 135 skipped (raw M′ interface that GP and PKCS#11 do not expose) |
| Accumulated | ML-DSA-44/65/87 ×100 (CCTV); ML-KEM-768 ×100 and ×10 000 (Go) |
| OpenSSL 3.5.5 | 600 + 600 randomized iterations, all byte-identical |
| Robustness | 37 misuse, 9 RNG failure, 641 allocation-failure, 72 resource checks |
| ASan / UBSan | clean |
| Mutation | 16/16 planted defects detected |

SLH-DSA (2026-12-06, optee_os `slhdsa`, merged into `pqc`): ACVP 912/912,
336 skipped (internal interface); OpenSSL 3.5.5 48 iterations (12 sets),
byte-identical keys and deterministic and hedged signatures; robustness
59 misuse, 12 RNG failure, 677 allocation-failure, 216 resource checks
(no heap, stack at most 3.6 KiB); ASan / UBSan clean; mutation 11/11
planted defects detected (8 in the OP-TEE glue: context, deterministic
and hedged randomness, HashSLH-DSA domain, OID and digest length, root
check on import, parameter-set mapping; 3 in slhdsa-c: WOTS+ chain,
verification result, hypertree leaf index). The robustness suite alone
catches the unchecked digest length and the missing root check. See
docs/slh-dsa-survey.md.

Measured resources (host, default configuration):

| Operation | Peak heap | Stack |
|---|---|---|
| ML-KEM-1024 keygen | 22.3 KiB | 2.4 KiB |
| ML-KEM-768 keygen | 15.5 KiB | 3.1 KiB |
| ML-DSA-87 keygen | 21.4 KiB | 0.8 KiB |
| ML-DSA-87 sign | 13.8 KiB | 0.4 KiB |
| ML-DSA-87 sign without REDUCE_RAM | 104 KiB | 3.9 KiB |

### Findings so far

1. **CCTV ML-KEM "unlucky" and accumulated vectors target FIPS 203 ipd** (the draft).
   - Their key-generation results do not apply to final FIPS 203.
   - Confirmed by OpenSSL 3.5 and mlkem-native agreeing with each other against the file.
   - Go's final-FIPS-203 accumulated hashes are used instead. This is worth reporting upstream to C2SP/CCTV.
2. **A glue bug was found and fixed before committing.** The ML-KEM key checks reported out-of-memory as "invalid key".
3. **Two flaws in the harness itself were found and fixed:**
   - Non-deterministic fault injection: the rejection-sampling iteration count varied between runs.
   - Stack probe overhead was included in the measured figures.
   - Both are recorded in the git history.

## In-TEE layers (plan of 2026-11-27)

Status 2026-12-06: done as planned (xtest 4022-4025, 4033, pkcs11
1035 / 1036 / 1061, OpenSSL cross-checks, interop scripts), except the
performance figures, which exist only as test timings.

- **xtest regression cases (GP API):**
  - Data-driven subsets of the ACVP and Wycheproof vectors
  - CCTV/Go accumulated runs: 100 iterations by default, 10k as an extended run
  - Persistent-object round trips
  - Negative cases at the syscall boundary
  - Primary platforms: arm64 (qemu_v8) and armv7 (qemu); these gate the series
  - Secondary: RV64 (qemu_riscv64). Upstream RISC-V QEMU does not boot yet, because OP-TEE master lacks the RPMI request-forward support that the pinned OpenSBI fork requires. It runs on the test-only branch `pqc-riscv-rpmi` (pqc plus 13 RISE fork commits) as extra coverage, and its failures are triaged rather than blocking
- **OpenSSL cross-checks in xtest** (`OPENSSL_FOUND`, Buildroot ships OpenSSL ≥ 3.5):
  - The TEE signs and OpenSSL verifies, and vice versa.
  - OpenSSL encapsulates to a TEE key and the TEE decapsulates, and vice versa.
- **Performance figures per operation** on QEMU, and on real hardware where available.
- **PKCS#11:** pkcs11_1000 cases, plus an interop script using OpenSSL + pkcs11-provider (≥ 1.2, which supports ML-KEM / ML-DSA) against libckteec.

## In-TEE baselines (before any GP-level PQC code)

The full xtest suite (`make check`) was run on optee_os `pqc` at be965c79c. The core primitives are present, but nothing calls them yet.

| Platform | Test cases | Subtests | Failed |
|---|---|---|---|
| arm64 (qemu_v8) | 154 | 43 626 | 0 |
| armv7 (qemu_v7) | 154 | 43 454 | 0 |
| RV64 (qemu_riscv64, test branch) | passes up to `regression_4006_ecdsa`, then hits the RSA stall below | | |

The pkcs11 / keyctl part on arm64 reports `Status: PASS (1549 test cases)`.

## In-TEE results

| Run | Result |
|---|---|
| arm64, full xtest, ML-DSA GP layer | `Status: PASS (1561 test cases)` (baseline 1549 + 12 of 4022) |
| arm64, 4022 + 4023 | `Status: PASS (24 test cases)` |
| armv7, 4022 + 4023 | `Status: PASS (24 test cases)` |
| arm64 and armv7, 4024 (OpenSSL 3.6.2) | `Status: PASS (18 test cases)` each |
| arm64 and armv7, 4025 (persistent keys) | `Status: PASS (4 test cases)` each |
| Build matrix, 15 optee_os commits (through `ta: pkcs11: add ML-KEM and key encapsulation`, with the heap commit) × arm64 / arm32 / RV64, `-Werror` | 45 / 45 |

What 4022 / 4023 caught while they were written, all fixed before the commits:

- ML-DSA keypair import failed: `TEE_TYPE_ATTR_OPTIONAL` was not accepted on populate (now a separate core commit).
- ML-DSA-87 signing ran out of memory: its 4627-byte signature does not fit the 4 KiB per-TA bounce buffer region, so the core heap is used instead.
- xtest's attribute packing (host and crypt TA) also trusted the GP v1.4 value bit.
- xtest's asymmetric helper dropped the needed size on `TEEC_ERROR_SHORT_BUFFER`.
- The new crypt TA storage commands passed the object ID in shared memory, which the storage API refuses (`TEE_ERROR_ACCESS_DENIED`).

## PKCS#11 status

- libckteec offers "PKCS 11" interfaces v3.2 (the default), v3.0 and v2.40. The function list layouts are checked against the OASIS v3.2 header: 552 / 744 / 840 bytes on LP64.
- In QEMU (arm64), pkcs11-provider 1.3.0 logs `Populating Interfaces with 'PKCS 11', version 3.2`, and pkcs11-tool (OpenSC 0.27.1) loads libckteec through C_GetInterface().
- **ML-DSA in the PKCS#11 TA** (optee_os `ta: pkcs11: add ML-DSA support`): CKK_ML_DSA keys, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKM_HASH_ML_DSA (SHA-2 hashes) and the ten CKM_HASH_ML_DSA_<hash> mechanisms.

  | Run | Result |
  |---|---|
  | arm64, `scripts/guest/pkcs11-mldsa.sh` (pkcs11-tool keygen / sign / verify, ML-DSA-44/65/87) | pass |
  | arm64, pkcs11_1031 + 4022 + 4023 + 4025 | 853 subtests, 0 failed |
  | armv7, pkcs11_1031 | 387 subtests, 0 failed |
  | arm64 and armv7, strict keygen templates + OpenSC patch: pkcs11-mldsa.sh, pkcs11_1031 | pass, 387 subtests 0 failed each |
  | armv7, 4022 + 4023 + 4024 + 4025 | pass |

  What pkcs11-tool and pkcs11_1031 caught, all fixed: CKA_PARAMETER_SET not known as CK_ULONG in libckteec; the private key template's CKA_PARAMETER_SET handling (first refused by accident, then accepted when matching, finally refused on purpose per the specification); no ML-DSA case in the TA's TEE key reuse; HashML-DSA without a digest reset after the size query; the 32 kB TA heap too small (64 kB with ML-DSA); empty placeholders of imported keys passed to the TEE; TEE core heap exhaustion on 32-bit from cached ML-DSA keys (now not cached).

  Deviations and limits:
  - CKA_PARAMETER_SET in the private key template of C_GenerateKeyPair is refused (CKR_TEMPLATE_INCONSISTENT), as PKCS#11 3.2 table 13 footnote 4 requires and the 3.3 draft keeps. OpenSC 0.27.1 pkcs11-tool sets it there; OpenSC master fixed that in b02b63ae0 (after 0.27.1), which the Buildroot `pqc` branch backports as a package patch.
  - CKM_ML_DSA is single-part. PKCS#11 3.2 allows multi-part signing (only multi-part verification is limited, to C_VerifySignatureInit), and the 3.3 draft drops the limit (489d70c). Multi-part would need the TA to buffer the message or compute μ itself (the core has an external-μ path, and 3.3 adds CKM_ML_DSA_EXTERNAL_MU[_GEN]). Kept single-part for now (decided 2026-11-29).
  - CKM_HASH_ML_DSA takes SHA-2 hashes only: the headers have no SHA-3 digest mechanisms yet.
  - CKM_HASH_ML_DSA_<hash> (the token hashes) has no KAT: the vectors carry hashes, not messages. It is checked against CKM_HASH_ML_DSA for SHA-256.
- **ML-KEM in the PKCS#11 TA** (optee_os `ta: pkcs11: add ML-KEM and key encapsulation`, libckteec `C_EncapsulateKey()` / `C_DecapsulateKey()`): CKK_ML_KEM keys, CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKA_ENCAPSULATE / CKA_DECAPSULATE.

  | Run | Result |
  |---|---|
  | arm64 and armv7, `scripts/guest/pkcs11-mlkem.sh` (pkcs11-tool from OpenSC master: keygen, --encapsulate, --decapsulate, implicit rejection, ML-KEM-512/768/1024) | pass |
  | arm64 and armv7, `scripts/guest/pkcs11-mldsa.sh` on OpenSC master (no patch) | pass |
  | arm64 and armv7, pkcs11_1031 + pkcs11_1032 | 790 subtests, 0 failed each |

  Behaviour matched to kryoptic 1.5.5: a CKA_VALUE_LEN other than 32 is CKR_TEMPLATE_INCONSISTENT, CKM_ML_KEM with parameters is CKR_MECHANISM_PARAM_INVALID, a ciphertext of the wrong size is CKR_WRAPPED_KEY_LEN_RANGE, and a size query creates no key. Imported keys (public and private) are validated at C_CreateObject() through a transient TEE key. CKA_ENCAPSULATE_TEMPLATE / CKA_DECAPSULATE_TEMPLATE are not supported (the 3.2 header gives them without CKF_ARRAY_ATTRIBUTE; the 3.3 draft fixes that).

  What the runs caught: the TA's ALLOWED_PKCS11_CKFM lacked the encapsulate / decapsulate flags, so `pkcs11-tool -M` tripped an assertion and panicked the TA.
- **OpenSSL interop through pkcs11-provider 1.3.0** (`scripts/guest/pkcs11-provider.sh`, OpenSSL 3.6.2): pass on arm64 and armv7, 22 / 22 steps each. ML-DSA-65: the token signs, OpenSSL's default provider verifies against the exported public key (and so does the token); deterministic signatures are equal; a changed message is refused; a self-signed certificate verifies; `openssl genpkey` generates an ML-DSA-87 key in the token, which signs. ML-KEM-768: OpenSSL encapsulates in software to the exported public key and the token decapsulates to the same secret; encapsulation and decapsulation through the token's key URIs agree too. Checked in the provider log: by default OpenSSL encapsulates to a token public key in its default (software) provider and pkcs11-provider makes no C_EncapsulateKey call; with `-propquery provider=pkcs11` the token encapsulates (C_EncapsulateKey) and decapsulates to the same secret. Now 27 / 27 steps on arm64, and the same on kryoptic.
- **IDevID provisioning with ML-DSA** (`scripts/guest/pkcs11-idevid.sh`): the device key (ML-DSA-65) is generated in the token, a CSR is signed with it through pkcs11-provider, a software manufacturing CA (ML-DSA-87) issues the certificate, which is stored in the token next to the key; read back byte-identical, it verifies against the CA, holds the token's public key, is found by `pkcs11:` URI, and a challenge signed by the token verifies with it. 19 / 19 on arm64; passes on kryoptic too. The TA needs no X.509 support for this: it stores certificates opaquely, and pkcs11-tool decodes the DER on the Linux side to give CKA_SUBJECT / CKA_SERIAL_NUMBER. X.509 inside the TEE would only matter for a TA that verifies chains or issues certificates itself (attestation, DICE-style identities); the TA's mbedTLS 3.6.6 is only used for RSA/EC key encoding and AES key wrap.
- **Reference token: kryoptic 1.5.5** (`scripts/guest/kryoptic-compare.sh`, image built with `KRYOPTIC=y`): the same three scripts (pkcs11-tool ML-DSA, pkcs11-tool ML-KEM, pkcs11-provider) pass against kryoptic on arm64, so the TA and kryoptic agree on these steps. Building it needed a clean host Rust: the output tree still had host-rust-bin 1.88 from before the 1.99.1 bump, and kryoptic's dependencies need 1.89.
- libckteec reports cryptokiVersion 3.2 in `C_GetInfo()` (decided 2026-11-29); the v2.40 function list keeps 2.40. OpenSC master pkcs11-tool needs 3.2 to encapsulate.
- OpenSC: Buildroot `pqc` builds master 0a061846d (pkcs11-tool --encapsulate / --decapsulate are not in a release). Master's configure no longer finds PC/SC-Lite through pkg-config (7de20377e) and falls back to `-I/usr/include/PCSC`, which breaks cross builds; the package passes PCSC_CFLAGS. Worth reporting to OpenSC.
- **PKCS#11 v3.2 profiles** (optee_os `ta: pkcs11: add CKA_UNIQUE_ID`, `ta: pkcs11: present PKCS#11 v3.2 profile objects`; libckteec CKA_UNIQUE_ID / profile identifiers and C_LoginUser; optee_test pkcs11_1100-1102):

  | Run | Result |
  |---|---|
  | arm64, `xtest -t pkcs11` | 7118 subtests, 0 failed |
  | armv7, `xtest -t pkcs11` | 6832 subtests, 0 failed |
  | build matrix, both commits on arm64 / arm32 / rv64 | 6 / 6 |

  - CKA_UNIQUE_ID: a random UUIDv4 (RFC 9562 text form) on every new object and copy. Deliberately not the object's storage UUID: the attribute is public and should say nothing of the storage, nor change with it. Token objects stored before get one when first loaded (not yet tested: needs a token from an older image).
  - CKO_PROFILE objects: Baseline Provider and Public Certificates Token. Not stored, recreated at start, survive C_InitToken, CKR_ACTION_PROHIBITED for set / copy / destroy. Their CKA_UNIQUE_ID is a UUIDv5 of (token index, class, profile id) in the namespace 46820f58-01f8-446b-99f1-e5b763021251 (decided 2026-11-29, like the TEE identities' UUIDv5); the values logged on arm64 and armv7 match Python's uuid5. Mechanism or validation objects would use the same scheme.
  - Extended Provider and Authentication Token are not claimed: C_LoginUser answers CKR_PIN_INCORRECT. Their test cases EXT-M-1-32 and AUTH-M-1-32 still pass (AUTH with a generated key: the trace's private key is not published).
  - What the runs caught: the TA's access check rejected the CKO_PROFILE class (CKR_OBJECT_HANDLE_INVALID on every attribute read); xtest's "destroy all token objects" cleanup and pkcs11_1011's "find everything" count assumed only the test's objects exist (broke pkcs11_1011, 1013, 1015). Applications doing the same need to skip non-destroyable objects.
- **CKA_ALWAYS_AUTHENTICATE with OP-TEE/optee_os#8172** (context-specific login, tests OP-TEE/optee_test#853; local branches `pqc-pr8172` / `pqc-pr853`, the PR's cases renumbered 1041-1044): `xtest -t pkcs11` arm64 40 cases / 7377 subtests and armv7 40 / 7090, 0 failed. `scripts/guest/always-auth-compare.sh` (pkcs11-tool and pkcs11-provider on a PIN token, then the same on kryoptic 1.5.5):

  | Step | TA (+ #8172) | kryoptic |
  |---|---|---|
  | RSA / ECDSA / ML-DSA sign, context login after C_SignInit | ok | ok |
  | ECDH derive via pkcs11-provider, no context login | ok, secret = software ECDH | ok |
  | ECDH derive via pkcs11-tool | TEMPLATE_INCONSISTENT (TA key separation policy, any key: conformance F12) | ok |
  | ML-KEM decapsulate, pkcs11-tool logs in before the call | C_Login: OPERATION_NOT_INITIALIZED | the same |

  So single-call functions use such a key without re-authentication on both tokens (TC question 10), and pkcs11-tool's login order makes decapsulation with such a key impossible on both. In TEE identity mode the context login cannot fail within a session (it re-checks the session's own client identity), so the attribute protects only PIN-mode tokens.

## Later PKCS#11 features (not needed for ML-KEM / ML-DSA)

Status 2026-12-06: items 1 and 2 of multi-part ML-DSA and C_LoginUser()
are done (PR 7k of the upstreaming plan, the ML-DSA series, and the libckteec
commit); item 3 waits for PKCS#11 3.3. The LRU attribute cache below is
still planned.

- **Multi-part ML-DSA per PKCS#11 3.2** (planned after ML-KEM, decided 2026-11-29). PKCS#11 3.2 already defines everything needed; the 3.3 draft only drops a table footnote (489d70c) and adds no identifiers for it, so nothing is modelled on the unreleased 3.3. Each part goes into its own commits, so that the reason for each extension can be pointed at:
  1. `C_VerifySignatureInit` / `C_VerifySignature` / `C_VerifySignatureUpdate` / `C_VerifySignatureFinal` (3.2 §5.15.7-5.15.10) in libckteec and the TA, for all verification mechanisms ("Any mechanism that supports C_VerifyInit must also support C_VerifySignatureInit"). Multi-part CKM_ML_DSA verification goes through these.
  2. Multi-part CKM_ML_DSA signing (`C_SignUpdate` / `C_SignFinal`). The TA computes μ = SHAKE256(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M) as the data comes in, with tr = SHAKE256(pk, 64), and the core signs the given μ. The core already has an external-μ path (`mldsa_sign_params.external_mu`); exposing it to TAs needs a GP extension attribute, added and justified in its own commit.
  3. Multi-part `C_VerifyUpdate` / `C_VerifyFinal` for CKM_ML_DSA: only once PKCS#11 3.3 is released.

- **C_LoginUser()**: to return CKR_PIN_INCORRECT for any user name until named users exist (decided 2026-11-29); the v3.2 Extended Provider and Authentication Token profiles require the function. Direction for real support: kernel-enforced TEE identities rather than PINs (PINs on embedded systems are effectively shared). The TA's CFG_PKCS11_TA_AUTH_TEE_IDENTITY already binds the SO to the client that ran C_InitToken and the user / SO to one "public" / "user:<uuid>" / "group:<uuid>" identity set by C_InitPIN / C_SetPIN; next steps could be a list of allowed identities for the user role (group ACLs X, Y, Z, managed by the SO), CKU_CONTEXT_SPECIFIC as a re-check of the caller's identity, and a "secondary authentication" on an open session (kernel <-> TA interface). The SO role stays: C_InitToken / C_InitPIN and CKA_TRUSTED need it. Later item (2026-12-07): per-object access for named users. PKCS#11 3.2 adds a user name to the login (C_LoginUser) but no per-object ACL: no attribute ties an object to a user or group (CKA_OWNER is the holder of an attribute certificate, CKA_APPLICATION an unenforced label), and the access attributes are the same as before (CKA_PRIVATE, CKA_MODIFIABLE / COPYABLE / DESTROYABLE, CKA_SENSITIVE / EXTRACTABLE, CKA_WRAP_WITH_TRUSTED, CKA_ALWAYS_AUTHENTICATE, CKA_ALLOWED_MECHANISMS). An owner identity and allowed groups would be OP-TEE vendor-defined attributes, checked against the logged-in identity where CKA_PRIVATE is checked today; the search index of the object cache would hold them too, and they would need the same rollback protection as the other security-relevant attributes.
- The message-based v3.0 functions, C_SessionCancel(), and the v3.2 async, signature-first verification and authenticated wrapping functions: implement where the TA can back them.

## PKCS#11 TA memory: heap and stack (measured 2026-11-29)

`harness/patches/pkcs11-ta-memprobe.patch` (temporary probe, not for upstream) prints the TA allocator's peak (CFG_WITH_STATS) and a stack high-water mark after each command, restarting at each C_InitToken; `scripts/guest/pkcs11-memprobe.sh` runs the workloads (`pkcs11-algmem.sh` per key type: key pair in the token, sign / verify, CSR, same-family three-certificate chain stored in the token, mTLS with the token key; ML-KEM: key pair, encapsulation, decapsulation), the IDevID and pkcs11-provider scripts and each xtest pkcs11 case after a marker token init; `scripts/memprobe-report.py` makes the table. Arm64, 256 kB heap during measurement:

| Workload | rc | Peak heap (bytes) | Peak heap (KiB) | Stack below entry (bytes) | Commands |
|---|---|---|---|---|---|
| rsa2048 | 0 | 8736 | 8.5 | 1567 | 394 |
| rsa3072 | 0 | 10720 | 10.5 | 1567 | 394 |
| rsa4096 | 0 | 12704 | 12.4 | 1567 | 394 |
| p256 | 0 | 5408 | 5.3 | 1567 | 401 |
| p384 | 0 | 5792 | 5.7 | 1567 | 401 |
| p521 | 0 | 6272 | 6.1 | 1567 | 401 |
| ed25519 | 0 | 5072 | 5.0 | 1567 | 382 |
| mldsa44 | 0 | 27200 | 26.6 | 1567 | 398 |
| mldsa65 | 0 | 36944 | 36.1 | 1567 | 398 |
| mldsa87 | 0 | 48224 | 47.1 | 1567 | 398 |
| mlkem512 | 0 | 5376 | 5.2 | 1567 | 229 |
| mlkem768 | 0 | 6896 | 6.7 | 1567 | 229 |
| mlkem1024 | 0 | 8432 | 8.2 | 1567 | 229 |
| pkcs11-idevid | 0 | 45056 | 44.0 | 1567 | 558 |
| pkcs11-provider | 0 | 23712 | 23.2 | 1567 | 4372 |
| xtest pkcs11_1000 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1001 | | 21040 | 20.5 | 1567 | 251 |
| xtest pkcs11_1002 | | 21072 | 20.6 | 1239 | 23 |
| xtest pkcs11_1003 | | 21040 | 20.5 | 1239 | 59 |
| xtest pkcs11_1004 | | 238128 | 232.5 | 1239 | 550 |
| xtest pkcs11_1005 | | 21840 | 21.3 | 1239 | 43 |
| xtest pkcs11_1006 | | 21840 | 21.3 | 1239 | 28 |
| xtest pkcs11_1007 | | 75264 | 73.5 | 1239 | 256 |
| xtest pkcs11_1008 | | 21712 | 21.2 | 1239 | 284 |
| xtest pkcs11_1009 | | 21712 | 21.2 | 1591 | 374 |
| xtest pkcs11_1010 | | 21744 | 21.2 | 1239 | 23 |
| xtest pkcs11_1011 | | 22096 | 21.6 | 1367 | 88 |
| xtest pkcs11_1012 | | 21840 | 21.3 | 1239 | 26 |
| xtest pkcs11_1013 | | 23312 | 22.8 | 1239 | 60 |
| xtest pkcs11_1014 | | 23120 | 22.6 | 1239 | 36 |
| xtest pkcs11_1015 | | 22480 | 22.0 | 1239 | 51 |
| xtest pkcs11_1016 | | 21040 | 20.5 | 1239 | 19 |
| xtest pkcs11_1017 | | 24288 | 23.7 | 1495 | 41 |
| xtest pkcs11_1018 | | 21616 | 21.1 | 1239 | 75 |
| xtest pkcs11_1019 | | 23312 | 22.8 | 1239 | 74 |
| xtest pkcs11_1020 | | 23984 | 23.4 | 1623 | 74 |
| xtest pkcs11_1021 | | 24512 | 23.9 | 1239 | 110 |
| xtest pkcs11_1022 | | 24512 | 23.9 | 1239 | 100 |
| xtest pkcs11_1023 | | 24512 | 23.9 | 1239 | 140 |
| xtest pkcs11_1024 | | 23376 | 22.8 | 1543 | 21 |
| xtest pkcs11_1025 | | 22176 | 21.7 | 1239 | 65 |
| xtest pkcs11_1026 | | 34912 | 34.1 | 1239 | 149 |
| xtest pkcs11_1027 | | 20944 | 20.5 | 1239 | 24 |
| xtest pkcs11_1028 | | 21872 | 21.4 | 1239 | 20 |
| xtest pkcs11_1029 | | 22896 | 22.4 | 1239 | 44 |
| xtest pkcs11_1030 | | 22240 | 21.7 | 1239 | 866 |
| xtest pkcs11_1031 | | 58480 | 57.1 | 1479 | 345 |
| xtest pkcs11_1032 | | 44336 | 43.3 | 1479 | 246 |
| xtest pkcs11_1033 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1034 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1035 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1036 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1037 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1038 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1039 | | 20736 | 20.2 | 1239 | 4 |
| xtest pkcs11_1040 | | 0 | 0.0 | 1239 | 1 |

pkcs11_1004 and pkcs11_1007 create objects / sessions until allocation fails, so they fill any heap. The stack peaks at about 1.6 kB below the entry frame everywhere (TA_STACK_SIZE 4 kB: no change).

With the heap set to 128 kB and to 96 kB, every workload and every xtest pkcs11 case passes; with 64 kB the IDevID chain failed (CKR_DEVICE_MEMORY storing the root certificate, peak 44 kB: fragmentation with multi-kB blocks). Result: optee_os `ta: pkcs11: raise the default heap size to 128kB`, one unconditional default (user preference: no per-feature conditions), placed before the ML-DSA TA commit, which no longer changes the heap.

Planned next to it (decided): an LRU cache of token-object attributes (a recency counter, a byte budget, eviction of the least recently used objects that no operation uses; handles stay valid, attributes reload from secure storage), so that the number of keys and certificates is not bounded by the heap. Measured first (below); design in docs/pkcs11-object-cache.md.

## PKCS#11 TA memory per token object, and capacity (measured 2026-12-07)

The probe (`harness/patches/pkcs11-ta-memprobe-rc.patch`, now also printing each command's return code) on `pqc`, QEMU v8, CFG_WITH_STATS. `scripts/guest/pkcs11-objcost.sh` creates six objects of each kind in a fresh token, one pkcs11-tool run each, and fills a token until creation fails; `scripts/objcost-report.py` reads the heap in use at the session close of each run. `scripts/guest/pkcs11-objpersist.sh` measures across a QEMU restart: it fills a token, copies `/var/lib/tee` to the 9p share, and after the restart copies it back before using the PKCS#11 TA (the image built with `MEASURED_BOOT_FTPM=n`: the fTPM probes once tee-supplicant runs and raced the copy).

Heap the token keeps per object while its attributes are loaded (identical at 128 kB and 256 kB heap; a key pair is two objects):

| Object | Heap per object or pair (bytes) |
|---|---|
| AES-256 secret key | 528 |
| Ed25519 key pair | 1056 |
| P-256 key pair | 1120 |
| RSA-2048 certificate (793 B DER) | 1248 |
| RSA-2048 key pair | 2400 |
| RSA-4096 key pair | 3808 |
| ML-KEM-768 key pair | 4592 |
| ML-DSA-44 key pair | 4848 |
| ML-DSA-65 certificate (5526 B DER) | 5984 |
| ML-DSA-65 key pair | 6960 |
| ML-DSA-87 certificate (7484 B DER) | 7936 |
| ML-DSA-87 key pair | 8464 |

- An empty token: 2464 B after C_InitPIN. Heap in use = 2464 + Σ per-object cost: 82 P-256 key pairs predicted 94,304 B, measured 94,384 B.
- A stored object whose attributes are not loaded (after a restart): 128 B (a 64-byte `struct pkcs11_object`, its UUID copy, its entry in the token's object list, allocator headers): 168 objects gave 23,888 B at token open. At most about 1000 stored objects fit a 128 kB heap even with none loaded. With the UUID kept in the object (cache series part 2, 2026-12-07): 112 B per stored object, 21,296 B at token open with the same 168 objects. With the search index (part 3): 128 B per stored object unloaded plus 148 B of index once built (49,120 B with all 168 indexed; 64-bit FNV-1a hashes, see docs/pkcs11-object-cache.md for the choice); a signature after a restart takes 0.54 s instead of 5.3 s, the first search after the TA starts still about 5 s (it builds the index). With the attribute cache (part 4, 64 kB arena): listing all 168 objects works (12.2 s; before, it failed with the heap exhausted, which earlier list timings did not notice), and the token takes 144 P-256 key pairs instead of 84 before creation fails, with 47 kB of heap still free (fragmentation). Kept TEE keys bounded (part 5): at most 4 by default, about 12 kB of core heap with RSA-4096 keys, where 24 keys used held 23.8 kB before. Statistics (part 6): C_GetTokenInfo() reports a fill level of the heap room for object metadata, and libckteec's vendor interface "Vendor OP-TEE" the object counts, room left and cache counters (test 1067); the room estimate is about 17 % optimistic, as it does not see heap fragmentation. Finding: the TA never matches an attribute stored with an empty value, not even against an empty template value (docs/pkcs11-object-cache.md, part 3).
- Stack: 1303 B (1239 B for certificates) of the 4 kB stack, with 6 objects as with 84 key pairs and a listing of all of them; independent of the object count.
- Capacity, then CKR_DEVICE_MEMORY:

  | Heap | P-256 key pairs | ML-DSA-65 key pairs |
  |---|---|---|
  | 128 kB | 84 (75 % of the heap in attributes) | 12 |
  | 256 kB | 140 (61 %) | 27 (72 %) |

  The P-256 failure at 128 kB came at a peak of 97.6 kB, about 31 kB short of the heap: fragmentation, no contiguous block left for the allocation; after the restart, listing all 168 objects failed the same way at 83 kB. Doubling the heap gained 67 % more P-256 key pairs, not 100 %: fragmentation takes a larger share of a larger heap, the case for a separate arena for cached attributes.
- Search cost: with the objects stored but not loaded, a search by CKA_ID took 63 s and a signature by ID 61-63 s, cold or warm, on QEMU: the TA loads every object to match the template and drops the non-matching ones right after, so every search reloads them all, about 0.37 s per object. This is today's code, without any cache.
- OP-TEE core heap: 29,952 B before and 30,784 B after the signatures (cached TEE key objects of the P-256 keys used).
- REE FS: 84 P-256 key pairs took 174 files, 2.8 MB, about 16 kB per object (hash tree and block granularity); 140 took 319 files, 5.2 MB.

Where the search time goes (a temporary counter in `tee_fs_htree_read_block()`, block reads and time per TA command): each REE FS block read costs about 380 µs for the request to tee-supplicant and 820 µs for the AES-GCM decryption of the 4 KiB block on QEMU (emulated AES instructions; on hardware with crypto extensions the decryption should cost far less, leaving the world switch and tee-supplicant's file access). The cause of the slowness was the number of reads: `tee_fs_dirfile_find()` scans `dirf.db` one 120-byte entry at a time and each entry read fetches and decrypts its whole block, so opening one of N objects costs about N/2 block reads and a pass over all of them N²/4. Reading the directory 32 entries at a time (optee_os branch `ree-fs-dirfile-scan`, one commit, directory format unchanged):

| 168 objects stored, QEMU | Before | After |
|---|---|---|
| Search (C_FindObjectsInit) block reads | 36,450 | 2,484 |
| Search time | 57.6 s | 5.0 s |
| Signature by ID (pkcs11-tool searches first) | 57.9 s | 5.3 s |
| Block reads per key pair creation | 757 | 63 |
| Time to create the 80th key pair | 2.7 s, growing about 30 ms per stored object | 1.0 s, flat |
| C_Login block reads | 194 | 21 |

After the change a search still costs about 15 block reads per object: 59 % reopening the directory (about once per object, 11 blocks each), 30 % looking the object up, 11 % the object file itself (`harness/patches/ree-fs-block-counter-split.patch`). Further optimizations, the constraints any caching must meet (bounded memory, a tee-supplicant restart, formatting and rollback as today) and the measurements to support them: docs/ree-fs-performance.md.

## Test vector sources: still current (checked 2026-11-29)

The pinned commits are the upstream heads: ACVP-Server 975de31 (2026-08-12), C2SP/wycheproof 65ca494 (2026-11-11), C2SP/CCTV b88c4b2 (2026-11-01); no later commit touches the ML-KEM / ML-DSA files. CCTV's ML-KEM README still mixes FIPS 203 draft wording (the modulus-check section cites "FIPS 203 ipd" 6.2; the accumulated hashes are from pq-crystals' `standard` branch), which is why the harness takes the ML-KEM accumulated hashes from Go's crypto/mlkem; the modulus (invalid ek), strcmp and unluckysample vectors pass against final FIPS 203 code.

## Analyses

- docs/gp-1.4-delta.md: GP TEE Internal Core API v1.4 against OP-TEE (1.3.1), with possible v1.4 defects and a proposed path.
- docs/pkcs11-3.2-gaps.md: functions, attributes and mechanisms of PKCS#11 v3.2 the TA / libckteec lack, and test suites.
- docs/pkcs11-kem-fact-check.md: the kryoptic-derived ML-KEM behaviours checked against the v3.2 and v3.3 text.

## Upstream issues found on the way (not part of the series)

1. `core/tee/tee_svc_cryp.c`: the X448 attributes use `ATTR_OPS_INDEX_448` (4), but `attr_ops[]` has no entry 4, so any X448 attribute operation would index past the table. This is latent: X448 was added as framework code only (34ce35b18), `CFG_CRYPTO_X448` is never enabled, and the allocation stub fails before any attribute operation runs. Report upstream.
2. **To verify: can tee-supplicant be restarted?** (seen 2026-12-07, QEMU v8, Linux 7.3, `pqc` optee_client). For the PKCS#11 object-cost measurement, a guest script stopped the tee-supplicant that the rootfs started (`killall tee-supplicant`; the BusyBox init script `S30optee stop` failed to stop it, as it started the daemon as user `tee`) and started a new one with another storage path. The old process was gone (only exited children in `ps`), yet the new one failed, still after more than five seconds and repeated attempts: `failed to open "/dev/teepriv0"` in the foreground, `make_daemon(): -1` with `-d` (the child exits before it has opened the device). No TA had been used in that boot. The kernel driver seems to keep the supplicant device busy after the supplicant dies; the cause is not established. This matters for any system that supervises tee-supplicant (a systemd unit with `Restart=`, or a watchdog): if the device stays busy, a restart after a crash cannot work and the TEE loses its normal world services (secure storage, TA loading from the REE FS, RPMB) until reboot. To do: reproduce on a plain build (start, `kill`, start again; with and without a TA session open; with SIGTERM and SIGKILL), check `drivers/tee/optee` for when the supplicant context is released, and on target hardware with systemd. The measurement worked around it by copying `/var/lib/tee` between boots instead. Any caching added to the REE FS must survive such a restart: cache contents OP-TEE has verified, never tee-supplicant's file descriptors (docs/ree-fs-performance.md).

## RISC-V platform notes (secondary platform, not debugged further)

Recorded 2026-11-28 on qemu_riscv64 with the test-only branch `pqc-riscv-rpmi`. These are issues in the RISC-V platform port, not in the PQC series. RNG design is handled in a separate OP-TEE track.

1. **Boot.** OP-TEE upstream master does not boot with the OpenSBI fork that the manifest pins. The fork needs RPMI request forwarding over SBI MPXY, which is not upstream yet (draft OP-TEE/optee_os#8120). The workaround is 13 commits from the RISE fork (`rp022-m6`, 57f14339d..a9b91ca07), carried on the test branch only.
2. **`regression_4006_rsa` stall.** Linux reports an RCU stall during the first RSA case (reproduced twice: once at about 648 s into the full run, once at 140 s when run alone), and `qemu-riscv64-check.exp` aborts on it. The suspected cause is that Linux interrupts do not preempt long OP-TEE operations on this path; this is not verified. Baselines exclude this case for now. Long PQC loops (accumulated tests) may need reduced iteration counts on RISC-V.
3. **RNG.** `plat-virt` forces `CFG_RISCV_ZKR_RNG=y`, `CFG_WITH_SOFTWARE_PRNG=n` and `CFG_HWRNG_QUALITY=1024`. Every `crypto_rng_read()` therefore reads the Zkr `seed` CSR directly, 16 bits per read, polling WAIT/BIST with a 1 s timeout. No conditioner or DRBG is in between, although the Zkr spec treats `seed` as an entropy source. This applies to the ML-KEM d‖z and ML-DSA ξ seeds as well. Under QEMU this is probably not the cause of the stall, because QEMU's `seed` is always ES16; this is not measured.
