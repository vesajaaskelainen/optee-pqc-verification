# PQC for OP-TEE: state of play and proposed plan

Date: 2026-11-27, a snapshot kept as written. For the current state see
VERIFICATION.md and docs/gp-1.4-delta.md.

Based on:
- optee_os `bb1ac9658` (2026-11-27), optee_client and optee_test upstream master
- GP TEE Internal Core API v1.4 (Nov 2025) 
- OASIS PKCS#11 v3.2 OS, including the official `pkcs11t.h` and `pkcs11f.h` headers
- OP-TEE issues [#7462](https://github.com/OP-TEE/optee_os/issues/7462) (open) and [#7148](https://github.com/OP-TEE/optee_os/issues/7148) (closed)

## 1. Summary

- **Library: no longer a blocker.** PQ Code Package (Linux Foundation / PQCA) now ships
  `mlkem-native` v2.1.0 and `mldsa-native` v2.1.0 (both released 2026-11-26).
  - **License:** Apache-2.0 OR ISC OR MIT, so they are compatible with OP-TEE's BSD-2-Clause.
  - **Assurance:** the C code is CBMC-proven memory- and type-safe; the AArch64 assembly is
    HOL-Light-proven.
  - **Adoption:** AWS-LC, liboqs (as its default ML-KEM) and TF-PSA-Crypto (Mbed TLS's crypto library).
  - **Why this matters:** TF-PSA-Crypto adopted these same libraries. OP-TEE using them directly
    is therefore not a divergence: it is the code Mbed TLS will eventually expose.
- **Mbed TLS / TF-PSA-Crypto:** 1.3.0 (2026-11-16) still exposes only experimental, driver-level
  pure ML-DSA-87, and "not yet to applications". There is no ML-KEM. Waiting for it means waiting
  for an unknown number of further releases.
- **The other options from #7462:**
  - liboqs: its project says it will never be production-grade.
  - leancrypto: the licensing is ambiguous (dual BSD/GPL per file).
  - `slhdsa-c` (PQCP's SLH-DSA): still marked "do not use in production".
- **GP 1.4** defines the TA-facing API: `TEE_TYPE_MLKEM/MLDSA/SLHDSA/LMS/XMSS/...`,
  `TEE_EncapsulateKey`/`TEE_DecapsulateKey`, and new operation classes and modes. It has a
  number of defects (see §3) that OP-TEE has to resolve deliberately.
- **PKCS#11 3.2** defines `CKK_ML_KEM/ML_DSA/SLH_DSA`, `CKA_PARAMETER_SET`, `CKA_SEED`,
  `C_EncapsulateKey`/`C_DecapsulateKey`, and hedge/context parameters.
  - **Hidden prerequisite:** OP-TEE's client library `libckteec` is still at the **v2.40
    API**. It has only `C_GetFunctionList`, and no `C_GetInterface` / `CK_FUNCTION_LIST_3_0`.
    The 3.x interface plumbing must be added first.

**Recommendation:**
1. Vendor `mlkem-native` + `mldsa-native` into the core as a third library, alongside
   LibTomCrypt and Mbed TLS.
2. Expose the algorithms through `crypto.h` / `tee_svc_cryp.c` as GP 1.4 objects and operations.
3. Add the two KEM syscalls.
4. Build PKCS#11 3.2 on top.
5. Defer SLH-DSA, LMS and XMSS. LMS/HSS *verify-only* is a cheap follow-up that is useful for
   secure-boot-type use cases.

## 2. Library assessment

| Candidate | License | Production status | ML-KEM | ML-DSA | SLH-DSA | Notes |
|---|---|---|---|---|---|---|
| **mlkem-native / mldsa-native (PQCP)** | Apache-2.0/ISC/MIT | Stable releases (v2.1.0) | ✔ | ✔ | – | C90, freestanding, CBMC + HOL-Light proofs, AArch64 Neon backend |
| TF-PSA-Crypto 1.3 | Apache-2.0/GPL-2.0+ | Experimental, driver-only | ✘ | ML-DSA-87 pure only | ✘ | Wraps mldsa-native; OP-TEE ships Mbed TLS 3.6.6, not 4.x/TF-PSA |
| LibTomCrypt | Public domain | – | ✘ | ✘ | ✘ | No timeline (libtom#461) |
| liboqs | MIT | "Not for production", per the project | ✔ | ✔ | ✔ | Itself uses mlkem-native / mldsa-native |
| leancrypto | BSD-3 / GPL-2.0 (per file) | Used in the Linux kernel and GnuTLS | ✔ | ✔ | ✔ | License needs legal review; large |
| slhdsa-c (PQCP) | Apache-2.0/ISC/MIT | **Explicitly not production** | – | – | ✔ | Revisit later |

Properties of mlkem-native / mldsa-native that fit OP-TEE:

- **`ML{K,D}_CONFIG_CUSTOM_ALLOC_FREE`** moves large locals from the stack to a custom allocator.
  - This is **mandatory** in OP-TEE: core thread stacks are 8–12 KiB
    (`core/arch/arm/include/kernel/thread_private_arch.h`).
  - Example: ML-DSA-87 sign needs 107 KB by default, or 14 KB with `MLD_CONFIG_REDUCE_RAM`.
  - Even ML-KEM-1024 decaps needs 20 KB.
- **Other configuration hooks:**
  - `ML{K,D}_CONFIG_CUSTOM_RANDOMBYTES` maps to `crypto_rng_read()`.
  - `..._CUSTOM_ZEROIZE` maps to `memzero_explicit()`.
  - `..._CUSTOM_MEMCPY/MEMSET` also exist.
- **`..._FIPS202_CUSTOM_HEADER`** lets the libraries share OP-TEE's existing SHA-3/SHAKE code,
  including the `CFG_CRYPTO_SHA3_ARM_CE` acceleration, instead of carrying a second Keccak.
- **`..._MULTILEVEL_BUILD`** builds all of 44/65/87 and 512/768/1024 with shared code.
- **`..._KEYGEN_PCT`** (pairwise consistency test) matters for FIPS-style deployments.
  - Make it a CFG option, default on.
  - Cost: it roughly doubles the RAM needed for keygen.
- **API coverage needed by GP and PKCS#11:**
  - `keypair_internal(seed)` gives keygen from a seed (`CKA_SEED`, `TEE_ATTR_MLKEM_SEED`).
  - `pk_from_sk`, `check_pk` and `check_sk` cover key import validation.
  - Signing supports a context string, `signature_extmu`/`verify_extmu` (external μ), and
    `*_pre_hash_internal` for HashML-DSA.
  - `MLD_CONFIG_NO_RANDOMIZED_API` / deterministic signing covers `CKH_DETERMINISTIC_REQUIRED`.

Proposed placement: `core/lib/mlkem-native/` and `core/lib/mldsa-native/`.
- Import them as pristine subtrees with a thin OP-TEE config header, the way `qcbor` and
  `libfdt` are handled.
- Glue goes in `core/crypto/mlkem.c` and `core/crypto/mldsa.c`.
- They are not tied to the LTC/Mbed TLS `CFG_CRYPTOLIB_NAME` choice: they work with either.

## 3. GP TEE Internal Core API v1.4: what it defines and where it is broken

### What it defines (PQC)

- **Properties:**
  - `gpd.tee.cryptography.NISTpqc.crystals` (ML-KEM + ML-DSA)
  - `...NISTpqc.SLHDSA`
  - `...statefulVerification` and `...statefulSignatures`
  - `...falcon`, `...FrodoKEM` and `...NTRU`
- **Object types (public/keypair):**

  | Type | Public key | Keypair |
  |---|---|---|
  | LMS | `0xA0000050` | `0xA1000050` |
  | XMSS | `0xA0000051` | `0xA1000051` |
  | SLHDSA | `0xA0000052` | `0xA1000052` |
  | MLDSA | `0xA0000053` | `0xA1000053` |
  | FALCON | `0xA0000054` | `0xA1000054` |
  | MLKEM | `0xA0000055` | `0xA1000055` |
  | FRODOKEM | `0xA0000056` | `0xA1000056` |
  | NTRU | `0xA0000057` | `0xA1000057` |

- **Key sizes are the parameter-set numbers:** ML-KEM 512/768/1024, ML-DSA 44/65/87.
- **Algorithms:**

  | Algorithm | ID |
  |---|---|
  | `TEE_ALG_MLDSA` | `0x50000104` |
  | `TEE_ALG_SLHDSA` | `0x50000108` |
  | `TEE_ALG_MLKEM` | `0x50000109` |
  | `TEE_ALG_LMS` | `0x5000010a` |
  | `TEE_ALG_XMSS` | `0x5000010c` |
  | `TEE_ALG_XMSSMT` | `0x5000010d` |

- **Classes and modes:**
  - `TEE_OPERATION_ENCAPSULATE` = 9 and `TEE_OPERATION_DECAPSULATE` = 0xA.
  - `TEE_MODE_ENCAPSULATE` = 7 and `TEE_MODE_DECAPSULATE` = 8.
- **New functions:** `TEE_EncapsulateKey(op, keySize, params, n, out, &outLen, sessionKey)` and
  `TEE_DecapsulateKey(op, keySize, params, n, in, inLen, sessionKey)`. These are function
  numbers 0x1203 and 0x1204.
- **Keypair attributes:**
  - ML-KEM keypair: either `IS_SEED=FALSE` + `PRIVATE_VALUE` + `PUBLIC_VALUE`, or
    `IS_SEED=TRUE` + `SEED`.
  - ML-DSA keypair: `PRIVATE_VALUE` + `PUBLIC_VALUE`.

### Defects / ambiguities to resolve (worth reporting to GP)

1. **Attribute ID flag bits contradict the stated protection and type.**
   - In GP encoding, bit 28 means *public* and bit 29 means *value* (a/b integers rather than a buffer).
   - The spec defines `TEE_ATTR_MLDSA_PRIVATE_VALUE = 0xF0000D0D` and
     `TEE_ATTR_MLKEM_PRIVATE_VALUE = 0xF0000D0F`. Both are flagged **public + value**, yet the
     table says "Protected, binary". The same applies to `TEE_ATTR_MLKEM_SEED = 0xF0000D10`.
   - Taken literally, OP-TEE's generic code would:
     a) refuse `TEE_GetObjectBufferAttribute` on them, because they are value attributes; and
     b) allow export of a private key regardless of `TEE_USAGE_EXTRACTABLE`, because they are public.
   - The **security-relevant** case is (b). OP-TEE must special-case these IDs, or define
     corrected IDs in the implementation range, until GP issues errata.
   - `TEE_ATTR_SLHDSA_ROOT = 0xC0000B01` is "Protected", although the SLH-DSA root is public.
     `TEE_ATTR_SLHDSA_PUBLIC_SEED` is a "value" attribute for a binary seed.
2. **Algorithm IDs do not follow the class encoding.**
   - All PQC `TEE_ALG_*` use class nibble 0x5 (*digest*), and their low bytes collide with
     `TEE_MAIN_ALGO_SHA256` (0x04), `SHA3_224` (0x08) and `SHA3_256` (0x09).
   - OP-TEE already special-cases such IDs in `__tee_alg_get_class()` and
     `__tee_alg_get_main_alg()` (`lib/libutee/include/utee_defines.h`), so this is workable.
   - However, for ML-KEM the class (ENCAPSULATE/DECAPSULATE) depends on the **mode**, not
     the algorithm, so `TEE_AllocateOperation` needs a mode-based override.
3. **ML-DSA has no operation parameters.**
   - The spec gives `TEE_ALG_MLDSA` "none". So there is no context string, no
     hedged/deterministic choice, no HashML-DSA and no external μ.
   - PKCS#11 3.2 needs all of these (`CK_SIGN_ADDITIONAL_CONTEXT`, `CKM_HASH_ML_DSA_*`).
   - OP-TEE will need implementation-defined attributes, either in the `0xF0000000+` /
     `0xD0010000+` ranges or by reusing the semantics of `TEE_ATTR_EDDSA_CTX`, until GP adds them.
4. **ML-DSA public value "is the seed".**
   - The object-type table says "For ML-DSA the value is the seed" for the *public* key, and
     says "these values are seeds" for the keypair. That is wrong for the public key.
   - It is ambiguous whether `PRIVATE_VALUE` is the 32-byte ξ or the FIPS 204 encoded `sk`.
   - Recommendation: store ξ when it is available, since it is FIPS 204 §3.6.3-compliant and
     compact. Accept the expanded `sk` on import. Keep `PUBLIC_VALUE` as the encoded `pk`.
5. **SLH-DSA is under-specified.**
   - Key size is given as 128/192/256 in one table and "SHALL be 0" in keygen.
   - No private-key attributes are defined (no SK.seed or SK.prf), so a keypair can't be
     populated or persisted.
   - `TEE_ATTR_SLHDSA_FAST`/`SMALL` have no numeric values.
   - Keygen lists a `TEE_SLHDSA_HBS_ROOT` that is defined nowhere.
   - This is another reason to defer SLH-DSA.
6. **`TEE_EncapsulateKey` / `TEE_DecapsulateKey` details.**
   - The session-key type and size come from the caller's `sessionKey` object and `keySize`.
   - The ML-KEM shared secret is always 32 bytes. Decide, and test, how
     `keySize != 256` is handled: reject it, or truncate/derive.
   - Decapsulation uses *implicit rejection*: a wrong ciphertext yields a pseudo-random key,
     not an error. Yet the spec lists `TEE_ERROR_CIPHERTEXT_INVALID` for "does not contain a
     valid public key". That error should be returned only for length/format errors.

### What OP-TEE must change for the GP layer

| Layer | File(s) | Work |
|---|---|---|
| TA headers | `lib/libutee/include/tee_api_defines.h`, `tee_api_types.h`, `tee_internal_api.h`, `utee_defines.h` | IDs, classes and modes; `TEE_EncapsulateKey`/`TEE_DecapsulateKey` prototypes; class and main-algorithm overrides |
| libutee | `lib/libutee/tee_api_operations.c`, `tee_api_objects.c`, `utee_syscalls.h`, `arch/*/utee_syscalls_asm.S`, `tee_api_property.c` | Allocate/SetKey for the new classes, the two new APIs, properties |
| Syscall ABI | `tee_syscall_numbers.h` | 2 new syscalls (`TEE_SCN_MAX` is currently 70) |
| Core service | `core/tee/tee_svc_cryp.c` | `tee_cryp_obj_*_attrs[]` tables, `PROP()` entries (key sizes 44–87, 512–1024), populate/generate/copy, sign/verify dispatch, `syscall_cryp_{en,de}capsulate`, the attribute-flag special cases from defect 1 |
| Crypto API | `core/include/crypto/crypto.h`, `core/crypto/crypto.c`, `core/drivers/crypto/crypto_api/` | `crypto_acipher_{alloc,gen}_mldsa_*`, `mldsa_sign/verify`, `mlkem_encaps/decaps`, weak stubs, and driver hooks so hardware with PQC accelerators (CAAM, ELE, SE050, ...) can override them |
| Config | `core/crypto.mk` | `CFG_CRYPTO_MLKEM`, `CFG_CRYPTO_MLDSA`, `CFG_CRYPTO_PQC_KEYGEN_PCT`, `CFG_CRYPTO_PQC_REDUCE_RAM`; default **n** initially |
| Storage | `core/tee/tee_obj.c`, `tee_svc_storage.c` | Persistent-object attribute sizes. An ML-DSA-87 expanded `sk` is 4896 B and its `pk` 2592 B, so check the serialisation limits |
| Version | `TEE_CORE_API_*` | Stays 1.3.1. Advertise only the PQC properties; bump to 1.4 when the mandatory parts are done (as jenswikl suggested) |
| Tests | `optee_test` (`regression_4000` family + `ta/crypt`) | NIST ACVP / KAT vectors for keygen-from-seed, sign/verify, encaps/decaps; negative tests (bad lengths, implicit rejection, wrong key type, non-extractable private key) |

## 4. PKCS#11 v3.2

Values below were checked against the official `pkcs11t.h` and `pkcs11f.h`.

- **Key types:**

  | Constant | Value |
  |---|---|
  | `CKK_HSS` | `0x46` |
  | `CKK_XMSS` | `0x47` |
  | `CKK_XMSSMT` | `0x48` |
  | `CKK_ML_KEM` | `0x49` |
  | `CKK_ML_DSA` | `0x4a` |
  | `CKK_SLH_DSA` | `0x4b` |

- **Mechanisms:**

  | Constant | Value |
  |---|---|
  | `CKM_ML_KEM_KEY_PAIR_GEN` | `0x0f` |
  | `CKM_ML_KEM` | `0x17` |
  | `CKM_ML_DSA_KEY_PAIR_GEN` | `0x1c` |
  | `CKM_ML_DSA` | `0x1d` |
  | `CKM_HASH_ML_DSA` | `0x1f` |
  | `CKM_HASH_ML_DSA_SHA224` … `_SHAKE256` | `0x23` – `0x2c` |
  | `CKM_SLH_DSA_KEY_PAIR_GEN` | `0x2d` |
  | `CKM_SLH_DSA` | `0x2e` |
  | `CKM_HASH_SLH_DSA*` | `0x34` – `0x3f` |

- **Attributes:**

  | Constant | Value |
  |---|---|
  | `CKA_PARAMETER_SET` | `0x61d` |
  | `CKA_ENCAPSULATE_TEMPLATE` | `0x62a` |
  | `CKA_DECAPSULATE_TEMPLATE` | `0x62b` |
  | `CKA_ENCAPSULATE` | `0x633` |
  | `CKA_DECAPSULATE` | `0x634` |
  | `CKA_SEED` | `0x637` |
  | `CKA_HSS_*` | `0x617` – `0x61c` |

- **Parameter-set values:** `CKP_ML_DSA_44/65/87` = 1/2/3, `CKP_ML_KEM_512/768/1024` = 1/2/3,
  and `CKP_SLH_DSA_*` = 1..0xc. The same numbers are reused across key types, so they must be
  interpreted per `CKA_KEY_TYPE`.
- **Mechanism parameters:**
  - `CK_SIGN_ADDITIONAL_CONTEXT { hedgeVariant; pContext; ulContextLen }`.
  - `CK_HASH_SIGN_ADDITIONAL_CONTEXT` has the same fields plus `hash`.
  - Hedge values: `CKH_HEDGE_PREFERRED` = 0, `CKH_HEDGE_REQUIRED` = 1,
    `CKH_DETERMINISTIC_REQUIRED` = 2.
- **Mechanism flags:** `CKF_ENCAPSULATE` = `0x10000000` and `CKF_DECAPSULATE` = `0x20000000`.
- **New functions** (`CK_FUNCTION_LIST_3_2` = the 3.0 list plus these):
  - `C_EncapsulateKey(hSession, pMechanism, hPublicKey, pTemplate, ulCount, pCiphertext, pulCiphertextLen, phKey)`
  - `C_DecapsulateKey(hSession, pMechanism, hPrivateKey, pTemplate, ulCount, pCiphertext, ulCiphertextLen, phKey)`
  - `C_VerifySignature{Init,,Update,Final}`, `C_GetSessionValidationFlags`, `C_Async*`
    and `C_{Wrap,Unwrap}KeyAuthenticated`.
  - These can initially return `CKR_FUNCTION_NOT_SUPPORTED`.
- **Gotcha:** the `pkcs11t.h` of v3.2 *renumbers* `CKM_AES_KEY_WRAP` (`0x1090` → `0x2109`) and
  `CKM_AES_KEY_WRAP_PAD` (`0x1091` → `0x210a`).
  - The TA and libckteec currently use the old values.
  - The TA and client must keep accepting the old IDs for ABI compatibility. Note this in review.

### OP-TEE PKCS#11 work items

1. **libckteec (optee_client):**
   - Add `C_GetInterfaceList`/`C_GetInterface` with `CK_FUNCTION_LIST_3_0` and `_3_2`
     (stubbing the 3.0 message-based functions). Keep `C_GetFunctionList` returning the 2.40 list.
   - Update `include/pkcs11.h` with the 3.2 types listed above.
   - Serialise `CK_SIGN_ADDITIONAL_CONTEXT` and `CK_HASH_SIGN_ADDITIONAL_CONTEXT`.
   - Add the new TA commands `PKCS11_CMD_ENCAPSULATE_KEY` and `PKCS11_CMD_DECAPSULATE_KEY`.
2. **TA (`ta/pkcs11`):**
   - **New processing file:** a `processing_mldsa.c`/`processing_mlkem.c` pair, mirroring
     `processing_ec.c`.
   - **Key-type rules:** extend `pkcs11_attributes.c` and `sanitize_object.c` with the
     CKK_ML_* rules (mandatory `CKA_PARAMETER_SET`; `CKA_SEED` vs `CKA_VALUE`; and
     `CKA_ENCAPSULATE`/`CKA_DECAPSULATE`, which **replace** `CKA_ENCRYPT`/`CKA_DECRYPT` usage).
   - **Mechanism table:** add the mechanisms to `token_capabilities.c`, with min/max key size
     taken from the parameter sets.
   - **Encapsulation flow:** `entry_processing_encapsulate()` creates the derived secret-key
     object from the template and `CKA_*_TEMPLATE`, reusing `derive` handling.
   - **Heap size:** `CFG_PKCS11_TA_HEAP_SIZE` is **32 KiB** today. One ML-DSA-87 keypair
     object with attributes and serialisation buffers is already about 10 KiB. Raise the
     default when PQC is enabled, to 64–128 KiB.
3. **Tests:** `optee_test` `regression_1000` (pkcs11) cases, plus pkcs11-tool/OpenSSL-provider
   interop once upstream tooling supports 3.2 PQC.

## 5. Proposed phasing (each phase is an upstreamable PR series)

| Phase | Content | Size (rough) |
|---|---|---|
| 0 | RFC on #7462: library choice (PQCP), GP defect handling (§3), config names. Get maintainer buy-in on vendoring two more libs into `core/lib` | discussion |
| 1 | Import `mldsa-native` + `mlkem-native` (pinned v2.1.0, OP-TEE config headers, custom alloc/RNG/zeroize/FIPS-202 hooks); `core/crypto` glue; ACVP KATs as a core self-test or in xtest | ~1.5 kLoC glue + vendored code |
| 2 | GP API: ML-DSA (44/65/87) objects, keygen, import, sign/verify, plus implementation-defined ctx/hedge/HashML-DSA attributes | `tee_svc_cryp.c`, libutee |
| 3 | GP API: ML-KEM objects, the `TEE_Encapsulate/DecapsulateKey` syscalls | ABI addition |
| 4 | libckteec 3.x interface (`C_GetInterface`, 3.0 + 3.2 function lists). This can proceed in parallel with phases 1–3 | optee_client |
| 5 | PKCS#11 TA + client: ML-DSA, then ML-KEM (`C_EncapsulateKey`/`C_DecapsulateKey`) | ta/pkcs11, libckteec |
| 6 (later) | LMS/HSS + XMSS verify-only (small, hash-only, low risk); SLH-DSA once slhdsa-c goes stable or mldsa-native's sibling appears; hardware driver hooks | – |

### Open questions for maintainers

- Should the PQC libraries live in `core/lib/` (as pristine imports like `libfdt`), or in
  `lib/` so that TAs can link them directly too?
- Should OP-TEE define the corrected attribute IDs (defect 1) as `OPTEE_TEE_ATTR_*`
  extensions? Or should it honour the GP numbers and special-case their flags?
- What are the private-key storage formats?
  - ML-DSA: ξ only, expanded `sk` only, or both?
  - ML-KEM: (d, z) seed vs the expanded decapsulation key?
  - PKCS#11 3.2 allows `CKA_SEED` and/or `CKA_VALUE`. The proposal is to persist the seed and
    expand on use.
- Heap budgets: ML-DSA-87 signing needs ~14 KB with `REDUCE_RAM` and ~107 KB without.
  Should the default favour RAM or speed?
