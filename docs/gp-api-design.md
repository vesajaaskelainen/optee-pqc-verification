# GP TEE Internal Core API 1.4: ML-KEM / ML-DSA design notes

These are the decisions for the GP layer in optee_os (libutee + `tee_svc_cryp.c`), with the reasons behind them. The spec text quoted is from GPD_TEE_InternalCoreAPI_Spec v1.4.

## Identifiers (taken from the spec as is)

| Kind | Name | Value |
|---|---|---|
| Algorithm | `TEE_ALG_MLDSA` | 0x50000104 |
| Algorithm | `TEE_ALG_MLKEM` | 0x50000109 |
| Object type | `TEE_TYPE_MLDSA_PUBLIC_KEY` / `_KEYPAIR` | 0xA0000053 / 0xA1000053 |
| Object type | `TEE_TYPE_MLKEM_PUBLIC_KEY` / `_KEYPAIR` | 0xA0000055 / 0xA1000055 |
| Attribute | `TEE_ATTR_MLDSA_PUBLIC_VALUE` / `_PRIVATE_VALUE` | 0xF0000D0C / 0xF0000D0D |
| Attribute | `TEE_ATTR_MLKEM_PUBLIC_VALUE` / `_PRIVATE_VALUE` | 0xF0000D0E / 0xF0000D0F |
| Attribute | `TEE_ATTR_MLKEM_SEED` / `_IS_SEED` | 0xF0000D10 / 0xF0000D11 |
| Operation class | `TEE_OPERATION_ENCAPSULATE` / `_DECAPSULATE` | 9 / 0xA |
| Operation mode | `TEE_MODE_ENCAPSULATE` / `_DECAPSULATE` | 7 / 8 |
| Function | `TEE_EncapsulateKey` / `TEE_DecapsulateKey` | 0x1203 / 0x1204 |

The key size is the parameter set: 44 / 65 / 87 (ML-DSA) and 512 / 768 / 1024 (ML-KEM).

## Spec defects and how they are handled

1. **Private attributes are flagged public.** The spec's own table says "Protected" for `MLDSA_PRIVATE_VALUE`, `MLKEM_PRIVATE_VALUE` and `MLKEM_SEED`. However, their IDs have bit 28 (`TEE_ATTR_FLAG_PUBLIC`) set. `TEE_GetObjectBufferAttribute()` (`tee_svc_cryp.c:1321`) only requires `TEE_USAGE_EXTRACTABLE` when that bit is clear. Taken literally, any TA could therefore read a non-extractable private key.
   **Decision:** the core treats these three IDs as protected regardless of bit 28, using an explicit list checked next to the flag test. A dedicated xtest case checks that a non-extractable key does not leak. The defect should be reported to GP.
2. **The ML-DSA attribute text is wrong.** It says "For ML-DSA the value is the seed" for the *public* value as well. FIPS 204 pk is (ρ, t1), not a seed.
   **Decision:**
   - `PUBLIC_VALUE` is the FIPS 204 encoded pk (1312 / 1952 / 2592 bytes).
   - `PRIVATE_VALUE` accepts either the 32-byte seed ξ or the expanded sk (2560 / 4032 / 4896 bytes), selected by length. Generated keys keep ξ, which is what PKCS#11 3.2 `CKA_SEED` needs.
   - On import, sk is checked against pk (`crypto_acipher_mldsa_check_keypair`), and a seed is expanded and compared.
3. **`MLKEM_IS_SEED` is a boolean attribute in a value-attribute slot.**
   **Decision:** it is a value attribute with a = 0 / 1 and b = 0.
   - `IS_SEED = TRUE` requires `MLKEM_SEED` (64 bytes, d‖z). The key is derived from it, and `PRIVATE_VALUE` / `PUBLIC_VALUE` are then readable as derived attributes.
   - `IS_SEED = FALSE` requires dk and ek. Both are run through the FIPS 203 §7.2 / §7.3 checks, and the ek embedded in dk must match ek.
4. **ML-DSA has no operation parameters.** The spec lists "none" for `TEE_ALG_MLDSA`, so there is no context string, no deterministic / hedged choice and no HashML-DSA. PKCS#11 3.2 needs all three (`CK_SIGN_ADDITIONAL_CONTEXT`, `CKM_HASH_ML_DSA*`).
   **Decision:** use OP-TEE extension attributes in the implementer range, following the `tee_api_defines_extensions.h` convention:
   - `TEE_ATTR_MLDSA_CTX` (buffer, ≤ 255 bytes)
   - `TEE_ATTR_MLDSA_HEDGE` (value; a = preferred / required / deterministic, matching `CKH_*`)
   - `TEE_ATTR_MLDSA_PREHASH` (value; a = hash `TEE_ALG_*`, b = 0)

   Defaults with no attributes are pure ML-DSA, an empty context and hedged signing. That is the FIPS 204 recommended mode and matches what "none" most plausibly means. The digest parameter of `TEE_AsymmetricSignDigest` is the full message; with PREHASH it is the hash, and its length is checked.
   External μ is not exposed at the GP level. It is only needed for split HSM signing, and PKCS#11 3.2 does not define it either.
5. **Algorithm IDs use the digest class bits** (0x5…), not the asymmetric-signature class.
   **Decision:** `__tee_alg_get_class()` gets explicit cases for the PQC IDs, as already done for other non-conforming IDs.

## Key encapsulation

- `TEE_EncapsulateKey(op, keySize, params, n, out, &outLen, sessionKey)`:
  - ML-KEM takes no params.
  - `outLen` must be at least the ct size, otherwise `TEE_ERROR_SHORT_BUFFER` with the required size.
  - `sessionKey` must be an uninitialized transient object of a type that supports cipher / MAC / AE, or `GENERIC_SECRET`. `keySize` must be 256 bits (the ML-KEM shared secret is 32 bytes) and valid for that type. Anything else is `TEE_PANIC_INVALID_SIZE` / `BAD_PARAMETERS`, as listed in the spec.
  - The shared secret is written into the session key's secret value and wiped from the core afterwards. It never reaches the TA in the clear unless the session key is extractable.
- `TEE_DecapsulateKey`:
  - ML-KEM decapsulation never fails on a bad ciphertext, because of implicit rejection: it returns a pseudo-random key. `TEE_ERROR_CIPHERTEXT_INVALID` is therefore only returned for a wrong ciphertext *length*. Tests must not expect an error on a tampered ciphertext; they check that the two sides get different keys.
- **Syscalls:** two new ones, `TEE_SCN_ASYMM_ENCAPSULATE` and `TEE_SCN_ASYMM_DECAPSULATE` (numbers 71 / 72, `TEE_SCN_MAX` 72).

## SLH-DSA (FIPS 205)

Implemented with the vendored PQ Code Package `slhdsa-c` behind `CFG_CRYPTO_SLHDSA ?= n` (no upstream release yet; see `slh-dsa-survey.md`). GP v1.4's SLH-DSA text has gaps and contradictions (`gp-1.4-delta.md` defects 27 to 31), resolved as follows.

| Kind | Name | Value | Source |
|---|---|---|---|
| Algorithm | `TEE_ALG_SLHDSA` | 0x50000108 | GP (digest class bits, as ML-DSA: explicit class case) |
| Object type | `TEE_TYPE_SLHDSA_PUBLIC_KEY` / `_KEYPAIR` | 0xA0000052 / 0xA1000052 | GP |
| Attribute | `TEE_ATTR_SLHDSA_PUBLIC_SEED` | 0xF0000D03 | GP (value flag set on binary data: listed in `TEE_ATTR_IS_VALUE()`) |
| Attribute | `TEE_ATTR_SLHDSA_ROOT` | 0xC0000B01 | GP (marked protected: treated as public) |
| Attribute | `TEE_ATTR_HASH_TYPE` / `TEE_ATTR_OPTIMIZATION` | 0xF0000D01 / 0xF0000D02 | GP |
| Attribute | `TEE_ATTR_SLHDSA_PRIVATE_KEY` | 0xC00006C5 | OP-TEE extension |
| Value | `TEE_ATTR_SLHDSA_FAST` / `_SMALL` | 1 / 2 | named by GP, values OP-TEE's |

Decisions:

1. **Key size is 8n** (128, 192, 256), as GP's object type table says. Key generation also accepts keySize 0, which GP's key generation text asks for, meaning the object's size.
2. **The parameter set is a key attribute.** `TEE_ATTR_HASH_TYPE` (`TEE_ALG_SHA256` for the SHA2 sets, `TEE_ALG_SHAKE256` for SHAKE) and `TEE_ATTR_OPTIMIZATION` are required at key generation, as GP says, and also at populate; both are stored with the key and readable. With the key size they select one of the 12 sets. FAST means the f sets (fast signing, large signatures) and SMALL the s sets, per FIPS 205, not GP's swapped wording.
3. **The private key** is `TEE_ATTR_SLHDSA_PRIVATE_KEY`, the FIPS 205 encoding SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (4n bytes, as PKCS#11 3.2 `CKA_VALUE`). GP defines no private attribute. A key pair is populated from it; the public seed and root may be given too and must match, and PK.root is recomputed from SK.seed and PK.seed.
4. **The root is public**: `TEE_ATTR_SLHDSA_ROOT` has the public flag clear and GP marks it protected, but it is half of the public key. A non-extractable key hands out the seed and root, not the private key.
5. **Signature parameters are ML-DSA's**: `TEE_ATTR_MLDSA_CTX`, `TEE_ATTR_MLDSA_HEDGE` (deterministic signing uses opt_rand = PK.seed) and `TEE_ATTR_MLDSA_PREHASH` (HashSLH-DSA, the digest given). External mu is ML-DSA only and refused.
6. **The message is copied into core memory before signing.** SLH-DSA reads it twice (randomizer R, then the digest). Verification reads it once.
7. **Pure SLH-DSA messages are limited to `CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE` (16 KiB by default).** Neither GP v1.4 nor PKCS#11 v3.2 can report a maximum message size or take the input twice, and the copy plus the signature (up to 49856 bytes) come from the core heap (64 KiB by default, 96-192 KiB on QEMU). Longer messages get `TEE_ERROR_BAD_PARAMETERS` (a panic for the TA, as GP lists no error) and, in the PKCS#11 TA, `CKR_DATA_LEN_RANGE` before the TEE is called. HashSLH-DSA, which signs a digest, is the way to sign longer data. Platforms with the default 64 KiB core heap need more heap for the 256f sets whatever the limit.

## Series shape (optee_os)

1. libutee: PQC identifiers, class / main-alg handling, property `gpd.tee.cryptography.NISTpqc.crystals`
2. core: protected-attribute override for the defective IDs, with a test
3. core: ML-DSA object types, key generation, import, sign / verify (+ extension attributes)
4. core + libutee: `TEE_EncapsulateKey` / `TEE_DecapsulateKey`, ML-KEM object types and operations

Each commit builds on its own (`scripts/build-matrix.sh`) and comes with xtest cases in a matching optee_test series.
