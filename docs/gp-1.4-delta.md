# OP-TEE and the GP TEE Internal Core API v1.4: the delta

Source: GPD_TEE_InternalCoreAPI_Spec v1.4 (Public Release, Nov 2025), revision
history (Table 1-5), the "Since: TEE Internal Core API v1.4" markers, the
algorithm tables 6-4a / 6-4b and the constant tables, compared with optee_os
`pqc` (upstream bb1ac9658 plus this series). OP-TEE reports API version 1.3.1
(`TEE_CORE_API_*_VERSION`, `gpd.tee.apiversion`).

Constant values were compared mechanically: every `TEE_*  0x........` pair in
the spec (311) against the `#define`s of libutee (487).

## 1. What v1.4 adds, and where OP-TEE stands

Status column refreshed 2026-12-06 from the sections below.

| v1.4 item | Spec | OP-TEE | Notes |
|---|---|---|---|
| ML-KEM, ML-DSA, `TEE_EncapsulateKey` / `TEE_DecapsulateKey` | 6.8.2, 6.8.3, 6.10 | **this series** | with the v1.4 defects worked around (see gp-api-design.md) |
| SLH-DSA, LMS/LMOTS, XMSS/XMSSMT/WOTS, Falcon, FrodoKEM, NTRU (optional) | 6.10, Table 6-4b | SLH-DSA in `pqc` (2026-12-06, `CFG_CRYPTO_SLHDSA`); the others not supported | SLH-DSA has a PQCP implementation candidate (slhdsa-c); LMS/XMSS verification is cheap and useful for secure boot chains |
| ChaCha20, Poly1305, ChaCha20-Poly1305 | Tables 6-4a, 6-11 | **PR 7g** | **Table 6-4a lists them as SHALL**, while the revision history calls them optional (see defects) |
| `TEE_ALG_AES_CBC_PKCS5`, `TEE_ALG_DES_CBC_PKCS5`, `TEE_ALG_DES3_CBC_PKCS5` | Table 6-11 | **PR 7c** (`gp14-cbc-pkcs5`) | padded in libutee over the NOPAD core modes; also SM4 ECB / CBC PKCS5 |
| RSA keys up to 8192 bits, SHALL | Table 5-9 | **PR 7f** (default `CFG_CORE_BIGNUM_MAX_BITS` 8192) | needs larger bignums and heap; the v1.4 wording makes 6144 / 7680 / 8192 mandatory |
| `TEE_ATTR_RSA_OAEP_MGF_HASH` reassigned to 0xF0000931 (value attribute); 0xD0000931 deprecated | 6.11, Table B-4 | **PR 7** (both accepted) | accept both; the old one has the wrong flag bits |
| Panic masking: `TEE_MaskPanics()`, `TEE_PANIC_*` codes, `gpd.tee.maskState` | 4.8.2 | **PR 7b**; masked returns: asymmetric and KEM (PR 7l, PQC series), digest / cipher / MAC / AE (PR 7p, section 13) | with panics masked, functions may return `TEE_PANIC_xxx` instead of panicking |
| In-place buffers with retained data: `TEE_ERROR_DATA_TO_WRITE`, SHALL | 6.4.2, 6.4.3, 6.6.3-6.6.5 | **PR 7o** (found 2026-12-06, section 13) | OP-TEE returned wrong output instead |
| `_PS` variants of void / non-TEE_Result functions (11): `TEE_ResetOperation_PS`, `TEE_CopyOperation_PS`, `TEE_DigestUpdate_PS`, `TEE_CipherInit_PS`, `TEE_MACInit_PS`, `TEE_MACUpdate_PS`, `TEE_AEUpdateAAD_PS`, `TEE_DeriveKey_PS`, `TEE_GenerateRandom_PS`, `TEE_GetSystemTime_PS`, `TEE_GetREETime_PS` | 6.x, 7.2 | **PR 7b** | libutee wrappers that return the error instead of panicking; mechanical once the syscalls report errors |
| `TEE_MAX_RETAINED_DATA`, `gpd.tee.cryptography.maxRetainedData` | 4.2.6, 4.7 | **PR 7** | a constant and a property |
| Operation state deprecated in favour of `TEE_HANDLE_FLAG_*` | 6.2 | partly | libutee already tracks handle flags; check `TEE_GetOperationInfoMultiple` results against the new tables |
| Calling-client path identity: `gp_tee_pathList` (CDDL), `gpd.client.path`, `gpd.client.pathHash` | 4.1.5, 4.6 | done 2026-12-07, minimal form (PR 7r, section 13) | describes every entity between the client EE and the TA; related to the deferred C_LoginUser "secondary authentication" idea |
| Implementation stack: `gpd.tee.implementationStack(Hash)`, `gpd.tee.name`, EAT IDs in the property table | 4.7.0, 4.7 | **PR 7i** (minimal), `gpd.tee.name` PR 7e | a CBOR path list to the root of trust; ties in with attestation (EAT) |
| Peripheral and Event APIs (optional), sentinel `TEE_CORE_API_EVENT`, `gpd.tee.event.maxSources` | 2.6, 3.1.3, 9 | not supported | optional in v1.4; not supported (2026-12-03), see section 4 |
| `TEE_OpenRemoteTASession()` | 4.9.1 | **PR 7j** (this TEE only) | TA-TA session to another TEE by `gpd.tee.name`; needs a transport, so likely "not supported" in OP-TEE |
| Cryptography properties: `NISTpqc.crystals` (this series), `NISTpqc.SLHDSA`, `falcon`, `statefulVerification`, `statefulSignatures`, `FrodoKEM`, `NTRU` | 4.7 | **PR 7**; crystals and SLHDSA true when built | report `false` for the others |
| `TEE_STORAGE_PERSO`, `TEE_STORAGE_PROTECTED`, `TEE_DATA_FLAG_EXCLUSIVE`, `TEE_ERROR_DATA_TO_WRITE`, `TEE_MEMORY_ACCESS_INVALID`, `TEE_ATTR_HASH_TYPE`, `TEE_ATTR_OPTIMIZATION`, `TEE_ATTR_ECC_EPHEMERAL_PUBLIC_*`, Ed448 attributes | various | **PR 7** (constants) | need sorting into "new in v1.4" and "older but never added"; several predate v1.4 |
| Arithmetical API deprecated | 8 | present | keep; mark deprecated |
| Parameter annotations moved to the text | 3.4 | n/a | editorial |

## 2. Possible defects in v1.4 found on the way

In addition to those in gp-api-design.md (PQC attribute flag bits, ML-DSA
seed wording, missing ML-DSA operation parameters):

1. `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA1` is given as **0x7020B930**; v1.2.1
   and OP-TEE have 0x70212930. The value changed in **v1.3** (v1.3 and
   v1.3.1 have 0x7020B930 too, see section 4), with no revision history
   entry and against the pattern of its siblings (SHA224 0x70313930,
   SHA256 0x70414930, so SHA1 = 0x70212930). A typo carried since v1.3.
2. Table 6-4a ("algorithms that SHALL be supported") lists CHACHA20,
   POLY1305, CHACHA20_POLY1305 and **AES_IES**; the revision history says
   ChaCha / Poly1305 support is optional. `TEE_ALG_AES_IES` is not defined
   anywhere else in the document.
3. `TEE_ALG_CHACHA20_POLY1305` = 0x10000017 has the cipher class (0x1) while
   it is used as an AE algorithm (class 0x4).
4. Table 6-4a uses an object type `TEE_TYPE_CHACHA20_POLY1305`, which is not
   defined (only `TEE_TYPE_CHACHA20` 0xA0000015 and `TEE_TYPE_POLY1305`
   0xA0000020 are).
5. `TEE_TYPE_POLY1305` is given a 128-bit key size; a Poly1305 one-time key
   (r ‖ s, RFC 8439) is 256 bits.
6. `TEE_ALG_AES_POLY1305` appears in the MAC IV table and the references but
   has no identifier.
7. The `TEE_ALG_POLY1305` reference names "RFC 8349" but links RFC 8439.
8. **Feature request: key pairs from the private value alone.** Every
   version from v1.2.1 to v1.4 requires the public value next to the
   private one when populating `TEE_TYPE_ECDSA_KEYPAIR`,
   `TEE_TYPE_ECDH_KEYPAIR` (`TEE_ATTR_ECC_PUBLIC_VALUE_X/Y`),
   `TEE_TYPE_ED25519_KEYPAIR` and `TEE_TYPE_X25519_KEYPAIR`, although
   the public value is determined by the private one and the TEE has the
   arithmetic to compute it. Key formats that carry only the private
   value (PKCS#11 private key objects, which have CKA_VALUE but no point;
   bare RFC 8032 / RFC 7748 private keys) then force each TA to carry its
   own EC implementation: OP-TEE's PKCS#11 TA computes the EC point with
   mbedTLS on import (`create_ec_priv_key_hidden_attributes()`). v1.4
   already allows the equivalent for ML-KEM (`TEE_ATTR_MLKEM_IS_SEED` =
   TRUE with only `TEE_ATTR_MLKEM_SEED`, the rest derived). Request:
   make the public attributes optional for these key pair types, with
   the implementation deriving them, and checking them against the
   private value when they are given (as for ML-KEM). Related, but not
   derivable in general: RSA key pairs require
   `TEE_ATTR_RSA_PUBLIC_EXPONENT`, while a PKCS#11 RSA private key may
   omit it; the TA cannot load such a key.

9. `const` on input buffers is applied inconsistently (found comparing
   prototypes, section 6): the input of `TEE_CipherUpdate`,
   `TEE_CipherDoFinal`, `TEE_AEUpdate`, `TEE_AEEncryptFinal`,
   `TEE_AEDecryptFinal` (also `tag`), `TEE_DigestDoFinal` and
   `TEE_MACComputeFinal` is `void*`, while v1.4 made the same kind of
   input `const void*` in `TEE_MACUpdate`, `TEE_MACCompareFinal`,
   `TEE_DigestUpdate`, `TEE_AEUpdateAAD`, `TEE_AsymmetricEncrypt` and
   `TEE_WriteObjectData`. If the reason is in-place operation, `const` on
   the source is still valid C when the destination aliases it, and
   `TEE_MACComputeFinal` has no output buffer that could. OP-TEE declares
   all of them `const`.
10. `TEE_BigIntAdd()`: `op1` is `const TEE_BigInt *`, `op2` is
    `TEE_BigInt *`; `TEE_BigIntSub`, `TEE_BigIntMul` and the modular
    variants make both operands `const`.
11. `TEE_BigIntInitFMM()` takes `const TEE_BigIntFMM *bigIntFMM`, the
    object it initializes; `TEE_BigIntInitFMMContext()` marks the same
    role `[out]`. The `const` cannot be right.
12. `TEE_DeriveKey()` keeps `[inout] TEE_Attribute* params` although the
    function has no reason to write the parameters; OP-TEE declares them
    `const`.

13. SLH-DSA key generation (Table 5-12, TEE_GenerateKey): "FAST to use
    the F parameter sets optimized for key size" and "SMALL to use the
    S parameter sets optimized for speed" are swapped: in FIPS 205 the
    "f" sets give fast signing and the "s" sets small signatures.
14. Identifiers used but never defined: the key generation text uses
    `TEE_TYPE_SLHDSA`, `TEE_TYPE_NTRU` and `TEE_TYPE_LMOTS` (the type
    table has `TEE_TYPE_SLHDSA_KEYPAIR` etc. and no LM-OTS type),
    `TEE_ATTR_FRODOKEM_PRIVATE_VALUE` / `_PUBLIC_VALUE`, the NTRU key
    values, `TEE_SLHDSA_HBS_ROOT` (the attribute table has
    `TEE_ATTR_SLHDSA_ROOT`), and `TEE_ATTR_SLHDSA_FAST` / `_SMALL` (values
    of `TEE_ATTR_OPTIMIZATION`, named like attributes, with no value).
    Falcon, FrodoKEM and NTRU have object types but no key attributes.
15. `TEE_ATTR_SLHDSA_PUBLIC_SEED` (0xF0000D03) is binary data with
    `TEE_ATTR_FLAG_VALUE` set, as the ML-DSA / ML-KEM keys;
    `TEE_ATTR_SLHDSA_ROOT` (0xC0000B01) is listed as type "Value" while
    its ID bits say protected buffer, which fits binary data.
16. Table 6-11 gives `TEE_ALG_SM4_ECB_PKCS5` (and `TEE_ALG_SM4_CBC_PKCS5`)
    the IV length "16 bytes (enc only)", while ECB takes no IV and Table
    6-6b says "No" for SM4_ECB_PKCS5. "enc only" has no meaning either:
    a CBC decryption needs the IV as much as the encryption. Taken as
    no IV for ECB (an IV is refused like for the other ECB modes) and
    16 bytes both ways for CBC.
17. TEE_CipherDoFinal() for a padded mode: the plaintext length is known
    only after decrypting, while TEE_ERROR_SHORT_BUFFER requires the
    operation to remain unchanged. The spec gives no rule; OP-TEE asks
    for the largest possible plaintext, the ciphertext length minus
    one, so a buffer of the exact plaintext length can be refused.
18. Table 5-9 gives `TEE_TYPE_CHACHA` (no such type; `TEE_TYPE_CHACHA20` is
    meant) the key sizes 80, 128 or 256 bits. ChaCha has no 80-bit key;
    RFC 8439 uses 256 bits, the original ChaCha also 128. OP-TEE: 128 or
    256 for TEE_ALG_CHACHA20, 256 only for TEE_ALG_CHACHA20_POLY1305
    (RFC 8439).
19. TEE_ALG_CHACHA20 takes a 64- or 96-bit nonce as IV but no initial block
    counter, and nothing says where the keystream starts. RFC 8439's own
    example (2.4.2) starts at block 1, as the AEAD does after its key
    block. OP-TEE starts at block 0 (decided 2026-12-02), as libsodium and
    OpenSSL do with a zero counter; with no counter in the IV there is no
    way to resume a stream, e.g. for QUIC header protection.
    OP-TEE extension (2026-12-02, for PKCS#11 CKM_CHACHA20): a 128-bit IV
    is the 32-bit little-endian block counter followed by the 96-bit
    nonce (RFC 8439 state words 12-15, OpenSSL's 16-byte IV). Question
    for GP: specify an initial counter, e.g. this IV form or an
    attribute.
20. ChaCha20-Poly1305 nonce length is not stated; OP-TEE takes the 96-bit
    nonce of RFC 8439 only.
21. Table B-2 lists `ALG_DSA_SHA1`, `ALG_DSA_SHA224` and `ALG_DSA_SHA256`
    (no `TEE_` prefix) among the deprecated identifiers that "SHALL be
    recognized". Defining them would put unprefixed names into every
    TA's name space; OP-TEE does not. Are they meant to be recognized?
22. Table B-5 lists `TEE_PENDING` (TEE Internal API v1.0, deleted in v1.1)
    as a deprecated return code to be recognized, but no v1.2 or later
    text gives its value.
23. The key of `TEE_ALG_HKDF` is stated three ways. Table 6-4a (and v1.3
    Table 6-4) gives object type `TEE_TYPE_HKDF`; the `TEE_DeriveKey`
    parameter table gives "Any Simple Symmetric Key"; Table 5-10, which
    defines the simple symmetric key types, lists `TEE_TYPE_KDF`, which
    has no value anywhere (probably `TEE_TYPE_HKDF`). "Any simple
    symmetric key" cannot pass `TEE_SetOperationKey()` as specified: the
    key is copied into the operation as by `TEE_CopyObjectAttributes1()`,
    whose Table 5-11 allows only the same type. OP-TEE follows Table
    6-4a: a `TEE_TYPE_HKDF` key.
24. Table 5-10 gives the largest HMAC-SHA3 keys as 1024 bits for SHA3-224
    and SHA3-256, 1088 bits for SHA3-384 and 1152 bits for SHA3-512.
    1152 and 1088 bits are the hash block sizes of SHA3-224 and
    SHA3-256; SHA3-384 and SHA3-512 have blocks of 832 and 576 bits. The
    larger sizes look given to the wrong rows: as written, a SHA3-224 or
    SHA3-256 key between 1024 bits and the block is refused, although
    it is a valid HMAC key that HMAC uses as it is (only keys longer
    than the block are hashed), so a caller cannot shorten it first.
    OP-TEE takes SHA3-224 and SHA3-256 keys up to their block size, an
    implementation-defined extension (section 10).
25. The digest of EdDSA with a pre-hash. Table 6-8: with
    `TEE_ATTR_EDDSA_PREHASH` a=1, b=0 "the digest parameter is the
    pre-hashed message" (Ed25519ph, Ed448ph), and sections 6.7.2 and 6.7.3
    (sign and verify) say the
    implementation "SHALL accept a digestLen of 64, and MAY accept other
    values". What another length means is not said: a TA cannot rely on
    it, and the MAY invites implementations that hash the digest again,
    as OP-TEE did (section 11), giving signatures of something else.
    Suggest: the digest SHALL be the 64-byte pre-hash (SHA-512 for
    Ed25519ph, SHAKE256 with 64 bytes of output for Ed448ph, RFC 8032),
    and another length is an error. The v1.2 `TEE_ATTR_ED25519_PH` text
    does not say what the digest is either.
26. ECDSA of a digest of another length. Table B-2 ties
    `TEE_ALG_ECDSA_SHA*` to the digest, not the curve, and 6.7.2 says
    digestLen SHALL be the size of the hash of the algorithm. ECDSA
    itself (FIPS 186-5) signs a value of any length, truncated to the
    size of the curve, and APIs above GP need it: PKCS#11 `CKM_ECDSA`
    signs data of any length, fixed before its length is known. Suggest
    an algorithm for ECDSA of a digest of any length (as `TEE_ALG_RSA_NOPAD`
    is raw RSA), or allowing any digestLen with the truncation of FIPS
    186-5. OP-TEE accepts any length with any `TEE_ALG_ECDSA_SHA*`, as its
    mbedTLS backend always did (branch `ecdsa-any-curve`, which also
    stops the LibTomCrypt backend from pairing each NIST curve with one
    hash, the v1.1 meaning of the identifiers).
27. SLH-DSA key size: table 5-9 gives `TEE_TYPE_SLHDSA` sizes 128, 192
    or 256; key generation (table 5-12) says keySize SHALL be 0.
28. `TEE_ATTR_SLHDSA_FAST` / `_SMALL` descriptions are swapped: F is "optimized
    for key size" and S "for speed" in the text, but in FIPS 205 f signs
    fast and s gives small signatures (key sizes do not differ).
29. `TEE_TYPE_SLHDSA_KEYPAIR` (0xA1000052) has no attribute list and no
    private-key attributes exist (SK.seed, SK.prf): a key pair cannot be
    populated, stored or exported as written.
30. `TEE_ATTR_SLHDSA_ROOT` (0xC0000B01) is Protected though PK.root is part
    of the public key; it and `TEE_ATTR_SLHDSA_PUBLIC_SEED` (0xF0000D03)
    are Value attributes holding binary data (compare defect on PQC
    attribute flag bits in gp-api-design.md).
31. Key generation of SLH-DSA names `TEE_SLHDSA_HBS_ROOT`, an identifier
    defined nowhere else, for `TEE_ATTR_SLHDSA_ROOT`.

## 3. Proposed path to v1.4 in OP-TEE

Each as its own series, smallest and most self-contained first:

1. **Constants and properties** (small): `TEE_ATTR_RSA_OAEP_MGF_HASH` new
   value (accept both), `TEE_MAX_RETAINED_DATA`, the new cryptography
   properties (false except crystals), `gpd.tee.name`, the missing
   storage / flag / error constants after sorting which are really new.
2. **Panic masking and `_PS` functions** (medium): `TEE_MaskPanics()`,
   `TEE_PANIC_*`, `gpd.tee.maskState`, the 11 `_PS` wrappers; libutee mostly,
   plus syscalls that today panic the TA where the spec now allows an error.
   xtest coverage per function.
3. **ChaCha20 / Poly1305 / ChaCha20-Poly1305** (medium): LibTomCrypt and
   mbedTLS both have them; needed if Table 6-4a is taken at its word.
   Done 2026-12-02 as PR 7g (branch `gp14-chacha20-poly1305`).
4. **RSA up to 8192** (medium, mostly configuration and memory): bignum size,
   heap, test vectors; a decision for platforms with small heaps.
   Key generation cost (2026-12-02): on QEMU v8 OP-TEE's RNG is not the
   bottleneck. The vexpress-qemu_armv8a build uses the software Fortuna
   PRNG (CFG_WITH_SOFTWARE_PRNG=y, no SMCCC TRNG; that is set for Juno
   only), seeded at boot by the weak plat_init_soft_prng() from the
   system time (the insecure default) plus interrupt timing events. The
   QEMU virtio-rng-pci device (/dev/urandom backed) is a normal world
   device used by Linux only; OP-TEE has no path to it. RSA generation
   time is the prime search in bignum arithmetic under TCG emulation,
   growing roughly with the fourth power of the size, so 8192 bits is
   about 16 times 4096 on average, with a large spread. Plan: test 6144
   / 7680 / 8192 with imported fixed keys (sign, verify, encrypt,
   decrypt) and at most one generation, outside the default runs.
   Recorded only; the RNG seeding is handled in the separate RNG track.
   Done 2026-12-02 as PR 7f (branch `gp14-rsa-8192`): default
   CFG_CORE_BIGNUM_MAX_BITS 8192, after fixing libtomcrypt to allocate
   key bignums by the key size; vectors at levels 0 / 1, generation at
   level 12. Measured: 4096-bit generation 5-23 s on QEMU v8.
5. **Padded CBC modes** (small). Done 2026-12-02: PR 7c, and PKCS#11 CKM_AES_CBC_PAD as PR 7d.
6. **Path identity and implementation stack properties** (large, design
   first): CBOR/CDDL encoders, what OP-TEE can truthfully report about the
   client path (kernel <-> TEE interface; overlaps the C_LoginUser idea).
   Implementation stack: minimal form done 2026-12-03 as PR 7i (one item
   for OP-TEE); measured layers from the TF-A Event Log and attestation
   are open for discussion, docs/gp-implementation-stack.md. Client path:
   minimal form done 2026-12-07 as PR 7r (section 13).
7. **SLH-DSA** (medium, once a PQCP slhdsa implementation is chosen), then
   LMS / XMSS verification. SLH-DSA done 2026-12-06 (slh-dsa-survey.md).
7b. **FrodoKEM** (optional, `TEE_ALG_FRODOKEM`): post-work, not planned
   unless asked for (decided 2026-12-06). Not selected by NIST, but in
   ISO/IEC 18033-2 Amd 2, BSI TR-02102-1 and the ENISA EUCC draft. Code
   if needed: Microsoft PQCrypto-LWEKE (github.com/microsoft/PQCrypto-LWEKE,
   MIT, the submitters' implementation); liboqs carries a copy.
8. **`TEE_OpenRemoteTASession`**: report as not supported unless a remote
   TEE transport exists.
8b. **Peripheral and Event APIs**: optional; not supported (decided
   2026-12-03, section 4), nothing to implement.
9. Bump `TEE_CORE_API_MINOR_VERSION` to 4 only once the SHALL items are in.
   Done 2026-12-03 as PR 7j, see section 7.

Items 1, 2 and 5 are the cheapest way to a large part of the delta.

Status 2026-12-01: item 1 is done as PR 7 of the upstreaming plan
(branch `gp14-constants`), extended to every identifier v1.4 defines,
the post-quantum ones included, so that the PQC series only adds
implementations: the OAEP MGF1 hash in its v1.4 value form (v1.3.1 form
kept as `__OPTEE_ATTR_RSA_OAEP_MGF_HASH`), the missing v1.2 / v1.3
constants, the v1.4 identifiers and `TEE_PANIC_*` codes,
`TEE_DATA_MAX_POSITION_LONG` (0xFFFFFFFF) and `TEE_MAX_RETAINED_DATA`
(32), the explicit classification of the post-quantum attributes with
defective flag bits, the v1.4 cryptography properties, and the const
buffer of `TEE_CheckMemoryAccessRights()` (with const libutils heap
checks, not a cast). Left for later: the Event API socket types (no
Event API), `gpd.tee.name`, the v1.2 curve family properties.
`gpd.tee.name` and the curve family properties done 2026-12-02 as PR 7e
(branch `gp14-tee-name-props`), with the missing Table 6-14 curve
identifiers.

Item 2 done 2026-12-01 as PR 7b (branch `gp14-panic-masking`):
`TEE_MaskPanics()` and `gpd.tee.maskState` (per TA instance, in
libutee), the 11 `_PS` functions, and `TEE_ERROR_INVALID_PUBLIC_KEY` from
key derivation. Reading of the tables: a single entry spanning both
columns applies masked and not masked; `TEE_PANIC_*` codes are returned
only when masked (the `TEE_MaskPanics()` text), `TEE_ERROR_*` codes in
`_PS` tables always. Mapped only where libutee or the system call tells
the condition apart; anything else still panics, which the spec allows
("SHOULD return an error where specified"). Optional and not done:
masked `TEE_PANIC_*` returns from the `TEE_Result` functions. Done
2026-12-03 for the asymmetric operations (PR 7l: sign, verify,
encrypt, decrypt; KEM in the PQC series), for the conditions the core
reports distinctly (illegal parameter, unsupported algorithm); digest,
cipher, MAC and AE functions not yet.

## 4. Version history: v1.2.1, v1.3, v1.3.1, v1.4

Added 2026-11-30 from the four spec texts (pdftotext -layout) with a
mechanical comparison of every `TEE_* 0x........` pair on one line
against libutee (scripts/gp-compare/gpconst.py). Pairs split over lines are not
seen, so "absent in a version" was checked by hand before being used.

Value changes across versions:

| Identifier | v1.2.1 | v1.3 | v1.3.1 | v1.4 | OP-TEE |
|---|---|---|---|---|---|
| `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA1` | 0x70212930 | 0x7020B930 | 0x7020B930 | 0x7020B930 | 0x70212930 |
| `TEE_ATTR_RSA_OAEP_MGF_HASH` | - | - | 0xD0000931 (new) | 0xF0000931, 0xD0000931 deprecated | 0xD0000931 |
| `TEE_ATTR_ED25519_PH` 0xF0000543 | yes | deprecated for `TEE_ATTR_EDDSA_PREHASH` 0xF0000004 | same | same | 0xF0000004: matches |
| `TEE_DATA_MAX_POSITION` | 0xFFFFFFFF | same | same | deprecated, `TEE_DATA_MAX_POSITION_LONG` (implementation defined) added | old only |

Identifiers older than v1.4 that libutee lacks (the v1.3.1 gap that
OP-TEE's reported version 1.3.1 hides):

| Since | Identifiers | Weight |
|---|---|---|
| v1.2 | Peripheral and Event API: `TEE_PERIPHERAL_*`, `TEE_EVENT_TYPE_*` (40) | whole API (Annex D in v1.4), not implemented in OP-TEE |
| v1.2 | `TEE_DATA_FLAG_EXCLUSIVE` | deprecated alias of `TEE_DATA_FLAG_OVERWRITE` (0x400): one define |
| v1.2 | `TEE_ATTR_SM2_KEP_CONFIRMATION_IN/OUT` | SM2 key exchange confirmation, OP-TEE has SM2 KEP |
| v1.3 | `TEE_ATTR_ED448_PUBLIC_VALUE` 0xD0000002, `TEE_ATTR_ED448_PRIVATE_VALUE` 0xC0000003 | added with Ed448 (section 11) |
| v1.3 | `TEE_ATTR_ECC_EPHEMERAL_PUBLIC_VALUE_X/Y` | ECC ephemeral key attributes |
| v1.3 | `TEE_STORAGE_PERSO`, `TEE_STORAGE_PROTECTED` | storage IDs |
| v1.3 | `TEE_*_ILLEGAL_VALUE` (attribute, data flag, usage, peripheral) | constants only |

Everything else in the "missing" list is new in v1.4: the PQC families
beyond ML-KEM / ML-DSA, ChaCha20 / Poly1305, the padded CBC modes,
`TEE_ALG_NONE`, `TEE_PANIC_*` (21), `TEE_ERROR_DATA_TO_WRITE`,
`TEE_MEMORY_ACCESS_INVALID`, `TEE_ATTR_HASH_TYPE`,
`TEE_ATTR_OPTIMIZATION` and the socket event types.

Consequences for the plan in section 3:
- item 1 also covers the v1.3 constants above and `TEE_DATA_MAX_POSITION_LONG`;
- PSS-SHA1: keep 0x70212930 (existing TAs), report the v1.3 change to GP;
  accepting 0x7020B930 as an alias is possible but would bless the typo;
- the Peripheral and Event API is the one large pre-v1.4 gap. Checked
  2026-12-03 against v1.4, it is optional and OP-TEE does not support it
  (decided):
  - §2.6: "In this specification, the Peripheral API and Event API are
    optional"; other specifications may make them mandatory (TEE TUI
    Low-level API, TEE TUI Biometrics);
  - §9: optional, but implementing one requires the other;
  - §3.1.3: a Trusted OS supporting them SHALL define
    `TEE_CORE_API_EVENT`, and every Event / Peripheral declaration is
    under `#if defined(TEE_CORE_API_EVENT)`. OP-TEE does not define it,
    so a TA detects the absence at build time;
  - the rest of the specification is conditional on it: cancellation
    inserts `TEE_Event_ClientCancel` only "if the Peripheral and Event
    APIs are present" (§4); `gpd.tee.event.maxSources` is absent, so a
    property query gives `TEE_ERROR_ITEM_NOT_FOUND`.

  No code change. The use cases (a one-shot timer in an event loop,
  I2C / UART access from a TA) have no user in OP-TEE today; timeouts
  are covered by `TEE_Wait()`. Peripheral access would need per-platform
  driver plumbing and a policy for which TA owns which peripheral, best
  designed around a real user such as a trusted UI. The socket event
  types (`TEE_EVENT_TYPE_*`) stay undefined with the API.

## 5. RSA-OAEP MGF1 hash: the v1.3.1 change and OP-TEE today

v1.3.1 revision history: "TEE_ALG_RSAES_PKCS1_OAEP_MGF1_xxx (section
6.7.1 and Table 6-15): Added "attribute" parameter to better support
the dual digests. Clarified use of the algorithm without that
additional parameter." Section 6.7.1 (v1.3.1, same in v1.4):
- `xxx` is the OAEP hash. Before v1.3.1 it was implementation specific
  whether it applied to OAEP, MGF1 or both.
- `TEE_ATTR_RSA_OAEP_MGF_HASH` (optional) selects the MGF1 hash, a
  `TEE_MODE_DIGEST` algorithm ID. Without it the MGF1 hash is
  implementation defined, so older behaviour can be kept.
- MGF1 SHALL support SHA-1, SHA-256, SHA-384 and SHA-512, others are
  optional; an unsupported one (or combination) is
  TEE_ERROR_NOT_SUPPORTED.
- SHA-3 OAEP variants became optional (mandatory before v1.3.1).

v1.3.1 lists the attribute as 0xD0000931 "Ref" with format "int": a
buffer ID carrying an integer. v1.4 resolves this as an integer value
attribute, 0xF0000931, and deprecates 0xD0000931.

OP-TEE (since 86ee543b2, 2024) implements the v1.3.1 form: a 4-byte
buffer holding the algorithm ID, default MGF1 hash = the OAEP hash,
passed through to LibTomCrypt and the drivers. So a different MGF1 hash
works today; the v1.4 work only adds 0xF0000931 (value a = algorithm)
next to it.

Bug found on the way (also in upstream master,
`syscall_asymm_operate()`): the parameter loop `break`s as soon as it
finds `TEE_ATTR_RSA_OAEP_LABEL`, so a `TEE_ATTR_RSA_OAEP_MGF_HASH`
after the label is silently ignored and the default MGF1 hash used: the
operation succeeds with the wrong MGF1 hash, and the result does not
interoperate. xtest 4006 passes the MGF hash only alone, never with a
label. Fix: scan all parameters; own commit with an xtest case (label
followed by MGF hash), independent of v1.4.

**Fixed 2026-11-30:** optee_os `core: tee: honour the OAEP MGF1 hash
after the label` (`break` -> `continue`; Fixes: 999b69d0b142, which
added the MGF hash parsing after the label's early `break` of 2014),
optee_test `xtest: regression 4006: pass the OAEP MGF1 hash after the
label` (decrypts the OAEP-SHA256 / MGF1-SHA1 vectors again with an
empty label first). Without the fix the new check fails with
TEEC_ERROR_BAD_PARAMETERS (wrong MGF1 hash, padding check fails); with
it the whole 40xx series passes on v8 and v7 (35 cases, 27961 subtests
each, 0 failed). Both cherry-pick cleanly onto upstream master.


## 6. Function prototypes and types: v1.3.1 to v1.4 (2026-12-01)

Question: does OP-TEE need a v1.3.1 compatibility mode, as it has one
for v1.1 (`__OPTEE_CORE_API_COMPAT_1_1`, where sizes changed from
`uint32_t` to `size_t`), or is "v1.4 constants in the headers, old values
translated in the core" enough?

Method: every `TEE_*` prototype extracted from the v1.3.1 and v1.4 texts
(scripts/gp-compare/gpproto.py: parameter annotations and names dropped, types
compared), every `typedef struct/union/enum` compared with brace
matching (scripts/gp-compare/gpstructs.py), then v1.4 compared with OP-TEE's
`tee_internal_api.h` (origin/master 2026-12-01). Parser misses (page
breaks inside a prototype, `void *TEE_Malloc` style) checked by hand.

Result v1.3.1 -> v1.4:
- **No function changed its signature** except by adding `const` to
  pointer parameters (63 functions: BigInt operands, input buffers,
  attribute arrays, object IDs). Adding `const` to a parameter is source
  compatible for callers and does not change the ABI.
- **No type changed**: `TEE_Param`, `TEE_Attribute`, `TEE_ObjectInfo`,
  `TEE_OperationInfo`, `TEE_OperationInfoMultiple`,
  `TEE_OperationInfoKey`, `TEE_Time`, `TEE_Identity`, `TEE_UUID` and the
  Event / Peripheral structures are identical. The opaque handles are
  now `struct <ImplNamespace>_TEE_xxxHandle*` instead of
  `struct __TEE_xxxHandle*` (names with `__` are reserved for the C
  implementation); the name is implementation defined, so OP-TEE's
  `__TEE_ObjectHandle` etc. stay valid.
- New functions only: the 11 `_PS` variants, `TEE_MaskPanics()`,
  `TEE_OpenRemoteTASession()`, `TEE_EncapsulateKey()` /
  `TEE_DecapsulateKey()`.
- Renumbered or deprecated constants: section 4
  (`TEE_ATTR_RSA_OAEP_MGF_HASH`, `TEE_DATA_MAX_POSITION`, the PSS-SHA1
  typo).

v1.4 against OP-TEE's header:
- missing: the new functions above (Encapsulate / Decapsulate are on the
  `pqc` branches) and the Event and Peripheral APIs (pre-v1.4,
  optional, not supported; section 4);
- `const`: OP-TEE already has `const` wherever v1.4 has it, except
  `TEE_CheckMemoryAccessRights(uint32_t, const void *, size_t)`; in the
  other direction OP-TEE is stricter than v1.4 (defects 9, 10, 12; for
  `TEE_BigIntInitFMM` OP-TEE correctly has no `const`, defect 11);
- small, compatible differences: `TEE_BigIntConvertToOctetString()`
  takes `uint8_t *buffer` in OP-TEE, `void*` since v1.3.1;
  `TEE_MemFill(void *, uint32_t x, size_t)` in OP-TEE, `uint8_t x` in
  v1.4 (the same call after integer promotion);
  `TEE_AllocateTransientObject()` uses `TEE_ObjectType`, a `uint32_t`.

**Decision: no v1.3.1 compatibility mode.** Nothing in the v1.3.1 ->
v1.4 delta changes a type or an ABI, so a TA written for v1.3.1 builds
and runs against v1.4 headers unchanged. The design rule for the
remaining differences, which are all constants:
1. the headers define the v1.4 values;
2. a value that v1.4 renumbers or replaces keeps a compatibility name
   (`__OPTEE_ALG_*` / `__OPTEE_ATTR_*` style, as for the existing
   renumbered algorithms) and the core translates it to the v1.4 value,
   unconditionally, as translate_compat_algo() does today; for
   `TEE_ATTR_RSA_OAEP_MGF_HASH` both the v1.3.1 reference form
   (0xD0000931) and the v1.4 value form (0xF0000931) are accepted;
3. identifiers v1.4 only deprecates stay defined with their value;
4. the PSS-SHA1 value stays 0x70212930 (section 4).
The existing `__OPTEE_CORE_API_COMPAT_1_1` stays as it is.

Header adjustments that come with it, all source compatible:
`const` for `TEE_CheckMemoryAccessRights()`, and optionally `void *` for
`TEE_BigIntConvertToOctetString()` and `uint8_t x` for `TEE_MemFill()`.

## 7. Claiming v1.4: the final check (2026-12-03)

Before the version bump, everything v1.4 declares was compared with the
`pqc` headers, and the older texts (v1.2.1, v1.3, v1.3.1) with each
other, to see which versions a TA may require.

Functions: of the v1.4 prototypes, only `TEE_OpenRemoteTASession()` was
missing outside the optional Event and Peripheral APIs. Added: a session
in this TEE for `NULL` or "optee-tz", `TEE_ERROR_ITEM_NOT_FOUND` for any
other name (no transport to another TEE), `TEE_ERROR_BAD_FORMAT` for a
name that is not valid UTF-8.

Older versions (scripts/gp-compare, v1.2.1 -> v1.3 -> v1.3.1):
- structures: all 18 identical;
- functions: `TEE_DigestExtract()` new in v1.3; `TEE_SeekObjectData()`
  offset `size_t` in v1.2.1, `intmax_t` since v1.3 (source compatible:
  a v1.2 caller's argument converts); `TEE_MemMove()` annotations only;
- constant values: only the PSS-SHA1 typo (defect 1, OP-TEE keeps
  0x70212930) and `TEE_ATTR_RSA_OAEP_MGF_HASH` (section 5) differ.

So TAs may now require v1.2, v1.2.1, v1.3, v1.3.1 or v1.4
(`TEE_CORE_API_REQUIRED_*_VERSION`), besides v1.1 as before; until now
requiring anything but v1.1, including the version OP-TEE implemented,
failed to build. For v1.3.1, `TEE_ATTR_RSA_OAEP_MGF_HASH` keeps its
v1.3.1 value 0xD0000931 (the core accepts both forms).

Annex B (deprecated items, which "SHALL be recognized ... until removed
from the specification"); missing in OP-TEE and added:
- `TEE_TYPE_CORRUPTED` (B-1);
- `TEE_ALG_DSA_2048_SHA224`, `TEE_ALG_DSA_2048_SHA256`,
  `TEE_ALG_DSA_3072_SHA256`, `TEE_ALG_ECDSA`, the
  `TEE_ALG_ECDH_[NIST_]Pxxx_DERIVE_SHARED_SECRET` names (B-2), with the
  values of their replacements as the table recommends;
- `TEE_ATTR_ED25519_CTX` (= `TEE_ATTR_EDDSA_CTX`) and
  `TEE_ATTR_ED25519_PH` (0xF0000543, the v1.2 prehash flag; the core
  now accepts it, any non-zero value selecting Ed25519ph) (B-4);
- `TEE_ERROR_OLD_VERSION` (= `TEE_ERROR_UNSUPPORTED_VERSION`) (B-5).
Not added: the unprefixed `ALG_DSA_*` names (defect 21) and
`TEE_PENDING` (defect 22). Deprecated functions, object types and
operation states were all present.

Properties: v1.3 replaced `gpd.tee.trustedStorage.antiRollback.
protectionLevel` with a property per Trusted Storage Space
(`private` / `perso` / `protected` `.rollbackProtection`); OP-TEE had
only the deprecated one, and not the older deprecated
`rollbackDetection.protectionLevel` either. Added:
`private.rollbackProtection` and `rollbackDetection.protectionLevel`,
both with the existing level (1000 with the RPMB FS, else 100); OP-TEE
has no perso or protected storage, so those stay absent. Every other
v1.4 implementation property is reported (in the core, or in libutee:
`internalCore.version`, `arith.maxBigIntSize`, `maskState`), except
`gpd.tee.event.maxSources` (Event API, not supported).

Version: `TEE_CORE_API_MINOR_VERSION` 4, maintenance 0, compound
`TEE_CORE_API_1_4` (was `TEE_CORE_API_1_3_1`); `gpd.tee.internalCore.
version` 0x01040000.

`gpd.tee.apiversion` (deprecated): it reported `CFG_TEE_API_VERSION`,
"GPD-1.1-dev" since 2015 (ab35d7ad1, when the hard-coded "1.0" became
configurable along with the product properties) and never updated, where
the specification describes "Major.Minor". Now built from the version
macros ("1.4") and the option dropped (decided 2026-12-03): the
value states what the code implements, so an override could only
misreport it.


## 8. Identifiers are no longer bit fields (2026-12-03)

GP v1.4 section 6.10.1 (Table 6-11, algorithm identifiers): "Previous
versions of this specification used bit-fields to construct the
algorithm identifier values. Beginning with TEE Internal Core API v1.2,
this is no longer the case, and no special significance is given to the
bit positions within algorithm identifier values." Section 6.10.2
(Table 6-13) says the same of object type values.

OP-TEE still decodes both as bit fields, in
`lib/libutee/include/utee_defines.h`, with an exception list for each
identifier that does not follow the old layout:

| Macro | Decoding | Exceptions so far |
|---|---|---|
| `TEE_ALG_GET_CLASS` | bits 31:28 | 9 (SM2 PKE/KEP, RSASSA PKCS1 v1.5, DES3 CMAC, SM4 XTS, ChaCha20-Poly1305, the two MD5 RSA, ML-DSA, ML-KEM) |
| `TEE_ALG_GET_MAIN_ALG` | bits 7:0 | about 25 (SM2, X25519, X448, Ed25519, ECDSA, HKDF, SHAKE, the PKCS5 padded modes, ChaCha20, Poly1305, ML-DSA, ML-KEM) |
| `TEE_ALG_GET_DIGEST_HASH` | bits 15:12 | SM2_DSA_SM3, which would decode as SHA-512 |
| `TEE_ALG_GET_CHAIN_MODE` | bits 11:8 | none |
| `TEE_ALG_GET_INTERNAL_HASH` | bits 22:20 | none |
| `TEE_ALG_GET_KEY_TYPE` | `0xA0000000` \| main algorithm, `0x01000000` for a private key | inherits the main-algorithm exceptions |

About 100 call sites in core, libutee and the TAs use them. An
identifier outside the old layout does not fail: the masks return a
plausible wrong value, so each new GP identifier has to be checked
against every macro by hand. GP v1.4 gives ML-DSA and ML-KEM identifiers
in the digest class (0x5xxxxxxx), and the PQC series had to add them to
the exception lists; SLH-DSA and later identifiers will need the same.

**Done (2026-12-07), optee_os branch `gp14-alg-decoder`, in `pqc`:**
`__tee_alg_desc()` in utee_defines.h lists the class, main algorithm,
chain mode, digest hash and internal hash of each of the 136 algorithm
identifiers OP-TEE defines (one switch, packed into a 32-bit value); the
macros keep their names and read it, so no call site changes. An
identifier missing from the list decodes as 0 in every field (unknown),
so a value with a plausible bit pattern is refused, not guessed: this
also hardens the decoding of `shdr->algo` in signed TA headers.

The list was generated from the old decoding of every identifier and
compared with it (`harness/tools/alg-decode-compare.py <old> <new>`);
57 identifiers decode differently, all intended:

| Change | Identifiers | Reader impact |
|---|---|---|
| chain mode 0 where none applies | RSA v1.5 / OAEP, DSA, ML-DSA, SLH-DSA, ML-KEM, SHAKE | chain mode is only read on cipher, MAC and AE paths |
| RSASSA-PSS keeps `TEE_CHAIN_MODE_PKCS1_PSS_MGF1` | PSS | xtest 4006 and crypto_perf (upstream and NXP) test for it |
| MGF1 hash of SHA-3 OAEP / PSS: bit 23 was lost to the 3-bit mask (SHA3-256 decoded as SHA-1) | 8 | identifiers only, not implemented |
| `TEE_ALG_ECDSA_SHA3_*` decoded as ECDH with MD5..SHA-224 | 4 | identifiers only |
| ECDSA digest hash is the hash, no longer the GP v1.1 curve of `TEE_ALG_ECDSA_P*` (`ECDSA_SHA256` decoded as SHA-224) | 5 | only reader: crypto_api `algo_is_valid()`, which now lists the curve of each identifier (separate, behaviour-neutral commit before) |
| EdDSA digest hash 0 | Ed25519, Ed448 | no reader |
| unknown: `TEE_ALG_NONE`, `TEE_ALG_ILLEGAL_VALUE`, Falcon, FrodoKEM, NTRU, LMS, LM-OTS, XMSS, XMSS^MT, WOTS+, SHAKE256/192, SHA-256/192 | 12 | no reader; not implemented |

Regression 4036 (host side) checks the identifiers outside the v1.1
layout and that unknown values decode as unknown. QEMU v8 / v7: full
regression 141 / pkcs11 67 clean (before the ECDSA hash change), then
4036, 4006, 4007, 4009, 4016, 4017, 4021 and pkcs11 1025, 1031, 1057
clean with it. The crypto_api change compiles for CAAM (imx-mx8mmevk,
imx-mx6sxsabresd) and ELE (imx-mx93evk), upstream and NXP
lf-6.18.37-2.1.0 (whose crypto_api ecc.c and caam_ecc.c equal upstream
master).

Still open, a separate PR with hardware tests: ECDSA through crypto_api
keeps the GP v1.1 coupling of hash and curve (`ECDSA_SHA256` only on
P-256), unlike the LibTomCrypt path since "ECDSA with any hash on any
curve". Dropping it in `algo_is_valid()` passes new hash / curve pairs
to the backends: ELE falls back to software, STM32 PKA refuses
(`algo_to_pka_cid()`), CAAM / HPRE / Versal / SE050 / ASU untested.
Boards available for testing: IMX93EVK (ELE), i.MX 6SoloX (CAAM); test
upstream optee_os on them. Upstream ELE also needs
`CFG_CRYPTO_DRV_ECC` / `CFG_CRYPTO_DRV_ACIPHER` with
`CFG_IMX_ELE_ECC_DRV=y` (link error otherwise); NXP's ele/crypto.mk
forces them.

Object types (Table 6-13) are not decoded as bit fields anywhere except
`TEE_ALG_GET_KEY_TYPE()`, which builds the key type from the main
algorithm (unchanged).

### Found on the way: TEE_ALG_HKDF was not usable (fixed)

GP v1.3 (February 2021, "Added TEE_ALG_HKDF to support key derivation
operations") added `TEE_ALG_HKDF` (0x80000047, RFC 5869) with the key
object type `TEE_TYPE_HKDF` (0xA000004A, up to 1152 bits); in v1.4 it is
in Table 6-4a, the algorithms that SHALL be supported. The hash comes in
`TEE_ATTR_HKDF_HASH_ALGORITHM` as a digest algorithm identifier
(SHA-256 if absent), the output length in `TEE_ATTR_KDF_KEY_SIZE` (the
maximum size of the derived key object if absent). OP-TEE defined the
identifiers in 2022 (b93c7dff4 "GP131: Update HKDF defines") and claims
v1.3.1, but a TA could not use the algorithm:

1. `TEE_AllocateOperation()` had no case for it:
   `TEE_ERROR_NOT_SUPPORTED`; so did `TEE_IsAlgorithmSupported()`.
2. libutee derived the key type from the identifier's bits: 0xA00000C0,
   neither `TEE_TYPE_HKDF` nor the extension's `TEE_TYPE_HKDF_IKM`.
3. The core had no `TEE_TYPE_HKDF` object type, and asked for a
   `TEE_TYPE_HKDF_IKM` key.
4. The core passed the hash as the full digest identifier
   (`TEE_ALG_SHA256` by default) to `tee_cryp_hkdf()`, which takes the
   main hash of the extension identifiers and built an HMAC identifier
   from it: the derivation could not have worked.
5. The output length was required.

No test used it. Fixed on branch `gp-hkdf` (optee_os a5f85b47f,
cd502824e, 46be19a9e; regression 8003 with the RFC 5869 vectors),
following Table 6-4a for the key type (defect 23).

`TEE_TYPE_HKDF_IKM` and `TEE_ALG_HKDF_<hash>_DERIVE_KEY` are OP-TEE's
own HKDF from 2014 (cdb198a7d), before GP had one. In OP-TEE only
regression 8001 uses them; outside, Rockchip's `rk_tee_user` TA crypto
library and the Apache Teaclave TrustZone SDK Rust bindings
(`optee-utee-sys`), and optee_docs describes them. They are marked
deprecated (27c470168) with the GP equivalent of each identifier and
keep working; removal is for the maintainers to decide. GP has no
Concat KDF or PBKDF2, so those extensions stay.

## 9. AES-CCM nonce and payload lengths in the core (2026-12-03)

Found while adding `CKM_AES_CCM` to the PKCS#11 TA; from reading
`core/lib/libtomcrypt/ccm.c` and libtomcrypt's `ccm_add_nonce()`, not
reproduced by a test.

GP v1.4 `TEE_AEInit()` (6.6.1): "The nonce length is not compatible with
the length required by the algorithm" gives `TEE_PANIC_BAD_IV` when
panics are masked, else a panic. For CCM (RFC 3610) the nonce takes
15 - L bytes, where L bytes hold the payload length, so a 13-byte nonce
allows payloads below 2^16 and a 12-byte nonce payloads below 2^24.

The core checks only nonce length <= 13. libtomcrypt then sizes L from
the payload length, and when nonce length + L > 15 it **shortens the
nonce** to 15 - L bytes and carries on: a 13-byte nonce with a 64 KiB
payload is used as its first 12 bytes. The result is not the RFC 3610
encryption of the given nonce, other implementations reject the
combination, and the TA gets no error. A nonce below 7 bytes makes L
exceed 8; libtomcrypt fails and the core returns `TEE_ERROR_BAD_STATE`,
which libutee turns into a plain panic, not `TEE_PANIC_BAD_IV`.

Feeding more or less payload than `payloadLen` also fails in libtomcrypt
(`TEE_ERROR_BAD_STATE`, a panic in libutee).

Suggested fix (core, small): in `crypto_aes_ccm_init()` refuse a nonce
outside 7..13 bytes and a payload length that does not fit 15 - nonce
length bytes, with `TEE_ERROR_BAD_PARAMETERS`, and map that in libutee
to `TEE_PANIC_BAD_IV`. The PKCS#11 TA checks both before calling
`TEE_AEInit()`, and counts the payload itself.

**Reproduced and fixed 2026-12-06** (PR 9g of the upstreaming plan). xtest 4034
on OP-TEE master: a 13-byte nonce with a 64 KiB payload is accepted and
the ciphertext equals OpenSSL's under the first 12 bytes of the nonce;
a 12-byte nonce with a 16 MiB payload is accepted too. LibTomCrypt fixed
this upstream in e00b22d93947 ("CCM nonce is 7..13 bytes", July 2026,
`develop` only), which the LibTomCrypt upgrade in `pqc` brings: there
the case fails with `TEE_ERROR_BAD_STATE` (a plain panic) instead. The
core now refuses the combinations in `syscall_authenc_init()`, before
LibTomCrypt or a crypto driver, and libutee answers them with
`TEE_PANIC_BAD_IV` when panics are masked.

## 10. HMAC key sizes: v1.4 drops the minimums (2026-12-04)

Found while adding SHA-3 pseudo-random functions to PKCS#11 HKDF, whose
salt is an HMAC key of any length.

| Key type | v1.3 / v1.3.1 | v1.4 | OP-TEE before | OP-TEE now | Hash block |
|---|---|---|---|---|---|
| HMAC-MD5 | 64-512 | up to 512 | 64-512 | 0-512 | 512 |
| HMAC-SHA1 | 80-512 | up to 512 | 80-512 | 0-512 | 512 |
| HMAC-SHA224 | 112-512 | up to 512 | 112-512 | 0-512 | 512 |
| HMAC-SHA256 | 192-1024 | up to 1024 | 192-1024 | 0-1024 | 512 |
| HMAC-SHA384 | 256-1024 | up to 1024 | 256-1024 | 0-1024 | 1024 |
| HMAC-SHA512 | 256-1024 | up to 1024 | 256-1024 | 0-1024 | 1024 |
| HMAC-SHA3-224 | 192-1024 | up to 1024 | 192-1024 | 0-1152 | 1152 |
| HMAC-SHA3-256 | 256-1024 | up to 1024 | 256-1024 | 0-1088 | 1088 |
| HMAC-SHA3-384 | 256-1024 | up to 1088 | 256-1024 | 0-1088 | 832 |
| HMAC-SHA3-512 | 256-1024 | up to 1152 | 256-1024 | 0-1152 | 576 |

Sizes in bits, multiples of 8. HMAC-SM3 (80-1024) is unchanged in v1.4.
`CFG_HMAC_64_1024_RANGE` (Android VTS) used to make SHA-1 to SHA-512
64-1024; it now only raises the SHA-1 and SHA-224 maximum to 1024.

Branch `gp14-hmac-key-sizes` (on `gp-hkdf`): optee_os `652cbc065`
"core: HMAC key sizes of GP v1.4" (the table, and an empty key passed to
LibTomCrypt as a zero byte, which gives the same MAC: LibTomCrypt
refuses an empty key); optee_test `5e07bf8` regression 4028 (empty,
one-byte and largest SHA-3 keys, MACs from Python hmac) and 4007 with the
new ranges. Defect 24 is the SHA3-224/256 row.

Consequences elsewhere: the PKCS#11 TA's HKDF pads keys up to the
v1.3.1 minimums and refuses SHA3-224/256 keys between 129 bytes and the
block; both can go once this is in. The core PBKDF2 empty-password fix
(`pkcs11-kdf`) is covered by the LibTomCrypt change too, but stays
correct; drop it if this lands first.

## 11. curve448, and the EdDSA prehash input (2026-12-04)

With the LibTomCrypt upgrade (upstreaming PR 9), the core gets X448 and
Ed448 (PR 9b, branch `core-curve448`).

X448 was half there: commit 34ce35b18213 (2023) added the object type,
the derivation path in `tee_svc_cryp.c` and `TEE_MAIN_ALGO_X448`, but
no crypto library implemented it, `TEE_AllocateOperation()` refused the
algorithm, and the key attributes pointed at an `attr_ops[]` index with
no entry (a NULL call had anything populated such a key). Fixed and
implemented; `TEE_ECC_CURVE_448` (0x301, table 6-14) added.

Ed448 follows table 6-8: always a context (empty by default, at most
255 bytes, `TEE_ATTR_EDDSA_CTX`), and `TEE_ATTR_EDDSA_PREHASH` a=1, b=0
selects Ed448ph, where "the digest parameter is the pre-hashed message":
the 64 bytes of SHAKE256 (RFC 8032 5.2). Ed448 gets its own main
algorithm 0x48: its identifier ends in 0x44, X25519's.

The deviation found on the way (now fixed, branch `eddsa-prehash`, see
below): OP-TEE's Ed25519ph did not take the pre-hashed message. It passes the digest parameter to LibTomCrypt's
`ed25519ph_sign()`, which hashes it with SHA-512 itself, and regression
4016 gives it the RFC 8032 7.3 message "abc", not its hash. Table 6-8
says the same for Ed25519ph as for Ed448ph: the digest is the
pre-hashed message (defect 25 asks GP to say it without the MAY).

Fixed to follow the specification, adapting the in-tree callers
(2026-12-05, branch `eddsa-prehash` on master):

- `ta: pkcs11: EdDSA: select Ed25519ph with phFlag`
  (`Fixes: 03e07432b68f`): the PKCS#11 TA passed
  `TEE_ATTR_EDDSA_PREHASH` with a=0, which is no pre-hash, so `CKM_EDDSA`
  with phFlag made Ed25519 / Ed25519ctx signatures; test 1025 only
  verified its own signatures and missed it.
- `core, ta: pkcs11: Ed25519ph takes the pre-hashed message`: the core
  signs the 64-byte digest with the DOM2 prefix of flag 1 and refuses
  other lengths; the TA hashes the data with SHA-512 for phFlag.
- optee_test: 1025 compares the RFC 8032 signatures; 4016 gives the
  SHA-512 of "abc".

A TA that passed the message with the prehash flag now gets
`TEE_ERROR_BAD_PARAMETERS` (a panic), or, for a 64-byte message, a
signature of that message taken as its hash.

For PKCS#11 this is no obstacle: `C_Sign` with Ed448ph takes the
message, so the TA computes the SHAKE256 pre-hash before calling GP.


## 12. ECC curves and the crypto libraries (2026-12-05)

Which curves of GP v1.4 table 6-14 OP-TEE offers depends on what both
crypto libraries can do: the core is built with LibTomCrypt or mbedTLS
(`CFG_CRYPTOLIB_NAME`), and libutee answers `TEE_IsAlgorithmSupported()`
without knowing which, so a generic curve is offered only when both have
it. Curve25519 and curve448 always come from LibTomCrypt.

| GP curve (table 6-14) | Generic | LibTomCrypt (upgrade, develop 1f55ecf7) | mbedTLS 3.6.6 (tree) / 3.6.7 (OP-TEE/optee_os#8304) | OP-TEE core | PKCS#11 TA |
|---|---|---|---|---|---|
| NIST P-192, P-224, P-256, P-384, P-521 | Y | yes | yes | yes | yes (`CKK_EC`) |
| BSI P256r1, P384r1, P512r1 (brainpool) | Y | yes | yes | **yes** (branch `ecc-curves`) | **yes** (`CKK_EC`) |
| BSI P320r1 | Y | yes | **no** | no: left out | no |
| BSI P160r1, P192r1, P224r1 | Y | yes | no | no: below 128-bit security | no |
| BSI P160t1 to P512t1 (twisted) | Y | yes | no | no | no |
| SEC P256k1 (secp256k1) | N | yes | yes | **yes** (branch `ecc-curves`) | **yes** (`CKK_EC`) |
| 25519 | N | Ed25519, X25519 | X25519 only (unused) | from LibTomCrypt | `CKK_EC_EDWARDS`, `CKK_EC_MONTGOMERY` |
| 448 | N | Ed448, X448 | X448 only (unused) | from LibTomCrypt (PR 9b) | `CKK_EC_EDWARDS`, `CKK_EC_MONTGOMERY` |
| SM2 | N | yes | yes | yes (SM2 DSA, PKE, KEP) | no (PKCS#11 has no SM2) |

mbedTLS has never had brainpoolP320r1 or the twisted Brainpool curves,
and #8304 does not add them: P320r1 could only be offered with the
LibTomCrypt backend, which would need a backend-dependent answer in
libutee. Left out (2026-12-05) until someone needs it. mbedTLS has
secp192k1 and secp224k1 too, which GP does not list.

With the curve from the key (ECDSA with any hash, upstreaming PR 9d),
adding a curve both libraries have is a row in each table: the GP curve
to the library curve in the core (`core/lib/libtomcrypt/ecc.c`,
`lib/libmbedtls/core/ecc.c`, sizes in `core/tee/tee_svc_cryp.c`), the
curves libutee reports, and the `CKA_EC_PARAMS` of the PKCS#11 TA (named
curve OID and explicit parameters, `ta/pkcs11/src/processing_ec.c`).

## 13. In-place buffers and the masked codes of the symmetric operations (2026-12-06)

Reading the result tables of the digest, cipher, MAC and AE functions for
the optional masked returns turned up a SHALL that OP-TEE did not meet.
`TEE_CipherUpdate()` (6.4.2): "The buffers srcData and destData SHALL be
completely disjoint or SHALL have equal starting positions. However, if
this instance of the operation needs to write retained data, it is not
possible to perform the operation using the same buffer for input and
output and the operation SHALL return an error if the buffers have the
same starting position." The error is `TEE_ERROR_DATA_TO_WRITE`, in the
tables of `TEE_CipherUpdate()`, `TEE_CipherDoFinal()`, `TEE_AEUpdate()`,
`TEE_AEEncryptFinal()` and `TEE_AEDecryptFinal()`, masked or not.

OP-TEE defined the constant (PR 7) but never returned it. libutee retains
up to one block (two for CTS, XTS and padded decryption) of the block
modes and of AES-CCM; with data retained, the output runs behind the
input, so in place it overwrote input not read yet. Reproduced with
xtest 4035 on `pqc` before the fix: AES-CBC and AES-CCM steps in place
after 8 bytes were retained returned `TEE_SUCCESS` with wrong output,
and the next step found the operation inconsistent and panicked the TA.
Fixed in libutee (PR 7o): `TEE_ERROR_DATA_TO_WRITE` before the operation
changes; the operation then completes with disjoint buffers. In place
without retained data (the stream modes, or block-aligned steps) works
as before.

The masked returns (PR 7p) for the conditions libutee tells apart:

| Code | Condition | Functions |
|---|---|---|
| `TEE_PANIC_CRYPTO_FAILURE` | the back end failed (`TEE_ERROR_GENERIC` from the system call, as for the `_PS` functions) | all TEE_Result functions of the four classes |
| `TEE_PANIC_NOT_DISJOINT` | input and output partly overlap ("assuming the implementation detects this before needing to panic") | cipher update / final, AE update / finals |
| `TEE_PANIC_BAD_INPUT_LENGTH` | a NOPAD cipher input that does not end on a block; an AES-CCM payload longer than given to `TEE_AEInit()` | `TEE_CipherDoFinal()`, AE finals |
| `TEE_PANIC_BAD_AAD_LENGTH` | "the required payload or AAD length is known but has not been provided" (AES-CCM) | AE finals |

The overlap and AES-CCM length checks run only when Panics are masked,
so unmasked behaviour stays exactly as it was (a partial overlap is not
refused; a CCM length error still panics in the core). Not done, as
OP-TEE cannot tell the condition apart: `TEE_PANIC_HARDWARE_FAILURE`
(no back end reports a recoverable hardware failure) and the "input
data exceeds maximum length" rows of the digest and MAC functions (no
limit below `size_t`).

With this, every mandatory item of sections 1 and 7 is in place except
`gpd.client.path` / `gpd.client.pathHash` (since added, below); the Event
and Peripheral APIs are optional.

`gpd.client.path` (checked 2026-12-06): Table 4-12 lists it and
`gpd.client.pathHash` ("Since: TEE Internal Core API v1.4") among the
standard Client Properties, with the same standing as
`gpd.client.endian`, which OP-TEE reports; neither is marked optional,
and the hash "SHALL" be at least 256 bits. So v1.4 expects them, as it
expects `gpd.tee.implementationStack` (PR 7i, minimal form). A minimal
form would describe the route OP-TEE knows: a TA client inside this TEE,
or a client in the normal world reached through the OP-TEE driver
(4.6.1: the path from the current TEE to the client EE). Queued
(2026-12-06, after the ID decoder, before the PKCS#11 attribute cache);
the content of the path items is the decision to take first.

**Done (2026-12-07), PR 7r**, in the minimal form chosen: a
`gp_tee_pathItem` for OP-TEE (named as gpd.tee.name), then the client,
from this TEE outwards:

| Client | `gpd.client.path` |
|---|---|
| TA of this TEE | `[ {0:0, 1:"optee-tz"}, {0:0, 1:"<caller UUID>", 2:"optee-tz"} ]` |
| normal world | `[ {0:0, 1:"optee-tz"}, {0:0, 1:"ree"} ]` |
| normal world, `CFG_NS_VIRTUALIZATION` | `[ {0:0, 1:"optee-tz"}, {0:0, 1:"ree"}, {0:0, 1:"ree-guest-<id>", 2:"ree"} ]`: the hypervisor is "ree", the guest's parent |

`gpd.client.pathHash` is its SHA-256. No `layerHash` or certificate: the
core keeps no hash of a loaded TA and knows nothing to vouch for the
normal world. The guest ID is the one the hypervisor gave the guest: it
tells apart the guests running at the same time, but a guest gets a new
one each time it starts, so it is no lasting identity (see section 14
for what that means for secure storage).

Decided against for now: the REE naming itself (an OS name from
tee-supplicant or the driver). It would be a claim the normal world
makes about itself, and would need the OP-TEE message ABI, the Linux
driver and tee-supplicant to change. If wanted later, under a negative
(implementation specific) map key, `{0:0, 1:"ree", -1:"Linux 6.18"}`, so
that `itemName` stays what OP-TEE itself knows.

Question for GP: the order of the list. Table 4-12 says "the path from
the current TEE to the client", which OP-TEE follows; the examples of
4.6.1.1 and 4.6.1.2 list paths from the caller ("TA 1a, Trusted OS 1,
...").

Tests: regression 1049 checks both client kinds byte for byte (a TA
client being os_test calling another instance of itself) and, in the TA,
that the hash is the SHA-256 of the path. QEMU v8 and v7 without
virtualization: 1049, 1006, 1026 pass (path ends at "ree"). Xen 4.20 on
QEMU v8 (`scripts/qemu-xen-run.sh`, `XEN_BOOT=y`, OP-TEE with
`CFG_NS_VIRTUALIZATION`): 1049 and 1006 pass in dom0 (path ends at
"ree-guest-1") and in a domU started from dom0 ("ree-guest-2"), 13
subtests each.

The Xen setup of the build repo needed three fixes here, none in OP-TEE:
buildroot kept a util-linux built without libmount, which broke glib for
the Xen tools (dirclean util-linux, util-linux-libs, libglib2); the run
already has a 9p share; and Linux 7.3 dom0 oopses on an undefined
instruction in `cpu_enable_gcs()` under `-cpu max` (QEMU advertises GCS,
Xen 4.20 does not give it to guests), even with `arm64.nogcs`, so the
Xen run uses `-cpu neoverse-n1`.


## 14. Secure storage is not bound to the normal world guest (2026-12-07)

Found while adding `gpd.client.path` (queue item 7, which names a
virtualized client `ree-guest-<id>` under the hypervisor `ree`).

With `CFG_NS_VIRTUALIZATION`, OP-TEE keeps a partition per normal world
guest: each guest has its own TA instances (its own PKCS#11 TA and
token, for example) and its own tee-supplicant, which keeps the REE FS
secure storage in that guest's file system. The partitions do not reach
the storage keys, though:

- `core/tee/tee_fs_key_manager.c`: SSK = `huk_subkey_derive(HUK_SUBKEY_SSK)`,
  from the hardware unique key alone; TSK = HMAC(SSK, TA UUID); the file
  encryption keys are wrapped with the TSK.
- Nothing in the derivation depends on the guest.

So every guest encrypts the storage of a TA with the same key. Whoever
can read one guest's secure storage files can copy them into another
guest and open them there with the same TA: the persistent objects of a
TA, PKCS#11 token objects included, are as private to a guest as its
file system is. Under Xen, dom0 usually holds the domU disk images, so
dom0 can read and decrypt the secure storage of every domU, and roll it
back to an older copy (the REE FS hash tree only detects that with an
RPMB-anchored root).

The guest ID cannot simply be mixed in: OP-TEE gets it from the
hypervisor at VM creation (`OPTEE_SMC_VM_CREATED`, the Xen domain ID + 1
in the QEMU setup) and a guest gets a new one each time it is started, so
storage bound to it would be lost on every restart. Binding needs an
identity of the VM that lasts across restarts, given by the hypervisor
(Xen has a domain UUID), and passed at VM creation: a change to the
OP-TEE SMC ABI and to Xen's OP-TEE mediator, so a discussion with both
projects first. Until then, a product that runs OP-TEE under a
hypervisor and wants per-guest secrets has to rely on the hypervisor
keeping the guests' storage apart, or keep secrets in one guest only.

Not checked yet: how RPMB secure storage behaves with several guests
(one RPMB device, a tee-supplicant per guest). `gpd.client.path` itself
is unaffected: it reports the guest ID only to tell apart the guests
running at the same time, and its comment and commit message say it is
no lasting identity.
