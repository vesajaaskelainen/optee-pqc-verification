# Questions for the OASIS PKCS#11 TC

Collected while implementing ML-DSA / ML-KEM in the OP-TEE PKCS#11 TA and
reviewing the TA against PKCS#11 v3.2 (pkcs11-spec-v3.2-os, 2026-06-03).
Each was checked against the v3.3 working draft (oasis-tcs/pkcs11 master,
b5ecd25); "3.3: unchanged" means the draft has the same text. To be sent
together once the conformance review is complete.

1. **C_DecapsulateKey return values (§5.18.9).** The list has
   `CKR_UNWRAPPING_KEY_HANDLE_INVALID`, `CKR_UNWRAPPING_KEY_SIZE_RANGE`,
   `CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT`, `CKR_WRAPPED_KEY_INVALID` and
   `CKR_WRAPPED_KEY_LEN_RANGE`, which §3 says "can only be returned by
   C_UnwrapKey", and lacks `CKR_KEY_HANDLE_INVALID`,
   `CKR_KEY_TYPE_INCONSISTENT` and `CKR_KEY_FUNCTION_NOT_PERMITTED`. Which
   codes should a token return for an invalid private key handle, a key of
   the wrong type, a key without `CKA_DECAPSULATE`, and a ciphertext of the
   wrong length? (`CKR_ENCRYPTED_DATA_LEN_RANGE` would fit the last by its
   §3 definition.) 3.3: unchanged.
2. **C_EncapsulateKey and `CKA_ENCAPSULATE`.** The function requires the
   attribute to be CK_TRUE, but `CKR_KEY_FUNCTION_NOT_PERMITTED` is not in
   its return values. Which code is intended? 3.3: unchanged.
3. **`CKA_PUBLIC_CRC64_VALUE` footnotes 1, 4, 13** (Tables 27, 29, 37, 38).
   Footnote 1 says it MUST be specified on C_CreateObject; footnote 13 says
   the module generates it (for C_GenerateKeyPair). Must an application
   supply the CRC-64 when it imports a key, or is the token expected to
   compute it (and then check a supplied value)? 3.3: unchanged.
4. **ML-DSA / ML-KEM private key `CKA_VALUE` footnote 1** (Tables 281, 288)
   says CKA_VALUE MUST be specified on C_CreateObject, while the text says
   "At least one of CKA_SEED and CKA_VALUE must be specified". 3.3 removed
   footnote 1 (8658188), so a seed-only key is valid; confirm this applies
   to v3.2 implementations (errata?).
5. **`CKA_COPYABLE`** (Table 19): "Can't be set to TRUE once it is set to
   FALSE", while §4.4 says "Only the CKA_LABEL attribute can be modified
   after the object is created". May C_SetAttributeValue change
   CKA_COPYABLE from TRUE to FALSE?
6. **C_EncapsulateKey with `pCiphertext` NULL.** v3.2 §5.18.8 does not say
   that the function follows §5.2; v3.3 adds it. Confirm the §5.2 behaviour
   (return the length, `CKR_OK`, no key created) applies to v3.2.
7. **`CKA_ENCAPSULATE_TEMPLATE` / `CKA_DECAPSULATE_TEMPLATE`** are defined
   without `CKF_ARRAY_ATTRIBUTE` in the v3.2 header; the 3.3 draft fixes it
   (4c27b62). Will there be a v3.2 errata, and which value should a v3.2
   token use?
8. **Profiles document: "CKA_UNIQUE_IDENTIFIER"** (Baseline Provider,
   attributes) is not an attribute of the specification; presumably
   `CKA_UNIQUE_ID`.
9. **C_LoginUser for tokens with one user per user type.** The Extended
   Provider and Authentication Token profiles require C_LoginUser. What
   should such a token do with a user name: accept any name (as C_Login),
   accept only a configured one, or return `CKR_PIN_INCORRECT`? §5.6.9 has
   no code for an unknown user.
10. **CKA_ALWAYS_AUTHENTICATE and single-call functions (§4.10).** Re-
    authentication is "C_Login with userType set to CKU_CONTEXT_SPECIFIC
    immediately after a cryptographic operation using the key has been
    initiated (e.g. after C_SignInit)", and use means "a cryptographic
    operation such as sign or decrypt". C_DeriveKey, C_UnwrapKey and
    C_DecapsulateKey use a private key in a single call, with no
    initiation step after which to log in (C_Login(CKU_CONTEXT_SPECIFIC)
    without an active operation returns CKR_OPERATION_NOT_INITIALIZED).
    Should a token refuse these functions for such a key
    (CKR_USER_NOT_LOGGED_IN), allow them without re-authentication, or
    accept a context-specific login made before the call? 3.3: unchanged.
    (Found reviewing OP-TEE/optee_os#8172: the OP-TEE TA enforces the
    attribute only on operation steps, so these functions currently skip
    it. Measured with scripts/guest/always-auth-compare.sh: the TA and
    kryoptic 1.5.5 both derive (ECDH) with such a key without
    re-authentication, and both refuse a context-specific login before
    C_DecapsulateKey with CKR_OPERATION_NOT_INITIALIZED, while OpenSC
    pkcs11-tool (master 0a061846d) logs in exactly there, so it cannot
    decapsulate with such a key on either token.)
11. **`CK_SALSA20_CHACHA20_POLY1305_PARAMS.ulNonceLen` in bits or bytes?**
    §6.61.3 (ChaCha20/Poly1305 parameters) says "length of nonce in
    bits", but NSS, OpenSC pkcs11-tool and kryoptic pass bytes (12 for
    the 96-bit nonce), and no erratum or 3.3 draft change addresses it.
    Which is intended? (OP-TEE accepts both, 64/96/192 or 8/12/24, as
    they cannot collide.) The same structure's `ulAADLen` is in bytes;
    CK_CHACHA20_PARAMS uses `ulNonceBits` / `blockCounterBits`, in bits.
12. **ChaCha20 key size units in CK_MECHANISM_INFO.** CKM_CHACHA20_KEY_GEN
    (§6.58.4) and CKM_POLY1305_KEY_GEN give `ulMinKeySize` / `ulMaxKeySize` in
    bytes, while CKM_CHACHA20 (§6.58.5) gives them in bits. Intended, or should
    all be bytes like the other secret-key mechanisms? (OP-TEE follows
    the text: 32 / 32 bytes, CKM_CHACHA20 256 / 256 bits.)
13. **HKDF TLS Token profile: the `pInfo` of the IV labels.** Profiles
    §5.6 asks a provider not to reject CKM_HKDF_DATA for `pInfo`
    "L1,L2,"tls iv",0" and "L1,L2,"tls quic iv",0". TLS 1.3 derives the
    IV with HKDF-Expand-Label (RFC 8446 §7.1), whose `HkdfLabel` is the
    2-byte length, a length-prefixed label with the "tls13 " prefix, and
    a length-prefixed context: `00 0c 08 "tls13 iv" 00` for a 12-byte IV,
    and "tls13 quic iv" for QUIC (RFC 9001 §5.1). The profile bytes have
    neither the label length nor "tls13 " ("tls iv" instead), so a TLS
    stack never sends them. Is the profile meant to describe the
    `HkdfLabel` encoding? (OP-TEE accepts both forms, and from a
    sensitive key only these: expand only, the length matching
    CKA_VALUE_LEN; otherwise CKM_HKDF_DATA needs a readable base key.)
14. **C_FindObjectsInit and sensitive attributes.** §5.7.7 defines the
    match as byte-for-byte on every template attribute. With CKA_VALUE of
    a sensitive or non-extractable key in the template, a search tells
    whether the key has a guessed value, which C_GetAttributeValue() would
    not reveal. Should such an attribute match no object (OP-TEE now does
    so), or should the search return CKR_ATTRIBUTE_SENSITIVE?

15. **SLH-DSA parameter set list (§6.69.1).** The list of
    `CK_SLH_DSA_PARAMETER_SET_TYPE` values ends with
    `CKP_SLH_DSA_SHAKE_256S` twice; the second should be
    `CKP_SLH_DSA_SHAKE_256F` (0xc in pkcs11t.h).
16. **SLH-DSA message size (§6.69.5, Table 289).** SLH-DSA signing reads
    the message twice (FIPS 205 Algorithm 19: the randomizer, then the
    digest), so a token signing `CKM_SLH_DSA` in parts must keep the whole
    message, and a token with bounded memory has a largest message.
    `CK_MECHANISM_INFO` can only give key sizes. Is `CKR_DATA_LEN_RANGE`
    the intended answer above the token's limit, and could the
    specification say that HashSLH-DSA is the mechanism for long data?

17. **CKM_AES_KEY_WRAP unwrap length (§6.16.3).** "The length specified
    in the template must not be less than n-7 bytes, where n is the length
    of the wrapped key." The wrapped key carries the 8-byte integrity
    check value, so with n its length the limit allows cutting 15 bytes,
    more than the at most 7 bytes of zero padding. OP-TEE reads n as the
    length of the unwrapped data (the wrapped length minus 8): CKA_VALUE_LEN
    from n-7 to n, the bytes cut off required to be zeros, else
    CKR_TEMPLATE_INCONSISTENT (or CKR_WRAPPED_KEY_INVALID for nonzero
    bytes). Is that the intent, and which error codes are meant?

18. **Point form flags of Edwards and Montgomery keys (§6.3.1, Table 63).**
    "A Cryptoki library that can perform EC mechanisms must set either or
    both of [CKF_EC_UNCOMPRESS, CKF_EC_COMPRESS] for each EC mechanism",
    but the CKA_EC_POINT of an Edwards key is the RFC 8032 encoding (y and
    the sign of x) and that of a Montgomery key the RFC 7748 u coordinate:
    neither is an X9.62 uncompressed or compressed point. OP-TEE sets
    CKF_EC_COMPRESS for CKM_EC_EDWARDS_KEY_PAIR_GEN, CKM_EDDSA and
    CKM_EC_MONTGOMERY_KEY_PAIR_GEN, as both encodings are compressed forms;
    OpenSC sets no EC flags for its EdDSA and XEdDSA mechanisms. Which
    flags are meant, and does CKF_EC_F_P apply to them?
