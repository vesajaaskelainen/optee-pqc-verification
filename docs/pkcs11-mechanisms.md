# PKCS#11 3.2 mechanisms: offered by the OP-TEE TA, and tested

Generated 2026-12-08 by `scripts/pkcs11-mechanisms.py` from the OASIS
3.2 header `pkcs11t.h`, the 3.2 specification text (both from
OASIS), the TA of `pqc` (optee_os b3990923f,
`ta/pkcs11/src/token_capabilities.c`) and the pkcs11 tests of `pqc`
(optee_test ba5cac8). Regenerate after changing either; the command is
in the script's usage.

- **Offered**: in the token's mechanism list (`C_GetMechanismList`);
  "if X" when the table puts it under `#if X` (`CFG_PKCS11_TA_LEGACY_CRYPTO`
  for MD5, `CFG_PKCS11_TA_RSA_X_509` for raw RSA, both off by default,
  `CFG_PKCS11_TA_ML_DSA` / `ML_KEM` / `SLH_DSA` for the PQC mechanisms,
  which also
  need the core). "known" would be a mechanism the TA has an
  identifier for but does not offer; there is none.
- **Tests**: the pkcs11 xtest cases that use the identifier. A use is not
  coverage of every function and parameter of the mechanism, only a sign
  that a test exercises it.
- The 3.2 header also keeps the historical mechanisms (DES, RC2, CAST,
  IDEA, ...), which the 3.2 text no longer describes; they are listed
  apart at the end.

## Highlights

- 479 mechanisms in `pkcs11t.h`, 350 described in the 3.2 text. The TA
  offers 115 (112 of the 3.2 text, and MD5, MD5-HMAC and general-length
  MD5-HMAC with the legacy crypto option), all used by a test. New since
  2026-12-06: `CKM_AES_KEY_WRAP`, `CKM_AES_KEY_WRAP_KWP` and
  `CKM_AES_KEY_WRAP_PKCS7` (test 1063); since 2026-12-05 the 13 SLH-DSA
  mechanisms (test 1061) and test 1056 for `CKM_RSA_X_509`.
- Families the TA supports with members missing:
  - RSA: the SHA-3 forms (`CKM_SHA3_*_RSA_PKCS[_PSS]`), X9.31, TPM 1.1.
  - EC: `CKM_ECDSA_SHA3_*`, `CKM_ECDH1_COFACTOR_DERIVE`,
    `CKM_ECMQV_DERIVE`, the `CKM_ECDH_*AES_KEY_WRAP` ones,
    `CKM_XEDDSA`.
  - AES: OFB / CFB modes, XCBC-MAC, `CKM_AES_GMAC`, and the
    deprecated `CKM_AES_KEY_WRAP_PAD` (not offered: 3.2 section 6.16.3
    deprecates it; `_KWP` or `_PKCS7` shall be used instead).
  - Each hash family offers the digest, HMAC and general-length HMAC;
    the per-hash `CKM_*_KEY_GEN` (HMAC key generation; the generic
    secret key generation covers it) and `CKM_*_KEY_DERIVATION` are
    missing.
- Not planned: SHA-512/224, SHA-512/256 and SHA-512/t (sections
  6.25-6.27): never seen used, and GP has no algorithm identifiers for
  them, so the core would need OP-TEE ones. LibTomCrypt has /224 and
  /256, not /t. Recorded in pkcs11-3.2-gaps.md.

## Summary by section of the 3.2 specification

| Section | In 3.2 | Offered | Offered without a test |
|---|---|---|---|
| 6.1 RSA | 34 | 17 |  |
| 6.2 DSA | 15 | 0 |  |
| 6.3 Elliptic Curve | 21 | 11 |  |
| 6.4 Diffie-Hellman | 8 | 0 |  |
| 6.5 Extended Triple Diffie-Hellman (x3dh) | 2 | 0 |  |
| 6.6 Double Ratchet | 4 | 0 |  |
| 6.8 Generic secret key | 1 | 1 |  |
| 6.10 AES | 13 | 6 |  |
| 6.11 AES with Counter | 1 | 1 |  |
| 6.12 AES CBC with CipherText Stealing CTS | 1 | 1 |  |
| 6.13 Additional AES Mechanisms | 3 | 2 |  |
| 6.14 AES CMAC | 2 | 2 |  |
| 6.15 AES XTS | 2 | 2 |  |
| 6.16 AES Key Wrap | 4 | 3 |  |
| 6.17 Key derivation by data encryption – DES & AES | 6 | 2 |  |
| 6.18 Double and Triple-length DES | 11 | 0 |  |
| 6.19 Double and Triple-length DES CMAC | 2 | 0 |  |
| 6.20 SHA-1 | 5 | 3 |  |
| 6.21 SHA-224 | 5 | 3 |  |
| 6.22 SHA-256 | 5 | 3 |  |
| 6.23 SHA-384 | 5 | 3 |  |
| 6.24 SHA-512 | 5 | 3 |  |
| 6.25 SHA-512/224 | 5 | 0 |  |
| 6.26 SHA-512/256 | 5 | 0 |  |
| 6.27 SHA-512/t | 5 | 0 |  |
| 6.28 SHA3-224 | 5 | 3 |  |
| 6.29 SHA3-256 | 5 | 3 |  |
| 6.30 SHA3-384 | 5 | 3 |  |
| 6.31 SHA3-512 | 5 | 3 |  |
| 6.32 SHAKE | 2 | 0 |  |
| 6.33 BLAKE2B-160 | 5 | 0 |  |
| 6.34 BLAKE2B-256 | 5 | 0 |  |
| 6.35 BLAKE2B-384 | 5 | 0 |  |
| 6.36 BLAKE2B-512 | 5 | 0 |  |
| 6.37 PKCS #5 and PKCS #5-style password-based encryption (PBE) | 1 | 1 |  |
| 6.38 PKCS #12 password-based encryption/authentication | 3 | 0 |  |
| 6.39 SSL | 7 | 0 |  |
| 6.40 TLS 1.2 Mechanisms | 10 | 0 |  |
| 6.41 WTLS | 6 | 0 |  |
| 6.42 SP800-108 Key Derivation | 3 | 0 |  |
| 6.43 Miscellaneous simple key derivation mechanisms | 6 | 0 |  |
| 6.44 CMS | 1 | 0 |  |
| 6.45 Blowfish | 3 | 0 |  |
| 6.46 Twofish | 3 | 0 |  |
| 6.47 CAMELLIA | 6 | 0 |  |
| 6.48 Key derivation by data encryption - Camellia | 2 | 0 |  |
| 6.49 ARIA | 6 | 0 |  |
| 6.50 Key derivation by data encryption - ARIA | 2 | 0 |  |
| 6.51 SEED | 6 | 0 |  |
| 6.52 Key derivation by data encryption - SEED | 2 | 0 |  |
| 6.53 OTP | 6 | 0 |  |
| 6.54 CT-KIP | 3 | 0 |  |
| 6.55 GOST 28147-89 | 5 | 0 |  |
| 6.56 GOST R 34.11-94 | 2 | 0 |  |
| 6.57 GOST R 34.10-2001 | 5 | 0 |  |
| 6.58 ChaCha20 | 2 | 2 |  |
| 6.59 Salsa20 | 2 | 0 |  |
| 6.60 Poly1305 | 2 | 2 |  |
| 6.61 Chacha20/Poly1305 and Salsa20/Poly1305 Authenticated | 2 | 1 |  |
| 6.62 HKDF Mechanisms | 3 | 3 |  |
| 6.63 NULL Mechanism | 1 | 0 |  |
| 6.64 IKE Mechanisms | 4 | 0 |  |
| 6.65 HSS | 2 | 0 |  |
| 6.66 XMSS and XMSSMT | 4 | 0 |  |
| 6.67 ML-DSA | 13 | 13 |  |
| 6.68 ML-KEM | 2 | 2 |  |
| 6.69 SLH-DSA | 13 | 13 |  |

## Mechanisms of the 3.2 specification

| Section | Mechanism | Offered | Tests (pkcs11) | Note |
|---|---|---|---|---|
| 6.1 RSA | `CKM_RSA_PKCS_KEY_PAIR_GEN` | yes | 1021, 1022, 1023, 1031, 1033, 1034, 1062, 2000 |  |
| 6.1 RSA | `CKM_RSA_PKCS` | yes | 1021, 1023, 1062, 1064 |  |
| 6.1 RSA | `CKM_RSA_9796` | no |  |  |
| 6.1 RSA | `CKM_RSA_X_509` | if CFG_PKCS11_TA_RSA_X_509 | 1056, 1059 |  |
| 6.1 RSA | `CKM_MD2_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_MD5_RSA_PKCS` | if CFG_PKCS11_TA_LEGACY_CRYPTO | 1008, 1021 |  |
| 6.1 RSA | `CKM_SHA1_RSA_PKCS` | yes | 1021 |  |
| 6.1 RSA | `CKM_RIPEMD128_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_RIPEMD160_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_RSA_PKCS_OAEP` | yes | 1023, 1062 |  |
| 6.1 RSA | `CKM_RSA_X9_31_KEY_PAIR_GEN` | no |  |  |
| 6.1 RSA | `CKM_RSA_X9_31` | no |  |  |
| 6.1 RSA | `CKM_SHA1_RSA_X9_31` | no |  |  |
| 6.1 RSA | `CKM_RSA_PKCS_PSS` | yes | 1022 |  |
| 6.1 RSA | `CKM_SHA1_RSA_PKCS_PSS` | yes | 1022 |  |
| 6.1 RSA | `CKM_SHA256_RSA_PKCS` | yes | 1021, 1031, 1062, 2000 |  |
| 6.1 RSA | `CKM_SHA384_RSA_PKCS` | yes | 1021 |  |
| 6.1 RSA | `CKM_SHA512_RSA_PKCS` | yes | 1021 |  |
| 6.1 RSA | `CKM_SHA256_RSA_PKCS_PSS` | yes | 1022, 1062 |  |
| 6.1 RSA | `CKM_SHA384_RSA_PKCS_PSS` | yes | 1022 |  |
| 6.1 RSA | `CKM_SHA512_RSA_PKCS_PSS` | yes | 1022 |  |
| 6.1 RSA | `CKM_SHA224_RSA_PKCS` | yes | 1021 |  |
| 6.1 RSA | `CKM_SHA224_RSA_PKCS_PSS` | yes | 1022 |  |
| 6.1 RSA | `CKM_SHA3_256_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_384_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_512_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_256_RSA_PKCS_PSS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_384_RSA_PKCS_PSS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_512_RSA_PKCS_PSS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_224_RSA_PKCS` | no |  |  |
| 6.1 RSA | `CKM_SHA3_224_RSA_PKCS_PSS` | no |  |  |
| 6.1 RSA | `CKM_RSA_AES_KEY_WRAP` | yes | 1026 |  |
| 6.1 RSA | `CKM_RSA_PKCS_TPM_1_1` | no |  |  |
| 6.1 RSA | `CKM_RSA_PKCS_OAEP_TPM_1_1` | no |  |  |
| 6.2 DSA | `CKM_DSA_KEY_PAIR_GEN` | no |  |  |
| 6.2 DSA | `CKM_DSA` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA1` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA224` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA256` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA384` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA512` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA3_224` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA3_256` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA3_384` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHA3_512` | no |  |  |
| 6.2 DSA | `CKM_DSA_PARAMETER_GEN` | no |  |  |
| 6.2 DSA | `CKM_DSA_PROBABILISTIC_PARAMETER_GEN` | no |  |  |
| 6.2 DSA | `CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN` | no |  |  |
| 6.2 DSA | `CKM_DSA_FIPS_G_GEN` | no |  |  |
| 6.3 Elliptic Curve | `CKM_EC_KEY_PAIR_GEN` | yes | 1019, 1039, 1060, 1064 | = CKM_ECDSA_KEY_PAIR_GEN |
| 6.3 Elliptic Curve | `CKM_ECDSA` | yes | 1019, 1048, 1059, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA1` | yes | 1019, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA224` | yes | 1019, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA256` | yes | 1019, 1039, 1059, 1060, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA384` | yes | 1019, 1059, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA512` | yes | 1019, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDH1_DERIVE` | yes | 1047, 1048, 1055, 1057, 1060, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDH1_COFACTOR_DERIVE` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECMQV_DERIVE` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECDH_AES_KEY_WRAP` | no |  |  |
| 6.3 Elliptic Curve | `CKM_XEDDSA` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA3_224` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA3_256` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA3_384` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECDSA_SHA3_512` | no |  |  |
| 6.3 Elliptic Curve | `CKM_EC_EDWARDS_KEY_PAIR_GEN` | yes | 1025, 1039, 1048, 1058, 1064 |  |
| 6.3 Elliptic Curve | `CKM_EC_MONTGOMERY_KEY_PAIR_GEN` | yes | 1048, 1057, 1064 |  |
| 6.3 Elliptic Curve | `CKM_EDDSA` | yes | 1025, 1039, 1058, 1064 |  |
| 6.3 Elliptic Curve | `CKM_ECDH_X_AES_KEY_WRAP` | no |  |  |
| 6.3 Elliptic Curve | `CKM_ECDH_COF_AES_KEY_WRAP` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_DH_PKCS_KEY_PAIR_GEN` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_DH_PKCS_DERIVE` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_X9_42_DH_KEY_PAIR_GEN` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_X9_42_DH_DERIVE` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_X9_42_DH_HYBRID_DERIVE` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_X9_42_MQV_DERIVE` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_DH_PKCS_PARAMETER_GEN` | no |  |  |
| 6.4 Diffie-Hellman | `CKM_X9_42_DH_PARAMETER_GEN` | no |  |  |
| 6.5 Extended Triple Diffie-Hellman (x3dh) | `CKM_X3DH_INITIALIZE` | no |  |  |
| 6.5 Extended Triple Diffie-Hellman (x3dh) | `CKM_X3DH_RESPOND` | no |  |  |
| 6.6 Double Ratchet | `CKM_X2RATCHET_INITIALIZE` | no |  |  |
| 6.6 Double Ratchet | `CKM_X2RATCHET_RESPOND` | no |  |  |
| 6.6 Double Ratchet | `CKM_X2RATCHET_ENCRYPT` | no |  |  |
| 6.6 Double Ratchet | `CKM_X2RATCHET_DECRYPT` | no |  |  |
| 6.8 Generic secret key | `CKM_GENERIC_SECRET_KEY_GEN` | yes | 1000 |  |
| 6.10 AES | `CKM_AES_KEY_GEN` | yes | 1000, 1001, 1049 |  |
| 6.10 AES | `CKM_AES_ECB` | yes | 1000, 1005, 1017, 1036, 1054 |  |
| 6.10 AES | `CKM_AES_CBC` | yes | 1000, 1005 |  |
| 6.10 AES | `CKM_AES_MAC` | yes | 1042 |  |
| 6.10 AES | `CKM_AES_MAC_GENERAL` | yes | 1042 |  |
| 6.10 AES | `CKM_AES_CBC_PAD` | yes | 1005, 1037 |  |
| 6.10 AES | `CKM_AES_XCBC_MAC` | no |  |  |
| 6.10 AES | `CKM_AES_XCBC_MAC_96` | no |  |  |
| 6.10 AES | `CKM_AES_OFB` | no |  |  |
| 6.10 AES | `CKM_AES_CFB64` | no |  |  |
| 6.10 AES | `CKM_AES_CFB8` | no |  |  |
| 6.10 AES | `CKM_AES_CFB128` | no |  |  |
| 6.10 AES | `CKM_AES_CFB1` | no |  |  |
| 6.11 AES with Counter | `CKM_AES_CTR` | yes | 1000, 1005 |  |
| 6.12 AES CBC with CipherText Stealing CTS | `CKM_AES_CTS` | yes | 1000, 1005, 1043 |  |
| 6.13 Additional AES Mechanisms | `CKM_AES_GCM` | yes | 1000, 1005, 1030 |  |
| 6.13 Additional AES Mechanisms | `CKM_AES_CCM` | yes | 1005, 1045 |  |
| 6.13 Additional AES Mechanisms | `CKM_AES_GMAC` | no |  |  |
| 6.14 AES CMAC | `CKM_AES_CMAC` | yes | 1000 |  |
| 6.14 AES CMAC | `CKM_AES_CMAC_GENERAL` | yes | 1000, 1008 |  |
| 6.15 AES XTS | `CKM_AES_XTS` | yes | 1044 |  |
| 6.15 AES XTS | `CKM_AES_XTS_KEY_GEN` | yes | 1044 |  |
| 6.16 AES Key Wrap | `CKM_AES_KEY_WRAP` | yes | 1063 |  |
| 6.16 AES Key Wrap | `CKM_AES_KEY_WRAP_PAD` | known |  |  |
| 6.16 AES Key Wrap | `CKM_AES_KEY_WRAP_KWP` | yes | 1063 |  |
| 6.16 AES Key Wrap | `CKM_AES_KEY_WRAP_PKCS7` | yes | 1063 |  |
| 6.17 Key derivation by data encryption – DES & AES | `CKM_DES_ECB_ENCRYPT_DATA` | no |  |  |
| 6.17 Key derivation by data encryption – DES & AES | `CKM_DES_CBC_ENCRYPT_DATA` | no |  |  |
| 6.17 Key derivation by data encryption – DES & AES | `CKM_DES3_ECB_ENCRYPT_DATA` | no |  |  |
| 6.17 Key derivation by data encryption – DES & AES | `CKM_DES3_CBC_ENCRYPT_DATA` | no |  |  |
| 6.17 Key derivation by data encryption – DES & AES | `CKM_AES_ECB_ENCRYPT_DATA` | yes | 1017, 1029, 1052 |  |
| 6.17 Key derivation by data encryption – DES & AES | `CKM_AES_CBC_ENCRYPT_DATA` | yes | 1017 |  |
| 6.18 Double and Triple-length DES | `CKM_DES2_KEY_GEN` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES3_KEY_GEN` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES3_ECB` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES3_CBC` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES3_MAC` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES3_MAC_GENERAL` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES3_CBC_PAD` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES_OFB64` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES_OFB8` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES_CFB64` | no |  |  |
| 6.18 Double and Triple-length DES | `CKM_DES_CFB8` | no |  |  |
| 6.19 Double and Triple-length DES CMAC | `CKM_DES3_CMAC_GENERAL` | no |  |  |
| 6.19 Double and Triple-length DES CMAC | `CKM_DES3_CMAC` | no |  |  |
| 6.20 SHA-1 | `CKM_SHA_1` | yes | 1018, 1022, 1023, 1024, 1049, 1050 |  |
| 6.20 SHA-1 | `CKM_SHA_1_HMAC` | yes | 1000, 1012, 1014 |  |
| 6.20 SHA-1 | `CKM_SHA_1_HMAC_GENERAL` | yes | 1000, 1008 |  |
| 6.20 SHA-1 | `CKM_SHA1_KEY_DERIVATION` | no |  |  |
| 6.20 SHA-1 | `CKM_SHA_1_KEY_GEN` | no |  |  |
| 6.21 SHA-224 | `CKM_SHA224` | yes | 1018, 1022, 1023, 1035, 1061 |  |
| 6.21 SHA-224 | `CKM_SHA224_HMAC` | yes | 1000, 1012, 1014 |  |
| 6.21 SHA-224 | `CKM_SHA224_HMAC_GENERAL` | yes | 1000, 1008 |  |
| 6.21 SHA-224 | `CKM_SHA224_KEY_DERIVATION` | no |  |  |
| 6.21 SHA-224 | `CKM_SHA224_KEY_GEN` | no |  |  |
| 6.22 SHA-256 | `CKM_SHA256` | yes | 1007, 1018, 1022, 1023, 1026, 1035, 1049, 1050, 1051, 1052, 1053, 1061 |  |
| 6.22 SHA-256 | `CKM_SHA256_HMAC` | yes | 1000, 1012, 1014, 1039, 1040, 1051 |  |
| 6.22 SHA-256 | `CKM_SHA256_HMAC_GENERAL` | yes | 1000, 1008 |  |
| 6.22 SHA-256 | `CKM_SHA256_KEY_DERIVATION` | no |  |  |
| 6.22 SHA-256 | `CKM_SHA256_KEY_GEN` | no |  |  |
| 6.23 SHA-384 | `CKM_SHA384` | yes | 1018, 1022, 1023, 1035, 1061 |  |
| 6.23 SHA-384 | `CKM_SHA384_HMAC` | yes | 1000 |  |
| 6.23 SHA-384 | `CKM_SHA384_HMAC_GENERAL` | yes | 1000, 1008 |  |
| 6.23 SHA-384 | `CKM_SHA384_KEY_DERIVATION` | no |  |  |
| 6.23 SHA-384 | `CKM_SHA384_KEY_GEN` | no |  |  |
| 6.24 SHA-512 | `CKM_SHA512` | yes | 1018, 1022, 1023, 1035, 1061, 2000 |  |
| 6.24 SHA-512 | `CKM_SHA512_HMAC` | yes | 1000, 1040 |  |
| 6.24 SHA-512 | `CKM_SHA512_HMAC_GENERAL` | yes | 1000, 1008 |  |
| 6.24 SHA-512 | `CKM_SHA512_KEY_DERIVATION` | no |  |  |
| 6.24 SHA-512 | `CKM_SHA512_KEY_GEN` | no |  |  |
| 6.25 SHA-512/224 | `CKM_SHA512_224` | no |  |  |
| 6.25 SHA-512/224 | `CKM_SHA512_224_HMAC` | no |  |  |
| 6.25 SHA-512/224 | `CKM_SHA512_224_HMAC_GENERAL` | no |  |  |
| 6.25 SHA-512/224 | `CKM_SHA512_224_KEY_DERIVATION` | no |  |  |
| 6.25 SHA-512/224 | `CKM_SHA512_224_KEY_GEN` | no |  |  |
| 6.26 SHA-512/256 | `CKM_SHA512_256` | no |  |  |
| 6.26 SHA-512/256 | `CKM_SHA512_256_HMAC` | no |  |  |
| 6.26 SHA-512/256 | `CKM_SHA512_256_HMAC_GENERAL` | no |  |  |
| 6.26 SHA-512/256 | `CKM_SHA512_256_KEY_DERIVATION` | no |  |  |
| 6.26 SHA-512/256 | `CKM_SHA512_256_KEY_GEN` | no |  |  |
| 6.27 SHA-512/t | `CKM_SHA512_T` | no |  |  |
| 6.27 SHA-512/t | `CKM_SHA512_T_HMAC` | no |  |  |
| 6.27 SHA-512/t | `CKM_SHA512_T_HMAC_GENERAL` | no |  |  |
| 6.27 SHA-512/t | `CKM_SHA512_T_KEY_DERIVATION` | no |  |  |
| 6.27 SHA-512/t | `CKM_SHA512_T_KEY_GEN` | no |  |  |
| 6.28 SHA3-224 | `CKM_SHA3_224` | yes | 1041, 1051 |  |
| 6.28 SHA3-224 | `CKM_SHA3_224_HMAC` | yes | 1041 |  |
| 6.28 SHA3-224 | `CKM_SHA3_224_HMAC_GENERAL` | yes | 1041 |  |
| 6.28 SHA3-224 | `CKM_SHA3_224_KEY_GEN` | no |  |  |
| 6.28 SHA3-224 | `CKM_SHA3_224_KEY_DERIVATION` | no |  |  |
| 6.29 SHA3-256 | `CKM_SHA3_256` | yes | 1041, 1051 |  |
| 6.29 SHA3-256 | `CKM_SHA3_256_HMAC` | yes | 1041 |  |
| 6.29 SHA3-256 | `CKM_SHA3_256_HMAC_GENERAL` | yes | 1041 |  |
| 6.29 SHA3-256 | `CKM_SHA3_256_KEY_GEN` | no |  |  |
| 6.29 SHA3-256 | `CKM_SHA3_256_KEY_DERIVATION` | no |  |  |
| 6.30 SHA3-384 | `CKM_SHA3_384` | yes | 1041, 1051 |  |
| 6.30 SHA3-384 | `CKM_SHA3_384_HMAC` | yes | 1041 |  |
| 6.30 SHA3-384 | `CKM_SHA3_384_HMAC_GENERAL` | yes | 1041 |  |
| 6.30 SHA3-384 | `CKM_SHA3_384_KEY_GEN` | no |  |  |
| 6.30 SHA3-384 | `CKM_SHA3_384_KEY_DERIVATION` | no |  |  |
| 6.31 SHA3-512 | `CKM_SHA3_512` | yes | 1041, 1051 |  |
| 6.31 SHA3-512 | `CKM_SHA3_512_HMAC` | yes | 1041 |  |
| 6.31 SHA3-512 | `CKM_SHA3_512_HMAC_GENERAL` | yes | 1041 |  |
| 6.31 SHA3-512 | `CKM_SHA3_512_KEY_GEN` | no |  |  |
| 6.31 SHA3-512 | `CKM_SHA3_512_KEY_DERIVATION` | no |  |  |
| 6.32 SHAKE | `CKM_SHAKE_128_KEY_DERIVATION` | no |  |  |
| 6.32 SHAKE | `CKM_SHAKE_256_KEY_DERIVATION` | no |  |  |
| 6.33 BLAKE2B-160 | `CKM_BLAKE2B_160` | no |  |  |
| 6.33 BLAKE2B-160 | `CKM_BLAKE2B_160_HMAC` | no |  |  |
| 6.33 BLAKE2B-160 | `CKM_BLAKE2B_160_HMAC_GENERAL` | no |  |  |
| 6.33 BLAKE2B-160 | `CKM_BLAKE2B_160_KEY_DERIVE` | no |  |  |
| 6.33 BLAKE2B-160 | `CKM_BLAKE2B_160_KEY_GEN` | no |  |  |
| 6.34 BLAKE2B-256 | `CKM_BLAKE2B_256` | no |  |  |
| 6.34 BLAKE2B-256 | `CKM_BLAKE2B_256_HMAC` | no |  |  |
| 6.34 BLAKE2B-256 | `CKM_BLAKE2B_256_HMAC_GENERAL` | no |  |  |
| 6.34 BLAKE2B-256 | `CKM_BLAKE2B_256_KEY_DERIVE` | no |  |  |
| 6.34 BLAKE2B-256 | `CKM_BLAKE2B_256_KEY_GEN` | no |  |  |
| 6.35 BLAKE2B-384 | `CKM_BLAKE2B_384` | no |  |  |
| 6.35 BLAKE2B-384 | `CKM_BLAKE2B_384_HMAC` | no |  |  |
| 6.35 BLAKE2B-384 | `CKM_BLAKE2B_384_HMAC_GENERAL` | no |  |  |
| 6.35 BLAKE2B-384 | `CKM_BLAKE2B_384_KEY_DERIVE` | no |  |  |
| 6.35 BLAKE2B-384 | `CKM_BLAKE2B_384_KEY_GEN` | no |  |  |
| 6.36 BLAKE2B-512 | `CKM_BLAKE2B_512` | no |  |  |
| 6.36 BLAKE2B-512 | `CKM_BLAKE2B_512_HMAC` | no |  |  |
| 6.36 BLAKE2B-512 | `CKM_BLAKE2B_512_HMAC_GENERAL` | no |  |  |
| 6.36 BLAKE2B-512 | `CKM_BLAKE2B_512_KEY_DERIVE` | no |  |  |
| 6.36 BLAKE2B-512 | `CKM_BLAKE2B_512_KEY_GEN` | no |  |  |
| 6.37 PKCS #5 and PKCS #5-style password-based encryption (PBE) | `CKM_PKCS5_PBKD2` | yes | 1046 |  |
| 6.38 PKCS #12 password-based encryption/authentication | `CKM_PBE_SHA1_DES3_EDE_CBC` | no |  |  |
| 6.38 PKCS #12 password-based encryption/authentication | `CKM_PBE_SHA1_DES2_EDE_CBC` | no |  |  |
| 6.38 PKCS #12 password-based encryption/authentication | `CKM_PBA_SHA1_WITH_SHA1_HMAC` | no |  |  |
| 6.39 SSL | `CKM_SSL3_PRE_MASTER_KEY_GEN` | no |  |  |
| 6.39 SSL | `CKM_SSL3_MASTER_KEY_DERIVE` | no |  |  |
| 6.39 SSL | `CKM_SSL3_KEY_AND_MAC_DERIVE` | no |  |  |
| 6.39 SSL | `CKM_SSL3_MASTER_KEY_DERIVE_DH` | no |  |  |
| 6.39 SSL | `CKM_TLS_PRE_MASTER_KEY_GEN` | no |  |  |
| 6.39 SSL | `CKM_SSL3_MD5_MAC` | no |  |  |
| 6.39 SSL | `CKM_SSL3_SHA1_MAC` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_MAC` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_KDF` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_MASTER_KEY_DERIVE` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_KEY_AND_MAC_DERIVE` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_MASTER_KEY_DERIVE_DH` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_KEY_SAFE_DERIVE` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS_MAC` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS_KDF` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE` | no |  |  |
| 6.40 TLS 1.2 Mechanisms | `CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH` | no |  |  |
| 6.41 WTLS | `CKM_WTLS_PRE_MASTER_KEY_GEN` | no |  |  |
| 6.41 WTLS | `CKM_WTLS_MASTER_KEY_DERIVE` | no |  |  |
| 6.41 WTLS | `CKM_WTLS_MASTER_KEY_DERIVE_DH_ECC` | no |  |  |
| 6.41 WTLS | `CKM_WTLS_PRF` | no |  |  |
| 6.41 WTLS | `CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE` | no |  |  |
| 6.41 WTLS | `CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE` | no |  |  |
| 6.42 SP800-108 Key Derivation | `CKM_SP800_108_COUNTER_KDF` | no |  |  |
| 6.42 SP800-108 Key Derivation | `CKM_SP800_108_FEEDBACK_KDF` | no |  |  |
| 6.42 SP800-108 Key Derivation | `CKM_SP800_108_DOUBLE_PIPELINE_KDF` | no |  |  |
| 6.43 Miscellaneous simple key derivation mechanisms | `CKM_CONCATENATE_BASE_AND_KEY` | no |  |  |
| 6.43 Miscellaneous simple key derivation mechanisms | `CKM_CONCATENATE_BASE_AND_DATA` | no |  |  |
| 6.43 Miscellaneous simple key derivation mechanisms | `CKM_CONCATENATE_DATA_AND_BASE` | no |  |  |
| 6.43 Miscellaneous simple key derivation mechanisms | `CKM_XOR_BASE_AND_DATA` | no |  |  |
| 6.43 Miscellaneous simple key derivation mechanisms | `CKM_EXTRACT_KEY_FROM_KEY` | no |  |  |
| 6.43 Miscellaneous simple key derivation mechanisms | `CKM_PUB_KEY_FROM_PRIV_KEY` | no |  |  |
| 6.44 CMS | `CKM_CMS_SIG` | no |  |  |
| 6.45 Blowfish | `CKM_BLOWFISH_KEY_GEN` | no |  |  |
| 6.45 Blowfish | `CKM_BLOWFISH_CBC` | no |  |  |
| 6.45 Blowfish | `CKM_BLOWFISH_CBC_PAD` | no |  |  |
| 6.46 Twofish | `CKM_TWOFISH_KEY_GEN` | no |  |  |
| 6.46 Twofish | `CKM_TWOFISH_CBC` | no |  |  |
| 6.46 Twofish | `CKM_TWOFISH_CBC_PAD` | no |  |  |
| 6.47 CAMELLIA | `CKM_CAMELLIA_KEY_GEN` | no |  |  |
| 6.47 CAMELLIA | `CKM_CAMELLIA_ECB` | no |  |  |
| 6.47 CAMELLIA | `CKM_CAMELLIA_CBC` | no |  |  |
| 6.47 CAMELLIA | `CKM_CAMELLIA_MAC` | no |  |  |
| 6.47 CAMELLIA | `CKM_CAMELLIA_MAC_GENERAL` | no |  |  |
| 6.47 CAMELLIA | `CKM_CAMELLIA_CBC_PAD` | no |  |  |
| 6.48 Key derivation by data encryption - Camellia | `CKM_CAMELLIA_ECB_ENCRYPT_DATA` | no |  |  |
| 6.48 Key derivation by data encryption - Camellia | `CKM_CAMELLIA_CBC_ENCRYPT_DATA` | no |  |  |
| 6.49 ARIA | `CKM_ARIA_KEY_GEN` | no |  |  |
| 6.49 ARIA | `CKM_ARIA_ECB` | no |  |  |
| 6.49 ARIA | `CKM_ARIA_CBC` | no |  |  |
| 6.49 ARIA | `CKM_ARIA_MAC` | no |  |  |
| 6.49 ARIA | `CKM_ARIA_MAC_GENERAL` | no |  |  |
| 6.49 ARIA | `CKM_ARIA_CBC_PAD` | no |  |  |
| 6.50 Key derivation by data encryption - ARIA | `CKM_ARIA_ECB_ENCRYPT_DATA` | no |  |  |
| 6.50 Key derivation by data encryption - ARIA | `CKM_ARIA_CBC_ENCRYPT_DATA` | no |  |  |
| 6.51 SEED | `CKM_SEED_KEY_GEN` | no |  |  |
| 6.51 SEED | `CKM_SEED_ECB` | no |  |  |
| 6.51 SEED | `CKM_SEED_CBC` | no |  |  |
| 6.51 SEED | `CKM_SEED_MAC` | no |  |  |
| 6.51 SEED | `CKM_SEED_MAC_GENERAL` | no |  |  |
| 6.51 SEED | `CKM_SEED_CBC_PAD` | no |  |  |
| 6.52 Key derivation by data encryption - SEED | `CKM_SEED_ECB_ENCRYPT_DATA` | no |  |  |
| 6.52 Key derivation by data encryption - SEED | `CKM_SEED_CBC_ENCRYPT_DATA` | no |  |  |
| 6.53 OTP | `CKM_SECURID_KEY_GEN` | no |  |  |
| 6.53 OTP | `CKM_SECURID` | no |  |  |
| 6.53 OTP | `CKM_HOTP_KEY_GEN` | no |  |  |
| 6.53 OTP | `CKM_HOTP` | no |  |  |
| 6.53 OTP | `CKM_ACTI` | no |  |  |
| 6.53 OTP | `CKM_ACTI_KEY_GEN` | no |  |  |
| 6.54 CT-KIP | `CKM_KIP_DERIVE` | no |  |  |
| 6.54 CT-KIP | `CKM_KIP_WRAP` | no |  |  |
| 6.54 CT-KIP | `CKM_KIP_MAC` | no |  |  |
| 6.55 GOST 28147-89 | `CKM_GOST28147_KEY_GEN` | no |  |  |
| 6.55 GOST 28147-89 | `CKM_GOST28147_ECB` | no |  |  |
| 6.55 GOST 28147-89 | `CKM_GOST28147` | no |  |  |
| 6.55 GOST 28147-89 | `CKM_GOST28147_MAC` | no |  |  |
| 6.55 GOST 28147-89 | `CKM_GOST28147_KEY_WRAP` | no |  |  |
| 6.56 GOST R 34.11-94 | `CKM_GOSTR3411` | no |  |  |
| 6.56 GOST R 34.11-94 | `CKM_GOSTR3411_HMAC` | no |  |  |
| 6.57 GOST R 34.10-2001 | `CKM_GOSTR3410_KEY_PAIR_GEN` | no |  |  |
| 6.57 GOST R 34.10-2001 | `CKM_GOSTR3410` | no |  |  |
| 6.57 GOST R 34.10-2001 | `CKM_GOSTR3410_WITH_GOSTR3411` | no |  |  |
| 6.57 GOST R 34.10-2001 | `CKM_GOSTR3410_KEY_WRAP` | no |  |  |
| 6.57 GOST R 34.10-2001 | `CKM_GOSTR3410_DERIVE` | no |  |  |
| 6.58 ChaCha20 | `CKM_CHACHA20_KEY_GEN` | yes | 1038 |  |
| 6.58 ChaCha20 | `CKM_CHACHA20` | yes | 1038 |  |
| 6.59 Salsa20 | `CKM_SALSA20` | no |  |  |
| 6.59 Salsa20 | `CKM_SALSA20_KEY_GEN` | no |  |  |
| 6.60 Poly1305 | `CKM_POLY1305_KEY_GEN` | yes | 1038 |  |
| 6.60 Poly1305 | `CKM_POLY1305` | yes | 1038 |  |
| 6.61 Chacha20/Poly1305 and Salsa20/Poly1305 Authenticated | `CKM_CHACHA20_POLY1305` | yes | 1038 |  |
| 6.61 Chacha20/Poly1305 and Salsa20/Poly1305 Authenticated | `CKM_SALSA20_POLY1305` | no |  |  |
| 6.62 HKDF Mechanisms | `CKM_HKDF_DERIVE` | yes | 1049, 1050, 1051, 1052 |  |
| 6.62 HKDF Mechanisms | `CKM_HKDF_DATA` | yes | 1053, 1054 |  |
| 6.62 HKDF Mechanisms | `CKM_HKDF_KEY_GEN` | yes | 1051 |  |
| 6.63 NULL Mechanism | `CKM_NULL` | no |  |  |
| 6.64 IKE Mechanisms | `CKM_IKE2_PRF_PLUS_DERIVE` | no |  |  |
| 6.64 IKE Mechanisms | `CKM_IKE_PRF_DERIVE` | no |  |  |
| 6.64 IKE Mechanisms | `CKM_IKE1_PRF_DERIVE` | no |  |  |
| 6.64 IKE Mechanisms | `CKM_IKE1_EXTENDED_DERIVE` | no |  |  |
| 6.65 HSS | `CKM_HSS_KEY_PAIR_GEN` | no |  |  |
| 6.65 HSS | `CKM_HSS` | no |  |  |
| 6.66 XMSS and XMSSMT | `CKM_XMSS_KEY_PAIR_GEN` | no |  |  |
| 6.66 XMSS and XMSSMT | `CKM_XMSSMT_KEY_PAIR_GEN` | no |  |  |
| 6.66 XMSS and XMSSMT | `CKM_XMSS` | no |  |  |
| 6.66 XMSS and XMSSMT | `CKM_XMSSMT` | no |  |  |
| 6.67 ML-DSA | `CKM_ML_DSA_KEY_PAIR_GEN` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_ML_DSA` | if CFG_PKCS11_TA_ML_DSA | 1035, 1036, 1061, 1062 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA224` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA256` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA384` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA512` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA3_224` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA3_256` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA3_384` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHA3_512` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHAKE128` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.67 ML-DSA | `CKM_HASH_ML_DSA_SHAKE256` | if CFG_PKCS11_TA_ML_DSA | 1035 |  |
| 6.68 ML-KEM | `CKM_ML_KEM_KEY_PAIR_GEN` | if CFG_PKCS11_TA_ML_KEM | 1036 |  |
| 6.68 ML-KEM | `CKM_ML_KEM` | if CFG_PKCS11_TA_ML_KEM | 1036, 1037 |  |
| 6.69 SLH-DSA | `CKM_SLH_DSA_KEY_PAIR_GEN` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_SLH_DSA` | if CFG_PKCS11_TA_SLH_DSA | 1061, 1062 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA224` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA256` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA384` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA512` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA3_224` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA3_256` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA3_384` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHA3_512` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHAKE128` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |
| 6.69 SLH-DSA | `CKM_HASH_SLH_DSA_SHAKE256` | if CFG_PKCS11_TA_SLH_DSA | 1061 |  |

## In pkcs11t.h only (historical mechanisms)

Not described in the 3.2 specification text (the historical mechanisms document covers most); offered by the TA:

- `CKM_MD5`: if CFG_PKCS11_TA_LEGACY_CRYPTO, tests 1008, 1018, 1023, 1035 (only mentioned)
- `CKM_MD5_HMAC`: if CFG_PKCS11_TA_LEGACY_CRYPTO, tests 1000, 1008 (not in 3.2 text)
- `CKM_MD5_HMAC_GENERAL`: if CFG_PKCS11_TA_LEGACY_CRYPTO, tests 1000, 1008 (not in 3.2 text)

Not offered: `CKM_RC2_KEY_GEN`, `CKM_RC2_ECB`, `CKM_RC2_CBC`, `CKM_RC2_MAC`, `CKM_RC2_MAC_GENERAL`, `CKM_RC2_CBC_PAD`, `CKM_RC4_KEY_GEN`, `CKM_RC4`, `CKM_DES_KEY_GEN`, `CKM_DES_ECB`, `CKM_DES_CBC`, `CKM_DES_MAC`, `CKM_DES_MAC_GENERAL`, `CKM_DES_CBC_PAD`, `CKM_CDMF_KEY_GEN`, `CKM_CDMF_ECB`, `CKM_CDMF_CBC`, `CKM_CDMF_MAC`, `CKM_CDMF_MAC_GENERAL`, `CKM_CDMF_CBC_PAD`, `CKM_MD2`, `CKM_MD2_HMAC`, `CKM_MD2_HMAC_GENERAL`, `CKM_RIPEMD128`, `CKM_RIPEMD128_HMAC`, `CKM_RIPEMD128_HMAC_GENERAL`, `CKM_RIPEMD160`, `CKM_RIPEMD160_HMAC`, `CKM_RIPEMD160_HMAC_GENERAL`, `CKM_CAST_KEY_GEN`, `CKM_CAST_ECB`, `CKM_CAST_CBC`, `CKM_CAST_MAC`, `CKM_CAST_MAC_GENERAL`, `CKM_CAST_CBC_PAD`, `CKM_CAST3_KEY_GEN`, `CKM_CAST3_ECB`, `CKM_CAST3_CBC`, `CKM_CAST3_MAC`, `CKM_CAST3_MAC_GENERAL`, `CKM_CAST3_CBC_PAD`, `CKM_CAST5_KEY_GEN`, `CKM_CAST128_KEY_GEN`, `CKM_CAST5_ECB`, `CKM_CAST128_ECB`, `CKM_CAST5_CBC`, `CKM_CAST128_CBC`, `CKM_CAST5_MAC`, `CKM_CAST128_MAC`, `CKM_CAST5_MAC_GENERAL`, `CKM_CAST128_MAC_GENERAL`, `CKM_CAST5_CBC_PAD`, `CKM_CAST128_CBC_PAD`, `CKM_RC5_KEY_GEN`, `CKM_RC5_ECB`, `CKM_RC5_CBC`, `CKM_RC5_MAC`, `CKM_RC5_MAC_GENERAL`, `CKM_RC5_CBC_PAD`, `CKM_IDEA_KEY_GEN`, `CKM_IDEA_ECB`, `CKM_IDEA_CBC`, `CKM_IDEA_MAC`, `CKM_IDEA_MAC_GENERAL`, `CKM_IDEA_CBC_PAD`, `CKM_TLS_MASTER_KEY_DERIVE`, `CKM_TLS_KEY_AND_MAC_DERIVE`, `CKM_TLS_MASTER_KEY_DERIVE_DH`, `CKM_TLS_PRF`, `CKM_MD5_KEY_DERIVATION`, `CKM_MD2_KEY_DERIVATION`, `CKM_SHA3_256_KEY_DERIVE`, `CKM_SHA3_224_KEY_DERIVE`, `CKM_SHA3_384_KEY_DERIVE`, `CKM_SHA3_512_KEY_DERIVE`, `CKM_SHAKE_128_KEY_DERIVE`, `CKM_SHAKE_256_KEY_DERIVE`, `CKM_PBE_MD2_DES_CBC`, `CKM_PBE_MD5_DES_CBC`, `CKM_PBE_MD5_CAST_CBC`, `CKM_PBE_MD5_CAST3_CBC`, `CKM_PBE_MD5_CAST5_CBC`, `CKM_PBE_MD5_CAST128_CBC`, `CKM_PBE_SHA1_CAST5_CBC`, `CKM_PBE_SHA1_CAST128_CBC`, `CKM_PBE_SHA1_RC4_128`, `CKM_PBE_SHA1_RC4_40`, `CKM_PBE_SHA1_RC2_128_CBC`, `CKM_PBE_SHA1_RC2_40_CBC`, `CKM_TLS10_MAC_SERVER`, `CKM_TLS10_MAC_CLIENT`, `CKM_KEY_WRAP_LYNKS`, `CKM_KEY_WRAP_SET_OAEP`, `CKM_CAMELLIA_CTR`, `CKM_SKIPJACK_KEY_GEN`, `CKM_SKIPJACK_ECB64`, `CKM_SKIPJACK_CBC64`, `CKM_SKIPJACK_OFB64`, `CKM_SKIPJACK_CFB64`, `CKM_SKIPJACK_CFB32`, `CKM_SKIPJACK_CFB16`, `CKM_SKIPJACK_CFB8`, `CKM_SKIPJACK_WRAP`, `CKM_SKIPJACK_PRIVATE_WRAP`, `CKM_SKIPJACK_RELAYX`, `CKM_KEA_KEY_PAIR_GEN`, `CKM_KEA_KEY_DERIVE`, `CKM_KEA_DERIVE`, `CKM_FORTEZZA_TIMESTAMP`, `CKM_BATON_KEY_GEN`, `CKM_BATON_ECB128`, `CKM_BATON_ECB96`, `CKM_BATON_CBC128`, `CKM_BATON_COUNTER`, `CKM_BATON_SHUFFLE`, `CKM_BATON_WRAP`, `CKM_ECDSA_KEY_PAIR_GEN`, `CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS`, `CKM_JUNIPER_KEY_GEN`, `CKM_JUNIPER_ECB128`, `CKM_JUNIPER_CBC128`, `CKM_JUNIPER_COUNTER`, `CKM_JUNIPER_SHUFFLE`, `CKM_JUNIPER_WRAP`, `CKM_FASTHASH`, `CKM_DSA_PROBABLISTIC_PARAMETER_GEN`.

