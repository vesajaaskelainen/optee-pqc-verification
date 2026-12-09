# In-tree users of classical public-key cryptography in OP-TEE

Listed 2026-12-05 (optee_os `pqc`, on master) after the December 2026
statements: the US joint statement of CISA, NSA and the National Cyber
Director on "discoveries that impact the security of some cryptography
currently in use", Chrome distrusting ECDSA P-256 CA keys from 15 March
2027, EO 14412 (PQC key establishment by end of 2030 and signatures by
end of 2031 for US high-value systems) and the EU roadmap (high-risk use
cases by end of 2030).

These are components with their own owners (platform vendors, protocol
projects). They are listed as **candidates for their owners to
consider**, not changes to make here. The generic crypto (GP API, core
crypto, the PKCS#11 TA) is out of scope: it is what the PQC series
updates.

Found by searching optee_os for the RSA, ECDSA, ECDH and EdDSA
algorithms, curves and `crypto_acipher_*` calls outside the crypto
libraries, the GP API, the crypto drivers and the PKCS#11 TA.

| Component | Where | Algorithm | What it protects | Area | PQC option to consider |
|---|---|---|---|---|---|
| TA signature verification (and subkeys) | `core/crypto/signed_hdr.c`, `scripts/sign_encrypt.py`, `mk/config.mk` (`TA_SIGN_KEY`) | RSA, PKCS#1 v1.5 or PSS with SHA-256 (`TEE_ALG_RSASSA_*`) | Which TAs the core loads: a long-lived trust anchor built into the OP-TEE binary | core | ML-DSA, or LMS/HSS / XMSS (hash-based, verify only: a fit for code signing, and named by CNSA 2.0 for firmware); a new signed header algorithm and signing script support. The most important item: devices shipped now keep this key for their lifetime. |
| Attestation PTA | `core/pta/attestation.c` | RSA-3072 (`CFG_ATTESTATION_PTA_KEY_SIZE ?= 3072`), PSS SHA-256 | Signs measurements of TAs and shared memory for the normal world | core | ML-DSA key and signatures, with a format change for verifiers |
| Veraison attestation PTA | `core/pta/veraison_attestation/sign.c` | ECDSA P-256 with SHA-256 | PSA attestation token for the Veraison verifier (test key option `CFG_VERAISON_ATTESTATION_PTA_TEST_KEY`) | Veraison / PSA attestation | follows the PSA token / EAT profile: P-384 now, ML-DSA when the token profile defines it |
| Remote processor firmware authentication (TA) | `ta/remoteproc/src/remoteproc_core.c` | RSA PKCS#1 v1.5 SHA-256, or ECDSA SHA-256 (`TEE_ALG_ECDSA_P256`) | Firmware loaded into a co-processor | STMicroelectronics (remoteproc) | ML-DSA or LMS/HSS in the firmware image format; P-384 as the classical interim |
| STM32MP remoteproc PTA | `core/pta/stm32mp/remoteproc_pta.c` | RSA PKCS#1 v1.5 SHA-256 verification | Co-processor firmware signature | STMicroelectronics | as above |
| Qualcomm PAS TA | `ta/qcom_pas/src/auth/pas_sig.c` | ECDSA P-384 with SHA-384 | Peripheral image authentication | Qualcomm | already CNSA 1.0 strength; the PQC step depends on the Qualcomm image format |

Not listed: the fault-injection boot test (`core/tests/ftmn_boot_tests.c`)
and the crypto library configuration (`core/crypto.mk`), which only
mention the algorithms.

## Notes

- None of these uses P-256 for a CA key, the case Chrome distrusts. The
  Veraison PTA and the remoteproc TA's ECDSA option use P-256 for
  signatures.
- RSA-3072 and RSA-4096 and P-384 stay the CNSA 1.0 classical choices
  while PQC formats are agreed; the public statements name no broken
  algorithm.
- Secure storage, the hardware unique key derivations and the TA
  encryption of `sign_encrypt.py` (AES-GCM) are symmetric and not in
  this list.
- Signing formats that must stay verifiable for a device's lifetime (TA
  signatures, firmware images) are where the 2030-2031 dates bite first:
  a key or format change needs a transition period with both signatures.
