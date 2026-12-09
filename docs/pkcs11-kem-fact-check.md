# ML-KEM behaviour of the PKCS#11 TA: fact check against the specification

The TA's ML-KEM behaviour was first matched to kryoptic 1.5.5. This note checks
each of those choices against the PKCS#11 v3.2 text (pkcs11-spec-v3.2-os,
2026-06-03) and the v3.3 working draft (oasis-tcs/pkcs11 master, b5ecd25,
2026-11-18). Section numbers are those of v3.2.

| Behaviour | TA | kryoptic 1.5.5 | v3.2 | v3.3 draft | Verdict |
|---|---|---|---|---|---|
| `CKA_VALUE_LEN` other than 32 in the new key's template | `CKR_TEMPLATE_INCONSISTENT` | same | §4.1.1 rule 5: values that, with the values the function contributes, cannot all be satisfied are `CKR_TEMPLATE_INCONSISTENT`; §6.68.5: CKM_ML_KEM contributes the result as `CKA_VALUE` | same | **Supported by the text** |
| New key template of another class (e.g. `CKO_DATA`) | `CKR_TEMPLATE_INCONSISTENT` | — | §5.18.8: "creates a new secret key object"; §4.1.1 rule 5 | same | **Supported** |
| `CKM_ML_KEM` with a mechanism parameter | `CKR_MECHANISM_PARAM_INVALID` (libckteec) | same | §6.68.5: "It has no parameters"; §3 definition of `CKR_MECHANISM_PARAM_INVALID` | same | **Supported** |
| `pCiphertext` NULL | returns the size, `CKR_OK`, no key | same | §5.18.8 only describes the too-small case; §5.2 rule 1 gives this behaviour, but §5.2 applies to "functions which ... explicitly say so", and §5.18.8 does not | §5.18.8 adds "C_EncapsulateKey uses the convention described in Section 5.2" | **v3.2 implicit, v3.3 explicit** |
| `pCiphertext` too small | `CKR_BUFFER_TOO_SMALL` with the size, no key | same | §5.18.8 states it; creating no key follows "fail and return without creating any key object" | same | **Supported** |
| Decapsulation, ciphertext of the wrong length | `CKR_WRAPPED_KEY_LEN_RANGE` | same | In the §5.18.9 return values. But §3 defines it as "can only be returned by C_UnwrapKey". `CKR_ENCRYPTED_DATA_LEN_RANGE` (§3: "ciphertext input to a decryption operation ... solely on the basis of its length") fits the meaning but is not in the list | unchanged | **Listed, but the spec contradicts itself** |
| Decapsulation key handle invalid | `CKR_KEY_HANDLE_INVALID` | (generic) | Not in the §5.18.9 list; the list has `CKR_UNWRAPPING_KEY_HANDLE_INVALID` | unchanged | **Not in the list** |
| Decapsulation key of the wrong type or class | `CKR_KEY_TYPE_INCONSISTENT` | `CKR_KEY_TYPE_INCONSISTENT` | Not in the §5.18.9 list; the list has `CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT` | unchanged | **Not in the list** |
| Key without `CKA_ENCAPSULATE` / `CKA_DECAPSULATE` | `CKR_KEY_TYPE_INCONSISTENT` (mapped from `KEY_FUNCTION_NOT_PERMITTED`, as the TA does for C_DeriveKey) | `CKR_KEY_FUNCTION_NOT_PERMITTED` | §5.18.8/9: the attribute "MUST be CK_TRUE"; `CKR_KEY_FUNCTION_NOT_PERMITTED` (§3) is the code for this, but neither list has it | unchanged | **Both tokens deviate; the lists lack the natural code** |
| New key: `CKA_LOCAL`, `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE` FALSE; `CKA_EXTRACTABLE` from template, default TRUE | yes | yes | §5.18.8/9 | same | **Supported** |
| New key: `CKA_UNIQUE_ID` generated | **no** (the TA has no `CKA_UNIQUE_ID` at all) | yes | §5.18.8/9 require it (§4.4.1) | same; also `CKA_CREATION_TIMESTAMP` with `CKF_CLOCK_ON_TOKEN` | **Gap in the TA, not KEM specific** |

## Observations on the specification

1. **The C_DecapsulateKey return values look copied from C_UnwrapKey.** They
   list the `CKR_UNWRAPPING_KEY_*` and `CKR_WRAPPED_KEY_*` codes, while §3 says
   those can only be returned by C_UnwrapKey (or C_WrapKey), and they lack
   `CKR_KEY_HANDLE_INVALID`, `CKR_KEY_TYPE_INCONSISTENT` and
   `CKR_KEY_FUNCTION_NOT_PERMITTED`. The v3.3 draft keeps the list as is.
   Worth raising with the OASIS PKCS#11 TC.
2. **C_EncapsulateKey lacks `CKR_KEY_FUNCTION_NOT_PERMITTED`** in v3.2 and
   v3.3, although the function requires `CKA_ENCAPSULATE`.

## Options for the TA

- (a) Keep the generic codes (as now), the same as kryoptic for type errors.
- (b) Follow the C_DecapsulateKey list strictly: `CKR_UNWRAPPING_KEY_HANDLE_INVALID`
  and `CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT` for decapsulation.
- (c) Return `CKR_KEY_FUNCTION_NOT_PERMITTED` for a missing
  `CKA_ENCAPSULATE` / `CKA_DECAPSULATE`, as kryoptic does, although neither list
  has it.

The choice is open; raising the list inconsistency with the TC
would settle it for everyone.
