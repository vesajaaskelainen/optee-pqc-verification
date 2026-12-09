# Verification of post-quantum cryptography and PKCS#11 v3.2 for OP-TEE

Scripts, test harness and results behind a series that adds ML-KEM,
ML-DSA and SLH-DSA to OP-TEE (GP TEE Internal Core API v1.4) and brings
the PKCS#11 TA to PKCS#11 v3.2. The series is discussed in
[OP-TEE/optee_os#7462](https://github.com/OP-TEE/optee_os/issues/7462).

The branches, the same name in the three repositories:

- https://github.com/vesajaaskelainen/optee_os/tree/pkcs11-3.2-pqc
- https://github.com/vesajaaskelainen/optee_test/tree/pkcs11-3.2-pqc
- https://github.com/vesajaaskelainen/optee_client/tree/pkcs11-3.2-pqc

These branches are work in progress for review and testing: consider them
volatile. They are rebased onto upstream and their history is rewritten
as review comments and fixes come in, so do not base work on them
without expecting to rebase. The pull requests split from them are the
stable reference.

## What is here

| Path | Content |
|---|---|
| `VERIFICATION.md` | The verification layers, what each shows, and the results |
| `docs/` | GP v1.4 delta and API design, PKCS#11 v3.2 conformance review, gaps, mechanism table, questions for the OASIS PKCS#11 TC, the object cache design, SLH-DSA survey, REE FS performance |
| `PQC-for-OP-TEE-analysis.md` | The starting analysis (2026-11-27), kept as written |
| `harness/` | Host harness: known-answer vectors (NIST ACVP, C2SP Wycheproof, CCTV), differential tests against OpenSSL, robustness and failure injection, mutation testing; the vector files are fetched and pinned by `harness/vectors/SHA256SUMS` |
| `scripts/` | Build matrix, QEMU build and run, the series import check (`import-pqcp.sh`), the token upgrade test (`upgrade-run.sh`) and measurement reports |
| `scripts/guest/` | Scripts run in the QEMU guest or on a board: OpenSC `pkcs11-tool` and OpenSSL `pkcs11-provider` interop, ML-DSA / ML-KEM / ChaCha20-Poly1305, an IDevID provisioning flow with mutual TLS, `CKA_ALWAYS_AUTHENTICATE`, timings (`asym-perf.sh`) and memory probes |
| `patches/buildroot/` | Buildroot packages for the guest: pkcs11-provider, kryoptic (a software token used as a reference), an OpenSC snapshot with the PKCS#11 v3.2 post-quantum key types |
| `patches/trusted-firmware-a-*/` | TF-A changes for the measured boot Event Log study in `docs/gp-implementation-stack.md`; not needed for the rest |

Labels such as "PR 7g" in the documents name the pull requests the
series is split into for review; the upstream pull request numbers will
be listed here as they are posted.

## Setting up

1. Prerequisites: `scripts/install-prereqs.sh` (Debian/Ubuntu packages),
   host `qemu-system-aarch64` and `qemu-system-arm`, and `repo`.
2. The OP-TEE repositories: clone OP-TEE/optee_os, optee_test and
   optee_client from GitHub into a directory of their own, and fetch the
   series into a local branch `pqc`, the name the scripts use:
   `git fetch https://github.com/vesajaaskelainen/<repo> pkcs11-3.2-pqc:pqc`.
3. The QEMU v8 workspace, inside this repository:
   `mkdir qemu_v8 && cd qemu_v8 && repo init -u
   https://github.com/OP-TEE/manifest.git -m qemu_v8.xml && repo sync`.
   Then replace `optee_os`, `optee_test` and `optee_client` with
   worktrees of the clones of step 2 on `pqc`, for example
   `rm -rf optee_os && git -C <clones>/optee_os worktree add
   $PWD/optee_os pqc`.
4. Buildroot: in `qemu_v8/buildroot`, `git checkout -b pqc`, then
   `git am ../../patches/buildroot/*.patch`.
5. Toolchains: `make -C qemu_v8/build toolchains`.
6. QEMU v7 (Armv7) shares the OP-TEE trees: `mkdir qemu_v7 && cd qemu_v7
   && repo init -u https://github.com/OP-TEE/manifest.git -m default.xml
   && repo sync`, then replace `optee_os`, `optee_test`, `optee_client`
   and `toolchains` with symlinks to `../qemu_v8/<same>`.

The scripts find the workspace from their own location. The manifest
moves on: a newer one may need the scripts adjusting.

## Running

- Full xtest on both QEMU targets, with the post-quantum options on:
  `scripts/ref-run.sh "v8 v7" "xtest" check pqc pqc pqc PQC=y`
  (logs in `runs/`).
- Every commit of the series built for arm64, arm32 and RV64, and arm64
  with the post-quantum options off: `scripts/build-matrix.sh`.
- The imported libraries byte-identical to their releases:
  `scripts/import-pqcp.sh verify`.
- A token created by OP-TEE 4.8.0 opened by the series, and by 4.8.0
  again: `scripts/upgrade-run.sh`.
- Host harness: `make -C harness` (see `VERIFICATION.md`).

## Hardware

The series was run on four boards with the post-quantum options on. The
i.MX boards ran it on NXP's `lf-6.18.37` BSP tree with the upstream
backports it needs, the Zynq boards on the branch with their platform
commits. Full xtest:

| Board | SoC | xtest |
|---|---|---|
| i.MX93 EVK | i.MX93 (Cortex-A55) | 86,309 subtests, 0 failed |
| i.MX 6SoloX based board | i.MX 6SoloX (Cortex-A9) | 66,065 subtests, 0 failed |
| Zynq-7000 based board | Zynq-7000 (Cortex-A9) | 60,093 subtests, 0 failed |
| Zynq UltraScale+ MPSoC based board | ZynqMP (Cortex-A53) | 60,129 subtests, 0 failed |

The OpenSC `pkcs11-tool` and OpenSSL `pkcs11-provider` scripts of
`scripts/guest/` passed on the three boards whose images include them.

Timings, mean milliseconds per operation in the TEE, including the world
switch (`scripts/guest/asym-perf.sh`):

| Operation (ms) | i.MX93 (A55) | i.MX 6SoloX (A9) | Zynq-7000 (A9) | ZynqMP (A53) |
|---|---:|---:|---:|---:|
| ML-KEM-768 keygen | 1.20 | 4.71 | 5.19 | 1.86 |
| ML-KEM-768 encapsulate | 0.46 | 1.76 | 1.86 | 0.70 |
| ML-KEM-768 decapsulate | 0.53 | 1.86 | 2.16 | 0.81 |
| ML-DSA-65 keygen | 7.49 | 32.7 | 36.8 | 12.5 |
| ML-DSA-65 sign | 6.67 | 26.6 | 28.6 | 9.96 |
| ML-DSA-65 verify | 0.99 | 4.12 | 4.91 | 1.52 |
| SLH-DSA-SHA2-128f keygen | 6.46 | 13.8 | 16.0 | 7.24 |
| SLH-DSA-SHA2-128f sign | 150 | 318 | 375 | 169 |
| SLH-DSA-SHA2-128f verify | 9.07 | 19.8 | 22.7 | 10.4 |
| SLH-DSA-SHA2-128s sign | 3127 | 6619 | 7801 | 3516 |
| SLH-DSA-SHA2-128s verify | 3.21 | 6.72 | 7.86 | 3.73 |
| RSA-2048 PSS SHA-256 sign | 143 | 1147 | 1371 | 376 |
| RSA-2048 PSS SHA-256 verify | 2.28 | 259 | 309 | 88.4 |
| ECDSA P-256 sign | 135 | 524 | 646 | 238 |
| ECDSA P-256 verify | 90.6 | 352 | 432 | 170 |

Signatures over a 256-byte message. The post-quantum algorithms run in
portable C on all four boards, without the native backends of the
libraries; the i.MX93 runs RSA and ECC on its EdgeLock Secure Enclave,
the other boards in software. The SLH-DSA "s" timings are from 2
samples, the others from 10 to 100.

## Licence

BSD-2-Clause (see `LICENSE`), as OP-TEE. The patches under `patches/`
carry the licence of the project they apply to.

AI assistance was used in preparing this work.
