#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Run make in one of the QEMU workspaces with the settings this project needs.
#
# usage: qemu-make.sh <v8|v7|riscv64> [make arguments...]
#   e.g. qemu-make.sh v7 -j16
#        qemu-make.sh v8 check
#
# The workspaces share the optee_os / optee_client / optee_test worktrees of
# qemu_v8 (branch pqc), so each workspace gets its own optee_os output
# directory:
#   v8       out/arm      (build repo default)
#   v7       out/arm-v7   (would otherwise collide with v8's out/arm)
#   riscv64  out/riscv    (build repo default), built from the test-only
#            worktree riscv-optee_os (pqc + RPMI request-forward commits that
#            upstream lacks; see the commit adding riscv-boot-test.sh)
#
# All workspaces use the host's qemu-system-* (no Buildroot host-qemu) and
# put pkcs11-tool (OpenSC), pkcs11-provider and the openssl tool in the root
# file system.
# Set EXTRA_PKGS=n to build the plain upstream package set.
#
# PQC=y enables ML-KEM, ML-DSA and SLH-DSA in optee_os
# (CFG_CRYPTO_MLKEM/MLDSA/SLHDSA), from the environment or the arguments.
# Not CFG_WERROR: it would leak into the TA builds (fTPM does not build with
# it); scripts/build-matrix.sh covers -Werror for optee_os.
set -euo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
ws=${1:?usage: qemu-make.sh <v8|v7|riscv64> [make args]}
shift

# PQC, KRYOPTIC and EXTRA_PKGS are this script's switches: take them from
# the arguments as well as from the environment, and keep them away from
# make, which would ignore them
make_args=()
for a in "$@"; do
	case $a in
	PQC=*|KRYOPTIC=*|EXTRA_PKGS=*) export "${a?}" ;;
	*) make_args+=("$a") ;;
	esac
done
set -- "${make_args[@]}"

args=(BR2_PACKAGE_HOST_QEMU=n BR2_PACKAGE_HOST_QEMU_SYSTEM_MODE=n)
if [ "${EXTRA_PKGS:-y}" = y ]; then
	args+=(BR2_PACKAGE_OPENSC=y BR2_PACKAGE_PKCS11_PROVIDER=y
	       BR2_PACKAGE_LIBOPENSSL_BIN=y)
fi

# KRYOPTIC=y adds the kryoptic software token (Rust, slow first build), the
# reference token of scripts/guest/kryoptic-compare.sh
if [ "${KRYOPTIC:-n}" = y ]; then
	args+=(BR2_PACKAGE_KRYOPTIC=y)
fi

if [ "${PQC:-n}" = y ]; then
	args+=(CFG_CRYPTO_MLKEM=y CFG_CRYPTO_MLDSA=y CFG_CRYPTO_SLHDSA=y)
fi

case $ws in
v8)
	dir=$top/qemu_v8/build
	;;
v7)
	dir=$top/qemu_v7/build
	os=$top/qemu_v7/optee_os
	out=$os/out/arm-v7
	args+=(OPTEE_OS_COMMON_EXTRA_FLAGS=O=out/arm-v7
	       OPTEE_OS_BIN=$out/core/tee.bin
	       OPTEE_OS_HEADER_V2_BIN=$out/core/tee-header_v2.bin
	       OPTEE_OS_PAGER_V2_BIN=$out/core/tee-pager_v2.bin
	       OPTEE_OS_PAGEABLE_V2_BIN=$out/core/tee-pageable_v2.bin
	       OPTEE_OS_TA_DEV_KIT_DIR=$out/export-ta_arm32)
	;;
riscv64)
	dir=$top/qemu_riscv64/build
	args+=(OPTEE_OS_PATH=$top/riscv-optee_os)
	;;
*)
	echo "unknown workspace: $ws" >&2
	exit 2
	;;
esac

exec make -C "$dir" "${args[@]}" "$@"
