#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Build every commit of the optee_os PQC series for each supported
# architecture with the PQC options enabled and warnings as errors, so that
# each commit is known to build on its own (bisectable, mergeable in pieces).
# arm64 is also built with the PQC options off, their default: a platform
# that does not enable them must still build.
#
# usage: build-matrix.sh [<optee_os> [<base>..<head>]]
#   default: qemu_v8/optee_os, upstream master..pqc
#
# Toolchains: qemu_v8/toolchains for Arm, riscv64-linux-gnu- from the host
# (or RISCV64_CROSS_COMPILE=...).
set -euo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
os=$(realpath "${1:-$top/qemu_v8/optee_os}")
range=${2:-$(git -C "$os" merge-base HEAD origin/master 2>/dev/null || echo master)..HEAD}
jobs=${JOBS:-$(nproc)}
work=${WORK:-$top/build-matrix}

tc=$top/qemu_v8/toolchains
aarch64=${AARCH64_CROSS_COMPILE:-$tc/aarch64/bin/aarch64-linux-gnu-}
aarch32=${AARCH32_CROSS_COMPILE:-$tc/aarch32/bin/arm-linux-gnueabihf-}
riscv64=${RISCV64_CROSS_COMPILE:-riscv64-linux-gnu-}

pqc="CFG_CRYPTO_MLKEM=y CFG_CRYPTO_MLDSA=y CFG_CRYPTO_SLHDSA=y"
nopqc="CFG_CRYPTO_MLKEM=n CFG_CRYPTO_MLDSA=n CFG_CRYPTO_SLHDSA=n"

v8="PLATFORM=vexpress-qemu_armv8a CFG_ARM64_core=y CROSS_COMPILE=$aarch32 CROSS_COMPILE32=$aarch32 CROSS_COMPILE64=$aarch64"

# name | make arguments
targets=(
	"arm64|$v8 $pqc"
	"arm32|PLATFORM=vexpress-qemu_virt CROSS_COMPILE=$aarch32 CROSS_COMPILE32=$aarch32 $pqc"
	"rv64|ARCH=riscv PLATFORM=virt CROSS_COMPILE=$riscv64 CROSS_COMPILE64=$riscv64 $pqc"
	"nopqc|$v8 $nopqc"
)

mkdir -p "$work"
tree=$work/src
git -C "$os" worktree remove --force "$tree" 2>/dev/null || true
git -C "$os" worktree add -q --detach "$tree" HEAD
trap 'git -C "$os" worktree remove --force "$tree"' EXIT

fail=0
for c in $(git -C "$os" rev-list --reverse "$range"); do
	git -C "$tree" checkout -q "$c"
	subj=$(git -C "$tree" log -1 --format=%s)
	for t in "${targets[@]}"; do
		name=${t%%|*}
		out=$work/out-$name
		log=$work/$name-$(git -C "$tree" rev-parse --short "$c").log
		rm -rf "$out"
		# shellcheck disable=SC2086
		if make -C "$tree" -j"$jobs" O="$out" ${t#*|} CFG_WERROR=y \
			>"$log" 2>&1
		then
			printf 'ok    %-6s %s %s\n' "$name" "${c:0:12}" "$subj"
		else
			printf 'FAIL  %-6s %s %s  (%s)\n' "$name" "${c:0:12}" "$subj" "$log"
			fail=1
		fi
	done
done
exit $fail
