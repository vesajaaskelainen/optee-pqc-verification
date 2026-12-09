#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Run a shell script inside a QEMU workspace image that was built with
# qemu-make.sh, and return its exit code. The script is copied into the
# workspace (pqc-share/), which the image mounts over 9p.
#
# usage: qemu-run.sh <v8|v7|riscv64> <script> [timeout seconds]
set -euo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
ws=${1:?usage: qemu-run.sh <v8|v7|riscv64> <script> [timeout]}
script=$(realpath "${2:?script missing}")
tmo=${3:-1800}

case $ws in
v8) dir=$top/qemu_v8 ;;
v7) dir=$top/qemu_v7 ;;
riscv64) dir=$top/qemu_riscv64 ;;
*) echo "unknown workspace: $ws" >&2; exit 2 ;;
esac

mkdir -p "$dir/pqc-share"
# All guest scripts, so that one can call the others
cp "$top"/scripts/guest/*.sh "$dir/pqc-share/"
cp "$script" "$dir/pqc-share/"

# The run arguments of "make check", printed by make itself so that their
# quoting survives, plus a 9p share of the workspace
print_var() {
	"$top/scripts/qemu-make.sh" "$ws" -s --no-print-directory \
		--eval 'print-%: ; $(info $($*))@:' "print-$1"
}
args="$(print_var QEMU_CHECK_ARGS)"
args+=" -fsdev local,id=fsdev0,path=$dir,security_model=none"
args+=" -device virtio-9p-device,fsdev=fsdev0,mount_tag=host"
qemu=$(print_var QEMU_BIN)

cd "$dir/out/bin"
ln -sf "$dir/out-br/images/rootfs.cpio.gz" . 2>/dev/null || true
QEMU=$qemu QEMU_ARGS=$args exec expect "$top/scripts/qemu-run.exp" \
	"pqc-share/$(basename "$script")" "$tmo"
