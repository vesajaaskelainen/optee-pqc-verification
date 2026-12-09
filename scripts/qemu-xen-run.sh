#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Run an xtest command line in dom0 and in a domU of the qemu_v8 image
# built with "qemu-make.sh v8 XEN_BOOT=y" (OP-TEE with
# CFG_NS_VIRTUALIZATION); see qemu-xen-run.exp.
#
# usage: qemu-xen-run.sh "<xtest command line>" [timeout seconds]
#
# QEMU's "-cpu max" has GCS, which Xen 4.20 does not give its guests: Linux
# 7.3 dom0 oopses on an undefined instruction in cpu_enable_gcs(), even
# with arm64.nogcs on its command line. So the run uses -cpu neoverse-n1
# (Armv8.2, EL2 and EL3, no GCS). The build still takes
# XEN_CFG=<this repo>/scripts/xen/xen.cfg (arm64.nogcs kept for a later
# CPU model); the domU configuration, scripts/xen/guest.cfg, is copied to
# the 9p share for xl.
#
# Switching the v8 workspace between XEN_BOOT=y and n needs
#   qemu-make.sh v8 XEN_BOOT=<y|n> arm-tf-clean optee-os-clean u-boot-clean
# before the build (TF-A, OP-TEE and U-Boot are configured differently).
set -euo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
cmd=${1:?usage: qemu-xen-run.sh "<xtest command line>" [timeout]}
tmo=${2:-3600}
dir=$top/qemu_v8

mkdir -p "$dir/pqc-share"
cp "$top/scripts/xen/guest.cfg" "$dir/pqc-share/xen-guest.cfg"

print_var() {
	"$top/scripts/qemu-make.sh" v8 XEN_BOOT=y \
		XEN_CFG="$top/scripts/xen/xen.cfg" QEMU_CPU=neoverse-n1 \
		-s --no-print-directory \
		--eval 'print-%: ; $(info $($*))@:' "print-$1"
}
# XEN_BOOT=y already shares the workspace over 9p (QEMU_VIRTFS_AUTOMOUNT,
# mounted at /mnt/host): guest.cfg takes the domU kernel from there
args="$(print_var QEMU_CHECK_ARGS)"
qemu=$(print_var QEMU_BIN)

cd "$dir/out/bin"
ln -sf "$dir/out-br/images/rootfs.cpio.gz" . 2>/dev/null || true
QEMU=$qemu QEMU_ARGS=$args exec expect "$top/scripts/qemu-xen-run.exp" \
	"$cmd" "$tmo"
