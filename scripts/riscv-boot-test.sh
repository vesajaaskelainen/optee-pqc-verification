#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Build optee_os from <tree> into the qemu_riscv64 workspace and check that
# QEMU boots through OP-TEE into Linux with the OP-TEE driver probed.
# Exit 0 = good, 1 = bad, 125 = cannot test (for git bisect run).
#
# usage: riscv-boot-test.sh <optee_os tree>
set -uo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
ws=$top/qemu_riscv64
tree=$(realpath "$1")
log=${LOG:-$top/riscv-boot-test.log}

make -C "$ws/build" -j"$(nproc)" OPTEE_OS_PATH="$tree" optee-os u-boot \
	>"$log.build" 2>&1 || exit 125

cd "$ws/out/bin" || exit 125
ln -sf "$ws/out-br/images/sdcard.img" sdcard.img
timeout "${BOOT_TIMEOUT:-180}" qemu-system-riscv64 -nographic -machine virt \
	-cpu rv64,zkr=on -m 4096 -smp 2 -dtb qemu_rv64_virt_domain.dtb \
	-semihosting-config enable=on,target=native -bios u-boot-spl.bin \
	-device loader,file=u-boot.itb,addr=0x80200000 \
	-device virtio-blk-device,drive=hd0 \
	-drive format=raw,file=sdcard.img,id=hd0,if=none,snapshot=on \
	</dev/null >"$log" 2>&1 &
pid=$!

result=1
for _ in $(seq "${BOOT_TIMEOUT:-180}"); do
	sleep 1
	if grep -aq "Panic at" "$log"; then result=1; break; fi
	if grep -aq "optee: initialized driver" "$log"; then result=0; break; fi
	kill -0 $pid 2>/dev/null || break
done
kill $pid 2>/dev/null
wait $pid 2>/dev/null
exit $result
