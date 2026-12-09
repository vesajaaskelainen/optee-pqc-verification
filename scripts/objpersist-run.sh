#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# PKCS#11 token capacity across a restart, on QEMU v8: build the given
# optee_os revision (other repositories at pqc) with the allocator
# statistics, fill a new token with key pairs until creation fails, restart
# QEMU, reopen the token (search, sign, list all objects) and add key pairs
# until creation fails again (guest/pkcs11-objpersist.sh).
#
# usage: objpersist-run.sh <os rev> [kind] [make arguments...]
#   kind: p256 (default) or mldsa65
#
# The revision may carry a temporary measurement probe (PQCMEM lines in the
# TA log, PQCFRAG for the heap layout at a failed allocation). Logs go to
# $RUNS (default runs/): build, guest output and TA serial log of each
# phase, and the results are printed.
set -u

top=$(cd "$(dirname "$0")/.." && pwd)
RUNS=${RUNS:-$top/runs}
mkdir -p "$RUNS"
cd "$top"

rev=${1:?usage: objpersist-run.sh <os rev> [kind] [make arguments...]}
kind=${2:-p256}
shift
[ $# -gt 0 ] && shift
tag=$(echo "$rev" | tr '/' '-')
Q=qemu_v8

git -C $Q/optee_os checkout -q --detach "$(git -C $Q/optee_os rev-parse "$rev")"
for r in optee_test optee_client; do git -C $Q/$r checkout -q --detach pqc; done
echo "== $rev os=$(git -C $Q/optee_os rev-parse --short HEAD) kind=$kind"
PQC=y scripts/qemu-make.sh v8 -j"$(nproc)" CFG_WITH_STATS=y \
	"CFG_PKCS11_TA_HEAP_SIZE=(128*1024)" RUST_ENABLE=n \
	MEASURED_BOOT_FTPM=n "$@" > "$RUNS/build-objp-$tag.log" 2>&1
echo "== build rc=$?"

# The secure storage is saved to and restored from pqc-share/tee-data
rm -rf $Q/pqc-share/tee-data
for phase in fill reopen; do
	printf '#!/bin/sh\nsh /mnt/host/pqc-share/pkcs11-objpersist.sh %s %s\n' \
		$phase "$kind" > "$RUNS/objp-$phase.sh"
	scripts/qemu-run.sh v8 "$RUNS/objp-$phase.sh" 7200 \
		> "$RUNS/objp-$phase-$tag.log" 2>&1
	echo "== $phase rc=$?"
	cp $Q/out/bin/serial1.log "$RUNS/objp-$phase-$tag-serial1.log"
done

for r in optee_os optee_test optee_client; do git -C $Q/$r checkout -q pqc; done
grep -ah "^== " "$RUNS/objp-fill-$tag.log" "$RUNS/objp-reopen-$tag.log"
grep -ah "PQCFRAG fail\|PQCFRAG end" "$RUNS/objp-fill-$tag-serial1.log" \
	"$RUNS/objp-reopen-$tag-serial1.log"
exit 0
