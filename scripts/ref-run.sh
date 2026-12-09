#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Build and test given optee_os / optee_test / optee_client revisions in one
# or more QEMU workspaces, then put the three repositories back on pqc.
#
# usage: ref-run.sh "<workspaces>" "<guest commands>" <tag> <os rev> \
#		<test rev> <client rev> [make arguments...]
#   e.g. ref-run.sh "v8 v7" "xtest -t pkcs11" pcstep6 pqc pqc pqc PQC=y
#        ref-run.sh v8 "xtest -t pkcs11" small pkcs11-obj-cache pqc pqc \
#		PQC=y CFG_PKCS11_TA_OBJ_CACHE_SIZE=16384
#
# The revisions are checked out detached in qemu_v8 (which the other
# workspaces share): commit or set aside any work there first. Logs go to
# $RUNS (default runs/): build-<tag>-<ws>.log and xtest-<tag>-<ws>.log, and
# the failures and the subtest counts are printed.
set -u

top=$(cd "$(dirname "$0")/.." && pwd)
RUNS=${RUNS:-$top/runs}
mkdir -p "$RUNS"
cd "$top"

ws_list=$1 xt=$2 tag=$3 osr=$4 tr=$5 cr=$6
shift 6

printf '#!/bin/sh\n%s\n' "$xt" > "$RUNS/xtest-$tag.sh"
chmod +x "$RUNS/xtest-$tag.sh"

for ws in $ws_list; do
	git -C qemu_v8/optee_os checkout -q --detach \
		"$(git -C qemu_v8/optee_os rev-parse "$osr")"
	git -C qemu_v8/optee_test checkout -q --detach \
		"$(git -C qemu_v8/optee_test rev-parse "$tr")"
	git -C qemu_v8/optee_client checkout -q --detach \
		"$(git -C qemu_v8/optee_client rev-parse "$cr")"
	echo "$ws os=$(git -C qemu_v8/optee_os rev-parse --short HEAD)" \
	     "test=$(git -C qemu_v8/optee_test rev-parse --short HEAD)" \
	     "client=$(git -C qemu_v8/optee_client rev-parse --short HEAD)"
	scripts/qemu-make.sh "$ws" -j"$(nproc)" "$@" \
		> "$RUNS/build-$tag-$ws.log" 2>&1
	echo "$ws build rc=$?"
	grep -a -m5 "error:" "$RUNS/build-$tag-$ws.log"
	scripts/qemu-run.sh "$ws" "$RUNS/xtest-$tag.sh" 7200 \
		> "$RUNS/xtest-$tag-$ws.log" 2>&1
	echo "$ws run rc=$?"
	grep -a "FAILED\|subtests of\|test cases of\|Timeout" \
		"$RUNS/xtest-$tag-$ws.log" | tail -10
	for r in optee_os optee_test optee_client; do
		git -C qemu_v8/$r checkout -q pqc
	done
done
