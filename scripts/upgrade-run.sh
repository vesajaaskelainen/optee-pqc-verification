#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# PKCS#11 token upgrade and rollback on QEMU v8: a token created by an
# older OP-TEE (default 4.8.0) is used by the current one (default pqc),
# then by the older one again (guest/pkcs11-upgrade.sh).
#
#   1. build the old revisions, create the token          (create)
#      the storage write protected, as a baseline          (readonly-old)
#   2. build the new revisions, PQC on:
#      the old storage write protected                     (readonly)
#      the old storage, then a new ML-DSA key              (upgrade)
#   3. build the old revisions again, the upgraded storage (rollback)
#
# usage: upgrade-run.sh [<old rev> [<new rev>]]
#   The revision names the three repositories (optee_os, optee_test,
#   optee_client), as a tag or branch each has.
#
# The repositories in qemu_v8 are checked out detached and put back on pqc
# at the end: commit or set aside any work there first. Logs go to $RUNS
# (default runs/): build-upg-<old|new>.log and upg-<phase>.log, and the
# "== " lines of the phases are printed. Exit status: the number of
# failed checks of create and upgrade.
set -u

top=$(cd "$(dirname "$0")/.." && pwd)
RUNS=${RUNS:-$top/runs}
mkdir -p "$RUNS"
cd "$top" || exit 2

old=${1:-4.8.0}
new=${2:-pqc}
Q=qemu_v8
fails=0

build() {
	# build <name> <rev> [make arguments...]
	local name=$1 rev=$2 r=
	shift 2
	for r in optee_os optee_test optee_client; do
		git -C $Q/$r checkout -q --detach \
			"$(git -C $Q/$r rev-parse "$rev")" || exit 2
	done
	echo "== build $name: os=$(git -C $Q/optee_os rev-parse --short HEAD)" \
		"test=$(git -C $Q/optee_test rev-parse --short HEAD)" \
		"client=$(git -C $Q/optee_client rev-parse --short HEAD)"
	scripts/qemu-make.sh v8 -j"$(nproc)" RUST_ENABLE=n \
		MEASURED_BOOT_FTPM=n "$@" > "$RUNS/build-upg-$name.log" 2>&1
	local rc=$?
	echo "== build $name rc=$rc"
	[ $rc -eq 0 ] || exit 2
}

phase() {
	# phase <guest phase> [<log name>]
	local p=$1 n=${2:-$1} rc=
	printf '#!/bin/sh\nsh /mnt/host/pqc-share/pkcs11-upgrade.sh %s\necho UPGRC=$?\n' \
		"$p" > "$RUNS/upg-$n.sh"
	scripts/qemu-run.sh v8 "$RUNS/upg-$n.sh" 3600 > "$RUNS/upg-$n.log" 2>&1
	grep -a "^== " "$RUNS/upg-$n.log" | sed "s/^== $p /== $n /"
	rc=$(grep -ao 'UPGRC=[0-9]*' "$RUNS/upg-$n.log" | tail -1 | cut -d= -f2)
	echo "== phase $n rc=${rc:-none}"
	case $n in
	create|upgrade) fails=$((fails + ${rc:-1})) ;;
	esac
}

rm -rf "$Q/pqc-share/upgrade"
build old "$old"
phase create
phase readonly readonly-old
build new "$new" PQC=y
phase readonly
phase upgrade
build old "$old"
phase rollback

for r in optee_os optee_test optee_client; do git -C $Q/$r checkout -q pqc; done
echo "== failed checks in create and upgrade: $fails"
exit $fails
