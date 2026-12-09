#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: PKCS#11 token objects across a restart of the TEE, on an image
# whose PKCS#11 TA has the temporary PQCMEM probe. The secure storage is
# kept in the workspace shared over 9p (pqc-share/tee-data), which survives
# the QEMU restart.
#
# usage: pkcs11-objpersist.sh <fill|reopen> [kind]
#   fill:   new token, P-256 key pairs (or ML-DSA-65 with kind mldsa65)
#           until creation fails
#   reopen: after a QEMU restart: the TA starts with the objects stored,
#           none loaded; list them all (loads them), sign with the first,
#           then add objects until creation fails
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
MAX=${MAX:-600}
D=/mnt/host/pqc-share/tee-data
T=/tmp/objpersist
mode=$1
kind=${2:-p256}
case $kind in
p256) ktype=EC:prime256v1 mech=ECDSA ;;
mldsa65) ktype=ML-DSA-65 mech=ML-DSA ;;
*) echo "unknown kind $kind"; exit 2 ;;
esac
rm -rf $T && mkdir -p $T

# tee-supplicant keeps the REE FS secure storage in /var/lib/tee, in the
# RAM root file system. It cannot be restarted on another path (the driver
# keeps /dev/teepriv0 busy), so the storage is copied: to the share at the
# end of "fill", back before anything uses the TEE in "reopen". Nothing
# uses the TEE before this script on boot.
S=/var/lib/tee

# Milliseconds from /proc/uptime (10 ms steps)
ms() { awk '{ print int($1 * 1000) }' /proc/uptime; }

fill() {
	start=$1
	n=$start
	while [ $n -le $MAX ]; do
		id=$(printf %04x $n)
		t0=$(ms)
		$P --login --pin $PIN --keypairgen --key-type $ktype --id $id \
			--label k$n > $T/fill.log 2>&1 || break
		t1=$(ms)
		# Creation time every 10 objects, to see whether it grows
		[ $((n % 10)) -eq 0 ] && echo "== $mode $kind create $n ms=$((t1 - t0))"
		n=$((n + 1))
	done
	echo "== $mode $kind created $((n - start)) ($(grep -i "error\|CKR_\|fail" $T/fill.log | head -2 | tr "\n" " "))"
}

case $mode in
fill)
	$P --init-token --label "objper $kind" --so-pin $SO > /dev/null &&
	$P --init-pin --login --so-pin $SO --pin $PIN > /dev/null || exit 2
	fill 1
	rm -rf $D && mkdir -p $D && cp -r $S/. $D/ || exit 2
	echo "== storage saved: $(ls $D | wc -l) entries, $(du -sk $D | cut -f1) kB"
	;;
reopen)
	[ -d $D ] || { echo "== no saved storage in $D"; exit 2; }
	cp -r $D/. $S/ && chown -R tee:tee $S || exit 2
	echo "== storage restored: $(ls $S | wc -l) entries"
	$P --list-token-slots > $T/slots.log 2>&1
	echo "== reopen token: $(grep 'token label' $T/slots.log | head -1)"
	echo "== reopen core heap before: $(xtest --stats --alloc 2>&1 | grep -i 'allocated' | head -1)"
	head -c 32 /dev/urandom > $T/msg
	# Cold: nothing loaded. A search by CKA_ID (template matching loads
	# and drops every object), then a signature with another key, which
	# the search left unloaded, then the same signature warm
	t0=$(ms)
	$P --login --pin $PIN --list-objects --type privkey --id 0001 \
		> $T/find1.log 2>&1
	rc=$?
	t1=$(ms)
	echo "== reopen cold find-by-id rc=$rc ms=$((t1 - t0)) found=$(grep -c 'Object;' $T/find1.log)"
	t0=$(ms)
	$P --login --pin $PIN --sign --id 0002 -m $mech -i $T/msg \
		-o $T/sig > $T/sign.log 2>&1
	rc=$?
	t1=$(ms)
	echo "== reopen cold sign rc=$rc ms=$((t1 - t0))"
	t0=$(ms)
	$P --login --pin $PIN --sign --id 0002 -m $mech -i $T/msg \
		-o $T/sig > $T/sign.log 2>&1
	rc=$?
	t1=$(ms)
	echo "== reopen warm sign rc=$rc ms=$((t1 - t0))"
	# Full listing: loads every object and keeps them (all match)
	t0=$(ms)
	$P --login --pin $PIN --list-objects > $T/list.log 2>&1
	rc=$?
	t1=$(ms)
	echo "== reopen cold list rc=$rc ms=$((t1 - t0)) objects=$(grep -c 'Object;' $T/list.log)"
	[ $rc -eq 0 ] || echo "== reopen cold list error: $(grep -i "error\|CKR_\|fail" $T/list.log | head -3 | tr "\n" " ")"
	t0=$(ms)
	$P --login --pin $PIN --list-objects > $T/list2.log 2>&1
	rc=$?
	t1=$(ms)
	echo "== reopen warm list rc=$rc ms=$((t1 - t0))"
	t0=$(ms)
	$P --login --pin $PIN --sign --id 0001 -m $mech -i $T/msg \
		-o $T/sig > $T/sign.log 2>&1
	rc=$?
	t1=$(ms)
	echo "== reopen sign after list rc=$rc ms=$((t1 - t0))"
	echo "== reopen core heap after: $(xtest --stats --alloc 2>&1 | grep -i 'allocated' | head -1)"
	have=$(grep -c 'Private Key Object' $T/list.log)
	fill $((have + 1))
	;;
esac
exit 0
