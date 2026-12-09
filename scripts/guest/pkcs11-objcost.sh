#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: how much PKCS#11 TA memory a token object takes, and how many
# objects a token holds, on an image whose PKCS#11 TA has the temporary
# PQCMEM probe (heap in use after each command; it restarts at each
# C_InitToken, whose label names the measurement).
#
# 1. Per kind: a fresh token, then COUNT objects of one kind, one
#    pkcs11-tool run each; the probe's heap_cur at the session close of
#    each run gives the memory the token keeps per object.
# 2. Capacity: a fresh token filled with one kind until creation fails.
#
# The guest log prints "== kind <name> <n>" per object and the result of
# the capacity runs.
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
COUNT=${COUNT:-6}
MAX=${MAX:-600}
T=/tmp/objcost
rm -rf $T && mkdir -p $T

init() {
	$P --init-token --label "$1" --so-pin $SO > /dev/null &&
	$P --init-pin --login --so-pin $SO --pin $PIN > /dev/null
}

# Self-signed certificates (DER) to store as certificate objects
openssl req -new -x509 -newkey rsa:2048 -nodes -keyout $T/rsa.key \
	-subj "/CN=objcost rsa2048" -days 9 -outform DER -out $T/rsa.der \
	2> /dev/null
for a in ML-DSA-65 ML-DSA-87; do
	openssl req -new -x509 -newkey $a -nodes -keyout $T/$a.key \
		-subj "/CN=objcost $a" -days 9 -outform DER \
		-out $T/$a.der 2> /dev/null
done
ls -l $T/*.der

# name, pkcs11-tool arguments creating object n: @ is replaced by n, %ID% by
# n as a 4-digit hex ID
kind() {
	name=$1
	shift
	init "objcost $name" || { echo "== kind $name init failed"; return; }
	n=1
	while [ $n -le $COUNT ]; do
		args=$(echo "$*" | sed "s/@/$n/g; s/%ID%/$(printf %04x $n)/g")
		if $P --login --pin $PIN $args > /dev/null 2>&1; then
			echo "== kind $name $n"
		else
			echo "== kind $name $n failed"
			return
		fi
		n=$((n + 1))
	done
}

kind aes256 --keygen --key-type AES:32 --id %ID% --label k@
kind p256 --keypairgen --key-type EC:prime256v1 --id %ID% --label k@
kind ed25519 --keypairgen --key-type EC:edwards25519 --id %ID% --label k@
kind rsa2048 --keypairgen --key-type rsa:2048 --id %ID% --label k@
kind rsa4096 --keypairgen --key-type rsa:4096 --id %ID% --label k@
kind mlkem768 --keypairgen --key-type ML-KEM-768 --usage-encapsulate \
	--id %ID% --label k@
kind mldsa44 --keypairgen --key-type ML-DSA-44 --id %ID% --label k@
kind mldsa65 --keypairgen --key-type ML-DSA-65 --id %ID% --label k@
kind mldsa87 --keypairgen --key-type ML-DSA-87 --id %ID% --label k@
kind cert-rsa2048 --write-object $T/rsa.der --type cert --id %ID% --label c@
kind cert-mldsa65 --write-object $T/ML-DSA-65.der --type cert --id %ID% \
	--label c@
kind cert-mldsa87 --write-object $T/ML-DSA-87.der --type cert --id %ID% \
	--label c@

# Capacity: create until it fails, then list the objects (C_FindObjects
# over all of them) and sign with the first key
fill() {
	name=$1 mech=$2
	shift 2
	init "objcap $name" || { echo "== cap $name init failed"; return; }
	n=1
	while [ $n -le $MAX ]; do
		args=$(echo "$*" | sed "s/@/$n/g; s/%ID%/$(printf %04x $n)/g")
		$P --login --pin $PIN $args > $T/fill.log 2>&1 || break
		n=$((n + 1))
	done
	echo "== cap $name created $((n - 1)) ($(grep -i "error\|CKR_\|fail" $T/fill.log | head -2 | tr "\n" " "))"
	$P --login --pin $PIN --list-objects > $T/list.log 2>&1
	echo "== cap $name list rc=$? objects=$(grep -c 'Object;' $T/list.log)"
	head -c 32 /dev/urandom > $T/msg
	$P --login --pin $PIN --sign --id 0001 -m $mech -i $T/msg -o $T/sig \
		> $T/sign.log 2>&1
	echo "== cap $name sign rc=$?"
}

fill p256 ECDSA --keypairgen --key-type EC:prime256v1 --id %ID% --label k@
fill mldsa65 ML-DSA --keypairgen --key-type ML-DSA-65 --id %ID% --label k@
exit 0
