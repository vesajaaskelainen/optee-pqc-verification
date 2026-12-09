#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: OP-TEE core heap kept by the PKCS#11 TA for the TEE key
# objects (key_handle) of the keys it used. For each key type: N token keys,
# one operation with each (each its own pkcs11-tool run, so its own
# session), and the core heap allocated before and after, from
# xtest --stats --alloc. The TA keeps the TEE key object of a key it used
# for later operations, except ML-DSA and ML-KEM keys.
#
# usage: pkcs11-keymem.sh [N]
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
N=${1:-4}
T=/tmp/keymem
rm -rf $T && mkdir -p $T
head -c 32 /dev/urandom > $T/msg
head -c 16 /dev/urandom > $T/block

heap() { xtest --stats --alloc 2>&1 | awk '/Bytes allocated/ { print $NF; exit }'; }

$P --init-token --label keymem --so-pin $SO > /dev/null &&
$P --init-pin --login --so-pin $SO --pin $PIN > /dev/null || exit 2

# name keygen-args operation-args
run() {
	name=$1 gen=$2 op=$3
	i=0
	while [ $i -lt $N ]; do
		id=$(printf "%s%02x" "$4" $i)
		$P --login --pin $PIN $gen --id $id --label $name$i \
			> $T/gen.log 2>&1 || {
			echo "== keymem $name keygen failed: $(grep -i "error\|CKR_" $T/gen.log | head -1)"
			return
		}
		i=$((i + 1))
	done
	before=$(heap)
	i=0
	while [ $i -lt $N ]; do
		id=$(printf "%s%02x" "$4" $i)
		$P --login --pin $PIN $op --id $id -i $T/in -o $T/out \
			> $T/op.log 2>&1 || {
			echo "== keymem $name operation failed: $(grep -i "error\|CKR_" $T/op.log | head -1)"
			return
		}
		i=$((i + 1))
	done
	after=$(heap)
	echo "== keymem $name keys=$N core_before=$before core_after=$after per_key=$(( (after - before) / N ))"
}

cp $T/msg $T/in
run p256 "--keypairgen --key-type EC:prime256v1" "--sign -m ECDSA" 10
run p384 "--keypairgen --key-type EC:secp384r1" "--sign -m ECDSA" 20
run ed25519 "--keypairgen --key-type EC:edwards25519" "--sign -m EDDSA" 30
run rsa2048 "--keypairgen --key-type rsa:2048" "--sign -m SHA256-RSA-PKCS" 40
run rsa4096 "--keypairgen --key-type rsa:4096" "--sign -m SHA256-RSA-PKCS" 50
cp $T/block $T/in
run aes256 "--keygen --key-type AES:32" "--encrypt -m AES-ECB" 60
exit 0
