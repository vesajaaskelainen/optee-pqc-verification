#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: ML-DSA through pkcs11-tool (OpenSC) and libckteec.
set -e
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M"
SO=12345678
PIN=1234

# Invert byte $2 of file $1: always a change, unlike writing a fixed value
flip_byte() {
	b=$(od -An -tu1 -j "$2" -N1 "$1")
	printf "$(printf '\\%03o' $((255 - b)))" |
		dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

$P --slot-index 0 --init-token --label pqc --so-pin $SO
$P --slot-index 0 --init-pin --login --so-pin $SO --pin $PIN

echo "=== mechanisms"
$P --slot-index 0 -M

echo "PQC for OP-TEE" > /tmp/msg
fail=0
for ps in 44 65 87; do
	echo "=== ML-DSA-$ps"
	$P --slot-index 0 --login --pin $PIN --keypairgen \
		--key-type ML-DSA-$ps --id $ps --label mldsa$ps
	for mech in ML-DSA HASH-ML-DSA-SHA256; do
		$P --slot-index 0 --login --pin $PIN --sign --id $ps \
			-m $mech -i /tmp/msg -o /tmp/sig
		$P --slot-index 0 --login --pin $PIN --verify --id $ps \
			-m $mech -i /tmp/msg --signature-file /tmp/sig ||
			fail=1
		# A corrupted signature must not verify
		flip_byte /tmp/sig 10
		if $P --slot-index 0 --login --pin $PIN --verify --id $ps \
			-m $mech -i /tmp/msg --signature-file /tmp/sig; then
			echo "corrupted signature verified"
			fail=1
		fi
	done
done
echo "=== result $fail"
exit $fail
