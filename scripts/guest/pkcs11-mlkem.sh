#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: ML-KEM through pkcs11-tool (OpenSC master, --encapsulate /
# --decapsulate) and libckteec.
set -e
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234

# Invert byte $2 of file $1: always a change, unlike writing a fixed value
flip_byte() {
	b=$(od -An -tu1 -j "$2" -N1 "$1")
	printf "$(printf '\\%03o' $((255 - b)))" |
		dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

$P --init-token --label pqc --so-pin $SO
$P --init-pin --login --so-pin $SO --pin $PIN

fail=0
for ps in 512 768 1024; do
	echo "=== ML-KEM-$ps"
	id=$(printf '%04x' $ps)
	$P --login --pin $PIN --keypairgen --key-type ML-KEM-$ps \
		--usage-encapsulate --id $id --label mlkem$ps
	$P --encapsulate --mechanism ML-KEM --id $id --extractable \
		--output-file /tmp/ct --secret-file /tmp/ss1
	$P --login --pin $PIN --decapsulate --mechanism ML-KEM --id $id \
		--extractable --input-file /tmp/ct --secret-file /tmp/ss2
	echo "ciphertext $(wc -c < /tmp/ct) bytes, secret $(wc -c < /tmp/ss1) bytes"
	if cmp /tmp/ss1 /tmp/ss2; then
		echo "shared secrets match"
	else
		echo "shared secrets differ"
		fail=1
	fi
	# Implicit rejection: a changed ciphertext gives another secret
	flip_byte /tmp/ct 10
	$P --login --pin $PIN --decapsulate --mechanism ML-KEM --id $id \
		--extractable --input-file /tmp/ct --secret-file /tmp/ss3
	if cmp -s /tmp/ss1 /tmp/ss3; then
		echo "changed ciphertext gave the same secret"
		fail=1
	fi
done
echo "=== result $fail"
exit $fail
