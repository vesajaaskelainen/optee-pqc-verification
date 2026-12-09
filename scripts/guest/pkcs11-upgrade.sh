#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: a PKCS#11 token created by an older PKCS#11 TA (OP-TEE 4.8.0)
# used by the current one, and the upgraded token used by the older one
# again (a rollback). The secure storage and the reference data are kept in
# the workspace shared over 9p (pqc-share/upgrade), which survives the
# QEMU restarts and the rebuilds between the phases.
#
# usage: pkcs11-upgrade.sh <create|readonly|upgrade|rollback>
#   create:   (old TA) a token with RSA and EC key pairs, an AES key, a
#             certificate and a data object; signatures and public keys
#             saved as references, then the storage
#   readonly: (new TA) the old storage, write protected: what the first
#             search returns when the TA cannot rewrite the objects
#   upgrade:  (new TA) the old storage: searches without and with login,
#             the object files each step rewrites, signatures checked with
#             OpenSSL against the old public keys, the AES key, then a new
#             ML-DSA key; the upgraded storage is saved
#   rollback: (old TA) the upgraded storage: searches and signatures with
#             the old keys, and how the new object is listed
#
# Each check prints "== <phase> <check> ok" or "== <phase> <check> FAIL";
# the exit status is the number of failed checks. Other "== " lines report
# what happened where the outcome is a finding, not a requirement.
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
D=/mnt/host/pqc-share/upgrade
S=/var/lib/tee
T=/tmp/upgrade
mode=$1
fail=0
rm -rf $T && mkdir -p $T

check() {
	# check <name> <command...>: run, report ok or FAIL
	name=$1
	shift
	if "$@" > $T/check.log 2>&1; then
		echo "== $mode $name ok"
	else
		echo "== $mode $name FAIL: $(grep -i 'error\|CKR_\|fail' \
			$T/check.log | head -2 | tr '\n' ' ')"
		fail=$((fail + 1))
	fi
}

# Checksums of the secure storage files, to count what a step rewrites
sums() { (cd $S && find . -type f | sort | xargs md5sum) > $1; }
# Lines (files and checksums) of $2 not in $1: busybox diff is unified
changed() { grep -cvxFf $1 $2; }

restore() {
	[ -d $D/$1 ] || { echo "== $mode no saved storage $D/$1"; exit 2; }
	rm -rf "${S:?}"/* && cp -r $D/$1/. $S/ && chown -R tee:tee $S || exit 2
	echo "== $mode storage restored from $1: $(find $S -type f | wc -l) files"
}

save() {
	rm -rf "${D:?}/${1:?}" && mkdir -p $D/$1 && cp -r $S/. $D/$1/ || exit 2
	echo "== $mode storage saved to $1: $(find $S -type f | wc -l) files"
}

# A signature with key <id> and <mech> verified by OpenSSL against the
# public key saved at creation
sign_verify() {
	id=$1
	mech=$2
	fmt=
	[ "$mech" = ECDSA-SHA256 ] && fmt="--signature-format openssl"
	$P --login --pin $PIN --sign --mechanism $mech --id $id \
		-i $D/msg -o $T/sig-$id $fmt &&
	openssl dgst -sha256 -verify $D/pub-$id.pem -signature $T/sig-$id \
		$D/msg
}

case $mode in
create)
	rm -rf $D && mkdir -p $D
	head -c 64 /dev/urandom > $D/msg
	check init-token $P --init-token --label upgrade --so-pin $SO
	check init-pin $P --init-pin --login --so-pin $SO --pin $PIN
	check rsa-keygen $P --login --pin $PIN --keypairgen \
		--key-type rsa:2048 --id 01 --label rsa
	check ec-keygen $P --login --pin $PIN --keypairgen \
		--key-type EC:prime256v1 --id 02 --label ec
	check aes-keygen $P --login --pin $PIN --keygen --key-type AES:32 \
		--id 03 --label aes
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
		-nodes -keyout $T/cert.key -subj /CN=upgrade -days 1 \
		-outform DER -out $T/cert.der > /dev/null 2>&1
	check cert-write $P --login --pin $PIN --write-object $T/cert.der \
		--type cert --id 04 --label cert
	echo "public data" > $T/data.bin
	check data-write $P --login --pin $PIN --write-object $T/data.bin \
		--type data --label data
	for id in 01 02; do
		$P --read-object --type pubkey --id $id -o $T/pub-$id.der \
			> /dev/null 2>&1
		openssl pkey -pubin -inform DER -in $T/pub-$id.der \
			-out $D/pub-$id.pem 2> /dev/null
	done
	check rsa-sign sign_verify 01 SHA256-RSA-PKCS
	check ec-sign sign_verify 02 ECDSA-SHA256
	# AES-CBC: 4.8.0 has no CKM_AES_CBC_PAD; two blocks
	head -c 32 /dev/urandom > $D/aes-ptx
	check aes-encrypt $P --login --pin $PIN --encrypt --mechanism AES-CBC \
		--id 03 --iv 000102030405060708090a0b0c0d0e0f -i $D/aes-ptx \
		-o $D/aes-ctx
	$P --login --pin $PIN --list-objects > $D/objects-old.txt 2>&1
	echo "== $mode objects: $(grep -c 'Object;' $D/objects-old.txt)"
	save old
	;;
readonly)
	restore old
	chmod -R a-w $S
	$P --list-objects > $T/ro-public.log 2>&1
	echo "== $mode public search rc=$? objects=$(grep -c 'Object;' \
		$T/ro-public.log) $(grep -o 'CKR_[A-Z_]*' $T/ro-public.log | \
		head -1)"
	$P --login --pin $PIN --list-objects > $T/ro-login.log 2>&1
	echo "== $mode login search rc=$? objects=$(grep -c 'Object;' \
		$T/ro-login.log) $(grep -o 'CKR_[A-Z_]*' $T/ro-login.log | \
		head -1)"
	$P --login --pin $PIN --sign --mechanism ECDSA-SHA256 --id 02 \
		-i $D/msg -o $T/sig > $T/ro-sign.log 2>&1
	echo "== $mode signature rc=$? $(grep -o 'CKR_[A-Z_]*' \
		$T/ro-sign.log | head -1)"
	chmod -R u+w $S
	;;
upgrade)
	restore old
	sums $T/sums0
	check list-token $P --list-token-slots
	$P --list-objects > $T/public.log 2>&1
	check public-search test "$(grep -c 'Object;' $T/public.log)" -gt 0
	sums $T/sums1
	echo "== $mode files rewritten by the public search: $(changed \
		$T/sums0 $T/sums1) of $(wc -l < $T/sums0)"
	$P --login --pin $PIN --list-objects > $T/objects-new.txt 2>&1
	check login-search test "$(grep -c 'Object;' $T/objects-new.txt)" \
		-eq "$(grep -c 'Object;' $D/objects-old.txt)"
	sums $T/sums2
	echo "== $mode files rewritten by the login search: $(changed \
		$T/sums1 $T/sums2)"
	check rsa-sign sign_verify 01 SHA256-RSA-PKCS
	check ec-sign sign_verify 02 ECDSA-SHA256
	$P --login --pin $PIN --decrypt --mechanism AES-CBC --id 03 \
		--iv 000102030405060708090a0b0c0d0e0f -i $D/aes-ctx \
		-o $T/aes-ptx > $T/aes.log 2>&1
	check aes-decrypt cmp $D/aes-ptx $T/aes-ptx
	check cert-read $P --read-object --type cert --id 04 -o $T/cert.der
	check pin-change $P --login --pin $PIN --change-pin --new-pin 4321
	check pin-new $P --login --pin 4321 --change-pin --new-pin $PIN
	check mldsa-keygen $P --login --pin $PIN --keypairgen \
		--key-type ML-DSA-65 --id 05 --label mldsa
	check mldsa-sign $P --login --pin $PIN --sign --mechanism ML-DSA \
		--id 05 -i $D/msg -o $T/sig-05
	sums $T/sums3
	$P --login --pin $PIN --list-objects > $T/again.log 2>&1
	sums $T/sums4
	echo "== $mode files rewritten by a later search: $(changed \
		$T/sums3 $T/sums4)"
	save upgraded
	;;
rollback)
	restore upgraded
	$P --list-objects > $T/public.log 2>&1
	echo "== $mode public search rc=$? objects=$(grep -c 'Object;' \
		$T/public.log)"
	$P --login --pin $PIN --list-objects > $T/login.log 2>&1
	echo "== $mode login search rc=$? objects=$(grep -c 'Object;' \
		$T/login.log) $(grep -o 'CKR_[A-Z_]*' $T/login.log | head -1)"
	grep -A1 'label: *mldsa' $T/login.log | sed "s/^/== $mode new object: /"
	check rsa-sign sign_verify 01 SHA256-RSA-PKCS
	check ec-sign sign_verify 02 ECDSA-SHA256
	$P --login --pin $PIN --decrypt --mechanism AES-CBC --id 03 \
		--iv 000102030405060708090a0b0c0d0e0f -i $D/aes-ctx \
		-o $T/aes-ptx > $T/aes.log 2>&1
	check aes-decrypt cmp $D/aes-ptx $T/aes-ptx
	;;
*)
	echo "usage: $0 <create|readonly|upgrade|rollback>"
	exit 2
	;;
esac

echo "== $mode done, $fail failed"
exit $fail
