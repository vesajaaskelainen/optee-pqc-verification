#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: ChaCha20, Poly1305 and ChaCha20-Poly1305 through OpenSC's
# pkcs11-tool and the OP-TEE PKCS#11 TA, compared with OpenSSL where it has
# the algorithm (ChaCha20, Poly1305) and with a value computed on the host
# with Python cryptography (ChaCha20-Poly1305, which `openssl enc` lacks).
#
# pkcs11-tool passes CKM_CHACHA20 a 64-bit counter and a 64-bit nonce from
# its 16-byte --iv, and CKM_CHACHA20_POLY1305 a nonce length in bytes.
set -e
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
T=/tmp/chacha20
rm -rf $T && mkdir -p $T

KEY=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
AEAD_EXPECTED=6b183306b8d6e1ac59c68999c751f718a15d99d84df89a46472a817d926ac3995025ab929d92e07fe0f321af88d1b0856e308dddb7c35d88f99a87000814d77a0ba289db87fe56c34639f557b40e3da72a0754483bfea84544c203c6e7264e2b750a

hex2bin() { printf "$(echo "$1" | sed 's/../\\x&/g')"; }
bin2hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }
check() {
	if [ "$2" = "$3" ]; then echo "OK   $1"; else
		echo "FAIL $1"; echo "  got      $2"; echo "  expected $3"; fail=1; fi
}
fail=0

$P --init-token --label chacha20 --so-pin $SO >/dev/null
$P --init-pin --login --so-pin $SO --pin $PIN >/dev/null

hex2bin $KEY > $T/key.bin
printf 'pkcs11-tool interoperability test of ChaCha20-Poly1305 over the OP-TEE PKCS#11 TA\n' > $T/msg

echo "=== keys"
$P --login --pin $PIN --write-object $T/key.bin --type secrkey \
	--key-type CHACHA20:32 --label cc20 --id 01 \
	--usage-decrypt >/dev/null
$P --login --pin $PIN --write-object $T/key.bin --type secrkey \
	--key-type POLY1305:32 --label poly --id 02 \
	--usage-sign >/dev/null
$P --login --pin $PIN --keygen --key-type CHACHA20:32 --label gen \
	--id 03 >/dev/null
$P --login --pin $PIN --list-objects --type secrkey | grep -E "label|Secret Key"

echo "=== CKM_CHACHA20"
for iv in 00000000000000000001020304050607 0500000000000000a0a1a2a3a4a5a6a7; do
	$P --login --pin $PIN --encrypt -m CHACHA20 --id 01 --iv $iv \
		--input-file $T/msg --output-file $T/ct >/dev/null
	# OpenSSL: the same 16 bytes are the counter and nonce words
	openssl enc -chacha20 -K $KEY -iv $iv -in $T/msg -out $T/ct.ossl
	check "CHACHA20 iv $iv vs OpenSSL" "$(bin2hex $T/ct)" \
		"$(bin2hex $T/ct.ossl)"
	$P --login --pin $PIN --decrypt -m CHACHA20 --id 01 --iv $iv \
		--input-file $T/ct --output-file $T/pt >/dev/null
	check "CHACHA20 iv $iv round trip" "$(bin2hex $T/pt)" \
		"$(bin2hex $T/msg)"
done

echo "=== CKM_POLY1305"
$P --login --pin $PIN --sign -m POLY1305 --id 02 \
	--input-file $T/msg --output-file $T/tag >/dev/null
openssl mac -macopt hexkey:$KEY -in $T/msg -binary -out $T/tag.ossl POLY1305
check "POLY1305 vs OpenSSL" "$(bin2hex $T/tag)" "$(bin2hex $T/tag.ossl)"
$P --login --pin $PIN --verify -m POLY1305 --id 02 \
	--input-file $T/msg --signature-file $T/tag >/dev/null
echo "OK   POLY1305 verify"

echo "=== CKM_CHACHA20_POLY1305"
$P --login --pin $PIN --encrypt -m CHACHA20-POLY1305 --id 01 \
	--iv 000102030405060708090a0b --aad feedface \
	--input-file $T/msg --output-file $T/aead >/dev/null
check "CHACHA20-POLY1305 vs Python cryptography" "$(bin2hex $T/aead)" \
	"$AEAD_EXPECTED"
$P --login --pin $PIN --decrypt -m CHACHA20-POLY1305 --id 01 \
	--iv 000102030405060708090a0b --aad feedface \
	--input-file $T/aead --output-file $T/pt >/dev/null
check "CHACHA20-POLY1305 round trip" "$(bin2hex $T/pt)" "$(bin2hex $T/msg)"

echo "=== CKM_CHACHA20 with the generated key"
$P --login --pin $PIN --encrypt -m CHACHA20 --id 03 \
	--iv 00000000000000000001020304050607 \
	--input-file $T/msg --output-file $T/ct >/dev/null
$P --login --pin $PIN --decrypt -m CHACHA20 --id 03 \
	--iv 00000000000000000001020304050607 \
	--input-file $T/ct --output-file $T/pt >/dev/null
check "CHACHA20 generated key round trip" "$(bin2hex $T/pt)" \
	"$(bin2hex $T/msg)"

[ $fail = 0 ] && echo "=== all OK" || { echo "=== FAILURES"; exit 1; }
