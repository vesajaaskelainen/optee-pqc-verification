#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: ML-DSA and ML-KEM keys of the OP-TEE PKCS#11 TA used from
# OpenSSL through pkcs11-provider, checked against OpenSSL's own
# implementation (default provider) on exported public keys.
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
T=/tmp/p11prov
fail=0
mkdir -p $T

check() {
	if "$@"; then
		echo "ok: $*"
	else
		echo "FAIL: $*"
		fail=1
	fi
}

set -e
$P --init-token --label pqc --so-pin $SO
$P --init-pin --login --so-pin $SO --pin $PIN
$P --login --pin $PIN --keypairgen --key-type ML-DSA-65 --id 65 \
	--label mldsa65
$P --login --pin $PIN --keypairgen --key-type ML-KEM-768 \
	--usage-encapsulate --id 0768 --label mlkem768
set +e

echo $PIN > $T/pin
cat > $T/openssl.cnf <<CNF
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/ossl-modules/pkcs11.so
pkcs11-module-path = $M
pkcs11-module-token-pin = file:$T/pin
pkcs11-module-encode-provider-uri-to-pem = true
activate = 1
CNF
export OPENSSL_CONF=$T/openssl.cnf
export PKCS11_PROVIDER_DEBUG=file:$T/p11prov.log,level:2
openssl version

DSA="pkcs11:token=pqc;object=mldsa65"
KEM="pkcs11:token=pqc;object=mlkem768"
head -c 1000 /dev/urandom > $T/msg

echo "=== ML-DSA-65"
check openssl pkey -in "$DSA;type=public" -pubin -pubout -out $T/mldsa.pub
check sh -c "openssl pkey -in '$DSA;type=private' -pubout -text | grep -q 'ML-DSA-65 Public Key'"
# Token signs; OpenSSL (software) and the token verify
check openssl pkeyutl -sign -inkey "$DSA;type=private" -in $T/msg -rawin \
	-out $T/sig
check openssl pkeyutl -verify -provider default -pubin -inkey $T/mldsa.pub \
	-in $T/msg -rawin -sigfile $T/sig
check openssl pkeyutl -verify -pubin -inkey "$DSA;type=public" -in $T/msg \
	-rawin -sigfile $T/sig
# Deterministic signatures: the same twice
check openssl pkeyutl -sign -inkey "$DSA;type=private" -in $T/msg -rawin \
	-pkeyopt deterministic:1 -out $T/sig1
check openssl pkeyutl -sign -inkey "$DSA;type=private" -in $T/msg -rawin \
	-pkeyopt deterministic:1 -out $T/sig2
check cmp $T/sig1 $T/sig2
# A changed message must not verify
printf 'x' >> $T/msg
if openssl pkeyutl -verify -provider default -pubin -inkey $T/mldsa.pub \
	-in $T/msg -rawin -sigfile $T/sig 2>/dev/null; then
	echo "FAIL: changed message verified"
	fail=1
else
	echo "ok: changed message refused"
fi
# Certificates
check openssl req -new -x509 -batch -subj /CN=optee-pqc -days 1 \
	-key "$DSA;type=private" -out $T/cert.pem
check openssl verify -provider default -CAfile $T/cert.pem $T/cert.pem
check sh -c "openssl x509 -in $T/cert.pem -noout -text | grep -q 'ML-DSA-65'"
# Key generation in the token through OpenSSL
check openssl genpkey -propquery provider=pkcs11 -algorithm ML-DSA-87 \
	-pkeyopt "pkcs11_uri:pkcs11:object=gen87" -out $T/gen87.pem
check openssl pkeyutl -sign -inkey "pkcs11:token=pqc;object=gen87;type=private" \
	-in $T/msg -rawin -out $T/sig87
check openssl pkeyutl -verify -pubin \
	-inkey "pkcs11:token=pqc;object=gen87;type=public" -in $T/msg -rawin \
	-sigfile $T/sig87

echo "=== ML-KEM-768"
check openssl pkey -in "$KEM;type=public" -pubin -pubout -out $T/mlkem.pub
# OpenSSL (software) encapsulates, the token decapsulates
check openssl pkeyutl -encap -provider default -pubin -inkey $T/mlkem.pub \
	-out $T/ct -secret $T/ss1
check openssl pkeyutl -decap -inkey "$KEM;type=private" -in $T/ct \
	-secret $T/ss2
check cmp $T/ss1 $T/ss2
# Encapsulation to the token's public key. By default OpenSSL takes the
# public key out to its default provider and encapsulates in software:
# pkcs11-provider makes no C_EncapsulateKey call. With provider=pkcs11 the
# token encapsulates (C_EncapsulateKey).
: > $T/p11prov.log
check openssl pkeyutl -encap -pubin -inkey "$KEM;type=public" \
	-out $T/ct2 -secret $T/ss3
if grep -q "Calling C_EncapsulateKey" $T/p11prov.log; then
	echo "note: default encapsulation ran in the token"
else
	echo "note: default encapsulation ran in software"
fi
check openssl pkeyutl -decap -inkey "$KEM;type=private" -in $T/ct2 \
	-secret $T/ss4
check cmp $T/ss3 $T/ss4
: > $T/p11prov.log
check openssl pkeyutl -encap -propquery provider=pkcs11 -pubin \
	-inkey "$KEM;type=public" -out $T/ct2 -secret $T/ss3
check grep -q "Calling C_EncapsulateKey" $T/p11prov.log
check openssl pkeyutl -decap -inkey "$KEM;type=private" -in $T/ct2 \
	-secret $T/ss4
check grep -q "Calling C_DecapsulateKey" $T/p11prov.log
check cmp $T/ss3 $T/ss4

if [ $fail != 0 ]; then
	echo "=== pkcs11-provider log (errors)"
	grep -i "error\|fail\|CKR_" $T/p11prov.log | tail -30
fi
echo "=== result $fail"
exit $fail
