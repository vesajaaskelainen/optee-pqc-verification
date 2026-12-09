#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: CKA_ALWAYS_AUTHENTICATE keys through pkcs11-tool (OpenSC
# master) on a PIN-mode token. Needs a TA with context-specific login
# (OP-TEE/optee_os#8172).
#
# pkcs11-tool logs in with CKU_CONTEXT_SPECIFIC after C_SignInit (the PR's
# path) and before C_DecapsulateKey, a single-call function, but not before
# C_DeriveKey. The TA checks the attribute only on operation steps, so the
# expectations are:
#   sign (RSA, ECDSA, ML-DSA)  OK, re-authenticated
#   ECDH derive                OK without re-authentication (the gap);
#                              through pkcs11-provider, as pkcs11-tool's
#                              derive template is refused by the TA
#   ML-KEM decapsulate         C_Login fails: no active operation (pkcs11-tool
#                              logs in before the single call; kryoptic
#                              answers the same)
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234

$P --init-token --label aauth --so-pin $SO >/dev/null
$P --init-pin --login --so-pin $SO --pin $PIN >/dev/null
echo "always-auth test data" > /tmp/msg

# step <name> <expected: ok|fail> <command...>
step() {
	name=$1 want=$2
	shift 2
	if "$@" > /tmp/out 2>&1; then got=ok; else got=fail; fi
	echo "--- $name: $got (expected $want)"
	sed 's/^/    /' /tmp/out | grep -v "^    Using slot" | tail -4
	[ "$got" = "$want" ] || bad=$((bad + 1))
}
bad=0

gen() {
	$P --login --pin $PIN --keypairgen --always-auth "$@" >/dev/null 2>&1 ||
		{ echo "keygen $* failed"; exit 1; }
}

gen --key-type rsa:2048 --usage-sign --id 01 --label aa-rsa
gen --key-type EC:prime256v1 --usage-sign --usage-derive --id 02 --label aa-ec
gen --key-type ML-DSA-65 --id 03 --label aa-mldsa
gen --key-type ML-KEM-768 --usage-encapsulate --id 04 --label aa-mlkem

echo "=== private keys with CKA_ALWAYS_AUTHENTICATE"
$P --login --pin $PIN --list-objects --type privkey | grep -E "label|Access"

echo "=== re-authenticated after C_SignInit"
step "RSA sign" ok $P --login --pin $PIN --sign -m SHA256-RSA-PKCS --id 01 \
	-i /tmp/msg -o /tmp/sig1
step "ECDSA sign" ok $P --login --pin $PIN --sign -m ECDSA-SHA256 --id 02 \
	-i /tmp/msg -o /tmp/sig2
step "ML-DSA sign" ok $P --login --pin $PIN --sign -m ML-DSA --id 03 \
	-i /tmp/msg -o /tmp/sig3

echo "=== single-call functions"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
	-out /tmp/peer.pem 2>/dev/null
openssl pkey -in /tmp/peer.pem -pubout -outform DER -out /tmp/peer.der
# pkcs11-tool's derived key template (ENCRYPT + DECRYPT + WRAP + UNWRAP) is
# refused by the OP-TEE TA's key separation policy, for any key
case $M in *libckteec*) want=fail ;; *) want=ok ;; esac
step "ECDH derive (pkcs11-tool), no context login" $want \
	$P --login --pin $PIN --derive \
	-m ECDH1-DERIVE --id 02 -i /tmp/peer.der
# pkcs11-tool's derived key template sets ENCRYPT, DECRYPT, WRAP and UNWRAP
# together, which the OP-TEE TA refuses (TEMPLATE_INCONSISTENT) for any
# key; pkcs11-provider derives with its own template and, like pkcs11-tool,
# does no context-specific login for derive.
T=/tmp/aa-prov
mkdir -p $T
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
activate = 1
CNF
openssl pkey -in /tmp/peer.pem -pubout -out /tmp/peer.pub.pem
step "ECDH derive via pkcs11-provider, no context login" ok \
	env OPENSSL_CONF=$T/openssl.cnf openssl pkeyutl -derive \
	-inkey "pkcs11:token=aauth;object=aa-ec;type=private" \
	-peerkey /tmp/peer.pub.pem -out /tmp/ecdh.ss
# The same secret in software, from the token's public key
if env OPENSSL_CONF=$T/openssl.cnf openssl pkey \
	-in "pkcs11:token=aauth;object=aa-ec;type=public" -pubin -pubout \
	-out /tmp/aa-ec.pub.pem 2>/dev/null &&
   openssl pkeyutl -derive -inkey /tmp/peer.pem -peerkey /tmp/aa-ec.pub.pem \
	-out /tmp/ecdh.sw 2>/dev/null; then
	if cmp -s /tmp/ecdh.ss /tmp/ecdh.sw; then
		echo "    token and software ECDH secrets match"
	else
		echo "    token and software ECDH secrets differ (or no token secret)"
	fi
fi
step "ML-KEM encapsulate (public key)" ok $P --encapsulate -m ML-KEM --id 04 \
	--extractable --output-file /tmp/ct --secret-file /tmp/ss1
step "ML-KEM decapsulate, context login before the call" fail \
	$P --login --pin $PIN --decapsulate -m ML-KEM --id 04 --extractable \
	--input-file /tmp/ct --secret-file /tmp/ss2

echo "=== result $bad unexpected"
exit $bad
