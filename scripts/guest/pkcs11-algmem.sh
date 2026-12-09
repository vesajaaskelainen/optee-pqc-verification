#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: the same token workload for each key type, to compare the
# PKCS#11 TA's memory use (temporary PQCMEM probe, which restarts its
# measurement at each C_InitToken). For a signature algorithm: key pair in
# the token, sign / verify, CSR, a chain of the same family (root,
# intermediate, device) stored in the token, mTLS with the token key. For
# ML-KEM: key pair, encapsulation and decapsulation in the token.
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
T=/tmp/algmem
KEY="pkcs11:token=pqc;object=dev"
rm -rf $T && mkdir -p $T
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
cat > $T/ext.cnf <<EXT
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, cRLSign, keyCertSign
subjectKeyIdentifier = hash
[subca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
[dev]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
[srv]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
EXT
export OPENSSL_CONF=$T/openssl.cnf
port=4500

init() {
	$P --init-token --label pqc --so-pin $SO > /dev/null &&
	$P --init-pin --login --so-pin $SO --pin $PIN > /dev/null
}

# name, pkcs11-tool key type, openssl genpkey args for the CAs and server,
# digest option for signing (empty for EdDSA / ML-DSA)
sigwork() {
	name=$1 ktype=$2 gen=$3 dgst=$4
	r=0
	init || return 1
	$P --login --pin $PIN --keypairgen --key-type $ktype --id 01 \
		--label dev > /dev/null || return 2
	head -c 1000 /dev/urandom > $T/msg
	openssl pkeyutl -sign -inkey "$KEY;type=private" -in $T/msg -rawin \
		$dgst -out $T/sig || r=3
	openssl pkeyutl -verify -pubin -inkey "$KEY;type=public" -in $T/msg \
		-rawin $dgst -sigfile $T/sig > /dev/null || r=4
	for k in root ca srv; do
		openssl genpkey -provider default $gen -out $T/$k.key || r=5
	done
	openssl req -new -x509 -provider default -key $T/root.key -days 9 \
		-subj "/CN=$name root" -extensions ca -config $T/ext.cnf \
		-out $T/root.pem || r=6
	openssl req -new -provider default -key $T/ca.key \
		-subj "/CN=$name CA" -out $T/ca.csr &&
	openssl x509 -req -provider default -in $T/ca.csr -CA $T/root.pem \
		-CAkey $T/root.key -days 9 -extfile $T/ext.cnf -extensions subca \
		-set_serial 2 -out $T/ca.pem || r=7
	openssl req -new -key "$KEY;type=private" \
		-subj "/CN=dev/serialNumber=K1234567" -out $T/dev.csr &&
	openssl x509 -req -provider default -in $T/dev.csr -CA $T/ca.pem \
		-CAkey $T/ca.key -days 9 -extfile $T/ext.cnf -extensions dev \
		-set_serial 3 -out $T/dev.pem || r=8
	openssl req -new -provider default -key $T/srv.key -subj /CN=localhost \
		-out $T/srv.csr &&
	openssl x509 -req -provider default -in $T/srv.csr -CA $T/ca.pem \
		-CAkey $T/ca.key -days 9 -extfile $T/ext.cnf -extensions srv \
		-set_serial 4 -out $T/srv.pem || r=9
	for c in dev ca root; do
		openssl x509 -in $T/$c.pem -outform DER -out $T/$c.der
		$P --login --pin $PIN --write-object $T/$c.der --type cert \
			--id 0$((${#c} % 3)) --label $c > /dev/null || r=10
	done
	port=$((port + 1))
	openssl s_server -provider default -accept $port -naccept 1 -tls1_3 \
		-rev -cert $T/srv.pem -key $T/srv.key -cert_chain $T/ca.pem \
		-CAfile $T/root.pem -Verify 3 -verify_return_error \
		> $T/srv-$name.log 2>&1 &
	srv=$!
	sleep 3
	echo "hello $name" > $T/req
	openssl s_client -connect localhost:$port -tls1_3 -ign_eof \
		-key "$KEY;type=private" -cert "pkcs11:token=pqc;object=dev;type=cert" \
		-cert_chain "pkcs11:token=pqc;object=ca;type=cert" \
		-CAfile $T/root.pem < $T/req > $T/cli-$name.log 2>&1 &
	cli=$!
	sleep 30
	kill $cli $srv 2>/dev/null
	wait $cli $srv 2>/dev/null
	rev=$(echo "hello $name" | rev 2>/dev/null)
	grep -q "CONNECTION ESTABLISHED" $T/srv-$name.log || r=11
	[ -n "$rev" ] && { grep -q "$rev" $T/cli-$name.log || r=12; }
	return $r
}

kemwork() {
	name=$1 ktype=$2
	r=0
	init || return 1
	$P --login --pin $PIN --keypairgen --key-type $ktype \
		--usage-encapsulate --id 01 --label dev > /dev/null || return 2
	openssl pkeyutl -encap -propquery provider=pkcs11 -pubin \
		-inkey "$KEY;type=public" -out $T/ct -secret $T/ss1 || r=3
	openssl pkeyutl -decap -inkey "$KEY;type=private" -in $T/ct \
		-secret $T/ss2 || r=4
	cmp -s $T/ss1 $T/ss2 || r=5
	return $r
}

run() {
	echo "== start $1"
	"$@" > $T/$2.log 2>&1
	echo "== end $2 rc=$?"
}

run sigwork rsa2048 rsa:2048 "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "-digest sha256"
run sigwork rsa3072 rsa:3072 "-algorithm RSA -pkeyopt rsa_keygen_bits:3072" "-digest sha256"
run sigwork rsa4096 rsa:4096 "-algorithm RSA -pkeyopt rsa_keygen_bits:4096" "-digest sha256"
run sigwork p256 EC:prime256v1 "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "-digest sha256"
run sigwork p384 EC:secp384r1 "-algorithm EC -pkeyopt ec_paramgen_curve:P-384" "-digest sha384"
run sigwork p521 EC:secp521r1 "-algorithm EC -pkeyopt ec_paramgen_curve:P-521" "-digest sha512"
run sigwork ed25519 EC:edwards25519 "-algorithm ED25519" ""
run sigwork mldsa44 ML-DSA-44 "-algorithm ML-DSA-44" ""
run sigwork mldsa65 ML-DSA-65 "-algorithm ML-DSA-65" ""
run sigwork mldsa87 ML-DSA-87 "-algorithm ML-DSA-87" ""
run kemwork mlkem512 ML-KEM-512
run kemwork mlkem768 ML-KEM-768
run kemwork mlkem1024 ML-KEM-1024
exit 0
