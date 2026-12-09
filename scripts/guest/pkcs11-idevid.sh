#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: an IEEE 802.1AR-style IDevID provisioning flow with an ML-DSA
# key that never leaves the token, then mutual TLS with it:
#  1. the device key is generated in the token (pkcs11-tool),
#  2. a CSR is made with it through pkcs11-provider (OpenSSL),
#  3. a software manufacturing PKI (root CA ML-DSA-87, intermediate CA
#     ML-DSA-65) issues the certificate,
#  4. the device certificate and the whole chain (intermediate and root CA
#     certificates) are stored in the token next to the key,
#  5. they are read back (pkcs11-tool and pkcs11-provider), checked against
#     the root and the token's public key, and the key proves possession by
#     signing a challenge that verifies with the certificate,
#  6. TLS 1.3 with client authentication: the client's key, certificate
#     and chain all come from the token by pkcs11: URI; ML-DSA signatures
#     on both sides, ML-KEM hybrid key exchange.
M=${MODULE:-/usr/lib/libckteec.so.0}
P="pkcs11-tool --module $M --slot-index 0"
SO=12345678
PIN=1234
T=/tmp/idevid
fail=0
rm -rf $T && mkdir -p $T

# Run a command with a time limit (the image has no timeout(1))
limit() {
	secs=$1
	shift
	# Background jobs get /dev/null as stdin unless redirected explicitly
	"$@" <&0 &
	pid=$!
	( sleep $secs; kill $pid 2>/dev/null ) &
	dog=$!
	wait $pid
	rc=$?
	kill $dog 2>/dev/null
	return $rc
}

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
echo "=== 1. device key in the token"
$P --login --pin $PIN --keypairgen --key-type ML-DSA-65 --id 1d \
	--label idevid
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
activate = 1
CNF
export OPENSSL_CONF=$T/openssl.cnf
KEY="pkcs11:token=pqc;object=idevid"

cat > $T/ext.cnf <<EXT
# The profiles of github.com/dachaac/device-certificate-scripts
# (manufacturer-ca/openssl.cnf), with ML-DSA keys. ext_client there has
# keyUsage keyAgreement, digitalSignature: an ML-DSA key can only sign, so
# keyAgreement is left out.
[ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, cRLSign, keyCertSign

[subca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, cRLSign, keyCertSign

[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[idevid]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EXT

echo "=== manufacturing PKI (software): root ML-DSA-87, intermediate ML-DSA-65"
check openssl genpkey -provider default -algorithm ML-DSA-87 -out $T/root.key
check openssl req -new -x509 -provider default -key $T/root.key -days 3650 \
	-subj "/C=FI/O=Manufacturer/CN=Products Root CA" \
	-extensions ca -config $T/ext.cnf -out $T/root.pem
check openssl genpkey -provider default -algorithm ML-DSA-65 -out $T/ca.key
check openssl req -new -provider default -key $T/ca.key \
	-subj "/C=FI/O=Manufacturer/CN=Devices CA" -out $T/ca.csr
check openssl x509 -req -provider default -in $T/ca.csr -CA $T/root.pem \
	-CAkey $T/root.key -days 3650 -extfile $T/ext.cnf -extensions subca \
	-set_serial 0xca -out $T/ca.pem
check openssl verify -provider default -CAfile $T/root.pem $T/ca.pem

echo "=== 2. CSR signed by the token key"
check openssl req -new -key "$KEY;type=private" \
	-subj "/C=FI/O=Manufacturer/CN=IoT Device/serialNumber=K1234567" -out $T/dev.csr
check openssl req -in $T/dev.csr -verify -noout
check sh -c "openssl req -in $T/dev.csr -noout -text | grep -q 'ML-DSA-65'"
check sh -c "openssl req -in $T/dev.csr -noout -subject | grep -q 'serialNumber=K1234567'"

echo "=== 3. CA issues the IDevID certificate"
check openssl x509 -req -provider default -in $T/dev.csr -CA $T/ca.pem \
	-CAkey $T/ca.key -days 3650 -extfile $T/ext.cnf -extensions idevid \
	-set_serial 0x1d -out $T/dev.pem
check openssl x509 -in $T/dev.pem -outform DER -out $T/dev.der

echo "=== 4. certificate and chain stored in the token"
check $P --login --pin $PIN --write-object $T/dev.der --type cert \
	--id 1d --label idevid
check openssl x509 -in $T/ca.pem -outform DER -out $T/ca.der
check openssl x509 -in $T/root.pem -outform DER -out $T/root.der
check $P --login --pin $PIN --write-object $T/ca.der --type cert \
	--id ca --label idevid-ca
check $P --login --pin $PIN --write-object $T/root.der --type cert \
	--id 00 --label idevid-root
$P --list-objects --type cert

echo "=== 5. read back and checks"
check $P --read-object --type cert --id 1d --output-file $T/back.der
check cmp $T/dev.der $T/back.der
check openssl x509 -inform DER -in $T/back.der -out $T/back.pem
# The chain as stored in the token: intermediate and root
check sh -c "openssl storeutl -certs 'pkcs11:token=pqc;object=idevid-ca;type=cert' > $T/tok-ca.pem"
check sh -c "openssl storeutl -certs 'pkcs11:token=pqc;object=idevid-root;type=cert' > $T/tok-root.pem"
check sh -c "openssl x509 -in $T/tok-ca.pem -outform DER | cmp - $T/ca.der"
check sh -c "openssl x509 -in $T/tok-root.pem -outform DER | cmp - $T/root.der"
check openssl verify -provider default -CAfile $T/tok-root.pem \
	-untrusted $T/tok-ca.pem $T/back.pem
# The certificate holds the token's public key
check sh -c "openssl x509 -in $T/back.pem -noout -pubkey > $T/certpub.pem"
check openssl pkey -in "$KEY;type=public" -pubin -pubout -out $T/tokpub.pem
check cmp $T/certpub.pem $T/tokpub.pem
# pkcs11-provider finds the certificate by URI
check sh -c "openssl storeutl -certs '$KEY;type=cert' > $T/store.txt"
check sh -c "openssl x509 -in $T/store.txt -noout -subject | grep -q 'serialNumber=K1234567'"
# Proof of possession: the token signs, the certificate verifies
head -c 64 /dev/urandom > $T/challenge
check openssl pkeyutl -sign -inkey "$KEY;type=private" -in $T/challenge \
	-rawin -out $T/challenge.sig
check openssl pkeyutl -verify -provider default -certin -inkey $T/back.pem \
	-in $T/challenge -rawin -sigfile $T/challenge.sig

echo "=== 6. mutual TLS 1.3 with the token key"
check openssl genpkey -provider default -algorithm ML-DSA-44 -out $T/srv.key
check openssl req -new -provider default -key $T/srv.key -subj /CN=localhost \
	-out $T/srv.csr
check openssl x509 -req -provider default -in $T/srv.csr -CA $T/ca.pem \
	-CAkey $T/ca.key -days 30 -extfile $T/ext.cnf -extensions server \
	-set_serial 0x5e -out $T/srv.pem
# The server trusts only the root and requires a verified client
# certificate; it gets the intermediate from the client. -rev echoes each
# line back reversed.
openssl s_server -provider default -accept 4433 -naccept 1 \
	-tls1_3 -rev -cert $T/srv.pem -key $T/srv.key -cert_chain $T/ca.pem \
	-CAfile $T/root.pem -Verify 3 -verify_return_error \
	> $T/server.log 2>&1 &
srv=$!
sleep 3
# The client: key, certificate and chain from the token, trust anchor =
# the root as stored in the token
echo "hello over PQC mTLS" > $T/req
# -ign_eof keeps the client open after its input to read the reply; both
# sides are stopped after a fixed time (as in mtls-variants.sh)
openssl s_client -connect localhost:4433 -tls1_3 -servername localhost \
	-ign_eof -key "$KEY;type=private" -cert "$KEY;type=cert" \
	-cert_chain "pkcs11:token=pqc;object=idevid-ca;type=cert" \
	-CAfile $T/tok-root.pem -verify_return_error -verify 3 \
	< $T/req > $T/client.log 2>&1 &
cli=$!
sleep 40
kill $cli $srv 2>/dev/null
wait $cli $srv 2>/dev/null
check grep -q "Verification: OK" $T/client.log
check grep -qi "Peer signature type: mldsa44\|Peer signature type: ML-DSA-44" $T/client.log
check grep -q "Negotiated TLS1.3 group: X25519MLKEM768" $T/client.log
# Application data both ways, and the client chain the server verified
check grep -q "SLTm CQP revo olleh" $T/client.log
check grep -q "depth=0 C=FI, O=Manufacturer, CN=IoT Device, serialNumber=K1234567" $T/server.log
check grep -q "depth=1 C=FI, O=Manufacturer, CN=Devices CA" $T/server.log
grep -E "Protocol|Ciphersuite|Peer signature|Negotiated|Verification|Server certificate" $T/client.log | head -10
grep -iE "subject|issuer|verify|Client certificate|CN=" $T/server.log | head -10
if [ $fail != 0 ]; then
	echo "--- client log"; tail -30 $T/client.log
	echo "--- server log"; tail -30 $T/server.log
fi

echo "=== result $fail"
exit $fail
