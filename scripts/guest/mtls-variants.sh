#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side, diagnostics: after pkcs11-idevid.sh has provisioned the token,
# try the mTLS data exchange in several ways to find out why application
# data does not come back in its step 6.
d=$(dirname "$0")
sh "$d/pkcs11-idevid.sh" > /tmp/idevid.log 2>&1
echo "idevid rc=$?"
T=/tmp/idevid
export OPENSSL_CONF=$T/openssl.cnf
KEY="pkcs11:token=pqc;object=idevid"
port=4440

run() { # name server-extra client-mode
	port=$((port + 1))
	openssl s_server -provider default -accept $port -naccept 1 -tls1_3 \
		-rev $2 -cert $T/srv.pem -key $T/srv.key -cert_chain $T/ca.pem \
		-CAfile $T/root.pem -Verify 3 -verify_return_error \
		> $T/srv-$1.log 2>&1 &
	srv=$!
	sleep 3
	case $3 in
	file) openssl s_client -connect localhost:$port -tls1_3 -ign_eof \
		-key "$KEY;type=private" -cert "$KEY;type=cert" \
		-cert_chain "pkcs11:token=pqc;object=idevid-ca;type=cert" \
		-CAfile $T/tok-root.pem < $T/req > $T/cli-$1.log 2>&1 & ;;
	pipe) (sleep 8; cat $T/req; sleep 8) | openssl s_client \
		-connect localhost:$port -tls1_3 \
		-key "$KEY;type=private" -cert "$KEY;type=cert" \
		-cert_chain "pkcs11:token=pqc;object=idevid-ca;type=cert" \
		-CAfile $T/tok-root.pem > $T/cli-$1.log 2>&1 & ;;
	esac
	cli=$!
	sleep 40
	kill $cli $srv 2>/dev/null
	wait $cli $srv 2>/dev/null
	echo "== $1: reply=$(grep -c 'SLTm CQP revo olleh' $T/cli-$1.log)" \
	     "established=$(grep -c 'CONNECTION ESTABLISHED' $T/srv-$1.log)"
	grep -a "error\|ERROR" $T/cli-$1.log $T/srv-$1.log | head -4
}

run a "" file
run b "" pipe
run c "-no_ticket" file
run d "-no_ticket" pipe
