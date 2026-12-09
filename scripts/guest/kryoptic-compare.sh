#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: run the PKCS#11 interop scripts against kryoptic, a software
# token, to compare its behaviour with the OP-TEE PKCS#11 TA on the same
# pkcs11-tool and OpenSSL steps.
d=$(dirname "$0")
K=/usr/lib/pkcs11/kryoptic.so
[ -f $K ] || { echo "kryoptic not in the image (KRYOPTIC=y)"; exit 2; }

rc=0
for s in pkcs11-mldsa pkcs11-mlkem pkcs11-provider pkcs11-idevid; do
	db=/tmp/kryoptic-$s
	rm -rf $db && mkdir -p $db
	cat > $db/kryoptic.conf <<CONF
[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "$db/kryoptic.sql"
CONF
	echo "##### $s on kryoptic"
	if KRYOPTIC_CONF=$db/kryoptic.conf MODULE=$K sh "$d/$s.sh"; then
		echo "##### $s on kryoptic: pass"
	else
		echo "##### $s on kryoptic: FAIL"
		rc=1
	fi
done
exit $rc
