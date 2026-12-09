#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: pkcs11-always-auth.sh on the OP-TEE PKCS#11 TA, then on
# kryoptic as the reference token. Exit status: that of the TA run.
d=$(dirname "$0")
echo "##### OP-TEE PKCS#11 TA"
sh "$d/pkcs11-always-auth.sh"
rc=$?
K=/usr/lib/pkcs11/kryoptic.so
if [ -f $K ]; then
	db=/tmp/kryoptic-aa
	rm -rf $db && mkdir -p $db
	cat > $db/kryoptic.conf <<CONF
[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "$db/kryoptic.sql"
CONF
	echo "##### kryoptic"
	KRYOPTIC_CONF=$db/kryoptic.conf MODULE=$K sh "$d/pkcs11-always-auth.sh"
	echo "##### kryoptic rc=$?"
fi
exit $rc
