#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: check that PKCS#11 clients reach libckteec through the
# PKCS#11 v3.x interfaces. Runs on the target image.
set -e
M=/usr/lib/libckteec.so.0

echo "=== pkcs11-tool -I"
pkcs11-tool --module "$M" -I
echo "=== pkcs11-tool -L"
pkcs11-tool --module "$M" -L

echo "=== pkcs11-provider"
export PKCS11_PROVIDER_MODULE="$M"
export PKCS11_PROVIDER_DEBUG=file:/tmp/p11prov.log,level:2
openssl list -providers -provider pkcs11 -provider default
# The module is only loaded on first use: open the (empty) token
openssl storeutl -provider pkcs11 -provider default 'pkcs11:' || true
grep -E "Populating Interfaces|Module Info" /tmp/p11prov.log ||
	{ cat /tmp/p11prov.log; false; }
echo "=== done"
