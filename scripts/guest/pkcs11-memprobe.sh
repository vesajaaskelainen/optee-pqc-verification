#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: run the PKCS#11 workloads on an image whose PKCS#11 TA has the
# temporary PQCMEM probe, which restarts its measurement at each
# C_InitToken. The probe lines go to the secure console (serial1.log); the
# workload order here (== start / == end) maps them to workloads.
d=$(dirname "$0")
sh "$d/pkcs11-algmem.sh"
for s in pkcs11-idevid pkcs11-provider; do
	echo "== start $s"
	sh "$d/$s.sh" > /tmp/$s.log 2>&1
	echo "== end $s rc=$?"
done
grep -a "^FAIL" /tmp/pkcs11-idevid.log
# Each xtest case separately, after a marker C_InitToken on token slot 2
# (the label names the case in the probe output; xtest uses its own slot)
M=/usr/lib/libckteec.so.0
for n in $(seq 1000 1040); do
	t=pkcs11_$n
	pkcs11-tool --module $M --slot-index 2 --init-token \
		--label "mark $t" --so-pin 12345678 > /dev/null 2>&1
	xtest $t > /tmp/xtest-$t.log 2>&1
	rc=$?
	grep -q "0 test cases" /tmp/xtest-$t.log && continue
	echo "== xtest $t rc=$rc $(grep 'subtests' /tmp/xtest-$t.log)"
done
exit 0
