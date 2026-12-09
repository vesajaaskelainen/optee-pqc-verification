#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: time ML-KEM, ML-DSA and SLH-DSA in the TEE with
# xtest --asym-perf, next to RSA and ECC in the TEE and to the same
# post-quantum algorithms in Linux with openssl speed.
#
# Each line gives the mean time of one operation and the coefficient of
# variation of the samples. A TEE time includes a world switch per sample
# (one invocation of the crypto_perf TA runs the operation once).
#
# Environment:
#   N=100       samples of the fast operations; the slow ones take fewer
#   SLHDSA=128  SLH-DSA sets: 128 (the four 128-bit sets), all (twelve) or
#               none
#   REF=y       RSA and ECC references in the TEE
#   OPENSSL=y   openssl speed of the post-quantum algorithms in Linux
#   MSG=256     message length of the signatures, in bytes

N=${N:-100}
SLHDSA=${SLHDSA:-128}
REF=${REF:-y}
OPENSSL=${OPENSSL:-y}
MSG=${MSG:-256}

fail=0

# run <label> <samples> <xtest --asym-perf arguments...>
run() {
	label=$1
	n=$2
	shift 2
	out=$(xtest --asym-perf "$@" -n "$n" 2>&1)
	ms=$(echo "$out" | sed -n 's/^\([0-9.]*\) ms\/op$/\1/p')
	cv=$(echo "$out" | sed -n 's/.*(cv \([0-9.a-z]*\)%).*/\1/p')
	if [ -z "$ms" ]; then
		printf '%-36s FAILED: %s\n' "$label" \
			"$(echo "$out" | tail -n 1)"
		fail=1
		return
	fi
	printf '%-36s %12s ms  cv %6s %%  n=%s\n' "$label" "$ms" "$cv" "$n"
}

echo "== TEE: ML-KEM (FIPS 203)"
for ps in 512 768 1024; do
	run "ML-KEM-$ps keygen" "$N" -a MLKEM_GENKEYPAIR -d $ps
	run "ML-KEM-$ps encapsulate" "$N" -a MLKEM_ENCAPSULATE -d $ps
	run "ML-KEM-$ps decapsulate" "$N" -a MLKEM_DECAPSULATE -d $ps
done

echo "== TEE: ML-DSA (FIPS 204), $MSG-byte message"
for ps in 44 65 87; do
	run "ML-DSA-$ps keygen" "$N" -a MLDSA_GENKEYPAIR -d $ps
	run "ML-DSA-$ps sign" "$N" -a MLDSA_SIGN -d $ps -k "$MSG"
	run "ML-DSA-$ps verify" "$N" -a MLDSA_VERIFY -d $ps -k "$MSG"
done

case $SLHDSA in
128)	slh_sets="SHA2-128s SHAKE-128s SHA2-128f SHAKE-128f" ;;
all)	slh_sets="SHA2-128s SHAKE-128s SHA2-128f SHAKE-128f
		  SHA2-192s SHAKE-192s SHA2-192f SHAKE-192f
		  SHA2-256s SHAKE-256s SHA2-256f SHAKE-256f" ;;
*)	slh_sets= ;;
esac
if [ -n "$slh_sets" ]; then
	echo "== TEE: SLH-DSA (FIPS 205), $MSG-byte message"
	# The "s" sets sign about 20 times slower than the "f" sets
	nf=$(( (N + 9) / 10 ))
	ns=$(( (N + 49) / 50 ))
	for set in $slh_sets; do
		case $set in
		*s) n=$ns ;;
		*) n=$nf ;;
		esac
		run "SLH-DSA-$set keygen" $n -a SLHDSA_GENKEYPAIR \
			-p "SLH-DSA-$set"
		run "SLH-DSA-$set sign" $n -a SLHDSA_SIGN -p "SLH-DSA-$set" \
			-k "$MSG"
		run "SLH-DSA-$set verify" "$nf" -a SLHDSA_VERIFY \
			-p "SLH-DSA-$set" -k "$MSG"
	done
fi

if [ "$REF" = y ]; then
	echo "== TEE: references"
	run "RSA-2048 keygen" $(( (N + 9) / 10 )) -a RSA_GENKEYPAIR -d 2048
	run "RSA-2048 PSS SHA-256 sign" "$N" \
		-a RSASSA_PKCS1_PSS_MGF1_SHA256_SIGN -d 2048
	run "RSA-2048 PSS SHA-256 verify" "$N" \
		-a RSASSA_PKCS1_PSS_MGF1_SHA256_VERIFY -d 2048
	run "RSA-3072 PSS SHA-256 sign" "$N" \
		-a RSASSA_PKCS1_PSS_MGF1_SHA256_SIGN -d 3072
	run "ECDSA P-256 sign" "$N" -a ECDSA_SIGN -d 256
	run "ECDSA P-256 verify" "$N" -a ECDSA_VERIFY -d 256
	run "ECDSA P-384 sign" "$N" -a ECDSA_SIGN -d 384
	run "ECDH P-256 keygen" "$N" -a ECDH -d 256
	run "X25519 keygen" "$N" -a X25519
fi

if [ "$OPENSSL" = y ] && command -v openssl > /dev/null; then
	echo "== Linux: openssl speed ($(openssl version | cut -d' ' -f1-2))"
	# A header line (KEM or signature columns), then a line per algorithm
	hdr=
	for alg in ML-KEM-512 ML-KEM-768 ML-KEM-1024 \
		   ML-DSA-44 ML-DSA-65 ML-DSA-87 \
		   $(for set in $slh_sets; do echo "SLH-DSA-$set"; done); do
		out=$(openssl speed -seconds 1 "$alg" 2>/dev/null | tail -n 2)
		h=$(echo "$out" | head -n 1)
		[ "$h" = "$hdr" ] || echo "$h"
		hdr=$h
		echo "$out" | tail -n 1
	done
fi

exit $fail
