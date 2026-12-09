#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Fetch the external test vectors used by the PQC verification harness from
# pinned upstream commits, and check them against SHA256SUMS.
#
#   NIST ACVP-Server  (public domain, US Government work)
#   C2SP Wycheproof   (Apache-2.0)
#   C2SP CCTV         (CC0-1.0)
#
# Run with --update-sums after deliberately moving a pin.
set -euo pipefail

ACVP=975de31eb83d87039ec88934fdc47d8c312b892d
WYCHEPROOF=65ca494727a52944c204441c860b039e6786b99b
CCTV=b88c4b206254ac543df240097e0f1fcc6a664821

here=$(dirname "$(realpath "$0")")
out=$here/vectors
raw=https://raw.githubusercontent.com

get() { # url dest [gunzip]
	[ -s "$2" ] && return 0
	mkdir -p "$(dirname "$2")"
	if [ "${3:-}" = gunzip ]; then
		curl -sfL "$1" | gunzip >"$2.tmp"
	else
		curl -sfL -o "$2.tmp" "$1"
	fi
	mv "$2.tmp" "$2"
}

for d in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 \
	 ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204 \
	 SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205; do
	get $raw/usnistgov/ACVP-Server/$ACVP/gen-val/json-files/$d/internalProjection.json \
	    "$out/acvp/$d/internalProjection.json"
done

for ps in 512 768 1024; do
	for t in test encaps_test keygen_seed_test semi_expanded_decaps_test; do
		get $raw/C2SP/wycheproof/$WYCHEPROOF/testvectors_v1/mlkem_${ps}_$t.json \
		    "$out/wycheproof/mlkem_${ps}_$t.json"
	done
	for d in strcmp unluckysample; do
		get $raw/C2SP/CCTV/$CCTV/ML-KEM/$d/ML-KEM-$ps.txt \
		    "$out/cctv/mlkem_${d}_$ps.txt"
	done
	get $raw/C2SP/CCTV/$CCTV/ML-KEM/modulus/ML-KEM-$ps.txt.gz \
	    "$out/cctv/mlkem_modulus_$ps.txt" gunzip
done
for ps in 44 65 87; do
	for t in sign_seed_test sign_noseed_test verify_test; do
		get $raw/C2SP/wycheproof/$WYCHEPROOF/testvectors_v1/mldsa_${ps}_$t.json \
		    "$out/wycheproof/mldsa_${ps}_$t.json"
	done
done

cd "$out"
if [ "${1:-}" = --update-sums ]; then
	find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum >SHA256SUMS
	echo "SHA256SUMS updated"
else
	sha256sum --quiet -c SHA256SUMS
	echo "all test vectors present and verified"
fi
