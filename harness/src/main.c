// SPDX-License-Identifier: BSD-2-Clause
/*
 * PQC verification harness for OP-TEE.
 *
 * Builds the OP-TEE PQC code (vendored mlkem-native/mldsa-native with the
 * OP-TEE configuration, and core/crypto/{mlkem,mldsa}.c) for the host and
 * runs:
 *   vectors      NIST ACVP, Wycheproof and CCTV known-answer tests
 *   accumulated  CCTV accumulated tests (ML-KEM 10k, ML-DSA 100 / 10k)
 *   openssl      randomized differential testing against OpenSSL >= 3.5
 *   robustness   API misuse, allocation and RNG failure injection, leaks,
 *                and peak heap usage per operation
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

int report_vectors(void);

static void usage(const char *p)
{
	fprintf(stderr,
		"usage: %s [-v] [--full] [--iters N] suite [files...]\n"
		"  suites: vectors <tv files...> | accumulated | openssl |\n"
		"          robustness\n", p);
	exit(2);
}

int main(int argc, char *argv[])
{
	bool full = false;
	unsigned int iters = 200;
	int fails = 0;
	int i = 1;

	for (; i < argc && argv[i][0] == '-'; i++) {
		if (!strcmp(argv[i], "-v"))
			verbose = 1;
		else if (!strcmp(argv[i], "--full"))
			full = true;
		else if (!strcmp(argv[i], "--iters") && i + 1 < argc)
			iters = strtoul(argv[++i], NULL, 0);
		else
			usage(argv[0]);
	}
	if (i >= argc)
		usage(argv[0]);

	if (!strcmp(argv[i], "vectors")) {
		for (i++; i < argc; i++)
			fails += run_vectors(argv[i]);
		fails += report_vectors();
	} else if (!strcmp(argv[i], "accumulated")) {
		fails += run_accumulated(full);
	} else if (!strcmp(argv[i], "openssl")) {
		fails += run_openssl(iters);
	} else if (!strcmp(argv[i], "robustness")) {
		fails += run_robustness();
	} else {
		usage(argv[0]);
	}
	if (heap_live_bytes()) {
		fprintf(stderr, "FAIL: %zu bytes leaked\n", heap_live_bytes());
		fails++;
	}
	return fails ? 1 : 0;
}
