/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef HARNESS_H
#define HARNESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <crypto/crypto.h>
#include <crypto/crypto_pqc.h>

/* shim.c */
void rng_reset(bool strict);
void rng_push(const uint8_t *b, size_t len);
void rng_set_fail(bool fail);
size_t rng_unconsumed(void);
size_t rng_overrun_bytes(void);
size_t rng_call_count(void);
/*
 * With the keygen pairwise consistency test configured, key generation
 * (also from a seed) draws 32 more bytes: m for the test encapsulation
 * (ML-KEM) or rnd for the hedged test signature (ML-DSA). Queue them so
 * that strict RNG accounting stays exact.
 */
void rng_push_mlkem_pct(void);
void rng_push_mldsa_pct(void);
void heap_reset_stats(void);
void heap_fail_nth(size_t n);
bool heap_fail_triggered(void);
size_t heap_live_bytes(void);
size_t heap_peak_bytes(void);
size_t heap_alloc_count(void);

/* report.c */
struct tally {
	const char *name;
	unsigned long pass;
	unsigned long fail;
	unsigned long skip;
};

extern int verbose;
void tally_pass(struct tally *t);
void tally_skip(struct tally *t);
void tally_fail(struct tally *t, const char *src, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
int tally_report(struct tally *t);

struct bytes {
	uint8_t *p;
	size_t len;
	bool set;
};

bool hex_decode(const char *hex, struct bytes *b);
void bytes_free(struct bytes *b);
void hexdump(const char *label, const uint8_t *p, size_t len);

/* suites, each returns the number of failures */
int run_vectors(const char *path);
int run_accumulated(bool full);
int run_openssl(unsigned int iters);
int run_robustness(void);

#endif
