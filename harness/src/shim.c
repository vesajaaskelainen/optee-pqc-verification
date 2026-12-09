// SPDX-License-Identifier: BSD-2-Clause
/*
 * Host implementations of the OP-TEE services used by the PQC code:
 * crypto_rng_read(), memalign()/malloc()/calloc()/free() and
 * memzero_explicit(), instrumented for verification:
 *
 * - RNG: tests queue the exact bytes the code under test must draw and
 *   check afterwards that all of them, and nothing more, were consumed.
 *   In strict mode a read beyond the queue is a test failure; otherwise
 *   it is served from OpenSSL's RAND_bytes(). Reads can be made to fail.
 * - Heap: live/peak accounting, leak detection, and failure injection on
 *   the n-th allocation.
 */
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

void *harness_malloc(size_t size);
void *harness_calloc(size_t n, size_t size);
void *harness_memalign(size_t alignment, size_t size);
void harness_free(void *p);
void memzero_explicit(void *s, size_t count);
void free_wipe(void *p);
int consttime_memcmp(const void *p1, const void *p2, size_t nb);

#undef malloc
#undef calloc
#undef memalign
#undef free

/* RNG */

static uint8_t rng_q[4096];
static size_t rng_q_len;
static size_t rng_q_pos;
static bool rng_strict;
static bool rng_fail;
static size_t rng_overrun;
static size_t rng_calls;

void rng_reset(bool strict)
{
	rng_q_len = 0;
	rng_q_pos = 0;
	rng_strict = strict;
	rng_fail = false;
	rng_overrun = 0;
	rng_calls = 0;
}

void rng_push(const uint8_t *b, size_t len)
{
	if (rng_q_len + len > sizeof(rng_q)) {
		fprintf(stderr, "rng queue overflow\n");
		abort();
	}
	memcpy(rng_q + rng_q_len, b, len);
	rng_q_len += len;
}

void rng_push_mlkem_pct(void)
{
#if defined(CFG_CRYPTO_MLKEM_KEYGEN_PCT) && CFG_CRYPTO_MLKEM_KEYGEN_PCT
	static const uint8_t m[32] = { 0x77 };

	rng_push(m, sizeof(m));
#endif
}

void rng_push_mldsa_pct(void)
{
#if defined(CFG_CRYPTO_MLDSA_KEYGEN_PCT) && CFG_CRYPTO_MLDSA_KEYGEN_PCT
	static const uint8_t rnd[32] = { 0x77 };

	rng_push(rnd, sizeof(rnd));
#endif
}

void rng_set_fail(bool fail)
{
	rng_fail = fail;
}

size_t rng_unconsumed(void)
{
	return rng_q_len - rng_q_pos;
}

size_t rng_overrun_bytes(void)
{
	return rng_overrun;
}

size_t rng_call_count(void)
{
	return rng_calls;
}

TEE_Result crypto_rng_read(void *buf, size_t len)
{
	size_t n = rng_q_len - rng_q_pos;

	rng_calls++;
	if (rng_fail)
		return TEE_ERROR_GENERIC;
	if (n > len)
		n = len;
	memcpy(buf, rng_q + rng_q_pos, n);
	rng_q_pos += n;
	if (n < len) {
		rng_overrun += len - n;
		if (rng_strict)
			return TEE_ERROR_GENERIC;
		if (RAND_bytes((uint8_t *)buf + n, (int)(len - n)) != 1)
			return TEE_ERROR_GENERIC;
	}
	return TEE_SUCCESS;
}

/* Heap */

struct hdr {
	size_t size;
	void *raw;
};

static size_t heap_live;
static size_t heap_peak;
static size_t heap_allocs;
static size_t heap_fail_at;	/* 0: never */
static bool heap_fail_hit;

void heap_reset_stats(void)
{
	heap_peak = heap_live;
	heap_allocs = 0;
}

void heap_fail_nth(size_t n)
{
	heap_fail_at = n;
	heap_fail_hit = false;
	heap_allocs = 0;
}

bool heap_fail_triggered(void)
{
	return heap_fail_hit;
}

size_t heap_live_bytes(void)
{
	return heap_live;
}

size_t heap_peak_bytes(void)
{
	return heap_peak;
}

size_t heap_alloc_count(void)
{
	return heap_allocs;
}

void *harness_memalign(size_t alignment, size_t size)
{
	uint8_t *raw = NULL;
	uintptr_t p = 0;
	struct hdr *h = NULL;

	heap_allocs++;
	if (heap_fail_at && heap_allocs == heap_fail_at) {
		heap_fail_hit = true;
		return NULL;
	}
	if (alignment < sizeof(void *))
		alignment = sizeof(void *);
	raw = malloc(size + alignment + sizeof(*h));
	if (!raw)
		return NULL;
	p = ((uintptr_t)raw + sizeof(*h) + alignment - 1) & ~(alignment - 1);
	h = (struct hdr *)p - 1;
	h->size = size;
	h->raw = raw;
	/* Poison fresh memory so reads of uninitialized data show up */
	memset((void *)p, 0xa5, size);
	heap_live += size;
	if (heap_live > heap_peak)
		heap_peak = heap_live;
	return (void *)p;
}

void *harness_malloc(size_t size)
{
	return harness_memalign(16, size);
}

void *harness_calloc(size_t n, size_t size)
{
	void *p = NULL;

	if (size && n > SIZE_MAX / size)
		return NULL;
	p = harness_memalign(16, n * size);
	if (p)
		memset(p, 0, n * size);
	return p;
}

void harness_free(void *p)
{
	struct hdr *h = NULL;

	if (!p)
		return;
	h = (struct hdr *)p - 1;
	heap_live -= h->size;
	/* Catch use after free */
	memset(p, 0x5a, h->size);
	free(h->raw);
}

/* The heap poisons freed memory, which wipes it */
void free_wipe(void *p)
{
	harness_free(p);
}

int consttime_memcmp(const void *p1, const void *p2, size_t nb)
{
	const uint8_t *a = p1;
	const uint8_t *b = p2;
	uint8_t d = 0;
	size_t i = 0;

	for (i = 0; i < nb; i++)
		d |= a[i] ^ b[i];
	return d;
}

void memzero_explicit(void *s, size_t count)
{
	memset(s, 0, count);
	__asm__ volatile("" : : "r"(s) : "memory");
}
