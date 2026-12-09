// SPDX-License-Identifier: BSD-2-Clause
/*
 * Robustness of the OP-TEE PQC API:
 *  - misuse: unsupported parameter sets, short / wrong-length buffers,
 *    invalid sign parameters, inconsistent imported key pairs
 *  - RNG failure: operations needing randomness fail cleanly, the
 *    deterministic ones do not touch the RNG
 *  - allocation failure on every allocation of every operation: an error is
 *    returned, nothing leaks, and the next attempt succeeds
 *  - resource usage: peak heap and stack high-water mark of each operation,
 *    checked against budgets suitable for the OP-TEE core
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

#undef malloc
#undef free

static struct tally t_misuse = { .name = "robustness: misuse" };
static struct tally t_rng = { .name = "robustness: RNG failure" };
static struct tally t_oom = { .name = "robustness: alloc failure" };
static struct tally t_res = { .name = "robustness: resources" };

#define EXPECT(t, cond, src, ...) do {					\
	if (cond)							\
		tally_pass(t);						\
	else								\
		tally_fail(t, src, __VA_ARGS__);			\
} while (0)

/* A fully set-up context for one parameter set of both algorithms */
struct fixture {
	uint32_t kem_ps;
	uint32_t dsa_ps;
	struct mlkem_keypair kkp;
	struct mlkem_public_key kpub;
	struct mldsa_keypair dkp;
	struct mldsa_public_key dpub;
	uint8_t ct[1568];
	size_t ct_len;
	uint8_t ss[32];
	uint8_t msg[100];
	uint8_t sig[4627];
	size_t sig_len;
	/* scratch outputs for run_op(), kept off the probed stack */
	uint8_t out[4627];
	size_t out_len;
	uint8_t out_ss[32];
};

/* Fixed RNG input so that repeated runs take identical code paths */
/* Enough for key generation including the PCT (seed + encaps m / rnd) */
static const uint8_t fixed_rng[256] = { 1, 2, 3, 4, 5, 6, 7, 8 };

static bool fixture_init(struct fixture *f, uint32_t kem_ps, uint32_t dsa_ps)
{
	struct mldsa_sign_params p = { .deterministic = true };

	memset(f, 0, sizeof(*f));
	f->kem_ps = kem_ps;
	f->dsa_ps = dsa_ps;
	memset(f->msg, 0x42, sizeof(f->msg));
	rng_reset(false);
	if (crypto_acipher_alloc_mlkem_keypair(&f->kkp, kem_ps) ||
	    crypto_acipher_alloc_mlkem_public_key(&f->kpub, kem_ps) ||
	    crypto_acipher_alloc_mldsa_keypair(&f->dkp, dsa_ps) ||
	    crypto_acipher_alloc_mldsa_public_key(&f->dpub, dsa_ps) ||
	    crypto_acipher_gen_mlkem_key(&f->kkp) ||
	    crypto_acipher_gen_mldsa_key(&f->dkp))
		return false;
	memcpy(f->kpub.ek.data, f->kkp.ek.data, f->kkp.ek.len);
	memcpy(f->dpub.pk.data, f->dkp.pk.data, f->dkp.pk.len);
	f->ct_len = sizeof(f->ct);
	f->sig_len = sizeof(f->sig);
	return !crypto_acipher_mlkem_encaps(&f->kpub, f->ct, &f->ct_len,
					    f->ss) &&
	       !crypto_acipher_mldsa_sign(&f->dkp, &p, f->msg, sizeof(f->msg),
					  f->sig, &f->sig_len);
}

static void fixture_free(struct fixture *f)
{
	crypto_acipher_free_mlkem_keypair(&f->kkp);
	crypto_acipher_free_mlkem_public_key(&f->kpub);
	crypto_acipher_free_mldsa_keypair(&f->dkp);
	crypto_acipher_free_mldsa_public_key(&f->dpub);
}

static void misuse(void)
{
	static const uint32_t bad_ps[] = { 0, 1, 44, 511, 513, 769, 2048,
					   0xffffffff };
	static const uint32_t bad_dsa_ps[] = { 0, 1, 43, 45, 64, 512, 88,
					       0xffffffff };
	struct tally *t = &t_misuse;
	struct mlkem_keypair kk = { };
	struct mldsa_keypair dk = { };
	struct mldsa_sign_params p = { .deterministic = true };
	struct fixture f = { }, g = { };
	uint8_t buf[8192] = { };
	uint8_t ss[32] = { };
	size_t len = 0;
	size_t i = 0;

	for (i = 0; i < sizeof(bad_ps) / sizeof(bad_ps[0]); i++) {
		EXPECT(t, crypto_acipher_alloc_mlkem_keypair(&kk, bad_ps[i]) ==
			  TEE_ERROR_NOT_SUPPORTED &&
			  !crypto_mlkem_ek_size(bad_ps[i]), "mlkem ps",
		       "parameter set %u accepted", bad_ps[i]);
		crypto_acipher_free_mlkem_keypair(&kk);
	}
	for (i = 0; i < sizeof(bad_dsa_ps) / sizeof(bad_dsa_ps[0]); i++) {
		EXPECT(t, crypto_acipher_alloc_mldsa_keypair(&dk,
							     bad_dsa_ps[i]) ==
			  TEE_ERROR_NOT_SUPPORTED &&
			  !crypto_mldsa_sig_size(bad_dsa_ps[i]), "mldsa ps",
		       "parameter set %u accepted", bad_dsa_ps[i]);
		crypto_acipher_free_mldsa_keypair(&dk);
	}

	if (!fixture_init(&f, 768, 65) || !fixture_init(&g, 768, 65)) {
		tally_fail(t, "fixture", "setup failed");
		goto out;
	}

	/* Size query and short buffers */
	len = 0;
	EXPECT(t, crypto_acipher_mlkem_encaps(&f.kpub, NULL, &len, ss) ==
		  TEE_ERROR_SHORT_BUFFER && len == 1088, "encaps query",
	       "len %zu", len);
	len = 1087;
	EXPECT(t, crypto_acipher_mlkem_encaps(&f.kpub, buf, &len, ss) ==
		  TEE_ERROR_SHORT_BUFFER && len == 1088, "encaps short",
	       "len %zu", len);
	len = 3308;
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 1, buf, &len) ==
		  TEE_ERROR_SHORT_BUFFER && len == 3309, "sign short",
	       "len %zu", len);

	/* Wrong ciphertext / signature lengths */
	EXPECT(t, crypto_acipher_mlkem_decaps(&f.kkp, f.ct, f.ct_len - 1, ss) ==
		  TEE_ERROR_BAD_PARAMETERS, "decaps len-1", "accepted");
	EXPECT(t, crypto_acipher_mlkem_decaps(&f.kkp, f.ct, f.ct_len + 1, ss) ==
		  TEE_ERROR_BAD_PARAMETERS, "decaps len+1", "accepted");
	EXPECT(t, crypto_acipher_mldsa_verify(&f.dpub, &p, f.msg,
					      sizeof(f.msg), f.sig,
					      f.sig_len - 1) ==
		  TEE_ERROR_SIGNATURE_INVALID, "verify len-1", "accepted");
	memcpy(buf, f.sig, f.sig_len);
	EXPECT(t, crypto_acipher_mldsa_verify(&f.dpub, &p, f.msg,
					      sizeof(f.msg), buf,
					      f.sig_len + 1) ==
		  TEE_ERROR_SIGNATURE_INVALID, "verify len+1", "accepted");

	/* Invalid sign parameters */
	len = sizeof(buf);
	p.ctx = buf;
	p.ctx_len = 256;
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 1, buf, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "ctx 256", "accepted");
	EXPECT(t, crypto_acipher_mldsa_verify(&f.dpub, &p, f.msg,
					      sizeof(f.msg), f.sig,
					      f.sig_len) ==
		  TEE_ERROR_BAD_PARAMETERS, "verify ctx 256", "accepted");
	p.ctx_len = 1;
	p.ctx = NULL;
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 1, buf, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "ctx NULL", "accepted");
	p = (struct mldsa_sign_params){ .external_mu = true,
					.deterministic = true };
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 63, buf, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "mu 63 bytes", "accepted");
	p.ctx = f.msg;
	p.ctx_len = 1;
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 64, buf, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "mu with ctx", "accepted");
	p = (struct mldsa_sign_params){ .prehash = MLDSA_PREHASH_SHA256,
					.deterministic = true };
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 31, buf, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "prehash 31 bytes", "accepted");
	p.prehash = (enum mldsa_prehash)13;
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &p, f.msg, 32, buf, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "prehash 13", "accepted");
	/* Same message, different variant: must not verify */
	p = (struct mldsa_sign_params){ .prehash = MLDSA_PREHASH_NONE };
	p.ctx = f.msg;
	p.ctx_len = 1;
	EXPECT(t, crypto_acipher_mldsa_verify(&f.dpub, &p, f.msg,
					      sizeof(f.msg), f.sig,
					      f.sig_len) ==
		  TEE_ERROR_SIGNATURE_INVALID, "ctx mismatch", "verified");

	/* Inconsistent imported key pairs */
	memcpy(f.kkp.ek.data, g.kkp.ek.data, g.kkp.ek.len);
	EXPECT(t, crypto_acipher_mlkem_check_keypair(&f.kkp),
	       "mlkem ek of other key", "accepted");
	memcpy(f.kkp.ek.data, f.kpub.ek.data, f.kpub.ek.len);
	EXPECT(t, !crypto_acipher_mlkem_check_keypair(&f.kkp),
	       "mlkem restored", "rejected");
	f.kkp.dk.data[f.kkp.dk.len - 40] ^= 1;	/* in H(ek) */
	EXPECT(t, crypto_acipher_mlkem_check_keypair(&f.kkp),
	       "mlkem H(ek) corrupted", "accepted");
	f.kkp.dk.data[f.kkp.dk.len - 40] ^= 1;
	memcpy(f.dkp.pk.data, g.dkp.pk.data, g.dkp.pk.len);
	EXPECT(t, crypto_acipher_mldsa_check_keypair(&f.dkp),
	       "mldsa pk of other key", "accepted");
	memcpy(f.dkp.pk.data, f.dpub.pk.data, f.dpub.pk.len);
	/* s1 starts at 32+32+64; 0xff encodes coefficients out of range */
	f.dkp.sk.data[128] = 0xff;
	EXPECT(t, crypto_acipher_mldsa_check_keypair(&f.dkp),
	       "mldsa s1 out of range", "accepted");
	/* Key structures that were never filled in */
	memset(&kk, 0, sizeof(kk));
	EXPECT(t, crypto_acipher_mlkem_decaps(&kk, f.ct, f.ct_len, ss) ==
		  TEE_ERROR_BAD_PARAMETERS, "mlkem unallocated", "accepted");
out:
	fixture_free(&f);
	fixture_free(&g);
}

static void rng_failure(void)
{
	struct tally *t = &t_rng;
	struct fixture f = { };
	struct mldsa_sign_params det = { .deterministic = true };
	struct mldsa_sign_params hedged = { };
	uint8_t buf[4627] = { };
	uint8_t ss[32] = { };
	size_t len = 0;
	size_t i = 0;

	if (!fixture_init(&f, 1024, 87)) {
		tally_fail(t, "fixture", "setup failed");
		goto out;
	}
	rng_reset(true);
	rng_set_fail(true);
	EXPECT(t, crypto_acipher_gen_mlkem_key(&f.kkp) == TEE_ERROR_GENERIC,
	       "mlkem keygen", "succeeded without RNG");
	EXPECT(t, crypto_acipher_gen_mldsa_key(&f.dkp) == TEE_ERROR_GENERIC,
	       "mldsa keygen", "succeeded without RNG");
	len = sizeof(buf);
	memset(ss, 0xaa, sizeof(ss));
	EXPECT(t, crypto_acipher_mlkem_encaps(&f.kpub, buf, &len, ss) ==
		  TEE_ERROR_GENERIC, "encaps", "succeeded without RNG");
	/* No shared secret material may be left in the output */
	for (i = 0; i < sizeof(ss) && (ss[i] == 0xaa || !ss[i]); i++)
		;
	EXPECT(t, i == sizeof(ss), "encaps output", "partial secret");
	len = sizeof(buf);
	EXPECT(t, crypto_acipher_mldsa_sign(&f.dkp, &hedged, f.msg, 10, buf,
					    &len) == TEE_ERROR_GENERIC,
	       "hedged sign", "succeeded without RNG");
	/* Deterministic operations must not depend on the RNG */
	len = sizeof(buf);
	EXPECT(t, !crypto_acipher_mldsa_sign(&f.dkp, &det, f.msg, 10, buf,
					     &len), "det sign", "failed");
	EXPECT(t, !crypto_acipher_mlkem_decaps(&f.kkp, f.ct, f.ct_len, ss),
	       "decaps", "failed");
	EXPECT(t, !crypto_acipher_mldsa_verify(&f.dpub, &det, f.msg,
					       sizeof(f.msg), f.sig,
					       f.sig_len), "verify", "failed");
	EXPECT(t, !crypto_acipher_mldsa_check_keypair(&f.dkp) &&
		  !crypto_acipher_mlkem_check_keypair(&f.kkp), "key checks",
	       "failed");
	rng_set_fail(false);
out:
	fixture_free(&f);
}

/* Operations exercised under allocation failure and for resource usage */
enum op {
	OP_KEM_KEYGEN, OP_KEM_ENCAPS, OP_KEM_DECAPS, OP_KEM_CHECK,
	OP_DSA_KEYGEN, OP_DSA_SIGN, OP_DSA_VERIFY, OP_DSA_CHECK, OP_COUNT
};

static const char *const op_name[] = {
	"keygen", "encaps", "decaps", "check", "keygen", "sign", "verify",
	"check"
};

static TEE_Result run_op(struct fixture *f, enum op op)
{
	static const struct mldsa_sign_params hedged = { };
	static const struct mldsa_sign_params det = { .deterministic = true };

	/*
	 * Randomized operations get the same RNG bytes on every run: the
	 * number of rejection-sampling iterations (and so of allocations)
	 * depends on them.
	 */
	rng_reset(true);
	rng_push(fixed_rng, sizeof(fixed_rng));
	f->out_len = sizeof(f->out);
	switch (op) {
	case OP_KEM_KEYGEN:
		return crypto_acipher_gen_mlkem_key(&f->kkp);
	case OP_KEM_ENCAPS:
		return crypto_acipher_mlkem_encaps(&f->kpub, f->out,
						   &f->out_len, f->out_ss);
	case OP_KEM_DECAPS:
		return crypto_acipher_mlkem_decaps(&f->kkp, f->ct, f->ct_len,
						   f->out_ss);
	case OP_KEM_CHECK:
		return crypto_acipher_mlkem_check_keypair(&f->kkp);
	case OP_DSA_KEYGEN:
		return crypto_acipher_gen_mldsa_key(&f->dkp);
	case OP_DSA_SIGN:
		return crypto_acipher_mldsa_sign(&f->dkp, &hedged, f->msg,
						 sizeof(f->msg), f->out,
						 &f->out_len);
	case OP_DSA_VERIFY:
		return crypto_acipher_mldsa_verify(&f->dpub, &det, f->msg,
						   sizeof(f->msg), f->sig,
						   f->sig_len);
	case OP_DSA_CHECK:
		return crypto_acipher_mldsa_check_keypair(&f->dkp);
	case OP_COUNT:
		/* No-op: measures the probe's own overhead */
		return TEE_SUCCESS;
	default:
		return TEE_ERROR_GENERIC;
	}
}

static void alloc_failure(void)
{
	static const uint32_t kem[] = { 512, 768, 1024 };
	static const uint32_t dsa[] = { 44, 65, 87 };
	struct tally *t = &t_oom;
	struct fixture f = { };
	char src[64] = { };
	size_t n = 0, k = 0, live = 0;
	unsigned int ps = 0;
	enum op op = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	for (ps = 0; ps < 3; ps++) {
		if (!fixture_init(&f, kem[ps], dsa[ps])) {
			tally_fail(t, "fixture", "setup failed");
			fixture_free(&f);
			continue;
		}
		for (op = 0; op < OP_COUNT; op++) {
			snprintf(src, sizeof(src), "%s-%u %s",
				 op < OP_DSA_KEYGEN ? "ML-KEM" : "ML-DSA",
				 op < OP_DSA_KEYGEN ? kem[ps] : dsa[ps],
				 op_name[op]);
			/* Count the allocations of a successful run */
			heap_fail_nth(0);
			if (run_op(&f, op)) {
				tally_fail(t, src, "baseline failed");
				continue;
			}
			n = heap_alloc_count();
			for (k = 1; k <= n; k++) {
				live = heap_live_bytes();
				heap_fail_nth(k);
				res = run_op(&f, op);
				EXPECT(t, heap_fail_triggered() &&
					  res == TEE_ERROR_OUT_OF_MEMORY &&
					  heap_live_bytes() == live, src,
				       "allocation %zu/%zu failed (hit %d): "
				       "res %#x, %zd bytes leaked", k, n,
				       heap_fail_triggered(), res,
				       (ssize_t)(heap_live_bytes() - live));
				heap_fail_nth(0);
			}
			EXPECT(t, !run_op(&f, op), src, "no recovery");
		}
		fixture_free(&f);
	}
}

/* Stack high-water mark: run the operation on a painted stack */

#define PROBE_STACK_SIZE (256 * 1024)
#define PAINT 0xcd

struct probe {
	struct fixture *f;
	enum op op;
	TEE_Result res;
};

static void *probe_thread(void *arg)
{
	struct probe *p = arg;

	p->res = run_op(p->f, p->op);
	return NULL;
}

static size_t stack_usage(struct fixture *f, enum op op, TEE_Result *res)
{
	uint8_t *stack = aligned_alloc(4096, PROBE_STACK_SIZE);
	struct probe p = { .f = f, .op = op };
	pthread_attr_t attr;
	pthread_t th;
	size_t i = 0;

	memset(stack, PAINT, PROBE_STACK_SIZE);
	pthread_attr_init(&attr);
	pthread_attr_setstack(&attr, stack, PROBE_STACK_SIZE);
	pthread_create(&th, &attr, probe_thread, &p);
	pthread_join(th, NULL);
	pthread_attr_destroy(&attr);
	/* The stack grows down: find the lowest touched byte */
	for (i = 0; i < PROBE_STACK_SIZE && stack[i] == PAINT; i++)
		;
	free(stack);
	*res = p.res;
	return PROBE_STACK_SIZE - i;
}

/*
 * Budgets for the OP-TEE core. Stack: the measurement includes the
 * harness thread start-up (~1 KiB); OP-TEE core thread stacks are 8 KiB
 * (arm32) / 12 KiB (arm64) and are shared with the syscall path, so a PQC
 * operation should stay well below. Heap: CFG_CORE_HEAP_SIZE is 64 KiB by
 * default (96-192 KiB on QEMU).
 */
#define STACK_BUDGET	(6 * 1024)
#define HEAP_BUDGET	(32 * 1024)

static void resources(void)
{
	static const uint32_t kem[] = { 512, 768, 1024 };
	static const uint32_t dsa[] = { 44, 65, 87 };
	struct tally *t = &t_res;
	struct fixture f = { };
	char src[64] = { };
	size_t stack = 0, heap = 0, base = 0, overhead = 0;
	unsigned int ps = 0;
	enum op op = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	printf("\nPer-operation resource usage (REDUCE_RAM=%d, KEM PCT=%d, "
	       "DSA PCT=%d):\n",
#if defined(CFG_CRYPTO_MLDSA_REDUCE_RAM) && CFG_CRYPTO_MLDSA_REDUCE_RAM
	       1,
#else
	       0,
#endif
#if defined(CFG_CRYPTO_MLKEM_KEYGEN_PCT) && CFG_CRYPTO_MLKEM_KEYGEN_PCT
	       1,
#else
	       0,
#endif
#if defined(CFG_CRYPTO_MLDSA_KEYGEN_PCT) && CFG_CRYPTO_MLDSA_KEYGEN_PCT
	       1
#else
	       0
#endif
	       );
	if (!fixture_init(&f, 512, 44)) {
		tally_fail(t, "fixture", "setup failed");
		return;
	}
	overhead = stack_usage(&f, OP_COUNT, &res);
	fixture_free(&f);
	printf("  (stack figures exclude the %zu bytes of probe overhead)\n",
	       overhead);
	printf("  %-22s %10s %10s\n", "operation", "heap peak", "stack");
	for (ps = 0; ps < 3; ps++) {
		if (!fixture_init(&f, kem[ps], dsa[ps])) {
			tally_fail(t, "fixture", "setup failed");
			fixture_free(&f);
			continue;
		}
		for (op = 0; op < OP_COUNT; op++) {
			snprintf(src, sizeof(src), "%s-%u %s",
				 op < OP_DSA_KEYGEN ? "ML-KEM" : "ML-DSA",
				 op < OP_DSA_KEYGEN ? kem[ps] : dsa[ps],
				 op_name[op]);
			base = heap_live_bytes();
			heap_reset_stats();
			stack = stack_usage(&f, op, &res);
			stack = stack > overhead ? stack - overhead : 0;
			heap = heap_peak_bytes() - base;
			printf("  %-22s %10zu %10zu\n", src, heap, stack);
			EXPECT(t, !res, src, "failed: %#x", res);
#if !defined(__SANITIZE_ADDRESS__)
			/* ASan moves frames to a fake stack: not measurable */
			EXPECT(t, stack <= STACK_BUDGET, src,
			       "stack %zu > budget %d", stack, STACK_BUDGET);
#endif
#if defined(CFG_CRYPTO_MLDSA_REDUCE_RAM) && CFG_CRYPTO_MLDSA_REDUCE_RAM
			EXPECT(t, heap <= HEAP_BUDGET, src,
			       "heap %zu > budget %d", heap, HEAP_BUDGET);
#endif
		}
		fixture_free(&f);
	}
	printf("\n");
}

/*
 * SLH-DSA: the same checks for the 12 parameter sets. slhdsa.c allocates
 * only the key buffers; signing, verification and key checks run on the
 * stack.
 */
struct slh_fixture {
	uint32_t ps;
	struct slhdsa_keypair kp;
	struct slhdsa_public_key pub;
	uint8_t msg[100];
	uint8_t *sig;
	size_t sig_len;
	uint8_t *out;
	size_t out_len;
};

static void slh_fixture_free(struct slh_fixture *f)
{
	crypto_acipher_free_slhdsa_keypair(&f->kp);
	crypto_acipher_free_slhdsa_public_key(&f->pub);
	free(f->sig);
	free(f->out);
	f->sig = NULL;
	f->out = NULL;
}

static bool slh_fixture_init(struct slh_fixture *f, uint32_t ps)
{
	struct slhdsa_sign_params p = { .deterministic = true };

	memset(f, 0, sizeof(*f));
	f->ps = ps;
	memset(f->msg, 0x42, sizeof(f->msg));
	f->sig_len = crypto_slhdsa_sig_size(ps);
	f->out_len = f->sig_len;
	f->sig = malloc(f->sig_len);
	f->out = malloc(f->out_len);
	rng_reset(false);
	if (!f->sig || !f->out ||
	    crypto_acipher_alloc_slhdsa_keypair(&f->kp, ps) ||
	    crypto_acipher_alloc_slhdsa_public_key(&f->pub, ps) ||
	    crypto_acipher_gen_slhdsa_key(&f->kp))
		return false;
	memcpy(f->pub.pk.data, f->kp.pk.data, f->kp.pk.len);
	return !crypto_acipher_slhdsa_sign(&f->kp, &p, f->msg,
					   sizeof(f->msg), f->sig,
					   &f->sig_len);
}

static void slh_misuse(void)
{
	static const uint32_t bad_ps[] = { 0, 13, 128, 0xffffffff };
	struct tally *t = &t_misuse;
	struct slhdsa_keypair kp = { };
	struct slhdsa_sign_params p = { .deterministic = true };
	struct slh_fixture f = { }, g = { };
	uint8_t ctx[256] = { };
	size_t len = 0;
	size_t i = 0;

	for (i = 0; i < sizeof(bad_ps) / sizeof(bad_ps[0]); i++) {
		EXPECT(t, crypto_acipher_alloc_slhdsa_keypair(&kp, bad_ps[i]) ==
			  TEE_ERROR_NOT_SUPPORTED &&
			  !crypto_slhdsa_sig_size(bad_ps[i]) &&
			  !crypto_slhdsa_n(bad_ps[i]), "slhdsa ps",
		       "parameter set %u accepted", bad_ps[i]);
		crypto_acipher_free_slhdsa_keypair(&kp);
	}
	if (!slh_fixture_init(&f, SLHDSA_SHAKE_128F) ||
	    !slh_fixture_init(&g, SLHDSA_SHAKE_128F)) {
		tally_fail(t, "slhdsa fixture", "setup failed");
		goto out;
	}

	/* Size query and short buffers */
	len = 0;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 1, NULL,
					     &len) == TEE_ERROR_SHORT_BUFFER &&
		  len == f.sig_len, "slhdsa size query", "len %zu", len);
	len = f.sig_len - 1;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 1, f.out,
					     &len) == TEE_ERROR_SHORT_BUFFER &&
		  len == f.sig_len, "slhdsa short sig", "len %zu", len);
	len = f.sig_len;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 1, NULL,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa NULL sig", "accepted");
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, NULL, f.msg, 1, f.out,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa NULL params", "accepted");
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, NULL, 1, f.out,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa NULL msg", "accepted");

	/* Sign parameters */
	p.ctx = ctx;
	p.ctx_len = 256;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 1, f.out,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa ctx 256", "accepted");
	p.ctx = NULL;
	p.ctx_len = 1;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 1, f.out,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa NULL ctx", "accepted");
	p = (struct slhdsa_sign_params){ .prehash = MLDSA_PREHASH_SHA256,
					 .deterministic = true };
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 31, f.out,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa prehash 31 bytes", "accepted");
	p.prehash = (enum mldsa_prehash)13;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &p, f.msg, 32, f.out,
					     &len) == TEE_ERROR_BAD_PARAMETERS,
	       "slhdsa prehash 13", "accepted");

	/* Empty messages, given as NULL */
	p = (struct slhdsa_sign_params){ .deterministic = true };
	len = f.out_len;
	EXPECT(t, !crypto_acipher_slhdsa_sign(&f.kp, &p, NULL, 0, f.out,
					      &len) &&
		  !crypto_acipher_slhdsa_verify(&f.pub, &p, NULL, 0, f.out,
						len), "slhdsa empty message",
	       "failed");

	/* Same message, other variant or key: must not verify */
	EXPECT(t, crypto_acipher_slhdsa_verify(&f.pub, &p, f.msg,
					       sizeof(f.msg), f.sig,
					       f.sig_len - 1) ==
		  TEE_ERROR_SIGNATURE_INVALID, "slhdsa sig length",
	       "verified");
	p.ctx = f.msg;
	p.ctx_len = 1;
	EXPECT(t, crypto_acipher_slhdsa_verify(&f.pub, &p, f.msg,
					       sizeof(f.msg), f.sig,
					       f.sig_len) ==
		  TEE_ERROR_SIGNATURE_INVALID, "slhdsa ctx mismatch",
	       "verified");
	p = (struct slhdsa_sign_params){ .prehash = MLDSA_PREHASH_SHA512 };
	EXPECT(t, crypto_acipher_slhdsa_verify(&f.pub, &p, f.msg, 64, f.sig,
					       f.sig_len) ==
		  TEE_ERROR_SIGNATURE_INVALID, "slhdsa pure as prehash",
	       "verified");
	p = (struct slhdsa_sign_params){ };
	EXPECT(t, crypto_acipher_slhdsa_verify(&g.pub, &p, f.msg,
					       sizeof(f.msg), f.sig,
					       f.sig_len) ==
		  TEE_ERROR_SIGNATURE_INVALID, "slhdsa other key", "verified");

	/* Inconsistent imported key pairs */
	memcpy(f.kp.pk.data, g.kp.pk.data, g.kp.pk.len);
	EXPECT(t, crypto_acipher_slhdsa_check_keypair(&f.kp),
	       "slhdsa pk of other key", "accepted");
	memcpy(f.kp.pk.data, f.pub.pk.data, f.pub.pk.len);
	EXPECT(t, !crypto_acipher_slhdsa_check_keypair(&f.kp),
	       "slhdsa restored", "rejected");
	f.kp.sk.data[0] ^= 1;	/* SK.seed: PK.root no longer matches */
	EXPECT(t, crypto_acipher_slhdsa_check_keypair(&f.kp),
	       "slhdsa SK.seed corrupted", "accepted");
	f.kp.sk.data[0] ^= 1;
	/* Key structures that were never filled in */
	memset(&kp, 0, sizeof(kp));
	len = f.out_len;
	EXPECT(t, crypto_acipher_slhdsa_sign(&kp, &p, f.msg, 1, f.out, &len) ==
		  TEE_ERROR_BAD_PARAMETERS, "slhdsa unallocated", "accepted");
out:
	slh_fixture_free(&f);
	slh_fixture_free(&g);
}

static void slh_rng_failure(void)
{
	struct tally *t = &t_rng;
	struct slhdsa_sign_params det = { .deterministic = true };
	struct slhdsa_sign_params hedged = { };
	struct slh_fixture f = { };
	size_t len = 0;

	if (!slh_fixture_init(&f, SLHDSA_SHA2_128F)) {
		tally_fail(t, "slhdsa fixture", "setup failed");
		goto out;
	}
	rng_reset(true);
	rng_set_fail(true);
	EXPECT(t, crypto_acipher_gen_slhdsa_key(&f.kp) == TEE_ERROR_GENERIC,
	       "slhdsa keygen", "succeeded without RNG");
	memcpy(f.kp.sk.data + f.kp.pk.len, f.pub.pk.data, f.pub.pk.len);
	len = f.out_len;
	EXPECT(t, crypto_acipher_slhdsa_sign(&f.kp, &hedged, f.msg, 10, f.out,
					     &len) == TEE_ERROR_GENERIC,
	       "slhdsa hedged sign", "succeeded without RNG");
	rng_set_fail(false);
	/* The key pair as it was: regenerate is not possible, re-import */
	slh_fixture_free(&f);
	if (!slh_fixture_init(&f, SLHDSA_SHA2_128F)) {
		tally_fail(t, "slhdsa fixture", "setup failed");
		goto out;
	}
	rng_reset(true);
	rng_set_fail(true);
	len = f.out_len;
	EXPECT(t, !crypto_acipher_slhdsa_sign(&f.kp, &det, f.msg, 10, f.out,
					      &len) &&
		  !crypto_acipher_slhdsa_verify(&f.pub, &det, f.msg,
						sizeof(f.msg), f.sig,
						f.sig_len) &&
		  !crypto_acipher_slhdsa_check_keypair(&f.kp),
	       "slhdsa det sign, verify, check", "failed");
	rng_set_fail(false);
out:
	slh_fixture_free(&f);
}

static void slh_alloc_failure(void)
{
	struct tally *t = &t_oom;
	struct slhdsa_keypair kp = { };
	struct slhdsa_public_key pub = { };
	size_t live = heap_live_bytes();
	uint32_t ps = 0;
	size_t k = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	for (ps = SLHDSA_SHA2_128S; ps <= SLHDSA_SHAKE_256F; ps++) {
		for (k = 1; k <= 2; k++) {
			heap_fail_nth(k);
			res = crypto_acipher_alloc_slhdsa_keypair(&kp, ps);
			EXPECT(t, heap_fail_triggered() &&
				  res == TEE_ERROR_OUT_OF_MEMORY &&
				  heap_live_bytes() == live, "slhdsa alloc",
			       "ps %u allocation %zu: res %#x", ps, k, res);
			heap_fail_nth(0);
			crypto_acipher_free_slhdsa_keypair(&kp);
		}
		heap_fail_nth(1);
		res = crypto_acipher_alloc_slhdsa_public_key(&pub, ps);
		EXPECT(t, heap_fail_triggered() &&
			  res == TEE_ERROR_OUT_OF_MEMORY &&
			  heap_live_bytes() == live, "slhdsa alloc pub",
		       "ps %u: res %#x", ps, res);
		heap_fail_nth(0);
		crypto_acipher_free_slhdsa_public_key(&pub);
	}
}

enum slh_op { SLH_KEYGEN, SLH_SIGN, SLH_VERIFY, SLH_CHECK, SLH_COUNT };

struct slh_probe {
	struct slh_fixture *f;
	enum slh_op op;
	TEE_Result res;
};

static TEE_Result slh_run_op(struct slh_fixture *f, enum slh_op op)
{
	static const struct slhdsa_sign_params hedged = { };
	static const struct slhdsa_sign_params det = { .deterministic = true };

	rng_reset(true);
	rng_push(fixed_rng, 96);
	f->out_len = f->sig_len;
	switch (op) {
	case SLH_KEYGEN:
		return crypto_acipher_gen_slhdsa_key(&f->kp);
	case SLH_SIGN:
		return crypto_acipher_slhdsa_sign(&f->kp, &hedged, f->msg,
						  sizeof(f->msg), f->out,
						  &f->out_len);
	case SLH_VERIFY:
		return crypto_acipher_slhdsa_verify(&f->pub, &det, f->msg,
						    sizeof(f->msg), f->sig,
						    f->sig_len);
	case SLH_CHECK:
		return crypto_acipher_slhdsa_check_keypair(&f->kp);
	default:
		return TEE_SUCCESS;
	}
}

static void *slh_probe_thread(void *arg)
{
	struct slh_probe *p = arg;

	p->res = slh_run_op(p->f, p->op);
	return NULL;
}

static size_t slh_stack_usage(struct slh_fixture *f, enum slh_op op,
			      TEE_Result *res)
{
	uint8_t *stack = aligned_alloc(4096, PROBE_STACK_SIZE);
	struct slh_probe p = { .f = f, .op = op };
	pthread_attr_t attr;
	pthread_t th;
	size_t i = 0;

	memset(stack, PAINT, PROBE_STACK_SIZE);
	pthread_attr_init(&attr);
	pthread_attr_setstack(&attr, stack, PROBE_STACK_SIZE);
	pthread_create(&th, &attr, slh_probe_thread, &p);
	pthread_join(th, NULL);
	pthread_attr_destroy(&attr);
	for (i = 0; i < PROBE_STACK_SIZE && stack[i] == PAINT; i++)
		;
	free(stack);
	*res = p.res;
	return PROBE_STACK_SIZE - i;
}

static void slh_resources(void)
{
	static const char *const names[] = { "keygen", "sign", "verify",
					     "check" };
	struct tally *t = &t_res;
	struct slh_fixture f = { };
	char src[64] = { };
	size_t stack = 0, heap = 0, base = 0, overhead = 0;
	uint32_t ps = 0;
	enum slh_op op = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!slh_fixture_init(&f, SLHDSA_SHA2_128F)) {
		tally_fail(t, "slhdsa fixture", "setup failed");
		slh_fixture_free(&f);
		return;
	}
	overhead = slh_stack_usage(&f, SLH_COUNT, &res);
	slh_fixture_free(&f);
	printf("  %-22s %10s %10s\n", "SLH-DSA operation", "heap peak",
	       "stack");
	for (ps = SLHDSA_SHA2_128S; ps <= SLHDSA_SHAKE_256F; ps++) {
		if (!slh_fixture_init(&f, ps)) {
			tally_fail(t, "slhdsa fixture", "setup failed");
			slh_fixture_free(&f);
			continue;
		}
		for (op = 0; op < SLH_COUNT; op++) {
			snprintf(src, sizeof(src), "ps %2u %s", ps, names[op]);
			base = heap_live_bytes();
			heap_reset_stats();
			stack = slh_stack_usage(&f, op, &res);
			stack = stack > overhead ? stack - overhead : 0;
			heap = heap_peak_bytes() - base;
			printf("  %-22s %10zu %10zu\n", src, heap, stack);
			EXPECT(t, !res, src, "failed: %#x", res);
#if !defined(__SANITIZE_ADDRESS__)
			EXPECT(t, stack <= STACK_BUDGET, src,
			       "stack %zu > budget %d", stack, STACK_BUDGET);
#endif
			EXPECT(t, !heap, src, "heap %zu", heap);
		}
		slh_fixture_free(&f);
	}
	printf("\n");
}

int run_robustness(void)
{
	misuse();
	slh_misuse();
	rng_failure();
	slh_rng_failure();
	alloc_failure();
	slh_alloc_failure();
	resources();
	slh_resources();
	return tally_report(&t_misuse) + tally_report(&t_rng) +
	       tally_report(&t_oom) + tally_report(&t_res);
}
