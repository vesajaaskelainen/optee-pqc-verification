// SPDX-License-Identifier: BSD-2-Clause
/*
 * Known-answer tests: run records produced by tools/vec2tv.py through the
 * OP-TEE PQC API (core/crypto/mlkem.c, core/crypto/mldsa.c) exactly as the
 * TEE Core will use it: keys are imported into the key structures and
 * validated, randomness is drawn through crypto_rng_read().
 *
 * Record fields ("expect" is "ok" or "reject"):
 *   mlkem_keygen       ps seed ek dk
 *   mlkem_encaps       ps ek m [ct ss] expect
 *   mlkem_decaps       ps dk ct [ss] expect
 *   mlkem_seed_decaps  ps seed [ek] ct ss expect
 *   mlkem_check_ek     ps ek expect
 *   mlkem_check_dk     ps dk expect
 *   mldsa_keygen       ps seed pk sk
 *   mldsa_sign         ps [seed] [sk] pk msg ctx prehash extmu det [rnd]
 *                      sig expect
 *   mldsa_verify       ps pk msg ctx prehash extmu sig expect
 *   slhdsa_keygen      ps rnd sk pk
 *   slhdsa_sign        ps sk pk msg ctx prehash det [rnd] sig expect
 *   slhdsa_verify      ps pk msg ctx prehash sig expect
 *   skip               reason
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

#define MAX_FIELDS 16

struct rec {
	char op[32];
	char src[96];
	unsigned int nf;
	char *key[MAX_FIELDS];
	char *val[MAX_FIELDS];
};

static const char *field(struct rec *r, const char *k)
{
	unsigned int i = 0;

	for (i = 0; i < r->nf; i++)
		if (!strcmp(r->key[i], k))
			return r->val[i];
	return NULL;
}

static long field_int(struct rec *r, const char *k, long dflt)
{
	const char *v = field(r, k);

	return v ? strtol(v, NULL, 10) : dflt;
}

/* Decode optional hex field; returns false only on malformed input */
static bool field_bytes(struct rec *r, const char *k, struct bytes *b)
{
	const char *v = field(r, k);

	memset(b, 0, sizeof(*b));
	if (!v)
		return true;
	return hex_decode(v, b);
}

static bool expect_ok(struct rec *r)
{
	const char *e = field(r, "expect");

	return !e || !strcmp(e, "ok");
}

static bool eq(const struct bytes *b, const uint8_t *p, size_t len)
{
	return b->len == len && !memcmp(b->p, p, len);
}

/* Copy b into key buffer; false if the length does not match */
static bool load(struct pqc_buf *dst, const struct bytes *b)
{
	if (!b->set || b->len != dst->len)
		return false;
	memcpy(dst->data, b->p, b->len);
	return true;
}

#define CHECK_RNG(t, src) do {						\
	if (rng_unconsumed() || rng_overrun_bytes())			\
		tally_fail(t, src, "RNG: %zu bytes unconsumed, %zu "	\
			   "bytes beyond expected", rng_unconsumed(),	\
			   rng_overrun_bytes());			\
} while (0)

static struct tally t_mlkem = { .name = "vectors: ML-KEM" };
static struct tally t_mldsa = { .name = "vectors: ML-DSA" };
static struct tally t_slhdsa = { .name = "vectors: SLH-DSA" };

/*
 * dk = dk_PKE || ek || H(ek) || z: recover ek so that an imported dk-only
 * key can be represented as a full struct mlkem_keypair.
 */
static void ek_from_dk(struct mlkem_keypair *k)
{
	size_t offs = k->dk.len - k->ek.len - 64;

	memcpy(k->ek.data, k->dk.data + offs, k->ek.len);
}

static void do_mlkem(struct rec *r)
{
	struct tally *t = &t_mlkem;
	uint32_t ps = field_int(r, "ps", 0);
	struct bytes seed, ek, dk, m, ct, ss;
	struct mlkem_keypair kp = { };
	struct mlkem_public_key pub = { };
	uint8_t out_ct[2048] = { };
	size_t out_ct_len = sizeof(out_ct);
	uint8_t out_ss[MLKEM_SHARED_SECRET_SIZE] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	bool ok = expect_ok(r);
	bool fail = false;

	if (!field_bytes(r, "seed", &seed) || !field_bytes(r, "ek", &ek) ||
	    !field_bytes(r, "dk", &dk) || !field_bytes(r, "m", &m) ||
	    !field_bytes(r, "ct", &ct) || !field_bytes(r, "ss", &ss)) {
		tally_fail(t, r->src, "malformed record");
		goto out;
	}
	if (crypto_acipher_alloc_mlkem_keypair(&kp, ps) ||
	    crypto_acipher_alloc_mlkem_public_key(&pub, ps)) {
		tally_fail(t, r->src, "alloc ps %u", ps);
		goto out;
	}
	rng_reset(true);

	if (!strcmp(r->op, "mlkem_keygen")) {
		/* Through the random path, with the seed as RNG output */
		rng_push(seed.p, seed.len);
		rng_push_mlkem_pct();
		res = crypto_acipher_gen_mlkem_key(&kp);
		if (res || !eq(&ek, kp.ek.data, kp.ek.len) ||
		    !eq(&dk, kp.dk.data, kp.dk.len))
			fail = true;
		else if (crypto_acipher_mlkem_check_keypair(&kp))
			fail = true;
		/* An expanded key pair imported without its ek gets it back */
		memset(kp.ek.data, 0, kp.ek.len);
		if (!fail && (crypto_acipher_mlkem_derive_public_key(&kp) ||
			      !eq(&ek, kp.ek.data, kp.ek.len)))
			fail = true;
		CHECK_RNG(t, r->src);
		if (fail)
			tally_fail(t, r->src, "keygen res %#x", res);
		else
			tally_pass(t);
	} else if (!strcmp(r->op, "mlkem_encaps")) {
		if (!load(&pub.ek, &ek)) {
			fail = ok;	/* wrong ek length */
		} else {
			if (m.set)
				rng_push(m.p, m.len);
			res = crypto_acipher_mlkem_encaps(&pub, out_ct,
							  &out_ct_len, out_ss);
			if (ok)
				fail = res || (ct.set &&
					       !eq(&ct, out_ct, out_ct_len)) ||
				       (ss.set && !eq(&ss, out_ss,
						      sizeof(out_ss)));
			else
				fail = !res;
			if (ok)
				CHECK_RNG(t, r->src);
		}
		if (fail)
			tally_fail(t, r->src, "encaps res %#x expect %s", res,
				   ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else if (!strcmp(r->op, "mlkem_decaps") ||
		   !strcmp(r->op, "mlkem_check_dk")) {
		bool decaps = !strcmp(r->op, "mlkem_decaps");

		if (!load(&kp.dk, &dk)) {
			fail = ok;	/* wrong dk length */
			res = TEE_ERROR_BAD_PARAMETERS;
		} else {
			ek_from_dk(&kp);
			if (decaps)
				res = crypto_acipher_mlkem_decaps(&kp, ct.p,
								  ct.len,
								  out_ss);
			else
				res = crypto_acipher_mlkem_check_keypair(&kp);
			if (ok)
				fail = res || (ss.set &&
					       !eq(&ss, out_ss, sizeof(out_ss)));
			else
				fail = !res;
			/* Deriving ek runs the same checks */
			if (!decaps &&
			    !crypto_acipher_mlkem_derive_public_key(&kp) != !res)
				fail = true;
			/* Decapsulation never needs randomness */
			if (rng_call_count())
				fail = true;
		}
		if (fail)
			tally_fail(t, r->src, "%s res %#x expect %s", r->op,
				   res, ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else if (!strcmp(r->op, "mlkem_seed_decaps")) {
		rng_push_mlkem_pct();
		if (!load(&kp.seed, &seed) ||
		    crypto_acipher_mlkem_key_from_seed(&kp) ||
		    (ek.set && !eq(&ek, kp.ek.data, kp.ek.len))) {
			/* e.g. a seed of the wrong length: rejected on import */
			if (ok)
				tally_fail(t, r->src, "keygen from seed");
			else
				tally_pass(t);
			goto out;
		}
		res = crypto_acipher_mlkem_decaps(&kp, ct.p, ct.len, out_ss);
		if (ok)
			fail = res || !eq(&ss, out_ss, sizeof(out_ss));
		else
			fail = !res;
		if (fail)
			tally_fail(t, r->src, "decaps res %#x expect %s", res,
				   ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else if (!strcmp(r->op, "mlkem_check_ek")) {
		if (!load(&pub.ek, &ek))
			res = TEE_ERROR_BAD_PARAMETERS;
		else
			res = crypto_acipher_mlkem_check_public_key(&pub);
		if (ok == !!res)
			tally_fail(t, r->src, "check_ek res %#x expect %s", res,
				   ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else {
		tally_fail(t, r->src, "unknown op %s", r->op);
	}
out:
	crypto_acipher_free_mlkem_keypair(&kp);
	crypto_acipher_free_mlkem_public_key(&pub);
	bytes_free(&seed);
	bytes_free(&ek);
	bytes_free(&dk);
	bytes_free(&m);
	bytes_free(&ct);
	bytes_free(&ss);
}

static void do_mldsa(struct rec *r)
{
	struct tally *t = &t_mldsa;
	uint32_t ps = field_int(r, "ps", 0);
	struct bytes seed, sk, pk, msg, ctx, rnd, sig;
	struct mldsa_keypair kp = { };
	struct mldsa_public_key pub = { };
	struct mldsa_sign_params prm = { };
	uint8_t out_sig[8192] = { };
	size_t out_sig_len = sizeof(out_sig);
	TEE_Result res = TEE_ERROR_GENERIC;
	bool ok = expect_ok(r);
	bool fail = false;

	if (!field_bytes(r, "seed", &seed) || !field_bytes(r, "sk", &sk) ||
	    !field_bytes(r, "pk", &pk) || !field_bytes(r, "msg", &msg) ||
	    !field_bytes(r, "ctx", &ctx) || !field_bytes(r, "rnd", &rnd) ||
	    !field_bytes(r, "sig", &sig)) {
		tally_fail(t, r->src, "malformed record");
		goto out;
	}
	if (crypto_acipher_alloc_mldsa_keypair(&kp, ps) ||
	    crypto_acipher_alloc_mldsa_public_key(&pub, ps)) {
		tally_fail(t, r->src, "alloc ps %u", ps);
		goto out;
	}
	prm.ctx = ctx.p;
	prm.ctx_len = ctx.len;
	prm.prehash = field_int(r, "prehash", 0);
	prm.external_mu = field_int(r, "extmu", 0);
	prm.deterministic = field_int(r, "det", 0);
	rng_reset(true);

	if (!strcmp(r->op, "mldsa_keygen")) {
		rng_push(seed.p, seed.len);
		rng_push_mldsa_pct();
		res = crypto_acipher_gen_mldsa_key(&kp);
		if (res || !eq(&pk, kp.pk.data, kp.pk.len) ||
		    !eq(&sk, kp.sk.data, kp.sk.len) ||
		    crypto_acipher_mldsa_check_keypair(&kp))
			fail = true;
		/* An expanded key pair imported without its pk gets it back */
		memset(kp.pk.data, 0, kp.pk.len);
		if (!fail && (crypto_acipher_mldsa_derive_public_key(&kp) ||
			      !eq(&pk, kp.pk.data, kp.pk.len)))
			fail = true;
		if (fail)
			tally_fail(t, r->src, "keygen res %#x", res);
		else
			tally_pass(t);
		CHECK_RNG(t, r->src);
	} else if (!strcmp(r->op, "mldsa_sign")) {
		/* Import the key the way a TA would populate it */
		if (seed.set) {
			rng_push_mldsa_pct();
			if (!load(&kp.seed, &seed) ||
			    crypto_acipher_mldsa_key_from_seed(&kp) ||
			    !eq(&pk, kp.pk.data, kp.pk.len)) {
				/* e.g. wrong seed length: rejected on import */
				if (ok)
					tally_fail(t, r->src,
						   "keygen from seed");
				else
					tally_pass(t);
				goto out;
			}
		} else if (!load(&kp.sk, &sk) || !load(&kp.pk, &pk) ||
			   crypto_acipher_mldsa_check_keypair(&kp)) {
			/* Invalid private key rejected on import */
			if (ok)
				tally_fail(t, r->src, "key import rejected");
			else
				tally_pass(t);
			goto out;
		}
		if (!prm.deterministic)
			rng_push(rnd.p, rnd.len);
		res = crypto_acipher_mldsa_sign(&kp, &prm, msg.p, msg.len,
						out_sig, &out_sig_len);
		if (!ok) {
			fail = !res;
		} else {
			fail = res || !eq(&sig, out_sig, out_sig_len);
			CHECK_RNG(t, r->src);
			/* Self-consistency: our own signature verifies */
			memcpy(pub.pk.data, kp.pk.data, kp.pk.len);
			if (!fail &&
			    crypto_acipher_mldsa_verify(&pub, &prm, msg.p,
							msg.len, out_sig,
							out_sig_len))
				fail = true;
		}
		if (fail)
			tally_fail(t, r->src, "sign res %#x expect %s", res,
				   ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else if (!strcmp(r->op, "mldsa_verify")) {
		if (!load(&pub.pk, &pk))
			res = TEE_ERROR_BAD_PARAMETERS;	/* wrong pk length */
		else
			res = crypto_acipher_mldsa_verify(&pub, &prm, msg.p,
							  msg.len, sig.p,
							  sig.len);
		if (ok == !!res || rng_call_count())
			tally_fail(t, r->src, "verify res %#x expect %s", res,
				   ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else {
		tally_fail(t, r->src, "unknown op %s", r->op);
	}
out:
	crypto_acipher_free_mldsa_keypair(&kp);
	crypto_acipher_free_mldsa_public_key(&pub);
	bytes_free(&seed);
	bytes_free(&sk);
	bytes_free(&pk);
	bytes_free(&msg);
	bytes_free(&ctx);
	bytes_free(&rnd);
	bytes_free(&sig);
}

static void do_slhdsa(struct rec *r)
{
	struct tally *t = &t_slhdsa;
	uint32_t ps = field_int(r, "ps", 0);
	struct bytes sk, pk, msg, ctx, rnd, sig;
	struct slhdsa_keypair kp = { };
	struct slhdsa_public_key pub = { };
	struct slhdsa_sign_params prm = { };
	uint8_t *out_sig = NULL;
	size_t out_sig_len = 0;
	TEE_Result res = TEE_ERROR_GENERIC;
	bool ok = expect_ok(r);
	bool fail = false;

	if (!field_bytes(r, "sk", &sk) || !field_bytes(r, "pk", &pk) ||
	    !field_bytes(r, "msg", &msg) || !field_bytes(r, "ctx", &ctx) ||
	    !field_bytes(r, "rnd", &rnd) || !field_bytes(r, "sig", &sig)) {
		tally_fail(t, r->src, "malformed record");
		goto out;
	}
	if (crypto_acipher_alloc_slhdsa_keypair(&kp, ps) ||
	    crypto_acipher_alloc_slhdsa_public_key(&pub, ps)) {
		tally_fail(t, r->src, "alloc ps %u", ps);
		goto out;
	}
	prm.ctx = ctx.p;
	prm.ctx_len = ctx.len;
	prm.prehash = field_int(r, "prehash", 0);
	prm.deterministic = field_int(r, "det", 0);
	rng_reset(true);

	if (!strcmp(r->op, "slhdsa_keygen")) {
		/* SK.seed, SK.prf and PK.seed through the random path */
		rng_push(rnd.p, rnd.len);
		res = crypto_acipher_gen_slhdsa_key(&kp);
		if (res || !eq(&sk, kp.sk.data, kp.sk.len) ||
		    !eq(&pk, kp.pk.data, kp.pk.len) ||
		    crypto_acipher_slhdsa_check_keypair(&kp))
			fail = true;
		/* A wrong root is rejected on import */
		kp.sk.data[kp.sk.len - 1] ^= 1;
		kp.pk.data[kp.pk.len - 1] ^= 1;
		if (!fail && !crypto_acipher_slhdsa_check_keypair(&kp))
			fail = true;
		if (fail)
			tally_fail(t, r->src, "keygen res %#x", res);
		else
			tally_pass(t);
		CHECK_RNG(t, r->src);
	} else if (!strcmp(r->op, "slhdsa_sign")) {
		if (!load(&kp.sk, &sk) || !load(&kp.pk, &pk) ||
		    crypto_acipher_slhdsa_check_keypair(&kp)) {
			tally_fail(t, r->src, "key import rejected");
			goto out;
		}
		out_sig_len = crypto_slhdsa_sig_size(ps);
		out_sig = malloc(out_sig_len);
		if (!out_sig) {
			tally_fail(t, r->src, "out of memory");
			goto out;
		}
		if (!prm.deterministic)
			rng_push(rnd.p, rnd.len);
		res = crypto_acipher_slhdsa_sign(&kp, &prm, msg.p, msg.len,
						 out_sig, &out_sig_len);
		fail = res || !eq(&sig, out_sig, out_sig_len);
		CHECK_RNG(t, r->src);
		/* Self-consistency: our own signature verifies */
		memcpy(pub.pk.data, kp.pk.data, kp.pk.len);
		if (!fail && crypto_acipher_slhdsa_verify(&pub, &prm, msg.p,
							  msg.len, out_sig,
							  out_sig_len))
			fail = true;
		if (fail)
			tally_fail(t, r->src, "sign res %#x", res);
		else
			tally_pass(t);
	} else if (!strcmp(r->op, "slhdsa_verify")) {
		if (!load(&pub.pk, &pk))
			res = TEE_ERROR_BAD_PARAMETERS;	/* wrong pk length */
		else
			res = crypto_acipher_slhdsa_verify(&pub, &prm, msg.p,
							   msg.len, sig.p,
							   sig.len);
		if (ok == !!res || rng_call_count())
			tally_fail(t, r->src, "verify res %#x expect %s", res,
				   ok ? "ok" : "reject");
		else
			tally_pass(t);
	} else {
		tally_fail(t, r->src, "unknown op %s", r->op);
	}
out:
	free(out_sig);
	crypto_acipher_free_slhdsa_keypair(&kp);
	crypto_acipher_free_slhdsa_public_key(&pub);
	bytes_free(&sk);
	bytes_free(&pk);
	bytes_free(&msg);
	bytes_free(&ctx);
	bytes_free(&rnd);
	bytes_free(&sig);
}

static void dispatch(struct rec *r)
{
	size_t live = heap_live_bytes();

	struct tally *t = &t_mlkem;

	if (!strncmp(r->src, "acvp-slhdsa-", 12) ||
	    !strncmp(r->op, "slhdsa_", 7))
		t = &t_slhdsa;
	else if (!strncmp(r->src, "acvp-sig", 8) ||
		 !strncmp(r->op, "mldsa_", 6))
		t = &t_mldsa;

	if (!strcmp(r->op, "skip")) {
		tally_skip(t);
		return;
	}
	if (!strncmp(r->op, "mlkem_", 6))
		do_mlkem(r);
	else if (!strncmp(r->op, "mldsa_", 6))
		do_mldsa(r);
	else if (!strncmp(r->op, "slhdsa_", 7))
		do_slhdsa(r);
	else
		tally_fail(t, r->src, "unknown op %s", r->op);
	if (heap_live_bytes() != live)
		tally_fail(t, r->src, "heap leak of %zu bytes",
			   heap_live_bytes() - live);
}

int run_vectors(const char *path)
{
	FILE *f = fopen(path, "r");
	char *line = NULL;
	size_t cap = 0;
	ssize_t n = 0;
	struct rec r = { };
	unsigned int i = 0;

	if (!f) {
		perror(path);
		return 1;
	}
	while ((n = getline(&line, &cap, f)) >= 0) {
		char *sp = NULL;

		while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = '\0';
		if (!n) {
			if (r.op[0])
				dispatch(&r);
			for (i = 0; i < r.nf; i++) {
				free(r.key[i]);
				free(r.val[i]);
			}
			memset(&r, 0, sizeof(r));
			continue;
		}
		sp = strchr(line, ' ');
		if (!sp)
			continue;
		*sp = '\0';
		if (!strcmp(line, "op"))
			snprintf(r.op, sizeof(r.op), "%s", sp + 1);
		else if (!strcmp(line, "src"))
			snprintf(r.src, sizeof(r.src), "%s", sp + 1);
		else if (r.nf < MAX_FIELDS) {
			r.key[r.nf] = strdup(line);
			r.val[r.nf] = strdup(sp + 1);
			r.nf++;
		}
	}
	if (r.op[0])
		dispatch(&r);
	for (i = 0; i < r.nf; i++) {
		free(r.key[i]);
		free(r.val[i]);
	}
	free(line);
	fclose(f);
	return 0;
}

int report_vectors(void);
int report_vectors(void)
{
	return tally_report(&t_mlkem) + tally_report(&t_mldsa) +
	       tally_report(&t_slhdsa);
}
