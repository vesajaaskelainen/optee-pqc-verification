// SPDX-License-Identifier: BSD-2-Clause
/*
 * Randomized differential testing of the OP-TEE PQC API against OpenSSL
 * (>= 3.5, an independent ML-KEM / ML-DSA / SLH-DSA implementation).
 *
 * Wherever both sides are deterministic given the same inputs, outputs must
 * be byte-identical: key generation from a seed, encapsulation with a fixed
 * m, implicit-rejection keys for corrupted ciphertexts, deterministic
 * signatures and hedged signatures with fixed rnd. Accept/reject decisions
 * must agree on corrupted keys, ciphertexts, signatures and messages.
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

#define OSSL_OK(x) ((x) > 0)

static uint32_t rnd32(void)
{
	uint32_t v = 0;

	RAND_bytes((uint8_t *)&v, sizeof(v));
	return v;
}

static EVP_PKEY *ossl_keygen_seed(const char *alg, const uint8_t *seed,
				  size_t seed_len)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	OSSL_PARAM p[] = {
		OSSL_PARAM_octet_string("seed", (void *)seed, seed_len),
		OSSL_PARAM_END
	};
	EVP_PKEY *pk = NULL;

	if (!ctx || !OSSL_OK(EVP_PKEY_keygen_init(ctx)) ||
	    !OSSL_OK(EVP_PKEY_CTX_set_params(ctx, p)) ||
	    !OSSL_OK(EVP_PKEY_generate(ctx, &pk)))
		pk = NULL;
	EVP_PKEY_CTX_free(ctx);
	return pk;
}

static EVP_PKEY *ossl_import(const char *alg, const char *which,
			     const uint8_t *b, size_t len)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	OSSL_PARAM p[] = {
		OSSL_PARAM_octet_string(which, (void *)b, len),
		OSSL_PARAM_END
	};
	EVP_PKEY *pk = NULL;
	int sel = strcmp(which, OSSL_PKEY_PARAM_PUB_KEY) ?
		  EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;

	if (!ctx || !OSSL_OK(EVP_PKEY_fromdata_init(ctx)) ||
	    !OSSL_OK(EVP_PKEY_fromdata(ctx, &pk, sel, p)))
		pk = NULL;
	EVP_PKEY_CTX_free(ctx);
	ERR_clear_error();
	return pk;
}

static bool ossl_get(EVP_PKEY *pk, const char *which, uint8_t *b, size_t len)
{
	size_t got = 0;

	return OSSL_OK(EVP_PKEY_get_octet_string_param(pk, which, b, len,
							&got)) &&
	       got == len;
}

/* ML-KEM */

static bool ossl_encaps(EVP_PKEY *pk, const uint8_t m[32], uint8_t *ct,
			size_t ct_len, uint8_t ss[32])
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
	OSSL_PARAM p[] = {
		OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, (void *)m, 32),
		OSSL_PARAM_END
	};
	size_t cl = ct_len, sl = 32;
	bool ok = ctx && OSSL_OK(EVP_PKEY_encapsulate_init(ctx, p)) &&
		  OSSL_OK(EVP_PKEY_encapsulate(ctx, ct, &cl, ss, &sl)) &&
		  cl == ct_len && sl == 32;

	EVP_PKEY_CTX_free(ctx);
	return ok;
}

static bool ossl_decaps(EVP_PKEY *pk, const uint8_t *ct, size_t ct_len,
			uint8_t ss[32])
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
	size_t sl = 32;
	bool ok = ctx && OSSL_OK(EVP_PKEY_decapsulate_init(ctx, NULL)) &&
		  OSSL_OK(EVP_PKEY_decapsulate(ctx, ss, &sl, ct, ct_len)) &&
		  sl == 32;

	EVP_PKEY_CTX_free(ctx);
	return ok;
}

static void mlkem_iter(struct tally *t, uint32_t ps, unsigned int it)
{
	char alg[16] = { }, src[48] = { };
	uint8_t seed[64] = { }, m[32] = { };
	uint8_t ek[1568] = { }, dk[3168] = { };
	uint8_t ct_o[1568] = { }, ct_t[1568] = { };
	uint8_t ss_o[32] = { }, ss_t[32] = { };
	size_t ek_len = crypto_mlkem_ek_size(ps);
	size_t dk_len = crypto_mlkem_dk_size(ps);
	size_t ct_len = crypto_mlkem_ct_size(ps);
	size_t len = 0;
	struct mlkem_keypair kp = { };
	struct mlkem_public_key pub = { };
	EVP_PKEY *ok_key = NULL, *peer = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	bool ossl_ok = false;
	unsigned int i = 0;

	snprintf(alg, sizeof(alg), "ML-KEM-%u", ps);
	snprintf(src, sizeof(src), "%s #%u", alg, it);
	RAND_bytes(seed, sizeof(seed));
	RAND_bytes(m, sizeof(m));
	if (crypto_acipher_alloc_mlkem_keypair(&kp, ps) ||
	    crypto_acipher_alloc_mlkem_public_key(&pub, ps)) {
		tally_fail(t, src, "alloc");
		goto out;
	}

	/* 1. Key generation from the same seed: identical ek and dk */
	rng_reset(true);
	rng_push(seed, 64);
	rng_push_mlkem_pct();
	ok_key = ossl_keygen_seed(alg, seed, 64);
	if (crypto_acipher_gen_mlkem_key(&kp) || !ok_key ||
	    !ossl_get(ok_key, OSSL_PKEY_PARAM_PUB_KEY, ek, ek_len) ||
	    !ossl_get(ok_key, OSSL_PKEY_PARAM_PRIV_KEY, dk, dk_len) ||
	    memcmp(ek, kp.ek.data, ek_len) || memcmp(dk, kp.dk.data, dk_len)) {
		tally_fail(t, src, "keygen differs");
		goto out;
	}
	memcpy(pub.ek.data, kp.ek.data, ek_len);

	/* 2. Encapsulation with the same m: identical ct and K */
	rng_reset(true);
	rng_push(m, 32);
	len = sizeof(ct_t);
	if (crypto_acipher_mlkem_encaps(&pub, ct_t, &len, ss_t) ||
	    len != ct_len || !ossl_encaps(ok_key, m, ct_o, ct_len, ss_o) ||
	    memcmp(ct_o, ct_t, ct_len) || memcmp(ss_o, ss_t, 32)) {
		tally_fail(t, src, "encaps differs");
		goto out;
	}

	/* 3. Cross decapsulation */
	if (crypto_acipher_mlkem_decaps(&kp, ct_o, ct_len, ss_t) ||
	    memcmp(ss_o, ss_t, 32)) {
		tally_fail(t, src, "OP-TEE decaps of OpenSSL ct");
		goto out;
	}

	/* 4. Implicit rejection: corrupted ct gives the same K on both */
	for (i = 0; i < 4; i++) {
		memcpy(ct_t, ct_o, ct_len);
		ct_t[rnd32() % ct_len] ^= 1 << (rnd32() % 8);
		if (crypto_acipher_mlkem_decaps(&kp, ct_t, ct_len, ss_t) ||
		    !ossl_decaps(ok_key, ct_t, ct_len, ss_o) ||
		    memcmp(ss_o, ss_t, 32)) {
			tally_fail(t, src, "implicit rejection differs");
			goto out;
		}
	}

	/*
	 * 5. Encapsulation key validation agrees: overwrite a random
	 * 12-bit coefficient with a random value (sometimes >= q).
	 */
	for (i = 0; i < 4; i++) {
		size_t coeffs = (ek_len - 32) * 2 / 3;
		size_t c = rnd32() % coeffs;
		uint16_t v = 3329 + rnd32() % 767;	/* q .. 4095 */
		uint8_t *b = pub.ek.data + 3 * (c / 2);

		if (rnd32() & 1)
			v = rnd32() % 3329;		/* valid value */
		memcpy(pub.ek.data, kp.ek.data, ek_len);
		if (c & 1) {
			b[1] = (b[1] & 0x0f) | (uint8_t)(v << 4);
			b[2] = (uint8_t)(v >> 4);
		} else {
			b[0] = (uint8_t)v;
			b[1] = (b[1] & 0xf0) | (uint8_t)(v >> 8);
		}
		res = crypto_acipher_mlkem_check_public_key(&pub);
		peer = ossl_import(alg, OSSL_PKEY_PARAM_PUB_KEY, pub.ek.data,
				   ek_len);
		ossl_ok = peer != NULL;
		EVP_PKEY_free(peer);
		peer = NULL;
		if (ossl_ok != !res || (v >= 3329) == ossl_ok) {
			tally_fail(t, src, "ek check: OP-TEE %s, OpenSSL %s, "
				   "coefficient %u", res ? "reject" : "accept",
				   ossl_ok ? "accept" : "reject", v);
			goto out;
		}
	}
	tally_pass(t);
out:
	EVP_PKEY_free(ok_key);
	crypto_acipher_free_mlkem_keypair(&kp);
	crypto_acipher_free_mlkem_public_key(&pub);
}

/* ML-DSA */

enum ossl_mode { DET, HEDGED_FIXED, EXT_MU };

static bool ossl_sign(EVP_PKEY *pk, const char *alg, enum ossl_mode mode,
		      const uint8_t *ctxs, size_t ctx_len,
		      const uint8_t *rnd, size_t rnd_len, const uint8_t *msg,
		      size_t msg_len, uint8_t *sig, size_t *sig_len)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
	EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(NULL, alg, NULL);
	int det = 1, mu = 1;
	OSSL_PARAM p[4] = { };
	size_t n = 0;
	bool ok = false;

	p[n++] = OSSL_PARAM_construct_octet_string(
		OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctxs, ctx_len);
	if (mode == DET || mode == EXT_MU)
		p[n++] = OSSL_PARAM_construct_int(
			OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
	else
		p[n++] = OSSL_PARAM_construct_octet_string(
			OSSL_SIGNATURE_PARAM_TEST_ENTROPY, (void *)rnd,
			rnd_len);
	if (mode == EXT_MU)
		p[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU,
						  &mu);
	p[n] = OSSL_PARAM_construct_end();
	ok = ctx && s && OSSL_OK(EVP_PKEY_sign_message_init(ctx, s, p)) &&
	     OSSL_OK(EVP_PKEY_sign(ctx, sig, sig_len, msg, msg_len));
	EVP_SIGNATURE_free(s);
	EVP_PKEY_CTX_free(ctx);
	return ok;
}

static bool ossl_verify(EVP_PKEY *pk, const char *alg, bool ext_mu,
			const uint8_t *ctxs, size_t ctx_len,
			const uint8_t *msg, size_t msg_len, const uint8_t *sig,
			size_t sig_len)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
	EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(NULL, alg, NULL);
	int mu = ext_mu;
	OSSL_PARAM p[] = {
		OSSL_PARAM_construct_octet_string(
			OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctxs,
			ctx_len),
		OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &mu),
		OSSL_PARAM_END
	};
	bool ok = ctx && s && OSSL_OK(EVP_PKEY_verify_message_init(ctx, s, p)) &&
		  EVP_PKEY_verify(ctx, sig, sig_len, msg, msg_len) == 1;

	EVP_SIGNATURE_free(s);
	EVP_PKEY_CTX_free(ctx);
	ERR_clear_error();
	return ok;
}

static void mldsa_iter(struct tally *t, uint32_t ps, unsigned int it)
{
	char alg[16] = { }, src[64] = { };
	uint8_t seed[32] = { }, rnd[32] = { };
	uint8_t pk[2592] = { }, sk[4896] = { };
	uint8_t msg[1024] = { }, ctxs[255] = { };
	uint8_t sig_o[4627] = { }, sig_t[4627] = { };
	size_t pk_len = crypto_mldsa_pk_size(ps);
	size_t sk_len = crypto_mldsa_sk_size(ps);
	size_t sig_len = crypto_mldsa_sig_size(ps);
	size_t msg_len = rnd32() % sizeof(msg);
	size_t ctx_len = rnd32() % 4 ? rnd32() % 256 : 0;
	size_t so = 0, st = 0;
	struct mldsa_keypair kp = { };
	struct mldsa_public_key pub = { };
	struct mldsa_sign_params prm = { };
	EVP_PKEY *ok_key = NULL;
	enum ossl_mode mode = DET;
	bool v_o = false, v_t = false;
	unsigned int i = 0;

	snprintf(alg, sizeof(alg), "ML-DSA-%u", ps);
	RAND_bytes(seed, sizeof(seed));
	RAND_bytes(rnd, sizeof(rnd));
	RAND_bytes(msg, sizeof(msg));
	RAND_bytes(ctxs, sizeof(ctxs));
	if (crypto_acipher_alloc_mldsa_keypair(&kp, ps) ||
	    crypto_acipher_alloc_mldsa_public_key(&pub, ps)) {
		tally_fail(t, alg, "alloc");
		goto out;
	}

	/* 1. Key generation from the same seed */
	rng_reset(true);
	rng_push(seed, 32);
	rng_push_mldsa_pct();
	snprintf(src, sizeof(src), "%s #%u keygen", alg, it);
	ok_key = ossl_keygen_seed(alg, seed, 32);
	if (crypto_acipher_gen_mldsa_key(&kp) || !ok_key ||
	    !ossl_get(ok_key, OSSL_PKEY_PARAM_PUB_KEY, pk, pk_len) ||
	    !ossl_get(ok_key, OSSL_PKEY_PARAM_PRIV_KEY, sk, sk_len) ||
	    memcmp(pk, kp.pk.data, pk_len) || memcmp(sk, kp.sk.data, sk_len)) {
		tally_fail(t, src, "keygen differs");
		goto out;
	}
	memcpy(pub.pk.data, kp.pk.data, pk_len);

	/* 2. Signatures in each mode must be byte-identical */
	for (mode = DET; mode <= EXT_MU; mode++) {
		static const char *const names[] = {
			"deterministic", "hedged", "external-mu"
		};
		size_t ml = mode == EXT_MU ? MLDSA_MU_SIZE : msg_len;
		size_t cl = mode == EXT_MU ? 0 : ctx_len;

		snprintf(src, sizeof(src), "%s #%u %s m%zu c%zu", alg, it,
			 names[mode], ml, cl);
		prm = (struct mldsa_sign_params){
			.ctx = ctxs, .ctx_len = cl,
			.deterministic = mode != HEDGED_FIXED,
			.external_mu = mode == EXT_MU,
		};
		rng_reset(true);
		if (mode == HEDGED_FIXED)
			rng_push(rnd, 32);
		so = sizeof(sig_o);
		st = sizeof(sig_t);
		if (crypto_acipher_mldsa_sign(&kp, &prm, msg, ml, sig_t, &st) ||
		    rng_unconsumed() || rng_overrun_bytes()) {
			tally_fail(t, src, "OP-TEE sign failed");
			goto out;
		}
		if (!ossl_sign(ok_key, alg, mode, ctxs, cl, rnd, sizeof(rnd),
			       msg, ml, sig_o, &so)) {
			tally_fail(t, src, "OpenSSL sign failed");
			goto out;
		}
		if (so != sig_len || st != sig_len || memcmp(sig_o, sig_t, st)) {
			tally_fail(t, src, "signatures differ");
			goto out;
		}
		/* 3. Cross verification */
		if (crypto_acipher_mldsa_verify(&pub, &prm, msg, ml, sig_o,
						so) ||
		    !ossl_verify(ok_key, alg, mode == EXT_MU, ctxs, cl, msg,
				 ml, sig_t, st)) {
			tally_fail(t, src, "cross verification");
			goto out;
		}
		/* 4. Accept/reject agreement on corrupted inputs */
		for (i = 0; i < 3; i++) {
			uint8_t save = 0;
			size_t pos = 0;
			uint8_t *target = sig_t;
			size_t target_len = st;

			if (i == 1 && ml) {
				target = msg;
				target_len = ml;
			} else if (i == 2 && cl) {
				target = ctxs;
				target_len = cl;
			}
			pos = rnd32() % target_len;
			save = target[pos];
			target[pos] ^= 1 << (rnd32() % 8);
			v_t = !crypto_acipher_mldsa_verify(&pub, &prm, msg, ml,
							   sig_t, st);
			v_o = ossl_verify(ok_key, alg, mode == EXT_MU, ctxs,
					  cl, msg, ml, sig_t, st);
			target[pos] = save;
			if (v_t || v_o) {
				tally_fail(t, src, "corruption %u accepted: "
					   "OP-TEE %d OpenSSL %d", i, v_t,
					   v_o);
				goto out;
			}
		}
	}
	tally_pass(t);
out:
	EVP_PKEY_free(ok_key);
	crypto_acipher_free_mldsa_keypair(&kp);
	crypto_acipher_free_mldsa_public_key(&pub);
}

/*
 * SLH-DSA: key generation from the same SK.seed, SK.prf and PK.seed,
 * deterministic and hedged (fixed opt_rand) signatures with a context, cross
 * verification and corruption. OpenSSL 3.5 has no HashSLH-DSA, which the
 * ACVP vectors cover.
 */
static const char *const slhdsa_names[] = {
	"SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHA2-128f",
	"SLH-DSA-SHAKE-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHAKE-192s",
	"SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHA2-256s",
	"SLH-DSA-SHAKE-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-256f",
};

static void slhdsa_iter(struct tally *t, uint32_t ps, unsigned int it)
{
	const char *alg = slhdsa_names[ps - 1];
	char src[80] = { };
	uint8_t seed[96] = { }, rnd[32] = { };
	uint8_t pk[64] = { }, sk[128] = { };
	uint8_t msg[1024] = { }, ctxs[255] = { };
	size_t n = crypto_slhdsa_n(ps);
	size_t sig_len = crypto_slhdsa_sig_size(ps);
	size_t msg_len = rnd32() % sizeof(msg);
	size_t ctx_len = rnd32() % 4 ? rnd32() % 256 : 0;
	uint8_t *sig_o = malloc(sig_len);
	uint8_t *sig_t = malloc(sig_len);
	size_t so = 0, st = 0;
	struct slhdsa_keypair kp = { };
	struct slhdsa_public_key pub = { };
	struct slhdsa_sign_params prm = { };
	EVP_PKEY *ok_key = NULL;
	enum ossl_mode mode = DET;
	bool v_o = false, v_t = false;
	unsigned int i = 0;

	RAND_bytes(seed, sizeof(seed));
	RAND_bytes(rnd, sizeof(rnd));
	RAND_bytes(msg, sizeof(msg));
	RAND_bytes(ctxs, sizeof(ctxs));
	if (!sig_o || !sig_t ||
	    crypto_acipher_alloc_slhdsa_keypair(&kp, ps) ||
	    crypto_acipher_alloc_slhdsa_public_key(&pub, ps)) {
		tally_fail(t, alg, "alloc");
		goto out;
	}

	/* 1. Key generation from the same SK.seed || SK.prf || PK.seed */
	rng_reset(true);
	rng_push(seed, 3 * n);
	snprintf(src, sizeof(src), "%s #%u keygen", alg, it);
	ok_key = ossl_keygen_seed(alg, seed, 3 * n);
	if (crypto_acipher_gen_slhdsa_key(&kp) || !ok_key ||
	    !ossl_get(ok_key, OSSL_PKEY_PARAM_PUB_KEY, pk, 2 * n) ||
	    !ossl_get(ok_key, OSSL_PKEY_PARAM_PRIV_KEY, sk, 4 * n) ||
	    memcmp(pk, kp.pk.data, 2 * n) || memcmp(sk, kp.sk.data, 4 * n) ||
	    rng_unconsumed() || rng_overrun_bytes()) {
		tally_fail(t, src, "keygen differs");
		goto out;
	}
	memcpy(pub.pk.data, kp.pk.data, 2 * n);

	/* 2. Deterministic and hedged signatures must be byte-identical */
	for (mode = DET; mode <= HEDGED_FIXED; mode++) {
		snprintf(src, sizeof(src), "%s #%u %s m%zu c%zu", alg, it,
			 mode == DET ? "deterministic" : "hedged", msg_len,
			 ctx_len);
		prm = (struct slhdsa_sign_params){
			.ctx = ctxs, .ctx_len = ctx_len,
			.deterministic = mode == DET,
		};
		rng_reset(true);
		if (mode == HEDGED_FIXED)
			rng_push(rnd, n);
		so = sig_len;
		st = sig_len;
		if (crypto_acipher_slhdsa_sign(&kp, &prm, msg, msg_len, sig_t,
					       &st) ||
		    rng_unconsumed() || rng_overrun_bytes()) {
			tally_fail(t, src, "OP-TEE sign failed");
			goto out;
		}
		if (!ossl_sign(ok_key, alg, mode, ctxs, ctx_len, rnd, n, msg,
			       msg_len, sig_o, &so)) {
			tally_fail(t, src, "OpenSSL sign failed");
			goto out;
		}
		if (so != sig_len || st != sig_len || memcmp(sig_o, sig_t, st)) {
			tally_fail(t, src, "signatures differ");
			goto out;
		}
		/* 3. Cross verification */
		if (crypto_acipher_slhdsa_verify(&pub, &prm, msg, msg_len,
						 sig_o, so) ||
		    !ossl_verify(ok_key, alg, false, ctxs, ctx_len, msg,
				 msg_len, sig_t, st)) {
			tally_fail(t, src, "cross verification");
			goto out;
		}
		/* 4. Accept/reject agreement on corrupted inputs */
		for (i = 0; i < 3; i++) {
			uint8_t save = 0;
			size_t pos = 0;
			uint8_t *target = sig_t;
			size_t target_len = st;

			if (i == 1 && msg_len) {
				target = msg;
				target_len = msg_len;
			} else if (i == 2 && ctx_len) {
				target = ctxs;
				target_len = ctx_len;
			}
			pos = rnd32() % target_len;
			save = target[pos];
			target[pos] ^= 1 << (rnd32() % 8);
			v_t = !crypto_acipher_slhdsa_verify(&pub, &prm, msg,
							    msg_len, sig_t,
							    st);
			v_o = ossl_verify(ok_key, alg, false, ctxs, ctx_len,
					  msg, msg_len, sig_t, st);
			target[pos] = save;
			if (v_t || v_o) {
				tally_fail(t, src, "corruption %u accepted: "
					   "OP-TEE %d OpenSSL %d", i, v_t,
					   v_o);
				goto out;
			}
		}
	}
	tally_pass(t);
out:
	EVP_PKEY_free(ok_key);
	crypto_acipher_free_slhdsa_keypair(&kp);
	crypto_acipher_free_slhdsa_public_key(&pub);
	free(sig_o);
	free(sig_t);
}

int run_openssl(unsigned int iters)
{
	static const uint32_t kem[] = { 512, 768, 1024 };
	static const uint32_t dsa[] = { 44, 65, 87 };
	struct tally tk = { .name = "OpenSSL diff: ML-KEM" };
	struct tally td = { .name = "OpenSSL diff: ML-DSA" };
	struct tally ts = { .name = "OpenSSL diff: SLH-DSA" };
	/* SLH-DSA signing is slow: a fiftieth of the iterations */
	unsigned int slh_iters = (iters + 49) / 50;
	unsigned int i = 0, j = 0;

	printf("OpenSSL: %s, %u iterations per parameter set\n",
	       OpenSSL_version(OPENSSL_VERSION), iters);
	for (j = 0; j < 3; j++)
		for (i = 0; i < iters; i++)
			mlkem_iter(&tk, kem[j], i);
	for (j = 0; j < 3; j++)
		for (i = 0; i < iters; i++)
			mldsa_iter(&td, dsa[j], i);
	for (j = SLHDSA_SHA2_128S; j <= SLHDSA_SHAKE_256F; j++)
		for (i = 0; i < slh_iters; i++)
			slhdsa_iter(&ts, j, i);
	return tally_report(&tk) + tally_report(&td) + tally_report(&ts);
}
