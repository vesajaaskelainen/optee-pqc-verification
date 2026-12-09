// SPDX-License-Identifier: BSD-2-Clause
/*
 * Accumulated tests (C2SP CCTV ML-DSA, Go crypto/mlkem for ML-KEM), run through
 * the OP-TEE API with all randomness injected via crypto_rng_read().
 *
 * Inputs are read from one SHAKE128 instance, outputs written into another,
 * and the final 32-byte digest is compared with the published value. This
 * reaches rare edge cases (e.g. coefficient values) that a handful of KATs
 * cannot, without storing gigabytes of vectors.
 */
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

#include "harness.h"

struct xof {
	EVP_MD_CTX *ctx;
};

static bool xof_init(struct xof *x)
{
	x->ctx = EVP_MD_CTX_new();
	return x->ctx && EVP_DigestInit_ex(x->ctx, EVP_shake128(), NULL);
}

static bool xof_read(struct xof *x, uint8_t *out, size_t len)
{
	return EVP_DigestSqueeze(x->ctx, out, len) == 1;
}

static bool xof_write(struct xof *x, const uint8_t *in, size_t len)
{
	return EVP_DigestUpdate(x->ctx, in, len) == 1;
}

static void xof_free(struct xof *x)
{
	EVP_MD_CTX_free(x->ctx);
}

static bool check_digest(struct tally *t, struct xof *acc, const char *name,
			 const char *expect_hex)
{
	uint8_t d[32] = { };
	char hex[65] = { };
	size_t i = 0;

	if (!xof_read(acc, d, sizeof(d)))
		return false;
	for (i = 0; i < sizeof(d); i++)
		snprintf(hex + 2 * i, 3, "%02x", d[i]);
	if (strcmp(hex, expect_hex)) {
		tally_fail(t, name, "accumulated %s, expected %s", hex,
			   expect_hex);
		return false;
	}
	return true;
}

/*
 * ML-KEM accumulated vectors, as in Go's crypto/mlkem TestAccumulated
 * (golang/go src/crypto/mlkem/mlkem_test.go), which implements final FIPS
 * 203. Same input stream as https://c2sp.org/CCTV/ML-KEM (d||z, m, random
 * ct) but dk is not written to the accumulator. The hashes published by
 * CCTV itself are for FIPS 203 ipd (draft) key generation and do not apply
 * to final FIPS 203. Only ML-KEM-768 has published final-FIPS-203 values;
 * the other parameter sets are covered by the OpenSSL differential suite.
 */
static const struct {
	uint32_t ps;
	unsigned int n;
	bool full_only;
	const char *hash;
} mlkem_acc[] = {
	{ 768, 100, false,
	  "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415" },
	{ 768, 10000, false,
	  "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc" },
	{ 768, 1000000, true,
	  "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0" },
};

/* CCTV ML-DSA/accumulated/README.md */
static const struct {
	uint32_t ps;
	unsigned int n;
	bool full_only;
	const char *hash;
} mldsa_acc[] = {
	{ 44, 100, false,
	  "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4" },
	{ 65, 100, false,
	  "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199" },
	{ 87, 100, false,
	  "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b" },
	{ 44, 10000, true,
	  "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143" },
	{ 65, 10000, true,
	  "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329" },
	{ 87, 10000, true,
	  "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60" },
};

static void mlkem_one(struct tally *t, uint32_t ps, unsigned int n,
		      const char *hash)
{
	char name[48] = { };
	struct xof src = { }, acc = { };
	struct mlkem_keypair kp = { };
	struct mlkem_public_key pub = { };
	uint8_t seed[64] = { }, m[32] = { }, ss[32] = { }, ss2[32] = { };
	uint8_t ct[1568] = { }, rct[1568] = { };
	size_t ct_size = crypto_mlkem_ct_size(ps);
	size_t ct_len = 0;
	unsigned int i = 0;

	snprintf(name, sizeof(name), "ML-KEM-%u x%u", ps, n);
	if (!xof_init(&src) || !xof_init(&acc) ||
	    crypto_acipher_alloc_mlkem_keypair(&kp, ps) ||
	    crypto_acipher_alloc_mlkem_public_key(&pub, ps)) {
		tally_fail(t, name, "setup");
		goto out;
	}
	for (i = 0; i < n; i++) {
		/* d, z, m, then a random (invalid) ciphertext */
		xof_read(&src, seed, 64);
		xof_read(&src, m, 32);
		xof_read(&src, rct, ct_size);

		rng_reset(true);
		rng_push(seed, 64);
		rng_push_mlkem_pct();
		if (crypto_acipher_gen_mlkem_key(&kp))
			goto err;
		memcpy(pub.ek.data, kp.ek.data, kp.ek.len);
		rng_push(m, 32);
		ct_len = sizeof(ct);
		if (crypto_acipher_mlkem_encaps(&pub, ct, &ct_len, ss) ||
		    rng_unconsumed() || rng_overrun_bytes())
			goto err;
		if (crypto_acipher_mlkem_decaps(&kp, ct, ct_len, ss2) ||
		    memcmp(ss, ss2, 32)) {
			tally_fail(t, name, "iteration %u: decaps(encaps) "
				   "mismatch", i);
			goto out;
		}
		xof_write(&acc, kp.ek.data, kp.ek.len);
		xof_write(&acc, ct, ct_len);
		xof_write(&acc, ss, 32);
		/* Implicit rejection on the random ciphertext */
		if (crypto_acipher_mlkem_decaps(&kp, rct, ct_size, ss2))
			goto err;
		xof_write(&acc, ss2, 32);
	}
	if (check_digest(t, &acc, name, hash))
		tally_pass(t);
	goto out;
err:
	tally_fail(t, name, "iteration %u: operation failed", i);
out:
	crypto_acipher_free_mlkem_keypair(&kp);
	crypto_acipher_free_mlkem_public_key(&pub);
	xof_free(&src);
	xof_free(&acc);
}

static void mldsa_one(struct tally *t, uint32_t ps, unsigned int n,
		      const char *hash)
{
	char name[48] = { };
	struct xof src = { }, acc = { };
	struct mldsa_keypair kp = { };
	struct mldsa_public_key pub = { };
	struct mldsa_sign_params prm = { .deterministic = true };
	uint8_t seed[32] = { };
	uint8_t sig[4627] = { };
	size_t sig_len = 0;
	unsigned int i = 0;

	snprintf(name, sizeof(name), "ML-DSA-%u x%u", ps, n);
	if (!xof_init(&src) || !xof_init(&acc) ||
	    crypto_acipher_alloc_mldsa_keypair(&kp, ps) ||
	    crypto_acipher_alloc_mldsa_public_key(&pub, ps)) {
		tally_fail(t, name, "setup");
		goto out;
	}
	for (i = 0; i < n; i++) {
		xof_read(&src, seed, 32);
		rng_reset(true);
		rng_push(seed, 32);
		rng_push_mldsa_pct();
		if (crypto_acipher_gen_mldsa_key(&kp))
			goto err;
		xof_write(&acc, kp.pk.data, kp.pk.len);
		/* Deterministic: strict RNG with an empty queue */
		sig_len = sizeof(sig);
		if (crypto_acipher_mldsa_sign(&kp, &prm, NULL, 0, sig,
					      &sig_len) ||
		    rng_overrun_bytes())
			goto err;
		xof_write(&acc, sig, sig_len);
		memcpy(pub.pk.data, kp.pk.data, kp.pk.len);
		if (crypto_acipher_mldsa_verify(&pub, &prm, NULL, 0, sig,
						sig_len)) {
			tally_fail(t, name, "iteration %u: verify", i);
			goto out;
		}
	}
	if (check_digest(t, &acc, name, hash))
		tally_pass(t);
	goto out;
err:
	tally_fail(t, name, "iteration %u: operation failed", i);
out:
	crypto_acipher_free_mldsa_keypair(&kp);
	crypto_acipher_free_mldsa_public_key(&pub);
	xof_free(&src);
	xof_free(&acc);
}

int run_accumulated(bool full)
{
	struct tally t = { .name = "accumulated" };
	size_t i = 0;

	for (i = 0; i < sizeof(mlkem_acc) / sizeof(mlkem_acc[0]); i++) {
		if (mlkem_acc[i].full_only && !full) {
			tally_skip(&t);
			continue;
		}
		mlkem_one(&t, mlkem_acc[i].ps, mlkem_acc[i].n,
			  mlkem_acc[i].hash);
	}
	for (i = 0; i < sizeof(mldsa_acc) / sizeof(mldsa_acc[0]); i++) {
		if (mldsa_acc[i].full_only && !full) {
			tally_skip(&t);
			continue;
		}
		mldsa_one(&t, mldsa_acc[i].ps, mldsa_acc[i].n,
			  mldsa_acc[i].hash);
	}
	return tally_report(&t);
}
