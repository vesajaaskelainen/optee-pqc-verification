/* Host shim: crypto_rng_read() backed by a harness-controlled RNG */
#ifndef HARNESS_CRYPTO_H
#define HARNESS_CRYPTO_H
#include <stddef.h>
#include <tee_api_types.h>
TEE_Result crypto_rng_read(void *buf, size_t len);
#endif
