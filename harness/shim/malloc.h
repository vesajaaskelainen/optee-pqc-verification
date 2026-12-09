/* Host shim: OP-TEE malloc.h API with fault injection and accounting */
#ifndef HARNESS_MALLOC_H
#define HARNESS_MALLOC_H
#include <stddef.h>
void *harness_malloc(size_t size);
void *harness_calloc(size_t n, size_t size);
void *harness_memalign(size_t alignment, size_t size);
void harness_free(void *p);
#define malloc(s) harness_malloc(s)
#define calloc(n, s) harness_calloc((n), (s))
#define memalign(a, s) harness_memalign((a), (s))
#define free(p) harness_free(p)
#endif
