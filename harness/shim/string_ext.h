/* Host shim: OP-TEE string_ext.h subset */
#ifndef HARNESS_STRING_EXT_H
#define HARNESS_STRING_EXT_H
#include <stddef.h>
#include <string.h>
void memzero_explicit(void *s, size_t count);
int consttime_memcmp(const void *p1, const void *p2, size_t nb);
#endif
