// SPDX-License-Identifier: BSD-2-Clause
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

#undef malloc
#undef free

int verbose;

void tally_pass(struct tally *t)
{
	t->pass++;
}

void tally_skip(struct tally *t)
{
	t->skip++;
}

void tally_fail(struct tally *t, const char *src, const char *fmt, ...)
{
	va_list ap;

	t->fail++;
	if (t->fail > 50 && !verbose)
		return;
	fprintf(stderr, "FAIL [%s] %s: ", t->name, src);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

int tally_report(struct tally *t)
{
	printf("%-28s pass %6lu  fail %4lu  skip %4lu  %s\n", t->name, t->pass,
	       t->fail, t->skip, t->fail ? "FAILED" : "ok");
	return t->fail ? 1 : 0;
}

static int nib(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c = tolower(c);
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

bool hex_decode(const char *hex, struct bytes *b)
{
	size_t n = 0;
	size_t i = 0;

	memset(b, 0, sizeof(*b));
	if (!strcmp(hex, "-")) {	/* explicit empty */
		b->set = true;
		b->p = malloc(1);
		return b->p != NULL;
	}
	n = strlen(hex);
	if (n % 2)
		return false;
	b->p = malloc(n / 2 + 1);
	if (!b->p)
		return false;
	for (i = 0; i < n / 2; i++) {
		int hi = nib(hex[2 * i]);
		int lo = nib(hex[2 * i + 1]);

		if (hi < 0 || lo < 0) {
			free(b->p);
			b->p = NULL;
			return false;
		}
		b->p[i] = (uint8_t)(hi << 4 | lo);
	}
	b->len = n / 2;
	b->set = true;
	return true;
}

void bytes_free(struct bytes *b)
{
	free(b->p);
	memset(b, 0, sizeof(*b));
}

void hexdump(const char *label, const uint8_t *p, size_t len)
{
	size_t i = 0;

	fprintf(stderr, "  %s (%zu):", label, len);
	for (i = 0; i < len && i < 48; i++)
		fprintf(stderr, "%s%02x", i % 16 ? "" : "\n    ", p[i]);
	fprintf(stderr, "%s\n", len > 48 ? " ..." : "");
}
