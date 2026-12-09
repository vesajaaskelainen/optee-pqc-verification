# SPDX-License-Identifier: BSD-2-Clause
#
# Host verification harness for the OP-TEE PQC implementation.
#
#   make check          vectors + accumulated + openssl + robustness
#   make check-asan     the same under AddressSanitizer + UBSan
#   make check-valgrind vectors under valgrind memcheck
#   make check-full     also the long accumulated runs (ML-DSA 10k)
#   make mutation       mutation testing of the harness itself
#
# OPTEE_OS points at the optee_os tree to verify; the code under test is
# compiled straight from it, with only the OP-TEE services shimmed.

OPTEE_OS ?= $(abspath ../qemu_v8/optee_os)
BUILD    ?= build
CC       ?= gcc
SAN      ?=

LIB_INC  = -I$(OPTEE_OS)/core/lib/mlkem-native \
	   -I$(OPTEE_OS)/core/lib/mlkem-native/include \
	   -I$(OPTEE_OS)/core/lib/mlkem-native/mlkem \
	   -I$(OPTEE_OS)/core/lib/mldsa-native \
	   -I$(OPTEE_OS)/core/lib/mldsa-native/include \
	   -I$(OPTEE_OS)/core/lib/mldsa-native/mldsa \
	   -I$(OPTEE_OS)/core/lib/slhdsa-c/slhdsa
# shim/ first: it overrides crypto/crypto.h, malloc.h, ... of OP-TEE
INC      = -Ishim -I$(OPTEE_OS)/core/include $(LIB_INC) -Isrc

WARN     = -Wall -Wextra -Wstrict-prototypes -Wmissing-prototypes -Wshadow
# OP-TEE default configuration (core/crypto.mk); override CONFIG= to test
# the alternative
CONFIG  ?= -DCFG_CRYPTO_MLDSA_REDUCE_RAM=1 -DCFG_CRYPTO_MLKEM_KEYGEN_PCT=1 \
	   -DCFG_CRYPTO_MLDSA_KEYGEN_PCT=1
CFLAGS  += $(CONFIG) -std=gnu11 -O2 -g $(WARN) $(INC) $(SAN)
# Rebuild objects when headers change, including the optee_os ones under test
CFLAGS  += -MMD -MP
LDFLAGS += $(SAN)
LDLIBS  += -lcrypto -lpthread

# Code under test, verbatim from optee_os
DUT_SRCS = $(OPTEE_OS)/core/lib/mlkem-native/mlkem_all.c \
	   $(OPTEE_OS)/core/lib/mldsa-native/mldsa_all.c \
	   $(OPTEE_OS)/core/crypto/mlkem.c \
	   $(OPTEE_OS)/core/crypto/mldsa.c \
	   $(wildcard $(OPTEE_OS)/core/lib/slhdsa-c/slhdsa/*.c) \
	   $(OPTEE_OS)/core/crypto/slhdsa.c
HARNESS_SRCS = $(wildcard src/*.c)

OBJS = $(patsubst $(OPTEE_OS)/%.c,$(BUILD)/dut/%.o,$(DUT_SRCS)) \
       $(patsubst src/%.c,$(BUILD)/%.o,$(HARNESS_SRCS))

TV = $(BUILD)/tv/acvp_mlkem.tv $(BUILD)/tv/acvp_mldsa.tv \
     $(BUILD)/tv/acvp_slhdsa.tv \
     $(BUILD)/tv/wycheproof_mlkem.tv $(BUILD)/tv/wycheproof_mldsa.tv \
     $(BUILD)/tv/cctv_mlkem.tv

all: $(BUILD)/pqc-harness

-include $(OBJS:.o=.d)

$(BUILD)/pqc-harness: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# The upstream library sources get the same warning relaxations as in
# core/lib/*/sub.mk
$(BUILD)/dut/core/lib/%.o: $(OPTEE_OS)/core/lib/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-function -Wno-missing-prototypes -c $< -o $@

$(BUILD)/dut/%.o: $(OPTEE_OS)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/%.o: src/%.c src/harness.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(TV) &: tools/vec2tv.py vectors/SHA256SUMS
	./fetch-vectors.sh
	python3 -I tools/vec2tv.py vectors $(BUILD)/tv

check: $(BUILD)/pqc-harness $(TV)
	$(BUILD)/pqc-harness vectors $(TV)
	$(BUILD)/pqc-harness accumulated
	$(BUILD)/pqc-harness openssl
	$(BUILD)/pqc-harness robustness

check-full: $(BUILD)/pqc-harness $(TV)
	$(BUILD)/pqc-harness --full accumulated

check-asan:
	$(MAKE) BUILD=build-asan \
		SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
		check

check-valgrind: $(BUILD)/pqc-harness $(TV)
	valgrind -q --error-exitcode=1 $(BUILD)/pqc-harness vectors $(TV)

# Plant known defects and require the suites to catch each of them
mutation: $(TV)
	python3 -I tools/mutation-test.py $(OPTEE_OS)

verify-import:
	../scripts/import-pqcp.sh verify $(OPTEE_OS)

clean:
	rm -rf build build-asan

.PHONY: all check check-full check-asan check-valgrind mutation verify-import clean
