# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Host (userspace) build of QuantaVirt's PQC primitives for the tools in
# tools/: ML-KEM, ML-DSA and SLH-DSA from the vendored PQCA libraries
# (third_party/pqca) behind the QuantaVirt API, plus SHA-3 and the RNG hook.
# The same sources the kernel links (pqc/CMakeLists.txt), built the same way.
#
# Include after setting ROOT (repository root); link $(PQC_HOST_LIB) and add
# $(PQC_HOST_INCLUDES) to CFLAGS, $(PQC_HOST_LDLIBS) to the link. Objects go to $(PQC_HOST_BUILD).

PQC_HOST_BUILD ?= build-pqc
PQC_HOST_LIB := $(PQC_HOST_BUILD)/libqvpqc.a
PQC_HOST_INCLUDES := -I$(ROOT)/boot/include -I$(ROOT)/pqc/include
PQC_HOST_CFLAGS ?= -O2 -std=gnu11 -Wall -Wno-unused-parameter -Wno-sign-compare
# Link with this after $(PQC_HOST_LIB) (the RNG uses BCryptGenRandom on Windows).
ifeq ($(OS),Windows_NT)
PQC_HOST_LDLIBS := -lbcrypt
# MinGW's printf defaults to the old Microsoft runtime, which has no %zu;
# use MinGW's own C99 stdio so the tools' size_t formats work.
CFLAGS += -D__USE_MINGW_ANSI_STDIO=1
else
PQC_HOST_LDLIBS :=
endif

PQCA := $(ROOT)/third_party/pqca
SLH_NS := -include $(ROOT)/pqc/algorithms/slhdsa/qv_slhdsa_namespace.h
SLH_SRCS := sha2_256 sha2_512 sha3_api sha3_f1600 slh_dsa slh_sha2 slh_shake

PQC_HOST_OBJS := \
    $(PQC_HOST_BUILD)/mlkem_pqca.o $(PQC_HOST_BUILD)/mlkem_api.o \
    $(PQC_HOST_BUILD)/mldsa_pqca.o $(PQC_HOST_BUILD)/mldsa_api.o \
    $(PQC_HOST_BUILD)/slhdsa_api.o $(PQC_HOST_BUILD)/pqc_randombytes.o \
    $(PQC_HOST_BUILD)/sha3.o $(PQC_HOST_BUILD)/curve25519.o \
    $(addprefix $(PQC_HOST_BUILD)/slh_,$(addsuffix .o,$(SLH_SRCS)))

$(PQC_HOST_BUILD):
	mkdir -p $@

$(PQC_HOST_BUILD)/mlkem_pqca.o: $(ROOT)/pqc/algorithms/mlkem/mlkem_pqca.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) -I$(PQCA)/mlkem-native/mlkem -I$(ROOT)/pqc/algorithms/mlkem -c $< -o $@
$(PQC_HOST_BUILD)/mldsa_pqca.o: $(ROOT)/pqc/algorithms/mldsa/mldsa_pqca.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) -I$(PQCA)/mldsa-native/mldsa -I$(ROOT)/pqc/algorithms/mldsa -c $< -o $@
$(PQC_HOST_BUILD)/mlkem_api.o: $(ROOT)/pqc/algorithms/mlkem/mlkem_api.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) $(PQC_HOST_INCLUDES) -c $< -o $@
$(PQC_HOST_BUILD)/mldsa_api.o: $(ROOT)/pqc/algorithms/mldsa/mldsa_api.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) $(PQC_HOST_INCLUDES) -c $< -o $@
$(PQC_HOST_BUILD)/slhdsa_api.o: $(ROOT)/pqc/algorithms/slhdsa/slhdsa_api.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) $(PQC_HOST_INCLUDES) $(SLH_NS) -I$(PQCA)/slhdsa-c -c $< -o $@
$(PQC_HOST_BUILD)/slh_%.o: $(PQCA)/slhdsa-c/%.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) $(SLH_NS) -I$(PQCA)/slhdsa-c -c $< -o $@
$(PQC_HOST_BUILD)/pqc_randombytes.o: $(ROOT)/pqc/rng/pqc_randombytes.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) -c $< -o $@
$(PQC_HOST_BUILD)/sha3.o: $(ROOT)/pqc/crypto/sha3.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) $(PQC_HOST_INCLUDES) -c $< -o $@

$(PQC_HOST_BUILD)/curve25519.o: $(ROOT)/pqc/algorithms/hybrid/curve25519.c | $(PQC_HOST_BUILD)
	$(CC) $(PQC_HOST_CFLAGS) -c $< -o $@

$(PQC_HOST_LIB): $(PQC_HOST_OBJS)
	$(AR) rcs $@ $^
