# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Host PQC benchmark: times the same ML-KEM / ML-DSA / SHA-3 sources the
# hypervisor links.   make -C tools/pqc-bench && tools/pqc-bench/bench-pqc

CC ?= gcc
CFLAGS = -O2 -std=c11 -Wall -Wno-unused-parameter -Wno-sign-compare
ROOT = ../..
INCLUDES = -I$(ROOT)/boot/include -I$(ROOT)/pqc/include -I$(ROOT)/pqc/algorithms/mlkem -I$(ROOT)/pqc/algorithms/mldsa

SRCS = bench_pqc.c ../pqc-sign/host_stubs.c \
    $(ROOT)/pqc/algorithms/mlkem/mlkem.c \
    $(ROOT)/pqc/algorithms/mlkem/mlkem_768.c \
    $(ROOT)/pqc/algorithms/mlkem/ntt.c \
    $(ROOT)/pqc/algorithms/mlkem/poly.c \
    $(ROOT)/pqc/algorithms/mlkem/reduce.c \
    $(ROOT)/pqc/algorithms/mldsa/mldsa.c \
    $(ROOT)/pqc/algorithms/mldsa/mldsa_65.c \
    $(ROOT)/pqc/algorithms/mldsa/sign.c \
    $(ROOT)/pqc/algorithms/mldsa/verify.c \
    $(ROOT)/pqc/algorithms/mldsa/packing.c \
    $(ROOT)/pqc/crypto/sha3.c

.PHONY: all clean
all: bench-pqc

bench-pqc: $(SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^

clean:
	rm -f bench-pqc
