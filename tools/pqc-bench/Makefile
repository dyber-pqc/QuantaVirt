# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Host PQC benchmark: times the same ML-KEM / ML-DSA / SHA-3 code the
# hypervisor links (pqc/pqc-host.mk).
#   make -C tools/pqc-bench && tools/pqc-bench/bench-pqc

CC ?= gcc
CFLAGS = -O2 -std=gnu11 -Wall -Wno-unused-parameter -Wno-sign-compare
ROOT = ../..
.DEFAULT_GOAL := all
include $(ROOT)/pqc/pqc-host.mk

.PHONY: all clean
all: bench-pqc

bench-pqc: bench_pqc.c $(PQC_HOST_LIB)
	$(CC) $(CFLAGS) $(PQC_HOST_INCLUDES) -o $@ $^ $(PQC_HOST_LDLIBS)

clean:
	rm -rf bench-pqc $(PQC_HOST_BUILD)
