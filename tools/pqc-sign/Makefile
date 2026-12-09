# ===========================================================================
# QuantaVirt Hypervisor - PQC Signing Tools (Host Build)
# File: tools/pqc-sign/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds host tools for PQC secure boot:
#   pqc-keygen   - Generate an ML-DSA-65 (FIPS 204) keypair
#   sign-kernel  - Sign the hypervisor and boot modules with ML-DSA-65
# ML-DSA is the vendored mldsa-native (third_party/pqca), the same code the
# kernel uses to verify (pqc/pqc-host.mk).
# ===========================================================================

CC ?= gcc
CFLAGS = -O2 -Wall -Wextra -std=gnu11
CFLAGS += -Wno-unused-parameter -Wno-sign-compare

ROOT = ../..
.DEFAULT_GOAL := all
include $(ROOT)/pqc/pqc-host.mk

.PHONY: all clean

all: pqc-keygen sign-kernel

pqc-keygen: keygen.c $(PQC_HOST_LIB)
	$(CC) $(CFLAGS) $(PQC_HOST_INCLUDES) -o $@ $^ $(PQC_HOST_LDLIBS)

sign-kernel: sign_kernel.c $(PQC_HOST_LIB)
	$(CC) $(CFLAGS) $(PQC_HOST_INCLUDES) -o $@ $^ $(PQC_HOST_LDLIBS)

clean:
	rm -rf pqc-keygen sign-kernel $(PQC_HOST_BUILD)
