# ===========================================================================
# QuantaVirt Hypervisor - PQC Signing Tools (Host Build)
# File: tools/pqc-sign/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds host tools for PQC secure boot:
#   pqc-keygen   - Generate ML-DSA-65 keypair
#   sign-kernel  - Sign kernel with ML-DSA-65
# ===========================================================================

CC ?= gcc
CFLAGS = -O2 -Wall -Wextra -std=c11
CFLAGS += -Wno-unused-parameter -Wno-sign-compare

# Project root
ROOT = ../..

# Include paths for PQC headers
INCLUDES = -I$(ROOT)/boot/include -I$(ROOT)/pqc/include

# PQC source files needed for ML-DSA-65
PQC_SRCS = \
    $(ROOT)/pqc/algorithms/mldsa/mldsa.c \
    $(ROOT)/pqc/algorithms/mldsa/mldsa_65.c \
    $(ROOT)/pqc/algorithms/mldsa/sign.c \
    $(ROOT)/pqc/algorithms/mldsa/verify.c \
    $(ROOT)/pqc/algorithms/mldsa/packing.c \
    $(ROOT)/pqc/crypto/sha3.c

.PHONY: all clean

all: pqc-keygen sign-kernel

pqc-keygen: keygen.c host_stubs.c $(PQC_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^

sign-kernel: sign_kernel.c host_stubs.c $(PQC_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^

clean:
	rm -f pqc-keygen sign-kernel
