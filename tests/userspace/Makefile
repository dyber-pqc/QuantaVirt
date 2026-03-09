# ===========================================================================
# QuantaVirt Userspace Test Harness
# File: tests/userspace/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds standalone Linux test binaries that exercise QuantaVirt C modules
# in userspace (real file I/O, real sockets, etc.)
# ===========================================================================

CC       = gcc
CFLAGS   = -Wall -Wextra -g -O2 -Wno-unused-function -Wno-unused-parameter
ROOT     = ../..
INCLUDES = -I. \
           -I$(ROOT)/devices/storage/backends \
           -I$(ROOT)/hypervisor/include \
           -I$(ROOT)/boot/include \
           -I$(ROOT)/pqc/include \
           -I$(ROOT)/include \
           -I$(ROOT)/management \
           -I$(ROOT)/management/api \
           -I$(ROOT)/migration \
           -I$(ROOT)/migration/include

# Suppress warnings from kernel-originated code
CFLAGS  += -Wno-unused-result

# -----------------------------------------------------------------------
# Targets
# -----------------------------------------------------------------------

all: qcow2_test rest_api_test tcp_transport_test

qcow2_test: qcow2_test.c $(ROOT)/devices/storage/backends/qcow2.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-include compat.h \
		-o $@ qcow2_test.c $(ROOT)/devices/storage/backends/qcow2.c

# rest_api_test #includes rest_server.c directly (exposes static functions)
rest_api_test: rest_api_test.c $(ROOT)/management/api/rest_server.c
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ rest_api_test.c -lpthread

# tcp_transport_test #includes tcp.c directly (exposes static functions)
# Uses compat.h via -include for kernel API mapping
tcp_transport_test: tcp_transport_test.c $(ROOT)/migration/transport/tcp.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ tcp_transport_test.c

test: all
	@echo "=== Running QCOW2 test ==="
	./qcow2_test
	@echo ""
	@echo "=== Running REST API test ==="
	./rest_api_test
	@echo ""
	@echo "=== Running TCP Transport test ==="
	./tcp_transport_test
	@echo ""

clean:
	rm -f qcow2_test rest_api_test tcp_transport_test

.PHONY: all test clean
