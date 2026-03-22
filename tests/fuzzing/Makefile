# ===========================================================================
# QuantaVirt Fuzzing Targets
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
#
# Build fuzzing targets with clang's libFuzzer or AFL.
#
# Usage:
#   make fuzz-vmexit       # Run vmexit fuzzer
#   make fuzz-api          # Run API fuzzer
#   make fuzz-devices      # Run device fuzzer
#   make fuzz-all          # Run all fuzzers
#   make FUZZ_TIME=300     # Run for 5 minutes instead of default 60s
#
# Requirements:
#   - clang with -fsanitize=fuzzer support
#   - OR afl-clang-fast for AFL mode

CC ?= clang
CFLAGS = -g -O1 -fno-omit-frame-pointer \
         -fsanitize=fuzzer,address,undefined \
         -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
         -I../../hypervisor/include \
         -I../../boot/include \
         -I../../pqc/include \
         -I../../devices \
         -I../../management

FUZZ_TIME ?= 60
CORPUS_DIR ?= corpus

TARGETS = fuzz_vmexit fuzz_api fuzz_devices

.PHONY: all clean fuzz-vmexit fuzz-api fuzz-devices fuzz-all

all: $(TARGETS)

fuzz_vmexit: fuzz_vmexit.c
	$(CC) $(CFLAGS) -o $@ $<

fuzz_api: fuzz_api.c
	$(CC) $(CFLAGS) -o $@ $<

fuzz_devices: fuzz_devices.c
	$(CC) $(CFLAGS) -o $@ $<

fuzz-vmexit: fuzz_vmexit
	mkdir -p $(CORPUS_DIR)/vmexit
	./fuzz_vmexit -max_total_time=$(FUZZ_TIME) $(CORPUS_DIR)/vmexit

fuzz-api: fuzz_api
	mkdir -p $(CORPUS_DIR)/api
	./fuzz_api -max_total_time=$(FUZZ_TIME) $(CORPUS_DIR)/api

fuzz-devices: fuzz_devices
	mkdir -p $(CORPUS_DIR)/devices
	./fuzz_devices -max_total_time=$(FUZZ_TIME) $(CORPUS_DIR)/devices

fuzz-all: fuzz-vmexit fuzz-api fuzz-devices

clean:
	rm -f $(TARGETS)
	rm -rf $(CORPUS_DIR)
