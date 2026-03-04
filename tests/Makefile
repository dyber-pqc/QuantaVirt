# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt - Test Suite Makefile

CC       ?= gcc
BUILD_DIR = ../build/tests

CFLAGS   = -std=c11 -Wall -Wextra -O2 -g
CFLAGS  += -I../include -I../include/quantavirt
CFLAGS  += -D_GNU_SOURCE -DQUANTAVIRT_TEST
LDFLAGS  = -lpthread -lm

# Test categories
UNIT_SRC       = $(wildcard unit/*.c)
INTEG_SRC      = $(wildcard integration/*.c)
COMPLIANCE_SRC = $(wildcard compliance/*.c)
BENCH_SRC      = $(wildcard performance/*.c)
FUZZ_SRC       = $(wildcard fuzzing/*.c)

UNIT_BINS       = $(patsubst %.c,$(BUILD_DIR)/%,$(UNIT_SRC))
INTEG_BINS      = $(patsubst %.c,$(BUILD_DIR)/%,$(INTEG_SRC))
COMPLIANCE_BINS = $(patsubst %.c,$(BUILD_DIR)/%,$(COMPLIANCE_SRC))
BENCH_BINS      = $(patsubst %.c,$(BUILD_DIR)/%,$(BENCH_SRC))
FUZZ_BINS       = $(patsubst %.c,$(BUILD_DIR)/%,$(FUZZ_SRC))

ALL_BINS = $(UNIT_BINS) $(INTEG_BINS) $(COMPLIANCE_BINS) $(BENCH_BINS) $(FUZZ_BINS)

.PHONY: all clean test test-unit test-integration test-compliance test-bench test-fuzz

all: $(ALL_BINS)

$(BUILD_DIR)/%: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

test: test-unit test-integration test-compliance
	@echo ""
	@echo "=== All tests complete ==="

test-unit: $(UNIT_BINS)
	@echo "=== Running unit tests ==="
	@passed=0; failed=0; \
	for t in $(UNIT_BINS); do \
		echo "  RUN   $$(basename $$t)"; \
		if $$t; then passed=$$((passed+1)); echo "  PASS  $$(basename $$t)"; \
		else failed=$$((failed+1)); echo "  FAIL  $$(basename $$t)"; fi; \
	done; \
	echo "Unit: $$passed passed, $$failed failed"; \
	[ $$failed -eq 0 ]

test-integration: $(INTEG_BINS)
	@echo "=== Running integration tests ==="
	@for t in $(INTEG_BINS); do \
		echo "  RUN   $$(basename $$t)"; \
		$$t && echo "  PASS  $$(basename $$t)" || echo "  FAIL  $$(basename $$t)"; \
	done

test-compliance: $(COMPLIANCE_BINS)
	@echo "=== Running compliance tests ==="
	@for t in $(COMPLIANCE_BINS); do \
		echo "  RUN   $$(basename $$t)"; \
		$$t && echo "  PASS  $$(basename $$t)" || echo "  FAIL  $$(basename $$t)"; \
	done

test-bench: $(BENCH_BINS)
	@echo "=== Running benchmarks ==="
	@for t in $(BENCH_BINS); do \
		echo "  RUN   $$(basename $$t)"; \
		$$t; \
	done

test-fuzz: $(FUZZ_BINS)
	@echo "=== Running fuzz tests ==="
	@for t in $(FUZZ_BINS); do \
		echo "  RUN   $$(basename $$t)"; \
		$$t && echo "  PASS  $$(basename $$t)" || echo "  FAIL  $$(basename $$t)"; \
	done

clean:
	rm -rf $(BUILD_DIR)
