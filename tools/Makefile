# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt - Tools Makefile (Rust workspace)

CARGO    ?= cargo
BUILD_DIR = ../build/tools

.PHONY: all clean test cli gui release

all: cli

cli:
	cd quantavirt-cli && $(CARGO) build
	@echo "  CLI built: target/debug/quantavirt-cli"

gui:
	cd quantavirt-gui && npm install && npm run build
	cd quantavirt-gui/src-tauri && $(CARGO) build
	@echo "  GUI built"

release:
	cd quantavirt-cli && $(CARGO) build --release
	@echo "  CLI release: target/release/quantavirt-cli"

test:
	cd quantavirt-cli && $(CARGO) test
	@echo "  CLI tests passed"

fmt:
	cd quantavirt-cli && $(CARGO) fmt

clippy:
	cd quantavirt-cli && $(CARGO) clippy -- -D warnings

clean:
	cd quantavirt-cli && $(CARGO) clean
	rm -rf $(BUILD_DIR)
