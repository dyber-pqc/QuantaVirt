# ===========================================================================
# Dyber QuantaVirt BIOS — Build System
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

NASM    ?= nasm
BIOS_BIN = bios.bin
BIOS_SIZE = 262144  # 256KB

# All assembly modules (included by bios.asm)
MODULES = video.asm disk.asm system.asm keyboard.asm timer.asm boot.asm pci.asm

.PHONY: all clean

all: $(BIOS_BIN)

$(BIOS_BIN): bios.asm $(MODULES)
	$(NASM) -f bin -o $@ $<
	@SIZE=$$(stat -c%s $@ 2>/dev/null || stat -f%z $@); \
	if [ "$$SIZE" -ne "$(BIOS_SIZE)" ]; then \
		echo "Warning: BIOS is $$SIZE bytes, expected $(BIOS_SIZE)"; \
		truncate -s $(BIOS_SIZE) $@; \
	fi
	@echo "Built $(BIOS_BIN) ($$(stat -c%s $@ 2>/dev/null || stat -f%z $@) bytes)"

clean:
	rm -f $(BIOS_BIN)
