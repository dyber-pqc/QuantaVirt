# ===========================================================================
# QuantaVirt Hypervisor - BIOS Bootloader Makefile
# File: boot/bios/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds the legacy BIOS bootloader (MBR stage1 + stage2 loader).
# This bootloader initializes the CPU, enables A20, sets up GDT,
# transitions to protected mode, then to 64-bit long mode.
# ===========================================================================

# Directories
BIOS_DIR        := $(CURDIR)
BOOT_DIR        := $(shell cd .. && pwd)
BUILD_DIR       ?= $(BOOT_DIR)/../build/boot
OBJ_DIR         := $(BUILD_DIR)/obj/bios
BIN_DIR         := $(BUILD_DIR)/bin

# Tools
NASM            := nasm
DD              := dd

# Output files
STAGE1_BIN      := $(BIN_DIR)/stage1.bin
STAGE2_BIN      := $(BIN_DIR)/stage2.bin
BOOTLOADER_BIN  := $(BIN_DIR)/bootloader.bin

# NASM flags for 16-bit real mode binary
NASMFLAGS_BIN   := -f bin -w+all

# Debug build
ifeq ($(DEBUG),1)
    NASMFLAGS_BIN += -DDEBUG -g
endif

# QUAC100 support
ifeq ($(WITH_QUAC100),1)
    NASMFLAGS_BIN += -DWITH_QUAC100
endif

# Source files
STAGE1_SRC      := stage1.asm
STAGE2_SRC      := stage2.asm
STAGE2_DEPS     := a20.asm gdt.asm protected_mode.asm long_mode.asm

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean directories stage1 stage2 bootloader

all: directories bootloader

directories:
	@mkdir -p $(OBJ_DIR)
	@mkdir -p $(BIN_DIR)

# ===========================================================================
# Stage 1 - MBR Boot Sector (512 bytes)
# ===========================================================================
# Loaded at 0x7C00 by BIOS. Responsibilities:
# - Set up segments and stack
# - Load stage2 from disk
# - Jump to stage2
# ===========================================================================

stage1: directories $(STAGE1_BIN)

$(STAGE1_BIN): $(STAGE1_SRC)
	@echo "[STAGE1] Assembling MBR boot sector..."
	$(NASM) $(NASMFLAGS_BIN) -o $@ $<
	@# Verify exact size
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	if [ "$$SIZE" -ne 512 ]; then \
		echo "ERROR: Stage1 must be exactly 512 bytes (got $$SIZE bytes)"; \
		rm -f $@; \
		exit 1; \
	fi
	@echo "[STAGE1] MBR boot sector: $@ (512 bytes)"
	@# Verify boot signature
	@if ! xxd -s 510 -l 2 $@ | grep -q "55aa"; then \
		echo "WARNING: Boot signature (0x55AA) not found at offset 510"; \
	fi

# ===========================================================================
# Stage 2 - Second Stage Loader
# ===========================================================================
# Loaded by stage1 at 0x7E00 (after MBR). Responsibilities:
# - Enable A20 line
# - Set up GDT
# - Switch to protected mode (32-bit)
# - Set up initial page tables
# - Switch to long mode (64-bit)
# - Load and jump to hypervisor
# ===========================================================================

stage2: directories $(STAGE2_BIN)

$(STAGE2_BIN): $(STAGE2_SRC) $(STAGE2_DEPS)
	@echo "[STAGE2] Assembling second stage loader..."
	$(NASM) $(NASMFLAGS_BIN) -I$(BIOS_DIR)/ -o $@ $<
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	echo "[STAGE2] Second stage loader: $@ ($$SIZE bytes)"
	@# Check for reasonable size (should be < 32KB for floppy compatibility)
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	if [ "$$SIZE" -gt 32768 ]; then \
		echo "WARNING: Stage2 is larger than 32KB ($$SIZE bytes)"; \
	fi

# ===========================================================================
# Combined Bootloader Image
# ===========================================================================

bootloader: directories stage1 stage2 $(BOOTLOADER_BIN)

$(BOOTLOADER_BIN): $(STAGE1_BIN) $(STAGE2_BIN)
	@echo "[BIOS] Creating combined bootloader image..."
	@cat $(STAGE1_BIN) $(STAGE2_BIN) > $@
	@# Pad to 512-byte sector boundary
	@CURRENT=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	SECTORS=$$(( ($$CURRENT + 511) / 512 )); \
	PADDED=$$(($$SECTORS * 512)); \
	if [ "$$CURRENT" -ne "$$PADDED" ]; then \
		truncate -s $$PADDED $@ 2>/dev/null || \
		dd if=/dev/zero bs=1 count=$$(($$PADDED - $$CURRENT)) >> $@ 2>/dev/null; \
	fi
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	SECTORS=$$(($$SIZE / 512)); \
	echo "[BIOS] Bootloader image: $@ ($$SIZE bytes, $$SECTORS sectors)"

# ===========================================================================
# Analysis
# ===========================================================================

.PHONY: disasm-stage1 disasm-stage2 hexdump

disasm-stage1: $(STAGE1_BIN)
	@echo "=== Stage 1 (MBR) Disassembly ==="
	ndisasm -b 16 -o 0x7c00 $<

disasm-stage2: $(STAGE2_BIN)
	@echo "=== Stage 2 Disassembly (first 200 lines) ==="
	ndisasm -b 16 -o 0x7e00 $< | head -200

hexdump: $(BOOTLOADER_BIN)
	@echo "=== Bootloader Hex Dump (first 1KB) ==="
	xxd $< | head -64

# ===========================================================================
# Cleanup
# ===========================================================================

clean:
	@echo "[CLEAN] Removing BIOS build artifacts..."
	rm -f $(STAGE1_BIN) $(STAGE2_BIN) $(BOOTLOADER_BIN)
	rm -rf $(OBJ_DIR)

# ===========================================================================
# Documentation
# ===========================================================================

.PHONY: help

help:
	@echo ""
	@echo "QuantaVirt BIOS Bootloader Makefile"
	@echo "===================================="
	@echo ""
	@echo "Targets:"
	@echo "  all          - Build complete bootloader (default)"
	@echo "  stage1       - Build MBR boot sector only"
	@echo "  stage2       - Build second stage loader only"
	@echo "  bootloader   - Build combined bootloader image"
	@echo ""
	@echo "Analysis:"
	@echo "  disasm-stage1 - Disassemble stage1"
	@echo "  disasm-stage2 - Disassemble stage2"
	@echo "  hexdump       - Hex dump of bootloader"
	@echo ""
	@echo "Options:"
	@echo "  DEBUG=1       - Include debug symbols"
	@echo "  WITH_QUAC100=1 - Enable QUAC100 support flags"
	@echo ""
	@echo "Memory Map:"
	@echo "  0x0000:0x7C00 - Stage1 loaded by BIOS"
	@echo "  0x0000:0x7E00 - Stage2 loaded by Stage1"
	@echo "  0x0000:0x8000 - Stack (grows down)"
	@echo "  0x0010:0x0000 - Hypervisor load address (1MB)"
	@echo ""
