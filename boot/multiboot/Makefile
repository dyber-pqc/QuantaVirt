# ===========================================================================
# QuantaVirt Hypervisor - Multiboot Loader Makefile
# File: boot/multiboot/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds the Multiboot2-compliant QuantaVirt boot loader.
# Can be loaded by GRUB2 or other Multiboot-compatible bootloaders.
# ===========================================================================

# Directories
MULTIBOOT_DIR   := $(CURDIR)
BOOT_DIR        := $(shell cd .. && pwd)
COMMON_DIR      := $(BOOT_DIR)/common
BUILD_DIR       ?= $(BOOT_DIR)/../build/boot
OBJ_DIR         := $(BUILD_DIR)/obj/multiboot
COMMON_OBJ_DIR  := $(BUILD_DIR)/obj/common
BIN_DIR         := $(BUILD_DIR)/bin

# Tools
NASM            := nasm
CC              := gcc
LD              := ld
OBJCOPY         := objcopy
OBJDUMP         := objdump

# Cross-compiler support
CROSS_COMPILE   ?=
CC              := $(CROSS_COMPILE)gcc
LD              := $(CROSS_COMPILE)ld
OBJCOPY         := $(CROSS_COMPILE)objcopy
OBJDUMP         := $(CROSS_COMPILE)objdump

# Output
MULTIBOOT_ELF   := $(BIN_DIR)/quantavirt-mb.elf
MULTIBOOT_BIN   := $(BIN_DIR)/quantavirt-mb.bin

# Include paths
INCLUDES        := -I$(BOOT_DIR)/include
INCLUDES        += -I$(BOOT_DIR)/../hypervisor/include

# NASM flags for 64-bit ELF
NASMFLAGS       := -f elf64 -g -F dwarf
NASMFLAGS       += -I$(MULTIBOOT_DIR)/

# C compiler flags (freestanding kernel)
CFLAGS          := -m64 -ffreestanding -fno-builtin -fno-stack-protector
CFLAGS          += -nostdlib -nostdinc -fno-pic -no-pie
CFLAGS          += -mno-red-zone -mno-mmx -mno-sse -mno-sse2
CFLAGS          += -Wall -Wextra -Werror -Wno-unused-parameter
CFLAGS          += $(INCLUDES)
CFLAGS          += -DQUANTAVIRT_MULTIBOOT

# Debug/Release
ifeq ($(DEBUG),1)
    CFLAGS      += -O0 -g3 -DDEBUG
    NASMFLAGS   += -DDEBUG
else
    CFLAGS      += -O2 -DNDEBUG
endif

# QUAC100 accelerator support (optional)
ifeq ($(WITH_QUAC100),1)
    CFLAGS      += -DWITH_QUAC100
    NASMFLAGS   += -DWITH_QUAC100
endif

# Linker flags
LDFLAGS         := -nostdlib -static -z max-page-size=0x1000
LDFLAGS         += -T $(MULTIBOOT_DIR)/linker.ld

# ===========================================================================
# Source Files
# ===========================================================================

# Assembly sources
ASM_SRCS        := header.asm entry.asm

# C sources
C_SRCS          := info_parser.c

# Common library sources
COMMON_SRCS     := print.c string.c memory.c

# Object files
ASM_OBJS        := $(patsubst %.asm,$(OBJ_DIR)/%.o,$(ASM_SRCS))
C_OBJS          := $(patsubst %.c,$(OBJ_DIR)/%.o,$(C_SRCS))
COMMON_OBJS     := $(patsubst %.c,$(COMMON_OBJ_DIR)/%.o,$(COMMON_SRCS))

ALL_OBJS        := $(ASM_OBJS) $(C_OBJS) $(COMMON_OBJS)

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean directories elf bin verify

all: directories elf
	@echo "[MULTIBOOT] Build complete: $(MULTIBOOT_ELF)"

directories:
	@mkdir -p $(OBJ_DIR)
	@mkdir -p $(COMMON_OBJ_DIR)
	@mkdir -p $(BIN_DIR)

# ===========================================================================
# Object Files
# ===========================================================================

# Assembly objects
$(OBJ_DIR)/%.o: %.asm
	@echo "[NASM] $<"
	$(NASM) $(NASMFLAGS) -o $@ $<

# C objects
$(OBJ_DIR)/%.o: %.c
	@echo "[CC] $<"
	$(CC) $(CFLAGS) -c -o $@ $<

# Common library objects
$(COMMON_OBJ_DIR)/%.o: $(COMMON_DIR)/%.c
	@echo "[CC] $<"
	$(CC) $(CFLAGS) -c -o $@ $<

# ===========================================================================
# Linking
# ===========================================================================

elf: directories $(MULTIBOOT_ELF)

$(MULTIBOOT_ELF): $(ALL_OBJS) linker.ld
	@echo "[LD] Linking multiboot ELF..."
	$(LD) $(LDFLAGS) -o $@ $(ALL_OBJS)
	@echo "[LD] Verifying multiboot header..."
	@$(OBJDUMP) -h $@ | grep -q ".multiboot" || \
		(echo "ERROR: .multiboot section not found!"; exit 1)
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	echo "[MULTIBOOT] ELF size: $$SIZE bytes"

# Raw binary (optional, for direct loading)
bin: elf $(MULTIBOOT_BIN)

$(MULTIBOOT_BIN): $(MULTIBOOT_ELF)
	@echo "[OBJCOPY] Creating raw binary..."
	$(OBJCOPY) -O binary $< $@

# ===========================================================================
# Verification
# ===========================================================================

verify: $(MULTIBOOT_ELF)
	@echo ""
	@echo "=== Multiboot ELF Verification ==="
	@echo ""
	@echo "Section Headers:"
	@$(OBJDUMP) -h $<
	@echo ""
	@echo "Multiboot Header Check:"
	@if $(OBJDUMP) -h $< | grep -q ".multiboot"; then \
		echo "  [OK] .multiboot section present"; \
	else \
		echo "  [FAIL] .multiboot section missing"; \
	fi
	@echo ""
	@echo "Entry Point:"
	@$(OBJDUMP) -f $< | grep "start address"
	@echo ""
	@echo "Symbol Table (key symbols):"
	@$(OBJDUMP) -t $< | grep -E "(_start|multiboot|__bss|__stack)" || true
	@echo ""
	@echo "GRUB Compatibility Check:"
	@if command -v grub-file >/dev/null 2>&1; then \
		grub-file --is-x86-multiboot2 $< && \
		echo "  [OK] Valid Multiboot2 image" || \
		echo "  [INFO] grub-file check failed (may still be valid)"; \
	else \
		echo "  [SKIP] grub-file not installed"; \
	fi

# ===========================================================================
# Analysis
# ===========================================================================

.PHONY: dump-headers dump-symbols disasm

dump-headers: $(MULTIBOOT_ELF)
	@echo "=== ELF Headers ==="
	$(OBJDUMP) -h $<

dump-symbols: $(MULTIBOOT_ELF)
	@echo "=== Symbol Table ==="
	$(OBJDUMP) -t $< | sort

disasm: $(MULTIBOOT_ELF)
	@echo "=== Disassembly (first 100 lines) ==="
	$(OBJDUMP) -d $< | head -100

# ===========================================================================
# GRUB Integration
# ===========================================================================

.PHONY: grub-config grub-test

# Generate GRUB menu entry
grub-config:
	@echo ""
	@echo "=== GRUB2 Menu Entry ==="
	@echo ""
	@echo "Add to /etc/grub.d/40_custom or grub.cfg:"
	@echo ""
	@echo "menuentry 'QuantaVirt Hypervisor' {"
	@echo "    multiboot2 /boot/quantavirt-mb.elf"
	@echo "    boot"
	@echo "}"
	@echo ""

# Test with QEMU and GRUB
QEMU            := qemu-system-x86_64
QEMU_MEM        := 512M

grub-test: $(MULTIBOOT_ELF)
	@echo "[QEMU] Testing multiboot image..."
	$(QEMU) -kernel $< -m $(QEMU_MEM) -serial stdio

# ===========================================================================
# Cleanup
# ===========================================================================

clean:
	@echo "[CLEAN] Removing multiboot build artifacts..."
	rm -f $(ASM_OBJS) $(C_OBJS)
	rm -f $(MULTIBOOT_ELF) $(MULTIBOOT_BIN)

distclean: clean
	rm -rf $(OBJ_DIR)
	rm -f $(COMMON_OBJS)

# ===========================================================================
# Help
# ===========================================================================

.PHONY: help

help:
	@echo ""
	@echo "QuantaVirt Multiboot Loader Makefile"
	@echo "====================================="
	@echo ""
	@echo "Targets:"
	@echo "  all          - Build multiboot ELF (default)"
	@echo "  elf          - Build ELF executable"
	@echo "  bin          - Build raw binary"
	@echo "  verify       - Verify multiboot compliance"
	@echo ""
	@echo "Analysis:"
	@echo "  dump-headers - Show ELF section headers"
	@echo "  dump-symbols - Show symbol table"
	@echo "  disasm       - Disassemble entry code"
	@echo ""
	@echo "GRUB:"
	@echo "  grub-config  - Show GRUB menu entry"
	@echo "  grub-test    - Test with QEMU -kernel"
	@echo ""
	@echo "Options:"
	@echo "  DEBUG=1       - Debug build with symbols"
	@echo "  WITH_QUAC100=1 - Enable QUAC100 support"
	@echo "  CROSS_COMPILE= - Cross-compiler prefix"
	@echo ""
	@echo "Output Files:"
	@echo "  $(MULTIBOOT_ELF)"
	@echo "  $(MULTIBOOT_BIN)"
	@echo ""

# ===========================================================================
# Dependencies
# ===========================================================================

# Header dependencies (manual for now)
$(OBJ_DIR)/info_parser.o: info_parser.c
$(COMMON_OBJ_DIR)/print.o: $(COMMON_DIR)/print.c
$(COMMON_OBJ_DIR)/string.o: $(COMMON_DIR)/string.c
$(COMMON_OBJ_DIR)/memory.o: $(COMMON_DIR)/memory.c
