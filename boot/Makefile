# ===========================================================================
# QuantaVirt Hypervisor - Boot Components Makefile
# File: boot/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Master Makefile for QuantaVirt boot components. Builds BIOS bootloader,
# UEFI application, and Multiboot-compliant loader.
#
# QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
# the QUAC100 PQC accelerator for enhanced cryptographic performance.
# ===========================================================================

# ===========================================================================
# Build Configuration
# ===========================================================================

# Project information
PROJECT_NAME    := QuantaVirt
PROJECT_VERSION := 1.0.0

# Directories
TOP_DIR         := $(shell cd .. && pwd)
BOOT_DIR        := $(CURDIR)
BIOS_DIR        := $(BOOT_DIR)/bios
UEFI_DIR        := $(BOOT_DIR)/uefi
MULTIBOOT_DIR   := $(BOOT_DIR)/multiboot
COMMON_DIR      := $(BOOT_DIR)/common
BUILD_DIR       := $(TOP_DIR)/build/boot
OBJ_DIR         := $(BUILD_DIR)/obj
BIN_DIR         := $(BUILD_DIR)/bin

# Output files
BIOS_STAGE1     := $(BIN_DIR)/stage1.bin
BIOS_STAGE2     := $(BIN_DIR)/stage2.bin
BIOS_BOOTLOADER := $(BIN_DIR)/bootloader.bin
MULTIBOOT_BIN   := $(BIN_DIR)/quantavirt-mb.elf
UEFI_APP        := $(BIN_DIR)/quantavirt.efi

# Tools
NASM            := nasm
CC              := gcc
LD              := ld
OBJCOPY         := objcopy
OBJDUMP         := objdump
DD              := dd

# Cross-compiler prefix (for building on non-Linux hosts)
CROSS_COMPILE   ?=
CC              := $(CROSS_COMPILE)gcc
LD              := $(CROSS_COMPILE)ld
OBJCOPY         := $(CROSS_COMPILE)objcopy
OBJDUMP         := $(CROSS_COMPILE)objdump

# NASM flags
NASMFLAGS       := -f elf64 -g -F dwarf
NASMFLAGS_BIN   := -f bin

# C compiler flags (freestanding, no stdlib)
CFLAGS          := -m64 -ffreestanding -fno-builtin -fno-stack-protector
CFLAGS          += -nostdlib -nostdinc -fno-pic -no-pie
CFLAGS          += -mno-red-zone -mno-mmx -mno-sse -mno-sse2
CFLAGS          += -Wall -Wextra -Werror
CFLAGS          += -I$(BOOT_DIR)/include -I$(TOP_DIR)/hypervisor/include
CFLAGS          += -DQUANTAVIRT_BOOTLOADER
CFLAGS          += -DQUANTAVIRT_VERSION=\"$(PROJECT_VERSION)\"

# Debug vs Release
ifeq ($(DEBUG),1)
    CFLAGS      += -O0 -g3 -DDEBUG
    NASMFLAGS   += -DDEBUG
else
    CFLAGS      += -O2 -DNDEBUG
endif

# QUAC100 support (optional accelerator)
ifeq ($(WITH_QUAC100),1)
    CFLAGS      += -DWITH_QUAC100
    NASMFLAGS   += -DWITH_QUAC100
endif

# Linker flags
LDFLAGS         := -nostdlib -static
LDFLAGS         += -z max-page-size=0x1000

# ===========================================================================
# Source Files
# ===========================================================================

# BIOS bootloader sources (assembly)
BIOS_ASM_SRCS   := $(wildcard $(BIOS_DIR)/*.asm)
BIOS_ASM_OBJS   := $(patsubst $(BIOS_DIR)/%.asm,$(OBJ_DIR)/bios/%.o,$(BIOS_ASM_SRCS))

# Common library sources (C) - exclude multiboot2.c (duplicated in info_parser.c)
COMMON_C_SRCS   := $(filter-out $(COMMON_DIR)/multiboot2.c,$(wildcard $(COMMON_DIR)/*.c))
COMMON_C_OBJS   := $(patsubst $(COMMON_DIR)/%.c,$(OBJ_DIR)/common/%.o,$(COMMON_C_SRCS))

# Common library sources (Assembly)
COMMON_ASM_SRCS := $(wildcard $(COMMON_DIR)/*.asm)
COMMON_ASM_OBJS := $(patsubst $(COMMON_DIR)/%.asm,$(OBJ_DIR)/common/%.o,$(COMMON_ASM_SRCS))

# Multiboot sources
MULTIBOOT_ASM_SRCS := $(wildcard $(MULTIBOOT_DIR)/*.asm)
MULTIBOOT_C_SRCS   := $(wildcard $(MULTIBOOT_DIR)/*.c)
MULTIBOOT_ASM_OBJS := $(patsubst $(MULTIBOOT_DIR)/%.asm,$(OBJ_DIR)/multiboot/%.o,$(MULTIBOOT_ASM_SRCS))
MULTIBOOT_C_OBJS   := $(patsubst $(MULTIBOOT_DIR)/%.c,$(OBJ_DIR)/multiboot/%.o,$(MULTIBOOT_C_SRCS))
MULTIBOOT_OBJS     := $(MULTIBOOT_ASM_OBJS) $(MULTIBOOT_C_OBJS) $(COMMON_C_OBJS) $(COMMON_ASM_OBJS)

# UEFI sources (handled separately by EDK2)
UEFI_SRCS       := $(wildcard $(UEFI_DIR)/*.c)

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean distclean bios uefi multiboot directories help

# Default target: build all boot components
all: directories bios multiboot
	@echo ""
	@echo "=========================================="
	@echo " QuantaVirt Boot Components Built"
	@echo "=========================================="
	@echo " BIOS Bootloader: $(BIOS_BOOTLOADER)"
	@echo " Multiboot ELF:   $(MULTIBOOT_BIN)"
	@echo ""
	@echo " Note: UEFI bootloader requires EDK2."
	@echo " Run 'make uefi' after setting up EDK2."
	@echo "=========================================="

# Create output directories
directories:
	@mkdir -p $(OBJ_DIR)/bios
	@mkdir -p $(OBJ_DIR)/common
	@mkdir -p $(OBJ_DIR)/multiboot
	@mkdir -p $(OBJ_DIR)/uefi
	@mkdir -p $(BIN_DIR)

# ===========================================================================
# BIOS Bootloader
# ===========================================================================

bios: directories $(BIOS_BOOTLOADER)
	@echo "[BIOS] Bootloader built: $(BIOS_BOOTLOADER)"

# Stage 1: MBR boot sector (512 bytes, loaded at 0x7C00)
$(BIOS_STAGE1): $(BIOS_DIR)/stage1.asm
	@echo "[NASM] Assembling stage1 (MBR)..."
	$(NASM) $(NASMFLAGS_BIN) -o $@ $<
	@# Verify size is exactly 512 bytes
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@"); \
	if [ "$$SIZE" -ne 512 ]; then \
		echo "Error: Stage1 must be exactly 512 bytes (got $$SIZE)"; \
		exit 1; \
	fi
	@echo "[BIOS] Stage1 OK (512 bytes)"

# Stage 2: Second stage loader
$(BIOS_STAGE2): $(BIOS_DIR)/stage2.asm $(BIOS_DIR)/a20.asm $(BIOS_DIR)/gdt.asm \
                $(BIOS_DIR)/protected_mode.asm $(BIOS_DIR)/long_mode.asm
	@echo "[NASM] Assembling stage2..."
	$(NASM) $(NASMFLAGS_BIN) -I$(BIOS_DIR)/ -o $@ $(BIOS_DIR)/stage2.asm
	@echo "[BIOS] Stage2 OK ($$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@") bytes)"

# Combined bootloader image
$(BIOS_BOOTLOADER): $(BIOS_STAGE1) $(BIOS_STAGE2)
	@echo "[BIOS] Creating combined bootloader image..."
	@cat $(BIOS_STAGE1) $(BIOS_STAGE2) > $@
	@# Pad to sector boundary (512 bytes)
	@CURRENT=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@"); \
	PADDED=$$(( ($$CURRENT + 511) / 512 * 512 )); \
	if [ "$$CURRENT" -ne "$$PADDED" ]; then \
		truncate -s $$PADDED $@ 2>/dev/null || \
		dd if=/dev/zero bs=1 count=$$(($$PADDED - $$CURRENT)) >> $@ 2>/dev/null; \
	fi
	@echo "[BIOS] Bootloader image: $@ ($$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@") bytes)"

# ===========================================================================
# Multiboot Loader
# ===========================================================================

multiboot: directories $(MULTIBOOT_BIN)
	@echo "[MULTIBOOT] ELF binary built: $(MULTIBOOT_BIN)"

# Multiboot assembly objects
$(OBJ_DIR)/multiboot/%.o: $(MULTIBOOT_DIR)/%.asm
	@echo "[NASM] $<"
	$(NASM) $(NASMFLAGS) -I$(MULTIBOOT_DIR)/ -o $@ $<

# Multiboot C objects
$(OBJ_DIR)/multiboot/%.o: $(MULTIBOOT_DIR)/%.c
	@echo "[CC] $<"
	$(CC) $(CFLAGS) -c -o $@ $<

# Common library objects (C)
$(OBJ_DIR)/common/%.o: $(COMMON_DIR)/%.c
	@echo "[CC] $<"
	$(CC) $(CFLAGS) -c -o $@ $<

# Common library objects (Assembly)
$(OBJ_DIR)/common/%.o: $(COMMON_DIR)/%.asm
	@echo "[NASM] $<"
	$(NASM) $(NASMFLAGS) -o $@ $<

# Link multiboot ELF
$(MULTIBOOT_BIN): $(MULTIBOOT_OBJS) $(MULTIBOOT_DIR)/linker.ld
	@echo "[LD] Linking multiboot binary..."
	$(LD) $(LDFLAGS) -T $(MULTIBOOT_DIR)/linker.ld -o $@ $(MULTIBOOT_OBJS)
	@echo "[MULTIBOOT] Verifying multiboot header..."
	@if ! $(OBJDUMP) -h $@ | grep -q "\.multiboot"; then \
		echo "Warning: .multiboot section not found"; \
	fi

# ===========================================================================
# UEFI Bootloader (requires EDK2)
# ===========================================================================

# EDK2 workspace (set this to your EDK2 installation)
EDK2_WORKSPACE  ?= $(HOME)/edk2
EDK2_PLATFORM   := QuantaVirtPkg/QuantaVirtPkg.dsc
EDK2_TARGET     ?= DEBUG
EDK2_TOOLCHAIN  ?= GCC5
EDK2_ARCH       ?= X64

uefi: directories
	@echo "[UEFI] Building UEFI bootloader with EDK2..."
	@if [ ! -d "$(EDK2_WORKSPACE)" ]; then \
		echo "Error: EDK2 not found at $(EDK2_WORKSPACE)"; \
		echo "Set EDK2_WORKSPACE to your EDK2 installation path"; \
		echo ""; \
		echo "To setup EDK2:"; \
		echo "  git clone https://github.com/tianocore/edk2.git"; \
		echo "  cd edk2 && git submodule update --init"; \
		echo "  make -C BaseTools"; \
		echo "  source edksetup.sh"; \
		exit 1; \
	fi
	@echo "[UEFI] Copying sources to EDK2 workspace..."
	@mkdir -p $(EDK2_WORKSPACE)/QuantaVirtPkg/Application/Loader
	@cp -r $(UEFI_DIR)/* $(EDK2_WORKSPACE)/QuantaVirtPkg/Application/Loader/
	@echo "[UEFI] Building with EDK2..."
	@cd $(EDK2_WORKSPACE) && \
		source edksetup.sh && \
		build -a $(EDK2_ARCH) -t $(EDK2_TOOLCHAIN) -b $(EDK2_TARGET) \
		      -p $(EDK2_PLATFORM)
	@echo "[UEFI] Copying output..."
	@cp $(EDK2_WORKSPACE)/Build/QuantaVirtPkg/$(EDK2_TARGET)_$(EDK2_TOOLCHAIN)/$(EDK2_ARCH)/QuantaVirtLoader.efi \
		$(UEFI_APP) 2>/dev/null || \
		echo "Note: Copy UEFI binary manually from EDK2 build output"
	@echo "[UEFI] UEFI bootloader: $(UEFI_APP)"

# ===========================================================================
# Disk Image Creation
# ===========================================================================

# Create bootable disk image (BIOS)
DISK_IMAGE      := $(BIN_DIR)/quantavirt-bios.img
DISK_SIZE_MB    := 64

disk-image: bios
	@echo "[IMAGE] Creating bootable disk image..."
	@dd if=/dev/zero of=$(DISK_IMAGE) bs=1M count=$(DISK_SIZE_MB) 2>/dev/null
	@echo "[IMAGE] Writing bootloader..."
	@dd if=$(BIOS_BOOTLOADER) of=$(DISK_IMAGE) conv=notrunc 2>/dev/null
	@echo "[IMAGE] Created: $(DISK_IMAGE) ($(DISK_SIZE_MB) MB)"

# Create UEFI bootable disk image
UEFI_DISK_IMAGE := $(BIN_DIR)/quantavirt-uefi.img

uefi-disk-image: uefi
	@echo "[IMAGE] Creating UEFI bootable disk image..."
	@echo "Note: This requires root privileges for loopback mounting"
	@echo "Use 'sudo make uefi-disk-image' if needed"
	@# Create empty image
	@dd if=/dev/zero of=$(UEFI_DISK_IMAGE) bs=1M count=$(DISK_SIZE_MB) 2>/dev/null
	@# Create GPT partition table and ESP
	@echo "Creating GPT partition table..."
	@parted -s $(UEFI_DISK_IMAGE) mklabel gpt
	@parted -s $(UEFI_DISK_IMAGE) mkpart ESP fat32 1MiB 100%
	@parted -s $(UEFI_DISK_IMAGE) set 1 esp on
	@echo "[IMAGE] Created: $(UEFI_DISK_IMAGE)"
	@echo "Note: Manually format ESP and copy $(UEFI_APP) to /EFI/quantavirt/"

# ===========================================================================
# Testing with QEMU
# ===========================================================================

QEMU            := qemu-system-x86_64
QEMU_MEMORY     := 512M
QEMU_CPUS       := 2

# Test BIOS bootloader in QEMU
test-bios: disk-image
	@echo "[QEMU] Testing BIOS bootloader..."
	$(QEMU) -drive file=$(DISK_IMAGE),format=raw \
		-m $(QEMU_MEMORY) -smp $(QEMU_CPUS) \
		-serial stdio -display none

# Test BIOS bootloader with display
test-bios-gui: disk-image
	@echo "[QEMU] Testing BIOS bootloader (GUI)..."
	$(QEMU) -drive file=$(DISK_IMAGE),format=raw \
		-m $(QEMU_MEMORY) -smp $(QEMU_CPUS)

# Test multiboot with QEMU
test-multiboot: multiboot
	@echo "[QEMU] Testing multiboot loader..."
	$(QEMU) -kernel $(MULTIBOOT_BIN) \
		-m $(QEMU_MEMORY) -smp $(QEMU_CPUS) \
		-serial stdio -display none

# Test UEFI bootloader in QEMU
OVMF_CODE       ?= /usr/share/OVMF/OVMF_CODE.fd
OVMF_VARS       ?= /usr/share/OVMF/OVMF_VARS.fd

test-uefi: uefi
	@echo "[QEMU] Testing UEFI bootloader..."
	@if [ ! -f "$(OVMF_CODE)" ]; then \
		echo "Error: OVMF not found at $(OVMF_CODE)"; \
		echo "Install with: sudo apt install ovmf"; \
		exit 1; \
	fi
	@# Create temporary ESP directory
	@mkdir -p $(BUILD_DIR)/esp/EFI/BOOT
	@cp $(UEFI_APP) $(BUILD_DIR)/esp/EFI/BOOT/BOOTX64.EFI
	$(QEMU) -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
		-drive if=pflash,format=raw,file=$(BUILD_DIR)/ovmf_vars.fd \
		-drive format=raw,file=fat:rw:$(BUILD_DIR)/esp \
		-m $(QEMU_MEMORY) -smp $(QEMU_CPUS) \
		-serial stdio

# Debug with GDB
test-debug: disk-image
	@echo "[QEMU] Starting with GDB server on port 1234..."
	$(QEMU) -drive file=$(DISK_IMAGE),format=raw \
		-m $(QEMU_MEMORY) -smp $(QEMU_CPUS) \
		-serial stdio -display none \
		-S -gdb tcp::1234

# ===========================================================================
# Analysis and Inspection
# ===========================================================================

# Disassemble stage1
disasm-stage1: $(BIOS_STAGE1)
	@echo "[DISASM] Stage1 MBR:"
	@ndisasm -b 16 -o 0x7c00 $<

# Disassemble stage2
disasm-stage2: $(BIOS_STAGE2)
	@echo "[DISASM] Stage2:"
	@ndisasm -b 16 $< | head -100
	@echo "... (truncated)"

# Dump multiboot ELF info
dump-multiboot: $(MULTIBOOT_BIN)
	@echo "[OBJDUMP] Multiboot ELF:"
	$(OBJDUMP) -h $<
	@echo ""
	@echo "Symbols:"
	$(OBJDUMP) -t $< | grep -E "^[0-9a-f]"

# ===========================================================================
# Cleanup
# ===========================================================================

clean:
	@echo "[CLEAN] Removing build artifacts..."
	@rm -rf $(OBJ_DIR)
	@rm -f $(BIOS_STAGE1) $(BIOS_STAGE2) $(BIOS_BOOTLOADER)
	@rm -f $(MULTIBOOT_BIN)
	@rm -f $(DISK_IMAGE) $(UEFI_DISK_IMAGE)
	@echo "[CLEAN] Done"

distclean: clean
	@echo "[DISTCLEAN] Removing all build output..."
	@rm -rf $(BUILD_DIR)
	@echo "[DISTCLEAN] Done"

# ===========================================================================
# Help
# ===========================================================================

help:
	@echo ""
	@echo "QuantaVirt Boot Components Makefile"
	@echo "===================================="
	@echo ""
	@echo "Targets:"
	@echo "  all            - Build BIOS and Multiboot loaders (default)"
	@echo "  bios           - Build BIOS bootloader only"
	@echo "  multiboot      - Build Multiboot-compliant ELF"
	@echo "  uefi           - Build UEFI application (requires EDK2)"
	@echo ""
	@echo "Disk Images:"
	@echo "  disk-image     - Create BIOS bootable disk image"
	@echo "  uefi-disk-image - Create UEFI bootable disk image"
	@echo ""
	@echo "Testing:"
	@echo "  test-bios      - Test BIOS loader in QEMU (serial)"
	@echo "  test-bios-gui  - Test BIOS loader in QEMU (GUI)"
	@echo "  test-multiboot - Test Multiboot loader in QEMU"
	@echo "  test-uefi      - Test UEFI loader in QEMU"
	@echo "  test-debug     - Start QEMU with GDB server"
	@echo ""
	@echo "Analysis:"
	@echo "  disasm-stage1  - Disassemble MBR stage1"
	@echo "  disasm-stage2  - Disassemble stage2"
	@echo "  dump-multiboot - Show multiboot ELF info"
	@echo ""
	@echo "Cleanup:"
	@echo "  clean          - Remove build artifacts"
	@echo "  distclean      - Remove all build output"
	@echo ""
	@echo "Options:"
	@echo "  DEBUG=1        - Build with debug symbols"
	@echo "  WITH_QUAC100=1 - Enable QUAC100 accelerator support"
	@echo "  CROSS_COMPILE= - Set cross-compiler prefix"
	@echo "  EDK2_WORKSPACE= - Set EDK2 installation path"
	@echo ""
	@echo "Examples:"
	@echo "  make                      # Build all"
	@echo "  make DEBUG=1 bios         # Debug BIOS build"
	@echo "  make WITH_QUAC100=1 all   # Build with QUAC100 support"
	@echo "  make test-bios            # Test in QEMU"
	@echo ""

# ===========================================================================
# Dependencies
# ===========================================================================

# Auto-generate dependencies for C files
-include $(COMMON_C_OBJS:.o=.d)
-include $(MULTIBOOT_C_OBJS:.o=.d)

$(OBJ_DIR)/%.d: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MM -MT $(@:.d=.o) $< > $@
