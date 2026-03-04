# ===========================================================================
# QuantaVirt Hypervisor - Firmware Build System
# File: firmware/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds firmware components: QuantaVirt-FW, Option ROMs, and integrates
# external firmware (SeaBIOS, EDK2/OVMF).
# ===========================================================================

# Configuration
CROSS_COMPILE ?= 
CC := $(CROSS_COMPILE)gcc
LD := $(CROSS_COMPILE)ld
OBJCOPY := $(CROSS_COMPILE)objcopy
NASM := nasm

# Directories
SRCDIR := .
BUILDDIR := build
OUTDIR := $(BUILDDIR)/out

# QuantaVirt Firmware directories
QVFW_DIR := quantavirt-fw
OPTROM_DIR := optionrom

# External firmware directories
SEABIOS_DIR := seabios
EDK2_DIR := edk2

# Output files
QVFW_ELF := $(OUTDIR)/quantavirt-fw.elf
QVFW_BIN := $(OUTDIR)/quantavirt-fw.bin
PXE_ROM := $(OUTDIR)/pxe.rom
VGA_ROM := $(OUTDIR)/vgabios.rom

# Compiler flags for firmware (32-bit, no stdlib)
CFLAGS_FW := -m32 -march=i686 -ffreestanding -fno-stack-protector \
             -fno-pic -fno-pie -nostdlib -nostdinc \
             -Wall -Wextra -O2 -g
CFLAGS_FW += -I$(SRCDIR)/include -I$(QVFW_DIR)

# Linker flags for firmware
LDFLAGS_FW := -m elf_i386 -nostdlib -static

# Option ROM flags (16-bit real mode compatible)
CFLAGS_ROM := -m16 -march=i686 -ffreestanding -fno-stack-protector \
              -fno-pic -nostdlib -Os
CFLAGS_ROM += -I$(SRCDIR)/include

# QuantaVirt-FW sources
QVFW_SRCS := $(QVFW_DIR)/main.c \
             $(QVFW_DIR)/measured_boot.c \
             $(QVFW_DIR)/pqc_init.c \
             $(QVFW_DIR)/secure_loader.c

QVFW_OBJS := $(patsubst %.c,$(BUILDDIR)/%.o,$(QVFW_SRCS))

# Option ROM sources
OPTROM_SRCS := $(OPTROM_DIR)/pxe.c \
               $(OPTROM_DIR)/vgabios.c

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean quantavirt-fw optionroms seabios edk2 install

all: dirs quantavirt-fw optionroms

dirs:
	@mkdir -p $(BUILDDIR)/$(QVFW_DIR)
	@mkdir -p $(BUILDDIR)/$(OPTROM_DIR)
	@mkdir -p $(OUTDIR)

# ===========================================================================
# QuantaVirt Firmware
# ===========================================================================

quantavirt-fw: dirs $(QVFW_BIN)
	@echo "Built QuantaVirt firmware: $(QVFW_BIN)"

$(QVFW_BIN): $(QVFW_ELF)
	$(OBJCOPY) -O binary $< $@

$(QVFW_ELF): $(QVFW_OBJS) $(QVFW_DIR)/linker.ld
	$(LD) $(LDFLAGS_FW) -T $(QVFW_DIR)/linker.ld -o $@ $(QVFW_OBJS)

$(BUILDDIR)/$(QVFW_DIR)/%.o: $(QVFW_DIR)/%.c
	$(CC) $(CFLAGS_FW) -c $< -o $@

# ===========================================================================
# Option ROMs
# ===========================================================================

optionroms: dirs $(PXE_ROM) $(VGA_ROM)
	@echo "Built Option ROMs"

$(PXE_ROM): $(BUILDDIR)/$(OPTROM_DIR)/pxe.o
	$(LD) -m elf_i386 -T $(OPTROM_DIR)/optionrom.ld -o $(BUILDDIR)/pxe.elf $<
	$(OBJCOPY) -O binary $(BUILDDIR)/pxe.elf $@
	@# Fix ROM header checksum
	@python3 scripts/fix_rom_checksum.py $@ || true

$(VGA_ROM): $(BUILDDIR)/$(OPTROM_DIR)/vgabios.o
	$(LD) -m elf_i386 -T $(OPTROM_DIR)/optionrom.ld -o $(BUILDDIR)/vgabios.elf $<
	$(OBJCOPY) -O binary $(BUILDDIR)/vgabios.elf $@
	@python3 scripts/fix_rom_checksum.py $@ || true

$(BUILDDIR)/$(OPTROM_DIR)/%.o: $(OPTROM_DIR)/%.c
	$(CC) $(CFLAGS_ROM) -c $< -o $@

# ===========================================================================
# External Firmware - SeaBIOS
# ===========================================================================

seabios:
	@if [ -d "$(SEABIOS_DIR)/src" ]; then \
		echo "Building SeaBIOS..."; \
		$(MAKE) -C $(SEABIOS_DIR) \
			CROSS_PREFIX=$(CROSS_COMPILE) \
			CONFIG_QEMU=y \
			CONFIG_QEMU_HARDWARE=y; \
		cp $(SEABIOS_DIR)/out/bios.bin $(OUTDIR)/seabios.bin; \
	else \
		echo "SeaBIOS source not found. Clone with:"; \
		echo "  git clone https://github.com/coreboot/seabios.git $(SEABIOS_DIR)"; \
	fi

# ===========================================================================
# External Firmware - EDK2/OVMF
# ===========================================================================

edk2:
	@if [ -d "$(EDK2_DIR)/OvmfPkg" ]; then \
		echo "Building EDK2/OVMF..."; \
		cd $(EDK2_DIR) && \
		source edksetup.sh && \
		build -a X64 -t GCC5 -p OvmfPkg/OvmfPkgX64.dsc -b RELEASE; \
		cp Build/OvmfX64/RELEASE_GCC5/FV/OVMF.fd $(OUTDIR)/ovmf.fd; \
	else \
		echo "EDK2 source not found. Clone with:"; \
		echo "  git clone https://github.com/tianocore/edk2.git $(EDK2_DIR)"; \
		echo "  cd $(EDK2_DIR) && git submodule update --init"; \
	fi

# ===========================================================================
# Installation
# ===========================================================================

INSTALL_DIR ?= /usr/share/quantavirt/firmware

install: all
	install -d $(INSTALL_DIR)
	install -m 644 $(QVFW_BIN) $(INSTALL_DIR)/
	install -m 644 $(PXE_ROM) $(INSTALL_DIR)/
	install -m 644 $(VGA_ROM) $(INSTALL_DIR)/
	@if [ -f "$(OUTDIR)/seabios.bin" ]; then \
		install -m 644 $(OUTDIR)/seabios.bin $(INSTALL_DIR)/; \
	fi
	@if [ -f "$(OUTDIR)/ovmf.fd" ]; then \
		install -m 644 $(OUTDIR)/ovmf.fd $(INSTALL_DIR)/; \
	fi

# ===========================================================================
# Clean
# ===========================================================================

clean:
	rm -rf $(BUILDDIR)
	@if [ -d "$(SEABIOS_DIR)/out" ]; then \
		$(MAKE) -C $(SEABIOS_DIR) clean; \
	fi

distclean: clean
	@if [ -d "$(EDK2_DIR)/Build" ]; then \
		rm -rf $(EDK2_DIR)/Build; \
	fi

# ===========================================================================
# Help
# ===========================================================================

help:
	@echo "QuantaVirt Firmware Build System"
	@echo ""
	@echo "Targets:"
	@echo "  all          - Build QuantaVirt-FW and Option ROMs"
	@echo "  quantavirt-fw - Build QuantaVirt firmware only"
	@echo "  optionroms   - Build PXE and VGA Option ROMs"
	@echo "  seabios      - Build SeaBIOS (requires source)"
	@echo "  edk2         - Build EDK2/OVMF (requires source)"
	@echo "  install      - Install firmware to INSTALL_DIR"
	@echo "  clean        - Remove build artifacts"
	@echo "  distclean    - Remove all generated files"
	@echo ""
	@echo "Variables:"
	@echo "  CROSS_COMPILE - Cross-compiler prefix"
	@echo "  INSTALL_DIR   - Installation directory (default: /usr/share/quantavirt/firmware)"

# ===========================================================================
# Dependencies
# ===========================================================================

-include $(QVFW_OBJS:.o=.d)

$(BUILDDIR)/%.d: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_FW) -MM -MT '$(patsubst %.d,%.o,$@)' $< > $@