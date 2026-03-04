# ===========================================================================
# QuantaVirt Hypervisor - Boot Test Makefile
# File: boot/test/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds test artifacts and provides targets for testing the boot system.
# ===========================================================================

# Directories
TEST_DIR        := $(CURDIR)
BOOT_DIR        := $(shell cd .. && pwd)
BUILD_DIR       ?= $(BOOT_DIR)/../build/boot
BIN_DIR         := $(BUILD_DIR)/bin
TEST_BIN_DIR    := $(BUILD_DIR)/test

# Tools
NASM            := nasm
DD              := dd
CAT             := cat
QEMU            := qemu-system-x86_64

# Source files
TEST_KERNEL_SRC := test_kernel.asm
TEST_KERNEL_BIN := $(TEST_BIN_DIR)/test_kernel.bin

# Bootloader from parent build
BOOTLOADER_BIN  := $(BIN_DIR)/bootloader.bin
MULTIBOOT_BIN   := $(BIN_DIR)/quantavirt-mb.elf

# Combined test images
BIOS_TEST_IMG   := $(TEST_BIN_DIR)/bios_test.img
MB_TEST_IMG     := $(TEST_BIN_DIR)/multiboot_test.img

# QEMU settings
QEMU_MEMORY     := 512M
QEMU_CPUS       := 2

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean test-kernel test-bios test-multiboot check-deps help

all: check-deps directories test-kernel test-images
	@echo ""
	@echo "=========================================="
	@echo " QuantaVirt Boot Tests Built"
	@echo "=========================================="
	@echo " Test Kernel:     $(TEST_KERNEL_BIN)"
	@echo " BIOS Test Image: $(BIOS_TEST_IMG)"
	@echo ""
	@echo " Run tests with:"
	@echo "   make test-bios      - Test BIOS boot"
	@echo "   make test-bios-gui  - Test with VGA display"
	@echo "=========================================="

directories:
	@mkdir -p $(TEST_BIN_DIR)

# ===========================================================================
# Dependency Check
# ===========================================================================

check-deps:
	@echo "[CHECK] Verifying build dependencies..."
	@command -v $(NASM) >/dev/null 2>&1 || { echo "Error: nasm not found. Install with: apt install nasm"; exit 1; }
	@command -v $(QEMU) >/dev/null 2>&1 || { echo "Warning: QEMU not found. Install for testing."; }
	@echo "[CHECK] Dependencies OK"

# ===========================================================================
# Test Kernel
# ===========================================================================

test-kernel: directories $(TEST_KERNEL_BIN)

$(TEST_KERNEL_BIN): $(TEST_KERNEL_SRC)
	@echo "[NASM] Assembling test kernel..."
	$(NASM) -f bin -o $@ $<
	@SIZE=$$(stat -c%s "$@" 2>/dev/null || stat -f%z "$@" 2>/dev/null || wc -c < "$@"); \
	echo "[TEST] Test kernel: $@ ($$SIZE bytes)"

# ===========================================================================
# Test Images
# ===========================================================================

test-images: test-kernel bios-image

# Build BIOS bootloader first if not present
$(BOOTLOADER_BIN):
	@echo "[BUILD] Building BIOS bootloader..."
	$(MAKE) -C $(BOOT_DIR)/bios all

# Create combined BIOS boot image with test kernel
bios-image: $(BOOTLOADER_BIN) $(TEST_KERNEL_BIN)
	@echo "[IMAGE] Creating BIOS test image..."
	@# Create 64MB disk image
	$(DD) if=/dev/zero of=$(BIOS_TEST_IMG) bs=1M count=64 2>/dev/null
	@# Write bootloader at start
	$(DD) if=$(BOOTLOADER_BIN) of=$(BIOS_TEST_IMG) conv=notrunc 2>/dev/null
	@# Calculate offset for kernel (sector 2, after bootloader)
	@# Bootloader occupies sectors 0-N, kernel goes after
	@BOOT_SIZE=$$(stat -c%s "$(BOOTLOADER_BIN)" 2>/dev/null || stat -f%z "$(BOOTLOADER_BIN)"); \
	BOOT_SECTORS=$$(( ($$BOOT_SIZE + 511) / 512 )); \
	KERNEL_OFFSET=$$(($$BOOT_SECTORS * 512)); \
	echo "[IMAGE] Writing test kernel at offset $$KERNEL_OFFSET (sector $$BOOT_SECTORS)..."; \
	$(DD) if=$(TEST_KERNEL_BIN) of=$(BIOS_TEST_IMG) bs=512 seek=$$BOOT_SECTORS conv=notrunc 2>/dev/null
	@# Also write kernel at 1MB offset for direct loading
	$(DD) if=$(TEST_KERNEL_BIN) of=$(BIOS_TEST_IMG) bs=1 seek=1048576 conv=notrunc 2>/dev/null
	@SIZE=$$(stat -c%s "$(BIOS_TEST_IMG)" 2>/dev/null || stat -f%z "$(BIOS_TEST_IMG)"); \
	echo "[IMAGE] BIOS test image: $(BIOS_TEST_IMG) ($$SIZE bytes)"

# ===========================================================================
# QEMU Testing
# ===========================================================================

# Test BIOS bootloader (serial output, no display)
test-bios: bios-image
	@echo ""
	@echo "=========================================="
	@echo " Running BIOS Boot Test in QEMU"
	@echo "=========================================="
	@echo " Press Ctrl+A, X to exit QEMU"
	@echo "=========================================="
	@echo ""
	$(QEMU) -drive file=$(BIOS_TEST_IMG),format=raw,if=ide \
		-m $(QEMU_MEMORY) \
		-smp $(QEMU_CPUS) \
		-serial mon:stdio \
		-display none \
		-no-reboot

# Test BIOS bootloader with VGA display
test-bios-gui: bios-image
	@echo ""
	@echo "=========================================="
	@echo " Running BIOS Boot Test in QEMU (GUI)"
	@echo "=========================================="
	@echo " Close QEMU window to exit"
	@echo "=========================================="
	@echo ""
	$(QEMU) -drive file=$(BIOS_TEST_IMG),format=raw,if=ide \
		-m $(QEMU_MEMORY) \
		-smp $(QEMU_CPUS)

# Test with debug - starts QEMU paused waiting for GDB
test-bios-debug: bios-image
	@echo ""
	@echo "=========================================="
	@echo " Running BIOS Boot Test (Debug Mode)"
	@echo "=========================================="
	@echo " QEMU is paused. Connect GDB with:"
	@echo "   gdb -ex 'target remote localhost:1234'"
	@echo ""
	@echo " Or use: gdb -ex 'target remote :1234' \\"
	@echo "             -ex 'set architecture i8086' \\"
	@echo "             -ex 'break *0x7c00' \\"
	@echo "             -ex 'continue'"
	@echo "=========================================="
	$(QEMU) -drive file=$(BIOS_TEST_IMG),format=raw,if=ide \
		-m $(QEMU_MEMORY) \
		-smp $(QEMU_CPUS) \
		-S -gdb tcp::1234 \
		-serial mon:stdio \
		-display none \
		-no-reboot

# Test multiboot loader with QEMU
test-multiboot: $(MULTIBOOT_BIN)
	@echo ""
	@echo "=========================================="
	@echo " Running Multiboot Test in QEMU"
	@echo "=========================================="
	$(QEMU) -kernel $(MULTIBOOT_BIN) \
		-m $(QEMU_MEMORY) \
		-smp $(QEMU_CPUS) \
		-serial mon:stdio \
		-display none \
		-no-reboot

# ===========================================================================
# Verification
# ===========================================================================

.PHONY: verify-bootloader verify-kernel

verify-bootloader: $(BOOTLOADER_BIN)
	@echo ""
	@echo "=== Bootloader Verification ==="
	@echo -n "Size: "
	@stat -c%s "$(BOOTLOADER_BIN)" 2>/dev/null || stat -f%z "$(BOOTLOADER_BIN)"
	@echo -n "Boot signature check: "
	@if xxd -s 510 -l 2 $(BOOTLOADER_BIN) 2>/dev/null | grep -q "55aa"; then \
		echo "PASS (0x55AA found)"; \
	else \
		echo "FAIL (0x55AA not found at offset 510)"; \
	fi
	@echo "First 64 bytes (hex):"
	@xxd -l 64 $(BOOTLOADER_BIN) 2>/dev/null || hexdump -C -n 64 $(BOOTLOADER_BIN)

verify-kernel: $(TEST_KERNEL_BIN)
	@echo ""
	@echo "=== Test Kernel Verification ==="
	@echo -n "Size: "
	@stat -c%s "$(TEST_KERNEL_BIN)" 2>/dev/null || stat -f%z "$(TEST_KERNEL_BIN)"
	@echo -n "Magic check: "
	@if xxd -l 4 $(TEST_KERNEL_BIN) 2>/dev/null | grep -q "514b 4d56"; then \
		echo "PASS (QVMK magic found)"; \
	else \
		echo "Checking..."; xxd -l 16 $(TEST_KERNEL_BIN) 2>/dev/null; \
	fi

# ===========================================================================
# Cleanup
# ===========================================================================

clean:
	@echo "[CLEAN] Removing test artifacts..."
	rm -f $(TEST_KERNEL_BIN)
	rm -f $(BIOS_TEST_IMG)
	rm -f $(MB_TEST_IMG)
	rm -rf $(TEST_BIN_DIR)

# ===========================================================================
# Help
# ===========================================================================

help:
	@echo ""
	@echo "QuantaVirt Boot Test Makefile"
	@echo "============================="
	@echo ""
	@echo "Build Targets:"
	@echo "  all            - Build all test artifacts (default)"
	@echo "  test-kernel    - Build test kernel only"
	@echo "  bios-image     - Create BIOS bootable test image"
	@echo ""
	@echo "Test Targets:"
	@echo "  test-bios      - Test BIOS boot in QEMU (serial)"
	@echo "  test-bios-gui  - Test BIOS boot in QEMU (VGA display)"
	@echo "  test-bios-debug - Test with GDB debugging"
	@echo "  test-multiboot - Test multiboot loader in QEMU"
	@echo ""
	@echo "Verification:"
	@echo "  verify-bootloader - Verify bootloader binary"
	@echo "  verify-kernel     - Verify test kernel binary"
	@echo "  check-deps        - Check build dependencies"
	@echo ""
	@echo "Cleanup:"
	@echo "  clean          - Remove test artifacts"
	@echo ""
	@echo "Requirements:"
	@echo "  - nasm (assembler)"
	@echo "  - qemu-system-x86_64 (for testing)"
	@echo "  - xxd or hexdump (for verification)"
	@echo ""
