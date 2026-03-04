# ===========================================================================
# QuantaVirt Hypervisor - Common Boot Library Makefile
# File: boot/common/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds the common boot library used by all boot loaders.
# Provides basic string, memory, print, and allocator functions for boot.
# ===========================================================================

# Directories
COMMON_DIR      := $(CURDIR)
BOOT_DIR        := $(shell cd .. && pwd)
BUILD_DIR       ?= $(BOOT_DIR)/../build/boot
OBJ_DIR         := $(BUILD_DIR)/obj/common
LIB_DIR         := $(BUILD_DIR)/lib

# Tools
CC              := gcc
AS              := nasm
AR              := ar

# Cross-compiler support
CROSS_COMPILE   ?=
CC              := $(CROSS_COMPILE)gcc
AR              := $(CROSS_COMPILE)ar

# Output
COMMON_LIB      := $(LIB_DIR)/libbootcommon.a

# Include paths
INCLUDES        := -I$(BOOT_DIR)/include
INCLUDES        += -I$(BOOT_DIR)/../hypervisor/include

# C compiler flags (freestanding)
CFLAGS          := -m64 -ffreestanding -fno-builtin -fno-stack-protector
CFLAGS          += -nostdlib -nostdinc -fno-pic -no-pie
CFLAGS          += -mno-red-zone -mno-mmx -mno-sse -mno-sse2
CFLAGS          += -Wall -Wextra -Werror
CFLAGS          += $(INCLUDES)
CFLAGS          += -DQUANTAVIRT_BOOT_COMMON

# NASM assembler flags
ASFLAGS         := -f elf64 -g -F dwarf

# Debug/Release
ifeq ($(DEBUG),1)
    CFLAGS      += -O0 -g3 -DDEBUG -DHEAP_DEBUG
    ASFLAGS     += -DDEBUG
else
    CFLAGS      += -O2 -DNDEBUG
endif

# ===========================================================================
# Source Files
# ===========================================================================

# Core boot library sources (C)
C_SRCS          := print.c        \
                   string.c       \
                   memory.c       \
                   multiboot2.c   \
                   page_alloc.c   \
                   heap.c         \
                   slab.c         \
                   cpu.c          \
                   tss.c          \
                   idt.c          \
                   pit.c          \
                   acpi.c         \
                   kernel_main.c

# Assembly sources
ASM_SRCS        := handlers.asm

# Object files
C_OBJS          := $(patsubst %.c,$(OBJ_DIR)/%.o,$(C_SRCS))
ASM_OBJS        := $(patsubst %.asm,$(OBJ_DIR)/%.o,$(ASM_SRCS))
OBJS            := $(C_OBJS) $(ASM_OBJS)

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean directories lib

all: directories lib

directories:
	@mkdir -p $(OBJ_DIR)
	@mkdir -p $(LIB_DIR)

# ===========================================================================
# Object Files
# ===========================================================================

# C source compilation
$(OBJ_DIR)/%.o: %.c
	@echo "[CC] $<"
	$(CC) $(CFLAGS) -c -o $@ $<

# Assembly source compilation
$(OBJ_DIR)/%.o: %.asm
	@echo "[AS] $<"
	$(AS) $(ASFLAGS) -o $@ $<

# ===========================================================================
# Static Library
# ===========================================================================

lib: directories $(COMMON_LIB)

$(COMMON_LIB): $(OBJS)
	@echo "[AR] Creating static library..."
	$(AR) rcs $@ $(OBJS)
	@echo "[LIB] Common library: $@"

# ===========================================================================
# Cleanup
# ===========================================================================

clean:
	@echo "[CLEAN] Removing common library artifacts..."
	rm -f $(OBJS)
	rm -f $(COMMON_LIB)

distclean: clean
	rm -rf $(OBJ_DIR)
	rm -rf $(LIB_DIR)

# ===========================================================================
# Debug Info
# ===========================================================================

.PHONY: info

info:
	@echo "C Sources: $(C_SRCS)"
	@echo "ASM Sources: $(ASM_SRCS)"
	@echo "Objects: $(OBJS)"
	@echo "Library: $(COMMON_LIB)"

# ===========================================================================
# Help
# ===========================================================================

.PHONY: help

help:
	@echo ""
	@echo "QuantaVirt Common Boot Library Makefile"
	@echo "========================================"
	@echo ""
	@echo "Targets:"
	@echo "  all    - Build common library (default)"
	@echo "  lib    - Build static library"
	@echo "  clean  - Remove build artifacts"
	@echo "  info   - Display build configuration"
	@echo ""
	@echo "Output:"
	@echo "  $(COMMON_LIB)"
	@echo ""
	@echo "Components:"
	@echo "  print.c       - Early console output (VGA text, serial)"
	@echo "  string.c      - String manipulation functions"
	@echo "  memory.c      - Memory operations (memcpy, memset, etc.)"
	@echo "  multiboot2.c  - Multiboot2 boot info parsing"
	@echo "  page_alloc.c  - Physical page frame allocator"
	@echo "  heap.c        - Dynamic memory allocator (kmalloc/kfree)"
	@echo "  slab.c        - Slab allocator for fixed-size objects"
	@echo "  cpu.c         - CPU feature detection (VMX/SVM)"
	@echo "  tss.c         - Task State Segment and GDT setup"
	@echo "  idt.c         - Interrupt Descriptor Table setup"
	@echo "  acpi.c        - ACPI table parsing for hardware discovery"
	@echo "  handlers.asm  - Low-level interrupt/exception stubs"
	@echo "  kernel_main.c - Main entry point after boot"
	@echo ""
	@echo "Build options:"
	@echo "  DEBUG=1       - Enable debug build with heap debugging"
	@echo ""
