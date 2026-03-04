# ===========================================================================
# QuantaVirt Hypervisor - AArch64 Architecture Build System
# File: hypervisor/arch/aarch64/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

# Cross-compiler prefix for AArch64
CROSS_COMPILE ?= aarch64-linux-gnu-

CC := $(CROSS_COMPILE)gcc
AS := $(CROSS_COMPILE)as
LD := $(CROSS_COMPILE)ld
OBJCOPY := $(CROSS_COMPILE)objcopy
OBJDUMP := $(CROSS_COMPILE)objdump

# Directories
SRCDIR := .
BUILDDIR := build
OUTDIR := $(BUILDDIR)/out

# Subdirectories
EL2_DIR := el2
GIC_DIR := gic
SMMU_DIR := smmu
STAGE2_DIR := stage2

# Compiler flags
CFLAGS := -mcpu=cortex-a72 -march=armv8-a
CFLAGS += -ffreestanding -fno-builtin -fno-stack-protector
CFLAGS += -fno-pic -fno-pie -nostdlib
CFLAGS += -Wall -Wextra -Werror -O2 -g
CFLAGS += -I$(SRCDIR)/include -I$(SRCDIR)/../../include
CFLAGS += -I$(SRCDIR)/el2 -I$(SRCDIR)/gic -I$(SRCDIR)/smmu -I$(SRCDIR)/stage2

# Assembler flags
ASFLAGS := -mcpu=cortex-a72 -march=armv8-a -g

# Linker flags
LDFLAGS := -nostdlib -static

# Source files
EL2_SRCS := $(wildcard $(EL2_DIR)/*.c) $(wildcard $(EL2_DIR)/*.S)
GIC_SRCS := $(wildcard $(GIC_DIR)/*.c)
SMMU_SRCS := $(wildcard $(SMMU_DIR)/*.c)
STAGE2_SRCS := $(wildcard $(STAGE2_DIR)/*.c)

# Object files
EL2_OBJS := $(patsubst %.c,$(BUILDDIR)/%.o,$(filter %.c,$(EL2_SRCS)))
EL2_OBJS += $(patsubst %.S,$(BUILDDIR)/%.o,$(filter %.S,$(EL2_SRCS)))
GIC_OBJS := $(patsubst %.c,$(BUILDDIR)/%.o,$(GIC_SRCS))
SMMU_OBJS := $(patsubst %.c,$(BUILDDIR)/%.o,$(SMMU_SRCS))
STAGE2_OBJS := $(patsubst %.c,$(BUILDDIR)/%.o,$(STAGE2_SRCS))

ALL_OBJS := $(EL2_OBJS) $(GIC_OBJS) $(SMMU_OBJS) $(STAGE2_OBJS)

# Output library
OUTPUT := $(OUTDIR)/libarch_aarch64.a

# ===========================================================================
# Targets
# ===========================================================================

.PHONY: all clean dirs

all: dirs $(OUTPUT)
	@echo "Built AArch64 architecture support"

dirs:
	@mkdir -p $(BUILDDIR)/$(EL2_DIR)
	@mkdir -p $(BUILDDIR)/$(GIC_DIR)
	@mkdir -p $(BUILDDIR)/$(SMMU_DIR)
	@mkdir -p $(BUILDDIR)/$(STAGE2_DIR)
	@mkdir -p $(OUTDIR)

$(OUTPUT): $(ALL_OBJS)
	$(AR) rcs $@ $^

# Pattern rules
$(BUILDDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILDDIR)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(ASFLAGS) -c $< -o $@

clean:
	rm -rf $(BUILDDIR)

# Dependencies
-include $(ALL_OBJS:.o=.d)

$(BUILDDIR)/%.d: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MM -MT '$(patsubst %.d,%.o,$@)' $< > $@