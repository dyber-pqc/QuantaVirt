# ===========================================================================
# QuantaVirt Hypervisor - AArch64 Architecture Build System
# File: hypervisor/arch/aarch64/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
#
#   make                 build/out/libarch_aarch64.a
#   make test            build/qv_test.elf, the EL2 boot test (test/)
#   make run-test        boot it under qemu-system-aarch64
#                        (scripts/testing/aarch64-boot-test.sh)
#
# GNU toolchain by default (CROSS_COMPILE=aarch64-linux-gnu-, as CI);
# LLVM=1 uses clang/ld.lld/llvm-ar instead. Everything builds -Werror.
#
# The host unit tests for this code are in tests/unit/test_aarch64_*.c
# (built by CMake with the rest of the unit tests).
# ===========================================================================

CROSS_COMPILE ?= aarch64-linux-gnu-
LLVM ?= 0

ifeq ($(LLVM),1)
CC := clang --target=aarch64-none-elf
LD := ld.lld
AR := llvm-ar
OBJCOPY := llvm-objcopy
COMPILER_FLAGS :=
else
CC := $(CROSS_COMPILE)gcc
LD := $(CROSS_COMPILE)ld
AR := $(CROSS_COMPILE)ar
OBJCOPY := $(CROSS_COMPILE)objcopy
# Keep gcc from turning loops into memset/memcpy calls.
COMPILER_FLAGS := -fno-tree-loop-distribute-patterns
endif

BUILDDIR := build
OUTDIR := $(BUILDDIR)/out

# -mgeneral-regs-only: the hypervisor never touches FP/SIMD, so guest FP
#   state stays live in hardware across exits (el2_entry.S).
# -mstrict-align: until el2_mmu_enable (boot, secondary CPU bring-up) the
#   EL2 MMU is off, every access is Device memory and must be aligned.
CFLAGS := -std=gnu11 -march=armv8-a -mgeneral-regs-only -mstrict-align
CFLAGS += -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-pie
CFLAGS += -fno-common -fno-strict-aliasing
CFLAGS += -Wall -Wextra -Werror -O2 -g $(COMPILER_FLAGS)
CFLAGS += -Iinclude -Iel2 -Igic -Ismmu -Istage2 -Ivm
CFLAGS += -MMD -MP

ASFLAGS := -march=armv8-a -g -Iel2 -Itest -MMD -MP

LIB_SRCS := $(wildcard el2/*.c) $(wildcard el2/*.S) $(wildcard gic/*.c) \
            $(wildcard smmu/*.c) $(wildcard stage2/*.c) $(wildcard vm/*.c)
TEST_SRCS := test/boot.S test/guest.S test/qv_test_main.c test/qv_test_smmu.c \
             test/qv_test_fp.c
# The Linux guest runner (test/linux/; the guest kernel and its /init are
# built by scripts/testing/aarch64-linux-guest.sh)
LINUX_SRCS := test/linux/boot.S test/linux/qv_linux_main.c

obj = $(patsubst %,$(BUILDDIR)/%.o,$(basename $(1)))
LIB_OBJS := $(call obj,$(LIB_SRCS))
TEST_OBJS := $(call obj,$(TEST_SRCS))
LINUX_OBJS := $(call obj,$(LINUX_SRCS))

LIB := $(OUTDIR)/libarch_aarch64.a
TEST_ELF := $(BUILDDIR)/qv_test.elf
LINUX_ELF := $(BUILDDIR)/qv_linux.elf

.PHONY: all test linux run-test clean

all: $(LIB)

$(LIB): $(LIB_OBJS)
	@mkdir -p $(dir $@)
	rm -f $@
	$(AR) rcs $@ $^

test: $(TEST_ELF)

# boot.S first so _start leads .text.boot; the library objects are linked
# directly (not through the archive) so nothing is silently dropped.
$(TEST_ELF): $(TEST_OBJS) $(LIB_OBJS) test/linker.ld
	$(LD) -nostdlib -static -T test/linker.ld -o $@ $(TEST_OBJS) $(LIB_OBJS)

linux: $(LINUX_ELF)

$(LINUX_ELF): $(LINUX_OBJS) $(LIB_OBJS) test/linux/linker.ld
	$(LD) -nostdlib -static -T test/linux/linker.ld -o $@ $(LINUX_OBJS) $(LIB_OBJS)

run-test: $(TEST_ELF)
	../../../scripts/testing/aarch64-boot-test.sh $(TEST_ELF)

$(BUILDDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILDDIR)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(ASFLAGS) -c $< -o $@

clean:
	rm -rf $(BUILDDIR)

-include $(LIB_OBJS:.o=.d) $(TEST_OBJS:.o=.d) $(LINUX_OBJS:.o=.d)
