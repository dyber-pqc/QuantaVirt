# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt Hypervisor - Top-level Makefile

CC      ?= gcc
AS      ?= nasm
LD      ?= ld
AR      ?= ar
OBJCOPY ?= objcopy

ARCH    ?= x86_64
BUILD_DIR = ../build/hypervisor
OBJ_DIR   = $(BUILD_DIR)/obj

CFLAGS  = -std=c11 -ffreestanding -nostdlib -nostdinc
CFLAGS += -mno-red-zone -mcmodel=kernel -mno-mmx -mno-sse -mno-sse2
CFLAGS += -Wall -Wextra -Werror -Wshadow -Wstrict-prototypes
CFLAGS += -fno-stack-protector -fno-pie -fno-pic
CFLAGS += -I../include -I../include/quantavirt
CFLAGS += -DQUANTAVIRT_KERNEL

ifdef DEBUG
CFLAGS += -g -O0 -DDEBUG
else
CFLAGS += -O2 -DNDEBUG
endif

ASFLAGS = -f elf64 -g
LDFLAGS = -T arch/$(ARCH)/linker.ld -nostdlib -z max-page-size=4096

ARCH_CSRC  = $(shell find arch/$(ARCH) -name '*.c' 2>/dev/null)
CORE_CSRC  = $(shell find core -name '*.c' 2>/dev/null)
ARCH_ASRC  = $(shell find arch/$(ARCH) -name '*.asm' 2>/dev/null)

C_OBJS  = $(patsubst %.c,$(OBJ_DIR)/%.o,$(ARCH_CSRC) $(CORE_CSRC))
A_OBJS  = $(patsubst %.asm,$(OBJ_DIR)/%.o,$(ARCH_ASRC))
ALL_OBJS = $(C_OBJS) $(A_OBJS)

TARGET     = $(BUILD_DIR)/quantavirt.elf
TARGET_BIN = $(BUILD_DIR)/quantavirt.bin

.PHONY: all clean

all: $(TARGET) $(TARGET_BIN)

$(TARGET): $(ALL_OBJS)
	@mkdir -p $(dir $@)
	$(LD) $(LDFLAGS) -o $@ $^
	@echo "  LINK    $@"

$(TARGET_BIN): $(TARGET)
	$(OBJCOPY) -O binary $< $@
	@echo "  OBJCOPY $@"

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -c -o $@ $<

$(OBJ_DIR)/%.o: %.asm
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) -o $@ $<

clean:
	rm -rf $(BUILD_DIR)

-include $(C_OBJS:.o=.d)
