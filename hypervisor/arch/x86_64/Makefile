# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt - x86_64 Architecture Makefile

CC      ?= gcc
AS      ?= nasm
AR      ?= ar
BUILD_DIR ?= ../../../build/hypervisor/obj/arch/x86_64

CFLAGS  += -I../../../include
ASFLAGS  = -f elf64 -g

SUBDIRS  = cpu interrupts mm svm vmx

C_SOURCES   = $(foreach dir,$(SUBDIRS),$(wildcard $(dir)/*.c))
ASM_SOURCES = entry.asm trampoline.asm interrupts/handlers.asm

C_OBJS   = $(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SOURCES))
ASM_OBJS = $(patsubst %.asm,$(BUILD_DIR)/%.o,$(ASM_SOURCES))

TARGET = $(BUILD_DIR)/arch_x86_64.a

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(C_OBJS) $(ASM_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/%.o: %.asm
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) -o $@ $<

clean:
	rm -rf $(BUILD_DIR)
