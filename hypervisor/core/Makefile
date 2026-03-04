# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt - Core Subsystem Makefile

CC      ?= gcc
AR      ?= ar
BUILD_DIR ?= ../../../build/hypervisor/obj/core

CFLAGS  += -I../../../include

SUBDIRS = event init iommu irq lib mm sched sync time vm

C_SOURCES = $(foreach dir,$(SUBDIRS),$(wildcard $(dir)/*.c))
C_OBJS    = $(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SOURCES))

TARGET = $(BUILD_DIR)/core.a

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(C_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD_DIR)
