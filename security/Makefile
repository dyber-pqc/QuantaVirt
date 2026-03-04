# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt - Security Module Makefile

CC       ?= gcc
AR       ?= ar
BUILD_DIR = ../build/security

CFLAGS   = -std=c11 -Wall -Wextra -Werror -O2
CFLAGS  += -I../include -I../include/quantavirt
CFLAGS  += -D_GNU_SOURCE

SUBDIRS  = access_control attestation confidential_computing \
           introspection secure_boot vm_isolation

C_SOURCES = $(foreach dir,$(SUBDIRS),$(wildcard $(dir)/*.c))
C_OBJS    = $(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SOURCES))

TARGET = $(BUILD_DIR)/libsecurity.a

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
