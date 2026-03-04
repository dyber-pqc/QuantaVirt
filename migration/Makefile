# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# Copyright (c) 2024 Dyber, Inc.
# QuantaVirt - Live Migration Makefile

CC       ?= gcc
AR       ?= ar
BUILD_DIR = ../build/migration

CFLAGS   = -std=c11 -Wall -Wextra -Werror -O2
CFLAGS  += -I../include -I../include/quantavirt
CFLAGS  += -D_GNU_SOURCE
LDFLAGS  = -lpthread

C_SOURCES  = $(wildcard *.c) $(wildcard transport/*.c)
C_OBJS     = $(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SOURCES))

TARGET = $(BUILD_DIR)/libmigration.a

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
