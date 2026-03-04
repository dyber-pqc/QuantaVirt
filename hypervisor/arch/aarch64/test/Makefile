CROSS_COMPILE := aarch64-linux-gnu-
CC := $(CROSS_COMPILE)gcc
LD := $(CROSS_COMPILE)ld
OBJCOPY := $(CROSS_COMPILE)objcopy

ARCH_DIR := ..
LIB := $(ARCH_DIR)/build/out/libarch_aarch64.a

CFLAGS := -mcpu=cortex-a72 -march=armv8-a -ffreestanding -fno-builtin -nostdlib -Wall -O2 -g
CFLAGS += -I$(ARCH_DIR)/el2 -I$(ARCH_DIR)/gic -I$(ARCH_DIR)/smmu -I$(ARCH_DIR)/stage2
ASFLAGS := -mcpu=cortex-a72 -march=armv8-a -g

TARGET := quantavirt_test

all: $(TARGET).bin
	@echo "Built $(TARGET).bin - run with: make run"

$(TARGET).elf: boot.o test_main.o $(LIB) linker.ld
	$(LD) -nostdlib -static -T linker.ld -o $@ boot.o test_main.o $(LIB)

$(TARGET).bin: $(TARGET).elf
	$(OBJCOPY) -O binary $< $@

boot.o: boot.S
	$(CC) $(ASFLAGS) -c $< -o $@

test_main.o: test_main_fixed.c
	$(CC) $(CFLAGS) -c $< -o $@

run: $(TARGET).bin
	qemu-system-aarch64 -M virt,virtualization=on,gic-version=3 -cpu cortex-a72 -m 512M -nographic -kernel $(TARGET).bin

clean:
	rm -f *.o $(TARGET).elf $(TARGET).bin
