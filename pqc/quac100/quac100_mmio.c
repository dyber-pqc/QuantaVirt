/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 Memory-Mapped I/O Register Access
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Provides safe, validated MMIO register access for the QUAC100 PQC
 * accelerator. Includes register read/write with bounds checking,
 * polling helpers, and register dump utilities.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>

/* Register access validation */
#define QUAC100_REG_MAX_OFFSET      0x0FFF  /* Maximum valid register offset */
#define QUAC100_MMIO_TIMEOUT_US     1000000 /* Default poll timeout: 1 second */
#define QUAC100_MMIO_POLL_INTERVAL  10      /* Poll interval in microseconds */

/* Register block boundaries */
#define QUAC100_REG_BLOCK_CTRL_START    0x00
#define QUAC100_REG_BLOCK_CTRL_END      0x1F
#define QUAC100_REG_BLOCK_CMD_START     0x20
#define QUAC100_REG_BLOCK_CMD_END       0x3F
#define QUAC100_REG_BLOCK_QRNG_START    0x100
#define QUAC100_REG_BLOCK_QRNG_END     0x10F

/*
 * Validate register offset is within allowed range
 */
static inline bool quac100_mmio_valid_offset(uint32_t offset)
{
    return (offset <= QUAC100_REG_MAX_OFFSET) && ((offset & 0x03) == 0);
}

/*
 * Safe 32-bit MMIO register read with validation
 *
 * Returns the register value, or 0xFFFFFFFF if the device is not
 * accessible or the offset is invalid.
 */
uint32_t quac100_mmio_read32(struct quac100_device *dev, uint32_t offset)
{
    if (!dev || !dev->mmio) {
        printf("QUAC100: MMIO read with invalid device\n");
        return 0xFFFFFFFF;
    }

    if (!quac100_mmio_valid_offset(offset)) {
        printf("QUAC100: MMIO read invalid offset 0x%04x\n", offset);
        return 0xFFFFFFFF;
    }

    return (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset));
}

/*
 * Safe 32-bit MMIO register write with validation
 */
int quac100_mmio_write32(struct quac100_device *dev, uint32_t offset,
                          uint32_t value)
{
    if (!dev || !dev->mmio) {
        printf("QUAC100: MMIO write with invalid device\n");
        return -EINVAL;
    }

    if (!quac100_mmio_valid_offset(offset)) {
        printf("QUAC100: MMIO write invalid offset 0x%04x\n", offset);
        return -EINVAL;
    }

    (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset) = (value));
    return 0;
}

/*
 * Safe 64-bit MMIO register read (two 32-bit reads)
 */
uint64_t quac100_mmio_read64(struct quac100_device *dev, uint32_t offset)
{
    uint32_t lo, hi;

    if (!dev || !dev->mmio) {
        printf("QUAC100: MMIO read64 with invalid device\n");
        return 0xFFFFFFFFFFFFFFFFULL;
    }

    if (!quac100_mmio_valid_offset(offset) ||
        !quac100_mmio_valid_offset(offset + 4)) {
        printf("QUAC100: MMIO read64 invalid offset 0x%04x\n", offset);
        return 0xFFFFFFFFFFFFFFFFULL;
    }

    lo = (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset));
    hi = (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset + 4));

    return ((uint64_t)hi << 32) | lo;
}

/*
 * Safe 64-bit MMIO register write (two 32-bit writes)
 */
int quac100_mmio_write64(struct quac100_device *dev, uint32_t offset,
                          uint64_t value)
{
    if (!dev || !dev->mmio) {
        printf("QUAC100: MMIO write64 with invalid device\n");
        return -EINVAL;
    }

    if (!quac100_mmio_valid_offset(offset) ||
        !quac100_mmio_valid_offset(offset + 4)) {
        printf("QUAC100: MMIO write64 invalid offset 0x%04x\n", offset);
        return -EINVAL;
    }

    (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset) = (uint32_t)(value & 0xFFFFFFFF));
    (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset + 4) = (uint32_t)(value >> 32));

    return 0;
}

/*
 * Set specific bits in a register (read-modify-write)
 */
int quac100_mmio_set_bits(struct quac100_device *dev, uint32_t offset,
                           uint32_t bits)
{
    uint32_t val;

    if (!dev || !dev->mmio)
        return -EINVAL;

    val = quac100_mmio_read32(dev, offset);
    if (val == 0xFFFFFFFF)
        return -EIO;

    val |= bits;
    return quac100_mmio_write32(dev, offset, val);
}

/*
 * Clear specific bits in a register (read-modify-write)
 */
int quac100_mmio_clear_bits(struct quac100_device *dev, uint32_t offset,
                             uint32_t bits)
{
    uint32_t val;

    if (!dev || !dev->mmio)
        return -EINVAL;

    val = quac100_mmio_read32(dev, offset);
    if (val == 0xFFFFFFFF)
        return -EIO;

    val &= ~bits;
    return quac100_mmio_write32(dev, offset, val);
}

/*
 * Poll a register until specified bits are set
 *
 * Polls the register at the given offset until (value & mask) == expected,
 * or the timeout expires.
 *
 * @param dev       Device context
 * @param offset    Register offset
 * @param mask      Bits to check
 * @param expected  Expected value after masking
 * @param timeout_us Timeout in microseconds
 * @return          0 if condition met, -ETIMEDOUT on timeout
 */
int quac100_mmio_poll(struct quac100_device *dev, uint32_t offset,
                       uint32_t mask, uint32_t expected, uint32_t timeout_us)
{
    uint32_t val;
    uint32_t elapsed = 0;

    if (!dev || !dev->mmio)
        return -EINVAL;

    while (elapsed < timeout_us) {
        val = quac100_mmio_read32(dev, offset);
        if ((val & mask) == expected)
            return 0;

        for (volatile int _d = 0; _d < QUAC100_MMIO_POLL_INTERVAL * 10; _d++) {}
        elapsed += QUAC100_MMIO_POLL_INTERVAL;
    }

    printf("QUAC100: Poll timeout at offset 0x%04x (val=0x%08x mask=0x%08x expected=0x%08x)\n",
           offset, quac100_mmio_read32(dev, offset), mask, expected);

    return -ETIMEDOUT;
}

/*
 * Wait for device ready status
 */
int quac100_mmio_wait_ready(struct quac100_device *dev, uint32_t timeout_us)
{
    return quac100_mmio_poll(dev, QUAC100_REG_STATUS,
                             QUAC100_STATUS_READY, QUAC100_STATUS_READY,
                             timeout_us);
}

/*
 * Wait for device idle (not busy)
 */
int quac100_mmio_wait_idle(struct quac100_device *dev, uint32_t timeout_us)
{
    return quac100_mmio_poll(dev, QUAC100_REG_STATUS,
                             QUAC100_STATUS_BUSY, 0,
                             timeout_us);
}

/*
 * Read device status register
 */
uint32_t quac100_mmio_get_status(struct quac100_device *dev)
{
    if (!dev || !dev->mmio)
        return 0;

    return quac100_mmio_read32(dev, QUAC100_REG_STATUS);
}

/*
 * Read device capabilities register
 */
uint32_t quac100_mmio_get_capabilities(struct quac100_device *dev)
{
    if (!dev || !dev->mmio)
        return 0;

    return quac100_mmio_read32(dev, QUAC100_REG_CAPS);
}

/*
 * Write to the command doorbell register to notify hardware
 */
void quac100_mmio_ring_doorbell(struct quac100_device *dev, uint32_t value)
{
    if (!dev || !dev->mmio)
        return;

    /* Write barrier before doorbell */
    __asm__ volatile("" ::: "memory");

    quac100_mmio_write32(dev, QUAC100_REG_CMD_HEAD, value);

    /* Ensure the write is flushed */
    (void)quac100_mmio_read32(dev, QUAC100_REG_STATUS);
}

/*
 * Block copy to MMIO region (for firmware loading)
 *
 * Copies data to a device MMIO region using 32-bit writes.
 * The destination offset must be 4-byte aligned.
 */
int quac100_mmio_block_write(struct quac100_device *dev, uint32_t offset,
                              const void *data, size_t len)
{
    const uint32_t *src = (const uint32_t *)data;
    size_t words = len / 4;
    size_t remainder = len % 4;
    size_t i;

    if (!dev || !dev->mmio || !data)
        return -EINVAL;

    if (offset + len > QUAC100_BAR_SIZE) {
        printf("QUAC100: Block write exceeds BAR size (offset=0x%x len=%zu)\n",
               offset, len);
        return -ENOSPC;
    }

    /* Write 32-bit words */
    for (i = 0; i < words; i++) {
        (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset + (i * 4)) = src[i]);
    }

    /* Handle remaining bytes */
    if (remainder > 0) {
        uint32_t last_word = 0;
        memcpy(&last_word, (const uint8_t *)data + (words * 4), remainder);
        (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset + (words * 4)) = last_word);
    }

    /* Write barrier */
    __asm__ volatile("" ::: "memory");

    return 0;
}

/*
 * Block read from MMIO region
 */
int quac100_mmio_block_read(struct quac100_device *dev, uint32_t offset,
                             void *data, size_t len)
{
    uint32_t *dst = (uint32_t *)data;
    size_t words = len / 4;
    size_t remainder = len % 4;
    size_t i;

    if (!dev || !dev->mmio || !data)
        return -EINVAL;

    if (offset + len > QUAC100_BAR_SIZE) {
        printf("QUAC100: Block read exceeds BAR size (offset=0x%x len=%zu)\n",
               offset, len);
        return -ENOSPC;
    }

    /* Read barrier */
    __asm__ volatile("" ::: "memory");

    /* Read 32-bit words */
    for (i = 0; i < words; i++) {
        dst[i] = (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset + (i * 4)));
    }

    /* Handle remaining bytes */
    if (remainder > 0) {
        uint32_t last_word = (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset + (words * 4)));
        memcpy((uint8_t *)data + (words * 4), &last_word, remainder);
    }

    return 0;
}

/*
 * Dump all control/status registers for debugging
 */
void quac100_mmio_dump_regs(struct quac100_device *dev)
{
    if (!dev || !dev->mmio) {
        printf("QUAC100: Cannot dump registers - device not mapped\n");
        return;
    }

    printf("QUAC100: === Register Dump ===\n");
    printf("  VERSION     = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_VERSION));
    printf("  STATUS      = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_STATUS));
    printf("  CONTROL     = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_CONTROL));
    printf("  INTR_STATUS = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_INTR_STATUS));
    printf("  INTR_MASK   = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_INTR_MASK));
    printf("  CAPS        = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_CAPS));
    printf("  CMD_HEAD    = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_CMD_HEAD));
    printf("  CMD_TAIL    = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_CMD_TAIL));
    printf("  RESP_HEAD   = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_RESP_HEAD));
    printf("  RESP_TAIL   = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_RESP_TAIL));
    printf("  QRNG_STATUS = 0x%08x\n", quac100_mmio_read32(dev, QUAC100_REG_QRNG_STATUS));
    printf("QUAC100: === End Register Dump ===\n");
}
