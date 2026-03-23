/* ===========================================================================
 * QuantaVirt Hypervisor - Platform Flash (CFI) Emulation
 * File: devices/firmware/pflash.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Emulates Intel 28F008-compatible CFI NOR flash for UEFI firmware storage.
 *
 * Flash Operation:
 *   - Default state: READ mode — accesses return stored data
 *   - CFI QUERY mode at offset 0x10 returns device geometry metadata
 *   - PROGRAM: write single byte (bits can only go 1→0)
 *   - ERASE: set 64KB block to 0xFF (all bits to 1)
 *   - STATUS register reports ready/error
 *
 * Command Interface (Intel extended):
 *   0xFF — Read Array (return to read mode)
 *   0x98 — Read CFI Query
 *   0x70 — Read Status Register
 *   0x50 — Clear Status Register
 *   0x40 — Program Setup
 *   0x10 — Program Confirm (after 0x40 + addr + data)
 *   0x20 — Block Erase Setup
 *   0xD0 — Block Erase Confirm (after 0x20 + addr)
 * ===========================================================================
 */

#include "pflash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PFLASH_BLOCK_SIZE       0x10000     /* 64KB erase block */

/* Flash states */
typedef enum {
    PFLASH_STATE_READ = 0,
    PFLASH_STATE_CFI_QUERY,
    PFLASH_STATE_STATUS,
    PFLASH_STATE_PROGRAM_SETUP,
    PFLASH_STATE_ERASE_SETUP,
} pflash_state_t;

/* Intel flash commands */
#define CMD_READ_ARRAY          0xFF
#define CMD_READ_STATUS         0x70
#define CMD_CLEAR_STATUS        0x50
#define CMD_READ_CFI            0x98
#define CMD_PROGRAM_SETUP       0x40
#define CMD_PROGRAM_CONFIRM     0x10
#define CMD_ERASE_SETUP         0x20
#define CMD_ERASE_CONFIRM       0xD0

/* Status register bits */
#define SR_READY                (1 << 7)
#define SR_ERASE_ERROR          (1 << 5)
#define SR_PROGRAM_ERROR        (1 << 4)
#define SR_PROTECT_ERROR        (1 << 1)

/* CFI query table (standard offsets from 0x10) */
#define CFI_TABLE_SIZE          0x50

/* ===========================================================================
 * Flash Device Structure
 * ===========================================================================
 */

struct pflash_dev {
    uint64_t        base_addr;
    uint64_t        size;
    uint8_t        *storage;        /* Flash contents */
    char           *backing_path;   /* Host file path (may be NULL) */

    pflash_state_t  state;
    uint8_t         status;         /* Status register */
    uint64_t        program_addr;   /* Pending program address */

    /* CFI query table */
    uint8_t         cfi_table[CFI_TABLE_SIZE];
};

/* ---------------------------------------------------------------------------
 * pflash_build_cfi — Populate CFI query table
 * ---------------------------------------------------------------------------
 */
static void pflash_build_cfi(pflash_dev_t *dev)
{
    uint8_t *cfi = dev->cfi_table;
    uint32_t num_blocks;

    memset(cfi, 0, CFI_TABLE_SIZE);

    /* Query-unique ASCII string "QRY" at offsets 0x10, 0x11, 0x12 */
    cfi[0x10] = 'Q';
    cfi[0x11] = 'R';
    cfi[0x12] = 'Y';

    /* Primary vendor command set: Intel (0x0001) */
    cfi[0x13] = 0x01;
    cfi[0x14] = 0x00;

    /* Primary algorithm extension table address */
    cfi[0x15] = 0x31;
    cfi[0x16] = 0x00;

    /* Alternative vendor command set: none */
    cfi[0x17] = 0x00;
    cfi[0x18] = 0x00;

    /* Device size: 2^n bytes */
    {
        uint8_t n = 0;
        uint64_t s = dev->size;
        while (s > 1) {
            s >>= 1;
            n++;
        }
        cfi[0x27] = n;
    }

    /* Flash device interface: x8 (0x0000) */
    cfi[0x28] = 0x00;
    cfi[0x29] = 0x00;

    /* Max bytes in multi-byte program: 1 */
    cfi[0x2A] = 0x00;
    cfi[0x2B] = 0x00;

    /* Number of erase block regions: 1 */
    cfi[0x2C] = 0x01;

    /* Erase block region 1 info (4 bytes) */
    num_blocks = (uint32_t)(dev->size / PFLASH_BLOCK_SIZE);
    cfi[0x2D] = (uint8_t)((num_blocks - 1) & 0xFF);
    cfi[0x2E] = (uint8_t)(((num_blocks - 1) >> 8) & 0xFF);
    /* Block size in 256-byte units */
    cfi[0x2F] = (uint8_t)((PFLASH_BLOCK_SIZE / 256) & 0xFF);
    cfi[0x30] = (uint8_t)(((PFLASH_BLOCK_SIZE / 256) >> 8) & 0xFF);

    /* Primary algorithm extension (at 0x31): Intel-specific */
    cfi[0x31] = 'P';
    cfi[0x32] = 'R';
    cfi[0x33] = 'I';
    cfi[0x34] = '1';   /* Major version */
    cfi[0x35] = '0';   /* Minor version */
}

/* ===========================================================================
 * pflash_create — Allocate and initialize flash device
 * ===========================================================================
 */
pflash_dev_t *pflash_create(uint64_t base_addr, uint64_t size,
                            const char *backing_file)
{
    pflash_dev_t *dev;
    FILE *fp;

    if (size == 0 || (size & (size - 1)) != 0) {
        printf("[PFLASH] Size must be a power of 2\n");
        return NULL;
    }

    dev = (pflash_dev_t *)calloc(1, sizeof(*dev));
    if (!dev) {
        return NULL;
    }

    dev->base_addr = base_addr;
    dev->size = size;
    dev->state = PFLASH_STATE_READ;
    dev->status = SR_READY;

    /* Allocate storage, fill with 0xFF (erased) */
    dev->storage = (uint8_t *)malloc((size_t)size);
    if (!dev->storage) {
        free(dev);
        return NULL;
    }
    memset(dev->storage, 0xFF, (size_t)size);

    /* Load from backing file if provided */
    if (backing_file) {
        dev->backing_path = strdup(backing_file);
        if (!dev->backing_path) {
            free(dev->storage);
            free(dev);
            return NULL;
        }

        fp = fopen(backing_file, "rb");
        if (fp) {
            size_t nread = fread(dev->storage, 1, (size_t)size, fp);
            fclose(fp);
            printf("[PFLASH] Loaded %zu bytes from %s\n", nread, backing_file);
        } else {
            printf("[PFLASH] No backing file yet: %s (will create on sync)\n",
                   backing_file);
        }
    }

    /* Build CFI query table */
    pflash_build_cfi(dev);

    printf("[PFLASH] Created: base=0x%08llX size=0x%llX (%llu KB)\n",
           (unsigned long long)base_addr,
           (unsigned long long)size,
           (unsigned long long)(size / 1024));

    return dev;
}

/* ===========================================================================
 * pflash_read — Handle flash read access
 * ===========================================================================
 */
uint64_t pflash_read(pflash_dev_t *dev, uint64_t offset, int size)
{
    uint64_t val = 0;
    int i;

    if (!dev || offset >= dev->size) {
        return 0xFFFFFFFFFFFFFFFFULL;
    }

    switch (dev->state) {
    case PFLASH_STATE_READ:
        /* Normal read from flash storage */
        for (i = 0; i < size && (offset + (uint64_t)i) < dev->size; i++) {
            val |= (uint64_t)dev->storage[offset + i] << (i * 8);
        }
        break;

    case PFLASH_STATE_CFI_QUERY:
        /* CFI query mode — return table data */
        if (offset < CFI_TABLE_SIZE) {
            for (i = 0; i < size && (offset + (uint64_t)i) < CFI_TABLE_SIZE; i++) {
                val |= (uint64_t)dev->cfi_table[offset + i] << (i * 8);
            }
        }
        break;

    case PFLASH_STATE_STATUS:
    case PFLASH_STATE_PROGRAM_SETUP:
    case PFLASH_STATE_ERASE_SETUP:
        /* Return status register */
        val = dev->status;
        break;
    }

    return val;
}

/* ===========================================================================
 * pflash_write — Handle flash write (command) access
 * ===========================================================================
 */
void pflash_write(pflash_dev_t *dev, uint64_t offset, uint64_t data,
                  int size)
{
    uint8_t cmd;
    uint64_t block_base;
    int i;

    if (!dev || offset >= dev->size) {
        return;
    }

    cmd = (uint8_t)(data & 0xFF);

    switch (dev->state) {
    case PFLASH_STATE_READ:
    case PFLASH_STATE_STATUS:
        switch (cmd) {
        case CMD_READ_ARRAY:
            dev->state = PFLASH_STATE_READ;
            break;
        case CMD_READ_STATUS:
            dev->state = PFLASH_STATE_STATUS;
            break;
        case CMD_CLEAR_STATUS:
            dev->status = SR_READY;
            dev->state = PFLASH_STATE_READ;
            break;
        case CMD_READ_CFI:
            dev->state = PFLASH_STATE_CFI_QUERY;
            break;
        case CMD_PROGRAM_SETUP:
            dev->state = PFLASH_STATE_PROGRAM_SETUP;
            dev->program_addr = offset;
            break;
        case CMD_ERASE_SETUP:
            dev->state = PFLASH_STATE_ERASE_SETUP;
            dev->program_addr = offset;
            break;
        default:
            /* Unknown command — ignore */
            break;
        }
        break;

    case PFLASH_STATE_CFI_QUERY:
        if (cmd == CMD_READ_ARRAY) {
            dev->state = PFLASH_STATE_READ;
        }
        break;

    case PFLASH_STATE_PROGRAM_SETUP:
        if (cmd == CMD_PROGRAM_CONFIRM || cmd == CMD_PROGRAM_SETUP) {
            /*
             * Program bytes at the previously latched address.
             * Flash programming can only clear bits (1→0).
             */
            for (i = 0; i < size && (dev->program_addr + (uint64_t)i) < dev->size; i++) {
                uint8_t byte = (uint8_t)((data >> (i * 8)) & 0xFF);
                dev->storage[dev->program_addr + i] &= byte;
            }
            dev->status = SR_READY;
            dev->state = PFLASH_STATE_STATUS;
        } else if (cmd == CMD_READ_ARRAY) {
            dev->state = PFLASH_STATE_READ;
        } else {
            /* Data byte for the program operation */
            for (i = 0; i < size && (offset + (uint64_t)i) < dev->size; i++) {
                uint8_t byte = (uint8_t)((data >> (i * 8)) & 0xFF);
                dev->storage[offset + i] &= byte;
            }
            dev->status = SR_READY;
            dev->state = PFLASH_STATE_STATUS;
        }
        break;

    case PFLASH_STATE_ERASE_SETUP:
        if (cmd == CMD_ERASE_CONFIRM) {
            /* Erase 64KB block aligned to block boundary */
            block_base = dev->program_addr & ~((uint64_t)PFLASH_BLOCK_SIZE - 1);
            if (block_base + PFLASH_BLOCK_SIZE <= dev->size) {
                memset(dev->storage + block_base, 0xFF, PFLASH_BLOCK_SIZE);
                dev->status = SR_READY;
            } else {
                dev->status = SR_READY | SR_ERASE_ERROR;
            }
            dev->state = PFLASH_STATE_STATUS;
        } else if (cmd == CMD_READ_ARRAY) {
            dev->state = PFLASH_STATE_READ;
        } else {
            /* Invalid sequence — set error */
            dev->status = SR_READY | SR_ERASE_ERROR;
            dev->state = PFLASH_STATE_STATUS;
        }
        break;
    }
}

/* ===========================================================================
 * pflash_sync — Flush contents to backing file
 * ===========================================================================
 */
int pflash_sync(pflash_dev_t *dev)
{
    FILE *fp;

    if (!dev) {
        return -EINVAL;
    }

    if (!dev->backing_path) {
        return 0; /* No backing file — nothing to sync */
    }

    fp = fopen(dev->backing_path, "wb");
    if (!fp) {
        printf("[PFLASH] Failed to open backing file for sync: %s\n",
               dev->backing_path);
        return -EIO;
    }

    if (fwrite(dev->storage, 1, (size_t)dev->size, fp) != (size_t)dev->size) {
        printf("[PFLASH] Failed to write backing file\n");
        fclose(fp);
        return -EIO;
    }

    fclose(fp);
    return 0;
}

/* ===========================================================================
 * pflash_destroy — Release flash device
 * ===========================================================================
 */
void pflash_destroy(pflash_dev_t *dev)
{
    if (!dev) {
        return;
    }

    /* Sync before destroying */
    pflash_sync(dev);

    free(dev->backing_path);
    free(dev->storage);
    free(dev);
}
