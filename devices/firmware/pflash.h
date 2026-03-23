/* ===========================================================================
 * QuantaVirt Hypervisor - Platform Flash (CFI) Emulation
 * File: devices/firmware/pflash.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Emulates CFI-compatible NOR flash (Intel 28F008 command set) used by
 * OVMF for UEFI firmware code and variable storage.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PFLASH_H
#define QUANTAVIRT_PFLASH_H

#include <stddef.h>
#include <stdint.h>

/* Forward declaration */
typedef struct pflash_dev pflash_dev_t;

/**
 * pflash_create - Create a new platform flash device
 * @base_addr:    Guest physical base address
 * @size:         Flash size in bytes (must be power of 2)
 * @backing_file: Path to the backing file (NULL for RAM-only)
 *
 * Returns: pointer to pflash device, or NULL on failure
 */
pflash_dev_t *pflash_create(uint64_t base_addr, uint64_t size,
                            const char *backing_file);

/**
 * pflash_read - Read from flash device
 * @dev:    Flash device
 * @offset: Byte offset within flash
 * @size:   Access size (1, 2, or 4 bytes)
 *
 * Returns: data value read from flash
 */
uint64_t pflash_read(pflash_dev_t *dev, uint64_t offset, int size);

/**
 * pflash_write - Write to flash device
 * @dev:    Flash device
 * @offset: Byte offset within flash
 * @data:   Data value to write
 * @size:   Access size (1, 2, or 4 bytes)
 */
void pflash_write(pflash_dev_t *dev, uint64_t offset, uint64_t data,
                  int size);

/**
 * pflash_sync - Flush flash contents to backing file
 * @dev: Flash device
 *
 * Returns: 0 on success, negative errno on failure
 */
int pflash_sync(pflash_dev_t *dev);

/**
 * pflash_destroy - Free flash device resources
 * @dev: Flash device to destroy (may be NULL)
 */
void pflash_destroy(pflash_dev_t *dev);

#endif /* QUANTAVIRT_PFLASH_H */
