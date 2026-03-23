/* ===========================================================================
 * QuantaVirt Hypervisor - Virtual TPM 2.0
 * File: devices/tpm/vtpm.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Provides a per-VM virtual TPM 2.0 device with CRB (Command Response
 * Buffer) interface.  Supports Measured Boot (PCR extend), random number
 * generation via QUAC100 QRNG when available, and basic TPM2 commands
 * required for UEFI Secure Boot and Windows 11 attestation.
 *
 * MMIO region: 0xFED40000 — 0xFED44FFF  (TPM CRB, 5 localities)
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VTPM_H
#define QUANTAVIRT_VTPM_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* ---------------------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------------------
 */
#define VTPM_MMIO_BASE          0xFED40000ULL
#define VTPM_MMIO_SIZE          0x5000ULL       /* 5 localities x 4KB */
#define VTPM_NUM_PCRS           24
#define VTPM_PCR_DIGEST_SIZE    32              /* SHA-256 */
#define VTPM_NUM_LOCALITIES     5
#define VTPM_DATA_BUFFER_SIZE   3968            /* CRB data buffer (4KB - 128) */

/* Forward declaration */
typedef struct vtpm_dev vtpm_dev_t;

/**
 * vtpm_create - Allocate and initialize a vTPM 2.0 instance
 *
 * Creates a new virtual TPM with 24 PCR banks (SHA-256), CRB interface,
 * and support for standard TPM2 commands.
 *
 * Returns: pointer to the vTPM device, or NULL on failure
 */
vtpm_dev_t *vtpm_create(void);

/**
 * vtpm_mmio_read - Handle MMIO read from guest
 * @dev:    vTPM device
 * @offset: Byte offset from VTPM_MMIO_BASE
 * @size:   Access width (1, 2, or 4 bytes)
 *
 * Returns: register value
 */
uint64_t vtpm_mmio_read(vtpm_dev_t *dev, uint64_t offset, int size);

/**
 * vtpm_mmio_write - Handle MMIO write from guest
 * @dev:    vTPM device
 * @offset: Byte offset from VTPM_MMIO_BASE
 * @data:   Value written by guest
 * @size:   Access width (1, 2, or 4 bytes)
 */
void vtpm_mmio_write(vtpm_dev_t *dev, uint64_t offset, uint64_t data,
                     int size);

/**
 * vtpm_pcr_extend - Extend a PCR with a SHA-256 digest
 * @dev:     vTPM device
 * @pcr_idx: PCR index (0–23)
 * @digest:  32-byte SHA-256 measurement to extend
 *
 * Computes: PCR[idx] = SHA-256(PCR[idx] || digest)
 *
 * Returns: 0 on success, negative errno on failure
 */
int vtpm_pcr_extend(vtpm_dev_t *dev, uint32_t pcr_idx,
                    const uint8_t *digest);

/**
 * vtpm_get_random - Generate random bytes (uses QRNG when available)
 * @dev: vTPM device
 * @buf: Output buffer
 * @len: Number of random bytes requested
 *
 * Returns: 0 on success, negative errno on failure
 */
int vtpm_get_random(vtpm_dev_t *dev, uint8_t *buf, size_t len);

/**
 * vtpm_destroy - Free vTPM resources
 * @dev: vTPM device (may be NULL)
 */
void vtpm_destroy(vtpm_dev_t *dev);

#endif /* QUANTAVIRT_VTPM_H */
