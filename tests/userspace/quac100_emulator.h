/* ===========================================================================
 * QuantaVirt Userspace Test — QUAC100 Software Emulator
 * File: tests/userspace/quac100_emulator.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Software emulator for the QUAC100 PQC accelerator.  Provides a mock MMIO
 * region, PCI stubs, and a software command-processing back-end so that the
 * QUAC100 driver modules can be compiled and tested in userspace.
 *
 * Include AFTER compat.h and BEFORE any QUAC100 .c source files.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_QUAC100_EMULATOR_H
#define QUANTAVIRT_QUAC100_EMULATOR_H

#include "../../pqc/quac100/quac100_core.h"

/* ===========================================================================
 * Mock Command Submission
 * ===========================================================================
 */

static int mock_submit_count = 0;
static struct quac100_cmd mock_last_cmd;
static int mock_submit_force_error = 0;

/*
 * Software implementation of quac100_submit_cmd.
 * Records the command for assertion, writes deterministic output to the
 * DMA buffer, and returns success (or forced error).
 */
int quac100_submit_cmd(struct quac100_device *dev, struct quac100_cmd *cmd,
                       struct quac100_resp *resp)
{
    if (!dev || !cmd || !resp)
        return -EINVAL;

    /* Record for assertions */
    memcpy(&mock_last_cmd, cmd, sizeof(*cmd));
    mock_submit_count++;
    dev->stats.commands++;

    /* Forced error path */
    if (mock_submit_force_error) {
        dev->stats.errors++;
        memset(resp, 0, sizeof(*resp));
        resp->status = QUAC100_RESP_ERROR;
        return -EIO;
    }

    /* Success path */
    memset(resp, 0, sizeof(*resp));
    resp->status = QUAC100_RESP_OK;
    resp->output_len = cmd->output_len;
    dev->stats.completions++;

    /* Fill output DMA buffer with identifiable pattern */
    if (cmd->output_addr && cmd->output_len > 0) {
        void *output = (void *)(uintptr_t)cmd->output_addr;
        uint8_t pattern = (uint8_t)((cmd->type * 7 + cmd->flags) & 0xFF);
        if (pattern == 0) pattern = 0x42;
        memset(output, pattern, cmd->output_len);
    }

    return 0;
}

/* ===========================================================================
 * Mock QRNG
 * ===========================================================================
 */

int quac100_qrng_read(struct quac100_device *dev, void *buffer, size_t len)
{
    if (!dev || !buffer || len == 0)
        return -EINVAL;

    for (size_t i = 0; i < len; i++)
        ((uint8_t *)buffer)[i] = (uint8_t)(i * 37 + 13);

    dev->stats.qrng_bytes += len;
    return 0;
}

bool quac100_qrng_available(struct quac100_device *dev)
{
    if (!dev) return false;
    return (dev->capabilities & QUAC100_CAP_QRNG) != 0;
}

/* ===========================================================================
 * Device Factory
 * ===========================================================================
 */

static pci_device_t mock_pci_device;

static struct quac100_device *emu_create_device(void)
{
    struct quac100_device *dev = calloc(1, sizeof(*dev));
    if (!dev) return NULL;

    dev->pdev = &mock_pci_device;
    dev->mmio = calloc(1, QUAC100_BAR_SIZE);
    if (!dev->mmio) {
        free(dev);
        return NULL;
    }

    /* Pre-populate hardware registers */
    quac100_write32(dev, QUAC100_REG_VERSION, 0x00010000);  /* v1.0 */
    quac100_write32(dev, QUAC100_REG_STATUS,
                    QUAC100_STATUS_READY | QUAC100_STATUS_FW_OK |
                    QUAC100_STATUS_QRNG_RDY);
    quac100_write32(dev, QUAC100_REG_CAPS,
                    QUAC100_CAP_MLKEM512  | QUAC100_CAP_MLKEM768 |
                    QUAC100_CAP_MLKEM1024 | QUAC100_CAP_MLDSA44  |
                    QUAC100_CAP_MLDSA65   | QUAC100_CAP_MLDSA87  |
                    QUAC100_CAP_QRNG      | QUAC100_CAP_KEYSTORE);

    dev->ready      = true;
    dev->fw_loaded  = true;
    dev->version    = 0x00010000;
    dev->capabilities = quac100_read32(dev, QUAC100_REG_CAPS);

    return dev;
}

static void emu_destroy_device(struct quac100_device *dev)
{
    if (!dev) return;
    if (dev->cmd_ring.base)  free(dev->cmd_ring.base);
    if (dev->resp_ring.base) free(dev->resp_ring.base);
    free((void *)dev->mmio);
    free(dev);
}

static void emu_reset_mocks(void)
{
    mock_submit_count = 0;
    memset(&mock_last_cmd, 0, sizeof(mock_last_cmd));
    mock_submit_force_error = 0;
}

#endif /* QUANTAVIRT_QUAC100_EMULATOR_H */
