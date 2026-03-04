/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 Command Operations
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Command submission and completion handling for QUAC100.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>
#include <stdlib.h>

/* Command submission timeout (iterations) */
#define QUAC100_CMD_TIMEOUT_ITERS  500000

/* Submit command to device */
int quac100_submit_cmd(struct quac100_device *dev, struct quac100_cmd *cmd,
                       struct quac100_resp *resp)
{
    unsigned long flags;
    uint32_t tail, next_tail, head;
    int timeout;
    int ret = 0;

    if (!dev || !cmd || !resp)
        return -EINVAL;

    spin_lock_irqsave(&dev->cmd_ring.lock, flags);

    /* Get current tail and calculate next */
    tail = dev->cmd_ring.tail;
    next_tail = (tail + 1) % dev->cmd_ring.size;

    /* Check if ring is full */
    head = quac100_read32(dev, QUAC100_REG_CMD_HEAD);
    if (next_tail == head) {
        spin_unlock_irqrestore(&dev->cmd_ring.lock, flags);
        return -EBUSY;
    }

    /* Copy command to ring */
    memcpy((uint8_t *)dev->cmd_ring.base + tail * sizeof(*cmd),
           cmd, sizeof(*cmd));

    /* Update tail */
    dev->cmd_ring.tail = next_tail;
    quac100_write32(dev, QUAC100_REG_CMD_TAIL, next_tail);

    /* Increment statistics */
    dev->stats.commands++;

    spin_unlock_irqrestore(&dev->cmd_ring.lock, flags);

    /* Wait for response (polling) */
    timeout = QUAC100_CMD_TIMEOUT_ITERS;

    while (timeout-- > 0) {
        spin_lock_irqsave(&dev->resp_ring.lock, flags);

        /* Check if response available */
        head = dev->resp_ring.head;
        tail = quac100_read32(dev, QUAC100_REG_RESP_TAIL);

        if (head != tail) {
            /* Copy response */
            memcpy(resp,
                   (uint8_t *)dev->resp_ring.base + head * sizeof(*resp),
                   sizeof(*resp));

            /* Update head */
            dev->resp_ring.head = (head + 1) % dev->resp_ring.size;
            quac100_write32(dev, QUAC100_REG_RESP_HEAD, dev->resp_ring.head);

            spin_unlock_irqrestore(&dev->resp_ring.lock, flags);

            /* Check response status */
            if (resp->status == QUAC100_RESP_OK) {
                dev->stats.completions++;
                return 0;
            } else {
                dev->stats.errors++;
                return -EIO;
            }
        }

        spin_unlock_irqrestore(&dev->resp_ring.lock, flags);

        /* Short delay to avoid busy waiting */
        for (volatile int i = 0; i < 100; i++) {}
    }

    /* Timeout */
    dev->stats.errors++;
    printf("[QUAC100] Command timeout\n");

    return -ETIMEDOUT;
}

/* QRNG read */
int quac100_qrng_read(struct quac100_device *dev, void *buffer, size_t len)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    void *output_buf;
    dma_addr_t output_dma;
    int ret;

    if (!dev || !buffer || len == 0)
        return -EINVAL;

    /* Allocate DMA buffer */
    output_buf = calloc(1, len);
    if (!output_buf)
        return -ENOMEM;
    output_dma = (dma_addr_t)(uintptr_t)output_buf;

    /* Prepare command */
    cmd.type = QUAC100_CMD_QRNG_READ;
    cmd.output_addr = output_dma;
    cmd.output_len = (uint32_t)len;

    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("[QUAC100] QRNG read failed: %d\n", ret);
        goto out;
    }

    /* Copy random bytes */
    memcpy(buffer, output_buf, len);

    dev->stats.qrng_bytes += len;

out:
    free(output_buf);
    return ret;
}

/* KDF derive */
int quac100_kdf_derive(struct quac100_device *dev, const uint8_t *input,
                       size_t input_len, const char *label,
                       uint8_t *output, size_t output_len)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    void *input_buf, *output_buf;
    dma_addr_t input_dma, output_dma;
    size_t label_len = strlen(label);
    size_t total_input = input_len + label_len;
    int ret;

    if (!dev || !input || !label || !output)
        return -EINVAL;

    /* Allocate DMA buffers */
    input_buf = calloc(1, total_input);
    if (!input_buf)
        return -ENOMEM;
    input_dma = (dma_addr_t)(uintptr_t)input_buf;

    output_buf = calloc(1, output_len);
    if (!output_buf) {
        free(input_buf);
        return -ENOMEM;
    }
    output_dma = (dma_addr_t)(uintptr_t)output_buf;

    /* Copy input and label */
    memcpy(input_buf, input, input_len);
    memcpy((uint8_t *)input_buf + input_len, label, label_len);

    /* Prepare command */
    cmd.type = QUAC100_CMD_KEY_LOAD;  /* Reuse opcode for KDF */
    cmd.input_addr = input_dma;
    cmd.input_len = (uint32_t)total_input;
    cmd.output_addr = output_dma;
    cmd.output_len = (uint32_t)output_len;

    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("[QUAC100] KDF derivation failed: %d\n", ret);
        goto out;
    }

    /* Copy derived key */
    memcpy(output, output_buf, output_len);

out:
    free(output_buf);
    free(input_buf);
    return ret;
}
