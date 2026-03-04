/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 ML-DSA Operations
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Hardware-accelerated ML-DSA (Module-Lattice Digital Signature Algorithm)
 * operations using the QUAC100 PQC accelerator.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/log.h>
#include <pqc/mldsa.h>
#include "quac100_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* quac100_submit_cmd is declared in quac100_core.h */

/* Get variant-specific sizes */
static int get_mldsa_sizes(int variant,
                           size_t *pk_len, size_t *sk_len, size_t *sig_len)
{
    switch (variant) {
    case MLDSA_44:
        *pk_len = MLDSA_44_PUBLIC_KEY_SIZE;
        *sk_len = MLDSA_44_SECRET_KEY_SIZE;
        *sig_len = MLDSA_44_SIGNATURE_SIZE;
        return 0;

    case MLDSA_65:
        *pk_len = MLDSA_65_PUBLIC_KEY_SIZE;
        *sk_len = MLDSA_65_SECRET_KEY_SIZE;
        *sig_len = MLDSA_65_SIGNATURE_SIZE;
        return 0;

    case MLDSA_87:
        *pk_len = MLDSA_87_PUBLIC_KEY_SIZE;
        *sk_len = MLDSA_87_SECRET_KEY_SIZE;
        *sig_len = MLDSA_87_SIGNATURE_SIZE;
        return 0;

    default:
        return -EINVAL;
    }
}

/* ML-DSA key generation */
int quac100_mldsa_keygen(struct quac100_device *dev, int variant,
                         void *public_key, void *secret_key)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    void *output_buf;
    dma_addr_t output_dma;
    size_t pk_len, sk_len, sig_len, total_len;
    int ret;

    if (!dev || !public_key || !secret_key)
        return -EINVAL;

    /* Get sizes */
    ret = get_mldsa_sizes(variant, &pk_len, &sk_len, &sig_len);
    if (ret)
        return ret;

    total_len = pk_len + sk_len;

    /* Allocate DMA buffer */
    output_buf = calloc(1, total_len);
    if (!output_buf)
        return -ENOMEM;
    output_dma = (dma_addr_t)(uintptr_t)output_buf;

    /* Prepare command */
    cmd.type = QUAC100_CMD_MLDSA_KEYGEN;
    cmd.flags = (uint32_t)variant;
    cmd.output_addr = output_dma;
    cmd.output_len = (uint32_t)total_len;

    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("[QUAC100] ML-DSA-%d keygen failed: %d\n", variant, ret);
        goto out;
    }

    /* Copy keys */
    memcpy(public_key, output_buf, pk_len);
    memcpy(secret_key, (uint8_t *)output_buf + pk_len, sk_len);

    printf("[QUAC100] ML-DSA-%d keygen complete\n", variant);

out:
    free(output_buf);
    return ret;
}

/* ML-DSA sign */
int quac100_mldsa_sign(struct quac100_device *dev, int variant,
                       const void *secret_key, const void *msg, size_t msg_len,
                       void *signature, size_t *sig_len)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    void *input_buf, *output_buf;
    dma_addr_t input_dma, output_dma;
    size_t pk_len, sk_len, max_sig_len, total_input;
    int ret;

    if (!dev || !secret_key || !msg || !signature || !sig_len)
        return -EINVAL;

    /* Get sizes */
    ret = get_mldsa_sizes(variant, &pk_len, &sk_len, &max_sig_len);
    if (ret)
        return ret;

    if (*sig_len < max_sig_len) {
        *sig_len = max_sig_len;
        return -ENOSPC;
    }

    total_input = sk_len + msg_len;

    /* Allocate DMA buffers */
    input_buf = calloc(1, total_input);
    if (!input_buf)
        return -ENOMEM;
    input_dma = (dma_addr_t)(uintptr_t)input_buf;

    output_buf = calloc(1, max_sig_len);
    if (!output_buf) {
        free(input_buf);
        return -ENOMEM;
    }
    output_dma = (dma_addr_t)(uintptr_t)output_buf;

    /* Copy secret key and message */
    memcpy(input_buf, secret_key, sk_len);
    memcpy((uint8_t *)input_buf + sk_len, msg, msg_len);

    /* Prepare command */
    cmd.type = QUAC100_CMD_MLDSA_SIGN;
    cmd.flags = (uint32_t)variant;
    cmd.input_addr = input_dma;
    cmd.input_len = (uint32_t)total_input;
    cmd.output_addr = output_dma;
    cmd.output_len = (uint32_t)max_sig_len;

    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("[QUAC100] ML-DSA-%d sign failed: %d\n", variant, ret);
        goto out;
    }

    /* Copy signature */
    memcpy(signature, output_buf, max_sig_len);
    *sig_len = max_sig_len;

    printf("[QUAC100] ML-DSA-%d sign complete (sig_len=%zu)\n",
           variant, *sig_len);

out:
    /* Securely erase secret key from DMA buffer */
    memset(input_buf, 0, sk_len);
    free(output_buf);
    free(input_buf);
    return ret;
}

/* ML-DSA verify */
int quac100_mldsa_verify(struct quac100_device *dev, int variant,
                         const void *public_key, const void *msg, size_t msg_len,
                         const void *signature, size_t sig_len)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    void *input_buf;
    dma_addr_t input_dma;
    size_t pk_len, sk_len, max_sig_len, total_input;
    int ret;

    if (!dev || !public_key || !msg || !signature)
        return -EINVAL;

    /* Get sizes */
    ret = get_mldsa_sizes(variant, &pk_len, &sk_len, &max_sig_len);
    if (ret)
        return ret;

    if (sig_len != max_sig_len) {
        printf("[QUAC100] Invalid signature length %zu (expected %zu)\n",
               sig_len, max_sig_len);
        return -EINVAL;
    }

    total_input = pk_len + msg_len + sig_len;

    /* Allocate DMA buffer */
    input_buf = calloc(1, total_input);
    if (!input_buf)
        return -ENOMEM;
    input_dma = (dma_addr_t)(uintptr_t)input_buf;

    /* Copy public key, message, and signature */
    memcpy(input_buf, public_key, pk_len);
    memcpy((uint8_t *)input_buf + pk_len, msg, msg_len);
    memcpy((uint8_t *)input_buf + pk_len + msg_len, signature, sig_len);

    /* Prepare command */
    cmd.type = QUAC100_CMD_MLDSA_VERIFY;
    cmd.flags = (uint32_t)variant;
    cmd.input_addr = input_dma;
    cmd.input_len = (uint32_t)total_input;

    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        if (ret == -EIO) {
            /* Verification failure */
            printf("[QUAC100] ML-DSA-%d verify failed (invalid signature)\n",
                   variant);
            ret = -EBADMSG;
        } else {
            printf("[QUAC100] ML-DSA-%d verify error: %d\n", variant, ret);
        }
        goto out;
    }

    printf("[QUAC100] ML-DSA-%d verify success\n", variant);

out:
    free(input_buf);
    return ret;
}

/* SHA3 hash (used for attestation measurements) */
int quac100_sha3_hash(struct quac100_device *dev,
                      const uint8_t *input, size_t input_len,
                      uint8_t *output, size_t output_len)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    void *input_buf, *output_buf;
    dma_addr_t input_dma, output_dma;
    int ret;

    if (!dev || !input || !output)
        return -EINVAL;

    if (output_len != 64) {  /* SHA3-512 only */
        printf("[QUAC100] Invalid SHA3 output length %zu (must be 64)\n",
               output_len);
        return -EINVAL;
    }

    /* Allocate DMA buffers */
    input_buf = calloc(1, input_len);
    if (!input_buf)
        return -ENOMEM;
    input_dma = (dma_addr_t)(uintptr_t)input_buf;

    output_buf = calloc(1, output_len);
    if (!output_buf) {
        free(input_buf);
        return -ENOMEM;
    }
    output_dma = (dma_addr_t)(uintptr_t)output_buf;

    /* Copy input */
    memcpy(input_buf, input, input_len);

    /* Prepare command */
    cmd.type = QUAC100_CMD_SLHDSA_SIGN; /* Reuse opcode for SHA3 */
    cmd.flags = 0;
    cmd.input_addr = input_dma;
    cmd.input_len = (uint32_t)input_len;
    cmd.output_addr = output_dma;
    cmd.output_len = (uint32_t)output_len;

    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("[QUAC100] SHA3-512 hash failed: %d\n", ret);
        goto out;
    }

    /* Copy output */
    memcpy(output, output_buf, output_len);

    printf("[QUAC100] SHA3-512 hash complete\n");

out:
    free(output_buf);
    free(input_buf);
    return ret;
}
