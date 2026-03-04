/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 ML-KEM Operations
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Hardware-accelerated ML-KEM (Module-Lattice Key Encapsulation Mechanism)
 * operations using the QUAC100 PQC accelerator.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/log.h>
#include <pqc/mlkem.h>
#include "quac100_core.h"

#include <stdio.h>
#include <string.h>

/* DMA functions provided by quac100_core.h */

/* Get variant-specific sizes */
static int get_mlkem_sizes(int variant, size_t *pk_len, size_t *sk_len,
                           size_t *ct_len, size_t *ss_len)
{
    switch (variant) {
    case 512:
        *pk_len = MLKEM_512_PUBLIC_KEY_SIZE;
        *sk_len = MLKEM_512_SECRET_KEY_SIZE;
        *ct_len = MLKEM_512_CIPHERTEXT_SIZE;
        *ss_len = MLKEM_SHARED_SECRET_SIZE;
        return 0;
        
    case 768:
        *pk_len = MLKEM_768_PUBLIC_KEY_SIZE;
        *sk_len = MLKEM_768_SECRET_KEY_SIZE;
        *ct_len = MLKEM_768_CIPHERTEXT_SIZE;
        *ss_len = MLKEM_SHARED_SECRET_SIZE;
        return 0;
        
    case 1024:
        *pk_len = MLKEM_1024_PUBLIC_KEY_SIZE;
        *sk_len = MLKEM_1024_SECRET_KEY_SIZE;
        *ct_len = MLKEM_1024_CIPHERTEXT_SIZE;
        *ss_len = MLKEM_SHARED_SECRET_SIZE;
        return 0;
        
    default:
        return -EINVAL;
    }
}

/* ML-KEM Key Generation */
int quac100_mlkem_keygen(struct quac100_device *dev, int variant,
                         void *public_key, void *secret_key)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    struct quac100_dma_buf *output_buf;
    size_t pk_len, sk_len, ct_len, ss_len;
    int ret;
    
    if (!dev || !public_key || !secret_key)
        return -EINVAL;
    
    /* Get sizes for variant */
    ret = get_mlkem_sizes(variant, &pk_len, &sk_len, &ct_len, &ss_len);
    if (ret)
        return ret;
    
    /* Allocate output buffer */
    output_buf = quac100_dma_alloc(pk_len + sk_len);
    if (!output_buf)
        return -ENOMEM;
    
    /* Prepare command */
    cmd.type = QUAC100_CMD_MLKEM_KEYGEN;
    cmd.flags = variant;
    cmd.input_addr = 0;
    cmd.input_len = 0;
    cmd.output_addr = output_buf->dma_addr;
    cmd.output_len = pk_len + sk_len;
    
    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("QUAC100: ML-KEM-%d keygen failed\n", variant);
        goto out;
    }
    
    /* Copy output: public key from start, secret key from offset */
    quac100_dma_copy_from(public_key, output_buf, pk_len);
    memcpy(secret_key, (uint8_t *)output_buf->cpu_addr + pk_len, sk_len);
    
    printf("QUAC100: ML-KEM-%d keygen completed\n", variant);
    
out:
    quac100_dma_free(output_buf);
    return ret;
}

/* ML-KEM Encapsulation */
int quac100_mlkem_encaps(struct quac100_device *dev, int variant,
                         const void *public_key, void *ciphertext, void *shared_secret)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    struct quac100_dma_buf *input_buf, *output_buf;
    size_t pk_len, sk_len, ct_len, ss_len;
    int ret;
    
    if (!dev || !public_key || !ciphertext || !shared_secret)
        return -EINVAL;
    
    /* Get sizes */
    ret = get_mlkem_sizes(variant, &pk_len, &sk_len, &ct_len, &ss_len);
    if (ret)
        return ret;
    
    /* Allocate buffers */
    input_buf = quac100_dma_alloc(pk_len);
    if (!input_buf)
        return -ENOMEM;
    
    output_buf = quac100_dma_alloc(ct_len + ss_len);
    if (!output_buf) {
        quac100_dma_free(input_buf);
        return -ENOMEM;
    }
    
    /* Copy input */
    quac100_dma_copy_to(input_buf, public_key, pk_len);
    
    /* Prepare command */
    cmd.type = QUAC100_CMD_MLKEM_ENCAPS;
    cmd.flags = variant;
    cmd.input_addr = input_buf->dma_addr;
    cmd.input_len = pk_len;
    cmd.output_addr = output_buf->dma_addr;
    cmd.output_len = ct_len + ss_len;
    
    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("QUAC100: ML-KEM-%d encaps failed\n", variant);
        goto out;
    }
    
    /* Copy output: ciphertext from start, shared secret from offset */
    quac100_dma_copy_from(ciphertext, output_buf, ct_len);
    memcpy(shared_secret, (uint8_t *)output_buf->cpu_addr + ct_len, ss_len);
    
    printf("QUAC100: ML-KEM-%d encaps completed\n", variant);
    
out:
    quac100_dma_free(output_buf);
    quac100_dma_free(input_buf);
    return ret;
}

/* ML-KEM Decapsulation */
int quac100_mlkem_decaps(struct quac100_device *dev, int variant,
                         const void *secret_key, const void *ciphertext, void *shared_secret)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    struct quac100_dma_buf *input_buf, *output_buf;
    size_t pk_len, sk_len, ct_len, ss_len;
    int ret;
    
    if (!dev || !secret_key || !ciphertext || !shared_secret)
        return -EINVAL;
    
    /* Get sizes */
    ret = get_mlkem_sizes(variant, &pk_len, &sk_len, &ct_len, &ss_len);
    if (ret)
        return ret;
    
    /* Allocate buffers */
    input_buf = quac100_dma_alloc(sk_len + ct_len);
    if (!input_buf)
        return -ENOMEM;
    
    output_buf = quac100_dma_alloc(ss_len);
    if (!output_buf) {
        quac100_dma_free(input_buf);
        return -ENOMEM;
    }
    
    /* Copy input (secret key + ciphertext) */
    quac100_dma_copy_to(input_buf, secret_key, sk_len);
    memcpy((uint8_t *)input_buf->cpu_addr + sk_len, ciphertext, ct_len);
    
    /* Prepare command */
    cmd.type = QUAC100_CMD_MLKEM_DECAPS;
    cmd.flags = variant;
    cmd.input_addr = input_buf->dma_addr;
    cmd.input_len = sk_len + ct_len;
    cmd.output_addr = output_buf->dma_addr;
    cmd.output_len = ss_len;
    
    /* Submit command */
    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("QUAC100: ML-KEM-%d decaps failed\n", variant);
        goto out;
    }
    
    /* Copy output */
    quac100_dma_copy_from(shared_secret, output_buf, ss_len);
    
    printf("QUAC100: ML-KEM-%d decaps completed\n", variant);
    
out:
    quac100_dma_free(output_buf);
    quac100_dma_free(input_buf);
    return ret;
}

/* High-level wrapper for VM memory encryption key setup */
int quac100_derive_vm_key(struct quac100_device *dev, uint32_t vm_id,
                          uint8_t *vm_key, size_t key_len)
{
    uint8_t pk[MLKEM_1024_PUBLIC_KEY_SIZE];
    uint8_t sk[MLKEM_1024_SECRET_KEY_SIZE];
    uint8_t ct[MLKEM_1024_CIPHERTEXT_SIZE];
    uint8_t ss[MLKEM_SHARED_SECRET_SIZE];
    int ret;
    
    /* Generate ML-KEM-1024 keypair */
    ret = quac100_mlkem_keygen(dev, 1024, pk, sk);
    if (ret) {
        printf("QUAC100: Failed to generate VM key for VM %u\n", vm_id);
        return ret;
    }
    
    /* Encapsulate to get shared secret */
    ret = quac100_mlkem_encaps(dev, 1024, pk, ct, ss);
    if (ret) {
        printf("QUAC100: Failed to encapsulate VM key for VM %u\n", vm_id);
        return ret;
    }
    
    /* Use shared secret as VM encryption key */
    {
        size_t copy_len = key_len < (size_t)MLKEM_SHARED_SECRET_SIZE
                          ? key_len : (size_t)MLKEM_SHARED_SECRET_SIZE;
        memcpy(vm_key, ss, copy_len);
    }
    
    /* Securely erase sensitive material */
    memset(sk, 0, sizeof(sk));
    memset(ss, 0, sizeof(ss));
    
    printf("QUAC100: Derived encryption key for VM %u\n", vm_id);
    
    return 0;
}

/* Performance benchmark for ML-KEM operations */
int quac100_mlkem_benchmark(struct quac100_device *dev)
{
    uint8_t pk[MLKEM_1024_PUBLIC_KEY_SIZE];
    uint8_t sk[MLKEM_1024_SECRET_KEY_SIZE];
    uint8_t ct[MLKEM_1024_CIPHERTEXT_SIZE];
    uint8_t ss[MLKEM_SHARED_SECRET_SIZE];
    int i, iterations = 100;

    printf("[QUAC100] ML-KEM Benchmark starting...\n");

    /* Benchmark ML-KEM-1024 keygen */
    for (i = 0; i < iterations; i++) {
        if (quac100_mlkem_keygen(dev, 1024, pk, sk) < 0) {
            printf("[QUAC100] Benchmark keygen failed\n");
            return -EIO;
        }
    }
    printf("[QUAC100] ML-KEM-1024 Keygen: %d iterations completed\n", iterations);

    /* Benchmark ML-KEM-1024 encaps */
    for (i = 0; i < iterations; i++) {
        if (quac100_mlkem_encaps(dev, 1024, pk, ct, ss) < 0) {
            printf("[QUAC100] Benchmark encaps failed\n");
            return -EIO;
        }
    }
    printf("[QUAC100] ML-KEM-1024 Encaps: %d iterations completed\n", iterations);

    /* Benchmark ML-KEM-1024 decaps */
    for (i = 0; i < iterations; i++) {
        if (quac100_mlkem_decaps(dev, 1024, sk, ct, ss) < 0) {
            printf("[QUAC100] Benchmark decaps failed\n");
            return -EIO;
        }
    }
    printf("[QUAC100] ML-KEM-1024 Decaps: %d iterations completed\n", iterations);

    printf("[QUAC100] ML-KEM Benchmark completed\n");

    return 0;
}
