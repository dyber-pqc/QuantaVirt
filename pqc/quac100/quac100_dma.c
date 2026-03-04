/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 DMA Operations
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * DMA buffer management for QUAC100 operations.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>
#include <stdlib.h>

/* struct quac100_dma_buf is defined in quac100_core.h */

/* DMA buffer pool */
#define QUAC100_DMA_POOL_SIZE   16
#define QUAC100_DMA_BUF_SIZE    (64 * 1024)  /* 64KB per buffer */

static struct quac100_dma_buf dma_pool[QUAC100_DMA_POOL_SIZE];
static spinlock_t dma_pool_lock;
static bool dma_pool_initialized = false;

/* Initialize DMA pool */
int quac100_dma_init(struct quac100_device *dev)
{
    int i;

    if (dma_pool_initialized)
        return 0;

    spin_lock_init(&dma_pool_lock);

    for (i = 0; i < QUAC100_DMA_POOL_SIZE; i++) {
        dma_pool[i].cpu_addr = calloc(1, QUAC100_DMA_BUF_SIZE);
        if (!dma_pool[i].cpu_addr) {
            printf("[QUAC100] Failed to allocate DMA buffer %d\n", i);
            goto err_cleanup;
        }

        dma_pool[i].dma_addr = (dma_addr_t)(uintptr_t)dma_pool[i].cpu_addr;
        dma_pool[i].size = QUAC100_DMA_BUF_SIZE;
        dma_pool[i].in_use = false;
    }

    dma_pool_initialized = true;
    printf("[QUAC100] DMA pool initialized (%d buffers)\n", QUAC100_DMA_POOL_SIZE);

    return 0;

err_cleanup:
    while (--i >= 0) {
        free(dma_pool[i].cpu_addr);
        dma_pool[i].cpu_addr = NULL;
    }
    return -ENOMEM;
}

/* Cleanup DMA pool */
void quac100_dma_cleanup(struct quac100_device *dev)
{
    int i;

    if (!dma_pool_initialized)
        return;

    for (i = 0; i < QUAC100_DMA_POOL_SIZE; i++) {
        if (dma_pool[i].cpu_addr) {
            free(dma_pool[i].cpu_addr);
            dma_pool[i].cpu_addr = NULL;
        }
    }

    dma_pool_initialized = false;
    printf("[QUAC100] DMA pool cleaned up\n");
}

/* Allocate DMA buffer from pool */
struct quac100_dma_buf *quac100_dma_alloc(size_t size)
{
    unsigned long flags;
    int i;

    if (size > QUAC100_DMA_BUF_SIZE)
        return NULL;

    spin_lock_irqsave(&dma_pool_lock, flags);

    for (i = 0; i < QUAC100_DMA_POOL_SIZE; i++) {
        if (!dma_pool[i].in_use) {
            dma_pool[i].in_use = true;
            spin_unlock_irqrestore(&dma_pool_lock, flags);
            return &dma_pool[i];
        }
    }

    spin_unlock_irqrestore(&dma_pool_lock, flags);

    printf("[QUAC100] DMA pool exhausted\n");
    return NULL;
}

/* Free DMA buffer back to pool */
void quac100_dma_free(struct quac100_dma_buf *buf)
{
    unsigned long flags;

    if (!buf)
        return;

    spin_lock_irqsave(&dma_pool_lock, flags);
    buf->in_use = false;
    spin_unlock_irqrestore(&dma_pool_lock, flags);
}

/* Copy data to DMA buffer */
int quac100_dma_copy_to(struct quac100_dma_buf *buf, const void *src, size_t len)
{
    if (!buf || !src)
        return -EINVAL;

    if (len > buf->size)
        return -ENOSPC;

    memcpy(buf->cpu_addr, src, len);

    /* Ensure coherency (compiler barrier) */
    __asm__ volatile("" ::: "memory");

    return 0;
}

/* Copy data from DMA buffer */
int quac100_dma_copy_from(void *dst, const struct quac100_dma_buf *buf, size_t len)
{
    if (!dst || !buf)
        return -EINVAL;

    if (len > buf->size)
        return -ENOSPC;

    /* Ensure coherency (compiler barrier) */
    __asm__ volatile("" ::: "memory");

    memcpy(dst, buf->cpu_addr, len);

    return 0;
}

/* Map user buffer for DMA (simplified for QuantaVirt) */
int quac100_dma_map_user(struct quac100_device *dev, void *user_addr,
                         size_t len, dma_addr_t *dma_addr, void **cpu_addr)
{
    void *buf;

    if (!dev || !user_addr || !dma_addr || !cpu_addr)
        return -EINVAL;

    /* Allocate a kernel buffer and copy user data */
    buf = calloc(1, len);
    if (!buf)
        return -ENOMEM;

    memcpy(buf, user_addr, len);

    *cpu_addr = buf;
    *dma_addr = (dma_addr_t)(uintptr_t)buf;

    return 0;
}

/* Unmap user buffer */
void quac100_dma_unmap_user(void *cpu_addr, size_t len)
{
    if (cpu_addr)
        free(cpu_addr);
}

/* Allocate single-use DMA buffer (for large data) */
int quac100_dma_alloc_single(struct quac100_device *dev, size_t size,
                              dma_addr_t *dma_addr, void **cpu_addr)
{
    void *addr;

    addr = calloc(1, size);
    if (!addr)
        return -ENOMEM;

    *cpu_addr = addr;
    *dma_addr = (dma_addr_t)(uintptr_t)addr;
    return 0;
}

/* Free single-use DMA buffer */
void quac100_dma_free_single(struct quac100_device *dev, size_t size,
                              void *cpu_addr, dma_addr_t dma_addr)
{
    free(cpu_addr);
}

/* DMA sync operations (no-op for coherent memory in QuantaVirt) */
void quac100_dma_sync_for_device(struct quac100_device *dev, dma_addr_t dma_addr,
                                 size_t size, int direction)
{
    /* Compiler barrier to ensure writes are visible */
    __asm__ volatile("" ::: "memory");
}

void quac100_dma_sync_for_cpu(struct quac100_device *dev, dma_addr_t dma_addr,
                               size_t size, int direction)
{
    /* Compiler barrier to ensure reads see latest data */
    __asm__ volatile("" ::: "memory");
}
