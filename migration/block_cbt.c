/* ===========================================================================
 * QuantaVirt Hypervisor - Block-Level Changed Block Tracking (CBT)
 * File: migration/block_cbt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tracks disk block writes at configurable granularity for incremental
 * backup. Reuses the bitmap pattern from dirty_tracking.c but operates
 * on disk block offsets rather than guest physical addresses.
 *
 * Each virtual disk gets its own block_cbt_ctx_t. The VirtIO-blk write
 * path calls block_cbt_mark_block() after each successful write. Backup
 * tools call block_cbt_get_bitmap() to atomically collect-and-clear the
 * dirty bitmap, incrementing the generation counter.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>

#include "dirty_tracking.h"

/* ===========================================================================
 * Internal Bitmap Operations
 * ===========================================================================
 */

static int block_bitmap_alloc(block_dirty_bitmap_t *bm, uint64_t num_blocks,
                              uint32_t block_size)
{
    uint64_t num_words;

    if (!bm || num_blocks == 0)
        return -EINVAL;

    num_words = (num_blocks + DIRTY_BITMAP_BITS_PER_WORD - 1) /
                DIRTY_BITMAP_BITS_PER_WORD;

    bm->bits = kzalloc(num_words * sizeof(uint64_t), 0);
    if (!bm->bits)
        return -ENOMEM;

    bm->num_blocks = num_blocks;
    bm->num_words = num_words;
    bm->dirty_count = 0;
    bm->block_size = block_size;
    bm->generation = 0;

    return 0;
}

static void block_bitmap_free(block_dirty_bitmap_t *bm)
{
    if (!bm)
        return;

    if (bm->bits) {
        kfree(bm->bits);
        bm->bits = NULL;
    }
    bm->num_blocks = 0;
    bm->num_words = 0;
    bm->dirty_count = 0;
}

static void block_bitmap_set(block_dirty_bitmap_t *bm, uint64_t block_num)
{
    uint64_t word_idx, bit_idx, mask;

    if (!bm || !bm->bits || block_num >= bm->num_blocks)
        return;

    word_idx = block_num / DIRTY_BITMAP_BITS_PER_WORD;
    bit_idx = block_num % DIRTY_BITMAP_BITS_PER_WORD;
    mask = 1ULL << bit_idx;

    if (!(bm->bits[word_idx] & mask)) {
        bm->bits[word_idx] |= mask;
        bm->dirty_count++;
    }
}

static bool block_bitmap_test(block_dirty_bitmap_t *bm, uint64_t block_num)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || block_num >= bm->num_blocks)
        return false;

    word_idx = block_num / DIRTY_BITMAP_BITS_PER_WORD;
    bit_idx = block_num % DIRTY_BITMAP_BITS_PER_WORD;

    return (bm->bits[word_idx] >> bit_idx) & 1;
}

static uint64_t block_bitmap_popcount(block_dirty_bitmap_t *bm)
{
    uint64_t count = 0;

    if (!bm || !bm->bits)
        return 0;

    for (uint64_t i = 0; i < bm->num_words; i++) {
        uint64_t w = bm->bits[i];
        while (w) {
            count++;
            w &= w - 1;
        }
    }
    return count;
}

/**
 * Atomic collect-and-clear: copy bitmap to output, zero source, return count.
 */
static int64_t block_bitmap_collect_and_clear(block_dirty_bitmap_t *src,
                                              block_dirty_bitmap_t *dst)
{
    uint64_t count = 0;

    if (!src || !dst || !src->bits || !dst->bits)
        return -EINVAL;

    if (src->num_words != dst->num_words)
        return -EINVAL;

    for (uint64_t i = 0; i < src->num_words; i++) {
        dst->bits[i] = src->bits[i];
        src->bits[i] = 0;
    }

    count = block_bitmap_popcount(dst);
    dst->dirty_count = count;
    src->dirty_count = 0;

    return (int64_t)count;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

block_cbt_ctx_t *block_cbt_init(uint64_t disk_size, uint32_t block_size)
{
    block_cbt_ctx_t *ctx;
    uint64_t num_blocks;

    if (disk_size == 0)
        return NULL;

    if (block_size < BLOCK_CBT_MIN_BLOCK_SIZE ||
        block_size > BLOCK_CBT_MAX_BLOCK_SIZE) {
        block_size = BLOCK_CBT_DEFAULT_BLOCK_SIZE;
    }

    /* Ensure block_size is a power of 2 */
    if (block_size & (block_size - 1)) {
        pr_err("block_cbt: block_size %u is not a power of 2\n", block_size);
        return NULL;
    }

    ctx = kzalloc(sizeof(block_cbt_ctx_t), 0);
    if (!ctx)
        return NULL;

    num_blocks = (disk_size + block_size - 1) / block_size;

    if (block_bitmap_alloc(&ctx->bitmap, num_blocks, block_size) < 0) {
        kfree(ctx);
        return NULL;
    }

    ctx->disk_size = disk_size;
    ctx->generation = 0;
    ctx->tracking_enabled = false;
    ctx->initialized = true;

    pr_info("block_cbt: initialized (disk=%llu, blocks=%llu, block_size=%u)\n",
            (unsigned long long)disk_size,
            (unsigned long long)num_blocks,
            block_size);

    return ctx;
}

void block_cbt_cleanup(block_cbt_ctx_t *ctx)
{
    if (!ctx)
        return;

    block_bitmap_free(&ctx->bitmap);
    ctx->initialized = false;
    ctx->tracking_enabled = false;

    pr_info("block_cbt: cleaned up (gen=%llu, writes=%llu, dirty=%llu)\n",
            (unsigned long long)ctx->generation,
            (unsigned long long)ctx->stats.total_writes,
            (unsigned long long)ctx->stats.total_blocks_dirtied);

    kfree(ctx);
}

int block_cbt_enable(block_cbt_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (ctx->tracking_enabled)
        return 0;

    ctx->tracking_enabled = true;
    pr_info("block_cbt: tracking enabled (gen=%llu)\n",
            (unsigned long long)ctx->generation);
    return 0;
}

int block_cbt_disable(block_cbt_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    ctx->tracking_enabled = false;
    pr_info("block_cbt: tracking disabled\n");
    return 0;
}

int block_cbt_mark_block(block_cbt_ctx_t *ctx, uint64_t offset, uint64_t length)
{
    uint64_t block_start, block_end, i;

    if (!ctx || !ctx->tracking_enabled)
        return 0;

    if (offset >= ctx->disk_size)
        return -EINVAL;

    /* Clamp to disk size */
    if (offset + length > ctx->disk_size)
        length = ctx->disk_size - offset;

    block_start = offset / ctx->bitmap.block_size;
    block_end = (offset + length + ctx->bitmap.block_size - 1) /
                ctx->bitmap.block_size;

    if (block_end > ctx->bitmap.num_blocks)
        block_end = ctx->bitmap.num_blocks;

    for (i = block_start; i < block_end; i++) {
        if (!block_bitmap_test(&ctx->bitmap, i)) {
            block_bitmap_set(&ctx->bitmap, i);
            ctx->stats.total_blocks_dirtied++;
        }
    }

    ctx->stats.total_writes++;
    ctx->stats.total_bytes_written += length;

    return 0;
}

int64_t block_cbt_get_bitmap(block_cbt_ctx_t *ctx, block_dirty_bitmap_t *output)
{
    int64_t count;

    if (!ctx || !ctx->initialized || !output)
        return -EINVAL;

    if (!output->bits) {
        /* Caller needs to allocate output bitmap with matching size */
        if (block_bitmap_alloc(output, ctx->bitmap.num_blocks,
                               ctx->bitmap.block_size) < 0)
            return -ENOMEM;
    }

    if (output->num_blocks != ctx->bitmap.num_blocks)
        return -EINVAL;

    count = block_bitmap_collect_and_clear(&ctx->bitmap, output);
    if (count >= 0) {
        ctx->generation++;
        output->generation = ctx->generation;
        ctx->stats.total_collections++;
    }

    pr_info("block_cbt: collected bitmap (gen=%llu, dirty=%lld)\n",
            (unsigned long long)ctx->generation,
            (long long)count);

    return count;
}

uint64_t block_cbt_get_generation(block_cbt_ctx_t *ctx)
{
    return ctx ? ctx->generation : 0;
}

int64_t block_cbt_get_dirty_count(block_cbt_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    return (int64_t)ctx->bitmap.dirty_count;
}

int block_cbt_get_stats(block_cbt_ctx_t *ctx, block_cbt_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;
    return 0;
}

bool block_cbt_is_enabled(block_cbt_ctx_t *ctx)
{
    return ctx && ctx->tracking_enabled;
}
