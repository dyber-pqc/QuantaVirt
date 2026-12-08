/* ===========================================================================
 * QuantaVirt Hypervisor - Block CBT Unit Tests
 * File: tests/unit/test_block_cbt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests for block-level Changed Block Tracking (CBT), compiled against the
 * real migration/block_cbt.c.
 *
 * This file used to live in boot/common/, which the kernel build globs, so
 * its userspace stubs (kzalloc -> calloc, kfree -> free) were linked INTO the
 * bootable kernel. With --allow-multiple-definition and unresolved libc
 * symbols that made every kernel kfree/kzalloc jump to address 0 and hang
 * the boot. Keep host-only test code out of boot/.
 * ===========================================================================
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>

/* Compile the real implementation into this test binary. */
#include "../../migration/block_cbt.c"

/* Userspace stand-ins for the kernel services block_cbt.c uses */
void *_kzalloc(size_t size) { return calloc(1, size); }
void kfree(void *ptr) { free(ptr); }
int kprintf(const char *fmt, ...)
{
    if (!getenv("CBT_TEST_VERBOSE"))
        return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

/* Test 1: Init and cleanup */
static void test_init_cleanup(void)
{
    block_cbt_ctx_t *ctx;

    ctx = block_cbt_init(10ULL * 1024 * 1024 * 1024, 65536); /* 10GB, 64KB blocks */
    assert(ctx != NULL);
    assert(ctx->initialized);
    assert(!ctx->tracking_enabled);
    assert(ctx->disk_size == 10ULL * 1024 * 1024 * 1024);
    assert(ctx->bitmap.block_size == 65536);
    assert(ctx->bitmap.num_blocks == (10ULL * 1024 * 1024 * 1024) / 65536);
    assert(ctx->generation == 0);

    block_cbt_cleanup(ctx);
    printf("test_init_cleanup: PASSED\n");
}

/* Test 2: Enable/disable tracking */
static void test_enable_disable(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024 * 1024, 65536);
    assert(ctx != NULL);

    assert(!block_cbt_is_enabled(ctx));
    assert(block_cbt_enable(ctx) == 0);
    assert(block_cbt_is_enabled(ctx));
    assert(block_cbt_enable(ctx) == 0); /* idempotent */
    assert(block_cbt_disable(ctx) == 0);
    assert(!block_cbt_is_enabled(ctx));

    block_cbt_cleanup(ctx);
    printf("test_enable_disable: PASSED\n");
}

/* Test 3: Single block marking */
static void test_single_block_mark(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024 * 1024, 65536);
    assert(block_cbt_enable(ctx) == 0);

    /* Write 512 bytes at offset 0 — should dirty block 0 */
    assert(block_cbt_mark_block(ctx, 0, 512) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 1);

    /* Write at same block — count shouldn't increase */
    assert(block_cbt_mark_block(ctx, 1024, 512) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 1);

    /* Write at block 1 (offset 65536) */
    assert(block_cbt_mark_block(ctx, 65536, 512) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 2);

    block_cbt_cleanup(ctx);
    printf("test_single_block_mark: PASSED\n");
}

/* Test 4: Multi-block write spanning */
static void test_multi_block_span(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024 * 1024, 65536);
    assert(block_cbt_enable(ctx) == 0);

    /* Write 128KB starting at offset 32KB — spans blocks 0 and 1 */
    assert(block_cbt_mark_block(ctx, 32768, 131072) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 3); /* blocks 0, 1, 2 */

    block_cbt_cleanup(ctx);
    printf("test_multi_block_span: PASSED\n");
}

/* Test 5: Bitmap collect and clear */
static void test_collect_and_clear(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024, 4096); /* 1MB, 4KB blocks */
    assert(block_cbt_enable(ctx) == 0);
    assert(ctx->generation == 0);

    /* Dirty some blocks */
    block_cbt_mark_block(ctx, 0, 4096);       /* block 0 */
    block_cbt_mark_block(ctx, 8192, 4096);     /* block 2 */
    block_cbt_mark_block(ctx, 16384, 4096);    /* block 4 */
    assert(block_cbt_get_dirty_count(ctx) == 3);

    /* Collect bitmap */
    block_dirty_bitmap_t output = {0};
    int64_t count = block_cbt_get_bitmap(ctx, &output);
    assert(count == 3);
    assert(output.generation == 1);
    assert(ctx->generation == 1);

    /* Source bitmap should be cleared */
    assert(block_cbt_get_dirty_count(ctx) == 0);

    /* Output bitmap should have correct bits */
    assert(output.bits[0] & (1ULL << 0));  /* block 0 */
    assert(output.bits[0] & (1ULL << 2));  /* block 2 */
    assert(output.bits[0] & (1ULL << 4));  /* block 4 */
    assert(!(output.bits[0] & (1ULL << 1)));  /* block 1 clean */
    assert(!(output.bits[0] & (1ULL << 3)));  /* block 3 clean */

    /* Subsequent collect should return 0 */
    block_dirty_bitmap_t output2 = {0};
    int64_t count2 = block_cbt_get_bitmap(ctx, &output2);
    assert(count2 == 0);
    assert(ctx->generation == 2);

    free(output.bits);
    free(output2.bits);
    block_cbt_cleanup(ctx);
    printf("test_collect_and_clear: PASSED\n");
}

/* Test 6: Generation counter */
static void test_generation(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024, 4096);
    assert(block_cbt_enable(ctx) == 0);
    assert(block_cbt_get_generation(ctx) == 0);

    block_dirty_bitmap_t out = {0};

    block_cbt_mark_block(ctx, 0, 4096);
    block_cbt_get_bitmap(ctx, &out);
    assert(block_cbt_get_generation(ctx) == 1);
    free(out.bits);

    out = (block_dirty_bitmap_t){0};
    block_cbt_mark_block(ctx, 4096, 4096);
    block_cbt_get_bitmap(ctx, &out);
    assert(block_cbt_get_generation(ctx) == 2);
    free(out.bits);

    out = (block_dirty_bitmap_t){0};
    block_cbt_get_bitmap(ctx, &out);
    assert(block_cbt_get_generation(ctx) == 3);
    free(out.bits);

    block_cbt_cleanup(ctx);
    printf("test_generation: PASSED\n");
}

/* Test 7: Statistics */
static void test_statistics(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024, 4096);
    assert(block_cbt_enable(ctx) == 0);

    block_cbt_mark_block(ctx, 0, 4096);
    block_cbt_mark_block(ctx, 0, 4096); /* same block again */
    block_cbt_mark_block(ctx, 4096, 8192); /* spans 2 blocks */

    block_cbt_stats_t stats;
    assert(block_cbt_get_stats(ctx, &stats) == 0);
    assert(stats.total_writes == 3);
    assert(stats.total_blocks_dirtied == 3); /* block 0, 1, 2 */
    assert(stats.total_bytes_written == 4096 + 4096 + 8192);

    block_dirty_bitmap_t out = {0};
    block_cbt_get_bitmap(ctx, &out);
    assert(block_cbt_get_stats(ctx, &stats) == 0);
    assert(stats.total_collections == 1);
    free(out.bits);

    block_cbt_cleanup(ctx);
    printf("test_statistics: PASSED\n");
}

/* Test 8: Edge cases */
static void test_edge_cases(void)
{
    /* Zero disk size should fail */
    assert(block_cbt_init(0, 65536) == NULL);

    /* Non-power-of-2 block size should fail */
    assert(block_cbt_init(1024 * 1024, 12345) == NULL);

    /* Marking without enable does nothing */
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024, 4096);
    assert(block_cbt_mark_block(ctx, 0, 4096) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 0);

    /* Past disk end should be rejected */
    assert(block_cbt_enable(ctx) == 0);
    assert(block_cbt_mark_block(ctx, 2 * 1024 * 1024, 4096) == -EINVAL);

    /* Write spanning past end should be clamped */
    assert(block_cbt_mark_block(ctx, 1024 * 1024 - 4096, 8192) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 1); /* only last block */

    block_cbt_cleanup(ctx);
    printf("test_edge_cases: PASSED\n");
}

/* Test 9: Large disk */
static void test_large_disk(void)
{
    /* 1TB disk with 64KB blocks = 16M blocks */
    uint64_t disk_size = 1ULL * 1024 * 1024 * 1024 * 1024;
    block_cbt_ctx_t *ctx = block_cbt_init(disk_size, 65536);
    assert(ctx != NULL);
    assert(ctx->bitmap.num_blocks == 16 * 1024 * 1024);
    assert(block_cbt_enable(ctx) == 0);

    /* Mark a block near the end */
    uint64_t near_end = disk_size - 65536;
    assert(block_cbt_mark_block(ctx, near_end, 512) == 0);
    assert(block_cbt_get_dirty_count(ctx) == 1);

    block_cbt_cleanup(ctx);
    printf("test_large_disk: PASSED\n");
}

/* Test 10: Tracking disabled ignores writes */
static void test_disabled_tracking(void)
{
    block_cbt_ctx_t *ctx = block_cbt_init(1024 * 1024, 4096);

    /* Enable, write, disable, write more */
    block_cbt_enable(ctx);
    block_cbt_mark_block(ctx, 0, 4096);
    assert(block_cbt_get_dirty_count(ctx) == 1);

    block_cbt_disable(ctx);
    block_cbt_mark_block(ctx, 4096, 4096);
    assert(block_cbt_get_dirty_count(ctx) == 1); /* didn't increase */

    /* Re-enable, dirty count persists from before */
    block_cbt_enable(ctx);
    block_cbt_mark_block(ctx, 8192, 4096);
    assert(block_cbt_get_dirty_count(ctx) == 2);

    block_cbt_cleanup(ctx);
    printf("test_disabled_tracking: PASSED\n");
}

int main(void)
{
    printf("=== Block CBT Unit Tests ===\n\n");

    test_init_cleanup();
    test_enable_disable();
    test_single_block_mark();
    test_multi_block_span();
    test_collect_and_clear();
    test_generation();
    test_statistics();
    test_edge_cases();
    test_large_disk();
    test_disabled_tracking();

    printf("\n=== All 10 block CBT tests PASSED ===\n");
    return 0;
}
