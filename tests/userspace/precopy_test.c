/* ===========================================================================
 * QuantaVirt Userspace Test — Pre-copy Iterative Memory Transfer
 * File: tests/userspace/precopy_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests dirty bitmap operations, batch management, convergence checks,
 * auto-convergence, and iterative transfer rounds.
 * ===========================================================================
 */

#include "compat.h"

/* Pull in precopy.c directly to access static functions */
#include "../../migration/precopy.c"

#include <assert.h>

static int passed = 0;

/* ===========================================================================
 * Tests — Bitmap Operations
 * ===========================================================================
 */

static void test_bitmap_alloc_free(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));

    int ret = precopy_bitmap_alloc(&bm, 1024);
    assert(ret == 0);
    assert(bm.bits != NULL);
    assert(bm.num_pages == 1024);
    assert(bm.num_words == 1024 / 64);
    assert(bm.dirty_count == 0);

    precopy_bitmap_free(&bm);
    assert(bm.bits == NULL);
    assert(bm.num_pages == 0);

    passed++;
    printf("test_bitmap_alloc_free: PASSED\n");
}

static void test_bitmap_set_test(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));
    precopy_bitmap_alloc(&bm, 256);

    assert(precopy_bitmap_test(&bm, 42) == false);
    precopy_bitmap_set(&bm, 42);
    assert(precopy_bitmap_test(&bm, 42) == true);
    assert(bm.dirty_count == 1);

    /* Double-set doesn't increment count */
    precopy_bitmap_set(&bm, 42);
    assert(bm.dirty_count == 1);

    /* Set another */
    precopy_bitmap_set(&bm, 100);
    assert(precopy_bitmap_test(&bm, 100) == true);
    assert(bm.dirty_count == 2);

    precopy_bitmap_free(&bm);
    passed++;
    printf("test_bitmap_set_test: PASSED\n");
}

static void test_bitmap_clear(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));
    precopy_bitmap_alloc(&bm, 128);

    precopy_bitmap_set(&bm, 10);
    precopy_bitmap_set(&bm, 50);
    precopy_bitmap_set(&bm, 127);
    assert(bm.dirty_count == 3);

    precopy_bitmap_clear(&bm);
    assert(bm.dirty_count == 0);
    assert(precopy_bitmap_test(&bm, 10) == false);
    assert(precopy_bitmap_test(&bm, 50) == false);
    assert(precopy_bitmap_test(&bm, 127) == false);

    precopy_bitmap_free(&bm);
    passed++;
    printf("test_bitmap_clear: PASSED\n");
}

static void test_bitmap_set_all(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));

    /* 100 pages: not a multiple of 64, tests last-word masking */
    precopy_bitmap_alloc(&bm, 100);
    precopy_bitmap_set_all(&bm);

    assert(bm.dirty_count == 100);
    assert(precopy_bitmap_test(&bm, 0) == true);
    assert(precopy_bitmap_test(&bm, 63) == true);
    assert(precopy_bitmap_test(&bm, 99) == true);

    /* Verify popcount matches */
    uint64_t count = precopy_bitmap_popcount(&bm);
    assert(count == 100);

    precopy_bitmap_free(&bm);
    passed++;
    printf("test_bitmap_set_all: PASSED\n");
}

static void test_bitmap_popcount(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));
    precopy_bitmap_alloc(&bm, 256);

    assert(precopy_bitmap_popcount(&bm) == 0);

    precopy_bitmap_set(&bm, 0);
    precopy_bitmap_set(&bm, 64);
    precopy_bitmap_set(&bm, 128);
    precopy_bitmap_set(&bm, 255);

    assert(precopy_bitmap_popcount(&bm) == 4);

    precopy_bitmap_free(&bm);
    passed++;
    printf("test_bitmap_popcount: PASSED\n");
}

static void test_bitmap_find_next(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));
    precopy_bitmap_alloc(&bm, 256);

    precopy_bitmap_set(&bm, 10);
    precopy_bitmap_set(&bm, 100);
    precopy_bitmap_set(&bm, 200);

    assert(precopy_bitmap_find_next(&bm, 0) == 10);
    assert(precopy_bitmap_find_next(&bm, 10) == 10);
    assert(precopy_bitmap_find_next(&bm, 11) == 100);
    assert(precopy_bitmap_find_next(&bm, 101) == 200);

    precopy_bitmap_free(&bm);
    passed++;
    printf("test_bitmap_find_next: PASSED\n");
}

static void test_bitmap_find_next_none(void) {
    precopy_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));
    precopy_bitmap_alloc(&bm, 128);

    /* No bits set: should return num_pages */
    assert(precopy_bitmap_find_next(&bm, 0) == 128);

    /* Set one bit but search past it */
    precopy_bitmap_set(&bm, 10);
    assert(precopy_bitmap_find_next(&bm, 11) == 128);

    precopy_bitmap_free(&bm);
    passed++;
    printf("test_bitmap_find_next_none: PASSED\n");
}

/* ===========================================================================
 * Tests — Batch Operations
 * ===========================================================================
 */

static void test_batch_init_add_reset(void) {
    precopy_batch_t batch;
    memset(&batch, 0, sizeof(batch));

    int ret = precopy_batch_init(&batch);
    assert(ret == 0);
    assert(batch.page_data != NULL);
    assert(batch.count == 0);

    uint8_t page[PRECOPY_PAGE_SIZE];
    memset(page, 0xAA, sizeof(page));

    ret = precopy_batch_add(&batch, 42, page, PRECOPY_PAGE_SIZE, false);
    assert(ret == 0);
    assert(batch.count == 1);
    assert(batch.page_numbers[0] == 42);
    assert(batch.compressed_sizes[0] == PRECOPY_PAGE_SIZE);
    assert(batch.is_compressed[0] == false);

    precopy_batch_reset(&batch);
    assert(batch.count == 0);

    precopy_batch_free(&batch);
    assert(batch.page_data == NULL);

    passed++;
    printf("test_batch_init_add_reset: PASSED\n");
}

static void test_batch_full(void) {
    precopy_batch_t batch;
    memset(&batch, 0, sizeof(batch));
    precopy_batch_init(&batch);

    uint8_t page[PRECOPY_PAGE_SIZE];
    memset(page, 0, sizeof(page));

    /* Fill to capacity */
    for (uint32_t i = 0; i < PRECOPY_MAX_BATCH_PAGES; i++) {
        int ret = precopy_batch_add(&batch, i, page, PRECOPY_PAGE_SIZE, false);
        assert(ret == 0);
    }
    assert(batch.count == PRECOPY_MAX_BATCH_PAGES);

    /* Next add should fail with -ENOSPC */
    int ret = precopy_batch_add(&batch, 999, page, PRECOPY_PAGE_SIZE, false);
    assert(ret == -ENOSPC);

    precopy_batch_free(&batch);
    passed++;
    printf("test_batch_full: PASSED\n");
}

/* ===========================================================================
 * Tests — Precopy Init/Cleanup
 * ===========================================================================
 */

static void test_precopy_init_cleanup(void) {
    /* 1 MB guest RAM = 256 pages */
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    precopy_ctx_t *ctx = precopy_init(1024 * 1024, ram);
    assert(ctx != NULL);
    assert(ctx->initialized == true);
    assert(ctx->total_pages == 256);
    assert(ctx->current_round == 0);
    assert(ctx->initial_scan_done == false);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_init_cleanup: PASSED\n");
}

static void test_precopy_initial_scan(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    precopy_ctx_t *ctx = precopy_init(1024 * 1024, ram);
    assert(ctx != NULL);

    /* First iterate triggers initial scan */
    int ret = precopy_iterate(ctx);
    assert(ret >= 0);
    assert(ctx->initial_scan_done == true);
    assert(ctx->current_round == 1);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_initial_scan: PASSED\n");
}

/* ===========================================================================
 * Tests — Convergence
 * ===========================================================================
 */

static void test_precopy_should_converge(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    precopy_ctx_t *ctx = precopy_init(1024 * 1024, ram);
    assert(ctx != NULL);

    /* Set up: 10 dirty pages (10 * 4096 = 40960 bytes) */
    precopy_bitmap_clear(&ctx->bitmap_current);
    for (int i = 0; i < 10; i++)
        precopy_bitmap_set(&ctx->bitmap_current, i);
    ctx->bitmap_current.dirty_count = 10;

    /* At 1 Gbps, 40960 bytes * 8 bits * 1000 / 1000000000 ~= 0.33 ms
     * Should converge with 300ms budget */
    bool converged = precopy_should_converge(ctx, 300, 1000000000ULL);
    assert(converged == true);

    /* At 1 Kbps, should NOT converge */
    converged = precopy_should_converge(ctx, 300, 1000);
    assert(converged == false);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_should_converge: PASSED\n");
}

/* ===========================================================================
 * Tests — Auto-Convergence
 * ===========================================================================
 */

static void test_precopy_auto_converge_step(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    precopy_ctx_t *ctx = precopy_init(1024 * 1024, ram);
    assert(ctx != NULL);
    precopy_set_auto_converge(ctx, true);

    /* Simulate round > 3 with high dirty ratio */
    ctx->current_round = 5;
    precopy_bitmap_set_all(&ctx->bitmap_current);
    ctx->bitmap_current.dirty_count = ctx->total_pages;

    precopy_auto_converge(ctx);
    assert(ctx->vcpu_throttle_pct == PRECOPY_AUTO_CONVERGE_STEP);

    /* Another step */
    precopy_auto_converge(ctx);
    assert(ctx->vcpu_throttle_pct == 2 * PRECOPY_AUTO_CONVERGE_STEP);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_auto_converge_step: PASSED\n");
}

static void test_precopy_auto_converge_max(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    precopy_ctx_t *ctx = precopy_init(1024 * 1024, ram);
    assert(ctx != NULL);
    precopy_set_auto_converge(ctx, true);

    ctx->current_round = 5;
    precopy_bitmap_set_all(&ctx->bitmap_current);
    ctx->bitmap_current.dirty_count = ctx->total_pages;

    /* Call many times - should cap at MAX */
    for (int i = 0; i < 50; i++)
        precopy_auto_converge(ctx);

    assert(ctx->vcpu_throttle_pct == PRECOPY_AUTO_CONVERGE_MAX);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_auto_converge_max: PASSED\n");
}

/* ===========================================================================
 * Tests — Configuration APIs
 * ===========================================================================
 */

static void test_precopy_set_bandwidth(void) {
    uint8_t *ram = calloc(1, 4096);
    precopy_ctx_t *ctx = precopy_init(4096, ram);
    assert(ctx != NULL);

    int ret = precopy_set_bandwidth(ctx, 1000000000ULL);
    assert(ret == 0);
    assert(ctx->bandwidth_limit_bps == 1000000000ULL);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_set_bandwidth: PASSED\n");
}

static void test_precopy_set_compression(void) {
    uint8_t *ram = calloc(1, 4096);
    precopy_ctx_t *ctx = precopy_init(4096, ram);
    assert(ctx != NULL);

    precopy_set_compression(ctx, false);
    assert(ctx->compression_enabled == false);

    precopy_set_compression(ctx, true);
    assert(ctx->compression_enabled == true);

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_set_compression: PASSED\n");
}

/* ===========================================================================
 * Tests — Round Stats
 * ===========================================================================
 */

static void test_precopy_round_stats(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    precopy_ctx_t *ctx = precopy_init(1024 * 1024, ram);
    assert(ctx != NULL);

    precopy_iterate(ctx);

    precopy_round_stats_t stats;
    int ret = precopy_get_stats(ctx, &stats);
    assert(ret == 0);
    assert(stats.round_number == 1);
    assert(stats.dirty_pages == ctx->total_pages); /* initial scan */

    precopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_precopy_round_stats: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== Precopy Tests ===\n");

    /* Bitmap operations */
    test_bitmap_alloc_free();
    test_bitmap_set_test();
    test_bitmap_clear();
    test_bitmap_set_all();
    test_bitmap_popcount();
    test_bitmap_find_next();
    test_bitmap_find_next_none();

    /* Batch operations */
    test_batch_init_add_reset();
    test_batch_full();

    /* Init/cleanup */
    test_precopy_init_cleanup();
    test_precopy_initial_scan();

    /* Convergence */
    test_precopy_should_converge();

    /* Auto-convergence */
    test_precopy_auto_converge_step();
    test_precopy_auto_converge_max();

    /* Config */
    test_precopy_set_bandwidth();
    test_precopy_set_compression();

    /* Round stats */
    test_precopy_round_stats();

    printf("\nPrecopy: %d/%d PASSED\n", passed, passed);
    return 0;
}
