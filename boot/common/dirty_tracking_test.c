/* ===========================================================================
 * QuantaVirt Hypervisor - Dirty Page Tracking Boot Tests
 * File: boot/common/dirty_tracking_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-time validation of dirty page tracking: bitmap operations,
 * slot management, collect-and-clear, range marking, and statistics.
 *
 * These tests exercise the software dirty-tracking path (mark_page,
 * mark_range, get_bitmap) without hardware EPT/NPT — hardware scanning
 * is stubbed and returns 0 dirty pages, which is fine for validating
 * the bitmap logic and API contract.
 * ===========================================================================
 */

#include <boot/dirty_tracking_test.h>
#include <boot/types.h>
#include <boot/print.h>

#include <string.h>

/* Include the dirty tracking types and API */
#include <dirty_tracking.h>

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static int g_tests_passed;
static int g_tests_failed;

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        kprintf("  FAIL: %s\n", msg); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define TEST_ASSERT_EQ(actual, expected, msg) do { \
    if ((actual) != (expected)) { \
        kprintf("  FAIL: %s (got %lld, expected %lld)\n", \
                msg, (long long)(actual), (long long)(expected)); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define TEST_PASS(name) do { \
    kprintf("  PASS: %s\n", name); \
    g_tests_passed++; \
} while (0)

/* ===========================================================================
 * Test 1: Init/Cleanup Lifecycle
 * ===========================================================================
 */
static void test_init_cleanup(void)
{
    dirty_tracking_ctx_t *ctx;

    /* Init should return valid context */
    ctx = dirty_tracking_init(NULL, 1);
    TEST_ASSERT(ctx != NULL, "init returned NULL");

    /* Should be initialized but not enabled */
    TEST_ASSERT_EQ(dirty_tracking_is_enabled(ctx), false,
                   "should not be enabled after init");

    /* Total pages should be 0 with no slots */
    TEST_ASSERT_EQ(dirty_tracking_total_pages(ctx), 0,
                   "total pages should be 0");

    /* Cleanup should not crash */
    dirty_tracking_cleanup(ctx);

    TEST_PASS("init/cleanup lifecycle");
}

/* ===========================================================================
 * Test 2: Slot Registration
 * ===========================================================================
 */
static void test_slot_registration(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;

    ctx = dirty_tracking_init(NULL, 2);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* Add a 4MB slot (1024 pages) */
    ret = dirty_tracking_add_slot(ctx, 0, 0x100000, 4 * 1024 * 1024, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    /* Total pages should be 1024 */
    TEST_ASSERT_EQ(dirty_tracking_total_pages(ctx), 1024,
                   "total pages mismatch");

    /* Duplicate slot should fail */
    ret = dirty_tracking_add_slot(ctx, 0, 0x500000, 4096, NULL);
    TEST_ASSERT(ret != 0, "duplicate slot should fail");

    /* Remove slot */
    ret = dirty_tracking_remove_slot(ctx, 0);
    TEST_ASSERT_EQ(ret, 0, "remove_slot failed");

    /* Total pages back to 0 */
    TEST_ASSERT_EQ(dirty_tracking_total_pages(ctx), 0,
                   "total pages should be 0 after remove");

    /* Removing non-existent slot should fail */
    ret = dirty_tracking_remove_slot(ctx, 99);
    TEST_ASSERT(ret != 0, "remove non-existent slot should fail");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("slot registration");
}

/* ===========================================================================
 * Test 3: Enable/Disable Tracking
 * ===========================================================================
 */
static void test_enable_disable(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;

    ctx = dirty_tracking_init(NULL, 3);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* Enable without slots should fail */
    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT(ret != 0, "enable without slots should fail");

    /* Add slot and enable */
    ret = dirty_tracking_add_slot(ctx, 0, 0x100000, 4096 * 256, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");
    TEST_ASSERT_EQ(dirty_tracking_is_enabled(ctx), true,
                   "should be enabled");

    /* Double enable should return 0 (not error) */
    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "double enable should succeed");

    /* Disable */
    ret = dirty_tracking_disable(ctx);
    TEST_ASSERT_EQ(ret, 0, "disable failed");
    TEST_ASSERT_EQ(dirty_tracking_is_enabled(ctx), false,
                   "should be disabled");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("enable/disable tracking");
}

/* ===========================================================================
 * Test 4: Single Page Marking
 * ===========================================================================
 */
static void test_single_page_mark(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;

    ctx = dirty_tracking_init(NULL, 4);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* Slot at GPA 0x200000, 1MB (256 pages) */
    ret = dirty_tracking_add_slot(ctx, 0, 0x200000, 1024 * 1024, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Mark page 0 dirty (GPA 0x200000) */
    ret = dirty_tracking_mark_page(ctx, 0x200000);
    TEST_ASSERT_EQ(ret, 0, "mark_page failed");

    /* Mark page 5 dirty (GPA 0x205000) */
    ret = dirty_tracking_mark_page(ctx, 0x205000);
    TEST_ASSERT_EQ(ret, 0, "mark_page(5) failed");

    /* Mark page outside slot should fail */
    ret = dirty_tracking_mark_page(ctx, 0x100000);
    TEST_ASSERT(ret != 0, "mark outside slot should fail");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("single page marking");
}

/* ===========================================================================
 * Test 5: Dirty Count Accuracy
 * ===========================================================================
 */
static void test_dirty_count(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;
    int64_t count;

    ctx = dirty_tracking_init(NULL, 5);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* 256 pages at GPA 0x300000 */
    ret = dirty_tracking_add_slot(ctx, 0, 0x300000, 1024 * 1024, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Initially 0 dirty */
    count = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count, 0, "initial count should be 0");

    /* Mark 3 pages */
    dirty_tracking_mark_page(ctx, 0x300000);  /* page 0 */
    dirty_tracking_mark_page(ctx, 0x301000);  /* page 1 */
    dirty_tracking_mark_page(ctx, 0x30A000);  /* page 10 */

    count = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count, 3, "count should be 3");

    /* Marking same page again should not change count */
    dirty_tracking_mark_page(ctx, 0x300000);  /* page 0 again */
    count = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count, 3, "count should still be 3 after duplicate");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("dirty count accuracy");
}

/* ===========================================================================
 * Test 6: Bitmap Collect-and-Clear
 * ===========================================================================
 */
static void test_bitmap_collect_clear(void)
{
    dirty_tracking_ctx_t *ctx;
    dirty_bitmap_t output;
    int ret;
    int64_t dirty_count;

    ctx = dirty_tracking_init(NULL, 6);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* 64 pages at GPA 0x400000 (256KB) */
    ret = dirty_tracking_add_slot(ctx, 0, 0x400000, 64 * 4096, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Mark pages 0, 1, 63 */
    dirty_tracking_mark_page(ctx, 0x400000);            /* page 0 */
    dirty_tracking_mark_page(ctx, 0x401000);            /* page 1 */
    dirty_tracking_mark_page(ctx, 0x400000 + 63*4096);  /* page 63 */

    /* Allocate output bitmap manually */
    memset(&output, 0, sizeof(output));
    output.num_pages = 64;
    output.num_words = 1;  /* 64 pages = 1 uint64_t word */
    uint64_t output_bits = 0;
    output.bits = &output_bits;

    /* Collect bitmap */
    dirty_count = dirty_tracking_get_bitmap(ctx, 0, &output);
    TEST_ASSERT_EQ(dirty_count, 3, "should have 3 dirty pages");

    /* Verify specific bits: 0, 1, 63 */
    TEST_ASSERT(output_bits & (1ULL << 0), "bit 0 should be set");
    TEST_ASSERT(output_bits & (1ULL << 1), "bit 1 should be set");
    TEST_ASSERT(output_bits & (1ULL << 63), "bit 63 should be set");

    /* Source bitmap should be cleared after collect */
    int64_t count_after = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count_after, 0, "count should be 0 after collect");

    /* Second collect should return 0 dirty */
    output_bits = 0;
    dirty_count = dirty_tracking_get_bitmap(ctx, 0, &output);
    TEST_ASSERT_EQ(dirty_count, 0, "second collect should be 0");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("bitmap collect-and-clear");
}

/* ===========================================================================
 * Test 7: Range Marking
 * ===========================================================================
 */
static void test_range_marking(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;
    int64_t count;

    ctx = dirty_tracking_init(NULL, 7);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* 256 pages at GPA 0x500000 */
    ret = dirty_tracking_add_slot(ctx, 0, 0x500000, 256 * 4096, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Mark 4 pages (16KB) starting at page 10 */
    ret = dirty_tracking_mark_range(ctx, 0x50A000, 16384);
    TEST_ASSERT_EQ(ret, 0, "mark_range failed");

    count = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count, 4, "should have 4 dirty pages");

    /* Mark 0-byte range should be no-op */
    ret = dirty_tracking_mark_range(ctx, 0x500000, 0);
    TEST_ASSERT_EQ(ret, 0, "zero-range should succeed");

    count = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count, 4, "count should still be 4");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("range marking");
}

/* ===========================================================================
 * Test 8: Multiple Slots
 * ===========================================================================
 */
static void test_multiple_slots(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;
    int64_t count;

    ctx = dirty_tracking_init(NULL, 8);
    TEST_ASSERT(ctx != NULL, "init failed");

    /* Slot 0: 128 pages at GPA 0x600000 */
    ret = dirty_tracking_add_slot(ctx, 0, 0x600000, 128 * 4096, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot 0 failed");

    /* Slot 1: 64 pages at GPA 0x800000 */
    ret = dirty_tracking_add_slot(ctx, 1, 0x800000, 64 * 4096, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot 1 failed");

    /* Total should be 192 pages */
    TEST_ASSERT_EQ(dirty_tracking_total_pages(ctx), 192,
                   "total pages mismatch");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Mark pages in both slots */
    dirty_tracking_mark_page(ctx, 0x600000);  /* slot 0, page 0 */
    dirty_tracking_mark_page(ctx, 0x601000);  /* slot 0, page 1 */
    dirty_tracking_mark_page(ctx, 0x800000);  /* slot 1, page 0 */

    count = dirty_tracking_get_count(ctx);
    TEST_ASSERT_EQ(count, 3, "total dirty should be 3");

    /* Remove slot 0 */
    ret = dirty_tracking_remove_slot(ctx, 0);
    TEST_ASSERT_EQ(ret, 0, "remove_slot 0 failed");

    /* Marking in removed slot should fail */
    ret = dirty_tracking_mark_page(ctx, 0x600000);
    TEST_ASSERT(ret != 0, "mark in removed slot should fail");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("multiple slots");
}

/* ===========================================================================
 * Test 9: Statistics Tracking
 * ===========================================================================
 */
static void test_statistics(void)
{
    dirty_tracking_ctx_t *ctx;
    dirty_tracking_stats_t stats;
    dirty_bitmap_t output;
    uint64_t output_bits = 0;
    int ret;

    ctx = dirty_tracking_init(NULL, 9);
    TEST_ASSERT(ctx != NULL, "init failed");

    ret = dirty_tracking_add_slot(ctx, 0, 0x700000, 64 * 4096, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Initial stats should be zeroed */
    ret = dirty_tracking_get_stats(ctx, &stats);
    TEST_ASSERT_EQ(ret, 0, "get_stats failed");
    TEST_ASSERT_EQ(stats.total_collections, 0, "collections should be 0");
    TEST_ASSERT_EQ(stats.total_dirty_pages, 0, "dirty pages should be 0");

    /* Mark some pages and collect */
    dirty_tracking_mark_page(ctx, 0x700000);
    dirty_tracking_mark_page(ctx, 0x701000);

    memset(&output, 0, sizeof(output));
    output.num_pages = 64;
    output.num_words = 1;
    output.bits = &output_bits;

    dirty_tracking_get_bitmap(ctx, 0, &output);

    /* Check stats updated */
    ret = dirty_tracking_get_stats(ctx, &stats);
    TEST_ASSERT_EQ(ret, 0, "get_stats failed after collect");
    TEST_ASSERT_EQ(stats.total_collections, 1, "should have 1 collection");
    TEST_ASSERT_EQ(stats.total_dirty_pages, 2, "should have 2 total dirty");
    TEST_ASSERT_EQ(stats.current_dirty_count, 2,
                   "current dirty should be 2");

    /* Second collection with 1 page */
    dirty_tracking_mark_page(ctx, 0x703000);
    output_bits = 0;
    dirty_tracking_get_bitmap(ctx, 0, &output);

    ret = dirty_tracking_get_stats(ctx, &stats);
    TEST_ASSERT_EQ(ret, 0, "get_stats failed after second collect");
    TEST_ASSERT_EQ(stats.total_collections, 2, "should have 2 collections");
    TEST_ASSERT_EQ(stats.total_dirty_pages, 3, "total dirty should be 3");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("statistics tracking");
}

/* ===========================================================================
 * Test 10: Rate Tracking (basic)
 * ===========================================================================
 */
static void test_rate_tracking(void)
{
    dirty_tracking_ctx_t *ctx;
    int ret;

    ctx = dirty_tracking_init(NULL, 10);
    TEST_ASSERT(ctx != NULL, "init failed");

    ret = dirty_tracking_add_slot(ctx, 0, 0x900000, 64 * 4096, NULL);
    TEST_ASSERT_EQ(ret, 0, "add_slot failed");

    ret = dirty_tracking_enable(ctx);
    TEST_ASSERT_EQ(ret, 0, "enable failed");

    /* Rate should be 0 initially (time stub returns 0) */
    uint64_t rate = dirty_tracking_get_rate(ctx);
    TEST_ASSERT_EQ(rate, 0, "initial rate should be 0");

    /* Rate when disabled should be 0 */
    dirty_tracking_disable(ctx);
    rate = dirty_tracking_get_rate(ctx);
    TEST_ASSERT_EQ(rate, 0, "disabled rate should be 0");

    dirty_tracking_cleanup(ctx);
    TEST_PASS("rate tracking (basic)");
}

/* ===========================================================================
 * Public Entry Point
 * ===========================================================================
 */

int dirty_tracking_test(void)
{
    g_tests_passed = 0;
    g_tests_failed = 0;

    kprintf("\n=== Dirty Page Tracking Tests ===\n");

    test_init_cleanup();
    test_slot_registration();
    test_enable_disable();
    test_single_page_mark();
    test_dirty_count();
    test_bitmap_collect_clear();
    test_range_marking();
    test_multiple_slots();
    test_statistics();
    test_rate_tracking();

    kprintf("\n[DIRTY_TRACKING] Results: %d/%d PASSED",
            g_tests_passed, g_tests_passed + g_tests_failed);
    if (g_tests_failed > 0)
        kprintf(" (%d FAILED)", g_tests_failed);
    kprintf("\n");

    return g_tests_failed;
}
