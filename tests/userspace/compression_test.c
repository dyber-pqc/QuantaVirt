/* ===========================================================================
 * QuantaVirt Userspace Test — Migration Page Compression
 * File: tests/userspace/compression_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests LZ4 compression, zero-page detection, adaptive windowing,
 * compress/decompress page API, and statistics tracking.
 * ===========================================================================
 */

#include "compat.h"

/* Pull in compression.c directly to access static functions */
#include "../../migration/compression.c"

#include <assert.h>

static int passed = 0;

/* ===========================================================================
 * Tests — Zero Page Detection
 * ===========================================================================
 */

static void test_zero_page_all_zeros(void) {
    uint8_t page[COMPRESS_PAGE_SIZE];
    memset(page, 0, sizeof(page));

    assert(compress_is_zero_page(page) == true);

    passed++;
    printf("test_zero_page_all_zeros: PASSED\n");
}

static void test_zero_page_nonzero(void) {
    uint8_t page[COMPRESS_PAGE_SIZE];
    memset(page, 0xAA, sizeof(page));

    assert(compress_is_zero_page(page) == false);

    passed++;
    printf("test_zero_page_nonzero: PASSED\n");
}

static void test_zero_page_last_byte_nonzero(void) {
    uint8_t page[COMPRESS_PAGE_SIZE];
    memset(page, 0, sizeof(page));
    page[COMPRESS_PAGE_SIZE - 1] = 0x01;

    assert(compress_is_zero_page(page) == false);

    passed++;
    printf("test_zero_page_last_byte_nonzero: PASSED\n");
}

/* ===========================================================================
 * Tests — LZ4 Compress/Decompress
 * ===========================================================================
 */

static void test_lz4_roundtrip_compressible(void) {
    /* Highly compressible: repeated 16-byte pattern */
    uint8_t page[COMPRESS_PAGE_SIZE];
    for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++)
        page[i] = (uint8_t)(i % 16);

    compress_lz4_ctx_t lz4;
    memset(&lz4, 0, sizeof(lz4));

    uint8_t compressed[COMPRESS_MAX_OUTPUT_SIZE];
    int csize = lz4_compress_page(&lz4, page, COMPRESS_PAGE_SIZE,
                                   compressed, sizeof(compressed));

    assert(csize > 0);
    assert((uint32_t)csize < COMPRESS_PAGE_SIZE); /* Should compress well */

    uint8_t decompressed[COMPRESS_PAGE_SIZE];
    int dsize = lz4_decompress_page(compressed, (uint32_t)csize,
                                     decompressed, sizeof(decompressed));

    assert(dsize == COMPRESS_PAGE_SIZE);
    assert(memcmp(page, decompressed, COMPRESS_PAGE_SIZE) == 0);

    passed++;
    printf("test_lz4_roundtrip_compressible: PASSED\n");
}

static void test_lz4_roundtrip_random(void) {
    /* Pseudo-random data (still somewhat compressible due to LCG) */
    uint8_t page[COMPRESS_PAGE_SIZE];
    uint32_t seed = 12345;
    for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++) {
        seed = seed * 1103515245 + 12345;
        page[i] = (uint8_t)(seed >> 16);
    }

    compress_lz4_ctx_t lz4;
    memset(&lz4, 0, sizeof(lz4));

    uint8_t compressed[COMPRESS_MAX_OUTPUT_SIZE];
    int csize = lz4_compress_page(&lz4, page, COMPRESS_PAGE_SIZE,
                                   compressed, sizeof(compressed));

    /* May or may not compress smaller, but should produce valid output */
    if (csize > 0) {
        uint8_t decompressed[COMPRESS_PAGE_SIZE];
        int dsize = lz4_decompress_page(compressed, (uint32_t)csize,
                                         decompressed, sizeof(decompressed));
        assert(dsize == COMPRESS_PAGE_SIZE);
        assert(memcmp(page, decompressed, COMPRESS_PAGE_SIZE) == 0);
    }
    /* If csize < 0, compression failed (incompressible) - also valid */

    passed++;
    printf("test_lz4_roundtrip_random: PASSED\n");
}

static void test_lz4_roundtrip_small(void) {
    /* Small input: 64 bytes */
    uint8_t input[64];
    for (uint32_t i = 0; i < sizeof(input); i++)
        input[i] = (uint8_t)(i % 8);

    compress_lz4_ctx_t lz4;
    memset(&lz4, 0, sizeof(lz4));

    uint8_t compressed[256];
    int csize = lz4_compress_page(&lz4, input, sizeof(input),
                                   compressed, sizeof(compressed));

    assert(csize > 0);

    uint8_t decompressed[64];
    int dsize = lz4_decompress_page(compressed, (uint32_t)csize,
                                     decompressed, sizeof(decompressed));

    assert(dsize == (int)sizeof(input));
    assert(memcmp(input, decompressed, sizeof(input)) == 0);

    passed++;
    printf("test_lz4_roundtrip_small: PASSED\n");
}

static void test_lz4_decompress_invalid(void) {
    /* Garbage compressed data should fail */
    uint8_t garbage[32];
    memset(garbage, 0xFF, sizeof(garbage));

    uint8_t output[COMPRESS_PAGE_SIZE];
    int ret = lz4_decompress_page(garbage, sizeof(garbage),
                                   output, sizeof(output));

    /* Should return error (invalid literal/match data) */
    assert(ret < 0 || (uint32_t)ret != COMPRESS_PAGE_SIZE);

    passed++;
    printf("test_lz4_decompress_invalid: PASSED\n");
}

/* ===========================================================================
 * Tests — Public Compression API
 * ===========================================================================
 */

static void test_compress_pages_zero_page(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);

    uint8_t page[COMPRESS_PAGE_SIZE];
    memset(page, 0, sizeof(page));

    const void *pages[1] = { page };
    compress_page_result_t results[1];
    uint8_t output_buf[COMPRESS_MAX_OUTPUT_SIZE];

    int64_t total = compress_pages(ctx, pages, 1, results,
                                    output_buf, sizeof(output_buf));

    assert(total >= 0);
    assert(results[0].flags == COMPRESS_FLAG_ZERO_PAGE);
    assert(results[0].is_zero == true);
    assert(results[0].compressed_size == 0);

    compress_stats_t stats;
    compression_get_stats(ctx, &stats);
    assert(stats.pages_zero == 1);
    assert(stats.pages_processed == 1);

    compression_cleanup(ctx);
    passed++;
    printf("test_compress_pages_zero_page: PASSED\n");
}

static void test_compress_pages_compressible(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);

    /* Disable adaptive so we get COMPRESSED flag */
    compression_set_adaptive(ctx, false, 0.9);

    uint8_t page[COMPRESS_PAGE_SIZE];
    /* Highly compressible repeated pattern */
    for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++)
        page[i] = (uint8_t)(i % 16);

    const void *pages[1] = { page };
    compress_page_result_t results[1];
    uint8_t output_buf[COMPRESS_MAX_OUTPUT_SIZE];

    int64_t total = compress_pages(ctx, pages, 1, results,
                                    output_buf, sizeof(output_buf));

    assert(total > 0);
    assert(results[0].flags == COMPRESS_FLAG_COMPRESSED);
    assert(results[0].is_zero == false);
    assert(results[0].compressed_size < COMPRESS_PAGE_SIZE);

    compress_stats_t stats;
    compression_get_stats(ctx, &stats);
    assert(stats.pages_compressed == 1);

    compression_cleanup(ctx);
    passed++;
    printf("test_compress_pages_compressible: PASSED\n");
}

static void test_compress_pages_null_page(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);

    /* NULL page pointer treated as zero page */
    const void *pages[1] = { NULL };
    compress_page_result_t results[1];
    uint8_t output_buf[COMPRESS_MAX_OUTPUT_SIZE];

    int64_t total = compress_pages(ctx, pages, 1, results,
                                    output_buf, sizeof(output_buf));

    assert(total >= 0);
    assert(results[0].flags == COMPRESS_FLAG_ZERO_PAGE);
    assert(results[0].is_zero == true);

    compression_cleanup(ctx);
    passed++;
    printf("test_compress_pages_null_page: PASSED\n");
}

/* ===========================================================================
 * Tests — Adaptive Compression
 * ===========================================================================
 */

static void test_adaptive_skip_after_poor_ratio(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);
    compression_set_adaptive(ctx, true, 0.90);

    /* Feed 64 pages (one full window) of incompressible random data */
    uint8_t pages_data[COMPRESS_ADAPTIVE_WINDOW][COMPRESS_PAGE_SIZE];
    const void *page_ptrs[COMPRESS_ADAPTIVE_WINDOW];
    uint32_t seed = 99999;
    for (uint32_t p = 0; p < COMPRESS_ADAPTIVE_WINDOW; p++) {
        for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++) {
            seed = seed * 1103515245 + 12345;
            pages_data[p][i] = (uint8_t)((seed >> 16) ^ (seed >> 8));
        }
        page_ptrs[p] = pages_data[p];
    }

    compress_page_result_t results[COMPRESS_ADAPTIVE_WINDOW];
    uint8_t *output_buf = calloc(1, COMPRESS_ADAPTIVE_WINDOW * COMPRESS_MAX_OUTPUT_SIZE);
    assert(output_buf != NULL);

    int64_t total = compress_pages(ctx, page_ptrs, COMPRESS_ADAPTIVE_WINDOW,
                                    results, output_buf,
                                    COMPRESS_ADAPTIVE_WINDOW * COMPRESS_MAX_OUTPUT_SIZE);
    assert(total > 0);

    /* After a full window of poor-ratio pages, adaptive should skip */
    assert(ctx->adaptive.skip_compression == true);

    free(output_buf);
    compression_cleanup(ctx);
    passed++;
    printf("test_adaptive_skip_after_poor_ratio: PASSED\n");
}

static void test_adaptive_compress_after_good_ratio(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);
    compression_set_adaptive(ctx, true, 0.90);

    /* Feed 64 pages of highly compressible data */
    uint8_t pages_data[COMPRESS_ADAPTIVE_WINDOW][COMPRESS_PAGE_SIZE];
    const void *page_ptrs[COMPRESS_ADAPTIVE_WINDOW];
    for (uint32_t p = 0; p < COMPRESS_ADAPTIVE_WINDOW; p++) {
        /* Very compressible: repeated 4-byte pattern */
        for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++)
            pages_data[p][i] = (uint8_t)(i % 4);
        page_ptrs[p] = pages_data[p];
    }

    compress_page_result_t results[COMPRESS_ADAPTIVE_WINDOW];
    uint8_t *output_buf = calloc(1, COMPRESS_ADAPTIVE_WINDOW * COMPRESS_MAX_OUTPUT_SIZE);
    assert(output_buf != NULL);

    int64_t total = compress_pages(ctx, page_ptrs, COMPRESS_ADAPTIVE_WINDOW,
                                    results, output_buf,
                                    COMPRESS_ADAPTIVE_WINDOW * COMPRESS_MAX_OUTPUT_SIZE);
    assert(total > 0);

    /* After good compression window, should NOT skip */
    assert(ctx->adaptive.skip_compression == false);

    free(output_buf);
    compression_cleanup(ctx);
    passed++;
    printf("test_adaptive_compress_after_good_ratio: PASSED\n");
}

/* ===========================================================================
 * Tests — Decompression API
 * ===========================================================================
 */

static void test_decompress_zero_page(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);

    uint8_t output[COMPRESS_PAGE_SIZE];
    memset(output, 0xFF, sizeof(output));

    uint8_t *output_pages[1] = { output };
    const uint8_t *compressed[1] = { NULL };
    uint32_t sizes[1] = { 0 };
    uint8_t flags[1] = { COMPRESS_FLAG_ZERO_PAGE };

    int ret = decompress_pages(ctx, compressed, sizes, flags, 1, output_pages);
    assert(ret == 1);

    /* Verify all zeros */
    uint8_t expected[COMPRESS_PAGE_SIZE];
    memset(expected, 0, sizeof(expected));
    assert(memcmp(output, expected, COMPRESS_PAGE_SIZE) == 0);

    compression_cleanup(ctx);
    passed++;
    printf("test_decompress_zero_page: PASSED\n");
}

static void test_decompress_raw_page(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);

    uint8_t raw_page[COMPRESS_PAGE_SIZE];
    for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++)
        raw_page[i] = (uint8_t)(i & 0xFF);

    uint8_t output[COMPRESS_PAGE_SIZE];
    memset(output, 0, sizeof(output));

    uint8_t *output_pages[1] = { output };
    const uint8_t *compressed[1] = { raw_page };
    uint32_t sizes[1] = { COMPRESS_PAGE_SIZE };
    uint8_t flags[1] = { COMPRESS_FLAG_RAW };

    int ret = decompress_pages(ctx, compressed, sizes, flags, 1, output_pages);
    assert(ret == 1);
    assert(memcmp(output, raw_page, COMPRESS_PAGE_SIZE) == 0);

    compression_cleanup(ctx);
    passed++;
    printf("test_decompress_raw_page: PASSED\n");
}

static void test_decompress_compressed_roundtrip(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);
    compression_set_adaptive(ctx, false, 0.9);

    /* Compress a page */
    uint8_t page[COMPRESS_PAGE_SIZE];
    for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++)
        page[i] = (uint8_t)(i % 16);

    const void *pages[1] = { page };
    compress_page_result_t results[1];
    uint8_t output_buf[COMPRESS_MAX_OUTPUT_SIZE];

    int64_t total = compress_pages(ctx, pages, 1, results,
                                    output_buf, sizeof(output_buf));
    assert(total > 0);
    assert(results[0].flags == COMPRESS_FLAG_COMPRESSED);

    /* Now decompress */
    uint8_t decompressed[COMPRESS_PAGE_SIZE];
    memset(decompressed, 0, sizeof(decompressed));

    uint8_t *output_pages[1] = { decompressed };
    const uint8_t *compressed[1] = { results[0].data };
    uint32_t sizes[1] = { results[0].compressed_size };
    uint8_t flags[1] = { results[0].flags };

    int ret = decompress_pages(ctx, compressed, sizes, flags, 1, output_pages);
    assert(ret == 1);
    assert(memcmp(decompressed, page, COMPRESS_PAGE_SIZE) == 0);

    compression_cleanup(ctx);
    passed++;
    printf("test_decompress_compressed_roundtrip: PASSED\n");
}

/* ===========================================================================
 * Tests — Statistics
 * ===========================================================================
 */

static void test_stats_tracking(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);
    compression_set_adaptive(ctx, false, 0.9);

    /* Compress a mix: 1 zero page, 1 compressible page */
    uint8_t zero_page[COMPRESS_PAGE_SIZE];
    memset(zero_page, 0, sizeof(zero_page));

    uint8_t data_page[COMPRESS_PAGE_SIZE];
    for (uint32_t i = 0; i < COMPRESS_PAGE_SIZE; i++)
        data_page[i] = (uint8_t)(i % 16);

    const void *pages[2] = { zero_page, data_page };
    compress_page_result_t results[2];
    uint8_t output_buf[2 * COMPRESS_MAX_OUTPUT_SIZE];

    int64_t total = compress_pages(ctx, pages, 2, results,
                                    output_buf, sizeof(output_buf));
    assert(total > 0);

    compress_stats_t stats;
    int ret = compression_get_stats(ctx, &stats);
    assert(ret == 0);
    assert(stats.pages_processed == 2);
    assert(stats.pages_zero == 1);
    assert(stats.pages_compressed >= 1);
    assert(stats.bytes_input == 2 * COMPRESS_PAGE_SIZE);
    assert(stats.bytes_output > 0);
    assert(stats.overall_ratio > 0.0);

    /* Reset and verify */
    compression_reset_stats(ctx);
    compression_get_stats(ctx, &stats);
    assert(stats.pages_processed == 0);
    assert(stats.pages_zero == 0);
    assert(stats.bytes_input == 0);

    compression_cleanup(ctx);
    passed++;
    printf("test_stats_tracking: PASSED\n");
}

static void test_config_zero_detect_toggle(void) {
    compress_ctx_t *ctx = compression_init(1);
    assert(ctx != NULL);

    /* Disable zero detection */
    compression_set_zero_detect(ctx, false);

    uint8_t zero_page[COMPRESS_PAGE_SIZE];
    memset(zero_page, 0, sizeof(zero_page));

    const void *pages[1] = { zero_page };
    compress_page_result_t results[1];
    uint8_t output_buf[COMPRESS_MAX_OUTPUT_SIZE];

    int64_t total = compress_pages(ctx, pages, 1, results,
                                    output_buf, sizeof(output_buf));
    assert(total >= 0);

    /* With zero detection off, zero pages are compressed or sent raw */
    assert(results[0].flags != COMPRESS_FLAG_ZERO_PAGE);

    compression_cleanup(ctx);
    passed++;
    printf("test_config_zero_detect_toggle: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== Compression Tests ===\n");

    /* Zero page detection */
    test_zero_page_all_zeros();
    test_zero_page_nonzero();
    test_zero_page_last_byte_nonzero();

    /* LZ4 compress/decompress */
    test_lz4_roundtrip_compressible();
    test_lz4_roundtrip_random();
    test_lz4_roundtrip_small();
    test_lz4_decompress_invalid();

    /* Public compress API */
    test_compress_pages_zero_page();
    test_compress_pages_compressible();
    test_compress_pages_null_page();

    /* Adaptive compression */
    test_adaptive_skip_after_poor_ratio();
    test_adaptive_compress_after_good_ratio();

    /* Decompress API */
    test_decompress_zero_page();
    test_decompress_raw_page();
    test_decompress_compressed_roundtrip();

    /* Stats and config */
    test_stats_tracking();
    test_config_zero_detect_toggle();

    printf("\nCompression: %d/%d PASSED\n", passed, passed);
    return 0;
}
