/* ===========================================================================
 * QuantaVirt Hypervisor - Migration Page Compression
 * File: migration/compression.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Memory page compression for efficient migration data transfer.
 *
 * Uses LZ4 fast compression to reduce the volume of page data sent
 * during live migration. Includes zero-page detection (all-zero pages
 * are encoded as a marker without data) and adaptive compression
 * (skips compression if the ratio is poor, saving CPU time).
 *
 * Features:
 * - LZ4 fast compression / decompression
 * - Zero page detection and encoding
 * - Adaptive compression (skip if ratio > threshold)
 * - Per-thread compression contexts
 * - Compression statistics and ratio tracking
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define COMPRESS_PAGE_SIZE              4096
#define COMPRESS_MAX_OUTPUT_SIZE        (COMPRESS_PAGE_SIZE + 256)
#define COMPRESS_ZERO_CHECK_WORDS       8
#define COMPRESS_ADAPTIVE_THRESHOLD     0.90    /* Skip if ratio > 90% */
#define COMPRESS_ADAPTIVE_WINDOW        64      /* Pages per window */
#define COMPRESS_MAX_THREADS            16
#define COMPRESS_LZ4_HASH_LOG           12
#define COMPRESS_LZ4_HASH_SIZE          (1 << COMPRESS_LZ4_HASH_LOG)
#define COMPRESS_LZ4_MIN_MATCH          4
#define COMPRESS_LZ4_SKIP_TRIGGER       6

/* Compression flags for page encoding */
#define COMPRESS_FLAG_NONE              0x00
#define COMPRESS_FLAG_COMPRESSED        0x01
#define COMPRESS_FLAG_ZERO_PAGE         0x02
#define COMPRESS_FLAG_RAW               0x04

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Per-page compression result
 */
typedef struct {
    uint8_t     *data;              /* Output data pointer */
    uint32_t    original_size;
    uint32_t    compressed_size;
    uint8_t     flags;
    bool        is_zero;
} compress_page_result_t;

/**
 * Compression statistics
 */
typedef struct {
    uint64_t    pages_processed;
    uint64_t    pages_compressed;
    uint64_t    pages_zero;
    uint64_t    pages_raw;          /* Sent uncompressed (poor ratio) */
    uint64_t    bytes_input;
    uint64_t    bytes_output;
    double      overall_ratio;      /* compressed / original */
    double      current_ratio;      /* Current window ratio */
    uint64_t    decompress_count;
    uint64_t    decompress_errors;
} compress_stats_t;

/**
 * LZ4 compression context (per-thread)
 */
typedef struct {
    uint16_t    hash_table[COMPRESS_LZ4_HASH_SIZE];
    uint8_t     output_buf[COMPRESS_MAX_OUTPUT_SIZE];
    bool        in_use;
} compress_lz4_ctx_t;

/**
 * Adaptive compression state
 */
typedef struct {
    uint32_t    window_pages;       /* Pages in current window */
    uint64_t    window_input;       /* Input bytes this window */
    uint64_t    window_output;      /* Output bytes this window */
    double      window_ratio;       /* Current window ratio */
    bool        skip_compression;   /* Skip for this window */
} compress_adaptive_t;

/**
 * Compression context
 */
typedef struct {
    /* Per-thread LZ4 contexts */
    compress_lz4_ctx_t  threads[COMPRESS_MAX_THREADS];
    uint32_t            num_threads;

    /* Adaptive compression */
    compress_adaptive_t adaptive;

    /* Configuration */
    bool                zero_detection;
    bool                adaptive_enabled;
    double              adaptive_threshold;

    /* Statistics */
    compress_stats_t    stats;

    bool                initialized;
} compress_ctx_t;

/* ===========================================================================
 * Zero Page Detection
 * ===========================================================================
 */

/**
 * Fast check if a page is all zeros
 */
static bool compress_is_zero_page(const void *page)
{
    const uint64_t *p = (const uint64_t *)page;
    uint32_t words = COMPRESS_PAGE_SIZE / sizeof(uint64_t);

    /* Quick check of first few words */
    for (uint32_t i = 0; i < COMPRESS_ZERO_CHECK_WORDS && i < words; i++) {
        if (p[i] != 0)
            return false;
    }

    /* Full scan */
    for (uint32_t i = COMPRESS_ZERO_CHECK_WORDS; i < words; i++) {
        if (p[i] != 0)
            return false;
    }

    return true;
}

/* ===========================================================================
 * LZ4 Compression (Simplified Implementation)
 * ===========================================================================
 */

/**
 * LZ4 hash function for match finding
 */
static uint32_t lz4_hash(uint32_t value)
{
    return (value * 2654435761U) >> (32 - COMPRESS_LZ4_HASH_LOG);
}

/**
 * Read a 32-bit value from a potentially unaligned address
 */
static uint32_t lz4_read32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/**
 * Compress a single page using LZ4-like algorithm
 *
 * This is a simplified LZ4 implementation suitable for page-sized
 * inputs. The output format is:
 *   [token:1] [literal_len_ext:0+] [literals:N] [offset:2] [match_len_ext:0+]
 *
 * @param lz4_ctx       LZ4 context with hash table
 * @param input         Input page data
 * @param input_size    Input size (typically 4096)
 * @param output        Output buffer
 * @param max_output    Maximum output size
 * @return              Compressed size, or negative if compression failed
 */
static int lz4_compress_page(compress_lz4_ctx_t *lz4_ctx,
                             const uint8_t *input, uint32_t input_size,
                             uint8_t *output, uint32_t max_output)
{
    const uint8_t *ip = input;
    const uint8_t *ip_end = input + input_size;
    const uint8_t *ip_limit = ip_end - COMPRESS_LZ4_MIN_MATCH;
    uint8_t *op = output;
    uint8_t *op_end = output + max_output;
    const uint8_t *anchor = ip;
    uint32_t step = 1;
    uint32_t search_count = 0;

    if (input_size == 0 || !lz4_ctx || !input || !output)
        return -EINVAL;

    /* Clear hash table */
    for (uint32_t i = 0; i < COMPRESS_LZ4_HASH_SIZE; i++)
        lz4_ctx->hash_table[i] = 0;

    ip++;  /* Skip first byte */

    while (ip < ip_limit) {
        const uint8_t *match_ref;
        uint32_t h;
        uint32_t match_len;
        uint32_t literal_len;
        uint32_t offset;

        /* Hash current position and find match */
        h = lz4_hash(lz4_read32(ip));
        match_ref = input + lz4_ctx->hash_table[h];
        lz4_ctx->hash_table[h] = (uint16_t)(ip - input);

        /* Check if match is valid */
        if (match_ref < input ||
            ip - match_ref > 65535 ||
            lz4_read32(match_ref) != lz4_read32(ip)) {
            search_count++;
            step = (search_count >> COMPRESS_LZ4_SKIP_TRIGGER) + 1;
            ip += step;
            continue;
        }

        search_count = 0;
        step = 1;

        /* Found a match - encode literals + match */
        literal_len = (uint32_t)(ip - anchor);
        offset = (uint32_t)(ip - match_ref);

        /* Count match length */
        match_len = COMPRESS_LZ4_MIN_MATCH;
        while (ip + match_len < ip_end &&
               match_ref[match_len] == ip[match_len]) {
            match_len++;
        }

        /* Encode token */
        if (op >= op_end)
            return -ENOSPC;

        uint8_t *token_pos = op++;
        uint8_t token;

        /* Literal length in token */
        if (literal_len >= 15) {
            token = 0xF0;
            uint32_t remaining = literal_len - 15;
            while (remaining >= 255) {
                if (op >= op_end) return -ENOSPC;
                *op++ = 255;
                remaining -= 255;
            }
            if (op >= op_end) return -ENOSPC;
            *op++ = (uint8_t)remaining;
        } else {
            token = (uint8_t)(literal_len << 4);
        }

        /* Copy literals */
        if (op + literal_len > op_end)
            return -ENOSPC;
        for (uint32_t i = 0; i < literal_len; i++)
            op[i] = anchor[i];
        op += literal_len;

        /* Encode offset (little-endian 16-bit) */
        if (op + 2 > op_end)
            return -ENOSPC;
        *op++ = (uint8_t)(offset & 0xFF);
        *op++ = (uint8_t)(offset >> 8);

        /* Match length in token */
        uint32_t ml = match_len - COMPRESS_LZ4_MIN_MATCH;
        if (ml >= 15) {
            token |= 0x0F;
            uint32_t remaining = ml - 15;
            while (remaining >= 255) {
                if (op >= op_end) return -ENOSPC;
                *op++ = 255;
                remaining -= 255;
            }
            if (op >= op_end) return -ENOSPC;
            *op++ = (uint8_t)remaining;
        } else {
            token |= (uint8_t)ml;
        }

        *token_pos = token;

        /* Advance past match */
        ip += match_len;
        anchor = ip;
    }

    /* Encode remaining literals (last literals) */
    {
        uint32_t last_literals = (uint32_t)(ip_end - anchor);

        if (op >= op_end)
            return -ENOSPC;

        uint8_t *token_pos = op++;

        if (last_literals >= 15) {
            *token_pos = 0xF0;
            uint32_t remaining = last_literals - 15;
            while (remaining >= 255) {
                if (op >= op_end) return -ENOSPC;
                *op++ = 255;
                remaining -= 255;
            }
            if (op >= op_end) return -ENOSPC;
            *op++ = (uint8_t)remaining;
        } else {
            *token_pos = (uint8_t)(last_literals << 4);
        }

        if (op + last_literals > op_end)
            return -ENOSPC;
        for (uint32_t i = 0; i < last_literals; i++)
            op[i] = anchor[i];
        op += last_literals;
    }

    return (int)(op - output);
}

/**
 * Decompress a single LZ4-compressed page
 *
 * @param input         Compressed data
 * @param input_size    Compressed data size
 * @param output        Output buffer
 * @param max_output    Maximum output size
 * @return              Decompressed size, or negative on error
 */
static int lz4_decompress_page(const uint8_t *input, uint32_t input_size,
                               uint8_t *output, uint32_t max_output)
{
    const uint8_t *ip = input;
    const uint8_t *ip_end = input + input_size;
    uint8_t *op = output;
    uint8_t *op_end = output + max_output;

    if (!input || !output || input_size == 0)
        return -EINVAL;

    while (ip < ip_end) {
        uint8_t token = *ip++;
        uint32_t literal_len = (token >> 4) & 0x0F;
        uint32_t match_len;
        uint16_t offset;

        /* Extended literal length */
        if (literal_len == 15) {
            while (ip < ip_end) {
                uint8_t ext = *ip++;
                literal_len += ext;
                if (ext < 255) break;
            }
        }

        /* Copy literals */
        if (ip + literal_len > ip_end || op + literal_len > op_end)
            return -EINVAL;
        for (uint32_t i = 0; i < literal_len; i++)
            op[i] = ip[i];
        ip += literal_len;
        op += literal_len;

        /* Check for end of input (last sequence has no match) */
        if (ip >= ip_end)
            break;

        /* Read offset */
        if (ip + 2 > ip_end)
            return -EINVAL;
        offset = (uint16_t)ip[0] | ((uint16_t)ip[1] << 8);
        ip += 2;

        if (offset == 0)
            return -EINVAL;

        /* Match length */
        match_len = (token & 0x0F) + COMPRESS_LZ4_MIN_MATCH;
        if ((token & 0x0F) == 15) {
            while (ip < ip_end) {
                uint8_t ext = *ip++;
                match_len += ext;
                if (ext < 255) break;
            }
        }

        /* Copy match */
        uint8_t *match_src = op - offset;
        if (match_src < output || op + match_len > op_end)
            return -EINVAL;

        for (uint32_t i = 0; i < match_len; i++)
            op[i] = match_src[i];
        op += match_len;
    }

    return (int)(op - output);
}

/* ===========================================================================
 * Adaptive Compression
 * ===========================================================================
 */

/**
 * Update adaptive compression window
 */
static void compress_adaptive_update(compress_adaptive_t *adaptive,
                                     uint32_t input_bytes,
                                     uint32_t output_bytes)
{
    if (!adaptive)
        return;

    adaptive->window_pages++;
    adaptive->window_input += input_bytes;
    adaptive->window_output += output_bytes;

    if (adaptive->window_pages >= COMPRESS_ADAPTIVE_WINDOW) {
        if (adaptive->window_input > 0) {
            adaptive->window_ratio =
                (double)adaptive->window_output /
                (double)adaptive->window_input;
        }

        /* If compression ratio is poor, skip next window */
        adaptive->skip_compression =
            (adaptive->window_ratio > COMPRESS_ADAPTIVE_THRESHOLD);

        if (adaptive->skip_compression) {
            pr_debug("compression: adaptive skip enabled "
                     "(ratio=%.2f%%)\n",
                     adaptive->window_ratio * 100.0);
        }

        /* Reset window */
        adaptive->window_pages = 0;
        adaptive->window_input = 0;
        adaptive->window_output = 0;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize the compression subsystem
 *
 * @param num_threads   Number of compression threads (1 to MAX_THREADS)
 * @return              Allocated context, or NULL on failure
 */
compress_ctx_t *compression_init(uint32_t num_threads)
{
    compress_ctx_t *ctx;

    if (num_threads == 0)
        num_threads = 1;
    if (num_threads > COMPRESS_MAX_THREADS)
        num_threads = COMPRESS_MAX_THREADS;

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("compression: failed to allocate context\n");
        return NULL;
    }

    ctx->num_threads = num_threads;

    /* Initialize per-thread contexts */
    for (uint32_t i = 0; i < num_threads; i++) {
        ctx->threads[i].in_use = false;
    }

    /* Configuration defaults */
    ctx->zero_detection = true;
    ctx->adaptive_enabled = true;
    ctx->adaptive_threshold = COMPRESS_ADAPTIVE_THRESHOLD;
    ctx->adaptive.skip_compression = false;
    ctx->adaptive.window_pages = 0;
    ctx->adaptive.window_input = 0;
    ctx->adaptive.window_output = 0;

    ctx->initialized = true;

    pr_info("compression: initialized with %u thread(s), "
            "adaptive=%s, zero_detect=%s\n",
            num_threads,
            ctx->adaptive_enabled ? "yes" : "no",
            ctx->zero_detection ? "yes" : "no");

    return ctx;
}

/**
 * Clean up compression subsystem
 *
 * @param ctx   Compression context
 */
void compression_cleanup(compress_ctx_t *ctx)
{
    if (!ctx)
        return;

    ctx->initialized = false;
    kfree(ctx);

    pr_debug("compression: cleaned up\n");
}

/**
 * Compress a batch of memory pages
 *
 * Processes each page: detects zero pages, applies LZ4 compression,
 * and returns results with compression metadata.
 *
 * @param ctx           Compression context
 * @param pages         Array of page data pointers
 * @param num_pages     Number of pages to compress
 * @param results       Output array of compression results
 * @param output_buf    Buffer for compressed data
 * @param output_size   Size of output buffer
 * @return              Total compressed bytes, or negative errno
 */
int64_t compress_pages(compress_ctx_t *ctx,
                       const void **pages, uint32_t num_pages,
                       compress_page_result_t *results,
                       uint8_t *output_buf, uint64_t output_size)
{
    uint64_t total_output = 0;
    uint8_t *out_ptr;
    compress_lz4_ctx_t *lz4;

    if (!ctx || !ctx->initialized || !pages || !results || !output_buf)
        return -EINVAL;

    if (num_pages == 0)
        return 0;

    /* Acquire a thread context */
    lz4 = NULL;
    for (uint32_t i = 0; i < ctx->num_threads; i++) {
        if (!ctx->threads[i].in_use) {
            ctx->threads[i].in_use = true;
            lz4 = &ctx->threads[i];
            break;
        }
    }

    if (!lz4) {
        pr_warn("compression: no free thread context\n");
        return -EBUSY;
    }

    out_ptr = output_buf;

    for (uint32_t i = 0; i < num_pages; i++) {
        const void *page = pages[i];
        compress_page_result_t *result = &results[i];

        result->original_size = COMPRESS_PAGE_SIZE;

        if (!page) {
            result->data = NULL;
            result->compressed_size = 0;
            result->flags = COMPRESS_FLAG_ZERO_PAGE;
            result->is_zero = true;
            ctx->stats.pages_zero++;
            ctx->stats.pages_processed++;
            continue;
        }

        /* Zero page detection */
        if (ctx->zero_detection && compress_is_zero_page(page)) {
            result->data = NULL;
            result->compressed_size = 0;
            result->flags = COMPRESS_FLAG_ZERO_PAGE;
            result->is_zero = true;
            ctx->stats.pages_zero++;
            ctx->stats.pages_processed++;
            continue;
        }

        result->is_zero = false;

        /* Check adaptive: should we skip compression? */
        if (ctx->adaptive_enabled && ctx->adaptive.skip_compression) {
            /* Send raw */
            if (out_ptr + COMPRESS_PAGE_SIZE > output_buf + output_size) {
                lz4->in_use = false;
                return -ENOSPC;
            }

            const uint8_t *src = (const uint8_t *)page;
            for (uint32_t j = 0; j < COMPRESS_PAGE_SIZE; j++)
                out_ptr[j] = src[j];

            result->data = out_ptr;
            result->compressed_size = COMPRESS_PAGE_SIZE;
            result->flags = COMPRESS_FLAG_RAW;
            out_ptr += COMPRESS_PAGE_SIZE;
            total_output += COMPRESS_PAGE_SIZE;

            ctx->stats.pages_raw++;
            ctx->stats.pages_processed++;

            compress_adaptive_update(&ctx->adaptive,
                                     COMPRESS_PAGE_SIZE,
                                     COMPRESS_PAGE_SIZE);
            continue;
        }

        /* Attempt LZ4 compression */
        int compressed_size = lz4_compress_page(
            lz4,
            (const uint8_t *)page, COMPRESS_PAGE_SIZE,
            out_ptr,
            (uint32_t)(output_buf + output_size - out_ptr));

        if (compressed_size > 0 &&
            (uint32_t)compressed_size < COMPRESS_PAGE_SIZE) {
            /* Compression successful and smaller */
            result->data = out_ptr;
            result->compressed_size = (uint32_t)compressed_size;
            result->flags = COMPRESS_FLAG_COMPRESSED;
            out_ptr += compressed_size;
            total_output += compressed_size;

            ctx->stats.pages_compressed++;

            if (ctx->adaptive_enabled) {
                compress_adaptive_update(&ctx->adaptive,
                                         COMPRESS_PAGE_SIZE,
                                         (uint32_t)compressed_size);
            }
        } else {
            /* Compression failed or result larger: send raw */
            if (out_ptr + COMPRESS_PAGE_SIZE >
                output_buf + output_size) {
                lz4->in_use = false;
                return -ENOSPC;
            }

            const uint8_t *src = (const uint8_t *)page;
            for (uint32_t j = 0; j < COMPRESS_PAGE_SIZE; j++)
                out_ptr[j] = src[j];

            result->data = out_ptr;
            result->compressed_size = COMPRESS_PAGE_SIZE;
            result->flags = COMPRESS_FLAG_RAW;
            out_ptr += COMPRESS_PAGE_SIZE;
            total_output += COMPRESS_PAGE_SIZE;

            ctx->stats.pages_raw++;

            if (ctx->adaptive_enabled) {
                compress_adaptive_update(&ctx->adaptive,
                                         COMPRESS_PAGE_SIZE,
                                         COMPRESS_PAGE_SIZE);
            }
        }

        ctx->stats.pages_processed++;
    }

    /* Update cumulative stats */
    ctx->stats.bytes_input += (uint64_t)num_pages * COMPRESS_PAGE_SIZE;
    ctx->stats.bytes_output += total_output;

    if (ctx->stats.bytes_input > 0) {
        ctx->stats.overall_ratio =
            (double)ctx->stats.bytes_output /
            (double)ctx->stats.bytes_input;
    }

    /* Release thread context */
    lz4->in_use = false;

    pr_debug("compression: compressed %u pages -> %llu bytes "
             "(ratio=%.2f%%)\n",
             num_pages, (unsigned long long)total_output,
             (total_output * 100.0) / (num_pages * COMPRESS_PAGE_SIZE));

    return (int64_t)total_output;
}

/**
 * Decompress received pages
 *
 * @param ctx               Compression context
 * @param compressed_data   Array of compressed page data
 * @param compressed_sizes  Array of compressed sizes
 * @param flags             Array of compression flags per page
 * @param num_pages         Number of pages to decompress
 * @param output_pages      Array of output page buffers (PAGE_SIZE each)
 * @return                  Number of pages decompressed, or negative errno
 */
int decompress_pages(compress_ctx_t *ctx,
                     const uint8_t **compressed_data,
                     const uint32_t *compressed_sizes,
                     const uint8_t *flags,
                     uint32_t num_pages,
                     uint8_t **output_pages)
{
    uint32_t decompressed = 0;

    if (!ctx || !ctx->initialized || !compressed_data ||
        !compressed_sizes || !flags || !output_pages)
        return -EINVAL;

    for (uint32_t i = 0; i < num_pages; i++) {
        uint8_t *output = output_pages[i];

        if (!output)
            continue;

        if (flags[i] & COMPRESS_FLAG_ZERO_PAGE) {
            /* Zero page: fill with zeros */
            for (uint32_t j = 0; j < COMPRESS_PAGE_SIZE; j++)
                output[j] = 0;
            decompressed++;
            continue;
        }

        if (flags[i] & COMPRESS_FLAG_RAW) {
            /* Raw page: copy directly */
            if (!compressed_data[i] ||
                compressed_sizes[i] != COMPRESS_PAGE_SIZE) {
                pr_err("compression: invalid raw page %u\n", i);
                ctx->stats.decompress_errors++;
                continue;
            }

            for (uint32_t j = 0; j < COMPRESS_PAGE_SIZE; j++)
                output[j] = compressed_data[i][j];
            decompressed++;
            continue;
        }

        if (flags[i] & COMPRESS_FLAG_COMPRESSED) {
            /* LZ4 compressed: decompress */
            if (!compressed_data[i] || compressed_sizes[i] == 0) {
                pr_err("compression: invalid compressed page %u\n", i);
                ctx->stats.decompress_errors++;
                continue;
            }

            int ret = lz4_decompress_page(
                compressed_data[i], compressed_sizes[i],
                output, COMPRESS_PAGE_SIZE);

            if (ret < 0 || (uint32_t)ret != COMPRESS_PAGE_SIZE) {
                pr_err("compression: decompression failed for "
                       "page %u: %d\n", i, ret);
                ctx->stats.decompress_errors++;
                continue;
            }

            decompressed++;
        }
    }

    ctx->stats.decompress_count += decompressed;

    pr_debug("compression: decompressed %u/%u pages\n",
             decompressed, num_pages);

    return (int)decompressed;
}

/**
 * Get compression statistics
 *
 * @param ctx       Compression context
 * @param stats     Output statistics
 * @return          0 on success
 */
int compression_get_stats(compress_ctx_t *ctx, compress_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;
    stats->current_ratio = ctx->adaptive.window_ratio;
    return 0;
}

/**
 * Reset compression statistics
 *
 * @param ctx   Compression context
 * @return      0 on success
 */
int compression_reset_stats(compress_ctx_t *ctx)
{
    if (!ctx)
        return -EINVAL;

    compress_stats_t zero = {0};
    ctx->stats = zero;
    return 0;
}

/**
 * Enable or disable zero page detection
 *
 * @param ctx       Compression context
 * @param enable    true to enable
 * @return          0 on success
 */
int compression_set_zero_detect(compress_ctx_t *ctx, bool enable)
{
    if (!ctx)
        return -EINVAL;

    ctx->zero_detection = enable;
    pr_info("compression: zero detection %s\n",
            enable ? "enabled" : "disabled");
    return 0;
}

/**
 * Enable or disable adaptive compression
 *
 * @param ctx           Compression context
 * @param enable        true to enable
 * @param threshold     Skip threshold ratio (0.0-1.0)
 * @return              0 on success
 */
int compression_set_adaptive(compress_ctx_t *ctx, bool enable,
                             double threshold)
{
    if (!ctx)
        return -EINVAL;

    if (threshold <= 0.0 || threshold > 1.0)
        threshold = COMPRESS_ADAPTIVE_THRESHOLD;

    ctx->adaptive_enabled = enable;
    ctx->adaptive_threshold = threshold;
    ctx->adaptive.skip_compression = false;
    ctx->adaptive.window_pages = 0;
    ctx->adaptive.window_input = 0;
    ctx->adaptive.window_output = 0;

    pr_info("compression: adaptive %s (threshold=%.0f%%)\n",
            enable ? "enabled" : "disabled",
            threshold * 100.0);
    return 0;
}
