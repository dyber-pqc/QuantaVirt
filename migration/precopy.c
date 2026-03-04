/* ===========================================================================
 * QuantaVirt Hypervisor - Pre-copy Iterative Memory Transfer
 * File: migration/precopy.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Pre-copy live migration: iteratively transfers dirty memory pages
 * while the VM continues to run. Each round re-scans the dirty bitmap,
 * sending only pages modified since the last round. When the dirty
 * rate converges below a threshold, stop-and-copy can proceed with
 * minimal downtime.
 *
 * Features:
 * - Dirty page bitmap management and iteration
 * - Adaptive iteration intervals based on dirty rate
 * - Bandwidth throttling per round
 * - Zero-page detection and skipping
 * - Integration with compression subsystem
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

#define PRECOPY_PAGE_SIZE               4096
#define PRECOPY_MAX_BATCH_PAGES         256     /* Pages per send batch */
#define PRECOPY_INITIAL_INTERVAL_MS     50      /* Initial iteration interval */
#define PRECOPY_MIN_INTERVAL_MS         10      /* Minimum interval */
#define PRECOPY_MAX_INTERVAL_MS         500     /* Maximum interval */
#define PRECOPY_CONVERGENCE_RATIO       0.05    /* 5% dirty ratio target */
#define PRECOPY_ZERO_CHECK_WORDS        8       /* Quick zero-page check */
#define PRECOPY_MAX_PAGES               (16ULL * 1024 * 1024 * 1024 / PRECOPY_PAGE_SIZE)
#define PRECOPY_BITMAP_BITS_PER_WORD    64
#define PRECOPY_AUTO_CONVERGE_STEP      5       /* vCPU throttle step % */
#define PRECOPY_AUTO_CONVERGE_MAX       90      /* Max vCPU throttle % */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Precopy round statistics
 */
typedef struct {
    uint32_t    round_number;
    uint64_t    dirty_pages;
    uint64_t    transferred_pages;
    uint64_t    zero_pages_skipped;
    uint64_t    compressed_pages;
    uint64_t    bytes_transferred;
    uint64_t    duration_ms;
    double      dirty_rate;             /* Pages dirtied per second */
    double      transfer_rate_mbps;
} precopy_round_stats_t;

/**
 * Precopy dirty bitmap
 */
typedef struct {
    uint64_t    *bits;
    uint64_t    num_pages;
    uint64_t    num_words;
    uint64_t    dirty_count;
} precopy_bitmap_t;

/**
 * Page batch for bulk transfer
 */
typedef struct {
    uint64_t    page_numbers[PRECOPY_MAX_BATCH_PAGES];
    uint8_t     *page_data;             /* Contiguous buffer for batch */
    uint32_t    count;
    uint32_t    compressed_sizes[PRECOPY_MAX_BATCH_PAGES];
    bool        is_compressed[PRECOPY_MAX_BATCH_PAGES];
} precopy_batch_t;

/**
 * Precopy context
 */
typedef struct {
    /* Memory layout */
    uint64_t            guest_ram_size;
    uint64_t            total_pages;
    void                *guest_ram_base;

    /* Dirty tracking bitmaps (double-buffered) */
    precopy_bitmap_t    bitmap_current;
    precopy_bitmap_t    bitmap_previous;

    /* Transfer state */
    uint32_t            current_round;
    uint64_t            total_transferred;
    uint64_t            total_zero_skipped;
    bool                initial_scan_done;

    /* Adaptive parameters */
    uint32_t            iteration_interval_ms;
    double              last_dirty_rate;
    double              convergence_ratio;

    /* Auto-convergence */
    bool                auto_converge_enabled;
    uint32_t            vcpu_throttle_pct;

    /* Batch buffer */
    precopy_batch_t     batch;

    /* External subsystem references */
    void                *dirty_ctx;         /* dirty_tracking context */
    void                *compress_ctx;      /* compression context */
    void                *transport_send;    /* send function pointer */
    void                *transport_ctx;     /* transport context */

    /* Per-round statistics */
    precopy_round_stats_t last_round;

    /* Configuration */
    bool                compression_enabled;
    bool                zero_detection_enabled;
    uint64_t            bandwidth_limit_bps;

    bool                initialized;
} precopy_ctx_t;

/* ===========================================================================
 * Bitmap Operations
 * ===========================================================================
 */

/**
 * Allocate and initialize a dirty bitmap
 */
static int precopy_bitmap_alloc(precopy_bitmap_t *bm, uint64_t num_pages)
{
    uint64_t num_words;

    if (!bm || num_pages == 0)
        return -EINVAL;

    num_words = (num_pages + PRECOPY_BITMAP_BITS_PER_WORD - 1) /
                PRECOPY_BITMAP_BITS_PER_WORD;

    bm->bits = kzalloc(num_words * sizeof(uint64_t), 0);
    if (!bm->bits) {
        pr_err("precopy: failed to allocate bitmap for %llu pages\n",
               (unsigned long long)num_pages);
        return -ENOMEM;
    }

    bm->num_pages = num_pages;
    bm->num_words = num_words;
    bm->dirty_count = 0;

    return 0;
}

/**
 * Free a dirty bitmap
 */
static void precopy_bitmap_free(precopy_bitmap_t *bm)
{
    if (!bm)
        return;

    if (bm->bits) {
        kfree(bm->bits);
        bm->bits = NULL;
    }

    bm->num_pages = 0;
    bm->num_words = 0;
    bm->dirty_count = 0;
}

/**
 * Set a bit in the bitmap (mark page dirty)
 */
static void precopy_bitmap_set(precopy_bitmap_t *bm, uint64_t page_num)
{
    uint64_t word_idx;
    uint64_t bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return;

    word_idx = page_num / PRECOPY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % PRECOPY_BITMAP_BITS_PER_WORD;

    if (!(bm->bits[word_idx] & (1ULL << bit_idx))) {
        bm->bits[word_idx] |= (1ULL << bit_idx);
        bm->dirty_count++;
    }
}

/**
 * Test a bit in the bitmap
 */
static bool precopy_bitmap_test(const precopy_bitmap_t *bm,
                                uint64_t page_num)
{
    uint64_t word_idx;
    uint64_t bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return false;

    word_idx = page_num / PRECOPY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % PRECOPY_BITMAP_BITS_PER_WORD;

    return (bm->bits[word_idx] & (1ULL << bit_idx)) != 0;
}

/**
 * Clear entire bitmap
 */
static void precopy_bitmap_clear(precopy_bitmap_t *bm)
{
    if (!bm || !bm->bits)
        return;

    for (uint64_t i = 0; i < bm->num_words; i++)
        bm->bits[i] = 0;

    bm->dirty_count = 0;
}

/**
 * Set all bits (mark all pages dirty for initial scan)
 */
static void precopy_bitmap_set_all(precopy_bitmap_t *bm)
{
    if (!bm || !bm->bits)
        return;

    for (uint64_t i = 0; i < bm->num_words; i++)
        bm->bits[i] = ~0ULL;

    /* Mask off unused bits in the last word */
    uint64_t remainder = bm->num_pages % PRECOPY_BITMAP_BITS_PER_WORD;
    if (remainder > 0) {
        bm->bits[bm->num_words - 1] = (1ULL << remainder) - 1;
    }

    bm->dirty_count = bm->num_pages;
}

/**
 * Count dirty pages in bitmap
 */
static uint64_t precopy_bitmap_popcount(const precopy_bitmap_t *bm)
{
    uint64_t count = 0;

    if (!bm || !bm->bits)
        return 0;

    for (uint64_t i = 0; i < bm->num_words; i++) {
        uint64_t w = bm->bits[i];
        /* Hamming weight / popcount */
        w = w - ((w >> 1) & 0x5555555555555555ULL);
        w = (w & 0x3333333333333333ULL) +
            ((w >> 2) & 0x3333333333333333ULL);
        w = (w + (w >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
        count += (w * 0x0101010101010101ULL) >> 56;
    }

    return count;
}

/**
 * Find next dirty page starting from given position
 * Returns page number or num_pages if none found
 */
static uint64_t precopy_bitmap_find_next(const precopy_bitmap_t *bm,
                                         uint64_t start)
{
    uint64_t word_idx;
    uint64_t bit_idx;

    if (!bm || !bm->bits || start >= bm->num_pages)
        return bm ? bm->num_pages : 0;

    word_idx = start / PRECOPY_BITMAP_BITS_PER_WORD;
    bit_idx = start % PRECOPY_BITMAP_BITS_PER_WORD;

    /* Check current word from bit_idx */
    if (word_idx < bm->num_words) {
        uint64_t masked = bm->bits[word_idx] & (~0ULL << bit_idx);
        if (masked != 0) {
            /* Find lowest set bit */
            uint64_t pos = 0;
            uint64_t v = masked;
            while ((v & 1) == 0) {
                v >>= 1;
                pos++;
            }
            uint64_t page = word_idx * PRECOPY_BITMAP_BITS_PER_WORD + pos;
            return (page < bm->num_pages) ? page : bm->num_pages;
        }
        word_idx++;
    }

    /* Scan subsequent words */
    for (; word_idx < bm->num_words; word_idx++) {
        if (bm->bits[word_idx] != 0) {
            uint64_t v = bm->bits[word_idx];
            uint64_t pos = 0;
            while ((v & 1) == 0) {
                v >>= 1;
                pos++;
            }
            uint64_t page = word_idx * PRECOPY_BITMAP_BITS_PER_WORD + pos;
            return (page < bm->num_pages) ? page : bm->num_pages;
        }
    }

    return bm->num_pages;
}

/* ===========================================================================
 * Zero Page Detection
 * ===========================================================================
 */

/**
 * Check if a page is all zeros
 * Uses 64-bit word checks for speed
 */
static bool precopy_is_zero_page(const void *page)
{
    const uint64_t *p = (const uint64_t *)page;
    uint32_t words = PRECOPY_PAGE_SIZE / sizeof(uint64_t);

    /* Quick check first few words */
    for (uint32_t i = 0; i < PRECOPY_ZERO_CHECK_WORDS && i < words; i++) {
        if (p[i] != 0)
            return false;
    }

    /* Full check */
    for (uint32_t i = PRECOPY_ZERO_CHECK_WORDS; i < words; i++) {
        if (p[i] != 0)
            return false;
    }

    return true;
}

/* ===========================================================================
 * Batch Management
 * ===========================================================================
 */

/**
 * Initialize a page batch
 */
static int precopy_batch_init(precopy_batch_t *batch)
{
    if (!batch)
        return -EINVAL;

    batch->page_data = kzalloc(PRECOPY_MAX_BATCH_PAGES * PRECOPY_PAGE_SIZE, 0);
    if (!batch->page_data)
        return -ENOMEM;

    batch->count = 0;
    return 0;
}

/**
 * Free a page batch
 */
static void precopy_batch_free(precopy_batch_t *batch)
{
    if (!batch)
        return;

    if (batch->page_data) {
        kfree(batch->page_data);
        batch->page_data = NULL;
    }
    batch->count = 0;
}

/**
 * Reset batch for reuse
 */
static void precopy_batch_reset(precopy_batch_t *batch)
{
    if (batch)
        batch->count = 0;
}

/**
 * Add a page to the current batch
 */
static int precopy_batch_add(precopy_batch_t *batch, uint64_t page_num,
                             const void *page_data, uint32_t size,
                             bool compressed)
{
    if (!batch || batch->count >= PRECOPY_MAX_BATCH_PAGES)
        return -ENOSPC;

    uint32_t idx = batch->count;
    batch->page_numbers[idx] = page_num;
    batch->compressed_sizes[idx] = size;
    batch->is_compressed[idx] = compressed;

    /* Copy page data into batch buffer */
    uint8_t *dest = batch->page_data + (idx * PRECOPY_PAGE_SIZE);
    const uint8_t *src = (const uint8_t *)page_data;
    for (uint32_t i = 0; i < size; i++)
        dest[i] = src[i];

    batch->count++;
    return 0;
}

/* ===========================================================================
 * Adaptive Interval
 * ===========================================================================
 */

/**
 * Adjust iteration interval based on dirty rate
 * Higher dirty rate -> shorter interval -> more frequent rounds
 */
static void precopy_adjust_interval(precopy_ctx_t *ctx)
{
    if (!ctx)
        return;

    double dirty_ratio;

    if (ctx->total_pages == 0)
        return;

    dirty_ratio = (double)ctx->bitmap_current.dirty_count /
                  (double)ctx->total_pages;

    if (dirty_ratio > 0.5) {
        /* Very high dirty rate: shorten interval */
        ctx->iteration_interval_ms = PRECOPY_MIN_INTERVAL_MS;
    } else if (dirty_ratio > 0.1) {
        /* Moderate dirty rate */
        ctx->iteration_interval_ms = PRECOPY_INITIAL_INTERVAL_MS;
    } else if (dirty_ratio > PRECOPY_CONVERGENCE_RATIO) {
        /* Approaching convergence */
        ctx->iteration_interval_ms = PRECOPY_INITIAL_INTERVAL_MS * 2;
    } else {
        /* Low dirty rate: can slow down */
        ctx->iteration_interval_ms = PRECOPY_MAX_INTERVAL_MS;
    }

    pr_debug("precopy: adjusted interval to %u ms (dirty_ratio=%.4f)\n",
             ctx->iteration_interval_ms, dirty_ratio);
}

/**
 * Apply auto-convergence by throttling vCPUs
 */
static void precopy_auto_converge(precopy_ctx_t *ctx)
{
    if (!ctx || !ctx->auto_converge_enabled)
        return;

    /* Only start throttling after a few rounds */
    if (ctx->current_round < 3)
        return;

    /* If dirty rate is not decreasing, increase throttle */
    double current_ratio = (double)ctx->bitmap_current.dirty_count /
                           (double)ctx->total_pages;

    if (current_ratio > PRECOPY_CONVERGENCE_RATIO) {
        if (ctx->vcpu_throttle_pct < PRECOPY_AUTO_CONVERGE_MAX) {
            ctx->vcpu_throttle_pct += PRECOPY_AUTO_CONVERGE_STEP;
            if (ctx->vcpu_throttle_pct > PRECOPY_AUTO_CONVERGE_MAX)
                ctx->vcpu_throttle_pct = PRECOPY_AUTO_CONVERGE_MAX;

            pr_info("precopy: auto-converge: throttling vCPUs to %u%%\n",
                    100 - ctx->vcpu_throttle_pct);
            /*
             * In a full implementation, signal the scheduler to
             * throttle vCPU execution time.
             */
        }
    }
}

/* ===========================================================================
 * Core Precopy Operations
 * ===========================================================================
 */

/**
 * Collect dirty bitmap from hardware tracking
 *
 * Swaps the current bitmap with a fresh one from the dirty tracking
 * subsystem. The previous bitmap is stored for comparison.
 */
static int precopy_collect_dirty_bitmap(precopy_ctx_t *ctx)
{
    if (!ctx)
        return -EINVAL;

    /* Swap bitmaps: current becomes previous */
    uint64_t *tmp_bits = ctx->bitmap_previous.bits;
    ctx->bitmap_previous.bits = ctx->bitmap_current.bits;
    ctx->bitmap_previous.dirty_count = ctx->bitmap_current.dirty_count;

    ctx->bitmap_current.bits = tmp_bits;
    precopy_bitmap_clear(&ctx->bitmap_current);

    /*
     * In a full implementation, this calls into dirty_tracking_get_bitmap()
     * to atomically collect and clear the hardware dirty bitmap into
     * ctx->bitmap_current.
     *
     * For the initial scan, all pages are marked dirty.
     */
    if (!ctx->initial_scan_done) {
        precopy_bitmap_set_all(&ctx->bitmap_current);
        ctx->initial_scan_done = true;
        pr_info("precopy: initial scan: %llu pages to transfer\n",
                (unsigned long long)ctx->total_pages);
    }

    ctx->bitmap_current.dirty_count =
        precopy_bitmap_popcount(&ctx->bitmap_current);

    return 0;
}

/**
 * Transfer a batch of dirty pages
 */
static int precopy_send_batch(precopy_ctx_t *ctx, precopy_batch_t *batch)
{
    if (!ctx || !batch || batch->count == 0)
        return 0;

    /*
     * In a full implementation, this serializes the batch into a
     * migration protocol message and sends it via the transport.
     *
     * Message format:
     *   [batch_count: u32]
     *   For each page:
     *     [page_number: u64]
     *     [flags: u32]          (compressed, zero, etc.)
     *     [data_size: u32]
     *     [data: data_size bytes]
     */

    uint64_t batch_bytes = 0;
    for (uint32_t i = 0; i < batch->count; i++) {
        batch_bytes += batch->compressed_sizes[i];
    }

    ctx->total_transferred += batch->count;
    ctx->last_round.bytes_transferred += batch_bytes;
    ctx->last_round.transferred_pages += batch->count;

    pr_debug("precopy: sent batch of %u pages (%llu bytes)\n",
             batch->count, (unsigned long long)batch_bytes);

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize the precopy subsystem
 *
 * @param guest_ram_size    Total guest RAM size in bytes
 * @param guest_ram_base    Base address of guest RAM mapping
 * @return                  Allocated context, or NULL on failure
 */
precopy_ctx_t *precopy_init(uint64_t guest_ram_size, void *guest_ram_base)
{
    precopy_ctx_t *ctx;
    int ret;

    if (guest_ram_size == 0) {
        pr_err("precopy: invalid guest RAM size\n");
        return NULL;
    }

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("precopy: failed to allocate context\n");
        return NULL;
    }

    ctx->guest_ram_size = guest_ram_size;
    ctx->guest_ram_base = guest_ram_base;
    ctx->total_pages = guest_ram_size / PRECOPY_PAGE_SIZE;

    if (ctx->total_pages > PRECOPY_MAX_PAGES) {
        pr_err("precopy: guest RAM too large: %llu pages (max %llu)\n",
               (unsigned long long)ctx->total_pages,
               (unsigned long long)PRECOPY_MAX_PAGES);
        kfree(ctx);
        return NULL;
    }

    /* Allocate double-buffered dirty bitmaps */
    ret = precopy_bitmap_alloc(&ctx->bitmap_current, ctx->total_pages);
    if (ret < 0) {
        kfree(ctx);
        return NULL;
    }

    ret = precopy_bitmap_alloc(&ctx->bitmap_previous, ctx->total_pages);
    if (ret < 0) {
        precopy_bitmap_free(&ctx->bitmap_current);
        kfree(ctx);
        return NULL;
    }

    /* Initialize batch buffer */
    ret = precopy_batch_init(&ctx->batch);
    if (ret < 0) {
        precopy_bitmap_free(&ctx->bitmap_current);
        precopy_bitmap_free(&ctx->bitmap_previous);
        kfree(ctx);
        return NULL;
    }

    /* Default parameters */
    ctx->iteration_interval_ms = PRECOPY_INITIAL_INTERVAL_MS;
    ctx->convergence_ratio = PRECOPY_CONVERGENCE_RATIO;
    ctx->compression_enabled = true;
    ctx->zero_detection_enabled = true;
    ctx->auto_converge_enabled = true;
    ctx->vcpu_throttle_pct = 0;
    ctx->current_round = 0;
    ctx->total_transferred = 0;
    ctx->total_zero_skipped = 0;
    ctx->initial_scan_done = false;
    ctx->initialized = true;

    pr_info("precopy: initialized for %llu pages (%llu MB), "
            "bitmap=%llu KB\n",
            (unsigned long long)ctx->total_pages,
            (unsigned long long)(guest_ram_size / (1024 * 1024)),
            (unsigned long long)(ctx->bitmap_current.num_words *
                                 sizeof(uint64_t) / 1024));

    return ctx;
}

/**
 * Destroy the precopy context and free all resources
 *
 * @param ctx   Precopy context
 */
void precopy_cleanup(precopy_ctx_t *ctx)
{
    if (!ctx)
        return;

    precopy_bitmap_free(&ctx->bitmap_current);
    precopy_bitmap_free(&ctx->bitmap_previous);
    precopy_batch_free(&ctx->batch);

    ctx->initialized = false;
    kfree(ctx);

    pr_debug("precopy: cleaned up\n");
}

/**
 * Perform one precopy iteration round
 *
 * Collects the dirty bitmap, iterates over dirty pages, applies
 * zero-page detection and optional compression, then transfers
 * the pages in batches.
 *
 * @param ctx   Precopy context
 * @return      Number of pages transferred, or negative errno
 */
int precopy_iterate(precopy_ctx_t *ctx)
{
    uint64_t page_num;
    uint64_t pages_sent = 0;
    uint64_t zero_skipped = 0;
    int ret;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    ctx->current_round++;

    /* Clear round stats */
    precopy_round_stats_t *rs = &ctx->last_round;
    rs->round_number = ctx->current_round;
    rs->dirty_pages = 0;
    rs->transferred_pages = 0;
    rs->zero_pages_skipped = 0;
    rs->compressed_pages = 0;
    rs->bytes_transferred = 0;
    rs->duration_ms = 0;

    /* Collect dirty bitmap from hardware */
    ret = precopy_collect_dirty_bitmap(ctx);
    if (ret < 0) {
        pr_err("precopy: failed to collect dirty bitmap: %d\n", ret);
        return ret;
    }

    rs->dirty_pages = ctx->bitmap_current.dirty_count;

    pr_info("precopy: round %u - %llu dirty pages\n",
            ctx->current_round,
            (unsigned long long)rs->dirty_pages);

    /* Iterate over dirty pages */
    precopy_batch_reset(&ctx->batch);
    page_num = precopy_bitmap_find_next(&ctx->bitmap_current, 0);

    while (page_num < ctx->total_pages) {
        const void *page_addr;

        /* Get page address in guest memory */
        page_addr = (const uint8_t *)ctx->guest_ram_base +
                    (page_num * PRECOPY_PAGE_SIZE);

        /* Zero page detection */
        if (ctx->zero_detection_enabled &&
            precopy_is_zero_page(page_addr)) {
            zero_skipped++;

            /*
             * Send zero-page marker instead of data.
             * The target allocates a zero page.
             */
            page_num = precopy_bitmap_find_next(&ctx->bitmap_current,
                                                page_num + 1);
            continue;
        }

        /* Add page to batch (possibly compressed) */
        uint32_t data_size = PRECOPY_PAGE_SIZE;
        bool compressed = false;

        /*
         * In a full implementation, attempt compression here:
         * if (ctx->compression_enabled) {
         *     ret = compress_page(ctx->compress_ctx, page_addr,
         *                         compressed_buf, &compressed_size);
         *     if (ret == 0 && compressed_size < PRECOPY_PAGE_SIZE) {
         *         page_addr = compressed_buf;
         *         data_size = compressed_size;
         *         compressed = true;
         *     }
         * }
         */

        ret = precopy_batch_add(&ctx->batch, page_num, page_addr,
                                data_size, compressed);
        if (ret == -ENOSPC) {
            /* Batch full, send it */
            ret = precopy_send_batch(ctx, &ctx->batch);
            if (ret < 0)
                return ret;

            pages_sent += ctx->batch.count;
            precopy_batch_reset(&ctx->batch);

            /* Re-add the page that didn't fit */
            ret = precopy_batch_add(&ctx->batch, page_num, page_addr,
                                    data_size, compressed);
            if (ret < 0)
                return ret;
        } else if (ret < 0) {
            return ret;
        }

        if (compressed)
            rs->compressed_pages++;

        /* Bandwidth throttling */
        if (ctx->bandwidth_limit_bps > 0) {
            /*
             * In a full implementation, check cumulative bytes
             * this round against rate limit and yield if needed.
             */
        }

        page_num = precopy_bitmap_find_next(&ctx->bitmap_current,
                                            page_num + 1);
    }

    /* Flush remaining batch */
    if (ctx->batch.count > 0) {
        ret = precopy_send_batch(ctx, &ctx->batch);
        if (ret < 0)
            return ret;
        pages_sent += ctx->batch.count;
        precopy_batch_reset(&ctx->batch);
    }

    /* Update statistics */
    rs->zero_pages_skipped = zero_skipped;
    ctx->total_zero_skipped += zero_skipped;

    /* Calculate dirty rate */
    if (rs->duration_ms > 0) {
        rs->dirty_rate = (double)rs->dirty_pages * 1000.0 /
                         (double)rs->duration_ms;
    }
    ctx->last_dirty_rate = rs->dirty_rate;

    /* Adjust adaptive parameters */
    precopy_adjust_interval(ctx);
    precopy_auto_converge(ctx);

    pr_info("precopy: round %u complete - sent=%llu, zero=%llu, "
            "compressed=%llu, dirty_rate=%.1f pages/s\n",
            ctx->current_round,
            (unsigned long long)rs->transferred_pages,
            (unsigned long long)rs->zero_pages_skipped,
            (unsigned long long)rs->compressed_pages,
            rs->dirty_rate);

    return (int)rs->transferred_pages;
}

/**
 * Check if precopy has converged sufficiently for stop-and-copy
 *
 * Convergence is determined by checking whether the remaining
 * dirty pages can be transferred within the downtime budget.
 *
 * @param ctx               Precopy context
 * @param max_downtime_ms   Maximum acceptable downtime in ms
 * @param transfer_bps      Current transfer rate in bits per second
 * @return                  true if converged, false otherwise
 */
bool precopy_should_converge(precopy_ctx_t *ctx, uint64_t max_downtime_ms,
                             uint64_t transfer_bps)
{
    uint64_t remaining_bytes;
    uint64_t transfer_time_ms;

    if (!ctx || !ctx->initialized)
        return false;

    remaining_bytes = ctx->bitmap_current.dirty_count * PRECOPY_PAGE_SIZE;

    if (transfer_bps == 0)
        return false;

    /* Time to transfer remaining dirty pages */
    transfer_time_ms = (remaining_bytes * 8 * 1000) / transfer_bps;

    pr_debug("precopy: convergence check - remaining=%llu bytes, "
             "transfer_time=%llu ms, budget=%llu ms\n",
             (unsigned long long)remaining_bytes,
             (unsigned long long)transfer_time_ms,
             (unsigned long long)max_downtime_ms);

    return transfer_time_ms <= max_downtime_ms;
}

/**
 * Finalize precopy by sending the last dirty pages after vCPU stop
 *
 * Called during stop-and-copy phase. The vCPUs are already paused,
 * so no new dirty pages will appear.
 *
 * @param ctx   Precopy context
 * @return      Number of final pages sent, or negative errno
 */
int precopy_finalize(precopy_ctx_t *ctx)
{
    int ret;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    pr_info("precopy: finalizing - collecting last dirty pages\n");

    /* Collect final dirty bitmap (vCPUs are stopped) */
    ret = precopy_collect_dirty_bitmap(ctx);
    if (ret < 0)
        return ret;

    pr_info("precopy: final dirty pages: %llu\n",
            (unsigned long long)ctx->bitmap_current.dirty_count);

    /*
     * Transfer all remaining dirty pages.
     * Reuse the iterate logic but without convergence checks.
     */
    uint64_t page_num;
    uint64_t final_sent = 0;

    precopy_batch_reset(&ctx->batch);
    page_num = precopy_bitmap_find_next(&ctx->bitmap_current, 0);

    while (page_num < ctx->total_pages) {
        const void *page_addr;

        page_addr = (const uint8_t *)ctx->guest_ram_base +
                    (page_num * PRECOPY_PAGE_SIZE);

        /* Zero page detection still applies */
        if (ctx->zero_detection_enabled &&
            precopy_is_zero_page(page_addr)) {
            page_num = precopy_bitmap_find_next(&ctx->bitmap_current,
                                                page_num + 1);
            continue;
        }

        ret = precopy_batch_add(&ctx->batch, page_num, page_addr,
                                PRECOPY_PAGE_SIZE, false);
        if (ret == -ENOSPC) {
            ret = precopy_send_batch(ctx, &ctx->batch);
            if (ret < 0)
                return ret;
            final_sent += ctx->batch.count;
            precopy_batch_reset(&ctx->batch);

            ret = precopy_batch_add(&ctx->batch, page_num, page_addr,
                                    PRECOPY_PAGE_SIZE, false);
            if (ret < 0)
                return ret;
        } else if (ret < 0) {
            return ret;
        }

        page_num = precopy_bitmap_find_next(&ctx->bitmap_current,
                                            page_num + 1);
    }

    /* Flush remaining */
    if (ctx->batch.count > 0) {
        ret = precopy_send_batch(ctx, &ctx->batch);
        if (ret < 0)
            return ret;
        final_sent += ctx->batch.count;
        precopy_batch_reset(&ctx->batch);
    }

    pr_info("precopy: finalization complete - sent %llu final pages, "
            "total transferred=%llu\n",
            (unsigned long long)final_sent,
            (unsigned long long)(ctx->total_transferred + final_sent));

    return (int)final_sent;
}

/**
 * Get precopy round statistics
 *
 * @param ctx       Precopy context
 * @param stats     Output statistics for the last round
 * @return          0 on success
 */
int precopy_get_stats(precopy_ctx_t *ctx, precopy_round_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->last_round;
    return 0;
}

/**
 * Get the current dirty page count
 *
 * @param ctx   Precopy context
 * @return      Number of dirty pages
 */
uint64_t precopy_get_dirty_count(precopy_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return 0;

    return ctx->bitmap_current.dirty_count;
}

/**
 * Set bandwidth limit for precopy transfers
 *
 * @param ctx           Precopy context
 * @param limit_bps     Bandwidth limit in bits per second (0 = unlimited)
 * @return              0 on success
 */
int precopy_set_bandwidth(precopy_ctx_t *ctx, uint64_t limit_bps)
{
    if (!ctx)
        return -EINVAL;

    ctx->bandwidth_limit_bps = limit_bps;
    pr_info("precopy: bandwidth limit set to %llu bps\n",
            (unsigned long long)limit_bps);
    return 0;
}

/**
 * Enable or disable compression for precopy transfers
 *
 * @param ctx       Precopy context
 * @param enable    true to enable compression
 * @return          0 on success
 */
int precopy_set_compression(precopy_ctx_t *ctx, bool enable)
{
    if (!ctx)
        return -EINVAL;

    ctx->compression_enabled = enable;
    pr_info("precopy: compression %s\n", enable ? "enabled" : "disabled");
    return 0;
}

/**
 * Enable or disable auto-convergence
 *
 * @param ctx       Precopy context
 * @param enable    true to enable auto-convergence
 * @return          0 on success
 */
int precopy_set_auto_converge(precopy_ctx_t *ctx, bool enable)
{
    if (!ctx)
        return -EINVAL;

    ctx->auto_converge_enabled = enable;
    ctx->vcpu_throttle_pct = 0;
    pr_info("precopy: auto-converge %s\n",
            enable ? "enabled" : "disabled");
    return 0;
}
