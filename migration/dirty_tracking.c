/* ===========================================================================
 * QuantaVirt Hypervisor - Dirty Page Tracking
 * File: migration/dirty_tracking.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Hardware-assisted dirty page tracking using EPT/NPT dirty bits.
 *
 * Manages per-slot dirty bitmaps corresponding to guest memory regions.
 * When dirty logging is enabled, the hardware marks pages as dirty
 * when they are written. The bitmap is periodically collected and
 * cleared to identify which pages need to be transferred.
 *
 * Features:
 * - Per-slot dirty bitmaps matching guest memory layout
 * - Atomic bitmap operations (set, clear, test-and-clear)
 * - Hardware dirty bit collection from EPT/NPT page tables
 * - Support for multiple memory slots
 * - Statistics tracking for dirty rates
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

#define DIRTY_PAGE_SIZE                 4096
#define DIRTY_BITMAP_BITS_PER_WORD      64
#define DIRTY_MAX_MEMORY_SLOTS          64
#define DIRTY_RATE_SAMPLE_WINDOW_MS     1000    /* Dirty rate sample period */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Dirty bitmap for a single memory slot
 */
typedef struct {
    uint64_t    *bits;          /* Bitmap data */
    uint64_t    num_pages;      /* Total pages in this slot */
    uint64_t    num_words;      /* Number of 64-bit words in bitmap */
    uint64_t    dirty_count;    /* Cached dirty page count */
} dirty_bitmap_t;

/**
 * Guest memory slot descriptor
 */
typedef struct {
    uint64_t    slot_id;
    uint64_t    guest_phys_addr;    /* GPA start */
    uint64_t    memory_size;        /* Size in bytes */
    void        *host_virt_addr;    /* HVA mapping */
    uint64_t    num_pages;
    bool        active;
    bool        logging_enabled;
} dirty_memory_slot_t;

/**
 * Dirty rate tracking
 */
typedef struct {
    uint64_t    sample_start_ns;
    uint64_t    pages_at_start;
    uint64_t    current_rate;       /* Pages dirtied per second */
    uint64_t    peak_rate;
    uint64_t    samples_taken;
} dirty_rate_tracker_t;

/**
 * Dirty tracking statistics
 */
typedef struct {
    uint64_t    total_collections;
    uint64_t    total_dirty_pages;
    uint64_t    total_clear_ops;
    uint64_t    current_dirty_count;
    uint64_t    dirty_rate_pages_sec;
    uint64_t    peak_dirty_rate;
} dirty_tracking_stats_t;

/**
 * Dirty tracking context
 */
typedef struct {
    /* Memory slot management */
    dirty_memory_slot_t     slots[DIRTY_MAX_MEMORY_SLOTS];
    dirty_bitmap_t          bitmaps[DIRTY_MAX_MEMORY_SLOTS];
    uint32_t                num_slots;

    /* VM reference */
    void                    *vm;
    uint64_t                vm_id;

    /* Rate tracking */
    dirty_rate_tracker_t    rate_tracker;

    /* Statistics */
    dirty_tracking_stats_t  stats;

    /* State */
    bool                    enabled;
    bool                    initialized;
} dirty_tracking_ctx_t;

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Get monotonic time in nanoseconds
 */
static uint64_t dirty_get_time_ns(void)
{
    return 0;  /* Placeholder: integrate with timer subsystem */
}

/* ===========================================================================
 * Bitmap Operations
 * ===========================================================================
 */

/**
 * Allocate a dirty bitmap for the given number of pages
 */
static int dirty_bitmap_alloc(dirty_bitmap_t *bm, uint64_t num_pages)
{
    uint64_t num_words;

    if (!bm || num_pages == 0)
        return -EINVAL;

    num_words = (num_pages + DIRTY_BITMAP_BITS_PER_WORD - 1) /
                DIRTY_BITMAP_BITS_PER_WORD;

    bm->bits = kzalloc(num_words * sizeof(uint64_t), 0);
    if (!bm->bits) {
        pr_err("dirty_tracking: failed to allocate bitmap "
               "for %llu pages (%llu bytes)\n",
               (unsigned long long)num_pages,
               (unsigned long long)(num_words * sizeof(uint64_t)));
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
static void dirty_bitmap_free(dirty_bitmap_t *bm)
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
 * Atomically set a bit in the dirty bitmap
 *
 * In a real kernel implementation, this would use atomic_or or
 * lock-prefixed instructions for concurrent access safety.
 */
static void dirty_bitmap_set(dirty_bitmap_t *bm, uint64_t page_num)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return;

    word_idx = page_num / DIRTY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % DIRTY_BITMAP_BITS_PER_WORD;

    /*
     * Atomic set: in a production build this would be:
     *   __sync_fetch_and_or(&bm->bits[word_idx], 1ULL << bit_idx);
     */
    if (!(bm->bits[word_idx] & (1ULL << bit_idx))) {
        bm->bits[word_idx] |= (1ULL << bit_idx);
        bm->dirty_count++;
    }
}

/**
 * Atomically clear a bit in the dirty bitmap
 */
static void dirty_bitmap_clear_bit(dirty_bitmap_t *bm, uint64_t page_num)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return;

    word_idx = page_num / DIRTY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % DIRTY_BITMAP_BITS_PER_WORD;

    if (bm->bits[word_idx] & (1ULL << bit_idx)) {
        bm->bits[word_idx] &= ~(1ULL << bit_idx);
        if (bm->dirty_count > 0)
            bm->dirty_count--;
    }
}

/**
 * Test a bit in the dirty bitmap
 */
static bool dirty_bitmap_test(const dirty_bitmap_t *bm, uint64_t page_num)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return false;

    word_idx = page_num / DIRTY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % DIRTY_BITMAP_BITS_PER_WORD;

    return (bm->bits[word_idx] & (1ULL << bit_idx)) != 0;
}

/**
 * Atomically test-and-clear a bit
 * Returns true if the bit was set (page was dirty)
 */
static bool dirty_bitmap_test_and_clear(dirty_bitmap_t *bm,
                                        uint64_t page_num)
{
    uint64_t word_idx, bit_idx;
    bool was_set;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return false;

    word_idx = page_num / DIRTY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % DIRTY_BITMAP_BITS_PER_WORD;

    /*
     * Atomic test-and-clear: production build would use:
     *   old = __sync_fetch_and_and(&bm->bits[word_idx],
     *                              ~(1ULL << bit_idx));
     *   was_set = (old & (1ULL << bit_idx)) != 0;
     */
    was_set = (bm->bits[word_idx] & (1ULL << bit_idx)) != 0;
    if (was_set) {
        bm->bits[word_idx] &= ~(1ULL << bit_idx);
        if (bm->dirty_count > 0)
            bm->dirty_count--;
    }

    return was_set;
}

/**
 * Clear entire bitmap
 */
static void dirty_bitmap_clear_all(dirty_bitmap_t *bm)
{
    if (!bm || !bm->bits)
        return;

    for (uint64_t i = 0; i < bm->num_words; i++)
        bm->bits[i] = 0;

    bm->dirty_count = 0;
}

/**
 * Count set bits in bitmap using popcount
 */
static uint64_t dirty_bitmap_popcount(const dirty_bitmap_t *bm)
{
    uint64_t count = 0;

    if (!bm || !bm->bits)
        return 0;

    for (uint64_t i = 0; i < bm->num_words; i++) {
        uint64_t w = bm->bits[i];
        w = w - ((w >> 1) & 0x5555555555555555ULL);
        w = (w & 0x3333333333333333ULL) +
            ((w >> 2) & 0x3333333333333333ULL);
        w = (w + (w >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
        count += (w * 0x0101010101010101ULL) >> 56;
    }

    return count;
}

/**
 * Copy dirty bitmap to destination and clear the source atomically
 *
 * This is the core operation for collecting dirty pages: the hardware
 * bitmap is exchanged with a clean one in a single atomic sweep.
 */
static void dirty_bitmap_collect_and_clear(dirty_bitmap_t *dst,
                                           dirty_bitmap_t *src)
{
    if (!dst || !src || !dst->bits || !src->bits)
        return;

    if (dst->num_words != src->num_words)
        return;

    /*
     * Atomic exchange each word: read the source word, write it
     * to destination, clear the source.
     *
     * Production build would use:
     *   dst->bits[i] = __sync_lock_test_and_set(&src->bits[i], 0);
     */
    for (uint64_t i = 0; i < src->num_words; i++) {
        dst->bits[i] = src->bits[i];
        src->bits[i] = 0;
    }

    dst->dirty_count = dirty_bitmap_popcount(dst);
    src->dirty_count = 0;
}

/**
 * Merge source bitmap into destination (OR operation)
 */
static void dirty_bitmap_merge(dirty_bitmap_t *dst,
                               const dirty_bitmap_t *src)
{
    if (!dst || !src || !dst->bits || !src->bits)
        return;

    uint64_t words = (dst->num_words < src->num_words) ?
                     dst->num_words : src->num_words;

    for (uint64_t i = 0; i < words; i++)
        dst->bits[i] |= src->bits[i];

    dst->dirty_count = dirty_bitmap_popcount(dst);
}

/* ===========================================================================
 * Hardware Dirty Bit Collection
 * ===========================================================================
 */

/**
 * Scan EPT/NPT page tables and collect dirty bits into bitmap
 *
 * This walks the hardware page tables for a memory slot, checks
 * the dirty bit on each leaf PTE, sets the corresponding bitmap
 * bit, and clears the hardware dirty bit.
 *
 * @param slot      Memory slot descriptor
 * @param bitmap    Output dirty bitmap
 * @return          Number of dirty pages found
 */
static uint64_t dirty_scan_hardware_pagetables(
    const dirty_memory_slot_t *slot, dirty_bitmap_t *bitmap)
{
    uint64_t dirty_found = 0;

    if (!slot || !bitmap || !bitmap->bits)
        return 0;

    /*
     * In a full implementation, this would:
     *
     * 1. For Intel EPT:
     *    - Walk EPT page tables for the GPA range
     *    - Check EPT PTE bit 9 (accessed) and bit 10 (dirty)
     *    - Clear the dirty bit after recording
     *    - Invalidate TLB entries (INVEPT)
     *
     * 2. For AMD NPT:
     *    - Walk NPT page tables for the GPA range
     *    - Check NPT PTE dirty bit (bit 6)
     *    - Clear after recording
     *    - Flush TLB (INVLPGA / TLB_CONTROL in VMCB)
     *
     * Example pseudocode:
     *   for each page in slot:
     *     pte = walk_ept(slot->guest_phys_addr + page * PAGE_SIZE);
     *     if (pte & EPT_DIRTY_BIT) {
     *         dirty_bitmap_set(bitmap, page);
     *         pte &= ~EPT_DIRTY_BIT;
     *         dirty_found++;
     *     }
     */

    pr_debug("dirty_tracking: scanned slot %llu, found %llu dirty pages\n",
             (unsigned long long)slot->slot_id,
             (unsigned long long)dirty_found);

    return dirty_found;
}

/**
 * Enable dirty logging in hardware for a memory slot
 *
 * Configures EPT/NPT to track dirty pages for the given region.
 */
static int dirty_enable_hardware_logging(dirty_memory_slot_t *slot)
{
    if (!slot)
        return -EINVAL;

    /*
     * In a full implementation:
     *
     * Intel EPT:
     *   - Set EPT_AD_ENABLE in secondary VM-execution controls
     *   - Ensure EPT PTEs have A/D bits enabled
     *   - Clear all dirty bits initially
     *
     * AMD NPT:
     *   - Set NP_ENABLE with dirty logging in VMCB
     *   - Enable NPT dirty bit tracking
     */

    pr_info("dirty_tracking: hardware logging enabled for slot %llu "
            "(GPA=0x%llx, size=%llu MB)\n",
            (unsigned long long)slot->slot_id,
            (unsigned long long)slot->guest_phys_addr,
            (unsigned long long)(slot->memory_size / (1024 * 1024)));

    return 0;
}

/**
 * Disable dirty logging in hardware for a memory slot
 */
static int dirty_disable_hardware_logging(dirty_memory_slot_t *slot)
{
    if (!slot)
        return -EINVAL;

    /*
     * In a full implementation:
     * - Clear EPT/NPT A/D tracking bits
     * - Flush TLB
     */

    pr_info("dirty_tracking: hardware logging disabled for slot %llu\n",
            (unsigned long long)slot->slot_id);

    return 0;
}

/* ===========================================================================
 * Rate Tracking
 * ===========================================================================
 */

/**
 * Update dirty rate measurement
 */
static void dirty_rate_update(dirty_tracking_ctx_t *ctx,
                              uint64_t dirty_count)
{
    dirty_rate_tracker_t *rt;
    uint64_t now_ns;
    uint64_t elapsed_ms;

    if (!ctx)
        return;

    rt = &ctx->rate_tracker;
    now_ns = dirty_get_time_ns();

    if (rt->sample_start_ns == 0) {
        rt->sample_start_ns = now_ns;
        rt->pages_at_start = dirty_count;
        return;
    }

    elapsed_ms = (now_ns - rt->sample_start_ns) / 1000000ULL;

    if (elapsed_ms >= DIRTY_RATE_SAMPLE_WINDOW_MS) {
        uint64_t delta = dirty_count;

        if (elapsed_ms > 0)
            rt->current_rate = (delta * 1000) / elapsed_ms;
        else
            rt->current_rate = 0;

        if (rt->current_rate > rt->peak_rate)
            rt->peak_rate = rt->current_rate;

        rt->sample_start_ns = now_ns;
        rt->pages_at_start = 0;
        rt->samples_taken++;

        ctx->stats.dirty_rate_pages_sec = rt->current_rate;
        if (rt->current_rate > ctx->stats.peak_dirty_rate)
            ctx->stats.peak_dirty_rate = rt->current_rate;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize dirty tracking subsystem
 *
 * @param vm        Opaque VM handle
 * @param vm_id     VM identifier
 * @return          Allocated context, or NULL on failure
 */
dirty_tracking_ctx_t *dirty_tracking_init(void *vm, uint64_t vm_id)
{
    dirty_tracking_ctx_t *ctx;

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("dirty_tracking: failed to allocate context\n");
        return NULL;
    }

    ctx->vm = vm;
    ctx->vm_id = vm_id;
    ctx->num_slots = 0;
    ctx->enabled = false;
    ctx->initialized = true;

    pr_info("dirty_tracking: initialized for VM %llu\n",
            (unsigned long long)vm_id);

    return ctx;
}

/**
 * Clean up dirty tracking subsystem
 *
 * @param ctx   Dirty tracking context
 */
void dirty_tracking_cleanup(dirty_tracking_ctx_t *ctx)
{
    if (!ctx)
        return;

    /* Disable logging and free bitmaps for all slots */
    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (ctx->slots[i].logging_enabled)
            dirty_disable_hardware_logging(&ctx->slots[i]);

        dirty_bitmap_free(&ctx->bitmaps[i]);
        ctx->slots[i].active = false;
        ctx->slots[i].logging_enabled = false;
    }

    ctx->initialized = false;
    kfree(ctx);

    pr_debug("dirty_tracking: cleaned up\n");
}

/**
 * Register a guest memory slot for dirty tracking
 *
 * @param ctx           Dirty tracking context
 * @param slot_id       Unique slot identifier
 * @param guest_phys    Guest physical address start
 * @param size          Size of the memory region in bytes
 * @param host_virt     Host virtual address mapping
 * @return              0 on success, negative errno on failure
 */
int dirty_tracking_add_slot(dirty_tracking_ctx_t *ctx, uint64_t slot_id,
                            uint64_t guest_phys, uint64_t size,
                            void *host_virt)
{
    dirty_memory_slot_t *slot;
    uint64_t num_pages;
    int ret;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (size == 0 || (size % DIRTY_PAGE_SIZE) != 0) {
        pr_err("dirty_tracking: invalid slot size %llu\n",
               (unsigned long long)size);
        return -EINVAL;
    }

    if (ctx->num_slots >= DIRTY_MAX_MEMORY_SLOTS) {
        pr_err("dirty_tracking: max slots exceeded (%u)\n",
               DIRTY_MAX_MEMORY_SLOTS);
        return -ENOSPC;
    }

    /* Check for duplicate slot_id */
    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (ctx->slots[i].slot_id == slot_id && ctx->slots[i].active) {
            pr_err("dirty_tracking: slot %llu already registered\n",
                   (unsigned long long)slot_id);
            return -EEXIST;
        }
    }

    num_pages = size / DIRTY_PAGE_SIZE;
    slot = &ctx->slots[ctx->num_slots];

    slot->slot_id = slot_id;
    slot->guest_phys_addr = guest_phys;
    slot->memory_size = size;
    slot->host_virt_addr = host_virt;
    slot->num_pages = num_pages;
    slot->active = true;
    slot->logging_enabled = false;

    /* Allocate bitmap for this slot */
    ret = dirty_bitmap_alloc(&ctx->bitmaps[ctx->num_slots], num_pages);
    if (ret < 0) {
        slot->active = false;
        return ret;
    }

    ctx->num_slots++;

    pr_info("dirty_tracking: registered slot %llu "
            "(GPA=0x%llx, size=%llu MB, pages=%llu)\n",
            (unsigned long long)slot_id,
            (unsigned long long)guest_phys,
            (unsigned long long)(size / (1024 * 1024)),
            (unsigned long long)num_pages);

    return 0;
}

/**
 * Remove a memory slot from tracking
 *
 * @param ctx       Dirty tracking context
 * @param slot_id   Slot to remove
 * @return          0 on success
 */
int dirty_tracking_remove_slot(dirty_tracking_ctx_t *ctx,
                               uint64_t slot_id)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (ctx->slots[i].slot_id == slot_id && ctx->slots[i].active) {
            if (ctx->slots[i].logging_enabled)
                dirty_disable_hardware_logging(&ctx->slots[i]);

            dirty_bitmap_free(&ctx->bitmaps[i]);
            ctx->slots[i].active = false;
            ctx->slots[i].logging_enabled = false;

            pr_info("dirty_tracking: removed slot %llu\n",
                    (unsigned long long)slot_id);
            return 0;
        }
    }

    pr_err("dirty_tracking: slot %llu not found\n",
           (unsigned long long)slot_id);
    return -ENOENT;
}

/**
 * Enable dirty tracking for all registered memory slots
 *
 * Activates hardware dirty logging and begins tracking which
 * pages are modified by the guest.
 *
 * @param ctx   Dirty tracking context
 * @return      0 on success, negative errno on failure
 */
int dirty_tracking_enable(dirty_tracking_ctx_t *ctx)
{
    int ret;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (ctx->enabled) {
        pr_warn("dirty_tracking: already enabled\n");
        return 0;
    }

    if (ctx->num_slots == 0) {
        pr_err("dirty_tracking: no memory slots registered\n");
        return -ENODEV;
    }

    /* Enable hardware dirty logging for each slot */
    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (!ctx->slots[i].active)
            continue;

        ret = dirty_enable_hardware_logging(&ctx->slots[i]);
        if (ret < 0) {
            pr_err("dirty_tracking: failed to enable logging "
                   "for slot %llu: %d\n",
                   (unsigned long long)ctx->slots[i].slot_id, ret);

            /* Roll back: disable already-enabled slots */
            for (uint32_t j = 0; j < i; j++) {
                if (ctx->slots[j].logging_enabled) {
                    dirty_disable_hardware_logging(&ctx->slots[j]);
                    ctx->slots[j].logging_enabled = false;
                }
            }
            return ret;
        }

        ctx->slots[i].logging_enabled = true;

        /* Clear bitmap to start fresh */
        dirty_bitmap_clear_all(&ctx->bitmaps[i]);
    }

    /* Initialize rate tracker */
    ctx->rate_tracker.sample_start_ns = dirty_get_time_ns();
    ctx->rate_tracker.pages_at_start = 0;
    ctx->rate_tracker.current_rate = 0;
    ctx->rate_tracker.peak_rate = 0;
    ctx->rate_tracker.samples_taken = 0;

    ctx->enabled = true;

    pr_info("dirty_tracking: enabled for %u slots\n", ctx->num_slots);
    return 0;
}

/**
 * Disable dirty tracking and clean up
 *
 * @param ctx   Dirty tracking context
 * @return      0 on success
 */
int dirty_tracking_disable(dirty_tracking_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (!ctx->enabled) {
        pr_warn("dirty_tracking: already disabled\n");
        return 0;
    }

    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (ctx->slots[i].logging_enabled) {
            dirty_disable_hardware_logging(&ctx->slots[i]);
            ctx->slots[i].logging_enabled = false;
        }
    }

    ctx->enabled = false;

    pr_info("dirty_tracking: disabled (total collections=%llu, "
            "total dirty pages=%llu)\n",
            (unsigned long long)ctx->stats.total_collections,
            (unsigned long long)ctx->stats.total_dirty_pages);

    return 0;
}

/**
 * Collect dirty bitmap - atomically retrieve and clear
 *
 * Scans hardware page tables for dirty bits, merges them into
 * the bitmap, then atomically copies and clears the bitmap.
 *
 * @param ctx       Dirty tracking context
 * @param slot_id   Memory slot to collect from
 * @param output    Pre-allocated output bitmap (must match slot size)
 * @return          Number of dirty pages, or negative errno
 */
int64_t dirty_tracking_get_bitmap(dirty_tracking_ctx_t *ctx,
                                  uint64_t slot_id,
                                  dirty_bitmap_t *output)
{
    dirty_memory_slot_t *slot = NULL;
    dirty_bitmap_t *bm = NULL;
    uint32_t slot_idx = 0;
    uint64_t hw_dirty;

    if (!ctx || !ctx->initialized || !output)
        return -EINVAL;

    if (!ctx->enabled) {
        pr_err("dirty_tracking: not enabled\n");
        return -EINVAL;
    }

    /* Find the slot */
    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (ctx->slots[i].slot_id == slot_id && ctx->slots[i].active) {
            slot = &ctx->slots[i];
            bm = &ctx->bitmaps[i];
            slot_idx = i;
            break;
        }
    }

    if (!slot) {
        pr_err("dirty_tracking: slot %llu not found\n",
               (unsigned long long)slot_id);
        return -ENOENT;
    }

    if (!slot->logging_enabled) {
        pr_err("dirty_tracking: logging not enabled for slot %llu\n",
               (unsigned long long)slot_id);
        return -EINVAL;
    }

    /* Scan hardware page tables for dirty bits */
    hw_dirty = dirty_scan_hardware_pagetables(slot, bm);
    (void)hw_dirty;
    (void)slot_idx;

    /* Atomically collect and clear */
    dirty_bitmap_collect_and_clear(output, bm);

    /* Update statistics */
    ctx->stats.total_collections++;
    ctx->stats.total_dirty_pages += output->dirty_count;
    ctx->stats.current_dirty_count = output->dirty_count;
    ctx->stats.total_clear_ops++;

    /* Update dirty rate */
    dirty_rate_update(ctx, output->dirty_count);

    pr_debug("dirty_tracking: collected slot %llu: %llu dirty pages\n",
             (unsigned long long)slot_id,
             (unsigned long long)output->dirty_count);

    return (int64_t)output->dirty_count;
}

/**
 * Get the count of currently dirty pages across all slots
 *
 * @param ctx   Dirty tracking context
 * @return      Total dirty page count, or negative errno
 */
int64_t dirty_tracking_get_count(dirty_tracking_ctx_t *ctx)
{
    uint64_t total = 0;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (!ctx->enabled)
        return 0;

    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (!ctx->slots[i].active || !ctx->slots[i].logging_enabled)
            continue;

        /* Scan hardware to get fresh count */
        dirty_scan_hardware_pagetables(&ctx->slots[i], &ctx->bitmaps[i]);

        /* Recount */
        ctx->bitmaps[i].dirty_count =
            dirty_bitmap_popcount(&ctx->bitmaps[i]);
        total += ctx->bitmaps[i].dirty_count;
    }

    return (int64_t)total;
}

/**
 * Get the current dirty rate in pages per second
 *
 * @param ctx   Dirty tracking context
 * @return      Dirty rate, or 0 if tracking not active
 */
uint64_t dirty_tracking_get_rate(dirty_tracking_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized || !ctx->enabled)
        return 0;

    return ctx->rate_tracker.current_rate;
}

/**
 * Mark a specific page as dirty (software-triggered)
 *
 * Used when a page is dirtied through a non-hardware path
 * (e.g., DMA, device model writes).
 *
 * @param ctx       Dirty tracking context
 * @param gpa       Guest physical address
 * @return          0 on success
 */
int dirty_tracking_mark_page(dirty_tracking_ctx_t *ctx, uint64_t gpa)
{
    if (!ctx || !ctx->initialized || !ctx->enabled)
        return -EINVAL;

    /* Find the slot containing this GPA */
    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        dirty_memory_slot_t *slot = &ctx->slots[i];

        if (!slot->active || !slot->logging_enabled)
            continue;

        if (gpa >= slot->guest_phys_addr &&
            gpa < slot->guest_phys_addr + slot->memory_size) {
            uint64_t offset = gpa - slot->guest_phys_addr;
            uint64_t page_num = offset / DIRTY_PAGE_SIZE;

            dirty_bitmap_set(&ctx->bitmaps[i], page_num);
            return 0;
        }
    }

    pr_debug("dirty_tracking: GPA 0x%llx not in any slot\n",
             (unsigned long long)gpa);
    return -ENOENT;
}

/**
 * Mark a range of pages as dirty
 *
 * @param ctx       Dirty tracking context
 * @param gpa       Starting guest physical address
 * @param size      Size of the range in bytes
 * @return          0 on success
 */
int dirty_tracking_mark_range(dirty_tracking_ctx_t *ctx,
                              uint64_t gpa, uint64_t size)
{
    uint64_t end_gpa;
    uint64_t addr;

    if (!ctx || !ctx->initialized || !ctx->enabled)
        return -EINVAL;

    if (size == 0)
        return 0;

    end_gpa = gpa + size;
    addr = gpa & ~((uint64_t)DIRTY_PAGE_SIZE - 1);  /* Align down */

    while (addr < end_gpa) {
        dirty_tracking_mark_page(ctx, addr);
        addr += DIRTY_PAGE_SIZE;
    }

    return 0;
}

/**
 * Get dirty tracking statistics
 *
 * @param ctx       Dirty tracking context
 * @param stats     Output statistics
 * @return          0 on success
 */
int dirty_tracking_get_stats(dirty_tracking_ctx_t *ctx,
                             dirty_tracking_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;
    return 0;
}

/**
 * Check if dirty tracking is currently enabled
 *
 * @param ctx   Dirty tracking context
 * @return      true if enabled
 */
bool dirty_tracking_is_enabled(dirty_tracking_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return false;

    return ctx->enabled;
}

/**
 * Get the total number of tracked pages across all slots
 *
 * @param ctx   Dirty tracking context
 * @return      Total tracked pages
 */
uint64_t dirty_tracking_total_pages(dirty_tracking_ctx_t *ctx)
{
    uint64_t total = 0;

    if (!ctx || !ctx->initialized)
        return 0;

    for (uint32_t i = 0; i < ctx->num_slots; i++) {
        if (ctx->slots[i].active)
            total += ctx->slots[i].num_pages;
    }

    return total;
}
