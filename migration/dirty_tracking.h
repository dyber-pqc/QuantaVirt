/* ===========================================================================
 * QuantaVirt Hypervisor - Dirty Page Tracking API
 * File: migration/dirty_tracking.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public interface for hardware-assisted dirty page tracking using EPT/NPT.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_MIGRATION_DIRTY_TRACKING_H
#define QUANTAVIRT_MIGRATION_DIRTY_TRACKING_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define DIRTY_PAGE_SIZE                 4096
#define DIRTY_BITMAP_BITS_PER_WORD      64
#define DIRTY_MAX_MEMORY_SLOTS          64
#define DIRTY_RATE_SAMPLE_WINDOW_MS     1000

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
 * Public API
 * ===========================================================================
 */

dirty_tracking_ctx_t *dirty_tracking_init(void *vm, uint64_t vm_id);
void dirty_tracking_cleanup(dirty_tracking_ctx_t *ctx);

int dirty_tracking_add_slot(dirty_tracking_ctx_t *ctx, uint64_t slot_id,
                            uint64_t guest_phys, uint64_t size,
                            void *host_virt);
int dirty_tracking_remove_slot(dirty_tracking_ctx_t *ctx, uint64_t slot_id);

int dirty_tracking_enable(dirty_tracking_ctx_t *ctx);
int dirty_tracking_disable(dirty_tracking_ctx_t *ctx);

int64_t dirty_tracking_get_bitmap(dirty_tracking_ctx_t *ctx,
                                  uint64_t slot_id,
                                  dirty_bitmap_t *output);
int64_t dirty_tracking_get_count(dirty_tracking_ctx_t *ctx);
uint64_t dirty_tracking_get_rate(dirty_tracking_ctx_t *ctx);

int dirty_tracking_mark_page(dirty_tracking_ctx_t *ctx, uint64_t gpa);
int dirty_tracking_mark_range(dirty_tracking_ctx_t *ctx,
                              uint64_t gpa, uint64_t size);

int dirty_tracking_get_stats(dirty_tracking_ctx_t *ctx,
                             dirty_tracking_stats_t *stats);
bool dirty_tracking_is_enabled(dirty_tracking_ctx_t *ctx);
uint64_t dirty_tracking_total_pages(dirty_tracking_ctx_t *ctx);

#endif /* QUANTAVIRT_MIGRATION_DIRTY_TRACKING_H */
