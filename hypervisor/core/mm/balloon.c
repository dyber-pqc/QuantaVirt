/* ===========================================================================
 * QuantaVirt Hypervisor - Memory Ballooning
 * File: hypervisor/core/mm/balloon.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Memory ballooning driver for dynamic memory reclamation from guest VMs.
 *
 * The balloon driver cooperates with an in-guest balloon agent to inflate
 * (reclaim pages from guest) or deflate (return pages to guest). This
 * enables the hypervisor to redistribute physical memory between VMs
 * based on demand.
 *
 * Design:
 *   - Each VM has an associated balloon context tracking inflated pages
 *   - A background worker thread gradually inflates/deflates toward a
 *     target size to avoid sudden memory pressure
 *   - Reclaimed pages are returned to the host page allocator
 *   - Statistics track current inflation, target, and transfer rate
 *
 * Thread Safety:
 *   All balloon operations are protected by a per-balloon spinlock.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define BALLOON_MAX_VMS             64
#define BALLOON_MAX_PAGES           (1ULL << 20)    /* 4GB max balloon */
#define BALLOON_CHUNK_PAGES         256             /* Pages per inflate/deflate step */
#define BALLOON_WORKER_INTERVAL_MS  100             /* Worker tick interval */
#define BALLOON_RATE_SHIFT          3               /* Smoothing factor for rate calc */

/* Balloon states */
#define BALLOON_STATE_IDLE          0
#define BALLOON_STATE_INFLATING     1
#define BALLOON_STATE_DEFLATING     2
#define BALLOON_STATE_STOPPED       3

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * Per-page tracking entry for ballooned pages.
 */
typedef struct balloon_page {
    phys_addr_t         pfn;            /* Physical frame number */
    struct balloon_page *next;          /* Next page in list */
} balloon_page_t;

/**
 * Per-VM balloon statistics.
 */
typedef struct balloon_stats {
    uint64_t            current_pages;  /* Currently inflated pages */
    uint64_t            target_pages;   /* Target balloon size */
    uint64_t            max_pages;      /* Maximum allowed balloon size */
    uint64_t            total_inflated; /* Lifetime pages inflated */
    uint64_t            total_deflated; /* Lifetime pages deflated */
    uint64_t            inflate_rate;   /* Pages per second (smoothed) */
    uint64_t            deflate_rate;   /* Pages per second (smoothed) */
    uint64_t            last_update_ns; /* Timestamp of last worker tick */
} balloon_stats_t;

/**
 * Per-VM balloon context.
 */
typedef struct balloon {
    uint32_t            vm_id;
    uint32_t            state;
    balloon_page_t      *page_list;     /* List of inflated pages */
    balloon_stats_t     stats;
    volatile uint32_t   lock;
    bool                active;
    bool                worker_running;
} balloon_t;

/**
 * Global balloon subsystem state.
 */
typedef struct balloon_subsystem {
    balloon_t           balloons[BALLOON_MAX_VMS];
    uint32_t            active_count;
    bool                initialized;
} balloon_subsystem_t;

static balloon_subsystem_t g_balloon;

extern uint64_t clocksource_read_ns(void);
extern void *page_alloc(void);
extern void page_free(void *addr);

/* ===========================================================================
 * Locking Helpers
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void balloon_lock(balloon_t *b)
{
    while (__sync_lock_test_and_set(&b->lock, 1))
        cpu_relax();
}

static inline void balloon_unlock(balloon_t *b)
{
    __sync_lock_release(&b->lock);
}

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * balloon_find - Find balloon context for a VM.
 * @vm_id: VM identifier
 *
 * Returns pointer to balloon, or NULL if not found.
 */
static balloon_t *balloon_find(uint32_t vm_id)
{
    uint32_t i;

    for (i = 0; i < BALLOON_MAX_VMS; i++) {
        if (g_balloon.balloons[i].active &&
            g_balloon.balloons[i].vm_id == vm_id)
            return &g_balloon.balloons[i];
    }

    return NULL;
}

/**
 * balloon_find_free_slot - Find an unused balloon slot.
 *
 * Returns pointer to free balloon, or NULL if all slots are taken.
 */
static balloon_t *balloon_find_free_slot(void)
{
    uint32_t i;

    for (i = 0; i < BALLOON_MAX_VMS; i++) {
        if (!g_balloon.balloons[i].active)
            return &g_balloon.balloons[i];
    }

    return NULL;
}

/**
 * balloon_reclaim_page - Reclaim a single page from the guest.
 *
 * Allocates a tracking entry and adds the page to the balloon's
 * inflated page list. In a real implementation, this would coordinate
 * with the guest balloon driver via virtio-balloon.
 */
static int balloon_reclaim_page(balloon_t *b)
{
    balloon_page_t *bp;
    void *page;

    /* In real implementation, guest driver yields the page.
     * Here we simulate by allocating from the host pool. */
    page = page_alloc();
    if (!page)
        return -ENOMEM;

    /* Allocate tracking structure (reuse the page header area) */
    bp = (balloon_page_t *)page;
    bp->pfn = (phys_addr_t)(uintptr_t)page >> PAGE_SHIFT;
    bp->next = b->page_list;
    b->page_list = bp;

    b->stats.current_pages++;
    b->stats.total_inflated++;

    return 0;
}

/**
 * balloon_return_page - Return a single page to the guest.
 *
 * Removes a page from the balloon's inflated list and returns it
 * to the guest VM.
 */
static int balloon_return_page(balloon_t *b)
{
    balloon_page_t *bp;

    if (!b->page_list)
        return -ENOENT;

    bp = b->page_list;
    b->page_list = bp->next;

    /* Return the page to the host allocator (guest gets it back) */
    page_free((void *)((uintptr_t)bp->pfn << PAGE_SHIFT));

    b->stats.current_pages--;
    b->stats.total_deflated++;

    return 0;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * balloon_init - Initialize the balloon subsystem.
 *
 * Returns 0 on success.
 */
int balloon_init(void)
{
    uint32_t i;

    for (i = 0; i < BALLOON_MAX_VMS; i++) {
        g_balloon.balloons[i].active = false;
        g_balloon.balloons[i].lock = 0;
        g_balloon.balloons[i].page_list = NULL;
        g_balloon.balloons[i].state = BALLOON_STATE_STOPPED;
        g_balloon.balloons[i].worker_running = false;
    }

    g_balloon.active_count = 0;
    g_balloon.initialized = true;

    pr_info("balloon: subsystem initialized (max %u VMs)", BALLOON_MAX_VMS);
    return 0;
}

/**
 * balloon_cleanup - Shut down the balloon subsystem.
 *
 * Deflates all active balloons and releases resources.
 */
void balloon_cleanup(void)
{
    uint32_t i;

    if (!g_balloon.initialized)
        return;

    for (i = 0; i < BALLOON_MAX_VMS; i++) {
        balloon_t *b = &g_balloon.balloons[i];

        if (!b->active)
            continue;

        balloon_lock(b);
        b->worker_running = false;

        /* Return all inflated pages */
        while (b->page_list)
            balloon_return_page(b);

        b->active = false;
        b->state = BALLOON_STATE_STOPPED;
        balloon_unlock(b);
    }

    g_balloon.active_count = 0;
    g_balloon.initialized = false;

    pr_info("balloon: subsystem shut down");
}

/**
 * balloon_create - Create a balloon context for a VM.
 * @vm_id: VM identifier
 * @max_pages: Maximum balloon size in pages
 *
 * Returns 0 on success, negative errno on failure.
 */
int balloon_create(uint32_t vm_id, uint64_t max_pages)
{
    balloon_t *b;

    if (!g_balloon.initialized)
        return -EINVAL;

    if (balloon_find(vm_id))
        return -EEXIST;

    b = balloon_find_free_slot();
    if (!b)
        return -ENOSPC;

    balloon_lock(b);

    b->vm_id = vm_id;
    b->state = BALLOON_STATE_IDLE;
    b->page_list = NULL;
    b->active = true;
    b->worker_running = false;

    b->stats.current_pages = 0;
    b->stats.target_pages = 0;
    b->stats.max_pages = (max_pages > BALLOON_MAX_PAGES) ?
                          BALLOON_MAX_PAGES : max_pages;
    b->stats.total_inflated = 0;
    b->stats.total_deflated = 0;
    b->stats.inflate_rate = 0;
    b->stats.deflate_rate = 0;
    b->stats.last_update_ns = clocksource_read_ns();

    balloon_unlock(b);

    g_balloon.active_count++;

    pr_info("balloon: created for VM %u (max %llu pages)", vm_id, max_pages);
    return 0;
}

/**
 * balloon_destroy - Destroy a VM's balloon context.
 * @vm_id: VM identifier
 *
 * Deflates the balloon completely before destroying.
 * Returns 0 on success, negative errno on failure.
 */
int balloon_destroy(uint32_t vm_id)
{
    balloon_t *b;

    b = balloon_find(vm_id);
    if (!b)
        return -ENOENT;

    balloon_lock(b);

    b->worker_running = false;
    b->state = BALLOON_STATE_STOPPED;

    /* Return all inflated pages to the guest */
    while (b->page_list)
        balloon_return_page(b);

    b->active = false;
    balloon_unlock(b);

    g_balloon.active_count--;

    pr_info("balloon: destroyed for VM %u", vm_id);
    return 0;
}

/**
 * balloon_inflate - Inflate the balloon by reclaiming pages from guest.
 * @vm_id: VM identifier
 * @nr_pages: Number of pages to reclaim
 *
 * Synchronously inflates up to @nr_pages. May reclaim fewer if
 * the balloon reaches its maximum size.
 *
 * Returns number of pages actually reclaimed, or negative errno.
 */
int balloon_inflate(uint32_t vm_id, uint64_t nr_pages)
{
    balloon_t *b;
    uint64_t i;
    uint64_t reclaimed = 0;

    b = balloon_find(vm_id);
    if (!b)
        return -ENOENT;

    balloon_lock(b);

    if (b->state == BALLOON_STATE_STOPPED) {
        balloon_unlock(b);
        return -EINVAL;
    }

    b->state = BALLOON_STATE_INFLATING;

    for (i = 0; i < nr_pages; i++) {
        if (b->stats.current_pages >= b->stats.max_pages)
            break;

        if (balloon_reclaim_page(b) != 0)
            break;

        reclaimed++;
    }

    if (b->stats.current_pages >= b->stats.target_pages)
        b->state = BALLOON_STATE_IDLE;

    balloon_unlock(b);

    pr_debug("balloon: VM %u inflated %llu pages (total: %llu)",
             vm_id, reclaimed, b->stats.current_pages);

    return (int)reclaimed;
}

/**
 * balloon_deflate - Deflate the balloon by returning pages to guest.
 * @vm_id: VM identifier
 * @nr_pages: Number of pages to return
 *
 * Returns number of pages actually returned, or negative errno.
 */
int balloon_deflate(uint32_t vm_id, uint64_t nr_pages)
{
    balloon_t *b;
    uint64_t i;
    uint64_t returned = 0;

    b = balloon_find(vm_id);
    if (!b)
        return -ENOENT;

    balloon_lock(b);

    if (b->state == BALLOON_STATE_STOPPED) {
        balloon_unlock(b);
        return -EINVAL;
    }

    b->state = BALLOON_STATE_DEFLATING;

    for (i = 0; i < nr_pages; i++) {
        if (b->stats.current_pages == 0)
            break;

        if (balloon_return_page(b) != 0)
            break;

        returned++;
    }

    if (b->stats.current_pages <= b->stats.target_pages)
        b->state = BALLOON_STATE_IDLE;

    balloon_unlock(b);

    pr_debug("balloon: VM %u deflated %llu pages (total: %llu)",
             vm_id, returned, b->stats.current_pages);

    return (int)returned;
}

/**
 * balloon_target_set - Set the target balloon size.
 * @vm_id: VM identifier
 * @target_pages: Desired balloon size in pages
 *
 * The background worker will gradually inflate or deflate toward
 * this target.
 *
 * Returns 0 on success, negative errno on failure.
 */
int balloon_target_set(uint32_t vm_id, uint64_t target_pages)
{
    balloon_t *b;

    b = balloon_find(vm_id);
    if (!b)
        return -ENOENT;

    balloon_lock(b);

    if (target_pages > b->stats.max_pages)
        target_pages = b->stats.max_pages;

    b->stats.target_pages = target_pages;

    /* Determine direction */
    if (target_pages > b->stats.current_pages)
        b->state = BALLOON_STATE_INFLATING;
    else if (target_pages < b->stats.current_pages)
        b->state = BALLOON_STATE_DEFLATING;
    else
        b->state = BALLOON_STATE_IDLE;

    balloon_unlock(b);

    pr_info("balloon: VM %u target set to %llu pages", vm_id, target_pages);
    return 0;
}

/**
 * balloon_get_stats - Get balloon statistics for a VM.
 * @vm_id: VM identifier
 * @stats: Output statistics structure
 *
 * Returns 0 on success, negative errno on failure.
 */
int balloon_get_stats(uint32_t vm_id, balloon_stats_t *stats)
{
    balloon_t *b;

    if (!stats)
        return -EINVAL;

    b = balloon_find(vm_id);
    if (!b)
        return -ENOENT;

    balloon_lock(b);
    *stats = b->stats;
    balloon_unlock(b);

    return 0;
}

/**
 * balloon_worker - Background worker for gradual balloon adjustment.
 * @vm_id: VM identifier
 *
 * Called periodically (e.g., from a timer or dedicated thread) to
 * gradually inflate or deflate the balloon toward its target size.
 * Processes up to BALLOON_CHUNK_PAGES pages per invocation.
 *
 * Returns number of pages processed, or negative errno.
 */
int balloon_worker(uint32_t vm_id)
{
    balloon_t *b;
    uint64_t now;
    uint64_t delta_ns;
    uint64_t delta_pages;
    uint64_t chunk;
    int processed = 0;

    b = balloon_find(vm_id);
    if (!b)
        return -ENOENT;

    balloon_lock(b);

    if (b->state == BALLOON_STATE_IDLE ||
        b->state == BALLOON_STATE_STOPPED) {
        balloon_unlock(b);
        return 0;
    }

    now = clocksource_read_ns();
    delta_ns = now - b->stats.last_update_ns;
    b->stats.last_update_ns = now;

    /* Calculate chunk size (limit rate) */
    chunk = BALLOON_CHUNK_PAGES;
    delta_pages = (b->stats.target_pages > b->stats.current_pages) ?
        b->stats.target_pages - b->stats.current_pages :
        b->stats.current_pages - b->stats.target_pages;

    if (chunk > delta_pages)
        chunk = delta_pages;

    if (b->state == BALLOON_STATE_INFLATING) {
        uint64_t i;
        for (i = 0; i < chunk; i++) {
            if (b->stats.current_pages >= b->stats.target_pages)
                break;
            if (balloon_reclaim_page(b) != 0)
                break;
            processed++;
        }

        /* Update smoothed inflate rate */
        if (delta_ns > 0) {
            uint64_t rate = ((uint64_t)processed * 1000000000ULL) / delta_ns;
            b->stats.inflate_rate = (b->stats.inflate_rate *
                ((1 << BALLOON_RATE_SHIFT) - 1) + rate) >> BALLOON_RATE_SHIFT;
        }

        if (b->stats.current_pages >= b->stats.target_pages)
            b->state = BALLOON_STATE_IDLE;

    } else if (b->state == BALLOON_STATE_DEFLATING) {
        uint64_t i;
        for (i = 0; i < chunk; i++) {
            if (b->stats.current_pages <= b->stats.target_pages)
                break;
            if (balloon_return_page(b) != 0)
                break;
            processed++;
        }

        /* Update smoothed deflate rate */
        if (delta_ns > 0) {
            uint64_t rate = ((uint64_t)processed * 1000000000ULL) / delta_ns;
            b->stats.deflate_rate = (b->stats.deflate_rate *
                ((1 << BALLOON_RATE_SHIFT) - 1) + rate) >> BALLOON_RATE_SHIFT;
        }

        if (b->stats.current_pages <= b->stats.target_pages)
            b->state = BALLOON_STATE_IDLE;
    }

    balloon_unlock(b);

    return processed;
}

/**
 * balloon_get_current_pages - Get current inflated page count.
 * @vm_id: VM identifier
 *
 * Returns current inflated page count, or 0 if VM not found.
 */
uint64_t balloon_get_current_pages(uint32_t vm_id)
{
    balloon_t *b;
    uint64_t pages;

    b = balloon_find(vm_id);
    if (!b)
        return 0;

    balloon_lock(b);
    pages = b->stats.current_pages;
    balloon_unlock(b);

    return pages;
}

/**
 * balloon_get_state - Get current balloon state string.
 * @vm_id: VM identifier
 *
 * Returns a human-readable state string.
 */
const char *balloon_get_state(uint32_t vm_id)
{
    balloon_t *b;

    b = balloon_find(vm_id);
    if (!b)
        return "unknown";

    switch (b->state) {
    case BALLOON_STATE_IDLE:        return "idle";
    case BALLOON_STATE_INFLATING:   return "inflating";
    case BALLOON_STATE_DEFLATING:   return "deflating";
    case BALLOON_STATE_STOPPED:     return "stopped";
    default:                        return "unknown";
    }
}
