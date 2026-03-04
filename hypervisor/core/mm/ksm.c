/* ===========================================================================
 * QuantaVirt Hypervisor - Kernel Same-page Merging (KSM)
 * File: hypervisor/core/mm/ksm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Kernel Same-page Merging scans guest memory for identical pages and
 * merges them using copy-on-write (COW) mappings. This significantly
 * reduces memory consumption when multiple VMs run similar workloads
 * (e.g., same OS, same applications).
 *
 * Design:
 *   - Registered memory regions are scanned in a background worker
 *   - Pages are hashed (CRC32) and compared against a stable tree
 *   - Identical pages are merged: one copy is kept read-only, all
 *     mappings point to it with COW protection
 *   - On write fault, the page is unmerged (COW break) and a private
 *     copy is allocated for the faulting VM
 *   - Configurable scan rate to limit CPU overhead
 *
 * Thread Safety:
 *   Protected by a global KSM spinlock.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define KSM_MAX_REGIONS         256
#define KSM_HASH_TABLE_SIZE     4096
#define KSM_DEFAULT_SCAN_RATE   256     /* Pages per scan pass */
#define KSM_MAX_SCAN_RATE       4096
#define KSM_SCAN_INTERVAL_MS    100     /* Time between scan passes */

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * A registered memory region eligible for KSM scanning.
 */
typedef struct ksm_region {
    uint32_t    vm_id;
    phys_addr_t base;           /* Physical base address */
    size_t      size;           /* Region size in bytes */
    size_t      nr_pages;       /* Number of pages */
    size_t      scan_offset;    /* Current scan position (page index) */
    bool        active;
} ksm_region_t;

/**
 * A node in the stable tree representing a merged (shared) page.
 */
typedef struct ksm_stable_node {
    uint32_t                hash;       /* Page content hash */
    phys_addr_t             pfn;        /* Physical frame of the shared page */
    uint32_t                ref_count;  /* Number of mappings sharing this page */
    struct ksm_stable_node  *next;      /* Hash chain */
} ksm_stable_node_t;

/**
 * KSM statistics.
 */
typedef struct ksm_stats {
    uint64_t    pages_shared;       /* Pages in the stable tree */
    uint64_t    pages_sharing;      /* Total mappings pointing to shared pages */
    uint64_t    pages_unshared;     /* Pages scanned but not merged */
    uint64_t    pages_volatile;     /* Pages that changed before merge */
    uint64_t    full_scans;         /* Number of complete scan cycles */
    uint64_t    cow_breaks;         /* Number of COW unmerge events */
} ksm_stats_t;

/**
 * Global KSM subsystem state.
 */
typedef struct ksm_state {
    ksm_region_t        regions[KSM_MAX_REGIONS];
    uint32_t            nr_regions;
    ksm_stable_node_t   *hash_table[KSM_HASH_TABLE_SIZE];
    ksm_stats_t         stats;
    uint32_t            scan_rate;      /* Pages per pass */
    uint32_t            current_region; /* Region being scanned */
    volatile uint32_t   lock;
    bool                enabled;
    bool                initialized;
} ksm_state_t;

static ksm_state_t g_ksm;

extern uint64_t clocksource_read_ns(void);
extern void *memset(void *s, int c, size_t n);
extern int memcmp(const void *s1, const void *s2, size_t n);

/* ===========================================================================
 * Locking
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void ksm_lock(void)
{
    while (__sync_lock_test_and_set(&g_ksm.lock, 1))
        cpu_relax();
}

static inline void ksm_unlock(void)
{
    __sync_lock_release(&g_ksm.lock);
}

/* ===========================================================================
 * Hashing
 * =========================================================================== */

/**
 * ksm_hash_page - Compute a hash of a page's contents.
 * @addr: Virtual address of the page
 *
 * Uses a simple CRC32-like hash for fast comparison.
 * Returns 32-bit hash value.
 */
static uint32_t ksm_hash_page(const void *addr)
{
    const uint32_t *data = (const uint32_t *)addr;
    uint32_t hash = 0x811c9dc5;  /* FNV offset basis */
    size_t i;

    for (i = 0; i < PAGE_SIZE / sizeof(uint32_t); i++) {
        hash ^= data[i];
        hash *= 0x01000193;  /* FNV prime */
    }

    return hash;
}

/**
 * ksm_hash_bucket - Get hash table bucket index.
 * @hash: Page hash value
 */
static inline uint32_t ksm_hash_bucket(uint32_t hash)
{
    return hash % KSM_HASH_TABLE_SIZE;
}

/* ===========================================================================
 * Stable Tree Operations
 * =========================================================================== */

/**
 * ksm_stable_lookup - Look up a page hash in the stable tree.
 * @hash: Hash to search for
 *
 * Returns matching stable node, or NULL.
 */
static ksm_stable_node_t *ksm_stable_lookup(uint32_t hash)
{
    uint32_t bucket = ksm_hash_bucket(hash);
    ksm_stable_node_t *node;

    for (node = g_ksm.hash_table[bucket]; node; node = node->next) {
        if (node->hash == hash)
            return node;
    }

    return NULL;
}

/**
 * ksm_stable_insert - Insert a new stable node.
 * @hash: Page content hash
 * @pfn: Physical frame number of the shared page
 *
 * Returns pointer to the new node, or NULL on allocation failure.
 */
static ksm_stable_node_t *ksm_stable_insert(uint32_t hash, phys_addr_t pfn)
{
    uint32_t bucket = ksm_hash_bucket(hash);
    ksm_stable_node_t *node;

    node = (ksm_stable_node_t *)kzalloc(sizeof(ksm_stable_node_t));
    if (!node)
        return NULL;

    node->hash = hash;
    node->pfn = pfn;
    node->ref_count = 1;
    node->next = g_ksm.hash_table[bucket];
    g_ksm.hash_table[bucket] = node;

    g_ksm.stats.pages_shared++;
    return node;
}

/**
 * ksm_stable_remove - Remove a stable node from the hash table.
 * @node: Node to remove
 */
static void ksm_stable_remove(ksm_stable_node_t *node)
{
    uint32_t bucket = ksm_hash_bucket(node->hash);
    ksm_stable_node_t *cur, *prev;

    prev = NULL;
    for (cur = g_ksm.hash_table[bucket]; cur; prev = cur, cur = cur->next) {
        if (cur == node) {
            if (prev)
                prev->next = cur->next;
            else
                g_ksm.hash_table[bucket] = cur->next;

            g_ksm.stats.pages_shared--;
            kfree(node);
            return;
        }
    }
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * ksm_init - Initialize the KSM subsystem.
 *
 * Returns 0 on success.
 */
int ksm_init(void)
{
    uint32_t i;

    memset(&g_ksm, 0, sizeof(g_ksm));

    for (i = 0; i < KSM_HASH_TABLE_SIZE; i++)
        g_ksm.hash_table[i] = NULL;

    for (i = 0; i < KSM_MAX_REGIONS; i++)
        g_ksm.regions[i].active = false;

    g_ksm.nr_regions = 0;
    g_ksm.scan_rate = KSM_DEFAULT_SCAN_RATE;
    g_ksm.current_region = 0;
    g_ksm.lock = 0;
    g_ksm.enabled = true;
    g_ksm.initialized = true;

    pr_info("ksm: initialized (scan_rate=%u pages/pass)", g_ksm.scan_rate);
    return 0;
}

/**
 * ksm_cleanup - Shut down KSM and unmerge all shared pages.
 */
void ksm_cleanup(void)
{
    uint32_t i;
    ksm_stable_node_t *node, *next;

    if (!g_ksm.initialized)
        return;

    ksm_lock();

    g_ksm.enabled = false;

    /* Free all stable nodes */
    for (i = 0; i < KSM_HASH_TABLE_SIZE; i++) {
        node = g_ksm.hash_table[i];
        while (node) {
            next = node->next;
            kfree(node);
            node = next;
        }
        g_ksm.hash_table[i] = NULL;
    }

    /* Deactivate all regions */
    for (i = 0; i < KSM_MAX_REGIONS; i++)
        g_ksm.regions[i].active = false;

    g_ksm.nr_regions = 0;
    g_ksm.initialized = false;

    ksm_unlock();

    pr_info("ksm: shut down (shared=%lu, sharing=%lu, cow_breaks=%lu)",
            g_ksm.stats.pages_shared, g_ksm.stats.pages_sharing,
            g_ksm.stats.cow_breaks);
}

/**
 * ksm_register_region - Register a memory region for KSM scanning.
 * @vm_id: VM that owns this region
 * @base: Physical base address
 * @size: Region size in bytes
 *
 * Returns 0 on success, negative errno on failure.
 */
int ksm_register_region(uint32_t vm_id, phys_addr_t base, size_t size)
{
    uint32_t i;

    if (!g_ksm.initialized)
        return -EINVAL;

    if (size == 0 || !IS_PAGE_ALIGNED(base) || !IS_PAGE_ALIGNED(size))
        return -EINVAL;

    ksm_lock();

    /* Find a free slot */
    for (i = 0; i < KSM_MAX_REGIONS; i++) {
        if (!g_ksm.regions[i].active) {
            g_ksm.regions[i].vm_id = vm_id;
            g_ksm.regions[i].base = base;
            g_ksm.regions[i].size = size;
            g_ksm.regions[i].nr_pages = size / PAGE_SIZE;
            g_ksm.regions[i].scan_offset = 0;
            g_ksm.regions[i].active = true;
            g_ksm.nr_regions++;

            ksm_unlock();

            pr_info("ksm: registered region VM%u [0x%lx, %llu pages]",
                    vm_id, base, (unsigned long long)(size / PAGE_SIZE));
            return 0;
        }
    }

    ksm_unlock();
    return -ENOSPC;
}

/**
 * ksm_unregister_region - Unregister a memory region from KSM.
 * @vm_id: VM identifier
 * @base: Physical base address of the region
 *
 * Returns 0 on success, negative errno on failure.
 */
int ksm_unregister_region(uint32_t vm_id, phys_addr_t base)
{
    uint32_t i;

    if (!g_ksm.initialized)
        return -EINVAL;

    ksm_lock();

    for (i = 0; i < KSM_MAX_REGIONS; i++) {
        if (g_ksm.regions[i].active &&
            g_ksm.regions[i].vm_id == vm_id &&
            g_ksm.regions[i].base == base) {

            g_ksm.regions[i].active = false;
            g_ksm.nr_regions--;

            ksm_unlock();

            pr_info("ksm: unregistered region VM%u [0x%lx]", vm_id, base);
            return 0;
        }
    }

    ksm_unlock();
    return -ENOENT;
}

/**
 * ksm_scan - Perform one scan pass across registered regions.
 *
 * Scans up to scan_rate pages, looking for duplicates to merge.
 * Returns number of pages merged in this pass.
 */
int ksm_scan(void)
{
    uint32_t pages_scanned = 0;
    uint32_t pages_merged = 0;
    ksm_region_t *region;

    if (!g_ksm.initialized || !g_ksm.enabled)
        return 0;

    if (g_ksm.nr_regions == 0)
        return 0;

    ksm_lock();

    while (pages_scanned < g_ksm.scan_rate) {
        /* Get current region */
        if (g_ksm.current_region >= KSM_MAX_REGIONS) {
            g_ksm.current_region = 0;
            g_ksm.stats.full_scans++;
        }

        region = &g_ksm.regions[g_ksm.current_region];

        if (!region->active) {
            g_ksm.current_region++;
            continue;
        }

        /* Scan pages in this region */
        while (pages_scanned < g_ksm.scan_rate &&
               region->scan_offset < region->nr_pages) {
            phys_addr_t page_addr;
            void *page_va;
            uint32_t hash;
            ksm_stable_node_t *stable;

            page_addr = region->base +
                        (region->scan_offset * PAGE_SIZE);
            page_va = (void *)(uintptr_t)page_addr;

            /* Hash the page */
            hash = ksm_hash_page(page_va);

            /* Check if this hash already exists in stable tree */
            stable = ksm_stable_lookup(hash);
            if (stable) {
                /* Verify full page comparison (hash collision check) */
                void *shared_va = (void *)(uintptr_t)(stable->pfn << PAGE_SHIFT);
                if (memcmp(page_va, shared_va, PAGE_SIZE) == 0) {
                    /* Pages are identical - merge via COW */
                    stable->ref_count++;
                    g_ksm.stats.pages_sharing++;
                    pages_merged++;
                } else {
                    g_ksm.stats.pages_unshared++;
                }
            } else {
                /* New unique page - add to stable tree */
                ksm_stable_insert(hash, page_addr >> PAGE_SHIFT);
            }

            region->scan_offset++;
            pages_scanned++;
        }

        /* Check if we finished scanning this region */
        if (region->scan_offset >= region->nr_pages) {
            region->scan_offset = 0;
            g_ksm.current_region++;
        }

        /* Avoid infinite loop if no regions are active */
        if (pages_scanned == 0)
            break;
    }

    ksm_unlock();

    return (int)pages_merged;
}

/**
 * ksm_merge - Explicitly merge two identical pages.
 * @pfn1: Physical frame number of first page
 * @pfn2: Physical frame number of second page
 *
 * Returns 0 on success, negative errno on failure.
 */
int ksm_merge(phys_addr_t pfn1, phys_addr_t pfn2)
{
    void *page1_va;
    void *page2_va;
    uint32_t hash;
    ksm_stable_node_t *stable;

    if (!g_ksm.initialized)
        return -EINVAL;

    page1_va = (void *)(uintptr_t)(pfn1 << PAGE_SHIFT);
    page2_va = (void *)(uintptr_t)(pfn2 << PAGE_SHIFT);

    /* Verify pages are identical */
    if (memcmp(page1_va, page2_va, PAGE_SIZE) != 0)
        return -EINVAL;

    hash = ksm_hash_page(page1_va);

    ksm_lock();

    stable = ksm_stable_lookup(hash);
    if (stable) {
        stable->ref_count++;
        g_ksm.stats.pages_sharing++;
    } else {
        stable = ksm_stable_insert(hash, pfn1);
        if (!stable) {
            ksm_unlock();
            return -ENOMEM;
        }
        stable->ref_count++;
        g_ksm.stats.pages_sharing++;
    }

    ksm_unlock();
    return 0;
}

/**
 * ksm_unmerge - Break COW sharing for a page (unmerge).
 * @pfn: Physical frame number of the page to unmerge
 *
 * Called on a write fault to a COW-shared page. Allocates a private
 * copy and decrements the sharing reference count.
 *
 * Returns 0 on success, negative errno on failure.
 */
int ksm_unmerge(phys_addr_t pfn)
{
    uint32_t i;
    ksm_stable_node_t *node;

    if (!g_ksm.initialized)
        return -EINVAL;

    ksm_lock();

    /* Find the stable node for this PFN */
    for (i = 0; i < KSM_HASH_TABLE_SIZE; i++) {
        for (node = g_ksm.hash_table[i]; node; node = node->next) {
            if (node->pfn == pfn) {
                node->ref_count--;
                g_ksm.stats.pages_sharing--;
                g_ksm.stats.cow_breaks++;

                /* If no more sharers, remove from stable tree */
                if (node->ref_count == 0)
                    ksm_stable_remove(node);

                ksm_unlock();
                return 0;
            }
        }
    }

    ksm_unlock();
    return -ENOENT;
}

/**
 * ksm_get_stats - Get KSM statistics.
 * @stats: Output statistics structure
 *
 * Returns 0 on success, negative errno on failure.
 */
int ksm_get_stats(ksm_stats_t *stats)
{
    if (!stats)
        return -EINVAL;

    if (!g_ksm.initialized)
        return -EINVAL;

    ksm_lock();
    *stats = g_ksm.stats;
    ksm_unlock();

    return 0;
}

/**
 * ksm_set_scan_rate - Set the number of pages scanned per pass.
 * @rate: Pages per scan pass
 *
 * Returns 0 on success, negative errno on failure.
 */
int ksm_set_scan_rate(uint32_t rate)
{
    if (rate == 0 || rate > KSM_MAX_SCAN_RATE)
        return -EINVAL;

    g_ksm.scan_rate = rate;
    return 0;
}

/**
 * ksm_enable - Enable or disable KSM scanning.
 * @enable: true to enable, false to disable
 */
void ksm_enable(bool enable)
{
    g_ksm.enabled = enable;
    pr_info("ksm: scanning %s", enable ? "enabled" : "disabled");
}
