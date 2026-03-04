/* ===========================================================================
 * QuantaVirt Hypervisor - Buddy Page Allocator
 * File: hypervisor/core/mm/page_alloc.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * High-level buddy allocator for multi-page physical memory allocations.
 *
 * This module provides:
 *   - Power-of-two buddy allocation for contiguous page blocks
 *   - Free list management per order (0-10, 4KB to 4MB blocks)
 *   - O(log N) allocation and free with buddy coalescing
 *   - NUMA-aware allocation via per-node allocators
 *   - Statistics tracking (total, free, allocated pages)
 *
 * Design:
 *   The buddy system divides physical memory into blocks of sizes that
 *   are powers of two (measured in pages). Each block size is called an
 *   "order":
 *     Order 0:  1 page    (4KB)
 *     Order 1:  2 pages   (8KB)
 *     Order 2:  4 pages   (16KB)
 *     ...
 *     Order 10: 1024 pages (4MB)
 *
 *   Free blocks are maintained in per-order free lists. When a block is
 *   allocated, it may be split into smaller buddies. When freed, adjacent
 *   buddies are coalesced back into larger blocks.
 *
 *   Each page is described by a page_info_t structure that tracks its
 *   status, order, and free-list linkage.
 *
 * Thread Safety:
 *   All operations are protected by a per-node spinlock.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Buddy allocator order range */
#define BUDDY_MAX_ORDER         11      /* Orders 0..10 */
#define BUDDY_MAX_BLOCK_PAGES   (1 << (BUDDY_MAX_ORDER - 1))  /* 1024 pages */

/* Maximum pages managed (256GB / 4KB = 64M pages) */
#define BUDDY_MAX_PAGES         (64ULL * 1024 * 1024)

/* NUMA support */
#define BUDDY_MAX_NODES         8
#define BUDDY_NODE_LOCAL        0       /* Default local node */

/* Page status flags */
#define PAGE_FLAG_FREE          (1 << 0)
#define PAGE_FLAG_BUDDY_HEAD    (1 << 1)    /* Head of a buddy block */
#define PAGE_FLAG_RESERVED      (1 << 2)    /* Cannot be allocated */
#define PAGE_FLAG_ALLOCATED     (1 << 3)

/* ===========================================================================
 * Page Info Structure
 * ===========================================================================
 *
 * Compact per-page descriptor. Stored in a flat array indexed by PFN.
 * Each entry is 32 bytes, so 64M pages requires 2GB. In practice we
 * only allocate descriptors for actual physical memory present.
 */

typedef struct page_info {
    /* Free list linkage (doubly-linked when free) */
    uint64_t    prev_pfn;       /* Previous free page in same order list */
    uint64_t    next_pfn;       /* Next free page in same order list */

    /* Status */
    uint32_t    flags;          /* PAGE_FLAG_* */
    uint8_t     order;          /* Current order (0..10) when free/allocated */
    uint8_t     node;           /* NUMA node */
    uint16_t    _reserved;

    /* Reference counting (for shared pages) */
    uint32_t    refcount;
    uint32_t    _pad;
} page_info_t;

STATIC_ASSERT(sizeof(page_info_t) == 32, "page_info_t must be 32 bytes");

/* ===========================================================================
 * Free List Head
 * ===========================================================================
 *
 * Each order has a free list, stored as a circular doubly-linked list
 * using PFN indices. PFN_NONE indicates an empty list.
 */

#define PFN_NONE    UINT64_MAX

typedef struct free_list {
    uint64_t    head_pfn;       /* First free block PFN, or PFN_NONE */
    uint64_t    count;          /* Number of free blocks at this order */
} free_list_t;

/* ===========================================================================
 * Per-Node Allocator
 * ===========================================================================
 */

typedef struct buddy_node {
    /* Identity */
    uint32_t            node_id;
    bool                active;
    volatile uint32_t   lock;

    /* Page range */
    uint64_t            start_pfn;
    uint64_t            end_pfn;        /* Exclusive */
    uint64_t            total_pages;

    /* Page descriptors (contiguous array) */
    page_info_t         *pages;

    /* Free lists per order */
    free_list_t         free_lists[BUDDY_MAX_ORDER];

    /* Statistics */
    uint64_t            free_pages;
    uint64_t            allocated_pages;
    uint64_t            reserved_pages;
    uint64_t            alloc_calls;
    uint64_t            free_calls;
    uint64_t            alloc_failures;
    uint64_t            split_count;    /* Block splits performed */
    uint64_t            coalesce_count; /* Block merges performed */
} buddy_node_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static buddy_node_t        g_nodes[BUDDY_MAX_NODES];
static uint32_t             g_num_nodes = 0;
static volatile uint32_t    g_alloc_lock = 0;
static bool                 g_initialized = false;

/* ===========================================================================
 * Spinlock Helpers
 * ===========================================================================
 */

static inline void buddy_spin_lock(volatile uint32_t *lock)
{
    while (__sync_lock_test_and_set(lock, 1)) {
        __asm__ __volatile__("pause" ::: "memory");
    }
}

static inline void buddy_spin_unlock(volatile uint32_t *lock)
{
    __sync_lock_release(lock);
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Convert PFN to physical address
 */
static inline uint64_t pfn_to_phys(uint64_t pfn)
{
    return pfn << PAGE_SHIFT;
}

/**
 * Convert physical address to PFN
 */
static inline uint64_t phys_to_pfn(uint64_t phys)
{
    return phys >> PAGE_SHIFT;
}

/**
 * Get the buddy PFN for a block at the given order
 *
 * The buddy of a block at PFN p with order o is at p XOR (1 << o).
 * This works because buddy pairs differ in exactly one bit position.
 */
static inline uint64_t buddy_pfn(uint64_t pfn, uint32_t order)
{
    return pfn ^ (1ULL << order);
}

/**
 * Get page info for a PFN within a node
 */
static inline page_info_t *get_page_info(buddy_node_t *node, uint64_t pfn)
{
    if (pfn < node->start_pfn || pfn >= node->end_pfn) {
        return NULL;
    }
    return &node->pages[pfn - node->start_pfn];
}

/**
 * Find which node a PFN belongs to
 */
static buddy_node_t *find_node_for_pfn(uint64_t pfn)
{
    uint32_t i;

    for (i = 0; i < g_num_nodes; i++) {
        if (g_nodes[i].active &&
            pfn >= g_nodes[i].start_pfn &&
            pfn < g_nodes[i].end_pfn) {
            return &g_nodes[i];
        }
    }
    return NULL;
}

/* ===========================================================================
 * Free List Operations
 * ===========================================================================
 */

/**
 * Add a block to the free list for the given order
 */
static void free_list_add(buddy_node_t *node, uint64_t pfn, uint32_t order)
{
    free_list_t *list = &node->free_lists[order];
    page_info_t *page = get_page_info(node, pfn);

    if (!page) {
        return;
    }

    page->flags = PAGE_FLAG_FREE | PAGE_FLAG_BUDDY_HEAD;
    page->order = (uint8_t)order;

    if (list->head_pfn == PFN_NONE) {
        /* Empty list: point to self */
        page->prev_pfn = pfn;
        page->next_pfn = pfn;
        list->head_pfn = pfn;
    } else {
        /* Insert at head of circular list */
        page_info_t *head = get_page_info(node, list->head_pfn);
        page_info_t *tail = get_page_info(node, head->prev_pfn);

        page->next_pfn = list->head_pfn;
        page->prev_pfn = head->prev_pfn;

        if (tail) {
            tail->next_pfn = pfn;
        }
        head->prev_pfn = pfn;

        list->head_pfn = pfn;
    }

    list->count++;
}

/**
 * Remove a specific block from the free list
 */
static void free_list_remove(buddy_node_t *node, uint64_t pfn, uint32_t order)
{
    free_list_t *list = &node->free_lists[order];
    page_info_t *page = get_page_info(node, pfn);

    if (!page) {
        return;
    }

    if (page->next_pfn == pfn) {
        /* Only element in list */
        list->head_pfn = PFN_NONE;
    } else {
        page_info_t *prev = get_page_info(node, page->prev_pfn);
        page_info_t *next = get_page_info(node, page->next_pfn);

        if (prev) {
            prev->next_pfn = page->next_pfn;
        }
        if (next) {
            next->prev_pfn = page->prev_pfn;
        }

        if (list->head_pfn == pfn) {
            list->head_pfn = page->next_pfn;
        }
    }

    page->prev_pfn = PFN_NONE;
    page->next_pfn = PFN_NONE;
    page->flags &= ~(PAGE_FLAG_FREE | PAGE_FLAG_BUDDY_HEAD);

    list->count--;
}

/**
 * Pop the first block from a free list
 *
 * Returns the PFN of the removed block, or PFN_NONE if empty.
 */
static uint64_t free_list_pop(buddy_node_t *node, uint32_t order)
{
    free_list_t *list = &node->free_lists[order];
    uint64_t pfn;

    if (list->head_pfn == PFN_NONE) {
        return PFN_NONE;
    }

    pfn = list->head_pfn;
    free_list_remove(node, pfn, order);

    return pfn;
}

/* ===========================================================================
 * Buddy Split and Coalesce
 * ===========================================================================
 */

/**
 * Split a block of the given order into two buddies
 *
 * Takes a block at the specified order and splits it, returning the
 * lower half and putting the upper half on the free list at (order-1).
 */
static uint64_t split_block(buddy_node_t *node, uint64_t pfn, uint32_t order)
{
    uint64_t buddy;
    page_info_t *page;

    if (order == 0) {
        /* Cannot split order 0 */
        return pfn;
    }

    /* The upper half buddy goes on the free list at the lower order */
    buddy = pfn + (1ULL << (order - 1));

    page = get_page_info(node, buddy);
    if (page) {
        page->order = (uint8_t)(order - 1);
    }

    free_list_add(node, buddy, order - 1);
    node->split_count++;

    /* Update the lower half's order */
    page = get_page_info(node, pfn);
    if (page) {
        page->order = (uint8_t)(order - 1);
    }

    return pfn;
}

/**
 * Try to coalesce a block with its buddy
 *
 * Checks if the buddy is free and at the same order. If so, merges
 * them into a block at (order+1) and recursively tries to coalesce
 * the larger block.
 *
 * Returns the PFN of the resulting (potentially merged) block.
 */
static uint64_t coalesce_buddies(buddy_node_t *node, uint64_t pfn,
                                 uint32_t order)
{
    uint64_t bpfn;
    page_info_t *buddy_page;

    while (order < BUDDY_MAX_ORDER - 1) {
        bpfn = buddy_pfn(pfn, order);

        /* Check if buddy is within our range */
        if (bpfn < node->start_pfn || bpfn >= node->end_pfn) {
            break;
        }

        buddy_page = get_page_info(node, bpfn);
        if (!buddy_page) {
            break;
        }

        /* Buddy must be free, at the same order, and a buddy head */
        if (!(buddy_page->flags & PAGE_FLAG_FREE) ||
            buddy_page->order != order ||
            !(buddy_page->flags & PAGE_FLAG_BUDDY_HEAD)) {
            break;
        }

        /* Remove buddy from its free list */
        free_list_remove(node, bpfn, order);

        /* The merged block starts at the lower PFN */
        if (bpfn < pfn) {
            pfn = bpfn;
        }

        order++;
        node->coalesce_count++;
    }

    /* Add the (possibly merged) block to the appropriate free list */
    free_list_add(node, pfn, order);

    return pfn;
}

/* ===========================================================================
 * Allocation
 * ===========================================================================
 */

/**
 * Allocate pages from a specific node
 *
 * @param node:     Node to allocate from
 * @param order:    Requested order (0 = 1 page, 1 = 2 pages, etc.)
 *
 * Returns the PFN of the allocated block, or PFN_NONE on failure.
 */
static uint64_t alloc_pages_from_node(buddy_node_t *node, uint32_t order)
{
    uint32_t current_order;
    uint64_t pfn;
    page_info_t *page;

    if (order >= BUDDY_MAX_ORDER) {
        return PFN_NONE;
    }

    buddy_spin_lock(&node->lock);

    node->alloc_calls++;

    /* Search for a free block, starting at the requested order
     * and moving up to larger orders if necessary */
    for (current_order = order; current_order < BUDDY_MAX_ORDER;
         current_order++) {
        if (node->free_lists[current_order].count > 0) {
            break;
        }
    }

    if (current_order >= BUDDY_MAX_ORDER) {
        /* No free blocks large enough */
        node->alloc_failures++;
        buddy_spin_unlock(&node->lock);
        return PFN_NONE;
    }

    /* Pop a block from the free list at current_order */
    pfn = free_list_pop(node, current_order);
    if (pfn == PFN_NONE) {
        node->alloc_failures++;
        buddy_spin_unlock(&node->lock);
        return PFN_NONE;
    }

    /* Split down to the requested order */
    while (current_order > order) {
        pfn = split_block(node, pfn, current_order);
        current_order--;
    }

    /* Mark as allocated */
    page = get_page_info(node, pfn);
    if (page) {
        page->flags = PAGE_FLAG_ALLOCATED | PAGE_FLAG_BUDDY_HEAD;
        page->order = (uint8_t)order;
        page->refcount = 1;
    }

    /* Update statistics */
    uint64_t num_pages = (1ULL << order);
    node->free_pages -= num_pages;
    node->allocated_pages += num_pages;

    buddy_spin_unlock(&node->lock);

    return pfn;
}

/**
 * Free pages back to a node
 *
 * @param node:     Node that owns the pages
 * @param pfn:      PFN of the block to free
 * @param order:    Order of the block
 */
static void free_pages_to_node(buddy_node_t *node, uint64_t pfn,
                               uint32_t order)
{
    page_info_t *page;
    uint64_t num_pages;

    if (order >= BUDDY_MAX_ORDER) {
        serial_print("[page_alloc] ERROR: Invalid free order ");
        serial_print_hex(order);
        serial_print("\n");
        return;
    }

    buddy_spin_lock(&node->lock);

    node->free_calls++;

    page = get_page_info(node, pfn);
    if (!page) {
        buddy_spin_unlock(&node->lock);
        serial_print("[page_alloc] ERROR: Invalid PFN in free\n");
        return;
    }

    /* Sanity checks */
    if (page->flags & PAGE_FLAG_FREE) {
        buddy_spin_unlock(&node->lock);
        serial_print("[page_alloc] ERROR: Double free of PFN ");
        serial_print_hex(pfn);
        serial_print("\n");
        return;
    }

    if (page->flags & PAGE_FLAG_RESERVED) {
        buddy_spin_unlock(&node->lock);
        serial_print("[page_alloc] ERROR: Freeing reserved page PFN ");
        serial_print_hex(pfn);
        serial_print("\n");
        return;
    }

    /* Decrement refcount */
    if (page->refcount > 1) {
        page->refcount--;
        buddy_spin_unlock(&node->lock);
        return;
    }

    /* Clear the page info for all pages in the block */
    num_pages = (1ULL << order);
    for (uint64_t i = 0; i < num_pages; i++) {
        page_info_t *p = get_page_info(node, pfn + i);
        if (p) {
            p->flags = 0;
            p->refcount = 0;
        }
    }

    /* Update statistics */
    node->free_pages += num_pages;
    node->allocated_pages -= num_pages;

    /* Coalesce with buddies */
    coalesce_buddies(node, pfn, order);

    buddy_spin_unlock(&node->lock);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * page_alloc_init - Initialize the buddy page allocator
 * @phys_start:     Start of physical memory region
 * @phys_end:       End of physical memory region (exclusive)
 * @node_id:        NUMA node ID
 *
 * Initializes a buddy allocator for the given physical memory range.
 * All pages in the range are initially marked as free.
 *
 * The page descriptor array is allocated from the beginning of the
 * memory region itself (bootstrap allocation).
 *
 * Returns 0 on success, negative errno on error.
 */
int page_alloc_buddy_init(uint64_t phys_start, uint64_t phys_end,
                          uint32_t node_id)
{
    buddy_node_t *node;
    uint64_t start_pfn, end_pfn, total_pages;
    uint64_t desc_size, desc_pages;
    uint64_t pfn;
    uint32_t order;

    serial_print("[page_alloc] Initializing buddy allocator:\n");
    serial_print("  Range: ");
    serial_print_hex(phys_start);
    serial_print(" - ");
    serial_print_hex(phys_end);
    serial_print(", node ");
    serial_print_hex(node_id);
    serial_print("\n");

    /* Validate parameters */
    if (phys_start >= phys_end) {
        serial_print("[page_alloc] ERROR: Invalid memory range\n");
        return -EINVAL;
    }

    if (node_id >= BUDDY_MAX_NODES) {
        serial_print("[page_alloc] ERROR: Invalid node ID\n");
        return -EINVAL;
    }

    /* Align to page boundaries */
    phys_start = ALIGN_UP(phys_start, PAGE_SIZE);
    phys_end = ALIGN_DOWN(phys_end, PAGE_SIZE);

    start_pfn = phys_to_pfn(phys_start);
    end_pfn = phys_to_pfn(phys_end);
    total_pages = end_pfn - start_pfn;

    if (total_pages == 0) {
        serial_print("[page_alloc] ERROR: No pages in range\n");
        return -EINVAL;
    }

    /* Find or create node */
    buddy_spin_lock(&g_alloc_lock);

    node = &g_nodes[node_id];
    if (node->active) {
        buddy_spin_unlock(&g_alloc_lock);
        serial_print("[page_alloc] ERROR: Node already initialized\n");
        return -EEXIST;
    }

    /* Initialize node */
    memset(node, 0, sizeof(*node));
    node->node_id = node_id;
    node->start_pfn = start_pfn;
    node->end_pfn = end_pfn;
    node->total_pages = total_pages;
    node->lock = 0;

    /* Calculate descriptor array size */
    desc_size = total_pages * sizeof(page_info_t);
    desc_pages = (desc_size + PAGE_SIZE - 1) / PAGE_SIZE;

    serial_print("  Total pages: ");
    serial_print_hex(total_pages);
    serial_print("\n  Descriptor array: ");
    serial_print_hex(desc_size);
    serial_print(" bytes (");
    serial_print_hex(desc_pages);
    serial_print(" pages)\n");

    /* Bootstrap: use the start of the memory region for descriptors.
     * This means we use identity mapping (phys addr = virtual addr). */
    node->pages = (page_info_t *)(uintptr_t)phys_start;
    memset(node->pages, 0, desc_size);

    /* Adjust start to account for the descriptor array */
    uint64_t usable_start_pfn = start_pfn + desc_pages;

    /* Reserve descriptor pages */
    for (pfn = start_pfn; pfn < usable_start_pfn && pfn < end_pfn; pfn++) {
        page_info_t *page = &node->pages[pfn - start_pfn];
        page->flags = PAGE_FLAG_RESERVED;
        page->order = 0;
        page->node = (uint8_t)node_id;
        page->refcount = 0;
        node->reserved_pages++;
    }

    /* Initialize free lists */
    for (order = 0; order < BUDDY_MAX_ORDER; order++) {
        node->free_lists[order].head_pfn = PFN_NONE;
        node->free_lists[order].count = 0;
    }

    /* Add all usable pages to the buddy system.
     * We try to add the largest possible blocks first. */
    pfn = usable_start_pfn;
    while (pfn < end_pfn) {
        /* Find the largest order block that:
         * 1. Fits within the remaining range
         * 2. Is naturally aligned */
        order = BUDDY_MAX_ORDER - 1;
        while (order > 0) {
            uint64_t block_pages = (1ULL << order);
            uint64_t aligned_pfn = ALIGN_UP(pfn, block_pages);

            /* Check alignment and fit */
            if (aligned_pfn == pfn &&
                pfn + block_pages <= end_pfn) {
                break;
            }
            order--;
        }

        uint64_t block_pages = (1ULL << order);

        /* Check if even order 0 fits */
        if (pfn + block_pages > end_pfn) {
            break;
        }

        /* Initialize page descriptors for this block */
        for (uint64_t i = 0; i < block_pages; i++) {
            page_info_t *page = &node->pages[(pfn + i) - start_pfn];
            page->node = (uint8_t)node_id;
            page->refcount = 0;
        }

        /* Add to free list */
        free_list_add(node, pfn, order);
        node->free_pages += block_pages;

        pfn += block_pages;
    }

    node->active = true;

    if (node_id >= g_num_nodes) {
        g_num_nodes = node_id + 1;
    }

    g_initialized = true;

    buddy_spin_unlock(&g_alloc_lock);

    serial_print("  Usable pages: ");
    serial_print_hex(node->free_pages);
    serial_print(" (");
    serial_print_hex(node->free_pages * PAGE_SIZE / (1024 * 1024));
    serial_print(" MB)\n");
    serial_print("  Reserved: ");
    serial_print_hex(node->reserved_pages);
    serial_print(" pages\n");
    serial_print("[page_alloc] Buddy allocator ready\n");

    return 0;
}

/* Forward declaration (defined below) */
uint64_t alloc_pages_node(uint32_t order, uint32_t node_id);

/**
 * alloc_pages - Allocate contiguous pages
 * @order:  Allocation order (0 = 1 page, 1 = 2 pages, ... 10 = 1024 pages)
 *
 * Allocates 2^order contiguous pages from any available NUMA node,
 * preferring the local node.
 *
 * Returns physical address of the allocated block, or 0 on failure.
 */
uint64_t alloc_pages(uint32_t order)
{
    return alloc_pages_node(order, BUDDY_NODE_LOCAL);
}

/**
 * alloc_pages_node - Allocate contiguous pages from a specific NUMA node
 * @order:      Allocation order
 * @node_id:    Preferred NUMA node
 *
 * Tries the preferred node first. If that fails, falls back to other
 * nodes in round-robin order.
 *
 * Returns physical address of the allocated block, or 0 on failure.
 */
uint64_t alloc_pages_node(uint32_t order, uint32_t node_id)
{
    uint64_t pfn;
    uint32_t i;

    if (!g_initialized) {
        serial_print("[page_alloc] ERROR: Allocator not initialized\n");
        return 0;
    }

    if (order >= BUDDY_MAX_ORDER) {
        serial_print("[page_alloc] ERROR: Order ");
        serial_print_hex(order);
        serial_print(" exceeds maximum ");
        serial_print_hex(BUDDY_MAX_ORDER - 1);
        serial_print("\n");
        return 0;
    }

    /* Try preferred node first */
    if (node_id < g_num_nodes && g_nodes[node_id].active) {
        pfn = alloc_pages_from_node(&g_nodes[node_id], order);
        if (pfn != PFN_NONE) {
            return pfn_to_phys(pfn);
        }
    }

    /* Fallback: try all other nodes */
    for (i = 0; i < g_num_nodes; i++) {
        if (i == node_id || !g_nodes[i].active) {
            continue;
        }

        pfn = alloc_pages_from_node(&g_nodes[i], order);
        if (pfn != PFN_NONE) {
            return pfn_to_phys(pfn);
        }
    }

    serial_print("[page_alloc] ERROR: Failed to allocate ");
    serial_print_hex(1 << order);
    serial_print(" pages\n");

    return 0;
}

/**
 * alloc_pages_zero - Allocate and zero-fill contiguous pages
 * @order:  Allocation order
 *
 * Returns physical address of the allocated block, or 0 on failure.
 */
uint64_t alloc_pages_zero(uint32_t order)
{
    uint64_t phys = alloc_pages(order);

    if (phys) {
        /* Identity mapping: phys == virt */
        memset((void *)(uintptr_t)phys, 0,
               (1ULL << order) * PAGE_SIZE);
    }

    return phys;
}

/**
 * free_pages - Free previously allocated pages
 * @phys:   Physical address returned by alloc_pages
 * @order:  Same order used for allocation
 *
 * Returns the block to the buddy free lists and attempts to coalesce
 * with adjacent free buddies.
 */
void free_pages(uint64_t phys, uint32_t order)
{
    uint64_t pfn;
    buddy_node_t *node;

    if (!g_initialized) {
        return;
    }

    if (!IS_PAGE_ALIGNED(phys)) {
        serial_print("[page_alloc] ERROR: Unaligned free address ");
        serial_print_hex(phys);
        serial_print("\n");
        return;
    }

    if (order >= BUDDY_MAX_ORDER) {
        serial_print("[page_alloc] ERROR: Invalid free order\n");
        return;
    }

    pfn = phys_to_pfn(phys);

    /* Find the owning node */
    node = find_node_for_pfn(pfn);
    if (!node) {
        serial_print("[page_alloc] ERROR: PFN ");
        serial_print_hex(pfn);
        serial_print(" does not belong to any node\n");
        return;
    }

    free_pages_to_node(node, pfn, order);
}

/**
 * alloc_page - Convenience: allocate a single page
 *
 * Returns physical address, or 0 on failure.
 */
uint64_t alloc_page(void)
{
    return alloc_pages(0);
}

/**
 * free_page - Convenience: free a single page
 * @phys:   Physical address of the page
 */
void free_page(uint64_t phys)
{
    free_pages(phys, 0);
}

/**
 * alloc_page_zero - Convenience: allocate and zero a single page
 *
 * Returns physical address, or 0 on failure.
 */
uint64_t alloc_page_zero(void)
{
    return alloc_pages_zero(0);
}

/* ===========================================================================
 * Page Reference Counting
 * ===========================================================================
 */

/**
 * page_get - Increment reference count on a page
 * @phys:   Physical address
 *
 * Returns 0 on success, negative errno on error.
 */
int page_get(uint64_t phys)
{
    uint64_t pfn = phys_to_pfn(phys);
    buddy_node_t *node;
    page_info_t *page;

    node = find_node_for_pfn(pfn);
    if (!node) {
        return -EINVAL;
    }

    buddy_spin_lock(&node->lock);

    page = get_page_info(node, pfn);
    if (!page || !(page->flags & PAGE_FLAG_ALLOCATED)) {
        buddy_spin_unlock(&node->lock);
        return -EINVAL;
    }

    page->refcount++;

    buddy_spin_unlock(&node->lock);

    return 0;
}

/**
 * page_put - Decrement reference count and free if zero
 * @phys:   Physical address
 *
 * Returns 0 on success, 1 if page was freed, negative errno on error.
 */
int page_put(uint64_t phys)
{
    uint64_t pfn = phys_to_pfn(phys);
    buddy_node_t *node;
    page_info_t *page;

    node = find_node_for_pfn(pfn);
    if (!node) {
        return -EINVAL;
    }

    buddy_spin_lock(&node->lock);

    page = get_page_info(node, pfn);
    if (!page || !(page->flags & PAGE_FLAG_ALLOCATED)) {
        buddy_spin_unlock(&node->lock);
        return -EINVAL;
    }

    if (page->refcount <= 1) {
        buddy_spin_unlock(&node->lock);
        free_pages_to_node(node, pfn, page->order);
        return 1;
    }

    page->refcount--;

    buddy_spin_unlock(&node->lock);

    return 0;
}

/* ===========================================================================
 * Statistics and Debug
 * ===========================================================================
 */

/**
 * page_alloc_get_free_pages - Get total free pages across all nodes
 *
 * Returns total number of free pages.
 */
uint64_t page_alloc_get_free_pages(void)
{
    uint64_t total = 0;
    uint32_t i;

    for (i = 0; i < g_num_nodes; i++) {
        if (g_nodes[i].active) {
            total += g_nodes[i].free_pages;
        }
    }

    return total;
}

/**
 * page_alloc_get_total_pages - Get total managed pages across all nodes
 *
 * Returns total number of managed pages.
 */
uint64_t page_alloc_get_total_pages(void)
{
    uint64_t total = 0;
    uint32_t i;

    for (i = 0; i < g_num_nodes; i++) {
        if (g_nodes[i].active) {
            total += g_nodes[i].total_pages;
        }
    }

    return total;
}

/**
 * page_alloc_get_allocated_pages - Get total allocated pages
 *
 * Returns total number of allocated pages.
 */
uint64_t page_alloc_get_allocated_pages(void)
{
    uint64_t total = 0;
    uint32_t i;

    for (i = 0; i < g_num_nodes; i++) {
        if (g_nodes[i].active) {
            total += g_nodes[i].allocated_pages;
        }
    }

    return total;
}

/**
 * page_alloc_dump - Dump allocator state for debugging
 */
void page_alloc_dump(void)
{
    uint32_t i, order;

    serial_print("\n[page_alloc] Buddy Allocator Status\n");
    serial_print("===================================\n");

    for (i = 0; i < g_num_nodes; i++) {
        buddy_node_t *node = &g_nodes[i];

        if (!node->active) {
            continue;
        }

        buddy_spin_lock(&node->lock);

        serial_print("\nNode ");
        serial_print_hex(node->node_id);
        serial_print(":\n");
        serial_print("  Range: PFN ");
        serial_print_hex(node->start_pfn);
        serial_print(" - ");
        serial_print_hex(node->end_pfn);
        serial_print(" (");
        serial_print_hex(node->total_pages);
        serial_print(" pages)\n");
        serial_print("  Free:      ");
        serial_print_hex(node->free_pages);
        serial_print(" pages (");
        serial_print_hex(node->free_pages * PAGE_SIZE / (1024 * 1024));
        serial_print(" MB)\n");
        serial_print("  Allocated: ");
        serial_print_hex(node->allocated_pages);
        serial_print(" pages\n");
        serial_print("  Reserved:  ");
        serial_print_hex(node->reserved_pages);
        serial_print(" pages\n");
        serial_print("  Allocs:    ");
        serial_print_hex(node->alloc_calls);
        serial_print(" (fails: ");
        serial_print_hex(node->alloc_failures);
        serial_print(")\n");
        serial_print("  Frees:     ");
        serial_print_hex(node->free_calls);
        serial_print("\n");
        serial_print("  Splits:    ");
        serial_print_hex(node->split_count);
        serial_print(", Merges: ");
        serial_print_hex(node->coalesce_count);
        serial_print("\n");

        serial_print("  Free lists:\n");
        for (order = 0; order < BUDDY_MAX_ORDER; order++) {
            free_list_t *list = &node->free_lists[order];

            if (list->count == 0) {
                continue;
            }

            serial_print("    Order ");
            serial_print_hex(order);
            serial_print(" (");
            serial_print_hex((1 << order) * 4);
            serial_print(" KB): ");
            serial_print_hex(list->count);
            serial_print(" blocks (");
            serial_print_hex(list->count * (1ULL << order));
            serial_print(" pages)\n");
        }

        buddy_spin_unlock(&node->lock);
    }

    serial_print("\n  Global totals:\n");
    serial_print("    Total pages:     ");
    serial_print_hex(page_alloc_get_total_pages());
    serial_print("\n    Free pages:      ");
    serial_print_hex(page_alloc_get_free_pages());
    serial_print("\n    Allocated pages: ");
    serial_print_hex(page_alloc_get_allocated_pages());
    serial_print("\n===================================\n\n");
}

/**
 * page_alloc_verify_node - Verify allocator integrity for a node
 * @node_id:    NUMA node ID to verify
 *
 * Walks the free lists and checks consistency.
 *
 * Returns 0 if consistent, negative errno if corrupted.
 */
int page_alloc_verify_node(uint32_t node_id)
{
    buddy_node_t *node;
    uint32_t order;
    uint64_t total_free_counted = 0;

    if (node_id >= g_num_nodes) {
        return -EINVAL;
    }

    node = &g_nodes[node_id];
    if (!node->active) {
        return -ENOENT;
    }

    buddy_spin_lock(&node->lock);

    for (order = 0; order < BUDDY_MAX_ORDER; order++) {
        free_list_t *list = &node->free_lists[order];
        uint64_t block_pages = (1ULL << order);

        if (list->head_pfn == PFN_NONE) {
            if (list->count != 0) {
                serial_print("[page_alloc] VERIFY FAIL: Empty list "
                             "with non-zero count at order ");
                serial_print_hex(order);
                serial_print("\n");
                buddy_spin_unlock(&node->lock);
                return -EIO;
            }
            continue;
        }

        /* Walk the circular list and count entries */
        uint64_t count = 0;
        uint64_t pfn = list->head_pfn;
        uint64_t max_walk = list->count + 1;

        do {
            page_info_t *page = get_page_info(node, pfn);
            if (!page) {
                serial_print("[page_alloc] VERIFY FAIL: Invalid PFN "
                             "in free list\n");
                buddy_spin_unlock(&node->lock);
                return -EIO;
            }

            if (!(page->flags & PAGE_FLAG_FREE)) {
                serial_print("[page_alloc] VERIFY FAIL: Non-free page "
                             "in free list\n");
                buddy_spin_unlock(&node->lock);
                return -EIO;
            }

            if (page->order != order) {
                serial_print("[page_alloc] VERIFY FAIL: Wrong order "
                             "in free list\n");
                buddy_spin_unlock(&node->lock);
                return -EIO;
            }

            total_free_counted += block_pages;
            count++;
            pfn = page->next_pfn;

            if (count > max_walk) {
                serial_print("[page_alloc] VERIFY FAIL: Circular list "
                             "corruption\n");
                buddy_spin_unlock(&node->lock);
                return -EIO;
            }
        } while (pfn != list->head_pfn);

        if (count != list->count) {
            serial_print("[page_alloc] VERIFY FAIL: Count mismatch "
                         "at order ");
            serial_print_hex(order);
            serial_print("\n");
            buddy_spin_unlock(&node->lock);
            return -EIO;
        }
    }

    if (total_free_counted != node->free_pages) {
        serial_print("[page_alloc] VERIFY FAIL: Total free count mismatch\n");
        buddy_spin_unlock(&node->lock);
        return -EIO;
    }

    buddy_spin_unlock(&node->lock);

    serial_print("[page_alloc] Node ");
    serial_print_hex(node_id);
    serial_print(" integrity verified OK\n");

    return 0;
}

/* ===========================================================================
 * Subsystem Init/Shutdown
 * ===========================================================================
 */

/**
 * page_alloc_subsystem_init - Initialize the page allocator subsystem
 *
 * Clears global state. Individual NUMA nodes must still be initialized
 * via page_alloc_buddy_init() for each memory region.
 *
 * Returns 0 on success.
 */
int page_alloc_subsystem_init(void)
{
    serial_print("[page_alloc] Initializing page allocator subsystem...\n");

    memset(g_nodes, 0, sizeof(g_nodes));
    g_num_nodes = 0;
    g_alloc_lock = 0;
    g_initialized = false;

    serial_print("[page_alloc] Page allocator subsystem initialized "
                 "(max orders: ");
    serial_print_hex(BUDDY_MAX_ORDER);
    serial_print(", max block: ");
    serial_print_hex(BUDDY_MAX_BLOCK_PAGES * 4);
    serial_print(" KB, max nodes: ");
    serial_print_hex(BUDDY_MAX_NODES);
    serial_print(")\n");

    return 0;
}

/**
 * page_alloc_subsystem_shutdown - Shutdown the page allocator subsystem
 */
void page_alloc_subsystem_shutdown(void)
{
    serial_print("[page_alloc] Shutting down page allocator subsystem...\n");

    /* Dump final stats */
    page_alloc_dump();

    /* Mark all nodes inactive */
    for (uint32_t i = 0; i < BUDDY_MAX_NODES; i++) {
        g_nodes[i].active = false;
    }

    g_initialized = false;
    g_num_nodes = 0;

    serial_print("[page_alloc] Page allocator subsystem shutdown complete\n");
}
