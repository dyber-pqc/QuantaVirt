// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - Physical Memory Management
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Manages physical page frames for the hypervisor. Discovers the physical
 * memory layout from the E820 map (legacy BIOS) or UEFI memory map, then
 * provides page-granular allocation through a buddy allocator.
 *
 * Physical memory is divided into zones:
 *   - DMA:    0 - 16MB    (legacy ISA DMA)
 *   - Normal: 16MB - 4GB  (general-purpose)
 *   - High:   > 4GB       (for guests and large allocations)
 *
 * Each page frame is tracked by a page_frame_t descriptor that records
 * the allocation order, reference count, zone, and flags.
 *
 * Reference: ACPI Specification, E820 memory map
 *            UEFI Specification, GetMemoryMap()
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>

/* ===========================================================================
 * E820 Memory Map Types
 * =========================================================================== */

#define E820_TYPE_USABLE        1
#define E820_TYPE_RESERVED      2
#define E820_TYPE_ACPI_RECLAIM  3
#define E820_TYPE_ACPI_NVS      4
#define E820_TYPE_UNUSABLE      5

#define E820_MAX_ENTRIES        128

typedef struct {
    uint64_t    base;
    uint64_t    length;
    uint32_t    type;
    uint32_t    attributes;     /* Extended attributes (ACPI 3.0+) */
} __packed e820_entry_t;

/* ===========================================================================
 * Memory Zones
 * =========================================================================== */

#define ZONE_DMA                0   /* 0 - 16MB */
#define ZONE_NORMAL             1   /* 16MB - 4GB */
#define ZONE_HIGH               2   /* > 4GB */
#define ZONE_COUNT              3

#define ZONE_DMA_LIMIT          (16ULL * 1024 * 1024)
#define ZONE_NORMAL_LIMIT       (4ULL * 1024 * 1024 * 1024)

static const char *zone_names[ZONE_COUNT] = {
    [ZONE_DMA]    = "DMA",
    [ZONE_NORMAL] = "Normal",
    [ZONE_HIGH]   = "High",
};

/* ===========================================================================
 * Page Frame Descriptor
 * =========================================================================== */

/* Page frame flags */
#define PF_FREE                 0x00
#define PF_ALLOCATED            0x01
#define PF_RESERVED             0x02
#define PF_BUDDY_HEAD           0x04    /* Head of a buddy block */
#define PF_KERNEL               0x08    /* Used by the hypervisor kernel */

typedef struct {
    uint32_t    flags;
    uint32_t    order;      /* Allocation order (buddy system) */
    uint32_t    refcount;   /* Reference count */
    uint8_t     zone;       /* Which zone this page belongs to */
} page_frame_t;

/* ===========================================================================
 * Buddy Allocator
 * =========================================================================== */

#define MAX_ORDER               11  /* Max allocation: 2^11 = 2048 pages = 8MB */

typedef struct {
    /* Free list heads for each order (using PFN indices) */
    uint64_t   *free_list[MAX_ORDER + 1];
    uint32_t    free_count[MAX_ORDER + 1];
} buddy_list_t;

/* ===========================================================================
 * Zone Statistics
 * =========================================================================== */

typedef struct {
    uint64_t    total_pages;
    uint64_t    free_pages;
    uint64_t    reserved_pages;
    uint64_t    allocated_pages;
    phys_addr_t start_addr;
    phys_addr_t end_addr;
} zone_stats_t;

/* ===========================================================================
 * Module State
 * =========================================================================== */

/* E820 map storage */
static e820_entry_t phys_e820_map[E820_MAX_ENTRIES];
static uint32_t phys_e820_count;

/* Page frame array (one entry per physical page) */
static page_frame_t *phys_page_array;
static uint64_t phys_page_count;        /* Total tracked pages */
static phys_addr_t phys_max_addr;       /* Highest usable physical address */

/* Per-zone statistics */
static zone_stats_t phys_zones[ZONE_COUNT];

/* Buddy free lists (simplified: single list per order across all zones) */
static uint64_t *buddy_free[MAX_ORDER + 1];
static uint32_t buddy_free_count[MAX_ORDER + 1];

/* Total free list storage (PFN arrays for buddy lists) */
#define BUDDY_LIST_MAX          65536   /* Max entries per order */
static uint64_t buddy_storage[MAX_ORDER + 1][BUDDY_LIST_MAX];

static bool phys_initialized;

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * phys_addr_to_pfn - Convert physical address to page frame number
 * @addr: Physical address
 */
static inline uint64_t phys_addr_to_pfn(phys_addr_t addr)
{
    return addr >> PAGE_SHIFT;
}

/**
 * pfn_to_phys_addr - Convert page frame number to physical address
 * @pfn: Page frame number
 */
static inline phys_addr_t pfn_to_phys_addr(uint64_t pfn)
{
    return pfn << PAGE_SHIFT;
}

/**
 * phys_zone_for_addr - Determine which zone a physical address belongs to
 * @addr: Physical address
 */
static uint8_t phys_zone_for_addr(phys_addr_t addr)
{
    if (addr < ZONE_DMA_LIMIT)
        return ZONE_DMA;
    if (addr < ZONE_NORMAL_LIMIT)
        return ZONE_NORMAL;
    return ZONE_HIGH;
}

/**
 * e820_type_name - Get a string name for an E820 memory type
 */
static const char *e820_type_name(uint32_t type)
{
    switch (type) {
    case E820_TYPE_USABLE:       return "Usable";
    case E820_TYPE_RESERVED:     return "Reserved";
    case E820_TYPE_ACPI_RECLAIM: return "ACPI Reclaim";
    case E820_TYPE_ACPI_NVS:     return "ACPI NVS";
    case E820_TYPE_UNUSABLE:     return "Unusable";
    default:                     return "Unknown";
    }
}

/* ===========================================================================
 * Buddy Allocator Implementation
 * =========================================================================== */

/**
 * buddy_init - Initialize the buddy allocator free lists
 */
static void buddy_init(void)
{
    uint32_t i;

    for (i = 0; i <= MAX_ORDER; i++) {
        buddy_free[i] = buddy_storage[i];
        buddy_free_count[i] = 0;
    }
}

/**
 * buddy_add_free - Add a page range to the appropriate free list
 * @pfn:   Starting page frame number
 * @order: Allocation order (range covers 2^order pages)
 */
static void buddy_add_free(uint64_t pfn, uint32_t order)
{
    if (order > MAX_ORDER)
        return;

    if (buddy_free_count[order] >= BUDDY_LIST_MAX) {
        pr_warn("phys: buddy free list overflow at order %u\n", order);
        return;
    }

    buddy_free[order][buddy_free_count[order]++] = pfn;

    /* Mark pages as free in the frame array */
    if (pfn < phys_page_count) {
        phys_page_array[pfn].flags = PF_FREE | PF_BUDDY_HEAD;
        phys_page_array[pfn].order = order;
    }
}

/**
 * buddy_remove_free - Remove a page from a free list
 * @pfn:   Page frame number to remove
 * @order: Order of the free list to search
 *
 * Returns 0 if found and removed, -ENOENT if not found.
 */
static int buddy_remove_free(uint64_t pfn, uint32_t order)
{
    uint32_t i;

    for (i = 0; i < buddy_free_count[order]; i++) {
        if (buddy_free[order][i] == pfn) {
            /* Replace with last element (fast removal) */
            buddy_free[order][i] = buddy_free[order][buddy_free_count[order] - 1];
            buddy_free_count[order]--;
            return 0;
        }
    }

    return -ENOENT;
}

/**
 * buddy_alloc - Allocate 2^order contiguous pages
 * @order: Allocation order
 * @zone:  Preferred memory zone
 *
 * Returns the starting PFN, or (uint64_t)-1 on failure.
 */
static uint64_t buddy_alloc(uint32_t order, uint8_t zone)
{
    uint32_t cur_order;

    if (order > MAX_ORDER)
        return (uint64_t)-1;

    /* Look for a free block at the requested order or higher */
    for (cur_order = order; cur_order <= MAX_ORDER; cur_order++) {
        uint32_t i;

        for (i = 0; i < buddy_free_count[cur_order]; i++) {
            uint64_t pfn = buddy_free[cur_order][i];

            /* Check zone preference */
            if (pfn < phys_page_count &&
                phys_page_array[pfn].zone == zone) {

                /* Remove from free list */
                buddy_free[cur_order][i] =
                    buddy_free[cur_order][buddy_free_count[cur_order] - 1];
                buddy_free_count[cur_order]--;

                /* Split down to requested order */
                while (cur_order > order) {
                    cur_order--;
                    uint64_t buddy_pfn = pfn + (1ULL << cur_order);
                    buddy_add_free(buddy_pfn, cur_order);
                }

                /* Mark as allocated */
                if (pfn < phys_page_count) {
                    phys_page_array[pfn].flags = PF_ALLOCATED | PF_BUDDY_HEAD;
                    phys_page_array[pfn].order = order;
                    phys_page_array[pfn].refcount = 1;
                }

                return pfn;
            }
        }
    }

    /* If preferred zone failed, try any zone */
    for (cur_order = order; cur_order <= MAX_ORDER; cur_order++) {
        if (buddy_free_count[cur_order] > 0) {
            uint64_t pfn = buddy_free[cur_order][0];
            buddy_free[cur_order][0] =
                buddy_free[cur_order][buddy_free_count[cur_order] - 1];
            buddy_free_count[cur_order]--;

            while (cur_order > order) {
                cur_order--;
                uint64_t buddy_pfn = pfn + (1ULL << cur_order);
                buddy_add_free(buddy_pfn, cur_order);
            }

            if (pfn < phys_page_count) {
                phys_page_array[pfn].flags = PF_ALLOCATED | PF_BUDDY_HEAD;
                phys_page_array[pfn].order = order;
                phys_page_array[pfn].refcount = 1;
            }

            return pfn;
        }
    }

    return (uint64_t)-1;
}

/**
 * buddy_free_pages - Free a previously allocated page block
 * @pfn:   Starting page frame number
 * @order: Allocation order
 */
static void buddy_free_pages(uint64_t pfn, uint32_t order)
{
    uint64_t buddy_pfn;

    /* Try to merge with buddy */
    while (order < MAX_ORDER) {
        buddy_pfn = pfn ^ (1ULL << order);

        /* Check if buddy is free and at the same order */
        if (buddy_pfn >= phys_page_count)
            break;

        if (phys_page_array[buddy_pfn].flags != (PF_FREE | PF_BUDDY_HEAD) ||
            phys_page_array[buddy_pfn].order != order)
            break;

        /* Remove buddy from free list */
        if (buddy_remove_free(buddy_pfn, order) != 0)
            break;

        /* Merge: use the lower PFN */
        if (buddy_pfn < pfn)
            pfn = buddy_pfn;

        order++;
    }

    /* Add the (possibly merged) block to the free list */
    buddy_add_free(pfn, order);

    /* Update zone stats */
    if (pfn < phys_page_count) {
        uint8_t zone = phys_page_array[pfn].zone;
        phys_zones[zone].free_pages += (1ULL << order);
        phys_zones[zone].allocated_pages -= (1ULL << order);
    }
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * phys_init - Initialize the physical memory manager
 * @e820_map:   Pointer to E820 memory map entries
 * @e820_count: Number of E820 entries
 *
 * Processes the E820 map to discover usable memory, allocates the
 * page frame tracking array, and populates the buddy free lists.
 *
 * Returns 0 on success.
 */
int phys_init(const void *e820_map, uint32_t e820_count)
{
    const e820_entry_t *entries = (const e820_entry_t *)e820_map;
    uint64_t usable_pages = 0;
    uint32_t i;

    if (phys_initialized) {
        pr_warn("phys: already initialized\n");
        return -EALREADY;
    }

    if (!e820_map || e820_count == 0) {
        pr_err("phys: no memory map provided\n");
        return -EINVAL;
    }

    pr_info("phys: processing %u E820 entries\n", e820_count);

    /* Copy E820 map */
    if (e820_count > E820_MAX_ENTRIES)
        e820_count = E820_MAX_ENTRIES;

    memcpy(phys_e820_map, entries, e820_count * sizeof(e820_entry_t));
    phys_e820_count = e820_count;

    /* Find the highest usable address */
    phys_max_addr = 0;
    for (i = 0; i < e820_count; i++) {
        phys_addr_t end = entries[i].base + entries[i].length;

        pr_info("phys: E820 [%2u] 0x%012lx - 0x%012lx  %s\n",
                i, entries[i].base, end - 1,
                e820_type_name(entries[i].type));

        if (entries[i].type == E820_TYPE_USABLE && end > phys_max_addr)
            phys_max_addr = end;
    }

    phys_page_count = phys_addr_to_pfn(ALIGN_UP(phys_max_addr, PAGE_SIZE));
    pr_info("phys: max physical address = 0x%012lx (%lu pages)\n",
            phys_max_addr, phys_page_count);

    /* Allocate page frame array from early heap */
    phys_page_array = kzalloc(phys_page_count * sizeof(page_frame_t));
    if (!phys_page_array) {
        pr_err("phys: failed to allocate page frame array (%lu bytes)\n",
               phys_page_count * sizeof(page_frame_t));
        return -ENOMEM;
    }

    /* Initialize all pages as reserved */
    for (uint64_t p = 0; p < phys_page_count; p++) {
        phys_page_array[p].flags = PF_RESERVED;
        phys_page_array[p].zone = phys_zone_for_addr(pfn_to_phys_addr(p));
        phys_page_array[p].refcount = 0;
        phys_page_array[p].order = 0;
    }

    /* Initialize zones */
    memset(phys_zones, 0, sizeof(phys_zones));
    phys_zones[ZONE_DMA].start_addr = 0;
    phys_zones[ZONE_DMA].end_addr = ZONE_DMA_LIMIT;
    phys_zones[ZONE_NORMAL].start_addr = ZONE_DMA_LIMIT;
    phys_zones[ZONE_NORMAL].end_addr = ZONE_NORMAL_LIMIT;
    phys_zones[ZONE_HIGH].start_addr = ZONE_NORMAL_LIMIT;
    phys_zones[ZONE_HIGH].end_addr = phys_max_addr;

    /* Initialize buddy allocator */
    buddy_init();

    /* Mark usable regions and add to buddy lists */
    for (i = 0; i < e820_count; i++) {
        if (entries[i].type != E820_TYPE_USABLE)
            continue;

        phys_addr_t base = ALIGN_UP(entries[i].base, PAGE_SIZE);
        phys_addr_t end = ALIGN_DOWN(entries[i].base + entries[i].length,
                                      PAGE_SIZE);

        /* Skip first 1MB (used by BIOS, real-mode, etc.) */
        if (base < 0x100000)
            base = 0x100000;

        if (base >= end)
            continue;

        uint64_t start_pfn = phys_addr_to_pfn(base);
        uint64_t end_pfn = phys_addr_to_pfn(end);

        /* Add pages in buddy-sized chunks */
        uint64_t pfn = start_pfn;
        while (pfn < end_pfn) {
            uint32_t order;
            uint64_t max_pages = end_pfn - pfn;

            /* Find the largest order that fits and is properly aligned */
            for (order = MAX_ORDER; order > 0; order--) {
                uint64_t block_size = 1ULL << order;
                if (block_size <= max_pages && (pfn & (block_size - 1)) == 0)
                    break;
            }

            uint64_t block_size = 1ULL << order;

            /* Mark pages as free */
            for (uint64_t p = pfn; p < pfn + block_size && p < phys_page_count; p++) {
                phys_page_array[p].flags = PF_FREE;
                uint8_t zone = phys_page_array[p].zone;
                phys_zones[zone].total_pages++;
                phys_zones[zone].free_pages++;
            }

            buddy_add_free(pfn, order);
            usable_pages += block_size;
            pfn += block_size;
        }
    }

    phys_initialized = true;

    pr_info("phys: initialized with %lu usable pages (%llu MB)\n",
            usable_pages, (unsigned long long)(usable_pages * PAGE_SIZE) / (1024 * 1024));

    for (i = 0; i < ZONE_COUNT; i++) {
        pr_info("phys: zone %-6s: total=%lu free=%lu reserved=%lu\n",
                zone_names[i],
                phys_zones[i].total_pages,
                phys_zones[i].free_pages,
                phys_zones[i].reserved_pages);
    }

    return 0;
}

/* ===========================================================================
 * Public API: Single Page Allocation
 * =========================================================================== */

/**
 * phys_alloc_page - Allocate a single physical page
 *
 * Returns the physical address of the allocated page, or 0 on failure.
 */
phys_addr_t phys_alloc_page(void)
{
    uint64_t pfn;

    if (!phys_initialized)
        return 0;

    pfn = buddy_alloc(0, ZONE_NORMAL);
    if (pfn == (uint64_t)-1) {
        /* Try other zones */
        pfn = buddy_alloc(0, ZONE_HIGH);
        if (pfn == (uint64_t)-1) {
            pfn = buddy_alloc(0, ZONE_DMA);
            if (pfn == (uint64_t)-1) {
                pr_err("phys: out of memory (alloc_page)\n");
                return 0;
            }
        }
    }

    /* Update zone stats */
    uint8_t zone = phys_page_array[pfn].zone;
    phys_zones[zone].free_pages--;
    phys_zones[zone].allocated_pages++;

    return pfn_to_phys_addr(pfn);
}

/**
 * phys_free_page - Free a single physical page
 * @addr: Physical address of the page to free
 */
void phys_free_page(phys_addr_t addr)
{
    uint64_t pfn;

    if (!phys_initialized || !IS_PAGE_ALIGNED(addr))
        return;

    pfn = phys_addr_to_pfn(addr);
    if (pfn >= phys_page_count)
        return;

    if (!(phys_page_array[pfn].flags & PF_ALLOCATED)) {
        pr_warn("phys: double free at PFN %lu (addr 0x%lx)\n", pfn, addr);
        return;
    }

    buddy_free_pages(pfn, 0);
}

/* ===========================================================================
 * Public API: Contiguous Page Allocation
 * =========================================================================== */

/**
 * phys_alloc_pages - Allocate contiguous physical pages
 * @order: Allocation order (allocates 2^order pages)
 *
 * Returns the physical address of the first page, or 0 on failure.
 */
phys_addr_t phys_alloc_pages(uint32_t order)
{
    uint64_t pfn;

    if (!phys_initialized)
        return 0;

    if (order > MAX_ORDER) {
        pr_err("phys: order %u exceeds maximum %u\n", order, MAX_ORDER);
        return 0;
    }

    pfn = buddy_alloc(order, ZONE_NORMAL);
    if (pfn == (uint64_t)-1)
        pfn = buddy_alloc(order, ZONE_HIGH);
    if (pfn == (uint64_t)-1)
        pfn = buddy_alloc(order, ZONE_DMA);

    if (pfn == (uint64_t)-1) {
        pr_err("phys: out of memory (alloc_pages order=%u)\n", order);
        return 0;
    }

    uint8_t zone = phys_page_array[pfn].zone;
    uint64_t count = 1ULL << order;
    phys_zones[zone].free_pages -= count;
    phys_zones[zone].allocated_pages += count;

    return pfn_to_phys_addr(pfn);
}

/**
 * phys_free_pages - Free contiguous physical pages
 * @addr:  Physical address of the first page
 * @order: Order used during allocation
 */
void phys_free_pages(phys_addr_t addr, uint32_t order)
{
    uint64_t pfn;

    if (!phys_initialized || !IS_PAGE_ALIGNED(addr))
        return;

    pfn = phys_addr_to_pfn(addr);
    if (pfn >= phys_page_count)
        return;

    buddy_free_pages(pfn, order);
}

/* ===========================================================================
 * Public API: Statistics
 * =========================================================================== */

/**
 * phys_stats - Report memory statistics per zone
 * @zone:      Zone index (ZONE_DMA, ZONE_NORMAL, ZONE_HIGH)
 * @total:     Output: total pages
 * @free:      Output: free pages
 * @reserved:  Output: reserved pages
 *
 * Returns 0 on success.
 */
int phys_stats(uint8_t zone, uint64_t *total, uint64_t *free,
               uint64_t *reserved)
{
    if (zone >= ZONE_COUNT)
        return -EINVAL;

    if (total)    *total = phys_zones[zone].total_pages;
    if (free)     *free = phys_zones[zone].free_pages;
    if (reserved) *reserved = phys_zones[zone].reserved_pages;

    return 0;
}

/**
 * phys_dump_stats - Print detailed memory statistics
 */
void phys_dump_stats(void)
{
    uint32_t i;
    uint64_t total_free = 0, total_total = 0;

    pr_info("phys: memory statistics\n");
    pr_info("phys: max_addr=0x%012lx page_count=%lu\n",
            phys_max_addr, phys_page_count);

    for (i = 0; i < ZONE_COUNT; i++) {
        pr_info("phys: zone %-6s: total=%-8lu free=%-8lu alloc=%-8lu rsv=%-8lu\n",
                zone_names[i],
                phys_zones[i].total_pages,
                phys_zones[i].free_pages,
                phys_zones[i].allocated_pages,
                phys_zones[i].reserved_pages);
        total_free += phys_zones[i].free_pages;
        total_total += phys_zones[i].total_pages;
    }

    pr_info("phys: total: %lu pages (%llu MB), free: %lu pages (%llu MB)\n",
            total_total, (unsigned long long)(total_total * PAGE_SIZE) / (1024 * 1024),
            total_free, (unsigned long long)(total_free * PAGE_SIZE) / (1024 * 1024));

    /* Buddy allocator state */
    pr_info("phys: buddy allocator:\n");
    for (i = 0; i <= MAX_ORDER; i++) {
        if (buddy_free_count[i] > 0) {
            pr_info("phys:   order %2u (%6llu KB): %u free blocks\n",
                    i, (unsigned long long)(PAGE_SIZE << i) / 1024, buddy_free_count[i]);
        }
    }
}

/**
 * phys_get_total_pages - Return total number of tracked pages
 */
uint64_t phys_get_total_pages(void)
{
    return phys_page_count;
}

/**
 * phys_get_free_pages - Return total number of free pages across all zones
 */
uint64_t phys_get_free_pages(void)
{
    uint64_t free = 0;
    uint32_t i;

    for (i = 0; i < ZONE_COUNT; i++)
        free += phys_zones[i].free_pages;

    return free;
}

/**
 * phys_get_max_addr - Return the highest physical address
 */
phys_addr_t phys_get_max_addr(void)
{
    return phys_max_addr;
}
