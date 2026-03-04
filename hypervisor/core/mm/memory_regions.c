/* ===========================================================================
 * QuantaVirt Hypervisor - Memory Region Management
 * File: hypervisor/core/mm/memory_regions.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages the physical memory map as a sorted, non-overlapping set of
 * typed memory regions. Used to track RAM, MMIO, ROM, reserved, and
 * device memory areas for both the hypervisor and guest VMs.
 *
 * Design:
 *   - Regions stored in a sorted array (by base address) for O(log n)
 *     lookup via binary search
 *   - Overlap detection on insert to maintain invariant
 *   - Each region has a type, permission flags, and optional name
 *   - The memory map can be dumped for debugging (memregion_print_map)
 *
 * Thread Safety:
 *   Protected by a global region lock.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define MEMREGION_MAX           128
#define MEMREGION_NAME_LEN      32

/* Memory region types */
#define MEMREGION_TYPE_RAM      0       /* Normal RAM */
#define MEMREGION_TYPE_MMIO     1       /* Memory-mapped I/O */
#define MEMREGION_TYPE_ROM      2       /* Read-only memory */
#define MEMREGION_TYPE_RESERVED 3       /* Reserved (firmware, ACPI, etc.) */
#define MEMREGION_TYPE_DEVICE   4       /* Device memory */
#define MEMREGION_TYPE_HOLE     5       /* Memory hole */

/* Region flags */
#define MEMREGION_FLAG_READ     (1U << 0)
#define MEMREGION_FLAG_WRITE    (1U << 1)
#define MEMREGION_FLAG_EXEC     (1U << 2)
#define MEMREGION_FLAG_CACHE    (1U << 3)   /* Cacheable */
#define MEMREGION_FLAG_DMA      (1U << 4)   /* DMA-capable */

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * A single memory region descriptor.
 */
typedef struct memregion {
    phys_addr_t base;                   /* Base physical address */
    size_t      size;                   /* Region size in bytes */
    uint32_t    type;                   /* MEMREGION_TYPE_* */
    uint32_t    flags;                  /* MEMREGION_FLAG_* */
    char        name[MEMREGION_NAME_LEN]; /* Human-readable name */
    bool        active;
} memregion_t;

/**
 * Global memory region map.
 */
typedef struct memregion_map {
    memregion_t         regions[MEMREGION_MAX];
    uint32_t            count;
    volatile uint32_t   lock;
    bool                initialized;
} memregion_map_t;

static memregion_map_t g_memmap;

extern void *memset(void *s, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);

/* ===========================================================================
 * Locking
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void memregion_lock(void)
{
    while (__sync_lock_test_and_set(&g_memmap.lock, 1))
        cpu_relax();
}

static inline void memregion_unlock(void)
{
    __sync_lock_release(&g_memmap.lock);
}

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * str_copy - Copy a string with bounds checking.
 * @dst: Destination buffer
 * @src: Source string
 * @max: Maximum characters to copy (including null terminator)
 */
static void str_copy(char *dst, const char *src, size_t max)
{
    size_t i;

    for (i = 0; i < max - 1 && src[i] != '\0'; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

/**
 * region_type_name - Get human-readable name for a region type.
 * @type: MEMREGION_TYPE_* value
 */
static const char *region_type_name(uint32_t type)
{
    switch (type) {
    case MEMREGION_TYPE_RAM:        return "RAM";
    case MEMREGION_TYPE_MMIO:       return "MMIO";
    case MEMREGION_TYPE_ROM:        return "ROM";
    case MEMREGION_TYPE_RESERVED:   return "Reserved";
    case MEMREGION_TYPE_DEVICE:     return "Device";
    case MEMREGION_TYPE_HOLE:       return "Hole";
    default:                        return "Unknown";
    }
}

/**
 * regions_overlap - Check if two address ranges overlap.
 * @base1: Start of first range
 * @size1: Size of first range
 * @base2: Start of second range
 * @size2: Size of second range
 */
static bool regions_overlap(phys_addr_t base1, size_t size1,
                            phys_addr_t base2, size_t size2)
{
    phys_addr_t end1 = base1 + size1;
    phys_addr_t end2 = base2 + size2;

    return (base1 < end2) && (base2 < end1);
}

/**
 * insert_sorted - Insert a region maintaining sorted order by base address.
 * @region: Region to insert
 *
 * Returns index of inserted region, or -1 on failure.
 */
static int insert_sorted(const memregion_t *region)
{
    uint32_t i;
    int insert_pos;

    if (g_memmap.count >= MEMREGION_MAX)
        return -1;

    /* Find insertion point */
    insert_pos = (int)g_memmap.count;
    for (i = 0; i < g_memmap.count; i++) {
        if (region->base < g_memmap.regions[i].base) {
            insert_pos = (int)i;
            break;
        }
    }

    /* Shift elements right to make room */
    for (i = g_memmap.count; i > (uint32_t)insert_pos; i--)
        g_memmap.regions[i] = g_memmap.regions[i - 1];

    g_memmap.regions[insert_pos] = *region;
    g_memmap.count++;

    return insert_pos;
}

/**
 * binary_search - Find region containing an address using binary search.
 * @addr: Physical address to search for
 *
 * Returns index of containing region, or -1 if not found.
 */
static int binary_search(phys_addr_t addr)
{
    int low = 0;
    int high = (int)g_memmap.count - 1;

    while (low <= high) {
        int mid = low + (high - low) / 2;
        memregion_t *r = &g_memmap.regions[mid];

        if (addr < r->base) {
            high = mid - 1;
        } else if (addr >= r->base + r->size) {
            low = mid + 1;
        } else {
            return mid;
        }
    }

    return -1;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * memregion_init - Initialize the memory region manager.
 *
 * Returns 0 on success.
 */
int memregion_init(void)
{
    uint32_t i;

    g_memmap.count = 0;
    g_memmap.lock = 0;

    for (i = 0; i < MEMREGION_MAX; i++) {
        memset(&g_memmap.regions[i], 0, sizeof(memregion_t));
        g_memmap.regions[i].active = false;
    }

    g_memmap.initialized = true;

    pr_info("memregion: initialized (max %u regions)", MEMREGION_MAX);
    return 0;
}

/**
 * memregion_add - Add a memory region to the map.
 * @base: Physical base address (must be page-aligned)
 * @size: Region size in bytes (must be page-aligned)
 * @type: MEMREGION_TYPE_* value
 * @flags: MEMREGION_FLAG_* flags
 * @name: Human-readable region name (or NULL)
 *
 * Returns 0 on success, negative errno on failure.
 * Fails if the region overlaps an existing region.
 */
int memregion_add(phys_addr_t base, size_t size, uint32_t type,
                  uint32_t flags, const char *name)
{
    memregion_t region;
    uint32_t i;
    int ret;

    if (!g_memmap.initialized)
        return -EINVAL;

    if (size == 0)
        return -EINVAL;

    if (!IS_PAGE_ALIGNED(base) || !IS_PAGE_ALIGNED(size))
        return -EINVAL;

    memregion_lock();

    /* Check for overlap with existing regions */
    for (i = 0; i < g_memmap.count; i++) {
        if (g_memmap.regions[i].active &&
            regions_overlap(base, size,
                          g_memmap.regions[i].base,
                          g_memmap.regions[i].size)) {
            memregion_unlock();
            pr_err("memregion: overlap with existing region '%s' at 0x%llx",
                   g_memmap.regions[i].name, g_memmap.regions[i].base);
            return -EEXIST;
        }
    }

    /* Build region descriptor */
    memset(&region, 0, sizeof(region));
    region.base = base;
    region.size = size;
    region.type = type;
    region.flags = flags;
    region.active = true;

    if (name)
        str_copy(region.name, name, MEMREGION_NAME_LEN);
    else
        str_copy(region.name, region_type_name(type), MEMREGION_NAME_LEN);

    ret = insert_sorted(&region);
    if (ret < 0) {
        memregion_unlock();
        return -ENOSPC;
    }

    memregion_unlock();

    pr_info("memregion: added '%s' [0x%llx - 0x%llx] %s (%llu KB)",
            region.name, base, base + size,
            region_type_name(type), size / 1024);
    return 0;
}

/**
 * memregion_remove - Remove a memory region from the map.
 * @base: Base address of the region to remove
 *
 * Returns 0 on success, -ENOENT if not found.
 */
int memregion_remove(phys_addr_t base)
{
    uint32_t i;

    if (!g_memmap.initialized)
        return -EINVAL;

    memregion_lock();

    for (i = 0; i < g_memmap.count; i++) {
        if (g_memmap.regions[i].base == base) {
            char name[MEMREGION_NAME_LEN];
            str_copy(name, g_memmap.regions[i].name, MEMREGION_NAME_LEN);

            /* Shift elements left to fill the gap */
            uint32_t j;
            for (j = i; j < g_memmap.count - 1; j++)
                g_memmap.regions[j] = g_memmap.regions[j + 1];

            g_memmap.count--;
            memset(&g_memmap.regions[g_memmap.count], 0,
                   sizeof(memregion_t));

            memregion_unlock();

            pr_info("memregion: removed '%s' at 0x%llx", name, base);
            return 0;
        }
    }

    memregion_unlock();
    return -ENOENT;
}

/**
 * memregion_find - Find the memory region containing an address.
 * @addr: Physical address to look up
 *
 * Returns pointer to the region descriptor, or NULL if the address
 * does not fall within any registered region.
 */
const memregion_t *memregion_find(phys_addr_t addr)
{
    int idx;

    if (!g_memmap.initialized)
        return NULL;

    memregion_lock();
    idx = binary_search(addr);
    memregion_unlock();

    if (idx < 0)
        return NULL;

    return &g_memmap.regions[idx];
}

/**
 * memregion_find_by_name - Find a memory region by name.
 * @name: Region name to search for
 *
 * Returns pointer to the region descriptor, or NULL if not found.
 */
const memregion_t *memregion_find_by_name(const char *name)
{
    uint32_t i;

    if (!g_memmap.initialized || !name)
        return NULL;

    memregion_lock();

    for (i = 0; i < g_memmap.count; i++) {
        const char *rname = g_memmap.regions[i].name;
        const char *s = name;
        bool match = true;

        while (*s && *rname) {
            if (*s != *rname) {
                match = false;
                break;
            }
            s++;
            rname++;
        }

        if (match && *s == '\0' && *rname == '\0') {
            memregion_unlock();
            return &g_memmap.regions[i];
        }
    }

    memregion_unlock();
    return NULL;
}

/**
 * memregion_get_count - Get number of registered regions.
 */
uint32_t memregion_get_count(void)
{
    return g_memmap.count;
}

/**
 * memregion_get - Get a region by index.
 * @index: Region index (0-based)
 *
 * Returns pointer to region, or NULL if index is out of range.
 */
const memregion_t *memregion_get(uint32_t index)
{
    if (index >= g_memmap.count)
        return NULL;

    return &g_memmap.regions[index];
}

/**
 * memregion_total_ram - Calculate total RAM across all RAM regions.
 *
 * Returns total RAM in bytes.
 */
uint64_t memregion_total_ram(void)
{
    uint64_t total = 0;
    uint32_t i;

    memregion_lock();

    for (i = 0; i < g_memmap.count; i++) {
        if (g_memmap.regions[i].type == MEMREGION_TYPE_RAM)
            total += g_memmap.regions[i].size;
    }

    memregion_unlock();

    return total;
}

/**
 * memregion_print_map - Dump the memory map for debugging.
 *
 * Prints all registered regions in sorted order with type, flags,
 * and size information.
 */
void memregion_print_map(void)
{
    uint32_t i;

    if (!g_memmap.initialized) {
        pr_info("memregion: not initialized");
        return;
    }

    pr_info("memregion: === Memory Map (%u regions) ===", g_memmap.count);

    memregion_lock();

    for (i = 0; i < g_memmap.count; i++) {
        memregion_t *r = &g_memmap.regions[i];

        pr_info("  [%2u] 0x%012llx - 0x%012llx  %8s  %c%c%c  %s",
                i,
                r->base,
                r->base + r->size,
                region_type_name(r->type),
                (r->flags & MEMREGION_FLAG_READ)  ? 'R' : '-',
                (r->flags & MEMREGION_FLAG_WRITE) ? 'W' : '-',
                (r->flags & MEMREGION_FLAG_EXEC)  ? 'X' : '-',
                r->name);
    }

    memregion_unlock();

    pr_info("memregion: total RAM: %llu MB",
            memregion_total_ram() / (1024 * 1024));
}
