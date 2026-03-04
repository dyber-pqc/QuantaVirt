/* ===========================================================================
 * QuantaVirt Hypervisor - Virtual Memory Allocator (vmalloc)
 * File: hypervisor/core/mm/vmalloc.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Provides virtually contiguous memory allocations backed by physically
 * scattered pages. Used for large allocations where physical contiguity
 * is not required (e.g., large buffers, page tables, device mappings).
 *
 * Design:
 *   - Manages a reserved virtual address range (the vmalloc area)
 *   - Tracks allocated ranges in a sorted array of vmalloc_area_t entries
 *   - vmalloc() allocates individual pages and maps them into a
 *     contiguous virtual range
 *   - vmap() maps an existing array of physical pages into virtual space
 *   - vfree()/vunmap() releases the virtual mapping and frees pages
 *
 * Thread Safety:
 *   Protected by a global vmalloc spinlock.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define VMALLOC_MAX_AREAS       512
#define VMALLOC_ALIGN           PAGE_SIZE

/* Default vmalloc virtual address range (configurable at init) */
#define VMALLOC_DEFAULT_BASE    0xFFFF800000000000ULL    /* High canonical addr */
#define VMALLOC_DEFAULT_SIZE    (256ULL * 1024 * 1024)   /* 256 MB */

/* Area flags */
#define VMALLOC_FLAG_ALLOCATED  (1U << 0)   /* Pages allocated by vmalloc */
#define VMALLOC_FLAG_MAPPED     (1U << 1)   /* Pages provided by vmap caller */
#define VMALLOC_FLAG_IO         (1U << 2)   /* I/O memory mapping */

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * A single vmalloc area (virtual address range allocation).
 */
typedef struct vmalloc_area {
    virt_addr_t     va_start;       /* Virtual start address */
    size_t          size;           /* Size in bytes (page-aligned) */
    uint32_t        nr_pages;       /* Number of pages */
    phys_addr_t     *pages;         /* Array of physical page addresses */
    uint32_t        flags;          /* VMALLOC_FLAG_* */
    bool            active;
} vmalloc_area_t;

/**
 * Global vmalloc subsystem state.
 */
typedef struct vmalloc_state {
    virt_addr_t         base;           /* Start of vmalloc virtual range */
    virt_addr_t         end;            /* End of vmalloc virtual range */
    size_t              total_size;     /* Total virtual range size */
    vmalloc_area_t      areas[VMALLOC_MAX_AREAS];
    uint32_t            area_count;
    size_t              used_bytes;     /* Total allocated virtual space */
    volatile uint32_t   lock;
    bool                initialized;
} vmalloc_state_t;

static vmalloc_state_t g_vmalloc;

extern void *memset(void *s, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *page_alloc(void);
extern void page_free(void *addr);

/* ===========================================================================
 * Locking
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void vmalloc_lock(void)
{
    while (__sync_lock_test_and_set(&g_vmalloc.lock, 1))
        cpu_relax();
}

static inline void vmalloc_unlock(void)
{
    __sync_lock_release(&g_vmalloc.lock);
}

/* ===========================================================================
 * Page Table Stubs
 *
 * In a real hypervisor, these would manipulate the page tables to
 * create/destroy virtual-to-physical mappings. Here we provide stubs
 * that maintain the logical mapping.
 * =========================================================================== */

/**
 * vmalloc_map_page - Map a single physical page at a virtual address.
 * @va: Virtual address to map at
 * @pa: Physical address to map
 *
 * Returns 0 on success, negative errno on failure.
 */
static int vmalloc_map_page(virt_addr_t va, phys_addr_t pa)
{
    (void)va;
    (void)pa;
    /* Platform-specific page table manipulation would go here.
     * For now, the mapping is tracked in the vmalloc_area's pages array. */
    return 0;
}

/**
 * vmalloc_unmap_page - Remove the mapping for a virtual address.
 * @va: Virtual address to unmap
 */
static void vmalloc_unmap_page(virt_addr_t va)
{
    (void)va;
    /* Platform-specific page table manipulation would go here. */
}

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * find_free_va_range - Find a free virtual address range.
 * @size: Required size (page-aligned)
 *
 * Scans the vmalloc area for a gap large enough.
 * Returns virtual address of the start of the gap, or 0 on failure.
 */
static virt_addr_t find_free_va_range(size_t size)
{
    virt_addr_t candidate = g_vmalloc.base;
    uint32_t i;

    /* Sort areas by va_start and find gaps */
    for (i = 0; i < g_vmalloc.area_count; i++) {
        vmalloc_area_t *area = &g_vmalloc.areas[i];

        if (!area->active)
            continue;

        if (candidate + size <= area->va_start)
            return candidate;   /* Found a gap */

        /* Move past this area */
        if (area->va_start + area->size > candidate)
            candidate = ALIGN_UP(area->va_start + area->size, VMALLOC_ALIGN);
    }

    /* Check if there's space after the last area */
    if (candidate + size <= g_vmalloc.end)
        return candidate;

    return 0;   /* No space found */
}

/**
 * find_area_by_va - Find the vmalloc area containing a virtual address.
 * @va: Virtual address to search for
 *
 * Returns pointer to the area, or NULL if not found.
 */
static vmalloc_area_t *find_area_by_va(virt_addr_t va)
{
    uint32_t i;

    for (i = 0; i < g_vmalloc.area_count; i++) {
        vmalloc_area_t *area = &g_vmalloc.areas[i];

        if (area->active &&
            va >= area->va_start &&
            va < area->va_start + area->size)
            return area;
    }

    return NULL;
}

/**
 * alloc_area_slot - Allocate a free area slot.
 *
 * Returns pointer to the slot, or NULL if all slots are taken.
 */
static vmalloc_area_t *alloc_area_slot(void)
{
    uint32_t i;

    /* Try to reuse an inactive slot */
    for (i = 0; i < g_vmalloc.area_count; i++) {
        if (!g_vmalloc.areas[i].active)
            return &g_vmalloc.areas[i];
    }

    /* Append a new slot */
    if (g_vmalloc.area_count < VMALLOC_MAX_AREAS) {
        vmalloc_area_t *slot = &g_vmalloc.areas[g_vmalloc.area_count];
        g_vmalloc.area_count++;
        return slot;
    }

    return NULL;
}

/**
 * free_area_pages - Free all pages allocated for an area.
 * @area: Area whose pages to free
 */
static void free_area_pages(vmalloc_area_t *area)
{
    uint32_t i;

    if (!area->pages)
        return;

    /* Unmap and free each page */
    for (i = 0; i < area->nr_pages; i++) {
        virt_addr_t va = area->va_start + (uint64_t)i * PAGE_SIZE;
        vmalloc_unmap_page(va);

        if ((area->flags & VMALLOC_FLAG_ALLOCATED) && area->pages[i]) {
            page_free((void *)(uintptr_t)area->pages[i]);
        }
    }

    /* Free the pages array itself */
    kfree(area->pages);
    area->pages = NULL;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * vmalloc_init - Initialize the vmalloc subsystem.
 * @va_base: Start of the vmalloc virtual address range
 * @va_size: Size of the vmalloc range in bytes
 *
 * If va_base is 0, uses the default vmalloc range.
 *
 * Returns 0 on success, negative errno on failure.
 */
int vmalloc_init(virt_addr_t va_base, size_t va_size)
{
    if (va_base == 0) {
        va_base = VMALLOC_DEFAULT_BASE;
        va_size = VMALLOC_DEFAULT_SIZE;
    }

    if (!IS_PAGE_ALIGNED(va_base) || !IS_PAGE_ALIGNED(va_size))
        return -EINVAL;

    if (va_size < PAGE_SIZE)
        return -EINVAL;

    memset(&g_vmalloc, 0, sizeof(g_vmalloc));

    g_vmalloc.base = va_base;
    g_vmalloc.end = va_base + va_size;
    g_vmalloc.total_size = va_size;
    g_vmalloc.area_count = 0;
    g_vmalloc.used_bytes = 0;
    g_vmalloc.lock = 0;
    g_vmalloc.initialized = true;

    pr_info("vmalloc: initialized [0x%llx - 0x%llx] (%llu MB)",
            va_base, va_base + va_size, va_size / (1024 * 1024));
    return 0;
}

/**
 * vmalloc - Allocate virtually contiguous memory.
 * @size: Number of bytes to allocate
 *
 * Allocates individual physical pages and maps them into a contiguous
 * virtual address range. The physical pages may be scattered.
 *
 * Returns virtual address of the allocation, or NULL on failure.
 */
void *vmalloc(size_t size)
{
    size_t aligned_size;
    uint32_t nr_pages;
    virt_addr_t va;
    vmalloc_area_t *area;
    uint32_t i;

    if (!g_vmalloc.initialized || size == 0)
        return NULL;

    aligned_size = PAGE_ALIGN(size);
    nr_pages = (uint32_t)(aligned_size / PAGE_SIZE);

    vmalloc_lock();

    /* Find free virtual range */
    va = find_free_va_range(aligned_size);
    if (!va) {
        vmalloc_unlock();
        pr_err("vmalloc: no free virtual range for %llu bytes", size);
        return NULL;
    }

    /* Allocate area slot */
    area = alloc_area_slot();
    if (!area) {
        vmalloc_unlock();
        return NULL;
    }

    vmalloc_unlock();

    /* Allocate pages array */
    area->pages = (phys_addr_t *)kzalloc(nr_pages * sizeof(phys_addr_t));
    if (!area->pages)
        return NULL;

    /* Allocate and map individual pages */
    for (i = 0; i < nr_pages; i++) {
        void *page = page_alloc();
        if (!page) {
            /* Free already allocated pages */
            uint32_t j;
            for (j = 0; j < i; j++) {
                vmalloc_unmap_page(va + (uint64_t)j * PAGE_SIZE);
                page_free((void *)(uintptr_t)area->pages[j]);
            }
            kfree(area->pages);
            area->pages = NULL;
            return NULL;
        }

        area->pages[i] = (phys_addr_t)(uintptr_t)page;
        memset(page, 0, PAGE_SIZE);

        if (vmalloc_map_page(va + (uint64_t)i * PAGE_SIZE,
                             area->pages[i]) != 0) {
            /* Mapping failed - clean up */
            uint32_t j;
            page_free(page);
            for (j = 0; j < i; j++) {
                vmalloc_unmap_page(va + (uint64_t)j * PAGE_SIZE);
                page_free((void *)(uintptr_t)area->pages[j]);
            }
            kfree(area->pages);
            area->pages = NULL;
            return NULL;
        }
    }

    /* Finalize area */
    vmalloc_lock();
    area->va_start = va;
    area->size = aligned_size;
    area->nr_pages = nr_pages;
    area->flags = VMALLOC_FLAG_ALLOCATED;
    area->active = true;
    g_vmalloc.used_bytes += aligned_size;
    vmalloc_unlock();

    pr_debug("vmalloc: allocated %llu bytes at 0x%llx (%u pages)",
             size, va, nr_pages);

    return (void *)(uintptr_t)va;
}

/**
 * vfree - Free memory allocated by vmalloc().
 * @addr: Virtual address returned by vmalloc()
 */
void vfree(void *addr)
{
    vmalloc_area_t *area;

    if (!addr || !g_vmalloc.initialized)
        return;

    vmalloc_lock();

    area = find_area_by_va((virt_addr_t)(uintptr_t)addr);
    if (!area) {
        vmalloc_unlock();
        pr_err("vmalloc: vfree of unknown address %p", addr);
        return;
    }

    if (!(area->flags & VMALLOC_FLAG_ALLOCATED)) {
        vmalloc_unlock();
        pr_err("vmalloc: vfree on vmap'd region %p (use vunmap)", addr);
        return;
    }

    g_vmalloc.used_bytes -= area->size;

    free_area_pages(area);
    area->active = false;

    vmalloc_unlock();

    pr_debug("vmalloc: freed at %p", addr);
}

/**
 * vmap - Map an array of physical pages into contiguous virtual space.
 * @pages: Array of physical page addresses
 * @nr_pages: Number of pages
 *
 * The caller retains ownership of the physical pages. Only the virtual
 * mapping is managed by vmalloc.
 *
 * Returns virtual address of the mapping, or NULL on failure.
 */
void *vmap(phys_addr_t *pages, uint32_t nr_pages)
{
    size_t size;
    virt_addr_t va;
    vmalloc_area_t *area;
    uint32_t i;

    if (!pages || nr_pages == 0 || !g_vmalloc.initialized)
        return NULL;

    size = (size_t)nr_pages * PAGE_SIZE;

    vmalloc_lock();

    va = find_free_va_range(size);
    if (!va) {
        vmalloc_unlock();
        return NULL;
    }

    area = alloc_area_slot();
    if (!area) {
        vmalloc_unlock();
        return NULL;
    }

    vmalloc_unlock();

    /* Allocate pages tracking array */
    area->pages = (phys_addr_t *)kzalloc(nr_pages * sizeof(phys_addr_t));
    if (!area->pages)
        return NULL;

    /* Map each page */
    for (i = 0; i < nr_pages; i++) {
        area->pages[i] = pages[i];

        if (vmalloc_map_page(va + (uint64_t)i * PAGE_SIZE, pages[i]) != 0) {
            /* Undo partial mappings */
            uint32_t j;
            for (j = 0; j < i; j++)
                vmalloc_unmap_page(va + (uint64_t)j * PAGE_SIZE);
            kfree(area->pages);
            area->pages = NULL;
            return NULL;
        }
    }

    vmalloc_lock();
    area->va_start = va;
    area->size = size;
    area->nr_pages = nr_pages;
    area->flags = VMALLOC_FLAG_MAPPED;
    area->active = true;
    g_vmalloc.used_bytes += size;
    vmalloc_unlock();

    pr_debug("vmalloc: vmap %u pages at 0x%llx", nr_pages, va);

    return (void *)(uintptr_t)va;
}

/**
 * vunmap - Release a virtual mapping created by vmap().
 * @addr: Virtual address returned by vmap()
 *
 * Does NOT free the underlying physical pages (caller owns them).
 */
void vunmap(void *addr)
{
    vmalloc_area_t *area;
    uint32_t i;

    if (!addr || !g_vmalloc.initialized)
        return;

    vmalloc_lock();

    area = find_area_by_va((virt_addr_t)(uintptr_t)addr);
    if (!area) {
        vmalloc_unlock();
        pr_err("vmalloc: vunmap of unknown address %p", addr);
        return;
    }

    if (!(area->flags & VMALLOC_FLAG_MAPPED)) {
        vmalloc_unlock();
        pr_err("vmalloc: vunmap on vmalloc'd region %p (use vfree)", addr);
        return;
    }

    /* Remove page table mappings but do NOT free pages */
    for (i = 0; i < area->nr_pages; i++)
        vmalloc_unmap_page(area->va_start + (uint64_t)i * PAGE_SIZE);

    g_vmalloc.used_bytes -= area->size;

    if (area->pages) {
        kfree(area->pages);
        area->pages = NULL;
    }
    area->active = false;

    vmalloc_unlock();

    pr_debug("vmalloc: vunmap at %p", addr);
}

/**
 * vmalloc_get_stats - Get vmalloc subsystem statistics.
 * @total: Output: total virtual range size
 * @used: Output: currently used virtual space
 * @nr_areas: Output: number of active areas
 */
void vmalloc_get_stats(size_t *total, size_t *used, uint32_t *nr_areas)
{
    uint32_t active = 0;
    uint32_t i;

    if (total) *total = g_vmalloc.total_size;
    if (used) *used = g_vmalloc.used_bytes;

    if (nr_areas) {
        for (i = 0; i < g_vmalloc.area_count; i++) {
            if (g_vmalloc.areas[i].active)
                active++;
        }
        *nr_areas = active;
    }
}
