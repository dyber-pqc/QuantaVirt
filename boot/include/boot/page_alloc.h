/* ===========================================================================
 * QuantaVirt Hypervisor - Page Frame Allocator
 * File: boot/include/boot/page_alloc.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Bitmap-based physical page frame allocator.
 * Manages physical memory in 4KB pages.
 *
 * Design:
 *   - Uses a bitmap where each bit represents a 4KB page
 *   - Bit = 0: page is free
 *   - Bit = 1: page is allocated
 *   - Supports allocation of contiguous page ranges
 *   - Tracks statistics for debugging and monitoring
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PAGE_ALLOC_H
#define QUANTAVIRT_BOOT_PAGE_ALLOC_H

#include <boot/types.h>
#include <boot/multiboot2.h>

/* ===========================================================================
 * Page Allocator Constants
 * ===========================================================================
 */

/* Page size constants (may already be defined in types.h) */
#ifndef PAGE_SIZE
#define PAGE_SIZE           4096UL
#endif
#ifndef PAGE_SHIFT
#define PAGE_SHIFT          12
#endif
#ifndef PAGE_MASK
#define PAGE_MASK           (~(PAGE_SIZE - 1))
#endif

/* Large page sizes */
#ifndef PAGE_SIZE_2M
#define PAGE_SIZE_2M        (2UL * 1024 * 1024)
#endif
#ifndef PAGE_SIZE_1G
#define PAGE_SIZE_1G        (1UL * 1024 * 1024 * 1024)
#endif

/* Page alignment macros (may already be defined in types.h) */
#ifndef PAGE_ALIGN
#define PAGE_ALIGN(addr)        (((addr) + PAGE_SIZE - 1) & PAGE_MASK)
#endif
#ifndef PAGE_ALIGN_DOWN
#define PAGE_ALIGN_DOWN(addr)   ((addr) & PAGE_MASK)
#endif
#ifndef IS_PAGE_ALIGNED
#define IS_PAGE_ALIGNED(addr)   (((addr) & (PAGE_SIZE - 1)) == 0)
#endif

/* Address to page frame number conversion */
#define ADDR_TO_PFN(addr)       ((addr) >> PAGE_SHIFT)
#define PFN_TO_ADDR(pfn)        ((pfn) << PAGE_SHIFT)

/* Maximum supported physical memory (256 GB = 64M pages) */
#define MAX_PHYSICAL_MEMORY     (256ULL * 1024 * 1024 * 1024)
#define MAX_PAGE_FRAMES         (MAX_PHYSICAL_MEMORY / PAGE_SIZE)

/* Bitmap size (1 bit per page, so 64M pages = 8MB bitmap) */
#define BITMAP_SIZE_BYTES       (MAX_PAGE_FRAMES / 8)

/* Memory zones */
#define ZONE_DMA                0   /* 0-16MB: Legacy DMA */
#define ZONE_DMA32              1   /* 0-4GB: 32-bit DMA */
#define ZONE_NORMAL             2   /* All memory */
#define ZONE_COUNT              3

/* Zone boundaries */
#define ZONE_DMA_END            (16ULL * 1024 * 1024)
#define ZONE_DMA32_END          (4ULL * 1024 * 1024 * 1024)

/* ===========================================================================
 * Page Allocator Structures
 * ===========================================================================
 */

/**
 * Memory zone descriptor
 */
typedef struct memory_zone {
    const char  *name;              /* Zone name for debugging */
    uint64_t    start_pfn;          /* Starting page frame number */
    uint64_t    end_pfn;            /* Ending page frame number (exclusive) */
    uint64_t    free_pages;         /* Number of free pages in zone */
    uint64_t    total_pages;        /* Total pages in zone */
} memory_zone_t;

/**
 * Page allocator statistics
 */
typedef struct page_alloc_stats {
    uint64_t    total_pages;        /* Total physical pages */
    uint64_t    free_pages;         /* Currently free pages */
    uint64_t    reserved_pages;     /* Reserved/unusable pages */
    uint64_t    allocated_pages;    /* Currently allocated pages */
    uint64_t    alloc_calls;        /* Number of allocation calls */
    uint64_t    free_calls;         /* Number of free calls */
    uint64_t    alloc_failures;     /* Number of failed allocations */
    uint64_t    peak_usage;         /* Peak allocated pages */
} page_alloc_stats_t;

/**
 * Page allocator state
 */
typedef struct page_allocator {
    uint8_t     *bitmap;            /* Allocation bitmap */
    uint8_t     *reserved_map;      /* Pages firmware/kernel own: never freeable */
    uint64_t    bitmap_size;        /* Bitmap size in bytes */
    uint64_t    total_pages;        /* Total managed pages */
    uint64_t    highest_pfn;        /* Highest page frame number */
    memory_zone_t zones[ZONE_COUNT];/* Memory zones */
    page_alloc_stats_t stats;       /* Statistics */
    bool        initialized;        /* Initialization flag */
} page_allocator_t;

/* ===========================================================================
 * Page Allocator Functions
 * ===========================================================================
 */

/**
 * Initialize the page allocator from multiboot2 memory map
 * 
 * @param mmap          Multiboot2 memory map tag
 * @return              0 on success, negative error code on failure
 * 
 * This function:
 *   1. Allocates bitmap storage from early heap
 *   2. Marks all pages as allocated (reserved)
 *   3. Processes memory map to mark usable regions as free
 *   4. Reserves kernel and bitmap memory
 */
int page_alloc_init(multiboot2_tag_mmap_t *mmap);

/**
 * Initialize page allocator with explicit memory regions
 * 
 * @param regions       Array of memory regions
 * @param count         Number of regions
 * @param kernel_start  Kernel start address (to reserve)
 * @param kernel_end    Kernel end address
 * @return              0 on success, negative error code on failure
 */
int page_alloc_init_regions(const multiboot2_mmap_entry_t *regions, 
                            uint32_t count,
                            uint64_t kernel_start, 
                            uint64_t kernel_end);

/**
 * Allocate a single physical page
 * 
 * @return              Physical address of page, or 0 on failure
 */
uint64_t page_alloc(void);

/**
 * Allocate a single page from specific zone
 * 
 * @param zone          Zone to allocate from (ZONE_DMA, ZONE_DMA32, ZONE_NORMAL)
 * @return              Physical address of page, or 0 on failure
 */
uint64_t page_alloc_zone(int zone);

/**
 * Allocate multiple contiguous physical pages
 * 
 * @param count         Number of pages to allocate
 * @return              Physical address of first page, or 0 on failure
 */
uint64_t page_alloc_contiguous(uint64_t count);

/**
 * Allocate contiguous pages from specific zone
 * 
 * @param count         Number of pages to allocate
 * @param zone          Zone to allocate from
 * @return              Physical address of first page, or 0 on failure
 */
uint64_t page_alloc_contiguous_zone(uint64_t count, int zone);

/**
 * Allocate aligned contiguous pages
 * 
 * @param count         Number of pages to allocate
 * @param align_pages   Alignment in pages (must be power of 2)
 * @return              Physical address of first page, or 0 on failure
 */
uint64_t page_alloc_aligned(uint64_t count, uint64_t align_pages);

/**
 * Allocate a single zeroed physical page
 *
 * Allocates a page via page_alloc() and zeros its contents.
 * Returns as a void pointer for convenience (identity mapped).
 *
 * @return              Pointer to zeroed page, or NULL on failure
 */
static inline void *page_alloc_zero(void)
{
    uint64_t addr = page_alloc();
    if (addr) {
        /* Zero the page - assumes identity mapping */
        uint8_t *p = (uint8_t *)addr;
        for (uint64_t i = 0; i < PAGE_SIZE; i++) {
            p[i] = 0;
        }
    }
    return (void *)addr;
}

/**
 * Free a single physical page
 *
 * @param addr          Physical address of page to free
 */
void page_free(void *addr);

/**
 * Free multiple contiguous physical pages
 *
 * @param addr          Address of first page
 * @param count         Number of pages to free
 */
void page_free_contiguous(void *addr, size_t count);

/**
 * Reserve a range of physical pages (mark as allocated)
 * 
 * @param start         Start physical address
 * @param end           End physical address (exclusive)
 * @return              Number of pages reserved
 */
uint64_t page_reserve_range(uint64_t start, uint64_t end);

/**
 * Check if a page is allocated
 * 
 * @param addr          Physical address to check
 * @return              true if allocated, false if free
 */
bool page_is_allocated(uint64_t addr);

/**
 * Check if a range of pages is all free
 * 
 * @param addr          Start physical address
 * @param count         Number of pages to check
 * @return              true if all free, false otherwise
 */
bool page_range_is_free(uint64_t addr, uint64_t count);

/* ===========================================================================
 * Page Allocator Statistics and Debugging
 * ===========================================================================
 */

/**
 * Get page allocator statistics
 * 
 * @param stats         Output: statistics structure
 */
void page_alloc_get_stats(page_alloc_stats_t *stats);

/**
 * Get number of free pages
 * 
 * @return              Number of free pages
 */
uint64_t page_alloc_free_count(void);

/**
 * Get total number of managed pages
 * 
 * @return              Total pages
 */
uint64_t page_alloc_total_count(void);

/**
 * Get free memory in bytes
 * 
 * @return              Free memory in bytes
 */
static inline uint64_t page_alloc_free_bytes(void)
{
    return page_alloc_free_count() * PAGE_SIZE;
}

/**
 * Get total managed memory in bytes
 * 
 * @return              Total memory in bytes
 */
static inline uint64_t page_alloc_total_bytes(void)
{
    return page_alloc_total_count() * PAGE_SIZE;
}

/**
 * Print page allocator status (for debugging)
 */
void page_alloc_dump_stats(void);

/**
 * Print memory zone information
 */
void page_alloc_dump_zones(void);

/**
 * Verify allocator integrity (debug)
 * 
 * @return              0 if OK, negative error code if corrupted
 */
int page_alloc_verify(void);

/* ===========================================================================
 * Low-level Bitmap Operations (internal, but exposed for testing)
 * ===========================================================================
 */

/**
 * Set a bit in the bitmap (mark page as allocated)
 * 
 * @param pfn           Page frame number
 */
void bitmap_set(uint64_t pfn);

/**
 * Clear a bit in the bitmap (mark page as free)
 * 
 * @param pfn           Page frame number
 */
void bitmap_clear(uint64_t pfn);

/**
 * Test a bit in the bitmap
 * 
 * @param pfn           Page frame number
 * @return              true if bit is set (allocated), false if clear (free)
 */
bool bitmap_test(uint64_t pfn);

/**
 * Find first clear bit starting from given position
 * 
 * @param start_pfn     Starting page frame number
 * @return              PFN of first free page, or UINT64_MAX if none found
 */
uint64_t bitmap_find_free(uint64_t start_pfn);

/**
 * Find contiguous clear bits
 * 
 * @param start_pfn     Starting page frame number to search from
 * @param count         Number of contiguous pages needed
 * @return              PFN of first page, or UINT64_MAX if none found
 */
uint64_t bitmap_find_free_contiguous(uint64_t start_pfn, uint64_t count);

#endif /* QUANTAVIRT_BOOT_PAGE_ALLOC_H */
