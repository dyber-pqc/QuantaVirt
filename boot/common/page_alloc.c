/* ===========================================================================
 * QuantaVirt Hypervisor - Page Frame Allocator Implementation
 * File: boot/common/page_alloc.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Bitmap-based physical page frame allocator implementation.
 *
 * This allocator manages physical memory pages using a simple bitmap.
 * Each bit represents a 4KB page: 0 = free, 1 = allocated.
 *
 * Features:
 *   - O(n) allocation (linear scan of bitmap)
 *   - O(1) free
 *   - Support for contiguous allocations
 *   - Memory zone awareness (DMA, DMA32, Normal)
 *   - Statistics tracking
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#include <boot/page_alloc.h>
#include <boot/memory.h>
#include <boot/print.h>

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Page allocator singleton */
static page_allocator_t g_page_alloc = {
    .bitmap = NULL,
    .bitmap_size = 0,
    .total_pages = 0,
    .highest_pfn = 0,
    .stats = {0},
    .initialized = false
};

/* External kernel symbols (from linker script) */
extern char __kernel_start[];
extern char __kernel_end[];

/* ===========================================================================
 * Bitmap Operations
 * ===========================================================================
 */

/**
 * Set a bit in the bitmap (mark page as allocated)
 */
void bitmap_set(uint64_t pfn)
{
    if (pfn >= g_page_alloc.total_pages)
        return;
    
    uint64_t byte_idx = pfn / 8;
    uint8_t bit_idx = pfn % 8;
    g_page_alloc.bitmap[byte_idx] |= (1 << bit_idx);
}

/**
 * Clear a bit in the bitmap (mark page as free)
 */
void bitmap_clear(uint64_t pfn)
{
    if (pfn >= g_page_alloc.total_pages)
        return;
    
    uint64_t byte_idx = pfn / 8;
    uint8_t bit_idx = pfn % 8;
    g_page_alloc.bitmap[byte_idx] &= ~(1 << bit_idx);
}

/**
 * Test a bit in the bitmap
 */
bool bitmap_test(uint64_t pfn)
{
    if (pfn >= g_page_alloc.total_pages)
        return true;  /* Non-existent pages are "allocated" */
    
    uint64_t byte_idx = pfn / 8;
    uint8_t bit_idx = pfn % 8;
    return (g_page_alloc.bitmap[byte_idx] & (1 << bit_idx)) != 0;
}

/**
 * Reserved-page map: pages that were never available (firmware holes, MMIO,
 * ACPI) or that the kernel reserved for itself. page_free() must never put
 * these into the free pool, whatever address a caller hands it.
 */
static bool page_is_reserved(uint64_t pfn)
{
    if (pfn >= g_page_alloc.total_pages || !g_page_alloc.reserved_map)
        return true;
    return (g_page_alloc.reserved_map[pfn / 8] & (1 << (pfn % 8))) != 0;
}

static void page_set_reserved(uint64_t pfn, bool reserved)
{
    if (pfn >= g_page_alloc.total_pages || !g_page_alloc.reserved_map)
        return;
    if (reserved)
        g_page_alloc.reserved_map[pfn / 8] |= (uint8_t)(1 << (pfn % 8));
    else
        g_page_alloc.reserved_map[pfn / 8] &= (uint8_t)~(1 << (pfn % 8));
}

/**
 * Find first clear bit starting from given position
 */
uint64_t bitmap_find_free(uint64_t start_pfn)
{
    uint64_t pfn = start_pfn;
    
    /* Align to byte boundary for faster scanning */
    uint64_t start_byte = pfn / 8;
    uint64_t end_byte = g_page_alloc.bitmap_size;
    
    /* Check bits in first byte individually */
    while (pfn < (start_byte + 1) * 8 && pfn < g_page_alloc.total_pages) {
        if (!bitmap_test(pfn))
            return pfn;
        pfn++;
    }
    
    /* Scan whole bytes for any free bits (byte != 0xFF) */
    for (uint64_t byte_idx = start_byte + 1; byte_idx < end_byte; byte_idx++) {
        if (g_page_alloc.bitmap[byte_idx] != 0xFF) {
            /* Found a byte with at least one free bit */
            pfn = byte_idx * 8;
            for (int bit = 0; bit < 8 && pfn < g_page_alloc.total_pages; bit++, pfn++) {
                if (!bitmap_test(pfn))
                    return pfn;
            }
        }
    }
    
    return UINT64_MAX;  /* No free page found */
}

/**
 * Find contiguous clear bits
 */
uint64_t bitmap_find_free_contiguous(uint64_t start_pfn, uint64_t count)
{
    if (count == 0)
        return UINT64_MAX;
    
    if (count == 1)
        return bitmap_find_free(start_pfn);
    
    uint64_t candidate = bitmap_find_free(start_pfn);
    
    while (candidate != UINT64_MAX && candidate + count <= g_page_alloc.total_pages) {
        /* Check if we have 'count' contiguous free pages */
        uint64_t i;
        for (i = 0; i < count; i++) {
            if (bitmap_test(candidate + i))
                break;
        }
        
        if (i == count) {
            /* Found contiguous range */
            return candidate;
        }
        
        /* Skip to after the allocated page and try again */
        candidate = bitmap_find_free(candidate + i + 1);
    }
    
    return UINT64_MAX;
}

/* ===========================================================================
 * Zone Management
 * ===========================================================================
 */

/**
 * Determine which zone an address belongs to
 */
static int get_zone_for_addr(uint64_t addr)
{
    if (addr < ZONE_DMA_END)
        return ZONE_DMA;
    if (addr < ZONE_DMA32_END)
        return ZONE_DMA32;
    return ZONE_NORMAL;
}

/**
 * Initialize memory zones
 */
static void init_zones(void)
{
    g_page_alloc.zones[ZONE_DMA] = (memory_zone_t){
        .name = "DMA",
        .start_pfn = 0,
        .end_pfn = ZONE_DMA_END / PAGE_SIZE,
        .free_pages = 0,
        .total_pages = 0
    };
    
    g_page_alloc.zones[ZONE_DMA32] = (memory_zone_t){
        .name = "DMA32",
        .start_pfn = ZONE_DMA_END / PAGE_SIZE,
        .end_pfn = ZONE_DMA32_END / PAGE_SIZE,
        .free_pages = 0,
        .total_pages = 0
    };
    
    g_page_alloc.zones[ZONE_NORMAL] = (memory_zone_t){
        .name = "Normal",
        .start_pfn = ZONE_DMA32_END / PAGE_SIZE,
        .end_pfn = g_page_alloc.highest_pfn,
        .free_pages = 0,
        .total_pages = 0
    };
    
    /* Adjust zone boundaries based on actual memory */
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (g_page_alloc.zones[z].end_pfn > g_page_alloc.highest_pfn)
            g_page_alloc.zones[z].end_pfn = g_page_alloc.highest_pfn;
        if (g_page_alloc.zones[z].start_pfn > g_page_alloc.highest_pfn)
            g_page_alloc.zones[z].start_pfn = g_page_alloc.highest_pfn;
    }
}

/**
 * Update zone free page counts
 */
static void update_zone_stats(void)
{
    for (int z = 0; z < ZONE_COUNT; z++) {
        g_page_alloc.zones[z].free_pages = 0;
        g_page_alloc.zones[z].total_pages = 0;
    }
    
    for (uint64_t pfn = 0; pfn < g_page_alloc.total_pages; pfn++) {
        int zone = get_zone_for_addr(PFN_TO_ADDR(pfn));
        g_page_alloc.zones[zone].total_pages++;
        if (!bitmap_test(pfn))
            g_page_alloc.zones[zone].free_pages++;
    }
}

/**
 * Book-keep pages [pfn, pfn+count) that were just marked allocated:
 * global counters, peak usage, and the per-zone free counts (which
 * page_free/page_free_contiguous increment again on release).
 */
static void account_alloc_range(uint64_t pfn, uint64_t count)
{
    g_page_alloc.stats.free_pages -= count;
    g_page_alloc.stats.allocated_pages += count;

    if (g_page_alloc.stats.allocated_pages > g_page_alloc.stats.peak_usage)
        g_page_alloc.stats.peak_usage = g_page_alloc.stats.allocated_pages;

    for (uint64_t i = 0; i < count; i++)
        g_page_alloc.zones[get_zone_for_addr(PFN_TO_ADDR(pfn + i))].free_pages--;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the page allocator from multiboot2 memory map
 */
int page_alloc_init(multiboot2_tag_mmap_t *mmap)
{
    if (!mmap) {
        kprintf("[PAGE_ALLOC] Error: NULL memory map\n");
        return -1;
    }
    
    if (g_page_alloc.initialized) {
        kprintf("[PAGE_ALLOC] Warning: Already initialized\n");
        return 0;
    }
    
    kprintf("[PAGE_ALLOC] Initializing page allocator...\n");
    
    /* First pass: find highest USABLE address (only consider available memory) */
    uint64_t highest_addr = 0;
    uint32_t entry_count = (mmap->size - sizeof(multiboot2_tag_mmap_t)) / mmap->entry_size;
    
    for (uint32_t i = 0; i < entry_count; i++) {
        multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)
            ((uint8_t *)mmap->entries + i * mmap->entry_size);
        
        /* Only consider available memory regions for sizing the bitmap */
        if (entry->type == MULTIBOOT2_MEMORY_AVAILABLE) {
            uint64_t end = entry->addr + entry->len;
            if (end > highest_addr)
                highest_addr = end;
        }
    }
    
    /* Limit to maximum supported memory */
    if (highest_addr > MAX_PHYSICAL_MEMORY)
        highest_addr = MAX_PHYSICAL_MEMORY;
    
    g_page_alloc.highest_pfn = ADDR_TO_PFN(highest_addr);
    g_page_alloc.total_pages = g_page_alloc.highest_pfn;
    g_page_alloc.bitmap_size = (g_page_alloc.total_pages + 7) / 8;
    
    kprintf("[PAGE_ALLOC] Memory range: 0 - 0x%lx (%lu MB)\n", 
            highest_addr, highest_addr / (1024 * 1024));
    kprintf("[PAGE_ALLOC] Total pages: %lu\n", g_page_alloc.total_pages);
    kprintf("[PAGE_ALLOC] Bitmap size: %lu bytes\n", g_page_alloc.bitmap_size);
    
    /* Allocate bitmap from early heap */
    g_page_alloc.bitmap = early_alloc_aligned(g_page_alloc.bitmap_size, PAGE_SIZE);
    if (!g_page_alloc.bitmap) {
        kprintf("[PAGE_ALLOC] Error: Failed to allocate bitmap\n");
        return -1;
    }
    
    kprintf("[PAGE_ALLOC] Bitmap at: 0x%p\n", g_page_alloc.bitmap);

    g_page_alloc.reserved_map = early_alloc_aligned(g_page_alloc.bitmap_size, PAGE_SIZE);
    if (!g_page_alloc.reserved_map) {
        kprintf("[PAGE_ALLOC] Error: Failed to allocate reserved map\n");
        return -1;
    }
    memset(g_page_alloc.reserved_map, 0xFF, g_page_alloc.bitmap_size);
    
    /* Mark all pages as allocated (reserved) initially */
    memset(g_page_alloc.bitmap, 0xFF, g_page_alloc.bitmap_size);
    g_page_alloc.stats.reserved_pages = g_page_alloc.total_pages;
    g_page_alloc.stats.free_pages = 0;
    
    /* Second pass: mark usable regions as free */
    for (uint32_t i = 0; i < entry_count; i++) {
        multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)
            ((uint8_t *)mmap->entries + i * mmap->entry_size);
        
        if (entry->type == MULTIBOOT2_MEMORY_AVAILABLE) {
            uint64_t start = PAGE_ALIGN(entry->addr);
            uint64_t end = PAGE_ALIGN_DOWN(entry->addr + entry->len);
            
            if (start >= end)
                continue;
            
            /* Skip first 1MB (BIOS, legacy hardware) */
            if (start < 0x100000)
                start = 0x100000;
            
            if (start >= end)
                continue;
            
            uint64_t start_pfn = ADDR_TO_PFN(start);
            uint64_t end_pfn = ADDR_TO_PFN(end);
            
            for (uint64_t pfn = start_pfn; pfn < end_pfn; pfn++) {
                bitmap_clear(pfn);
                page_set_reserved(pfn, false);
                g_page_alloc.stats.free_pages++;
                g_page_alloc.stats.reserved_pages--;
            }
            
            kprintf("[PAGE_ALLOC] Usable: 0x%lx - 0x%lx (%lu pages)\n",
                    start, end, end_pfn - start_pfn);
        }
    }
    
    /* Mark as initialized early so page_reserve_range works.
     * The bitmap and free counts are already set up — only the
     * reservation calls and zone init remain. */
    g_page_alloc.initialized = true;

    /* Reserve kernel memory */
    uint64_t kernel_start = (uint64_t)__kernel_start;
    uint64_t kernel_end = (uint64_t)__kernel_end;

    kprintf("[PAGE_ALLOC] Reserving kernel: 0x%lx - 0x%lx\n",
            kernel_start, kernel_end);
    page_reserve_range(kernel_start, kernel_end);

    /* Reserve early heap memory (used for bitmap and early allocations) */
    uint64_t early_heap_size = early_alloc_total();
    if (early_heap_size < 1024 * 1024)
        early_heap_size = 1024 * 1024;
    /* The early heap is not always right after the kernel: it is moved past
     * the Multiboot2 info and boot modules when GRUB put them there. */
    uint64_t early_heap_start = (uint64_t)early_alloc_base();
    if (early_heap_start == 0)
        early_heap_start = PAGE_ALIGN(kernel_end);
    uint64_t early_heap_end = early_heap_start + early_heap_size;
    kprintf("[PAGE_ALLOC] Reserving early heap: 0x%lx - 0x%lx\n",
            early_heap_start, early_heap_end);
    page_reserve_range(early_heap_start, early_heap_end);

    /* Reserve bitmap memory */
    uint64_t bitmap_start = (uint64_t)g_page_alloc.bitmap;
    uint64_t bitmap_end = bitmap_start + g_page_alloc.bitmap_size;

    kprintf("[PAGE_ALLOC] Reserving bitmap: 0x%lx - 0x%lx\n",
            bitmap_start, bitmap_end);
    page_reserve_range(bitmap_start, bitmap_end);

    /* Reserve the reserved-page map itself */
    page_reserve_range((uint64_t)(uintptr_t)g_page_alloc.reserved_map,
                       (uint64_t)(uintptr_t)g_page_alloc.reserved_map +
                       g_page_alloc.bitmap_size);

    /* Initialize zones */
    init_zones();
    update_zone_stats();

    /* Update statistics */
    g_page_alloc.stats.total_pages = g_page_alloc.total_pages;
    
    kprintf("[PAGE_ALLOC] Initialization complete\n");
    kprintf("[PAGE_ALLOC] Free pages: %lu (%llu MB)\n",
            g_page_alloc.stats.free_pages,
            (unsigned long long)(g_page_alloc.stats.free_pages * PAGE_SIZE) / (1024 * 1024));
    
    return 0;
}

/**
 * Initialize page allocator with explicit memory regions
 */
int page_alloc_init_regions(const multiboot2_mmap_entry_t *regions,
                            uint32_t count,
                            uint64_t kernel_start,
                            uint64_t kernel_end)
{
    /* Suppress unused parameter warnings - these will be used in full implementation */
    (void)kernel_start;
    (void)kernel_end;
    
    if (!regions || count == 0) {
        return -1;
    }
    
    /* Create a pseudo memory map tag */
    /* ... implementation similar to page_alloc_init ... */
    
    return 0;  /* Simplified for now */
}

/* ===========================================================================
 * Allocation Functions
 * ===========================================================================
 */

/**
 * Allocate a single physical page
 */
uint64_t page_alloc(void)
{
    return page_alloc_zone(ZONE_NORMAL);
}

/**
 * Allocate a single page from specific zone
 */
uint64_t page_alloc_zone(int zone)
{
    if (!g_page_alloc.initialized || zone < 0 || zone >= ZONE_COUNT)
        return 0;
    
    g_page_alloc.stats.alloc_calls++;
    
    /* Determine search range based on zone */
    uint64_t start_pfn = 0;
    uint64_t end_pfn = g_page_alloc.highest_pfn;
    
    if (zone == ZONE_DMA) {
        end_pfn = ADDR_TO_PFN(ZONE_DMA_END);
    } else if (zone == ZONE_DMA32) {
        end_pfn = ADDR_TO_PFN(ZONE_DMA32_END);
    }
    
    /* Find first free page in zone */
    uint64_t pfn = bitmap_find_free(start_pfn);
    
    while (pfn != UINT64_MAX && pfn < end_pfn) {
        if (!bitmap_test(pfn)) {
            /* Found free page, allocate it */
            bitmap_set(pfn);
            account_alloc_range(pfn, 1);
            
            return PFN_TO_ADDR(pfn);
        }
        pfn = bitmap_find_free(pfn + 1);
    }
    
    /* No free page found */
    g_page_alloc.stats.alloc_failures++;
    return 0;
}

/**
 * Allocate multiple contiguous physical pages
 */
uint64_t page_alloc_contiguous(uint64_t count)
{
    return page_alloc_contiguous_zone(count, ZONE_NORMAL);
}

/**
 * Allocate contiguous pages from specific zone
 */
uint64_t page_alloc_contiguous_zone(uint64_t count, int zone)
{
    if (!g_page_alloc.initialized || count == 0 || zone < 0 || zone >= ZONE_COUNT)
        return 0;
    
    if (count == 1)
        return page_alloc_zone(zone);
    
    g_page_alloc.stats.alloc_calls++;
    
    /* Determine search range */
    uint64_t end_pfn = g_page_alloc.highest_pfn;
    if (zone == ZONE_DMA)
        end_pfn = ADDR_TO_PFN(ZONE_DMA_END);
    else if (zone == ZONE_DMA32)
        end_pfn = ADDR_TO_PFN(ZONE_DMA32_END);
    
    /* Find contiguous free pages */
    uint64_t pfn = bitmap_find_free_contiguous(0, count);
    
    if (pfn != UINT64_MAX && pfn + count <= end_pfn) {
        /* Allocate the range */
        for (uint64_t i = 0; i < count; i++) {
            bitmap_set(pfn + i);
        }
        account_alloc_range(pfn, count);
        
        return PFN_TO_ADDR(pfn);
    }
    
    g_page_alloc.stats.alloc_failures++;
    return 0;
}

/**
 * Allocate aligned contiguous pages
 */
uint64_t page_alloc_aligned(uint64_t count, uint64_t align_pages)
{
    if (!g_page_alloc.initialized || count == 0 || align_pages == 0)
        return 0;

    /* The rounding below only works for power-of-two alignments */
    if (align_pages & (align_pages - 1))
        return 0;
    
    g_page_alloc.stats.alloc_calls++;
    
    /* Search for aligned contiguous range */
    uint64_t pfn = 0;
    
    while (pfn + count <= g_page_alloc.total_pages) {
        /* Align pfn */
        pfn = (pfn + align_pages - 1) & ~(align_pages - 1);
        
        if (pfn + count > g_page_alloc.total_pages)
            break;
        
        /* Check if range is free */
        bool free = true;
        for (uint64_t i = 0; i < count; i++) {
            if (bitmap_test(pfn + i)) {
                free = false;
                pfn = pfn + i + 1;
                break;
            }
        }
        
        if (free) {
            /* Allocate the range */
            for (uint64_t i = 0; i < count; i++) {
                bitmap_set(pfn + i);
            }
            account_alloc_range(pfn, count);
            
            return PFN_TO_ADDR(pfn);
        }
    }
    
    g_page_alloc.stats.alloc_failures++;
    return 0;
}

/* ===========================================================================
 * Free Functions
 * ===========================================================================
 */

/**
 * Free a single physical page
 */
void page_free(void *addr)
{
    uint64_t phys = (uint64_t)(uintptr_t)addr;
    if (!g_page_alloc.initialized || phys == 0)
        return;

    uint64_t pfn = ADDR_TO_PFN(phys);
    
    if (pfn >= g_page_alloc.total_pages) {
        kprintf("[PAGE_ALLOC] Warning: Freeing invalid address 0x%lx\n", phys);
        return;
    }

    if (page_is_reserved(pfn)) {
        kprintf("[PAGE_ALLOC] Warning: Refusing to free reserved page 0x%lx\n", phys);
        return;
    }

    if (!bitmap_test(pfn)) {
        kprintf("[PAGE_ALLOC] Warning: Double-free of page at 0x%lx\n", phys);
        return;
    }

    bitmap_clear(pfn);
    g_page_alloc.stats.free_pages++;
    g_page_alloc.stats.allocated_pages--;
    g_page_alloc.stats.free_calls++;

    /* Update zone stats */
    int zone = get_zone_for_addr(phys);
    g_page_alloc.zones[zone].free_pages++;
}

/**
 * Free multiple contiguous physical pages
 */
void page_free_contiguous(void *addr, size_t count)
{
    uint64_t phys = (uint64_t)(uintptr_t)addr;
    if (!g_page_alloc.initialized || phys == 0 || count == 0)
        return;

    uint64_t pfn = ADDR_TO_PFN(phys);
    
    for (uint64_t i = 0; i < count; i++) {
        if (pfn + i < g_page_alloc.total_pages && bitmap_test(pfn + i) &&
            !page_is_reserved(pfn + i)) {
            bitmap_clear(pfn + i);
            g_page_alloc.stats.free_pages++;
            g_page_alloc.stats.allocated_pages--;
            
            int zone = get_zone_for_addr(PFN_TO_ADDR(pfn + i));
            g_page_alloc.zones[zone].free_pages++;
        }
    }
    
    g_page_alloc.stats.free_calls++;
}

/**
 * Reserve a range of physical pages
 */
uint64_t page_reserve_range(uint64_t start, uint64_t end)
{
    if (!g_page_alloc.initialized || start >= end)
        return 0;
    
    uint64_t start_pfn = ADDR_TO_PFN(PAGE_ALIGN_DOWN(start));
    uint64_t end_pfn = ADDR_TO_PFN(PAGE_ALIGN(end));
    uint64_t reserved = 0;
    
    for (uint64_t pfn = start_pfn; pfn < end_pfn && pfn < g_page_alloc.total_pages; pfn++) {
        page_set_reserved(pfn, true);
        if (!bitmap_test(pfn)) {
            bitmap_set(pfn);
            g_page_alloc.stats.free_pages--;
            g_page_alloc.stats.reserved_pages++;
            /* Keep zone counters in step (during init they are rebuilt by
             * update_zone_stats() afterwards, so this is harmless there). */
            g_page_alloc.zones[get_zone_for_addr(PFN_TO_ADDR(pfn))].free_pages--;
            reserved++;
        }
    }
    
    return reserved;
}

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

/**
 * Check if a page is allocated
 */
bool page_is_allocated(uint64_t addr)
{
    if (!g_page_alloc.initialized)
        return true;
    
    return bitmap_test(ADDR_TO_PFN(addr));
}

/**
 * Check if a range of pages is all free
 */
bool page_range_is_free(uint64_t addr, uint64_t count)
{
    if (!g_page_alloc.initialized)
        return false;
    
    uint64_t pfn = ADDR_TO_PFN(addr);
    
    for (uint64_t i = 0; i < count; i++) {
        if (bitmap_test(pfn + i))
            return false;
    }
    
    return true;
}

/* ===========================================================================
 * Statistics Functions
 * ===========================================================================
 */

/**
 * Get page allocator statistics
 */
void page_alloc_get_stats(page_alloc_stats_t *stats)
{
    if (stats && g_page_alloc.initialized) {
        *stats = g_page_alloc.stats;
    }
}

/**
 * Get number of free pages
 */
uint64_t page_alloc_free_count(void)
{
    return g_page_alloc.initialized ? g_page_alloc.stats.free_pages : 0;
}

/**
 * Get total number of managed pages
 */
uint64_t page_alloc_total_count(void)
{
    return g_page_alloc.initialized ? g_page_alloc.stats.total_pages : 0;
}

/**
 * Print page allocator status
 */
void page_alloc_dump_stats(void)
{
    if (!g_page_alloc.initialized) {
        kprintf("[PAGE_ALLOC] Not initialized\n");
        return;
    }
    
    kprintf("\n=== Page Allocator Statistics ===\n");
    kprintf("Total pages:     %lu (%llu MB)\n",
            g_page_alloc.stats.total_pages,
            (unsigned long long)(g_page_alloc.stats.total_pages * PAGE_SIZE) / (1024 * 1024));
    kprintf("Free pages:      %lu (%llu MB)\n",
            g_page_alloc.stats.free_pages,
            (unsigned long long)(g_page_alloc.stats.free_pages * PAGE_SIZE) / (1024 * 1024));
    kprintf("Allocated pages: %lu (%llu MB)\n",
            g_page_alloc.stats.allocated_pages,
            (unsigned long long)(g_page_alloc.stats.allocated_pages * PAGE_SIZE) / (1024 * 1024));
    kprintf("Reserved pages:  %lu (%llu MB)\n",
            g_page_alloc.stats.reserved_pages,
            (unsigned long long)(g_page_alloc.stats.reserved_pages * PAGE_SIZE) / (1024 * 1024));
    kprintf("Peak usage:      %lu pages\n", g_page_alloc.stats.peak_usage);
    kprintf("Alloc calls:     %lu\n", g_page_alloc.stats.alloc_calls);
    kprintf("Free calls:      %lu\n", g_page_alloc.stats.free_calls);
    kprintf("Alloc failures:  %lu\n", g_page_alloc.stats.alloc_failures);
}

/**
 * Print memory zone information
 */
void page_alloc_dump_zones(void)
{
    if (!g_page_alloc.initialized) {
        return;
    }
    
    kprintf("\n=== Memory Zones ===\n");
    for (int z = 0; z < ZONE_COUNT; z++) {
        memory_zone_t *zone = &g_page_alloc.zones[z];
        kprintf("Zone %s: PFN %lu-%lu, %lu free / %lu total\n",
                zone->name,
                zone->start_pfn,
                zone->end_pfn,
                zone->free_pages,
                zone->total_pages);
    }
}

/**
 * Verify allocator integrity
 */
int page_alloc_verify(void)
{
    if (!g_page_alloc.initialized)
        return -1;
    
    /* Count free pages manually */
    uint64_t counted_free = 0;
    for (uint64_t pfn = 0; pfn < g_page_alloc.total_pages; pfn++) {
        if (!bitmap_test(pfn))
            counted_free++;
    }
    
    if (counted_free != g_page_alloc.stats.free_pages) {
        kprintf("[PAGE_ALLOC] Integrity check failed: counted %lu free, stats say %lu\n",
                counted_free, g_page_alloc.stats.free_pages);
        return -1;
    }

    uint64_t zone_free = 0;
    for (int z = 0; z < ZONE_COUNT; z++)
        zone_free += g_page_alloc.zones[z].free_pages;
    if (zone_free != counted_free) {
        kprintf("[PAGE_ALLOC] Integrity check failed: zones say %lu free, bitmap %lu\n",
                zone_free, counted_free);
        return -1;
    }
    
    return 0;
}
