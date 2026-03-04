/* ===========================================================================
 * QuantaVirt Hypervisor - Heap Allocator Implementation
 * File: boot/common/heap.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Dynamic memory allocator (kmalloc/kfree) implementation.
 *
 * This is a block-based allocator with the following features:
 *   - First-fit allocation strategy
 *   - Automatic coalescing of adjacent free blocks
 *   - Block splitting when allocating from larger blocks
 *   - Support for aligned allocations
 *   - Statistics tracking
 *
 * Memory Layout:
 *   Each block has a header containing size and flags.
 *   Free blocks also contain pointers for the free list.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#include <boot/heap.h>
#include <boot/page_alloc.h>
#include <boot/memory.h>
#include <boot/print.h>

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Heap singleton */
static heap_t g_heap = {
    .base = NULL,
    .size = 0,
    .max_size = 0,
    .free_list = NULL,
    .stats = {0},
    .initialized = false,
    .allow_growth = true
};

/* ===========================================================================
 * Block Helper Functions
 * ===========================================================================
 */

/**
 * Create size_and_flags value
 */
static inline uint64_t make_size_flags(uint64_t size, uint8_t flags)
{
    return (size & 0x00FFFFFFFFFFFFFFULL) | ((uint64_t)flags << 56);
}

/**
 * Set block size and flags
 */
static inline void block_set(heap_block_t *block, uint64_t size, uint8_t flags)
{
    block->size_and_flags = make_size_flags(size, flags);
}

/**
 * Get usable size from block (total size minus header)
 */
static inline uint64_t block_usable_size(heap_block_t *block)
{
    return BLOCK_SIZE(block) - HEAP_BLOCK_HEADER_SIZE;
}

/**
 * Check if block is valid (within heap bounds)
 */
static inline bool block_is_valid(heap_block_t *block)
{
    return block >= (heap_block_t *)g_heap.base &&
           (uint8_t *)block < (uint8_t *)g_heap.base + g_heap.size;
}

/* ===========================================================================
 * Free List Management
 * ===========================================================================
 */

/**
 * Add block to free list (sorted by address for coalescing)
 */
static void free_list_insert(heap_block_t *block)
{
    block->prev_free = NULL;
    block->next_free = NULL;
    
    if (!g_heap.free_list) {
        /* Empty list */
        g_heap.free_list = block;
        return;
    }
    
    /* Find insertion point (sorted by address) */
    heap_block_t *prev = NULL;
    heap_block_t *curr = g_heap.free_list;
    
    while (curr && curr < block) {
        prev = curr;
        curr = curr->next_free;
    }
    
    /* Insert between prev and curr */
    block->prev_free = prev;
    block->next_free = curr;
    
    if (prev) {
        prev->next_free = block;
    } else {
        g_heap.free_list = block;
    }
    
    if (curr) {
        curr->prev_free = block;
    }
}

/**
 * Remove block from free list
 */
static void free_list_remove(heap_block_t *block)
{
    if (block->prev_free) {
        block->prev_free->next_free = block->next_free;
    } else {
        g_heap.free_list = block->next_free;
    }
    
    if (block->next_free) {
        block->next_free->prev_free = block->prev_free;
    }
    
    block->prev_free = NULL;
    block->next_free = NULL;
}

/* ===========================================================================
 * Coalescing
 * ===========================================================================
 */

/**
 * Try to coalesce block with its neighbors
 * Returns the (potentially merged) block
 */
static heap_block_t *coalesce(heap_block_t *block)
{
    if (!BLOCK_IS_FREE(block))
        return block;
    
    /* Try to coalesce with next block */
    heap_block_t *next = BLOCK_NEXT(block);
    if (block_is_valid(next) && BLOCK_IS_FREE(next)) {
        /* Merge with next block */
        free_list_remove(next);
        block_set(block, BLOCK_SIZE(block) + BLOCK_SIZE(next), 0);
        g_heap.stats.coalesce_count++;
        g_heap.stats.block_count--;
        g_heap.stats.free_block_count--;
    }
    
    /* Try to coalesce with previous block (search free list) */
    heap_block_t *prev = block->prev_free;
    if (prev && block_is_valid(prev) && BLOCK_IS_FREE(prev)) {
        /* Check if prev is immediately before block */
        if (BLOCK_NEXT(prev) == block) {
            /* Merge with previous block */
            free_list_remove(block);
            block_set(prev, BLOCK_SIZE(prev) + BLOCK_SIZE(block), 0);
            g_heap.stats.coalesce_count++;
            g_heap.stats.block_count--;
            g_heap.stats.free_block_count--;
            return prev;
        }
    }
    
    return block;
}

/* ===========================================================================
 * Block Splitting
 * ===========================================================================
 */

/**
 * Split block if it's large enough
 * Returns pointer to the allocated portion
 */
static heap_block_t *split_block(heap_block_t *block, uint64_t needed_size)
{
    uint64_t block_size = BLOCK_SIZE(block);
    
    /* Minimum size for splitting: we need room for a new header + minimum data */
    uint64_t min_split_size = HEAP_BLOCK_HEADER_SIZE + HEAP_MIN_ALLOC;
    
    if (block_size >= needed_size + min_split_size) {
        /* Split the block */
        heap_block_t *new_block = (heap_block_t *)((uint8_t *)block + needed_size);
        block_set(new_block, block_size - needed_size, 0);  /* Free */
        block_set(block, needed_size, BLOCK_FLAG_ALLOCATED);
        
        /* Add new block to free list */
        free_list_insert(new_block);
        
        g_heap.stats.split_count++;
        g_heap.stats.block_count++;
        g_heap.stats.free_block_count++;
        
        return block;
    }
    
    /* Block is too small to split, use entire block */
    block_set(block, block_size, BLOCK_FLAG_ALLOCATED);
    return block;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the kernel heap
 */
int heap_init(void *base, uint64_t initial_size, uint64_t max_size)
{
    if (g_heap.initialized) {
        kprintf("[HEAP] Warning: Already initialized\n");
        return 0;
    }
    
    if (!base || initial_size < HEAP_MIN_ALLOC + HEAP_BLOCK_HEADER_SIZE) {
        kprintf("[HEAP] Error: Invalid parameters\n");
        return -1;
    }
    
    kprintf("[HEAP] Initializing heap at 0x%p, size %llu KB\n", 
            base, initial_size / 1024);
    
    g_heap.base = base;
    g_heap.size = initial_size;
    g_heap.max_size = max_size > initial_size ? max_size : initial_size;
    g_heap.allow_growth = (max_size > initial_size);
    
    /* Initialize the entire heap as one free block */
    heap_block_t *initial_block = (heap_block_t *)base;
    block_set(initial_block, initial_size, 0);  /* Free */
    initial_block->prev_free = NULL;
    initial_block->next_free = NULL;
    
    g_heap.free_list = initial_block;
    
    /* Initialize statistics */
    g_heap.stats.total_size = initial_size;
    g_heap.stats.free_size = initial_size - HEAP_BLOCK_HEADER_SIZE;
    g_heap.stats.used_size = HEAP_BLOCK_HEADER_SIZE;  /* One header */
    g_heap.stats.block_count = 1;
    g_heap.stats.free_block_count = 1;
    g_heap.stats.largest_free = initial_size - HEAP_BLOCK_HEADER_SIZE;
    
    g_heap.initialized = true;
    
    kprintf("[HEAP] Initialization complete\n");
    return 0;
}

/**
 * Initialize heap using page allocator for initial memory
 */
int heap_init_auto(uint64_t initial_pages)
{
    if (initial_pages == 0)
        initial_pages = HEAP_INITIAL_SIZE / PAGE_SIZE;
    
    /* Allocate pages for heap */
    uint64_t heap_phys = page_alloc_contiguous(initial_pages);
    if (heap_phys == 0) {
        kprintf("[HEAP] Error: Failed to allocate %llu pages for heap\n", initial_pages);
        return -1;
    }
    
    void *heap_base = (void *)heap_phys;  /* Identity mapped in early boot */
    uint64_t heap_size = initial_pages * PAGE_SIZE;
    uint64_t max_size = HEAP_MAX_SIZE;
    
    return heap_init(heap_base, heap_size, max_size);
}

/**
 * Check if heap is initialized
 */
bool heap_is_initialized(void)
{
    return g_heap.initialized;
}

/* ===========================================================================
 * Allocation Functions
 * ===========================================================================
 */

/**
 * Allocate memory from heap
 */
void *kmalloc(size_t size)
{
    if (!g_heap.initialized || size == 0)
        return NULL;
    
    g_heap.stats.alloc_count++;
    
    /* Round up size for alignment and add header */
    size_t aligned_size = (size + HEAP_ALIGNMENT - 1) & ~(HEAP_ALIGNMENT - 1);
    uint64_t needed = aligned_size + HEAP_BLOCK_HEADER_SIZE;
    
    /* Minimum allocation size */
    if (needed < HEAP_MIN_ALLOC + HEAP_BLOCK_HEADER_SIZE)
        needed = HEAP_MIN_ALLOC + HEAP_BLOCK_HEADER_SIZE;
    
    /* For large allocations, use page allocator directly */
    if (aligned_size >= HEAP_PAGE_THRESHOLD) {
        uint64_t pages = (needed + PAGE_SIZE - 1) / PAGE_SIZE;
        uint64_t addr = page_alloc_contiguous(pages);
        if (addr == 0) {
            g_heap.stats.failed_allocs++;
            return NULL;
        }
        
        /* Use first part of allocation for metadata */
        /* Mark with BLOCK_FLAG_PAGE_ALLOC so kfree knows to use page_free */
        heap_block_t *block = (heap_block_t *)addr;
        block_set(block, pages * PAGE_SIZE, BLOCK_FLAG_ALLOCATED | BLOCK_FLAG_PAGE_ALLOC);
        
        return BLOCK_DATA(block);
    }
    
    /* Search free list for first fit */
    heap_block_t *block = g_heap.free_list;
    
    while (block) {
        if (BLOCK_SIZE(block) >= needed) {
            /* Found suitable block */
            free_list_remove(block);
            g_heap.stats.free_block_count--;
            
            /* Split block if possible */
            block = split_block(block, needed);
            
            /* Update statistics */
            g_heap.stats.used_size += BLOCK_SIZE(block);
            g_heap.stats.free_size -= BLOCK_SIZE(block);
            
            if (g_heap.stats.used_size > g_heap.stats.peak_usage)
                g_heap.stats.peak_usage = g_heap.stats.used_size;
            
#ifdef HEAP_FILL_ON_ALLOC
            memset(BLOCK_DATA(block), HEAP_ALLOC_PATTERN, block_usable_size(block));
#endif
            
            return BLOCK_DATA(block);
        }
        block = block->next_free;
    }
    
    /* No suitable block found, try to grow heap */
    if (g_heap.allow_growth) {
        int ret = heap_grow(needed);
        if (ret == 0) {
            /* Retry allocation */
            return kmalloc(size);
        }
    }
    
    g_heap.stats.failed_allocs++;
    return NULL;
}

/**
 * Allocate zeroed memory
 */
void *kzalloc(size_t size)
{
    void *ptr = kmalloc(size);
    if (ptr) {
        memset(ptr, 0, size);
    }
    return ptr;
}

/**
 * Allocate array with overflow check
 */
void *kcalloc(size_t count, size_t size)
{
    /* Check for overflow */
    if (count != 0 && size > SIZE_MAX / count)
        return NULL;
    
    return kzalloc(count * size);
}

/**
 * Allocate aligned memory
 */
void *kmalloc_aligned(size_t size, size_t alignment)
{
    if (!g_heap.initialized || size == 0 || alignment == 0)
        return NULL;
    
    /* Alignment must be power of 2 */
    if (alignment & (alignment - 1))
        return NULL;
    
    /* For large alignments, use page allocator */
    if (alignment >= PAGE_SIZE) {
        uint64_t pages = (size + alignment - 1) / PAGE_SIZE;
        uint64_t align_pages = alignment / PAGE_SIZE;
        uint64_t addr = page_alloc_aligned(pages, align_pages);
        if (addr)
            return (void *)addr;
        return NULL;
    }
    
    /* Allocate extra space to ensure alignment */
    size_t total = size + alignment + HEAP_BLOCK_HEADER_SIZE;
    void *raw = kmalloc(total);
    if (!raw)
        return NULL;
    
    /* Calculate aligned address */
    uintptr_t addr = (uintptr_t)raw;
    uintptr_t aligned = (addr + alignment - 1) & ~(alignment - 1);
    
    if (aligned == addr)
        return raw;
    
    /* Store original pointer just before aligned address */
    /* This is a simple approach; more sophisticated tracking could be used */
    
    return (void *)aligned;
}

/**
 * Reallocate memory
 */
void *krealloc(void *ptr, size_t new_size)
{
    if (!ptr)
        return kmalloc(new_size);
    
    if (new_size == 0) {
        kfree(ptr);
        return NULL;
    }
    
    g_heap.stats.realloc_count++;
    
    /* Get current block */
    heap_block_t *block = DATA_BLOCK(ptr);
    size_t current_size = block_usable_size(block);
    
    /* If new size fits in current block, return same pointer */
    if (new_size <= current_size)
        return ptr;
    
    /* Allocate new block and copy data */
    void *new_ptr = kmalloc(new_size);
    if (!new_ptr)
        return NULL;
    
    memcpy(new_ptr, ptr, current_size);
    kfree(ptr);
    
    return new_ptr;
}

/**
 * Free allocated memory
 */
void kfree(void *ptr)
{
    if (!g_heap.initialized || !ptr)
        return;
    
    g_heap.stats.free_count++;
    
    /* Get block header */
    heap_block_t *block = DATA_BLOCK(ptr);
    
    /* Check if this is a direct page allocation (not in heap) */
    if (BLOCK_FLAGS(block) & BLOCK_FLAG_PAGE_ALLOC) {
        /* This was a large allocation that went directly to page allocator */
        uint64_t block_size = BLOCK_SIZE(block);
        uint64_t pages = block_size / PAGE_SIZE;
        page_free_contiguous((uint64_t)block, pages);
        return;
    }
    
    /* Validate block is within heap */
    if (!block_is_valid(block)) {
        kprintf("[HEAP] Warning: Invalid free at 0x%p\n", ptr);
        return;
    }
    
    if (!BLOCK_IS_ALLOCATED(block)) {
#ifdef HEAP_CHECK_DOUBLE_FREE
        kprintf("[HEAP] Warning: Double-free at 0x%p\n", ptr);
#endif
        return;
    }
    
    /* Update statistics */
    uint64_t block_size = BLOCK_SIZE(block);
    g_heap.stats.used_size -= block_size;
    g_heap.stats.free_size += block_size;
    
#ifdef HEAP_FILL_ON_FREE
    memset(BLOCK_DATA(block), HEAP_FREE_PATTERN, block_usable_size(block));
#endif
    
    /* Mark as free */
    block_set(block, block_size, 0);
    
    /* Add to free list */
    free_list_insert(block);
    g_heap.stats.free_block_count++;
    
    /* Try to coalesce with neighbors */
    coalesce(block);
}

/**
 * Get allocation size
 */
size_t kmalloc_size(void *ptr)
{
    if (!ptr)
        return 0;
    
    heap_block_t *block = DATA_BLOCK(ptr);
    if (!block_is_valid(block) || !BLOCK_IS_ALLOCATED(block))
        return 0;
    
    return block_usable_size(block);
}

/* ===========================================================================
 * Heap Management
 * ===========================================================================
 */

/**
 * Grow the heap
 */
int heap_grow(uint64_t additional)
{
    if (!g_heap.allow_growth)
        return -1;
    
    /* Round up to page boundary */
    uint64_t grow_size = (additional + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    if (grow_size < HEAP_GROW_SIZE)
        grow_size = HEAP_GROW_SIZE;
    
    /* Check against maximum */
    if (g_heap.size + grow_size > g_heap.max_size) {
        grow_size = g_heap.max_size - g_heap.size;
        if (grow_size < PAGE_SIZE)
            return -1;
    }
    
    /* Allocate new pages */
    uint64_t pages = grow_size / PAGE_SIZE;
    uint64_t new_addr = page_alloc_contiguous(pages);
    
    if (new_addr == 0) {
        kprintf("[HEAP] Failed to grow heap by %llu bytes\n", grow_size);
        return -1;
    }
    
    kprintf("[HEAP] Growing heap by %llu KB\n", grow_size / 1024);
    
    /* Create new free block */
    heap_block_t *new_block = (heap_block_t *)new_addr;
    block_set(new_block, grow_size, 0);
    
    /* Add to free list and coalesce */
    free_list_insert(new_block);
    g_heap.stats.free_block_count++;
    g_heap.stats.block_count++;
    
    /* Update heap size */
    g_heap.size += grow_size;
    g_heap.stats.total_size = g_heap.size;
    g_heap.stats.free_size += grow_size;
    
    /* Try to coalesce with existing blocks */
    coalesce(new_block);
    
    return 0;
}

/**
 * Shrink the heap
 */
uint64_t heap_shrink(void)
{
    /* TODO: Implement heap shrinking */
    return 0;
}

/**
 * Compact the heap
 */
void heap_compact(void)
{
    /* Walk through all free blocks and coalesce */
    heap_block_t *block = g_heap.free_list;
    while (block) {
        heap_block_t *next = block->next_free;
        coalesce(block);
        block = next;
    }
}

/* ===========================================================================
 * Statistics and Debugging
 * ===========================================================================
 */

/**
 * Get heap statistics
 */
void heap_get_stats(heap_stats_t *stats)
{
    if (stats && g_heap.initialized) {
        *stats = g_heap.stats;
        
        /* Calculate largest free block */
        stats->largest_free = 0;
        heap_block_t *block = g_heap.free_list;
        while (block) {
            uint64_t size = block_usable_size(block);
            if (size > stats->largest_free)
                stats->largest_free = size;
            block = block->next_free;
        }
    }
}

/**
 * Get free heap space
 */
uint64_t heap_free_space(void)
{
    return g_heap.initialized ? g_heap.stats.free_size : 0;
}

/**
 * Get used heap space
 */
uint64_t heap_used_space(void)
{
    return g_heap.initialized ? g_heap.stats.used_size : 0;
}

/**
 * Print heap status
 */
void heap_dump_stats(void)
{
    if (!g_heap.initialized) {
        kprintf("[HEAP] Not initialized\n");
        return;
    }
    
    heap_stats_t stats;
    heap_get_stats(&stats);
    
    kprintf("\n=== Heap Statistics ===\n");
    kprintf("Base address:    0x%p\n", g_heap.base);
    kprintf("Total size:      %llu KB\n", stats.total_size / 1024);
    kprintf("Used size:       %llu KB\n", stats.used_size / 1024);
    kprintf("Free size:       %llu KB\n", stats.free_size / 1024);
    kprintf("Block count:     %llu\n", stats.block_count);
    kprintf("Free blocks:     %llu\n", stats.free_block_count);
    kprintf("Largest free:    %llu bytes\n", stats.largest_free);
    kprintf("Allocations:     %llu\n", stats.alloc_count);
    kprintf("Frees:           %llu\n", stats.free_count);
    kprintf("Reallocs:        %llu\n", stats.realloc_count);
    kprintf("Failed allocs:   %llu\n", stats.failed_allocs);
    kprintf("Coalesces:       %llu\n", stats.coalesce_count);
    kprintf("Splits:          %llu\n", stats.split_count);
    kprintf("Peak usage:      %llu KB\n", stats.peak_usage / 1024);
}

/**
 * Print all heap blocks
 */
void heap_dump_blocks(void)
{
    if (!g_heap.initialized)
        return;
    
    kprintf("\n=== Heap Blocks ===\n");
    
    heap_block_t *block = (heap_block_t *)g_heap.base;
    int count = 0;
    
    while (block_is_valid(block) && count < 100) {  /* Limit output */
        uint64_t size = BLOCK_SIZE(block);
        bool allocated = BLOCK_IS_ALLOCATED(block);
        
        kprintf("[%d] 0x%p: %llu bytes (%s)\n",
                count,
                block,
                size,
                allocated ? "ALLOCATED" : "FREE");
        
        block = BLOCK_NEXT(block);
        count++;
    }
}

/**
 * Verify heap integrity
 */
int heap_verify(void)
{
    if (!g_heap.initialized)
        return -1;
    
    uint64_t total_size = 0;
    uint64_t free_size = 0;
    uint64_t free_count = 0;
    
    heap_block_t *block = (heap_block_t *)g_heap.base;
    
    while (block_is_valid(block)) {
        uint64_t size = BLOCK_SIZE(block);
        
        if (size == 0) {
            kprintf("[HEAP] Integrity error: zero-size block at 0x%p\n", block);
            return -1;
        }
        
        total_size += size;
        
        if (BLOCK_IS_FREE(block)) {
            free_size += size;
            free_count++;
        }
        
        block = BLOCK_NEXT(block);
        
        /* Prevent infinite loop */
        if (total_size > g_heap.size) {
            kprintf("[HEAP] Integrity error: blocks exceed heap size\n");
            return -1;
        }
    }
    
    if (total_size != g_heap.size) {
        kprintf("[HEAP] Integrity error: size mismatch (%llu vs %llu)\n",
                total_size, g_heap.size);
        return -1;
    }
    
    return 0;
}

/**
 * Walk all allocations
 */
void heap_walk(void (*callback)(void *ptr, size_t size, void *user_data),
               void *user_data)
{
    if (!g_heap.initialized || !callback)
        return;
    
    heap_block_t *block = (heap_block_t *)g_heap.base;
    
    while (block_is_valid(block)) {
        if (BLOCK_IS_ALLOCATED(block)) {
            callback(BLOCK_DATA(block), block_usable_size(block), user_data);
        }
        block = BLOCK_NEXT(block);
    }
}
