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
 * Find the heap region containing an address (-1 if none)
 */
static int region_of(const void *addr)
{
    const uint8_t *p = (const uint8_t *)addr;
    for (uint32_t i = 0; i < g_heap.region_count; i++) {
        const heap_region_t *r = &g_heap.regions[i];
        if (p >= r->start && p < r->start + r->size)
            return (int)i;
    }
    return -1;
}

/**
 * Check if block is valid (inside one of the heap's regions)
 */
static inline bool block_is_valid(heap_block_t *block)
{
    return region_of(block) >= 0;
}

/**
 * Physical successor of block, or NULL when block is the last one in its
 * region. Never steps into memory between regions, which belongs to
 * someone else.
 */
static heap_block_t *block_next_in_region(heap_block_t *block)
{
    int r = region_of(block);
    if (r < 0)
        return NULL;
    uint8_t *next = (uint8_t *)BLOCK_NEXT(block);
    const heap_region_t *reg = &g_heap.regions[r];
    if (next <= (uint8_t *)block || next >= reg->start + reg->size)
        return NULL;
    return (heap_block_t *)next;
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
    
    /* Try to coalesce with next block (same region only) */
    heap_block_t *next = block_next_in_region(block);
    if (next && BLOCK_IS_FREE(next)) {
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
    
    kprintf("[HEAP] Initializing heap at 0x%p, size %lu KB\n", 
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

    g_heap.regions[0].start = (uint8_t *)base;
    g_heap.regions[0].size = initial_size;
    g_heap.region_count = 1;
    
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
        kprintf("[HEAP] Error: Failed to allocate %lu pages for heap\n", initial_pages);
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
 *
 * Over-allocates from kmalloc() and places a 16-byte shim header directly in
 * front of the aligned pointer. The shim carries BLOCK_FLAG_ALIGNED and, in
 * its size field, the distance back to the real allocation, so kfree(),
 * kmalloc_size() and krealloc() accept the aligned pointer like any other.
 * (Previously the aligned pointer had no header at all, so kfree() read
 * arbitrary data as a block header and could free random pages.)
 */
void *kmalloc_aligned(size_t size, size_t alignment)
{
    if (!g_heap.initialized || size == 0 || alignment == 0)
        return NULL;

    /* Alignment must be power of 2 */
    if (alignment & (alignment - 1))
        return NULL;

    /* kmalloc() already guarantees HEAP_ALIGNMENT */
    if (alignment <= HEAP_ALIGNMENT)
        return kmalloc(size);

    /* Room for the shim header plus worst-case alignment padding */
    if (size > SIZE_MAX - alignment - HEAP_BLOCK_HEADER_SIZE)
        return NULL;
    size_t total = size + alignment + HEAP_BLOCK_HEADER_SIZE;
    void *raw = kmalloc(total);
    if (!raw)
        return NULL;

    uintptr_t addr = (uintptr_t)raw;
    uintptr_t aligned = (addr + HEAP_BLOCK_HEADER_SIZE + alignment - 1) &
                        ~(uintptr_t)(alignment - 1);

    heap_block_t *shim = DATA_BLOCK((void *)aligned);
    block_set(shim, aligned - addr, BLOCK_FLAG_ALLOCATED | BLOCK_FLAG_ALIGNED);

    return (void *)aligned;
}

/**
 * Map an aligned (shim) pointer back to the allocation that owns it.
 * Returns ptr unchanged for ordinary allocations.
 */
static void *resolve_aligned(void *ptr, uint64_t *offset_out)
{
    heap_block_t *hdr = DATA_BLOCK(ptr);
    uint64_t off = 0;

    if (BLOCK_FLAGS(hdr) == (BLOCK_FLAG_ALLOCATED | BLOCK_FLAG_ALIGNED)) {
        off = BLOCK_SIZE(hdr);
        ptr = (uint8_t *)ptr - off;
    }
    if (offset_out)
        *offset_out = off;
    return ptr;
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
    
    /* Usable bytes behind ptr (aligned pointers have less than their block) */
    size_t current_size = kmalloc_size(ptr);
    if (current_size == 0)
        return NULL;    /* not a live heap allocation */
    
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
    
    /* Aligned allocations free the allocation that backs them */
    ptr = resolve_aligned(ptr, NULL);

    /* Get block header */
    heap_block_t *block = DATA_BLOCK(ptr);
    
    /* Check if this is a direct page allocation (not in heap) */
    if (BLOCK_FLAGS(block) & BLOCK_FLAG_PAGE_ALLOC) {
        /* This was a large allocation that went directly to page allocator */
        uint64_t block_size = BLOCK_SIZE(block);
        uint64_t pages = block_size / PAGE_SIZE;
        page_free_contiguous(block, pages);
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
    
    uint64_t offset;
    ptr = resolve_aligned(ptr, &offset);

    heap_block_t *block = DATA_BLOCK(ptr);
    if (!BLOCK_IS_ALLOCATED(block))
        return 0;
    if (!(BLOCK_FLAGS(block) & BLOCK_FLAG_PAGE_ALLOC) && !block_is_valid(block))
        return 0;
    
    return block_usable_size(block) - offset;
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
        kprintf("[HEAP] Failed to grow heap by %lu bytes\n", grow_size);
        return -1;
    }
    
    /* Record the new memory: extend a region it directly follows, or start
     * a new region (the page allocator rarely returns adjacent pages). */
    int extended = -1;
    for (uint32_t i = 0; i < g_heap.region_count; i++) {
        if (g_heap.regions[i].start + g_heap.regions[i].size == (uint8_t *)new_addr) {
            g_heap.regions[i].size += grow_size;
            extended = (int)i;
            break;
        }
    }
    if (extended < 0) {
        if (g_heap.region_count >= HEAP_MAX_REGIONS) {
            page_free_contiguous((void *)new_addr, pages);
            kprintf("[HEAP] Cannot grow: region table full\n");
            return -1;
        }
        g_heap.regions[g_heap.region_count].start = (uint8_t *)new_addr;
        g_heap.regions[g_heap.region_count].size = grow_size;
        g_heap.region_count++;
    }

    kprintf("[HEAP] Growing heap by %lu KB\n", grow_size / 1024);
    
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
    kprintf("Total size:      %lu KB\n", stats.total_size / 1024);
    kprintf("Used size:       %lu KB\n", stats.used_size / 1024);
    kprintf("Free size:       %lu KB\n", stats.free_size / 1024);
    kprintf("Block count:     %lu\n", stats.block_count);
    kprintf("Free blocks:     %lu\n", stats.free_block_count);
    kprintf("Largest free:    %lu bytes\n", stats.largest_free);
    kprintf("Allocations:     %lu\n", stats.alloc_count);
    kprintf("Frees:           %lu\n", stats.free_count);
    kprintf("Reallocs:        %lu\n", stats.realloc_count);
    kprintf("Failed allocs:   %lu\n", stats.failed_allocs);
    kprintf("Coalesces:       %lu\n", stats.coalesce_count);
    kprintf("Splits:          %lu\n", stats.split_count);
    kprintf("Peak usage:      %lu KB\n", stats.peak_usage / 1024);
}

/**
 * Print all heap blocks
 */
void heap_dump_blocks(void)
{
    if (!g_heap.initialized)
        return;
    
    kprintf("\n=== Heap Blocks ===\n");
    
    int count = 0;
    
    for (uint32_t r = 0; r < g_heap.region_count && count < 100; r++) {
        heap_block_t *block = (heap_block_t *)g_heap.regions[r].start;
        while (block && count < 100) {  /* Limit output */
            kprintf("[%d] 0x%p: %lu bytes (%s)\n",
                    count,
                    block,
                    BLOCK_SIZE(block),
                    BLOCK_IS_ALLOCATED(block) ? "ALLOCATED" : "FREE");
            block = block_next_in_region(block);
            count++;
        }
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
    
    for (uint32_t r = 0; r < g_heap.region_count; r++) {
        const heap_region_t *reg = &g_heap.regions[r];
        uint8_t *p = reg->start;
        uint8_t *end = reg->start + reg->size;

        /* Blocks must tile each region exactly */
        while (p < end) {
            uint64_t size = BLOCK_SIZE((heap_block_t *)p);
            if (size < HEAP_BLOCK_HEADER_SIZE || size > (uint64_t)(end - p)) {
                kprintf("[HEAP] Integrity error: bad block size %lu at 0x%p\n",
                        size, p);
                return -1;
            }
            p += size;
        }
        total_size += reg->size;
    }
    
    if (total_size != g_heap.size) {
        kprintf("[HEAP] Integrity error: size mismatch (%lu vs %lu)\n",
                total_size, g_heap.size);
        return -1;
    }

    /* Every free-list entry must be a free block inside the heap, in
     * ascending address order, with consistent back links. */
    heap_block_t *prev = NULL;
    uint64_t guard = 0;
    for (heap_block_t *b = g_heap.free_list; b; b = b->next_free) {
        if (!block_is_valid(b) || !BLOCK_IS_FREE(b) || b->prev_free != prev ||
            (prev && b <= prev) || ++guard > g_heap.size / HEAP_BLOCK_HEADER_SIZE) {
            kprintf("[HEAP] Integrity error: corrupt free list at 0x%p\n", b);
            return -1;
        }
        prev = b;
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
    
    for (uint32_t r = 0; r < g_heap.region_count; r++) {
        heap_block_t *block = (heap_block_t *)g_heap.regions[r].start;
        while (block) {
            if (BLOCK_IS_ALLOCATED(block)) {
                callback(BLOCK_DATA(block), block_usable_size(block), user_data);
            }
            block = block_next_in_region(block);
        }
    }
}
