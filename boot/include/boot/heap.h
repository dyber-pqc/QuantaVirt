/* ===========================================================================
 * QuantaVirt Hypervisor - Heap Allocator
 * File: boot/include/boot/heap.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Dynamic memory allocator (kmalloc/kfree implementation).
 * Uses a block-based design with coalescing for reduced fragmentation.
 *
 * Design:
 *   - Block header contains size and status (free/allocated)
 *   - Free blocks are linked in a free list for fast allocation
 *   - Adjacent free blocks are coalesced on free()
 *   - Large allocations (>= PAGE_SIZE) use page allocator directly
 *   - Small allocations use heap with best-fit or first-fit strategy
 *
 * Memory Layout:
 *   [Block Header][User Data][Block Header][User Data]...
 *
 * Block Header (16 bytes, 8-byte aligned):
 *   - size: 56 bits (usable for up to 64 PB of memory)
 *   - flags: 8 bits (allocated, etc.)
 *   - prev/next pointers for free list
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_HEAP_H
#define QUANTAVIRT_BOOT_HEAP_H

#include <boot/types.h>

/* ===========================================================================
 * Heap Constants
 * ===========================================================================
 */

/* Minimum allocation size (must be >= sizeof(free block links)) */
#define HEAP_MIN_ALLOC          32

/* Default heap alignment */
#define HEAP_ALIGNMENT          16

/* Block header size */
#define HEAP_BLOCK_HEADER_SIZE  16

/* Threshold for using page allocator directly */
#define HEAP_PAGE_THRESHOLD     (PAGE_SIZE - HEAP_BLOCK_HEADER_SIZE)

/* Initial heap size (2 MB) */
#define HEAP_INITIAL_SIZE       (2UL * 1024 * 1024)

/* Maximum heap size (256 MB) */
#define HEAP_MAX_SIZE           (256UL * 1024 * 1024)

/* Heap growth increment (1 MB) */
#define HEAP_GROW_SIZE          (1UL * 1024 * 1024)

/* Block flags */
#define BLOCK_FLAG_ALLOCATED    0x01
#define BLOCK_FLAG_LAST         0x02    /* Last block in heap (for growth) */
#define BLOCK_FLAG_PAGE_ALLOC   0x04    /* Direct page allocation (not in heap) */
#define BLOCK_FLAG_ALIGNED      0x08    /* Alignment shim: size = offset back to the real allocation */

/* Magic values for debugging */
#define HEAP_MAGIC_FREE         0xDEADBEEFCAFEBABEULL
#define HEAP_MAGIC_ALLOC        0xA110CA7ED1234567ULL
#define HEAP_MAGIC_FREED        0xF3EEDF3EED123456ULL

/* ===========================================================================
 * Heap Structures
 * ===========================================================================
 */

/**
 * Block header structure
 * 
 * For allocated blocks:
 *   [size|flags]
 *   
 * For free blocks:
 *   [size|flags][prev_free][next_free]
 */
typedef struct heap_block {
    uint64_t    size_and_flags;     /* Size in lower 56 bits, flags in upper 8 */
    /* For free blocks only: */
    struct heap_block *prev_free;   /* Previous free block */
    struct heap_block *next_free;   /* Next free block */
} heap_block_t;

/**
 * Heap statistics
 */
typedef struct heap_stats {
    uint64_t    total_size;         /* Total heap size */
    uint64_t    used_size;          /* Bytes in use (including headers) */
    uint64_t    free_size;          /* Free bytes */
    uint64_t    block_count;        /* Total blocks */
    uint64_t    free_block_count;   /* Free blocks */
    uint64_t    alloc_count;        /* Total allocations */
    uint64_t    free_count;         /* Total frees */
    uint64_t    realloc_count;      /* Total reallocs */
    uint64_t    failed_allocs;      /* Failed allocations */
    uint64_t    coalesce_count;     /* Number of coalesced blocks */
    uint64_t    split_count;        /* Number of split blocks */
    uint64_t    peak_usage;         /* Peak memory usage */
    uint64_t    largest_free;       /* Largest free block */
} heap_stats_t;

/**
 * Heap state
 */
/* Maximum number of discontiguous memory regions the heap can span. */
#define HEAP_MAX_REGIONS        64

typedef struct heap_region {
    uint8_t     *start;             /* First byte of the region */
    uint64_t    size;               /* Region size in bytes */
} heap_region_t;

typedef struct heap {
    void        *base;              /* Heap base address (first region) */
    uint64_t    size;               /* Current heap size (all regions) */
    uint64_t    max_size;           /* Maximum heap size */
    heap_block_t *free_list;        /* Head of free list */
    heap_stats_t stats;             /* Statistics */
    bool        initialized;        /* Initialization flag */
    bool        allow_growth;       /* Allow heap to grow */
    /* Growth adds pages from wherever the page allocator finds them, so
     * the heap is a set of regions, not one [base, base+size) range. */
    heap_region_t regions[HEAP_MAX_REGIONS];
    uint32_t    region_count;
} heap_t;

/* ===========================================================================
 * Heap Initialization
 * ===========================================================================
 */

/**
 * Initialize the kernel heap
 * 
 * @param base          Base address for heap (page-aligned)
 * @param initial_size  Initial heap size in bytes
 * @param max_size      Maximum heap size (for growth)
 * @return              0 on success, negative error code on failure
 * 
 * Note: Uses page allocator to get memory for the heap.
 */
int heap_init(void *base, uint64_t initial_size, uint64_t max_size);

/**
 * Initialize heap using page allocator for initial memory
 * 
 * @param initial_pages Number of pages for initial heap
 * @return              0 on success, negative error code on failure
 */
int heap_init_auto(uint64_t initial_pages);

/**
 * Check if heap is initialized
 * 
 * @return              true if initialized
 */
bool heap_is_initialized(void);

/* ===========================================================================
 * Memory Allocation Functions
 * ===========================================================================
 */

/**
 * Allocate memory from heap
 * 
 * @param size          Number of bytes to allocate
 * @return              Pointer to allocated memory, or NULL on failure
 * 
 * Memory is NOT zeroed.
 */
void *kmalloc(size_t size);

/**
 * Allocate zeroed memory
 * 
 * @param size          Number of bytes to allocate
 * @return              Pointer to zeroed memory, or NULL on failure
 */
void *kzalloc(size_t size);

/**
 * Allocate array (with overflow check)
 * 
 * @param count         Number of elements
 * @param size          Size of each element
 * @return              Pointer to zeroed memory, or NULL on failure/overflow
 */
void *kcalloc(size_t count, size_t size);

/**
 * Allocate aligned memory
 * 
 * @param size          Number of bytes to allocate
 * @param alignment     Required alignment (must be power of 2)
 * @return              Pointer to aligned memory, or NULL on failure
 */
void *kmalloc_aligned(size_t size, size_t alignment);

/**
 * Reallocate memory
 * 
 * @param ptr           Pointer to existing allocation (or NULL)
 * @param new_size      New size in bytes
 * @return              Pointer to reallocated memory, or NULL on failure
 * 
 * If ptr is NULL, equivalent to kmalloc(new_size).
 * If new_size is 0, frees ptr and returns NULL.
 * On failure, original ptr is NOT freed.
 */
void *krealloc(void *ptr, size_t new_size);

/**
 * Free allocated memory
 * 
 * @param ptr           Pointer to memory to free (NULL is safe)
 */
void kfree(void *ptr);

/**
 * Get allocation size
 * 
 * @param ptr           Pointer to allocated memory
 * @return              Usable size of allocation, or 0 if invalid
 */
size_t kmalloc_size(void *ptr);

/* ===========================================================================
 * Heap Management
 * ===========================================================================
 */

/**
 * Grow the heap
 * 
 * @param additional    Additional bytes needed
 * @return              0 on success, negative error code on failure
 */
int heap_grow(uint64_t additional);

/**
 * Shrink the heap (return unused pages to page allocator)
 * 
 * @return              Number of pages returned
 */
uint64_t heap_shrink(void);

/**
 * Compact the heap (coalesce all free blocks)
 */
void heap_compact(void);

/* ===========================================================================
 * Heap Statistics and Debugging
 * ===========================================================================
 */

/**
 * Get heap statistics
 * 
 * @param stats         Output: statistics structure
 */
void heap_get_stats(heap_stats_t *stats);

/**
 * Get free heap space
 * 
 * @return              Free bytes available
 */
uint64_t heap_free_space(void);

/**
 * Get used heap space
 * 
 * @return              Bytes in use
 */
uint64_t heap_used_space(void);

/**
 * Print heap status (for debugging)
 */
void heap_dump_stats(void);

/**
 * Print all heap blocks (for debugging)
 */
void heap_dump_blocks(void);

/**
 * Verify heap integrity
 * 
 * @return              0 if OK, negative error code if corrupted
 */
int heap_verify(void);

/**
 * Walk all allocations (for debugging/leak detection)
 * 
 * @param callback      Function called for each allocated block
 * @param user_data     User data passed to callback
 */
void heap_walk(void (*callback)(void *ptr, size_t size, void *user_data),
               void *user_data);

/* ===========================================================================
 * Block Helper Macros (internal, but exposed for debugging)
 * ===========================================================================
 */

/* Extract size from size_and_flags */
#define BLOCK_SIZE(block)       ((block)->size_and_flags & 0x00FFFFFFFFFFFFFFULL)

/* Extract flags from size_and_flags */
#define BLOCK_FLAGS(block)      ((block)->size_and_flags >> 56)

/* Check if block is allocated */
#define BLOCK_IS_ALLOCATED(block) (BLOCK_FLAGS(block) & BLOCK_FLAG_ALLOCATED)

/* Check if block is free */
#define BLOCK_IS_FREE(block)    (!BLOCK_IS_ALLOCATED(block))

/* Get pointer to user data from block header */
#define BLOCK_DATA(block)       ((void *)((uint8_t *)(block) + HEAP_BLOCK_HEADER_SIZE))

/* Get block header from user data pointer */
#define DATA_BLOCK(ptr)         ((heap_block_t *)((uint8_t *)(ptr) - HEAP_BLOCK_HEADER_SIZE))

/* Get next block in memory (not free list) */
#define BLOCK_NEXT(block)       ((heap_block_t *)((uint8_t *)(block) + BLOCK_SIZE(block)))

/* ===========================================================================
 * Debug Configuration
 * ===========================================================================
 */

/* Enable heap debugging features (define in Makefile for debug builds) */
#ifdef HEAP_DEBUG

/* Fill freed memory with pattern */
#define HEAP_FILL_ON_FREE       1
#define HEAP_FREE_PATTERN       0xDE

/* Fill allocated memory with pattern */
#define HEAP_FILL_ON_ALLOC      1
#define HEAP_ALLOC_PATTERN      0xAA

/* Check for double-free */
#define HEAP_CHECK_DOUBLE_FREE  1

/* Verify heap on every operation */
#define HEAP_VERIFY_ON_OP       1

#endif /* HEAP_DEBUG */

#endif /* QUANTAVIRT_BOOT_HEAP_H */
