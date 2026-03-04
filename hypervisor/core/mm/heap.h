/* ===========================================================================
 * QuantaVirt Hypervisor - Heap Allocator Internals
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal heap / slab allocator data structures and configuration.
 * This header is used by the memory management subsystem implementation.
 * For the public allocation API, use <quantavirt/mm.h>.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_MM_HEAP_H
#define QUANTAVIRT_CORE_MM_HEAP_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Heap Configuration
 * ===========================================================================
 */

#define HEAP_MIN_ALLOC          16          /* Minimum allocation size */
#define HEAP_ALIGNMENT          16          /* Default alignment */
#define HEAP_MAX_ORDER          11          /* Buddy allocator max order */
#define HEAP_MIN_BLOCK_SIZE     32          /* Minimum free block size */
#define HEAP_MAGIC_FREE         0xDEADBEEFU /* Free block sentinel */
#define HEAP_MAGIC_ALLOC        0xCAFEBABEU /* Allocated block sentinel */
#define HEAP_POISON_ALLOC       0xCC        /* Fill byte for new allocs */
#define HEAP_POISON_FREE        0xDD        /* Fill byte for freed memory */

/* Slab allocator configuration */
#define SLAB_MAX_CACHES         32          /* Max number of slab caches */
#define SLAB_MIN_OBJ_SIZE       8           /* Minimum slab object size */
#define SLAB_MAX_OBJ_SIZE       4096        /* Maximum slab object size */
#define SLAB_OBJS_PER_PAGE      64          /* Max objects per slab page */

/* Standard slab sizes (powers of two) */
#define SLAB_SIZE_8             8
#define SLAB_SIZE_16            16
#define SLAB_SIZE_32            32
#define SLAB_SIZE_64            64
#define SLAB_SIZE_128           128
#define SLAB_SIZE_256           256
#define SLAB_SIZE_512           512
#define SLAB_SIZE_1024          1024
#define SLAB_SIZE_2048          2048
#define SLAB_SIZE_4096          4096
#define SLAB_NUM_GENERIC        10

/* ===========================================================================
 * Free Block (for simple free-list allocator)
 * ===========================================================================
 */

typedef struct heap_block {
    uint32_t            magic;          /* HEAP_MAGIC_FREE or HEAP_MAGIC_ALLOC */
    uint32_t            flags;
    size_t              size;           /* Size of this block (incl. header) */
    struct heap_block   *next;          /* Next free block */
    struct heap_block   *prev;          /* Previous free block */
} heap_block_t;

/* ===========================================================================
 * Slab Object and Cache
 * ===========================================================================
 */

/**
 * Per-slab page header.
 */
typedef struct slab_page {
    struct slab_page    *next;          /* Next slab page in cache */
    void                *free_list;     /* Head of per-slab free list */
    uint32_t            in_use;         /* Number of allocated objects */
    uint32_t            total;          /* Total objects in this slab */
    size_t              obj_size;       /* Object size for this slab */
    void                *page_base;     /* Start of slab memory */
} slab_page_t;

/**
 * Slab cache for a specific object size.
 */
typedef struct slab_cache {
    const char          *name;          /* Cache name (for debugging) */
    size_t              obj_size;       /* Object size */
    size_t              obj_align;      /* Object alignment */
    uint32_t            objs_per_slab;  /* Objects per slab page */
    slab_page_t         *partial;       /* Partially used slabs */
    slab_page_t         *full;          /* Fully used slabs */
    slab_page_t         *empty;         /* Empty slabs */
    uint64_t            alloc_count;    /* Total allocations */
    uint64_t            free_count;     /* Total frees */
    bool                active;
} slab_cache_t;

/* ===========================================================================
 * Heap State
 * ===========================================================================
 */

typedef struct {
    /* Free-list allocator */
    heap_block_t        *free_list;     /* Head of free block list */
    void                *heap_start;    /* Start of heap region */
    void                *heap_end;      /* End of heap region */
    size_t              total_size;     /* Total heap size */
    size_t              used_size;      /* Currently allocated */
    size_t              peak_size;      /* Peak allocation watermark */

    /* Slab allocator */
    slab_cache_t        caches[SLAB_MAX_CACHES];
    uint32_t            cache_count;

    /* Statistics */
    uint64_t            alloc_count;
    uint64_t            free_count;
    uint64_t            alloc_failures;

    bool                initialized;
} heap_state_t;

/* ===========================================================================
 * Internal Heap API
 * ===========================================================================
 */

/**
 * Initialize the heap with a memory region.
 * @param base  Start of heap memory region
 * @param size  Size of heap region in bytes
 * @return      0 on success
 */
int heap_init(void *base, size_t size);

/**
 * Shut down the heap and release resources.
 */
void heap_shutdown(void);

/**
 * Allocate memory from the heap.
 * @param size  Allocation size
 * @param align Required alignment (0 = default)
 * @return      Pointer to allocated memory, or NULL
 */
void *heap_alloc(size_t size, size_t align);

/**
 * Free previously allocated heap memory.
 * @param ptr   Pointer returned by heap_alloc()
 */
void heap_free(void *ptr);

/**
 * Reallocate heap memory (resize an allocation).
 * @param ptr   Existing allocation (may be NULL)
 * @param size  New size
 * @return      Pointer to reallocated memory, or NULL
 */
void *heap_realloc(void *ptr, size_t size);

/* ===========================================================================
 * Slab Cache API
 * ===========================================================================
 */

/**
 * Create a named slab cache for fixed-size objects.
 * @param name      Cache name (for debugging)
 * @param obj_size  Object size
 * @param align     Alignment (0 = natural alignment)
 * @return          Pointer to cache, or NULL on failure
 */
slab_cache_t *slab_cache_create(const char *name, size_t obj_size,
                                size_t align);

/**
 * Destroy a slab cache and free all its memory.
 */
void slab_cache_destroy(slab_cache_t *cache);

/**
 * Allocate an object from a slab cache.
 * @param cache     Slab cache to allocate from
 * @return          Pointer to object, or NULL
 */
void *slab_alloc(slab_cache_t *cache);

/**
 * Free an object back to its slab cache.
 * @param cache     Slab cache
 * @param obj       Object to free
 */
void slab_free(slab_cache_t *cache, void *obj);

/* ===========================================================================
 * Diagnostics
 * ===========================================================================
 */

/**
 * Get heap statistics.
 */
const heap_state_t *heap_get_state(void);

/**
 * Dump heap information for debugging.
 */
void heap_dump(void);

/**
 * Check heap integrity (detect corruption).
 * @return 0 if heap is consistent, negative errno on corruption
 */
int heap_check(void);

#endif /* QUANTAVIRT_CORE_MM_HEAP_H */
