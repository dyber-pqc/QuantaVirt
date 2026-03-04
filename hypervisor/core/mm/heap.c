/* ===========================================================================
 * QuantaVirt Hypervisor - Kernel Heap Allocator
 * File: hypervisor/core/mm/heap.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * General-purpose kernel heap allocator providing kmalloc/kfree/kzalloc.
 *
 * Design:
 *   - Free-list based allocator with first-fit strategy
 *   - Small allocations (<=4096) served from slab caches for speed
 *   - Larger allocations use the free-list directly
 *   - Power-of-2 size classes: 32, 64, 128, 256, 512, 1024, 2048, 4096
 *   - Block headers track size and allocation state with magic sentinels
 *   - Adjacent free blocks are coalesced on free to reduce fragmentation
 *
 * Thread Safety:
 *   Protected by a global heap spinlock. Slab caches have their own locks.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include "heap.h"
#include <quantavirt/debug.h>

/* ===========================================================================
 * Global State
 * =========================================================================== */

static heap_state_t g_heap;
static volatile uint32_t g_heap_lock = 0;

extern void *memset(void *s, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);

/* ===========================================================================
 * Locking
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void heap_lock(void)
{
    while (__sync_lock_test_and_set(&g_heap_lock, 1))
        cpu_relax();
}

static inline void heap_unlock(void)
{
    __sync_lock_release(&g_heap_lock);
}

/* ===========================================================================
 * Slab Size Classes
 * =========================================================================== */

static const size_t slab_sizes[SLAB_NUM_GENERIC] = {
    SLAB_SIZE_8,   SLAB_SIZE_16,  SLAB_SIZE_32,  SLAB_SIZE_64,
    SLAB_SIZE_128, SLAB_SIZE_256, SLAB_SIZE_512, SLAB_SIZE_1024,
    SLAB_SIZE_2048, SLAB_SIZE_4096
};

static const char *slab_names[SLAB_NUM_GENERIC] = {
    "kmalloc-8",    "kmalloc-16",   "kmalloc-32",   "kmalloc-64",
    "kmalloc-128",  "kmalloc-256",  "kmalloc-512",  "kmalloc-1024",
    "kmalloc-2048", "kmalloc-4096"
};

/* Generic slab caches for kmalloc */
static slab_cache_t *g_kmalloc_caches[SLAB_NUM_GENERIC];

/**
 * find_slab_index - Find the slab size class for a given size.
 * @size: Requested allocation size
 *
 * Returns index into slab_sizes[], or -1 if too large for slab.
 */
static int find_slab_index(size_t size)
{
    int i;

    for (i = 0; i < SLAB_NUM_GENERIC; i++) {
        if (size <= slab_sizes[i])
            return i;
    }

    return -1;
}

/* ===========================================================================
 * Free-List Allocator (for large allocations)
 * =========================================================================== */

/**
 * block_split - Split a free block if it has enough excess space.
 * @block: Block to potentially split
 * @size: Required size (including header)
 */
static void block_split(heap_block_t *block, size_t size)
{
    size_t remaining;

    remaining = block->size - size;
    if (remaining >= HEAP_MIN_BLOCK_SIZE + sizeof(heap_block_t)) {
        heap_block_t *new_block;

        new_block = (heap_block_t *)((char *)block + size);
        new_block->magic = HEAP_MAGIC_FREE;
        new_block->flags = 0;
        new_block->size = remaining;
        new_block->next = block->next;
        new_block->prev = block;

        if (block->next)
            block->next->prev = new_block;

        block->next = new_block;
        block->size = size;
    }
}

/**
 * block_coalesce - Merge adjacent free blocks.
 * @block: Starting block to coalesce forward from
 */
static void block_coalesce(heap_block_t *block)
{
    /* Coalesce with next block if it's free */
    while (block->next &&
           (char *)block + block->size == (char *)block->next &&
           block->next->magic == HEAP_MAGIC_FREE) {
        heap_block_t *next = block->next;

        block->size += next->size;
        block->next = next->next;
        if (next->next)
            next->next->prev = block;

        /* Poison the merged header */
        next->magic = 0;
    }
}

/**
 * freelist_alloc - Allocate from the free list.
 * @size: Number of bytes to allocate (not including header)
 * @align: Required alignment (0 = HEAP_ALIGNMENT)
 *
 * Returns pointer to allocated memory, or NULL.
 */
static void *freelist_alloc(size_t size, size_t align)
{
    heap_block_t *block;
    size_t total;

    if (align == 0)
        align = HEAP_ALIGNMENT;

    total = ALIGN_UP(size + sizeof(heap_block_t), align);

    /* First-fit search */
    for (block = g_heap.free_list; block != NULL; block = block->next) {
        if (block->magic != HEAP_MAGIC_FREE)
            continue;

        if (block->size >= total) {
            block_split(block, total);

            /* Remove from free list */
            if (block->prev)
                block->prev->next = block->next;
            else
                g_heap.free_list = block->next;

            if (block->next)
                block->next->prev = block->prev;

            block->magic = HEAP_MAGIC_ALLOC;
            block->next = NULL;
            block->prev = NULL;

            g_heap.used_size += block->size;
            if (g_heap.used_size > g_heap.peak_size)
                g_heap.peak_size = g_heap.used_size;

            g_heap.alloc_count++;

            return (void *)((char *)block + sizeof(heap_block_t));
        }
    }

    g_heap.alloc_failures++;
    return NULL;
}

/**
 * freelist_free - Return an allocation to the free list.
 * @ptr: Pointer to allocated memory (after the header)
 */
static void freelist_free(void *ptr)
{
    heap_block_t *block;
    heap_block_t *cur;

    block = (heap_block_t *)((char *)ptr - sizeof(heap_block_t));

    if (block->magic != HEAP_MAGIC_ALLOC) {
        pr_err("heap: freelist_free: invalid magic 0x%x at %p",
               block->magic, ptr);
        return;
    }

    g_heap.used_size -= block->size;
    g_heap.free_count++;

    block->magic = HEAP_MAGIC_FREE;

    /* Insert into free list in address order for coalescing */
    if (!g_heap.free_list || block < g_heap.free_list) {
        block->next = g_heap.free_list;
        block->prev = NULL;
        if (g_heap.free_list)
            g_heap.free_list->prev = block;
        g_heap.free_list = block;
    } else {
        for (cur = g_heap.free_list; cur->next && cur->next < block;
             cur = cur->next)
            ;

        block->next = cur->next;
        block->prev = cur;
        if (cur->next)
            cur->next->prev = block;
        cur->next = block;
    }

    /* Try to coalesce with neighbors */
    block_coalesce(block);
    if (block->prev && block->prev->magic == HEAP_MAGIC_FREE)
        block_coalesce(block->prev);
}

/* ===========================================================================
 * Slab Allocator Integration
 * =========================================================================== */

/* Forward declarations - slab.c provides these */
extern slab_cache_t *slab_cache_create(const char *name, size_t obj_size,
                                        size_t align);
extern void slab_cache_destroy(slab_cache_t *cache);
extern void *slab_alloc(slab_cache_t *cache);
extern void slab_free(slab_cache_t *cache, void *obj);

/**
 * init_kmalloc_caches - Create generic slab caches for kmalloc.
 */
static int init_kmalloc_caches(void)
{
    int i;

    for (i = 0; i < SLAB_NUM_GENERIC; i++) {
        g_kmalloc_caches[i] = slab_cache_create(
            slab_names[i], slab_sizes[i], 0);

        if (!g_kmalloc_caches[i]) {
            pr_err("heap: failed to create %s cache", slab_names[i]);
            /* Clean up already-created caches */
            while (--i >= 0) {
                slab_cache_destroy(g_kmalloc_caches[i]);
                g_kmalloc_caches[i] = NULL;
            }
            return -ENOMEM;
        }
    }

    return 0;
}

/* ===========================================================================
 * Public Heap API
 * =========================================================================== */

/**
 * heap_init - Initialize the kernel heap.
 * @base: Start address of the heap memory region
 * @size: Size of the heap region in bytes
 *
 * Returns 0 on success, negative errno on failure.
 */
int heap_init(void *base, size_t size)
{
    heap_block_t *initial_block;

    if (!base || size < PAGE_SIZE)
        return -EINVAL;

    /* Initialize heap state */
    g_heap.heap_start = base;
    g_heap.heap_end = (char *)base + size;
    g_heap.total_size = size;
    g_heap.used_size = 0;
    g_heap.peak_size = 0;
    g_heap.alloc_count = 0;
    g_heap.free_count = 0;
    g_heap.alloc_failures = 0;
    g_heap.cache_count = 0;

    /* Create initial free block spanning entire heap */
    initial_block = (heap_block_t *)base;
    initial_block->magic = HEAP_MAGIC_FREE;
    initial_block->flags = 0;
    initial_block->size = size;
    initial_block->next = NULL;
    initial_block->prev = NULL;

    g_heap.free_list = initial_block;

    /* Initialize slab caches for small allocations */
    if (init_kmalloc_caches() != 0) {
        pr_warn("heap: slab caches unavailable, using freelist only");
    }

    g_heap.initialized = true;

    pr_info("heap: initialized %llu KB at %p",
            size / 1024, base);
    return 0;
}

/**
 * heap_shutdown - Shut down the heap and release resources.
 */
void heap_shutdown(void)
{
    int i;

    if (!g_heap.initialized)
        return;

    /* Destroy slab caches */
    for (i = 0; i < SLAB_NUM_GENERIC; i++) {
        if (g_kmalloc_caches[i]) {
            slab_cache_destroy(g_kmalloc_caches[i]);
            g_kmalloc_caches[i] = NULL;
        }
    }

    g_heap.initialized = false;
    pr_info("heap: shut down (peak usage: %llu KB)", g_heap.peak_size / 1024);
}

/**
 * heap_alloc - Allocate memory from the heap.
 * @size: Number of bytes to allocate
 * @align: Required alignment (0 = default)
 *
 * For small allocations (<= 4096), uses slab caches.
 * For larger allocations, uses the free-list allocator.
 *
 * Returns pointer to allocated memory, or NULL on failure.
 */
void *heap_alloc(size_t size, size_t align)
{
    void *ptr;
    int idx;

    if (!g_heap.initialized || size == 0)
        return NULL;

    /* Try slab allocator for small sizes */
    if (align == 0 || align <= HEAP_ALIGNMENT) {
        idx = find_slab_index(size);
        if (idx >= 0 && g_kmalloc_caches[idx]) {
            ptr = slab_alloc(g_kmalloc_caches[idx]);
            if (ptr)
                return ptr;
            /* Fall through to freelist on slab failure */
        }
    }

    /* Use free-list for large allocations or slab fallback */
    heap_lock();
    ptr = freelist_alloc(size, align);
    heap_unlock();

    return ptr;
}

/**
 * heap_free - Free previously allocated heap memory.
 * @ptr: Pointer returned by heap_alloc() (NULL is safe)
 */
void heap_free(void *ptr)
{
    heap_block_t *block;

    if (!ptr)
        return;

    /* Check if this came from the free-list allocator */
    block = (heap_block_t *)((char *)ptr - sizeof(heap_block_t));

    if (block->magic == HEAP_MAGIC_ALLOC) {
        heap_lock();
        freelist_free(ptr);
        heap_unlock();
        return;
    }

    /* Must be a slab allocation - find the right cache */
    {
        int i;
        for (i = 0; i < SLAB_NUM_GENERIC; i++) {
            if (g_kmalloc_caches[i]) {
                slab_free(g_kmalloc_caches[i], ptr);
                return;
            }
        }
    }

    pr_err("heap: heap_free: unknown allocation at %p", ptr);
}

/**
 * heap_realloc - Resize an existing allocation.
 * @ptr: Existing allocation (or NULL for new allocation)
 * @size: New size in bytes
 *
 * Returns pointer to resized memory, or NULL on failure.
 * On failure, the original allocation is preserved.
 */
void *heap_realloc(void *ptr, size_t size)
{
    heap_block_t *block;
    void *new_ptr;
    size_t old_size;

    if (!ptr)
        return heap_alloc(size, 0);

    if (size == 0) {
        heap_free(ptr);
        return NULL;
    }

    /* Get old size from block header */
    block = (heap_block_t *)((char *)ptr - sizeof(heap_block_t));
    if (block->magic != HEAP_MAGIC_ALLOC) {
        /* Slab allocation - always reallocate */
        old_size = 0;
    } else {
        old_size = block->size - sizeof(heap_block_t);
        if (size <= old_size)
            return ptr;  /* Existing block is large enough */
    }

    /* Allocate new block and copy */
    new_ptr = heap_alloc(size, 0);
    if (!new_ptr)
        return NULL;

    if (old_size > 0)
        memcpy(new_ptr, ptr, MIN(old_size, size));

    heap_free(ptr);
    return new_ptr;
}

/* ===========================================================================
 * Public kmalloc/kfree/kzalloc/krealloc Wrappers
 * =========================================================================== */

/**
 * kmalloc - Allocate memory from the kernel heap.
 * @size: Number of bytes to allocate
 * @flags: GFP_* allocation flags (currently unused in this implementation)
 */
void *kmalloc(size_t size, unsigned int flags)
{
    (void)flags;
    return heap_alloc(size, 0);
}

/**
 * _kzalloc - Allocate zeroed memory from the kernel heap.
 * @size: Number of bytes to allocate
 */
void *_kzalloc(size_t size)
{
    void *ptr;

    ptr = heap_alloc(size, 0);
    if (ptr)
        memset(ptr, 0, size);

    return ptr;
}

/**
 * kfree - Free memory allocated by kmalloc/kzalloc.
 * @ptr: Pointer to free (NULL is safe)
 */
void kfree(void *ptr)
{
    heap_free(ptr);
}

/**
 * krealloc - Reallocate memory to a new size.
 * @ptr: Existing allocation (or NULL for new)
 * @size: New size in bytes
 * @flags: GFP_* allocation flags
 */
void *krealloc(void *ptr, size_t size, unsigned int flags)
{
    (void)flags;
    return heap_realloc(ptr, size);
}

/* ===========================================================================
 * Diagnostics
 * =========================================================================== */

/**
 * heap_get_state - Get a read-only pointer to heap state.
 */
const heap_state_t *heap_get_state(void)
{
    return &g_heap;
}

/**
 * heap_dump - Print heap statistics for debugging.
 */
void heap_dump(void)
{
    heap_block_t *block;
    uint32_t free_blocks = 0;
    size_t largest_free = 0;

    pr_info("heap: total=%llu used=%llu peak=%llu",
            g_heap.total_size, g_heap.used_size, g_heap.peak_size);
    pr_info("heap: allocs=%llu frees=%llu failures=%llu",
            g_heap.alloc_count, g_heap.free_count, g_heap.alloc_failures);

    heap_lock();
    for (block = g_heap.free_list; block; block = block->next) {
        free_blocks++;
        if (block->size > largest_free)
            largest_free = block->size;
    }
    heap_unlock();

    pr_info("heap: free_blocks=%u largest_free=%llu",
            free_blocks, largest_free);
}

/**
 * heap_check - Verify heap integrity.
 *
 * Walks the free list checking magic numbers and linkage.
 * Returns 0 if consistent, -EIO on corruption.
 */
int heap_check(void)
{
    heap_block_t *block;
    uint32_t count = 0;

    heap_lock();

    for (block = g_heap.free_list; block; block = block->next) {
        if (block->magic != HEAP_MAGIC_FREE) {
            pr_err("heap: corruption: block at %p has magic 0x%x",
                   block, block->magic);
            heap_unlock();
            return -EIO;
        }

        if ((char *)block < (char *)g_heap.heap_start ||
            (char *)block >= (char *)g_heap.heap_end) {
            pr_err("heap: corruption: block at %p outside heap bounds",
                   block);
            heap_unlock();
            return -EIO;
        }

        count++;
        if (count > g_heap.total_size / HEAP_MIN_BLOCK_SIZE) {
            pr_err("heap: corruption: possible free list loop");
            heap_unlock();
            return -EIO;
        }
    }

    heap_unlock();
    return 0;
}
