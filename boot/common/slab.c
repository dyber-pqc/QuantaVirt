/* ===========================================================================
 * QuantaVirt Hypervisor - Slab Allocator Implementation
 * File: boot/common/slab.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Slab allocator for efficient allocation of fixed-size objects.
 *
 * Implementation Details:
 *   - Each slab is one or more contiguous pages
 *   - Object free list stored inline in free objects
 *   - Slab descriptor stored at the end of the slab pages
 *   - Caches maintain lists of partial, full, and empty slabs
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#include <boot/slab.h>
#include <boot/page_alloc.h>
#include <boot/heap.h>
#include <boot/memory.h>
#include <boot/print.h>

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Global slab allocator state */
static struct {
    slab_cache_t    *cache_list;        /* List of all caches */
    bool            initialized;        /* Initialization flag */
    
    /* General-purpose caches for common sizes */
    slab_cache_t    *size_caches[8];    /* Caches for 8, 16, 32, ..., 512 bytes */
} g_slab = {
    .cache_list = NULL,
    .initialized = false,
};

/* Size cache sizes */
static const size_t size_cache_sizes[] = {
    8, 16, 32, 64, 128, 256, 512, 1024
};
#define NUM_SIZE_CACHES (sizeof(size_cache_sizes) / sizeof(size_cache_sizes[0]))

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Calculate aligned object size including any debug overhead
 */
static size_t calc_obj_size(size_t size, size_t align, uint32_t flags)
{
    size_t obj_size = size;
    
    /* Add red zones if enabled */
    if (flags & SLAB_FLAG_RED_ZONE) {
        obj_size += 2 * SLAB_RED_ZONE_SIZE;
    }
    
    /* Align to requested alignment */
    if (align < sizeof(void *))
        align = sizeof(void *);
    
    obj_size = (obj_size + align - 1) & ~(align - 1);
    
    return obj_size;
}

/**
 * Calculate objects per slab
 */
static uint32_t calc_objects_per_slab(size_t obj_size, uint32_t pages)
{
    /* Reserve space for slab descriptor at end of slab */
    size_t usable_size = (pages * PAGE_SIZE) - sizeof(slab_t);
    return usable_size / obj_size;
}

/**
 * Determine pages per slab based on object size
 */
static uint32_t calc_pages_per_slab(size_t obj_size)
{
    /* Small objects: 1 page per slab */
    if (obj_size <= PAGE_SIZE / 8)
        return 1;
    
    /* Medium objects: 2 pages per slab */
    if (obj_size <= PAGE_SIZE / 4)
        return 2;
    
    /* Larger objects: 4 pages per slab */
    return 4;
}

/**
 * Get the slab descriptor from a slab's object area
 */
static slab_t *get_slab_descriptor(void *objects, uint32_t pages)
{
    /* Slab descriptor is at the end of the slab pages */
    return (slab_t *)((uint8_t *)objects + (pages * PAGE_SIZE) - sizeof(slab_t));
}

/**
 * Initialize a new slab with objects
 */
static void slab_init_objects(slab_t *slab, slab_cache_t *cache)
{
    void *obj = slab->objects;
    void **prev_next = &slab->free_list;
    
    for (uint32_t i = 0; i < slab->total_count; i++) {
        /* Initialize object with constructor if present */
        if (cache->ctor) {
            cache->ctor(obj, cache->obj_size);
        }
        
        /* Poison free object if debug enabled */
        if (cache->flags & SLAB_FLAG_POISON) {
            memset(obj, SLAB_POISON_FREE, cache->obj_size_aligned);
        }
        
        /* Link into free list */
        *prev_next = obj;
        prev_next = (void **)obj;
        
        /* Move to next object */
        obj = (uint8_t *)obj + cache->obj_size_aligned;
    }
    
    /* Terminate free list */
    *prev_next = NULL;
    
    slab->free_count = slab->total_count;
    slab->state = SLAB_STATE_EMPTY;
}

/**
 * Allocate a new slab for a cache
 */
static slab_t *slab_create(slab_cache_t *cache)
{
    /* Allocate pages for slab. They must be aligned to the slab size:
     * slab_free() finds an object's slab descriptor by rounding the object
     * address down to that boundary. (Unaligned multi-page slabs made every
     * free from the 1 KiB cache look like a foreign pointer and leak.) */
    uint64_t addr = page_alloc_aligned(cache->pages_per_slab,
                                       cache->pages_per_slab);
    if (addr == 0) {
        return NULL;
    }
    
    /* Initialize slab descriptor */
    slab_t *slab = get_slab_descriptor((void *)addr, cache->pages_per_slab);
    slab->cache = cache;
    slab->next = NULL;
    slab->prev = NULL;
    slab->objects = (void *)addr;
    slab->total_count = cache->objects_per_slab;
    slab->free_count = 0;
    slab->state = SLAB_STATE_EMPTY;
    
    /* Initialize objects and free list */
    slab_init_objects(slab, cache);
    
    /* Update statistics */
    cache->stats.slab_count++;
    cache->stats.empty_slabs++;
    cache->stats.total_objects += slab->total_count;
    
    return slab;
}

/**
 * Destroy a slab (return pages to page allocator)
 */
static void slab_destroy(slab_t *slab)
{
    slab_cache_t *cache = slab->cache;
    
    /* Call destructor for each object if present */
    if (cache->dtor) {
        void *obj = slab->objects;
        for (uint32_t i = 0; i < slab->total_count; i++) {
            cache->dtor(obj, cache->obj_size);
            obj = (uint8_t *)obj + cache->obj_size_aligned;
        }
    }
    
    /* Update statistics */
    cache->stats.slab_count--;
    cache->stats.total_objects -= slab->total_count;
    
    /* Free pages */
    page_free_contiguous(slab->objects, cache->pages_per_slab);
}

/**
 * Add slab to a list
 */
static void slab_list_add(slab_t **list, slab_t *slab)
{
    slab->prev = NULL;
    slab->next = *list;
    
    if (*list) {
        (*list)->prev = slab;
    }
    
    *list = slab;
}

/**
 * Remove slab from a list
 */
static void slab_list_remove(slab_t **list, slab_t *slab)
{
    if (slab->prev) {
        slab->prev->next = slab->next;
    } else {
        *list = slab->next;
    }
    
    if (slab->next) {
        slab->next->prev = slab->prev;
    }
    
    slab->prev = NULL;
    slab->next = NULL;
}

/**
 * Move slab to appropriate list based on state
 */
static void slab_update_state(slab_t *slab, uint8_t old_state)
{
    slab_cache_t *cache = slab->cache;
    
    /* Determine new state */
    uint8_t new_state;
    if (slab->free_count == 0) {
        new_state = SLAB_STATE_FULL;
    } else if (slab->free_count == slab->total_count) {
        new_state = SLAB_STATE_EMPTY;
    } else {
        new_state = SLAB_STATE_PARTIAL;
    }
    
    if (new_state == old_state) {
        return;
    }
    
    /* Remove from old list */
    switch (old_state) {
    case SLAB_STATE_EMPTY:
        slab_list_remove(&cache->empty_slabs, slab);
        cache->stats.empty_slabs--;
        break;
    case SLAB_STATE_PARTIAL:
        slab_list_remove(&cache->partial_slabs, slab);
        cache->stats.partial_slabs--;
        break;
    case SLAB_STATE_FULL:
        slab_list_remove(&cache->full_slabs, slab);
        cache->stats.full_slabs--;
        break;
    }
    
    /* Add to new list */
    switch (new_state) {
    case SLAB_STATE_EMPTY:
        slab_list_add(&cache->empty_slabs, slab);
        cache->stats.empty_slabs++;
        break;
    case SLAB_STATE_PARTIAL:
        slab_list_add(&cache->partial_slabs, slab);
        cache->stats.partial_slabs++;
        break;
    case SLAB_STATE_FULL:
        slab_list_add(&cache->full_slabs, slab);
        cache->stats.full_slabs++;
        break;
    }
    
    slab->state = new_state;
}

/* ===========================================================================
 * Slab Allocator Initialization
 * ===========================================================================
 */

/**
 * Initialize the slab allocator subsystem
 */
int slab_init(void)
{
    if (g_slab.initialized) {
        return 0;
    }
    
    kprintf("[SLAB] Initializing slab allocator...\n");
    
    /* Verify heap is initialized (we need it for cache descriptors) */
    if (!heap_is_initialized()) {
        kprintf("[SLAB] Error: Heap not initialized\n");
        return -1;
    }
    
    g_slab.cache_list = NULL;
    
    /* Create general-purpose size caches */
    for (size_t i = 0; i < NUM_SIZE_CACHES; i++) {
        char name[SLAB_NAME_MAX];
        kprintf("[SLAB] Creating size-%lu cache\n", (uint64_t)size_cache_sizes[i]);
        
        /* Format name */
        /* Simple integer to string */
        int pos = 0;
        name[pos++] = 's';
        name[pos++] = 'i';
        name[pos++] = 'z';
        name[pos++] = 'e';
        name[pos++] = '-';
        
        size_t val = size_cache_sizes[i];
        char digits[16];
        int num_digits = 0;
        do {
            digits[num_digits++] = '0' + (val % 10);
            val /= 10;
        } while (val > 0);
        
        while (num_digits > 0) {
            name[pos++] = digits[--num_digits];
        }
        name[pos] = '\0';
        
        g_slab.size_caches[i] = slab_cache_create(
            name,
            size_cache_sizes[i],
            SLAB_DEFAULT_ALIGN,
            SLAB_FLAG_ZERO,
            NULL,
            NULL
        );
        
        if (!g_slab.size_caches[i]) {
            kprintf("[SLAB] Warning: Failed to create size-%lu cache\n",
                    (uint64_t)size_cache_sizes[i]);
        }
    }
    
    g_slab.initialized = true;
    kprintf("[SLAB] Slab allocator initialized\n");
    
    return 0;
}

/**
 * Check if slab allocator is initialized
 */
bool slab_is_initialized(void)
{
    return g_slab.initialized;
}

/* ===========================================================================
 * Slab Cache Management
 * ===========================================================================
 */

/**
 * Create a new slab cache
 */
slab_cache_t *slab_cache_create(const char *name, size_t size, size_t align,
                                uint32_t flags, slab_ctor_t ctor, slab_dtor_t dtor)
{
    if (!name || size == 0 || size > SLAB_MAX_OBJECT_SIZE) {
        kprintf("[SLAB] Error: Invalid cache parameters\n");
        return NULL;
    }
    
    /* Allocate cache descriptor from heap */
    slab_cache_t *cache = kzalloc(sizeof(slab_cache_t));
    if (!cache) {
        kprintf("[SLAB] Error: Failed to allocate cache descriptor\n");
        return NULL;
    }
    
    /* Copy name */
    size_t name_len = 0;
    while (name[name_len] && name_len < SLAB_NAME_MAX - 1) {
        cache->name[name_len] = name[name_len];
        name_len++;
    }
    cache->name[name_len] = '\0';
    
    /* Set alignment */
    if (align == 0) {
        align = SLAB_DEFAULT_ALIGN;
    }
    if (align < sizeof(void *)) {
        align = sizeof(void *);
    }
    
    /* Calculate object parameters */
    cache->obj_size = size;
    cache->obj_align = align;
    cache->obj_size_aligned = calc_obj_size(size, align, flags);
    cache->flags = flags;
    cache->ctor = ctor;
    cache->dtor = dtor;
    
    /* Calculate slab parameters */
    cache->pages_per_slab = calc_pages_per_slab(cache->obj_size_aligned);
    cache->objects_per_slab = calc_objects_per_slab(cache->obj_size_aligned,
                                                    cache->pages_per_slab);
    
    if (cache->objects_per_slab == 0) {
        kprintf("[SLAB] Error: Object too large for slab\n");
        kfree(cache);
        return NULL;
    }
    
    /* Initialize slab lists */
    cache->partial_slabs = NULL;
    cache->full_slabs = NULL;
    cache->empty_slabs = NULL;
    
    /* Initialize statistics */
    memset(&cache->stats, 0, sizeof(cache->stats));
    
    /* Add to global cache list */
    cache->next = g_slab.cache_list;
    cache->prev = NULL;
    if (g_slab.cache_list) {
        g_slab.cache_list->prev = cache;
    }
    g_slab.cache_list = cache;
    
    cache->initialized = true;
    
    kprintf("[SLAB] Created cache '%s': obj_size=%lu, aligned=%lu, per_slab=%u\n",
            cache->name,
            (uint64_t)cache->obj_size,
            (uint64_t)cache->obj_size_aligned,
            cache->objects_per_slab);
    
    return cache;
}

/**
 * Destroy a slab cache
 */
void slab_cache_destroy(slab_cache_t *cache)
{
    if (!cache || !cache->initialized) {
        return;
    }
    
    kprintf("[SLAB] Destroying cache '%s'\n", cache->name);
    
    /* Check for active objects */
    if (cache->stats.active_objects > 0) {
        kprintf("[SLAB] Warning: Cache '%s' has %lu active objects\n",
                cache->name, cache->stats.active_objects);
    }
    
    /* Destroy all slabs */
    slab_t *slab, *next;
    
    for (slab = cache->partial_slabs; slab; slab = next) {
        next = slab->next;
        slab_destroy(slab);
    }
    
    for (slab = cache->full_slabs; slab; slab = next) {
        next = slab->next;
        slab_destroy(slab);
    }
    
    for (slab = cache->empty_slabs; slab; slab = next) {
        next = slab->next;
        slab_destroy(slab);
    }
    
    /* Remove from global list */
    if (cache->prev) {
        cache->prev->next = cache->next;
    } else {
        g_slab.cache_list = cache->next;
    }
    if (cache->next) {
        cache->next->prev = cache->prev;
    }
    
    cache->initialized = false;
    
    /* Free cache descriptor */
    kfree(cache);
}

/**
 * Shrink a slab cache (return empty slabs to page allocator)
 */
uint64_t slab_cache_shrink(slab_cache_t *cache)
{
    if (!cache || !cache->initialized) {
        return 0;
    }
    
    uint64_t freed = 0;
    slab_t *slab, *next;
    
    for (slab = cache->empty_slabs; slab; slab = next) {
        next = slab->next;
        slab_list_remove(&cache->empty_slabs, slab);
        cache->stats.empty_slabs--;
        slab_destroy(slab);
        freed += cache->pages_per_slab;
    }
    
    return freed;
}

/**
 * Reap all caches
 */
uint64_t slab_reap_all(void)
{
    uint64_t total_freed = 0;
    
    for (slab_cache_t *cache = g_slab.cache_list; cache; cache = cache->next) {
        total_freed += slab_cache_shrink(cache);
    }
    
    return total_freed;
}

/* ===========================================================================
 * Object Allocation
 * ===========================================================================
 */

/**
 * Allocate an object from a slab cache
 */
void *slab_alloc(slab_cache_t *cache)
{
    if (!cache || !cache->initialized) {
        return NULL;
    }
    
    cache->stats.alloc_count++;
    
    slab_t *slab = NULL;
    uint8_t old_state;
    
    /* Try to find a slab with free objects */
    if (cache->partial_slabs) {
        slab = cache->partial_slabs;
    } else if (cache->empty_slabs) {
        slab = cache->empty_slabs;
    }
    
    /* No suitable slab found, create a new one */
    if (!slab) {
        slab = slab_create(cache);
        if (!slab) {
            cache->stats.alloc_failures++;
            return NULL;
        }
        slab_list_add(&cache->empty_slabs, slab);
        cache->stats.empty_slabs++;
    }
    
    /* Get object from free list */
    void *obj = slab->free_list;
    if (!obj) {
        /* Should not happen */
        cache->stats.alloc_failures++;
        return NULL;
    }
    
    /* Remove from free list */
    slab->free_list = *(void **)obj;
    slab->free_count--;
    
    /* Update slab state */
    old_state = slab->state;
    slab_update_state(slab, old_state);
    
    /* Update statistics */
    cache->stats.active_objects++;
    
    /* The free-list link lives in the object's first word, clobbering what
     * the constructor set up, so construct the object again on hand-out. */
    if (cache->ctor) {
        cache->ctor(obj, cache->obj_size);
    }

    /* Handle flags */
    if (cache->flags & SLAB_FLAG_ZERO) {
        memset(obj, 0, cache->obj_size);
    } else if (cache->flags & SLAB_FLAG_POISON) {
        /* Verify poison pattern and clear it */
        memset(obj, SLAB_POISON_ALLOC, cache->obj_size_aligned);
    }
    
    return obj;
}

/**
 * Free an object back to its slab cache
 */
void slab_free(slab_cache_t *cache, void *obj)
{
    if (!cache || !cache->initialized || !obj) {
        return;
    }
    
    cache->stats.free_count++;
    
    /* Find the slab this object belongs to */
    /* Objects are within a slab's page(s), so we can find slab from address */
    uint64_t obj_addr = (uint64_t)obj;
    uint64_t slab_base = obj_addr & ~((cache->pages_per_slab * PAGE_SIZE) - 1);
    slab_t *slab = get_slab_descriptor((void *)slab_base, cache->pages_per_slab);
    
    /* Verify this object belongs to this cache */
    if (slab->cache != cache) {
        kprintf("[SLAB] Error: Object 0x%p does not belong to cache '%s'\n",
                obj, cache->name);
        if (cache->flags & SLAB_FLAG_PANIC_ON_FREE) {
            /* In a real hypervisor, this would panic */
            kprintf("[SLAB] PANIC: Invalid free detected!\n");
        }
        return;
    }

    /* Must be the start of an object inside this slab */
    uint64_t first = (uint64_t)slab->objects;
    uint64_t span = (uint64_t)slab->total_count * cache->obj_size_aligned;
    if (obj_addr < first || obj_addr >= first + span ||
        (obj_addr - first) % cache->obj_size_aligned != 0) {
        kprintf("[SLAB] Error: 0x%p is not an object of cache '%s'\n",
                obj, cache->name);
        return;
    }

    /* Double free: the object is already on this slab's free list. The walk
     * is bounded by free_count, so a corrupted list cannot loop forever. */
    void *it = slab->free_list;
    for (uint32_t n = 0; it && n < slab->free_count; n++) {
        if (it == obj) {
            kprintf("[SLAB] Error: double free of 0x%p in cache '%s'\n",
                    obj, cache->name);
            return;
        }
        it = *(void **)it;
    }

    /* Poison the object if debug enabled */
    if (cache->flags & SLAB_FLAG_POISON) {
        memset(obj, SLAB_POISON_FREE, cache->obj_size_aligned);
    }
    
    /* Add object to free list */
    *(void **)obj = slab->free_list;
    slab->free_list = obj;
    slab->free_count++;
    
    /* Update slab state */
    uint8_t old_state = slab->state;
    slab_update_state(slab, old_state);
    
    /* Update statistics */
    cache->stats.active_objects--;
}

/**
 * Allocate zeroed object
 */
void *slab_zalloc(slab_cache_t *cache)
{
    void *obj = slab_alloc(cache);
    if (obj && !(cache->flags & SLAB_FLAG_ZERO)) {
        memset(obj, 0, cache->obj_size);
    }
    return obj;
}

/**
 * Get the cache an object belongs to
 */
slab_cache_t *slab_cache_from_obj(void *obj)
{
    if (!obj) {
        return NULL;
    }
    
    /* Search all caches */
    /* This is slow - in production, you'd use a faster method */
    for (slab_cache_t *cache = g_slab.cache_list; cache; cache = cache->next) {
        /* Check if object address falls within any slab */
        slab_t *slab;
        
        for (slab = cache->partial_slabs; slab; slab = slab->next) {
            uint64_t start = (uint64_t)slab->objects;
            uint64_t end = start + cache->pages_per_slab * PAGE_SIZE;
            if ((uint64_t)obj >= start && (uint64_t)obj < end) {
                return cache;
            }
        }
        
        for (slab = cache->full_slabs; slab; slab = slab->next) {
            uint64_t start = (uint64_t)slab->objects;
            uint64_t end = start + cache->pages_per_slab * PAGE_SIZE;
            if ((uint64_t)obj >= start && (uint64_t)obj < end) {
                return cache;
            }
        }
    }
    
    return NULL;
}

/* ===========================================================================
 * General-Purpose Size Caches
 * ===========================================================================
 */

/**
 * Get general-purpose slab cache for given size
 */
slab_cache_t *slab_cache_for_size(size_t size)
{
    for (size_t i = 0; i < NUM_SIZE_CACHES; i++) {
        if (size <= size_cache_sizes[i]) {
            return g_slab.size_caches[i];
        }
    }
    return NULL;
}

/**
 * Allocate from general-purpose cache
 */
void *slab_kmalloc(size_t size)
{
    slab_cache_t *cache = slab_cache_for_size(size);
    if (cache) {
        return slab_alloc(cache);
    }
    /* Fall back to heap for larger sizes */
    return kmalloc(size);
}

/**
 * Free object allocated with slab_kmalloc
 */
void slab_kfree(void *ptr, size_t size)
{
    slab_cache_t *cache = slab_cache_for_size(size);
    if (cache) {
        slab_free(cache, ptr);
    } else {
        kfree(ptr);
    }
}

/* ===========================================================================
 * Statistics and Debugging
 * ===========================================================================
 */

/**
 * Get cache statistics
 */
void slab_cache_get_stats(slab_cache_t *cache, slab_cache_stats_t *stats)
{
    if (cache && stats) {
        *stats = cache->stats;
    }
}

/**
 * Print cache information
 */
void slab_cache_dump(slab_cache_t *cache)
{
    if (!cache) {
        return;
    }
    
    kprintf("\n--- Slab Cache '%s' ---\n", cache->name);
    kprintf("Object size:     %lu bytes (aligned: %lu)\n",
            (uint64_t)cache->obj_size, (uint64_t)cache->obj_size_aligned);
    kprintf("Alignment:       %lu bytes\n", (uint64_t)cache->obj_align);
    kprintf("Objects/slab:    %u\n", cache->objects_per_slab);
    kprintf("Pages/slab:      %u\n", cache->pages_per_slab);
    kprintf("Slabs:           %u (empty: %u, partial: %u, full: %u)\n",
            cache->stats.slab_count,
            cache->stats.empty_slabs,
            cache->stats.partial_slabs,
            cache->stats.full_slabs);
    kprintf("Objects:         %lu active / %lu total\n",
            cache->stats.active_objects, cache->stats.total_objects);
    kprintf("Allocations:     %lu (failed: %lu)\n",
            cache->stats.alloc_count, cache->stats.alloc_failures);
    kprintf("Frees:           %lu\n", cache->stats.free_count);
}

/**
 * Print all caches
 */
void slab_dump_all(void)
{
    kprintf("\n=== Slab Allocator Status ===\n");
    
    if (!g_slab.initialized) {
        kprintf("Slab allocator not initialized\n");
        return;
    }
    
    int cache_count = 0;
    for (slab_cache_t *cache = g_slab.cache_list; cache; cache = cache->next) {
        slab_cache_dump(cache);
        cache_count++;
    }
    
    kprintf("\nTotal caches: %d\n", cache_count);
}

/**
 * Verify cache integrity
 */
int slab_cache_verify(slab_cache_t *cache)
{
    if (!cache || !cache->initialized) {
        return -1;
    }
    
    uint64_t total_free = 0;
    uint64_t total_objects = 0;
    uint32_t slab_count = 0;
    
    /* Count objects in all slabs */
    slab_t *slab;
    
    for (slab = cache->empty_slabs; slab; slab = slab->next) {
        if (slab->cache != cache) {
            kprintf("[SLAB] Verify: slab->cache mismatch in empty list\n");
            return -1;
        }
        if (slab->free_count != slab->total_count) {
            kprintf("[SLAB] Verify: empty slab not fully free\n");
            return -1;
        }
        total_free += slab->free_count;
        total_objects += slab->total_count;
        slab_count++;
    }
    
    for (slab = cache->partial_slabs; slab; slab = slab->next) {
        if (slab->cache != cache) {
            kprintf("[SLAB] Verify: slab->cache mismatch in partial list\n");
            return -1;
        }
        if (slab->free_count == 0 || slab->free_count == slab->total_count) {
            kprintf("[SLAB] Verify: partial slab has invalid free count\n");
            return -1;
        }
        total_free += slab->free_count;
        total_objects += slab->total_count;
        slab_count++;
    }
    
    for (slab = cache->full_slabs; slab; slab = slab->next) {
        if (slab->cache != cache) {
            kprintf("[SLAB] Verify: slab->cache mismatch in full list\n");
            return -1;
        }
        if (slab->free_count != 0) {
            kprintf("[SLAB] Verify: full slab has free objects\n");
            return -1;
        }
        total_objects += slab->total_count;
        slab_count++;
    }
    
    /* Verify statistics match */
    if (slab_count != cache->stats.slab_count) {
        kprintf("[SLAB] Verify: slab count mismatch\n");
        return -1;
    }
    
    if (total_objects != cache->stats.total_objects) {
        kprintf("[SLAB] Verify: total objects mismatch\n");
        return -1;
    }
    
    uint64_t active = total_objects - total_free;
    if (active != cache->stats.active_objects) {
        kprintf("[SLAB] Verify: active objects mismatch\n");
        return -1;
    }
    
    return 0;
}

/**
 * Verify all caches
 */
int slab_verify_all(void)
{
    for (slab_cache_t *cache = g_slab.cache_list; cache; cache = cache->next) {
        if (slab_cache_verify(cache) != 0) {
            kprintf("[SLAB] Verify failed for cache '%s'\n", cache->name);
            return -1;
        }
    }
    return 0;
}
