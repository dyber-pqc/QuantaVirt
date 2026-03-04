/* ===========================================================================
 * QuantaVirt Hypervisor - Slab Allocator
 * File: hypervisor/core/mm/slab.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Fixed-size object cache allocator (slab allocator) for fast allocation
 * of frequently used structures.
 *
 * Design:
 *   - Each slab cache manages objects of a single fixed size
 *   - Slab pages are allocated from the page allocator and subdivided
 *     into fixed-size slots linked via a free list
 *   - Three lists per cache: partial (have free slots), full (all used),
 *     and empty (all free, candidates for shrinking)
 *   - Per-CPU magazine caches provide lock-free fast path for alloc/free
 *   - slab_cache_shrink() releases empty slabs back to the page allocator
 *
 * Thread Safety:
 *   Each slab cache has its own spinlock. Magazine caches are per-CPU
 *   and accessed with preemption disabled.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include "heap.h"
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define SLAB_MAGAZINE_SIZE      16      /* Objects per magazine */
#define SLAB_MAX_CPUS           256
#define SLAB_PAGE_SIZE          PAGE_SIZE
#define SLAB_MAGIC              0x534C4142U  /* "SLAB" */

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * Per-CPU magazine cache for fast lock-free allocations.
 */
typedef struct slab_magazine {
    void        *objects[SLAB_MAGAZINE_SIZE];
    uint32_t    count;          /* Number of objects in magazine */
} slab_magazine_t;

/**
 * Per-cache magazine layer.
 */
typedef struct slab_magazine_cache {
    slab_magazine_t     loaded[SLAB_MAX_CPUS];
    bool                enabled;
} slab_magazine_cache_t;

/* ===========================================================================
 * Global State
 * =========================================================================== */

static slab_cache_t g_slab_caches[SLAB_MAX_CACHES];
static slab_magazine_cache_t g_magazines[SLAB_MAX_CACHES];
static uint32_t g_slab_cache_count = 0;
static volatile uint32_t g_slab_global_lock = 0;
static bool g_slab_initialized = false;

extern void *memset(void *s, int c, size_t n);
extern void *page_alloc(void);
extern void page_free(void *addr);

/* ===========================================================================
 * Locking
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void slab_global_lock(void)
{
    while (__sync_lock_test_and_set(&g_slab_global_lock, 1))
        cpu_relax();
}

static inline void slab_global_unlock(void)
{
    __sync_lock_release(&g_slab_global_lock);
}

/* Per-cache lock using the cache's parent heap lock pattern */
static volatile uint32_t g_cache_locks[SLAB_MAX_CACHES];

static inline void cache_lock(uint32_t idx)
{
    while (__sync_lock_test_and_set(&g_cache_locks[idx], 1))
        cpu_relax();
}

static inline void cache_unlock(uint32_t idx)
{
    __sync_lock_release(&g_cache_locks[idx]);
}

/* Stub for current CPU ID (platform-specific) */
static inline uint32_t slab_get_cpu(void)
{
    return 0;  /* Single-CPU fallback */
}

/* ===========================================================================
 * Slab Page Management
 * =========================================================================== */

/**
 * slab_page_alloc - Allocate and initialize a new slab page.
 * @cache: Parent slab cache
 *
 * Allocates a page from the page allocator and carves it into
 * fixed-size object slots linked via an embedded free list.
 *
 * Returns pointer to slab page header, or NULL on failure.
 */
static slab_page_t *slab_page_alloc(slab_cache_t *cache)
{
    slab_page_t *slab;
    void *page;
    char *obj_base;
    uint32_t i;
    size_t header_size;

    page = page_alloc();
    if (!page)
        return NULL;

    memset(page, 0, SLAB_PAGE_SIZE);

    /* Place slab header at the beginning of the page */
    slab = (slab_page_t *)page;
    header_size = ALIGN_UP(sizeof(slab_page_t), cache->obj_align);

    slab->page_base = page;
    slab->obj_size = cache->obj_size;
    slab->in_use = 0;
    slab->next = NULL;

    /* Calculate how many objects fit after the header */
    slab->total = (uint32_t)((SLAB_PAGE_SIZE - header_size) / cache->obj_size);
    if (slab->total > SLAB_OBJS_PER_PAGE)
        slab->total = SLAB_OBJS_PER_PAGE;

    if (slab->total == 0) {
        page_free(page);
        return NULL;
    }

    /* Build free list from object slots */
    obj_base = (char *)page + header_size;
    slab->free_list = obj_base;

    for (i = 0; i < slab->total - 1; i++) {
        void **slot = (void **)(obj_base + i * cache->obj_size);
        *slot = obj_base + (i + 1) * cache->obj_size;
    }

    /* Last slot points to NULL */
    {
        void **last = (void **)(obj_base + (slab->total - 1) * cache->obj_size);
        *last = NULL;
    }

    return slab;
}

/**
 * slab_page_free - Free a slab page back to the page allocator.
 * @slab: Slab page to free
 */
static void slab_page_free(slab_page_t *slab)
{
    if (slab && slab->page_base)
        page_free(slab->page_base);
}

/**
 * cache_index - Get the array index of a slab cache.
 * @cache: Slab cache pointer
 *
 * Returns index, or -1 if not found.
 */
static int cache_index(const slab_cache_t *cache)
{
    int i;

    for (i = 0; i < (int)g_slab_cache_count; i++) {
        if (&g_slab_caches[i] == cache)
            return i;
    }
    return -1;
}

/* ===========================================================================
 * Magazine Cache Operations
 * =========================================================================== */

/**
 * magazine_alloc - Try to allocate from the per-CPU magazine.
 * @cache: Slab cache
 *
 * Returns object pointer, or NULL if magazine is empty.
 */
static void *magazine_alloc(slab_cache_t *cache)
{
    int idx = cache_index(cache);
    uint32_t cpu;
    slab_magazine_t *mag;

    if (idx < 0 || !g_magazines[idx].enabled)
        return NULL;

    cpu = slab_get_cpu();
    mag = &g_magazines[idx].loaded[cpu];

    if (mag->count > 0) {
        mag->count--;
        return mag->objects[mag->count];
    }

    return NULL;
}

/**
 * magazine_free - Try to free an object to the per-CPU magazine.
 * @cache: Slab cache
 * @obj: Object to free
 *
 * Returns true if the object was absorbed by the magazine.
 */
static bool magazine_free(slab_cache_t *cache, void *obj)
{
    int idx = cache_index(cache);
    uint32_t cpu;
    slab_magazine_t *mag;

    if (idx < 0 || !g_magazines[idx].enabled)
        return false;

    cpu = slab_get_cpu();
    mag = &g_magazines[idx].loaded[cpu];

    if (mag->count < SLAB_MAGAZINE_SIZE) {
        mag->objects[mag->count] = obj;
        mag->count++;
        return true;
    }

    return false;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * slab_cache_create - Create a named slab cache for fixed-size objects.
 * @name: Cache name (for debugging)
 * @obj_size: Object size in bytes
 * @align: Object alignment (0 = natural alignment based on size)
 *
 * Returns pointer to the new cache, or NULL on failure.
 */
slab_cache_t *slab_cache_create(const char *name, size_t obj_size,
                                 size_t align)
{
    slab_cache_t *cache;
    slab_page_t *initial_slab;
    uint32_t idx;

    if (!name || obj_size < SLAB_MIN_OBJ_SIZE || obj_size > SLAB_MAX_OBJ_SIZE)
        return NULL;

    /* Ensure minimum object size for free list pointer */
    if (obj_size < sizeof(void *))
        obj_size = sizeof(void *);

    if (align == 0) {
        /* Natural alignment: next power of 2, up to 16 */
        align = 8;
        if (obj_size > 8) align = 16;
    }

    obj_size = ALIGN_UP(obj_size, align);

    slab_global_lock();

    if (g_slab_cache_count >= SLAB_MAX_CACHES) {
        slab_global_unlock();
        return NULL;
    }

    idx = g_slab_cache_count;
    cache = &g_slab_caches[idx];

    cache->name = name;
    cache->obj_size = obj_size;
    cache->obj_align = align;
    cache->objs_per_slab = (uint32_t)(
        (SLAB_PAGE_SIZE - ALIGN_UP(sizeof(slab_page_t), align)) / obj_size);
    if (cache->objs_per_slab > SLAB_OBJS_PER_PAGE)
        cache->objs_per_slab = SLAB_OBJS_PER_PAGE;

    cache->partial = NULL;
    cache->full = NULL;
    cache->empty = NULL;
    cache->alloc_count = 0;
    cache->free_count = 0;
    cache->active = true;

    /* Initialize magazine cache */
    memset(&g_magazines[idx], 0, sizeof(slab_magazine_cache_t));
    g_magazines[idx].enabled = true;
    g_cache_locks[idx] = 0;

    /* Pre-allocate one slab page */
    initial_slab = slab_page_alloc(cache);
    if (initial_slab)
        cache->partial = initial_slab;

    g_slab_cache_count++;
    slab_global_unlock();

    pr_debug("slab: created cache '%s' obj_size=%llu objs_per_slab=%u",
             name, obj_size, cache->objs_per_slab);

    return cache;
}

/**
 * slab_cache_destroy - Destroy a slab cache and free all its memory.
 * @cache: Slab cache to destroy
 */
void slab_cache_destroy(slab_cache_t *cache)
{
    slab_page_t *slab, *next;
    int idx;

    if (!cache || !cache->active)
        return;

    idx = cache_index(cache);
    if (idx >= 0)
        cache_lock((uint32_t)idx);

    /* Free all partial slabs */
    slab = cache->partial;
    while (slab) {
        next = slab->next;
        slab_page_free(slab);
        slab = next;
    }
    cache->partial = NULL;

    /* Free all full slabs (leak warning: objects still in use) */
    slab = cache->full;
    while (slab) {
        next = slab->next;
        if (slab->in_use > 0) {
            pr_warn("slab: destroying cache '%s' with %u objects in use",
                    cache->name, slab->in_use);
        }
        slab_page_free(slab);
        slab = next;
    }
    cache->full = NULL;

    /* Free all empty slabs */
    slab = cache->empty;
    while (slab) {
        next = slab->next;
        slab_page_free(slab);
        slab = next;
    }
    cache->empty = NULL;

    cache->active = false;

    if (idx >= 0) {
        g_magazines[idx].enabled = false;
        cache_unlock((uint32_t)idx);
    }

    pr_debug("slab: destroyed cache '%s' (allocs=%llu frees=%llu)",
             cache->name, cache->alloc_count, cache->free_count);
}

/**
 * slab_alloc - Allocate an object from a slab cache.
 * @cache: Cache to allocate from
 *
 * Fast path: try per-CPU magazine first.
 * Slow path: allocate from partial slab, or allocate new slab page.
 *
 * Returns pointer to the allocated object, or NULL on failure.
 */
void *slab_alloc(slab_cache_t *cache)
{
    void *obj;
    int idx;

    if (!cache || !cache->active)
        return NULL;

    /* Fast path: magazine cache */
    obj = magazine_alloc(cache);
    if (obj) {
        cache->alloc_count++;
        return obj;
    }

    idx = cache_index(cache);
    if (idx < 0)
        return NULL;

    cache_lock((uint32_t)idx);

    /* Try partial slabs first */
    if (cache->partial) {
        slab_page_t *slab = cache->partial;

        obj = slab->free_list;
        if (obj) {
            slab->free_list = *(void **)obj;
            slab->in_use++;
            cache->alloc_count++;

            /* Move to full list if no more free objects */
            if (!slab->free_list) {
                cache->partial = slab->next;
                slab->next = cache->full;
                cache->full = slab;
            }

            cache_unlock((uint32_t)idx);
            return obj;
        }
    }

    /* Try empty slabs */
    if (cache->empty) {
        slab_page_t *slab = cache->empty;
        cache->empty = slab->next;
        slab->next = cache->partial;
        cache->partial = slab;

        obj = slab->free_list;
        if (obj) {
            slab->free_list = *(void **)obj;
            slab->in_use++;
            cache->alloc_count++;

            cache_unlock((uint32_t)idx);
            return obj;
        }
    }

    /* Allocate a new slab page */
    {
        slab_page_t *new_slab = slab_page_alloc(cache);
        if (!new_slab) {
            cache_unlock((uint32_t)idx);
            return NULL;
        }

        new_slab->next = cache->partial;
        cache->partial = new_slab;

        obj = new_slab->free_list;
        if (obj) {
            new_slab->free_list = *(void **)obj;
            new_slab->in_use++;
            cache->alloc_count++;
        }
    }

    cache_unlock((uint32_t)idx);
    return obj;
}

/**
 * slab_free - Free an object back to its slab cache.
 * @cache: Cache the object belongs to
 * @obj: Object to free
 *
 * Fast path: try per-CPU magazine first.
 * Slow path: return to slab free list.
 */
void slab_free(slab_cache_t *cache, void *obj)
{
    slab_page_t *slab, *prev;
    int idx;
    phys_addr_t obj_page;

    if (!cache || !obj)
        return;

    /* Fast path: magazine cache */
    if (magazine_free(cache, obj)) {
        cache->free_count++;
        return;
    }

    idx = cache_index(cache);
    if (idx < 0)
        return;

    cache_lock((uint32_t)idx);

    /* Find which slab this object belongs to (by page address) */
    obj_page = (phys_addr_t)(uintptr_t)obj & PAGE_MASK;

    /* Search full list */
    prev = NULL;
    for (slab = cache->full; slab; prev = slab, slab = slab->next) {
        if ((phys_addr_t)(uintptr_t)slab->page_base == obj_page) {
            /* Return object to slab free list */
            *(void **)obj = slab->free_list;
            slab->free_list = obj;
            slab->in_use--;
            cache->free_count++;

            /* Move from full to partial */
            if (prev)
                prev->next = slab->next;
            else
                cache->full = slab->next;

            slab->next = cache->partial;
            cache->partial = slab;

            cache_unlock((uint32_t)idx);
            return;
        }
    }

    /* Search partial list */
    for (slab = cache->partial; slab; slab = slab->next) {
        if ((phys_addr_t)(uintptr_t)slab->page_base == obj_page) {
            *(void **)obj = slab->free_list;
            slab->free_list = obj;
            slab->in_use--;
            cache->free_count++;

            /* Move to empty list if fully free */
            if (slab->in_use == 0) {
                /* Unlink from partial */
                slab_page_t *p = NULL, *c;
                for (c = cache->partial; c; p = c, c = c->next) {
                    if (c == slab) {
                        if (p) p->next = c->next;
                        else cache->partial = c->next;
                        break;
                    }
                }
                slab->next = cache->empty;
                cache->empty = slab;
            }

            cache_unlock((uint32_t)idx);
            return;
        }
    }

    cache_unlock((uint32_t)idx);
    pr_err("slab: free of unknown object %p in cache '%s'", obj, cache->name);
}

/**
 * slab_cache_shrink - Release empty slabs back to the page allocator.
 * @cache: Cache to shrink
 *
 * Frees all slabs on the empty list.
 * Returns number of slabs freed.
 */
int slab_cache_shrink(slab_cache_t *cache)
{
    slab_page_t *slab, *next;
    int freed = 0;
    int idx;

    if (!cache || !cache->active)
        return 0;

    idx = cache_index(cache);
    if (idx < 0)
        return 0;

    cache_lock((uint32_t)idx);

    slab = cache->empty;
    cache->empty = NULL;

    while (slab) {
        next = slab->next;
        slab_page_free(slab);
        slab = next;
        freed++;
    }

    cache_unlock((uint32_t)idx);

    if (freed > 0) {
        pr_debug("slab: shrunk cache '%s', freed %d slabs",
                 cache->name, freed);
    }

    return freed;
}

/**
 * slab_cache_get_stats - Get allocation statistics for a cache.
 * @cache: Cache to query
 * @allocs: Output: total allocations
 * @frees: Output: total frees
 * @active: Output: currently active objects
 */
void slab_cache_get_stats(const slab_cache_t *cache,
                          uint64_t *allocs, uint64_t *frees,
                          uint64_t *active)
{
    if (!cache)
        return;

    if (allocs) *allocs = cache->alloc_count;
    if (frees) *frees = cache->free_count;
    if (active) *active = cache->alloc_count - cache->free_count;
}
