/* ===========================================================================
 * QuantaVirt Hypervisor - Slab Allocator
 * File: boot/include/boot/slab.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Slab allocator for efficient allocation of fixed-size objects.
 *
 * Design:
 *   - Each slab cache manages objects of a specific size
 *   - Objects are pre-allocated in slabs (pages) for fast allocation
 *   - Free objects are linked in a free list for O(1) alloc/free
 *   - Slabs can grow dynamically when needed
 *   - Optional object constructors/destructors for complex types
 *
 * Memory Hierarchy:
 *   ┌────────────────────────────────────┐
 *   │      kmalloc() / kfree()           │  General-purpose
 *   ├────────────────────────────────────┤
 *   │        Slab Allocator              │  Fixed-size objects
 *   ├────────────────────────────────────┤
 *   │        Page Allocator              │  Physical pages
 *   └────────────────────────────────────┘
 *
 * Usage:
 *   1. Create a cache: slab_cache_create("vcpu", sizeof(vcpu_t), ...)
 *   2. Allocate objects: slab_alloc(cache)
 *   3. Free objects: slab_free(cache, ptr)
 *   4. Destroy cache: slab_cache_destroy(cache)
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_SLAB_H
#define QUANTAVIRT_BOOT_SLAB_H

#include <boot/types.h>

/* ===========================================================================
 * Slab Constants
 * ===========================================================================
 */

/* Slab cache name maximum length */
#define SLAB_NAME_MAX           32

/* Maximum object size for slab allocation (1/2 page for larger objects) */
#define SLAB_MAX_OBJECT_SIZE    (PAGE_SIZE / 2)

/* Minimum object size (must hold free list pointer) */
#define SLAB_MIN_OBJECT_SIZE    sizeof(void *)

/* Default alignment for objects */
#define SLAB_DEFAULT_ALIGN      8

/* Maximum slabs per cache (soft limit) */
#define SLAB_MAX_SLABS          256

/* Slab states */
#define SLAB_STATE_EMPTY        0   /* All objects free */
#define SLAB_STATE_PARTIAL      1   /* Some objects allocated */
#define SLAB_STATE_FULL         2   /* All objects allocated */

/* Cache flags */
#define SLAB_FLAG_ZERO          0x01    /* Zero objects on allocation */
#define SLAB_FLAG_POISON        0x02    /* Poison freed objects (debug) */
#define SLAB_FLAG_RED_ZONE      0x04    /* Add red zones around objects (debug) */
#define SLAB_FLAG_PANIC_ON_FREE 0x08    /* Panic on double-free */

/* Poison/red zone patterns */
#define SLAB_POISON_FREE        0x6B    /* Freed object pattern ('k') */
#define SLAB_POISON_ALLOC       0x5A    /* Allocated object pattern ('Z') */
#define SLAB_RED_ZONE_BYTE      0xBB    /* Red zone pattern */
#define SLAB_RED_ZONE_SIZE      8       /* Red zone size in bytes */

/* ===========================================================================
 * Slab Structures
 * ===========================================================================
 */

/* Forward declarations */
struct slab_cache;
struct slab;

/**
 * Slab descriptor
 * Manages a single page (or group of pages) of objects
 */
typedef struct slab {
    struct slab_cache   *cache;         /* Parent cache */
    struct slab         *next;          /* Next slab in cache */
    struct slab         *prev;          /* Previous slab in cache */
    void                *free_list;     /* List of free objects */
    void                *objects;       /* Start of object array */
    uint32_t            free_count;     /* Number of free objects */
    uint32_t            total_count;    /* Total objects in slab */
    uint8_t             state;          /* SLAB_STATE_* */
    uint8_t             reserved[3];
} slab_t;

/**
 * Object constructor/destructor function types
 */
typedef void (*slab_ctor_t)(void *obj, size_t size);
typedef void (*slab_dtor_t)(void *obj, size_t size);

/**
 * Slab cache statistics
 */
typedef struct slab_cache_stats {
    uint64_t    alloc_count;        /* Total allocations */
    uint64_t    free_count;         /* Total frees */
    uint64_t    alloc_failures;     /* Failed allocations */
    uint64_t    active_objects;     /* Currently allocated objects */
    uint64_t    total_objects;      /* Total objects across all slabs */
    uint32_t    slab_count;         /* Number of slabs */
    uint32_t    empty_slabs;        /* Empty slabs */
    uint32_t    partial_slabs;      /* Partial slabs */
    uint32_t    full_slabs;         /* Full slabs */
} slab_cache_stats_t;

/**
 * Slab cache descriptor
 * Manages allocation of objects of a specific size
 */
typedef struct slab_cache {
    char                name[SLAB_NAME_MAX];    /* Cache name */
    size_t              obj_size;               /* Object size (user) */
    size_t              obj_size_aligned;       /* Aligned object size */
    size_t              obj_align;              /* Object alignment */
    uint32_t            objects_per_slab;       /* Objects per slab */
    uint32_t            pages_per_slab;         /* Pages per slab */
    uint32_t            flags;                  /* SLAB_FLAG_* */
    
    /* Slab lists */
    slab_t              *partial_slabs;         /* Partially filled slabs */
    slab_t              *full_slabs;            /* Completely filled slabs */
    slab_t              *empty_slabs;           /* Empty slabs (for reuse) */
    
    /* Object constructor/destructor */
    slab_ctor_t         ctor;                   /* Constructor (may be NULL) */
    slab_dtor_t         dtor;                   /* Destructor (may be NULL) */
    
    /* Statistics */
    slab_cache_stats_t  stats;
    
    /* Cache list linkage */
    struct slab_cache   *next;                  /* Next cache in global list */
    struct slab_cache   *prev;                  /* Previous cache */
    
    bool                initialized;            /* Is cache initialized */
} slab_cache_t;

/* ===========================================================================
 * Slab Allocator Initialization
 * ===========================================================================
 */

/**
 * Initialize the slab allocator subsystem
 * 
 * @return      0 on success, negative error code on failure
 * 
 * Must be called after heap allocator is initialized.
 */
int slab_init(void);

/**
 * Check if slab allocator is initialized
 * 
 * @return      true if initialized
 */
bool slab_is_initialized(void);

/* ===========================================================================
 * Slab Cache Management
 * ===========================================================================
 */

/**
 * Create a new slab cache
 * 
 * @param name      Cache name (for debugging)
 * @param size      Object size in bytes
 * @param align     Object alignment (0 for default)
 * @param flags     SLAB_FLAG_* flags
 * @param ctor      Object constructor (may be NULL)
 * @param dtor      Object destructor (may be NULL)
 * @return          Pointer to cache, or NULL on failure
 */
slab_cache_t *slab_cache_create(const char *name, size_t size, size_t align,
                                uint32_t flags, slab_ctor_t ctor, slab_dtor_t dtor);

/**
 * Create a slab cache with default settings
 * 
 * @param name      Cache name
 * @param size      Object size
 * @return          Pointer to cache, or NULL on failure
 */
static inline slab_cache_t *slab_cache_create_simple(const char *name, size_t size)
{
    return slab_cache_create(name, size, 0, SLAB_FLAG_ZERO, NULL, NULL);
}

/**
 * Destroy a slab cache
 * 
 * @param cache     Cache to destroy
 * 
 * Warning: All objects must be freed before destroying the cache!
 */
void slab_cache_destroy(slab_cache_t *cache);

/**
 * Shrink a slab cache (return empty slabs to page allocator)
 * 
 * @param cache     Cache to shrink
 * @return          Number of pages freed
 */
uint64_t slab_cache_shrink(slab_cache_t *cache);

/**
 * Reap all caches (free empty slabs from all caches)
 * 
 * @return          Total pages freed
 */
uint64_t slab_reap_all(void);

/* ===========================================================================
 * Object Allocation
 * ===========================================================================
 */

/**
 * Allocate an object from a slab cache
 * 
 * @param cache     Cache to allocate from
 * @return          Pointer to object, or NULL on failure
 */
void *slab_alloc(slab_cache_t *cache);

/**
 * Free an object back to its slab cache
 * 
 * @param cache     Cache the object belongs to
 * @param obj       Object to free
 */
void slab_free(slab_cache_t *cache, void *obj);

/**
 * Allocate zeroed object
 * 
 * @param cache     Cache to allocate from
 * @return          Pointer to zeroed object, or NULL on failure
 */
void *slab_zalloc(slab_cache_t *cache);

/**
 * Get the cache an object belongs to
 * 
 * @param obj       Object pointer
 * @return          Cache pointer, or NULL if not a slab object
 */
slab_cache_t *slab_cache_from_obj(void *obj);

/* ===========================================================================
 * Slab Cache Statistics and Debugging
 * ===========================================================================
 */

/**
 * Get cache statistics
 * 
 * @param cache     Cache to query
 * @param stats     Output: statistics structure
 */
void slab_cache_get_stats(slab_cache_t *cache, slab_cache_stats_t *stats);

/**
 * Print cache information
 * 
 * @param cache     Cache to print
 */
void slab_cache_dump(slab_cache_t *cache);

/**
 * Print all caches
 */
void slab_dump_all(void);

/**
 * Verify cache integrity
 * 
 * @param cache     Cache to verify
 * @return          0 if OK, negative error code if corrupted
 */
int slab_cache_verify(slab_cache_t *cache);

/**
 * Verify all caches
 * 
 * @return          0 if all OK, negative error code if any corrupted
 */
int slab_verify_all(void);

/* ===========================================================================
 * Pre-defined Caches for Common Sizes
 * ===========================================================================
 */

/**
 * Get general-purpose slab cache for given size
 * 
 * @param size      Required object size
 * @return          Appropriate cache, or NULL if size too large
 * 
 * Pre-defined caches for sizes: 8, 16, 32, 64, 128, 256, 512 bytes
 */
slab_cache_t *slab_cache_for_size(size_t size);

/**
 * Allocate from general-purpose cache (slab-backed kmalloc)
 * 
 * @param size      Object size
 * @return          Pointer to object, or NULL on failure
 */
void *slab_kmalloc(size_t size);

/**
 * Free object allocated with slab_kmalloc
 * 
 * @param ptr       Object to free
 * @param size      Size that was requested
 */
void slab_kfree(void *ptr, size_t size);

/* ===========================================================================
 * Slab Allocator for Hypervisor Objects
 * ===========================================================================
 */

/* 
 * These caches will be defined by the hypervisor for its internal structures.
 * Examples:
 *   - vcpu_cache: Virtual CPU structures
 *   - vm_cache: Virtual machine structures  
 *   - pte_cache: Page table entries
 *   - vmexit_cache: VM exit information
 */

/* Declare cache (used in header files) */
#define SLAB_CACHE_DECLARE(name) \
    extern slab_cache_t *name##_cache

/* Define and initialize cache (used in source files) */
#define SLAB_CACHE_DEFINE(name, type) \
    slab_cache_t *name##_cache = NULL; \
    static void name##_cache_init(void) { \
        name##_cache = slab_cache_create_simple(#name, sizeof(type)); \
    }

/* Allocate from named cache */
#define SLAB_ALLOC(name) \
    slab_alloc(name##_cache)

/* Free to named cache */
#define SLAB_FREE(name, ptr) \
    slab_free(name##_cache, ptr)

#endif /* QUANTAVIRT_BOOT_SLAB_H */
