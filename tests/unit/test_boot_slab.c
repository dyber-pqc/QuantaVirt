/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Slab Allocator Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the REAL boot/common/slab.c (with the real boot heap for cache
 * descriptors) against a fake page allocator, and checks:
 *   - slab_init builds every general-purpose size cache (the step where the
 *     CI boot used to hang);
 *   - objects are aligned, distinct, never overlap and keep their contents
 *     across many slabs, including multi-page slabs that the page allocator
 *     hands out at arbitrary (not slab-size aligned) addresses;
 *   - free finds the right slab, empty slabs are returned by shrink, and no
 *     pages leak;
 *   - double frees, foreign pointers and interior pointers are rejected
 *     instead of corrupting the free list;
 *   - constructors/destructors run and SLAB_FLAG_ZERO zeroes.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compile the real implementations into this test binary. */
#include "../../boot/common/heap.c"
#include "../../boot/common/slab.c"

#include "fake_pages.h"

#define HEAP_PAGES 64

static void reset_all(void)
{
    memset(&g_heap, 0, sizeof(g_heap));
    memset(&g_slab, 0, sizeof(g_slab));
    fake_ram_reset();
    uint64_t base = page_alloc_contiguous(HEAP_PAGES);
    assert(base);
    assert(heap_init((void *)(uintptr_t)base, HEAP_PAGES * PAGE_SIZE,
                     HEAP_PAGES * PAGE_SIZE) == 0);
}

/* Pages held by slabs = everything except the heap's own pages. */
static uint64_t slab_pages(void) { return g_pages_in_use - HEAP_PAGES; }

static void test_init_builds_size_caches(void)
{
    reset_all();
    assert(slab_init() == 0);
    assert(slab_is_initialized());
    for (size_t i = 0; i < NUM_SIZE_CACHES; i++) {
        slab_cache_t *c = g_slab.size_caches[i];
        assert(c && "size cache missing");
        assert(c->obj_size == size_cache_sizes[i]);
        assert(c->objects_per_slab > 0);
        assert(slab_cache_for_size(size_cache_sizes[i]) == c);
    }
    assert(slab_cache_for_size(4096) == NULL);
    assert(slab_verify_all() == 0);
    printf("  [PASS] slab_init creates all %u size caches\n", (unsigned)NUM_SIZE_CACHES);
}

/* Fill several slabs of every size class, check, free in a scrambled order. */
static void test_every_size_class(void)
{
    reset_all();
    assert(slab_init() == 0);
    /* A heap allocation between slabs shifts page alignment so multi-page
     * slabs land at addresses that are NOT multiples of their size. */
    void *spacer = NULL;

    for (size_t ci = 0; ci < NUM_SIZE_CACHES; ci++) {
        slab_cache_t *c = g_slab.size_caches[ci];
        uint32_t n = c->objects_per_slab * 3 + 1;
        uint8_t **objs = calloc(n, sizeof(*objs));
        assert(objs);

        if (!spacer)
            spacer = (void *)(uintptr_t)page_alloc_contiguous(1);

        for (uint32_t k = 0; k < n; k++) {
            objs[k] = slab_alloc(c);
            assert(objs[k] && "slab_alloc failed");
            assert(((uintptr_t)objs[k] % c->obj_align) == 0 && "misaligned object");
            for (size_t b = 0; b < c->obj_size; b++)
                assert(objs[k][b] == 0 && "SLAB_FLAG_ZERO object not zeroed");
            memset(objs[k], (int)(k * 7 + 1), c->obj_size);
        }
        /* Distinct, non-overlapping, contents intact. */
        for (uint32_t k = 0; k < n; k++) {
            for (size_t b = 0; b < c->obj_size; b++)
                assert(objs[k][b] == (uint8_t)(k * 7 + 1) && "object overwritten");
            assert(slab_cache_from_obj(objs[k]) == c);
        }
        assert(c->stats.active_objects == n);
        assert(slab_cache_verify(c) == 0);

        /* Free odd indices first, then even, to churn slab states. */
        for (uint32_t k = 1; k < n; k += 2)
            slab_free(c, objs[k]);
        for (uint32_t k = 0; k < n; k += 2)
            slab_free(c, objs[k]);
        assert(c->stats.active_objects == 0 && "free did not find the object's slab");
        assert(slab_cache_verify(c) == 0);
        free(objs);
    }

    page_free_contiguous(spacer, 1);
    slab_reap_all();
    assert(slab_pages() == 0 && "slab pages leaked after shrink");
    printf("  [PASS] every size class: alloc/verify/free/shrink, no leaks\n");
}

static void test_bad_frees_rejected(void)
{
    reset_all();
    assert(slab_init() == 0);
    slab_cache_t *c64 = slab_cache_for_size(64);
    slab_cache_t *c128 = slab_cache_for_size(128);

    uint8_t *a = slab_alloc(c64);
    uint8_t *b = slab_alloc(c64);
    uint8_t *x = slab_alloc(c128);
    assert(a && b && x);

    slab_free(c64, a);
    slab_free(c64, a);                 /* double free */
    assert(c64->stats.active_objects == 1);
    slab_free(c64, x);                 /* object from another cache */
    slab_free(c64, b + 3);             /* interior pointer */
    assert(c64->stats.active_objects == 1);
    assert(slab_cache_verify(c64) == 0);

    /* The free list must still hand out distinct objects. */
    uint8_t *p = slab_alloc(c64), *q = slab_alloc(c64);
    assert(p && q && p != q && p != b && q != b);

    slab_free(c64, p);
    slab_free(c64, q);
    slab_free(c64, b);
    slab_free(c128, x);
    assert(c64->stats.active_objects == 0 && c128->stats.active_objects == 0);
    printf("  [PASS] double/foreign/interior frees rejected\n");
}

static int g_ctor_calls, g_dtor_calls;
static void ctor(void *obj, size_t size) { memset(obj, 0xC7, size); g_ctor_calls++; }
static void dtor(void *obj, size_t size) { (void)obj; (void)size; g_dtor_calls++; }

static void test_custom_cache(void)
{
    reset_all();
    assert(slab_init() == 0);
    g_ctor_calls = g_dtor_calls = 0;
    slab_cache_t *c = slab_cache_create("vcpu", 200, 64, 0, ctor, dtor);
    assert(c && c->obj_size_aligned % 64 == 0);
    uint8_t *o = slab_alloc(c);
    assert(o && ((uintptr_t)o % 64) == 0);
    assert(o[0] == 0xC7 && o[199] == 0xC7 && "constructor did not run");
    assert(g_ctor_calls >= (int)c->objects_per_slab);
    slab_free(c, o);
    assert(slab_cache_shrink(c) == c->pages_per_slab);
    assert(g_dtor_calls == (int)c->objects_per_slab);

    assert(slab_cache_create("too-big", SLAB_MAX_OBJECT_SIZE + 1, 8, 0, NULL, NULL) == NULL);
    assert(slab_cache_create("zero", 0, 8, 0, NULL, NULL) == NULL);
    slab_cache_destroy(c);
    printf("  [PASS] custom cache with ctor/dtor and alignment\n");
}

static uint64_t rng_state;
static uint64_t rng(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 2685821657736338717ULL;
}

#define SLOTS 512
static void test_random_stress(uint64_t seed)
{
    struct { uint8_t *p; size_t n; uint8_t tag; } slot[SLOTS] = {0};
    reset_all();
    assert(slab_init() == 0);
    rng_state = seed;
    for (int op = 0; op < 50000; op++) {
        int i = (int)(rng() % SLOTS);
        if (slot[i].p) {
            for (size_t b = 0; b < slot[i].n; b++)
                assert(slot[i].p[b] == slot[i].tag && "slab object corrupted");
            slab_kfree(slot[i].p, slot[i].n);
            slot[i].p = NULL;
        } else {
            size_t n = 1 + rng() % 1024;
            slot[i].p = slab_kmalloc(n);
            if (slot[i].p) {
                slot[i].n = n;
                slot[i].tag = (uint8_t)(rng() | 1);
                memset(slot[i].p, slot[i].tag, n);
            }
        }
        if (op % 1000 == 0)
            assert(slab_verify_all() == 0);
    }
    for (int i = 0; i < SLOTS; i++)
        if (slot[i].p)
            slab_kfree(slot[i].p, slot[i].n);
    for (size_t ci = 0; ci < NUM_SIZE_CACHES; ci++)
        assert(g_slab.size_caches[ci]->stats.active_objects == 0);
    slab_reap_all();
    assert(slab_pages() == 0 && "slab pages leaked");
}

int main(void)
{
    fake_ram_init();
    printf("=== Slab allocator tests ===\n");
    test_init_builds_size_caches();
    test_every_size_class();
    test_bad_frees_rejected();
    test_custom_cache();
    for (uint64_t s = 1; s <= 4; s++)
        test_random_stress(s * 0x9E3779B97F4A7C15ULL);
    printf("  [PASS] randomized slab_kmalloc/slab_kfree stress (4 seeds x 50000 ops)\n");
    printf("All slab allocator tests passed.\n");
    fake_ram_fini();
    return 0;
}
