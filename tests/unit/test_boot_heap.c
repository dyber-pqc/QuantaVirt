/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Boot Heap (kmalloc/kfree) Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the REAL boot/common/heap.c (the allocator the bootable kernel
 * uses for every kmalloc) against a fake page allocator backed by host
 * memory, and checks the properties RAM management depends on:
 *   - allocations never overlap and keep their contents;
 *   - every byte comes back: after freeing everything the heap is one free
 *     block again (no leaks from split/coalesce bookkeeping);
 *   - the block chain stays walkable (heap_verify) after every operation;
 *   - large (page-backed), aligned, realloc and growth paths work;
 *   - invalid and double frees are rejected instead of corrupting the heap.
 * A randomized stress test runs thousands of mixed operations with a
 * deterministic seed so any failure is reproducible.
 */

#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compile the real implementation into this test binary. */
#include "../../boot/common/heap.c"

/* Fake physical RAM + page allocator (shared with the slab test). */
#include "fake_pages.h"

/* =========================================================================
 * Helpers
 * ========================================================================= */

#define HEAP_PAGES 64   /* 256 KiB initial heap */

static uint64_t g_heap_pages = HEAP_PAGES;   /* initial heap size in pages */

static void reset_heap(uint64_t max_size)
{
    memset(&g_heap, 0, sizeof(g_heap));
    fake_ram_reset();
    uint64_t base = page_alloc_contiguous(g_heap_pages);
    assert(base);
    assert(heap_init((void *)(uintptr_t)base, g_heap_pages * PAGE_SIZE, max_size) == 0);
    assert(heap_verify() == 0);
}

/* After everything is freed the heap must collapse back to one free block. */
static void assert_heap_empty(void)
{
    assert(heap_verify() == 0);
    assert(g_heap.free_list != NULL);
    assert(g_heap.free_list->next_free == NULL && "free list not coalesced");
    assert(BLOCK_SIZE(g_heap.free_list) == g_heap.size && "bytes leaked");
}

/* =========================================================================
 * Tests
 * ========================================================================= */

static void test_kernel_self_test_sequence(void)
{
    /* Exactly what kernel_main's heap self-test does (where CI boot hangs). */
    reset_heap(HEAP_PAGES * PAGE_SIZE);

    void *p = kmalloc(100);
    assert(p);
    kfree(p);
    assert_heap_empty();

    uint8_t *z = kzalloc(256);
    assert(z);
    for (int i = 0; i < 256; i++)
        assert(z[i] == 0);
    kfree(z);

    void *ptrs[10];
    size_t sizes[] = {32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384};
    for (int i = 0; i < 10; i++) {
        ptrs[i] = kmalloc(sizes[i]);
        assert(ptrs[i]);
        memset(ptrs[i], 0xA0 + i, sizes[i]);
    }
    for (int i = 0; i < 10; i++)
        for (size_t b = 0; b < sizes[i]; b++)
            assert(((uint8_t *)ptrs[i])[b] == (uint8_t)(0xA0 + i));
    for (int i = 9; i >= 0; i--)
        kfree(ptrs[i]);
    assert_heap_empty();
    assert(g_pages_in_use == HEAP_PAGES && "page-backed allocations leaked");
    printf("  [PASS] kernel_main heap self-test sequence\n");
}

static void test_alignment_and_sizes(void)
{
    reset_heap(HEAP_PAGES * PAGE_SIZE);
    assert(kmalloc(0) == NULL);
    for (size_t s = 1; s < 600; s += 7) {
        void *p = kmalloc(s);
        assert(p);
        assert(((uintptr_t)p % HEAP_ALIGNMENT) == 0);
        assert(kmalloc_size(p) >= s);
        kfree(p);
    }
    assert_heap_empty();
    printf("  [PASS] alignment and usable size\n");
}

static void test_invalid_and_double_free(void)
{
    reset_heap(HEAP_PAGES * PAGE_SIZE);
    void *a = kmalloc(64);
    void *b = kmalloc(64);
    kfree(a);
    kfree(a); /* double free: must be ignored */
    assert(heap_verify() == 0);

    static uint8_t not_heap[256];
    kfree(not_heap + 64); /* pointer outside the heap: must be ignored */
    assert(heap_verify() == 0);

    kfree(NULL);
    kfree(b);
    assert_heap_empty();
    printf("  [PASS] invalid/double free rejected\n");
}

static void test_calloc_overflow(void)
{
    reset_heap(HEAP_PAGES * PAGE_SIZE);
    assert(kcalloc(SIZE_MAX / 2, 4) == NULL);
    uint32_t *v = kcalloc(16, sizeof(uint32_t));
    assert(v);
    for (int i = 0; i < 16; i++)
        assert(v[i] == 0);
    kfree(v);
    assert_heap_empty();
    printf("  [PASS] kcalloc overflow check\n");
}

static void test_realloc_preserves_data(void)
{
    reset_heap(HEAP_PAGES * PAGE_SIZE);
    uint8_t *p = kmalloc(40);
    for (int i = 0; i < 40; i++)
        p[i] = (uint8_t)i;
    p = krealloc(p, 3000);
    assert(p);
    for (int i = 0; i < 40; i++)
        assert(p[i] == (uint8_t)i);
    p = krealloc(p, 16);
    assert(p && p[15] == 15);
    assert(krealloc(p, 0) == NULL);
    assert_heap_empty();
    printf("  [PASS] krealloc keeps contents\n");
}

static void test_aligned_alloc_roundtrip(void)
{
    reset_heap(HEAP_PAGES * PAGE_SIZE);
    size_t aligns[] = {16, 32, 64, 128, 256, 1024, 2048, 4096, 8192};
    for (size_t i = 0; i < sizeof(aligns) / sizeof(aligns[0]); i++) {
        void *p = kmalloc_aligned(100, aligns[i]);
        assert(p);
        assert(((uintptr_t)p % aligns[i]) == 0);
        memset(p, 0x5A, 100);
        kfree(p);
        assert(heap_verify() == 0);
    }
    assert_heap_empty();
    assert(g_pages_in_use == HEAP_PAGES && "aligned page allocation leaked");
    printf("  [PASS] kmalloc_aligned + kfree round trip\n");
}

static void test_growth(void)
{
    /* Small initial heap with room to grow. */
    reset_heap(HEAP_PAGES * PAGE_SIZE + 4 * HEAP_GROW_SIZE);
    /* Someone else owns the page right after the heap, so growth gets a
     * NON-contiguous region, as it usually does on real hardware. */
    uint64_t foreign = page_alloc_contiguous(1);
    assert(foreign == (uint64_t)(uintptr_t)g_heap.base + g_heap.size);
    memset((void *)(uintptr_t)foreign, 0xEE, PAGE_SIZE);
    void *ptrs[256];
    int n = 0;
    while (n < 256) {
        ptrs[n] = kmalloc(3000);
        if (!ptrs[n])
            break;
        memset(ptrs[n], n & 0xFF, 3000);
        n++;
        assert(heap_verify() == 0);
    }
    assert(n == 256 && "heap did not grow");
    for (int i = 0; i < n; i++)
        for (int b = 0; b < 3000; b += 97)
            assert(((uint8_t *)ptrs[i])[b] == (uint8_t)(i & 0xFF));
    for (int i = 0; i < n; i++)
        kfree(ptrs[i]);
    assert(heap_verify() == 0);
    for (size_t b = 0; b < PAGE_SIZE; b++)
        assert(((uint8_t *)(uintptr_t)foreign)[b] == 0xEE && "heap wrote outside its memory");
    page_free_contiguous((void *)(uintptr_t)foreign, 1);
    assert(g_heap.region_count > 1 && "growth should have added a region");
    printf("  [PASS] heap growth into non-contiguous memory\n");
}

/* xorshift64*: deterministic, so a failing seed reproduces exactly. */
static uint64_t rng_state;
static uint64_t rng(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 2685821657736338717ULL;
}

#define STRESS_SLOTS 128
static void test_random_stress(uint64_t seed, int ops, int grow)
{
    struct { uint8_t *p; size_t n; uint8_t tag; } slot[STRESS_SLOTS] = {0};
    /* Grow mode starts from a tiny 32 KiB heap so it must grow. */
    g_heap_pages = grow ? 8 : HEAP_PAGES;
    reset_heap(g_heap_pages * PAGE_SIZE + (grow ? 8 * HEAP_GROW_SIZE : 0));
    g_heap_pages = HEAP_PAGES;
    rng_state = seed;
    /* Grow mode: fragment fake RAM so each growth lands in its own region,
     * and use bigger blocks so the initial heap actually runs out. */
    uint64_t hole = grow ? page_alloc_contiguous(1) : 0;
    size_t small_max = grow ? 4000 : 512;

    for (int op = 0; op < ops; op++) {
        int i = (int)(rng() % STRESS_SLOTS);
        if (slot[i].p) {
            for (size_t b = 0; b < slot[i].n; b++)
                assert(slot[i].p[b] == slot[i].tag && "allocation contents corrupted");
            if (rng() & 1) {
                kfree(slot[i].p);
                slot[i].p = NULL;
            } else {
                size_t nn = 1 + rng() % 2048;
                uint8_t *np = krealloc(slot[i].p, nn);
                if (np) {
                    size_t keep = nn < slot[i].n ? nn : slot[i].n;
                    for (size_t b = 0; b < keep; b++)
                        assert(np[b] == slot[i].tag && "krealloc lost data");
                    slot[i].p = np;
                    slot[i].n = nn;
                    memset(np, slot[i].tag, nn);
                }
            }
        } else {
            size_t n = (rng() % 8 == 0) ? 1 + rng() % 20000 : 1 + rng() % small_max;
            slot[i].p = kmalloc(n);
            if (slot[i].p) {
                slot[i].n = n;
                slot[i].tag = (uint8_t)(rng() | 1);
                memset(slot[i].p, slot[i].tag, n);
            }
        }
        if (op % 64 == 0)
            assert(heap_verify() == 0);
    }
    for (int i = 0; i < STRESS_SLOTS; i++)
        if (slot[i].p)
            kfree(slot[i].p);
    if (!grow) {
        assert_heap_empty();
        assert(g_pages_in_use == HEAP_PAGES && "page-backed allocations leaked");
        return;
    }
    /* Grown heap: every region must be entirely free again. */
    assert(g_heap.region_count > 1 && "stress never grew the heap");
    assert(heap_verify() == 0);
    uint64_t free_bytes = 0;
    for (heap_block_t *b = g_heap.free_list; b; b = b->next_free)
        free_bytes += BLOCK_SIZE(b);
    assert(free_bytes == g_heap.size && "bytes leaked after growth");
    assert(g_pages_in_use == g_heap.size / PAGE_SIZE + 1 && "pages leaked");
    page_free_contiguous((void *)(uintptr_t)hole, 1);
}

int main(void)
{
    fake_ram_init();

    printf("=== Boot heap (kmalloc/kfree) tests ===\n");
    test_kernel_self_test_sequence();
    test_alignment_and_sizes();
    test_invalid_and_double_free();
    test_calloc_overflow();
    test_realloc_preserves_data();
    test_aligned_alloc_roundtrip();
    test_growth();
    for (uint64_t seed = 1; seed <= 8; seed++)
        test_random_stress(seed * 0x9E3779B97F4A7C15ULL, 20000, 0);
    printf("  [PASS] randomized stress (8 seeds x 20000 ops)\n");
    for (uint64_t seed = 1; seed <= 4; seed++)
        test_random_stress(seed * 0xD1B54A32D192ED03ULL, 20000, 1);
    printf("  [PASS] randomized stress with heap growth (4 seeds)\n");
    printf("All boot heap tests passed.\n");
    fake_ram_fini();
    return 0;
}
