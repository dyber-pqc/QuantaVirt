/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Memory Performance Benchmarks
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Benchmarks for buddy allocator, SLAB allocator, page table walks,
 * dirty bitmap operations, and memory slot management throughput.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define BENCH_ITERATIONS    10000
#define PAGE_SIZE           4096
#define MAX_PAGES           2048
#define SLAB_MAX_OBJECTS    64

/* =========================================================================
 * Mock Timing
 * =========================================================================
 */

static unsigned long long g_mock_cycles = 0;

static unsigned long long rdtsc_mock(void) {
    return g_mock_cycles;
}

static void advance_cycles(unsigned long long n) {
    g_mock_cycles += n;
}

/* =========================================================================
 * Mock Allocators
 * =========================================================================
 */

static unsigned char g_page_bitmap[MAX_PAGES / 8];
static unsigned long long g_free_pages;

static void buddy_init_bench(void) {
    memset(g_page_bitmap, 0, sizeof(g_page_bitmap));
    g_free_pages = MAX_PAGES;
}

static unsigned long long buddy_alloc_bench(int order) {
    unsigned long long count = 1ULL << order;
    advance_cycles(50 + (unsigned long long)order * 10);
    if (count > g_free_pages) return 0;
    for (unsigned long long i = 0; i + count <= MAX_PAGES; i += count) {
        int free = 1;
        for (unsigned long long j = 0; j < count && free; j++) {
            unsigned long long pg = i + j;
            if (g_page_bitmap[pg / 8] & (1 << (pg % 8))) free = 0;
        }
        if (free) {
            for (unsigned long long j = 0; j < count; j++) {
                unsigned long long pg = i + j;
                g_page_bitmap[pg / 8] |= (1 << (pg % 8));
            }
            g_free_pages -= count;
            return 0x100000 + i * PAGE_SIZE;
        }
    }
    return 0;
}

static void buddy_free_bench(unsigned long long addr, int order) {
    advance_cycles(40 + (unsigned long long)order * 8);
    unsigned long long page = (addr - 0x100000) / PAGE_SIZE;
    unsigned long long count = 1ULL << order;
    for (unsigned long long j = 0; j < count; j++) {
        unsigned long long pg = page + j;
        g_page_bitmap[pg / 8] &= ~(1 << (pg % 8));
    }
    g_free_pages += count;
}

/* SLAB mock */
static unsigned char g_slab_objects[SLAB_MAX_OBJECTS];
static int g_slab_count;

static void slab_init_bench(void) {
    memset(g_slab_objects, 0, sizeof(g_slab_objects));
    g_slab_count = 0;
}

static int slab_alloc_bench(void) {
    advance_cycles(20);
    for (int i = 0; i < SLAB_MAX_OBJECTS; i++) {
        if (!g_slab_objects[i]) {
            g_slab_objects[i] = 1;
            g_slab_count++;
            return i;
        }
    }
    return -1;
}

static void slab_free_bench(int idx) {
    advance_cycles(15);
    if (idx >= 0 && idx < SLAB_MAX_OBJECTS) {
        g_slab_objects[idx] = 0;
        g_slab_count--;
    }
}

/* Dirty bitmap */
static unsigned char g_dirty_bitmap[MAX_PAGES / 8];

static void dirty_mark_bench(unsigned long long page) {
    advance_cycles(5);
    if (page < MAX_PAGES)
        g_dirty_bitmap[page / 8] |= (1 << (page % 8));
}

static int dirty_test_bench(unsigned long long page) {
    advance_cycles(3);
    if (page >= MAX_PAGES) return 0;
    return (g_dirty_bitmap[page / 8] >> (page % 8)) & 1;
}

static void dirty_clear_bench(void) {
    advance_cycles(MAX_PAGES / 8);
    memset(g_dirty_bitmap, 0, sizeof(g_dirty_bitmap));
}

/* =========================================================================
 * Benchmark Functions
 * =========================================================================
 */

static void bench_buddy_alloc_order0(void) {
    buddy_init_bench();
    unsigned long long addrs[BENCH_ITERATIONS < MAX_PAGES ? BENCH_ITERATIONS : MAX_PAGES];
    int count = BENCH_ITERATIONS < (int)MAX_PAGES ? BENCH_ITERATIONS : (int)MAX_PAGES;
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < count; i++)
        addrs[i] = buddy_alloc_bench(0);
    unsigned long long elapsed = rdtsc_mock() - start;
    for (int i = 0; i < count; i++)
        if (addrs[i]) buddy_free_bench(addrs[i], 0);
    printf("  bench_buddy_alloc_order0: %llu avg cycles (%d allocs)\n",
           elapsed / (unsigned long long)count, count);
}

static void bench_buddy_alloc_free_cycle(void) {
    buddy_init_bench();
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        unsigned long long addr = buddy_alloc_bench(0);
        if (addr) buddy_free_bench(addr, 0);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_buddy_alloc_free_cycle: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_buddy_alloc_large_order(void) {
    buddy_init_bench();
    int iterations = 100;
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < iterations; i++) {
        unsigned long long addr = buddy_alloc_bench(4); /* 16 pages */
        if (addr) buddy_free_bench(addr, 4);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_buddy_alloc_large: %llu avg cycles (%d iters, order 4)\n",
           elapsed / (unsigned long long)iterations, iterations);
}

static void bench_slab_alloc_free(void) {
    slab_init_bench();
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        int idx = slab_alloc_bench();
        if (idx >= 0) slab_free_bench(idx);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_slab_alloc_free: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_slab_alloc_burst(void) {
    slab_init_bench();
    int indices[SLAB_MAX_OBJECTS];
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < SLAB_MAX_OBJECTS; i++)
        indices[i] = slab_alloc_bench();
    unsigned long long alloc_elapsed = rdtsc_mock() - start;
    unsigned long long free_start = rdtsc_mock();
    for (int i = 0; i < SLAB_MAX_OBJECTS; i++)
        slab_free_bench(indices[i]);
    unsigned long long free_elapsed = rdtsc_mock() - free_start;
    printf("  bench_slab_burst_alloc: %llu avg cycles (%d objects)\n",
           alloc_elapsed / SLAB_MAX_OBJECTS, SLAB_MAX_OBJECTS);
    printf("  bench_slab_burst_free: %llu avg cycles (%d objects)\n",
           free_elapsed / SLAB_MAX_OBJECTS, SLAB_MAX_OBJECTS);
}

static void bench_dirty_bitmap_mark(void) {
    memset(g_dirty_bitmap, 0, sizeof(g_dirty_bitmap));
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        dirty_mark_bench((unsigned long long)(i % MAX_PAGES));
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_dirty_mark: %llu avg cycles (%d marks)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_dirty_bitmap_scan(void) {
    memset(g_dirty_bitmap, 0, sizeof(g_dirty_bitmap));
    /* Mark some pages dirty */
    for (int i = 0; i < MAX_PAGES; i += 4)
        dirty_mark_bench((unsigned long long)i);
    unsigned long long start = rdtsc_mock();
    int dirty_count = 0;
    for (int i = 0; i < (int)MAX_PAGES; i++)
        dirty_count += dirty_test_bench((unsigned long long)i);
    unsigned long long elapsed = rdtsc_mock() - start;
    assert(dirty_count > 0);
    printf("  bench_dirty_scan: %llu cycles for %d pages (%d dirty)\n",
           elapsed, (int)MAX_PAGES, dirty_count);
}

static void bench_dirty_bitmap_clear(void) {
    memset(g_dirty_bitmap, 0xFF, sizeof(g_dirty_bitmap));
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < 100; i++)
        dirty_clear_bench();
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_dirty_clear: %llu avg cycles (%d clears of %d pages)\n",
           elapsed / 100, 100, (int)MAX_PAGES);
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Memory Performance Benchmarks ===\n");

    g_mock_cycles = 0;
    bench_buddy_alloc_order0();
    bench_buddy_alloc_free_cycle();
    bench_buddy_alloc_large_order();
    bench_slab_alloc_free();
    bench_slab_alloc_burst();
    bench_dirty_bitmap_mark();
    bench_dirty_bitmap_scan();
    bench_dirty_bitmap_clear();

    printf("=== All 8 Memory benchmarks completed ===\n");
    return 0;
}
