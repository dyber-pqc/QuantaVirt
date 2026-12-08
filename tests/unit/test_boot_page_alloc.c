/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Physical Page Allocator Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the REAL boot/common/page_alloc.c (the physical RAM allocator of
 * the bootable kernel) and feeds it a realistic firmware memory map:
 * conventional memory below 640 KiB, the legacy hole, a reserved region in
 * the middle of RAM, the 32-bit PCI/MMIO hole below 4 GiB and RAM above
 * 4 GiB. The allocator only does bookkeeping on physical addresses (it never
 * dereferences the pages it hands out), so no real memory is needed.
 *
 * Properties checked:
 *   - only firmware-AVAILABLE pages above 1 MiB are ever handed out;
 *   - contiguous ranges never straddle a hole or reserved region;
 *   - no page is handed out twice; exhaustion fails cleanly;
 *   - every page comes back after freeing (bitmap and counters agree);
 *   - zone (DMA / DMA32 / Normal) limits and per-zone counters hold;
 *   - alignment requests are honoured; bad frees are ignored.
 */

#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compile the real implementation into this test binary. */
#include "../../boot/common/page_alloc.c"

/* =========================================================================
 * Kernel environment stand-ins
 * ========================================================================= */

/* The kernel image lives at host addresses far above the fake RAM, so the
 * allocator's own kernel/bitmap reservations fall outside the map. */
char __kernel_start[64];
char __kernel_end[1];

int kprintf(const char *fmt, ...)
{
    if (!getenv("PAGE_TEST_VERBOSE"))
        return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

size_t early_alloc_total(void) { return 1024 * 1024; }
uintptr_t early_alloc_base(void) { return 0; }  /* page_alloc falls back to kernel end */

void *early_alloc_aligned(size_t size, size_t alignment)
{
    (void)alignment;
    return calloc(1, size);
}

/* =========================================================================
 * Fake firmware memory map
 * ========================================================================= */

#define KB (1024ULL)
#define MB (1024ULL * KB)
#define GB (1024ULL * MB)

typedef struct { uint64_t addr, len; uint32_t type; } region_t;

static const region_t g_map[] = {
    { 0,            640 * KB,  MULTIBOOT2_MEMORY_AVAILABLE }, /* conventional  */
    { 640 * KB,     384 * KB,  MULTIBOOT2_MEMORY_RESERVED  }, /* VGA/BIOS hole */
    { 1 * MB,       63 * MB,   MULTIBOOT2_MEMORY_AVAILABLE }, /* low RAM       */
    { 64 * MB,      1 * MB,    MULTIBOOT2_MEMORY_RESERVED  }, /* ACPI tables   */
    { 65 * MB + 12, 63 * MB,   MULTIBOOT2_MEMORY_AVAILABLE }, /* unaligned!    */
    { 3 * GB,       1 * GB,    MULTIBOOT2_MEMORY_RESERVED  }, /* PCI MMIO hole */
    { 4 * GB,       256 * MB,  MULTIBOOT2_MEMORY_AVAILABLE }, /* high RAM      */
};
#define MAP_N (sizeof(g_map) / sizeof(g_map[0]))

static uint8_t g_tag_buf[sizeof(multiboot2_tag_mmap_t) +
                         MAP_N * sizeof(multiboot2_mmap_entry_t)];

/* Ranges the allocator reserves for itself at init (kernel image, early
 * heap, bitmap). In this test they are host addresses, which may or may not
 * land inside the fake map depending on the host OS, so account for them. */
static uint64_t g_self[3][2];

static uint64_t overlap(uint64_t s, uint64_t e, uint64_t rs, uint64_t re)
{
    uint64_t lo = s > rs ? s : rs, hi = e < re ? e : re;
    return hi > lo ? hi - lo : 0;
}

/* True if [addr, addr+len) is entirely inside usable RAM (>= 1 MiB). */
static int range_is_usable(uint64_t addr, uint64_t len)
{
    if (addr < 1 * MB)
        return 0;
    for (int k = 0; k < 3; k++)
        if (overlap(addr, addr + len, g_self[k][0], g_self[k][1]))
            return 0;
    for (size_t i = 0; i < MAP_N; i++) {
        if (g_map[i].type != MULTIBOOT2_MEMORY_AVAILABLE)
            continue;
        uint64_t s = PAGE_ALIGN(g_map[i].addr);
        uint64_t e = PAGE_ALIGN_DOWN(g_map[i].addr + g_map[i].len);
        if (addr >= s && addr + len <= e)
            return 1;
    }
    return 0;
}

static uint64_t expected_free_pages(void)
{
    uint64_t n = 0;
    for (size_t i = 0; i < MAP_N; i++) {
        if (g_map[i].type != MULTIBOOT2_MEMORY_AVAILABLE)
            continue;
        uint64_t s = PAGE_ALIGN(g_map[i].addr);
        uint64_t e = PAGE_ALIGN_DOWN(g_map[i].addr + g_map[i].len);
        if (s < 1 * MB)
            s = 1 * MB;
        if (e > s) {
            n += (e - s) / PAGE_SIZE;
            for (int k = 0; k < 3; k++)
                n -= overlap(s, e, g_self[k][0], g_self[k][1]) / PAGE_SIZE;
        }
    }
    return n;
}

static void zone_free_sum_matches(void)
{
    uint64_t sum = 0;
    for (int z = 0; z < ZONE_COUNT; z++)
        sum += g_page_alloc.zones[z].free_pages;
    assert(sum == g_page_alloc.stats.free_pages && "zone counters drifted");
}

static void init_allocator(void)
{
    free(g_page_alloc.bitmap);
    free(g_page_alloc.reserved_map);
    memset(&g_page_alloc, 0, sizeof(g_page_alloc));

    multiboot2_tag_mmap_t *tag = (multiboot2_tag_mmap_t *)g_tag_buf;
    tag->type = 6;
    tag->size = sizeof(g_tag_buf);
    tag->entry_size = sizeof(multiboot2_mmap_entry_t);
    tag->entry_version = 0;
    for (size_t i = 0; i < MAP_N; i++) {
        multiboot2_mmap_entry_t e = { g_map[i].addr, g_map[i].len, g_map[i].type, 0 };
        memcpy((uint8_t *)tag->entries + i * sizeof(e), &e, sizeof(e));
    }
    assert(page_alloc_init(tag) == 0);
    assert(page_alloc_verify() == 0);

    g_self[0][0] = PAGE_ALIGN_DOWN((uint64_t)(uintptr_t)__kernel_start);
    g_self[0][1] = PAGE_ALIGN((uint64_t)(uintptr_t)__kernel_end) + 1 * MB;
    g_self[1][0] = PAGE_ALIGN_DOWN((uint64_t)(uintptr_t)g_page_alloc.bitmap);
    g_self[1][1] = PAGE_ALIGN((uint64_t)(uintptr_t)g_page_alloc.bitmap +
                              g_page_alloc.bitmap_size);
    g_self[2][0] = PAGE_ALIGN_DOWN((uint64_t)(uintptr_t)g_page_alloc.reserved_map);
    g_self[2][1] = PAGE_ALIGN((uint64_t)(uintptr_t)g_page_alloc.reserved_map +
                              g_page_alloc.bitmap_size);
}

/* =========================================================================
 * Tests
 * ========================================================================= */

static void test_init_counts(void)
{
    init_allocator();
    assert(g_page_alloc.stats.free_pages == expected_free_pages());
    zone_free_sum_matches();
    printf("  [PASS] free page count matches firmware map (%llu pages)\n",
           (unsigned long long)expected_free_pages());
}

static uint8_t *g_seen;   /* one byte per pfn: handed out? */

static void test_exhaust_and_refill(void)
{
    init_allocator();
    uint64_t total = g_page_alloc.stats.free_pages;
    uint64_t *pages = malloc(total * sizeof(uint64_t));
    g_seen = calloc(g_page_alloc.total_pages, 1);
    assert(pages && g_seen);

    uint64_t n = 0, a;
    while ((a = page_alloc()) != 0) {
        assert(n < total && "allocated more pages than exist");
        assert(a % PAGE_SIZE == 0);
        assert(range_is_usable(a, PAGE_SIZE) && "handed out a reserved/hole page");
        assert(!g_seen[ADDR_TO_PFN(a)] && "page handed out twice");
        g_seen[ADDR_TO_PFN(a)] = 1;
        pages[n++] = a;
    }
    assert(n == total && "could not allocate every free page");
    assert(g_page_alloc.stats.free_pages == 0);
    assert(page_alloc() == 0 && page_alloc_contiguous(2) == 0);

    for (uint64_t i = 0; i < n; i++)
        page_free((void *)(uintptr_t)pages[i]);
    assert(g_page_alloc.stats.free_pages == total);
    assert(page_alloc_verify() == 0);
    zone_free_sum_matches();
    free(pages);
    free(g_seen);
    printf("  [PASS] exhaust every page, no duplicates, all returned\n");
}

static void test_contiguous_never_straddles_holes(void)
{
    init_allocator();
    uint64_t sizes[] = {2, 3, 16, 255, 256, 1000, 4096, 15000};
    uint64_t got[64][2];
    int n = 0;
    for (int round = 0; round < 4; round++) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]) && n < 64; i++) {
            uint64_t a = page_alloc_contiguous(sizes[i]);
            if (!a)
                continue;
            assert(range_is_usable(a, sizes[i] * PAGE_SIZE) &&
                   "contiguous range crosses a hole or reserved region");
            got[n][0] = a;
            got[n][1] = sizes[i];
            n++;
        }
    }
    assert(n > 0);
    /* No two ranges overlap. */
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            assert(got[i][0] + got[i][1] * PAGE_SIZE <= got[j][0] ||
                   got[j][0] + got[j][1] * PAGE_SIZE <= got[i][0]);
    zone_free_sum_matches();
    for (int i = 0; i < n; i++)
        page_free_contiguous((void *)(uintptr_t)got[i][0], got[i][1]);
    assert(g_page_alloc.stats.free_pages == expected_free_pages());
    assert(page_alloc_verify() == 0);
    zone_free_sum_matches();
    /* Larger than any single region: must fail, not return a spanning range. */
    assert(page_alloc_contiguous((300 * MB) / PAGE_SIZE) == 0);
    printf("  [PASS] contiguous ranges stay inside usable RAM\n");
}

static void test_aligned(void)
{
    init_allocator();
    uint64_t aligns[] = {1, 2, 4, 16, 512};   /* up to 2 MiB (huge page) */
    for (size_t i = 0; i < sizeof(aligns) / sizeof(aligns[0]); i++) {
        uint64_t a = page_alloc_aligned(3, aligns[i]);
        assert(a && "aligned allocation failed");
        assert((a / PAGE_SIZE) % aligns[i] == 0 && "alignment not honoured");
        assert(range_is_usable(a, 3 * PAGE_SIZE));
        zone_free_sum_matches();
        page_free_contiguous((void *)(uintptr_t)a, 3);
    }
    assert(page_alloc_aligned(1, 3) == 0 && "non power-of-two alignment accepted");
    assert(g_page_alloc.stats.free_pages == expected_free_pages());
    zone_free_sum_matches();
    printf("  [PASS] aligned allocations (incl. 2 MiB)\n");
}

static void test_zones(void)
{
    init_allocator();
    for (int i = 0; i < 100; i++) {
        uint64_t a = page_alloc_zone(ZONE_DMA);
        assert(a && a + PAGE_SIZE <= ZONE_DMA_END && "DMA page above 16 MiB");
    }
    uint64_t c = page_alloc_contiguous_zone(64, ZONE_DMA32);
    assert(c && c + 64 * PAGE_SIZE <= ZONE_DMA32_END && "DMA32 range above 4 GiB");
    zone_free_sum_matches();
    assert(page_alloc_zone(-1) == 0 && page_alloc_zone(ZONE_COUNT) == 0);
    assert(ZONE_DMA32_END == 4 * GB && "zone constant overflowed");
    printf("  [PASS] zone limits and per-zone counters\n");
}

static void test_bad_frees(void)
{
    init_allocator();
    uint64_t before = g_page_alloc.stats.free_pages;
    uint64_t a = page_alloc();
    page_free((void *)(uintptr_t)a);
    page_free((void *)(uintptr_t)a);                          /* double free */
    page_free((void *)(uintptr_t)(2 * GB));                   /* never allocated */
    page_free((void *)(uintptr_t)(64 * MB));                  /* reserved */
    page_free((void *)(uintptr_t)(1024 * GB));                /* beyond RAM */
    page_free_contiguous((void *)(uintptr_t)(3 * GB), 16);    /* MMIO hole */
    assert(g_page_alloc.stats.free_pages == before);
    assert(page_alloc_verify() == 0);
    zone_free_sum_matches();
    printf("  [PASS] double/invalid/reserved frees ignored\n");
}

int main(void)
{
    printf("=== Physical page allocator tests ===\n");
    test_init_counts();
    test_exhaust_and_refill();
    test_contiguous_never_straddles_holes();
    test_aligned();
    test_zones();
    test_bad_frees();
    printf("All page allocator tests passed.\n");
    return 0;
}
