/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Fake physical RAM for allocator unit tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * A tiny first-fit page allocator over host memory, standing in for
 * boot/common/page_alloc.c so the REAL heap and slab allocators can be
 * tested in userspace. "Physical" addresses are host addresses (identity
 * mapped, like early boot). It asserts on bad or double page frees, which
 * is how allocator bookkeeping bugs show up in the tests.
 *
 * Include AFTER the allocator .c file(s), which provide PAGE_SIZE.
 * Set ALLOC_TEST_VERBOSE=1 to see the kernel's kprintf output.
 */
#ifndef QV_TEST_FAKE_PAGES_H
#define QV_TEST_FAKE_PAGES_H

#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FAKE_PAGES      4096                 /* 16 MiB of fake RAM */
static uint8_t *g_ram;                       /* page-aligned backing store */
static uint8_t *g_ram_raw;
static uint8_t  g_page_used[FAKE_PAGES];
static uint64_t g_pages_in_use;

int kprintf(const char *fmt, ...)
{
    if (!getenv("ALLOC_TEST_VERBOSE"))
        return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

static void fake_ram_init(void)
{
    /* Page-aligned (to 64 KiB) fake RAM; aligned_alloc is not portable. */
    g_ram_raw = malloc((size_t)FAKE_PAGES * PAGE_SIZE + 65536);
    assert(g_ram_raw);
    g_ram = (uint8_t *)(((uintptr_t)g_ram_raw + 65535) & ~(uintptr_t)65535);
}

static void fake_ram_reset(void)
{
    memset(g_page_used, 0, sizeof(g_page_used));
    g_pages_in_use = 0;
}

static void fake_ram_fini(void)
{
    free(g_ram_raw);
}

static uint64_t fake_alloc_pages(uint64_t count, uint64_t align_pages)
{
    if (count == 0 || count > FAKE_PAGES)
        return 0;
    if (align_pages == 0)
        align_pages = 1;
    for (uint64_t i = 0; i + count <= FAKE_PAGES; i++) {
        uintptr_t addr = (uintptr_t)(g_ram + i * PAGE_SIZE);
        if ((addr / PAGE_SIZE) % align_pages)
            continue;
        uint64_t j = 0;
        while (j < count && !g_page_used[i + j])
            j++;
        if (j == count) {
            memset(&g_page_used[i], 1, count);
            g_pages_in_use += count;
            return (uint64_t)addr;
        }
        i += j; /* skip past the used page we hit */
    }
    return 0;
}

uint64_t page_alloc_contiguous(uint64_t count) { return fake_alloc_pages(count, 1); }
uint64_t page_alloc_aligned(uint64_t count, uint64_t align_pages)
{
    return fake_alloc_pages(count, align_pages);
}

void page_free_contiguous(void *addr, size_t count)
{
    uintptr_t a = (uintptr_t)addr;
    assert(a % PAGE_SIZE == 0 && "page_free_contiguous: unaligned address");
    assert(a >= (uintptr_t)g_ram && a < (uintptr_t)g_ram + FAKE_PAGES * PAGE_SIZE);
    uint64_t first = (a - (uintptr_t)g_ram) / PAGE_SIZE;
    assert(first + count <= FAKE_PAGES);
    for (uint64_t i = 0; i < count; i++) {
        assert(g_page_used[first + i] && "page double free");
        g_page_used[first + i] = 0;
    }
    g_pages_in_use -= count;
}

#endif /* QV_TEST_FAKE_PAGES_H */
