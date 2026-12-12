/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest Page-Table Walk Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real walker shared by the VMX and SVM exit handlers, with a
 * heap buffer as guest RAM. Regression: the VMX walker dereferenced guest
 * CR3 and every page-table entry as host pointers without bounds checks, so
 * a guest could point them anywhere in host memory.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compile the real implementations into this test binary. */
#include "../../boot/common/guest_mem_window.c"
#include "../../boot/common/guest_pt_walk.c"

#define RAM_SIZE (4u << 20)   /* 4 MB of guest RAM */

static uint8_t *ram_buf;
static guest_ram_flat_t flat;
static guest_ram_t ram;

static void put64(uint64_t gpa, uint64_t v) { memcpy(ram_buf + gpa, &v, 8); }

/* Page tables at GPA 0x1000 (PML4), 0x2000 (PDPT), 0x3000 (PD), 0x4000 (PT).
 * Maps:  VA 0x00400000 (4K page) -> GPA 0x5000
 *        VA 0x00600000 (2M page) -> GPA 0x200000
 *        VA 0x00401000 (4K page) -> GPA 0x7000 (not adjacent to 0x5000) */
static void build_tables(void)
{
    memset(ram_buf, 0, RAM_SIZE);
    put64(0x1000 + 0 * 8, 0x2000 | 1);
    put64(0x2000 + 0 * 8, 0x3000 | 1);
    put64(0x3000 + 2 * 8, 0x4000 | 1);              /* VA 0x400000 */
    put64(0x3000 + 3 * 8, 0x200000 | 0x80 | 1);     /* VA 0x600000, 2M */
    put64(0x4000 + 0 * 8, 0x5000 | 1);
    put64(0x4000 + 1 * 8, 0x7000 | 1);
}

static void test_translation(void)
{
    build_tables();
    uint64_t gpa = 0;
    assert(guest_walk_gva(&ram, 0x1000, 0x400123, &gpa) == 0 && gpa == 0x5123);
    assert(guest_walk_gva(&ram, 0x1000, 0x612345, &gpa) == 0 && gpa == 0x212345);
    assert(guest_walk_gva(&ram, 0x1000, 0x800000, &gpa) != 0);   /* not present */
    printf("  [PASS] 4K and 2M translations, non-present rejected\n");
}

static void test_hostile_tables(void)
{
    uint64_t gpa;
    build_tables();
    /* CR3 outside guest RAM (a host address) */
    assert(guest_walk_gva(&ram, 0xFFFF800000000000ULL, 0x400000, &gpa) != 0);
    assert(guest_walk_gva(&ram, RAM_SIZE, 0x400000, &gpa) != 0);
    /* PML4E pointing past guest RAM */
    put64(0x1000, 0x7FFFF000ULL | 1);
    assert(guest_walk_gva(&ram, 0x1000, 0x400000, &gpa) != 0);
    /* PS set in a PML4E is reserved */
    build_tables();
    put64(0x1000, 0x2000 | 0x80 | 1);
    assert(guest_walk_gva(&ram, 0x1000, 0x400000, &gpa) != 0);
    /* PDE pointing to a PT that straddles the end of guest RAM */
    build_tables();
    put64(0x3000 + 2 * 8, (RAM_SIZE - 0x1000 + 0x800) | 1);  /* masked to page */
    assert(guest_walk_gva(&ram, 0x1000, 0x400000, &gpa) != 0 ||
           gpa < RAM_SIZE);
    /* Non-canonical address */
    build_tables();
    assert(guest_walk_gva(&ram, 0x1000, 0x0000800000000000ULL, &gpa) != 0);
    printf("  [PASS] hostile CR3/entries and non-canonical VAs are rejected\n");
}

static void test_fetch(void)
{
    uint8_t buf[15];
    build_tables();
    /* Instruction crossing from VA 0x400FF8 (GPA 0x5FF8) to 0x401000
     * (GPA 0x7000): bytes must come from both, not from 0x6000. */
    memset(ram_buf + 0x5FF8, 0xAA, 8);
    memset(ram_buf + 0x6000, 0xEE, 16);
    memset(ram_buf + 0x7000, 0xBB, 16);
    int n = guest_fetch(&ram, GUEST_PAGING_4LEVEL, 0x1000, 0x400FF8, buf, 15);
    assert(n == 15);
    for (int i = 0; i < 8; i++) assert(buf[i] == 0xAA);
    for (int i = 8; i < 15; i++) assert(buf[i] == 0xBB);

    /* Paging off: linear == physical, but still bounded by guest RAM */
    n = guest_fetch(&ram, GUEST_PAGING_OFF, 0, RAM_SIZE - 5, buf, 15);
    assert(n == 5);
    n = guest_fetch(&ram, GUEST_PAGING_OFF, 0, 0xFFFFFFFFULL, buf, 15);
    assert(n == 0);
    /* Unsupported paging mode (e.g. 32-bit/PAE) fails closed */
    n = guest_fetch(&ram, GUEST_PAGING_UNSUPPORTED, 0x1000, 0x400000, buf, 15);
    assert(n == 0);
    printf("  [PASS] page-crossing fetch, end-of-RAM, and unsupported modes\n");
}

static void test_window_reader(void)
{
    guest_ram_t w = { guest_ram_window_read, NULL };
    uint8_t buf[4];
    guest_mem_window_set(0, 0);           /* nothing published: fail closed */
    assert(guest_fetch(&w, GUEST_PAGING_OFF, 0, 0x1000, buf, 4) == 0);
    guest_mem_window_set((uint64_t)(uintptr_t)ram_buf, RAM_SIZE);
    memcpy(ram_buf + 0x1234, "\x01\x02\x03\x04", 4);
    assert(guest_fetch(&w, GUEST_PAGING_OFF, 0, 0x1234, buf, 4) == 4);
    assert(buf[0] == 1 && buf[3] == 4);
    guest_mem_window_release((uint64_t)(uintptr_t)ram_buf);
    printf("  [PASS] window reader fails closed and reads published RAM\n");
}

static void test_paging_mode(void)
{
    assert(guest_paging_mode(0, 0, false) == GUEST_PAGING_OFF);
    assert(guest_paging_mode(1ULL << 31, 1ULL << 5, true) == GUEST_PAGING_4LEVEL);
    assert(guest_paging_mode(1ULL << 31, 0, false) == GUEST_PAGING_32BIT);
    assert(guest_paging_mode(1ULL << 31, 1ULL << 4, false) == GUEST_PAGING_32BIT_PSE);
    assert(guest_paging_mode(1ULL << 31, (1ULL << 5) | (1ULL << 12), true) ==
           GUEST_PAGING_5LEVEL);
    assert(guest_paging_mode(1ULL << 31, 1ULL << 5, false) == GUEST_PAGING_PAE);
    assert(guest_paging_mode(1ULL << 31, 0, true) == GUEST_PAGING_UNSUPPORTED);
    printf("  [PASS] paging mode selection\n");
}

/* 5-level paging (CR4.LA57): a PML5 at 0x8000 whose entry 1 is the PML4
 * at 0x1000. Linux uses it when the processor has LA57 (Xeon 6); the
 * MMIO decoder could not fetch the faulting instruction before. */
static void test_five_level(void)
{
    uint64_t gpa = 0;
    build_tables();
    put64(0x8000 + 1 * 8, 0x1000 | 1);
    uint64_t la = (1ULL << 48) | 0x400123;
    assert(guest_walk_la(&ram, GUEST_PAGING_5LEVEL, 0x8000, la, &gpa) == 0 &&
           gpa == 0x5123);
    assert(guest_walk_la(&ram, GUEST_PAGING_5LEVEL, 0x8000,
                         (1ULL << 48) | 0x612345, &gpa) == 0 && gpa == 0x212345);
    /* PML5E 0 not present */
    assert(guest_walk_la(&ram, GUEST_PAGING_5LEVEL, 0x8000, 0x400123, &gpa) != 0);
    /* Canonical in 57 bits: bit 56 set alone is not */
    assert(guest_walk_la(&ram, GUEST_PAGING_5LEVEL, 0x8000, 1ULL << 56, &gpa) != 0);
    /* The same address is not canonical under 4-level paging */
    assert(guest_walk_la(&ram, GUEST_PAGING_4LEVEL, 0x1000, la, &gpa) != 0);
    /* PS is reserved in a PML5E */
    put64(0x8000 + 1 * 8, 0x1000 | 0x80 | 1);
    assert(guest_walk_la(&ram, GUEST_PAGING_5LEVEL, 0x8000, la, &gpa) != 0);
    /* A PML5E pointing past guest RAM */
    put64(0x8000 + 1 * 8, 0x7FFFF000ULL | 1);
    assert(guest_walk_la(&ram, GUEST_PAGING_5LEVEL, 0x8000, la, &gpa) != 0);
    /* Fetch across the two non-adjacent 4K pages */
    put64(0x8000 + 1 * 8, 0x1000 | 1);
    memset(ram_buf + 0x5FFE, 0xAA, 2);
    memset(ram_buf + 0x7000, 0xBB, 2);
    uint8_t buf[4];
    assert(guest_fetch(&ram, GUEST_PAGING_5LEVEL, 0x8000,
                       (1ULL << 48) | 0x400FFE, buf, 4) == 4);
    assert(buf[0] == 0xAA && buf[1] == 0xAA && buf[2] == 0xBB && buf[3] == 0xBB);
    /* Off: the address itself */
    assert(guest_walk_la(&ram, GUEST_PAGING_OFF, 0, 0x1234, &gpa) == 0 && gpa == 0x1234);
    assert(guest_walk_la(&ram, GUEST_PAGING_UNSUPPORTED, 0x1000, 0x400123, &gpa) != 0);
    printf("  [PASS] 5-level (LA57) translations, canonical and reserved-bit checks\n");
}

static void put32(uint64_t gpa, uint32_t v) { memcpy(ram_buf + gpa, &v, 4); }

/* 32-bit paging (PD at 0x9000, PT at 0xA000) and PAE paging (PDPT at
 * 0xB020, PD at 0xC000, PT at 0xD000). Regression: the SVM MMIO and I/O
 * decoders could not fetch from a 32-bit paged guest (a nested SVM L2). */
static void test_32bit_and_pae(void)
{
    uint64_t gpa = 0;
    uint8_t buf[4];
    memset(ram_buf, 0, RAM_SIZE);
    put32(0x9000 + 0 * 4, 0x00000083);              /* 0-4M: 4 MiB page */
    put32(0x9000 + 1 * 4, 0x0000A000 | 1);          /* 4M-8M: PT */
    put32(0xA000 + 3 * 4, 0x00007000 | 1);          /* 0x403000 -> 0x7000 */
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x123456, &gpa) == 0 &&
           gpa == 0x123456);
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x403ABC, &gpa) == 0 &&
           gpa == 0x7ABC);
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x404000, &gpa) != 0);
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x800000, &gpa) != 0);
    /* Without CR4.PSE the PS bit is ignored: PDE 0 points to a PT at 0 */
    put32(0x0000 + 5 * 4, 0x00006000 | 1);
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT, 0x9000, 0x5123, &gpa) == 0 &&
           gpa == 0x6123);
    /* PSE-36: PDE bits 20:13 are address bits 39:32 */
    put32(0x9000 + 2 * 4, 0x00400083 | (1u << 13));
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x800010, &gpa) == 0 &&
           gpa == 0x100400010ULL);
    /* Only the low 32 bits of the linear address count */
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x100000010ULL, &gpa) == 0 &&
           gpa == 0x10);
    /* A PT past guest RAM */
    put32(0x9000 + 3 * 4, 0x7FFFF000u | 1);
    assert(guest_walk_la(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0xC00000, &gpa) != 0);
    /* Fetch across a 4 MiB page and a 4K page */
    memset(ram_buf + 0x3FFFFE, 0xAA, 2);
    put32(0xA000 + 0 * 4, 0x00008000 | 1);          /* 0x400000 -> 0x8000 */
    memset(ram_buf + 0x8000, 0xBB, 2);
    assert(guest_fetch(&ram, GUEST_PAGING_32BIT_PSE, 0x9000, 0x3FFFFE, buf, 4) == 4);
    assert(buf[0] == 0xAA && buf[1] == 0xAA && buf[2] == 0xBB && buf[3] == 0xBB);

    put64(0xB020 + 1 * 8, 0xC000 | 1);              /* PDPTE 1: 1G-2G */
    put64(0xC000 + 0 * 8, 0xD000 | 1);
    put64(0xC000 + 1 * 8, 0x200000 | 0x80 | 1);     /* 2M page */
    put64(0xD000 + 2 * 8, 0x5000 | 1);
    assert(guest_walk_la(&ram, GUEST_PAGING_PAE, 0xB020, 0x40002123, &gpa) == 0 &&
           gpa == 0x5123);
    assert(guest_walk_la(&ram, GUEST_PAGING_PAE, 0xB020, 0x40212345, &gpa) == 0 &&
           gpa == 0x212345);
    assert(guest_walk_la(&ram, GUEST_PAGING_PAE, 0xB020, 0x00002123, &gpa) != 0);
    assert(guest_walk_la(&ram, GUEST_PAGING_PAE, 0xB020, 0x40003000, &gpa) != 0);
    printf("  [PASS] 32-bit (4K, 4M, PSE-36) and PAE translations\n");
}

int main(void)
{
    printf("QuantaVirt guest page-table walk tests\n");
    ram_buf = calloc(1, RAM_SIZE);
    assert(ram_buf);
    flat.host_base = (uint64_t)(uintptr_t)ram_buf;
    flat.size = RAM_SIZE;
    ram.read = guest_ram_flat_read;
    ram.ctx = &flat;

    test_translation();
    test_hostile_tables();
    test_fetch();
    test_window_reader();
    test_paging_mode();
    test_five_level();
    test_32bit_and_pae();
    free(ram_buf);
    printf("All guest page-table walk tests passed.\n");
    return 0;
}
