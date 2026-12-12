/* ===========================================================================
 * QuantaVirt Hypervisor - Guest Page-Table Walk and Instruction Fetch
 * File: boot/common/guest_pt_walk.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Replaces two separate walkers: the VMX one dereferenced guest CR3 and every
 * guest page-table entry as host pointers with no bounds check (a guest could
 * make the hypervisor read arbitrary host memory), and outside 64-bit mode it
 * used guest RIP directly as a host pointer.
 * ===========================================================================
 */

#include <boot/guest_pt_walk.h>
#include <boot/guest_mem_window.h>

#define PTE_P       (1ULL << 0)
#define PTE_PS      (1ULL << 7)
#define PTE_ADDR    0x000FFFFFFFFFF000ULL
#define PTE_1G_ADDR 0x000FFFFFC0000000ULL
#define PTE_2M_ADDR 0x000FFFFFFFE00000ULL

#define CR0_PG      (1ULL << 31)
#define CR4_PSE     (1ULL << 4)
#define CR4_PAE     (1ULL << 5)
#define CR4_LA57    (1ULL << 12)

static void copy_bytes(void *dst, const void *src, uint64_t len)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    for (uint64_t i = 0; i < len; i++)
        d[i] = s[i];
}

bool guest_ram_flat_read(void *ctx, uint64_t gpa, void *dst, uint64_t len)
{
    const guest_ram_flat_t *r = ctx;
    if (!r || r->size == 0 || len > r->size || gpa > r->size - len)
        return false;
    copy_bytes(dst, (const void *)(uintptr_t)(r->host_base + gpa), len);
    return true;
}

bool guest_ram_window_read(void *ctx, uint64_t gpa, void *dst, uint64_t len)
{
    (void)ctx;
    if (!guest_mem_window_valid(gpa, len))
        return false;
    copy_bytes(dst, guest_mem_window_host(gpa), len);
    return true;
}

int guest_paging_mode(uint64_t cr0, uint64_t cr4, bool lma)
{
    if (!(cr0 & CR0_PG))
        return GUEST_PAGING_OFF;
    if (lma && (cr4 & CR4_PAE))
        return (cr4 & CR4_LA57) ? GUEST_PAGING_5LEVEL : GUEST_PAGING_4LEVEL;
    if (lma)
        return GUEST_PAGING_UNSUPPORTED;
    if (cr4 & CR4_PAE)
        return GUEST_PAGING_PAE;
    return (cr4 & CR4_PSE) ? GUEST_PAGING_32BIT_PSE : GUEST_PAGING_32BIT;
}

static bool read_entry(const guest_ram_t *ram, uint64_t table, unsigned idx,
                       uint64_t *entry);

/* 32-bit paging: 4-byte entries, a 4 MiB page when PSE is on and the PDE
 * has PS (PSE-36: PDE bits 20:13 are physical address bits 39:32). */
static int walk32(const guest_ram_t *ram, uint64_t cr3, uint32_t la, bool pse,
                  uint64_t *gpa_out)
{
    uint32_t e;
    if (!ram->read(ram->ctx, (cr3 & 0xFFFFF000ULL) + (la >> 22) * 4, &e, 4) ||
        !(e & PTE_P))
        return -1;
    if (pse && (e & PTE_PS)) {
        *gpa_out = (uint64_t)(e & 0xFFC00000u) |
                   ((uint64_t)((e >> 13) & 0xFF) << 32) | (la & 0x3FFFFFu);
        return 0;
    }
    if (!ram->read(ram->ctx, (uint64_t)(e & 0xFFFFF000u) + ((la >> 12) & 0x3FF) * 4,
                   &e, 4) || !(e & PTE_P))
        return -1;
    *gpa_out = (uint64_t)(e & 0xFFFFF000u) | (la & 0xFFFu);
    return 0;
}

/* PAE paging: four PDPTEs at CR3 (32-byte aligned), then a PD and a PT of
 * 8-byte entries, 2 MiB pages in the PD. */
static int walk_pae(const guest_ram_t *ram, uint64_t cr3, uint32_t la,
                    uint64_t *gpa_out)
{
    uint64_t e;
    if (!ram->read(ram->ctx, (cr3 & 0xFFFFFFE0ULL) + (la >> 30) * 8, &e, 8) ||
        !(e & PTE_P))
        return -1;
    if (!read_entry(ram, e, (la >> 21) & 0x1FF, &e) || !(e & PTE_P))
        return -1;
    if (e & PTE_PS) {
        *gpa_out = (e & PTE_2M_ADDR) | (la & 0x1FFFFFu);
        return 0;
    }
    if (!read_entry(ram, e, (la >> 12) & 0x1FF, &e) || !(e & PTE_P))
        return -1;
    *gpa_out = (e & PTE_ADDR) | (la & 0xFFFu);
    return 0;
}

static bool read_entry(const guest_ram_t *ram, uint64_t table, unsigned idx,
                       uint64_t *entry)
{
    return ram->read(ram->ctx, (table & PTE_ADDR) + (uint64_t)idx * 8,
                     entry, sizeof(*entry));
}

/* The 4-level walk from the PML4 table at @pml4 (canonical checked). */
static int walk4(const guest_ram_t *ram, uint64_t pml4, uint64_t gva,
                 uint64_t *gpa_out)
{
    uint64_t e;
    if (!read_entry(ram, pml4, (gva >> 39) & 0x1FF, &e) || !(e & PTE_P) ||
        (e & PTE_PS))                       /* PS is reserved in a PML4E */
        return -1;

    if (!read_entry(ram, e, (gva >> 30) & 0x1FF, &e) || !(e & PTE_P))
        return -1;
    if (e & PTE_PS) {
        *gpa_out = (e & PTE_1G_ADDR) | (gva & 0x3FFFFFFFULL);
        return 0;
    }

    if (!read_entry(ram, e, (gva >> 21) & 0x1FF, &e) || !(e & PTE_P))
        return -1;
    if (e & PTE_PS) {
        *gpa_out = (e & PTE_2M_ADDR) | (gva & 0x1FFFFFULL);
        return 0;
    }

    if (!read_entry(ram, e, (gva >> 12) & 0x1FF, &e) || !(e & PTE_P))
        return -1;
    *gpa_out = (e & PTE_ADDR) | (gva & 0xFFFULL);
    return 0;
}

int guest_walk_gva(const guest_ram_t *ram, uint64_t cr3, uint64_t gva,
                   uint64_t *gpa_out)
{
    /* Canonical: bits 63:47 all equal (48-bit linear addresses). */
    uint64_t top = gva >> 47;
    if (top != 0 && top != 0x1FFFF)
        return -1;
    return walk4(ram, cr3, gva, gpa_out);
}

int guest_walk_la(const guest_ram_t *ram, int paging, uint64_t cr3,
                  uint64_t la, uint64_t *gpa_out)
{
    if (paging == GUEST_PAGING_OFF) {
        *gpa_out = la;
        return 0;
    }
    if (paging == GUEST_PAGING_4LEVEL)
        return guest_walk_gva(ram, cr3, la, gpa_out);
    if (paging == GUEST_PAGING_32BIT || paging == GUEST_PAGING_32BIT_PSE)
        return walk32(ram, cr3, (uint32_t)la, paging == GUEST_PAGING_32BIT_PSE,
                      gpa_out);
    if (paging == GUEST_PAGING_PAE)
        return walk_pae(ram, cr3, (uint32_t)la, gpa_out);
    if (paging != GUEST_PAGING_5LEVEL)
        return -1;

    /* Canonical: bits 63:56 all equal (57-bit linear addresses). */
    uint64_t top = la >> 56;
    if (top != 0 && top != 0xFF)
        return -1;
    uint64_t e;
    if (!read_entry(ram, cr3, (la >> 48) & 0x1FF, &e) || !(e & PTE_P) ||
        (e & PTE_PS))                       /* PS is reserved in a PML5E */
        return -1;
    return walk4(ram, e, la, gpa_out);
}

int guest_fetch(const guest_ram_t *ram, int paging, uint64_t cr3, uint64_t la,
                uint8_t *buf, int len)
{
    if (paging == GUEST_PAGING_UNSUPPORTED)
        return 0;

    int got = 0;
    while (got < len) {
        uint64_t addr = la + (uint64_t)got;
        uint64_t gpa;
        if (guest_walk_la(ram, paging, cr3, addr, &gpa) != 0)
            break;
        /* Stay inside this page; the next page is translated separately. */
        int chunk = (int)(4096 - (addr & 0xFFF));
        if (chunk > len - got)
            chunk = len - got;
        if (!ram->read(ram->ctx, gpa, buf + got, (uint64_t)chunk)) {
            /* Near the end of guest RAM: take the bytes that do exist. */
            while (chunk-- > 0 && ram->read(ram->ctx, gpa, buf + got, 1)) {
                gpa++;
                got++;
            }
            break;
        }
        got += chunk;
    }
    return got;
}
