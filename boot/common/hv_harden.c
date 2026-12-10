/* ===========================================================================
 * QuantaVirt - Hypervisor memory hardening (NX, W^X, WP, SMEP, SMAP)
 * File: boot/common/hv_harden.c
 * Copyright (c) 2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * entry.asm builds one identity map for the whole host (0-2 GiB and
 * 3-4 GiB in 2 MiB pages, all present + writable + executable, no user
 * pages), and every CPU uses it (the AP trampoline loads the BSP's CR3).
 * This file narrows it once, on the BSP:
 *
 *   [__text_start, __rodata_start)   kernel code (.text, .trampoline and any
 *                                    code orphan sections): read-only, exec
 *   [__kernel_start, __text_start)   multiboot headers: read-only, NX
 *   [__rodata_start, __rodata_end)   read-only, NX
 *   page 0x8000                      AP trampoline copy (smp.c patches it
 *                                    and APs run it): writable, exec
 *   everything else                  writable, NX
 *
 * The 2 MiB pages that hold any of the first four are split into 4 KiB
 * pages (tables below, in .bss); all other 2 MiB pages just get NX.
 * Then CR0.WP (read-only applies to the hypervisor itself) and, if the
 * CPU has them and no host page is a user page, CR4.SMEP and CR4.SMAP.
 *
 * Guest memory is unaffected: guests run through NPT/EPT, which have
 * their own permissions; the host only reads and writes guest memory.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/cpu.h>
#include <boot/hv_harden.h>

extern char __kernel_start[];
extern char __text_start[];
extern char __rodata_start[];
extern char __rodata_end[];

#define HV_PTE_P        (1ULL << 0)
#define HV_PTE_W        (1ULL << 1)
#define HV_PTE_U        (1ULL << 2)
#define HV_PTE_PWT      (1ULL << 3)
#define HV_PTE_PCD      (1ULL << 4)
#define HV_PTE_PS       (1ULL << 7)
#define HV_PTE_G        (1ULL << 8)
#define HV_PDE_PAT_2M   (1ULL << 12)
#define HV_PTE_NX       (1ULL << 63)
#define HV_PTE_ADDR     0x000FFFFFFFFFF000ULL
#define HV_PDE_ADDR_2M  0x000FFFFFFFE00000ULL

#define HV_SZ_4K        0x1000ULL
#define HV_SZ_2M        0x200000ULL
#define HV_SZ_1G        0x40000000ULL

#define HV_AP_TRAMPOLINE_PAGE 0x8000ULL   /* smp.c AP_TRAMPOLINE_ADDR */

/* 2 MiB pages that can be split: covers a kernel image (up to the end of
 * .rodata) of up to 64 MiB. */
#define HV_MAX_SPLIT    32

#define MSR_EFER_ADDR   0xC0000080
#define EFER_NXE_BIT    (1ULL << 11)
#define CR0_WP_BIT      (1ULL << 16)
#define CR4_PGE_BIT     (1ULL << 7)
#define CR4_SMEP_BIT    (1ULL << 20)
#define CR4_SMAP_BIT    (1ULL << 21)

static uint64_t g_hv_split_pt[HV_MAX_SPLIT][512] __attribute__((aligned(4096)));
static bool g_hv_nx;          /* CPU has NX (CPUID 0x80000001 EDX[20]) */
static bool g_hv_smep;        /* enable CR4.SMEP */
static bool g_hv_smap;        /* enable CR4.SMAP */
static bool g_hv_hardened;    /* page tables narrowed (APs may follow) */

static inline uint64_t hv_align_up(uint64_t v, uint64_t a)
{
    return (v + a - 1) & ~(a - 1);
}

/* Final 4 KiB-page permissions for physical (= virtual) address pa. */
static uint64_t hv_page_flags(uint64_t pa)
{
    uint64_t text_lo   = (uint64_t)(uintptr_t)__text_start;
    uint64_t text_hi   = (uint64_t)(uintptr_t)__rodata_start;
    uint64_t kern_lo   = (uint64_t)(uintptr_t)__kernel_start;
    uint64_t rodata_hi = hv_align_up((uint64_t)(uintptr_t)__rodata_end, HV_SZ_4K);
    uint64_t nx = g_hv_nx ? HV_PTE_NX : 0;

    if (pa == HV_AP_TRAMPOLINE_PAGE)
        return HV_PTE_P | HV_PTE_W;                 /* RW + X */
    if (pa >= text_lo && pa < text_hi)
        return HV_PTE_P;                            /* RO + X */
    if (pa >= kern_lo && pa < rodata_hi)
        return HV_PTE_P | nx;                       /* RO + NX */
    return HV_PTE_P | HV_PTE_W | nx;                /* RW + NX */
}

/* True if the 2 MiB page at base needs 4 KiB granularity. */
static bool hv_needs_split(uint64_t base)
{
    uint64_t rodata_hi = hv_align_up((uint64_t)(uintptr_t)__rodata_end, HV_SZ_4K);
    return base < rodata_hi;    /* covers the trampoline page and the image */
}

static bool hv_in_text(uint64_t addr)
{
    return addr >= (uint64_t)(uintptr_t)__text_start &&
           addr <  (uint64_t)(uintptr_t)__rodata_start;
}

static void hv_flush_tlb(void)
{
    uint64_t cr4 = read_cr4();

    if (cr4 & CR4_PGE_BIT) {            /* also drops global entries */
        write_cr4(cr4 & ~CR4_PGE_BIT);
        write_cr4(cr4);
    } else {
        write_cr3(read_cr3());
    }
}

void hv_harden_cpu(void)
{
    uint64_t cr4;

    if (!g_hv_hardened)
        return;

    if (g_hv_nx) {
        uint64_t efer = rdmsr(MSR_EFER_ADDR);
        if (!(efer & EFER_NXE_BIT))
            wrmsr(MSR_EFER_ADDR, efer | EFER_NXE_BIT);
    }
    write_cr0(read_cr0() | CR0_WP_BIT);

    cr4 = read_cr4();
    if (g_hv_smep)
        cr4 |= CR4_SMEP_BIT;
    if (g_hv_smap)
        cr4 |= CR4_SMAP_BIT;
    write_cr4(cr4);
}

int hv_harden_memory(void)
{
    cpuid_regs_t r;
    uint64_t *pml4;
    uint64_t text_lo = (uint64_t)(uintptr_t)__text_start;
    uint64_t text_hi = (uint64_t)(uintptr_t)__rodata_start;
    unsigned int nsplit = 0, nsplit_needed = 0, nx_2m = 0;
    bool any_user = false;

    if (g_hv_hardened)
        return 0;

    /* Layout check: the code this kernel runs must lie in the range that
     * stays executable, and the ranges must be page-aligned and ordered.
     * Otherwise change nothing. */
    if ((text_lo & (HV_SZ_4K - 1)) || (text_hi & (HV_SZ_4K - 1)) ||
        text_lo >= text_hi ||
        (uint64_t)(uintptr_t)__kernel_start > text_lo ||
        (uint64_t)(uintptr_t)__rodata_end < text_hi ||
        !hv_in_text((uint64_t)(uintptr_t)&hv_harden_memory) ||
        !hv_in_text((uint64_t)(uintptr_t)&hv_harden_cpu)) {
        kprintf("[HARDEN] Unexpected kernel layout (text 0x%llx-0x%llx) - "
                "page protections not applied\n",
                (unsigned long long)text_lo, (unsigned long long)text_hi);
        return -1;
    }

    cpuid(0x80000000, 0, &r);
    if (r.eax >= 0x80000001) {
        cpuid(0x80000001, 0, &r);
        g_hv_nx = (r.edx & (1U << 20)) != 0;
    }

    /* First pass: check the structure (identity map from entry.asm) and
     * look for user pages. Nothing is written yet. */
    pml4 = (uint64_t *)(uintptr_t)(read_cr3() & HV_PTE_ADDR);
    for (unsigned int i = 0; i < 512; i++) {
        uint64_t *pdpt;
        if (!(pml4[i] & HV_PTE_P))
            continue;
        any_user |= (pml4[i] & HV_PTE_U) != 0;
        pdpt = (uint64_t *)(uintptr_t)(pml4[i] & HV_PTE_ADDR);
        for (unsigned int j = 0; j < 512; j++) {
            uint64_t *pd;
            uint64_t va1g = ((uint64_t)i << 39) | ((uint64_t)j << 30);
            if (!(pdpt[j] & HV_PTE_P))
                continue;
            any_user |= (pdpt[j] & HV_PTE_U) != 0;
            if (pdpt[j] & HV_PTE_PS) {
                if (hv_needs_split(va1g)) {
                    kprintf("[HARDEN] 1 GiB page over the kernel image - "
                            "page protections not applied\n");
                    return -1;
                }
                continue;
            }
            pd = (uint64_t *)(uintptr_t)(pdpt[j] & HV_PTE_ADDR);
            for (unsigned int k = 0; k < 512; k++) {
                uint64_t va = va1g | ((uint64_t)k << 21);
                if (!(pd[k] & HV_PTE_P))
                    continue;
                any_user |= (pd[k] & HV_PTE_U) != 0;
                if (!(pd[k] & HV_PTE_PS)) {
                    kprintf("[HARDEN] Unexpected 4 KiB table at 0x%llx - "
                            "page protections not applied\n",
                            (unsigned long long)va);
                    return -1;
                }
                if ((pd[k] & HV_PDE_ADDR_2M) != va) {
                    kprintf("[HARDEN] Host map is not an identity map at "
                            "0x%llx - page protections not applied\n",
                            (unsigned long long)va);
                    return -1;
                }
                if (hv_needs_split(va))
                    nsplit_needed++;
            }
        }
    }
    if (nsplit_needed > HV_MAX_SPLIT) {
        kprintf("[HARDEN] Kernel image needs %u split 2 MiB pages (max %u) - "
                "page protections not applied\n", nsplit_needed, HV_MAX_SPLIT);
        return -1;
    }

    /* EFER.NXE before any NX bit is set (otherwise bit 63 is reserved). */
    if (g_hv_nx)
        wrmsr(MSR_EFER_ADDR, rdmsr(MSR_EFER_ADDR) | EFER_NXE_BIT);

    /* Second pass: split the image's 2 MiB pages, NX on the rest. The
     * split tables map the same physical pages, so the code running now
     * stays mapped and executable throughout. */
    for (unsigned int i = 0; i < 512; i++) {
        uint64_t *pdpt;
        if (!(pml4[i] & HV_PTE_P))
            continue;
        pdpt = (uint64_t *)(uintptr_t)(pml4[i] & HV_PTE_ADDR);
        for (unsigned int j = 0; j < 512; j++) {
            uint64_t *pd;
            uint64_t va1g = ((uint64_t)i << 39) | ((uint64_t)j << 30);
            if (!(pdpt[j] & HV_PTE_P))
                continue;
            if (pdpt[j] & HV_PTE_PS) {
                if (g_hv_nx)
                    pdpt[j] |= HV_PTE_NX;
                continue;
            }
            pd = (uint64_t *)(uintptr_t)(pdpt[j] & HV_PTE_ADDR);
            for (unsigned int k = 0; k < 512; k++) {
                uint64_t va = va1g | ((uint64_t)k << 21);
                uint64_t pde = pd[k];
                if (!(pde & HV_PTE_P))
                    continue;
                if (!hv_needs_split(va)) {
                    if (g_hv_nx) {
                        pd[k] = pde | HV_PTE_NX;
                        nx_2m++;
                    }
                    continue;
                }
                {
                    uint64_t *pt = g_hv_split_pt[nsplit++];
                    /* Keep caching attributes; 2 MiB PAT bit (12) maps to
                     * 4 KiB PAT bit (7). */
                    uint64_t attrs = pde & (HV_PTE_PWT | HV_PTE_PCD |
                                            HV_PTE_U | HV_PTE_G);
                    if (pde & HV_PDE_PAT_2M)
                        attrs |= (1ULL << 7);
                    for (unsigned int e = 0; e < 512; e++) {
                        uint64_t pa = va + (uint64_t)e * HV_SZ_4K;
                        pt[e] = pa | attrs | hv_page_flags(pa);
                    }
                    pd[k] = ((uint64_t)(uintptr_t)pt & HV_PTE_ADDR) |
                            HV_PTE_P | HV_PTE_W | (pde & HV_PTE_U);
                }
            }
        }
    }
    hv_flush_tlb();

    g_hv_hardened = true;

    /* SMEP/SMAP only if no host mapping is a user page (there are none in
     * the entry.asm map; checked above rather than assumed). */
    cpuid(0, 0, &r);
    if (r.eax >= 7 && !any_user) {
        cpuid(7, 0, &r);
        g_hv_smep = (r.ebx & (1U << 7)) != 0;
        g_hv_smap = (r.ebx & (1U << 20)) != 0;
    }
    hv_harden_cpu();

    kprintf("[HARDEN] Host pages: text 0x%llx-0x%llx RO+X, rodata RO%s, "
            "data/heap/MMIO RW%s (%u split, %u NX 2M pages)\n",
            (unsigned long long)text_lo, (unsigned long long)text_hi,
            g_hv_nx ? "+NX" : "", g_hv_nx ? "+NX" : "", nsplit, nx_2m);
    kprintf("[HARDEN] EFER.NXE=%d CR0.WP=1 CR4.SMEP=%d CR4.SMAP=%d%s\n",
            g_hv_nx ? 1 : 0, g_hv_smep ? 1 : 0, g_hv_smap ? 1 : 0,
            any_user ? " (user pages present: SMEP/SMAP left off)" : "");
    return 0;
}
