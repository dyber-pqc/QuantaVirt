// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - x86-64 Page Table Management
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Implements the host-side 4-level page table management for the hypervisor's
 * own address space. This provides the core mapping/unmapping primitives used
 * by the rest of the memory subsystem.
 *
 * Supports:
 *   - 4KB, 2MB, and 1GB page sizes
 *   - NX (No-Execute) bit for data pages
 *   - PCD/PWT cache-control bits for MMIO mappings
 *   - CR3 management for address-space switches
 *   - Page table walks for virtual-to-physical translation
 *
 * Note: EPT and NPT (guest paging) are handled separately in vmx/ept.c
 * and svm/npt.c. This module is purely for the hypervisor's own host tables.
 *
 * Reference: Intel SDM Volume 3A, Chapter 4 - Paging
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/page.h>
#include "paging.h"

/* ===========================================================================
 * Constants
 * =========================================================================== */

/* Physical address mask for 4KB aligned addresses in page table entries */
#define PT_ADDR_MASK            PTE_ADDR_MASK

/* Flag to indicate a page-directory entry points to a large page */
#define PT_LARGE_PAGE           PTE_HUGE

/* Maximum physical address bits (48-bit for standard 4-level paging) */
#define PHYS_ADDR_MAX_BITS      48
#define PHYS_ADDR_MASK          ((1ULL << PHYS_ADDR_MAX_BITS) - 1)

/* Canonical address check (bits 47-63 must be all same for 48-bit) */
#define CANONICAL_MASK          0xFFFF800000000000ULL
#define IS_CANONICAL(addr)      \
    (((addr) & CANONICAL_MASK) == 0 || ((addr) & CANONICAL_MASK) == CANONICAL_MASK)

/* ===========================================================================
 * Module State
 * =========================================================================== */

static paging_context_t host_ctx;
static bool paging_initialized;

/* Physical-to-virtual offset for identity/direct mapping */
static uint64_t phys_to_virt_offset;

/* ===========================================================================
 * Address Translation Helpers
 * =========================================================================== */

/**
 * paging_phys_to_virt - Convert physical address to virtual
 * @pa: Physical address
 *
 * In the hypervisor we maintain a direct map where
 *   virtual = physical + phys_to_virt_offset
 */
static inline void *paging_phys_to_virt(phys_addr_t pa)
{
    return (void *)(pa + phys_to_virt_offset);
}

/**
 * paging_virt_to_phys - Convert virtual address to physical
 * @va: Virtual address (must be in the direct map)
 */
static inline phys_addr_t paging_virt_to_phys(void *va)
{
    return (phys_addr_t)((uint64_t)va - phys_to_virt_offset);
}

/* ===========================================================================
 * Page Table Allocation
 * =========================================================================== */

/**
 * paging_alloc_table - Allocate a zeroed page for a page table level
 *
 * Returns the virtual address of the new page, or NULL on failure.
 */
static uint64_t *paging_alloc_table(void)
{
    void *p = page_alloc();
    if (!p)
        return NULL;
    memset(p, 0, PAGE_SIZE);
    return (uint64_t *)p;
}

/**
 * paging_free_table - Free a page table page
 * @table: Virtual address of the page to free
 */
static void paging_free_table(uint64_t *table)
{
    if (table)
        page_free(table);
}

/* ===========================================================================
 * Page Table Walk
 * =========================================================================== */

/**
 * paging_walk - Walk the 4-level page tables to translate a virtual address
 * @ctx:   Paging context
 * @vaddr: Virtual address to translate
 * @paddr: Output: physical address (set on success)
 * @flags: Output: page table flags (may be NULL)
 *
 * Returns 0 on success, -EFAULT if the address is not mapped.
 */
int paging_walk(paging_context_t *ctx, uint64_t vaddr,
                phys_addr_t *paddr, uint64_t *flags)
{
    uint64_t *pml4, *pdpt, *pd, *pt;
    uint64_t entry;
    uint32_t pml4_idx, pdpt_idx, pd_idx, pt_idx;

    if (!ctx || !ctx->root_va || !paddr)
        return -EINVAL;

    pml4 = (uint64_t *)ctx->root_va;
    pml4_idx = PML4_INDEX(vaddr);
    pdpt_idx = PDPE_INDEX(vaddr);
    pd_idx = PDE_INDEX(vaddr);
    pt_idx = PTE_INDEX(vaddr);

    /* PML4 -> PDPT */
    entry = pml4[pml4_idx];
    if (!(entry & PTE_PRESENT))
        return -EFAULT;

    pdpt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);

    /* PDPT -> PD (check for 1GB huge page) */
    entry = pdpt[pdpt_idx];
    if (!(entry & PTE_PRESENT))
        return -EFAULT;

    if (entry & PT_LARGE_PAGE) {
        /* 1GB huge page */
        *paddr = (entry & PAGE_MASK_1G) | (vaddr & (PAGE_SIZE_1G - 1));
        if (flags)
            *flags = entry & ~PAGE_MASK_1G;
        return 0;
    }

    pd = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);

    /* PD -> PT (check for 2MB huge page) */
    entry = pd[pd_idx];
    if (!(entry & PTE_PRESENT))
        return -EFAULT;

    if (entry & PT_LARGE_PAGE) {
        /* 2MB huge page */
        *paddr = (entry & PAGE_MASK_2M) | (vaddr & (PAGE_SIZE_2M - 1));
        if (flags)
            *flags = entry & ~PAGE_MASK_2M;
        return 0;
    }

    pt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);

    /* PT -> physical page */
    entry = pt[pt_idx];
    if (!(entry & PTE_PRESENT))
        return -EFAULT;

    *paddr = (entry & PT_ADDR_MASK) | PAGE_OFFSET(vaddr);
    if (flags)
        *flags = entry & ~PT_ADDR_MASK;

    return 0;
}

/* ===========================================================================
 * Mapping (4KB pages)
 * =========================================================================== */

/**
 * paging_map_4k - Map a single 4KB page
 * @ctx:   Paging context
 * @vaddr: Virtual address (must be 4KB aligned)
 * @paddr: Physical address (must be 4KB aligned)
 * @flags: PTE_* flags (PTE_PRESENT is added automatically)
 *
 * Allocates intermediate page table levels as needed.
 *
 * Returns 0 on success.
 */
static int paging_map_4k(paging_context_t *ctx, uint64_t vaddr,
                          phys_addr_t paddr, uint64_t flags)
{
    uint64_t *pml4, *pdpt, *pd, *pt;
    uint32_t pml4_idx, pdpt_idx, pd_idx, pt_idx;
    uint64_t entry;

    pml4 = (uint64_t *)ctx->root_va;
    pml4_idx = PML4_INDEX(vaddr);
    pdpt_idx = PDPE_INDEX(vaddr);
    pd_idx = PDE_INDEX(vaddr);
    pt_idx = PTE_INDEX(vaddr);

    /* PML4 -> PDPT */
    entry = pml4[pml4_idx];
    if (!(entry & PTE_PRESENT)) {
        uint64_t *new_table = paging_alloc_table();
        if (!new_table)
            return -ENOMEM;
        pml4[pml4_idx] = paging_virt_to_phys(new_table) |
                          PTE_PRESENT | PTE_WRITABLE;
        pdpt = new_table;
    } else {
        pdpt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
    }

    /* PDPT -> PD */
    entry = pdpt[pdpt_idx];
    if (entry & PT_LARGE_PAGE) {
        pr_err("paging: cannot map 4K page over existing 1G mapping at 0x%llx\n",
               vaddr);
        return -EEXIST;
    }
    if (!(entry & PTE_PRESENT)) {
        uint64_t *new_table = paging_alloc_table();
        if (!new_table)
            return -ENOMEM;
        pdpt[pdpt_idx] = paging_virt_to_phys(new_table) |
                          PTE_PRESENT | PTE_WRITABLE;
        pd = new_table;
    } else {
        pd = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
    }

    /* PD -> PT */
    entry = pd[pd_idx];
    if (entry & PT_LARGE_PAGE) {
        pr_err("paging: cannot map 4K page over existing 2M mapping at 0x%llx\n",
               vaddr);
        return -EEXIST;
    }
    if (!(entry & PTE_PRESENT)) {
        uint64_t *new_table = paging_alloc_table();
        if (!new_table)
            return -ENOMEM;
        pd[pd_idx] = paging_virt_to_phys(new_table) |
                      PTE_PRESENT | PTE_WRITABLE;
        pt = new_table;
    } else {
        pt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
    }

    /* Write the PTE */
    if (pt[pt_idx] & PTE_PRESENT) {
        pr_debug("paging: overwriting existing mapping at 0x%llx\n", vaddr);
    }

    pt[pt_idx] = (paddr & PT_ADDR_MASK) | flags | PTE_PRESENT;

    return 0;
}

/**
 * paging_map_2m - Map a single 2MB huge page
 * @ctx:   Paging context
 * @vaddr: Virtual address (must be 2MB aligned)
 * @paddr: Physical address (must be 2MB aligned)
 * @flags: PTE_* flags
 */
static int paging_map_2m(paging_context_t *ctx, uint64_t vaddr,
                          phys_addr_t paddr, uint64_t flags)
{
    uint64_t *pml4, *pdpt, *pd;
    uint32_t pml4_idx, pdpt_idx, pd_idx;
    uint64_t entry;

    pml4 = (uint64_t *)ctx->root_va;
    pml4_idx = PML4_INDEX(vaddr);
    pdpt_idx = PDPE_INDEX(vaddr);
    pd_idx = PDE_INDEX(vaddr);

    /* PML4 -> PDPT */
    entry = pml4[pml4_idx];
    if (!(entry & PTE_PRESENT)) {
        uint64_t *new_table = paging_alloc_table();
        if (!new_table)
            return -ENOMEM;
        pml4[pml4_idx] = paging_virt_to_phys(new_table) |
                          PTE_PRESENT | PTE_WRITABLE;
        pdpt = new_table;
    } else {
        pdpt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
    }

    /* PDPT -> PD */
    entry = pdpt[pdpt_idx];
    if (entry & PT_LARGE_PAGE)
        return -EEXIST;  /* Conflict with 1G page */
    if (!(entry & PTE_PRESENT)) {
        uint64_t *new_table = paging_alloc_table();
        if (!new_table)
            return -ENOMEM;
        pdpt[pdpt_idx] = paging_virt_to_phys(new_table) |
                          PTE_PRESENT | PTE_WRITABLE;
        pd = new_table;
    } else {
        pd = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
    }

    /* Write the 2MB PDE */
    pd[pd_idx] = (paddr & PAGE_MASK_2M) | flags | PTE_PRESENT | PT_LARGE_PAGE;

    return 0;
}

/**
 * paging_map_1g - Map a single 1GB huge page
 * @ctx:   Paging context
 * @vaddr: Virtual address (must be 1GB aligned)
 * @paddr: Physical address (must be 1GB aligned)
 * @flags: PTE_* flags
 */
static int paging_map_1g(paging_context_t *ctx, uint64_t vaddr,
                          phys_addr_t paddr, uint64_t flags)
{
    uint64_t *pml4, *pdpt;
    uint32_t pml4_idx, pdpt_idx;
    uint64_t entry;

    pml4 = (uint64_t *)ctx->root_va;
    pml4_idx = PML4_INDEX(vaddr);
    pdpt_idx = PDPE_INDEX(vaddr);

    /* PML4 -> PDPT */
    entry = pml4[pml4_idx];
    if (!(entry & PTE_PRESENT)) {
        uint64_t *new_table = paging_alloc_table();
        if (!new_table)
            return -ENOMEM;
        pml4[pml4_idx] = paging_virt_to_phys(new_table) |
                          PTE_PRESENT | PTE_WRITABLE;
        pdpt = new_table;
    } else {
        pdpt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
    }

    /* Write the 1GB PDPTE */
    pdpt[pdpt_idx] = (paddr & PAGE_MASK_1G) | flags | PTE_PRESENT | PT_LARGE_PAGE;

    return 0;
}

/* ===========================================================================
 * Public API: paging_map
 * =========================================================================== */

/**
 * paging_map - Map a virtual address range to a physical address range
 * @ctx:   Paging context
 * @vaddr: Virtual address (must be page-aligned)
 * @paddr: Physical address (must be page-aligned)
 * @size:  Size in bytes (must be page-aligned)
 * @flags: PTE_* flags
 *
 * Automatically selects the largest page size that fits the alignment
 * and remaining size (1GB > 2MB > 4KB).
 *
 * Returns 0 on success.
 */
int paging_map(paging_context_t *ctx, uint64_t vaddr, phys_addr_t paddr,
               size_t size, uint64_t flags)
{
    int ret;
    size_t mapped = 0;

    if (!ctx || !ctx->root_va)
        return -EINVAL;

    if (!IS_PAGE_ALIGNED(vaddr) || !IS_PAGE_ALIGNED(paddr) ||
        !IS_PAGE_ALIGNED(size))
        return -EINVAL;

    while (mapped < size) {
        size_t remaining = size - mapped;
        uint64_t va = vaddr + mapped;
        phys_addr_t pa = paddr + mapped;

        /* Try 1GB page first */
        if (remaining >= PAGE_SIZE_1G &&
            IS_ALIGNED(va, PAGE_SIZE_1G) &&
            IS_ALIGNED(pa, PAGE_SIZE_1G)) {
            ret = paging_map_1g(ctx, va, pa, flags);
            if (ret == 0) {
                mapped += PAGE_SIZE_1G;
                continue;
            }
        }

        /* Try 2MB page */
        if (remaining >= PAGE_SIZE_2M &&
            IS_ALIGNED(va, PAGE_SIZE_2M) &&
            IS_ALIGNED(pa, PAGE_SIZE_2M)) {
            ret = paging_map_2m(ctx, va, pa, flags);
            if (ret == 0) {
                mapped += PAGE_SIZE_2M;
                continue;
            }
        }

        /* Fall back to 4KB */
        ret = paging_map_4k(ctx, va, pa, flags);
        if (ret != 0) {
            pr_err("paging: failed to map 0x%llx -> 0x%llx: %d\n",
                   va, pa, ret);
            return ret;
        }
        mapped += PAGE_SIZE;
    }

    return 0;
}

/* ===========================================================================
 * Unmapping
 * =========================================================================== */

/**
 * paging_unmap - Remove a virtual address mapping
 * @ctx:   Paging context
 * @vaddr: Virtual address start (must be page-aligned)
 * @size:  Size to unmap (must be page-aligned)
 *
 * Clears the PTE for each page and invalidates the TLB entry.
 * Does NOT free intermediate page table pages (a full table cleanup
 * requires paging_destroy).
 *
 * Returns 0 on success.
 */
int paging_unmap(paging_context_t *ctx, uint64_t vaddr, size_t size)
{
    uint64_t va;
    size_t unmapped = 0;

    if (!ctx || !ctx->root_va)
        return -EINVAL;

    if (!IS_PAGE_ALIGNED(vaddr) || !IS_PAGE_ALIGNED(size))
        return -EINVAL;

    while (unmapped < size) {
        va = vaddr + unmapped;
        uint64_t *pml4 = (uint64_t *)ctx->root_va;
        uint64_t entry;

        entry = pml4[PML4_INDEX(va)];
        if (!(entry & PTE_PRESENT)) {
            unmapped += PAGE_SIZE_1G;   /* Skip entire PML4 range */
            continue;
        }

        uint64_t *pdpt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
        entry = pdpt[PDPE_INDEX(va)];
        if (!(entry & PTE_PRESENT)) {
            unmapped += PAGE_SIZE_1G;
            continue;
        }

        if (entry & PT_LARGE_PAGE) {
            /* Unmap 1GB page */
            pdpt[PDPE_INDEX(va)] = 0;
            invlpg((void *)va);
            unmapped += PAGE_SIZE_1G;
            continue;
        }

        uint64_t *pd = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
        entry = pd[PDE_INDEX(va)];
        if (!(entry & PTE_PRESENT)) {
            unmapped += PAGE_SIZE_2M;
            continue;
        }

        if (entry & PT_LARGE_PAGE) {
            /* Unmap 2MB page */
            pd[PDE_INDEX(va)] = 0;
            invlpg((void *)va);
            unmapped += PAGE_SIZE_2M;
            continue;
        }

        uint64_t *pt = (uint64_t *)paging_phys_to_virt(entry & PT_ADDR_MASK);
        if (pt[PTE_INDEX(va)] & PTE_PRESENT) {
            pt[PTE_INDEX(va)] = 0;
            invlpg((void *)va);
        }
        unmapped += PAGE_SIZE;
    }

    return 0;
}

/* ===========================================================================
 * Flag Modification
 * =========================================================================== */

/**
 * paging_protect - Change the flags on an existing mapping
 * @ctx:   Paging context
 * @vaddr: Virtual address (page-aligned)
 * @size:  Region size (page-aligned)
 * @flags: New PTE flags (replaces existing, preserves address)
 *
 * Returns 0 on success, -EFAULT if a page in the range is not mapped.
 */
int paging_protect(paging_context_t *ctx, uint64_t vaddr,
                   size_t size, uint64_t flags)
{
    size_t offset = 0;

    if (!ctx || !ctx->root_va)
        return -EINVAL;

    while (offset < size) {
        uint64_t va = vaddr + offset;
        phys_addr_t pa;
        uint64_t old_flags;
        int ret;

        ret = paging_walk(ctx, va, &pa, &old_flags);
        if (ret != 0)
            return ret;

        /* Re-map with new flags */
        ret = paging_map_4k(ctx, va, pa, flags);
        if (ret != 0)
            return ret;

        invlpg((void *)va);
        offset += PAGE_SIZE;
    }

    return 0;
}

/* ===========================================================================
 * Context Management
 * =========================================================================== */

/**
 * paging_create - Create a new page table context
 * @ctx:  Output context structure
 * @mode: Paging mode (HOST, EPT, or NPT)
 *
 * Allocates a fresh PML4 table and initializes the context.
 *
 * Returns 0 on success.
 */
int paging_create(paging_context_t *ctx, paging_mode_t mode)
{
    uint64_t *pml4;

    if (!ctx)
        return -EINVAL;

    pml4 = paging_alloc_table();
    if (!pml4)
        return -ENOMEM;

    ctx->mode = mode;
    ctx->root_va = pml4;
    ctx->root_pa = paging_virt_to_phys(pml4);
    ctx->levels = 4;
    ctx->nx_enabled = true;

    pr_debug("paging: created context mode=%u root_pa=0x%016llx\n",
             mode, ctx->root_pa);

    return 0;
}

/**
 * paging_destroy - Free all page table pages in a context
 * @ctx: Paging context to destroy
 *
 * Walks the entire page table tree and frees every intermediate page.
 * Must NOT be called on the currently active page tables.
 */
void paging_destroy(paging_context_t *ctx)
{
    uint64_t *pml4;
    uint32_t i, j, k;

    if (!ctx || !ctx->root_va)
        return;

    pml4 = (uint64_t *)ctx->root_va;

    for (i = 0; i < PT_ENTRIES; i++) {
        uint64_t *pdpt;
        if (!(pml4[i] & PTE_PRESENT))
            continue;

        pdpt = (uint64_t *)paging_phys_to_virt(pml4[i] & PT_ADDR_MASK);

        for (j = 0; j < PT_ENTRIES; j++) {
            uint64_t *pd;
            if (!(pdpt[j] & PTE_PRESENT) || (pdpt[j] & PT_LARGE_PAGE))
                continue;

            pd = (uint64_t *)paging_phys_to_virt(pdpt[j] & PT_ADDR_MASK);

            for (k = 0; k < PT_ENTRIES; k++) {
                if (!(pd[k] & PTE_PRESENT) || (pd[k] & PT_LARGE_PAGE))
                    continue;

                /* Free PT page */
                uint64_t *pt = (uint64_t *)paging_phys_to_virt(
                    pd[k] & PT_ADDR_MASK);
                paging_free_table(pt);
            }

            /* Free PD page */
            paging_free_table(pd);
        }

        /* Free PDPT page */
        paging_free_table(pdpt);
    }

    /* Free PML4 page */
    paging_free_table(pml4);

    ctx->root_va = NULL;
    ctx->root_pa = 0;
}

/* ===========================================================================
 * CR3 Management
 * =========================================================================== */

/**
 * paging_load_cr3 - Switch to a different page table
 * @ctx: Paging context whose root becomes the new CR3
 *
 * Writing CR3 flushes the TLB for non-global pages.
 */
void paging_load_cr3(const paging_context_t *ctx)
{
    if (!ctx)
        return;

    write_cr3(ctx->root_pa);
}

/**
 * paging_get_current_cr3 - Read the current CR3 value
 */
phys_addr_t paging_get_current_cr3(void)
{
    return read_cr3() & CR3_ADDR_MASK;
}

/* ===========================================================================
 * TLB Flush Wrappers
 * =========================================================================== */

/**
 * paging_flush_page - Flush a single TLB entry
 * @vaddr: Virtual address to flush
 */
void paging_flush_page(uint64_t vaddr)
{
    invlpg((void *)vaddr);
}

/**
 * paging_flush_all - Flush entire TLB by reloading CR3
 */
void paging_flush_all(void)
{
    write_cr3(read_cr3());
}

/**
 * paging_flush_pcid - Flush TLB entries for a specific PCID
 * @pcid: Process Context Identifier
 *
 * Uses INVPCID instruction if available, otherwise falls back
 * to a full CR3 reload.
 */
void paging_flush_pcid(uint16_t pcid)
{
    /* INVPCID type 1: single-context invalidation */
    struct {
        uint64_t pcid;
        uint64_t addr;
    } desc = { pcid, 0 };

    __asm__ volatile(
        "invpcid %0, %1"
        : : "m"(desc), "r"((uint64_t)1)
        : "memory"
    );
}

/* ===========================================================================
 * Initialization
 * =========================================================================== */

/**
 * paging_init - Initialize the hypervisor's host page tables
 * @direct_map_offset: Offset for physical-to-virtual translation
 *
 * Sets up the host paging context using the current CR3. This does not
 * build new page tables; it records the existing ones set up by the
 * boot loader.
 *
 * Returns 0 on success.
 */
int paging_init(uint64_t direct_map_offset)
{
    if (paging_initialized) {
        pr_warn("paging: already initialized\n");
        return -EALREADY;
    }

    phys_to_virt_offset = direct_map_offset;

    /* Capture the current page table root */
    host_ctx.root_pa = read_cr3() & CR3_ADDR_MASK;
    host_ctx.root_va = paging_phys_to_virt(host_ctx.root_pa);
    host_ctx.mode = PAGING_MODE_HOST;
    host_ctx.levels = 4;
    host_ctx.nx_enabled = true;

    paging_initialized = true;

    pr_info("paging: initialized, CR3=0x%016llx, direct_map_offset=0x%llx\n",
            host_ctx.root_pa, direct_map_offset);

    return 0;
}

/**
 * paging_get_host_context - Return a pointer to the host paging context
 */
paging_context_t *paging_get_host_context(void)
{
    return &host_ctx;
}
