/* ===========================================================================
 * QuantaVirt Hypervisor - x86_64 Page Table Manipulation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Functions for creating, walking, and modifying x86-64 page tables.
 * Supports host paging, EPT (Intel), and NPT (AMD).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ARCH_X86_64_PAGING_H
#define QUANTAVIRT_ARCH_X86_64_PAGING_H

#include <quantavirt/types.h>
#include <asm/x86_64/page.h>

/* ===========================================================================
 * Page Table Context
 * ===========================================================================
 */

typedef enum {
    PAGING_MODE_HOST = 0,   /* Host page tables */
    PAGING_MODE_EPT,        /* Intel Extended Page Tables */
    PAGING_MODE_NPT         /* AMD Nested Page Tables */
} paging_mode_t;

typedef struct {
    paging_mode_t   mode;
    phys_addr_t     root_pa;    /* Physical address of PML4/PML4E root */
    void            *root_va;   /* Virtual address of root table */
    uint32_t        levels;     /* Number of page table levels (4 or 5) */
    bool            nx_enabled; /* NX bit supported */
} paging_context_t;

/* ===========================================================================
 * Page Table Creation
 * ===========================================================================
 */

/**
 * Create a new page table context.
 * @param mode  Paging mode (HOST, EPT, or NPT)
 * @return      0 on success, context filled in
 */
int paging_create(paging_context_t *ctx, paging_mode_t mode);

/**
 * Destroy a page table context and free all page table pages.
 */
void paging_destroy(paging_context_t *ctx);

/* ===========================================================================
 * Mapping Operations
 * ===========================================================================
 */

/**
 * Map a virtual address to a physical address.
 * @param ctx    Page table context
 * @param vaddr  Virtual address (or GPA for EPT/NPT)
 * @param paddr  Physical address (or HPA for EPT/NPT)
 * @param size   Mapping size (must be page-aligned)
 * @param flags  PTE flags (PTE_PRESENT | PTE_WRITABLE | ...)
 * @return       0 on success
 */
int paging_map(paging_context_t *ctx, uint64_t vaddr, phys_addr_t paddr,
               size_t size, uint64_t flags);

/**
 * Unmap a virtual address range.
 * @param ctx    Page table context
 * @param vaddr  Virtual address start
 * @param size   Size to unmap
 * @return       0 on success
 */
int paging_unmap(paging_context_t *ctx, uint64_t vaddr, size_t size);

/**
 * Change the flags on an existing mapping.
 * @param ctx    Page table context
 * @param vaddr  Virtual address
 * @param size   Size of region
 * @param flags  New PTE flags
 * @return       0 on success
 */
int paging_protect(paging_context_t *ctx, uint64_t vaddr,
                   size_t size, uint64_t flags);

/* ===========================================================================
 * Page Table Walk
 * ===========================================================================
 */

/**
 * Walk the page table and return the physical address for a virtual address.
 * @param ctx    Page table context
 * @param vaddr  Virtual address to translate
 * @param paddr  Output: physical address
 * @param flags  Output: PTE flags (may be NULL)
 * @return       0 on success, -EFAULT if not mapped
 */
int paging_walk(paging_context_t *ctx, uint64_t vaddr,
                phys_addr_t *paddr, uint64_t *flags);

/* ===========================================================================
 * TLB Management
 * ===========================================================================
 */

/**
 * Invalidate a single TLB entry.
 */
void paging_flush_page(uint64_t vaddr);

/**
 * Flush entire TLB (reload CR3).
 */
void paging_flush_all(void);

/**
 * Flush TLB for a specific PCID.
 */
void paging_flush_pcid(uint16_t pcid);

/* ===========================================================================
 * EPT-Specific Definitions
 * ===========================================================================
 */

/* EPT PTE flags */
#define EPT_READ            (1ULL << 0)
#define EPT_WRITE           (1ULL << 1)
#define EPT_EXECUTE         (1ULL << 2)
#define EPT_MEMTYPE_SHIFT   3
#define EPT_MEMTYPE_UC      (0ULL << EPT_MEMTYPE_SHIFT)
#define EPT_MEMTYPE_WC      (1ULL << EPT_MEMTYPE_SHIFT)
#define EPT_MEMTYPE_WT      (4ULL << EPT_MEMTYPE_SHIFT)
#define EPT_MEMTYPE_WP      (5ULL << EPT_MEMTYPE_SHIFT)
#define EPT_MEMTYPE_WB      (6ULL << EPT_MEMTYPE_SHIFT)
#define EPT_IGNORE_PAT      (1ULL << 6)
#define EPT_LARGE_PAGE      (1ULL << 7)
#define EPT_ACCESSED        (1ULL << 8)
#define EPT_DIRTY           (1ULL << 9)
#define EPT_USER_EXECUTE    (1ULL << 10)

/* EPTP (EPT Pointer) construction */
#define EPTP_WB             (6ULL << 0)
#define EPTP_WALK_4         (3ULL << 3)     /* 4-level walk */
#define EPTP_AD_ENABLE      (1ULL << 6)

static inline uint64_t make_eptp(phys_addr_t root_pa, bool ad_bits)
{
    uint64_t eptp = root_pa | EPTP_WB | EPTP_WALK_4;
    if (ad_bits)
        eptp |= EPTP_AD_ENABLE;
    return eptp;
}

#endif /* QUANTAVIRT_ARCH_X86_64_PAGING_H */
