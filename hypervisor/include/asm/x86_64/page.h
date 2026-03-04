/* ===========================================================================
 * QuantaVirt Hypervisor - x86_64 Page Table Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * x86-64 paging constants, PTE flags, and page table entry types.
 * Supports 4-level (48-bit) and 5-level (57-bit) paging.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_X86_64_PAGE_H
#define QUANTAVIRT_ASM_X86_64_PAGE_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Page Sizes
 * ===========================================================================
 */

#define PAGE_SHIFT_4K       12
#define PAGE_SIZE_4K        (1ULL << PAGE_SHIFT_4K)     /* 4 KB */
#define PAGE_MASK_4K        (~(PAGE_SIZE_4K - 1))

#define PAGE_SHIFT_2M       21
#define PAGE_SIZE_2M        (1ULL << PAGE_SHIFT_2M)     /* 2 MB */
#define PAGE_MASK_2M        (~(PAGE_SIZE_2M - 1))

#define PAGE_SHIFT_1G       30
#define PAGE_SIZE_1G        (1ULL << PAGE_SHIFT_1G)     /* 1 GB */
#define PAGE_MASK_1G        (~(PAGE_SIZE_1G - 1))

/* ===========================================================================
 * Page Table Entry Flags
 * ===========================================================================
 */

#define PTE_PRESENT         (1ULL << 0)
#define PTE_WRITABLE        (1ULL << 1)
#define PTE_USER            (1ULL << 2)
#define PTE_PWT             (1ULL << 3)     /* Page Write-Through */
#define PTE_PCD             (1ULL << 4)     /* Page Cache Disable */
#define PTE_ACCESSED        (1ULL << 5)
#define PTE_DIRTY           (1ULL << 6)
#define PTE_HUGE            (1ULL << 7)     /* PS bit: 2M or 1G page */
#define PTE_GLOBAL          (1ULL << 8)
#define PTE_PAT             (1ULL << 12)    /* For 4K pages, or bit 7 for huge */
#define PTE_NX              (1ULL << 63)    /* No Execute */

/* Address mask for 4KB-aligned physical address in PTE */
#define PTE_ADDR_MASK       0x000FFFFFFFFFF000ULL

/* Flag combinations */
#define PTE_RW_KERNEL       (PTE_PRESENT | PTE_WRITABLE)
#define PTE_RO_KERNEL       (PTE_PRESENT)
#define PTE_RW_USER         (PTE_PRESENT | PTE_WRITABLE | PTE_USER)
#define PTE_RO_USER         (PTE_PRESENT | PTE_USER)

/* ===========================================================================
 * Page Table Levels
 * ===========================================================================
 */

#define PT_LEVEL_PTE        1   /* Page Table (4KB pages) */
#define PT_LEVEL_PDE        2   /* Page Directory (2MB pages) */
#define PT_LEVEL_PDPE       3   /* Page Directory Pointer (1GB pages) */
#define PT_LEVEL_PML4       4   /* PML4 */
#define PT_LEVEL_PML5       5   /* PML5 (LA57) */

#define PT_ENTRIES          512 /* Entries per page table (9-bit index) */

/* Index extraction macros for 4-level paging */
#define PML4_INDEX(va)      (((va) >> 39) & 0x1FF)
#define PDPE_INDEX(va)      (((va) >> 30) & 0x1FF)
#define PDE_INDEX(va)       (((va) >> 21) & 0x1FF)
#define PTE_INDEX(va)       (((va) >> 12) & 0x1FF)
#define PAGE_OFFSET(va)     ((va) & 0xFFF)

/* ===========================================================================
 * Page Table Entry Type
 * ===========================================================================
 */

typedef uint64_t pte_t;
typedef uint64_t pde_t;
typedef uint64_t pdpe_t;
typedef uint64_t pml4e_t;

/* ===========================================================================
 * Inline Helpers
 * ===========================================================================
 */

static inline phys_addr_t pte_addr(pte_t entry)
{
    return entry & PTE_ADDR_MASK;
}

static inline bool pte_present(pte_t entry)
{
    return (entry & PTE_PRESENT) != 0;
}

static inline bool pte_writable(pte_t entry)
{
    return (entry & PTE_WRITABLE) != 0;
}

static inline bool pte_huge(pte_t entry)
{
    return (entry & PTE_HUGE) != 0;
}

static inline pte_t pte_mkpresent(pte_t entry)
{
    return entry | PTE_PRESENT;
}

static inline pte_t pte_mkwrite(pte_t entry)
{
    return entry | PTE_WRITABLE;
}

static inline pte_t pte_mknx(pte_t entry)
{
    return entry | PTE_NX;
}

/* ===========================================================================
 * CR3 Helpers
 * ===========================================================================
 */

#define CR3_PCD             (1ULL << 4)
#define CR3_PWT             (1ULL << 3)
#define CR3_ADDR_MASK       PTE_ADDR_MASK

/* PCID support */
#define CR3_PCID_MASK       0xFFFULL
#define CR3_NOFLUSH         (1ULL << 63)

#endif /* QUANTAVIRT_ASM_X86_64_PAGE_H */
