/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Page Table Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ARM64 page table descriptors, translation granule sizes, and
 * stage-1/stage-2 translation table formats.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_AARCH64_PAGE_H
#define QUANTAVIRT_ASM_AARCH64_PAGE_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Page / Granule Sizes
 * ===========================================================================
 */

#define ARM64_PAGE_SHIFT_4K     12
#define ARM64_PAGE_SIZE_4K      (1ULL << ARM64_PAGE_SHIFT_4K)
#define ARM64_PAGE_MASK_4K      (~(ARM64_PAGE_SIZE_4K - 1))

#define ARM64_PAGE_SHIFT_16K    14
#define ARM64_PAGE_SIZE_16K     (1ULL << ARM64_PAGE_SHIFT_16K)

#define ARM64_PAGE_SHIFT_64K    16
#define ARM64_PAGE_SIZE_64K     (1ULL << ARM64_PAGE_SHIFT_64K)

/* Block sizes for 4K granule */
#define ARM64_BLOCK_SIZE_2M     (1ULL << 21)
#define ARM64_BLOCK_SIZE_1G     (1ULL << 30)

/* ===========================================================================
 * Page Table Descriptor Bits (4K Granule)
 * ===========================================================================
 */

/* Descriptor type (bits [1:0]) */
#define PTE_TYPE_MASK           0x3ULL
#define PTE_TYPE_FAULT          0x0ULL
#define PTE_TYPE_BLOCK          0x1ULL  /* Level 1 or 2 block descriptor */
#define PTE_TYPE_TABLE          0x3ULL  /* Points to next-level table */
#define PTE_TYPE_PAGE           0x3ULL  /* Level 3 page descriptor */

/* Lower attributes (block/page descriptors) */
#define PTE_ATTRINDX_SHIFT      2
#define PTE_ATTRINDX_MASK       (7ULL << PTE_ATTRINDX_SHIFT)
#define PTE_NS                  (1ULL << 5)     /* Non-Secure */
#define PTE_AP_RW_EL1           (0ULL << 6)     /* EL1 R/W */
#define PTE_AP_RW_ALL           (1ULL << 6)     /* EL0/1 R/W */
#define PTE_AP_RO_EL1           (2ULL << 6)     /* EL1 R/O */
#define PTE_AP_RO_ALL           (3ULL << 6)     /* EL0/1 R/O */
#define PTE_SH_NON              (0ULL << 8)     /* Non-shareable */
#define PTE_SH_OUTER            (2ULL << 8)     /* Outer Shareable */
#define PTE_SH_INNER            (3ULL << 8)     /* Inner Shareable */
#define PTE_AF                  (1ULL << 10)    /* Access Flag */
#define PTE_NG                  (1ULL << 11)    /* Not Global */

/* Upper attributes */
#define PTE_DBM                 (1ULL << 51)    /* Dirty Bit Modifier */
#define PTE_CONTIG              (1ULL << 52)    /* Contiguous */
#define PTE_PXN                 (1ULL << 53)    /* Privileged Execute Never */
#define PTE_UXN                 (1ULL << 54)    /* User Execute Never */

/* Output address mask */
#define PTE_ADDR_MASK           0x0000FFFFFFFFF000ULL

/* ===========================================================================
 * MAIR Attribute Indices
 * ===========================================================================
 */

#define MT_DEVICE_nGnRnE        0   /* Device non-Gathering, non-Reordering */
#define MT_DEVICE_nGnRE         1   /* Device non-Gathering, Reordering */
#define MT_DEVICE_GRE           2   /* Device Gathering, Reordering */
#define MT_NORMAL_NC            3   /* Normal Non-Cacheable */
#define MT_NORMAL_WT            4   /* Normal Write-Through */
#define MT_NORMAL               5   /* Normal Write-Back */

/* MAIR register value for standard setup */
#define MAIR_EL2_VALUE          ( \
    (0x00ULL << (MT_DEVICE_nGnRnE * 8)) | \
    (0x04ULL << (MT_DEVICE_nGnRE * 8))  | \
    (0x0CULL << (MT_DEVICE_GRE * 8))    | \
    (0x44ULL << (MT_NORMAL_NC * 8))     | \
    (0xBBULL << (MT_NORMAL_WT * 8))     | \
    (0xFFULL << (MT_NORMAL * 8))          \
)

/* ===========================================================================
 * Stage-2 Translation (for VM memory)
 * ===========================================================================
 */

/* Stage-2 lower attributes */
#define S2_PTE_AF               (1ULL << 10)
#define S2_PTE_SH_INNER         (3ULL << 8)
#define S2_PTE_MEMATTR_SHIFT    2
#define S2_PTE_S2AP_SHIFT       6

/* Stage-2 access permissions */
#define S2_PTE_S2AP_NONE        (0ULL << 6)
#define S2_PTE_S2AP_RO          (1ULL << 6)
#define S2_PTE_S2AP_WO          (2ULL << 6)
#define S2_PTE_S2AP_RW          (3ULL << 6)

/* Stage-2 execute permission */
#define S2_PTE_XN_SHIFT         53
#define S2_PTE_XN_NONE          (0ULL << S2_PTE_XN_SHIFT)
#define S2_PTE_XN_EL0           (1ULL << S2_PTE_XN_SHIFT)
#define S2_PTE_XN_EL1           (2ULL << S2_PTE_XN_SHIFT)
#define S2_PTE_XN_ALL           (3ULL << S2_PTE_XN_SHIFT)

/* ===========================================================================
 * TCR_EL2 - Translation Control Register
 * ===========================================================================
 */

#define TCR_T0SZ_SHIFT          0
#define TCR_IRGN0_SHIFT         8
#define TCR_ORGN0_SHIFT         10
#define TCR_SH0_SHIFT           12
#define TCR_TG0_SHIFT           14
#define TCR_PS_SHIFT            16

#define TCR_TG0_4K              (0ULL << TCR_TG0_SHIFT)
#define TCR_TG0_16K             (1ULL << TCR_TG0_SHIFT)
#define TCR_TG0_64K             (2ULL << TCR_TG0_SHIFT)

#define TCR_PS_32BIT            (0ULL << TCR_PS_SHIFT)
#define TCR_PS_36BIT            (1ULL << TCR_PS_SHIFT)
#define TCR_PS_40BIT            (2ULL << TCR_PS_SHIFT)
#define TCR_PS_42BIT            (3ULL << TCR_PS_SHIFT)
#define TCR_PS_44BIT            (4ULL << TCR_PS_SHIFT)
#define TCR_PS_48BIT            (5ULL << TCR_PS_SHIFT)

/* ===========================================================================
 * Page Table Helpers
 * ===========================================================================
 */

/* Table levels for 4K granule, 48-bit VA */
#define ARM64_PT_LEVELS         4
#define ARM64_PT_ENTRIES        512     /* 9-bit index per level */

/* Index extraction (4K granule) */
#define ARM64_L0_INDEX(va)      (((va) >> 39) & 0x1FF)
#define ARM64_L1_INDEX(va)      (((va) >> 30) & 0x1FF)
#define ARM64_L2_INDEX(va)      (((va) >> 21) & 0x1FF)
#define ARM64_L3_INDEX(va)      (((va) >> 12) & 0x1FF)

typedef uint64_t arm64_pte_t;

static inline phys_addr_t arm64_pte_addr(arm64_pte_t entry)
{
    return entry & PTE_ADDR_MASK;
}

static inline bool arm64_pte_valid(arm64_pte_t entry)
{
    return (entry & PTE_TYPE_MASK) != PTE_TYPE_FAULT;
}

#endif /* QUANTAVIRT_ASM_AARCH64_PAGE_H */
