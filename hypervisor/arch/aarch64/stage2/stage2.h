/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Stage 2 Translation Header
 * File: hypervisor/arch/aarch64/stage2/stage2.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Stage 2 (IPA -> PA) translation for ARM64 memory virtualization.
 * Equivalent to Intel EPT / AMD NPT for x86.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_STAGE2_H
#define QUANTAVIRT_AARCH64_STAGE2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ===========================================================================
 * Page Table Constants
 * ===========================================================================
 */

/* Page sizes */
#define PAGE_SIZE_4K (4ULL * 1024)
#define PAGE_SIZE_16K (16ULL * 1024)
#define PAGE_SIZE_64K (64ULL * 1024)
#define PAGE_SIZE_2M (2ULL * 1024 * 1024)
#define PAGE_SIZE_32M (32ULL * 1024 * 1024)
#define PAGE_SIZE_512M (512ULL * 1024 * 1024)
#define PAGE_SIZE_1G (1ULL * 1024 * 1024 * 1024)

/* Page shifts */
#define PAGE_SHIFT_4K 12
#define PAGE_SHIFT_16K 14
#define PAGE_SHIFT_64K 16
#define PAGE_SHIFT_2M 21
#define PAGE_SHIFT_1G 30

/* Translation levels (for 4KB granule) */
#define S2_LEVEL_0 0 /* 512GB per entry */
#define S2_LEVEL_1 1 /* 1GB per entry */
#define S2_LEVEL_2 2 /* 2MB per entry */
#define S2_LEVEL_3 3 /* 4KB per entry */

/* Entries per table (4KB granule) */
#define S2_ENTRIES_PER_TABLE 512
#define S2_TABLE_SIZE (S2_ENTRIES_PER_TABLE * 8)

/* Address masks */
#define S2_TABLE_ADDR_MASK 0x0000FFFFFFFFF000ULL
#define S2_BLOCK_ADDR_MASK_L1 0x0000FFFFC0000000ULL /* 1GB aligned */
#define S2_BLOCK_ADDR_MASK_L2 0x0000FFFFFFE00000ULL /* 2MB aligned */
#define S2_PAGE_ADDR_MASK 0x0000FFFFFFFFF000ULL     /* 4KB aligned */

/* Index extraction (4KB granule, 48-bit IPA) */
#define S2_L0_INDEX(ipa) (((ipa) >> 39) & 0x1FF)
#define S2_L1_INDEX(ipa) (((ipa) >> 30) & 0x1FF)
#define S2_L2_INDEX(ipa) (((ipa) >> 21) & 0x1FF)
#define S2_L3_INDEX(ipa) (((ipa) >> 12) & 0x1FF)

/* ===========================================================================
 * Stage 2 Descriptor Formats
 * ===========================================================================
 */

/* Descriptor type (bits [1:0]) */
#define S2_DESC_INVALID 0x0
#define S2_DESC_BLOCK 0x1 /* L1/L2 only */
#define S2_DESC_TABLE 0x3 /* L0/L1/L2 only */
#define S2_DESC_PAGE 0x3  /* L3 only */
#define S2_DESC_TYPE_MASK 0x3

/* Lower attributes (block/page descriptors) */
#define S2_ATTR_MEMATTR_SHIFT 2
#define S2_ATTR_MEMATTR_MASK (0xFULL << 2)

/* Memory attribute indices (for MAIR) */
#define S2_MATTR_DEVICE_nGnRnE 0x0 /* Strongly ordered device */
#define S2_MATTR_DEVICE_nGnRE 0x1  /* Device */
#define S2_MATTR_DEVICE_nGRE 0x2   /* Device */
#define S2_MATTR_DEVICE_GRE 0x3    /* Device */
#define S2_MATTR_NORMAL_NC 0x5     /* Normal non-cacheable */
#define S2_MATTR_NORMAL_WT 0x6     /* Normal write-through */
#define S2_MATTR_NORMAL_WB 0xF     /* Normal write-back */

/* S2AP - Stage 2 Access Permissions (bits [7:6]) */
#define S2_AP_NONE (0ULL << 6) /* No access */
#define S2_AP_RO (1ULL << 6)   /* Read-only */
#define S2_AP_WO (2ULL << 6)   /* Write-only */
#define S2_AP_RW (3ULL << 6)   /* Read/write */
#define S2_AP_MASK (3ULL << 6)

/* SH - Shareability (bits [9:8]) */
#define S2_SH_NSH (0ULL << 8) /* Non-shareable */
#define S2_SH_OSH (2ULL << 8) /* Outer shareable */
#define S2_SH_ISH (3ULL << 8) /* Inner shareable */
#define S2_SH_MASK (3ULL << 8)

/* AF - Access flag (bit 10) */
#define S2_AF (1ULL << 10)

/* Contiguous hint (bit 52) */
#define S2_CONTIGUOUS (1ULL << 52)

/* XN - Execute never (bits [54:53]) */
#define S2_XN_EXEC (0ULL << 53)     /* Execute allowed */
#define S2_XN_EL0_ONLY (1ULL << 53) /* EL0 execute only */
#define S2_XN_NONE (2ULL << 53)     /* No execute */
#define S2_XN_EL1_ONLY (3ULL << 53) /* EL1 execute only */
#define S2_XN_MASK (3ULL << 53)

/* DBM - Dirty bit modifier (bit 51) */
#define S2_DBM (1ULL << 51)

/* Software bits (bits [58:55]) */
#define S2_SW_SHIFT 55
#define S2_SW_MASK (0xFULL << 55)

/* Table descriptor attributes (bits [63:59]) */
#define S2_TABLE_NSTABLE (1ULL << 63)      /* Non-secure table */
#define S2_TABLE_APTABLE_MASK (3ULL << 61) /* AP limit */
#define S2_TABLE_XNTABLE (1ULL << 60)      /* XN limit */
#define S2_TABLE_PXNTABLE (1ULL << 59)     /* PXN limit */

/* Every bit a leaf descriptor's attributes may use: lower attributes
 * [11:2] and upper attributes [63:51]. s2_map_*() drop anything else from
 * the attrs they are given, so a caller cannot corrupt the output address
 * or the descriptor type. */
#define S2_ATTR_MASK 0xFFF8000000000FFCULL

/* Fault status codes s2_check_access() returns, as ESR_EL2.DFSC/IFSC
 * would report them for a stage-2 fault at that level. */
#define S2_FSC_NONE 0x00
#define S2_FSC_TRANS(level) (0x04 + (level))
#define S2_FSC_ACCESS(level) (0x08 + (level))
#define S2_FSC_PERM(level) (0x0C + (level))

/* Access types for s2_check_access() */
#define S2_ACCESS_READ 0
#define S2_ACCESS_WRITE 1
#define S2_ACCESS_EXEC 2 /* instruction fetch at EL1 */

/* ===========================================================================
 * Common Attribute Combinations
 * ===========================================================================
 */

/* Normal memory (read/write, inner shareable, write-back) */
#define S2_NORMAL_MEMORY                                                       \
    (S2_MATTR_NORMAL_WB << S2_ATTR_MEMATTR_SHIFT | S2_AP_RW | S2_SH_ISH |      \
     S2_AF | S2_XN_NONE)

/* Normal memory read-only */
#define S2_NORMAL_RO                                                           \
    (S2_MATTR_NORMAL_WB << S2_ATTR_MEMATTR_SHIFT | S2_AP_RO | S2_SH_ISH |      \
     S2_AF | S2_XN_NONE)

/* Device memory (non-cacheable, non-shareable) */
#define S2_DEVICE_MEMORY                                                       \
    (S2_MATTR_DEVICE_nGnRE << S2_ATTR_MEMATTR_SHIFT | S2_AP_RW | S2_SH_NSH |   \
     S2_AF | S2_XN_NONE)

/* Strongly ordered device memory */
#define S2_DEVICE_STRONG                                                       \
    (S2_MATTR_DEVICE_nGnRnE << S2_ATTR_MEMATTR_SHIFT | S2_AP_RW | S2_SH_NSH |  \
     S2_AF | S2_XN_NONE)

/* ===========================================================================
 * VTCR_EL2 Configuration
 * ===========================================================================
 */

/* T0SZ values for different IPA sizes */
#define VTCR_T0SZ_32BIT 32 /* 4GB IPA */
#define VTCR_T0SZ_36BIT 28 /* 64GB IPA */
#define VTCR_T0SZ_40BIT 24 /* 1TB IPA */
#define VTCR_T0SZ_42BIT 22 /* 4TB IPA */
#define VTCR_T0SZ_44BIT 20 /* 16TB IPA */
#define VTCR_T0SZ_48BIT 16 /* 256TB IPA */

/* Starting level for different T0SZ (4KB granule) */
#define VTCR_SL0_L0 2 /* Start at L0 */
#define VTCR_SL0_L1 1 /* Start at L1 */
#define VTCR_SL0_L2 0 /* Start at L2 */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Stage 2 descriptor */
typedef uint64_t s2_desc_t;

/* Stage 2 page table */
typedef s2_desc_t s2_table_t[S2_ENTRIES_PER_TABLE];

/* Memory region descriptor */
typedef struct {
    uint64_t ipa_start; /* Guest IPA start */
    uint64_t pa_start;  /* Host PA start */
    uint64_t size;      /* Region size */
    uint64_t attrs;     /* Memory attributes */
    uint8_t is_device;  /* Device memory flag */
} s2_region_t;

/* Stage 2 translation context */
typedef struct {
    s2_table_t *root; /* Root page table */
    uint64_t root_pa; /* Physical address of root */

    uint16_t vmid;       /* Virtual machine ID */
    uint8_t ipa_bits;    /* IPA address width */
    uint8_t start_level; /* Starting translation level */
    uint8_t granule;     /* Page granule (0=4K, 1=16K, 2=64K) */

    uint64_t vtcr_el2;  /* VTCR_EL2 value */
    uint64_t vttbr_el2; /* VTTBR_EL2 value */

    /* Statistics */
    uint64_t pages_mapped;
    uint64_t tables_allocated;

} s2_context_t;

/* Fault information */
typedef struct {
    uint64_t ipa;     /* Faulting IPA */
    uint64_t pa;      /* Translated PA (if available) */
    uint32_t fsc;     /* Fault status code */
    uint8_t level;    /* Fault level */
    uint8_t is_write; /* Write access */
    uint8_t is_exec;  /* Execute access */
    uint8_t s1ptw;    /* Stage 1 page table walk */
} s2_fault_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/* Context management */
int s2_init(s2_context_t *ctx, uint16_t vmid, uint8_t ipa_bits);
void s2_destroy(s2_context_t *ctx);
void s2_reset(s2_context_t *ctx);

/* Memory mapping */
int s2_map_page(s2_context_t *ctx, uint64_t ipa, uint64_t pa, uint64_t attrs);
int s2_map_range(s2_context_t *ctx, uint64_t ipa, uint64_t pa, uint64_t size,
                 uint64_t attrs);
int s2_map_region(s2_context_t *ctx, const s2_region_t *region);
int s2_unmap_page(s2_context_t *ctx, uint64_t ipa);
int s2_unmap_range(s2_context_t *ctx, uint64_t ipa, uint64_t size);

/* Large page support */
int s2_map_block_1g(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                    uint64_t attrs);
int s2_map_block_2m(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                    uint64_t attrs);

/* Permission changes */
int s2_set_perms(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                 uint64_t attrs);
int s2_protect(s2_context_t *ctx, uint64_t ipa,
               uint64_t size); /* Make read-only */
int s2_unprotect(s2_context_t *ctx, uint64_t ipa, uint64_t size);

/* Address translation */
int s2_translate(s2_context_t *ctx, uint64_t ipa, uint64_t *pa);
int s2_walk(s2_context_t *ctx, uint64_t ipa, s2_desc_t **pte, int *level);
/* Check an access the way the stage-2 MMU would: S2_FSC_NONE if allowed
 * (and *pa set), otherwise the translation, access-flag or permission
 * fault code for the level the walk stopped at. */
uint32_t s2_check_access(s2_context_t *ctx, uint64_t ipa, int access,
                         uint64_t *pa);

/* TLB management */
void s2_tlbi_vmid(s2_context_t *ctx);
void s2_tlbi_ipa(s2_context_t *ctx, uint64_t ipa);
void s2_tlbi_ipa_range(s2_context_t *ctx, uint64_t ipa, uint64_t size);

/* Fault handling */
int s2_handle_fault(s2_context_t *ctx, s2_fault_t *fault);

/* Hardware register setup */
uint64_t s2_make_vtcr(uint8_t ipa_bits, uint8_t granule);
uint64_t s2_make_vttbr(uint64_t root_pa, uint16_t vmid);
void s2_load_context(s2_context_t *ctx);

/* Dirty tracking support */
int s2_enable_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size);
int s2_disable_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size);
int s2_get_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                     uint8_t *bitmap);
int s2_clear_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size);

/* Debug */
void s2_dump_tables(s2_context_t *ctx, int max_depth);
void s2_dump_mapping(s2_context_t *ctx, uint64_t ipa);

#endif /* QUANTAVIRT_AARCH64_STAGE2_H */