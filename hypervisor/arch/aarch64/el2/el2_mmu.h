/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 stage-1 MMU
 * File: hypervisor/arch/aarch64/el2/el2_mmu.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * The hypervisor's own address space: an identity map (VA == PA) built
 * from a list of regions, RAM as Normal write-back cacheable and devices
 * as Device-nGnRE, with 1 GiB and 2 MiB blocks (4 KiB granule, 39-bit VA,
 * walk from level 1). Every CPU uses the same tables.
 *
 * Turning the MMU on is what makes the hypervisor correct on hardware:
 * with it off every EL2 data access is Device memory, so the stage-2
 * tables, guest images and lock words the hypervisor writes are not
 * coherent with cacheable readers (the stage-2 walker, a guest), and load
 * /store-exclusive (spinlocks) is not guaranteed to work.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_EL2_MMU_H
#define QUANTAVIRT_AARCH64_EL2_MMU_H

#include <stdint.h>

#define EL2_MMU_VA_BITS 39
#define EL2_MMU_L1_ENTRIES 512
#define EL2_MMU_MAX_L2 8 /* level-2 tables: regions not 1 GiB aligned */

/* MAIR_EL2 attribute indexes */
#define EL2_MAIR_IDX_DEVICE 0 /* Device-nGnRE */
#define EL2_MAIR_IDX_NORMAL 1 /* Normal, inner/outer write-back RW-allocate */
#define EL2_MAIR_IDX_NC 2     /* Normal, non-cacheable */
#define EL2_MAIR_VALUE 0x000000000044FF04ULL

/* Block descriptor bits (stage 1, EL2 regime) */
#define EL2_PTE_BLOCK 0x1ULL
#define EL2_PTE_TABLE 0x3ULL
#define EL2_PTE_ATTRIDX(i) ((uint64_t)(i) << 2)
#define EL2_PTE_AP1 (1ULL << 6) /* RES1 in the EL2 regime */
#define EL2_PTE_RO (1ULL << 7)  /* AP[2]: read-only */
#define EL2_PTE_SH_INNER (3ULL << 8)
#define EL2_PTE_AF (1ULL << 10)
#define EL2_PTE_XN (1ULL << 54)
#define EL2_PTE_ADDR_MASK 0x0000FFFFFFFFF000ULL

/* SCTLR_EL2 (non-VHE) */
#define SCTLR_EL2_M (1ULL << 0)
#define SCTLR_EL2_A (1ULL << 1)
#define SCTLR_EL2_C (1ULL << 2)
#define SCTLR_EL2_SA (1ULL << 3)
#define SCTLR_EL2_I (1ULL << 12)
#define SCTLR_EL2_WXN (1ULL << 19)
#define SCTLR_EL2_EE (1ULL << 25)
#define SCTLR_EL2_RES1 0x30C50830ULL

#define EL2_MEM_DEVICE 0
#define EL2_MEM_NORMAL 1

typedef struct {
    uint64_t base; /* 2 MiB aligned */
    uint64_t size; /* multiple of 2 MiB */
    int type;      /* EL2_MEM_DEVICE / EL2_MEM_NORMAL */
} el2_mem_region_t;

typedef struct {
    uint64_t *l1;                  /* 512 entries, 1 GiB each */
    uint64_t *l2[EL2_MMU_MAX_L2];  /* 512 entries, 2 MiB each */
    uint32_t nr_l2;
    uint64_t ttbr0;   /* TTBR0_EL2 */
    uint64_t tcr;     /* TCR_EL2 */
    uint64_t mair;    /* MAIR_EL2 */
} el2_mmu_t;

/*
 * Build identity-map tables for the regions (allocated with page_alloc;
 * tables are zeroed here). Regions must be 2 MiB aligned, below 2^39 and
 * must not overlap. pa_range is ID_AA64MMFR0_EL1.PARange. Returns 0, or
 * -1 for a bad region or no memory.
 *
 * Built by the boot CPU with its MMU still off, so the tables go straight
 * to memory; the boot CPU then invalidates its image (tables included)
 * before el2_mmu_enable, so no stale cache line shadows them.
 */
int el2_mmu_build(el2_mmu_t *mmu, const el2_mem_region_t *regions, int n,
                  uint8_t pa_range);

/* The descriptor that maps va, or 0: for tests and debugging. Sets
 * *level to 1 (1 GiB block) or 2 (2 MiB block). */
uint64_t el2_mmu_lookup(const el2_mmu_t *mmu, uint64_t va, int *level);

/* TCR_EL2 for this layout. */
uint64_t el2_mmu_tcr(uint8_t pa_range);

/*
 * Turn the MMU and caches on, on the calling CPU, with mmu's tables.
 * Called with the MMU off. The boot CPU must first invalidate (to the
 * point of coherency) the memory it wrote with the MMU off and will read
 * with it on: .data/.bss, the tables, its stack. A secondary CPU must not
 * invalidate anything (other CPUs' dirty lines are live data); it enters
 * through el2_secondary_entry, which turns the MMU on from an
 * el2_cpu_boot_t the boot CPU cleaned to memory.
 */
void el2_mmu_enable(const el2_mmu_t *mmu);

/* 1 if this CPU's EL2 MMU is on. */
int el2_mmu_is_on(void);

#endif /* QUANTAVIRT_AARCH64_EL2_MMU_H */
