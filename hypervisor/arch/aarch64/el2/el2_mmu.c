/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 stage-1 MMU
 * File: hypervisor/arch/aarch64/el2/el2_mmu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * See el2_mmu.h. 4 KiB granule, T0SZ = 25 (39-bit VA), lookups start at
 * level 1: a 1 GiB-aligned stretch of a region is one level-1 block, the
 * rest is 2 MiB blocks in a level-2 table.
 * ===========================================================================
 */

#include "el2_mmu.h"
#include "../include/aarch64_hw.h"

#define SZ_2M (1ULL << 21)
#define SZ_1G (1ULL << 30)
#define VA_LIMIT (1ULL << EL2_MMU_VA_BITS)

static void zero_page(uint64_t *p) {
    for (int i = 0; i < 512; i++)
        p[i] = 0;
}

static uint64_t block_attrs(int type) {
    uint64_t d = EL2_PTE_BLOCK | EL2_PTE_AP1 | EL2_PTE_AF;
    if (type == EL2_MEM_NORMAL) {
        d |= EL2_PTE_ATTRIDX(EL2_MAIR_IDX_NORMAL) | EL2_PTE_SH_INNER;
    } else {
        d |= EL2_PTE_ATTRIDX(EL2_MAIR_IDX_DEVICE) | EL2_PTE_XN;
    }
    return d;
}

uint64_t el2_mmu_tcr(uint8_t pa_range) {
    uint64_t ps = pa_range > 5 ? 5 : pa_range; /* at most 48-bit output */
    return (64 - EL2_MMU_VA_BITS)              /* T0SZ */
           | (1ULL << 8)                       /* IRGN0: WB RA WA */
           | (1ULL << 10)                      /* ORGN0: WB RA WA */
           | (3ULL << 12)                      /* SH0: inner shareable */
           | (0ULL << 14)                      /* TG0: 4 KiB */
           | (ps << 16)                        /* PS */
           | (1ULL << 23) | (1ULL << 31);      /* RES1 */
}

static uint64_t *l2_for(el2_mmu_t *mmu, uint32_t l1i) {
    uint64_t e = mmu->l1[l1i];

    if ((e & 3) == EL2_PTE_TABLE) {
        return (uint64_t *)(uintptr_t)(e & EL2_PTE_ADDR_MASK);
    }
    if (e != 0 || mmu->nr_l2 == EL2_MMU_MAX_L2) {
        return NULL; /* already a 1 GiB block (overlap), or out of tables */
    }
    uint64_t *t = page_alloc();
    if (!t) {
        return NULL;
    }
    zero_page(t);
    mmu->l2[mmu->nr_l2++] = t;
    mmu->l1[l1i] = virt_to_phys_impl(t) | EL2_PTE_TABLE;
    return t;
}

int el2_mmu_build(el2_mmu_t *mmu, const el2_mem_region_t *regions, int n,
                  uint8_t pa_range) {
    if (!mmu || (!regions && n) || n < 0) {
        return -1;
    }
    for (uint32_t i = 0; i < EL2_MMU_MAX_L2; i++) {
        mmu->l2[i] = NULL;
    }
    mmu->nr_l2 = 0;
    mmu->l1 = page_alloc();
    if (!mmu->l1) {
        return -1;
    }
    zero_page(mmu->l1);

    for (int r = 0; r < n; r++) {
        uint64_t va = regions[r].base, end = regions[r].base + regions[r].size;
        uint64_t attrs = block_attrs(regions[r].type);

        if ((va | regions[r].size) & (SZ_2M - 1) || end <= va || end > VA_LIMIT ||
            (regions[r].type != EL2_MEM_NORMAL && regions[r].type != EL2_MEM_DEVICE)) {
            return -1;
        }
        while (va < end) {
            uint32_t l1i = (uint32_t)(va >> 30);
            if ((va & (SZ_1G - 1)) == 0 && end - va >= SZ_1G) {
                if (mmu->l1[l1i] != 0) {
                    return -1; /* overlap */
                }
                mmu->l1[l1i] = va | attrs;
                va += SZ_1G;
                continue;
            }
            uint64_t *l2 = l2_for(mmu, l1i);
            if (!l2) {
                return -1;
            }
            uint32_t l2i = (uint32_t)((va >> 21) & 511);
            if (l2[l2i] != 0) {
                return -1; /* overlap */
            }
            l2[l2i] = va | attrs;
            va += SZ_2M;
        }
    }

    mmu->ttbr0 = virt_to_phys_impl(mmu->l1);
    mmu->tcr = el2_mmu_tcr(pa_range);
    mmu->mair = EL2_MAIR_VALUE;

    return 0;
}

uint64_t el2_mmu_lookup(const el2_mmu_t *mmu, uint64_t va, int *level) {
    if (!mmu || !mmu->l1 || va >= VA_LIMIT) {
        return 0;
    }
    uint64_t e = mmu->l1[va >> 30];
    if ((e & 3) == EL2_PTE_BLOCK) {
        if (level)
            *level = 1;
        return e;
    }
    if ((e & 3) != EL2_PTE_TABLE) {
        return 0;
    }
    const uint64_t *l2 = (const uint64_t *)(uintptr_t)(e & EL2_PTE_ADDR_MASK);
    e = l2[(va >> 21) & 511];
    if ((e & 3) != EL2_PTE_BLOCK) {
        return 0;
    }
    if (level)
        *level = 2;
    return e;
}

void el2_mmu_enable(const el2_mmu_t *mmu) {
    write_sysreg(mair_el2, mmu->mair);
    write_sysreg(tcr_el2, mmu->tcr);
    write_sysreg(ttbr0_el2, mmu->ttbr0);
    isb();

    /* Nothing from before (firmware, a previous boot) may linger. */
    hw_tlbi(alle2);
    dsb(ish);
    icache_inval_all();

    uint64_t sctlr = read_sysreg(sctlr_el2);
    sctlr |= SCTLR_EL2_RES1 | SCTLR_EL2_M | SCTLR_EL2_C | SCTLR_EL2_I | SCTLR_EL2_SA;
    sctlr &= ~(SCTLR_EL2_A | SCTLR_EL2_WXN | SCTLR_EL2_EE);
    write_sysreg(sctlr_el2, sctlr);
    isb();
}

int el2_mmu_is_on(void) { return (read_sysreg(sctlr_el2) & SCTLR_EL2_M) ? 1 : 0; }
