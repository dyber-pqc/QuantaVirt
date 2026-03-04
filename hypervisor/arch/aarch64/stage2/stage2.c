/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Stage 2 Translation Implementation
 * File: hypervisor/arch/aarch64/stage2/stage2.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Stage 2 page table management for guest physical memory virtualization.
 * ===========================================================================
 */

#include "stage2.h"

/* Freestanding type definitions */
#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef _SIZE_T_DEFINED
#define _SIZE_T_DEFINED
typedef unsigned long size_t;
#endif

/* Freestanding type definitions */
#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;

/* ===========================================================================
 * System Register Access
 * ===========================================================================
 */

#define read_sysreg(reg)                                                       \
    ({                                                                         \
        uint64_t __val;                                                        \
        __asm__ volatile("mrs %0, " #reg : "=r"(__val));                       \
        __val;                                                                 \
    })

#define write_sysreg(reg, val)                                                 \
    do {                                                                       \
        uint64_t __val = (val);                                                \
        __asm__ volatile("msr " #reg ", %0" : : "r"(__val));                   \
    } while (0)

#define isb() __asm__ volatile("isb" ::: "memory")
#define dsb(opt) __asm__ volatile("dsb " #opt ::: "memory")

/* ===========================================================================
 * Memory Allocation
 * ===========================================================================
 */

static inline void *alloc_page(void) {
    extern void *page_alloc(void);
    void *p = page_alloc();
    if (p) {
        uint8_t *ptr = p;
        for (uint32_t i = 0; i < PAGE_SIZE_4K; i++) {
            ptr[i] = 0;
        }
    }
    return p;
}

static inline void free_page(void *page) {
    extern void page_free(void *page);
    page_free(page);
}

static inline uint64_t virt_to_phys(void *virt) {
    extern uint64_t virt_to_phys_impl(void *virt);
    return virt_to_phys_impl(virt);
}

static inline void *phys_to_virt(uint64_t phys) {
    extern void *phys_to_virt_impl(uint64_t phys);
    return phys_to_virt_impl(phys);
}

/* ===========================================================================
 * VTCR/VTTBR Configuration
 * ===========================================================================
 */

uint64_t s2_make_vtcr(uint8_t ipa_bits, uint8_t granule) {
    (void)granule;  /* TODO: support other granule sizes */
    uint64_t vtcr = 0;

    /* T0SZ = 64 - ipa_bits */
    uint8_t t0sz = 64 - ipa_bits;
    vtcr |= t0sz;

    /* Starting level based on IPA size (4KB granule) */
    uint8_t sl0;
    if (ipa_bits <= 39) {
        sl0 = VTCR_SL0_L1; /* Start at L1 */
    } else {
        sl0 = VTCR_SL0_L0; /* Start at L0 */
    }
    vtcr |= ((uint64_t)sl0 << 6);

    /* Inner cacheability: Write-back, read/write allocate */
    vtcr |= (1ULL << 8); /* IRGN0 */

    /* Outer cacheability: Write-back, read/write allocate */
    vtcr |= (1ULL << 10); /* ORGN0 */

    /* Shareability: Inner shareable */
    vtcr |= (3ULL << 12); /* SH0 */

    /* Granule size (4KB) */
    vtcr |= (0ULL << 14); /* TG0 = 4KB */

    /* Physical address size */
    uint8_t ps;
    if (ipa_bits <= 32)
        ps = 0;
    else if (ipa_bits <= 36)
        ps = 1;
    else if (ipa_bits <= 40)
        ps = 2;
    else if (ipa_bits <= 42)
        ps = 3;
    else if (ipa_bits <= 44)
        ps = 4;
    else if (ipa_bits <= 48)
        ps = 5;
    else
        ps = 6; /* 52-bit */
    vtcr |= ((uint64_t)ps << 16);

    /* Reserved bit (must be 1) */
    vtcr |= (1ULL << 31);

    return vtcr;
}

uint64_t s2_make_vttbr(uint64_t root_pa, uint16_t vmid) {
    uint64_t vttbr = 0;

    /* Base address (4KB aligned) */
    vttbr |= (root_pa & 0x0000FFFFFFFFFFFF);

    /* VMID */
    vttbr |= ((uint64_t)vmid << 48);

    return vttbr;
}

/* ===========================================================================
 * Context Management
 * ===========================================================================
 */

int s2_init(s2_context_t *ctx, uint16_t vmid, uint8_t ipa_bits) {
    if (!ctx || ipa_bits < 32 || ipa_bits > 48) {
        return -1;
    }

    /* Zero context */
    uint8_t *p = (uint8_t *)ctx;
    for (size_t i = 0; i < sizeof(s2_context_t); i++) {
        p[i] = 0;
    }

    ctx->vmid = vmid;
    ctx->ipa_bits = ipa_bits;
    ctx->granule = 0; /* 4KB */

    /* Determine starting level */
    if (ipa_bits <= 39) {
        ctx->start_level = S2_LEVEL_1;
    } else {
        ctx->start_level = S2_LEVEL_0;
    }

    /* Allocate root page table */
    ctx->root = alloc_page();
    if (!ctx->root) {
        return -1;
    }
    ctx->root_pa = virt_to_phys(ctx->root);
    ctx->tables_allocated = 1;

    /* Build VTCR and VTTBR */
    ctx->vtcr_el2 = s2_make_vtcr(ipa_bits, ctx->granule);
    ctx->vttbr_el2 = s2_make_vttbr(ctx->root_pa, vmid);

    return 0;
}

static void s2_free_table_recursive(s2_desc_t *table, int level,
                                    int max_level) {
    if (level >= max_level) {
        return;
    }

    for (int i = 0; i < S2_ENTRIES_PER_TABLE; i++) {
        s2_desc_t desc = table[i];

        if ((desc & S2_DESC_TYPE_MASK) == S2_DESC_TABLE) {
            /* Recurse into subtable */
            uint64_t subtable_pa = desc & S2_TABLE_ADDR_MASK;
            s2_desc_t *subtable = phys_to_virt(subtable_pa);
            s2_free_table_recursive(subtable, level + 1, max_level);
            free_page(subtable);
        }
    }
}

void s2_destroy(s2_context_t *ctx) {
    if (!ctx || !ctx->root) {
        return;
    }

    /* Free all page tables recursively */
    s2_free_table_recursive((s2_desc_t *)ctx->root, ctx->start_level,
                            S2_LEVEL_3);
    free_page(ctx->root);

    ctx->root = NULL;
    ctx->root_pa = 0;
}

void s2_reset(s2_context_t *ctx) {
    if (!ctx)
        return;

    uint16_t vmid = ctx->vmid;
    uint8_t ipa_bits = ctx->ipa_bits;

    s2_destroy(ctx);
    s2_init(ctx, vmid, ipa_bits);
}

/* ===========================================================================
 * Page Table Walking
 * ===========================================================================
 */

int s2_walk(s2_context_t *ctx, uint64_t ipa, s2_desc_t **pte, int *level) {
    if (!ctx || !ctx->root || !pte || !level) {
        return -1;
    }

    s2_desc_t *table = (s2_desc_t *)ctx->root;
    int lvl = ctx->start_level;

    while (lvl <= S2_LEVEL_3) {
        int idx;

        switch (lvl) {
        case S2_LEVEL_0:
            idx = S2_L0_INDEX(ipa);
            break;
        case S2_LEVEL_1:
            idx = S2_L1_INDEX(ipa);
            break;
        case S2_LEVEL_2:
            idx = S2_L2_INDEX(ipa);
            break;
        case S2_LEVEL_3:
            idx = S2_L3_INDEX(ipa);
            break;
        default:
            return -1;
        }

        s2_desc_t desc = table[idx];
        uint64_t type = desc & S2_DESC_TYPE_MASK;

        if (type == S2_DESC_INVALID) {
            /* Entry not present */
            *pte = &table[idx];
            *level = lvl;
            return 0;
        }

        if (lvl == S2_LEVEL_3) {
            /* Must be a page at L3 */
            *pte = &table[idx];
            *level = lvl;
            return 0;
        }

        if (type == S2_DESC_BLOCK) {
            /* Block mapping (L1 or L2) */
            *pte = &table[idx];
            *level = lvl;
            return 0;
        }

        /* Table descriptor - descend */
        uint64_t next_pa = desc & S2_TABLE_ADDR_MASK;
        table = phys_to_virt(next_pa);
        lvl++;
    }

    return -1;
}

/* ===========================================================================
 * Memory Mapping
 * ===========================================================================
 */

static s2_desc_t *s2_get_or_create_table(s2_context_t *ctx, s2_desc_t *entry) {
    s2_desc_t desc = *entry;

    if ((desc & S2_DESC_TYPE_MASK) == S2_DESC_TABLE) {
        /* Table already exists */
        uint64_t table_pa = desc & S2_TABLE_ADDR_MASK;
        return phys_to_virt(table_pa);
    }

    /* Allocate new table */
    void *new_table = alloc_page();
    if (!new_table) {
        return NULL;
    }

    ctx->tables_allocated++;

    uint64_t new_pa = virt_to_phys(new_table);
    *entry = new_pa | S2_DESC_TABLE;

    dsb(ish);

    return new_table;
}

int s2_map_page(s2_context_t *ctx, uint64_t ipa, uint64_t pa, uint64_t attrs) {
    if (!ctx || !ctx->root) {
        return -1;
    }

    /* Ensure alignment */
    ipa &= ~(PAGE_SIZE_4K - 1);
    pa &= ~(PAGE_SIZE_4K - 1);

    s2_desc_t *table = (s2_desc_t *)ctx->root;
    int lvl = ctx->start_level;

    /* Walk to L3, creating tables as needed */
    while (lvl < S2_LEVEL_3) {
        int idx;

        switch (lvl) {
        case S2_LEVEL_0:
            idx = S2_L0_INDEX(ipa);
            break;
        case S2_LEVEL_1:
            idx = S2_L1_INDEX(ipa);
            break;
        case S2_LEVEL_2:
            idx = S2_L2_INDEX(ipa);
            break;
        default:
            return -1;
        }

        s2_desc_t desc = table[idx];

        if ((desc & S2_DESC_TYPE_MASK) == S2_DESC_BLOCK) {
            /* Need to split block - not implemented in simple version */
            return -1;
        }

        table = s2_get_or_create_table(ctx, &table[idx]);
        if (!table) {
            return -1;
        }

        lvl++;
    }

    /* Create L3 page entry */
    int idx = S2_L3_INDEX(ipa);
    table[idx] = pa | attrs | S2_DESC_PAGE;

    dsb(ish);
    ctx->pages_mapped++;

    return 0;
}

int s2_map_block_2m(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                    uint64_t attrs) {
    if (!ctx || !ctx->root) {
        return -1;
    }

    /* Ensure 2MB alignment */
    ipa &= ~(PAGE_SIZE_2M - 1);
    pa &= ~(PAGE_SIZE_2M - 1);

    s2_desc_t *table = (s2_desc_t *)ctx->root;
    int lvl = ctx->start_level;

    /* Walk to L2 */
    while (lvl < S2_LEVEL_2) {
        int idx;

        switch (lvl) {
        case S2_LEVEL_0:
            idx = S2_L0_INDEX(ipa);
            break;
        case S2_LEVEL_1:
            idx = S2_L1_INDEX(ipa);
            break;
        default:
            return -1;
        }

        table = s2_get_or_create_table(ctx, &table[idx]);
        if (!table) {
            return -1;
        }

        lvl++;
    }

    /* Create L2 block entry */
    int idx = S2_L2_INDEX(ipa);
    table[idx] = pa | attrs | S2_DESC_BLOCK;

    dsb(ish);
    ctx->pages_mapped += 512; /* 512 4KB pages */

    return 0;
}

int s2_map_block_1g(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                    uint64_t attrs) {
    if (!ctx || !ctx->root) {
        return -1;
    }

    /* Ensure 1GB alignment */
    ipa &= ~(PAGE_SIZE_1G - 1);
    pa &= ~(PAGE_SIZE_1G - 1);

    s2_desc_t *table = (s2_desc_t *)ctx->root;
    int lvl = ctx->start_level;

    /* Walk to L1 */
    while (lvl < S2_LEVEL_1) {
        int idx = S2_L0_INDEX(ipa);

        table = s2_get_or_create_table(ctx, &table[idx]);
        if (!table) {
            return -1;
        }

        lvl++;
    }

    /* Create L1 block entry */
    int idx = S2_L1_INDEX(ipa);
    table[idx] = pa | attrs | S2_DESC_BLOCK;

    dsb(ish);
    ctx->pages_mapped += 512 * 512; /* 262144 4KB pages */

    return 0;
}

int s2_map_range(s2_context_t *ctx, uint64_t ipa, uint64_t pa, uint64_t size,
                 uint64_t attrs) {
    if (!ctx || size == 0) {
        return -1;
    }

    uint64_t end = ipa + size;

    while (ipa < end) {
        uint64_t remaining = end - ipa;

        /* Try 1GB blocks */
        if ((ipa & (PAGE_SIZE_1G - 1)) == 0 && (pa & (PAGE_SIZE_1G - 1)) == 0 &&
            remaining >= PAGE_SIZE_1G) {
            if (s2_map_block_1g(ctx, ipa, pa, attrs) < 0) {
                return -1;
            }
            ipa += PAGE_SIZE_1G;
            pa += PAGE_SIZE_1G;
            continue;
        }

        /* Try 2MB blocks */
        if ((ipa & (PAGE_SIZE_2M - 1)) == 0 && (pa & (PAGE_SIZE_2M - 1)) == 0 &&
            remaining >= PAGE_SIZE_2M) {
            if (s2_map_block_2m(ctx, ipa, pa, attrs) < 0) {
                return -1;
            }
            ipa += PAGE_SIZE_2M;
            pa += PAGE_SIZE_2M;
            continue;
        }

        /* Fall back to 4KB pages */
        if (s2_map_page(ctx, ipa, pa, attrs) < 0) {
            return -1;
        }
        ipa += PAGE_SIZE_4K;
        pa += PAGE_SIZE_4K;
    }

    return 0;
}

int s2_map_region(s2_context_t *ctx, const s2_region_t *region) {
    if (!ctx || !region) {
        return -1;
    }

    uint64_t attrs = region->attrs;
    if (region->is_device) {
        attrs = S2_DEVICE_MEMORY;
    }

    return s2_map_range(ctx, region->ipa_start, region->pa_start, region->size,
                        attrs);
}

/* ===========================================================================
 * Unmapping
 * ===========================================================================
 */

int s2_unmap_page(s2_context_t *ctx, uint64_t ipa) {
    s2_desc_t *pte;
    int level;

    if (s2_walk(ctx, ipa, &pte, &level) < 0) {
        return -1;
    }

    if ((*pte & S2_DESC_TYPE_MASK) == S2_DESC_INVALID) {
        return 0; /* Already unmapped */
    }

    *pte = 0;
    dsb(ish);

    /* Invalidate TLB */
    s2_tlbi_ipa(ctx, ipa);

    return 0;
}

int s2_unmap_range(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    uint64_t end = ipa + size;

    while (ipa < end) {
        s2_unmap_page(ctx, ipa);
        ipa += PAGE_SIZE_4K;
    }

    return 0;
}

/* ===========================================================================
 * Address Translation
 * ===========================================================================
 */

int s2_translate(s2_context_t *ctx, uint64_t ipa, uint64_t *pa) {
    s2_desc_t *pte;
    int level;

    if (s2_walk(ctx, ipa, &pte, &level) < 0) {
        return -1;
    }

    s2_desc_t desc = *pte;

    if ((desc & S2_DESC_TYPE_MASK) == S2_DESC_INVALID) {
        return -1; /* Not mapped */
    }

    uint64_t base_pa;
    uint64_t offset_mask;

    switch (level) {
    case S2_LEVEL_1:
        base_pa = desc & S2_BLOCK_ADDR_MASK_L1;
        offset_mask = PAGE_SIZE_1G - 1;
        break;
    case S2_LEVEL_2:
        base_pa = desc & S2_BLOCK_ADDR_MASK_L2;
        offset_mask = PAGE_SIZE_2M - 1;
        break;
    case S2_LEVEL_3:
        base_pa = desc & S2_PAGE_ADDR_MASK;
        offset_mask = PAGE_SIZE_4K - 1;
        break;
    default:
        return -1;
    }

    *pa = base_pa | (ipa & offset_mask);
    return 0;
}

/* ===========================================================================
 * TLB Management
 * ===========================================================================
 */

void s2_tlbi_vmid(s2_context_t *ctx) {
    if (!ctx)
        return;

    dsb(ish);

    /* TLBI VMALLS12E1IS - Invalidate all stage 1&2 for VMID */
    __asm__ volatile("tlbi vmalls12e1is" ::: "memory");

    dsb(ish);
    isb();
}

void s2_tlbi_ipa(s2_context_t *ctx, uint64_t ipa) {
    if (!ctx)
        return;

    /* Shift IPA right by 12 bits for TLBI */
    uint64_t ipa_shifted = ipa >> 12;

    dsb(ish);

    /* TLBI IPAS2E1IS - Invalidate IPA for stage 2 */
    __asm__ volatile("tlbi ipas2e1is, %0" ::"r"(ipa_shifted) : "memory");

    dsb(ish);

    /* Also invalidate stage 1 */
    __asm__ volatile("tlbi vmalle1is" ::: "memory");

    dsb(ish);
    isb();
}

void s2_tlbi_ipa_range(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    if (!ctx)
        return;

    /* Invalidate each page */
    uint64_t end = ipa + size;
    for (uint64_t addr = ipa; addr < end; addr += PAGE_SIZE_4K) {
        s2_tlbi_ipa(ctx, addr);
    }
}

/* ===========================================================================
 * Hardware Register Loading
 * ===========================================================================
 */

void s2_load_context(s2_context_t *ctx) {
    if (!ctx)
        return;

    write_sysreg(vtcr_el2, ctx->vtcr_el2);
    write_sysreg(vttbr_el2, ctx->vttbr_el2);

    isb();
}

/* ===========================================================================
 * Permission Changes
 * ===========================================================================
 */

int s2_set_perms(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                 uint64_t attrs) {
    uint64_t end = ipa + size;

    while (ipa < end) {
        s2_desc_t *pte;
        int level;

        if (s2_walk(ctx, ipa, &pte, &level) < 0) {
            return -1;
        }

        if ((*pte & S2_DESC_TYPE_MASK) != S2_DESC_INVALID) {
            /* Update attributes, keep address */
            uint64_t addr_mask;
            switch (level) {
            case S2_LEVEL_1:
                addr_mask = S2_BLOCK_ADDR_MASK_L1;
                break;
            case S2_LEVEL_2:
                addr_mask = S2_BLOCK_ADDR_MASK_L2;
                break;
            case S2_LEVEL_3:
                addr_mask = S2_PAGE_ADDR_MASK;
                break;
            default:
                return -1;
            }

            uint64_t pa = *pte & addr_mask;
            uint64_t type = *pte & S2_DESC_TYPE_MASK;
            *pte = pa | attrs | type;
        }

        ipa += PAGE_SIZE_4K;
    }

    dsb(ish);
    s2_tlbi_ipa_range(ctx, ipa - size, size);

    return 0;
}

int s2_protect(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    /* Make read-only by clearing write permission */
    return s2_set_perms(ctx, ipa, size, S2_NORMAL_RO);
}

int s2_unprotect(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_set_perms(ctx, ipa, size, S2_NORMAL_MEMORY);
}

/* ===========================================================================
 * Fault Handling
 * ===========================================================================
 */

int s2_handle_fault(s2_context_t *ctx, s2_fault_t *fault) {
    if (!ctx || !fault) {
        return -1;
    }

    /* Check fault type */
    uint32_t fsc = fault->fsc & 0x3F;

    switch (fsc) {
    case 0x04: /* Translation fault, level 0 */
    case 0x05: /* Translation fault, level 1 */
    case 0x06: /* Translation fault, level 2 */
    case 0x07: /* Translation fault, level 3 */
        /* Page not mapped - let host handle */
        return 1;

    case 0x09: /* Access flag fault, level 1 */
    case 0x0A: /* Access flag fault, level 2 */
    case 0x0B: /* Access flag fault, level 3 */
        /* Set access flag */
        {
            s2_desc_t *pte;
            int level;

            if (s2_walk(ctx, fault->ipa, &pte, &level) == 0) {
                *pte |= S2_AF;
                dsb(ish);
                return 0; /* Retry */
            }
        }
        return 1;

    case 0x0D: /* Permission fault, level 1 */
    case 0x0E: /* Permission fault, level 2 */
    case 0x0F: /* Permission fault, level 3 */
        /* Permission violation - let host handle */
        return 1;

    default:
        return -1; /* Unknown fault */
    }
}

/* ===========================================================================
 * Dirty Tracking
 * ===========================================================================
 */

int s2_enable_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    /* Write-protect all pages to catch writes */
    return s2_protect(ctx, ipa, size);
}

int s2_disable_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_unprotect(ctx, ipa, size);
}

int s2_get_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                     uint8_t *bitmap) {
    if (!ctx || !bitmap) {
        return -1;
    }

    uint64_t num_pages = size / PAGE_SIZE_4K;

    for (uint64_t i = 0; i < num_pages; i++) {
        uint64_t page_ipa = ipa + i * PAGE_SIZE_4K;
        s2_desc_t *pte;
        int level;

        if (s2_walk(ctx, page_ipa, &pte, &level) < 0) {
            continue;
        }

        /* Check if page has write permission (was made writable = dirty) */
        if ((*pte & S2_AP_MASK) == S2_AP_RW) {
            bitmap[i / 8] |= (1 << (i % 8));
        }
    }

    return 0;
}

int s2_clear_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    /* Re-protect to catch future writes */
    return s2_protect(ctx, ipa, size);
}