/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Stage 2 Translation Implementation
 * File: hypervisor/arch/aarch64/stage2/stage2.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Stage 2 page table management for guest physical memory virtualization.
 *
 * 4 KiB granule only. Tables are reached through virt_to_phys_impl() /
 * phys_to_virt_impl(), so the same code runs in the hypervisor and in the
 * host unit tests (tests/unit/test_aarch64_stage2.c).
 *
 * Rules every mapping change follows:
 *  - A valid entry is never overwritten in place: it is cleared, the TLB
 *    entry for it invalidated, then the new entry written
 *    (break-before-make).
 *  - A block is never mapped over a next-level table, and a table is never
 *    created over a block (splitting is not implemented): those calls fail.
 *  - Unmapping or changing permissions on part of a block fails rather than
 *    changing the whole block.
 * ===========================================================================
 */

#include "stage2.h"
#include "../include/aarch64_hw.h"

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

static void *alloc_table(void) {
    uint8_t *p = page_alloc();
    if (p) {
        for (uint32_t i = 0; i < PAGE_SIZE_4K; i++) {
            p[i] = 0;
        }
    }
    return p;
}

static inline uint32_t s2_index(uint64_t ipa, int level) {
    return (uint32_t)((ipa >> (PAGE_SHIFT_4K + 9 * (3 - level))) & 0x1FF);
}

static inline uint64_t s2_level_size(int level) {
    return 1ULL << (PAGE_SHIFT_4K + 9 * (3 - level));
}

static inline uint64_t s2_leaf_addr(s2_desc_t desc, int level) {
    return desc & S2_PAGE_ADDR_MASK & ~(s2_level_size(level) - 1);
}

static inline int desc_valid(s2_desc_t desc) {
    return (desc & 1) != 0;
}

/* A table descriptor only exists at levels 0-2; at level 3 the same type
 * bits mean "page". */
static inline int desc_is_table(s2_desc_t desc, int level) {
    return level < S2_LEVEL_3 && (desc & S2_DESC_TYPE_MASK) == S2_DESC_TABLE;
}

static inline int ipa_in_range(const s2_context_t *ctx, uint64_t ipa) {
    return ctx->ipa_bits >= 64 || (ipa >> ctx->ipa_bits) == 0;
}

/* ===========================================================================
 * VTCR/VTTBR Configuration
 * ===========================================================================
 */

uint64_t s2_make_vtcr(uint8_t ipa_bits, uint8_t granule) {
    (void)granule; /* only the 4 KiB granule is implemented */
    uint64_t vtcr = 0;

    /* T0SZ = 64 - ipa_bits */
    vtcr |= (uint64_t)(64 - ipa_bits);

    /* Starting level (4 KiB granule): L1 covers up to 39 bits of IPA. */
    uint8_t sl0 = (ipa_bits <= 39) ? VTCR_SL0_L1 : VTCR_SL0_L0;
    vtcr |= ((uint64_t)sl0 << 6);

    vtcr |= (1ULL << 8);  /* IRGN0: write-back, read/write allocate */
    vtcr |= (1ULL << 10); /* ORGN0: write-back, read/write allocate */
    vtcr |= (3ULL << 12); /* SH0: inner shareable */
    vtcr |= (0ULL << 14); /* TG0: 4 KiB */

    /* Output (physical) address size: at least the IPA size. */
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

    vtcr |= (1ULL << 31); /* RES1 */

    return vtcr;
}

uint64_t s2_make_vttbr(uint64_t root_pa, uint16_t vmid) {
    return (root_pa & 0x0000FFFFFFFFFFFEULL) | ((uint64_t)vmid << 48);
}

/* ===========================================================================
 * Context Management
 * ===========================================================================
 */

int s2_init(s2_context_t *ctx, uint16_t vmid, uint8_t ipa_bits) {
    if (!ctx || ipa_bits < 32 || ipa_bits > 48) {
        return -1;
    }

    uint8_t *p = (uint8_t *)ctx;
    for (size_t i = 0; i < sizeof(s2_context_t); i++) {
        p[i] = 0;
    }

    ctx->vmid = vmid;
    ctx->ipa_bits = ipa_bits;
    ctx->granule = 0; /* 4 KiB */
    ctx->start_level = (ipa_bits <= 39) ? S2_LEVEL_1 : S2_LEVEL_0;

    ctx->root = alloc_table();
    if (!ctx->root) {
        return -1;
    }
    ctx->root_pa = virt_to_phys_impl(ctx->root);
    ctx->tables_allocated = 1;

    ctx->vtcr_el2 = s2_make_vtcr(ipa_bits, ctx->granule);
    ctx->vttbr_el2 = s2_make_vttbr(ctx->root_pa, vmid);

    return 0;
}

static void s2_free_table_recursive(s2_desc_t *table, int level) {
    if (level >= S2_LEVEL_3) {
        return;
    }

    for (int i = 0; i < S2_ENTRIES_PER_TABLE; i++) {
        if (desc_is_table(table[i], level)) {
            s2_desc_t *sub = phys_to_virt_impl(table[i] & S2_TABLE_ADDR_MASK);
            s2_free_table_recursive(sub, level + 1);
            page_free(sub);
        }
    }
}

void s2_destroy(s2_context_t *ctx) {
    if (!ctx || !ctx->root) {
        return;
    }

    s2_free_table_recursive((s2_desc_t *)ctx->root, ctx->start_level);
    page_free(ctx->root);

    ctx->root = NULL;
    ctx->root_pa = 0;
}

void s2_reset(s2_context_t *ctx) {
    if (!ctx)
        return;

    uint16_t vmid = ctx->vmid;
    uint8_t ipa_bits = ctx->ipa_bits;

    s2_destroy(ctx);
    s2_tlbi_vmid(ctx);
    s2_init(ctx, vmid, ipa_bits);
}

/* ===========================================================================
 * Page Table Walking
 * ===========================================================================
 */

/*
 * Walk to the entry that maps ipa: a block, a page, or the invalid entry
 * where the walk stopped. *level is that entry's level. Returns -1 only
 * for bad arguments or an IPA outside the context's IPA size.
 */
int s2_walk(s2_context_t *ctx, uint64_t ipa, s2_desc_t **pte, int *level) {
    if (!ctx || !ctx->root || !pte || !level || !ipa_in_range(ctx, ipa)) {
        return -1;
    }

    s2_desc_t *table = (s2_desc_t *)ctx->root;

    for (int lvl = ctx->start_level; lvl <= S2_LEVEL_3; lvl++) {
        s2_desc_t *entry = &table[s2_index(ipa, lvl)];

        if (!desc_is_table(*entry, lvl)) {
            *pte = entry;
            *level = lvl;
            return 0;
        }

        table = phys_to_virt_impl(*entry & S2_TABLE_ADDR_MASK);
    }

    return -1; /* not reached */
}

uint32_t s2_check_access(s2_context_t *ctx, uint64_t ipa, int access,
                         uint64_t *pa) {
    s2_desc_t *pte;
    int level;

    if (s2_walk(ctx, ipa, &pte, &level) < 0) {
        return S2_FSC_TRANS(0);
    }

    s2_desc_t desc = *pte;

    /* Invalid, or a block where blocks are not allowed (level 0; at
     * level 3 type 0b01 is reserved and also faults). */
    if (!desc_valid(desc) ||
        ((desc & S2_DESC_TYPE_MASK) == S2_DESC_BLOCK &&
         (level == S2_LEVEL_0 || level == S2_LEVEL_3))) {
        return S2_FSC_TRANS(level);
    }

    if (!(desc & S2_AF)) {
        return S2_FSC_ACCESS(level);
    }

    uint64_t ap = desc & S2_AP_MASK;
    uint64_t xn = desc & S2_XN_MASK;
    int ok;

    switch (access) {
    case S2_ACCESS_WRITE:
        ok = (ap & S2_AP_WO) != 0;
        break;
    case S2_ACCESS_EXEC:
        /* EL1 fetch: needs read permission and XN 0b00 or 0b11. */
        ok = (ap & S2_AP_RO) != 0 && (xn == S2_XN_EXEC || xn == S2_XN_EL1_ONLY);
        break;
    default:
        ok = (ap & S2_AP_RO) != 0;
        break;
    }

    if (!ok) {
        return S2_FSC_PERM(level);
    }

    if (pa) {
        *pa = s2_leaf_addr(desc, level) | (ipa & (s2_level_size(level) - 1));
    }
    return S2_FSC_NONE;
}

/* ===========================================================================
 * Memory Mapping
 * ===========================================================================
 */

/* Next-level table under entry, allocating it if the entry is invalid.
 * NULL if the entry is a block (would need a split) or allocation fails. */
static s2_desc_t *s2_get_or_create_table(s2_context_t *ctx, s2_desc_t *entry,
                                         int level) {
    if (desc_is_table(*entry, level)) {
        return phys_to_virt_impl(*entry & S2_TABLE_ADDR_MASK);
    }

    if (desc_valid(*entry)) {
        return NULL; /* a block: splitting is not implemented */
    }

    s2_desc_t *table = alloc_table();
    if (!table) {
        return NULL;
    }

    ctx->tables_allocated++;

    dsb(ishst); /* zeroed table visible before it is linked in */
    *entry = virt_to_phys_impl(table) | S2_DESC_TABLE;
    dsb(ishst);

    return table;
}

/* Walk to the table at target_level for ipa, creating tables on the way. */
static s2_desc_t *s2_table_at(s2_context_t *ctx, uint64_t ipa,
                              int target_level) {
    s2_desc_t *table = (s2_desc_t *)ctx->root;

    for (int lvl = ctx->start_level; lvl < target_level; lvl++) {
        table = s2_get_or_create_table(ctx, &table[s2_index(ipa, lvl)], lvl);
        if (!table) {
            return NULL;
        }
    }
    return table;
}

/* Install a leaf, break-before-make if the entry was valid. */
static void s2_set_leaf(s2_context_t *ctx, s2_desc_t *pte, uint64_t ipa,
                        s2_desc_t desc) {
    if (desc_valid(*pte)) {
        *pte = 0;
        s2_tlbi_ipa(ctx, ipa);
    }
    *pte = desc;
    dsb(ishst);
}

static int s2_map_leaf(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                       uint64_t attrs, int level) {
    uint64_t size = s2_level_size(level);

    if (!ctx || !ctx->root || ((ipa | pa) & (size - 1)) ||
        !ipa_in_range(ctx, ipa + size - 1) || level < ctx->start_level ||
        level < S2_LEVEL_1 /* no level-0 blocks with a 4 KiB granule */) {
        return -1;
    }

    s2_desc_t *table = s2_table_at(ctx, ipa, level);
    if (!table) {
        return -1;
    }

    s2_desc_t *pte = &table[s2_index(ipa, level)];

    if (desc_is_table(*pte, level)) {
        return -1; /* never map a block over a next-level table */
    }

    int was_valid = desc_valid(*pte);
    s2_desc_t type = (level == S2_LEVEL_3) ? S2_DESC_PAGE : S2_DESC_BLOCK;

    s2_set_leaf(ctx, pte, ipa,
                (pa & S2_PAGE_ADDR_MASK) | (attrs & S2_ATTR_MASK) | type);

    if (!was_valid) {
        ctx->pages_mapped += size >> PAGE_SHIFT_4K;
    }
    return 0;
}

int s2_map_page(s2_context_t *ctx, uint64_t ipa, uint64_t pa, uint64_t attrs) {
    return s2_map_leaf(ctx, ipa, pa, attrs, S2_LEVEL_3);
}

int s2_map_block_2m(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                    uint64_t attrs) {
    return s2_map_leaf(ctx, ipa, pa, attrs, S2_LEVEL_2);
}

int s2_map_block_1g(s2_context_t *ctx, uint64_t ipa, uint64_t pa,
                    uint64_t attrs) {
    return s2_map_leaf(ctx, ipa, pa, attrs, S2_LEVEL_1);
}

/*
 * Map [ipa, ipa+size) to [pa, pa+size) with the largest blocks alignment
 * allows. ipa, pa and size must be 4 KiB aligned. On failure the part
 * already mapped stays mapped.
 */
int s2_map_range(s2_context_t *ctx, uint64_t ipa, uint64_t pa, uint64_t size,
                 uint64_t attrs) {
    if (!ctx || size == 0 || ((ipa | pa | size) & (PAGE_SIZE_4K - 1)) ||
        ipa + size < ipa) {
        return -1;
    }

    uint64_t end = ipa + size;

    while (ipa < end) {
        uint64_t remaining = end - ipa;
        uint64_t step;
        int rc;

        if (((ipa | pa) & (PAGE_SIZE_1G - 1)) == 0 && remaining >= PAGE_SIZE_1G) {
            step = PAGE_SIZE_1G;
            rc = s2_map_block_1g(ctx, ipa, pa, attrs);
        } else if (((ipa | pa) & (PAGE_SIZE_2M - 1)) == 0 &&
                   remaining >= PAGE_SIZE_2M) {
            step = PAGE_SIZE_2M;
            rc = s2_map_block_2m(ctx, ipa, pa, attrs);
        } else {
            step = PAGE_SIZE_4K;
            rc = s2_map_page(ctx, ipa, pa, attrs);
        }

        if (rc < 0) {
            return -1;
        }
        ipa += step;
        pa += step;
    }

    return 0;
}

int s2_map_region(s2_context_t *ctx, const s2_region_t *region) {
    if (!ctx || !region) {
        return -1;
    }

    uint64_t attrs = region->is_device ? S2_DEVICE_MEMORY : region->attrs;

    return s2_map_range(ctx, region->ipa_start, region->pa_start, region->size,
                        attrs);
}

/* ===========================================================================
 * Unmapping
 * ===========================================================================
 */

/* Unmap the 4 KiB page at ipa. Fails if ipa is inside a block mapping. */
int s2_unmap_page(s2_context_t *ctx, uint64_t ipa) {
    s2_desc_t *pte;
    int level;

    if (s2_walk(ctx, ipa, &pte, &level) < 0) {
        return -1;
    }

    if (!desc_valid(*pte)) {
        return 0; /* already unmapped */
    }

    if (level != S2_LEVEL_3) {
        return -1; /* part of a block: use s2_unmap_range on the block */
    }

    *pte = 0;
    s2_tlbi_ipa(ctx, ipa & ~(PAGE_SIZE_4K - 1));
    if (ctx->pages_mapped)
        ctx->pages_mapped--;

    return 0;
}

/*
 * Unmap [ipa, ipa+size). Blocks wholly inside the range are removed; a
 * block only partly inside it makes the call fail at that point.
 */
int s2_unmap_range(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    if (!ctx || ((ipa | size) & (PAGE_SIZE_4K - 1)) || ipa + size < ipa) {
        return -1;
    }

    uint64_t end = ipa + size;

    while (ipa < end) {
        s2_desc_t *pte;
        int level;

        if (s2_walk(ctx, ipa, &pte, &level) < 0) {
            return -1;
        }

        uint64_t lsize = s2_level_size(level);
        uint64_t base = ipa & ~(lsize - 1);

        if (desc_valid(*pte)) {
            if (base != ipa || end - ipa < lsize) {
                return -1; /* partial block */
            }
            *pte = 0;
            s2_tlbi_ipa(ctx, ipa);
            ctx->pages_mapped -= (ctx->pages_mapped >= (lsize >> 12))
                                     ? (lsize >> 12)
                                     : ctx->pages_mapped;
        }

        /* Skip the rest of whatever the walk stopped at. */
        uint64_t next = base + lsize;
        if (next <= ipa) {
            break; /* wrapped */
        }
        ipa = next;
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

    if (!pa || s2_walk(ctx, ipa, &pte, &level) < 0) {
        return -1;
    }

    s2_desc_t desc = *pte;

    if (!desc_valid(desc) || level == S2_LEVEL_0 ||
        (level == S2_LEVEL_3 && (desc & S2_DESC_TYPE_MASK) != S2_DESC_PAGE)) {
        return -1;
    }

    *pa = s2_leaf_addr(desc, level) | (ipa & (s2_level_size(level) - 1));
    return 0;
}

/* ===========================================================================
 * TLB Management
 *
 * TLBI by VMID/IPA acts on the VMID in VTTBR_EL2, so the context's VTTBR
 * is loaded for the invalidation if a different one is live.
 * ===========================================================================
 */

static uint64_t s2_tlb_enter(s2_context_t *ctx) {
    uint64_t old = read_sysreg(vttbr_el2);
    if (old != ctx->vttbr_el2) {
        write_sysreg(vttbr_el2, ctx->vttbr_el2);
        isb();
    }
    return old;
}

static void s2_tlb_exit(s2_context_t *ctx, uint64_t old) {
    if (old != ctx->vttbr_el2) {
        write_sysreg(vttbr_el2, old);
        isb();
    }
}

void s2_tlbi_vmid(s2_context_t *ctx) {
    if (!ctx)
        return;

    uint64_t old = s2_tlb_enter(ctx);
    dsb(ishst);
    hw_tlbi(vmalls12e1is);
    dsb(ish);
    isb();
    s2_tlb_exit(ctx, old);
}

void s2_tlbi_ipa(s2_context_t *ctx, uint64_t ipa) {
    if (!ctx)
        return;

    uint64_t old = s2_tlb_enter(ctx);
    dsb(ishst);
    hw_tlbi_arg(ipas2e1is, ipa >> 12);
    dsb(ish);
    /* Combined stage 1+2 entries are not tagged by IPA. */
    hw_tlbi(vmalle1is);
    dsb(ish);
    isb();
    s2_tlb_exit(ctx, old);
}

void s2_tlbi_ipa_range(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    if (!ctx)
        return;

    /* Past 512 pages one VMID-wide invalidation is cheaper. */
    if (size > 512 * PAGE_SIZE_4K) {
        s2_tlbi_vmid(ctx);
        return;
    }

    for (uint64_t addr = ipa; addr < ipa + size; addr += PAGE_SIZE_4K) {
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

/*
 * For every valid leaf in [ipa, ipa+size): desc = (desc & ~clear) | set,
 * keeping the output address and type. Fails on a block only partly in
 * the range.
 */
static int s2_update_leaves(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                            uint64_t clear, uint64_t set) {
    if (!ctx || ((ipa | size) & (PAGE_SIZE_4K - 1)) || ipa + size < ipa) {
        return -1;
    }

    clear &= S2_ATTR_MASK;
    set &= S2_ATTR_MASK;

    uint64_t start = ipa;
    uint64_t end = ipa + size;

    while (ipa < end) {
        s2_desc_t *pte;
        int level;

        if (s2_walk(ctx, ipa, &pte, &level) < 0) {
            return -1;
        }

        uint64_t lsize = s2_level_size(level);
        uint64_t base = ipa & ~(lsize - 1);

        if (desc_valid(*pte)) {
            if (base != ipa || end - ipa < lsize) {
                return -1;
            }
            *pte = (*pte & ~clear) | set;
        }

        uint64_t next = base + lsize;
        if (next <= ipa) {
            break;
        }
        ipa = next;
    }

    dsb(ishst);
    s2_tlbi_ipa_range(ctx, start, size);
    return 0;
}

/* Replace the attributes of every mapping in the range with attrs. */
int s2_set_perms(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                 uint64_t attrs) {
    return s2_update_leaves(ctx, ipa, size, S2_ATTR_MASK, attrs);
}

/* Remove write permission, leaving memory type and the rest alone. */
int s2_protect(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_update_leaves(ctx, ipa, size, S2_AP_WO, 0);
}

/* Grant write permission (keeps read permission as it was). */
int s2_unprotect(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_update_leaves(ctx, ipa, size, 0, S2_AP_WO);
}

/* ===========================================================================
 * Fault Handling
 * ===========================================================================
 */

/*
 * Returns 0 when the fault was fixed here and the guest can retry, 1 when
 * the host must handle it, -1 for a fault status code that is not a
 * stage-2 translation, access-flag or permission fault.
 */
int s2_handle_fault(s2_context_t *ctx, s2_fault_t *fault) {
    if (!ctx || !fault) {
        return -1;
    }

    uint32_t fsc = fault->fsc & 0x3F;

    switch (fsc) {
    case 0x04: /* Translation fault, level 0-3 */
    case 0x05:
    case 0x06:
    case 0x07:
        return 1;

    case 0x08: /* Access flag fault, level 0-3 */
    case 0x09:
    case 0x0A:
    case 0x0B: {
        s2_desc_t *pte;
        int level;

        if (s2_walk(ctx, fault->ipa, &pte, &level) == 0 && desc_valid(*pte)) {
            *pte |= S2_AF; /* AF 0 -> 1 needs no break-before-make */
            dsb(ishst);
            return 0;
        }
        return 1;
    }

    case 0x0C: /* Permission fault, level 0-3 */
    case 0x0D:
    case 0x0E:
    case 0x0F:
        return 1;

    default:
        return -1;
    }
}

/* ===========================================================================
 * Dirty Tracking
 *
 * Write-protect a range; the host's permission-fault handler unprotects a
 * page on its first write, so "writable" means "dirty since the last
 * clear".
 * ===========================================================================
 */

int s2_enable_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_protect(ctx, ipa, size);
}

int s2_disable_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_unprotect(ctx, ipa, size);
}

/* Sets (never clears) bit i of bitmap for each dirty page i of the range. */
int s2_get_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size,
                     uint8_t *bitmap) {
    if (!ctx || !bitmap) {
        return -1;
    }

    uint64_t num_pages = size / PAGE_SIZE_4K;

    for (uint64_t i = 0; i < num_pages; i++) {
        s2_desc_t *pte;
        int level;

        if (s2_walk(ctx, ipa + i * PAGE_SIZE_4K, &pte, &level) < 0) {
            continue;
        }

        if (desc_valid(*pte) && (*pte & S2_AP_WO)) {
            bitmap[i / 8] |= (uint8_t)(1u << (i % 8));
        }
    }

    return 0;
}

int s2_clear_dirty_log(s2_context_t *ctx, uint64_t ipa, uint64_t size) {
    return s2_protect(ctx, ipa, size);
}
