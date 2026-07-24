/* ===========================================================================
 * QuantaVirt Hypervisor - AMD Nested Page Tables Implementation
 * File: hypervisor/arch/x86_64/svm/npt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Nested Page Tables (NPT) implementation for AMD SVM hardware virtualization.
 *
 * NPT provides hardware-assisted second-level address translation,
 * allowing efficient guest physical to host physical address mapping.
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Section 15.25
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>
#include "npt.h"
#include "vmcb.h"

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Allocate and zero a page table
 */
static npt_table_t *npt_alloc_table(void)
{
    npt_table_t *table = (npt_table_t *)page_alloc_zero();
    return table;
}

/**
 * Free a page table
 */
static void npt_free_table(npt_table_t *table)
{
    if (table) {
        page_free(table);
    }
}

/**
 * Get physical address of a table (identity mapped)
 */
static inline uint64_t npt_table_pa(npt_table_t *table)
{
    return (uint64_t)table;
}

/**
 * Get table pointer from physical address (identity mapped)
 */
static inline npt_table_t *npt_pa_to_table(uint64_t pa)
{
    return (npt_table_t *)pa;
}

/**
 * Walk NPT to find or create the PTE for a GPA
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address
 * @param level     Output: level at which the entry was found/created
 *                  (0=PT/4K, 1=PD/2M, 2=PDPT/1G, 3=PML4)
 * @param create    If true, create missing intermediate tables
 * @return          Pointer to the entry, or NULL if not found/created
 */
static npt_entry_t *npt_walk(npt_context_t *ctx, uint64_t gpa, int *level,
                              bool create)
{
    npt_table_t *table;
    npt_entry_t *entry;
    uint64_t idx;

    if (!ctx || !ctx->pml4) {
        return NULL;
    }

    /* Start at PML4 */
    table = ctx->pml4;

    /* Level 4: PML4 */
    idx = npt_pml4_index(gpa);
    entry = &table->entries[idx];
    
    if (!npt_entry_present(*entry)) {
        if (!create) {
            if (level) *level = 3;
            return NULL;
        }
        /* Allocate PDPT */
        npt_table_t *pdpt = npt_alloc_table();
        if (!pdpt) return NULL;
        ctx->table_count++;
        *entry = npt_make_table_entry(npt_table_pa(pdpt),
                                      NPT_WRITABLE | NPT_USER);
    }

    /* Level 3: PDPT */
    table = npt_pa_to_table(npt_entry_addr(*entry));
    idx = npt_pdpt_index(gpa);
    entry = &table->entries[idx];

    if (npt_entry_present(*entry) && npt_entry_is_large(*entry)) {
        /* 1GB page */
        if (level) *level = 2;
        return entry;
    }

    if (!npt_entry_present(*entry)) {
        if (!create) {
            if (level) *level = 2;
            return NULL;
        }
        /* Allocate PD */
        npt_table_t *pd = npt_alloc_table();
        if (!pd) return NULL;
        ctx->table_count++;
        *entry = npt_make_table_entry(npt_table_pa(pd),
                                      NPT_WRITABLE | NPT_USER);
    }

    /* Level 2: PD */
    table = npt_pa_to_table(npt_entry_addr(*entry));
    idx = npt_pd_index(gpa);
    entry = &table->entries[idx];

    if (npt_entry_present(*entry) && npt_entry_is_large(*entry)) {
        /* 2MB page */
        if (level) *level = 1;
        return entry;
    }

    if (!npt_entry_present(*entry)) {
        if (!create) {
            if (level) *level = 1;
            return NULL;
        }
        /* Allocate PT */
        npt_table_t *pt = npt_alloc_table();
        if (!pt) return NULL;
        ctx->table_count++;
        *entry = npt_make_table_entry(npt_table_pa(pt),
                                      NPT_WRITABLE | NPT_USER);
    }

    /* Level 1: PT */
    table = npt_pa_to_table(npt_entry_addr(*entry));
    idx = npt_pt_index(gpa);
    entry = &table->entries[idx];

    /* 4KB page */
    if (level) *level = 0;
    return entry;
}

/**
 * Recursively free page tables
 */
static void npt_free_recursive(npt_table_t *table, int level)
{
    if (!table || level < 0) {
        return;
    }

    /* Walk entries and free child tables */
    for (int i = 0; i < NPT_ENTRIES_PER_TABLE; i++) {
        npt_entry_t entry = table->entries[i];
        
        if (!npt_entry_present(entry)) {
            continue;
        }

        /* Don't recurse into large pages */
        if (level > 0 && npt_entry_is_large(entry)) {
            continue;
        }

        /* Recurse into child table (for levels 3, 2, 1) */
        if (level > 0) {
            npt_table_t *child = npt_pa_to_table(npt_entry_addr(entry));
            npt_free_recursive(child, level - 1);
        }
    }

    /* Free this table */
    npt_free_table(table);
}

/* ===========================================================================
 * NPT Context Management
 * ===========================================================================
 */

/**
 * Create a new NPT context
 */
npt_context_t *npt_create(void)
{
    npt_context_t *ctx;

    /* Allocate context structure */
    ctx = (npt_context_t *)page_alloc_zero();
    if (!ctx) {
        print_str("[NPT] Failed to allocate context\n");
        return NULL;
    }

    /* Allocate PML4 root table */
    ctx->pml4 = npt_alloc_table();
    if (!ctx->pml4) {
        print_str("[NPT] Failed to allocate PML4\n");
        page_free(ctx);
        return NULL;
    }

    ctx->pml4_pa = npt_table_pa(ctx->pml4);
    ctx->table_count = 1;  /* PML4 */
    ctx->page_count = 0;
    ctx->npf_count = 0;
    ctx->initialized = true;
    ctx->use_large_pages = true;

    print_str("[NPT] Created context, PML4 at PA: 0x");
    print_hex(ctx->pml4_pa);
    print_str("\n");

    return ctx;
}

/**
 * Destroy an NPT context
 */
void npt_destroy(npt_context_t *ctx)
{
    if (!ctx) {
        return;
    }

    print_str("[NPT] Destroying context (");
    print_dec(ctx->table_count);
    print_str(" tables, ");
    print_dec(ctx->page_count);
    print_str(" pages)\n");

    /* Recursively free all tables starting from PML4 (level 3) */
    if (ctx->pml4) {
        /* Free children first, then PML4 */
        for (int i = 0; i < NPT_ENTRIES_PER_TABLE; i++) {
            npt_entry_t entry = ctx->pml4->entries[i];
            if (npt_entry_present(entry) && !npt_entry_is_large(entry)) {
                npt_table_t *pdpt = npt_pa_to_table(npt_entry_addr(entry));
                npt_free_recursive(pdpt, 2);
            }
        }
        npt_free_table(ctx->pml4);
    }

    /* Free context */
    page_free(ctx);
}

/**
 * Get the physical address of the PML4 root table
 */
uint64_t npt_get_root(npt_context_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return 0;
    }
    return ctx->pml4_pa;
}

/* ===========================================================================
 * Page Mapping Functions
 * ===========================================================================
 */

/**
 * Map a 4KB page
 */
int npt_map_page_4k(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t flags)
{
    npt_entry_t *entry;
    int level;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    /* Validate alignment */
    if (!npt_is_aligned_4k(gpa) || !npt_is_aligned_4k(hpa)) {
        print_str("[NPT] Unaligned 4K mapping: GPA=0x");
        print_hex(gpa);
        print_str(" HPA=0x");
        print_hex(hpa);
        print_str("\n");
        return -EINVAL;
    }

    /* Walk and create intermediate tables */
    entry = npt_walk(ctx, gpa, &level, true);
    if (!entry) {
        return -ENOMEM;
    }

    /* Check if there's a large page here */
    if (level > 0 && npt_entry_is_large(*entry)) {
        print_str("[NPT] Cannot map 4K page over large page at GPA=0x");
        print_hex(gpa);
        print_str("\n");
        return -EEXIST;
    }

    /* Check if already mapped */
    if (npt_entry_present(*entry)) {
        /* Update existing mapping */
        ctx->page_count--;
    }

    /* Create the mapping */
    *entry = npt_make_page_entry_4k(hpa, flags);
    ctx->page_count++;

    return 0;
}

/**
 * Map a 2MB large page
 */
int npt_map_page_2m(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t flags)
{
    npt_table_t *table;
    npt_entry_t *entry;
    uint64_t idx;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    /* Validate alignment */
    if (!npt_is_aligned_2m(gpa) || !npt_is_aligned_2m(hpa)) {
        print_str("[NPT] Unaligned 2M mapping: GPA=0x");
        print_hex(gpa);
        print_str(" HPA=0x");
        print_hex(hpa);
        print_str("\n");
        return -EINVAL;
    }

    /* Walk to PD level */
    table = ctx->pml4;

    /* PML4 */
    idx = npt_pml4_index(gpa);
    entry = &table->entries[idx];
    if (!npt_entry_present(*entry)) {
        npt_table_t *pdpt = npt_alloc_table();
        if (!pdpt) return -ENOMEM;
        ctx->table_count++;
        *entry = npt_make_table_entry(npt_table_pa(pdpt),
                                      NPT_WRITABLE | NPT_USER);
    }

    /* PDPT */
    table = npt_pa_to_table(npt_entry_addr(*entry));
    idx = npt_pdpt_index(gpa);
    entry = &table->entries[idx];
    if (npt_entry_present(*entry) && npt_entry_is_large(*entry)) {
        return -EEXIST;  /* 1GB page exists here */
    }
    if (!npt_entry_present(*entry)) {
        npt_table_t *pd = npt_alloc_table();
        if (!pd) return -ENOMEM;
        ctx->table_count++;
        *entry = npt_make_table_entry(npt_table_pa(pd),
                                      NPT_WRITABLE | NPT_USER);
    }

    /* PD - install 2MB page */
    table = npt_pa_to_table(npt_entry_addr(*entry));
    idx = npt_pd_index(gpa);
    entry = &table->entries[idx];

    if (npt_entry_present(*entry) && !npt_entry_is_large(*entry)) {
        /* 4K page table exists - would need to free it */
        return -EEXIST;
    }

    *entry = npt_make_page_entry_2m(hpa, flags);
    ctx->page_count += 512;  /* Equivalent of 512 4K pages */

    return 0;
}

/**
 * Map a 1GB huge page
 */
int npt_map_page_1g(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t flags)
{
    npt_table_t *table;
    npt_entry_t *entry;
    uint64_t idx;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    /* Validate alignment */
    if (!npt_is_aligned_1g(gpa) || !npt_is_aligned_1g(hpa)) {
        print_str("[NPT] Unaligned 1G mapping: GPA=0x");
        print_hex(gpa);
        print_str(" HPA=0x");
        print_hex(hpa);
        print_str("\n");
        return -EINVAL;
    }

    /* Walk to PDPT level */
    table = ctx->pml4;

    /* PML4 */
    idx = npt_pml4_index(gpa);
    entry = &table->entries[idx];
    if (!npt_entry_present(*entry)) {
        npt_table_t *pdpt = npt_alloc_table();
        if (!pdpt) return -ENOMEM;
        ctx->table_count++;
        *entry = npt_make_table_entry(npt_table_pa(pdpt),
                                      NPT_WRITABLE | NPT_USER);
    }

    /* PDPT - install 1GB page */
    table = npt_pa_to_table(npt_entry_addr(*entry));
    idx = npt_pdpt_index(gpa);
    entry = &table->entries[idx];

    if (npt_entry_present(*entry) && !npt_entry_is_large(*entry)) {
        /* PD exists here - would need to free it */
        return -EEXIST;
    }

    *entry = npt_make_page_entry_1g(hpa, flags);
    ctx->page_count += 512 * 512;  /* Equivalent of 256K 4K pages */

    return 0;
}

/**
 * Create identity mapping for a range
 */
int npt_map_identity(npt_context_t *ctx, uint64_t start, uint64_t size,
                     uint64_t flags)
{
    uint64_t addr;
    uint64_t end;
    int ret;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    if (!npt_is_aligned_4k(start) || !npt_is_aligned_4k(size)) {
        return -EINVAL;
    }

    end = start + size;

    print_str("[NPT] Identity mapping 0x");
    print_hex(start);
    print_str(" - 0x");
    print_hex(end);
    print_str(" (");
    print_dec(size / (1024 * 1024));
    print_str(" MB)\n");

    addr = start;

    /* Try to use large pages where possible */
    while (addr < end) {
        uint64_t remaining = end - addr;

        /* Try 1GB page */
        if (ctx->use_large_pages &&
            npt_is_aligned_1g(addr) &&
            remaining >= NPT_PAGE_SIZE_1G) {
            ret = npt_map_page_1g(ctx, addr, addr, flags);
            if (ret == 0) {
                addr += NPT_PAGE_SIZE_1G;
                continue;
            }
        }

        /* Try 2MB page */
        if (ctx->use_large_pages &&
            npt_is_aligned_2m(addr) &&
            remaining >= NPT_PAGE_SIZE_2M) {
            ret = npt_map_page_2m(ctx, addr, addr, flags);
            if (ret == 0) {
                addr += NPT_PAGE_SIZE_2M;
                continue;
            }
        }

        /* Fall back to 4KB page */
        ret = npt_map_page_4k(ctx, addr, addr, flags);
        if (ret < 0) {
            print_str("[NPT] Failed to map 4K page at 0x");
            print_hex(addr);
            print_str("\n");
            return ret;
        }
        addr += NPT_PAGE_SIZE_4K;
    }

    return 0;
}

/**
 * Map a memory region
 */
int npt_map_region(npt_context_t *ctx, const npt_region_t *region)
{
    uint64_t gpa, hpa, end;
    int ret;

    if (!ctx || !region) {
        return -EINVAL;
    }

    gpa = region->gpa;
    hpa = region->hpa;
    end = gpa + region->size;

    while (gpa < end) {
        uint64_t remaining = end - gpa;

        /* Try 1GB page */
        if (ctx->use_large_pages &&
            npt_is_aligned_1g(gpa) && npt_is_aligned_1g(hpa) &&
            remaining >= NPT_PAGE_SIZE_1G) {
            ret = npt_map_page_1g(ctx, gpa, hpa, region->flags);
            if (ret == 0) {
                gpa += NPT_PAGE_SIZE_1G;
                hpa += NPT_PAGE_SIZE_1G;
                continue;
            }
        }

        /* Try 2MB page */
        if (ctx->use_large_pages &&
            npt_is_aligned_2m(gpa) && npt_is_aligned_2m(hpa) &&
            remaining >= NPT_PAGE_SIZE_2M) {
            ret = npt_map_page_2m(ctx, gpa, hpa, region->flags);
            if (ret == 0) {
                gpa += NPT_PAGE_SIZE_2M;
                hpa += NPT_PAGE_SIZE_2M;
                continue;
            }
        }

        /* Fall back to 4KB page */
        ret = npt_map_page_4k(ctx, gpa, hpa, region->flags);
        if (ret < 0) {
            return ret;
        }
        gpa += NPT_PAGE_SIZE_4K;
        hpa += NPT_PAGE_SIZE_4K;
    }

    return 0;
}

/* ===========================================================================
 * Page Unmapping Functions
 * ===========================================================================
 */

/**
 * Unmap a 4KB page
 */
int npt_unmap_page_4k(npt_context_t *ctx, uint64_t gpa)
{
    npt_entry_t *entry;
    int level;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    entry = npt_walk(ctx, gpa, &level, false);
    if (!entry || !npt_entry_present(*entry)) {
        return -ENOENT;
    }

    if (level > 0) {
        /* Can't unmap 4K from large page */
        return -EINVAL;
    }

    *entry = 0;
    ctx->page_count--;

    return 0;
}

/**
 * Unmap a region
 */
int npt_unmap_region(npt_context_t *ctx, uint64_t gpa, uint64_t size)
{
    uint64_t addr, end;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    if (!npt_is_aligned_4k(gpa) || !npt_is_aligned_4k(size)) {
        return -EINVAL;
    }

    end = gpa + size;

    for (addr = gpa; addr < end; addr += NPT_PAGE_SIZE_4K) {
        npt_unmap_page_4k(ctx, addr);
    }

    return 0;
}

/* ===========================================================================
 * Permission Management
 * ===========================================================================
 */

/**
 * Change permissions on a mapped page
 */
int npt_set_permissions(npt_context_t *ctx, uint64_t gpa, uint64_t flags)
{
    npt_entry_t *entry;
    int level;
    uint64_t addr;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    entry = npt_walk(ctx, gpa, &level, false);
    if (!entry || !npt_entry_present(*entry)) {
        return -ENOENT;
    }

    /* Preserve address, update flags */
    addr = npt_entry_addr(*entry);
    
    if (level > 0 && npt_entry_is_large(*entry)) {
        /* Large page - preserve large page bit */
        *entry = addr | flags | NPT_LARGE_PAGE | NPT_PRESENT;
    } else {
        /* 4K page */
        *entry = addr | flags | NPT_PRESENT;
    }

    return 0;
}

/**
 * Get permissions for a page
 */
int npt_get_permissions(npt_context_t *ctx, uint64_t gpa, uint64_t *flags)
{
    npt_entry_t *entry;
    int level;

    if (!ctx || !ctx->initialized || !flags) {
        return -EINVAL;
    }

    entry = npt_walk(ctx, gpa, &level, false);
    if (!entry || !npt_entry_present(*entry)) {
        return -ENOENT;
    }

    *flags = *entry & ~NPT_ADDR_MASK;
    return 0;
}

/* ===========================================================================
 * Address Translation
 * ===========================================================================
 */

/**
 * Translate GPA to HPA
 */
int npt_translate(npt_context_t *ctx, uint64_t gpa, uint64_t *hpa)
{
    npt_entry_t *entry;
    int level;
    uint64_t offset;

    if (!ctx || !ctx->initialized || !hpa) {
        return -EINVAL;
    }

    entry = npt_walk(ctx, gpa, &level, false);
    if (!entry || !npt_entry_present(*entry)) {
        return -ENOENT;
    }

    /* Calculate offset based on page size */
    switch (level) {
    case 2:  /* 1GB page */
        offset = gpa & NPT_OFFSET_MASK_1G;
        break;
    case 1:  /* 2MB page */
        offset = gpa & NPT_OFFSET_MASK_2M;
        break;
    case 0:  /* 4KB page */
    default:
        offset = gpa & NPT_OFFSET_MASK_4K;
        break;
    }

    *hpa = npt_entry_addr(*entry) | offset;
    return 0;
}

/* ===========================================================================
 * TLB Management
 * ===========================================================================
 */

/**
 * Flush TLB entries for a specific GPA
 */
void npt_flush_gpa(npt_context_t *ctx, uint64_t gpa, uint32_t asid)
{
    (void)ctx;
    
    /* Use INVLPGA instruction */
    __asm__ volatile (
        /* INVLPGA (opcode 0F 01 DF): flush the ASID in ECX for the address in
         * rAX. Byte-encoded for portability — clang's integrated assembler
         * rejects the `invlpga %0, %1` operand form that GAS accepts. */
        ".byte 0x0F, 0x01, 0xDF"
        :
        : "a"(gpa), "c"((uint64_t)asid)
        : "memory"
    );
}

/**
 * Flush all TLB entries for an ASID
 */
void npt_flush_asid(uint32_t asid)
{
    /* This is done via TLB_CONTROL in VMCB */
    /* For now, just return - the flush will happen on next VMRUN */
    (void)asid;
}

/**
 * Flush entire NPT TLB
 */
void npt_flush_all(void)
{
    /* This will be done via TLB_CONTROL = FLUSH_ALL in VMCB */
    /* For now, nothing to do here */
}

/* ===========================================================================
 * Page Fault Handling
 * ===========================================================================
 */

/**
 * Handle #NPF (Nested Page Fault)
 *
 * This is called when a guest access causes a nested page fault.
 * Basic implementation - can be extended for demand paging, etc.
 */
int npt_handle_fault(npt_context_t *ctx, uint64_t gpa, uint64_t error)
{
    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    ctx->npf_count++;

    print_str("[NPT] #NPF at GPA=0x");
    print_hex(gpa);
    print_str(" error=0x");
    print_hex(error);
    print_str("\n");

    /* Decode error */
    if (error & NPF_PRESENT) {
        print_str("[NPT]   Page was present (protection violation)\n");
    } else {
        print_str("[NPT]   Page not present\n");
    }

    if (error & NPF_WRITE) {
        print_str("[NPT]   Write access\n");
    }

    if (error & NPF_FETCH) {
        print_str("[NPT]   Instruction fetch\n");
    }

    if (error & NPF_RSVD) {
        print_str("[NPT]   Reserved bit set\n");
    }

    /* For now, we don't do demand paging, so this is an error */
    return -EFAULT;
}

/* ===========================================================================
 * Debugging
 * ===========================================================================
 */

/**
 * Dump NPT entry for a GPA
 */
void npt_dump_entry(npt_context_t *ctx, uint64_t gpa)
{
    npt_table_t *table;
    npt_entry_t entry;
    uint64_t idx;

    if (!ctx || !ctx->pml4) {
        print_str("[NPT] No context\n");
        return;
    }

    print_str("\n[NPT] Entry dump for GPA=0x");
    print_hex(gpa);
    print_str("\n");

    /* PML4 */
    table = ctx->pml4;
    idx = npt_pml4_index(gpa);
    entry = table->entries[idx];
    print_str("  PML4[");
    print_dec(idx);
    print_str("] = 0x");
    print_hex(entry);
    print_str(npt_entry_present(entry) ? " (P)" : " (NP)");
    print_str("\n");

    if (!npt_entry_present(entry)) return;

    /* PDPT */
    table = npt_pa_to_table(npt_entry_addr(entry));
    idx = npt_pdpt_index(gpa);
    entry = table->entries[idx];
    print_str("  PDPT[");
    print_dec(idx);
    print_str("] = 0x");
    print_hex(entry);
    print_str(npt_entry_present(entry) ? " (P)" : " (NP)");
    if (npt_entry_is_large(entry)) print_str(" (1G)");
    print_str("\n");

    if (!npt_entry_present(entry) || npt_entry_is_large(entry)) return;

    /* PD */
    table = npt_pa_to_table(npt_entry_addr(entry));
    idx = npt_pd_index(gpa);
    entry = table->entries[idx];
    print_str("  PD[");
    print_dec(idx);
    print_str("] = 0x");
    print_hex(entry);
    print_str(npt_entry_present(entry) ? " (P)" : " (NP)");
    if (npt_entry_is_large(entry)) print_str(" (2M)");
    print_str("\n");

    if (!npt_entry_present(entry) || npt_entry_is_large(entry)) return;

    /* PT */
    table = npt_pa_to_table(npt_entry_addr(entry));
    idx = npt_pt_index(gpa);
    entry = table->entries[idx];
    print_str("  PT[");
    print_dec(idx);
    print_str("] = 0x");
    print_hex(entry);
    print_str(npt_entry_present(entry) ? " (P)" : " (NP)");
    print_str(" (4K)\n");
}

/**
 * Dump NPT statistics
 */
void npt_dump_stats(npt_context_t *ctx)
{
    if (!ctx) {
        print_str("[NPT] No context\n");
        return;
    }

    print_str("\n=== NPT Statistics ===\n");
    print_str("PML4 PA: 0x");
    print_hex(ctx->pml4_pa);
    print_str("\n");
    print_str("Tables allocated: ");
    print_dec(ctx->table_count);
    print_str("\n");
    print_str("Pages mapped: ");
    print_dec(ctx->page_count);
    print_str("\n");
    print_str("Page faults: ");
    print_dec(ctx->npf_count);
    print_str("\n");
    print_str("Large pages: ");
    print_str(ctx->use_large_pages ? "enabled" : "disabled");
    print_str("\n");
    print_str("=======================\n\n");
}
