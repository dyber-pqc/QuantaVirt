/* ===========================================================================
 * QuantaVirt Hypervisor - Nested Page Tables Implementation
 * File: boot/common/npt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <boot/npt.h>
#include <boot/svm.h>
#include <boot/cpu.h>
#include <boot/page_alloc.h>
#include <boot/heap.h>
#include <boot/memory.h>
#include <boot/print.h>
#include <boot/guest_mem_window.h>

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static bool g_npt_supported = false;
static bool g_npt_initialized = false;

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Allocate a page table (4KB, page-aligned, zeroed)
 */
static npt_table_t *npt_alloc_table(npt_context_t *ctx)
{
    uint64_t pa = page_alloc();
    if (!pa) {
        kprintf("NPT: Failed to allocate page table\n");
        return NULL;
    }
    
    memset((void *)pa, 0, sizeof(npt_table_t));
    
    if (ctx) {
        ctx->tables_allocated++;
    }
    
    return (npt_table_t *)pa;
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
 * Get or allocate page table entry at a given level
 * 
 * @param parent    Parent table
 * @param index     Index in parent table
 * @param allocate  If true, allocate new table if not present
 * @param ctx       NPT context (for stats)
 * @return          Pointer to child table, or NULL
 */
static npt_table_t *npt_get_or_alloc_table(npt_table_t *parent, uint32_t index,
                                            bool allocate, npt_context_t *ctx)
{
    npt_entry_t entry = parent->entries[index];
    
    if (entry & NPT_PRESENT) {
        /* Table exists, return it */
        return (npt_table_t *)(entry & NPT_ADDR_MASK);
    }
    
    if (!allocate) {
        return NULL;
    }
    
    /* Allocate new table */
    npt_table_t *new_table = npt_alloc_table(ctx);
    if (!new_table) {
        return NULL;
    }
    
    /* Install in parent */
    parent->entries[index] = (uint64_t)new_table | NPT_RW_USER;
    
    return new_table;
}

/**
 * Recursively free all page tables under a parent
 */
static void npt_free_tables_recursive(npt_table_t *table, int level)
{
    if (!table || level < 0) {
        return;
    }
    
    for (int i = 0; i < NPT_ENTRIES_PER_TABLE; i++) {
        npt_entry_t entry = table->entries[i];
        
        if (!(entry & NPT_PRESENT)) {
            continue;
        }
        
        /* Don't recurse into huge pages */
        if ((level >= 1) && (entry & NPT_HUGE)) {
            continue;
        }
        
        /* Recurse into child tables (except at PT level) */
        if (level > 0) {
            npt_table_t *child = (npt_table_t *)(entry & NPT_ADDR_MASK);
            npt_free_tables_recursive(child, level - 1);
        }
    }
    
    npt_free_table(table);
}

/* ===========================================================================
 * Public API Implementation
 * ===========================================================================
 */

int npt_init(void)
{
    if (g_npt_initialized) {
        return 0;
    }
    
    /* Check if SVM is initialized */
    const svm_state_t *svm = svm_get_state();
    if (!svm || !svm->initialized) {
        kprintf("NPT: SVM not initialized\n");
        return -EINVAL;
    }
    
    /* Check NPT support */
    g_npt_supported = svm->has_npt;
    
    if (g_npt_supported) {
        kprintf("NPT: Hardware NPT supported and enabled\n");
    } else {
        kprintf("NPT: Hardware NPT not available (using identity mapping)\n");
    }
    
    g_npt_initialized = true;
    return 0;
}

bool npt_is_supported(void)
{
    return g_npt_supported;
}

npt_context_t *npt_create_context(uint64_t guest_memory_size)
{
    npt_context_t *ctx;
    
    /* Allocate context structure */
    ctx = (npt_context_t *)kmalloc(sizeof(npt_context_t));
    if (!ctx) {
        kprintf("NPT: Failed to allocate context\n");
        return NULL;
    }
    memset(ctx, 0, sizeof(npt_context_t));
    
    /* Allocate PML4 (root page table) */
    ctx->pml4 = npt_alloc_table(ctx);
    if (!ctx->pml4) {
        kprintf("NPT: Failed to allocate PML4\n");
        kfree(ctx);
        return NULL;
    }
    ctx->pml4_pa = (uint64_t)ctx->pml4;
    
    ctx->guest_memory_size = guest_memory_size;
    ctx->initialized = true;
    
    kprintf("NPT: Context created, PML4 at 0x%llx, guest size %llu KB\n",
            (unsigned long long)ctx->pml4_pa,
            (unsigned long long)(guest_memory_size / 1024));
    
    return ctx;
}

void npt_destroy_context(npt_context_t *ctx)
{
    if (!ctx) {
        return;
    }
    
    /* Free all page tables recursively */
    if (ctx->pml4) {
        /* Level 3 = PML4, recurse down to PT (level 0) */
        for (int i = 0; i < NPT_ENTRIES_PER_TABLE; i++) {
            npt_entry_t entry = ctx->pml4->entries[i];
            if (entry & NPT_PRESENT) {
                npt_table_t *pdpt = (npt_table_t *)(entry & NPT_ADDR_MASK);
                npt_free_tables_recursive(pdpt, 2);
            }
        }
        npt_free_table(ctx->pml4);
    }
    
    /* Free guest memory if allocated */
    if (ctx->guest_memory_base && ctx->guest_memory_size) {
        /* Unpublish the device-emulation window before the RAM goes away. */
        guest_mem_window_release(ctx->guest_memory_base);
        uint32_t pages = (uint32_t)(ctx->guest_memory_size / NPT_PAGE_SIZE_4K);
        page_free_contiguous((void *)(uintptr_t)ctx->guest_memory_base, pages);
    }
    
    kfree(ctx);
}

int npt_map_page(npt_context_t *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags)
{
    npt_table_t *pml4, *pdpt, *pd, *pt;
    uint32_t pml4_idx, pdpt_idx, pd_idx, pt_idx;
    
    if (!ctx || !ctx->pml4) {
        return -EINVAL;
    }
    
    /* Check alignment */
    if ((gpa & 0xFFF) || (hpa & 0xFFF)) {
        kprintf("NPT: Unaligned addresses GPA=0x%llx HPA=0x%llx\n",
                (unsigned long long)gpa, (unsigned long long)hpa);
        return -EINVAL;
    }
    
    /* Extract indices */
    pml4_idx = NPT_PML4_INDEX(gpa);
    pdpt_idx = NPT_PDPT_INDEX(gpa);
    pd_idx = NPT_PD_INDEX(gpa);
    pt_idx = NPT_PT_INDEX(gpa);
    
    /* Walk/build the page table hierarchy */
    pml4 = ctx->pml4;
    
    pdpt = npt_get_or_alloc_table(pml4, pml4_idx, true, ctx);
    if (!pdpt) {
        return -ENOMEM;
    }
    
    pd = npt_get_or_alloc_table(pdpt, pdpt_idx, true, ctx);
    if (!pd) {
        return -ENOMEM;
    }
    
    pt = npt_get_or_alloc_table(pd, pd_idx, true, ctx);
    if (!pt) {
        return -ENOMEM;
    }
    
    /* Set the page table entry */
    pt->entries[pt_idx] = (hpa & NPT_ADDR_MASK) | flags | NPT_USER;
    
    ctx->pages_mapped++;
    
    return 0;
}

int npt_map_huge_2m(npt_context_t *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags)
{
    npt_table_t *pml4, *pdpt, *pd;
    uint32_t pml4_idx, pdpt_idx, pd_idx;
    
    if (!ctx || !ctx->pml4) {
        return -EINVAL;
    }
    
    /* Check 2MB alignment */
    if ((gpa & (NPT_PAGE_SIZE_2M - 1)) || (hpa & (NPT_PAGE_SIZE_2M - 1))) {
        kprintf("NPT: Unaligned 2MB page GPA=0x%llx HPA=0x%llx\n",
                (unsigned long long)gpa, (unsigned long long)hpa);
        return -EINVAL;
    }
    
    /* Extract indices */
    pml4_idx = NPT_PML4_INDEX(gpa);
    pdpt_idx = NPT_PDPT_INDEX(gpa);
    pd_idx = NPT_PD_INDEX(gpa);
    
    pml4 = ctx->pml4;
    
    pdpt = npt_get_or_alloc_table(pml4, pml4_idx, true, ctx);
    if (!pdpt) {
        return -ENOMEM;
    }
    
    pd = npt_get_or_alloc_table(pdpt, pdpt_idx, true, ctx);
    if (!pd) {
        return -ENOMEM;
    }
    
    /* Set the 2MB huge page entry in PD */
    pd->entries[pd_idx] = (hpa & NPT_ADDR_MASK) | flags | NPT_HUGE | NPT_USER;
    
    ctx->huge_pages_2m++;
    ctx->pages_mapped += 512;  /* 2MB = 512 * 4KB */
    
    return 0;
}

int npt_map_huge_1g(npt_context_t *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags)
{
    npt_table_t *pml4, *pdpt;
    uint32_t pml4_idx, pdpt_idx;
    
    if (!ctx || !ctx->pml4) {
        return -EINVAL;
    }
    
    /* Check 1GB alignment */
    if ((gpa & (NPT_PAGE_SIZE_1G - 1)) || (hpa & (NPT_PAGE_SIZE_1G - 1))) {
        kprintf("NPT: Unaligned 1GB page GPA=0x%llx HPA=0x%llx\n",
                (unsigned long long)gpa, (unsigned long long)hpa);
        return -EINVAL;
    }
    
    /* Extract indices */
    pml4_idx = NPT_PML4_INDEX(gpa);
    pdpt_idx = NPT_PDPT_INDEX(gpa);
    
    pml4 = ctx->pml4;
    
    pdpt = npt_get_or_alloc_table(pml4, pml4_idx, true, ctx);
    if (!pdpt) {
        return -ENOMEM;
    }
    
    /* Set the 1GB huge page entry in PDPT */
    pdpt->entries[pdpt_idx] = (hpa & NPT_ADDR_MASK) | flags | NPT_HUGE | NPT_USER;
    
    ctx->huge_pages_1g++;
    ctx->pages_mapped += 512 * 512;  /* 1GB = 512 * 512 * 4KB */
    
    return 0;
}

int npt_map_range(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                  uint64_t size, uint64_t flags)
{
    uint64_t offset = 0;
    int ret;
    
    if (!ctx) {
        return -EINVAL;
    }
    
    while (offset < size) {
        uint64_t remaining = size - offset;
        uint64_t curr_gpa = gpa + offset;
        uint64_t curr_hpa = hpa + offset;
        
        /* Try 1GB huge pages if aligned and large enough */
        if ((curr_gpa & (NPT_PAGE_SIZE_1G - 1)) == 0 &&
            (curr_hpa & (NPT_PAGE_SIZE_1G - 1)) == 0 &&
            remaining >= NPT_PAGE_SIZE_1G) {
            ret = npt_map_huge_1g(ctx, curr_gpa, curr_hpa, flags);
            if (ret == 0) {
                offset += NPT_PAGE_SIZE_1G;
                continue;
            }
        }
        
        /* Try 2MB huge pages if aligned and large enough */
        if ((curr_gpa & (NPT_PAGE_SIZE_2M - 1)) == 0 &&
            (curr_hpa & (NPT_PAGE_SIZE_2M - 1)) == 0 &&
            remaining >= NPT_PAGE_SIZE_2M) {
            ret = npt_map_huge_2m(ctx, curr_gpa, curr_hpa, flags);
            if (ret == 0) {
                offset += NPT_PAGE_SIZE_2M;
                continue;
            }
        }
        
        /* Fall back to 4KB pages */
        ret = npt_map_page(ctx, curr_gpa, curr_hpa, flags);
        if (ret < 0) {
            kprintf("NPT: Failed to map page at GPA 0x%llx\n",
                    (unsigned long long)curr_gpa);
            return ret;
        }
        offset += NPT_PAGE_SIZE_4K;
    }
    
    return 0;
}

int npt_unmap_range(npt_context_t *ctx, uint64_t gpa, uint64_t size)
{
    /* For now, just zero out the entries */
    /* A full implementation would also free unused page tables */
    
    uint64_t offset = 0;
    
    while (offset < size) {
        uint64_t curr_gpa = gpa + offset;
        
        uint32_t pml4_idx = NPT_PML4_INDEX(curr_gpa);
        uint32_t pdpt_idx = NPT_PDPT_INDEX(curr_gpa);
        uint32_t pd_idx = NPT_PD_INDEX(curr_gpa);
        uint32_t pt_idx = NPT_PT_INDEX(curr_gpa);
        
        npt_table_t *pdpt = npt_get_or_alloc_table(ctx->pml4, pml4_idx, false, NULL);
        if (!pdpt) {
            offset += NPT_PAGE_SIZE_4K;
            continue;
        }
        
        /* Check for 1GB page */
        if (pdpt->entries[pdpt_idx] & NPT_HUGE) {
            pdpt->entries[pdpt_idx] = 0;
            offset += NPT_PAGE_SIZE_1G;
            continue;
        }
        
        npt_table_t *pd = npt_get_or_alloc_table(pdpt, pdpt_idx, false, NULL);
        if (!pd) {
            offset += NPT_PAGE_SIZE_4K;
            continue;
        }
        
        /* Check for 2MB page */
        if (pd->entries[pd_idx] & NPT_HUGE) {
            pd->entries[pd_idx] = 0;
            offset += NPT_PAGE_SIZE_2M;
            continue;
        }
        
        npt_table_t *pt = npt_get_or_alloc_table(pd, pd_idx, false, NULL);
        if (!pt) {
            offset += NPT_PAGE_SIZE_4K;
            continue;
        }
        
        pt->entries[pt_idx] = 0;
        offset += NPT_PAGE_SIZE_4K;
    }
    
    return 0;
}

int npt_translate(npt_context_t *ctx, uint64_t gpa, uint64_t *hpa_out)
{
    npt_table_t *table;
    npt_entry_t entry;
    
    if (!ctx || !ctx->pml4 || !hpa_out) {
        return -EINVAL;
    }
    
    /* PML4 */
    table = ctx->pml4;
    entry = table->entries[NPT_PML4_INDEX(gpa)];
    if (!(entry & NPT_PRESENT)) {
        return -EFAULT;
    }
    
    /* PDPT */
    table = (npt_table_t *)(entry & NPT_ADDR_MASK);
    entry = table->entries[NPT_PDPT_INDEX(gpa)];
    if (!(entry & NPT_PRESENT)) {
        return -EFAULT;
    }
    if (entry & NPT_HUGE) {
        /* 1GB page */
        *hpa_out = (entry & NPT_ADDR_MASK) | (gpa & (NPT_PAGE_SIZE_1G - 1));
        return 0;
    }
    
    /* PD */
    table = (npt_table_t *)(entry & NPT_ADDR_MASK);
    entry = table->entries[NPT_PD_INDEX(gpa)];
    if (!(entry & NPT_PRESENT)) {
        return -EFAULT;
    }
    if (entry & NPT_HUGE) {
        /* 2MB page */
        *hpa_out = (entry & NPT_ADDR_MASK) | (gpa & (NPT_PAGE_SIZE_2M - 1));
        return 0;
    }
    
    /* PT */
    table = (npt_table_t *)(entry & NPT_ADDR_MASK);
    entry = table->entries[NPT_PT_INDEX(gpa)];
    if (!(entry & NPT_PRESENT)) {
        return -EFAULT;
    }
    
    /* 4KB page */
    *hpa_out = (entry & NPT_ADDR_MASK) | (gpa & 0xFFF);
    return 0;
}

void npt_parse_fault(uint64_t exitinfo1, uint64_t exitinfo2,
                     npt_fault_info_t *fault_out)
{
    if (!fault_out) {
        return;
    }
    
    fault_out->gpa = exitinfo2;
    fault_out->present = (exitinfo1 & BIT(0)) != 0;
    fault_out->write = (exitinfo1 & BIT(1)) != 0;
    fault_out->user = (exitinfo1 & BIT(2)) != 0;
    fault_out->reserved = (exitinfo1 & BIT(3)) != 0;
    fault_out->fetch = (exitinfo1 & BIT(4)) != 0;
    fault_out->final_translation = (exitinfo1 & BIT(32)) != 0;
    fault_out->guest_page_table = (exitinfo1 & BIT(33)) != 0;
}

int npt_handle_fault(npt_context_t *ctx, const npt_fault_info_t *fault)
{
    if (!ctx || !fault) {
        return -EINVAL;
    }
    
    ctx->page_faults++;

    /* Quiet while an exit benchmark runs (boot/common/vmexit.c). */
    extern bool g_vmexit_quiet;
    if (!g_vmexit_quiet)
        kprintf("NPT: Page fault at GPA 0x%llx (P=%d W=%d U=%d F=%d)\n",
            (unsigned long long)fault->gpa,
            fault->present, fault->write, fault->user, fault->fetch);
    
    /* Check if GPA is within guest memory range */
    if (fault->gpa >= ctx->guest_memory_size) {
        if (!g_vmexit_quiet)
            kprintf("NPT: GPA 0x%llx outside guest memory (size 0x%llx)\n",
                (unsigned long long)fault->gpa,
                (unsigned long long)ctx->guest_memory_size);
        return -EFAULT;
    }
    
    /* Map the faulting page on demand */
    uint64_t gpa_aligned = fault->gpa & ~0xFFFULL;
    uint64_t hpa = ctx->guest_memory_base + gpa_aligned;
    
    kprintf("NPT: Mapping GPA 0x%llx -> HPA 0x%llx\n",
            (unsigned long long)gpa_aligned,
            (unsigned long long)hpa);
    
    return npt_map_page(ctx, gpa_aligned, hpa, NPT_RW);
}

int npt_setup_identity_map(npt_context_t *ctx)
{
    uint32_t pages_needed;
    uint64_t hpa;
    int ret;
    
    if (!ctx) {
        return -EINVAL;
    }
    
    /* Allocate host physical memory for the guest */
    pages_needed = (uint32_t)(ctx->guest_memory_size / NPT_PAGE_SIZE_4K);
    
    kprintf("NPT: Allocating %u pages (%llu KB) for guest memory\n",
            pages_needed, (unsigned long long)(ctx->guest_memory_size / 1024));
    
    hpa = page_alloc_contiguous(pages_needed);
    if (!hpa) {
        kprintf("NPT: Failed to allocate guest memory\n");
        return -ENOMEM;
    }
    
    ctx->guest_memory_base = hpa;
    
    /* Zero the guest memory */
    memset((void *)hpa, 0, ctx->guest_memory_size);
    
    kprintf("NPT: Guest memory at HPA 0x%llx - 0x%llx\n",
            (unsigned long long)hpa,
            (unsigned long long)(hpa + ctx->guest_memory_size - 1));
    
    /* Map the entire range: GPA 0 -> HPA base */
    ret = npt_map_range(ctx, 0, hpa, ctx->guest_memory_size, NPT_RW);
    if (ret < 0) {
        kprintf("NPT: Failed to map guest memory range\n");
        page_free_contiguous((void *)(uintptr_t)hpa, pages_needed);
        ctx->guest_memory_base = 0;
        return ret;
    }
    
    kprintf("NPT: Identity map complete: GPA 0x0 - 0x%llx\n",
            (unsigned long long)(ctx->guest_memory_size - 1));
    
    return 0;
}

void npt_invalidate(npt_context_t *ctx, uint64_t gpa, uint32_t asid)
{
    (void)ctx;
    
    /* Use INVLPGA if available, otherwise flush via CR3 reload */
    if (gpa == 0) {
        /* Flush all TLB entries for this ASID */
        __asm__ volatile(
            /* INVLPGA (opcode 0F 01 DF): flush the ASID in ECX for the address
             * in rAX. Byte-encoded for portability — clang's integrated
             * assembler rejects the `invlpga %0, %1` operand form that GAS
             * accepts. The "a"/"c" constraints still load rAX/rCX. */
            ".byte 0x0F, 0x01, 0xDF"
            :
            : "a"(0), "c"(asid)
            : "memory"
        );
    } else {
        /* Flush specific GPA */
        __asm__ volatile(
            "invlpga %0, %1"
            :
            : "a"(gpa), "c"(asid)
            : "memory"
        );
    }
}

void npt_dump_mappings(npt_context_t *ctx)
{
    if (!ctx || !ctx->pml4) {
        kprintf("NPT: No context to dump\n");
        return;
    }
    
    kprintf("\n=== NPT Mappings ===\n");
    kprintf("PML4 at 0x%llx\n", (unsigned long long)ctx->pml4_pa);
    
    int entries_shown = 0;
    const int max_entries = 10;
    
    for (int i = 0; i < NPT_ENTRIES_PER_TABLE && entries_shown < max_entries; i++) {
        npt_entry_t pml4e = ctx->pml4->entries[i];
        if (!(pml4e & NPT_PRESENT)) {
            continue;
        }
        
        uint64_t pml4_base = (uint64_t)i << 39;
        kprintf("  PML4[%3d] 0x%012llx: PDPT at 0x%llx\n",
                i, (unsigned long long)pml4_base,
                (unsigned long long)(pml4e & NPT_ADDR_MASK));
        
        npt_table_t *pdpt = (npt_table_t *)(pml4e & NPT_ADDR_MASK);
        
        for (int j = 0; j < NPT_ENTRIES_PER_TABLE && entries_shown < max_entries; j++) {
            npt_entry_t pdpte = pdpt->entries[j];
            if (!(pdpte & NPT_PRESENT)) {
                continue;
            }
            
            uint64_t pdpt_base = pml4_base | ((uint64_t)j << 30);
            
            if (pdpte & NPT_HUGE) {
                kprintf("    PDPT[%3d] 0x%012llx: 1GB -> HPA 0x%llx\n",
                        j, (unsigned long long)pdpt_base,
                        (unsigned long long)(pdpte & NPT_ADDR_MASK));
                entries_shown++;
                continue;
            }
            
            npt_table_t *pd = (npt_table_t *)(pdpte & NPT_ADDR_MASK);
            
            for (int k = 0; k < NPT_ENTRIES_PER_TABLE && entries_shown < max_entries; k++) {
                npt_entry_t pde = pd->entries[k];
                if (!(pde & NPT_PRESENT)) {
                    continue;
                }
                
                uint64_t pd_base = pdpt_base | ((uint64_t)k << 21);
                
                if (pde & NPT_HUGE) {
                    kprintf("      PD[%3d] 0x%012llx: 2MB -> HPA 0x%llx\n",
                            k, (unsigned long long)pd_base,
                            (unsigned long long)(pde & NPT_ADDR_MASK));
                    entries_shown++;
                } else {
                    kprintf("      PD[%3d] 0x%012llx: PT at 0x%llx\n",
                            k, (unsigned long long)pd_base,
                            (unsigned long long)(pde & NPT_ADDR_MASK));
                    entries_shown++;
                }
            }
        }
    }
    
    if (entries_shown >= max_entries) {
        kprintf("  ... (showing first %d entries)\n", max_entries);
    }
    
    kprintf("====================\n\n");
}

void npt_dump_stats(npt_context_t *ctx)
{
    if (!ctx) {
        kprintf("NPT: No context\n");
        return;
    }
    
    kprintf("\n=== NPT Statistics ===\n");
    kprintf("Guest memory:     %llu KB (%llu MB)\n",
            (unsigned long long)(ctx->guest_memory_size / 1024),
            (unsigned long long)(ctx->guest_memory_size / (1024 * 1024)));
    kprintf("Guest mem base:   0x%llx\n",
            (unsigned long long)ctx->guest_memory_base);
    kprintf("PML4 address:     0x%llx\n",
            (unsigned long long)ctx->pml4_pa);
    kprintf("Pages mapped:     %llu (4KB equivalent)\n",
            (unsigned long long)ctx->pages_mapped);
    kprintf("2MB huge pages:   %llu\n",
            (unsigned long long)ctx->huge_pages_2m);
    kprintf("1GB huge pages:   %llu\n",
            (unsigned long long)ctx->huge_pages_1g);
    kprintf("Page tables:      %llu\n",
            (unsigned long long)ctx->tables_allocated);
    kprintf("Page faults:      %llu\n",
            (unsigned long long)ctx->page_faults);
    kprintf("======================\n\n");
}
