/* ===========================================================================
 * QuantaVirt Hypervisor - Nested Page Table Definitions
 * File: hypervisor/arch/x86_64/svm/npt.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Nested Page Table (NPT) structures and definitions.
 * NPT provides hardware-assisted second-level address translation for VMs.
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Chapter 15.25
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SVM_NPT_H
#define QUANTAVIRT_SVM_NPT_H

#include <boot/types.h>

/* ===========================================================================
 * NPT Constants
 * ===========================================================================
 */

/* Page sizes */
#define NPT_PAGE_SIZE_4K        0x1000ULL
#define NPT_PAGE_SIZE_2M        0x200000ULL
#define NPT_PAGE_SIZE_1G        0x40000000ULL

/* Page table structure */
#define NPT_ENTRIES_PER_TABLE   512
#define NPT_TABLE_SIZE          4096

/* Virtual address decomposition */
#define NPT_PML4_SHIFT          39
#define NPT_PDPT_SHIFT          30
#define NPT_PD_SHIFT            21
#define NPT_PT_SHIFT            12

#define NPT_INDEX_MASK          0x1FF   /* 9 bits */

/* Physical address mask (52 bits supported) */
#define NPT_PHYS_ADDR_MASK      0x000FFFFFFFFFF000ULL
#define NPT_ADDR_MASK           NPT_PHYS_ADDR_MASK

/* Offset masks for address translation */
#define NPT_OFFSET_MASK_4K      0x000000000000FFFULL   /* Bits 0-11 */
#define NPT_OFFSET_MASK_2M      0x00000000001FFFFFULL  /* Bits 0-20 */
#define NPT_OFFSET_MASK_1G      0x000000003FFFFFFFULL  /* Bits 0-29 */

/* ===========================================================================
 * NPT Entry Flags (same as standard x86-64 page tables)
 * ===========================================================================
 */

/* Present bit - entry is valid */
#define NPT_PRESENT             (1ULL << 0)

/* Read/Write - if set, writes allowed */
#define NPT_WRITABLE            (1ULL << 1)

/* User/Supervisor - if set, user-mode access allowed */
#define NPT_USER                (1ULL << 2)

/* Write-through caching */
#define NPT_WRITE_THROUGH       (1ULL << 3)

/* Cache disable */
#define NPT_CACHE_DISABLE       (1ULL << 4)

/* Accessed - set by hardware on access */
#define NPT_ACCESSED            (1ULL << 5)

/* Dirty - set by hardware on write (for leaf entries) */
#define NPT_DIRTY               (1ULL << 6)

/* Page size - if set, this is a large page (2M at PD level, 1G at PDPT level) */
#define NPT_LARGE_PAGE          (1ULL << 7)

/* Global page - TLB entry not invalidated on CR3 switch */
#define NPT_GLOBAL              (1ULL << 8)

/* Available bits for software use */
#define NPT_SW_BIT0             (1ULL << 9)
#define NPT_SW_BIT1             (1ULL << 10)
#define NPT_SW_BIT2             (1ULL << 11)

/* No-execute bit (requires NX support) */
#define NPT_NX                  (1ULL << 63)

/* Software-defined flags (using available bits) */
#define NPT_SW_ALLOCATED        NPT_SW_BIT0     /* Page table was allocated by us */
#define NPT_SW_COW              NPT_SW_BIT1     /* Copy-on-write page */
#define NPT_SW_SHARED           NPT_SW_BIT2     /* Shared page */

/* ===========================================================================
 * NPT Fault (Nested Page Fault) Exit Info
 * ===========================================================================
 */

/* #NPF exit info 1 bits (from EXITINFO1 in VMCB) */
#define NPF_PRESENT             (1ULL << 0)     /* Page was present */
#define NPF_WRITE               (1ULL << 1)     /* Fault was on write */
#define NPF_USER                (1ULL << 2)     /* Fault from user mode */
#define NPF_RESERVED            (1ULL << 3)     /* Reserved bit violation */
#define NPF_RSVD                NPF_RESERVED
#define NPF_FETCH               (1ULL << 4)     /* Fault on instruction fetch */
#define NPF_PROTECTION          (1ULL << 5)     /* Protection violation */
#define NPF_SHADOW_STACK        (1ULL << 6)     /* Shadow stack access */
#define NPF_GUEST_FINAL         (1ULL << 32)    /* Final guest translation */
#define NPF_GUEST_GPT           (1ULL << 33)    /* Guest page table fault */

/* ===========================================================================
 * Memory Types for NPT Entries
 * ===========================================================================
 */

/* Memory type encoding (in PAT bits) */
typedef enum {
    NPT_MEM_TYPE_UC = 0,        /* Uncacheable */
    NPT_MEM_TYPE_WC = 1,        /* Write-combining */
    NPT_MEM_TYPE_WT = 4,        /* Write-through */
    NPT_MEM_TYPE_WP = 5,        /* Write-protect */
    NPT_MEM_TYPE_WB = 6,        /* Write-back */
} npt_mem_type_t;

/* ===========================================================================
 * NPT Data Structures
 * ===========================================================================
 */

/**
 * NPT entry (64-bit)
 */
typedef uint64_t npt_entry_t;

/**
 * NPT table (512 entries, 4KB aligned)
 */
typedef struct __attribute__((aligned(NPT_TABLE_SIZE))) {
    npt_entry_t entries[NPT_ENTRIES_PER_TABLE];
} npt_table_t;

_Static_assert(sizeof(npt_table_t) == NPT_TABLE_SIZE, "NPT table must be 4KB");

/**
 * NPT memory region descriptor
 */
typedef struct {
    uint64_t    gpa;            /* Guest Physical Address start */
    uint64_t    hpa;            /* Host Physical Address start */
    uint64_t    size;           /* Region size in bytes */
    uint64_t    flags;          /* NPT flags (permissions) */
    npt_mem_type_t mem_type;    /* Memory caching type */
} npt_region_t;

/**
 * NPT context for a VM
 */
typedef struct {
    /* PML4 table (root of 4-level paging) */
    npt_table_t *pml4;
    uint64_t    pml4_pa;

    /* Aggregate statistics */
    uint64_t    table_count;    /* Total number of page tables allocated */
    uint64_t    page_count;     /* Total number of pages mapped */
    uint64_t    npf_count;      /* Number of nested page faults handled */

    /* Per-level statistics */
    uint64_t    pml4_count;     /* Number of PML4 tables allocated */
    uint64_t    pdpt_count;     /* Number of PDPT tables allocated */
    uint64_t    pd_count;       /* Number of PD tables allocated */
    uint64_t    pt_count;       /* Number of PT tables allocated */

    uint64_t    pages_4k;       /* Number of 4K pages mapped */
    uint64_t    pages_2m;       /* Number of 2M pages mapped */
    uint64_t    pages_1g;       /* Number of 1G pages mapped */

    /* Flags */
    bool        use_large_pages;/* Attempt 2M/1G large page mappings */
    bool        nx_enabled;     /* NX bit support enabled */
    bool        initialized;    /* Context is initialized */
} npt_context_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * Create a new NPT context
 * 
 * Allocates and initializes the PML4 root table.
 *
 * @return      Pointer to NPT context, or NULL on failure
 */
npt_context_t *npt_create(void);

/**
 * Destroy an NPT context
 *
 * Frees all page tables and the context structure.
 *
 * @param ctx   NPT context to destroy
 */
void npt_destroy(npt_context_t *ctx);

/**
 * Create identity mapping for physical memory
 *
 * Maps GPA == HPA for the specified range, using large pages where possible.
 *
 * @param ctx       NPT context
 * @param start_pa  Start physical address (must be page-aligned)
 * @param size      Size in bytes (will be rounded up to page boundary)
 * @param flags     NPT flags (permissions)
 * @return          0 on success, negative error code on failure
 */
int npt_map_identity(npt_context_t *ctx, uint64_t start_pa, uint64_t size, 
                     uint64_t flags);

/**
 * Map a 4KB page
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address (4K aligned)
 * @param hpa       Host Physical Address (4K aligned)
 * @param flags     NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_map_page_4k(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t flags);

/**
 * Map a 2MB large page
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address (2M aligned)
 * @param hpa       Host Physical Address (2M aligned)
 * @param flags     NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_map_page_2m(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t flags);

/**
 * Map a 1GB huge page
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address (1G aligned)
 * @param hpa       Host Physical Address (1G aligned)
 * @param flags     NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_map_page_1g(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t flags);

/**
 * Map a memory region
 *
 * Maps an arbitrary GPA range to an HPA range.
 *
 * @param ctx       NPT context
 * @param region    Region descriptor
 * @return          0 on success, negative error code on failure
 */
int npt_map_region(npt_context_t *ctx, const npt_region_t *region);

/**
 * Unmap a 4KB page
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address (4K aligned)
 * @return          0 on success, negative error code on failure
 */
int npt_unmap_page_4k(npt_context_t *ctx, uint64_t gpa);

/**
 * Unmap a memory region
 *
 * @param ctx       NPT context  
 * @param gpa       Start Guest Physical Address
 * @param size      Size in bytes
 * @return          0 on success, negative error code on failure
 */
int npt_unmap_region(npt_context_t *ctx, uint64_t gpa, uint64_t size);

/**
 * Set permissions on a mapped page
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address
 * @param flags     New NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_set_permissions(npt_context_t *ctx, uint64_t gpa, uint64_t flags);

/**
 * Get permissions for a mapped page
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address
 * @param flags     Output: current NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_get_permissions(npt_context_t *ctx, uint64_t gpa, uint64_t *flags);

/**
 * Translate GPA to HPA
 *
 * Walks the NPT to translate a guest physical address.
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address
 * @param hpa       Output: Host Physical Address
 * @return          0 on success, negative error code on failure
 */
int npt_translate(npt_context_t *ctx, uint64_t gpa, uint64_t *hpa);

/**
 * Invalidate TLB entry for a GPA
 *
 * @param ctx       NPT context (for ASID)
 * @param gpa       Guest Physical Address
 * @param asid      ASID of the guest
 */
void npt_flush_gpa(npt_context_t *ctx, uint64_t gpa, uint32_t asid);

/**
 * Invalidate all TLB entries for an ASID
 *
 * @param asid      ASID to flush
 */
void npt_flush_asid(uint32_t asid);

/**
 * Invalidate all NPT TLB entries
 */
void npt_flush_all(void);

/**
 * Handle a nested page fault
 *
 * @param ctx       NPT context
 * @param gpa       Faulting Guest Physical Address
 * @param error     Error code from EXITINFO1
 * @return          0 if fault handled, negative error code otherwise
 */
int npt_handle_fault(npt_context_t *ctx, uint64_t gpa, uint64_t error);

/**
 * Dump NPT entry for debugging
 *
 * @param ctx       NPT context
 * @param gpa       Guest Physical Address
 */
void npt_dump_entry(npt_context_t *ctx, uint64_t gpa);

/**
 * Dump NPT statistics
 *
 * @param ctx       NPT context
 */
void npt_dump_stats(npt_context_t *ctx);

/* ===========================================================================
 * Inline Helper Functions
 * ===========================================================================
 */

/**
 * Extract PML4 index from address
 */
static inline uint64_t npt_pml4_index(uint64_t addr)
{
    return (addr >> NPT_PML4_SHIFT) & NPT_INDEX_MASK;
}

/**
 * Extract PDPT index from address
 */
static inline uint64_t npt_pdpt_index(uint64_t addr)
{
    return (addr >> NPT_PDPT_SHIFT) & NPT_INDEX_MASK;
}

/**
 * Extract PD index from address
 */
static inline uint64_t npt_pd_index(uint64_t addr)
{
    return (addr >> NPT_PD_SHIFT) & NPT_INDEX_MASK;
}

/**
 * Extract PT index from address
 */
static inline uint64_t npt_pt_index(uint64_t addr)
{
    return (addr >> NPT_PT_SHIFT) & NPT_INDEX_MASK;
}

/**
 * Check if NPT entry is present
 */
static inline bool npt_entry_present(npt_entry_t entry)
{
    return (entry & NPT_PRESENT) != 0;
}

/**
 * Check if NPT entry is a large page
 */
static inline bool npt_entry_large(npt_entry_t entry)
{
    return (entry & NPT_LARGE_PAGE) != 0;
}

/**
 * Alias: Check if NPT entry is a large page
 */
static inline bool npt_entry_is_large(npt_entry_t entry)
{
    return npt_entry_large(entry);
}

/**
 * Extract physical address from NPT entry
 */
static inline uint64_t npt_entry_addr(npt_entry_t entry)
{
    return entry & NPT_PHYS_ADDR_MASK;
}

/**
 * Create an NPT entry
 */
static inline npt_entry_t npt_make_entry(uint64_t phys_addr, uint64_t flags)
{
    return (phys_addr & NPT_PHYS_ADDR_MASK) | flags;
}

/**
 * Check if address is 4KB aligned
 */
static inline bool npt_is_4k_aligned(uint64_t addr)
{
    return (addr & (NPT_PAGE_SIZE_4K - 1)) == 0;
}

/* Alias used by npt.c */
static inline bool npt_is_aligned_4k(uint64_t addr)
{
    return npt_is_4k_aligned(addr);
}

/**
 * Check if address is 2MB aligned
 */
static inline bool npt_is_2m_aligned(uint64_t addr)
{
    return (addr & (NPT_PAGE_SIZE_2M - 1)) == 0;
}

/* Alias used by npt.c */
static inline bool npt_is_aligned_2m(uint64_t addr)
{
    return npt_is_2m_aligned(addr);
}

/**
 * Check if address is 1GB aligned
 */
static inline bool npt_is_1g_aligned(uint64_t addr)
{
    return (addr & (NPT_PAGE_SIZE_1G - 1)) == 0;
}

/* Alias used by npt.c */
static inline bool npt_is_aligned_1g(uint64_t addr)
{
    return npt_is_1g_aligned(addr);
}

/**
 * Create an NPT table (non-leaf) entry pointing to a child table
 */
static inline npt_entry_t npt_make_table_entry(uint64_t table_pa, uint64_t flags)
{
    return (table_pa & NPT_PHYS_ADDR_MASK) | flags | NPT_PRESENT;
}

/**
 * Create an NPT 4KB page entry
 */
static inline npt_entry_t npt_make_page_entry_4k(uint64_t hpa, uint64_t flags)
{
    return (hpa & NPT_PHYS_ADDR_MASK) | flags | NPT_PRESENT;
}

/**
 * Create an NPT 2MB large page entry
 */
static inline npt_entry_t npt_make_page_entry_2m(uint64_t hpa, uint64_t flags)
{
    return (hpa & NPT_PHYS_ADDR_MASK) | flags | NPT_PRESENT | NPT_LARGE_PAGE;
}

/**
 * Create an NPT 1GB huge page entry
 */
static inline npt_entry_t npt_make_page_entry_1g(uint64_t hpa, uint64_t flags)
{
    return (hpa & NPT_PHYS_ADDR_MASK) | flags | NPT_PRESENT | NPT_LARGE_PAGE;
}

/* ===========================================================================
 * Common Flag Combinations
 * ===========================================================================
 */

/* Read-only page */
#define NPT_FLAGS_READ          (NPT_PRESENT | NPT_USER)

/* Read-write page */
#define NPT_FLAGS_RW            (NPT_PRESENT | NPT_WRITABLE | NPT_USER)

/* MMIO region (uncacheable, read-write) */
#define NPT_FLAGS_MMIO          (NPT_PRESENT | NPT_WRITABLE | NPT_USER | \
                                 NPT_CACHE_DISABLE | NPT_WRITE_THROUGH)

/* Normal RAM (write-back, read-write) */
#define NPT_FLAGS_RAM           (NPT_PRESENT | NPT_WRITABLE | NPT_USER)

/* ROM (read-only, normal caching) */
#define NPT_FLAGS_ROM           (NPT_PRESENT | NPT_USER)

/* Executable code (no write, no NX) */
#define NPT_FLAGS_CODE          (NPT_PRESENT | NPT_USER)

/* Data page (read-write, no execute) */
#define NPT_FLAGS_DATA          (NPT_PRESENT | NPT_WRITABLE | NPT_USER | NPT_NX)

#endif /* QUANTAVIRT_SVM_NPT_H */
