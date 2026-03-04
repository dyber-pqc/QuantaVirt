/* ===========================================================================
 * QuantaVirt Hypervisor - Nested Page Tables (NPT)
 * File: boot/include/boot/npt.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Nested Page Tables implementation for second-level address translation.
 * 
 * NPT provides hardware-assisted memory virtualization by translating
 * Guest Physical Addresses (GPA) to Host Physical Addresses (HPA).
 * 
 * Page table structure (same as x86-64 4-level paging):
 *   PML4 -> PDPT -> PD -> PT
 *   
 * We support both 4KB pages and 2MB large pages for efficiency.
 * 
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Chapter 15.25
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_NPT_H
#define QUANTAVIRT_BOOT_NPT_H

#include <boot/types.h>

/* ===========================================================================
 * NPT Constants
 * ===========================================================================
 */

/* Page sizes */
#define NPT_PAGE_SIZE_4K        0x1000ULL           /* 4 KB */
#define NPT_PAGE_SIZE_2M        0x200000ULL         /* 2 MB */
#define NPT_PAGE_SIZE_1G        0x40000000ULL       /* 1 GB */

/* Page table entry counts */
#define NPT_ENTRIES_PER_TABLE   512

/* Address masks for extracting physical address from entries */
#define NPT_ADDR_MASK           0x000FFFFFFFFFF000ULL  /* Bits 12-51 (for 4KB) */
#define NPT_ADDR_MASK_4K        0x000FFFFFFFFFF000ULL  /* Bits 12-51 */
#define NPT_ADDR_MASK_2M        0x000FFFFFFFE00000ULL  /* Bits 21-51 */
#define NPT_ADDR_MASK_1G        0x000FFFFFC0000000ULL  /* Bits 30-51 */

/* Index extraction macros */
#define NPT_PML4_INDEX(addr)    (((addr) >> 39) & 0x1FF)
#define NPT_PDPT_INDEX(addr)    (((addr) >> 30) & 0x1FF)
#define NPT_PD_INDEX(addr)      (((addr) >> 21) & 0x1FF)
#define NPT_PT_INDEX(addr)      (((addr) >> 12) & 0x1FF)
#define NPT_PAGE_OFFSET(addr)   ((addr) & 0xFFF)

/* Coverage per level */
#define NPT_PML4_COVERAGE       (512ULL * 1024 * 1024 * 1024 * 1024)  /* 512 TB */
#define NPT_PDPT_COVERAGE       (1ULL * 1024 * 1024 * 1024)           /* 1 GB */
#define NPT_PD_COVERAGE         (2ULL * 1024 * 1024)                  /* 2 MB */
#define NPT_PT_COVERAGE         (4ULL * 1024)                         /* 4 KB */

/* ===========================================================================
 * NPT Entry Flags (same as standard x86-64 page table entries)
 * ===========================================================================
 */

#define NPT_PRESENT             (1ULL << 0)     /* Page is present */
#define NPT_WRITABLE            (1ULL << 1)     /* Page is writable */
#define NPT_USER                (1ULL << 2)     /* User-mode accessible */
#define NPT_WRITE_THROUGH       (1ULL << 3)     /* Write-through caching */
#define NPT_CACHE_DISABLE       (1ULL << 4)     /* Disable caching */
#define NPT_ACCESSED            (1ULL << 5)     /* Page was accessed */
#define NPT_DIRTY               (1ULL << 6)     /* Page was written (large pages) */
#define NPT_LARGE_PAGE          (1ULL << 7)     /* 2MB or 1GB page */
#define NPT_HUGE                NPT_LARGE_PAGE  /* Alias for LARGE_PAGE */
#define NPT_GLOBAL              (1ULL << 8)     /* Global page (ignored in NPT) */
#define NPT_NO_EXECUTE          (1ULL << 63)    /* No execute */

/* Common flag combinations */
#define NPT_RW                  (NPT_PRESENT | NPT_WRITABLE)
#define NPT_RW_USER             (NPT_PRESENT | NPT_WRITABLE | NPT_USER)
#define NPT_FLAGS_RW            (NPT_PRESENT | NPT_WRITABLE | NPT_USER)
#define NPT_FLAGS_RO            (NPT_PRESENT | NPT_USER)
#define NPT_FLAGS_RWX           (NPT_PRESENT | NPT_WRITABLE | NPT_USER)
#define NPT_FLAGS_RX            (NPT_PRESENT | NPT_USER)

/* Large page flags */
#define NPT_FLAGS_RW_2M         (NPT_FLAGS_RW | NPT_LARGE_PAGE)
#define NPT_FLAGS_RW_1G         (NPT_FLAGS_RW | NPT_LARGE_PAGE)

/* Memory type encoding in PAT (bits 3, 4, 7 for large pages) */
#define NPT_MT_UC               0                   /* Uncacheable */
#define NPT_MT_WC               1                   /* Write Combining */
#define NPT_MT_WT               4                   /* Write Through */
#define NPT_MT_WP               5                   /* Write Protect */
#define NPT_MT_WB               6                   /* Write Back */
#define NPT_MT_UCM              7                   /* Uncached (UC-) */

/* ===========================================================================
 * NPT Page Fault Error Codes (EXITINFO1 for NPF exit)
 * ===========================================================================
 */

#define NPT_ERR_PRESENT         (1ULL << 0)     /* Fault caused by present page */
#define NPT_ERR_WRITE           (1ULL << 1)     /* Fault caused by write */
#define NPT_ERR_USER            (1ULL << 2)     /* Fault from user mode */
#define NPT_ERR_RESERVED        (1ULL << 3)     /* Reserved bit violation */
#define NPT_ERR_FETCH           (1ULL << 4)     /* Fault caused by instruction fetch */

/* AMD-specific NPF error bits */
#define NPT_ERR_FINAL_ADDR      (1ULL << 32)    /* Fault at final GPA translation */
#define NPT_ERR_GUEST_TLB       (1ULL << 33)    /* Fault in guest page tables */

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
typedef struct npt_table {
    npt_entry_t entries[NPT_ENTRIES_PER_TABLE];
} __attribute__((aligned(4096))) npt_table_t;

/**
 * NPT memory region descriptor
 * Describes a contiguous region of guest physical memory
 */
typedef struct npt_region {
    uint64_t gpa_start;         /* Guest physical address start */
    uint64_t hpa_start;         /* Host physical address start */
    uint64_t size;              /* Region size in bytes */
    uint64_t flags;             /* NPT flags for this region */
    const char *name;           /* Region name (for debugging) */
} npt_region_t;

/**
 * NPT fault information
 * Parsed from EXITINFO1/EXITINFO2 on NPF exit
 */
typedef struct npt_fault_info {
    uint64_t gpa;               /* Faulting guest physical address */
    bool present;               /* Page was present */
    bool write;                 /* Fault on write access */
    bool user;                  /* Fault from user mode */
    bool reserved;              /* Reserved bit violation */
    bool fetch;                 /* Fault on instruction fetch */
    bool final_translation;     /* Fault at final address translation */
    bool guest_page_table;      /* Fault in guest page table walk */
} npt_fault_info_t;

/**
 * NPT context for a VM/vCPU
 * Holds the root page table and tracking information
 * 
 * Note: This is named struct to allow forward declaration in svm.h
 */
typedef struct npt_context {
    /* Root page table */
    npt_table_t *pml4;          /* Virtual address of PML4 table */
    uint64_t pml4_pa;           /* Physical address of PML4 table */
    
    /* Guest memory allocation */
    uint64_t guest_memory_base; /* Host physical address of guest memory */
    uint64_t guest_memory_size; /* Size of guest memory in bytes */
    
    /* Statistics */
    uint64_t tables_allocated;  /* Number of page tables allocated */
    uint64_t pages_mapped;      /* Total 4KB-equivalent pages mapped */
    uint64_t huge_pages_2m;     /* Number of 2MB huge pages */
    uint64_t huge_pages_1g;     /* Number of 1GB huge pages */
    uint64_t page_faults;       /* Number of NPF exits handled */
    
    /* Flags */
    bool initialized;           /* NPT context is initialized */
} npt_context_t;

/* ===========================================================================
 * NPT API Functions
 * ===========================================================================
 */

/**
 * Initialize the NPT subsystem
 * 
 * @return  0 on success, negative error code on failure
 */
int npt_init(void);

/**
 * Check if NPT is supported by the CPU
 * 
 * @return  true if NPT is available
 */
bool npt_is_supported(void);

/**
 * Create a new NPT context
 * 
 * Allocates the root PML4 table and initializes the context.
 * 
 * @param guest_memory_size Maximum guest physical memory size
 * @return                  Pointer to NPT context, or NULL on failure
 */
npt_context_t *npt_create_context(uint64_t guest_memory_size);

/**
 * Destroy an NPT context
 * 
 * Frees all page tables associated with the context.
 * 
 * @param ctx       NPT context to destroy
 */
void npt_destroy_context(npt_context_t *ctx);

/**
 * Map a guest physical address to a host physical address (4KB page)
 * 
 * @param ctx       NPT context
 * @param gpa       Guest physical address (must be 4KB aligned)
 * @param hpa       Host physical address (must be 4KB aligned)
 * @param flags     NPT flags (NPT_PRESENT, NPT_WRITABLE, etc.)
 * @return          0 on success, negative error code on failure
 */
int npt_map_page(npt_context_t *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags);

/**
 * Map a 2MB large page
 * 
 * @param ctx       NPT context
 * @param gpa       Guest physical address (must be 2MB aligned)
 * @param hpa       Host physical address (must be 2MB aligned)
 * @param flags     NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_map_huge_2m(npt_context_t *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags);

/**
 * Map a 1GB huge page
 * 
 * @param ctx       NPT context
 * @param gpa       Guest physical address (must be 1GB aligned)
 * @param hpa       Host physical address (must be 1GB aligned)
 * @param flags     NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_map_huge_1g(npt_context_t *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags);

/**
 * Map a range of memory, using large pages where possible
 * 
 * @param ctx       NPT context
 * @param gpa       Guest physical address start
 * @param hpa       Host physical address start
 * @param size      Size in bytes
 * @param flags     NPT flags
 * @return          0 on success, negative error code on failure
 */
int npt_map_range(npt_context_t *ctx, uint64_t gpa, uint64_t hpa,
                  uint64_t size, uint64_t flags);

/**
 * Unmap a range of guest physical addresses
 * 
 * @param ctx       NPT context
 * @param gpa       Guest physical address start
 * @param size      Size in bytes
 * @return          0 on success, negative error code on failure
 */
int npt_unmap_range(npt_context_t *ctx, uint64_t gpa, uint64_t size);

/**
 * Translate a guest physical address to host physical address
 * 
 * Walks the NPT tables to perform translation.
 * 
 * @param ctx       NPT context
 * @param gpa       Guest physical address
 * @param hpa_out   Output: Host physical address
 * @return          0 on success, negative error code if not mapped
 */
int npt_translate(npt_context_t *ctx, uint64_t gpa, uint64_t *hpa_out);

/**
 * Parse NPF exit information into a fault info structure
 * 
 * @param exitinfo1     EXITINFO1 from VMCB
 * @param exitinfo2     EXITINFO2 from VMCB (contains GPA)
 * @param fault_out     Output: Parsed fault information
 */
void npt_parse_fault(uint64_t exitinfo1, uint64_t exitinfo2,
                     npt_fault_info_t *fault_out);

/**
 * Handle a nested page fault
 * 
 * Called from the NPF exit handler. May allocate demand-paged memory.
 * 
 * @param ctx           NPT context
 * @param fault         Parsed fault information
 * @return              0 if fault handled, negative if should inject #PF
 */
int npt_handle_fault(npt_context_t *ctx, const npt_fault_info_t *fault);

/**
 * Set up identity mapping for guest memory (GPA 0 -> HPA base)
 * 
 * Allocates host physical memory and maps it for the guest.
 * 
 * @param ctx       NPT context
 * @return          0 on success, negative error code on failure
 */
int npt_setup_identity_map(npt_context_t *ctx);

/**
 * Invalidate TLB entries for a guest physical address
 * 
 * Uses INVLPGA instruction if available.
 * 
 * @param ctx       NPT context (unused, for API consistency)
 * @param gpa       Guest physical address (0 to flush all)
 * @param asid      Address Space ID
 */
void npt_invalidate(npt_context_t *ctx, uint64_t gpa, uint32_t asid);

/**
 * Get the physical address of the root page table (for VMCB.N_CR3)
 * 
 * @param ctx       NPT context
 * @return          Physical address of PML4
 */
static inline uint64_t npt_get_cr3(const npt_context_t *ctx)
{
    return ctx ? ctx->pml4_pa : 0;
}

/* ===========================================================================
 * Debugging Functions
 * ===========================================================================
 */

/**
 * Dump NPT mappings for debugging
 * 
 * @param ctx       NPT context to dump
 */
void npt_dump_mappings(npt_context_t *ctx);

/**
 * Print NPT statistics
 * 
 * @param ctx       NPT context
 */
void npt_dump_stats(npt_context_t *ctx);

#endif /* QUANTAVIRT_BOOT_NPT_H */
