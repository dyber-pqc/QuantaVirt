/* ===========================================================================
 * QuantaVirt Hypervisor - AMD ASID Management
 * File: hypervisor/arch/x86_64/svm/asid.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Address Space Identifier (ASID) allocation and management for AMD SVM.
 *
 * ASIDs are used to tag TLB entries for different virtual machines,
 * avoiding the need to flush the TLB on every world switch.
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Section 15.16
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/page_alloc.h>
#include "vmcb.h"

/* ===========================================================================
 * Configuration
 * ===========================================================================
 */

/* Maximum number of ASIDs we support (hardware may support more) */
#define ASID_MAX_SUPPORTED      4096

/* ASID 0 is reserved for the host */
#define ASID_HOST               0
#define ASID_FIRST_GUEST        1

/* ===========================================================================
 * ASID Manager State
 * ===========================================================================
 */

typedef struct {
    /* Hardware limits */
    uint32_t max_asid;              /* Maximum ASID value from CPUID */
    uint32_t num_asids;             /* Number of available ASIDs (max_asid + 1) */
    
    /* Allocation tracking */
    uint8_t  *allocation_map;       /* Bitmap: 1 = allocated, 0 = free */
    uint32_t allocated_count;       /* Number of currently allocated ASIDs */
    uint32_t next_asid;             /* Hint for next allocation search */
    
    /* Generation tracking (for ASID recycling) */
    uint64_t generation;            /* Current generation number */
    uint64_t *asid_generation;      /* Generation when each ASID was allocated */
    
    /* Statistics */
    uint64_t alloc_count;           /* Total allocations */
    uint64_t free_count;            /* Total frees */
    uint64_t flush_count;           /* Total flushes triggered */
    uint64_t wrap_count;            /* ASID wraparounds */
    
    /* Synchronization (simple for now) */
    bool     initialized;
} asid_manager_t;

static asid_manager_t g_asid_mgr = {
    .initialized = false
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Set bit in allocation map
 */
static inline void asid_bitmap_set(uint32_t asid)
{
    if (g_asid_mgr.allocation_map && asid < g_asid_mgr.num_asids) {
        g_asid_mgr.allocation_map[asid / 8] |= (1U << (asid % 8));
    }
}

/**
 * Clear bit in allocation map
 */
static inline void asid_bitmap_clear(uint32_t asid)
{
    if (g_asid_mgr.allocation_map && asid < g_asid_mgr.num_asids) {
        g_asid_mgr.allocation_map[asid / 8] &= ~(1U << (asid % 8));
    }
}

/**
 * Test bit in allocation map
 */
static inline bool asid_bitmap_test(uint32_t asid)
{
    if (g_asid_mgr.allocation_map && asid < g_asid_mgr.num_asids) {
        return (g_asid_mgr.allocation_map[asid / 8] & (1U << (asid % 8))) != 0;
    }
    return true;  /* Assume allocated if no bitmap */
}

/**
 * Find first free ASID starting from hint
 */
static uint32_t asid_find_free(uint32_t hint)
{
    uint32_t asid;
    uint32_t count = 0;

    /* Start searching from hint */
    asid = hint;
    if (asid < ASID_FIRST_GUEST) {
        asid = ASID_FIRST_GUEST;
    }

    while (count < g_asid_mgr.num_asids) {
        if (!asid_bitmap_test(asid)) {
            return asid;  /* Found free ASID */
        }

        /* Move to next ASID */
        asid++;
        if (asid >= g_asid_mgr.num_asids) {
            asid = ASID_FIRST_GUEST;  /* Wrap around */
            g_asid_mgr.wrap_count++;
        }
        count++;
    }

    return 0;  /* No free ASID found */
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize ASID manager
 *
 * @param max_asid  Maximum ASID value from CPUID (hardware limit)
 * @return          0 on success, negative error code on failure
 */
int asid_init(uint32_t max_asid)
{
    uint32_t bitmap_bytes;
    uint32_t gen_array_size;

    if (g_asid_mgr.initialized) {
        print_str("[ASID] Already initialized\n");
        return 0;
    }

    print_str("[ASID] Initializing ASID manager, max_asid=");
    print_dec(max_asid);
    print_str("\n");

    /* Validate and limit */
    if (max_asid == 0) {
        max_asid = 1;  /* At least 1 guest ASID */
    }
    if (max_asid > ASID_MAX_SUPPORTED) {
        max_asid = ASID_MAX_SUPPORTED;
    }

    g_asid_mgr.max_asid = max_asid;
    g_asid_mgr.num_asids = max_asid + 1;  /* Including ASID 0 */

    /* Allocate bitmap (1 bit per ASID) */
    bitmap_bytes = (g_asid_mgr.num_asids + 7) / 8;
    g_asid_mgr.allocation_map = (uint8_t *)page_alloc_zero();
    if (!g_asid_mgr.allocation_map) {
        print_str("[ASID] Failed to allocate bitmap\n");
        return -ENOMEM;
    }
    memset(g_asid_mgr.allocation_map, 0, bitmap_bytes);

    /* Mark ASID 0 (host) as allocated */
    asid_bitmap_set(ASID_HOST);

    /* Allocate generation tracking array */
    gen_array_size = g_asid_mgr.num_asids * sizeof(uint64_t);
    g_asid_mgr.asid_generation = (uint64_t *)page_alloc_zero();
    if (!g_asid_mgr.asid_generation) {
        print_str("[ASID] Failed to allocate generation array\n");
        page_free(g_asid_mgr.allocation_map);
        g_asid_mgr.allocation_map = NULL;
        return -ENOMEM;
    }
    memset(g_asid_mgr.asid_generation, 0, gen_array_size);

    /* Initialize state */
    g_asid_mgr.allocated_count = 1;  /* Host ASID */
    g_asid_mgr.next_asid = ASID_FIRST_GUEST;
    g_asid_mgr.generation = 1;
    g_asid_mgr.alloc_count = 0;
    g_asid_mgr.free_count = 0;
    g_asid_mgr.flush_count = 0;
    g_asid_mgr.wrap_count = 0;
    g_asid_mgr.initialized = true;

    print_str("[ASID] Initialized with ");
    print_dec(g_asid_mgr.num_asids - 1);
    print_str(" guest ASIDs available\n");

    return 0;
}

/**
 * Shutdown ASID manager
 */
void asid_shutdown(void)
{
    if (!g_asid_mgr.initialized) {
        return;
    }

    print_str("[ASID] Shutting down (");
    print_dec(g_asid_mgr.alloc_count);
    print_str(" allocs, ");
    print_dec(g_asid_mgr.free_count);
    print_str(" frees)\n");

    if (g_asid_mgr.allocation_map) {
        page_free(g_asid_mgr.allocation_map);
        g_asid_mgr.allocation_map = NULL;
    }

    if (g_asid_mgr.asid_generation) {
        page_free(g_asid_mgr.asid_generation);
        g_asid_mgr.asid_generation = NULL;
    }

    g_asid_mgr.initialized = false;
}

/**
 * Allocate an ASID for a vCPU
 *
 * @param generation    Output: generation number for this allocation
 * @return              Valid ASID (>= 1), or 0 on failure
 */
uint32_t asid_alloc(uint64_t *generation)
{
    uint32_t asid;

    if (!g_asid_mgr.initialized) {
        /* Fallback: simple allocation */
        static uint32_t fallback_asid = ASID_FIRST_GUEST;
        asid = fallback_asid++;
        if (fallback_asid > 255) {
            fallback_asid = ASID_FIRST_GUEST;
        }
        if (generation) *generation = 0;
        return asid;
    }

    /* Find a free ASID */
    asid = asid_find_free(g_asid_mgr.next_asid);
    
    if (asid == 0) {
        /* All ASIDs in use - need to flush and start over */
        print_str("[ASID] All ASIDs in use, triggering global flush\n");
        g_asid_mgr.generation++;
        g_asid_mgr.flush_count++;
        
        /* Clear all allocations except host */
        memset(g_asid_mgr.allocation_map, 0,
               (g_asid_mgr.num_asids + 7) / 8);
        asid_bitmap_set(ASID_HOST);
        g_asid_mgr.allocated_count = 1;
        
        /* Retry allocation */
        asid = asid_find_free(ASID_FIRST_GUEST);
        if (asid == 0) {
            print_str("[ASID] CRITICAL: Cannot allocate ASID\n");
            return 0;
        }
    }

    /* Mark as allocated */
    asid_bitmap_set(asid);
    g_asid_mgr.asid_generation[asid] = g_asid_mgr.generation;
    g_asid_mgr.allocated_count++;
    g_asid_mgr.alloc_count++;
    
    /* Update hint for next allocation */
    g_asid_mgr.next_asid = asid + 1;
    if (g_asid_mgr.next_asid >= g_asid_mgr.num_asids) {
        g_asid_mgr.next_asid = ASID_FIRST_GUEST;
    }

    if (generation) {
        *generation = g_asid_mgr.generation;
    }

    return asid;
}

/**
 * Free an allocated ASID
 *
 * @param asid  ASID to free
 */
void asid_free(uint32_t asid)
{
    if (!g_asid_mgr.initialized) {
        return;
    }

    if (asid < ASID_FIRST_GUEST || asid >= g_asid_mgr.num_asids) {
        print_str("[ASID] Invalid ASID to free: ");
        print_dec(asid);
        print_str("\n");
        return;
    }

    if (!asid_bitmap_test(asid)) {
        print_str("[ASID] Warning: freeing unallocated ASID ");
        print_dec(asid);
        print_str("\n");
        return;
    }

    asid_bitmap_clear(asid);
    g_asid_mgr.asid_generation[asid] = 0;
    g_asid_mgr.allocated_count--;
    g_asid_mgr.free_count++;
}

/**
 * Check if an ASID needs TLB flush (generation mismatch)
 *
 * @param asid          ASID to check
 * @param generation    Generation when ASID was allocated
 * @return              true if flush needed, false otherwise
 */
bool asid_needs_flush(uint32_t asid, uint64_t generation)
{
    if (!g_asid_mgr.initialized) {
        return false;
    }

    if (asid >= g_asid_mgr.num_asids) {
        return true;
    }

    /* If generation doesn't match, TLB entries are stale */
    return (generation != g_asid_mgr.generation);
}

/**
 * Get the current ASID generation
 */
uint64_t asid_get_generation(void)
{
    return g_asid_mgr.generation;
}

/**
 * Get the number of available ASIDs
 */
uint32_t asid_get_count(void)
{
    if (!g_asid_mgr.initialized) {
        return 256;  /* Default estimate */
    }
    return g_asid_mgr.num_asids - 1;  /* Excluding host ASID 0 */
}

/**
 * Get the number of currently allocated ASIDs
 */
uint32_t asid_get_allocated(void)
{
    if (!g_asid_mgr.initialized) {
        return 0;
    }
    return g_asid_mgr.allocated_count - 1;  /* Excluding host */
}

/**
 * Dump ASID manager state
 */
void asid_dump_state(void)
{
    print_str("\n=== ASID Manager State ===\n");
    print_str("Initialized: ");
    print_str(g_asid_mgr.initialized ? "yes" : "no");
    print_str("\n");
    
    if (!g_asid_mgr.initialized) {
        print_str("==========================\n\n");
        return;
    }

    print_str("Max ASID: ");
    print_dec(g_asid_mgr.max_asid);
    print_str("\n");
    print_str("Number of ASIDs: ");
    print_dec(g_asid_mgr.num_asids);
    print_str("\n");
    print_str("Allocated: ");
    print_dec(g_asid_mgr.allocated_count);
    print_str("\n");
    print_str("Available: ");
    print_dec(g_asid_mgr.num_asids - g_asid_mgr.allocated_count);
    print_str("\n");
    print_str("Current generation: ");
    print_dec(g_asid_mgr.generation);
    print_str("\n");
    print_str("Next allocation hint: ");
    print_dec(g_asid_mgr.next_asid);
    print_str("\n");
    
    print_str("\nStatistics:\n");
    print_str("  Total allocations: ");
    print_dec(g_asid_mgr.alloc_count);
    print_str("\n");
    print_str("  Total frees: ");
    print_dec(g_asid_mgr.free_count);
    print_str("\n");
    print_str("  Global flushes: ");
    print_dec(g_asid_mgr.flush_count);
    print_str("\n");
    print_str("  Wraparounds: ");
    print_dec(g_asid_mgr.wrap_count);
    print_str("\n");
    
    print_str("==========================\n\n");
}

/* ===========================================================================
 * TLB Control Helpers
 * ===========================================================================
 */

/**
 * Determine TLB control value for VMCB based on ASID state
 *
 * @param asid          vCPU's ASID
 * @param generation    vCPU's ASID generation
 * @param first_run     true if this is first VMRUN for this vCPU
 * @return              TLB control value for VMCB
 */
uint8_t asid_get_tlb_control(uint32_t asid, uint64_t generation, bool first_run)
{
    (void)asid;

    /* First run always needs flush */
    if (first_run) {
        return SVM_TLB_CTRL_FLUSH_ASID;
    }

    /* Generation mismatch means global flush happened */
    if (asid_needs_flush(asid, generation)) {
        return SVM_TLB_CTRL_FLUSH_ASID;
    }

    /* No flush needed */
    return SVM_TLB_CTRL_NONE;
}
