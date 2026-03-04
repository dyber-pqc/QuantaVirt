// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - TLB (Translation Lookaside Buffer) Management
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Manages TLB invalidation for the hypervisor's host page tables, guest
 * address spaces, and VMX/SVM virtual processor contexts. Implements:
 *
 *   - Single-page INVLPG flushes
 *   - Full TLB flush via CR3 reload
 *   - Global entry flush via CR4.PGE toggle
 *   - INVPCID for tagged TLB management (PCID-aware invalidation)
 *   - VPID/ASID management for VMX and SVM contexts
 *   - Remote TLB shootdown via Inter-Processor Interrupt (IPI)
 *
 * The hypervisor assigns VPIDs to guest vCPUs so that VM entry/exit does
 * not require a full TLB flush. INVVPID provides fine-grained invalidation
 * of TLB entries tagged with a specific VPID.
 *
 * Reference: Intel SDM Volume 3A, Section 4.10 - Caching Translation Info
 *            Intel SDM Volume 3C, Section 28.3 - VPID and TLB
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>
#include <asm/x86_64/io.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

/* CR4 bits */
#define CR4_PGE                 (1ULL << 7)     /* Page Global Enable */
#define CR4_PCIDE               (1ULL << 17)    /* PCID Enable */

/* INVPCID types */
#define INVPCID_ADDR            0   /* Invalidate single address */
#define INVPCID_SINGLE_CTX      1   /* Invalidate all for a PCID */
#define INVPCID_ALL_CTX         2   /* Invalidate all including global */
#define INVPCID_ALL_CTX_RETAIN  3   /* Invalidate all but retain globals */

/* INVVPID types (Intel VMX) */
#define INVVPID_ADDR            0   /* Invalidate single address + VPID */
#define INVVPID_SINGLE_CTX      1   /* Invalidate all for a VPID */
#define INVVPID_ALL_CTX         2   /* Invalidate all VPIDs */
#define INVVPID_SINGLE_CTX_RETAIN 3 /* Invalidate VPID, retain globals */

/* INVEPT types */
#define INVEPT_SINGLE_CTX       1
#define INVEPT_ALL_CTX          2

/* IPI vector for TLB shootdown */
#define IPI_VECTOR_TLB          0xFD

/* VPID/ASID limits */
#define VPID_MAX                65535   /* VMX VPIDs are 16-bit, 0 is reserved */
#define ASID_MAX                65535   /* AMD ASIDs */

/* Local APIC ICR for sending IPIs */
#define LAPIC_ICR_LOW           0xFEE00300ULL
#define LAPIC_ICR_HIGH          0xFEE00310ULL

/* ICR delivery mode and flags */
#define ICR_FIXED               (0 << 8)
#define ICR_ASSERT              (1 << 14)
#define ICR_ALL_EXCL_SELF       (3 << 18)   /* Broadcast excluding self */

/* ===========================================================================
 * INVPCID Descriptor
 * =========================================================================== */

typedef struct {
    uint64_t    pcid;
    uint64_t    addr;
} __packed invpcid_desc_t;

/* ===========================================================================
 * INVVPID / INVEPT Descriptor
 * =========================================================================== */

typedef struct {
    uint64_t    vpid_or_eptp;
    uint64_t    addr;
} __packed inv_desc_t;

/* ===========================================================================
 * TLB Shootdown Request (for IPI-based remote invalidation)
 * =========================================================================== */

typedef struct {
    volatile uint64_t   addr;           /* Address to invalidate (0 = flush all) */
    volatile uint64_t   end_addr;       /* End of range (for range flushes) */
    volatile uint32_t   pending_cpus;   /* Number of CPUs that haven't acked */
    volatile bool       active;         /* Shootdown in progress */
    volatile bool       flush_all;      /* Full TLB flush requested */
} tlb_shootdown_t;

/* ===========================================================================
 * VPID / ASID Allocation
 * =========================================================================== */

typedef struct {
    uint64_t    bitmap[VPID_MAX / 64 + 1];
    uint16_t    next_vpid;
    uint16_t    allocated;
    bool        initialized;
} vpid_alloc_t;

/* ===========================================================================
 * Module State
 * =========================================================================== */

/* Feature detection */
static bool tlb_has_invpcid;
static bool tlb_has_invvpid;
static bool tlb_has_invept;
static bool tlb_has_pcid;
static bool tlb_has_pge;

/* VPID allocator */
static vpid_alloc_t vpid_state;

/* Shootdown state */
static tlb_shootdown_t shootdown_req;

/* Statistics */
static uint64_t tlb_flush_all_count;
static uint64_t tlb_flush_page_count;
static uint64_t tlb_flush_range_count;
static uint64_t tlb_flush_global_count;
static uint64_t tlb_shootdown_count;
static uint64_t tlb_invpcid_count;
static uint64_t tlb_invvpid_count;

static bool tlb_initialized;

/* ===========================================================================
 * Feature Detection
 * =========================================================================== */

/**
 * tlb_detect_features - Detect TLB management features via CPUID
 */
static void tlb_detect_features(void)
{
    cpuid_regs_t regs;

    /* CPUID.07H:EBX bit 10 = INVPCID */
    cpuid(0x07, 0, &regs);
    tlb_has_invpcid = !!(regs.ebx & (1U << 10));

    /* CPUID.01H:ECX bit 17 = PCID */
    cpuid(0x01, 0, &regs);
    tlb_has_pcid = !!(regs.ecx & (1U << 17));

    /* PGE: CR4 bit 7 support (always present on x86-64) */
    tlb_has_pge = true;

    /*
     * INVVPID/INVEPT: available if VMX is enabled.
     * Checked via IA32_VMX_EPT_VPID_CAP MSR.
     * We check the feature control to see if VMX is active.
     */
    uint64_t feature_ctl = rdmsr(MSR_IA32_FEATURE_CONTROL);
    if (feature_ctl & FEATURE_CONTROL_VMXON) {
        uint64_t ept_vpid_cap = rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
        tlb_has_invvpid = !!(ept_vpid_cap & (1ULL << 32));
        tlb_has_invept = !!(ept_vpid_cap & (1ULL << 20));
    } else {
        tlb_has_invvpid = false;
        tlb_has_invept = false;
    }

    pr_info("TLB: features: INVPCID=%s PCID=%s PGE=%s INVVPID=%s INVEPT=%s\n",
            tlb_has_invpcid ? "yes" : "no",
            tlb_has_pcid ? "yes" : "no",
            tlb_has_pge ? "yes" : "no",
            tlb_has_invvpid ? "yes" : "no",
            tlb_has_invept ? "yes" : "no");
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * tlb_init - Initialize the TLB management subsystem
 *
 * Detects hardware features and initializes the VPID allocator.
 *
 * Returns 0 on success.
 */
int tlb_init(void)
{
    if (tlb_initialized) {
        pr_warn("TLB: already initialized\n");
        return -EALREADY;
    }

    pr_info("TLB: initializing TLB management subsystem\n");

    tlb_detect_features();

    /* Initialize VPID allocator */
    memset(&vpid_state, 0, sizeof(vpid_state));
    vpid_state.next_vpid = 1;  /* VPID 0 is reserved (host) */
    vpid_state.initialized = true;

    /* Mark VPID 0 as allocated (reserved for host) */
    vpid_state.bitmap[0] |= 1ULL;

    /* Initialize shootdown state */
    memset((void *)&shootdown_req, 0, sizeof(shootdown_req));

    /* Reset statistics */
    tlb_flush_all_count = 0;
    tlb_flush_page_count = 0;
    tlb_flush_range_count = 0;
    tlb_flush_global_count = 0;
    tlb_shootdown_count = 0;
    tlb_invpcid_count = 0;
    tlb_invvpid_count = 0;

    tlb_initialized = true;
    pr_info("TLB: initialization complete\n");

    return 0;
}

/* ===========================================================================
 * Public API: Basic TLB Flushes
 * =========================================================================== */

/**
 * tlb_flush_all - Flush the entire TLB (non-global entries)
 *
 * Reloads CR3 which invalidates all TLB entries except those marked
 * as global (PTE_GLOBAL / PGE).
 */
void tlb_flush_all(void)
{
    write_cr3(read_cr3());
    tlb_flush_all_count++;
}

/**
 * tlb_flush_page - Invalidate a single TLB entry
 * @vaddr: Virtual address whose TLB entry to invalidate
 */
void tlb_flush_page(uint64_t vaddr)
{
    invlpg((void *)vaddr);
    tlb_flush_page_count++;
}

/**
 * tlb_flush_range - Invalidate TLB entries for an address range
 * @start: Starting virtual address (page-aligned)
 * @size:  Size of the range in bytes
 *
 * For small ranges, uses individual INVLPG instructions. For large
 * ranges, falls back to a full TLB flush (which is cheaper than many
 * individual invalidations).
 */
void tlb_flush_range(uint64_t start, size_t size)
{
    uint64_t end = start + size;
    uint64_t pages = size / PAGE_SIZE;

    tlb_flush_range_count++;

    /*
     * Heuristic: if the range covers more than 32 pages, a full flush
     * is likely cheaper than individual INVLPG instructions.
     */
    if (pages > 32) {
        tlb_flush_all();
        return;
    }

    for (uint64_t addr = start; addr < end; addr += PAGE_SIZE)
        invlpg((void *)addr);
}

/**
 * tlb_flush_global - Flush ALL TLB entries including global pages
 *
 * Global entries (PTE_GLOBAL) survive normal CR3 reloads. To flush them
 * we toggle CR4.PGE off and on, which causes the CPU to flush the
 * entire TLB including global entries.
 */
void tlb_flush_global(void)
{
    uint64_t cr4;

    tlb_flush_global_count++;

    cr4 = read_cr4();

    if (cr4 & CR4_PGE) {
        /* Disable PGE, flush, re-enable */
        write_cr4(cr4 & ~CR4_PGE);
        barrier();
        write_cr4(cr4);
    } else {
        /* PGE not enabled, plain CR3 reload suffices */
        tlb_flush_all();
    }
}

/* ===========================================================================
 * Public API: INVPCID (Tagged TLB)
 * =========================================================================== */

/**
 * tlb_invpcid_addr - Invalidate a single address for a specific PCID
 * @pcid:  Process Context Identifier
 * @vaddr: Virtual address
 *
 * Returns 0 on success, -ENOTSUP if INVPCID is not available.
 */
int tlb_invpcid_addr(uint16_t pcid, uint64_t vaddr)
{
    invpcid_desc_t desc;

    if (!tlb_has_invpcid)
        return -ENOTSUP;

    desc.pcid = pcid;
    desc.addr = vaddr;

    __asm__ volatile("invpcid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVPCID_ADDR)
                     : "memory");

    tlb_invpcid_count++;
    return 0;
}

/**
 * tlb_invpcid_single - Invalidate all entries for a specific PCID
 * @pcid: Process Context Identifier
 */
int tlb_invpcid_single(uint16_t pcid)
{
    invpcid_desc_t desc;

    if (!tlb_has_invpcid)
        return -ENOTSUP;

    desc.pcid = pcid;
    desc.addr = 0;

    __asm__ volatile("invpcid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVPCID_SINGLE_CTX)
                     : "memory");

    tlb_invpcid_count++;
    return 0;
}

/**
 * tlb_invpcid_all - Invalidate all TLB entries (all PCIDs, including global)
 */
int tlb_invpcid_all(void)
{
    invpcid_desc_t desc = { 0, 0 };

    if (!tlb_has_invpcid)
        return -ENOTSUP;

    __asm__ volatile("invpcid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVPCID_ALL_CTX)
                     : "memory");

    tlb_invpcid_count++;
    return 0;
}

/**
 * tlb_invpcid_all_nonglobal - Invalidate all non-global TLB entries
 */
int tlb_invpcid_all_nonglobal(void)
{
    invpcid_desc_t desc = { 0, 0 };

    if (!tlb_has_invpcid)
        return -ENOTSUP;

    __asm__ volatile("invpcid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVPCID_ALL_CTX_RETAIN)
                     : "memory");

    tlb_invpcid_count++;
    return 0;
}

/* ===========================================================================
 * Public API: INVVPID (VMX Virtual Processor ID)
 * =========================================================================== */

/**
 * tlb_invvpid_addr - Invalidate a single address for a VPID
 * @vpid:  Virtual Processor ID
 * @vaddr: Virtual address
 */
int tlb_invvpid_addr(uint16_t vpid, uint64_t vaddr)
{
    inv_desc_t desc;

    if (!tlb_has_invvpid)
        return -ENOTSUP;

    desc.vpid_or_eptp = vpid;
    desc.addr = vaddr;

    __asm__ volatile("invvpid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVVPID_ADDR)
                     : "cc", "memory");

    tlb_invvpid_count++;
    return 0;
}

/**
 * tlb_invvpid_single - Invalidate all entries for a specific VPID
 * @vpid: Virtual Processor ID
 */
int tlb_invvpid_single(uint16_t vpid)
{
    inv_desc_t desc;

    if (!tlb_has_invvpid)
        return -ENOTSUP;

    desc.vpid_or_eptp = vpid;
    desc.addr = 0;

    __asm__ volatile("invvpid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVVPID_SINGLE_CTX)
                     : "cc", "memory");

    tlb_invvpid_count++;
    return 0;
}

/**
 * tlb_invvpid_all - Invalidate all VPID-tagged TLB entries
 */
int tlb_invvpid_all(void)
{
    inv_desc_t desc = { 0, 0 };

    if (!tlb_has_invvpid)
        return -ENOTSUP;

    __asm__ volatile("invvpid %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVVPID_ALL_CTX)
                     : "cc", "memory");

    tlb_invvpid_count++;
    return 0;
}

/* ===========================================================================
 * Public API: INVEPT (EPT Invalidation)
 * =========================================================================== */

/**
 * tlb_invept_single - Invalidate EPT-derived entries for a single EPTP
 * @eptp: Extended Page Table Pointer
 */
int tlb_invept_single(uint64_t eptp)
{
    inv_desc_t desc;

    if (!tlb_has_invept)
        return -ENOTSUP;

    desc.vpid_or_eptp = eptp;
    desc.addr = 0;

    __asm__ volatile("invept %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVEPT_SINGLE_CTX)
                     : "cc", "memory");

    return 0;
}

/**
 * tlb_invept_all - Invalidate all EPT-derived TLB entries
 */
int tlb_invept_all(void)
{
    inv_desc_t desc = { 0, 0 };

    if (!tlb_has_invept)
        return -ENOTSUP;

    __asm__ volatile("invept %0, %1"
                     : : "m"(desc), "r"((uint64_t)INVEPT_ALL_CTX)
                     : "cc", "memory");

    return 0;
}

/* ===========================================================================
 * Public API: VPID / ASID Management
 * =========================================================================== */

/**
 * tlb_vpid_alloc - Allocate a new VPID for a guest vCPU
 *
 * Returns the allocated VPID (1-65535), or 0 if all VPIDs are exhausted.
 */
uint16_t tlb_vpid_alloc(void)
{
    uint16_t vpid;
    uint32_t attempts = 0;

    if (!vpid_state.initialized)
        return 0;

    /* Linear scan for next free VPID */
    vpid = vpid_state.next_vpid;

    while (attempts < VPID_MAX) {
        uint32_t word = vpid / 64;
        uint32_t bit = vpid % 64;

        if (!(vpid_state.bitmap[word] & (1ULL << bit))) {
            /* Found a free VPID */
            vpid_state.bitmap[word] |= (1ULL << bit);
            vpid_state.allocated++;
            vpid_state.next_vpid = (vpid + 1) % (VPID_MAX + 1);
            if (vpid_state.next_vpid == 0)
                vpid_state.next_vpid = 1;

            pr_debug("TLB: allocated VPID %u (total: %u)\n",
                     vpid, vpid_state.allocated);
            return vpid;
        }

        vpid++;
        if (vpid == 0) vpid = 1;   /* Skip reserved VPID 0 */
        attempts++;
    }

    pr_err("TLB: VPID exhaustion (%u allocated)\n", vpid_state.allocated);
    return 0;
}

/**
 * tlb_vpid_free - Release a VPID back to the pool
 * @vpid: VPID to free
 *
 * Also invalidates all TLB entries tagged with this VPID.
 */
void tlb_vpid_free(uint16_t vpid)
{
    uint32_t word, bit;

    if (vpid == 0 || !vpid_state.initialized)
        return;

    word = vpid / 64;
    bit = vpid % 64;

    if (!(vpid_state.bitmap[word] & (1ULL << bit))) {
        pr_warn("TLB: double free of VPID %u\n", vpid);
        return;
    }

    /* Invalidate all entries for this VPID before releasing */
    if (tlb_has_invvpid)
        tlb_invvpid_single(vpid);

    vpid_state.bitmap[word] &= ~(1ULL << bit);
    vpid_state.allocated--;

    pr_debug("TLB: freed VPID %u (remaining: %u)\n",
             vpid, vpid_state.allocated);
}

/**
 * tlb_vpid_get_allocated - Return the number of allocated VPIDs
 */
uint16_t tlb_vpid_get_allocated(void)
{
    return vpid_state.allocated;
}

/* ===========================================================================
 * Public API: Remote TLB Shootdown (IPI-based)
 * =========================================================================== */

/**
 * tlb_shootdown_ipi_handler - IPI handler for TLB shootdown requests
 *
 * Called on remote CPUs when they receive the TLB shootdown IPI.
 * Performs the requested invalidation and decrements the pending count.
 */
void tlb_shootdown_ipi_handler(void)
{
    if (!shootdown_req.active)
        return;

    if (shootdown_req.flush_all) {
        tlb_flush_all();
    } else {
        uint64_t addr;
        for (addr = shootdown_req.addr;
             addr < shootdown_req.end_addr;
             addr += PAGE_SIZE) {
            invlpg((void *)addr);
        }
    }

    __sync_fetch_and_sub((volatile uint32_t *)&shootdown_req.pending_cpus, 1);
}

/**
 * tlb_shootdown_page - Invalidate a single page on all CPUs
 * @vaddr: Virtual address to invalidate
 *
 * Flushes on the local CPU immediately and sends an IPI to all other
 * CPUs requesting them to flush the same address.
 */
void tlb_shootdown_page(uint64_t vaddr)
{
    /* Local flush first */
    invlpg((void *)vaddr);

    /* Send IPI to all other CPUs */
    shootdown_req.addr = vaddr;
    shootdown_req.end_addr = vaddr + PAGE_SIZE;
    shootdown_req.flush_all = false;
    WRITE_ONCE(shootdown_req.active, true);
    wmb();

    /* Send the IPI: broadcast to all excluding self */
    mmio_write32((volatile void *)LAPIC_ICR_HIGH, 0);
    mmio_write32((volatile void *)LAPIC_ICR_LOW,
                 IPI_VECTOR_TLB | ICR_FIXED | ICR_ASSERT | ICR_ALL_EXCL_SELF);

    /* Spin-wait for all CPUs to acknowledge */
    while (READ_ONCE(shootdown_req.pending_cpus) > 0)
        cpu_pause();

    WRITE_ONCE(shootdown_req.active, false);
    tlb_shootdown_count++;
}

/**
 * tlb_shootdown_all - Full TLB flush on all CPUs
 *
 * Sends an IPI requesting all remote CPUs to perform a full TLB flush.
 */
void tlb_shootdown_all(void)
{
    /* Local flush */
    tlb_flush_all();

    shootdown_req.addr = 0;
    shootdown_req.end_addr = 0;
    shootdown_req.flush_all = true;
    WRITE_ONCE(shootdown_req.active, true);
    wmb();

    mmio_write32((volatile void *)LAPIC_ICR_HIGH, 0);
    mmio_write32((volatile void *)LAPIC_ICR_LOW,
                 IPI_VECTOR_TLB | ICR_FIXED | ICR_ASSERT | ICR_ALL_EXCL_SELF);

    while (READ_ONCE(shootdown_req.pending_cpus) > 0)
        cpu_pause();

    WRITE_ONCE(shootdown_req.active, false);
    tlb_shootdown_count++;
}

/* ===========================================================================
 * Diagnostics
 * =========================================================================== */

/**
 * tlb_dump_stats - Print TLB management statistics
 */
void tlb_dump_stats(void)
{
    pr_info("TLB: statistics:\n");
    pr_info("  flush_all    : %llu\n", tlb_flush_all_count);
    pr_info("  flush_page   : %llu\n", tlb_flush_page_count);
    pr_info("  flush_range  : %llu\n", tlb_flush_range_count);
    pr_info("  flush_global : %llu\n", tlb_flush_global_count);
    pr_info("  shootdowns   : %llu\n", tlb_shootdown_count);
    pr_info("  invpcid      : %llu\n", tlb_invpcid_count);
    pr_info("  invvpid      : %llu\n", tlb_invvpid_count);
    pr_info("  VPIDs alloc  : %u\n", vpid_state.allocated);
}

/**
 * tlb_has_feature_invpcid - Check if INVPCID is supported
 */
bool tlb_has_feature_invpcid(void)
{
    return tlb_has_invpcid;
}

/**
 * tlb_has_feature_invvpid - Check if INVVPID is supported
 */
bool tlb_has_feature_invvpid(void)
{
    return tlb_has_invvpid;
}

/**
 * tlb_has_feature_pcid - Check if PCID is supported
 */
bool tlb_has_feature_pcid(void)
{
    return tlb_has_pcid;
}
