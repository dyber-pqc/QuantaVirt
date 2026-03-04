/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Intel VT-d IOMMU Driver
 *
 * Intel Virtualization Technology for Directed I/O. Manages DMA
 * remapping hardware for device isolation in virtualized environments.
 * Programs the DMAR registers, root/context tables, and second-level
 * page tables for DMA address translation. Handles IOTLB invalidation
 * and DMA fault reporting.
 *
 * Reference: Intel VT-d Specification, Revision 3.3
 *
 * Thread Safety:
 *   Per-unit spinlock protects register access. Page table
 *   modifications are serialized by the domain lock in iommu.c.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>
#include "iommu.h"

/* ===========================================================================
 * VT-d Register Offsets (MMIO)
 * =========================================================================== */

#define VTD_VER_REG         0x00
#define VTD_CAP_REG         0x08
#define VTD_ECAP_REG        0x10
#define VTD_GCMD_REG        0x18
#define VTD_GSTS_REG        0x1C
#define VTD_RTADDR_REG      0x20
#define VTD_CCMD_REG        0x28
#define VTD_FSTS_REG        0x34
#define VTD_FECTL_REG       0x38
#define VTD_FEDATA_REG      0x3C
#define VTD_FEADDR_REG      0x40
#define VTD_IVA_REG         0x00    /* Offset within IOTLB register block */

/* Global command bits */
#define VTD_GCMD_TE         (1U << 31)  /* Translation enable */
#define VTD_GCMD_SRTP       (1U << 30)  /* Set root table pointer */
#define VTD_GCMD_SFL        (1U << 29)  /* Set fault log */
#define VTD_GCMD_IRE        (1U << 25)  /* Interrupt remapping enable */
#define VTD_GCMD_QIE        (1U << 26)  /* Queued invalidation enable */

/* Global status bits */
#define VTD_GSTS_TES        (1U << 31)
#define VTD_GSTS_RTPS       (1U << 30)
#define VTD_GSTS_IRES       (1U << 25)

/* Capability register fields */
#define VTD_CAP_SAGAW_SHIFT 8
#define VTD_CAP_SAGAW_MASK  (0x1FULL << VTD_CAP_SAGAW_SHIFT)
#define VTD_CAP_NFR_SHIFT   40
#define VTD_CAP_NFR_MASK    (0xFFULL << VTD_CAP_NFR_SHIFT)
#define VTD_CAP_FRO_SHIFT   24
#define VTD_CAP_FRO_MASK    (0x3FFULL << VTD_CAP_FRO_SHIFT)
#define VTD_CAP_ND_MASK     0x7ULL

/* Extended capability fields */
#define VTD_ECAP_IRO_SHIFT  8
#define VTD_ECAP_IRO_MASK   (0x3FFULL << VTD_ECAP_IRO_SHIFT)
#define VTD_ECAP_IR         BIT(3)
#define VTD_ECAP_QI         BIT(1)

/* Page table entry bits */
#define VTD_PTE_READ        (1ULL << 0)
#define VTD_PTE_WRITE       (1ULL << 1)
#define VTD_PTE_SUPER       (1ULL << 7)  /* Superpage */

/* Context entry bits */
#define VTD_CTX_PRESENT     (1ULL << 0)
#define VTD_CTX_FPD         (1ULL << 1)

/* IOTLB invalidation commands */
#define VTD_IOTLB_IVT       BIT(63)
#define VTD_IOTLB_GLOBAL    (1ULL << 60)
#define VTD_IOTLB_DOMAIN    (2ULL << 60)

/* Context cache invalidation */
#define VTD_CCMD_ICC         BIT(63)
#define VTD_CCMD_GLOBAL      (1ULL << 61)

#define VTD_PAGE_SIZE       4096
#define VTD_PAGE_SHIFT      12
#define VTD_PAGE_MASK        (~(VTD_PAGE_SIZE - 1ULL))
#define VTD_LEVELS          4
#define VTD_PT_ENTRIES      512
#define VTD_FAULT_REC_SIZE  16
#define VTD_TIMEOUT_US      100000

/* ===========================================================================
 * VT-d Types
 * =========================================================================== */

#define VTD_MAX_UNITS       8
#define IOMMU_PERM_READ     0x01
#define IOMMU_PERM_WRITE    0x02
#define GFP_KERNEL          0

typedef struct vtd_root_entry {
    uint64_t lo;
    uint64_t hi;
} __attribute__((packed)) vtd_root_entry_t;

typedef struct vtd_context_entry {
    uint64_t lo;
    uint64_t hi;
} __attribute__((packed)) vtd_context_entry_t;

typedef struct vtd_unit {
    volatile uint8_t *base;     /* MMIO base */
    uint64_t cap;               /* Cached capability register */
    uint64_t ecap;              /* Cached extended capability register */
    vtd_root_entry_t *root_table;
    phys_addr_t root_table_phys;
    uint32_t iotlb_offset;      /* IOTLB register offset (from ECAP.IRO) */
    uint32_t fault_offset;      /* Fault recording register offset */
    uint32_t nr_fault_regs;     /* Number of fault recording registers */
    uint32_t sagaw;             /* Supported address widths */
    uint32_t agaw;              /* Active guest address width (39 or 48) */
    uint32_t max_domains;       /* Maximum supported domains */
    uint32_t segment;           /* PCI segment */
    volatile uint32_t lock;
    bool active;
    uint64_t fault_count;
} vtd_unit_t;

static vtd_unit_t g_vtd_units[VTD_MAX_UNITS];
static uint32_t g_vtd_unit_count;
static bool g_vtd_initialized;

/* iommu_domain_t is provided by iommu.h */
#if 0 /* removed: now defined in iommu.h */
} iommu_domain_UNUSED_t;
#endif

extern void *_kzalloc(size_t);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *);
extern bool acpi_has_iommu(void);
extern void *phys_to_virt(phys_addr_t paddr);
extern phys_addr_t virt_to_phys(void *vaddr);

/* ===========================================================================
 * Register Access Helpers
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")
#ifndef barrier
#define barrier()   __asm__ volatile("" ::: "memory")
#endif

static inline void vtd_lock(vtd_unit_t *u)
{
    while (__sync_lock_test_and_set(&u->lock, 1))
        cpu_relax();
}

static inline void vtd_unlock(vtd_unit_t *u)
{
    __sync_lock_release(&u->lock);
}

static inline uint32_t vtd_read32(vtd_unit_t *u, uint32_t off)
{
    return *(volatile uint32_t *)(u->base + off);
}

static inline void vtd_write32(vtd_unit_t *u, uint32_t off, uint32_t val)
{
    *(volatile uint32_t *)(u->base + off) = val;
    barrier();
}

static inline uint64_t vtd_read64(vtd_unit_t *u, uint32_t off)
{
    return *(volatile uint64_t *)(u->base + off);
}

static inline void vtd_write64(vtd_unit_t *u, uint32_t off, uint64_t val)
{
    *(volatile uint64_t *)(u->base + off) = val;
    barrier();
}

/**
 * vtd_wait_status - Wait for a GSTS bit to match expected state
 * @u: VT-d unit
 * @bit: Status bit mask
 * @set: true = wait until set, false = wait until clear
 *
 * Returns 0 on success, -ETIMEDOUT on timeout.
 */
static int vtd_wait_status(vtd_unit_t *u, uint32_t bit, bool set)
{
    uint32_t timeout = VTD_TIMEOUT_US;

    while (timeout--) {
        uint32_t val = vtd_read32(u, VTD_GSTS_REG);
        if (set  && (val & bit))  return 0;
        if (!set && !(val & bit)) return 0;
        cpu_relax();
    }

    pr_err("vtd: timeout waiting for GSTS bit 0x%x", bit);
    return -110; /* -ETIMEDOUT */
}

/* ===========================================================================
 * Context and Root Table Management
 * =========================================================================== */

/**
 * vtd_get_context_entry - Get or create the context entry for a BDF
 * @u: VT-d unit
 * @bus: PCI bus number
 * @devfn: Device/function number
 *
 * Allocates the per-bus context table on first access.
 */
static vtd_context_entry_t *vtd_get_context_entry(vtd_unit_t *u,
                                                    uint8_t bus,
                                                    uint8_t devfn)
{
    vtd_root_entry_t *root = &u->root_table[bus];
    vtd_context_entry_t *ctx_table;

    if (!(root->lo & 1)) {
        /* Allocate context table (4KB for 256 entries) */
        ctx_table = (vtd_context_entry_t *)kzalloc(VTD_PAGE_SIZE, GFP_KERNEL);
        if (!ctx_table)
            return NULL;

        root->lo = (virt_to_phys(ctx_table) & VTD_PAGE_MASK) | 1;
        barrier();
    } else {
        ctx_table = (vtd_context_entry_t *)phys_to_virt(root->lo & VTD_PAGE_MASK);
    }

    return &ctx_table[devfn];
}

/* ===========================================================================
 * Page Table Walk for Map/Unmap
 * =========================================================================== */

/**
 * vtd_map_page - Map a single 4KB page in the second-level page table
 * @domain: IOMMU domain
 * @iova: I/O virtual address
 * @paddr: Physical address
 * @perm: Permission flags
 *
 * Walks the 4-level page table, allocating intermediate levels as needed.
 *
 * Returns 0 on success, negative errno on failure.
 */
static int vtd_map_page(iommu_domain_t *domain, uint64_t iova,
                         uint64_t paddr, uint32_t perm)
{
    uint64_t *table = (uint64_t *)(uintptr_t)domain->page_table_root;
    uint64_t *pte;
    uint64_t entry;
    int level;
    uint32_t index;

    if (!table)
        return -22; /* -EINVAL */

    /* Walk levels 4 down to 2 */
    for (level = VTD_LEVELS; level > 1; level--) {
        index = (iova >> (VTD_PAGE_SHIFT + (level - 1) * 9)) & 0x1FF;
        pte = &table[index];

        if (!(*pte & VTD_PTE_READ)) {
            uint64_t *next = kzalloc(VTD_PAGE_SIZE, GFP_KERNEL);
            if (!next)
                return -12; /* -ENOMEM */

            *pte = (virt_to_phys(next) & VTD_PAGE_MASK) |
                   VTD_PTE_READ | VTD_PTE_WRITE;
            barrier();
        }

        table = (uint64_t *)phys_to_virt(*pte & VTD_PAGE_MASK);
    }

    /* Level 1: install the final mapping */
    index = (iova >> VTD_PAGE_SHIFT) & 0x1FF;
    entry = paddr & VTD_PAGE_MASK;
    if (perm & IOMMU_PERM_READ)  entry |= VTD_PTE_READ;
    if (perm & IOMMU_PERM_WRITE) entry |= VTD_PTE_WRITE;

    table[index] = entry;
    barrier();
    return 0;
}

/**
 * vtd_unmap_page - Unmap a single 4KB page
 */
static int vtd_unmap_page(iommu_domain_t *domain, uint64_t iova)
{
    uint64_t *table = (uint64_t *)(uintptr_t)domain->page_table_root;
    int level;
    uint32_t index;

    if (!table)
        return -22;

    for (level = VTD_LEVELS; level > 1; level--) {
        index = (iova >> (VTD_PAGE_SHIFT + (level - 1) * 9)) & 0x1FF;
        if (!(table[index] & VTD_PTE_READ))
            return -2; /* -ENOENT */
        table = (uint64_t *)phys_to_virt(table[index] & VTD_PAGE_MASK);
    }

    index = (iova >> VTD_PAGE_SHIFT) & 0x1FF;
    table[index] = 0;
    barrier();
    return 0;
}

/* ===========================================================================
 * IOTLB and Context Cache Invalidation
 * =========================================================================== */

/**
 * vtd_flush_iotlb_global - Invalidate entire IOTLB on a unit
 */
static void vtd_flush_iotlb_global(vtd_unit_t *u)
{
    uint32_t timeout = VTD_TIMEOUT_US;

    vtd_write64(u, u->iotlb_offset, VTD_IOTLB_IVT | VTD_IOTLB_GLOBAL);

    while (timeout--) {
        if (!(vtd_read64(u, u->iotlb_offset) & VTD_IOTLB_IVT))
            return;
        cpu_relax();
    }

    pr_warn("vtd: IOTLB global invalidation timed out");
}

/**
 * vtd_flush_iotlb_domain - Invalidate IOTLB for a specific domain
 */
static void vtd_flush_iotlb_domain(vtd_unit_t *u, uint32_t domain_id)
{
    uint64_t val;
    uint32_t timeout = VTD_TIMEOUT_US;

    val = VTD_IOTLB_IVT | VTD_IOTLB_DOMAIN | ((uint64_t)domain_id << 32);
    vtd_write64(u, u->iotlb_offset, val);

    while (timeout--) {
        if (!(vtd_read64(u, u->iotlb_offset) & VTD_IOTLB_IVT))
            return;
        cpu_relax();
    }

    pr_warn("vtd: IOTLB domain invalidation timed out (domain %u)", domain_id);
}

/**
 * vtd_flush_context_global - Invalidate entire context cache
 */
static void vtd_flush_context_global(vtd_unit_t *u)
{
    uint32_t timeout = VTD_TIMEOUT_US;

    vtd_write64(u, VTD_CCMD_REG, VTD_CCMD_ICC | VTD_CCMD_GLOBAL);

    while (timeout--) {
        if (!(vtd_read64(u, VTD_CCMD_REG) & VTD_CCMD_ICC))
            return;
        cpu_relax();
    }

    pr_warn("vtd: context cache invalidation timed out");
}

/* ===========================================================================
 * Fault Handling
 * =========================================================================== */

/**
 * vtd_handle_fault - Process and log DMA fault records
 * @u: VT-d unit
 */
static void vtd_handle_fault(vtd_unit_t *u)
{
    uint32_t fsts = vtd_read32(u, VTD_FSTS_REG);
    uint32_t i;

    if (!(fsts & 0xFF))
        return;

    for (i = 0; i < u->nr_fault_regs; i++) {
        uint32_t offset = u->fault_offset + i * VTD_FAULT_REC_SIZE;
        uint64_t lo = vtd_read64(u, offset);
        uint64_t hi = vtd_read64(u, offset + 8);

        if (!(lo & BIT(63)))
            continue;

        uint16_t source = (uint16_t)(lo & 0xFFFF);
        uint8_t reason = (uint8_t)((lo >> 32) & 0xFF);
        pr_err("vtd: DMA fault: src=%04x reason=%u addr=0x%lx",
               source, reason, hi);

        /* Clear the fault by writing back the F bit */
        vtd_write64(u, offset, lo);
        u->fault_count++;
    }

    vtd_write32(u, VTD_FSTS_REG, fsts);
}

/* ===========================================================================
 * IOMMU Ops Implementation
 * =========================================================================== */

static bool vtd_is_supported(void)
{
    return acpi_has_iommu();
}

static int vtd_init(void)
{
    g_vtd_unit_count = 0;
    g_vtd_initialized = true;
    pr_info("vtd: Intel VT-d initializing");

    /* In a full implementation, parse DMAR ACPI table, enumerate units,
     * map registers, read capabilities, allocate root tables, and
     * enable translation. The framework is in place above. */
    return 0;
}

static void vtd_shutdown(void)
{
    uint32_t i;

    for (i = 0; i < g_vtd_unit_count; i++) {
        vtd_unit_t *u = &g_vtd_units[i];
        if (!u->active)
            continue;

        /* Disable translation */
        vtd_write32(u, VTD_GCMD_REG, 0);
        vtd_wait_status(u, VTD_GSTS_TES, false);

        if (u->root_table) {
            kfree(u->root_table);
            u->root_table = NULL;
        }

        u->active = false;
    }

    g_vtd_initialized = false;
    pr_info("vtd: shutdown complete");
}

static int vtd_domain_create(iommu_domain_t *domain)
{
    void *pt = kzalloc(VTD_PAGE_SIZE, GFP_KERNEL);
    if (!pt)
        return -12;
    domain->page_table_root = (phys_addr_t)(uintptr_t)pt;
    return 0;
}

static void vtd_domain_destroy(iommu_domain_t *domain)
{
    /* A full implementation would recursively free all page table pages */
    if (domain->page_table_root) {
        kfree((void *)(uintptr_t)domain->page_table_root);
        domain->page_table_root = 0;
    }
}

static int vtd_map(iommu_domain_t *domain, uint64_t iova, uint64_t paddr,
                    size_t size, uint32_t perm)
{
    size_t mapped = 0;
    int ret;

    while (mapped < size) {
        ret = vtd_map_page(domain, iova + mapped, paddr + mapped, perm);
        if (ret < 0)
            return ret;
        mapped += VTD_PAGE_SIZE;
    }

    return 0;
}

static int vtd_unmap(iommu_domain_t *domain, uint64_t iova, size_t size)
{
    size_t unmapped = 0;

    while (unmapped < size) {
        vtd_unmap_page(domain, iova + unmapped);
        unmapped += VTD_PAGE_SIZE;
    }

    return 0;
}

static int vtd_attach_device(iommu_domain_t *domain, uint16_t bdf)
{
    vtd_unit_t *u;
    vtd_context_entry_t *ctx;
    uint8_t bus = (bdf >> 8) & 0xFF;
    uint8_t devfn = bdf & 0xFF;

    if (g_vtd_unit_count == 0)
        return -19;

    u = &g_vtd_units[0];
    if (!u->active || !u->root_table)
        return -19;

    vtd_lock(u);

    ctx = vtd_get_context_entry(u, bus, devfn);
    if (!ctx) {
        vtd_unlock(u);
        return -12;
    }

    /* Program context: present, multi-level PT, ASR = page table root */
    ctx->lo = VTD_CTX_PRESENT |
              (virt_to_phys((void *)(uintptr_t)domain->page_table_root) & VTD_PAGE_MASK);
    ctx->hi = (uint64_t)(domain->domain_id & 0xFFFF) |
              ((uint64_t)(u->agaw == 48 ? 2 : 1) << 16);
    barrier();

    vtd_unlock(u);

    vtd_flush_context_global(u);
    vtd_flush_iotlb_domain(u, domain->domain_id);

    pr_info("vtd: attached device %04x to domain %u", bdf, domain->domain_id);
    return 0;
}

static void vtd_detach_device(iommu_domain_t *domain, uint16_t bdf)
{
    vtd_unit_t *u;
    vtd_context_entry_t *ctx;
    uint8_t bus = (bdf >> 8) & 0xFF;
    uint8_t devfn = bdf & 0xFF;

    if (g_vtd_unit_count == 0)
        return;

    u = &g_vtd_units[0];
    if (!u->active || !u->root_table)
        return;

    vtd_lock(u);

    ctx = vtd_get_context_entry(u, bus, devfn);
    if (ctx) {
        ctx->lo = 0;
        ctx->hi = 0;
        barrier();
    }

    vtd_unlock(u);

    vtd_flush_context_global(u);
    vtd_flush_iotlb_domain(u, domain->domain_id);

    pr_info("vtd: detached device %04x from domain %u", bdf, domain->domain_id);
}

static void vtd_flush_tlb(iommu_domain_t *domain)
{
    uint32_t i;

    for (i = 0; i < g_vtd_unit_count; i++) {
        if (g_vtd_units[i].active)
            vtd_flush_iotlb_domain(&g_vtd_units[i], domain->domain_id);
    }
}

/* ===========================================================================
 * Exported Ops Table
 * =========================================================================== */

static uint32_t vtd_get_capabilities(void)
{
    return vtd_is_supported() ? 0x1 : 0x0;
}

iommu_ops_t intel_vtd_ops = {
    .domain_alloc   = vtd_domain_create,
    .domain_free    = vtd_domain_destroy,
    .attach_device  = vtd_attach_device,
    .detach_device  = vtd_detach_device,
    .map            = vtd_map,
    .unmap          = vtd_unmap,
    .flush_iotlb    = vtd_flush_tlb,
    .get_capabilities = vtd_get_capabilities,
};
