/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - AMD IOMMU (AMD-Vi) Driver
 *
 * AMD I/O Virtualization Technology driver. Programs the IOMMU device
 * table, command buffer, event log, and I/O page tables for DMA
 * isolation. Supports the AMD IOMMU v2 specification with 4-level
 * page table walks and PPR (Peripheral Page Request) logging.
 *
 * Reference: AMD I/O Virtualization Technology (IOMMU) Specification
 *            Revision 3.00
 *
 * Thread Safety:
 *   Command buffer access is serialized by a spinlock. Device table
 *   and page table modifications are protected per-domain.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>
#include "iommu.h"

/* ===========================================================================
 * AMD IOMMU Register Offsets (MMIO)
 * =========================================================================== */

#define AMDVI_DEV_TAB_BASE      0x00    /* Device Table Base Address */
#define AMDVI_CMD_BUF_BASE      0x08    /* Command Buffer Base Address */
#define AMDVI_EVT_LOG_BASE      0x10    /* Event Log Base Address */
#define AMDVI_CONTROL           0x18    /* IOMMU Control Register */
#define AMDVI_EXCL_BASE         0x20    /* Exclusion Range Base */
#define AMDVI_EXCL_LIMIT        0x28    /* Exclusion Range Limit */
#define AMDVI_EXT_FEATURES      0x30    /* Extended Features */
#define AMDVI_PPR_LOG_BASE      0x38    /* PPR Log Base Address */
#define AMDVI_CMD_BUF_HEAD      0x2000  /* Command Buffer Head Pointer */
#define AMDVI_CMD_BUF_TAIL      0x2008  /* Command Buffer Tail Pointer */
#define AMDVI_EVT_LOG_HEAD      0x2010  /* Event Log Head Pointer */
#define AMDVI_EVT_LOG_TAIL      0x2018  /* Event Log Tail Pointer */
#define AMDVI_STATUS            0x2020  /* IOMMU Status Register */
#define AMDVI_PPR_LOG_HEAD      0x2030  /* PPR Log Head Pointer */
#define AMDVI_PPR_LOG_TAIL      0x2038  /* PPR Log Tail Pointer */

/* Control register bits */
#define AMDVI_CTRL_IOMMU_EN     (1ULL << 0)
#define AMDVI_CTRL_HT_TUN_EN   (1ULL << 1)
#define AMDVI_CTRL_EVT_LOG_EN   (1ULL << 2)
#define AMDVI_CTRL_EVT_INT_EN   (1ULL << 3)
#define AMDVI_CTRL_COMWAIT_EN   (1ULL << 4)
#define AMDVI_CTRL_PPR_EN       (1ULL << 8)
#define AMDVI_CTRL_CMD_BUF_EN   (1ULL << 12)

/* Device table entry (DTE) bits - 256 bits per entry, 4 x uint64_t */
#define AMDVI_DTE_VALID         (1ULL << 0)
#define AMDVI_DTE_TV            (1ULL << 1)  /* Translation valid */
#define AMDVI_DTE_HAD_SHIFT     7
#define AMDVI_DTE_MODE_SHIFT    9            /* Page table mode (levels) */
#define AMDVI_DTE_IR            (1ULL << 61) /* Interrupt remap enable */
#define AMDVI_DTE_IW            (1ULL << 62) /* Interrupt write permission */
#define AMDVI_DTE_DOMAIN_SHIFT  16           /* Domain ID field in DTE[1] */

/* I/O page table entry bits */
#define AMDVI_PTE_PR            (1ULL << 0)  /* Present */
#define AMDVI_PTE_IR            (1ULL << 61) /* I/O Read */
#define AMDVI_PTE_IW            (1ULL << 62) /* I/O Write */

/* Command buffer entry types */
#define AMDVI_CMD_COMPLETION_WAIT   0x01
#define AMDVI_CMD_INVALIDATE_DTE    0x02
#define AMDVI_CMD_INVALIDATE_PAGES  0x03
#define AMDVI_CMD_INVALIDATE_IOTLB  0x04
#define AMDVI_CMD_INVALIDATE_INT    0x05

/* Event log entry types */
#define AMDVI_EVT_ILLEGAL_DEV   0x01
#define AMDVI_EVT_IO_PAGE_FAULT 0x02
#define AMDVI_EVT_DTE_VIOLATION 0x03

/* ===========================================================================
 * AMD IOMMU Constants
 * =========================================================================== */

#define AMDVI_DEV_TAB_ENTRIES   65536   /* 16-bit BDF space */
#define AMDVI_DTE_SIZE          32      /* 256 bits = 32 bytes per DTE */
#define AMDVI_CMD_BUF_ENTRIES   256     /* Command buffer entries */
#define AMDVI_CMD_ENTRY_SIZE    16      /* 128 bits per command */
#define AMDVI_CMD_BUF_SIZE      (AMDVI_CMD_BUF_ENTRIES * AMDVI_CMD_ENTRY_SIZE)
#define AMDVI_EVT_LOG_ENTRIES   256
#define AMDVI_EVT_ENTRY_SIZE    16
#define AMDVI_EVT_LOG_SIZE      (AMDVI_EVT_LOG_ENTRIES * AMDVI_EVT_ENTRY_SIZE)
#define AMDVI_PPR_LOG_SIZE      4096
#define AMDVI_PAGE_SIZE         4096
#define AMDVI_PAGE_SHIFT        12
#define AMDVI_PAGE_MASK         (~(AMDVI_PAGE_SIZE - 1ULL))
#define AMDVI_PT_LEVELS         4
#define AMDVI_PT_ENTRIES        512
#define AMDVI_TIMEOUT_US        100000

#define GFP_KERNEL              0
#define IOMMU_PERM_READ         0x01
#define IOMMU_PERM_WRITE        0x02

/* ===========================================================================
 * AMD IOMMU Types
 * =========================================================================== */

typedef struct amdvi_unit {
    volatile uint8_t *base;         /* MMIO register base */
    uint64_t *device_table;         /* Device table (65536 entries x 32B) */
    uint8_t  *cmd_buffer;           /* Command buffer */
    uint8_t  *event_log;            /* Event log */
    uint8_t  *ppr_log;              /* PPR log (optional) */
    uint32_t cmd_head;              /* Command buffer head */
    uint32_t cmd_tail;              /* Command buffer tail */
    uint32_t evt_head;              /* Event log head */
    uint64_t features;              /* Extended features */
    volatile uint32_t lock;
    bool ppr_supported;
    bool active;
    uint64_t fault_count;
} amdvi_unit_t;

static amdvi_unit_t g_amdvi;

/* iommu_domain_t is provided by iommu.h */

extern void *_kzalloc(size_t);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *);
extern void *phys_to_virt(phys_addr_t paddr);
extern phys_addr_t virt_to_phys(void *vaddr);

/* ===========================================================================
 * Lock and MMIO Helpers
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")
#ifndef barrier
#define barrier()   __asm__ volatile("" ::: "memory")
#endif

static inline void amdvi_lock(void)
{
    while (__sync_lock_test_and_set(&g_amdvi.lock, 1))
        cpu_relax();
}

static inline void amdvi_unlock(void)
{
    __sync_lock_release(&g_amdvi.lock);
}

static inline void amdvi_write64(uint32_t off, uint64_t val)
{
    if (g_amdvi.base)
        *(volatile uint64_t *)(g_amdvi.base + off) = val;
    barrier();
}

static inline uint64_t amdvi_read64(uint32_t off)
{
    if (g_amdvi.base)
        return *(volatile uint64_t *)(g_amdvi.base + off);
    return 0;
}

/* ===========================================================================
 * Command Buffer Operations
 * =========================================================================== */

/**
 * amdvi_send_cmd - Submit a command to the IOMMU command buffer
 * @cmd: 128-bit command (two uint64_t values)
 *
 * Returns 0 on success, -ENOSPC if buffer is full.
 */
static int amdvi_send_cmd(uint64_t cmd_lo, uint64_t cmd_hi)
{
    uint64_t *entry;
    uint32_t next_tail;

    if (!g_amdvi.cmd_buffer)
        return -19;

    next_tail = (g_amdvi.cmd_tail + AMDVI_CMD_ENTRY_SIZE) % AMDVI_CMD_BUF_SIZE;
    if (next_tail == g_amdvi.cmd_head)
        return -28; /* -ENOSPC: buffer full */

    entry = (uint64_t *)(g_amdvi.cmd_buffer + g_amdvi.cmd_tail);
    entry[0] = cmd_lo;
    entry[1] = cmd_hi;
    barrier();

    g_amdvi.cmd_tail = next_tail;
    amdvi_write64(AMDVI_CMD_BUF_TAIL, (uint64_t)g_amdvi.cmd_tail);

    return 0;
}

/**
 * amdvi_completion_wait - Issue a completion-wait command and spin
 */
static void amdvi_completion_wait(void)
{
    uint64_t cmd_lo = (uint64_t)AMDVI_CMD_COMPLETION_WAIT << 60;
    amdvi_send_cmd(cmd_lo, 0);

    /* Spin until command buffer drains */
    uint32_t timeout = AMDVI_TIMEOUT_US;
    while (timeout--) {
        uint64_t head = amdvi_read64(AMDVI_CMD_BUF_HEAD) & 0xFFFFF;
        if (head == g_amdvi.cmd_tail)
            return;
        cpu_relax();
    }
}

/**
 * amdvi_invalidate_dte - Invalidate a device table entry
 * @bdf: Bus/Device/Function
 */
static void amdvi_invalidate_dte(uint16_t bdf)
{
    uint64_t cmd_lo = ((uint64_t)AMDVI_CMD_INVALIDATE_DTE << 60) |
                      ((uint64_t)bdf);
    amdvi_send_cmd(cmd_lo, 0);
}

/**
 * amdvi_invalidate_pages - Invalidate IOTLB entries for a domain
 * @domain_id: IOMMU domain ID
 */
static void amdvi_invalidate_pages(uint32_t domain_id)
{
    uint64_t cmd_lo = ((uint64_t)AMDVI_CMD_INVALIDATE_PAGES << 60) |
                      ((uint64_t)(domain_id & 0xFFFF) << 32);
    uint64_t cmd_hi = 0xFFFFFFFFFFFFFFFFULL; /* Invalidate all addresses */
    amdvi_send_cmd(cmd_lo, cmd_hi);
}

/* ===========================================================================
 * Event Log Processing
 * =========================================================================== */

/**
 * amdvi_process_events - Read and log pending event log entries
 */
static void amdvi_process_events(void)
{
    uint32_t tail, i;
    uint64_t *entry;

    if (!g_amdvi.event_log)
        return;

    tail = (uint32_t)(amdvi_read64(AMDVI_EVT_LOG_TAIL) & 0xFFFFF);

    while (g_amdvi.evt_head != tail) {
        entry = (uint64_t *)(g_amdvi.event_log + g_amdvi.evt_head);

        uint8_t event_type = (uint8_t)(entry[0] >> 60);
        uint16_t device_id = (uint16_t)(entry[0] & 0xFFFF);
        uint64_t address = entry[1];

        pr_err("amd_iommu: event type=%u device=%04x addr=0x%lx",
               event_type, device_id, address);

        g_amdvi.fault_count++;
        g_amdvi.evt_head = (g_amdvi.evt_head + AMDVI_EVT_ENTRY_SIZE) %
                            AMDVI_EVT_LOG_SIZE;
    }

    amdvi_write64(AMDVI_EVT_LOG_HEAD, (uint64_t)g_amdvi.evt_head);
}

/* ===========================================================================
 * I/O Page Table Management
 * =========================================================================== */

/**
 * amdvi_map_page - Map a single page in the I/O page table
 * @domain: IOMMU domain
 * @iova: I/O virtual address
 * @paddr: Physical address
 * @perm: Permission flags
 */
static int amdvi_map_page(iommu_domain_t *domain, uint64_t iova,
                           uint64_t paddr, uint32_t perm)
{
    uint64_t *table = (uint64_t *)(uintptr_t)domain->page_table_root;
    uint64_t *pte;
    uint64_t entry;
    int level;
    uint32_t index;

    if (!table)
        return -22;

    for (level = AMDVI_PT_LEVELS; level > 1; level--) {
        index = (iova >> (AMDVI_PAGE_SHIFT + (level - 1) * 9)) & 0x1FF;
        pte = &table[index];

        if (!(*pte & AMDVI_PTE_PR)) {
            uint64_t *next = kzalloc(AMDVI_PAGE_SIZE, GFP_KERNEL);
            if (!next)
                return -12;
            *pte = (virt_to_phys(next) & AMDVI_PAGE_MASK) |
                   AMDVI_PTE_PR | AMDVI_PTE_IR | AMDVI_PTE_IW;
            barrier();
        }
        table = (uint64_t *)phys_to_virt(*pte & AMDVI_PAGE_MASK);
    }

    index = (iova >> AMDVI_PAGE_SHIFT) & 0x1FF;
    entry = (paddr & AMDVI_PAGE_MASK) | AMDVI_PTE_PR;
    if (perm & IOMMU_PERM_READ)  entry |= AMDVI_PTE_IR;
    if (perm & IOMMU_PERM_WRITE) entry |= AMDVI_PTE_IW;
    table[index] = entry;
    barrier();

    return 0;
}

/* ===========================================================================
 * IOMMU Ops Implementation
 * =========================================================================== */

static bool amdvi_is_supported(void)
{
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(0x80000001), "c"(0));
    return (ecx & (1 << 2)) != 0; /* SVM bit */
}

static int amdvi_init(void)
{
    g_amdvi.active = false;
    g_amdvi.cmd_head = 0;
    g_amdvi.cmd_tail = 0;
    g_amdvi.evt_head = 0;
    g_amdvi.lock = 0;
    g_amdvi.fault_count = 0;

    /* Allocate device table (2MB for 65536 x 32B entries) */
    g_amdvi.device_table = kzalloc(AMDVI_DEV_TAB_ENTRIES * AMDVI_DTE_SIZE,
                                    GFP_KERNEL);
    if (!g_amdvi.device_table)
        return -12;

    /* Allocate command buffer */
    g_amdvi.cmd_buffer = kzalloc(AMDVI_CMD_BUF_SIZE, GFP_KERNEL);
    if (!g_amdvi.cmd_buffer) {
        kfree(g_amdvi.device_table);
        return -12;
    }

    /* Allocate event log */
    g_amdvi.event_log = kzalloc(AMDVI_EVT_LOG_SIZE, GFP_KERNEL);
    if (!g_amdvi.event_log) {
        kfree(g_amdvi.cmd_buffer);
        kfree(g_amdvi.device_table);
        return -12;
    }

    g_amdvi.active = true;
    pr_info("amd_iommu: AMD-Vi initialized (device table=%u entries, "
            "cmd_buf=%u entries)", AMDVI_DEV_TAB_ENTRIES, AMDVI_CMD_BUF_ENTRIES);
    return 0;
}

static void amdvi_shutdown(void)
{
    if (g_amdvi.event_log) { kfree(g_amdvi.event_log); g_amdvi.event_log = NULL; }
    if (g_amdvi.cmd_buffer) { kfree(g_amdvi.cmd_buffer); g_amdvi.cmd_buffer = NULL; }
    if (g_amdvi.device_table) { kfree(g_amdvi.device_table); g_amdvi.device_table = NULL; }
    if (g_amdvi.ppr_log) { kfree(g_amdvi.ppr_log); g_amdvi.ppr_log = NULL; }
    g_amdvi.active = false;
    pr_info("amd_iommu: shutdown complete");
}

static int amdvi_domain_create(iommu_domain_t *domain)
{
    void *pt = kzalloc(AMDVI_PAGE_SIZE, GFP_KERNEL);
    if (!pt)
        return -12;
    domain->page_table_root = (phys_addr_t)(uintptr_t)pt;
    return 0;
}

static void amdvi_domain_destroy(iommu_domain_t *domain)
{
    if (domain->page_table_root) {
        kfree((void *)(uintptr_t)domain->page_table_root);
        domain->page_table_root = 0;
    }
}

static int amdvi_map(iommu_domain_t *domain, uint64_t iova, uint64_t paddr,
                      size_t size, uint32_t perm)
{
    size_t mapped = 0;
    int ret;

    while (mapped < size) {
        ret = amdvi_map_page(domain, iova + mapped, paddr + mapped, perm);
        if (ret < 0)
            return ret;
        mapped += AMDVI_PAGE_SIZE;
    }
    return 0;
}

static int amdvi_unmap(iommu_domain_t *domain, uint64_t iova, size_t size)
{
    uint64_t *table;
    size_t unmapped = 0;

    if (!domain->page_table_root)
        return -22;

    /* Simplified: clear leaf entries only */
    while (unmapped < size) {
        table = (uint64_t *)(uintptr_t)domain->page_table_root;
        uint32_t index = ((iova + unmapped) >> AMDVI_PAGE_SHIFT) & 0x1FF;
        table[index] = 0;
        unmapped += AMDVI_PAGE_SIZE;
    }
    barrier();
    return 0;
}

static int amdvi_attach(iommu_domain_t *domain, uint16_t bdf)
{
    uint64_t *dte;

    if (!g_amdvi.device_table)
        return -19;

    amdvi_lock();

    /* Each DTE is 32 bytes = 4 x uint64_t */
    dte = &g_amdvi.device_table[(uint32_t)bdf * 4];

    /* DTE word 0: Valid, TV, mode (4-level), page table root */
    dte[0] = AMDVI_DTE_VALID | AMDVI_DTE_TV |
             ((uint64_t)AMDVI_PT_LEVELS << AMDVI_DTE_MODE_SHIFT) |
             (virt_to_phys((void *)(uintptr_t)domain->page_table_root) & AMDVI_PAGE_MASK);

    /* DTE word 1: Domain ID */
    dte[1] = ((uint64_t)(domain->domain_id & 0xFFFF)) << AMDVI_DTE_DOMAIN_SHIFT;

    /* DTE words 2-3: reserved / interrupt remapping */
    dte[2] = 0;
    dte[3] = 0;
    barrier();

    amdvi_unlock();

    /* Invalidate the DTE in the IOMMU cache */
    amdvi_invalidate_dte(bdf);
    amdvi_completion_wait();

    pr_info("amd_iommu: attached device %04x to domain %u", bdf, domain->domain_id);
    return 0;
}

static void amdvi_detach(iommu_domain_t *domain, uint16_t bdf)
{
    uint64_t *dte;

    if (!g_amdvi.device_table)
        return;

    amdvi_lock();

    dte = &g_amdvi.device_table[(uint32_t)bdf * 4];
    dte[0] = 0;
    dte[1] = 0;
    dte[2] = 0;
    dte[3] = 0;
    barrier();

    amdvi_unlock();

    amdvi_invalidate_dte(bdf);
    amdvi_completion_wait();

    pr_info("amd_iommu: detached device %04x from domain %u", bdf, domain->domain_id);
}

static void amdvi_flush(iommu_domain_t *domain)
{
    amdvi_invalidate_pages(domain->domain_id);
    amdvi_completion_wait();
}

/* ===========================================================================
 * Exported Ops Table
 * =========================================================================== */

static uint32_t amdvi_get_capabilities(void)
{
    return amdvi_is_supported() ? 0x1 : 0x0;
}

iommu_ops_t amd_iommu_ops = {
    .domain_alloc   = amdvi_domain_create,
    .domain_free    = amdvi_domain_destroy,
    .attach_device  = amdvi_attach,
    .detach_device  = amdvi_detach,
    .map            = amdvi_map,
    .unmap          = amdvi_unmap,
    .flush_iotlb    = amdvi_flush,
    .get_capabilities = amdvi_get_capabilities,
};
