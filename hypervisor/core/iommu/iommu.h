/* ===========================================================================
 * QuantaVirt Hypervisor - Internal IOMMU Subsystem Types
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal IOMMU data structures and backend driver interface.
 * Not exposed to external consumers - use <quantavirt/iommu.h> for
 * the public API.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_IOMMU_H
#define QUANTAVIRT_CORE_IOMMU_H

#include <quantavirt/types.h>

/* ===========================================================================
 * IOMMU Hardware Types
 * ===========================================================================
 */

typedef enum {
    IOMMU_HW_NONE       = 0,
    IOMMU_HW_INTEL_VTD  = 1,   /* Intel Virtualization Technology for Directed I/O */
    IOMMU_HW_AMD_VI     = 2,   /* AMD-Vi (IOMMU v2) */
    IOMMU_HW_ARM_SMMU   = 3    /* ARM System MMU */
} iommu_hw_type_t;

/* IOMMU capability flags */
#define IOMMU_CAP_IOTLB_FLUSH      (1U << 0)   /* IOTLB flush support */
#define IOMMU_CAP_INTERRUPT_REMAP   (1U << 1)   /* Interrupt remapping */
#define IOMMU_CAP_PASSTHROUGH       (1U << 2)   /* Passthrough mode */
#define IOMMU_CAP_NESTED            (1U << 3)   /* Nested translation */
#define IOMMU_CAP_DIRTY_TRACKING    (1U << 4)   /* Hardware dirty tracking */
#define IOMMU_CAP_LARGE_PAGE        (1U << 5)   /* Large page support */
#define IOMMU_CAP_ATS               (1U << 6)   /* Address Translation Service */
#define IOMMU_CAP_PRI               (1U << 7)   /* Page Request Interface */

/* ===========================================================================
 * IOMMU Domain
 * ===========================================================================
 */

#define IOMMU_DOMAIN_MAX_DEVICES    32

typedef struct iommu_domain {
    uint32_t            domain_id;
    iommu_hw_type_t     hw_type;
    phys_addr_t         page_table_root;    /* Root of I/O page table */
    uint32_t            address_width;      /* Address space width (bits) */
    uint32_t            device_count;
    uint16_t            devices[IOMMU_DOMAIN_MAX_DEVICES]; /* BDF of attached devices */
    void                *hw_data;           /* Hardware-specific context */
    bool                active;
} iommu_domain_t;

/* ===========================================================================
 * IOMMU Backend Operations (vtable)
 * ===========================================================================
 */

typedef struct iommu_ops {
    const char *name;

    /* Initialization */
    int  (*init)(void);
    void (*shutdown)(void);

    /* Domain management */
    int  (*domain_alloc)(iommu_domain_t *domain);
    void (*domain_free)(iommu_domain_t *domain);

    /* Device management */
    int  (*attach_device)(iommu_domain_t *domain, uint16_t bdf);
    void (*detach_device)(iommu_domain_t *domain, uint16_t bdf);

    /* Mapping operations */
    int  (*map)(iommu_domain_t *domain, uint64_t iova, phys_addr_t paddr,
                size_t size, uint32_t flags);
    int  (*unmap)(iommu_domain_t *domain, uint64_t iova, size_t size);

    /* TLB management */
    void (*flush_iotlb)(iommu_domain_t *domain);
    void (*flush_iotlb_page)(iommu_domain_t *domain, uint64_t iova);
    void (*flush_iotlb_all)(void);

    /* Interrupt remapping */
    int  (*setup_irte)(uint16_t bdf, uint32_t index,
                       uint32_t dest_apic_id, uint8_t vector);
    void (*teardown_irte)(uint16_t bdf, uint32_t index);

    /* Fault handling */
    int  (*get_fault_info)(uint64_t *fault_addr, uint32_t *fault_reason);
    void (*clear_fault)(void);

    /* Capabilities */
    uint32_t (*get_capabilities)(void);
} iommu_ops_t;

/* ===========================================================================
 * Global IOMMU State
 * ===========================================================================
 */

typedef struct iommu_state {
    iommu_hw_type_t     hw_type;
    const iommu_ops_t   *ops;
    uint32_t            capabilities;
    phys_addr_t         base_addr;      /* IOMMU MMIO base */
    uint32_t            domain_count;
    bool                initialized;
    bool                enabled;
} iommu_state_t;

/* ===========================================================================
 * Internal IOMMU API
 * ===========================================================================
 */

/**
 * Detect IOMMU hardware and select backend.
 * @return 0 on success, -ENODEV if no IOMMU found
 */
int iommu_detect(void);

/**
 * Register an IOMMU backend driver.
 * @param ops   Driver operations vtable
 * @return      0 on success
 */
int iommu_register_ops(const iommu_ops_t *ops);

/**
 * Get global IOMMU state.
 */
const iommu_state_t *iommu_get_state(void);

/**
 * Allocate a new IOMMU domain.
 * @param domain    Output domain structure
 * @return          0 on success
 */
int iommu_domain_alloc(iommu_domain_t *domain);

/**
 * Free an IOMMU domain and all its mappings.
 */
void iommu_domain_free(iommu_domain_t *domain);

/**
 * Setup interrupt remapping for a device.
 * @param bdf           PCI Bus/Device/Function
 * @param dest_apic_id  Destination APIC ID
 * @param vector        Interrupt vector
 * @return              IRTE index on success, negative errno on failure
 */
int iommu_setup_interrupt_remap(uint16_t bdf, uint32_t dest_apic_id,
                                uint8_t vector);

/**
 * Handle an IOMMU fault (called from fault interrupt handler).
 */
void iommu_handle_fault(void);

#endif /* QUANTAVIRT_CORE_IOMMU_H */
