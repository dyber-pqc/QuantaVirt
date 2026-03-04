/* ===========================================================================
 * QuantaVirt Hypervisor - IOMMU API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for I/O Memory Management Unit (Intel VT-d / AMD-Vi / ARM SMMU).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_IOMMU_H
#define QUANTAVIRT_IOMMU_H

#include <quantavirt/types.h>

/* ===========================================================================
 * IOMMU Types
 * ===========================================================================
 */

typedef enum {
    IOMMU_TYPE_NONE = 0,
    IOMMU_TYPE_INTEL_VTD,
    IOMMU_TYPE_AMD_VI,
    IOMMU_TYPE_ARM_SMMU
} iommu_type_t;

/* IOMMU domain - isolation context for a set of devices */
struct iommu_domain;

/* IOMMU mapping permissions */
#define IOMMU_READ      (1 << 0)
#define IOMMU_WRITE     (1 << 1)
#define IOMMU_CACHE     (1 << 2)
#define IOMMU_NOEXEC    (1 << 3)

/* ===========================================================================
 * IOMMU Lifecycle
 * ===========================================================================
 */

/**
 * Initialize the IOMMU subsystem.
 * Detects available IOMMU hardware and sets up translation tables.
 * @return  0 on success, negative on error
 */
int iommu_init(void);

/**
 * Shut down the IOMMU subsystem.
 */
void iommu_shutdown(void);

/**
 * Check if an IOMMU is present and initialized.
 */
bool iommu_present(void);

/**
 * Get the detected IOMMU type.
 */
iommu_type_t iommu_get_type(void);

/* ===========================================================================
 * Domain Management
 * ===========================================================================
 */

/**
 * Create a new IOMMU domain (address space).
 * @return  Domain handle, or NULL on failure
 */
struct iommu_domain *iommu_create_domain(void);

/**
 * Destroy an IOMMU domain.
 */
void iommu_destroy_domain(struct iommu_domain *domain);

/**
 * Attach a PCI device to an IOMMU domain.
 * @param domain  Target domain
 * @param bdf     PCI Bus/Device/Function (encoded as (bus<<8)|(dev<<3)|func)
 * @return        0 on success
 */
int iommu_attach_device(struct iommu_domain *domain, uint16_t bdf);

/**
 * Detach a PCI device from an IOMMU domain.
 */
int iommu_detach_device(struct iommu_domain *domain, uint16_t bdf);

/* ===========================================================================
 * Address Mapping
 * ===========================================================================
 */

/**
 * Map an I/O virtual address to a physical address.
 * @param domain  IOMMU domain
 * @param iova    I/O virtual address (device-visible address)
 * @param paddr   Physical address (host physical)
 * @param size    Mapping size in bytes
 * @param prot    IOMMU_READ | IOMMU_WRITE flags
 * @return        0 on success
 */
int iommu_map(struct iommu_domain *domain, uint64_t iova,
              phys_addr_t paddr, size_t size, uint32_t prot);

/**
 * Remove an IOVA mapping.
 * @param domain  IOMMU domain
 * @param iova    I/O virtual address
 * @param size    Mapping size in bytes
 * @return        0 on success
 */
int iommu_unmap(struct iommu_domain *domain, uint64_t iova, size_t size);

/**
 * Flush IOMMU TLB for a domain.
 */
void iommu_flush_tlb(struct iommu_domain *domain);

/**
 * Flush IOMMU TLB globally.
 */
void iommu_flush_tlb_all(void);

#endif /* QUANTAVIRT_IOMMU_H */
