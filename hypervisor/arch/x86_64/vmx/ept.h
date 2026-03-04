/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Intel EPT (Extended Page Tables)
 * 
 * Copyright (c) 2024 Dyber, Inc.
 */

#ifndef QUANTAVIRT_VMX_EPT_H
#define QUANTAVIRT_VMX_EPT_H

#include <quantavirt/types.h>

/* EPT Page Table Entry Flags */
#define EPT_READ                (1UL << 0)
#define EPT_WRITE               (1UL << 1)
#define EPT_EXEC                (1UL << 2)
#define EPT_MEMORY_TYPE_SHIFT   3
#define EPT_MEMORY_TYPE_MASK    0x7
#define EPT_IGNORE_PAT          (1UL << 6)
#define EPT_LARGE_PAGE          (1UL << 7)
#define EPT_ACCESSED            (1UL << 8)
#define EPT_DIRTY               (1UL << 9)
#define EPT_EXEC_USER           (1UL << 10)

/* EPT Memory Types */
#define EPT_MT_UC               0   /* Uncacheable */
#define EPT_MT_WC               1   /* Write combining */
#define EPT_MT_WT               4   /* Write through */
#define EPT_MT_WP               5   /* Write protected */
#define EPT_MT_WB               6   /* Write back */

/* EPT Capabilities (from IA32_VMX_EPT_VPID_CAP MSR) */
#define EPT_CAP_EXEC_ONLY       (1UL << 0)
#define EPT_CAP_PWL4            (1UL << 6)
#define EPT_CAP_UC              (1UL << 8)
#define EPT_CAP_WB              (1UL << 14)
#define EPT_CAP_2MB             (1UL << 16)
#define EPT_CAP_1GB             (1UL << 17)
#define EPT_CAP_INVEPT          (1UL << 20)
#define EPT_CAP_AD              (1UL << 21)
#define EPT_CAP_ADVANCED_EXIT   (1UL << 22)

/* EPTP (EPT Pointer) Structure */
#define EPTP_MT_SHIFT           0
#define EPTP_MT_MASK            0x7
#define EPTP_PWL_SHIFT          3
#define EPTP_PWL_MASK           0x7
#define EPTP_AD                 (1UL << 6)
#define EPTP_ADDR_SHIFT         12

/* Build EPTP value */
#define EPTP_BUILD(pml4_pa, mt, pwl, ad) \
    (((pml4_pa) & ~0xFFFUL) | \
     (((mt) & EPTP_MT_MASK) << EPTP_MT_SHIFT) | \
     (((pwl) & EPTP_PWL_MASK) << EPTP_PWL_SHIFT) | \
     ((ad) ? EPTP_AD : 0))

/* EPT Violation Exit Qualification */
#define EPT_VIOLATION_READ              (1UL << 0)
#define EPT_VIOLATION_WRITE             (1UL << 1)
#define EPT_VIOLATION_EXEC              (1UL << 2)
#define EPT_VIOLATION_READABLE          (1UL << 3)
#define EPT_VIOLATION_WRITABLE          (1UL << 4)
#define EPT_VIOLATION_EXECUTABLE        (1UL << 5)
#define EPT_VIOLATION_EXEC_USER         (1UL << 6)
#define EPT_VIOLATION_GVA_VALID         (1UL << 7)
#define EPT_VIOLATION_CAUSED_BY_TRANS   (1UL << 8)
#define EPT_VIOLATION_USER_MODE_ACCESS  (1UL << 9)
#define EPT_VIOLATION_RW_ACCESS         (1UL << 10)
#define EPT_VIOLATION_EXEC_DISABLE      (1UL << 11)
#define EPT_VIOLATION_NMI_UNBLOCKING    (1UL << 12)

/* INVEPT Types */
#define INVEPT_SINGLE_CONTEXT           1
#define INVEPT_ALL_CONTEXTS             2

/* Forward declarations */
struct vcpu;
struct vm;

/* EPT context per VM */
struct ept_context {
    uint64_t eptp;                  /* EPT pointer value */
    void *pml4_base;                /* PML4 table virtual address */
    uint64_t pml4_pa;               /* PML4 table physical address */
    
    /* Capabilities */
    bool ad_enabled;                /* Access/dirty tracking */
    bool large_pages_2mb;
    bool large_pages_1gb;
    
    /* Statistics */
    uint64_t violations;
    uint64_t misconfigs;
    uint64_t invept_count;
};

/* EPT Functions */
int ept_init_global(void);
int ept_create_context(struct vm *vm);
void ept_destroy_context(struct ept_context *ctx);

int ept_map_page(struct ept_context *ctx, uint64_t gpa, uint64_t hpa, 
                 uint64_t flags);
int ept_unmap_page(struct ept_context *ctx, uint64_t gpa);
int ept_get_mapping(struct ept_context *ctx, uint64_t gpa, uint64_t *hpa);

void ept_invept_single(uint64_t eptp);
void ept_invept_all(void);

int ept_handle_violation(struct vcpu *vcpu);
int ept_handle_misconfig(struct vcpu *vcpu);

#endif /* QUANTAVIRT_VMX_EPT_H */
