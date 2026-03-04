/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VPID Management
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * VPIDs (Virtual Processor IDs) tag TLB entries to avoid flushing on VM entry/exit.
 * This significantly improves performance by maintaining separate TLB entries for
 * host and each guest.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/sync.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/msr.h>
#include "vmcs_fields.h"

/* VPID allocation */
#define VPID_MIN        1       /* VPID 0 reserved for VMX root */
#define VPID_MAX        4096    /* Maximum VPIDs supported */

static DEFINE_SPINLOCK(vpid_lock);
static unsigned long vpid_bitmap[(VPID_MAX + BITS_PER_LONG - 1) / BITS_PER_LONG];
static uint16_t next_vpid = VPID_MIN;
static bool vpid_supported = false;

/* INVVPID types */
#define INVVPID_INDIVIDUAL_ADDR         0
#define INVVPID_SINGLE_CONTEXT          1
#define INVVPID_ALL_CONTEXTS            2
#define INVVPID_SINGLE_CONTEXT_RETAINING_GLOBALS 3

/* Check if VPID is supported */
bool vpid_is_supported(void)
{
    return vpid_supported;
}

/* Initialize VPID subsystem */
int vpid_init(void)
{
    uint64_t ept_vpid_cap;
    
    /* Check if VPID is supported via IA32_VMX_EPT_VPID_CAP MSR */
    ept_vpid_cap = rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
    
    if (ept_vpid_cap & (1UL << 32)) {
        vpid_supported = true;
        pr_info("VPID: Enabled (max=%u)\n", VPID_MAX);
    } else {
        pr_info("VPID: Not supported by hardware\n");
        return 0;
    }
    
    /* Clear bitmap (mark all VPIDs as available) */
    memset(vpid_bitmap, 0, sizeof(vpid_bitmap));
    
    /* Reserve VPID 0 for VMX root */
    set_bit(0, vpid_bitmap);
    
    return 0;
}

/* Allocate a VPID */
int vpid_alloc(void)
{
    uint16_t vpid;
    int i;
    unsigned long flags;
    
    if (!vpid_supported)
        return 0; /* VPID disabled, return 0 */
    
    spin_lock_irqsave(&vpid_lock, flags);
    
    /* Find free VPID starting from next_vpid */
    for (i = 0; i < VPID_MAX; i++) {
        vpid = next_vpid;
        
        if (!test_and_set_bit(vpid, vpid_bitmap)) {
            /* Found free VPID */
            next_vpid = (vpid + 1) % VPID_MAX;
            if (next_vpid == 0)
                next_vpid = VPID_MIN;
            
            spin_unlock_irqrestore(&vpid_lock, flags);
            return vpid;
        }
        
        /* Try next */
        next_vpid = (next_vpid + 1) % VPID_MAX;
        if (next_vpid == 0)
            next_vpid = VPID_MIN;
    }
    
    spin_unlock_irqrestore(&vpid_lock, flags);
    
    pr_err("VPID: No free VPIDs available\n");
    return -ENOSPC;
}

/* Free a VPID */
void vpid_free(uint16_t vpid)
{
    unsigned long flags;
    
    if (!vpid_supported || vpid == 0 || vpid >= VPID_MAX)
        return;
    
    spin_lock_irqsave(&vpid_lock, flags);
    clear_bit(vpid, vpid_bitmap);
    spin_unlock_irqrestore(&vpid_lock, flags);
}

/* INVVPID - Invalidate TLB entries for VPID */
static inline void __invvpid(uint64_t type, uint16_t vpid, uint64_t gva)
{
    struct {
        uint64_t vpid : 16;
        uint64_t reserved : 48;
        uint64_t gva;
    } operand = { vpid, 0, gva };
    
    asm volatile("invvpid %0, %1"
                 : : "m"(operand), "r"(type)
                 : "cc", "memory");
}

/* Invalidate all TLB entries for a VPID */
void vpid_invalidate_single(uint16_t vpid)
{
    if (!vpid_supported || vpid == 0)
        return;
    
    __invvpid(INVVPID_SINGLE_CONTEXT, vpid, 0);
}

/* Invalidate all TLB entries for all VPIDs */
void vpid_invalidate_all(void)
{
    if (!vpid_supported)
        return;
    
    __invvpid(INVVPID_ALL_CONTEXTS, 0, 0);
}

/* Invalidate single address for a VPID */
void vpid_invalidate_addr(uint16_t vpid, uint64_t gva)
{
    if (!vpid_supported || vpid == 0)
        return;
    
    __invvpid(INVVPID_INDIVIDUAL_ADDR, vpid, gva);
}

/* Setup VPID for vCPU */
int vpid_setup_vcpu(struct vcpu *vcpu)
{
    int vpid;
    
    if (!vpid_supported) {
        vcpu->vmx.vpid = 0;
        return 0;
    }
    
    vpid = vpid_alloc();
    if (vpid < 0)
        return vpid;
    
    vcpu->vmx.vpid = vpid;
    
    pr_debug("VPID: Allocated VPID %u for vCPU %u\n", vpid, vcpu->vcpu_id);
    
    return 0;
}

/* Cleanup VPID for vCPU */
void vpid_cleanup_vcpu(struct vcpu *vcpu)
{
    if (vcpu->vmx.vpid) {
        vpid_free(vcpu->vmx.vpid);
        vcpu->vmx.vpid = 0;
    }
}
