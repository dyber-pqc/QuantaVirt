/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - MSR Virtualization
 * 
 * Copyright (c) 2024 Dyber, Inc.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/msr.h>
#include "vmcs_fields.h"

/* MSR autoload/store lists for VM entry/exit */
#define MSR_AUTOLOAD_MAX    8

struct msr_autoload_entry {
    uint32_t msr;
    uint64_t value;
};

struct msr_autoload {
    uint32_t count;
    struct msr_autoload_entry entries[MSR_AUTOLOAD_MAX];
};

/* Initialize MSR autoloading for vCPU */
int vmx_msr_autoload_init(struct vcpu *vcpu)
{
    /* Allocate MSR load/store areas */
    vcpu->vmx.msr_autoload_guest = kzalloc(sizeof(struct msr_autoload));
    vcpu->vmx.msr_autoload_host = kzalloc(sizeof(struct msr_autoload));
    
    if (!vcpu->vmx.msr_autoload_guest || !vcpu->vmx.msr_autoload_host)
        return -ENOMEM;
    
    return 0;
}

/* Cleanup MSR autoloading */
void vmx_msr_autoload_cleanup(struct vcpu *vcpu)
{
    kfree(vcpu->vmx.msr_autoload_guest);
    kfree(vcpu->vmx.msr_autoload_host);
}

/* Add MSR to autoload list */
int vmx_msr_autoload_add(struct vcpu *vcpu, uint32_t msr)
{
    struct msr_autoload *guest_load = vcpu->vmx.msr_autoload_guest;
    struct msr_autoload *host_load = vcpu->vmx.msr_autoload_host;
    uint64_t host_value, guest_value;
    
    if (guest_load->count >= MSR_AUTOLOAD_MAX)
        return -ENOSPC;
    
    /* Read current host value */
    host_value = rdmsr(msr);
    
    /* Read guest value from VMCS or use default */
    guest_value = 0; /* TODO: Get from guest state */
    
    /* Add to guest load list (loaded on VM entry) */
    guest_load->entries[guest_load->count].msr = msr;
    guest_load->entries[guest_load->count].value = guest_value;
    guest_load->count++;
    
    /* Add to host load list (loaded on VM exit) */
    host_load->entries[host_load->count].msr = msr;
    host_load->entries[host_load->count].value = host_value;
    host_load->count++;
    
    return 0;
}

/* Read guest MSR (for RDMSR emulation) */
int vmx_msr_read_guest(struct vcpu *vcpu, uint32_t msr, uint64_t *value)
{
    switch (msr) {
    case MSR_IA32_EFER:
        *value = vmcs_read64(VMCS_GUEST_IA32_EFER);
        return 0;
        
    case MSR_IA32_PAT:
        *value = vmcs_read64(VMCS_GUEST_IA32_PAT);
        return 0;
        
    case MSR_IA32_SYSENTER_CS:
        *value = vmcs_read32(VMCS_GUEST_IA32_SYSENTER_CS);
        return 0;
        
    case MSR_IA32_SYSENTER_ESP:
        *value = vmcs_readl(VMCS_GUEST_IA32_SYSENTER_ESP);
        return 0;
        
    case MSR_IA32_SYSENTER_EIP:
        *value = vmcs_readl(VMCS_GUEST_IA32_SYSENTER_EIP);
        return 0;
        
    default:
        /* Not virtualized, read from hardware */
        *value = rdmsr(msr);
        return 0;
    }
}

/* Write guest MSR (for WRMSR emulation) */
int vmx_msr_write_guest(struct vcpu *vcpu, uint32_t msr, uint64_t value)
{
    switch (msr) {
    case MSR_IA32_EFER:
        /* Validate EFER bits */
        if (value & ~EFER_VALID_BITS)
            return -EINVAL;
        vmcs_write64(VMCS_GUEST_IA32_EFER, value);
        return 0;
        
    case MSR_IA32_PAT:
        vmcs_write64(VMCS_GUEST_IA32_PAT, value);
        return 0;
        
    case MSR_IA32_SYSENTER_CS:
        vmcs_write32(VMCS_GUEST_IA32_SYSENTER_CS, value & 0xFFFFFFFF);
        return 0;
        
    case MSR_IA32_SYSENTER_ESP:
        vmcs_writel(VMCS_GUEST_IA32_SYSENTER_ESP, value);
        return 0;
        
    case MSR_IA32_SYSENTER_EIP:
        vmcs_writel(VMCS_GUEST_IA32_SYSENTER_EIP, value);
        return 0;
        
    default:
        /* Not virtualized, write to hardware */
        wrmsr(msr, value);
        return 0;
    }
}
