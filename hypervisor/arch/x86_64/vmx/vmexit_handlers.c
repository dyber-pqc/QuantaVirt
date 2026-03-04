/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VMX Exit Handlers
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Individual handlers for each VM exit type.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/vm.h>
#include <asm/x86_64/cpuid.h>
#include <asm/x86_64/msr.h>
#include <asm/x86_64/io.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

extern void vmx_skip_instruction(struct vcpu *vcpu);
extern void vmx_inject_exception(struct vcpu *vcpu, uint32_t vector,
                                 bool has_error_code, uint32_t error_code);

/* Handle CPUID instruction */
int handle_cpuid(struct vcpu *vcpu)
{
    uint32_t eax = vcpu->regs.rax;
    uint32_t ecx = vcpu->regs.rcx;
    uint32_t out_eax, out_ebx, out_ecx, out_edx;
    
    /* Execute CPUID on host */
    cpuid_count(eax, ecx, &out_eax, &out_ebx, &out_ecx, &out_edx);
    
    /* Filter hypervisor features */
    if (eax == 1) {
        /* Hide VMX/SVM bits */
        out_ecx &= ~(1 << 5);  /* Clear VMX bit */
        out_ecx |= (1 << 31);  /* Set hypervisor bit */
    }
    
    /* Update guest registers */
    vcpu->regs.rax = out_eax;
    vcpu->regs.rbx = out_ebx;
    vcpu->regs.rcx = out_ecx;
    vcpu->regs.rdx = out_edx;
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle HLT instruction */
int handle_hlt(struct vcpu *vcpu)
{
    pr_debug("Guest executed HLT\n");
    
    /* Skip HLT instruction */
    vmx_skip_instruction(vcpu);
    
    /* Mark vCPU as halted */
    vcpu->state = VCPU_STATE_HALTED;
    
    return 0;
}

/* Handle I/O port access */
int handle_io(struct vcpu *vcpu)
{
    uint64_t qual = vcpu->exit.qualification;
    uint16_t port;
    uint8_t size;
    bool is_in;
    uint32_t value;
    
    /* Decode exit qualification */
    size = (qual & 0x7) + 1;           /* Access size (1, 2, or 4 bytes) */
    is_in = !!(qual & (1 << 3));       /* 0 = OUT, 1 = IN */
    port = (qual >> 16) & 0xFFFF;      /* Port number */
    
    if (is_in) {
        /* IN instruction - read from port */
        switch (size) {
        case 1:
            value = inb(port);
            vcpu->regs.rax = (vcpu->regs.rax & ~0xFF) | (value & 0xFF);
            break;
        case 2:
            value = inw(port);
            vcpu->regs.rax = (vcpu->regs.rax & ~0xFFFF) | (value & 0xFFFF);
            break;
        case 4:
            value = inl(port);
            vcpu->regs.rax = value;
            break;
        }
        
        pr_debug("I/O IN: port=0x%x size=%u value=0x%x\n", port, size, value);
    } else {
        /* OUT instruction - write to port */
        value = vcpu->regs.rax;
        
        switch (size) {
        case 1:
            outb(port, value & 0xFF);
            break;
        case 2:
            outw(port, value & 0xFFFF);
            break;
        case 4:
            outl(port, value);
            break;
        }
        
        pr_debug("I/O OUT: port=0x%x size=%u value=0x%x\n", port, size, value);
    }
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle RDMSR instruction */
int handle_msr_read(struct vcpu *vcpu)
{
    uint32_t msr = vcpu->regs.rcx & 0xFFFFFFFF;
    uint64_t value;
    
    /* Read MSR from host */
    value = rdmsr(msr);
    
    /* Filter certain MSRs */
    switch (msr) {
    case MSR_IA32_FEATURE_CONTROL:
        /* Don't expose VMX lock bit */
        value &= ~(1UL << 0);
        break;
    }
    
    /* Return value in EDX:EAX */
    vcpu->regs.rax = value & 0xFFFFFFFF;
    vcpu->regs.rdx = (value >> 32) & 0xFFFFFFFF;
    
    pr_debug("RDMSR: msr=0x%x value=0x%llx\n", msr, value);
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle WRMSR instruction */
int handle_msr_write(struct vcpu *vcpu)
{
    uint32_t msr = vcpu->regs.rcx & 0xFFFFFFFF;
    uint64_t value = ((uint64_t)vcpu->regs.rdx << 32) | 
                     (vcpu->regs.rax & 0xFFFFFFFF);
    
    pr_debug("WRMSR: msr=0x%x value=0x%llx\n", msr, value);
    
    /* Handle specific MSRs */
    switch (msr) {
    case MSR_IA32_EFER:
        /* Validate EFER changes */
        if (value & ~EFER_VALID_BITS) {
            vmx_inject_exception(vcpu, 13, true, 0); /* #GP */
            return 0;
        }
        vmcs_write64(VMCS_GUEST_IA32_EFER, value);
        break;
        
    case MSR_IA32_APIC_BASE:
        /* Update APIC base */
        /* TODO: Validate and apply */
        break;
        
    default:
        /* Pass through to hardware */
        wrmsr(msr, value);
        break;
    }
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle CR access */
int handle_cr_access(struct vcpu *vcpu)
{
    uint64_t qual = vcpu->exit.qualification;
    uint8_t cr = qual & 0xF;
    uint8_t access_type = (qual >> 4) & 0x3;
    uint8_t reg = (qual >> 8) & 0xF;
    uint64_t value;
    
    pr_debug("CR access: CR%u type=%u reg=%u\n", cr, access_type, reg);
    
    if (access_type == 0) {
        /* MOV to CR */
        value = vcpu->regs.rax; /* Simplified - should use reg field */
        
        switch (cr) {
        case 0:
            vmcs_writel(VMCS_GUEST_CR0, value);
            break;
        case 3:
            vmcs_writel(VMCS_GUEST_CR3, value);
            break;
        case 4:
            vmcs_writel(VMCS_GUEST_CR4, value);
            break;
        }
    } else if (access_type == 1) {
        /* MOV from CR */
        switch (cr) {
        case 0:
            value = vmcs_readl(VMCS_GUEST_CR0);
            break;
        case 3:
            value = vmcs_readl(VMCS_GUEST_CR3);
            break;
        case 4:
            value = vmcs_readl(VMCS_GUEST_CR4);
            break;
        default:
            value = 0;
            break;
        }
        
        vcpu->regs.rax = value; /* Simplified */
    }
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle DR access */
int handle_dr_access(struct vcpu *vcpu)
{
    uint64_t qual = vcpu->exit.qualification;
    uint8_t dr = qual & 0x7;
    bool is_write = !!(qual & (1 << 4));
    
    pr_debug("DR access: DR%u %s\n", dr, is_write ? "write" : "read");
    
    /* For now, inject #GP - debug registers not supported */
    vmx_inject_exception(vcpu, 13, true, 0);
    
    return 0;
}

/* Handle VMCALL hypercall */
int handle_vmcall(struct vcpu *vcpu)
{
    uint64_t hypercall_num = vcpu->regs.rax;
    
    pr_debug("VMCALL: hypercall=%llu\n", hypercall_num);
    
    /* Handle hypercalls */
    switch (hypercall_num) {
    case 0: /* Test hypercall */
        vcpu->regs.rax = 0x12345678;
        break;
        
    default:
        pr_warn("Unknown hypercall: %llu\n", hypercall_num);
        vcpu->regs.rax = -ENOSYS;
        break;
    }
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle PAUSE instruction */
int handle_pause(struct vcpu *vcpu)
{
    /* Just skip - could implement pause-loop exiting mitigation */
    vmx_skip_instruction(vcpu);
    return 0;
}

/* handle_apic_access is implemented in apic.c */

/* Handle XSETBV instruction */
int handle_xsetbv(struct vcpu *vcpu)
{
    uint32_t xcr = vcpu->regs.rcx & 0xFFFFFFFF;
    uint64_t value = ((uint64_t)vcpu->regs.rdx << 32) | 
                     (vcpu->regs.rax & 0xFFFFFFFF);
    
    pr_debug("XSETBV: XCR%u = 0x%llx\n", xcr, value);
    
    if (xcr == 0) {
        /* XCR0 - validate bits */
        if (!(value & 1)) {
            /* x87 must always be enabled */
            vmx_inject_exception(vcpu, 13, true, 0);
            return 0;
        }
        
        /* Write XCR0 */
        xsetbv(0, value);
    } else {
        /* Invalid XCR */
        vmx_inject_exception(vcpu, 13, true, 0);
        return 0;
    }
    
    vmx_skip_instruction(vcpu);
    return 0;
}

/* Handle exception/NMI */
int handle_exception_nmi(struct vcpu *vcpu)
{
    uint32_t intr_info = vmcs_read32(VMCS_RO_VMEXIT_INTR_INFO);
    uint32_t vector = intr_info & 0xFF;
    uint32_t type = (intr_info >> 8) & 0x7;
    bool has_error = !!(intr_info & (1 << 11));
    uint32_t error_code = 0;
    
    if (has_error)
        error_code = vmcs_read32(VMCS_RO_VMEXIT_INTR_ERR_CODE);
    
    pr_debug("Exception/NMI: vector=%u type=%u err_code=%u\n",
             vector, type, has_error ? error_code : 0);
    
    /* Re-inject into guest */
    vmx_inject_exception(vcpu, vector, has_error, error_code);
    
    return 0;
}

/* handle_external_interrupt is implemented in interrupts.c */

/* Handle triple fault */
int handle_triple_fault(struct vcpu *vcpu)
{
    pr_err("Guest triple fault!\n");
    vcpu->state = VCPU_STATE_HALTED;
    return -EFAULT;
}
