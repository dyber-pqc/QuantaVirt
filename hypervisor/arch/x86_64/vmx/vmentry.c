/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VMX VM-Entry Preparation
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Prepares guest state for VM entry and handles VM-entry failures.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/vm.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

/* VM-entry interruption types */
#define INTR_TYPE_EXT_INTR          0  /* External interrupt */
#define INTR_TYPE_NMI               2  /* NMI */
#define INTR_TYPE_HARD_EXCEPTION    3  /* Hardware exception */
#define INTR_TYPE_SOFT_INTR         4  /* Software interrupt */
#define INTR_TYPE_PRIV_SW_EXCEPTION 5  /* Privileged software exception */
#define INTR_TYPE_SOFT_EXCEPTION    6  /* Software exception */

/* Prepare guest state for VM entry */
int vmx_prepare_vmentry(struct vcpu *vcpu)
{
    uint32_t intr_info = 0;
    
    /* Check if there's a pending event to inject */
    if (vcpu->event.pending) {
        /* Build interrupt information field */
        intr_info = vcpu->event.vector;
        intr_info |= vcpu->event.type << 8;
        intr_info |= (1U << 31);  /* Valid */
        
        if (vcpu->event.has_error_code)
            intr_info |= (1 << 11);  /* Deliver error code */
        
        /* Write to VMCS */
        vmcs_write32(VMCS_CTRL_VMENTRY_INTR_INFO, intr_info);
        
        if (vcpu->event.has_error_code)
            vmcs_write32(VMCS_CTRL_VMENTRY_EXCEPTION_ERR_CODE, 
                        vcpu->event.error_code);
        
        /* Clear pending flag */
        vcpu->event.pending = false;
        
        pr_debug("Injecting event: vector=%u type=%u err=%u\n",
                vcpu->event.vector, vcpu->event.type,
                vcpu->event.has_error_code ? vcpu->event.error_code : 0);
    } else {
        /* No event to inject */
        vmcs_write32(VMCS_CTRL_VMENTRY_INTR_INFO, 0);
    }
    
    return 0;
}

/* Handle VM-entry failure */
void vmx_handle_vmentry_failure(struct vcpu *vcpu)
{
    uint32_t exit_reason;
    uint64_t exit_qual;
    
    exit_reason = vmcs_read32(VMCS_RO_EXIT_REASON);
    exit_qual = vmcs_readl(VMCS_RO_EXIT_QUALIFICATION);
    
    pr_err("VM-entry failed for vCPU %u: reason=0x%x qual=0x%llx\n",
           vcpu->vcpu_id, exit_reason, exit_qual);
    
    /* Check specific failure reasons */
    if (exit_reason & (1U << 31)) {
        /* VM-entry failure due to invalid guest state */
        pr_err("Invalid guest state:\n");
        pr_err("  CS: selector=0x%x base=0x%llx limit=0x%x ar=0x%x\n",
               vmcs_read16(VMCS_GUEST_CS_SELECTOR),
               vmcs_readl(VMCS_GUEST_CS_BASE),
               vmcs_read32(VMCS_GUEST_CS_LIMIT),
               vmcs_read32(VMCS_GUEST_CS_AR));
        pr_err("  RIP: 0x%llx\n", vmcs_readl(VMCS_GUEST_RIP));
        pr_err("  RFLAGS: 0x%llx\n", vmcs_readl(VMCS_GUEST_RFLAGS));
        pr_err("  CR0: 0x%llx\n", vmcs_readl(VMCS_GUEST_CR0));
        pr_err("  CR3: 0x%llx\n", vmcs_readl(VMCS_GUEST_CR3));
        pr_err("  CR4: 0x%llx\n", vmcs_readl(VMCS_GUEST_CR4));
    }
    
    /* Mark vCPU as failed */
    vcpu->state = VCPU_STATE_HALTED;
}

/* Validate guest state before VM entry */
static bool validate_guest_state(struct vcpu *vcpu)
{
    uint64_t cr0, cr4, efer;
    uint32_t ar;
    
    /* Check CR0 */
    cr0 = vmcs_readl(VMCS_GUEST_CR0);
    
    /* PE and PG must be consistent */
    if ((cr0 & X86_CR0_PG) && !(cr0 & X86_CR0_PE)) {
        pr_err("Invalid CR0: PG set but PE clear\n");
        return false;
    }
    
    /* Check CR4 */
    cr4 = vmcs_readl(VMCS_GUEST_CR4);
    
    if (cr4 & ~X86_CR4_VALID_BITS) {
        pr_err("Invalid CR4: reserved bits set\n");
        return false;
    }
    
    /* Check EFER */
    efer = vmcs_read64(VMCS_GUEST_IA32_EFER);
    
    if (efer & EFER_LMA) {
        /* Long mode active */
        if (!(cr0 & X86_CR0_PG)) {
            pr_err("Invalid EFER: LMA set but PG clear\n");
            return false;
        }
        
        if (!(cr4 & X86_CR4_PAE)) {
            pr_err("Invalid EFER: LMA set but PAE clear\n");
            return false;
        }
    }
    
    /* Check CS segment */
    ar = vmcs_read32(VMCS_GUEST_CS_AR);
    
    if (!(ar & (1 << 7))) {
        /* CS unusable bit set - invalid */
        pr_err("Invalid CS: unusable\n");
        return false;
    }
    
    return true;
}

/* Prepare for VM entry with validation */
int vmx_prepare_vmentry_with_validation(struct vcpu *vcpu)
{
    if (!validate_guest_state(vcpu)) {
        pr_err("Guest state validation failed\n");
        return -EINVAL;
    }
    
    return vmx_prepare_vmentry(vcpu);
}

/* Queue event for injection on next VM entry */
void vmx_queue_event(struct vcpu *vcpu, uint32_t vector, uint32_t type,
                     bool has_error_code, uint32_t error_code)
{
    vcpu->event.pending = true;
    vcpu->event.vector = vector;
    vcpu->event.type = type;
    vcpu->event.has_error_code = has_error_code;
    vcpu->event.error_code = error_code;
}

/* Queue exception */
void vmx_queue_exception(struct vcpu *vcpu, uint32_t vector, 
                        bool has_error_code, uint32_t error_code)
{
    vmx_queue_event(vcpu, vector, INTR_TYPE_HARD_EXCEPTION,
                   has_error_code, error_code);
}

/* Queue external interrupt */
void vmx_queue_interrupt(struct vcpu *vcpu, uint32_t vector)
{
    vmx_queue_event(vcpu, vector, INTR_TYPE_EXT_INTR, false, 0);
}

/* Queue NMI */
void vmx_queue_nmi(struct vcpu *vcpu)
{
    vmx_queue_event(vcpu, 2, INTR_TYPE_NMI, false, 0);
}

/* Skip current guest instruction (advance RIP past it) */
void vmx_skip_instruction(struct vcpu *vcpu)
{
    uint64_t rip;
    uint32_t instr_len;

    rip = vmcs_readl(VMCS_GUEST_RIP);
    instr_len = vmcs_read32(VMCS_RO_VMEXIT_INSTR_LENGTH);

    vmcs_writel(VMCS_GUEST_RIP, rip + instr_len);

    /* Also clear any pending interruptibility state from STI/MOV SS */
    uint32_t intr_state = vmcs_read32(VMCS_GUEST_INTERRUPTIBILITY_STATE);
    if (intr_state & (GUEST_INTR_STATE_STI | GUEST_INTR_STATE_MOV_SS)) {
        intr_state &= ~(GUEST_INTR_STATE_STI | GUEST_INTR_STATE_MOV_SS);
        vmcs_write32(VMCS_GUEST_INTERRUPTIBILITY_STATE, intr_state);
    }
}

/* Inject exception into guest (convenience wrapper around vmx_queue_exception) */
void vmx_inject_exception(struct vcpu *vcpu, uint32_t vector,
                          bool has_error_code, uint32_t error_code)
{
    vmx_queue_exception(vcpu, vector, has_error_code, error_code);
}

/* Check if event injection is blocked */
bool vmx_event_blocked(struct vcpu *vcpu)
{
    uint32_t intr_state;
    uint64_t rflags;
    
    /* Check interruptibility state */
    intr_state = vmcs_read32(VMCS_GUEST_INTERRUPTIBILITY_STATE);
    
    if (intr_state & (GUEST_INTR_STATE_STI | 
                      GUEST_INTR_STATE_MOV_SS))
        return true;
    
    /* Check RFLAGS.IF for external interrupts */
    if (vcpu->event.type == INTR_TYPE_EXT_INTR) {
        rflags = vmcs_readl(VMCS_GUEST_RFLAGS);
        if (!(rflags & X86_EFLAGS_IF))
            return true;
    }
    
    /* Check if NMI is blocked */
    if (vcpu->event.type == INTR_TYPE_NMI) {
        if (intr_state & GUEST_INTR_STATE_NMI)
            return true;
    }
    
    return false;
}
