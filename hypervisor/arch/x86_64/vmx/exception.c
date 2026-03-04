/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Exception Handling
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Exception injection and handling for VMX guests.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

/* x86 exception vectors */
#define X86_TRAP_DE             0  /* Divide Error */
#define X86_TRAP_DB             1  /* Debug */
#define X86_TRAP_NMI            2  /* Non-maskable Interrupt */
#define X86_TRAP_BP             3  /* Breakpoint */
#define X86_TRAP_OF             4  /* Overflow */
#define X86_TRAP_BR             5  /* Bound Range Exceeded */
#define X86_TRAP_UD             6  /* Invalid Opcode */
#define X86_TRAP_NM             7  /* Device Not Available */
#define X86_TRAP_DF             8  /* Double Fault */
#define X86_TRAP_OLD_MF         9  /* Coprocessor Segment Overrun */
#define X86_TRAP_TS             10 /* Invalid TSS */
#define X86_TRAP_NP             11 /* Segment Not Present */
#define X86_TRAP_SS             12 /* Stack Segment Fault */
#define X86_TRAP_GP             13 /* General Protection Fault */
#define X86_TRAP_PF             14 /* Page Fault */
#define X86_TRAP_SPURIOUS       15 /* Spurious Interrupt */
#define X86_TRAP_MF             16 /* x87 Floating-Point Exception */
#define X86_TRAP_AC             17 /* Alignment Check */
#define X86_TRAP_MC             18 /* Machine Check */
#define X86_TRAP_XF             19 /* SIMD Floating-Point Exception */
#define X86_TRAP_VE             20 /* Virtualization Exception */

/* Exception error code flags (for page fault) */
#define PFERR_PRESENT_BIT       0
#define PFERR_WRITE_BIT         1
#define PFERR_USER_BIT          2
#define PFERR_RSVD_BIT          3
#define PFERR_INSTR_BIT         4

#define PFERR_PRESENT_MASK      (1U << PFERR_PRESENT_BIT)
#define PFERR_WRITE_MASK        (1U << PFERR_WRITE_BIT)
#define PFERR_USER_MASK         (1U << PFERR_USER_BIT)
#define PFERR_RSVD_MASK         (1U << PFERR_RSVD_BIT)
#define PFERR_INSTR_MASK        (1U << PFERR_INSTR_BIT)

extern void vmx_queue_exception(struct vcpu *vcpu, uint32_t vector,
                                bool has_error_code, uint32_t error_code);

/* Inject #DE - Divide Error */
void vmx_inject_de(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_DE, false, 0);
}

/* Inject #DB - Debug */
void vmx_inject_db(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_DB, false, 0);
}

/* Inject #BP - Breakpoint */
void vmx_inject_bp(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_BP, false, 0);
}

/* Inject #UD - Invalid Opcode */
void vmx_inject_ud(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_UD, false, 0);
}

/* Inject #NM - Device Not Available */
void vmx_inject_nm(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_NM, false, 0);
}

/* Inject #DF - Double Fault */
void vmx_inject_df(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_DF, true, 0);
}

/* Inject #TS - Invalid TSS */
void vmx_inject_ts(struct vcpu *vcpu, uint32_t error_code)
{
    vmx_queue_exception(vcpu, X86_TRAP_TS, true, error_code);
}

/* Inject #NP - Segment Not Present */
void vmx_inject_np(struct vcpu *vcpu, uint32_t error_code)
{
    vmx_queue_exception(vcpu, X86_TRAP_NP, true, error_code);
}

/* Inject #SS - Stack Segment Fault */
void vmx_inject_ss(struct vcpu *vcpu, uint32_t error_code)
{
    vmx_queue_exception(vcpu, X86_TRAP_SS, true, error_code);
}

/* Inject #GP - General Protection Fault */
void vmx_inject_gp(struct vcpu *vcpu, uint32_t error_code)
{
    vmx_queue_exception(vcpu, X86_TRAP_GP, true, error_code);
}

/* Inject #PF - Page Fault */
void vmx_inject_pf(struct vcpu *vcpu, uint64_t fault_addr, uint32_t error_code)
{
    /* Set CR2 to fault address (CR2 is not a VMCS field; write directly) */
    __asm__ __volatile__("mov %0, %%cr2" : : "r"(fault_addr));
    
    /* Queue page fault exception */
    vmx_queue_exception(vcpu, X86_TRAP_PF, true, error_code);
    
    pr_debug("Injecting #PF: addr=0x%lx error=0x%x\n", 
             fault_addr, error_code);
}

/* Inject #MF - x87 Floating-Point Exception */
void vmx_inject_mf(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_MF, false, 0);
}

/* Inject #AC - Alignment Check */
void vmx_inject_ac(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_AC, true, 0);
}

/* Inject #MC - Machine Check */
void vmx_inject_mc(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_MC, false, 0);
}

/* Inject #XF - SIMD Floating-Point Exception */
void vmx_inject_xf(struct vcpu *vcpu)
{
    vmx_queue_exception(vcpu, X86_TRAP_XF, false, 0);
}

/* Handle exception from guest */
int handle_exception(struct vcpu *vcpu)
{
    uint32_t intr_info;
    uint32_t vector;
    uint32_t error_code = 0;
    bool has_error;
    
    intr_info = vmcs_read32(VMCS_RO_VMEXIT_INTR_INFO);
    vector = intr_info & 0xFF;
    has_error = !!(intr_info & (1 << 11));
    
    if (has_error)
        error_code = vmcs_read32(VMCS_RO_VMEXIT_INTR_ERR_CODE);
    
    pr_debug("Guest exception: vector=%u error=0x%x\n", vector, error_code);
    
    /* Handle specific exceptions */
    switch (vector) {
    case X86_TRAP_DB:
        /* Debug exception - check if for hypervisor */
        /* For now, reinject to guest */
        vmx_inject_db(vcpu);
        break;
        
    case X86_TRAP_BP:
        /* Breakpoint - reinject */
        vmx_inject_bp(vcpu);
        break;
        
    case X86_TRAP_PF:
        /* Page fault - let guest handle it */
        {
            uint64_t fault_addr = vmcs_readl(VMCS_RO_EXIT_QUALIFICATION);
            vmx_inject_pf(vcpu, fault_addr, error_code);
        }
        break;
        
    case X86_TRAP_GP:
        /* General protection fault - reinject */
        vmx_inject_gp(vcpu, error_code);
        break;
        
    default:
        /* Reinject exception to guest */
        vmx_queue_exception(vcpu, vector, has_error, error_code);
        break;
    }
    
    return 0;
}

/* Check if exception causes double fault */
bool vmx_is_double_fault(uint32_t vec1, uint32_t vec2)
{
    /* Table 6-5 in Intel SDM Vol 3A */
    static const uint16_t double_fault_table[32] = {
        [X86_TRAP_DE] = (1 << X86_TRAP_TS) | (1 << X86_TRAP_NP) |
                        (1 << X86_TRAP_SS) | (1 << X86_TRAP_GP),
        [X86_TRAP_TS] = (1 << X86_TRAP_TS) | (1 << X86_TRAP_NP) |
                        (1 << X86_TRAP_SS) | (1 << X86_TRAP_GP),
        [X86_TRAP_NP] = (1 << X86_TRAP_TS) | (1 << X86_TRAP_NP) |
                        (1 << X86_TRAP_SS) | (1 << X86_TRAP_GP),
        [X86_TRAP_SS] = (1 << X86_TRAP_TS) | (1 << X86_TRAP_NP) |
                        (1 << X86_TRAP_SS) | (1 << X86_TRAP_GP),
        [X86_TRAP_GP] = (1 << X86_TRAP_TS) | (1 << X86_TRAP_NP) |
                        (1 << X86_TRAP_SS) | (1 << X86_TRAP_GP),
        [X86_TRAP_PF] = (1 << X86_TRAP_TS) | (1 << X86_TRAP_NP) |
                        (1 << X86_TRAP_SS) | (1 << X86_TRAP_GP) |
                        (1 << X86_TRAP_PF),
    };
    
    if (vec1 >= 32 || vec2 >= 32)
        return false;
    
    return !!(double_fault_table[vec1] & (1 << vec2));
}
