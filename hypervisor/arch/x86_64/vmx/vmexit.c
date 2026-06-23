/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VMX VM-Exit Handler
 * 
 * Copyright (c) 2024 Dyber, Inc.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/vm.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"
#include "ept.h"

/* VM-Exit reasons */
#define EXIT_REASON_EXCEPTION_NMI               0
#define EXIT_REASON_EXTERNAL_INTERRUPT          1
#define EXIT_REASON_TRIPLE_FAULT                2
#define EXIT_REASON_INIT_SIGNAL                 3
#define EXIT_REASON_SIPI                        4
#define EXIT_REASON_IO_SMI                      5
#define EXIT_REASON_OTHER_SMI                   6
#define EXIT_REASON_INTERRUPT_WINDOW            7
#define EXIT_REASON_NMI_WINDOW                  8
#define EXIT_REASON_TASK_SWITCH                 9
#define EXIT_REASON_CPUID                       10
#define EXIT_REASON_GETSEC                      11
#define EXIT_REASON_HLT                         12
#define EXIT_REASON_INVD                        13
#define EXIT_REASON_INVLPG                      14
#define EXIT_REASON_RDPMC                       15
#define EXIT_REASON_RDTSC                       16
#define EXIT_REASON_RSM                         17
#define EXIT_REASON_VMCALL                      18
#define EXIT_REASON_VMCLEAR                     19
#define EXIT_REASON_VMLAUNCH                    20
#define EXIT_REASON_VMPTRLD                     21
#define EXIT_REASON_VMPTRST                     22
#define EXIT_REASON_VMREAD                      23
#define EXIT_REASON_VMRESUME                    24
#define EXIT_REASON_VMWRITE                     25
#define EXIT_REASON_VMXOFF                      26
#define EXIT_REASON_VMXON                       27
#define EXIT_REASON_CR_ACCESS                   28
#define EXIT_REASON_DR_ACCESS                   29
#define EXIT_REASON_IO_INSTRUCTION              30
#define EXIT_REASON_MSR_READ                    31
#define EXIT_REASON_MSR_WRITE                   32
#define EXIT_REASON_INVALID_GUEST_STATE         33
#define EXIT_REASON_MSR_LOAD_FAIL               34
#define EXIT_REASON_MWAIT_INSTRUCTION           36
#define EXIT_REASON_MONITOR_TRAP_FLAG           37
#define EXIT_REASON_MONITOR_INSTRUCTION         39
#define EXIT_REASON_PAUSE_INSTRUCTION           40
#define EXIT_REASON_MCE_DURING_VMENTRY          41
#define EXIT_REASON_TPR_BELOW_THRESHOLD         43
#define EXIT_REASON_APIC_ACCESS                 44
#define EXIT_REASON_EOI_INDUCED                 45
#define EXIT_REASON_GDTR_IDTR                   46
#define EXIT_REASON_LDTR_TR                     47
#define EXIT_REASON_EPT_VIOLATION               48
#define EXIT_REASON_EPT_MISCONFIG               49
#define EXIT_REASON_INVEPT                      50
#define EXIT_REASON_RDTSCP                      51
#define EXIT_REASON_VMX_PREEMPTION_TIMER        52
#define EXIT_REASON_INVVPID                     53
#define EXIT_REASON_WBINVD                      54
#define EXIT_REASON_XSETBV                      55
#define EXIT_REASON_APIC_WRITE                  56
#define EXIT_REASON_RDRAND                      57
#define EXIT_REASON_INVPCID                     58
#define EXIT_REASON_VMFUNC                      59
#define EXIT_REASON_ENCLS                       60
#define EXIT_REASON_RDSEED                      61
#define EXIT_REASON_PML_FULL                    62
#define EXIT_REASON_XSAVES                      63
#define EXIT_REASON_XRSTORS                     64

/* Forward declarations for handlers */
extern int handle_cpuid(struct vcpu *vcpu);
extern int handle_hlt(struct vcpu *vcpu);
extern int handle_io(struct vcpu *vcpu);
extern int handle_msr_read(struct vcpu *vcpu);
extern int handle_msr_write(struct vcpu *vcpu);
extern int handle_cr_access(struct vcpu *vcpu);
extern int handle_exception(struct vcpu *vcpu);
extern int handle_external_interrupt(struct vcpu *vcpu);
extern int handle_interrupt_window(struct vcpu *vcpu);

/* Nested VMX instruction handlers (nested.c). Each emulates the instruction
 * and advances RIP itself, so the dispatcher must not skip again. */
extern int handle_vmxon(struct vcpu *vcpu);
extern int handle_vmxoff(struct vcpu *vcpu);
extern int handle_vmlaunch(struct vcpu *vcpu);
extern int handle_vmresume(struct vcpu *vcpu);
extern int handle_vmread(struct vcpu *vcpu);
extern int handle_vmwrite(struct vcpu *vcpu);
extern int handle_vmclear(struct vcpu *vcpu);
extern int handle_vmptrld(struct vcpu *vcpu);
extern int handle_vmptrst(struct vcpu *vcpu);
extern int handle_invept(struct vcpu *vcpu);
extern int handle_invvpid(struct vcpu *vcpu);

/* Exit reason names for debugging */
static const char *exit_reason_names[] = {
    [EXIT_REASON_EXCEPTION_NMI] = "EXCEPTION_NMI",
    [EXIT_REASON_EXTERNAL_INTERRUPT] = "EXTERNAL_INTERRUPT",
    [EXIT_REASON_TRIPLE_FAULT] = "TRIPLE_FAULT",
    [EXIT_REASON_INIT_SIGNAL] = "INIT_SIGNAL",
    [EXIT_REASON_SIPI] = "SIPI",
    [EXIT_REASON_INTERRUPT_WINDOW] = "INTERRUPT_WINDOW",
    [EXIT_REASON_NMI_WINDOW] = "NMI_WINDOW",
    [EXIT_REASON_TASK_SWITCH] = "TASK_SWITCH",
    [EXIT_REASON_CPUID] = "CPUID",
    [EXIT_REASON_HLT] = "HLT",
    [EXIT_REASON_INVLPG] = "INVLPG",
    [EXIT_REASON_RDPMC] = "RDPMC",
    [EXIT_REASON_RDTSC] = "RDTSC",
    [EXIT_REASON_VMCALL] = "VMCALL",
    [EXIT_REASON_CR_ACCESS] = "CR_ACCESS",
    [EXIT_REASON_DR_ACCESS] = "DR_ACCESS",
    [EXIT_REASON_IO_INSTRUCTION] = "IO_INSTRUCTION",
    [EXIT_REASON_MSR_READ] = "MSR_READ",
    [EXIT_REASON_MSR_WRITE] = "MSR_WRITE",
    [EXIT_REASON_INVALID_GUEST_STATE] = "INVALID_GUEST_STATE",
    [EXIT_REASON_EPT_VIOLATION] = "EPT_VIOLATION",
    [EXIT_REASON_EPT_MISCONFIG] = "EPT_MISCONFIG",
    [EXIT_REASON_INVEPT] = "INVEPT",
    [EXIT_REASON_WBINVD] = "WBINVD",
    [EXIT_REASON_XSETBV] = "XSETBV",
};

static const char *get_exit_reason_name(uint32_t reason)
{
    if (reason < ARRAY_SIZE(exit_reason_names) && exit_reason_names[reason])
        return exit_reason_names[reason];
    return "UNKNOWN";
}

/* Skip current instruction */
static void skip_emulated_instruction(struct vcpu *vcpu)
{
    uint64_t rip;
    uint32_t len;
    
    rip = vmcs_readl(VMCS_GUEST_RIP);
    len = vmcs_read32(VMCS_RO_VMEXIT_INSTR_LENGTH);
    
    vmcs_writel(VMCS_GUEST_RIP, rip + len);
}

/* Main VM-Exit handler */
int vmx_handle_exit(struct vcpu *vcpu)
{
    uint32_t exit_reason;
    uint64_t exit_qual;
    int ret = 0;
    
    /* Read exit information */
    exit_reason = vmcs_read32(VMCS_RO_EXIT_REASON);
    exit_qual = vmcs_readl(VMCS_RO_EXIT_QUALIFICATION);
    
    vcpu->exit.reason = exit_reason & 0xFFFF;
    vcpu->exit.qualification = exit_qual;
    
    /* Update statistics */
    vcpu->stats.exits++;
    
    pr_debug("VM-Exit: reason=%u (%s) qual=0x%lx\n",
             vcpu->exit.reason, get_exit_reason_name(vcpu->exit.reason),
             exit_qual);
    
    /* Dispatch to handler */
    switch (vcpu->exit.reason) {
    case EXIT_REASON_EXCEPTION_NMI:
        ret = handle_exception(vcpu);
        break;
        
    case EXIT_REASON_EXTERNAL_INTERRUPT:
        ret = handle_external_interrupt(vcpu);
        break;
        
    case EXIT_REASON_TRIPLE_FAULT:
        pr_err("Triple fault in VM %u vCPU %u\n", 
               vcpu->vm->vmid, vcpu->vcpu_id);
        ret = -EFAULT;
        break;
        
    case EXIT_REASON_INTERRUPT_WINDOW:
        ret = handle_interrupt_window(vcpu);
        break;
        
    case EXIT_REASON_CPUID:
        ret = handle_cpuid(vcpu);
        if (ret == 0)
            skip_emulated_instruction(vcpu);
        vcpu->stats.cpuid_exits++;
        break;
        
    case EXIT_REASON_HLT:
        ret = handle_hlt(vcpu);
        if (ret == 0)
            skip_emulated_instruction(vcpu);
        vcpu->stats.halts++;
        break;
        
    case EXIT_REASON_INVLPG:
        /* Just advance RIP, guest will refill TLB */
        skip_emulated_instruction(vcpu);
        break;
        
    case EXIT_REASON_CR_ACCESS:
        ret = handle_cr_access(vcpu);
        if (ret == 0)
            skip_emulated_instruction(vcpu);
        break;
        
    case EXIT_REASON_IO_INSTRUCTION:
        ret = handle_io(vcpu);
        if (ret == 0)
            skip_emulated_instruction(vcpu);
        vcpu->stats.io_exits++;
        break;
        
    case EXIT_REASON_MSR_READ:
        ret = handle_msr_read(vcpu);
        if (ret == 0)
            skip_emulated_instruction(vcpu);
        vcpu->stats.msr_exits++;
        break;
        
    case EXIT_REASON_MSR_WRITE:
        ret = handle_msr_write(vcpu);
        if (ret == 0)
            skip_emulated_instruction(vcpu);
        vcpu->stats.msr_exits++;
        break;
        
    case EXIT_REASON_INVALID_GUEST_STATE:
        pr_err("Invalid guest state in VM %u vCPU %u\n",
               vcpu->vm->vmid, vcpu->vcpu_id);
        /* Dump guest state for debugging */
        ret = -EINVAL;
        break;
        
    case EXIT_REASON_EPT_VIOLATION:
        ret = ept_handle_violation(vcpu);
        vcpu->stats.mmio_exits++;
        break;
        
    case EXIT_REASON_EPT_MISCONFIG:
        ret = ept_handle_misconfig(vcpu);
        break;
        
    case EXIT_REASON_WBINVD:
        /* Ignore WBINVD */
        skip_emulated_instruction(vcpu);
        break;
        
    case EXIT_REASON_XSETBV:
        /* TODO: Handle XSETBV for extended state */
        skip_emulated_instruction(vcpu);
        break;
        
    case EXIT_REASON_VMCALL:
        /* Hypercall interface */
        pr_debug("VMCALL from guest\n");
        skip_emulated_instruction(vcpu);
        break;

    /* Nested VMX: the handlers emulate the instruction and advance RIP
     * themselves (success or VMfail), so we do not skip again here. */
    case EXIT_REASON_VMXON:
        ret = handle_vmxon(vcpu);
        break;
    case EXIT_REASON_VMXOFF:
        ret = handle_vmxoff(vcpu);
        break;
    case EXIT_REASON_VMLAUNCH:
        ret = handle_vmlaunch(vcpu);
        break;
    case EXIT_REASON_VMRESUME:
        ret = handle_vmresume(vcpu);
        break;
    case EXIT_REASON_VMREAD:
        ret = handle_vmread(vcpu);
        break;
    case EXIT_REASON_VMWRITE:
        ret = handle_vmwrite(vcpu);
        break;
    case EXIT_REASON_VMCLEAR:
        ret = handle_vmclear(vcpu);
        break;
    case EXIT_REASON_VMPTRLD:
        ret = handle_vmptrld(vcpu);
        break;
    case EXIT_REASON_VMPTRST:
        ret = handle_vmptrst(vcpu);
        break;
    case EXIT_REASON_INVEPT:
        ret = handle_invept(vcpu);
        break;
    case EXIT_REASON_INVVPID:
        ret = handle_invvpid(vcpu);
        break;

    default:
        pr_warn("Unhandled exit reason %u (%s)\n",
                vcpu->exit.reason, get_exit_reason_name(vcpu->exit.reason));
        ret = -ENOSYS;
        break;
    }
    
    return ret;
}

/* Check if vCPU can run */
bool vmx_vcpu_runnable(struct vcpu *vcpu)
{
    uint32_t intr_state;
    
    if (vcpu->state != VCPU_STATE_RUNNABLE)
        return false;
    
    /* Check if interrupts are blocked */
    intr_state = vmcs_read32(VMCS_GUEST_INTERRUPTIBILITY_STATE);
    
    if (intr_state & (GUEST_INTR_STATE_STI | 
                      GUEST_INTR_STATE_MOV_SS |
                      GUEST_INTR_STATE_NMI))
        return false;
    
    return true;
}
