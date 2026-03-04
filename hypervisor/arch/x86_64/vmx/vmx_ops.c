/* ===========================================================================
 * QuantaVirt Hypervisor - Intel VMX Operations
 * File: hypervisor/arch/x86_64/vmx/vmx_ops.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VMX operations including VMLAUNCH/VMRESUME, event injection, and VM
 * execution control.
 *
 * This module handles:
 *   - VMLAUNCH/VMRESUME instruction execution wrappers
 *   - Exception and interrupt injection
 *   - VM execution loop
 *   - Test infrastructure for first guest execution
 *
 * Key differences from AMD SVM:
 *   - VMX uses VMLAUNCH for first entry, VMRESUME for subsequent entries
 *   - VMX uses VMCS (opaque structure) vs SVM's VMCB (documented layout)
 *   - VMX GPRs must be manually saved/restored around VM entry/exit
 *   - VMX requires VMREAD/VMWRITE for all VMCS field access
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3C: System Programming Guide, Part 3
 *            Chapter 26: VM Entries
 *            Chapter 27: VM Exits
 * ===========================================================================
 */

#include <boot/vmx.h>
#include <boot/cpu.h>
#include <boot/mm.h>
#include <boot/print.h>
#include <boot/string.h>

/* Aliases for raw VMX instruction wrappers */
#ifndef vmread
#define vmread(field) ({ uint64_t __val; vmx_vmread((field), &__val); __val; })
#endif
#ifndef vmwrite
#define vmwrite(field, val) vmx_vmwrite((field), (val))
#endif
#ifndef vmptrld
#define vmptrld(pa) vmx_vmptrld(pa)
#endif

/* ---- Constants used by this file but not in boot/vmx.h ---- */

/* Guest interruptibility state bits */
#ifndef GUEST_INTR_STATE_STI
#define GUEST_INTR_STATE_STI        (1U << 0)
#define GUEST_INTR_STATE_MOV_SS     (1U << 1)
#define GUEST_INTR_STATE_NMI        (1U << 3)
#endif

/* Interrupt injection info field bits */
#ifndef INTR_INFO_VALID
#define INTR_INFO_VALID             (1U << 31)
#define INTR_INFO_DELIVER_CODE      (1U << 11)
#endif

/* Interrupt types for injection (shifted into bits [10:8]) */
#ifndef INTR_TYPE_EXT_INT
#define INTR_TYPE_EXT_INT           0   /* External interrupt */
#define INTR_TYPE_NMI               2   /* NMI */
#define INTR_TYPE_HW_EXCEPTION      3   /* Hardware exception */
#endif

/* vCPU states */
#ifndef VCPU_STATE_RUNNING
#define VCPU_STATE_RUNNING          1
#define VCPU_STATE_HALTED           2
#define VCPU_STATE_ERROR            3
#define VCPU_STATE_STOPPED          4
#endif

/* VMCS field aliases (vmx_ops.c naming -> boot/vmx.h naming) */
#ifndef VMCS_VM_INSTRUCTION_ERROR
#define VMCS_VM_INSTRUCTION_ERROR   VMCS_VM_INSTR_ERROR
#endif

#ifndef VMCS_ENTRY_EXCEPTION_ERROR
#define VMCS_ENTRY_EXCEPTION_ERROR  VMCS_ENTRY_EXCEPTION_ERRCODE
#endif

/* CPU_BASED_MONITOR_TRAP maps to VMX_PROC_MONITOR_TRAP_FLAG (bit 27) */
#ifndef CPU_BASED_MONITOR_TRAP
#define CPU_BASED_MONITOR_TRAP      (1UL << 27)
#endif

/* VM-exit reason for HLT */
#ifndef EXIT_REASON_HLT
#define EXIT_REASON_HLT             12
#endif

/* ===========================================================================
 * External References
 * ===========================================================================
 */

/* From vmx_init.c */
extern const vmx_state_t *vmx_get_state(void);
extern const vmx_caps_t *vmx_get_caps(void);
extern bool vmx_is_enabled(void);

/* From vmexit.c - to be implemented */
extern int vmx_handle_exit(vmx_vcpu_t *vcpu);

/* ===========================================================================
 * VM Entry Error Codes
 * ===========================================================================
 */

/* VM instruction error numbers (stored in VMCS on error) */
static const char *vmx_error_strings[] = {
    [0]  = "No error",
    [1]  = "VMCALL in VMX root",
    [2]  = "VMCLEAR with invalid PA",
    [3]  = "VMCLEAR with VMXON pointer",
    [4]  = "VMLAUNCH with non-clear VMCS",
    [5]  = "VMRESUME with non-launched VMCS",
    [6]  = "VMRESUME after VMXOFF",
    [7]  = "VM entry with invalid control fields",
    [8]  = "VM entry with invalid host state",
    [9]  = "VMPTRLD with invalid PA",
    [10] = "VMPTRLD with VMXON pointer",
    [11] = "VMPTRLD with incorrect revision ID",
    [12] = "VMREAD/VMWRITE from/to unsupported component",
    [13] = "VMWRITE to read-only component",
    [14] = "Reserved",
    [15] = "VMXON in VMX root operation",
    [16] = "VM entry with invalid executive-VMCS pointer",
    [17] = "VM entry with non-launched executive VMCS",
    [18] = "VM entry with executive-VMCS not VMXON pointer",
    [19] = "VMCALL with non-clear VMCS",
    [20] = "VMCALL with invalid VM-exit control fields",
    [21] = "Reserved",
    [22] = "VMCALL with incorrect MSEG revision ID",
    [23] = "VMXOFF under dual-monitor treatment",
    [24] = "VMCALL with invalid SMM-monitor features",
    [25] = "VM entry with invalid VM-execution control in executive VMCS",
    [26] = "VM entry with events blocked by MOV SS",
    [27] = "Reserved",
    [28] = "Invalid operand to INVEPT/INVVPID",
};

#define VMX_ERROR_MAX (sizeof(vmx_error_strings) / sizeof(vmx_error_strings[0]))

/**
 * Get human-readable VM instruction error string
 */
const char *vmx_error_string(uint32_t error)
{
    if (error < VMX_ERROR_MAX && vmx_error_strings[error]) {
        return vmx_error_strings[error];
    }
    return "Unknown error";
}

/* ===========================================================================
 * VM Entry/Exit Assembly Wrappers
 * ===========================================================================
 * These inline functions wrap VMX instructions with GPR save/restore.
 *
 * Unlike SVM where VMRUN handles RAX automatically, VMX requires manual
 * handling of all GPRs except RSP/RIP (which are in VMCS).
 * ===========================================================================
 */

/**
 * Execute VMLAUNCH with GPR save/restore
 *
 * VMLAUNCH is used for the first VM entry after loading a VMCS.
 * After VMLAUNCH succeeds, subsequent entries use VMRESUME.
 *
 * @param vcpu      Pointer to vCPU structure with GPR storage
 * @return          0 on successful VM entry, -1 on failure
 */
static inline int vmx_vmlaunch_asm(vmx_vcpu_t *vcpu)
{
    int result;
    uint64_t *gprs = (uint64_t *)&vcpu->rax;
    
    __asm__ __volatile__ (
        /* Save host callee-saved registers */
        "push %%rbx\n\t"
        "push %%rbp\n\t"
        "push %%r12\n\t"
        "push %%r13\n\t"
        "push %%r14\n\t"
        "push %%r15\n\t"
        
        /* Save vcpu pointer for after VM exit */
        "push %[vcpu]\n\t"
        
        /* Load guest GPRs from vcpu->gprs */
        "mov %[gprs], %%r15\n\t"       /* r15 = &gprs[0] temporarily */
        "mov 0(%%r15), %%rax\n\t"      /* RAX */
        "mov 8(%%r15), %%rbx\n\t"      /* RBX */
        "mov 16(%%r15), %%rcx\n\t"     /* RCX */
        "mov 24(%%r15), %%rdx\n\t"     /* RDX */
        "mov 32(%%r15), %%rsi\n\t"     /* RSI */
        "mov 40(%%r15), %%rdi\n\t"     /* RDI */
        "mov 48(%%r15), %%rbp\n\t"     /* RBP */
        /* Skip RSP (index 7) - managed by VMCS */
        "mov 64(%%r15), %%r8\n\t"      /* R8 */
        "mov 72(%%r15), %%r9\n\t"      /* R9 */
        "mov 80(%%r15), %%r10\n\t"     /* R10 */
        "mov 88(%%r15), %%r11\n\t"     /* R11 */
        "mov 96(%%r15), %%r12\n\t"     /* R12 */
        "mov 104(%%r15), %%r13\n\t"    /* R13 */
        "mov 112(%%r15), %%r14\n\t"    /* R14 */
        "mov 120(%%r15), %%r15\n\t"    /* R15 - load last! */
        
        /* Execute VMLAUNCH */
        "vmlaunch\n\t"
        
        /*
         * If we get here, VMLAUNCH failed (should have jumped to guest)
         * CF=1: VM entry failed with invalid VMCS fields
         * ZF=1: VM entry failed, error stored in VM-instruction error field
         */
        "jbe vmlaunch_failed_%=\n\t"
        
        /* Should not reach here - VM entry succeeded, will return via vmexit */
        "mov $0, %[result]\n\t"
        "jmp vmlaunch_done_%=\n\t"
        
    "vmlaunch_failed_%=:\n\t"
        "mov $-1, %[result]\n\t"
        
    "vmlaunch_done_%=:\n\t"
        /* Restore vcpu pointer */
        "pop %%r15\n\t"
        
        /* Restore host callee-saved registers */
        "pop %%r15\n\t"
        "pop %%r14\n\t"
        "pop %%r13\n\t"
        "pop %%r12\n\t"
        "pop %%rbp\n\t"
        "pop %%rbx\n\t"
        
        : [result] "=r" (result)
        : [vcpu] "r" (vcpu), [gprs] "r" (gprs)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
          "memory", "cc"
    );
    
    return result;
}

/**
 * Execute VMRESUME with GPR save/restore
 *
 * VMRESUME is used for VM entries after the initial VMLAUNCH.
 * It requires the VMCS to be in "launched" state.
 *
 * @param vcpu      Pointer to vCPU structure with GPR storage
 * @return          0 on successful VM entry, -1 on failure
 */
static inline int vmx_vmresume_asm(vmx_vcpu_t *vcpu)
{
    int result;
    uint64_t *gprs = (uint64_t *)&vcpu->rax;
    
    __asm__ __volatile__ (
        /* Save host callee-saved registers */
        "push %%rbx\n\t"
        "push %%rbp\n\t"
        "push %%r12\n\t"
        "push %%r13\n\t"
        "push %%r14\n\t"
        "push %%r15\n\t"
        
        /* Save vcpu pointer for after VM exit */
        "push %[vcpu]\n\t"
        
        /* Load guest GPRs from vcpu->gprs */
        "mov %[gprs], %%r15\n\t"       /* r15 = &gprs[0] temporarily */
        "mov 0(%%r15), %%rax\n\t"      /* RAX */
        "mov 8(%%r15), %%rbx\n\t"      /* RBX */
        "mov 16(%%r15), %%rcx\n\t"     /* RCX */
        "mov 24(%%r15), %%rdx\n\t"     /* RDX */
        "mov 32(%%r15), %%rsi\n\t"     /* RSI */
        "mov 40(%%r15), %%rdi\n\t"     /* RDI */
        "mov 48(%%r15), %%rbp\n\t"     /* RBP */
        /* Skip RSP (index 7) - managed by VMCS */
        "mov 64(%%r15), %%r8\n\t"      /* R8 */
        "mov 72(%%r15), %%r9\n\t"      /* R9 */
        "mov 80(%%r15), %%r10\n\t"     /* R10 */
        "mov 88(%%r15), %%r11\n\t"     /* R11 */
        "mov 96(%%r15), %%r12\n\t"     /* R12 */
        "mov 104(%%r15), %%r13\n\t"    /* R13 */
        "mov 112(%%r15), %%r14\n\t"    /* R14 */
        "mov 120(%%r15), %%r15\n\t"    /* R15 - load last! */
        
        /* Execute VMRESUME */
        "vmresume\n\t"
        
        /* If we get here, VMRESUME failed */
        "jbe vmresume_failed_%=\n\t"
        
        "mov $0, %[result]\n\t"
        "jmp vmresume_done_%=\n\t"
        
    "vmresume_failed_%=:\n\t"
        "mov $-1, %[result]\n\t"
        
    "vmresume_done_%=:\n\t"
        /* Restore vcpu pointer */
        "pop %%r15\n\t"
        
        /* Restore host callee-saved registers */
        "pop %%r15\n\t"
        "pop %%r14\n\t"
        "pop %%r13\n\t"
        "pop %%r12\n\t"
        "pop %%rbp\n\t"
        "pop %%rbx\n\t"
        
        : [result] "=r" (result)
        : [vcpu] "r" (vcpu), [gprs] "r" (gprs)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
          "memory", "cc"
    );
    
    return result;
}

/**
 * VM exit handler stub - saves guest GPRs and calls C handler
 *
 * This is called when a VM exit occurs. It saves the guest GPR state
 * before transferring to the main exit handler.
 */
static void vmx_vmexit_stub(vmx_vcpu_t *vcpu)
{
    uint64_t *gprs = (uint64_t *)&vcpu->rax;
    
    /*
     * Save guest GPRs to vcpu structure.
     * Note: This is simplified - in practice, this would be done
     * directly in assembly as the first instructions after VM exit
     * to capture the exact guest state.
     */
    __asm__ __volatile__ (
        "mov %%rax, 0(%[gprs])\n\t"
        "mov %%rbx, 8(%[gprs])\n\t"
        "mov %%rcx, 16(%[gprs])\n\t"
        "mov %%rdx, 24(%[gprs])\n\t"
        "mov %%rsi, 32(%[gprs])\n\t"
        "mov %%rdi, 40(%[gprs])\n\t"
        "mov %%rbp, 48(%[gprs])\n\t"
        /* RSP from VMCS */
        "mov %%r8, 64(%[gprs])\n\t"
        "mov %%r9, 72(%[gprs])\n\t"
        "mov %%r10, 80(%[gprs])\n\t"
        "mov %%r11, 88(%[gprs])\n\t"
        "mov %%r12, 96(%[gprs])\n\t"
        "mov %%r13, 104(%[gprs])\n\t"
        "mov %%r14, 112(%[gprs])\n\t"
        "mov %%r15, 120(%[gprs])\n\t"
        :
        : [gprs] "r" (gprs)
        : "memory"
    );
    
    /* Read guest RSP from VMCS (RSP is managed by VMCS, not in GPR array) */
    /* Note: Guest RSP is stored in VMCS, no local GPR slot needed */
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

/**
 * Inject an interrupt into the guest
 *
 * Uses the VM-entry interruption-information field to inject an external
 * interrupt that will be delivered to the guest on next VM entry.
 *
 * @param vcpu      Pointer to vCPU structure
 * @param vector    Interrupt vector (0-255)
 * @return          0 on success, -1 on error
 */
int vmx_inject_interrupt(vmx_vcpu_t *vcpu, uint8_t vector)
{
    uint32_t interruptibility;
    uint32_t intr_info;
    
    if (!vcpu) {
        return -1;
    }
    
    /* Check if guest is interruptible */
    interruptibility = (uint32_t)vmread(VMCS_GUEST_INTERRUPTIBILITY);
    if (interruptibility & (GUEST_INTR_STATE_STI | GUEST_INTR_STATE_MOV_SS)) {
        /* Guest is blocking interrupts (STI shadow or MOV SS shadow) */
        return -1;
    }
    
    /* Check if RFLAGS.IF is set */
    uint64_t rflags = vmread(VMCS_GUEST_RFLAGS);
    if (!(rflags & (1 << 9))) {
        /* Interrupts disabled in guest */
        return -1;
    }
    
    /* Build interrupt information field */
    intr_info = vector |
                (INTR_TYPE_EXT_INT << 8) |  /* External interrupt */
                INTR_INFO_VALID;             /* Valid */
    
    /* Write to VM-entry interruption-information field */
    vmwrite(VMCS_ENTRY_INTR_INFO, intr_info);
    
    vcpu->stats.interrupts_injected++;
    
    return 0;
}

/**
 * Inject an exception into the guest
 *
 * @param vcpu          Pointer to vCPU structure
 * @param vector        Exception vector (0-31)
 * @param error_code    Error code (for exceptions that have one)
 * @param has_error     true if exception delivers an error code
 * @return              0 on success, -1 on error
 */
int vmx_inject_exception(vmx_vcpu_t *vcpu, uint8_t vector,
                          uint32_t error_code, bool has_error)
{
    uint32_t intr_info;
    
    if (!vcpu || vector > 31) {
        return -1;
    }
    
    /* Build exception information field */
    intr_info = vector |
                (INTR_TYPE_HW_EXCEPTION << 8) |  /* Hardware exception */
                INTR_INFO_VALID;                  /* Valid */
    
    if (has_error) {
        intr_info |= INTR_INFO_DELIVER_CODE;
        vmwrite(VMCS_ENTRY_EXCEPTION_ERROR, error_code);
    }
    
    /* Write to VM-entry interruption-information field */
    vmwrite(VMCS_ENTRY_INTR_INFO, intr_info);
    
    return 0;
}

/**
 * Inject a #GP (General Protection Fault) into the guest
 */
int vmx_inject_gp(vmx_vcpu_t *vcpu, uint32_t error_code)
{
    return vmx_inject_exception(vcpu, 13, error_code, true);
}

/**
 * Inject a #UD (Undefined Opcode) into the guest
 */
int vmx_inject_ud(vmx_vcpu_t *vcpu)
{
    return vmx_inject_exception(vcpu, 6, 0, false);
}

/**
 * Inject an NMI into the guest
 */
int vmx_inject_nmi(vmx_vcpu_t *vcpu)
{
    uint32_t intr_info;
    
    if (!vcpu) {
        return -1;
    }
    
    /* Check if NMI blocking is active */
    uint32_t interruptibility = (uint32_t)vmread(VMCS_GUEST_INTERRUPTIBILITY);
    if (interruptibility & GUEST_INTR_STATE_NMI) {
        return -1;
    }
    
    /* Build NMI injection info */
    intr_info = 2 |                          /* NMI vector */
                (INTR_TYPE_NMI << 8) |       /* NMI type */
                INTR_INFO_VALID;              /* Valid */
    
    vmwrite(VMCS_ENTRY_INTR_INFO, intr_info);
    
    return 0;
}

/* ===========================================================================
 * VM Execution Control
 * ===========================================================================
 */

/**
 * Run a vCPU
 *
 * Main execution loop for a vCPU. Handles VMLAUNCH/VMRESUME and
 * processes VM exits until the guest is halted or an error occurs.
 *
 * @param vcpu      Pointer to vCPU to run
 * @return          Exit code (0 = clean shutdown, negative = error)
 */
int vmx_vcpu_run(vmx_vcpu_t *vcpu)
{
    int result;
    uint32_t vm_error;
    
    if (!vcpu) {
        serial_print("[VMX] vcpu_run: NULL vcpu\n");
        return -1;
    }
    
    if (!vmx_is_enabled()) {
        serial_print("[VMX] vcpu_run: VMX not enabled\n");
        return -1;
    }
    
    /* Make this VMCS current */
    if (vmptrld(vcpu->vmcs_pa) != 0) {
        serial_print("[VMX] vcpu_run: VMPTRLD failed\n");
        return -1;
    }
    
    serial_print("[VMX] Starting vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print("\n");
    
    vcpu->state = VCPU_STATE_RUNNING;
    
    /* VM execution loop */
    while (vcpu->state == VCPU_STATE_RUNNING) {
        /* Attempt VM entry */
        if (!vcpu->launched) {
            /* First entry - use VMLAUNCH */
            serial_print("[VMX] Executing VMLAUNCH...\n");
            result = vmx_vmlaunch_asm(vcpu);
            
            if (result == 0) {
                vcpu->launched = true;
            }
        } else {
            /* Subsequent entries - use VMRESUME */
            result = vmx_vmresume_asm(vcpu);
        }
        
        /* Check for VM entry failure */
        if (result < 0) {
            vm_error = (uint32_t)vmread(VMCS_VM_INSTRUCTION_ERROR);
            serial_print("[VMX] VM entry failed! Error: ");
            serial_print_hex(vm_error);
            serial_print(" (");
            serial_print(vmx_error_string(vm_error));
            serial_print(")\n");
            vcpu->state = VCPU_STATE_ERROR;
            return -1;
        }
        
        /* Save guest state after VM exit */
        vmx_vmexit_stub(vcpu);
        
        /* Read exit information from VMCS */
        vcpu->last_exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
        vcpu->last_exit_qual = vmread(VMCS_EXIT_QUALIFICATION);
        
        vcpu->stats.exits++;
        
        /* Handle the VM exit */
        result = vmx_handle_exit(vcpu);
        
        if (result < 0) {
            /* Fatal error in exit handler */
            serial_print("[VMX] Fatal error in exit handler\n");
            vcpu->state = VCPU_STATE_ERROR;
            return -1;
        }
        
        if (result == 1) {
            /* Guest requested halt */
            vcpu->state = VCPU_STATE_HALTED;
        }
    }
    
    serial_print("[VMX] vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print(" stopped. Total exits: ");
    serial_print_hex(vcpu->stats.exits);
    serial_print("\n");
    
    return 0;
}

/**
 * Single-step a vCPU (execute one instruction)
 *
 * Useful for debugging. Sets the monitor trap flag to exit after
 * one guest instruction.
 *
 * @param vcpu      Pointer to vCPU
 * @return          0 on success, -1 on error
 */
int vmx_vcpu_step(vmx_vcpu_t *vcpu)
{
    uint32_t proc_ctls;
    
    if (!vcpu) {
        return -1;
    }
    
    /* Make this VMCS current */
    if (vmptrld(vcpu->vmcs_pa) != 0) {
        return -1;
    }
    
    /* Set monitor trap flag for single-stepping */
    proc_ctls = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
    proc_ctls |= CPU_BASED_MONITOR_TRAP;
    vmwrite(VMCS_PROC_BASED_CTLS, proc_ctls);
    
    /* Run one iteration */
    vcpu->state = VCPU_STATE_RUNNING;
    
    if (!vcpu->launched) {
        if (vmx_vmlaunch_asm(vcpu) == 0) {
            vcpu->launched = true;
        } else {
            return -1;
        }
    } else {
        if (vmx_vmresume_asm(vcpu) != 0) {
            return -1;
        }
    }
    
    /* Save state and handle exit */
    vmx_vmexit_stub(vcpu);
    vcpu->last_exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
    vcpu->last_exit_qual = vmread(VMCS_EXIT_QUALIFICATION);
    vcpu->stats.exits++;
    
    /* Clear monitor trap flag */
    proc_ctls = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
    proc_ctls &= ~CPU_BASED_MONITOR_TRAP;
    vmwrite(VMCS_PROC_BASED_CTLS, proc_ctls);
    
    vcpu->state = VCPU_STATE_STOPPED;
    
    return vmx_handle_exit(vcpu);
}

/* ===========================================================================
 * Test Infrastructure
 * ===========================================================================
 */

/**
 * Simple test guest code that executes HLT
 *
 * This minimal guest simply halts immediately, causing a VM exit.
 * Used to verify basic VMX operation.
 */
static uint8_t __attribute__((aligned(4096))) test_guest_code[] = {
    /* 
     * Minimal real-mode guest:
     *   cli          ; Disable interrupts
     *   hlt          ; Halt (causes VM exit)
     */
    0xFA,           /* CLI */
    0xF4,           /* HLT */
};

/**
 * Run VMX test
 *
 * Creates a minimal guest that executes HLT to verify VMX functionality.
 *
 * @return  0 on success, -1 on failure
 */
int vmx_run_test(void)
{
    vmx_vcpu_t *vcpu = NULL;
    void *guest_mem = NULL;
    uint64_t guest_mem_pa;
    int result = -1;
    
    serial_print("\n[VMX TEST] ========================================\n");
    serial_print("[VMX TEST] Running minimal guest test\n");
    serial_print("[VMX TEST] ========================================\n");
    
    if (!vmx_is_enabled()) {
        serial_print("[VMX TEST] VMX not enabled!\n");
        return -1;
    }
    
    /* Allocate guest memory (1 page for code) */
    guest_mem = mm_alloc_page();
    if (!guest_mem) {
        serial_print("[VMX TEST] Failed to allocate guest memory\n");
        goto cleanup;
    }
    guest_mem_pa = virt_to_phys(guest_mem);
    
    /* Copy test code to guest memory at 0x7C00 offset */
    memset(guest_mem, 0, 4096);
    memcpy((uint8_t *)guest_mem + 0x0C00, test_guest_code, sizeof(test_guest_code));
    
    serial_print("[VMX TEST] Guest memory at PA: ");
    serial_print_hex(guest_mem_pa);
    serial_print("\n");
    
    /* Create vCPU */
    vcpu = vmx_vcpu_create();
    if (!vcpu) {
        serial_print("[VMX TEST] Failed to create vCPU\n");
        goto cleanup;
    }
    
    serial_print("[VMX TEST] vCPU created, ID: ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print("\n");
    
    /* Initialize VMCS for real mode */
    if (vmx_vmcs_init(vcpu) != 0) {
        serial_print("[VMX TEST] Failed to initialize VMCS\n");
        goto cleanup;
    }
    
    /* Make VMCS current */
    if (vmptrld(vcpu->vmcs_pa) != 0) {
        serial_print("[VMX TEST] VMPTRLD failed\n");
        goto cleanup;
    }
    
    /*
     * Configure guest to start at 0x7C00 (like BIOS boot)
     * In real mode: CS.base=0, RIP=0x7C00
     * Physical address = CS.base + RIP = 0x7C00
     *
     * However, we need to map guest physical 0x7C00 to our allocated page.
     * For this simple test without EPT, we'll set up identity mapping
     * or use unrestricted guest mode with direct mapping.
     *
     * For now, we'll set the guest RIP to point directly to where
     * we copied the code in physical memory.
     */
    
    /* Set guest CS:IP to start of our test code */
    /* CS.base = guest_mem_pa, CS.selector = 0, RIP = 0x0C00 */
    vmwrite(VMCS_GUEST_CS_BASE, guest_mem_pa);
    vmwrite(VMCS_GUEST_CS_SELECTOR, 0);
    vmwrite(VMCS_GUEST_RIP, 0x0C00);
    
    /* Set up minimal stack */
    vmwrite(VMCS_GUEST_SS_BASE, guest_mem_pa);
    vmwrite(VMCS_GUEST_SS_SELECTOR, 0);
    vmwrite(VMCS_GUEST_RSP, 0x0BFF);  /* Stack below code */
    
    /* Set other segment bases for real mode */
    vmwrite(VMCS_GUEST_DS_BASE, 0);
    vmwrite(VMCS_GUEST_ES_BASE, 0);
    vmwrite(VMCS_GUEST_FS_BASE, 0);
    vmwrite(VMCS_GUEST_GS_BASE, 0);
    
    serial_print("[VMX TEST] Guest configured:\n");
    serial_print("[VMX TEST]   CS:IP = ");
    serial_print_hex((uint32_t)vmread(VMCS_GUEST_CS_BASE));
    serial_print(":");
    serial_print_hex((uint32_t)vmread(VMCS_GUEST_RIP));
    serial_print("\n");
    serial_print("[VMX TEST]   SS:SP = ");
    serial_print_hex((uint32_t)vmread(VMCS_GUEST_SS_BASE));
    serial_print(":");
    serial_print_hex((uint32_t)vmread(VMCS_GUEST_RSP));
    serial_print("\n");
    
    /* Dump VMCS before launch */
    vmx_dump_vmcs(vcpu);
    
    /* Run the guest */
    serial_print("[VMX TEST] Launching guest...\n");
    
    /* Single entry for test */
    vcpu->state = VCPU_STATE_RUNNING;
    
    int entry_result = vmx_vmlaunch_asm(vcpu);
    
    if (entry_result < 0) {
        uint32_t vm_error = (uint32_t)vmread(VMCS_VM_INSTRUCTION_ERROR);
        serial_print("[VMX TEST] VMLAUNCH failed! Error: ");
        serial_print_hex(vm_error);
        serial_print(" (");
        serial_print(vmx_error_string(vm_error));
        serial_print(")\n");
        
        /* Dump VMCS for debugging */
        vmx_dump_vmcs(vcpu);
        goto cleanup;
    }
    
    vcpu->launched = true;
    
    /* Save guest state after exit */
    vmx_vmexit_stub(vcpu);
    
    /* Read exit information */
    uint32_t exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
    uint64_t exit_qual = vmread(VMCS_EXIT_QUALIFICATION);
    uint64_t guest_rip = vmread(VMCS_GUEST_RIP);
    
    serial_print("[VMX TEST] VM Exit occurred!\n");
    serial_print("[VMX TEST]   Exit reason: ");
    serial_print_hex(exit_reason & 0xFFFF);
    serial_print(" (");
    serial_print(vmx_exit_reason_name(exit_reason & 0xFFFF));
    serial_print(")\n");
    serial_print("[VMX TEST]   Exit qualification: ");
    serial_print_hex(exit_qual);
    serial_print("\n");
    serial_print("[VMX TEST]   Guest RIP at exit: ");
    serial_print_hex(guest_rip);
    serial_print("\n");
    
    /* Check if we got the expected HLT exit */
    if ((exit_reason & 0xFFFF) == EXIT_REASON_HLT) {
        serial_print("[VMX TEST] SUCCESS! Guest executed HLT as expected.\n");
        result = 0;
    } else {
        serial_print("[VMX TEST] Unexpected exit reason.\n");
        result = -1;
    }
    
cleanup:
    if (vcpu) {
        vmx_vcpu_destroy(vcpu);
    }
    if (guest_mem) {
        mm_free_page(guest_mem);
    }
    
    serial_print("[VMX TEST] ========================================\n");
    serial_print("[VMX TEST] Test ");
    serial_print(result == 0 ? "PASSED" : "FAILED");
    serial_print("\n");
    serial_print("[VMX TEST] ========================================\n\n");
    
    return result;
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get exit reason name string
 */
const char *vmx_exit_reason_name(uint32_t reason)
{
    static const char *names[] = {
        [0]  = "EXCEPTION_NMI",
        [1]  = "EXTERNAL_INT",
        [2]  = "TRIPLE_FAULT",
        [3]  = "INIT",
        [4]  = "SIPI",
        [5]  = "IO_SMI",
        [6]  = "OTHER_SMI",
        [7]  = "INTERRUPT_WINDOW",
        [8]  = "NMI_WINDOW",
        [9]  = "TASK_SWITCH",
        [10] = "CPUID",
        [11] = "GETSEC",
        [12] = "HLT",
        [13] = "INVD",
        [14] = "INVLPG",
        [15] = "RDPMC",
        [16] = "RDTSC",
        [17] = "RSM",
        [18] = "VMCALL",
        [19] = "VMCLEAR",
        [20] = "VMLAUNCH",
        [21] = "VMPTRLD",
        [22] = "VMPTRST",
        [23] = "VMREAD",
        [24] = "VMRESUME",
        [25] = "VMWRITE",
        [26] = "VMXOFF",
        [27] = "VMXON",
        [28] = "CR_ACCESS",
        [29] = "DR_ACCESS",
        [30] = "IO_INSTRUCTION",
        [31] = "RDMSR",
        [32] = "WRMSR",
        [33] = "ENTRY_FAIL_GUEST",
        [34] = "ENTRY_FAIL_MSR",
        [36] = "MWAIT",
        [37] = "MTF",
        [39] = "MONITOR",
        [40] = "PAUSE",
        [41] = "ENTRY_FAIL_MC",
        [43] = "TPR_BELOW",
        [44] = "APIC_ACCESS",
        [45] = "VIRTUALIZED_EOI",
        [46] = "GDTR_IDTR",
        [47] = "LDTR_TR",
        [48] = "EPT_VIOLATION",
        [49] = "EPT_MISCONFIG",
        [50] = "INVEPT",
        [51] = "RDTSCP",
        [52] = "PREEMPTION_TIMER",
        [53] = "INVVPID",
        [54] = "WBINVD",
        [55] = "XSETBV",
        [56] = "APIC_WRITE",
        [57] = "RDRAND",
        [58] = "INVPCID",
        [59] = "VMFUNC",
        [60] = "ENCLS",
        [61] = "RDSEED",
        [62] = "PML_FULL",
        [63] = "XSAVES",
        [64] = "XRSTORS",
        [67] = "UMWAIT",
        [68] = "TPAUSE",
    };
    
    if (reason < sizeof(names)/sizeof(names[0]) && names[reason]) {
        return names[reason];
    }
    return "UNKNOWN";
}
