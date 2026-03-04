/* ===========================================================================
 * QuantaVirt Hypervisor - SVM Operations
 * File: hypervisor/arch/x86_64/svm/svm_ops.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SVM operations including VMRUN, event injection, and VM execution control.
 *
 * This module handles:
 *   - VMRUN instruction execution wrapper
 *   - Exception and interrupt injection
 *   - VM execution loop
 *   - Test infrastructure for first guest execution
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Chapter 15
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/svm.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>
#include <boot/cpu.h>
#include "vmcb.h"

/* ===========================================================================
 * External References
 * ===========================================================================
 * Note: svm_get_state, svm_is_enabled, svm_handle_exit, and
 * svm_exit_code_name are already declared in <boot/svm.h> (included above).
 * No redundant extern declarations needed here.
 */

/* ===========================================================================
 * SVM Instructions (Inline Assembly)
 * ===========================================================================
 * These inline functions wrap the SVM-specific instructions.
 * In a full implementation, these would be in a separate assembly file.
 * ===========================================================================
 */

/**
 * Execute VMRUN instruction
 *
 * VMRUN takes the physical address of the VMCB in RAX and transfers
 * control to the guest. On #VMEXIT, control returns to the instruction
 * following VMRUN.
 *
 * @param vmcb_pa   Physical address of VMCB
 * @param gprs      Pointer to guest GPR structure for save/restore
 */
static inline void svm_vmrun_asm(uint64_t vmcb_pa, uint64_t *rbx, uint64_t *rcx,
                                  uint64_t *rdx, uint64_t *rsi, uint64_t *rdi,
                                  uint64_t *rbp, uint64_t *r8, uint64_t *r9,
                                  uint64_t *r10, uint64_t *r11, uint64_t *r12,
                                  uint64_t *r13, uint64_t *r14, uint64_t *r15)
{
    /*
     * VMRUN sequence:
     * 1. Load VMCB PA into RAX
     * 2. Load guest GPRs from memory (RBX-R15)
     * 3. Execute VMRUN
     * 4. On #VMEXIT: save guest GPRs back to memory
     * 5. Return to C code
     *
     * Note: RAX is saved/restored by VMRUN itself in the VMCB state area.
     * The hypervisor must save/restore RBX-R15 manually.
     */
    __asm__ __volatile__ (
        /* Save host GPRs that we'll clobber */
        "push %%rbx\n\t"
        "push %%rcx\n\t"
        "push %%rdx\n\t"
        "push %%rsi\n\t"
        "push %%rdi\n\t"
        "push %%rbp\n\t"
        "push %%r8\n\t"
        "push %%r9\n\t"
        "push %%r10\n\t"
        "push %%r11\n\t"
        "push %%r12\n\t"
        "push %%r13\n\t"
        "push %%r14\n\t"
        "push %%r15\n\t"

        /* Save pointers to guest GPR storage on stack */
        "push %[r15_ptr]\n\t"
        "push %[r14_ptr]\n\t"
        "push %[r13_ptr]\n\t"
        "push %[r12_ptr]\n\t"
        "push %[r11_ptr]\n\t"
        "push %[r10_ptr]\n\t"
        "push %[r9_ptr]\n\t"
        "push %[r8_ptr]\n\t"
        "push %[rbp_ptr]\n\t"
        "push %[rdi_ptr]\n\t"
        "push %[rsi_ptr]\n\t"
        "push %[rdx_ptr]\n\t"
        "push %[rcx_ptr]\n\t"
        "push %[rbx_ptr]\n\t"
        "push %[vmcb_pa]\n\t"

        /* Load guest GPRs */
        "mov %[rbx_ptr], %%rax\n\t"
        "mov (%%rax), %%rbx\n\t"
        "mov %[rcx_ptr], %%rax\n\t"
        "mov (%%rax), %%rcx\n\t"
        "mov %[rdx_ptr], %%rax\n\t"
        "mov (%%rax), %%rdx\n\t"
        "mov %[rsi_ptr], %%rax\n\t"
        "mov (%%rax), %%rsi\n\t"
        "mov %[rdi_ptr], %%rax\n\t"
        "mov (%%rax), %%rdi\n\t"
        "mov %[rbp_ptr], %%rax\n\t"
        "mov (%%rax), %%rbp\n\t"
        "mov %[r8_ptr], %%rax\n\t"
        "mov (%%rax), %%r8\n\t"
        "mov %[r9_ptr], %%rax\n\t"
        "mov (%%rax), %%r9\n\t"
        "mov %[r10_ptr], %%rax\n\t"
        "mov (%%rax), %%r10\n\t"
        "mov %[r11_ptr], %%rax\n\t"
        "mov (%%rax), %%r11\n\t"
        "mov %[r12_ptr], %%rax\n\t"
        "mov (%%rax), %%r12\n\t"
        "mov %[r13_ptr], %%rax\n\t"
        "mov (%%rax), %%r13\n\t"
        "mov %[r14_ptr], %%rax\n\t"
        "mov (%%rax), %%r14\n\t"
        "mov %[r15_ptr], %%rax\n\t"
        "mov (%%rax), %%r15\n\t"

        /* Load VMCB PA into RAX */
        "mov %[vmcb_pa], %%rax\n\t"

        /* Execute VMRUN */
        "vmrun %%rax\n\t"

        /*
         * #VMEXIT happened, we're back in host mode.
         * RAX still contains VMCB PA (or may be clobbered).
         * Save guest GPRs back to memory.
         */

        /* Restore pointers from stack and save guest GPRs */
        "pop %%rax\n\t"         /* vmcb_pa - discard */
        "pop %%rax\n\t"         /* rbx_ptr */
        "mov %%rbx, (%%rax)\n\t"
        "pop %%rax\n\t"         /* rcx_ptr */
        "mov %%rcx, (%%rax)\n\t"
        "pop %%rax\n\t"         /* rdx_ptr */
        "mov %%rdx, (%%rax)\n\t"
        "pop %%rax\n\t"         /* rsi_ptr */
        "mov %%rsi, (%%rax)\n\t"
        "pop %%rax\n\t"         /* rdi_ptr */
        "mov %%rdi, (%%rax)\n\t"
        "pop %%rax\n\t"         /* rbp_ptr */
        "mov %%rbp, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r8_ptr */
        "mov %%r8, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r9_ptr */
        "mov %%r9, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r10_ptr */
        "mov %%r10, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r11_ptr */
        "mov %%r11, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r12_ptr */
        "mov %%r12, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r13_ptr */
        "mov %%r13, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r14_ptr */
        "mov %%r14, (%%rax)\n\t"
        "pop %%rax\n\t"         /* r15_ptr */
        "mov %%r15, (%%rax)\n\t"

        /* Restore host GPRs */
        "pop %%r15\n\t"
        "pop %%r14\n\t"
        "pop %%r13\n\t"
        "pop %%r12\n\t"
        "pop %%r11\n\t"
        "pop %%r10\n\t"
        "pop %%r9\n\t"
        "pop %%r8\n\t"
        "pop %%rbp\n\t"
        "pop %%rdi\n\t"
        "pop %%rsi\n\t"
        "pop %%rdx\n\t"
        "pop %%rcx\n\t"
        "pop %%rbx\n\t"
        :
        : [vmcb_pa] "m" (vmcb_pa),
          [rbx_ptr] "m" (rbx), [rcx_ptr] "m" (rcx), [rdx_ptr] "m" (rdx),
          [rsi_ptr] "m" (rsi), [rdi_ptr] "m" (rdi), [rbp_ptr] "m" (rbp),
          [r8_ptr] "m" (r8), [r9_ptr] "m" (r9), [r10_ptr] "m" (r10),
          [r11_ptr] "m" (r11), [r12_ptr] "m" (r12), [r13_ptr] "m" (r13),
          [r14_ptr] "m" (r14), [r15_ptr] "m" (r15)
        : "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "memory"
    );
}

/**
 * Execute VMSAVE instruction
 *
 * Saves additional host state to the memory area pointed to by the
 * physical address in RAX.
 *
 * @param pa    Physical address of save area
 */
void svm_vmsave(uint64_t pa)
{
    __asm__ __volatile__ (
        "vmsave %%rax"
        :
        : "a" (pa)
        : "memory"
    );
}

/**
 * Execute VMLOAD instruction
 *
 * Loads additional guest state from the memory area pointed to by
 * the physical address in RAX.
 *
 * @param pa    Physical address of state area
 */
void svm_vmload(uint64_t pa)
{
    __asm__ __volatile__ (
        "vmload %%rax"
        :
        : "a" (pa)
        : "memory"
    );
}

/**
 * Execute STGI instruction
 *
 * Sets the Global Interrupt Flag (GIF), allowing interrupts to be
 * delivered to the processor.
 */
void svm_stgi(void)
{
    __asm__ __volatile__ ("stgi" ::: "memory");
}

/**
 * Execute CLGI instruction
 *
 * Clears the Global Interrupt Flag (GIF), masking all external
 * interrupts and certain internal events.
 */
void svm_clgi(void)
{
    __asm__ __volatile__ ("clgi" ::: "memory");
}

/**
 * Execute INVLPGA instruction
 *
 * Invalidates the TLB entry for the given virtual address and ASID.
 *
 * @param addr  Virtual address to invalidate
 * @param asid  Address Space Identifier
 */
void svm_invlpga(uint64_t addr, uint32_t asid)
{
    __asm__ __volatile__ (
        "invlpga %%rax, %%ecx"
        :
        : "a" (addr), "c" (asid)
        : "memory"
    );
}

/* ===========================================================================
 * VMRUN Operations
 * ===========================================================================
 */

/**
 * Execute VMRUN to enter guest mode
 *
 * This is the main entry point for guest execution. It:
 * 1. Validates the vCPU state
 * 2. Clears GIF to prevent interrupts during transition
 * 3. Executes VMRUN with the VMCB
 * 4. Sets GIF to re-enable interrupts
 * 5. Returns the exit code from VMCB
 *
 * @param vcpu  vCPU to run
 * @return      Exit code from VMCB control area
 */
uint64_t svm_vmrun(svm_vcpu_t *vcpu)
{
    const svm_state_t *svm_state;
    vmcb_t *vmcb;

    /* Validate parameters */
    if (!vcpu || !vcpu->vmcb) {
        print_str("[SVM] Error: Invalid vCPU for VMRUN\n");
        return SVM_EXIT_INVALID;
    }

    /* Verify SVM is enabled */
    if (!svm_is_enabled()) {
        print_str("[SVM] Error: SVM not enabled\n");
        return SVM_EXIT_INVALID;
    }

    svm_state = svm_get_state();
    (void)svm_state;
    vmcb = vcpu->vmcb;

    /* Mark vCPU as running */
    vcpu->running = true;

    /*
     * Clear GIF to prevent interrupts during guest entry.
     * This is required for correct operation - without it,
     * an interrupt during VMRUN could cause issues.
     */
    svm_clgi();

    /*
     * Optional: Use VMLOAD to load additional guest state.
     * This loads FS, GS, TR, LDTR from the VMCB.
     * Commented out for minimal implementation.
     */
    /* svm_vmload(vcpu->vmcb_pa); */

    /*
     * Execute VMRUN
     * This transfers control to the guest. Execution continues
     * at the next instruction after #VMEXIT.
     */
    svm_vmrun_asm(vcpu->vmcb_pa,
                  &vcpu->rbx, &vcpu->rcx, &vcpu->rdx,
                  &vcpu->rsi, &vcpu->rdi, &vcpu->rbp,
                  &vcpu->r8, &vcpu->r9, &vcpu->r10,
                  &vcpu->r11, &vcpu->r12, &vcpu->r13,
                  &vcpu->r14, &vcpu->r15);

    /*
     * We're back from #VMEXIT.
     * Guest state is now in VMCB and vCPU GPR fields.
     */

    /*
     * Optional: Use VMSAVE to save additional host state.
     * Commented out for minimal implementation.
     */
    /* svm_vmsave(svm_state->host_save_pa); */

    /* Re-enable interrupts */
    svm_stgi();

    /* Update statistics */
    vcpu->running = false;
    vcpu->launched = true;
    vcpu->exit_count++;
    vcpu->last_exit_code = vmcb->control.exit_code;

    /* Update global statistics (would need atomic ops for SMP) */
    /* svm_state->vmrun_count++; */
    /* svm_state->vmexit_count++; */

    return vmcb->control.exit_code;
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

/**
 * Inject an exception into the guest
 *
 * Sets up the VMCB event_inj field to deliver an exception
 * when the guest next resumes. No error code is provided.
 *
 * @param vcpu      vCPU to inject into
 * @param vector    Exception vector (0-31)
 */
void svm_inject_exception(svm_vcpu_t *vcpu, uint8_t vector)
{
    vmcb_t *vmcb;

    if (!vcpu || !vcpu->vmcb || vector > 31) {
        return;
    }

    vmcb = vcpu->vmcb;

    /* Set up exception injection */
    vmcb->control.event_inj = (vector & SVM_EVTINJ_VEC_MASK) |
                              SVM_EVTINJ_TYPE_EXCP |
                              SVM_EVTINJ_VALID;

    vcpu->pending_event = true;

    print_str("[SVM] Injecting exception vector ");
    print_dec(vector);
    print_str("\n");
}

/**
 * Inject an exception with error code into the guest
 *
 * Some exceptions (DF, TS, NP, SS, GP, PF, AC) require an
 * error code to be pushed on the stack.
 *
 * @param vcpu          vCPU to inject into
 * @param vector        Exception vector (0-31)
 * @param error_code    Error code to push
 */
void svm_inject_exception_ec(svm_vcpu_t *vcpu, uint8_t vector, uint32_t error_code)
{
    vmcb_t *vmcb;

    if (!vcpu || !vcpu->vmcb || vector > 31) {
        return;
    }

    vmcb = vcpu->vmcb;

    /* Set up exception injection with error code */
    vmcb->control.event_inj = (vector & SVM_EVTINJ_VEC_MASK) |
                              SVM_EVTINJ_TYPE_EXCP |
                              SVM_EVTINJ_EV |
                              SVM_EVTINJ_VALID |
                              ((uint64_t)error_code << SVM_EVTINJ_ERRORCODE_SHIFT);

    vcpu->pending_event = true;

    print_str("[SVM] Injecting exception vector ");
    print_dec(vector);
    print_str(" with error code 0x");
    print_hex(error_code);
    print_str("\n");
}

/**
 * Inject an external interrupt into the guest
 *
 * Sets up the VMCB to deliver an external interrupt when
 * the guest next resumes (if interrupts are enabled).
 *
 * @param vcpu      vCPU to inject into
 * @param vector    Interrupt vector (32-255 typically)
 */
void svm_inject_interrupt(svm_vcpu_t *vcpu, uint8_t vector)
{
    vmcb_t *vmcb;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    vmcb = vcpu->vmcb;

    /* Set up interrupt injection */
    vmcb->control.event_inj = (vector & SVM_EVTINJ_VEC_MASK) |
                              SVM_EVTINJ_TYPE_INTR |
                              SVM_EVTINJ_VALID;

    vcpu->pending_event = true;

    print_str("[SVM] Injecting interrupt vector ");
    print_dec(vector);
    print_str("\n");
}

/* ===========================================================================
 * Test Infrastructure
 * ===========================================================================
 */

/**
 * Run a minimal SVM test
 *
 * Creates a simple guest that executes HLT and verifies that:
 * 1. vCPU creation works
 * 2. VMCB setup works
 * 3. VMRUN executes successfully
 * 4. Exit code is SVM_EXIT_HLT as expected
 *
 * This is the first proof-of-concept for SVM execution.
 *
 * @return  0 on success, negative on failure
 */
int svm_run_test(void)
{
    svm_vcpu_t *vcpu = NULL;
    uint8_t *guest_code = NULL;
    uint64_t guest_code_pa;
    uint64_t exit_code;
    int ret = 0;

    print_str("\n[SVM TEST] ====================================\n");
    print_str("[SVM TEST] Running minimal HLT guest test\n");
    print_str("[SVM TEST] ====================================\n\n");

    /* Verify SVM is available */
    if (!svm_is_enabled()) {
        print_str("[SVM TEST] Error: SVM not enabled\n");
        return -1;
    }

    /* Step 1: Create vCPU */
    print_str("[SVM TEST] Step 1: Creating vCPU...\n");
    vcpu = svm_vcpu_create();
    if (!vcpu) {
        print_str("[SVM TEST] Error: Failed to create vCPU\n");
        return -1;
    }

    /* Step 2: Initialize VMCB */
    print_str("[SVM TEST] Step 2: Initializing VMCB...\n");
    vmcb_init(vcpu);

    /* Step 3: Allocate guest code page */
    print_str("[SVM TEST] Step 3: Allocating guest code page...\n");
    guest_code = (uint8_t *)page_alloc_zero();
    if (!guest_code) {
        print_str("[SVM TEST] Error: Failed to allocate guest code page\n");
        ret = -1;
        goto cleanup;
    }
    guest_code_pa = (uint64_t)guest_code;  /* Identity mapped */

    /*
     * Step 4: Write guest code
     *
     * The guest will execute in 16-bit real mode starting at CS:IP
     * as set up by vmcb_setup_real_mode():
     *   CS = 0xF000, IP = 0x0000 -> linear 0xF0000
     *
     * For simplicity, we'll modify the VMCB to start at our code page
     * instead of the BIOS reset vector.
     *
     * Guest code:
     *   0xF4 = HLT instruction
     *
     * When executed, HLT will cause #VMEXIT with exit code 0x78.
     */
    print_str("[SVM TEST] Step 4: Writing guest code (HLT)...\n");
    guest_code[0] = 0xF4;  /* HLT */
    guest_code[1] = 0xEB;  /* JMP (infinite loop fallback) */
    guest_code[2] = 0xFE;  /* -2 (jump to self) */

    /* Modify VMCB to point to our code */
    print_str("[SVM TEST]   Guest code at PA: 0x");
    print_hex(guest_code_pa);
    print_str("\n");

    /* Set CS:IP to point to our code in real mode */
    vcpu->vmcb->state.cs.selector = 0x0000;
    vcpu->vmcb->state.cs.base = 0x00000;
    vcpu->vmcb->state.rip = guest_code_pa & 0xFFFF;  /* Low 16 bits as IP */

    /* If guest_code_pa > 0xFFFF, adjust CS base */
    if (guest_code_pa > 0xFFFF) {
        vcpu->vmcb->state.cs.base = guest_code_pa & 0xFFFF0000;
        vcpu->vmcb->state.rip = guest_code_pa & 0x0000FFFF;
    }

    /* Simpler approach: use 32-bit protected mode with flat addressing */
    print_str("[SVM TEST]   Setting up unrestricted guest mode...\n");

    /*
     * For testing, let's use a simpler approach:
     * Set up the guest in "big real mode" (real mode with expanded limits)
     * or just accept the 1MB addressing limitation for now.
     *
     * With identity mapping, we need the code to be in low memory.
     * Let's copy the code to low memory if it isn't already.
     */

    /* Actually, for a simple test, let's just set up the addresses correctly */
    if (guest_code_pa < 0x100000) {
        /* Code is in low memory, can use real mode directly */
        vcpu->vmcb->state.cs.selector = (uint16_t)((guest_code_pa >> 4) & 0xF000);
        vcpu->vmcb->state.cs.base = guest_code_pa & 0xFFFF0;
        vcpu->vmcb->state.rip = guest_code_pa & 0x000F;
    } else {
        /*
         * Code is above 1MB, can't address in pure real mode.
         * For this test, we'll use "unreal mode" setup where
         * the segment limit is extended.
         *
         * Actually, the simplest fix is to ensure HLT is intercepted
         * regardless of where the instruction is fetched from.
         * The VMCB is configured to intercept HLT already.
         *
         * Let's try using protected mode instead for the test.
         */
        print_str("[SVM TEST]   Code above 1MB, using protected mode setup\n");

        /* Enable protected mode */
        vcpu->vmcb->state.cr0 |= (1ULL << 0);  /* PE=1 */

        /* Set up 32-bit code segment */
        vcpu->vmcb->state.cs.selector = 0x08;
        vcpu->vmcb->state.cs.base = 0;
        vcpu->vmcb->state.cs.limit = 0xFFFFFFFF;
        vcpu->vmcb->state.cs.attrib = 0x00CF9B00 >> 8;  /* 32-bit code, Present, DPL=0 */

        /* Set up 32-bit data segment */
        vcpu->vmcb->state.ds.selector = 0x10;
        vcpu->vmcb->state.ds.base = 0;
        vcpu->vmcb->state.ds.limit = 0xFFFFFFFF;
        vcpu->vmcb->state.ds.attrib = 0x00CF9300 >> 8;  /* 32-bit data, Present, DPL=0 */
        vcpu->vmcb->state.es = vcpu->vmcb->state.ds;
        vcpu->vmcb->state.ss = vcpu->vmcb->state.ds;

        /* Set RIP to guest code address */
        vcpu->vmcb->state.rip = guest_code_pa;
    }

    print_str("[SVM TEST]   CS:RIP = 0x");
    print_hex(vcpu->vmcb->state.cs.selector);
    print_str(":0x");
    print_hex(vcpu->vmcb->state.rip);
    print_str("\n");

    /* Step 5: Dump VMCB for debugging */
    print_str("[SVM TEST] Step 5: VMCB state before VMRUN:\n");
    vmcb_dump(vcpu);

    /* Step 6: Execute VMRUN */
    print_str("[SVM TEST] Step 6: Executing VMRUN...\n");
    print_str("[SVM TEST]   (Entering guest mode)\n");

    exit_code = svm_vmrun(vcpu);

    print_str("[SVM TEST]   (Returned from guest mode)\n");
    print_str("[SVM TEST]   Exit code: 0x");
    print_hex(exit_code);
    print_str(" (");
    print_str(svm_exit_code_name(exit_code));
    print_str(")\n");

    /* Step 7: Verify result */
    print_str("[SVM TEST] Step 7: Verifying result...\n");
    if (exit_code == SVM_EXIT_HLT) {
        print_str("[SVM TEST] *** SUCCESS: Guest executed HLT as expected! ***\n");
        ret = 0;
    } else if (exit_code == SVM_EXIT_INVALID) {
        print_str("[SVM TEST] *** FAILED: Invalid VMCB ***\n");
        print_str("[SVM TEST]   Check VMCB configuration\n");
        ret = -1;
    } else {
        print_str("[SVM TEST] *** UNEXPECTED: Got exit code 0x");
        print_hex(exit_code);
        print_str(" instead of HLT (0x78) ***\n");
        ret = -1;
    }

    /* Dump final state */
    print_str("[SVM TEST] Final VMCB state:\n");
    vmcb_dump(vcpu);

cleanup:
    /* Clean up */
    print_str("[SVM TEST] Cleaning up...\n");

    if (guest_code) {
        page_free(guest_code);
    }

    if (vcpu) {
        svm_vcpu_destroy(vcpu);
    }

    print_str("[SVM TEST] ====================================\n");
    print_str("[SVM TEST] Test complete (ret=");
    print_dec(ret);
    print_str(")\n");
    print_str("[SVM TEST] ====================================\n\n");

    return ret;
}

/**
 * Execute a simple guest loop
 *
 * Runs the guest until a terminal exit condition is reached.
 * Handles exits and re-enters guest as appropriate.
 *
 * @param vcpu  vCPU to run
 * @return      0 on normal termination, negative on error
 */
int svm_run_guest(svm_vcpu_t *vcpu)
{
    uint64_t exit_code;
    int handled;
    int iterations = 0;
    const int max_iterations = 1000;  /* Safety limit */

    if (!vcpu || !vcpu->vmcb) {
        return -1;
    }

    print_str("[SVM] Starting guest execution loop...\n");

    while (iterations < max_iterations) {
        iterations++;

        /* Enter guest */
        exit_code = svm_vmrun(vcpu);
        (void)exit_code;

        /* Handle exit */
        handled = svm_handle_exit(vcpu);

        if (handled > 0) {
            /* Exit indicates guest should stop */
            print_str("[SVM] Guest halted after ");
            print_dec(iterations);
            print_str(" iterations\n");
            return 0;
        } else if (handled < 0) {
            /* Error during exit handling */
            print_str("[SVM] Error handling exit, stopping guest\n");
            return handled;
        }

        /* handled == 0: continue running */
    }

    print_str("[SVM] Warning: Exceeded max iterations\n");
    return -1;
}
