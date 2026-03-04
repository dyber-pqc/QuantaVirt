/* ===========================================================================
 * QuantaVirt Hypervisor - VMCB Management
 * File: hypervisor/arch/x86_64/svm/vmcb.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual Machine Control Block (VMCB) allocation and configuration.
 *
 * This module handles:
 *   - vCPU creation and destruction
 *   - VMCB initialization and setup
 *   - Guest mode configuration (real/protected/long mode)
 *   - Debug output for VMCB inspection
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

/* Forward declarations for heap allocator (defined in hypervisor/core/mm/) */
extern void *heap_alloc(size_t size);
extern void heap_free(void *ptr);

/* ===========================================================================
 * External References
 * ===========================================================================
 */

/* From svm_init.c */
extern uint32_t svm_alloc_asid(void);
extern void svm_free_asid(uint32_t asid);

/* ===========================================================================
 * vCPU Allocation
 * ===========================================================================
 */

/**
 * Create a new vCPU
 *
 * Allocates and initializes:
 * - VMCB (4KB page-aligned)
 * - vCPU context structure
 * - ASID assignment
 *
 * @return  Pointer to new vCPU, or NULL on failure
 */
svm_vcpu_t *svm_vcpu_create(void)
{
    svm_vcpu_t *vcpu;
    const svm_state_t *svm_state;
    static uint32_t next_vcpu_id = 0;

    /* Check SVM is initialized */
    if (!svm_is_enabled()) {
        print_str("[VMCB] Error: SVM not enabled\n");
        return NULL;
    }

    svm_state = svm_get_state();
    if (!svm_state) {
        print_str("[VMCB] Error: Cannot get SVM state\n");
        return NULL;
    }

    /* Allocate vCPU structure */
    vcpu = (svm_vcpu_t *)heap_alloc(sizeof(svm_vcpu_t));
    if (!vcpu) {
        print_str("[VMCB] Error: Failed to allocate vCPU structure\n");
        return NULL;
    }
    memset(vcpu, 0, sizeof(svm_vcpu_t));

    /* Allocate VMCB (must be 4KB page-aligned) */
    vcpu->vmcb = (vmcb_t *)page_alloc_zero();
    if (!vcpu->vmcb) {
        print_str("[VMCB] Error: Failed to allocate VMCB\n");
        heap_free(vcpu);
        return NULL;
    }
    vcpu->vmcb_pa = (uint64_t)vcpu->vmcb;  /* Identity mapped */

    /* Assign ASID */
    vcpu->asid = svm_alloc_asid();
    if (vcpu->asid == 0) {
        /* ASID 0 is reserved for host, allocation failed */
        vcpu->asid = 1;  /* Use ASID 1 as fallback */
    }

    /* Initialize identification */
    vcpu->vcpu_id = next_vcpu_id++;

    /* Clear flags */
    vcpu->launched = false;
    vcpu->running = false;
    vcpu->pending_event = false;

    /* Clear statistics */
    vcpu->exit_count = 0;
    vcpu->last_exit_code = 0;

    print_str("[VMCB] Created vCPU ");
    print_dec(vcpu->vcpu_id);
    print_str(" with VMCB at PA 0x");
    print_hex(vcpu->vmcb_pa);
    print_str(", ASID ");
    print_dec(vcpu->asid);
    print_str("\n");

    return vcpu;
}

/**
 * Destroy a vCPU
 *
 * Frees VMCB and vCPU context.
 *
 * @param vcpu  vCPU to destroy
 */
void svm_vcpu_destroy(svm_vcpu_t *vcpu)
{
    if (!vcpu) {
        return;
    }

    print_str("[VMCB] Destroying vCPU ");
    print_dec(vcpu->vcpu_id);
    print_str("\n");

    /* Free ASID */
    svm_free_asid(vcpu->asid);

    /* Free VMCB */
    if (vcpu->vmcb) {
        page_free(vcpu->vmcb);
        vcpu->vmcb = NULL;
    }

    /* Free vCPU structure */
    heap_free(vcpu);
}

/* ===========================================================================
 * VMCB Initialization
 * ===========================================================================
 */

/**
 * Initialize VMCB with default values
 *
 * Sets up VMCB control area with:
 * - Mandatory intercepts (VMRUN must always intercept VMRUN)
 * - Permission map addresses
 * - ASID
 * - Basic state for real mode guest
 *
 * @param vcpu  vCPU whose VMCB to initialize
 */
void vmcb_init(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb;
    const svm_state_t *svm_state;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    vmcb = vcpu->vmcb;
    svm_state = svm_get_state();

    print_str("[VMCB] Initializing VMCB for vCPU ");
    print_dec(vcpu->vcpu_id);
    print_str("\n");

    /* Clear entire VMCB */
    memset(vmcb, 0, sizeof(vmcb_t));

    /* ==== Control Area Setup ==== */

    /*
     * Mandatory intercepts:
     * - VMRUN must always cause #VMEXIT (AMD requirement)
     * - We also intercept HLT for basic testing
     * - CPUID for guest CPU feature control
     */
    vmcb->control.intercept_misc1 = SVM_INTERCEPT_HLT |
                                    SVM_INTERCEPT_CPUID;
    vmcb->control.intercept_misc2 = SVM_INTERCEPT_VMRUN;

    /* Intercept I/O and MSR access via permission maps */
    vmcb->control.intercept_misc1 |= SVM_INTERCEPT_IOIO |
                                     SVM_INTERCEPT_MSR;

    /* Intercept shutdown event */
    vmcb->control.intercept_misc1 |= SVM_INTERCEPT_SHUTDOWN;

    /* Set up permission map addresses */
    vmcb->control.iopm_base_pa = svm_state->iopm_pa;
    vmcb->control.msrpm_base_pa = svm_state->msrpm_pa;

    /* Guest ASID (must be non-zero) */
    vmcb->control.guest_asid = vcpu->asid;

    /* TLB control - flush on first entry */
    vmcb->control.tlb_control = SVM_TLB_CTRL_FLUSH_ALL;

    /* Mark all VMCB fields as dirty (need full load on first VMRUN) */
    vmcb->control.vmcb_clean = VMCB_CLEAN_NONE;

    /* ==== State Save Area Setup ==== */

    /* Initialize for real mode */
    vmcb_setup_real_mode(vcpu);

    print_str("[VMCB] VMCB initialized\n");
}

/**
 * Configure VMCB for 16-bit real mode guest
 *
 * Real mode state:
 * - CR0.PE = 0 (no protected mode)
 * - Segment base = selector * 16
 * - Segment limit = 0xFFFF
 * - RFLAGS.IF = 1 (interrupts enabled)
 *
 * @param vcpu  vCPU to configure
 */
void vmcb_setup_real_mode(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb;
    vmcb_state_t *state;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    vmcb = vcpu->vmcb;
    state = &vmcb->state;

    print_str("[VMCB] Configuring for real mode\n");

    /*
     * CR0: Real mode
     * - PE = 0 (not protected mode)
     * - ET = 1 (x87 present, always 1 on modern CPUs)
     */
    state->cr0 = (1ULL << 4);  /* ET bit */

    /* CR3, CR4: Clear for real mode */
    state->cr3 = 0;
    state->cr4 = 0;

    /* EFER: Clear (no long mode, no NX) */
    state->efer = 0;

    /*
     * RFLAGS: 
     * - Bit 1 = 1 (reserved, always 1)
     * - IF = 1 (enable interrupts)
     */
    state->rflags = (1ULL << 1) | (1ULL << 9);  /* Reserved | IF */

    /* Start at reset vector (0xFFFF:0x0000 -> 0xFFFF0) */
    state->rip = 0x0000;

    /* Real mode segments: base = selector * 16, limit = 0xFFFF */
    /* CS: 0xF000:xxxx -> base = 0xF0000 for reset vector area */
    state->cs.selector = 0xF000;
    state->cs.base = 0xF0000;
    state->cs.limit = 0xFFFF;
    state->cs.attrib = 0x009B;  /* Present, DPL=0, Code, R/X, Accessed */

    /* DS, ES, FS, GS, SS: All at 0x0000 */
    state->ds.selector = 0x0000;
    state->ds.base = 0x00000;
    state->ds.limit = 0xFFFF;
    state->ds.attrib = 0x0093;  /* Present, DPL=0, Data, R/W, Accessed */

    state->es = state->ds;
    state->fs = state->ds;
    state->gs = state->ds;
    state->ss = state->ds;

    /* GDTR, IDTR: Real mode defaults */
    state->gdtr.base = 0;
    state->gdtr.limit = 0xFFFF;
    state->gdtr.attrib = 0;
    state->gdtr.selector = 0;

    state->idtr.base = 0;
    state->idtr.limit = 0x3FF;  /* Real mode IVT is 1KB */
    state->idtr.attrib = 0;
    state->idtr.selector = 0;

    /* LDTR, TR: Not used in real mode */
    state->ldtr.selector = 0;
    state->ldtr.base = 0;
    state->ldtr.limit = 0xFFFF;
    state->ldtr.attrib = 0x0082;  /* Present, LDT */

    state->tr.selector = 0;
    state->tr.base = 0;
    state->tr.limit = 0xFFFF;
    state->tr.attrib = 0x008B;  /* Present, Busy 32-bit TSS */

    /* RSP: Set a reasonable stack */
    state->rsp = 0xFFFE;

    /* RAX: Clear */
    state->rax = 0;

    /* DR6, DR7: Defaults */
    state->dr6 = 0xFFFF0FF0;  /* Reset value */
    state->dr7 = 0x00000400;  /* Reset value */

    /* CPL = 0 for real mode */
    state->cpl = 0;

    /* PAT: Default value */
    state->g_pat = 0x0007040600070406ULL;

    /* Mark control registers as dirty */
    vmcb->control.vmcb_clean &= ~(VMCB_CLEAN_CR | VMCB_CLEAN_SEG | VMCB_CLEAN_DT);
}

/**
 * Configure VMCB for 64-bit long mode guest
 *
 * Long mode requires:
 * - CR0.PE = 1, CR0.PG = 1
 * - CR4.PAE = 1
 * - EFER.LME = 1, EFER.LMA = 1
 * - Valid page tables at CR3
 *
 * @param vcpu      vCPU to configure
 * @param entry_rip Guest entry point (RIP)
 * @param entry_rsp Guest stack pointer (RSP)
 * @param cr3       Guest page table root (CR3)
 */
void vmcb_setup_long_mode(svm_vcpu_t *vcpu, uint64_t entry_rip,
                          uint64_t entry_rsp, uint64_t cr3)
{
    vmcb_t *vmcb;
    vmcb_state_t *state;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    vmcb = vcpu->vmcb;
    state = &vmcb->state;

    print_str("[VMCB] Configuring for long mode\n");
    print_str("[VMCB]   Entry RIP: 0x");
    print_hex(entry_rip);
    print_str("\n");
    print_str("[VMCB]   Entry RSP: 0x");
    print_hex(entry_rsp);
    print_str("\n");
    print_str("[VMCB]   CR3: 0x");
    print_hex(cr3);
    print_str("\n");

    /*
     * CR0: Protected mode with paging
     * - PE = 1 (protected mode)
     * - MP = 1 (monitor coprocessor)
     * - ET = 1 (always 1)
     * - NE = 1 (native FPU error handling)
     * - WP = 1 (write protect)
     * - AM = 0 (no alignment check)
     * - PG = 1 (paging enabled)
     */
    state->cr0 = (1ULL << 0) |   /* PE */
                 (1ULL << 1) |   /* MP */
                 (1ULL << 4) |   /* ET */
                 (1ULL << 5) |   /* NE */
                 (1ULL << 16) |  /* WP */
                 (1ULL << 31);   /* PG */

    /* CR3: Page table root */
    state->cr3 = cr3;

    /*
     * CR4: Long mode requirements
     * - PAE = 1 (required for long mode)
     * - PGE = 1 (global pages, optional but common)
     * - OSFXSR = 1 (SSE support)
     * - OSXMMEXCPT = 1 (SSE exceptions)
     */
    state->cr4 = (1ULL << 5) |   /* PAE */
                 (1ULL << 7) |   /* PGE */
                 (1ULL << 9) |   /* OSFXSR */
                 (1ULL << 10);   /* OSXMMEXCPT */

    /*
     * EFER: Enable long mode
     * - SCE = 1 (syscall/sysret)
     * - LME = 1 (long mode enable)
     * - LMA = 1 (long mode active - set by hardware when PG=1)
     * - NXE = 1 (no-execute)
     */
    state->efer = (1ULL << 0) |   /* SCE */
                  (1ULL << 8) |   /* LME */
                  (1ULL << 10) |  /* LMA */
                  (1ULL << 11);   /* NXE */

    /*
     * RFLAGS:
     * - Bit 1 = 1 (reserved, always 1)
     * - IF = 1 (enable interrupts)
     */
    state->rflags = (1ULL << 1) | (1ULL << 9);

    /* Entry point */
    state->rip = entry_rip;
    state->rsp = entry_rsp;

    /* 64-bit code segment */
    state->cs.selector = 0x08;    /* GDT entry 1 */
    state->cs.base = 0;
    state->cs.limit = 0xFFFFFFFF;
    state->cs.attrib = SVM_SEG_ATTR_CODE64;  /* L=1, D=0, P=1, Type=Code R/X */

    /* 64-bit data segments */
    state->ds.selector = 0x10;    /* GDT entry 2 */
    state->ds.base = 0;
    state->ds.limit = 0xFFFFFFFF;
    state->ds.attrib = SVM_SEG_ATTR_DATA;  /* P=1, Type=Data R/W */

    state->es = state->ds;
    state->fs = state->ds;
    state->gs = state->ds;
    state->ss = state->ds;

    /* GDTR: Point to a minimal GDT (caller must set up) */
    state->gdtr.base = 0;
    state->gdtr.limit = 0x1F;  /* 4 entries * 8 bytes - 1 */
    state->gdtr.attrib = 0;
    state->gdtr.selector = 0;

    /* IDTR: Caller should set up proper IDT */
    state->idtr.base = 0;
    state->idtr.limit = 0xFFF;
    state->idtr.attrib = 0;
    state->idtr.selector = 0;

    /* LDTR: Not used */
    state->ldtr.selector = 0;
    state->ldtr.base = 0;
    state->ldtr.limit = 0;
    state->ldtr.attrib = 0x0082;

    /* TR: 64-bit TSS */
    state->tr.selector = 0x18;  /* GDT entry 3 */
    state->tr.base = 0;
    state->tr.limit = 0x67;     /* Minimum TSS size */
    state->tr.attrib = SVM_SEG_ATTR_TSS64;

    /* RAX: Clear */
    state->rax = 0;

    /* Debug registers: Defaults */
    state->dr6 = 0xFFFF0FF0;
    state->dr7 = 0x00000400;

    /* CPL = 0 for kernel mode */
    state->cpl = 0;

    /* PAT: Default value */
    state->g_pat = 0x0007040600070406ULL;

    /* STAR, LSTAR, etc. for syscall support */
    state->star = 0;
    state->lstar = 0;
    state->cstar = 0;
    state->sfmask = 0;
    state->kernel_gs_base = 0;

    /* Mark all as dirty for full reload */
    vmcb->control.vmcb_clean = VMCB_CLEAN_NONE;
}

/* ===========================================================================
 * Debugging Support
 * ===========================================================================
 */

/**
 * Dump VMCB contents for debugging
 *
 * @param vcpu  vCPU whose VMCB to dump
 */
void vmcb_dump(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb;
    vmcb_ctrl_t *ctrl;
    vmcb_state_t *state;

    if (!vcpu || !vcpu->vmcb) {
        print_str("[VMCB] Error: Invalid vCPU\n");
        return;
    }

    vmcb = vcpu->vmcb;
    ctrl = &vmcb->control;
    state = &vmcb->state;

    print_str("\n============ VMCB Dump (vCPU ");
    print_dec(vcpu->vcpu_id);
    print_str(") ============\n");

    /* Control Area */
    print_str("=== Control Area ===\n");
    print_str("VMCB PA: 0x");
    print_hex(vcpu->vmcb_pa);
    print_str("\n");

    print_str("Intercepts:\n");
    print_str("  CR: 0x");
    print_hex(ctrl->intercept_cr);
    print_str("  DR: 0x");
    print_hex(ctrl->intercept_dr);
    print_str("\n");
    print_str("  Exceptions: 0x");
    print_hex(ctrl->intercept_exceptions);
    print_str("\n");
    print_str("  Misc1: 0x");
    print_hex(ctrl->intercept_misc1);
    print_str("  Misc2: 0x");
    print_hex(ctrl->intercept_misc2);
    print_str("\n");

    print_str("IOPM PA: 0x");
    print_hex(ctrl->iopm_base_pa);
    print_str("  MSRPM PA: 0x");
    print_hex(ctrl->msrpm_base_pa);
    print_str("\n");

    print_str("Guest ASID: ");
    print_dec(ctrl->guest_asid);
    print_str("  TLB Control: 0x");
    print_hex(ctrl->tlb_control);
    print_str("\n");

    print_str("Exit Code: 0x");
    print_hex(ctrl->exit_code);
    print_str(" (");
    print_str(svm_exit_code_name(ctrl->exit_code));
    print_str(")\n");
    print_str("Exit Info 1: 0x");
    print_hex(ctrl->exit_info_1);
    print_str("\n");
    print_str("Exit Info 2: 0x");
    print_hex(ctrl->exit_info_2);
    print_str("\n");

    print_str("VMCB Clean: 0x");
    print_hex(ctrl->vmcb_clean);
    print_str("  NRIP: 0x");
    print_hex(ctrl->nrip);
    print_str("\n");

    /* State Save Area */
    print_str("\n=== State Save Area ===\n");
    print_str("CR0: 0x");
    print_hex(state->cr0);
    print_str("  CR3: 0x");
    print_hex(state->cr3);
    print_str("  CR4: 0x");
    print_hex(state->cr4);
    print_str("\n");

    print_str("EFER: 0x");
    print_hex(state->efer);
    print_str("  RFLAGS: 0x");
    print_hex(state->rflags);
    print_str("\n");

    print_str("RIP: 0x");
    print_hex(state->rip);
    print_str("  RSP: 0x");
    print_hex(state->rsp);
    print_str("  RAX: 0x");
    print_hex(state->rax);
    print_str("\n");

    print_str("CS:  sel=0x");
    print_hex(state->cs.selector);
    print_str(" base=0x");
    print_hex(state->cs.base);
    print_str(" lim=0x");
    print_hex(state->cs.limit);
    print_str(" attr=0x");
    print_hex(state->cs.attrib);
    print_str("\n");

    print_str("DS:  sel=0x");
    print_hex(state->ds.selector);
    print_str(" base=0x");
    print_hex(state->ds.base);
    print_str(" lim=0x");
    print_hex(state->ds.limit);
    print_str(" attr=0x");
    print_hex(state->ds.attrib);
    print_str("\n");

    print_str("SS:  sel=0x");
    print_hex(state->ss.selector);
    print_str(" base=0x");
    print_hex(state->ss.base);
    print_str(" lim=0x");
    print_hex(state->ss.limit);
    print_str(" attr=0x");
    print_hex(state->ss.attrib);
    print_str("\n");

    print_str("GDTR: base=0x");
    print_hex(state->gdtr.base);
    print_str(" limit=0x");
    print_hex(state->gdtr.limit);
    print_str("\n");

    print_str("IDTR: base=0x");
    print_hex(state->idtr.base);
    print_str(" limit=0x");
    print_hex(state->idtr.limit);
    print_str("\n");

    print_str("CPL: ");
    print_dec(state->cpl);
    print_str("\n");

    print_str("============================================\n\n");
}

/**
 * Dump vCPU state including GPRs
 *
 * @param vcpu  vCPU to dump
 */
void svm_dump_vcpu(svm_vcpu_t *vcpu)
{
    if (!vcpu) {
        print_str("[SVM] Error: Invalid vCPU\n");
        return;
    }

    print_str("\n============ vCPU ");
    print_dec(vcpu->vcpu_id);
    print_str(" State ============\n");

    print_str("ASID: ");
    print_dec(vcpu->asid);
    print_str("  Launched: ");
    print_str(vcpu->launched ? "yes" : "no");
    print_str("  Running: ");
    print_str(vcpu->running ? "yes" : "no");
    print_str("\n");

    print_str("Exit Count: ");
    print_dec(vcpu->exit_count);
    print_str("  Last Exit: 0x");
    print_hex(vcpu->last_exit_code);
    print_str("\n");

    print_str("\nGuest GPRs (from vCPU context):\n");
    print_str("RBX: 0x");
    print_hex(vcpu->rbx);
    print_str("  RCX: 0x");
    print_hex(vcpu->rcx);
    print_str("\n");
    print_str("RDX: 0x");
    print_hex(vcpu->rdx);
    print_str("  RSI: 0x");
    print_hex(vcpu->rsi);
    print_str("\n");
    print_str("RDI: 0x");
    print_hex(vcpu->rdi);
    print_str("  RBP: 0x");
    print_hex(vcpu->rbp);
    print_str("\n");
    print_str("R8:  0x");
    print_hex(vcpu->r8);
    print_str("  R9:  0x");
    print_hex(vcpu->r9);
    print_str("\n");
    print_str("R10: 0x");
    print_hex(vcpu->r10);
    print_str("  R11: 0x");
    print_hex(vcpu->r11);
    print_str("\n");
    print_str("R12: 0x");
    print_hex(vcpu->r12);
    print_str("  R13: 0x");
    print_hex(vcpu->r13);
    print_str("\n");
    print_str("R14: 0x");
    print_hex(vcpu->r14);
    print_str("  R15: 0x");
    print_hex(vcpu->r15);
    print_str("\n");

    print_str("============================================\n\n");

    /* Also dump VMCB */
    vmcb_dump(vcpu);
}
