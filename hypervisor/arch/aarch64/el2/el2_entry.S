/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 Entry and Vectors
 * File: hypervisor/arch/aarch64/el2/el2_entry.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * EL2 exception vectors and world switch assembly routines.
 * ===========================================================================
 */

.section .text

/* ===========================================================================
 * Register save/restore offsets in vcpu_state_t
 * ===========================================================================
 */

/* General purpose register offsets */
#define VCPU_GP_X0          0
#define VCPU_GP_X1          8
#define VCPU_GP_X2          16
#define VCPU_GP_X3          24
#define VCPU_GP_X4          32
#define VCPU_GP_X5          40
#define VCPU_GP_X6          48
#define VCPU_GP_X7          56
#define VCPU_GP_X8          64
#define VCPU_GP_X9          72
#define VCPU_GP_X10         80
#define VCPU_GP_X11         88
#define VCPU_GP_X12         96
#define VCPU_GP_X13         104
#define VCPU_GP_X14         112
#define VCPU_GP_X15         120
#define VCPU_GP_X16         128
#define VCPU_GP_X17         136
#define VCPU_GP_X18         144
#define VCPU_GP_X19         152
#define VCPU_GP_X20         160
#define VCPU_GP_X21         168
#define VCPU_GP_X22         176
#define VCPU_GP_X23         184
#define VCPU_GP_X24         192
#define VCPU_GP_X25         200
#define VCPU_GP_X26         208
#define VCPU_GP_X27         216
#define VCPU_GP_X28         224
#define VCPU_GP_X29         232     /* FP */
#define VCPU_GP_X30         240     /* LR */
#define VCPU_GP_SP_EL0      248
#define VCPU_GP_SP_EL1      256
#define VCPU_GP_ELR_EL1     264
#define VCPU_GP_SPSR_EL1    272
#define VCPU_GP_PC          280
#define VCPU_GP_PSTATE      288

/* System register offsets (after GP regs) */
#define VCPU_SYS_BASE       296
#define VCPU_SYS_SCTLR_EL1  (VCPU_SYS_BASE + 0)
#define VCPU_SYS_ACTLR_EL1  (VCPU_SYS_BASE + 8)
#define VCPU_SYS_CPACR_EL1  (VCPU_SYS_BASE + 16)
#define VCPU_SYS_TTBR0_EL1  (VCPU_SYS_BASE + 24)
#define VCPU_SYS_TTBR1_EL1  (VCPU_SYS_BASE + 32)
#define VCPU_SYS_TCR_EL1    (VCPU_SYS_BASE + 40)
#define VCPU_SYS_ESR_EL1    (VCPU_SYS_BASE + 48)
#define VCPU_SYS_AFSR0_EL1  (VCPU_SYS_BASE + 56)
#define VCPU_SYS_AFSR1_EL1  (VCPU_SYS_BASE + 64)
#define VCPU_SYS_FAR_EL1    (VCPU_SYS_BASE + 72)
#define VCPU_SYS_MAIR_EL1   (VCPU_SYS_BASE + 80)
#define VCPU_SYS_VBAR_EL1   (VCPU_SYS_BASE + 88)
#define VCPU_SYS_CONTEXTIDR (VCPU_SYS_BASE + 96)
#define VCPU_SYS_TPIDR_EL0  (VCPU_SYS_BASE + 104)
#define VCPU_SYS_TPIDRRO    (VCPU_SYS_BASE + 112)
#define VCPU_SYS_TPIDR_EL1  (VCPU_SYS_BASE + 120)

/* FP/SIMD offset (after sys regs) */
#define VCPU_FP_BASE        456
#define VCPU_FP_Q0          (VCPU_FP_BASE + 0)
#define VCPU_FP_FPSR        (VCPU_FP_BASE + 512)
#define VCPU_FP_FPCR        (VCPU_FP_BASE + 516)

/* Hypervisor config (after FP) */
#define VCPU_HCR_EL2        520
#define VCPU_VTTBR_EL2      528
#define VCPU_VTCR_EL2       536
#define VCPU_VMPIDR_EL2     544
#define VCPU_VPIDR_EL2      552

/* Exit info */
#define VCPU_EXIT_REASON    560
#define VCPU_ESR_EL2        568
#define VCPU_FAR_EL2        576
#define VCPU_HPFAR_EL2      584

/* ===========================================================================
 * Exception Vector Table
 * ===========================================================================
 */

.macro vector_entry label
    .align 7    /* Each entry is 128 bytes (32 instructions) */
\label:
.endm

.macro vector_stub type
    /* Save x0-x3 to stack for temporary use */
    stp     x0, x1, [sp, #-16]!
    stp     x2, x3, [sp, #-16]!
    
    /* Load exit reason into x0 */
    mov     x0, #\type
    
    /* Jump to common handler */
    b       el2_exception_common
.endm

    .align 11   /* Vector table must be 2KB aligned */
    .global el2_vectors
el2_vectors:

    /* ==== Current EL with SP_EL0 ==== */
    vector_entry el2_sync_sp0
    vector_stub 0       /* Synchronous */

    vector_entry el2_irq_sp0
    vector_stub 1       /* IRQ */

    vector_entry el2_fiq_sp0
    vector_stub 2       /* FIQ */

    vector_entry el2_serror_sp0
    vector_stub 3       /* SError */

    /* ==== Current EL with SP_ELx ==== */
    vector_entry el2_sync_spx
    vector_stub 0       /* Synchronous */

    vector_entry el2_irq_spx
    vector_stub 1       /* IRQ */

    vector_entry el2_fiq_spx
    vector_stub 2       /* FIQ */

    vector_entry el2_serror_spx
    vector_stub 3       /* SError */

    /* ==== Lower EL using AArch64 ==== */
    vector_entry el2_sync_a64
    vector_stub 0       /* Synchronous */

    vector_entry el2_irq_a64
    vector_stub 1       /* IRQ */

    vector_entry el2_fiq_a64
    vector_stub 2       /* FIQ */

    vector_entry el2_serror_a64
    vector_stub 3       /* SError */

    /* ==== Lower EL using AArch32 ==== */
    vector_entry el2_sync_a32
    vector_stub 0       /* Synchronous */

    vector_entry el2_irq_a32
    vector_stub 1       /* IRQ */

    vector_entry el2_fiq_a32
    vector_stub 2       /* FIQ */

    vector_entry el2_serror_a32
    vector_stub 3       /* SError */

/* ===========================================================================
 * Common Exception Handler
 * ===========================================================================
 */

el2_exception_common:
    /* At this point:
     * x0 = exit reason type
     * x2, x3 saved on stack
     * x0, x1 saved on stack (below x2, x3)
     */
    
    /* Get current vCPU pointer from TPIDR_EL2 */
    mrs     x1, tpidr_el2
    cbz     x1, el2_no_vcpu
    
    /* Save exit reason */
    str     x0, [x1, #VCPU_EXIT_REASON]
    
    /* Restore x0-x3 from stack */
    ldp     x2, x3, [sp], #16
    ldp     x0, x1, [sp], #16
    
    /* Save all guest GP registers */
    stp     x0, x1, [x1, #VCPU_GP_X0]
    /* Actually we need vcpu ptr in a saved register first */
    mrs     x0, tpidr_el2       /* vcpu pointer */
    
    /* Save x2-x29 */
    stp     x2, x3, [x0, #VCPU_GP_X2]
    stp     x4, x5, [x0, #VCPU_GP_X4]
    stp     x6, x7, [x0, #VCPU_GP_X6]
    stp     x8, x9, [x0, #VCPU_GP_X8]
    stp     x10, x11, [x0, #VCPU_GP_X10]
    stp     x12, x13, [x0, #VCPU_GP_X12]
    stp     x14, x15, [x0, #VCPU_GP_X14]
    stp     x16, x17, [x0, #VCPU_GP_X16]
    stp     x18, x19, [x0, #VCPU_GP_X18]
    stp     x20, x21, [x0, #VCPU_GP_X20]
    stp     x22, x23, [x0, #VCPU_GP_X22]
    stp     x24, x25, [x0, #VCPU_GP_X24]
    stp     x26, x27, [x0, #VCPU_GP_X26]
    stp     x28, x29, [x0, #VCPU_GP_X28]
    str     x30, [x0, #VCPU_GP_X30]
    
    /* Save guest EL1 state */
    mrs     x1, sp_el0
    str     x1, [x0, #VCPU_GP_SP_EL0]
    mrs     x1, sp_el1
    str     x1, [x0, #VCPU_GP_SP_EL1]
    mrs     x1, elr_el1
    str     x1, [x0, #VCPU_GP_ELR_EL1]
    mrs     x1, spsr_el1
    str     x1, [x0, #VCPU_GP_SPSR_EL1]
    
    /* Save guest PC and PSTATE from EL2 */
    mrs     x1, elr_el2
    str     x1, [x0, #VCPU_GP_PC]
    mrs     x1, spsr_el2
    str     x1, [x0, #VCPU_GP_PSTATE]
    
    /* Save ESR_EL2, FAR_EL2, HPFAR_EL2 */
    mrs     x1, esr_el2
    str     x1, [x0, #VCPU_ESR_EL2]
    mrs     x1, far_el2
    str     x1, [x0, #VCPU_FAR_EL2]
    mrs     x1, hpfar_el2
    str     x1, [x0, #VCPU_HPFAR_EL2]
    
    /* Save guest system registers */
    mrs     x1, sctlr_el1
    str     x1, [x0, #VCPU_SYS_SCTLR_EL1]
    mrs     x1, cpacr_el1
    str     x1, [x0, #VCPU_SYS_CPACR_EL1]
    mrs     x1, ttbr0_el1
    str     x1, [x0, #VCPU_SYS_TTBR0_EL1]
    mrs     x1, ttbr1_el1
    str     x1, [x0, #VCPU_SYS_TTBR1_EL1]
    mrs     x1, tcr_el1
    str     x1, [x0, #VCPU_SYS_TCR_EL1]
    mrs     x1, esr_el1
    str     x1, [x0, #VCPU_SYS_ESR_EL1]
    mrs     x1, far_el1
    str     x1, [x0, #VCPU_SYS_FAR_EL1]
    mrs     x1, mair_el1
    str     x1, [x0, #VCPU_SYS_MAIR_EL1]
    mrs     x1, vbar_el1
    str     x1, [x0, #VCPU_SYS_VBAR_EL1]
    mrs     x1, contextidr_el1
    str     x1, [x0, #VCPU_SYS_CONTEXTIDR]
    mrs     x1, tpidr_el0
    str     x1, [x0, #VCPU_SYS_TPIDR_EL0]
    mrs     x1, tpidrro_el0
    str     x1, [x0, #VCPU_SYS_TPIDRRO]
    mrs     x1, tpidr_el1
    str     x1, [x0, #VCPU_SYS_TPIDR_EL1]
    
    /* Call C handler */
    mov     x0, x0              /* vcpu pointer as first arg */
    bl      el2_handle_exit
    
    /* Check return value - 0 means re-enter guest */
    cbnz    x0, el2_return_to_host
    
    /* Re-enter guest */
    mrs     x0, tpidr_el2
    b       el2_enter_guest_asm

el2_no_vcpu:
    /* No vCPU context - fatal error */
    ldp     x2, x3, [sp], #16
    ldp     x0, x1, [sp], #16
    b       .               /* Infinite loop */

el2_return_to_host:
    /* Return to host - restore host state */
    /* This would restore host context and return */
    ret

/* ===========================================================================
 * Guest Entry/Exit
 * ===========================================================================
 */

    .global el2_switch_to_guest
    .global el2_enter_guest
el2_switch_to_guest:
el2_enter_guest:
    /* x0 = vcpu pointer */
    
    /* Save vcpu pointer to TPIDR_EL2 */
    msr     tpidr_el2, x0
    
el2_enter_guest_asm:
    /* x0 = vcpu pointer */
    
    /* Restore hypervisor configuration */
    ldr     x1, [x0, #VCPU_HCR_EL2]
    msr     hcr_el2, x1
    ldr     x1, [x0, #VCPU_VTTBR_EL2]
    msr     vttbr_el2, x1
    ldr     x1, [x0, #VCPU_VMPIDR_EL2]
    msr     vmpidr_el2, x1
    ldr     x1, [x0, #VCPU_VPIDR_EL2]
    msr     vpidr_el2, x1
    
    /* Restore guest system registers */
    ldr     x1, [x0, #VCPU_SYS_SCTLR_EL1]
    msr     sctlr_el1, x1
    ldr     x1, [x0, #VCPU_SYS_CPACR_EL1]
    msr     cpacr_el1, x1
    ldr     x1, [x0, #VCPU_SYS_TTBR0_EL1]
    msr     ttbr0_el1, x1
    ldr     x1, [x0, #VCPU_SYS_TTBR1_EL1]
    msr     ttbr1_el1, x1
    ldr     x1, [x0, #VCPU_SYS_TCR_EL1]
    msr     tcr_el1, x1
    ldr     x1, [x0, #VCPU_SYS_ESR_EL1]
    msr     esr_el1, x1
    ldr     x1, [x0, #VCPU_SYS_FAR_EL1]
    msr     far_el1, x1
    ldr     x1, [x0, #VCPU_SYS_MAIR_EL1]
    msr     mair_el1, x1
    ldr     x1, [x0, #VCPU_SYS_VBAR_EL1]
    msr     vbar_el1, x1
    ldr     x1, [x0, #VCPU_SYS_CONTEXTIDR]
    msr     contextidr_el1, x1
    ldr     x1, [x0, #VCPU_SYS_TPIDR_EL0]
    msr     tpidr_el0, x1
    ldr     x1, [x0, #VCPU_SYS_TPIDRRO]
    msr     tpidrro_el0, x1
    ldr     x1, [x0, #VCPU_SYS_TPIDR_EL1]
    msr     tpidr_el1, x1
    
    /* Restore guest EL1 state */
    ldr     x1, [x0, #VCPU_GP_SP_EL0]
    msr     sp_el0, x1
    ldr     x1, [x0, #VCPU_GP_SP_EL1]
    msr     sp_el1, x1
    ldr     x1, [x0, #VCPU_GP_ELR_EL1]
    msr     elr_el1, x1
    ldr     x1, [x0, #VCPU_GP_SPSR_EL1]
    msr     spsr_el1, x1
    
    /* Restore guest PC and PSTATE */
    ldr     x1, [x0, #VCPU_GP_PC]
    msr     elr_el2, x1
    ldr     x1, [x0, #VCPU_GP_PSTATE]
    msr     spsr_el2, x1
    
    /* Invalidate TLB for this VMID */
    dsb     ish
    tlbi    vmalls12e1is
    dsb     ish
    isb
    
    /* Restore GP registers x2-x30 */
    ldp     x2, x3, [x0, #VCPU_GP_X2]
    ldp     x4, x5, [x0, #VCPU_GP_X4]
    ldp     x6, x7, [x0, #VCPU_GP_X6]
    ldp     x8, x9, [x0, #VCPU_GP_X8]
    ldp     x10, x11, [x0, #VCPU_GP_X10]
    ldp     x12, x13, [x0, #VCPU_GP_X12]
    ldp     x14, x15, [x0, #VCPU_GP_X14]
    ldp     x16, x17, [x0, #VCPU_GP_X16]
    ldp     x18, x19, [x0, #VCPU_GP_X18]
    ldp     x20, x21, [x0, #VCPU_GP_X20]
    ldp     x22, x23, [x0, #VCPU_GP_X22]
    ldp     x24, x25, [x0, #VCPU_GP_X24]
    ldp     x26, x27, [x0, #VCPU_GP_X26]
    ldp     x28, x29, [x0, #VCPU_GP_X28]
    ldr     x30, [x0, #VCPU_GP_X30]
    
    /* Restore x0 and x1 last */
    ldp     x0, x1, [x0, #VCPU_GP_X0]
    
    /* Return to guest */
    eret

/* ===========================================================================
 * FP/SIMD Save/Restore
 * ===========================================================================
 */

    .global el2_save_fp_regs
el2_save_fp_regs:
    /* x0 = vcpu pointer */
    add     x0, x0, #VCPU_FP_Q0
    
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    stp     q8, q9, [x0, #128]
    stp     q10, q11, [x0, #160]
    stp     q12, q13, [x0, #192]
    stp     q14, q15, [x0, #224]
    stp     q16, q17, [x0, #256]
    stp     q18, q19, [x0, #288]
    stp     q20, q21, [x0, #320]
    stp     q22, q23, [x0, #352]
    stp     q24, q25, [x0, #384]
    stp     q26, q27, [x0, #416]
    stp     q28, q29, [x0, #448]
    stp     q30, q31, [x0, #480]
    
    mrs     x1, fpsr
    mrs     x2, fpcr
    str     w1, [x0, #512]
    str     w2, [x0, #516]
    
    ret

    .global el2_restore_fp_regs
el2_restore_fp_regs:
    /* x0 = vcpu pointer */
    add     x0, x0, #VCPU_FP_Q0
    
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    ldp     q8, q9, [x0, #128]
    ldp     q10, q11, [x0, #160]
    ldp     q12, q13, [x0, #192]
    ldp     q14, q15, [x0, #224]
    ldp     q16, q17, [x0, #256]
    ldp     q18, q19, [x0, #288]
    ldp     q20, q21, [x0, #320]
    ldp     q22, q23, [x0, #352]
    ldp     q24, q25, [x0, #384]
    ldp     q26, q27, [x0, #416]
    ldp     q28, q29, [x0, #448]
    ldp     q30, q31, [x0, #480]
    
    ldr     w1, [x0, #512]
    ldr     w2, [x0, #516]
    msr     fpsr, x1
    msr     fpcr, x2
    
    ret

/* ===========================================================================
 * System Register Helpers
 * ===========================================================================
 */

    .global el2_read_sysreg
el2_read_sysreg:
    /* x0 = register ID (simplified - would need proper encoding) */
    /* Returns value in x0 */
    ret

    .global el2_write_sysreg
el2_write_sysreg:
    /* x0 = register ID, x1 = value */
    ret

    .global el2_tlbi_vmid
el2_tlbi_vmid:
    /* x0 = VMID */
    dsb     ish
    tlbi    vmalls12e1is
    dsb     ish
    isb
    ret

    .global el2_tlbi_ipa
el2_tlbi_ipa:
    /* x0 = IPA (shifted right by 12) */
    dsb     ish
    tlbi    ipas2e1is, x0
    dsb     ish
    tlbi    vmalle1is
    dsb     ish
    isb
    ret