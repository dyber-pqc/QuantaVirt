/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 vectors and world switch
 * File: hypervisor/arch/aarch64/el2/el2_entry.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * uint64_t el2_vcpu_run(vcpu_state_t *vcpu)
 *
 *   Saves the host's callee-saved registers (x19-x30, SP) in
 *   vcpu->host_regs, loads the vCPU's EL2 configuration (HCR, VTTBR,
 *   VTCR, VMPIDR, VPIDR), its EL1 system registers, EL1 state, PC/PSTATE
 *   and x0-x30, and ERETs into the guest.
 *
 *   The next exception from the guest comes in through the lower-EL
 *   vectors: guest x0-x30 and EL1/exit state are saved to the vCPU,
 *   the host's registers come back, and el2_vcpu_run returns the
 *   exception type (EL2_EXC_SYNC/IRQ/FIQ/SERROR), also stored in
 *   vcpu->exit_reason. To the C caller it is an ordinary call that
 *   returns once the guest exits.
 *
 *   The vCPU pointer is kept in TPIDR_EL2 while the guest runs. The guest
 *   exit uses the host stack (SP_EL2 is not touched by the guest) for the
 *   two scratch registers it needs.
 *
 * Exceptions taken at EL2 itself are hypervisor bugs: they go to
 * el2_hyp_panic(type, esr, elr, far).
 *
 * FP/SIMD state is not switched: the hypervisor is built
 * -mgeneral-regs-only, so a guest's FP/SIMD registers stay live in
 * hardware across exits (one guest per physical CPU).
 *
 * Offsets: el2_offsets.h, checked against vcpu_state_t by el2.h.
 * ===========================================================================
 */

#include "el2_offsets.h"

#define HCR_EL2_HOST (1 << 31) /* RW: EL1 is AArch64; nothing else */

    .text

/* ===========================================================================
 * Vector table
 * ===========================================================================
 */

.macro hyp_panic_stub type
    .balign 0x80
    mov     x0, #\type
    mrs     x1, esr_el2
    mrs     x2, elr_el2
    mrs     x3, far_el2
    b       el2_hyp_panic
.endm

.macro guest_exit_stub type
    .balign 0x80
    stp     x0, x1, [sp, #-16]!
    mov     x0, #\type
    b       el2_guest_exit
.endm

    .balign 0x800
    .globl  el2_vectors
    .type   el2_vectors, %function
el2_vectors:
    /* Current EL with SP_EL0 */
    hyp_panic_stub 0
    hyp_panic_stub 1
    hyp_panic_stub 2
    hyp_panic_stub 3
    /* Current EL with SP_ELx */
    hyp_panic_stub 0
    hyp_panic_stub 1
    hyp_panic_stub 2
    hyp_panic_stub 3
    /* Lower EL, AArch64 */
    guest_exit_stub 0       /* EL2_EXC_SYNC */
    guest_exit_stub 1       /* EL2_EXC_IRQ */
    guest_exit_stub 2       /* EL2_EXC_FIQ */
    guest_exit_stub 3       /* EL2_EXC_SERROR */
    /* Lower EL, AArch32: not supported (HCR_EL2.RW is always 1) */
    hyp_panic_stub 0x10
    hyp_panic_stub 0x11
    hyp_panic_stub 0x12
    hyp_panic_stub 0x13
    .size   el2_vectors, . - el2_vectors

/* ===========================================================================
 * EL1 system registers
 * ===========================================================================
 */

.macro sysreg_load reg, off
    ldr     x1, [x0, #\off]
    msr     \reg, x1
.endm

.macro sysreg_save reg, off
    mrs     x2, \reg
    str     x2, [x1, #\off]
.endm

/* ===========================================================================
 * uint64_t el2_vcpu_run(vcpu_state_t *vcpu)
 * ===========================================================================
 */
    .balign 4
    .globl  el2_vcpu_run
    .type   el2_vcpu_run, %function
el2_vcpu_run:
    /* Host callee-saved registers and SP */
    add     x1, x0, #VCPU_HOST_REGS
    stp     x19, x20, [x1, #0]
    stp     x21, x22, [x1, #16]
    stp     x23, x24, [x1, #32]
    stp     x25, x26, [x1, #48]
    stp     x27, x28, [x1, #64]
    stp     x29, x30, [x1, #80]
    mov     x2, sp
    str     x2, [x1, #96]

    msr     tpidr_el2, x0

    /* EL2 configuration for this vCPU */
    sysreg_load hcr_el2,    VCPU_HCR_EL2
    sysreg_load vttbr_el2,  VCPU_VTTBR_EL2
    sysreg_load vtcr_el2,   VCPU_VTCR_EL2
    sysreg_load vmpidr_el2, VCPU_VMPIDR_EL2
    sysreg_load vpidr_el2,  VCPU_VPIDR_EL2

    /* EL1 system registers */
    sysreg_load sctlr_el1,      VCPU_SYS_SCTLR_EL1
    sysreg_load cpacr_el1,      VCPU_SYS_CPACR_EL1
    sysreg_load ttbr0_el1,      VCPU_SYS_TTBR0_EL1
    sysreg_load ttbr1_el1,      VCPU_SYS_TTBR1_EL1
    sysreg_load tcr_el1,        VCPU_SYS_TCR_EL1
    sysreg_load esr_el1,        VCPU_SYS_ESR_EL1
    sysreg_load afsr0_el1,      VCPU_SYS_AFSR0_EL1
    sysreg_load afsr1_el1,      VCPU_SYS_AFSR1_EL1
    sysreg_load far_el1,        VCPU_SYS_FAR_EL1
    sysreg_load mair_el1,       VCPU_SYS_MAIR_EL1
    sysreg_load vbar_el1,       VCPU_SYS_VBAR_EL1
    sysreg_load contextidr_el1, VCPU_SYS_CONTEXTIDR_EL1
    sysreg_load tpidr_el0,      VCPU_SYS_TPIDR_EL0
    sysreg_load tpidrro_el0,    VCPU_SYS_TPIDRRO_EL0
    sysreg_load tpidr_el1,      VCPU_SYS_TPIDR_EL1
    sysreg_load amair_el1,      VCPU_SYS_AMAIR_EL1
    sysreg_load cntkctl_el1,    VCPU_SYS_CNTKCTL_EL1
    sysreg_load par_el1,        VCPU_SYS_PAR_EL1
    sysreg_load cntvoff_el2,    VCPU_SYS_CNTVOFF_EL2
    sysreg_load cntv_cval_el0,  VCPU_SYS_CNTV_CVAL_EL0
    sysreg_load cntv_ctl_el0,   VCPU_SYS_CNTV_CTL_EL0

    /* EL1 state, then where the guest resumes */
    sysreg_load sp_el0,   VCPU_GP_SP_EL0
    sysreg_load sp_el1,   VCPU_GP_SP_EL1
    sysreg_load elr_el1,  VCPU_GP_ELR_EL1
    sysreg_load spsr_el1, VCPU_GP_SPSR_EL1
    sysreg_load elr_el2,  VCPU_GP_PC
    sysreg_load spsr_el2, VCPU_GP_PSTATE
    isb

    /* Guest x2-x30, then x0/x1 (x0 is the base until the last load) */
    ldp     x2, x3,   [x0, #VCPU_GP_X2]
    ldp     x4, x5,   [x0, #VCPU_GP_X4]
    ldp     x6, x7,   [x0, #VCPU_GP_X6]
    ldp     x8, x9,   [x0, #VCPU_GP_X8]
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
    ldr     x30,      [x0, #VCPU_GP_X30]
    ldp     x0, x1,   [x0, #VCPU_GP_X0]
    eret
    dsb     nsh             /* no speculation past ERET */
    isb
    .size   el2_vcpu_run, . - el2_vcpu_run

/* ===========================================================================
 * Guest exit. x0 = exception type; guest x0/x1 pushed on the host stack.
 * ===========================================================================
 */
    .balign 4
    .type   el2_guest_exit, %function
el2_guest_exit:
    mrs     x1, tpidr_el2
    str     x0, [x1, #VCPU_EXIT_REASON]

    stp     x2, x3,   [x1, #VCPU_GP_X2]
    stp     x4, x5,   [x1, #VCPU_GP_X4]
    stp     x6, x7,   [x1, #VCPU_GP_X6]
    stp     x8, x9,   [x1, #VCPU_GP_X8]
    stp     x10, x11, [x1, #VCPU_GP_X10]
    stp     x12, x13, [x1, #VCPU_GP_X12]
    stp     x14, x15, [x1, #VCPU_GP_X14]
    stp     x16, x17, [x1, #VCPU_GP_X16]
    stp     x18, x19, [x1, #VCPU_GP_X18]
    stp     x20, x21, [x1, #VCPU_GP_X20]
    stp     x22, x23, [x1, #VCPU_GP_X22]
    stp     x24, x25, [x1, #VCPU_GP_X24]
    stp     x26, x27, [x1, #VCPU_GP_X26]
    stp     x28, x29, [x1, #VCPU_GP_X28]
    str     x30,      [x1, #VCPU_GP_X30]
    ldp     x2, x3, [sp], #16
    stp     x2, x3,   [x1, #VCPU_GP_X0]

    /* EL1 state and where the guest stopped */
    sysreg_save sp_el0,   VCPU_GP_SP_EL0
    sysreg_save sp_el1,   VCPU_GP_SP_EL1
    sysreg_save elr_el1,  VCPU_GP_ELR_EL1
    sysreg_save spsr_el1, VCPU_GP_SPSR_EL1
    sysreg_save elr_el2,  VCPU_GP_PC
    sysreg_save spsr_el2, VCPU_GP_PSTATE

    /* Exit syndrome */
    sysreg_save esr_el2,   VCPU_ESR_EL2
    sysreg_save far_el2,   VCPU_FAR_EL2
    sysreg_save hpfar_el2, VCPU_HPFAR_EL2

    /* EL1 system registers */
    sysreg_save sctlr_el1,      VCPU_SYS_SCTLR_EL1
    sysreg_save cpacr_el1,      VCPU_SYS_CPACR_EL1
    sysreg_save ttbr0_el1,      VCPU_SYS_TTBR0_EL1
    sysreg_save ttbr1_el1,      VCPU_SYS_TTBR1_EL1
    sysreg_save tcr_el1,        VCPU_SYS_TCR_EL1
    sysreg_save esr_el1,        VCPU_SYS_ESR_EL1
    sysreg_save afsr0_el1,      VCPU_SYS_AFSR0_EL1
    sysreg_save afsr1_el1,      VCPU_SYS_AFSR1_EL1
    sysreg_save far_el1,        VCPU_SYS_FAR_EL1
    sysreg_save mair_el1,       VCPU_SYS_MAIR_EL1
    sysreg_save vbar_el1,       VCPU_SYS_VBAR_EL1
    sysreg_save contextidr_el1, VCPU_SYS_CONTEXTIDR_EL1
    sysreg_save tpidr_el0,      VCPU_SYS_TPIDR_EL0
    sysreg_save tpidrro_el0,    VCPU_SYS_TPIDRRO_EL0
    sysreg_save tpidr_el1,      VCPU_SYS_TPIDR_EL1
    sysreg_save amair_el1,      VCPU_SYS_AMAIR_EL1
    sysreg_save cntkctl_el1,    VCPU_SYS_CNTKCTL_EL1
    sysreg_save par_el1,        VCPU_SYS_PAR_EL1
    sysreg_save cntv_cval_el0,  VCPU_SYS_CNTV_CVAL_EL0
    sysreg_save cntv_ctl_el0,   VCPU_SYS_CNTV_CTL_EL0

    /* Back to the host's EL2 configuration */
    mov     x2, #HCR_EL2_HOST
    msr     hcr_el2, x2
    isb

    /* Host registers; return the exception type */
    add     x2, x1, #VCPU_HOST_REGS
    ldp     x19, x20, [x2, #0]
    ldp     x21, x22, [x2, #16]
    ldp     x23, x24, [x2, #32]
    ldp     x25, x26, [x2, #48]
    ldp     x27, x28, [x2, #64]
    ldp     x29, x30, [x2, #80]
    ldr     x3, [x2, #96]
    mov     sp, x3
    ldr     x0, [x1, #VCPU_EXIT_REASON]
    ret
    .size   el2_guest_exit, . - el2_guest_exit
