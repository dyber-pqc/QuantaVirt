/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 FP/SIMD state save and restore
 * File: hypervisor/arch/aarch64/el2/fpsimd.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * void fpsimd_save(vcpu_fp_regs_t *fp)      Q0-Q31, FPSR, FPCR -> *fp
 * void fpsimd_restore(const vcpu_fp_regs_t *fp)
 *
 * The only hypervisor code that touches FP/SIMD registers (the C code is
 * built -mgeneral-regs-only). Called by vm.c's lazy switch with
 * CPTR_EL2.TFP clear, or the accesses would trap to EL2 itself.
 * Layout: vcpu_fp_regs_t in el2.h (q[32] at 0, fpsr at 512, fpcr at 516).
 * ===========================================================================
 */

#define FP_FPSR 512
#define FP_FPCR 516

    .text
    .balign 4
    .globl  fpsimd_save
    .type   fpsimd_save, %function
fpsimd_save:
    stp     q0, q1,   [x0, #0]
    stp     q2, q3,   [x0, #32]
    stp     q4, q5,   [x0, #64]
    stp     q6, q7,   [x0, #96]
    stp     q8, q9,   [x0, #128]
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
    str     w1, [x0, #FP_FPSR]
    mrs     x1, fpcr
    str     w1, [x0, #FP_FPCR]
    ret
    .size   fpsimd_save, . - fpsimd_save

    .balign 4
    .globl  fpsimd_restore
    .type   fpsimd_restore, %function
fpsimd_restore:
    ldp     q0, q1,   [x0, #0]
    ldp     q2, q3,   [x0, #32]
    ldp     q4, q5,   [x0, #64]
    ldp     q6, q7,   [x0, #96]
    ldp     q8, q9,   [x0, #128]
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
    ldr     w1, [x0, #FP_FPSR]
    msr     fpsr, x1
    ldr     w1, [x0, #FP_FPCR]
    msr     fpcr, x1
    ret
    .size   fpsimd_restore, . - fpsimd_restore
