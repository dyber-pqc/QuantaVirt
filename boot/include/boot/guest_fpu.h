/* ===========================================================================
 * QuantaVirt Hypervisor - Guest FPU/SIMD state switching
 * File: boot/include/boot/guest_fpu.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * VMRUN and VM entry do not switch x87/SSE/AVX state, and the hypervisor is
 * compiled with SSE enabled, so host code between two VM exits overwrites
 * the guest's XMM registers and can leave host data in them for the guest
 * to read. Each vCPU therefore has its own save area:
 *
 *   guest_fpu_enter()  load the vCPU's state and its XCR0, right before
 *                      VMRUN / VMLAUNCH / VMRESUME;
 *   guest_fpu_exit()   save it, right after the exit, then put every
 *                      component back in its initial state, so no guest
 *                      value reaches the host or the next vCPU.
 *
 * Both run with interrupts held (inside CLGI on SVM, with RFLAGS.IF clear
 * on VMX): an interrupt handler in between would use SSE on live guest
 * state. guest_fpu.c is compiled with -mgeneral-regs-only so that these
 * functions cannot touch the registers they are saving.
 *
 * With XSAVE the area covers every XCR0 feature the CPU supports (CPUID
 * 0Dh); without it, FXSAVE (x87 and SSE).
 * ===========================================================================
 */

#ifndef BOOT_GUEST_FPU_H
#define BOOT_GUEST_FPU_H

#include <boot/types.h>
#include <boot/svm.h>

/* A zeroed save area in the initial state (FCW 0x37F, MXCSR 0x1F80), or
 * NULL when out of memory. Free it with guest_fpu_free(). */
void *guest_fpu_alloc(void);
void guest_fpu_free(void *area);

/* Load @area and @guest_xcr0 (0 means the reset value, x87 only). */
void guest_fpu_enter(void *area, uint64_t guest_xcr0);

/* Save into @area, then reset the FPU/SIMD registers. */
void guest_fpu_exit(void *area);

/* Called by svm_vmrun_asm with GIF clear: the vCPU's fpu_area and xcr0. */
void guest_fpu_svm_enter(svm_vcpu_t *vcpu);
void guest_fpu_svm_exit(svm_vcpu_t *vcpu);

/* Bytes per save area (0 before the first guest_fpu_alloc()). */
uint32_t guest_fpu_area_size(void);

#endif /* BOOT_GUEST_FPU_H */
