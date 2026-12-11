/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 vcpu_state_t offsets for el2_entry.S
 * File: hypervisor/arch/aarch64/el2/el2_offsets.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Included by el2_entry.S and by el2.h, which _Static_asserts every one of
 * these against offsetof() on the C structure.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_EL2_OFFSETS_H
#define QUANTAVIRT_AARCH64_EL2_OFFSETS_H

/* gp: x0-x30, then EL1 stack pointers / exception state, PC, PSTATE */
#define VCPU_GP_X0 0
#define VCPU_GP_X2 16
#define VCPU_GP_X4 32
#define VCPU_GP_X6 48
#define VCPU_GP_X8 64
#define VCPU_GP_X10 80
#define VCPU_GP_X12 96
#define VCPU_GP_X14 112
#define VCPU_GP_X16 128
#define VCPU_GP_X18 144
#define VCPU_GP_X20 160
#define VCPU_GP_X22 176
#define VCPU_GP_X24 192
#define VCPU_GP_X26 208
#define VCPU_GP_X28 224
#define VCPU_GP_X30 240
#define VCPU_GP_SP_EL0 248
#define VCPU_GP_SP_EL1 256
#define VCPU_GP_ELR_EL1 264
#define VCPU_GP_SPSR_EL1 272
#define VCPU_GP_PC 280
#define VCPU_GP_PSTATE 288

/* hypervisor configuration */
#define VCPU_HCR_EL2 296
#define VCPU_VTTBR_EL2 304
#define VCPU_VTCR_EL2 312
#define VCPU_VMPIDR_EL2 320
#define VCPU_VPIDR_EL2 328

/* exit information */
#define VCPU_EXIT_REASON 336
#define VCPU_ESR_EL2 344
#define VCPU_FAR_EL2 352
#define VCPU_HPFAR_EL2 360

/* host x19-x30 (12 regs) and SP while the guest runs */
#define VCPU_HOST_REGS 368
#define VCPU_HOST_REGS_SIZE 104

/* EL1 system registers (vcpu_sys_regs_t) */
#define VCPU_SYS 480
#define VCPU_SYS_SCTLR_EL1 (VCPU_SYS + 0)
#define VCPU_SYS_CPACR_EL1 (VCPU_SYS + 16)
#define VCPU_SYS_TTBR0_EL1 (VCPU_SYS + 24)
#define VCPU_SYS_TTBR1_EL1 (VCPU_SYS + 32)
#define VCPU_SYS_TCR_EL1 (VCPU_SYS + 40)
#define VCPU_SYS_ESR_EL1 (VCPU_SYS + 48)
#define VCPU_SYS_AFSR0_EL1 (VCPU_SYS + 56)
#define VCPU_SYS_AFSR1_EL1 (VCPU_SYS + 64)
#define VCPU_SYS_FAR_EL1 (VCPU_SYS + 72)
#define VCPU_SYS_MAIR_EL1 (VCPU_SYS + 80)
#define VCPU_SYS_VBAR_EL1 (VCPU_SYS + 88)
#define VCPU_SYS_CONTEXTIDR_EL1 (VCPU_SYS + 96)
#define VCPU_SYS_TPIDR_EL0 (VCPU_SYS + 104)
#define VCPU_SYS_TPIDRRO_EL0 (VCPU_SYS + 112)
#define VCPU_SYS_TPIDR_EL1 (VCPU_SYS + 120)
#define VCPU_SYS_AMAIR_EL1 (VCPU_SYS + 128)
#define VCPU_SYS_CNTKCTL_EL1 (VCPU_SYS + 136)
#define VCPU_SYS_PAR_EL1 (VCPU_SYS + 144)
#define VCPU_SYS_CNTVOFF_EL2 (VCPU_SYS + 160)
#define VCPU_SYS_CNTV_CVAL_EL0 (VCPU_SYS + 168)
#define VCPU_SYS_CNTV_CTL_EL0 (VCPU_SYS + 176)

#endif /* QUANTAVIRT_AARCH64_EL2_OFFSETS_H */
