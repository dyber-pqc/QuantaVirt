/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 secondary CPU entry
 * File: hypervisor/arch/aarch64/el2/el2_smp_entry.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * void el2_secondary_entry(void)   x0 = el2_cpu_boot_t * (see el2_smp.h)
 * int64_t el2_psci_smc(fn, a1, a2, a3)
 * ===========================================================================
 */

#include "el2_smp.h"

/* SCTLR_EL2 (el2_mmu.h): RES1 | M | C | SA | I, with A, WXN and EE clear */
#define SCTLR_EL2_ON 0x30C5183DULL
#define SCTLR_EL2_OFF_MASK ((1 << 1) | (1 << 19) | (1 << 25))

    .text
    .balign 4
    .globl  el2_secondary_entry
    .type   el2_secondary_entry, %function
el2_secondary_entry:
    msr     daifset, #0xf
    mov     x19, x0

    /* MMU on with the boot CPU's tables. The block was cleaned to memory
     * by the boot CPU; with the MMU off these loads read memory. */
    ldr     x1, [x19, #EL2_BOOT_MAIR]
    msr     mair_el2, x1
    ldr     x1, [x19, #EL2_BOOT_TCR]
    msr     tcr_el2, x1
    ldr     x1, [x19, #EL2_BOOT_TTBR0]
    msr     ttbr0_el2, x1
    isb
    tlbi    alle2
    dsb     ish
    ic      iallu
    dsb     ish
    isb
    mrs     x1, sctlr_el2
    ldr     x2, =SCTLR_EL2_ON
    orr     x1, x1, x2
    ldr     x2, =SCTLR_EL2_OFF_MASK
    bic     x1, x1, x2
    msr     sctlr_el2, x1
    isb

    ldr     x1, [x19, #EL2_BOOT_STACK]
    mov     sp, x1
    mov     x29, xzr
    ldr     x2, [x19, #EL2_BOOT_FN]
    ldr     x0, [x19, #EL2_BOOT_ARG]
    blr     x2
1:  wfe
    b       1b
    .size   el2_secondary_entry, . - el2_secondary_entry

    .balign 4
    .globl  el2_psci_smc
    .type   el2_psci_smc, %function
el2_psci_smc:
    smc     #0
    ret
    .size   el2_psci_smc, . - el2_psci_smc

    .ltorg
