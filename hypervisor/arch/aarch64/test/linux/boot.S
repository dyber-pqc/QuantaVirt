/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Linux guest runner: entry
 * File: hypervisor/arch/aarch64/test/linux/boot.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * QEMU enters the boot CPU here at EL2 with the MMU off; the others start
 * powered off and come up through PSCI CPU_ON (el2_secondary_entry).
 * ===========================================================================
 */

    .section .text.boot, "ax"
    .globl  _start
_start:
    msr     daifset, #0xf
    mrs     x1, mpidr_el1
    and     x1, x1, #0xFFFF
    cbnz    x1, park

    adrp    x0, qv_linux_stack_top
    add     x0, x0, :lo12:qv_linux_stack_top
    mov     sp, x0

    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
1:  cmp     x0, x1
    b.hs    2f
    str     xzr, [x0], #8
    b       1b

2:  bl      qv_linux_main
park:
    wfe
    b       park

    .section .bss
    .balign 16
qv_linux_stack:
    .space  0x10000
    .globl  qv_linux_stack_top
qv_linux_stack_top:
