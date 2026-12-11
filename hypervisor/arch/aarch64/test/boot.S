/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 boot test: entry
 * File: hypervisor/arch/aarch64/test/boot.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * QEMU (-M virt,virtualization=on -kernel qv_test.elf) starts the ELF at
 * EL2 with the MMU off. CPU 0 gets a stack, clears .bss and calls
 * qv_test_main(); any other CPU parks.
 * ===========================================================================
 */

    .section .text.boot, "ax"
    .globl  _start
_start:
    msr     daifset, #0xf
    mrs     x1, mpidr_el1
    and     x1, x1, #0xFF
    cbnz    x1, park

    adrp    x0, qv_stack_top
    add     x0, x0, :lo12:qv_stack_top
    mov     sp, x0

    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
1:  cmp     x0, x1
    b.hs    2f
    str     xzr, [x0], #8
    b       1b

2:  bl      qv_test_main
park:
    wfe
    b       park

    .section .bss
    .balign 16
qv_stack:
    .space  0x8000
    .globl  qv_stack_top
qv_stack_top:
