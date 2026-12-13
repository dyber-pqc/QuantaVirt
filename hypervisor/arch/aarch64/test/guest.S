/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 boot test: the EL1 guest
 * File: hypervisor/arch/aarch64/test/guest.S
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Runs at EL1 under stage-2, MMU off, at IPA 0x40000000 (not where the
 * hypervisor put it in physical memory), so it only uses PC-relative
 * addressing. Each step ends with "hvc #1", x0 = step, x1/x2 = what the
 * guest saw; the host (qv_test_main.c) checks them. The IPA layout is in
 * qv_test.h.
 * ===========================================================================
 */

#include "qv_test.h"

#define ICC_PMR_EL1     S3_0_C4_C6_0
#define ICC_IAR1_EL1    S3_0_C12_C12_0
#define ICC_EOIR1_EL1   S3_0_C12_C12_1
#define ICC_IGRPEN1_EL1 S3_0_C12_C12_7

.macro report step
    mov     x0, #\step
    hvc     #1
.endm

/* 32-bit constant into a W/X register */
.macro mov32 reg, val
    movz    \reg, #((\val) & 0xFFFF)
    movk    \reg, #(((\val) >> 16) & 0xFFFF), lsl #16
.endm

    .section .guest, "ax"
    .balign 4096
    .globl  guest_entry
guest_entry:
    adr     x9, guest_stack_top
    mov     sp, x9
    adr     x9, guest_vectors
    msr     vbar_el1, x9
    isb

    /* PSCI_VERSION by HVC. ELR_EL2 already points past the HVC, so the
     * host must not step: if it did, "mov x5" would be skipped. */
    mov32   x0, 0x84000000
    mov     x5, #0
    hvc     #0
    mov     x5, #0x55
    mov     x1, x0
    mov     x2, x5
    report  STEP_PSCI_HVC

    /* The same by SMC, trapped by HCR_EL2.TSC: here the host steps. */
    mov32   x0, 0x84000000
    mov     x5, #0
    smc     #0
    mov     x5, #0x66
    mov     x1, x0
    mov     x2, x5
    report  STEP_PSCI_SMC

    /* Virtual UART: every byte stored is a stage-2 fault the host
     * forwards to the real PL011. */
    mov32   x10, GUEST_UART_IPA
    adr     x11, guest_msg
1:  ldr     w12, [x10, #0x18]       /* UARTFR: TXFF? */
    tbnz    w12, #5, 1b
    ldrb    w12, [x11], #1
    cbz     w12, 2f
    strb    w12, [x10]
    b       1b
2:  report  STEP_UART

    /* MMIO test device: a 32-bit load, a sign-extending 16-bit load into
     * an X register, and a 32-bit store. */
    mov32   x10, GUEST_TESTDEV_IPA
    ldr     w1, [x10, #TESTDEV_MAGIC]
    ldrsh   x2, [x10, #TESTDEV_NEG16]
    mov32   w3, TESTDEV_ECHO_VALUE
    str     w3, [x10, #TESTDEV_ECHO]
    report  STEP_MMIO

    /* Store to a stage-2 read-only page: permission fault; the host
     * makes it writable and lets the store retry. */
    mov32   x10, GUEST_RO_IPA
    mov32   x3, RO_VALUE
    str     x3, [x10, #RO_OFFSET]
    ldr     x1, [x10, #RO_OFFSET]
    report  STEP_RO

    /* 2 MiB block: read what the host left there, write back its
     * complement next to it. */
    mov32   x10, GUEST_BLOCK_IPA
    mov32   x11, BLOCK_OFFSET
    ldr     x1, [x10, x11]
    mvn     x2, x1
    add     x11, x11, #8
    str     x2, [x10, x11]
    report  STEP_BLOCK

    /* vGIC: program the virtual distributor (each access traps to the
     * host's vgic), configure the virtual CPU interface, unmask IRQs and
     * tell the host. It injects SPI 40; the guest takes it on re-entry. */
    mov32   x10, GUEST_GICD_IPA
    mov     w1, #0x12                   /* CTLR: EnableGrp1NS | ARE_NS */
    str     w1, [x10, #0x000]
    mov32   w1, (2 << ((TEST_SPI - 32) * 2))
    str     w1, [x10, #0xC08]           /* ICFGR2: SPI 40 edge */
    mov     w1, #TEST_SPI_PRIO
    strb    w1, [x10, #(0x400 + TEST_SPI)] /* IPRIORITYR byte */
    mov     w1, #(1 << (TEST_SPI - 32))
    str     w1, [x10, #0x104]           /* ISENABLER1 */
    mov     x1, #0xFF
    msr     ICC_PMR_EL1, x1
    mov     x1, #1
    msr     ICC_IGRPEN1_EL1, x1
    isb
    mov     x20, #0
    msr     daifclr, #2
    report  STEP_IRQ_READY
    mov     x9, #0x100000
3:  cbnz    x20, 4f
    subs    x9, x9, #1
    b.ne    3b
4:  msr     daifset, #2
    mov     x1, x20
    mov     x2, x21
    report  STEP_IRQ_DONE

    report  STEP_DONE
5:  b       5b

/* Any exception other than the expected IRQ */
guest_unexpected:
    mrs     x1, esr_el1
    mrs     x2, elr_el1
    report  STEP_GUEST_EXCEPTION
6:  b       6b

guest_irq:
    mrs     x20, ICC_IAR1_EL1
    mov     x21, #1                     /* handler ran */
    msr     ICC_EOIR1_EL1, x20
    isb
    eret

.macro vec target
    .balign 0x80
    b       \target
.endm

    .balign 0x800
guest_vectors:
    vec guest_unexpected    /* current EL, SP0: sync */
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected    /* current EL, SPx: sync */
    vec guest_irq           /* current EL, SPx: IRQ */
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected    /* lower EL */
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected
    vec guest_unexpected

guest_msg:
    .asciz  "guest: hello from EL1 through the virtual UART\n"

/* FP/SIMD switch test (qv_test_fp.c): two of these run as two vCPUs on
 * one physical CPU. x0 = a seed: fill V0, V15, V31 and FPCR's rounding
 * mode from it, let the other vCPU run (hvc #2), then report what the
 * registers hold now (hvc #3: x1-x3 the vector halves, x4 FPCR). */
    .balign 4
    .globl  fp_guest_entry
fp_guest_entry:
    mov     x19, x0
    mov     x1, #(3 << 20)          /* CPACR_EL1.FPEN: no EL1 trap */
    msr     cpacr_el1, x1
    isb
    dup     v0.2d, x19              /* first FP use: traps to EL2 */
    dup     v15.2d, x19
    dup     v31.2d, x19
    and     x1, x19, #0xC00000      /* FPCR.RMode */
    msr     fpcr, x1
    hvc     #2
    umov    x1, v0.d[1]
    umov    x2, v15.d[0]
    umov    x3, v31.d[1]
    mrs     x4, fpcr
    hvc     #3
1:  wfi
    b       1b

    .balign 4096
guest_stack:
    .space  4096
guest_stack_top:
