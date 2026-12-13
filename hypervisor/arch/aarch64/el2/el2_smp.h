/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 secondary CPU bring-up
 * File: hypervisor/arch/aarch64/el2/el2_smp.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * The boot CPU starts each other physical CPU with the firmware's PSCI
 * CPU_ON (SMC: at EL2 there is nobody to HVC to). The new CPU comes up at
 * EL2 with its MMU off in el2_secondary_entry, which:
 *
 *   - reads its el2_cpu_boot_t (MAIR/TCR/TTBR0, stack, function, argument)
 *     with the MMU off, so the boot CPU cleaned it to memory first;
 *   - turns the EL2 MMU on with the boot CPU's tables (invalidating
 *     nothing: the other CPUs' cached data is live);
 *   - switches to its stack and calls fn(arg) with interrupts masked.
 *
 * Offsets of el2_cpu_boot_t are used by el2_smp_entry.S and checked here.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_EL2_SMP_H
#define QUANTAVIRT_AARCH64_EL2_SMP_H

#define EL2_BOOT_MAIR 0
#define EL2_BOOT_TCR 8
#define EL2_BOOT_TTBR0 16
#define EL2_BOOT_STACK 24
#define EL2_BOOT_FN 32
#define EL2_BOOT_ARG 40

#ifndef __ASSEMBLER__
#include <stddef.h>
#include <stdint.h>

#include "el2_mmu.h"

typedef struct {
    uint64_t mair;
    uint64_t tcr;
    uint64_t ttbr0;
    uint64_t stack_top;
    void (*fn)(void *arg);
    void *arg;
} el2_cpu_boot_t;

_Static_assert(offsetof(el2_cpu_boot_t, mair) == EL2_BOOT_MAIR, "boot block");
_Static_assert(offsetof(el2_cpu_boot_t, tcr) == EL2_BOOT_TCR, "boot block");
_Static_assert(offsetof(el2_cpu_boot_t, ttbr0) == EL2_BOOT_TTBR0, "boot block");
_Static_assert(offsetof(el2_cpu_boot_t, stack_top) == EL2_BOOT_STACK, "boot block");
_Static_assert(offsetof(el2_cpu_boot_t, fn) == EL2_BOOT_FN, "boot block");
_Static_assert(offsetof(el2_cpu_boot_t, arg) == EL2_BOOT_ARG, "boot block");

/* PSCI return values (firmware and the guest-facing emulation) */
#define PSCI_RET_SUCCESS 0
#define PSCI_RET_NOT_SUPPORTED (-1)
#define PSCI_RET_INVALID_PARAMS (-2)
#define PSCI_RET_DENIED (-3)
#define PSCI_RET_ALREADY_ON (-4)
#define PSCI_RET_ON_PENDING (-5)
#define PSCI_RET_INTERNAL_FAILURE (-6)

/* el2_smp_entry.S: the CPU_ON entry point; x0 = el2_cpu_boot_t * */
void el2_secondary_entry(void);

/* Firmware PSCI call by SMC (function, three arguments). */
int64_t el2_psci_smc(uint64_t fn, uint64_t a1, uint64_t a2, uint64_t a3);

/*
 * Start the physical CPU mpidr at el2_secondary_entry with boot (and the
 * stack it names) prepared by the caller. boot, the stack and anything
 * else the new CPU reads before its MMU is on must be cleaned to memory;
 * el2_cpu_on cleans *boot and clean-invalidates stack_size bytes below
 * boot->stack_top. Returns the PSCI result.
 */
int64_t el2_cpu_on(uint64_t mpidr, el2_cpu_boot_t *boot, uint64_t stack_size);

/* Fill a boot block from the tables this (boot) CPU runs on. */
void el2_cpu_boot_init(el2_cpu_boot_t *boot, const el2_mmu_t *mmu,
                       uint64_t stack_top, void (*fn)(void *), void *arg);

/* This CPU's index: MPIDR Aff1 * 16 + Aff0 (QEMU virt with a GICv3: 16
 * CPUs a cluster). */
uint32_t el2_cpu_index(void);

/* PSCI SYSTEM_OFF / SYSTEM_RESET to the firmware. */
__attribute__((noreturn)) void el2_system_off(void);
__attribute__((noreturn)) void el2_system_reset(void);
#endif

#endif /* QUANTAVIRT_AARCH64_EL2_SMP_H */
