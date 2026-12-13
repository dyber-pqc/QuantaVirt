/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 secondary CPU bring-up
 * File: hypervisor/arch/aarch64/el2/el2_smp.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * See el2_smp.h.
 * ===========================================================================
 */

#include "el2_smp.h"
#include "../include/aarch64_hw.h"

#define PSCI_0_2_FN64_CPU_ON 0xC4000003ULL
#define PSCI_0_2_FN_SYSTEM_OFF 0x84000008ULL
#define PSCI_0_2_FN_SYSTEM_RESET 0x84000009ULL

void el2_cpu_boot_init(el2_cpu_boot_t *boot, const el2_mmu_t *mmu,
                       uint64_t stack_top, void (*fn)(void *), void *arg) {
    boot->mair = mmu->mair;
    boot->tcr = mmu->tcr;
    boot->ttbr0 = mmu->ttbr0;
    boot->stack_top = stack_top;
    boot->fn = fn;
    boot->arg = arg;
}

int64_t el2_cpu_on(uint64_t mpidr, el2_cpu_boot_t *boot, uint64_t stack_size) {
    /* The new CPU reads *boot with its MMU off, and writes its stack with
     * the MMU off until el2_secondary_entry turns it on: nothing of
     * either may be left only in (or stale in) a cache. */
    dcache_clean_poc(boot, sizeof(*boot));
    dcache_clean_inval_poc(boot->stack_top - stack_size, stack_size);

    return el2_psci_smc(PSCI_0_2_FN64_CPU_ON, mpidr & 0xFF00FFFFFFULL,
                        virt_to_phys_impl((void *)(uintptr_t)el2_secondary_entry),
                        virt_to_phys_impl(boot));
}

uint32_t el2_cpu_index(void) {
    uint64_t mpidr = read_sysreg(mpidr_el1);
    return (uint32_t)(((mpidr >> 8) & 0xFF) * 16 + (mpidr & 0xFF));
}

void el2_system_off(void) {
    el2_psci_smc(PSCI_0_2_FN_SYSTEM_OFF, 0, 0, 0);
    for (;;) {
        cpu_wfe();
    }
}

void el2_system_reset(void) {
    el2_psci_smc(PSCI_0_2_FN_SYSTEM_RESET, 0, 0, 0);
    for (;;) {
        cpu_wfe();
    }
}
