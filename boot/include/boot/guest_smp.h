/* ===========================================================================
 * QuantaVirt Hypervisor - Guest SMP (Multi-vCPU) Support
 * File: boot/include/boot/guest_smp.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GUEST_SMP_H
#define QUANTAVIRT_BOOT_GUEST_SMP_H

#include <boot/types.h>
#include <boot/svm.h>

#define GUEST_SMP_MAX_CPUS  4

/* AP (Application Processor) states */
typedef enum {
    AP_STATE_DISABLED,      /* Not yet created */
    AP_STATE_WAIT_INIT,     /* Created, waiting for INIT IPI */
    AP_STATE_WAIT_SIPI,     /* INIT received, waiting for SIPI */
    AP_STATE_RUNNING,       /* Running (has startup vector) */
    AP_STATE_HALTED,        /* Ran HLT, waiting to be woken */
} ap_state_t;

/**
 * Initialize SMP subsystem for guest.
 * Creates AP vCPUs sharing the BSP's NPT.
 *
 * @param bsp       BSP vCPU (used to share NPT)
 * @param num_cpus  Total CPUs including BSP (2-4)
 * @return 0 on success
 */
int guest_smp_init(svm_vcpu_t *bsp, int num_cpus);

/**
 * Handle LAPIC ICR write (INIT/SIPI delivery).
 * Called from the LAPIC MMIO write handler when ICR_LO is written.
 *
 * @param bsp       BSP vCPU issuing the IPI
 * @param icr_lo    ICR low dword (delivery mode, vector, etc.)
 * @param icr_hi    ICR high dword (destination APIC ID)
 */
void guest_smp_handle_icr(svm_vcpu_t *bsp, uint32_t icr_lo, uint32_t icr_hi);

/**
 * Get a runnable AP vCPU (one that has been SIPI'd and not halted).
 * Returns NULL if no AP is runnable.
 */
svm_vcpu_t *guest_smp_get_runnable_ap(void);

/**
 * Mark an AP as halted (called when AP executes HLT).
 *
 * @param vcpu  The AP vCPU that halted
 */
void guest_smp_ap_halted(svm_vcpu_t *vcpu);

/**
 * Check if a vCPU is the BSP.
 */
bool guest_smp_is_bsp(svm_vcpu_t *vcpu);

/**
 * Get the number of configured guest CPUs.
 */
int guest_smp_num_cpus(void);

#endif /* QUANTAVIRT_BOOT_GUEST_SMP_H */
