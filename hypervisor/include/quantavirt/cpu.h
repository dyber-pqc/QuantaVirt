/* ===========================================================================
 * QuantaVirt Hypervisor - CPU Detection and Virtualization
 * File: hypervisor/include/quantavirt/cpu.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * CPU identification, feature detection, and virtualization initialization
 * for x86_64 (Intel VMX / AMD SVM) and ARM64 (VHE) platforms.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CPU_H
#define QUANTAVIRT_CPU_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Architecture Constants
 * ===========================================================================
 * Note: ARCH_X86_64 and ARCH_AARCH64 are defined in <quantavirt/types.h>.
 * Re-declared here with guards for standalone inclusion convenience.
 */

#ifndef ARCH_X86_64
#define ARCH_X86_64     1
#endif
#ifndef ARCH_AARCH64
#define ARCH_AARCH64    2
#endif

/* ===========================================================================
 * CPU Information Structure
 * ===========================================================================
 */

typedef struct {
    char        vendor_string[64];      /* CPU vendor string (e.g. "GenuineIntel") */
    char        model_string[128];      /* CPU model name string */
    uint32_t    cores;                  /* Number of physical cores */
    uint32_t    threads;                /* Number of logical threads */
    bool        has_vmx;                /* Intel VMX support */
    bool        has_svm;                /* AMD SVM support */
    bool        has_vhe;                /* ARM VHE support */
    uint32_t    family;                 /* CPU family ID */
    uint32_t    model;                  /* CPU model ID */
    uint32_t    stepping;               /* CPU stepping */
} cpu_info_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * cpu_identify - Detect and populate CPU information
 * @info: Pointer to cpu_info_t structure to fill
 *
 * Returns 0 on success, negative errno on failure.
 */
int cpu_identify(cpu_info_t *info);

/**
 * cpu_virt_init - Initialize x86_64 hardware virtualization (VMX or SVM)
 *
 * Returns 0 on success, negative errno on failure.
 */
int cpu_virt_init(void);

/**
 * arm_virt_init - Initialize ARM64 virtualization (VHE/EL2)
 *
 * Returns 0 on success, negative errno on failure.
 */
int arm_virt_init(void);

#endif /* QUANTAVIRT_CPU_H */
