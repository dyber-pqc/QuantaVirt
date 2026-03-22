/* ===========================================================================
 * QuantaVirt Hypervisor - MDS and TAA Mitigations
 * File: security/side_channel/mds_taa.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Microarchitectural Data Sampling (MDS) and TSX Asynchronous Abort (TAA)
 * mitigations for the hypervisor vmentry/vmexit boundary.
 *
 * MDS (CVE-2018-12126/12127/12130, CVE-2019-11091):
 *   Speculative execution can leak data from internal CPU buffers (store
 *   buffers, fill buffers, load ports). Mitigation: execute VERW instruction
 *   on vmexit which clears these buffers on CPUs with MD_CLEAR.
 *
 * TAA (CVE-2019-11135):
 *   TSX transactions can asynchronously abort and leak data similar to MDS.
 *   Mitigation: disable TSX via IA32_TSX_CTRL MSR, or rely on MD_CLEAR
 *   (VERW) if TAA_NO is not set.
 *
 * Reference: Intel MDS mitigation guidance (June 2019)
 * Reference: Intel TAA mitigation guidance (November 2019)
 */

#include "side_channel.h"

#include <stdio.h>
#include <stdint.h>

/* ===========================================================================
 * MSR Definitions
 * ===========================================================================
 */

#define MSR_IA32_TSX_CTRL           0x122
#define TSX_CTRL_RTM_DISABLE        (1ULL << 0)     /* Disable RTM */
#define TSX_CTRL_CPUID_CLEAR        (1ULL << 1)     /* Hide TSX from CPUID */

#define MSR_IA32_ARCH_CAPABILITIES  0x10A
#define ARCH_CAP_MDS_NO             (1ULL << 5)     /* Not affected by MDS */
#define ARCH_CAP_TAA_NO             (1ULL << 8)     /* Not affected by TAA */
#define ARCH_CAP_TSX_CTRL_MSR       (1ULL << 7)     /* TSX_CTRL MSR supported */

/* ===========================================================================
 * x86 Helpers
 * ===========================================================================
 */

static inline void wrmsr(uint32_t msr, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

static inline uint64_t rdmsr_val(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

/* ===========================================================================
 * Detection
 * ===========================================================================
 */

/**
 * Detect MDS/TAA mitigation capabilities.
 */
uint32_t mds_taa_detect(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t caps = 0;
    uint64_t arch_caps;

    /* Check for MD_CLEAR via CPUID leaf 7, subleaf 0, EDX bit 10 */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(7), "c"(0));

    if (edx & (1U << 10)) {
        caps |= MITIGATION_CAP_MD_CLEAR;
    }

    /* Check IA32_ARCH_CAPABILITIES for MDS_NO and TAA_NO */
    /* First check if IA32_ARCH_CAPABILITIES exists (CPUID.7.0:EDX[29]) */
    if (edx & (1U << 29)) {
        arch_caps = rdmsr_val(MSR_IA32_ARCH_CAPABILITIES);

        if (arch_caps & ARCH_CAP_MDS_NO) {
            caps |= MITIGATION_CAP_MDS_NO;
        }
        if (arch_caps & ARCH_CAP_TAA_NO) {
            caps |= MITIGATION_CAP_TAA_NO;
        }
        if (arch_caps & ARCH_CAP_TSX_CTRL_MSR) {
            caps |= MITIGATION_CAP_TSX_CTRL;
        }
    }

    return caps;
}

/* ===========================================================================
 * Mitigation Application
 * ===========================================================================
 */

/**
 * Clear CPU internal buffers via VERW instruction.
 *
 * On CPUs with MD_CLEAR, the VERW instruction clears store buffers,
 * fill buffers, and load ports of potentially stale data. This prevents
 * MDS and TAA attacks from leaking data across security boundaries.
 *
 * The operand is a writable data segment selector (DS is always valid).
 */
void mds_clear_buffers(void)
{
    /* VERW with DS selector clears CPU buffers on MD_CLEAR-capable CPUs.
     * The memory operand must point to a writable segment descriptor. */
    uint16_t ds = 0;
    __asm__ volatile("verw %0" : : "m"(ds) : "cc");
}

/**
 * Disable Intel TSX (Transactional Synchronization Extensions).
 *
 * TSX allows speculative execution within transactions that can
 * asynchronously abort, potentially leaking data via TAA. Disabling
 * TSX eliminates this attack vector entirely.
 *
 * @param disable   1 to disable TSX, 0 to enable
 */
void mds_taa_disable_tsx(int disable)
{
    uint64_t val = rdmsr_val(MSR_IA32_TSX_CTRL);

    if (disable) {
        val |= TSX_CTRL_RTM_DISABLE | TSX_CTRL_CPUID_CLEAR;
    } else {
        val &= ~(TSX_CTRL_RTM_DISABLE | TSX_CTRL_CPUID_CLEAR);
    }

    wrmsr(MSR_IA32_TSX_CTRL, val);
}

/**
 * Apply MDS/TAA mitigations on vmexit.
 *
 * Execute VERW to clear CPU buffers if the CPU is affected by MDS/TAA
 * and the policy requires it.
 */
void mds_taa_on_vmexit(const mitigation_policy_t *policy, uint32_t caps)
{
    if (!policy) return;

    /* Skip if CPU is not affected */
    if (caps & MITIGATION_CAP_MDS_NO) {
        return;
    }

    /* Clear CPU buffers via VERW */
    if (policy->mds_clear && (caps & MITIGATION_CAP_MD_CLEAR)) {
        mds_clear_buffers();
    }
}

/**
 * Apply TSX disable policy.
 * Called during VM setup if tsx_disabled is set in the policy.
 */
void mds_taa_configure_tsx(const mitigation_policy_t *policy, uint32_t caps)
{
    if (!policy) return;

    if (policy->tsx_disabled && (caps & MITIGATION_CAP_TSX_CTRL)) {
        mds_taa_disable_tsx(1);
    }
}
