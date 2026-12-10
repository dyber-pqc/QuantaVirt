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
 *   buffers, fill buffers, load ports). Mitigation: execute VERW right
 *   before VM entry (so the guest cannot sample host data), which clears
 *   these buffers on CPUs with MD_CLEAR. On VMX entries that flush L1D the
 *   flush clears them too and VERW is skipped.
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
#include "sc_x86.h"

#define TSX_CTRL_RTM_DISABLE        (1ULL << 0)     /* Disable RTM */
#define TSX_CTRL_CPUID_CLEAR        (1ULL << 1)     /* Hide TSX from CPUID */

/* ===========================================================================
 * Detection
 * ===========================================================================
 */

/**
 * Detect MDS/TAA capabilities: MD_CLEAR (CPUID.7.EDX[10]) and, from
 * IA32_ARCH_CAPABILITIES, MDS_NO, TAA_NO and the TSX_CTRL MSR.
 */
uint32_t mds_taa_detect(void)
{
    uint32_t caps = 0;
    uint64_t arch_caps = sc_arch_capabilities();

    if (sc_cpuid7_edx() & CPUID7_EDX_MD_CLEAR)
        caps |= MITIGATION_CAP_MD_CLEAR;
    if (arch_caps & ARCH_CAP_MDS_NO)
        caps |= MITIGATION_CAP_MDS_NO;
    if (arch_caps & ARCH_CAP_TAA_NO)
        caps |= MITIGATION_CAP_TAA_NO;
    if (arch_caps & ARCH_CAP_TSX_CTRL_MSR)
        caps |= MITIGATION_CAP_TSX_CTRL;

    return caps;
}

/* ===========================================================================
 * Mitigation Application (callers check the capability first)
 * ===========================================================================
 */

/**
 * Clear store buffers, fill buffers and load ports (VERW on an MD_CLEAR
 * CPU), so a guest cannot sample data the host left in them.
 */
void mds_clear_buffers(void)
{
    /* Only the memory-operand form clears the buffers, whatever the
     * outcome of its permission check; use the current data selector
     * (read here, since the GDT is reloaded after detection). */
    uint16_t sel;

    __asm__ volatile("mov %%ds, %0" : "=r"(sel));
    __asm__ volatile("verw %0" : : "m"(sel) : "cc");
}

/**
 * Disable RTM on this logical CPU (IA32_TSX_CTRL), which removes the TAA
 * attack surface. Callers check MITIGATION_CAP_TSX_CTRL first.
 */
void mds_taa_disable_tsx(void)
{
    uint64_t val = sc_rdmsr(MSR_IA32_TSX_CTRL);

    sc_wrmsr(MSR_IA32_TSX_CTRL,
             val | TSX_CTRL_RTM_DISABLE | TSX_CTRL_CPUID_CLEAR);
}
