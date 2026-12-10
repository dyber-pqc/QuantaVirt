/* ===========================================================================
 * QuantaVirt Hypervisor - Spectre v2 Mitigations
 * File: security/side_channel/spectre_v2.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Spectre v2 (Branch Target Injection / CVE-2017-5715) mitigations:
 *
 * - IBPB (Indirect Branch Prediction Barrier): issued when a CPU enters a
 *   different vCPU than the one it ran last, so one guest cannot steer
 *   another's indirect branches. Written to IA32_PRED_CMD MSR (0x49).
 *
 * - IBRS (Indirect Branch Restricted Speculation): stops guest-trained
 *   predictions from steering host indirect branches. Set in
 *   IA32_SPEC_CTRL MSR (0x48) once per CPU with enhanced IBRS, and again
 *   after every VM exit without it.
 *
 * - STIBP (Single Thread Indirect Branch Predictor): Prevents cross-
 *   thread prediction sharing on SMT systems. Also via IA32_SPEC_CTRL.
 *
 * Reference: Intel Spectre v2 mitigation guidance
 * Reference: AMD Speculative Store Bypass guidance
 */

#include "side_channel.h"
#include "sc_x86.h"

/* IA32_PRED_CMD */
#define PRED_CMD_IBPB           (1ULL << 0)

/* CPUID.80000008h:EBX (AMD) */
#define AMD_EBX_IBPB            (1U << 12)
#define AMD_EBX_IBRS            (1U << 14)
#define AMD_EBX_STIBP           (1U << 15)
#define AMD_EBX_IBRS_ALWAYS_ON  (1U << 16)
#define AMD_EBX_SSBD            (1U << 24)

/* ===========================================================================
 * Detection
 * ===========================================================================
 */

/* Spectre v2 / SSB capabilities. Intel enumerates IBRS and IBPB with one
 * bit (CPUID.7.EDX[26]); AMD enumerates each in CPUID.80000008h:EBX. Each
 * bit also says that IA32_SPEC_CTRL / IA32_PRED_CMD exist. */
uint32_t spectre_v2_detect(void)
{
    uint32_t edx7 = sc_cpuid7_edx();
    uint32_t amd = sc_cpuid_80000008_ebx();
    uint32_t caps = 0;

    if (edx7 & CPUID7_EDX_IBRS_IBPB)
        caps |= MITIGATION_CAP_IBPB | MITIGATION_CAP_IBRS;
    if (edx7 & CPUID7_EDX_STIBP)
        caps |= MITIGATION_CAP_STIBP;
    if (edx7 & CPUID7_EDX_SSBD)
        caps |= MITIGATION_CAP_SSBD;
    if (sc_arch_capabilities() & ARCH_CAP_IBRS_ALL)
        caps |= MITIGATION_CAP_EIBRS;

    if (amd & AMD_EBX_IBPB)
        caps |= MITIGATION_CAP_IBPB;
    if (amd & AMD_EBX_IBRS)
        caps |= MITIGATION_CAP_IBRS;
    if (amd & AMD_EBX_STIBP)
        caps |= MITIGATION_CAP_STIBP;
    if (amd & AMD_EBX_SSBD)
        caps |= MITIGATION_CAP_SSBD;
    if ((amd & AMD_EBX_IBRS) && (amd & AMD_EBX_IBRS_ALWAYS_ON))
        caps |= MITIGATION_CAP_EIBRS;

    return caps;
}

/* ===========================================================================
 * Mitigation Application (callers check the capability first)
 * ===========================================================================
 */

/* Indirect Branch Prediction Barrier: predictions trained before it
 * (by the previous guest) cannot steer indirect branches after it. */
void spectre_v2_ibpb(void)
{
    sc_wrmsr(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);
}

/* Write IA32_SPEC_CTRL. A full write, not read-modify-write: the host owns
 * the whole register (guests cannot access it), and without enhanced IBRS
 * Intel requires IBRS to be written with 1 after every transition to a more
 * privileged predictor mode, here every VM exit. */
void spectre_v2_write_spec_ctrl(uint64_t value)
{
    sc_wrmsr(MSR_IA32_SPEC_CTRL, value);
}
