/* ===========================================================================
 * QuantaVirt Hypervisor - Spectre v2 Mitigations
 * File: security/side_channel/spectre_v2.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Spectre v2 (Branch Target Injection / CVE-2017-5715) mitigations:
 *
 * - IBPB (Indirect Branch Prediction Barrier): Flushes the branch
 *   predictor on vmexit so the guest cannot influence host predictions.
 *   Written to IA32_PRED_CMD MSR (0x49).
 *
 * - IBRS (Indirect Branch Restricted Speculation): Restricts indirect
 *   branch prediction while in host mode. Written to IA32_SPEC_CTRL
 *   MSR (0x48).
 *
 * - STIBP (Single Thread Indirect Branch Predictor): Prevents cross-
 *   thread prediction sharing on SMT systems. Also via IA32_SPEC_CTRL.
 *
 * Reference: Intel Spectre v2 mitigation guidance
 * Reference: AMD Speculative Store Bypass guidance
 */

#include "side_channel.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* ===========================================================================
 * MSR Definitions
 * ===========================================================================
 */

#define MSR_IA32_SPEC_CTRL      0x48    /* Speculation control */
#define MSR_IA32_PRED_CMD       0x49    /* Prediction command */

/* IA32_SPEC_CTRL bits */
#define SPEC_CTRL_IBRS          (1ULL << 0)     /* IBRS mode */
#define SPEC_CTRL_STIBP         (1ULL << 1)     /* STIBP mode */
#define SPEC_CTRL_SSBD          (1ULL << 2)     /* SSBD mode */

/* IA32_PRED_CMD bits */
#define PRED_CMD_IBPB           (1ULL << 0)     /* Issue IBPB barrier */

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

static inline uint64_t rdmsr_safe(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

/* ===========================================================================
 * Detection
 * ===========================================================================
 */

/* Detect Spectre v2 mitigation capabilities via CPUID */
uint32_t spectre_v2_detect(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t caps = 0;

    /* Intel: CPUID leaf 7, subleaf 0 — EDX bits */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(7), "c"(0));

    if (edx & (1U << 26)) caps |= MITIGATION_CAP_IBPB;     /* IBPB */
    if (edx & (1U << 26)) caps |= MITIGATION_CAP_IBRS;     /* IBRS */
    if (edx & (1U << 27)) caps |= MITIGATION_CAP_STIBP;    /* STIBP */
    if (edx & (1U << 31)) caps |= MITIGATION_CAP_SSBD;     /* SSBD */

    /* AMD: CPUID leaf 0x80000008 — EBX bits */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(0x80000008), "c"(0));

    if (ebx & (1U << 12)) caps |= MITIGATION_CAP_IBPB;     /* AMD IBPB */
    if (ebx & (1U << 14)) caps |= MITIGATION_CAP_IBRS;     /* AMD IBRS */
    if (ebx & (1U << 15)) caps |= MITIGATION_CAP_STIBP;    /* AMD STIBP */
    if (ebx & (1U << 24)) caps |= MITIGATION_CAP_SSBD;     /* AMD SSBD */

    return caps;
}

/* ===========================================================================
 * Mitigation Application
 * ===========================================================================
 */

/**
 * Issue IBPB barrier to flush indirect branch predictor.
 * Should be called on vmexit to prevent guest → host branch injection.
 */
void spectre_v2_ibpb(void)
{
    wrmsr(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);
}

/**
 * Set IBRS mode in IA32_SPEC_CTRL.
 * When IBRS=1, indirect branch predictions cannot be influenced by
 * code running in a less privileged prediction domain (guest).
 *
 * @param enable    1 to enable IBRS, 0 to disable
 */
void spectre_v2_set_ibrs(int enable)
{
    uint64_t val = rdmsr_safe(MSR_IA32_SPEC_CTRL);

    if (enable) {
        val |= SPEC_CTRL_IBRS;
    } else {
        val &= ~SPEC_CTRL_IBRS;
    }

    wrmsr(MSR_IA32_SPEC_CTRL, val);
}

/**
 * Set STIBP mode in IA32_SPEC_CTRL.
 * Prevents cross-thread branch prediction sharing on SMT/HT systems.
 *
 * @param enable    1 to enable STIBP, 0 to disable
 */
void spectre_v2_set_stibp(int enable)
{
    uint64_t val = rdmsr_safe(MSR_IA32_SPEC_CTRL);

    if (enable) {
        val |= SPEC_CTRL_STIBP;
    } else {
        val &= ~SPEC_CTRL_STIBP;
    }

    wrmsr(MSR_IA32_SPEC_CTRL, val);
}

/**
 * Set SSBD (Speculative Store Bypass Disable) in IA32_SPEC_CTRL.
 * Prevents speculative loads from bypassing older stores to the same address.
 *
 * @param enable    1 to enable SSBD, 0 to disable
 */
void spectre_v2_set_ssbd(int enable)
{
    uint64_t val = rdmsr_safe(MSR_IA32_SPEC_CTRL);

    if (enable) {
        val |= SPEC_CTRL_SSBD;
    } else {
        val &= ~SPEC_CTRL_SSBD;
    }

    wrmsr(MSR_IA32_SPEC_CTRL, val);
}

/**
 * Apply Spectre v2 mitigations on vmentry.
 * Restores guest's SPEC_CTRL value (if any).
 */
void spectre_v2_on_vmentry(const mitigation_policy_t *policy)
{
    if (!policy) return;

    /* Disable IBRS for guest execution (guest manages its own) */
    if (policy->ibrs_mode == 1) {
        spectre_v2_set_ibrs(0);
    }
}

/**
 * Apply Spectre v2 mitigations on vmexit.
 * Flushes branch predictor and restores host protection.
 */
void spectre_v2_on_vmexit(const mitigation_policy_t *policy)
{
    if (!policy) return;

    /* Issue IBPB to flush guest branch predictions */
    if (policy->ibpb_on_vmexit) {
        spectre_v2_ibpb();
    }

    /* Re-enable IBRS for host execution */
    if (policy->ibrs_mode >= 1) {
        spectre_v2_set_ibrs(1);
    }

    /* Enable STIBP if configured */
    if (policy->stibp_enabled) {
        spectre_v2_set_stibp(1);
    }

    /* Enable SSBD if configured */
    if (policy->ssbd_enabled) {
        spectre_v2_set_ssbd(1);
    }
}
