/* ===========================================================================
 * QuantaVirt Hypervisor - Side-Channel Mitigation Framework
 * File: security/side_channel/side_channel.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Unified interface for CPU side-channel attack mitigations at the
 * VMX/SVM vmentry/vmexit boundaries. Includes protections against:
 *
 * - Spectre v2 (Branch Target Injection): IBPB, STIBP, IBRS
 * - MDS (Microarchitectural Data Sampling): VERW-based buffer clear
 * - TAA (TSX Asynchronous Abort): TSX disable
 * - L1TF (L1 Terminal Fault): L1D flush, EPT inversion
 *
 * All mitigations are detected via CPUID and only applied when hardware
 * support is available. Per-VM policies allow tuning the performance
 * vs. security tradeoff.
 *
 * Reference: Intel Architecture Software Developer's Manual, Vol 3
 * Reference: AMD64 Architecture Programmer's Manual, Vol 2
 */

#ifndef QUANTAVIRT_SECURITY_SIDE_CHANNEL_H
#define QUANTAVIRT_SECURITY_SIDE_CHANNEL_H

#include <stdint.h>

/* ===========================================================================
 * Mitigation Capability Flags (detected via CPUID/MSR)
 * ===========================================================================
 */

#define MITIGATION_CAP_IBPB             (1U << 0)   /* IBPB supported */
#define MITIGATION_CAP_IBRS             (1U << 1)   /* IBRS supported */
#define MITIGATION_CAP_STIBP            (1U << 2)   /* STIBP supported */
#define MITIGATION_CAP_SSBD             (1U << 3)   /* SSBD supported */
#define MITIGATION_CAP_MD_CLEAR         (1U << 4)   /* MD_CLEAR (VERW) */
#define MITIGATION_CAP_L1D_FLUSH        (1U << 5)   /* L1D_FLUSH MSR */
#define MITIGATION_CAP_TSX_CTRL         (1U << 6)   /* TSX control MSR */
#define MITIGATION_CAP_TAA_NO           (1U << 7)   /* Not affected by TAA */
#define MITIGATION_CAP_MDS_NO           (1U << 8)   /* Not affected by MDS */
#define MITIGATION_CAP_SRBDS_CTRL       (1U << 9)   /* SRBDS mitigation */

/* ===========================================================================
 * Mitigation Policy (per-VM configuration)
 * ===========================================================================
 */

typedef struct {
    uint32_t    ibpb_on_vmexit  : 1;    /* Flush branch predictor on vmexit */
    uint32_t    ibrs_mode       : 2;    /* 0=off, 1=on_entry, 2=always */
    uint32_t    stibp_enabled   : 1;    /* Single-thread indirect branch */
    uint32_t    mds_clear       : 1;    /* VERW on vmexit */
    uint32_t    l1d_flush       : 1;    /* L1D flush on vmentry */
    uint32_t    tsx_disabled    : 1;    /* Disable TSX for this VM */
    uint32_t    ssbd_enabled    : 1;    /* Speculative Store Bypass Disable */
    uint32_t    ept_inversion   : 1;    /* Invert non-present EPT entries */
    uint32_t    reserved        : 23;
} mitigation_policy_t;

/* Predefined policies */
#define MITIGATION_POLICY_NONE       { 0 }
#define MITIGATION_POLICY_DEFAULT    { 1, 1, 0, 1, 1, 0, 0, 0, 0 }
#define MITIGATION_POLICY_PARANOID   { 1, 2, 1, 1, 1, 1, 1, 1, 0 }

/* ===========================================================================
 * Mitigation State
 * ===========================================================================
 */

typedef struct {
    uint32_t    capabilities;           /* Detected hardware capabilities */
    mitigation_policy_t default_policy; /* Default policy for new VMs */
    uint64_t    ibpb_count;             /* Number of IBPBs issued */
    uint64_t    l1d_flush_count;        /* Number of L1D flushes */
    uint64_t    verw_count;             /* Number of VERW clears */
    int         initialized;
} mitigation_state_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Initialize mitigation subsystem — detect hardware capabilities */
int mitigations_init(void);

/* Get detected capabilities bitmask */
uint32_t mitigations_get_capabilities(void);

/* Apply mitigations on vmentry (called before VMLAUNCH/VMRUN) */
void mitigations_on_vmentry(const mitigation_policy_t *policy);

/* Apply mitigations on vmexit (called after vmexit) */
void mitigations_on_vmexit(const mitigation_policy_t *policy);

/* Get the default mitigation policy */
const mitigation_policy_t *mitigations_get_default_policy(void);

/* Get mitigation statistics */
void mitigations_get_stats(uint64_t *ibpb_count, uint64_t *l1d_flush_count,
                           uint64_t *verw_count);

/* Print detected mitigations to console */
void mitigations_print_status(void);

#endif /* QUANTAVIRT_SECURITY_SIDE_CHANNEL_H */
