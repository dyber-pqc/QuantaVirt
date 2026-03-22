/* ===========================================================================
 * QuantaVirt Hypervisor - Side-Channel Mitigation Initialization
 * File: security/side_channel/mitigations_init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Central initialization and coordination for all side-channel mitigations.
 * Detects hardware capabilities via CPUID/MSR, configures default policies,
 * and provides the vmentry/vmexit hooks that apply mitigations.
 */

#include "side_channel.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>

/* ===========================================================================
 * Forward declarations for sub-module detection
 * ===========================================================================
 */

/* From spectre_v2.c */
extern uint32_t spectre_v2_detect(void);
extern void spectre_v2_on_vmentry(const mitigation_policy_t *policy);
extern void spectre_v2_on_vmexit(const mitigation_policy_t *policy);

/* From mds_taa.c */
extern uint32_t mds_taa_detect(void);
extern void mds_taa_on_vmexit(const mitigation_policy_t *policy, uint32_t caps);
extern void mds_taa_configure_tsx(const mitigation_policy_t *policy,
                                   uint32_t caps);
extern void mds_clear_buffers(void);

/* From l1tf.c */
extern uint32_t l1tf_detect(void);
extern void l1tf_on_vmentry(const mitigation_policy_t *policy, uint32_t caps);

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static mitigation_state_t g_mitigations = {0};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int mitigations_init(void)
{
    uint32_t caps = 0;

    if (g_mitigations.initialized) {
        return 0;
    }

    printf("[MITIGATIONS] Detecting CPU side-channel mitigation capabilities...\n");

    /* Detect capabilities from each sub-module */
    caps |= spectre_v2_detect();
    caps |= mds_taa_detect();
    caps |= l1tf_detect();

    g_mitigations.capabilities = caps;

    /* Set default policy based on detected capabilities */
    memset(&g_mitigations.default_policy, 0, sizeof(mitigation_policy_t));

    if (caps & MITIGATION_CAP_IBPB) {
        g_mitigations.default_policy.ibpb_on_vmexit = 1;
    }
    if (caps & MITIGATION_CAP_IBRS) {
        g_mitigations.default_policy.ibrs_mode = 1;     /* On entry */
    }
    if (caps & MITIGATION_CAP_MD_CLEAR) {
        g_mitigations.default_policy.mds_clear = 1;
    }
    if (caps & MITIGATION_CAP_L1D_FLUSH) {
        g_mitigations.default_policy.l1d_flush = 1;
    }
    if ((caps & MITIGATION_CAP_TSX_CTRL) &&
        !(caps & MITIGATION_CAP_TAA_NO)) {
        g_mitigations.default_policy.tsx_disabled = 1;
    }

    g_mitigations.initialized = 1;

    mitigations_print_status();
    return 0;
}

uint32_t mitigations_get_capabilities(void)
{
    return g_mitigations.capabilities;
}

void mitigations_on_vmentry(const mitigation_policy_t *policy)
{
    if (!g_mitigations.initialized || !policy) return;

    /* Spectre v2: restore guest SPEC_CTRL state */
    spectre_v2_on_vmentry(policy);

    /* L1TF: flush L1D cache before entering guest */
    if (policy->l1d_flush) {
        l1tf_on_vmentry(policy, g_mitigations.capabilities);
        g_mitigations.l1d_flush_count++;
    }
}

void mitigations_on_vmexit(const mitigation_policy_t *policy)
{
    if (!g_mitigations.initialized || !policy) return;

    /* Spectre v2: IBPB + restore host IBRS/STIBP */
    spectre_v2_on_vmexit(policy);
    if (policy->ibpb_on_vmexit) {
        g_mitigations.ibpb_count++;
    }

    /* MDS/TAA: VERW to clear CPU buffers */
    if (policy->mds_clear) {
        mds_taa_on_vmexit(policy, g_mitigations.capabilities);
        g_mitigations.verw_count++;
    }
}

const mitigation_policy_t *mitigations_get_default_policy(void)
{
    return &g_mitigations.default_policy;
}

void mitigations_get_stats(uint64_t *ibpb_count, uint64_t *l1d_flush_count,
                           uint64_t *verw_count)
{
    if (ibpb_count) *ibpb_count = g_mitigations.ibpb_count;
    if (l1d_flush_count) *l1d_flush_count = g_mitigations.l1d_flush_count;
    if (verw_count) *verw_count = g_mitigations.verw_count;
}

void mitigations_print_status(void)
{
    uint32_t caps = g_mitigations.capabilities;

    printf("[MITIGATIONS] CPU capabilities:\n");
    printf("  IBPB:      %s\n", (caps & MITIGATION_CAP_IBPB) ? "YES" : "no");
    printf("  IBRS:      %s\n", (caps & MITIGATION_CAP_IBRS) ? "YES" : "no");
    printf("  STIBP:     %s\n", (caps & MITIGATION_CAP_STIBP) ? "YES" : "no");
    printf("  SSBD:      %s\n", (caps & MITIGATION_CAP_SSBD) ? "YES" : "no");
    printf("  MD_CLEAR:  %s\n", (caps & MITIGATION_CAP_MD_CLEAR) ? "YES" : "no");
    printf("  L1D_FLUSH: %s\n", (caps & MITIGATION_CAP_L1D_FLUSH) ? "YES" : "no");
    printf("  TSX_CTRL:  %s\n", (caps & MITIGATION_CAP_TSX_CTRL) ? "YES" : "no");
    printf("  MDS_NO:    %s\n", (caps & MITIGATION_CAP_MDS_NO) ? "YES (not affected)" : "no (affected)");
    printf("  TAA_NO:    %s\n", (caps & MITIGATION_CAP_TAA_NO) ? "YES (not affected)" : "no (affected)");

    printf("[MITIGATIONS] Default policy:\n");
    printf("  IBPB on vmexit:  %s\n", g_mitigations.default_policy.ibpb_on_vmexit ? "ON" : "off");
    printf("  IBRS:            %s\n", g_mitigations.default_policy.ibrs_mode ? "ON" : "off");
    printf("  MDS clear:       %s\n", g_mitigations.default_policy.mds_clear ? "ON" : "off");
    printf("  L1D flush:       %s\n", g_mitigations.default_policy.l1d_flush ? "ON" : "off");
    printf("  TSX disabled:    %s\n", g_mitigations.default_policy.tsx_disabled ? "ON" : "off");
}
