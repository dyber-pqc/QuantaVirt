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
 * - L1TF (L1 Terminal Fault): L1D flush before VMX entry
 *
 * All mitigations are detected via CPUID and only applied when hardware
 * support is available. The policy is host-wide and chosen once at boot
 * (mitigations_init); the boot log line "[SPEC] mitigations: ..." shows it.
 *
 * Reference: Intel Architecture Software Developer's Manual, Vol 3
 * Reference: AMD64 Architecture Programmer's Manual, Vol 2
 */

#ifndef QUANTAVIRT_SECURITY_SIDE_CHANNEL_H
#define QUANTAVIRT_SECURITY_SIDE_CHANNEL_H

#include <stdint.h>
#include <stdbool.h>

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
#define MITIGATION_CAP_EIBRS            (1U << 10)  /* IBRS can stay set (Intel IBRS_ALL, AMD IBRS always-on) */
#define MITIGATION_CAP_RDCL_NO          (1U << 11)  /* Not affected by L1TF */
#define MITIGATION_CAP_SKIP_L1DFL       (1U << 12)  /* L1D flush not needed on VM entry */

/* ===========================================================================
 * Host mitigation policy (chosen once from the detected capabilities)
 * ===========================================================================
 */

typedef struct {
    bool ibpb_on_switch;    /* IBPB when a CPU enters a different vCPU than last time */
    bool ibrs;              /* IA32_SPEC_CTRL.IBRS set for the host (and kept while guests run) */
    bool ibrs_on_exit;      /* re-write SPEC_CTRL after every VM exit (IBRS without eIBRS) */
    bool stibp;             /* IA32_SPEC_CTRL.STIBP (only when IBRS is not used) */
    bool ssbd;              /* IA32_SPEC_CTRL.SSBD (off: not a guest/host boundary issue) */
    bool l1d_flush;         /* IA32_FLUSH_CMD before every VMX entry (L1TF-affected Intel) */
    bool verw;              /* VERW before VM entry (MDS/TAA), unless the L1D flush ran */
    bool tsx_off;           /* IA32_TSX_CTRL: RTM disabled (TAA-affected, TSX_CTRL present) */
} mitigation_policy_t;

/* ===========================================================================
 * API
 *
 * Mitigations are a host-wide policy: guests cannot read or write
 * IA32_SPEC_CTRL / PRED_CMD / FLUSH_CMD (the SVM MSRPM and the VMX MSR
 * bitmap intercept them and the allow-lists inject #GP), so the value the
 * host sets is also the value a guest runs with.
 * ===========================================================================
 */

/* BSP, once, after CPU detection and before any AP is started or any guest
 * is run: detect capabilities, choose the policy, program this CPU's MSRs
 * and print the "[SPEC] mitigations:" boot line. */
int mitigations_init(void);

/* Every AP, early in its C entry: program this logical CPU's MSRs
 * (IA32_SPEC_CTRL and IA32_TSX_CTRL are per logical CPU). */
void mitigations_init_cpu(void);

/* Right before VMRUN/VMLAUNCH/VMRESUME. @guest identifies the vCPU
 * (its vcpu structure); @vmx selects the L1TF L1D flush (Intel VMX only). */
void mitigations_on_vmentry(const void *guest, bool vmx);

/* Right after the VM exit, before any other host code. */
void mitigations_on_vmexit(void);

/* A vCPU is being destroyed: its address may be reused by another guest,
 * so the next entry on any CPU that last ran it must issue IBPB. */
void mitigations_forget_guest(const void *guest);
void mitigations_bench_ibpb(void);

/* Kernel, BSP, after mitigations_init() and before any guest runs: run the
 * VM-exit return hygiene with every untraining, and C code with each SRSO
 * safe-RET return thunk patched in, then restore the chosen ones. Prints
 * the "[SPEC] self-test:" lines; 0 when all passed. */
int mitigations_return_selftest(void);

/* Detected hardware capabilities (MITIGATION_CAP_*) */
uint32_t mitigations_get_capabilities(void);

/* The active host policy */
const mitigation_policy_t *mitigations_get_policy(void);

/* Print the "[SPEC] mitigations:" summary line */
void mitigations_print_status(void);

#endif /* QUANTAVIRT_SECURITY_SIDE_CHANNEL_H */
