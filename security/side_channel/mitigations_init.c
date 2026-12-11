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
#include "sc_x86.h"
#include "retbleed_select.h"

#include <stddef.h>

#ifdef QUANTAVIRT_KERNEL
extern int kprintf(const char *fmt, ...);
#define SC_LOG kprintf
#else
#include <stdio.h>
#define SC_LOG printf
#endif

/* ===========================================================================
 * Global State
 * ===========================================================================
 * Written once by mitigations_init() on the BSP before APs start; read-only
 * afterwards except last_guest.
 *
 * last_guest is the vCPU the BSP entered last. Only the BSP runs guests
 * (APs park in smp_ap_entry), so one slot is enough; when vCPUs run on APs
 * this must become per-CPU, since IBPB acts on the issuing CPU only.
 */

static struct {
    uint32_t            caps;
    mitigation_policy_t policy;
    uint64_t            host_spec_ctrl;
    const void         *last_guest;
    retbleed_choice_t   retbleed;
    bool                initialized;
} g_sc;

/* Read by the VM-exit hygiene routine (boot/common/retbleed.asm): nonzero
 * makes it untrain the return thunk on every exit. Written once, here. */
uint8_t qv_retbleed_untrain_on;

/* ===========================================================================
 * Retbleed (return-instruction speculation)
 * ===========================================================================
 * The choice itself is retbleed_select() (retbleed_select.h, unit-tested);
 * this reads the CPUID values it needs.
 */
static retbleed_choice_t retbleed_detect(uint32_t caps)
{
    retbleed_cpu_t c = { 0 };
    uint32_t r[4];
    uint32_t max_ext;

    sc_cpuid(0, 0, r);
    c.amd   = r[1] == 0x68747541U && r[3] == 0x69746E65U && r[2] == 0x444D4163U;
    c.hygon = r[1] == 0x6F677948U && r[3] == 0x6E65476EU && r[2] == 0x656E6975U;

    sc_cpuid(1, 0, r);
    c.leaf1_eax = r[0];
    c.leaf1_ebx = r[1];
    c.leaf1_edx = r[3];

    sc_cpuid(0x80000000U, 0, r);
    max_ext = r[0];
    if (max_ext >= 0x80000001U) {
        sc_cpuid(0x80000001U, 0, r);
        c.ext1_ecx = r[2];
    }
    c.ext8_ebx = sc_cpuid_80000008_ebx();
    if (max_ext >= 0x8000001EU && (c.ext1_ecx & RETBLEED_CPUID_80000001_ECX_TOPOEXT)) {
        sc_cpuid(0x8000001EU, 0, r);
        c.ext1e_ebx = r[1];
    }
    c.has_stibp = (caps & MITIGATION_CAP_STIBP) != 0;
    return retbleed_select(&c);
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

int mitigations_init(void)
{
    mitigation_policy_t *p = &g_sc.policy;
    uint32_t caps;
    bool intel;

    if (g_sc.initialized)
        return 0;

    caps = spectre_v2_detect() | l1tf_detect() | mds_taa_detect();
    intel = sc_cpu_is_intel();
    g_sc.caps = caps;

    /* Spectre v2, guest -> host: IBRS for the host. With enhanced IBRS
     * (or AMD's IBRS-always-on) it is set once; otherwise it has to be
     * written again after every VM exit. Guests cannot touch SPEC_CTRL,
     * so they run with the host value. STIBP is implied by IBRS and is
     * set on its own only where IBRS is missing. SSBD stays off: SSB is
     * an in-process issue, not a guest/host one. */
    p->ibrs = (caps & MITIGATION_CAP_IBRS) != 0;
    p->ibrs_on_exit = p->ibrs && !(caps & MITIGATION_CAP_EIBRS);
    p->stibp = !p->ibrs && (caps & MITIGATION_CAP_STIBP);
    p->ssbd = false;

    /* Spectre v2, guest -> guest: IBPB when switching vCPUs. */
    p->ibpb_on_switch = (caps & MITIGATION_CAP_IBPB) != 0;

    /* L1TF affects Intel only, and only CPUs without RDCL_NO. */
    p->l1d_flush = intel &&
                   (caps & MITIGATION_CAP_L1D_FLUSH) &&
                   !(caps & MITIGATION_CAP_RDCL_NO) &&
                   !(caps & MITIGATION_CAP_SKIP_L1DFL);

    /* TAA: disable RTM where the CPU lets us; MDS (and TAA with TSX on):
     * clear CPU buffers with VERW before entering a guest. */
    p->tsx_off = (caps & MITIGATION_CAP_TSX_CTRL) &&
                 !(caps & MITIGATION_CAP_TAA_NO);
    p->verw = (caps & MITIGATION_CAP_MD_CLEAR) &&
              (!(caps & MITIGATION_CAP_MDS_NO) ||
               (!(caps & MITIGATION_CAP_TAA_NO) && !p->tsx_off));

    /* Retbleed: on affected CPUs, untrain the return thunk on every VM exit
     * (the kernel is built with return thunks) and, with SMT, set STIBP so
     * a sibling thread cannot train this core's predictors either. */
    g_sc.retbleed = retbleed_detect(caps);
#ifdef QV_RETBLEED_THUNK
    qv_retbleed_untrain_on = g_sc.retbleed.affected;
#endif
    if (g_sc.retbleed.stibp)
        p->stibp = true;

    g_sc.host_spec_ctrl = (p->ibrs  ? SPEC_CTRL_IBRS  : 0) |
                          (p->stibp ? SPEC_CTRL_STIBP : 0) |
                          (p->ssbd  ? SPEC_CTRL_SSBD  : 0);
    g_sc.initialized = true;

    mitigations_init_cpu();
    mitigations_print_status();
    return 0;
}

void mitigations_init_cpu(void)
{
    if (!g_sc.initialized)
        return;
    if (g_sc.host_spec_ctrl)
        spectre_v2_write_spec_ctrl(g_sc.host_spec_ctrl);
    if (g_sc.policy.tsx_off)
        mds_taa_disable_tsx();
}

/* ===========================================================================
 * VM entry / exit hooks
 * ===========================================================================
 * Each is a few flag tests when nothing applies (the policy is all zero
 * until mitigations_init() runs), so they sit on every entry and exit.
 */

void mitigations_on_vmentry(const void *guest, bool vmx)
{
    const mitigation_policy_t *p = &g_sc.policy;

    if (p->ibpb_on_switch && guest != g_sc.last_guest) {
        spectre_v2_ibpb();
        g_sc.last_guest = guest;
    }

    /* Last, as close to the entry as a C hook gets. The L1D flush also
     * clears the MDS buffers, so VERW is only needed without it. */
    if (vmx && p->l1d_flush)
        l1tf_flush_l1d();
    else if (p->verw)
        mds_clear_buffers();
}

void mitigations_on_vmexit(void)
{
    if (g_sc.policy.ibrs_on_exit)
        spectre_v2_write_spec_ctrl(g_sc.host_spec_ctrl);
}

/* Benchmark: cost of one IBPB on this CPU (TSC cycles, 1000 in a row).
 * Prints nothing if the CPU has no IBPB. */
void mitigations_bench_ibpb(void)
{
    if (!(g_sc.caps & MITIGATION_CAP_IBPB))
        return;
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    uint64_t t0 = ((uint64_t)hi << 32) | lo;
    for (int i = 0; i < 1000; i++)
        spectre_v2_ibpb();
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    uint64_t t1 = ((uint64_t)hi << 32) | lo;
    SC_LOG("[BENCH] ibpb_cycles=%llu (avg of 1000, TSC)\n",
           (unsigned long long)((t1 - t0) / 1000));
}

void mitigations_forget_guest(const void *guest)
{
    if (guest && g_sc.last_guest == guest)
        g_sc.last_guest = NULL;
}

/* ===========================================================================
 * Queries
 * ===========================================================================
 */

uint32_t mitigations_get_capabilities(void)
{
    return g_sc.caps;
}

const mitigation_policy_t *mitigations_get_policy(void)
{
    return &g_sc.policy;
}

void mitigations_print_status(void)
{
    const mitigation_policy_t *p = &g_sc.policy;
    uint32_t c = g_sc.caps;

    SC_LOG("[SPEC] mitigations: ibpb=%d ibrs=%d stibp=%d ssbd=%d "
           "l1d_flush=%d verw=%d tsx_off=%d\n",
           p->ibpb_on_switch, p->ibrs, p->stibp, p->ssbd,
           p->l1d_flush, p->verw, p->tsx_off);
    SC_LOG("[SPEC] cpu: caps=0x%x eibrs=%d ibrs_on_exit=%d md_clear=%d "
           "mds_no=%d taa_no=%d rdcl_no=%d flush_cmd=%d\n",
           (unsigned int)c,
           (c & MITIGATION_CAP_EIBRS) != 0, p->ibrs_on_exit,
           (c & MITIGATION_CAP_MD_CLEAR) != 0,
           (c & MITIGATION_CAP_MDS_NO) != 0,
           (c & MITIGATION_CAP_TAA_NO) != 0,
           (c & MITIGATION_CAP_RDCL_NO) != 0,
           (c & MITIGATION_CAP_L1D_FLUSH) != 0);
#ifdef QV_RETPOLINE
    SC_LOG("[SPEC] retpoline: on\n");
#else
    SC_LOG("[SPEC] retpoline: off\n");
#endif
#if defined(QV_RETBLEED_THUNK)
    SC_LOG("[SPEC] retbleed: thunk; untrain on VM exit: %s (family 0x%x, %s; "
           "smt=%d stibp=%d)\n",
           qv_retbleed_untrain_on ? "on" : "off",
           (unsigned int)g_sc.retbleed.family,
           g_sc.retbleed.affected ? "affected" : "not affected",
           g_sc.retbleed.smt, g_sc.retbleed.stibp);
#elif defined(QV_RETBLEED_COUNT)
    SC_LOG("[SPEC] retbleed: count (measurement build: return thunks count returns)\n");
#else
    SC_LOG("[SPEC] retbleed: none (hosted build, no return thunks)%s\n",
           g_sc.retbleed.affected ? " - THIS CPU IS AFFECTED" : "");
#endif
#ifdef QUANTAVIRT_KERNEL
    /* boot/common/retbleed.asm, called first on every SVM and VMX exit. */
    SC_LOG("[SPEC] RSB fill on VM exit: 32 entries\n");
#endif
}
