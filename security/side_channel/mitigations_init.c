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
    uint32_t            family;         /* CPUID family, for the log */
    bool                retbleed_cpu;   /* this CPU is affected by Retbleed */
    bool                initialized;
} g_sc;

/* Read by the VM-exit hygiene routine (boot/common/retbleed.asm): nonzero
 * makes it untrain the return thunk on every exit. Written once, here. */
uint8_t qv_retbleed_untrain_on;

/* ===========================================================================
 * Retbleed (return-instruction speculation)
 * ===========================================================================
 * The same test as Linux's X86_BUG_RETBLEED for AMD: AMD families 0x15-0x17
 * (Bulldozer to Zen 2, which includes Zen 1/1+) and Hygon family 0x18,
 * unless the CPU enumerates BTC_NO (CPUID 0x80000008 EBX[29]; hypervisors set
 * it for guests on unaffected hosts). These get the return thunk untrained
 * on every VM exit. The Intel parts Retbleed affects (Skylake generation,
 * without enhanced IBRS) are covered by IBRS instead (ibrs_on_exit), with
 * the RSB fill on exit keeping returns from reaching the branch target
 * buffer before the exit hook sets it.
 */
#define CPUID_80000008_EBX_BTC_NO (1U << 29)

static bool retbleed_amd_affected(uint32_t *family)
{
    uint32_t r[4];
    bool amd, hygon;
    uint32_t base, fam;

    sc_cpuid(0, 0, r);
    amd   = r[1] == 0x68747541U && r[3] == 0x69746E65U && r[2] == 0x444D4163U;
    hygon = r[1] == 0x6F677948U && r[3] == 0x6E65476EU && r[2] == 0x656E6975U;

    sc_cpuid(1, 0, r);
    base = (r[0] >> 8) & 0xF;
    fam = base == 0xF ? base + ((r[0] >> 20) & 0xFF) : base;
    *family = fam;

    if (!(amd && fam >= 0x15 && fam <= 0x17) && !(hygon && fam == 0x18))
        return false;
    return !(sc_cpuid_80000008_ebx() & CPUID_80000008_EBX_BTC_NO);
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

    /* Retbleed: untrain on every VM exit where the CPU is affected and the
     * kernel was built with return thunks (QV_RETBLEED=thunk, the default). */
    g_sc.retbleed_cpu = retbleed_amd_affected(&g_sc.family);
#ifdef QV_RETBLEED_THUNK
    qv_retbleed_untrain_on = g_sc.retbleed_cpu;
#endif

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
    SC_LOG("[SPEC] retbleed: thunk; untrain on VM exit: %s (family 0x%x%s)\n",
           qv_retbleed_untrain_on ? "on" : "off", (unsigned int)g_sc.family,
           g_sc.retbleed_cpu ? ", affected" : ", not affected");
#elif defined(QV_RETBLEED_COUNT)
    SC_LOG("[SPEC] retbleed: count (measurement build: return thunks count returns)\n");
#else
    SC_LOG("[SPEC] retbleed: none (built without return thunks)%s\n",
           g_sc.retbleed_cpu ? " - THIS CPU IS AFFECTED" : "");
#endif
#ifdef QUANTAVIRT_KERNEL
    /* boot/common/retbleed.asm, called first on every SVM and VMX exit. */
    SC_LOG("[SPEC] RSB fill on VM exit: 32 entries\n");
#endif
}
