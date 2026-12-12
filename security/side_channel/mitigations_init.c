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
#include "srso_select.h"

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
    srso_choice_t       srso;
    spec_ret_plan_t     plan;           /* what VM exits and returns do */
    bool                bp_cfg_faulted; /* BpSpecReduce enumerated, MSR faulted */
    bool                initialized;
} g_sc;

/* Read by the VM-exit hygiene routine (boot/common/retbleed.asm) on every
 * exit: which untraining to run (QV_UNTRAIN_*, srso_select.h) and whether
 * to IBPB first. Written at boot, here, before any guest runs. */
uint8_t qv_ret_untrain;
uint8_t qv_ibpb_on_vmexit;

#ifdef QUANTAVIRT_KERNEL
/* boot/common/cpu_safe.asm: -1 when the MSR access faults (#GP). */
extern int qv_rdmsr_safe(uint32_t msr, uint64_t *value);
extern int qv_wrmsr_safe(uint32_t msr, uint64_t value);
#endif

/* ===========================================================================
 * Return speculation: Retbleed and SRSO (Inception)
 * ===========================================================================
 * The choices themselves are retbleed_select(), srso_select() and
 * spec_ret_plan() (retbleed_select.h, srso_select.h, unit-tested); this
 * reads the CPUID values they need and does the two probes Linux does on
 * bare metal: a PRED_CMD.SBPB write (it faults without the microcode that
 * makes IBPB flush all branch types) and, where the CPU enumerates
 * BpSpecReduce, setting that bit.
 */
static void spec_ret_detect(uint32_t caps)
{
    retbleed_cpu_t c = { 0 };
    srso_cpu_t s = { 0 };
    uint32_t r[4];
    uint32_t max_ext;

    sc_cpuid(0, 0, r);
    c.amd   = r[1] == 0x68747541U && r[3] == 0x69746E65U && r[2] == 0x444D4163U;
    c.hygon = r[1] == 0x6F677948U && r[3] == 0x6E65476EU && r[2] == 0x656E6975U;

    sc_cpuid(1, 0, r);
    c.leaf1_eax = r[0];
    c.leaf1_ebx = r[1];
    c.leaf1_edx = r[3];
    s.leaf1_ecx = r[2];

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
    if (max_ext >= 0x80000021U) {
        sc_cpuid(0x80000021U, 0, r);
        s.ext21_eax = r[0];
    }
    c.has_stibp = (caps & MITIGATION_CAP_STIBP) != 0;
    g_sc.retbleed = retbleed_select(&c);

    s.amd = c.amd;
    s.hygon = c.hygon;
    s.leaf1_eax = c.leaf1_eax;
    s.ext8_ebx = c.ext8_ebx;
    s.smt = g_sc.retbleed.smt;
#ifdef QUANTAVIRT_KERNEL
    if (srso_wants_sbpb_probe(&s))
        s.sbpb_probe_ok = qv_wrmsr_safe(SRSO_MSR_PRED_CMD, SRSO_PRED_CMD_SBPB) == 0;
#endif
    g_sc.srso = srso_select(&s);
    g_sc.plan = spec_ret_plan(&g_sc.retbleed, &g_sc.srso);

#ifdef QUANTAVIRT_KERNEL
    if (g_sc.plan.bp_spec_reduce) {
        uint64_t v;
        if (qv_rdmsr_safe(SRSO_MSR_ZEN4_BP_CFG, &v) != 0 ||
            qv_wrmsr_safe(SRSO_MSR_ZEN4_BP_CFG, v | SRSO_BP_CFG_SPEC_REDUCE) != 0) {
            /* Enumerated but not writable (a hypervisor below us may not
             * pass BP_CFG through): choose again without it. */
            s.ext21_eax &= ~SRSO_CPUID_80000021_EAX_BP_SPEC_REDUCE;
            g_sc.srso = srso_select(&s);
            g_sc.plan = spec_ret_plan(&g_sc.retbleed, &g_sc.srso);
            g_sc.bp_cfg_faulted = true;
        }
    }
#endif
}

#if defined(QUANTAVIRT_KERNEL) && defined(QV_RETBLEED_THUNK)
/* ---------------------------------------------------------------------------
 * Pointing every C return at the chosen thunk.
 *
 * Every C return (and the VM-exit path's hand-written ones) is a JMP to
 * __x86_return_thunk, whose first byte is a RET as built. For the SRSO
 * safe RET its first 5 bytes become a JMP to qv_srso_return_thunk or
 * qv_srso_alias_return_thunk: one aligned 8-byte store, on the BSP, before
 * the APs start (Linux's set_return_thunk does the same with alternatives).
 * ------------------------------------------------------------------------- */
extern char __x86_return_thunk[];
extern char qv_srso_return_thunk[];
extern char qv_srso_alias_return_thunk[];
extern void qv_text_write8(uint64_t *dst, uint64_t value);

static uint64_t g_thunk_built;  /* its first 8 bytes as built */
static uint8_t  g_thunk_now;    /* QV_THUNK_* in place now */

static bool spec_ret_thunk_set(uint8_t thunk)
{
    volatile uint64_t *site = (volatile uint64_t *)(uintptr_t)__x86_return_thunk;
    uint64_t want;

    if ((uintptr_t)site & 7)
        return false;           /* never: retbleed.asm aligns it to 64 */
    if (!g_thunk_built)
        g_thunk_built = *site;
    want = g_thunk_built;
    if (thunk != QV_THUNK_PLAIN) {
        const char *to = thunk == QV_THUNK_SRSO ? qv_srso_return_thunk
                                                : qv_srso_alias_return_thunk;
        int64_t rel = (int64_t)((uintptr_t)to - ((uintptr_t)__x86_return_thunk + 5));
        /* E9 rel32; the other 3 bytes stay as built and are never run. */
        want = (g_thunk_built & 0xFFFFFF0000000000ULL) |
               ((uint64_t)(uint32_t)(int32_t)rel << 8) | 0xE9U;
    }
    if (*site != want)
        qv_text_write8((uint64_t *)(uintptr_t)site, want);
    g_thunk_now = thunk;
    return *site == want;
}
#endif

__attribute__((unused)) static const char *spec_untrain_name(uint8_t u)
{
    switch (u) {
    case QV_UNTRAIN_RETBLEED:   return "Retbleed";
    case QV_UNTRAIN_SRSO:       return "SRSO";
    case QV_UNTRAIN_SRSO_ALIAS: return "SRSO alias";
    default:                    return "off";
    }
}

__attribute__((unused)) static const char *spec_thunk_name(uint8_t t)
{
    switch (t) {
    case QV_THUNK_SRSO:         return "safe RET";
    case QV_THUNK_SRSO_ALIAS:   return "safe RET (alias)";
    default:                    return "plain";
    }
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
     * a sibling thread cannot train this core's predictors either.
     * SRSO: the safe-RET thunk and its untraining, IBPB on every VM exit,
     * or BpSpecReduce, as srso_select() chooses. */
    spec_ret_detect(caps);
#if defined(QUANTAVIRT_KERNEL) && defined(QV_RETBLEED_THUNK)
    qv_ret_untrain = g_sc.plan.untrain;
    qv_ibpb_on_vmexit = g_sc.plan.ibpb_on_exit;
    if (!spec_ret_thunk_set(g_sc.plan.thunk))
        SC_LOG("[SPEC] srso: ERROR: could not point the return thunk at %s\n",
               spec_thunk_name(g_sc.plan.thunk));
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
#ifdef QUANTAVIRT_KERNEL
    /* Per logical CPU too. The BSP's write in spec_ret_detect() showed the
     * MSR is there, so the APs write it directly. */
    if (g_sc.plan.bp_spec_reduce)
        sc_wrmsr(SRSO_MSR_ZEN4_BP_CFG,
                 sc_rdmsr(SRSO_MSR_ZEN4_BP_CFG) | SRSO_BP_CFG_SPEC_REDUCE);
#endif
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
           spec_untrain_name(qv_ret_untrain),
           (unsigned int)g_sc.retbleed.family,
           g_sc.retbleed.affected ? "affected" : "not affected",
           g_sc.retbleed.smt, g_sc.retbleed.stibp);
#elif defined(QV_RETBLEED_COUNT)
    SC_LOG("[SPEC] retbleed: count (measurement build: return thunks count returns)\n");
#else
    SC_LOG("[SPEC] retbleed: none (hosted build, no return thunks)%s\n",
           g_sc.retbleed.affected ? " - THIS CPU IS AFFECTED" : "");
#endif
    /* SRSO: Linux's sysfs wording, then what this kernel does about it. */
#if defined(QUANTAVIRT_KERNEL) && defined(QV_RETBLEED_THUNK)
    SC_LOG("[SPEC] srso: %s; return thunk: %s; untrain on VM exit: %s; "
           "IBPB on VM exit: %s; BpSpecReduce: %s (family 0x%x; ibpb_brtype=%d "
           "sbpb=%d smt=%d)\n",
           g_sc.srso.status, spec_thunk_name(g_thunk_now),
           spec_untrain_name(qv_ret_untrain),
           qv_ibpb_on_vmexit ? "on" : "off",
           g_sc.plan.bp_spec_reduce ? "on" : "off",
           (unsigned int)g_sc.srso.family, g_sc.srso.ibpb_brtype,
           g_sc.srso.sbpb, g_sc.retbleed.smt);
#else
    SC_LOG("[SPEC] srso: %s (%s build: not applied)\n", g_sc.srso.status,
#ifdef QV_RETBLEED_COUNT
           "measurement"
#else
           "hosted"
#endif
           );
#endif
    if (g_sc.bp_cfg_faulted)
        SC_LOG("[SPEC] srso: BpSpecReduce is enumerated but BP_CFG faulted; "
               "not used\n");
    if (g_sc.srso.vulnerable)
        SC_LOG("[SPEC] srso: WARNING: the microcode that makes IBPB flush all "
               "branch types is not loaded: this CPU stays VULNERABLE to SRSO "
               "(Inception, CVE-2023-20569). Load current AMD microcode.\n");
#ifdef QUANTAVIRT_KERNEL
    /* boot/common/retbleed.asm, called first on every SVM and VMX exit. */
    SC_LOG("[SPEC] RSB fill on VM exit: 32 entries\n");
#endif
}

#ifdef QUANTAVIRT_KERNEL
/* ===========================================================================
 * Boot self-test of the return-speculation code
 * ===========================================================================
 * Runs every variant on this CPU, whatever it chose, before any guest
 * runs: the VM-exit hygiene with each untraining (and IBPB where the CPU
 * has it) must leave every register alone, and C code must run correctly
 * with each SRSO safe-RET thunk patched in. Prints PASSED or FAILED.
 */
extern int qv_vmexit_hygiene_selftest(void);

/* A recursion that returns through the thunk at every level; not inlined,
 * not turned into a loop (the asm needs the value after the call). */
__attribute__((noinline, noipa)) static uint64_t sc_ret_chain(uint32_t n)
{
    uint64_t v = n ? sc_ret_chain(n - 1) : 1;
    __asm__ volatile("" : "+r"(v));
    return v * 3 + n;
}

int mitigations_return_selftest(void)
{
    int fail = 0;
#ifdef QV_RETBLEED_THUNK
    uint8_t untrain = qv_ret_untrain, ibpb = qv_ibpb_on_vmexit;
    bool has_ibpb = (g_sc.caps & MITIGATION_CAP_IBPB) != 0;
    uint8_t keep = g_thunk_now;
    int tf = 0;

    /* The Retbleed untraining (TEST BL, 0xCC) runs the RET byte of the
     * plain __x86_return_thunk; with an SRSO thunk patched in (AMD Zen 3
     * and later) that byte is the patch's JMP, so the variants below run
     * with the plain thunk, as the boot never combines the two. */
    if (!spec_ret_thunk_set(QV_THUNK_PLAIN))
        tf = 1;
    qv_ibpb_on_vmexit = 0;
    for (uint8_t m = QV_UNTRAIN_NONE; m <= QV_UNTRAIN_SRSO_ALIAS; m++) {
        qv_ret_untrain = m;
        fail |= qv_vmexit_hygiene_selftest();
    }
    if (has_ibpb) {
        qv_ibpb_on_vmexit = 1;
        qv_ret_untrain = QV_UNTRAIN_SRSO;
        fail |= qv_vmexit_hygiene_selftest();
    }
    qv_ret_untrain = untrain;
    qv_ibpb_on_vmexit = ibpb;
    SC_LOG("[SPEC] self-test: VM-exit return hygiene keeps the guest's registers: "
           "%s (untraining off, Retbleed, SRSO, SRSO alias; IBPB on exit: %s)\n",
           fail ? "FAILED" : "PASSED",
           has_ibpb ? "tested" : "not tested, no IBPB");

    {
        static const uint8_t thunks[2]   = { QV_THUNK_SRSO, QV_THUNK_SRSO_ALIAS };
        static const uint8_t untrains[2] = { QV_UNTRAIN_SRSO, QV_UNTRAIN_SRSO_ALIAS };
        uint64_t want = sc_ret_chain(24);

        for (int i = 0; i < 2; i++) {
            if (!spec_ret_thunk_set(thunks[i]) ||
                *(volatile uint8_t *)__x86_return_thunk != 0xE9)
                tf = 1;
            qv_ret_untrain = untrains[i];
            if (sc_ret_chain(24) != want || qv_vmexit_hygiene_selftest())
                tf = 1;
        }
        qv_ret_untrain = untrain;
        if (!spec_ret_thunk_set(keep) ||
            *(volatile uint8_t *)__x86_return_thunk !=
                (keep == QV_THUNK_PLAIN ? 0xC3 : 0xE9))
            tf = 1;
        SC_LOG("[SPEC] self-test: SRSO safe-RET return thunks (patched in, run, "
               "restored to %s): %s\n", spec_thunk_name(keep),
               tf ? "FAILED" : "PASSED");
        fail |= tf;
    }
#else
    fail = qv_vmexit_hygiene_selftest();
    SC_LOG("[SPEC] self-test: VM-exit return hygiene keeps the guest's registers: "
           "%s (measurement build: no untraining)\n", fail ? "FAILED" : "PASSED");
    (void)sc_ret_chain;
#endif
    return fail;
}
#endif /* QUANTAVIRT_KERNEL */
