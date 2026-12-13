/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Nested SVM Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real nested-SVM core (boot/common/svm_nested_core.c) on the
 * host: CPUID and the SVM MSRs, the instruction checks, the VMRUN checks on
 * VMCB12, the VMCB02 build, the L2-exit routing decision (I/O and MSR
 * permission maps read from L1 memory), the #VMEXIT write-back, the L1
 * host-state load, VMLOAD/VMSAVE, the flush decision and the NPT12 walk.
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../boot/common/svm_nested_core.c"

static int g_checks;
#define CHECK(c) do { assert(c); g_checks++; } while (0)

/* An EPYC-like L0 with NRIP save and flush by ASID. */
static void host_caps(nsvm_host_caps_t *h, uint32_t features)
{
    memset(h, 0, sizeof(*h));
    h->revision = 1;
    h->nasid = 32768;
    h->features = features;
    h->maxphyaddr = 48;
    h->nx = true;
    h->cr4_allowed = 0x3706FF;
}

static nsvm_caps_t g_caps;

/* Fake L1 memory. */
static uint8_t *g_l1mem;
#define L1MEM_SIZE (8u << 20)
static bool l1_read(void *ctx, uint64_t pa, void *dst, uint64_t len)
{
    (void)ctx;
    if (pa >= L1MEM_SIZE || len > L1MEM_SIZE - pa)
        return false;
    memcpy(dst, g_l1mem + pa, len);
    return true;
}
static bool l1_or(void *ctx, uint64_t pa, uint64_t bits)
{
    uint64_t v;
    (void)ctx;
    if (pa + 8 > L1MEM_SIZE)
        return false;
    memcpy(&v, g_l1mem + pa, 8);
    v |= bits;
    memcpy(g_l1mem + pa, &v, 8);
    return true;
}
/* VMCBs (page aligned by their type). */
static vmcb_t g_vmcb_pool[3];
#define VMCB(i) (&g_vmcb_pool[i])

static void l1_put64(uint64_t pa, uint64_t v) { memcpy(g_l1mem + pa, &v, 8); }
static uint64_t l1_get64(uint64_t pa)
{
    uint64_t v;
    memcpy(&v, g_l1mem + pa, 8);
    return v;
}

/* A VMCB12 that passes every check: a 64-bit L2 on NPT12. */
static void baseline(vmcb_t *v)
{
    memset(v, 0, sizeof(*v));
    v->control.intercept_misc1 = (1u << 27) | (1u << 28);       /* IOIO, MSR */
    v->control.intercept_misc2 = 1u << 0;                        /* VMRUN */
    v->control.iopm_base_pa = 0x100000;
    v->control.msrpm_base_pa = 0x104000;
    v->control.guest_asid = 1;
    v->control.np_enable = 1;
    v->control.n_cr3 = 0x200000;
    v->state.efer = NS_EFER_SVME | NS_EFER_LME | NS_EFER_LMA | NS_EFER_NXE;
    v->state.cr0 = 0x80000011;
    v->state.cr3 = 0x300000;
    v->state.cr4 = NS_CR4_PAE;
    v->state.dr6 = 0xFFFF0FF0;
    v->state.dr7 = 0x400;
    v->state.cs.attrib = 0x29B;     /* 64-bit code: L set, D clear */
    v->state.rflags = 2;
}

static void test_caps_cpuid(void)
{
    nsvm_host_caps_t h;
    nsvm_caps_t c;
    uint32_t a, b, cx, d;

    host_caps(&h, NSVM_F_NP | NSVM_F_NRIPS | NSVM_F_FLUSHBYASID |
                  NSVM_F_DECODE | NSVM_F_AVIC | NSVM_F_VGIF | NSVM_F_LBRV);
    nsvm_caps_build(&h, &c);
    CHECK(c.features == (NSVM_F_NP | NSVM_F_NRIPS | NSVM_F_VMCBCLEAN |
                         NSVM_F_FLUSHBYASID | NSVM_F_DECODE | NSVM_F_VGIF |
                         NSVM_F_VMSAVE_VIRT | NSVM_F_VNMI));
    CHECK(!(c.features & (NSVM_F_AVIC | NSVM_F_LBRV | NSVM_F_PAUSEFILTER |
                          NSVM_F_TSCRATE | NSVM_F_SVML | NSVM_F_GMET)));
    CHECK(c.hw_flush_asid);
    CHECK(c.nasid == 32768 && c.revision == 1);

    /* TCG: no NRIP save, no flush by ASID in hardware. */
    host_caps(&h, NSVM_F_NP);
    nsvm_caps_build(&h, &c);
    CHECK(!(c.features & NSVM_F_NRIPS));
    CHECK(c.features & NSVM_F_FLUSHBYASID);     /* emulated */
    CHECK(c.features & NSVM_F_DECODE);          /* decoded by L0 */
    CHECK(c.features & NSVM_F_VGIF);            /* emulated */
    CHECK(c.features & NSVM_F_VMSAVE_VIRT);     /* emulated */
    CHECK(c.features & NSVM_F_VNMI);            /* emulated */
    CHECK(!c.hw_flush_asid);

    /* Off: SVM hidden, leaf 8000000A zero. SKINIT always hidden. */
    a = b = d = 0x1234; cx = (1u << 2) | (1u << 12) | 1;
    nsvm_cpuid_adjust(NULL, 0x80000001, &a, &b, &cx, &d);
    CHECK(cx == 1);
    a = b = cx = d = 0xFFFFFFFF;
    nsvm_cpuid_adjust(NULL, 0x8000000A, &a, &b, &cx, &d);
    CHECK(a == 0 && b == 0 && cx == 0 && d == 0);

    /* On. */
    cx = 1u << 12;
    nsvm_cpuid_adjust(&g_caps, 0x80000001, &a, &b, &cx, &d);
    CHECK(cx == (1u << 2));
    nsvm_cpuid_adjust(&g_caps, 0x8000000A, &a, &b, &cx, &d);
    CHECK(a == g_caps.revision && b == g_caps.nasid && cx == 0 &&
          d == g_caps.features);
    /* Other leaves untouched. */
    a = 7; b = 8; cx = 9; d = 10;
    nsvm_cpuid_adjust(&g_caps, 0x1, &a, &b, &cx, &d);
    CHECK(a == 7 && b == 8 && cx == 9 && d == 10);
}

static void test_insn_and_msrs(void)
{
    nsvm_msrs_t m;
    uint64_t v;

    CHECK(nsvm_insn_precheck(false, 0x80000011, 2, 0) == NSVM_INSN_UD);
    CHECK(nsvm_insn_precheck(true, 0x10, 2, 0) == NSVM_INSN_UD);   /* real */
    CHECK(nsvm_insn_precheck(true, 0x11, 2 | NS_RFLAGS_VM, 0) == NSVM_INSN_UD);
    CHECK(nsvm_insn_precheck(true, 0x11, 2, 3) == NSVM_INSN_GP);
    CHECK(nsvm_insn_precheck(true, 0x11, 2, 0) == NSVM_INSN_OK);

    CHECK(nsvm_vmcb_pa_ok(&g_caps, 0x40000));
    CHECK(!nsvm_vmcb_pa_ok(&g_caps, 0x40008));
    CHECK(!nsvm_vmcb_pa_ok(&g_caps, 1ULL << 48));

    memset(&m, 0, sizeof(m));
    CHECK(nsvm_rdmsr(&m, 0x10, &v) == NSVM_MSR_NOT_MINE);
    CHECK(nsvm_wrmsr(&g_caps, &m, 0xC0000080, 0) == NSVM_MSR_NOT_MINE);
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_HSAVE_PA, 0x2F000) == NSVM_MSR_OK);
    CHECK(nsvm_rdmsr(&m, NSVM_MSR_VM_HSAVE_PA, &v) == NSVM_MSR_OK && v == 0x2F000);
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_HSAVE_PA, 0x2F008) == NSVM_MSR_GP);
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_HSAVE_PA, 1ULL << 48) == NSVM_MSR_GP);
    CHECK(m.hsave_pa == 0x2F000);

    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR, 0x20) == NSVM_MSR_GP);
    /* SVMDIS while SVME: #GP; SVME while SVMDIS: refused. */
    m.svme = true;
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR, NSVM_VM_CR_SVMDIS) == NSVM_MSR_GP);
    m.svme = false;
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR, NSVM_VM_CR_SVMDIS) == NSVM_MSR_OK);
    CHECK(!nsvm_svme_write_ok(&m, true));
    CHECK(nsvm_svme_write_ok(&m, false));
    /* LOCK makes LOCK and SVMDIS read-only. */
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR,
                     NSVM_VM_CR_SVMDIS | NSVM_VM_CR_LOCK) == NSVM_MSR_OK);
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR, NSVM_VM_CR_LOCK) == NSVM_MSR_GP);
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR, 0) == NSVM_MSR_GP);
    CHECK(nsvm_wrmsr(&g_caps, &m, NSVM_MSR_VM_CR, NSVM_VM_CR_SVMDIS |
                     NSVM_VM_CR_LOCK | NSVM_VM_CR_DPD) == NSVM_MSR_OK);
    CHECK(nsvm_rdmsr(&m, NSVM_MSR_VM_CR, &v) == NSVM_MSR_OK &&
          v == (NSVM_VM_CR_SVMDIS | NSVM_VM_CR_LOCK | NSVM_VM_CR_DPD));
}

static void test_evtinj(void)
{
    CHECK(nsvm_evtinj_ok(0));
    CHECK(nsvm_evtinj_ok(0x2 | (3u << 8)));                 /* not valid */
    CHECK(nsvm_evtinj_ok(NS_EVT_VALID | 0x30));             /* INTR */
    CHECK(nsvm_evtinj_ok(NS_EVT_VALID | (2u << 8) | 2));    /* NMI */
    CHECK(nsvm_evtinj_ok(NS_EVT_VALID | (4u << 8) | 0x80)); /* INTn */
    CHECK(nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 14));   /* #PF */
    CHECK(nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 0));
    CHECK(nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 30));
    {
        static const unsigned reserved[] = { 1, 5, 6, 7 };
        for (unsigned i = 0; i < 4; i++)
            CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | ((uint64_t)reserved[i] << 8) | 0x30));
    }
    CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 2));
    CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 9));
    CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 15));
    CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 22));
    CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 31));
    CHECK(!nsvm_evtinj_ok(NS_EVT_VALID | (3u << 8) | 32));
    CHECK(nsvm_vector_has_error(8) && nsvm_vector_has_error(13) &&
          nsvm_vector_has_error(14) && nsvm_vector_has_error(17) &&
          nsvm_vector_has_error(21));
    CHECK(!nsvm_vector_has_error(6) && !nsvm_vector_has_error(3) &&
          !nsvm_vector_has_error(16));
}

static void test_vmrun_checks(void)
{
    vmcb_t *v = VMCB(0);

#define EXPECT(code, mutate) do { baseline(v); mutate; \
        CHECK(nsvm_check_vmcb12(&g_caps, v, true) == (code)); } while (0)

    EXPECT(NSVM_OK, (void)0);
    /* 32-bit protected-mode L2 without paging, no NP: also fine. */
    EXPECT(NSVM_OK, (v->state.efer = NS_EFER_SVME, v->state.cr0 = 0x11,
                     v->state.cr4 = 0, v->state.cr3 = 0xFFFFF000,
                     v->state.cs.attrib = 0xC9B, v->control.np_enable = 0));
    EXPECT(NSVM_BAD_EFER_SVME, v->state.efer &= ~NS_EFER_SVME);
    EXPECT(NSVM_BAD_CR0_CD_NW, v->state.cr0 |= NS_CR0_NW);
    EXPECT(NSVM_OK, v->state.cr0 |= NS_CR0_NW | NS_CR0_CD);
    EXPECT(NSVM_BAD_CR0_HIGH, v->state.cr0 |= 1ULL << 32);
    EXPECT(NSVM_BAD_CR3, v->state.cr3 = 1ULL << 48);
    EXPECT(NSVM_BAD_CR3, (v->state.efer = NS_EFER_SVME, v->state.cr3 = 1ULL << 32));
    EXPECT(NSVM_BAD_CR4, v->state.cr4 |= 1ULL << 12);       /* LA57 not allowed */
    EXPECT(NSVM_BAD_CR4, v->state.cr4 |= 1ULL << 32);
    EXPECT(NSVM_BAD_DR6_HIGH, v->state.dr6 |= 1ULL << 32);
    EXPECT(NSVM_BAD_DR7_HIGH, v->state.dr7 |= 1ULL << 40);
    EXPECT(NSVM_BAD_EFER_MBZ, v->state.efer |= 1ULL << 14);  /* LMSLE */
    EXPECT(NSVM_BAD_EFER_MBZ, v->state.efer |= 1ULL << 1);
    EXPECT(NSVM_BAD_LONG_NO_PAE, v->state.cr4 = 0);
    EXPECT(NSVM_BAD_LONG_NO_PE, v->state.cr0 = 0x80000010);
    EXPECT(NSVM_BAD_LONG_CS_LD, v->state.cs.attrib |= NS_SEG_DB);
    EXPECT(NSVM_BAD_NO_VMRUN_ICPT, v->control.intercept_misc2 = 0);
    EXPECT(NSVM_BAD_IOPM, v->control.iopm_base_pa = (1ULL << 48) - 0x1000);
    EXPECT(NSVM_OK, (v->control.intercept_misc1 = 0,
                     v->control.iopm_base_pa = (1ULL << 48) - 0x1000,
                     v->control.msrpm_base_pa = ~0ULL));
    EXPECT(NSVM_BAD_MSRPM, v->control.msrpm_base_pa = (1ULL << 48) - 0x1000);
    EXPECT(NSVM_OK, v->control.msrpm_base_pa = (1ULL << 48) - 0x2000);
    EXPECT(NSVM_BAD_EVENTINJ, v->control.event_inj = NS_EVT_VALID | (3u << 8) | 2);
    EXPECT(NSVM_BAD_EVENTINJ, v->control.event_inj = NS_EVT_VALID | (1u << 8));
    EXPECT(NSVM_OK, v->control.event_inj = NS_EVT_VALID | (3u << 8) | 13 | (1u << 11));
    EXPECT(NSVM_BAD_ASID, v->control.guest_asid = 0);
    EXPECT(NSVM_BAD_NCR3, v->control.n_cr3 = 1ULL << 48);
    EXPECT(NSVM_OK, (v->control.np_enable = 0, v->control.n_cr3 = 1ULL << 48));
    EXPECT(NSVM_BAD_SEV, v->control.sev_enable = 1);
    EXPECT(NSVM_BAD_SEV, v->control.sev_es_enable = 1);

    baseline(v);
    CHECK(nsvm_check_vmcb12(&g_caps, v, false) == NSVM_BAD_NP_LEGACY_HOST);
    v->control.np_enable = 0;
    CHECK(nsvm_check_vmcb12(&g_caps, v, false) == NSVM_OK);

    /* Without NX on the host, EFER.NXE is MBZ. */
    {
        nsvm_caps_t c = g_caps;
        c.nx = false;
        baseline(v);
        CHECK(nsvm_check_vmcb12(&c, v, true) == NSVM_BAD_EFER_MBZ);
    }
#undef EXPECT

    for (int i = 0; i < NSVM_BAD_COUNT; i++)
        CHECK(strcmp(nsvm_check_name(i), "unknown") != 0);
    CHECK(strcmp(nsvm_check_name(NSVM_BAD_COUNT), "unknown") == 0);
    CHECK(strcmp(nsvm_check_name(-1), "unknown") == 0);
}

static void test_build_vmcb02(void)
{
    vmcb_t *v01 = VMCB(0);
    vmcb_t *v12 = VMCB(1);
    vmcb_t *v02 = VMCB(2);
    nsvm_l0_params_t p = { 0xA000, 0xB000, 7, 0xC000, SVM_TLB_CTRL_FLUSH_ALL };

    memset(v01, 0, sizeof(*v01));
    v01->control.intercept_exceptions = 1u << 18;                   /* #MC */
    v01->control.intercept_misc1 = (1u << 18) | (1u << 24) | (1u << 27) |
                                   (1u << 28) | NS_I_VINTR | (1u << 31);
    v01->control.intercept_misc2 = 0x7F;
    v01->control.tsc_offset = 100;
    v01->control.iopm_base_pa = 0x1111000;
    v01->control.guest_asid = 1;
    v01->control.n_cr3 = 0x5555000;
    v01->control.v_intr_masking = 0;
    v01->state.fs.base = 0xF5;
    v01->state.gs.base = 0x65;
    v01->state.tr.selector = 0x28;
    v01->state.kernel_gs_base = 0xAB;
    v01->state.lstar = 0x1234;
    v01->state.sysenter_eip = 0x77;
    v01->state.g_pat = 0x0007040600070406ULL;
    v01->state.cr3 = 0xDEAD000;

    baseline(v12);
    v12->control.intercept_cr = 0x10;
    v12->control.intercept_dr = 0x80;
    v12->control.intercept_exceptions = (1u << 6) | (1u << 14);
    v12->control.intercept_misc1 |= 1u << 18;           /* CPUID */
    v12->control.intercept_misc3 = 1;
    v12->control.tsc_offset = 5;
    v12->control.v_tpr = 8;
    v12->control.v_irq = 1;
    v12->control.v_intr_prio = 2;
    v12->control.v_intr_vector = 0x31;
    v12->control.event_inj = NS_EVT_VALID | 0x30;
    v12->state.rip = 0x1000;
    v12->state.rsp = 0x7000;
    v12->state.rax = 0x42;
    v12->state.cr2 = 0x99;
    v12->state.efer = NS_EFER_LME | NS_EFER_LMA | NS_EFER_SVME;
    v12->state.g_pat = 0x0606060606060606ULL;
    v12->state.fs.base = 0xBAD;                         /* VMRUN ignores it */

    memset(v02, 0xCC, sizeof(*v02));
    nsvm_build_vmcb02(&g_caps, v01, v12, &p, v02);
    CHECK(v02->control.intercept_cr == 0x10);
    CHECK(v02->control.intercept_dr == 0x80);
    CHECK(v02->control.intercept_exceptions == ((1u << 6) | (1u << 14) | (1u << 18)));
    CHECK(!(v02->control.intercept_misc1 & NS_I_VINTR));
    CHECK(v02->control.intercept_misc1 & (1u << 31));
    CHECK(v02->control.intercept_misc1 & (1u << 18));
    CHECK((v02->control.intercept_misc1 & (NS_I_IOIO | NS_I_MSR)) ==
          (NS_I_IOIO | NS_I_MSR));
    CHECK(v02->control.intercept_misc2 == 0x7F);
    CHECK(v02->control.intercept_misc3 == 1);
    CHECK(v02->control.iopm_base_pa == 0xA000);
    CHECK(v02->control.msrpm_base_pa == 0xB000);
    CHECK(v02->control.guest_asid == 7);
    CHECK(v02->control.tlb_control == SVM_TLB_CTRL_FLUSH_ALL);
    CHECK(v02->control.tsc_offset == 105);
    CHECK(v02->control.np_enable == 1 && v02->control.n_cr3 == 0xC000);
    CHECK(v02->control.v_tpr == 8 && v02->control.v_irq == 1 &&
          v02->control.v_intr_prio == 2 && v02->control.v_intr_vector == 0x31);
    CHECK(v02->control.v_intr_masking == 1);
    CHECK(v02->control.event_inj == (NS_EVT_VALID | 0x30));
    CHECK(v02->control.exit_code == 0 && v02->control.vmcb_clean == 0);
    CHECK(v02->state.rip == 0x1000 && v02->state.rsp == 0x7000 &&
          v02->state.rax == 0x42 && v02->state.cr2 == 0x99);
    CHECK(v02->state.cr3 == 0x300000);
    CHECK(v02->state.efer & NS_EFER_SVME);
    CHECK(v02->state.g_pat == 0x0606060606060606ULL);
    CHECK(v02->state.fs.base == 0xF5 && v02->state.gs.base == 0x65 &&
          v02->state.tr.selector == 0x28 && v02->state.kernel_gs_base == 0xAB &&
          v02->state.lstar == 0x1234 && v02->state.sysenter_eip == 0x77);

    /* Without NP12, L2's gPAT is L1's (it shares L1's physical space). */
    v12->control.np_enable = 0;
    nsvm_build_vmcb02(&g_caps, v01, v12, &p, v02);
    CHECK(v02->state.g_pat == v01->state.g_pat);
    /* L2 EFER without SVME still runs with it set in VMCB02. */
    v12->state.efer = 0;
    nsvm_build_vmcb02(&g_caps, v01, v12, &p, v02);
    CHECK(v02->state.efer == NS_EFER_SVME);

}

static void test_exit_owner(void)
{
    vmcb_t *v = VMCB(0);
    vmcb_ctrl_t *k;
    const uint64_t iopm = 0x100000, msrpm = 0x104000;
    baseline(v);
    k = &v->control;
    memset(g_l1mem + iopm, 0, SVM_IOPM_SIZE);
    memset(g_l1mem + msrpm, 0, SVM_MSRPM_SIZE);

    k->intercept_cr = 1u << 16 | 1u << 3;               /* write CR0, read CR3 */
    k->intercept_dr = 1u << 7;
    k->intercept_exceptions = (1u << 6) | (1u << 13);
    k->intercept_misc1 |= (1u << 18) | (1u << 0) | (1u << 4) | (1u << 24);
    k->intercept_misc2 |= (1u << 1) | (1u << 3) | (1u << 16);   /* VMMCALL, VMSAVE, XSETBV(0x8D?) */
    k->intercept_misc3 = 1u << 2;

#define OWN(code, i1, rcx) nsvm_exit_owner(k, code, i1, rcx, l1_read, NULL)
    CHECK(OWN(0x10, 0, 0) == NSVM_EXIT_TO_L1);         /* write CR0 */
    CHECK(OWN(0x00, 0, 0) == NSVM_EXIT_TO_L0);         /* read CR0 */
    CHECK(OWN(0x03, 0, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(0x13, 0, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(0x27, 0, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(0x37, 0, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(0x46, 0, 0) == NSVM_EXIT_TO_L1);         /* #UD */
    CHECK(OWN(0x4D, 0, 0) == NSVM_EXIT_TO_L1);         /* #GP */
    CHECK(OWN(0x4E, 0, 0) == NSVM_EXIT_TO_L0);         /* #PF */
    CHECK(OWN(0x60, 0, 0) == NSVM_EXIT_TO_L0);         /* INTR: always L0 */
    CHECK(OWN(0x61, 0, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(0x64, 0, 0) == NSVM_EXIT_TO_L1);         /* VINTR */
    CHECK(OWN(0x72, 0, 0) == NSVM_EXIT_TO_L1);         /* CPUID */
    CHECK(OWN(0x78, 0, 0) == NSVM_EXIT_TO_L1);         /* HLT */
    CHECK(OWN(0x79, 0, 0) == NSVM_EXIT_TO_L0);         /* INVLPG */
    CHECK(OWN(0x7F, 0, 0) == NSVM_EXIT_TO_L0);         /* SHUTDOWN */
    CHECK(OWN(SVM_EXIT_VMRUN, 0, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(0x81, 0, 0) == NSVM_EXIT_TO_L1);         /* VMMCALL */
    CHECK(OWN(0x82, 0, 0) == NSVM_EXIT_TO_L0);         /* VMLOAD */
    CHECK(OWN(0x83, 0, 0) == NSVM_EXIT_TO_L1);         /* VMSAVE */
    CHECK(OWN(0x84, 0, 0) == NSVM_EXIT_TO_L0);         /* STGI */
    CHECK(OWN(0x90, 0, 0) == NSVM_EXIT_TO_L1);         /* misc2 bit 16 */
    CHECK(OWN(0x91, 0, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(0xA2, 0, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(0xA0, 0, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_NPF, 0, 0) == NSVM_EXIT_NPF);
    CHECK(OWN(0x401, 0, 0) == NSVM_EXIT_TO_L0);

    /* I/O: OUT 0x1234 (8-bit) intercepted, 0x80 not; a 32-bit access to
     * 0x1231 crosses into 0x1234. */
    g_l1mem[iopm + 0x1234 / 8] |= 1u << (0x1234 % 8);
    CHECK(OWN(SVM_EXIT_IOIO, (0x1234ULL << 16) | SVM_IOIO_SIZE_8, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_IOIO, (0x80ULL << 16) | SVM_IOIO_SIZE_8, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_IOIO, (0x1231ULL << 16) | SVM_IOIO_SIZE_32, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_IOIO, (0x1230ULL << 16) | SVM_IOIO_SIZE_32, 0) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_IOIO, (0x1233ULL << 16) | SVM_IOIO_SIZE_16, 0) == NSVM_EXIT_TO_L1);
    /* Port 0xFFFF, 32-bit: reads the 3 bits past the end of the map. */
    g_l1mem[iopm + 0x10000 / 8] |= 1;
    CHECK(OWN(SVM_EXIT_IOIO, (0xFFFFULL << 16) | SVM_IOIO_SIZE_32, 0) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_IOIO, (0xFFFFULL << 16) | SVM_IOIO_SIZE_8, 0) == NSVM_EXIT_TO_L0);
    /* IOIO intercept off: never L1's. */
    k->intercept_misc1 &= ~NS_I_IOIO;
    CHECK(OWN(SVM_EXIT_IOIO, (0x1234ULL << 16) | SVM_IOIO_SIZE_8, 0) == NSVM_EXIT_TO_L0);
    k->intercept_misc1 |= NS_I_IOIO;
    /* Map outside L1 RAM: intercepted. */
    k->iopm_base_pa = 0x7FF000;
    CHECK(OWN(SVM_EXIT_IOIO, (0xF000ULL << 16) | SVM_IOIO_SIZE_8, 0) == NSVM_EXIT_TO_L1);
    k->iopm_base_pa = iopm | 0xABC;                     /* low bits ignored */
    CHECK(OWN(SVM_EXIT_IOIO, (0x1234ULL << 16) | SVM_IOIO_SIZE_8, 0) == NSVM_EXIT_TO_L1);
    k->iopm_base_pa = iopm;

    /* MSR: read 0x10 intercepted, write not; write of 0xC0000102 only;
     * 0xC0010117 read; 0x40000000 (outside the map) always. */
    CHECK(nsvm_msrpm_bit(0x10) == 0x20);
    CHECK(nsvm_msrpm_bit(0xC0000080) == 0x4000 + 0x100);
    CHECK(nsvm_msrpm_bit(0xC0010117) == 0x8000 + 0x22E);
    CHECK(nsvm_msrpm_bit(0x2000) == -1);
    CHECK(nsvm_msrpm_bit(0xC0002000) == -1);
    CHECK(nsvm_msrpm_bit(0x40000000) == -1);
    g_l1mem[msrpm + 0x20 / 8] |= 1u << (0x20 % 8);
    {
        int64_t b = nsvm_msrpm_bit(0xC0000102) + 1;
        g_l1mem[msrpm + b / 8] |= 1u << (b % 8);
        b = nsvm_msrpm_bit(0xC0010117);
        g_l1mem[msrpm + b / 8] |= 1u << (b % 8);
    }
    CHECK(OWN(SVM_EXIT_MSR, 0, 0x10) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_MSR, 1, 0x10) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_MSR, 0, 0xC0000102) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_MSR, 1, 0xC0000102) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_MSR, 0, 0xC0010117) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_MSR, 1, 0xC0010117) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_MSR, 0, 0x40000000) == NSVM_EXIT_TO_L1);
    CHECK(OWN(SVM_EXIT_MSR, 0, 0x1B) == NSVM_EXIT_TO_L0);
    /* Upper half of RCX is ignored. */
    CHECK(OWN(SVM_EXIT_MSR, 0, 0xFFFFFFFF00000010ULL) == NSVM_EXIT_TO_L1);
    k->intercept_misc1 &= ~NS_I_MSR;
    CHECK(OWN(SVM_EXIT_MSR, 0, 0x10) == NSVM_EXIT_TO_L0);
    CHECK(OWN(SVM_EXIT_MSR, 0, 0x40000000) == NSVM_EXIT_TO_L0);

    /* NPF without NP12 is L0's own (NPT01 fault). */
    k->np_enable = 0;
    CHECK(OWN(SVM_EXIT_NPF, 0, 0) == NSVM_EXIT_TO_L0);
#undef OWN
}

static void test_flush(void)
{
    vmcb_t *v = VMCB(0);
    nsvm_tlb_state_t s;
    memset(&s, 0, sizeof(s));
    baseline(v);

    CHECK(nsvm_flush_decision(&v->control, &s) == (NSVM_FLUSH_TLB | NSVM_DROP_NPT02));
    CHECK(nsvm_flush_decision(&v->control, &s) == 0);
    v->control.tlb_control = SVM_TLB_CTRL_FLUSH_ASID;
    CHECK(nsvm_flush_decision(&v->control, &s) == (NSVM_FLUSH_TLB | NSVM_DROP_NPT02));
    v->control.tlb_control = SVM_TLB_CTRL_NONE;
    CHECK(nsvm_flush_decision(&v->control, &s) == 0);
    v->control.guest_asid = 2;
    CHECK(nsvm_flush_decision(&v->control, &s) == NSVM_FLUSH_TLB);
    CHECK(nsvm_flush_decision(&v->control, &s) == 0);
    v->control.n_cr3 = 0x201000;
    CHECK(nsvm_flush_decision(&v->control, &s) == (NSVM_FLUSH_TLB | NSVM_DROP_NPT02));
    v->control.np_enable = 0;
    CHECK(nsvm_flush_decision(&v->control, &s) == (NSVM_FLUSH_TLB | NSVM_DROP_NPT02));
    /* nCR3 is ignored without NP. */
    v->control.n_cr3 = 0x999000;
    CHECK(nsvm_flush_decision(&v->control, &s) == 0);
}

static void test_exit_record_and_host_load(void)
{
    vmcb_t *v12 = VMCB(0);
    vmcb_t *v02 = VMCB(1);
    vmcb_t *v01 = VMCB(2);
    nsvm_hsave_t h;
    nsvm_exit_t e = { 0x72, 0x11, 0x22, NS_EVT_VALID | 0x30, 0x1002, true, 0, { 0 } };
    nsvm_caps_t c;

    baseline(v12);
    v12->control.event_inj = NS_EVT_VALID | 0x30;
    v12->control.nrip = 0xAAAA;
    memset(v02, 0, sizeof(*v02));
    v02->state.rip = 0x1000;
    v02->state.rsp = 0x6FF0;
    v02->state.rax = 7;
    v02->state.cr2 = 0x5000;
    v02->state.cr0 = 0x11;
    v02->state.efer = NS_EFER_SVME;
    v02->state.cs.selector = 0x08;
    v02->state.cs.attrib = 0xC9B;
    v02->state.cpl = 0;
    v02->state.rflags = 0x202;
    v02->state.g_pat = 0x1111;
    v02->control.v_tpr = 3;
    v02->control.v_irq = 0;

    c = g_caps;
    c.features &= ~NSVM_F_NRIPS;
    nsvm_vmexit_record(&c, v12, v02, &e, false);
    CHECK(v12->control.exit_code == 0x72 && v12->control.exit_info_1 == 0x11 &&
          v12->control.exit_info_2 == 0x22 &&
          v12->control.exit_int_info == (NS_EVT_VALID | 0x30));
    CHECK(v12->control.event_inj == 0);
    CHECK(v12->control.interrupt_shadow == 1);
    CHECK(v12->control.nrip == 0xAAAA);                 /* not offered */
    CHECK(v12->control.v_tpr == 3 && v12->control.v_irq == 0);
    CHECK(v12->state.rip == 0x1000 && v12->state.rsp == 0x6FF0 &&
          v12->state.rax == 7 && v12->state.cr2 == 0x5000);
    CHECK(v12->state.efer == 0);                        /* L2 never set SVME */
    CHECK(v12->state.cs.attrib == 0xC9B && v12->state.rflags == 0x202);
    CHECK(v12->state.g_pat == 0x1111);
    c.features |= NSVM_F_NRIPS;
    nsvm_vmexit_record(&c, v12, v02, &e, true);
    CHECK(v12->control.nrip == 0x1002);
    CHECK(v12->state.efer == NS_EFER_SVME);

    /* Instruction bytes: only with decode assists offered. */
    e.insn_len = 5;
    memcpy(e.insn, "\xA1\x00\x00\x40\x00", 5);
    memset(v12->control.guest_inst_bytes, 0x77, 15);
    c.features &= ~NSVM_F_DECODE;
    nsvm_vmexit_record(&c, v12, v02, &e, true);
    CHECK(v12->control.num_bytes_fetched == 0);
    CHECK(v12->control.guest_inst_bytes[0] == 0);
    c.features |= NSVM_F_DECODE;
    nsvm_vmexit_record(&c, v12, v02, &e, true);
    CHECK(v12->control.num_bytes_fetched == 5);
    CHECK(memcmp(v12->control.guest_inst_bytes, "\xA1\x00\x00\x40\x00", 5) == 0);
    CHECK(v12->control.guest_inst_bytes[5] == 0 &&
          v12->control.guest_inst_bytes[14] == 0);
    e.insn_len = 0;

    /* L1 host state back. */
    memset(v01, 0, sizeof(*v01));
    v01->state.cs.selector = 0x08;
    v01->state.cs.attrib = 0x29B;
    v01->state.efer = NS_EFER_SVME | NS_EFER_LME | NS_EFER_LMA;
    v01->state.cr0 = 0x80000011;
    v01->state.cr3 = 0x10000;
    v01->state.cr4 = 0x20;
    v01->state.rip = 0x20100;
    v01->state.rsp = 0x2CF00;
    v01->state.rax = 0x40000;
    v01->state.rflags = 0x2;
    v01->state.gdtr.base = 0x2D000;
    nsvm_hsave_save(&v01->state, 0x20103, &h);
    CHECK(h.rip == 0x20103 && h.rax == 0x40000 && h.cr3 == 0x10000 &&
          h.gdtr.base == 0x2D000 && h.cs.attrib == 0x29B);

    memset(&v01->state, 0x5A, sizeof(v01->state));
    v02->state.dr6 = 0xFFFF4FF0;
    v02->state.dr7 = 0x401;
    v02->state.kernel_gs_base = 0x5EED0002;
    v02->state.fs.base = 0xF00;
    v02->state.cpl = 3;
    nsvm_load_host(&h, &v01->state, &v02->state);
    CHECK(v01->state.rip == 0x20103 && v01->state.rsp == 0x2CF00 &&
          v01->state.rax == 0x40000);
    CHECK(v01->state.cr0 == 0x80000011 && v01->state.cr3 == 0x10000 &&
          v01->state.cr4 == 0x20);
    CHECK(v01->state.efer == (NS_EFER_SVME | NS_EFER_LME | NS_EFER_LMA));
    CHECK(v01->state.cs.selector == 0x08 && v01->state.cs.attrib == 0x29B);
    CHECK(v01->state.gdtr.base == 0x2D000);
    CHECK(v01->state.cpl == 0 && v01->state.dr7 == 0x400);
    CHECK(v01->state.cr2 == 0x5000 && v01->state.dr6 == 0xFFFF4FF0);
    CHECK(v01->state.kernel_gs_base == 0x5EED0002 && v01->state.fs.base == 0xF00);
    CHECK(v01->state.rflags == 0x2);

}

static void test_vmload(void)
{
    vmcb_state_t a, b;

    memset(&a, 0, sizeof(a));
    memset(&b, 0x77, sizeof(b));
    b.kernel_gs_base = 0x0000800000001000ULL;           /* not canonical */
    b.fs.base = 0x00007FFFFFFFF000ULL;
    b.lstar = 0xFFFF800000000000ULL;
    b.star = 0x0023001000000000ULL;
    b.sysenter_cs = 0x10;
    b.tr.selector = 0x28;
    b.ldtr.limit = 0xFFFF;
    nsvm_vmload_state(&a, &b, 48);
    CHECK(a.kernel_gs_base == 0xFFFF800000001000ULL);
    CHECK(a.fs.base == 0x00007FFFFFFFF000ULL);
    CHECK(a.lstar == 0xFFFF800000000000ULL);
    CHECK(a.star == 0x0023001000000000ULL);             /* not an address */
    CHECK(a.sysenter_cs == 0x10 && a.tr.selector == 0x28 && a.ldtr.limit == 0xFFFF);
    /* Nothing else is touched. */
    CHECK(a.rip == 0 && a.cr3 == 0 && a.efer == 0 && a.cs.base == 0);
    /* la_bits 0: copied as is. */
    nsvm_vmload_state(&a, &b, 0);
    CHECK(a.kernel_gs_base == 0x0000800000001000ULL);
}

/* NPT12 layout in fake L1 memory: PML4 0x200000, PDPT 0x201000, PD
 * 0x202000, PT 0x203000. */
#define NP_RWU (NS_PTE_P | NS_PTE_RW | NS_PTE_US)
static void npt_setup(void)
{
    memset(g_l1mem + 0x200000, 0, 0x4000);
    l1_put64(0x200000, 0x201000 | NP_RWU);
    l1_put64(0x201000, 0x202000 | NP_RWU);
    l1_put64(0x202000, 0x203000 | NP_RWU);
    /* L2 0x0000-0x4FFF -> L1 0x50000+ (4K), 0x5000 not present. */
    for (int i = 0; i < 5; i++)
        l1_put64(0x203000 + i * 8, (0x50000 + i * 0x1000) | NP_RWU);
    /* L2 0x6000: read-only; 0x7000: no-execute; 0x8000: supervisor. */
    l1_put64(0x203000 + 6 * 8, 0x56000 | NS_PTE_P | NS_PTE_US);
    l1_put64(0x203000 + 7 * 8, 0x57000 | NP_RWU | NS_PTE_NX);
    l1_put64(0x203000 + 8 * 8, 0x58000 | NS_PTE_P | NS_PTE_RW);
    /* L2 0x9000: reserved bit 51 (maxphy 48). */
    l1_put64(0x203000 + 9 * 8, 0x59000 | NP_RWU | (1ULL << 51));
    /* L2 0x200000-0x3FFFFF: 2 MiB page at L1 0x400000, dirty. */
    l1_put64(0x202000 + 8, 0x400000 | NP_RWU | NS_PTE_PS | NS_PTE_D);
    /* L2 0x400000: 2 MiB page with a reserved bit in 20:13. */
    l1_put64(0x202000 + 16, 0x600000 | NP_RWU | NS_PTE_PS | (1ULL << 13));
    /* L2 1 GiB: 1 GiB page at L1 0x40000000. */
    l1_put64(0x201000 + 8, 0x40000000ULL | NP_RWU | NS_PTE_PS);
    /* L2 2 GiB: table outside L1 RAM. */
    l1_put64(0x201000 + 16, 0x7FFFF000ULL | NP_RWU);
}

static void test_npt(void)
{
    nsvm_npt_walk_t w;

    npt_setup();
#define WALK(gpa, acc, nxe) nsvm_npt_walk(l1_read, NULL, 0x200000, gpa, acc, nxe, 48, &w)
    WALK(0x3123, 0, true);
    CHECK(w.status == NSVM_NPT_OK && w.gpa1 == 0x53123 && w.write && w.exec);
    CHECK(w.levels == 4 && w.entry_pa[0] == 0x200000 && w.entry_pa[3] == 0x203018);
    CHECK(!w.dirty);
    WALK(0x3123, NSVM_ACC_WRITE | NSVM_ACC_FETCH, true);
    CHECK(w.status == NSVM_NPT_OK);

    WALK(0x5000, 0, true);
    CHECK(w.status == NSVM_NPT_FAULT && !w.present && w.levels == 4);
    WALK(0x6010, 0, true);
    CHECK(w.status == NSVM_NPT_OK && !w.write && w.gpa1 == 0x56010);
    WALK(0x6010, NSVM_ACC_WRITE, true);
    CHECK(w.status == NSVM_NPT_FAULT && w.present);
    WALK(0x7000, 0, true);
    CHECK(w.status == NSVM_NPT_OK && !w.exec);
    WALK(0x7000, NSVM_ACC_FETCH, true);
    CHECK(w.status == NSVM_NPT_FAULT && w.present);
    WALK(0x7000, 0, false);                             /* NX without NXE */
    CHECK(w.status == NSVM_NPT_RSVD);
    WALK(0x8000, 0, true);                              /* U clear */
    CHECK(w.status == NSVM_NPT_FAULT && w.present);
    WALK(0x9000, 0, true);
    CHECK(w.status == NSVM_NPT_RSVD && w.present);
    WALK(0x2ABCDE, NSVM_ACC_WRITE, true);
    CHECK(w.status == NSVM_NPT_OK && w.gpa1 == 0x4ABCDE && w.dirty && w.levels == 3);
    WALK(0x400000, 0, true);
    CHECK(w.status == NSVM_NPT_RSVD);
    WALK(0x40001234ULL, 0, true);
    CHECK(w.status == NSVM_NPT_OK && w.gpa1 == 0x40001234ULL && w.levels == 2);
    WALK(0x80000000ULL, 0, true);
    CHECK(w.status == NSVM_NPT_BAD_READ);
    /* PS in the PML4 entry is reserved. */
    l1_put64(0x200000 + 8, 0x201000 | NP_RWU | NS_PTE_PS);
    WALK(1ULL << 39, 0, true);
    CHECK(w.status == NSVM_NPT_RSVD);
    /* nCR3 low bits ignored. */
    nsvm_npt_walk(l1_read, NULL, 0x200018, 0x1000, 0, true, 48, &w);
    CHECK(w.status == NSVM_NPT_OK && w.gpa1 == 0x51000);

    /* A/D. */
    WALK(0x3000, NSVM_ACC_WRITE, true);
    CHECK(nsvm_npt_set_ad(&w, true, l1_or, NULL));
    CHECK(l1_get64(0x200000) & NS_PTE_A);
    CHECK(l1_get64(0x201000) & NS_PTE_A);
    CHECK(l1_get64(0x202000) & NS_PTE_A);
    CHECK((l1_get64(0x203018) & (NS_PTE_A | NS_PTE_D)) == (NS_PTE_A | NS_PTE_D));
    CHECK(!(l1_get64(0x202000) & NS_PTE_D));
    WALK(0x4000, 0, true);
    CHECK(nsvm_npt_set_ad(&w, false, l1_or, NULL));
    CHECK((l1_get64(0x203020) & (NS_PTE_A | NS_PTE_D)) == NS_PTE_A);
    WALK(0x4000, 0, true);
    CHECK(!w.dirty);
    WALK(0x5000, 0, true);
    CHECK(!nsvm_npt_set_ad(&w, false, l1_or, NULL));

    /* EXITINFO1 for L1. */
    WALK(0x5000, 0, true);
    CHECK(nsvm_npf_info1(SVM_NPF_RW | SVM_NPF_P | SVM_NPF_GPA_VALID, &w) ==
          (SVM_NPF_RW | SVM_NPF_GPA_VALID));
    WALK(0x6000, NSVM_ACC_WRITE, true);
    CHECK(nsvm_npf_info1(SVM_NPF_RW | SVM_NPF_US | SVM_NPF_GPTW_FINAL, &w) ==
          (SVM_NPF_P | SVM_NPF_RW | SVM_NPF_US | SVM_NPF_GPTW_FINAL));
    WALK(0x9000, NSVM_ACC_FETCH, true);
    CHECK(nsvm_npf_info1(SVM_NPF_ID | SVM_NPF_GPA_VALID, &w) ==
          (SVM_NPF_P | SVM_NPF_RSVD | SVM_NPF_ID | SVM_NPF_GPA_VALID));
#undef WALK
}

/* Decode: @bytes (a string literal) for exit @code. */
static bool dec(uint64_t code, const char *bytes, unsigned len,
                const nsvm_insn_ctx_t *x, uint64_t *v)
{
    *v = 0xDEAD;
    return nsvm_decode_info1(code, (const uint8_t *)bytes, len, x, v);
}
#define DEC(code, s, x, v) dec((code), (s), (unsigned)(sizeof(s) - 1), (x), (v))
#define MOV (1ULL << 63)

static void test_decode(void)
{
    nsvm_insn_ctx_t x64, x32, x16;
    uint64_t v;

    memset(&x64, 0, sizeof(x64));
    for (unsigned i = 0; i < 16; i++)
        x64.gpr[i] = 0x1000ULL * (i + 1);           /* RAX 0x1000 ... */
    x64.rip = 0x400000;
    x64.seg_base[3] = 0x7000000;                    /* DS: ignored in 64-bit */
    x64.seg_base[4] = 0x10000000;                   /* FS */
    x64.seg_base[5] = 0x20000000;                   /* GS */
    x64.code64 = true;
    x32 = x64;
    x32.code64 = false;
    x32.code32 = true;
    x32.seg_base[2] = 0x200;                        /* SS */
    x32.seg_base[3] = 0x100;                        /* DS */
    x16 = x32;
    x16.code32 = false;

    /* Which exits have decode information. */
    CHECK(nsvm_decode_has_info1(0x00) && nsvm_decode_has_info1(0x1F) &&
          nsvm_decode_has_info1(0x20) && nsvm_decode_has_info1(0x3F));
    CHECK(nsvm_decode_has_info1(0x65) && nsvm_decode_has_info1(0x75) &&
          nsvm_decode_has_info1(0x79) && nsvm_decode_has_info1(0x7A));
    CHECK(!nsvm_decode_has_info1(0x40) && !nsvm_decode_has_info1(0x72) &&
          !nsvm_decode_has_info1(0x7B) && !nsvm_decode_has_info1(0x400));
    CHECK(nsvm_decode_wants_bytes(0x4E, 0x2) && nsvm_decode_wants_bytes(0x400, 0x6));
    CHECK(!nsvm_decode_wants_bytes(0x4E, 0x10) && !nsvm_decode_wants_bytes(0x400, 0x15));
    CHECK(!nsvm_decode_wants_bytes(0x4D, 0) && !nsvm_decode_wants_bytes(0x79, 0));
    CHECK(!DEC(0x72, "\x0F\xA2", &x64, &v));

    /* MOV CRx: the GPR in [3:0], bit 63. */
    CHECK(DEC(0x13, "\x0F\x22\xDD", &x64, &v) && v == (MOV | 5)); /* mov cr3, rbp */
    CHECK(DEC(0x13, "\x41\x0F\x22\xD8", &x64, &v) && v == (MOV | 8)); /* mov cr3, r8 */
    CHECK(DEC(0x18, "\x44\x0F\x22\xC1", &x64, &v) && v == (MOV | 1)); /* mov cr8, rcx */
    CHECK(DEC(0x04, "\x0F\x20\xE7", &x32, &v) && v == (MOV | 7));  /* mov edi, cr4 */
    CHECK(DEC(0x04, "\x0F\x20\x27", &x32, &v) && v == (MOV | 7));  /* mod ignored */
    CHECK(DEC(0x18, "\xF0\x0F\x22\xC0", &x32, &v) && v == MOV);   /* lock mov cr0=cr8 */
    CHECK(DEC(0x65, "\x0F\x22\xC3", &x64, &v) && v == (MOV | 3));  /* selective */
    CHECK(DEC(0x10, "\x0F\x06", &x64, &v) && v == 0);               /* CLTS */
    CHECK(DEC(0x10, "\x0F\x01\xF0", &x64, &v) && v == 0);           /* LMSW ax */
    CHECK(DEC(0x65, "\x0F\x01\x30", &x64, &v) && v == 0);           /* LMSW [rax] */
    CHECK(DEC(0x00, "\x0F\x01\xE0", &x64, &v) && v == 0);           /* SMSW eax */
    CHECK(!DEC(0x00, "\x0F\x22\xC0", &x64, &v));                    /* a write */
    CHECK(!DEC(0x13, "\x0F\x20\xD8", &x64, &v));                    /* a read */
    CHECK(!DEC(0x00, "\x0F\x01\xF0", &x64, &v));                    /* LMSW: write */
    CHECK(!DEC(0x13, "\x0F\x06", &x64, &v));                        /* CLTS: CR0 */
    CHECK(!DEC(0x13, "\x0F\x22", &x64, &v));                        /* cut */
    CHECK(!DEC(0x13, "\x41", &x64, &v));
    CHECK(!DEC(0x13, "\x41\x0F\x22\xD8", &x32, &v));                /* INC ECX */

    /* MOV DRx */
    CHECK(DEC(0x37, "\x0F\x23\xFA", &x64, &v) && v == (MOV | 2));  /* mov dr7, rdx */
    CHECK(DEC(0x26, "\x0F\x21\xF0", &x32, &v) && v == MOV);        /* mov eax, dr6 */
    CHECK(DEC(0x37, "\x49\x0F\x23\xFF", &x64, &v) && v == (MOV | 15));
    CHECK(!DEC(0x37, "\x0F\x21\xFA", &x64, &v));
    CHECK(!DEC(0x26, "\x0F\x23\xF0", &x64, &v));

    /* INTn */
    CHECK(DEC(0x75, "\xCD\x42", &x32, &v) && v == 0x42);
    CHECK(DEC(0x75, "\x66\xCD\x80", &x16, &v) && v == 0x80);
    CHECK(!DEC(0x75, "\xCC", &x32, &v));
    CHECK(!DEC(0x75, "\xCD", &x32, &v));

    /* INVLPG, 64-bit */
    CHECK(DEC(0x79, "\x0F\x01\x3B", &x64, &v) && v == 0x4000);      /* [rbx] */
    CHECK(DEC(0x79, "\x0F\x01\x7B\x10", &x64, &v) && v == 0x4010);  /* [rbx+0x10] */
    CHECK(DEC(0x79, "\x0F\x01\x7B\xF0", &x64, &v) && v == 0x3FF0);  /* [rbx-0x10] */
    CHECK(DEC(0x79, "\x0F\x01\xBC\x8E\x00\x01\x00\x00", &x64, &v) &&
          v == 0x7000 + 0x2000 * 4 + 0x100);                        /* [rsi+rcx*4+0x100] */
    CHECK(DEC(0x79, "\x0F\x01\x3D\x00\x10\x00\x00", &x64, &v) &&
          v == 0x400000 + 7 + 0x1000);                              /* [rip+0x1000] */
    CHECK(DEC(0x79, "\x67\x0F\x01\x3D\x00\x10\x00\x00", &x64, &v) &&
          v == 0x400000 + 8 + 0x1000);                              /* [eip+0x1000] */
    CHECK(DEC(0x79, "\x0F\x01\x3C\x25\x78\x56\x34\x12", &x64, &v) &&
          v == 0x12345678);                                         /* [disp32] */
    CHECK(DEC(0x79, "\x64\x0F\x01\x38", &x64, &v) && v == 0x10001000); /* fs:[rax] */
    CHECK(DEC(0x79, "\x65\x41\x0F\x01\x38", &x64, &v) && v == 0x20009000); /* gs:[r8] */
    CHECK(DEC(0x79, "\x3E\x0F\x01\x38", &x64, &v) && v == 0x1000);  /* ds: base 0 */
    CHECK(DEC(0x79, "\x42\x0F\x01\x3C\x20", &x64, &v) &&
          v == 0x1000 + 0xD000);                                    /* [rax+r12] */
    CHECK(DEC(0x79, "\x0F\x01\x3C\x24", &x64, &v) && v == 0x5000);  /* [rsp] */
    CHECK(DEC(0x79, "\x41\x0F\x01\x7D\x00", &x64, &v) && v == 0xE000); /* [r13+0] */
    CHECK(DEC(0x79, "\x41\x0F\x01\x3B\x66", &x64, &v) && v == 0xC000); /* [r11] */
    CHECK(DEC(0x79, "\x41\x66\x0F\x01\x3B", &x64, &v) && v == 0x4000); /* REX, 66: REX dropped */
    x64.gpr[3] = 0x100003000ULL;
    CHECK(DEC(0x79, "\x67\x0F\x01\x3B", &x64, &v) && v == 0x3000);  /* [ebx] */
    CHECK(DEC(0x79, "\x0F\x01\x3B", &x64, &v) && v == 0x100003000ULL);
    x64.gpr[3] = 0x4000;
    CHECK(!DEC(0x79, "\x0F\x01\xF8", &x64, &v));                    /* SWAPGS */
    CHECK(!DEC(0x79, "\x0F\x01\x7B", &x64, &v));                    /* cut */
    CHECK(!DEC(0x79, "\x0F\x01\x3C", &x64, &v));                    /* no SIB */
    CHECK(!DEC(0x79, "\x0F\x01\x30", &x64, &v));                    /* /6: LMSW */

    /* INVLPG, 32-bit: DS (or SS for EBP/ESP) base, 32-bit wrap */
    CHECK(DEC(0x79, "\x0F\x01\x7B\x10", &x32, &v) && v == 0x100 + 0x4010);
    CHECK(DEC(0x79, "\x0F\x01\x7D\x04", &x32, &v) && v == 0x200 + 0x6004); /* [ebp+4] */
    CHECK(DEC(0x79, "\x0F\x01\x3C\x24", &x32, &v) && v == 0x200 + 0x5000); /* [esp] */
    CHECK(DEC(0x79, "\x0F\x01\x3D\x00\x50\x00\x00", &x32, &v) &&
          v == 0x100 + 0x5000);                                     /* absolute */
    CHECK(DEC(0x79, "\x2E\x0F\x01\x3B", &x32, &v) && v == 0x4000);  /* cs: base 0 */
    x32.seg_base[3] = 0xFFFFF000;
    CHECK(DEC(0x79, "\x0F\x01\x3B", &x32, &v) && v == 0x3000);      /* wraps */
    x32.seg_base[3] = 0x100;
    CHECK(DEC(0x79, "\x67\x0F\x01\x3F", &x32, &v) &&
          v == 0x100 + 0x4000);                                     /* [bx] (16-bit) */

    /* INVLPG, 16-bit addressing */
    CHECK(DEC(0x79, "\x0F\x01\x38", &x16, &v) && v == 0x100 + 0x4000 + 0x7000); /* [bx+si] */
    CHECK(DEC(0x79, "\x0F\x01\x7B\x05", &x16, &v) &&
          v == 0x200 + 0x6000 + 0x8000 + 5);                        /* [bp+di+5] */
    CHECK(DEC(0x79, "\x0F\x01\x3E\x34\x12", &x16, &v) && v == 0x100 + 0x1234);
    CHECK(DEC(0x79, "\x0F\x01\xBF\xFF\xFF", &x16, &v) &&
          v == 0x100 + 0x3FFF);                                     /* [bx-1] */
    x16.gpr[3] = 0xFFFF;
    CHECK(DEC(0x79, "\x0F\x01\x7F\x01", &x16, &v) && v == 0x100);   /* wraps 16 */
    CHECK(DEC(0x79, "\x67\x0F\x01\x3B", &x16, &v) && v == 0x100 + 0xFFFF); /* [ebx] */
    CHECK(!DEC(0x79, "\x0F\x01\x3E\x34", &x16, &v));                /* cut */

    /* INVLPGA: rAX */
    x64.gpr[0] = 0x123456000ULL;
    CHECK(DEC(0x7A, "\x0F\x01\xDF", &x64, &v) && v == 0x123456000ULL);
    CHECK(DEC(0x7A, "\x67\x0F\x01\xDF", &x64, &v) && v == 0x23456000);
    x32.gpr[0] = 0x123456000ULL;
    CHECK(DEC(0x7A, "\x0F\x01\xDF", &x32, &v) && v == 0x23456000);
    CHECK(!DEC(0x7A, "\x0F\x01\xD8", &x64, &v));                    /* VMRUN */

    /* Fifteen bytes at most */
    CHECK(!DEC(0x75, "\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\xCD\x42",
               &x32, &v));
    CHECK(DEC(0x75, "\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\xCD\x42",
              &x32, &v) && v == 0x42);
}

static void test_vgif(void)
{
    vmcb_t *v12 = VMCB(0);
    vmcb_t *v02 = VMCB(1);
    vmcb_t *v01 = VMCB(2);
    nsvm_l0_params_t p = { 0x1000, 0x3000, 7, 0x50000, 0 };
    nsvm_vgif_t g;
    nsvm_caps_t c = g_caps;

    c.features |= NSVM_F_VGIF;
    baseline(v12);
    memset(v01, 0, sizeof(*v01));
    v12->control.vgif_enable = 1;
    v12->control.vgif = 1;
    v12->control.v_irq = 1;
    v12->control.v_intr_vector = 0x32;
    nsvm_build_vmcb02(&c, v01, v12, &p, v02);
    CHECK(v02->control.vgif_enable == 0 && v02->control.v_irq == 1);
    v02->control.vmcb_clean = 0xFFFFFFFF;
    nsvm_vgif_enter(&c, &v12->control, &v02->control, &g);
    CHECK(g.on && g.gif && !g.held_irq);
    CHECK(v02->control.v_irq == 1 && v02->control.vgif_enable == 0);
    CHECK(v02->control.vmcb_clean == 0xFFFFFFFF);

    /* CLGI holds V_IRQ, STGI gives it back */
    nsvm_vgif_set(&g, &v02->control, false);
    CHECK(!g.gif && g.held_irq && v02->control.v_irq == 0);
    CHECK(!(v02->control.vmcb_clean & (1u << 3)));
    nsvm_vgif_set(&g, &v02->control, false);                /* again */
    CHECK(!g.gif && g.held_irq && v02->control.v_irq == 0);
    v12->control.v_irq = 0;                                 /* as recorded */
    nsvm_vgif_exit(&g, &v12->control);
    CHECK(v12->control.vgif == 0 && v12->control.v_irq == 1);
    nsvm_vgif_set(&g, &v02->control, true);
    CHECK(g.gif && !g.held_irq && v02->control.v_irq == 1);
    v02->control.v_irq = 0;                                 /* taken */
    nsvm_vgif_set(&g, &v02->control, false);
    CHECK(!g.held_irq && v02->control.v_irq == 0);
    nsvm_vgif_set(&g, &v02->control, true);
    CHECK(v02->control.v_irq == 0);
    v12->control.vgif = 0;
    v12->control.v_irq = 0;                                 /* as recorded */
    nsvm_vgif_exit(&g, &v12->control);
    CHECK(v12->control.vgif == 1 && v12->control.v_irq == 0);

    /* VMRUN with V_GIF clear: V_IRQ held from the start */
    v12->control.vgif = 0;
    v12->control.v_irq = 1;
    nsvm_build_vmcb02(&c, v01, v12, &p, v02);
    nsvm_vgif_enter(&c, &v12->control, &v02->control, &g);
    CHECK(g.on && !g.gif && g.held_irq && v02->control.v_irq == 0);

    /* V_GIF_ENABLE clear, or vGIF not offered: off, V_GIF left alone */
    v12->control.vgif_enable = 0;
    nsvm_build_vmcb02(&c, v01, v12, &p, v02);
    nsvm_vgif_enter(&c, &v12->control, &v02->control, &g);
    CHECK(!g.on && v02->control.v_irq == 1);
    nsvm_vgif_set(&g, &v02->control, false);
    CHECK(v02->control.v_irq == 1);
    v12->control.vgif = 1;
    v12->control.v_irq = 0;
    nsvm_vgif_exit(&g, &v12->control);
    CHECK(v12->control.vgif == 1 && v12->control.v_irq == 0);
    v12->control.vgif_enable = 1;
    v12->control.vgif = 0;
    c.features &= ~NSVM_F_VGIF;
    nsvm_build_vmcb02(&c, v01, v12, &p, v02);
    nsvm_vgif_enter(&c, &v12->control, &v02->control, &g);
    CHECK(!g.on && v02->control.v_irq == 0 && !g.held_irq);
}

static void test_virt_vmload(void)
{
    vmcb_ctrl_t k;
    nsvm_caps_t c = g_caps;

    memset(&k, 0, sizeof(k));
    c.features |= NSVM_F_VMSAVE_VIRT;
    CHECK(!nsvm_virt_vmload_on(&c, &k));
    k.virt_vmsave_vmload = 1;
    CHECK(!nsvm_virt_vmload_on(&c, &k));                /* needs NP */
    k.np_enable = 1;
    CHECK(nsvm_virt_vmload_on(&c, &k));
    c.features &= ~NSVM_F_VMSAVE_VIRT;
    CHECK(!nsvm_virt_vmload_on(&c, &k));                /* not offered */
    /* The bits sit where the APM puts them. */
    CHECK(offsetof(vmcb_ctrl_t, n_cr3) == 0xB0);
    {
        uint8_t raw[0x100];
        vmcb_ctrl_t *r = (vmcb_ctrl_t *)raw;
        memset(raw, 0, sizeof(raw));
        r->virt_vmsave_vmload = 1;
        CHECK(raw[0xB8] == 2);
        memset(raw, 0, sizeof(raw));
        r->v_nmi = 1;
        CHECK(raw[0x61] == 1u << 3);                    /* int_ctl bit 11 */
        memset(raw, 0, sizeof(raw));
        r->v_nmi_mask = 1;
        CHECK(raw[0x61] == 1u << 4);                    /* int_ctl bit 12 */
        memset(raw, 0, sizeof(raw));
        r->v_nmi_enable = 1;
        CHECK(raw[0x63] == 1u << 2);                    /* int_ctl bit 26 */
    }
}

static void test_vnmi(void)
{
    vmcb_ctrl_t k;
    nsvm_vnmi_t g;
    nsvm_caps_t c = g_caps;
    unsigned f;

    c.features |= NSVM_F_VNMI;
    memset(&k, 0, sizeof(k));

    /* Off: nothing, and VMCB12 is left alone. */
    k.v_nmi = 1;
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(!g.on && nsvm_vnmi_entry(&g, 0x1000, false, false, true) == 0);
    nsvm_vnmi_exit(&g, 0x1000, &k);
    CHECK(k.v_nmi == 1 && k.v_nmi_mask == 0);
    k.v_nmi_enable = 1;
    c.features &= ~NSVM_F_VNMI;
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(!g.on);
    c.features |= NSVM_F_VNMI;

    /* Pending, unmasked: injected, the mask set, IRET intercepted. */
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(g.on && g.pending && !g.mask);
    f = nsvm_vnmi_entry(&g, 0x1000, false, false, true);
    CHECK(f == (NSVM_VNMI_INJECT | NSVM_VNMI_ICPT_IRET));
    CHECK(!g.pending && g.mask);
    nsvm_vnmi_exit(&g, 0x2000, &k);
    CHECK(k.v_nmi == 0 && k.v_nmi_mask == 1);

    /* Masked (in the handler): a new one waits for the IRET. */
    k.v_nmi = 1;
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(g.pending && g.mask);
    f = nsvm_vnmi_entry(&g, 0x2003, false, false, true);
    CHECK(f == NSVM_VNMI_ICPT_IRET);
    nsvm_vnmi_iret(&g, 0x2010);
    CHECK(g.iret && g.mask);
    f = nsvm_vnmi_entry(&g, 0x2010, false, false, true);   /* IRET not run */
    CHECK(f == NSVM_VNMI_STEP);
    f = nsvm_vnmi_entry(&g, 0x2010, false, false, true);   /* still not */
    CHECK(f == NSVM_VNMI_STEP);
    f = nsvm_vnmi_entry(&g, 0x1005, false, false, true);   /* past it */
    CHECK(f == (NSVM_VNMI_INJECT | NSVM_VNMI_ICPT_IRET));
    CHECK(!g.pending && g.mask && !g.iret);

    /* An IRET with nothing pending: no step; the mask ends once past it. */
    nsvm_vnmi_iret(&g, 0x2010);
    CHECK(nsvm_vnmi_entry(&g, 0x2010, false, false, true) == 0);
    nsvm_vnmi_exit(&g, 0x2010, &k);                         /* not past */
    CHECK(k.v_nmi == 0 && k.v_nmi_mask == 1);
    nsvm_vnmi_exit(&g, 0x1007, &k);
    CHECK(k.v_nmi == 0 && k.v_nmi_mask == 0 && !g.iret);
    CHECK(nsvm_vnmi_entry(&g, 0x1007, false, false, true) == 0);

    /* An IRET without the mask is not tracked. */
    nsvm_vnmi_iret(&g, 0x3000);
    CHECK(!g.iret);

    /* Blocked by V_GIF, another event or an interrupt shadow: waits. */
    k.v_nmi = 1;
    k.v_nmi_mask = 0;
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(nsvm_vnmi_entry(&g, 0x1000, false, false, false) == 0);
    CHECK(nsvm_vnmi_entry(&g, 0x1000, true, false, true) == 0);
    CHECK(nsvm_vnmi_entry(&g, 0x1000, false, true, true) == 0);
    CHECK(g.pending && !g.mask);
    CHECK(nsvm_vnmi_entry(&g, 0x1000, false, false, true) & NSVM_VNMI_INJECT);

    /* An NMI L1 injects with EVENTINJ sets the mask. */
    k.v_nmi = 0;
    k.v_nmi_mask = 0;
    k.event_inj = NS_EVT_VALID | (2u << 8) | 2;
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(g.mask && !g.pending);
    k.event_inj = NS_EVT_VALID | 0x30;                      /* INTR: no */
    nsvm_vnmi_enter(&c, &k, &g);
    CHECK(!g.mask);
    k.event_inj = 0;
}

static void test_passthrough(void)
{
    CHECK(nsvm_passthrough_count == 10);
    for (unsigned i = 0; i < nsvm_passthrough_count; i++)
        CHECK(nsvm_msrpm_bit(nsvm_passthrough_msrs[i]) >= 0);
}

int main(void)
{
    nsvm_host_caps_t h;

    g_l1mem = calloc(1, L1MEM_SIZE);
    assert(g_l1mem);
    host_caps(&h, NSVM_F_NP | NSVM_F_NRIPS | NSVM_F_FLUSHBYASID);
    nsvm_caps_build(&h, &g_caps);

    test_caps_cpuid();
    test_insn_and_msrs();
    test_evtinj();
    test_vmrun_checks();
    test_build_vmcb02();
    test_exit_owner();
    test_flush();
    test_exit_record_and_host_load();
    test_vmload();
    test_npt();
    test_decode();
    test_vgif();
    test_virt_vmload();
    test_vnmi();
    test_passthrough();

    free(g_l1mem);
    printf("test_svm_nested: %d checks passed\n", g_checks);
    return 0;
}
