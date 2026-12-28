/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest CPU policy unit tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real policy (boot/common/guest_cpu_policy.c) on the host.
 * IA32_DEBUGCTL: the Linux guest's bus-lock detection setup wrote it and
 * took a #GP ("unchecked MSR access error: WRMSR to 0x1d9"), because the
 * MSR was not emulated at all; now only BTF and (when the guest's CPUID
 * has it) bus-lock detection reach the guest's DEBUGCTL, LBR is dropped
 * as KVM drops it, and every other bit is refused.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "../../boot/common/guest_cpu_policy.c"

/* The host CPU as the policy sees it: leaf 0DH of an AMX CPU (a Xeon 6975P-C
 * under KVM), size/offset/flags per component; everything else 0. */
static const uint32_t xsave_layout[19][3] = {
    [2]  = { 256,  576,  0 },           /* YMM_Hi128 */
    [5]  = { 64,   1088, 0 },           /* opmask */
    [6]  = { 512,  1152, 0 },           /* ZMM_Hi256 */
    [7]  = { 1024, 1664, 0 },           /* Hi16_ZMM */
    [9]  = { 8,    2688, 0 },           /* PKRU */
    [17] = { 64,   2752, 2 },           /* XTILECFG, 64-byte aligned */
    [18] = { 8192, 2816, 2 },           /* XTILEDATA, 64-byte aligned */
};

void cpuid(uint32_t leaf, uint32_t subleaf, cpuid_regs_t *regs)
{
    regs->eax = regs->ebx = regs->ecx = regs->edx = 0;
    if (leaf == 0xD && subleaf < 19) {
        regs->eax = xsave_layout[subleaf][0];
        regs->ebx = xsave_layout[subleaf][1];
        regs->ecx = xsave_layout[subleaf][2];
    }
}

static int g_checks;
#define CHECK(c) do { assert(c); g_checks++; } while (0)

static void test_debugctl(void)
{
    uint64_t out;

    /* Accepted as written */
    out = 0xdead;
    CHECK(gcp_debugctl_write(0, false, &out) && out == 0);
    CHECK(gcp_debugctl_write(GCP_DEBUGCTL_BTF, false, &out) &&
          out == GCP_DEBUGCTL_BTF);
    CHECK(gcp_debugctl_write(GCP_DEBUGCTL_BLD, true, &out) &&
          out == GCP_DEBUGCTL_BLD);
    CHECK(gcp_debugctl_write(GCP_DEBUGCTL_BTF | GCP_DEBUGCTL_BLD, true, &out) &&
          out == (GCP_DEBUGCTL_BTF | GCP_DEBUGCTL_BLD));

    /* LBR: accepted, dropped */
    CHECK(gcp_debugctl_write(GCP_DEBUGCTL_LBR, false, &out) && out == 0);
    CHECK(gcp_debugctl_write(GCP_DEBUGCTL_LBR | GCP_DEBUGCTL_BTF, false, &out) &&
          out == GCP_DEBUGCTL_BTF);

    /* Bus-lock detection only when the guest's CPUID reports it */
    out = 0x1234;
    CHECK(!gcp_debugctl_write(GCP_DEBUGCTL_BLD, false, &out) && out == 0x1234);

    /* Reserved bits 3-5 and 16-63: #GP, as on hardware */
    for (int b = 3; b <= 5; b++)
        CHECK(!gcp_debugctl_write(1ULL << b, true, &out));
    for (int b = 16; b < 64; b++)
        CHECK(!gcp_debugctl_write(1ULL << b, true, &out));

    /* Defined bits for state not virtualized: TR (6), BTS (7), BTINT (8),
     * BTS_OFF_OS (9), BTS_OFF_USR (10), FREEZE_LBRS_ON_PMI (11),
     * FREEZE_PERFMON_ON_PMI (12), ENABLE_UNCORE_PMI (13),
     * FREEZE_WHILE_SMM (14), RTM_DEBUG (15): #GP, also with LBR or BTF */
    for (int b = 6; b <= 15; b++) {
        CHECK(!gcp_debugctl_write(1ULL << b, true, &out));
        CHECK(!gcp_debugctl_write((1ULL << b) | GCP_DEBUGCTL_LBR, true, &out));
        CHECK(!gcp_debugctl_write((1ULL << b) | GCP_DEBUGCTL_BTF, true, &out));
    }
    CHECK(!gcp_debugctl_write(~0ULL, true, &out));
}

/* CPUID 0DH sizes for the Linux guest. With AMX hidden, Linux's XCR0 is
 * 0x2E7, but the hardware answered for the XCR0 loaded at the exit
 * (AMX's included: 10752 bytes compacted) and Linux, which computes 2440,
 * turned XSAVE off and crashed. */
static void test_xsave_size(void)
{
    CHECK(gcp_xsave_size(0x1, false) == 576);
    CHECK(gcp_xsave_size(0x3, false) == 576);
    CHECK(gcp_xsave_size(0x3, true) == 576);
    CHECK(gcp_xsave_size(0x7, false) == 832);
    CHECK(gcp_xsave_size(0x7, true) == 832);
    CHECK(gcp_xsave_size(0x2E7, false) == 2696);    /* PKRU's end */
    CHECK(gcp_xsave_size(0x2E7, true) == 2440);     /* Linux's own sum */
    CHECK(gcp_xsave_size(0x602E7, false) == 11008);
    CHECK(gcp_xsave_size(0x602E7, true) == 10752);  /* aligned XTILECFG */
    CHECK(gcp_xsave_size(0x207, false) == 2696);    /* gap: standard keeps offsets */
    CHECK(gcp_xsave_size(0x207, true) == 840);
    CHECK(gcp_xsave_size(0x18 | 0x3, false) == 576); /* MPX: not on this CPU */
}

/* CPUID.1:EAX values (stepping in bits 3:0) */
#define EAX_ICX_SP   0x000606A6u     /* Xeon Platinum 8370C */
#define EAX_ICX_D    0x000606C1u
#define EAX_SPR      0x000806F8u
#define EAX_EMR      0x000C06F2u     /* Xeon Platinum 8573C */
#define EAX_GNR      0x000A06D1u     /* Xeon 6975P-C */
#define EAX_SKX      0x00050654u     /* model 55H: no entry */
#define EAX_ZEN4     0x00A10F11u     /* family 19H */

static void test_uncore(void)
{
    /* Ice Lake-SP: what Linux 7.0 wrote on an 8370C (box controls) */
    static const uint32_t written[] = {
        0x710, 0xa40, 0xa4a, 0xa50, 0xa60, 0xa6a, 0xa70, 0xa80, 0xa8a,
        0xa90, 0xad0, 0xada, 0xae0, 0xaf0, 0xafa, 0xb00, 0xb10, 0xb1a, 0xb20,
    };
    for (unsigned i = 0; i < sizeof(written) / sizeof(written[0]); i++) {
        CHECK(gcp_uncore_pmon_msr(EAX_ICX_SP, written[i]));
        CHECK(gcp_uncore_pmon_msr(EAX_ICX_D, written[i]));
    }

    /* Range edges, and the MSRs just outside */
    static const struct { uint32_t msr; bool in; } edge[] = {
        { 0x702, false }, { 0x703, true }, { 0x70a, true }, { 0x70b, false },
        { 0x70f, false }, { 0x710, true }, { 0x71a, true }, { 0x71b, false },
        { 0xa3f, false }, { 0xa40, true }, { 0xa5b, true }, { 0xa5c, false },
        { 0xa5f, false }, { 0xa60, true }, { 0xa9b, true }, { 0xa9c, false },
        { 0xa9f, false }, { 0xaa0, true }, { 0xaa7, true }, { 0xaa8, false },
        { 0xaaf, false }, { 0xab0, true }, { 0xac7, true }, { 0xac8, false },
        { 0xacf, false }, { 0xad0, true }, { 0xb25, true }, { 0xb2b, true },
        { 0xb2c, false }, { 0xb2f, false }, { 0xb30, true }, { 0xb57, true },
        { 0xb58, false }, { 0xb5f, false }, { 0xb60, true }, { 0xbb3, true },
        { 0xbb4, false }, { 0xdff, false }, { 0xe00, true }, { 0xefb, true },
        { 0xefc, false }, { 0xf09, false }, { 0xf0a, true }, { 0xfe9, true },
        { 0xfea, false },
    };
    for (unsigned i = 0; i < sizeof(edge) / sizeof(edge[0]); i++)
        CHECK(gcp_uncore_pmon_msr(EAX_ICX_SP, edge[i].msr) == edge[i].in);

    /* Never: MSRs the policy refuses elsewhere (self-test 11's
     * IA32_PERF_GLOBAL_CTRL), on any model */
    static const uint32_t never[] = { 0x38f, 0x345, 0x1d9, 0x2ffe, 0x0, 0xffffffff };
    static const uint32_t eaxes[] = {
        EAX_ICX_SP, EAX_ICX_D, EAX_SPR, EAX_EMR, EAX_GNR, EAX_SKX, EAX_ZEN4, 0,
    };
    for (unsigned i = 0; i < sizeof(never) / sizeof(never[0]); i++)
        for (unsigned j = 0; j < sizeof(eaxes) / sizeof(eaxes[0]); j++)
            CHECK(!gcp_uncore_pmon_msr(eaxes[j], never[i]));

    /* Models without an entry keep #GP for the ICX ranges too */
    for (unsigned j = 2; j < sizeof(eaxes) / sizeof(eaxes[0]); j++) {
        CHECK(!gcp_uncore_pmon_msr(eaxes[j], 0x710));
        CHECK(!gcp_uncore_pmon_msr(eaxes[j], 0xa50));
        CHECK(!gcp_uncore_pmon_msr(eaxes[j], 0xe00));
    }
    /* Family 6 is required: model 6AH of family 0FH is not Ice Lake */
    CHECK(!gcp_uncore_pmon_msr(0x00060FA6u, 0x710));

    /* The table: ranges well formed, sorted, disjoint */
    for (unsigned i = 0; i < gcp_uncore_model_count; i++) {
        const gcp_uncore_model_t *m = &gcp_uncore_models[i];
        CHECK(m->count > 0);
        for (unsigned j = 0; j < m->count; j++) {
            CHECK(m->ranges[j].first <= m->ranges[j].last);
            if (j)
                CHECK(m->ranges[j].first > m->ranges[j - 1].last);
        }
    }
}

int main(void)
{
    test_debugctl();
    test_xsave_size();
    test_uncore();
    printf("test_guest_cpu_policy: %d checks passed\n", g_checks);
    return 0;
}
