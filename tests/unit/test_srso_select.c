/* ===========================================================================
 * QuantaVirt Hypervisor - SRSO (Inception) mitigation choice unit tests
 * File: tests/unit/test_srso_select.c
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * srso_select() decides, from CPUID values, how the hypervisor mitigates
 * SRSO (CVE-2023-20569); spec_ret_plan() turns that and the Retbleed choice
 * into what every VM exit and every C return does. The cases cover each
 * affected family (Zen 1/2, Hygon, Zen 3/4, family 0x1a), SMT on and off,
 * the microcode (IBPB_BRTYPE) from CPUID, from Linux's bare-metal rules and
 * missing, running under a hypervisor, SRSO_NO, SRSO_USER_KERNEL_NO and
 * BpSpecReduce.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "side_channel/srso_select.h"

static int failures;

#define CHECK(cond, name)                                                     \
    do {                                                                      \
        if (cond) {                                                           \
            printf("  [PASS] %s\n", name);                                    \
        } else {                                                              \
            printf("  [FAIL] %s (%s:%d)\n", name, __FILE__, __LINE__);        \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define EXT21_BRTYPE  SRSO_CPUID_80000021_EAX_IBPB_BRTYPE
#define EXT21_SBPB    SRSO_CPUID_80000021_EAX_SBPB
#define EXT21_NO      SRSO_CPUID_80000021_EAX_SRSO_NO
#define EXT21_UK_NO   SRSO_CPUID_80000021_EAX_USER_KERNEL_NO
#define EXT21_BPSR    SRSO_CPUID_80000021_EAX_BP_SPEC_REDUCE

/* CPUID.1:EAX for a family (base 0xF plus extended family above 0xF). */
static uint32_t eax_for_family(uint32_t family, uint32_t model)
{
    uint32_t eax = (model & 0xF) << 4 | ((model >> 4) & 0xF) << 16;
    if (family >= 0xF)
        return eax | 0xF << 8 | (family - 0xF) << 20;
    return eax | family << 8;
}

/* A bare-metal AMD part with IBPB, SMT on, CPUID 0x80000021 EAX = ext21. */
static srso_cpu_t amd(uint32_t family, uint32_t ext21)
{
    srso_cpu_t c = { 0 };
    c.amd = true;
    c.leaf1_eax = eax_for_family(family, 0x31);
    c.ext8_ebx = SRSO_CPUID_80000008_EBX_IBPB;
    c.ext21_eax = ext21;
    c.smt = true;
    return c;
}

/* The Retbleed choice for the same family, SMT as given. */
static retbleed_choice_t rb_for(const srso_cpu_t *s)
{
    retbleed_cpu_t c = { 0 };
    c.amd = s->amd;
    c.hygon = s->hygon;
    c.leaf1_eax = s->leaf1_eax;
    c.ext1_ecx = RETBLEED_CPUID_80000001_ECX_TOPOEXT;
    c.ext1e_ebx = (s->smt ? 1u : 0u) << 8;
    c.has_stibp = true;
    return retbleed_select(&c);
}

static bool status_is(const srso_choice_t *r, const char *s)
{
    return r->status && strcmp(r->status, s) == 0;
}

int main(void)
{
    srso_cpu_t c;
    srso_choice_t r;
    retbleed_choice_t rb;
    spec_ret_plan_t p;

    printf("SRSO (Inception) mitigation choice\n");

    /* --- Not affected ---------------------------------------------------- */
    c = (srso_cpu_t){ 0 };
    c.leaf1_eax = 0x000806EC;           /* Intel Whiskey Lake */
    c.smt = true;
    r = srso_select(&c);
    CHECK(!r.affected && r.mode == SRSO_MODE_NONE && status_is(&r, "Not affected"),
          "Intel: not affected");

    c = amd(0xF, 0);                    /* QEMU's qemu64 model */
    c.leaf1_ecx = SRSO_CPUID_1_ECX_HYPERVISOR;
    r = srso_select(&c);
    CHECK(!r.affected && r.mode == SRSO_MODE_NONE, "AMD family 0xF (qemu64): not affected");

    c = amd(0x15, 0);
    r = srso_select(&c);
    CHECK(!r.affected, "AMD family 0x15 (Bulldozer): not affected");

    c = amd(0x16, 0);
    r = srso_select(&c);
    CHECK(!r.affected, "AMD family 0x16 (Jaguar): not affected");

    c = amd(0x18, 0);                   /* family 0x18 is Hygon's, not AMD's */
    r = srso_select(&c);
    CHECK(!r.affected, "AMD family 0x18: not affected (only Hygon 0x18 is)");

    c = amd(0x19, EXT21_NO | EXT21_BRTYPE);
    r = srso_select(&c);
    CHECK(!r.affected && r.mode == SRSO_MODE_NONE, "Zen 3/4 with SRSO_NO: not affected");
    CHECK(!srso_wants_sbpb_probe(&c), "SRSO_NO: no SBPB probe");

    c = amd(0x1a, EXT21_NO);
    r = srso_select(&c);
    CHECK(!r.affected, "family 0x1a with SRSO_NO: not affected");

    /* --- Zen 1/2 (family 0x17) ------------------------------------------ */
    c = amd(0x17, 0);
    r = srso_select(&c);
    CHECK(r.affected && r.mode == SRSO_MODE_SAFE_RET && r.ibpb_brtype && !r.vulnerable &&
          status_is(&r, "Mitigation: Safe RET"),
          "Zen 2 bare metal, IBPB, SMT: safe RET (IBPB_BRTYPE from family 0x17 + IBPB)");
    CHECK(!srso_wants_sbpb_probe(&c), "Zen 2: no SBPB probe (that is family 0x19+)");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(rb.affected && p.untrain == QV_UNTRAIN_SRSO && p.thunk == QV_THUNK_SRSO &&
          !p.ibpb_on_exit && !p.bp_spec_reduce,
          "Zen 2 plan: SRSO untraining replaces Retbleed's, safe-RET thunk");

    c = amd(0x17, 0);
    c.ext8_ebx = 0;                     /* no IBPB: old microcode */
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET && !r.ibpb_brtype && r.vulnerable &&
          status_is(&r, "Vulnerable: Safe RET, no microcode"),
          "Zen 2 without IBPB: safe RET applied, reported vulnerable (no microcode)");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(p.thunk == QV_THUNK_SRSO && p.untrain == QV_UNTRAIN_SRSO,
          "Zen 2 without microcode: the safe-RET thunk is still applied");

    c = amd(0x17, 0);
    c.leaf1_ecx = SRSO_CPUID_1_ECX_HYPERVISOR;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET && !r.ibpb_brtype && r.vulnerable,
          "Zen 2 under a hypervisor, IBPB but no IBPB_BRTYPE: vulnerable (no bare-metal rule)");

    c.ext21_eax = EXT21_BRTYPE;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET && r.ibpb_brtype && !r.vulnerable,
          "Zen 2 under a hypervisor with IBPB_BRTYPE: safe RET");

    c = amd(0x17, 0);
    c.smt = false;
    r = srso_select(&c);
    CHECK(r.affected && r.mode == SRSO_MODE_NOSMT && !r.vulnerable &&
          status_is(&r, "Mitigation: SMT disabled"),
          "Zen 2 with SMT off: nothing to do");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(p.untrain == QV_UNTRAIN_RETBLEED && p.thunk == QV_THUNK_PLAIN,
          "Zen 2 SMT off plan: Retbleed untraining stays, plain thunk");

    c.ext8_ebx = 0;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_NOSMT && !r.vulnerable,
          "Zen 2 SMT off without microcode: still SMT disabled (as Linux)");

    /* --- Hygon family 0x18 (Zen 1) --------------------------------------- */
    c = amd(0x18, 0);
    c.amd = false;
    c.hygon = true;
    r = srso_select(&c);
    CHECK(r.affected && r.mode == SRSO_MODE_SAFE_RET && r.vulnerable,
          "Hygon 0x18 without IBPB_BRTYPE in CPUID: safe RET, reported vulnerable");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(rb.affected && p.untrain == QV_UNTRAIN_SRSO && p.thunk == QV_THUNK_SRSO,
          "Hygon 0x18 plan: SRSO untraining, safe-RET thunk");

    c.ext21_eax = EXT21_BRTYPE;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET && !r.vulnerable &&
          status_is(&r, "Mitigation: Safe RET"),
          "Hygon 0x18 with IBPB_BRTYPE: safe RET");

    c.smt = false;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_NOSMT, "Hygon 0x18 with SMT off: nothing to do");

    /* --- Zen 3/4 (family 0x19) ------------------------------------------ */
    c = amd(0x19, 0);
    CHECK(srso_wants_sbpb_probe(&c), "Zen 3 bare metal, no IBPB_BRTYPE: SBPB probe wanted");
    c.sbpb_probe_ok = true;
    r = srso_select(&c);
    CHECK(r.affected && r.mode == SRSO_MODE_SAFE_RET_ALIAS && r.ibpb_brtype && r.sbpb &&
          !r.vulnerable && status_is(&r, "Mitigation: Safe RET"),
          "Zen 3 bare metal, SBPB probe succeeded: aliased safe RET");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(!rb.affected && p.untrain == QV_UNTRAIN_SRSO_ALIAS &&
          p.thunk == QV_THUNK_SRSO_ALIAS && !p.ibpb_on_exit,
          "Zen 3 plan: aliased untraining and aliased safe-RET thunk");

    c.sbpb_probe_ok = false;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET_ALIAS && !r.ibpb_brtype && !r.sbpb && r.vulnerable &&
          status_is(&r, "Vulnerable: Safe RET, no microcode"),
          "Zen 3 bare metal, SBPB probe faulted: safe RET, reported vulnerable");

    c = amd(0x19, EXT21_BRTYPE | EXT21_SBPB);
    CHECK(!srso_wants_sbpb_probe(&c), "Zen 4 with IBPB_BRTYPE in CPUID: no probe");
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET_ALIAS && r.ibpb_brtype && r.sbpb && !r.vulnerable,
          "Zen 4 with IBPB_BRTYPE and SBPB in CPUID: aliased safe RET");

    c.smt = false;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET_ALIAS,
          "Zen 3/4 with SMT off: still safe RET (the SMT exemption is Zen 1/2 only)");

    c = amd(0x19, 0);
    c.leaf1_ecx = SRSO_CPUID_1_ECX_HYPERVISOR;
    c.sbpb_probe_ok = true;             /* ignored under a hypervisor */
    CHECK(!srso_wants_sbpb_probe(&c), "Zen 3 under a hypervisor: no SBPB probe");
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET_ALIAS && !r.ibpb_brtype && r.vulnerable,
          "Zen 3 under a hypervisor without IBPB_BRTYPE: reported vulnerable");

    c = amd(0x19, EXT21_UK_NO | EXT21_BRTYPE);
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_IBPB_ON_VMEXIT && !r.vulnerable &&
          status_is(&r, "Mitigation: IBPB on VMEXIT only"),
          "family 0x19 with SRSO_USER_KERNEL_NO and microcode: IBPB on VM exit");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(p.ibpb_on_exit && p.thunk == QV_THUNK_PLAIN && p.untrain == QV_UNTRAIN_NONE,
          "IBPB-on-exit plan: IBPB, plain thunk, no untraining");

    /* --- Family 0x1a ----------------------------------------------------- */
    c = amd(0x1a, EXT21_UK_NO | EXT21_BPSR | EXT21_BRTYPE | EXT21_SBPB);
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_BP_SPEC_REDUCE && !r.vulnerable &&
          status_is(&r, "Mitigation: Reduced Speculation"),
          "family 0x1a with SRSO_USER_KERNEL_NO and BpSpecReduce: reduced speculation");
    rb = rb_for(&c);
    p = spec_ret_plan(&rb, &r);
    CHECK(p.bp_spec_reduce && !p.ibpb_on_exit && p.thunk == QV_THUNK_PLAIN,
          "BpSpecReduce plan: the MSR bit only");

    c.ext21_eax = EXT21_UK_NO | EXT21_BPSR;     /* no IBPB_BRTYPE */
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_BP_SPEC_REDUCE && !r.vulnerable,
          "BpSpecReduce does not depend on IBPB_BRTYPE");

    c = amd(0x1a, EXT21_UK_NO | EXT21_BRTYPE);
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_IBPB_ON_VMEXIT,
          "family 0x1a with SRSO_USER_KERNEL_NO, no BpSpecReduce: IBPB on VM exit");

    c = amd(0x1a, EXT21_UK_NO);
    c.leaf1_ecx = SRSO_CPUID_1_ECX_HYPERVISOR;
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET && r.vulnerable &&
          status_is(&r, "Vulnerable: Safe RET, no microcode"),
          "SRSO_USER_KERNEL_NO without microcode: never IBPB-on-exit, safe RET, vulnerable");

    c = amd(0x1a, EXT21_BRTYPE);
    r = srso_select(&c);
    CHECK(r.mode == SRSO_MODE_SAFE_RET && !r.vulnerable,
          "family 0x1a without SRSO_USER_KERNEL_NO: safe RET (not the aliased pair)");

    /* --- Every outcome has a status ------------------------------------- */
    {
        static const uint32_t families[] = { 0x6, 0xF, 0x15, 0x17, 0x18, 0x19, 0x1a };
        static const uint32_t ext21s[] = {
            0, EXT21_BRTYPE, EXT21_NO, EXT21_UK_NO, EXT21_UK_NO | EXT21_BPSR,
            EXT21_UK_NO | EXT21_BRTYPE, EXT21_SBPB | EXT21_BRTYPE,
        };
        int bad = 0, n = 0;
        for (unsigned f = 0; f < sizeof(families) / sizeof(families[0]); f++)
            for (unsigned e = 0; e < sizeof(ext21s) / sizeof(ext21s[0]); e++)
                for (int v = 0; v < 3; v++)     /* AMD, Hygon, neither */
                    for (int bits = 0; bits < 8; bits++) {
                        c = amd(families[f], ext21s[e]);
                        c.amd = v == 0;
                        c.hygon = v == 1;
                        c.smt = bits & 1;
                        c.leaf1_ecx = (bits & 2) ? SRSO_CPUID_1_ECX_HYPERVISOR : 0;
                        c.sbpb_probe_ok = (bits & 4) != 0;
                        r = srso_select(&c);
                        n++;
                        if (!r.status ||
                            (r.vulnerable && strncmp(r.status, "Vulnerable", 10) != 0) ||
                            (!r.vulnerable && strncmp(r.status, "Vulnerable", 10) == 0) ||
                            (r.affected != (r.mode != SRSO_MODE_NONE)) ||
                            (r.vulnerable && r.mode != SRSO_MODE_SAFE_RET &&
                             r.mode != SRSO_MODE_SAFE_RET_ALIAS))
                            bad++;
                    }
        printf("  (%d combinations)\n", n);
        CHECK(bad == 0, "every combination: a status, 'Vulnerable' exactly when vulnerable, "
                        "a mode exactly when affected, never vulnerable without the safe-RET thunk");
    }

    printf("%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
