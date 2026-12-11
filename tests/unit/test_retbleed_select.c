/* ===========================================================================
 * QuantaVirt Hypervisor - Retbleed mitigation choice unit tests
 * File: tests/unit/test_retbleed_select.c
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * retbleed_select() decides, from CPUID values, whether the hypervisor
 * untrains its return thunk on every VM exit and whether it adds STIBP.
 * These cases follow Linux's X86_BUG_RETBLEED list for AMD and Hygon.
 */

#include <stdio.h>
#include <stdlib.h>

#include "side_channel/retbleed_select.h"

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

/* CPUID.1:EAX for a family (base 0xF plus extended family above 0xF). */
static uint32_t eax_for_family(uint32_t family, uint32_t model)
{
    uint32_t eax = (model & 0xF) << 4 | ((model >> 4) & 0xF) << 16;
    if (family >= 0xF)
        return eax | 0xF << 8 | (family - 0xF) << 20;
    return eax | family << 8;
}

/* An AMD part with topology extensions: `threads` hardware threads per core. */
static retbleed_cpu_t amd(uint32_t family, uint32_t threads)
{
    retbleed_cpu_t c = { 0 };
    c.amd = true;
    c.leaf1_eax = eax_for_family(family, 0x31);
    c.leaf1_edx = RETBLEED_CPUID_1_EDX_HTT;
    c.leaf1_ebx = 16u << 16;
    c.ext1_ecx = RETBLEED_CPUID_80000001_ECX_TOPOEXT;
    c.ext1e_ebx = (threads - 1) << 8;
    c.has_stibp = true;
    return c;
}

int main(void)
{
    retbleed_cpu_t c;
    retbleed_choice_t r;

    printf("Retbleed mitigation choice\n");

    CHECK(retbleed_family(0x00830F10) == 0x17, "family: Zen 2 EPYC 7002 (0x830F10) is 0x17");
    CHECK(retbleed_family(0x00A00F11) == 0x19, "family: Zen 3 EPYC 7003 (0xA00F11) is 0x19");
    CHECK(retbleed_family(0x000806EC) == 0x6,  "family: Intel Whiskey Lake (0x806EC) is 6");

    c = amd(0x17, 2);
    r = retbleed_select(&c);
    CHECK(r.affected && r.smt && r.stibp, "Zen 2 with SMT: untrain, STIBP");

    c = amd(0x17, 1);
    r = retbleed_select(&c);
    CHECK(r.affected && !r.smt && !r.stibp, "Zen 1 with SMT off: untrain, no STIBP");

    c = amd(0x17, 2);
    c.has_stibp = false;
    r = retbleed_select(&c);
    CHECK(r.affected && r.smt && !r.stibp, "Zen 2, SMT, no STIBP support: untrain only");

    c = amd(0x17, 2);
    c.ext8_ebx = RETBLEED_CPUID_80000008_EBX_BTC_NO;
    r = retbleed_select(&c);
    CHECK(!r.affected && !r.stibp, "family 0x17 with BTC_NO: not affected");

    c = amd(0x15, 2);
    r = retbleed_select(&c);
    CHECK(r.affected, "AMD family 0x15 (Bulldozer): affected, as Linux");

    c = amd(0x16, 1);
    r = retbleed_select(&c);
    CHECK(r.affected, "AMD family 0x16 (Jaguar): affected, as Linux");

    c = amd(0x14, 1);
    r = retbleed_select(&c);
    CHECK(!r.affected, "AMD family 0x14: not affected");

    c = amd(0x19, 2);
    r = retbleed_select(&c);
    CHECK(!r.affected && !r.stibp, "Zen 3/4 (family 0x19): not affected by Retbleed");

    c = amd(0x1A, 2);
    r = retbleed_select(&c);
    CHECK(!r.affected, "Zen 5 (family 0x1A): not affected");

    c = amd(0x18, 2);
    r = retbleed_select(&c);
    CHECK(!r.affected, "AMD (not Hygon) family 0x18: not affected");

    c = amd(0x18, 2);
    c.amd = false;
    c.hygon = true;
    r = retbleed_select(&c);
    CHECK(r.affected && r.stibp, "Hygon family 0x18 with SMT: untrain, STIBP");

    c = amd(0x6, 2);
    c.amd = false;
    r = retbleed_select(&c);
    CHECK(!r.affected && !r.stibp, "Intel: not covered by untraining (IBRS instead)");

    c = amd(0xF, 1);
    c.leaf1_eax = 0x00060F6B;    /* QEMU's qemu64 model: AMD family 0xF */
    r = retbleed_select(&c);
    CHECK(r.family == 0xF && !r.affected, "QEMU qemu64 (AMD family 0xF): not affected");

    c = amd(0x17, 1);
    c.ext1_ecx = 0;              /* no topology extensions */
    c.ext1e_ebx = 0;
    r = retbleed_select(&c);
    CHECK(r.affected && r.smt && r.stibp, "no TOPOEXT, HTT with 16 logical: assume SMT");

    c = amd(0x17, 1);
    c.ext1_ecx = 0;
    c.leaf1_edx = 0;
    r = retbleed_select(&c);
    CHECK(r.affected && !r.smt && !r.stibp, "no TOPOEXT, no HTT: no SMT");

    if (failures) {
        printf("%d check(s) FAILED\n", failures);
        return EXIT_FAILURE;
    }
    printf("All Retbleed selection checks passed\n");
    return EXIT_SUCCESS;
}
