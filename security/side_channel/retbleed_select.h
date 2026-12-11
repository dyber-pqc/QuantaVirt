/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * Retbleed mitigation choice from CPUID values (no hardware access, so the
 * decision is unit-tested: tests/unit/test_retbleed_select.c).
 *
 * Affected, as Linux's X86_BUG_RETBLEED for AMD: AMD families 0x15-0x17
 * (Bulldozer to Zen 2, which includes Zen 1 and Zen 1+) and Hygon family
 * 0x18, unless the CPU enumerates BTC_NO (CPUID 0x80000008 EBX[29];
 * hypervisors set it for guests on unaffected hosts). Affected CPUs get the
 * return thunk untrained on every VM exit and, where another hardware
 * thread can share the core's branch predictors, STIBP - Linux pairs
 * retbleed=unret with STIBP the same way. Zen 3 and later are not affected
 * by Retbleed. SRSO ("Inception", Zen 1-4) is chosen in srso_select.h; on
 * Zen 1/2 its untraining replaces this one. The Intel CPUs Retbleed affects
 * are covered by IBRS instead.
 */
#ifndef QV_RETBLEED_SELECT_H
#define QV_RETBLEED_SELECT_H

#include <stdbool.h>
#include <stdint.h>

#define RETBLEED_CPUID_80000008_EBX_BTC_NO  (1U << 29)
#define RETBLEED_CPUID_80000001_ECX_TOPOEXT (1U << 22)
#define RETBLEED_CPUID_1_EDX_HTT            (1U << 28)

typedef struct {
    bool     amd;           /* "AuthenticAMD" */
    bool     hygon;         /* "HygonGenuine" */
    uint32_t leaf1_eax;     /* family/model/stepping */
    uint32_t leaf1_ebx;     /* [23:16] logical processors per package */
    uint32_t leaf1_edx;     /* HTT */
    uint32_t ext1_ecx;      /* CPUID 0x80000001 ECX (TOPOEXT) */
    uint32_t ext8_ebx;      /* CPUID 0x80000008 EBX (BTC_NO, STIBP) */
    uint32_t ext1e_ebx;     /* CPUID 0x8000001E EBX [15:8] threads per core - 1 */
    bool     has_stibp;
} retbleed_cpu_t;

typedef struct {
    uint32_t family;
    bool     affected;      /* untrain the return thunk on every VM exit */
    bool     smt;           /* another thread may share this core */
    bool     stibp;         /* set STIBP to complement the untraining */
} retbleed_choice_t;

static inline uint32_t retbleed_family(uint32_t leaf1_eax)
{
    uint32_t base = (leaf1_eax >> 8) & 0xF;
    return base == 0xF ? base + ((leaf1_eax >> 20) & 0xFF) : base;
}

static inline retbleed_choice_t retbleed_select(const retbleed_cpu_t *c)
{
    retbleed_choice_t r = { 0 };

    r.family = retbleed_family(c->leaf1_eax);
    r.affected = ((c->amd && r.family >= 0x15 && r.family <= 0x17) ||
                  (c->hygon && r.family == 0x18)) &&
                 !(c->ext8_ebx & RETBLEED_CPUID_80000008_EBX_BTC_NO);

    /* SMT: with topology extensions the core's thread count is exact (1
     * when SMT is off in firmware); without them, assume siblings whenever
     * the package reports more than one logical processor. */
    if (c->ext1_ecx & RETBLEED_CPUID_80000001_ECX_TOPOEXT)
        r.smt = ((c->ext1e_ebx >> 8) & 0xFF) != 0;
    else
        r.smt = (c->leaf1_edx & RETBLEED_CPUID_1_EDX_HTT) &&
                ((c->leaf1_ebx >> 16) & 0xFF) > 1;

    r.stibp = r.affected && r.smt && c->has_stibp;
    return r;
}

#endif /* QV_RETBLEED_SELECT_H */
