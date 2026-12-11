/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * SRSO (Speculative Return Stack Overflow, "Inception", CVE-2023-20569)
 * mitigation choice from CPUID values. There is no hardware access here, so
 * the decision is unit-tested: tests/unit/test_srso_select.c.
 *
 * On AMD Zen 1-4, code a guest runs can train the branch predictor to
 * predict a CALL where the host has none. That CALL pushes a return address
 * of the guest's choosing onto the return stack buffer, and a later host
 * RET can speculate to it. The choices follow Linux
 * (arch/x86/kernel/cpu/bugs.c, srso_select_mitigation) for the guest ->
 * host vector, which is the only one this hypervisor has: no user space
 * runs on the host.
 *
 * - Affected: AMD families 0x17 (Zen 1/2), 0x19 (Zen 3/4) and 0x1a, and
 *   Hygon 0x18, unless CPUID 0x80000021 EAX enumerates SRSO_NO (Linux's
 *   cpu_vuln_blacklist).
 * - Zen 1/2 (family below 0x19) with no SMT: not exploitable, nothing to
 *   do ("Mitigation: SMT disabled"). Retbleed untraining still applies.
 * - SRSO_USER_KERNEL_NO (the CPU is only affected guest -> host): reduce
 *   speculation through BP_CFG[BpSpecReduce] where the CPU has it,
 *   otherwise IBPB on every VM exit.
 * - Everything else: the safe-RET return thunk, which makes every host
 *   RET predict a harmless target, plus SRSO untraining on every VM exit.
 *   Family 0x19 needs the aliased pair (an untraining entry 2 MiB aligned
 *   and the safe RET at the same address with bits 2, 8, 14 and 20 set);
 *   the others the 64-byte-aligned one. On Zen 1/2 it replaces Retbleed's
 *   untraining, as in Linux.
 *
 * Microcode: the mitigations need IBPB to flush all branch types
 * (IBPB_BRTYPE). Where CPUID does not say so, Linux establishes it on bare
 * metal: family 0x17 with IBPB; family 0x19 and later when a write of
 * PRED_CMD.SBPB succeeds (the caller does that probe when
 * srso_wants_sbpb_probe() asks for it). Without it the status says
 * "Vulnerable"; the safe-RET thunk is still applied, since it is the best
 * there is. Unlike Linux, IBPB on VM exit is never chosen without the
 * microcode: there IBPB would not flush the return predictions, so it
 * would be no mitigation at all.
 */
#ifndef QV_SRSO_SELECT_H
#define QV_SRSO_SELECT_H

#include <stdbool.h>
#include <stdint.h>

#include "retbleed_select.h"    /* retbleed_family(), retbleed_choice_t */

#define SRSO_CPUID_1_ECX_HYPERVISOR             (1U << 31)
#define SRSO_CPUID_80000008_EBX_IBPB            (1U << 12)
#define SRSO_CPUID_80000021_EAX_SBPB            (1U << 27)
#define SRSO_CPUID_80000021_EAX_IBPB_BRTYPE     (1U << 28)
#define SRSO_CPUID_80000021_EAX_SRSO_NO         (1U << 29)
#define SRSO_CPUID_80000021_EAX_USER_KERNEL_NO  (1U << 30)
#define SRSO_CPUID_80000021_EAX_BP_SPEC_REDUCE  (1U << 31)

#define SRSO_MSR_PRED_CMD          0x49U
#define SRSO_PRED_CMD_IBPB         (1ULL << 0)
#define SRSO_PRED_CMD_SBPB         (1ULL << 7)
#define SRSO_MSR_ZEN4_BP_CFG       0xC001102EU
#define SRSO_BP_CFG_SPEC_REDUCE    (1ULL << 4)

typedef enum {
    SRSO_MODE_NONE = 0,         /* not affected */
    SRSO_MODE_NOSMT,            /* Zen 1/2 without SMT: nothing to do */
    SRSO_MODE_SAFE_RET,         /* safe-RET thunk, SRSO untraining on exit */
    SRSO_MODE_SAFE_RET_ALIAS,   /* the same, aliased pair (family 0x19) */
    SRSO_MODE_IBPB_ON_VMEXIT,   /* IBPB on every VM exit */
    SRSO_MODE_BP_SPEC_REDUCE,   /* BP_CFG[BpSpecReduce] set on every CPU */
} srso_mode_t;

typedef struct {
    bool     amd;               /* "AuthenticAMD" */
    bool     hygon;             /* "HygonGenuine" */
    uint32_t leaf1_eax;         /* family/model/stepping */
    uint32_t leaf1_ecx;         /* [31] running under a hypervisor */
    uint32_t ext8_ebx;          /* CPUID 0x80000008 EBX [12] IBPB */
    uint32_t ext21_eax;         /* CPUID 0x80000021 EAX, 0 if the leaf is absent */
    bool     smt;               /* another thread may share the core (retbleed_choice_t) */
    bool     sbpb_probe_ok;     /* the caller's PRED_CMD.SBPB write succeeded */
} srso_cpu_t;

typedef struct {
    uint32_t    family;
    bool        affected;
    bool        ibpb_brtype;    /* IBPB flushes all branch types */
    bool        sbpb;           /* PRED_CMD.SBPB is available */
    bool        vulnerable;     /* affected and left exploitable: no microcode */
    srso_mode_t mode;
    const char *status;         /* Linux's sysfs wording */
} srso_choice_t;

static inline bool srso_affected_family(const srso_cpu_t *c, uint32_t family)
{
    return (c->amd && (family == 0x17 || family == 0x19 || family == 0x1a)) ||
           (c->hygon && family == 0x18);
}

/* Bare metal, AMD family 0x19 or later, affected, and CPUID does not say
 * whether IBPB flushes all branch types: the caller should try a write of
 * PRED_CMD.SBPB (it faults without the microcode) and pass the result in
 * sbpb_probe_ok. */
static inline bool srso_wants_sbpb_probe(const srso_cpu_t *c)
{
    uint32_t family = retbleed_family(c->leaf1_eax);
    return c->amd && family >= 0x19 && srso_affected_family(c, family) &&
           !(c->leaf1_ecx & SRSO_CPUID_1_ECX_HYPERVISOR) &&
           !(c->ext21_eax & SRSO_CPUID_80000021_EAX_SRSO_NO) &&
           !(c->ext21_eax & SRSO_CPUID_80000021_EAX_IBPB_BRTYPE);
}

static inline srso_choice_t srso_select(const srso_cpu_t *c)
{
    srso_choice_t r = { 0 };
    bool bare = !(c->leaf1_ecx & SRSO_CPUID_1_ECX_HYPERVISOR);
    bool probed = bare && c->amd && c->sbpb_probe_ok;

    r.family = retbleed_family(c->leaf1_eax);
    r.affected = srso_affected_family(c, r.family) &&
                 !(c->ext21_eax & SRSO_CPUID_80000021_EAX_SRSO_NO);
    if (!r.affected) {
        r.mode = SRSO_MODE_NONE;
        r.status = "Not affected";
        return r;
    }

    r.sbpb = (c->ext21_eax & SRSO_CPUID_80000021_EAX_SBPB) ||
             (probed && r.family >= 0x19);
    r.ibpb_brtype = (c->ext21_eax & SRSO_CPUID_80000021_EAX_IBPB_BRTYPE) ||
                    (bare && c->amd && r.family == 0x17 &&
                     (c->ext8_ebx & SRSO_CPUID_80000008_EBX_IBPB)) ||
                    (probed && r.family >= 0x19);

    /* Zen 1/2 with SMT off are not exploitable (Linux checks this before
     * the microcode). */
    if (r.family < 0x19 && !c->smt) {
        r.mode = SRSO_MODE_NOSMT;
        r.status = "Mitigation: SMT disabled";
        return r;
    }

    if (c->ext21_eax & SRSO_CPUID_80000021_EAX_USER_KERNEL_NO) {
        if (c->ext21_eax & SRSO_CPUID_80000021_EAX_BP_SPEC_REDUCE) {
            r.mode = SRSO_MODE_BP_SPEC_REDUCE;
            r.status = "Mitigation: Reduced Speculation";
            return r;
        }
        if (r.ibpb_brtype) {
            r.mode = SRSO_MODE_IBPB_ON_VMEXIT;
            r.status = "Mitigation: IBPB on VMEXIT only";
            return r;
        }
        /* No microcode: IBPB would not flush return predictions. */
    }

    r.mode = r.family == 0x19 ? SRSO_MODE_SAFE_RET_ALIAS : SRSO_MODE_SAFE_RET;
    if (r.ibpb_brtype) {
        r.status = "Mitigation: Safe RET";
    } else {
        r.status = "Vulnerable: Safe RET, no microcode";
        r.vulnerable = true;
    }
    return r;
}

/* ---------------------------------------------------------------------------
 * What the VM-exit path and the return thunk do, from both choices.
 * The values of untrain are those boot/common/retbleed.asm compares
 * qv_ret_untrain with; keep them in step.
 * ------------------------------------------------------------------------- */
#define QV_UNTRAIN_NONE         0
#define QV_UNTRAIN_RETBLEED     1   /* qv_retbleed_untrain */
#define QV_UNTRAIN_SRSO         2   /* qv_srso_untrain */
#define QV_UNTRAIN_SRSO_ALIAS   3   /* qv_srso_alias_untrain */

#define QV_THUNK_PLAIN          0   /* __x86_return_thunk as built */
#define QV_THUNK_SRSO           1   /* patched to qv_srso_return_thunk */
#define QV_THUNK_SRSO_ALIAS     2   /* patched to qv_srso_alias_return_thunk */

typedef struct {
    uint8_t untrain;            /* QV_UNTRAIN_* on every VM exit */
    uint8_t thunk;              /* QV_THUNK_*: where every C return goes */
    bool    ibpb_on_exit;       /* IBPB on every VM exit */
    bool    bp_spec_reduce;     /* set BP_CFG[BpSpecReduce] on every CPU */
} spec_ret_plan_t;

static inline spec_ret_plan_t spec_ret_plan(const retbleed_choice_t *rb,
                                            const srso_choice_t *s)
{
    spec_ret_plan_t p = { 0 };

    p.untrain = rb->affected ? QV_UNTRAIN_RETBLEED : QV_UNTRAIN_NONE;
    switch (s->mode) {
    case SRSO_MODE_SAFE_RET:
        /* Replaces Retbleed's untraining on Zen 1/2: the thunk's RET is no
         * longer used, and the SRSO untraining covers the safe RET. */
        p.untrain = QV_UNTRAIN_SRSO;
        p.thunk = QV_THUNK_SRSO;
        break;
    case SRSO_MODE_SAFE_RET_ALIAS:
        p.untrain = QV_UNTRAIN_SRSO_ALIAS;
        p.thunk = QV_THUNK_SRSO_ALIAS;
        break;
    case SRSO_MODE_IBPB_ON_VMEXIT:
        p.ibpb_on_exit = true;
        break;
    case SRSO_MODE_BP_SPEC_REDUCE:
        p.bp_spec_reduce = true;
        break;
    default:
        break;
    }
    return p;
}

#endif /* QV_SRSO_SELECT_H */
