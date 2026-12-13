/* ===========================================================================
 * QuantaVirt Hypervisor - Nested AMD SVM: architectural core
 * File: boot/common/svm_nested_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Everything here is a function of its arguments: no VMRUN, no guest memory
 * except through the callbacks it is given. The glue in svm_nested.c feeds
 * it hardware state; tests/unit/test_svm_nested.c compiles this file on the
 * host.
 *
 * VMRUN checks on VMCB12 (AMD APM vol. 2, 15.5.1 "Basic Operation" and
 * 15.20 "Event Injection"); any failure is #VMEXIT(VMEXIT_INVALID) -
 * nsvm_check_vmcb12():
 *   - EFER.SVME zero; MBZ bits of EFER (only SCE, LME, LMA, NXE when the
 *     host has NX, and SVME exist for the guest)
 *   - CR0.CD zero with CR0.NW set; CR0[63:32] not zero
 *   - CR3 above MAXPHYADDR in long mode, CR3[63:32] otherwise
 *   - CR4 bits the guest may not set (the CR4 policy L1 itself runs under)
 *   - DR6[63:32], DR7[63:32] not zero
 *   - EFER.LME and CR0.PG with CR4.PAE clear, with CR0.PE clear, or with
 *     CR4.PAE, CS.L and CS.D all set
 *   - the VMRUN intercept bit clear
 *   - an I/O or MSR permission map that extends to MAXPHYADDR or above
 *     (when that intercept is on, as KVM checks it)
 *   - illegal event injection: a reserved TYPE (1, 5, 6, 7), or TYPE 3
 *     (exception) with a vector that is not an exception (2 is NMI; 9, 15,
 *     22-27 and 31 are reserved)
 *   - ASID 0
 *   - nCR3 above MAXPHYADDR with nested paging on
 *   - SEV or SEV-ES enabled (not offered to L1)
 *   - nested paging requested by an L1 that is not in long mode: NPT12
 *     is walked as a 4-level table only (documented deviation; the
 *     processor would use L1's paging mode)
 * Not checked: what the processor's own VMRUN of VMCB02 checks again (a
 * failure there is reflected to L1 as VMEXIT_INVALID too).
 * ===========================================================================
 */

#include <boot/svm_nested.h>

/* Local names, 64-bit safe on every host the unit tests build on. */
#define NS_CR0_PE       (1ULL << 0)
#define NS_CR0_NW       (1ULL << 29)
#define NS_CR0_CD       (1ULL << 30)
#define NS_CR0_PG       (1ULL << 31)
#define NS_CR4_PAE      (1ULL << 5)
#define NS_EFER_SCE     (1ULL << 0)
#define NS_EFER_LME     (1ULL << 8)
#define NS_EFER_LMA     (1ULL << 10)
#define NS_EFER_NXE     (1ULL << 11)
#define NS_EFER_SVME    (1ULL << 12)
#define NS_RFLAGS_VM    (1ULL << 17)
#define NS_SEG_L        (1u << 9)
#define NS_SEG_DB       (1u << 10)

#define NS_PTE_P        (1ULL << 0)
#define NS_PTE_RW       (1ULL << 1)
#define NS_PTE_US       (1ULL << 2)
#define NS_PTE_A        (1ULL << 5)
#define NS_PTE_D        (1ULL << 6)
#define NS_PTE_PS       (1ULL << 7)
#define NS_PTE_NX       (1ULL << 63)

#define NS_EVT_VALID    (1ULL << 31)
#define NS_EVT_TYPE(e)  (((e) >> 8) & 7)
#define NS_EVT_VEC(e)   ((e) & 0xFF)

#define NS_I_INTR       (1u << 0)
#define NS_I_VINTR      (1u << 4)
#define NS_I_IOIO       (1u << 27)
#define NS_I_MSR        (1u << 28)
#define NS_I2_VMRUN     (1u << 0)

/* ===========================================================================
 * Features offered and CPUID
 * ===========================================================================
 */

void nsvm_caps_build(const nsvm_host_caps_t *h, nsvm_caps_t *c)
{
    c->revision = h->revision ? h->revision : 1;
    c->nasid = h->nasid ? h->nasid : 1;
    c->maxphyaddr = h->maxphyaddr ? h->maxphyaddr : 36;
    c->nx = h->nx;
    c->cr4_allowed = h->cr4_allowed;
    c->hw_flush_asid = (h->features & NSVM_F_FLUSHBYASID) != 0;
    /* Nested paging (NPT02 is built in software from NPT12 and NPT01).
     * VMCB clean bits: L1 may set them; VMCB02 is rebuilt from VMCB12 on
     * every VMRUN, which the clean bits allow (they are hints).
     * Flush by ASID: every L1 ASID runs on VMCB02's one ASID, so any
     * TLB_CONTROL flush is a flush of that ASID.
     * NRIP save: copied from VMCB02, so only when L0's processor has it.
     * Decode assists: the processor's when it has them, else L0 decodes
     * the L2 instruction (nsvm_decode_info1).
     * Virtual GIF: emulated (nsvm_vgif_*), VMCB02 does not use the
     * processor's.
     * Virtual VMLOAD/VMSAVE and vNMI: emulated (nsvm_virt_vmload_on,
     * nsvm_vnmi_*), the same way.
     * Not offered: LBR virtualization, SVM lock, TSC ratio, pause filter,
     * AVIC, GMET. */
    c->features = NSVM_F_NP | NSVM_F_VMCBCLEAN | NSVM_F_FLUSHBYASID |
                  NSVM_F_DECODE | NSVM_F_VGIF | NSVM_F_VMSAVE_VIRT |
                  NSVM_F_VNMI | (h->features & NSVM_F_NRIPS);
}

void nsvm_cpuid_adjust(const nsvm_caps_t *c, uint32_t leaf, uint32_t *eax,
                       uint32_t *ebx, uint32_t *ecx, uint32_t *edx)
{
    if (leaf == 0x80000001u) {
        *ecx &= ~(1u << 12);                    /* SKINIT: never */
        if (c)
            *ecx |= 1u << 2;                    /* SVM */
        else
            *ecx &= ~(1u << 2);
    } else if (leaf == 0x8000000Au) {
        if (!c) {
            *eax = *ebx = *ecx = *edx = 0;
            return;
        }
        *eax = c->revision;
        *ebx = c->nasid;
        *ecx = 0;
        *edx = c->features;
    }
}

/* ===========================================================================
 * Instructions and MSRs
 * ===========================================================================
 */

int nsvm_insn_precheck(bool svme, uint64_t cr0, uint64_t rflags, unsigned cpl)
{
    if (!svme || !(cr0 & NS_CR0_PE) || (rflags & NS_RFLAGS_VM))
        return NSVM_INSN_UD;
    if (cpl != 0)
        return NSVM_INSN_GP;
    return NSVM_INSN_OK;
}

static uint64_t ns_pa_limit(unsigned maxphy)
{
    return maxphy >= 64 ? ~0ULL : (1ULL << maxphy);
}

bool nsvm_vmcb_pa_ok(const nsvm_caps_t *c, uint64_t pa)
{
    return (pa & 0xFFF) == 0 && pa < ns_pa_limit(c->maxphyaddr);
}

int nsvm_rdmsr(const nsvm_msrs_t *m, uint32_t msr, uint64_t *value)
{
    switch (msr) {
    case NSVM_MSR_VM_CR:        *value = m->vm_cr;    return NSVM_MSR_OK;
    case NSVM_MSR_VM_HSAVE_PA:  *value = m->hsave_pa; return NSVM_MSR_OK;
    default:                    return NSVM_MSR_NOT_MINE;
    }
}

int nsvm_wrmsr(const nsvm_caps_t *c, nsvm_msrs_t *m, uint32_t msr,
               uint64_t value)
{
    switch (msr) {
    case NSVM_MSR_VM_CR:
        if (value & ~NSVM_VM_CR_VALID)
            return NSVM_MSR_GP;
        /* Once LOCK is set, LOCK and SVMDIS are read-only. */
        if ((m->vm_cr & NSVM_VM_CR_LOCK) &&
            ((value ^ m->vm_cr) & (NSVM_VM_CR_LOCK | NSVM_VM_CR_SVMDIS)))
            return NSVM_MSR_GP;
        /* SVM cannot be disabled while EFER.SVME is set. */
        if ((value & NSVM_VM_CR_SVMDIS) && m->svme)
            return NSVM_MSR_GP;
        m->vm_cr = value;
        return NSVM_MSR_OK;
    case NSVM_MSR_VM_HSAVE_PA:
        if ((value & 0xFFF) || value >= ns_pa_limit(c->maxphyaddr))
            return NSVM_MSR_GP;
        m->hsave_pa = value;
        return NSVM_MSR_OK;
    default:
        return NSVM_MSR_NOT_MINE;
    }
}

bool nsvm_svme_write_ok(const nsvm_msrs_t *m, bool new_svme)
{
    return !(new_svme && (m->vm_cr & NSVM_VM_CR_SVMDIS));
}

/* ===========================================================================
 * VMRUN checks
 * ===========================================================================
 */

static const char *const ns_check_names[NSVM_BAD_COUNT] = {
    [NSVM_OK]                 = "ok",
    [NSVM_BAD_EFER_SVME]      = "EFER.SVME is zero",
    [NSVM_BAD_CR0_CD_NW]      = "CR0.NW set with CR0.CD clear",
    [NSVM_BAD_CR0_HIGH]       = "CR0[63:32] not zero",
    [NSVM_BAD_CR3]            = "CR3 MBZ bits set",
    [NSVM_BAD_CR4]            = "CR4 MBZ bits set",
    [NSVM_BAD_DR6_HIGH]       = "DR6[63:32] not zero",
    [NSVM_BAD_DR7_HIGH]       = "DR7[63:32] not zero",
    [NSVM_BAD_EFER_MBZ]       = "EFER MBZ bits set",
    [NSVM_BAD_LONG_NO_PAE]    = "EFER.LME and CR0.PG without CR4.PAE",
    [NSVM_BAD_LONG_NO_PE]     = "EFER.LME and CR0.PG without CR0.PE",
    [NSVM_BAD_LONG_CS_LD]     = "long mode with CS.L and CS.D both set",
    [NSVM_BAD_NO_VMRUN_ICPT]  = "VMRUN intercept clear",
    [NSVM_BAD_IOPM]           = "IOPM beyond MAXPHYADDR",
    [NSVM_BAD_MSRPM]          = "MSRPM beyond MAXPHYADDR",
    [NSVM_BAD_EVENTINJ]       = "illegal event injection",
    [NSVM_BAD_ASID]           = "ASID is zero",
    [NSVM_BAD_NCR3]           = "nCR3 beyond MAXPHYADDR",
    [NSVM_BAD_SEV]            = "SEV/SEV-ES not offered",
    [NSVM_BAD_NP_LEGACY_HOST] = "nested paging needs a long-mode L1",
};

const char *nsvm_check_name(int code)
{
    if (code < 0 || code >= NSVM_BAD_COUNT || !ns_check_names[code])
        return "unknown";
    return ns_check_names[code];
}

bool nsvm_vector_has_error(unsigned v)
{
    return v == 8 || (v >= 10 && v <= 14) || v == 17 || v == 21 ||
           v == 29 || v == 30;
}

static bool ns_is_exception_vector(unsigned v)
{
    if (v >= 32)
        return false;
    return !(v == 2 || v == 9 || v == 15 || (v >= 22 && v <= 27) || v == 31);
}

bool nsvm_evtinj_ok(uint64_t evtinj)
{
    if (!(evtinj & NS_EVT_VALID))
        return true;
    switch (NS_EVT_TYPE(evtinj)) {
    case 0:                                     /* INTR */
    case 2:                                     /* NMI */
    case 4:                                     /* software interrupt */
        return true;
    case 3:                                     /* exception */
        return ns_is_exception_vector((unsigned)NS_EVT_VEC(evtinj));
    default:                                    /* 1, 5, 6, 7: reserved */
        return false;
    }
}

static bool ns_bitmap_ok(const nsvm_caps_t *c, uint64_t pa, uint64_t size)
{
    uint64_t base = pa & ~0xFFFULL;
    return base + size - 1 < ns_pa_limit(c->maxphyaddr) &&
           base + size - 1 >= base;
}

int nsvm_check_vmcb12(const nsvm_caps_t *c, const vmcb_t *v12, bool l1_long)
{
    const vmcb_state_t *s = &v12->state;
    const vmcb_ctrl_t *k = &v12->control;
    uint64_t efer = s->efer, cr0 = s->cr0;
    uint64_t efer_ok = NS_EFER_SCE | NS_EFER_LME | NS_EFER_LMA | NS_EFER_SVME |
                       (c->nx ? NS_EFER_NXE : 0);
    bool lme_pg = (efer & NS_EFER_LME) && (cr0 & NS_CR0_PG);

    if (!(efer & NS_EFER_SVME))
        return NSVM_BAD_EFER_SVME;
    if (!(cr0 & NS_CR0_CD) && (cr0 & NS_CR0_NW))
        return NSVM_BAD_CR0_CD_NW;
    if (cr0 >> 32)
        return NSVM_BAD_CR0_HIGH;
    if (lme_pg ? (s->cr3 >= ns_pa_limit(c->maxphyaddr)) : (s->cr3 >> 32) != 0)
        return NSVM_BAD_CR3;
    if (s->cr4 & ~c->cr4_allowed)
        return NSVM_BAD_CR4;
    if (s->dr6 >> 32)
        return NSVM_BAD_DR6_HIGH;
    if (s->dr7 >> 32)
        return NSVM_BAD_DR7_HIGH;
    if (efer & ~efer_ok)
        return NSVM_BAD_EFER_MBZ;
    if (lme_pg && !(s->cr4 & NS_CR4_PAE))
        return NSVM_BAD_LONG_NO_PAE;
    if (lme_pg && !(cr0 & NS_CR0_PE))
        return NSVM_BAD_LONG_NO_PE;
    if (lme_pg && (s->cr4 & NS_CR4_PAE) &&
        (s->cs.attrib & NS_SEG_L) && (s->cs.attrib & NS_SEG_DB))
        return NSVM_BAD_LONG_CS_LD;
    if (!(k->intercept_misc2 & NS_I2_VMRUN))
        return NSVM_BAD_NO_VMRUN_ICPT;
    if ((k->intercept_misc1 & NS_I_IOIO) &&
        !ns_bitmap_ok(c, k->iopm_base_pa, SVM_IOPM_SIZE))
        return NSVM_BAD_IOPM;
    if ((k->intercept_misc1 & NS_I_MSR) &&
        !ns_bitmap_ok(c, k->msrpm_base_pa, SVM_MSRPM_SIZE))
        return NSVM_BAD_MSRPM;
    if (!nsvm_evtinj_ok(k->event_inj))
        return NSVM_BAD_EVENTINJ;
    if (k->guest_asid == 0)
        return NSVM_BAD_ASID;
    if (k->np_enable && (k->n_cr3 & ~0xFFFULL) >= ns_pa_limit(c->maxphyaddr))
        return NSVM_BAD_NCR3;
    if (k->sev_enable || k->sev_es_enable)
        return NSVM_BAD_SEV;
    if (k->np_enable && !l1_long)
        return NSVM_BAD_NP_LEGACY_HOST;
    return NSVM_OK;
}

/* ===========================================================================
 * Host state, VMCB02
 * ===========================================================================
 */

void nsvm_hsave_save(const vmcb_state_t *l1, uint64_t next_rip,
                     nsvm_hsave_t *h)
{
    h->es = l1->es;
    h->cs = l1->cs;
    h->ss = l1->ss;
    h->ds = l1->ds;
    h->gdtr = l1->gdtr;
    h->idtr = l1->idtr;
    h->efer = l1->efer;
    h->cr0 = l1->cr0;
    h->cr3 = l1->cr3;
    h->cr4 = l1->cr4;
    h->rflags = l1->rflags;
    h->rip = next_rip;
    h->rsp = l1->rsp;
    h->rax = l1->rax;
}

static uint64_t ns_canon(uint64_t va, unsigned bits)
{
    unsigned shift;

    if (bits == 0 || bits >= 64)
        return va;
    shift = 64 - bits;
    return (uint64_t)((int64_t)(va << shift) >> shift);
}

void nsvm_vmload_state(vmcb_state_t *d, const vmcb_state_t *s,
                       unsigned la_bits)
{
    d->fs = s->fs;
    d->gs = s->gs;
    d->tr = s->tr;
    d->ldtr = s->ldtr;
    d->kernel_gs_base = s->kernel_gs_base;
    d->star = s->star;
    d->lstar = s->lstar;
    d->cstar = s->cstar;
    d->sfmask = s->sfmask;
    d->sysenter_cs = s->sysenter_cs;
    d->sysenter_esp = s->sysenter_esp;
    d->sysenter_eip = s->sysenter_eip;
    if (la_bits) {
        d->fs.base = ns_canon(d->fs.base, la_bits);
        d->gs.base = ns_canon(d->gs.base, la_bits);
        d->tr.base = ns_canon(d->tr.base, la_bits);
        d->ldtr.base = ns_canon(d->ldtr.base, la_bits);
        d->kernel_gs_base = ns_canon(d->kernel_gs_base, la_bits);
        d->lstar = ns_canon(d->lstar, la_bits);
        d->cstar = ns_canon(d->cstar, la_bits);
        d->sysenter_esp = ns_canon(d->sysenter_esp, la_bits);
        d->sysenter_eip = ns_canon(d->sysenter_eip, la_bits);
    }
}

const uint32_t nsvm_passthrough_msrs[] = {
    0xC0000100u, 0xC0000101u, 0xC0000102u,      /* FS/GS/KernelGS base */
    0xC0000081u, 0xC0000082u, 0xC0000083u, 0xC0000084u, /* STAR..SFMASK */
    0x00000174u, 0x00000175u, 0x00000176u,      /* SYSENTER_CS/ESP/EIP */
};
const unsigned nsvm_passthrough_count =
    (unsigned)(sizeof(nsvm_passthrough_msrs) / sizeof(nsvm_passthrough_msrs[0]));

void nsvm_build_vmcb02(const nsvm_caps_t *c, const vmcb_t *v01,
                       const vmcb_t *v12, const nsvm_l0_params_t *p,
                       vmcb_t *v02)
{
    const vmcb_ctrl_t *k01 = &v01->control, *k12 = &v12->control;
    const vmcb_state_t *s12 = &v12->state;
    vmcb_ctrl_t *k = &v02->control;
    vmcb_state_t *s = &v02->state;

    (void)c;
    {
        uint8_t *b = (uint8_t *)v02;
        for (unsigned i = 0; i < sizeof(*v02); i++)
            b[i] = 0;
    }

    /* Intercepts. Every port and MSR access exits to L0 (L0's maps decide;
     * L1's are consulted on the exit). */
    k->intercept_cr = k12->intercept_cr;
    k->intercept_dr = k12->intercept_dr;
    k->intercept_exceptions = k01->intercept_exceptions | k12->intercept_exceptions;
    k->intercept_misc1 = (k01->intercept_misc1 & ~NS_I_VINTR) |
                         k12->intercept_misc1 | NS_I_IOIO | NS_I_MSR;
    k->intercept_misc2 = k01->intercept_misc2 | k12->intercept_misc2;
    k->intercept_misc3 = k01->intercept_misc3 | k12->intercept_misc3;
    k->iopm_base_pa = p->iopm_pa;
    k->msrpm_base_pa = p->msrpm_pa;
    k->tsc_offset = k01->tsc_offset + k12->tsc_offset;
    k->guest_asid = p->asid;
    k->tlb_control = p->tlb_control;

    /* Virtual interrupts for L2 are L1's. */
    k->v_tpr = k12->v_tpr;
    k->v_irq = k12->v_irq;
    k->v_intr_prio = k12->v_intr_prio;
    k->v_ign_tpr = k12->v_ign_tpr;
    k->v_intr_masking = 1;
    k->v_intr_vector = k12->v_intr_vector;
    k->interrupt_shadow = k12->interrupt_shadow;

    k->np_enable = 1;
    k->n_cr3 = p->ncr3;
    k->event_inj = k12->event_inj;
    k->vmcb_clean = 0;

    /* State: L2's from VMCB12; what VMRUN does not load is L1's. */
    s->es = s12->es;
    s->cs = s12->cs;
    s->ss = s12->ss;
    s->ds = s12->ds;
    s->gdtr = s12->gdtr;
    s->idtr = s12->idtr;
    s->cpl = s12->cpl;
    s->efer = s12->efer | NS_EFER_SVME;
    s->cr0 = s12->cr0;
    s->cr2 = s12->cr2;
    s->cr3 = s12->cr3;
    s->cr4 = s12->cr4;
    s->dr6 = s12->dr6;
    s->dr7 = s12->dr7;
    s->rflags = s12->rflags;
    s->rip = s12->rip;
    s->rsp = s12->rsp;
    s->rax = s12->rax;
    s->g_pat = k12->np_enable ? s12->g_pat : v01->state.g_pat;
    nsvm_vmload_state(s, &v01->state, 0);
}

int64_t nsvm_msrpm_bit(uint32_t msr)
{
    if (msr <= 0x1FFFu)
        return (int64_t)msr * 2;
    if (msr >= 0xC0000000u && msr <= 0xC0001FFFu)
        return 0x800 * 8 + (int64_t)(msr - 0xC0000000u) * 2;
    if (msr >= 0xC0010000u && msr <= 0xC0011FFFu)
        return 0x1000 * 8 + (int64_t)(msr - 0xC0010000u) * 2;
    return -1;
}

static bool ns_bit(nsvm_read_fn rd, void *ctx, uint64_t base, uint64_t bit,
                   bool *set)
{
    uint8_t b;

    if (!rd(ctx, (base & ~0xFFFULL) + bit / 8, &b, 1))
        return false;
    *set = (b >> (bit % 8)) & 1;
    return true;
}

bool nsvm_l1_msr_intercepted(const vmcb_ctrl_t *c12, uint32_t msr,
                             bool write, nsvm_read_fn rd, void *ctx)
{
    int64_t bit;
    bool set;

    if (!(c12->intercept_misc1 & NS_I_MSR))
        return false;
    bit = nsvm_msrpm_bit(msr);
    if (bit < 0)
        return true;                            /* outside the map */
    if (!ns_bit(rd, ctx, c12->msrpm_base_pa, (uint64_t)bit + (write ? 1 : 0), &set))
        return true;                            /* map not in L1 RAM */
    return set;
}

bool nsvm_l1_io_intercepted(const vmcb_ctrl_t *c12, uint16_t port,
                            unsigned size, nsvm_read_fn rd, void *ctx)
{
    if (!(c12->intercept_misc1 & NS_I_IOIO))
        return false;
    if (size == 0)
        size = 1;
    for (unsigned i = 0; i < size; i++) {
        bool set;
        /* The map has 3 bits past port 0xFFFF for accesses that cross it. */
        if (!ns_bit(rd, ctx, c12->iopm_base_pa, (uint64_t)port + i, &set) || set)
            return true;
    }
    return false;
}

unsigned nsvm_flush_decision(const vmcb_ctrl_t *c12, nsvm_tlb_state_t *s)
{
    unsigned f = 0;
    bool np = c12->np_enable != 0;
    uint64_t ncr3 = np ? c12->n_cr3 : 0;

    if (!s->valid)
        f |= NSVM_FLUSH_TLB | NSVM_DROP_NPT02;
    if (c12->tlb_control != SVM_TLB_CTRL_NONE)
        f |= NSVM_FLUSH_TLB | NSVM_DROP_NPT02;
    if (s->valid && c12->guest_asid != s->asid12)
        f |= NSVM_FLUSH_TLB;
    if (s->valid && (np != s->np12 || ncr3 != s->ncr3_12))
        f |= NSVM_FLUSH_TLB | NSVM_DROP_NPT02;
    s->valid = true;
    s->asid12 = c12->guest_asid;
    s->np12 = np;
    s->ncr3_12 = ncr3;
    return f;
}

/* ===========================================================================
 * L2 exits
 * ===========================================================================
 */

int nsvm_exit_owner(const vmcb_ctrl_t *c12, uint64_t code, uint64_t info1,
                    uint64_t rcx, nsvm_read_fn rd, void *ctx)
{
    bool l1;

    if (code <= 0x1F)
        l1 = (c12->intercept_cr >> code) & 1;
    else if (code <= 0x3F)
        l1 = (c12->intercept_dr >> (code - 0x20)) & 1;
    else if (code <= 0x5F)
        l1 = (c12->intercept_exceptions >> (code - 0x40)) & 1;
    else if (code <= 0x63)
        l1 = false;                             /* physical INTR/NMI/SMI/INIT */
    else if (code == SVM_EXIT_IOIO) {
        unsigned size = (info1 & SVM_IOIO_SIZE_32) ? 4 :
                        (info1 & SVM_IOIO_SIZE_16) ? 2 : 1;
        l1 = nsvm_l1_io_intercepted(c12, (uint16_t)(info1 >> 16), size, rd, ctx);
    } else if (code == SVM_EXIT_MSR)
        l1 = nsvm_l1_msr_intercepted(c12, (uint32_t)rcx, (info1 & 1) != 0,
                                     rd, ctx);
    else if (code <= 0x7F)
        l1 = (c12->intercept_misc1 >> (code - 0x60)) & 1;
    else if (code == SVM_EXIT_VMRUN)
        l1 = true;
    else if (code <= 0x8F)
        l1 = (c12->intercept_misc2 >> (code - 0x80)) & 1;
    else if (code <= 0x9F)
        l1 = (c12->intercept_misc2 >> (16 + code - 0x90)) & 1;
    else if (code <= 0xA4)
        l1 = (c12->intercept_misc3 >> (code - 0xA0)) & 1;
    else if (code == SVM_EXIT_NPF)
        return c12->np_enable ? NSVM_EXIT_NPF : NSVM_EXIT_TO_L0;
    else
        l1 = false;
    return l1 ? NSVM_EXIT_TO_L1 : NSVM_EXIT_TO_L0;
}

void nsvm_vmexit_record(const nsvm_caps_t *c, vmcb_t *v12, const vmcb_t *v02,
                        const nsvm_exit_t *e, bool l2_svme)
{
    vmcb_ctrl_t *k = &v12->control;
    vmcb_state_t *s = &v12->state;
    const vmcb_state_t *s2 = &v02->state;

    k->exit_code = e->code;
    k->exit_info_1 = e->info1;
    k->exit_info_2 = e->info2;
    k->exit_int_info = e->int_info;
    k->event_inj = 0;
    k->interrupt_shadow = e->int_shadow ? 1 : 0;
    if (c->features & NSVM_F_NRIPS)
        k->nrip = e->nrip;
    k->v_tpr = v02->control.v_tpr;
    k->v_irq = v02->control.v_irq;
    {
        unsigned n = (c->features & NSVM_F_DECODE) ? e->insn_len : 0;
        if (n > sizeof(k->guest_inst_bytes))
            n = sizeof(k->guest_inst_bytes);
        k->num_bytes_fetched = (uint8_t)n;
        for (unsigned i = 0; i < sizeof(k->guest_inst_bytes); i++)
            k->guest_inst_bytes[i] = i < n ? e->insn[i] : 0;
    }

    s->es = s2->es;
    s->cs = s2->cs;
    s->ss = s2->ss;
    s->ds = s2->ds;
    s->gdtr = s2->gdtr;
    s->idtr = s2->idtr;
    s->cpl = s2->cpl;
    s->efer = (s2->efer & ~NS_EFER_SVME) | (l2_svme ? NS_EFER_SVME : 0);
    s->cr0 = s2->cr0;
    s->cr2 = s2->cr2;
    s->cr3 = s2->cr3;
    s->cr4 = s2->cr4;
    s->dr6 = s2->dr6;
    s->dr7 = s2->dr7;
    s->rflags = s2->rflags;
    s->rip = s2->rip;
    s->rsp = s2->rsp;
    s->rax = s2->rax;
    if (k->np_enable)
        s->g_pat = s2->g_pat;
}

void nsvm_load_host(const nsvm_hsave_t *h, vmcb_state_t *l1,
                    const vmcb_state_t *l2)
{
    l1->es = h->es;
    l1->cs = h->cs;
    l1->ss = h->ss;
    l1->ds = h->ds;
    l1->gdtr = h->gdtr;
    l1->idtr = h->idtr;
    l1->efer = h->efer;
    l1->cr0 = h->cr0;
    l1->cr3 = h->cr3;
    l1->cr4 = h->cr4;
    l1->rflags = h->rflags;
    l1->rip = h->rip;
    l1->rsp = h->rsp;
    l1->rax = h->rax;
    l1->cpl = 0;
    l1->dr7 = 0x400;
    l1->cr2 = l2->cr2;
    l1->dr6 = l2->dr6;
    nsvm_vmload_state(l1, l2, 0);
}

/* ===========================================================================
 * NPT12
 * ===========================================================================
 */

void nsvm_npt_walk(nsvm_read_fn rd, void *ctx, uint64_t ncr3, uint64_t gpa2,
                   unsigned access, bool nxe, unsigned maxphy,
                   nsvm_npt_walk_t *w)
{
    uint64_t lim = ns_pa_limit(maxphy);
    uint64_t addr_mask = (lim - 1) & ~0xFFFULL;
    /* Bits 51:MAXPHYADDR of any entry; 62:52 are available to software. */
    uint64_t rsvd = 0x000FFFFFFFFFFFFFULL & ~(lim - 1);
    uint64_t table = ncr3 & addr_mask;
    bool user = true, wr = true, ex = true;

    {
        uint8_t *b = (uint8_t *)w;
        for (unsigned i = 0; i < sizeof(*w); i++)
            b[i] = 0;
    }

    for (int level = 4; level >= 1; level--) {
        unsigned shift = 12 + 9 * (unsigned)(level - 1);
        uint64_t pa = table + ((gpa2 >> shift) & 511) * 8;
        uint64_t e;
        bool leaf;

        w->entry_pa[w->levels++] = pa;
        if (!rd(ctx, pa, &e, 8)) {
            w->status = NSVM_NPT_BAD_READ;
            return;
        }
        if (!(e & NS_PTE_P)) {
            w->status = NSVM_NPT_FAULT;
            w->present = false;
            return;
        }
        leaf = level == 1 || ((level == 2 || level == 3) && (e & NS_PTE_PS));
        if ((e & rsvd) || (!nxe && (e & NS_PTE_NX)) ||
            (level == 4 && (e & NS_PTE_PS)) ||
            (leaf && level == 3 && (e & 0x3FFFE000ULL)) ||
            (leaf && level == 2 && (e & 0x1FE000ULL))) {
            w->status = NSVM_NPT_RSVD;
            w->present = true;
            return;
        }
        if (!(e & NS_PTE_US))
            user = false;
        if (!(e & NS_PTE_RW))
            wr = false;
        if (e & NS_PTE_NX)
            ex = false;
        if (leaf) {
            uint64_t size_mask = (1ULL << shift) - 1;
            w->gpa1 = (e & addr_mask & ~size_mask) | (gpa2 & size_mask);
            w->dirty = (e & NS_PTE_D) != 0;
            break;
        }
        table = e & addr_mask;
    }

    if (!user || ((access & NSVM_ACC_WRITE) && !wr) ||
        ((access & NSVM_ACC_FETCH) && !ex)) {
        w->status = NSVM_NPT_FAULT;
        w->present = true;
        return;
    }
    w->status = NSVM_NPT_OK;
    w->write = wr;
    w->exec = ex;
}

bool nsvm_npt_set_ad(const nsvm_npt_walk_t *w, bool write, nsvm_or_fn or64,
                     void *ctx)
{
    if (w->status != NSVM_NPT_OK)
        return false;
    for (unsigned i = 0; i < w->levels; i++) {
        uint64_t bits = NS_PTE_A;
        if (write && i + 1 == w->levels)
            bits |= NS_PTE_D;
        if (!or64(ctx, w->entry_pa[i], bits))
            return false;
    }
    return true;
}

uint64_t nsvm_npf_info1(uint64_t hw_info1, const nsvm_npt_walk_t *w)
{
    uint64_t keep = SVM_NPF_RW | SVM_NPF_US | SVM_NPF_ID |
                    SVM_NPF_GPA_VALID | SVM_NPF_GPTW_FINAL;
    uint64_t v = hw_info1 & keep;

    if (w->present)
        v |= SVM_NPF_P;
    if (w->status == NSVM_NPT_RSVD)
        v |= SVM_NPF_RSVD | SVM_NPF_P;
    return v;
}

/* ===========================================================================
 * Decode assists
 * ===========================================================================
 */

#define NS_EXIT_CR0_SEL_WRITE   0x65
#define NS_EXIT_SWINT           0x75
#define NS_EXIT_INVLPG          0x79
#define NS_EXIT_INVLPGA         0x7A
#define NS_EXIT_EXCP_PF         0x4E
#define NS_EXIT_NPF             0x400
#define NS_PF_ID                (1ULL << 4)     /* #PF / #NPF: fetch */
#define NS_DA_MOV               (1ULL << 63)

#define NS_SEG_ES   0
#define NS_SEG_SS   2
#define NS_SEG_DS   3
#define NS_SEG_FS   4
#define NS_SEG_GS   5

bool nsvm_decode_has_info1(uint64_t code)
{
    return code <= 0x3F || code == NS_EXIT_CR0_SEL_WRITE ||
           code == NS_EXIT_SWINT || code == NS_EXIT_INVLPG ||
           code == NS_EXIT_INVLPGA;
}

bool nsvm_decode_wants_bytes(uint64_t code, uint64_t info1)
{
    return (code == NS_EXIT_EXCP_PF || code == NS_EXIT_NPF) &&
           !(info1 & NS_PF_ID);
}

typedef struct {
    unsigned len;               /* prefix bytes */
    unsigned rex;
    bool     adsz;
    int      seg;               /* segment override, or -1 */
} ns_pfx_t;

static void ns_prefixes(const uint8_t *b, unsigned len, bool code64,
                        ns_pfx_t *p)
{
    unsigned i;

    p->rex = 0;
    p->adsz = false;
    p->seg = -1;
    for (i = 0; i < len; i++) {
        uint8_t o = b[i];
        if (code64 && (o & 0xF0) == 0x40) {
            p->rex = o;
            continue;
        }
        switch (o) {
        case 0x66: case 0xF0: case 0xF2: case 0xF3: break;
        case 0x67: p->adsz = true; break;
        case 0x26: p->seg = NS_SEG_ES; break;
        case 0x2E: p->seg = 1; break;
        case 0x36: p->seg = NS_SEG_SS; break;
        case 0x3E: p->seg = NS_SEG_DS; break;
        case 0x64: p->seg = NS_SEG_FS; break;
        case 0x65: p->seg = NS_SEG_GS; break;
        default:
            p->len = i;
            return;
        }
        p->rex = 0;             /* a REX before a legacy prefix is ignored */
    }
    p->len = i;
}

static unsigned ns_asz(const nsvm_insn_ctx_t *x, const ns_pfx_t *p)
{
    if (x->code64)
        return p->adsz ? 32 : 64;
    return (x->code32 != p->adsz) ? 32 : 16;
}

static uint64_t ns_trunc(uint64_t v, unsigned bits)
{
    return bits >= 64 ? v : v & ((1ULL << bits) - 1);
}

static int64_t ns_disp(const uint8_t *b, unsigned n)
{
    if (n == 1)
        return (int8_t)b[0];
    if (n == 2)
        return (int16_t)(uint16_t)(b[0] | (b[1] << 8));
    return (int32_t)((uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                     ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24));
}

/* Memory operand of the ModRM byte at b[0] (@avail bytes from there):
 * its length (ModRM, SIB, displacement), 0 for a register operand or cut
 * bytes. *ea: the address before truncation (for RIP-relative, the
 * displacement only, *riprel set); *seg: the default segment. */
static unsigned ns_modrm_ea(const uint8_t *b, unsigned avail,
                            const ns_pfx_t *p, const nsvm_insn_ctx_t *x,
                            unsigned asz, uint64_t *ea, int *seg,
                            bool *riprel)
{
    unsigned mod, rm, n = 1, dn = 0;
    uint64_t a = 0;

    if (avail < 1)
        return 0;
    mod = b[0] >> 6;
    rm = b[0] & 7;
    if (mod == 3)
        return 0;
    *seg = NS_SEG_DS;
    *riprel = false;

    if (asz == 16) {
        /* BX+SI, BX+DI, BP+SI, BP+DI, SI, DI, BP, BX */
        static const int8_t base16[8] = { 3, 3, 5, 5, 6, 7, 5, 3 };
        static const int8_t idx16[8] = { 6, 7, 6, 7, -1, -1, -1, -1 };
        if (mod == 0 && rm == 6) {
            dn = 2;
        } else {
            a = x->gpr[base16[rm]];
            if (idx16[rm] >= 0)
                a += x->gpr[idx16[rm]];
            if (rm == 2 || rm == 3 || rm == 6)
                *seg = NS_SEG_SS;
            dn = mod == 1 ? 1 : mod == 2 ? 2 : 0;
        }
    } else {
        unsigned rex_b = (p->rex & 1) << 3, rex_x = (p->rex & 2) << 2;
        if (rm == 4) {
            unsigned sib, base, index;
            if (avail < 2)
                return 0;
            sib = b[1];
            n = 2;
            index = ((sib >> 3) & 7) | rex_x;
            base = sib & 7;
            if (index != 4)
                a += x->gpr[index] << (sib >> 6);
            if (base == 5 && mod == 0) {
                dn = 4;
            } else {
                a += x->gpr[base | rex_b];
                if (base == 4 || base == 5)
                    *seg = NS_SEG_SS;
            }
        } else if (rm == 5 && mod == 0) {
            dn = 4;
            *riprel = x->code64;
        } else {
            a = x->gpr[rm | rex_b];
            if (rm == 5)
                *seg = NS_SEG_SS;
        }
        if (mod == 1)
            dn = 1;
        else if (mod == 2)
            dn = 4;
    }
    if (avail < n + dn)
        return 0;
    if (dn)
        a += (uint64_t)ns_disp(b + n, dn);
    *ea = a;
    return n + dn;
}

/* INVLPG's operand: its linear address. */
static bool ns_invlpg_la(const uint8_t *b, unsigned len, const ns_pfx_t *p,
                         const nsvm_insn_ctx_t *x, uint64_t *la)
{
    unsigned i = p->len, asz = ns_asz(x, p), m;
    uint64_t ea, base;
    int seg;
    bool riprel;

    if (len < i + 3 || b[i] != 0x0F || b[i + 1] != 0x01 ||
        ((b[i + 2] >> 3) & 7) != 7)
        return false;
    m = ns_modrm_ea(b + i + 2, len - i - 2, p, x, asz, &ea, &seg, &riprel);
    if (!m)
        return false;
    if (riprel)
        ea += x->rip + i + 2 + m;
    ea = ns_trunc(ea, asz);
    if (p->seg >= 0)
        seg = p->seg;
    if (x->code64) {
        base = (seg == NS_SEG_FS || seg == NS_SEG_GS) ? x->seg_base[seg] : 0;
        *la = base + ea;
    } else {
        *la = (x->seg_base[seg] + ea) & 0xFFFFFFFFULL;
    }
    return true;
}

bool nsvm_decode_info1(uint64_t code, const uint8_t *b, unsigned len,
                       const nsvm_insn_ctx_t *x, uint64_t *info1)
{
    ns_pfx_t p;
    unsigned i;

    if (len > 15)
        len = 15;
    ns_prefixes(b, len, x->code64, &p);
    i = p.len;
    if (i >= len)
        return false;

    if (code <= 0x1F || code == NS_EXIT_CR0_SEL_WRITE) {
        bool write = code >= 0x10;
        if (len < i + 2 || b[i] != 0x0F)
            return false;
        if (code == 0x10 && b[i + 1] == 0x06) {         /* CLTS */
            *info1 = 0;
            return true;
        }
        if (len < i + 3)
            return false;
        if (b[i + 1] == (write ? 0x22 : 0x20)) {
            /* MOV CRx: ModRM.rm is the GPR whatever mod says */
            *info1 = NS_DA_MOV | (b[i + 2] & 7) | ((p.rex & 1) << 3);
            return true;
        }
        if (b[i + 1] == 0x01 && ((code == 0x00 && ((b[i + 2] >> 3) & 7) == 4) ||
                                 ((code == 0x10 || code == NS_EXIT_CR0_SEL_WRITE) &&
                                  ((b[i + 2] >> 3) & 7) == 6))) {
            *info1 = 0;                                 /* SMSW, LMSW */
            return true;
        }
        return false;
    }
    if (code <= 0x3F) {
        bool write = code >= 0x30;
        if (len < i + 3 || b[i] != 0x0F || b[i + 1] != (write ? 0x23 : 0x21))
            return false;
        *info1 = NS_DA_MOV | (b[i + 2] & 7) | ((p.rex & 1) << 3);
        return true;
    }
    if (code == NS_EXIT_SWINT) {
        if (len < i + 2 || b[i] != 0xCD)
            return false;
        *info1 = b[i + 1];
        return true;
    }
    if (code == NS_EXIT_INVLPG)
        return ns_invlpg_la(b, len, &p, x, info1);
    if (code == NS_EXIT_INVLPGA) {
        if (len < i + 3 || b[i] != 0x0F || b[i + 1] != 0x01 || b[i + 2] != 0xDF)
            return false;
        *info1 = ns_trunc(x->gpr[0], ns_asz(x, &p));
        return true;
    }
    return false;
}

/* ===========================================================================
 * Virtual GIF
 * ===========================================================================
 */

#define NS_CLEAN_TPR    (1u << 3)       /* VMCB clean bit of V_IRQ, V_TPR */

void nsvm_vgif_enter(const nsvm_caps_t *c, const vmcb_ctrl_t *c12,
                     vmcb_ctrl_t *c02, nsvm_vgif_t *g)
{
    g->on = (c->features & NSVM_F_VGIF) && c12->vgif_enable;
    g->gif = true;
    g->held_irq = false;
    c02->vgif_enable = 0;
    c02->vgif = 0;
    if (g->on && !c12->vgif)
        nsvm_vgif_set(g, c02, false);
}

void nsvm_vgif_set(nsvm_vgif_t *g, vmcb_ctrl_t *c02, bool gif)
{
    if (!g->on || gif == g->gif)
        return;
    if (!gif) {
        g->held_irq = c02->v_irq != 0;
        c02->v_irq = 0;
    } else if (g->held_irq) {
        c02->v_irq = 1;
        g->held_irq = false;
    }
    c02->vmcb_clean &= ~NS_CLEAN_TPR;
    g->gif = gif;
}

void nsvm_vgif_exit(const nsvm_vgif_t *g, vmcb_ctrl_t *c12)
{
    if (!g->on)
        return;
    c12->vgif = g->gif ? 1 : 0;
    if (g->held_irq)
        c12->v_irq = 1;
}

/* ===========================================================================
 * Virtual VMLOAD/VMSAVE
 * ===========================================================================
 */

bool nsvm_virt_vmload_on(const nsvm_caps_t *c, const vmcb_ctrl_t *c12)
{
    return (c->features & NSVM_F_VMSAVE_VIRT) && c12->virt_vmsave_vmload &&
           c12->np_enable;
}

/* ===========================================================================
 * Virtual NMI
 * ===========================================================================
 */

#define NS_EVT_TYPE_NMI     2

void nsvm_vnmi_enter(const nsvm_caps_t *c, const vmcb_ctrl_t *c12,
                     nsvm_vnmi_t *g)
{
    g->on = (c->features & NSVM_F_VNMI) && c12->v_nmi_enable;
    g->pending = g->on && c12->v_nmi;
    g->mask = g->on && c12->v_nmi_mask;
    g->iret = false;
    g->iret_rip = 0;
    if (g->on && (c12->event_inj & NS_EVT_VALID) &&
        NS_EVT_TYPE(c12->event_inj) == NS_EVT_TYPE_NMI)
        g->mask = true;
}

void nsvm_vnmi_iret(nsvm_vnmi_t *g, uint64_t rip)
{
    if (!g->on || !g->mask)
        return;
    g->iret = true;
    g->iret_rip = rip;
}

/* An IRET that exited is done once L2 has moved past it. */
static void ns_vnmi_sync(nsvm_vnmi_t *g, uint64_t rip)
{
    if (g->iret && rip != g->iret_rip) {
        g->iret = false;
        g->mask = false;
    }
}

unsigned nsvm_vnmi_entry(nsvm_vnmi_t *g, uint64_t rip, bool event,
                         bool shadow, bool gif)
{
    unsigned f = 0;

    if (!g->on)
        return 0;
    ns_vnmi_sync(g, rip);
    if (g->pending && !g->mask && gif && !event && !shadow) {
        g->pending = false;
        g->mask = true;
        f |= NSVM_VNMI_INJECT;
    }
    if (g->mask && !g->iret)
        f |= NSVM_VNMI_ICPT_IRET;
    if (g->pending && gif && g->iret)
        f |= NSVM_VNMI_STEP;
    return f;
}

void nsvm_vnmi_exit(nsvm_vnmi_t *g, uint64_t rip, vmcb_ctrl_t *c12)
{
    if (!g->on)
        return;
    ns_vnmi_sync(g, rip);
    c12->v_nmi = g->pending ? 1 : 0;
    c12->v_nmi_mask = g->mask ? 1 : 0;
}
