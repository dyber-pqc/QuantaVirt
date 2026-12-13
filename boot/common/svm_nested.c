/* ===========================================================================
 * QuantaVirt Hypervisor - Nested AMD SVM: hardware glue
 * File: boot/common/svm_nested.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * An SVM guest (L1) that was given nested_svm runs its own guests (L2).
 * The architectural decisions are in svm_nested_core.c; this file holds
 * the per-vCPU state and does the switching on the booted SVM path:
 *
 *   L1 runs on its own VMCB (VMCB01, the vCPU's). An emulated VMRUN reads
 *   L1's VMCB12 from L1 memory, checks it, keeps L1's host state, builds
 *   VMCB02 and points the vCPU at it: svm_vmrun() then enters L2 on the
 *   processor. Each L2 exit is routed (nsvm_exit_owner): to L1 as an
 *   emulated #VMEXIT (VMCB12 written back in L1 memory, L1's host state
 *   loaded into VMCB01, the vCPU pointed back at it, GIF clear), or to
 *   L0's own handlers, which work on VMCB02 as they would on any guest.
 *
 *   Memory. L1 runs on NPT01 (its RAM at npt->guest_memory_base). Without
 *   nested paging in VMCB12, L2 shares L1's physical space and VMCB02 uses
 *   NPT01. With it, VMCB02 uses NPT02, built on nested page faults: L2's
 *   address through L1's NPT12 (walked in L1 memory, A/D set there), then
 *   through NPT01, as 4 KiB pages. A fault in NPT12 goes to L1 as #NPF; an
 *   L1 address outside RAM is MMIO for L0's devices. NPT02 is dropped
 *   whenever L1 asks for a TLB flush, changes nCR3 or toggles NP.
 *
 *   Decode assists. Without them on L0's processor, the exit information
 *   they add is decoded here from the L2 instruction (L2's paging, then
 *   NPT12) when the exit is reflected. Virtual GIF: L2's STGI and CLGI
 *   are emulated on VMCB12's V_GIF, which holds V_IRQ out of VMCB02.
 *   Virtual VMLOAD/VMSAVE: L2's are emulated on VMCB02 at an L2 address
 *   through NPT12. vNMI: L0 injects V_NMI into L2 with EVENTINJ, and
 *   tracks V_NMI_MASK by intercepting L2's IRET (single-stepping it when
 *   another NMI waits).
 *
 *   GPRs other than RAX and RSP are not switched by VMRUN or #VMEXIT, so
 *   L1 and L2 share the vCPU's. Neither are FS, GS, TR, LDTR and the
 *   syscall MSRs (VMLOAD/VMSAVE state): VMCB02 starts with L1's and hands
 *   L2's back on #VMEXIT.
 *
 * Not emulated (documented in docs/architecture/virtualization.md): SVM
 * instructions that L2 runs and L1 does not intercept get #UD (a third
 * level would need them), except STGI/CLGI on virtual GIF and VMLOAD/
 * VMSAVE when virtualized; SKINIT; the hsave page is not written.
 * ===========================================================================
 */

#include <boot/svm_nested.h>
#include <boot/svm.h>
#include <boot/npt.h>
#include <boot/vmexit.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/memory.h>
#include <boot/cpu.h>
#include <boot/guest_cpu_policy.h>
#include <boot/guest_pt_walk.h>

/* NPT02 page pool per vCPU (PML4 + tables); refilled from scratch when
 * it runs out. 64 pages map up to 32 x 2 MiB of L2 memory at once. */
#define NSVM_NPT02_PAGES    64

typedef struct {
    nsvm_msrs_t         msrs;           /* L1's VM_CR, VM_HSAVE_PA, SVME */
    bool                l2_svme;        /* L2's EFER.SVME */
    bool                gif;            /* L1's global interrupt flag */
    bool                in_l2;
    bool                first_entry;    /* next entry is the VMRUN's */
    uint64_t            vmcb12_pa;
    vmcb_t             *v12;            /* VMCB12 as of the last VMRUN */
    vmcb_t             *scratch;        /* VMCB12 / VMLOAD page work copy */
    nsvm_hsave_t        hsave;
    vmcb_t             *vmcb01;
    uint64_t            vmcb01_pa;
    vmcb_t             *vmcb02;
    uint64_t            vmcb02_pa;
    uint8_t            *msrpm02;
    uint64_t            msrpm02_pa;
    uint32_t            asid02;
    nsvm_tlb_state_t    tlb;
    uint64_t           *npt02[NSVM_NPT02_PAGES];
    unsigned            npt02_used;
    uint64_t            reinject;       /* EXITINTINFO to deliver to L2 */
    nsvm_vgif_t         vgif;           /* L2's virtual GIF */
    nsvm_vnmi_t         vnmi;           /* L2's virtual NMI */
    bool                step;           /* single-stepping L2's IRET */
    uint64_t            step_rip;       /* ... at this RIP */
    uint64_t            step_dr6;       /* L2's DR6 before it */
    nsvm_stats_t        stats;
} nsvm_ctx_t;

extern bool g_vmexit_quiet;               /* vmexit.c: benchmarks */
static nsvm_caps_t g_nsvm_caps;
static bool g_nsvm_caps_ready;

/* svm.c */
extern uint32_t svm_asid_alloc(void);

static inline nsvm_ctx_t *ctx_of(const svm_vcpu_t *vcpu)
{
    return (nsvm_ctx_t *)vcpu->nested;
}

const nsvm_caps_t *nsvm_caps(void)
{
    if (!g_nsvm_caps_ready) {
        const svm_state_t *s = svm_get_state();
        const gcp_host_caps_t *g = gcp_host_caps();
        nsvm_host_caps_t h;

        memset(&h, 0, sizeof(h));
        h.revision = s->svm_revision;
        h.nasid = s->nasid;
        h.features = s->features;
        h.maxphyaddr = g->maxphyaddr;
        h.nx = g->nx;
        h.cr4_allowed = g->cr4_supported;
        nsvm_caps_build(&h, &g_nsvm_caps);
        g_nsvm_caps_ready = true;
    }
    return &g_nsvm_caps;
}

/* ===========================================================================
 * L1 memory
 * ===========================================================================
 */

static uint8_t *l1_ptr(const svm_vcpu_t *vcpu, uint64_t gpa, uint64_t len)
{
    const npt_context_t *npt = vcpu->npt;

    if (!npt || gpa >= npt->guest_memory_size ||
        len > npt->guest_memory_size - gpa)
        return NULL;
    return (uint8_t *)(uintptr_t)(npt->guest_memory_base + gpa);
}

static bool l1_read(void *ctx, uint64_t pa, void *dst, uint64_t len)
{
    uint8_t *p = l1_ptr((svm_vcpu_t *)ctx, pa, len);

    if (!p)
        return false;
    memcpy(dst, p, len);
    return true;
}

static bool l1_write(svm_vcpu_t *vcpu, uint64_t pa, const void *src,
                     uint64_t len)
{
    uint8_t *p = l1_ptr(vcpu, pa, len);

    if (!p)
        return false;
    memcpy(p, src, len);
    return true;
}

static bool l1_or64(void *ctx, uint64_t pa, uint64_t bits)
{
    uint8_t *p = l1_ptr((svm_vcpu_t *)ctx, pa, 8);

    if (!p || (pa & 7))
        return false;
    __atomic_fetch_or((uint64_t *)p, bits, __ATOMIC_SEQ_CST);
    return true;
}

static bool l1_nxe(const nsvm_ctx_t *c)
{
    return (c->hsave.efer & EFER_NXE) != 0;
}

bool nsvm_l2_ram_read(void *ctx, uint64_t gpa2, void *dst, uint64_t len)
{
    svm_vcpu_t *vcpu = ctx;
    nsvm_ctx_t *c = ctx_of(vcpu);
    uint8_t *out = dst;

    if (!c || !c->in_l2 || !c->v12->control.np_enable)
        return l1_read(vcpu, gpa2, dst, len);
    while (len) {
        nsvm_npt_walk_t w;
        uint64_t chunk = 0x1000 - (gpa2 & 0xFFF);

        if (chunk > len)
            chunk = len;
        nsvm_npt_walk(l1_read, vcpu, c->v12->control.n_cr3, gpa2, 0,
                      l1_nxe(c), nsvm_caps()->maxphyaddr, &w);
        if (w.status != NSVM_NPT_OK || !l1_read(vcpu, w.gpa1, out, chunk))
            return false;
        gpa2 += chunk;
        out += chunk;
        len -= chunk;
    }
    return true;
}

/* ===========================================================================
 * Enable / free
 * ===========================================================================
 */

static uint64_t alloc_zeroed(unsigned pages)
{
    uint64_t pa = pages == 1 ? page_alloc() : page_alloc_contiguous(pages);

    if (pa)
        memset((void *)(uintptr_t)pa, 0, (size_t)pages * PAGE_SIZE);
    return pa;
}

static void npt02_free_all(nsvm_ctx_t *c)
{
    for (unsigned i = 0; i < NSVM_NPT02_PAGES; i++) {
        if (c->npt02[i])
            page_free(c->npt02[i]);
        c->npt02[i] = NULL;
    }
    c->npt02_used = 0;
}

int nsvm_enable(svm_vcpu_t *vcpu)
{
    nsvm_ctx_t *c;
    uint64_t pa;

    if (!vcpu || !vcpu->vmcb)
        return -EINVAL;
    if (vcpu->nested)
        return 0;
    /* L1 must run on NPT01: L1 memory is read through it, and NPT02 is
     * built on top of it. */
    if (!vcpu->npt || !vcpu->use_npt || !svm_get_state()->has_npt) {
        kprintf("SVM: nested SVM needs nested paging for L1, not enabled\n");
        return -ENOTSUP;
    }
    if (sizeof(nsvm_ctx_t) > PAGE_SIZE)
        return -ENOMEM;

    pa = alloc_zeroed(1);
    if (!pa)
        return -ENOMEM;
    c = (nsvm_ctx_t *)(uintptr_t)pa;
    c->vmcb01 = vcpu->vmcb;
    c->vmcb01_pa = vcpu->vmcb_pa;
    c->vmcb02_pa = alloc_zeroed(1);
    c->msrpm02_pa = alloc_zeroed(2);
    c->v12 = (vmcb_t *)(uintptr_t)alloc_zeroed(1);
    c->scratch = (vmcb_t *)(uintptr_t)alloc_zeroed(1);
    c->npt02[0] = (uint64_t *)(uintptr_t)alloc_zeroed(1);
    if (!c->vmcb02_pa || !c->msrpm02_pa || !c->v12 || !c->scratch ||
        !c->npt02[0]) {
        vcpu->nested = c;
        nsvm_free(vcpu);
        return -ENOMEM;
    }
    c->npt02_used = 1;
    c->vmcb02 = (vmcb_t *)(uintptr_t)c->vmcb02_pa;
    c->msrpm02 = (uint8_t *)(uintptr_t)c->msrpm02_pa;
    c->asid02 = svm_asid_alloc();
    c->gif = true;
    vcpu->nested = c;

    if (vcpu->vcpu_id == 0 || !g_nsvm_caps_ready) {
        const nsvm_caps_t *k = nsvm_caps();
        kprintf("SVM: nested SVM on for vCPU %u: revision %u, %u ASIDs, "
                "features 0x%x (NP%s, VMCB clean, flush by ASID, decode "
                "assists%s, vGIF, virtual VMLOAD/VMSAVE, vNMI), "
                "VMCB02 ASID %u\n",
                vcpu->vcpu_id, k->revision, k->nasid, k->features,
                (k->features & NSVM_F_NRIPS) ? ", NRIP save" : "",
                svm_get_state()->has_decode_assists ? "" : " (decoded by L0)",
                c->asid02);
    }
    return 0;
}

void nsvm_free(svm_vcpu_t *vcpu)
{
    nsvm_ctx_t *c = vcpu ? ctx_of(vcpu) : NULL;

    if (!c)
        return;
    if (c->vmcb01) {
        vcpu->vmcb = c->vmcb01;
        vcpu->vmcb_pa = c->vmcb01_pa;
    }
    if (c->vmcb02_pa)
        page_free((void *)(uintptr_t)c->vmcb02_pa);
    if (c->msrpm02_pa)
        page_free_contiguous((void *)(uintptr_t)c->msrpm02_pa, 2);
    if (c->v12)
        page_free(c->v12);
    if (c->scratch)
        page_free(c->scratch);
    npt02_free_all(c);
    vcpu->nested = NULL;
    page_free(c);
}

bool nsvm_enabled(const svm_vcpu_t *vcpu)
{
    return vcpu && vcpu->nested;
}

bool nsvm_in_l2(const svm_vcpu_t *vcpu)
{
    return vcpu && vcpu->nested && ctx_of(vcpu)->in_l2;
}

bool nsvm_l1_gif(const svm_vcpu_t *vcpu)
{
    return !vcpu || !vcpu->nested || ctx_of(vcpu)->gif;
}

void nsvm_get_stats(const svm_vcpu_t *vcpu, nsvm_stats_t *out)
{
    if (vcpu && vcpu->nested)
        *out = ctx_of(vcpu)->stats;
    else
        memset(out, 0, sizeof(*out));
}

/* ===========================================================================
 * CPUID and MSRs
 * ===========================================================================
 */

void nsvm_cpuid(const svm_vcpu_t *vcpu, uint32_t leaf, cpuid_regs_t *r)
{
    nsvm_cpuid_adjust(nsvm_enabled(vcpu) ? nsvm_caps() : NULL, leaf,
                      &r->eax, &r->ebx, &r->ecx, &r->edx);
}

int nsvm_guest_rdmsr(const svm_vcpu_t *vcpu, uint32_t msr, uint64_t *value)
{
    if (!nsvm_enabled(vcpu))
        return NSVM_MSR_NOT_MINE;
    return nsvm_rdmsr(&ctx_of(vcpu)->msrs, msr, value);
}

int nsvm_guest_wrmsr(svm_vcpu_t *vcpu, uint32_t msr, uint64_t value)
{
    if (!nsvm_enabled(vcpu))
        return NSVM_MSR_NOT_MINE;
    return nsvm_wrmsr(nsvm_caps(), &ctx_of(vcpu)->msrs, msr, value);
}

bool nsvm_svme(const svm_vcpu_t *vcpu)
{
    nsvm_ctx_t *c = vcpu ? ctx_of(vcpu) : NULL;

    if (!c)
        return false;
    return c->in_l2 ? c->l2_svme : c->msrs.svme;
}

bool nsvm_set_svme(svm_vcpu_t *vcpu, bool svme)
{
    nsvm_ctx_t *c = vcpu ? ctx_of(vcpu) : NULL;

    if (!c)
        return !svme;               /* SVM not offered: SVME is reserved */
    if (c->in_l2) {
        c->l2_svme = svme;
        return true;
    }
    if (!nsvm_svme_write_ok(&c->msrs, svme))
        return false;
    c->msrs.svme = svme;
    return true;
}

/* ===========================================================================
 * NPT02
 * ===========================================================================
 */

#define NPT02_TABLE (NPT_PRESENT | NPT_WRITABLE | NPT_USER)

static void npt02_drop(nsvm_ctx_t *c)
{
    for (unsigned i = 0; i < c->npt02_used; i++)
        memset(c->npt02[i], 0, PAGE_SIZE);
    c->npt02_used = 1;
}

static uint64_t *npt02_table(nsvm_ctx_t *c)
{
    uint64_t *t;

    if (c->npt02_used >= NSVM_NPT02_PAGES)
        return NULL;
    t = c->npt02[c->npt02_used];
    if (!t) {
        t = (uint64_t *)(uintptr_t)alloc_zeroed(1);
        if (!t)
            return NULL;
        c->npt02[c->npt02_used] = t;
    }
    c->npt02_used++;
    return t;
}

/* Map one 4 KiB L2 page. Returns -1 when the pool is empty, 1 when a
 * present entry was replaced (the TLB may hold it), else 0. */
static int npt02_map(nsvm_ctx_t *c, uint64_t gpa2, uint64_t hpa,
                     uint64_t flags)
{
    uint64_t *t = c->npt02[0];
    int replaced;

    for (int level = 4; level > 1; level--) {
        unsigned idx = (unsigned)(gpa2 >> (12 + 9 * (level - 1))) & 511;
        if (!(t[idx] & NPT_PRESENT)) {
            uint64_t *n = npt02_table(c);
            if (!n)
                return -1;
            t[idx] = (uint64_t)(uintptr_t)n | NPT02_TABLE;
        }
        t = (uint64_t *)(uintptr_t)(t[idx] & 0x000FFFFFFFFFF000ULL);
    }
    replaced = (t[(gpa2 >> 12) & 511] & NPT_PRESENT) ? 1 : 0;
    t[(gpa2 >> 12) & 511] = hpa | flags;
    return replaced;
}

static uint64_t npt02_root_pa(const nsvm_ctx_t *c)
{
    return (uint64_t)(uintptr_t)c->npt02[0];
}

static uint8_t flush_ctl(void)
{
    return nsvm_caps()->hw_flush_asid ? SVM_TLB_CTRL_FLUSH_ASID
                                      : SVM_TLB_CTRL_FLUSH_ALL;
}

/* ===========================================================================
 * #VMEXIT to L1
 * ===========================================================================
 */

/* L2's instruction bytes at CS:RIP, through L2's paging and NPT12. */
static unsigned l2_fetch(svm_vcpu_t *vcpu, const nsvm_ctx_t *c, uint8_t *buf,
                         unsigned len)
{
    const vmcb_state_t *s = &c->vmcb02->state;
    guest_ram_t ram = { nsvm_l2_ram_read, vcpu };
    bool lma = (s->efer & EFER_LMA) != 0;
    int paging = guest_paging_mode(s->cr0, s->cr4, lma);
    uint64_t la = s->rip;
    int n;

    if (paging == GUEST_PAGING_UNSUPPORTED)
        return 0;
    if (!(lma && (s->cs.attrib & SVM_SEG_ATTR_L)))
        la = (s->cs.base + s->rip) & 0xFFFFFFFFULL;
    n = guest_fetch(&ram, paging, s->cr3, la, buf, (int)len);
    return n > 0 ? (unsigned)n : 0;
}

static void l2_insn_ctx(const svm_vcpu_t *vcpu, const vmcb_t *v02,
                        nsvm_insn_ctx_t *x)
{
    const vmcb_state_t *s = &v02->state;

    x->gpr[0] = s->rax;
    x->gpr[1] = vcpu->rcx;
    x->gpr[2] = vcpu->rdx;
    x->gpr[3] = vcpu->rbx;
    x->gpr[4] = s->rsp;
    x->gpr[5] = vcpu->rbp;
    x->gpr[6] = vcpu->rsi;
    x->gpr[7] = vcpu->rdi;
    x->gpr[8] = vcpu->r8;
    x->gpr[9] = vcpu->r9;
    x->gpr[10] = vcpu->r10;
    x->gpr[11] = vcpu->r11;
    x->gpr[12] = vcpu->r12;
    x->gpr[13] = vcpu->r13;
    x->gpr[14] = vcpu->r14;
    x->gpr[15] = vcpu->r15;
    x->rip = s->rip;
    x->seg_base[0] = s->es.base;
    x->seg_base[1] = s->cs.base;
    x->seg_base[2] = s->ss.base;
    x->seg_base[3] = s->ds.base;
    x->seg_base[4] = s->fs.base;
    x->seg_base[5] = s->gs.base;
    x->code64 = (s->efer & EFER_LMA) && (s->cs.attrib & SVM_SEG_ATTR_L);
    x->code32 = (s->cs.attrib & SVM_SEG_ATTR_DB) != 0;
}

/* Decode assists for an exit reflected to L1. @hw: the exit is the
 * processor's (VMCB02's exit information), which has them when L0's
 * processor does. */
static void decode_assist(svm_vcpu_t *vcpu, nsvm_ctx_t *c, nsvm_exit_t *e,
                          bool hw)
{
    bool info = nsvm_decode_has_info1(e->code);
    bool bytes = nsvm_decode_wants_bytes(e->code, e->info1);
    uint8_t buf[15];
    unsigned n;

    if (!(nsvm_caps()->features & NSVM_F_DECODE) || (!info && !bytes) ||
        (hw && svm_get_state()->has_decode_assists))
        return;
    n = l2_fetch(vcpu, c, buf, sizeof(buf));
    if (bytes) {
        e->insn_len = (uint8_t)n;
        memcpy(e->insn, buf, n);
    }
    if (info) {
        nsvm_insn_ctx_t x;
        uint64_t v;

        l2_insn_ctx(vcpu, c->vmcb02, &x);
        static unsigned failures;               /* logged: the first 8 */

        if (nsvm_decode_info1(e->code, buf, n, &x, &v))
            e->info1 = v;
        else if (!g_vmexit_quiet && failures++ < 8)
            kprintf("SVM: nested decode assist: exit 0x%llx, %u bytes at "
                    "L2 RIP 0x%llx do not decode\n",
                    (unsigned long long)e->code, n,
                    (unsigned long long)x.rip);
    }
    c->stats.decoded++;
}

/* End a single step of L2's IRET: L2's DR6 back, and the TF L0 set
 * cleared if the IRET has not run (once it has, RFLAGS are L2's own). */
static void step_end(nsvm_ctx_t *c)
{
    vmcb_state_t *s = &c->vmcb02->state;

    if (!c->step)
        return;
    if (s->rip == c->step_rip)
        s->rflags &= ~(uint64_t)RFLAGS_TF;
    s->dr6 = c->step_dr6;
    c->step = false;
}

static void nsvm_vmexit(svm_vcpu_t *vcpu, nsvm_ctx_t *c, nsvm_exit_t *e,
                        bool hw)
{
    vmcb_t *v01 = c->vmcb01, *v02 = c->vmcb02;

    step_end(c);
    decode_assist(vcpu, c, e, hw);

    /* VMCB12 in L1 memory: everything L1 wrote stays, the exit fields and
     * L2's state are written. */
    if (l1_read(vcpu, c->vmcb12_pa, c->scratch, sizeof(vmcb_t))) {
        nsvm_vmexit_record(nsvm_caps(), c->scratch, v02, e, c->l2_svme);
        nsvm_vgif_exit(&c->vgif, &c->scratch->control);
        nsvm_vnmi_exit(&c->vnmi, v02->state.rip, &c->scratch->control);
        l1_write(vcpu, c->vmcb12_pa, c->scratch, sizeof(vmcb_t));
    }

    nsvm_load_host(&c->hsave, &v01->state, &v02->state);
    v01->control.vmcb_clean = 0;
    vcpu->vmcb = v01;
    vcpu->vmcb_pa = c->vmcb01_pa;
    c->in_l2 = false;
    c->gif = false;
    c->reinject = 0;
    c->stats.reflected++;
}

/* EXITINTINFO an exit in L2 interrupted, to deliver again at the next
 * entry. INTn, INT3 and INTO are not: RIP is still on the instruction,
 * which raises them again when it runs. */
static uint64_t to_reinject(uint64_t info)
{
    uint64_t type = info & SVM_EVTINJ_TYPE_MASK;
    unsigned vec = (unsigned)(info & SVM_EVTINJ_VEC_MASK);

    if (!(info & SVM_EVTINJ_VALID) || type == SVM_EVTINJ_TYPE_SOFT ||
        (type == SVM_EVTINJ_TYPE_EXCP && (vec == 3 || vec == 4)))
        return 0;
    return info;
}

static void exit_from_vmcb02(const vmcb_t *v02, nsvm_exit_t *e)
{
    e->code = v02->control.exit_code;
    e->info1 = v02->control.exit_info_1;
    e->info2 = v02->control.exit_info_2;
    e->int_info = v02->control.exit_int_info;
    e->nrip = v02->control.nrip;
    e->int_shadow = v02->control.interrupt_shadow != 0;
    e->insn_len = v02->control.num_bytes_fetched;
    if (e->insn_len > sizeof(e->insn))
        e->insn_len = sizeof(e->insn);
    memcpy(e->insn, v02->control.guest_inst_bytes, sizeof(e->insn));
}

bool nsvm_l1_interrupt(svm_vcpu_t *vcpu)
{
    nsvm_ctx_t *c = vcpu ? ctx_of(vcpu) : NULL;
    nsvm_exit_t e;

    if (!c || !c->in_l2 || !(c->v12->control.intercept_misc1 & SVM_INTERCEPT_INTR))
        return false;
    memset(&e, 0, sizeof(e));
    e.code = SVM_EXIT_INTR;
    /* An event VMCB02 was about to deliver is L1's to redeliver. */
    if (c->vmcb02->control.event_inj & SVM_EVTINJ_VALID)
        e.int_info = c->vmcb02->control.event_inj;
    else if (c->reinject & SVM_EVTINJ_VALID)
        e.int_info = c->reinject;
    c->vmcb02->control.event_inj = 0;
    e.int_shadow = c->vmcb02->control.interrupt_shadow != 0;
    nsvm_vmexit(vcpu, c, &e, false);
    return true;
}

/* ===========================================================================
 * SVM instructions in L1
 * ===========================================================================
 */

static uint64_t l1_rax_address(const vmcb_t *v)
{
    bool l64 = (v->state.efer & EFER_LMA) && (v->state.cs.attrib & SVM_SEG_ATTR_L);
    return l64 ? v->state.rax : (uint32_t)v->state.rax;
}

static void inject_gp0(svm_vcpu_t *vcpu)
{
    svm_inject_exception_ec(vcpu, 13, 0);
}

/* rAX of VMRUN/VMLOAD/VMSAVE: aligned, below MAXPHYADDR and in L1 RAM
 * (a VMCB in MMIO is not supported). */
static bool vmcb_operand(svm_vcpu_t *vcpu, uint64_t *pa)
{
    *pa = l1_rax_address(vcpu->vmcb);
    if (!nsvm_vmcb_pa_ok(nsvm_caps(), *pa) || !l1_ptr(vcpu, *pa, PAGE_SIZE)) {
        inject_gp0(vcpu);
        return false;
    }
    return true;
}

static void msrpm02_build(svm_vcpu_t *vcpu, nsvm_ctx_t *c)
{
    const vmcb_ctrl_t *k12 = &c->v12->control;

    memset(c->msrpm02, 0xFF, SVM_MSRPM_SIZE);
    for (unsigned i = 0; i < nsvm_passthrough_count; i++) {
        uint32_t msr = nsvm_passthrough_msrs[i];
        int64_t bit = nsvm_msrpm_bit(msr);
        if (bit < 0)
            continue;
        if (!nsvm_l1_msr_intercepted(k12, msr, false, l1_read, vcpu))
            c->msrpm02[bit / 8] &= (uint8_t)~(1u << (bit % 8));
        bit++;
        if (!nsvm_l1_msr_intercepted(k12, msr, true, l1_read, vcpu))
            c->msrpm02[bit / 8] &= (uint8_t)~(1u << (bit % 8));
    }
}

static void emulate_vmrun(svm_vcpu_t *vcpu, nsvm_ctx_t *c)
{
    vmcb_t *v01 = vcpu->vmcb;
    const nsvm_caps_t *caps = nsvm_caps();
    nsvm_l0_params_t p;
    uint64_t pa, next_rip;
    unsigned flush;
    int bad;

    if (!vmcb_operand(vcpu, &pa))
        return;
    next_rip = (svm_get_state()->has_nrip && v01->control.nrip) ?
               v01->control.nrip : v01->state.rip + 3;

    l1_read(vcpu, pa, c->v12, sizeof(vmcb_t));
    nsvm_hsave_save(&v01->state, next_rip, &c->hsave);
    bad = nsvm_check_vmcb12(caps, c->v12, (v01->state.efer & EFER_LMA) != 0);
    if (bad) {
        uint64_t f[4] = { SVM_EXIT_INVALID, 0, 0, 0 };
        /* exit_code, exit_info_1, exit_info_2, exit_int_info */
        l1_write(vcpu, pa + 0x70, f, sizeof(f));
        v01->state.rip = next_rip;
        c->stats.vmrun_invalid++;
        kprintf("SVM: nested VMRUN of VMCB12 0x%llx refused: %s\n",
                (unsigned long long)pa, nsvm_check_name(bad));
        return;
    }

    c->vmcb12_pa = pa;
    msrpm02_build(vcpu, c);
    flush = nsvm_flush_decision(&c->v12->control, &c->tlb);
    if (flush & NSVM_DROP_NPT02)
        npt02_drop(c);

    p.iopm_pa = svm_get_state()->iopm_pa;
    p.msrpm_pa = c->msrpm02_pa;
    p.asid = c->asid02;
    p.ncr3 = c->v12->control.np_enable ? npt02_root_pa(c) : v01->control.n_cr3;
    p.tlb_control = (flush & NSVM_FLUSH_TLB) ? flush_ctl() : SVM_TLB_CTRL_NONE;
    nsvm_build_vmcb02(caps, v01, c->v12, &p, c->vmcb02);
    nsvm_vgif_enter(caps, &c->v12->control, &c->vmcb02->control, &c->vgif);
    nsvm_vnmi_enter(caps, &c->v12->control, &c->vnmi);
    c->step = false;

    c->l2_svme = (c->v12->state.efer & EFER_SVME) != 0;
    c->in_l2 = true;
    c->gif = true;
    c->first_entry = true;
    c->reinject = 0;
    vcpu->vmcb = c->vmcb02;
    vcpu->vmcb_pa = c->vmcb02_pa;
    c->stats.vmruns++;
}

static void emulate_vmload_vmsave(svm_vcpu_t *vcpu, nsvm_ctx_t *c, bool load)
{
    vmcb_t *v01 = vcpu->vmcb;
    uint64_t pa;

    if (!vmcb_operand(vcpu, &pa))
        return;
    l1_read(vcpu, pa, c->scratch, sizeof(vmcb_t));
    if (load) {
        nsvm_vmload_state(&v01->state, &c->scratch->state,
                          gcp_host_caps()->la57 ? 57 : 48);
        c->stats.vmload++;
    } else {
        nsvm_vmload_state(&c->scratch->state, &v01->state, 0);
        l1_write(vcpu, pa + VMCB_STATE_OFFSET, &c->scratch->state,
                 sizeof(vmcb_state_t));
        c->stats.vmsave++;
    }
    vmexit_advance_rip(vcpu, 3);
}

/* SVM instructions L1 runs (it never runs them on the processor: every
 * one is intercepted in VMCB01). */
static bool l1_svm_insn(svm_vcpu_t *vcpu, nsvm_ctx_t *c, uint64_t code)
{
    vmcb_t *v = vcpu->vmcb;
    int pre;

    switch (code) {
    case SVM_EXIT_VMRUN:
    case SVM_EXIT_VMLOAD:
    case SVM_EXIT_VMSAVE:
    case SVM_EXIT_STGI:
    case SVM_EXIT_CLGI:
    case SVM_EXIT_INVLPGA:
        break;
    case SVM_EXIT_SKINIT:
        svm_inject_exception(vcpu, 6);          /* not offered */
        return true;
    default:
        return false;
    }

    pre = nsvm_insn_precheck(c->msrs.svme, v->state.cr0, v->state.rflags,
                             v->state.cpl);
    if (pre == NSVM_INSN_UD) {
        svm_inject_exception(vcpu, 6);
        return true;
    }
    if (pre == NSVM_INSN_GP) {
        inject_gp0(vcpu);
        return true;
    }

    switch (code) {
    case SVM_EXIT_VMRUN:
        emulate_vmrun(vcpu, c);
        break;
    case SVM_EXIT_VMLOAD:
        emulate_vmload_vmsave(vcpu, c, true);
        break;
    case SVM_EXIT_VMSAVE:
        emulate_vmload_vmsave(vcpu, c, false);
        break;
    case SVM_EXIT_STGI:
        c->gif = true;
        c->stats.stgi++;
        vmexit_advance_rip(vcpu, 3);
        break;
    case SVM_EXIT_CLGI:
        c->gif = false;
        c->stats.clgi++;
        vmexit_advance_rip(vcpu, 3);
        break;
    case SVM_EXIT_INVLPGA:
        /* rAX: the address, ECX: the ASID. Every L1 ASID runs on
         * VMCB02's, so the entry goes from that one. */
        svm_invlpga(l1_rax_address(v), c->asid02);
        c->stats.invlpga++;
        vmexit_advance_rip(vcpu, 3);
        break;
    }
    return true;
}

/* ===========================================================================
 * L2 exits
 * ===========================================================================
 */

/* #NPF in L2 with nested paging on in VMCB12. */
static bool l2_npf(svm_vcpu_t *vcpu, nsvm_ctx_t *c)
{
    vmcb_t *v02 = c->vmcb02;
    uint64_t info1 = v02->control.exit_info_1;
    uint64_t gpa2 = v02->control.exit_info_2;
    bool write = (info1 & SVM_NPF_RW) != 0;
    unsigned access = (write ? NSVM_ACC_WRITE : 0) |
                      ((info1 & SVM_NPF_ID) ? NSVM_ACC_FETCH : 0);
    nsvm_npt_walk_t w;
    uint8_t *host;
    uint64_t flags;
    int r;

    nsvm_npt_walk(l1_read, vcpu, c->v12->control.n_cr3, gpa2, access,
                  l1_nxe(c), nsvm_caps()->maxphyaddr, &w);
    if (w.status != NSVM_NPT_OK) {
        nsvm_exit_t e;
        exit_from_vmcb02(v02, &e);
        e.info1 = nsvm_npf_info1(info1, &w);
        e.nrip = 0;
        c->stats.npf_reflected++;
        nsvm_vmexit(vcpu, c, &e, true);
        return true;
    }
    nsvm_npt_set_ad(&w, write, l1_or64, vcpu);

    host = l1_ptr(vcpu, w.gpa1 & ~0xFFFULL, PAGE_SIZE);
    if (!host) {
        /* An L1 address outside L1 RAM: L0's MMIO, at that address. */
        v02->control.exit_info_2 = w.gpa1;
        return false;
    }

    flags = NPT_PRESENT | NPT_USER;
    if (w.write && (write || w.dirty))
        flags |= NPT_WRITABLE;              /* else: a write sets D first */
    if (!w.exec && gcp_host_caps()->nx)
        flags |= NPT_NO_EXECUTE;
    r = npt02_map(c, gpa2, (uint64_t)(uintptr_t)host, flags);
    if (r < 0) {
        npt02_drop(c);
        if (npt02_map(c, gpa2, (uint64_t)(uintptr_t)host, flags) < 0)
            return false;
        r = 1;
    }
    if (r > 0)
        v02->control.tlb_control = flush_ctl();
    c->stats.npt02_fills++;
    c->reinject = to_reinject(v02->control.exit_int_info);
    return true;
}

/* STGI/CLGI in L2 with virtual GIF on in VMCB12 (L1 does not intercept
 * them): the same #UD and #GP checks as in L1, on L2's state. */
static void l2_vgif_insn(svm_vcpu_t *vcpu, nsvm_ctx_t *c, bool stgi)
{
    vmcb_t *v02 = c->vmcb02;
    int pre = nsvm_insn_precheck(c->l2_svme, v02->state.cr0,
                                 v02->state.rflags, v02->state.cpl);

    if (pre == NSVM_INSN_UD) {
        svm_inject_exception(vcpu, 6);
        return;
    }
    if (pre == NSVM_INSN_GP) {
        inject_gp0(vcpu);
        return;
    }
    nsvm_vgif_set(&c->vgif, &v02->control, stgi);
    c->stats.vgif++;
    vmexit_advance_rip(vcpu, 3);
}

/* VMLOAD/VMSAVE in L2 with virtual VMLOAD/VMSAVE on in VMCB12 (L1 does
 * not intercept them): rAX is an L2 address, through NPT12. */
static void l2_virt_vmload_vmsave(svm_vcpu_t *vcpu, nsvm_ctx_t *c, bool load)
{
    vmcb_t *v02 = c->vmcb02;
    const nsvm_caps_t *caps = nsvm_caps();
    int pre = nsvm_insn_precheck(c->l2_svme, v02->state.cr0,
                                 v02->state.rflags, v02->state.cpl);
    uint64_t gpa2 = l1_rax_address(v02);
    nsvm_npt_walk_t w;

    if (pre == NSVM_INSN_UD) {
        svm_inject_exception(vcpu, 6);
        return;
    }
    if (pre == NSVM_INSN_GP || !nsvm_vmcb_pa_ok(caps, gpa2)) {
        inject_gp0(vcpu);
        return;
    }
    nsvm_npt_walk(l1_read, vcpu, c->v12->control.n_cr3, gpa2,
                  load ? 0 : NSVM_ACC_WRITE, l1_nxe(c), caps->maxphyaddr, &w);
    if (w.status != NSVM_NPT_OK) {
        /* The VMCB access faults in NPT12: #NPF to L1 at that address (a
         * final, user, read or write access). */
        nsvm_exit_t e;
        memset(&e, 0, sizeof(e));
        e.code = SVM_EXIT_NPF;
        e.info1 = nsvm_npf_info1(SVM_NPF_US | SVM_NPF_GPA_VALID |
                                 (load ? 0 : SVM_NPF_RW), &w);
        e.info2 = gpa2;
        e.int_shadow = v02->control.interrupt_shadow != 0;
        c->stats.npf_reflected++;
        nsvm_vmexit(vcpu, c, &e, false);
        return;
    }
    nsvm_npt_set_ad(&w, !load, l1_or64, vcpu);
    if (!l1_ptr(vcpu, w.gpa1, PAGE_SIZE)) {
        inject_gp0(vcpu);                   /* a VMCB in MMIO: unsupported */
        return;
    }
    l1_read(vcpu, w.gpa1, c->scratch, sizeof(vmcb_t));
    if (load) {
        nsvm_vmload_state(&v02->state, &c->scratch->state,
                          gcp_host_caps()->la57 ? 57 : 48);
        c->stats.vvmload++;
    } else {
        nsvm_vmload_state(&c->scratch->state, &v02->state, 0);
        l1_write(vcpu, w.gpa1 + VMCB_STATE_OFFSET, &c->scratch->state,
                 sizeof(vmcb_state_t));
        c->stats.vvmsave++;
    }
    vmexit_advance_rip(vcpu, 3);
}

bool nsvm_handle_exit(svm_vcpu_t *vcpu, vmexit_result_t *res)
{
    nsvm_ctx_t *c = vcpu ? ctx_of(vcpu) : NULL;
    vmcb_t *v02;
    uint64_t code;
    nsvm_exit_t e;
    int owner;

    if (!c)
        return false;
    *res = VMEXIT_CONTINUE;
    code = vcpu->vmcb->control.exit_code;

    if (!c->in_l2)
        return l1_svm_insn(vcpu, c, code);

    v02 = c->vmcb02;
    v02->control.tlb_control = SVM_TLB_CTRL_NONE;
    c->first_entry = false;

    if (code == SVM_EXIT_INVALID) {
        /* The processor refused VMCB02: L1 sees its VMRUN fail. */
        memset(&e, 0, sizeof(e));
        e.code = SVM_EXIT_INVALID;
        nsvm_vmexit(vcpu, c, &e, false);
        return true;
    }

    if (code == SVM_EXIT_EXCP_DB && c->step) {
        /* L0's single step of L2's IRET: the NMI waiting for it goes in
         * at the next entry. */
        step_end(c);
        return true;
    }

    owner = nsvm_exit_owner(&c->v12->control, code,
                            v02->control.exit_info_1, vcpu->rcx, l1_read, vcpu);
    if (!vcpu->linux_guest && !g_vmexit_quiet)
        kprintf("  [L2] exit 0x%llx info1 0x%llx info2 0x%llx intinfo 0x%llx "
                "RIP 0x%llx -> %s\n", (unsigned long long)code,
                (unsigned long long)v02->control.exit_info_1,
                (unsigned long long)v02->control.exit_info_2,
                (unsigned long long)v02->control.exit_int_info,
                (unsigned long long)v02->state.rip,
                owner == NSVM_EXIT_TO_L1 ? "L1" :
                owner == NSVM_EXIT_NPF ? "NPT12" : "L0");
    if (owner == NSVM_EXIT_NPF)
        return l2_npf(vcpu, c);
    if (owner == NSVM_EXIT_TO_L1) {
        exit_from_vmcb02(v02, &e);
        nsvm_vmexit(vcpu, c, &e, true);
        return true;
    }

    /* L0's. An event whose delivery the exit interrupted is delivered
     * again at the next entry. */
    c->reinject = to_reinject(v02->control.exit_int_info);
    switch (code) {
    case SVM_EXIT_IRET:
        /* Only L0's vNMI intercept (L1's goes to L1): the IRET runs at the
         * next entry, and ends V_NMI_MASK once L2 is past it. */
        nsvm_vnmi_iret(&c->vnmi, v02->state.rip);
        return true;
    case SVM_EXIT_VMLOAD:
    case SVM_EXIT_VMSAVE:
        if (nsvm_virt_vmload_on(nsvm_caps(), &c->v12->control)) {
            l2_virt_vmload_vmsave(vcpu, c, code == SVM_EXIT_VMLOAD);
            return true;
        }
        svm_inject_exception(vcpu, 6);
        return true;
    case SVM_EXIT_STGI:
    case SVM_EXIT_CLGI:
        if (c->vgif.on) {
            l2_vgif_insn(vcpu, c, code == SVM_EXIT_STGI);
            return true;
        }
        /* fall through */
    case SVM_EXIT_VMMCALL:                  /* not intercepted: #UD */
    case SVM_EXIT_SKINIT:
    case SVM_EXIT_INVLPGA:
        /* A third level is not emulated: L2's own SVM instructions that L1
         * does not intercept are #UD. */
        svm_inject_exception(vcpu, 6);
        return true;
    default:
        c->stats.l0_handled++;
        return false;
    }
}

/* ===========================================================================
 * Before each entry
 * ===========================================================================
 */

/* vNMI before an entry into L2: inject V_NMI, intercept the IRET that
 * ends V_NMI_MASK, single-step that IRET when another NMI waits. */
static void vnmi_prepare(nsvm_ctx_t *c)
{
    vmcb_ctrl_t *k = &c->vmcb02->control;
    vmcb_state_t *s = &c->vmcb02->state;
    uint32_t iret = (c->vmcb01->control.intercept_misc1 |
                     c->v12->control.intercept_misc1) & SVM_INTERCEPT_IRET;
    uint32_t db = (c->vmcb01->control.intercept_exceptions |
                   c->v12->control.intercept_exceptions) & (1u << 1);
    unsigned f;

    if (!c->vnmi.on)
        return;
    if (c->step && s->rip != c->step_rip)
        step_end(c);
    f = nsvm_vnmi_entry(&c->vnmi, s->rip,
                        (k->event_inj & SVM_EVTINJ_VALID) != 0,
                        k->interrupt_shadow != 0,
                        !c->vgif.on || c->vgif.gif);
    if (f & NSVM_VNMI_INJECT) {
        k->event_inj = SVM_EVTINJ_VALID | SVM_EVTINJ_TYPE_NMI | 2;
        c->stats.vnmi++;
    }
    if (f & NSVM_VNMI_ICPT_IRET)
        iret = SVM_INTERCEPT_IRET;
    /* (not when L2 single-steps itself: its own #DB comes first) */
    if ((f & NSVM_VNMI_STEP) && !c->step &&
        !(s->rflags & RFLAGS_TF)) {
        c->step = true;
        c->step_rip = s->rip;
        c->step_dr6 = s->dr6;
        s->rflags |= RFLAGS_TF;
        c->stats.vnmi_steps++;
    }
    if (c->step)
        db = 1u << 1;
    k->intercept_misc1 = (k->intercept_misc1 & ~SVM_INTERCEPT_IRET) | iret;
    k->intercept_exceptions = (k->intercept_exceptions & ~(1u << 1)) | db;
    k->vmcb_clean &= ~VMCB_CLEAN_INTERCEPTS;
}

void nsvm_prepare_entry(svm_vcpu_t *vcpu)
{
    nsvm_ctx_t *c = vcpu ? ctx_of(vcpu) : NULL;
    vmcb_t *v02;
    uint64_t ev;

    if (!c || !c->in_l2)
        return;
    v02 = c->vmcb02;

    /* The Linux guest's devices interrupt L1 (svm_handle_exit() injects
     * nothing while L2 runs): L1 gets #VMEXIT(INTR) when it intercepts
     * INTR, and takes the interrupt once it sets GIF again. */
    if (vcpu->linux_guest && !c->first_entry && vmexit_l1_irq_pending(vcpu) &&
        nsvm_l1_interrupt(vcpu))
        return;

    ev = v02->control.event_inj;

    /* An exception L0 raised in L2 (emulating an L2 instruction) that L1
     * intercepts is L1's #VMEXIT, not L2's exception. The first entry's
     * event is L1's own injection: intercepts do not apply to it. */
    if (!c->first_entry && (ev & SVM_EVTINJ_VALID) &&
        (ev & SVM_EVTINJ_TYPE_MASK) == SVM_EVTINJ_TYPE_EXCP) {
        unsigned vec = (unsigned)(ev & SVM_EVTINJ_VEC_MASK);
        if (vec < 32 && ((c->v12->control.intercept_exceptions >> vec) & 1)) {
            nsvm_exit_t e;
            memset(&e, 0, sizeof(e));
            e.code = SVM_EXIT_EXCP_BASE + vec;
            if (ev & SVM_EVTINJ_EV)
                e.info1 = ev >> SVM_EVTINJ_ERRORCODE_SHIFT;
            if (vec == 14)
                e.info2 = v02->state.cr2;
            e.int_shadow = v02->control.interrupt_shadow != 0;
            v02->control.event_inj = 0;
            vcpu->pending_event = false;
            nsvm_vmexit(vcpu, c, &e, false);
            return;
        }
    }
    if (!(ev & SVM_EVTINJ_VALID) && (c->reinject & SVM_EVTINJ_VALID)) {
        v02->control.event_inj = c->reinject;
        c->stats.reinjected++;
    }
    c->reinject = 0;
    vnmi_prepare(c);
}
