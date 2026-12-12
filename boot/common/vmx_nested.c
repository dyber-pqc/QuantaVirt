/* ===========================================================================
 * QuantaVirt Hypervisor - Nested Intel VMX: hardware glue
 * File: boot/common/vmx_nested.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Runs on the VMX path the hypervisor boots (boot/common/vmx_guest_test.c).
 * L1 is a guest hypervisor on VMCS01 (vcpu->vmcs_pa); its own VMCS, VMCS12,
 * lives in L1 memory and is cached here while current; L2 runs on VMCS02,
 * which this file builds from VMCS01 and VMCS12 on every emulated VMLAUNCH
 * or VMRESUME.
 *
 *   L1 executes a VMX instruction -> VM exit to L0 -> nvmx_handle_l1_exit()
 *       emulates it on VMCS12 (memory operands go through L1's paging and
 *       the guest RAM window, never raw pointers).
 *   L1 VMLAUNCH/VMRESUME -> checks (vmx_nested_core.c) -> VMCS02 built,
 *       made current; the run loop enters L2 with the launched flag
 *       nvmx_launched_flag() gives it.
 *   L2 exits -> nvmx_handle_l2_exit(): reflected to L1 (VMCS12 exit info
 *       and guest state synced, L1's host state loaded into VMCS01), or an
 *       EPT02 fill, or left to the normal handler on VMCS02.
 *
 * EPT02 maps 4 KiB pages composed from EPT12 (L1 memory) and EPT01, built
 * on EPT violations and dropped by INVEPT or a new EPTP12. VMCS02 uses its
 * own VPID, flushed when L1's VPID setting requires it and on INVVPID.
 *
 * Not emulated (documented in docs/architecture/virtualization.md): the
 * VM-entry/exit MSR-load/store areas of VMCS12, VMCS shadowing, the TRUE_*
 * capability MSRs, activity states other than active, L2 MMIO behind EPT12
 * (an EPT12 mapping to an L1 address that is not RAM), VMX instructions
 * whose memory operand is not in guest RAM, and L1 32-bit/PAE paging for
 * memory operands.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/vmx.h>
#include <boot/vmx_nested.h>
#include <boot/cpu.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/heap.h>
#include <boot/mm.h>
#include <boot/string.h>
#include <boot/guest_mem_window.h>
#include <boot/guest_pt_walk.h>
#include <boot/guest_cpu_policy.h>

#define NV_EPT02_PAGES      64          /* EPT02 tables before a reset */
#define NV_NO_VMCS          (~0ULL)
#define NV_ADDR_MASK        0x000FFFFFFFFFF000ULL
#define NV_RFLAGS_ARITH     0x8D5ULL    /* CF PF AF ZF SF OF */
#define NV_RFLAGS_CF        0x1ULL
#define NV_RFLAGS_ZF        0x40ULL
#define NV_CR0_PE           0x1ULL
#define NV_CR0_PG           0x80000000ULL
#define NV_CR4_VMXE         0x2000ULL
#define NV_EFER_LME         0x100ULL
#define NV_EFER_LMA         0x400ULL

typedef struct {
    nvmx_caps_t     caps;
    uint64_t        host_ept_cap;       /* L0's IA32_VMX_EPT_VPID_CAP */

    bool            vmxon;
    bool            in_l2;
    uint64_t        vmxon_ptr;
    uint64_t        current_ptr;        /* NV_NO_VMCS: none */
    nvmx_vmcs12_t  *v12;                /* cache of the current VMCS12 */

    vmx_region_t   *vmcs02;
    uint64_t        vmcs02_pa;
    bool            vmcs02_launched;
    uint64_t        vmcs02_owner;       /* VMCS12 the VMCS02 was used for */

    bool            vpid02_on;
    uint16_t        vpid02;
    uint16_t        last_vpid12;        /* 0: VPID off at the last entry */

    uint64_t       *ept02[NV_EPT02_PAGES];  /* [0] is the PML4 */
    unsigned        ept02_used;
    uint64_t        ept02_eptp12;       /* EPT12 root the EPT02 shadows */
    uint64_t        eptp01;

    uint32_t        l1_insn_len;        /* of the VMLAUNCH/VMRESUME */
    bool            launch_pending;     /* VMLAUNCH set LAUNCHED */
    bool            aborted;            /* VMX abort: the vCPU shuts down */

    /* VMX-preemption timer while L2 runs: one hardware timer serves L1's
     * (VMCS12) and L0's own (VMCS01) deadline; VMCS02 counts down the
     * nearer one and saves what is left on every exit. */
    bool            t_l1_on, t_l0_on;
    uint32_t        t_l1, t_l0;         /* ticks left */
    uint32_t        t_prog;             /* value VMCS02 was entered with */

    uint64_t        mmio_gpa1;          /* NVMX_RES_MMIO: L1 address */

    nvmx_stats_t    stats;
} nv_ctx_t;

static inline uint64_t nv_rd(uint64_t field)
{
    uint64_t v = 0;
    vmx_vmread(field, &v);
    return v;
}

static inline void nv_wr(uint64_t field, uint64_t value)
{
    vmx_vmwrite(field, value);
}

static nv_ctx_t *nv_ctx(const vmx_vcpu_t *vcpu)
{
    return vcpu ? (nv_ctx_t *)vcpu->nested : NULL;
}

/* ===========================================================================
 * Setup
 * ===========================================================================
 */

int nvmx_enable(vmx_vcpu_t *vcpu)
{
    const vmx_caps_t *hc = vmx_get_caps();
    const gcp_host_caps_t *gc = gcp_host_caps();

    if (!vcpu)
        return -1;
    if (vcpu->nested)
        return 0;
    /* VMCS02 always translates L2 through EPT (EPT02 or EPT01). */
    if (!hc->ept_supported || !hc->invept_supported) {
        kprintf("[NVMX] L0 has no EPT/INVEPT: nested VMX unavailable\n");
        return -1;
    }

    nv_ctx_t *c = (nv_ctx_t *)kzalloc(sizeof(*c));
    if (!c)
        return -1;
    c->v12 = (nvmx_vmcs12_t *)kzalloc(sizeof(nvmx_vmcs12_t));
    c->vmcs02 = (vmx_region_t *)page_alloc_zero();
    c->ept02[0] = (uint64_t *)page_alloc_zero();
    if (!c->v12 || !c->vmcs02 || !c->ept02[0]) {
        if (c->v12) kfree(c->v12);
        if (c->vmcs02) page_free(c->vmcs02);
        if (c->ept02[0]) page_free(c->ept02[0]);
        kfree(c);
        return -1;
    }
    c->ept02_used = 1;
    c->ept02_eptp12 = NV_NO_VMCS;
    c->vmcs02->revision_id = hc->vmcs_revision;
    c->vmcs02_pa = virt_to_phys(c->vmcs02);
    c->vmcs02_owner = NV_NO_VMCS;
    c->current_ptr = NV_NO_VMCS;
    c->host_ept_cap = hc->ept_vpid_cap;
    c->vpid02_on = hc->vpid_supported && hc->invvpid_supported;
    c->vpid02 = (uint16_t)(0x8000u | (vcpu->vpid & 0x7FFFu));

    nvmx_host_caps_t h;
    memset(&h, 0, sizeof(h));
    h.pin1 = hc->pin_based_ctls_1;
    h.proc1 = hc->proc_based_ctls_1;
    h.proc2_1 = hc->proc_based_ctls2_1;
    h.exit1 = hc->exit_ctls_1;
    h.entry1 = hc->entry_ctls_1;
    h.ept = true;
    h.vpid = c->vpid02_on;
    h.unrestricted_guest = hc->unrestricted_guest;
    h.misc = rdmsr(MSR_IA32_VMX_MISC);
    h.ept_cap = hc->ept_vpid_cap;
    h.cr0_fixed0 = hc->cr0_fixed0;
    h.cr0_fixed1 = hc->cr0_fixed1;
    h.cr4_fixed0 = hc->cr4_fixed0;
    h.cr4_fixed1 = hc->cr4_fixed1;
    h.cr4_guest_allowed = gc->cr4_supported;
    h.maxphyaddr = gc->maxphyaddr;
    h.linear_bits = gc->la57 ? 57 : 48;
    nvmx_caps_build(&h, &c->caps);

    vcpu->nested = c;
    kprintf("[NVMX] Nested VMX enabled for vCPU %u (VMCS12 revision 0x%x, "
            "VPID02 %s)\n", vcpu->vcpu_id, NVMX_VMCS12_REVISION,
            c->vpid02_on ? "on" : "off");
    /* What L0's processor lets L1 have (and what it does not). */
    kprintf("[NVMX] L1 gets: virtual NMIs %s, preemption timer %s, HLT state %s, "
            "EPT A/D %s, EPT execute-only %s (L0 pin1 0x%x proc2_1 0x%x "
            "EPT cap 0x%llx)\n",
            (c->caps.pin1 & VMX_PIN_VIRTUAL_NMIS) ? "yes" : "no",
            (c->caps.pin1 & VMX_PIN_PREEMPTION_TIMER) ? "yes" : "no",
            (c->caps.misc & (1ULL << 6)) ? "yes" : "no",
            (c->caps.ept_vpid_cap & NVMX_EPT_CAP_AD) ? "yes" : "no",
            (c->caps.ept_vpid_cap & NVMX_EPT_CAP_EXEC_ONLY) ? "yes" : "no",
            hc->pin_based_ctls_1, hc->proc_based_ctls2_1,
            (unsigned long long)hc->ept_vpid_cap);
    return 0;
}

void nvmx_free(vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c)
        return;
    vmx_vmclear(c->vmcs02_pa);
    page_free(c->vmcs02);
    for (unsigned i = 0; i < NV_EPT02_PAGES; i++)
        if (c->ept02[i])
            page_free(c->ept02[i]);
    kfree(c->v12);
    kfree(c);
    vcpu->nested = NULL;
}

bool nvmx_enabled(const vmx_vcpu_t *vcpu)
{
    return nv_ctx(vcpu) != NULL;
}

bool nvmx_in_l2(const vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);
    return c && c->in_l2;
}

bool *nvmx_launched_flag(vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);
    return (c && c->in_l2) ? &c->vmcs02_launched : &vcpu->launched;
}

void nvmx_get_stats(const vmx_vcpu_t *vcpu, nvmx_stats_t *out)
{
    nv_ctx_t *c = nv_ctx(vcpu);
    if (c)
        *out = c->stats;
    else
        memset(out, 0, sizeof(*out));
}

/* ===========================================================================
 * L1-visible CPUID, MSRs, CR0/CR4
 * ===========================================================================
 */

bool nvmx_cpuid_vmx(const vmx_vcpu_t *vcpu)
{
    return nv_ctx(vcpu) != NULL;
}

int nvmx_rdmsr(vmx_vcpu_t *vcpu, uint32_t msr, uint64_t *value)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c)
        return 0;
    if (msr == 0x3A) {                  /* IA32_FEATURE_CONTROL */
        *value = 0x5;                   /* locked, VMX outside SMX */
        return 1;
    }
    return nvmx_caps_rdmsr(&c->caps, msr, value);
}

uint64_t nvmx_cr4_allowed(const vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);
    /* L1 only: L2 is not offered VMX. */
    return (c && !c->in_l2) ? NV_CR4_VMXE : 0;
}

bool nvmx_cr_write_ok(const vmx_vcpu_t *vcpu, int cr, uint64_t value)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c || !c->vmxon || c->in_l2)
        return true;
    if (cr == 0)
        return (value & c->caps.cr0_fixed0) == c->caps.cr0_fixed0 &&
               (value & ~c->caps.cr0_fixed1) == 0;
    if (cr == 4)
        return (value & c->caps.cr4_fixed0) == c->caps.cr4_fixed0 &&
               (value & ~c->caps.cr4_fixed1) == 0;
    return true;
}

/* ===========================================================================
 * L1 state helpers (current VMCS = VMCS01)
 * ===========================================================================
 */

static uint64_t nv_l1_cr0(void)
{
    uint64_t m = nv_rd(VMCS_CR0_GUEST_HOST_MASK);
    return (nv_rd(VMCS_GUEST_CR0) & ~m) | (nv_rd(VMCS_CR0_READ_SHADOW) & m);
}

static uint64_t nv_l1_cr4(void)
{
    uint64_t m = nv_rd(VMCS_CR4_GUEST_HOST_MASK);
    return (nv_rd(VMCS_GUEST_CR4) & ~m) | (nv_rd(VMCS_CR4_READ_SHADOW) & m);
}

static bool nv_l1_ia32e(void)
{
    return (nv_rd(VMCS_ENTRY_CTLS) & VMX_ENTRY_IA32E_MODE) != 0;
}

static uint64_t nv_l1_efer(void)
{
    if (nv_rd(VMCS_ENTRY_CTLS) & VMX_ENTRY_LOAD_EFER)
        return nv_rd(VMCS_GUEST_EFER);
    return nv_l1_ia32e() ? (NV_EFER_LME | NV_EFER_LMA) : 0;
}

static bool nv_long64(void)
{
    return nv_l1_ia32e() &&
           (nv_rd(VMCS_GUEST_CS_ACCESS_RIGHTS) & (1u << 13));
}

static uint64_t nv_reg_get(vmx_vcpu_t *vcpu, unsigned idx)
{
    switch (idx & 15) {
    case 0:  return vcpu->rax;
    case 1:  return vcpu->rcx;
    case 2:  return vcpu->rdx;
    case 3:  return vcpu->rbx;
    case 4:  return nv_rd(VMCS_GUEST_RSP);
    case 5:  return vcpu->rbp;
    case 6:  return vcpu->rsi;
    case 7:  return vcpu->rdi;
    case 8:  return vcpu->r8;
    case 9:  return vcpu->r9;
    case 10: return vcpu->r10;
    case 11: return vcpu->r11;
    case 12: return vcpu->r12;
    case 13: return vcpu->r13;
    case 14: return vcpu->r14;
    default: return vcpu->r15;
    }
}

static void nv_reg_set(vmx_vcpu_t *vcpu, unsigned idx, uint64_t v)
{
    switch (idx & 15) {
    case 0:  vcpu->rax = v; break;
    case 1:  vcpu->rcx = v; break;
    case 2:  vcpu->rdx = v; break;
    case 3:  vcpu->rbx = v; break;
    case 4:  nv_wr(VMCS_GUEST_RSP, v); break;
    case 5:  vcpu->rbp = v; break;
    case 6:  vcpu->rsi = v; break;
    case 7:  vcpu->rdi = v; break;
    case 8:  vcpu->r8 = v; break;
    case 9:  vcpu->r9 = v; break;
    case 10: vcpu->r10 = v; break;
    case 11: vcpu->r11 = v; break;
    case 12: vcpu->r12 = v; break;
    case 13: vcpu->r13 = v; break;
    case 14: vcpu->r14 = v; break;
    default: vcpu->r15 = v; break;
    }
}

static void nv_inject(uint8_t vector, bool has_ec, uint32_t ec)
{
    uint32_t info = VMX_INTR_INFO_VALID | VMX_INTR_TYPE_HW_EXCEPTION | vector;

    if (has_ec && (nv_rd(VMCS_GUEST_CR0) & NV_CR0_PE)) {
        info |= VMX_INTR_INFO_ERROR_CODE_VALID;
        nv_wr(VMCS_ENTRY_EXCEPTION_ERRCODE, ec);
    }
    nv_wr(VMCS_ENTRY_INTR_INFO, info);
}

static void nv_skip(void)
{
    nv_wr(VMCS_GUEST_RIP, nv_rd(VMCS_GUEST_RIP) + nv_rd(VMCS_EXIT_INSTR_LEN));
    /* The instruction completed: STI / MOV SS blocking ends. */
    nv_wr(VMCS_GUEST_INTERRUPTIBILITY, nv_rd(VMCS_GUEST_INTERRUPTIBILITY) & ~3ULL);
}

/* VMsucceed / VMfailInvalid / VMfailValid(n) on L1's RFLAGS (VMCS01). */
static void nv_succeed(void)
{
    nv_wr(VMCS_GUEST_RFLAGS, nv_rd(VMCS_GUEST_RFLAGS) & ~NV_RFLAGS_ARITH);
}

static void nv_fail_invalid(void)
{
    nv_wr(VMCS_GUEST_RFLAGS,
          (nv_rd(VMCS_GUEST_RFLAGS) & ~NV_RFLAGS_ARITH) | NV_RFLAGS_CF);
}

static void nv_fail(nv_ctx_t *c, int err)
{
    if (c->current_ptr == NV_NO_VMCS) {
        nv_fail_invalid();
        return;
    }
    nv_wr(VMCS_GUEST_RFLAGS,
          (nv_rd(VMCS_GUEST_RFLAGS) & ~NV_RFLAGS_ARITH) | NV_RFLAGS_ZF);
    nvmx_set(c->v12, VMCS_VM_INSTR_ERROR, (uint64_t)err);
}

/* ===========================================================================
 * L1 memory
 * ===========================================================================
 */

static bool nv_l1_read(void *ctx, uint64_t gpa, void *dst, uint64_t len)
{
    return guest_ram_window_read(ctx, gpa, dst, len);
}

static bool nv_l1_write(uint64_t gpa, const void *src, uint64_t len)
{
    if (!guest_mem_window_valid(gpa, len))
        return false;
    memcpy(guest_mem_window_host(gpa), src, len);
    return true;
}

static bool nv_l1_write_fn(void *ctx, uint64_t gpa, const void *src, uint64_t len)
{
    (void)ctx;
    return nv_l1_write(gpa, src, len);
}

/* Atomic OR into a naturally aligned quadword of L1 memory (EPT12 A/D
 * flags: L1's other vCPUs may be editing the same table). */
static bool nv_l1_or64(void *ctx, uint64_t gpa, uint64_t bits)
{
    (void)ctx;
    if ((gpa & 7) || !guest_mem_window_valid(gpa, 8))
        return false;
    __atomic_fetch_or((uint64_t *)guest_mem_window_host(gpa), bits,
                      __ATOMIC_SEQ_CST);
    return true;
}

/* ===========================================================================
 * MSR accesses on behalf of L1 and L2 (the run loop's RDMSR/WRMSR
 * emulation, on the current VMCS)
 * ===========================================================================
 */

static nvmx_vcpu_msr_rd_fn nv_msr_rd;
static nvmx_vcpu_msr_wr_fn nv_msr_wr;

void nvmx_set_msr_ops(nvmx_vcpu_msr_rd_fn rd, nvmx_vcpu_msr_wr_fn wr)
{
    nv_msr_rd = rd;
    nv_msr_wr = wr;
}

static bool nv_msr_get(void *ctx, uint32_t msr, uint64_t *value)
{
    return nv_msr_rd && nv_msr_rd((vmx_vcpu_t *)ctx, msr, value);
}

static bool nv_msr_set(void *ctx, uint32_t msr, uint64_t value)
{
    return nv_msr_wr && nv_msr_wr((vmx_vcpu_t *)ctx, msr, value);
}

/* VMX abort (SDM 27.7): the indicator goes into the VMCS12 region and the
 * logical processor shuts down. */
static void nv_vmx_abort(nv_ctx_t *c, uint32_t indicator)
{
    kprintf("[NVMX] VMX abort %u: L1's vCPU shuts down\n", indicator);
    c->v12->abort = indicator;
    if (c->current_ptr != NV_NO_VMCS)
        nv_l1_write(c->current_ptr + 4, &indicator, 4);
    c->aborted = true;
}

/* L0's own EPT tables (EPT01), at host-physical addresses L0 built. */
static bool nv_l0_read(void *ctx, uint64_t hpa, void *dst, uint64_t len)
{
    (void)ctx;
    memcpy(dst, phys_to_virt(hpa), len);
    return true;
}

#define NV_MEM_OK       0
#define NV_MEM_FAULT    1   /* exception injected */

/* Read or write @len bytes at L1 linear address @la, page by page through
 * L1's paging. A translation failure injects #PF; memory that is not guest
 * RAM, or a paging mode the walker does not handle, injects #GP. */
static int nv_lin_access(uint64_t la, void *buf, unsigned len, bool write)
{
    int paging = guest_paging_mode(nv_l1_cr0(), nv_l1_cr4(), nv_l1_ia32e());
    guest_ram_t ram = { guest_ram_window_read, NULL };
    uint8_t *p = (uint8_t *)buf;

    if (paging == GUEST_PAGING_UNSUPPORTED) {
        kprintf("[NVMX] memory operand under 32-bit/PAE paging: not supported\n");
        nv_inject(13, true, 0);
        return NV_MEM_FAULT;
    }
    while (len) {
        unsigned chunk = (unsigned)(0x1000 - (la & 0xFFF));
        uint64_t gpa = la;
        if (chunk > len)
            chunk = len;
        if (paging == GUEST_PAGING_4LEVEL &&
            guest_walk_gva(&ram, nv_rd(VMCS_GUEST_CR3), la, &gpa) != 0) {
            __asm__ __volatile__("mov %0, %%cr2" :: "r"(la) : "memory");
            nv_inject(14, true, write ? 2u : 0u);
            return NV_MEM_FAULT;
        }
        if (!guest_mem_window_valid(gpa, chunk)) {
            kprintf("[NVMX] memory operand at GPA 0x%llx is not RAM\n",
                    (unsigned long long)gpa);
            nv_inject(13, true, 0);
            return NV_MEM_FAULT;
        }
        if (write)
            memcpy(guest_mem_window_host(gpa), p, chunk);
        else
            memcpy(p, guest_mem_window_host(gpa), chunk);
        la += chunk;
        p += chunk;
        len -= chunk;
    }
    return NV_MEM_OK;
}

/* Linear address of a VMX instruction's memory operand, from the
 * VM-exit instruction information and the displacement in the exit
 * qualification. Returns false (#GP injected) if it is not canonical. */
static bool nv_operand_la(vmx_vcpu_t *vcpu, uint32_t info, uint64_t disp,
                          uint64_t *la)
{
    unsigned scale = info & 3;
    unsigned asz = (info >> 7) & 7;             /* 0: 16, 1: 32, 2: 64 bit */
    unsigned seg = (info >> 15) & 7;
    bool long64 = nv_long64();
    uint64_t ea = disp;

    if (!(info & (1u << 27)))
        ea += nv_reg_get(vcpu, (info >> 23) & 15);
    if (!(info & (1u << 22)))
        ea += nv_reg_get(vcpu, (info >> 18) & 15) << scale;
    if (asz == 0)
        ea &= 0xFFFF;
    else if (asz == 1)
        ea &= 0xFFFFFFFFULL;
    if (!long64 || seg == 4 || seg == 5)        /* FS/GS keep their base */
        ea += nv_rd(VMCS_GUEST_ES_BASE + 2 * seg);
    if (!long64) {
        ea &= 0xFFFFFFFFULL;
    } else if (!gcp_is_canonical(ea)) {
        nv_inject(seg == 2 ? 12 : 13, true, 0); /* #SS for SS, else #GP */
        return false;
    }
    *la = ea;
    return true;
}

static int nv_read_operand(vmx_vcpu_t *vcpu, void *buf, unsigned len)
{
    uint64_t la;
    if (!nv_operand_la(vcpu, (uint32_t)nv_rd(VMCS_EXIT_INSTR_INFO),
                       vcpu->last_exit_qual, &la))
        return NV_MEM_FAULT;
    return nv_lin_access(la, buf, len, false);
}

static int nv_write_operand(vmx_vcpu_t *vcpu, const void *buf, unsigned len)
{
    uint64_t la;
    if (!nv_operand_la(vcpu, (uint32_t)nv_rd(VMCS_EXIT_INSTR_INFO),
                       vcpu->last_exit_qual, &la))
        return NV_MEM_FAULT;
    return nv_lin_access(la, (void *)buf, len, true);
}

/* ===========================================================================
 * VMCS12 cache
 * ===========================================================================
 */

static void nv_flush_current(nv_ctx_t *c)
{
    if (c->current_ptr != NV_NO_VMCS &&
        !nv_l1_write(c->current_ptr, c->v12, sizeof(*c->v12)))
        kprintf("[NVMX] VMCS12 at 0x%llx is no longer RAM\n",
                (unsigned long long)c->current_ptr);
}

/* ===========================================================================
 * EPT02
 * ===========================================================================
 */

static uint64_t nv_eptp02(nv_ctx_t *c)
{
    /* With EPT12 A/D on, EPT02 has them too, so the processor treats L2's
     * paging-structure accesses as writes (they then fault in EPT02 until
     * L0 has set the EPT12 dirty flag). */
    return virt_to_phys(c->ept02[0]) | VMX_EPTP_PAGE_WALK_4 | VMX_EPTP_MEM_TYPE_WB |
           (c->ept02_eptp12 & (1ULL << 6));
}

static void nv_invept02(nv_ctx_t *c)
{
    if (c->host_ept_cap & NVMX_EPT_CAP_INVEPT_SINGLE)
        vmx_invept(1, nv_eptp02(c));
    else
        vmx_invept(2, 0);
}

static void nv_ept02_reset(nv_ctx_t *c)
{
    for (unsigned i = 0; i < c->ept02_used; i++)
        memset(c->ept02[i], 0, PAGE_SIZE);
    c->ept02_used = 1;
    nv_invept02(c);
    c->stats.ept02_flushes++;
}

static uint64_t *nv_ept02_table(nv_ctx_t *c)
{
    if (c->ept02_used >= NV_EPT02_PAGES)
        return NULL;
    if (!c->ept02[c->ept02_used] &&
        !(c->ept02[c->ept02_used] = (uint64_t *)page_alloc_zero()))
        return NULL;
    return c->ept02[c->ept02_used++];
}

/* Map the 4 KiB L2 page @gpa2 to @hpa in EPT02. */
static bool nv_ept02_map(nv_ctx_t *c, uint64_t gpa2, uint64_t hpa,
                         uint8_t perms, uint8_t memtype)
{
    for (int attempt = 0; attempt < 2; attempt++) {
        uint64_t *t = c->ept02[0];
        bool full = false;

        for (int level = 4; level > 1 && !full; level--) {
            unsigned idx = (unsigned)(gpa2 >> (12 + 9 * (level - 1))) & 0x1FF;
            if (!(t[idx] & 7)) {
                uint64_t *n = nv_ept02_table(c);
                if (!n) {
                    full = true;
                    break;
                }
                t[idx] = virt_to_phys(n) | 7;
            }
            t = (uint64_t *)phys_to_virt(t[idx] & NV_ADDR_MASK);
        }
        if (full) {
            nv_ept02_reset(c);              /* out of tables: start over */
            continue;
        }
        unsigned idx = (unsigned)(gpa2 >> 12) & 0x1FF;
        bool was_present = (t[idx] & 7) != 0;
        t[idx] = (hpa & NV_ADDR_MASK) | ((uint64_t)memtype << 3) | (perms & 7);
        if (was_present)
            nv_invept02(c);
        c->stats.ept02_fills++;
        return true;
    }
    return false;
}

/* ===========================================================================
 * VM exit from L2 to L1
 * ===========================================================================
 */

/* VMCS02 guest state -> VMCS12 (current VMCS: VMCS02). */
static void nv_sync_02_to_12(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    nvmx_vmcs12_t *v = c->v12;
    uint32_t exit12 = (uint32_t)nvmx_get(v, VMCS_EXIT_CTLS);

    for (unsigned i = 0; i < nvmx_guest_copy_count; i++)
        nvmx_set(v, nvmx_guest_copy_fields[i], nv_rd(nvmx_guest_copy_fields[i]));

    /* VMCS02 owns every CR0/CR4 bit: L2's own value is the read shadow;
     * the bits L1 owns kept the value L1 gave them. */
    uint64_t m0 = nvmx_get(v, VMCS_CR0_GUEST_HOST_MASK);
    uint64_t m4 = nvmx_get(v, VMCS_CR4_GUEST_HOST_MASK);
    nvmx_set(v, VMCS_GUEST_CR0, (nvmx_get(v, VMCS_GUEST_CR0) & m0) |
                                (nv_rd(VMCS_CR0_READ_SHADOW) & ~m0));
    nvmx_set(v, VMCS_GUEST_CR4, (nvmx_get(v, VMCS_GUEST_CR4) & m4) |
                                (nv_rd(VMCS_CR4_READ_SHADOW) & ~m4));
    nvmx_set(v, VMCS_GUEST_CR3, nv_rd(VMCS_GUEST_CR3));
    /* DR7 and IA32_DEBUGCTL only with "save debug controls"; IA32_PAT
     * (the vCPU's virtual PAT) only with "save IA32_PAT". */
    if (exit12 & VMX_EXIT_SAVE_DEBUG_CTLS) {
        nvmx_set(v, VMCS_GUEST_DR7, nv_rd(VMCS_GUEST_DR7));
        nvmx_set(v, VMCS_GUEST_DEBUGCTL, nv_rd(VMCS_GUEST_DEBUGCTL));
    }
    if (exit12 & VMX_EXIT_SAVE_PAT)
        nvmx_set(v, VMCS_GUEST_PAT, vcpu->msr_pat);
    if (exit12 & VMX_EXIT_SAVE_PREEMPT_TIMER)
        nvmx_set(v, VMCS_PREEMPTION_TIMER, c->t_l1);
    /* The PDPTEs are saved only when L1 uses EPT. */
    if ((nvmx_get(v, VMCS_PROC_BASED_CTLS) & VMX_PROC_SECONDARY_CTLS) &&
        (nvmx_get(v, VMCS_PROC_BASED_CTLS2) & VMX_PROC2_EPT)) {
        nvmx_set(v, VMCS_GUEST_PDPTE0, nv_rd(VMCS_GUEST_PDPTE0));
        nvmx_set(v, VMCS_GUEST_PDPTE1, nv_rd(VMCS_GUEST_PDPTE1));
        nvmx_set(v, VMCS_GUEST_PDPTE2, nv_rd(VMCS_GUEST_PDPTE2));
        nvmx_set(v, VMCS_GUEST_PDPTE3, nv_rd(VMCS_GUEST_PDPTE3));
    }

    /* "IA-32e mode guest" follows the guest's EFER.LMA on exit. */
    uint64_t entry12 = nvmx_get(v, VMCS_ENTRY_CTLS) & ~(uint64_t)VMX_ENTRY_IA32E_MODE;
    entry12 |= nv_rd(VMCS_ENTRY_CTLS) & VMX_ENTRY_IA32E_MODE;
    nvmx_set(v, VMCS_ENTRY_CTLS, entry12);
    if (nvmx_get(v, VMCS_EXIT_CTLS) & VMX_EXIT_SAVE_EFER)
        nvmx_set(v, VMCS_GUEST_EFER, nv_rd(VMCS_GUEST_EFER));
}

static const uint32_t nv_seg_sel[8] = {
    VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_CS_SELECTOR, VMCS_GUEST_SS_SELECTOR,
    VMCS_GUEST_DS_SELECTOR, VMCS_GUEST_FS_SELECTOR, VMCS_GUEST_GS_SELECTOR,
    VMCS_GUEST_LDTR_SELECTOR, VMCS_GUEST_TR_SELECTOR,
};

/* Make VMCS01 current and load L1's state from the VMCS12 host-state
 * area, as a VM exit does. */
static void nv_exit_to_l1(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    const vmx_caps_t *hc = vmx_get_caps();
    nvmx_l1_state_t s;
    bool vpid12 = c->last_vpid12 != 0;

    vmx_vmptrld(vcpu->vmcs_pa);
    c->in_l2 = false;

    nvmx_load_host_state(c->v12, nv_l1_cr0(), nv_l1_efer(), &s);

    uint64_t fixed0 = hc->cr0_fixed0;
    if ((nv_rd(VMCS_PROC_BASED_CTLS) & VMX_PROC_SECONDARY_CTLS) &&
        (nv_rd(VMCS_PROC_BASED_CTLS2) & VMX_PROC2_UNRESTRICTED_GUEST))
        fixed0 &= ~(NV_CR0_PE | NV_CR0_PG);
    nv_wr(VMCS_GUEST_CR0, (s.cr0 | fixed0) & hc->cr0_fixed1);
    nv_wr(VMCS_CR0_READ_SHADOW, s.cr0);
    nv_wr(VMCS_GUEST_CR3, s.cr3);
    nv_wr(VMCS_GUEST_CR4, (s.cr4 | hc->cr4_fixed0) & hc->cr4_fixed1);
    nv_wr(VMCS_CR4_READ_SHADOW, s.cr4);

    uint64_t entry = nv_rd(VMCS_ENTRY_CTLS) & ~(uint64_t)VMX_ENTRY_IA32E_MODE;
    if (s.ia32e)
        entry |= VMX_ENTRY_IA32E_MODE;
    nv_wr(VMCS_ENTRY_CTLS, entry);
    if (entry & VMX_ENTRY_LOAD_EFER)
        nv_wr(VMCS_GUEST_EFER, s.efer);

    for (unsigned i = 0; i < 8; i++) {
        nv_wr(nv_seg_sel[i], s.seg[i].sel);
        nv_wr(VMCS_GUEST_ES_BASE + 2 * i, s.seg[i].base);
        nv_wr(VMCS_GUEST_ES_LIMIT + 2 * i, s.seg[i].limit);
        nv_wr(VMCS_GUEST_ES_ACCESS_RIGHTS + 2 * i, s.seg[i].ar);
    }
    nv_wr(VMCS_GUEST_GDTR_BASE, s.gdtr_base);
    nv_wr(VMCS_GUEST_GDTR_LIMIT, s.gdtr_limit);
    nv_wr(VMCS_GUEST_IDTR_BASE, s.idtr_base);
    nv_wr(VMCS_GUEST_IDTR_LIMIT, s.idtr_limit);
    nv_wr(VMCS_GUEST_RIP, s.rip);
    nv_wr(VMCS_GUEST_RSP, s.rsp);
    nv_wr(VMCS_GUEST_RFLAGS, s.rflags);
    nv_wr(VMCS_GUEST_DR7, s.dr7);
    nv_wr(VMCS_GUEST_DEBUGCTL, 0);
    /* IA32_PAT: VMCS12's host PAT with "load IA32_PAT", else it keeps
     * L2's value, as on hardware. */
    if (nvmx_get(c->v12, VMCS_EXIT_CTLS) & VMX_EXIT_LOAD_PAT)
        vcpu->msr_pat = nvmx_get(c->v12, VMCS_HOST_PAT);
    if (nv_rd(VMCS_ENTRY_CTLS) & VMX_ENTRY_LOAD_PAT)
        nv_wr(VMCS_GUEST_PAT, vcpu->msr_pat);
    nv_wr(VMCS_GUEST_SYSENTER_CS, s.sysenter_cs);
    nv_wr(VMCS_GUEST_SYSENTER_ESP, s.sysenter_esp);
    nv_wr(VMCS_GUEST_SYSENTER_EIP, s.sysenter_eip);
    nv_wr(VMCS_GUEST_INTERRUPTIBILITY, 0);
    nv_wr(VMCS_GUEST_ACTIVITY_STATE, 0);
    nv_wr(VMCS_GUEST_PENDING_DBG_EXCPS, 0);
    nv_wr(VMCS_ENTRY_INTR_INFO, 0);

    /* L0's own preemption-timer deadline continues where L2 left it. */
    if (c->t_l0_on)
        nv_wr(VMCS_PREEMPTION_TIMER, c->t_l0);
    c->t_l1_on = c->t_l0_on = false;

    /* With VPID off in VMCS12 a VM exit flushes L1's own translations. */
    if (!vpid12 && c->vpid02_on && vcpu->vpid)
        vmx_invvpid((c->host_ept_cap & NVMX_VPID_CAP_SINGLE) ? 1 : 2,
                    (uint16_t)vcpu->vpid, 0);

    /* VM-exit MSR-load area, into L1 (VMCS01 current). A failure is a VMX
     * abort (indicator 4). */
    uint32_t bad = nvmx_msr_load(nvmx_get(c->v12, VMCS_EXIT_MSR_LOAD_ADDR),
                                 nvmx_get(c->v12, VMCS_EXIT_MSR_LOAD_COUNT),
                                 nv_l1_read, NULL, nv_msr_set, vcpu);
    if (bad) {
        kprintf("[NVMX] VM-exit MSR-load entry %u failed\n", bad);
        nv_vmx_abort(c, 4);
    }
}

/* Reflect the current L2 exit (or a VM-entry failure) to L1. */
static void nv_reflect(vmx_vcpu_t *vcpu, nv_ctx_t *c, uint32_t full_reason,
                       uint64_t qual, uint64_t gpa)
{
    nvmx_exit_rec_t r;
    bool entry_failure = (full_reason & 0x80000000u) != 0;

    r.reason = full_reason;
    r.qual = qual;
    r.guest_linear = nv_rd(VMCS_GUEST_LINEAR_ADDR);
    r.guest_phys = gpa;
    r.intr_info = (uint32_t)nv_rd(VMCS_EXIT_INTR_INFO);
    r.intr_error = (uint32_t)nv_rd(VMCS_EXIT_INTR_ERROR_CODE);
    r.idt_info = (uint32_t)nv_rd(VMCS_IDT_VECTORING_INFO);
    r.idt_error = (uint32_t)nv_rd(VMCS_IDT_VECTORING_ERROR_CODE);
    r.instr_len = (uint32_t)nv_rd(VMCS_EXIT_INSTR_LEN);
    r.instr_info = (uint32_t)nv_rd(VMCS_EXIT_INSTR_INFO);

    if (entry_failure) {
        /* VMCS02 never ran: nothing to sync, and VMLAUNCH again. */
        vmx_vmclear(c->vmcs02_pa);
        c->vmcs02_launched = false;
        if (c->launch_pending)
            c->v12->launch_state = NVMX_LAUNCH_CLEAR;
    } else {
        nv_sync_02_to_12(vcpu, c);
        /* VM-exit MSR-store area: L2's MSRs, VMCS02 still current. A
         * failure is a VMX abort (indicator 1). */
        uint32_t bad = nvmx_msr_store(nvmx_get(c->v12, VMCS_EXIT_MSR_STORE_ADDR),
                                      nvmx_get(c->v12, VMCS_EXIT_MSR_STORE_COUNT),
                                      nv_l1_read, nv_l1_write_fn, NULL,
                                      nv_msr_get, vcpu);
        if (bad) {
            kprintf("[NVMX] VM-exit MSR-store entry %u failed\n", bad);
            nv_vmx_abort(c, 1);
            vmx_vmptrld(vcpu->vmcs_pa);
            c->in_l2 = false;
            return;
        }
    }
    c->launch_pending = false;
    nvmx_vmexit_record(c->v12, &r);
    c->stats.reflected++;
    nv_exit_to_l1(vcpu, c);
}

/* ===========================================================================
 * L1 VMLAUNCH / VMRESUME
 * ===========================================================================
 */

static const uint32_t nv_host_fields[] = {
    VMCS_HOST_CR0, VMCS_HOST_CR3, VMCS_HOST_CR4,
    VMCS_HOST_ES_SELECTOR, VMCS_HOST_CS_SELECTOR, VMCS_HOST_SS_SELECTOR,
    VMCS_HOST_DS_SELECTOR, VMCS_HOST_FS_SELECTOR, VMCS_HOST_GS_SELECTOR,
    VMCS_HOST_TR_SELECTOR, VMCS_HOST_FS_BASE, VMCS_HOST_GS_BASE,
    VMCS_HOST_TR_BASE, VMCS_HOST_GDTR_BASE, VMCS_HOST_IDTR_BASE,
    VMCS_HOST_SYSENTER_CS, VMCS_HOST_SYSENTER_ESP, VMCS_HOST_SYSENTER_EIP,
    VMCS_HOST_EFER, VMCS_HOST_PAT,
    VMCS_EXIT_MSR_STORE_ADDR, VMCS_EXIT_MSR_STORE_COUNT,
    VMCS_EXIT_MSR_LOAD_ADDR, VMCS_EXIT_MSR_LOAD_COUNT,
    VMCS_ENTRY_MSR_LOAD_ADDR, VMCS_ENTRY_MSR_LOAD_COUNT,
};
#define NV_HOST_FIELDS (sizeof(nv_host_fields) / sizeof(nv_host_fields[0]))

/* Build VMCS02 and make it current (current VMCS on entry: VMCS01). */
static void nv_enter_l2(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    const vmx_caps_t *hc = vmx_get_caps();
    nvmx_vmcs12_t *v = c->v12;
    nvmx_l0_ctls_t l0;
    nvmx_ctls02_t o;
    uint64_t host[NV_HOST_FIELDS];

    /* From VMCS01 */
    memset(&l0, 0, sizeof(l0));
    l0.pin = (uint32_t)nv_rd(VMCS_PIN_BASED_CTLS);
    l0.proc = (uint32_t)nv_rd(VMCS_PROC_BASED_CTLS);
    l0.proc2 = (l0.proc & VMX_PROC_SECONDARY_CTLS)
               ? (uint32_t)nv_rd(VMCS_PROC_BASED_CTLS2) : 0;
    l0.exit = (uint32_t)nv_rd(VMCS_EXIT_CTLS);
    l0.entry = (uint32_t)nv_rd(VMCS_ENTRY_CTLS);
    l0.exception_bitmap = (uint32_t)nv_rd(VMCS_EXCEPTION_BITMAP);
    l0.tsc_offset = nv_rd(VMCS_TSC_OFFSET);
    l0.pin0 = hc->pin_based_ctls_0;      l0.pin1 = hc->pin_based_ctls_1;
    l0.proc0 = hc->proc_based_ctls_0;    l0.proc1 = hc->proc_based_ctls_1;
    l0.proc2_0 = hc->proc_based_ctls2_0; l0.proc2_1 = hc->proc_based_ctls2_1;
    l0.exit0 = hc->exit_ctls_0;          l0.exit1 = hc->exit_ctls_1;
    l0.entry0 = hc->entry_ctls_0;        l0.entry1 = hc->entry_ctls_1;
    l0.vpid02 = c->vpid02_on;
    c->eptp01 = nv_rd(VMCS_EPTP);
    uint64_t efer01 = nv_l1_efer();
    uint64_t dr7_01 = nv_rd(VMCS_GUEST_DR7);
    uint32_t timer01 = (uint32_t)nv_rd(VMCS_PREEMPTION_TIMER);
    uint64_t debugctl01 = nv_rd(VMCS_GUEST_DEBUGCTL);
    uint32_t entry12 = (uint32_t)nvmx_get(v, VMCS_ENTRY_CTLS);
    uint64_t pdpte[4];
    if (!nvmx_guest_pdptes(&c->caps, v, nv_l1_read, NULL, pdpte))
        pdpte[0] = pdpte[1] = pdpte[2] = pdpte[3] = 0;  /* checked before */
    for (unsigned i = 0; i < NV_HOST_FIELDS; i++)
        host[i] = nv_rd(nv_host_fields[i]);

    nvmx_merge_controls(v, &l0, &o);

    /* Switch to VMCS02. Reuse its launched state only for the VMCS12 it
     * last ran. */
    if (c->vmcs02_owner != c->current_ptr) {
        vmx_vmclear(c->vmcs02_pa);
        c->vmcs02_launched = false;
        c->vmcs02_owner = c->current_ptr;
    }
    if (vmx_vmptrld(c->vmcs02_pa) != 0) {
        kprintf("[NVMX] VMPTRLD of VMCS02 failed\n");
        vmx_vmptrld(vcpu->vmcs_pa);
        return;
    }

    /* Controls */
    nv_wr(VMCS_PIN_BASED_CTLS, o.pin);
    nv_wr(VMCS_PROC_BASED_CTLS, o.proc);
    nv_wr(VMCS_PROC_BASED_CTLS2, o.proc2);
    /* VMCS02 always loads and saves DR7/DEBUGCTL: L0 applies VMCS12's
     * debug controls itself. */
    nv_wr(VMCS_EXIT_CTLS, o.exit | VMX_EXIT_SAVE_DEBUG_CTLS);
    nv_wr(VMCS_ENTRY_CTLS, o.entry | VMX_ENTRY_LOAD_DEBUG_CTLS);
    nv_wr(VMCS_EXCEPTION_BITMAP, o.exception_bitmap);
    nv_wr(VMCS_PAGE_FAULT_ERROR_MASK, o.pf_mask);
    nv_wr(VMCS_PAGE_FAULT_ERROR_MATCH, o.pf_match);
    nv_wr(VMCS_CR3_TARGET_COUNT, o.cr3_target_count);
    nv_wr(VMCS_CR3_TARGET_VALUE0, nvmx_get(v, VMCS_CR3_TARGET_VALUE0));
    nv_wr(VMCS_CR3_TARGET_VALUE1, nvmx_get(v, VMCS_CR3_TARGET_VALUE1));
    nv_wr(VMCS_CR3_TARGET_VALUE2, nvmx_get(v, VMCS_CR3_TARGET_VALUE2));
    nv_wr(VMCS_CR3_TARGET_VALUE3, nvmx_get(v, VMCS_CR3_TARGET_VALUE3));
    nv_wr(VMCS_CR0_GUEST_HOST_MASK, o.cr0_mask);
    nv_wr(VMCS_CR4_GUEST_HOST_MASK, o.cr4_mask);
    nv_wr(VMCS_CR0_READ_SHADOW, o.cr0_shadow);
    nv_wr(VMCS_CR4_READ_SHADOW, o.cr4_shadow);
    nv_wr(VMCS_TSC_OFFSET, o.tsc_offset);
    nv_wr(VMCS_VMCS_LINK_PTR, ~0ULL);
    nv_wr(VMCS_ENTRY_INTR_INFO, nvmx_get(v, VMCS_ENTRY_INTR_INFO));
    nv_wr(VMCS_ENTRY_EXCEPTION_ERRCODE, nvmx_get(v, VMCS_ENTRY_EXCEPTION_ERRCODE));
    nv_wr(VMCS_ENTRY_INSTR_LEN, nvmx_get(v, VMCS_ENTRY_INSTR_LEN));

    /* EPT: the shadow of EPT12, or EPT01 itself */
    if (o.use_ept12) {
        uint64_t root12 = nvmx_get(v, VMCS_EPTP) & (NV_ADDR_MASK | (1ULL << 6));
        if (root12 != c->ept02_eptp12) {
            nv_ept02_reset(c);
            c->ept02_eptp12 = root12;
        }
        nv_wr(VMCS_EPTP, nv_eptp02(c));
    } else {
        nv_wr(VMCS_EPTP, c->eptp01);
    }

    /* VPID: L2 has its own; its translations go when L1 would expect a
     * flush (VPID off in VMCS12, or a different VPID12). */
    if (c->vpid02_on) {
        uint16_t vpid12 = 0;
        if ((nvmx_get(v, VMCS_PROC_BASED_CTLS) & VMX_PROC_SECONDARY_CTLS) &&
            (nvmx_get(v, VMCS_PROC_BASED_CTLS2) & VMX_PROC2_VPID))
            vpid12 = (uint16_t)nvmx_get(v, VMCS_VPID);
        nv_wr(VMCS_VPID, c->vpid02);
        if (vpid12 == 0 || vpid12 != c->last_vpid12) {
            vmx_invvpid((c->host_ept_cap & NVMX_VPID_CAP_SINGLE) ? 1 : 2,
                        c->vpid02, 0);
            c->stats.invvpid++;
        }
        c->last_vpid12 = vpid12;
    }

    /* Host state: L0's, as in VMCS01 (HOST_RSP/RIP are written by the run
     * loop before each entry). */
    for (unsigned i = 0; i < NV_HOST_FIELDS; i++)
        nv_wr(nv_host_fields[i], host[i]);

    /* Guest state */
    for (unsigned i = 0; i < nvmx_guest_copy_count; i++)
        nv_wr(nvmx_guest_copy_fields[i], nvmx_get(v, nvmx_guest_copy_fields[i]));
    uint64_t fixed0 = hc->cr0_fixed0;
    if (o.proc2 & VMX_PROC2_UNRESTRICTED_GUEST)
        fixed0 &= ~(NV_CR0_PE | NV_CR0_PG);
    nv_wr(VMCS_GUEST_CR0, (nvmx_get(v, VMCS_GUEST_CR0) | fixed0) & hc->cr0_fixed1);
    nv_wr(VMCS_GUEST_CR3, nvmx_get(v, VMCS_GUEST_CR3));
    nv_wr(VMCS_GUEST_CR4, (nvmx_get(v, VMCS_GUEST_CR4) | hc->cr4_fixed0) &
                          hc->cr4_fixed1);
    /* Without "load debug controls" L2 starts with L1's DR7/DEBUGCTL. */
    if (entry12 & VMX_ENTRY_LOAD_DEBUG_CTLS) {
        nv_wr(VMCS_GUEST_DR7, nvmx_get(v, VMCS_GUEST_DR7));
        nv_wr(VMCS_GUEST_DEBUGCTL, nvmx_get(v, VMCS_GUEST_DEBUGCTL));
    } else {
        nv_wr(VMCS_GUEST_DR7, dr7_01);
        nv_wr(VMCS_GUEST_DEBUGCTL, debugctl01);
    }
    /* VMCS02 always uses EPT, so the processor takes L2's PAE PDPTEs from
     * these fields: VMCS12's with EPT12, else read from L1 memory at
     * CR3 as an entry without EPT does. */
    nv_wr(VMCS_GUEST_PDPTE0, pdpte[0]);
    nv_wr(VMCS_GUEST_PDPTE1, pdpte[1]);
    nv_wr(VMCS_GUEST_PDPTE2, pdpte[2]);
    nv_wr(VMCS_GUEST_PDPTE3, pdpte[3]);

    uint64_t efer02;
    if (nvmx_get(v, VMCS_ENTRY_CTLS) & VMX_ENTRY_LOAD_EFER)
        efer02 = nvmx_get(v, VMCS_GUEST_EFER);
    else
        efer02 = (efer01 & ~(NV_EFER_LME | NV_EFER_LMA)) |
                 ((o.entry & VMX_ENTRY_IA32E_MODE) ? (NV_EFER_LME | NV_EFER_LMA) : 0);
    if (o.entry & VMX_ENTRY_LOAD_EFER)
        nv_wr(VMCS_GUEST_EFER, efer02);
    /* IA32_PAT: the vCPU's virtual PAT becomes VMCS12's guest PAT with
     * "load IA32_PAT". */
    if (entry12 & VMX_ENTRY_LOAD_PAT)
        vcpu->msr_pat = nvmx_get(v, VMCS_GUEST_PAT);
    if (o.entry & VMX_ENTRY_LOAD_PAT)
        nv_wr(VMCS_GUEST_PAT, vcpu->msr_pat);

    /* VMX-preemption timer: L1's value (VMCS12) and L0's remaining one
     * (VMCS01) share the hardware timer; VMCS02 runs the nearer and saves
     * what is left on each exit. */
    c->t_l1_on = (nvmx_get(v, VMCS_PIN_BASED_CTLS) & VMX_PIN_PREEMPTION_TIMER) != 0;
    c->t_l1 = (uint32_t)nvmx_get(v, VMCS_PREEMPTION_TIMER);
    c->t_l0_on = (l0.pin & VMX_PIN_PREEMPTION_TIMER) != 0;
    c->t_l0 = timer01;
    if (c->t_l1_on || c->t_l0_on) {
        c->t_prog = !c->t_l0_on ? c->t_l1 : !c->t_l1_on ? c->t_l0 :
                    (c->t_l1 < c->t_l0 ? c->t_l1 : c->t_l0);
        nv_wr(VMCS_PIN_BASED_CTLS, nv_rd(VMCS_PIN_BASED_CTLS) | VMX_PIN_PREEMPTION_TIMER);
        nv_wr(VMCS_EXIT_CTLS, nv_rd(VMCS_EXIT_CTLS) | VMX_EXIT_SAVE_PREEMPT_TIMER);
        nv_wr(VMCS_PREEMPTION_TIMER, c->t_prog);
    }

    c->in_l2 = true;
    c->stats.l2_entries++;
}

static void nv_vmlaunch(vmx_vcpu_t *vcpu, nv_ctx_t *c, bool launch)
{
    nvmx_vmcs12_t *v = c->v12;
    int err;

    if (nv_rd(VMCS_GUEST_INTERRUPTIBILITY) & 2) {       /* MOV SS blocking */
        nv_fail(c, VMX_INSTR_ERROR_VMENTRY_EVENTS_BLOCKED);
        nv_skip();
        return;
    }
    if (c->current_ptr == NV_NO_VMCS) {
        nv_fail_invalid();
        nv_skip();
        return;
    }
    if (launch && v->launch_state != NVMX_LAUNCH_CLEAR) {
        nv_fail(c, VMX_INSTR_ERROR_VMLAUNCH_NONCLEAR);
        nv_skip();
        return;
    }
    if (!launch && v->launch_state != NVMX_LAUNCH_LAUNCHED) {
        nv_fail(c, VMX_INSTR_ERROR_VMRESUME_NONLAUNCHED);
        nv_skip();
        return;
    }
    if ((err = nvmx_check_controls(&c->caps, v, nv_l1_read, NULL)) != 0 ||
        (err = nvmx_check_host_state(&c->caps, v, nv_l1_ia32e())) != 0) {
        kprintf("[NVMX] %s: VMfailValid(%d)\n",
                launch ? "VMLAUNCH" : "VMRESUME", err);
        nv_fail(c, err);
        nv_skip();
        return;
    }

    int gs = nvmx_check_guest_state(&c->caps, v, nv_l1_read, NULL);
    if (gs != 0) {
        /* VM-entry failure: a VM exit to L1 with reason 33 | bit 31, the
         * guest state untouched. */
        nvmx_exit_rec_t r;
        kprintf("[NVMX] %s: invalid L2 guest state (%s) -> entry-failure exit\n",
                launch ? "VMLAUNCH" : "VMRESUME", nvmx_guest_check_name(gs));
        memset(&r, 0, sizeof(r));
        r.reason = VMX_EXIT_ENTRY_FAIL_GUEST | 0x80000000u;
        r.qual = nvmx_guest_check_qual(gs);
        nvmx_vmexit_record(v, &r);
        c->stats.reflected++;
        nv_exit_to_l1(vcpu, c);
        return;
    }

    c->launch_pending = launch && v->launch_state == NVMX_LAUNCH_CLEAR;
    if (launch)
        v->launch_state = NVMX_LAUNCH_LAUNCHED;
    c->l1_insn_len = (uint32_t)nv_rd(VMCS_EXIT_INSTR_LEN);
    nv_enter_l2(vcpu, c);
    if (!c->in_l2) {                    /* VMCS02 unusable */
        if (c->launch_pending)
            v->launch_state = NVMX_LAUNCH_CLEAR;
        c->launch_pending = false;
        nv_fail(c, VMX_INSTR_ERROR_VMENTRY_INVALID_CTL);
        nv_skip();
        return;
    }
    /* VM-entry MSR-load area, into L2 (VMCS02 current). A failure is a
     * VM-entry failure: exit reason 34 with bit 31, the qualification
     * the 1-based index of the entry. */
    uint32_t bad = nvmx_msr_load(nvmx_get(v, VMCS_ENTRY_MSR_LOAD_ADDR),
                                 nvmx_get(v, VMCS_ENTRY_MSR_LOAD_COUNT),
                                 nv_l1_read, NULL, nv_msr_set, vcpu);
    if (bad) {
        nvmx_exit_rec_t r;
        kprintf("[NVMX] %s: VM-entry MSR-load entry %u failed -> entry-failure exit\n",
                launch ? "VMLAUNCH" : "VMRESUME", bad);
        memset(&r, 0, sizeof(r));
        r.reason = VMX_EXIT_ENTRY_FAIL_MSR | 0x80000000u;
        r.qual = bad;
        vmx_vmclear(c->vmcs02_pa);
        c->vmcs02_launched = false;
        if (c->launch_pending)
            v->launch_state = NVMX_LAUNCH_CLEAR;
        c->launch_pending = false;
        nvmx_vmexit_record(v, &r);
        c->stats.reflected++;
        nv_exit_to_l1(vcpu, c);
        return;
    }
    if (c->stats.l2_entries <= 8)
        kprintf("[NVMX] %s -> L2 at RIP=0x%llx\n",
                launch ? "VMLAUNCH" : "VMRESUME",
                (unsigned long long)nvmx_get(v, VMCS_GUEST_RIP));
}

void nvmx_entry_failed(vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c || !c->in_l2)
        return;
    uint64_t err = nv_rd(VMCS_VM_INSTR_ERROR);
    kprintf("[NVMX] hardware entry to L2 failed: VM-instruction error %llu\n",
            (unsigned long long)err);
    vmx_vmclear(c->vmcs02_pa);
    c->vmcs02_launched = false;
    vmx_vmptrld(vcpu->vmcs_pa);
    c->in_l2 = false;
    if (c->launch_pending)
        c->v12->launch_state = NVMX_LAUNCH_CLEAR;
    c->launch_pending = false;
    /* VMCS02 is built from checked VMCS12 state, so this is L0's error:
     * L1 sees its VMLAUNCH/VMRESUME fail with the same number. */
    nv_fail(c, (int)err);
    nv_wr(VMCS_GUEST_RIP, nv_rd(VMCS_GUEST_RIP) + c->l1_insn_len);
}

/* ===========================================================================
 * L1 VMX instructions
 * ===========================================================================
 */

static bool nv_ptr_in_ram(uint64_t pa)
{
    return guest_mem_window_valid(pa, sizeof(nvmx_vmcs12_t));
}

static void nv_vmxon(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    uint64_t ptr;
    uint32_t rev;

    if (c->vmxon) {
        nv_fail(c, VMX_INSTR_ERROR_VMXON_ROOT);
        nv_skip();
        return;
    }
    if (!nvmx_vmxon_cr_ok(&c->caps, nv_l1_cr0(), nv_l1_cr4())) {
        nv_inject(13, true, 0);
        return;
    }
    if (nv_read_operand(vcpu, &ptr, 8) != NV_MEM_OK)
        return;
    if (!nvmx_vmcs_ptr_ok(&c->caps, ptr) || !nv_ptr_in_ram(ptr) ||
        !nv_l1_read(NULL, ptr, &rev, 4) || !nvmx_revision_ok(rev)) {
        nv_fail_invalid();
        nv_skip();
        return;
    }
    c->vmxon = true;
    c->vmxon_ptr = ptr;
    c->current_ptr = NV_NO_VMCS;
    kprintf("[NVMX] VMXON region 0x%llx\n", (unsigned long long)ptr);
    nv_succeed();
    nv_skip();
}

static void nv_vmxoff(nv_ctx_t *c)
{
    nv_flush_current(c);
    c->vmxon = false;
    c->current_ptr = NV_NO_VMCS;
    c->vmcs02_owner = NV_NO_VMCS;
    kprintf("[NVMX] VMXOFF\n");
    nv_succeed();
    nv_skip();
}

static void nv_vmclear(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    uint64_t ptr;

    if (nv_read_operand(vcpu, &ptr, 8) != NV_MEM_OK)
        return;
    if (!nvmx_vmcs_ptr_ok(&c->caps, ptr)) {
        nv_fail(c, VMX_INSTR_ERROR_VMCLEAR_INVALID_PA);
    } else if (ptr == c->vmxon_ptr) {
        nv_fail(c, VMX_INSTR_ERROR_VMCLEAR_VMXON);
    } else {
        uint32_t clear = NVMX_LAUNCH_CLEAR;
        if (ptr == c->current_ptr) {
            c->v12->launch_state = NVMX_LAUNCH_CLEAR;
            nv_flush_current(c);
            c->current_ptr = NV_NO_VMCS;
        } else {
            nv_l1_write(ptr + NVMX_VMCS12_LAUNCH_OFFSET, &clear, 4);
        }
        if (ptr == c->vmcs02_owner)
            c->vmcs02_owner = NV_NO_VMCS;
        nv_succeed();
    }
    nv_skip();
}

static void nv_vmptrld(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    uint64_t ptr;
    uint32_t rev = 0;

    if (nv_read_operand(vcpu, &ptr, 8) != NV_MEM_OK)
        return;
    if (!nvmx_vmcs_ptr_ok(&c->caps, ptr) || !nv_ptr_in_ram(ptr)) {
        nv_fail(c, VMX_INSTR_ERROR_VMPTRLD_INVALID_PA);
    } else if (ptr == c->vmxon_ptr) {
        nv_fail(c, VMX_INSTR_ERROR_VMPTRLD_VMXON);
    } else if (!nv_l1_read(NULL, ptr, &rev, 4) || !nvmx_revision_ok(rev)) {
        nv_fail(c, VMX_INSTR_ERROR_VMPTRLD_WRONG_REVISION);
    } else {
        if (ptr != c->current_ptr) {
            nv_flush_current(c);
            nv_l1_read(NULL, ptr, c->v12, sizeof(*c->v12));
            c->current_ptr = ptr;
        }
        nv_succeed();
    }
    nv_skip();
}

static void nv_vmptrst(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    uint64_t ptr = c->current_ptr;

    if (nv_write_operand(vcpu, &ptr, 8) != NV_MEM_OK)
        return;
    nv_succeed();
    nv_skip();
}

static void nv_vmread_vmwrite(vmx_vcpu_t *vcpu, nv_ctx_t *c, bool write)
{
    uint32_t info = (uint32_t)nv_rd(VMCS_EXIT_INSTR_INFO);
    bool long64 = nv_long64();
    unsigned opsz = long64 ? 8 : 4;
    uint64_t field = nv_reg_get(vcpu, (info >> 28) & 15);
    bool reg_form = (info & (1u << 10)) != 0;
    uint64_t value = 0;
    int err;

    if (!long64)
        field &= 0xFFFFFFFFULL;
    if (c->current_ptr == NV_NO_VMCS) {
        nv_fail_invalid();
        nv_skip();
        return;
    }

    if (write) {
        if (reg_form)
            value = nv_reg_get(vcpu, (info >> 3) & 15);
        else if (nv_read_operand(vcpu, &value, opsz) != NV_MEM_OK)
            return;
        if (!long64)
            value &= 0xFFFFFFFFULL;
        err = nvmx_vmwrite(c->v12, field, value);
    } else {
        err = nvmx_vmread(c->v12, field, &value);
        if (err == 0) {
            if (!long64)
                value &= 0xFFFFFFFFULL;
            if (reg_form)
                nv_reg_set(vcpu, (info >> 3) & 15, value);
            else if (nv_write_operand(vcpu, &value, opsz) != NV_MEM_OK)
                return;
        }
    }
    if (err)
        nv_fail(c, err);
    else
        nv_succeed();
    nv_skip();
}

static void nv_invept(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    uint32_t info = (uint32_t)nv_rd(VMCS_EXIT_INSTR_INFO);
    uint64_t type = nv_reg_get(vcpu, (info >> 28) & 15);
    uint64_t desc[2];
    int err;

    if (!(c->caps.proc2_1 & VMX_PROC2_EPT) ||
        !(c->caps.ept_vpid_cap & NVMX_EPT_CAP_INVEPT)) {
        nv_inject(6, false, 0);
        return;
    }
    if (!nv_long64())
        type &= 0xFFFFFFFFULL;
    if (nv_read_operand(vcpu, desc, sizeof(desc)) != NV_MEM_OK)
        return;
    if ((err = nvmx_invept_check(&c->caps, type, desc)) != 0) {
        nv_fail(c, err);
    } else {
        if (type == 2 || (desc[0] & NV_ADDR_MASK) == c->ept02_eptp12) {
            nv_ept02_reset(c);
            c->ept02_eptp12 = NV_NO_VMCS;
        }
        kprintf("[NVMX] INVEPT type %llu\n", (unsigned long long)type);
        nv_succeed();
    }
    nv_skip();
}

static void nv_invvpid(vmx_vcpu_t *vcpu, nv_ctx_t *c)
{
    uint32_t info = (uint32_t)nv_rd(VMCS_EXIT_INSTR_INFO);
    uint64_t type = nv_reg_get(vcpu, (info >> 28) & 15);
    uint64_t desc[2];
    int err;

    if (!(c->caps.proc2_1 & VMX_PROC2_VPID) ||
        !(c->caps.ept_vpid_cap & NVMX_VPID_CAP_INVVPID)) {
        nv_inject(6, false, 0);
        return;
    }
    if (!nv_long64())
        type &= 0xFFFFFFFFULL;
    if (nv_read_operand(vcpu, desc, sizeof(desc)) != NV_MEM_OK)
        return;
    if ((err = nvmx_invvpid_check(&c->caps, type, desc)) != 0) {
        nv_fail(c, err);
    } else {
        /* Every VPID12 shares VPID02: flush all of it. */
        if (c->vpid02_on)
            vmx_invvpid((c->host_ept_cap & NVMX_VPID_CAP_SINGLE) ? 1 : 2,
                        c->vpid02, 0);
        c->stats.invvpid++;
        kprintf("[NVMX] INVVPID type %llu\n", (unsigned long long)type);
        nv_succeed();
    }
    nv_skip();
}

int nvmx_handle_l1_exit(vmx_vcpu_t *vcpu, uint32_t reason)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c || c->in_l2)
        return NVMX_RES_NOT_MINE;
    if (reason == VMX_EXIT_VMCALL && !c->vmxon)
        return NVMX_RES_NOT_MINE;           /* an ordinary hypercall */

    c->stats.l1_vmx_exits++;

    nvmx_cpu_t s;
    s.vmxon = c->vmxon;
    s.cr0_pe = (nv_l1_cr0() & NV_CR0_PE) != 0;
    s.cr4_vmxe = (nv_l1_cr4() & NV_CR4_VMXE) != 0;
    s.rflags_vm = (nv_rd(VMCS_GUEST_RFLAGS) & (1ULL << 17)) != 0;
    s.efer_lma = nv_l1_ia32e();
    s.cs_l = (nv_rd(VMCS_GUEST_CS_ACCESS_RIGHTS) & (1u << 13)) != 0;
    s.cpl = (unsigned)((nv_rd(VMCS_GUEST_SS_ACCESS_RIGHTS) >> 5) & 3);

    switch (nvmx_insn_precheck(&s, reason)) {
    case NVMX_INSN_UD:
        nv_inject(6, false, 0);
        return NVMX_RES_CONTINUE;
    case NVMX_INSN_GP:
        nv_inject(13, true, 0);
        return NVMX_RES_CONTINUE;
    default:
        break;
    }

    switch (reason) {
    case VMX_EXIT_VMXON:    nv_vmxon(vcpu, c); break;
    case VMX_EXIT_VMXOFF:   nv_vmxoff(c); break;
    case VMX_EXIT_VMCLEAR:  nv_vmclear(vcpu, c); break;
    case VMX_EXIT_VMPTRLD:  nv_vmptrld(vcpu, c); break;
    case VMX_EXIT_VMPTRST:  nv_vmptrst(vcpu, c); break;
    case VMX_EXIT_VMREAD:   nv_vmread_vmwrite(vcpu, c, false); break;
    case VMX_EXIT_VMWRITE:  nv_vmread_vmwrite(vcpu, c, true); break;
    case VMX_EXIT_VMLAUNCH: nv_vmlaunch(vcpu, c, true); break;
    case VMX_EXIT_VMRESUME: nv_vmlaunch(vcpu, c, false); break;
    case VMX_EXIT_INVEPT:   nv_invept(vcpu, c); break;
    case VMX_EXIT_INVVPID:  nv_invvpid(vcpu, c); break;
    case VMX_EXIT_VMCALL:
        /* VMCALL in VMX root operation (no dual-monitor treatment) */
        nv_fail(c, VMX_INSTR_ERROR_VMCALL_ROOT);
        nv_skip();
        break;
    default:
        return NVMX_RES_NOT_MINE;
    }
    if (c->aborted)
        return NVMX_RES_ERROR;
    return NVMX_RES_CONTINUE;
}

/* ===========================================================================
 * L2 exits
 * ===========================================================================
 */

/* An EPT violation with EPT12 in use: fill EPT02, or reflect. */
static int nv_ept02_fault(vmx_vcpu_t *vcpu, nv_ctx_t *c, uint32_t full_reason,
                          uint64_t qual)
{
    uint64_t gpa2 = nv_rd(VMCS_GUEST_PHYS_ADDR);
    unsigned access = (unsigned)(qual & 7);
    nvmx_ept_comp_t r;

    if (access == 0)
        access = 1;
    nvmx_ept_compose(nv_l1_read, NULL, nvmx_get(c->v12, VMCS_EPTP),
                     c->caps.ept_vpid_cap, nv_l0_read, NULL, c->eptp01,
                     c->host_ept_cap, c->caps.maxphyaddr, gpa2, access, &r);
    switch (r.status) {
    case NVMX_EPT_OK: {
        uint8_t perms = r.perms;
        /* EPT12 A/D: L2 writes the page through EPT02 only once its EPT12
         * dirty flag is set. */
        if (!nvmx_ept_set_ad(nv_l1_read, nv_l1_or64, NULL,
                             nvmx_get(c->v12, VMCS_EPTP), gpa2,
                             c->caps.maxphyaddr, access))
            perms &= (uint8_t)~2u;
        if (!nv_ept02_map(c, gpa2, r.hpa, perms, r.memtype))
            return NVMX_RES_ERROR;
        return NVMX_RES_CONTINUE;
    }
    case NVMX_EPT_VIOLATION:
        if (c->stats.reflected < 32)
            kprintf("[NVMX] L2 EPT violation at GPA 0x%llx -> L1\n",
                    (unsigned long long)gpa2);
        nv_reflect(vcpu, c, full_reason,
                   nvmx_ept_violation_qual(qual, r.perms12), gpa2);
        return NVMX_RES_CONTINUE;
    case NVMX_EPT_MISCONFIG:
        kprintf("[NVMX] L2 EPT misconfiguration at GPA 0x%llx -> L1\n",
                (unsigned long long)gpa2);
        nv_reflect(vcpu, c, VMX_EXIT_EPT_MISCONFIG, 0, gpa2);
        return NVMX_RES_CONTINUE;
    default:
        /* EPT12 maps the page to an L1 address L0 does not back with RAM:
         * L0's MMIO (a device model behind L1's mapping). Not cached in
         * EPT02, so every access exits and is emulated. */
        c->mmio_gpa1 = r.gpa1;
        c->stats.l2_mmio++;
        return NVMX_RES_MMIO;
    }
}

uint64_t nvmx_l2_mmio_gpa(const vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);
    return c ? c->mmio_gpa1 : 0;
}

bool nvmx_l2_ram_read(void *ctx, uint64_t gpa2, void *dst, uint64_t len)
{
    nv_ctx_t *c = nv_ctx((const vmx_vcpu_t *)ctx);
    uint8_t *d = dst;

    if (!c || !c->in_l2)
        return false;
    uint64_t ctl2 = nvmx_get(c->v12, VMCS_PROC_BASED_CTLS2);
    bool ept12 = (nvmx_get(c->v12, VMCS_PROC_BASED_CTLS) &
                  VMX_PROC_SECONDARY_CTLS) && (ctl2 & VMX_PROC2_EPT);
    while (len) {
        uint64_t n = 0x1000 - (gpa2 & 0xFFF);
        if (n > len)
            n = len;
        uint64_t gpa1 = gpa2;
        if (ept12) {
            nvmx_ept_walk_t w;
            nvmx_ept_walk(nv_l1_read, NULL, nvmx_get(c->v12, VMCS_EPTP), gpa2,
                          c->caps.maxphyaddr, c->caps.ept_vpid_cap, &w);
            if (w.status != NVMX_EPT_OK || !(w.perms & 5))
                return false;
            gpa1 = w.pa;
        }
        if (!nv_l1_read(NULL, gpa1, d, n))
            return false;
        d += n;
        gpa2 += n;
        len -= n;
    }
    return true;
}

void nvmx_prepare_entry(vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c || !c->in_l2 || !(c->t_l1_on || c->t_l0_on))
        return;
    /* L0's handler re-armed its expired deadline in VMCS02's field. */
    if (c->t_l0_on && c->t_l0 == 0)
        c->t_l0 = (uint32_t)nv_rd(VMCS_PREEMPTION_TIMER);
    c->t_prog = !c->t_l0_on ? c->t_l1 : !c->t_l1_on ? c->t_l0 :
                (c->t_l1 < c->t_l0 ? c->t_l1 : c->t_l0);
    nv_wr(VMCS_PREEMPTION_TIMER, c->t_prog);
}

int nvmx_handle_l2_exit(vmx_vcpu_t *vcpu)
{
    nv_ctx_t *c = nv_ctx(vcpu);

    if (!c || !c->in_l2)
        return NVMX_RES_NOT_MINE;
    c->stats.l2_exits++;

    uint32_t full = vcpu->last_exit_reason;

    /* Preemption timer: charge what L2 ran to both deadlines. */
    if (c->t_l1_on || c->t_l0_on) {
        uint32_t left = (full & 0x80000000u) ? c->t_prog
                                             : (uint32_t)nv_rd(VMCS_PREEMPTION_TIMER);
        uint32_t used = c->t_prog > left ? c->t_prog - left : 0;
        c->t_l1 = c->t_l1 > used ? c->t_l1 - used : 0;
        c->t_l0 = c->t_l0 > used ? c->t_l0 - used : 0;
        c->t_prog = left;
    }
    if (full == VMX_EXIT_PREEMPTION_TIMER) {
        if (c->t_l1_on && c->t_l1 == 0) {
            c->t_l1_on = false;
            if (c->stats.reflected < 32)
                kprintf("[NVMX] L2 VMX-preemption timer expired -> L1\n");
            nv_reflect(vcpu, c, full, 0, 0);
            return c->aborted ? NVMX_RES_ERROR : NVMX_RES_CONTINUE;
        }
        if (!(c->t_l0_on && c->t_l0 == 0))
            return NVMX_RES_CONTINUE;           /* reprogrammed on entry */
        /* L0's own deadline: its handler re-arms the timer (VMCS02's
         * field), nvmx_prepare_entry() takes it from there. */
        return NVMX_RES_NOT_MINE;
    }
    nvmx_exit_t e;
    memset(&e, 0, sizeof(e));
    e.reason = full & 0xFFFF;
    e.entry_failure = (full & 0x80000000u) != 0;
    e.qual = vcpu->last_exit_qual;
    e.intr_info = (uint32_t)nv_rd(VMCS_EXIT_INTR_INFO);
    e.intr_error = (uint32_t)nv_rd(VMCS_EXIT_INTR_ERROR_CODE);
    if (e.reason == VMX_EXIT_CR_ACCESS && ((e.qual >> 4) & 3) == 0)
        e.cr_src = nv_reg_get(vcpu, (unsigned)(e.qual >> 8) & 15);
    if (e.reason == VMX_EXIT_RDMSR || e.reason == VMX_EXIT_WRMSR)
        e.msr = (uint32_t)vcpu->rcx;
    /* L2 ran: a later entry failure no longer undoes VMLAUNCH. */
    if (!e.entry_failure)
        c->launch_pending = false;

    switch (nvmx_exit_owner(c->v12, &e, nv_l1_read, NULL)) {
    case NVMX_EXIT_EPT: {
        int r = nv_ept02_fault(vcpu, c, full, e.qual);
        return c->aborted ? NVMX_RES_ERROR : r;
    }
    case NVMX_EXIT_TO_L1:
        if (c->stats.reflected < 32)
            kprintf("[NVMX] L2 exit %u%s -> L1\n", e.reason,
                    e.entry_failure ? " (entry failure)" : "");
        nv_reflect(vcpu, c, full, e.qual, nv_rd(VMCS_GUEST_PHYS_ADDR));
        return c->aborted ? NVMX_RES_ERROR : NVMX_RES_CONTINUE;
    default:
        break;
    }

    /* L0 handles it on VMCS02 and resumes L2. An event that was being
     * delivered when the exit happened is delivered again. */
    uint32_t idt = (uint32_t)nv_rd(VMCS_IDT_VECTORING_INFO);
    if (idt & VMX_INTR_INFO_VALID) {
        nv_wr(VMCS_ENTRY_INTR_INFO, idt & ~(1u << 12));
        nv_wr(VMCS_ENTRY_EXCEPTION_ERRCODE, nv_rd(VMCS_IDT_VECTORING_ERROR_CODE));
        nv_wr(VMCS_ENTRY_INSTR_LEN, nv_rd(VMCS_EXIT_INSTR_LEN));
    }

    /* An exception only L1's #PF mask/match made exit and that L0 does not
     * intercept for itself: deliver it to L2. */
    if (e.reason == VMX_EXIT_EXCEPTION_NMI &&
        ((e.intr_info >> 8) & 7) == 3) {
        nv_wr(VMCS_ENTRY_INTR_INFO, e.intr_info & ~(1u << 12));
        nv_wr(VMCS_ENTRY_EXCEPTION_ERRCODE, e.intr_error);
        return NVMX_RES_CONTINUE;
    }
    return NVMX_RES_NOT_MINE;
}
