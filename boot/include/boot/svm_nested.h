/* ===========================================================================
 * QuantaVirt Hypervisor - Nested AMD SVM
 * File: boot/include/boot/svm_nested.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * An SVM guest (L1) may run its own guests (L2) with SVM: AMD APM vol. 2,
 * chapter 15. Two parts, like nested VMX (boot/vmx_nested.h):
 *
 *   boot/common/svm_nested_core.c  pure functions of their arguments (no
 *       VMRUN, no guest memory except through the read callbacks given):
 *       the features offered to L1, the VMRUN checks on VMCB12, the VMCB02
 *       build, the L2-exit routing decision (I/O and MSR permission maps
 *       read from L1 memory), the #VMEXIT write-back into VMCB12, the L1
 *       host-state load, VMLOAD/VMSAVE, the nested page table walk (NPT12)
 *       and the flush decision. tests/unit/test_svm_nested.c compiles it on
 *       the host.
 *   boot/common/svm_nested.c       hardware glue on the booted SVM path
 *       (svm.c, vmexit.c): per-vCPU state, VMCB02, the shadow NPT02.
 *
 * Names are prefixed nsvm_: the kernel links with --allow-multiple-
 * definition, so a clash would be silent.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_SVM_NESTED_H
#define QUANTAVIRT_BOOT_SVM_NESTED_H

#include <stdint.h>
#include <stdbool.h>
#include <boot/svm.h>

/* ===========================================================================
 * Features offered to L1 (CPUID 8000_000Ah EDX)
 * ===========================================================================
 */
#define NSVM_F_NP           (1u << 0)   /* nested paging */
#define NSVM_F_LBRV         (1u << 1)
#define NSVM_F_SVML         (1u << 2)
#define NSVM_F_NRIPS        (1u << 3)   /* next RIP save */
#define NSVM_F_TSCRATE      (1u << 4)
#define NSVM_F_VMCBCLEAN    (1u << 5)
#define NSVM_F_FLUSHBYASID  (1u << 6)
#define NSVM_F_DECODE       (1u << 7)   /* decode assists */
#define NSVM_F_PAUSEFILTER  (1u << 10)
#define NSVM_F_PFTHRESHOLD  (1u << 12)
#define NSVM_F_AVIC         (1u << 13)
#define NSVM_F_VMSAVE_VIRT  (1u << 15)
#define NSVM_F_VGIF         (1u << 16)
#define NSVM_F_GMET         (1u << 17)
#define NSVM_F_VNMI         (1u << 25)

/* What L0 runs on. */
typedef struct {
    uint8_t  revision;          /* CPUID 8000_000Ah EAX[7:0] */
    uint32_t nasid;             /* CPUID 8000_000Ah EBX */
    uint32_t features;          /* CPUID 8000_000Ah EDX */
    uint8_t  maxphyaddr;
    bool     nx;                /* EFER.NXE available */
    uint64_t cr4_allowed;       /* CR4 bits a guest may set */
} nsvm_host_caps_t;

/* What L1 is told. */
typedef struct {
    uint8_t  revision;
    uint32_t nasid;
    uint32_t features;          /* NSVM_F_* offered */
    uint8_t  maxphyaddr;
    bool     nx;
    uint64_t cr4_allowed;
    bool     hw_flush_asid;     /* L0 may use TLB_CONTROL 3 on VMCB02 */
} nsvm_caps_t;

void nsvm_caps_build(const nsvm_host_caps_t *h, nsvm_caps_t *c);

/* CPUID as L1 (and L2, unless L1 intercepts CPUID) sees it: SVM in
 * 8000_0001h ECX[2], SKINIT (ECX[12]) never, leaf 8000_000Ah from @c. With
 * @c NULL (nested SVM off) SVM is hidden and leaf 8000_000Ah reads 0. */
void nsvm_cpuid_adjust(const nsvm_caps_t *c, uint32_t leaf, uint32_t *eax,
                       uint32_t *ebx, uint32_t *ecx, uint32_t *edx);

/* ===========================================================================
 * SVM instructions in L1
 * ===========================================================================
 */
#define NSVM_INSN_OK    0
#define NSVM_INSN_UD    1       /* #UD */
#define NSVM_INSN_GP    2       /* #GP(0) */

/* VMRUN, VMLOAD, VMSAVE, STGI, CLGI, INVLPGA: #UD with EFER.SVME clear or
 * outside protected mode (real and virtual-8086 mode), then #GP(0) at
 * CPL > 0. @svme is the guest-visible EFER.SVME. */
int nsvm_insn_precheck(bool svme, uint64_t cr0, uint64_t rflags, unsigned cpl);

/* rAX of VMRUN/VMLOAD/VMSAVE: 4 KiB aligned, below MAXPHYADDR (#GP). */
bool nsvm_vmcb_pa_ok(const nsvm_caps_t *c, uint64_t pa);

/* ===========================================================================
 * SVM MSRs (EFER.SVME, VM_CR, VM_HSAVE_PA)
 * ===========================================================================
 */
#define NSVM_MSR_VM_CR          0xC0010114u
#define NSVM_MSR_VM_HSAVE_PA    0xC0010117u

#define NSVM_VM_CR_DPD          (1ULL << 0)
#define NSVM_VM_CR_R_INIT       (1ULL << 1)
#define NSVM_VM_CR_DIS_A20M     (1ULL << 2)
#define NSVM_VM_CR_LOCK         (1ULL << 3)
#define NSVM_VM_CR_SVMDIS       (1ULL << 4)
#define NSVM_VM_CR_VALID        0x1FULL

typedef struct {
    uint64_t vm_cr;
    uint64_t hsave_pa;
    bool     svme;              /* L1's EFER.SVME */
} nsvm_msrs_t;

#define NSVM_MSR_NOT_MINE   0
#define NSVM_MSR_OK         1
#define NSVM_MSR_GP         2

int nsvm_rdmsr(const nsvm_msrs_t *m, uint32_t msr, uint64_t *value);
int nsvm_wrmsr(const nsvm_caps_t *c, nsvm_msrs_t *m, uint32_t msr,
               uint64_t value);
/* WRMSR EFER that sets SVME is #GP while VM_CR.SVMDIS is set. */
bool nsvm_svme_write_ok(const nsvm_msrs_t *m, bool new_svme);

/* ===========================================================================
 * VMRUN checks on VMCB12 (APM 15.5.1, 15.20)
 * ===========================================================================
 * 0 when VMCB12 may be entered, else an NSVM_BAD_* code: VMRUN then ends
 * in #VMEXIT with exit code VMEXIT_INVALID (-1).
 */
enum {
    NSVM_OK = 0,
    NSVM_BAD_EFER_SVME,         /* EFER.SVME is zero */
    NSVM_BAD_CR0_CD_NW,         /* CR0.CD zero and CR0.NW set */
    NSVM_BAD_CR0_HIGH,          /* CR0[63:32] not zero */
    NSVM_BAD_CR3,               /* MBZ bits of CR3 (long mode) */
    NSVM_BAD_CR4,               /* MBZ bits of CR4 */
    NSVM_BAD_DR6_HIGH,
    NSVM_BAD_DR7_HIGH,
    NSVM_BAD_EFER_MBZ,          /* MBZ bits of EFER */
    NSVM_BAD_LONG_NO_PAE,       /* EFER.LME, CR0.PG and not CR4.PAE */
    NSVM_BAD_LONG_NO_PE,        /* EFER.LME, CR0.PG and not CR0.PE */
    NSVM_BAD_LONG_CS_LD,        /* EFER.LME, CR0.PG, CR4.PAE, CS.L, CS.D */
    NSVM_BAD_NO_VMRUN_ICPT,     /* the VMRUN intercept bit is clear */
    NSVM_BAD_IOPM,              /* IOPM extends to >= MAXPHYADDR */
    NSVM_BAD_MSRPM,             /* MSRPM extends to >= MAXPHYADDR */
    NSVM_BAD_EVENTINJ,          /* reserved type, or not an exception vector */
    NSVM_BAD_ASID,              /* ASID is zero */
    NSVM_BAD_NCR3,              /* nCR3 above MAXPHYADDR */
    NSVM_BAD_SEV,               /* SEV / SEV-ES enable: not offered */
    NSVM_BAD_NP_LEGACY_HOST,    /* nested paging from a non-long-mode L1 */
    NSVM_BAD_COUNT
};

int nsvm_check_vmcb12(const nsvm_caps_t *c, const vmcb_t *v12, bool l1_long);
const char *nsvm_check_name(int code);

/* EVENTINJ / EXITINTINFO */
bool nsvm_evtinj_ok(uint64_t evtinj);
bool nsvm_vector_has_error(unsigned vector);

/* ===========================================================================
 * VMRUN: L1 host state ("hsave") and VMCB02
 * ===========================================================================
 * L1's host state is kept by L0 for the vCPU (the page at VM_HSAVE_PA is
 * implementation-specific, APM 15.30.4, and is not written).
 */
typedef struct {
    vmcb_seg_t es, cs, ss, ds, gdtr, idtr;
    uint64_t   efer, cr0, cr3, cr4, rflags, rip, rsp, rax;
} nsvm_hsave_t;

void nsvm_hsave_save(const vmcb_state_t *l1, uint64_t next_rip,
                     nsvm_hsave_t *h);

/* What VMCB02 takes from L0 rather than from VMCB12. */
typedef struct {
    uint64_t iopm_pa;           /* L0's (every port exits to L0) */
    uint64_t msrpm_pa;          /* VMCB02's: L0's, with the pass-through
                                   MSRs L1 also passes through */
    uint32_t asid;              /* VMCB02's ASID */
    uint64_t ncr3;              /* NPT02 root (or NPT01 without NP12) */
    uint8_t  tlb_control;       /* SVM_TLB_CTRL_* for this entry */
} nsvm_l0_params_t;

/* Build VMCB02 for L2 from VMCB12 (@v12), L1's current state and L0's
 * policy (@v01: intercepts, TSC offset, L1's FS/GS/TR/LDTR and syscall
 * MSRs, which VMRUN does not switch). Intercepts: CR/DR from L1 only (the
 * processor checks L2's CR values itself); exceptions and the instruction
 * intercepts are L0's | L1's, except L0's VINTR (L0's own interrupt
 * window for L1). V_INTR_MASKING is always set in VMCB02. */
void nsvm_build_vmcb02(const nsvm_caps_t *c, const vmcb_t *v01,
                       const vmcb_t *v12, const nsvm_l0_params_t *p,
                       vmcb_t *v02);

/* MSRs L0 passes through to its guests (the VMLOAD/VMSAVE-swapped ones).
 * VMCB02 passes one through only when L1 does too. */
extern const uint32_t nsvm_passthrough_msrs[];
extern const unsigned nsvm_passthrough_count;

typedef bool (*nsvm_read_fn)(void *ctx, uint64_t pa, void *dst, uint64_t len);
typedef bool (*nsvm_write_fn)(void *ctx, uint64_t pa, const void *src,
                              uint64_t len);

/* Offset of @msr's read bit in an MSR permission map (bit offset), or -1
 * for an MSR outside the three ranges (always intercepted). */
int64_t nsvm_msrpm_bit(uint32_t msr);

/* Does L1 intercept @msr (read or @write) for L2? */
bool nsvm_l1_msr_intercepted(const vmcb_ctrl_t *c12, uint32_t msr,
                             bool write, nsvm_read_fn rd, void *ctx);
/* Does L1 intercept I/O to @port of @size bytes? */
bool nsvm_l1_io_intercepted(const vmcb_ctrl_t *c12, uint16_t port,
                            unsigned size, nsvm_read_fn rd, void *ctx);

/* Flush decision at each emulated VMRUN. */
#define NSVM_FLUSH_TLB      (1u << 0)   /* flush VMCB02's ASID */
#define NSVM_DROP_NPT02     (1u << 1)   /* NPT02 no longer matches NPT12 */

typedef struct {
    bool     valid;             /* a VMRUN happened before on this vCPU */
    uint32_t asid12;
    uint64_t ncr3_12;
    bool     np12;
} nsvm_tlb_state_t;

unsigned nsvm_flush_decision(const vmcb_ctrl_t *c12, nsvm_tlb_state_t *s);

/* ===========================================================================
 * L2 exits
 * ===========================================================================
 */
#define NSVM_EXIT_TO_L0     0   /* L0 handles it and resumes L2 */
#define NSVM_EXIT_TO_L1     1   /* #VMEXIT to L1 */
#define NSVM_EXIT_NPF       2   /* walk NPT12 to decide */

/* @rcx: L2's RCX (the MSR number of an MSR exit). */
int nsvm_exit_owner(const vmcb_ctrl_t *c12, uint64_t exit_code,
                    uint64_t exitinfo1, uint64_t rcx, nsvm_read_fn rd,
                    void *ctx);

typedef struct {
    uint64_t code, info1, info2, int_info;
    uint64_t nrip;              /* written only with NRIPS offered */
    bool     int_shadow;
    uint8_t  insn_len;          /* decode assists: instruction bytes */
    uint8_t  insn[15];
} nsvm_exit_t;

/* #VMEXIT write-back into VMCB12 (@v12, a copy of L1's page): exit
 * information (the instruction bytes only with decode assists offered),
 * EVENTINJ cleared, V_TPR/V_IRQ, and L2's state from VMCB02.
 * @l2_svme: L2's EFER.SVME (VMCB02 keeps it set for the processor). */
void nsvm_vmexit_record(const nsvm_caps_t *c, vmcb_t *v12, const vmcb_t *v02,
                        const nsvm_exit_t *e, bool l2_svme);

/* #VMEXIT: L1's host state back into VMCB01 (@l1), from @h. CPL 0, DR7
 * 0x400; L2's CR2, DR6 and VMLOAD/VMSAVE state stay (from @l2), as on the
 * processor, which does not restore them. */
void nsvm_load_host(const nsvm_hsave_t *h, vmcb_state_t *l1,
                    const vmcb_state_t *l2);

/* VMLOAD/VMSAVE: FS, GS, TR, LDTR (hidden parts), KernelGsBase, STAR,
 * LSTAR, CSTAR, SFMASK, SYSENTER_CS/ESP/EIP. VMLOAD into the vCPU
 * canonicalises the bases (@la_bits wide) so that L0's own VMLOAD of them
 * cannot fault. */
void nsvm_vmload_state(vmcb_state_t *dst, const vmcb_state_t *src,
                       unsigned la_bits);

/* ===========================================================================
 * Decode assists (AMD APM vol. 2, "Decode Assists"), for L2 exits to L1
 * ===========================================================================
 * When L0's processor has decode assists, VMCB02's exit information is the
 * processor's and is passed on. Without them L0 decodes the L2 instruction
 * itself, from up to 15 bytes at L2's CS:RIP:
 *   CR and DR accesses (exits 0x00-0x3F, and 0x65, CR0 selective write):
 *     EXITINFO1[63] set for MOV CRx/DRx, with the GPR number in [3:0];
 *     0 for CLTS, LMSW and SMSW
 *   INTn (0x75): the vector; INVLPG (0x79): the linear address of the
 *     operand; INVLPGA (0x7A): rAX
 *   #PF intercept (0x4E) and #NPF (0x400): the instruction bytes, none for
 *     a fault on an instruction fetch
 */
typedef struct {
    uint64_t gpr[16];           /* RAX RCX RDX RBX RSP RBP RSI RDI R8-R15 */
    uint64_t rip;
    uint64_t seg_base[6];       /* ES CS SS DS FS GS */
    bool     code64;            /* long mode, CS.L */
    bool     code32;            /* CS.D (outside 64-bit mode) */
} nsvm_insn_ctx_t;

/* Does exit @code have decode-assist information in EXITINFO1? */
bool nsvm_decode_has_info1(uint64_t code);
/* Does exit @code (with @info1) save the instruction bytes? */
bool nsvm_decode_wants_bytes(uint64_t code, uint64_t info1);
/* EXITINFO1 of exit @code from the @len instruction bytes at L2's RIP.
 * false when they are not an instruction of that exit (or are cut). */
bool nsvm_decode_info1(uint64_t code, const uint8_t *insn, unsigned len,
                       const nsvm_insn_ctx_t *x, uint64_t *info1);

/* ===========================================================================
 * Virtual GIF for L2 (AMD APM vol. 2, "Global Interrupt Flag")
 * ===========================================================================
 * With V_GIF_ENABLE in VMCB12, STGI and CLGI that L2 runs (EFER.SVME set,
 * CPL 0) and L1 does not intercept set and clear V_GIF in VMCB12 instead
 * of GIF. While V_GIF is clear L2 takes no virtual interrupt: L0 holds
 * VMCB12's V_IRQ out of VMCB02 until STGI, and hands it back on #VMEXIT.
 * VMCB02 does not use the processor's vGIF.
 */
typedef struct {
    bool on;                    /* V_GIF_ENABLE in VMCB12, vGIF offered */
    bool gif;                   /* L2's V_GIF */
    bool held_irq;              /* V_IRQ held out of VMCB02 */
} nsvm_vgif_t;

/* At VMRUN, after nsvm_build_vmcb02(). */
void nsvm_vgif_enter(const nsvm_caps_t *c, const vmcb_ctrl_t *c12,
                     vmcb_ctrl_t *c02, nsvm_vgif_t *g);
/* STGI (@gif true) or CLGI in L2. */
void nsvm_vgif_set(nsvm_vgif_t *g, vmcb_ctrl_t *c02, bool gif);
/* At #VMEXIT, after nsvm_vmexit_record(): V_GIF and a held V_IRQ. */
void nsvm_vgif_exit(const nsvm_vgif_t *g, vmcb_ctrl_t *c12);

/* ===========================================================================
 * Virtual VMLOAD/VMSAVE for L2 (AMD APM vol. 2, "VMSAVE and VMLOAD
 * Virtualization")
 * ===========================================================================
 * With the enable bit in VMCB12 (offset 0B8h bit 1) and nested paging on,
 * VMLOAD and VMSAVE that L2 runs and L1 does not intercept take rAX as an
 * L2 address, translated through NPT12, instead of exiting: L0 emulates
 * them on VMCB02 (a fault in NPT12 is a #NPF to L1). Without nested paging
 * the bit is ignored, as on the processor.
 */
bool nsvm_virt_vmload_on(const nsvm_caps_t *c, const vmcb_ctrl_t *c12);

/* ===========================================================================
 * Virtual NMI for L2 (AMD APM vol. 2, "NMI Virtualization")
 * ===========================================================================
 * With V_NMI_ENABLE in VMCB12, L1 makes an NMI pending for L2 with V_NMI;
 * it is taken when V_NMI_MASK is clear (and V_GIF set), which sets the
 * mask; L2's IRET clears it. Emulated without the processor's vNMI: L0
 * injects the NMI through VMCB02's EVENTINJ, intercepts L2's IRET while
 * the mask is set, and counts the mask as cleared once L2 has left the
 * IRET (RIP moved on). An NMI pending behind an IRET that has exited but
 * not run yet is taken right after it: L0 single-steps the IRET (TF, #DB
 * intercepted). One pending behind another injected event or an interrupt
 * shadow is taken at L2's next exit.
 */
typedef struct {
    bool     on;                /* V_NMI_ENABLE in VMCB12, vNMI offered */
    bool     pending;           /* V_NMI */
    bool     mask;              /* V_NMI_MASK */
    bool     iret;              /* IRET seen with the mask set, not done */
    uint64_t iret_rip;
} nsvm_vnmi_t;

#define NSVM_VNMI_INJECT        (1u << 0)   /* inject an NMI now */
#define NSVM_VNMI_ICPT_IRET     (1u << 1)   /* intercept L2's IRET */
#define NSVM_VNMI_STEP          (1u << 2)   /* single-step the IRET */

/* At VMRUN: V_NMI and V_NMI_MASK from VMCB12; an NMI L1 injects with
 * EVENTINJ sets the mask. */
void nsvm_vnmi_enter(const nsvm_caps_t *c, const vmcb_ctrl_t *c12,
                     nsvm_vnmi_t *g);
/* L2's IRET exited (L0's intercept) at @rip. */
void nsvm_vnmi_iret(nsvm_vnmi_t *g, uint64_t rip);
/* Before an entry into L2 at @rip: NSVM_VNMI_* to do. @event: VMCB02 has
 * an event to inject; @shadow: interrupt shadow; @gif: L2's V_GIF (true
 * without virtual GIF). */
unsigned nsvm_vnmi_entry(nsvm_vnmi_t *g, uint64_t rip, bool event,
                         bool shadow, bool gif);
/* At #VMEXIT with L2 at @rip, after nsvm_vmexit_record(): V_NMI and
 * V_NMI_MASK into VMCB12. */
void nsvm_vnmi_exit(nsvm_vnmi_t *g, uint64_t rip, vmcb_ctrl_t *c12);

/* ===========================================================================
 * Nested paging: NPT12 (in L1 memory) composed with L0's NPT01
 * ===========================================================================
 */
#define NSVM_ACC_WRITE      (1u << 1)
#define NSVM_ACC_FETCH      (1u << 4)

#define NSVM_NPT_OK         0
#define NSVM_NPT_FAULT      1   /* not present, or access not allowed */
#define NSVM_NPT_RSVD       2   /* reserved bit set */
#define NSVM_NPT_BAD_READ   3   /* a table is not in L1 memory */

typedef struct {
    int      status;
    bool     present;           /* fault: the failing entry was present */
    uint64_t gpa1;              /* OK: L1 address of the L2 address */
    bool     write;             /* OK: writable at every level */
    bool     exec;              /* OK: executable at every level */
    bool     dirty;             /* OK: leaf D bit already set */
    unsigned levels;            /* entries read */
    uint64_t entry_pa[4];       /* L1 addresses of those entries */
} nsvm_npt_walk_t;

/* 4-level walk of NPT12 at @ncr3 for L2 address @gpa2 and @access
 * (NSVM_ACC_*). Nested page table accesses are user accesses (U must be
 * set at every level). @nxe: L1's EFER.NXE. */
void nsvm_npt_walk(nsvm_read_fn rd, void *ctx, uint64_t ncr3, uint64_t gpa2,
                   unsigned access, bool nxe, unsigned maxphyaddr,
                   nsvm_npt_walk_t *w);

/* Set the accessed flag on every entry of a successful walk, and dirty on
 * the leaf for a write, in L1 memory. */
typedef bool (*nsvm_or_fn)(void *ctx, uint64_t pa, uint64_t bits);
bool nsvm_npt_set_ad(const nsvm_npt_walk_t *w, bool write, nsvm_or_fn or64,
                     void *ctx);

/* EXITINFO1 of the nested page fault reflected to L1: the access bits
 * (RW, US, ID) and bits 32/33 (final address / guest page-table walk)
 * from the hardware's, P and RSVD from the NPT12 walk. */
uint64_t nsvm_npf_info1(uint64_t hw_info1, const nsvm_npt_walk_t *w);

/* ===========================================================================
 * Glue API (boot/common/svm_nested.c)
 * ===========================================================================
 */
#ifndef QUANTAVIRT_TEST
typedef struct {
    uint64_t vmruns;            /* emulated VMRUNs entered */
    uint64_t vmrun_invalid;     /* VMRUNs that ended in VMEXIT_INVALID */
    uint64_t reflected;         /* #VMEXITs to L1 */
    uint64_t l0_handled;        /* L2 exits L0 handled */
    uint64_t npt02_fills;       /* NPT02 entries made */
    uint64_t npf_reflected;     /* NPFs reflected to L1 */
    uint64_t reinjected;        /* EXITINTINFO events re-injected into L2 */
    uint64_t decoded;           /* decode assists L0 filled in itself */
    uint64_t vgif;              /* STGI/CLGI in L2 on virtual GIF */
    uint64_t vvmload, vvmsave;  /* L2's VMLOAD/VMSAVE, virtualized */
    uint64_t vnmi;              /* virtual NMIs injected into L2 */
    uint64_t vnmi_steps;        /* single steps for an NMI window */
    uint64_t vmload, vmsave, stgi, clgi, invlpga;
} nsvm_stats_t;

int  nsvm_enable(svm_vcpu_t *vcpu);
void nsvm_free(svm_vcpu_t *vcpu);
bool nsvm_enabled(const svm_vcpu_t *vcpu);
bool nsvm_in_l2(const svm_vcpu_t *vcpu);
bool nsvm_l1_gif(const svm_vcpu_t *vcpu);
const nsvm_caps_t *nsvm_caps(void);
void nsvm_get_stats(const svm_vcpu_t *vcpu, nsvm_stats_t *out);

/* CPUID leaves 8000_0001h and 8000_000Ah for this vCPU. */
void nsvm_cpuid(const svm_vcpu_t *vcpu, uint32_t leaf, cpuid_regs_t *r);

/* VM_CR, VM_HSAVE_PA: NSVM_MSR_* (NOT_MINE without nested SVM). */
int  nsvm_guest_rdmsr(const svm_vcpu_t *vcpu, uint32_t msr, uint64_t *value);
int  nsvm_guest_wrmsr(svm_vcpu_t *vcpu, uint32_t msr, uint64_t value);
/* Guest-visible EFER.SVME of the current level, and a WRMSR EFER to it. */
bool nsvm_svme(const svm_vcpu_t *vcpu);
bool nsvm_set_svme(svm_vcpu_t *vcpu, bool svme);

/* From svm_handle_exit(): true when the exit was handled here (*res says
 * what next): SVM instructions in L1, and every L2 exit that is reflected,
 * an NPT02 fill or an SVM instruction L1 does not intercept. */
bool nsvm_handle_exit(svm_vcpu_t *vcpu, vmexit_result_t *res);

/* From svm_vmrun() before every entry: re-injects an interrupted event
 * into L2, turns an exception L0 injected into L2 into a #VMEXIT when L1
 * intercepts it. May switch vcpu->vmcb back to L1's. */
void nsvm_prepare_entry(svm_vcpu_t *vcpu);

/* An interrupt for L1 arrived while L2 runs: #VMEXIT(INTR) to L1 when L1
 * intercepts INTR. Returns true when L1 now runs. */
bool nsvm_l1_interrupt(svm_vcpu_t *vcpu);

/* L2 memory read (L2 address through NPT12 and L1 RAM), for decoding an
 * L2 instruction. ctx: the vCPU. */
bool nsvm_l2_ram_read(void *ctx, uint64_t gpa2, void *dst, uint64_t len);
#endif /* !QUANTAVIRT_TEST */

#endif /* QUANTAVIRT_BOOT_SVM_NESTED_H */
