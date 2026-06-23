/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Nested VMX Support
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Nested virtualization lets an L1 guest hypervisor run its own L2 guests.
 * This file implements the foundation of nested Intel VMX:
 *
 *   - VMX-operation state machine (VMXON / VMXOFF)
 *   - A per-vCPU host-side VMCS cache ("VMCS12") with VMPTRLD / VMCLEAR
 *   - VMREAD / VMWRITE against the VMCS12 cache, with register-operand
 *     decode and architectural VMsucceed / VMfail flag semantics
 *   - Nested-VMX capability MSR reporting
 *   - Exit routing for the VMX instruction set
 *
 * What is intentionally NOT yet implemented (tracked for v1.6.0):
 *   - L2 entry/exit: VMLAUNCH / VMRESUME do not build a VMCS02, merge L1/L2
 *     controls, or transition into the L2 guest. They validate VMX state and
 *     report a controlled VM-instruction error instead of entering an
 *     unconfigured L2.
 *   - Memory-operand forms of the VMX instructions (VMPTRLD/VMCLEAR/VMXON
 *     pointer reads, VMPTRST stores, and memory operands of VMREAD/VMWRITE)
 *     are not wired to guest-memory access yet.
 *   - Nested EPT: INVEPT / INVVPID are accepted but are no-ops.
 *
 * Nested VMX is disabled by default (see vmx_nested_init); it is exposed only
 * when explicitly enabled via vmx_nested_enable(), and the guest is not told
 * VMX exists through CPUID, so default guest behavior is unchanged.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

/* Forward declaration - from exception.c */
extern void vmx_inject_ud(struct vcpu *vcpu);

/* Nested VMX capability MSRs */
#define MSR_IA32_VMX_BASIC              0x480
#define MSR_IA32_VMX_PINBASED_CTLS      0x481
#define MSR_IA32_VMX_PROCBASED_CTLS     0x482
#define MSR_IA32_VMX_EXIT_CTLS          0x483
#define MSR_IA32_VMX_ENTRY_CTLS         0x484
#define MSR_IA32_VMX_MISC               0x485
#define MSR_IA32_VMX_CR0_FIXED0         0x486
#define MSR_IA32_VMX_CR0_FIXED1         0x487
#define MSR_IA32_VMX_CR4_FIXED0         0x488
#define MSR_IA32_VMX_CR4_FIXED1         0x489
#define MSR_IA32_VMX_VMCS_ENUM          0x48A
#define MSR_IA32_VMX_PROCBASED_CTLS2    0x48B
#define MSR_IA32_VMX_EPT_VPID_CAP       0x48C
#define MSR_IA32_VMX_TRUE_PINBASED_CTLS 0x48D
#define MSR_IA32_VMX_TRUE_PROCBASED_CTLS 0x48E
#define MSR_IA32_VMX_TRUE_EXIT_CTLS     0x48F
#define MSR_IA32_VMX_TRUE_ENTRY_CTLS    0x490
#define MSR_IA32_VMX_VMFUNC             0x491

/* VM-instruction error numbers (Intel SDM Vol. 3, "VM-Instruction Error
 * Numbers"). Only the ones we report are defined here. */
#define VMXERR_VMCALL_IN_VMX_ROOT            1
#define VMXERR_VMCLEAR_INVALID_ADDRESS       2
#define VMXERR_VMLAUNCH_NONCLEAR_VMCS        4
#define VMXERR_VMRESUME_NONLAUNCHED_VMCS     5
#define VMXERR_VMPTRLD_INVALID_ADDRESS       9
#define VMXERR_UNSUPPORTED_VMCS_COMPONENT   12
#define VMXERR_VMXON_IN_VMX_ROOT_OPERATION  15

/* VMCS12 cache: a host-side model of the guest's VMCS. Fields are stored in a
 * flat table keyed by a compacted form of the VMCS field encoding. */
#define VMCS12_REVISION_ID      0x11E57ED0u   /* QuantaVirt nested VMCS revision */
#define VMCS12_FIELD_SLOTS      2048          /* 2-bit type + 9-bit index */
#define VMCS_FIELD_INSTR_ERROR  0x4400u       /* VM-instruction error field */

struct vmcs12 {
    uint64_t fields[VMCS12_FIELD_SLOTS];
};

/* Per-vCPU nested VMX context (allocated on enable). */
struct nested_vmx {
    bool vmxon;             /* In VMX operation (post-VMXON) */
    bool vmptr_valid;       /* A VMCS is currently loaded (post-VMPTRLD) */
    bool launched;          /* Current VMCS has been VMLAUNCHed */
    uint64_t vmxon_ptr;     /* GPA of the VMXON region (operand, unused yet) */
    uint64_t current_vmptr; /* GPA of the current VMCS (operand, unused yet) */
    struct vmcs12 vmcs12;   /* Host-side cache of the current VMCS contents */
};

static bool nested_vmx_enabled = false;

static struct nested_vmx *nested_ctx(struct vcpu *vcpu)
{
    return (struct nested_vmx *)vcpu->vmx.nested;
}

/* ---------------------------------------------------------------------------
 * VMCS12 field cache
 * ------------------------------------------------------------------------- */

/* Compact a VMCS field encoding into a storage slot. The encoding layout is:
 *   bit 0       : access type (0 = full, 1 = high 32 bits of a 64-bit field)
 *   bits 9:1    : field index
 *   bits 11:10  : field type (control / read-only / guest / host)
 *   bits 14:13  : field width (0=16b, 1=64b, 2=32b, 3=natural)
 * We key the slot on (type, index); width and the high/low bit are applied
 * when reading/writing the stored 64-bit value. */
static unsigned vmcs12_slot(uint32_t encoding)
{
    unsigned index = (encoding >> 1) & 0x1ff;
    unsigned type = (encoding >> 10) & 0x3;
    return ((type << 9) | index) & (VMCS12_FIELD_SLOTS - 1);
}

static uint64_t vmcs12_read_field(struct vmcs12 *v, uint32_t encoding)
{
    uint64_t val = v->fields[vmcs12_slot(encoding)];

    if (encoding & 1)
        val >>= 32; /* high 32 bits of a 64-bit field */

    switch ((encoding >> 13) & 0x3) {
    case 0:
        return val & 0xffffULL;       /* 16-bit field */
    case 2:
        return val & 0xffffffffULL;   /* 32-bit field */
    default:
        return val;                   /* 64-bit / natural-width field */
    }
}

static void vmcs12_write_field(struct vmcs12 *v, uint32_t encoding, uint64_t val)
{
    unsigned slot = vmcs12_slot(encoding);

    if (encoding & 1) {
        /* Writing the high 32 bits of a 64-bit field. */
        v->fields[slot] = (v->fields[slot] & 0xffffffffULL) | (val << 32);
        return;
    }

    switch ((encoding >> 13) & 0x3) {
    case 0:
        v->fields[slot] = val & 0xffffULL;
        break;
    case 2:
        v->fields[slot] = val & 0xffffffffULL;
        break;
    default:
        v->fields[slot] = val;
        break;
    }
}

/* ---------------------------------------------------------------------------
 * Guest GPR access by x86 register encoding
 *
 * vcpu_get_reg()/vcpu_set_reg() index registers in struct-field order
 * (rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15), which differs from the
 * x86 instruction encoding (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15).
 * This table maps an x86 register number to the vcpu_get_reg() index.
 * ------------------------------------------------------------------------- */
static const int nested_gpr_map[16] = {
    0, /* RAX */ 2, /* RCX */ 3, /* RDX */ 1, /* RBX */
    7, /* RSP */ 6, /* RBP */ 4, /* RSI */ 5, /* RDI */
    8, 9, 10, 11, 12, 13, 14, 15 /* R8..R15 */
};

static uint64_t nested_read_gpr(struct vcpu *vcpu, unsigned x86_reg)
{
    return vcpu_get_reg(vcpu, nested_gpr_map[x86_reg & 0xf]);
}

static void nested_write_gpr(struct vcpu *vcpu, unsigned x86_reg, uint64_t val)
{
    vcpu_set_reg(vcpu, nested_gpr_map[x86_reg & 0xf], val);
}

/* ---------------------------------------------------------------------------
 * Instruction completion: skip and architectural VMsucceed / VMfail
 * ------------------------------------------------------------------------- */

#define RFLAGS_CF (1ULL << 0)
#define RFLAGS_PF (1ULL << 2)
#define RFLAGS_AF (1ULL << 4)
#define RFLAGS_ZF (1ULL << 6)
#define RFLAGS_SF (1ULL << 7)
#define RFLAGS_OF (1ULL << 11)
#define RFLAGS_ARITH (RFLAGS_CF | RFLAGS_PF | RFLAGS_AF | RFLAGS_ZF | RFLAGS_SF | RFLAGS_OF)

static void nested_skip(struct vcpu *vcpu)
{
    uint64_t rip = vmcs_readl(VMCS_GUEST_RIP);
    uint32_t len = vmcs_read32(VMCS_RO_VMEXIT_INSTR_LENGTH);

    vmcs_writel(VMCS_GUEST_RIP, rip + len);
}

/* VMsucceed: clear CF, PF, AF, ZF, SF, OF in guest RFLAGS. */
static void nested_vmsucceed(struct vcpu *vcpu)
{
    uint64_t rf = vmcs_readl(VMCS_GUEST_RFLAGS);

    rf &= ~RFLAGS_ARITH;
    vmcs_writel(VMCS_GUEST_RFLAGS, rf);
}

/* VMfailInvalid (no current VMCS): set CF, clear the others. */
static void nested_vmfail_invalid(struct vcpu *vcpu)
{
    uint64_t rf = vmcs_readl(VMCS_GUEST_RFLAGS);

    rf &= ~RFLAGS_ARITH;
    rf |= RFLAGS_CF;
    vmcs_writel(VMCS_GUEST_RFLAGS, rf);
}

/* VMfailValid (current VMCS present): set ZF, clear the others, and record the
 * error number in the VMCS12's VM-instruction error field for the guest to
 * VMREAD. */
static void nested_vmfail_valid(struct vcpu *vcpu, struct nested_vmx *n,
                                uint32_t error)
{
    uint64_t rf = vmcs_readl(VMCS_GUEST_RFLAGS);

    rf &= ~RFLAGS_ARITH;
    rf |= RFLAGS_ZF;
    vmcs_writel(VMCS_GUEST_RFLAGS, rf);

    vmcs12_write_field(&n->vmcs12, VMCS_FIELD_INSTR_ERROR, error);
}

/* ---------------------------------------------------------------------------
 * Lifecycle
 * ------------------------------------------------------------------------- */

bool vmx_nested_enabled(void)
{
    return nested_vmx_enabled;
}

int vmx_nested_init(void)
{
    /*
     * Nested VMX is disabled by default. The machinery below is complete
     * enough to model VMX operation and the VMCS, but L2 entry is not yet
     * implemented, so we keep the feature off unless a VM explicitly enables
     * it via vmx_nested_enable().
     */
    nested_vmx_enabled = false;
    pr_info("Nested VMX: foundation present, disabled by default\n");
    return 0;
}

int vmx_nested_enable(struct vcpu *vcpu)
{
    struct nested_vmx *n;

    if (vcpu->vmx.nested)
        return 0; /* already enabled for this vCPU */

    n = kzalloc(sizeof(*n));
    if (!n)
        return -ENOMEM;

    n->current_vmptr = ~0ULL;
    vcpu->vmx.nested = n;
    vcpu->vmx.nested_enabled = true;
    nested_vmx_enabled = true; /* activate the global gate on first use */

    pr_debug("Nested VMX enabled for vCPU %u\n", vcpu->vcpu_id);
    return 0;
}

void vmx_nested_disable(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n)
        return;

    kfree(n);
    vcpu->vmx.nested = NULL;
    vcpu->vmx.nested_enabled = false;
    vcpu->vmx.nested_l2_active = false;

    pr_debug("Nested VMX disabled for vCPU %u\n", vcpu->vcpu_id);
}

/* Lazily obtain (allocating if needed) the nested context for a vCPU that is
 * about to enter VMX operation. Returns NULL if nesting is globally disabled
 * or allocation fails. */
static struct nested_vmx *nested_ctx_get_or_alloc(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (n)
        return n;
    if (!nested_vmx_enabled)
        return NULL;

    n = kzalloc(sizeof(*n));
    if (!n)
        return NULL;

    n->current_vmptr = ~0ULL;
    vcpu->vmx.nested = n;
    vcpu->vmx.nested_enabled = true;
    return n;
}

/* ---------------------------------------------------------------------------
 * VMX instruction handlers
 * ------------------------------------------------------------------------- */

int handle_vmxon(struct vcpu *vcpu)
{
    struct nested_vmx *n;

    if (!nested_vmx_enabled) {
        vmx_inject_ud(vcpu); /* VMX not exposed to this guest */
        return 0;
    }

    n = nested_ctx_get_or_alloc(vcpu);
    if (!n)
        return -ENOMEM;

    if (n->vmxon) {
        nested_vmfail_valid(vcpu, n, VMXERR_VMXON_IN_VMX_ROOT_OPERATION);
        nested_skip(vcpu);
        return 0;
    }

    /* NOTE: the VMXON-region pointer (a memory operand) is not read from guest
     * memory yet; we model entry into VMX operation. */
    n->vmxon = true;
    n->vmptr_valid = false;
    n->launched = false;
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmxoff(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu); /* VMXOFF outside VMX operation -> #UD */
        return 0;
    }

    n->vmxon = false;
    n->vmptr_valid = false;
    n->launched = false;
    vcpu->vmx.nested_l2_active = false;
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmptrld(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }

    /* The VMCS pointer is a memory operand giving the GPA of the guest VMCS;
     * reading and validating it against guest memory is not wired yet. We
     * model a single active VMCS and (re)initialize its launch state. */
    n->vmptr_valid = true;
    n->launched = false;
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmclear(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }

    n->vmptr_valid = false;
    n->launched = false;
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmptrst(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }

    /* Storing the current VMCS pointer to the memory operand is not wired to
     * guest memory yet; report success. */
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmread(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);
    uint32_t info, field;
    uint64_t value;

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }
    if (!n->vmptr_valid) {
        nested_vmfail_invalid(vcpu);
        nested_skip(vcpu);
        return 0;
    }

    info = vmcs_read32(VMCS_RO_VMEXIT_INSTR_INFO);
    /* Reg2 (bits 31:28) holds the field encoding. */
    field = (uint32_t)nested_read_gpr(vcpu, (info >> 28) & 0xf);
    value = vmcs12_read_field(&n->vmcs12, field);

    if (info & (1u << 10)) {
        /* Register destination: Reg1 (bits 6:3). */
        nested_write_gpr(vcpu, (info >> 3) & 0xf, value);
    }
    /* Memory destination is not wired to guest memory yet. */

    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmwrite(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);
    uint32_t info, field;
    uint64_t value = 0;

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }
    if (!n->vmptr_valid) {
        nested_vmfail_invalid(vcpu);
        nested_skip(vcpu);
        return 0;
    }

    info = vmcs_read32(VMCS_RO_VMEXIT_INSTR_INFO);
    /* Reg2 (bits 31:28) holds the field encoding. */
    field = (uint32_t)nested_read_gpr(vcpu, (info >> 28) & 0xf);

    if (info & (1u << 10)) {
        /* Register source: Reg1 (bits 6:3). */
        value = nested_read_gpr(vcpu, (info >> 3) & 0xf);
    }
    /* Memory source is not wired to guest memory yet (value stays 0). */

    vmcs12_write_field(&n->vmcs12, field, value);
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_vmlaunch(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);
    static bool warned;

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }
    if (!n->vmptr_valid) {
        nested_vmfail_invalid(vcpu);
        nested_skip(vcpu);
        return 0;
    }

    /*
     * Full L2 entry (VMCS02 construction, L1/L2 control merge, guest-state
     * load, EPT shadowing, and the L1->L2 transition) is not yet implemented.
     * Report a controlled VM-instruction error so the L1 hypervisor sees a
     * clean failure rather than entering an unconfigured L2.
     */
    if (!warned) {
        pr_warn("Nested VMX: VMLAUNCH L2 entry not yet implemented\n");
        warned = true;
    }
    nested_vmfail_valid(vcpu, n, VMXERR_VMLAUNCH_NONCLEAR_VMCS);
    nested_skip(vcpu);
    return 0;
}

int handle_vmresume(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }
    if (!n->vmptr_valid) {
        nested_vmfail_invalid(vcpu);
        nested_skip(vcpu);
        return 0;
    }
    if (!n->launched) {
        nested_vmfail_valid(vcpu, n, VMXERR_VMRESUME_NONLAUNCHED_VMCS);
        nested_skip(vcpu);
        return 0;
    }

    /* L2 entry not yet implemented; see handle_vmlaunch(). */
    nested_vmfail_valid(vcpu, n, VMXERR_VMRESUME_NONLAUNCHED_VMCS);
    nested_skip(vcpu);
    return 0;
}

int handle_invept(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }

    /* Nested EPT is not implemented; accept the invalidation as a no-op. */
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

int handle_invvpid(struct vcpu *vcpu)
{
    struct nested_vmx *n = nested_ctx(vcpu);

    if (!n || !n->vmxon) {
        vmx_inject_ud(vcpu);
        return 0;
    }

    /* Nested VPID is not implemented; accept the invalidation as a no-op. */
    nested_vmsucceed(vcpu);
    nested_skip(vcpu);
    return 0;
}

/* ---------------------------------------------------------------------------
 * Capability MSRs
 * ------------------------------------------------------------------------- */

int vmx_nested_read_msr(struct vcpu *vcpu, uint32_t msr, uint64_t *value)
{
    (void)vcpu;

    if (!nested_vmx_enabled)
        return -ENODEV;

    switch (msr) {
    case MSR_IA32_VMX_BASIC:
        /* Revision id (bits 30:0), VMCS size 4096 (bits 44:32),
         * write-back memory type 6 (bits 53:50), TRUE controls (bit 55). */
        *value = ((uint64_t)(VMCS12_REVISION_ID & 0x7fffffff))
               | ((uint64_t)4096 << 32)
               | ((uint64_t)6 << 50)
               | (1ULL << 55);
        return 0;

    /* Control capability MSRs: low 32 bits = allowed-0 (reserved must-be-1
     * defaults), high 32 bits = allowed-1. */
    case MSR_IA32_VMX_PINBASED_CTLS:
    case MSR_IA32_VMX_TRUE_PINBASED_CTLS:
        *value = (0xffffffffULL << 32) | 0x00000016ULL;
        return 0;
    case MSR_IA32_VMX_PROCBASED_CTLS:
    case MSR_IA32_VMX_TRUE_PROCBASED_CTLS:
        *value = (0xffffffffULL << 32) | 0x0401e172ULL;
        return 0;
    case MSR_IA32_VMX_EXIT_CTLS:
    case MSR_IA32_VMX_TRUE_EXIT_CTLS:
        *value = (0xffffffffULL << 32) | 0x00036dffULL;
        return 0;
    case MSR_IA32_VMX_ENTRY_CTLS:
    case MSR_IA32_VMX_TRUE_ENTRY_CTLS:
        *value = (0xffffffffULL << 32) | 0x000011ffULL;
        return 0;
    case MSR_IA32_VMX_PROCBASED_CTLS2:
        *value = 0;
        return 0;

    case MSR_IA32_VMX_MISC:
        *value = 0;
        return 0;

    /* CR0/CR4 fixed bits under VMX operation. */
    case MSR_IA32_VMX_CR0_FIXED0:
        *value = 0x80000021ULL; /* PE, NE, PG must be 1 */
        return 0;
    case MSR_IA32_VMX_CR0_FIXED1:
        *value = 0xffffffffULL;
        return 0;
    case MSR_IA32_VMX_CR4_FIXED0:
        *value = 0x00002000ULL; /* VMXE must be 1 */
        return 0;
    case MSR_IA32_VMX_CR4_FIXED1:
        *value = 0x00372fffULL;
        return 0;

    case MSR_IA32_VMX_VMCS_ENUM:
        *value = 0;
        return 0;
    case MSR_IA32_VMX_EPT_VPID_CAP:
        *value = 0; /* nested EPT/VPID not supported */
        return 0;
    case MSR_IA32_VMX_VMFUNC:
        *value = 0;
        return 0;

    default:
        return -EINVAL;
    }
}

/* ---------------------------------------------------------------------------
 * Nesting-level queries
 * ------------------------------------------------------------------------- */

bool vmx_nested_is_l2(struct vcpu *vcpu)
{
    return vcpu->vmx.nested_enabled && vcpu->vmx.nested_l2_active;
}

int vmx_nested_get_level(struct vcpu *vcpu)
{
    if (!vcpu->vmx.nested_enabled)
        return 1;

    return vcpu->vmx.nested_l2_active ? 2 : 1;
}
