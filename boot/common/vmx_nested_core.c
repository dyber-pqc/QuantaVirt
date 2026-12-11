/* ===========================================================================
 * QuantaVirt Hypervisor - Nested Intel VMX: architectural core
 * File: boot/common/vmx_nested_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Everything here is a function of its arguments: no VMREAD/VMWRITE, no
 * guest memory except through the read callbacks it is given. The glue in
 * vmx_nested.c feeds it hardware state; tests/unit/test_vmx_nested.c
 * compiles this file on the host.
 *
 * VM-entry checks made (SDM Vol. 3C ch. 27; the processor checks VMCS02
 * again when L0 enters it, and a failure there is reported to L1 too):
 *
 *  Controls (VMfailValid 7)
 *   - pin, primary, secondary (when activated), exit and entry controls
 *     against the allowed-0/allowed-1 settings reported to L1
 *   - CR3-target count <= 4
 *   - I/O and MSR bitmap addresses 4 KiB aligned, within MAXPHYADDR
 *   - EPTP: memory type UC or WB, 4-level walk, no A/D flag, reserved
 *     bits 11:7 and bits above MAXPHYADDR clear
 *   - VPID != 0 when "enable VPID"; EPT on when "unrestricted guest"
 *   - VM-entry event injection: type, vector, deliver-error-code against
 *     type/vector/CR0.PE, error code bits 31:16, reserved bits 30:12,
 *     instruction length 1-15 for software events
 *   - MSR-load/store counts must be 0 (the MSR areas are not emulated)
 *  Host state (VMfailValid 8)
 *   - CR0/CR4 fixed bits, CR3 within MAXPHYADDR
 *   - "host address-space size" equal to L1's IA-32e mode; 0 forbids
 *     "IA-32e mode guest"; 1 requires CR4.PAE
 *   - host IA32_EFER (when loaded): reserved bits, LMA/LME vs address size
 *   - selectors RPL/TI 0, CS and TR non-null, SS non-null in 32-bit host
 *   - FS/GS/TR/GDTR/IDTR bases, SYSENTER ESP/EIP and RIP canonical
 *     (64-bit host), RIP bits 63:32 clear (32-bit host)
 *  Guest state (VM-entry failure exit, reason 33)
 *   - CR0/CR4 fixed bits (PE/PG exempt with unrestricted guest), PG needs
 *     PE, IA-32e needs PG and PAE, PCIDE only in IA-32e, CR3 width
 *   - DR7 bits 63:32 (with "load debug controls"), IA32_EFER (when loaded)
 *   - RFLAGS reserved bits and bit 1, VM, IF for injected interrupts
 *   - activity state active (the only one reported), interruptibility
 *     reserved bits and STI/MOV-SS combinations, pending debug exceptions
 *   - VMCS link pointer all ones (no shadow VMCS)
 *   - CS usable, CS.L with CS.D in IA-32e, TR and LDTR types, TR/LDTR TI,
 *     SS.DPL 0 in real mode, canonical bases in IA-32e, RIP width,
 *     GDTR/IDTR limits
 *  Not checked: the full segment-register matrix (types, S, DPL vs RPL,
 *  limit vs G for every register), PDPTEs, the VMX-preemption timer and
 *  posted interrupts (neither is reported).
 * ===========================================================================
 */

#include <boot/vmx_nested.h>

/* Architectural bits (local names: boot/cpu.h's BIT() is not 64-bit safe
 * on every host the unit tests build on). */
#define NV_CR0_PE       (1ULL << 0)
#define NV_CR0_NE       (1ULL << 5)
#define NV_CR0_PG       (1ULL << 31)
#define NV_CR0_TS       (1ULL << 3)
#define NV_CR4_PAE      (1ULL << 5)
#define NV_CR4_VMXE     (1ULL << 13)
#define NV_CR4_PCIDE    (1ULL << 17)
#define NV_EFER_SCE     (1ULL << 0)
#define NV_EFER_LME     (1ULL << 8)
#define NV_EFER_LMA     (1ULL << 10)
#define NV_EFER_NXE     (1ULL << 11)
#define NV_RFLAGS_IF    (1ULL << 9)
#define NV_RFLAGS_VM    (1ULL << 17)

#define NV_AR_L         (1u << 13)
#define NV_AR_DB        (1u << 14)
#define NV_AR_S         (1u << 4)
#define NV_AR_P         (1u << 7)
#define NV_AR_UNUSABLE  (1u << 16)

/* Default1 controls of the non-TRUE capability MSRs (SDM Vol. 3D A.2-A.5).
 * L1 is not told about the TRUE_* MSRs, so these must stay set. */
#define NV_PIN_DEFAULT1     0x00000016u
#define NV_PROC_DEFAULT1    0x0401E172u
#define NV_EXIT_DEFAULT1    0x00036DFFu
#define NV_ENTRY_DEFAULT1   0x000011FFu

/* ===========================================================================
 * VMCS12 fields
 * ===========================================================================
 * Sorted by encoding (binary search). These are the fields of the features
 * reported to L1, plus a few that only hold state (perf-global-ctrl, PAT,
 * executive VMCS pointer) so that a VMREAD/VMWRITE of them behaves.
 */
static const uint16_t nvmx_fields[] = {
    VMCS_VPID,
    VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_CS_SELECTOR, VMCS_GUEST_SS_SELECTOR,
    VMCS_GUEST_DS_SELECTOR, VMCS_GUEST_FS_SELECTOR, VMCS_GUEST_GS_SELECTOR,
    VMCS_GUEST_LDTR_SELECTOR, VMCS_GUEST_TR_SELECTOR,
    VMCS_HOST_ES_SELECTOR, VMCS_HOST_CS_SELECTOR, VMCS_HOST_SS_SELECTOR,
    VMCS_HOST_DS_SELECTOR, VMCS_HOST_FS_SELECTOR, VMCS_HOST_GS_SELECTOR,
    VMCS_HOST_TR_SELECTOR,
    VMCS_IO_BITMAP_A, VMCS_IO_BITMAP_B, VMCS_MSR_BITMAP,
    VMCS_EXIT_MSR_STORE_ADDR, VMCS_EXIT_MSR_LOAD_ADDR, VMCS_ENTRY_MSR_LOAD_ADDR,
    VMCS_EXECUTIVE_VMCS_PTR, VMCS_TSC_OFFSET, VMCS_EPTP,
    VMCS_GUEST_PHYS_ADDR,
    VMCS_VMCS_LINK_PTR, VMCS_GUEST_DEBUGCTL, VMCS_GUEST_PAT, VMCS_GUEST_EFER,
    VMCS_GUEST_PERF_GLOBAL_CTRL, VMCS_GUEST_PDPTE0, VMCS_GUEST_PDPTE1,
    VMCS_GUEST_PDPTE2, VMCS_GUEST_PDPTE3,
    VMCS_HOST_PAT, VMCS_HOST_EFER, VMCS_HOST_PERF_GLOBAL_CTRL,
    VMCS_PIN_BASED_CTLS, VMCS_PROC_BASED_CTLS, VMCS_EXCEPTION_BITMAP,
    VMCS_PAGE_FAULT_ERROR_MASK, VMCS_PAGE_FAULT_ERROR_MATCH,
    VMCS_CR3_TARGET_COUNT, VMCS_EXIT_CTLS, VMCS_EXIT_MSR_STORE_COUNT,
    VMCS_EXIT_MSR_LOAD_COUNT, VMCS_ENTRY_CTLS, VMCS_ENTRY_MSR_LOAD_COUNT,
    VMCS_ENTRY_INTR_INFO, VMCS_ENTRY_EXCEPTION_ERRCODE, VMCS_ENTRY_INSTR_LEN,
    VMCS_TPR_THRESHOLD, VMCS_PROC_BASED_CTLS2,
    VMCS_VM_INSTR_ERROR, VMCS_EXIT_REASON, VMCS_EXIT_INTR_INFO,
    VMCS_EXIT_INTR_ERROR_CODE, VMCS_IDT_VECTORING_INFO,
    VMCS_IDT_VECTORING_ERROR_CODE, VMCS_EXIT_INSTR_LEN, VMCS_EXIT_INSTR_INFO,
    VMCS_GUEST_ES_LIMIT, VMCS_GUEST_CS_LIMIT, VMCS_GUEST_SS_LIMIT,
    VMCS_GUEST_DS_LIMIT, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_GS_LIMIT,
    VMCS_GUEST_LDTR_LIMIT, VMCS_GUEST_TR_LIMIT, VMCS_GUEST_GDTR_LIMIT,
    VMCS_GUEST_IDTR_LIMIT,
    VMCS_GUEST_ES_ACCESS_RIGHTS, VMCS_GUEST_CS_ACCESS_RIGHTS,
    VMCS_GUEST_SS_ACCESS_RIGHTS, VMCS_GUEST_DS_ACCESS_RIGHTS,
    VMCS_GUEST_FS_ACCESS_RIGHTS, VMCS_GUEST_GS_ACCESS_RIGHTS,
    VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMCS_GUEST_TR_ACCESS_RIGHTS,
    VMCS_GUEST_INTERRUPTIBILITY, VMCS_GUEST_ACTIVITY_STATE, VMCS_GUEST_SMBASE,
    VMCS_GUEST_SYSENTER_CS,
    VMCS_HOST_SYSENTER_CS,
    VMCS_CR0_GUEST_HOST_MASK, VMCS_CR4_GUEST_HOST_MASK, VMCS_CR0_READ_SHADOW,
    VMCS_CR4_READ_SHADOW, VMCS_CR3_TARGET_VALUE0, VMCS_CR3_TARGET_VALUE1,
    VMCS_CR3_TARGET_VALUE2, VMCS_CR3_TARGET_VALUE3,
    VMCS_EXIT_QUALIFICATION, VMCS_IO_RCX, VMCS_IO_RSI, VMCS_IO_RDI,
    VMCS_IO_RIP, VMCS_GUEST_LINEAR_ADDR,
    VMCS_GUEST_CR0, VMCS_GUEST_CR3, VMCS_GUEST_CR4, VMCS_GUEST_ES_BASE,
    VMCS_GUEST_CS_BASE, VMCS_GUEST_SS_BASE, VMCS_GUEST_DS_BASE,
    VMCS_GUEST_FS_BASE, VMCS_GUEST_GS_BASE, VMCS_GUEST_LDTR_BASE,
    VMCS_GUEST_TR_BASE, VMCS_GUEST_GDTR_BASE, VMCS_GUEST_IDTR_BASE,
    VMCS_GUEST_DR7, VMCS_GUEST_RSP, VMCS_GUEST_RIP, VMCS_GUEST_RFLAGS,
    VMCS_GUEST_PENDING_DBG_EXCPS, VMCS_GUEST_SYSENTER_ESP,
    VMCS_GUEST_SYSENTER_EIP,
    VMCS_HOST_CR0, VMCS_HOST_CR3, VMCS_HOST_CR4, VMCS_HOST_FS_BASE,
    VMCS_HOST_GS_BASE, VMCS_HOST_TR_BASE, VMCS_HOST_GDTR_BASE,
    VMCS_HOST_IDTR_BASE, VMCS_HOST_SYSENTER_ESP, VMCS_HOST_SYSENTER_EIP,
    VMCS_HOST_RSP, VMCS_HOST_RIP,
};

#define NV_FIELD_COUNT (sizeof(nvmx_fields) / sizeof(nvmx_fields[0]))

_Static_assert(NV_FIELD_COUNT <= NVMX_MAX_FIELDS, "VMCS12 field table too large");

unsigned nvmx_field_count(void) { return (unsigned)NV_FIELD_COUNT; }

uint32_t nvmx_field_at(unsigned index)
{
    return index < NV_FIELD_COUNT ? nvmx_fields[index] : 0;
}

static unsigned nv_width(uint64_t enc) { return (unsigned)(enc >> 13) & 3; }
static unsigned nv_type(uint64_t enc)  { return (unsigned)(enc >> 10) & 3; }

int nvmx_field_index(uint64_t enc)
{
    /* Bits 63:15 and 12 are reserved in a field encoding. */
    if ((enc >> 15) || (enc & 0x1000))
        return -1;
    /* Only 64-bit fields have a "high" (bit 0 = 1) access. */
    if ((enc & 1) && nv_width(enc) != NVMX_WIDTH_64)
        return -1;

    uint16_t full = (uint16_t)(enc & ~1ULL);
    int lo = 0, hi = (int)NV_FIELD_COUNT - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (nvmx_fields[mid] == full)
            return mid;
        if (nvmx_fields[mid] < full)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return -1;
}

static uint64_t nv_width_mask(uint64_t enc)
{
    switch (nv_width(enc)) {
    case NVMX_WIDTH_16: return 0xFFFFULL;
    case NVMX_WIDTH_32: return 0xFFFFFFFFULL;
    default:            return ~0ULL;
    }
}

int nvmx_vmread(const nvmx_vmcs12_t *v, uint64_t enc, uint64_t *value)
{
    int i = nvmx_field_index(enc);
    if (i < 0)
        return VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID;
    uint64_t x = v->field[i];
    *value = (enc & 1) ? (x >> 32) : (x & nv_width_mask(enc));
    return 0;
}

int nvmx_vmwrite(nvmx_vmcs12_t *v, uint64_t enc, uint64_t value)
{
    int i = nvmx_field_index(enc);
    if (i < 0)
        return VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID;
    /* IA32_VMX_MISC bit 29 ("VMWRITE to any field") is not reported. */
    if (nv_type(enc) == NVMX_TYPE_EXIT_INFO)
        return VMX_INSTR_ERROR_VMWRITE_READONLY;
    if (enc & 1)
        v->field[i] = (v->field[i] & 0xFFFFFFFFULL) | (value << 32);
    else
        v->field[i] = value & nv_width_mask(enc);
    return 0;
}

uint64_t nvmx_get(const nvmx_vmcs12_t *v, uint32_t enc)
{
    int i = nvmx_field_index(enc);
    return i < 0 ? 0 : v->field[i] & nv_width_mask(enc);
}

void nvmx_set(nvmx_vmcs12_t *v, uint32_t enc, uint64_t value)
{
    int i = nvmx_field_index(enc);
    if (i >= 0)
        v->field[i] = value & nv_width_mask(enc);
}

#define F(enc) nvmx_get(v, (enc))

/* ===========================================================================
 * Capabilities
 * ===========================================================================
 */

void nvmx_caps_build(const nvmx_host_caps_t *h, nvmx_caps_t *c)
{
    uint32_t may;

    /* Pin-based: external-interrupt and NMI exiting. */
    c->pin0 = NV_PIN_DEFAULT1;
    may = VMX_PIN_EXTERNAL_INTR | VMX_PIN_NMI_EXITING;
    c->pin1 = NV_PIN_DEFAULT1 | (may & h->pin1);

    /* Primary: the exits nvmx_exit_owner() can route. No TPR shadow,
     * NMI-window or monitor trap flag. */
    c->proc0 = NV_PROC_DEFAULT1;
    may = VMX_PROC_INTR_WINDOW_EXITING | VMX_PROC_TSC_OFFSETTING |
          VMX_PROC_HLT_EXITING | VMX_PROC_INVLPG_EXITING |
          VMX_PROC_MWAIT_EXITING | VMX_PROC_RDPMC_EXITING |
          VMX_PROC_RDTSC_EXITING | VMX_PROC_CR3_LOAD_EXITING |
          VMX_PROC_CR3_STORE_EXITING | VMX_PROC_CR8_LOAD_EXITING |
          VMX_PROC_CR8_STORE_EXITING | VMX_PROC_MOV_DR_EXITING |
          VMX_PROC_UNCOND_IO_EXITING | VMX_PROC_USE_IO_BITMAPS |
          VMX_PROC_USE_MSR_BITMAPS | VMX_PROC_MONITOR_EXITING |
          VMX_PROC_PAUSE_EXITING;
    /* Secondary controls need EPT in L0: VMCS02 always uses EPT. */
    if (h->ept)
        may |= VMX_PROC_SECONDARY_CTLS;
    c->proc1 = NV_PROC_DEFAULT1 | (may & h->proc1);

    /* Secondary: EPT, VPID, unrestricted guest. */
    c->proc2_0 = 0;
    may = 0;
    if (h->ept) {
        may |= VMX_PROC2_EPT;
        if (h->vpid)
            may |= VMX_PROC2_VPID;
        if (h->unrestricted_guest)
            may |= VMX_PROC2_UNRESTRICTED_GUEST;
    }
    c->proc2_1 = may & h->proc2_1;

    c->exit0 = NV_EXIT_DEFAULT1;
    may = VMX_EXIT_HOST_ADDR_SPACE_SIZE | VMX_EXIT_ACK_INTR_ON_EXIT |
          VMX_EXIT_SAVE_EFER | VMX_EXIT_LOAD_EFER;
    c->exit1 = NV_EXIT_DEFAULT1 | (may & h->exit1);

    c->entry0 = NV_ENTRY_DEFAULT1;
    may = VMX_ENTRY_IA32E_MODE | VMX_ENTRY_LOAD_EFER;
    c->entry1 = NV_ENTRY_DEFAULT1 | (may & h->entry1);

    /* IA32_VMX_BASIC: revision, 4 KiB regions, WB, no TRUE_* MSRs, no
     * INS/OUTS instruction information, no dual-monitor treatment. */
    c->basic = NVMX_VMCS12_REVISION | (4096ULL << 32) | (6ULL << 50);

    /* IA32_VMX_MISC: EFER.LMA stored into "IA-32e mode guest" on exit
     * (bit 5), 4 CR3-target values; activity states other than active,
     * the preemption timer and VMWRITE to read-only fields are not
     * reported. */
    c->cr3_targets = 4;
    c->misc = (1ULL << 5) | ((uint64_t)c->cr3_targets << 16);

    /* In VMX operation PE, NE and PG are fixed to 1 and VMXE is fixed. */
    c->cr0_fixed0 = h->cr0_fixed0 | NV_CR0_PE | NV_CR0_NE | NV_CR0_PG;
    c->cr0_fixed1 = h->cr0_fixed1;
    c->cr4_fixed0 = h->cr4_fixed0 | NV_CR4_VMXE;
    c->cr4_fixed1 = (h->cr4_guest_allowed | NV_CR4_VMXE) & h->cr4_fixed1;

    /* Highest field index (encoding bits 9:1). */
    unsigned max_index = 0;
    for (unsigned i = 0; i < NV_FIELD_COUNT; i++) {
        unsigned idx = (nvmx_fields[i] >> 1) & 0x1FF;
        if (idx > max_index)
            max_index = idx;
    }
    c->vmcs_enum = (uint64_t)max_index << 1;

    /* EPT12 is walked in software and EPT02 always uses 4 KiB pages, so
     * EPT12 may use 2 MiB and 1 GiB pages whatever L0's hardware has. No
     * accessed/dirty flags, no execute-only. */
    c->ept_vpid_cap = 0;
    if (c->proc2_1 & VMX_PROC2_EPT)
        c->ept_vpid_cap |= NVMX_EPT_CAP_WALK4 | NVMX_EPT_CAP_UC |
                           NVMX_EPT_CAP_WB | NVMX_EPT_CAP_2M |
                           NVMX_EPT_CAP_1G | NVMX_EPT_CAP_INVEPT |
                           NVMX_EPT_CAP_INVEPT_SINGLE |
                           NVMX_EPT_CAP_INVEPT_ALL;
    if (c->proc2_1 & VMX_PROC2_VPID)
        c->ept_vpid_cap |= NVMX_VPID_CAP_INVVPID | NVMX_VPID_CAP_ADDR |
                           NVMX_VPID_CAP_SINGLE | NVMX_VPID_CAP_ALL |
                           NVMX_VPID_CAP_SINGLE_GLOBAL;

    c->maxphyaddr = h->maxphyaddr ? h->maxphyaddr : 36;
    c->linear_bits = h->linear_bits ? h->linear_bits : 48;
}

static uint64_t nv_ctl_msr(uint32_t must1, uint32_t may1)
{
    return (uint64_t)must1 | ((uint64_t)may1 << 32);
}

int nvmx_caps_rdmsr(const nvmx_caps_t *c, uint32_t msr, uint64_t *value)
{
    switch (msr) {
    case MSR_IA32_VMX_BASIC:            *value = c->basic;                          return 1;
    case MSR_IA32_VMX_PINBASED_CTLS:    *value = nv_ctl_msr(c->pin0, c->pin1);      return 1;
    case MSR_IA32_VMX_PROCBASED_CTLS:   *value = nv_ctl_msr(c->proc0, c->proc1);    return 1;
    case MSR_IA32_VMX_EXIT_CTLS:        *value = nv_ctl_msr(c->exit0, c->exit1);    return 1;
    case MSR_IA32_VMX_ENTRY_CTLS:       *value = nv_ctl_msr(c->entry0, c->entry1);  return 1;
    case MSR_IA32_VMX_MISC:             *value = c->misc;                           return 1;
    case MSR_IA32_VMX_CR0_FIXED0:       *value = c->cr0_fixed0;                     return 1;
    case MSR_IA32_VMX_CR0_FIXED1:       *value = c->cr0_fixed1;                     return 1;
    case MSR_IA32_VMX_CR4_FIXED0:       *value = c->cr4_fixed0;                     return 1;
    case MSR_IA32_VMX_CR4_FIXED1:       *value = c->cr4_fixed1;                     return 1;
    case MSR_IA32_VMX_VMCS_ENUM:        *value = c->vmcs_enum;                      return 1;
    case MSR_IA32_VMX_PROCBASED_CTLS2:
        /* Exists only if "activate secondary controls" may be 1. */
        if (!(c->proc1 & VMX_PROC_SECONDARY_CTLS))
            return -1;
        *value = nv_ctl_msr(c->proc2_0, c->proc2_1);
        return 1;
    case MSR_IA32_VMX_EPT_VPID_CAP:
        if (!(c->proc2_1 & (VMX_PROC2_EPT | VMX_PROC2_VPID)))
            return -1;
        *value = c->ept_vpid_cap;
        return 1;
    case MSR_IA32_VMX_TRUE_PINBASED_CTLS:   /* IA32_VMX_BASIC bit 55 is 0 */
    case MSR_IA32_VMX_TRUE_PROCBASED_CTLS:
    case MSR_IA32_VMX_TRUE_EXIT_CTLS:
    case MSR_IA32_VMX_TRUE_ENTRY_CTLS:
    case MSR_IA32_VMX_VMFUNC:               /* VM functions not reported */
    case MSR_IA32_VMX_PROCBASED_CTLS3:
        return -1;
    default:
        return 0;
    }
}

/* ===========================================================================
 * Instruction checks
 * ===========================================================================
 */

int nvmx_insn_precheck(const nvmx_cpu_t *s, uint32_t reason)
{
    bool compat = s->efer_lma && !s->cs_l;

    if (reason == VMX_EXIT_VMXON) {
        if (!s->cr0_pe || !s->cr4_vmxe || s->rflags_vm || compat)
            return NVMX_INSN_UD;
        if (s->cpl > 0)
            return NVMX_INSN_GP;
        return NVMX_INSN_OK;
    }
    if (!s->vmxon || !s->cr0_pe || s->rflags_vm || compat)
        return NVMX_INSN_UD;
    if (s->cpl > 0)
        return NVMX_INSN_GP;
    return NVMX_INSN_OK;
}

static bool nv_fixed_ok(uint64_t val, uint64_t fixed0, uint64_t fixed1)
{
    return (val & fixed0) == fixed0 && (val & ~fixed1) == 0;
}

bool nvmx_vmxon_cr_ok(const nvmx_caps_t *c, uint64_t cr0, uint64_t cr4)
{
    return nv_fixed_ok(cr0, c->cr0_fixed0, c->cr0_fixed1) &&
           nv_fixed_ok(cr4, c->cr4_fixed0, c->cr4_fixed1);
}

static bool nv_pa_ok(const nvmx_caps_t *c, uint64_t pa)
{
    return c->maxphyaddr >= 64 || (pa >> c->maxphyaddr) == 0;
}

bool nvmx_vmcs_ptr_ok(const nvmx_caps_t *c, uint64_t pa)
{
    return (pa & 0xFFF) == 0 && nv_pa_ok(c, pa);
}

bool nvmx_revision_ok(uint32_t rev)
{
    return rev == NVMX_VMCS12_REVISION;     /* bit 31 (shadow) clear too */
}

static bool nv_canonical(uint64_t va, unsigned bits)
{
    unsigned shift = 64 - bits;
    return (uint64_t)((int64_t)(va << shift) >> shift) == va;
}

static bool nv_ctl_ok(uint32_t val, uint32_t must1, uint32_t may1)
{
    return (val & must1) == must1 && (val & ~may1) == 0;
}

bool nvmx_eptp_ok(const nvmx_caps_t *c, uint64_t eptp)
{
    unsigned memtype = eptp & 7;
    if (!(memtype == 0 && (c->ept_vpid_cap & NVMX_EPT_CAP_UC)) &&
        !(memtype == 6 && (c->ept_vpid_cap & NVMX_EPT_CAP_WB)))
        return false;
    if (((eptp >> 3) & 7) != 3)                 /* 4-level walk */
        return false;
    if ((eptp & (1ULL << 6)) && !(c->ept_vpid_cap & NVMX_EPT_CAP_AD))
        return false;
    if (eptp & 0xF80)                           /* bits 11:7 */
        return false;
    return nv_pa_ok(c, eptp);
}

/* Exceptions that push an error code (protected mode). */
static bool nv_vector_has_error(unsigned vec)
{
    return vec == 8 || (vec >= 10 && vec <= 14) || vec == 17 || vec == 21;
}

int nvmx_check_controls(const nvmx_caps_t *c, const nvmx_vmcs12_t *v)
{
    const int bad = VMX_INSTR_ERROR_VMENTRY_INVALID_CTL;
    uint32_t pin = (uint32_t)F(VMCS_PIN_BASED_CTLS);
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2 = (proc & VMX_PROC_SECONDARY_CTLS)
                     ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    uint32_t exit = (uint32_t)F(VMCS_EXIT_CTLS);
    uint32_t entry = (uint32_t)F(VMCS_ENTRY_CTLS);

    if (!nv_ctl_ok(pin, c->pin0, c->pin1) ||
        !nv_ctl_ok(proc, c->proc0, c->proc1) ||
        !nv_ctl_ok(proc2, c->proc2_0, c->proc2_1) ||
        !nv_ctl_ok(exit, c->exit0, c->exit1) ||
        !nv_ctl_ok(entry, c->entry0, c->entry1))
        return bad;

    if (F(VMCS_CR3_TARGET_COUNT) > c->cr3_targets)
        return bad;

    if (proc & VMX_PROC_USE_IO_BITMAPS) {
        if (!nvmx_vmcs_ptr_ok(c, F(VMCS_IO_BITMAP_A)) ||
            !nvmx_vmcs_ptr_ok(c, F(VMCS_IO_BITMAP_B)))
            return bad;
    }
    if ((proc & VMX_PROC_USE_MSR_BITMAPS) &&
        !nvmx_vmcs_ptr_ok(c, F(VMCS_MSR_BITMAP)))
        return bad;

    if ((proc2 & VMX_PROC2_EPT) && !nvmx_eptp_ok(c, F(VMCS_EPTP)))
        return bad;
    if ((proc2 & VMX_PROC2_VPID) && F(VMCS_VPID) == 0)
        return bad;
    if ((proc2 & VMX_PROC2_UNRESTRICTED_GUEST) && !(proc2 & VMX_PROC2_EPT))
        return bad;

    /* The VM-entry MSR-load and VM-exit MSR-store/load areas are not
     * emulated: refuse rather than silently ignore them. */
    if (F(VMCS_EXIT_MSR_STORE_COUNT) || F(VMCS_EXIT_MSR_LOAD_COUNT) ||
        F(VMCS_ENTRY_MSR_LOAD_COUNT))
        return bad;

    uint32_t info = (uint32_t)F(VMCS_ENTRY_INTR_INFO);
    if (info & VMX_INTR_INFO_VALID) {
        unsigned type = (info >> 8) & 7;
        unsigned vec = info & 0xFF;
        bool pe = (F(VMCS_GUEST_CR0) & NV_CR0_PE) != 0;
        bool ec = (info & VMX_INTR_INFO_ERROR_CODE_VALID) != 0;

        if (info & 0x7FFFF000u)                 /* bits 30:12 */
            return bad;
        if (type == 1 || type == 7)             /* reserved / MTF event */
            return bad;
        if (type == 2 && vec != 2)
            return bad;
        if (type == 3 && vec > 31)
            return bad;
        if (ec != (type == 3 && pe && nv_vector_has_error(vec)))
            return bad;
        if (ec && (F(VMCS_ENTRY_EXCEPTION_ERRCODE) >> 16))
            return bad;
        if (type == 4 || type == 5 || type == 6) {
            uint64_t len = F(VMCS_ENTRY_INSTR_LEN);
            if (len < 1 || len > 15)
                return bad;
        }
    }
    return 0;
}

int nvmx_check_host_state(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                          bool l1_ia32e)
{
    const int bad = VMX_INSTR_ERROR_VMENTRY_INVALID_HOST;
    uint32_t exit = (uint32_t)F(VMCS_EXIT_CTLS);
    uint32_t entry = (uint32_t)F(VMCS_ENTRY_CTLS);
    bool host64 = (exit & VMX_EXIT_HOST_ADDR_SPACE_SIZE) != 0;
    uint64_t cr4 = F(VMCS_HOST_CR4);

    if (!nv_fixed_ok(F(VMCS_HOST_CR0), c->cr0_fixed0, c->cr0_fixed1) ||
        !nv_fixed_ok(cr4, c->cr4_fixed0, c->cr4_fixed1) ||
        !nv_pa_ok(c, F(VMCS_HOST_CR3)))
        return bad;

    if (host64 != l1_ia32e)
        return bad;
    if (!host64 && (entry & VMX_ENTRY_IA32E_MODE))
        return bad;
    if (host64 && !(cr4 & NV_CR4_PAE))
        return bad;

    if (exit & VMX_EXIT_LOAD_EFER) {
        uint64_t efer = F(VMCS_HOST_EFER);
        if (efer & ~(NV_EFER_SCE | NV_EFER_LME | NV_EFER_LMA | NV_EFER_NXE))
            return bad;
        if (!!(efer & NV_EFER_LMA) != host64 || !!(efer & NV_EFER_LME) != host64)
            return bad;
    }

    static const uint16_t sels[] = {
        VMCS_HOST_ES_SELECTOR, VMCS_HOST_CS_SELECTOR, VMCS_HOST_SS_SELECTOR,
        VMCS_HOST_DS_SELECTOR, VMCS_HOST_FS_SELECTOR, VMCS_HOST_GS_SELECTOR,
        VMCS_HOST_TR_SELECTOR,
    };
    for (unsigned i = 0; i < sizeof(sels) / sizeof(sels[0]); i++)
        if (F(sels[i]) & 7)                     /* RPL and TI */
            return bad;
    if (F(VMCS_HOST_CS_SELECTOR) == 0 || F(VMCS_HOST_TR_SELECTOR) == 0)
        return bad;
    if (!host64 && F(VMCS_HOST_SS_SELECTOR) == 0)
        return bad;

    if (host64) {
        static const uint16_t addrs[] = {
            VMCS_HOST_FS_BASE, VMCS_HOST_GS_BASE, VMCS_HOST_TR_BASE,
            VMCS_HOST_GDTR_BASE, VMCS_HOST_IDTR_BASE,
            VMCS_HOST_SYSENTER_ESP, VMCS_HOST_SYSENTER_EIP, VMCS_HOST_RIP,
        };
        for (unsigned i = 0; i < sizeof(addrs) / sizeof(addrs[0]); i++)
            if (!nv_canonical(F(addrs[i]), c->linear_bits))
                return bad;
    } else if (F(VMCS_HOST_RIP) >> 32) {
        return bad;
    }
    return 0;
}

/* Guest-state check codes (for the log; L1 sees exit reason 33). */
enum {
    NV_GS_OK = 0, NV_GS_CR0, NV_GS_CR4, NV_GS_PG_PE, NV_GS_IA32E_PAGING,
    NV_GS_PCIDE, NV_GS_CR3, NV_GS_DR7, NV_GS_EFER, NV_GS_RFLAGS,
    NV_GS_RFLAGS_VM, NV_GS_RFLAGS_IF, NV_GS_ACTIVITY, NV_GS_INTR_STATE,
    NV_GS_PENDING_DBG, NV_GS_LINK_PTR, NV_GS_CS, NV_GS_SS, NV_GS_TR,
    NV_GS_LDTR, NV_GS_BASE, NV_GS_RIP, NV_GS_DTR,
};

const char *nvmx_guest_check_name(int code)
{
    static const char *const names[] = {
        "ok", "CR0 fixed bits", "CR4 fixed bits", "CR0.PG without PE",
        "IA-32e mode without paging/PAE", "CR4.PCIDE outside IA-32e",
        "CR3 above MAXPHYADDR", "DR7 bits 63:32", "IA32_EFER",
        "RFLAGS reserved bits", "RFLAGS.VM", "RFLAGS.IF for an interrupt",
        "activity state", "interruptibility state",
        "pending debug exceptions", "VMCS link pointer", "CS", "SS", "TR",
        "LDTR", "segment base not canonical", "RIP", "GDTR/IDTR limit",
    };
    if (code < 0 || code >= (int)(sizeof(names) / sizeof(names[0])))
        return "?";
    return names[code];
}

int nvmx_check_guest_state(const nvmx_caps_t *c, const nvmx_vmcs12_t *v)
{
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2 = (proc & VMX_PROC_SECONDARY_CTLS)
                     ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    uint32_t entry = (uint32_t)F(VMCS_ENTRY_CTLS);
    bool ug = (proc2 & VMX_PROC2_UNRESTRICTED_GUEST) != 0;
    bool ia32e = (entry & VMX_ENTRY_IA32E_MODE) != 0;
    uint64_t cr0 = F(VMCS_GUEST_CR0), cr4 = F(VMCS_GUEST_CR4);
    uint64_t fixed0 = c->cr0_fixed0;

    if (ug)
        fixed0 &= ~(NV_CR0_PE | NV_CR0_PG);
    if (!nv_fixed_ok(cr0, fixed0, c->cr0_fixed1))
        return NV_GS_CR0;
    if ((cr0 & NV_CR0_PG) && !(cr0 & NV_CR0_PE))
        return NV_GS_PG_PE;
    if (!nv_fixed_ok(cr4, c->cr4_fixed0, c->cr4_fixed1))
        return NV_GS_CR4;
    if (ia32e && (!(cr0 & NV_CR0_PG) || !(cr4 & NV_CR4_PAE)))
        return NV_GS_IA32E_PAGING;
    if (!ia32e && (cr4 & NV_CR4_PCIDE))
        return NV_GS_PCIDE;
    if (!nv_pa_ok(c, F(VMCS_GUEST_CR3)))
        return NV_GS_CR3;
    if ((entry & VMX_ENTRY_LOAD_DEBUG_CTLS) && (F(VMCS_GUEST_DR7) >> 32))
        return NV_GS_DR7;

    if (entry & VMX_ENTRY_LOAD_EFER) {
        uint64_t efer = F(VMCS_GUEST_EFER);
        if (efer & ~(NV_EFER_SCE | NV_EFER_LME | NV_EFER_LMA | NV_EFER_NXE))
            return NV_GS_EFER;
        if (!!(efer & NV_EFER_LMA) != ia32e)
            return NV_GS_EFER;
        if ((cr0 & NV_CR0_PG) && !!(efer & NV_EFER_LME) != !!(efer & NV_EFER_LMA))
            return NV_GS_EFER;
    }

    uint64_t rflags = F(VMCS_GUEST_RFLAGS);
    if ((rflags & ((~0ULL << 22) | (1ULL << 15) | (1ULL << 5) | (1ULL << 3))) ||
        !(rflags & 2))
        return NV_GS_RFLAGS;
    if ((ia32e || !(cr0 & NV_CR0_PE)) && (rflags & NV_RFLAGS_VM))
        return NV_GS_RFLAGS_VM;

    uint32_t info = (uint32_t)F(VMCS_ENTRY_INTR_INFO);
    bool inject = (info & VMX_INTR_INFO_VALID) != 0;
    unsigned itype = (info >> 8) & 7;
    if (inject && itype == 0 && !(rflags & NV_RFLAGS_IF))
        return NV_GS_RFLAGS_IF;

    if (F(VMCS_GUEST_ACTIVITY_STATE) != VMX_GUEST_ACTIVITY_ACTIVE)
        return NV_GS_ACTIVITY;

    uint64_t intr = F(VMCS_GUEST_INTERRUPTIBILITY);
    if ((intr & ~0x1FULL) || (intr & 3) == 3)
        return NV_GS_INTR_STATE;
    if (!(rflags & NV_RFLAGS_IF) && (intr & VMX_INTERRUPTIBILITY_STI))
        return NV_GS_INTR_STATE;
    if (inject && itype == 0 && (intr & 3))
        return NV_GS_INTR_STATE;
    if (inject && itype == 2 && (intr & VMX_INTERRUPTIBILITY_MOV_SS))
        return NV_GS_INTR_STATE;

    if (F(VMCS_GUEST_PENDING_DBG_EXCPS) & ~0x1500FULL)
        return NV_GS_PENDING_DBG;

    if (F(VMCS_VMCS_LINK_PTR) != ~0ULL)
        return NV_GS_LINK_PTR;

    uint32_t csar = (uint32_t)F(VMCS_GUEST_CS_ACCESS_RIGHTS);
    uint32_t ssar = (uint32_t)F(VMCS_GUEST_SS_ACCESS_RIGHTS);
    uint32_t trar = (uint32_t)F(VMCS_GUEST_TR_ACCESS_RIGHTS);
    uint32_t ldar = (uint32_t)F(VMCS_GUEST_LDTR_ACCESS_RIGHTS);

    if ((csar & NV_AR_UNUSABLE) || (ia32e && (csar & NV_AR_L) && (csar & NV_AR_DB)))
        return NV_GS_CS;
    if (ug && !(cr0 & NV_CR0_PE) && ((ssar >> 5) & 3))
        return NV_GS_SS;

    unsigned trtype = trar & 0xF;
    if ((trar & NV_AR_UNUSABLE) || (trar & NV_AR_S) || !(trar & NV_AR_P) ||
        (ia32e ? trtype != 11 : (trtype != 3 && trtype != 11)) ||
        (F(VMCS_GUEST_TR_SELECTOR) & 4))
        return NV_GS_TR;
    if (!(ldar & NV_AR_UNUSABLE) &&
        ((ldar & 0xF) != 2 || (ldar & NV_AR_S) || !(ldar & NV_AR_P) ||
         (F(VMCS_GUEST_LDTR_SELECTOR) & 4)))
        return NV_GS_LDTR;

    if (ia32e) {
        if (!nv_canonical(F(VMCS_GUEST_FS_BASE), c->linear_bits) ||
            !nv_canonical(F(VMCS_GUEST_GS_BASE), c->linear_bits) ||
            !nv_canonical(F(VMCS_GUEST_TR_BASE), c->linear_bits) ||
            ((ldar & NV_AR_UNUSABLE) == 0 &&
             !nv_canonical(F(VMCS_GUEST_LDTR_BASE), c->linear_bits)) ||
            !nv_canonical(F(VMCS_GUEST_GDTR_BASE), c->linear_bits) ||
            !nv_canonical(F(VMCS_GUEST_IDTR_BASE), c->linear_bits))
            return NV_GS_BASE;
    }
    if (F(VMCS_GUEST_CS_BASE) >> 32)
        return NV_GS_BASE;

    uint64_t rip = F(VMCS_GUEST_RIP);
    if (ia32e && (csar & NV_AR_L)) {
        if (!nv_canonical(rip, c->linear_bits))
            return NV_GS_RIP;
    } else if (rip >> 32) {
        return NV_GS_RIP;
    }

    if ((F(VMCS_GUEST_GDTR_LIMIT) >> 16) || (F(VMCS_GUEST_IDTR_LIMIT) >> 16))
        return NV_GS_DTR;
    return NV_GS_OK;
}

int nvmx_invept_check(const nvmx_caps_t *c, uint64_t type,
                      const uint64_t desc[2])
{
    const int bad = VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID;
    switch (type) {
    case 1:     /* single-context */
        if (!(c->ept_vpid_cap & NVMX_EPT_CAP_INVEPT_SINGLE))
            return bad;
        return nvmx_eptp_ok(c, desc[0]) ? 0 : bad;
    case 2:     /* global */
        return (c->ept_vpid_cap & NVMX_EPT_CAP_INVEPT_ALL) ? 0 : bad;
    default:
        return bad;
    }
}

int nvmx_invvpid_check(const nvmx_caps_t *c, uint64_t type,
                       const uint64_t desc[2])
{
    const int bad = VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID;
    uint64_t vpid = desc[0] & 0xFFFF;

    if (desc[0] >> 16)                          /* bits 63:16 reserved */
        return bad;
    switch (type) {
    case 0:     /* individual address */
        if (!(c->ept_vpid_cap & NVMX_VPID_CAP_ADDR) || vpid == 0 ||
            !nv_canonical(desc[1], c->linear_bits))
            return bad;
        return 0;
    case 1:     /* single-context */
        return (c->ept_vpid_cap & NVMX_VPID_CAP_SINGLE) && vpid ? 0 : bad;
    case 2:     /* all-context */
        return (c->ept_vpid_cap & NVMX_VPID_CAP_ALL) ? 0 : bad;
    case 3:     /* single-context, retaining globals */
        return (c->ept_vpid_cap & NVMX_VPID_CAP_SINGLE_GLOBAL) && vpid ? 0 : bad;
    default:
        return bad;
    }
}

/* ===========================================================================
 * Control merge
 * ===========================================================================
 */

const uint16_t nvmx_guest_copy_fields[] = {
    VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_CS_SELECTOR, VMCS_GUEST_SS_SELECTOR,
    VMCS_GUEST_DS_SELECTOR, VMCS_GUEST_FS_SELECTOR, VMCS_GUEST_GS_SELECTOR,
    VMCS_GUEST_LDTR_SELECTOR, VMCS_GUEST_TR_SELECTOR,
    VMCS_GUEST_ES_BASE, VMCS_GUEST_CS_BASE, VMCS_GUEST_SS_BASE,
    VMCS_GUEST_DS_BASE, VMCS_GUEST_FS_BASE, VMCS_GUEST_GS_BASE,
    VMCS_GUEST_LDTR_BASE, VMCS_GUEST_TR_BASE,
    VMCS_GUEST_ES_LIMIT, VMCS_GUEST_CS_LIMIT, VMCS_GUEST_SS_LIMIT,
    VMCS_GUEST_DS_LIMIT, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_GS_LIMIT,
    VMCS_GUEST_LDTR_LIMIT, VMCS_GUEST_TR_LIMIT,
    VMCS_GUEST_ES_ACCESS_RIGHTS, VMCS_GUEST_CS_ACCESS_RIGHTS,
    VMCS_GUEST_SS_ACCESS_RIGHTS, VMCS_GUEST_DS_ACCESS_RIGHTS,
    VMCS_GUEST_FS_ACCESS_RIGHTS, VMCS_GUEST_GS_ACCESS_RIGHTS,
    VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMCS_GUEST_TR_ACCESS_RIGHTS,
    VMCS_GUEST_GDTR_BASE, VMCS_GUEST_GDTR_LIMIT,
    VMCS_GUEST_IDTR_BASE, VMCS_GUEST_IDTR_LIMIT,
    VMCS_GUEST_RSP, VMCS_GUEST_RIP, VMCS_GUEST_RFLAGS,
    VMCS_GUEST_INTERRUPTIBILITY, VMCS_GUEST_ACTIVITY_STATE,
    VMCS_GUEST_PENDING_DBG_EXCPS,
    VMCS_GUEST_SYSENTER_CS, VMCS_GUEST_SYSENTER_ESP, VMCS_GUEST_SYSENTER_EIP,
};
const unsigned nvmx_guest_copy_count =
    sizeof(nvmx_guest_copy_fields) / sizeof(nvmx_guest_copy_fields[0]);

/* Exiting controls L1 may set that are passed into VMCS02 unchanged (the
 * exit then goes to L1). */
#define NV_PROC_FROM_L1 (VMX_PROC_INTR_WINDOW_EXITING | VMX_PROC_INVLPG_EXITING | \
                         VMX_PROC_MWAIT_EXITING | VMX_PROC_RDPMC_EXITING |      \
                         VMX_PROC_RDTSC_EXITING | VMX_PROC_CR3_LOAD_EXITING |   \
                         VMX_PROC_CR3_STORE_EXITING | VMX_PROC_CR8_LOAD_EXITING | \
                         VMX_PROC_CR8_STORE_EXITING | VMX_PROC_MOV_DR_EXITING | \
                         VMX_PROC_MONITOR_EXITING | VMX_PROC_PAUSE_EXITING)

/* L0's per-level controls that are not inherited from VMCS01. */
#define NV_PROC_L0_ONLY (VMX_PROC_USE_IO_BITMAPS | VMX_PROC_USE_MSR_BITMAPS |   \
                         VMX_PROC_TSC_OFFSETTING | VMX_PROC_INTR_WINDOW_EXITING | \
                         VMX_PROC_NMI_WINDOW_EXITING | VMX_PROC_CR3_LOAD_EXITING | \
                         VMX_PROC_CR3_STORE_EXITING | VMX_PROC_MONITOR_TRAP_FLAG)

static uint32_t nv_adjust(uint32_t v, uint32_t must1, uint32_t may1)
{
    return (v | must1) & may1;
}

void nvmx_merge_controls(const nvmx_vmcs12_t *v, const nvmx_l0_ctls_t *l0,
                         nvmx_ctls02_t *o)
{
    uint32_t pin12 = (uint32_t)F(VMCS_PIN_BASED_CTLS);
    uint32_t proc12 = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2_12 = (proc12 & VMX_PROC_SECONDARY_CTLS)
                        ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    uint32_t entry12 = (uint32_t)F(VMCS_ENTRY_CTLS);

    /* Pin: L0 keeps external-interrupt and NMI exiting (physical events
     * belong to L0); L1's choices add to them. */
    o->pin = nv_adjust(l0->pin | (pin12 & (VMX_PIN_EXTERNAL_INTR | VMX_PIN_NMI_EXITING)),
                       l0->pin0, l0->pin1);

    /* Primary: every I/O port and MSR exits (L1's bitmaps are consulted on
     * the exit), HLT always exits (L0 must see a halted L2), plus the
     * exits L1 asked for. */
    uint32_t proc = (l0->proc & ~(uint32_t)NV_PROC_L0_ONLY) | (proc12 & NV_PROC_FROM_L1) |
                    VMX_PROC_HLT_EXITING | VMX_PROC_UNCOND_IO_EXITING |
                    VMX_PROC_SECONDARY_CTLS;
    o->tsc_offset = 0;
    if (l0->proc & VMX_PROC_TSC_OFFSETTING)
        o->tsc_offset += l0->tsc_offset;
    if (proc12 & VMX_PROC_TSC_OFFSETTING)
        o->tsc_offset += F(VMCS_TSC_OFFSET);
    if ((l0->proc | proc12) & VMX_PROC_TSC_OFFSETTING)
        proc |= VMX_PROC_TSC_OFFSETTING;
    o->proc = nv_adjust(proc, l0->proc0, l0->proc1);

    /* Secondary: L0 always translates L2 with EPT (EPT02, or EPT01 itself
     * when L1 does not use EPT); unrestricted guest only if L1 asked. */
    uint32_t proc2 = VMX_PROC2_EPT | (proc2_12 & VMX_PROC2_UNRESTRICTED_GUEST);
    if (l0->vpid02)
        proc2 |= VMX_PROC2_VPID;
    o->proc2 = nv_adjust(proc2, l0->proc2_0, l0->proc2_1);
    o->use_ept12 = (proc2_12 & VMX_PROC2_EPT) != 0;

    o->exception_bitmap = l0->exception_bitmap | (uint32_t)F(VMCS_EXCEPTION_BITMAP);
    if (l0->exception_bitmap & (1u << 14)) {
        o->pf_mask = 0;                 /* every #PF exits */
        o->pf_match = 0;
    } else {
        o->pf_mask = (uint32_t)F(VMCS_PAGE_FAULT_ERROR_MASK);
        o->pf_match = (uint32_t)F(VMCS_PAGE_FAULT_ERROR_MATCH);
    }
    o->cr3_target_count = (o->proc & VMX_PROC_CR3_LOAD_EXITING) &&
                          (proc12 & VMX_PROC_CR3_LOAD_EXITING)
                          ? (uint32_t)F(VMCS_CR3_TARGET_COUNT) : 0;

    /* L0 owns every CR0/CR4 bit in VMCS02: a write either goes to L1 (a
     * bit L1 owns changes) or L0 emulates it for L2. L2 reads L1's read
     * shadow for L1's bits and its own value for the others. */
    uint64_t m0 = F(VMCS_CR0_GUEST_HOST_MASK), m4 = F(VMCS_CR4_GUEST_HOST_MASK);
    o->cr0_mask = ~0ULL;
    o->cr4_mask = ~0ULL;
    o->cr0_shadow = (F(VMCS_CR0_READ_SHADOW) & m0) | (F(VMCS_GUEST_CR0) & ~m0);
    o->cr4_shadow = (F(VMCS_CR4_READ_SHADOW) & m4) | (F(VMCS_GUEST_CR4) & ~m4);

    o->exit = l0->exit;
    o->entry = nv_adjust((l0->entry & ~(uint32_t)VMX_ENTRY_IA32E_MODE) |
                         (entry12 & VMX_ENTRY_IA32E_MODE),
                         l0->entry0, l0->entry1);
}

/* ===========================================================================
 * L2 exit routing
 * ===========================================================================
 */

static bool nv_bitmap_bit(nvmx_read_fn rd, void *ctx, uint64_t base,
                          uint64_t bit, bool *set)
{
    uint8_t b;
    if (!rd || !rd(ctx, base + bit / 8, &b, 1))
        return false;
    *set = (b >> (bit % 8)) & 1;
    return true;
}

static int nv_io_owner(const nvmx_vmcs12_t *v, const nvmx_exit_t *e,
                       nvmx_read_fn rd, void *ctx)
{
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    if (!(proc & VMX_PROC_USE_IO_BITMAPS))
        return (proc & VMX_PROC_UNCOND_IO_EXITING) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;

    uint32_t port = (uint32_t)(e->qual >> 16) & 0xFFFF;
    uint32_t size = (uint32_t)(e->qual & 7) + 1;
    for (uint32_t p = port; p < port + size; p++) {
        bool set;
        if (p > 0xFFFF)                         /* wraps: always exits */
            return NVMX_EXIT_TO_L1;
        uint64_t base = p < 0x8000 ? F(VMCS_IO_BITMAP_A) : F(VMCS_IO_BITMAP_B);
        if (!nv_bitmap_bit(rd, ctx, base, p & 0x7FFF, &set) || set)
            return NVMX_EXIT_TO_L1;
    }
    return NVMX_EXIT_TO_L0;
}

static int nv_msr_owner(const nvmx_vmcs12_t *v, const nvmx_exit_t *e,
                        nvmx_read_fn rd, void *ctx)
{
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    if (!(proc & VMX_PROC_USE_MSR_BITMAPS))
        return NVMX_EXIT_TO_L1;

    /* Bit offsets in the 4 KiB bitmap: read low 0x000, read high 0x400,
     * write low 0x800, write high 0xC00 (bytes). */
    uint64_t off;
    uint32_t msr = e->msr;
    if (msr <= 0x1FFF) {
        off = 0;
    } else if (msr >= 0xC0000000u && msr <= 0xC0001FFFu) {
        off = 0x400 * 8;
        msr -= 0xC0000000u;
    } else {
        return NVMX_EXIT_TO_L1;
    }
    if (e->reason == VMX_EXIT_WRMSR)
        off += 0x800 * 8;

    bool set;
    if (!nv_bitmap_bit(rd, ctx, F(VMCS_MSR_BITMAP), off + msr, &set) || set)
        return NVMX_EXIT_TO_L1;
    return NVMX_EXIT_TO_L0;
}

static int nv_cr_owner(const nvmx_vmcs12_t *v, const nvmx_exit_t *e)
{
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    unsigned cr = e->qual & 0xF;
    unsigned type = (e->qual >> 4) & 3;
    uint64_t m0 = F(VMCS_CR0_GUEST_HOST_MASK), s0 = F(VMCS_CR0_READ_SHADOW);

    switch (type) {
    case 0:                                     /* MOV to CR */
        if (cr == 0)
            return ((e->cr_src ^ s0) & m0) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;
        if (cr == 4)
            return ((e->cr_src ^ F(VMCS_CR4_READ_SHADOW)) &
                    F(VMCS_CR4_GUEST_HOST_MASK)) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;
        if (cr == 3) {
            if (!(proc & VMX_PROC_CR3_LOAD_EXITING))
                return NVMX_EXIT_TO_L0;
            uint64_t n = F(VMCS_CR3_TARGET_COUNT);
            for (uint64_t i = 0; i < n && i < 4; i++)
                if (F(VMCS_CR3_TARGET_VALUE0 + 2 * (uint32_t)i) == e->cr_src)
                    return NVMX_EXIT_TO_L0;
            return NVMX_EXIT_TO_L1;
        }
        if (cr == 8)
            return (proc & VMX_PROC_CR8_LOAD_EXITING) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;
        return NVMX_EXIT_TO_L1;
    case 1:                                     /* MOV from CR */
        if (cr == 3)
            return (proc & VMX_PROC_CR3_STORE_EXITING) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;
        if (cr == 8)
            return (proc & VMX_PROC_CR8_STORE_EXITING) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;
        return NVMX_EXIT_TO_L1;
    case 2:                                     /* CLTS */
        return ((m0 & NV_CR0_TS) && (s0 & NV_CR0_TS)) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0;
    default: {                                  /* LMSW */
        uint64_t src = (e->qual >> 16) & 0xF;
        if ((m0 & NV_CR0_PE) && !(s0 & NV_CR0_PE) && (src & NV_CR0_PE))
            return NVMX_EXIT_TO_L1;
        if ((m0 & 0xE) & (src ^ s0))
            return NVMX_EXIT_TO_L1;
        return NVMX_EXIT_TO_L0;
    }
    }
}

int nvmx_exit_owner(const nvmx_vmcs12_t *v, const nvmx_exit_t *e,
                    nvmx_read_fn rd, void *ctx)
{
    uint32_t pin = (uint32_t)F(VMCS_PIN_BASED_CTLS);
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2 = (proc & VMX_PROC_SECONDARY_CTLS)
                     ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    (void)pin;

#define BY_L1(ctl) (((ctl)) ? NVMX_EXIT_TO_L1 : NVMX_EXIT_TO_L0)

    if (e->entry_failure)
        return NVMX_EXIT_TO_L1;

    switch (e->reason) {
    case VMX_EXIT_EXCEPTION_NMI: {
        unsigned type = (e->intr_info >> 8) & 7;
        unsigned vec = e->intr_info & 0xFF;
        if (type == 2)                          /* NMI: a physical event */
            return NVMX_EXIT_TO_L0;
        uint32_t bitmap = (uint32_t)F(VMCS_EXCEPTION_BITMAP);
        bool bit = (bitmap >> vec) & 1;
        if (vec == 14) {
            bool match = (e->intr_error & (uint32_t)F(VMCS_PAGE_FAULT_ERROR_MASK)) ==
                         (uint32_t)F(VMCS_PAGE_FAULT_ERROR_MATCH);
            return BY_L1(bit == match);
        }
        return BY_L1(bit);
    }
    case VMX_EXIT_EXTERNAL_INTR:                /* physical: L0's */
    case VMX_EXIT_INIT_SIGNAL:
    case VMX_EXIT_SIPI:
    case VMX_EXIT_IO_SMI:
    case VMX_EXIT_OTHER_SMI:
    case VMX_EXIT_PREEMPTION_TIMER:
    case VMX_EXIT_MONITOR_TRAP_FLAG:
    case VMX_EXIT_TPR_BELOW_THRESHOLD:
    case VMX_EXIT_APIC_ACCESS:
    case VMX_EXIT_VIRT_EOI:
    case VMX_EXIT_APIC_WRITE:
        return NVMX_EXIT_TO_L0;

    case VMX_EXIT_INTR_WINDOW:  return BY_L1(proc & VMX_PROC_INTR_WINDOW_EXITING);
    case VMX_EXIT_NMI_WINDOW:   return BY_L1(proc & VMX_PROC_NMI_WINDOW_EXITING);
    case VMX_EXIT_HLT:          return BY_L1(proc & VMX_PROC_HLT_EXITING);
    case VMX_EXIT_INVLPG:       return BY_L1(proc & VMX_PROC_INVLPG_EXITING);
    case VMX_EXIT_RDPMC:        return BY_L1(proc & VMX_PROC_RDPMC_EXITING);
    case VMX_EXIT_RDTSC:
    case VMX_EXIT_RDTSCP:       return BY_L1(proc & VMX_PROC_RDTSC_EXITING);
    case VMX_EXIT_DR_ACCESS:    return BY_L1(proc & VMX_PROC_MOV_DR_EXITING);
    case VMX_EXIT_MWAIT:        return BY_L1(proc & VMX_PROC_MWAIT_EXITING);
    case VMX_EXIT_MONITOR:      return BY_L1(proc & VMX_PROC_MONITOR_EXITING);
    case VMX_EXIT_PAUSE:        return BY_L1(proc & VMX_PROC_PAUSE_EXITING);
    case VMX_EXIT_WBINVD:       return BY_L1(proc2 & VMX_PROC2_WBINVD_EXITING);

    case VMX_EXIT_CR_ACCESS:    return nv_cr_owner(v, e);
    case VMX_EXIT_IO_INSTR:     return nv_io_owner(v, e, rd, ctx);
    case VMX_EXIT_RDMSR:
    case VMX_EXIT_WRMSR:        return nv_msr_owner(v, e, rd, ctx);

    case VMX_EXIT_EPT_VIOLATION:
    case VMX_EXIT_EPT_MISCONFIG:
        /* Without EPT12, L2's guest-physical space is L1's: L0 handles
         * the fault as it would for L1. */
        return (proc2 & VMX_PROC2_EPT) ? NVMX_EXIT_EPT : NVMX_EXIT_TO_L0;

    default:
        /* Unconditional exits (CPUID, GETSEC, INVD, VMCALL and the VMX
         * instructions, XSETBV, task switch, triple fault, ...). */
        return NVMX_EXIT_TO_L1;
    }
#undef BY_L1
}

void nvmx_vmexit_record(nvmx_vmcs12_t *v, const nvmx_exit_rec_t *r)
{
    nvmx_set(v, VMCS_EXIT_REASON, r->reason);
    nvmx_set(v, VMCS_EXIT_QUALIFICATION, r->qual);
    nvmx_set(v, VMCS_GUEST_LINEAR_ADDR, r->guest_linear);
    nvmx_set(v, VMCS_GUEST_PHYS_ADDR, r->guest_phys);
    nvmx_set(v, VMCS_EXIT_INTR_INFO, r->intr_info);
    nvmx_set(v, VMCS_EXIT_INTR_ERROR_CODE, r->intr_error);
    nvmx_set(v, VMCS_IDT_VECTORING_INFO, r->idt_info);
    nvmx_set(v, VMCS_IDT_VECTORING_ERROR_CODE, r->idt_error);
    nvmx_set(v, VMCS_EXIT_INSTR_LEN, r->instr_len);
    nvmx_set(v, VMCS_EXIT_INSTR_INFO, r->instr_info);
    nvmx_set(v, VMCS_ENTRY_INTR_INFO,
             F(VMCS_ENTRY_INTR_INFO) & ~(uint64_t)VMX_INTR_INFO_VALID);
}

void nvmx_load_host_state(const nvmx_vmcs12_t *v, uint64_t cur_cr0,
                          uint64_t cur_efer, nvmx_l1_state_t *s)
{
    uint32_t exit = (uint32_t)F(VMCS_EXIT_CTLS);
    bool host64 = (exit & VMX_EXIT_HOST_ADDR_SPACE_SIZE) != 0;

    /* CR0: ET, CD, NW and the reserved bits 63:32, 28:19, 17, 15:6 keep
     * their values (SDM 28.5.1). */
    const uint64_t keep = (1ULL << 4) | (1ULL << 29) | (1ULL << 30) |
                          (0xFFFFFFFFULL << 32) | (0x3FFULL << 19) |
                          (1ULL << 17) | (0x3FFULL << 6);
    s->cr0 = (F(VMCS_HOST_CR0) & ~keep) | (cur_cr0 & keep);
    s->cr3 = F(VMCS_HOST_CR3);
    s->cr4 = F(VMCS_HOST_CR4);
    s->ia32e = host64;
    if (exit & VMX_EXIT_LOAD_EFER) {
        s->efer = F(VMCS_HOST_EFER);
    } else {
        s->efer = cur_efer & ~(NV_EFER_LME | NV_EFER_LMA);
        if (host64)
            s->efer |= NV_EFER_LME | NV_EFER_LMA;
    }

    static const uint16_t sel_fields[8] = {
        VMCS_HOST_ES_SELECTOR, VMCS_HOST_CS_SELECTOR, VMCS_HOST_SS_SELECTOR,
        VMCS_HOST_DS_SELECTOR, VMCS_HOST_FS_SELECTOR, VMCS_HOST_GS_SELECTOR,
        0 /* LDTR */, VMCS_HOST_TR_SELECTOR,
    };
    for (int i = 0; i < 8; i++) {
        nvmx_seg_t *g = &s->seg[i];
        g->sel = sel_fields[i] ? (uint16_t)F(sel_fields[i]) : 0;
        g->base = 0;
        g->limit = 0xFFFFFFFFu;
        if (i == 1) {                           /* CS */
            g->ar = 0xB | NV_AR_S | NV_AR_P | (1u << 15) |
                    (host64 ? NV_AR_L : NV_AR_DB);
        } else if (i == 6) {                    /* LDTR: unusable */
            g->ar = NV_AR_UNUSABLE;
            g->limit = 0;
        } else if (i == 7) {                    /* TR: busy 64/32-bit TSS */
            g->ar = 0xB | NV_AR_P;
            g->limit = 0x67;
            g->base = F(VMCS_HOST_TR_BASE);
        } else {
            g->ar = g->sel ? (0x3 | NV_AR_S | NV_AR_P | NV_AR_DB | (1u << 15))
                           : NV_AR_UNUSABLE;
        }
    }
    s->seg[4].base = F(VMCS_HOST_FS_BASE);
    s->seg[5].base = F(VMCS_HOST_GS_BASE);

    s->gdtr_base = F(VMCS_HOST_GDTR_BASE);
    s->idtr_base = F(VMCS_HOST_IDTR_BASE);
    s->gdtr_limit = 0xFFFF;
    s->idtr_limit = 0xFFFF;
    s->rip = F(VMCS_HOST_RIP);
    s->rsp = F(VMCS_HOST_RSP);
    s->rflags = 0x2;
    s->dr7 = 0x400;
    s->sysenter_cs = F(VMCS_HOST_SYSENTER_CS);
    s->sysenter_esp = F(VMCS_HOST_SYSENTER_ESP);
    s->sysenter_eip = F(VMCS_HOST_SYSENTER_EIP);
}

/* ===========================================================================
 * Nested EPT
 * ===========================================================================
 */

static uint64_t nv_addr_mask(unsigned maxphy)
{
    uint64_t top = maxphy >= 52 ? (1ULL << 52) : (1ULL << maxphy);
    return (top - 1) & ~0xFFFULL;
}

void nvmx_ept_walk(nvmx_read_fn rd, void *ctx, uint64_t eptp, uint64_t gpa,
                   unsigned maxphy, uint64_t cap, nvmx_ept_walk_t *w)
{
    uint64_t amask = nv_addr_mask(maxphy);
    /* Bits 51:MAXPHYADDR are reserved in every entry. */
    uint64_t rsvd = (((1ULL << 52) - 1) & ~0xFFFULL) & ~amask;
    uint64_t table = eptp & amask;
    uint8_t perms = 7;

    w->status = NVMX_EPT_OK;
    w->pa = 0;
    w->level = 0;
    w->memtype = 0;

    for (int level = 4; level >= 1; level--) {
        unsigned shift = 12 + 9 * (unsigned)(level - 1);
        uint64_t e;

        if (!rd(ctx, table + ((gpa >> shift) & 0x1FF) * 8, &e, 8)) {
            w->status = NVMX_EPT_MISCONFIG;     /* table outside RAM */
            w->perms = 0;
            return;
        }
        uint8_t rwx = e & 7;
        if (rwx == 0) {                         /* not present */
            w->status = NVMX_EPT_VIOLATION;
            w->perms = 0;
            return;
        }
        bool leaf = level == 1 || (e & 0x80);
        bool bad = ((rwx & 2) && !(rwx & 1)) ||                 /* W, no R */
                   (rwx == 4 && !(cap & NVMX_EPT_CAP_EXEC_ONLY)) ||
                   (e & rsvd) ||
                   (level == 4 && (e & 0x80)) ||
                   (level == 3 && (e & 0x80) && !(cap & NVMX_EPT_CAP_1G)) ||
                   (level == 2 && (e & 0x80) && !(cap & NVMX_EPT_CAP_2M));
        if (!bad && !leaf && (e & 0xF8))        /* bits 7:3 of non-leaf */
            bad = true;
        if (!bad && leaf) {
            unsigned mt = (e >> 3) & 7;
            if (mt == 2 || mt == 3 || mt == 7)
                bad = true;
            /* A large page's address bits below its size are reserved. */
            if (level > 1 && (e & amask & ((1ULL << shift) - 1)))
                bad = true;
        }
        if (bad) {
            w->status = NVMX_EPT_MISCONFIG;
            w->perms = 0;
            return;
        }

        perms &= rwx;
        if (leaf) {
            uint64_t page = 1ULL << shift;
            w->pa = (e & amask & ~(page - 1)) | (gpa & (page - 1));
            w->perms = perms;
            w->level = (uint8_t)level;
            w->memtype = (e >> 3) & 7;
            return;
        }
        table = e & amask;
    }
}

static bool nv_allows(uint8_t perms, unsigned access)
{
    return (access & 7 & ~perms) == 0;
}

void nvmx_ept_compose(nvmx_read_fn rd12, void *ctx12, uint64_t eptp12,
                      uint64_t cap12,
                      nvmx_read_fn rd01, void *ctx01, uint64_t eptp01,
                      uint64_t cap01, unsigned maxphy,
                      uint64_t gpa2, unsigned access, nvmx_ept_comp_t *out)
{
    nvmx_ept_walk_t w12, w01;

    out->gpa1 = 0;
    out->hpa = 0;
    out->perms = 0;
    out->perms12 = 0;
    out->memtype = 0;

    nvmx_ept_walk(rd12, ctx12, eptp12, gpa2, maxphy, cap12, &w12);
    out->perms12 = w12.perms;
    if (w12.status == NVMX_EPT_MISCONFIG) {
        out->status = NVMX_EPT_MISCONFIG;
        return;
    }
    if (w12.status != NVMX_EPT_OK || !nv_allows(w12.perms, access)) {
        out->status = NVMX_EPT_VIOLATION;
        return;
    }
    out->gpa1 = w12.pa;

    nvmx_ept_walk(rd01, ctx01, eptp01, w12.pa, maxphy, cap01, &w01);
    if (w01.status != NVMX_EPT_OK || !nv_allows(w01.perms, access)) {
        out->status = NVMX_EPT_L0_MISS;
        return;
    }
    out->status = NVMX_EPT_OK;
    out->hpa = w01.pa & ~0xFFFULL;
    out->perms = w12.perms & w01.perms;
    out->memtype = w01.memtype;
}

uint64_t nvmx_ept_violation_qual(uint64_t hw_qual, uint8_t perms12)
{
    return (hw_qual & (0x7ULL | (1ULL << 7) | (1ULL << 8) | (1ULL << 12))) |
           ((uint64_t)(perms12 & 7) << 3);
}
