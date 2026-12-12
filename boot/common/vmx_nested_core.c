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
 * VM-entry checks made on VMCS12 by VMLAUNCH/VMRESUME, in SDM order (Vol.
 * 3C, 26.2-26.3; each function below cites its sections). The processor
 * checks VMCS02 again when L0 enters it; a failure there reaches L1 too.
 *
 *  Controls, 26.2.1 (VMfailValid 7) - nvmx_check_controls()
 *   - pin, primary, secondary (when activated), exit and entry controls
 *     against the allowed-0/allowed-1 settings reported to L1 (the TRUE_*
 *     MSRs, so CR3-load/store exiting, "save debug controls" and "load
 *     debug controls" may be 0)
 *   - CR3-target count; I/O, MSR, VMREAD and VMWRITE bitmaps page-aligned
 *     within MAXPHYADDR
 *   - TPR shadow: virtual-APIC page, TPR threshold bits 31:4, threshold
 *     against VTPR in L1's virtual-APIC page; x2APIC / APIC-register
 *     virtualization / virtual-interrupt delivery need the TPR shadow;
 *     APIC-access page; posted-interrupt rules
 *   - virtual NMIs need NMI exiting, NMI-window exiting needs virtual NMIs
 *   - VPID non-zero; EPTP (memory type UC/WB as reported, 4-level walk,
 *     A/D only when reported, reserved bits, MAXPHYADDR); unrestricted
 *     guest needs EPT
 *   - "save VMX-preemption timer value" needs the timer
 *   - MSR-load/store areas 16-byte aligned, the whole area within
 *     MAXPHYADDR
 *   - event injection: type, vector, deliver-error-code against type,
 *     vector and CR0.PE, error-code bits 31:16, reserved bits 30:12,
 *     instruction length 1-15 for software events
 *  Host state, 26.2.2-26.2.4 (VMfailValid 8) - nvmx_check_host_state()
 *   - CR0/CR4 fixed bits, CR4.CET needs CR0.WP, CR3 within MAXPHYADDR
 *   - SYSENTER ESP/EIP canonical, IA32_PAT (when loaded), IA32_EFER (when
 *     loaded): reserved bits, LMA/LME equal to the host address-space size
 *   - selectors RPL/TI 0, CS and TR non-null, SS non-null in a 32-bit host
 *   - FS/GS/TR/GDTR/IDTR bases canonical
 *   - "host address-space size" equal to L1's IA-32e mode; a 32-bit host
 *     forbids "IA-32e mode guest", CR4.PCIDE and RIP bits 63:32; a 64-bit
 *     host needs CR4.PAE and a canonical RIP
 *  Guest state, 26.3.1 (a VM-entry-failure exit, reason 33, with the exit
 *  qualification of 27.8) - nvmx_check_guest_state()
 *   - CR0/CR4 fixed bits (PE/PG exempt with unrestricted guest), PG needs
 *     PE, CET needs WP, IA-32e needs PG and PAE, PCIDE only in IA-32e, CR3
 *     width, IA32_DEBUGCTL and DR7 (with "load debug controls"), SYSENTER
 *     ESP/EIP canonical, IA32_PAT and IA32_EFER (when loaded)
 *   - segment registers: TR/LDTR TI, SS.RPL = CS.RPL; virtual-8086 bases,
 *     limits and access rights; canonical TR/FS/GS/LDTR bases, CS/SS/DS/ES
 *     bases bits 63:32; CS type (3 only with unrestricted guest), S, P,
 *     DPL against SS.DPL by type, L with D/B, reserved bits; SS type, DPL
 *     against RPL and against real mode; DS/ES/FS/GS type, S, P, DPL
 *     against RPL; TR and LDTR type, S, P; limit against granularity for
 *     every usable register
 *   - GDTR/IDTR bases canonical, limits bits 31:16
 *   - RIP width (canonical with CS.L in IA-32e), RFLAGS reserved bits and
 *     bit 1, VM only in protected non-IA-32e mode, IF for an injected
 *     external interrupt
 *   - activity state (active, or HLT when reported, with SS.DPL 0 and the
 *     events HLT may be injected with), interruptibility reserved bits and
 *     STI/MOV-SS combinations, NMI injection under virtual-NMI blocking
 *     (qualification 3), pending debug exceptions (reserved bits, BS
 *     against TF and BTF)
 *   - VMCS link pointer: ~0, or a VMCS in RAM whose shadow-VMCS indicator
 *     matches "VMCS shadowing" (qualification 4)
 *   - PDPTEs of a PAE guest (from the VMCS with EPT, else from guest CR3):
 *     reserved bits of present entries (qualification 2)
 *  Not checked here: what the processor's own check of VMCS02 covers
 *  (bit 16 of the pending debug exceptions, RTM; SMM and enclave state,
 *  neither of which is reported to L1).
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
#define NV_RFLAGS_TF    (1ULL << 8)
#define NV_CR0_WP       (1ULL << 16)
#define NV_CR4_CET      (1ULL << 23)
#define NV_MISC_HLT     (1ULL << 6)

#define NV_AR_L         (1u << 13)
#define NV_AR_DB        (1u << 14)
#define NV_AR_S         (1u << 4)
#define NV_AR_P         (1u << 7)
#define NV_AR_UNUSABLE  (1u << 16)

/* Default1 controls of the non-TRUE capability MSRs (SDM Vol. 3D A.2-A.5).
 * The TRUE_* MSRs let L1 clear CR3-load/store exiting and save/load debug
 * controls; the others stay must-be-1. */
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
    VMCS_VPID, VMCS_POSTED_INTR_NV,
    VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_CS_SELECTOR, VMCS_GUEST_SS_SELECTOR,
    VMCS_GUEST_DS_SELECTOR, VMCS_GUEST_FS_SELECTOR, VMCS_GUEST_GS_SELECTOR,
    VMCS_GUEST_LDTR_SELECTOR, VMCS_GUEST_TR_SELECTOR, VMCS_GUEST_INTR_STATUS,
    VMCS_HOST_ES_SELECTOR, VMCS_HOST_CS_SELECTOR, VMCS_HOST_SS_SELECTOR,
    VMCS_HOST_DS_SELECTOR, VMCS_HOST_FS_SELECTOR, VMCS_HOST_GS_SELECTOR,
    VMCS_HOST_TR_SELECTOR,
    VMCS_IO_BITMAP_A, VMCS_IO_BITMAP_B, VMCS_MSR_BITMAP,
    VMCS_EXIT_MSR_STORE_ADDR, VMCS_EXIT_MSR_LOAD_ADDR, VMCS_ENTRY_MSR_LOAD_ADDR,
    VMCS_EXECUTIVE_VMCS_PTR, VMCS_TSC_OFFSET, VMCS_VIRTUAL_APIC_PAGE,
    VMCS_APIC_ACCESS_ADDR, VMCS_POSTED_INTR_DESC, VMCS_EPTP,
    VMCS_EOI_EXIT_BITMAP0, VMCS_EOI_EXIT_BITMAP1, VMCS_EOI_EXIT_BITMAP2,
    VMCS_EOI_EXIT_BITMAP3, VMCS_VMREAD_BITMAP, VMCS_VMWRITE_BITMAP,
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
    VMCS_GUEST_SYSENTER_CS, VMCS_PREEMPTION_TIMER,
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

    /* Pin-based: external-interrupt and NMI exiting; virtual NMIs and the
     * VMX-preemption timer when L0's processor has them (VMCS02 uses the
     * real ones). The timer also needs "save VMX-preemption timer value"
     * in L0, to know how much of L1's value L2 used. */
    c->pin0 = NV_PIN_DEFAULT1;
    may = VMX_PIN_EXTERNAL_INTR | VMX_PIN_NMI_EXITING | VMX_PIN_VIRTUAL_NMIS;
    if (h->exit1 & VMX_EXIT_SAVE_PREEMPT_TIMER)
        may |= VMX_PIN_PREEMPTION_TIMER;
    c->pin1 = NV_PIN_DEFAULT1 | (may & h->pin1);

    /* Primary: the exits nvmx_exit_owner() can route. CR3-load/store
     * exiting may be 0 (TRUE_PROCBASED_CTLS). */
    c->proc0 = NV_PROC_DEFAULT1 & ~(uint32_t)(VMX_PROC_CR3_LOAD_EXITING |
                                              VMX_PROC_CR3_STORE_EXITING);
    may = VMX_PROC_INTR_WINDOW_EXITING | VMX_PROC_TSC_OFFSETTING |
          VMX_PROC_HLT_EXITING | VMX_PROC_INVLPG_EXITING |
          VMX_PROC_MWAIT_EXITING | VMX_PROC_RDPMC_EXITING |
          VMX_PROC_RDTSC_EXITING | VMX_PROC_CR3_LOAD_EXITING |
          VMX_PROC_CR3_STORE_EXITING | VMX_PROC_CR8_LOAD_EXITING |
          VMX_PROC_CR8_STORE_EXITING | VMX_PROC_MOV_DR_EXITING |
          VMX_PROC_UNCOND_IO_EXITING | VMX_PROC_USE_IO_BITMAPS |
          VMX_PROC_USE_MSR_BITMAPS | VMX_PROC_MONITOR_EXITING |
          VMX_PROC_PAUSE_EXITING;
    /* NMI-window exiting goes with virtual NMIs. */
    if (c->pin1 & VMX_PIN_VIRTUAL_NMIS)
        may |= VMX_PROC_NMI_WINDOW_EXITING;
    /* TPR shadow: VMCS02 uses L1's virtual-APIC page (its host address)
     * and TPR threshold, so the processor virtualizes L2's CR8 and TPR
     * accesses into L1's page. */
    may |= VMX_PROC_TPR_SHADOW;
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
        /* Virtualize APIC accesses: VMCS02 names a host page of L0's own
         * that EPT02 maps wherever EPT12 maps L1's APIC-access page.
         * APIC-register virtualization and virtual-interrupt delivery:
         * VMCS02 uses L0's processor's, on L1's virtual-APIC page, with
         * L1's guest interrupt status (RVI/SVI) and EOI-exit bitmaps. */
        may |= VMX_PROC2_VIRT_APIC_ACCESS | VMX_PROC2_APIC_REG_VIRT |
               VMX_PROC2_VIRT_INTR_DELIVERY;
    }
    c->proc2_1 = may & h->proc2_1;
    /* VMCS shadowing is emulated: VMCS02 never uses it, so every VMREAD /
     * VMWRITE of L2 exits to L0, which applies L1's bitmaps and the shadow
     * VMCS in L1 memory (nvmx_shadow_route). Virtualize x2APIC mode is
     * emulated too: every RDMSR/WRMSR of L2 exits to L0, which virtualizes
     * the x2APIC MSRs L1's bitmap lets through (nvmx_x2apic_msr). */
    if (h->ept)
        c->proc2_1 |= VMX_PROC2_VMCS_SHADOWING | VMX_PROC2_VIRT_X2APIC;
    /* Posted interrupts are emulated (nvmx_pi_process): a notification
     * for L1 while L2 runs moves the descriptor's PIR into L1's
     * virtual-APIC page, and VMCS02's virtual-interrupt delivery delivers
     * it. They need virtual-interrupt delivery. */
    if (c->proc2_1 & VMX_PROC2_VIRT_INTR_DELIVERY)
        c->pin1 |= VMX_PIN_POSTED_INTR;

    /* Exit: "save debug controls" may be 0 (TRUE_EXIT_CTLS). IA32_PAT is
     * the vCPU's virtual PAT (L0 keeps its own PAT in hardware), so saving
     * and loading it needs nothing from L0's processor. */
    c->exit0 = NV_EXIT_DEFAULT1 & ~(uint32_t)VMX_EXIT_SAVE_DEBUG_CTLS;
    may = VMX_EXIT_HOST_ADDR_SPACE_SIZE | VMX_EXIT_ACK_INTR_ON_EXIT |
          VMX_EXIT_SAVE_EFER | VMX_EXIT_LOAD_EFER;
    if (c->pin1 & VMX_PIN_PREEMPTION_TIMER)
        may |= VMX_EXIT_SAVE_PREEMPT_TIMER;
    c->exit1 = NV_EXIT_DEFAULT1 | (may & h->exit1) |
               VMX_EXIT_SAVE_PAT | VMX_EXIT_LOAD_PAT;

    /* Entry: "load debug controls" may be 0 (TRUE_ENTRY_CTLS). */
    c->entry0 = NV_ENTRY_DEFAULT1 & ~(uint32_t)VMX_ENTRY_LOAD_DEBUG_CTLS;
    may = VMX_ENTRY_IA32E_MODE | VMX_ENTRY_LOAD_EFER;
    c->entry1 = NV_ENTRY_DEFAULT1 | (may & h->entry1) | VMX_ENTRY_LOAD_PAT;

    /* IA32_VMX_BASIC: revision, 4 KiB regions, WB, the TRUE_* MSRs (bit
     * 55); no INS/OUTS instruction information, no dual-monitor
     * treatment. */
    c->basic = NVMX_VMCS12_REVISION | (4096ULL << 32) | (6ULL << 50) |
               (1ULL << 55);

    /* IA32_VMX_MISC: the preemption timer's rate (bits 4:0, L0's: VMCS02
     * runs L1's value on the real timer), EFER.LMA stored into "IA-32e
     * mode guest" on exit (bit 5), the HLT activity state when L0's
     * processor has it (bit 6), 4 CR3-target values, MSR lists of up to
     * 512 entries (bits 27:25 = 0). Shutdown and wait-for-SIPI states and
     * VMWRITE to read-only fields are not reported. */
    c->cr3_targets = 4;
    c->misc = (1ULL << 5) | ((uint64_t)c->cr3_targets << 16) |
              (h->misc & NV_MISC_HLT);
    if (c->pin1 & VMX_PIN_PREEMPTION_TIMER)
        c->misc |= h->misc & 0x1F;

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
     * EPT12 may use 2 MiB and 1 GiB pages whatever L0's hardware has.
     * Accessed/dirty flags (set in EPT12 by L0, EPTP02 bit 6 so the
     * processor treats guest paging-structure accesses as writes) and
     * execute-only pages (mapped as such in EPT02) need L0's processor to
     * have them. */
    c->ept_vpid_cap = 0;
    if (c->proc2_1 & VMX_PROC2_EPT)
        c->ept_vpid_cap |= NVMX_EPT_CAP_WALK4 | NVMX_EPT_CAP_UC |
                           NVMX_EPT_CAP_WB | NVMX_EPT_CAP_2M |
                           NVMX_EPT_CAP_1G | NVMX_EPT_CAP_INVEPT |
                           NVMX_EPT_CAP_INVEPT_SINGLE |
                           NVMX_EPT_CAP_INVEPT_ALL |
                           (h->ept_cap & (NVMX_EPT_CAP_AD | NVMX_EPT_CAP_EXEC_ONLY));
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
    /* Non-TRUE MSRs: every default1 control is must-be-1. */
    case MSR_IA32_VMX_PINBASED_CTLS:
        *value = nv_ctl_msr(c->pin0 | NV_PIN_DEFAULT1, c->pin1);        return 1;
    case MSR_IA32_VMX_PROCBASED_CTLS:
        *value = nv_ctl_msr(c->proc0 | NV_PROC_DEFAULT1, c->proc1);     return 1;
    case MSR_IA32_VMX_EXIT_CTLS:
        *value = nv_ctl_msr(c->exit0 | NV_EXIT_DEFAULT1, c->exit1);     return 1;
    case MSR_IA32_VMX_ENTRY_CTLS:
        *value = nv_ctl_msr(c->entry0 | NV_ENTRY_DEFAULT1, c->entry1);  return 1;
    /* TRUE MSRs: the allowed-0 settings VM entry checks. */
    case MSR_IA32_VMX_TRUE_PINBASED_CTLS:   *value = nv_ctl_msr(c->pin0, c->pin1);      return 1;
    case MSR_IA32_VMX_TRUE_PROCBASED_CTLS:  *value = nv_ctl_msr(c->proc0, c->proc1);    return 1;
    case MSR_IA32_VMX_TRUE_EXIT_CTLS:       *value = nv_ctl_msr(c->exit0, c->exit1);    return 1;
    case MSR_IA32_VMX_TRUE_ENTRY_CTLS:      *value = nv_ctl_msr(c->entry0, c->entry1);  return 1;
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

bool nvmx_vmptrld_revision_ok(const nvmx_caps_t *c, uint32_t rev)
{
    if ((rev & 0x7FFFFFFFu) != NVMX_VMCS12_REVISION)
        return false;
    return !(rev & 0x80000000u) || (c->proc2_1 & VMX_PROC2_VMCS_SHADOWING);
}

/* VMREAD/VMWRITE in L2 (SDM 25.1.3, VMREAD/VMWRITE pseudocode): a VM exit
 * to L1 unless "VMCS shadowing" is 1, bits 63:15 of the field encoding are
 * 0 and the field's bit in the VMREAD (VMWRITE) bitmap is 0. */
int nvmx_shadow_route(const nvmx_vmcs12_t *v, bool write, uint64_t field,
                      nvmx_read_fn rd, void *ctx)
{
    uint32_t proc = (uint32_t)nvmx_get(v, VMCS_PROC_BASED_CTLS);
    uint8_t b;

    if (!(proc & VMX_PROC_SECONDARY_CTLS) ||
        !(nvmx_get(v, VMCS_PROC_BASED_CTLS2) & VMX_PROC2_VMCS_SHADOWING))
        return NVMX_SHADOW_EXIT;
    if (field >> 15)
        return NVMX_SHADOW_EXIT;
    uint64_t bm = nvmx_get(v, write ? VMCS_VMWRITE_BITMAP : VMCS_VMREAD_BITMAP);
    if (!rd || !rd(ctx, bm + (field >> 3), &b, 1))
        return NVMX_SHADOW_EXIT;
    return ((b >> (field & 7)) & 1) ? NVMX_SHADOW_EXIT : NVMX_SHADOW_EMULATE;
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

/* A page address (4 KiB aligned, within MAXPHYADDR). */
static bool nv_page_ok(const nvmx_caps_t *c, uint64_t pa)
{
    return nvmx_vmcs_ptr_ok(c, pa);
}

/* An MSR-load/store area: 16-byte aligned, the whole area within
 * MAXPHYADDR (SDM 26.2.1.2, 26.2.1.3). */
static bool nv_msr_area_ok(const nvmx_caps_t *c, uint64_t addr, uint64_t count)
{
    if (count == 0)
        return true;
    if (addr & 0xF)
        return false;
    return nv_pa_ok(c, addr) && nv_pa_ok(c, addr + count * 16 - 1);
}

/* IA32_PAT: every entry a valid memory type (0, 1, 4, 5, 6, 7). */
static bool nv_pat_ok(uint64_t pat)
{
    for (int i = 0; i < 8; i++) {
        unsigned t = (unsigned)(pat >> (8 * i)) & 0xFF;
        if (t == 2 || t == 3 || t > 7)
            return false;
    }
    return true;
}

/*
 * SDM 26.2.1: checks on the VM-execution, VM-exit and VM-entry controls.
 */
int nvmx_check_controls(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                        nvmx_read_fn rd, void *ctx)
{
    const int bad = VMX_INSTR_ERROR_VMENTRY_INVALID_CTL;
    uint32_t pin = (uint32_t)F(VMCS_PIN_BASED_CTLS);
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2 = (proc & VMX_PROC_SECONDARY_CTLS)
                     ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    uint32_t exit = (uint32_t)F(VMCS_EXIT_CTLS);
    uint32_t entry = (uint32_t)F(VMCS_ENTRY_CTLS);

    /* 26.2.1.1: reserved and unsupported bits */
    if (!nv_ctl_ok(pin, c->pin0, c->pin1) ||
        !nv_ctl_ok(proc, c->proc0, c->proc1) ||
        !nv_ctl_ok(proc2, c->proc2_0, c->proc2_1) ||
        !nv_ctl_ok(exit, c->exit0, c->exit1) ||
        !nv_ctl_ok(entry, c->entry0, c->entry1))
        return bad;

    if (F(VMCS_CR3_TARGET_COUNT) > c->cr3_targets)
        return bad;

    if (proc & VMX_PROC_USE_IO_BITMAPS) {
        if (!nv_page_ok(c, F(VMCS_IO_BITMAP_A)) ||
            !nv_page_ok(c, F(VMCS_IO_BITMAP_B)))
            return bad;
    }
    if ((proc & VMX_PROC_USE_MSR_BITMAPS) && !nv_page_ok(c, F(VMCS_MSR_BITMAP)))
        return bad;

    /* TPR shadow and the APIC-virtualization controls that depend on it */
    if (proc & VMX_PROC_TPR_SHADOW) {
        uint64_t vapic = F(VMCS_VIRTUAL_APIC_PAGE);
        uint32_t thr = (uint32_t)F(VMCS_TPR_THRESHOLD);
        if (!nv_page_ok(c, vapic))
            return bad;
        if (!(proc2 & VMX_PROC2_VIRT_INTR_DELIVERY) && (thr >> 4))
            return bad;
        if (!(proc2 & (VMX_PROC2_VIRT_APIC_ACCESS | VMX_PROC2_VIRT_INTR_DELIVERY))) {
            uint8_t vtpr;
            if (!rd || !rd(ctx, vapic + 0x80, &vtpr, 1))
                return bad;
            if ((thr & 0xF) > (unsigned)(vtpr >> 4))
                return bad;
        }
    } else if (proc2 & (VMX_PROC2_VIRT_X2APIC | VMX_PROC2_APIC_REG_VIRT |
                        VMX_PROC2_VIRT_INTR_DELIVERY)) {
        return bad;
    }
    if ((pin & VMX_PIN_VIRTUAL_NMIS) && !(pin & VMX_PIN_NMI_EXITING))
        return bad;
    if ((proc & VMX_PROC_NMI_WINDOW_EXITING) && !(pin & VMX_PIN_VIRTUAL_NMIS))
        return bad;
    if ((proc2 & VMX_PROC2_VIRT_APIC_ACCESS) && !nv_page_ok(c, F(VMCS_APIC_ACCESS_ADDR)))
        return bad;
    if ((proc2 & VMX_PROC2_VIRT_X2APIC) && (proc2 & VMX_PROC2_VIRT_APIC_ACCESS))
        return bad;
    if ((proc2 & VMX_PROC2_VIRT_INTR_DELIVERY) && !(pin & VMX_PIN_EXTERNAL_INTR))
        return bad;
    if (pin & VMX_PIN_POSTED_INTR) {
        uint64_t pid = F(VMCS_POSTED_INTR_DESC);
        if (!(proc2 & VMX_PROC2_VIRT_INTR_DELIVERY) ||
            !(exit & VMX_EXIT_ACK_INTR_ON_EXIT) ||
            (F(VMCS_POSTED_INTR_NV) & 0xFF00) ||
            (pid & 0x3F) || !nv_pa_ok(c, pid))
            return bad;
    }
    if ((proc2 & VMX_PROC2_VPID) && F(VMCS_VPID) == 0)
        return bad;
    if ((proc2 & VMX_PROC2_EPT) && !nvmx_eptp_ok(c, F(VMCS_EPTP)))
        return bad;
    if ((proc2 & VMX_PROC2_UNRESTRICTED_GUEST) && !(proc2 & VMX_PROC2_EPT))
        return bad;
    if ((proc2 & VMX_PROC2_VMCS_SHADOWING) &&
        (!nv_page_ok(c, F(VMCS_VMREAD_BITMAP)) || !nv_page_ok(c, F(VMCS_VMWRITE_BITMAP))))
        return bad;

    /* 26.2.1.2: VM-exit controls */
    if (!(pin & VMX_PIN_PREEMPTION_TIMER) && (exit & VMX_EXIT_SAVE_PREEMPT_TIMER))
        return bad;
    if (!nv_msr_area_ok(c, F(VMCS_EXIT_MSR_STORE_ADDR), F(VMCS_EXIT_MSR_STORE_COUNT)) ||
        !nv_msr_area_ok(c, F(VMCS_EXIT_MSR_LOAD_ADDR), F(VMCS_EXIT_MSR_LOAD_COUNT)))
        return bad;

    /* 26.2.1.3: VM-entry controls */
    uint32_t info = (uint32_t)F(VMCS_ENTRY_INTR_INFO);
    if (info & VMX_INTR_INFO_VALID) {
        unsigned type = (info >> 8) & 7;
        unsigned vec = info & 0xFF;
        bool pe = (F(VMCS_GUEST_CR0) & NV_CR0_PE) != 0;
        bool ec = (info & VMX_INTR_INFO_ERROR_CODE_VALID) != 0;

        if (info & 0x7FFFF000u)                 /* bits 30:12 */
            return bad;
        if (type == 1)                          /* reserved */
            return bad;
        if (type == 7 && !(proc & VMX_PROC_MONITOR_TRAP_FLAG))
            return bad;                         /* MTF event without MTF */
        if (type == 2 && vec != 2)
            return bad;
        if (type == 3 && vec > 31)
            return bad;
        if (type == 7 && vec != 0)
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
    if (!nv_msr_area_ok(c, F(VMCS_ENTRY_MSR_LOAD_ADDR), F(VMCS_ENTRY_MSR_LOAD_COUNT)))
        return bad;
    return 0;
}

/*
 * SDM 26.2.2-26.2.4: checks on the host-state area.
 */
int nvmx_check_host_state(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                          bool l1_ia32e)
{
    const int bad = VMX_INSTR_ERROR_VMENTRY_INVALID_HOST;
    uint32_t exit = (uint32_t)F(VMCS_EXIT_CTLS);
    uint32_t entry = (uint32_t)F(VMCS_ENTRY_CTLS);
    bool host64 = (exit & VMX_EXIT_HOST_ADDR_SPACE_SIZE) != 0;
    uint64_t cr0 = F(VMCS_HOST_CR0), cr4 = F(VMCS_HOST_CR4);

    /* 26.2.2: control registers and MSRs */
    if (!nv_fixed_ok(cr0, c->cr0_fixed0, c->cr0_fixed1) ||
        !nv_fixed_ok(cr4, c->cr4_fixed0, c->cr4_fixed1) ||
        !nv_pa_ok(c, F(VMCS_HOST_CR3)))
        return bad;
    if ((cr4 & NV_CR4_CET) && !(cr0 & NV_CR0_WP))
        return bad;
    if (!nv_canonical(F(VMCS_HOST_SYSENTER_ESP), c->linear_bits) ||
        !nv_canonical(F(VMCS_HOST_SYSENTER_EIP), c->linear_bits))
        return bad;
    if ((exit & VMX_EXIT_LOAD_PAT) && !nv_pat_ok(F(VMCS_HOST_PAT)))
        return bad;
    if (exit & VMX_EXIT_LOAD_EFER) {
        uint64_t efer = F(VMCS_HOST_EFER);
        if (efer & ~(NV_EFER_SCE | NV_EFER_LME | NV_EFER_LMA | NV_EFER_NXE))
            return bad;
        if (!!(efer & NV_EFER_LMA) != host64 || !!(efer & NV_EFER_LME) != host64)
            return bad;
    }

    /* 26.2.3: selector, base-address and descriptor-table fields */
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
    static const uint16_t bases[] = {
        VMCS_HOST_FS_BASE, VMCS_HOST_GS_BASE, VMCS_HOST_TR_BASE,
        VMCS_HOST_GDTR_BASE, VMCS_HOST_IDTR_BASE,
    };
    for (unsigned i = 0; i < sizeof(bases) / sizeof(bases[0]); i++)
        if (!nv_canonical(F(bases[i]), c->linear_bits))
            return bad;

    /* 26.2.4: address-space size */
    if (host64 != l1_ia32e)
        return bad;
    if (!host64) {
        if ((entry & VMX_ENTRY_IA32E_MODE) || (cr4 & NV_CR4_PCIDE) ||
            (F(VMCS_HOST_RIP) >> 32))
            return bad;
    } else {
        if (!(cr4 & NV_CR4_PAE) || !nv_canonical(F(VMCS_HOST_RIP), c->linear_bits))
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
    NV_GS_DEBUGCTL, NV_GS_SYSENTER, NV_GS_PAT, NV_GS_V86, NV_GS_DS,
    NV_GS_ES, NV_GS_FS, NV_GS_GS, NV_GS_PDPTE, NV_GS_VNMI,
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
        "LDTR", "segment base not canonical", "RIP", "GDTR/IDTR",
        "IA32_DEBUGCTL", "SYSENTER ESP/EIP", "IA32_PAT",
        "virtual-8086 segments", "DS", "ES", "FS", "GS", "PDPTE",
        "NMI injection under virtual-NMI blocking",
    };
    if (code < 0 || code >= (int)(sizeof(names) / sizeof(names[0])))
        return "?";
    return names[code];
}

/* AR bits 11:8 and 31:17 are reserved (bit 16 is "unusable"). */
#define NV_AR_RSVD      0xFFFE0F00u
#define NV_AR_G         (1u << 15)

static unsigned nv_ar_type(uint32_t ar) { return ar & 0xF; }
static unsigned nv_ar_dpl(uint32_t ar)  { return (ar >> 5) & 3; }

/* Limit against granularity: G=0 if any of limit 11:0 is 0, G=1 if any of
 * limit 31:20 is 1. */
static bool nv_limit_g_ok(uint32_t limit, uint32_t ar)
{
    if ((limit & 0xFFF) != 0xFFF && (ar & NV_AR_G))
        return false;
    if ((limit >> 20) && !(ar & NV_AR_G))
        return false;
    return true;
}

/* Exit qualification of the VM-entry failure a guest-state check causes
 * (SDM 27.8): 2 PDPTE loading, 3 NMI injection blocked by virtual-NMI
 * blocking, 4 invalid VMCS link pointer, else 0. */
uint64_t nvmx_guest_check_qual(int code)
{
    switch (code) {
    case NV_GS_PDPTE:       return 2;
    case NV_GS_VNMI:        return 3;
    case NV_GS_LINK_PTR:    return 4;
    default:                return 0;
    }
}

bool nvmx_guest_pdptes(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                       nvmx_read_fn rd, void *ctx, uint64_t pdpte[4])
{
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2 = (proc & VMX_PROC_SECONDARY_CTLS)
                     ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    bool ia32e = (F(VMCS_ENTRY_CTLS) & VMX_ENTRY_IA32E_MODE) != 0;
    uint64_t cr0 = F(VMCS_GUEST_CR0), cr4 = F(VMCS_GUEST_CR4);

    for (int i = 0; i < 4; i++)
        pdpte[i] = 0;
    if (!(cr0 & NV_CR0_PG) || !(cr4 & NV_CR4_PAE) || ia32e)
        return true;

    if (proc2 & VMX_PROC2_EPT) {
        pdpte[0] = F(VMCS_GUEST_PDPTE0);
        pdpte[1] = F(VMCS_GUEST_PDPTE1);
        pdpte[2] = F(VMCS_GUEST_PDPTE2);
        pdpte[3] = F(VMCS_GUEST_PDPTE3);
    } else {
        /* PAE CR3: bits 31:5 address the 32-byte PDPT. */
        uint64_t pdpt = F(VMCS_GUEST_CR3) & 0xFFFFFFE0ULL;
        if (!rd || !rd(ctx, pdpt, pdpte, 32))
            return false;
    }
    /* Present entries: bits 2:1, 8:5 and 63:MAXPHYADDR are reserved. */
    uint64_t rsvd = 0x1E6ULL;
    if (c->maxphyaddr < 64)
        rsvd |= ~0ULL << c->maxphyaddr;
    for (int i = 0; i < 4; i++)
        if ((pdpte[i] & 1) && (pdpte[i] & rsvd))
            return false;
    return true;
}

/*
 * SDM 26.3.1: checks on the guest-state area. Returns the first failing
 * check (NV_GS_*), in SDM order.
 */
int nvmx_check_guest_state(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                           nvmx_read_fn rd, void *ctx)
{
    uint32_t pin = (uint32_t)F(VMCS_PIN_BASED_CTLS);
    uint32_t proc = (uint32_t)F(VMCS_PROC_BASED_CTLS);
    uint32_t proc2 = (proc & VMX_PROC_SECONDARY_CTLS)
                     ? (uint32_t)F(VMCS_PROC_BASED_CTLS2) : 0;
    uint32_t entry = (uint32_t)F(VMCS_ENTRY_CTLS);
    bool ug = (proc2 & VMX_PROC2_UNRESTRICTED_GUEST) != 0;
    bool ia32e = (entry & VMX_ENTRY_IA32E_MODE) != 0;
    uint64_t cr0 = F(VMCS_GUEST_CR0), cr4 = F(VMCS_GUEST_CR4);
    uint64_t fixed0 = c->cr0_fixed0;
    unsigned lb = c->linear_bits;

    /* 26.3.1.1: control registers, debug registers and MSRs */
    if (ug)
        fixed0 &= ~(NV_CR0_PE | NV_CR0_PG);
    if (!nv_fixed_ok(cr0, fixed0, c->cr0_fixed1))
        return NV_GS_CR0;
    if ((cr0 & NV_CR0_PG) && !(cr0 & NV_CR0_PE))
        return NV_GS_PG_PE;
    if (!nv_fixed_ok(cr4, c->cr4_fixed0, c->cr4_fixed1))
        return NV_GS_CR4;
    if ((cr4 & NV_CR4_CET) && !(cr0 & NV_CR0_WP))
        return NV_GS_CR4;
    if ((entry & VMX_ENTRY_LOAD_DEBUG_CTLS) &&
        (F(VMCS_GUEST_DEBUGCTL) & ~0xFFC3ULL))  /* bits 2-5, 63:16 */
        return NV_GS_DEBUGCTL;
    if (ia32e && (!(cr0 & NV_CR0_PG) || !(cr4 & NV_CR4_PAE)))
        return NV_GS_IA32E_PAGING;
    if (!ia32e && (cr4 & NV_CR4_PCIDE))
        return NV_GS_PCIDE;
    if (!nv_pa_ok(c, F(VMCS_GUEST_CR3)))
        return NV_GS_CR3;
    if ((entry & VMX_ENTRY_LOAD_DEBUG_CTLS) && (F(VMCS_GUEST_DR7) >> 32))
        return NV_GS_DR7;
    if (!nv_canonical(F(VMCS_GUEST_SYSENTER_ESP), lb) ||
        !nv_canonical(F(VMCS_GUEST_SYSENTER_EIP), lb))
        return NV_GS_SYSENTER;
    if ((entry & VMX_ENTRY_LOAD_PAT) && !nv_pat_ok(F(VMCS_GUEST_PAT)))
        return NV_GS_PAT;
    if (entry & VMX_ENTRY_LOAD_EFER) {
        uint64_t efer = F(VMCS_GUEST_EFER);
        if (efer & ~(NV_EFER_SCE | NV_EFER_LME | NV_EFER_LMA | NV_EFER_NXE))
            return NV_GS_EFER;
        if (!!(efer & NV_EFER_LMA) != ia32e)
            return NV_GS_EFER;
        if ((cr0 & NV_CR0_PG) && !!(efer & NV_EFER_LME) != !!(efer & NV_EFER_LMA))
            return NV_GS_EFER;
    }

    /* 26.3.1.2: segment registers */
    uint64_t rflags = F(VMCS_GUEST_RFLAGS);
    bool v86 = (rflags & NV_RFLAGS_VM) != 0;
    /* ES CS SS DS FS GS LDTR TR */
    uint16_t sel[8];
    uint64_t base[8];
    uint32_t lim[8], ar[8];
    for (unsigned i = 0; i < 8; i++) {
        sel[i] = (uint16_t)F(VMCS_GUEST_ES_SELECTOR + 2 * i);
        base[i] = F(VMCS_GUEST_ES_BASE + 2 * i);
        lim[i] = (uint32_t)F(VMCS_GUEST_ES_LIMIT + 2 * i);
        ar[i] = (uint32_t)F(VMCS_GUEST_ES_ACCESS_RIGHTS + 2 * i);
    }
    enum { ES, CS, SS, DS, FS, GS, LDTR, TR };
    static const int seg_err[6] = {
        NV_GS_ES, NV_GS_CS, NV_GS_SS, NV_GS_DS, NV_GS_FS, NV_GS_GS,
    };
    bool usable[8];
    for (unsigned i = 0; i < 8; i++)
        usable[i] = !(ar[i] & NV_AR_UNUSABLE);

    /* Selectors */
    if (sel[TR] & 4)
        return NV_GS_TR;
    if (usable[LDTR] && (sel[LDTR] & 4))
        return NV_GS_LDTR;
    if (!v86 && !ug && (sel[SS] & 3) != (sel[CS] & 3))
        return NV_GS_SS;

    if (v86) {
        for (unsigned i = ES; i <= GS; i++)
            if (base[i] != (uint64_t)sel[i] << 4 || lim[i] != 0xFFFF || ar[i] != 0xF3)
                return NV_GS_V86;
    }

    /* Base addresses */
    if (!nv_canonical(base[TR], lb) || !nv_canonical(base[FS], lb) ||
        !nv_canonical(base[GS], lb) ||
        (usable[LDTR] && !nv_canonical(base[LDTR], lb)))
        return NV_GS_BASE;
    if (base[CS] >> 32)
        return NV_GS_BASE;
    if ((usable[SS] && (base[SS] >> 32)) || (usable[DS] && (base[DS] >> 32)) ||
        (usable[ES] && (base[ES] >> 32)))
        return NV_GS_BASE;

    if (!v86) {
        unsigned cst = nv_ar_type(ar[CS]);
        /* CS */
        if (!usable[CS])
            return NV_GS_CS;
        if (!(cst == 9 || cst == 11 || cst == 13 || cst == 15 || (ug && cst == 3)))
            return NV_GS_CS;
        if (!(ar[CS] & NV_AR_S) || !(ar[CS] & NV_AR_P) || (ar[CS] & NV_AR_RSVD))
            return NV_GS_CS;
        if (cst == 3 && nv_ar_dpl(ar[CS]) != 0)
            return NV_GS_CS;
        if ((cst == 9 || cst == 11) && nv_ar_dpl(ar[CS]) != nv_ar_dpl(ar[SS]))
            return NV_GS_CS;
        if ((cst == 13 || cst == 15) && nv_ar_dpl(ar[CS]) > nv_ar_dpl(ar[SS]))
            return NV_GS_CS;
        if (ia32e && (ar[CS] & NV_AR_L) && (ar[CS] & NV_AR_DB))
            return NV_GS_CS;
        if (!nv_limit_g_ok(lim[CS], ar[CS]))
            return NV_GS_CS;
        /* SS */
        if (usable[SS]) {
            unsigned t = nv_ar_type(ar[SS]);
            if ((t != 3 && t != 7) || !(ar[SS] & NV_AR_S) || !(ar[SS] & NV_AR_P) ||
                (ar[SS] & NV_AR_RSVD) || !nv_limit_g_ok(lim[SS], ar[SS]))
                return NV_GS_SS;
        }
        if (!ug && nv_ar_dpl(ar[SS]) != (sel[SS] & 3u))
            return NV_GS_SS;
        if ((cst == 3 || !(cr0 & NV_CR0_PE)) && nv_ar_dpl(ar[SS]) != 0)
            return NV_GS_SS;
        /* DS ES FS GS */
        static const int data_segs[4] = { DS, ES, FS, GS };
        for (unsigned k = 0; k < 4; k++) {
            int i = data_segs[k];
            if (!usable[i])
                continue;
            unsigned t = nv_ar_type(ar[i]);
            if (!(t & 1) || ((t & 8) && !(t & 2)) || !(ar[i] & NV_AR_S) ||
                !(ar[i] & NV_AR_P) || (ar[i] & NV_AR_RSVD) ||
                !nv_limit_g_ok(lim[i], ar[i]))
                return seg_err[i];
            if (!ug && t <= 11 && nv_ar_dpl(ar[i]) < (sel[i] & 3u))
                return seg_err[i];
        }
    }
    /* TR */
    {
        unsigned t = nv_ar_type(ar[TR]);
        if (!usable[TR] || (ar[TR] & NV_AR_S) || !(ar[TR] & NV_AR_P) ||
            (ar[TR] & NV_AR_RSVD) || !nv_limit_g_ok(lim[TR], ar[TR]) ||
            (ia32e ? t != 11 : (t != 3 && t != 11)))
            return NV_GS_TR;
    }
    /* LDTR */
    if (usable[LDTR] &&
        (nv_ar_type(ar[LDTR]) != 2 || (ar[LDTR] & NV_AR_S) || !(ar[LDTR] & NV_AR_P) ||
         (ar[LDTR] & NV_AR_RSVD) || !nv_limit_g_ok(lim[LDTR], ar[LDTR])))
        return NV_GS_LDTR;

    /* 26.3.1.3: descriptor-table registers */
    if (!nv_canonical(F(VMCS_GUEST_GDTR_BASE), lb) ||
        !nv_canonical(F(VMCS_GUEST_IDTR_BASE), lb))
        return NV_GS_BASE;
    if ((F(VMCS_GUEST_GDTR_LIMIT) >> 16) || (F(VMCS_GUEST_IDTR_LIMIT) >> 16))
        return NV_GS_DTR;

    /* 26.3.1.4: RIP and RFLAGS */
    uint64_t rip = F(VMCS_GUEST_RIP);
    if (ia32e && (ar[CS] & NV_AR_L)) {
        if (!nv_canonical(rip, lb))
            return NV_GS_RIP;
    } else if (rip >> 32) {
        return NV_GS_RIP;
    }
    if ((rflags & ((~0ULL << 22) | (1ULL << 15) | (1ULL << 5) | (1ULL << 3))) ||
        !(rflags & 2))
        return NV_GS_RFLAGS;
    if ((ia32e || !(cr0 & NV_CR0_PE)) && v86)
        return NV_GS_RFLAGS_VM;
    uint32_t info = (uint32_t)F(VMCS_ENTRY_INTR_INFO);
    bool inject = (info & VMX_INTR_INFO_VALID) != 0;
    unsigned itype = (info >> 8) & 7, ivec = info & 0xFF;
    if (inject && itype == 0 && !(rflags & NV_RFLAGS_IF))
        return NV_GS_RFLAGS_IF;

    /* 26.3.1.5: non-register state */
    uint64_t act = F(VMCS_GUEST_ACTIVITY_STATE);
    uint64_t intr = F(VMCS_GUEST_INTERRUPTIBILITY);
    if (act == VMX_GUEST_ACTIVITY_HLT) {
        if (!(c->misc & NV_MISC_HLT) || nv_ar_dpl(ar[SS]) != 0)
            return NV_GS_ACTIVITY;
        /* Events that may be injected into the HLT state: external
         * interrupts, NMIs, #DB and #MC (and an MTF event). */
        if (inject && !(itype == 0 || itype == 2 || itype == 7 ||
                        (itype == 3 && (ivec == 1 || ivec == 18))))
            return NV_GS_ACTIVITY;
    } else if (act != VMX_GUEST_ACTIVITY_ACTIVE) {
        return NV_GS_ACTIVITY;
    }
    if (act != VMX_GUEST_ACTIVITY_ACTIVE && (intr & 3))
        return NV_GS_ACTIVITY;

    /* Bits 31:4 reserved (bit 4, enclave interruption, needs SGX); bit 2
     * (blocking by SMI) only in SMM. */
    if ((intr & ~0xFULL) || (intr & 3) == 3 || (intr & 4))
        return NV_GS_INTR_STATE;
    if (!(rflags & NV_RFLAGS_IF) && (intr & VMX_INTERRUPTIBILITY_STI))
        return NV_GS_INTR_STATE;
    if (inject && itype == 0 && (intr & 3))
        return NV_GS_INTR_STATE;
    if (inject && itype == 2 && (intr & VMX_INTERRUPTIBILITY_MOV_SS))
        return NV_GS_INTR_STATE;
    if (inject && itype == 2 && (pin & VMX_PIN_VIRTUAL_NMIS) && (intr & 8))
        return NV_GS_VNMI;

    /* Pending debug exceptions: bits 11:4, 13, 15, 63:17 reserved (bit 16,
     * RTM, is left to the processor's own check on VMCS02). With STI/MOV-SS
     * blocking or in HLT, BS (bit 14) must equal RFLAGS.TF && !DEBUGCTL.BTF. */
    uint64_t pde = F(VMCS_GUEST_PENDING_DBG_EXCPS);
    if (pde & ~0x1500FULL)
        return NV_GS_PENDING_DBG;
    if ((intr & 3) || act == VMX_GUEST_ACTIVITY_HLT) {
        bool btf = (entry & VMX_ENTRY_LOAD_DEBUG_CTLS) && (F(VMCS_GUEST_DEBUGCTL) & 2);
        bool want_bs = (rflags & NV_RFLAGS_TF) && !btf;
        if (!!(pde & (1ULL << 14)) != want_bs)
            return NV_GS_PENDING_DBG;
    }

    /* VMCS link pointer: all ones, or a 4 KiB-aligned VMCS in RAM whose
     * shadow-VMCS indicator equals the "VMCS shadowing" control. */
    uint64_t link = F(VMCS_VMCS_LINK_PTR);
    if (link != ~0ULL) {
        uint32_t rev;
        if (!nvmx_vmcs_ptr_ok(c, link) || !rd || !rd(ctx, link, &rev, 4))
            return NV_GS_LINK_PTR;
        if ((rev & 0x7FFFFFFFu) != NVMX_VMCS12_REVISION ||
            !!(rev & 0x80000000u) != !!(proc2 & VMX_PROC2_VMCS_SHADOWING))
            return NV_GS_LINK_PTR;
    }

    /* 26.3.1.6: PDPTEs */
    uint64_t pdpte[4];
    if (!nvmx_guest_pdptes(c, v, rd, ctx, pdpte))
        return NV_GS_PDPTE;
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
                         VMX_PROC_MONITOR_EXITING | VMX_PROC_PAUSE_EXITING | \
                         VMX_PROC_NMI_WINDOW_EXITING)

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
     * belong to L0); L1's choices add to them. Virtual NMIs are L1's
     * (they change how L2's NMI blocking works); the preemption timer runs
     * when L1 or L0 wants it (the glue programs the nearer deadline). */
    o->pin = nv_adjust((l0->pin & ~(uint32_t)VMX_PIN_VIRTUAL_NMIS) |
                       (pin12 & (VMX_PIN_EXTERNAL_INTR | VMX_PIN_NMI_EXITING |
                                 VMX_PIN_VIRTUAL_NMIS | VMX_PIN_PREEMPTION_TIMER)),
                       l0->pin0, l0->pin1);

    /* Primary: every I/O port and MSR exits (L1's bitmaps are consulted on
     * the exit), HLT always exits (L0 must see a halted L2), plus the
     * exits L1 asked for. */
    uint32_t proc = (l0->proc & ~(uint32_t)NV_PROC_L0_ONLY) | (proc12 & NV_PROC_FROM_L1) |
                    VMX_PROC_HLT_EXITING | VMX_PROC_UNCOND_IO_EXITING |
                    VMX_PROC_SECONDARY_CTLS;
    /* L1's TPR shadow: L2's CR8 goes to L1's virtual-APIC page, so CR8
     * exits are L1's choice alone. */
    if (proc12 & VMX_PROC_TPR_SHADOW)
        proc = (proc & ~(uint32_t)(VMX_PROC_CR8_LOAD_EXITING | VMX_PROC_CR8_STORE_EXITING)) |
               (proc12 & (VMX_PROC_TPR_SHADOW | VMX_PROC_CR8_LOAD_EXITING |
                          VMX_PROC_CR8_STORE_EXITING));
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
    uint32_t proc2 = VMX_PROC2_EPT |
                     (proc2_12 & (VMX_PROC2_UNRESTRICTED_GUEST | VMX_PROC2_VIRT_APIC_ACCESS |
                                  VMX_PROC2_APIC_REG_VIRT | VMX_PROC2_VIRT_INTR_DELIVERY));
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
        return NVMX_EXIT_TO_L0;
    /* VMCS02 has virtual-interrupt delivery and APIC-register
     * virtualization only when L1 set them. */
    case VMX_EXIT_VIRT_EOI:
        return BY_L1(proc2 & VMX_PROC2_VIRT_INTR_DELIVERY);
    case VMX_EXIT_APIC_WRITE:
        return BY_L1(proc2 & (VMX_PROC2_APIC_REG_VIRT | VMX_PROC2_VIRT_INTR_DELIVERY));
    /* VMCS02 has these controls only when L1 set them. */
    case VMX_EXIT_TPR_BELOW_THRESHOLD:
        return BY_L1(proc & VMX_PROC_TPR_SHADOW);
    case VMX_EXIT_APIC_ACCESS:
        return BY_L1(proc2 & VMX_PROC2_VIRT_APIC_ACCESS);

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

/* EPT12 accessed and dirty flags (SDM 28.3.5). Called after @gpa
 * translated through EPT12 for @access: set A (bit 8) in every entry the
 * walk used and D (bit 9) in the leaf when @access writes. Returns true
 * when the leaf's D flag is set, i.e. when L2 may write the page without
 * the next write having to set it. Without EPTP bit 6 nothing changes and
 * the result is true. */
bool nvmx_ept_set_ad(nvmx_read_fn rd, nvmx_or_fn or64, void *ctx,
                     uint64_t eptp, uint64_t gpa, unsigned maxphy,
                     unsigned access)
{
    uint64_t amask = nv_addr_mask(maxphy);
    uint64_t table = eptp & amask;

    if (!(eptp & (1ULL << 6)))
        return true;
    for (int level = 4; level >= 1; level--) {
        unsigned shift = 12 + 9 * (unsigned)(level - 1);
        uint64_t pa = table + ((gpa >> shift) & 0x1FF) * 8;
        uint64_t e;

        if (!rd(ctx, pa, &e, 8) || !(e & 7))
            return false;
        bool leaf = level == 1 || (e & 0x80);
        uint64_t set = 1ULL << 8;
        if (leaf && (access & 2))
            set |= 1ULL << 9;
        if ((e & set) != set) {
            if (!or64(ctx, pa, set))
                return false;
            e |= set;
        }
        if (leaf)
            return (e & (1ULL << 9)) != 0;
        table = e & amask;
    }
    return false;
}

/* ===========================================================================
 * MSR-load and MSR-store areas (SDM 26.4, 27.4, 27.6)
 * ===========================================================================
 * Each entry is 16 bytes: MSR index (bits 31:0), reserved (63:32, must be
 * 0), data (127:64). IA32_VMX_MISC reports 512 entries per list.
 */

bool nvmx_msr_index_ok(uint32_t msr, bool load)
{
    if ((msr >> 8) == 0x8)                  /* x2APIC registers */
        return false;
    if (msr == 0x9E)                        /* IA32_SMBASE: SMM only */
        return false;
    if (load && (msr == 0xC0000100 || msr == 0xC0000101 ||  /* FS/GS base */
                 msr == 0x9B))              /* IA32_SMM_MONITOR_CTL */
        return false;
    return true;
}

uint32_t nvmx_msr_load(uint64_t addr, uint64_t count, nvmx_read_fn rd,
                       void *rctx, nvmx_msr_set_fn set, void *sctx)
{
    for (uint64_t i = 0; i < count; i++) {
        uint64_t e[2];

        if (i >= NVMX_MSR_AREA_MAX || !rd(rctx, addr + i * 16, e, 16) ||
            (e[0] >> 32) || !nvmx_msr_index_ok((uint32_t)e[0], true) ||
            !set(sctx, (uint32_t)e[0], e[1]))
            return (uint32_t)i + 1;
    }
    return 0;
}

uint32_t nvmx_msr_store(uint64_t addr, uint64_t count, nvmx_read_fn rd,
                        nvmx_write_fn wr, void *mctx, nvmx_msr_get_fn get,
                        void *gctx)
{
    for (uint64_t i = 0; i < count; i++) {
        uint64_t e[2];

        if (i >= NVMX_MSR_AREA_MAX || !rd(mctx, addr + i * 16, e, 8) ||
            (e[0] >> 32) || !nvmx_msr_index_ok((uint32_t)e[0], false) ||
            !get(gctx, (uint32_t)e[0], &e[1]) ||
            !wr(mctx, addr + i * 16 + 8, &e[1], 8))
            return (uint32_t)i + 1;
    }
    return 0;
}

/* ===========================================================================
 * APIC virtualization for L2 (SDM Vol. 3C 30.1-30.6)
 * ===========================================================================
 */

#define NV_VAPIC_TPR    0x080
#define NV_VAPIC_ISR    0x100
#define NV_VAPIC_IRR    0x200

static uint32_t nv_vapic_rd(const uint8_t *page, unsigned off)
{
    uint32_t v;
    __builtin_memcpy(&v, page + off, 4);
    return v;
}

static void nv_vapic_wr(uint8_t *page, unsigned off, uint32_t v)
{
    __builtin_memcpy(page + off, &v, 4);
}

/* Highest vector set in the 256-bit register at @base (ISR, IRR), or -1. */
static int nv_vapic_highest(const uint8_t *page, unsigned base)
{
    for (int i = 7; i >= 0; i--) {
        uint32_t w = nv_vapic_rd(page, base + 0x10 * (unsigned)i);
        if (w)
            return i * 32 + 31 - __builtin_clz(w);
    }
    return -1;
}

static void nv_vapic_set(uint8_t *page, unsigned base, unsigned vec, bool on)
{
    unsigned off = base + 0x10 * (vec / 32);
    uint32_t w = nv_vapic_rd(page, off), b = 1u << (vec % 32);
    nv_vapic_wr(page, off, on ? (w | b) : (w & ~b));
}

int nvmx_pi_process(uint8_t *page, uint8_t *pid, uint16_t *status)
{
    int top = -1;

    pid[32] &= (uint8_t)~1u;                    /* ON */
    for (unsigned i = 0; i < 8; i++) {
        uint32_t w;
        __builtin_memcpy(&w, pid + 4 * i, 4);
        if (!w)
            continue;
        unsigned off = NV_VAPIC_IRR + 0x10 * i;
        nv_vapic_wr(page, off, nv_vapic_rd(page, off) | w);
        top = (int)(i * 32 + 31 - (unsigned)__builtin_clz(w));
        __builtin_memset(pid + 4 * i, 0, 4);
    }
    if (top >= 0 && (unsigned)top > (*status & 0xFFu))
        *status = (uint16_t)((*status & 0xFF00u) | (unsigned)top);
    return top;
}

/* x2APIC MSRs RDMSR reads from the virtual-APIC page with
 * APIC-register virtualization (SDM 30.5): the MSR's offset is
 * (msr & 0xFF) << 4. */
static bool nv_x2apic_readable(uint32_t msr)
{
    switch (msr) {
    case 0x802: case 0x803: case 0x808: case 0x80A: case 0x80D: case 0x80F:
    case 0x828: case 0x82F: case 0x830: case 0x838: case 0x83E:
        return true;
    default:
        return (msr >= 0x810 && msr <= 0x827) || (msr >= 0x832 && msr <= 0x837);
    }
}

int nvmx_x2apic_msr(const nvmx_apicv_t *a, bool write, uint32_t msr,
                    uint64_t *value, uint8_t *page, uint16_t *status)
{
    bool regv = (a->proc2 & VMX_PROC2_APIC_REG_VIRT) != 0;
    bool vid = (a->proc2 & VMX_PROC2_VIRT_INTR_DELIVERY) != 0;

    if (!(a->proc2 & VMX_PROC2_VIRT_X2APIC) || msr < 0x800 || msr > 0x8FF)
        return NVMX_X2_NORMAL;

    if (!write) {
        if (msr == 0x808 || (regv && nv_x2apic_readable(msr))) {
            unsigned off = (msr & 0xFF) << 4;
            *value = msr == 0x808 ? (nv_vapic_rd(page, off) & 0xFF) :
                     msr == 0x830 ? ((uint64_t)nv_vapic_rd(page, 0x310) << 32) |
                                    nv_vapic_rd(page, 0x300) :
                     nv_vapic_rd(page, off);
            return NVMX_X2_DONE;
        }
        return NVMX_X2_NORMAL;
    }

    switch (msr) {
    case 0x808:                                 /* TPR */
        if (*value >> 8)
            return NVMX_X2_GP;
        nv_vapic_wr(page, NV_VAPIC_TPR, (uint32_t)*value);
        /* TPR virtualization: without virtual-interrupt delivery, a VTPR
         * below the threshold is a trap-like exit to L1. */
        if (!vid && ((*value >> 4) & 0xF) < (a->tpr_threshold & 0xF))
            return NVMX_X2_TPR_EXIT;
        return NVMX_X2_DONE;
    case 0x80B: {                               /* EOI */
        if (!vid)
            return NVMX_X2_NORMAL;
        if (*value)
            return NVMX_X2_GP;
        unsigned vec = *status >> 8;            /* SVI */
        nv_vapic_set(page, NV_VAPIC_ISR, vec, false);
        int next = nv_vapic_highest(page, NV_VAPIC_ISR);
        *status = (uint16_t)((*status & 0xFFu) | ((next > 0 ? (unsigned)next : 0u) << 8));
        if ((a->eoi_exit[vec / 64] >> (vec % 64)) & 1) {
            *value = vec;
            return NVMX_X2_EOI_EXIT;
        }
        return NVMX_X2_DONE;
    }
    case 0x83F: {                               /* SELF IPI */
        if (!vid)
            return NVMX_X2_NORMAL;
        if (*value >> 8)
            return NVMX_X2_GP;
        unsigned vec = (unsigned)*value & 0xFF;
        nv_vapic_set(page, NV_VAPIC_IRR, vec, true);
        if (vec > (*status & 0xFFu))
            *status = (uint16_t)((*status & 0xFF00u) | vec);
        return NVMX_X2_DONE;
    }
    default:
        return NVMX_X2_NORMAL;
    }
}
