/* ===========================================================================
 * QuantaVirt Hypervisor - Guest CPU state policy (SVM and VMX)
 * File: boot/include/boot/guest_cpu_policy.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Checks shared by the SVM and VMX exit handlers for guest writes to EFER,
 * CR0, CR3, CR4, XCR0 and a few MSRs. A guest write that the CPU would
 * refuse must be refused here too (#GP), because once the write exits to
 * the hypervisor the CPU has not checked the value, and loading an invalid
 * value into the VMCB/VMCS fails the next VM entry or, for XCR0, faults in
 * the hypervisor.
 *
 * Every check returns true if the value is valid. The caller injects #GP and
 * does not advance RIP when it returns false.
 * ===========================================================================
 */

#ifndef BOOT_GUEST_CPU_POLICY_H
#define BOOT_GUEST_CPU_POLICY_H

#include <boot/types.h>

/* Architectural bits used below (GCP_ prefix: vmx.h and cpu.h define some of
 * these under other names). */
#define GCP_CR0_PE          (1ULL << 0)
#define GCP_CR0_MP          (1ULL << 1)
#define GCP_CR0_EM          (1ULL << 2)
#define GCP_CR0_TS          (1ULL << 3)
#define GCP_CR0_ET          (1ULL << 4)
#define GCP_CR0_NE          (1ULL << 5)
#define GCP_CR0_WP          (1ULL << 16)
#define GCP_CR0_AM          (1ULL << 18)
#define GCP_CR0_NW          (1ULL << 29)
#define GCP_CR0_CD          (1ULL << 30)
#define GCP_CR0_PG          (1ULL << 31)

#define GCP_CR4_VME         (1ULL << 0)
#define GCP_CR4_PVI         (1ULL << 1)
#define GCP_CR4_TSD         (1ULL << 2)
#define GCP_CR4_DE          (1ULL << 3)
#define GCP_CR4_PSE         (1ULL << 4)
#define GCP_CR4_PAE         (1ULL << 5)
#define GCP_CR4_MCE         (1ULL << 6)
#define GCP_CR4_PGE         (1ULL << 7)
#define GCP_CR4_PCE         (1ULL << 8)
#define GCP_CR4_OSFXSR      (1ULL << 9)
#define GCP_CR4_OSXMMEXCPT  (1ULL << 10)
#define GCP_CR4_UMIP        (1ULL << 11)
#define GCP_CR4_LA57        (1ULL << 12)
#define GCP_CR4_VMXE        (1ULL << 13)
#define GCP_CR4_SMXE        (1ULL << 14)
#define GCP_CR4_FSGSBASE    (1ULL << 16)
#define GCP_CR4_PCIDE       (1ULL << 17)
#define GCP_CR4_OSXSAVE     (1ULL << 18)
#define GCP_CR4_SMEP        (1ULL << 20)
#define GCP_CR4_SMAP        (1ULL << 21)
#define GCP_CR4_PKE         (1ULL << 22)

#define GCP_EFER_SCE        (1ULL << 0)
#define GCP_EFER_LME        (1ULL << 8)
#define GCP_EFER_LMA        (1ULL << 10)
#define GCP_EFER_NXE        (1ULL << 11)
#define GCP_EFER_SVME       (1ULL << 12)

#define GCP_XFEATURE_FP         (1ULL << 0)
#define GCP_XFEATURE_SSE        (1ULL << 1)
#define GCP_XFEATURE_YMM        (1ULL << 2)
#define GCP_XFEATURE_BNDREGS    (1ULL << 3)
#define GCP_XFEATURE_BNDCSR     (1ULL << 4)
#define GCP_XFEATURE_AVX512     (7ULL << 5)     /* opmask, ZMM_Hi256, Hi16_ZMM */
#define GCP_XFEATURE_XTILE      (3ULL << 17)    /* XTILECFG, XTILEDATA */

/* MSR numbers handled by the guest MSR policy (the allow-list itself is in
 * each exit handler: boot/common/vmexit.c handle_exit_msr() for SVM,
 * boot/common/vmx_guest_test.c vmx_emulate_rdmsr()/wrmsr() for VMX). */
#define GCP_MSR_TSC             0x00000010
#define GCP_MSR_PLATFORM_ID     0x00000017
#define GCP_MSR_APIC_BASE       0x0000001B
#define GCP_MSR_FEATURE_CONTROL 0x0000003A
#define GCP_MSR_TSC_ADJUST      0x0000003B
#define GCP_MSR_UCODE_REV       0x0000008B
#define GCP_MSR_MTRRCAP         0x000000FE
#define GCP_MSR_SYSENTER_CS     0x00000174
#define GCP_MSR_SYSENTER_ESP    0x00000175
#define GCP_MSR_SYSENTER_EIP    0x00000176
#define GCP_MSR_MCG_CAP         0x00000179
#define GCP_MSR_MCG_STATUS      0x0000017A
#define GCP_MSR_MISC_ENABLE     0x000001A0
#define GCP_MSR_DEBUGCTL        0x000001D9
#define GCP_MSR_PAT             0x00000277
#define GCP_MSR_MTRR_DEF_TYPE   0x000002FF
#define GCP_MSR_EFER            0xC0000080
#define GCP_MSR_STAR            0xC0000081
#define GCP_MSR_LSTAR           0xC0000082
#define GCP_MSR_CSTAR           0xC0000083
#define GCP_MSR_SFMASK          0xC0000084
#define GCP_MSR_FS_BASE         0xC0000100
#define GCP_MSR_GS_BASE         0xC0000101
#define GCP_MSR_KERNEL_GS_BASE  0xC0000102
#define GCP_MSR_TSC_AUX         0xC0000103
#define GCP_MSR_AMD_HWCR        0xC0010015

/* Power-on values the guest reads before it writes its own. */
#define GCP_PAT_DEFAULT         0x0007040600070406ULL
#define GCP_APIC_BASE_DEFAULT   0xFEE00900ULL   /* 0xFEE00000 | EN | BSP */
#define GCP_APIC_BASE_ADDR      0xFEE00000ULL   /* the only base we emulate */
#define GCP_APIC_BASE_BSP       (1ULL << 8)
#define GCP_APIC_BASE_EXTD      (1ULL << 10)
#define GCP_APIC_BASE_EN        (1ULL << 11)

/* IA32_DEBUGCTL bits the guest MSR policy knows by name. */
#define GCP_DEBUGCTL_LBR        (1ULL << 0)     /* last-branch record */
#define GCP_DEBUGCTL_BTF        (1ULL << 1)     /* single-step on branches */
#define GCP_DEBUGCTL_BLD        (1ULL << 2)     /* bus-lock detection */

/* What the host CPU supports, read once from CPUID. */
typedef struct {
    bool     nx;                /* CPUID.80000001h:EDX[20] */
    bool     xsave;             /* CPUID.1:ECX[26] */
    bool     pcid;              /* CPUID.1:ECX[17] */
    bool     smep;              /* CPUID.7.0:EBX[7] */
    bool     smap;              /* CPUID.7.0:EBX[20] */
    bool     la57;              /* CPUID.7.0:ECX[16] */
    bool     bus_lock_detect;   /* CPUID.7.0:ECX[24] */
    uint8_t  maxphyaddr;        /* CPUID.80000008h:EAX[7:0], 36 if absent */
    uint64_t xcr0_supported;    /* CPUID.(0Dh,0):EDX:EAX, 0 without XSAVE */
    uint64_t cr4_supported;     /* CR4 bits a guest may set (see .c) */
} gcp_host_caps_t;

const gcp_host_caps_t *gcp_host_caps(void);

/* Canonical for the host CPU's linear-address width (57 bits with LA57,
 * else 48): the width WRMSR and VM entry check FS/GS/LSTAR/... against. */
bool gcp_is_canonical(uint64_t va);

/* Physical-address bits above MAXPHYADDR. */
uint64_t gcp_phys_rsvd_mask(void);

/* IA32_PAT: every byte must be UC(0), WC(1), WT(4), WP(5), WB(6), UC-(7). */
bool gcp_pat_valid(uint64_t pat);

/* IA32_MTRR_DEF_TYPE: type in bits 7:0 (0,1,4,5,6), FE bit 10, E bit 11. */
bool gcp_mtrr_def_type_valid(uint64_t val);

/* WRMSR EFER. @old is the guest's current EFER (SVME already removed by the
 * SVM caller), @cr0 its current CR0. On success *out is the value to load:
 * LMA keeps its current value (it is read-only to WRMSR). */
bool gcp_efer_write(uint64_t old, uint64_t new_val, uint64_t cr0,
                    uint64_t *out);

/* WRMSR IA32_DEBUGCTL. The guest may set BTF, and bus-lock detection when
 * @bld (the guest's CPUID reports it: CPUID.7.0:ECX[24], the host's bit).
 * LBR is accepted and dropped (reads back 0), as KVM does when it does not
 * virtualize LBRs. Any other bit is refused (#GP): the reserved bits (3-5,
 * 16-63), as on hardware, and the ones that would hand the guest state
 * this hypervisor does not virtualize: TR, BTS, BTINT, BTS_OFF_OS/USR
 * (branch trace store), FREEZE_LBRS/PERFMON_ON_PMI, ENABLE_UNCORE_PMI,
 * FREEZE_WHILE_SMM and RTM_DEBUG. On success *out is the value the guest
 * runs with. It is loaded into IA32_DEBUGCTL only by VM entry, and VM exit
 * clears the MSR, so the hypervisor never runs with the guest's bits. */
bool gcp_debugctl_write(uint64_t value, bool bld, uint64_t *out);

/* Size in bytes of an XSAVE area holding the state components in @xcr0
 * (bits 0 and 1 are always in the 576-byte legacy area and header): the
 * standard format (XSAVE; CPUID.(0DH,0):EBX/ECX) or, with @compacted, the
 * compacted one (XSAVEC; CPUID.(0DH,1):EBX). Offsets, sizes and 64-byte
 * alignment come from the host's CPUID.(0DH,i). The guest's CPUID must
 * report these for its own XCR0 and the components it is offered: the
 * hardware reports them for the XCR0 loaded at the time of the exit. */
uint32_t gcp_xsave_size(uint64_t xcr0, bool compacted);

/* Uncore PMON MSRs of the CPU model the guest sees: @cpuid1_eax is the
 * EAX the guest's CPUID leaf 1 returns (family, model). True if @msr is
 * one of the uncore performance-monitoring registers Linux's uncore driver
 * (arch/x86/events/intel/uncore*.c) programs on that model by its model
 * number alone. The guest then reads 0 and its writes are dropped: no
 * uncore counting is virtualized and nothing reaches the host's MSRs.
 * Explicit per-model ranges, no catch-all: any other MSR, and every MSR on
 * a model without an entry, is left to the caller (#GP). See
 * guest_cpu_policy.c for the table and why other models need none. */
bool gcp_uncore_pmon_msr(uint32_t cpuid1_eax, uint32_t msr);

/* The table gcp_uncore_pmon_msr() uses (for its unit tests). */
typedef struct {
    uint32_t first, last;       /* inclusive */
} gcp_msr_range_t;

typedef struct {
    uint32_t family, model;     /* as CPUID.1:EAX displays them */
    const gcp_msr_range_t *ranges;
    unsigned count;
} gcp_uncore_model_t;

extern const gcp_uncore_model_t gcp_uncore_models[];
extern const unsigned gcp_uncore_model_count;

/* XSETBV. @supported is the XCR0 mask the guest was told about (CPUID 0Dh)
 * and is ANDed with what the host supports. @cpl is the guest's CPL. */
bool gcp_xsetbv_valid(uint32_t index, uint64_t value, uint64_t supported,
                      unsigned cpl);

/* MOV to CR0 (also LMSW and CLTS after the caller builds the new value).
 * @long64: guest is in 64-bit mode (EFER.LMA and CS.L). On success *out is
 * the new guest-visible CR0 (ET forced to 1, bits 31:0 reserved bits
 * cleared). Hardware/fixed-bit adjustments are the caller's job. */
bool gcp_cr0_write(uint64_t old_cr0, uint64_t new_cr0, uint64_t efer,
                   uint64_t cr4, bool long64, uint64_t *out);

/* MOV to CR4. @allowed is the caller's mask of CR4 bits this guest may set
 * (start from gcp_host_caps()->cr4_supported and remove what its CPUID
 * hides). @cr3 is the current guest CR3 (PCIDE needs CR3[11:0] == 0). */
bool gcp_cr4_write(uint64_t old_cr4, uint64_t new_cr4, uint64_t efer,
                   uint64_t cr3, uint64_t allowed);

/* MOV to CR3. On success *out is the value to load (bit 63, the PCID
 * no-flush hint, is cleared). */
bool gcp_cr3_write(uint64_t new_cr3, uint64_t efer, uint64_t cr4,
                   uint64_t *out);

/* Load @xcr0 (a value that passed gcp_xsetbv_valid) into the hardware XCR0.
 * The hypervisor runs with CR4.OSXSAVE=0 and uses only x87/SSE, which do
 * not depend on XCR0; CR4.OSXSAVE is set only for the XSETBV and cleared
 * again. A value of 0 means "never set" and loads the reset value, 1 (x87).
 * No-op if the host has no XSAVE or the value is already loaded. Guest
 * entries load XCR0 through guest_fpu_enter() (boot/guest_fpu.h). */
void gcp_guest_xcr0_load(uint64_t xcr0);

/* The XCR0 value in the hardware register (0 = not known). */
extern uint64_t g_gcp_loaded_xcr0;

#endif /* BOOT_GUEST_CPU_POLICY_H */
