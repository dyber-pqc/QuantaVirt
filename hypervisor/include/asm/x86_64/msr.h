/* ===========================================================================
 * QuantaVirt Hypervisor - x86_64 MSR Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Model Specific Register addresses for Intel and AMD processors.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_X86_64_MSR_H
#define QUANTAVIRT_ASM_X86_64_MSR_H

#include <quantavirt/types.h>

/* ===========================================================================
 * General MSRs
 * ===========================================================================
 */

#define MSR_IA32_TSC                0x00000010
#define MSR_IA32_PLATFORM_ID        0x00000017
#define MSR_IA32_APIC_BASE          0x0000001B
#define MSR_IA32_FEATURE_CONTROL    0x0000003A
#define MSR_IA32_TSC_ADJUST         0x0000003B
#define MSR_IA32_BIOS_SIGN_ID       0x0000008B
#define MSR_IA32_PMC0               0x000000C1
#define MSR_IA32_MPERF              0x000000E7
#define MSR_IA32_APERF              0x000000E8
#define MSR_IA32_MTRRCAP            0x000000FE
#define MSR_IA32_SYSENTER_CS        0x00000174
#define MSR_IA32_SYSENTER_ESP       0x00000175
#define MSR_IA32_SYSENTER_EIP       0x00000176
#define MSR_IA32_MCG_CAP            0x00000179
#define MSR_IA32_MCG_STATUS         0x0000017A
#define MSR_IA32_MCG_CTL            0x0000017B
#define MSR_IA32_PERF_STATUS        0x00000198
#define MSR_IA32_PERF_CTL           0x00000199
#define MSR_IA32_MISC_ENABLE        0x000001A0
#define MSR_IA32_DEBUGCTLMSR        0x000001D9
#define MSR_IA32_PAT                0x00000277
#define MSR_IA32_PERF_GLOBAL_CTRL   0x0000038F
#define MSR_IA32_PERF_GLOBAL_STATUS 0x0000038E

/* IA32_FEATURE_CONTROL bits */
#define FEATURE_CONTROL_LOCKED      (1ULL << 0)
#define FEATURE_CONTROL_VMXON_SMX   (1ULL << 1)
#define FEATURE_CONTROL_VMXON       (1ULL << 2)

/* ===========================================================================
 * EFER (Extended Feature Enable Register)
 * ===========================================================================
 */

#define MSR_EFER                    0xC0000080

#define EFER_SCE                    (1ULL << 0)     /* SYSCALL Enable */
#define EFER_LME                    (1ULL << 8)     /* Long Mode Enable */
#define EFER_LMA                    (1ULL << 10)    /* Long Mode Active */
#define EFER_NXE                    (1ULL << 11)    /* No-Execute Enable */
#define EFER_SVME                   (1ULL << 12)    /* SVM Enable */
#define EFER_LMSLE                  (1ULL << 13)    /* Long Mode Seg Limit */
#define EFER_FFXSR                  (1ULL << 14)    /* Fast FXSAVE/FXRSTOR */
#define EFER_TCE                    (1ULL << 15)    /* Translation Cache Ext */

/* ===========================================================================
 * SYSCALL / SYSRET MSRs
 * ===========================================================================
 */

#define MSR_STAR                    0xC0000081
#define MSR_LSTAR                   0xC0000082
#define MSR_CSTAR                   0xC0000083
#define MSR_SFMASK                  0xC0000084

/* ===========================================================================
 * FS/GS Base MSRs
 * ===========================================================================
 */

#define MSR_FS_BASE                 0xC0000100
#define MSR_GS_BASE                 0xC0000101
#define MSR_KERNEL_GS_BASE          0xC0000102
#define MSR_TSC_AUX                 0xC0000103

/* ===========================================================================
 * Intel VMX MSRs
 * ===========================================================================
 */

#define MSR_IA32_VMX_BASIC              0x00000480
#define MSR_IA32_VMX_PINBASED_CTLS      0x00000481
#define MSR_IA32_VMX_PROCBASED_CTLS     0x00000482
#define MSR_IA32_VMX_EXIT_CTLS          0x00000483
#define MSR_IA32_VMX_ENTRY_CTLS         0x00000484
#define MSR_IA32_VMX_MISC               0x00000485
#define MSR_IA32_VMX_CR0_FIXED0         0x00000486
#define MSR_IA32_VMX_CR0_FIXED1         0x00000487
#define MSR_IA32_VMX_CR4_FIXED0         0x00000488
#define MSR_IA32_VMX_CR4_FIXED1         0x00000489
#define MSR_IA32_VMX_VMCS_ENUM          0x0000048A
#define MSR_IA32_VMX_PROCBASED_CTLS2    0x0000048B
#define MSR_IA32_VMX_EPT_VPID_CAP       0x0000048C
#define MSR_IA32_VMX_TRUE_PINBASED_CTLS 0x0000048D
#define MSR_IA32_VMX_TRUE_PROCBASED_CTLS 0x0000048E
#define MSR_IA32_VMX_TRUE_EXIT_CTLS     0x0000048F
#define MSR_IA32_VMX_TRUE_ENTRY_CTLS    0x00000490
#define MSR_IA32_VMX_VMFUNC             0x00000491

/* ===========================================================================
 * AMD SVM MSRs
 * ===========================================================================
 */

#define MSR_AMD_VM_CR               0xC0010114
#define MSR_AMD_IGNNE               0xC0010115
#define MSR_AMD_SMM_CTL             0xC0010116
#define MSR_AMD_VM_HSAVE_PA         0xC0010117
#define MSR_AMD_SVM_KEY             0xC0010118

/* VM_CR bits */
#define VM_CR_DPD                   (1ULL << 0)
#define VM_CR_R_INIT                (1ULL << 1)
#define VM_CR_DIS_A20M              (1ULL << 2)
#define VM_CR_LOCK                  (1ULL << 3)
#define VM_CR_SVMDIS                (1ULL << 4)

/* ===========================================================================
 * MTRR MSRs
 * ===========================================================================
 */

#define MSR_IA32_MTRR_DEF_TYPE      0x000002FF
#define MSR_IA32_MTRR_PHYSBASE0     0x00000200
#define MSR_IA32_MTRR_PHYSMASK0     0x00000201

#define MTRR_DEF_TYPE_ENABLE        (1ULL << 11)
#define MTRR_DEF_TYPE_FE            (1ULL << 10)

/* ===========================================================================
 * x2APIC MSRs
 * ===========================================================================
 */

#define MSR_X2APIC_BASE             0x00000800
#define MSR_X2APIC_ID               0x00000802
#define MSR_X2APIC_VERSION          0x00000803
#define MSR_X2APIC_TPR              0x00000808
#define MSR_X2APIC_PPR              0x0000080A
#define MSR_X2APIC_EOI              0x0000080B
#define MSR_X2APIC_LDR              0x0000080D
#define MSR_X2APIC_SVR              0x0000080F
#define MSR_X2APIC_ICR              0x00000830
#define MSR_X2APIC_SELF_IPI         0x0000083F

/* ===========================================================================
 * Aliases for naming compatibility
 * Various VMX files use MSR_IA32_* prefix while this header uses shorter names
 * ===========================================================================
 */

#ifndef MSR_IA32_EFER
#define MSR_IA32_EFER               MSR_EFER
#endif

#ifndef MSR_IA32_STAR
#define MSR_IA32_STAR               MSR_STAR
#endif

#ifndef MSR_IA32_LSTAR
#define MSR_IA32_LSTAR              MSR_LSTAR
#endif

#ifndef MSR_IA32_CSTAR
#define MSR_IA32_CSTAR              MSR_CSTAR
#endif

#ifndef MSR_IA32_FMASK
#define MSR_IA32_FMASK              MSR_SFMASK
#endif

#ifndef MSR_IA32_FS_BASE
#define MSR_IA32_FS_BASE            MSR_FS_BASE
#endif

#ifndef MSR_IA32_GS_BASE
#define MSR_IA32_GS_BASE            MSR_GS_BASE
#endif

#ifndef MSR_IA32_KERNEL_GS_BASE
#define MSR_IA32_KERNEL_GS_BASE     MSR_KERNEL_GS_BASE
#endif

#ifndef EFER_VALID_BITS
#define EFER_VALID_BITS             (EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE)
#endif

/* ===========================================================================
 * MSR Read/Write Intrinsics
 * Only define if not already provided by cpu.h
 * ===========================================================================
 */

#ifndef _QUANTAVIRT_RDMSR_DEFINED
#define _QUANTAVIRT_RDMSR_DEFINED
static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ __volatile__("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}
#endif

#ifndef _QUANTAVIRT_WRMSR_DEFINED
#define _QUANTAVIRT_WRMSR_DEFINED
static inline void wrmsr(uint32_t msr, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ __volatile__("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}
#endif

#ifndef _QUANTAVIRT_XSETBV_DEFINED
#define _QUANTAVIRT_XSETBV_DEFINED
static inline void xsetbv(uint32_t xcr, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ __volatile__("xsetbv" : : "c"(xcr), "a"(lo), "d"(hi));
}
#endif

#endif /* QUANTAVIRT_ASM_X86_64_MSR_H */
