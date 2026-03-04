/* ===========================================================================
 * QuantaVirt Hypervisor - CPUID Leaf Definitions and Feature Flags
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * CPUID leaf constants, feature bit definitions, and emulation helpers
 * for x86-64 guest CPUID virtualization.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ARCH_X86_64_CPUID_H
#define QUANTAVIRT_ARCH_X86_64_CPUID_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Standard CPUID Leaves
 * ===========================================================================
 */

#define CPUID_VENDOR                0x00000000
#define CPUID_FEATURES              0x00000001
#define CPUID_CACHE_TLB             0x00000002
#define CPUID_SERIAL                0x00000003
#define CPUID_CACHE_PARAMS          0x00000004
#define CPUID_MONITOR_MWAIT         0x00000005
#define CPUID_THERMAL_POWER         0x00000006
#define CPUID_STRUCT_EXT_FEATURES   0x00000007
#define CPUID_XSAVE                 0x0000000D
#define CPUID_SGX                   0x00000012
#define CPUID_PROC_TRACE            0x00000014

/* ===========================================================================
 * Extended CPUID Leaves
 * ===========================================================================
 */

#define CPUID_EXT_MAX               0x80000000
#define CPUID_EXT_FEATURES_1        0x80000001
#define CPUID_EXT_BRAND_1           0x80000002
#define CPUID_EXT_BRAND_2           0x80000003
#define CPUID_EXT_BRAND_3           0x80000004
#define CPUID_EXT_CACHE_L1          0x80000005
#define CPUID_EXT_CACHE_L2          0x80000006
#define CPUID_EXT_APM               0x80000007
#define CPUID_EXT_ADDR_SIZE         0x80000008
#define CPUID_SVM_FEATURES          0x8000000A

/* ===========================================================================
 * Hypervisor CPUID Leaves (for guest detection)
 * ===========================================================================
 */

#define CPUID_HV_VENDOR             0x40000000
#define CPUID_HV_INTERFACE          0x40000001
#define CPUID_HV_VERSION            0x40000002
#define CPUID_HV_FEATURES           0x40000003
#define CPUID_HV_ENLIGHTENMENTS     0x40000004
#define CPUID_HV_LIMITS             0x40000005

/* QuantaVirt hypervisor signature */
#define CPUID_HV_SIG_EBX            0x746e6175  /* "uant" */
#define CPUID_HV_SIG_ECX            0x72695661  /* "aVir" */
#define CPUID_HV_SIG_EDX            0x00000074  /* "t\0\0\0" */

/* ===========================================================================
 * Feature Bits - CPUID.01H:ECX
 * ===========================================================================
 */

#define CPUID_01_ECX_SSE3           (1U << 0)
#define CPUID_01_ECX_PCLMULQDQ      (1U << 1)
#define CPUID_01_ECX_MONITOR        (1U << 3)
#define CPUID_01_ECX_VMX            (1U << 5)
#define CPUID_01_ECX_SMX            (1U << 6)
#define CPUID_01_ECX_SSSE3          (1U << 9)
#define CPUID_01_ECX_FMA            (1U << 12)
#define CPUID_01_ECX_SSE4_1         (1U << 19)
#define CPUID_01_ECX_SSE4_2         (1U << 20)
#define CPUID_01_ECX_X2APIC         (1U << 21)
#define CPUID_01_ECX_POPCNT         (1U << 23)
#define CPUID_01_ECX_AES            (1U << 25)
#define CPUID_01_ECX_XSAVE          (1U << 26)
#define CPUID_01_ECX_AVX            (1U << 28)
#define CPUID_01_ECX_RDRAND         (1U << 30)
#define CPUID_01_ECX_HYPERVISOR     (1U << 31)

/* ===========================================================================
 * Feature Bits - CPUID.01H:EDX
 * ===========================================================================
 */

#define CPUID_01_EDX_FPU            (1U << 0)
#define CPUID_01_EDX_TSC            (1U << 4)
#define CPUID_01_EDX_MSR            (1U << 5)
#define CPUID_01_EDX_PAE            (1U << 6)
#define CPUID_01_EDX_APIC           (1U << 9)
#define CPUID_01_EDX_SEP            (1U << 11)
#define CPUID_01_EDX_MTRR           (1U << 12)
#define CPUID_01_EDX_PGE            (1U << 13)
#define CPUID_01_EDX_CMOV           (1U << 15)
#define CPUID_01_EDX_PAT            (1U << 16)
#define CPUID_01_EDX_FXSR           (1U << 24)
#define CPUID_01_EDX_SSE            (1U << 25)
#define CPUID_01_EDX_SSE2           (1U << 26)
#define CPUID_01_EDX_HTT            (1U << 28)

/* ===========================================================================
 * Feature Bits - CPUID.07H:EBX
 * ===========================================================================
 */

#define CPUID_07_EBX_FSGSBASE       (1U << 0)
#define CPUID_07_EBX_BMI1           (1U << 3)
#define CPUID_07_EBX_AVX2           (1U << 5)
#define CPUID_07_EBX_SMEP           (1U << 7)
#define CPUID_07_EBX_BMI2           (1U << 8)
#define CPUID_07_EBX_INVPCID        (1U << 10)
#define CPUID_07_EBX_AVX512F        (1U << 16)
#define CPUID_07_EBX_RDSEED         (1U << 18)
#define CPUID_07_EBX_SMAP           (1U << 20)
#define CPUID_07_EBX_SHA            (1U << 29)

/* ===========================================================================
 * CPUID Emulation API
 * ===========================================================================
 */

/**
 * Emulate CPUID for a guest VM.
 * @param leaf      EAX input
 * @param subleaf   ECX input
 * @param eax       Output EAX
 * @param ebx       Output EBX
 * @param ecx       Output ECX
 * @param edx       Output EDX
 */
void cpuid_emulate(uint32_t leaf, uint32_t subleaf,
                   uint32_t *eax, uint32_t *ebx,
                   uint32_t *ecx, uint32_t *edx);

/**
 * Check if a specific CPUID feature should be exposed to the guest.
 */
bool cpuid_guest_has_feature(uint32_t leaf, int reg, uint32_t bit);

/**
 * Set or clear a CPUID feature for guest exposure.
 */
void cpuid_guest_set_feature(uint32_t leaf, int reg, uint32_t bit, bool enable);

#endif /* QUANTAVIRT_ARCH_X86_64_CPUID_H */
