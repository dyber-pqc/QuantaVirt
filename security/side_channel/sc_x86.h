/* ===========================================================================
 * QuantaVirt Hypervisor - Side-Channel Mitigations: x86 helpers (internal)
 * File: security/side_channel/sc_x86.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * CPUID/MSR helpers and the sub-module entry points shared by the files in
 * security/side_channel/. Freestanding: no libc. Every MSR access in this
 * directory is reached only after the CPUID bit that enumerates the MSR has
 * been checked, so none of them can #GP on a CPU (or an emulator such as
 * QEMU TCG or Bochs) that lacks it.
 */

#ifndef QUANTAVIRT_SECURITY_SC_X86_H
#define QUANTAVIRT_SECURITY_SC_X86_H

#include <stdint.h>
#include <stdbool.h>

#define MSR_IA32_SPEC_CTRL          0x048
#define MSR_IA32_PRED_CMD           0x049
#define MSR_IA32_ARCH_CAPABILITIES  0x10A
#define MSR_IA32_FLUSH_CMD          0x10B
#define MSR_IA32_TSX_CTRL           0x122

/* IA32_SPEC_CTRL */
#define SPEC_CTRL_IBRS              (1ULL << 0)
#define SPEC_CTRL_STIBP             (1ULL << 1)
#define SPEC_CTRL_SSBD              (1ULL << 2)

/* CPUID.(EAX=7,ECX=0):EDX */
#define CPUID7_EDX_MD_CLEAR         (1U << 10)
#define CPUID7_EDX_IBRS_IBPB        (1U << 26)
#define CPUID7_EDX_STIBP            (1U << 27)
#define CPUID7_EDX_L1D_FLUSH        (1U << 28)
#define CPUID7_EDX_ARCH_CAP         (1U << 29)
#define CPUID7_EDX_SSBD             (1U << 31)

/* IA32_ARCH_CAPABILITIES */
#define ARCH_CAP_RDCL_NO            (1ULL << 0)     /* not affected by L1TF */
#define ARCH_CAP_IBRS_ALL           (1ULL << 1)     /* enhanced IBRS */
#define ARCH_CAP_SKIP_L1DFL_VMENTRY (1ULL << 3)     /* no L1D flush needed */
#define ARCH_CAP_MDS_NO             (1ULL << 5)
#define ARCH_CAP_TSX_CTRL_MSR       (1ULL << 7)
#define ARCH_CAP_TAA_NO             (1ULL << 8)

static inline void sc_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t r[4])
{
    __asm__ volatile("cpuid"
                     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                     : "a"(leaf), "c"(subleaf));
}

static inline uint64_t sc_rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

static inline void sc_wrmsr(uint32_t msr, uint64_t value)
{
    __asm__ volatile("wrmsr"
                     : : "c"(msr), "a"((uint32_t)value),
                         "d"((uint32_t)(value >> 32))
                     : "memory");
}

/* CPUID.(7,0):EDX, or 0 if the CPU's highest basic leaf is below 7 (a CPU
 * returns the highest basic leaf's data for out-of-range leaves). */
static inline uint32_t sc_cpuid7_edx(void)
{
    uint32_t r[4];
    sc_cpuid(0, 0, r);
    if (r[0] < 7)
        return 0;
    sc_cpuid(7, 0, r);
    return r[3];
}

/* CPUID.80000008h:EBX, or 0 if that leaf is not implemented. */
static inline uint32_t sc_cpuid_80000008_ebx(void)
{
    uint32_t r[4];
    sc_cpuid(0x80000000U, 0, r);
    if (r[0] < 0x80000008U)
        return 0;
    sc_cpuid(0x80000008U, 0, r);
    return r[1];
}

/* IA32_ARCH_CAPABILITIES, read only if CPUID enumerates it. */
static inline uint64_t sc_arch_capabilities(void)
{
    return (sc_cpuid7_edx() & CPUID7_EDX_ARCH_CAP)
               ? sc_rdmsr(MSR_IA32_ARCH_CAPABILITIES) : 0;
}

/* "GenuineIntel" */
static inline bool sc_cpu_is_intel(void)
{
    uint32_t r[4];
    sc_cpuid(0, 0, r);
    return r[1] == 0x756E6547U && r[3] == 0x49656E69U && r[2] == 0x6C65746EU;
}

/* ---------------------------------------------------------------------------
 * Sub-module entry points (spectre_v2.c, l1tf.c, mds_taa.c)
 * ---------------------------------------------------------------------------
 */
uint32_t spectre_v2_detect(void);
void     spectre_v2_ibpb(void);
void     spectre_v2_write_spec_ctrl(uint64_t value);

uint32_t l1tf_detect(void);
void     l1tf_flush_l1d(void);

uint32_t mds_taa_detect(void);
void     mds_clear_buffers(void);
void     mds_taa_disable_tsx(void);

#endif /* QUANTAVIRT_SECURITY_SC_X86_H */
