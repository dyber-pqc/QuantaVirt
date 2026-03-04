/* ===========================================================================
 * QuantaVirt Hypervisor - x86_64 CPU Intrinsics
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Low-level CPU intrinsics: CPUID, MSR, TSC, control register access.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_X86_64_CPU_H
#define QUANTAVIRT_ASM_X86_64_CPU_H

#include <quantavirt/types.h>

/* ===========================================================================
 * CPUID
 * ===========================================================================
 */

typedef struct {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} cpuid_regs_t;

static inline void cpuid(uint32_t leaf, uint32_t subleaf, cpuid_regs_t *regs)
{
    __asm__ volatile(
        "cpuid"
        : "=a"(regs->eax), "=b"(regs->ebx),
          "=c"(regs->ecx), "=d"(regs->edx)
        : "a"(leaf), "c"(subleaf)
    );
}

/* ===========================================================================
 * MSR Access
 * ===========================================================================
 */

#ifndef _QUANTAVIRT_RDMSR_DEFINED
#define _QUANTAVIRT_RDMSR_DEFINED
static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}
#endif

#ifndef _QUANTAVIRT_WRMSR_DEFINED
#define _QUANTAVIRT_WRMSR_DEFINED
static inline void wrmsr(uint32_t msr, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ volatile("wrmsr" :: "c"(msr), "a"(lo), "d"(hi) : "memory");
}
#endif

/* ===========================================================================
 * TSC
 * ===========================================================================
 */

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t rdtscp(uint32_t *aux)
{
    uint32_t lo, hi, a;
    __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(a));
    if (aux) *aux = a;
    return ((uint64_t)hi << 32) | lo;
}

/* ===========================================================================
 * Control Registers
 * ===========================================================================
 */

static inline uint64_t read_cr0(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr0, %0" : "=r"(val));
    return val;
}

static inline void write_cr0(uint64_t val)
{
    __asm__ volatile("mov %0, %%cr0" :: "r"(val) : "memory");
}

static inline uint64_t read_cr2(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr2, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_cr3(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr3, %0" : "=r"(val));
    return val;
}

static inline void write_cr3(uint64_t val)
{
    __asm__ volatile("mov %0, %%cr3" :: "r"(val) : "memory");
}

static inline uint64_t read_cr4(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr4, %0" : "=r"(val));
    return val;
}

static inline void write_cr4(uint64_t val)
{
    __asm__ volatile("mov %0, %%cr4" :: "r"(val) : "memory");
}

/* ===========================================================================
 * CPU Control
 * ===========================================================================
 */

static inline void cpu_enable_interrupts(void)
{
    __asm__ volatile("sti" ::: "memory");
}

static inline void cpu_disable_interrupts(void)
{
    __asm__ volatile("cli" ::: "memory");
}

static inline void cpu_halt(void)
{
    __asm__ volatile("hlt");
}

static inline void cpu_pause(void)
{
    __asm__ volatile("pause");
}

static inline uint64_t read_rflags(void)
{
    uint64_t val;
    __asm__ volatile("pushfq; pop %0" : "=r"(val));
    return val;
}

static inline void invlpg(void *addr)
{
    __asm__ volatile("invlpg (%0)" :: "r"(addr) : "memory");
}

static inline void wbinvd(void)
{
    __asm__ volatile("wbinvd" ::: "memory");
}

/* ===========================================================================
 * CPU Info
 * ===========================================================================
 */

typedef enum {
    CPU_VENDOR_UNKNOWN = 0,
    CPU_VENDOR_INTEL,
    CPU_VENDOR_AMD,
    CPU_VENDOR_OTHER
} cpu_vendor_t;

typedef struct {
    cpu_vendor_t vendor;
    char         vendor_string[16];
    char         brand_string[52];
    uint16_t     display_family;
    uint8_t      display_model;
    uint8_t      stepping;
    uint32_t     max_std_leaf;
    uint32_t     max_ext_leaf;
    uint8_t      phys_addr_bits;
    uint8_t      virt_addr_bits;
    uint32_t     cache_line_size;
    uint32_t     max_logical_cpus;
} cpu_info_t;

int              cpu_init(void);
const cpu_info_t *cpu_get_info(void);
bool             cpu_has_vmx(void);
bool             cpu_has_svm(void);
bool             cpu_has_ept(void);
bool             cpu_has_npt(void);
void             cpu_dump_info(void);

#endif /* QUANTAVIRT_ASM_X86_64_CPU_H */
