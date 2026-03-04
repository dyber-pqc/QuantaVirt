/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 CPU Intrinsics
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ARM64 system register access, barriers, and CPU identification.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_AARCH64_CPU_H
#define QUANTAVIRT_ASM_AARCH64_CPU_H

#include <quantavirt/types.h>

/* ===========================================================================
 * System Register Access Macros
 * ===========================================================================
 */

#define read_sysreg(reg) ({ \
    uint64_t __val; \
    __asm__ volatile("mrs %0, " #reg : "=r"(__val)); \
    __val; \
})

#define write_sysreg(reg, val) do { \
    uint64_t __val = (uint64_t)(val); \
    __asm__ volatile("msr " #reg ", %0" :: "r"(__val)); \
} while (0)

/* ===========================================================================
 * Common System Registers
 * ===========================================================================
 */

/* Current Exception Level */
static inline uint32_t arm64_current_el(void)
{
    uint64_t val;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(val));
    return (uint32_t)((val >> 2) & 0x3);
}

/* CPU ID */
static inline uint64_t arm64_read_mpidr(void)
{
    uint64_t val;
    __asm__ volatile("mrs %0, MPIDR_EL1" : "=r"(val));
    return val;
}

/* Main ID Register */
static inline uint64_t arm64_read_midr(void)
{
    uint64_t val;
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(val));
    return val;
}

/* ===========================================================================
 * Memory Barriers
 * ===========================================================================
 */

static inline void arm64_dsb_sy(void)
{
    __asm__ volatile("dsb sy" ::: "memory");
}

static inline void arm64_dsb_ish(void)
{
    __asm__ volatile("dsb ish" ::: "memory");
}

static inline void arm64_isb(void)
{
    __asm__ volatile("isb" ::: "memory");
}

static inline void arm64_dmb_ish(void)
{
    __asm__ volatile("dmb ish" ::: "memory");
}

/* ===========================================================================
 * Interrupt Control
 * ===========================================================================
 */

static inline void arm64_enable_interrupts(void)
{
    __asm__ volatile("msr daifclr, #0xF" ::: "memory");
}

static inline void arm64_disable_interrupts(void)
{
    __asm__ volatile("msr daifset, #0xF" ::: "memory");
}

static inline uint64_t arm64_read_daif(void)
{
    uint64_t val;
    __asm__ volatile("mrs %0, DAIF" : "=r"(val));
    return val;
}

/* ===========================================================================
 * Cache Operations
 * ===========================================================================
 */

static inline void arm64_dc_civac(void *addr)
{
    __asm__ volatile("dc civac, %0" :: "r"(addr) : "memory");
}

static inline void arm64_ic_iallu(void)
{
    __asm__ volatile("ic iallu" ::: "memory");
}

/* ===========================================================================
 * TLB Invalidation
 * ===========================================================================
 */

static inline void arm64_tlbi_alle2(void)
{
    __asm__ volatile("tlbi alle2" ::: "memory");
}

static inline void arm64_tlbi_vmalls12e1(void)
{
    __asm__ volatile("tlbi vmalls12e1" ::: "memory");
}

/* ===========================================================================
 * Wait For Interrupt / Event
 * ===========================================================================
 */

static inline void arm64_wfi(void)
{
    __asm__ volatile("wfi");
}

static inline void arm64_wfe(void)
{
    __asm__ volatile("wfe");
}

static inline void arm64_sev(void)
{
    __asm__ volatile("sev");
}

/* ===========================================================================
 * CPU Info
 * ===========================================================================
 */

typedef struct {
    uint64_t    midr;
    uint64_t    mpidr;
    uint32_t    implementer;
    uint32_t    variant;
    uint32_t    architecture;
    uint32_t    part_num;
    uint32_t    revision;
    uint32_t    current_el;
    bool        vhe_supported;
} arm64_cpu_info_t;

int                      arm64_cpu_init(void);
const arm64_cpu_info_t  *arm64_cpu_get_info(void);

#endif /* QUANTAVIRT_ASM_AARCH64_CPU_H */
