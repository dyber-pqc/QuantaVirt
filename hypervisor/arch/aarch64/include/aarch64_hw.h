/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 hardware access
 * File: hypervisor/arch/aarch64/include/aarch64_hw.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Every system-register access, barrier, TLB invalidation and MMIO access
 * in the AArch64 code goes through this header.
 *
 * Built for the target (the default), these are the real instructions.
 * Built with QV_AARCH64_HOST defined (the host unit tests in tests/unit
 * and the fuzz harnesses), they call hooks the test supplies instead, so
 * stage-2, vGIC, exit decoding and SMMU code runs on an x86-64 build
 * host and the test can see which registers were written.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_HW_H
#define QUANTAVIRT_AARCH64_HW_H

#include <stddef.h>
#include <stdint.h>

#ifdef QV_AARCH64_HOST

/* Supplied by the host test (tests/unit/aarch64_host.h has defaults). */
uint64_t qv_hw_read_sysreg(const char *name);
void qv_hw_write_sysreg(const char *name, uint64_t val);
void qv_hw_tlbi(const char *op, uint64_t arg);
uint32_t qv_hw_mmio_read32(uint64_t addr);
void qv_hw_mmio_write32(uint64_t addr, uint32_t val);
uint64_t qv_hw_mmio_read64(uint64_t addr);
void qv_hw_mmio_write64(uint64_t addr, uint64_t val);

#define read_sysreg(reg) qv_hw_read_sysreg(#reg)
#define write_sysreg(reg, val) qv_hw_write_sysreg(#reg, (uint64_t)(val))
#define read_sysreg_s(reg) qv_hw_read_sysreg(reg)
#define write_sysreg_s(reg, val) qv_hw_write_sysreg(reg, (uint64_t)(val))
#define isb() ((void)0)
#define dsb(opt) ((void)0)
#define hw_tlbi(op) qv_hw_tlbi(#op, 0)
#define hw_tlbi_arg(op, arg) qv_hw_tlbi(#op, (uint64_t)(arg))

static inline uint32_t mmio_read32(uint64_t addr) {
    return qv_hw_mmio_read32(addr);
}
static inline void mmio_write32(uint64_t addr, uint32_t val) {
    qv_hw_mmio_write32(addr, val);
}
static inline uint64_t mmio_read64(uint64_t addr) {
    return qv_hw_mmio_read64(addr);
}
static inline void mmio_write64(uint64_t addr, uint64_t val) {
    qv_hw_mmio_write64(addr, val);
}

#else /* target */

#define read_sysreg(reg)                                                       \
    ({                                                                         \
        uint64_t __val;                                                        \
        __asm__ volatile("mrs %0, " #reg : "=r"(__val));                       \
        __val;                                                                 \
    })

#define write_sysreg(reg, val)                                                 \
    do {                                                                       \
        uint64_t __val = (uint64_t)(val);                                      \
        __asm__ volatile("msr " #reg ", %0" : : "r"(__val));                   \
    } while (0)

/* For registers named by their S<op0>_<op1>_C<n>_C<m>_<op2> encoding. */
#define read_sysreg_s(reg)                                                     \
    ({                                                                         \
        uint64_t __val;                                                        \
        __asm__ volatile("mrs %0, " reg : "=r"(__val));                        \
        __val;                                                                 \
    })

#define write_sysreg_s(reg, val)                                               \
    do {                                                                       \
        uint64_t __val = (uint64_t)(val);                                      \
        __asm__ volatile("msr " reg ", %0" : : "r"(__val));                    \
    } while (0)

#define isb() __asm__ volatile("isb" ::: "memory")
#define dsb(opt) __asm__ volatile("dsb " #opt ::: "memory")
#define hw_tlbi(op) __asm__ volatile("tlbi " #op ::: "memory")
#define hw_tlbi_arg(op, arg)                                                   \
    __asm__ volatile("tlbi " #op ", %0" ::"r"((uint64_t)(arg)) : "memory")

static inline uint32_t mmio_read32(uint64_t addr) {
    return *(volatile uint32_t *)(uintptr_t)addr;
}
static inline void mmio_write32(uint64_t addr, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)addr = val;
}
static inline uint64_t mmio_read64(uint64_t addr) {
    return *(volatile uint64_t *)(uintptr_t)addr;
}
static inline void mmio_write64(uint64_t addr, uint64_t val) {
    *(volatile uint64_t *)(uintptr_t)addr = val;
}

#endif /* QV_AARCH64_HOST */

/* ===========================================================================
 * Memory the AArch64 code asks for. The hypervisor (or a test) provides
 * these; the boot test's are in test/qv_test_main.c, the host tests' in
 * tests/unit/aarch64_host.h.
 * ===========================================================================
 */
void *page_alloc(void);                         /* one zeroed-or-not 4 KiB page */
void page_free(void *page);
void *kmalloc(size_t size);
void kfree(void *ptr);
void *alloc_pages(size_t size, size_t align);   /* size bytes, align-aligned */
void free_pages_impl(void *ptr);
uint64_t virt_to_phys_impl(void *virt);
void *phys_to_virt_impl(uint64_t phys);

#endif /* QUANTAVIRT_AARCH64_HW_H */
