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
 * Cache maintenance, events and locks
 *
 * The hypervisor runs with its EL2 MMU on and caches enabled (el2_mmu.c),
 * but a guest starts with its MMU off, and a secondary CPU reads its boot
 * parameters before its MMU is on: both see memory, not the caches. Code
 * that writes memory one of them reads first cleans it to the point of
 * coherency (dcache_clean_poc). Under QEMU's TCG none of this is visible
 * (there are no caches); on hardware it is required.
 * ===========================================================================
 */

#ifdef QV_AARCH64_HOST
/* Supplied by the host test: a log of every cache-maintenance range. */
void qv_hw_cache_op(const char *op, uint64_t start, uint64_t size);
#define dcache_clean_poc(start, size)                                          \
    qv_hw_cache_op("clean", (uint64_t)(uintptr_t)(start), (uint64_t)(size))
#define dcache_clean_inval_poc(start, size)                                    \
    qv_hw_cache_op("civac", (uint64_t)(uintptr_t)(start), (uint64_t)(size))
#define dcache_inval_poc(start, size)                                          \
    qv_hw_cache_op("ivac", (uint64_t)(uintptr_t)(start), (uint64_t)(size))
#define icache_inval_all() qv_hw_cache_op("ic", 0, 0)
#define cpu_sev() ((void)0)
#define cpu_wfe() ((void)0)
#define cpu_relax() ((void)0)
#else
/* Smallest D-cache line in the system (CTR_EL0.DminLine, in words). */
static inline uint64_t dcache_line_size(void) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    return 4ULL << ((ctr >> 16) & 0xF);
}

#define QV_DCACHE_RANGE(insn, start, size)                                     \
    do {                                                                       \
        uint64_t __line = dcache_line_size();                                  \
        uint64_t __a = (uint64_t)(uintptr_t)(start) & ~(__line - 1);           \
        uint64_t __end = (uint64_t)(uintptr_t)(start) + (uint64_t)(size);      \
        for (; __a < __end; __a += __line)                                     \
            __asm__ volatile("dc " insn ", %0" ::"r"(__a) : "memory");         \
        __asm__ volatile("dsb sy" ::: "memory");                               \
    } while (0)

/* Write dirty lines back so a non-cacheable reader sees the data. */
#define dcache_clean_poc(start, size) QV_DCACHE_RANGE("cvac", start, size)
/* Write back and drop: the next cacheable read comes from memory. */
#define dcache_clean_inval_poc(start, size) QV_DCACHE_RANGE("civac", start, size)
/* Drop without writing back: for memory written with the MMU off, where
 * any line in the cache is stale. */
#define dcache_inval_poc(start, size) QV_DCACHE_RANGE("ivac", start, size)
#define icache_inval_all()                                                     \
    __asm__ volatile("ic ialluis\n\tdsb ish\n\tisb" ::: "memory")
#define cpu_sev() __asm__ volatile("dsb ish\n\tsev" ::: "memory")
#define cpu_wfe() __asm__ volatile("wfe" ::: "memory")
#define cpu_relax() __asm__ volatile("yield" ::: "memory")
#endif

/*
 * Spinlock: ticket lock on load-acquire exclusive / store-release
 * (ARMv8.0, no LSE needed). Exclusives need Normal cacheable memory on
 * hardware: take locks only once the EL2 MMU is on.
 *
 * A waiter sleeps in WFE with the exclusive monitor armed on the owner
 * word (LDAXR), so the releasing store itself wakes it (the monitor
 * clearing is an event), as Linux's arm64 locks do: no SEV is needed,
 * and none can be missed. The unlock's SEV is kept for anyone waiting
 * in a plain WFE.
 */
/* A plain WFE can sleep through a missed SEV: code that waits in one at
 * EL2 also enables the timer event stream (CNTHCTL_EL2_EVNT), which wakes
 * it within 2^(EVNTI+1) counter ticks whatever happens: EVNTEN (bit 2),
 * EVNTI = 12 (8192 ticks: 8 us at 1 GHz, 330 us at 25 MHz). */
#define CNTHCTL_EL2_EVNT ((1ULL << 2) | (12ULL << 4))

typedef struct {
    volatile uint32_t next;
    volatile uint32_t owner;
} qv_spinlock_t;

#define QV_SPINLOCK_INIT {0, 0}

#ifdef QV_AARCH64_HOST
static inline void qv_spin_lock(qv_spinlock_t *l) { l->next++; l->owner = l->next - 1; }
static inline void qv_spin_unlock(qv_spinlock_t *l) { (void)l; }
#else
static inline void qv_spin_lock(qv_spinlock_t *l) {
    uint32_t ticket, tmp, fail;
    __asm__ volatile("1: ldaxr   %w0, [%3]\n"
                     "   add     %w1, %w0, #1\n"
                     "   stxr    %w2, %w1, [%3]\n"
                     "   cbnz    %w2, 1b\n"
                     : "=&r"(ticket), "=&r"(tmp), "=&r"(fail)
                     : "r"(&l->next)
                     : "memory");
    uint32_t cur;
    __asm__ volatile("   sevl\n"
                     "1: wfe\n"
                     "   ldaxr   %w0, [%1]\n"
                     "   cmp     %w0, %w2\n"
                     "   b.ne    1b\n"
                     : "=&r"(cur)
                     : "r"(&l->owner), "r"(ticket)
                     : "memory", "cc");
}

static inline void qv_spin_unlock(qv_spinlock_t *l) {
    __atomic_store_n(&l->owner, l->owner + 1, __ATOMIC_RELEASE);
    __asm__ volatile("dsb ish\n\tsev" ::: "memory");
}
#endif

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
