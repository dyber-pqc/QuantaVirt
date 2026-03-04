/* ===========================================================================
 * QuantaVirt Hypervisor - Compiler Attributes and Builtins
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Compiler-specific attributes, barriers, and access primitives.
 * Assumes GCC or Clang compatible compiler.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_COMPILER_H
#define QUANTAVIRT_COMPILER_H

/* ===========================================================================
 * Type Attributes
 * ===========================================================================
 */

#define __packed            __attribute__((packed))
#define __aligned(x)        __attribute__((aligned(x)))
#define __unused            __attribute__((unused))
#define __noreturn          __attribute__((noreturn))
#define __weak              __attribute__((weak))
#define __section(x)        __attribute__((section(x)))
#ifndef __always_inline
#define __always_inline     __attribute__((always_inline)) inline
#endif
#define __noinline          __attribute__((noinline))
#define __pure              __attribute__((pure))
#define __const             __attribute__((const))
#define __cold              __attribute__((cold))
#define __hot               __attribute__((hot))
#define __used              __attribute__((used))
#define __deprecated        __attribute__((deprecated))
#define __printf(f, a)      __attribute__((format(printf, f, a)))

/* Cache line alignment */
#define __cacheline_aligned __attribute__((aligned(64)))
#define __page_aligned      __attribute__((aligned(4096)))

/* ===========================================================================
 * Memory Barriers
 * ===========================================================================
 */

#define barrier()           __asm__ __volatile__("" ::: "memory")

#ifdef __x86_64__
#define mb()                __asm__ __volatile__("mfence" ::: "memory")
#define rmb()               __asm__ __volatile__("lfence" ::: "memory")
#define wmb()               __asm__ __volatile__("sfence" ::: "memory")
#define smp_mb()            mb()
#define smp_rmb()           rmb()
#define smp_wmb()           wmb()
#elif defined(__aarch64__)
#define mb()                __asm__ __volatile__("dsb sy" ::: "memory")
#define rmb()               __asm__ __volatile__("dsb ld" ::: "memory")
#define wmb()               __asm__ __volatile__("dsb st" ::: "memory")
#define smp_mb()            __asm__ __volatile__("dmb ish" ::: "memory")
#define smp_rmb()           __asm__ __volatile__("dmb ishld" ::: "memory")
#define smp_wmb()           __asm__ __volatile__("dmb ishst" ::: "memory")
#else
#define mb()                barrier()
#define rmb()               barrier()
#define wmb()               barrier()
#define smp_mb()            barrier()
#define smp_rmb()           barrier()
#define smp_wmb()           barrier()
#endif

/* ===========================================================================
 * Volatile Access Primitives
 * ===========================================================================
 */

#define READ_ONCE(x)    ({ \
    __typeof__(x) __val = (*(volatile __typeof__(x) *)&(x)); \
    __val; \
})

#define WRITE_ONCE(x, val) do { \
    *(volatile __typeof__(x) *)&(x) = (val); \
} while (0)

/* ===========================================================================
 * Branch Prediction Hints
 * ===========================================================================
 */

#ifndef likely
#define likely(x)           __builtin_expect(!!(x), 1)
#endif

#ifndef unlikely
#define unlikely(x)         __builtin_expect(!!(x), 0)
#endif

/* ===========================================================================
 * Unreachable / Fallthrough
 * ===========================================================================
 */

#define unreachable()       __builtin_unreachable()

#if __has_attribute(fallthrough)
#define fallthrough         __attribute__((fallthrough))
#else
#define fallthrough         do {} while (0)
#endif

/* ===========================================================================
 * Type Checking Helpers
 * ===========================================================================
 */

#define BUILD_BUG_ON(cond) \
    _Static_assert(!(cond), "BUILD_BUG_ON failed: " #cond)

#define BUILD_BUG_ON_ZERO(e) \
    ((int)(sizeof(struct { int:(-!!(e)); })))

#endif /* QUANTAVIRT_COMPILER_H */
