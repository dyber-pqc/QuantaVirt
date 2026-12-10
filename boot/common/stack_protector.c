/* ===========================================================================
 * QuantaVirt Hypervisor - Stack protector guard initialisation
 * File: boot/common/stack_protector.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * The kernel is built with -fstack-protector-strong
 * -mstack-protector-guard=global: protected functions copy the global
 * __stack_chk_guard (kernel/stubs.c, nonzero static value) into their frame
 * on entry and call __stack_chk_fail (kernel/stubs.c, panics) if it changed
 * on return.
 *
 * stack_protector_init() replaces the static guard with a random one. It
 * must not itself be protected (it changes the guard between its own
 * prologue and epilogue), so this file is built with -fno-stack-protector
 * (boot/CMakeLists.txt) and the function carries no_stack_protector as
 * well. kernel_main() calls it first: kernel_main never returns, so it is
 * the only frame live across the change whose canary is never checked,
 * and code that ran before it (entry.asm, parse_multiboot2_info,
 * pqc_boot_measure_image) has returned. APs start much later and only
 * ever see the new guard.
 * ===========================================================================
 */

#include <stdint.h>
#include <stdbool.h>

#if defined(__has_attribute)
#if __has_attribute(no_stack_protector)
#define QV_NO_STACK_PROTECTOR __attribute__((no_stack_protector))
#endif
#endif
#ifndef QV_NO_STACK_PROTECTOR
#define QV_NO_STACK_PROTECTOR
#endif

const char *stack_protector_init(void);

#ifdef QUANTAVIRT_KERNEL

extern uintptr_t __stack_chk_guard;     /* kernel/stubs.c */

static inline void sp_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
    __asm__ volatile("cpuid"
                     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                     : "a"(leaf), "c"(sub));
}

static inline uint64_t sp_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* RDSEED/RDRAND can transiently fail (CF=0); retry a bounded number of times. */
static inline bool sp_rdseed(uint64_t *v)
{
    for (int i = 0; i < 64; i++) {
        uint8_t ok;
        __asm__ volatile("rdseed %0; setc %1" : "=r"(*v), "=qm"(ok) : : "cc");
        if (ok)
            return true;
    }
    return false;
}

static inline bool sp_rdrand(uint64_t *v)
{
    for (int i = 0; i < 16; i++) {
        uint8_t ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(*v), "=qm"(ok) : : "cc");
        if (ok)
            return true;
    }
    return false;
}

/* splitmix64 finaliser: spreads the TSC fallback's few bits of entropy */
static inline uint64_t sp_mix(uint64_t z)
{
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

QV_NO_STACK_PROTECTOR __attribute__((noinline))
const char *stack_protector_init(void)
{
    uint32_t r[4];
    uint32_t max_leaf;
    uint64_t v = 0;
    const char *src = "tsc";

    sp_cpuid(0, 0, r);
    max_leaf = r[0];

    if (max_leaf >= 7) {
        sp_cpuid(7, 0, r);
        if ((r[1] & (1U << 18)) && sp_rdseed(&v))           /* RDSEED */
            src = "rdseed";
    }
    if (src[0] == 't' && max_leaf >= 1) {
        sp_cpuid(1, 0, r);
        if ((r[2] & (1U << 30)) && sp_rdrand(&v))           /* RDRAND */
            src = "rdrand";
    }
    if (src[0] == 't') {
        /* No hardware RNG: weak, but still differs per boot. */
        uint64_t t1 = sp_rdtsc();
        uint64_t t2 = sp_rdtsc();
        v = sp_mix(t1 ^ (t2 << 29) ^ (uint64_t)(uintptr_t)&r ^
                   (uint64_t)__stack_chk_guard);
    }

    /* Zero the low byte, as glibc and Linux do: an overflow through a
     * C-string copy then stops at the canary instead of leaking or
     * reproducing it. */
    v &= ~(uint64_t)0xFF;
    if (v == 0)
        v = 0x595e9fbd94fda700ULL;

    __stack_chk_guard = (uintptr_t)v;
    return src;
}

#else /* hosted build (unit tests): the C library owns the canary */

const char *stack_protector_init(void)
{
    return "hosted";
}

#endif /* QUANTAVIRT_KERNEL */
