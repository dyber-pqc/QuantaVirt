// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
//
// Retbleed microbenchmark (user space, native on the machine it runs on).
//
// Measures what the hypervisor's QV_RETBLEED=thunk build adds, using the
// same thunk code (boot/common/retbleed.asm):
//   - per return: a chain of non-inlined calls, built with plain RET
//     (variant "plain"), with every RET through the shared return thunk
//     (-mfunction-return=thunk-extern, variant "thunk"), and with GCC's
//     inline retpoline-style return thunk (-mfunction-return=thunk, variant
//     "inline", for reference);
//   - per return with the SRSO safe-RET thunk in place, as boot patches it
//     on affected AMD CPUs (variants "srso" and "srso_alias": the same
//     instructions; the aliased pair's 2 MiB placement is the kernel linker
//     script's and only matters on Zen 3/4);
//   - per VM exit: one call to each untraining sequence (Retbleed, SRSO,
//     SRSO alias; thunk build only);
//   - a 32-entry RSB fill (Linux's FILL_RETURN_BUFFER), which the
//     hypervisor does on every VM exit.
// Results are TSC ticks (the unit of the hypervisor's [BENCH] lines), the
// minimum over repetitions, which filters out interrupts and migrations.
//
// Build (see .github/workflows/retbleed-bench.yml):
//   gcc -O2 -mno-red-zone -fcf-protection=none -DVARIANT='"plain"' bench.c -o bench-plain
//   nasm -f elf64 ../../../boot/common/retbleed.asm -o retbleed.o
//   gcc -O2 -mno-red-zone -fcf-protection=none -DVARIANT='"thunk"' -DHAVE_UNTRAIN -mfunction-return=thunk-extern \
//       bench.c retbleed.o -o bench-thunk
//   gcc -O2 -mno-red-zone -fcf-protection=none -DVARIANT='"inline"' -mfunction-return=thunk bench.c -o bench-inline
//   nasm -f elf64 -DQV_BENCH_SRSO_THUNK ../../../boot/common/retbleed.asm -o retbleed-srso.o
//   gcc -O2 -mno-red-zone -fcf-protection=none -DVARIANT='"srso"' -mfunction-return=thunk-extern \
//       bench.c retbleed-srso.o -o bench-srso
//   (and the same with -DQV_BENCH_SRSO_ALIAS_THUNK for bench-srso_alias)

#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <x86intrin.h>

#ifndef VARIANT
#define VARIANT "plain"
#endif

#define DEPTH 16          /* calls (and returns) per outer iteration */
#define ITERS 200000
#define REPS  31

static volatile int sink;

#define NOINL __attribute__((noinline))
/* A chain of DEPTH functions; each does a little work so it is not folded. */
NOINL static int f0(int x)  { __asm__ volatile("" : "+r"(x)); return x + 1; }
NOINL static int f1(int x)  { return f0(x) + 1; }
NOINL static int f2(int x)  { return f1(x) + 1; }
NOINL static int f3(int x)  { return f2(x) + 1; }
NOINL static int f4(int x)  { return f3(x) + 1; }
NOINL static int f5(int x)  { return f4(x) + 1; }
NOINL static int f6(int x)  { return f5(x) + 1; }
NOINL static int f7(int x)  { return f6(x) + 1; }
NOINL static int f8(int x)  { return f7(x) + 1; }
NOINL static int f9(int x)  { return f8(x) + 1; }
NOINL static int f10(int x) { return f9(x) + 1; }
NOINL static int f11(int x) { return f10(x) + 1; }
NOINL static int f12(int x) { return f11(x) + 1; }
NOINL static int f13(int x) { return f12(x) + 1; }
NOINL static int f14(int x) { return f13(x) + 1; }
NOINL static int f15(int x) { return f14(x) + 1; }

NOINL static void empty(void) { __asm__ volatile("" ::: "memory"); }

static inline uint64_t tsc_begin(void)
{
    _mm_lfence();
    return __rdtsc();
}

static inline uint64_t tsc_end(void)
{
    unsigned int aux;
    uint64_t t = __rdtscp(&aux);
    _mm_lfence();
    return t;
}

static double min_ticks_per(uint64_t (*body)(void), double per)
{
    uint64_t best = UINT64_MAX;
    for (int r = 0; r < REPS; r++) {
        uint64_t t = body();
        if (t < best)
            best = t;
    }
    return (double)best / per;
}

static uint64_t run_chain(void)
{
    int acc = 0;
    uint64_t t0 = tsc_begin();
    for (int i = 0; i < ITERS; i++)
        acc += f15(i);
    uint64_t t1 = tsc_end();
    sink = acc;
    return t1 - t0;
}

static uint64_t run_empty(void)
{
    uint64_t t0 = tsc_begin();
    for (int i = 0; i < ITERS; i++)
        empty();
    uint64_t t1 = tsc_end();
    return t1 - t0;
}

#ifdef HAVE_UNTRAIN
extern void qv_retbleed_untrain(void);
static uint64_t run_untrain(void)
{
    uint64_t t0 = tsc_begin();
    for (int i = 0; i < ITERS; i++)
        qv_retbleed_untrain();
    uint64_t t1 = tsc_end();
    return t1 - t0;
}

/* The SRSO untraining routines, called as the VM-exit path does (from
 * assembly: qv_srso_untrain writes RAX). Each returns through its own
 * safe RET. */
static uint64_t run_srso_untrain(void)
{
    uint64_t t0 = tsc_begin();
    for (int i = 0; i < ITERS; i++)
        __asm__ volatile("call qv_srso_untrain" ::: "rax", "memory");
    uint64_t t1 = tsc_end();
    return t1 - t0;
}

static uint64_t run_srso_alias_untrain(void)
{
    uint64_t t0 = tsc_begin();
    for (int i = 0; i < ITERS; i++)
        __asm__ volatile("call qv_srso_alias_untrain" ::: "memory");
    uint64_t t1 = tsc_end();
    return t1 - t0;
}
#endif

/* 32 CALLs whose return addresses are dropped (RSB stuffing), as Linux's
 * __FILL_RETURN_BUFFER: each CALL skips an INT3 trap; the stack is reset. */
static uint64_t run_rsb_fill(void)
{
    uint64_t t0 = tsc_begin();
    for (int i = 0; i < ITERS; i++) {
        __asm__ volatile(
            "mov $16, %%ecx\n\t"
            "1: call 2f\n\t"
            "int3\n\t"
            "2: call 3f\n\t"
            "int3\n\t"
            "3: dec %%ecx\n\t"
            "jnz 1b\n\t"
            "add $256, %%rsp\n\t"
            "lfence\n\t"
            ::: "rcx", "memory", "cc");
    }
    uint64_t t1 = tsc_end();
    return t1 - t0;
}

static double tsc_mhz(void)
{
    struct timespec a, b, d = { 0, 200 * 1000 * 1000 };
    clock_gettime(CLOCK_MONOTONIC, &a);
    uint64_t t0 = __rdtsc();
    nanosleep(&d, NULL);
    uint64_t t1 = __rdtsc();
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ns = (b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec);
    return (double)(t1 - t0) / ns * 1000.0;
}

int main(void)
{
    printf("ubench_tsc_mhz=%.1f\n", tsc_mhz());
    /* Warm up caches and predictors. */
    run_chain();
    run_empty();

    double call_ret = min_ticks_per(run_chain, (double)ITERS * DEPTH);
    double empty_call = min_ticks_per(run_empty, (double)ITERS);
    printf("ubench_%s_call_return_tsc=%.3f\n", VARIANT, call_ret);
    printf("ubench_%s_empty_call_tsc=%.3f\n", VARIANT, empty_call);
    printf("ubench_%s_rsb_fill32_tsc=%.3f\n", VARIANT, min_ticks_per(run_rsb_fill, (double)ITERS));
#ifdef HAVE_UNTRAIN
    /* The untraining call's own CALL is included; its RET is the thunk's. */
    double untrain = min_ticks_per(run_untrain, (double)ITERS);
    printf("ubench_untrain_call_tsc=%.3f\n", untrain);
    printf("ubench_srso_untrain_call_tsc=%.3f\n", min_ticks_per(run_srso_untrain, (double)ITERS));
    printf("ubench_srso_alias_untrain_call_tsc=%.3f\n",
           min_ticks_per(run_srso_alias_untrain, (double)ITERS));
#endif
    return 0;
}
