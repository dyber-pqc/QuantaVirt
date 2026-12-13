/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Linux guest test: /init
 * File: hypervisor/arch/aarch64/test/linux/init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * The only program in the Linux guest's initramfs. It runs as PID 1 under
 * a Linux kernel that runs at EL1 under the QuantaVirt hypervisor
 * (qv_linux.elf), and checks what the hypervisor has to get right for
 * Linux to work, then powers the machine off:
 *
 *   SMP     one child process pinned to each online CPU; each must find
 *           itself running on that CPU (getcpu). Pinning and migrating
 *           need the kernel's IPIs: guest SGIs the hypervisor traps and
 *           delivers through the virtual redistributors.
 *   FP      each child runs a floating-point sum, sleeping between steps
 *           so it is switched out and back in, and must get the same
 *           result as the parent: FP/SIMD state survives context switches
 *           and vCPU exits.
 *   timer   nanosleep(100 ms) must take at least 100 ms of CLOCK_MONOTONIC
 *           and wake up: the virtual timer's interrupt is forwarded
 *           through the vGIC.
 *
 * It prints QV_LINUX_PASS or QV_LINUX_FAIL with the numbers, which
 * scripts/testing/aarch64-linux-boot-test.sh looks for, then
 * reboot(POWER_OFF): Linux's PSCI SYSTEM_OFF, by HVC, to the hypervisor.
 *
 * Freestanding: raw system calls, no libc, so it builds with any aarch64
 * compiler (aarch64-linux-gnu-gcc in CI, clang --target=aarch64-linux-gnu
 * locally) and needs nothing else in the initramfs.
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

#define QV_LINUX_PASS "QV-AARCH64-LINUX: PASS"
#define QV_LINUX_FAIL "QV-AARCH64-LINUX: FAIL"

#define SYS_openat 56
#define SYS_write 64
#define SYS_exit 93
#define SYS_nanosleep 101
#define SYS_clock_gettime 113
#define SYS_sched_setaffinity 122
#define SYS_sched_getaffinity 123
#define SYS_reboot 142
#define SYS_getcpu 168
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_sync 81

#define AT_FDCWD (-100)
#define O_WRONLY 1
#define SIGCHLD 17
#define CLOCK_MONOTONIC 1
#define LINUX_REBOOT_MAGIC1 0xfee1dead
#define LINUX_REBOOT_MAGIC2 672274793
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321FEDC

#define MAX_CPUS 64

struct timespec_k {
    long tv_sec;
    long tv_nsec;
};

static long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

#define sys0(n) sys6((n), 0, 0, 0, 0, 0, 0)
#define sys1(n, a) sys6((n), (long)(a), 0, 0, 0, 0, 0)
#define sys2(n, a, b) sys6((n), (long)(a), (long)(b), 0, 0, 0, 0)
#define sys3(n, a, b, c) sys6((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define sys4(n, a, b, c, d)                                                    \
    sys6((n), (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)

/* gcc and clang may emit calls to these. */
void *memset(void *d, int c, size_t n) {
    unsigned char *p = d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, size_t n) {
    unsigned char *p = d;
    const unsigned char *q = s;
    while (n--)
        *p++ = *q++;
    return d;
}

static int out_fd = 1;

static size_t slen(const char *s) {
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

static void puts_(const char *s) { sys3(SYS_write, out_fd, s, slen(s)); }

static void putdec(long v) {
    char buf[24];
    int i = sizeof(buf);
    int neg = v < 0;
    unsigned long u = neg ? (unsigned long)-v : (unsigned long)v;
    buf[--i] = 0;
    do {
        buf[--i] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    if (neg)
        buf[--i] = '-';
    puts_(&buf[i]);
}

static void msleep(long ms) {
    struct timespec_k ts = {ms / 1000, (ms % 1000) * 1000000L};
    sys2(SYS_nanosleep, &ts, 0);
}

static long now_ns(void) {
    struct timespec_k ts;
    sys2(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

/*
 * A floating-point workload whose result depends on every step: the sum
 * of 1/(k*k + seed) for k = 1..n. With yield_every > 0 it sleeps every
 * yield_every steps, so the task is switched out and in mid-computation.
 */
static double fp_work(int seed, int n, int yield_every) {
    volatile double sum = 0.0;
    for (int k = 1; k <= n; k++) {
        double kk = (double)k;
        sum = sum + 1.0 / (kk * kk + (double)seed);
        if (yield_every && k % yield_every == 0)
            msleep(1);
    }
    return sum;
}

#define FP_STEPS 2000
#define FP_YIELD 250

/* Child for one CPU: exit status 0 = all good, bit 0 = wrong CPU, bit 1 =
 * FP mismatch, bit 2 = could not pin. */
static __attribute__((noreturn)) void child(int cpu, double want) {
    uint64_t mask[MAX_CPUS / 64] = {0};
    unsigned int on = ~0u;
    int status = 0;

    mask[cpu / 64] = 1ULL << (cpu % 64);
    if (sys3(SYS_sched_setaffinity, 0, sizeof(mask), mask) != 0)
        status |= 4;
    msleep(5); /* let the migration happen */
    if (sys3(SYS_getcpu, &on, 0, 0) != 0 || on != (unsigned int)cpu)
        status |= 1;
    if (fp_work(cpu + 1, FP_STEPS, FP_YIELD) != want)
        status |= 2;
    /* still pinned after all those sleeps */
    if (sys3(SYS_getcpu, &on, 0, 0) != 0 || on != (unsigned int)cpu)
        status |= 1;
    sys1(SYS_exit, status);
    for (;;) {
    }
}

static __attribute__((noreturn)) void power_off(void) {
    sys0(SYS_sync);
    sys4(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
         LINUX_REBOOT_CMD_POWER_OFF, 0);
    for (;;)
        msleep(1000);
}

int main(void) {
    uint64_t mask[MAX_CPUS / 64] = {0};
    double want[MAX_CPUS];
    int ncpus = 0, on_cpu = 0, fp_ok = 0, failed = 0;

    /* fd 1 is /dev/console when the initramfs has it; open it otherwise. */
    if (sys3(SYS_write, 1, "", 0) < 0) {
        long fd = sys4(SYS_openat, AT_FDCWD, "/dev/console", O_WRONLY, 0);
        if (fd >= 0)
            out_fd = (int)fd;
    }

    puts_("\nqv-init: Linux userspace is running under QuantaVirt\n");

    if (sys3(SYS_sched_getaffinity, 0, sizeof(mask), mask) < 0) {
        puts_("qv-init: sched_getaffinity failed\n");
        failed = 1;
    }
    for (int i = 0; i < MAX_CPUS; i++) {
        if (mask[i / 64] & (1ULL << (i % 64)))
            ncpus = i + 1; /* online CPUs are 0..n-1 here */
    }

    /* SMP + FP: one child pinned to each CPU */
    for (int cpu = 0; cpu < ncpus; cpu++) {
        want[cpu] = fp_work(cpu + 1, FP_STEPS, 0);
        long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pid == 0)
            child(cpu, want[cpu]);
        if (pid < 0) {
            puts_("qv-init: fork failed\n");
            failed = 1;
        }
    }
    for (int cpu = 0; cpu < ncpus; cpu++) {
        int wstatus = 0;
        if (sys4(SYS_wait4, -1, &wstatus, 0, 0) < 0) {
            failed = 1;
            continue;
        }
        int code = (wstatus >> 8) & 0xFF;
        if ((wstatus & 0x7F) != 0) {
            failed = 1; /* killed by a signal */
            continue;
        }
        if (!(code & 5))
            on_cpu++;
        if (!(code & 2))
            fp_ok++;
    }

    /* Timer: a 100 ms sleep */
    long t0 = now_ns();
    msleep(100);
    long slept_ms = (now_ns() - t0) / 1000000L;

    int pass = !failed && ncpus >= 1 && on_cpu == ncpus && fp_ok == ncpus &&
               slept_ms >= 100 && slept_ms < 5000;

    puts_(pass ? QV_LINUX_PASS : QV_LINUX_FAIL);
    puts_(" (cpus ");
    putdec(ncpus);
    puts_(", ran pinned on ");
    putdec(on_cpu);
    puts_(", fp ok on ");
    putdec(fp_ok);
    puts_(", 100 ms sleep took ");
    putdec(slept_ms);
    puts_(" ms)\n");

    power_off();
}

__asm__(".text\n"
        ".globl _start\n"
        "_start:\n"
        "    mov x29, #0\n"
        "    mov x30, #0\n"
        "    bl  main\n"
        "    mov x8, #93\n" /* exit */
        "    svc #0\n");
