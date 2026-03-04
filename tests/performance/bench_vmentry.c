/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VM Entry/Exit Performance Benchmarks
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Benchmarks for VM entry/exit cycles, VMCS/VMCB setup overhead,
 * context switch cost, EPT/NPT walk cost, and MSR access latency.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define BENCH_ITERATIONS    10000
#define VCPU_REG_COUNT      18
#define MSR_COUNT           8

/* Exit reasons */
#define EXIT_CPUID          10
#define EXIT_HLT            12
#define EXIT_IO             30
#define EXIT_EPT_VIOLATION  48

/* =========================================================================
 * Mock Timing
 * =========================================================================
 */

static unsigned long long g_mock_cycles = 0;

static unsigned long long rdtsc_mock(void) {
    return g_mock_cycles;
}

static void advance_cycles(unsigned long long n) {
    g_mock_cycles += n;
}

/* =========================================================================
 * Mock VM Structures
 * =========================================================================
 */

typedef struct {
    unsigned long long regs[VCPU_REG_COUNT];
    unsigned long long cr0, cr3, cr4;
    unsigned long long msrs[MSR_COUNT];
    int valid;
} mock_guest_state_t;

typedef struct {
    unsigned long long host_regs[VCPU_REG_COUNT];
    unsigned long long host_cr3;
} mock_host_state_t;

static mock_guest_state_t g_guest;
static mock_host_state_t g_host;

static void vmentry_bench(void) {
    advance_cycles(800); /* Typical VMX/SVM entry cost */
    /* Load guest state */
    (void)g_guest.regs[0];
}

static int vmexit_bench(int exit_reason) {
    advance_cycles(600); /* Typical exit cost */
    /* Save guest state, restore host */
    (void)g_host.host_regs[0];
    return exit_reason;
}

static void vmcs_load_bench(void) {
    advance_cycles(200); /* VMPTRLD/VMCB load */
}

static void vmcs_save_bench(void) {
    advance_cycles(150); /* Save VMCS state */
}

static void context_switch_bench(void) {
    advance_cycles(350); /* Full context switch (save + load) */
    memcpy(g_host.host_regs, g_guest.regs,
           sizeof(unsigned long long) * VCPU_REG_COUNT);
}

static void ept_walk_bench(unsigned long long gpa) {
    (void)gpa;
    advance_cycles(120); /* 4-level EPT walk */
}

static void npt_walk_bench(unsigned long long gpa) {
    (void)gpa;
    advance_cycles(130); /* 4-level NPT walk */
}

static unsigned long long msr_read_bench(unsigned int msr_index) {
    advance_cycles(40);
    if (msr_index < MSR_COUNT)
        return g_guest.msrs[msr_index];
    return 0;
}

static void msr_write_bench(unsigned int msr_index, unsigned long long value) {
    advance_cycles(45);
    if (msr_index < MSR_COUNT)
        g_guest.msrs[msr_index] = value;
}

/* Handle a VM exit */
static void handle_exit_bench(int exit_reason) {
    switch (exit_reason) {
    case EXIT_CPUID:
        advance_cycles(50); /* CPUID emulation */
        break;
    case EXIT_HLT:
        advance_cycles(30);
        break;
    case EXIT_IO:
        advance_cycles(80); /* I/O port emulation */
        break;
    case EXIT_EPT_VIOLATION:
        advance_cycles(200); /* EPT violation handling */
        ept_walk_bench(0x1000);
        break;
    default:
        advance_cycles(20);
        break;
    }
}

/* =========================================================================
 * Benchmark Functions
 * =========================================================================
 */

static void bench_vmentry_exit_cycle(void) {
    memset(&g_guest, 0, sizeof(g_guest));
    memset(&g_host, 0, sizeof(g_host));
    g_guest.valid = 1;

    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        vmentry_bench();
        vmexit_bench(EXIT_HLT);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_vmentry_exit: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_vmentry_exit_with_handler(void) {
    int exit_reasons[] = {EXIT_CPUID, EXIT_HLT, EXIT_IO, EXIT_EPT_VIOLATION};
    int num_reasons = 4;

    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        vmentry_bench();
        int reason = vmexit_bench(exit_reasons[i % num_reasons]);
        handle_exit_bench(reason);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_vmentry_exit_handled: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_vmcs_load_save(void) {
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        vmcs_load_bench();
        vmcs_save_bench();
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_vmcs_load_save: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_context_switch(void) {
    memset(&g_guest, 0, sizeof(g_guest));
    for (int i = 0; i < VCPU_REG_COUNT; i++)
        g_guest.regs[i] = (unsigned long long)(i * 0x1000);

    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        context_switch_bench();
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_context_switch: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_ept_walk(void) {
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        ept_walk_bench(0x1000 * (unsigned long long)i);
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_ept_walk: %llu avg cycles (%d walks)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_npt_walk(void) {
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        npt_walk_bench(0x1000 * (unsigned long long)i);
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_npt_walk: %llu avg cycles (%d walks)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_msr_access(void) {
    memset(g_guest.msrs, 0, sizeof(g_guest.msrs));
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        msr_write_bench((unsigned int)(i % MSR_COUNT),
                        (unsigned long long)i);
        msr_read_bench((unsigned int)(i % MSR_COUNT));
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_msr_read_write: %llu avg cycles/pair (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_full_vmexit_handling(void) {
    /* Simulates the full path: entry -> exit -> save -> handle -> load -> re-enter */
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        vmcs_load_bench();
        vmentry_bench();
        int reason = vmexit_bench(EXIT_CPUID);
        vmcs_save_bench();
        handle_exit_bench(reason);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_full_vmexit_path: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== VM Entry/Exit Performance Benchmarks ===\n");

    g_mock_cycles = 0;
    bench_vmentry_exit_cycle();
    bench_vmentry_exit_with_handler();
    bench_vmcs_load_save();
    bench_context_switch();
    bench_ept_walk();
    bench_npt_walk();
    bench_msr_access();
    bench_full_vmexit_handling();

    printf("=== All 8 VM Entry/Exit benchmarks completed ===\n");
    return 0;
}
