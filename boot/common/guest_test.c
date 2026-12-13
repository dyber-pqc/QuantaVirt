/* ===========================================================================
 * QuantaVirt Hypervisor - Test Guest Code
 * File: boot/common/guest_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Simple test guests for verifying SVM implementation.
 * 
 * These are minimal real-mode guests that exercise specific VM exit paths.
 * Guest code is embedded as byte arrays and loaded into guest memory.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/npt.h>
#include <boot/svm.h>
#include <boot/vmexit.h>
#include <boot/print.h>
#include <boot/memory.h>
#include <boot/page_alloc.h>
#include <boot/device_init.h>
#include <boot/guest_mem_window.h>
#include <boot/retbleed.h>
#include <boot/svm_nested.h>
#include <side_channel/side_channel.h>

/* ===========================================================================
 * Guest Code Definitions
 * ===========================================================================
 * 
 * These are real-mode (16-bit) code snippets assembled as byte arrays.
 * The guests start at 0x7C00 (standard BIOS boot address).
 */

/**
 * Test 1: Simple HLT guest
 * 
 * Assembly:
 *   cli          ; Clear interrupts
 *   hlt          ; Halt - causes VM exit
 * 
 * This is the simplest possible guest. It just halts immediately.
 */
static const uint8_t guest_code_hlt[] = {
    0xFA,           /* CLI - clear interrupt flag */
    0xF4,           /* HLT - halt processor */
};

/**
 * Test 2: CPUID guest
 * 
 * Assembly:
 *   mov eax, 0       ; CPUID leaf 0
 *   cpuid            ; Execute CPUID - causes VM exit
 *   mov eax, 1       ; CPUID leaf 1
 *   cpuid            ; Execute CPUID again
 *   cli
 *   hlt
 */
static const uint8_t guest_code_cpuid[] = {
    0x66, 0xB8, 0x00, 0x00, 0x00, 0x00,  /* MOV EAX, 0 */
    0x0F, 0xA2,                          /* CPUID */
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,  /* MOV EAX, 1 */
    0x0F, 0xA2,                          /* CPUID */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/**
 * Test 3: VMMCALL (hypercall) guest
 * 
 * Assembly:
 *   mov eax, 1       ; Hypercall number: HYPERCALL_EXIT
 *   vmmcall          ; Execute hypercall - causes VM exit
 *   cli
 *   hlt
 */
static const uint8_t guest_code_vmmcall[] = {
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,  /* MOV EAX, 1 (HYPERCALL_EXIT) */
    0x0F, 0x01, 0xD9,                    /* VMMCALL */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/**
 * Test 4: I/O guest (writes to debug port)
 * 
 * Assembly:
 *   mov al, 'Q'      ; Character to output
 *   out 0xE9, al     ; Write to debug port - causes VM exit
 *   mov al, 'V'
 *   out 0xE9, al
 *   cli
 *   hlt
 */
static const uint8_t guest_code_io[] = {
    0xB0, 0x51,                          /* MOV AL, 'Q' */
    0xE6, 0xE9,                          /* OUT 0xE9, AL */
    0xB0, 0x56,                          /* MOV AL, 'V' */
    0xE6, 0xE9,                          /* OUT 0xE9, AL */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/**
 * Test 5: Loop guest (tests multiple VM entries/exits)
 * 
 * Note: CPUID destroys EAX, EBX, ECX, EDX. We must save/restore ECX
 * around the CPUID call to preserve our loop counter.
 * 
 * Assembly:
 *   mov ecx, 5           ; Loop counter
 * loop_start:
 *   push ecx             ; Save counter (CPUID destroys it)
 *   mov eax, 0x40000000  ; Hypervisor info leaf
 *   cpuid                ; CPUID - causes VM exit, destroys ECX
 *   pop ecx              ; Restore counter
 *   dec ecx              ; Decrement counter
 *   jnz loop_start       ; Loop if not zero
 *   cli
 *   hlt
 */
static const uint8_t guest_code_loop[] = {
    0x66, 0xB9, 0x05, 0x00, 0x00, 0x00,  /* MOV ECX, 5 */
    /* loop_start: (offset 0x06) */
    0x66, 0x51,                          /* PUSH ECX (save counter) */
    0x66, 0xB8, 0x00, 0x00, 0x00, 0x40,  /* MOV EAX, 0x40000000 */
    0x0F, 0xA2,                          /* CPUID */
    0x66, 0x59,                          /* POP ECX (restore counter) */
    0x66, 0x49,                          /* DEC ECX */
    0x75, 0xF0,                          /* JNZ loop_start (-16 bytes to 0x06) */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/* ===========================================================================
 * Test Infrastructure
 * ===========================================================================
 */

/* Guest memory layout */
#define GUEST_CODE_ADDR     0x7C00      /* Standard BIOS boot address */
#define GUEST_STACK_ADDR    0x7C00      /* Stack grows down from code */
#define GUEST_MEMORY_SIZE   (64 * 1024) /* 64 KB for real-mode guest */

/**
 * Load guest code into memory
 */
static void load_guest_code(svm_vcpu_t *vcpu, const uint8_t *code, size_t size)
{
    vmcb_t *vmcb = vcpu->vmcb;
    
    /* For testing without NPT, we'll use identity mapping.
     * The guest code at 0x7C00 maps to physical 0x7C00.
     * We need to ensure this memory is available and writable.
     */
    
    /* Copy guest code to guest physical GUEST_CODE_ADDR. Without NPT that
     * is host physical memory; with NPT the guest has its own backing
     * memory (the MMIO test's code used to land in host memory instead, so
     * the guest ran whatever its NPT memory held). */
    uint8_t *dest = (uint8_t *)GUEST_CODE_ADDR;
    if (vcpu->npt && vcpu->use_npt) {
        if (vcpu->npt->guest_memory_size < GUEST_CODE_ADDR + size)
            return;
        dest = (uint8_t *)(uintptr_t)(vcpu->npt->guest_memory_base + GUEST_CODE_ADDR);
    }
    memcpy(dest, code, size);
    
    /* Set guest RIP to start of code */
    vmcb->state.rip = GUEST_CODE_ADDR;
    vmcb->state.rsp = GUEST_STACK_ADDR;
}

/**
 * Run a guest vCPU in a loop until it halts or errors
 */
static vmexit_result_t run_guest_loop(svm_vcpu_t *vcpu, int max_exits)
{
    vmexit_result_t result;
    int exit_count = 0;
    
    do {
        /* Enter guest */
        uint64_t exit_code = svm_vmrun(vcpu);
        (void)exit_code;
        exit_count++;

        /* Handle the exit */
        result = svm_handle_exit(vcpu);

        if (exit_count >= max_exits) {
            result = VMEXIT_ERROR;
            break;
        }

    } while (result == VMEXIT_CONTINUE);
    
    return result;
}

/* ===========================================================================
 * Public Test Functions
 * ===========================================================================
 */

/**
 * Test 1: Run HLT guest
 */
int svm_test_hlt_guest(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 1: HLT Guest\n");
    kprintf("========================================\n");
    
    /* Create vCPU */
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    
    /* Initialize VMCB for real mode */
    svm_vmcb_init(vcpu);
    
    /* Load guest code */
    load_guest_code(vcpu, guest_code_hlt, sizeof(guest_code_hlt));
    
    /* Run guest */
    vmexit_result_t result = run_guest_loop(vcpu, 10);
    
    /* Verify result */
    bool passed = (result == VMEXIT_HALT);
    kprintf("Test 1 %s: Guest %s as expected\n",
            passed ? "PASSED" : "FAILED",
            passed ? "halted" : "did not halt");
    
    /* Cleanup */
    svm_vcpu_destroy(vcpu);
    
    return passed ? 0 : -1;
}

/**
 * Test 2: Run CPUID guest
 */
int svm_test_cpuid_guest(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 2: CPUID Guest\n");
    kprintf("========================================\n");
    
    /* Create vCPU */
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    
    /* Initialize VMCB */
    svm_vmcb_init(vcpu);
    
    /* Load guest code */
    load_guest_code(vcpu, guest_code_cpuid, sizeof(guest_code_cpuid));
    
    /* Run guest */
    vmexit_result_t result = run_guest_loop(vcpu, 20);
    
    /* Verify: Should have seen 2 CPUID exits then HLT */
    const vmexit_stats_t *stats = vmexit_get_stats();
    bool passed = (result == VMEXIT_HALT) && (stats->cpuid_exits >= 2);
    
    kprintf("Test 2 %s: %llu CPUID exits observed\n",
            passed ? "PASSED" : "FAILED",
            (unsigned long long)stats->cpuid_exits);
    
    /* Cleanup */
    svm_vcpu_destroy(vcpu);
    
    return passed ? 0 : -1;
}

/**
 * Test 3: Run VMMCALL guest
 */
int svm_test_vmmcall_guest(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 3: VMMCALL (Hypercall) Guest\n");
    kprintf("========================================\n");
    
    /* Create vCPU */
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    
    /* Initialize VMCB */
    svm_vmcb_init(vcpu);
    
    /* Load guest code */
    load_guest_code(vcpu, guest_code_vmmcall, sizeof(guest_code_vmmcall));
    
    /* Run guest */
    vmexit_result_t result = run_guest_loop(vcpu, 10);
    
    /* Verify: Should exit via HYPERCALL_EXIT */
    bool passed = (result == VMEXIT_HYPERCALL_EXIT);
    
    kprintf("Test 3 %s: Guest %s via hypercall\n",
            passed ? "PASSED" : "FAILED",
            passed ? "exited" : "did not exit");
    
    /* Cleanup */
    svm_vcpu_destroy(vcpu);
    
    return passed ? 0 : -1;
}

/**
 * Test 4: Run I/O guest
 */
int svm_test_io_guest(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 4: I/O Port Guest\n");
    kprintf("========================================\n");
    
    /* Create vCPU */
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    
    /* Initialize VMCB */
    svm_vmcb_init(vcpu);
    
    /* Load guest code */
    load_guest_code(vcpu, guest_code_io, sizeof(guest_code_io));
    
    /* Run guest */
    vmexit_result_t result = run_guest_loop(vcpu, 10);
    
    /* Verify: Should see 2 I/O exits then HLT */
    const vmexit_stats_t *stats = vmexit_get_stats();
    bool passed = (result == VMEXIT_HALT) && (stats->ioio_exits >= 2);
    
    kprintf("Test 4 %s: %llu I/O exits observed\n",
            passed ? "PASSED" : "FAILED",
            (unsigned long long)stats->ioio_exits);
    
    /* Cleanup */
    svm_vcpu_destroy(vcpu);
    
    return passed ? 0 : -1;
}

/* Exit-latency benchmark guest: 1000 x CPUID, then HLT. */
static const uint8_t guest_code_exit_bench[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0x66, 0x31, 0xC0,                    /* XOR EAX, EAX */
    0x0F, 0xA2,                          /* CPUID */
    0x4E,                                /* DEC SI */
    0x75, 0xF8,                          /* JNZ loop */
    0xF4,                                /* HLT */
};
#define EXIT_BENCH_ITERATIONS 1000

/**
 * Benchmark: CPUID exit round trip (guest CPUID -> #VMEXIT -> handler ->
 * VMRUN -> guest), averaged over 1000 exits. Real numbers only on real
 * hardware; under an emulator they measure the emulator.
 */
int svm_bench_exit_latency(void)
{
    extern bool g_vmexit_quiet;
    kprintf("\n========================================\n");
    kprintf(" SVM Benchmark: CPUID exit round trip\n");
    kprintf("========================================\n");

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, guest_code_exit_bench, sizeof(guest_code_exit_bench));

    g_vmexit_quiet = true;
    uint64_t r0 = qv_returns();
    uint64_t t0 = rdtsc();
    vmexit_result_t result = run_guest_loop(vcpu, EXIT_BENCH_ITERATIONS + 10);
    uint64_t cycles = rdtsc() - t0;
    uint64_t returns = qv_returns() - r0;
    g_vmexit_quiet = false;

    bool passed = (result == VMEXIT_HALT);
    if (passed) {
        kprintf("[BENCH] svm_cpuid_exit_roundtrip_cycles=%llu (avg of %d exits, TSC)\n",
                (unsigned long long)(cycles / EXIT_BENCH_ITERATIONS), EXIT_BENCH_ITERATIONS);
        QV_REPORT_RETURNS("svm", "cpuid", returns, EXIT_BENCH_ITERATIONS);
    }
    kprintf("Benchmark %s\n", passed ? "PASSED" : "FAILED: guest did not halt");
    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* Round-trip benchmark guests for the other hot exit paths: 1000 exits of
 * one kind, then HLT. Hypercall: HYPERCALL_INFO (no side effects). PIO:
 * OUT to port 0x80 (POST code, a registered no-op). MMIO: a 64-bit load
 * from the MMIO test device at 0xA00000 (NPT fault -> decode -> dispatch). */
static const uint8_t guest_code_bench_vmmcall[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0x66, 0xB8, 0x03, 0x00, 0x00, 0x00,  /* MOV EAX, HYPERCALL_INFO */
    0x0F, 0x01, 0xD9,                    /* VMMCALL */
    0x4E,                                /* DEC SI */
    0x75, 0xF4,                          /* JNZ loop */
    0xF4,                                /* HLT */
};
static const uint8_t guest_code_bench_pio[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0xE6, 0x80,                          /* OUT 0x80, AL */
    0x4E,                                /* DEC SI */
    0x75, 0xFB,                          /* JNZ loop */
    0xF4,                                /* HLT */
};
static const uint8_t guest_code_bench_mmio64[] = {
    0xB9, 0xE8, 0x03, 0x00, 0x00,        /* mov ecx, 1000 */
    /* loop: (offset 5) */
    0x8B, 0x04, 0x25, 0x00, 0x00, 0xA0, 0x00, /* mov eax, [0xA00000] */
    0xFF, 0xC9,                          /* dec ecx */
    0x75, 0xF5,                          /* jnz loop */
    0xF4,                                /* hlt */
};

static int svm_bench_report(const char *what, vmexit_result_t result, uint64_t cycles,
                            uint64_t returns)
{
    bool passed = (result == VMEXIT_HALT);
    if (passed) {
        kprintf("[BENCH] svm_%s_exit_roundtrip_cycles=%llu (avg of %d exits, TSC)\n", what,
                (unsigned long long)(cycles / EXIT_BENCH_ITERATIONS), EXIT_BENCH_ITERATIONS);
        QV_REPORT_RETURNS("svm", what, returns, EXIT_BENCH_ITERATIONS);
    }
    kprintf("Benchmark svm %s %s\n", what, passed ? "PASSED" : "FAILED: guest did not halt");
    return passed ? 0 : -1;
}

/* Hypercall and PIO round trips (real mode, no NPT, like the CPUID one). */
static int svm_bench_realmode(const char *what, const uint8_t *code, size_t size)
{
    extern bool g_vmexit_quiet;
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, code, size);
    g_vmexit_quiet = true;
    uint64_t r0 = qv_returns();
    uint64_t t0 = rdtsc();
    vmexit_result_t result = run_guest_loop(vcpu, EXIT_BENCH_ITERATIONS + 10);
    uint64_t cycles = rdtsc() - t0;
    uint64_t returns = qv_returns() - r0;
    g_vmexit_quiet = false;
    svm_vcpu_destroy(vcpu);
    return svm_bench_report(what, result, cycles, returns);
}

/* MMIO round trip: long mode with NPT, set up as in SVM test 7. */
static int svm_bench_mmio(void)
{
    extern bool g_vmexit_quiet;
    extern svm_vcpu_t *svm_vcpu_create_with_npt(uint32_t guest_mem_kb);
    svm_vcpu_t *vcpu = svm_vcpu_create_with_npt(8192);
    if (!vcpu) {
        kprintf("FAILED: Could not create NPT vCPU\n");
        return -1;
    }
    if (!vcpu->use_npt) {
        kprintf("Benchmark svm mmio SKIPPED: no NPT\n");
        svm_vcpu_destroy(vcpu);
        return 0;
    }
    svm_vmcb_init(vcpu);
    uint8_t *gmem = (uint8_t *)(uintptr_t)vcpu->npt->guest_memory_base;
    uint64_t *pml4 = (uint64_t *)(gmem + 0x10000);
    uint64_t *pdpt = (uint64_t *)(gmem + 0x11000);
    uint64_t *pd   = (uint64_t *)(gmem + 0x12000);
    memset(pml4, 0, 3 * 4096);
    pml4[0] = 0x11000 | 0x3;
    pdpt[0] = 0x12000 | 0x3;
    for (uint64_t i = 0; i < 8; i++)
        pd[i] = (i << 21) | 0x83;
    load_guest_code(vcpu, guest_code_bench_mmio64, sizeof(guest_code_bench_mmio64));
    svm_vmcb_setup_long_mode(vcpu, GUEST_CODE_ADDR, 0x7000, 0x10000);
    vcpu->vmcb->state.rflags = 0x2;
    g_vmexit_quiet = true;
    uint64_t r0 = qv_returns();
    uint64_t t0 = rdtsc();
    vmexit_result_t result = run_guest_loop(vcpu, EXIT_BENCH_ITERATIONS + 10);
    uint64_t cycles = rdtsc() - t0;
    uint64_t returns = qv_returns() - r0;
    g_vmexit_quiet = false;
    svm_vcpu_destroy(vcpu);
    return svm_bench_report("mmio", result, cycles, returns);
}

static int svm_bench_exit_paths(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Benchmark: hypercall, PIO, MMIO round trips\n");
    kprintf("========================================\n");
    int failures = 0;
    if (svm_bench_realmode("hypercall",
                           guest_code_bench_vmmcall, sizeof(guest_code_bench_vmmcall)) != 0)
        failures++;
    if (svm_bench_realmode("pio",
                           guest_code_bench_pio, sizeof(guest_code_bench_pio)) != 0)
        failures++;
    if (svm_bench_mmio() != 0)
        failures++;
    mitigations_bench_ibpb();
    return failures ? -1 : 0;
}

/**
 * Test 5: Run loop guest (multiple entries/exits)
 */
int svm_test_loop_guest(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 5: Loop Guest (5 CPUID calls)\n");
    kprintf("========================================\n");
    
    /* Reset stats to track this test specifically */
    vmexit_reset_stats();
    
    /* Create vCPU */
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    
    /* Initialize VMCB */
    svm_vmcb_init(vcpu);
    
    /* Load guest code */
    load_guest_code(vcpu, guest_code_loop, sizeof(guest_code_loop));
    
    /* Run guest */
    vmexit_result_t result = run_guest_loop(vcpu, 50);
    
    /* Verify: Should see 5 CPUID exits then HLT */
    const vmexit_stats_t *stats = vmexit_get_stats();
    bool passed = (result == VMEXIT_HALT) && (stats->cpuid_exits == 5);
    
    kprintf("Test 5 %s: %llu CPUID exits (expected 5)\n",
            passed ? "PASSED" : "FAILED",
            (unsigned long long)stats->cpuid_exits);
    
    /* Show stats for this test */
    vmexit_dump_stats();
    
    /* Cleanup */
    svm_vcpu_destroy(vcpu);
    
    return passed ? 0 : -1;
}

/**
 * Test 6: PCI discovery guest
 * Guest enumerates PCI bus, finds VirtIO device, reads BAR0,
 * reads VirtIO common config num_queues field.
 * Expected debug output: 'P' (PCI found) then 'V' (VirtIO OK)
 */
int svm_test_pci_discovery(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 6: PCI Discovery Guest\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_pci_test_guest(&code, &code_size);

    /* Create vCPU */
    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    /* Initialize VMCB */
    svm_vmcb_init(vcpu);

    /* Load guest code */
    load_guest_code(vcpu, code, code_size);

    /* Run guest */
    vmexit_result_t result = run_guest_loop(vcpu, 50);

    /* Verify: should halt (after printing 'P' and 'V') */
    bool passed = (result == VMEXIT_HALT);
    kprintf("Test 6 %s: PCI discovery guest %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    /* Cleanup */
    svm_vcpu_destroy(vcpu);

    return passed ? 0 : -1;
}

/**
 * Test 7: MMIO decode guest (requires NPT)
 * Guest reads from MMIO region at 0x00A00000, verifies magic value.
 * This test creates an NPT-enabled vCPU so the MMIO access triggers
 * an NPT fault → instruction decode → MMIO dispatch.
 * Expected debug output: 'M' (MMIO read OK)
 */
int svm_test_mmio_decode(void)
{
    extern svm_vcpu_t *svm_vcpu_create_with_npt(uint32_t guest_mem_kb);

    kprintf("\n========================================\n");
    kprintf(" SVM Test 7: MMIO Decode Guest\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_mmio_test_guest64(&code, &code_size);  /* resets the device */

    /* Create vCPU with NPT (8MB guest memory).
     * MMIO test address 0x00A00000 (10MB) is outside mapped range,
     * so accessing it causes an NPT fault → MMIO decode. */
    svm_vcpu_t *vcpu = svm_vcpu_create_with_npt(8192);
    if (!vcpu) {
        kprintf("FAILED: Could not create NPT vCPU\n");
        return -1;
    }

    if (!vcpu->use_npt) {
        kprintf("SKIPPED: NPT not available on this CPU\n");
        svm_vcpu_destroy(vcpu);
        return 0;  /* Not a failure — just not testable */
    }

    /* Run the guest in 64-bit long mode with its own page tables, so the
     * MMIO path's guest page walk (used to fetch the faulting instruction)
     * is exercised. VMX test 7 covers the real-mode MMIO path and VMX
     * test 10 the long-mode one.
     *
     * Guest page tables at GPA 0x10000: PML4 -> PDPT -> PD, 2 MiB pages
     * identity-mapping 16 MiB. NPT backs only the first 8 MiB, so 0xA00000
     * is an NPT fault -> MMIO. */
    svm_vmcb_init(vcpu);
    uint8_t *gmem = (uint8_t *)(uintptr_t)vcpu->npt->guest_memory_base;
    uint64_t *pml4 = (uint64_t *)(gmem + 0x10000);
    uint64_t *pdpt = (uint64_t *)(gmem + 0x11000);
    uint64_t *pd   = (uint64_t *)(gmem + 0x12000);
    memset(pml4, 0, 3 * 4096);
    pml4[0] = 0x11000 | 0x3;                      /* P | RW */
    pdpt[0] = 0x12000 | 0x3;
    for (uint64_t i = 0; i < 8; i++)
        pd[i] = (i << 21) | 0x83;                 /* P | RW | PS (2 MiB) */
    load_guest_code(vcpu, code, code_size);
    svm_vmcb_setup_long_mode(vcpu, GUEST_CODE_ADDR, 0x7000, 0x10000);
    vcpu->vmcb->state.rflags = 0x2;               /* IF=0: no guest IDT */

    /* Run guest (allow more exits for NPT faults) */
    vmexit_result_t result = run_guest_loop(vcpu, 50);

    uint32_t stored = device_mmio_test_scratch();
    bool passed = (result == VMEXIT_HALT) && stored == 0x12345678;
    kprintf("Test 7 %s: MMIO decode guest %s (immediate store 0x%x)\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed", stored);

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/**
 * Test 8: Interrupt injection
 * Guest sets up IVT[0x30], writes to port 0xE8 to request injection.
 * Hypervisor injects INT 0x30 on next VM entry.
 * ISR outputs 'I' via debug port, IRETs back to HLT.
 * Expected debug output: 'I'
 */
int svm_test_irq_injection(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 8: Interrupt Injection\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_irq_test_guest(&code, &code_size);

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, code, code_size);

    vmexit_result_t result = run_guest_loop(vcpu, 30);

    bool passed = (result == VMEXIT_HALT);
    kprintf("Test 8 %s: Interrupt injection %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/**
 * Test 9: VirtIO initialization dance
 * Guest performs VirtIO status register sequence:
 *   Reset → ACKNOWLEDGE → DRIVER → FEATURES_OK → DRIVER_OK
 * Expected debug output: 'D' (DRIVER_OK reached)
 */
int svm_test_virtio_init(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 9: VirtIO Init Dance\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_virtio_init_test_guest(&code, &code_size);

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, code, code_size);

    vmexit_result_t result = run_guest_loop(vcpu, 50);

    bool passed = (result == VMEXIT_HALT);
    kprintf("Test 9 %s: VirtIO init %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/**
 * Test 10: VirtIO balloon initialization
 * Guest performs VirtIO init dance on balloon device (PCI slot 4, BAR0=0xF000):
 *   Reset → ACKNOWLEDGE → DRIVER → FEATURES_OK → DRIVER_OK
 *   Then reads device config (num_pages) and verifies it is 0.
 * Expected debug output: 'B' (Balloon init success)
 */
int svm_test_balloon_init(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 10: VirtIO Balloon Init\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_balloon_init_test_guest(&code, &code_size);

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, code, code_size);

    vmexit_result_t result = run_guest_loop(vcpu, 50);

    bool passed = (result == VMEXIT_HALT);
    kprintf("Test 10 %s: VirtIO balloon init %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/**
 * Test 11: VirtIO-net loopback
 * Pre-populates VirtIO descriptor rings at 0x8000-0x8FFF with a TX packet
 * containing "LOOP" payload. Guest bytecode performs VirtIO init, sets up
 * RX/TX queues, kicks TX. Loopback echoes TX→RX. Guest verifies RX.
 * Expected debug output: 'L' (Loopback success)
 */
int svm_test_net_loopback(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 11: VirtIO-net Loopback\n");
    kprintf("========================================\n");

    /* ======== Pre-populate descriptor rings at 0x8000-0x8FFF ======== */

    /* Zero the entire ring region first */
    memset((void *)0x8000, 0, 0x1000);

    /* --- RX descriptor table at 0x8000 --- */
    /* desc[0]: addr=0x8700, len=256, flags=WRITE(2), next=0 */
    uint64_t rx_desc_addr = 0x8700;
    uint32_t rx_desc_len  = 256;
    uint16_t rx_desc_flags = 2;  /* VIRTQ_DESC_F_WRITE */
    uint16_t rx_desc_next = 0;
    memcpy((void *)0x8000, &rx_desc_addr, 8);
    memcpy((void *)0x8008, &rx_desc_len, 4);
    memcpy((void *)0x800C, &rx_desc_flags, 2);
    memcpy((void *)0x800E, &rx_desc_next, 2);

    /* --- RX available ring at 0x8100 --- */
    /* flags=0, idx=1, ring[0]=0 */
    uint16_t rx_avail_flags = 0;
    uint16_t rx_avail_idx = 1;
    uint16_t rx_avail_ring0 = 0;
    memcpy((void *)0x8100, &rx_avail_flags, 2);
    memcpy((void *)0x8102, &rx_avail_idx, 2);
    memcpy((void *)0x8104, &rx_avail_ring0, 2);

    /* RX used ring at 0x8200 — flags=0, idx=0 (pre-zeroed) */

    /* --- TX descriptor table at 0x8300 --- */
    /* desc[0]: addr=0x8600, len=16 (12 hdr + 4 payload), flags=0, next=0 */
    uint64_t tx_desc_addr = 0x8600;
    uint32_t tx_desc_len  = 16;
    uint16_t tx_desc_flags = 0;  /* no NEXT */
    uint16_t tx_desc_next = 0;
    memcpy((void *)0x8300, &tx_desc_addr, 8);
    memcpy((void *)0x8308, &tx_desc_len, 4);
    memcpy((void *)0x830C, &tx_desc_flags, 2);
    memcpy((void *)0x830E, &tx_desc_next, 2);

    /* --- TX available ring at 0x8400 --- */
    /* flags=0, idx=1, ring[0]=0 */
    uint16_t tx_avail_flags = 0;
    uint16_t tx_avail_idx = 1;
    uint16_t tx_avail_ring0 = 0;
    memcpy((void *)0x8400, &tx_avail_flags, 2);
    memcpy((void *)0x8402, &tx_avail_idx, 2);
    memcpy((void *)0x8404, &tx_avail_ring0, 2);

    /* TX used ring at 0x8500 — flags=0, idx=0 (pre-zeroed) */

    /* --- TX packet data at 0x8600 --- */
    /* 12-byte virtio-net header (all zeros) + 4-byte "LOOP" payload */
    memset((void *)0x8600, 0, 12);          /* virtio-net header */
    memcpy((void *)0x860C, "LOOP", 4);      /* payload */

    /* RX buffer at 0x8700 — 256 bytes zeroed (pre-zeroed above) */

    /* ======== Get guest bytecode and run ======== */
    const uint8_t *code;
    size_t code_size;
    device_get_net_loopback_test_guest(&code, &code_size);

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, code, code_size);

    vmexit_result_t result = run_guest_loop(vcpu, 200);

    /* Verify loopback by checking RX ring from host side */
    uint16_t rx_used_idx;
    memcpy(&rx_used_idx, (void *)0x8202, 2);
    uint8_t payload_byte = *(uint8_t *)0x870C;

    bool passed = (result == VMEXIT_HALT) &&
                  (rx_used_idx == 1) &&
                  (payload_byte == 'L');

    if (!passed) {
        kprintf("  Loopback verification:\n");
        kprintf("    VMEXIT: %s (expected HALT)\n",
                (result == VMEXIT_HALT) ? "HALT" : "OTHER");
        kprintf("    RX used idx: %u (expected 1)\n", rx_used_idx);
        kprintf("    Payload byte: 0x%02x (expected 0x4C='L')\n", payload_byte);
    }

    kprintf("Test 11 %s: VirtIO-net loopback %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/**
 * Run all SVM guest tests
 */
/* ===========================================================================
 * MSR policy tests (guest MSR allow-list, vmexit.c handle_exit_msr)
 * ===========================================================================
 * Real-mode guest: IVT[13] (#GP) -> pass handler, then RDMSR/WRMSR of the
 * MSR at offset 0x0E. If the access faults, the handler reports
 * HYPERCALL_EXIT (pass); if it completes, the guest reaches HLT (fail).
 *
 *   0x7C00  mov word [0x34], 0x7C1C     ; IVT[13] offset
 *   0x7C06  mov word [0x36], 0          ; IVT[13] segment
 *   0x7C0C  mov ecx, <msr>
 *   0x7C12  xor eax, eax
 *   0x7C15  xor edx, edx
 *   0x7C18  rdmsr / wrmsr
 *   0x7C1A  cli; hlt                    ; no #GP: fail
 *   0x7C1C  mov eax, 1; vmmcall; hlt    ; #GP handler: pass
 */
static const uint8_t guest_code_msr_gp_template[] = {
    0xC7, 0x06, 0x34, 0x00, 0x1C, 0x7C,
    0xC7, 0x06, 0x36, 0x00, 0x00, 0x00,
    0x66, 0xB9, 0x00, 0x00, 0x00, 0x00,
    0x66, 0x31, 0xC0,
    0x66, 0x31, 0xD2,
    0x0F, 0x30,
    0xFA, 0xF4,
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x01, 0xD9,
    0xF4,
};
#define MSR_GP_TEMPLATE_MSR_OFF   14
#define MSR_GP_TEMPLATE_INSN_OFF  25    /* second opcode byte: 0x30/0x32 */

static int svm_run_msr_gp_guest(uint32_t msr, bool is_write)
{
    uint8_t code[sizeof(guest_code_msr_gp_template)];

    memcpy(code, guest_code_msr_gp_template, sizeof(code));
    code[MSR_GP_TEMPLATE_MSR_OFF + 0] = (uint8_t)(msr);
    code[MSR_GP_TEMPLATE_MSR_OFF + 1] = (uint8_t)(msr >> 8);
    code[MSR_GP_TEMPLATE_MSR_OFF + 2] = (uint8_t)(msr >> 16);
    code[MSR_GP_TEMPLATE_MSR_OFF + 3] = (uint8_t)(msr >> 24);
    code[MSR_GP_TEMPLATE_INSN_OFF] = is_write ? 0x30 : 0x32;

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -2;
    }
    svm_vmcb_init(vcpu);
    load_guest_code(vcpu, code, sizeof(code));

    vmexit_result_t result = run_guest_loop(vcpu, 10);
    svm_vcpu_destroy(vcpu);
    return result == VMEXIT_HYPERCALL_EXIT ? 0 : -1;
}

/**
 * Test 12: WRMSR to an MSR that is not in the guest allow-list (IA32_DEBUGCTL,
 * value 0: harmless even if it reached hardware) must raise #GP.
 */
static int svm_test_msr_unknown_wrmsr_gp(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 12: WRMSR to unlisted MSR -> #GP\n");
    kprintf("========================================\n");

    bool passed = svm_run_msr_gp_guest(0x1D9, true) == 0;
    kprintf("Test 12 %s: SVM unlisted-MSR WRMSR %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "raised #GP" : "did not raise #GP");
    return passed ? 0 : -1;
}

/**
 * Test 13: the guest cannot read a host-only MSR (VM_HSAVE_PA, the host
 * save area address): RDMSR must raise #GP.
 */
static int svm_test_msr_host_only_rdmsr_gp(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 13: RDMSR of host-only MSR -> #GP\n");
    kprintf("========================================\n");

    bool passed = svm_run_msr_gp_guest(0xC0010117, false) == 0;
    kprintf("Test 13 %s: SVM host-only MSR (VM_HSAVE_PA) read %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "raised #GP" : "did not raise #GP");
    return passed ? 0 : -1;
}

/**
 * Test 14: guest x87/SSE state survives VM exits and never sees host values
 * (boot/common/guest_fpu.c).
 *
 * The guest puts 0x12345678 in XMM0 and leaves XMM1 at its initial 0,
 * exits on CPUID, then stores XMM0 and XMM1 to 0x7E00/0x7E04 and exits by
 * hypercall. After every exit the host writes all-ones into XMM0 and XMM1,
 * as any host SSE code could. The guest must read back 0x12345678 and 0.
 *
 * Real mode, CR4.OSFXSR set in the VMCB:
 *   0x7C00  mov eax, 0x12345678
 *   0x7C06  movd xmm0, eax
 *   0x7C0A  mov eax, 0
 *   0x7C10  cpuid                       ; exit
 *   0x7C12  movd eax, xmm0
 *   0x7C16  movd ebx, xmm1
 *   0x7C1A  mov [0x7E00], eax
 *   0x7C1E  mov [0x7E04], ebx
 *   0x7C23  mov eax, 1; vmmcall; hlt
 */
static const uint8_t guest_code_fpu_isolation[] = {
    0x66, 0xB8, 0x78, 0x56, 0x34, 0x12,
    0x66, 0x0F, 0x6E, 0xC0,
    0x66, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x0F, 0xA2,
    0x66, 0x0F, 0x7E, 0xC0,
    0x66, 0x0F, 0x7E, 0xCB,
    0x66, 0xA3, 0x00, 0x7E,
    0x66, 0x89, 0x1E, 0x04, 0x7E,
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x01, 0xD9,
    0xF4,
};
#define FPU_TEST_OUT_ADDR   0x7E00

static int svm_test_fpu_isolation(void)
{
    volatile uint32_t *out = (volatile uint32_t *)(uintptr_t)FPU_TEST_OUT_ADDR;
    vmexit_result_t result = VMEXIT_ERROR;
    int i;

    kprintf("\n========================================\n");
    kprintf(" SVM Test 14: guest FPU/SSE state isolation\n");
    kprintf("========================================\n");

    svm_vcpu_t *vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    svm_vmcb_init(vcpu);
    vcpu->vmcb->state.cr4 |= (1ULL << 9);       /* CR4.OSFXSR */
    load_guest_code(vcpu, guest_code_fpu_isolation,
                    sizeof(guest_code_fpu_isolation));
    out[0] = 0xDEADDEADu;
    out[1] = 0xDEADDEADu;

    for (i = 0; i < 10; i++) {
        svm_vmrun(vcpu);
        __asm__ volatile("pcmpeqd %%xmm0, %%xmm0\n\t"
                         "pcmpeqd %%xmm1, %%xmm1" ::: "xmm0", "xmm1");
        result = svm_handle_exit(vcpu);
        if (result != VMEXIT_CONTINUE)
            break;
    }

    bool kept = out[0] == 0x12345678u;
    bool clean = out[1] == 0;
    bool passed = result == VMEXIT_HYPERCALL_EXIT && kept && clean;
    kprintf("  XMM0=0x%x (want 0x12345678), XMM1=0x%x (want 0)\n",
            (unsigned int)out[0], (unsigned int)out[1]);
    if (passed)
        kprintf("Test 14 PASSED: SVM guest XMM state kept across exits, "
                "no host value leaked\n");
    else
        kprintf("Test 14 FAILED: SVM guest XMM state %s, host value %s\n",
                kept ? "kept" : "lost", clean ? "not leaked" : "leaked");

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* ===========================================================================
 * Tests 15-16: nested SVM (boot/common/svm_nested.c)
 * ===========================================================================
 * The guest is a small hypervisor (boot/common/svm_nested_guest.asm) that
 * runs its own guest with VMRUN; see that file for what each step checks.
 */
extern const uint8_t nsvm_test_l1_start[], nsvm_test_l1_end[];
extern const uint8_t nsvm_test_l2_start[], nsvm_test_l2_end[];
extern const uint8_t nsvm_smp_start[], nsvm_smp_end[];
extern const uint8_t nsvm_smp_l2_start[], nsvm_smp_l2_end[];

#define NSVM_T_L1_ADDR      0x20000         /* L1 code */
#define NSVM_T_L1_MAX       0xC000          /* below its stack and GDT */
#define NSVM_T_L2_ADDR      0x51000         /* L1 address of L2's 0x1000 */
#define NSVM_T_L2_MAX       0x1000          /* L2 page 2 is its page directory */
#define NSVM_T_RESULT       0x2E000
#define NSVM_T_MAGIC        0x4D56534EU     /* "NSVM" */
#define NSVM_SMP_L2_ADDR    0x30000
#define NSVM_SMP_BASE       0x60000
#define NSVM_SMP_MAGIC      0x504D5353U     /* "SSMP" */
#define NSVM_SMP_ROUNDS     8

/* An NPT vCPU running a 64-bit L1 at NSVM_T_L1_ADDR on page tables at
 * 0x10000 (2 MiB pages, identity, 16 MiB; RAM is the first 8 MiB). */
static uint8_t *nsvm_test_l1_setup(svm_vcpu_t *vcpu, uint64_t rsp)
{
    uint8_t *gmem = (uint8_t *)(uintptr_t)vcpu->npt->guest_memory_base;
    uint64_t *pml4 = (uint64_t *)(gmem + 0x10000);
    uint64_t *pdpt = (uint64_t *)(gmem + 0x11000);
    uint64_t *pd   = (uint64_t *)(gmem + 0x12000);

    memset(pml4, 0, 3 * 4096);
    pml4[0] = 0x11000 | 0x3;
    pdpt[0] = 0x12000 | 0x3;
    for (uint64_t i = 0; i < 8; i++)
        pd[i] = (i << 21) | 0x83;
    svm_vmcb_setup_long_mode(vcpu, NSVM_T_L1_ADDR, rsp, 0x10000);
    vcpu->vmcb->state.rflags = 0x2;
    return gmem;
}

static int svm_test_nested_svm(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 15: nested SVM (L1 runs L2 with VMRUN)\n");
    kprintf("========================================\n");

    size_t l1_size = (size_t)(nsvm_test_l1_end - nsvm_test_l1_start);
    size_t l2_size = (size_t)(nsvm_test_l2_end - nsvm_test_l2_start);
    if (l1_size > NSVM_T_L1_MAX || l2_size > NSVM_T_L2_MAX) {
        kprintf("Test 15 FAILED: test code too large (%u, %u)\n",
                (unsigned)l1_size, (unsigned)l2_size);
        return -1;
    }

    svm_vcpu_t *vcpu = svm_vcpu_create_with_npt(8192);
    if (!vcpu) {
        kprintf("Test 15 FAILED: could not create an NPT vCPU\n");
        return -1;
    }
    if (!vcpu->use_npt) {
        kprintf("Test 15 SKIPPED: nested SVM needs NPT for L1\n");
        svm_vcpu_destroy(vcpu);
        return 0;
    }
    svm_vmcb_init(vcpu);
    uint8_t *gmem = nsvm_test_l1_setup(vcpu, 0x2D000);
    memset(gmem + 0x20000, 0, 0x60000);
    memcpy(gmem + NSVM_T_L1_ADDR, nsvm_test_l1_start, l1_size);
    memcpy(gmem + NSVM_T_L2_ADDR, nsvm_test_l2_start, l2_size);

    const uint8_t *mmio_code;
    size_t mmio_size;
    device_get_mmio_test_guest64(&mmio_code, &mmio_size);  /* resets the device */

    if (nsvm_enable(vcpu) != 0) {
        kprintf("Test 15 FAILED: nested SVM could not be enabled\n");
        svm_vcpu_destroy(vcpu);
        return -1;
    }

    vmexit_result_t result = run_guest_loop(vcpu, 2000);

    volatile uint32_t *res = (volatile uint32_t *)(gmem + NSVM_T_RESULT);
    uint32_t magic = res[0], step = res[1], feat = res[2], nrips = res[3];
    uint64_t last = *(volatile uint64_t *)(gmem + NSVM_T_RESULT + 40);
    uint32_t expect = res[12];
    uint32_t mmio = device_mmio_test_scratch();
    nsvm_stats_t st;
    nsvm_get_stats(vcpu, &st);

    kprintf("  L1 saw: CPUID 8000000Ah rev %u, %u ASIDs, EDX 0x%x (NRIP save %s)\n",
            res[13] & 0xFF, res[14], feat, nrips ? "offered" : "not offered");
    kprintf("  L0: %llu VMRUNs (%llu VMEXIT_INVALID), %llu #VMEXITs to L1, "
            "%llu L2 exits handled by L0, %llu NPT02 fills, %llu #NPF to L1, "
            "%llu events re-injected\n",
            (unsigned long long)st.vmruns, (unsigned long long)st.vmrun_invalid,
            (unsigned long long)st.reflected, (unsigned long long)st.l0_handled,
            (unsigned long long)st.npt02_fills, (unsigned long long)st.npf_reflected,
            (unsigned long long)st.reinjected);
    kprintf("  L0: VMLOAD %llu, VMSAVE %llu, STGI %llu, CLGI %llu, INVLPGA %llu\n",
            (unsigned long long)st.vmload, (unsigned long long)st.vmsave,
            (unsigned long long)st.stgi, (unsigned long long)st.clgi,
            (unsigned long long)st.invlpga);
    kprintf("  L0: %llu exits given decode assists by L0's decoder (the "
            "processor's: %s), %llu L2 STGI/CLGI on virtual GIF\n",
            (unsigned long long)st.decoded,
            svm_get_state()->has_decode_assists ? "yes" : "no",
            (unsigned long long)st.vgif);
    kprintf("  L0: L2 VMLOAD %llu, VMSAVE %llu virtualized; %llu vNMIs "
            "injected, %llu IRET single steps\n",
            (unsigned long long)st.vvmload, (unsigned long long)st.vvmsave,
            (unsigned long long)st.vnmi, (unsigned long long)st.vnmi_steps);

    /* L1 checks the decode-assist information itself; L0's decoder runs
     * when the processor has none (CR3, CR0 x2, DR7, INTn, INVLPG, #PF and
     * the two #NPFs from L2 memory accesses), and for the #NPF of a
     * virtual VMSAVE. */
    bool passed = result == VMEXIT_HYPERCALL_EXIT && magic == NSVM_T_MAGIC &&
                  mmio == 0x12345678 && st.vmrun_invalid == 4 &&
                  st.npf_reflected == 3 && st.reinjected >= 1 &&
                  st.vgif == 2 && st.vvmload == 1 && st.vvmsave == 2 &&
                  st.vnmi == 2 && st.vnmi_steps == 1 &&
                  st.decoded >= (svm_get_state()->has_decode_assists ? 1u : 10u);
    if (passed)
        kprintf("Test 15 PASSED: nested SVM: L1 ran L2 with VMRUN, %llu exits "
                "reflected (I/O and MSR maps, #NPF, EXITINTINFO, V_IRQ, "
                "decode assists, vGIF, virtual VMLOAD/VMSAVE, vNMI), "
                "4 illegal VMCB12s refused\n",
                (unsigned long long)st.reflected);
    else {
        const vmcb_t *v12 = (const vmcb_t *)(gmem + 0x40000);
        kprintf("Test 15 FAILED: nested SVM: L1 step %u, exit 0x%llx "
                "(expected 0x%x), result %d, MMIO 0x%x\n",
                step, (unsigned long long)last, expect, (int)result, mmio);
        kprintf("  VMCB12: exitinfo1 0x%llx exitinfo2 0x%llx exitintinfo 0x%llx; "
                "L2 RIP 0x%llx CS 0x%x/0x%x CR0 0x%llx CR4 0x%llx EFER 0x%llx "
                "RFLAGS 0x%llx\n",
                (unsigned long long)v12->control.exit_info_1,
                (unsigned long long)v12->control.exit_info_2,
                (unsigned long long)v12->control.exit_int_info,
                (unsigned long long)v12->state.rip,
                v12->state.cs.selector, v12->state.cs.attrib,
                (unsigned long long)v12->state.cr0,
                (unsigned long long)v12->state.cr4,
                (unsigned long long)v12->state.efer,
                (unsigned long long)v12->state.rflags);
        kprintf("  VMCB12: %u instruction bytes %02x %02x %02x %02x %02x, "
                "V_IRQ/V_GIF byte 0x%x\n",
                v12->control.num_bytes_fetched,
                v12->control.guest_inst_bytes[0], v12->control.guest_inst_bytes[1],
                v12->control.guest_inst_bytes[2], v12->control.guest_inst_bytes[3],
                v12->control.guest_inst_bytes[4],
                ((const uint8_t *)v12)[0x61]);
    }

    svm_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int svm_test_nested_svm_smp(void)
{
    kprintf("\n========================================\n");
    kprintf(" SVM Test 16: nested SVM on two vCPUs at once\n");
    kprintf("========================================\n");

    svm_vcpu_t *v[2] = { NULL, NULL };
    bool done[2] = { false, false };
    vmexit_result_t r[2] = { VMEXIT_CONTINUE, VMEXIT_CONTINUE };
    bool passed = false;

    v[0] = svm_vcpu_create_with_npt(8192);
    if (!v[0]) {
        kprintf("Test 16 FAILED: could not create an NPT vCPU\n");
        return -1;
    }
    if (!v[0]->use_npt) {
        kprintf("Test 16 SKIPPED: nested SVM needs NPT for L1\n");
        svm_vcpu_destroy(v[0]);
        return 0;
    }
    svm_vmcb_init(v[0]);
    uint8_t *gmem = nsvm_test_l1_setup(v[0], 0x2D000);
    memset(gmem + 0x20000, 0, 0x60000);
    memcpy(gmem + NSVM_T_L1_ADDR, nsvm_smp_start,
           (size_t)(nsvm_smp_end - nsvm_smp_start));
    memcpy(gmem + NSVM_SMP_L2_ADDR, nsvm_smp_l2_start,
           (size_t)(nsvm_smp_l2_end - nsvm_smp_l2_start));
    if (nsvm_enable(v[0]) != 0) {
        kprintf("Test 16 FAILED: nested SVM could not be enabled\n");
        goto out;
    }
    /* The second vCPU shares the first one's memory and gets nested SVM
     * from it (svm_vcpu_create_ap). */
    v[1] = svm_vcpu_create_ap(v[0]);
    if (!v[1] || !nsvm_enabled(v[1])) {
        kprintf("Test 16 FAILED: second vCPU %s\n",
                v[1] ? "without nested SVM" : "not created");
        goto out;
    }
    nsvm_test_l1_setup(v[1], 0x2D000);
    v[0]->rbx = 0;
    v[1]->rbx = 1;

    /* One exit of each in turn: their VMRUNs and #VMEXITs interleave. */
    for (int i = 0; i < 4000 && !(done[0] && done[1]); i++) {
        for (int n = 0; n < 2; n++) {
            if (done[n])
                continue;
            svm_vmrun(v[n]);
            r[n] = svm_handle_exit(v[n]);
            if (r[n] != VMEXIT_CONTINUE)
                done[n] = true;
        }
    }

    passed = true;
    for (int n = 0; n < 2; n++) {
        volatile uint32_t *res = (volatile uint32_t *)
            (gmem + NSVM_SMP_BASE + (uint64_t)n * 0x10000 + 0x1000);
        nsvm_stats_t st;
        nsvm_get_stats(v[n], &st);
        bool ok = r[n] == VMEXIT_HYPERCALL_EXIT && res[0] == NSVM_SMP_MAGIC &&
                  res[2] == 3 * NSVM_SMP_ROUNDS &&
                  st.vmruns == 3 * NSVM_SMP_ROUNDS &&
                  st.reflected == 3 * NSVM_SMP_ROUNDS;
        kprintf("  vCPU %d: %s, L1 step %u, %u L2 exits, %llu VMRUNs, "
                "%llu #VMEXITs\n", n, ok ? "ok" : "FAILED", res[1], res[2],
                (unsigned long long)st.vmruns, (unsigned long long)st.reflected);
        passed = passed && ok;
    }
    if (passed)
        kprintf("Test 16 PASSED: nested SVM on 2 vCPUs: %d interleaved "
                "VMRUN/#VMEXIT rounds each, per-vCPU state\n",
                3 * NSVM_SMP_ROUNDS);
    else
        kprintf("Test 16 FAILED: nested SVM on 2 vCPUs\n");

out:
    if (v[1]) {
        v[1]->npt = NULL;                       /* the first vCPU's */
        v[1]->use_npt = false;
        svm_vcpu_destroy(v[1]);
    }
    svm_vcpu_destroy(v[0]);
    return passed ? 0 : -1;
}

int svm_run_guest_tests(void)
{
    int failures = 0;
    
    kprintf("\n");
    kprintf("╔══════════════════════════════════════════════════════════════╗\n");
    kprintf("║           QuantaVirt SVM Guest Execution Tests               ║\n");
    kprintf("╚══════════════════════════════════════════════════════════════╝\n");
    
    /* Check SVM is initialized */
    if (!svm_is_enabled()) {
        kprintf("ERROR: SVM is not enabled! Run svm_init() first.\n");
        return -1;
    }
    
    /* Reset statistics before running tests */
    vmexit_reset_stats();
    
    /* The built-in test guests are trusted real-mode programs that run
     * without NPT (GPA == HPA) and place their virtqueues below 1MB
     * (e.g. the net loopback rings at 0x8000). Publish an explicit identity
     * window just for them; the device backends fail closed outside it. */
    guest_mem_window_set(0, SELFTEST_GUEST_WINDOW_SIZE);

    /* Run individual tests */
    if (svm_test_hlt_guest() != 0) failures++;
    if (svm_test_cpuid_guest() != 0) failures++;
    if (svm_test_vmmcall_guest() != 0) failures++;
    if (svm_test_io_guest() != 0) failures++;
    if (svm_test_loop_guest() != 0) failures++;
    if (svm_bench_exit_latency() != 0) failures++;
    if (svm_bench_exit_paths() != 0) failures++;
    if (svm_test_pci_discovery() != 0) failures++;
    if (svm_test_mmio_decode() != 0) failures++;
    if (svm_test_irq_injection() != 0) failures++;
    if (svm_test_virtio_init() != 0) failures++;
    if (svm_test_balloon_init() != 0) failures++;
    if (svm_test_net_loopback() != 0) failures++;
    if (svm_test_msr_unknown_wrmsr_gp() != 0) failures++;
    if (svm_test_msr_host_only_rdmsr_gp() != 0) failures++;
    if (svm_test_fpu_isolation() != 0) failures++;
    if (svm_test_nested_svm() != 0) failures++;
    if (svm_test_nested_svm_smp() != 0) failures++;

    guest_mem_window_release(0);

    /* Summary */
    kprintf("\n");
    kprintf("╔══════════════════════════════════════════════════════════════╗\n");
    if (failures == 0) {
        kprintf("║          All SVM Guest Tests PASSED!                         ║\n");
    } else {
        kprintf("║          %d SVM Guest Test(s) FAILED                          ║\n", failures);
    }
    kprintf("╚══════════════════════════════════════════════════════════════╝\n");
    kprintf("\n");
    
    return failures;
}
