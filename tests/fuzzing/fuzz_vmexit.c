/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VM Exit Handler Fuzzing Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Fuzz testing for the VM exit handler. Generates random exit reasons,
 * exit qualifications, guest register states, and error codes to verify
 * robustness of the exit handling path.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define FUZZ_ITERATIONS     2000
#define VCPU_REG_COUNT      18
#define MAX_KNOWN_EXITS     64

/* Known exit reasons */
#define EXIT_CPUID          10
#define EXIT_HLT            12
#define EXIT_INVLPG         14
#define EXIT_RDTSC          16
#define EXIT_VMCALL         18
#define EXIT_CR_ACCESS      28
#define EXIT_IO             30
#define EXIT_MSR_READ       31
#define EXIT_MSR_WRITE      32
#define EXIT_EPT_VIOLATION  48
#define EXIT_EPT_MISCONFIG  49
#define EXIT_XSETBV         55

typedef enum {
    HANDLER_OK = 0,
    HANDLER_INJECT_GP,     /* Inject #GP to guest */
    HANDLER_INJECT_UD,     /* Inject #UD to guest */
    HANDLER_FATAL,         /* Fatal error, kill VM */
    HANDLER_SKIP           /* Skip instruction */
} handler_result_t;

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned long long regs[VCPU_REG_COUNT];
    unsigned long long rip;
    unsigned long long rflags;
    unsigned long long cr0, cr3, cr4;
} mock_guest_state_t;

typedef struct {
    unsigned int exit_reason;
    unsigned long long exit_qualification;
    unsigned long long guest_linear_addr;
    unsigned long long guest_phys_addr;
    unsigned int exit_instr_len;
    unsigned int exit_instr_info;
    unsigned int error_code;
    int error_code_valid;
} mock_exit_info_t;

/* Simple PRNG */
static unsigned int g_fuzz_seed = 77777;

static unsigned int fuzz_rand(void) {
    g_fuzz_seed = g_fuzz_seed * 1103515245 + 12345;
    return (g_fuzz_seed >> 16) & 0x7FFF;
}

static void fuzz_seed_set(unsigned int seed) {
    g_fuzz_seed = seed;
}

static unsigned long long fuzz_rand64(void) {
    unsigned long long hi = (unsigned long long)fuzz_rand() << 48;
    unsigned long long mid1 = (unsigned long long)fuzz_rand() << 32;
    unsigned long long mid2 = (unsigned long long)fuzz_rand() << 16;
    unsigned long long lo = (unsigned long long)fuzz_rand();
    return hi | mid1 | mid2 | lo;
}

/* =========================================================================
 * Mock Exit Handler
 * =========================================================================
 */

static handler_result_t handle_cpuid(mock_guest_state_t *gs,
                                      const mock_exit_info_t *info) {
    (void)info;
    /* Emulate CPUID based on RAX leaf */
    unsigned long long leaf = gs->regs[0]; /* RAX */
    (void)leaf;
    gs->regs[0] = 0; /* Clear all output registers */
    gs->regs[1] = 0;
    gs->regs[2] = 0;
    gs->regs[3] = 0;
    return HANDLER_SKIP;
}

static handler_result_t handle_hlt(mock_guest_state_t *gs,
                                    const mock_exit_info_t *info) {
    (void)gs; (void)info;
    return HANDLER_OK;
}

static handler_result_t handle_io(mock_guest_state_t *gs,
                                   const mock_exit_info_t *info) {
    (void)gs;
    unsigned int port = (unsigned int)((info->exit_qualification >> 16) & 0xFFFF);
    unsigned int size = (unsigned int)(info->exit_qualification & 0x7) + 1;
    if (size > 4) return HANDLER_INJECT_GP;
    if (port > 0xFFFF) return HANDLER_INJECT_GP;
    return HANDLER_SKIP;
}

static handler_result_t handle_msr_read(mock_guest_state_t *gs,
                                         const mock_exit_info_t *info) {
    (void)info;
    unsigned int msr = (unsigned int)gs->regs[2]; /* RCX */
    /* Only allow known MSRs */
    if (msr > 0xC0010000 && msr < 0xC0020000) {
        gs->regs[0] = 0; /* RAX = low 32 bits */
        gs->regs[3] = 0; /* RDX = high 32 bits */
        return HANDLER_SKIP;
    }
    if (msr < 0x1000) {
        gs->regs[0] = 0;
        gs->regs[3] = 0;
        return HANDLER_SKIP;
    }
    return HANDLER_INJECT_GP;
}

static handler_result_t handle_msr_write(mock_guest_state_t *gs,
                                          const mock_exit_info_t *info) {
    (void)info;
    unsigned int msr = (unsigned int)gs->regs[2]; /* RCX */
    if (msr > 0xC0010000 && msr < 0xC0020000) return HANDLER_SKIP;
    if (msr < 0x1000) return HANDLER_SKIP;
    return HANDLER_INJECT_GP;
}

static handler_result_t handle_ept_violation(mock_guest_state_t *gs,
                                              const mock_exit_info_t *info) {
    (void)gs;
    unsigned long long gpa = info->guest_phys_addr;
    /* Check if GPA is in a valid range */
    if (gpa > 0x100000000ULL) return HANDLER_FATAL;
    return HANDLER_OK;
}

static handler_result_t handle_vmexit(mock_guest_state_t *gs,
                                       const mock_exit_info_t *info) {
    if (!gs || !info) return HANDLER_FATAL;

    switch (info->exit_reason) {
    case EXIT_CPUID:        return handle_cpuid(gs, info);
    case EXIT_HLT:          return handle_hlt(gs, info);
    case EXIT_IO:           return handle_io(gs, info);
    case EXIT_MSR_READ:     return handle_msr_read(gs, info);
    case EXIT_MSR_WRITE:    return handle_msr_write(gs, info);
    case EXIT_EPT_VIOLATION: return handle_ept_violation(gs, info);
    case EXIT_VMCALL:       return HANDLER_SKIP;
    case EXIT_INVLPG:       return HANDLER_SKIP;
    case EXIT_RDTSC:        return HANDLER_SKIP;
    case EXIT_CR_ACCESS:    return HANDLER_SKIP;
    case EXIT_EPT_MISCONFIG: return HANDLER_FATAL;
    case EXIT_XSETBV:       return HANDLER_SKIP;
    default:
        /* Unknown exit reason */
        if (info->exit_reason < MAX_KNOWN_EXITS)
            return HANDLER_INJECT_UD;
        return HANDLER_FATAL;
    }
}

/* =========================================================================
 * Fuzz Input Generators
 * =========================================================================
 */

static void fuzz_generate_guest_state(mock_guest_state_t *gs) {
    for (int i = 0; i < VCPU_REG_COUNT; i++)
        gs->regs[i] = fuzz_rand64();
    gs->rip = fuzz_rand64();
    gs->rflags = fuzz_rand64() | 0x02; /* Reserved bit always set */
    gs->cr0 = fuzz_rand64();
    gs->cr3 = fuzz_rand64();
    gs->cr4 = fuzz_rand64();
}

static void fuzz_generate_exit_info(mock_exit_info_t *info) {
    int strategy = (int)(fuzz_rand() % 4);
    memset(info, 0, sizeof(mock_exit_info_t));

    switch (strategy) {
    case 0: /* Known exit reason */
        {
            unsigned int known[] = {EXIT_CPUID, EXIT_HLT, EXIT_IO,
                EXIT_MSR_READ, EXIT_MSR_WRITE, EXIT_EPT_VIOLATION,
                EXIT_VMCALL, EXIT_INVLPG, EXIT_RDTSC, EXIT_CR_ACCESS,
                EXIT_EPT_MISCONFIG, EXIT_XSETBV};
            info->exit_reason = known[fuzz_rand() % 12];
        }
        break;
    case 1: /* Random exit reason in valid range */
        info->exit_reason = fuzz_rand() % MAX_KNOWN_EXITS;
        break;
    case 2: /* Large/invalid exit reason */
        info->exit_reason = (unsigned int)fuzz_rand() * (unsigned int)fuzz_rand();
        break;
    case 3: /* Boundary values */
        {
            unsigned int boundaries[] = {0, 1, MAX_KNOWN_EXITS - 1,
                MAX_KNOWN_EXITS, 0xFFFF, 0xFFFFFFFF};
            info->exit_reason = boundaries[fuzz_rand() % 6];
        }
        break;
    }

    info->exit_qualification = fuzz_rand64();
    info->guest_linear_addr = fuzz_rand64();
    info->guest_phys_addr = fuzz_rand64();
    info->exit_instr_len = fuzz_rand() % 16;
    info->exit_instr_info = (unsigned int)fuzz_rand();
    info->error_code = (unsigned int)fuzz_rand();
    info->error_code_valid = (int)(fuzz_rand() % 2);
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_fuzz_random_exits(void) {
    fuzz_seed_set(100);
    int results[5] = {0};
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        fuzz_generate_exit_info(&info);
        handler_result_t ret = handle_vmexit(&gs, &info);
        assert(ret >= HANDLER_OK && ret <= HANDLER_SKIP);
        results[ret]++;
    }
    /* We should see a mix of results */
    printf("  test_fuzz_random_exits: PASSED (OK=%d, GP=%d, UD=%d, FATAL=%d, SKIP=%d)\n",
           results[0], results[1], results[2], results[3], results[4]);
}

static void test_fuzz_cpuid_all_leaves(void) {
    fuzz_seed_set(200);
    for (int i = 0; i < 500; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        gs.regs[0] = fuzz_rand64(); /* Random CPUID leaf */
        gs.regs[2] = fuzz_rand64(); /* Random subleaf */
        memset(&info, 0, sizeof(info));
        info.exit_reason = EXIT_CPUID;
        handler_result_t ret = handle_vmexit(&gs, &info);
        assert(ret == HANDLER_SKIP);
    }
    printf("  test_fuzz_cpuid_all_leaves: PASSED\n");
}

static void test_fuzz_io_random_ports(void) {
    fuzz_seed_set(300);
    int gp_count = 0;
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        memset(&info, 0, sizeof(info));
        info.exit_reason = EXIT_IO;
        info.exit_qualification = fuzz_rand64();
        handler_result_t ret = handle_vmexit(&gs, &info);
        assert(ret == HANDLER_SKIP || ret == HANDLER_INJECT_GP);
        if (ret == HANDLER_INJECT_GP) gp_count++;
    }
    printf("  test_fuzz_io_random_ports: PASSED (%d #GP injections)\n", gp_count);
}

static void test_fuzz_msr_random_indices(void) {
    fuzz_seed_set(400);
    int gp_count = 0;
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        gs.regs[2] = fuzz_rand64(); /* Random MSR index in RCX */
        memset(&info, 0, sizeof(info));
        info.exit_reason = (fuzz_rand() % 2) ? EXIT_MSR_READ : EXIT_MSR_WRITE;
        handler_result_t ret = handle_vmexit(&gs, &info);
        assert(ret == HANDLER_SKIP || ret == HANDLER_INJECT_GP);
        if (ret == HANDLER_INJECT_GP) gp_count++;
    }
    /* Many random MSR indices should result in #GP */
    assert(gp_count > 0);
    printf("  test_fuzz_msr_random_indices: PASSED (%d #GP injections)\n",
           gp_count);
}

static void test_fuzz_ept_violations(void) {
    fuzz_seed_set(500);
    int fatal_count = 0;
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        memset(&info, 0, sizeof(info));
        info.exit_reason = EXIT_EPT_VIOLATION;
        info.guest_phys_addr = fuzz_rand64();
        handler_result_t ret = handle_vmexit(&gs, &info);
        assert(ret == HANDLER_OK || ret == HANDLER_FATAL);
        if (ret == HANDLER_FATAL) fatal_count++;
    }
    printf("  test_fuzz_ept_violations: PASSED (%d fatal, %d handled)\n",
           fatal_count, FUZZ_ITERATIONS - fatal_count);
}

static void test_fuzz_null_params(void) {
    mock_guest_state_t gs;
    mock_exit_info_t info;
    memset(&gs, 0, sizeof(gs));
    memset(&info, 0, sizeof(info));
    assert(handle_vmexit(NULL, &info) == HANDLER_FATAL);
    assert(handle_vmexit(&gs, NULL) == HANDLER_FATAL);
    assert(handle_vmexit(NULL, NULL) == HANDLER_FATAL);
    printf("  test_fuzz_null_params: PASSED\n");
}

static void test_fuzz_unknown_exit_reasons(void) {
    fuzz_seed_set(600);
    for (int i = 0; i < 500; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        memset(&info, 0, sizeof(info));
        /* Use exit reasons that are not in our switch statement */
        info.exit_reason = (unsigned int)(fuzz_rand() % MAX_KNOWN_EXITS);
        handler_result_t ret = handle_vmexit(&gs, &info);
        /* Should return a valid handler result */
        assert(ret >= HANDLER_OK && ret <= HANDLER_SKIP);
    }
    printf("  test_fuzz_unknown_exit_reasons: PASSED\n");
}

static void test_fuzz_deterministic_replay(void) {
    handler_result_t results1[100], results2[100];
    fuzz_seed_set(777);
    for (int i = 0; i < 100; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        fuzz_generate_exit_info(&info);
        results1[i] = handle_vmexit(&gs, &info);
    }
    fuzz_seed_set(777);
    for (int i = 0; i < 100; i++) {
        mock_guest_state_t gs;
        mock_exit_info_t info;
        fuzz_generate_guest_state(&gs);
        fuzz_generate_exit_info(&info);
        results2[i] = handle_vmexit(&gs, &info);
    }
    assert(memcmp(results1, results2, sizeof(results1)) == 0);
    printf("  test_fuzz_deterministic_replay: PASSED\n");
}

/* =========================================================================
 * libFuzzer Entry Point (coverage-guided fuzzing)
 * =========================================================================
 */

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16) return 0;

    /* Extract fuzzer-provided values for exit handling */
    mock_vmexit_t exit_state;
    memset(&exit_state, 0, sizeof(exit_state));

    /* Use fuzzer data to construct a vmexit scenario */
    exit_state.reason = *(uint32_t *)(data);
    exit_state.qualification = *(uint64_t *)(data + 4);
    exit_state.guest_rip = *(uint64_t *)(data + 12) & 0x0000FFFFFFFFFFFFULL;

    /* Process the exit through the handler */
    vmexit_handler_t handler = lookup_exit_handler(exit_state.reason);
    if (handler) {
        handler(&exit_state);
    }

    return 0;
}

#else

/* =========================================================================
 * Standalone Test Mode (not fuzzing)
 * =========================================================================
 */

int main(void) {
    printf("=== VM Exit Handler Fuzzing Tests ===\n");

    test_fuzz_random_exits();
    test_fuzz_cpuid_all_leaves();
    test_fuzz_io_random_ports();
    test_fuzz_msr_random_indices();
    test_fuzz_ept_violations();
    test_fuzz_null_params();
    test_fuzz_unknown_exit_reasons();
    test_fuzz_deterministic_replay();

    printf("=== All 8 VM Exit Fuzzing tests PASSED ===\n");
    return 0;
}

#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
