/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - vCPU Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for vCPU allocation, register access, run loop, interrupt
 * injection, and state save/restore.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants (from quantavirt/vcpu.h and quantavirt/arch_ops.h)
 * =========================================================================
 */

#define VCPU_REG_RAX    0
#define VCPU_REG_RBX    1
#define VCPU_REG_RCX    2
#define VCPU_REG_RDX    3
#define VCPU_REG_RSI    4
#define VCPU_REG_RDI    5
#define VCPU_REG_RBP    6
#define VCPU_REG_RSP    7
#define VCPU_REG_R8     8
#define VCPU_REG_R9     9
#define VCPU_REG_R10    10
#define VCPU_REG_R11    11
#define VCPU_REG_R12    12
#define VCPU_REG_R13    13
#define VCPU_REG_R14    14
#define VCPU_REG_R15    15
#define VCPU_REG_RIP    16
#define VCPU_REG_RFLAGS 17
#define VCPU_REG_MAX    18

typedef enum {
    VCPU_STATE_OFFLINE = 0,
    VCPU_STATE_CREATED,
    VCPU_STATE_RUNNABLE,
    VCPU_STATE_RUNNING,
    VCPU_STATE_HALTED,
    VCPU_STATE_PAUSED,
    VCPU_STATE_ERROR
} vcpu_state_t;

#define MAX_PENDING_INTERRUPTS 16

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned long long regs[VCPU_REG_MAX];
    unsigned long long cr0, cr3, cr4, efer;
} mock_guest_regs_t;

typedef struct mock_vcpu {
    unsigned int vcpu_id;
    vcpu_state_t state;
    mock_guest_regs_t guest_regs;
    unsigned char pending_interrupts[MAX_PENDING_INTERRUPTS];
    int pending_count;
    int interrupts_enabled;
    unsigned long long exit_count;
    unsigned long long last_exit_code;
    /* Saved state for save/restore */
    mock_guest_regs_t saved_regs;
    int has_saved_state;
} mock_vcpu_t;

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static mock_vcpu_t *vcpu_create(unsigned int vcpu_id) {
    mock_vcpu_t *vcpu = (mock_vcpu_t *)calloc(1, sizeof(mock_vcpu_t));
    if (!vcpu) return NULL;
    vcpu->vcpu_id = vcpu_id;
    vcpu->state = VCPU_STATE_CREATED;
    vcpu->interrupts_enabled = 1;
    return vcpu;
}

static void vcpu_destroy(mock_vcpu_t *vcpu) {
    if (vcpu) {
        vcpu->state = VCPU_STATE_OFFLINE;
        free(vcpu);
    }
}

static int vcpu_reset(mock_vcpu_t *vcpu, unsigned long long boot_ip) {
    if (!vcpu) return -1;
    memset(&vcpu->guest_regs, 0, sizeof(mock_guest_regs_t));
    vcpu->guest_regs.regs[VCPU_REG_RIP] = boot_ip;
    vcpu->guest_regs.regs[VCPU_REG_RFLAGS] = 0x02;
    vcpu->guest_regs.cr0 = 0x60000010ULL;  /* Real mode defaults */
    vcpu->state = VCPU_STATE_RUNNABLE;
    vcpu->pending_count = 0;
    return 0;
}

static void vcpu_set_reg(mock_vcpu_t *vcpu, int reg, unsigned long long value) {
    if (!vcpu || reg < 0 || reg >= VCPU_REG_MAX) return;
    vcpu->guest_regs.regs[reg] = value;
}

static unsigned long long vcpu_get_reg(mock_vcpu_t *vcpu, int reg) {
    if (!vcpu || reg < 0 || reg >= VCPU_REG_MAX) return 0;
    return vcpu->guest_regs.regs[reg];
}

static void vcpu_get_all_regs(mock_vcpu_t *vcpu, mock_guest_regs_t *regs) {
    if (!vcpu || !regs) return;
    memcpy(regs, &vcpu->guest_regs, sizeof(mock_guest_regs_t));
}

static void vcpu_set_all_regs(mock_vcpu_t *vcpu, const mock_guest_regs_t *regs) {
    if (!vcpu || !regs) return;
    memcpy(&vcpu->guest_regs, regs, sizeof(mock_guest_regs_t));
}

/* Mock run loop: simulates a HLT exit after incrementing RIP */
static int vcpu_run(mock_vcpu_t *vcpu) {
    if (!vcpu || vcpu->state != VCPU_STATE_RUNNABLE) return -1;
    vcpu->state = VCPU_STATE_RUNNING;
    /* Simulate executing one instruction and hitting HLT */
    vcpu->guest_regs.regs[VCPU_REG_RIP] += 1;
    vcpu->exit_count++;
    vcpu->last_exit_code = 0x078; /* SVM_EXIT_HLT */
    vcpu->state = VCPU_STATE_HALTED;
    return 0;
}

static int vcpu_queue_interrupt(mock_vcpu_t *vcpu, unsigned char vector) {
    if (!vcpu || vcpu->pending_count >= MAX_PENDING_INTERRUPTS) return -1;
    vcpu->pending_interrupts[vcpu->pending_count++] = vector;
    return 0;
}

static int vcpu_save_state(mock_vcpu_t *vcpu) {
    if (!vcpu) return -1;
    memcpy(&vcpu->saved_regs, &vcpu->guest_regs, sizeof(mock_guest_regs_t));
    vcpu->has_saved_state = 1;
    return 0;
}

static int vcpu_restore_state(mock_vcpu_t *vcpu) {
    if (!vcpu || !vcpu->has_saved_state) return -1;
    memcpy(&vcpu->guest_regs, &vcpu->saved_regs, sizeof(mock_guest_regs_t));
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_vcpu_alloc_init(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu->vcpu_id == 0);
    assert(vcpu->state == VCPU_STATE_CREATED);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_alloc_init: PASSED\n");
}

static void test_vcpu_reset(void) {
    mock_vcpu_t *vcpu = vcpu_create(1);
    assert(vcpu != NULL);
    assert(vcpu_reset(vcpu, 0x7C00) == 0);
    assert(vcpu->state == VCPU_STATE_RUNNABLE);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RIP) == 0x7C00);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RFLAGS) == 0x02);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_reset: PASSED\n");
}

static void test_vcpu_register_get_set(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);

    vcpu_set_reg(vcpu, VCPU_REG_RAX, 0xDEADBEEF);
    vcpu_set_reg(vcpu, VCPU_REG_RBX, 0xCAFEBABE);
    vcpu_set_reg(vcpu, VCPU_REG_RSP, 0x200000);
    vcpu_set_reg(vcpu, VCPU_REG_RIP, 0x100000);

    assert(vcpu_get_reg(vcpu, VCPU_REG_RAX) == 0xDEADBEEF);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RBX) == 0xCAFEBABE);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RSP) == 0x200000);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RIP) == 0x100000);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_register_get_set: PASSED\n");
}

static void test_vcpu_all_gprs(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    for (int i = 0; i < VCPU_REG_MAX; i++)
        vcpu_set_reg(vcpu, i, (unsigned long long)(i * 0x1000 + 0xAA));
    for (int i = 0; i < VCPU_REG_MAX; i++)
        assert(vcpu_get_reg(vcpu, i) == (unsigned long long)(i * 0x1000 + 0xAA));
    vcpu_destroy(vcpu);
    printf("  test_vcpu_all_gprs: PASSED\n");
}

static void test_vcpu_run_mock(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu_reset(vcpu, 0x1000) == 0);
    unsigned long long rip_before = vcpu_get_reg(vcpu, VCPU_REG_RIP);
    assert(vcpu_run(vcpu) == 0);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RIP) == rip_before + 1);
    assert(vcpu->state == VCPU_STATE_HALTED);
    assert(vcpu->exit_count == 1);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_run_mock: PASSED\n");
}

static void test_vcpu_run_not_runnable(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    /* Not yet reset to RUNNABLE state */
    assert(vcpu_run(vcpu) == -1);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_run_not_runnable: PASSED\n");
}

static void test_vcpu_interrupt_injection(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu_queue_interrupt(vcpu, 32) == 0);
    assert(vcpu_queue_interrupt(vcpu, 33) == 0);
    assert(vcpu->pending_count == 2);
    assert(vcpu->pending_interrupts[0] == 32);
    assert(vcpu->pending_interrupts[1] == 33);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_interrupt_injection: PASSED\n");
}

static void test_vcpu_interrupt_queue_full(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    for (int i = 0; i < MAX_PENDING_INTERRUPTS; i++)
        assert(vcpu_queue_interrupt(vcpu, (unsigned char)i) == 0);
    /* Queue should be full now */
    assert(vcpu_queue_interrupt(vcpu, 99) == -1);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_interrupt_queue_full: PASSED\n");
}

static void test_vcpu_state_save_restore(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    vcpu_set_reg(vcpu, VCPU_REG_RAX, 0x1234);
    vcpu_set_reg(vcpu, VCPU_REG_RIP, 0x5678);

    assert(vcpu_save_state(vcpu) == 0);

    /* Modify registers */
    vcpu_set_reg(vcpu, VCPU_REG_RAX, 0xAAAA);
    vcpu_set_reg(vcpu, VCPU_REG_RIP, 0xBBBB);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RAX) == 0xAAAA);

    /* Restore */
    assert(vcpu_restore_state(vcpu) == 0);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RAX) == 0x1234);
    assert(vcpu_get_reg(vcpu, VCPU_REG_RIP) == 0x5678);
    vcpu_destroy(vcpu);
    printf("  test_vcpu_state_save_restore: PASSED\n");
}

static void test_vcpu_restore_without_save(void) {
    mock_vcpu_t *vcpu = vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu_restore_state(vcpu) == -1);  /* No saved state */
    vcpu_destroy(vcpu);
    printf("  test_vcpu_restore_without_save: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== vCPU Unit Tests ===\n");

    test_vcpu_alloc_init();
    test_vcpu_reset();
    test_vcpu_register_get_set();
    test_vcpu_all_gprs();
    test_vcpu_run_mock();
    test_vcpu_run_not_runnable();
    test_vcpu_interrupt_injection();
    test_vcpu_interrupt_queue_full();
    test_vcpu_state_save_restore();
    test_vcpu_restore_without_save();

    printf("=== All 10 vCPU tests PASSED ===\n");
    return 0;
}
