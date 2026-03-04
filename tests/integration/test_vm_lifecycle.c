/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VM Lifecycle Integration Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for full VM lifecycle: create, configure, start, pause,
 * resume, stop, destroy, and invalid state transitions.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define VM_MAX_VCPUS       16
#define VM_MAX_MEM_REGIONS 8
#define VM_NAME_LEN        64

typedef enum {
    VM_STATE_CREATED = 0,
    VM_STATE_CONFIGURED,
    VM_STATE_RUNNING,
    VM_STATE_PAUSED,
    VM_STATE_STOPPED,
    VM_STATE_DESTROYED
} vm_state_t;

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned int vcpu_id;
    int active;
} mock_vcpu_slot_t;

typedef struct {
    unsigned long long gpa;
    unsigned long long size;
    int active;
} mock_mem_region_t;

typedef struct {
    char name[VM_NAME_LEN];
    vm_state_t state;
    mock_vcpu_slot_t vcpus[VM_MAX_VCPUS];
    int vcpu_count;
    mock_mem_region_t mem_regions[VM_MAX_MEM_REGIONS];
    int mem_region_count;
    int valid;
} mock_vm_t;

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static mock_vm_t *vm_create(const char *name) {
    mock_vm_t *vm = (mock_vm_t *)calloc(1, sizeof(mock_vm_t));
    if (!vm) return NULL;
    strncpy(vm->name, name, VM_NAME_LEN - 1);
    vm->state = VM_STATE_CREATED;
    vm->valid = 1;
    return vm;
}

static void vm_destroy(mock_vm_t *vm) {
    if (!vm) return;
    vm->state = VM_STATE_DESTROYED;
    vm->valid = 0;
    free(vm);
}

static int vm_add_vcpu(mock_vm_t *vm) {
    if (!vm || vm->state == VM_STATE_RUNNING || vm->state == VM_STATE_DESTROYED)
        return -1;
    if (vm->vcpu_count >= VM_MAX_VCPUS) return -1;
    int idx = vm->vcpu_count;
    vm->vcpus[idx].vcpu_id = (unsigned int)idx;
    vm->vcpus[idx].active = 1;
    vm->vcpu_count++;
    return idx;
}

static int vm_add_memory(mock_vm_t *vm, unsigned long long gpa,
                         unsigned long long size) {
    if (!vm || vm->state == VM_STATE_RUNNING || vm->state == VM_STATE_DESTROYED)
        return -1;
    if (vm->mem_region_count >= VM_MAX_MEM_REGIONS) return -1;
    int idx = vm->mem_region_count;
    vm->mem_regions[idx].gpa = gpa;
    vm->mem_regions[idx].size = size;
    vm->mem_regions[idx].active = 1;
    vm->mem_region_count++;
    if (vm->state == VM_STATE_CREATED && vm->vcpu_count > 0)
        vm->state = VM_STATE_CONFIGURED;
    return idx;
}

static int vm_start(mock_vm_t *vm) {
    if (!vm) return -1;
    if (vm->state != VM_STATE_CONFIGURED && vm->state != VM_STATE_STOPPED)
        return -1;
    vm->state = VM_STATE_RUNNING;
    return 0;
}

static int vm_pause(mock_vm_t *vm) {
    if (!vm || vm->state != VM_STATE_RUNNING) return -1;
    vm->state = VM_STATE_PAUSED;
    return 0;
}

static int vm_resume(mock_vm_t *vm) {
    if (!vm || vm->state != VM_STATE_PAUSED) return -1;
    vm->state = VM_STATE_RUNNING;
    return 0;
}

static int vm_stop(mock_vm_t *vm) {
    if (!vm) return -1;
    if (vm->state != VM_STATE_RUNNING && vm->state != VM_STATE_PAUSED)
        return -1;
    vm->state = VM_STATE_STOPPED;
    return 0;
}

static int vm_reset(mock_vm_t *vm) {
    if (!vm) return -1;
    if (vm->state != VM_STATE_RUNNING && vm->state != VM_STATE_PAUSED)
        return -1;
    vm->state = VM_STATE_STOPPED;
    /* Immediately restart */
    vm->state = VM_STATE_RUNNING;
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_vm_create_destroy(void) {
    mock_vm_t *vm = vm_create("test-vm");
    assert(vm != NULL);
    assert(vm->state == VM_STATE_CREATED);
    assert(strcmp(vm->name, "test-vm") == 0);
    assert(vm->valid == 1);
    vm_destroy(vm);
    printf("  test_vm_create_destroy: PASSED\n");
}

static void test_vm_full_lifecycle(void) {
    mock_vm_t *vm = vm_create("lifecycle-vm");
    assert(vm != NULL);
    assert(vm->state == VM_STATE_CREATED);

    /* Configure: add vCPU + memory */
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm->state == VM_STATE_CONFIGURED);

    /* Start */
    assert(vm_start(vm) == 0);
    assert(vm->state == VM_STATE_RUNNING);

    /* Pause */
    assert(vm_pause(vm) == 0);
    assert(vm->state == VM_STATE_PAUSED);

    /* Resume */
    assert(vm_resume(vm) == 0);
    assert(vm->state == VM_STATE_RUNNING);

    /* Stop */
    assert(vm_stop(vm) == 0);
    assert(vm->state == VM_STATE_STOPPED);

    vm_destroy(vm);
    printf("  test_vm_full_lifecycle: PASSED\n");
}

static void test_vm_invalid_start_from_created(void) {
    mock_vm_t *vm = vm_create("bad-start");
    assert(vm != NULL);
    /* Cannot start without configuration */
    assert(vm_start(vm) == -1);
    assert(vm->state == VM_STATE_CREATED);
    vm_destroy(vm);
    printf("  test_vm_invalid_start_from_created: PASSED\n");
}

static void test_vm_invalid_pause_from_stopped(void) {
    mock_vm_t *vm = vm_create("bad-pause");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm_start(vm) == 0);
    assert(vm_stop(vm) == 0);
    assert(vm->state == VM_STATE_STOPPED);
    /* Cannot pause a stopped VM */
    assert(vm_pause(vm) == -1);
    vm_destroy(vm);
    printf("  test_vm_invalid_pause_from_stopped: PASSED\n");
}

static void test_vm_invalid_resume_from_running(void) {
    mock_vm_t *vm = vm_create("bad-resume");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm_start(vm) == 0);
    /* Cannot resume a running VM */
    assert(vm_resume(vm) == -1);
    vm_destroy(vm);
    printf("  test_vm_invalid_resume_from_running: PASSED\n");
}

static void test_vm_stop_from_paused(void) {
    mock_vm_t *vm = vm_create("pause-stop");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm_start(vm) == 0);
    assert(vm_pause(vm) == 0);
    /* Can stop from paused */
    assert(vm_stop(vm) == 0);
    assert(vm->state == VM_STATE_STOPPED);
    vm_destroy(vm);
    printf("  test_vm_stop_from_paused: PASSED\n");
}

static void test_vm_reset_from_running(void) {
    mock_vm_t *vm = vm_create("reset-vm");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm_start(vm) == 0);
    assert(vm_reset(vm) == 0);
    assert(vm->state == VM_STATE_RUNNING);
    vm_destroy(vm);
    printf("  test_vm_reset_from_running: PASSED\n");
}

static void test_vm_add_vcpus(void) {
    mock_vm_t *vm = vm_create("multi-vcpu");
    assert(vm != NULL);
    for (int i = 0; i < VM_MAX_VCPUS; i++)
        assert(vm_add_vcpu(vm) >= 0);
    assert(vm->vcpu_count == VM_MAX_VCPUS);
    /* Exceeding max should fail */
    assert(vm_add_vcpu(vm) == -1);
    vm_destroy(vm);
    printf("  test_vm_add_vcpus: PASSED\n");
}

static void test_vm_add_memory_regions(void) {
    mock_vm_t *vm = vm_create("mem-vm");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm_add_memory(vm, 0x100000, 0x200000) >= 0);
    assert(vm->mem_region_count == 2);
    assert(vm->mem_regions[0].gpa == 0x0);
    assert(vm->mem_regions[1].gpa == 0x100000);
    vm_destroy(vm);
    printf("  test_vm_add_memory_regions: PASSED\n");
}

static void test_vm_cannot_add_vcpu_while_running(void) {
    mock_vm_t *vm = vm_create("running-add");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);
    assert(vm_start(vm) == 0);
    /* Cannot add vCPU while running */
    assert(vm_add_vcpu(vm) == -1);
    vm_destroy(vm);
    printf("  test_vm_cannot_add_vcpu_while_running: PASSED\n");
}

static void test_vm_restart_cycle(void) {
    mock_vm_t *vm = vm_create("restart-vm");
    assert(vm != NULL);
    assert(vm_add_vcpu(vm) >= 0);
    assert(vm_add_memory(vm, 0x0, 0x100000) >= 0);

    /* First run */
    assert(vm_start(vm) == 0);
    assert(vm_stop(vm) == 0);
    assert(vm->state == VM_STATE_STOPPED);

    /* Restart from stopped */
    assert(vm_start(vm) == 0);
    assert(vm->state == VM_STATE_RUNNING);
    assert(vm_stop(vm) == 0);

    vm_destroy(vm);
    printf("  test_vm_restart_cycle: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== VM Lifecycle Integration Tests ===\n");

    test_vm_create_destroy();
    test_vm_full_lifecycle();
    test_vm_invalid_start_from_created();
    test_vm_invalid_pause_from_stopped();
    test_vm_invalid_resume_from_running();
    test_vm_stop_from_paused();
    test_vm_reset_from_running();
    test_vm_add_vcpus();
    test_vm_add_memory_regions();
    test_vm_cannot_add_vcpu_while_running();
    test_vm_restart_cycle();

    printf("=== All 11 VM Lifecycle tests PASSED ===\n");
    return 0;
}
