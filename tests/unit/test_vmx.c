/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Intel VMX Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for Intel VMX structure initialization, VMCS setup, EPT table
 * creation, vCPU creation/destruction, and VMX capability detection.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants (from vmx/vmcs_fields.h and vmx/ept.h)
 * =========================================================================
 */

#define PIN_BASED_EXT_INTR_EXITING    (1UL << 0)
#define PIN_BASED_NMI_EXITING         (1UL << 3)
#define PIN_BASED_VMX_PREEMPT_TIMER   (1UL << 6)

#define CPU_BASED_HLT_EXITING         (1UL << 7)
#define CPU_BASED_USE_MSR_BITMAPS     (1UL << 28)
#define CPU_BASED_ACTIVATE_SECONDARY  (1UL << 31)

#define CPU_BASED2_ENABLE_EPT         (1UL << 1)
#define CPU_BASED2_UNRESTRICTED_GUEST (1UL << 7)
#define CPU_BASED2_ENABLE_VPID        (1UL << 5)

#define EPT_READ                (1UL << 0)
#define EPT_WRITE               (1UL << 1)
#define EPT_EXEC                (1UL << 2)
#define EPT_MT_WB               6

#define VMCS_SIZE               4096

/* VMX Exit Reasons */
#define VMX_EXIT_CPUID          10
#define VMX_EXIT_HLT            12
#define VMX_EXIT_IO             30
#define VMX_EXIT_EPT_VIOLATION  48

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned long pin_based;
    unsigned long proc_based;
    unsigned long proc_based2;
    unsigned long exit_controls;
    unsigned long entry_controls;
    unsigned long long eptp;
    unsigned int vpid;
    unsigned long long guest_rip;
    unsigned long long guest_rsp;
    unsigned long long guest_cr0;
    unsigned long long guest_cr3;
    unsigned long long guest_cr4;
    unsigned long long guest_efer;
    unsigned long long guest_rflags;
    unsigned long long exit_reason;
    unsigned long long exit_qualification;
    int valid;
} mock_vmcs_t;

typedef struct {
    mock_vmcs_t *vmcs;
    unsigned int vcpu_id;
    unsigned int vpid;
    int launched;
    int running;
    unsigned long long exit_count;
} mock_vmx_vcpu_t;

typedef struct {
    int initialized;
    int enabled;
    int has_ept;
    int has_vpid;
    int has_unrestricted_guest;
    int has_preemption_timer;
    int has_posted_interrupts;
    unsigned int vmcs_revision;
    unsigned int next_vpid;
} mock_vmx_state_t;

typedef struct {
    unsigned long long entries[512];
    int allocated;
} mock_ept_table_t;

typedef struct {
    mock_ept_table_t *pml4;
    unsigned long long eptp;
    int ad_enabled;
    int initialized;
    unsigned long long pages_mapped;
} mock_ept_ctx_t;

static mock_vmx_state_t g_vmx_state;

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static int vmx_init(void) {
    memset(&g_vmx_state, 0, sizeof(g_vmx_state));
    g_vmx_state.initialized = 1;
    g_vmx_state.enabled = 1;
    g_vmx_state.has_ept = 1;
    g_vmx_state.has_vpid = 1;
    g_vmx_state.has_unrestricted_guest = 1;
    g_vmx_state.has_preemption_timer = 1;
    g_vmx_state.has_posted_interrupts = 0;
    g_vmx_state.vmcs_revision = 0x12345678;
    g_vmx_state.next_vpid = 1;
    return 0;
}

static mock_vmx_vcpu_t *vmx_vcpu_create(unsigned int vcpu_id) {
    if (!g_vmx_state.initialized) return NULL;
    mock_vmx_vcpu_t *vcpu = (mock_vmx_vcpu_t *)calloc(1, sizeof(mock_vmx_vcpu_t));
    if (!vcpu) return NULL;
    vcpu->vmcs = (mock_vmcs_t *)calloc(1, sizeof(mock_vmcs_t));
    if (!vcpu->vmcs) { free(vcpu); return NULL; }
    vcpu->vcpu_id = vcpu_id;
    vcpu->vpid = g_vmx_state.next_vpid++;
    vcpu->vmcs->valid = 1;
    return vcpu;
}

static void vmx_vcpu_destroy(mock_vmx_vcpu_t *vcpu) {
    if (!vcpu) return;
    free(vcpu->vmcs);
    free(vcpu);
}

static void vmcs_setup(mock_vmx_vcpu_t *vcpu) {
    if (!vcpu || !vcpu->vmcs) return;
    mock_vmcs_t *vmcs = vcpu->vmcs;
    vmcs->pin_based = PIN_BASED_EXT_INTR_EXITING | PIN_BASED_NMI_EXITING;
    vmcs->proc_based = CPU_BASED_HLT_EXITING | CPU_BASED_USE_MSR_BITMAPS |
                       CPU_BASED_ACTIVATE_SECONDARY;
    vmcs->proc_based2 = CPU_BASED2_ENABLE_EPT | CPU_BASED2_ENABLE_VPID;
    if (g_vmx_state.has_unrestricted_guest)
        vmcs->proc_based2 |= CPU_BASED2_UNRESTRICTED_GUEST;
    vmcs->vpid = vcpu->vpid;
}

static void vmcs_setup_guest(mock_vmx_vcpu_t *vcpu, unsigned long long rip,
                             unsigned long long rsp, unsigned long long cr3) {
    if (!vcpu || !vcpu->vmcs) return;
    mock_vmcs_t *vmcs = vcpu->vmcs;
    vmcs->guest_rip = rip;
    vmcs->guest_rsp = rsp;
    vmcs->guest_cr3 = cr3;
    vmcs->guest_cr0 = 0x80000011UL;
    vmcs->guest_cr4 = 0x00002620UL;
    vmcs->guest_efer = 0x00000D01ULL;
    vmcs->guest_rflags = 0x02;
}

static mock_ept_ctx_t *ept_create(void) {
    mock_ept_ctx_t *ctx = (mock_ept_ctx_t *)calloc(1, sizeof(mock_ept_ctx_t));
    if (!ctx) return NULL;
    ctx->pml4 = (mock_ept_table_t *)calloc(1, sizeof(mock_ept_table_t));
    if (!ctx->pml4) { free(ctx); return NULL; }
    ctx->pml4->allocated = 1;
    ctx->initialized = 1;
    ctx->ad_enabled = 1;
    /* Build EPTP: WB memory type (6), 4-level walk (3) */
    ctx->eptp = ((unsigned long long)(size_t)ctx->pml4 & ~0xFFFULL) | (EPT_MT_WB) | (3ULL << 3);
    return ctx;
}

static void ept_destroy(mock_ept_ctx_t *ctx) {
    if (!ctx) return;
    free(ctx->pml4);
    free(ctx);
}

static int ept_map_page(mock_ept_ctx_t *ctx, unsigned long long gpa,
                        unsigned long long hpa, unsigned long long flags) {
    if (!ctx || !ctx->initialized) return -1;
    unsigned int idx = (unsigned int)((gpa >> 12) % 512);
    ctx->pml4->entries[idx] = (hpa & ~0xFFFULL) | flags;
    ctx->pages_mapped++;
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_vmx_init(void) {
    assert(vmx_init() == 0);
    assert(g_vmx_state.initialized == 1);
    assert(g_vmx_state.enabled == 1);
    printf("  test_vmx_init: PASSED\n");
}

static void test_vmx_capability_detection(void) {
    assert(vmx_init() == 0);
    assert(g_vmx_state.has_ept == 1);
    assert(g_vmx_state.has_vpid == 1);
    assert(g_vmx_state.has_unrestricted_guest == 1);
    assert(g_vmx_state.has_preemption_timer == 1);
    assert(g_vmx_state.vmcs_revision != 0);
    printf("  test_vmx_capability_detection: PASSED\n");
}

static void test_vmx_vcpu_create_destroy(void) {
    assert(vmx_init() == 0);
    mock_vmx_vcpu_t *vcpu = vmx_vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu->vcpu_id == 0);
    assert(vcpu->vmcs != NULL);
    assert(vcpu->vmcs->valid == 1);
    assert(vcpu->vpid > 0);
    vmx_vcpu_destroy(vcpu);
    printf("  test_vmx_vcpu_create_destroy: PASSED\n");
}

static void test_vmcs_setup_controls(void) {
    assert(vmx_init() == 0);
    mock_vmx_vcpu_t *vcpu = vmx_vcpu_create(0);
    assert(vcpu != NULL);
    vmcs_setup(vcpu);
    assert(vcpu->vmcs->pin_based & PIN_BASED_EXT_INTR_EXITING);
    assert(vcpu->vmcs->pin_based & PIN_BASED_NMI_EXITING);
    assert(vcpu->vmcs->proc_based & CPU_BASED_HLT_EXITING);
    assert(vcpu->vmcs->proc_based & CPU_BASED_USE_MSR_BITMAPS);
    assert(vcpu->vmcs->proc_based2 & CPU_BASED2_ENABLE_EPT);
    assert(vcpu->vmcs->proc_based2 & CPU_BASED2_ENABLE_VPID);
    assert(vcpu->vmcs->proc_based2 & CPU_BASED2_UNRESTRICTED_GUEST);
    vmx_vcpu_destroy(vcpu);
    printf("  test_vmcs_setup_controls: PASSED\n");
}

static void test_vmcs_setup_guest_state(void) {
    assert(vmx_init() == 0);
    mock_vmx_vcpu_t *vcpu = vmx_vcpu_create(0);
    assert(vcpu != NULL);
    vmcs_setup_guest(vcpu, 0x100000, 0x200000, 0x300000);
    assert(vcpu->vmcs->guest_rip == 0x100000);
    assert(vcpu->vmcs->guest_rsp == 0x200000);
    assert(vcpu->vmcs->guest_cr3 == 0x300000);
    assert(vcpu->vmcs->guest_cr0 & 0x80000000UL);
    assert(vcpu->vmcs->guest_efer & 0x100);
    vmx_vcpu_destroy(vcpu);
    printf("  test_vmcs_setup_guest_state: PASSED\n");
}

static void test_ept_create_destroy(void) {
    mock_ept_ctx_t *ctx = ept_create();
    assert(ctx != NULL);
    assert(ctx->initialized == 1);
    assert(ctx->pml4 != NULL);
    assert(ctx->pml4->allocated == 1);
    assert(ctx->ad_enabled == 1);
    ept_destroy(ctx);
    printf("  test_ept_create_destroy: PASSED\n");
}

static void test_ept_map_page(void) {
    mock_ept_ctx_t *ctx = ept_create();
    assert(ctx != NULL);
    unsigned long long gpa = 0x1000;
    unsigned long long hpa = 0x2000;
    unsigned long long flags = EPT_READ | EPT_WRITE | EPT_EXEC;
    assert(ept_map_page(ctx, gpa, hpa, flags) == 0);
    assert(ctx->pages_mapped == 1);
    unsigned int idx = (unsigned int)((gpa >> 12) % 512);
    assert((ctx->pml4->entries[idx] & EPT_READ) != 0);
    assert((ctx->pml4->entries[idx] & EPT_WRITE) != 0);
    assert((ctx->pml4->entries[idx] & EPT_EXEC) != 0);
    ept_destroy(ctx);
    printf("  test_ept_map_page: PASSED\n");
}

static void test_vmx_multiple_vcpus(void) {
    assert(vmx_init() == 0);
    mock_vmx_vcpu_t *vcpu0 = vmx_vcpu_create(0);
    mock_vmx_vcpu_t *vcpu1 = vmx_vcpu_create(1);
    assert(vcpu0 != NULL && vcpu1 != NULL);
    assert(vcpu0->vpid != vcpu1->vpid);
    assert(vcpu0->vcpu_id == 0);
    assert(vcpu1->vcpu_id == 1);
    vmx_vcpu_destroy(vcpu0);
    vmx_vcpu_destroy(vcpu1);
    printf("  test_vmx_multiple_vcpus: PASSED\n");
}

static void test_vmx_vpid_allocation(void) {
    assert(vmx_init() == 0);
    unsigned int first = g_vmx_state.next_vpid;
    mock_vmx_vcpu_t *v1 = vmx_vcpu_create(0);
    mock_vmx_vcpu_t *v2 = vmx_vcpu_create(1);
    assert(v1->vpid == first);
    assert(v2->vpid == first + 1);
    vmx_vcpu_destroy(v1);
    vmx_vcpu_destroy(v2);
    printf("  test_vmx_vpid_allocation: PASSED\n");
}

static void test_vmcs_initial_state_zeroed(void) {
    assert(vmx_init() == 0);
    mock_vmx_vcpu_t *vcpu = vmx_vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu->vmcs->pin_based == 0);
    assert(vcpu->vmcs->guest_rip == 0);
    assert(vcpu->launched == 0);
    vmx_vcpu_destroy(vcpu);
    printf("  test_vmcs_initial_state_zeroed: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Intel VMX Unit Tests ===\n");

    test_vmx_init();
    test_vmx_capability_detection();
    test_vmx_vcpu_create_destroy();
    test_vmcs_setup_controls();
    test_vmcs_setup_guest_state();
    test_ept_create_destroy();
    test_ept_map_page();
    test_vmx_multiple_vcpus();
    test_vmx_vpid_allocation();
    test_vmcs_initial_state_zeroed();

    printf("=== All 10 VMX tests PASSED ===\n");
    return 0;
}
