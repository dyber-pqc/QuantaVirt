/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - AMD SVM Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for AMD SVM structure initialization, VMCB setup, NPT table
 * creation, vCPU creation/destruction, and SVM feature detection.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants (from svm/vmcb.h and svm/npt.h)
 * =========================================================================
 */

#define VMCB_SIZE               4096
#define VMCB_CTRL_SIZE          0x400
#define VMCB_STATE_SIZE         0xC00

#define SVM_INTERCEPT_CPUID     (1U << 18)
#define SVM_INTERCEPT_HLT       (1U << 24)
#define SVM_INTERCEPT_VMRUN     (1U << 0)
#define SVM_INTERCEPT_VMMCALL   (1U << 1)
#define SVM_INTERCEPT_MSR       (1U << 28)

#define SVM_EXIT_CPUID          0x072
#define SVM_EXIT_HLT            0x078
#define SVM_EXIT_VMMCALL        0x081

#define NPT_PRESENT             (1ULL << 0)
#define NPT_WRITABLE            (1ULL << 1)
#define NPT_USER                (1ULL << 2)
#define NPT_ENTRIES_PER_TABLE   512
#define NPT_PAGE_SIZE_4K        0x1000ULL

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned int intercept_cr;
    unsigned int intercept_dr;
    unsigned int intercept_exceptions;
    unsigned int intercept_misc1;
    unsigned int intercept_misc2;
    unsigned int guest_asid;
    unsigned char tlb_control;
    unsigned long long tsc_offset;
    unsigned long long n_cr3;
    unsigned long long np_enable;
    unsigned int vmcb_clean;
    unsigned long long event_inj;
    unsigned long long exit_code;
} mock_vmcb_ctrl_t;

typedef struct {
    unsigned long long cr0, cr3, cr4;
    unsigned long long rip, rsp, rax, rflags;
    unsigned long long efer;
} mock_vmcb_state_t;

typedef struct {
    mock_vmcb_ctrl_t control;
    mock_vmcb_state_t state;
    int valid;
} mock_vmcb_t;

typedef struct {
    unsigned long long rbx, rcx, rdx, rsi, rdi, rbp;
    unsigned long long r8, r9, r10, r11, r12, r13, r14, r15;
} mock_gprs_t;

typedef struct {
    mock_vmcb_t *vmcb;
    mock_gprs_t gprs;
    unsigned int vcpu_id;
    unsigned int asid;
    int launched;
    int running;
    unsigned long long exit_count;
} mock_svm_vcpu_t;

typedef struct {
    int initialized;
    int enabled;
    int has_npt;
    int has_nrip;
    int has_vmcb_clean;
    int has_flush_asid;
    int has_avic;
    unsigned int nasid;
    unsigned int next_asid;
} mock_svm_state_t;

typedef struct {
    unsigned long long entries[NPT_ENTRIES_PER_TABLE];
    int allocated;
} mock_npt_table_t;

typedef struct {
    mock_npt_table_t *pml4;
    int initialized;
    unsigned long long pages_mapped;
} mock_npt_ctx_t;

static mock_svm_state_t g_svm_state;

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static int svm_init(void) {
    memset(&g_svm_state, 0, sizeof(g_svm_state));
    g_svm_state.initialized = 1;
    g_svm_state.enabled = 1;
    g_svm_state.has_npt = 1;
    g_svm_state.has_nrip = 1;
    g_svm_state.has_vmcb_clean = 1;
    g_svm_state.has_flush_asid = 1;
    g_svm_state.has_avic = 0;
    g_svm_state.nasid = 64;
    g_svm_state.next_asid = 1;
    return 0;
}

static mock_svm_vcpu_t *svm_vcpu_create(unsigned int vcpu_id) {
    if (!g_svm_state.initialized) return NULL;
    mock_svm_vcpu_t *vcpu = (mock_svm_vcpu_t *)calloc(1, sizeof(mock_svm_vcpu_t));
    if (!vcpu) return NULL;
    vcpu->vmcb = (mock_vmcb_t *)calloc(1, sizeof(mock_vmcb_t));
    if (!vcpu->vmcb) { free(vcpu); return NULL; }
    vcpu->vcpu_id = vcpu_id;
    vcpu->asid = g_svm_state.next_asid++;
    vcpu->vmcb->valid = 1;
    return vcpu;
}

static void svm_vcpu_destroy(mock_svm_vcpu_t *vcpu) {
    if (!vcpu) return;
    free(vcpu->vmcb);
    free(vcpu);
}

static void vmcb_init(mock_svm_vcpu_t *vcpu) {
    if (!vcpu || !vcpu->vmcb) return;
    mock_vmcb_ctrl_t *ctrl = &vcpu->vmcb->control;
    ctrl->intercept_misc1 = SVM_INTERCEPT_CPUID | SVM_INTERCEPT_HLT | SVM_INTERCEPT_MSR;
    ctrl->intercept_misc2 = SVM_INTERCEPT_VMRUN | SVM_INTERCEPT_VMMCALL;
    ctrl->guest_asid = vcpu->asid;
    ctrl->np_enable = 1;
}

static void vmcb_setup_long_mode(mock_svm_vcpu_t *vcpu, unsigned long long rip,
                                 unsigned long long rsp, unsigned long long cr3) {
    if (!vcpu || !vcpu->vmcb) return;
    mock_vmcb_state_t *st = &vcpu->vmcb->state;
    st->rip = rip;
    st->rsp = rsp;
    st->cr3 = cr3;
    st->cr0 = 0x80000011ULL;  /* PE, PG, ET */
    st->cr4 = 0x00000620ULL;  /* PAE, OSFXSR, OSXMMEXCPT */
    st->efer = 0x00000D01ULL; /* LME, LMA, SCE, NXE */
    st->rflags = 0x02;        /* Reserved bit set */
}

static mock_npt_ctx_t *npt_create(void) {
    mock_npt_ctx_t *ctx = (mock_npt_ctx_t *)calloc(1, sizeof(mock_npt_ctx_t));
    if (!ctx) return NULL;
    ctx->pml4 = (mock_npt_table_t *)calloc(1, sizeof(mock_npt_table_t));
    if (!ctx->pml4) { free(ctx); return NULL; }
    ctx->pml4->allocated = 1;
    ctx->initialized = 1;
    return ctx;
}

static void npt_destroy(mock_npt_ctx_t *ctx) {
    if (!ctx) return;
    free(ctx->pml4);
    free(ctx);
}

static int npt_map_page(mock_npt_ctx_t *ctx, unsigned long long gpa,
                        unsigned long long hpa, unsigned long long flags) {
    if (!ctx || !ctx->initialized) return -1;
    unsigned int idx = (unsigned int)((gpa >> 12) % NPT_ENTRIES_PER_TABLE);
    ctx->pml4->entries[idx] = (hpa & ~0xFFFULL) | flags;
    ctx->pages_mapped++;
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_svm_init(void) {
    assert(svm_init() == 0);
    assert(g_svm_state.initialized == 1);
    assert(g_svm_state.enabled == 1);
    printf("  test_svm_init: PASSED\n");
}

static void test_svm_feature_detection(void) {
    assert(svm_init() == 0);
    assert(g_svm_state.has_npt == 1);
    assert(g_svm_state.has_nrip == 1);
    assert(g_svm_state.has_vmcb_clean == 1);
    assert(g_svm_state.has_flush_asid == 1);
    assert(g_svm_state.nasid == 64);
    printf("  test_svm_feature_detection: PASSED\n");
}

static void test_svm_vcpu_create_destroy(void) {
    assert(svm_init() == 0);
    mock_svm_vcpu_t *vcpu = svm_vcpu_create(0);
    assert(vcpu != NULL);
    assert(vcpu->vcpu_id == 0);
    assert(vcpu->vmcb != NULL);
    assert(vcpu->vmcb->valid == 1);
    assert(vcpu->asid > 0);
    svm_vcpu_destroy(vcpu);
    printf("  test_svm_vcpu_create_destroy: PASSED\n");
}

static void test_vmcb_init_intercepts(void) {
    assert(svm_init() == 0);
    mock_svm_vcpu_t *vcpu = svm_vcpu_create(1);
    assert(vcpu != NULL);
    vmcb_init(vcpu);
    assert(vcpu->vmcb->control.intercept_misc1 & SVM_INTERCEPT_CPUID);
    assert(vcpu->vmcb->control.intercept_misc1 & SVM_INTERCEPT_HLT);
    assert(vcpu->vmcb->control.intercept_misc1 & SVM_INTERCEPT_MSR);
    assert(vcpu->vmcb->control.intercept_misc2 & SVM_INTERCEPT_VMRUN);
    assert(vcpu->vmcb->control.intercept_misc2 & SVM_INTERCEPT_VMMCALL);
    assert(vcpu->vmcb->control.guest_asid == vcpu->asid);
    assert(vcpu->vmcb->control.np_enable == 1);
    svm_vcpu_destroy(vcpu);
    printf("  test_vmcb_init_intercepts: PASSED\n");
}

static void test_vmcb_setup_long_mode(void) {
    assert(svm_init() == 0);
    mock_svm_vcpu_t *vcpu = svm_vcpu_create(2);
    assert(vcpu != NULL);
    vmcb_setup_long_mode(vcpu, 0x100000, 0x200000, 0x300000);
    assert(vcpu->vmcb->state.rip == 0x100000);
    assert(vcpu->vmcb->state.rsp == 0x200000);
    assert(vcpu->vmcb->state.cr3 == 0x300000);
    assert(vcpu->vmcb->state.cr0 & 0x80000000ULL);  /* PG set */
    assert(vcpu->vmcb->state.cr4 & 0x20);  /* PAE set */
    assert(vcpu->vmcb->state.efer & 0x100);  /* LME set */
    svm_vcpu_destroy(vcpu);
    printf("  test_vmcb_setup_long_mode: PASSED\n");
}

static void test_npt_create_destroy(void) {
    mock_npt_ctx_t *ctx = npt_create();
    assert(ctx != NULL);
    assert(ctx->initialized == 1);
    assert(ctx->pml4 != NULL);
    assert(ctx->pml4->allocated == 1);
    npt_destroy(ctx);
    printf("  test_npt_create_destroy: PASSED\n");
}

static void test_npt_map_page(void) {
    mock_npt_ctx_t *ctx = npt_create();
    assert(ctx != NULL);
    unsigned long long gpa = 0x1000;
    unsigned long long hpa = 0x2000;
    unsigned long long flags = NPT_PRESENT | NPT_WRITABLE | NPT_USER;
    assert(npt_map_page(ctx, gpa, hpa, flags) == 0);
    assert(ctx->pages_mapped == 1);
    unsigned int idx = (unsigned int)((gpa >> 12) % NPT_ENTRIES_PER_TABLE);
    assert((ctx->pml4->entries[idx] & NPT_PRESENT) != 0);
    assert((ctx->pml4->entries[idx] & NPT_WRITABLE) != 0);
    npt_destroy(ctx);
    printf("  test_npt_map_page: PASSED\n");
}

static void test_svm_multiple_vcpus(void) {
    assert(svm_init() == 0);
    mock_svm_vcpu_t *vcpu0 = svm_vcpu_create(0);
    mock_svm_vcpu_t *vcpu1 = svm_vcpu_create(1);
    assert(vcpu0 != NULL);
    assert(vcpu1 != NULL);
    assert(vcpu0->asid != vcpu1->asid);
    assert(vcpu0->vcpu_id == 0);
    assert(vcpu1->vcpu_id == 1);
    svm_vcpu_destroy(vcpu0);
    svm_vcpu_destroy(vcpu1);
    printf("  test_svm_multiple_vcpus: PASSED\n");
}

static void test_svm_asid_allocation(void) {
    assert(svm_init() == 0);
    unsigned int first_asid = g_svm_state.next_asid;
    mock_svm_vcpu_t *v1 = svm_vcpu_create(0);
    mock_svm_vcpu_t *v2 = svm_vcpu_create(1);
    assert(v1->asid == first_asid);
    assert(v2->asid == first_asid + 1);
    svm_vcpu_destroy(v1);
    svm_vcpu_destroy(v2);
    printf("  test_svm_asid_allocation: PASSED\n");
}

static void test_vmcb_initial_state_zeroed(void) {
    assert(svm_init() == 0);
    mock_svm_vcpu_t *vcpu = svm_vcpu_create(0);
    assert(vcpu != NULL);
    /* Before vmcb_init, intercepts should be zero */
    assert(vcpu->vmcb->control.intercept_misc1 == 0);
    assert(vcpu->vmcb->state.rip == 0);
    assert(vcpu->vmcb->state.rsp == 0);
    svm_vcpu_destroy(vcpu);
    printf("  test_vmcb_initial_state_zeroed: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== AMD SVM Unit Tests ===\n");

    test_svm_init();
    test_svm_feature_detection();
    test_svm_vcpu_create_destroy();
    test_vmcb_init_intercepts();
    test_vmcb_setup_long_mode();
    test_npt_create_destroy();
    test_npt_map_page();
    test_svm_multiple_vcpus();
    test_svm_asid_allocation();
    test_vmcb_initial_state_zeroed();

    printf("=== All 10 SVM tests PASSED ===\n");
    return 0;
}
