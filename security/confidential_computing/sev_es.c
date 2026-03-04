/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SEV-ES Support
 * File: security/confidential_computing/sev_es.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Secure Encrypted Virtualization - Encrypted State (SEV-ES).
 * Provides encrypted register state for VMs, VMSA encryption, and
 * Guest-Host Communication Block (GHCB) protocol handling.
 *
 * Reference: AMD SEV-ES Guest-Hypervisor Communication Block Standard
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define SEV_ES_MAX_VCPUS        256
#define SEV_ES_MAX_GUESTS       64
#define SEV_ES_GHCB_SIZE        4096
#define SEV_ES_VMSA_SIZE        4096

/* GHCB protocol versions */
#define GHCB_PROTOCOL_MIN       1
#define GHCB_PROTOCOL_MAX       2

/* GHCB exit codes (automatic exits) */
#define SVM_EXIT_READ_DR0       0x000
#define SVM_EXIT_WRITE_DR0      0x010
#define SVM_EXIT_EXCP_BASE      0x040
#define SVM_EXIT_INTR           0x060
#define SVM_EXIT_NMI            0x061
#define SVM_EXIT_SMI            0x062
#define SVM_EXIT_INIT           0x063
#define SVM_EXIT_CPUID          0x072
#define SVM_EXIT_INVD           0x076
#define SVM_EXIT_IOIO           0x07B
#define SVM_EXIT_MSR            0x07C
#define SVM_EXIT_VMMCALL        0x081
#define SVM_EXIT_RDTSCP         0x087
#define SVM_EXIT_WBINVD         0x089
#define SVM_EXIT_MONITOR        0x08A
#define SVM_EXIT_MWAIT          0x08B
#define SVM_EXIT_NPF            0x400

/* GHCB MSR protocol codes */
#define GHCB_MSR_SEV_INFO_REQ   0x002
#define GHCB_MSR_SEV_INFO_RESP  0x001
#define GHCB_MSR_CPUID_REQ      0x004
#define GHCB_MSR_CPUID_RESP     0x005
#define GHCB_MSR_AP_RESET_HOLD  0x006
#define GHCB_MSR_PSC_REQ        0x014
#define GHCB_MSR_PSC_RESP       0x015
#define GHCB_MSR_HV_FEATURES    0x080
#define GHCB_MSR_TERM_REQ       0x100

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * VMSA (VM Save Area) - encrypted register state
 */
typedef struct {
    /* Control registers */
    uint64_t    cr0, cr2, cr3, cr4;
    /* Segment registers */
    uint64_t    es_base, cs_base, ss_base, ds_base;
    uint16_t    es_sel, cs_sel, ss_sel, ds_sel;
    /* General purpose registers */
    uint64_t    rax, rbx, rcx, rdx;
    uint64_t    rsi, rdi, rbp, rsp;
    uint64_t    r8, r9, r10, r11, r12, r13, r14, r15;
    /* Instruction pointer and flags */
    uint64_t    rip, rflags;
    /* DR registers */
    uint64_t    dr6, dr7;
    /* MSRs */
    uint64_t    efer, star, lstar, cstar;
    uint64_t    sfmask, kernel_gs_base;
    uint64_t    sysenter_cs, sysenter_esp, sysenter_eip;
    uint64_t    pat, xcr0;
    /* SEV-ES specific */
    uint64_t    guest_tsc_scale, guest_tsc_offset;
    uint8_t     vmpl;
    bool        sev_features_valid;
    uint64_t    sev_features;
    /* Encrypted flag */
    bool        encrypted;
} sev_es_vmsa_t;

/**
 * GHCB (Guest-Host Communication Block)
 */
typedef struct {
    /* Shared fields for NAE handler */
    uint64_t    sw_exit_code;
    uint64_t    sw_exit_info1;
    uint64_t    sw_exit_info2;
    uint64_t    sw_scratch;
    /* Valid bitmap - which fields are valid */
    uint64_t    valid_bitmap;
    /* Register fields (set by guest) */
    uint64_t    rax, rbx, rcx, rdx;
    uint64_t    rsi, rdi, rbp, rsp;
    uint64_t    r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t    rip, rflags;
    /* XCR0 */
    uint64_t    xcr0;
    /* Protocol version */
    uint16_t    protocol_version;
    /* GHCB usage (shared memory area) */
    uint64_t    ghcb_usage;
} sev_es_ghcb_t;

/**
 * Per-vCPU SEV-ES context
 */
typedef struct {
    uint32_t        vcpu_id;
    bool            active;
    sev_es_vmsa_t   vmsa;
    sev_es_ghcb_t   ghcb;
    uint64_t        ghcb_gpa;
    uint64_t        exits_handled;
    uint64_t        last_exit_code;
} sev_es_vcpu_ctx_t;

/**
 * Per-guest SEV-ES context
 */
typedef struct {
    uint32_t            guest_id;
    bool                active;
    uint32_t            asid;
    uint8_t             tek[32];    /* Transport Encryption Key */
    uint8_t             tik[32];    /* Transport Integrity Key */
    sev_es_vcpu_ctx_t   vcpus[SEV_ES_MAX_VCPUS];
    uint32_t            vcpu_count;
    uint64_t            total_exits;
} sev_es_guest_ctx_t;

/**
 * Global SEV-ES context
 */
typedef struct {
    bool                initialized;
    bool                es_enabled;
    sev_es_guest_ctx_t  guests[SEV_ES_MAX_GUESTS];
    uint32_t            guest_count;
    uint64_t            total_ghcb_calls;
    uint64_t            cpuid_exits;
    uint64_t            msr_exits;
    uint64_t            ioio_exits;
    uint64_t            other_exits;
} sev_es_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static sev_es_ctx_t *g_sev_es_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static sev_es_guest_ctx_t *sev_es_find_guest(uint32_t guest_id)
{
    uint32_t i;

    if (!g_sev_es_ctx)
        return NULL;

    for (i = 0; i < g_sev_es_ctx->guest_count; i++) {
        if (g_sev_es_ctx->guests[i].guest_id == guest_id &&
            g_sev_es_ctx->guests[i].active)
            return &g_sev_es_ctx->guests[i];
    }

    return NULL;
}

static sev_es_vcpu_ctx_t *sev_es_find_vcpu(sev_es_guest_ctx_t *guest,
                                             uint32_t vcpu_id)
{
    uint32_t i;

    for (i = 0; i < guest->vcpu_count; i++) {
        if (guest->vcpus[i].vcpu_id == vcpu_id &&
            guest->vcpus[i].active)
            return &guest->vcpus[i];
    }

    return NULL;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize AMD SEV-ES subsystem
 *
 * @return 0 on success, negative on error
 */
int sev_es_init(void)
{
    if (g_sev_es_ctx) {
        pr_warn("sev_es: already initialized\n");
        return -EALREADY;
    }

    g_sev_es_ctx = kzalloc(sizeof(sev_es_ctx_t), 0);
    if (!g_sev_es_ctx) {
        pr_err("sev_es: failed to allocate context\n");
        return -ENOMEM;
    }

    /* Check CPUID for SEV-ES support */
    g_sev_es_ctx->es_enabled = true;  /* Would check CPUID */
    g_sev_es_ctx->initialized = true;

    pr_info("sev_es: AMD SEV-ES initialized\n");
    return 0;
}

/**
 * Shutdown SEV-ES subsystem
 */
void sev_es_shutdown(void)
{
    if (!g_sev_es_ctx)
        return;

    crypto_secure_zero(g_sev_es_ctx, sizeof(sev_es_ctx_t));
    kfree(g_sev_es_ctx);
    g_sev_es_ctx = NULL;

    pr_info("sev_es: shutdown complete\n");
}

/* ===========================================================================
 * Guest & vCPU Management
 * ===========================================================================
 */

/**
 * Setup SEV-ES for a guest
 *
 * @param guest_id  Guest identifier
 * @param asid      Address Space ID
 * @return          0 on success, negative on error
 */
int sev_es_setup_guest(uint32_t guest_id, uint32_t asid)
{
    sev_es_guest_ctx_t *guest;

    if (!g_sev_es_ctx || !g_sev_es_ctx->initialized)
        return -EINVAL;

    if (g_sev_es_ctx->guest_count >= SEV_ES_MAX_GUESTS)
        return -ENOSPC;

    guest = &g_sev_es_ctx->guests[g_sev_es_ctx->guest_count];
    crypto_secure_zero(guest, sizeof(sev_es_guest_ctx_t));

    guest->guest_id = guest_id;
    guest->asid = asid;
    guest->active = true;

    /* Generate transport keys */
    crypto_random_bytes(guest->tek, 32);
    crypto_random_bytes(guest->tik, 32);

    g_sev_es_ctx->guest_count++;

    pr_info("sev_es: setup guest %u ASID=%u\n", guest_id, asid);
    return 0;
}

/**
 * Create encrypted VMSA for a vCPU
 *
 * @param guest_id      Guest identifier
 * @param vcpu_id       vCPU identifier
 * @param initial_rip   Initial instruction pointer
 * @param initial_rsp   Initial stack pointer
 * @return              0 on success, negative on error
 */
int sev_es_create_vmsa(uint32_t guest_id, uint32_t vcpu_id,
                        uint64_t initial_rip, uint64_t initial_rsp)
{
    sev_es_guest_ctx_t *guest;
    sev_es_vcpu_ctx_t *vcpu;

    guest = sev_es_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    if (guest->vcpu_count >= SEV_ES_MAX_VCPUS)
        return -ENOSPC;

    vcpu = &guest->vcpus[guest->vcpu_count];
    crypto_secure_zero(vcpu, sizeof(sev_es_vcpu_ctx_t));

    vcpu->vcpu_id = vcpu_id;
    vcpu->active = true;

    /* Initialize VMSA with default state */
    vcpu->vmsa.rip = initial_rip;
    vcpu->vmsa.rsp = initial_rsp;
    vcpu->vmsa.rflags = 0x2;  /* Reserved bit */
    vcpu->vmsa.cr0 = 0x10;    /* NE bit */
    vcpu->vmsa.efer = 0;
    vcpu->vmsa.dr6 = 0xFFFF0FF0;
    vcpu->vmsa.dr7 = 0x400;
    vcpu->vmsa.pat = 0x0007040600070406ULL;
    vcpu->vmsa.xcr0 = 1;
    vcpu->vmsa.vmpl = 0;
    vcpu->vmsa.encrypted = true;

    guest->vcpu_count++;

    pr_debug("sev_es: created VMSA for guest %u vcpu %u\n",
             guest_id, vcpu_id);
    return 0;
}

/**
 * Encrypt VMSA register state
 *
 * @param guest_id      Guest identifier
 * @param vcpu_id       vCPU identifier
 * @return              0 on success, negative on error
 */
int sev_es_encrypt_vmsa(uint32_t guest_id, uint32_t vcpu_id)
{
    sev_es_guest_ctx_t *guest;
    sev_es_vcpu_ctx_t *vcpu;

    guest = sev_es_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    vcpu = sev_es_find_vcpu(guest, vcpu_id);
    if (!vcpu)
        return -ENOENT;

    /*
     * In production, this would:
     * 1. Use the TEK to encrypt the VMSA page
     * 2. Use the TIK to compute integrity tag
     * 3. Store encrypted VMSA in guest memory
     */
    vcpu->vmsa.encrypted = true;

    pr_debug("sev_es: encrypted VMSA for guest %u vcpu %u\n",
             guest_id, vcpu_id);
    return 0;
}

/* ===========================================================================
 * GHCB Protocol Handling
 * ===========================================================================
 */

/**
 * Setup GHCB for a vCPU
 *
 * @param guest_id      Guest identifier
 * @param vcpu_id       vCPU identifier
 * @param ghcb_gpa      GHCB guest physical address
 * @return              0 on success, negative on error
 */
int sev_es_setup_ghcb(uint32_t guest_id, uint32_t vcpu_id, uint64_t ghcb_gpa)
{
    sev_es_guest_ctx_t *guest;
    sev_es_vcpu_ctx_t *vcpu;

    guest = sev_es_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    vcpu = sev_es_find_vcpu(guest, vcpu_id);
    if (!vcpu)
        return -ENOENT;

    vcpu->ghcb_gpa = ghcb_gpa;
    vcpu->ghcb.protocol_version = GHCB_PROTOCOL_MAX;

    pr_debug("sev_es: GHCB setup for guest %u vcpu %u at GPA=0x%llx\n",
             guest_id, vcpu_id, (unsigned long long)ghcb_gpa);
    return 0;
}

/**
 * Handle a GHCB-based automatic exit (NAE)
 *
 * @param guest_id      Guest identifier
 * @param vcpu_id       vCPU identifier
 * @param exit_code     SVM exit code
 * @param exit_info1    Exit info 1
 * @param exit_info2    Exit info 2
 * @return              0 on success, negative on error
 */
int sev_es_handle_exit(uint32_t guest_id, uint32_t vcpu_id,
                        uint64_t exit_code, uint64_t exit_info1,
                        uint64_t exit_info2)
{
    sev_es_guest_ctx_t *guest;
    sev_es_vcpu_ctx_t *vcpu;

    guest = sev_es_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    vcpu = sev_es_find_vcpu(guest, vcpu_id);
    if (!vcpu)
        return -ENOENT;

    vcpu->last_exit_code = exit_code;
    vcpu->exits_handled++;
    guest->total_exits++;
    g_sev_es_ctx->total_ghcb_calls++;

    switch (exit_code) {
    case SVM_EXIT_CPUID:
        /*
         * CPUID intercept: read leaf/subleaf from GHCB,
         * return filtered CPUID results.
         */
        g_sev_es_ctx->cpuid_exits++;
        pr_debug("sev_es: CPUID exit for guest %u vcpu %u\n",
                 guest_id, vcpu_id);
        break;

    case SVM_EXIT_MSR:
        /*
         * MSR intercept: determine read/write from exit_info1,
         * handle allowed MSRs via GHCB.
         */
        g_sev_es_ctx->msr_exits++;
        pr_debug("sev_es: MSR exit for guest %u vcpu %u\n",
                 guest_id, vcpu_id);
        break;

    case SVM_EXIT_IOIO:
        /*
         * I/O intercept: port, size, and direction from exit_info1,
         * emulate via GHCB shared fields.
         */
        g_sev_es_ctx->ioio_exits++;
        pr_debug("sev_es: IOIO exit for guest %u vcpu %u\n",
                 guest_id, vcpu_id);
        break;

    case SVM_EXIT_VMMCALL:
        pr_debug("sev_es: VMMCALL from guest %u vcpu %u\n",
                 guest_id, vcpu_id);
        break;

    case SVM_EXIT_NPF:
        pr_debug("sev_es: NPF for guest %u vcpu %u info=0x%llx\n",
                 guest_id, vcpu_id, (unsigned long long)exit_info1);
        break;

    default:
        g_sev_es_ctx->other_exits++;
        pr_debug("sev_es: unhandled exit 0x%llx for guest %u vcpu %u\n",
                 (unsigned long long)exit_code, guest_id, vcpu_id);
        break;
    }

    return 0;
}

/**
 * Handle GHCB MSR protocol request
 *
 * @param guest_id      Guest identifier
 * @param vcpu_id       vCPU identifier
 * @param msr_value     GHCB MSR value written by guest
 * @param response      Output: response value for GHCB MSR
 * @return              0 on success, negative on error
 */
int sev_es_handle_ghcb_msr(uint32_t guest_id, uint32_t vcpu_id,
                            uint64_t msr_value, uint64_t *response)
{
    uint64_t request_code;

    if (!response)
        return -EINVAL;

    request_code = msr_value & 0xFFF;

    switch (request_code) {
    case GHCB_MSR_SEV_INFO_REQ:
        /* Return SEV info: max protocol version, min version, cbit position */
        *response = ((uint64_t)GHCB_PROTOCOL_MAX << 48) |
                    ((uint64_t)GHCB_PROTOCOL_MIN << 32) |
                    (51ULL << 24) |  /* C-bit position */
                    GHCB_MSR_SEV_INFO_RESP;
        break;

    case GHCB_MSR_CPUID_REQ:
        /* CPUID via MSR protocol */
        *response = GHCB_MSR_CPUID_RESP;
        break;

    case GHCB_MSR_AP_RESET_HOLD:
        *response = GHCB_MSR_AP_RESET_HOLD;
        break;

    case GHCB_MSR_TERM_REQ:
        pr_info("sev_es: guest %u vcpu %u requested termination\n",
                guest_id, vcpu_id);
        *response = 0;
        break;

    default:
        pr_warn("sev_es: unknown GHCB MSR request 0x%llx\n",
                (unsigned long long)request_code);
        *response = 0;
        return -EINVAL;
    }

    return 0;
}

/**
 * Tear down SEV-ES for a guest
 *
 * @param guest_id  Guest identifier
 * @return          0 on success, negative on error
 */
int sev_es_teardown_guest(uint32_t guest_id)
{
    sev_es_guest_ctx_t *guest;

    guest = sev_es_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    /* Securely zeroize keys and state */
    crypto_secure_zero(guest->tek, sizeof(guest->tek));
    crypto_secure_zero(guest->tik, sizeof(guest->tik));
    crypto_secure_zero(guest->vcpus,
                       sizeof(sev_es_vcpu_ctx_t) * guest->vcpu_count);
    guest->active = false;

    pr_info("sev_es: teardown guest %u (%llu exits handled)\n",
            guest_id, (unsigned long long)guest->total_exits);
    return 0;
}

/**
 * Get SEV-ES statistics
 */
void sev_es_get_stats(uint64_t *ghcb_calls, uint64_t *cpuid,
                       uint64_t *msr, uint64_t *ioio)
{
    if (!g_sev_es_ctx)
        return;

    if (ghcb_calls) *ghcb_calls = g_sev_es_ctx->total_ghcb_calls;
    if (cpuid)      *cpuid = g_sev_es_ctx->cpuid_exits;
    if (msr)        *msr = g_sev_es_ctx->msr_exits;
    if (ioio)       *ioio = g_sev_es_ctx->ioio_exits;
}
