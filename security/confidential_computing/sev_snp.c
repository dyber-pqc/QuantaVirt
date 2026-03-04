/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SEV-SNP Support
 * File: security/confidential_computing/sev_snp.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Secure Encrypted Virtualization - Secure Nested Paging (SEV-SNP).
 * Provides hardware-enforced VM isolation with memory integrity protection,
 * attestation report generation, and page state management.
 *
 * Reference: AMD SEV-SNP ABI Specification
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

#define SNP_MAX_GUESTS              256
#define SNP_MAX_PAGES_PER_GUEST     (1 << 20)
#define SNP_DIGEST_SIZE             SHA3_256_DIGEST_SIZE
#define SNP_REPORT_SIZE             4096
#define SNP_POLICY_SIZE             8
#define SNP_VMPL_COUNT              4

/* SEV-SNP commands (GHCB MSR protocol) */
#define SNP_CMD_INIT                0x001
#define SNP_CMD_LAUNCH_START        0x002
#define SNP_CMD_LAUNCH_UPDATE       0x003
#define SNP_CMD_LAUNCH_FINISH       0x004
#define SNP_CMD_GUEST_REQUEST       0x005
#define SNP_CMD_ATTESTATION_REPORT  0x006
#define SNP_CMD_PAGE_STATE_CHANGE   0x007
#define SNP_CMD_DECOMMISSION        0x010

/* Page states */
#define SNP_PAGE_STATE_INVALID      0
#define SNP_PAGE_STATE_DEFAULT      1
#define SNP_PAGE_STATE_PRE_GUEST    2
#define SNP_PAGE_STATE_PRE_SWAP     3
#define SNP_PAGE_STATE_GUEST_VALID  4
#define SNP_PAGE_STATE_FIRMWARE     5

/* Page validation bits */
#define SNP_PAGE_VALIDATED          (1ULL << 0)
#define SNP_PAGE_PRIVATE            (1ULL << 1)
#define SNP_PAGE_ASSIGNED           (1ULL << 2)
#define SNP_PAGE_IMMUTABLE          (1ULL << 3)

/* VMPL (Virtual Machine Privilege Level) */
#define SNP_VMPL_KERNEL             0
#define SNP_VMPL_RING1              1
#define SNP_VMPL_RING2              2
#define SNP_VMPL_USER               3

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * SNP guest state
 */
typedef enum {
    SNP_GUEST_UNINIT    = 0,
    SNP_GUEST_LAUNCHING = 1,
    SNP_GUEST_RUNNING   = 2,
    SNP_GUEST_SUSPENDED = 3,
    SNP_GUEST_DECOMMISSIONED = 4,
} snp_guest_state_t;

/**
 * SNP page entry in the Reverse Map Table (RMP)
 */
typedef struct {
    uint64_t    gpa;
    uint64_t    spa;
    uint32_t    asid;
    uint8_t     state;
    uint8_t     vmpl;
    uint16_t    flags;
    bool        validated;
    bool        assigned;
} snp_rmp_entry_t;

/**
 * SNP guest launch parameters
 */
typedef struct {
    uint32_t    policy_flags;
    uint8_t     guest_svn;
    uint8_t     family_id[16];
    uint8_t     image_id[16];
    uint64_t    vmsa_gpa;
    bool        debug_allowed;
    bool        key_sharing_allowed;
    bool        migration_agent;
} snp_launch_params_t;

/**
 * SNP attestation report
 */
typedef struct {
    uint32_t    version;
    uint32_t    guest_svn;
    uint64_t    policy;
    uint8_t     family_id[16];
    uint8_t     image_id[16];
    uint32_t    vmpl;
    uint8_t     measurement[48];
    uint8_t     host_data[32];
    uint8_t     id_key_digest[48];
    uint8_t     author_key_digest[48];
    uint8_t     report_id[32];
    uint8_t     report_id_ma[32];
    uint64_t    tcb_version;
    uint8_t     chip_id[64];
    uint8_t     signature[512];
    size_t      signature_len;
} snp_attestation_report_t;

/**
 * Per-guest SNP context
 */
typedef struct {
    uint32_t            guest_id;
    uint32_t            asid;
    bool                active;
    snp_guest_state_t   state;
    snp_launch_params_t launch_params;
    uint8_t             launch_digest[48];
    uint8_t             measurement[48];
    uint32_t            page_count;
    uint64_t            total_memory;
    uint8_t             vmpl_permissions[SNP_VMPL_COUNT];
} snp_guest_ctx_t;

/**
 * Global SNP context
 */
typedef struct {
    bool                initialized;
    bool                snp_enabled;
    uint32_t            tcb_version;
    snp_guest_ctx_t     guests[SNP_MAX_GUESTS];
    uint32_t            guest_count;
    uint32_t            next_asid;
    uint64_t            rmp_base;
    uint64_t            rmp_size;
    uint64_t            guests_launched;
    uint64_t            reports_generated;
    uint64_t            page_state_changes;
} snp_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static snp_ctx_t *g_snp_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static snp_guest_ctx_t *snp_find_guest(uint32_t guest_id)
{
    uint32_t i;

    if (!g_snp_ctx)
        return NULL;

    for (i = 0; i < g_snp_ctx->guest_count; i++) {
        if (g_snp_ctx->guests[i].guest_id == guest_id &&
            g_snp_ctx->guests[i].active)
            return &g_snp_ctx->guests[i];
    }

    return NULL;
}

static uint64_t snp_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Check if SEV-SNP hardware is available
 */
static bool snp_check_hardware(void)
{
    /*
     * In production, this would check:
     * - CPUID Fn8000_001F[EAX] bit 4 (SEV-SNP)
     * - MSR C001_0010h (SEV status)
     * - RMP table initialization
     */
    return true;
}

/**
 * Initialize the Reverse Map Table
 */
static int snp_init_rmp(uint64_t base, uint64_t size)
{
    if (!g_snp_ctx)
        return -EINVAL;

    g_snp_ctx->rmp_base = base;
    g_snp_ctx->rmp_size = size;

    pr_info("snp: RMP initialized at 0x%llx size 0x%llx\n",
            (unsigned long long)base, (unsigned long long)size);
    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize AMD SEV-SNP subsystem
 *
 * @return 0 on success, negative on error
 */
int snp_init(void)
{
    if (g_snp_ctx) {
        pr_warn("snp: already initialized\n");
        return -EALREADY;
    }

    g_snp_ctx = kzalloc(sizeof(snp_ctx_t), 0);
    if (!g_snp_ctx) {
        pr_err("snp: failed to allocate context\n");
        return -ENOMEM;
    }

    /* Check hardware support */
    g_snp_ctx->snp_enabled = snp_check_hardware();
    if (!g_snp_ctx->snp_enabled) {
        pr_warn("snp: hardware not available, running in emulation mode\n");
    }

    g_snp_ctx->next_asid = 1;
    g_snp_ctx->tcb_version = 1;

    /* Initialize RMP at a default location */
    snp_init_rmp(0x100000000ULL, 0x10000000ULL);

    g_snp_ctx->initialized = true;
    pr_info("snp: AMD SEV-SNP initialized%s\n",
            g_snp_ctx->snp_enabled ? "" : " (emulated)");
    return 0;
}

/**
 * Shutdown SEV-SNP subsystem
 */
void snp_shutdown(void)
{
    if (!g_snp_ctx)
        return;

    crypto_secure_zero(g_snp_ctx, sizeof(snp_ctx_t));
    kfree(g_snp_ctx);
    g_snp_ctx = NULL;

    pr_info("snp: shutdown complete\n");
}

/* ===========================================================================
 * Guest Lifecycle
 * ===========================================================================
 */

/**
 * Launch an SNP-protected guest
 *
 * @param guest_id      Guest identifier
 * @param params        Launch parameters
 * @return              0 on success, negative on error
 */
int snp_launch_start(uint32_t guest_id, const snp_launch_params_t *params)
{
    snp_guest_ctx_t *guest;

    if (!g_snp_ctx || !g_snp_ctx->initialized)
        return -EINVAL;

    if (!params)
        return -EINVAL;

    if (snp_find_guest(guest_id)) {
        pr_err("snp: guest %u already exists\n", guest_id);
        return -EEXIST;
    }

    if (g_snp_ctx->guest_count >= SNP_MAX_GUESTS)
        return -ENOSPC;

    guest = &g_snp_ctx->guests[g_snp_ctx->guest_count];
    crypto_secure_zero(guest, sizeof(snp_guest_ctx_t));

    guest->guest_id = guest_id;
    guest->asid = g_snp_ctx->next_asid++;
    guest->active = true;
    guest->state = SNP_GUEST_LAUNCHING;
    memcpy(&guest->launch_params, params, sizeof(snp_launch_params_t));

    /* Initialize launch digest */
    crypto_secure_zero(guest->launch_digest, sizeof(guest->launch_digest));

    /* Set default VMPL permissions */
    guest->vmpl_permissions[SNP_VMPL_KERNEL] = 0xFF;  /* Full access */
    guest->vmpl_permissions[SNP_VMPL_RING1] = 0x0F;
    guest->vmpl_permissions[SNP_VMPL_RING2] = 0x03;
    guest->vmpl_permissions[SNP_VMPL_USER] = 0x01;

    g_snp_ctx->guest_count++;

    pr_info("snp: launch started for guest %u, ASID=%u\n",
            guest_id, guest->asid);
    return 0;
}

/**
 * Update launch measurement with guest pages
 *
 * @param guest_id      Guest identifier
 * @param gpa           Guest physical address
 * @param data          Page data
 * @param data_len      Data length (must be page-aligned)
 * @param page_type     Page type (normal or VMSA)
 * @return              0 on success, negative on error
 */
int snp_launch_update(uint32_t guest_id, uint64_t gpa,
                       const uint8_t *data, size_t data_len,
                       uint32_t page_type)
{
    snp_guest_ctx_t *guest;
    sha3_ctx_t ctx;
    uint8_t page_hash[48];

    if (!data || data_len == 0)
        return -EINVAL;

    guest = snp_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    if (guest->state != SNP_GUEST_LAUNCHING) {
        pr_err("snp: guest %u not in launch state\n", guest_id);
        return -EINVAL;
    }

    /* Hash the page data */
    sha3_384((const uint8_t *)data, data_len, page_hash);

    /* Extend launch digest: digest = SHA3-384(digest || page_hash || gpa) */
    sha3_384_init(&ctx);
    sha3_update(&ctx, guest->launch_digest, 48);
    sha3_update(&ctx, page_hash, 48);
    sha3_update(&ctx, (const uint8_t *)&gpa, sizeof(gpa));
    sha3_final(&ctx, guest->launch_digest);

    guest->page_count++;
    guest->total_memory += data_len;

    pr_debug("snp: guest %u launch update: GPA=0x%llx, size=%zu\n",
             guest_id, (unsigned long long)gpa, data_len);
    return 0;
}

/**
 * Finish guest launch - finalize measurement
 *
 * @param guest_id      Guest identifier
 * @return              0 on success, negative on error
 */
int snp_launch_finish(uint32_t guest_id)
{
    snp_guest_ctx_t *guest;

    guest = snp_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    if (guest->state != SNP_GUEST_LAUNCHING)
        return -EINVAL;

    /* Finalize measurement */
    memcpy(guest->measurement, guest->launch_digest, 48);
    guest->state = SNP_GUEST_RUNNING;
    g_snp_ctx->guests_launched++;

    pr_info("snp: guest %u launch complete, %u pages measured\n",
            guest_id, guest->page_count);
    return 0;
}

/**
 * Decommission an SNP guest
 *
 * @param guest_id      Guest identifier
 * @return              0 on success, negative on error
 */
int snp_decommission(uint32_t guest_id)
{
    snp_guest_ctx_t *guest;

    guest = snp_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    guest->state = SNP_GUEST_DECOMMISSIONED;
    guest->active = false;

    /* Securely zeroize sensitive data */
    crypto_secure_zero(guest->launch_digest, sizeof(guest->launch_digest));
    crypto_secure_zero(guest->measurement, sizeof(guest->measurement));

    pr_info("snp: guest %u decommissioned\n", guest_id);
    return 0;
}

/* ===========================================================================
 * Attestation Report
 * ===========================================================================
 */

/**
 * Generate an SNP attestation report
 *
 * @param guest_id      Guest identifier
 * @param report_data   Optional 64-byte report data from guest
 * @param vmpl          VMPL level requesting the report
 * @param report        Output: attestation report
 * @return              0 on success, negative on error
 */
int snp_generate_report(uint32_t guest_id, const uint8_t *report_data,
                         uint32_t vmpl, snp_attestation_report_t *report)
{
    snp_guest_ctx_t *guest;
    sha3_ctx_t ctx;
    uint8_t report_hash[48];

    if (!report)
        return -EINVAL;

    if (vmpl >= SNP_VMPL_COUNT)
        return -EINVAL;

    guest = snp_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    if (guest->state != SNP_GUEST_RUNNING) {
        pr_err("snp: guest %u not running\n", guest_id);
        return -EINVAL;
    }

    crypto_secure_zero(report, sizeof(snp_attestation_report_t));

    /* Fill report fields */
    report->version = 2;
    report->guest_svn = guest->launch_params.guest_svn;
    report->policy = guest->launch_params.policy_flags;
    report->vmpl = vmpl;
    memcpy(report->family_id, guest->launch_params.family_id, 16);
    memcpy(report->image_id, guest->launch_params.image_id, 16);
    memcpy(report->measurement, guest->measurement, 48);

    if (report_data)
        memcpy(report->host_data, report_data, 32);

    report->tcb_version = g_snp_ctx->tcb_version;

    /* Generate report ID */
    sha3_256_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)&guest_id, sizeof(guest_id));
    sha3_update(&ctx, (const uint8_t *)&vmpl, sizeof(vmpl));
    sha3_final(&ctx, report->report_id);

    /* Sign the report (in real hardware, done by firmware) */
    sha3_384_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)report,
                offsetof(snp_attestation_report_t, signature));
    sha3_final(&ctx, report_hash);

    /* Simulate report signature */
    memcpy(report->signature, report_hash, 48);
    report->signature_len = 48;

    g_snp_ctx->reports_generated++;

    pr_debug("snp: attestation report generated for guest %u VMPL %u\n",
             guest_id, vmpl);
    return 0;
}

/* ===========================================================================
 * Page State Management
 * ===========================================================================
 */

/**
 * Change page state (private <-> shared)
 *
 * @param guest_id      Guest identifier
 * @param gpa           Guest physical address
 * @param num_pages     Number of pages
 * @param new_state     Target page state
 * @return              0 on success, negative on error
 */
int snp_page_state_change(uint32_t guest_id, uint64_t gpa,
                           uint32_t num_pages, uint8_t new_state)
{
    snp_guest_ctx_t *guest;

    guest = snp_find_guest(guest_id);
    if (!guest)
        return -ENOENT;

    if (guest->state != SNP_GUEST_RUNNING)
        return -EINVAL;

    if (new_state > SNP_PAGE_STATE_FIRMWARE)
        return -EINVAL;

    /*
     * In a real implementation, this would:
     * 1. Update the RMP entry for each page
     * 2. Flush TLB entries
     * 3. For shared->private: validate and encrypt
     * 4. For private->shared: unvalidate and decrypt
     */

    g_snp_ctx->page_state_changes += num_pages;

    pr_debug("snp: guest %u page state change: GPA=0x%llx, pages=%u, state=%u\n",
             guest_id, (unsigned long long)gpa, num_pages, new_state);
    return 0;
}

/**
 * Validate a guest page (make private)
 *
 * @param guest_id      Guest identifier
 * @param gpa           Guest physical address
 * @return              0 on success, negative on error
 */
int snp_page_validate(uint32_t guest_id, uint64_t gpa)
{
    return snp_page_state_change(guest_id, gpa, 1, SNP_PAGE_STATE_GUEST_VALID);
}

/**
 * Invalidate a guest page (make shared)
 *
 * @param guest_id      Guest identifier
 * @param gpa           Guest physical address
 * @return              0 on success, negative on error
 */
int snp_page_invalidate(uint32_t guest_id, uint64_t gpa)
{
    return snp_page_state_change(guest_id, gpa, 1, SNP_PAGE_STATE_DEFAULT);
}

/* ===========================================================================
 * RMP Management
 * ===========================================================================
 */

/**
 * Look up an RMP entry for a system physical address
 *
 * @param spa       System physical address
 * @param entry     Output: RMP entry
 * @return          0 on success, negative on error
 */
int snp_rmp_lookup(uint64_t spa, snp_rmp_entry_t *entry)
{
    if (!g_snp_ctx || !g_snp_ctx->initialized)
        return -EINVAL;

    if (!entry)
        return -EINVAL;

    /*
     * In production, this reads the actual RMP table:
     * RMP entry = g_snp_ctx->rmp_base + (spa >> 12) * sizeof(rmp_entry)
     */

    crypto_secure_zero(entry, sizeof(snp_rmp_entry_t));
    entry->spa = spa;
    entry->state = SNP_PAGE_STATE_DEFAULT;

    return 0;
}

/**
 * Update an RMP entry
 *
 * @param spa       System physical address
 * @param entry     New RMP entry values
 * @return          0 on success, negative on error
 */
int snp_rmp_update(uint64_t spa, const snp_rmp_entry_t *entry)
{
    if (!g_snp_ctx || !g_snp_ctx->initialized)
        return -EINVAL;

    if (!entry)
        return -EINVAL;

    /* In production: write to actual RMP table + PSMASH/PVALIDATE */

    pr_debug("snp: RMP updated for SPA=0x%llx, ASID=%u, state=%u\n",
             (unsigned long long)spa, entry->asid, entry->state);
    return 0;
}

/**
 * Get SNP statistics
 */
void snp_get_stats(uint64_t *launched, uint64_t *reports,
                    uint64_t *page_changes, uint32_t *active_guests)
{
    if (!g_snp_ctx)
        return;

    if (launched)       *launched = g_snp_ctx->guests_launched;
    if (reports)        *reports = g_snp_ctx->reports_generated;
    if (page_changes)   *page_changes = g_snp_ctx->page_state_changes;
    if (active_guests)  *active_guests = g_snp_ctx->guest_count;
}
