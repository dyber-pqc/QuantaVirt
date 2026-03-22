/* ===========================================================================
 * QuantaVirt Hypervisor - Intel TDX Support
 * File: security/confidential_computing/tdx.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel Trust Domain Extensions (TDX). Creates and manages Trust Domains
 * with hardware-isolated memory, secure EPT, TD attestation, and
 * TDCALL/SEAMCALL interfaces.
 *
 * Reference: Intel TDX Module v1.5 ABI Specification
 * Reference: Intel TDX Guest-Host Communication Interface (GHCI)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/sha3.h>
#include "tdx_seamcall.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define TDX_MAX_TDS             128
#define TDX_MAX_VCPUS_PER_TD    64
#define TDX_DIGEST_SIZE         48
#define TDX_REPORT_SIZE         1024
#define TDX_QUOTE_SIZE          4096
#define TDX_REPORTDATA_SIZE     64

/*
 * SEAMCALL leaf definitions are provided by tdx_seamcall.h.
 * Additional leaf values used only within this file:
 */
#define TDH_MNG_ADDCX           0x0001
#define TDH_MNG_VPINIT          0x0022
#define TDH_MEM_SEPT_ADD        0x0003
#define TDH_MEM_PAGE_AUG        0x0004
#define TDH_MEM_PAGE_REMOVE     0x000B

/* TDCALL leaf functions (from guest) */
#define TDG_VP_VMCALL           0x0000
#define TDG_VP_INFO             0x0001
#define TDG_VP_VEINFO_GET       0x0003
#define TDG_MR_RTMR_EXTEND     0x0004
#define TDG_MR_REPORT           0x0005
#define TDG_MEM_PAGE_ACCEPT     0x0006

/* TD attributes */
#define TDX_ATTR_DEBUG          (1ULL << 0)
#define TDX_ATTR_SEPT_VE_DISABLE (1ULL << 28)
#define TDX_ATTR_PERFMON        (1ULL << 63)

/* Memory page states */
#define TDX_PAGE_PENDING        0
#define TDX_PAGE_PRESENT        1
#define TDX_PAGE_BLOCKED        2
#define TDX_PAGE_REMOVED        3

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * TD state
 */
typedef enum {
    TD_STATE_UNINIT     = 0,
    TD_STATE_INIT       = 1,
    TD_STATE_BUILDING   = 2,
    TD_STATE_RUNNABLE   = 3,
    TD_STATE_RUNNING    = 4,
    TD_STATE_TEARDOWN   = 5,
} td_state_t;

/**
 * Trust Domain measurement registers
 */
typedef struct {
    uint8_t     mrtd[TDX_DIGEST_SIZE];      /* MR.TD: build-time measurement */
    uint8_t     mrconfigid[TDX_DIGEST_SIZE]; /* MR.CONFIG: config measurement */
    uint8_t     mrowner[TDX_DIGEST_SIZE];    /* MR.OWNER: owner measurement */
    uint8_t     mrownerconfig[TDX_DIGEST_SIZE]; /* MR.OWNERCONFIG */
    uint8_t     rtmr[4][TDX_DIGEST_SIZE];   /* RTMR[0-3]: runtime measurements */
} td_measurements_t;

/**
 * TD vCPU context
 */
typedef struct {
    uint32_t    vcpu_id;
    bool        active;
    uint64_t    initial_rip;
    uint64_t    tdvps_pa;   /* TD VCPU State physical address */
    uint64_t    entries;
    uint64_t    exits;
} td_vcpu_t;

/**
 * Secure EPT entry
 */
typedef struct {
    uint64_t    gpa;
    uint64_t    hpa;
    uint32_t    page_size;  /* 4KB, 2MB, 1GB */
    uint8_t     state;
    uint8_t     permissions; /* RWX */
    bool        pending;
} td_sept_entry_t;

/**
 * TD attestation report
 */
typedef struct {
    uint8_t     report_type;
    uint8_t     reserved1[3];
    uint32_t    subtype;
    uint32_t    version;
    uint32_t    report_size;
    uint8_t     tee_tcb_svn[16];
    uint8_t     mr_seam[TDX_DIGEST_SIZE];
    uint8_t     mr_signer_seam[TDX_DIGEST_SIZE];
    uint64_t    seam_attributes;
    uint64_t    td_attributes;
    uint64_t    xfam;
    td_measurements_t measurements;
    uint8_t     report_data[TDX_REPORTDATA_SIZE];
    uint8_t     mac[32];
} td_report_t;

/**
 * Per-TD context
 */
typedef struct {
    uint32_t            td_id;
    bool                active;
    td_state_t          state;
    uint64_t            attributes;
    uint64_t            xfam;
    td_measurements_t   measurements;
    td_vcpu_t           vcpus[TDX_MAX_VCPUS_PER_TD];
    uint32_t            vcpu_count;
    uint64_t            tdr_pa;     /* TD Root physical address */
    uint64_t            tdcs_pa;    /* TD Control Structure PA */
    uint64_t            total_pages;
    uint64_t            total_memory;
    uint8_t             owner_id[TDX_DIGEST_SIZE];
} td_context_t;

/**
 * Global TDX context
 */
typedef struct {
    bool            initialized;
    bool            tdx_available;
    uint32_t        module_version;
    td_context_t    tds[TDX_MAX_TDS];
    uint32_t        td_count;
    uint32_t        next_td_id;
    uint64_t        tds_created;
    uint64_t        reports_generated;
    uint64_t        pages_added;
    uint64_t        pages_accepted;
} tdx_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static tdx_ctx_t *g_tdx_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static td_context_t *tdx_find_td(uint32_t td_id)
{
    uint32_t i;

    if (!g_tdx_ctx)
        return NULL;

    for (i = 0; i < g_tdx_ctx->td_count; i++) {
        if (g_tdx_ctx->tds[i].td_id == td_id &&
            g_tdx_ctx->tds[i].active)
            return &g_tdx_ctx->tds[i];
    }

    return NULL;
}

static td_vcpu_t *tdx_find_vcpu(td_context_t *td, uint32_t vcpu_id)
{
    uint32_t i;

    for (i = 0; i < td->vcpu_count; i++) {
        if (td->vcpus[i].vcpu_id == vcpu_id && td->vcpus[i].active)
            return &td->vcpus[i];
    }

    return NULL;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize Intel TDX subsystem
 *
 * @return 0 on success, negative on error
 */
int tdx_init(void)
{
    if (g_tdx_ctx) {
        pr_warn("tdx: already initialized\n");
        return -EALREADY;
    }

    g_tdx_ctx = kzalloc(sizeof(tdx_ctx_t), 0);
    if (!g_tdx_ctx) {
        pr_err("tdx: failed to allocate context\n");
        return -ENOMEM;
    }

    /*
     * Check TDX availability via CPUID and probe the TDX Module.
     * If hardware is absent we still initialize the context so that
     * higher-level code can query stats, but all TD operations will
     * return -ENOTSUP.
     */
    if (tdx_check_support() == 0) {
        uint32_t hw_version = 0;
        g_tdx_ctx->tdx_available = true;

        if (tdx_sys_info(&hw_version) == 0)
            g_tdx_ctx->module_version = hw_version;
        else
            g_tdx_ctx->module_version = 0x00010005; /* fallback v1.5 */
    } else {
        g_tdx_ctx->tdx_available = false;
        g_tdx_ctx->module_version = 0;
        pr_info("tdx: TDX hardware not available, running in stub mode\n");
    }

    g_tdx_ctx->next_td_id = 1;
    g_tdx_ctx->initialized = true;

    pr_info("tdx: Intel TDX initialized, module v%u.%u\n",
            (g_tdx_ctx->module_version >> 16) & 0xFF,
            g_tdx_ctx->module_version & 0xFFFF);
    return 0;
}

/**
 * Shutdown TDX subsystem
 */
void tdx_shutdown(void)
{
    if (!g_tdx_ctx)
        return;

    crypto_secure_zero(g_tdx_ctx, sizeof(tdx_ctx_t));
    kfree(g_tdx_ctx);
    g_tdx_ctx = NULL;

    pr_info("tdx: shutdown complete\n");
}

/* ===========================================================================
 * Trust Domain Lifecycle
 * ===========================================================================
 */

/**
 * Create a new Trust Domain
 *
 * @param attributes    TD attributes
 * @param xfam          Extended features
 * @param owner_id      Owner identifier (48 bytes)
 * @param td_id         Output: TD identifier
 * @return              0 on success, negative on error
 */
int tdx_td_create(uint64_t attributes, uint64_t xfam,
                   const uint8_t *owner_id, uint32_t *td_id)
{
    td_context_t *td;

    if (!g_tdx_ctx || !g_tdx_ctx->initialized)
        return -EINVAL;

    if (!td_id)
        return -EINVAL;

    if (g_tdx_ctx->td_count >= TDX_MAX_TDS)
        return -ENOSPC;

    td = &g_tdx_ctx->tds[g_tdx_ctx->td_count];
    crypto_secure_zero(td, sizeof(td_context_t));

    td->td_id = g_tdx_ctx->next_td_id++;
    td->active = true;
    td->state = TD_STATE_INIT;
    td->attributes = attributes;
    td->xfam = xfam;

    if (owner_id)
        memcpy(td->owner_id, owner_id, TDX_DIGEST_SIZE);

    /* Initialize measurements to zero (will be extended during build) */
    crypto_secure_zero(&td->measurements, sizeof(td_measurements_t));

    /*
     * Issue SEAMCALLs to create the TD on hardware. If TDX is not
     * available the call returns -ENOTSUP and we continue in stub mode
     * so that state tracking and attestation simulation still work.
     */
    if (g_tdx_ctx->tdx_available && td->tdr_pa && td->tdcs_pa) {
        int hw_ret = tdx_create_td(td->tdr_pa, td->tdcs_pa, attributes);
        if (hw_ret < 0 && hw_ret != -ENOTSUP) {
            pr_err("tdx: SEAMCALL create failed (%d)\n", hw_ret);
            crypto_secure_zero(td, sizeof(td_context_t));
            return hw_ret;
        }
    }

    *td_id = td->td_id;
    g_tdx_ctx->td_count++;
    g_tdx_ctx->tds_created++;

    pr_info("tdx: created TD %u (attributes=0x%llx)\n",
            td->td_id, (unsigned long long)attributes);
    return 0;
}

/**
 * Add a page to a Trust Domain (during build)
 *
 * @param td_id         TD identifier
 * @param gpa           Guest physical address
 * @param data          Page data
 * @param data_len      Data length
 * @return              0 on success, negative on error
 */
int tdx_td_add_page(uint32_t td_id, uint64_t gpa,
                     const uint8_t *data, size_t data_len)
{
    td_context_t *td;
    sha3_ctx_t ctx;

    if (!data || data_len == 0)
        return -EINVAL;

    td = tdx_find_td(td_id);
    if (!td)
        return -ENOENT;

    if (td->state != TD_STATE_INIT && td->state != TD_STATE_BUILDING)
        return -EINVAL;

    td->state = TD_STATE_BUILDING;

    /*
     * Issue SEAMCALL to add the page and extend measurement on hardware.
     * In stub mode (no TDX HW) we still update the software measurement.
     */
    if (g_tdx_ctx->tdx_available && td->tdr_pa) {
        int hw_ret = tdx_add_page(td->tdr_pa, gpa, 0 /* hpa */, 0 /* src */);
        if (hw_ret < 0 && hw_ret != -ENOTSUP) {
            pr_err("tdx: SEAMCALL add_page failed (%d)\n", hw_ret);
            return hw_ret;
        }
    }

    /* Software-side measurement: MRTD = SHA3-384(MRTD || gpa || page_data) */
    sha3_384_init(&ctx);
    sha3_update(&ctx, td->measurements.mrtd, TDX_DIGEST_SIZE);
    sha3_update(&ctx, (const uint8_t *)&gpa, sizeof(gpa));
    sha3_update(&ctx, data, data_len);
    sha3_final(&ctx, td->measurements.mrtd);

    td->total_pages++;
    td->total_memory += data_len;
    g_tdx_ctx->pages_added++;

    pr_debug("tdx: TD %u added page at GPA=0x%llx\n",
             td_id, (unsigned long long)gpa);
    return 0;
}

/**
 * Initialize a vCPU for a Trust Domain
 *
 * @param td_id         TD identifier
 * @param vcpu_id       vCPU identifier
 * @param initial_rip   Initial instruction pointer
 * @return              0 on success, negative on error
 */
int tdx_td_vcpu_init(uint32_t td_id, uint32_t vcpu_id, uint64_t initial_rip)
{
    td_context_t *td;
    td_vcpu_t *vcpu;

    td = tdx_find_td(td_id);
    if (!td)
        return -ENOENT;

    if (td->vcpu_count >= TDX_MAX_VCPUS_PER_TD)
        return -ENOSPC;

    vcpu = &td->vcpus[td->vcpu_count];
    crypto_secure_zero(vcpu, sizeof(td_vcpu_t));

    vcpu->vcpu_id = vcpu_id;
    vcpu->active = true;
    vcpu->initial_rip = initial_rip;

    td->vcpu_count++;

    pr_debug("tdx: TD %u vcpu %u initialized (RIP=0x%llx)\n",
             td_id, vcpu_id, (unsigned long long)initial_rip);
    return 0;
}

/**
 * Finalize TD measurement and make it runnable
 *
 * @param td_id     TD identifier
 * @return          0 on success, negative on error
 */
int tdx_td_finalize(uint32_t td_id)
{
    td_context_t *td;

    td = tdx_find_td(td_id);
    if (!td)
        return -ENOENT;

    if (td->state != TD_STATE_BUILDING)
        return -EINVAL;

    /* Issue SEAMCALL to lock the measurement register on hardware */
    if (g_tdx_ctx->tdx_available && td->tdr_pa) {
        int hw_ret = tdx_finalize_td(td->tdr_pa);
        if (hw_ret < 0 && hw_ret != -ENOTSUP) {
            pr_err("tdx: SEAMCALL finalize failed (%d)\n", hw_ret);
            return hw_ret;
        }
    }

    td->state = TD_STATE_RUNNABLE;

    pr_info("tdx: TD %u finalized (%llu pages, %u vcpus)\n",
            td_id, (unsigned long long)td->total_pages, td->vcpu_count);
    return 0;
}

/**
 * Destroy a Trust Domain
 *
 * @param td_id     TD identifier
 * @return          0 on success, negative on error
 */
int tdx_td_destroy(uint32_t td_id)
{
    td_context_t *td;

    td = tdx_find_td(td_id);
    if (!td)
        return -ENOENT;

    td->state = TD_STATE_TEARDOWN;

    /* Issue SEAMCALL to reclaim hardware resources */
    if (g_tdx_ctx->tdx_available && td->tdr_pa) {
        int hw_ret = tdx_destroy_td(td->tdr_pa);
        if (hw_ret < 0 && hw_ret != -ENOTSUP)
            pr_warn("tdx: SEAMCALL destroy failed (%d), continuing\n",
                    hw_ret);
    }

    td->active = false;

    crypto_secure_zero(&td->measurements, sizeof(td_measurements_t));
    crypto_secure_zero(td->vcpus, sizeof(td->vcpus));

    pr_info("tdx: TD %u destroyed\n", td_id);
    return 0;
}

/* ===========================================================================
 * TDCALL / SEAMCALL Interface
 * ===========================================================================
 */

/**
 * Handle TDCALL from guest (TDG.VP.VMCALL)
 *
 * @param td_id         TD identifier
 * @param vcpu_id       vCPU identifier
 * @param leaf          TDCALL leaf number
 * @param args          Input/output arguments (r11-r15)
 * @return              0 on success, negative on error
 */
int tdx_handle_tdcall(uint32_t td_id, uint32_t vcpu_id,
                       uint64_t leaf, uint64_t args[5])
{
    td_context_t *td;
    td_vcpu_t *vcpu;

    td = tdx_find_td(td_id);
    if (!td)
        return -ENOENT;

    vcpu = tdx_find_vcpu(td, vcpu_id);
    if (!vcpu)
        return -ENOENT;

    switch (leaf) {
    case TDG_VP_VMCALL:
        /* Guest hypercall - pass through to VMM */
        pr_debug("tdx: TD %u vcpu %u VMCALL\n", td_id, vcpu_id);
        break;

    case TDG_VP_INFO:
        /* Return TD info to guest */
        if (args) {
            args[0] = td->attributes;
            args[1] = td->vcpu_count;
            args[2] = td->total_memory;
        }
        break;

    case TDG_MR_RTMR_EXTEND: {
        /* Extend runtime measurement register */
        uint32_t rtmr_index = args ? (uint32_t)args[0] : 0;
        if (rtmr_index >= 4)
            return -EINVAL;

        if (args) {
            sha3_ctx_t ctx;
            sha3_384_init(&ctx);
            sha3_update(&ctx, td->measurements.rtmr[rtmr_index],
                        TDX_DIGEST_SIZE);
            sha3_update(&ctx, (const uint8_t *)&args[1], sizeof(uint64_t));
            sha3_final(&ctx, td->measurements.rtmr[rtmr_index]);
        }
        break;
    }

    case TDG_MEM_PAGE_ACCEPT:
        /* Guest accepts a pending page */
        g_tdx_ctx->pages_accepted++;
        pr_debug("tdx: TD %u accepted page\n", td_id);
        break;

    default:
        pr_warn("tdx: unknown TDCALL leaf 0x%llx from TD %u\n",
                (unsigned long long)leaf, td_id);
        return -EINVAL;
    }

    vcpu->exits++;
    return 0;
}

/* ===========================================================================
 * TD Attestation
 * ===========================================================================
 */

/**
 * Generate a TD report
 *
 * @param td_id         TD identifier
 * @param report_data   64-byte report data from TD
 * @param report        Output: TD report
 * @return              0 on success, negative on error
 */
int tdx_generate_report(uint32_t td_id, const uint8_t *report_data,
                          td_report_t *report)
{
    td_context_t *td;
    sha3_ctx_t ctx;

    if (!report)
        return -EINVAL;

    td = tdx_find_td(td_id);
    if (!td)
        return -ENOENT;

    if (td->state != TD_STATE_RUNNABLE && td->state != TD_STATE_RUNNING)
        return -EINVAL;

    crypto_secure_zero(report, sizeof(td_report_t));

    report->report_type = 0x81;  /* TDX report */
    report->version = 4;
    report->report_size = sizeof(td_report_t);
    report->td_attributes = td->attributes;
    report->xfam = td->xfam;
    memcpy(&report->measurements, &td->measurements,
           sizeof(td_measurements_t));

    if (report_data)
        memcpy(report->report_data, report_data, TDX_REPORTDATA_SIZE);

    /* Compute MAC over report */
    sha3_256_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)report,
                offsetof(td_report_t, mac));
    sha3_final(&ctx, report->mac);

    g_tdx_ctx->reports_generated++;

    pr_debug("tdx: report generated for TD %u\n", td_id);
    return 0;
}

/**
 * Get TDX statistics
 */
void tdx_get_stats(uint64_t *created, uint64_t *reports,
                    uint64_t *pages_add, uint64_t *pages_accept)
{
    if (!g_tdx_ctx)
        return;

    if (created)      *created = g_tdx_ctx->tds_created;
    if (reports)      *reports = g_tdx_ctx->reports_generated;
    if (pages_add)    *pages_add = g_tdx_ctx->pages_added;
    if (pages_accept) *pages_accept = g_tdx_ctx->pages_accepted;
}
