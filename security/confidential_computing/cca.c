/* ===========================================================================
 * QuantaVirt Hypervisor - ARM CCA Support
 * File: security/confidential_computing/cca.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ARM Confidential Compute Architecture (CCA). Realm creation and
 * management, granule delegation, realm attestation token generation,
 * and RSI (Realm Services Interface) handling.
 *
 * Reference: ARM CCA Realm Management Monitor (RMM) Specification
 * Reference: ARM Architecture Reference Manual Supplement - RME
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/sha3.h>
#include "cca_smc.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CCA_MAX_REALMS          128
#define CCA_MAX_VCPUS_PER_REALM 32
#define CCA_GRANULE_SIZE        4096
#define CCA_DIGEST_SIZE         SHA3_256_DIGEST_SIZE
#define CCA_RIM_SIZE            64      /* Realm Initial Measurement */
#define CCA_REM_COUNT           4       /* Realm Extensible Measurements */
#define CCA_TOKEN_MAX_SIZE      4096
#define CCA_CHALLENGE_SIZE      64

/* Granule states (GPI - Granule Protection Information) */
#define GPI_NO_ACCESS           0x0
#define GPI_SECURE              0x8
#define GPI_NON_SECURE          0x1
#define GPI_REALM               0xA
#define GPI_ROOT                0xF

/* RSI (Realm Services Interface) commands */
#define RSI_VERSION             0xC4000190
#define RSI_REALM_CONFIG        0xC4000196
#define RSI_IPA_STATE_SET       0xC4000197
#define RSI_IPA_STATE_GET       0xC4000198
#define RSI_HOST_CALL           0xC4000199
#define RSI_ATTESTATION_TOKEN_INIT      0xC40001A0
#define RSI_ATTESTATION_TOKEN_CONTINUE  0xC40001A1
#define RSI_MEASUREMENT_READ    0xC40001A2
#define RSI_MEASUREMENT_EXTEND  0xC40001A3

/* RMI commands not in cca_smc.h (RTT, destroy variants) */
#define RMI_DATA_DESTROY        0xC400015C
#define RMI_REC_DESTROY         0xC400015E
#define RMI_RTT_CREATE          0xC4000160
#define RMI_RTT_DESTROY         0xC4000161
#define RMI_RTT_MAP_UNPROTECTED 0xC4000162

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Realm state
 */
typedef enum {
    REALM_STATE_NULL        = 0,
    REALM_STATE_NEW         = 1,
    REALM_STATE_ACTIVE      = 2,
    REALM_STATE_SYSTEM_OFF  = 3,
} realm_state_t;

/**
 * Granule delegation state
 */
typedef struct {
    uint64_t    pa;
    uint8_t     gpi;
    uint32_t    realm_id;
    bool        delegated;
} cca_granule_t;

/**
 * Realm measurements
 */
typedef struct {
    uint8_t     rim[CCA_RIM_SIZE];              /* Realm Initial Measurement */
    uint8_t     rem[CCA_REM_COUNT][CCA_DIGEST_SIZE]; /* Extensible Measurements */
    uint8_t     rpv[CCA_DIGEST_SIZE];           /* Realm Personalization Value */
    uint32_t    hash_algorithm;
} realm_measurements_t;

/**
 * Realm Execution Context (REC) - per vCPU
 */
typedef struct {
    uint32_t    rec_id;
    bool        active;
    uint64_t    entry_pc;
    uint64_t    entry_flags;
    uint64_t    gprs[31];
    uint64_t    sp_el1;
    uint64_t    elr_el1;
    uint64_t    exits;
    uint64_t    entries;
} cca_rec_t;

/**
 * Realm attestation token context
 */
typedef struct {
    bool        in_progress;
    uint8_t     challenge[CCA_CHALLENGE_SIZE];
    uint8_t     token[CCA_TOKEN_MAX_SIZE];
    size_t      token_len;
    size_t      token_offset;
} realm_token_ctx_t;

/**
 * Per-realm context
 */
typedef struct {
    uint32_t            realm_id;
    bool                active;
    realm_state_t       state;
    realm_measurements_t measurements;
    cca_rec_t           recs[CCA_MAX_VCPUS_PER_REALM];
    uint32_t            rec_count;
    realm_token_ctx_t   token_ctx;
    uint64_t            ipa_width;
    uint64_t            total_granules;
    uint32_t            sve_vl;
    uint32_t            num_breakpoints;
    uint32_t            num_watchpoints;
    bool                pmu_enabled;
} cca_realm_t;

/**
 * Global CCA context
 */
typedef struct {
    bool            initialized;
    bool            rme_available;
    cca_realm_t     realms[CCA_MAX_REALMS];
    uint32_t        realm_count;
    uint32_t        next_realm_id;
    uint64_t        realms_created;
    uint64_t        granules_delegated;
    uint64_t        tokens_generated;
    uint64_t        rsi_calls;
} cca_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static cca_ctx_t *g_cca_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static cca_realm_t *cca_find_realm(uint32_t realm_id)
{
    uint32_t i;

    if (!g_cca_ctx)
        return NULL;

    for (i = 0; i < g_cca_ctx->realm_count; i++) {
        if (g_cca_ctx->realms[i].realm_id == realm_id &&
            g_cca_ctx->realms[i].active)
            return &g_cca_ctx->realms[i];
    }

    return NULL;
}

static cca_rec_t *cca_find_rec(cca_realm_t *realm, uint32_t rec_id)
{
    uint32_t i;

    for (i = 0; i < realm->rec_count; i++) {
        if (realm->recs[i].rec_id == rec_id && realm->recs[i].active)
            return &realm->recs[i];
    }

    return NULL;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize ARM CCA subsystem
 *
 * @return 0 on success, negative on error
 */
int cca_init(void)
{
    if (g_cca_ctx) {
        pr_warn("cca: already initialized\n");
        return -EALREADY;
    }

    g_cca_ctx = kzalloc(sizeof(cca_ctx_t), 0);
    if (!g_cca_ctx) {
        pr_err("cca: failed to allocate context\n");
        return -ENOMEM;
    }

    /*
     * Check for Realm Management Extension by querying RMI version.
     * On non-ARM builds cca_smc_rmi_version() returns -ENOTSUP and
     * we fall back to the software model with rme_available = false.
     */
    {
        uint32_t rmi_major = 0, rmi_minor = 0;
        int rc = cca_smc_rmi_version(&rmi_major, &rmi_minor);
        if (rc == 0) {
            g_cca_ctx->rme_available = true;
            pr_info("cca: RMM detected, RMI v%u.%u\n", rmi_major, rmi_minor);
        } else {
            g_cca_ctx->rme_available = false;
            pr_info("cca: RMM not available, using software model\n");
        }
    }
    g_cca_ctx->next_realm_id = 1;
    g_cca_ctx->initialized = true;

    pr_info("cca: ARM CCA initialized\n");
    return 0;
}

/**
 * Shutdown CCA subsystem
 */
void cca_shutdown(void)
{
    if (!g_cca_ctx)
        return;

    crypto_secure_zero(g_cca_ctx, sizeof(cca_ctx_t));
    kfree(g_cca_ctx);
    g_cca_ctx = NULL;

    pr_info("cca: shutdown complete\n");
}

/* ===========================================================================
 * Realm Lifecycle
 * ===========================================================================
 */

/**
 * Create a new Realm
 *
 * @param ipa_width     IPA address width (e.g., 40 bits)
 * @param rpv           Realm Personalization Value (32 bytes, optional)
 * @param realm_id      Output: realm identifier
 * @return              0 on success, negative on error
 */
int cca_realm_create(uint64_t ipa_width, const uint8_t *rpv,
                      uint32_t *realm_id)
{
    cca_realm_t *realm;

    if (!g_cca_ctx || !g_cca_ctx->initialized)
        return -EINVAL;

    if (!realm_id)
        return -EINVAL;

    if (g_cca_ctx->realm_count >= CCA_MAX_REALMS)
        return -ENOSPC;

    realm = &g_cca_ctx->realms[g_cca_ctx->realm_count];
    crypto_secure_zero(realm, sizeof(cca_realm_t));

    realm->realm_id = g_cca_ctx->next_realm_id++;
    realm->active = true;
    realm->state = REALM_STATE_NEW;
    realm->ipa_width = ipa_width;
    realm->measurements.hash_algorithm = 1;  /* SHA3-256 */

    if (rpv)
        memcpy(realm->measurements.rpv, rpv, CCA_DIGEST_SIZE);

    *realm_id = realm->realm_id;
    g_cca_ctx->realm_count++;
    g_cca_ctx->realms_created++;

    pr_info("cca: realm %u created (IPA width=%llu)\n",
            realm->realm_id, (unsigned long long)ipa_width);
    return 0;
}

/**
 * Add data (memory page) to a Realm during build
 *
 * @param realm_id      Realm identifier
 * @param ipa           IPA of the page
 * @param data          Page data
 * @param data_len      Data length
 * @param flags         Page flags
 * @return              0 on success, negative on error
 */
int cca_realm_add_data(uint32_t realm_id, uint64_t ipa,
                        const uint8_t *data, size_t data_len, uint32_t flags)
{
    cca_realm_t *realm;
    sha3_ctx_t ctx;

    if (!data || data_len == 0)
        return -EINVAL;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    if (realm->state != REALM_STATE_NEW)
        return -EINVAL;

    /* Extend RIM: RIM = SHA3-256(RIM || ipa || data) */
    sha3_256_init(&ctx);
    sha3_update(&ctx, realm->measurements.rim, CCA_RIM_SIZE);
    sha3_update(&ctx, (const uint8_t *)&ipa, sizeof(ipa));
    sha3_update(&ctx, data, data_len);
    sha3_final(&ctx, realm->measurements.rim);

    realm->total_granules++;

    pr_debug("cca: realm %u added data at IPA=0x%llx\n",
             realm_id, (unsigned long long)ipa);
    return 0;
}

/**
 * Create a Realm Execution Context (vCPU)
 *
 * @param realm_id      Realm identifier
 * @param rec_id        REC identifier
 * @param entry_pc      Entry point program counter
 * @return              0 on success, negative on error
 */
int cca_rec_create(uint32_t realm_id, uint32_t rec_id, uint64_t entry_pc)
{
    cca_realm_t *realm;
    cca_rec_t *rec;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    if (realm->rec_count >= CCA_MAX_VCPUS_PER_REALM)
        return -ENOSPC;

    rec = &realm->recs[realm->rec_count];
    crypto_secure_zero(rec, sizeof(cca_rec_t));

    rec->rec_id = rec_id;
    rec->active = true;
    rec->entry_pc = entry_pc;

    realm->rec_count++;

    pr_debug("cca: realm %u REC %u created (PC=0x%llx)\n",
             realm_id, rec_id, (unsigned long long)entry_pc);
    return 0;
}

/**
 * Activate a Realm (finalize and make runnable)
 *
 * @param realm_id      Realm identifier
 * @return              0 on success, negative on error
 */
int cca_realm_activate(uint32_t realm_id)
{
    cca_realm_t *realm;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    if (realm->state != REALM_STATE_NEW)
        return -EINVAL;

    realm->state = REALM_STATE_ACTIVE;

    pr_info("cca: realm %u activated (%llu granules, %u RECs)\n",
            realm_id, (unsigned long long)realm->total_granules,
            realm->rec_count);
    return 0;
}

/**
 * Destroy a Realm
 *
 * @param realm_id      Realm identifier
 * @return              0 on success, negative on error
 */
int cca_realm_destroy(uint32_t realm_id)
{
    cca_realm_t *realm;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    crypto_secure_zero(&realm->measurements, sizeof(realm_measurements_t));
    crypto_secure_zero(realm->recs, sizeof(realm->recs));
    realm->state = REALM_STATE_SYSTEM_OFF;
    realm->active = false;

    pr_info("cca: realm %u destroyed\n", realm_id);
    return 0;
}

/* ===========================================================================
 * Granule Delegation
 * ===========================================================================
 */

/**
 * Delegate a granule to realm world
 *
 * @param pa        Physical address of the granule
 * @return          0 on success, negative on error
 */
int cca_granule_delegate(uint64_t pa)
{
    if (!g_cca_ctx || !g_cca_ctx->initialized)
        return -EINVAL;

    if (pa & (CCA_GRANULE_SIZE - 1)) {
        pr_err("cca: granule address not aligned: 0x%llx\n",
               (unsigned long long)pa);
        return -EINVAL;
    }

    /*
     * Issue RMI_GRANULE_DELEGATE to transition granule from NS to
     * Realm world via GPT update. On non-ARM builds the SMC layer
     * returns -ENOTSUP and we fall through to the software model.
     */
    {
        int smc_rc = cca_smc_granule_delegate(pa);
        if (smc_rc != 0 && smc_rc != -ENOTSUP) {
            pr_err("cca: RMI_GRANULE_DELEGATE failed for PA=0x%llx: %d\n",
                   (unsigned long long)pa, smc_rc);
            return smc_rc;
        }
    }

    g_cca_ctx->granules_delegated++;

    pr_debug("cca: delegated granule at PA=0x%llx\n",
             (unsigned long long)pa);
    return 0;
}

/**
 * Undelegate a granule from realm world
 *
 * @param pa        Physical address of the granule
 * @return          0 on success, negative on error
 */
int cca_granule_undelegate(uint64_t pa)
{
    if (!g_cca_ctx || !g_cca_ctx->initialized)
        return -EINVAL;

    if (pa & (CCA_GRANULE_SIZE - 1))
        return -EINVAL;

    /* Issue RMI_GRANULE_UNDELEGATE; fall through on -ENOTSUP (non-ARM) */
    {
        int smc_rc = cca_smc_granule_undelegate(pa);
        if (smc_rc != 0 && smc_rc != -ENOTSUP) {
            pr_err("cca: RMI_GRANULE_UNDELEGATE failed for PA=0x%llx: %d\n",
                   (unsigned long long)pa, smc_rc);
            return smc_rc;
        }
    }

    pr_debug("cca: undelegated granule at PA=0x%llx\n",
             (unsigned long long)pa);
    return 0;
}

/* ===========================================================================
 * Realm Attestation Token
 * ===========================================================================
 */

/**
 * Begin generating a realm attestation token
 *
 * @param realm_id      Realm identifier
 * @param challenge     64-byte challenge value
 * @return              0 on success, negative on error
 */
int cca_attestation_token_init(uint32_t realm_id,
                                const uint8_t challenge[CCA_CHALLENGE_SIZE])
{
    cca_realm_t *realm;
    sha3_ctx_t ctx;
    size_t offset;

    if (!challenge)
        return -EINVAL;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    if (realm->state != REALM_STATE_ACTIVE)
        return -EINVAL;

    realm->token_ctx.in_progress = true;
    memcpy(realm->token_ctx.challenge, challenge, CCA_CHALLENGE_SIZE);

    /* Build attestation token (CCA attestation token format) */
    offset = 0;
    uint8_t *token = realm->token_ctx.token;

    /* Token header */
    token[offset++] = 0xD2;  /* CBOR tag for CCA token */
    token[offset++] = 0x84;  /* Array of 4 */

    /* Platform token header */
    token[offset++] = 0x58;  /* Byte string, 1-byte length */
    token[offset++] = 32;

    /* Include challenge */
    memcpy(token + offset, challenge, 32);
    offset += 32;

    /* Include RIM */
    token[offset++] = 0x58;
    token[offset++] = (uint8_t)CCA_RIM_SIZE;
    memcpy(token + offset, realm->measurements.rim, CCA_RIM_SIZE);
    offset += CCA_RIM_SIZE;

    /* Include REMs */
    uint32_t r;
    for (r = 0; r < CCA_REM_COUNT; r++) {
        token[offset++] = 0x58;
        token[offset++] = (uint8_t)CCA_DIGEST_SIZE;
        memcpy(token + offset, realm->measurements.rem[r], CCA_DIGEST_SIZE);
        offset += CCA_DIGEST_SIZE;
    }

    /* Include RPV */
    token[offset++] = 0x58;
    token[offset++] = (uint8_t)CCA_DIGEST_SIZE;
    memcpy(token + offset, realm->measurements.rpv, CCA_DIGEST_SIZE);
    offset += CCA_DIGEST_SIZE;

    /* Sign token with platform key (simplified) */
    sha3_256_init(&ctx);
    sha3_update(&ctx, token, offset);
    sha3_final(&ctx, token + offset);
    offset += CCA_DIGEST_SIZE;

    realm->token_ctx.token_len = offset;
    realm->token_ctx.token_offset = 0;

    g_cca_ctx->tokens_generated++;

    pr_debug("cca: attestation token init for realm %u, size=%zu\n",
             realm_id, offset);
    return 0;
}

/**
 * Continue retrieving the attestation token
 *
 * @param realm_id      Realm identifier
 * @param buf           Output buffer
 * @param buf_len       Input: buffer size, Output: bytes written
 * @param complete      Output: true if token is fully delivered
 * @return              0 on success, negative on error
 */
int cca_attestation_token_continue(uint32_t realm_id, uint8_t *buf,
                                    size_t *buf_len, bool *complete)
{
    cca_realm_t *realm;
    size_t remaining, copy_len;

    if (!buf || !buf_len || !complete)
        return -EINVAL;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    if (!realm->token_ctx.in_progress)
        return -EINVAL;

    remaining = realm->token_ctx.token_len - realm->token_ctx.token_offset;
    copy_len = *buf_len;
    if (copy_len > remaining)
        copy_len = remaining;

    memcpy(buf, realm->token_ctx.token + realm->token_ctx.token_offset,
           copy_len);
    realm->token_ctx.token_offset += copy_len;
    *buf_len = copy_len;

    *complete = (realm->token_ctx.token_offset >= realm->token_ctx.token_len);
    if (*complete)
        realm->token_ctx.in_progress = false;

    return 0;
}

/* ===========================================================================
 * RSI (Realm Services Interface) Handling
 * ===========================================================================
 */

/**
 * Handle RSI call from realm guest
 *
 * @param realm_id      Realm identifier
 * @param rec_id        REC identifier
 * @param function_id   RSI function ID
 * @param args          Input/output arguments
 * @return              0 on success, negative on error
 */
int cca_handle_rsi(uint32_t realm_id, uint32_t rec_id,
                    uint32_t function_id, uint64_t args[4])
{
    cca_realm_t *realm;
    cca_rec_t *rec;

    realm = cca_find_realm(realm_id);
    if (!realm)
        return -ENOENT;

    rec = cca_find_rec(realm, rec_id);
    if (!rec)
        return -ENOENT;

    g_cca_ctx->rsi_calls++;
    rec->exits++;

    switch (function_id) {
    case RSI_VERSION:
        if (args) args[0] = 0x00010000;  /* RMM ABI v1.0 */
        break;

    case RSI_MEASUREMENT_READ: {
        uint32_t index = args ? (uint32_t)args[0] : 0;
        if (index == 0) {
            /* Read RIM */
        } else if (index <= CCA_REM_COUNT) {
            /* Read REM[index-1] */
        } else {
            return -EINVAL;
        }
        break;
    }

    case RSI_MEASUREMENT_EXTEND: {
        uint32_t index = args ? (uint32_t)args[0] : 0;
        if (index == 0 || index > CCA_REM_COUNT)
            return -EINVAL;

        /* Extend REM: REM[i] = SHA3-256(REM[i] || data) */
        if (args) {
            sha3_ctx_t ctx;
            sha3_256_init(&ctx);
            sha3_update(&ctx, realm->measurements.rem[index - 1],
                        CCA_DIGEST_SIZE);
            sha3_update(&ctx, (const uint8_t *)&args[1], sizeof(uint64_t));
            sha3_final(&ctx, realm->measurements.rem[index - 1]);
        }
        break;
    }

    case RSI_HOST_CALL:
        pr_debug("cca: realm %u REC %u host call\n", realm_id, rec_id);
        break;

    case RSI_IPA_STATE_SET:
        pr_debug("cca: realm %u IPA state change\n", realm_id);
        break;

    default:
        pr_warn("cca: unknown RSI function 0x%08x\n", function_id);
        return -EINVAL;
    }

    return 0;
}

/**
 * Get CCA statistics
 */
void cca_get_stats(uint64_t *realms_created, uint64_t *granules,
                    uint64_t *tokens, uint64_t *rsi)
{
    if (!g_cca_ctx)
        return;

    if (realms_created) *realms_created = g_cca_ctx->realms_created;
    if (granules)       *granules = g_cca_ctx->granules_delegated;
    if (tokens)         *tokens = g_cca_ctx->tokens_generated;
    if (rsi)            *rsi = g_cca_ctx->rsi_calls;
}
