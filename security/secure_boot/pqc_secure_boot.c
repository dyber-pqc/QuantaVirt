/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Secure Boot
 * File: security/secure_boot/pqc_secure_boot.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Post-quantum secure boot verification of boot components using ML-DSA
 * (FIPS 204). Orchestrates the full secure boot flow: verifies firmware,
 * bootloader, hypervisor, and modules against PQC signatures. Integrates
 * with the chain of trust and measured boot subsystems.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mldsa.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PQC_BOOT_MAX_COMPONENTS     32
#define PQC_BOOT_MAX_NAME_LEN       64
#define PQC_BOOT_DIGEST_SIZE        SHA3_256_DIGEST_SIZE

/* Boot component types */
#define PQC_BOOT_COMP_FIRMWARE      0x01
#define PQC_BOOT_COMP_BOOTLOADER    0x02
#define PQC_BOOT_COMP_HYPERVISOR    0x03
#define PQC_BOOT_COMP_MODULE        0x04
#define PQC_BOOT_COMP_CONFIG        0x05
#define PQC_BOOT_COMP_POLICY        0x06

/* Verification states */
#define PQC_BOOT_UNVERIFIED         0x00
#define PQC_BOOT_VERIFIED           0x01
#define PQC_BOOT_FAILED             0x02
#define PQC_BOOT_SKIPPED            0x03

/* Boot policies */
#define PQC_BOOT_POLICY_ENFORCE     0x01    /* Halt on verification failure */
#define PQC_BOOT_POLICY_WARN        0x02    /* Warn but continue */
#define PQC_BOOT_POLICY_LOG         0x03    /* Log only */

/* Security levels (maps to ML-DSA variants) */
#define PQC_BOOT_SEC_LEVEL_1        0x01    /* ML-DSA-44 (NIST Level 2) */
#define PQC_BOOT_SEC_LEVEL_3        0x02    /* ML-DSA-65 (NIST Level 3) */
#define PQC_BOOT_SEC_LEVEL_5        0x03    /* ML-DSA-87 (NIST Level 5) */

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Boot component registration
 */
typedef struct {
    uint32_t            comp_id;
    bool                active;
    uint32_t            comp_type;
    char                name[PQC_BOOT_MAX_NAME_LEN];
    uint32_t            required_sec_level;
    uint32_t            signing_key_id;     /* Key from sig_verify module */
    uint32_t            verify_state;
    uint8_t             digest[PQC_BOOT_DIGEST_SIZE];
    uint8_t             expected_digest[PQC_BOOT_DIGEST_SIZE];
    bool                has_expected_digest;
    uint64_t            verified_at;
    uint32_t            boot_order;         /* Verification order */
} pqc_boot_component_t;

/**
 * Boot verification result
 */
typedef struct {
    uint32_t            comp_id;
    uint32_t            verify_state;
    uint32_t            sec_level;
    uint8_t             digest[PQC_BOOT_DIGEST_SIZE];
    bool                digest_match;
    char                reason[PQC_BOOT_MAX_NAME_LEN];
} pqc_boot_verify_result_t;

/**
 * PQC secure boot context
 */
typedef struct {
    bool                    initialized;
    uint32_t                policy;
    uint32_t                min_sec_level;
    pqc_boot_component_t   components[PQC_BOOT_MAX_COMPONENTS];
    uint32_t                comp_count;
    uint32_t                next_comp_id;
    uint32_t                next_boot_order;
    bool                    boot_complete;
    uint64_t                total_verified;
    uint64_t                total_failed;
    uint64_t                total_skipped;
} pqc_boot_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static pqc_boot_ctx_t *g_pqc_boot_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t pqc_boot_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static pqc_boot_component_t *pqc_boot_find_comp(uint32_t comp_id)
{
    uint32_t i;

    if (!g_pqc_boot_ctx)
        return NULL;

    for (i = 0; i < g_pqc_boot_ctx->comp_count; i++) {
        if (g_pqc_boot_ctx->components[i].comp_id == comp_id &&
            g_pqc_boot_ctx->components[i].active)
            return &g_pqc_boot_ctx->components[i];
    }

    return NULL;
}

/**
 * Map security level to ML-DSA variant
 */
static mldsa_variant_t pqc_boot_sec_to_variant(uint32_t sec_level)
{
    switch (sec_level) {
    case PQC_BOOT_SEC_LEVEL_1:  return MLDSA_VARIANT_44;
    case PQC_BOOT_SEC_LEVEL_3:  return MLDSA_VARIANT_65;
    case PQC_BOOT_SEC_LEVEL_5:  return MLDSA_VARIANT_87;
    default:                    return MLDSA_VARIANT_65;
    }
}

/**
 * Find the next component to verify by boot order
 */
static pqc_boot_component_t *pqc_boot_find_next_unverified(void)
{
    pqc_boot_component_t *best = NULL;
    uint32_t i;

    for (i = 0; i < g_pqc_boot_ctx->comp_count; i++) {
        pqc_boot_component_t *comp = &g_pqc_boot_ctx->components[i];

        if (!comp->active)
            continue;

        if (comp->verify_state != PQC_BOOT_UNVERIFIED)
            continue;

        if (!best || comp->boot_order < best->boot_order)
            best = comp;
    }

    return best;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the PQC secure boot subsystem
 *
 * @param policy        Boot policy (ENFORCE/WARN/LOG)
 * @param min_sec_level Minimum security level required
 * @return              0 on success, negative on error
 */
int pqc_boot_init(uint32_t policy, uint32_t min_sec_level)
{
    if (g_pqc_boot_ctx) {
        pr_warn("pqc_secure_boot: already initialized\n");
        return -EALREADY;
    }

    g_pqc_boot_ctx = kzalloc(sizeof(pqc_boot_ctx_t), 0);
    if (!g_pqc_boot_ctx) {
        pr_err("pqc_secure_boot: failed to allocate context\n");
        return -ENOMEM;
    }

    g_pqc_boot_ctx->policy = policy;
    g_pqc_boot_ctx->min_sec_level = min_sec_level;
    g_pqc_boot_ctx->next_comp_id = 1;
    g_pqc_boot_ctx->next_boot_order = 1;
    g_pqc_boot_ctx->initialized = true;

    pr_info("pqc_secure_boot: initialized (policy=%s, min_level=%u)\n",
            policy == PQC_BOOT_POLICY_ENFORCE ? "enforce" :
            policy == PQC_BOOT_POLICY_WARN ? "warn" : "log",
            min_sec_level);
    return 0;
}

/**
 * Shutdown the PQC secure boot subsystem
 */
void pqc_boot_shutdown(void)
{
    if (!g_pqc_boot_ctx)
        return;

    crypto_secure_zero(g_pqc_boot_ctx, sizeof(pqc_boot_ctx_t));
    kfree(g_pqc_boot_ctx);
    g_pqc_boot_ctx = NULL;

    pr_info("pqc_secure_boot: shutdown complete\n");
}

/* ===========================================================================
 * Component Registration
 * ===========================================================================
 */

/**
 * Register a boot component for verification
 *
 * @param name              Component name
 * @param comp_type         Component type
 * @param sec_level         Required security level
 * @param signing_key_id    Key ID from sig_verify module
 * @param expected_digest   Expected digest (NULL if none)
 * @param comp_id           Output: assigned component ID
 * @return                  0 on success, negative on error
 */
int pqc_boot_register_component(const char *name, uint32_t comp_type,
                                 uint32_t sec_level,
                                 uint32_t signing_key_id,
                                 const uint8_t *expected_digest,
                                 uint32_t *comp_id)
{
    pqc_boot_component_t *comp;

    if (!g_pqc_boot_ctx || !g_pqc_boot_ctx->initialized)
        return -EINVAL;

    if (!name || !comp_id)
        return -EINVAL;

    if (g_pqc_boot_ctx->comp_count >= PQC_BOOT_MAX_COMPONENTS)
        return -ENOSPC;

    if (sec_level < g_pqc_boot_ctx->min_sec_level) {
        pr_err("pqc_secure_boot: component '%s' sec level %u below minimum %u\n",
               name, sec_level, g_pqc_boot_ctx->min_sec_level);
        return -EINVAL;
    }

    comp = &g_pqc_boot_ctx->components[g_pqc_boot_ctx->comp_count];
    crypto_secure_zero(comp, sizeof(pqc_boot_component_t));

    comp->comp_id = g_pqc_boot_ctx->next_comp_id++;
    comp->active = true;
    comp->comp_type = comp_type;
    comp->required_sec_level = sec_level;
    comp->signing_key_id = signing_key_id;
    comp->verify_state = PQC_BOOT_UNVERIFIED;
    comp->boot_order = g_pqc_boot_ctx->next_boot_order++;

    size_t name_len = strlen(name);
    if (name_len >= PQC_BOOT_MAX_NAME_LEN)
        name_len = PQC_BOOT_MAX_NAME_LEN - 1;
    memcpy(comp->name, name, name_len);

    if (expected_digest) {
        memcpy(comp->expected_digest, expected_digest, PQC_BOOT_DIGEST_SIZE);
        comp->has_expected_digest = true;
    }

    *comp_id = comp->comp_id;
    g_pqc_boot_ctx->comp_count++;

    pr_info("pqc_secure_boot: registered '%s' id=%u order=%u level=%u\n",
            name, comp->comp_id, comp->boot_order, sec_level);
    return 0;
}

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * Verify a boot component
 *
 * Verifies the component's PQC signature using ML-DSA, computes and
 * optionally compares the component digest, and records the result.
 *
 * @param comp_id       Component ID
 * @param data          Component data
 * @param data_len      Component data length
 * @param signature     ML-DSA signature
 * @param sig_len       Signature length
 * @param pk            Signing public key
 * @param pk_len        Public key length
 * @param result        Output: verification result
 * @return              0 on success, negative on error
 */
int pqc_boot_verify_component(uint32_t comp_id,
                               const uint8_t *data, size_t data_len,
                               const uint8_t *signature, size_t sig_len,
                               const uint8_t *pk, size_t pk_len,
                               pqc_boot_verify_result_t *result)
{
    pqc_boot_component_t *comp;
    mldsa_variant_t variant;
    int ret;

    if (!g_pqc_boot_ctx || !g_pqc_boot_ctx->initialized)
        return -EINVAL;

    if (!data || !signature || !pk || !result)
        return -EINVAL;

    crypto_secure_zero(result, sizeof(pqc_boot_verify_result_t));

    comp = pqc_boot_find_comp(comp_id);
    if (!comp) {
        pr_err("pqc_secure_boot: component %u not found\n", comp_id);
        return -ENOENT;
    }

    result->comp_id = comp_id;
    result->sec_level = comp->required_sec_level;

    /* Compute component digest */
    crypto_sha3_256(data, data_len, result->digest);

    memcpy(comp->digest, result->digest, PQC_BOOT_DIGEST_SIZE);

    /* Check expected digest if present */
    if (comp->has_expected_digest) {
        if (crypto_secure_compare(result->digest,
                                   comp->expected_digest,
                                   PQC_BOOT_DIGEST_SIZE) != 0) {
            comp->verify_state = PQC_BOOT_FAILED;
            result->verify_state = PQC_BOOT_FAILED;
            result->digest_match = false;
            snprintf(result->reason, PQC_BOOT_MAX_NAME_LEN,
                     "digest mismatch for '%.40s'", comp->name);
            g_pqc_boot_ctx->total_failed++;
            pr_err("pqc_secure_boot: digest mismatch for '%s'\n",
                   comp->name);
            return 0;
        }
        result->digest_match = true;
    } else {
        result->digest_match = true;  /* No expected digest to compare */
    }

    /* Verify ML-DSA signature */
    variant = pqc_boot_sec_to_variant(comp->required_sec_level);

    ret = mldsa_verify(variant, data, data_len,
                       signature, sig_len,
                       pk);
    if (ret != PQC_SUCCESS) {
        comp->verify_state = PQC_BOOT_FAILED;
        result->verify_state = PQC_BOOT_FAILED;
        snprintf(result->reason, PQC_BOOT_MAX_NAME_LEN,
                 "signature invalid for '%.38s'", comp->name);
        g_pqc_boot_ctx->total_failed++;
        pr_err("pqc_secure_boot: signature verification failed for '%s'\n",
               comp->name);
        return 0;
    }

    /* Verification succeeded */
    comp->verify_state = PQC_BOOT_VERIFIED;
    comp->verified_at = pqc_boot_get_timestamp();
    result->verify_state = PQC_BOOT_VERIFIED;
    snprintf(result->reason, PQC_BOOT_MAX_NAME_LEN, "verified OK");
    g_pqc_boot_ctx->total_verified++;

    pr_info("pqc_secure_boot: verified '%s' (level=%u)\n",
            comp->name, comp->required_sec_level);
    return 0;
}

/**
 * Execute the full boot verification sequence
 *
 * Verifies all registered components in boot order. Behavior on
 * failure depends on the configured policy.
 *
 * @param verify_cb     Callback to obtain data/signature for each component.
 *                      Called as: verify_cb(comp_id, comp_type, name,
 *                                          &data, &data_len,
 *                                          &sig, &sig_len,
 *                                          &pk, &pk_len, user_data)
 * @param user_data     Opaque data passed to callback
 * @param failed_id     Output: ID of first failed component (0 if all pass)
 * @return              0 if all verified (or policy allows), -EACCES on halt
 */
int pqc_boot_execute(int (*verify_cb)(uint32_t comp_id, uint32_t comp_type,
                                       const char *name,
                                       const uint8_t **data, size_t *data_len,
                                       const uint8_t **sig, size_t *sig_len,
                                       const uint8_t **pk, size_t *pk_len,
                                       void *user_data),
                      void *user_data, uint32_t *failed_id)
{
    pqc_boot_component_t *comp;
    pqc_boot_verify_result_t result;
    const uint8_t *data, *sig, *pk;
    size_t data_len, sig_len, pk_len;
    int ret;

    if (!g_pqc_boot_ctx || !g_pqc_boot_ctx->initialized)
        return -EINVAL;

    if (!verify_cb)
        return -EINVAL;

    if (failed_id)
        *failed_id = 0;

    pr_info("pqc_secure_boot: starting boot verification (%u components)\n",
            g_pqc_boot_ctx->comp_count);

    while ((comp = pqc_boot_find_next_unverified()) != NULL) {
        data = NULL; sig = NULL; pk = NULL;
        data_len = 0; sig_len = 0; pk_len = 0;

        /* Ask caller for component data */
        ret = verify_cb(comp->comp_id, comp->comp_type, comp->name,
                        &data, &data_len, &sig, &sig_len,
                        &pk, &pk_len, user_data);
        if (ret != 0) {
            /* Callback could not provide data */
            comp->verify_state = PQC_BOOT_SKIPPED;
            g_pqc_boot_ctx->total_skipped++;
            pr_warn("pqc_secure_boot: skipped '%s' (no data)\n",
                    comp->name);

            if (g_pqc_boot_ctx->policy == PQC_BOOT_POLICY_ENFORCE) {
                if (failed_id) *failed_id = comp->comp_id;
                return -EACCES;
            }
            continue;
        }

        /* Verify the component */
        ret = pqc_boot_verify_component(comp->comp_id,
                                         data, data_len,
                                         sig, sig_len,
                                         pk, pk_len, &result);
        if (ret != 0)
            return ret;

        if (result.verify_state == PQC_BOOT_FAILED) {
            pr_err("pqc_secure_boot: FAILED '%s': %s\n",
                   comp->name, result.reason);

            if (g_pqc_boot_ctx->policy == PQC_BOOT_POLICY_ENFORCE) {
                if (failed_id) *failed_id = comp->comp_id;
                return -EACCES;
            }
        }
    }

    g_pqc_boot_ctx->boot_complete = true;
    pr_info("pqc_secure_boot: boot verification complete "
            "(verified=%llu, failed=%llu, skipped=%llu)\n",
            (unsigned long long)g_pqc_boot_ctx->total_verified,
            (unsigned long long)g_pqc_boot_ctx->total_failed,
            (unsigned long long)g_pqc_boot_ctx->total_skipped);

    return 0;
}

/**
 * Check if a component has been verified
 *
 * @param comp_id   Component ID
 * @return          0 if verified, -EACCES if not, negative on error
 */
int pqc_boot_is_verified(uint32_t comp_id)
{
    pqc_boot_component_t *comp;

    comp = pqc_boot_find_comp(comp_id);
    if (!comp)
        return -ENOENT;

    return comp->verify_state == PQC_BOOT_VERIFIED ? 0 : -EACCES;
}

/**
 * Set boot policy
 *
 * @param policy    New policy (ENFORCE/WARN/LOG)
 */
void pqc_boot_set_policy(uint32_t policy)
{
    if (!g_pqc_boot_ctx)
        return;

    g_pqc_boot_ctx->policy = policy;
    pr_info("pqc_secure_boot: policy set to %s\n",
            policy == PQC_BOOT_POLICY_ENFORCE ? "enforce" :
            policy == PQC_BOOT_POLICY_WARN ? "warn" : "log");
}

/**
 * Get PQC secure boot statistics
 */
void pqc_boot_get_stats(uint64_t *verified, uint64_t *failed,
                          uint64_t *skipped, uint32_t *num_components,
                          bool *boot_complete)
{
    if (!g_pqc_boot_ctx)
        return;

    if (verified)       *verified = g_pqc_boot_ctx->total_verified;
    if (failed)         *failed = g_pqc_boot_ctx->total_failed;
    if (skipped)        *skipped = g_pqc_boot_ctx->total_skipped;
    if (num_components) *num_components = g_pqc_boot_ctx->comp_count;
    if (boot_complete)  *boot_complete = g_pqc_boot_ctx->boot_complete;
}
