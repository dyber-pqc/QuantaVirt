/* ===========================================================================
 * QuantaVirt Hypervisor - Attestation Core Framework
 * File: security/attestation/attestation_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Core attestation framework that coordinates VM measurements, quote
 * generation, and remote attestation. Provides the top-level API for
 * platform attestation operations.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mldsa.h>
#include <pqc/sha3.h>
#include <pqc/keystore.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define ATTEST_CORE_MAX_POLICIES    16
#define ATTEST_CORE_MAX_VERIFIERS   8
#define ATTEST_CORE_DIGEST_SIZE     SHA3_256_DIGEST_SIZE
#define ATTEST_CORE_NONCE_SIZE      32

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Attestation state
 */
typedef enum {
    ATTEST_STATE_UNINIT     = 0,
    ATTEST_STATE_READY      = 1,
    ATTEST_STATE_ATTESTING  = 2,
    ATTEST_STATE_VERIFIED   = 3,
    ATTEST_STATE_FAILED     = 4,
} attest_state_t;

/**
 * Attestation policy - defines what must be measured
 */
typedef struct {
    uint32_t            policy_id;
    bool                active;
    uint32_t            required_pcrs;
    uint8_t             expected_values[24][ATTEST_CORE_DIGEST_SIZE];
    bool                pcr_has_expected[24];
    bool                require_fresh_nonce;
    uint32_t            max_quote_age;
    mldsa_variant_t     required_sig_algorithm;
    char                name[64];
} attest_policy_t;

/**
 * Registered verifier (remote party)
 */
typedef struct {
    uint32_t            verifier_id;
    bool                active;
    uint8_t             public_key[MLDSA_MAX_PUBLICKEYBYTES];
    size_t              pk_len;
    mldsa_variant_t     variant;
    uint64_t            registered;
    uint64_t            last_verified;
    uint32_t            verify_count;
    char                name[64];
} attest_verifier_t;

/**
 * Attestation result
 */
typedef struct {
    bool                success;
    uint32_t            policy_id;
    uint32_t            verifier_id;
    uint64_t            timestamp;
    uint8_t             quote_digest[ATTEST_CORE_DIGEST_SIZE];
    uint32_t            failed_pcr;
    char                failure_reason[128];
} attest_result_t;

/**
 * Attestation core context
 */
typedef struct {
    bool                initialized;
    attest_state_t      state;
    attest_policy_t     policies[ATTEST_CORE_MAX_POLICIES];
    uint32_t            policy_count;
    uint32_t            next_policy_id;
    attest_verifier_t   verifiers[ATTEST_CORE_MAX_VERIFIERS];
    uint32_t            verifier_count;
    uint32_t            next_verifier_id;
    attest_result_t     last_result;
    uint8_t             platform_hash[ATTEST_CORE_DIGEST_SIZE];
    uint64_t            attestations_performed;
    uint64_t            attestations_passed;
    uint64_t            attestations_failed;
} attest_core_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static attest_core_ctx_t *g_attest_core_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static attest_policy_t *attest_core_find_policy(uint32_t policy_id)
{
    uint32_t i;

    if (!g_attest_core_ctx)
        return NULL;

    for (i = 0; i < g_attest_core_ctx->policy_count; i++) {
        if (g_attest_core_ctx->policies[i].policy_id == policy_id &&
            g_attest_core_ctx->policies[i].active)
            return &g_attest_core_ctx->policies[i];
    }

    return NULL;
}

static attest_verifier_t *attest_core_find_verifier(uint32_t verifier_id)
{
    uint32_t i;

    if (!g_attest_core_ctx)
        return NULL;

    for (i = 0; i < g_attest_core_ctx->verifier_count; i++) {
        if (g_attest_core_ctx->verifiers[i].verifier_id == verifier_id &&
            g_attest_core_ctx->verifiers[i].active)
            return &g_attest_core_ctx->verifiers[i];
    }

    return NULL;
}

static uint64_t attest_core_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the attestation core
 *
 * @return 0 on success, negative on error
 */
int attest_core_init(void)
{
    if (g_attest_core_ctx) {
        pr_warn("attest_core: already initialized\n");
        return -EALREADY;
    }

    g_attest_core_ctx = kzalloc(sizeof(attest_core_ctx_t), 0);
    if (!g_attest_core_ctx) {
        pr_err("attest_core: failed to allocate context\n");
        return -ENOMEM;
    }

    g_attest_core_ctx->next_policy_id = 1;
    g_attest_core_ctx->next_verifier_id = 1;
    g_attest_core_ctx->state = ATTEST_STATE_READY;
    g_attest_core_ctx->initialized = true;

    /* Compute initial platform hash */
    crypto_sha3_256((const uint8_t *)"quantavirt-platform-v1", 22,
                    g_attest_core_ctx->platform_hash);

    pr_info("attest_core: initialized successfully\n");
    return 0;
}

/**
 * Shutdown the attestation core
 */
void attest_core_shutdown(void)
{
    if (!g_attest_core_ctx)
        return;

    crypto_secure_zero(g_attest_core_ctx, sizeof(attest_core_ctx_t));
    kfree(g_attest_core_ctx);
    g_attest_core_ctx = NULL;

    pr_info("attest_core: shutdown complete\n");
}

/* ===========================================================================
 * Policy Management
 * ===========================================================================
 */

/**
 * Create an attestation policy
 *
 * @param name              Policy name
 * @param required_pcrs     Bitmask of required PCRs
 * @param sig_algorithm     Required signature algorithm
 * @param policy_id         Output: policy ID
 * @return                  0 on success, negative on error
 */
int attest_core_create_policy(const char *name, uint32_t required_pcrs,
                               mldsa_variant_t sig_algorithm,
                               uint32_t *policy_id)
{
    attest_policy_t *policy;

    if (!g_attest_core_ctx || !g_attest_core_ctx->initialized)
        return -EINVAL;

    if (!name || !policy_id)
        return -EINVAL;

    if (g_attest_core_ctx->policy_count >= ATTEST_CORE_MAX_POLICIES)
        return -ENOSPC;

    policy = &g_attest_core_ctx->policies[g_attest_core_ctx->policy_count];
    crypto_secure_zero(policy, sizeof(attest_policy_t));

    policy->policy_id = g_attest_core_ctx->next_policy_id++;
    policy->active = true;
    policy->required_pcrs = required_pcrs;
    policy->required_sig_algorithm = sig_algorithm;
    policy->require_fresh_nonce = true;
    policy->max_quote_age = 300;

    size_t name_len = strlen(name);
    if (name_len >= 64)
        name_len = 63;
    memcpy(policy->name, name, name_len);

    *policy_id = policy->policy_id;
    g_attest_core_ctx->policy_count++;

    pr_info("attest_core: created policy '%s' id=%u\n", name, policy->policy_id);
    return 0;
}

/**
 * Set expected PCR value for a policy
 *
 * @param policy_id     Policy ID
 * @param pcr_index     PCR index
 * @param expected      Expected PCR value
 * @return              0 on success, negative on error
 */
int attest_core_set_expected_pcr(uint32_t policy_id, uint32_t pcr_index,
                                  const uint8_t expected[ATTEST_CORE_DIGEST_SIZE])
{
    attest_policy_t *policy;

    if (!expected || pcr_index >= 24)
        return -EINVAL;

    policy = attest_core_find_policy(policy_id);
    if (!policy)
        return -ENOENT;

    memcpy(policy->expected_values[pcr_index], expected,
           ATTEST_CORE_DIGEST_SIZE);
    policy->pcr_has_expected[pcr_index] = true;

    return 0;
}

/**
 * Delete an attestation policy
 *
 * @param policy_id     Policy ID to delete
 * @return              0 on success, negative on error
 */
int attest_core_delete_policy(uint32_t policy_id)
{
    attest_policy_t *policy;

    policy = attest_core_find_policy(policy_id);
    if (!policy)
        return -ENOENT;

    policy->active = false;
    pr_info("attest_core: deleted policy id=%u\n", policy_id);
    return 0;
}

/* ===========================================================================
 * Verifier Management
 * ===========================================================================
 */

/**
 * Register a remote verifier
 *
 * @param name      Verifier name
 * @param pk        ML-DSA public key
 * @param pk_len    Public key length
 * @param variant   ML-DSA variant
 * @param verifier_id Output: verifier ID
 * @return          0 on success, negative on error
 */
int attest_core_register_verifier(const char *name, const uint8_t *pk,
                                   size_t pk_len, mldsa_variant_t variant,
                                   uint32_t *verifier_id)
{
    attest_verifier_t *verifier;

    if (!g_attest_core_ctx || !g_attest_core_ctx->initialized)
        return -EINVAL;

    if (!name || !pk || !verifier_id)
        return -EINVAL;

    if (pk_len != mldsa_pk_bytes(variant))
        return -EINVAL;

    if (g_attest_core_ctx->verifier_count >= ATTEST_CORE_MAX_VERIFIERS)
        return -ENOSPC;

    verifier = &g_attest_core_ctx->verifiers[g_attest_core_ctx->verifier_count];
    crypto_secure_zero(verifier, sizeof(attest_verifier_t));

    verifier->verifier_id = g_attest_core_ctx->next_verifier_id++;
    verifier->active = true;
    verifier->variant = variant;
    verifier->pk_len = pk_len;
    memcpy(verifier->public_key, pk, pk_len);
    verifier->registered = attest_core_get_timestamp();

    size_t name_len = strlen(name);
    if (name_len >= 64)
        name_len = 63;
    memcpy(verifier->name, name, name_len);

    *verifier_id = verifier->verifier_id;
    g_attest_core_ctx->verifier_count++;

    pr_info("attest_core: registered verifier '%s' id=%u\n",
            name, verifier->verifier_id);
    return 0;
}

/**
 * Unregister a verifier
 *
 * @param verifier_id   Verifier ID to remove
 * @return              0 on success, negative on error
 */
int attest_core_unregister_verifier(uint32_t verifier_id)
{
    attest_verifier_t *verifier;

    verifier = attest_core_find_verifier(verifier_id);
    if (!verifier)
        return -ENOENT;

    crypto_secure_zero(verifier->public_key, sizeof(verifier->public_key));
    verifier->active = false;

    pr_info("attest_core: unregistered verifier id=%u\n", verifier_id);
    return 0;
}

/* ===========================================================================
 * Attestation Operations
 * ===========================================================================
 */

/**
 * Perform local attestation check against a policy
 *
 * Reads current PCR values and compares against the policy expectations.
 *
 * @param policy_id     Policy to check against
 * @param pcr_values    Array of current PCR values [24][32]
 * @param result        Output: attestation result
 * @return              0 on success (even if attestation fails), negative on error
 */
int attest_core_check_policy(uint32_t policy_id,
                              const uint8_t pcr_values[][ATTEST_CORE_DIGEST_SIZE],
                              attest_result_t *result)
{
    attest_policy_t *policy;
    uint32_t i;

    if (!g_attest_core_ctx || !g_attest_core_ctx->initialized)
        return -EINVAL;

    if (!pcr_values || !result)
        return -EINVAL;

    policy = attest_core_find_policy(policy_id);
    if (!policy)
        return -ENOENT;

    crypto_secure_zero(result, sizeof(attest_result_t));
    result->policy_id = policy_id;
    result->timestamp = attest_core_get_timestamp();

    /* Check each required PCR */
    for (i = 0; i < 24; i++) {
        if (!(policy->required_pcrs & (1u << i)))
            continue;

        if (!policy->pcr_has_expected[i])
            continue;

        if (crypto_secure_compare(pcr_values[i],
                                  policy->expected_values[i],
                                  ATTEST_CORE_DIGEST_SIZE) != 0) {
            result->success = false;
            result->failed_pcr = i;
            snprintf(result->failure_reason, sizeof(result->failure_reason),
                     "PCR %u value mismatch", i);

            g_attest_core_ctx->attestations_performed++;
            g_attest_core_ctx->attestations_failed++;

            pr_warn("attest_core: policy %u failed on PCR %u\n",
                    policy_id, i);
            return 0;
        }
    }

    /* Compute quote digest from PCR values */
    sha3_ctx_t ctx;
    sha3_256_init(&ctx);
    for (i = 0; i < 24; i++) {
        if (policy->required_pcrs & (1u << i))
            sha3_update(&ctx, pcr_values[i], ATTEST_CORE_DIGEST_SIZE);
    }
    sha3_final(&ctx, result->quote_digest);

    result->success = true;
    g_attest_core_ctx->attestations_performed++;
    g_attest_core_ctx->attestations_passed++;
    memcpy(&g_attest_core_ctx->last_result, result, sizeof(attest_result_t));

    pr_debug("attest_core: policy %u check passed\n", policy_id);
    return 0;
}

/**
 * Get the last attestation result
 *
 * @param result    Output: last result
 * @return          0 on success
 */
int attest_core_get_last_result(attest_result_t *result)
{
    if (!g_attest_core_ctx || !result)
        return -EINVAL;

    memcpy(result, &g_attest_core_ctx->last_result, sizeof(attest_result_t));
    return 0;
}

/**
 * Get attestation core statistics
 */
void attest_core_get_stats(uint64_t *performed, uint64_t *passed,
                            uint64_t *failed, uint32_t *num_policies,
                            uint32_t *num_verifiers)
{
    if (!g_attest_core_ctx)
        return;

    if (performed)
        *performed = g_attest_core_ctx->attestations_performed;
    if (passed)
        *passed = g_attest_core_ctx->attestations_passed;
    if (failed)
        *failed = g_attest_core_ctx->attestations_failed;
    if (num_policies)
        *num_policies = g_attest_core_ctx->policy_count;
    if (num_verifiers)
        *num_verifiers = g_attest_core_ctx->verifier_count;
}
