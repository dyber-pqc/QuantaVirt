/* ===========================================================================
 * QuantaVirt Hypervisor - Signature Verification Primitives
 * File: security/secure_boot/signature_verify.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Signature verification primitives supporting both classical (for legacy
 * compatibility) and post-quantum (ML-DSA) signature algorithms. Provides
 * a unified interface for verifying signatures on boot components, firmware
 * images, and certificates.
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

#define SIG_MAX_KEYS            32
#define SIG_MAX_NAME_LEN        64
#define SIG_DIGEST_SIZE         SHA3_256_DIGEST_SIZE
#define SIG_MAX_DATA_SIZE       (16 * 1024 * 1024)  /* 16 MB max */

/* Signature algorithm types */
#define SIG_ALG_MLDSA_44        0x01
#define SIG_ALG_MLDSA_65        0x02
#define SIG_ALG_MLDSA_87        0x03

/* Key trust levels */
#define SIG_TRUST_ROOT          0x01    /* Root of trust key */
#define SIG_TRUST_PLATFORM      0x02    /* Platform vendor key */
#define SIG_TRUST_OWNER         0x03    /* Owner-enrolled key */
#define SIG_TRUST_GUEST         0x04    /* Guest-provided key */

/* Key states */
#define SIG_KEY_ACTIVE          0x01
#define SIG_KEY_REVOKED         0x02
#define SIG_KEY_EXPIRED         0x03

/* Verification results */
#define SIG_VERIFY_OK           0
#define SIG_VERIFY_FAIL         1
#define SIG_VERIFY_KEY_REVOKED  2
#define SIG_VERIFY_KEY_EXPIRED  3
#define SIG_VERIFY_ALG_MISMATCH 4

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Signature verification key
 */
typedef struct {
    uint32_t            key_id;
    bool                active;
    uint32_t            algorithm;
    uint32_t            trust_level;
    uint32_t            state;
    char                name[SIG_MAX_NAME_LEN];
    uint8_t             pk_data[MLDSA_MAX_PUBLICKEYBYTES];
    size_t              pk_len;
    uint8_t             pk_digest[SIG_DIGEST_SIZE];
    uint64_t            created;
    uint64_t            expires;
    uint64_t            verify_count;
} sig_verify_key_t;

/**
 * Signature verification request
 */
typedef struct {
    const uint8_t       *data;
    size_t              data_len;
    const uint8_t       *signature;
    size_t              sig_len;
    uint32_t            key_id;
    uint32_t            algorithm;
} sig_verify_request_t;

/**
 * Signature verification result
 */
typedef struct {
    uint32_t            status;
    uint32_t            key_id;
    uint32_t            algorithm;
    uint8_t             data_digest[SIG_DIGEST_SIZE];
    uint64_t            timestamp;
} sig_verify_result_t;

/**
 * Signature verification context
 */
typedef struct {
    bool                initialized;
    sig_verify_key_t    keys[SIG_MAX_KEYS];
    uint32_t            key_count;
    uint32_t            next_key_id;
    uint64_t            total_verifications;
    uint64_t            successful;
    uint64_t            failed;
    uint64_t            revoked_rejections;
} sig_verify_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static sig_verify_ctx_t *g_sig_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t sig_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static sig_verify_key_t *sig_find_key(uint32_t key_id)
{
    uint32_t i;

    if (!g_sig_ctx)
        return NULL;

    for (i = 0; i < g_sig_ctx->key_count; i++) {
        if (g_sig_ctx->keys[i].key_id == key_id &&
            g_sig_ctx->keys[i].active)
            return &g_sig_ctx->keys[i];
    }

    return NULL;
}

/**
 * Map algorithm ID to ML-DSA variant
 */
static mldsa_variant_t sig_alg_to_variant(uint32_t algorithm)
{
    switch (algorithm) {
    case SIG_ALG_MLDSA_44:  return MLDSA_VARIANT_44;
    case SIG_ALG_MLDSA_65:  return MLDSA_VARIANT_65;
    case SIG_ALG_MLDSA_87:  return MLDSA_VARIANT_87;
    default:                return MLDSA_VARIANT_65;
    }
}

/**
 * Compute digest of public key for identification
 */
static int sig_compute_pk_digest(const uint8_t *pk, size_t pk_len,
                                  uint8_t *digest)
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, pk, pk_len);
    sha3_final(&ctx, digest);

    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the signature verification subsystem
 *
 * @return  0 on success, negative on error
 */
int sig_verify_init(void)
{
    if (g_sig_ctx) {
        pr_warn("sig_verify: already initialized\n");
        return -EALREADY;
    }

    g_sig_ctx = kzalloc(sizeof(sig_verify_ctx_t), 0);
    if (!g_sig_ctx) {
        pr_err("sig_verify: failed to allocate context\n");
        return -ENOMEM;
    }

    g_sig_ctx->next_key_id = 1;
    g_sig_ctx->initialized = true;

    pr_info("sig_verify: initialized\n");
    return 0;
}

/**
 * Shutdown the signature verification subsystem
 */
void sig_verify_shutdown(void)
{
    uint32_t i;

    if (!g_sig_ctx)
        return;

    /* Securely wipe all key material */
    for (i = 0; i < g_sig_ctx->key_count; i++) {
        crypto_secure_zero(&g_sig_ctx->keys[i],
                           sizeof(sig_verify_key_t));
    }

    kfree(g_sig_ctx);
    g_sig_ctx = NULL;

    pr_info("sig_verify: shutdown complete\n");
}

/* ===========================================================================
 * Key Management
 * ===========================================================================
 */

/**
 * Enroll a verification key
 *
 * @param name          Key name
 * @param algorithm     Signature algorithm
 * @param trust_level   Key trust level
 * @param pk            Public key data
 * @param pk_len        Public key length
 * @param key_id        Output: assigned key ID
 * @return              0 on success, negative on error
 */
int sig_verify_enroll_key(const char *name, uint32_t algorithm,
                           uint32_t trust_level,
                           const uint8_t *pk, size_t pk_len,
                           uint32_t *key_id)
{
    sig_verify_key_t *key;
    mldsa_variant_t variant;
    size_t expected_len;
    int ret;

    if (!g_sig_ctx || !g_sig_ctx->initialized)
        return -EINVAL;

    if (!name || !pk || !key_id)
        return -EINVAL;

    if (g_sig_ctx->key_count >= SIG_MAX_KEYS)
        return -ENOSPC;

    /* Validate algorithm and key length */
    variant = sig_alg_to_variant(algorithm);
    expected_len = mldsa_pk_bytes(variant);
    if (pk_len != expected_len) {
        pr_err("sig_verify: key size mismatch: got %zu, expected %zu\n",
               pk_len, expected_len);
        return -EINVAL;
    }

    key = &g_sig_ctx->keys[g_sig_ctx->key_count];
    crypto_secure_zero(key, sizeof(sig_verify_key_t));

    key->key_id = g_sig_ctx->next_key_id++;
    key->active = true;
    key->algorithm = algorithm;
    key->trust_level = trust_level;
    key->state = SIG_KEY_ACTIVE;
    key->pk_len = pk_len;
    key->created = sig_get_timestamp();
    key->expires = 0;  /* No expiry by default */

    memcpy(key->pk_data, pk, pk_len);

    /* Compute key digest for identification */
    ret = sig_compute_pk_digest(pk, pk_len, key->pk_digest);
    if (ret != 0) {
        crypto_secure_zero(key, sizeof(sig_verify_key_t));
        return ret;
    }

    size_t name_len = strlen(name);
    if (name_len >= SIG_MAX_NAME_LEN)
        name_len = SIG_MAX_NAME_LEN - 1;
    memcpy(key->name, name, name_len);

    *key_id = key->key_id;
    g_sig_ctx->key_count++;

    pr_info("sig_verify: enrolled key '%s' id=%u alg=%u trust=%u\n",
            name, key->key_id, algorithm, trust_level);
    return 0;
}

/**
 * Revoke a verification key
 *
 * @param key_id    Key ID to revoke
 * @return          0 on success, negative on error
 */
int sig_verify_revoke_key(uint32_t key_id)
{
    sig_verify_key_t *key;

    key = sig_find_key(key_id);
    if (!key)
        return -ENOENT;

    key->state = SIG_KEY_REVOKED;
    pr_info("sig_verify: revoked key id=%u '%s'\n", key_id, key->name);
    return 0;
}

/**
 * Set key expiry time
 *
 * @param key_id    Key ID
 * @param expires   Expiry timestamp (0 = no expiry)
 * @return          0 on success, negative on error
 */
int sig_verify_set_expiry(uint32_t key_id, uint64_t expires)
{
    sig_verify_key_t *key;

    key = sig_find_key(key_id);
    if (!key)
        return -ENOENT;

    key->expires = expires;
    return 0;
}

/* ===========================================================================
 * Signature Verification
 * ===========================================================================
 */

/**
 * Verify a signature
 *
 * @param request   Verification request
 * @param result    Output: verification result
 * @return          0 on success (check result->status), negative on error
 */
int sig_verify_signature(const sig_verify_request_t *request,
                          sig_verify_result_t *result)
{
    sig_verify_key_t *key;
    mldsa_variant_t variant;
    uint64_t now;
    int ret;

    if (!g_sig_ctx || !g_sig_ctx->initialized)
        return -EINVAL;

    if (!request || !result)
        return -EINVAL;

    if (!request->data || !request->signature)
        return -EINVAL;

    if (request->data_len > SIG_MAX_DATA_SIZE)
        return -EINVAL;

    crypto_secure_zero(result, sizeof(sig_verify_result_t));
    g_sig_ctx->total_verifications++;

    now = sig_get_timestamp();
    result->timestamp = now;

    /* Find the key */
    key = sig_find_key(request->key_id);
    if (!key) {
        result->status = SIG_VERIFY_FAIL;
        g_sig_ctx->failed++;
        pr_debug("sig_verify: key %u not found\n", request->key_id);
        return 0;
    }

    /* Check key state */
    if (key->state == SIG_KEY_REVOKED) {
        result->status = SIG_VERIFY_KEY_REVOKED;
        result->key_id = key->key_id;
        g_sig_ctx->revoked_rejections++;
        g_sig_ctx->failed++;
        pr_warn("sig_verify: key %u is revoked\n", request->key_id);
        return 0;
    }

    if (key->expires > 0 && now > key->expires) {
        key->state = SIG_KEY_EXPIRED;
        result->status = SIG_VERIFY_KEY_EXPIRED;
        result->key_id = key->key_id;
        g_sig_ctx->failed++;
        pr_warn("sig_verify: key %u has expired\n", request->key_id);
        return 0;
    }

    /* Algorithm check */
    if (request->algorithm != key->algorithm) {
        result->status = SIG_VERIFY_ALG_MISMATCH;
        result->key_id = key->key_id;
        g_sig_ctx->failed++;
        return 0;
    }

    /* Compute data digest */
    crypto_sha3_256(request->data, request->data_len,
                    result->data_digest);

    /* Perform ML-DSA verification */
    variant = sig_alg_to_variant(key->algorithm);
    ret = mldsa_verify(variant, request->data, request->data_len,
                       request->signature, request->sig_len,
                       key->pk_data);
    if (ret != PQC_SUCCESS) {
        result->status = SIG_VERIFY_FAIL;
        result->key_id = key->key_id;
        result->algorithm = key->algorithm;
        g_sig_ctx->failed++;
        pr_debug("sig_verify: verification failed for key %u\n",
                 request->key_id);
        return 0;
    }

    result->status = SIG_VERIFY_OK;
    result->key_id = key->key_id;
    result->algorithm = key->algorithm;
    key->verify_count++;
    g_sig_ctx->successful++;

    return 0;
}

/**
 * Convenience: verify data against a specific key
 *
 * @param key_id        Key to verify against
 * @param data          Data that was signed
 * @param data_len      Length of data
 * @param signature     Signature bytes
 * @param sig_len       Signature length
 * @return              0 if valid, -EACCES if invalid, negative on error
 */
int sig_verify_check(uint32_t key_id, const uint8_t *data, size_t data_len,
                      const uint8_t *signature, size_t sig_len)
{
    sig_verify_key_t *key;
    sig_verify_request_t req;
    sig_verify_result_t result;
    int ret;

    key = sig_find_key(key_id);
    if (!key)
        return -ENOENT;

    crypto_secure_zero(&req, sizeof(req));
    req.data = data;
    req.data_len = data_len;
    req.signature = signature;
    req.sig_len = sig_len;
    req.key_id = key_id;
    req.algorithm = key->algorithm;

    ret = sig_verify_signature(&req, &result);
    if (ret != 0)
        return ret;

    return result.status == SIG_VERIFY_OK ? 0 : -EACCES;
}

/**
 * Get key information by ID
 *
 * @param key_id        Key ID
 * @param name          Output: key name (caller-allocated, SIG_MAX_NAME_LEN)
 * @param algorithm     Output: algorithm
 * @param trust_level   Output: trust level
 * @param state         Output: key state
 * @param pk_digest     Output: public key digest (caller-allocated, SIG_DIGEST_SIZE)
 * @return              0 on success, negative on error
 */
int sig_verify_get_key_info(uint32_t key_id, char *name,
                             uint32_t *algorithm, uint32_t *trust_level,
                             uint32_t *state, uint8_t *pk_digest)
{
    sig_verify_key_t *key;

    key = sig_find_key(key_id);
    if (!key)
        return -ENOENT;

    if (name)        memcpy(name, key->name, SIG_MAX_NAME_LEN);
    if (algorithm)   *algorithm = key->algorithm;
    if (trust_level) *trust_level = key->trust_level;
    if (state)       *state = key->state;
    if (pk_digest)   memcpy(pk_digest, key->pk_digest, SIG_DIGEST_SIZE);

    return 0;
}

/**
 * Get signature verification statistics
 */
void sig_verify_get_stats(uint64_t *total, uint64_t *successful,
                           uint64_t *failed, uint64_t *revoked,
                           uint32_t *num_keys)
{
    if (!g_sig_ctx)
        return;

    if (total)      *total = g_sig_ctx->total_verifications;
    if (successful) *successful = g_sig_ctx->successful;
    if (failed)     *failed = g_sig_ctx->failed;
    if (revoked)    *revoked = g_sig_ctx->revoked_rejections;
    if (num_keys)   *num_keys = g_sig_ctx->key_count;
}
