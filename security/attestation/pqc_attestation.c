/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Remote Attestation
 * File: security/attestation/pqc_attestation.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Remote attestation using post-quantum cryptography. Generates attestation
 * key pairs via ML-DSA, creates quotes with platform measurements, verifies
 * quotes, and implements nonce-based challenge-response protocols.
 *
 * Reference: FIPS 204 - ML-DSA
 * Reference: TCG TPM 2.0 Attestation Architecture
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mldsa.h>
#include <pqc/keystore.h>
#include <pqc/qrng.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PQC_ATTEST_MAX_KEYS         16
#define PQC_ATTEST_NONCE_SIZE       32
#define PQC_ATTEST_DIGEST_SIZE      SHA3_256_DIGEST_SIZE
#define PQC_ATTEST_MAX_PCRS         24
#define PQC_ATTEST_MAX_QUOTE_SIZE   8192
#define PQC_ATTEST_MAGIC            0x51564154  /* "QVAT" */
#define PQC_ATTEST_VERSION          1
#define PQC_ATTEST_CHALLENGE_TIMEOUT 30  /* seconds */

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Attestation key entry
 */
typedef struct {
    uint32_t            id;
    bool                active;
    mldsa_variant_t     variant;
    uint8_t             public_key[MLDSA_MAX_PUBLICKEYBYTES];
    uint8_t             secret_key[MLDSA_MAX_SECRETKEYBYTES];
    size_t              pk_len;
    size_t              sk_len;
    uint64_t            created;
    uint64_t            last_used;
    uint32_t            use_count;
    uint8_t             key_hash[PQC_ATTEST_DIGEST_SIZE];
} pqc_attest_key_t;

/**
 * Platform identity for attestation quotes
 */
typedef struct {
    uint8_t             platform_id[PQC_ATTEST_DIGEST_SIZE];
    uint8_t             firmware_version[16];
    uint8_t             hypervisor_version[16];
    uint32_t            security_version;
    uint32_t            flags;
} pqc_platform_identity_t;

/**
 * Attestation quote header
 */
typedef struct {
    uint32_t            magic;
    uint32_t            version;
    uint32_t            quote_size;
    uint32_t            ak_id;
    mldsa_variant_t     sig_algorithm;
    uint8_t             nonce[PQC_ATTEST_NONCE_SIZE];
    uint64_t            timestamp;
    pqc_platform_identity_t identity;
    uint8_t             pcr_digest[PQC_ATTEST_DIGEST_SIZE];
    uint32_t            pcr_count;
    uint32_t            measurement_digest_offset;
    uint32_t            signature_offset;
    uint32_t            signature_size;
} pqc_quote_header_t;

/**
 * Challenge-response session
 */
typedef struct {
    uint32_t            session_id;
    bool                active;
    uint8_t             nonce[PQC_ATTEST_NONCE_SIZE];
    uint64_t            created;
    uint64_t            expires;
    uint32_t            ak_id;
    bool                completed;
} pqc_challenge_session_t;

/**
 * PQC attestation context
 */
typedef struct {
    bool                        initialized;
    pqc_attest_key_t            keys[PQC_ATTEST_MAX_KEYS];
    uint32_t                    key_count;
    uint32_t                    next_key_id;
    pqc_platform_identity_t     platform_id;
    pqc_challenge_session_t     sessions[PQC_ATTEST_MAX_KEYS];
    uint32_t                    session_count;
    uint32_t                    next_session_id;
    uint64_t                    quotes_generated;
    uint64_t                    quotes_verified;
    uint64_t                    challenges_issued;
    uint64_t                    challenges_completed;
} pqc_attest_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static pqc_attest_ctx_t *g_pqc_attest_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

/**
 * Find attestation key by ID
 */
static pqc_attest_key_t *pqc_attest_find_key(uint32_t ak_id)
{
    uint32_t i;

    if (!g_pqc_attest_ctx)
        return NULL;

    for (i = 0; i < g_pqc_attest_ctx->key_count; i++) {
        if (g_pqc_attest_ctx->keys[i].id == ak_id &&
            g_pqc_attest_ctx->keys[i].active)
            return &g_pqc_attest_ctx->keys[i];
    }

    return NULL;
}

/**
 * Find challenge session by ID
 */
static pqc_challenge_session_t *pqc_attest_find_session(uint32_t session_id)
{
    uint32_t i;

    if (!g_pqc_attest_ctx)
        return NULL;

    for (i = 0; i < g_pqc_attest_ctx->session_count; i++) {
        if (g_pqc_attest_ctx->sessions[i].session_id == session_id &&
            g_pqc_attest_ctx->sessions[i].active)
            return &g_pqc_attest_ctx->sessions[i];
    }

    return NULL;
}

/**
 * Compute hash of attestation key for identification
 */
static int pqc_attest_hash_key(const uint8_t *pk, size_t pk_len,
                                uint8_t hash[PQC_ATTEST_DIGEST_SIZE])
{
    if (!pk || pk_len == 0 || !hash)
        return -EINVAL;

    sha3_256(pk, pk_len, hash);
    return 0;
}

/**
 * Get current timestamp (platform-specific)
 */
static uint64_t pqc_attest_get_timestamp(void)
{
    /* Platform-specific timestamp retrieval */
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Collect PCR values into a digest
 */
static int pqc_attest_collect_pcr_digest(uint8_t digest[PQC_ATTEST_DIGEST_SIZE],
                                          uint32_t *pcr_count)
{
    sha3_ctx_t ctx;
    uint32_t i;
    uint8_t pcr_value[PQC_ATTEST_DIGEST_SIZE];

    sha3_256_init(&ctx);

    /*
     * Collect PCR values from the measurement subsystem.
     * Each PCR is a SHA3-256 hash representing a measurement chain.
     */
    *pcr_count = 0;
    for (i = 0; i < PQC_ATTEST_MAX_PCRS; i++) {
        /* In a real implementation, read PCR[i] from TPM/vTPM */
        crypto_secure_zero(pcr_value, sizeof(pcr_value));
        pcr_value[0] = (uint8_t)(i & 0xFF);
        pcr_value[1] = (uint8_t)((i >> 8) & 0xFF);

        sha3_update(&ctx, pcr_value, sizeof(pcr_value));
        (*pcr_count)++;
    }

    sha3_final(&ctx, digest);
    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the PQC attestation subsystem
 *
 * @return 0 on success, negative on error
 */
int pqc_attest_init(void)
{
    if (g_pqc_attest_ctx) {
        pr_warn("pqc_attest: already initialized\n");
        return -EALREADY;
    }

    g_pqc_attest_ctx = kzalloc(sizeof(pqc_attest_ctx_t), 0);
    if (!g_pqc_attest_ctx) {
        pr_err("pqc_attest: failed to allocate context\n");
        return -ENOMEM;
    }

    g_pqc_attest_ctx->next_key_id = 1;
    g_pqc_attest_ctx->next_session_id = 1;

    /* Initialize platform identity */
    crypto_random_bytes(g_pqc_attest_ctx->platform_id.platform_id,
                        PQC_ATTEST_DIGEST_SIZE);
    g_pqc_attest_ctx->platform_id.security_version = 1;

    g_pqc_attest_ctx->initialized = true;
    pr_info("pqc_attest: initialized successfully\n");
    return 0;
}

/**
 * Shutdown the PQC attestation subsystem
 */
void pqc_attest_shutdown(void)
{
    uint32_t i;

    if (!g_pqc_attest_ctx)
        return;

    /* Securely zeroize all key material */
    for (i = 0; i < g_pqc_attest_ctx->key_count; i++) {
        crypto_secure_zero(g_pqc_attest_ctx->keys[i].secret_key,
                           sizeof(g_pqc_attest_ctx->keys[i].secret_key));
        crypto_secure_zero(g_pqc_attest_ctx->keys[i].public_key,
                           sizeof(g_pqc_attest_ctx->keys[i].public_key));
    }

    crypto_secure_zero(g_pqc_attest_ctx, sizeof(pqc_attest_ctx_t));
    kfree(g_pqc_attest_ctx);
    g_pqc_attest_ctx = NULL;

    pr_info("pqc_attest: shutdown complete\n");
}

/* ===========================================================================
 * Attestation Key Management
 * ===========================================================================
 */

/**
 * Generate a new attestation key pair using ML-DSA
 *
 * @param variant   ML-DSA variant (44/65/87)
 * @param ak_id     Output: attestation key ID
 * @return          0 on success, negative on error
 */
int pqc_attest_generate_key(mldsa_variant_t variant, uint32_t *ak_id)
{
    pqc_attest_key_t *key;
    int ret;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    if (!ak_id)
        return -EINVAL;

    if (g_pqc_attest_ctx->key_count >= PQC_ATTEST_MAX_KEYS) {
        pr_err("pqc_attest: key store full\n");
        return -ENOSPC;
    }

    key = &g_pqc_attest_ctx->keys[g_pqc_attest_ctx->key_count];
    crypto_secure_zero(key, sizeof(pqc_attest_key_t));

    key->variant = variant;
    key->pk_len = mldsa_pk_bytes(variant);
    key->sk_len = mldsa_sk_bytes(variant);

    ret = mldsa_keypair_generate(variant, key->public_key, key->secret_key);
    if (ret != 0) {
        pr_err("pqc_attest: ML-DSA keygen failed: %d\n", ret);
        crypto_secure_zero(key, sizeof(pqc_attest_key_t));
        return -EIO;
    }

    ret = pqc_attest_hash_key(key->public_key, key->pk_len, key->key_hash);
    if (ret != 0) {
        crypto_secure_zero(key, sizeof(pqc_attest_key_t));
        return ret;
    }

    key->id = g_pqc_attest_ctx->next_key_id++;
    key->active = true;
    key->created = pqc_attest_get_timestamp();

    *ak_id = key->id;
    g_pqc_attest_ctx->key_count++;

    pr_info("pqc_attest: generated ML-DSA-%s key id=%u\n",
            variant == MLDSA_VARIANT_44 ? "44" :
            variant == MLDSA_VARIANT_65 ? "65" : "87", key->id);

    return 0;
}

/**
 * Get the public key for an attestation key
 *
 * @param ak_id     Attestation key ID
 * @param pk        Output: public key buffer
 * @param pk_len    Input: buffer size, Output: actual size
 * @return          0 on success, negative on error
 */
int pqc_attest_get_public_key(uint32_t ak_id, uint8_t *pk, size_t *pk_len)
{
    pqc_attest_key_t *key;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    if (!pk || !pk_len)
        return -EINVAL;

    key = pqc_attest_find_key(ak_id);
    if (!key) {
        pr_err("pqc_attest: key %u not found\n", ak_id);
        return -ENOENT;
    }

    if (*pk_len < key->pk_len)
        return -ENOSPC;

    memcpy(pk, key->public_key, key->pk_len);
    *pk_len = key->pk_len;

    return 0;
}

/**
 * Revoke an attestation key
 *
 * @param ak_id     Attestation key ID to revoke
 * @return          0 on success, negative on error
 */
int pqc_attest_revoke_key(uint32_t ak_id)
{
    pqc_attest_key_t *key;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    key = pqc_attest_find_key(ak_id);
    if (!key)
        return -ENOENT;

    crypto_secure_zero(key->secret_key, sizeof(key->secret_key));
    key->active = false;

    pr_info("pqc_attest: revoked key id=%u\n", ak_id);
    return 0;
}

/* ===========================================================================
 * Quote Generation
 * ===========================================================================
 */

/**
 * Create an attestation quote
 *
 * Packages platform identity, PCR values, and measurement digest,
 * then signs with ML-DSA attestation key.
 *
 * @param ak_id         Attestation key ID for signing
 * @param nonce         Nonce from challenger (PQC_ATTEST_NONCE_SIZE bytes)
 * @param extra_data    Optional extra data to include
 * @param extra_len     Length of extra data
 * @param quote         Output: serialized quote buffer
 * @param quote_len     Input: buffer size, Output: actual quote size
 * @return              0 on success, negative on error
 */
int pqc_attest_create_quote(uint32_t ak_id, const uint8_t *nonce,
                             const uint8_t *extra_data, size_t extra_len,
                             uint8_t *quote, size_t *quote_len)
{
    pqc_attest_key_t *key;
    pqc_quote_header_t header;
    sha3_ctx_t hash_ctx;
    uint8_t measurement_digest[PQC_ATTEST_DIGEST_SIZE];
    uint8_t quote_body_hash[PQC_ATTEST_DIGEST_SIZE];
    uint8_t signature[MLDSA_MAX_SIGNATUREBYTES];
    size_t sig_len = 0;
    size_t total_size;
    size_t body_size;
    int ret;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    if (!nonce || !quote || !quote_len)
        return -EINVAL;

    key = pqc_attest_find_key(ak_id);
    if (!key) {
        pr_err("pqc_attest: key %u not found for quoting\n", ak_id);
        return -ENOENT;
    }

    /* Build quote header */
    crypto_secure_zero(&header, sizeof(header));
    header.magic = PQC_ATTEST_MAGIC;
    header.version = PQC_ATTEST_VERSION;
    header.ak_id = ak_id;
    header.sig_algorithm = key->variant;
    header.timestamp = pqc_attest_get_timestamp();
    memcpy(header.nonce, nonce, PQC_ATTEST_NONCE_SIZE);
    memcpy(&header.identity, &g_pqc_attest_ctx->platform_id,
           sizeof(pqc_platform_identity_t));

    /* Collect PCR digest */
    ret = pqc_attest_collect_pcr_digest(header.pcr_digest, &header.pcr_count);
    if (ret != 0) {
        pr_err("pqc_attest: failed to collect PCR digest\n");
        return ret;
    }

    /* Compute measurement digest including extra data */
    sha3_256_init(&hash_ctx);
    sha3_update(&hash_ctx, header.pcr_digest, PQC_ATTEST_DIGEST_SIZE);
    sha3_update(&hash_ctx, nonce, PQC_ATTEST_NONCE_SIZE);
    if (extra_data && extra_len > 0)
        sha3_update(&hash_ctx, extra_data, extra_len);
    sha3_final(&hash_ctx, measurement_digest);

    /* Set offsets in header */
    header.measurement_digest_offset = sizeof(pqc_quote_header_t);
    header.signature_offset = header.measurement_digest_offset +
                              PQC_ATTEST_DIGEST_SIZE;

    /* Compute hash of the quote body (header + measurement) for signing */
    body_size = sizeof(pqc_quote_header_t) + PQC_ATTEST_DIGEST_SIZE;
    sha3_256_init(&hash_ctx);
    sha3_update(&hash_ctx, (const uint8_t *)&header, sizeof(header));
    sha3_update(&hash_ctx, measurement_digest, PQC_ATTEST_DIGEST_SIZE);
    sha3_final(&hash_ctx, quote_body_hash);

    /* Sign the quote body hash with ML-DSA */
    sig_len = mldsa_sig_bytes(key->variant);
    ret = mldsa_sign(key->variant, signature, &sig_len,
                     quote_body_hash, PQC_ATTEST_DIGEST_SIZE,
                     key->secret_key);
    if (ret != 0) {
        pr_err("pqc_attest: ML-DSA sign failed: %d\n", ret);
        crypto_secure_zero(signature, sizeof(signature));
        return -EIO;
    }

    header.signature_size = (uint32_t)sig_len;
    total_size = body_size + sig_len;
    header.quote_size = (uint32_t)total_size;

    if (*quote_len < total_size) {
        *quote_len = total_size;
        crypto_secure_zero(signature, sizeof(signature));
        return -ENOSPC;
    }

    /* Serialize: header | measurement_digest | signature */
    memcpy(quote, &header, sizeof(header));
    memcpy(quote + sizeof(header), measurement_digest, PQC_ATTEST_DIGEST_SIZE);
    memcpy(quote + header.signature_offset, signature, sig_len);
    *quote_len = total_size;

    key->last_used = pqc_attest_get_timestamp();
    key->use_count++;
    g_pqc_attest_ctx->quotes_generated++;

    crypto_secure_zero(signature, sizeof(signature));
    pr_debug("pqc_attest: quote created, size=%zu\n", total_size);
    return 0;
}

/**
 * Verify an attestation quote
 *
 * @param quote         Serialized quote buffer
 * @param quote_len     Quote length
 * @param ak_pk         Attestation key public key
 * @param ak_pk_len     Public key length
 * @param nonce         Expected nonce (for freshness check)
 * @return              0 if valid, negative on error
 */
int pqc_attest_verify_quote(const uint8_t *quote, size_t quote_len,
                             const uint8_t *ak_pk, size_t ak_pk_len,
                             const uint8_t *nonce)
{
    const pqc_quote_header_t *header;
    sha3_ctx_t hash_ctx;
    uint8_t quote_body_hash[PQC_ATTEST_DIGEST_SIZE];
    size_t body_size;
    int ret;

    if (!quote || !ak_pk || !nonce)
        return -EINVAL;

    if (quote_len < sizeof(pqc_quote_header_t))
        return -EINVAL;

    header = (const pqc_quote_header_t *)quote;

    /* Validate magic and version */
    if (header->magic != PQC_ATTEST_MAGIC) {
        pr_err("pqc_attest: invalid quote magic: 0x%08x\n", header->magic);
        return -EINVAL;
    }

    if (header->version != PQC_ATTEST_VERSION) {
        pr_err("pqc_attest: unsupported quote version: %u\n", header->version);
        return -EINVAL;
    }

    /* Validate quote size */
    if (header->quote_size != quote_len) {
        pr_err("pqc_attest: quote size mismatch\n");
        return -EINVAL;
    }

    /* Verify nonce freshness */
    if (crypto_secure_compare(header->nonce, nonce,
                              PQC_ATTEST_NONCE_SIZE) != 0) {
        pr_err("pqc_attest: nonce mismatch\n");
        return -EINVAL;
    }

    /* Validate offsets */
    if (header->signature_offset + header->signature_size > quote_len) {
        pr_err("pqc_attest: signature extends beyond quote\n");
        return -EINVAL;
    }

    /* Reconstruct quote body hash */
    body_size = header->signature_offset;
    (void)body_size;
    sha3_256_init(&hash_ctx);
    sha3_update(&hash_ctx, quote, sizeof(pqc_quote_header_t));
    sha3_update(&hash_ctx,
                quote + header->measurement_digest_offset,
                PQC_ATTEST_DIGEST_SIZE);
    sha3_final(&hash_ctx, quote_body_hash);

    /* Verify ML-DSA signature */
    ret = mldsa_verify(header->sig_algorithm,
                       quote_body_hash, PQC_ATTEST_DIGEST_SIZE,
                       quote + header->signature_offset,
                       header->signature_size,
                       ak_pk);
    if (ret != 0) {
        pr_err("pqc_attest: signature verification failed\n");
        if (g_pqc_attest_ctx)
            g_pqc_attest_ctx->quotes_verified++;
        return -EACCES;
    }

    if (g_pqc_attest_ctx)
        g_pqc_attest_ctx->quotes_verified++;

    pr_debug("pqc_attest: quote verified successfully\n");
    return 0;
}

/* ===========================================================================
 * Challenge-Response Protocol
 * ===========================================================================
 */

/**
 * Issue a challenge for remote attestation
 *
 * Generates a fresh nonce and creates a challenge session.
 *
 * @param ak_id         Attestation key to request
 * @param session_id    Output: session ID
 * @param nonce         Output: challenge nonce
 * @return              0 on success, negative on error
 */
int pqc_attest_issue_challenge(uint32_t ak_id, uint32_t *session_id,
                                uint8_t nonce[PQC_ATTEST_NONCE_SIZE])
{
    pqc_challenge_session_t *session;
    uint64_t now;
    int ret;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    if (!session_id || !nonce)
        return -EINVAL;

    if (g_pqc_attest_ctx->session_count >= PQC_ATTEST_MAX_KEYS) {
        pr_err("pqc_attest: too many active sessions\n");
        return -ENOSPC;
    }

    session = &g_pqc_attest_ctx->sessions[g_pqc_attest_ctx->session_count];
    crypto_secure_zero(session, sizeof(pqc_challenge_session_t));

    /* Generate fresh nonce */
    ret = crypto_random_bytes(session->nonce, PQC_ATTEST_NONCE_SIZE);
    if (ret != 0) {
        pr_err("pqc_attest: nonce generation failed\n");
        return -EIO;
    }

    now = pqc_attest_get_timestamp();
    session->session_id = g_pqc_attest_ctx->next_session_id++;
    session->active = true;
    session->created = now;
    session->expires = now + PQC_ATTEST_CHALLENGE_TIMEOUT;
    session->ak_id = ak_id;
    session->completed = false;

    memcpy(nonce, session->nonce, PQC_ATTEST_NONCE_SIZE);
    *session_id = session->session_id;
    g_pqc_attest_ctx->session_count++;
    g_pqc_attest_ctx->challenges_issued++;

    pr_debug("pqc_attest: challenge issued, session=%u\n", session->session_id);
    return 0;
}

/**
 * Respond to an attestation challenge with a quote
 *
 * @param session_id    Session ID from challenge
 * @param quote         Attestation quote
 * @param quote_len     Quote length
 * @param ak_pk         Attestation key public key
 * @param ak_pk_len     Public key length
 * @return              0 if valid, negative on error
 */
int pqc_attest_verify_response(uint32_t session_id,
                                const uint8_t *quote, size_t quote_len,
                                const uint8_t *ak_pk, size_t ak_pk_len)
{
    pqc_challenge_session_t *session;
    uint64_t now;
    int ret;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    if (!quote || !ak_pk)
        return -EINVAL;

    session = pqc_attest_find_session(session_id);
    if (!session) {
        pr_err("pqc_attest: session %u not found\n", session_id);
        return -ENOENT;
    }

    /* Check expiration */
    now = pqc_attest_get_timestamp();
    if (now > session->expires) {
        pr_err("pqc_attest: session %u expired\n", session_id);
        session->active = false;
        return -ETIMEDOUT;
    }

    if (session->completed) {
        pr_err("pqc_attest: session %u already completed\n", session_id);
        return -EALREADY;
    }

    /* Verify the quote using the session nonce */
    ret = pqc_attest_verify_quote(quote, quote_len, ak_pk, ak_pk_len,
                                   session->nonce);
    if (ret != 0) {
        pr_err("pqc_attest: challenge response verification failed\n");
        return ret;
    }

    session->completed = true;
    session->active = false;
    g_pqc_attest_ctx->challenges_completed++;

    pr_info("pqc_attest: challenge-response verified, session=%u\n",
            session_id);
    return 0;
}

/**
 * Clean up expired challenge sessions
 *
 * @return Number of sessions cleaned up
 */
int pqc_attest_cleanup_sessions(void)
{
    uint64_t now;
    uint32_t i, cleaned = 0;

    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return 0;

    now = pqc_attest_get_timestamp();

    for (i = 0; i < g_pqc_attest_ctx->session_count; i++) {
        if (g_pqc_attest_ctx->sessions[i].active &&
            now > g_pqc_attest_ctx->sessions[i].expires) {
            g_pqc_attest_ctx->sessions[i].active = false;
            crypto_secure_zero(g_pqc_attest_ctx->sessions[i].nonce,
                               PQC_ATTEST_NONCE_SIZE);
            cleaned++;
        }
    }

    if (cleaned > 0)
        pr_debug("pqc_attest: cleaned %u expired sessions\n", cleaned);

    return (int)cleaned;
}

/* ===========================================================================
 * Platform Identity
 * ===========================================================================
 */

/**
 * Set platform identity information
 *
 * @param firmware_ver      Firmware version string (up to 16 bytes)
 * @param hypervisor_ver    Hypervisor version string (up to 16 bytes)
 * @param security_ver      Security version number
 * @return                  0 on success
 */
int pqc_attest_set_platform_identity(const uint8_t *firmware_ver,
                                      const uint8_t *hypervisor_ver,
                                      uint32_t security_ver)
{
    if (!g_pqc_attest_ctx || !g_pqc_attest_ctx->initialized)
        return -EINVAL;

    if (firmware_ver)
        memcpy(g_pqc_attest_ctx->platform_id.firmware_version,
               firmware_ver, 16);

    if (hypervisor_ver)
        memcpy(g_pqc_attest_ctx->platform_id.hypervisor_version,
               hypervisor_ver, 16);

    g_pqc_attest_ctx->platform_id.security_version = security_ver;

    /* Recompute platform ID hash */
    sha3_256((const uint8_t *)&g_pqc_attest_ctx->platform_id +
             PQC_ATTEST_DIGEST_SIZE,
             sizeof(pqc_platform_identity_t) - PQC_ATTEST_DIGEST_SIZE,
             g_pqc_attest_ctx->platform_id.platform_id);

    pr_info("pqc_attest: platform identity updated\n");
    return 0;
}

/**
 * Get attestation statistics
 */
void pqc_attest_get_stats(uint64_t *quotes_gen, uint64_t *quotes_ver,
                           uint64_t *challenges, uint64_t *completed,
                           uint32_t *active_keys)
{
    if (!g_pqc_attest_ctx)
        return;

    if (quotes_gen)
        *quotes_gen = g_pqc_attest_ctx->quotes_generated;
    if (quotes_ver)
        *quotes_ver = g_pqc_attest_ctx->quotes_verified;
    if (challenges)
        *challenges = g_pqc_attest_ctx->challenges_issued;
    if (completed)
        *completed = g_pqc_attest_ctx->challenges_completed;
    if (active_keys)
        *active_keys = g_pqc_attest_ctx->key_count;
}
