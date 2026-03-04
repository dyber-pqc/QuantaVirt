/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Wrapper for Confidential Computing
 * File: security/confidential_computing/pqc_confidential.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PQC wrapper for confidential computing attestation. Replaces classical
 * signatures with ML-DSA, provides ML-KEM key exchange for confidential
 * channels, and supports hybrid (classical + PQC) mode.
 *
 * Reference: FIPS 203 - ML-KEM
 * Reference: FIPS 204 - ML-DSA
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mldsa.h>
#include <pqc/mlkem.h>
#include <pqc/sha3.h>
#include <pqc/keystore.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PQC_CC_MAX_CHANNELS     32
#define PQC_CC_SESSION_KEY_SIZE 32
#define PQC_CC_NONCE_SIZE       12
#define PQC_CC_DIGEST_SIZE      SHA3_256_DIGEST_SIZE

/* Hybrid mode flags */
#define PQC_CC_MODE_PQC_ONLY    0x01
#define PQC_CC_MODE_HYBRID      0x02
#define PQC_CC_MODE_CLASSICAL   0x04  /* Fallback only */

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * PQC attestation key pair
 */
typedef struct {
    uint32_t            id;
    bool                active;
    mldsa_variant_t     dsa_variant;
    uint8_t             pk[MLDSA_MAX_PUBLICKEYBYTES];
    uint8_t             sk[MLDSA_MAX_SECRETKEYBYTES];
    size_t              pk_len;
    size_t              sk_len;
} pqc_cc_attest_key_t;

/**
 * PQC confidential channel key pair (ML-KEM)
 */
typedef struct {
    uint32_t            id;
    bool                active;
    mlkem_variant_t     kem_variant;
    uint8_t             pk[MLKEM_MAX_PUBLICKEYBYTES];
    uint8_t             sk[MLKEM_MAX_SECRETKEYBYTES];
    size_t              pk_len;
    size_t              sk_len;
} pqc_cc_kem_key_t;

/**
 * Confidential channel
 */
typedef struct {
    uint32_t            channel_id;
    bool                active;
    uint32_t            mode;
    uint8_t             session_key[PQC_CC_SESSION_KEY_SIZE];
    uint8_t             peer_pk[MLKEM_MAX_PUBLICKEYBYTES];
    size_t              peer_pk_len;
    mlkem_variant_t     kem_variant;
    uint64_t            established;
    uint64_t            bytes_encrypted;
    uint64_t            bytes_decrypted;
    uint32_t            nonce_counter;
} pqc_cc_channel_t;

/**
 * PQC confidential computing context
 */
typedef struct {
    bool                    initialized;
    uint32_t                mode;
    pqc_cc_attest_key_t     attest_key;
    pqc_cc_kem_key_t        kem_key;
    pqc_cc_channel_t        channels[PQC_CC_MAX_CHANNELS];
    uint32_t                channel_count;
    uint32_t                next_channel_id;
    uint64_t                attestations_signed;
    uint64_t                channels_established;
    uint64_t                total_encrypted;
    uint64_t                total_decrypted;
} pqc_cc_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static pqc_cc_ctx_t *g_pqc_cc_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static pqc_cc_channel_t *pqc_cc_find_channel(uint32_t channel_id)
{
    uint32_t i;

    if (!g_pqc_cc_ctx)
        return NULL;

    for (i = 0; i < g_pqc_cc_ctx->channel_count; i++) {
        if (g_pqc_cc_ctx->channels[i].channel_id == channel_id &&
            g_pqc_cc_ctx->channels[i].active)
            return &g_pqc_cc_ctx->channels[i];
    }

    return NULL;
}

static uint64_t pqc_cc_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize PQC confidential computing subsystem
 *
 * @param mode  Operating mode (PQC_CC_MODE_PQC_ONLY or PQC_CC_MODE_HYBRID)
 * @return      0 on success, negative on error
 */
int pqc_cc_init(uint32_t mode)
{
    if (g_pqc_cc_ctx) {
        pr_warn("pqc_cc: already initialized\n");
        return -EALREADY;
    }

    g_pqc_cc_ctx = kzalloc(sizeof(pqc_cc_ctx_t), 0);
    if (!g_pqc_cc_ctx) {
        pr_err("pqc_cc: failed to allocate context\n");
        return -ENOMEM;
    }

    g_pqc_cc_ctx->mode = mode;
    g_pqc_cc_ctx->next_channel_id = 1;
    g_pqc_cc_ctx->initialized = true;

    pr_info("pqc_cc: initialized in %s mode\n",
            mode == PQC_CC_MODE_PQC_ONLY ? "PQC-only" : "hybrid");
    return 0;
}

/**
 * Shutdown PQC confidential computing subsystem
 */
void pqc_cc_shutdown(void)
{
    uint32_t i;

    if (!g_pqc_cc_ctx)
        return;

    /* Zeroize all keys and channels */
    crypto_secure_zero(g_pqc_cc_ctx->attest_key.sk,
                       sizeof(g_pqc_cc_ctx->attest_key.sk));
    crypto_secure_zero(g_pqc_cc_ctx->kem_key.sk,
                       sizeof(g_pqc_cc_ctx->kem_key.sk));

    for (i = 0; i < g_pqc_cc_ctx->channel_count; i++) {
        crypto_secure_zero(g_pqc_cc_ctx->channels[i].session_key,
                           PQC_CC_SESSION_KEY_SIZE);
    }

    crypto_secure_zero(g_pqc_cc_ctx, sizeof(pqc_cc_ctx_t));
    kfree(g_pqc_cc_ctx);
    g_pqc_cc_ctx = NULL;

    pr_info("pqc_cc: shutdown complete\n");
}

/* ===========================================================================
 * Attestation Key Management (ML-DSA)
 * ===========================================================================
 */

/**
 * Generate PQC attestation key pair (ML-DSA)
 *
 * @param variant   ML-DSA variant (44/65/87)
 * @return          0 on success, negative on error
 */
int pqc_cc_generate_attest_key(mldsa_variant_t variant)
{
    pqc_cc_attest_key_t *key;
    int ret;

    if (!g_pqc_cc_ctx || !g_pqc_cc_ctx->initialized)
        return -EINVAL;

    key = &g_pqc_cc_ctx->attest_key;

    key->dsa_variant = variant;
    key->pk_len = mldsa_pk_bytes(variant);
    key->sk_len = mldsa_sk_bytes(variant);

    ret = mldsa_keypair_generate(variant, key->pk, key->sk);
    if (ret != 0) {
        pr_err("pqc_cc: ML-DSA keygen failed: %d\n", ret);
        crypto_secure_zero(key, sizeof(pqc_cc_attest_key_t));
        return -EIO;
    }

    key->active = true;
    key->id = 1;

    pr_info("pqc_cc: generated ML-DSA-%s attestation key\n",
            variant == MLDSA_VARIANT_44 ? "44" :
            variant == MLDSA_VARIANT_65 ? "65" : "87");
    return 0;
}

/**
 * Sign an attestation report with PQC
 *
 * Replaces classical signature in attestation reports with ML-DSA.
 *
 * @param report        Report data to sign
 * @param report_len    Report length
 * @param signature     Output: ML-DSA signature
 * @param sig_len       Input: buffer size, Output: signature length
 * @return              0 on success, negative on error
 */
int pqc_cc_sign_attestation(const uint8_t *report, size_t report_len,
                              uint8_t *signature, size_t *sig_len)
{
    pqc_cc_attest_key_t *key;
    uint8_t report_hash[PQC_CC_DIGEST_SIZE];
    int ret;

    if (!g_pqc_cc_ctx || !g_pqc_cc_ctx->initialized)
        return -EINVAL;

    if (!report || !signature || !sig_len)
        return -EINVAL;

    key = &g_pqc_cc_ctx->attest_key;
    if (!key->active)
        return -EINVAL;

    /* Hash the report */
    sha3_256(report, report_len, report_hash);

    /* Sign with ML-DSA */
    *sig_len = mldsa_sig_bytes(key->dsa_variant);
    ret = mldsa_sign(key->dsa_variant, signature, sig_len,
                     report_hash, PQC_CC_DIGEST_SIZE, key->sk);
    if (ret != 0) {
        pr_err("pqc_cc: attestation signing failed: %d\n", ret);
        return -EIO;
    }

    g_pqc_cc_ctx->attestations_signed++;

    pr_debug("pqc_cc: attestation signed (sig_len=%zu)\n", *sig_len);
    return 0;
}

/**
 * Verify a PQC-signed attestation report
 *
 * @param report        Report data
 * @param report_len    Report length
 * @param signature     ML-DSA signature
 * @param sig_len       Signature length
 * @param pk            Signer's public key
 * @param pk_len        Public key length
 * @param variant       ML-DSA variant
 * @return              0 if valid, negative on error
 */
int pqc_cc_verify_attestation(const uint8_t *report, size_t report_len,
                                const uint8_t *signature, size_t sig_len,
                                const uint8_t *pk, size_t pk_len,
                                mldsa_variant_t variant)
{
    uint8_t report_hash[PQC_CC_DIGEST_SIZE];

    if (!report || !signature || !pk)
        return -EINVAL;

    sha3_256(report, report_len, report_hash);

    return mldsa_verify(variant, report_hash, PQC_CC_DIGEST_SIZE,
                        signature, sig_len, pk);
}

/* ===========================================================================
 * Confidential Channel Key Exchange (ML-KEM)
 * ===========================================================================
 */

/**
 * Generate ML-KEM key pair for channel establishment
 *
 * @param variant   ML-KEM variant (512/768/1024)
 * @return          0 on success, negative on error
 */
int pqc_cc_generate_kem_key(mlkem_variant_t variant)
{
    pqc_cc_kem_key_t *key;
    int ret;

    if (!g_pqc_cc_ctx || !g_pqc_cc_ctx->initialized)
        return -EINVAL;

    key = &g_pqc_cc_ctx->kem_key;

    key->kem_variant = variant;
    key->pk_len = mlkem_pk_bytes(variant);
    key->sk_len = mlkem_sk_bytes(variant);

    ret = mlkem_keypair_generate(variant, key->pk, key->sk);
    if (ret != 0) {
        pr_err("pqc_cc: ML-KEM keygen failed: %d\n", ret);
        crypto_secure_zero(key, sizeof(pqc_cc_kem_key_t));
        return -EIO;
    }

    key->active = true;
    key->id = 1;

    pr_info("pqc_cc: generated ML-KEM-%s channel key\n",
            variant == MLKEM_VARIANT_512 ? "512" :
            variant == MLKEM_VARIANT_768 ? "768" : "1024");
    return 0;
}

/**
 * Establish a confidential channel (initiator side)
 *
 * Performs ML-KEM encapsulation with the peer's public key.
 *
 * @param peer_pk       Peer's ML-KEM public key
 * @param peer_pk_len   Public key length
 * @param variant       ML-KEM variant
 * @param ciphertext    Output: encapsulated ciphertext
 * @param ct_len        Input: buffer size, Output: ciphertext length
 * @param channel_id    Output: channel identifier
 * @return              0 on success, negative on error
 */
int pqc_cc_establish_channel(const uint8_t *peer_pk, size_t peer_pk_len,
                              mlkem_variant_t variant,
                              uint8_t *ciphertext, size_t *ct_len,
                              uint32_t *channel_id)
{
    pqc_cc_channel_t *channel;
    uint8_t shared_secret[MLKEM_SSBYTES];
    int ret;

    if (!g_pqc_cc_ctx || !g_pqc_cc_ctx->initialized)
        return -EINVAL;

    if (!peer_pk || !ciphertext || !ct_len || !channel_id)
        return -EINVAL;

    if (g_pqc_cc_ctx->channel_count >= PQC_CC_MAX_CHANNELS)
        return -ENOSPC;

    /* ML-KEM encapsulation */
    ret = mlkem_encapsulate(variant, ciphertext, shared_secret, peer_pk);
    if (ret != 0) {
        pr_err("pqc_cc: ML-KEM encapsulation failed: %d\n", ret);
        return -EIO;
    }

    *ct_len = mlkem_ct_bytes(variant);

    /* Derive session key from shared secret */
    channel = &g_pqc_cc_ctx->channels[g_pqc_cc_ctx->channel_count];
    crypto_secure_zero(channel, sizeof(pqc_cc_channel_t));

    crypto_hkdf(NULL, 0,
                shared_secret, MLKEM_SSBYTES,
                (const uint8_t *)"pqc-cc-session-v1", 17,
                channel->session_key, PQC_CC_SESSION_KEY_SIZE);

    crypto_secure_zero(shared_secret, sizeof(shared_secret));

    channel->channel_id = g_pqc_cc_ctx->next_channel_id++;
    channel->active = true;
    channel->mode = g_pqc_cc_ctx->mode;
    channel->kem_variant = variant;
    channel->established = pqc_cc_get_timestamp();
    memcpy(channel->peer_pk, peer_pk, peer_pk_len);
    channel->peer_pk_len = peer_pk_len;

    *channel_id = channel->channel_id;
    g_pqc_cc_ctx->channel_count++;
    g_pqc_cc_ctx->channels_established++;

    pr_info("pqc_cc: channel %u established via ML-KEM\n", channel->channel_id);
    return 0;
}

/**
 * Accept a confidential channel (responder side)
 *
 * Performs ML-KEM decapsulation to recover the shared secret.
 *
 * @param ciphertext    Encapsulated ciphertext from initiator
 * @param ct_len        Ciphertext length
 * @param channel_id    Output: channel identifier
 * @return              0 on success, negative on error
 */
int pqc_cc_accept_channel(const uint8_t *ciphertext, size_t ct_len,
                           uint32_t *channel_id)
{
    pqc_cc_channel_t *channel;
    pqc_cc_kem_key_t *key;
    uint8_t shared_secret[MLKEM_SSBYTES];
    int ret;

    if (!g_pqc_cc_ctx || !g_pqc_cc_ctx->initialized)
        return -EINVAL;

    if (!ciphertext || !channel_id)
        return -EINVAL;

    key = &g_pqc_cc_ctx->kem_key;
    if (!key->active)
        return -EINVAL;

    if (g_pqc_cc_ctx->channel_count >= PQC_CC_MAX_CHANNELS)
        return -ENOSPC;

    /* ML-KEM decapsulation */
    ret = mlkem_decapsulate(key->kem_variant, shared_secret,
                            ciphertext, key->sk);
    if (ret != 0) {
        pr_err("pqc_cc: ML-KEM decapsulation failed: %d\n", ret);
        return -EIO;
    }

    /* Derive session key */
    channel = &g_pqc_cc_ctx->channels[g_pqc_cc_ctx->channel_count];
    crypto_secure_zero(channel, sizeof(pqc_cc_channel_t));

    crypto_hkdf(NULL, 0,
                shared_secret, MLKEM_SSBYTES,
                (const uint8_t *)"pqc-cc-session-v1", 17,
                channel->session_key, PQC_CC_SESSION_KEY_SIZE);

    crypto_secure_zero(shared_secret, sizeof(shared_secret));

    channel->channel_id = g_pqc_cc_ctx->next_channel_id++;
    channel->active = true;
    channel->mode = g_pqc_cc_ctx->mode;
    channel->kem_variant = key->kem_variant;
    channel->established = pqc_cc_get_timestamp();

    *channel_id = channel->channel_id;
    g_pqc_cc_ctx->channel_count++;
    g_pqc_cc_ctx->channels_established++;

    pr_info("pqc_cc: channel %u accepted via ML-KEM\n", channel->channel_id);
    return 0;
}

/**
 * Encrypt data on a confidential channel
 *
 * @param channel_id    Channel identifier
 * @param plaintext     Input plaintext
 * @param len           Data length
 * @param ciphertext    Output ciphertext
 * @param tag           Output authentication tag (16 bytes)
 * @return              0 on success, negative on error
 */
int pqc_cc_channel_encrypt(uint32_t channel_id, const uint8_t *plaintext,
                            size_t len, uint8_t *ciphertext, uint8_t *tag)
{
    pqc_cc_channel_t *channel;
    uint8_t nonce[PQC_CC_NONCE_SIZE];
    int ret;

    if (!plaintext || !ciphertext || !tag)
        return -EINVAL;

    channel = pqc_cc_find_channel(channel_id);
    if (!channel)
        return -ENOENT;

    /* Generate nonce from counter */
    crypto_secure_zero(nonce, PQC_CC_NONCE_SIZE);
    uint32_t ctr = channel->nonce_counter++;
    nonce[0] = (uint8_t)(ctr >> 24);
    nonce[1] = (uint8_t)(ctr >> 16);
    nonce[2] = (uint8_t)(ctr >> 8);
    nonce[3] = (uint8_t)ctr;

    ret = crypto_aead_encrypt(CIPHER_AES_256_GCM,
                              channel->session_key, nonce,
                              NULL, 0,
                              plaintext, len,
                              ciphertext, tag);
    if (ret != 0)
        return ret;

    channel->bytes_encrypted += len;
    g_pqc_cc_ctx->total_encrypted += len;

    return 0;
}

/**
 * Decrypt data on a confidential channel
 *
 * @param channel_id    Channel identifier
 * @param ciphertext    Input ciphertext
 * @param len           Data length
 * @param tag           Authentication tag (16 bytes)
 * @param plaintext     Output plaintext
 * @return              0 on success, negative on error
 */
int pqc_cc_channel_decrypt(uint32_t channel_id, const uint8_t *ciphertext,
                            size_t len, const uint8_t *tag, uint8_t *plaintext)
{
    pqc_cc_channel_t *channel;
    uint8_t nonce[PQC_CC_NONCE_SIZE];
    int ret;

    if (!ciphertext || !tag || !plaintext)
        return -EINVAL;

    channel = pqc_cc_find_channel(channel_id);
    if (!channel)
        return -ENOENT;

    /* Reconstruct nonce */
    crypto_secure_zero(nonce, PQC_CC_NONCE_SIZE);
    /* Nonce must be provided or tracked by caller in real implementation */

    ret = crypto_aead_decrypt(CIPHER_AES_256_GCM,
                              channel->session_key, nonce,
                              NULL, 0,
                              ciphertext, len,
                              tag, plaintext);
    if (ret != 0)
        return ret;

    channel->bytes_decrypted += len;
    g_pqc_cc_ctx->total_decrypted += len;

    return 0;
}

/**
 * Close a confidential channel
 *
 * @param channel_id    Channel identifier
 * @return              0 on success, negative on error
 */
int pqc_cc_close_channel(uint32_t channel_id)
{
    pqc_cc_channel_t *channel;

    channel = pqc_cc_find_channel(channel_id);
    if (!channel)
        return -ENOENT;

    crypto_secure_zero(channel->session_key, PQC_CC_SESSION_KEY_SIZE);
    channel->active = false;

    pr_info("pqc_cc: channel %u closed\n", channel_id);
    return 0;
}

/**
 * Get PQC confidential computing statistics
 */
void pqc_cc_get_stats(uint64_t *attestations, uint64_t *channels,
                       uint64_t *encrypted, uint64_t *decrypted)
{
    if (!g_pqc_cc_ctx)
        return;

    if (attestations) *attestations = g_pqc_cc_ctx->attestations_signed;
    if (channels)     *channels = g_pqc_cc_ctx->channels_established;
    if (encrypted)    *encrypted = g_pqc_cc_ctx->total_encrypted;
    if (decrypted)    *decrypted = g_pqc_cc_ctx->total_decrypted;
}
