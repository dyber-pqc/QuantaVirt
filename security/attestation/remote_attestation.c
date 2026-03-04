/* ===========================================================================
 * QuantaVirt Hypervisor - Remote Attestation Protocol
 * File: security/attestation/remote_attestation.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements the remote attestation protocol between prover (hypervisor)
 * and verifier (remote party). Manages attestation sessions, evidence
 * collection, and appraisal results.
 *
 * Protocol flow:
 *   1. Verifier sends challenge (nonce + policy)
 *   2. Prover collects evidence (measurements, quotes)
 *   3. Prover signs evidence with attestation key
 *   4. Verifier appraises evidence against policy
 *   5. Result communicated back
 *
 * Reference: IETF RATS (Remote ATtestation procedureS) Architecture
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

#define RA_MAX_SESSIONS         32
#define RA_NONCE_SIZE           32
#define RA_DIGEST_SIZE          SHA3_256_DIGEST_SIZE
#define RA_MAX_EVIDENCE_SIZE    8192
#define RA_SESSION_TIMEOUT      60
#define RA_MAX_PCRS             24

#define RA_MSG_CHALLENGE        0x01
#define RA_MSG_EVIDENCE         0x02
#define RA_MSG_RESULT           0x03
#define RA_MSG_ERROR            0xFF

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Remote attestation role
 */
typedef enum {
    RA_ROLE_PROVER      = 0,
    RA_ROLE_VERIFIER    = 1,
} ra_role_t;

/**
 * Session state
 */
typedef enum {
    RA_SESSION_IDLE         = 0,
    RA_SESSION_CHALLENGED   = 1,
    RA_SESSION_EVIDENCE_SENT = 2,
    RA_SESSION_APPRAISED    = 3,
    RA_SESSION_COMPLETE     = 4,
    RA_SESSION_ERROR        = 5,
} ra_session_state_t;

/**
 * Challenge message
 */
typedef struct {
    uint8_t     msg_type;
    uint32_t    session_id;
    uint8_t     nonce[RA_NONCE_SIZE];
    uint32_t    required_pcrs;
    uint32_t    policy_id;
    uint64_t    timestamp;
} ra_challenge_msg_t;

/**
 * Evidence message
 */
typedef struct {
    uint8_t     msg_type;
    uint32_t    session_id;
    uint8_t     nonce[RA_NONCE_SIZE];
    uint8_t     pcr_digest[RA_DIGEST_SIZE];
    uint8_t     measurement_digest[RA_DIGEST_SIZE];
    uint32_t    pcr_count;
    uint8_t     pcr_values[RA_MAX_PCRS][RA_DIGEST_SIZE];
    uint8_t     signature[MLDSA_MAX_SIGNATUREBYTES];
    size_t      signature_len;
    mldsa_variant_t sig_variant;
    uint64_t    timestamp;
} ra_evidence_msg_t;

/**
 * Appraisal result
 */
typedef enum {
    RA_RESULT_SUCCESS       = 0,
    RA_RESULT_PCR_MISMATCH  = 1,
    RA_RESULT_SIG_INVALID   = 2,
    RA_RESULT_NONCE_INVALID = 3,
    RA_RESULT_EXPIRED       = 4,
    RA_RESULT_POLICY_FAIL   = 5,
} ra_result_code_t;

/**
 * Result message
 */
typedef struct {
    uint8_t         msg_type;
    uint32_t        session_id;
    ra_result_code_t result;
    uint64_t        timestamp;
    uint8_t         result_digest[RA_DIGEST_SIZE];
} ra_result_msg_t;

/**
 * Remote attestation session
 */
typedef struct {
    uint32_t            session_id;
    bool                active;
    ra_role_t           role;
    ra_session_state_t  state;
    uint8_t             nonce[RA_NONCE_SIZE];
    uint32_t            required_pcrs;
    uint32_t            policy_id;
    uint64_t            created;
    uint64_t            expires;
    ra_result_code_t    result;
    uint8_t             peer_pk[MLDSA_MAX_PUBLICKEYBYTES];
    size_t              peer_pk_len;
    mldsa_variant_t     peer_variant;
} ra_session_t;

/**
 * Remote attestation context
 */
typedef struct {
    bool            initialized;
    ra_session_t    sessions[RA_MAX_SESSIONS];
    uint32_t        session_count;
    uint32_t        next_session_id;
    uint64_t        challenges_sent;
    uint64_t        evidence_sent;
    uint64_t        appraisals_done;
    uint64_t        sessions_completed;
} ra_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static ra_ctx_t *g_ra_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static ra_session_t *ra_find_session(uint32_t session_id)
{
    uint32_t i;

    if (!g_ra_ctx)
        return NULL;

    for (i = 0; i < g_ra_ctx->session_count; i++) {
        if (g_ra_ctx->sessions[i].session_id == session_id &&
            g_ra_ctx->sessions[i].active)
            return &g_ra_ctx->sessions[i];
    }

    return NULL;
}

static uint64_t ra_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static ra_session_t *ra_alloc_session(void)
{
    ra_session_t *session;

    if (!g_ra_ctx || g_ra_ctx->session_count >= RA_MAX_SESSIONS)
        return NULL;

    session = &g_ra_ctx->sessions[g_ra_ctx->session_count];
    crypto_secure_zero(session, sizeof(ra_session_t));

    session->session_id = g_ra_ctx->next_session_id++;
    session->active = true;
    session->created = ra_get_timestamp();
    session->expires = session->created + RA_SESSION_TIMEOUT;

    g_ra_ctx->session_count++;
    return session;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize remote attestation subsystem
 *
 * @return 0 on success, negative on error
 */
int remote_attest_init(void)
{
    if (g_ra_ctx) {
        pr_warn("remote_attest: already initialized\n");
        return -EALREADY;
    }

    g_ra_ctx = kzalloc(sizeof(ra_ctx_t), 0);
    if (!g_ra_ctx) {
        pr_err("remote_attest: failed to allocate context\n");
        return -ENOMEM;
    }

    g_ra_ctx->next_session_id = 1;
    g_ra_ctx->initialized = true;

    pr_info("remote_attest: initialized successfully\n");
    return 0;
}

/**
 * Shutdown remote attestation subsystem
 */
void remote_attest_shutdown(void)
{
    if (!g_ra_ctx)
        return;

    crypto_secure_zero(g_ra_ctx, sizeof(ra_ctx_t));
    kfree(g_ra_ctx);
    g_ra_ctx = NULL;

    pr_info("remote_attest: shutdown complete\n");
}

/* ===========================================================================
 * Verifier Operations
 * ===========================================================================
 */

/**
 * Create a challenge for remote attestation (verifier side)
 *
 * @param required_pcrs    Bitmask of required PCRs
 * @param policy_id        Policy to enforce
 * @param challenge        Output: challenge message
 * @param session_id       Output: session ID
 * @return                 0 on success, negative on error
 */
int remote_attest_create_challenge(uint32_t required_pcrs, uint32_t policy_id,
                                    ra_challenge_msg_t *challenge,
                                    uint32_t *session_id)
{
    ra_session_t *session;
    int ret;

    if (!g_ra_ctx || !g_ra_ctx->initialized)
        return -EINVAL;

    if (!challenge || !session_id)
        return -EINVAL;

    session = ra_alloc_session();
    if (!session) {
        pr_err("remote_attest: no session slots available\n");
        return -ENOSPC;
    }

    session->role = RA_ROLE_VERIFIER;
    session->state = RA_SESSION_CHALLENGED;
    session->required_pcrs = required_pcrs;
    session->policy_id = policy_id;

    /* Generate fresh nonce */
    ret = crypto_random_bytes(session->nonce, RA_NONCE_SIZE);
    if (ret != 0) {
        session->active = false;
        return -EIO;
    }

    /* Build challenge message */
    crypto_secure_zero(challenge, sizeof(ra_challenge_msg_t));
    challenge->msg_type = RA_MSG_CHALLENGE;
    challenge->session_id = session->session_id;
    memcpy(challenge->nonce, session->nonce, RA_NONCE_SIZE);
    challenge->required_pcrs = required_pcrs;
    challenge->policy_id = policy_id;
    challenge->timestamp = session->created;

    *session_id = session->session_id;
    g_ra_ctx->challenges_sent++;

    pr_debug("remote_attest: challenge created, session=%u\n",
             session->session_id);
    return 0;
}

/**
 * Appraise evidence received from prover (verifier side)
 *
 * @param evidence      Evidence message from prover
 * @param prover_pk     Prover's ML-DSA public key
 * @param prover_pk_len Public key length
 * @param variant       ML-DSA variant
 * @param result        Output: result message
 * @return              0 on success, negative on error
 */
int remote_attest_appraise_evidence(const ra_evidence_msg_t *evidence,
                                     const uint8_t *prover_pk,
                                     size_t prover_pk_len,
                                     mldsa_variant_t variant,
                                     ra_result_msg_t *result)
{
    ra_session_t *session;
    sha3_ctx_t ctx;
    uint8_t evidence_hash[RA_DIGEST_SIZE];
    uint32_t i;
    int ret;

    if (!g_ra_ctx || !g_ra_ctx->initialized)
        return -EINVAL;

    if (!evidence || !prover_pk || !result)
        return -EINVAL;

    session = ra_find_session(evidence->session_id);
    if (!session) {
        pr_err("remote_attest: session %u not found\n", evidence->session_id);
        return -ENOENT;
    }

    crypto_secure_zero(result, sizeof(ra_result_msg_t));
    result->msg_type = RA_MSG_RESULT;
    result->session_id = evidence->session_id;
    result->timestamp = ra_get_timestamp();

    /* Check session expiration */
    if (result->timestamp > session->expires) {
        result->result = RA_RESULT_EXPIRED;
        session->state = RA_SESSION_ERROR;
        pr_err("remote_attest: session %u expired\n", session->session_id);
        return 0;
    }

    /* Verify nonce freshness */
    if (crypto_secure_compare(evidence->nonce, session->nonce,
                              RA_NONCE_SIZE) != 0) {
        result->result = RA_RESULT_NONCE_INVALID;
        session->state = RA_SESSION_ERROR;
        pr_err("remote_attest: nonce mismatch in session %u\n",
               session->session_id);
        return 0;
    }

    /* Compute hash of evidence for signature verification */
    sha3_256_init(&ctx);
    sha3_update(&ctx, evidence->nonce, RA_NONCE_SIZE);
    sha3_update(&ctx, evidence->pcr_digest, RA_DIGEST_SIZE);
    sha3_update(&ctx, evidence->measurement_digest, RA_DIGEST_SIZE);
    for (i = 0; i < RA_MAX_PCRS; i++) {
        if (session->required_pcrs & (1u << i))
            sha3_update(&ctx, evidence->pcr_values[i], RA_DIGEST_SIZE);
    }
    sha3_final(&ctx, evidence_hash);

    /* Verify ML-DSA signature */
    ret = mldsa_verify(variant, evidence_hash, RA_DIGEST_SIZE,
                       evidence->signature, evidence->signature_len,
                       prover_pk);
    if (ret != 0) {
        result->result = RA_RESULT_SIG_INVALID;
        session->state = RA_SESSION_ERROR;
        pr_err("remote_attest: signature verification failed\n");
        return 0;
    }

    /* All checks passed */
    result->result = RA_RESULT_SUCCESS;
    memcpy(result->result_digest, evidence_hash, RA_DIGEST_SIZE);
    session->state = RA_SESSION_COMPLETE;
    session->result = RA_RESULT_SUCCESS;
    g_ra_ctx->appraisals_done++;
    g_ra_ctx->sessions_completed++;

    pr_info("remote_attest: evidence appraised successfully, session=%u\n",
            session->session_id);
    return 0;
}

/* ===========================================================================
 * Prover Operations
 * ===========================================================================
 */

/**
 * Process a challenge and generate evidence (prover side)
 *
 * @param challenge     Challenge message from verifier
 * @param pcr_values    Current PCR values
 * @param ak_sk         Attestation key (ML-DSA secret key)
 * @param ak_sk_len     Secret key length
 * @param variant       ML-DSA variant
 * @param evidence      Output: evidence message
 * @return              0 on success, negative on error
 */
int remote_attest_generate_evidence(const ra_challenge_msg_t *challenge,
                                     const uint8_t pcr_values[][RA_DIGEST_SIZE],
                                     const uint8_t *ak_sk, size_t ak_sk_len,
                                     mldsa_variant_t variant,
                                     ra_evidence_msg_t *evidence)
{
    sha3_ctx_t ctx;
    uint8_t evidence_hash[RA_DIGEST_SIZE];
    uint32_t i;
    int ret;

    if (!challenge || !pcr_values || !ak_sk || !evidence)
        return -EINVAL;

    if (challenge->msg_type != RA_MSG_CHALLENGE)
        return -EINVAL;

    crypto_secure_zero(evidence, sizeof(ra_evidence_msg_t));

    evidence->msg_type = RA_MSG_EVIDENCE;
    evidence->session_id = challenge->session_id;
    evidence->timestamp = ra_get_timestamp();
    evidence->sig_variant = variant;
    memcpy(evidence->nonce, challenge->nonce, RA_NONCE_SIZE);

    /* Copy PCR values */
    evidence->pcr_count = 0;
    for (i = 0; i < RA_MAX_PCRS; i++) {
        if (challenge->required_pcrs & (1u << i)) {
            memcpy(evidence->pcr_values[i], pcr_values[i], RA_DIGEST_SIZE);
            evidence->pcr_count++;
        }
    }

    /* Compute PCR composite digest */
    sha3_256_init(&ctx);
    for (i = 0; i < RA_MAX_PCRS; i++) {
        if (challenge->required_pcrs & (1u << i))
            sha3_update(&ctx, pcr_values[i], RA_DIGEST_SIZE);
    }
    sha3_final(&ctx, evidence->pcr_digest);

    /* Compute measurement digest */
    sha3_256_init(&ctx);
    sha3_update(&ctx, evidence->pcr_digest, RA_DIGEST_SIZE);
    sha3_update(&ctx, challenge->nonce, RA_NONCE_SIZE);
    sha3_final(&ctx, evidence->measurement_digest);

    /* Compute evidence hash for signing */
    sha3_256_init(&ctx);
    sha3_update(&ctx, evidence->nonce, RA_NONCE_SIZE);
    sha3_update(&ctx, evidence->pcr_digest, RA_DIGEST_SIZE);
    sha3_update(&ctx, evidence->measurement_digest, RA_DIGEST_SIZE);
    for (i = 0; i < RA_MAX_PCRS; i++) {
        if (challenge->required_pcrs & (1u << i))
            sha3_update(&ctx, evidence->pcr_values[i], RA_DIGEST_SIZE);
    }
    sha3_final(&ctx, evidence_hash);

    /* Sign evidence with ML-DSA */
    evidence->signature_len = mldsa_sig_bytes(variant);
    ret = mldsa_sign(variant, evidence->signature, &evidence->signature_len,
                     evidence_hash, RA_DIGEST_SIZE, ak_sk);
    if (ret != 0) {
        pr_err("remote_attest: evidence signing failed: %d\n", ret);
        crypto_secure_zero(evidence, sizeof(ra_evidence_msg_t));
        return -EIO;
    }

    if (g_ra_ctx)
        g_ra_ctx->evidence_sent++;

    pr_debug("remote_attest: evidence generated for session %u\n",
             challenge->session_id);
    return 0;
}

/**
 * Clean up expired remote attestation sessions
 *
 * @return Number of sessions cleaned up
 */
int remote_attest_cleanup(void)
{
    uint64_t now;
    uint32_t i, cleaned = 0;

    if (!g_ra_ctx || !g_ra_ctx->initialized)
        return 0;

    now = ra_get_timestamp();

    for (i = 0; i < g_ra_ctx->session_count; i++) {
        if (g_ra_ctx->sessions[i].active && now > g_ra_ctx->sessions[i].expires) {
            g_ra_ctx->sessions[i].active = false;
            g_ra_ctx->sessions[i].state = RA_SESSION_ERROR;
            crypto_secure_zero(g_ra_ctx->sessions[i].nonce, RA_NONCE_SIZE);
            cleaned++;
        }
    }

    return (int)cleaned;
}

/**
 * Get remote attestation statistics
 */
void remote_attest_get_stats(uint64_t *challenges, uint64_t *evidence,
                              uint64_t *appraisals, uint64_t *completed)
{
    if (!g_ra_ctx)
        return;

    if (challenges) *challenges = g_ra_ctx->challenges_sent;
    if (evidence)   *evidence = g_ra_ctx->evidence_sent;
    if (appraisals) *appraisals = g_ra_ctx->appraisals_done;
    if (completed)  *completed = g_ra_ctx->sessions_completed;
}
