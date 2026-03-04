/* ===========================================================================
 * QuantaVirt Hypervisor - Chain of Trust Verification
 * File: security/secure_boot/chain_of_trust.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements secure boot chain of trust verification. Manages certificate
 * chains, validates boot component signatures against trusted roots, and
 * enforces boot policies. Supports certificate revocation checking and
 * trust anchor management.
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

#define COT_MAX_CERTS           32
#define COT_MAX_CHAIN_DEPTH     8
#define COT_MAX_REVOKED         64
#define COT_MAX_NAME_LEN        64
#define COT_DIGEST_SIZE         SHA3_256_DIGEST_SIZE

/* Certificate types */
#define COT_CERT_ROOT           0x01    /* Self-signed root CA */
#define COT_CERT_INTERMEDIATE   0x02    /* Intermediate CA */
#define COT_CERT_LEAF           0x03    /* End-entity (signing) cert */

/* Certificate states */
#define COT_CERT_VALID          0x01
#define COT_CERT_REVOKED        0x02
#define COT_CERT_EXPIRED        0x03
#define COT_CERT_UNTRUSTED      0x04

/* Chain validation results */
#define COT_CHAIN_VALID             0
#define COT_CHAIN_BROKEN            1
#define COT_CHAIN_CERT_REVOKED      2
#define COT_CHAIN_CERT_EXPIRED      3
#define COT_CHAIN_NO_ROOT           4
#define COT_CHAIN_DEPTH_EXCEEDED    5
#define COT_CHAIN_SIG_INVALID       6

/* Boot component types */
#define COT_COMP_FIRMWARE       0x01
#define COT_COMP_BOOTLOADER     0x02
#define COT_COMP_HYPERVISOR     0x03
#define COT_COMP_KERNEL         0x04
#define COT_COMP_MODULE         0x05
#define COT_COMP_CONFIG         0x06

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Certificate in the chain of trust
 */
typedef struct {
    uint32_t            cert_id;
    bool                active;
    uint32_t            cert_type;
    uint32_t            state;
    char                subject[COT_MAX_NAME_LEN];
    char                issuer[COT_MAX_NAME_LEN];
    uint32_t            issuer_cert_id;     /* 0 for self-signed roots */
    uint32_t            algorithm;          /* ML-DSA variant */
    uint8_t             pk_data[MLDSA_MAX_PUBLICKEYBYTES];
    size_t              pk_len;
    uint8_t             cert_digest[COT_DIGEST_SIZE];
    uint8_t             issuer_sig[MLDSA_MAX_SIGNATUREBYTES];
    size_t              sig_len;
    uint64_t            valid_from;
    uint64_t            valid_to;
    bool                is_ca;              /* Can sign other certs */
    uint32_t            max_chain_depth;    /* Max subordinate depth */
} cot_cert_t;

/**
 * Revocation entry
 */
typedef struct {
    uint32_t            cert_id;
    uint8_t             cert_digest[COT_DIGEST_SIZE];
    uint64_t            revoked_at;
    char                reason[COT_MAX_NAME_LEN];
} cot_revocation_t;

/**
 * Chain validation result
 */
typedef struct {
    uint32_t            status;
    uint32_t            chain_depth;
    uint32_t            chain_ids[COT_MAX_CHAIN_DEPTH];
    uint32_t            failed_cert_id;
    char                reason[COT_MAX_NAME_LEN];
} cot_chain_result_t;

/**
 * Boot component for verification
 */
typedef struct {
    uint32_t            comp_type;
    char                name[COT_MAX_NAME_LEN];
    const uint8_t       *data;
    size_t              data_len;
    const uint8_t       *signature;
    size_t              sig_len;
    uint32_t            signing_cert_id;
} cot_boot_component_t;

/**
 * Chain of trust context
 */
typedef struct {
    bool                initialized;
    cot_cert_t          certs[COT_MAX_CERTS];
    uint32_t            cert_count;
    uint32_t            next_cert_id;
    cot_revocation_t    revocations[COT_MAX_REVOKED];
    uint32_t            revocation_count;
    bool                enforce;
    uint64_t            validations;
    uint64_t            chain_valid;
    uint64_t            chain_invalid;
} cot_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static cot_ctx_t *g_cot_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t cot_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static cot_cert_t *cot_find_cert(uint32_t cert_id)
{
    uint32_t i;

    if (!g_cot_ctx)
        return NULL;

    for (i = 0; i < g_cot_ctx->cert_count; i++) {
        if (g_cot_ctx->certs[i].cert_id == cert_id &&
            g_cot_ctx->certs[i].active)
            return &g_cot_ctx->certs[i];
    }

    return NULL;
}

/**
 * Check if a certificate is revoked
 */
static bool cot_is_revoked(uint32_t cert_id)
{
    uint32_t i;

    for (i = 0; i < g_cot_ctx->revocation_count; i++) {
        if (g_cot_ctx->revocations[i].cert_id == cert_id)
            return true;
    }

    return false;
}

/**
 * Check certificate temporal validity
 */
static bool cot_is_time_valid(const cot_cert_t *cert, uint64_t now)
{
    if (cert->valid_from > 0 && now < cert->valid_from)
        return false;

    if (cert->valid_to > 0 && now > cert->valid_to)
        return false;

    return true;
}

/**
 * Compute certificate digest (over subject + public key)
 */
static int cot_compute_cert_digest(const cot_cert_t *cert, uint8_t *digest)
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)cert->subject,
                      strlen(cert->subject));
    sha3_update(&ctx, cert->pk_data, cert->pk_len);
    sha3_final(&ctx, digest);

    return 0;
}

/**
 * Verify a certificate's signature against its issuer
 */
static int cot_verify_cert_sig(const cot_cert_t *cert,
                                const cot_cert_t *issuer)
{
    mldsa_variant_t variant;
    uint8_t cert_body[COT_DIGEST_SIZE];
    int ret;

    /* Compute the "body" that was signed (cert digest) */
    ret = cot_compute_cert_digest(cert, cert_body);
    if (ret != 0)
        return ret;

    /* Verify using issuer's public key */
    switch (issuer->algorithm) {
    case 0x01: variant = MLDSA_VARIANT_44; break;
    case 0x02: variant = MLDSA_VARIANT_65; break;
    case 0x03: variant = MLDSA_VARIANT_87; break;
    default:   return -EINVAL;
    }

    ret = mldsa_verify(variant, cert_body, COT_DIGEST_SIZE,
                       cert->issuer_sig, cert->sig_len,
                       issuer->pk_data);
    if (ret != PQC_SUCCESS)
        return -EACCES;

    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the chain of trust subsystem
 *
 * @return  0 on success, negative on error
 */
int cot_init(void)
{
    if (g_cot_ctx) {
        pr_warn("chain_of_trust: already initialized\n");
        return -EALREADY;
    }

    g_cot_ctx = kzalloc(sizeof(cot_ctx_t), 0);
    if (!g_cot_ctx) {
        pr_err("chain_of_trust: failed to allocate context\n");
        return -ENOMEM;
    }

    g_cot_ctx->next_cert_id = 1;
    g_cot_ctx->enforce = true;
    g_cot_ctx->initialized = true;

    pr_info("chain_of_trust: initialized\n");
    return 0;
}

/**
 * Shutdown the chain of trust subsystem
 */
void cot_shutdown(void)
{
    uint32_t i;

    if (!g_cot_ctx)
        return;

    /* Securely wipe certificate key material */
    for (i = 0; i < g_cot_ctx->cert_count; i++) {
        crypto_secure_zero(&g_cot_ctx->certs[i], sizeof(cot_cert_t));
    }

    kfree(g_cot_ctx);
    g_cot_ctx = NULL;

    pr_info("chain_of_trust: shutdown complete\n");
}

/* ===========================================================================
 * Certificate Management
 * ===========================================================================
 */

/**
 * Add a root certificate (self-signed trust anchor)
 *
 * @param subject       Certificate subject name
 * @param algorithm     Signature algorithm (SIG_ALG_MLDSA_*)
 * @param pk            Public key data
 * @param pk_len        Public key length
 * @param cert_id       Output: assigned certificate ID
 * @return              0 on success, negative on error
 */
int cot_add_root_cert(const char *subject, uint32_t algorithm,
                       const uint8_t *pk, size_t pk_len,
                       uint32_t *cert_id)
{
    cot_cert_t *cert;
    int ret;

    if (!g_cot_ctx || !g_cot_ctx->initialized)
        return -EINVAL;

    if (!subject || !pk || !cert_id)
        return -EINVAL;

    if (g_cot_ctx->cert_count >= COT_MAX_CERTS)
        return -ENOSPC;

    cert = &g_cot_ctx->certs[g_cot_ctx->cert_count];
    crypto_secure_zero(cert, sizeof(cot_cert_t));

    cert->cert_id = g_cot_ctx->next_cert_id++;
    cert->active = true;
    cert->cert_type = COT_CERT_ROOT;
    cert->state = COT_CERT_VALID;
    cert->issuer_cert_id = 0;  /* Self-signed */
    cert->algorithm = algorithm;
    cert->pk_len = pk_len;
    cert->is_ca = true;
    cert->max_chain_depth = COT_MAX_CHAIN_DEPTH;

    memcpy(cert->pk_data, pk, pk_len);

    size_t len = strlen(subject);
    if (len >= COT_MAX_NAME_LEN) len = COT_MAX_NAME_LEN - 1;
    memcpy(cert->subject, subject, len);
    memcpy(cert->issuer, subject, len);  /* Self-signed */

    cert->valid_from = cot_get_timestamp();
    cert->valid_to = 0;  /* No expiry for root */

    ret = cot_compute_cert_digest(cert, cert->cert_digest);
    if (ret != 0) {
        crypto_secure_zero(cert, sizeof(cot_cert_t));
        return ret;
    }

    *cert_id = cert->cert_id;
    g_cot_ctx->cert_count++;

    pr_info("chain_of_trust: added root cert '%s' id=%u\n",
            subject, cert->cert_id);
    return 0;
}

/**
 * Add a signed certificate (intermediate or leaf)
 *
 * @param subject           Certificate subject name
 * @param cert_type         COT_CERT_INTERMEDIATE or COT_CERT_LEAF
 * @param algorithm         Signature algorithm
 * @param pk                Public key data
 * @param pk_len            Public key length
 * @param issuer_cert_id    ID of the issuing certificate
 * @param issuer_sig        Signature from issuer
 * @param sig_len           Signature length
 * @param is_ca             Whether this cert can sign others
 * @param cert_id           Output: assigned certificate ID
 * @return                  0 on success, negative on error
 */
int cot_add_signed_cert(const char *subject, uint32_t cert_type,
                         uint32_t algorithm,
                         const uint8_t *pk, size_t pk_len,
                         uint32_t issuer_cert_id,
                         const uint8_t *issuer_sig, size_t sig_len,
                         bool is_ca, uint32_t *cert_id)
{
    cot_cert_t *cert;
    cot_cert_t *issuer;
    int ret;

    if (!g_cot_ctx || !g_cot_ctx->initialized)
        return -EINVAL;

    if (!subject || !pk || !issuer_sig || !cert_id)
        return -EINVAL;

    if (g_cot_ctx->cert_count >= COT_MAX_CERTS)
        return -ENOSPC;

    /* Verify issuer exists and is a CA */
    issuer = cot_find_cert(issuer_cert_id);
    if (!issuer) {
        pr_err("chain_of_trust: issuer cert %u not found\n",
               issuer_cert_id);
        return -ENOENT;
    }

    if (!issuer->is_ca) {
        pr_err("chain_of_trust: issuer cert %u is not a CA\n",
               issuer_cert_id);
        return -EINVAL;
    }

    cert = &g_cot_ctx->certs[g_cot_ctx->cert_count];
    crypto_secure_zero(cert, sizeof(cot_cert_t));

    cert->cert_id = g_cot_ctx->next_cert_id++;
    cert->active = true;
    cert->cert_type = cert_type;
    cert->state = COT_CERT_VALID;
    cert->algorithm = algorithm;
    cert->pk_len = pk_len;
    cert->issuer_cert_id = issuer_cert_id;
    cert->is_ca = is_ca;
    cert->max_chain_depth = issuer->max_chain_depth > 0 ?
                            issuer->max_chain_depth - 1 : 0;

    memcpy(cert->pk_data, pk, pk_len);
    memcpy(cert->issuer_sig, issuer_sig, sig_len);
    cert->sig_len = sig_len;

    size_t slen = strlen(subject);
    if (slen >= COT_MAX_NAME_LEN) slen = COT_MAX_NAME_LEN - 1;
    memcpy(cert->subject, subject, slen);
    memcpy(cert->issuer, issuer->subject, COT_MAX_NAME_LEN);

    cert->valid_from = cot_get_timestamp();
    cert->valid_to = 0;

    ret = cot_compute_cert_digest(cert, cert->cert_digest);
    if (ret != 0) {
        crypto_secure_zero(cert, sizeof(cot_cert_t));
        return ret;
    }

    *cert_id = cert->cert_id;
    g_cot_ctx->cert_count++;

    pr_info("chain_of_trust: added %s cert '%s' id=%u issuer=%u\n",
            cert_type == COT_CERT_INTERMEDIATE ? "intermediate" : "leaf",
            subject, cert->cert_id, issuer_cert_id);
    return 0;
}

/**
 * Revoke a certificate
 *
 * @param cert_id   Certificate ID to revoke
 * @param reason    Revocation reason
 * @return          0 on success, negative on error
 */
int cot_revoke_cert(uint32_t cert_id, const char *reason)
{
    cot_cert_t *cert;
    cot_revocation_t *rev;

    if (!g_cot_ctx || !g_cot_ctx->initialized)
        return -EINVAL;

    cert = cot_find_cert(cert_id);
    if (!cert)
        return -ENOENT;

    if (g_cot_ctx->revocation_count >= COT_MAX_REVOKED)
        return -ENOSPC;

    cert->state = COT_CERT_REVOKED;

    rev = &g_cot_ctx->revocations[g_cot_ctx->revocation_count];
    rev->cert_id = cert_id;
    memcpy(rev->cert_digest, cert->cert_digest, COT_DIGEST_SIZE);
    rev->revoked_at = cot_get_timestamp();

    if (reason) {
        size_t len = strlen(reason);
        if (len >= COT_MAX_NAME_LEN) len = COT_MAX_NAME_LEN - 1;
        memcpy(rev->reason, reason, len);
    }

    g_cot_ctx->revocation_count++;

    pr_info("chain_of_trust: revoked cert id=%u '%s'\n",
            cert_id, cert->subject);
    return 0;
}

/* ===========================================================================
 * Chain Validation
 * ===========================================================================
 */

/**
 * Validate a certificate chain from leaf to root
 *
 * @param leaf_cert_id  Starting (leaf) certificate ID
 * @param result        Output: chain validation result
 * @return              0 on success, negative on error
 */
int cot_validate_chain(uint32_t leaf_cert_id, cot_chain_result_t *result)
{
    cot_cert_t *current;
    cot_cert_t *issuer;
    uint64_t now;
    uint32_t depth;
    int ret;

    if (!g_cot_ctx || !g_cot_ctx->initialized)
        return -EINVAL;

    if (!result)
        return -EINVAL;

    crypto_secure_zero(result, sizeof(cot_chain_result_t));
    g_cot_ctx->validations++;

    now = cot_get_timestamp();

    current = cot_find_cert(leaf_cert_id);
    if (!current) {
        result->status = COT_CHAIN_BROKEN;
        snprintf(result->reason, COT_MAX_NAME_LEN,
                 "leaf cert %u not found", leaf_cert_id);
        g_cot_ctx->chain_invalid++;
        return 0;
    }

    depth = 0;

    while (current) {
        if (depth >= COT_MAX_CHAIN_DEPTH) {
            result->status = COT_CHAIN_DEPTH_EXCEEDED;
            result->failed_cert_id = current->cert_id;
            snprintf(result->reason, COT_MAX_NAME_LEN,
                     "chain depth exceeded at cert %u", current->cert_id);
            g_cot_ctx->chain_invalid++;
            return 0;
        }

        result->chain_ids[depth] = current->cert_id;

        /* Check revocation */
        if (cot_is_revoked(current->cert_id)) {
            result->status = COT_CHAIN_CERT_REVOKED;
            result->failed_cert_id = current->cert_id;
            snprintf(result->reason, COT_MAX_NAME_LEN,
                     "cert %u is revoked", current->cert_id);
            g_cot_ctx->chain_invalid++;
            return 0;
        }

        /* Check temporal validity */
        if (!cot_is_time_valid(current, now)) {
            result->status = COT_CHAIN_CERT_EXPIRED;
            result->failed_cert_id = current->cert_id;
            snprintf(result->reason, COT_MAX_NAME_LEN,
                     "cert %u time invalid", current->cert_id);
            g_cot_ctx->chain_invalid++;
            return 0;
        }

        /* If this is a root cert, chain is complete */
        if (current->cert_type == COT_CERT_ROOT) {
            depth++;
            break;
        }

        /* Find issuer */
        issuer = cot_find_cert(current->issuer_cert_id);
        if (!issuer) {
            result->status = COT_CHAIN_NO_ROOT;
            result->failed_cert_id = current->cert_id;
            snprintf(result->reason, COT_MAX_NAME_LEN,
                     "issuer %u not found", current->issuer_cert_id);
            g_cot_ctx->chain_invalid++;
            return 0;
        }

        /* Verify signature */
        ret = cot_verify_cert_sig(current, issuer);
        if (ret != 0) {
            result->status = COT_CHAIN_SIG_INVALID;
            result->failed_cert_id = current->cert_id;
            snprintf(result->reason, COT_MAX_NAME_LEN,
                     "sig invalid on cert %u", current->cert_id);
            g_cot_ctx->chain_invalid++;
            return 0;
        }

        current = issuer;
        depth++;
    }

    result->status = COT_CHAIN_VALID;
    result->chain_depth = depth;
    g_cot_ctx->chain_valid++;

    return 0;
}

/**
 * Verify a boot component's signature and chain of trust
 *
 * @param component     Boot component to verify
 * @param result        Output: chain validation result
 * @return              0 on success, negative on error
 */
int cot_verify_component(const cot_boot_component_t *component,
                          cot_chain_result_t *result)
{
    cot_cert_t *signing_cert;
    mldsa_variant_t variant;
    int ret;

    if (!g_cot_ctx || !g_cot_ctx->initialized)
        return -EINVAL;

    if (!component || !result)
        return -EINVAL;

    if (!component->data || !component->signature)
        return -EINVAL;

    /* First validate the certificate chain */
    ret = cot_validate_chain(component->signing_cert_id, result);
    if (ret != 0)
        return ret;

    if (result->status != COT_CHAIN_VALID) {
        pr_warn("chain_of_trust: chain invalid for component '%s'\n",
                component->name);
        return 0;
    }

    /* Now verify the component signature */
    signing_cert = cot_find_cert(component->signing_cert_id);
    if (!signing_cert) {
        result->status = COT_CHAIN_BROKEN;
        return 0;
    }

    switch (signing_cert->algorithm) {
    case 0x01: variant = MLDSA_VARIANT_44; break;
    case 0x02: variant = MLDSA_VARIANT_65; break;
    case 0x03: variant = MLDSA_VARIANT_87; break;
    default:
        result->status = COT_CHAIN_SIG_INVALID;
        return 0;
    }

    ret = mldsa_verify(variant, component->data, component->data_len,
                       component->signature, component->sig_len,
                       signing_cert->pk_data);
    if (ret != PQC_SUCCESS) {
        result->status = COT_CHAIN_SIG_INVALID;
        result->failed_cert_id = signing_cert->cert_id;
        snprintf(result->reason, COT_MAX_NAME_LEN,
                 "component '%.36s' sig invalid", component->name);
        g_cot_ctx->chain_invalid++;
        return 0;
    }

    pr_info("chain_of_trust: verified component '%s' (chain depth=%u)\n",
            component->name, result->chain_depth);
    return 0;
}

/**
 * Set enforcement mode
 */
void cot_set_enforcement(bool enforce)
{
    if (!g_cot_ctx)
        return;

    g_cot_ctx->enforce = enforce;
    pr_info("chain_of_trust: enforcement %s\n",
            enforce ? "enabled" : "disabled");
}

/**
 * Get chain of trust statistics
 */
void cot_get_stats(uint64_t *validations, uint64_t *chain_valid,
                    uint64_t *chain_invalid, uint32_t *num_certs,
                    uint32_t *num_revoked)
{
    if (!g_cot_ctx)
        return;

    if (validations)    *validations = g_cot_ctx->validations;
    if (chain_valid)    *chain_valid = g_cot_ctx->chain_valid;
    if (chain_invalid)  *chain_invalid = g_cot_ctx->chain_invalid;
    if (num_certs)      *num_certs = g_cot_ctx->cert_count;
    if (num_revoked)    *num_revoked = g_cot_ctx->revocation_count;
}
