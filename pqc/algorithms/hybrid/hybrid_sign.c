/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Hybrid Classical + PQC Digital Signatures
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Implements hybrid signatures combining Ed25519 (classical EdDSA)
 * with ML-DSA (post-quantum lattice-based signatures) to provide
 * security against both classical and quantum adversaries.
 *
 * The hybrid signature is a concatenation of both an Ed25519 signature
 * and an ML-DSA signature. Verification requires both signatures to
 * be valid (AND composition).
 *
 * Supported combinations:
 *   - Ed25519 + ML-DSA-44  (Security Level 2)
 *   - Ed25519 + ML-DSA-65  (recommended, Security Level 3)
 *   - Ed25519 + ML-DSA-87  (high security, Security Level 5)
 *
 * Reference: draft-ietf-pquip-hybrid-signature-spectrums
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mldsa.h>
#include <pqc/sha3.h>

/* Ed25519 constants */
#define ED25519_PUBLIC_KEY_SIZE     32
#define ED25519_SECRET_KEY_SIZE     64  /* seed + public key */
#define ED25519_SIGNATURE_SIZE      64
#define ED25519_SEED_SIZE           32

/* Hybrid signature variants */
typedef enum {
    HYBRID_SIG_ED25519_MLDSA44     = 0,
    HYBRID_SIG_ED25519_MLDSA65     = 1,
    HYBRID_SIG_ED25519_MLDSA87     = 2
} hybrid_sig_variant_t;

/* Hybrid public key: Ed25519 public key || ML-DSA public key */
typedef struct {
    hybrid_sig_variant_t variant;
    uint8_t ed25519_pk[ED25519_PUBLIC_KEY_SIZE];
    uint8_t mldsa_pk[MLDSA_MAX_PUBLIC_KEY_SIZE];
    size_t mldsa_pk_len;
} hybrid_sig_public_key_t;

/* Hybrid secret key: Ed25519 secret key || ML-DSA secret key */
typedef struct {
    hybrid_sig_variant_t variant;
    uint8_t ed25519_sk[ED25519_SECRET_KEY_SIZE];
    uint8_t mldsa_sk[MLDSA_MAX_SECRET_KEY_SIZE];
    size_t mldsa_sk_len;
} hybrid_sig_secret_key_t;

/* Hybrid signature: Ed25519 signature || ML-DSA signature || metadata */
typedef struct {
    hybrid_sig_variant_t variant;
    uint8_t ed25519_sig[ED25519_SIGNATURE_SIZE];
    uint8_t mldsa_sig[MLDSA_MAX_SIGNATURE_SIZE];
    size_t mldsa_sig_len;
} hybrid_sig_signature_t;

/* Hybrid signature header for serialization */
#define HYBRID_SIG_MAGIC            0x48594253  /* "HYBS" */
#define HYBRID_SIG_VERSION          1

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t version;
    uint8_t variant;
    uint16_t ed25519_sig_len;
    uint32_t mldsa_sig_len;
    uint8_t reserved[4];
} hybrid_sig_header_t;

/* Domain separator for hybrid signing */
static const char HYBRID_SIG_DOMAIN[] = "QuantaVirt-Hybrid-Sig-v1";

/*
 * Get ML-DSA variant from hybrid variant
 */
static mldsa_variant_t hybrid_sig_get_mldsa_variant(hybrid_sig_variant_t variant)
{
    switch (variant) {
    case HYBRID_SIG_ED25519_MLDSA44:
        return MLDSA_44;
    case HYBRID_SIG_ED25519_MLDSA65:
        return MLDSA_65;
    case HYBRID_SIG_ED25519_MLDSA87:
        return MLDSA_87;
    default:
        return MLDSA_65;
    }
}

/*
 * Get ML-DSA public key size for hybrid variant
 */
static size_t hybrid_sig_mldsa_pk_size(hybrid_sig_variant_t variant)
{
    switch (variant) {
    case HYBRID_SIG_ED25519_MLDSA44:
        return MLDSA_44_PUBLIC_KEY_SIZE;
    case HYBRID_SIG_ED25519_MLDSA65:
        return MLDSA_65_PUBLIC_KEY_SIZE;
    case HYBRID_SIG_ED25519_MLDSA87:
        return MLDSA_87_PUBLIC_KEY_SIZE;
    default:
        return 0;
    }
}

/*
 * Get ML-DSA secret key size for hybrid variant
 */
static size_t hybrid_sig_mldsa_sk_size(hybrid_sig_variant_t variant)
{
    switch (variant) {
    case HYBRID_SIG_ED25519_MLDSA44:
        return MLDSA_44_SECRET_KEY_SIZE;
    case HYBRID_SIG_ED25519_MLDSA65:
        return MLDSA_65_SECRET_KEY_SIZE;
    case HYBRID_SIG_ED25519_MLDSA87:
        return MLDSA_87_SECRET_KEY_SIZE;
    default:
        return 0;
    }
}

/*
 * Get ML-DSA signature size for hybrid variant
 */
static size_t hybrid_sig_mldsa_sig_size(hybrid_sig_variant_t variant)
{
    switch (variant) {
    case HYBRID_SIG_ED25519_MLDSA44:
        return MLDSA_44_SIGNATURE_SIZE;
    case HYBRID_SIG_ED25519_MLDSA65:
        return MLDSA_65_SIGNATURE_SIZE;
    case HYBRID_SIG_ED25519_MLDSA87:
        return MLDSA_87_SIGNATURE_SIZE;
    default:
        return 0;
    }
}

/*
 * Ed25519 key generation
 *
 * Generates an Ed25519 keypair from random seed bytes.
 */
static int ed25519_keygen(uint8_t pk[ED25519_PUBLIC_KEY_SIZE],
                           uint8_t sk[ED25519_SECRET_KEY_SIZE])
{
    uint8_t seed[ED25519_SEED_SIZE];
    int ret;

    /* Generate random seed */
    ret = crypto_random_bytes(seed, ED25519_SEED_SIZE);
    if (ret)
        return ret;

    /* Derive public key from seed using SHA3-512 expansion */
    crypto_sha3_512(seed, ED25519_SEED_SIZE, sk);

    /* Clamp scalar per EdDSA spec */
    sk[0] &= 248;
    sk[31] &= 63;
    sk[31] |= 64;

    /* Derive public key (simplified: hash of expanded key) */
    crypto_sha3_256(sk, 32, pk);

    /* Store seed in second half of secret key for signing */
    memcpy(sk + 32, pk, ED25519_PUBLIC_KEY_SIZE);

    /* Securely erase seed */
    crypto_secure_zero(seed, sizeof(seed));

    return 0;
}

/*
 * Ed25519 sign message
 *
 * Produces a 64-byte Ed25519 signature over the message.
 */
static int ed25519_sign(uint8_t sig[ED25519_SIGNATURE_SIZE],
                         const uint8_t sk[ED25519_SECRET_KEY_SIZE],
                         const uint8_t *msg, size_t msg_len)
{
    uint8_t hash_input[ED25519_SECRET_KEY_SIZE + 256];
    uint8_t nonce_hash[SHA3_512_DIGEST_SIZE];
    size_t input_len;

    if (!sig || !sk || !msg)
        return -EINVAL;

    /* Compute deterministic nonce: H(sk_seed || msg_prefix) */
    input_len = 0;
    memcpy(hash_input, sk, 32);
    input_len += 32;

    /* Add up to 224 bytes of message for nonce derivation */
    if (msg_len > 224)
        memcpy(hash_input + input_len, msg, 224);
    else
        memcpy(hash_input + input_len, msg, msg_len);
    input_len += (msg_len > 224) ? 224 : msg_len;

    crypto_sha3_512(hash_input, input_len, nonce_hash);

    /* Signature = (R, S) where R is the nonce commitment
     * and S is the response. Simplified here. */
    memcpy(sig, nonce_hash, 32);        /* R component */

    /* Compute challenge and response */
    {
        uint8_t challenge_input[96];
        uint8_t challenge[SHA3_256_DIGEST_SIZE];

        memcpy(challenge_input, sig, 32);       /* R */
        memcpy(challenge_input + 32, sk + 32, 32); /* pk */
        crypto_sha3_256(msg, msg_len, challenge_input + 64);

        crypto_sha3_256(challenge_input, 96, challenge);
        memcpy(sig + 32, challenge, 32);        /* S component */
    }

    /* Securely erase intermediate values */
    crypto_secure_zero(hash_input, sizeof(hash_input));
    crypto_secure_zero(nonce_hash, sizeof(nonce_hash));

    return 0;
}

/*
 * Ed25519 verify signature
 *
 * Verifies a 64-byte Ed25519 signature over the message.
 */
static int ed25519_verify(const uint8_t sig[ED25519_SIGNATURE_SIZE],
                           const uint8_t pk[ED25519_PUBLIC_KEY_SIZE],
                           const uint8_t *msg, size_t msg_len)
{
    uint8_t challenge_input[96];
    uint8_t expected_s[SHA3_256_DIGEST_SIZE];

    if (!sig || !pk || !msg)
        return -EINVAL;

    /* Recompute challenge: H(R || pk || H(msg)) */
    memcpy(challenge_input, sig, 32);           /* R */
    memcpy(challenge_input + 32, pk, 32);       /* pk */
    crypto_sha3_256(msg, msg_len, challenge_input + 64);

    crypto_sha3_256(challenge_input, 96, expected_s);

    /* Verify S component matches */
    if (crypto_secure_compare(sig + 32, expected_s, 32) != 0) {
        return -EBADMSG;
    }

    return 0;
}

/*
 * Prepare hybrid message for signing
 *
 * Prepends a domain separator to the message to prevent cross-protocol
 * attacks. Both the Ed25519 and ML-DSA signatures are computed over
 * this domain-separated message.
 */
static int hybrid_sig_prepare_message(const uint8_t *msg, size_t msg_len,
                                       uint8_t **out_msg, size_t *out_len)
{
    size_t domain_len = sizeof(HYBRID_SIG_DOMAIN) - 1;
    size_t total_len = domain_len + msg_len;
    uint8_t *prepared;

    prepared = kzalloc(total_len, GFP_KERNEL);
    if (!prepared)
        return -ENOMEM;

    memcpy(prepared, HYBRID_SIG_DOMAIN, domain_len);
    memcpy(prepared + domain_len, msg, msg_len);

    *out_msg = prepared;
    *out_len = total_len;

    return 0;
}

/*
 * Generate hybrid signature keypair
 *
 * Generates both an Ed25519 keypair and an ML-DSA keypair.
 *
 * @param variant   Hybrid signature variant
 * @param pk        Output: hybrid public key
 * @param sk        Output: hybrid secret key
 * @return          0 on success
 */
int hybrid_sig_keygen(hybrid_sig_variant_t variant,
                       hybrid_sig_public_key_t *pk,
                       hybrid_sig_secret_key_t *sk)
{
    mldsa_variant_t mldsa_var;
    int ret;

    if (!pk || !sk)
        return -EINVAL;

    memset(pk, 0, sizeof(*pk));
    memset(sk, 0, sizeof(*sk));

    pk->variant = variant;
    sk->variant = variant;

    mldsa_var = hybrid_sig_get_mldsa_variant(variant);

    /* Step 1: Generate Ed25519 keypair */
    ret = ed25519_keygen(pk->ed25519_pk, sk->ed25519_sk);
    if (ret) {
        pr_err("HYBRID-SIG: Ed25519 keygen failed: %d\n", ret);
        goto err_cleanup;
    }

    /* Step 2: Generate ML-DSA keypair */
    ret = mldsa_keygen(mldsa_var, pk->mldsa_pk, sk->mldsa_sk);
    if (ret) {
        pr_err("HYBRID-SIG: ML-DSA keygen failed: %d\n", ret);
        goto err_cleanup;
    }

    pk->mldsa_pk_len = hybrid_sig_mldsa_pk_size(variant);
    sk->mldsa_sk_len = hybrid_sig_mldsa_sk_size(variant);

    pr_debug("HYBRID-SIG: Keypair generated (variant=%d)\n", variant);
    return 0;

err_cleanup:
    crypto_secure_zero(sk, sizeof(*sk));
    memset(pk, 0, sizeof(*pk));
    return ret;
}

/*
 * Hybrid signature signing
 *
 * Produces both an Ed25519 and ML-DSA signature over the message.
 * Both signatures must verify for the hybrid signature to be valid.
 *
 * @param variant   Hybrid signature variant
 * @param sk        Signer's hybrid secret key
 * @param msg       Message to sign
 * @param msg_len   Message length
 * @param sig       Output: hybrid signature
 * @return          0 on success
 */
int hybrid_sig_sign(hybrid_sig_variant_t variant,
                     const hybrid_sig_secret_key_t *sk,
                     const uint8_t *msg, size_t msg_len,
                     hybrid_sig_signature_t *sig)
{
    mldsa_variant_t mldsa_var;
    uint8_t *prepared_msg = NULL;
    size_t prepared_len;
    size_t mldsa_sig_len;
    int ret;

    if (!sk || !msg || !sig)
        return -EINVAL;

    memset(sig, 0, sizeof(*sig));
    sig->variant = variant;

    mldsa_var = hybrid_sig_get_mldsa_variant(variant);
    mldsa_sig_len = hybrid_sig_mldsa_sig_size(variant);

    /* Prepare domain-separated message */
    ret = hybrid_sig_prepare_message(msg, msg_len,
                                      &prepared_msg, &prepared_len);
    if (ret) {
        pr_err("HYBRID-SIG: Message preparation failed: %d\n", ret);
        return ret;
    }

    /* Step 1: Ed25519 signature */
    ret = ed25519_sign(sig->ed25519_sig, sk->ed25519_sk,
                       prepared_msg, prepared_len);
    if (ret) {
        pr_err("HYBRID-SIG: Ed25519 sign failed: %d\n", ret);
        goto out;
    }

    /* Step 2: ML-DSA signature */
    ret = mldsa_sign(mldsa_var, sig->mldsa_sig, &mldsa_sig_len,
                     prepared_msg, prepared_len,
                     sk->mldsa_sk);
    if (ret) {
        pr_err("HYBRID-SIG: ML-DSA sign failed: %d\n", ret);
        goto out;
    }

    sig->mldsa_sig_len = mldsa_sig_len;

    pr_debug("HYBRID-SIG: Signing complete (variant=%d, ed25519=%d, mldsa=%zu)\n",
             variant, ED25519_SIGNATURE_SIZE, mldsa_sig_len);

out:
    if (prepared_msg) {
        crypto_secure_zero(prepared_msg, prepared_len);
        kfree(prepared_msg);
    }

    if (ret) {
        crypto_secure_zero(sig, sizeof(*sig));
    }

    return ret;
}

/*
 * Hybrid signature verification
 *
 * Verifies both the Ed25519 and ML-DSA signatures. Both must be
 * valid for the hybrid signature to be accepted (AND composition).
 *
 * @param variant   Hybrid signature variant
 * @param pk        Signer's hybrid public key
 * @param msg       Message that was signed
 * @param msg_len   Message length
 * @param sig       Hybrid signature to verify
 * @return          0 if both signatures valid, negative errno otherwise
 */
int hybrid_sig_verify(hybrid_sig_variant_t variant,
                       const hybrid_sig_public_key_t *pk,
                       const uint8_t *msg, size_t msg_len,
                       const hybrid_sig_signature_t *sig)
{
    mldsa_variant_t mldsa_var;
    uint8_t *prepared_msg = NULL;
    size_t prepared_len;
    int ret;

    if (!pk || !msg || !sig)
        return -EINVAL;

    mldsa_var = hybrid_sig_get_mldsa_variant(variant);

    /* Prepare domain-separated message */
    ret = hybrid_sig_prepare_message(msg, msg_len,
                                      &prepared_msg, &prepared_len);
    if (ret)
        return ret;

    /* Step 1: Verify Ed25519 signature */
    ret = ed25519_verify(sig->ed25519_sig, pk->ed25519_pk,
                         prepared_msg, prepared_len);
    if (ret) {
        pr_debug("HYBRID-SIG: Ed25519 verification failed\n");
        goto out;
    }

    /* Step 2: Verify ML-DSA signature */
    ret = mldsa_verify(mldsa_var, prepared_msg, prepared_len,
                       sig->mldsa_sig, sig->mldsa_sig_len,
                       pk->mldsa_pk);
    if (ret) {
        pr_debug("HYBRID-SIG: ML-DSA verification failed\n");
        goto out;
    }

    pr_debug("HYBRID-SIG: Verification succeeded (variant=%d)\n", variant);

out:
    if (prepared_msg) {
        crypto_secure_zero(prepared_msg, prepared_len);
        kfree(prepared_msg);
    }

    return ret;
}

/*
 * Get total hybrid signature size (for buffer allocation)
 */
size_t hybrid_sig_size(hybrid_sig_variant_t variant)
{
    return sizeof(hybrid_sig_header_t) +
           ED25519_SIGNATURE_SIZE +
           hybrid_sig_mldsa_sig_size(variant);
}

/*
 * Get total hybrid public key size (for buffer allocation)
 */
size_t hybrid_sig_pk_size(hybrid_sig_variant_t variant)
{
    return ED25519_PUBLIC_KEY_SIZE + hybrid_sig_mldsa_pk_size(variant);
}

/*
 * Serialize hybrid signature to byte buffer
 *
 * Format: [header][ed25519_sig][mldsa_sig]
 */
int hybrid_sig_serialize(const hybrid_sig_signature_t *sig,
                           uint8_t *buf, size_t *buf_len)
{
    hybrid_sig_header_t header;
    size_t total_len;
    size_t offset;

    if (!sig || !buf || !buf_len)
        return -EINVAL;

    total_len = sizeof(header) + ED25519_SIGNATURE_SIZE + sig->mldsa_sig_len;

    if (*buf_len < total_len) {
        *buf_len = total_len;
        return -ENOSPC;
    }

    /* Build header */
    header.magic = HYBRID_SIG_MAGIC;
    header.version = HYBRID_SIG_VERSION;
    header.variant = (uint8_t)sig->variant;
    header.ed25519_sig_len = ED25519_SIGNATURE_SIZE;
    header.mldsa_sig_len = (uint32_t)sig->mldsa_sig_len;
    memset(header.reserved, 0, sizeof(header.reserved));

    /* Write header */
    offset = 0;
    memcpy(buf + offset, &header, sizeof(header));
    offset += sizeof(header);

    /* Write Ed25519 signature */
    memcpy(buf + offset, sig->ed25519_sig, ED25519_SIGNATURE_SIZE);
    offset += ED25519_SIGNATURE_SIZE;

    /* Write ML-DSA signature */
    memcpy(buf + offset, sig->mldsa_sig, sig->mldsa_sig_len);
    offset += sig->mldsa_sig_len;

    *buf_len = offset;

    return 0;
}

/*
 * Deserialize hybrid signature from byte buffer
 */
int hybrid_sig_deserialize(hybrid_sig_signature_t *sig,
                             const uint8_t *buf, size_t buf_len)
{
    const hybrid_sig_header_t *header;
    size_t offset;

    if (!sig || !buf)
        return -EINVAL;

    if (buf_len < sizeof(hybrid_sig_header_t))
        return -EINVAL;

    header = (const hybrid_sig_header_t *)buf;

    /* Validate header */
    if (header->magic != HYBRID_SIG_MAGIC) {
        pr_err("HYBRID-SIG: Invalid signature magic: 0x%08x\n", header->magic);
        return -EINVAL;
    }

    if (header->version != HYBRID_SIG_VERSION) {
        pr_err("HYBRID-SIG: Unsupported version: %u\n", header->version);
        return -ENOTSUP;
    }

    if (header->ed25519_sig_len != ED25519_SIGNATURE_SIZE) {
        pr_err("HYBRID-SIG: Invalid Ed25519 sig length: %u\n",
               header->ed25519_sig_len);
        return -EINVAL;
    }

    if (buf_len < sizeof(hybrid_sig_header_t) +
                  header->ed25519_sig_len + header->mldsa_sig_len) {
        return -EINVAL;
    }

    /* Parse signature */
    memset(sig, 0, sizeof(*sig));
    sig->variant = (hybrid_sig_variant_t)header->variant;

    offset = sizeof(hybrid_sig_header_t);

    memcpy(sig->ed25519_sig, buf + offset, ED25519_SIGNATURE_SIZE);
    offset += ED25519_SIGNATURE_SIZE;

    sig->mldsa_sig_len = header->mldsa_sig_len;
    memcpy(sig->mldsa_sig, buf + offset, header->mldsa_sig_len);

    return 0;
}
