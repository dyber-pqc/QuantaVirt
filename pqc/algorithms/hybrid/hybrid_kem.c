/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Hybrid Classical + PQC Key Encapsulation
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Implements hybrid KEM combining X25519 (classical ECDH) with ML-KEM
 * (post-quantum lattice-based KEM) to provide security against both
 * classical and quantum adversaries.
 *
 * The hybrid shared secret is derived by concatenating the classical
 * and PQC shared secrets, then applying a KDF (HKDF-SHA3-256) to
 * produce the final key material.
 *
 * Supported combinations:
 *   - X25519 + ML-KEM-768  (recommended, Security Level 3)
 *   - X25519 + ML-KEM-1024 (high security, Security Level 5)
 *   - X25519 + ML-KEM-512  (lightweight, Security Level 1)
 *
 * Reference: draft-ietf-tls-hybrid-design, NIST SP 800-227
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/sha3.h>
#include <pqc/mlkem.h>
#include "curve25519.h"

/* X25519 constants */
#define X25519_KEY_SIZE             32
#define X25519_SHARED_SECRET_SIZE   32

/* Hybrid KEM variants */
typedef enum {
    HYBRID_KEM_X25519_MLKEM512  = 0,
    HYBRID_KEM_X25519_MLKEM768  = 1,
    HYBRID_KEM_X25519_MLKEM1024 = 2
} hybrid_kem_variant_t;

/* Hybrid KEM public key: X25519 public key || ML-KEM public key */
typedef struct {
    hybrid_kem_variant_t variant;
    uint8_t x25519_pk[X25519_KEY_SIZE];
    uint8_t mlkem_pk[MLKEM_MAX_PUBLICKEYBYTES];
    size_t mlkem_pk_len;
} hybrid_kem_public_key_t;

/* Hybrid KEM secret key: X25519 secret key || ML-KEM secret key */
typedef struct {
    hybrid_kem_variant_t variant;
    uint8_t x25519_sk[X25519_KEY_SIZE];
    uint8_t mlkem_sk[MLKEM_MAX_SECRETKEYBYTES];
    size_t mlkem_sk_len;
} hybrid_kem_secret_key_t;

/* Hybrid KEM ciphertext: X25519 ephemeral public || ML-KEM ciphertext */
typedef struct {
    hybrid_kem_variant_t variant;
    uint8_t x25519_ephemeral[X25519_KEY_SIZE];
    uint8_t mlkem_ct[MLKEM_MAX_CIPHERTEXTBYTES];
    size_t mlkem_ct_len;
} hybrid_kem_ciphertext_t;

/* Maximum hybrid shared secret (before KDF) */
#define HYBRID_KEM_RAW_SS_SIZE  (X25519_SHARED_SECRET_SIZE + MLKEM_SHARED_SECRET_SIZE)

/* Final hybrid shared secret size */
#define HYBRID_KEM_SS_SIZE      32

/* HKDF label for hybrid KEM */
static const char HYBRID_KEM_LABEL[] = "QuantaVirt-Hybrid-KEM-v1";

/*
 * Get ML-KEM variant from hybrid variant
 */
static mlkem_variant_t hybrid_kem_get_mlkem_variant(hybrid_kem_variant_t variant)
{
    switch (variant) {
    case HYBRID_KEM_X25519_MLKEM512:
        return MLKEM_512;
    case HYBRID_KEM_X25519_MLKEM768:
        return MLKEM_768;
    case HYBRID_KEM_X25519_MLKEM1024:
        return MLKEM_1024;
    default:
        return MLKEM_768;
    }
}

/*
 * Get ML-KEM public key size for hybrid variant
 */
static size_t hybrid_kem_mlkem_pk_size(hybrid_kem_variant_t variant)
{
    switch (variant) {
    case HYBRID_KEM_X25519_MLKEM512:
        return MLKEM_512_PUBLIC_KEY_SIZE;
    case HYBRID_KEM_X25519_MLKEM768:
        return MLKEM_768_PUBLIC_KEY_SIZE;
    case HYBRID_KEM_X25519_MLKEM1024:
        return MLKEM_1024_PUBLIC_KEY_SIZE;
    default:
        return 0;
    }
}

/*
 * Get ML-KEM secret key size for hybrid variant
 */
static size_t hybrid_kem_mlkem_sk_size(hybrid_kem_variant_t variant)
{
    switch (variant) {
    case HYBRID_KEM_X25519_MLKEM512:
        return MLKEM_512_SECRET_KEY_SIZE;
    case HYBRID_KEM_X25519_MLKEM768:
        return MLKEM_768_SECRET_KEY_SIZE;
    case HYBRID_KEM_X25519_MLKEM1024:
        return MLKEM_1024_SECRET_KEY_SIZE;
    default:
        return 0;
    }
}

/*
 * Get ML-KEM ciphertext size for hybrid variant
 */
static size_t hybrid_kem_mlkem_ct_size(hybrid_kem_variant_t variant)
{
    switch (variant) {
    case HYBRID_KEM_X25519_MLKEM512:
        return MLKEM_512_CIPHERTEXT_SIZE;
    case HYBRID_KEM_X25519_MLKEM768:
        return MLKEM_768_CIPHERTEXT_SIZE;
    case HYBRID_KEM_X25519_MLKEM1024:
        return MLKEM_1024_CIPHERTEXT_SIZE;
    default:
        return 0;
    }
}

/*
 * X25519 keypair (RFC 7748): random clamped scalar, pk = X25519(sk, 9).
 */
static int x25519_keygen(uint8_t pk[X25519_KEY_SIZE],
                          uint8_t sk[X25519_KEY_SIZE])
{
    if (crypto_random_bytes(sk, X25519_KEY_SIZE) != 0)
        return -EIO;
    qv_x25519_base(pk, sk);
    return 0;
}

/*
 * X25519 Diffie-Hellman (RFC 7748). Rejects an all-zero result, i.e. a
 * small-order peer point (section 6.1).
 */
static int x25519_dh(uint8_t ss[X25519_SHARED_SECRET_SIZE],
                      const uint8_t sk[X25519_KEY_SIZE],
                      const uint8_t pk[X25519_KEY_SIZE])
{
    return qv_x25519(ss, sk, pk) == 0 ? 0 : -EBADMSG;
}

/*
 * Combine the two shared secrets (X-Wing style):
 *   ss = HKDF-SHA3-256(ikm = mlkem_ss || x25519_ss || x25519_ct || x25519_pk,
 *                      info = label)
 * Binding the X25519 ephemeral and recipient keys keeps the result secure
 * as long as either component is.
 */
static int hybrid_kem_combine_secrets(const uint8_t *x25519_ss,
                                       const uint8_t *mlkem_ss,
                                       const uint8_t *x25519_ct,
                                       const uint8_t *x25519_pk,
                                       uint8_t *combined_ss)
{
    uint8_t ikm[MLKEM_SHARED_SECRET_SIZE + X25519_SHARED_SECRET_SIZE +
                2 * X25519_KEY_SIZE];
    size_t o = 0;
    int ret;

    memcpy(ikm + o, mlkem_ss, MLKEM_SHARED_SECRET_SIZE);
    o += MLKEM_SHARED_SECRET_SIZE;
    memcpy(ikm + o, x25519_ss, X25519_SHARED_SECRET_SIZE);
    o += X25519_SHARED_SECRET_SIZE;
    memcpy(ikm + o, x25519_ct, X25519_KEY_SIZE);
    o += X25519_KEY_SIZE;
    memcpy(ikm + o, x25519_pk, X25519_KEY_SIZE);
    o += X25519_KEY_SIZE;

    ret = crypto_hkdf(NULL, 0, ikm, o,
                      (const uint8_t *)HYBRID_KEM_LABEL,
                      sizeof(HYBRID_KEM_LABEL) - 1,
                      combined_ss, HYBRID_KEM_SS_SIZE);

    crypto_secure_zero(ikm, sizeof(ikm));
    return ret ? -EIO : 0;
}

/*
 * Generate hybrid KEM keypair
 *
 * Generates both an X25519 keypair and an ML-KEM keypair.
 *
 * @param variant   Hybrid KEM variant
 * @param pk        Output: hybrid public key
 * @param sk        Output: hybrid secret key
 * @return          0 on success, negative errno on failure
 */
int hybrid_kem_keygen(hybrid_kem_variant_t variant,
                       hybrid_kem_public_key_t *pk,
                       hybrid_kem_secret_key_t *sk)
{
    mlkem_variant_t mlkem_var;
    int ret;

    if (!pk || !sk)
        return -EINVAL;

    memset(pk, 0, sizeof(*pk));
    memset(sk, 0, sizeof(*sk));

    pk->variant = variant;
    sk->variant = variant;

    mlkem_var = hybrid_kem_get_mlkem_variant(variant);

    /* Step 1: Generate X25519 keypair */
    ret = x25519_keygen(pk->x25519_pk, sk->x25519_sk);
    if (ret) {
        pr_err("HYBRID-KEM: X25519 keygen failed: %d\n", ret);
        goto err_cleanup;
    }

    /* Step 2: Generate ML-KEM keypair */
    ret = mlkem_keygen(mlkem_var, pk->mlkem_pk, sk->mlkem_sk);
    if (ret) {
        pr_err("HYBRID-KEM: ML-KEM keygen failed: %d\n", ret);
        goto err_cleanup;
    }

    pk->mlkem_pk_len = hybrid_kem_mlkem_pk_size(variant);
    sk->mlkem_sk_len = hybrid_kem_mlkem_sk_size(variant);

    pr_debug("HYBRID-KEM: Keypair generated (variant=%d)\n", variant);
    return 0;

err_cleanup:
    crypto_secure_zero(sk, sizeof(*sk));
    memset(pk, 0, sizeof(*pk));
    return ret;
}

/*
 * Hybrid KEM encapsulation
 *
 * Performs both X25519 key agreement and ML-KEM encapsulation,
 * then combines the two shared secrets into a single hybrid secret.
 *
 * @param variant   Hybrid KEM variant
 * @param pk        Recipient's hybrid public key
 * @param ct        Output: hybrid ciphertext
 * @param ss        Output: hybrid shared secret (32 bytes)
 * @return          0 on success
 */
int hybrid_kem_encaps(hybrid_kem_variant_t variant,
                       const hybrid_kem_public_key_t *pk,
                       hybrid_kem_ciphertext_t *ct,
                       uint8_t ss[HYBRID_KEM_SS_SIZE])
{
    mlkem_variant_t mlkem_var;
    uint8_t x25519_eph_sk[X25519_KEY_SIZE];
    uint8_t x25519_ss[X25519_SHARED_SECRET_SIZE];
    uint8_t mlkem_ss[MLKEM_SHARED_SECRET_SIZE];
    int ret;

    if (!pk || !ct || !ss)
        return -EINVAL;

    memset(ct, 0, sizeof(*ct));
    ct->variant = variant;

    mlkem_var = hybrid_kem_get_mlkem_variant(variant);

    /* Step 1: Generate ephemeral X25519 keypair and compute DH */
    ret = x25519_keygen(ct->x25519_ephemeral, x25519_eph_sk);
    if (ret) {
        pr_err("HYBRID-KEM: X25519 ephemeral keygen failed: %d\n", ret);
        goto err_cleanup;
    }

    ret = x25519_dh(x25519_ss, x25519_eph_sk, pk->x25519_pk);
    if (ret) {
        pr_err("HYBRID-KEM: X25519 DH failed: %d\n", ret);
        goto err_cleanup;
    }

    /* Step 2: ML-KEM encapsulation */
    ret = mlkem_encaps(mlkem_var, ct->mlkem_ct, mlkem_ss, pk->mlkem_pk);
    if (ret) {
        pr_err("HYBRID-KEM: ML-KEM encaps failed: %d\n", ret);
        goto err_cleanup;
    }

    ct->mlkem_ct_len = hybrid_kem_mlkem_ct_size(variant);

    /* Step 3: Combine shared secrets */
    ret = hybrid_kem_combine_secrets(x25519_ss, mlkem_ss,
                                     ct->x25519_ephemeral, pk->x25519_pk, ss);
    if (ret) {
        pr_err("HYBRID-KEM: Secret combination failed: %d\n", ret);
        goto err_cleanup;
    }

    pr_debug("HYBRID-KEM: Encapsulation complete (variant=%d)\n", variant);

err_cleanup:
    crypto_secure_zero(x25519_eph_sk, sizeof(x25519_eph_sk));
    crypto_secure_zero(x25519_ss, sizeof(x25519_ss));
    crypto_secure_zero(mlkem_ss, sizeof(mlkem_ss));

    if (ret) {
        memset(ct, 0, sizeof(*ct));
        crypto_secure_zero(ss, HYBRID_KEM_SS_SIZE);
    }

    return ret;
}

/*
 * Hybrid KEM decapsulation
 *
 * Performs both X25519 key agreement and ML-KEM decapsulation,
 * then combines the two shared secrets to recover the hybrid secret.
 *
 * @param variant   Hybrid KEM variant
 * @param sk        Recipient's hybrid secret key
 * @param ct        Hybrid ciphertext from encapsulation
 * @param ss        Output: hybrid shared secret (32 bytes)
 * @return          0 on success
 */
int hybrid_kem_decaps(hybrid_kem_variant_t variant,
                       const hybrid_kem_secret_key_t *sk,
                       const hybrid_kem_ciphertext_t *ct,
                       uint8_t ss[HYBRID_KEM_SS_SIZE])
{
    mlkem_variant_t mlkem_var;
    uint8_t x25519_ss[X25519_SHARED_SECRET_SIZE];
    uint8_t mlkem_ss[MLKEM_SHARED_SECRET_SIZE];
    uint8_t own_pk[X25519_KEY_SIZE];
    int ret;

    if (!sk || !ct || !ss)
        return -EINVAL;

    mlkem_var = hybrid_kem_get_mlkem_variant(variant);

    /* Step 1: X25519 key agreement with ephemeral public key */
    ret = x25519_dh(x25519_ss, sk->x25519_sk, ct->x25519_ephemeral);
    if (ret) {
        pr_err("HYBRID-KEM: X25519 DH (decaps) failed: %d\n", ret);
        goto err_cleanup;
    }

    /* Step 2: ML-KEM decapsulation */
    ret = mlkem_decaps(mlkem_var, mlkem_ss, ct->mlkem_ct, sk->mlkem_sk);
    if (ret) {
        pr_err("HYBRID-KEM: ML-KEM decaps failed: %d\n", ret);
        goto err_cleanup;
    }

    /* Step 3: Combine shared secrets (must produce same result as encaps) */
    qv_x25519_base(own_pk, sk->x25519_sk);
    ret = hybrid_kem_combine_secrets(x25519_ss, mlkem_ss,
                                     ct->x25519_ephemeral, own_pk, ss);
    crypto_secure_zero(own_pk, sizeof(own_pk));
    if (ret) {
        pr_err("HYBRID-KEM: Secret combination (decaps) failed: %d\n", ret);
        goto err_cleanup;
    }

    pr_debug("HYBRID-KEM: Decapsulation complete (variant=%d)\n", variant);

err_cleanup:
    crypto_secure_zero(x25519_ss, sizeof(x25519_ss));
    crypto_secure_zero(mlkem_ss, sizeof(mlkem_ss));

    if (ret)
        crypto_secure_zero(ss, HYBRID_KEM_SS_SIZE);

    return ret;
}

/*
 * Get total hybrid public key size (for serialization)
 */
size_t hybrid_kem_pk_size(hybrid_kem_variant_t variant)
{
    return X25519_KEY_SIZE + hybrid_kem_mlkem_pk_size(variant);
}

/*
 * Get total hybrid ciphertext size (for serialization)
 */
size_t hybrid_kem_ct_size(hybrid_kem_variant_t variant)
{
    return X25519_KEY_SIZE + hybrid_kem_mlkem_ct_size(variant);
}

/*
 * Serialize hybrid public key to byte buffer
 */
int hybrid_kem_serialize_pk(const hybrid_kem_public_key_t *pk,
                              uint8_t *buf, size_t *buf_len)
{
    size_t total_len;

    if (!pk || !buf || !buf_len)
        return -EINVAL;

    total_len = X25519_KEY_SIZE + pk->mlkem_pk_len;

    if (*buf_len < total_len) {
        *buf_len = total_len;
        return -ENOSPC;
    }

    memcpy(buf, pk->x25519_pk, X25519_KEY_SIZE);
    memcpy(buf + X25519_KEY_SIZE, pk->mlkem_pk, pk->mlkem_pk_len);
    *buf_len = total_len;

    return 0;
}

/*
 * Deserialize hybrid public key from byte buffer
 */
int hybrid_kem_deserialize_pk(hybrid_kem_public_key_t *pk,
                                hybrid_kem_variant_t variant,
                                const uint8_t *buf, size_t buf_len)
{
    size_t mlkem_pk_len;

    if (!pk || !buf)
        return -EINVAL;

    mlkem_pk_len = hybrid_kem_mlkem_pk_size(variant);

    if (buf_len < X25519_KEY_SIZE + mlkem_pk_len)
        return -EINVAL;

    pk->variant = variant;
    memcpy(pk->x25519_pk, buf, X25519_KEY_SIZE);
    memcpy(pk->mlkem_pk, buf + X25519_KEY_SIZE, mlkem_pk_len);
    pk->mlkem_pk_len = mlkem_pk_len;

    return 0;
}
