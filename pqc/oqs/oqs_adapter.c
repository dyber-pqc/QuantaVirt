/* ===========================================================================
 * QuantaVirt Hypervisor - liboqs Adapter Layer Implementation
 * File: pqc/oqs/oqs_adapter.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * When HAVE_LIBOQS is defined, delegates to liboqs (OQS_KEM_*, OQS_SIG_*).
 * Otherwise, calls QuantaVirt's built-in ML-KEM and ML-DSA implementations.
 *
 * All functions return 0 on success, negative errno on failure.
 * ===========================================================================
 */

#include "oqs_adapter.h"

#include <string.h>

/* errno constants — use boot/types.h definitions when available */
#ifndef EINVAL
#define EINVAL  22
#endif
#ifndef ENOMEM
#define ENOMEM  12
#endif
#ifndef ENOTSUP
#define ENOTSUP 95
#endif
#ifndef ENOSYS
#define ENOSYS  38
#endif

/* =========================================================================
 * liboqs backend
 * =========================================================================
 */
#ifdef HAVE_LIBOQS

#include <oqs/oqs.h>

int oqs_available(void)
{
    return 1;
}

/* ---- helpers ---------------------------------------------------------- */

/**
 * Map our algorithm name to the liboqs KEM algorithm identifier string.
 */
static const char *oqs_kem_alg_name(const char *alg)
{
    if (!alg)
        return NULL;
    if (strcmp(alg, OQS_ALG_MLKEM_512) == 0)
        return OQS_KEM_alg_ml_kem_512;
    if (strcmp(alg, OQS_ALG_MLKEM_768) == 0)
        return OQS_KEM_alg_ml_kem_768;
    if (strcmp(alg, OQS_ALG_MLKEM_1024) == 0)
        return OQS_KEM_alg_ml_kem_1024;
    return NULL;
}

/**
 * Map our algorithm name to the liboqs SIG algorithm identifier string.
 */
static const char *oqs_sig_alg_name(const char *alg)
{
    if (!alg)
        return NULL;
    if (strcmp(alg, OQS_ALG_MLDSA_44) == 0)
        return OQS_SIG_alg_ml_dsa_44;
    if (strcmp(alg, OQS_ALG_MLDSA_65) == 0)
        return OQS_SIG_alg_ml_dsa_65;
    if (strcmp(alg, OQS_ALG_MLDSA_87) == 0)
        return OQS_SIG_alg_ml_dsa_87;
    return NULL;
}

/* ---- KEM -------------------------------------------------------------- */

int oqs_kem_keygen(const char *alg,
                   uint8_t *pk, size_t *pk_len,
                   uint8_t *sk, size_t *sk_len)
{
    const char *oqs_name;
    OQS_KEM *kem;
    OQS_STATUS rc;

    if (!alg || !pk || !pk_len || !sk || !sk_len)
        return -EINVAL;

    oqs_name = oqs_kem_alg_name(alg);
    if (!oqs_name)
        return -ENOTSUP;

    kem = OQS_KEM_new(oqs_name);
    if (!kem)
        return -ENOMEM;

    if (*pk_len < kem->length_public_key || *sk_len < kem->length_secret_key) {
        OQS_KEM_free(kem);
        return -ENOMEM;
    }

    rc = OQS_KEM_keypair(kem, pk, sk);
    if (rc != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return -ENOSYS;
    }

    *pk_len = kem->length_public_key;
    *sk_len = kem->length_secret_key;
    OQS_KEM_free(kem);
    return 0;
}

int oqs_kem_encaps(const char *alg,
                   uint8_t *ct, size_t *ct_len,
                   uint8_t *ss, size_t *ss_len,
                   const uint8_t *pk, size_t pk_len)
{
    const char *oqs_name;
    OQS_KEM *kem;
    OQS_STATUS rc;

    if (!alg || !ct || !ct_len || !ss || !ss_len || !pk)
        return -EINVAL;

    oqs_name = oqs_kem_alg_name(alg);
    if (!oqs_name)
        return -ENOTSUP;

    kem = OQS_KEM_new(oqs_name);
    if (!kem)
        return -ENOMEM;

    if (pk_len < kem->length_public_key ||
        *ct_len < kem->length_ciphertext ||
        *ss_len < kem->length_shared_secret) {
        OQS_KEM_free(kem);
        return -ENOMEM;
    }

    rc = OQS_KEM_encaps(kem, ct, ss, pk);
    if (rc != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return -ENOSYS;
    }

    *ct_len = kem->length_ciphertext;
    *ss_len = kem->length_shared_secret;
    OQS_KEM_free(kem);
    return 0;
}

int oqs_kem_decaps(const char *alg,
                   uint8_t *ss, size_t *ss_len,
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t *sk, size_t sk_len)
{
    const char *oqs_name;
    OQS_KEM *kem;
    OQS_STATUS rc;

    if (!alg || !ss || !ss_len || !ct || !sk)
        return -EINVAL;

    oqs_name = oqs_kem_alg_name(alg);
    if (!oqs_name)
        return -ENOTSUP;

    kem = OQS_KEM_new(oqs_name);
    if (!kem)
        return -ENOMEM;

    if (ct_len < kem->length_ciphertext ||
        sk_len < kem->length_secret_key ||
        *ss_len < kem->length_shared_secret) {
        OQS_KEM_free(kem);
        return -ENOMEM;
    }

    rc = OQS_KEM_decaps(kem, ss, ct, sk);
    if (rc != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return -ENOSYS;
    }

    *ss_len = kem->length_shared_secret;
    OQS_KEM_free(kem);
    return 0;
}

/* ---- SIG -------------------------------------------------------------- */

int oqs_sig_keygen(const char *alg,
                   uint8_t *pk, size_t *pk_len,
                   uint8_t *sk, size_t *sk_len)
{
    const char *oqs_name;
    OQS_SIG *sig;
    OQS_STATUS rc;

    if (!alg || !pk || !pk_len || !sk || !sk_len)
        return -EINVAL;

    oqs_name = oqs_sig_alg_name(alg);
    if (!oqs_name)
        return -ENOTSUP;

    sig = OQS_SIG_new(oqs_name);
    if (!sig)
        return -ENOMEM;

    if (*pk_len < sig->length_public_key || *sk_len < sig->length_secret_key) {
        OQS_SIG_free(sig);
        return -ENOMEM;
    }

    rc = OQS_SIG_keypair(sig, pk, sk);
    if (rc != OQS_SUCCESS) {
        OQS_SIG_free(sig);
        return -ENOSYS;
    }

    *pk_len = sig->length_public_key;
    *sk_len = sig->length_secret_key;
    OQS_SIG_free(sig);
    return 0;
}

int oqs_sig_sign(const char *alg,
                 uint8_t *sig_out, size_t *sig_len,
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t *sk, size_t sk_len)
{
    const char *oqs_name;
    OQS_SIG *sig;
    OQS_STATUS rc;

    if (!alg || !sig_out || !sig_len || !msg || !sk)
        return -EINVAL;

    oqs_name = oqs_sig_alg_name(alg);
    if (!oqs_name)
        return -ENOTSUP;

    sig = OQS_SIG_new(oqs_name);
    if (!sig)
        return -ENOMEM;

    if (sk_len < sig->length_secret_key || *sig_len < sig->length_signature) {
        OQS_SIG_free(sig);
        return -ENOMEM;
    }

    rc = OQS_SIG_sign(sig, sig_out, sig_len, msg, msg_len, sk);
    if (rc != OQS_SUCCESS) {
        OQS_SIG_free(sig);
        return -ENOSYS;
    }

    OQS_SIG_free(sig);
    return 0;
}

int oqs_sig_verify(const char *alg,
                   const uint8_t *sig_in, size_t sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *pk, size_t pk_len)
{
    const char *oqs_name;
    OQS_SIG *sig;
    OQS_STATUS rc;

    if (!alg || !sig_in || !msg || !pk)
        return -EINVAL;

    oqs_name = oqs_sig_alg_name(alg);
    if (!oqs_name)
        return -ENOTSUP;

    sig = OQS_SIG_new(oqs_name);
    if (!sig)
        return -ENOMEM;

    if (pk_len < sig->length_public_key) {
        OQS_SIG_free(sig);
        return -EINVAL;
    }

    rc = OQS_SIG_verify(sig, msg, msg_len, sig_in, sig_len, pk);
    if (rc != OQS_SUCCESS) {
        OQS_SIG_free(sig);
        return -EINVAL;
    }

    OQS_SIG_free(sig);
    return 0;
}

/* =========================================================================
 * Built-in fallback backend
 * =========================================================================
 */
#else /* !HAVE_LIBOQS */

#include <pqc/mlkem.h>
#include <pqc/mldsa.h>

int oqs_available(void)
{
    return 0;
}

/* ---- helpers ---------------------------------------------------------- */

/**
 * Map algorithm name string to mlkem_variant_t.
 * Returns -1 on unknown algorithm.
 */
static int oqs_map_kem_variant(const char *alg, mlkem_variant_t *out)
{
    if (!alg || !out)
        return -EINVAL;
    if (strcmp(alg, OQS_ALG_MLKEM_512) == 0) {
        *out = MLKEM_VARIANT_512;
        return 0;
    }
    if (strcmp(alg, OQS_ALG_MLKEM_768) == 0) {
        *out = MLKEM_VARIANT_768;
        return 0;
    }
    if (strcmp(alg, OQS_ALG_MLKEM_1024) == 0) {
        *out = MLKEM_VARIANT_1024;
        return 0;
    }
    return -ENOTSUP;
}

/**
 * Map algorithm name string to mldsa_variant_t.
 * Returns -1 on unknown algorithm.
 */
static int oqs_map_sig_variant(const char *alg, mldsa_variant_t *out)
{
    if (!alg || !out)
        return -EINVAL;
    if (strcmp(alg, OQS_ALG_MLDSA_44) == 0) {
        *out = MLDSA_VARIANT_44;
        return 0;
    }
    if (strcmp(alg, OQS_ALG_MLDSA_65) == 0) {
        *out = MLDSA_VARIANT_65;
        return 0;
    }
    if (strcmp(alg, OQS_ALG_MLDSA_87) == 0) {
        *out = MLDSA_VARIANT_87;
        return 0;
    }
    return -ENOTSUP;
}

/* ---- KEM -------------------------------------------------------------- */

int oqs_kem_keygen(const char *alg,
                   uint8_t *pk, size_t *pk_len,
                   uint8_t *sk, size_t *sk_len)
{
    mlkem_variant_t variant;
    size_t need_pk, need_sk;
    int rc;

    if (!pk || !pk_len || !sk || !sk_len)
        return -EINVAL;

    rc = oqs_map_kem_variant(alg, &variant);
    if (rc)
        return rc;

    need_pk = mlkem_pk_bytes(variant);
    need_sk = mlkem_sk_bytes(variant);

    if (*pk_len < need_pk || *sk_len < need_sk)
        return -ENOMEM;

    rc = mlkem_keypair_generate(variant, pk, sk);
    if (rc)
        return rc;

    *pk_len = need_pk;
    *sk_len = need_sk;
    return 0;
}

int oqs_kem_encaps(const char *alg,
                   uint8_t *ct, size_t *ct_len,
                   uint8_t *ss, size_t *ss_len,
                   const uint8_t *pk, size_t pk_len)
{
    mlkem_variant_t variant;
    size_t need_ct;
    int rc;

    if (!ct || !ct_len || !ss || !ss_len || !pk)
        return -EINVAL;

    rc = oqs_map_kem_variant(alg, &variant);
    if (rc)
        return rc;

    need_ct = mlkem_ct_bytes(variant);

    if (pk_len < mlkem_pk_bytes(variant))
        return -EINVAL;
    if (*ct_len < need_ct || *ss_len < MLKEM_SSBYTES)
        return -ENOMEM;

    rc = mlkem_encapsulate(variant, ct, ss, pk);
    if (rc)
        return rc;

    *ct_len = need_ct;
    *ss_len = MLKEM_SSBYTES;
    return 0;
}

int oqs_kem_decaps(const char *alg,
                   uint8_t *ss, size_t *ss_len,
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t *sk, size_t sk_len)
{
    mlkem_variant_t variant;
    int rc;

    if (!ss || !ss_len || !ct || !sk)
        return -EINVAL;

    rc = oqs_map_kem_variant(alg, &variant);
    if (rc)
        return rc;

    if (ct_len < mlkem_ct_bytes(variant))
        return -EINVAL;
    if (sk_len < mlkem_sk_bytes(variant))
        return -EINVAL;
    if (*ss_len < MLKEM_SSBYTES)
        return -ENOMEM;

    rc = mlkem_decapsulate(variant, ss, ct, sk);
    if (rc)
        return rc;

    *ss_len = MLKEM_SSBYTES;
    return 0;
}

/* ---- SIG -------------------------------------------------------------- */

int oqs_sig_keygen(const char *alg,
                   uint8_t *pk, size_t *pk_len,
                   uint8_t *sk, size_t *sk_len)
{
    mldsa_variant_t variant;
    size_t need_pk, need_sk;
    int rc;

    if (!pk || !pk_len || !sk || !sk_len)
        return -EINVAL;

    rc = oqs_map_sig_variant(alg, &variant);
    if (rc)
        return rc;

    need_pk = mldsa_pk_bytes(variant);
    need_sk = mldsa_sk_bytes(variant);

    if (*pk_len < need_pk || *sk_len < need_sk)
        return -ENOMEM;

    rc = mldsa_keypair_generate(variant, pk, sk);
    if (rc)
        return rc;

    *pk_len = need_pk;
    *sk_len = need_sk;
    return 0;
}

int oqs_sig_sign(const char *alg,
                 uint8_t *sig_out, size_t *sig_len,
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t *sk, size_t sk_len)
{
    mldsa_variant_t variant;
    size_t max_sig;
    int rc;

    if (!sig_out || !sig_len || !msg || !sk)
        return -EINVAL;

    rc = oqs_map_sig_variant(alg, &variant);
    if (rc)
        return rc;

    max_sig = mldsa_sig_bytes(variant);

    if (sk_len < mldsa_sk_bytes(variant))
        return -EINVAL;
    if (*sig_len < max_sig)
        return -ENOMEM;

    rc = mldsa_sign(variant, sig_out, sig_len, msg, msg_len, sk);
    return rc;
}

int oqs_sig_verify(const char *alg,
                   const uint8_t *sig_in, size_t sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *pk, size_t pk_len)
{
    mldsa_variant_t variant;
    int rc;

    if (!sig_in || !msg || !pk)
        return -EINVAL;

    rc = oqs_map_sig_variant(alg, &variant);
    if (rc)
        return rc;

    if (pk_len < mldsa_pk_bytes(variant))
        return -EINVAL;

    return mldsa_verify(variant, msg, msg_len, sig_in, sig_len, pk);
}

#endif /* HAVE_LIBOQS */
