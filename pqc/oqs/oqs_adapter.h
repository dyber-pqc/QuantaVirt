/* ===========================================================================
 * QuantaVirt Hypervisor - liboqs Adapter Layer
 * File: pqc/oqs/oqs_adapter.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Provides a unified PQC API that uses liboqs when available, falling back
 * to QuantaVirt's built-in ML-KEM and ML-DSA implementations when not.
 *
 * All functions return 0 on success, negative errno on failure.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_OQS_ADAPTER_H
#define QUANTAVIRT_PQC_OQS_ADAPTER_H

#include <stdint.h>
#include <stddef.h>

/* ===========================================================================
 * Algorithm Name Constants
 * ===========================================================================
 */

#define OQS_ALG_MLKEM_512   "ML-KEM-512"
#define OQS_ALG_MLKEM_768   "ML-KEM-768"
#define OQS_ALG_MLKEM_1024  "ML-KEM-1024"
#define OQS_ALG_MLDSA_44    "ML-DSA-44"
#define OQS_ALG_MLDSA_65    "ML-DSA-65"
#define OQS_ALG_MLDSA_87    "ML-DSA-87"

/* ===========================================================================
 * Availability Query
 * ===========================================================================
 */

/**
 * Check if liboqs is linked and active.
 *
 * @return  1 if liboqs is available, 0 if using built-in fallback
 */
int oqs_available(void);

/* ===========================================================================
 * KEM Functions (ML-KEM)
 * ===========================================================================
 */

/**
 * Generate a KEM keypair.
 *
 * @param alg       Algorithm name (e.g. OQS_ALG_MLKEM_768)
 * @param pk        Output public key buffer (caller-allocated)
 * @param pk_len    In: buffer size, Out: actual public key length
 * @param sk        Output secret key buffer (caller-allocated)
 * @param sk_len    In: buffer size, Out: actual secret key length
 * @return          0 on success, negative errno on failure
 */
int oqs_kem_keygen(const char *alg,
                   uint8_t *pk, size_t *pk_len,
                   uint8_t *sk, size_t *sk_len);

/**
 * KEM encapsulation: produce ciphertext and shared secret.
 *
 * @param alg       Algorithm name
 * @param ct        Output ciphertext buffer
 * @param ct_len    In: buffer size, Out: actual ciphertext length
 * @param ss        Output shared secret buffer
 * @param ss_len    In: buffer size, Out: actual shared secret length
 * @param pk        Recipient public key
 * @param pk_len    Public key length
 * @return          0 on success, negative errno on failure
 */
int oqs_kem_encaps(const char *alg,
                   uint8_t *ct, size_t *ct_len,
                   uint8_t *ss, size_t *ss_len,
                   const uint8_t *pk, size_t pk_len);

/**
 * KEM decapsulation: recover shared secret from ciphertext.
 *
 * @param alg       Algorithm name
 * @param ss        Output shared secret buffer
 * @param ss_len    In: buffer size, Out: actual shared secret length
 * @param ct        Ciphertext
 * @param ct_len    Ciphertext length
 * @param sk        Secret key
 * @param sk_len    Secret key length
 * @return          0 on success, negative errno on failure
 */
int oqs_kem_decaps(const char *alg,
                   uint8_t *ss, size_t *ss_len,
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t *sk, size_t sk_len);

/* ===========================================================================
 * Signature Functions (ML-DSA)
 * ===========================================================================
 */

/**
 * Generate a signature keypair.
 *
 * @param alg       Algorithm name (e.g. OQS_ALG_MLDSA_65)
 * @param pk        Output public key buffer
 * @param pk_len    In: buffer size, Out: actual public key length
 * @param sk        Output secret key buffer
 * @param sk_len    In: buffer size, Out: actual secret key length
 * @return          0 on success, negative errno on failure
 */
int oqs_sig_keygen(const char *alg,
                   uint8_t *pk, size_t *pk_len,
                   uint8_t *sk, size_t *sk_len);

/**
 * Sign a message.
 *
 * @param alg       Algorithm name
 * @param sig       Output signature buffer
 * @param sig_len   In: buffer size, Out: actual signature length
 * @param msg       Message to sign
 * @param msg_len   Message length
 * @param sk        Secret key
 * @param sk_len    Secret key length
 * @return          0 on success, negative errno on failure
 */
int oqs_sig_sign(const char *alg,
                 uint8_t *sig, size_t *sig_len,
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t *sk, size_t sk_len);

/**
 * Verify a signature.
 *
 * @param alg       Algorithm name
 * @param sig       Signature
 * @param sig_len   Signature length
 * @param msg       Message that was signed
 * @param msg_len   Message length
 * @param pk        Public key
 * @param pk_len    Public key length
 * @return          0 if valid, negative errno on failure or invalid
 */
int oqs_sig_verify(const char *alg,
                   const uint8_t *sig, size_t sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *pk, size_t pk_len);

#endif /* QUANTAVIRT_PQC_OQS_ADAPTER_H */
