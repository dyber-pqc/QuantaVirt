/* ===========================================================================
 * QuantaVirt Hypervisor - Hybrid Classical + PQC Key Encapsulation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Hybrid KEM combining X25519 (classical ECDH) with ML-KEM
 * (post-quantum lattice-based KEM) to provide security against both
 * classical and quantum adversaries.
 *
 * Supported combinations:
 *   - X25519 + ML-KEM-768  (recommended, Security Level 3)
 *   - X25519 + ML-KEM-1024 (high security, Security Level 5)
 *   - X25519 + ML-KEM-512  (lightweight, Security Level 1)
 *
 * Reference: draft-ietf-tls-hybrid-design, NIST SP 800-227
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_HYBRID_H
#define QUANTAVIRT_PQC_HYBRID_H

#include <quantavirt/types.h>

/* ===========================================================================
 * X25519 Constants
 * ===========================================================================
 */

#define X25519_KEY_SIZE             32
#define X25519_SHARED_SECRET_SIZE   32

/* ===========================================================================
 * Hybrid KEM Variants
 * ===========================================================================
 */

typedef enum {
    HYBRID_KEM_X25519_MLKEM512  = 0,    /* Security Level 1 */
    HYBRID_KEM_X25519_MLKEM768  = 1,    /* Security Level 3 (recommended) */
    HYBRID_KEM_X25519_MLKEM1024 = 2     /* Security Level 5 */
} hybrid_kem_variant_t;

/* ===========================================================================
 * Key and Ciphertext Structures
 * ===========================================================================
 */

/* Forward-declare ML-KEM max sizes (from pqc/mlkem.h) */
#ifndef MLKEM_MAX_PUBLIC_KEY_SIZE
#define MLKEM_MAX_PUBLIC_KEY_SIZE    1568
#endif
#ifndef MLKEM_MAX_SECRET_KEY_SIZE
#define MLKEM_MAX_SECRET_KEY_SIZE    3168
#endif
#ifndef MLKEM_MAX_CIPHERTEXT_SIZE
#define MLKEM_MAX_CIPHERTEXT_SIZE    1568
#endif
#ifndef MLKEM_SHARED_SECRET_SIZE
#define MLKEM_SHARED_SECRET_SIZE     32
#endif

/**
 * Hybrid KEM public key: X25519 public key || ML-KEM public key
 */
typedef struct {
    hybrid_kem_variant_t variant;
    uint8_t x25519_pk[X25519_KEY_SIZE];
    uint8_t mlkem_pk[MLKEM_MAX_PUBLIC_KEY_SIZE];
    size_t  mlkem_pk_len;
} hybrid_kem_public_key_t;

/**
 * Hybrid KEM secret key: X25519 secret key || ML-KEM secret key
 */
typedef struct {
    hybrid_kem_variant_t variant;
    uint8_t x25519_sk[X25519_KEY_SIZE];
    uint8_t mlkem_sk[MLKEM_MAX_SECRET_KEY_SIZE];
    size_t  mlkem_sk_len;
} hybrid_kem_secret_key_t;

/**
 * Hybrid KEM ciphertext: X25519 ephemeral public || ML-KEM ciphertext
 */
typedef struct {
    hybrid_kem_variant_t variant;
    uint8_t x25519_ephemeral[X25519_KEY_SIZE];
    uint8_t mlkem_ct[MLKEM_MAX_CIPHERTEXT_SIZE];
    size_t  mlkem_ct_len;
} hybrid_kem_ciphertext_t;

/* ===========================================================================
 * Shared Secret Constants
 * ===========================================================================
 */

/* Maximum hybrid shared secret (before KDF) */
#define HYBRID_KEM_RAW_SS_SIZE  (X25519_SHARED_SECRET_SIZE + MLKEM_SHARED_SECRET_SIZE)

/* Final hybrid shared secret size */
#define HYBRID_KEM_SS_SIZE      32

/* ===========================================================================
 * Hybrid KEM API
 * ===========================================================================
 */

/**
 * Generate hybrid KEM keypair.
 * Generates both an X25519 keypair and an ML-KEM keypair.
 *
 * @param variant   Hybrid KEM variant
 * @param pk        Output: hybrid public key
 * @param sk        Output: hybrid secret key
 * @return          0 on success, negative errno on failure
 */
int hybrid_kem_keygen(hybrid_kem_variant_t variant,
                      hybrid_kem_public_key_t *pk,
                      hybrid_kem_secret_key_t *sk);

/**
 * Hybrid KEM encapsulation.
 * Performs X25519 key agreement and ML-KEM encapsulation, then
 * combines both shared secrets via HKDF.
 *
 * @param variant   Hybrid KEM variant
 * @param pk        Recipient's hybrid public key
 * @param ct        Output: hybrid ciphertext
 * @param ss        Output: hybrid shared secret (HYBRID_KEM_SS_SIZE bytes)
 * @return          0 on success
 */
int hybrid_kem_encaps(hybrid_kem_variant_t variant,
                      const hybrid_kem_public_key_t *pk,
                      hybrid_kem_ciphertext_t *ct,
                      uint8_t ss[HYBRID_KEM_SS_SIZE]);

/**
 * Hybrid KEM decapsulation.
 * Performs X25519 key agreement and ML-KEM decapsulation, then
 * combines both shared secrets to recover the hybrid secret.
 *
 * @param variant   Hybrid KEM variant
 * @param sk        Recipient's hybrid secret key
 * @param ct        Hybrid ciphertext from encapsulation
 * @param ss        Output: hybrid shared secret (HYBRID_KEM_SS_SIZE bytes)
 * @return          0 on success
 */
int hybrid_kem_decaps(hybrid_kem_variant_t variant,
                      const hybrid_kem_secret_key_t *sk,
                      const hybrid_kem_ciphertext_t *ct,
                      uint8_t ss[HYBRID_KEM_SS_SIZE]);

/* ===========================================================================
 * Size Query Functions
 * ===========================================================================
 */

/**
 * Get total hybrid public key size (for serialization).
 */
size_t hybrid_kem_pk_size(hybrid_kem_variant_t variant);

/**
 * Get total hybrid ciphertext size (for serialization).
 */
size_t hybrid_kem_ct_size(hybrid_kem_variant_t variant);

/* ===========================================================================
 * Serialization
 * ===========================================================================
 */

/**
 * Serialize hybrid public key to byte buffer.
 * @param pk        Public key to serialize
 * @param buf       Output buffer
 * @param buf_len   In: buffer size. Out: bytes written
 * @return          0 on success, -ENOSPC if buffer too small
 */
int hybrid_kem_serialize_pk(const hybrid_kem_public_key_t *pk,
                            uint8_t *buf, size_t *buf_len);

/**
 * Deserialize hybrid public key from byte buffer.
 * @param pk        Output: deserialized public key
 * @param variant   Expected hybrid KEM variant
 * @param buf       Input buffer
 * @param buf_len   Buffer length
 * @return          0 on success
 */
int hybrid_kem_deserialize_pk(hybrid_kem_public_key_t *pk,
                              hybrid_kem_variant_t variant,
                              const uint8_t *buf, size_t buf_len);

#endif /* QUANTAVIRT_PQC_HYBRID_H */
