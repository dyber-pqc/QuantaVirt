/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM (Module-Lattice Key Encapsulation)
 * File: pqc/include/pqc/mlkem.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-KEM (formerly CRYSTALS-Kyber) implementation per FIPS 203.
 *
 * ML-KEM is a lattice-based key encapsulation mechanism that provides
 * IND-CCA2 security against both classical and quantum adversaries.
 *
 * Used in QuantaVirt for:
 * - VM memory encryption key establishment
 * - Secure live migration key exchange
 * - Network tunnel key agreement
 * - Inter-host secure communication
 *
 * Reference: FIPS 203 - Module-Lattice-Based Key-Encapsulation Mechanism
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_MLKEM_H
#define QUANTAVIRT_PQC_MLKEM_H

/*
 * Use project types if already included, otherwise pull in boot/types.h.
 * This avoids duplicate typedef errors when quantavirt/types.h is already present.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif

/* ===========================================================================
 * ML-KEM Parameters (FIPS 203)
 * ===========================================================================
 */

/* Common parameters */
#define MLKEM_N             256     /* Polynomial degree */
#define MLKEM_Q             3329    /* Modulus q */
#define MLKEM_SYMBYTES      32      /* Size of shared secret, seeds, hashes */
#define MLKEM_SSBYTES       32      /* Shared secret size */

/* ML-KEM-512 parameters (Security Level 1 ~ AES-128) */
#define MLKEM_512_K                 2       /* Module rank */
#define MLKEM_512_ETA1              3       /* CBD parameter for secret */
#define MLKEM_512_ETA2              2       /* CBD parameter for noise */
#define MLKEM_512_DU                10      /* Ciphertext compression (u) */
#define MLKEM_512_DV                4       /* Ciphertext compression (v) */

#define MLKEM_512_POLYBYTES         384     /* Encoded polynomial bytes */
#define MLKEM_512_POLYVECBYTES      (MLKEM_512_K * MLKEM_512_POLYBYTES)
#define MLKEM_512_POLYCOMPRESSEDBYTES   128
#define MLKEM_512_POLYVECCOMPRESSEDBYTES (MLKEM_512_K * 320)

#define MLKEM_512_INDCPA_PUBLICKEYBYTES  (MLKEM_512_POLYVECBYTES + MLKEM_SYMBYTES)
#define MLKEM_512_INDCPA_SECRETKEYBYTES  MLKEM_512_POLYVECBYTES
#define MLKEM_512_INDCPA_BYTES           (MLKEM_512_POLYVECCOMPRESSEDBYTES + MLKEM_512_POLYCOMPRESSEDBYTES)

#define MLKEM_512_PUBLICKEYBYTES    800     /* Public key size */
#define MLKEM_512_SECRETKEYBYTES    1632    /* Secret key size */
#define MLKEM_512_CIPHERTEXTBYTES   768     /* Ciphertext size */

/* ML-KEM-768 parameters (Security Level 3 ~ AES-192) */
#define MLKEM_768_K                 3
#define MLKEM_768_ETA1              2
#define MLKEM_768_ETA2              2
#define MLKEM_768_DU                10
#define MLKEM_768_DV                4

#define MLKEM_768_POLYBYTES         384
#define MLKEM_768_POLYVECBYTES      (MLKEM_768_K * MLKEM_768_POLYBYTES)
#define MLKEM_768_POLYCOMPRESSEDBYTES   128
#define MLKEM_768_POLYVECCOMPRESSEDBYTES (MLKEM_768_K * 320)

#define MLKEM_768_INDCPA_PUBLICKEYBYTES  (MLKEM_768_POLYVECBYTES + MLKEM_SYMBYTES)
#define MLKEM_768_INDCPA_SECRETKEYBYTES  MLKEM_768_POLYVECBYTES
#define MLKEM_768_INDCPA_BYTES           (MLKEM_768_POLYVECCOMPRESSEDBYTES + MLKEM_768_POLYCOMPRESSEDBYTES)

#define MLKEM_768_PUBLICKEYBYTES    1184    /* Public key size */
#define MLKEM_768_SECRETKEYBYTES    2400    /* Secret key size */
#define MLKEM_768_CIPHERTEXTBYTES   1088    /* Ciphertext size */

/* ML-KEM-1024 parameters (Security Level 5 ~ AES-256) */
#define MLKEM_1024_K                4
#define MLKEM_1024_ETA1             2
#define MLKEM_1024_ETA2             2
#define MLKEM_1024_DU               11
#define MLKEM_1024_DV               5

#define MLKEM_1024_POLYBYTES        384
#define MLKEM_1024_POLYVECBYTES     (MLKEM_1024_K * MLKEM_1024_POLYBYTES)
#define MLKEM_1024_POLYCOMPRESSEDBYTES   160
#define MLKEM_1024_POLYVECCOMPRESSEDBYTES (MLKEM_1024_K * 352)

#define MLKEM_1024_INDCPA_PUBLICKEYBYTES (MLKEM_1024_POLYVECBYTES + MLKEM_SYMBYTES)
#define MLKEM_1024_INDCPA_SECRETKEYBYTES MLKEM_1024_POLYVECBYTES
#define MLKEM_1024_INDCPA_BYTES          (MLKEM_1024_POLYVECCOMPRESSEDBYTES + MLKEM_1024_POLYCOMPRESSEDBYTES)

#define MLKEM_1024_PUBLICKEYBYTES   1568    /* Public key size */
#define MLKEM_1024_SECRETKEYBYTES   3168    /* Secret key size */
#define MLKEM_1024_CIPHERTEXTBYTES  1568    /* Ciphertext size */

/* Maximum sizes for generic allocation */
#define MLKEM_MAX_K                 4
#define MLKEM_MAX_PUBLICKEYBYTES    MLKEM_1024_PUBLICKEYBYTES
#define MLKEM_MAX_SECRETKEYBYTES    MLKEM_1024_SECRETKEYBYTES
#define MLKEM_MAX_CIPHERTEXTBYTES   MLKEM_1024_CIPHERTEXTBYTES

/* Shared secret size */
#define MLKEM_SHARED_SECRET_SIZE    MLKEM_SSBYTES

/* Compatibility aliases for alternate naming conventions */
#define MLKEM_512_PUBLIC_KEY_SIZE   MLKEM_512_PUBLICKEYBYTES
#define MLKEM_512_SECRET_KEY_SIZE   MLKEM_512_SECRETKEYBYTES
#define MLKEM_512_CIPHERTEXT_SIZE   MLKEM_512_CIPHERTEXTBYTES
#define MLKEM_768_PUBLIC_KEY_SIZE   MLKEM_768_PUBLICKEYBYTES
#define MLKEM_768_SECRET_KEY_SIZE   MLKEM_768_SECRETKEYBYTES
#define MLKEM_768_CIPHERTEXT_SIZE   MLKEM_768_CIPHERTEXTBYTES
#define MLKEM_1024_PUBLIC_KEY_SIZE  MLKEM_1024_PUBLICKEYBYTES
#define MLKEM_1024_SECRET_KEY_SIZE  MLKEM_1024_SECRETKEYBYTES
#define MLKEM_1024_CIPHERTEXT_SIZE  MLKEM_1024_CIPHERTEXTBYTES

/* Maximum size aliases (alternate naming with underscores) */
#define MLKEM_MAX_PUBLIC_KEY_SIZE   MLKEM_1024_PUBLICKEYBYTES
#define MLKEM_MAX_CIPHERTEXT_SIZE   MLKEM_1024_CIPHERTEXTBYTES
#define MLKEM_MAX_SECRET_KEY_SIZE   MLKEM_1024_SECRETKEYBYTES

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * ML-KEM variant selection
 */
typedef enum {
    MLKEM_VARIANT_512 = 0,
    MLKEM_VARIANT_768 = 1,
    MLKEM_VARIANT_1024 = 2
} mlkem_variant_t;

/* Short aliases for variant enum values */
#define MLKEM_512   MLKEM_VARIANT_512
#define MLKEM_768   MLKEM_VARIANT_768
#define MLKEM_1024  MLKEM_VARIANT_1024

/**
 * Polynomial: array of N coefficients mod q
 */
typedef struct {
    int16_t coeffs[MLKEM_N];
} mlkem_poly_t;

/**
 * Vector of k polynomials
 */
typedef struct {
    mlkem_poly_t vec[MLKEM_MAX_K];
} mlkem_polyvec_t;

/**
 * ML-KEM public key (parsed)
 */
typedef struct {
    mlkem_variant_t variant;
    mlkem_polyvec_t t;          /* Public vector t = A*s + e */
    uint8_t rho[MLKEM_SYMBYTES];/* Public seed for A */
} mlkem_public_key_t;

/**
 * ML-KEM secret key (parsed)
 */
typedef struct {
    mlkem_variant_t variant;
    mlkem_polyvec_t s;          /* Secret vector s */
    uint8_t pk_hash[MLKEM_SYMBYTES];    /* H(pk) */
    uint8_t z[MLKEM_SYMBYTES];  /* Random bytes for implicit rejection */
    /* Also contains pk internally for decapsulation */
    uint8_t pk[MLKEM_MAX_PUBLICKEYBYTES];
    size_t pk_len;
} mlkem_secret_key_t;

/**
 * ML-KEM ciphertext (parsed)
 */
typedef struct {
    mlkem_variant_t variant;
    mlkem_polyvec_t u;          /* Ciphertext vector u */
    mlkem_poly_t v;             /* Ciphertext polynomial v */
} mlkem_ciphertext_t;

/**
 * ML-KEM keypair (for convenience)
 */
typedef struct {
    mlkem_variant_t variant;
    uint8_t public_key[MLKEM_MAX_PUBLICKEYBYTES];
    uint8_t secret_key[MLKEM_MAX_SECRETKEYBYTES];
    size_t pk_len;
    size_t sk_len;
} mlkem_keypair_t;

/* ===========================================================================
 * Parameter Query Functions
 * ===========================================================================
 */

/**
 * Get parameter k for variant
 */
static inline int mlkem_get_k(mlkem_variant_t variant)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return MLKEM_512_K;
    case MLKEM_VARIANT_768:  return MLKEM_768_K;
    case MLKEM_VARIANT_1024: return MLKEM_1024_K;
    default: return 0;
    }
}

/**
 * Get public key size for variant
 */
static inline size_t mlkem_pk_bytes(mlkem_variant_t variant)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return MLKEM_512_PUBLICKEYBYTES;
    case MLKEM_VARIANT_768:  return MLKEM_768_PUBLICKEYBYTES;
    case MLKEM_VARIANT_1024: return MLKEM_1024_PUBLICKEYBYTES;
    default: return 0;
    }
}

/**
 * Get secret key size for variant
 */
static inline size_t mlkem_sk_bytes(mlkem_variant_t variant)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return MLKEM_512_SECRETKEYBYTES;
    case MLKEM_VARIANT_768:  return MLKEM_768_SECRETKEYBYTES;
    case MLKEM_VARIANT_1024: return MLKEM_1024_SECRETKEYBYTES;
    default: return 0;
    }
}

/**
 * Get ciphertext size for variant
 */
static inline size_t mlkem_ct_bytes(mlkem_variant_t variant)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return MLKEM_512_CIPHERTEXTBYTES;
    case MLKEM_VARIANT_768:  return MLKEM_768_CIPHERTEXTBYTES;
    case MLKEM_VARIANT_1024: return MLKEM_1024_CIPHERTEXTBYTES;
    default: return 0;
    }
}

/**
 * Get ETA1 parameter
 */
static inline int mlkem_get_eta1(mlkem_variant_t variant)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return MLKEM_512_ETA1;
    case MLKEM_VARIANT_768:  return MLKEM_768_ETA1;
    case MLKEM_VARIANT_1024: return MLKEM_1024_ETA1;
    default: return 0;
    }
}

/**
 * Get ETA2 parameter
 */
static inline int mlkem_get_eta2(mlkem_variant_t variant)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return MLKEM_512_ETA2;
    case MLKEM_VARIANT_768:  return MLKEM_768_ETA2;
    case MLKEM_VARIANT_1024: return MLKEM_1024_ETA2;
    default: return 0;
    }
}

/* ===========================================================================
 * Core ML-KEM Functions
 * ===========================================================================
 */

/**
 * Generate ML-KEM keypair
 *
 * @param variant   ML-KEM variant (512/768/1024)
 * @param pk        Output public key buffer
 * @param sk        Output secret key buffer
 * @return          0 on success, negative on error
 */
int mlkem_keypair_generate(mlkem_variant_t variant,
                           uint8_t *pk, uint8_t *sk);

/**
 * ML-KEM Encapsulation
 *
 * Generates a shared secret and ciphertext that can be decapsulated
 * with the corresponding secret key.
 *
 * @param variant   ML-KEM variant
 * @param ct        Output ciphertext buffer
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Recipient's public key
 * @return          0 on success, negative on error
 */
int mlkem_encapsulate(mlkem_variant_t variant,
                      uint8_t *ct,
                      uint8_t ss[MLKEM_SSBYTES],
                      const uint8_t *pk);

/**
 * ML-KEM Decapsulation
 *
 * Recovers the shared secret from a ciphertext using the secret key.
 * Uses implicit rejection: returns a deterministic but unpredictable
 * value if decapsulation fails, preventing chosen-ciphertext attacks.
 *
 * @param variant   ML-KEM variant
 * @param ss        Output shared secret (32 bytes)
 * @param ct        Ciphertext
 * @param sk        Secret key
 * @return          0 on success, negative on error
 */
int mlkem_decapsulate(mlkem_variant_t variant,
                      uint8_t ss[MLKEM_SSBYTES],
                      const uint8_t *ct,
                      const uint8_t *sk);

/* ===========================================================================
 * Deterministic Variants (for testing)
 * ===========================================================================
 */

/**
 * Generate ML-KEM keypair with explicit randomness
 *
 * @param variant   ML-KEM variant
 * @param pk        Output public key
 * @param sk        Output secret key
 * @param seed      Random seed (64 bytes: d || z)
 * @return          0 on success
 */
int mlkem_keypair_generate_deterministic(mlkem_variant_t variant,
                                         uint8_t *pk, uint8_t *sk,
                                         const uint8_t seed[64]);

/**
 * ML-KEM Encapsulation with explicit randomness
 *
 * @param variant   ML-KEM variant
 * @param ct        Output ciphertext
 * @param ss        Output shared secret
 * @param pk        Public key
 * @param coins     Random coins (32 bytes)
 * @return          0 on success
 */
int mlkem_encapsulate_deterministic(mlkem_variant_t variant,
                                    uint8_t *ct,
                                    uint8_t ss[MLKEM_SSBYTES],
                                    const uint8_t *pk,
                                    const uint8_t coins[MLKEM_SYMBYTES]);

/* ===========================================================================
 * Internal Functions (for advanced use)
 * ===========================================================================
 */

/**
 * Serialize public key
 */
void mlkem_pack_pk(uint8_t *pk, const mlkem_polyvec_t *t,
                   const uint8_t rho[MLKEM_SYMBYTES],
                   mlkem_variant_t variant);

/**
 * Deserialize public key
 */
void mlkem_unpack_pk(mlkem_polyvec_t *t, uint8_t rho[MLKEM_SYMBYTES],
                     const uint8_t *pk, mlkem_variant_t variant);

/**
 * Serialize secret key
 */
void mlkem_pack_sk(uint8_t *sk, const mlkem_polyvec_t *s,
                   mlkem_variant_t variant);

/**
 * Deserialize secret key
 */
void mlkem_unpack_sk(mlkem_polyvec_t *s, const uint8_t *sk,
                     mlkem_variant_t variant);

/**
 * Serialize ciphertext
 */
void mlkem_pack_ct(uint8_t *ct, const mlkem_polyvec_t *u,
                   const mlkem_poly_t *v, mlkem_variant_t variant);

/**
 * Deserialize ciphertext
 */
void mlkem_unpack_ct(mlkem_polyvec_t *u, mlkem_poly_t *v,
                     const uint8_t *ct, mlkem_variant_t variant);

#ifndef QUANTAVIRT_PQC_MLKEM_INTERNAL_H
/* ===========================================================================
 * Polynomial Arithmetic (Internal)
 * ===========================================================================
 */

/**
 * Number Theoretic Transform (NTT)
 */
void mlkem_ntt(mlkem_poly_t *p);

/**
 * Inverse NTT
 */
void mlkem_invntt(mlkem_poly_t *p);

/**
 * Polynomial multiplication in NTT domain
 */
void mlkem_poly_basemul(mlkem_poly_t *r, const mlkem_poly_t *a,
                        const mlkem_poly_t *b);

/**
 * Reduce polynomial coefficients mod q
 */
void mlkem_poly_reduce(mlkem_poly_t *p);

/**
 * Add polynomials
 */
void mlkem_poly_add(mlkem_poly_t *r, const mlkem_poly_t *a,
                    const mlkem_poly_t *b);

/**
 * Subtract polynomials
 */
void mlkem_poly_sub(mlkem_poly_t *r, const mlkem_poly_t *a,
                    const mlkem_poly_t *b);

/* ===========================================================================
 * Sampling Functions (Internal)
 * ===========================================================================
 */

/**
 * Sample polynomial from XOF (SHAKE128)
 * Used for generating matrix A
 */
void mlkem_poly_sample_uniform(mlkem_poly_t *p,
                               const uint8_t seed[MLKEM_SYMBYTES],
                               uint8_t i, uint8_t j);

/**
 * Sample polynomial from CBD (Centered Binomial Distribution)
 * Used for generating secret and noise
 */
void mlkem_poly_sample_cbd(mlkem_poly_t *p,
                           const uint8_t *buf, int eta);

/**
 * Expand matrix A from seed rho
 */
void mlkem_matrix_expand(mlkem_polyvec_t *a,
                         const uint8_t rho[MLKEM_SYMBYTES],
                         mlkem_variant_t variant);

/* ===========================================================================
 * Compression Functions (Internal)
 * ===========================================================================
 */

/**
 * Compress polynomial coefficients
 */
void mlkem_poly_compress(uint8_t *r, const mlkem_poly_t *p, int d);

/**
 * Decompress polynomial coefficients
 */
void mlkem_poly_decompress(mlkem_poly_t *r, const uint8_t *p, int d);

/**
 * Compress vector
 */
void mlkem_polyvec_compress(uint8_t *r, const mlkem_polyvec_t *v,
                            mlkem_variant_t variant);

/**
 * Decompress vector
 */
void mlkem_polyvec_decompress(mlkem_polyvec_t *r, const uint8_t *v,
                              mlkem_variant_t variant);

/* ===========================================================================
 * Encoding/Decoding (Internal)
 * ===========================================================================
 */

/**
 * Encode polynomial to bytes
 */
void mlkem_poly_tobytes(uint8_t r[MLKEM_512_POLYBYTES], const mlkem_poly_t *p);

/**
 * Decode polynomial from bytes
 */
void mlkem_poly_frombytes(mlkem_poly_t *r, const uint8_t a[MLKEM_512_POLYBYTES]);

/**
 * Convert message to polynomial
 */
void mlkem_poly_frommsg(mlkem_poly_t *r, const uint8_t msg[MLKEM_SYMBYTES]);

/**
 * Convert polynomial to message
 */
void mlkem_poly_tomsg(uint8_t msg[MLKEM_SYMBYTES], const mlkem_poly_t *r);
#endif /* !QUANTAVIRT_PQC_MLKEM_INTERNAL_H */

/* ===========================================================================
 * Function Aliases (Short Names)
 * ===========================================================================
 */

/* ===========================================================================
 * Size Query Functions (non-inline)
 * ===========================================================================
 */

/**
 * Get public key size for variant (non-inline version)
 */
size_t mlkem_public_key_size(mlkem_variant_t variant);

/**
 * Get secret key size for variant (non-inline version)
 */
size_t mlkem_secret_key_size(mlkem_variant_t variant);

/**
 * Get ciphertext size for variant (non-inline version)
 */
size_t mlkem_ciphertext_size(mlkem_variant_t variant);

#define mlkem_keygen    mlkem_keypair_generate
#define mlkem_encaps    mlkem_encapsulate
#define mlkem_decaps    mlkem_decapsulate

#endif /* QUANTAVIRT_PQC_MLKEM_H */
