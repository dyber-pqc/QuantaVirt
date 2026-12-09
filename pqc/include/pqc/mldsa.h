/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA (Module-Lattice Digital Signatures)
 * File: pqc/include/pqc/mldsa.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA (formerly CRYSTALS-Dilithium) implementation per FIPS 204.
 *
 * ML-DSA is a lattice-based digital signature scheme that provides
 * EUF-CMA security against both classical and quantum adversaries.
 *
 * Used in QuantaVirt for:
 * - Secure boot verification (hypervisor, VM images)
 * - Remote attestation quotes
 * - Code signing
 * - Audit log signing
 * - Certificate signing
 *
 * Reference: FIPS 204 - Module-Lattice-Based Digital Signature Standard
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_MLDSA_H
#define QUANTAVIRT_PQC_MLDSA_H

/*
 * Use project types if already included, otherwise pull in boot/types.h.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif

/* ===========================================================================
 * ML-DSA Parameters (FIPS 204)
 * ===========================================================================
 */

/* Common parameters */
#define MLDSA_N             256         /* Polynomial degree */
#define MLDSA_Q             8380417     /* Modulus q */
#define MLDSA_D             13          /* Dropped bits for t1 */
#define MLDSA_ROOT_OF_UNITY 1753        /* 256th root of unity mod q */
#define MLDSA_SEEDBYTES     32          /* Size of seeds */
#define MLDSA_CRHBYTES      64          /* Size of CRH output */
#define MLDSA_TRBYTES       64          /* Size of tr = H(pk) */

/* ML-DSA-44 parameters (Security Level 2) */
#define MLDSA_44_K          4           /* Rows in matrix A */
#define MLDSA_44_L          4           /* Columns in matrix A */
#define MLDSA_44_ETA        2           /* Secret key range */
#define MLDSA_44_TAU        39          /* Challenge weight */
#define MLDSA_44_BETA       78          /* tau * eta */
#define MLDSA_44_GAMMA1     (1 << 17)   /* y coefficient range */
#define MLDSA_44_GAMMA2     ((MLDSA_Q - 1) / 88)   /* Low-order rounding */
#define MLDSA_44_OMEGA      80          /* Max #1's in hint */

#define MLDSA_44_POLYT1_PACKEDBYTES     320
#define MLDSA_44_POLYT0_PACKEDBYTES     416
#define MLDSA_44_POLYVECH_PACKEDBYTES   MLDSA_44_OMEGA
#define MLDSA_44_POLYZ_PACKEDBYTES      576
#define MLDSA_44_POLYW1_PACKEDBYTES     192
#define MLDSA_44_POLYETA_PACKEDBYTES    96

#define MLDSA_44_PUBLICKEYBYTES     1312
#define MLDSA_44_SECRETKEYBYTES     2560
#define MLDSA_44_SIGNATUREBYTES     2420
#define MLDSA_44_CTILDEBYTES        32

/* ML-DSA-65 parameters (Security Level 3) */
#define MLDSA_65_K          6
#define MLDSA_65_L          5
#define MLDSA_65_ETA        4
#define MLDSA_65_TAU        49
#define MLDSA_65_BETA       196
#define MLDSA_65_GAMMA1     (1 << 19)
#define MLDSA_65_GAMMA2     ((MLDSA_Q - 1) / 32)
#define MLDSA_65_OMEGA      55

#define MLDSA_65_POLYT1_PACKEDBYTES     320
#define MLDSA_65_POLYT0_PACKEDBYTES     416
#define MLDSA_65_POLYVECH_PACKEDBYTES   MLDSA_65_OMEGA
#define MLDSA_65_POLYZ_PACKEDBYTES      640
#define MLDSA_65_POLYW1_PACKEDBYTES     128
#define MLDSA_65_POLYETA_PACKEDBYTES    128

#define MLDSA_65_PUBLICKEYBYTES     1952
#define MLDSA_65_SECRETKEYBYTES     4032
#define MLDSA_65_SIGNATUREBYTES     3309
#define MLDSA_65_CTILDEBYTES        48

/* ML-DSA-87 parameters (Security Level 5) */
#define MLDSA_87_K          8
#define MLDSA_87_L          7
#define MLDSA_87_ETA        2
#define MLDSA_87_TAU        60
#define MLDSA_87_BETA       120
#define MLDSA_87_GAMMA1     (1 << 19)
#define MLDSA_87_GAMMA2     ((MLDSA_Q - 1) / 32)
#define MLDSA_87_OMEGA      75

#define MLDSA_87_POLYT1_PACKEDBYTES     320
#define MLDSA_87_POLYT0_PACKEDBYTES     416
#define MLDSA_87_POLYVECH_PACKEDBYTES   MLDSA_87_OMEGA
#define MLDSA_87_POLYZ_PACKEDBYTES      640
#define MLDSA_87_POLYW1_PACKEDBYTES     128
#define MLDSA_87_POLYETA_PACKEDBYTES    96

#define MLDSA_87_PUBLICKEYBYTES     2592
#define MLDSA_87_SECRETKEYBYTES     4896
#define MLDSA_87_SIGNATUREBYTES     4627
#define MLDSA_87_CTILDEBYTES        64

/* Maximum sizes */
#define MLDSA_MAX_K             8
#define MLDSA_MAX_L             7
#define MLDSA_MAX_PUBLICKEYBYTES    MLDSA_87_PUBLICKEYBYTES
#define MLDSA_MAX_SECRETKEYBYTES    MLDSA_87_SECRETKEYBYTES
#define MLDSA_MAX_SIGNATUREBYTES    MLDSA_87_SIGNATUREBYTES

/* Compatibility aliases for alternate naming conventions */
#define MLDSA_44_PUBLIC_KEY_SIZE   MLDSA_44_PUBLICKEYBYTES
#define MLDSA_44_SECRET_KEY_SIZE   MLDSA_44_SECRETKEYBYTES
#define MLDSA_44_SIGNATURE_SIZE    MLDSA_44_SIGNATUREBYTES
#define MLDSA_65_PUBLIC_KEY_SIZE   MLDSA_65_PUBLICKEYBYTES
#define MLDSA_65_SECRET_KEY_SIZE   MLDSA_65_SECRETKEYBYTES
#define MLDSA_65_SIGNATURE_SIZE    MLDSA_65_SIGNATUREBYTES
#define MLDSA_87_PUBLIC_KEY_SIZE   MLDSA_87_PUBLICKEYBYTES
#define MLDSA_87_SECRET_KEY_SIZE   MLDSA_87_SECRETKEYBYTES
#define MLDSA_87_SIGNATURE_SIZE    MLDSA_87_SIGNATUREBYTES
#define MLDSA_MAX_PUBLIC_KEY_SIZE  MLDSA_MAX_PUBLICKEYBYTES
#define MLDSA_MAX_SECRET_KEY_SIZE  MLDSA_MAX_SECRETKEYBYTES
#define MLDSA_MAX_SIGNATURE_SIZE   MLDSA_MAX_SIGNATUREBYTES

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * ML-DSA variant selection
 */
typedef enum {
    MLDSA_VARIANT_44 = 0,       /* Security Level 2 */
    MLDSA_VARIANT_65 = 1,       /* Security Level 3 */
    MLDSA_VARIANT_87 = 2        /* Security Level 5 */
} mldsa_variant_t;

/* Short aliases for variant enum values */
#define MLDSA_44    MLDSA_VARIANT_44
#define MLDSA_65    MLDSA_VARIANT_65
#define MLDSA_87    MLDSA_VARIANT_87

/**
 * ML-DSA keypair
 */
typedef struct {
    mldsa_variant_t variant;
    uint8_t public_key[MLDSA_MAX_PUBLICKEYBYTES];
    uint8_t secret_key[MLDSA_MAX_SECRETKEYBYTES];
    size_t pk_len;
    size_t sk_len;
} mldsa_keypair_t;

/* ===========================================================================
 * Parameter Query Functions
 * ===========================================================================
 */

/**
 * Get parameter k (rows) for variant
 */
static inline int mldsa_get_k(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_K;
    case MLDSA_VARIANT_65: return MLDSA_65_K;
    case MLDSA_VARIANT_87: return MLDSA_87_K;
    default: return 0;
    }
}

/**
 * Get parameter l (columns) for variant
 */
static inline int mldsa_get_l(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_L;
    case MLDSA_VARIANT_65: return MLDSA_65_L;
    case MLDSA_VARIANT_87: return MLDSA_87_L;
    default: return 0;
    }
}

/**
 * Get public key size for variant
 */
static inline size_t mldsa_pk_bytes(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_PUBLICKEYBYTES;
    case MLDSA_VARIANT_65: return MLDSA_65_PUBLICKEYBYTES;
    case MLDSA_VARIANT_87: return MLDSA_87_PUBLICKEYBYTES;
    default: return 0;
    }
}

/**
 * Get secret key size for variant
 */
static inline size_t mldsa_sk_bytes(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_SECRETKEYBYTES;
    case MLDSA_VARIANT_65: return MLDSA_65_SECRETKEYBYTES;
    case MLDSA_VARIANT_87: return MLDSA_87_SECRETKEYBYTES;
    default: return 0;
    }
}

/**
 * Get signature size for variant
 */
static inline size_t mldsa_sig_bytes(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_SIGNATUREBYTES;
    case MLDSA_VARIANT_65: return MLDSA_65_SIGNATUREBYTES;
    case MLDSA_VARIANT_87: return MLDSA_87_SIGNATUREBYTES;
    default: return 0;
    }
}

/**
 * Get eta parameter
 */
static inline int mldsa_get_eta(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_ETA;
    case MLDSA_VARIANT_65: return MLDSA_65_ETA;
    case MLDSA_VARIANT_87: return MLDSA_87_ETA;
    default: return 0;
    }
}

/**
 * Get tau parameter (challenge weight)
 */
static inline int mldsa_get_tau(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_TAU;
    case MLDSA_VARIANT_65: return MLDSA_65_TAU;
    case MLDSA_VARIANT_87: return MLDSA_87_TAU;
    default: return 0;
    }
}

/**
 * Get gamma1 parameter
 */
static inline int32_t mldsa_get_gamma1(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_GAMMA1;
    case MLDSA_VARIANT_65: return MLDSA_65_GAMMA1;
    case MLDSA_VARIANT_87: return MLDSA_87_GAMMA1;
    default: return 0;
    }
}

/**
 * Get gamma2 parameter
 */
static inline int32_t mldsa_get_gamma2(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_GAMMA2;
    case MLDSA_VARIANT_65: return MLDSA_65_GAMMA2;
    case MLDSA_VARIANT_87: return MLDSA_87_GAMMA2;
    default: return 0;
    }
}

/**
 * Get beta parameter (tau * eta)
 */
static inline int mldsa_get_beta(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_BETA;
    case MLDSA_VARIANT_65: return MLDSA_65_BETA;
    case MLDSA_VARIANT_87: return MLDSA_87_BETA;
    default: return 0;
    }
}

/**
 * Get omega parameter (max hint weight)
 */
static inline int mldsa_get_omega(mldsa_variant_t variant)
{
    switch (variant) {
    case MLDSA_VARIANT_44: return MLDSA_44_OMEGA;
    case MLDSA_VARIANT_65: return MLDSA_65_OMEGA;
    case MLDSA_VARIANT_87: return MLDSA_87_OMEGA;
    default: return 0;
    }
}

/* ===========================================================================
 * Core ML-DSA Functions
 * ===========================================================================
 */

/**
 * Generate ML-DSA keypair
 *
 * @param variant   ML-DSA variant (44/65/87)
 * @param pk        Output public key buffer
 * @param sk        Output secret key buffer
 * @return          0 on success, negative on error
 */
int mldsa_keypair_generate(mldsa_variant_t variant,
                           uint8_t *pk, uint8_t *sk);

/**
 * ML-DSA Sign
 *
 * @param variant   ML-DSA variant
 * @param sig       Output signature buffer
 * @param sig_len   Output: actual signature length
 * @param msg       Message to sign
 * @param msg_len   Message length
 * @param sk        Secret key
 * @return          0 on success, negative on error
 */
int mldsa_sign(mldsa_variant_t variant,
               uint8_t *sig, size_t *sig_len,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sk);

/**
 * ML-DSA Verify
 *
 * @param variant   ML-DSA variant
 * @param msg       Message that was signed
 * @param msg_len   Message length
 * @param sig       Signature to verify
 * @param sig_len   Signature length
 * @param pk        Public key
 * @return          0 if valid, negative if invalid
 */
int mldsa_verify(mldsa_variant_t variant,
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t *sig, size_t sig_len,
                 const uint8_t *pk);

/* ===========================================================================
 * Size Query Functions (non-inline)
 * ===========================================================================
 */

/**
 * Get public key size for variant (non-inline version)
 */
size_t mldsa_public_key_size(mldsa_variant_t variant);

/**
 * Get secret key size for variant (non-inline version)
 */
size_t mldsa_secret_key_size(mldsa_variant_t variant);

/**
 * Get signature size for variant (non-inline version)
 */
size_t mldsa_signature_size(mldsa_variant_t variant);

/* ===========================================================================
 * Deterministic Variants (for testing)
 * ===========================================================================
 */

/**
 * Generate ML-DSA keypair with explicit randomness
 *
 * @param variant   ML-DSA variant
 * @param pk        Output public key
 * @param sk        Output secret key
 * @param seed      Random seed (32 bytes)
 * @return          0 on success
 */
int mldsa_keypair_generate_deterministic(mldsa_variant_t variant,
                                         uint8_t *pk, uint8_t *sk,
                                         const uint8_t seed[MLDSA_SEEDBYTES]);

/**
 * ML-DSA Sign with explicit randomness (hedged signing)
 *
 * @param variant   ML-DSA variant
 * @param sig       Output signature
 * @param sig_len   Output signature length
 * @param msg       Message
 * @param msg_len   Message length
 * @param sk        Secret key
 * @param rnd       Additional randomness (32 bytes, can be NULL)
 * @return          0 on success
 */
int mldsa_sign_deterministic(mldsa_variant_t variant,
                             uint8_t *sig, size_t *sig_len,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *sk,
                             const uint8_t rnd[MLDSA_SEEDBYTES]);

/* ===========================================================================
 * Context-based Signing (for pre-hashed messages)
 * ===========================================================================
 */

/**
 * ML-DSA Sign with context
 *
 * Allows signing with a context string for domain separation.
 *
 * @param variant   ML-DSA variant
 * @param sig       Output signature
 * @param sig_len   Output signature length
 * @param msg       Message
 * @param msg_len   Message length
 * @param ctx       Context string (max 255 bytes)
 * @param ctx_len   Context length
 * @param sk        Secret key
 * @return          0 on success
 */
int mldsa_sign_ctx(mldsa_variant_t variant,
                   uint8_t *sig, size_t *sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   const uint8_t *sk);

/**
 * ML-DSA Verify with context
 *
 * @param variant   ML-DSA variant
 * @param msg       Message
 * @param msg_len   Message length
 * @param ctx       Context string
 * @param ctx_len   Context length
 * @param sig       Signature
 * @param sig_len   Signature length
 * @param pk        Public key
 * @return          0 if valid
 */
int mldsa_verify_ctx(mldsa_variant_t variant,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len,
                     const uint8_t *pk);

/*
 * Key serialization, polynomial arithmetic, rounding, sampling, and norm
 * checking declarations below conflict with the internal header when both
 * are included. Guard them so the internal versions take precedence.
 */
/* ===========================================================================
 * FIPS 204 internal and explicit-randomness interfaces
 * ===========================================================================
 * Used by the ACVP known-answer tests and by callers that must supply their
 * own randomness. Ordinary callers want mldsa_sign/mldsa_sign_ctx.
 */

/**
 * ML-DSA.Sign with an explicit context and per-signature randomness
 * (FIPS 204 Algorithm 2 with rnd supplied; all-zero rnd = deterministic).
 * ctx_len must be <= 255.
 */
int mldsa_sign_ctx_rnd(mldsa_variant_t variant,
                       uint8_t *sig, size_t *sig_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx, size_t ctx_len,
                       const uint8_t rnd[MLDSA_SEEDBYTES],
                       const uint8_t *sk);

/** ML-DSA.Sign_internal (FIPS 204 Algorithm 7): msg is M' as given. */
int mldsa_sign_internal(mldsa_variant_t variant,
                        uint8_t *sig, size_t *sig_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t rnd[MLDSA_SEEDBYTES],
                        const uint8_t *sk);

/** ML-DSA.Verify_internal (FIPS 204 Algorithm 8). 0 = valid. */
int mldsa_verify_internal(mldsa_variant_t variant,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          const uint8_t *pk);

/* ===========================================================================
 * Function Aliases (Short Names)
 * ===========================================================================
 */

#define mldsa_keygen    mldsa_keypair_generate

#endif /* QUANTAVIRT_PQC_MLDSA_H */
