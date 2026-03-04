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

/*
 * The following struct types are also defined in the internal header
 * (pqc/algorithms/mldsa/mldsa.h). When both headers are included, the
 * internal definitions take precedence and these are skipped.
 */
#ifndef QUANTAVIRT_PQC_MLDSA_INTERNAL_H

/**
 * Polynomial: array of N coefficients mod q
 */
typedef struct {
    int32_t coeffs[MLDSA_N];
} mldsa_poly_t;

/**
 * Vector of k polynomials
 */
typedef struct {
    mldsa_poly_t vec[MLDSA_MAX_K];
} mldsa_polyveck_t;

/**
 * Vector of l polynomials
 */
typedef struct {
    mldsa_poly_t vec[MLDSA_MAX_L];
} mldsa_polyvecl_t;

#endif /* !QUANTAVIRT_PQC_MLDSA_INTERNAL_H */

/**
 * ML-DSA public key structure
 */
typedef struct {
    mldsa_variant_t variant;
    uint8_t rho[MLDSA_SEEDBYTES];   /* Seed for matrix A */
    mldsa_polyveck_t t1;            /* Public key vector (high bits) */
} mldsa_public_key_t;

/**
 * ML-DSA secret key structure
 */
typedef struct {
    mldsa_variant_t variant;
    uint8_t rho[MLDSA_SEEDBYTES];   /* Seed for matrix A */
    uint8_t K[MLDSA_SEEDBYTES];     /* Key for sampling y */
    uint8_t tr[MLDSA_TRBYTES];      /* H(pk) */
    mldsa_polyvecl_t s1;            /* Secret vector s1 */
    mldsa_polyveck_t s2;            /* Secret vector s2 */
    mldsa_polyveck_t t0;            /* Public key vector (low bits) */
} mldsa_secret_key_t;

/**
 * ML-DSA signature structure
 */
typedef struct {
    mldsa_variant_t variant;
    uint8_t c_tilde[MLDSA_87_CTILDEBYTES];  /* Challenge seed */
    mldsa_polyvecl_t z;             /* Response vector */
    uint8_t h[MLDSA_MAX_K * MLDSA_N / 8];   /* Hints */
    size_t h_len;
} mldsa_signature_t;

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
#ifndef QUANTAVIRT_PQC_MLDSA_INTERNAL_H

/* ===========================================================================
 * Key Serialization
 * ===========================================================================
 */

/**
 * Pack public key
 */
void mldsa_pack_pk(uint8_t *pk,
                   const uint8_t rho[MLDSA_SEEDBYTES],
                   const mldsa_polyveck_t *t1,
                   mldsa_variant_t variant);

/**
 * Unpack public key
 */
void mldsa_unpack_pk(uint8_t rho[MLDSA_SEEDBYTES],
                     mldsa_polyveck_t *t1,
                     const uint8_t *pk,
                     mldsa_variant_t variant);

/**
 * Pack secret key
 */
void mldsa_pack_sk(uint8_t *sk,
                   const uint8_t rho[MLDSA_SEEDBYTES],
                   const uint8_t K[MLDSA_SEEDBYTES],
                   const uint8_t tr[MLDSA_TRBYTES],
                   const mldsa_polyvecl_t *s1,
                   const mldsa_polyveck_t *s2,
                   const mldsa_polyveck_t *t0,
                   mldsa_variant_t variant);

/**
 * Unpack secret key
 */
void mldsa_unpack_sk(uint8_t rho[MLDSA_SEEDBYTES],
                     uint8_t K[MLDSA_SEEDBYTES],
                     uint8_t tr[MLDSA_TRBYTES],
                     mldsa_polyvecl_t *s1,
                     mldsa_polyveck_t *s2,
                     mldsa_polyveck_t *t0,
                     const uint8_t *sk,
                     mldsa_variant_t variant);

/**
 * Pack signature
 */
void mldsa_pack_sig(uint8_t *sig,
                    const uint8_t c_tilde[],
                    const mldsa_polyvecl_t *z,
                    const uint8_t *h, size_t h_len,
                    mldsa_variant_t variant);

/**
 * Unpack signature
 */
int mldsa_unpack_sig(uint8_t c_tilde[],
                     mldsa_polyvecl_t *z,
                     uint8_t *h, size_t *h_len,
                     const uint8_t *sig, size_t sig_len,
                     mldsa_variant_t variant);

/* ===========================================================================
 * Polynomial Arithmetic (Internal)
 * ===========================================================================
 */

/**
 * NTT transformation
 */
void mldsa_ntt(mldsa_poly_t *p);

/**
 * Inverse NTT
 */
void mldsa_invntt(mldsa_poly_t *p);

/**
 * Pointwise multiplication in NTT domain
 */
void mldsa_poly_pointwise_montgomery(mldsa_poly_t *c,
                                     const mldsa_poly_t *a,
                                     const mldsa_poly_t *b);

/**
 * Reduce coefficients mod q
 */
void mldsa_poly_reduce(mldsa_poly_t *p);

/**
 * Conditional add q to negative coefficients
 */
void mldsa_poly_caddq(mldsa_poly_t *p);

/**
 * Add polynomials
 */
void mldsa_poly_add(mldsa_poly_t *c,
                    const mldsa_poly_t *a,
                    const mldsa_poly_t *b);

/**
 * Subtract polynomials
 */
void mldsa_poly_sub(mldsa_poly_t *c,
                    const mldsa_poly_t *a,
                    const mldsa_poly_t *b);

/**
 * Shift polynomial left
 */
void mldsa_poly_shiftl(mldsa_poly_t *p);


/* ===========================================================================
 * Rounding and Decomposition (Internal)
 * ===========================================================================
 */

/**
 * Power2Round: decompose r into r0, r1 where r = r1*2^d + r0
 */
void mldsa_poly_power2round(mldsa_poly_t *r1, mldsa_poly_t *r0,
                            const mldsa_poly_t *r);

/**
 * Decompose: decompose r into r0, r1 where r = r1*alpha + r0
 */
void mldsa_poly_decompose(mldsa_poly_t *r1, mldsa_poly_t *r0,
                          const mldsa_poly_t *r,
                          mldsa_variant_t variant);

/**
 * Make hint polynomial
 */
int mldsa_poly_make_hint(mldsa_poly_t *h,
                         const mldsa_poly_t *r0,
                         const mldsa_poly_t *r1,
                         mldsa_variant_t variant);

/**
 * Use hint to correct high bits
 */
void mldsa_poly_use_hint(mldsa_poly_t *r,
                         const mldsa_poly_t *a,
                         const mldsa_poly_t *h,
                         mldsa_variant_t variant);

/* ===========================================================================
 * Sampling Functions (Internal)
 * ===========================================================================
 */

/**
 * Sample uniformly random polynomial from SHAKE128
 */
void mldsa_poly_uniform(mldsa_poly_t *p,
                        const uint8_t seed[MLDSA_SEEDBYTES],
                        uint16_t nonce);

/**
 * Sample polynomial with coefficients in [-eta, eta]
 */
void mldsa_poly_uniform_eta(mldsa_poly_t *p,
                            const uint8_t seed[MLDSA_CRHBYTES],
                            uint16_t nonce,
                            mldsa_variant_t variant);

/**
 * Sample polynomial with coefficients in [-gamma1+1, gamma1]
 */
void mldsa_poly_uniform_gamma1(mldsa_poly_t *p,
                               const uint8_t seed[MLDSA_CRHBYTES],
                               uint16_t nonce,
                               mldsa_variant_t variant);

/**
 * Sample challenge polynomial c from seed
 */
void mldsa_poly_challenge(mldsa_poly_t *c,
                          const uint8_t seed[],
                          mldsa_variant_t variant);

/**
 * Expand matrix A from seed
 */
void mldsa_matrix_expand(mldsa_polyveck_t *mat,
                         const uint8_t rho[MLDSA_SEEDBYTES],
                         mldsa_variant_t variant);

/* ===========================================================================
 * Norm Checking (Internal)
 * ===========================================================================
 */

/**
 * Check if polynomial coefficients are less than bound
 */
int mldsa_poly_chknorm(const mldsa_poly_t *p, int32_t bound);

/**
 * Check if vector coefficients are less than bound
 */
int mldsa_polyvec_chknorm(const void *v, int len, int32_t bound);

#endif /* !QUANTAVIRT_PQC_MLDSA_INTERNAL_H -- end of guarded declarations */

/* ===========================================================================
 * Function Aliases (Short Names)
 * ===========================================================================
 */

#define mldsa_keygen    mldsa_keypair_generate

#endif /* QUANTAVIRT_PQC_MLDSA_H */
