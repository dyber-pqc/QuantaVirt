/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA Internal Implementation Header
 * File: pqc/algorithms/mldsa/mldsa.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal header for ML-DSA (Dilithium) implementation. Contains polynomial
 * arithmetic, NTT operations, and internal functions.
 *
 * This is NOT the public API - see pqc/include/pqc/mldsa.h for that.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_MLDSA_INTERNAL_H
#define QUANTAVIRT_PQC_MLDSA_INTERNAL_H

#include <boot/types.h>

/* ===========================================================================
 * ML-DSA Parameters (common to all variants)
 * ===========================================================================
 */

#define MLDSA_N             256         /* Polynomial degree */
#define MLDSA_Q             8380417     /* Prime modulus q = 2^23 - 2^13 + 1 */
#define MLDSA_D             13          /* Dropped bits from t */
#define MLDSA_ROOT_OF_UNITY 1753        /* Primitive 512th root of unity */
#define MLDSA_SEEDBYTES     32          /* Seed size */
#define MLDSA_CRHBYTES      64          /* Hash of public key */
#define MLDSA_TRBYTES       64          /* Hash for signing */

/* 2^D mod Q */
#define MLDSA_TWO_D         (1 << MLDSA_D)

/* Q^(-1) mod 2^32 for Montgomery reduction */
#define MLDSA_QINV          58728449

/* 2^32 mod Q for Montgomery conversion */
#define MLDSA_MONT          4193792     /* 2^32 mod Q */

/* ===========================================================================
 * Variant-Specific Parameters
 * ===========================================================================
 */

/* ML-DSA-44 (Security Level 2, ~128 bits) */
#define MLDSA_44_K          4           /* Rows in A */
#define MLDSA_44_L          4           /* Columns in A */
#define MLDSA_44_ETA        2           /* Secret key range [-eta, eta] */
#define MLDSA_44_TAU        39          /* Challenge weight */
#define MLDSA_44_BETA       78          /* TAU * ETA */
#define MLDSA_44_GAMMA1     (1 << 17)   /* y coefficient range */
#define MLDSA_44_GAMMA2     ((MLDSA_Q - 1) / 88)  /* Low bits in t */
#define MLDSA_44_OMEGA      80          /* Max hint ones */

/* ML-DSA-65 (Security Level 3, ~192 bits) */
#define MLDSA_65_K          6
#define MLDSA_65_L          5
#define MLDSA_65_ETA        4
#define MLDSA_65_TAU        49
#define MLDSA_65_BETA       196         /* TAU * ETA */
#define MLDSA_65_GAMMA1     (1 << 19)
#define MLDSA_65_GAMMA2     ((MLDSA_Q - 1) / 32)
#define MLDSA_65_OMEGA      55

/* ML-DSA-87 (Security Level 5, ~256 bits) */
#define MLDSA_87_K          8
#define MLDSA_87_L          7
#define MLDSA_87_ETA        2
#define MLDSA_87_TAU        60
#define MLDSA_87_BETA       120         /* TAU * ETA */
#define MLDSA_87_GAMMA1     (1 << 19)
#define MLDSA_87_GAMMA2     ((MLDSA_Q - 1) / 32)
#define MLDSA_87_OMEGA      75

/* Maximum dimensions */
#define MLDSA_K_MAX         8
#define MLDSA_L_MAX         7

/* ===========================================================================
 * Derived Sizes
 * ===========================================================================
 */

/* Packed polynomial sizes */
#define MLDSA_POLYT1_PACKEDBYTES    320     /* 10 bits * 256 / 8 */
#define MLDSA_POLYT0_PACKEDBYTES    416     /* 13 bits * 256 / 8 */
#define MLDSA_POLYZ_PACKEDBYTES_17  576     /* gamma1 = 2^17 */
#define MLDSA_POLYZ_PACKEDBYTES_19  640     /* gamma1 = 2^19 */
#define MLDSA_POLYW1_PACKEDBYTES    192     /* 6 bits * 256 / 8 */
#define MLDSA_POLYETA_PACKEDBYTES_2 96      /* 3 bits * 256 / 8 */
#define MLDSA_POLYETA_PACKEDBYTES_4 128     /* 4 bits * 256 / 8 */

/* ===========================================================================
 * Polynomial Type
 * ===========================================================================
 */

/**
 * Polynomial with 256 coefficients in Z_q
 */
typedef struct {
    int32_t coeffs[MLDSA_N];
} mldsa_poly_t;

/**
 * Vector of polynomials
 */
typedef struct {
    mldsa_poly_t vec[MLDSA_L_MAX];
} mldsa_polyvecl_t;

typedef struct {
    mldsa_poly_t vec[MLDSA_K_MAX];
} mldsa_polyveck_t;

/* ===========================================================================
 * NTT Tables (defined in ntt.c or shared)
 * ===========================================================================
 */

/* Precomputed zeta powers for forward NTT */
extern const int32_t mldsa_zetas[MLDSA_N];

/* ===========================================================================
 * Modular Arithmetic
 * ===========================================================================
 */

/**
 * Montgomery reduction
 * Computes (a * Q^(-1)) mod Q from a value a < Q * 2^32
 * 
 * @param a     64-bit input
 * @return      Result in (-Q, Q)
 */
int32_t mldsa_montgomery_reduce(int64_t a);

/**
 * Reduce coefficient modulo Q
 * 
 * @param a     Input coefficient
 * @return      Result in [0, Q-1]
 */
int32_t mldsa_reduce32(int32_t a);

/**
 * Add Q to negative coefficients
 * 
 * @param a     Input in [-Q+1, Q-1]
 * @return      Result in [0, Q-1]
 */
int32_t mldsa_caddq(int32_t a);

/**
 * Freeze coefficient to standard representative
 * 
 * @param a     Input coefficient
 * @return      Result in [0, Q-1]
 */
int32_t mldsa_freeze(int32_t a);

/* ===========================================================================
 * NTT Operations
 * ===========================================================================
 */

/**
 * Forward NTT
 * 
 * @param p     Polynomial to transform in-place
 */
void mldsa_ntt(mldsa_poly_t *p);

/**
 * Inverse NTT
 * 
 * @param p     Polynomial to transform in-place
 */
void mldsa_invntt_tomont(mldsa_poly_t *p);

/* ===========================================================================
 * Polynomial Operations
 * ===========================================================================
 */

/**
 * Initialize polynomial to zero
 */
void mldsa_poly_init(mldsa_poly_t *p);

/**
 * Add polynomials: r = a + b
 */
void mldsa_poly_add(mldsa_poly_t *r, const mldsa_poly_t *a, const mldsa_poly_t *b);

/**
 * Subtract polynomials: r = a - b
 */
void mldsa_poly_sub(mldsa_poly_t *r, const mldsa_poly_t *a, const mldsa_poly_t *b);

/**
 * Negate polynomial: r = -a
 */
void mldsa_poly_neg(mldsa_poly_t *r, const mldsa_poly_t *a);

/**
 * Shift polynomial left by D bits: r = a << D
 */
void mldsa_poly_shiftl(mldsa_poly_t *r);

/**
 * Multiply polynomials in NTT domain
 */
void mldsa_poly_pointwise_montgomery(mldsa_poly_t *r,
                                      const mldsa_poly_t *a,
                                      const mldsa_poly_t *b);

/**
 * Convert polynomial to NTT domain
 */
void mldsa_poly_ntt(mldsa_poly_t *p);

/**
 * Convert polynomial from NTT domain (to Montgomery)
 */
void mldsa_poly_invntt_tomont(mldsa_poly_t *p);

/**
 * Reduce polynomial coefficients mod Q
 */
void mldsa_poly_reduce(mldsa_poly_t *p);

/**
 * Add Q to negative coefficients
 */
void mldsa_poly_caddq(mldsa_poly_t *p);

/* ===========================================================================
 * Rounding Operations
 * ===========================================================================
 */

/**
 * Power2Round: decompose a into (a1, a0) where a = a1*2^D + a0
 * 
 * @param a1    Output high bits
 * @param a0    Output low bits in [-2^(D-1), 2^(D-1)]
 * @param a     Input coefficient
 */
int32_t mldsa_power2round(int32_t *a0, int32_t a);

/**
 * Decompose: decompose a into (a1, a0) for high/low bits
 * 
 * @param a1    Output high bits (w1)
 * @param a0    Output low bits (w0) in (-gamma2, gamma2]
 * @param a     Input coefficient
 * @param gamma2 Decomposition bound
 */
int32_t mldsa_decompose(int32_t *a0, int32_t a, int32_t gamma2);

/**
 * Make hint: compute h = 1 if high bits of a+z differ from those of a
 * 
 * @param a0    Low bits of a
 * @param a1    High bits of a
 * @param gamma2 Decomposition bound
 * @return      Hint bit
 */
unsigned int mldsa_make_hint(int32_t a0, int32_t a1, int32_t gamma2);

/**
 * Use hint to recover correct high bits
 * 
 * @param a     Full coefficient
 * @param hint  Hint bit
 * @param gamma2 Decomposition bound
 * @return      Correct high bits
 */
int32_t mldsa_use_hint(int32_t a, unsigned int hint, int32_t gamma2);

/* ===========================================================================
 * Polynomial Rounding
 * ===========================================================================
 */

/**
 * Apply power2round to polynomial
 */
void mldsa_poly_power2round(mldsa_poly_t *a1, mldsa_poly_t *a0,
                             const mldsa_poly_t *a);

/**
 * Apply decompose to polynomial
 */
void mldsa_poly_decompose(mldsa_poly_t *a1, mldsa_poly_t *a0,
                           const mldsa_poly_t *a, int32_t gamma2);

/**
 * Make hints for polynomial
 * 
 * @return  Number of hints set
 */
unsigned int mldsa_poly_make_hint(mldsa_poly_t *h,
                                   const mldsa_poly_t *a0,
                                   const mldsa_poly_t *a1,
                                   int32_t gamma2);

/**
 * Use hints to correct polynomial high bits
 */
void mldsa_poly_use_hint(mldsa_poly_t *b, const mldsa_poly_t *a,
                          const mldsa_poly_t *h, int32_t gamma2);

/* ===========================================================================
 * Norm Checking
 * ===========================================================================
 */

/**
 * Check if polynomial has infinity norm >= bound
 * 
 * @param p     Polynomial to check
 * @param bound Norm bound
 * @return      1 if norm >= bound, 0 otherwise
 */
int mldsa_poly_chknorm(const mldsa_poly_t *p, int32_t bound);

/* ===========================================================================
 * Polynomial Sampling
 * ===========================================================================
 */

/**
 * Sample polynomial uniformly mod Q using SHAKE128
 * 
 * @param p         Output polynomial
 * @param seed      32-byte seed
 * @param nonce     2-byte nonce
 */
void mldsa_poly_uniform(mldsa_poly_t *p,
                         const uint8_t seed[MLDSA_SEEDBYTES],
                         uint16_t nonce);

/**
 * Sample polynomial with coefficients in [-eta, eta]
 * 
 * @param p         Output polynomial
 * @param seed      64-byte seed
 * @param nonce     2-byte nonce
 * @param eta       Range parameter (2 or 4)
 */
void mldsa_poly_uniform_eta(mldsa_poly_t *p,
                             const uint8_t seed[MLDSA_CRHBYTES],
                             uint16_t nonce, int eta);

/**
 * Sample polynomial with coefficients in (-gamma1, gamma1]
 * 
 * @param p         Output polynomial
 * @param seed      64-byte seed
 * @param nonce     2-byte nonce
 * @param gamma1    Range (2^17 or 2^19)
 */
void mldsa_poly_uniform_gamma1(mldsa_poly_t *p,
                                const uint8_t seed[MLDSA_CRHBYTES],
                                uint16_t nonce, int32_t gamma1);

/**
 * Sample challenge polynomial with tau ones/negative-ones
 * 
 * @param c         Output challenge polynomial
 * @param seed      32-byte seed
 * @param tau       Number of non-zero coefficients
 */
void mldsa_poly_challenge(mldsa_poly_t *c,
                           const uint8_t seed[MLDSA_SEEDBYTES],
                           int tau);

/* ===========================================================================
 * Polynomial Packing/Unpacking
 * ===========================================================================
 */

/**
 * Pack t1 polynomial (10 bits per coefficient)
 */
void mldsa_poly_t1_pack(uint8_t *buf, const mldsa_poly_t *t1);
void mldsa_poly_t1_unpack(mldsa_poly_t *t1, const uint8_t *buf);

/**
 * Pack t0 polynomial (13 bits per coefficient, centered)
 */
void mldsa_poly_t0_pack(uint8_t *buf, const mldsa_poly_t *t0);
void mldsa_poly_t0_unpack(mldsa_poly_t *t0, const uint8_t *buf);

/**
 * Pack eta polynomial
 */
void mldsa_poly_eta_pack(uint8_t *buf, const mldsa_poly_t *p, int eta);
void mldsa_poly_eta_unpack(mldsa_poly_t *p, const uint8_t *buf, int eta);

/**
 * Pack z polynomial (gamma1 range)
 */
void mldsa_poly_z_pack(uint8_t *buf, const mldsa_poly_t *z, int32_t gamma1);
void mldsa_poly_z_unpack(mldsa_poly_t *z, const uint8_t *buf, int32_t gamma1);

/**
 * Pack w1 polynomial (high bits)
 */
void mldsa_poly_w1_pack(uint8_t *buf, const mldsa_poly_t *w1, int32_t gamma2);

/* ===========================================================================
 * Polynomial Vector Operations
 * ===========================================================================
 */

/* L-vectors (columns) */
void mldsa_polyvecl_init(mldsa_polyvecl_t *v, int l);
void mldsa_polyvecl_add(mldsa_polyvecl_t *r, const mldsa_polyvecl_t *a,
                         const mldsa_polyvecl_t *b, int l);
void mldsa_polyvecl_ntt(mldsa_polyvecl_t *v, int l);
void mldsa_polyvecl_invntt_tomont(mldsa_polyvecl_t *v, int l);
void mldsa_polyvecl_pointwise_acc_montgomery(mldsa_poly_t *r,
                                              const mldsa_polyvecl_t *a,
                                              const mldsa_polyvecl_t *b, int l);
int mldsa_polyvecl_chknorm(const mldsa_polyvecl_t *v, int32_t bound, int l);
void mldsa_polyvecl_uniform_eta(mldsa_polyvecl_t *v,
                                 const uint8_t seed[MLDSA_CRHBYTES],
                                 uint16_t nonce, int l, int eta);
void mldsa_polyvecl_uniform_gamma1(mldsa_polyvecl_t *v,
                                    const uint8_t seed[MLDSA_CRHBYTES],
                                    uint16_t nonce, int l, int32_t gamma1);

/* K-vectors (rows) */
void mldsa_polyveck_init(mldsa_polyveck_t *v, int k);
void mldsa_polyveck_add(mldsa_polyveck_t *r, const mldsa_polyveck_t *a,
                         const mldsa_polyveck_t *b, int k);
void mldsa_polyveck_sub(mldsa_polyveck_t *r, const mldsa_polyveck_t *a,
                         const mldsa_polyveck_t *b, int k);
void mldsa_polyveck_ntt(mldsa_polyveck_t *v, int k);
void mldsa_polyveck_invntt_tomont(mldsa_polyveck_t *v, int k);
void mldsa_polyveck_reduce(mldsa_polyveck_t *v, int k);
void mldsa_polyveck_caddq(mldsa_polyveck_t *v, int k);
void mldsa_polyveck_shiftl(mldsa_polyveck_t *v, int k);
int mldsa_polyveck_chknorm(const mldsa_polyveck_t *v, int32_t bound, int k);
void mldsa_polyveck_power2round(mldsa_polyveck_t *v1, mldsa_polyveck_t *v0,
                                 const mldsa_polyveck_t *v, int k);
void mldsa_polyveck_decompose(mldsa_polyveck_t *v1, mldsa_polyveck_t *v0,
                               const mldsa_polyveck_t *v, int32_t gamma2, int k);
unsigned int mldsa_polyveck_make_hint(mldsa_polyveck_t *h,
                                      const mldsa_polyveck_t *v0,
                                      const mldsa_polyveck_t *v1,
                                      int32_t gamma2, int k);
void mldsa_polyveck_use_hint(mldsa_polyveck_t *w, const mldsa_polyveck_t *u,
                              const mldsa_polyveck_t *h, int32_t gamma2, int k);

/* ===========================================================================
 * Matrix Operations
 * ===========================================================================
 */

/**
 * Expand matrix A from seed
 * 
 * @param mat   Output k x l matrix
 * @param seed  32-byte seed (rho)
 * @param k     Number of rows
 * @param l     Number of columns
 */
void mldsa_expand_matrix(mldsa_polyvecl_t mat[MLDSA_K_MAX],
                          const uint8_t seed[MLDSA_SEEDBYTES],
                          int k, int l);

/**
 * Matrix-vector product: t = A * s (in NTT domain)
 */
void mldsa_polyvec_matrix_pointwise_montgomery(mldsa_polyveck_t *t,
                                                const mldsa_polyvecl_t mat[MLDSA_K_MAX],
                                                const mldsa_polyvecl_t *s,
                                                int k, int l);

/* ===========================================================================
 * Packing Functions (full keys/signatures)
 * ===========================================================================
 */

/**
 * Pack public key
 */
void mldsa_pack_pk(uint8_t *pk,
                    const uint8_t rho[MLDSA_SEEDBYTES],
                    const mldsa_polyveck_t *t1, int k);

/**
 * Unpack public key
 */
void mldsa_unpack_pk(uint8_t rho[MLDSA_SEEDBYTES],
                      mldsa_polyveck_t *t1,
                      const uint8_t *pk, int k);

/**
 * Pack secret key
 */
void mldsa_pack_sk(uint8_t *sk,
                    const uint8_t rho[MLDSA_SEEDBYTES],
                    const uint8_t tr[MLDSA_TRBYTES],
                    const uint8_t key[MLDSA_SEEDBYTES],
                    const mldsa_polyveck_t *t0,
                    const mldsa_polyvecl_t *s1,
                    const mldsa_polyveck_t *s2,
                    int k, int l, int eta);

/**
 * Unpack secret key
 */
void mldsa_unpack_sk(uint8_t rho[MLDSA_SEEDBYTES],
                      uint8_t tr[MLDSA_TRBYTES],
                      uint8_t key[MLDSA_SEEDBYTES],
                      mldsa_polyveck_t *t0,
                      mldsa_polyvecl_t *s1,
                      mldsa_polyveck_t *s2,
                      const uint8_t *sk,
                      int k, int l, int eta);

/**
 * Pack signature
 */
void mldsa_pack_sig(uint8_t *sig,
                     const uint8_t c[MLDSA_SEEDBYTES],
                     const mldsa_polyvecl_t *z,
                     const mldsa_polyveck_t *h,
                     int k, int l, int32_t gamma1, int omega);

/**
 * Unpack signature
 * 
 * @return  0 on success, -1 if hint encoding invalid
 */
int mldsa_unpack_sig(uint8_t c[MLDSA_SEEDBYTES],
                      mldsa_polyvecl_t *z,
                      mldsa_polyveck_t *h,
                      const uint8_t *sig,
                      int k, int l, int32_t gamma1, int omega);

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Pack hints into signature format
 */
void mldsa_pack_hint(uint8_t *buf, const mldsa_polyveck_t *h, int k, int omega);

/**
 * Unpack hints from signature
 * 
 * @return  0 on success, -1 if invalid
 */
int mldsa_unpack_hint(mldsa_polyveck_t *h, const uint8_t *buf, int k, int omega);

/* ===========================================================================
 * Compatibility Aliases
 * ===========================================================================
 * Short names used in sign.c and verify.c that map to the canonical
 * _tomont variants declared above.
 */
#define mldsa_invntt              mldsa_invntt_tomont
#define mldsa_polyveck_invntt     mldsa_polyveck_invntt_tomont
#define mldsa_polyvecl_invntt     mldsa_polyvecl_invntt_tomont

#endif /* QUANTAVIRT_PQC_MLDSA_INTERNAL_H */
