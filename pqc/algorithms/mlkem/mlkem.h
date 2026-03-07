/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM Internal Implementation Header
 * File: pqc/algorithms/mlkem/mlkem.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal header for ML-KEM implementation. Contains polynomial arithmetic,
 * NTT operations, and internal functions used by the ML-KEM algorithms.
 *
 * This is NOT the public API - see pqc/include/pqc/mlkem.h for that.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_MLKEM_INTERNAL_H
#define QUANTAVIRT_PQC_MLKEM_INTERNAL_H

#include <boot/types.h>

/* ===========================================================================
 * ML-KEM Parameters (common to all variants)
 * ===========================================================================
 */

#define MLKEM_N             256         /* Polynomial degree */
#define MLKEM_Q             3329        /* Prime modulus */
#define MLKEM_SYMBYTES      32          /* Hash/seed size */

/* Montgomery reduction constant: R = 2^16 mod q */
#define MLKEM_MONT_R        ((1U << 16) % MLKEM_Q)   /* 2285 */

/* Montgomery constant: q^(-1) mod 2^16 */
#define MLKEM_QINV          62209       /* q^(-1) mod 2^16 */

/* Inverse of 128 mod q (for NTT normalization) */
#define MLKEM_INV128        3303        /* 128^(-1) mod q */

/* Primitive 256th root of unity mod q */
#define MLKEM_ZETA          17          /* Generator for NTT */

/* ===========================================================================
 * Variant-Specific Parameters
 * ===========================================================================
 */

/* ML-KEM-512 */
#define MLKEM_512_K             2
#define MLKEM_512_ETA1          3
#define MLKEM_512_ETA2          2
#define MLKEM_512_DU            10
#define MLKEM_512_DV            4

/* ML-KEM-768 */
#define MLKEM_768_K             3
#define MLKEM_768_ETA1          2
#define MLKEM_768_ETA2          2
#define MLKEM_768_DU            10
#define MLKEM_768_DV            4

/* ML-KEM-1024 */
#define MLKEM_1024_K            4
#define MLKEM_1024_ETA1         2
#define MLKEM_1024_ETA2         2
#define MLKEM_1024_DU           11
#define MLKEM_1024_DV           5

/* Maximum K across all variants */
#define MLKEM_K_MAX             4

/* ===========================================================================
 * Derived Sizes
 * ===========================================================================
 */

/* Encoded polynomial sizes */
#define MLKEM_POLYBYTES         384     /* 12 bits * 256 coeffs / 8 */

/* Compressed polynomial sizes depend on d_u and d_v */
#define MLKEM_POLYCOMPRESSEDBYTES_DU10  320     /* 10 * 256 / 8 */
#define MLKEM_POLYCOMPRESSEDBYTES_DU11  352     /* 11 * 256 / 8 */
#define MLKEM_POLYCOMPRESSEDBYTES_DV4   128     /* 4 * 256 / 8 */
#define MLKEM_POLYCOMPRESSEDBYTES_DV5   160     /* 5 * 256 / 8 */

/* ===========================================================================
 * Polynomial Type
 * ===========================================================================
 */

/**
 * Polynomial with 256 coefficients in Z_q
 * 
 * Coefficients are stored as int16_t for convenience in NTT operations.
 * Valid range depends on context:
 * - After sampling: [0, q-1] or centered [-q/2, q/2]
 * - After NTT: Montgomery domain
 * - After compression: depends on d parameter
 */
typedef struct {
    int16_t coeffs[MLKEM_N];
} poly_t;

/**
 * Vector of k polynomials
 */
typedef struct {
    poly_t vec[MLKEM_K_MAX];
} polyvec_t;

/* ===========================================================================
 * NTT Tables (defined in ntt.c)
 * ===========================================================================
 */

/* Precomputed powers of zeta for NTT */
extern const int16_t mlkem_zetas[128];

/* Precomputed powers of zeta^(-1) for inverse NTT */
extern const int16_t mlkem_zetas_inv[128];

/* ===========================================================================
 * Modular Arithmetic
 * ===========================================================================
 */

/**
 * Montgomery reduction
 * Computes a * R^(-1) mod q
 * 
 * @param a     Input value (up to q^2 * R)
 * @return      Result in [0, q-1]
 */
int16_t mlkem_montgomery_reduce(int32_t a);

/**
 * Barrett reduction
 * Computes a mod q for a < 2^16
 * 
 * @param a     Input value
 * @return      Result in [0, q-1]
 */
int16_t mlkem_barrett_reduce(int16_t a);

/**
 * Conditional subtraction of q
 * If a >= q, returns a - q, else returns a
 * 
 * @param a     Input in [0, 2q-1]
 * @return      Result in [0, q-1]
 */
int16_t mlkem_csubq(int16_t a);

/**
 * Freeze coefficient to [0, q-1]
 * 
 * @param a     Input coefficient
 * @return      a mod q in [0, q-1]
 */
int16_t mlkem_freeze(int16_t a);

/* ===========================================================================
 * NTT Operations
 * ===========================================================================
 */

/**
 * Forward NTT (Number Theoretic Transform)
 * 
 * Computes in-place NTT of polynomial.
 * Input: coefficients in normal order
 * Output: coefficients in bit-reversed order, Montgomery domain
 * 
 * @param p     Polynomial to transform
 */
void mlkem_ntt(poly_t *p);

/**
 * Inverse NTT
 * 
 * Computes in-place inverse NTT of polynomial.
 * Input: coefficients in bit-reversed order, Montgomery domain
 * Output: coefficients in normal order, standard domain
 * 
 * @param p     Polynomial to transform
 */
void mlkem_invntt(poly_t *p);

/**
 * Base multiplication in NTT domain
 * 
 * Multiplies two degree-1 polynomials in Z_q[X]/(X^2 - zeta).
 * Used as building block for full polynomial multiplication.
 * 
 * @param r0, r1    Output coefficients
 * @param a0, a1    First polynomial
 * @param b0, b1    Second polynomial
 * @param zeta      Primitive root for this base case
 */
void mlkem_basemul(int16_t *r0, int16_t *r1,
                   int16_t a0, int16_t a1,
                   int16_t b0, int16_t b1,
                   int16_t zeta);

/* ===========================================================================
 * Polynomial Operations
 * ===========================================================================
 */

/**
 * Initialize polynomial to zero
 */
void poly_init(poly_t *p);

/**
 * Add two polynomials: r = a + b
 */
void poly_add(poly_t *r, const poly_t *a, const poly_t *b);

/**
 * Subtract two polynomials: r = a - b
 */
void poly_sub(poly_t *r, const poly_t *a, const poly_t *b);

/**
 * Reduce all coefficients mod q
 */
void poly_reduce(poly_t *p);

/**
 * Convert polynomial to NTT domain
 */
void poly_ntt(poly_t *p);

/**
 * Convert polynomial from NTT domain
 */
void poly_invntt(poly_t *p);

/**
 * Multiply two polynomials in NTT domain
 * Both inputs must be in NTT representation
 * 
 * @param r     Output polynomial (NTT domain)
 * @param a     First polynomial (NTT domain)
 * @param b     Second polynomial (NTT domain)
 */
void poly_basemul_montgomery(poly_t *r, const poly_t *a, const poly_t *b);

/**
 * Convert polynomial to Montgomery domain
 */
void poly_tomont(poly_t *p);

/* ===========================================================================
 * Polynomial Encoding/Decoding
 * ===========================================================================
 */

/**
 * Encode polynomial to bytes (12 bits per coefficient)
 * 
 * @param buf   Output buffer (MLKEM_POLYBYTES bytes)
 * @param p     Polynomial to encode
 */
void poly_tobytes(uint8_t buf[MLKEM_POLYBYTES], const poly_t *p);

/**
 * Decode polynomial from bytes
 * 
 * @param p     Output polynomial
 * @param buf   Input buffer (MLKEM_POLYBYTES bytes)
 */
void poly_frombytes(poly_t *p, const uint8_t buf[MLKEM_POLYBYTES]);

/**
 * Compress polynomial (d bits per coefficient)
 * 
 * @param buf   Output buffer
 * @param p     Polynomial to compress
 * @param d     Bits per coefficient (4, 5, 10, or 11)
 */
void poly_compress(uint8_t *buf, const poly_t *p, int d);

/**
 * Decompress polynomial
 * 
 * @param p     Output polynomial
 * @param buf   Compressed data
 * @param d     Bits per coefficient
 */
void poly_decompress(poly_t *p, const uint8_t *buf, int d);

/**
 * Encode message as polynomial (1 bit per coefficient)
 * 
 * @param p     Output polynomial
 * @param msg   32-byte message
 */
void poly_frommsg(poly_t *p, const uint8_t msg[MLKEM_SYMBYTES]);

/**
 * Decode polynomial to message
 * 
 * @param msg   32-byte output message
 * @param p     Input polynomial
 */
void poly_tomsg(uint8_t msg[MLKEM_SYMBYTES], const poly_t *p);

/* ===========================================================================
 * Polynomial Sampling
 * ===========================================================================
 */

/**
 * Sample polynomial uniformly from seed using SHAKE128
 * 
 * Used to generate matrix A.
 * 
 * @param p         Output polynomial
 * @param seed      32-byte seed
 * @param nonce_i   Row index
 * @param nonce_j   Column index
 */
void poly_uniform(poly_t *p, const uint8_t seed[MLKEM_SYMBYTES],
                  uint8_t nonce_i, uint8_t nonce_j);

/**
 * Sample polynomial from centered binomial distribution
 * 
 * Used to generate secret and error polynomials.
 * 
 * @param p         Output polynomial
 * @param seed      32-byte seed
 * @param nonce     Nonce byte
 * @param eta       CBD parameter (2 or 3)
 */
void poly_cbd(poly_t *p, const uint8_t seed[MLKEM_SYMBYTES],
              uint8_t nonce, int eta);

/**
 * Sample polynomial from CBD eta=2
 */
void poly_cbd2(poly_t *p, const uint8_t *buf);

/**
 * Sample polynomial from CBD eta=3
 */
void poly_cbd3(poly_t *p, const uint8_t *buf);

/* ===========================================================================
 * Polynomial Vector Operations
 * ===========================================================================
 */

/**
 * Initialize polynomial vector to zero
 */
void polyvec_init(polyvec_t *v, int k);

/**
 * Add two polynomial vectors
 */
void polyvec_add(polyvec_t *r, const polyvec_t *a, const polyvec_t *b, int k);

/**
 * Reduce all coefficients in vector
 */
void polyvec_reduce(polyvec_t *v, int k);

/**
 * Convert polynomial vector to NTT domain
 */
void polyvec_ntt(polyvec_t *v, int k);

/**
 * Convert polynomial vector from NTT domain
 */
void polyvec_invntt(polyvec_t *v, int k);

/**
 * Inner product of two polynomial vectors in NTT domain
 * 
 * @param r     Output polynomial (NTT domain)
 * @param a     First vector (NTT domain)
 * @param b     Second vector (NTT domain)
 * @param k     Vector dimension
 */
void polyvec_basemul_acc_montgomery(poly_t *r, const polyvec_t *a,
                                     const polyvec_t *b, int k);

/**
 * Encode polynomial vector to bytes
 */
void polyvec_tobytes(uint8_t *buf, const polyvec_t *v, int k);

/**
 * Decode polynomial vector from bytes
 */
void polyvec_frombytes(polyvec_t *v, const uint8_t *buf, int k);

/**
 * Compress polynomial vector
 */
void polyvec_compress(uint8_t *buf, const polyvec_t *v, int k, int d);

/**
 * Decompress polynomial vector
 */
void polyvec_decompress(polyvec_t *v, const uint8_t *buf, int k, int d);

/* ===========================================================================
 * IND-CPA PKE (Internal)
 * ===========================================================================
 */

/**
 * IND-CPA key generation
 * 
 * @param pk        Output public key
 * @param sk        Output secret key
 * @param coins     32-byte randomness
 * @param k         ML-KEM parameter (2, 3, or 4)
 * @param eta1      CBD parameter for secret
 */
void mlkem_indcpa_keygen(uint8_t *pk, uint8_t *sk,
                         const uint8_t coins[MLKEM_SYMBYTES],
                         int k, int eta1);

/**
 * IND-CPA encryption
 * 
 * @param ct        Output ciphertext
 * @param msg       32-byte message to encrypt
 * @param pk        Public key
 * @param coins     32-byte randomness
 * @param k         ML-KEM parameter
 * @param eta1      CBD parameter for secret
 * @param eta2      CBD parameter for error
 * @param du        Compression parameter for u
 * @param dv        Compression parameter for v
 */
void mlkem_indcpa_enc(uint8_t *ct, const uint8_t msg[MLKEM_SYMBYTES],
                      const uint8_t *pk, const uint8_t coins[MLKEM_SYMBYTES],
                      int k, int eta1, int eta2, int du, int dv);

/**
 * IND-CPA decryption
 * 
 * @param msg       Output 32-byte message
 * @param ct        Ciphertext
 * @param sk        Secret key
 * @param k         ML-KEM parameter
 * @param du        Compression parameter for u
 * @param dv        Compression parameter for v
 */
void mlkem_indcpa_dec(uint8_t msg[MLKEM_SYMBYTES],
                      const uint8_t *ct, const uint8_t *sk,
                      int k, int du, int dv);

/* ===========================================================================
 * Matrix Operations
 * ===========================================================================
 */

/**
 * Generate matrix A from seed
 * 
 * @param mat       Output k x k matrix (each element is a polynomial)
 * @param seed      32-byte seed
 * @param k         Dimension
 * @param transposed  If true, generate A^T instead of A
 */
void mlkem_gen_matrix(polyvec_t *mat, const uint8_t seed[MLKEM_SYMBYTES],
                      int k, bool transposed);

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Verify two byte arrays are equal (constant time)
 * 
 * @param a     First array
 * @param b     Second array
 * @param len   Length to compare
 * @return      0 if equal, non-zero otherwise
 */
int mlkem_verify(const uint8_t *a, const uint8_t *b, size_t len);

/**
 * Copy bytes conditionally (constant time)
 * 
 * @param r     Output buffer
 * @param x     Source buffer
 * @param len   Length to copy
 * @param b     Condition: if non-zero, copy x to r; if 0, r unchanged
 */
void mlkem_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);

/* ===========================================================================
 * Internal KEM Functions (defined in mlkem.c)
 * ===========================================================================
 */

/**
 * Internal key pair generation
 */
int mlkem_keypair_internal(uint8_t *pk, uint8_t *sk,
                           int k, int eta1, int du, int dv,
                           const uint8_t *random_coins);

/**
 * Internal encapsulation
 */
int mlkem_encaps_internal(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                          int k, int eta1, int eta2, int du, int dv,
                          const uint8_t *random_m);

/**
 * Internal decapsulation
 */
int mlkem_decaps_internal(uint8_t *ss, const uint8_t *ct, const uint8_t *sk,
                          int k, int eta1, int eta2, int du, int dv);

/**
 * Field multiplication modulo q
 */
int16_t mlkem_fqmul(int16_t a, int16_t b);

#endif /* QUANTAVIRT_PQC_MLKEM_INTERNAL_H */
