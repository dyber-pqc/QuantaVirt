/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM Number Theoretic Transform
 * File: pqc/algorithms/mlkem/ntt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Number Theoretic Transform (NTT) for ML-KEM polynomial multiplication.
 *
 * The NTT transforms a polynomial of degree < 256 over Z_q into
 * 128 evaluations of quadratic polynomials. This allows efficient
 * multiplication: O(n log n) instead of O(n^2).
 *
 * Key points:
 * - q = 3329 is prime with 3329 = 256 * 13 + 1, so 256 | (q-1)
 * - zeta = 17 is a primitive 256th root of unity in Z_q
 * - We use the "negacyclic" NTT variant for Z_q[X]/(X^256 + 1)
 * - Cooley-Tukey butterfly for forward NTT
 * - Gentleman-Sande butterfly for inverse NTT
 *
 * Montgomery domain:
 * - All zeta values are precomputed in Montgomery form
 * - NTT output is in Montgomery domain
 * - Inverse NTT converts back to standard representation
 *
 * Reference: FIPS 203 Section 4.6 (NTT)
 * ===========================================================================
 */

#include "mlkem.h"

/* ===========================================================================
 * Precomputed Zeta Tables
 * ===========================================================================
 *
 * These tables contain powers of zeta = 17 (primitive 256th root of unity)
 * precomputed in Montgomery form.
 *
 * For the forward NTT, we need zeta^{br(i)} for i = 0..127
 * where br(i) is the 7-bit bit-reversal of i.
 *
 * For the inverse NTT, we need zeta^{-br(i)} = zeta^{256 - br(i)}.
 *
 * All values are multiplied by R = 2^16 mod q for Montgomery arithmetic.
 */

/*
 * Forward NTT zetas: zeta^{br(i)} * R mod q
 * 
 * Computed as: zetas[i] = (17^{br(i)} * 2^16) mod 3329
 * where br(i) is the 7-bit bit-reversal of i
 */
const int16_t mlkem_zetas[128] = {
    2285, 2571, 2970, 1812, 1493, 1422,  287,  202,
    3158,  622, 1577,  182,  962, 2127, 1855, 1468,
     573, 2004,  264,  383, 2500, 1458, 1727, 3199,
    2648, 1017,  732,  608, 1787,  411, 3124, 1758,
    1223,  652, 2777, 1015, 2036, 1491, 3047, 1785,
     516, 3321, 3009, 2663, 1711, 2167,  126, 1469,
    2476, 3239, 3058,  830,  107, 1908, 3082, 2378,
    2931,  961, 1821, 2604,  448, 2264,  677, 2054,
    2226,  430,  555,  843, 2078,  871, 1550,  105,
     422,  587,  177, 3094, 3038, 2869, 1574, 1653,
    3083,  778, 1159, 3182, 2552, 1483, 2727, 1119,
    1739,  644, 2457,  349,  418,  329, 3173, 3254,
     817, 1097,  603,  610, 1322, 2044, 1864,  384,
    2114, 3193, 1218, 1994, 2455,  220, 2142, 1670,
    2144, 1799, 2051,  794, 1819, 2475, 2459,  478,
    3221, 3021,  996,  991,  958, 1869, 1522, 1628
};

/*
 * Inverse NTT zetas: zeta^{-(br(i)+1)} * R mod q
 * 
 * The inverse NTT uses negative powers of zeta, arranged for
 * the Gentleman-Sande butterfly structure.
 */
const int16_t mlkem_zetas_inv[128] = {
    1701, 1807, 1460, 2371, 2338, 2333,  308,  108,
    2851,  870,  854,  308, 2066, 1879, 1799,  909,
    3002,  904, 1808, 1253,  843,  780, 3214,  526,
    3169, 2573, 1572, 2493, 1874,  721, 2651, 2016,
     848, 1089,  677, 2726,  366, 1483,  174, 2462,
    2141, 2231, 2626, 2148, 2089, 3137,  137, 1954,
    1526, 1285,  562,  724,  427, 1116, 2904,  326,
    1859, 1685, 1852, 1507,  101, 1685, 2456, 1600,
    2404,  633, 1173, 2776, 1169,  196, 2319,  824,
    1973,  398,  194,  246,  565, 2569, 1618, 1780,
    1166, 1927, 2096, 1956,  869, 1008, 3091, 2665,
    1855, 3212, 1480, 1124,  609, 1663, 1996, 1157,
    2053,  470,  839, 2195, 2395, 2714, 2576, 2391,
    1932, 2587, 1761,  529, 2272,  929,  591, 3185,
     704, 1804, 2152, 1288,  188,  747, 2113, 2441,
    2586, 2303, 2857, 2073, 1090, 2291, 2106,  860
};

/* ===========================================================================
 * Forward NTT (Cooley-Tukey)
 * ===========================================================================
 *
 * Transforms polynomial from coefficient representation to NTT domain.
 *
 * The NTT computes:
 *   f_hat[i] = sum_{j=0}^{n-1} f[j] * zeta^{(2*br(i)+1)*j}
 *
 * where br(i) is the bit-reversal of i.
 *
 * We use the Cooley-Tukey butterfly:
 *   a' = a + zeta * b
 *   b' = a - zeta * b
 *
 * After the NTT:
 * - Coefficients are in bit-reversed order
 * - Values are in Montgomery domain
 */

void mlkem_ntt(poly_t *p)
{
    unsigned int len, start, j, k;
    int16_t zeta, t;
    
    k = 1;  /* Index into zetas table */
    
    /*
     * Process stages from len=128 down to len=2
     * Each stage halves len and doubles the number of sub-arrays
     */
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < MLKEM_N; start = j + len) {
            zeta = mlkem_zetas[k++];
            
            for (j = start; j < start + len; j++) {
                /*
                 * Cooley-Tukey butterfly:
                 * t = zeta * p[j + len]  (in Montgomery domain)
                 * p[j + len] = p[j] - t
                 * p[j] = p[j] + t
                 */
                t = mlkem_fqmul(zeta, p->coeffs[j + len]);
                p->coeffs[j + len] = p->coeffs[j] - t;
                p->coeffs[j] = p->coeffs[j] + t;
            }
        }
    }
}

/* ===========================================================================
 * Inverse NTT (Gentleman-Sande)
 * ===========================================================================
 *
 * Transforms from NTT domain back to coefficient representation.
 *
 * The inverse NTT computes:
 *   f[i] = (1/n) * sum_{j=0}^{n-1} f_hat[j] * zeta^{-(2*br(j)+1)*i}
 *
 * We use the Gentleman-Sande butterfly:
 *   a' = a + b
 *   b' = (a - b) * zeta^{-1}
 *
 * The 1/n normalization is folded into the final zeta^{-1} values.
 *
 * After the inverse NTT:
 * - Coefficients are in normal order
 * - Values are in standard (non-Montgomery) representation
 */

void mlkem_invntt(poly_t *p)
{
    unsigned int start, len, j, k;
    int16_t zeta, t;
    
    /*
     * 1/128 mod q = 3303 (since n=256, we normalize by 128 in the NTT structure)
     * Actually, the normalization constant 128^{-1} mod q = 3303 is folded into
     * the zetas_inv values and applied at the end via Barrett reduction.
     */
    const int16_t f = 1441;  /* 128^{-1} * R mod q = (256/2)^{-1} * 2^16 mod q */
    
    k = 127;  /* Start from end of forward zetas table */

    /*
     * Process stages from len=2 up to len=128
     * Each stage doubles len and halves the number of sub-arrays.
     *
     * Uses the FORWARD zetas table (same as FIPS 203 reference).
     * The sign flip (b-a vs a-b) handles the inverse direction.
     */
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < MLKEM_N; start = j + len) {
            zeta = mlkem_zetas[k--];

            for (j = start; j < start + len; j++) {
                /*
                 * Gentleman-Sande butterfly (FIPS 203 reference form):
                 * t = p[j]
                 * p[j] = barrett_reduce(t + p[j + len])
                 * p[j + len] = fqmul(zeta, p[j + len] - t)
                 */
                t = p->coeffs[j];
                p->coeffs[j] = mlkem_barrett_reduce(t + p->coeffs[j + len]);
                p->coeffs[j + len] = p->coeffs[j + len] - t;
                p->coeffs[j + len] = mlkem_fqmul(zeta, p->coeffs[j + len]);
            }
        }
    }
    
    /*
     * Final normalization by 128^{-1}
     * This converts from Montgomery domain back to standard representation
     */
    for (j = 0; j < MLKEM_N; j++) {
        p->coeffs[j] = mlkem_fqmul(f, p->coeffs[j]);
    }
}

/* ===========================================================================
 * Base Case Multiplication
 * ===========================================================================
 *
 * After the NTT, we have 128 pairs of coefficients representing
 * 128 degree-1 polynomials over Z_q[X]/(X^2 - zeta^{2*i+1}).
 *
 * To multiply two polynomials, we multiply these 128 pairs:
 *   (a0 + a1*X) * (b0 + b1*X) mod (X^2 - gamma)
 *   = (a0*b0 + a1*b1*gamma) + (a0*b1 + a1*b0)*X
 *
 * where gamma = zeta^{2*br(i)+1} for the i-th pair.
 */

/**
 * Multiply two degree-1 polynomials modulo X^2 - zeta
 *
 * @param r0    Output: constant term
 * @param r1    Output: linear term coefficient
 * @param a0    First poly constant term
 * @param a1    First poly linear coefficient
 * @param b0    Second poly constant term
 * @param b1    Second poly linear coefficient
 * @param zeta  The value zeta such that X^2 = zeta
 */
void mlkem_basemul(int16_t *r0, int16_t *r1,
                   int16_t a0, int16_t a1,
                   int16_t b0, int16_t b1,
                   int16_t zeta)
{
    /*
     * (a0 + a1*X) * (b0 + b1*X) mod (X^2 - zeta)
     * = a0*b0 + a0*b1*X + a1*b0*X + a1*b1*X^2
     * = a0*b0 + a1*b1*zeta + (a0*b1 + a1*b0)*X
     * 
     * Since we're in Montgomery domain, all multiplications use fqmul.
     */
    *r0 = mlkem_fqmul(a0, b0);
    *r0 += mlkem_fqmul(mlkem_fqmul(a1, b1), zeta);
    
    *r1 = mlkem_fqmul(a0, b1);
    *r1 += mlkem_fqmul(a1, b0);
}

/* ===========================================================================
 * Polynomial Multiplication in NTT Domain
 * ===========================================================================
 *
 * Multiplies two polynomials that are already in NTT representation.
 * The result is also in NTT representation.
 */

/**
 * Multiply two polynomials in NTT domain
 *
 * @param r     Output polynomial (NTT domain)
 * @param a     First polynomial (NTT domain)
 * @param b     Second polynomial (NTT domain)
 */
void poly_basemul_montgomery(poly_t *r, const poly_t *a, const poly_t *b)
{
    unsigned int i;
    
    /*
     * Multiply 128 pairs of coefficients using base multiplication.
     * Each pair (a[2i], a[2i+1]) represents a degree-1 polynomial
     * evaluated at zeta^{2*br(i)+1}.
     */
    for (i = 0; i < MLKEM_N / 4; i++) {
        /* First pair of quadratics */
        mlkem_basemul(&r->coeffs[4*i + 0], &r->coeffs[4*i + 1],
                      a->coeffs[4*i + 0], a->coeffs[4*i + 1],
                      b->coeffs[4*i + 0], b->coeffs[4*i + 1],
                      mlkem_zetas[64 + i]);
        
        /* Second pair of quadratics */
        mlkem_basemul(&r->coeffs[4*i + 2], &r->coeffs[4*i + 3],
                      a->coeffs[4*i + 2], a->coeffs[4*i + 3],
                      b->coeffs[4*i + 2], b->coeffs[4*i + 3],
                      -mlkem_zetas[64 + i]);
    }
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Convert polynomial to NTT domain (wrapper)
 */
void poly_ntt(poly_t *p)
{
    mlkem_ntt(p);
}

/**
 * Convert polynomial from NTT domain (wrapper)
 */
void poly_invntt(poly_t *p)
{
    mlkem_invntt(p);
}

/**
 * Convert polynomial to Montgomery domain
 *
 * Multiplies all coefficients by R = 2^16 mod q.
 */
void poly_tomont(poly_t *p)
{
    unsigned int i;
    const int16_t f = (1ULL << 32) % MLKEM_Q;  /* 2^32 mod q for double Montgomery */
    
    for (i = 0; i < MLKEM_N; i++) {
        p->coeffs[i] = mlkem_montgomery_reduce((int32_t)p->coeffs[i] * f);
    }
}

/**
 * Reduce all coefficients to [0, q)
 */
void poly_reduce(poly_t *p)
{
    unsigned int i;
    
    for (i = 0; i < MLKEM_N; i++) {
        p->coeffs[i] = mlkem_barrett_reduce(p->coeffs[i]);
    }
}

/* ===========================================================================
 * Polynomial Vector NTT Operations
 * ===========================================================================
 */

/**
 * Apply NTT to all polynomials in a vector
 *
 * @param v     Polynomial vector
 * @param k     Vector dimension
 */
void polyvec_ntt(polyvec_t *v, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_ntt(&v->vec[i]);
    }
}

/**
 * Apply inverse NTT to all polynomials in a vector
 *
 * @param v     Polynomial vector
 * @param k     Vector dimension
 */
void polyvec_invntt(polyvec_t *v, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_invntt(&v->vec[i]);
    }
}

/**
 * Reduce all coefficients in a polynomial vector
 *
 * @param v     Polynomial vector
 * @param k     Vector dimension
 */
void polyvec_reduce(polyvec_t *v, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_reduce(&v->vec[i]);
    }
}

/**
 * Compute inner product of two polynomial vectors in NTT domain
 *
 * Result: r = sum_{i=0}^{k-1} a[i] * b[i]
 *
 * @param r     Output polynomial (NTT domain)
 * @param a     First vector (NTT domain)
 * @param b     Second vector (NTT domain)
 * @param k     Vector dimension
 */
void polyvec_basemul_acc_montgomery(poly_t *r, const polyvec_t *a,
                                     const polyvec_t *b, int k)
{
    int i;
    poly_t t;
    
    /* Initialize result to first product */
    poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
    
    /* Accumulate remaining products */
    for (i = 1; i < k; i++) {
        poly_basemul_montgomery(&t, &a->vec[i], &b->vec[i]);
        poly_add(r, r, &t);
    }
    
    /* Reduce result */
    poly_reduce(r);
}
