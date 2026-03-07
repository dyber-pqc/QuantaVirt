/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA Core Implementation
 * File: pqc/algorithms/mldsa/mldsa.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Module-Lattice-based Digital Signature Algorithm (ML-DSA) implementation.
 * 
 * ML-DSA (formerly CRYSTALS-Dilithium) is a NIST FIPS 204 standardized
 * post-quantum digital signature scheme based on the hardness of
 * the Module Learning With Errors (MLWE) and Module Short Integer
 * Solution (MSIS) problems.
 *
 * This file contains:
 * - NTT and polynomial arithmetic over Z_q where q = 8380417
 * - Montgomery arithmetic
 * - Polynomial sampling and operations
 *
 * Reference: FIPS 204 (Module-Lattice-Based Digital Signature Standard)
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* ===========================================================================
 * NTT Zeta Tables
 * ===========================================================================
 * Precomputed powers of the primitive 512th root of unity for NTT.
 * zeta = 1753 satisfies zeta^256 = -1 (mod q)
 * Values stored in Montgomery domain (multiplied by 2^32 mod q)
 */

const int32_t mldsa_zetas[MLDSA_N] = {
         0,    25847, -2608894,  -518909,   237124,  -777960,  -876248,   466468,
   1826347,  2353451,  -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
   2725464,  1024112, -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
  -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,  4010497,   280005,
   2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
  -3861115, -3043716,  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
  -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
    811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
  -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
  -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
   3412210,  -983419,  2147896,  2715295, -2967645, -3693493,  -411027, -2477047,
   -671102, -1228525,   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
  -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
  -3724342,    -8578,  1653064, -3249728,  2389356,  -210977,   759969, -1316856,
    189548, -3553272,  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
   1285669, -1584928,  -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
   2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
    266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
    900702,  1859098,   909542,   819034,   495491, -1613174,   -43260,  -522500,
   -655327, -3122442,  2031748,  3207046, -3556995,  -525098,  -768622, -3595838,
    342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
   2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
  -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
  -1333058,  1237275, -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
  -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
   -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
  -2013608,  2432395,  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
  -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
  -3038916,  3523897,  3866901,   269760,  2213111,  -975884,  1717735,   472078,
   -426683,  1723600, -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
  -2939036, -2235985,  -420899, -2286327,   183443,  -976891,  1612842, -3545687,
   -554416,  3919660,   -48306, -1362209,  3937738,  1400424,  -846154,  1976782
};

/* ===========================================================================
 * Montgomery Arithmetic
 * ===========================================================================
 */

/**
 * Montgomery reduction
 * Given 64-bit a, compute a * R^{-1} mod q where R = 2^32
 * 
 * @param a     Input value (can be negative)
 * @return      Result in (-q, q)
 */
int32_t mldsa_montgomery_reduce(int64_t a)
{
    int32_t t;
    
    t = (int32_t)a * MLDSA_QINV;
    t = (a - (int64_t)t * MLDSA_Q) >> 32;
    
    return t;
}

/**
 * Reduce coefficient mod q to range [0, q-1]
 */
int32_t mldsa_reduce32(int32_t a)
{
    int32_t t;
    
    t = (a + (1 << 22)) >> 23;
    t = a - t * MLDSA_Q;
    
    return t;
}

/**
 * Add q if coefficient is negative
 */
int32_t mldsa_caddq(int32_t a)
{
    a += (a >> 31) & MLDSA_Q;
    return a;
}

/**
 * Freeze coefficient to [0, q-1]
 */
int32_t mldsa_freeze(int32_t a)
{
    a = mldsa_reduce32(a);
    a = mldsa_caddq(a);
    return a;
}

/* ===========================================================================
 * NTT Operations
 * ===========================================================================
 */

/**
 * Forward Number Theoretic Transform (NTT)
 * In-place transform using Cooley-Tukey butterfly
 * 
 * @param a     Polynomial to transform (modified in place)
 */
void mldsa_ntt(mldsa_poly_t *a)
{
    unsigned int len, start, j, k;
    int32_t zeta, t;
    
    k = 0;
    for (len = 128; len > 0; len >>= 1) {
        for (start = 0; start < MLDSA_N; start = j + len) {
            zeta = mldsa_zetas[++k];
            for (j = start; j < start + len; j++) {
                t = mldsa_montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
                a->coeffs[j + len] = a->coeffs[j] - t;
                a->coeffs[j] = a->coeffs[j] + t;
            }
        }
    }
}

/**
 * Inverse NTT
 * In-place transform using Gentleman-Sande butterfly
 * 
 * @param a     Polynomial in NTT domain (modified in place)
 */
void mldsa_invntt(mldsa_poly_t *a)
{
    unsigned int start, len, j, k;
    int32_t t, zeta;
    const int32_t f = 41978;  /* mont^2 / 256 */
    
    k = 256;
    for (len = 1; len < MLDSA_N; len <<= 1) {
        for (start = 0; start < MLDSA_N; start = j + len) {
            zeta = -mldsa_zetas[--k];
            for (j = start; j < start + len; j++) {
                t = a->coeffs[j];
                a->coeffs[j] = t + a->coeffs[j + len];
                a->coeffs[j + len] = t - a->coeffs[j + len];
                a->coeffs[j + len] = mldsa_montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
            }
        }
    }
    
    /* Multiply by f = mont^2/256 to complete inverse NTT */
    for (j = 0; j < MLDSA_N; j++) {
        a->coeffs[j] = mldsa_montgomery_reduce((int64_t)f * a->coeffs[j]);
    }
}

/**
 * Pointwise multiplication in NTT domain with Montgomery reduction
 */
void mldsa_poly_pointwise_montgomery(mldsa_poly_t *c, 
                                     const mldsa_poly_t *a,
                                     const mldsa_poly_t *b)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = mldsa_montgomery_reduce((int64_t)a->coeffs[i] * b->coeffs[i]);
    }
}

/* ===========================================================================
 * Polynomial Operations
 * ===========================================================================
 */

/**
 * Initialize polynomial to zero
 */
void mldsa_poly_init(mldsa_poly_t *a)
{
    for (int i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] = 0;
    }
}

/**
 * Polynomial addition: c = a + b
 */
void mldsa_poly_add(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
    }
}

/**
 * Polynomial subtraction: c = a - b
 */
void mldsa_poly_sub(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
    }
}

/**
 * Polynomial shift left by D bits (multiply by 2^D)
 */
void mldsa_poly_shiftl(mldsa_poly_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] <<= MLDSA_D;
    }
}

/**
 * Reduce all coefficients mod q
 */
void mldsa_poly_reduce(mldsa_poly_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] = mldsa_reduce32(a->coeffs[i]);
    }
}

/**
 * Add q to all negative coefficients
 */
void mldsa_poly_caddq(mldsa_poly_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] = mldsa_caddq(a->coeffs[i]);
    }
}

/* ===========================================================================
 * Decomposition Functions
 * ===========================================================================
 * These functions split coefficients for signature compression
 */

/**
 * Decompose coefficient into high and low parts
 * For a, compute high and low such that a = high * alpha + low
 * where alpha = 2*gamma2
 * 
 * @param a         Input coefficient in [0, q-1]
 * @param a0        Output low bits
 * @param gamma2    Decomposition parameter
 * @return          High bits
 */
int32_t mldsa_decompose(int32_t *a0, int32_t a, int32_t gamma2)
{
    int32_t a1;
    
    a1 = (a + 127) >> 7;
    
    if (gamma2 == (MLDSA_Q - 1) / 32) {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
    }
    
    *a0 = a - a1 * 2 * gamma2;
    *a0 -= (((MLDSA_Q - 1) / 2 - *a0) >> 31) & MLDSA_Q;
    
    return a1;
}

/**
 * Compute hint bit
 * Returns 1 if adding z to r would change the high bits of r
 */
unsigned int mldsa_make_hint(int32_t a0, int32_t a1, int32_t gamma2)
{
    if (a0 > gamma2 || a0 < -gamma2 || 
        (a0 == -gamma2 && a1 != 0)) {
        return 1;
    }
    return 0;
}

/**
 * Use hint to recover high bits
 */
int32_t mldsa_use_hint(int32_t a, unsigned int hint, int32_t gamma2)
{
    int32_t a0, a1;
    
    a1 = mldsa_decompose(&a0, a, gamma2);
    
    if (hint == 0) {
        return a1;
    }
    
    if (gamma2 == (MLDSA_Q - 1) / 32) {
        if (a0 > 0) {
            return (a1 + 1) & 15;
        } else {
            return (a1 - 1) & 15;
        }
    } else {
        if (a0 > 0) {
            return (a1 == 43) ? 0 : a1 + 1;
        } else {
            return (a1 == 0) ? 43 : a1 - 1;
        }
    }
}

/**
 * Power2Round: decompose into 2^d parts
 * a = a1 * 2^d + a0 where -2^{d-1} < a0 <= 2^{d-1}
 */
int32_t mldsa_power2round(int32_t *a0, int32_t a)
{
    int32_t a1;
    
    a1 = (a + (1 << (MLDSA_D - 1)) - 1) >> MLDSA_D;
    *a0 = a - (a1 << MLDSA_D);
    
    return a1;
}

/* ===========================================================================
 * Polynomial Decomposition
 * ===========================================================================
 */

/**
 * Decompose polynomial
 */
void mldsa_poly_decompose(mldsa_poly_t *a1, mldsa_poly_t *a0, 
                          const mldsa_poly_t *a, int32_t gamma2)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        a1->coeffs[i] = mldsa_decompose(&a0->coeffs[i], a->coeffs[i], gamma2);
    }
}

/**
 * Power2Round for polynomial
 */
void mldsa_poly_power2round(mldsa_poly_t *a1, mldsa_poly_t *a0, 
                            const mldsa_poly_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        a1->coeffs[i] = mldsa_power2round(&a0->coeffs[i], a->coeffs[i]);
    }
}

/**
 * Make hint polynomial
 */
unsigned int mldsa_poly_make_hint(mldsa_poly_t *h,
                                  const mldsa_poly_t *a0,
                                  const mldsa_poly_t *a1,
                                  int32_t gamma2)
{
    unsigned int i, s = 0;
    
    for (i = 0; i < MLDSA_N; i++) {
        h->coeffs[i] = mldsa_make_hint(a0->coeffs[i], a1->coeffs[i], gamma2);
        s += h->coeffs[i];
    }
    
    return s;
}

/**
 * Use hint polynomial
 */
void mldsa_poly_use_hint(mldsa_poly_t *b, const mldsa_poly_t *a,
                         const mldsa_poly_t *h, int32_t gamma2)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N; i++) {
        b->coeffs[i] = mldsa_use_hint(a->coeffs[i], h->coeffs[i], gamma2);
    }
}

/* ===========================================================================
 * Norm Checking
 * ===========================================================================
 */

/**
 * Check if polynomial coefficients are within bound B
 * Returns 1 if any coefficient >= B, 0 otherwise
 */
int mldsa_poly_chknorm(const mldsa_poly_t *a, int32_t B)
{
    unsigned int i;
    int32_t t;
    
    if (B > (MLDSA_Q - 1) / 8) {
        return 1;
    }
    
    for (i = 0; i < MLDSA_N; i++) {
        /* Reduce to centered representation */
        t = a->coeffs[i] >> 31;
        t = a->coeffs[i] - (t & 2 * a->coeffs[i]);
        
        if (t >= B) {
            return 1;
        }
    }
    
    return 0;
}

/* ===========================================================================
 * Sampling Functions
 * ===========================================================================
 */

/**
 * Sample polynomial uniformly from seed using SHAKE128
 * Rejection sampling to get coefficients in [0, q-1]
 */
void mldsa_poly_uniform(mldsa_poly_t *a, const uint8_t seed[MLDSA_SEEDBYTES],
                        uint16_t nonce)
{
    unsigned int ctr, off;
    unsigned int buflen = 840;  /* SHAKE128 rate * 5 + slack */
    uint8_t buf[840];
    shake128_context_t state;
    uint8_t inbuf[MLDSA_SEEDBYTES + 2];
    
    /* Absorb seed || nonce */
    memcpy(inbuf, seed, MLDSA_SEEDBYTES);
    inbuf[MLDSA_SEEDBYTES] = nonce & 0xFF;
    inbuf[MLDSA_SEEDBYTES + 1] = nonce >> 8;
    
    shake128_init(&state);
    shake128_absorb(&state, inbuf, MLDSA_SEEDBYTES + 2);
    shake128_finalize(&state);
    shake128_squeeze(&state, buf, buflen);
    
    ctr = 0;
    off = 0;
    while (ctr < MLDSA_N) {
        if (off + 3 > buflen) {
            shake128_squeeze(&state, buf, buflen);
            off = 0;
        }
        
        /* Sample 3 bytes -> potential coefficient */
        uint32_t t = buf[off] | ((uint32_t)buf[off + 1] << 8) | 
                     ((uint32_t)buf[off + 2] << 16);
        t &= 0x7FFFFF;  /* Mask to 23 bits */
        off += 3;
        
        if (t < MLDSA_Q) {
            a->coeffs[ctr++] = t;
        }
    }
}

/**
 * Sample polynomial with coefficients in [-eta, eta]
 * Uses SHAKE256 for expansion
 */
void mldsa_poly_uniform_eta(mldsa_poly_t *a, const uint8_t seed[MLDSA_CRHBYTES],
                            uint16_t nonce, int eta)
{
    unsigned int ctr, off;
    unsigned int buflen = 227;
    uint8_t buf[227];
    shake256_context_t state;
    uint8_t inbuf[MLDSA_CRHBYTES + 2];
    
    memcpy(inbuf, seed, MLDSA_CRHBYTES);
    inbuf[MLDSA_CRHBYTES] = nonce & 0xFF;
    inbuf[MLDSA_CRHBYTES + 1] = nonce >> 8;
    
    shake256_init(&state);
    shake256_absorb(&state, inbuf, MLDSA_CRHBYTES + 2);
    shake256_finalize(&state);
    shake256_squeeze(&state, buf, buflen);
    
    ctr = 0;
    off = 0;
    
    if (eta == 2) {
        while (ctr < MLDSA_N) {
            if (off >= buflen) {
                shake256_squeeze(&state, buf, buflen);
                off = 0;
            }
            
            uint8_t t0 = buf[off] & 0x0F;
            uint8_t t1 = buf[off] >> 4;
            off++;
            
            if (t0 < 15 && ctr < MLDSA_N) {
                t0 = t0 - (205 * t0 >> 10) * 5;
                a->coeffs[ctr++] = 2 - t0;
            }
            if (t1 < 15 && ctr < MLDSA_N) {
                t1 = t1 - (205 * t1 >> 10) * 5;
                a->coeffs[ctr++] = 2 - t1;
            }
        }
    } else {  /* eta == 4 */
        while (ctr < MLDSA_N) {
            if (off >= buflen) {
                shake256_squeeze(&state, buf, buflen);
                off = 0;
            }
            
            uint8_t t0 = buf[off] & 0x0F;
            uint8_t t1 = buf[off] >> 4;
            off++;
            
            if (t0 < 9 && ctr < MLDSA_N) {
                a->coeffs[ctr++] = 4 - t0;
            }
            if (t1 < 9 && ctr < MLDSA_N) {
                a->coeffs[ctr++] = 4 - t1;
            }
        }
    }
}

/**
 * Sample polynomial with coefficients in [-(gamma1-1), gamma1]
 * For the y vector in signing
 */
void mldsa_poly_uniform_gamma1(mldsa_poly_t *a, const uint8_t seed[MLDSA_CRHBYTES],
                               uint16_t nonce, int32_t gamma1)
{
    uint8_t buf[640];
    shake256_context_t state;
    uint8_t inbuf[MLDSA_CRHBYTES + 2];
    
    memcpy(inbuf, seed, MLDSA_CRHBYTES);
    inbuf[MLDSA_CRHBYTES] = nonce & 0xFF;
    inbuf[MLDSA_CRHBYTES + 1] = nonce >> 8;
    
    shake256_init(&state);
    shake256_absorb(&state, inbuf, MLDSA_CRHBYTES + 2);
    shake256_finalize(&state);
    
    if (gamma1 == (1 << 17)) {
        /* gamma1 = 2^17, use 18 bits per coefficient */
        shake256_squeeze(&state, buf, 576);
        for (unsigned int i = 0; i < MLDSA_N / 4; i++) {
            a->coeffs[4*i + 0]  = buf[9*i + 0];
            a->coeffs[4*i + 0] |= (uint32_t)buf[9*i + 1] << 8;
            a->coeffs[4*i + 0] |= (uint32_t)buf[9*i + 2] << 16;
            a->coeffs[4*i + 0] &= 0x3FFFF;
            
            a->coeffs[4*i + 1]  = buf[9*i + 2] >> 2;
            a->coeffs[4*i + 1] |= (uint32_t)buf[9*i + 3] << 6;
            a->coeffs[4*i + 1] |= (uint32_t)buf[9*i + 4] << 14;
            a->coeffs[4*i + 1] &= 0x3FFFF;
            
            a->coeffs[4*i + 2]  = buf[9*i + 4] >> 4;
            a->coeffs[4*i + 2] |= (uint32_t)buf[9*i + 5] << 4;
            a->coeffs[4*i + 2] |= (uint32_t)buf[9*i + 6] << 12;
            a->coeffs[4*i + 2] &= 0x3FFFF;
            
            a->coeffs[4*i + 3]  = buf[9*i + 6] >> 6;
            a->coeffs[4*i + 3] |= (uint32_t)buf[9*i + 7] << 2;
            a->coeffs[4*i + 3] |= (uint32_t)buf[9*i + 8] << 10;
            a->coeffs[4*i + 3] &= 0x3FFFF;
            
            a->coeffs[4*i + 0] = gamma1 - a->coeffs[4*i + 0];
            a->coeffs[4*i + 1] = gamma1 - a->coeffs[4*i + 1];
            a->coeffs[4*i + 2] = gamma1 - a->coeffs[4*i + 2];
            a->coeffs[4*i + 3] = gamma1 - a->coeffs[4*i + 3];
        }
    } else {
        /* gamma1 = 2^19, use 20 bits per coefficient */
        shake256_squeeze(&state, buf, 640);
        for (unsigned int i = 0; i < MLDSA_N / 4; i++) {
            a->coeffs[4*i + 0]  = buf[5*i + 0];
            a->coeffs[4*i + 0] |= (uint32_t)buf[5*i + 1] << 8;
            a->coeffs[4*i + 0] |= (uint32_t)buf[5*i + 2] << 16;
            a->coeffs[4*i + 0] &= 0xFFFFF;
            
            a->coeffs[4*i + 1]  = buf[5*i + 2] >> 4;
            a->coeffs[4*i + 1] |= (uint32_t)buf[5*i + 3] << 4;
            a->coeffs[4*i + 1] |= (uint32_t)buf[5*i + 4] << 12;
            a->coeffs[4*i + 1] &= 0xFFFFF;
            
            a->coeffs[4*i + 0] = gamma1 - a->coeffs[4*i + 0];
            a->coeffs[4*i + 1] = gamma1 - a->coeffs[4*i + 1];
        }
        shake256_squeeze(&state, buf, 640);
        for (unsigned int i = 0; i < MLDSA_N / 4; i++) {
            a->coeffs[4*i + 2]  = buf[5*i + 0];
            a->coeffs[4*i + 2] |= (uint32_t)buf[5*i + 1] << 8;
            a->coeffs[4*i + 2] |= (uint32_t)buf[5*i + 2] << 16;
            a->coeffs[4*i + 2] &= 0xFFFFF;
            
            a->coeffs[4*i + 3]  = buf[5*i + 2] >> 4;
            a->coeffs[4*i + 3] |= (uint32_t)buf[5*i + 3] << 4;
            a->coeffs[4*i + 3] |= (uint32_t)buf[5*i + 4] << 12;
            a->coeffs[4*i + 3] &= 0xFFFFF;
            
            a->coeffs[4*i + 2] = gamma1 - a->coeffs[4*i + 2];
            a->coeffs[4*i + 3] = gamma1 - a->coeffs[4*i + 3];
        }
    }
}

/**
 * Generate challenge polynomial c with exactly tau ones
 * Used in Fiat-Shamir heuristic
 */
void mldsa_poly_challenge(mldsa_poly_t *c, const uint8_t seed[MLDSA_SEEDBYTES],
                          int tau)
{
    unsigned int i, b, pos;
    uint64_t signs;
    uint8_t buf[136];
    shake256_context_t state;
    
    shake256_init(&state);
    shake256_absorb(&state, seed, MLDSA_SEEDBYTES);
    shake256_finalize(&state);
    shake256_squeeze(&state, buf, 136);
    
    /* First 8 bytes encode the signs */
    signs = 0;
    for (i = 0; i < 8; i++) {
        signs |= (uint64_t)buf[i] << (8 * i);
    }
    pos = 8;
    
    /* Initialize c to zero */
    for (i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = 0;
    }
    
    /* Set tau coefficients to +/- 1 */
    for (i = MLDSA_N - tau; i < MLDSA_N; i++) {
        do {
            if (pos >= 136) {
                shake256_squeeze(&state, buf, 136);
                pos = 0;
            }
            b = buf[pos++];
        } while (b > i);
        
        c->coeffs[i] = c->coeffs[b];
        c->coeffs[b] = 1 - 2 * (signs & 1);
        signs >>= 1;
    }
}

/* ===========================================================================
 * Vector Operations
 * ===========================================================================
 */

/**
 * Initialize vector to zero
 */
void mldsa_polyvecl_init(mldsa_polyvecl_t *v, int l)
{
    for (int i = 0; i < l; i++) {
        mldsa_poly_init(&v->vec[i]);
    }
}

void mldsa_polyveck_init(mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_init(&v->vec[i]);
    }
}

/**
 * Forward NTT for all polynomials in vector
 */
void mldsa_polyvecl_ntt(mldsa_polyvecl_t *v, int l)
{
    for (int i = 0; i < l; i++) {
        mldsa_ntt(&v->vec[i]);
    }
}

void mldsa_polyveck_ntt(mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_ntt(&v->vec[i]);
    }
}

/**
 * Inverse NTT for all polynomials in vector
 */
void mldsa_polyveck_invntt(mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_invntt(&v->vec[i]);
    }
}

/**
 * Pointwise multiply vectors and accumulate (inner product)
 */
void mldsa_polyvecl_pointwise_acc_montgomery(mldsa_poly_t *w,
                                              const mldsa_polyvecl_t *u,
                                              const mldsa_polyvecl_t *v,
                                              int l)
{
    mldsa_poly_t t;
    
    mldsa_poly_pointwise_montgomery(w, &u->vec[0], &v->vec[0]);
    for (int i = 1; i < l; i++) {
        mldsa_poly_pointwise_montgomery(&t, &u->vec[i], &v->vec[i]);
        mldsa_poly_add(w, w, &t);
    }
}

/**
 * Add vectors: w = u + v
 */
void mldsa_polyveck_add(mldsa_polyveck_t *w, const mldsa_polyveck_t *u,
                        const mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_add(&w->vec[i], &u->vec[i], &v->vec[i]);
    }
}

/**
 * Subtract vectors: w = u - v
 */
void mldsa_polyveck_sub(mldsa_polyveck_t *w, const mldsa_polyveck_t *u,
                        const mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_sub(&w->vec[i], &u->vec[i], &v->vec[i]);
    }
}

/**
 * Reduce all coefficients in vector
 */
void mldsa_polyveck_reduce(mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_reduce(&v->vec[i]);
    }
}

/**
 * Add q to negative coefficients
 */
void mldsa_polyveck_caddq(mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_caddq(&v->vec[i]);
    }
}

/**
 * Check norm of all polynomials in vector
 */
int mldsa_polyveck_chknorm(const mldsa_polyveck_t *v, int32_t bound, int k)
{
    for (int i = 0; i < k; i++) {
        if (mldsa_poly_chknorm(&v->vec[i], bound)) {
            return 1;
        }
    }
    return 0;
}

int mldsa_polyvecl_chknorm(const mldsa_polyvecl_t *v, int32_t bound, int l)
{
    for (int i = 0; i < l; i++) {
        if (mldsa_poly_chknorm(&v->vec[i], bound)) {
            return 1;
        }
    }
    return 0;
}

/**
 * Power2Round for vector
 */
void mldsa_polyveck_power2round(mldsa_polyveck_t *v1, mldsa_polyveck_t *v0,
                                const mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_power2round(&v1->vec[i], &v0->vec[i], &v->vec[i]);
    }
}

/**
 * Decompose vector
 */
void mldsa_polyveck_decompose(mldsa_polyveck_t *v1, mldsa_polyveck_t *v0,
                              const mldsa_polyveck_t *v, int32_t gamma2, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_decompose(&v1->vec[i], &v0->vec[i], &v->vec[i], gamma2);
    }
}

/**
 * Make hint vector
 */
unsigned int mldsa_polyveck_make_hint(mldsa_polyveck_t *h,
                                      const mldsa_polyveck_t *v0,
                                      const mldsa_polyveck_t *v1,
                                      int32_t gamma2, int k)
{
    unsigned int s = 0;
    
    for (int i = 0; i < k; i++) {
        s += mldsa_poly_make_hint(&h->vec[i], &v0->vec[i], &v1->vec[i], gamma2);
    }
    
    return s;
}

/**
 * Use hint vector
 */
void mldsa_polyveck_use_hint(mldsa_polyveck_t *w, const mldsa_polyveck_t *u,
                             const mldsa_polyveck_t *h, int32_t gamma2, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_use_hint(&w->vec[i], &u->vec[i], &h->vec[i], gamma2);
    }
}

/**
 * Shift left by D
 */
void mldsa_polyveck_shiftl(mldsa_polyveck_t *v, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_poly_shiftl(&v->vec[i]);
    }
}

/* ===========================================================================
 * Matrix Operations
 * ===========================================================================
 */

/**
 * Expand seed to matrix A (k x l) of polynomials in NTT domain
 */
void mldsa_expand_matrix(mldsa_polyvecl_t mat[MLDSA_K_MAX],
                         const uint8_t rho[MLDSA_SEEDBYTES],
                         int k, int l)
{
    for (int i = 0; i < k; i++) {
        for (int j = 0; j < l; j++) {
            mldsa_poly_uniform(&mat[i].vec[j], rho, (i << 8) + j);
        }
    }
}

/**
 * Matrix-vector multiplication w = A * u (in NTT domain)
 */
void mldsa_polyvec_matrix_pointwise_montgomery(mldsa_polyveck_t *w,
                                               const mldsa_polyvecl_t mat[MLDSA_K_MAX],
                                               const mldsa_polyvecl_t *u,
                                               int k, int l)
{
    for (int i = 0; i < k; i++) {
        mldsa_polyvecl_pointwise_acc_montgomery(&w->vec[i], &mat[i], u, l);
    }
}
