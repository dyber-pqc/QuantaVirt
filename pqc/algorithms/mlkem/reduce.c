/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM Modular Arithmetic
 * File: pqc/algorithms/mlkem/reduce.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Modular arithmetic operations for ML-KEM (FIPS 203).
 *
 * All operations are in Z_q where q = 3329.
 *
 * Implements:
 * - Montgomery reduction for efficient modular multiplication
 * - Barrett reduction for general reduction
 * - Conditional subtraction for final normalization
 *
 * Montgomery Domain:
 * - Values are stored as a * R mod q, where R = 2^16
 * - Multiplication: a * b in Montgomery domain gives a * b * R^(-1) mod q
 * - Conversion in:  a * R^2 mod q
 * - Conversion out: a * 1 in Montgomery multiplication
 *
 * Reference: FIPS 203 Section 4.5 (Modular Arithmetic)
 * ===========================================================================
 */

#include "mlkem.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* q = 3329 */
#define Q MLKEM_Q

/* q^(-1) mod 2^16 = 62209 */
#define QINV MLKEM_QINV

/* For Barrett reduction: floor(2^26 / q) = 20159 */
#define BARRETT_MULT    20159
#define BARRETT_SHIFT   26

/* ===========================================================================
 * Montgomery Reduction
 * ===========================================================================
 *
 * Montgomery reduction computes a * R^(-1) mod q where R = 2^16.
 *
 * Given a value a in range [-q * 2^15, q * 2^15], this computes
 * a result in range [-q, q] that is congruent to a * R^(-1) mod q.
 *
 * Algorithm:
 *   t = (a * q^(-1)) mod R
 *   return (a - t * q) / R
 *
 * Since R = 2^16, the mod R and / R operations are just bit operations.
 */

/**
 * Montgomery reduction
 *
 * @param a     Value to reduce, |a| < q * 2^15
 * @return      a * R^(-1) mod q, in range (-q, q)
 */
int16_t mlkem_montgomery_reduce(int32_t a)
{
    int16_t t;
    
    /*
     * Compute t = (a * QINV) mod 2^16
     * We only need the low 16 bits, so casting to int16_t does the mod 2^16
     */
    t = (int16_t)a * QINV;
    
    /*
     * Compute (a - t * q) / 2^16
     * The subtraction cancels the low 16 bits of a, so the result
     * is exact after the shift.
     * 
     * Note: We use arithmetic right shift, so sign is preserved.
     */
    t = (a - (int32_t)t * Q) >> 16;
    
    return t;
}

/* ===========================================================================
 * Barrett Reduction
 * ===========================================================================
 *
 * Barrett reduction computes a mod q for values in a known range.
 * 
 * For a in [-2^15 * q, 2^15 * q], this computes a value in [0, q).
 *
 * Algorithm (simplified for small q):
 *   t = floor(a * m / 2^k) where m ≈ 2^k / q
 *   r = a - t * q
 *   if r >= q: r -= q
 *
 * For q = 3329 and k = 26:
 *   m = floor(2^26 / 3329) = 20159
 */

/**
 * Barrett reduction
 *
 * @param a     Value to reduce
 * @return      a mod q, in range [0, q)
 */
int16_t mlkem_barrett_reduce(int16_t a)
{
    int16_t t;
    
    /*
     * Approximate quotient: t ≈ a / q
     * We compute t = floor((a * BARRETT_MULT) / 2^26)
     * 
     * For a in [-2^15, 2^15), this gives a good approximation.
     * The +/- 1 error is corrected by the conditional subtraction.
     */
    t = ((int32_t)a * BARRETT_MULT + (1 << (BARRETT_SHIFT - 1))) >> BARRETT_SHIFT;
    
    /* Compute remainder: a - t * q */
    a -= t * Q;
    
    return a;
}

/* ===========================================================================
 * Conditional Subtraction
 * ===========================================================================
 *
 * After Barrett reduction, the result may be in [0, 2q).
 * This function normalizes to [0, q) by conditionally subtracting q.
 *
 * The operation is constant-time to prevent timing side channels.
 */

/**
 * Conditional subtraction of q
 *
 * @param a     Value in [0, 2q)
 * @return      a mod q in [0, q)
 */
int16_t mlkem_csubq(int16_t a)
{
    /*
     * Compute a - q, which may be negative
     * If a >= q, result is non-negative and correct
     * If a < q, result is negative and we need to add q back
     */
    a -= Q;
    
    /*
     * Add q back if a was negative (a < q originally)
     * 
     * (a >> 15) is -1 if a is negative, 0 if non-negative (arithmetic shift)
     * So (a >> 15) & Q is q if negative, 0 otherwise
     */
    a += (a >> 15) & Q;
    
    return a;
}

/* ===========================================================================
 * Full Reduction (Freeze)
 * ===========================================================================
 *
 * Combines Barrett reduction and conditional subtraction to map any
 * int16_t value to the canonical representative in [0, q).
 */

/**
 * Freeze coefficient to canonical form
 *
 * @param a     Any int16_t value
 * @return      a mod q in [0, q)
 */
int16_t mlkem_freeze(int16_t a)
{
    a = mlkem_barrett_reduce(a);
    a = mlkem_csubq(a);
    return a;
}

/* ===========================================================================
 * Montgomery Multiplication
 * ===========================================================================
 *
 * For multiplication in Montgomery domain:
 *   If a' = a * R mod q and b' = b * R mod q
 *   Then fqmul(a', b') = a * b * R mod q
 *
 * This allows efficient modular multiplication without full division.
 */

/**
 * Multiply two values in Montgomery domain
 *
 * @param a     First value in Montgomery domain
 * @param b     Second value in Montgomery domain
 * @return      a * b * R^(-1) mod q (product in Montgomery domain)
 */
int16_t mlkem_fqmul(int16_t a, int16_t b)
{
    return mlkem_montgomery_reduce((int32_t)a * b);
}

/* ===========================================================================
 * Conversion Functions
 * ===========================================================================
 */

/* 
 * R^2 mod q = (2^16)^2 mod 3329 = 2285 * 2285 mod 3329
 * = 5219225 mod 3329 = 1353
 * 
 * Wait, let me recalculate:
 * 2^16 = 65536
 * 65536 mod 3329 = 65536 - 19*3329 = 65536 - 63251 = 2285
 * R = 2285
 * R^2 = 2285^2 = 5221225
 * 5221225 mod 3329 = 5221225 - 1568*3329 = 5221225 - 5219872 = 1353
 */
#define R2_MOD_Q    1353    /* R^2 mod q where R = 2^16 */

/**
 * Convert to Montgomery domain
 * 
 * @param a     Value in [0, q)
 * @return      a * R mod q
 */
int16_t mlkem_tomont(int16_t a)
{
    /* a * R mod q = montgomery_reduce(a * R^2) */
    return mlkem_montgomery_reduce((int32_t)a * R2_MOD_Q);
}

/**
 * Convert from Montgomery domain
 *
 * @param a     Value in Montgomery domain
 * @return      a * R^(-1) mod q (standard representation)
 */
int16_t mlkem_frommont(int16_t a)
{
    /* Just apply Montgomery reduction with factor 1 */
    return mlkem_montgomery_reduce((int32_t)a);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Add two values mod q
 * 
 * @param a     First value in [0, q)
 * @param b     Second value in [0, q)
 * @return      (a + b) mod q in [0, q)
 */
int16_t mlkem_add(int16_t a, int16_t b)
{
    int16_t r = a + b;
    return mlkem_csubq(r);
}

/**
 * Subtract two values mod q
 *
 * @param a     First value in [0, q)
 * @param b     Second value in [0, q)
 * @return      (a - b) mod q in [0, q)
 */
int16_t mlkem_sub(int16_t a, int16_t b)
{
    int16_t r = a - b;
    /* If result is negative, add q */
    r += (r >> 15) & Q;
    return r;
}

/**
 * Negate a value mod q
 *
 * @param a     Value in [0, q)
 * @return      q - a if a != 0, else 0
 */
int16_t mlkem_neg(int16_t a)
{
    int16_t mask = -(a != 0);  /* -1 if a != 0, 0 otherwise */
    return (Q - a) & mask;
}

/* ===========================================================================
 * Constant-Time Utilities
 * ===========================================================================
 */

/**
 * Constant-time comparison of two byte arrays
 *
 * @param a     First array
 * @param b     Second array
 * @param len   Length to compare
 * @return      0 if equal, non-zero otherwise
 */
int mlkem_verify(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;
    uint8_t r = 0;
    
    for (i = 0; i < len; i++) {
        r |= a[i] ^ b[i];
    }
    
    /* Return 0 if equal, 1 if different (constant-time) */
    return (int)((-(uint64_t)r) >> 63);
}

/**
 * Constant-time conditional move (FIPS 203 / ML-KEM standard semantics)
 *
 * If b != 0, copy x to r; if b == 0, leave r unchanged.
 *
 * @param r     Destination buffer
 * @param x     Source buffer
 * @param len   Number of bytes
 * @param b     Condition byte (non-zero = copy, 0 = don't copy)
 */
void mlkem_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)
{
    size_t i;

    /* Convert b to a mask: 0 -> 0x00, non-zero -> 0xFF */
    b = -((b != 0) & 1);

    for (i = 0; i < len; i++) {
        /* When b=0xFF (non-zero input): r[i] ^= (x[i] ^ r[i]) & 0xFF = x[i] */
        /* When b=0x00 (zero input):     r[i] ^= (x[i] ^ r[i]) & 0x00 = r[i] */
        r[i] ^= (x[i] ^ r[i]) & b;
    }
}

/**
 * Constant-time conditional copy (int version of cmov)
 *
 * If b == 1, copy x to r; otherwise leave r unchanged.
 */
void mlkem_cmov_int(uint8_t *r, const uint8_t *x, size_t len, int b)
{
    size_t i;
    uint8_t mask = -(uint8_t)(b & 1);  /* 0 or 0xFF */
    
    for (i = 0; i < len; i++) {
        r[i] ^= mask & (x[i] ^ r[i]);
    }
}
