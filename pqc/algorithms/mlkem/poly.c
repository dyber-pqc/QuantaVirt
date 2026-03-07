/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM Polynomial Operations
 * File: pqc/algorithms/mlkem/poly.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Polynomial operations for ML-KEM (FIPS 203).
 *
 * Implements:
 * - Polynomial arithmetic (add, subtract)
 * - Polynomial encoding/decoding (serialize to/from bytes)
 * - Compression/decompression for ciphertexts
 * - Message encoding/decoding
 * - Sampling from uniform and CBD distributions
 *
 * Reference: FIPS 203 Sections 4.2, 4.3, 4.4
 * ===========================================================================
 */

#include "mlkem.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* ===========================================================================
 * Basic Polynomial Operations
 * ===========================================================================
 */

/**
 * Initialize polynomial to zero
 */
void poly_init(poly_t *p)
{
    int i;
    for (i = 0; i < MLKEM_N; i++) {
        p->coeffs[i] = 0;
    }
}

/**
 * Add two polynomials: r = a + b
 *
 * @param r     Output polynomial
 * @param a     First polynomial
 * @param b     Second polynomial
 */
void poly_add(poly_t *r, const poly_t *a, const poly_t *b)
{
    int i;
    for (i = 0; i < MLKEM_N; i++) {
        r->coeffs[i] = a->coeffs[i] + b->coeffs[i];
    }
}

/**
 * Subtract two polynomials: r = a - b
 *
 * @param r     Output polynomial
 * @param a     First polynomial
 * @param b     Second polynomial
 */
void poly_sub(poly_t *r, const poly_t *a, const poly_t *b)
{
    int i;
    for (i = 0; i < MLKEM_N; i++) {
        r->coeffs[i] = a->coeffs[i] - b->coeffs[i];
    }
}

/* ===========================================================================
 * Polynomial Encoding (12 bits per coefficient)
 * ===========================================================================
 *
 * Encodes a polynomial as a byte array, using 12 bits per coefficient.
 * This is used for public keys and secret keys.
 *
 * Each pair of coefficients (c[2i], c[2i+1]) becomes 3 bytes:
 *   byte[3i]   = c[2i] & 0xFF
 *   byte[3i+1] = (c[2i] >> 8) | ((c[2i+1] & 0xF) << 4)
 *   byte[3i+2] = c[2i+1] >> 4
 */

/**
 * Encode polynomial to bytes (12 bits per coefficient)
 *
 * @param buf   Output buffer (MLKEM_POLYBYTES = 384 bytes)
 * @param p     Polynomial to encode (coefficients in [0, q))
 */
void poly_tobytes(uint8_t buf[MLKEM_POLYBYTES], const poly_t *p)
{
    int i;
    uint16_t t0, t1;
    
    for (i = 0; i < MLKEM_N / 2; i++) {
        /*
         * Map coefficients to positive standard representatives [0, q).
         * After NTT, coefficients may be negative (in range (-q, q)).
         * Use uint16_t wrapping: adding q to a negative uint16_t wraps
         * to the correct positive value.
         */
        t0 = p->coeffs[2*i];
        t0 += ((int16_t)t0 >> 15) & MLKEM_Q;
        t1 = p->coeffs[2*i + 1];
        t1 += ((int16_t)t1 >> 15) & MLKEM_Q;
        
        /* Pack two 12-bit values into 3 bytes */
        buf[3*i + 0] = (uint8_t)(t0 & 0xFF);
        buf[3*i + 1] = (uint8_t)((t0 >> 8) | ((t1 & 0xF) << 4));
        buf[3*i + 2] = (uint8_t)(t1 >> 4);
    }
}

/**
 * Decode polynomial from bytes
 *
 * @param p     Output polynomial
 * @param buf   Input buffer (MLKEM_POLYBYTES bytes)
 */
void poly_frombytes(poly_t *p, const uint8_t buf[MLKEM_POLYBYTES])
{
    int i;
    
    for (i = 0; i < MLKEM_N / 2; i++) {
        /* Unpack two 12-bit values from 3 bytes */
        p->coeffs[2*i] = ((uint16_t)buf[3*i + 0]) |
                         (((uint16_t)buf[3*i + 1] & 0x0F) << 8);
        p->coeffs[2*i + 1] = ((uint16_t)buf[3*i + 1] >> 4) |
                             (((uint16_t)buf[3*i + 2]) << 4);
    }
}

/* ===========================================================================
 * Polynomial Compression/Decompression
 * ===========================================================================
 *
 * Compression reduces coefficient precision to save space in ciphertexts.
 * compress_d(x) = round((2^d / q) * x) mod 2^d
 * decompress_d(y) = round((q / 2^d) * y)
 *
 * The compression introduces some noise but is necessary for security
 * and to achieve reasonable ciphertext sizes.
 */

/**
 * Compress a single coefficient to d bits
 *
 * @param x     Coefficient in [0, q)
 * @param d     Number of output bits
 * @return      Compressed value in [0, 2^d)
 */
static inline uint16_t compress_coeff(int16_t x, int d)
{
    uint32_t t;
    
    /* Ensure x is in [0, q) */
    x = (x + MLKEM_Q) % MLKEM_Q;
    
    /* compress_d(x) = round((2^d / q) * x) mod 2^d */
    /* = floor((x * 2^d + q/2) / q) mod 2^d */
    t = ((uint32_t)x << d) + (MLKEM_Q / 2);
    t = t / MLKEM_Q;
    t &= (1U << d) - 1;
    
    return (uint16_t)t;
}

/**
 * Decompress a single coefficient from d bits
 *
 * @param y     Compressed value in [0, 2^d)
 * @param d     Number of input bits
 * @return      Decompressed coefficient in [0, q)
 */
static inline int16_t decompress_coeff(uint16_t y, int d)
{
    uint32_t t;
    
    /* decompress_d(y) = round((q / 2^d) * y) */
    /* = floor((y * q + 2^(d-1)) / 2^d) */
    t = ((uint32_t)y * MLKEM_Q + (1U << (d - 1))) >> d;
    
    return (int16_t)t;
}

/**
 * Compress polynomial to d bits per coefficient
 *
 * @param buf   Output buffer
 * @param p     Polynomial to compress
 * @param d     Bits per coefficient (4, 5, 10, or 11)
 */
void poly_compress(uint8_t *buf, const poly_t *p, int d)
{
    int i, j;
    uint16_t t[8];
    
    if (d == 4) {
        /* 4 bits per coefficient: 2 coefficients per byte */
        for (i = 0; i < MLKEM_N / 2; i++) {
            t[0] = compress_coeff(p->coeffs[2*i], 4);
            t[1] = compress_coeff(p->coeffs[2*i + 1], 4);
            buf[i] = (uint8_t)(t[0] | (t[1] << 4));
        }
    }
    else if (d == 5) {
        /* 5 bits per coefficient: 8 coefficients per 5 bytes */
        for (i = 0; i < MLKEM_N / 8; i++) {
            for (j = 0; j < 8; j++) {
                t[j] = compress_coeff(p->coeffs[8*i + j], 5);
            }
            buf[5*i + 0] = (uint8_t)(t[0] | (t[1] << 5));
            buf[5*i + 1] = (uint8_t)((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
            buf[5*i + 2] = (uint8_t)((t[3] >> 1) | (t[4] << 4));
            buf[5*i + 3] = (uint8_t)((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
            buf[5*i + 4] = (uint8_t)((t[6] >> 2) | (t[7] << 3));
        }
    }
    else if (d == 10) {
        /* 10 bits per coefficient: 4 coefficients per 5 bytes */
        for (i = 0; i < MLKEM_N / 4; i++) {
            for (j = 0; j < 4; j++) {
                t[j] = compress_coeff(p->coeffs[4*i + j], 10);
            }
            buf[5*i + 0] = (uint8_t)(t[0]);
            buf[5*i + 1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
            buf[5*i + 2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
            buf[5*i + 3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
            buf[5*i + 4] = (uint8_t)(t[3] >> 2);
        }
    }
    else if (d == 11) {
        /* 11 bits per coefficient: 8 coefficients per 11 bytes */
        for (i = 0; i < MLKEM_N / 8; i++) {
            for (j = 0; j < 8; j++) {
                t[j] = compress_coeff(p->coeffs[8*i + j], 11);
            }
            buf[11*i + 0]  = (uint8_t)(t[0]);
            buf[11*i + 1]  = (uint8_t)((t[0] >> 8) | (t[1] << 3));
            buf[11*i + 2]  = (uint8_t)((t[1] >> 5) | (t[2] << 6));
            buf[11*i + 3]  = (uint8_t)(t[2] >> 2);
            buf[11*i + 4]  = (uint8_t)((t[2] >> 10) | (t[3] << 1));
            buf[11*i + 5]  = (uint8_t)((t[3] >> 7) | (t[4] << 4));
            buf[11*i + 6]  = (uint8_t)((t[4] >> 4) | (t[5] << 7));
            buf[11*i + 7]  = (uint8_t)(t[5] >> 1);
            buf[11*i + 8]  = (uint8_t)((t[5] >> 9) | (t[6] << 2));
            buf[11*i + 9]  = (uint8_t)((t[6] >> 6) | (t[7] << 5));
            buf[11*i + 10] = (uint8_t)(t[7] >> 3);
        }
    }
}

/**
 * Decompress polynomial from d bits per coefficient
 *
 * @param p     Output polynomial
 * @param buf   Compressed data
 * @param d     Bits per coefficient
 */
void poly_decompress(poly_t *p, const uint8_t *buf, int d)
{
    int i, j;
    uint16_t t[8];
    
    if (d == 4) {
        for (i = 0; i < MLKEM_N / 2; i++) {
            p->coeffs[2*i] = decompress_coeff(buf[i] & 0x0F, 4);
            p->coeffs[2*i + 1] = decompress_coeff(buf[i] >> 4, 4);
        }
    }
    else if (d == 5) {
        for (i = 0; i < MLKEM_N / 8; i++) {
            t[0] = (buf[5*i + 0] & 0x1F);
            t[1] = ((buf[5*i + 0] >> 5) | ((buf[5*i + 1] & 0x03) << 3));
            t[2] = ((buf[5*i + 1] >> 2) & 0x1F);
            t[3] = ((buf[5*i + 1] >> 7) | ((buf[5*i + 2] & 0x0F) << 1));
            t[4] = ((buf[5*i + 2] >> 4) | ((buf[5*i + 3] & 0x01) << 4));
            t[5] = ((buf[5*i + 3] >> 1) & 0x1F);
            t[6] = ((buf[5*i + 3] >> 6) | ((buf[5*i + 4] & 0x07) << 2));
            t[7] = (buf[5*i + 4] >> 3);
            
            for (j = 0; j < 8; j++) {
                p->coeffs[8*i + j] = decompress_coeff(t[j], 5);
            }
        }
    }
    else if (d == 10) {
        for (i = 0; i < MLKEM_N / 4; i++) {
            t[0] = (uint16_t)buf[5*i + 0] | ((uint16_t)(buf[5*i + 1] & 0x03) << 8);
            t[1] = ((uint16_t)buf[5*i + 1] >> 2) | ((uint16_t)(buf[5*i + 2] & 0x0F) << 6);
            t[2] = ((uint16_t)buf[5*i + 2] >> 4) | ((uint16_t)(buf[5*i + 3] & 0x3F) << 4);
            t[3] = ((uint16_t)buf[5*i + 3] >> 6) | ((uint16_t)buf[5*i + 4] << 2);
            
            for (j = 0; j < 4; j++) {
                p->coeffs[4*i + j] = decompress_coeff(t[j], 10);
            }
        }
    }
    else if (d == 11) {
        for (i = 0; i < MLKEM_N / 8; i++) {
            t[0] = (uint16_t)buf[11*i + 0] | ((uint16_t)(buf[11*i + 1] & 0x07) << 8);
            t[1] = ((uint16_t)buf[11*i + 1] >> 3) | ((uint16_t)(buf[11*i + 2] & 0x3F) << 5);
            t[2] = ((uint16_t)buf[11*i + 2] >> 6) | ((uint16_t)buf[11*i + 3] << 2) |
                   ((uint16_t)(buf[11*i + 4] & 0x01) << 10);
            t[3] = ((uint16_t)buf[11*i + 4] >> 1) | ((uint16_t)(buf[11*i + 5] & 0x0F) << 7);
            t[4] = ((uint16_t)buf[11*i + 5] >> 4) | ((uint16_t)(buf[11*i + 6] & 0x7F) << 4);
            t[5] = ((uint16_t)buf[11*i + 6] >> 7) | ((uint16_t)buf[11*i + 7] << 1) |
                   ((uint16_t)(buf[11*i + 8] & 0x03) << 9);
            t[6] = ((uint16_t)buf[11*i + 8] >> 2) | ((uint16_t)(buf[11*i + 9] & 0x1F) << 6);
            t[7] = ((uint16_t)buf[11*i + 9] >> 5) | ((uint16_t)buf[11*i + 10] << 3);
            
            for (j = 0; j < 8; j++) {
                p->coeffs[8*i + j] = decompress_coeff(t[j], 11);
            }
        }
    }
}

/* ===========================================================================
 * Message Encoding/Decoding
 * ===========================================================================
 *
 * Encodes a 32-byte message as a polynomial where each coefficient
 * is either 0 or round(q/2) ≈ 1665.
 *
 * This allows the message to be recovered even after noise is added.
 */

/**
 * Encode 32-byte message as polynomial
 *
 * @param p     Output polynomial
 * @param msg   32-byte message (256 bits)
 */
void poly_frommsg(poly_t *p, const uint8_t msg[MLKEM_SYMBYTES])
{
    int i, j;
    int16_t mask;
    
    for (i = 0; i < MLKEM_N / 8; i++) {
        for (j = 0; j < 8; j++) {
            /* Extract bit j from byte i */
            mask = -((msg[i] >> j) & 1);
            /* If bit is 1, coefficient is (q+1)/2 = 1665 */
            /* If bit is 0, coefficient is 0 */
            p->coeffs[8*i + j] = mask & ((MLKEM_Q + 1) / 2);
        }
    }
}

/**
 * Decode polynomial to 32-byte message
 *
 * @param msg   Output 32-byte message
 * @param p     Input polynomial
 */
void poly_tomsg(uint8_t msg[MLKEM_SYMBYTES], const poly_t *p)
{
    int i, j;
    uint32_t t;

    for (i = 0; i < MLKEM_N / 8; i++) {
        msg[i] = 0;
        for (j = 0; j < 8; j++) {
            /*
             * Coefficient is either close to 0 or close to q/2.
             * We want to recover the original bit.
             *
             * compress_1(x) = round(2*x/q) mod 2
             * = floor((2*x + q/2) / q) mod 2
             *
             * Handle negative coefficients by adding q if negative.
             */
            t = p->coeffs[8*i + j];
            t += ((int16_t)t >> 15) & MLKEM_Q;
            t = (((t << 1) + MLKEM_Q / 2) / MLKEM_Q) & 1;
            msg[i] |= (uint8_t)(t << j);
        }
    }
}

/* ===========================================================================
 * Sampling: Uniform Distribution (SHAKE128)
 * ===========================================================================
 *
 * Samples polynomial coefficients uniformly from Z_q using rejection sampling.
 * The seed is expanded using SHAKE128.
 *
 * Used to generate the public matrix A.
 */

/**
 * Sample polynomial uniformly from seed
 *
 * Uses rejection sampling: generate 12-bit values, reject if >= q.
 *
 * @param p         Output polynomial
 * @param seed      32-byte seed (rho)
 * @param nonce_i   Row index
 * @param nonce_j   Column index
 */
void poly_uniform(poly_t *p, const uint8_t seed[MLKEM_SYMBYTES],
                  uint8_t nonce_i, uint8_t nonce_j)
{
    uint8_t buf[MLKEM_SYMBYTES + 2];
    uint8_t xof_out[168 * 3];  /* 3 blocks of SHAKE128 output */
    shake_ctx_t ctx;
    int ctr, pos;
    uint16_t val0, val1;
    
    /* XOF input: seed || nonce_i || nonce_j */
    memcpy(buf, seed, MLKEM_SYMBYTES);
    buf[MLKEM_SYMBYTES] = nonce_i;
    buf[MLKEM_SYMBYTES + 1] = nonce_j;
    
    /* Initialize SHAKE128 */
    shake128_init(&ctx);
    shake128_absorb(&ctx, buf, MLKEM_SYMBYTES + 2);
    shake128_finalize(&ctx);
    
    /* Generate coefficients using rejection sampling */
    ctr = 0;
    while (ctr < MLKEM_N) {
        /* Get more XOF output */
        shake128_squeeze(&ctx, xof_out, sizeof(xof_out));
        
        /* Process output in pairs of 3 bytes (two 12-bit values) */
        for (pos = 0; pos < (int)sizeof(xof_out) - 2 && ctr < MLKEM_N; pos += 3) {
            /* Extract two 12-bit values */
            val0 = ((uint16_t)xof_out[pos + 0]) |
                   (((uint16_t)xof_out[pos + 1] & 0x0F) << 8);
            val1 = ((uint16_t)xof_out[pos + 1] >> 4) |
                   (((uint16_t)xof_out[pos + 2]) << 4);
            
            /* Accept if < q */
            if (val0 < MLKEM_Q) {
                p->coeffs[ctr++] = (int16_t)val0;
            }
            if (val1 < MLKEM_Q && ctr < MLKEM_N) {
                p->coeffs[ctr++] = (int16_t)val1;
            }
        }
    }
}

/* ===========================================================================
 * Sampling: Centered Binomial Distribution
 * ===========================================================================
 *
 * Samples coefficients from a centered binomial distribution CBD(eta).
 * The distribution has support [-eta, eta] and mimics Gaussian noise.
 *
 * CBD_eta samples as: sum_{i=0}^{eta-1} (a_i - b_i)
 * where a_i, b_i are uniform bits.
 */

/**
 * Sample from CBD with eta=2
 *
 * Each coefficient uses 4 bits: 2 bits for a, 2 bits for b.
 * Result is in [-2, 2].
 *
 * @param p     Output polynomial
 * @param buf   64 bytes of random data
 */
void poly_cbd2(poly_t *p, const uint8_t *buf)
{
    int i, j;
    uint32_t t, d;
    int16_t a, b;
    
    for (i = 0; i < MLKEM_N / 8; i++) {
        /* Load 4 bytes = 32 bits, giving 8 coefficients */
        t = (uint32_t)buf[4*i + 0] |
            ((uint32_t)buf[4*i + 1] << 8) |
            ((uint32_t)buf[4*i + 2] << 16) |
            ((uint32_t)buf[4*i + 3] << 24);
        
        /* Extract 8 coefficients */
        d = t & 0x55555555;         /* Even bits */
        d += (t >> 1) & 0x55555555; /* Add odd bits to even */
        /* Now d contains 16 2-bit values: d[2i:2i+1] = popcount of original 4 bits */
        
        for (j = 0; j < 8; j++) {
            a = (d >> (4*j + 0)) & 0x3;  /* First 2-bit value */
            b = (d >> (4*j + 2)) & 0x3;  /* Second 2-bit value */
            p->coeffs[8*i + j] = a - b;   /* Result in [-2, 2] */
        }
    }
}

/**
 * Sample from CBD with eta=3
 *
 * Each coefficient uses 6 bits: 3 bits for a, 3 bits for b.
 * Result is in [-3, 3].
 *
 * @param p     Output polynomial
 * @param buf   96 bytes of random data
 */
void poly_cbd3(poly_t *p, const uint8_t *buf)
{
    int i, j;
    uint32_t t, d;
    int16_t a, b;
    
    for (i = 0; i < MLKEM_N / 4; i++) {
        /* Load 3 bytes = 24 bits for 4 coefficients (6 bits each) */
        t = (uint32_t)buf[3*i + 0] |
            ((uint32_t)buf[3*i + 1] << 8) |
            ((uint32_t)buf[3*i + 2] << 16);
        
        /* Process 4 coefficients */
        d = t & 0x00249249;         /* Bits at positions 0,3,6,9,12,15,18,21 */
        d += (t >> 1) & 0x00249249;
        d += (t >> 2) & 0x00249249;
        /* Now d contains 3-bit popcounts */
        
        for (j = 0; j < 4; j++) {
            a = (d >> (6*j + 0)) & 0x7;
            b = (d >> (6*j + 3)) & 0x7;
            p->coeffs[4*i + j] = a - b;
        }
    }
}

/**
 * Sample polynomial from CBD using PRF (SHAKE256)
 *
 * @param p         Output polynomial
 * @param seed      32-byte seed (sigma)
 * @param nonce     Nonce byte
 * @param eta       CBD parameter (2 or 3)
 */
void poly_cbd(poly_t *p, const uint8_t seed[MLKEM_SYMBYTES],
              uint8_t nonce, int eta)
{
    uint8_t buf[MLKEM_SYMBYTES + 1];
    uint8_t prf_out[3 * MLKEM_N / 4];  /* Max: eta=3 -> 3*256/4 = 192 bytes */
    size_t outlen;
    
    /* PRF input: seed || nonce */
    memcpy(buf, seed, MLKEM_SYMBYTES);
    buf[MLKEM_SYMBYTES] = nonce;
    
    /* Output length: eta * N/4 bytes (FIPS 203 Section 4.3) */
    outlen = (size_t)eta * MLKEM_N / 4;
    
    /* Generate PRF output using SHAKE256 */
    shake256(buf, MLKEM_SYMBYTES + 1, prf_out, outlen);
    
    /* Sample from CBD */
    if (eta == 2) {
        poly_cbd2(p, prf_out);
    } else {
        poly_cbd3(p, prf_out);
    }
}

/* ===========================================================================
 * Polynomial Vector Operations
 * ===========================================================================
 */

/**
 * Initialize polynomial vector to zero
 */
void polyvec_init(polyvec_t *v, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_init(&v->vec[i]);
    }
}

/**
 * Add two polynomial vectors
 */
void polyvec_add(polyvec_t *r, const polyvec_t *a, const polyvec_t *b, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

/**
 * Encode polynomial vector to bytes
 */
void polyvec_tobytes(uint8_t *buf, const polyvec_t *v, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_tobytes(buf + i * MLKEM_POLYBYTES, &v->vec[i]);
    }
}

/**
 * Decode polynomial vector from bytes
 */
void polyvec_frombytes(polyvec_t *v, const uint8_t *buf, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        poly_frombytes(&v->vec[i], buf + i * MLKEM_POLYBYTES);
    }
}

/**
 * Compress polynomial vector
 */
void polyvec_compress(uint8_t *buf, const polyvec_t *v, int k, int d)
{
    int i;
    size_t poly_compressed_bytes;
    
    /* Determine compressed size per polynomial */
    if (d == 10) {
        poly_compressed_bytes = 320;  /* 10 * 256 / 8 */
    } else if (d == 11) {
        poly_compressed_bytes = 352;  /* 11 * 256 / 8 */
    } else {
        poly_compressed_bytes = (d * MLKEM_N) / 8;
    }
    
    for (i = 0; i < k; i++) {
        poly_compress(buf + i * poly_compressed_bytes, &v->vec[i], d);
    }
}

/**
 * Decompress polynomial vector
 */
void polyvec_decompress(polyvec_t *v, const uint8_t *buf, int k, int d)
{
    int i;
    size_t poly_compressed_bytes;
    
    if (d == 10) {
        poly_compressed_bytes = 320;
    } else if (d == 11) {
        poly_compressed_bytes = 352;
    } else {
        poly_compressed_bytes = (d * MLKEM_N) / 8;
    }
    
    for (i = 0; i < k; i++) {
        poly_decompress(&v->vec[i], buf + i * poly_compressed_bytes, d);
    }
}

/* ===========================================================================
 * Matrix Generation
 * ===========================================================================
 */

/**
 * Generate matrix A from seed
 *
 * @param mat       Output k x k matrix (row-major)
 * @param seed      32-byte seed (rho)
 * @param k         Dimension
 * @param transposed  If true, generate A^T
 */
void mlkem_gen_matrix(polyvec_t *mat, const uint8_t seed[MLKEM_SYMBYTES],
                      int k, bool transposed)
{
    int i, j;
    
    for (i = 0; i < k; i++) {
        for (j = 0; j < k; j++) {
            if (transposed) {
                poly_uniform(&mat[i].vec[j], seed, j, i);
            } else {
                poly_uniform(&mat[i].vec[j], seed, i, j);
            }
        }
    }
}
