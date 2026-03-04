/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA Packing Functions
 * File: pqc/algorithms/mldsa/packing.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Key and signature packing/unpacking functions for ML-DSA.
 *
 * These functions serialize and deserialize:
 * - Public keys (rho || t1)
 * - Secret keys (rho || K || tr || s1 || s2 || t0)
 * - Signatures (c_tilde || z || h)
 *
 * Reference: FIPS 204 Section 6
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* ===========================================================================
 * Polynomial Packing Functions
 * ===========================================================================
 */

/**
 * Pack polynomial t1 with 10-bit coefficients (t1 is in [0, 2^10-1])
 */
void mldsa_polyt1_pack(uint8_t *r, const mldsa_poly_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N / 4; i++) {
        r[5*i + 0] = (a->coeffs[4*i + 0] >> 0);
        r[5*i + 1] = (a->coeffs[4*i + 0] >> 8) | (a->coeffs[4*i + 1] << 2);
        r[5*i + 2] = (a->coeffs[4*i + 1] >> 6) | (a->coeffs[4*i + 2] << 4);
        r[5*i + 3] = (a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 6);
        r[5*i + 4] = (a->coeffs[4*i + 3] >> 2);
    }
}

/**
 * Unpack polynomial t1
 */
void mldsa_polyt1_unpack(mldsa_poly_t *r, const uint8_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N / 4; i++) {
        r->coeffs[4*i + 0] = ((a[5*i + 0] >> 0) | ((uint32_t)a[5*i + 1] << 8)) & 0x3FF;
        r->coeffs[4*i + 1] = ((a[5*i + 1] >> 2) | ((uint32_t)a[5*i + 2] << 6)) & 0x3FF;
        r->coeffs[4*i + 2] = ((a[5*i + 2] >> 4) | ((uint32_t)a[5*i + 3] << 4)) & 0x3FF;
        r->coeffs[4*i + 3] = ((a[5*i + 3] >> 6) | ((uint32_t)a[5*i + 4] << 2)) & 0x3FF;
    }
}

/**
 * Pack polynomial t0 with 13-bit coefficients (t0 is in [-(2^12), 2^12])
 * Stored as unsigned: t0 + 2^12
 */
void mldsa_polyt0_pack(uint8_t *r, const mldsa_poly_t *a)
{
    unsigned int i;
    uint32_t t[8];
    
    for (i = 0; i < MLDSA_N / 8; i++) {
        t[0] = (1 << 12) - a->coeffs[8*i + 0];
        t[1] = (1 << 12) - a->coeffs[8*i + 1];
        t[2] = (1 << 12) - a->coeffs[8*i + 2];
        t[3] = (1 << 12) - a->coeffs[8*i + 3];
        t[4] = (1 << 12) - a->coeffs[8*i + 4];
        t[5] = (1 << 12) - a->coeffs[8*i + 5];
        t[6] = (1 << 12) - a->coeffs[8*i + 6];
        t[7] = (1 << 12) - a->coeffs[8*i + 7];
        
        r[13*i +  0] =  t[0];
        r[13*i +  1] =  t[0] >>  8;
        r[13*i +  1] |= t[1] <<  5;
        r[13*i +  2] =  t[1] >>  3;
        r[13*i +  3] =  t[1] >> 11;
        r[13*i +  3] |= t[2] <<  2;
        r[13*i +  4] =  t[2] >>  6;
        r[13*i +  4] |= t[3] <<  7;
        r[13*i +  5] =  t[3] >>  1;
        r[13*i +  6] =  t[3] >>  9;
        r[13*i +  6] |= t[4] <<  4;
        r[13*i +  7] =  t[4] >>  4;
        r[13*i +  8] =  t[4] >> 12;
        r[13*i +  8] |= t[5] <<  1;
        r[13*i +  9] =  t[5] >>  7;
        r[13*i +  9] |= t[6] <<  6;
        r[13*i + 10] =  t[6] >>  2;
        r[13*i + 11] =  t[6] >> 10;
        r[13*i + 11] |= t[7] <<  3;
        r[13*i + 12] =  t[7] >>  5;
    }
}

/**
 * Unpack polynomial t0
 */
void mldsa_polyt0_unpack(mldsa_poly_t *r, const uint8_t *a)
{
    unsigned int i;
    
    for (i = 0; i < MLDSA_N / 8; i++) {
        r->coeffs[8*i + 0]  = a[13*i + 0];
        r->coeffs[8*i + 0] |= (uint32_t)a[13*i + 1] << 8;
        r->coeffs[8*i + 0] &= 0x1FFF;
        
        r->coeffs[8*i + 1]  = a[13*i + 1] >> 5;
        r->coeffs[8*i + 1] |= (uint32_t)a[13*i + 2] << 3;
        r->coeffs[8*i + 1] |= (uint32_t)a[13*i + 3] << 11;
        r->coeffs[8*i + 1] &= 0x1FFF;
        
        r->coeffs[8*i + 2]  = a[13*i + 3] >> 2;
        r->coeffs[8*i + 2] |= (uint32_t)a[13*i + 4] << 6;
        r->coeffs[8*i + 2] &= 0x1FFF;
        
        r->coeffs[8*i + 3]  = a[13*i + 4] >> 7;
        r->coeffs[8*i + 3] |= (uint32_t)a[13*i + 5] << 1;
        r->coeffs[8*i + 3] |= (uint32_t)a[13*i + 6] << 9;
        r->coeffs[8*i + 3] &= 0x1FFF;
        
        r->coeffs[8*i + 4]  = a[13*i + 6] >> 4;
        r->coeffs[8*i + 4] |= (uint32_t)a[13*i + 7] << 4;
        r->coeffs[8*i + 4] |= (uint32_t)a[13*i + 8] << 12;
        r->coeffs[8*i + 4] &= 0x1FFF;
        
        r->coeffs[8*i + 5]  = a[13*i + 8] >> 1;
        r->coeffs[8*i + 5] |= (uint32_t)a[13*i + 9] << 7;
        r->coeffs[8*i + 5] &= 0x1FFF;
        
        r->coeffs[8*i + 6]  = a[13*i + 9] >> 6;
        r->coeffs[8*i + 6] |= (uint32_t)a[13*i + 10] << 2;
        r->coeffs[8*i + 6] |= (uint32_t)a[13*i + 11] << 10;
        r->coeffs[8*i + 6] &= 0x1FFF;
        
        r->coeffs[8*i + 7]  = a[13*i + 11] >> 3;
        r->coeffs[8*i + 7] |= (uint32_t)a[13*i + 12] << 5;
        r->coeffs[8*i + 7] &= 0x1FFF;
        
        r->coeffs[8*i + 0] = (1 << 12) - r->coeffs[8*i + 0];
        r->coeffs[8*i + 1] = (1 << 12) - r->coeffs[8*i + 1];
        r->coeffs[8*i + 2] = (1 << 12) - r->coeffs[8*i + 2];
        r->coeffs[8*i + 3] = (1 << 12) - r->coeffs[8*i + 3];
        r->coeffs[8*i + 4] = (1 << 12) - r->coeffs[8*i + 4];
        r->coeffs[8*i + 5] = (1 << 12) - r->coeffs[8*i + 5];
        r->coeffs[8*i + 6] = (1 << 12) - r->coeffs[8*i + 6];
        r->coeffs[8*i + 7] = (1 << 12) - r->coeffs[8*i + 7];
    }
}

/**
 * Pack polynomial with coefficients in [-eta, eta]
 * eta = 2: 3 bits per coefficient
 * eta = 4: 4 bits per coefficient
 */
void mldsa_polyeta_pack(uint8_t *r, const mldsa_poly_t *a, int eta)
{
    unsigned int i;
    uint8_t t[8];
    
    if (eta == 2) {
        for (i = 0; i < MLDSA_N / 8; i++) {
            t[0] = eta - a->coeffs[8*i + 0];
            t[1] = eta - a->coeffs[8*i + 1];
            t[2] = eta - a->coeffs[8*i + 2];
            t[3] = eta - a->coeffs[8*i + 3];
            t[4] = eta - a->coeffs[8*i + 4];
            t[5] = eta - a->coeffs[8*i + 5];
            t[6] = eta - a->coeffs[8*i + 6];
            t[7] = eta - a->coeffs[8*i + 7];
            
            r[3*i + 0]  = (t[0] >> 0) | (t[1] << 3) | (t[2] << 6);
            r[3*i + 1]  = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
            r[3*i + 2]  = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
        }
    } else {
        for (i = 0; i < MLDSA_N / 2; i++) {
            t[0] = eta - a->coeffs[2*i + 0];
            t[1] = eta - a->coeffs[2*i + 1];
            r[i] = t[0] | (t[1] << 4);
        }
    }
}

/**
 * Unpack polynomial with coefficients in [-eta, eta]
 */
void mldsa_polyeta_unpack(mldsa_poly_t *r, const uint8_t *a, int eta)
{
    unsigned int i;
    
    if (eta == 2) {
        for (i = 0; i < MLDSA_N / 8; i++) {
            r->coeffs[8*i + 0] =  (a[3*i + 0] >> 0) & 7;
            r->coeffs[8*i + 1] =  (a[3*i + 0] >> 3) & 7;
            r->coeffs[8*i + 2] = ((a[3*i + 0] >> 6) | (a[3*i + 1] << 2)) & 7;
            r->coeffs[8*i + 3] =  (a[3*i + 1] >> 1) & 7;
            r->coeffs[8*i + 4] =  (a[3*i + 1] >> 4) & 7;
            r->coeffs[8*i + 5] = ((a[3*i + 1] >> 7) | (a[3*i + 2] << 1)) & 7;
            r->coeffs[8*i + 6] =  (a[3*i + 2] >> 2) & 7;
            r->coeffs[8*i + 7] =  (a[3*i + 2] >> 5) & 7;
            
            r->coeffs[8*i + 0] = eta - r->coeffs[8*i + 0];
            r->coeffs[8*i + 1] = eta - r->coeffs[8*i + 1];
            r->coeffs[8*i + 2] = eta - r->coeffs[8*i + 2];
            r->coeffs[8*i + 3] = eta - r->coeffs[8*i + 3];
            r->coeffs[8*i + 4] = eta - r->coeffs[8*i + 4];
            r->coeffs[8*i + 5] = eta - r->coeffs[8*i + 5];
            r->coeffs[8*i + 6] = eta - r->coeffs[8*i + 6];
            r->coeffs[8*i + 7] = eta - r->coeffs[8*i + 7];
        }
    } else {
        for (i = 0; i < MLDSA_N / 2; i++) {
            r->coeffs[2*i + 0] = a[i] & 0x0F;
            r->coeffs[2*i + 1] = a[i] >> 4;
            r->coeffs[2*i + 0] = eta - r->coeffs[2*i + 0];
            r->coeffs[2*i + 1] = eta - r->coeffs[2*i + 1];
        }
    }
}

/**
 * Pack polynomial z with coefficients in [-(gamma1-1), gamma1]
 * gamma1 = 2^17: 18 bits per coefficient (packed 4 coeffs in 9 bytes)
 * gamma1 = 2^19: 20 bits per coefficient (packed 4 coeffs in 10 bytes)
 */
void mldsa_polyz_pack(uint8_t *r, const mldsa_poly_t *a, int32_t gamma1)
{
    unsigned int i;
    uint32_t t[4];
    
    if (gamma1 == (1 << 17)) {
        for (i = 0; i < MLDSA_N / 4; i++) {
            t[0] = gamma1 - a->coeffs[4*i + 0];
            t[1] = gamma1 - a->coeffs[4*i + 1];
            t[2] = gamma1 - a->coeffs[4*i + 2];
            t[3] = gamma1 - a->coeffs[4*i + 3];
            
            r[9*i + 0]  = t[0];
            r[9*i + 1]  = t[0] >> 8;
            r[9*i + 2]  = t[0] >> 16;
            r[9*i + 2] |= t[1] << 2;
            r[9*i + 3]  = t[1] >> 6;
            r[9*i + 4]  = t[1] >> 14;
            r[9*i + 4] |= t[2] << 4;
            r[9*i + 5]  = t[2] >> 4;
            r[9*i + 6]  = t[2] >> 12;
            r[9*i + 6] |= t[3] << 6;
            r[9*i + 7]  = t[3] >> 2;
            r[9*i + 8]  = t[3] >> 10;
        }
    } else {
        for (i = 0; i < MLDSA_N / 2; i++) {
            t[0] = gamma1 - a->coeffs[2*i + 0];
            t[1] = gamma1 - a->coeffs[2*i + 1];
            
            r[5*i + 0]  = t[0];
            r[5*i + 1]  = t[0] >> 8;
            r[5*i + 2]  = t[0] >> 16;
            r[5*i + 2] |= t[1] << 4;
            r[5*i + 3]  = t[1] >> 4;
            r[5*i + 4]  = t[1] >> 12;
        }
    }
}

/**
 * Unpack polynomial z
 */
void mldsa_polyz_unpack(mldsa_poly_t *r, const uint8_t *a, int32_t gamma1)
{
    unsigned int i;
    
    if (gamma1 == (1 << 17)) {
        for (i = 0; i < MLDSA_N / 4; i++) {
            r->coeffs[4*i + 0]  = a[9*i + 0];
            r->coeffs[4*i + 0] |= (uint32_t)a[9*i + 1] << 8;
            r->coeffs[4*i + 0] |= (uint32_t)a[9*i + 2] << 16;
            r->coeffs[4*i + 0] &= 0x3FFFF;
            
            r->coeffs[4*i + 1]  = a[9*i + 2] >> 2;
            r->coeffs[4*i + 1] |= (uint32_t)a[9*i + 3] << 6;
            r->coeffs[4*i + 1] |= (uint32_t)a[9*i + 4] << 14;
            r->coeffs[4*i + 1] &= 0x3FFFF;
            
            r->coeffs[4*i + 2]  = a[9*i + 4] >> 4;
            r->coeffs[4*i + 2] |= (uint32_t)a[9*i + 5] << 4;
            r->coeffs[4*i + 2] |= (uint32_t)a[9*i + 6] << 12;
            r->coeffs[4*i + 2] &= 0x3FFFF;
            
            r->coeffs[4*i + 3]  = a[9*i + 6] >> 6;
            r->coeffs[4*i + 3] |= (uint32_t)a[9*i + 7] << 2;
            r->coeffs[4*i + 3] |= (uint32_t)a[9*i + 8] << 10;
            r->coeffs[4*i + 3] &= 0x3FFFF;
            
            r->coeffs[4*i + 0] = gamma1 - r->coeffs[4*i + 0];
            r->coeffs[4*i + 1] = gamma1 - r->coeffs[4*i + 1];
            r->coeffs[4*i + 2] = gamma1 - r->coeffs[4*i + 2];
            r->coeffs[4*i + 3] = gamma1 - r->coeffs[4*i + 3];
        }
    } else {
        for (i = 0; i < MLDSA_N / 2; i++) {
            r->coeffs[2*i + 0]  = a[5*i + 0];
            r->coeffs[2*i + 0] |= (uint32_t)a[5*i + 1] << 8;
            r->coeffs[2*i + 0] |= (uint32_t)a[5*i + 2] << 16;
            r->coeffs[2*i + 0] &= 0xFFFFF;
            
            r->coeffs[2*i + 1]  = a[5*i + 2] >> 4;
            r->coeffs[2*i + 1] |= (uint32_t)a[5*i + 3] << 4;
            r->coeffs[2*i + 1] |= (uint32_t)a[5*i + 4] << 12;
            
            r->coeffs[2*i + 0] = gamma1 - r->coeffs[2*i + 0];
            r->coeffs[2*i + 1] = gamma1 - r->coeffs[2*i + 1];
        }
    }
}

/**
 * Pack w1 polynomial (6-bit coefficients)
 */
void mldsa_polyw1_pack(uint8_t *r, const mldsa_poly_t *a, int32_t gamma2)
{
    unsigned int i;
    
    if (gamma2 == (MLDSA_Q - 1) / 88) {
        /* 6-bit coefficients (44 values) */
        for (i = 0; i < MLDSA_N / 4; i++) {
            r[3*i + 0]  = a->coeffs[4*i + 0];
            r[3*i + 0] |= a->coeffs[4*i + 1] << 6;
            r[3*i + 1]  = a->coeffs[4*i + 1] >> 2;
            r[3*i + 1] |= a->coeffs[4*i + 2] << 4;
            r[3*i + 2]  = a->coeffs[4*i + 2] >> 4;
            r[3*i + 2] |= a->coeffs[4*i + 3] << 2;
        }
    } else {
        /* 4-bit coefficients (16 values) */
        for (i = 0; i < MLDSA_N / 2; i++) {
            r[i] = a->coeffs[2*i + 0] | (a->coeffs[2*i + 1] << 4);
        }
    }
}

/* ===========================================================================
 * Vector Packing Functions
 * ===========================================================================
 */

/**
 * Pack vector t1
 */
void mldsa_polyveck_pack_t1(uint8_t *r, const mldsa_polyveck_t *t1, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_polyt1_pack(r + i * MLDSA_POLYT1_PACKEDBYTES, &t1->vec[i]);
    }
}

/**
 * Unpack vector t1
 */
void mldsa_polyveck_unpack_t1(mldsa_polyveck_t *t1, const uint8_t *r, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_polyt1_unpack(&t1->vec[i], r + i * MLDSA_POLYT1_PACKEDBYTES);
    }
}

/**
 * Pack vector t0
 */
void mldsa_polyveck_pack_t0(uint8_t *r, const mldsa_polyveck_t *t0, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_polyt0_pack(r + i * MLDSA_POLYT0_PACKEDBYTES, &t0->vec[i]);
    }
}

/**
 * Unpack vector t0
 */
void mldsa_polyveck_unpack_t0(mldsa_polyveck_t *t0, const uint8_t *r, int k)
{
    for (int i = 0; i < k; i++) {
        mldsa_polyt0_unpack(&t0->vec[i], r + i * MLDSA_POLYT0_PACKEDBYTES);
    }
}

/**
 * Pack secret vector s (coefficients in [-eta, eta])
 */
void mldsa_polyvecl_pack_eta(uint8_t *r, const mldsa_polyvecl_t *s, int l, int eta)
{
    size_t poly_bytes = (eta == 2) ? MLDSA_POLYETA_PACKEDBYTES_2 : MLDSA_POLYETA_PACKEDBYTES_4;
    
    for (int i = 0; i < l; i++) {
        mldsa_polyeta_pack(r + i * poly_bytes, &s->vec[i], eta);
    }
}

void mldsa_polyveck_pack_eta(uint8_t *r, const mldsa_polyveck_t *s, int k, int eta)
{
    size_t poly_bytes = (eta == 2) ? MLDSA_POLYETA_PACKEDBYTES_2 : MLDSA_POLYETA_PACKEDBYTES_4;
    
    for (int i = 0; i < k; i++) {
        mldsa_polyeta_pack(r + i * poly_bytes, &s->vec[i], eta);
    }
}

/**
 * Unpack secret vector s
 */
void mldsa_polyvecl_unpack_eta(mldsa_polyvecl_t *s, const uint8_t *r, int l, int eta)
{
    size_t poly_bytes = (eta == 2) ? MLDSA_POLYETA_PACKEDBYTES_2 : MLDSA_POLYETA_PACKEDBYTES_4;
    
    for (int i = 0; i < l; i++) {
        mldsa_polyeta_unpack(&s->vec[i], r + i * poly_bytes, eta);
    }
}

void mldsa_polyveck_unpack_eta(mldsa_polyveck_t *s, const uint8_t *r, int k, int eta)
{
    size_t poly_bytes = (eta == 2) ? MLDSA_POLYETA_PACKEDBYTES_2 : MLDSA_POLYETA_PACKEDBYTES_4;
    
    for (int i = 0; i < k; i++) {
        mldsa_polyeta_unpack(&s->vec[i], r + i * poly_bytes, eta);
    }
}

/**
 * Pack z vector
 */
void mldsa_polyvecl_pack_z(uint8_t *r, const mldsa_polyvecl_t *z, int l, int32_t gamma1)
{
    size_t poly_bytes = (gamma1 == (1 << 17)) ? MLDSA_POLYZ_PACKEDBYTES_17 : MLDSA_POLYZ_PACKEDBYTES_19;
    
    for (int i = 0; i < l; i++) {
        mldsa_polyz_pack(r + i * poly_bytes, &z->vec[i], gamma1);
    }
}

/**
 * Unpack z vector
 */
void mldsa_polyvecl_unpack_z(mldsa_polyvecl_t *z, const uint8_t *r, int l, int32_t gamma1)
{
    size_t poly_bytes = (gamma1 == (1 << 17)) ? MLDSA_POLYZ_PACKEDBYTES_17 : MLDSA_POLYZ_PACKEDBYTES_19;
    
    for (int i = 0; i < l; i++) {
        mldsa_polyz_unpack(&z->vec[i], r + i * poly_bytes, gamma1);
    }
}

/**
 * Pack w1 vector
 */
void mldsa_polyveck_pack_w1(uint8_t *r, const mldsa_polyveck_t *w1, int k, int32_t gamma2)
{
    size_t poly_bytes = (gamma2 == (MLDSA_Q - 1) / 88) ? MLDSA_POLYW1_PACKEDBYTES : 128;
    
    for (int i = 0; i < k; i++) {
        mldsa_polyw1_pack(r + i * poly_bytes, &w1->vec[i], gamma2);
    }
}

/* ===========================================================================
 * Key Packing Functions
 * ===========================================================================
 */

/**
 * Pack public key: pk = rho || t1
 */
void mldsa_pack_pk(uint8_t *pk,
                   const uint8_t rho[MLDSA_SEEDBYTES],
                   const mldsa_polyveck_t *t1,
                   int k)
{
    memcpy(pk, rho, MLDSA_SEEDBYTES);
    mldsa_polyveck_pack_t1(pk + MLDSA_SEEDBYTES, t1, k);
}

/**
 * Unpack public key
 */
void mldsa_unpack_pk(uint8_t rho[MLDSA_SEEDBYTES],
                     mldsa_polyveck_t *t1,
                     const uint8_t *pk,
                     int k)
{
    memcpy(rho, pk, MLDSA_SEEDBYTES);
    mldsa_polyveck_unpack_t1(t1, pk + MLDSA_SEEDBYTES, k);
}

/**
 * Pack secret key: sk = rho || K || tr || s1 || s2 || t0
 */
void mldsa_pack_sk(uint8_t *sk,
                   const uint8_t rho[MLDSA_SEEDBYTES],
                   const uint8_t tr[MLDSA_TRBYTES],
                   const uint8_t key[MLDSA_SEEDBYTES],
                   const mldsa_polyveck_t *t0,
                   const mldsa_polyvecl_t *s1,
                   const mldsa_polyveck_t *s2,
                   int k, int l, int eta)
{
    size_t offset = 0;
    size_t eta_bytes_l = (eta == 2) ? l * MLDSA_POLYETA_PACKEDBYTES_2 : l * MLDSA_POLYETA_PACKEDBYTES_4;
    size_t eta_bytes_k = (eta == 2) ? k * MLDSA_POLYETA_PACKEDBYTES_2 : k * MLDSA_POLYETA_PACKEDBYTES_4;
    
    memcpy(sk + offset, rho, MLDSA_SEEDBYTES);
    offset += MLDSA_SEEDBYTES;
    
    memcpy(sk + offset, key, MLDSA_SEEDBYTES);
    offset += MLDSA_SEEDBYTES;
    
    memcpy(sk + offset, tr, MLDSA_TRBYTES);
    offset += MLDSA_TRBYTES;
    
    mldsa_polyvecl_pack_eta(sk + offset, s1, l, eta);
    offset += eta_bytes_l;
    
    mldsa_polyveck_pack_eta(sk + offset, s2, k, eta);
    offset += eta_bytes_k;
    
    mldsa_polyveck_pack_t0(sk + offset, t0, k);
}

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
                     int k, int l, int eta)
{
    size_t offset = 0;
    size_t eta_bytes_l = (eta == 2) ? l * MLDSA_POLYETA_PACKEDBYTES_2 : l * MLDSA_POLYETA_PACKEDBYTES_4;
    size_t eta_bytes_k = (eta == 2) ? k * MLDSA_POLYETA_PACKEDBYTES_2 : k * MLDSA_POLYETA_PACKEDBYTES_4;
    
    memcpy(rho, sk + offset, MLDSA_SEEDBYTES);
    offset += MLDSA_SEEDBYTES;
    
    memcpy(key, sk + offset, MLDSA_SEEDBYTES);
    offset += MLDSA_SEEDBYTES;
    
    memcpy(tr, sk + offset, MLDSA_TRBYTES);
    offset += MLDSA_TRBYTES;
    
    mldsa_polyvecl_unpack_eta(s1, sk + offset, l, eta);
    offset += eta_bytes_l;
    
    mldsa_polyveck_unpack_eta(s2, sk + offset, k, eta);
    offset += eta_bytes_k;
    
    mldsa_polyveck_unpack_t0(t0, sk + offset, k);
}

/* ===========================================================================
 * Hint Encoding
 * ===========================================================================
 */

/**
 * Pack hint: sparse encoding with at most omega ones
 * Format: positions of ones, terminated by end markers
 */
void mldsa_pack_hint(uint8_t *r, const mldsa_polyveck_t *h, int k, int omega)
{
    unsigned int i, j, cnt;
    
    cnt = 0;
    for (i = 0; i < (unsigned int)k; i++) {
        for (j = 0; j < MLDSA_N; j++) {
            if (h->vec[i].coeffs[j] != 0) {
                r[cnt++] = j;
            }
        }
        r[omega + i] = cnt;
    }
    
    /* Zero remaining bytes */
    while (cnt < (unsigned int)omega) {
        r[cnt++] = 0;
    }
}

/**
 * Unpack hint
 * Returns -1 if hint encoding is malformed
 */
int mldsa_unpack_hint(mldsa_polyveck_t *h, const uint8_t *r, int k, int omega)
{
    unsigned int i, j, cnt;
    
    /* Initialize h to zero */
    for (i = 0; i < (unsigned int)k; i++) {
        for (j = 0; j < MLDSA_N; j++) {
            h->vec[i].coeffs[j] = 0;
        }
    }
    
    cnt = 0;
    for (i = 0; i < (unsigned int)k; i++) {
        /* Check for increasing order */
        if (r[omega + i] < cnt || r[omega + i] > (unsigned int)omega) {
            return -1;
        }
        
        for (j = cnt; j < r[omega + i]; j++) {
            /* Check for increasing order within polynomial */
            if (j > cnt && r[j] <= r[j - 1]) {
                return -1;
            }
            h->vec[i].coeffs[r[j]] = 1;
        }
        cnt = r[omega + i];
    }
    
    /* Check that remaining bytes are zero */
    for (j = cnt; j < (unsigned int)omega; j++) {
        if (r[j] != 0) {
            return -1;
        }
    }
    
    return 0;
}
