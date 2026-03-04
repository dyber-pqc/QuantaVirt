/* ===========================================================================
 * QuantaVirt Hypervisor - AES-GCM Authenticated Encryption
 * File: pqc/crypto/aes_gcm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AES-256-GCM implementation for bulk encryption in the hypervisor.
 *
 * AES-GCM is used for:
 * - VM memory encryption (with ML-KEM derived keys)
 * - Disk image encryption
 * - Network tunnel encryption
 *
 * This software implementation can be replaced by QUAC100 hardware
 * acceleration when available.
 *
 * Reference: NIST SP 800-38D - GCM Mode
 * Reference: FIPS 197 - AES
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/string.h>
#include "sha3.h"  /* For secure_zero, secure_compare */

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define AES_BLOCK_SIZE      16
#define AES_256_KEY_SIZE    32
#define AES_256_ROUNDS      14
#define AES_256_KEY_WORDS   60  /* Expanded key size in 32-bit words */

#define GCM_IV_SIZE         12  /* Recommended IV size */
#define GCM_TAG_SIZE        16  /* Authentication tag size */

/* ===========================================================================
 * AES S-Box and Tables
 * ===========================================================================
 */

/* Forward S-Box */
static const uint8_t aes_sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

/* Round constants for key expansion */
static const uint8_t aes_rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * AES-256 context
 */
typedef struct {
    uint32_t round_keys[AES_256_KEY_WORDS];
    int rounds;
} aes_ctx_t;

/**
 * AES-GCM context
 */
typedef struct {
    aes_ctx_t aes;
    uint8_t h[AES_BLOCK_SIZE];      /* Hash subkey */
    uint8_t j0[AES_BLOCK_SIZE];     /* Pre-counter block */
    uint8_t counter[AES_BLOCK_SIZE];/* Current counter */
    uint8_t ghash[AES_BLOCK_SIZE];  /* GHASH accumulator */
    uint64_t aad_len;               /* AAD length in bits */
    uint64_t ct_len;                /* Ciphertext length in bits */
} aes_gcm_ctx_t;

/* ===========================================================================
 * AES Core Functions
 * ===========================================================================
 */

/**
 * Multiply in GF(2^8) for MixColumns
 */
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    uint8_t hi_bit;
    int i;
    
    for (i = 0; i < 8; i++) {
        if (b & 1) {
            p ^= a;
        }
        hi_bit = a & 0x80;
        a <<= 1;
        if (hi_bit) {
            a ^= 0x1b;  /* x^8 + x^4 + x^3 + x + 1 */
        }
        b >>= 1;
    }
    
    return p;
}

/**
 * AES-256 key expansion
 */
static void aes_key_expand(aes_ctx_t *ctx, const uint8_t key[AES_256_KEY_SIZE])
{
    uint32_t *w = ctx->round_keys;
    uint32_t temp;
    int i;
    
    ctx->rounds = AES_256_ROUNDS;

    /* Copy key to first 8 words */
    for (i = 0; i < 8; i++) {
        w[i] = ((uint32_t)key[4*i] << 24) |
               ((uint32_t)key[4*i + 1] << 16) |
               ((uint32_t)key[4*i + 2] << 8) |
               ((uint32_t)key[4*i + 3]);
    }

    /* Expand key */
    for (i = 8; i < AES_256_KEY_WORDS; i++) {
        temp = w[i - 1];
        
        if (i % 8 == 0) {
            /* RotWord + SubWord + Rcon */
            temp = ((uint32_t)aes_sbox[(temp >> 16) & 0xff] << 24) |
                   ((uint32_t)aes_sbox[(temp >> 8) & 0xff] << 16) |
                   ((uint32_t)aes_sbox[temp & 0xff] << 8) |
                   ((uint32_t)aes_sbox[(temp >> 24) & 0xff]);
            temp ^= ((uint32_t)aes_rcon[i / 8] << 24);
        } else if (i % 8 == 4) {
            /* SubWord only */
            temp = ((uint32_t)aes_sbox[(temp >> 24) & 0xff] << 24) |
                   ((uint32_t)aes_sbox[(temp >> 16) & 0xff] << 16) |
                   ((uint32_t)aes_sbox[(temp >> 8) & 0xff] << 8) |
                   ((uint32_t)aes_sbox[temp & 0xff]);
        }
        
        w[i] = w[i - 8] ^ temp;
    }
}

/**
 * Add round key
 */
static void aes_add_round_key(uint8_t state[16], const uint32_t *rk)
{
    int i;
    for (i = 0; i < 4; i++) {
        state[4*i]     ^= (rk[i] >> 24) & 0xff;
        state[4*i + 1] ^= (rk[i] >> 16) & 0xff;
        state[4*i + 2] ^= (rk[i] >> 8) & 0xff;
        state[4*i + 3] ^= rk[i] & 0xff;
    }
}

/**
 * SubBytes
 */
static void aes_sub_bytes(uint8_t state[16])
{
    int i;
    for (i = 0; i < 16; i++) {
        state[i] = aes_sbox[state[i]];
    }
}

/**
 * ShiftRows
 */
static void aes_shift_rows(uint8_t state[16])
{
    uint8_t temp;
    
    /* Row 1: shift left by 1 */
    temp = state[1];
    state[1] = state[5];
    state[5] = state[9];
    state[9] = state[13];
    state[13] = temp;
    
    /* Row 2: shift left by 2 */
    temp = state[2];
    state[2] = state[10];
    state[10] = temp;
    temp = state[6];
    state[6] = state[14];
    state[14] = temp;
    
    /* Row 3: shift left by 3 (= shift right by 1) */
    temp = state[15];
    state[15] = state[11];
    state[11] = state[7];
    state[7] = state[3];
    state[3] = temp;
}

/**
 * MixColumns
 */
static void aes_mix_columns(uint8_t state[16])
{
    int i;
    uint8_t a, b, c, d;
    
    for (i = 0; i < 4; i++) {
        a = state[4*i];
        b = state[4*i + 1];
        c = state[4*i + 2];
        d = state[4*i + 3];
        
        state[4*i]     = gf_mul(a, 2) ^ gf_mul(b, 3) ^ c ^ d;
        state[4*i + 1] = a ^ gf_mul(b, 2) ^ gf_mul(c, 3) ^ d;
        state[4*i + 2] = a ^ b ^ gf_mul(c, 2) ^ gf_mul(d, 3);
        state[4*i + 3] = gf_mul(a, 3) ^ b ^ c ^ gf_mul(d, 2);
    }
}

/**
 * AES-256 encrypt single block
 */
static void aes_encrypt_block(const aes_ctx_t *ctx, 
                              const uint8_t in[16], 
                              uint8_t out[16])
{
    uint8_t state[16];
    int round;
    const uint32_t *rk = ctx->round_keys;

    /* Copy input to state */
    memcpy(state, in, 16);

    /* Initial round key addition */
    aes_add_round_key(state, rk);
    rk += 4;

    /* Main rounds */
    for (round = 1; round < ctx->rounds; round++) {
        aes_sub_bytes(state);
        aes_shift_rows(state);
        aes_mix_columns(state);
        aes_add_round_key(state, rk);
        rk += 4;
    }

    /* Final round (no MixColumns) */
    aes_sub_bytes(state);
    aes_shift_rows(state);
    aes_add_round_key(state, rk);

    /* Copy state to output */
    memcpy(out, state, 16);
}

/* ===========================================================================
 * GCM Functions (GHASH)
 * ===========================================================================
 */

/**
 * Multiply in GF(2^128) for GHASH
 * Uses the GCM polynomial: x^128 + x^7 + x^2 + x + 1
 */
static void gcm_gf_mult(const uint8_t x[16], const uint8_t y[16], uint8_t out[16])
{
    uint8_t v[16];
    uint8_t z[16] = {0};
    int i, j;
    uint8_t mask;

    memcpy(v, y, 16);

    for (i = 0; i < 16; i++) {
        for (j = 0; j < 8; j++) {
            mask = (x[i] >> (7 - j)) & 1;
            
            /* If bit is set, XOR v into z */
            if (mask) {
                int k;
                for (k = 0; k < 16; k++) {
                    z[k] ^= v[k];
                }
            }

            /* v = v * x (multiply by polynomial) */
            mask = v[15] & 1;  /* Save LSB */
            
            /* Shift right by 1 */
            for (int k = 15; k > 0; k--) {
                v[k] = (v[k] >> 1) | (v[k-1] << 7);
            }
            v[0] >>= 1;
            
            /* If LSB was 1, XOR with R (0xe1 || 0^120) */
            if (mask) {
                v[0] ^= 0xe1;
            }
        }
    }

    memcpy(out, z, 16);
}

/**
 * GHASH function
 */
static void gcm_ghash(const uint8_t h[16], 
                      const uint8_t *data, size_t len,
                      uint8_t out[16])
{
    uint8_t block[16];
    size_t i;

    while (len >= 16) {
        /* XOR block with current hash */
        for (i = 0; i < 16; i++) {
            out[i] ^= data[i];
        }
        /* Multiply by H */
        gcm_gf_mult(out, h, out);
        
        data += 16;
        len -= 16;
    }

    /* Handle partial block */
    if (len > 0) {
        memset(block, 0, 16);
        memcpy(block, data, len);
        
        for (i = 0; i < 16; i++) {
            out[i] ^= block[i];
        }
        gcm_gf_mult(out, h, out);
    }
}

/**
 * Increment counter (32-bit, big-endian)
 */
static void gcm_inc_counter(uint8_t counter[16])
{
    int i;
    for (i = 15; i >= 12; i--) {
        counter[i]++;
        if (counter[i] != 0) {
            break;
        }
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize AES-GCM context with key
 *
 * @param ctx       GCM context to initialize
 * @param key       256-bit key
 * @return          0 on success
 */
int aes_gcm_init(aes_gcm_ctx_t *ctx, const uint8_t key[AES_256_KEY_SIZE])
{
    uint8_t zero[16] = {0};

    memset(ctx, 0, sizeof(*ctx));
    
    /* Expand AES key */
    aes_key_expand(&ctx->aes, key);
    
    /* Compute H = AES_K(0^128) */
    aes_encrypt_block(&ctx->aes, zero, ctx->h);
    
    return 0;
}

/**
 * Set IV and reset state for new operation
 *
 * @param ctx       GCM context
 * @param iv        Initialization vector (12 bytes recommended)
 * @param iv_len    IV length in bytes
 */
void aes_gcm_set_iv(aes_gcm_ctx_t *ctx, const uint8_t *iv, size_t iv_len)
{
    /* Reset state */
    memset(ctx->ghash, 0, 16);
    ctx->aad_len = 0;
    ctx->ct_len = 0;

    if (iv_len == 12) {
        /* Standard case: J0 = IV || 0^31 || 1 */
        memcpy(ctx->j0, iv, 12);
        ctx->j0[12] = 0;
        ctx->j0[13] = 0;
        ctx->j0[14] = 0;
        ctx->j0[15] = 1;
    } else {
        /* Non-standard IV: J0 = GHASH(IV || 0^s || len64(IV)) */
        uint8_t len_block[16] = {0};
        uint64_t iv_bits = iv_len * 8;
        
        memset(ctx->j0, 0, 16);
        gcm_ghash(ctx->h, iv, iv_len, ctx->j0);
        
        /* Append length */
        len_block[8]  = (iv_bits >> 56) & 0xff;
        len_block[9]  = (iv_bits >> 48) & 0xff;
        len_block[10] = (iv_bits >> 40) & 0xff;
        len_block[11] = (iv_bits >> 32) & 0xff;
        len_block[12] = (iv_bits >> 24) & 0xff;
        len_block[13] = (iv_bits >> 16) & 0xff;
        len_block[14] = (iv_bits >> 8) & 0xff;
        len_block[15] = iv_bits & 0xff;
        
        gcm_ghash(ctx->h, len_block, 16, ctx->j0);
    }

    /* Set counter to J0 + 1 */
    memcpy(ctx->counter, ctx->j0, 16);
    gcm_inc_counter(ctx->counter);
}

/**
 * Process Additional Authenticated Data (AAD)
 *
 * @param ctx       GCM context
 * @param aad       Additional data to authenticate
 * @param aad_len   Length of AAD
 */
void aes_gcm_aad(aes_gcm_ctx_t *ctx, const uint8_t *aad, size_t aad_len)
{
    gcm_ghash(ctx->h, aad, aad_len, ctx->ghash);
    ctx->aad_len += aad_len * 8;
}

/**
 * Encrypt data
 *
 * @param ctx       GCM context
 * @param plaintext Input plaintext
 * @param ciphertext Output ciphertext (same size as plaintext)
 * @param len       Data length
 */
void aes_gcm_encrypt(aes_gcm_ctx_t *ctx,
                     const uint8_t *plaintext,
                     uint8_t *ciphertext,
                     size_t len)
{
    uint8_t keystream[16];
    size_t i;

    while (len > 0) {
        size_t block_len = (len >= 16) ? 16 : len;
        
        /* Generate keystream block */
        aes_encrypt_block(&ctx->aes, ctx->counter, keystream);
        gcm_inc_counter(ctx->counter);
        
        /* XOR with plaintext */
        for (i = 0; i < block_len; i++) {
            ciphertext[i] = plaintext[i] ^ keystream[i];
        }
        
        /* Update GHASH with ciphertext */
        if (block_len == 16) {
            uint8_t temp[16];
            for (i = 0; i < 16; i++) {
                ctx->ghash[i] ^= ciphertext[i];
            }
            gcm_gf_mult(ctx->ghash, ctx->h, ctx->ghash);
        } else {
            uint8_t block[16] = {0};
            memcpy(block, ciphertext, block_len);
            for (i = 0; i < 16; i++) {
                ctx->ghash[i] ^= block[i];
            }
            gcm_gf_mult(ctx->ghash, ctx->h, ctx->ghash);
        }
        
        ctx->ct_len += block_len * 8;
        plaintext += block_len;
        ciphertext += block_len;
        len -= block_len;
    }
}

/**
 * Decrypt data
 *
 * @param ctx       GCM context
 * @param ciphertext Input ciphertext
 * @param plaintext Output plaintext (same size as ciphertext)
 * @param len       Data length
 */
void aes_gcm_decrypt(aes_gcm_ctx_t *ctx,
                     const uint8_t *ciphertext,
                     uint8_t *plaintext,
                     size_t len)
{
    uint8_t keystream[16];
    size_t i;

    while (len > 0) {
        size_t block_len = (len >= 16) ? 16 : len;
        
        /* Update GHASH with ciphertext (before decryption) */
        if (block_len == 16) {
            for (i = 0; i < 16; i++) {
                ctx->ghash[i] ^= ciphertext[i];
            }
            gcm_gf_mult(ctx->ghash, ctx->h, ctx->ghash);
        } else {
            uint8_t block[16] = {0};
            memcpy(block, ciphertext, block_len);
            for (i = 0; i < 16; i++) {
                ctx->ghash[i] ^= block[i];
            }
            gcm_gf_mult(ctx->ghash, ctx->h, ctx->ghash);
        }
        
        /* Generate keystream block */
        aes_encrypt_block(&ctx->aes, ctx->counter, keystream);
        gcm_inc_counter(ctx->counter);
        
        /* XOR with ciphertext */
        for (i = 0; i < block_len; i++) {
            plaintext[i] = ciphertext[i] ^ keystream[i];
        }
        
        ctx->ct_len += block_len * 8;
        ciphertext += block_len;
        plaintext += block_len;
        len -= block_len;
    }
}

/**
 * Finalize and produce authentication tag
 *
 * @param ctx       GCM context
 * @param tag       Output authentication tag (16 bytes)
 */
void aes_gcm_final(aes_gcm_ctx_t *ctx, uint8_t tag[GCM_TAG_SIZE])
{
    uint8_t len_block[16];
    uint8_t s[16];
    int i;

    /* Construct length block: len(A) || len(C) */
    len_block[0]  = (ctx->aad_len >> 56) & 0xff;
    len_block[1]  = (ctx->aad_len >> 48) & 0xff;
    len_block[2]  = (ctx->aad_len >> 40) & 0xff;
    len_block[3]  = (ctx->aad_len >> 32) & 0xff;
    len_block[4]  = (ctx->aad_len >> 24) & 0xff;
    len_block[5]  = (ctx->aad_len >> 16) & 0xff;
    len_block[6]  = (ctx->aad_len >> 8) & 0xff;
    len_block[7]  = ctx->aad_len & 0xff;
    len_block[8]  = (ctx->ct_len >> 56) & 0xff;
    len_block[9]  = (ctx->ct_len >> 48) & 0xff;
    len_block[10] = (ctx->ct_len >> 40) & 0xff;
    len_block[11] = (ctx->ct_len >> 32) & 0xff;
    len_block[12] = (ctx->ct_len >> 24) & 0xff;
    len_block[13] = (ctx->ct_len >> 16) & 0xff;
    len_block[14] = (ctx->ct_len >> 8) & 0xff;
    len_block[15] = ctx->ct_len & 0xff;

    /* Final GHASH: S = GHASH(A || C || len(A) || len(C)) */
    for (i = 0; i < 16; i++) {
        ctx->ghash[i] ^= len_block[i];
    }
    gcm_gf_mult(ctx->ghash, ctx->h, s);

    /* T = S XOR E_K(J0) */
    aes_encrypt_block(&ctx->aes, ctx->j0, tag);
    for (i = 0; i < 16; i++) {
        tag[i] ^= s[i];
    }
}

/**
 * Verify authentication tag
 *
 * @param ctx           GCM context
 * @param expected_tag  Expected tag
 * @return              0 if valid, -1 if invalid
 */
int aes_gcm_verify(aes_gcm_ctx_t *ctx, const uint8_t expected_tag[GCM_TAG_SIZE])
{
    uint8_t computed_tag[GCM_TAG_SIZE];
    
    aes_gcm_final(ctx, computed_tag);
    
    if (secure_compare(computed_tag, expected_tag, GCM_TAG_SIZE) != 0) {
        return -1;  /* Invalid */
    }
    
    return 0;  /* Valid */
}

/**
 * Clear sensitive data from context
 */
void aes_gcm_clear(aes_gcm_ctx_t *ctx)
{
    secure_zero(ctx, sizeof(*ctx));
}

/* ===========================================================================
 * One-Shot Functions
 * ===========================================================================
 */

/**
 * One-shot AES-GCM encryption
 *
 * @param key           256-bit key
 * @param iv            Initialization vector
 * @param iv_len        IV length (12 bytes recommended)
 * @param aad           Additional authenticated data (can be NULL)
 * @param aad_len       AAD length
 * @param plaintext     Input plaintext
 * @param ciphertext    Output ciphertext
 * @param len           Data length
 * @param tag           Output authentication tag (16 bytes)
 * @return              0 on success
 */
int aes_gcm_encrypt_full(const uint8_t key[AES_256_KEY_SIZE],
                         const uint8_t *iv, size_t iv_len,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plaintext,
                         uint8_t *ciphertext, size_t len,
                         uint8_t tag[GCM_TAG_SIZE])
{
    aes_gcm_ctx_t ctx;
    
    aes_gcm_init(&ctx, key);
    aes_gcm_set_iv(&ctx, iv, iv_len);
    
    if (aad && aad_len > 0) {
        aes_gcm_aad(&ctx, aad, aad_len);
    }
    
    aes_gcm_encrypt(&ctx, plaintext, ciphertext, len);
    aes_gcm_final(&ctx, tag);
    aes_gcm_clear(&ctx);
    
    return 0;
}

/**
 * One-shot AES-GCM decryption with verification
 *
 * @param key           256-bit key
 * @param iv            Initialization vector
 * @param iv_len        IV length
 * @param aad           Additional authenticated data (can be NULL)
 * @param aad_len       AAD length
 * @param ciphertext    Input ciphertext
 * @param plaintext     Output plaintext
 * @param len           Data length
 * @param tag           Authentication tag to verify
 * @return              0 on success, -1 if tag invalid
 */
int aes_gcm_decrypt_full(const uint8_t key[AES_256_KEY_SIZE],
                         const uint8_t *iv, size_t iv_len,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ciphertext,
                         uint8_t *plaintext, size_t len,
                         const uint8_t tag[GCM_TAG_SIZE])
{
    aes_gcm_ctx_t ctx;
    int result;
    
    aes_gcm_init(&ctx, key);
    aes_gcm_set_iv(&ctx, iv, iv_len);
    
    if (aad && aad_len > 0) {
        aes_gcm_aad(&ctx, aad, aad_len);
    }
    
    aes_gcm_decrypt(&ctx, ciphertext, plaintext, len);
    result = aes_gcm_verify(&ctx, tag);
    
    /* If verification fails, zero the plaintext */
    if (result != 0) {
        secure_zero(plaintext, len);
    }
    
    aes_gcm_clear(&ctx);
    
    return result;
}
