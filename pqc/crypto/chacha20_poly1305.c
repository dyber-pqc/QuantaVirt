/* ===========================================================================
 * QuantaVirt Hypervisor - ChaCha20-Poly1305 AEAD
 * File: pqc/crypto/chacha20_poly1305.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ChaCha20-Poly1305 Authenticated Encryption with Associated Data (AEAD).
 *
 * This provides an alternative to AES-GCM that:
 * - Doesn't require hardware AES acceleration
 * - Is resistant to timing attacks by design
 * - Performs well in software on all platforms
 *
 * Used for:
 * - Network tunnel encryption
 * - Live migration streams
 * - Alternative to AES-GCM when preferred
 *
 * References:
 * - RFC 8439: ChaCha20 and Poly1305 for IETF Protocols
 * - RFC 7905: ChaCha20-Poly1305 Cipher Suites for TLS
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/string.h>
#include "sha3.h"  /* For secure_zero, secure_compare */

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CHACHA20_KEY_SIZE       32
#define CHACHA20_NONCE_SIZE     12
#define CHACHA20_BLOCK_SIZE     64
#define CHACHA20_STATE_WORDS    16

#define POLY1305_KEY_SIZE       32
#define POLY1305_TAG_SIZE       16
#define POLY1305_BLOCK_SIZE     16

/* ChaCha20 initial constants: "expand 32-byte k" */
#define CHACHA20_CONST0         0x61707865
#define CHACHA20_CONST1         0x3320646e
#define CHACHA20_CONST2         0x79622d32
#define CHACHA20_CONST3         0x6b206574

/* ===========================================================================
 * Utility Macros
 * ===========================================================================
 */

/* 32-bit rotation */
#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

/* Little-endian load/store */
#define U8TO32_LE(p) \
    (((uint32_t)(p)[0]) | \
     ((uint32_t)(p)[1] << 8) | \
     ((uint32_t)(p)[2] << 16) | \
     ((uint32_t)(p)[3] << 24))

#define U32TO8_LE(p, v) do { \
    (p)[0] = (uint8_t)((v)); \
    (p)[1] = (uint8_t)((v) >> 8); \
    (p)[2] = (uint8_t)((v) >> 16); \
    (p)[3] = (uint8_t)((v) >> 24); \
} while(0)

#define U8TO64_LE(p) \
    (((uint64_t)(p)[0]) | \
     ((uint64_t)(p)[1] << 8) | \
     ((uint64_t)(p)[2] << 16) | \
     ((uint64_t)(p)[3] << 24) | \
     ((uint64_t)(p)[4] << 32) | \
     ((uint64_t)(p)[5] << 40) | \
     ((uint64_t)(p)[6] << 48) | \
     ((uint64_t)(p)[7] << 56))

#define U64TO8_LE(p, v) do { \
    (p)[0] = (uint8_t)((v)); \
    (p)[1] = (uint8_t)((v) >> 8); \
    (p)[2] = (uint8_t)((v) >> 16); \
    (p)[3] = (uint8_t)((v) >> 24); \
    (p)[4] = (uint8_t)((v) >> 32); \
    (p)[5] = (uint8_t)((v) >> 40); \
    (p)[6] = (uint8_t)((v) >> 48); \
    (p)[7] = (uint8_t)((v) >> 56); \
} while(0)

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * ChaCha20 context
 */
typedef struct {
    uint32_t state[CHACHA20_STATE_WORDS];
} chacha20_ctx_t;

/**
 * Poly1305 context
 */
typedef struct {
    /* r clamped */
    uint32_t r[5];
    /* h accumulator */
    uint32_t h[5];
    /* s = r * key */
    uint32_t s[4];
    /* partial block buffer */
    uint8_t buffer[POLY1305_BLOCK_SIZE];
    size_t buffer_len;
} poly1305_ctx_t;

/**
 * ChaCha20-Poly1305 AEAD context
 */
typedef struct {
    chacha20_ctx_t chacha;
    poly1305_ctx_t poly;
    uint64_t aad_len;
    uint64_t ct_len;
    uint8_t poly_key[POLY1305_KEY_SIZE];
    bool finalized;
} chacha20_poly1305_ctx_t;

/* ===========================================================================
 * ChaCha20 Implementation
 * ===========================================================================
 */

/**
 * ChaCha20 quarter round
 */
static void chacha20_quarterround(uint32_t *a, uint32_t *b, 
                                   uint32_t *c, uint32_t *d)
{
    *a += *b; *d ^= *a; *d = ROTL32(*d, 16);
    *c += *d; *b ^= *c; *b = ROTL32(*b, 12);
    *a += *b; *d ^= *a; *d = ROTL32(*d, 8);
    *c += *d; *b ^= *c; *b = ROTL32(*b, 7);
}

/**
 * ChaCha20 block function
 */
static void chacha20_block(const uint32_t input[16], uint32_t output[16])
{
    uint32_t x[16];
    int i;

    /* Copy input to working state */
    for (i = 0; i < 16; i++) {
        x[i] = input[i];
    }

    /* 20 rounds (10 double rounds) */
    for (i = 0; i < 10; i++) {
        /* Column rounds */
        chacha20_quarterround(&x[0], &x[4], &x[8],  &x[12]);
        chacha20_quarterround(&x[1], &x[5], &x[9],  &x[13]);
        chacha20_quarterround(&x[2], &x[6], &x[10], &x[14]);
        chacha20_quarterround(&x[3], &x[7], &x[11], &x[15]);
        
        /* Diagonal rounds */
        chacha20_quarterround(&x[0], &x[5], &x[10], &x[15]);
        chacha20_quarterround(&x[1], &x[6], &x[11], &x[12]);
        chacha20_quarterround(&x[2], &x[7], &x[8],  &x[13]);
        chacha20_quarterround(&x[3], &x[4], &x[9],  &x[14]);
    }

    /* Add original input to output */
    for (i = 0; i < 16; i++) {
        output[i] = x[i] + input[i];
    }
}

/**
 * Initialize ChaCha20 with key and nonce
 */
static void chacha20_init(chacha20_ctx_t *ctx,
                          const uint8_t key[CHACHA20_KEY_SIZE],
                          const uint8_t nonce[CHACHA20_NONCE_SIZE],
                          uint32_t counter)
{
    /* Constants */
    ctx->state[0] = CHACHA20_CONST0;
    ctx->state[1] = CHACHA20_CONST1;
    ctx->state[2] = CHACHA20_CONST2;
    ctx->state[3] = CHACHA20_CONST3;

    /* Key (8 words) */
    ctx->state[4]  = U8TO32_LE(key);
    ctx->state[5]  = U8TO32_LE(key + 4);
    ctx->state[6]  = U8TO32_LE(key + 8);
    ctx->state[7]  = U8TO32_LE(key + 12);
    ctx->state[8]  = U8TO32_LE(key + 16);
    ctx->state[9]  = U8TO32_LE(key + 20);
    ctx->state[10] = U8TO32_LE(key + 24);
    ctx->state[11] = U8TO32_LE(key + 28);

    /* Counter */
    ctx->state[12] = counter;

    /* Nonce (3 words) */
    ctx->state[13] = U8TO32_LE(nonce);
    ctx->state[14] = U8TO32_LE(nonce + 4);
    ctx->state[15] = U8TO32_LE(nonce + 8);
}

/**
 * Generate keystream and XOR with data
 */
static void chacha20_encrypt(chacha20_ctx_t *ctx,
                             const uint8_t *input,
                             uint8_t *output,
                             size_t len)
{
    uint32_t keystream[16];
    uint8_t ks_bytes[64];
    size_t i, j;

    while (len > 0) {
        /* Generate keystream block */
        chacha20_block(ctx->state, keystream);

        /* Convert to bytes */
        for (i = 0; i < 16; i++) {
            U32TO8_LE(ks_bytes + 4*i, keystream[i]);
        }

        /* XOR with input */
        size_t block_len = (len >= 64) ? 64 : len;
        for (j = 0; j < block_len; j++) {
            output[j] = input[j] ^ ks_bytes[j];
        }

        /* Increment counter */
        ctx->state[12]++;

        input += block_len;
        output += block_len;
        len -= block_len;
    }

    secure_zero(keystream, sizeof(keystream));
    secure_zero(ks_bytes, sizeof(ks_bytes));
}

/* ===========================================================================
 * Poly1305 Implementation
 * ===========================================================================
 */

/**
 * Clamp r value for Poly1305
 */
static void poly1305_clamp(uint8_t r[16])
{
    r[3]  &= 15;
    r[7]  &= 15;
    r[11] &= 15;
    r[15] &= 15;
    r[4]  &= 252;
    r[8]  &= 252;
    r[12] &= 252;
}

/**
 * Initialize Poly1305 with key
 */
static void poly1305_init(poly1305_ctx_t *ctx, const uint8_t key[32])
{
    uint8_t r[16];

    /* Copy and clamp r */
    memcpy(r, key, 16);
    poly1305_clamp(r);

    /* Load r into 26-bit limbs */
    ctx->r[0] = (U8TO32_LE(r +  0)) & 0x3ffffff;
    ctx->r[1] = (U8TO32_LE(r +  3) >> 2) & 0x3ffffff;
    ctx->r[2] = (U8TO32_LE(r +  6) >> 4) & 0x3ffffff;
    ctx->r[3] = (U8TO32_LE(r +  9) >> 6) & 0x3ffffff;
    ctx->r[4] = (U8TO32_LE(r + 12) >> 8) & 0x0fffff;

    /* Load s (second half of key) */
    ctx->s[0] = U8TO32_LE(key + 16);
    ctx->s[1] = U8TO32_LE(key + 20);
    ctx->s[2] = U8TO32_LE(key + 24);
    ctx->s[3] = U8TO32_LE(key + 28);

    /* Initialize h to zero */
    ctx->h[0] = 0;
    ctx->h[1] = 0;
    ctx->h[2] = 0;
    ctx->h[3] = 0;
    ctx->h[4] = 0;

    ctx->buffer_len = 0;
}

/**
 * Process a single Poly1305 block
 */
static void poly1305_block(poly1305_ctx_t *ctx, const uint8_t *m, uint32_t hibit)
{
    uint32_t r0, r1, r2, r3, r4;
    uint32_t s1, s2, s3, s4;
    uint32_t h0, h1, h2, h3, h4;
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    r0 = ctx->r[0];
    r1 = ctx->r[1];
    r2 = ctx->r[2];
    r3 = ctx->r[3];
    r4 = ctx->r[4];

    s1 = r1 * 5;
    s2 = r2 * 5;
    s3 = r3 * 5;
    s4 = r4 * 5;

    h0 = ctx->h[0];
    h1 = ctx->h[1];
    h2 = ctx->h[2];
    h3 = ctx->h[3];
    h4 = ctx->h[4];

    /* h += m */
    h0 += (U8TO32_LE(m +  0)) & 0x3ffffff;
    h1 += (U8TO32_LE(m +  3) >> 2) & 0x3ffffff;
    h2 += (U8TO32_LE(m +  6) >> 4) & 0x3ffffff;
    h3 += (U8TO32_LE(m +  9) >> 6) & 0x3ffffff;
    h4 += (U8TO32_LE(m + 12) >> 8) | (hibit << 24);

    /* h *= r */
    d0 = ((uint64_t)h0 * r0) + ((uint64_t)h1 * s4) + ((uint64_t)h2 * s3) + 
         ((uint64_t)h3 * s2) + ((uint64_t)h4 * s1);
    d1 = ((uint64_t)h0 * r1) + ((uint64_t)h1 * r0) + ((uint64_t)h2 * s4) + 
         ((uint64_t)h3 * s3) + ((uint64_t)h4 * s2);
    d2 = ((uint64_t)h0 * r2) + ((uint64_t)h1 * r1) + ((uint64_t)h2 * r0) + 
         ((uint64_t)h3 * s4) + ((uint64_t)h4 * s3);
    d3 = ((uint64_t)h0 * r3) + ((uint64_t)h1 * r2) + ((uint64_t)h2 * r1) + 
         ((uint64_t)h3 * r0) + ((uint64_t)h4 * s4);
    d4 = ((uint64_t)h0 * r4) + ((uint64_t)h1 * r3) + ((uint64_t)h2 * r2) + 
         ((uint64_t)h3 * r1) + ((uint64_t)h4 * r0);

    /* Partial reduction mod 2^130 - 5 */
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
    h0 += c * 5; c = (h0 >> 26); h0 = h0 & 0x3ffffff;
    h1 += c;

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

/**
 * Update Poly1305 with data
 */
static void poly1305_update(poly1305_ctx_t *ctx, const uint8_t *m, size_t len)
{
    size_t i;

    /* Handle buffered data */
    if (ctx->buffer_len > 0) {
        size_t want = POLY1305_BLOCK_SIZE - ctx->buffer_len;
        if (len < want) {
            memcpy(ctx->buffer + ctx->buffer_len, m, len);
            ctx->buffer_len += len;
            return;
        }
        memcpy(ctx->buffer + ctx->buffer_len, m, want);
        poly1305_block(ctx, ctx->buffer, 1);
        m += want;
        len -= want;
        ctx->buffer_len = 0;
    }

    /* Process full blocks */
    while (len >= POLY1305_BLOCK_SIZE) {
        poly1305_block(ctx, m, 1);
        m += POLY1305_BLOCK_SIZE;
        len -= POLY1305_BLOCK_SIZE;
    }

    /* Buffer remaining */
    if (len > 0) {
        memcpy(ctx->buffer, m, len);
        ctx->buffer_len = len;
    }
}

/**
 * Finalize Poly1305 and produce tag
 */
static void poly1305_final(poly1305_ctx_t *ctx, uint8_t tag[16])
{
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4;
    uint64_t f;
    uint32_t mask;

    /* Process remaining bytes */
    if (ctx->buffer_len > 0) {
        ctx->buffer[ctx->buffer_len] = 1;
        memset(ctx->buffer + ctx->buffer_len + 1, 0, 
               POLY1305_BLOCK_SIZE - ctx->buffer_len - 1);
        poly1305_block(ctx, ctx->buffer, 0);
    }

    /* Full carry */
    h0 = ctx->h[0];
    h1 = ctx->h[1];
    h2 = ctx->h[2];
    h3 = ctx->h[3];
    h4 = ctx->h[4];

    c = h1 >> 26; h1 = h1 & 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 = h2 & 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 = h3 & 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 = h4 & 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 = h0 & 0x3ffffff;
    h1 += c;

    /* Compute h + -p */
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1 << 26);

    /* Select h if h < p, else g */
    mask = (g4 >> 31) - 1;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* h = h % (2^128) */
    h0 = ((h0) | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;

    /* h = (h + s) % 2^128 */
    f = (uint64_t)h0 + ctx->s[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + ctx->s[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + ctx->s[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + ctx->s[3] + (f >> 32); h3 = (uint32_t)f;

    /* Output */
    U32TO8_LE(tag + 0, h0);
    U32TO8_LE(tag + 4, h1);
    U32TO8_LE(tag + 8, h2);
    U32TO8_LE(tag + 12, h3);
}

/* ===========================================================================
 * ChaCha20-Poly1305 AEAD Implementation
 * ===========================================================================
 */

/**
 * Pad to 16-byte boundary with zeros for Poly1305
 */
static void pad16(poly1305_ctx_t *poly, size_t len)
{
    static const uint8_t zeros[16] = {0};
    size_t pad_len = (16 - (len & 15)) & 15;
    if (pad_len > 0) {
        poly1305_update(poly, zeros, pad_len);
    }
}

/**
 * Initialize ChaCha20-Poly1305 context
 *
 * @param ctx   Context to initialize
 * @param key   256-bit key
 * @param nonce 96-bit nonce (12 bytes)
 * @return      0 on success
 */
int chacha20_poly1305_init(chacha20_poly1305_ctx_t *ctx,
                           const uint8_t key[CHACHA20_KEY_SIZE],
                           const uint8_t nonce[CHACHA20_NONCE_SIZE])
{
    uint8_t poly_key_block[64];

    memset(ctx, 0, sizeof(*ctx));

    /* Generate Poly1305 key: first block of ChaCha20 with counter=0 */
    chacha20_init(&ctx->chacha, key, nonce, 0);
    memset(poly_key_block, 0, sizeof(poly_key_block));
    chacha20_encrypt(&ctx->chacha, poly_key_block, poly_key_block, 64);
    
    /* Use first 32 bytes as Poly1305 key */
    memcpy(ctx->poly_key, poly_key_block, 32);
    poly1305_init(&ctx->poly, ctx->poly_key);

    /* Re-initialize ChaCha20 with counter=1 for encryption */
    chacha20_init(&ctx->chacha, key, nonce, 1);

    ctx->aad_len = 0;
    ctx->ct_len = 0;
    ctx->finalized = false;

    secure_zero(poly_key_block, sizeof(poly_key_block));

    return 0;
}

/**
 * Process Additional Authenticated Data (AAD)
 *
 * @param ctx   Context
 * @param aad   Additional data
 * @param len   Length of AAD
 */
void chacha20_poly1305_aad(chacha20_poly1305_ctx_t *ctx,
                           const uint8_t *aad, size_t len)
{
    poly1305_update(&ctx->poly, aad, len);
    ctx->aad_len += len;
}

/**
 * Finalize AAD processing (call before encrypt/decrypt if AAD was used)
 */
void chacha20_poly1305_aad_final(chacha20_poly1305_ctx_t *ctx)
{
    pad16(&ctx->poly, ctx->aad_len);
}

/**
 * Encrypt data
 *
 * @param ctx       Context
 * @param plaintext Input plaintext
 * @param ciphertext Output ciphertext
 * @param len       Length
 */
void chacha20_poly1305_encrypt(chacha20_poly1305_ctx_t *ctx,
                               const uint8_t *plaintext,
                               uint8_t *ciphertext,
                               size_t len)
{
    /* Encrypt */
    chacha20_encrypt(&ctx->chacha, plaintext, ciphertext, len);
    
    /* Update Poly1305 with ciphertext */
    poly1305_update(&ctx->poly, ciphertext, len);
    ctx->ct_len += len;
}

/**
 * Decrypt data
 *
 * @param ctx       Context
 * @param ciphertext Input ciphertext
 * @param plaintext Output plaintext
 * @param len       Length
 */
void chacha20_poly1305_decrypt(chacha20_poly1305_ctx_t *ctx,
                               const uint8_t *ciphertext,
                               uint8_t *plaintext,
                               size_t len)
{
    /* Update Poly1305 with ciphertext first */
    poly1305_update(&ctx->poly, ciphertext, len);
    ctx->ct_len += len;
    
    /* Decrypt */
    chacha20_encrypt(&ctx->chacha, ciphertext, plaintext, len);
}

/**
 * Finalize and produce authentication tag
 *
 * @param ctx   Context
 * @param tag   Output tag (16 bytes)
 */
void chacha20_poly1305_final(chacha20_poly1305_ctx_t *ctx, 
                             uint8_t tag[POLY1305_TAG_SIZE])
{
    uint8_t len_block[16];

    /* Pad ciphertext */
    pad16(&ctx->poly, ctx->ct_len);

    /* Append lengths (little-endian, 64-bit each) */
    U64TO8_LE(len_block, ctx->aad_len);
    U64TO8_LE(len_block + 8, ctx->ct_len);
    poly1305_update(&ctx->poly, len_block, 16);

    /* Produce tag */
    poly1305_final(&ctx->poly, tag);
    ctx->finalized = true;
}

/**
 * Verify authentication tag
 *
 * @param ctx           Context
 * @param expected_tag  Expected tag
 * @return              0 if valid, -1 if invalid
 */
int chacha20_poly1305_verify(chacha20_poly1305_ctx_t *ctx,
                             const uint8_t expected_tag[POLY1305_TAG_SIZE])
{
    uint8_t computed_tag[POLY1305_TAG_SIZE];

    chacha20_poly1305_final(ctx, computed_tag);

    if (secure_compare(computed_tag, expected_tag, POLY1305_TAG_SIZE) != 0) {
        return -1;
    }

    return 0;
}

/**
 * Clear sensitive data from context
 */
void chacha20_poly1305_clear(chacha20_poly1305_ctx_t *ctx)
{
    secure_zero(ctx, sizeof(*ctx));
}

/* ===========================================================================
 * One-Shot Functions
 * ===========================================================================
 */

/**
 * One-shot ChaCha20-Poly1305 encryption
 *
 * @param key           256-bit key
 * @param nonce         96-bit nonce
 * @param aad           Additional authenticated data (can be NULL)
 * @param aad_len       AAD length
 * @param plaintext     Input plaintext
 * @param ciphertext    Output ciphertext
 * @param len           Data length
 * @param tag           Output authentication tag (16 bytes)
 * @return              0 on success
 */
int chacha20_poly1305_encrypt_full(const uint8_t key[CHACHA20_KEY_SIZE],
                                   const uint8_t nonce[CHACHA20_NONCE_SIZE],
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *plaintext,
                                   uint8_t *ciphertext, size_t len,
                                   uint8_t tag[POLY1305_TAG_SIZE])
{
    chacha20_poly1305_ctx_t ctx;

    chacha20_poly1305_init(&ctx, key, nonce);

    if (aad && aad_len > 0) {
        chacha20_poly1305_aad(&ctx, aad, aad_len);
        chacha20_poly1305_aad_final(&ctx);
    }

    chacha20_poly1305_encrypt(&ctx, plaintext, ciphertext, len);
    chacha20_poly1305_final(&ctx, tag);
    chacha20_poly1305_clear(&ctx);

    return 0;
}

/**
 * One-shot ChaCha20-Poly1305 decryption with verification
 *
 * @param key           256-bit key
 * @param nonce         96-bit nonce
 * @param aad           Additional authenticated data (can be NULL)
 * @param aad_len       AAD length
 * @param ciphertext    Input ciphertext
 * @param plaintext     Output plaintext
 * @param len           Data length
 * @param tag           Authentication tag to verify
 * @return              0 on success, -1 if tag invalid
 */
int chacha20_poly1305_decrypt_full(const uint8_t key[CHACHA20_KEY_SIZE],
                                   const uint8_t nonce[CHACHA20_NONCE_SIZE],
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *ciphertext,
                                   uint8_t *plaintext, size_t len,
                                   const uint8_t tag[POLY1305_TAG_SIZE])
{
    chacha20_poly1305_ctx_t ctx;
    int result;

    chacha20_poly1305_init(&ctx, key, nonce);

    if (aad && aad_len > 0) {
        chacha20_poly1305_aad(&ctx, aad, aad_len);
        chacha20_poly1305_aad_final(&ctx);
    }

    chacha20_poly1305_decrypt(&ctx, ciphertext, plaintext, len);
    result = chacha20_poly1305_verify(&ctx, tag);

    /* If verification fails, zero the plaintext */
    if (result != 0) {
        secure_zero(plaintext, len);
    }

    chacha20_poly1305_clear(&ctx);

    return result;
}

/* ===========================================================================
 * XChaCha20-Poly1305 (Extended Nonce)
 * Uses 192-bit (24-byte) nonce for better security with random nonces
 * ===========================================================================
 */

#define XCHACHA20_NONCE_SIZE    24

/**
 * HChaCha20 - Hash function to derive subkey
 */
static void hchacha20(const uint8_t key[32], const uint8_t nonce[16],
                      uint8_t out[32])
{
    uint32_t x[16];
    int i;

    /* Initialize state */
    x[0] = CHACHA20_CONST0;
    x[1] = CHACHA20_CONST1;
    x[2] = CHACHA20_CONST2;
    x[3] = CHACHA20_CONST3;
    
    for (i = 0; i < 8; i++) {
        x[4 + i] = U8TO32_LE(key + 4*i);
    }
    
    for (i = 0; i < 4; i++) {
        x[12 + i] = U8TO32_LE(nonce + 4*i);
    }

    /* 20 rounds */
    for (i = 0; i < 10; i++) {
        chacha20_quarterround(&x[0], &x[4], &x[8],  &x[12]);
        chacha20_quarterround(&x[1], &x[5], &x[9],  &x[13]);
        chacha20_quarterround(&x[2], &x[6], &x[10], &x[14]);
        chacha20_quarterround(&x[3], &x[7], &x[11], &x[15]);
        chacha20_quarterround(&x[0], &x[5], &x[10], &x[15]);
        chacha20_quarterround(&x[1], &x[6], &x[11], &x[12]);
        chacha20_quarterround(&x[2], &x[7], &x[8],  &x[13]);
        chacha20_quarterround(&x[3], &x[4], &x[9],  &x[14]);
    }

    /* Output first and last 128 bits */
    U32TO8_LE(out + 0, x[0]);
    U32TO8_LE(out + 4, x[1]);
    U32TO8_LE(out + 8, x[2]);
    U32TO8_LE(out + 12, x[3]);
    U32TO8_LE(out + 16, x[12]);
    U32TO8_LE(out + 20, x[13]);
    U32TO8_LE(out + 24, x[14]);
    U32TO8_LE(out + 28, x[15]);

    secure_zero(x, sizeof(x));
}

/**
 * XChaCha20-Poly1305 encryption
 *
 * @param key           256-bit key
 * @param nonce         192-bit nonce (24 bytes)
 * @param aad           Additional authenticated data
 * @param aad_len       AAD length
 * @param plaintext     Input plaintext
 * @param ciphertext    Output ciphertext
 * @param len           Data length
 * @param tag           Output authentication tag (16 bytes)
 * @return              0 on success
 */
int xchacha20_poly1305_encrypt(const uint8_t key[32],
                               const uint8_t nonce[XCHACHA20_NONCE_SIZE],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plaintext,
                               uint8_t *ciphertext, size_t len,
                               uint8_t tag[16])
{
    uint8_t subkey[32];
    uint8_t subnonce[12];

    /* Derive subkey using HChaCha20 */
    hchacha20(key, nonce, subkey);

    /* Create 12-byte nonce: 0x00000000 || nonce[16..23] */
    memset(subnonce, 0, 4);
    memcpy(subnonce + 4, nonce + 16, 8);

    /* Use regular ChaCha20-Poly1305 with derived key */
    int result = chacha20_poly1305_encrypt_full(subkey, subnonce,
                                                 aad, aad_len,
                                                 plaintext, ciphertext, len,
                                                 tag);

    secure_zero(subkey, sizeof(subkey));
    return result;
}

/**
 * XChaCha20-Poly1305 decryption
 */
int xchacha20_poly1305_decrypt(const uint8_t key[32],
                               const uint8_t nonce[XCHACHA20_NONCE_SIZE],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ciphertext,
                               uint8_t *plaintext, size_t len,
                               const uint8_t tag[16])
{
    uint8_t subkey[32];
    uint8_t subnonce[12];

    /* Derive subkey using HChaCha20 */
    hchacha20(key, nonce, subkey);

    /* Create 12-byte nonce */
    memset(subnonce, 0, 4);
    memcpy(subnonce + 4, nonce + 16, 8);

    /* Use regular ChaCha20-Poly1305 */
    int result = chacha20_poly1305_decrypt_full(subkey, subnonce,
                                                 aad, aad_len,
                                                 ciphertext, plaintext, len,
                                                 tag);

    secure_zero(subkey, sizeof(subkey));
    return result;
}
