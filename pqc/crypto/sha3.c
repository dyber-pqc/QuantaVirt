/* ===========================================================================
 * QuantaVirt Hypervisor - SHA3/SHAKE Implementation
 * File: pqc/crypto/sha3.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Full implementation of SHA3 and SHAKE based on Keccak-f[1600].
 *
 * This is a clean-room implementation optimized for clarity and correctness.
 * For production use with QUAC100, the hardware accelerator will be used.
 *
 * Reference: FIPS 202 - SHA-3 Standard
 * Reference: The Keccak Reference (Version 3.0)
 * ===========================================================================
 */

#include "sha3.h"
#include <boot/string.h>

/* ===========================================================================
 * Keccak Round Constants
 * ===========================================================================
 */

/* Round constants for Keccak-f[1600] (24 rounds) */
static const uint64_t keccak_rc[KECCAK_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

/* Rotation offsets for rho step */
static const uint8_t keccak_rho[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};

/* Lane indices for pi step */
static const uint8_t keccak_pi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

/* ===========================================================================
 * Utility Macros
 * ===========================================================================
 */

/* 64-bit rotation */
#define ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

/* State access: A[x][y] where x is column, y is row */
/* Linear index: i = x + 5*y */
#define A(x, y) state[(x) + 5*(y)]

/* ===========================================================================
 * Keccak-f[1600] Permutation
 * ===========================================================================
 */

/**
 * Keccak-f[1600] permutation - the core of SHA3/SHAKE
 *
 * The permutation consists of 24 rounds, each with 5 steps:
 * θ (theta) - Column parity mixing
 * ρ (rho)   - Bit rotation
 * π (pi)    - Lane permutation  
 * χ (chi)   - Non-linear mixing
 * ι (iota)  - Round constant addition
 */
void keccak_f1600(uint64_t state[KECCAK_STATE_WORDS])
{
    uint64_t C[5], D[5], T;
    uint64_t B[25];
    int round, x, y;

    for (round = 0; round < KECCAK_ROUNDS; round++) {
        /* θ step: Column parity */
        for (x = 0; x < 5; x++) {
            C[x] = A(x, 0) ^ A(x, 1) ^ A(x, 2) ^ A(x, 3) ^ A(x, 4);
        }
        
        for (x = 0; x < 5; x++) {
            D[x] = C[(x + 4) % 5] ^ ROL64(C[(x + 1) % 5], 1);
        }
        
        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++) {
                A(x, y) ^= D[x];
            }
        }

        /* ρ and π steps combined */
        T = A(1, 0);
        for (x = 0; x < 24; x++) {
            int j = keccak_pi[x];
            B[0] = state[j];
            state[j] = ROL64(T, keccak_rho[x]);
            T = B[0];
        }

        /* χ step: Non-linear */
        for (y = 0; y < 5; y++) {
            for (x = 0; x < 5; x++) {
                B[x] = A(x, y);
            }
            for (x = 0; x < 5; x++) {
                A(x, y) = B[x] ^ ((~B[(x + 1) % 5]) & B[(x + 2) % 5]);
            }
        }

        /* ι step: Round constant */
        A(0, 0) ^= keccak_rc[round];
    }
}

/* ===========================================================================
 * Keccak Sponge Functions
 * ===========================================================================
 */

/**
 * Initialize Keccak context
 */
void keccak_init(keccak_ctx_t *ctx, uint32_t rate, uint8_t domain_suffix)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->rate = rate;
    ctx->capacity = KECCAK_STATE_SIZE - rate;
    ctx->domain_suffix = domain_suffix;
    ctx->absorbed = 0;
    ctx->squeezed = false;
}

/**
 * Absorb data into the sponge
 */
void keccak_absorb(keccak_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t i;
    
    /* Cannot absorb after squeezing has started */
    if (ctx->squeezed) {
        return;
    }

    for (i = 0; i < len; i++) {
        /* XOR byte into state */
        ctx->state.bytes[ctx->absorbed] ^= data[i];
        ctx->absorbed++;

        /* When we've filled a block, permute */
        if (ctx->absorbed >= ctx->rate) {
            keccak_f1600(ctx->state.words);
            ctx->absorbed = 0;
        }
    }
}

/**
 * Finalize absorption (apply padding)
 */
void keccak_finalize(keccak_ctx_t *ctx)
{
    if (ctx->squeezed) {
        return;
    }

    /* Padding: domain_suffix || 10*1 */
    /* XOR domain suffix at current position */
    ctx->state.bytes[ctx->absorbed] ^= ctx->domain_suffix;
    
    /* XOR 0x80 at end of rate block (pad10*1) */
    ctx->state.bytes[ctx->rate - 1] ^= 0x80;

    /* Final permutation */
    keccak_f1600(ctx->state.words);

    ctx->absorbed = 0;
    ctx->squeezed = true;
}

/**
 * Squeeze output from the sponge
 */
void keccak_squeeze(keccak_ctx_t *ctx, uint8_t *out, size_t len)
{
    size_t i;

    /* Finalize if not already done */
    if (!ctx->squeezed) {
        keccak_finalize(ctx);
    }

    for (i = 0; i < len; i++) {
        /* If we've exhausted current block, permute for more */
        if (ctx->absorbed >= ctx->rate) {
            keccak_f1600(ctx->state.words);
            ctx->absorbed = 0;
        }

        out[i] = ctx->state.bytes[ctx->absorbed];
        ctx->absorbed++;
    }
}

/* ===========================================================================
 * SHA3 Functions
 * ===========================================================================
 */

void sha3_224_init(sha3_ctx_t *ctx)
{
    keccak_init(ctx, SHA3_224_RATE, SHA3_DOMAIN_SUFFIX);
}

void sha3_256_init(sha3_ctx_t *ctx)
{
    keccak_init(ctx, SHA3_256_RATE, SHA3_DOMAIN_SUFFIX);
}

void sha3_384_init(sha3_ctx_t *ctx)
{
    keccak_init(ctx, SHA3_384_RATE, SHA3_DOMAIN_SUFFIX);
}

void sha3_512_init(sha3_ctx_t *ctx)
{
    keccak_init(ctx, SHA3_512_RATE, SHA3_DOMAIN_SUFFIX);
}

void sha3_update(sha3_ctx_t *ctx, const uint8_t *data, size_t len)
{
    keccak_absorb(ctx, data, len);
}

void sha3_final(sha3_ctx_t *ctx, uint8_t *digest)
{
    size_t digest_size;
    
    /* Determine digest size from rate */
    switch (ctx->rate) {
    case SHA3_224_RATE:
        digest_size = SHA3_224_DIGEST_SIZE;
        break;
    case SHA3_256_RATE:
        digest_size = SHA3_256_DIGEST_SIZE;
        break;
    case SHA3_384_RATE:
        digest_size = SHA3_384_DIGEST_SIZE;
        break;
    case SHA3_512_RATE:
        digest_size = SHA3_512_DIGEST_SIZE;
        break;
    default:
        /* Default to 256-bit */
        digest_size = SHA3_256_DIGEST_SIZE;
        break;
    }
    
    keccak_squeeze(ctx, digest, digest_size);
}

/* One-shot SHA3 functions */
void sha3_224(const uint8_t *data, size_t len, uint8_t digest[SHA3_224_DIGEST_SIZE])
{
    sha3_ctx_t ctx;
    sha3_224_init(&ctx);
    sha3_update(&ctx, data, len);
    keccak_squeeze(&ctx, digest, SHA3_224_DIGEST_SIZE);
    secure_zero(&ctx, sizeof(ctx));
}

void sha3_256(const uint8_t *data, size_t len, uint8_t digest[SHA3_256_DIGEST_SIZE])
{
    sha3_ctx_t ctx;
    sha3_256_init(&ctx);
    sha3_update(&ctx, data, len);
    keccak_squeeze(&ctx, digest, SHA3_256_DIGEST_SIZE);
    secure_zero(&ctx, sizeof(ctx));
}

void sha3_384(const uint8_t *data, size_t len, uint8_t digest[SHA3_384_DIGEST_SIZE])
{
    sha3_ctx_t ctx;
    sha3_384_init(&ctx);
    sha3_update(&ctx, data, len);
    keccak_squeeze(&ctx, digest, SHA3_384_DIGEST_SIZE);
    secure_zero(&ctx, sizeof(ctx));
}

void sha3_512(const uint8_t *data, size_t len, uint8_t digest[SHA3_512_DIGEST_SIZE])
{
    sha3_ctx_t ctx;
    sha3_512_init(&ctx);
    sha3_update(&ctx, data, len);
    keccak_squeeze(&ctx, digest, SHA3_512_DIGEST_SIZE);
    secure_zero(&ctx, sizeof(ctx));
}

/* ===========================================================================
 * SHAKE Functions (eXtendable Output)
 * ===========================================================================
 */

void shake128_init(shake_ctx_t *ctx)
{
    keccak_init(ctx, SHAKE128_RATE, SHAKE_DOMAIN_SUFFIX);
}

void shake256_init(shake_ctx_t *ctx)
{
    keccak_init(ctx, SHAKE256_RATE, SHAKE_DOMAIN_SUFFIX);
}

void shake_absorb(shake_ctx_t *ctx, const uint8_t *data, size_t len)
{
    keccak_absorb(ctx, data, len);
}

void shake_finalize(shake_ctx_t *ctx)
{
    keccak_finalize(ctx);
}

void shake_squeeze(shake_ctx_t *ctx, uint8_t *out, size_t len)
{
    keccak_squeeze(ctx, out, len);
}

void shake128(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len)
{
    shake_ctx_t ctx;
    shake128_init(&ctx);
    shake_absorb(&ctx, data, data_len);
    shake_squeeze(&ctx, out, out_len);
    secure_zero(&ctx, sizeof(ctx));
}

void shake256(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len)
{
    shake_ctx_t ctx;
    shake256_init(&ctx);
    shake_absorb(&ctx, data, data_len);
    shake_squeeze(&ctx, out, out_len);
    secure_zero(&ctx, sizeof(ctx));
}

/* The crypto_* names used across the hypervisor (pqc/include/pqc/sha3.h,
 * crypto.h). They were declared but never defined, so every caller linked
 * against nothing. */
void crypto_sha3_256(const uint8_t *input, size_t len, uint8_t *output)
{
    sha3_256(input, len, output);
}

void crypto_sha3_512(const uint8_t *input, size_t len, uint8_t *output)
{
    sha3_512(input, len, output);
}

int crypto_shake256(const uint8_t *input, size_t in_len,
                    uint8_t *output, size_t out_len)
{
    if ((!input && in_len) || (!output && out_len))
        return -1;
    shake256(input, in_len, output, out_len);
    return 0;
}

/* ===========================================================================
 * cSHAKE Functions (Customizable SHAKE)
 * Reference: NIST SP 800-185
 * ===========================================================================
 */

/**
 * Left-encode a value as per NIST SP 800-185
 * Returns number of bytes written
 */
static size_t left_encode(uint8_t *buf, size_t value)
{
    size_t n = 0;
    size_t v = value;
    uint8_t temp[9];  /* Max 8 bytes + length byte */
    size_t i;

    /* Count bytes needed */
    if (v == 0) {
        n = 1;
    } else {
        while (v > 0) {
            n++;
            v >>= 8;
        }
    }

    /* Write length byte */
    buf[0] = (uint8_t)n;

    /* Write value bytes (big-endian) */
    v = value;
    for (i = n; i > 0; i--) {
        temp[i] = (uint8_t)(v & 0xFF);
        v >>= 8;
    }
    
    for (i = 1; i <= n; i++) {
        buf[i] = temp[i];
    }

    return n + 1;
}

/**
 * Encode string for cSHAKE (left_encode(len(S)) || S)
 * Absorbs directly into context
 */
static void encode_string(shake_ctx_t *ctx, const uint8_t *str, size_t len)
{
    uint8_t len_buf[9];
    size_t len_bytes;

    /* Encode length in bits */
    len_bytes = left_encode(len_buf, len * 8);
    keccak_absorb(ctx, len_buf, len_bytes);

    /* Absorb string */
    if (str && len > 0) {
        keccak_absorb(ctx, str, len);
    }
}

/**
 * bytepad for cSHAKE
 */
static void bytepad(shake_ctx_t *ctx, size_t rate)
{
    uint8_t len_buf[9];
    size_t len_bytes;
    size_t pad_needed;

    /* left_encode(rate) */
    len_bytes = left_encode(len_buf, rate);
    keccak_absorb(ctx, len_buf, len_bytes);

    /* Calculate padding needed to reach rate boundary */
    pad_needed = (rate - (ctx->absorbed % rate)) % rate;
    
    /* Pad with zeros - absorbed counter tracks this */
    while (ctx->absorbed % rate != 0) {
        uint8_t zero = 0;
        keccak_absorb(ctx, &zero, 1);
    }
}

void cshake128_init(shake_ctx_t *ctx,
                    const uint8_t *name, size_t nlen,
                    const uint8_t *custom, size_t clen)
{
    /* If both N and S are empty, cSHAKE = SHAKE */
    if ((nlen == 0) && (clen == 0)) {
        shake128_init(ctx);
        return;
    }

    /* Initialize with cSHAKE domain separator */
    keccak_init(ctx, SHAKE128_RATE, CSHAKE_DOMAIN_SUFFIX);

    /* bytepad(encode_string(N) || encode_string(S), rate) */
    bytepad(ctx, SHAKE128_RATE);
    encode_string(ctx, name, nlen);
    encode_string(ctx, custom, clen);
    
    /* Pad to rate boundary */
    while (ctx->absorbed % SHAKE128_RATE != 0) {
        uint8_t zero = 0;
        keccak_absorb(ctx, &zero, 1);
    }
}

void cshake256_init(shake_ctx_t *ctx,
                    const uint8_t *name, size_t nlen,
                    const uint8_t *custom, size_t clen)
{
    /* If both N and S are empty, cSHAKE = SHAKE */
    if ((nlen == 0) && (clen == 0)) {
        shake256_init(ctx);
        return;
    }

    /* Initialize with cSHAKE domain separator */
    keccak_init(ctx, SHAKE256_RATE, CSHAKE_DOMAIN_SUFFIX);

    /* bytepad(encode_string(N) || encode_string(S), rate) */
    bytepad(ctx, SHAKE256_RATE);
    encode_string(ctx, name, nlen);
    encode_string(ctx, custom, clen);
    
    /* Pad to rate boundary */
    while (ctx->absorbed % SHAKE256_RATE != 0) {
        uint8_t zero = 0;
        keccak_absorb(ctx, &zero, 1);
    }
}

void cshake128(const uint8_t *name, size_t nlen,
               const uint8_t *custom, size_t clen,
               const uint8_t *data, size_t data_len,
               uint8_t *out, size_t out_len)
{
    shake_ctx_t ctx;
    cshake128_init(&ctx, name, nlen, custom, clen);
    shake_absorb(&ctx, data, data_len);
    shake_squeeze(&ctx, out, out_len);
    secure_zero(&ctx, sizeof(ctx));
}

void cshake256(const uint8_t *name, size_t nlen,
               const uint8_t *custom, size_t clen,
               const uint8_t *data, size_t data_len,
               uint8_t *out, size_t out_len)
{
    shake_ctx_t ctx;
    cshake256_init(&ctx, name, nlen, custom, clen);
    shake_absorb(&ctx, data, data_len);
    shake_squeeze(&ctx, out, out_len);
    secure_zero(&ctx, sizeof(ctx));
}

/* ===========================================================================
 * ML-KEM/ML-DSA Utility Functions
 * ===========================================================================
 */

void prf_shake256(const uint8_t *key, size_t key_len,
                  uint8_t nonce,
                  uint8_t *out, size_t out_len)
{
    shake_ctx_t ctx;
    shake256_init(&ctx);
    shake_absorb(&ctx, key, key_len);
    shake_absorb(&ctx, &nonce, 1);
    shake_squeeze(&ctx, out, out_len);
    secure_zero(&ctx, sizeof(ctx));
}

void xof_shake128(const uint8_t *seed, size_t seed_len,
                  uint8_t i, uint8_t j,
                  uint8_t *out, size_t out_len)
{
    shake_ctx_t ctx;
    uint8_t indices[2] = { i, j };
    
    shake128_init(&ctx);
    shake_absorb(&ctx, seed, seed_len);
    shake_absorb(&ctx, indices, 2);
    shake_squeeze(&ctx, out, out_len);
    secure_zero(&ctx, sizeof(ctx));
}

void hash_h(const uint8_t *data, size_t len, uint8_t out[32])
{
    sha3_256(data, len, out);
}

void hash_g(const uint8_t *data, size_t len, uint8_t out[64])
{
    sha3_512(data, len, out);
}

void hash_j(const uint8_t *data, size_t len, uint8_t *out, size_t out_len)
{
    shake256(data, len, out, out_len);
}

/* ===========================================================================
 * Secure Memory Operations
 * ===========================================================================
 */

/**
 * Secure zero - uses volatile to prevent compiler optimization
 */
void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;
    
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
}

/**
 * Constant-time comparison to prevent timing attacks
 */
int secure_compare(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    size_t i;
    
    for (i = 0; i < len; i++) {
        diff |= pa[i] ^ pb[i];
    }
    
    return diff;
}

/* ===========================================================================
 * Self-Test (Debug)
 * ===========================================================================
 */

#ifdef SHA3_SELF_TEST

#include <boot/print.h>

/* NIST test vector for SHA3-256 with empty input */
static const uint8_t sha3_256_empty_expected[32] = {
    0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
    0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
    0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
    0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
};

/* NIST test vector for SHAKE128 with empty input, 32 bytes output */
static const uint8_t shake128_empty_expected[32] = {
    0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d,
    0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3e,
    0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88,
    0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66, 0xef, 0x26
};

int sha3_self_test(void)
{
    uint8_t digest[64];
    int errors = 0;

    print_str("[SHA3] Running self-tests...\n");

    /* Test SHA3-256 with empty input */
    sha3_256(NULL, 0, digest);
    if (secure_compare(digest, sha3_256_empty_expected, 32) != 0) {
        print_str("[SHA3] FAIL: SHA3-256 empty input\n");
        errors++;
    } else {
        print_str("[SHA3] PASS: SHA3-256 empty input\n");
    }

    /* Test SHAKE128 with empty input */
    shake128(NULL, 0, digest, 32);
    if (secure_compare(digest, shake128_empty_expected, 32) != 0) {
        print_str("[SHA3] FAIL: SHAKE128 empty input\n");
        errors++;
    } else {
        print_str("[SHA3] PASS: SHAKE128 empty input\n");
    }

    if (errors == 0) {
        print_str("[SHA3] All self-tests passed\n");
    } else {
        print_str("[SHA3] Self-tests FAILED: ");
        print_dec(errors);
        print_str(" errors\n");
    }

    return errors;
}

#endif /* SHA3_SELF_TEST */
