/* ===========================================================================
 * QuantaVirt Hypervisor - SHAKE256-based CSPRNG (DRBG)
 * File: pqc/rng/csprng.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Cryptographically Secure Pseudo-Random Number Generator based on SHAKE256.
 *
 * This implements a Hash_DRBG-style construction using SHAKE256 as the
 * underlying hash function. SHAKE256's XOF (extendable output function)
 * property makes it ideal for DRBG construction.
 *
 * Design follows NIST SP 800-90A principles adapted for SHAKE256:
 * - Instantiate: Initialize with seed and optional personalization
 * - Generate: Produce pseudo-random output
 * - Reseed: Incorporate additional entropy
 *
 * Security: 256-bit security level from SHAKE256
 * Reseed interval: 2^48 requests before mandatory reseed
 *
 * Reference: NIST SP 800-90A Rev.1 - Hash_DRBG
 * Reference: FIPS 202 - SHA-3 Standard (SHAKE256)
 * ===========================================================================
 */

#include "qrng_internal.h"
#include <boot/string.h>

/* ===========================================================================
 * SHAKE256 Implementation (simplified for DRBG use)
 * ===========================================================================
 */

/* Keccak-f[1600] state */
typedef struct {
    uint64_t state[25];
    uint8_t buffer[168];    /* SHAKE256 rate = 1088 bits = 136 bytes */
    size_t buffer_pos;
    bool absorbing;
} keccak_state_t;

/* Keccak round constants */
static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* Rotation offsets */
static const int keccak_rot[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14
};

/* Pi permutation */
static const int keccak_pi[25] = {
     0, 10, 20,  5, 15,
    16,  1, 11, 21,  6,
     7, 17,  2, 12, 22,
    23,  8, 18,  3, 13,
    14, 24,  9, 19,  4
};

/**
 * 64-bit rotation left
 */
static inline uint64_t rotl64(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

/**
 * Keccak-f[1600] permutation
 */
static void keccak_f1600(uint64_t state[25])
{
    uint64_t C[5], D[5], B[25];
    
    for (int round = 0; round < 24; round++) {
        /* Theta step */
        for (int x = 0; x < 5; x++) {
            C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        }
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                state[x + 5 * y] ^= D[x];
            }
        }
        
        /* Rho and Pi steps */
        for (int i = 0; i < 25; i++) {
            B[keccak_pi[i]] = rotl64(state[i], keccak_rot[i]);
        }
        
        /* Chi step */
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                state[x + 5 * y] = B[x + 5 * y] ^ 
                    (~B[(x + 1) % 5 + 5 * y] & B[(x + 2) % 5 + 5 * y]);
            }
        }
        
        /* Iota step */
        state[0] ^= keccak_rc[round];
    }
}

/**
 * Initialize Keccak state
 */
static void keccak_init(keccak_state_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->absorbing = true;
}

/**
 * Absorb data into Keccak state
 */
static void keccak_absorb(keccak_state_t *ctx, const uint8_t *data, size_t len)
{
    const size_t rate = 136;  /* SHAKE256 rate in bytes */
    
    while (len > 0) {
        size_t to_absorb = rate - ctx->buffer_pos;
        if (to_absorb > len) {
            to_absorb = len;
        }
        
        for (size_t i = 0; i < to_absorb; i++) {
            ctx->buffer[ctx->buffer_pos++] = data[i];
        }
        data += to_absorb;
        len -= to_absorb;
        
        if (ctx->buffer_pos == rate) {
            /* XOR buffer into state */
            for (size_t i = 0; i < rate / 8; i++) {
                uint64_t lane;
                memcpy(&lane, ctx->buffer + i * 8, 8);
                ctx->state[i] ^= lane;
            }
            keccak_f1600(ctx->state);
            ctx->buffer_pos = 0;
        }
    }
}

/**
 * Finalize absorbing and switch to squeezing
 */
static void keccak_finalize(keccak_state_t *ctx)
{
    const size_t rate = 136;
    
    if (!ctx->absorbing) {
        return;
    }
    
    /* SHAKE256 padding: 0x1F...0x80 */
    ctx->buffer[ctx->buffer_pos] = 0x1F;
    memset(ctx->buffer + ctx->buffer_pos + 1, 0, rate - ctx->buffer_pos - 1);
    ctx->buffer[rate - 1] |= 0x80;
    
    /* Final absorb */
    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t lane;
        memcpy(&lane, ctx->buffer + i * 8, 8);
        ctx->state[i] ^= lane;
    }
    keccak_f1600(ctx->state);
    
    ctx->buffer_pos = 0;
    ctx->absorbing = false;
}

/**
 * Squeeze output from Keccak state
 */
static void keccak_squeeze(keccak_state_t *ctx, uint8_t *output, size_t len)
{
    const size_t rate = 136;
    
    if (ctx->absorbing) {
        keccak_finalize(ctx);
    }
    
    while (len > 0) {
        if (ctx->buffer_pos == 0) {
            /* Extract rate bytes from state */
            for (size_t i = 0; i < rate / 8; i++) {
                memcpy(ctx->buffer + i * 8, &ctx->state[i], 8);
            }
        }
        
        size_t to_squeeze = rate - ctx->buffer_pos;
        if (to_squeeze > len) {
            to_squeeze = len;
        }
        
        memcpy(output, ctx->buffer + ctx->buffer_pos, to_squeeze);
        output += to_squeeze;
        len -= to_squeeze;
        ctx->buffer_pos += to_squeeze;
        
        if (ctx->buffer_pos == rate) {
            keccak_f1600(ctx->state);
            ctx->buffer_pos = 0;
        }
    }
}

/**
 * SHAKE256 one-shot function
 */
static void shake256(const uint8_t *input, size_t inlen, uint8_t *output, size_t outlen)
{
    keccak_state_t ctx;
    keccak_init(&ctx);
    keccak_absorb(&ctx, input, inlen);
    keccak_squeeze(&ctx, output, outlen);
    secure_memzero(&ctx, sizeof(ctx));
}

/**
 * SHA3-256 one-shot function
 */
static void sha3_256_local(const uint8_t *input, size_t len, uint8_t output[32])
{
    keccak_state_t ctx;
    const size_t rate = 136;
    
    keccak_init(&ctx);
    keccak_absorb(&ctx, input, len);
    
    /* SHA3-256 padding: 0x06...0x80 */
    ctx.buffer[ctx.buffer_pos] = 0x06;
    memset(ctx.buffer + ctx.buffer_pos + 1, 0, rate - ctx.buffer_pos - 1);
    ctx.buffer[rate - 1] |= 0x80;
    
    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t lane;
        memcpy(&lane, ctx.buffer + i * 8, 8);
        ctx.state[i] ^= lane;
    }
    keccak_f1600(ctx.state);
    
    /* Extract 32 bytes */
    for (int i = 0; i < 4; i++) {
        memcpy(output + i * 8, &ctx.state[i], 8);
    }
    
    secure_memzero(&ctx, sizeof(ctx));
}

/* ===========================================================================
 * DRBG Implementation
 * ===========================================================================
 */

/**
 * DRBG update function
 * Updates internal state with provided data
 */
static void drbg_update(drbg_state_t *state, const uint8_t *data, size_t data_len)
{
    uint8_t seed_material[DRBG_KEY_LEN + DRBG_V_LEN + 64];
    size_t seed_len = 0;
    
    /* Construct seed material: K || V || data */
    memcpy(seed_material, state->key, DRBG_KEY_LEN);
    seed_len += DRBG_KEY_LEN;
    
    memcpy(seed_material + seed_len, state->v, DRBG_V_LEN);
    seed_len += DRBG_V_LEN;
    
    if (data && data_len > 0) {
        size_t copy_len = data_len;
        if (copy_len > 64) {
            copy_len = 64;
        }
        memcpy(seed_material + seed_len, data, copy_len);
        seed_len += copy_len;
    }
    
    /* Use SHAKE256 to derive new K and V */
    uint8_t output[DRBG_KEY_LEN + DRBG_V_LEN];
    shake256(seed_material, seed_len, output, sizeof(output));
    
    /* Update state */
    memcpy(state->key, output, DRBG_KEY_LEN);
    memcpy(state->v, output + DRBG_KEY_LEN, DRBG_V_LEN);
    
    secure_memzero(seed_material, sizeof(seed_material));
    secure_memzero(output, sizeof(output));
}

/**
 * Increment V counter
 */
static void drbg_increment_v(drbg_state_t *state)
{
    /* Treat V as big-endian counter and increment */
    for (int i = DRBG_V_LEN - 1; i >= 0; i--) {
        if (++state->v[i] != 0) {
            break;
        }
    }
}

/**
 * Initialize DRBG state
 */
int drbg_init(drbg_state_t *state)
{
    if (!state) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    memset(state, 0, sizeof(*state));
    state->initialized = false;
    state->prediction_resistance = false;
    
    return QRNG_SUCCESS;
}

/**
 * Seed the DRBG (instantiate)
 */
int drbg_seed(drbg_state_t *state, const uint8_t *seed, size_t seed_len,
              const uint8_t *personalization, size_t pers_len)
{
    uint8_t seed_material[256];
    size_t material_len = 0;
    
    if (!state || !seed || seed_len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (seed_len < 32) {
        /* Minimum seed length for 256-bit security */
        return QRNG_ERROR_SEEDING;
    }
    
    /* Construct seed material */
    if (seed_len > sizeof(seed_material)) {
        seed_len = sizeof(seed_material);
    }
    memcpy(seed_material, seed, seed_len);
    material_len = seed_len;
    
    /* Add personalization if provided */
    if (personalization && pers_len > 0) {
        size_t copy_len = pers_len;
        if (material_len + copy_len > sizeof(seed_material)) {
            copy_len = sizeof(seed_material) - material_len;
        }
        memcpy(seed_material + material_len, personalization, copy_len);
        material_len += copy_len;
    }
    
    /* Initialize K and V to zero */
    memset(state->key, 0, DRBG_KEY_LEN);
    memset(state->v, 0, DRBG_V_LEN);
    
    /* Update with seed material */
    drbg_update(state, seed_material, material_len);
    
    state->reseed_counter = 1;
    state->initialized = true;
    
    secure_memzero(seed_material, sizeof(seed_material));
    
    QRNG_DBG("DRBG seeded with %zu bytes", seed_len);
    return QRNG_SUCCESS;
}

/**
 * Reseed the DRBG with additional entropy
 */
int drbg_reseed(drbg_state_t *state, const uint8_t *entropy, size_t entropy_len,
                const uint8_t *additional, size_t additional_len)
{
    uint8_t seed_material[256];
    size_t material_len = 0;
    
    if (!state || !state->initialized) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    if (!entropy || entropy_len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (entropy_len < 32) {
        return QRNG_ERROR_NO_ENTROPY;
    }
    
    /* Construct seed material: entropy || additional */
    if (entropy_len > sizeof(seed_material)) {
        entropy_len = sizeof(seed_material);
    }
    memcpy(seed_material, entropy, entropy_len);
    material_len = entropy_len;
    
    if (additional && additional_len > 0) {
        size_t copy_len = additional_len;
        if (material_len + copy_len > sizeof(seed_material)) {
            copy_len = sizeof(seed_material) - material_len;
        }
        memcpy(seed_material + material_len, additional, copy_len);
        material_len += copy_len;
    }
    
    /* Update internal state */
    drbg_update(state, seed_material, material_len);
    
    state->reseed_counter = 1;
    
    secure_memzero(seed_material, sizeof(seed_material));
    
    QRNG_DBG("DRBG reseeded with %zu bytes", entropy_len);
    return QRNG_SUCCESS;
}

/**
 * Generate random bytes from DRBG
 */
int drbg_generate(drbg_state_t *state, uint8_t *output, size_t len,
                  const uint8_t *additional, size_t additional_len)
{
    keccak_state_t kctx;
    uint8_t temp[DRBG_KEY_LEN + DRBG_V_LEN];
    size_t generated = 0;
    
    if (!state || !state->initialized) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    if (!output || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (len > DRBG_MAX_BYTES_PER_REQUEST) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Check reseed counter */
    if (state->reseed_counter > DRBG_RESEED_INTERVAL) {
        return QRNG_ERROR_SEEDING;  /* Reseed required */
    }
    
    /* Process additional input if provided */
    if (additional && additional_len > 0) {
        drbg_update(state, additional, additional_len);
    }
    
    /* Generate output using SHAKE256(K || V || counter) */
    while (generated < len) {
        drbg_increment_v(state);
        
        /* Construct input: K || V */
        memcpy(temp, state->key, DRBG_KEY_LEN);
        memcpy(temp + DRBG_KEY_LEN, state->v, DRBG_V_LEN);
        
        /* Generate block */
        size_t block_len = len - generated;
        if (block_len > 64) {
            block_len = 64;
        }
        
        /* Use SHAKE256 to generate block */
        uint8_t block[64];
        shake256(temp, sizeof(temp), block, block_len);
        
        memcpy(output + generated, block, block_len);
        generated += block_len;
        
        secure_memzero(block, sizeof(block));
    }
    
    /* Update state for backtracking resistance */
    drbg_update(state, additional, additional_len);
    
    state->reseed_counter++;
    
    secure_memzero(temp, sizeof(temp));
    
    return QRNG_SUCCESS;
}

/**
 * Check if DRBG needs reseeding
 */
bool drbg_needs_reseed(const drbg_state_t *state)
{
    if (!state || !state->initialized) {
        return true;
    }
    
    return state->reseed_counter > DRBG_RESEED_INTERVAL;
}

/**
 * Clear DRBG state securely
 */
void drbg_clear(drbg_state_t *state)
{
    if (state) {
        secure_memzero(state, sizeof(*state));
    }
}

/* ===========================================================================
 * Convenience Functions
 * ===========================================================================
 */

/**
 * Generate random bytes with automatic DRBG management
 * This is a simpler interface that handles initialization internally.
 */
static drbg_state_t csprng_state;
static bool csprng_initialized = false;

int csprng_get_bytes(uint8_t *buf, size_t len)
{
    int ret;
    
    if (!csprng_initialized) {
        /* Try to seed from hardware or TSC */
        uint8_t seed[48];
        uint64_t tsc;
        
        ret = drbg_init(&csprng_state);
        if (ret != QRNG_SUCCESS) {
            return ret;
        }
        
        /* Gather some entropy */
        for (size_t i = 0; i < sizeof(seed); i += 8) {
            tsc = get_tsc();
            memcpy(seed + i, &tsc, 8);
            /* Small delay for jitter */
            for (int j = 0; j < 100; j++) {
                cpu_relax();
            }
        }
        
        ret = drbg_seed(&csprng_state, seed, sizeof(seed), 
                        (const uint8_t *)"QuantaVirt-CSPRNG", 17);
        secure_memzero(seed, sizeof(seed));
        
        if (ret != QRNG_SUCCESS) {
            return ret;
        }
        
        csprng_initialized = true;
    }
    
    return drbg_generate(&csprng_state, buf, len, NULL, 0);
}

/**
 * Add entropy to standalone CSPRNG
 */
int csprng_add_entropy(const uint8_t *entropy, size_t len)
{
    if (!csprng_initialized) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    return drbg_reseed(&csprng_state, entropy, len, NULL, 0);
}

/**
 * Clear standalone CSPRNG state
 */
void csprng_clear(void)
{
    if (csprng_initialized) {
        drbg_clear(&csprng_state);
        csprng_initialized = false;
    }
}

/* ===========================================================================
 * Key Derivation Functions
 * ===========================================================================
 */

/**
 * HKDF-Extract using SHA3-256
 * Extract a fixed-length key from input material
 */
int hkdf_sha3_extract(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      uint8_t prk[32])
{
    uint8_t temp[256];
    size_t temp_len = 0;
    
    if (!ikm || ikm_len == 0 || !prk) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* If salt not provided, use zeros */
    if (!salt || salt_len == 0) {
        memset(temp, 0, 32);
        temp_len = 32;
    } else {
        if (salt_len > 128) {
            salt_len = 128;
        }
        memcpy(temp, salt, salt_len);
        temp_len = salt_len;
    }
    
    /* Append IKM */
    if (ikm_len > sizeof(temp) - temp_len) {
        ikm_len = sizeof(temp) - temp_len;
    }
    memcpy(temp + temp_len, ikm, ikm_len);
    temp_len += ikm_len;
    
    /* PRK = SHA3-256(salt || IKM) */
    sha3_256_local(temp, temp_len, prk);
    
    secure_memzero(temp, sizeof(temp));
    return QRNG_SUCCESS;
}

/**
 * HKDF-Expand using SHAKE256
 * Expand a PRK into output key material
 */
int hkdf_sha3_expand(const uint8_t prk[32],
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len)
{
    uint8_t temp[256];
    size_t temp_len;
    
    if (!prk || !okm || okm_len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Construct input: PRK || info */
    memcpy(temp, prk, 32);
    temp_len = 32;
    
    if (info && info_len > 0) {
        if (info_len > sizeof(temp) - temp_len) {
            info_len = sizeof(temp) - temp_len;
        }
        memcpy(temp + temp_len, info, info_len);
        temp_len += info_len;
    }
    
    /* Use SHAKE256 to generate OKM */
    shake256(temp, temp_len, okm, okm_len);
    
    secure_memzero(temp, sizeof(temp));
    return QRNG_SUCCESS;
}

/**
 * One-shot HKDF using SHA3/SHAKE256
 */
int hkdf_sha3(const uint8_t *salt, size_t salt_len,
              const uint8_t *ikm, size_t ikm_len,
              const uint8_t *info, size_t info_len,
              uint8_t *okm, size_t okm_len)
{
    uint8_t prk[32];
    int ret;
    
    ret = hkdf_sha3_extract(salt, salt_len, ikm, ikm_len, prk);
    if (ret != QRNG_SUCCESS) {
        return ret;
    }
    
    ret = hkdf_sha3_expand(prk, info, info_len, okm, okm_len);
    secure_memzero(prk, sizeof(prk));
    
    return ret;
}
