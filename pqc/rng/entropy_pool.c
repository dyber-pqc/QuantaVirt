/* ===========================================================================
 * QuantaVirt Hypervisor - Entropy Pool Management
 * File: pqc/rng/entropy_pool.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Entropy accumulator and pool management for the QRNG subsystem.
 *
 * The entropy pool collects randomness from multiple sources and mixes it
 * using cryptographic hash functions to provide high-quality seeds for
 * the DRBG.
 *
 * Design principles:
 * - Conservative entropy estimation
 * - Continuous mixing to prevent state recovery
 * - Fast path for frequent small additions (timestamps, etc.)
 * - Credit-based entropy tracking
 *
 * Reference: Linux kernel random.c design
 * Reference: NIST SP 800-90B - Entropy Sources
 * Reference: Fortuna PRNG (Ferguson & Schneier)
 * ===========================================================================
 */

#include "qrng_internal.h"
#include <boot/string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Pool configuration */
#define POOL_BYTES              256         /* Main pool size */
#define POOL_WORDS              (POOL_BYTES / sizeof(uint64_t))
#define INPUT_BUFFER_SIZE       64          /* Batch input buffer */
#define MIX_INTERVAL            32          /* Mix after this many additions */
#define MIN_EXTRACT_ENTROPY     128         /* Minimum bits to extract */

/* Entropy crediting limits */
#define MAX_ENTROPY_BITS        (POOL_BYTES * 8)
#define MAX_CREDIT_PER_ADD      256         /* Max bits credited per addition */

/* LFSR polynomial for mixing (primitive polynomial over GF(2)) */
/* x^256 + x^10 + x^5 + x^2 + 1 */
static const int pool_tap1 = 246;   /* 256 - 10 */
static const int pool_tap2 = 251;   /* 256 - 5 */
static const int pool_tap3 = 254;   /* 256 - 2 */

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static void pool_mix_word(entropy_pool_t *pool, uint64_t word);
static void pool_mix_bytes(entropy_pool_t *pool, const uint8_t *data, size_t len);
static void pool_stir(entropy_pool_t *pool);
static void sha3_256_hash(const uint8_t *input, size_t len, uint8_t output[32]);

/* ===========================================================================
 * SHA3-256 Implementation (for pool hashing)
 * ===========================================================================
 */

/* Keccak-f[1600] state */
typedef struct {
    uint64_t state[25];
} sha3_ctx_t;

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

static inline uint64_t rotl64(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(sha3_ctx_t *ctx)
{
    uint64_t *A = ctx->state;
    uint64_t C[5], D[5], B[25];
    
    for (int round = 0; round < 24; round++) {
        /* Theta */
        for (int x = 0; x < 5; x++) {
            C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; i++) {
            A[i] ^= D[i % 5];
        }
        
        /* Rho and Pi */
        static const int rho[25] = {
             0,  1, 62, 28, 27, 36, 44,  6, 55, 20,
             3, 10, 43, 25, 39, 41, 45, 15, 21,  8,
            18,  2, 61, 56, 14
        };
        static const int pi[25] = {
             0, 10, 20,  5, 15, 16,  1, 11, 21,  6,
             7, 17,  2, 12, 22, 23,  8, 18,  3, 13,
            14, 24,  9, 19,  4
        };
        for (int i = 0; i < 25; i++) {
            B[pi[i]] = rotl64(A[i], rho[i]);
        }
        
        /* Chi */
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                A[x + 5 * y] = B[x + 5 * y] ^ 
                    (~B[(x + 1) % 5 + 5 * y] & B[(x + 2) % 5 + 5 * y]);
            }
        }
        
        /* Iota */
        A[0] ^= keccak_rc[round];
    }
}

/**
 * SHA3-256 hash function
 */
static void sha3_256_hash(const uint8_t *input, size_t len, uint8_t output[32])
{
    sha3_ctx_t ctx;
    const size_t rate = 136;  /* SHA3-256 rate in bytes */
    uint8_t block[136];
    
    memset(&ctx, 0, sizeof(ctx));
    
    /* Absorb full blocks */
    while (len >= rate) {
        memset(block, 0, rate);
        memcpy(block, input, rate);
        
        for (size_t i = 0; i < rate / 8; i++) {
            uint64_t lane;
            memcpy(&lane, block + i * 8, 8);
            ctx.state[i] ^= lane;
        }
        keccak_f1600(&ctx);
        
        input += rate;
        len -= rate;
    }
    
    /* Final block with padding */
    memset(block, 0, rate);
    memcpy(block, input, len);
    block[len] = 0x06;          /* SHA3 domain separator */
    block[rate - 1] |= 0x80;    /* Final bit */
    
    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t lane;
        memcpy(&lane, block + i * 8, 8);
        ctx.state[i] ^= lane;
    }
    keccak_f1600(&ctx);
    
    /* Squeeze output */
    memcpy(output, ctx.state, 32);
    
    secure_memzero(&ctx, sizeof(ctx));
    secure_memzero(block, sizeof(block));
}

/* ===========================================================================
 * Pool Mixing Functions
 * ===========================================================================
 */

/**
 * Mix a single 64-bit word into the pool using LFSR-style mixing
 * This provides fast, lightweight mixing for frequent additions
 */
static void pool_mix_word(entropy_pool_t *pool, uint64_t word)
{
    uint64_t *p = (uint64_t *)pool->pool;
    uint32_t pos = pool->pool_pos / sizeof(uint64_t);
    
    /* LFSR-style feedback mixing */
    word ^= p[(pos + pool_tap1 / 8) % POOL_WORDS];
    word ^= p[(pos + pool_tap2 / 8) % POOL_WORDS];
    word ^= p[(pos + pool_tap3 / 8) % POOL_WORDS];
    
    /* Rotate for bit diffusion */
    word = rotl64(word, 7);
    
    /* XOR into pool */
    p[pos] ^= word;
    
    /* Advance position */
    pool->pool_pos = ((pos + 1) % POOL_WORDS) * sizeof(uint64_t);
}

/**
 * Mix arbitrary bytes into the pool
 */
static void pool_mix_bytes(entropy_pool_t *pool, const uint8_t *data, size_t len)
{
    uint64_t word;
    size_t pos = 0;
    
    /* Process full 64-bit words */
    while (pos + 8 <= len) {
        memcpy(&word, data + pos, 8);
        pool_mix_word(pool, word);
        pos += 8;
    }
    
    /* Handle remaining bytes */
    if (pos < len) {
        word = 0;
        memcpy(&word, data + pos, len - pos);
        /* Add length as extra mixing */
        word ^= ((uint64_t)(len - pos) << 56);
        pool_mix_word(pool, word);
    }
}

/**
 * Thoroughly stir the pool using SHA3-256
 * This is more expensive but provides strong mixing
 */
static void pool_stir(entropy_pool_t *pool)
{
    uint8_t hash[32];
    uint8_t temp[POOL_BYTES + 8];
    
    /* Include mix counter for domain separation */
    memcpy(temp, pool->pool, POOL_BYTES);
    memcpy(temp + POOL_BYTES, &pool->mix_counter, 8);
    
    /* Hash the entire pool */
    sha3_256_hash(temp, sizeof(temp), hash);
    
    /* Fold hash back into pool at multiple positions */
    for (int i = 0; i < 8; i++) {
        size_t offset = (i * 32) % POOL_BYTES;
        for (size_t j = 0; j < 32 && offset + j < POOL_BYTES; j++) {
            pool->pool[offset + j] ^= hash[j];
        }
    }
    
    pool->mix_counter++;
    
    secure_memzero(hash, sizeof(hash));
    secure_memzero(temp, sizeof(temp));
}

/* ===========================================================================
 * Public API Implementation
 * ===========================================================================
 */

/**
 * Initialize entropy pool
 */
int entropy_pool_init(entropy_pool_t *pool)
{
    if (!pool) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    memset(pool, 0, sizeof(*pool));
    
    /* Initialize pool with some system state for diversity */
    uint64_t tsc = get_tsc();
    pool_mix_word(pool, tsc);
    pool_mix_word(pool, (uint64_t)(uintptr_t)pool);  /* Address ASLR entropy */
    
    pool->mix_counter = 1;
    
    QRNG_DBG("Entropy pool initialized");
    return QRNG_SUCCESS;
}

/**
 * Add entropy to the pool
 *
 * @param pool          Entropy pool
 * @param data          Data to add
 * @param len           Length of data
 * @param entropy_bits  Estimated entropy bits in the data
 * @return              QRNG_SUCCESS on success
 */
int entropy_pool_add(entropy_pool_t *pool, const uint8_t *data, size_t len,
                     uint32_t entropy_bits)
{
    if (!pool || !data || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Cap entropy credit per addition */
    if (entropy_bits > MAX_CREDIT_PER_ADD) {
        entropy_bits = MAX_CREDIT_PER_ADD;
    }
    
    /* Can't have more entropy than data bits */
    if (entropy_bits > len * 8) {
        entropy_bits = len * 8;
    }
    
    /* Mix data into pool */
    pool_mix_bytes(pool, data, len);
    
    /* Add timestamp for extra mixing */
    uint64_t tsc = get_tsc();
    pool_mix_word(pool, tsc);
    
    /* Credit entropy (with cap) */
    pool->entropy_bits += entropy_bits;
    if (pool->entropy_bits > MAX_ENTROPY_BITS) {
        pool->entropy_bits = MAX_ENTROPY_BITS;
    }
    
    pool->samples_added++;
    
    /* Periodic thorough mixing */
    if (pool->samples_added % MIX_INTERVAL == 0) {
        pool_stir(pool);
    }
    
    QRNG_DBG("Added %zu bytes, credited %u bits, total %u bits",
             len, entropy_bits, pool->entropy_bits);
    
    return QRNG_SUCCESS;
}

/**
 * Fast path: add single 64-bit value to pool
 * Used for timestamps, counters, and other small frequent additions
 */
void entropy_pool_add_u64(entropy_pool_t *pool, uint64_t value, uint32_t entropy_bits)
{
    if (!pool) {
        return;
    }
    
    /* Fast mixing path */
    pool_mix_word(pool, value);
    
    /* Mix with timestamp for uniqueness */
    pool_mix_word(pool, value ^ get_tsc());
    
    /* Credit entropy (conservatively) */
    if (entropy_bits > 8) {
        entropy_bits = 8;  /* Be very conservative for single values */
    }
    
    pool->entropy_bits += entropy_bits;
    if (pool->entropy_bits > MAX_ENTROPY_BITS) {
        pool->entropy_bits = MAX_ENTROPY_BITS;
    }
    
    pool->samples_added++;
}

/**
 * Extract entropy from pool
 *
 * Extracts the requested number of bytes while maintaining pool security.
 * Uses SHA3-256 to derive output and updates pool state to prevent
 * backtracking.
 *
 * @param pool      Entropy pool
 * @param output    Output buffer
 * @param len       Bytes to extract
 * @return          QRNG_SUCCESS on success
 */
int entropy_pool_extract(entropy_pool_t *pool, uint8_t *output, size_t len)
{
    uint8_t hash[32];
    uint8_t temp[POOL_BYTES + 32];
    size_t pos = 0;
    uint64_t counter = 0;
    
    if (!pool || !output || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Check minimum entropy */
    if (pool->entropy_bits < MIN_EXTRACT_ENTROPY) {
        QRNG_DBG("Insufficient entropy: %u bits (need %u)",
                 pool->entropy_bits, MIN_EXTRACT_ENTROPY);
        /* Don't fail - just warn. DRBG can still use whatever we have */
    }
    
    /* Stir pool before extraction */
    pool_stir(pool);
    
    /* Generate output in 32-byte blocks */
    while (pos < len) {
        /* Construct hash input: pool || counter */
        memcpy(temp, pool->pool, POOL_BYTES);
        memcpy(temp + POOL_BYTES, &counter, 8);
        /* Add timestamp for forward secrecy */
        uint64_t tsc = get_tsc();
        memcpy(temp + POOL_BYTES + 8, &tsc, 8);
        
        /* Hash to generate output block */
        sha3_256_hash(temp, POOL_BYTES + 16, hash);
        
        /* Copy to output */
        size_t to_copy = len - pos;
        if (to_copy > 32) {
            to_copy = 32;
        }
        memcpy(output + pos, hash, to_copy);
        pos += to_copy;
        counter++;
        
        /* Fold hash back into pool for backtracking resistance */
        pool_mix_bytes(pool, hash, 32);
    }
    
    /* Debit entropy (conservative: assume we're extracting all of it) */
    if (len * 8 <= pool->entropy_bits) {
        pool->entropy_bits -= len * 8;
    } else {
        pool->entropy_bits = 0;
    }
    
    /* Record extraction time */
    pool->last_extract_time = get_tsc();
    
    /* Final stir for forward secrecy */
    pool_stir(pool);
    
    secure_memzero(hash, sizeof(hash));
    secure_memzero(temp, sizeof(temp));
    
    QRNG_DBG("Extracted %zu bytes, remaining entropy: %u bits", len, pool->entropy_bits);
    
    return QRNG_SUCCESS;
}

/**
 * Get estimated entropy available in pool
 */
uint32_t entropy_pool_available(const entropy_pool_t *pool)
{
    if (!pool) {
        return 0;
    }
    return pool->entropy_bits;
}

/**
 * Force thorough pool mixing
 */
void entropy_pool_mix(entropy_pool_t *pool)
{
    if (!pool) {
        return;
    }
    
    /* Add timestamp before mixing */
    pool_mix_word(pool, get_tsc());
    
    /* Do multiple rounds of stirring */
    for (int i = 0; i < 3; i++) {
        pool_stir(pool);
    }
    
    QRNG_DBG("Pool manually mixed");
}

/**
 * Clear pool securely
 */
void entropy_pool_clear(entropy_pool_t *pool)
{
    if (!pool) {
        return;
    }
    
    secure_memzero(pool, sizeof(*pool));
    
    QRNG_DBG("Entropy pool cleared");
}

/* ===========================================================================
 * Additional Entropy Sources
 * ===========================================================================
 */

/**
 * Collect entropy from CPU jitter timing
 * 
 * Measures timing variations in CPU execution to extract entropy.
 * Based on CPU Jitter RNG concept (Stephan Mueller).
 */
int entropy_collect_jitter(entropy_pool_t *pool, size_t iterations)
{
    uint64_t t1, t2, delta;
    uint64_t acc = 0;
    uint32_t bits_collected = 0;
    
    if (!pool || iterations == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    for (size_t i = 0; i < iterations; i++) {
        t1 = get_tsc();
        
        /* Do some variable-time work */
        volatile uint64_t x = t1;
        for (uint64_t j = 0; j < (t1 & 0x1F) + 1; j++) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        }
        memory_barrier();
        
        t2 = get_tsc();
        delta = t2 - t1;
        
        /* Mix delta into accumulator */
        acc ^= delta;
        acc = rotl64(acc, delta & 0x3F);
        
        /* Every 8 iterations, add to pool */
        if ((i & 7) == 7) {
            entropy_pool_add_u64(pool, acc, 1);  /* Conservative: 1 bit per 8 samples */
            bits_collected++;
            acc = 0;
        }
    }
    
    /* Add any remaining accumulator */
    if (acc != 0) {
        entropy_pool_add_u64(pool, acc, 0);
    }
    
    QRNG_DBG("Collected ~%u bits from %zu jitter iterations", 
             bits_collected, iterations);
    
    return QRNG_SUCCESS;
}

/**
 * Collect entropy from memory access timing
 */
int entropy_collect_memory_timing(entropy_pool_t *pool, size_t iterations)
{
    volatile uint8_t dummy[4096];
    uint64_t t1, t2, delta;
    uint64_t acc = 0;
    
    if (!pool || iterations == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Touch memory to bring into cache hierarchy unpredictably */
    for (size_t i = 0; i < iterations; i++) {
        size_t offset = (get_tsc() * 2654435761ULL) % sizeof(dummy);
        
        t1 = get_tsc();
        (void)dummy[offset];  /* Read */
        dummy[offset] ^= 0x55; /* Write */
        memory_barrier();
        t2 = get_tsc();
        
        delta = t2 - t1;
        acc ^= delta << (i & 0x3F);
        
        if ((i & 15) == 15) {
            entropy_pool_add_u64(pool, acc, 1);
            acc = 0;
        }
    }
    
    if (acc != 0) {
        entropy_pool_add_u64(pool, acc, 0);
    }
    
    return QRNG_SUCCESS;
}

/**
 * Collect entropy from interrupt timing (to be called from interrupt handlers)
 */
void entropy_collect_interrupt(entropy_pool_t *pool, uint32_t irq_num)
{
    if (!pool) {
        return;
    }
    
    uint64_t tsc = get_tsc();
    uint64_t value = tsc ^ ((uint64_t)irq_num << 32);
    
    /* Fast path addition - interrupts are time-sensitive */
    entropy_pool_add_u64(pool, value, 1);
}

/* ===========================================================================
 * Pool Statistics
 * ===========================================================================
 */

/**
 * Get pool statistics
 */
void entropy_pool_get_stats(const entropy_pool_t *pool,
                            uint64_t *samples_added,
                            uint32_t *entropy_bits,
                            uint64_t *mix_count)
{
    if (!pool) {
        if (samples_added) *samples_added = 0;
        if (entropy_bits) *entropy_bits = 0;
        if (mix_count) *mix_count = 0;
        return;
    }
    
    if (samples_added) *samples_added = pool->samples_added;
    if (entropy_bits) *entropy_bits = pool->entropy_bits;
    if (mix_count) *mix_count = pool->mix_counter;
}

/**
 * Dump pool state for debugging (doesn't expose pool contents)
 */
void entropy_pool_dump(const entropy_pool_t *pool)
{
    if (!pool) {
        QRNG_DBG("Entropy pool: NULL");
        return;
    }
    
    /* Hash pool contents for display (don't expose raw pool) */
    uint8_t hash[32];
    sha3_256_hash(pool->pool, POOL_BYTES, hash);
    
    QRNG_DBG("=== Entropy Pool Status ===");
    QRNG_DBG("Entropy bits: %u / %u", pool->entropy_bits, MAX_ENTROPY_BITS);
    QRNG_DBG("Samples added: %lu", pool->samples_added);
    QRNG_DBG("Mix counter: %lu", pool->mix_counter);
    QRNG_DBG("Pool position: %u", pool->pool_pos);
    QRNG_DBG("Pool hash: %02x%02x%02x%02x...", 
             hash[0], hash[1], hash[2], hash[3]);
    QRNG_DBG("===========================");
    
    secure_memzero(hash, sizeof(hash));
}
