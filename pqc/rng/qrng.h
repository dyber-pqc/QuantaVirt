/* ===========================================================================
 * QuantaVirt Hypervisor - QRNG Internal Header
 * File: pqc/rng/qrng.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal header for QRNG implementation. Contains internal structures,
 * constants, and helper function declarations.
 *
 * This is NOT the public API - see pqc/include/pqc/qrng.h for that.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_QRNG_INTERNAL_H
#define QUANTAVIRT_PQC_QRNG_INTERNAL_H

#include "../include/pqc/qrng.h"
#include <boot/types.h>

/* ===========================================================================
 * Internal Constants
 * ===========================================================================
 */

/* SHAKE256 DRBG parameters */
#define DRBG_SEED_LEN               48      /* Seed length in bytes */
#define DRBG_KEY_LEN                32      /* Key length */
#define DRBG_V_LEN                  32      /* V (counter) length */
#define DRBG_MAX_BYTES_PER_REQUEST  65536   /* Max bytes per DRBG call */
#define DRBG_RESEED_INTERVAL        (1ULL << 48)  /* Reseed after 2^48 calls */

/* Entropy pool parameters */
#define POOL_SIZE                   256     /* Pool size in bytes */
#define POOL_FAST_SIZE              32      /* Fast pool for frequent mixing */
#define POOL_SLOW_SIZE              224     /* Slow pool for accumulation */
#define MIN_ENTROPY_BITS            256     /* Minimum entropy before ready */
#define INITIAL_SEED_ENTROPY        384     /* Entropy bits for initial seed */

/* Health test parameters (NIST SP 800-90B) */
#define REPETITION_COUNT_CUTOFF_H   5       /* High cutoff for alpha=2^-20 */
#define REPETITION_COUNT_CUTOFF     20      /* Cutoff for alpha=2^-40 */
#define ADAPTIVE_WINDOW_SIZE        512     /* Window size for adaptive test */
#define ADAPTIVE_CUTOFF_H           5       /* Cutoff for H=1 (full entropy) */
#define STARTUP_TESTS               1024    /* Bits to test at startup */

/* Timing parameters */
#define RESEED_INTERVAL_SEC         60      /* Reseed every 60 seconds min */
#define RESEED_BYTES_THRESHOLD      (1 << 20)  /* Reseed after 1MB generated */
#define HEALTH_CHECK_INTERVAL       1000    /* Check health every N bytes */

/* QUAC100 QRNG registers (mock addresses) */
#define QUAC100_QRNG_STATUS         0x1000
#define QUAC100_QRNG_DATA           0x1004
#define QUAC100_QRNG_CTRL           0x1008
#define QUAC100_QRNG_ENTROPY_CNT    0x100C
#define QUAC100_QRNG_HEALTH         0x1010

/* QUAC100 QRNG status bits */
#define QUAC100_QRNG_READY          (1 << 0)
#define QUAC100_QRNG_ERROR          (1 << 1)
#define QUAC100_QRNG_HEALTHY        (1 << 2)
#define QUAC100_QRNG_FIFO_FULL      (1 << 3)
#define QUAC100_QRNG_FIFO_EMPTY     (1 << 4)

/* ===========================================================================
 * Internal Data Structures
 * ===========================================================================
 */

/**
 * SHAKE256-based DRBG state
 */
typedef struct {
    uint8_t key[DRBG_KEY_LEN];          /* Key K */
    uint8_t v[DRBG_V_LEN];              /* Counter V */
    uint64_t reseed_counter;            /* Calls since last reseed */
    bool initialized;
} drbg_state_t;

/**
 * Entropy accumulator
 */
typedef struct {
    uint8_t pool[POOL_SIZE];            /* Main entropy pool */
    uint32_t pool_count;                /* Samples added to pool */
    uint32_t entropy_bits;              /* Estimated entropy bits */
    
    /* Fast pool for time-critical mixing */
    uint8_t fast_pool[POOL_FAST_SIZE];
    uint32_t fast_count;
    
    /* Input buffer for batching */
    uint8_t input_buf[64];
    uint32_t input_pos;
    
    /* Mixing state */
    uint64_t mix_counter;
} entropy_pool_t;

/**
 * Continuous health test state
 */
typedef struct {
    /* Repetition count test */
    uint8_t rep_prev_sample;
    uint32_t rep_count;
    bool rep_initialized;
    
    /* Adaptive proportion test */
    uint8_t apt_sample;
    uint32_t apt_count;
    uint32_t apt_window_count;
    bool apt_initialized;
    
    /* Statistics */
    uint64_t samples_tested;
    uint64_t rep_failures;
    uint64_t apt_failures;
    bool healthy;
} health_test_state_t;

/**
 * Extended QRNG context (internal)
 */
typedef struct {
    /* Base context (matches public qrng_ctx_t) */
    qrng_state_t state;
    qrng_source_t primary_source;
    qrng_source_t fallback_source;
    
    /* DRBG state */
    drbg_state_t drbg;
    
    /* Entropy pool */
    entropy_pool_t entropy;
    
    /* Health testing */
    health_test_state_t health_state;
    bool health_check_enabled;
    
    /* Hardware reference */
    void *quac100_dev;
    bool quac100_available;
    
    /* CPU capabilities */
    bool rdrand_available;
    bool rdseed_available;
    
    /* Timing */
    uint64_t last_reseed_time;
    uint64_t bytes_since_reseed;
    
    /* Statistics */
    uint64_t total_bytes_generated;
    uint64_t hw_bytes;
    uint64_t sw_bytes;
    uint64_t quac100_bytes;
    uint64_t rdrand_bytes;
    uint64_t rdseed_bytes;
    uint64_t reseed_count;
    uint64_t entropy_added;
    
    /* Lock placeholder */
    volatile uint32_t lock;
} qrng_internal_ctx_t;

/* ===========================================================================
 * Internal Function Declarations
 * ===========================================================================
 */

/* DRBG operations (csprng.c) */
int drbg_init(drbg_state_t *state, const uint8_t *seed, size_t seed_len);
int drbg_reseed(drbg_state_t *state, const uint8_t *seed, size_t seed_len);
int drbg_generate(drbg_state_t *state, uint8_t *output, size_t len);
void drbg_clear(drbg_state_t *state);
bool drbg_needs_reseed(drbg_state_t *state);

/* Entropy pool operations (entropy_pool.c) */
int entropy_pool_init(entropy_pool_t *pool);
int entropy_pool_add(entropy_pool_t *pool, const uint8_t *data, size_t len, uint32_t entropy_bits);
int entropy_pool_add_fast(entropy_pool_t *pool, uint64_t data);
int entropy_pool_extract(entropy_pool_t *pool, uint8_t *output, size_t len);
uint32_t entropy_pool_available(entropy_pool_t *pool);
void entropy_pool_mix(entropy_pool_t *pool);
void entropy_pool_clear(entropy_pool_t *pool);

/* Health testing (rng_test.c) */
int health_test_init(health_test_state_t *state);
int health_test_sample(health_test_state_t *state, uint8_t sample);
int health_test_block(health_test_state_t *state, const uint8_t *data, size_t len);
bool health_test_is_healthy(health_test_state_t *state);
void health_test_reset(health_test_state_t *state);
int health_test_startup(health_test_state_t *state, const uint8_t *data, size_t len);

/* Statistical tests (rng_test.c) */
int rng_test_frequency(const uint8_t *data, size_t len, double *p_value);
int rng_test_runs(const uint8_t *data, size_t len, double *p_value);
int rng_test_longest_run(const uint8_t *data, size_t len, double *p_value);
int rng_test_monobit(const uint8_t *data, size_t len, double *p_value);

/* Hardware RNG access */
int hw_rng_get_quac100(void *dev, uint8_t *buf, size_t len);
int hw_rng_get_rdrand(uint8_t *buf, size_t len);
int hw_rng_get_rdseed(uint8_t *buf, size_t len);

/* Utility functions */
void secure_zero(void *ptr, size_t len);
uint64_t get_tsc(void);
uint64_t get_time_sec(void);
void cpu_relax(void);

/* ===========================================================================
 * SHAKE256 Interface (from sha3.c)
 * ===========================================================================
 */

extern void shake256(const uint8_t *input, size_t inlen,
                     uint8_t *output, size_t outlen);
extern void sha3_256(const uint8_t *input, size_t len, uint8_t output[32]);

/* ===========================================================================
 * Global Context
 * ===========================================================================
 */

extern qrng_internal_ctx_t *g_qrng;

/* ===========================================================================
 * Debug/Logging
 * ===========================================================================
 */

#ifdef QRNG_DEBUG
#define QRNG_LOG(fmt, ...) debug_print("[QRNG] " fmt "\n", ##__VA_ARGS__)
#else
#define QRNG_LOG(fmt, ...) do {} while(0)
#endif

extern void debug_print(const char *fmt, ...);

#endif /* QUANTAVIRT_PQC_QRNG_INTERNAL_H */
