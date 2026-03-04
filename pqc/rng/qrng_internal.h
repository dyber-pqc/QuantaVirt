/* ===========================================================================
 * QuantaVirt Hypervisor - QRNG Internal Header
 * File: pqc/rng/qrng_internal.h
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

/* ===========================================================================
 * Internal Constants
 * ===========================================================================
 */

/* SHAKE256 DRBG parameters (NIST SP 800-90A style) */
#define DRBG_SEED_LEN               48      /* Seed length in bytes */
#define DRBG_KEY_LEN                32      /* Key length */
#define DRBG_V_LEN                  16      /* Counter V length */
#define DRBG_MAX_BYTES_PER_REQUEST  65536   /* Max bytes per DRBG call */
#define DRBG_RESEED_INTERVAL        (1ULL << 48)  /* Reseed after 2^48 requests */

/* Entropy pool parameters */
#define POOL_SIZE                   256     /* Pool size in bytes */
#define POOL_HASH_SIZE              32      /* SHA3-256 output */
#define MIN_ENTROPY_BITS            256     /* Minimum entropy before ready */
#define INITIAL_SEED_ENTROPY        384     /* Entropy bits for initial seed */
#define ENTROPY_PER_RDRAND          0       /* Conservative: 0 bits per RDRAND */
#define ENTROPY_PER_RDSEED          64      /* RDSEED provides full entropy */
#define ENTROPY_PER_QUAC100         64      /* QUAC100 QRNG: full entropy per 8 bytes */

/* Health test parameters (NIST SP 800-90B) */
#define REPETITION_COUNT_CUTOFF     20      /* Cutoff C for alpha=2^-40, H=1 */
#define ADAPTIVE_WINDOW_SIZE        512     /* Window W for adaptive test */
#define ADAPTIVE_CUTOFF             325     /* Cutoff for W=512, H=4, alpha=2^-30 */
#define STARTUP_SAMPLES             1024    /* Samples to test at startup */
#define CONTINUOUS_TEST_INTERVAL    256     /* Test every N bytes */

/* Timing parameters */
#define RESEED_INTERVAL_SEC         60      /* Force reseed every 60 seconds */
#define RESEED_BYTES_THRESHOLD      (1 << 20)  /* Reseed after 1MB generated */
#define HEALTH_CHECK_INTERVAL_BYTES 4096    /* Health check every 4KB */

/* QUAC100 QRNG register offsets (from QUAC100 MMIO base) */
#define QUAC100_QRNG_BASE           0x1000
#define QUAC100_QRNG_STATUS         0x00    /* Status register */
#define QUAC100_QRNG_CTRL           0x04    /* Control register */
#define QUAC100_QRNG_DATA           0x08    /* Data register (32-bit) */
#define QUAC100_QRNG_DATA64         0x10    /* Data register (64-bit) */
#define QUAC100_QRNG_FIFO_LEVEL     0x18    /* FIFO fill level */
#define QUAC100_QRNG_HEALTH         0x1C    /* Health status */
#define QUAC100_QRNG_ENTROPY_EST    0x20    /* Entropy estimate */

/* QUAC100 QRNG status bits */
#define QUAC100_QRNG_STS_READY      (1 << 0)
#define QUAC100_QRNG_STS_ERROR      (1 << 1)
#define QUAC100_QRNG_STS_HEALTHY    (1 << 2)
#define QUAC100_QRNG_STS_FIFO_FULL  (1 << 3)
#define QUAC100_QRNG_STS_FIFO_EMPTY (1 << 4)
#define QUAC100_QRNG_STS_STARTUP_OK (1 << 5)

/* QUAC100 QRNG control bits */
#define QUAC100_QRNG_CTRL_ENABLE    (1 << 0)
#define QUAC100_QRNG_CTRL_RESET     (1 << 1)
#define QUAC100_QRNG_CTRL_HEALTH_EN (1 << 2)
#define QUAC100_QRNG_CTRL_FAST_MODE (1 << 3)

/* CPUID feature bits */
#define CPUID_RDRAND_BIT            (1 << 30)   /* ECX bit 30 for RDRAND */
#define CPUID_RDSEED_BIT            (1 << 18)   /* EBX bit 18 for RDSEED */

/* ===========================================================================
 * Internal Data Structures
 * ===========================================================================
 */

/**
 * SHAKE256-based DRBG state
 * Based on NIST SP 800-90A Hash_DRBG adapted for SHAKE256
 */
typedef struct {
    uint8_t key[DRBG_KEY_LEN];          /* Internal key K */
    uint8_t v[DRBG_V_LEN];              /* Counter value V */
    uint64_t reseed_counter;            /* Requests since reseed */
    bool initialized;                   /* Has been seeded */
    bool prediction_resistance;         /* Request fresh entropy each call */
} drbg_state_t;

/**
 * Entropy accumulator pool
 * Uses a mixing function based on SHA3-256
 */
typedef struct {
    uint8_t pool[POOL_SIZE];            /* Main entropy pool */
    uint32_t pool_pos;                  /* Current write position */
    uint32_t entropy_bits;              /* Estimated entropy bits */
    uint64_t samples_added;             /* Total samples added */
    
    /* Input buffer for batching small additions */
    uint8_t input_buf[64];
    uint32_t input_pos;
    
    /* Mixing counter for domain separation */
    uint64_t mix_counter;
    
    /* Last extraction time */
    uint64_t last_extract_time;
} entropy_pool_t;

/**
 * NIST SP 800-90B continuous health test state
 */
typedef struct {
    /* Repetition Count Test state */
    uint8_t rct_prev_sample;            /* Previous sample */
    uint32_t rct_count;                 /* Count of repetitions */
    bool rct_initialized;               /* Test initialized */
    
    /* Adaptive Proportion Test state */
    uint8_t apt_current_sample;         /* Sample being counted */
    uint32_t apt_count;                 /* Count of current sample */
    uint32_t apt_window_pos;            /* Position in window */
    bool apt_initialized;               /* Test initialized */
    
    /* Statistics */
    uint64_t samples_tested;
    uint64_t rct_failures;
    uint64_t apt_failures;
    uint64_t total_failures;
    
    /* Current health status */
    bool healthy;
    uint32_t consecutive_failures;
} health_test_state_t;

/**
 * QUAC100 QRNG hardware context
 */
typedef struct {
    void *mmio_base;                    /* MMIO base address */
    bool initialized;
    bool healthy;
    uint32_t fifo_size;                 /* FIFO depth in bytes */
    uint64_t bytes_generated;
    uint64_t errors;
} quac100_qrng_t;

/**
 * Extended QRNG context (internal use)
 */
typedef struct {
    /* State machine */
    qrng_state_t state;
    qrng_source_t primary_source;
    qrng_source_t fallback_source;
    
    /* SHAKE256 DRBG */
    drbg_state_t drbg;
    
    /* Entropy accumulator */
    entropy_pool_t entropy;
    
    /* Health testing */
    health_test_state_t health_state;
    bool health_check_enabled;
    uint64_t bytes_since_health_check;
    
    /* QUAC100 hardware (if available) */
    quac100_qrng_t quac100;
    bool quac100_available;
    
    /* CPU RNG capabilities */
    bool rdrand_available;
    bool rdseed_available;
    
    /* Timing for reseeding */
    uint64_t last_reseed_tsc;
    uint64_t tsc_per_second;            /* For time calculations */
    uint64_t bytes_since_reseed;
    
    /* Statistics */
    uint64_t total_bytes_generated;
    uint64_t hw_bytes;
    uint64_t sw_bytes;
    uint64_t quac100_bytes;
    uint64_t rdrand_bytes;
    uint64_t rdseed_bytes;
    uint64_t reseed_count;
    uint64_t entropy_added_bytes;
    uint32_t health_tests_run;
    uint32_t health_tests_failed;
    
    /* Simple spinlock for thread safety */
    volatile uint32_t lock;
    volatile uint32_t lock_holder;
} qrng_internal_ctx_t;

/* ===========================================================================
 * Internal Function Declarations - CSPRNG (csprng.c)
 * ===========================================================================
 */

/**
 * Initialize DRBG state
 */
int drbg_init(drbg_state_t *state);

/**
 * Seed/reseed the DRBG
 */
int drbg_seed(drbg_state_t *state, const uint8_t *seed, size_t seed_len,
              const uint8_t *personalization, size_t pers_len);

/**
 * Reseed with additional entropy
 */
int drbg_reseed(drbg_state_t *state, const uint8_t *entropy, size_t entropy_len,
                const uint8_t *additional, size_t additional_len);

/**
 * Generate random bytes
 */
int drbg_generate(drbg_state_t *state, uint8_t *output, size_t len,
                  const uint8_t *additional, size_t additional_len);

/**
 * Check if reseed is needed
 */
bool drbg_needs_reseed(const drbg_state_t *state);

/**
 * Clear DRBG state securely
 */
void drbg_clear(drbg_state_t *state);

/* ===========================================================================
 * Internal Function Declarations - Entropy Pool (entropy_pool.c)
 * ===========================================================================
 */

/**
 * Initialize entropy pool
 */
int entropy_pool_init(entropy_pool_t *pool);

/**
 * Add entropy to pool
 */
int entropy_pool_add(entropy_pool_t *pool, const uint8_t *data, size_t len,
                     uint32_t entropy_bits);

/**
 * Add single 64-bit value (fast path for timestamps, etc.)
 */
void entropy_pool_add_u64(entropy_pool_t *pool, uint64_t value, uint32_t entropy_bits);

/**
 * Extract entropy from pool
 */
int entropy_pool_extract(entropy_pool_t *pool, uint8_t *output, size_t len);

/**
 * Get estimated available entropy
 */
uint32_t entropy_pool_available(const entropy_pool_t *pool);

/**
 * Force pool mixing
 */
void entropy_pool_mix(entropy_pool_t *pool);

/**
 * Clear pool securely
 */
void entropy_pool_clear(entropy_pool_t *pool);

/* ===========================================================================
 * Internal Function Declarations - Health Tests (rng_test.c)
 * ===========================================================================
 */

/**
 * Initialize health test state
 */
int health_test_init(health_test_state_t *state);

/**
 * Process single sample through health tests
 */
int health_test_sample(health_test_state_t *state, uint8_t sample);

/**
 * Process block of samples
 */
int health_test_block(health_test_state_t *state, const uint8_t *data, size_t len);

/**
 * Run startup health tests
 */
int health_test_startup(health_test_state_t *state, const uint8_t *data, size_t len);

/**
 * Check if source is healthy
 */
bool health_test_is_healthy(const health_test_state_t *state);

/**
 * Reset health test state
 */
void health_test_reset(health_test_state_t *state);

/**
 * Get health test statistics
 */
void health_test_get_stats(const health_test_state_t *state,
                           uint64_t *samples, uint64_t *failures);

/* Statistical tests for validation */
int rng_test_monobit(const uint8_t *data, size_t bits, double *p_value);
int rng_test_frequency(const uint8_t *data, size_t len, double *p_value);
int rng_test_runs(const uint8_t *data, size_t len, double *p_value);
int rng_test_longest_run(const uint8_t *data, size_t len, double *p_value);
int rng_test_chi_square(const uint8_t *data, size_t len, double *p_value);

/* ===========================================================================
 * Hardware Access Functions
 * ===========================================================================
 */

/* QUAC100 QRNG */
int quac100_qrng_init(quac100_qrng_t *qrng, void *mmio_base);
int quac100_qrng_read(quac100_qrng_t *qrng, uint8_t *buf, size_t len);
int quac100_qrng_health_check(quac100_qrng_t *qrng);
void quac100_qrng_shutdown(quac100_qrng_t *qrng);

/* CPU RDRAND/RDSEED */
bool cpu_has_rdrand(void);
bool cpu_has_rdseed(void);
bool rdrand_u64(uint64_t *value);
bool rdseed_u64(uint64_t *value);
int rdrand_bytes(uint8_t *buf, size_t len);
int rdseed_bytes(uint8_t *buf, size_t len);

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get CPU timestamp counter
 */
static inline uint64_t get_tsc(void)
{
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/**
 * CPU pause/relax instruction
 */
static inline void cpu_relax(void)
{
    __asm__ __volatile__("pause" ::: "memory");
}

/**
 * Memory barrier
 */
static inline void memory_barrier(void)
{
    __asm__ __volatile__("mfence" ::: "memory");
}

/**
 * Secure memory zeroing (won't be optimized away)
 */
void secure_memzero(void *ptr, size_t len);

/**
 * Constant-time memory comparison
 */
int secure_memcmp(const void *a, const void *b, size_t len);

/* ===========================================================================
 * Global Context
 * ===========================================================================
 */

extern qrng_internal_ctx_t *g_qrng;

/* ===========================================================================
 * Debug/Logging
 * ===========================================================================
 */

/* debug_printf is used by both QRNG_DBG (conditional) and QRNG_ERR (always) */
extern void debug_printf(const char *fmt, ...);

#ifdef QRNG_DEBUG
#define QRNG_DBG(fmt, ...) debug_printf("[QRNG] " fmt "\n", ##__VA_ARGS__)
#else
#define QRNG_DBG(fmt, ...) ((void)0)
#endif

#define QRNG_ERR(fmt, ...) debug_printf("[QRNG ERROR] " fmt "\n", ##__VA_ARGS__)

#endif /* QUANTAVIRT_PQC_QRNG_INTERNAL_H */
