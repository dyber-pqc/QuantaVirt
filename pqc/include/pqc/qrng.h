/* ===========================================================================
 * QuantaVirt Hypervisor - Quantum Random Number Generator Interface
 * File: pqc/include/pqc/qrng.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Cryptographically Secure Random Number Generation with optional
 * Quantum Random Number Generator (QRNG) hardware support.
 *
 * The QRNG subsystem provides:
 * - True quantum randomness from QUAC100 QRNG hardware (when available)
 * - Software CSPRNG fallback using SHAKE256
 * - Entropy pool management
 * - Health monitoring and continuous testing
 *
 * All cryptographic operations in QuantaVirt use this RNG subsystem to
 * ensure high-quality randomness for key generation, nonces, etc.
 *
 * Reference: NIST SP 800-90B - Recommendation for Entropy Sources
 * Reference: NIST SP 800-90A - DRBG Mechanisms
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_QRNG_H
#define QUANTAVIRT_PQC_QRNG_H

/*
 * Use project types if already included, otherwise pull in boot/types.h.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Entropy pool configuration */
#define QRNG_POOL_SIZE              256     /* Entropy pool size in bytes */
#define QRNG_POOL_BITS              (QRNG_POOL_SIZE * 8)
#define QRNG_RESEED_THRESHOLD       1024    /* Reseed after this many bytes */
#define QRNG_RESEED_INTERVAL        60      /* Reseed at least every N seconds */

/* Health test parameters */
#define QRNG_REPETITION_CUTOFF      20      /* Max consecutive identical bits */
#define QRNG_ADAPTIVE_WINDOW        512     /* Adaptive test window size */
#define QRNG_ADAPTIVE_CUTOFF        325     /* Adaptive test cutoff */

/* Output limits */
#define QRNG_MAX_REQUEST            (64 * 1024)  /* Max bytes per request */

/* ===========================================================================
 * Error Codes
 * ===========================================================================
 */

#define QRNG_SUCCESS                0
#define QRNG_ERROR                  -1
#define QRNG_ERROR_NOT_INIT         -2
#define QRNG_ERROR_NO_ENTROPY       -3
#define QRNG_ERROR_HEALTH_FAIL      -4
#define QRNG_ERROR_HW_FAIL          -5
#define QRNG_ERROR_INVALID_ARG      -6
#define QRNG_ERROR_SEEDING          -7

/* ===========================================================================
 * RNG Source Types
 * ===========================================================================
 */

/**
 * Entropy source types
 */
typedef enum {
    QRNG_SOURCE_NONE        = 0,    /* No source available */
    QRNG_SOURCE_QUAC100     = 1,    /* QUAC100 quantum RNG */
    QRNG_SOURCE_RDRAND      = 2,    /* CPU RDRAND instruction */
    QRNG_SOURCE_RDSEED      = 3,    /* CPU RDSEED instruction */
    QRNG_SOURCE_SOFTWARE    = 4,    /* Software CSPRNG only */
    QRNG_SOURCE_MIXED       = 5,    /* Multiple sources combined */
} qrng_source_t;

/**
 * RNG state
 */
typedef enum {
    QRNG_STATE_UNINIT       = 0,    /* Not initialized */
    QRNG_STATE_SEEDING      = 1,    /* Initial seeding */
    QRNG_STATE_READY        = 2,    /* Ready for use */
    QRNG_STATE_RESEEDING    = 3,    /* Reseeding in progress */
    QRNG_STATE_ERROR        = 4,    /* Error state */
} qrng_state_t;

/* ===========================================================================
 * Health Test Results
 * ===========================================================================
 */

/**
 * Health test status
 */
typedef struct {
    bool repetition_pass;           /* Repetition count test passed */
    bool adaptive_pass;             /* Adaptive proportion test passed */
    uint32_t last_test_time;        /* Last test timestamp */
    uint32_t tests_run;             /* Total tests run */
    uint32_t tests_failed;          /* Total tests failed */
    uint32_t consecutive_fails;     /* Consecutive failures */
} qrng_health_t;

/* ===========================================================================
 * QRNG Context
 * ===========================================================================
 */

/**
 * QRNG context structure
 */
typedef struct {
    /* State */
    qrng_state_t state;
    qrng_source_t primary_source;
    qrng_source_t fallback_source;

    /* Entropy pool (SHAKE256-based DRBG state) */
    uint8_t pool[QRNG_POOL_SIZE];
    uint64_t pool_reseed_count;
    uint64_t bytes_since_reseed;
    uint64_t last_reseed_time;

    /* DRBG state (SHAKE256) */
    uint8_t drbg_key[32];
    uint8_t drbg_v[32];
    uint64_t drbg_reseed_counter;

    /* Health monitoring */
    qrng_health_t health;
    bool health_check_enabled;

    /* Hardware reference (if available) */
    void *quac100_dev;              /* QUAC100 device context */
    bool quac100_available;

    /* CPU capabilities */
    bool rdrand_available;
    bool rdseed_available;

    /* Statistics */
    uint64_t total_bytes_generated;
    uint64_t hw_bytes;              /* Bytes from hardware */
    uint64_t sw_bytes;              /* Bytes from software */
    uint64_t reseeds;               /* Number of reseeds */

    /* Synchronization */
    /* spinlock_t lock; */          /* Would use hypervisor spinlock */
} qrng_ctx_t;

/* Global QRNG context */
extern qrng_ctx_t *g_qrng_ctx;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the QRNG subsystem
 *
 * Detects available entropy sources and initializes the CSPRNG.
 *
 * @param quac100_dev   QUAC100 device context (NULL if not available)
 * @return              0 on success
 */
int qrng_init(void *quac100_dev);

/**
 * Shutdown the QRNG subsystem
 *
 * Securely zeroizes all state.
 */
void qrng_shutdown(void);

/**
 * Check if QRNG is ready
 *
 * @return  true if ready to generate random bytes
 */
bool qrng_is_ready(void);

/**
 * Get current entropy source
 *
 * @return  Primary entropy source in use
 */
qrng_source_t qrng_get_source(void);

/* ===========================================================================
 * Random Number Generation
 * ===========================================================================
 */

/**
 * Generate cryptographically secure random bytes
 *
 * This is the main API for all random number needs. It automatically
 * uses the best available source and handles reseeding.
 *
 * @param buf   Output buffer
 * @param len   Number of bytes to generate
 * @return      0 on success
 */
int qrng_get_bytes(uint8_t *buf, size_t len);

/**
 * Generate random bytes from hardware only (if available)
 *
 * Does not use the DRBG - directly returns hardware entropy.
 * Use only when true hardware randomness is required.
 *
 * @param buf   Output buffer
 * @param len   Number of bytes to generate
 * @return      0 on success, QRNG_ERROR_HW_FAIL if no hardware available
 */
int qrng_get_bytes_hw(uint8_t *buf, size_t len);

/**
 * Generate a random 32-bit integer
 *
 * @return  Random uint32_t
 */
uint32_t qrng_get_u32(void);

/**
 * Generate a random 64-bit integer
 *
 * @return  Random uint64_t
 */
uint64_t qrng_get_u64(void);

/**
 * Generate a random integer in range [0, max)
 *
 * Uses rejection sampling for uniform distribution.
 *
 * @param max   Upper bound (exclusive)
 * @return      Random value in range
 */
uint32_t qrng_get_range(uint32_t max);

/* ===========================================================================
 * Entropy Management
 * ===========================================================================
 */

/**
 * Add external entropy to the pool
 *
 * Can be used to mix in additional entropy from any source
 * (jitter, interrupt timing, user input, etc.)
 *
 * @param entropy   Entropy data
 * @param len       Length of entropy data
 * @param bits      Estimated entropy bits (0 = unknown)
 * @return          0 on success
 */
int qrng_add_entropy(const uint8_t *entropy, size_t len, uint32_t bits);

/**
 * Force reseed from hardware sources
 *
 * @return  0 on success
 */
int qrng_reseed(void);

/**
 * Get estimated entropy available
 *
 * @return  Estimated entropy bits available
 */
uint32_t qrng_get_entropy_available(void);

/* ===========================================================================
 * Health Monitoring
 * ===========================================================================
 */

/**
 * Run health tests on entropy source
 *
 * @return  0 if healthy, QRNG_ERROR_HEALTH_FAIL if tests fail
 */
int qrng_health_test(void);

/**
 * Get health test status
 *
 * @param health    Output health status
 * @return          0 on success
 */
int qrng_get_health_status(qrng_health_t *health);

/**
 * Enable/disable continuous health testing
 *
 * @param enable    true to enable
 */
void qrng_set_health_check(bool enable);

/* ===========================================================================
 * QUAC100 QRNG Direct Access
 * ===========================================================================
 */

/**
 * Check if QUAC100 QRNG is available
 *
 * @return  true if QUAC100 QRNG is available and healthy
 */
bool qrng_quac100_available(void);

/**
 * Get bytes directly from QUAC100 QRNG
 *
 * Bypasses the entropy pool for true quantum randomness.
 *
 * @param buf   Output buffer
 * @param len   Number of bytes
 * @return      0 on success
 */
int qrng_quac100_get_bytes(uint8_t *buf, size_t len);

/**
 * Get QUAC100 QRNG health status
 *
 * @return  0 if healthy
 */
int qrng_quac100_health_check(void);

/* ===========================================================================
 * CPU RNG Instructions
 * ===========================================================================
 */

/**
 * Check if RDRAND is available
 *
 * @return  true if CPU supports RDRAND
 */
bool qrng_rdrand_available(void);

/**
 * Check if RDSEED is available
 *
 * @return  true if CPU supports RDSEED
 */
bool qrng_rdseed_available(void);

/**
 * Get 64-bit value from RDRAND
 *
 * @param value Output value
 * @return      true on success
 */
bool qrng_rdrand64(uint64_t *value);

/**
 * Get 64-bit value from RDSEED
 *
 * @param value Output value
 * @return      true on success
 */
bool qrng_rdseed64(uint64_t *value);

/* ===========================================================================
 * Statistics
 * ===========================================================================
 */

/**
 * QRNG statistics structure
 */
typedef struct {
    uint64_t total_bytes;           /* Total bytes generated */
    uint64_t hw_bytes;              /* Bytes from hardware sources */
    uint64_t sw_bytes;              /* Bytes from software DRBG */
    uint64_t quac100_bytes;         /* Bytes from QUAC100 QRNG */
    uint64_t rdrand_bytes;          /* Bytes from RDRAND */
    uint64_t rdseed_bytes;          /* Bytes from RDSEED */
    uint64_t reseed_count;          /* Number of reseeds */
    uint64_t entropy_added;         /* External entropy bytes added */
    uint32_t health_tests_run;      /* Health tests executed */
    uint32_t health_tests_failed;   /* Health tests failed */
    qrng_source_t current_source;   /* Current primary source */
    qrng_state_t state;             /* Current state */
} qrng_stats_t;

/**
 * Get QRNG statistics
 *
 * @param stats Output statistics structure
 */
void qrng_get_stats(qrng_stats_t *stats);

/**
 * Reset statistics counters
 */
void qrng_reset_stats(void);

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump QRNG state for debugging
 */
void qrng_dump_state(void);

/**
 * Run QRNG self-test suite
 *
 * @return  Number of failed tests (0 = all pass)
 */
int qrng_self_test(void);

#endif /* QUANTAVIRT_PQC_QRNG_H */
