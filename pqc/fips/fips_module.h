/* ===========================================================================
 * QuantaVirt Hypervisor - FIPS 140-3 Cryptographic Module Boundary
 * File: pqc/fips/fips_module.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Defines the FIPS 140-3 cryptographic module boundary for QuantaVirt's
 * post-quantum cryptographic algorithms. The module includes:
 *
 * - ML-KEM-768/1024 (FIPS 203) -- Key Encapsulation
 * - ML-DSA-65/87 (FIPS 204) -- Digital Signatures
 * - SHA3-256/512, SHAKE256 -- Hash functions (FIPS 202)
 * - AES-256-GCM -- Authenticated Encryption
 * - QRNG -- Quantum Random Number Generator
 *
 * The module implements:
 * - Power-On Self-Tests (POST) with Known Answer Tests (KAT)
 * - Continuous random number generator test
 * - Module state machine (Power-on -> Self-Test -> Operational / Error)
 * - Secure zeroization of all key material
 * - Module integrity verification (HMAC-SHA3-256)
 *
 * Reference: NIST SP 800-140, FIPS 140-3 Implementation Guidance
 */

#ifndef QUANTAVIRT_PQC_FIPS_MODULE_H
#define QUANTAVIRT_PQC_FIPS_MODULE_H

#include <stdint.h>
#include <stddef.h>

/* ===========================================================================
 * Module State Machine
 * ===========================================================================
 */

typedef enum {
    FIPS_STATE_INIT = 0,        /* Initial state, not yet tested */
    FIPS_STATE_SELFTEST,        /* Running POST / KATs */
    FIPS_STATE_OK,              /* Self-tests passed -- crypto available */
    FIPS_STATE_ERROR,           /* Self-test failure -- crypto disabled */
    FIPS_STATE_SHUTDOWN         /* Module zeroized and stopped */
} fips_module_state_t;

/* ===========================================================================
 * POST (Power-On Self-Test) Bitmask Flags
 * ===========================================================================
 */

#define FIPS_POST_MLKEM768      (1U << 0)   /* ML-KEM-768 KAT */
#define FIPS_POST_MLKEM1024     (1U << 1)   /* ML-KEM-1024 KAT */
#define FIPS_POST_MLDSA65       (1U << 2)   /* ML-DSA-65 KAT */
#define FIPS_POST_MLDSA87       (1U << 3)   /* ML-DSA-87 KAT */
#define FIPS_POST_SHA3_256      (1U << 4)   /* SHA3-256 KAT */
#define FIPS_POST_SHA3_512      (1U << 5)   /* SHA3-512 KAT */
#define FIPS_POST_SHAKE256      (1U << 6)   /* SHAKE256 KAT */
#define FIPS_POST_AES_GCM       (1U << 7)   /* AES-256-GCM KAT */
#define FIPS_POST_RNG           (1U << 8)   /* CTRNG health check */
#define FIPS_POST_INTEGRITY     (1U << 9)   /* Module integrity check */

#define FIPS_POST_ALL           (FIPS_POST_MLKEM768 | FIPS_POST_MLKEM1024 | \
                                 FIPS_POST_MLDSA65 | FIPS_POST_MLDSA87 |   \
                                 FIPS_POST_SHA3_256 | FIPS_POST_SHA3_512 |  \
                                 FIPS_POST_SHAKE256 | FIPS_POST_AES_GCM |   \
                                 FIPS_POST_RNG | FIPS_POST_INTEGRITY)

/* ===========================================================================
 * POST Result Structure
 * ===========================================================================
 */

typedef struct {
    uint32_t    passed;         /* Bitmask of passed tests */
    uint32_t    failed;         /* Bitmask of failed tests */
    uint32_t    total_tests;    /* Number of individual tests run */
    uint64_t    duration_us;    /* Total POST duration in microseconds */
} fips_post_result_t;

/* ===========================================================================
 * Module Status
 * ===========================================================================
 */

typedef struct {
    fips_module_state_t state;
    fips_post_result_t  post_result;
    int                 approved_mode;  /* 1=approved algorithms only */
    uint64_t            operations;     /* Total crypto operations performed */
    uint64_t            rng_bytes;      /* Total RNG bytes generated */
} fips_module_status_t;

/* ===========================================================================
 * Module Lifecycle API
 * ===========================================================================
 */

/**
 * Initialize the FIPS module and run Power-On Self-Tests.
 * Must be called before any cryptographic operations.
 *
 * Transitions: INIT -> SELFTEST -> OK or ERROR
 *
 * @return  0 if all self-tests pass, -1 on failure (module enters ERROR)
 */
int fips_module_init(void);

/**
 * Get current module state.
 *
 * @return  Current FIPS module state enum value
 */
fips_module_state_t fips_module_status(void);

/**
 * Get full module status including POST results and counters.
 *
 * @param status    Output status structure (must not be NULL)
 */
void fips_module_get_status(fips_module_status_t *status);

/**
 * Check if the module is in operational state (crypto available).
 *
 * @return  1 if operational, 0 otherwise
 */
int fips_module_is_operational(void);

/**
 * Run self-tests on demand (conditional self-test).
 *
 * @param result    Output POST result structure
 * @return          0 if all tests pass, -1 on any failure
 */
int fips_module_self_test(fips_post_result_t *result);

/**
 * Shutdown the module -- zeroize all key material via fips_zeroize().
 * Transitions state to SHUTDOWN.
 */
void fips_module_shutdown(void);

/**
 * Record a crypto operation (for audit/status tracking).
 */
void fips_module_record_operation(void);

/**
 * Record RNG bytes generated (for audit/status tracking).
 *
 * @param bytes     Number of RNG bytes generated
 */
void fips_module_record_rng(uint64_t bytes);

/* ===========================================================================
 * Known Answer Test (KAT) Functions
 *
 * Each returns 0 on pass, -1 on fail.
 * ===========================================================================
 */

/** ML-KEM-768 KAT: keygen + encaps/decaps roundtrip */
int fips_run_kat_mlkem768(void);

/** ML-KEM-1024 KAT: keygen + encaps/decaps roundtrip */
int fips_run_kat_mlkem1024(void);

/** ML-DSA-65 KAT: keygen + sign/verify roundtrip */
int fips_run_kat_mldsa65(void);

/** ML-DSA-87 KAT: keygen + sign/verify roundtrip */
int fips_run_kat_mldsa87(void);

/** SHA3-256 KAT: NIST test vector for "abc" */
int fips_run_kat_sha3_256(void);

/** SHA3-512 KAT: NIST test vector for "abc" */
int fips_run_kat_sha3_512(void);

/** SHAKE256 KAT: NIST test vector */
int fips_run_kat_shake256(void);

/* ===========================================================================
 * Integrity Check
 * ===========================================================================
 */

/**
 * Module integrity check.
 * Computes HMAC-SHA3-256 over the module .text section and compares
 * against an embedded expected value.
 *
 * In development builds the expected hash equals the computed hash
 * (always passes). In production, set by a build-time signing tool.
 *
 * @return  0 on pass, -1 on fail
 */
int fips_run_integrity_check(void);

/* ===========================================================================
 * Zeroization
 * ===========================================================================
 */

/**
 * Zeroize all known key material buffers.
 * Uses volatile writes to prevent compiler optimization.
 * Verifies zeroization by re-reading each buffer.
 *
 * @return  0 on success, -1 if verification failed
 */
int fips_zeroize(void);

#endif /* QUANTAVIRT_PQC_FIPS_MODULE_H */
