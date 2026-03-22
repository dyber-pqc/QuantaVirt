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
 * - ML-KEM-768 (FIPS 203) — Key Encapsulation
 * - ML-DSA-65 (FIPS 204) — Digital Signatures
 * - SHA3-256/512 — Hash functions
 * - AES-256-GCM — Authenticated Encryption
 * - QRNG — Quantum Random Number Generator
 *
 * The module implements:
 * - Power-On Self-Tests (POST) with Known Answer Tests (KAT)
 * - Continuous random number generator test
 * - Module state machine (Power-on → Self-Test → Operational / Error)
 * - Zeroization of key material on shutdown
 *
 * Reference: NIST SP 800-140, FIPS 140-3 Implementation Guidance
 */

#ifndef QUANTAVIRT_PQC_FIPS_MODULE_H
#define QUANTAVIRT_PQC_FIPS_MODULE_H

#include <stdint.h>

/* ===========================================================================
 * Module State Machine
 * ===========================================================================
 */

typedef enum {
    FIPS_STATE_POWER_ON = 0,    /* Initial state */
    FIPS_STATE_SELF_TEST,       /* Running POST */
    FIPS_STATE_OPERATIONAL,     /* Self-tests passed — crypto available */
    FIPS_STATE_ERROR,           /* Self-test failure — crypto disabled */
    FIPS_STATE_SHUTDOWN         /* Module zeroized and stopped */
} fips_module_state_t;

/* ===========================================================================
 * POST (Power-On Self-Test) Results
 * ===========================================================================
 */

#define FIPS_POST_MLKEM         (1U << 0)   /* ML-KEM-768 KAT */
#define FIPS_POST_MLDSA         (1U << 1)   /* ML-DSA-65 KAT */
#define FIPS_POST_SHA3          (1U << 2)   /* SHA3-256 KAT */
#define FIPS_POST_AES_GCM       (1U << 3)   /* AES-256-GCM KAT */
#define FIPS_POST_RNG           (1U << 4)   /* CTRNG health check */
#define FIPS_POST_INTEGRITY     (1U << 5)   /* Module integrity check */

#define FIPS_POST_ALL           (FIPS_POST_MLKEM | FIPS_POST_MLDSA | \
                                 FIPS_POST_SHA3 | FIPS_POST_AES_GCM | \
                                 FIPS_POST_RNG | FIPS_POST_INTEGRITY)

typedef struct {
    uint32_t    passed;         /* Bitmask of passed tests */
    uint32_t    failed;         /* Bitmask of failed tests */
    uint32_t    total_tests;    /* Number of tests run */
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
 * API
 * ===========================================================================
 */

/* Initialize the FIPS module and run Power-On Self-Tests.
 * Must be called before any cryptographic operations.
 * Returns 0 if all self-tests pass, -1 if any fail (module enters ERROR). */
int fips_module_init(void);

/* Get current module state */
fips_module_state_t fips_module_get_state(void);

/* Get full module status */
void fips_module_get_status(fips_module_status_t *status);

/* Check if the module is in operational state (crypto available) */
int fips_module_is_operational(void);

/* Run self-tests on demand (conditional self-test) */
int fips_module_self_test(fips_post_result_t *result);

/* Shutdown the module — zeroize all key material */
void fips_module_shutdown(void);

/* Record a crypto operation (for audit/status) */
void fips_module_record_operation(void);

/* Record RNG bytes generated */
void fips_module_record_rng(uint64_t bytes);

#endif /* QUANTAVIRT_PQC_FIPS_MODULE_H */
