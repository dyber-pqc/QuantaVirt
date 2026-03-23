/* ===========================================================================
 * QuantaVirt Hypervisor - FIPS 140-3 Cryptographic Module
 * File: pqc/fips/fips_module.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * FIPS 140-3 cryptographic module boundary implementation.  Manages the
 * module lifecycle, orchestrates Power-On Self-Tests (KATs for every
 * approved algorithm), and enforces the state machine:
 *
 *      INIT  -->  SELFTEST  -->  OK
 *                     |
 *                     +-------->  ERROR  (all crypto returns -EACCES)
 *
 * On ERROR the module is locked: every public crypto operation must check
 * fips_module_is_operational() before proceeding.
 */

#include "fips_module.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>

/* ===========================================================================
 * Module-global state  (file-scope, not exported)
 * ===========================================================================
 */

static struct {
    fips_module_state_t state;
    fips_post_result_t  last_post;
    int                 approved_mode;
    uint64_t            operations;
    uint64_t            rng_bytes;
} g_fips = {
    .state         = FIPS_STATE_INIT,
    .approved_mode = 1
};

/* ===========================================================================
 * Internal helpers
 * ===========================================================================
 */

/**
 * Run a single KAT, update the result bitmask, and log the outcome.
 *
 * @param name      Human-readable test name for logging
 * @param kat_fn    KAT function pointer (returns 0=pass, -1=fail)
 * @param flag      Bitmask flag for this test (e.g. FIPS_POST_SHA3_256)
 * @param result    POST result accumulator
 * @param all_ok    Pointer to running "all passed" flag (set to 0 on fail)
 */
static void fips_run_one(const char *name,
                          int (*kat_fn)(void),
                          uint32_t flag,
                          fips_post_result_t *result,
                          int *all_ok)
{
    int rc;

    result->total_tests++;
    rc = kat_fn();
    if (rc == 0) {
        result->passed |= flag;
        printf("[FIPS] %s KAT: PASSED\n", name);
    } else {
        result->failed |= flag;
        *all_ok = 0;
        printf("[FIPS] %s KAT: FAILED\n", name);
    }
}

/* ===========================================================================
 * Public API -- Module lifecycle
 * ===========================================================================
 */

int fips_module_init(void)
{
    fips_post_result_t result;
    int ret;

    if (g_fips.state == FIPS_STATE_OK) {
        return 0;   /* Already operational */
    }

    printf("[FIPS] ========================================\n");
    printf("[FIPS] FIPS 140-3 Power-On Self-Test (POST)\n");
    printf("[FIPS] Module: QuantaVirt PQC Cryptographic Module v1.0\n");
    printf("[FIPS] ========================================\n");

    g_fips.state = FIPS_STATE_SELFTEST;

    ret = fips_module_self_test(&result);
    g_fips.last_post = result;

    if (ret == 0) {
        g_fips.state = FIPS_STATE_OK;
        printf("[FIPS] POST: ALL PASSED (%u tests)\n",
               result.total_tests);
        printf("[FIPS] Module state: OPERATIONAL\n");
    } else {
        g_fips.state = FIPS_STATE_ERROR;
        printf("[FIPS] POST: FAILED (passed=0x%X, failed=0x%X)\n",
               result.passed, result.failed);
        printf("[FIPS] Module state: ERROR -- crypto operations disabled\n");
        printf("[FIPS] All crypto calls will return -EACCES (%d)\n", -EACCES);
    }

    printf("[FIPS] ========================================\n");
    return ret;
}

fips_module_state_t fips_module_status(void)
{
    return g_fips.state;
}

void fips_module_get_status(fips_module_status_t *status)
{
    if (!status)
        return;

    status->state         = g_fips.state;
    status->post_result   = g_fips.last_post;
    status->approved_mode = g_fips.approved_mode;
    status->operations    = g_fips.operations;
    status->rng_bytes     = g_fips.rng_bytes;
}

int fips_module_is_operational(void)
{
    return g_fips.state == FIPS_STATE_OK;
}

/* ===========================================================================
 * Self-test orchestration
 *
 * Calls each individual KAT declared in fips_module.h.  The actual test
 * logic lives in fips_kat.c, fips_integrity.c, etc.
 * ===========================================================================
 */

int fips_module_self_test(fips_post_result_t *result)
{
    int all_ok = 1;

    memset(result, 0, sizeof(*result));

    /* --- Hash KATs (fastest, run first) --- */
    fips_run_one("SHA3-256",   fips_run_kat_sha3_256,   FIPS_POST_SHA3_256,  result, &all_ok);
    fips_run_one("SHA3-512",   fips_run_kat_sha3_512,   FIPS_POST_SHA3_512,  result, &all_ok);
    fips_run_one("SHAKE256",   fips_run_kat_shake256,    FIPS_POST_SHAKE256,  result, &all_ok);

    /* --- KEM KATs --- */
    fips_run_one("ML-KEM-768",  fips_run_kat_mlkem768,  FIPS_POST_MLKEM768,  result, &all_ok);
    fips_run_one("ML-KEM-1024", fips_run_kat_mlkem1024, FIPS_POST_MLKEM1024, result, &all_ok);

    /* --- Signature KATs --- */
    fips_run_one("ML-DSA-65",  fips_run_kat_mldsa65,    FIPS_POST_MLDSA65,   result, &all_ok);
    fips_run_one("ML-DSA-87",  fips_run_kat_mldsa87,    FIPS_POST_MLDSA87,   result, &all_ok);

    /* --- Module integrity --- */
    fips_run_one("Integrity",  fips_run_integrity_check, FIPS_POST_INTEGRITY, result, &all_ok);

    return all_ok ? 0 : -1;
}

/* ===========================================================================
 * Shutdown -- delegates heavy lifting to fips_zeroize()
 * ===========================================================================
 */

void fips_module_shutdown(void)
{
    printf("[FIPS] Module shutdown -- zeroizing key material\n");

    /* Zeroize all crypto key buffers (implemented in fips_zeroize.c) */
    (void)fips_zeroize();

    /* Clear module-internal bookkeeping */
    memset(&g_fips, 0, sizeof(g_fips));
    g_fips.state = FIPS_STATE_SHUTDOWN;

    printf("[FIPS] Module state: SHUTDOWN\n");
}

/* ===========================================================================
 * Audit helpers
 * ===========================================================================
 */

void fips_module_record_operation(void)
{
    if (g_fips.state == FIPS_STATE_OK)
        g_fips.operations++;
}

void fips_module_record_rng(uint64_t bytes)
{
    if (g_fips.state == FIPS_STATE_OK)
        g_fips.rng_bytes += bytes;
}
