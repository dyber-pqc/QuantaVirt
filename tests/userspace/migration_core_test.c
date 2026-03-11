/* ===========================================================================
 * QuantaVirt Userspace Test — Migration Core State Machine
 * File: tests/userspace/migration_core_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests state machine transitions, context lifecycle, parameter validation,
 * error handling, cancel, status, and checksum.
 * ===========================================================================
 */

#include "compat.h"

/* Pull in migration_core.c directly to access static functions */
#include "../../migration/migration_core.c"

#include <assert.h>

static int passed = 0;

/* State callback tracking */
static int state_cb_count = 0;
static migration_state_t state_cb_last_old = MIGRATION_STATE_IDLE;
static migration_state_t state_cb_last_new = MIGRATION_STATE_IDLE;

static void test_state_callback(migration_state_t old_state,
                                migration_state_t new_state,
                                void *user_data) {
    (void)user_data;
    state_cb_count++;
    state_cb_last_old = old_state;
    state_cb_last_new = new_state;
}

/* ===========================================================================
 * Tests — Create/Destroy
 * ===========================================================================
 */

static void test_create_destroy(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024 * 1024ULL);
    assert(ctx != NULL);
    assert(ctx->magic == MIGRATION_MAGIC);
    assert(ctx->version == MIGRATION_VERSION);
    assert(ctx->state == MIGRATION_STATE_IDLE);
    assert(ctx->vm_id == 1);
    assert(ctx->guest_ram_size == 1024 * 1024 * 1024ULL);
    assert(ctx->initialized == true);

    migration_destroy(ctx);
    passed++;
    printf("test_create_destroy: PASSED\n");
}

static void test_initial_state_idle(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    migration_state_t state = migration_get_state(ctx);
    assert(state == MIGRATION_STATE_IDLE);

    migration_status_t status;
    migration_get_status(ctx, &status);
    assert(status.state == MIGRATION_STATE_IDLE);

    migration_destroy(ctx);
    passed++;
    printf("test_initial_state_idle: PASSED\n");
}

/* ===========================================================================
 * Tests — Valid State Transitions
 * ===========================================================================
 */

static void test_transition_idle_to_setup(void) {
    assert(migration_transition_valid(MIGRATION_STATE_IDLE,
                                       MIGRATION_STATE_SETUP) == true);
    /* Can only go to SETUP from IDLE */
    assert(migration_transition_valid(MIGRATION_STATE_IDLE,
                                       MIGRATION_STATE_PRECOPY) == false);
    assert(migration_transition_valid(MIGRATION_STATE_IDLE,
                                       MIGRATION_STATE_COMPLETED) == false);

    passed++;
    printf("test_transition_idle_to_setup: PASSED\n");
}

static void test_transition_setup_to_precopy(void) {
    assert(migration_transition_valid(MIGRATION_STATE_SETUP,
                                       MIGRATION_STATE_PRECOPY) == true);
    assert(migration_transition_valid(MIGRATION_STATE_SETUP,
                                       MIGRATION_STATE_FAILED) == true);
    assert(migration_transition_valid(MIGRATION_STATE_SETUP,
                                       MIGRATION_STATE_CANCELLED) == true);
    /* Invalid from SETUP */
    assert(migration_transition_valid(MIGRATION_STATE_SETUP,
                                       MIGRATION_STATE_COMPLETED) == false);

    passed++;
    printf("test_transition_setup_to_precopy: PASSED\n");
}

static void test_transition_precopy_paths(void) {
    /* PRECOPY -> STOP_AND_COPY */
    assert(migration_transition_valid(MIGRATION_STATE_PRECOPY,
                                       MIGRATION_STATE_STOP_AND_COPY) == true);
    /* PRECOPY -> POSTCOPY */
    assert(migration_transition_valid(MIGRATION_STATE_PRECOPY,
                                       MIGRATION_STATE_POSTCOPY) == true);
    /* PRECOPY -> FAILED / CANCELLED */
    assert(migration_transition_valid(MIGRATION_STATE_PRECOPY,
                                       MIGRATION_STATE_FAILED) == true);
    assert(migration_transition_valid(MIGRATION_STATE_PRECOPY,
                                       MIGRATION_STATE_CANCELLED) == true);

    passed++;
    printf("test_transition_precopy_paths: PASSED\n");
}

static void test_transition_stop_and_copy_to_completed(void) {
    assert(migration_transition_valid(MIGRATION_STATE_STOP_AND_COPY,
                                       MIGRATION_STATE_COMPLETED) == true);
    assert(migration_transition_valid(MIGRATION_STATE_STOP_AND_COPY,
                                       MIGRATION_STATE_FAILED) == true);
    /* Can't go backwards */
    assert(migration_transition_valid(MIGRATION_STATE_STOP_AND_COPY,
                                       MIGRATION_STATE_PRECOPY) == false);

    passed++;
    printf("test_transition_stop_and_copy_to_completed: PASSED\n");
}

static void test_transition_terminal_to_idle(void) {
    /* Terminal states can go back to IDLE (for reset) */
    assert(migration_transition_valid(MIGRATION_STATE_COMPLETED,
                                       MIGRATION_STATE_IDLE) == true);
    assert(migration_transition_valid(MIGRATION_STATE_FAILED,
                                       MIGRATION_STATE_IDLE) == true);
    assert(migration_transition_valid(MIGRATION_STATE_CANCELLED,
                                       MIGRATION_STATE_IDLE) == true);
    /* Terminal states can't go to other active states */
    assert(migration_transition_valid(MIGRATION_STATE_COMPLETED,
                                       MIGRATION_STATE_SETUP) == false);

    passed++;
    printf("test_transition_terminal_to_idle: PASSED\n");
}

/* ===========================================================================
 * Tests — State Machine with Callback
 * ===========================================================================
 */

static void test_set_state_with_callback(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    state_cb_count = 0;
    migration_set_state_callback(ctx, test_state_callback, NULL);

    /* IDLE -> SETUP */
    int ret = migration_set_state(ctx, MIGRATION_STATE_SETUP);
    assert(ret == 0);
    assert(ctx->state == MIGRATION_STATE_SETUP);
    assert(state_cb_count == 1);
    assert(state_cb_last_old == MIGRATION_STATE_IDLE);
    assert(state_cb_last_new == MIGRATION_STATE_SETUP);

    migration_destroy(ctx);
    passed++;
    printf("test_set_state_with_callback: PASSED\n");
}

static void test_set_state_invalid(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    /* IDLE -> PRECOPY is invalid (must go through SETUP) */
    int ret = migration_set_state(ctx, MIGRATION_STATE_PRECOPY);
    assert(ret == -EINVAL);
    assert(ctx->state == MIGRATION_STATE_IDLE); /* unchanged */

    migration_destroy(ctx);
    passed++;
    printf("test_set_state_invalid: PASSED\n");
}

/* ===========================================================================
 * Tests — Error / Cancel
 * ===========================================================================
 */

static void test_set_error(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    /* Move to SETUP first (valid from IDLE) */
    migration_set_state(ctx, MIGRATION_STATE_SETUP);

    /* Set error moves to FAILED */
    migration_set_error(ctx, -EIO, "test error message");
    assert(ctx->state == MIGRATION_STATE_FAILED);
    assert(ctx->status.error_code == -EIO);
    assert(strcmp(ctx->status.error_msg, "test error message") == 0);

    migration_destroy(ctx);
    passed++;
    printf("test_set_error: PASSED\n");
}

static void test_cancel(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    /* Move to SETUP */
    migration_set_state(ctx, MIGRATION_STATE_SETUP);

    /* Cancel from SETUP */
    int ret = migration_cancel(ctx);
    assert(ret == 0);
    assert(ctx->state == MIGRATION_STATE_CANCELLED);
    assert(ctx->cancel_requested == true);

    /* Cancel from terminal state fails */
    ret = migration_cancel(ctx);
    assert(ret == -EINVAL);

    migration_destroy(ctx);
    passed++;
    printf("test_cancel: PASSED\n");
}

/* ===========================================================================
 * Tests — Parameters
 * ===========================================================================
 */

static void test_params_defaults(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    assert(ctx->params.max_bandwidth_mbps == MIGRATION_DEFAULT_BW_MBPS);
    assert(ctx->params.max_downtime_ms == MIGRATION_MAX_DOWNTIME_MS);
    assert(ctx->params.max_precopy_rounds == MIGRATION_MAX_PRECOPY_ROUNDS);
    assert(ctx->params.use_compression == true);
    assert(ctx->params.use_pqc == true);
    assert(ctx->params.auto_converge == true);

    migration_destroy(ctx);
    passed++;
    printf("test_params_defaults: PASSED\n");
}

static void test_set_params(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    migration_params_t params;
    migration_params_defaults(&params);
    params.max_bandwidth_mbps = 5000;
    params.max_downtime_ms = 100;
    params.use_postcopy = true;

    int ret = migration_set_params(ctx, &params);
    assert(ret == 0);
    assert(ctx->params.max_bandwidth_mbps == 5000);
    assert(ctx->params.max_downtime_ms == 100);
    assert(ctx->params.use_postcopy == true);

    migration_destroy(ctx);
    passed++;
    printf("test_set_params: PASSED\n");
}

/* ===========================================================================
 * Tests — Checksum
 * ===========================================================================
 */

static void test_checksum(void) {
    uint8_t data[] = "Hello, QuantaVirt!";
    uint32_t csum1 = migration_compute_checksum(data, sizeof(data) - 1);
    uint32_t csum2 = migration_compute_checksum(data, sizeof(data) - 1);
    assert(csum1 == csum2); /* Deterministic */

    /* Different data, different checksum */
    uint8_t data2[] = "Hello, QuantaVirt?";
    uint32_t csum3 = migration_compute_checksum(data2, sizeof(data2) - 1);
    assert(csum1 != csum3);

    passed++;
    printf("test_checksum: PASSED\n");
}

/* ===========================================================================
 * Tests — Reset
 * ===========================================================================
 */

static void test_reset(void) {
    migration_ctx_t *ctx = migration_create(NULL, 1, 1024 * 1024);
    assert(ctx != NULL);

    /* Move to terminal state */
    migration_set_state(ctx, MIGRATION_STATE_SETUP);
    migration_set_error(ctx, -EIO, "test");
    assert(ctx->state == MIGRATION_STATE_FAILED);

    /* Reset to IDLE */
    int ret = migration_reset(ctx);
    assert(ret == 0);
    assert(ctx->state == MIGRATION_STATE_IDLE);
    assert(ctx->status.error_code == 0);

    migration_destroy(ctx);
    passed++;
    printf("test_reset: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== Migration Core Tests ===\n");

    /* Lifecycle */
    test_create_destroy();
    test_initial_state_idle();

    /* State transitions */
    test_transition_idle_to_setup();
    test_transition_setup_to_precopy();
    test_transition_precopy_paths();
    test_transition_stop_and_copy_to_completed();
    test_transition_terminal_to_idle();

    /* State machine with callback */
    test_set_state_with_callback();
    test_set_state_invalid();

    /* Error/cancel */
    test_set_error();
    test_cancel();

    /* Parameters */
    test_params_defaults();
    test_set_params();

    /* Checksum */
    test_checksum();

    /* Reset */
    test_reset();

    printf("\nMigration Core: %d/%d PASSED\n", passed, passed);
    return 0;
}
