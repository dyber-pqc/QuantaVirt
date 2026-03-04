/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Live Migration Integration Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for live migration state machine, dirty tracking,
 * PQC tunnel establishment, precopy iterations, and
 * migration cancel/error handling.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define MAX_MEM_PAGES       256
#define MAX_PRECOPY_ITERS   10
#define DIRTY_THRESHOLD     8    /* Stop precopy when dirty pages <= this */

typedef enum {
    MIG_STATE_IDLE = 0,
    MIG_STATE_SETUP,
    MIG_STATE_PRECOPY,
    MIG_STATE_STOP_AND_COPY,
    MIG_STATE_COMPLETED,
    MIG_STATE_CANCELLED,
    MIG_STATE_ERROR
} mig_state_t;

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned char dirty_bitmap[MAX_MEM_PAGES / 8];
    int enabled;
    unsigned long long total_pages;
} mock_dirty_tracker_t;

typedef struct {
    int established;
    unsigned char session_key[32];
} mock_pqc_tunnel_t;

typedef struct {
    mig_state_t state;
    mock_dirty_tracker_t tracker;
    mock_pqc_tunnel_t tunnel;
    int iteration_count;
    unsigned long long pages_transferred;
    unsigned long long total_pages;
} mock_migration_ctx_t;

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static mock_migration_ctx_t *migration_create(unsigned long long total_pages) {
    mock_migration_ctx_t *ctx =
        (mock_migration_ctx_t *)calloc(1, sizeof(mock_migration_ctx_t));
    if (!ctx) return NULL;
    ctx->state = MIG_STATE_IDLE;
    ctx->total_pages = total_pages > MAX_MEM_PAGES ? MAX_MEM_PAGES : total_pages;
    return ctx;
}

static void migration_destroy(mock_migration_ctx_t *ctx) {
    free(ctx);
}

static int migration_setup(mock_migration_ctx_t *ctx) {
    if (!ctx || ctx->state != MIG_STATE_IDLE) return -1;
    ctx->state = MIG_STATE_SETUP;
    return 0;
}

static int dirty_tracking_enable(mock_migration_ctx_t *ctx) {
    if (!ctx) return -1;
    memset(ctx->tracker.dirty_bitmap, 0xFF,
           (size_t)((ctx->total_pages + 7) / 8));
    ctx->tracker.enabled = 1;
    ctx->tracker.total_pages = ctx->total_pages;
    return 0;
}

static int dirty_tracking_disable(mock_migration_ctx_t *ctx) {
    if (!ctx) return -1;
    ctx->tracker.enabled = 0;
    return 0;
}

static int dirty_tracking_get_count(mock_migration_ctx_t *ctx) {
    if (!ctx || !ctx->tracker.enabled) return -1;
    int count = 0;
    for (unsigned long long i = 0; i < ctx->total_pages; i++) {
        if (ctx->tracker.dirty_bitmap[i / 8] & (1 << (i % 8)))
            count++;
    }
    return count;
}

static void dirty_tracking_simulate_activity(mock_migration_ctx_t *ctx,
                                              int num_dirty) {
    if (!ctx || !ctx->tracker.enabled) return;
    /* Clear all, then set some dirty */
    memset(ctx->tracker.dirty_bitmap, 0, (size_t)((ctx->total_pages + 7) / 8));
    for (int i = 0; i < num_dirty && i < (int)ctx->total_pages; i++)
        ctx->tracker.dirty_bitmap[i / 8] |= (1 << (i % 8));
}

static int pqc_tunnel_establish(mock_migration_ctx_t *ctx) {
    if (!ctx) return -1;
    /* Mock KEM handshake */
    memset(ctx->tunnel.session_key, 0x42, 32);
    ctx->tunnel.established = 1;
    return 0;
}

static int migration_start_precopy(mock_migration_ctx_t *ctx) {
    if (!ctx || ctx->state != MIG_STATE_SETUP) return -1;
    if (!ctx->tunnel.established) return -1;
    if (!ctx->tracker.enabled) return -1;
    ctx->state = MIG_STATE_PRECOPY;
    return 0;
}

static int migration_precopy_iteration(mock_migration_ctx_t *ctx) {
    if (!ctx || ctx->state != MIG_STATE_PRECOPY) return -1;
    int dirty = dirty_tracking_get_count(ctx);
    if (dirty < 0) return -1;
    ctx->pages_transferred += (unsigned long long)dirty;
    ctx->iteration_count++;
    /* Simulate decreasing dirty pages */
    int new_dirty = dirty / 2;
    dirty_tracking_simulate_activity(ctx, new_dirty);
    if (new_dirty <= DIRTY_THRESHOLD) {
        ctx->state = MIG_STATE_STOP_AND_COPY;
    }
    return dirty;
}

static int migration_complete(mock_migration_ctx_t *ctx) {
    if (!ctx || ctx->state != MIG_STATE_STOP_AND_COPY) return -1;
    /* Transfer remaining dirty pages */
    int remaining = dirty_tracking_get_count(ctx);
    if (remaining > 0)
        ctx->pages_transferred += (unsigned long long)remaining;
    ctx->state = MIG_STATE_COMPLETED;
    return 0;
}

static int migration_cancel(mock_migration_ctx_t *ctx) {
    if (!ctx) return -1;
    if (ctx->state == MIG_STATE_COMPLETED || ctx->state == MIG_STATE_IDLE)
        return -1;
    ctx->state = MIG_STATE_CANCELLED;
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_migration_state_setup(void) {
    mock_migration_ctx_t *ctx = migration_create(128);
    assert(ctx != NULL);
    assert(ctx->state == MIG_STATE_IDLE);
    assert(migration_setup(ctx) == 0);
    assert(ctx->state == MIG_STATE_SETUP);
    migration_destroy(ctx);
    printf("  test_migration_state_setup: PASSED\n");
}

static void test_dirty_tracking_enable_disable(void) {
    mock_migration_ctx_t *ctx = migration_create(64);
    assert(ctx != NULL);
    assert(dirty_tracking_enable(ctx) == 0);
    assert(ctx->tracker.enabled == 1);
    /* All pages should be dirty initially */
    assert(dirty_tracking_get_count(ctx) == 64);
    assert(dirty_tracking_disable(ctx) == 0);
    assert(ctx->tracker.enabled == 0);
    migration_destroy(ctx);
    printf("  test_dirty_tracking_enable_disable: PASSED\n");
}

static void test_pqc_tunnel_establishment(void) {
    mock_migration_ctx_t *ctx = migration_create(64);
    assert(ctx != NULL);
    assert(pqc_tunnel_establish(ctx) == 0);
    assert(ctx->tunnel.established == 1);
    /* Session key should be set */
    unsigned char zero[32];
    memset(zero, 0, 32);
    assert(memcmp(ctx->tunnel.session_key, zero, 32) != 0);
    migration_destroy(ctx);
    printf("  test_pqc_tunnel_establishment: PASSED\n");
}

static void test_precopy_iterations(void) {
    mock_migration_ctx_t *ctx = migration_create(128);
    assert(ctx != NULL);
    assert(migration_setup(ctx) == 0);
    assert(dirty_tracking_enable(ctx) == 0);
    assert(pqc_tunnel_establish(ctx) == 0);
    assert(migration_start_precopy(ctx) == 0);

    /* Run iterations - dirty count should decrease */
    int prev_dirty = 128;
    while (ctx->state == MIG_STATE_PRECOPY) {
        int dirty = migration_precopy_iteration(ctx);
        assert(dirty >= 0);
        assert(dirty <= prev_dirty);
        prev_dirty = dirty;
    }
    assert(ctx->state == MIG_STATE_STOP_AND_COPY);
    assert(ctx->iteration_count > 0);
    migration_destroy(ctx);
    printf("  test_precopy_iterations: PASSED\n");
}

static void test_full_migration_flow(void) {
    mock_migration_ctx_t *ctx = migration_create(64);
    assert(ctx != NULL);

    /* Setup phase */
    assert(migration_setup(ctx) == 0);
    assert(dirty_tracking_enable(ctx) == 0);
    assert(pqc_tunnel_establish(ctx) == 0);

    /* Precopy phase */
    assert(migration_start_precopy(ctx) == 0);
    while (ctx->state == MIG_STATE_PRECOPY)
        migration_precopy_iteration(ctx);

    /* Complete */
    assert(ctx->state == MIG_STATE_STOP_AND_COPY);
    assert(migration_complete(ctx) == 0);
    assert(ctx->state == MIG_STATE_COMPLETED);
    assert(ctx->pages_transferred > 0);
    migration_destroy(ctx);
    printf("  test_full_migration_flow: PASSED\n");
}

static void test_migration_invalid_transitions(void) {
    mock_migration_ctx_t *ctx = migration_create(32);
    assert(ctx != NULL);
    /* Cannot start precopy from idle */
    assert(migration_start_precopy(ctx) == -1);
    /* Cannot complete from idle */
    assert(migration_complete(ctx) == -1);
    /* Setup twice should fail */
    assert(migration_setup(ctx) == 0);
    assert(migration_setup(ctx) == -1);
    migration_destroy(ctx);
    printf("  test_migration_invalid_transitions: PASSED\n");
}

static void test_migration_cancel(void) {
    mock_migration_ctx_t *ctx = migration_create(64);
    assert(ctx != NULL);
    assert(migration_setup(ctx) == 0);
    assert(dirty_tracking_enable(ctx) == 0);
    assert(pqc_tunnel_establish(ctx) == 0);
    assert(migration_start_precopy(ctx) == 0);
    /* Cancel mid-precopy */
    assert(migration_cancel(ctx) == 0);
    assert(ctx->state == MIG_STATE_CANCELLED);
    migration_destroy(ctx);
    printf("  test_migration_cancel: PASSED\n");
}

static void test_migration_cancel_completed_fails(void) {
    mock_migration_ctx_t *ctx = migration_create(32);
    assert(ctx != NULL);
    assert(migration_setup(ctx) == 0);
    assert(dirty_tracking_enable(ctx) == 0);
    assert(pqc_tunnel_establish(ctx) == 0);
    assert(migration_start_precopy(ctx) == 0);
    while (ctx->state == MIG_STATE_PRECOPY)
        migration_precopy_iteration(ctx);
    assert(migration_complete(ctx) == 0);
    /* Cannot cancel completed migration */
    assert(migration_cancel(ctx) == -1);
    migration_destroy(ctx);
    printf("  test_migration_cancel_completed_fails: PASSED\n");
}

static void test_dirty_convergence(void) {
    mock_migration_ctx_t *ctx = migration_create(256);
    assert(ctx != NULL);
    assert(migration_setup(ctx) == 0);
    assert(dirty_tracking_enable(ctx) == 0);
    assert(pqc_tunnel_establish(ctx) == 0);
    assert(migration_start_precopy(ctx) == 0);

    int dirty_counts[MAX_PRECOPY_ITERS];
    int iters = 0;
    while (ctx->state == MIG_STATE_PRECOPY && iters < MAX_PRECOPY_ITERS) {
        dirty_counts[iters] = migration_precopy_iteration(ctx);
        iters++;
    }
    /* Verify convergence: each iteration should have <= previous dirty pages */
    for (int i = 1; i < iters; i++)
        assert(dirty_counts[i] <= dirty_counts[i - 1]);
    migration_destroy(ctx);
    printf("  test_dirty_convergence: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Live Migration Integration Tests ===\n");

    test_migration_state_setup();
    test_dirty_tracking_enable_disable();
    test_pqc_tunnel_establishment();
    test_precopy_iterations();
    test_full_migration_flow();
    test_migration_invalid_transitions();
    test_migration_cancel();
    test_migration_cancel_completed_fails();
    test_dirty_convergence();

    printf("=== All 9 Migration tests PASSED ===\n");
    return 0;
}
