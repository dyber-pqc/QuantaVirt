/* ===========================================================================
 * QuantaVirt Userspace Test — Post-copy Demand-Paged Migration
 * File: tests/userspace/postcopy_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests fault queue operations, received bitmap, page delivery,
 * enable/disable, completion detection, and fallback logic.
 * ===========================================================================
 */

#include "compat.h"

/* Pull in postcopy.c directly to access static functions */
#include "../../migration/postcopy.c"

#include <assert.h>

static int passed = 0;

/* ===========================================================================
 * Tests — Fault Queue
 * ===========================================================================
 */

static void test_queue_init_empty(void) {
    postcopy_fault_queue_t q;
    memset(&q, 0, sizeof(q));

    int ret = postcopy_queue_init(&q, 64);
    assert(ret == 0);
    assert(q.entries != NULL);
    assert(q.count == 0);
    assert(q.capacity == 64);

    /* Dequeue from empty queue returns NULL */
    assert(postcopy_queue_dequeue(&q) == NULL);

    postcopy_queue_free(&q);
    passed++;
    printf("test_queue_init_empty: PASSED\n");
}

static void test_queue_enqueue(void) {
    postcopy_fault_queue_t q;
    memset(&q, 0, sizeof(q));
    postcopy_queue_init(&q, 64);

    int ret = postcopy_queue_enqueue(&q, 42, POSTCOPY_PRIORITY_NORMAL, 1000);
    assert(ret == 0);
    assert(q.count == 1);
    assert(q.entries[0].page_num == 42);
    assert(q.entries[0].priority == POSTCOPY_PRIORITY_NORMAL);

    postcopy_queue_free(&q);
    passed++;
    printf("test_queue_enqueue: PASSED\n");
}

static void test_queue_dequeue_priority(void) {
    postcopy_fault_queue_t q;
    memset(&q, 0, sizeof(q));
    postcopy_queue_init(&q, 64);

    /* Enqueue in reverse priority order */
    postcopy_queue_enqueue(&q, 1, POSTCOPY_PRIORITY_LOW, 100);
    postcopy_queue_enqueue(&q, 2, POSTCOPY_PRIORITY_NORMAL, 200);
    postcopy_queue_enqueue(&q, 3, POSTCOPY_PRIORITY_URGENT, 300);

    /* Dequeue should return urgent first */
    postcopy_fault_req_t *req = postcopy_queue_dequeue(&q);
    assert(req != NULL);
    assert(req->page_num == 3);
    assert(req->priority == POSTCOPY_PRIORITY_URGENT);
    assert(req->in_flight == true);
    postcopy_queue_complete(req);

    /* Next: normal */
    req = postcopy_queue_dequeue(&q);
    assert(req != NULL);
    assert(req->page_num == 2);
    assert(req->priority == POSTCOPY_PRIORITY_NORMAL);
    postcopy_queue_complete(req);

    /* Next: low */
    req = postcopy_queue_dequeue(&q);
    assert(req != NULL);
    assert(req->page_num == 1);
    postcopy_queue_complete(req);

    /* Empty now */
    assert(postcopy_queue_dequeue(&q) == NULL);

    postcopy_queue_free(&q);
    passed++;
    printf("test_queue_dequeue_priority: PASSED\n");
}

static void test_queue_fifo_within_priority(void) {
    postcopy_fault_queue_t q;
    memset(&q, 0, sizeof(q));
    postcopy_queue_init(&q, 64);

    /* Same priority: FIFO order (first match wins in linear scan) */
    postcopy_queue_enqueue(&q, 10, POSTCOPY_PRIORITY_NORMAL, 100);
    postcopy_queue_enqueue(&q, 20, POSTCOPY_PRIORITY_NORMAL, 200);
    postcopy_queue_enqueue(&q, 30, POSTCOPY_PRIORITY_NORMAL, 300);

    postcopy_fault_req_t *req = postcopy_queue_dequeue(&q);
    assert(req != NULL);
    assert(req->page_num == 10);
    postcopy_queue_complete(req);

    req = postcopy_queue_dequeue(&q);
    assert(req != NULL);
    assert(req->page_num == 20);
    postcopy_queue_complete(req);

    req = postcopy_queue_dequeue(&q);
    assert(req != NULL);
    assert(req->page_num == 30);
    postcopy_queue_complete(req);

    postcopy_queue_free(&q);
    passed++;
    printf("test_queue_fifo_within_priority: PASSED\n");
}

static void test_queue_dedup(void) {
    postcopy_fault_queue_t q;
    memset(&q, 0, sizeof(q));
    postcopy_queue_init(&q, 64);

    /* Enqueue same page twice: should deduplicate */
    postcopy_queue_enqueue(&q, 42, POSTCOPY_PRIORITY_NORMAL, 100);
    postcopy_queue_enqueue(&q, 42, POSTCOPY_PRIORITY_URGENT, 200);

    assert(q.count == 1); /* Not duplicated */
    assert(q.entries[0].priority == POSTCOPY_PRIORITY_URGENT); /* Upgraded */

    postcopy_queue_free(&q);
    passed++;
    printf("test_queue_dedup: PASSED\n");
}

/* ===========================================================================
 * Tests — Received Bitmap
 * ===========================================================================
 */

static void test_received_bitmap(void) {
    postcopy_received_bitmap_t bm;
    memset(&bm, 0, sizeof(bm));

    int ret = postcopy_bitmap_alloc(&bm, 256);
    assert(ret == 0);
    assert(bm.received_count == 0);

    assert(postcopy_bitmap_test(&bm, 50) == false);
    postcopy_bitmap_set(&bm, 50);
    assert(postcopy_bitmap_test(&bm, 50) == true);
    assert(bm.received_count == 1);

    /* Double-set doesn't increment */
    postcopy_bitmap_set(&bm, 50);
    assert(bm.received_count == 1);

    postcopy_bitmap_free(&bm);
    passed++;
    printf("test_received_bitmap: PASSED\n");
}

/* ===========================================================================
 * Tests — Postcopy Init/Cleanup
 * ===========================================================================
 */

static void test_postcopy_init_cleanup(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    assert(ram != NULL);

    postcopy_ctx_t *ctx = postcopy_init(1024 * 1024, ram);
    assert(ctx != NULL);
    assert(ctx->initialized == true);
    assert(ctx->total_pages == 256);
    assert(ctx->active == false);
    assert(ctx->received.received_count == 0);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_init_cleanup: PASSED\n");
}

/* ===========================================================================
 * Tests — Enable/Fault/Page Delivery
 * ===========================================================================
 */

static void test_postcopy_enable(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    postcopy_ctx_t *ctx = postcopy_init(1024 * 1024, ram);
    assert(ctx != NULL);

    int ret = postcopy_enable(ctx);
    assert(ret == 0);
    assert(ctx->active == true);

    /* Double enable returns -EALREADY */
    ret = postcopy_enable(ctx);
    assert(ret == -EALREADY);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_enable: PASSED\n");
}

static void test_postcopy_handle_fault(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    postcopy_ctx_t *ctx = postcopy_init(1024 * 1024, ram);
    postcopy_enable(ctx);

    /* Fault at page 10 */
    int ret = postcopy_handle_fault(ctx, 10 * POSTCOPY_PAGE_SIZE);
    assert(ret == 0);
    assert(ctx->stats.faults_total == 1);

    /* Check that fault queue has urgent entry */
    assert(postcopy_queue_contains(&ctx->fault_queue, 10) == true);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_handle_fault: PASSED\n");
}

static void test_postcopy_send_page(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    postcopy_ctx_t *ctx = postcopy_init(1024 * 1024, ram);
    postcopy_enable(ctx);

    /* Deliver page 5 */
    uint8_t page_data[POSTCOPY_PAGE_SIZE];
    memset(page_data, 0xBB, sizeof(page_data));

    int ret = postcopy_send_page(ctx, 5, page_data);
    assert(ret == 0);
    assert(postcopy_bitmap_test(&ctx->received, 5) == true);
    assert(ctx->stats.pages_received == 1);

    /* Verify data was copied to guest RAM */
    assert(memcmp(ram + 5 * POSTCOPY_PAGE_SIZE, page_data,
                  POSTCOPY_PAGE_SIZE) == 0);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_send_page: PASSED\n");
}

/* ===========================================================================
 * Tests — Completion and Fallback
 * ===========================================================================
 */

static void test_postcopy_is_complete(void) {
    /* Small RAM: 2 pages */
    uint8_t *ram = calloc(1, 2 * POSTCOPY_PAGE_SIZE);
    postcopy_ctx_t *ctx = postcopy_init(2 * POSTCOPY_PAGE_SIZE, ram);
    assert(ctx != NULL);

    assert(postcopy_is_complete(ctx) == false);

    /* Deliver both pages */
    uint8_t page[POSTCOPY_PAGE_SIZE];
    memset(page, 0xAA, sizeof(page));
    postcopy_send_page(ctx, 0, page);
    postcopy_send_page(ctx, 1, page);

    assert(postcopy_is_complete(ctx) == true);
    assert(postcopy_get_remaining(ctx) == 0);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_is_complete: PASSED\n");
}

static void test_postcopy_needs_fallback(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    postcopy_ctx_t *ctx = postcopy_init(1024 * 1024, ram);
    assert(ctx != NULL);

    assert(postcopy_needs_fallback(ctx) == false);

    /* Trigger fallback by setting flag directly */
    ctx->fallback_to_precopy = true;
    assert(postcopy_needs_fallback(ctx) == true);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_needs_fallback: PASSED\n");
}

static void test_postcopy_stats(void) {
    uint8_t *ram = calloc(1, 1024 * 1024);
    postcopy_ctx_t *ctx = postcopy_init(1024 * 1024, ram);
    postcopy_enable(ctx);

    /* Generate some faults and deliveries */
    postcopy_handle_fault(ctx, 0);
    postcopy_handle_fault(ctx, POSTCOPY_PAGE_SIZE);

    uint8_t page[POSTCOPY_PAGE_SIZE];
    memset(page, 0, sizeof(page));
    postcopy_send_page(ctx, 0, page);

    postcopy_stats_t stats;
    int ret = postcopy_get_stats(ctx, &stats);
    assert(ret == 0);
    assert(stats.faults_total == 2);
    assert(stats.pages_received == 1);
    assert(stats.bytes_received == POSTCOPY_PAGE_SIZE);
    assert(stats.faults_served == 1);

    postcopy_cleanup(ctx);
    free(ram);
    passed++;
    printf("test_postcopy_stats: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== Postcopy Tests ===\n");

    /* Fault queue */
    test_queue_init_empty();
    test_queue_enqueue();
    test_queue_dequeue_priority();
    test_queue_fifo_within_priority();
    test_queue_dedup();

    /* Received bitmap */
    test_received_bitmap();

    /* Init/cleanup */
    test_postcopy_init_cleanup();

    /* Enable/fault/delivery */
    test_postcopy_enable();
    test_postcopy_handle_fault();
    test_postcopy_send_page();

    /* Completion */
    test_postcopy_is_complete();
    test_postcopy_needs_fallback();
    test_postcopy_stats();

    printf("\nPostcopy: %d/%d PASSED\n", passed, passed);
    return 0;
}
