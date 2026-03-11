/* ===========================================================================
 * QuantaVirt Userspace Test — RDMA Migration Transport
 * File: tests/userspace/rdma_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests RDMA transport lifecycle, hardware detection, state machine,
 * memory registration, remote key exchange, and statistics.
 * ===========================================================================
 */

#include "compat.h"

/* Pull in rdma.c directly to access static functions */
#include "../../migration/transport/rdma.c"

#include <assert.h>

static int passed = 0;

/* ===========================================================================
 * Tests — Init/Cleanup
 * ===========================================================================
 */

static void test_rdma_init_cleanup(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);
    assert(ctx->initialized == true);
    assert(ctx->state == RDMA_STATE_DISCONNECTED);
    assert(ctx->send_buf != NULL);
    assert(ctx->recv_buf != NULL);
    assert(ctx->max_send_wr == RDMA_MAX_SEND_WR);
    assert(ctx->max_recv_wr == RDMA_MAX_RECV_WR);
    assert(ctx->cq_size == RDMA_CQ_SIZE);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_init_cleanup: PASSED\n");
}

/* ===========================================================================
 * Tests — Hardware Detection
 * ===========================================================================
 */

static void test_rdma_no_hardware(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    /* rdma_check_hardware() returns false (placeholder) */
    assert(ctx->rdma_available == false);
    assert(rdma_transport_available(ctx) == false);
    assert(rdma_transport_is_connected(ctx) == false);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_no_hardware: PASSED\n");
}

static void test_rdma_connect_no_hardware(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    /* Connect should fail without RDMA hardware */
    int ret = rdma_transport_connect(ctx, "10.0.0.1", 4321);
    assert(ret == -ENODEV);
    assert(ctx->state == RDMA_STATE_DISCONNECTED);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_connect_no_hardware: PASSED\n");
}

/* ===========================================================================
 * Tests — Memory Registration
 * ===========================================================================
 */

static void test_rdma_register_memory(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    rdma_memory_region_t mr;
    memset(&mr, 0, sizeof(mr));

    uint8_t buf[4096];
    int ret = rdma_register_memory(ctx, &mr, buf, sizeof(buf),
                                    RDMA_ACCESS_LOCAL_WRITE);
    assert(ret == 0);
    assert(mr.registered == true);
    assert(mr.addr == buf);
    assert(mr.size == sizeof(buf));

    rdma_deregister_memory(&mr);
    assert(mr.registered == false);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_register_memory: PASSED\n");
}

static void test_rdma_register_too_large(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    rdma_memory_region_t mr;
    memset(&mr, 0, sizeof(mr));

    uint8_t buf[1];
    int ret = rdma_register_memory(ctx, &mr, buf,
                                    RDMA_MAX_MR_SIZE + 1,
                                    RDMA_ACCESS_LOCAL_WRITE);
    assert(ret == -EINVAL);
    assert(mr.registered == false);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_register_too_large: PASSED\n");
}

/* ===========================================================================
 * Tests — Remote Key Exchange
 * ===========================================================================
 */

static void test_rdma_remote_key(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    assert(ctx->remote_key_valid == false);

    rdma_remote_key_t key;
    key.addr = 0x1000000;
    key.rkey = 0xABCD;
    key.size = 1024 * 1024;

    int ret = rdma_transport_set_remote_key(ctx, &key);
    assert(ret == 0);
    assert(ctx->remote_key_valid == true);
    assert(ctx->remote_key.addr == 0x1000000);
    assert(ctx->remote_key.rkey == 0xABCD);
    assert(ctx->remote_key.size == 1024 * 1024);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_remote_key: PASSED\n");
}

/* ===========================================================================
 * Tests — Send Pages (state validation)
 * ===========================================================================
 */

static void test_rdma_send_pages_not_connected(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    uint8_t page[4096];
    int ret = rdma_transport_send_pages(ctx, page, 0, 4096);
    assert(ret == -ENOTCONN);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_send_pages_not_connected: PASSED\n");
}

/* ===========================================================================
 * Tests — Statistics
 * ===========================================================================
 */

static void test_rdma_stats(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    rdma_transport_stats_t stats;
    int ret = rdma_transport_get_stats(ctx, &stats);
    assert(ret == 0);
    assert(stats.bytes_sent == 0);
    assert(stats.bytes_rdma_written == 0);
    assert(stats.pages_written == 0);
    assert(stats.errors == 0);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_stats: PASSED\n");
}

/* ===========================================================================
 * Tests — TCP Fallback Config
 * ===========================================================================
 */

static void test_rdma_tcp_fallback(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    int dummy_tcp_ctx = 42;
    int ret = rdma_transport_set_tcp_fallback(ctx, &dummy_tcp_ctx);
    assert(ret == 0);
    assert(ctx->tcp_fallback_ctx == &dummy_tcp_ctx);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_tcp_fallback: PASSED\n");
}

/* ===========================================================================
 * Tests — Close
 * ===========================================================================
 */

static void test_rdma_close(void) {
    rdma_transport_ctx_t *ctx = rdma_transport_init();
    assert(ctx != NULL);

    rdma_transport_close(ctx);
    assert(ctx->state == RDMA_STATE_CLOSED);
    assert(ctx->remote_key_valid == false);

    rdma_transport_cleanup(ctx);
    passed++;
    printf("test_rdma_close: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== RDMA Transport Tests ===\n");

    test_rdma_init_cleanup();
    test_rdma_no_hardware();
    test_rdma_connect_no_hardware();
    test_rdma_register_memory();
    test_rdma_register_too_large();
    test_rdma_remote_key();
    test_rdma_send_pages_not_connected();
    test_rdma_stats();
    test_rdma_tcp_fallback();
    test_rdma_close();

    printf("\nRDMA: %d/%d PASSED\n", passed, passed);
    return 0;
}
