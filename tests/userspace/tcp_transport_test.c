/* ===========================================================================
 * QuantaVirt Userspace Test - TCP Migration Transport
 * File: tests/userspace/tcp_transport_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Exercises the TCP transport state machine, config, send/recv logic, and
 * statistics tracking in migration/transport/tcp.c.
 *
 * Since the socket operations are stubbed (tcp_create_socket returns 0,
 * connect/bind/listen are no-ops), this tests the state machine transitions,
 * config validation, send/recv loops, and stats tracking without needing
 * real network I/O.
 *
 * Build: make tcp_transport_test
 * Run:   ./tcp_transport_test
 * ===========================================================================
 */

/* Compat shim maps kernel APIs (kzalloc, pr_info, etc.) to libc */
#include "compat.h"

/* Pull in the source directly so static functions and types are accessible */
#include "../../migration/transport/tcp.c"

#include <assert.h>

/* ======================================================================= */
/* Test Harness                                                             */
/* ======================================================================= */

static int t_run    = 0;
static int t_passed = 0;

#define RUN_TEST(name) do {                           \
    t_run++;                                          \
    printf("  %-52s ", #name);                        \
    if (name()) {                                     \
        t_passed++;                                   \
        printf("PASSED\n");                           \
    } else {                                          \
        printf("FAILED\n");                           \
    }                                                 \
} while (0)

/* ======================================================================= */
/* 1. Initialization & cleanup                                              */
/* ======================================================================= */

static int test_init_creates_context(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ok = (ctx != NULL);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_init_state_disconnected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ok = (ctx->state == TCP_STATE_DISCONNECTED);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_init_sock_fd_invalid(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ok = (ctx->sock_fd == -1 && ctx->listen_fd == -1);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_init_defaults(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ok = (ctx->config.send_buffer_size == TCP_SEND_BUFFER_SIZE &&
              ctx->config.recv_buffer_size == TCP_RECV_BUFFER_SIZE &&
              ctx->config.connect_timeout_ms == TCP_CONNECT_TIMEOUT_MS &&
              ctx->config.connect_retry_max == TCP_CONNECT_RETRY_MAX &&
              ctx->config.tcp_nodelay == true &&
              ctx->config.keepalive == true &&
              ctx->config.nonblocking == true);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_init_marked_initialized(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ok = (ctx->initialized == true);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_cleanup_null_safe(void)
{
    tcp_transport_cleanup(NULL);  /* Should not crash */
    return 1;
}

/* ======================================================================= */
/* 2. Configuration                                                         */
/* ======================================================================= */

static int test_configure_applies(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_config_t cfg = {
        .send_buffer_size = 1024 * 1024,
        .recv_buffer_size = 2 * 1024 * 1024,
        .connect_timeout_ms = 5000,
        .connect_retry_max = 3,
        .connect_retry_delay_ms = 500,
        .tcp_nodelay = false,
        .keepalive = false,
        .nonblocking = false
    };
    int ret = tcp_transport_configure(ctx, &cfg);
    int ok = (ret == 0 &&
              ctx->config.send_buffer_size == 1024 * 1024 &&
              ctx->config.recv_buffer_size == 2 * 1024 * 1024 &&
              ctx->config.tcp_nodelay == false &&
              ctx->config.keepalive == false);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_configure_null_ctx(void)
{
    tcp_transport_config_t cfg;
    return tcp_transport_configure(NULL, &cfg) == -EINVAL;
}

static int test_configure_null_config(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ret = tcp_transport_configure(ctx, NULL);
    tcp_transport_cleanup(ctx);
    return ret == -EINVAL;
}

static int test_configure_rejects_when_connected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    /* Force state to CONNECTED */
    ctx->state = TCP_STATE_CONNECTED;
    tcp_transport_config_t cfg;
    tcp_config_defaults(&cfg);
    int ret = tcp_transport_configure(ctx, &cfg);
    ctx->state = TCP_STATE_DISCONNECTED;  /* Reset for cleanup */
    tcp_transport_cleanup(ctx);
    return ret == -EBUSY;
}

/* ======================================================================= */
/* 3. Connect state machine                                                 */
/* ======================================================================= */

static int test_connect_succeeds(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ret = tcp_transport_connect(ctx, "192.168.1.100", 8765);
    int ok = (ret == 0 && ctx->state == TCP_STATE_CONNECTED);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_connect_stores_remote(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "10.0.0.1", 9999);
    int ok = (strcmp(ctx->remote_host, "10.0.0.1") == 0 &&
              ctx->remote_port == 9999);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_connect_sets_sock_fd(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    int ok = (ctx->sock_fd >= 0);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_connect_increments_attempts(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    /* Stub succeeds on first attempt */
    int ok = (ctx->stats.connect_attempts == 1);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_connect_null_host(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ret = tcp_transport_connect(ctx, NULL, 8765);
    tcp_transport_cleanup(ctx);
    return ret == -EINVAL;
}

static int test_connect_rejects_double(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    /* Already connected — second connect should fail */
    int ret = tcp_transport_connect(ctx, "192.168.1.200", 8765);
    tcp_transport_cleanup(ctx);
    return ret == -EISCONN;
}

static int test_is_connected_after_connect(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int before = tcp_transport_is_connected(ctx);
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    int after = tcp_transport_is_connected(ctx);
    tcp_transport_cleanup(ctx);
    return before == false && after == true;
}

/* ======================================================================= */
/* 4. Listen state machine                                                  */
/* ======================================================================= */

static int test_listen_succeeds(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ret = tcp_transport_listen(ctx, "0.0.0.0", 8765);
    int ok = (ret == 0 && ctx->state == TCP_STATE_ACCEPTED);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_listen_stores_local(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_listen(ctx, "0.0.0.0", 8765);
    int ok = (strcmp(ctx->local_addr, "0.0.0.0") == 0 &&
              ctx->local_port == 8765);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_listen_is_connected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_listen(ctx, "0.0.0.0", 8765);
    /* ACCEPTED state counts as connected */
    int ok = tcp_transport_is_connected(ctx);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_listen_null_addr(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    int ret = tcp_transport_listen(ctx, NULL, 8765);
    tcp_transport_cleanup(ctx);
    return ret == -EINVAL;
}

static int test_listen_rejects_when_connected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    int ret = tcp_transport_listen(ctx, "0.0.0.0", 8765);
    tcp_transport_cleanup(ctx);
    return ret == -EBUSY;
}

/* ======================================================================= */
/* 5. Send / Receive (stubbed I/O)                                          */
/* ======================================================================= */

static int test_send_succeeds(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char data[1024];
    memset(data, 0xAB, sizeof(data));
    int ret = tcp_transport_send(ctx, data, sizeof(data));
    tcp_transport_cleanup(ctx);
    return ret == 0;
}

static int test_send_updates_stats(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char data[4096];
    memset(data, 'X', sizeof(data));
    tcp_transport_send(ctx, data, sizeof(data));
    tcp_transport_stats_t stats;
    tcp_transport_get_stats(ctx, &stats);
    int ok = (stats.bytes_sent == sizeof(data) &&
              stats.send_calls == 1);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_send_not_connected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    /* Don't connect — should fail */
    char data[64];
    int ret = tcp_transport_send(ctx, data, sizeof(data));
    tcp_transport_cleanup(ctx);
    return ret == -ENOTCONN;
}

static int test_send_null_buf(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    int ret = tcp_transport_send(ctx, NULL, 100);
    tcp_transport_cleanup(ctx);
    return ret == -EINVAL;
}

static int test_send_zero_len(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char data[1] = {0};
    int ret = tcp_transport_send(ctx, data, 0);
    tcp_transport_cleanup(ctx);
    return ret == -EINVAL;
}

static int test_recv_succeeds(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char buf[512];
    int ret = tcp_transport_recv(ctx, buf, sizeof(buf));
    tcp_transport_cleanup(ctx);
    return ret == 0;
}

static int test_recv_updates_stats(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char buf[2048];
    tcp_transport_recv(ctx, buf, sizeof(buf));
    tcp_transport_stats_t stats;
    tcp_transport_get_stats(ctx, &stats);
    int ok = (stats.bytes_received == sizeof(buf) &&
              stats.recv_calls == 1);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_recv_not_connected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    char buf[64];
    int ret = tcp_transport_recv(ctx, buf, sizeof(buf));
    tcp_transport_cleanup(ctx);
    return ret == -ENOTCONN;
}

static int test_send_after_listen(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_listen(ctx, "0.0.0.0", 8765);
    /* After accept, send should work (ACCEPTED state) */
    char data[128];
    memset(data, 'Z', sizeof(data));
    int ret = tcp_transport_send(ctx, data, sizeof(data));
    tcp_transport_cleanup(ctx);
    return ret == 0;
}

static int test_multiple_sends(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char d1[100], d2[200], d3[300];
    memset(d1, 'A', sizeof(d1));
    memset(d2, 'B', sizeof(d2));
    memset(d3, 'C', sizeof(d3));
    tcp_transport_send(ctx, d1, sizeof(d1));
    tcp_transport_send(ctx, d2, sizeof(d2));
    tcp_transport_send(ctx, d3, sizeof(d3));
    tcp_transport_stats_t stats;
    tcp_transport_get_stats(ctx, &stats);
    int ok = (stats.bytes_sent == 600 && stats.send_calls == 3);
    tcp_transport_cleanup(ctx);
    return ok;
}

/* ======================================================================= */
/* 6. Close & state transitions                                             */
/* ======================================================================= */

static int test_close_sets_closed(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    tcp_transport_close(ctx);
    int ok = (ctx->state == TCP_STATE_CLOSED &&
              ctx->sock_fd == -1);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_close_not_connected(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_close(ctx);
    int ok = (ctx->state == TCP_STATE_CLOSED);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_is_connected_after_close(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    tcp_transport_close(ctx);
    int ok = (tcp_transport_is_connected(ctx) == false);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_send_after_close(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    tcp_transport_close(ctx);
    char data[64];
    int ret = tcp_transport_send(ctx, data, sizeof(data));
    tcp_transport_cleanup(ctx);
    return ret == -ENOTCONN;
}

/* ======================================================================= */
/* 7. Statistics                                                            */
/* ======================================================================= */

static int test_stats_zeroed_initially(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_stats_t stats;
    tcp_transport_get_stats(ctx, &stats);
    int ok = (stats.bytes_sent == 0 &&
              stats.bytes_received == 0 &&
              stats.send_calls == 0 &&
              stats.recv_calls == 0 &&
              stats.partial_sends == 0 &&
              stats.send_errors == 0);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_stats_null_safety(void)
{
    return tcp_transport_get_stats(NULL, NULL) == -EINVAL;
}

static int test_stats_accumulate(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    tcp_transport_connect(ctx, "192.168.1.100", 8765);
    char buf[1000];
    memset(buf, 0, sizeof(buf));
    tcp_transport_send(ctx, buf, 500);
    tcp_transport_send(ctx, buf, 500);
    tcp_transport_recv(ctx, buf, 300);

    tcp_transport_stats_t stats;
    tcp_transport_get_stats(ctx, &stats);
    int ok = (stats.bytes_sent == 1000 &&
              stats.bytes_received == 300 &&
              stats.send_calls == 2 &&
              stats.recv_calls == 1 &&
              stats.connect_attempts == 1);
    tcp_transport_cleanup(ctx);
    return ok;
}

/* ======================================================================= */
/* 8. Operations vtable                                                     */
/* ======================================================================= */

static int test_get_ops(void)
{
    tcp_transport_ctx_t *ctx = tcp_transport_init();
    void *conn_fn = NULL, *listen_fn = NULL, *send_fn = NULL;
    void *recv_fn = NULL, *close_fn = NULL;

    tcp_transport_get_ops(ctx, &conn_fn, &listen_fn,
                          &send_fn, &recv_fn, &close_fn);

    int ok = (conn_fn != NULL &&
              listen_fn != NULL &&
              send_fn != NULL &&
              recv_fn != NULL &&
              close_fn != NULL);
    tcp_transport_cleanup(ctx);
    return ok;
}

static int test_get_ops_null_ctx(void)
{
    void *fn = (void *)1;  /* Should not be modified */
    tcp_transport_get_ops(NULL, &fn, NULL, NULL, NULL, NULL);
    /* fn should remain unchanged because ctx is NULL */
    return fn == (void *)1;
}

/* ======================================================================= */
/* 9. Socket helper coverage                                                */
/* ======================================================================= */

static int test_config_defaults(void)
{
    tcp_transport_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    tcp_config_defaults(&cfg);
    return (cfg.send_buffer_size == TCP_SEND_BUFFER_SIZE &&
            cfg.recv_buffer_size == TCP_RECV_BUFFER_SIZE &&
            cfg.tcp_nodelay == true);
}

static int test_config_defaults_null(void)
{
    tcp_config_defaults(NULL);  /* Should not crash */
    return 1;
}

static int test_configure_socket_invalid(void)
{
    return tcp_configure_socket(-1, NULL) == -EINVAL;
}

/* ======================================================================= */
/* Main                                                                     */
/* ======================================================================= */

int main(void)
{
    printf("=== QuantaVirt TCP Transport Tests ===\n\n");

    printf("--- Initialization & cleanup ---\n");
    RUN_TEST(test_init_creates_context);
    RUN_TEST(test_init_state_disconnected);
    RUN_TEST(test_init_sock_fd_invalid);
    RUN_TEST(test_init_defaults);
    RUN_TEST(test_init_marked_initialized);
    RUN_TEST(test_cleanup_null_safe);

    printf("\n--- Configuration ---\n");
    RUN_TEST(test_configure_applies);
    RUN_TEST(test_configure_null_ctx);
    RUN_TEST(test_configure_null_config);
    RUN_TEST(test_configure_rejects_when_connected);

    printf("\n--- Connect state machine ---\n");
    RUN_TEST(test_connect_succeeds);
    RUN_TEST(test_connect_stores_remote);
    RUN_TEST(test_connect_sets_sock_fd);
    RUN_TEST(test_connect_increments_attempts);
    RUN_TEST(test_connect_null_host);
    RUN_TEST(test_connect_rejects_double);
    RUN_TEST(test_is_connected_after_connect);

    printf("\n--- Listen state machine ---\n");
    RUN_TEST(test_listen_succeeds);
    RUN_TEST(test_listen_stores_local);
    RUN_TEST(test_listen_is_connected);
    RUN_TEST(test_listen_null_addr);
    RUN_TEST(test_listen_rejects_when_connected);

    printf("\n--- Send / Receive ---\n");
    RUN_TEST(test_send_succeeds);
    RUN_TEST(test_send_updates_stats);
    RUN_TEST(test_send_not_connected);
    RUN_TEST(test_send_null_buf);
    RUN_TEST(test_send_zero_len);
    RUN_TEST(test_recv_succeeds);
    RUN_TEST(test_recv_updates_stats);
    RUN_TEST(test_recv_not_connected);
    RUN_TEST(test_send_after_listen);
    RUN_TEST(test_multiple_sends);

    printf("\n--- Close & state transitions ---\n");
    RUN_TEST(test_close_sets_closed);
    RUN_TEST(test_close_not_connected);
    RUN_TEST(test_is_connected_after_close);
    RUN_TEST(test_send_after_close);

    printf("\n--- Statistics ---\n");
    RUN_TEST(test_stats_zeroed_initially);
    RUN_TEST(test_stats_null_safety);
    RUN_TEST(test_stats_accumulate);

    printf("\n--- Operations vtable ---\n");
    RUN_TEST(test_get_ops);
    RUN_TEST(test_get_ops_null_ctx);

    printf("\n--- Socket helpers ---\n");
    RUN_TEST(test_config_defaults);
    RUN_TEST(test_config_defaults_null);
    RUN_TEST(test_configure_socket_invalid);

    printf("\n=== TCP Transport: %d/%d PASSED ===\n",
           t_passed, t_run);

    return (t_passed == t_run) ? 0 : 1;
}
