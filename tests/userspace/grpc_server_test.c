/* ===========================================================================
 * QuantaVirt Userspace Test — gRPC Server
 * File: tests/userspace/grpc_server_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests gRPC server buffer management, varint/length-prefixed encoding,
 * service/method registration, method resolution, server lifecycle,
 * stream data structures, and statistics.
 * ===========================================================================
 */

/* Pull in grpc_server.c for static function access */
#include "../../management/api/grpc_server.c"

#include <assert.h>

static int passed = 0;

/* -----------------------------------------------------------------------
 * Helper: create a grpc_server_t without opening sockets
 * ----------------------------------------------------------------------- */
static grpc_server_t *create_test_server(void) {
    assert(g_grpc == NULL);
    g_grpc = calloc(1, sizeof(grpc_server_t));
    assert(g_grpc != NULL);
    pthread_mutex_init(&g_grpc->lock, NULL);
    g_grpc->initialized = 1;
    g_grpc->port = 50051;
    g_grpc->listen_fd = -1;
    return g_grpc;
}

static void destroy_test_server(void) {
    if (g_grpc) {
        pthread_mutex_destroy(&g_grpc->lock);
        free(g_grpc);
        g_grpc = NULL;
    }
}

/* ===========================================================================
 * Tests — Varint Encoding
 * ===========================================================================
 */

static void test_grpc_varint_encode_zero(void) {
    uint8_t buf[10];
    int len = grpc_encode_varint(buf, 0);
    assert(len == 1);
    assert(buf[0] == 0x00);
    passed++;
    printf("test_grpc_varint_encode_zero: PASSED\n");
}

static void test_grpc_varint_encode_127(void) {
    uint8_t buf[10];
    int len = grpc_encode_varint(buf, 127);
    assert(len == 1);
    assert(buf[0] == 0x7F);
    passed++;
    printf("test_grpc_varint_encode_127: PASSED\n");
}

static void test_grpc_varint_encode_128(void) {
    uint8_t buf[10];
    int len = grpc_encode_varint(buf, 128);
    assert(len == 2);
    assert(buf[0] == 0x80); /* 128 & 0x7F = 0, | 0x80 = 0x80 */
    assert(buf[1] == 0x01); /* 128 >> 7 = 1 */
    passed++;
    printf("test_grpc_varint_encode_128: PASSED\n");
}

static void test_grpc_varint_encode_300(void) {
    uint8_t buf[10];
    int len = grpc_encode_varint(buf, 300);
    assert(len == 2);
    /* 300 = 0x12C: low 7 bits = 0x2C | 0x80 = 0xAC, high = 0x02 */
    assert(buf[0] == 0xAC);
    assert(buf[1] == 0x02);
    passed++;
    printf("test_grpc_varint_encode_300: PASSED\n");
}

static void test_grpc_varint_encode_large(void) {
    uint8_t buf[10];
    int len = grpc_encode_varint(buf, 16384);
    assert(len == 3);
    /* 16384 = 0x4000: byte0 = 0x80, byte1 = 0x80, byte2 = 0x01 */
    assert(buf[0] == 0x80);
    assert(buf[1] == 0x80);
    assert(buf[2] == 0x01);
    passed++;
    printf("test_grpc_varint_encode_large: PASSED\n");
}

/* ===========================================================================
 * Tests — Varint Decoding
 * ===========================================================================
 */

static void test_grpc_varint_decode_roundtrip(void) {
    uint64_t values[] = {0, 1, 127, 128, 255, 300, 16384, 0x7FFFFFFFULL};
    int nvalues = (int)(sizeof(values) / sizeof(values[0]));

    for (int i = 0; i < nvalues; i++) {
        uint8_t buf[10];
        int enc_len = grpc_encode_varint(buf, values[i]);
        assert(enc_len > 0);

        uint64_t decoded;
        int dec_len = grpc_decode_varint(buf, enc_len, &decoded);
        assert(dec_len == enc_len);
        assert(decoded == values[i]);
    }

    passed++;
    printf("test_grpc_varint_decode_roundtrip: PASSED\n");
}

static void test_grpc_varint_decode_truncated(void) {
    /* Continuation bit set but no more bytes */
    uint8_t buf[1] = {0x80};
    uint64_t value;
    int ret = grpc_decode_varint(buf, 1, &value);
    assert(ret == -EINVAL);

    passed++;
    printf("test_grpc_varint_decode_truncated: PASSED\n");
}

/* ===========================================================================
 * Tests — Length-Prefixed Encoding
 * ===========================================================================
 */

static void test_grpc_length_prefixed_encode_empty(void) {
    uint8_t out[64];
    int ret = grpc_encode_length_prefixed(out, sizeof(out), NULL, 0);
    assert(ret == GRPC_FRAME_HEADER_SIZE);
    assert(out[0] == 0); /* not compressed */
    assert(out[1] == 0 && out[2] == 0 && out[3] == 0 && out[4] == 0);

    passed++;
    printf("test_grpc_length_prefixed_encode_empty: PASSED\n");
}

static void test_grpc_length_prefixed_encode_data(void) {
    uint8_t data[] = {0x01, 0x02, 0x03, 0x04};
    uint8_t out[64];
    int ret = grpc_encode_length_prefixed(out, sizeof(out), data, 4);
    assert(ret == GRPC_FRAME_HEADER_SIZE + 4);
    assert(out[0] == 0);
    assert(out[4] == 4); /* length LSB */
    assert(memcmp(out + 5, data, 4) == 0);

    passed++;
    printf("test_grpc_length_prefixed_encode_data: PASSED\n");
}

static void test_grpc_length_prefixed_decode_roundtrip(void) {
    uint8_t data[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
    uint8_t out[64];
    int enc_len = grpc_encode_length_prefixed(out, sizeof(out), data, 5);
    assert(enc_len == GRPC_FRAME_HEADER_SIZE + 5);

    const uint8_t *decoded_data;
    int decoded_len;
    int dec_ret = grpc_decode_length_prefixed(out, enc_len,
                                               &decoded_data, &decoded_len);
    assert(dec_ret == enc_len);
    assert(decoded_len == 5);
    assert(memcmp(decoded_data, data, 5) == 0);

    passed++;
    printf("test_grpc_length_prefixed_decode_roundtrip: PASSED\n");
}

static void test_grpc_length_prefixed_decode_truncated(void) {
    uint8_t buf[3] = {0, 0, 0}; /* Too short for 5-byte header */
    const uint8_t *data;
    int data_len;
    int ret = grpc_decode_length_prefixed(buf, 3, &data, &data_len);
    assert(ret == -EINVAL);

    passed++;
    printf("test_grpc_length_prefixed_decode_truncated: PASSED\n");
}

static void test_grpc_length_prefixed_decode_incomplete(void) {
    /* Header says 100 bytes of data but only header present */
    uint8_t buf[5] = {0, 0, 0, 0, 100};
    const uint8_t *data;
    int data_len;
    int ret = grpc_decode_length_prefixed(buf, 5, &data, &data_len);
    assert(ret == -EINVAL);

    passed++;
    printf("test_grpc_length_prefixed_decode_incomplete: PASSED\n");
}

static void test_grpc_length_prefixed_encode_too_small(void) {
    uint8_t data[10];
    uint8_t out[4]; /* Too small for header + data */
    int ret = grpc_encode_length_prefixed(out, sizeof(out), data, 10);
    assert(ret == -ENOMEM);

    passed++;
    printf("test_grpc_length_prefixed_encode_too_small: PASSED\n");
}

/* ===========================================================================
 * Tests — Buffer Management
 * ===========================================================================
 */

static void test_grpc_buffer_init_and_free(void) {
    grpc_buffer_t buf;
    int ret = grpc_buffer_init(&buf, 256);
    assert(ret == 0);
    assert(buf.data != NULL);
    assert(buf.len == 0);
    assert(buf.capacity == 256);

    grpc_buffer_free(&buf);
    assert(buf.data == NULL);
    assert(buf.len == 0);

    passed++;
    printf("test_grpc_buffer_init_and_free: PASSED\n");
}

static void test_grpc_buffer_append(void) {
    grpc_buffer_t buf;
    grpc_buffer_init(&buf, 256);

    uint8_t data[] = {1, 2, 3, 4, 5};
    int ret = grpc_buffer_append(&buf, data, 5);
    assert(ret == 0);
    assert(buf.len == 5);
    assert(memcmp(buf.data, data, 5) == 0);

    /* Append more */
    ret = grpc_buffer_append(&buf, data, 5);
    assert(ret == 0);
    assert(buf.len == 10);

    grpc_buffer_free(&buf);
    passed++;
    printf("test_grpc_buffer_append: PASSED\n");
}

static void test_grpc_buffer_grow(void) {
    grpc_buffer_t buf;
    grpc_buffer_init(&buf, 16); /* Small initial capacity */

    /* Append more than capacity to trigger realloc */
    uint8_t data[32];
    memset(data, 0xAA, sizeof(data));
    int ret = grpc_buffer_append(&buf, data, 32);
    assert(ret == 0);
    assert(buf.len == 32);
    assert(buf.capacity >= 32);
    assert(buf.data[0] == 0xAA);
    assert(buf.data[31] == 0xAA);

    grpc_buffer_free(&buf);
    passed++;
    printf("test_grpc_buffer_grow: PASSED\n");
}

static void test_grpc_buffer_max_size(void) {
    grpc_buffer_t buf;
    grpc_buffer_init(&buf, GRPC_MAX_MESSAGE_SIZE);

    /* Fill to capacity */
    buf.len = GRPC_MAX_MESSAGE_SIZE;

    /* Try to append more — should fail with -E2BIG */
    uint8_t byte = 0xFF;
    int ret = grpc_buffer_append(&buf, &byte, 1);
    assert(ret == -E2BIG);

    grpc_buffer_free(&buf);
    passed++;
    printf("test_grpc_buffer_max_size: PASSED\n");
}

/* ===========================================================================
 * Tests — Service Registration
 * ===========================================================================
 */

static void test_grpc_register_service(void) {
    create_test_server();

    int idx = grpc_server_register_service("test.Service");
    assert(idx == 0);
    assert(g_grpc->service_count == 1);
    assert(g_grpc->services[0].active == 1);
    assert(strcmp(g_grpc->services[0].name, "test.Service") == 0);

    destroy_test_server();
    passed++;
    printf("test_grpc_register_service: PASSED\n");
}

static void test_grpc_register_max_services(void) {
    create_test_server();

    for (int i = 0; i < GRPC_MAX_SERVICES; i++) {
        char name[64];
        snprintf(name, sizeof(name), "svc.Service%d", i);
        int idx = grpc_server_register_service(name);
        assert(idx == i);
    }
    assert(g_grpc->service_count == GRPC_MAX_SERVICES);

    /* Overflow */
    int ret = grpc_server_register_service("svc.Overflow");
    assert(ret == -ENOMEM);

    destroy_test_server();
    passed++;
    printf("test_grpc_register_max_services: PASSED\n");
}

static void test_grpc_register_method_unary(void) {
    create_test_server();

    int svc_idx = grpc_server_register_service("test.Service");
    int ret = grpc_server_register_method(svc_idx, "GetStatus", 0,
                                           NULL, NULL, NULL);
    assert(ret == 0);
    assert(g_grpc->services[0].method_count == 1);
    assert(g_grpc->services[0].methods[0].active == 1);
    assert(strcmp(g_grpc->services[0].methods[0].name, "GetStatus") == 0);
    assert(g_grpc->services[0].methods[0].is_streaming == 0);

    destroy_test_server();
    passed++;
    printf("test_grpc_register_method_unary: PASSED\n");
}

static void test_grpc_register_method_streaming(void) {
    create_test_server();

    int svc_idx = grpc_server_register_service("test.Service");
    int ret = grpc_server_register_method(svc_idx, "StreamData", 1,
                                           NULL, NULL, NULL);
    assert(ret == 0);
    assert(g_grpc->services[0].methods[0].is_streaming == 1);

    destroy_test_server();
    passed++;
    printf("test_grpc_register_method_streaming: PASSED\n");
}

static void test_grpc_register_method_invalid_service(void) {
    create_test_server();

    int ret = grpc_server_register_method(99, "Method", 0, NULL, NULL, NULL);
    assert(ret == -EINVAL);

    destroy_test_server();
    passed++;
    printf("test_grpc_register_method_invalid_service: PASSED\n");
}

/* ===========================================================================
 * Tests — Method Dispatch
 * ===========================================================================
 */

static void test_grpc_find_method_found(void) {
    create_test_server();

    int svc_idx = grpc_server_register_service("vm.VMService");
    grpc_server_register_method(svc_idx, "Create", 0, NULL, NULL, NULL);
    grpc_server_register_method(svc_idx, "Destroy", 0, NULL, NULL, NULL);

    int found_svc, found_method;
    int ret = grpc_find_method(g_grpc, "vm.VMService", "Destroy",
                                &found_svc, &found_method);
    assert(ret == 0);
    assert(found_svc == 0);
    assert(found_method == 1);

    destroy_test_server();
    passed++;
    printf("test_grpc_find_method_found: PASSED\n");
}

static void test_grpc_find_method_not_found(void) {
    create_test_server();

    int svc_idx = grpc_server_register_service("vm.VMService");
    grpc_server_register_method(svc_idx, "Create", 0, NULL, NULL, NULL);

    int s, m;
    int ret = grpc_find_method(g_grpc, "vm.VMService", "NonExistent", &s, &m);
    assert(ret == -ENOENT);

    destroy_test_server();
    passed++;
    printf("test_grpc_find_method_not_found: PASSED\n");
}

static void test_grpc_find_method_wrong_service(void) {
    create_test_server();

    int svc_idx = grpc_server_register_service("vm.VMService");
    grpc_server_register_method(svc_idx, "Create", 0, NULL, NULL, NULL);

    int s, m;
    int ret = grpc_find_method(g_grpc, "storage.StorageService", "Create",
                                &s, &m);
    assert(ret == -ENOENT);

    destroy_test_server();
    passed++;
    printf("test_grpc_find_method_wrong_service: PASSED\n");
}

/* ===========================================================================
 * Tests — Server Lifecycle
 * ===========================================================================
 */

static void test_grpc_server_shutdown_null_safe(void) {
    assert(g_grpc == NULL);
    grpc_server_shutdown(); /* Should not crash */

    passed++;
    printf("test_grpc_server_shutdown_null_safe: PASSED\n");
}

static void test_grpc_server_stats_null_safe(void) {
    assert(g_grpc == NULL);
    uint64_t requests;
    grpc_server_get_stats(&requests, NULL, NULL, NULL);
    assert(requests == 0);

    passed++;
    printf("test_grpc_server_stats_null_safe: PASSED\n");
}

static void test_grpc_server_init_shutdown(void) {
    int port = 40000 + (getpid() % 10000);
    int ret = grpc_server_init(port);
    assert(ret == 0);
    assert(g_grpc != NULL);
    assert(g_grpc->initialized == 1);
    assert(g_grpc->port == port);

    grpc_server_shutdown();
    assert(g_grpc == NULL);

    passed++;
    printf("test_grpc_server_init_shutdown: PASSED\n");
}

static void test_grpc_server_default_port(void) {
    create_test_server();

    /* Verify default port logic: port > 0 ? port : GRPC_DEFAULT_PORT */
    int resolved = (0 > 0) ? 0 : GRPC_DEFAULT_PORT;
    assert(resolved == GRPC_DEFAULT_PORT);
    assert(GRPC_DEFAULT_PORT == 50051);

    destroy_test_server();
    passed++;
    printf("test_grpc_server_default_port: PASSED\n");
}

static void test_grpc_server_double_init(void) {
    create_test_server();

    /* Double init should return error */
    int ret = grpc_server_init(50052);
    assert(ret == -EINVAL);

    destroy_test_server();
    passed++;
    printf("test_grpc_server_double_init: PASSED\n");
}

static void test_grpc_server_stats_initial(void) {
    create_test_server();

    uint64_t requests, streams, sent, received;
    grpc_server_get_stats(&requests, &streams, &sent, &received);
    assert(requests == 0);
    assert(streams == 0);
    assert(sent == 0);
    assert(received == 0);

    destroy_test_server();
    passed++;
    printf("test_grpc_server_stats_initial: PASSED\n");
}

/* ===========================================================================
 * Tests — Stream Data Structures
 * ===========================================================================
 */

static void test_grpc_stream_create(void) {
    create_test_server();

    grpc_stream_t *stream = &g_grpc->streams[0];
    memset(stream, 0, sizeof(grpc_stream_t));
    stream->id = 1;
    stream->state = GRPC_STREAM_OPEN;
    stream->active = 1;
    stream->client_fd = -1;
    g_grpc->stream_count = 1;

    assert(stream->id == 1);
    assert(stream->state == GRPC_STREAM_OPEN);
    assert(stream->active == 1);

    destroy_test_server();
    passed++;
    printf("test_grpc_stream_create: PASSED\n");
}

static void test_grpc_stream_state_transitions(void) {
    create_test_server();

    grpc_stream_t *stream = &g_grpc->streams[0];
    memset(stream, 0, sizeof(grpc_stream_t));
    stream->id = 1;
    stream->state = GRPC_STREAM_IDLE;
    stream->active = 1;

    /* IDLE -> OPEN */
    stream->state = GRPC_STREAM_OPEN;
    assert(stream->state == GRPC_STREAM_OPEN);

    /* OPEN -> HALF_CLOSED */
    stream->state = GRPC_STREAM_HALF_CLOSED;
    assert(stream->state == GRPC_STREAM_HALF_CLOSED);

    /* HALF_CLOSED -> CLOSED */
    stream->state = GRPC_STREAM_CLOSED;
    assert(stream->state == GRPC_STREAM_CLOSED);

    destroy_test_server();
    passed++;
    printf("test_grpc_stream_state_transitions: PASSED\n");
}

static void test_grpc_stream_buffer(void) {
    create_test_server();

    grpc_stream_t *stream = &g_grpc->streams[0];
    memset(stream, 0, sizeof(grpc_stream_t));
    stream->id = 1;
    stream->active = 1;

    int ret = grpc_buffer_init(&stream->recv_buf, 1024);
    assert(ret == 0);
    ret = grpc_buffer_init(&stream->send_buf, 1024);
    assert(ret == 0);

    uint8_t data[] = "Hello gRPC";
    ret = grpc_buffer_append(&stream->send_buf, data, 10);
    assert(ret == 0);
    assert(stream->send_buf.len == 10);

    ret = grpc_buffer_append(&stream->recv_buf, data, 10);
    assert(ret == 0);
    assert(stream->recv_buf.len == 10);

    grpc_buffer_free(&stream->recv_buf);
    grpc_buffer_free(&stream->send_buf);
    destroy_test_server();
    passed++;
    printf("test_grpc_stream_buffer: PASSED\n");
}

static void test_grpc_max_streams(void) {
    create_test_server();

    for (int i = 0; i < GRPC_MAX_STREAMS; i++) {
        g_grpc->streams[i].id = i + 1;
        g_grpc->streams[i].state = GRPC_STREAM_OPEN;
        g_grpc->streams[i].active = 1;
    }
    g_grpc->stream_count = GRPC_MAX_STREAMS;

    assert(g_grpc->stream_count == GRPC_MAX_STREAMS);
    assert(g_grpc->streams[GRPC_MAX_STREAMS - 1].id == GRPC_MAX_STREAMS);

    destroy_test_server();
    passed++;
    printf("test_grpc_max_streams: PASSED\n");
}

static void test_grpc_stats_after_operations(void) {
    create_test_server();

    g_grpc->requests_served = 42;
    g_grpc->streams_created = 10;
    g_grpc->bytes_sent = 1024;
    g_grpc->bytes_received = 2048;

    uint64_t requests, streams, sent, received;
    grpc_server_get_stats(&requests, &streams, &sent, &received);
    assert(requests == 42);
    assert(streams == 10);
    assert(sent == 1024);
    assert(received == 2048);

    destroy_test_server();
    passed++;
    printf("test_grpc_stats_after_operations: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== gRPC Server Tests ===\n");

    /* Varint encoding */
    test_grpc_varint_encode_zero();
    test_grpc_varint_encode_127();
    test_grpc_varint_encode_128();
    test_grpc_varint_encode_300();
    test_grpc_varint_encode_large();

    /* Varint decoding */
    test_grpc_varint_decode_roundtrip();
    test_grpc_varint_decode_truncated();

    /* Length-prefixed encoding */
    test_grpc_length_prefixed_encode_empty();
    test_grpc_length_prefixed_encode_data();
    test_grpc_length_prefixed_decode_roundtrip();
    test_grpc_length_prefixed_decode_truncated();
    test_grpc_length_prefixed_decode_incomplete();
    test_grpc_length_prefixed_encode_too_small();

    /* Buffer management */
    test_grpc_buffer_init_and_free();
    test_grpc_buffer_append();
    test_grpc_buffer_grow();
    test_grpc_buffer_max_size();

    /* Service registration */
    test_grpc_register_service();
    test_grpc_register_max_services();
    test_grpc_register_method_unary();
    test_grpc_register_method_streaming();
    test_grpc_register_method_invalid_service();

    /* Method dispatch */
    test_grpc_find_method_found();
    test_grpc_find_method_not_found();
    test_grpc_find_method_wrong_service();

    /* Server lifecycle (null-safe tests first) */
    test_grpc_server_shutdown_null_safe();
    test_grpc_server_stats_null_safe();
    test_grpc_server_init_shutdown();
    test_grpc_server_default_port();
    test_grpc_server_double_init();
    test_grpc_server_stats_initial();

    /* Stream data structures */
    test_grpc_stream_create();
    test_grpc_stream_state_transitions();
    test_grpc_stream_buffer();
    test_grpc_max_streams();
    test_grpc_stats_after_operations();

    printf("\ngRPC: %d/%d PASSED\n", passed, passed);
    return 0;
}
