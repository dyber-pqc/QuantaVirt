/* ===========================================================================
 * QuantaVirt Hypervisor - gRPC Management Interface
 * File: management/api/grpc_server.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <pthread.h>

#include "http2_framing.h"
#include "protobuf_codec.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define GRPC_MAX_SERVICES           16
#define GRPC_MAX_METHODS            64
#define GRPC_MAX_STREAMS            128
#define GRPC_DEFAULT_PORT           50051
#define GRPC_MAX_MESSAGE_SIZE       (4 * 1024 * 1024)  /* 4 MB */
#define GRPC_SERVICE_NAME_MAX       128
#define GRPC_METHOD_NAME_MAX        128
#define GRPC_FRAME_HEADER_SIZE      5   /* 1 byte compressed + 4 bytes length */
#define GRPC_BACKLOG                64

/* gRPC frame types (over HTTP/2) */
#define GRPC_FRAME_DATA             0
#define GRPC_FRAME_HEADERS          1
#define GRPC_FRAME_TRAILER          2

/* Stream states */
#define GRPC_STREAM_IDLE            0
#define GRPC_STREAM_OPEN            1
#define GRPC_STREAM_HALF_CLOSED     2
#define GRPC_STREAM_CLOSED          3

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef struct {
    uint8_t    *data;
    int         len;
    int         capacity;
} grpc_buffer_t;

typedef int (*grpc_unary_handler_fn)(const uint8_t *request, int req_len,
                                     uint8_t **response, int *resp_len,
                                     void *ctx);

typedef int (*grpc_stream_handler_fn)(int stream_id, const uint8_t *data,
                                      int data_len, void *ctx);

typedef struct {
    char                    name[GRPC_METHOD_NAME_MAX];
    int                     is_streaming;       /* 0=unary, 1=server, 2=client, 3=bidi */
    grpc_unary_handler_fn   unary_handler;
    grpc_stream_handler_fn  stream_handler;
    void                   *ctx;
    int                     active;
} grpc_method_t;

typedef struct {
    char            name[GRPC_SERVICE_NAME_MAX];
    grpc_method_t   methods[GRPC_MAX_METHODS];
    int             method_count;
    int             active;
} grpc_service_t;

typedef struct {
    int             id;
    int             state;
    int             service_idx;
    int             method_idx;
    grpc_buffer_t   recv_buf;
    grpc_buffer_t   send_buf;
    int             client_fd;
    int             active;
} grpc_stream_t;

typedef struct {
    int                 initialized;
    int                 listen_fd;
    int                 port;
    grpc_service_t      services[GRPC_MAX_SERVICES];
    int                 service_count;
    grpc_stream_t       streams[GRPC_MAX_STREAMS];
    int                 stream_count;
    pthread_t           accept_thread;
    int                 running;
    pthread_mutex_t     lock;
    uint64_t            requests_served;
    uint64_t            streams_created;
    uint64_t            bytes_sent;
    uint64_t            bytes_received;
} grpc_server_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static grpc_server_t *g_grpc = NULL;

/* ===========================================================================
 * Buffer Helpers
 * ===========================================================================
 */

static int grpc_buffer_init(grpc_buffer_t *buf, int initial_size)
{
    buf->data = calloc(1, initial_size);
    if (!buf->data) {
        return -ENOMEM;
    }
    buf->len = 0;
    buf->capacity = initial_size;
    return 0;
}

static void grpc_buffer_free(grpc_buffer_t *buf)
{
    free(buf->data);
    memset(buf, 0, sizeof(grpc_buffer_t));
}

static int grpc_buffer_append(grpc_buffer_t *buf, const uint8_t *data,
                              int len)
{
    if (buf->len + len > buf->capacity) {
        int new_cap = buf->capacity * 2;
        uint8_t *new_data;

        while (new_cap < buf->len + len) {
            new_cap *= 2;
        }
        if (new_cap > GRPC_MAX_MESSAGE_SIZE) {
            return -E2BIG;
        }
        new_data = realloc(buf->data, new_cap);
        if (!new_data) {
            return -ENOMEM;
        }
        buf->data = new_data;
        buf->capacity = new_cap;
    }

    memcpy(buf->data + buf->len, data, len);
    buf->len += len;
    return 0;
}

/* ===========================================================================
 * Protobuf-like Message Encoding (Simplified)
 * ===========================================================================
 */

static int grpc_encode_varint(uint8_t *buf, uint64_t value)
{
    int i = 0;

    while (value > 0x7F) {
        buf[i++] = (uint8_t)(value & 0x7F) | 0x80;
        value >>= 7;
    }
    buf[i++] = (uint8_t)(value & 0x7F);
    return i;
}

static int grpc_decode_varint(const uint8_t *buf, int buf_len,
                              uint64_t *value)
{
    int i = 0;
    int shift = 0;

    *value = 0;
    while (i < buf_len && i < 10) {
        *value |= ((uint64_t)(buf[i] & 0x7F)) << shift;
        if ((buf[i] & 0x80) == 0) {
            return i + 1;
        }
        shift += 7;
        i++;
    }
    return -EINVAL;
}

static int grpc_encode_length_prefixed(uint8_t *out, int out_cap,
                                       const uint8_t *data, int data_len)
{
    /* gRPC length-prefixed message:
     * byte 0: compressed flag (0 = not compressed)
     * bytes 1-4: message length (big-endian uint32) */
    if (out_cap < GRPC_FRAME_HEADER_SIZE + data_len) {
        return -ENOMEM;
    }

    out[0] = 0; /* Not compressed */
    out[1] = (uint8_t)((data_len >> 24) & 0xFF);
    out[2] = (uint8_t)((data_len >> 16) & 0xFF);
    out[3] = (uint8_t)((data_len >> 8) & 0xFF);
    out[4] = (uint8_t)(data_len & 0xFF);

    if (data_len > 0) {
        memcpy(out + GRPC_FRAME_HEADER_SIZE, data, data_len);
    }

    return GRPC_FRAME_HEADER_SIZE + data_len;
}

static int grpc_decode_length_prefixed(const uint8_t *in, int in_len,
                                       const uint8_t **data, int *data_len)
{
    uint32_t msg_len;

    if (in_len < GRPC_FRAME_HEADER_SIZE) {
        return -EINVAL;
    }

    /* Skip compressed flag byte */
    msg_len = ((uint32_t)in[1] << 24) |
              ((uint32_t)in[2] << 16) |
              ((uint32_t)in[3] << 8) |
              ((uint32_t)in[4]);

    if ((int)msg_len > in_len - GRPC_FRAME_HEADER_SIZE) {
        return -EINVAL;
    }

    *data = in + GRPC_FRAME_HEADER_SIZE;
    *data_len = (int)msg_len;
    return GRPC_FRAME_HEADER_SIZE + (int)msg_len;
}

/* ===========================================================================
 * Service/Method Resolution
 * ===========================================================================
 */

static int grpc_find_method(grpc_server_t *srv, const char *service_name,
                            const char *method_name,
                            int *service_idx, int *method_idx)
{
    int i, j;

    for (i = 0; i < srv->service_count; i++) {
        if (!srv->services[i].active) {
            continue;
        }
        if (strcmp(srv->services[i].name, service_name) != 0) {
            continue;
        }

        for (j = 0; j < srv->services[i].method_count; j++) {
            if (!srv->services[i].methods[j].active) {
                continue;
            }
            if (strcmp(srv->services[i].methods[j].name, method_name) == 0) {
                *service_idx = i;
                *method_idx = j;
                return 0;
            }
        }
    }
    return -ENOENT;
}

/* ===========================================================================
 * Connection Handler
 * ===========================================================================
 */

static void *grpc_handle_connection(void *arg)
{
    int client_fd = *(int *)arg;
    http2_connection_t conn;
    http2_frame_header_t frame_hdr;
    uint8_t payload_buf[HTTP2_MAX_FRAME_SIZE];
    int ret;

    free(arg);

    /* Initialize HTTP/2 connection */
    http2_connection_init(&conn, client_fd);

    /* Validate the HTTP/2 connection preface from the client */
    ret = http2_validate_preface(&conn);
    if (ret < 0) {
        printf("[GRPC] HTTP/2 preface validation failed: %d\n", ret);
        close(client_fd);
        return NULL;
    }

    /* Track per-stream state for the current request */
    uint32_t active_stream_id = 0;
    http2_headers_t request_headers;
    grpc_buffer_t data_buf;

    memset(&request_headers, 0, sizeof(request_headers));
    grpc_buffer_init(&data_buf, 4096);

    /* Main frame processing loop */
    while (1) {
        ret = http2_read_frame_header(&conn, &frame_hdr);
        if (ret < 0) {
            break;  /* Connection closed or error */
        }

        /* Read frame payload */
        int payload_len = 0;
        if (frame_hdr.length > 0) {
            ret = http2_read_frame_payload(&conn, &frame_hdr,
                                           payload_buf, sizeof(payload_buf));
            if (ret < 0) {
                break;
            }
            payload_len = (int)frame_hdr.length;
        }

        if (g_grpc) {
            pthread_mutex_lock(&g_grpc->lock);
            g_grpc->bytes_received += HTTP2_FRAME_HEADER_SIZE + payload_len;
            pthread_mutex_unlock(&g_grpc->lock);
        }

        switch (frame_hdr.type) {
        case HTTP2_FRAME_SETTINGS:
            if (frame_hdr.flags & HTTP2_FLAG_ACK) {
                /* Client acknowledged our settings — nothing to do */
            } else {
                /* Client settings — acknowledge them */
                http2_send_settings_ack(&conn);
            }
            break;

        case HTTP2_FRAME_PING:
            if (!(frame_hdr.flags & HTTP2_FLAG_ACK)) {
                http2_send_ping_ack(&conn, payload_buf);
            }
            break;

        case HTTP2_FRAME_WINDOW_UPDATE:
            /* Update peer window size — tracked but not enforced */
            if (payload_len >= 4) {
                uint32_t increment = ((uint32_t)payload_buf[0] << 24) |
                                     ((uint32_t)payload_buf[1] << 16) |
                                     ((uint32_t)payload_buf[2] << 8) |
                                     ((uint32_t)payload_buf[3]);
                conn.peer_window += increment;
            }
            break;

        case HTTP2_FRAME_HEADERS:
            /* Decode HPACK headers from the HEADERS frame */
            active_stream_id = frame_hdr.stream_id;
            data_buf.len = 0;   /* Reset data buffer for new request */
            http2_decode_headers(payload_buf, payload_len, &request_headers);

            /* If END_STREAM is set, this is a headers-only request (no body).
             * For gRPC unary RPCs, the client always sends a DATA frame too,
             * so we wait for the DATA frame before dispatching. */
            if (frame_hdr.flags & HTTP2_FLAG_END_STREAM) {
                /* Headers-only request — dispatch with empty body */
                goto dispatch_request;
            }
            break;

        case HTTP2_FRAME_DATA:
            /* Accumulate DATA payload */
            if (payload_len > 0) {
                grpc_buffer_append(&data_buf, payload_buf, payload_len);
            }

            /* Send WINDOW_UPDATE to keep flow control open */
            if (payload_len > 0) {
                http2_send_window_update(&conn, frame_hdr.stream_id,
                                        (uint32_t)payload_len);
                http2_send_window_update(&conn, 0,
                                        (uint32_t)payload_len);
            }

            if (frame_hdr.flags & HTTP2_FLAG_END_STREAM) {
                goto dispatch_request;
            }
            break;

        case HTTP2_FRAME_RST_STREAM:
            /* Stream reset — clean up */
            active_stream_id = 0;
            data_buf.len = 0;
            break;

        case HTTP2_FRAME_GOAWAY:
            /* Peer is shutting down */
            goto cleanup;

        default:
            /* Unknown frame type — ignore */
            break;
        }
        continue;

dispatch_request:
        /* We have complete headers + data — dispatch the gRPC call */
        if (request_headers.path[0] != '\0' && active_stream_id > 0) {
            char service_name[GRPC_SERVICE_NAME_MAX];
            char method_name[GRPC_METHOD_NAME_MAX];
            int svc_idx, meth_idx;

            ret = http2_parse_grpc_path(request_headers.path,
                                        service_name, sizeof(service_name),
                                        method_name, sizeof(method_name));
            if (ret == 0 && g_grpc) {
                ret = grpc_find_method(g_grpc, service_name, method_name,
                                       &svc_idx, &meth_idx);
            } else {
                ret = -EINVAL;
            }

            if (ret == 0 && g_grpc) {
                grpc_method_t *method = &g_grpc->services[svc_idx]
                                              .methods[meth_idx];

                if (method->unary_handler) {
                    /* Extract the protobuf payload from gRPC length-prefixed
                     * message (skip 5-byte header: 1 compressed + 4 length) */
                    const uint8_t *pb_data = NULL;
                    int pb_len = 0;
                    uint8_t *response = NULL;
                    int resp_len = 0;

                    if (data_buf.len >= GRPC_FRAME_HEADER_SIZE) {
                        grpc_decode_length_prefixed(data_buf.data,
                                                    data_buf.len,
                                                    &pb_data, &pb_len);
                    }

                    int handler_ret = method->unary_handler(
                        pb_data, pb_len, &response, &resp_len, method->ctx);

                    if (handler_ret == 0) {
                        http2_send_grpc_response(&conn, active_stream_id,
                                                 0, "", response, resp_len);
                    } else {
                        http2_send_grpc_response(&conn, active_stream_id,
                                                 13, "Internal error",
                                                 NULL, 0);
                    }

                    free(response);

                    pthread_mutex_lock(&g_grpc->lock);
                    g_grpc->requests_served++;
                    pthread_mutex_unlock(&g_grpc->lock);
                } else {
                    /* Method has no unary handler */
                    http2_send_grpc_response(&conn, active_stream_id,
                                             12, "Unimplemented", NULL, 0);
                }
            } else {
                /* Method not found */
                http2_send_grpc_response(&conn, active_stream_id,
                                         12, "Method not found", NULL, 0);
            }

            printf("[GRPC] %s/%s → stream %u (%d bytes request)\n",
                   request_headers.path[0] ? service_name : "?",
                   method_name[0] ? method_name : "?",
                   active_stream_id, data_buf.len);
        }

        /* Reset for next request on this connection */
        active_stream_id = 0;
        data_buf.len = 0;
        memset(&request_headers, 0, sizeof(request_headers));
    }

cleanup:
    grpc_buffer_free(&data_buf);
    http2_send_goaway(&conn, active_stream_id, 0);
    http2_connection_cleanup(&conn);
    close(client_fd);
    return NULL;
}

/* ===========================================================================
 * Accept Thread
 * ===========================================================================
 */

static void *grpc_accept_thread(void *arg)
{
    grpc_server_t *srv = (grpc_server_t *)arg;

    printf("[GRPC] Server listening on port %d\n", srv->port);

    while (srv->running) {
        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int client_fd;
        int *fd_arg;
        pthread_t thread;

        client_fd = accept(srv->listen_fd,
                           (struct sockaddr *)&client_addr, &addr_len);
        if (client_fd < 0) {
            if (srv->running) {
                printf("[GRPC] Accept error: %s\n", strerror(errno));
            }
            continue;
        }

        fd_arg = malloc(sizeof(int));
        if (!fd_arg) {
            close(client_fd);
            continue;
        }
        *fd_arg = client_fd;

        pthread_mutex_lock(&srv->lock);
        srv->streams_created++;
        pthread_mutex_unlock(&srv->lock);

        if (pthread_create(&thread, NULL, grpc_handle_connection,
                           fd_arg) != 0) {
            free(fd_arg);
            close(client_fd);
            continue;
        }
        pthread_detach(thread);
    }

    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int grpc_server_init(int port)
{
    struct sockaddr_in addr;
    int opt = 1;

    if (g_grpc) {
        return -EINVAL;
    }

    g_grpc = calloc(1, sizeof(grpc_server_t));
    if (!g_grpc) {
        return -ENOMEM;
    }

    g_grpc->port = port > 0 ? port : GRPC_DEFAULT_PORT;

    if (pthread_mutex_init(&g_grpc->lock, NULL) != 0) {
        free(g_grpc);
        g_grpc = NULL;
        return -ENOMEM;
    }

    g_grpc->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_grpc->listen_fd < 0) {
        int err = errno;
        pthread_mutex_destroy(&g_grpc->lock);
        free(g_grpc);
        g_grpc = NULL;
        return -err;
    }

    setsockopt(g_grpc->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(g_grpc->port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(g_grpc->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = errno;
        close(g_grpc->listen_fd);
        pthread_mutex_destroy(&g_grpc->lock);
        free(g_grpc);
        g_grpc = NULL;
        return -err;
    }

    if (listen(g_grpc->listen_fd, GRPC_BACKLOG) < 0) {
        int err = errno;
        close(g_grpc->listen_fd);
        pthread_mutex_destroy(&g_grpc->lock);
        free(g_grpc);
        g_grpc = NULL;
        return -err;
    }

    g_grpc->initialized = 1;

    printf("[GRPC] gRPC server initialized on port %d\n", g_grpc->port);
    return 0;
}

int grpc_server_start(void)
{
    if (!g_grpc || !g_grpc->initialized) {
        return -EINVAL;
    }
    if (g_grpc->running) {
        return 0;
    }

    g_grpc->running = 1;

    if (pthread_create(&g_grpc->accept_thread, NULL,
                       grpc_accept_thread, g_grpc) != 0) {
        g_grpc->running = 0;
        return -errno;
    }

    return 0;
}

void grpc_server_stop(void)
{
    if (!g_grpc || !g_grpc->running) {
        return;
    }

    g_grpc->running = 0;

    if (g_grpc->listen_fd >= 0) {
        shutdown(g_grpc->listen_fd, SHUT_RDWR);
        close(g_grpc->listen_fd);
        g_grpc->listen_fd = -1;
    }

    pthread_join(g_grpc->accept_thread, NULL);
}

void grpc_server_shutdown(void)
{
    if (!g_grpc) {
        return;
    }

    grpc_server_stop();
    pthread_mutex_destroy(&g_grpc->lock);

    printf("[GRPC] gRPC server shut down (requests=%lu, streams=%lu)\n",
           (unsigned long)g_grpc->requests_served,
           (unsigned long)g_grpc->streams_created);

    free(g_grpc);
    g_grpc = NULL;
}

int grpc_server_register_service(const char *service_name)
{
    grpc_service_t *svc;

    if (!g_grpc || !service_name) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_grpc->lock);

    if (g_grpc->service_count >= GRPC_MAX_SERVICES) {
        pthread_mutex_unlock(&g_grpc->lock);
        return -ENOMEM;
    }

    svc = &g_grpc->services[g_grpc->service_count];
    memset(svc, 0, sizeof(grpc_service_t));
    strncpy(svc->name, service_name, GRPC_SERVICE_NAME_MAX - 1);
    svc->active = 1;

    g_grpc->service_count++;

    pthread_mutex_unlock(&g_grpc->lock);

    printf("[GRPC] Registered service: %s\n", service_name);
    return g_grpc->service_count - 1;
}

int grpc_server_register_method(int service_idx, const char *method_name,
                                int is_streaming,
                                grpc_unary_handler_fn unary_handler,
                                grpc_stream_handler_fn stream_handler,
                                void *ctx)
{
    grpc_service_t *svc;
    grpc_method_t *method;

    if (!g_grpc || !method_name) {
        return -EINVAL;
    }
    if (service_idx < 0 || service_idx >= g_grpc->service_count) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_grpc->lock);

    svc = &g_grpc->services[service_idx];
    if (svc->method_count >= GRPC_MAX_METHODS) {
        pthread_mutex_unlock(&g_grpc->lock);
        return -ENOMEM;
    }

    method = &svc->methods[svc->method_count];
    memset(method, 0, sizeof(grpc_method_t));
    strncpy(method->name, method_name, GRPC_METHOD_NAME_MAX - 1);
    method->is_streaming = is_streaming;
    method->unary_handler = unary_handler;
    method->stream_handler = stream_handler;
    method->ctx = ctx;
    method->active = 1;

    svc->method_count++;

    pthread_mutex_unlock(&g_grpc->lock);

    printf("[GRPC] Registered method: %s/%s (streaming=%d)\n",
           svc->name, method_name, is_streaming);
    return 0;
}

void grpc_server_get_stats(uint64_t *requests, uint64_t *streams,
                           uint64_t *bytes_sent, uint64_t *bytes_received)
{
    if (!g_grpc) {
        if (requests) *requests = 0;
        if (streams) *streams = 0;
        if (bytes_sent) *bytes_sent = 0;
        if (bytes_received) *bytes_received = 0;
        return;
    }

    pthread_mutex_lock(&g_grpc->lock);
    if (requests) *requests = g_grpc->requests_served;
    if (streams) *streams = g_grpc->streams_created;
    if (bytes_sent) *bytes_sent = g_grpc->bytes_sent;
    if (bytes_received) *bytes_received = g_grpc->bytes_received;
    pthread_mutex_unlock(&g_grpc->lock);
}
