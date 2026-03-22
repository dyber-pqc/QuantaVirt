/* ===========================================================================
 * QuantaVirt Hypervisor - HTTP/2 Framing for gRPC
 * File: management/api/http2_framing.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Minimal HTTP/2 frame parser sufficient for gRPC unary RPCs.
 * Handles the connection preface, SETTINGS, HEADERS, DATA, PING,
 * WINDOW_UPDATE, GOAWAY, and RST_STREAM frame types.
 * HPACK decoding uses the static table only (no dynamic table or Huffman).
 */

#ifndef QUANTAVIRT_MANAGEMENT_API_HTTP2_FRAMING_H
#define QUANTAVIRT_MANAGEMENT_API_HTTP2_FRAMING_H

#include <stdint.h>

/* HTTP/2 connection preface (24 bytes) */
#define HTTP2_PREFACE       "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define HTTP2_PREFACE_LEN   24

/* Frame types (RFC 9113 Section 4) */
#define HTTP2_FRAME_DATA            0x00
#define HTTP2_FRAME_HEADERS         0x01
#define HTTP2_FRAME_PRIORITY        0x02
#define HTTP2_FRAME_RST_STREAM      0x03
#define HTTP2_FRAME_SETTINGS        0x04
#define HTTP2_FRAME_PUSH_PROMISE    0x05
#define HTTP2_FRAME_PING            0x06
#define HTTP2_FRAME_GOAWAY          0x07
#define HTTP2_FRAME_WINDOW_UPDATE   0x08
#define HTTP2_FRAME_CONTINUATION    0x09

/* Frame flags */
#define HTTP2_FLAG_END_STREAM       0x01
#define HTTP2_FLAG_ACK              0x01
#define HTTP2_FLAG_END_HEADERS      0x04
#define HTTP2_FLAG_PADDED           0x08

/* Frame header size */
#define HTTP2_FRAME_HEADER_SIZE     9

/* Limits */
#define HTTP2_MAX_FRAME_SIZE        (16 * 1024)     /* 16 KB default */
#define HTTP2_MAX_HEADER_LIST       (8 * 1024)      /* 8 KB header limit */
#define HTTP2_MAX_HEADERS           32
#define HTTP2_HEADER_NAME_MAX       128
#define HTTP2_HEADER_VALUE_MAX      512

/* SETTINGS parameters */
#define HTTP2_SETTINGS_MAX_CONCURRENT_STREAMS  0x03
#define HTTP2_SETTINGS_INITIAL_WINDOW_SIZE     0x04
#define HTTP2_SETTINGS_MAX_FRAME_SIZE          0x05

/* ===========================================================================
 * Types
 * ===========================================================================
 */

/* Parsed HTTP/2 frame header */
typedef struct {
    uint32_t    length;         /* Payload length (24 bits) */
    uint8_t     type;           /* Frame type */
    uint8_t     flags;          /* Flags */
    uint32_t    stream_id;      /* Stream identifier (31 bits) */
} http2_frame_header_t;

/* Decoded header name-value pair */
typedef struct {
    char    name[HTTP2_HEADER_NAME_MAX];
    char    value[HTTP2_HEADER_VALUE_MAX];
} http2_header_t;

/* Decoded HEADERS frame */
typedef struct {
    http2_header_t  headers[HTTP2_MAX_HEADERS];
    int             count;
    /* Extracted gRPC-relevant fields */
    char            path[256];          /* :path header */
    char            method[16];         /* :method header */
    char            content_type[64];   /* content-type header */
    char            te[16];             /* te header */
} http2_headers_t;

/* HTTP/2 connection state */
typedef struct {
    int         fd;
    int         preface_validated;
    uint32_t    next_stream_id;
    uint32_t    peer_window;
    uint32_t    local_window;
    uint32_t    peer_max_frame_size;
} http2_connection_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Initialize an HTTP/2 connection (after TCP accept) */
int http2_connection_init(http2_connection_t *conn, int client_fd);

/* Validate the client connection preface and exchange SETTINGS */
int http2_validate_preface(http2_connection_t *conn);

/* Read and parse a single HTTP/2 frame header from the connection */
int http2_read_frame_header(http2_connection_t *conn,
                            http2_frame_header_t *hdr);

/* Read the payload of a frame (call after http2_read_frame_header) */
int http2_read_frame_payload(http2_connection_t *conn,
                             const http2_frame_header_t *hdr,
                             uint8_t *buf, int buf_size);

/* Decode HPACK-encoded HEADERS payload (static table only) */
int http2_decode_headers(const uint8_t *payload, int payload_len,
                         http2_headers_t *headers);

/* Send a SETTINGS frame (server → client) */
int http2_send_settings(http2_connection_t *conn);

/* Send SETTINGS ACK */
int http2_send_settings_ack(http2_connection_t *conn);

/* Send a PING ACK */
int http2_send_ping_ack(http2_connection_t *conn, const uint8_t *opaque_data);

/* Send a WINDOW_UPDATE frame */
int http2_send_window_update(http2_connection_t *conn, uint32_t stream_id,
                             uint32_t increment);

/* Send HEADERS + DATA frames for a gRPC unary response */
int http2_send_grpc_response(http2_connection_t *conn, uint32_t stream_id,
                             int grpc_status, const char *grpc_message,
                             const uint8_t *response_data, int response_len);

/* Send a GOAWAY frame */
int http2_send_goaway(http2_connection_t *conn, uint32_t last_stream_id,
                      uint32_t error_code);

/* Extract service and method names from gRPC path (e.g., "/pkg.Svc/Method") */
int http2_parse_grpc_path(const char *path, char *service, int svc_len,
                          char *method, int method_len);

/* Cleanup */
void http2_connection_cleanup(http2_connection_t *conn);

#endif /* QUANTAVIRT_MANAGEMENT_API_HTTP2_FRAMING_H */
