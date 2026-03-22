/* ===========================================================================
 * QuantaVirt Hypervisor - HTTP/2 Framing for gRPC
 * File: management/api/http2_framing.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Minimal HTTP/2 implementation for gRPC unary RPCs. Provides frame parsing,
 * HPACK static-table header decoding, and response frame construction.
 */

#include "http2_framing.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>

/* ===========================================================================
 * HPACK Static Table (RFC 7541, Appendix A)
 * ===========================================================================
 */

typedef struct {
    const char *name;
    const char *value;
} hpack_static_entry_t;

static const hpack_static_entry_t hpack_static_table[] = {
    { "",                           ""              },  /* 0: unused */
    { ":authority",                 ""              },  /* 1 */
    { ":method",                    "GET"           },  /* 2 */
    { ":method",                    "POST"          },  /* 3 */
    { ":path",                      "/"             },  /* 4 */
    { ":path",                      "/index.html"   },  /* 5 */
    { ":scheme",                    "http"          },  /* 6 */
    { ":scheme",                    "https"         },  /* 7 */
    { ":status",                    "200"           },  /* 8 */
    { ":status",                    "204"           },  /* 9 */
    { ":status",                    "206"           },  /* 10 */
    { ":status",                    "304"           },  /* 11 */
    { ":status",                    "400"           },  /* 12 */
    { ":status",                    "404"           },  /* 13 */
    { ":status",                    "500"           },  /* 14 */
    { "accept-charset",             ""              },  /* 15 */
    { "accept-encoding",            "gzip, deflate" },  /* 16 */
    { "accept-language",            ""              },  /* 17 */
    { "accept-ranges",              ""              },  /* 18 */
    { "accept",                     ""              },  /* 19 */
    { "access-control-allow-origin","",             },  /* 20 */
    { "age",                        ""              },  /* 21 */
    { "allow",                      ""              },  /* 22 */
    { "authorization",              ""              },  /* 23 */
    { "cache-control",              ""              },  /* 24 */
    { "content-disposition",        ""              },  /* 25 */
    { "content-encoding",           ""              },  /* 26 */
    { "content-language",           ""              },  /* 27 */
    { "content-length",             ""              },  /* 28 */
    { "content-location",           ""              },  /* 29 */
    { "content-range",              ""              },  /* 30 */
    { "content-type",               ""              },  /* 31 */
    { "cookie",                     ""              },  /* 32 */
    { "date",                       ""              },  /* 33 */
    { "etag",                       ""              },  /* 34 */
    { "expect",                     ""              },  /* 35 */
    { "expires",                    ""              },  /* 36 */
    { "from",                       ""              },  /* 37 */
    { "host",                       ""              },  /* 38 */
    { "if-match",                   ""              },  /* 39 */
    { "if-modified-since",          ""              },  /* 40 */
    { "if-none-match",              ""              },  /* 41 */
    { "if-range",                   ""              },  /* 42 */
    { "if-unmodified-since",        ""              },  /* 43 */
    { "last-modified",              ""              },  /* 44 */
    { "link",                       ""              },  /* 45 */
    { "location",                   ""              },  /* 46 */
    { "max-forwards",               ""              },  /* 47 */
    { "proxy-authenticate",         ""              },  /* 48 */
    { "proxy-authorization",        ""              },  /* 49 */
    { "range",                      ""              },  /* 50 */
    { "referer",                    ""              },  /* 51 */
    { "refresh",                    ""              },  /* 52 */
    { "retry-after",                ""              },  /* 53 */
    { "server",                     ""              },  /* 54 */
    { "set-cookie",                 ""              },  /* 55 */
    { "strict-transport-security",  ""              },  /* 56 */
    { "transfer-encoding",          ""              },  /* 57 */
    { "user-agent",                 ""              },  /* 58 */
    { "vary",                       ""              },  /* 59 */
    { "via",                        ""              },  /* 60 */
    { "www-authenticate",           ""              },  /* 61 */
};

#define HPACK_STATIC_TABLE_SIZE  61

/* ===========================================================================
 * Internal Helpers — I/O
 * ===========================================================================
 */

/* Read exactly n bytes from fd, handling partial reads */
static int read_exact(int fd, uint8_t *buf, int n)
{
    int total = 0;

    while (total < n) {
        int r = (int)read(fd, buf + total, n - total);
        if (r <= 0) {
            return r == 0 ? -ECONNRESET : -errno;
        }
        total += r;
    }
    return total;
}

/* Write exactly n bytes to fd */
static int write_exact(int fd, const uint8_t *buf, int n)
{
    int total = 0;

    while (total < n) {
        int w = (int)write(fd, buf + total, n - total);
        if (w <= 0) {
            return w == 0 ? -ECONNRESET : -errno;
        }
        total += w;
    }
    return total;
}

/* ===========================================================================
 * Frame Serialization Helpers
 * ===========================================================================
 */

static void frame_header_encode(uint8_t *out, uint32_t length, uint8_t type,
                                uint8_t flags, uint32_t stream_id)
{
    out[0] = (uint8_t)((length >> 16) & 0xFF);
    out[1] = (uint8_t)((length >> 8) & 0xFF);
    out[2] = (uint8_t)(length & 0xFF);
    out[3] = type;
    out[4] = flags;
    out[5] = (uint8_t)((stream_id >> 24) & 0x7F);  /* MSB reserved */
    out[6] = (uint8_t)((stream_id >> 16) & 0xFF);
    out[7] = (uint8_t)((stream_id >> 8) & 0xFF);
    out[8] = (uint8_t)(stream_id & 0xFF);
}

/* ===========================================================================
 * HPACK Decoding (Static Table Only, No Huffman)
 * ===========================================================================
 */

/* Decode an HPACK integer with the given prefix bit count */
static int hpack_decode_integer(const uint8_t *buf, int buf_len,
                                int prefix_bits, uint32_t *value)
{
    int max_first = (1 << prefix_bits) - 1;
    int i = 0;

    if (buf_len < 1) {
        return -EINVAL;
    }

    *value = buf[0] & max_first;
    if ((int)*value < max_first) {
        return 1;
    }

    /* Multi-byte integer */
    i = 1;
    int m = 0;
    while (i < buf_len && i < 6) {
        *value += (uint32_t)(buf[i] & 0x7F) << m;
        if ((buf[i] & 0x80) == 0) {
            return i + 1;
        }
        m += 7;
        i++;
    }
    return -EINVAL;
}

/* Decode an HPACK literal string (no Huffman) */
static int hpack_decode_string(const uint8_t *buf, int buf_len,
                               char *out, int out_cap)
{
    uint32_t str_len;
    int huffman;
    int consumed;

    if (buf_len < 1) {
        return -EINVAL;
    }

    huffman = (buf[0] & 0x80) != 0;
    consumed = hpack_decode_integer(buf, buf_len, 7, &str_len);
    if (consumed < 0) {
        return consumed;
    }

    if ((int)str_len > buf_len - consumed) {
        return -EINVAL;
    }

    if (huffman) {
        /* Huffman-encoded: for simplicity, copy raw bytes and truncate.
         * A full implementation would use the HPACK Huffman table. */
        int copy_len = (int)str_len < out_cap - 1 ? (int)str_len : out_cap - 1;
        memcpy(out, buf + consumed, copy_len);
        out[copy_len] = '\0';
    } else {
        int copy_len = (int)str_len < out_cap - 1 ? (int)str_len : out_cap - 1;
        memcpy(out, buf + consumed, copy_len);
        out[copy_len] = '\0';
    }

    return consumed + (int)str_len;
}

/* Add a header to the decoded headers set */
static void headers_add(http2_headers_t *hdrs, const char *name,
                        const char *value)
{
    if (hdrs->count >= HTTP2_MAX_HEADERS) {
        return;
    }

    http2_header_t *h = &hdrs->headers[hdrs->count++];
    strncpy(h->name, name, HTTP2_HEADER_NAME_MAX - 1);
    h->name[HTTP2_HEADER_NAME_MAX - 1] = '\0';
    strncpy(h->value, value, HTTP2_HEADER_VALUE_MAX - 1);
    h->value[HTTP2_HEADER_VALUE_MAX - 1] = '\0';

    /* Extract well-known gRPC headers */
    if (strcmp(name, ":path") == 0) {
        strncpy(hdrs->path, value, sizeof(hdrs->path) - 1);
    } else if (strcmp(name, ":method") == 0) {
        strncpy(hdrs->method, value, sizeof(hdrs->method) - 1);
    } else if (strcmp(name, "content-type") == 0) {
        strncpy(hdrs->content_type, value, sizeof(hdrs->content_type) - 1);
    } else if (strcmp(name, "te") == 0) {
        strncpy(hdrs->te, value, sizeof(hdrs->te) - 1);
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int http2_connection_init(http2_connection_t *conn, int client_fd)
{
    if (!conn) {
        return -EINVAL;
    }

    memset(conn, 0, sizeof(http2_connection_t));
    conn->fd = client_fd;
    conn->next_stream_id = 2;           /* Server-initiated streams are even */
    conn->peer_window = 65535;          /* Default initial window */
    conn->local_window = 65535;
    conn->peer_max_frame_size = HTTP2_MAX_FRAME_SIZE;
    return 0;
}

int http2_validate_preface(http2_connection_t *conn)
{
    uint8_t buf[HTTP2_PREFACE_LEN];
    int ret;

    ret = read_exact(conn->fd, buf, HTTP2_PREFACE_LEN);
    if (ret < 0) {
        return ret;
    }

    if (memcmp(buf, HTTP2_PREFACE, HTTP2_PREFACE_LEN) != 0) {
        printf("[HTTP2] Invalid connection preface\n");
        return -EPROTO;
    }

    conn->preface_validated = 1;

    /* Send our SETTINGS frame */
    ret = http2_send_settings(conn);
    if (ret < 0) {
        return ret;
    }

    return 0;
}

int http2_read_frame_header(http2_connection_t *conn,
                            http2_frame_header_t *hdr)
{
    uint8_t buf[HTTP2_FRAME_HEADER_SIZE];
    int ret;

    ret = read_exact(conn->fd, buf, HTTP2_FRAME_HEADER_SIZE);
    if (ret < 0) {
        return ret;
    }

    hdr->length = ((uint32_t)buf[0] << 16) |
                  ((uint32_t)buf[1] << 8) |
                  ((uint32_t)buf[2]);
    hdr->type = buf[3];
    hdr->flags = buf[4];
    hdr->stream_id = ((uint32_t)(buf[5] & 0x7F) << 24) |
                     ((uint32_t)buf[6] << 16) |
                     ((uint32_t)buf[7] << 8) |
                     ((uint32_t)buf[8]);

    if (hdr->length > conn->peer_max_frame_size) {
        printf("[HTTP2] Frame too large: %u > %u\n",
               hdr->length, conn->peer_max_frame_size);
        return -E2BIG;
    }

    return 0;
}

int http2_read_frame_payload(http2_connection_t *conn,
                             const http2_frame_header_t *hdr,
                             uint8_t *buf, int buf_size)
{
    if ((int)hdr->length > buf_size) {
        return -ENOMEM;
    }
    if (hdr->length == 0) {
        return 0;
    }

    return read_exact(conn->fd, buf, (int)hdr->length);
}

int http2_decode_headers(const uint8_t *payload, int payload_len,
                         http2_headers_t *headers)
{
    int pos = 0;

    memset(headers, 0, sizeof(http2_headers_t));

    while (pos < payload_len) {
        uint8_t first = payload[pos];

        if (first & 0x80) {
            /* Indexed Header Field (Section 6.1) */
            uint32_t index;
            int consumed = hpack_decode_integer(payload + pos, payload_len - pos,
                                                7, &index);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;

            if (index > 0 && index <= HPACK_STATIC_TABLE_SIZE) {
                headers_add(headers, hpack_static_table[index].name,
                           hpack_static_table[index].value);
            }
        } else if ((first & 0xC0) == 0x40) {
            /* Literal Header Field with Incremental Indexing (Section 6.2.1) */
            uint32_t index;
            int consumed = hpack_decode_integer(payload + pos, payload_len - pos,
                                                6, &index);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;

            char name[HTTP2_HEADER_NAME_MAX] = {0};
            char value[HTTP2_HEADER_VALUE_MAX] = {0};

            if (index > 0 && index <= HPACK_STATIC_TABLE_SIZE) {
                strncpy(name, hpack_static_table[index].name,
                       HTTP2_HEADER_NAME_MAX - 1);
            } else if (index == 0) {
                /* New name */
                consumed = hpack_decode_string(payload + pos, payload_len - pos,
                                              name, HTTP2_HEADER_NAME_MAX);
                if (consumed < 0) {
                    return consumed;
                }
                pos += consumed;
            }

            consumed = hpack_decode_string(payload + pos, payload_len - pos,
                                          value, HTTP2_HEADER_VALUE_MAX);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;

            headers_add(headers, name, value);
        } else if ((first & 0xF0) == 0x00 || (first & 0xF0) == 0x10) {
            /* Literal Header Field without Indexing / Never Indexed */
            uint32_t index;
            int consumed = hpack_decode_integer(payload + pos, payload_len - pos,
                                                4, &index);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;

            char name[HTTP2_HEADER_NAME_MAX] = {0};
            char value[HTTP2_HEADER_VALUE_MAX] = {0};

            if (index > 0 && index <= HPACK_STATIC_TABLE_SIZE) {
                strncpy(name, hpack_static_table[index].name,
                       HTTP2_HEADER_NAME_MAX - 1);
            } else if (index == 0) {
                consumed = hpack_decode_string(payload + pos, payload_len - pos,
                                              name, HTTP2_HEADER_NAME_MAX);
                if (consumed < 0) {
                    return consumed;
                }
                pos += consumed;
            }

            consumed = hpack_decode_string(payload + pos, payload_len - pos,
                                          value, HTTP2_HEADER_VALUE_MAX);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;

            headers_add(headers, name, value);
        } else if ((first & 0xE0) == 0x20) {
            /* Dynamic Table Size Update — skip */
            uint32_t max_size;
            int consumed = hpack_decode_integer(payload + pos, payload_len - pos,
                                                5, &max_size);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;
        } else {
            /* Unknown representation — skip byte */
            pos++;
        }
    }

    return headers->count;
}

int http2_send_settings(http2_connection_t *conn)
{
    /* SETTINGS frame: 3 parameters × 6 bytes each = 18 bytes payload */
    uint8_t frame[HTTP2_FRAME_HEADER_SIZE + 18];

    frame_header_encode(frame, 18, HTTP2_FRAME_SETTINGS, 0, 0);

    /* MAX_CONCURRENT_STREAMS = 128 */
    frame[9]  = 0x00; frame[10] = HTTP2_SETTINGS_MAX_CONCURRENT_STREAMS;
    frame[11] = 0x00; frame[12] = 0x00; frame[13] = 0x00; frame[14] = 0x80;

    /* INITIAL_WINDOW_SIZE = 1 MB */
    frame[15] = 0x00; frame[16] = HTTP2_SETTINGS_INITIAL_WINDOW_SIZE;
    frame[17] = 0x00; frame[18] = 0x10; frame[19] = 0x00; frame[20] = 0x00;

    /* MAX_FRAME_SIZE = 16384 (default) */
    frame[21] = 0x00; frame[22] = HTTP2_SETTINGS_MAX_FRAME_SIZE;
    frame[23] = 0x00; frame[24] = 0x00; frame[25] = 0x40; frame[26] = 0x00;

    return write_exact(conn->fd, frame, sizeof(frame));
}

int http2_send_settings_ack(http2_connection_t *conn)
{
    uint8_t frame[HTTP2_FRAME_HEADER_SIZE];

    frame_header_encode(frame, 0, HTTP2_FRAME_SETTINGS, HTTP2_FLAG_ACK, 0);
    return write_exact(conn->fd, frame, HTTP2_FRAME_HEADER_SIZE);
}

int http2_send_ping_ack(http2_connection_t *conn, const uint8_t *opaque_data)
{
    uint8_t frame[HTTP2_FRAME_HEADER_SIZE + 8];

    frame_header_encode(frame, 8, HTTP2_FRAME_PING, HTTP2_FLAG_ACK, 0);
    memcpy(frame + HTTP2_FRAME_HEADER_SIZE, opaque_data, 8);
    return write_exact(conn->fd, frame, sizeof(frame));
}

int http2_send_window_update(http2_connection_t *conn, uint32_t stream_id,
                             uint32_t increment)
{
    uint8_t frame[HTTP2_FRAME_HEADER_SIZE + 4];

    frame_header_encode(frame, 4, HTTP2_FRAME_WINDOW_UPDATE, 0, stream_id);
    frame[9]  = (uint8_t)((increment >> 24) & 0x7F);
    frame[10] = (uint8_t)((increment >> 16) & 0xFF);
    frame[11] = (uint8_t)((increment >> 8) & 0xFF);
    frame[12] = (uint8_t)(increment & 0xFF);
    return write_exact(conn->fd, frame, sizeof(frame));
}

int http2_send_grpc_response(http2_connection_t *conn, uint32_t stream_id,
                             int grpc_status, const char *grpc_message,
                             const uint8_t *response_data, int response_len)
{
    uint8_t buf[4096];
    int pos;
    int ret;

    /*
     * gRPC response consists of:
     * 1. HEADERS frame with :status 200 and content-type
     * 2. DATA frame with length-prefixed protobuf message
     * 3. HEADERS (trailers) frame with grpc-status and grpc-message
     */

    /* --- Response HEADERS (using raw HPACK encoding) --- */
    pos = 0;
    /* :status 200 (indexed, static table entry 8) */
    buf[pos++] = 0x88;
    /* content-type: application/grpc (literal, indexed name) */
    buf[pos++] = 0x40 | 31;  /* content-type is index 31 */
    /* Value: "application/grpc" */
    const char *ct = "application/grpc";
    int ct_len = (int)strlen(ct);
    buf[pos++] = (uint8_t)ct_len;
    memcpy(buf + pos, ct, ct_len);
    pos += ct_len;

    {
        uint8_t headers_frame[HTTP2_FRAME_HEADER_SIZE + sizeof(buf)];
        frame_header_encode(headers_frame, pos, HTTP2_FRAME_HEADERS,
                           HTTP2_FLAG_END_HEADERS, stream_id);
        memcpy(headers_frame + HTTP2_FRAME_HEADER_SIZE, buf, pos);
        ret = write_exact(conn->fd, headers_frame,
                         HTTP2_FRAME_HEADER_SIZE + pos);
        if (ret < 0) {
            return ret;
        }
    }

    /* --- DATA frame (gRPC length-prefixed message) --- */
    if (response_data && response_len > 0) {
        int grpc_msg_len = 5 + response_len;  /* compressed flag + 4-byte len + data */
        uint8_t *data_frame = malloc(HTTP2_FRAME_HEADER_SIZE + grpc_msg_len);
        if (!data_frame) {
            return -ENOMEM;
        }

        frame_header_encode(data_frame, grpc_msg_len, HTTP2_FRAME_DATA,
                           0, stream_id);
        /* gRPC length-prefixed message */
        data_frame[HTTP2_FRAME_HEADER_SIZE] = 0;    /* Not compressed */
        data_frame[HTTP2_FRAME_HEADER_SIZE + 1] = (uint8_t)((response_len >> 24) & 0xFF);
        data_frame[HTTP2_FRAME_HEADER_SIZE + 2] = (uint8_t)((response_len >> 16) & 0xFF);
        data_frame[HTTP2_FRAME_HEADER_SIZE + 3] = (uint8_t)((response_len >> 8) & 0xFF);
        data_frame[HTTP2_FRAME_HEADER_SIZE + 4] = (uint8_t)(response_len & 0xFF);
        memcpy(data_frame + HTTP2_FRAME_HEADER_SIZE + 5, response_data,
               response_len);

        ret = write_exact(conn->fd, data_frame,
                         HTTP2_FRAME_HEADER_SIZE + grpc_msg_len);
        free(data_frame);
        if (ret < 0) {
            return ret;
        }
    }

    /* --- Trailers HEADERS frame (grpc-status + grpc-message) --- */
    pos = 0;
    /* grpc-status (literal, new name) */
    buf[pos++] = 0x00;  /* Literal, not indexed, new name */
    const char *gs_name = "grpc-status";
    int gs_name_len = (int)strlen(gs_name);
    buf[pos++] = (uint8_t)gs_name_len;
    memcpy(buf + pos, gs_name, gs_name_len);
    pos += gs_name_len;
    /* Value: status code as string */
    char status_str[8];
    int status_str_len = snprintf(status_str, sizeof(status_str), "%d",
                                  grpc_status);
    buf[pos++] = (uint8_t)status_str_len;
    memcpy(buf + pos, status_str, status_str_len);
    pos += status_str_len;

    /* grpc-message (if provided) */
    if (grpc_message && grpc_message[0] != '\0') {
        buf[pos++] = 0x00;
        const char *gm_name = "grpc-message";
        int gm_name_len = (int)strlen(gm_name);
        buf[pos++] = (uint8_t)gm_name_len;
        memcpy(buf + pos, gm_name, gm_name_len);
        pos += gm_name_len;
        int gm_val_len = (int)strlen(grpc_message);
        if (gm_val_len > 200) gm_val_len = 200;
        buf[pos++] = (uint8_t)gm_val_len;
        memcpy(buf + pos, grpc_message, gm_val_len);
        pos += gm_val_len;
    }

    {
        uint8_t trailers_frame[HTTP2_FRAME_HEADER_SIZE + sizeof(buf)];
        frame_header_encode(trailers_frame, pos, HTTP2_FRAME_HEADERS,
                           HTTP2_FLAG_END_HEADERS | HTTP2_FLAG_END_STREAM,
                           stream_id);
        memcpy(trailers_frame + HTTP2_FRAME_HEADER_SIZE, buf, pos);
        ret = write_exact(conn->fd, trailers_frame,
                         HTTP2_FRAME_HEADER_SIZE + pos);
        if (ret < 0) {
            return ret;
        }
    }

    return 0;
}

int http2_send_goaway(http2_connection_t *conn, uint32_t last_stream_id,
                      uint32_t error_code)
{
    uint8_t frame[HTTP2_FRAME_HEADER_SIZE + 8];

    frame_header_encode(frame, 8, HTTP2_FRAME_GOAWAY, 0, 0);
    frame[9]  = (uint8_t)((last_stream_id >> 24) & 0x7F);
    frame[10] = (uint8_t)((last_stream_id >> 16) & 0xFF);
    frame[11] = (uint8_t)((last_stream_id >> 8) & 0xFF);
    frame[12] = (uint8_t)(last_stream_id & 0xFF);
    frame[13] = (uint8_t)((error_code >> 24) & 0xFF);
    frame[14] = (uint8_t)((error_code >> 16) & 0xFF);
    frame[15] = (uint8_t)((error_code >> 8) & 0xFF);
    frame[16] = (uint8_t)(error_code & 0xFF);
    return write_exact(conn->fd, frame, sizeof(frame));
}

int http2_parse_grpc_path(const char *path, char *service, int svc_len,
                          char *method, int method_len)
{
    const char *p;
    const char *slash;
    int len;

    if (!path || path[0] != '/') {
        return -EINVAL;
    }

    /* gRPC path format: /package.ServiceName/MethodName */
    p = path + 1;  /* Skip leading '/' */
    slash = strchr(p, '/');
    if (!slash) {
        return -EINVAL;
    }

    len = (int)(slash - p);
    if (len >= svc_len) {
        len = svc_len - 1;
    }
    memcpy(service, p, len);
    service[len] = '\0';

    p = slash + 1;
    len = (int)strlen(p);
    if (len >= method_len) {
        len = method_len - 1;
    }
    memcpy(method, p, len);
    method[len] = '\0';

    return 0;
}

void http2_connection_cleanup(http2_connection_t *conn)
{
    if (conn) {
        memset(conn, 0, sizeof(http2_connection_t));
        conn->fd = -1;
    }
}
