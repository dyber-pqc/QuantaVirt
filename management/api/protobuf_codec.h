/* ===========================================================================
 * QuantaVirt Hypervisor - Protobuf Wire Format Codec
 * File: management/api/protobuf_codec.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Minimal protobuf wire-format encoder/decoder. Supports varint, fixed32,
 * fixed64, length-delimited (strings, bytes, embedded messages), and
 * provides a builder API for constructing response messages.
 */

#ifndef QUANTAVIRT_MANAGEMENT_API_PROTOBUF_CODEC_H
#define QUANTAVIRT_MANAGEMENT_API_PROTOBUF_CODEC_H

#include <stdint.h>
#include <stddef.h>

/* Wire types (protobuf encoding) */
#define PB_WIRE_VARINT          0
#define PB_WIRE_FIXED64         1
#define PB_WIRE_LENGTH_DELIM    2
#define PB_WIRE_FIXED32         5

/* Maximum nesting depth for embedded messages */
#define PB_MAX_DEPTH            8

/* Maximum fields in a decoded message */
#define PB_MAX_FIELDS           64

/* ===========================================================================
 * Decoder Types
 * ===========================================================================
 */

/* A decoded protobuf field */
typedef struct {
    uint32_t    field_number;
    uint32_t    wire_type;
    union {
        uint64_t        varint;
        uint32_t        fixed32;
        uint64_t        fixed64;
        struct {
            const uint8_t  *data;
            uint32_t        length;
        } bytes;
    } value;
} pb_field_t;

/* Decoded protobuf message */
typedef struct {
    pb_field_t  fields[PB_MAX_FIELDS];
    int         field_count;
} pb_message_t;

/* ===========================================================================
 * Encoder Types
 * ===========================================================================
 */

/* Protobuf message encoder/builder */
typedef struct {
    uint8_t    *buf;
    int         len;
    int         capacity;
    int         error;      /* Set to -ENOMEM on overflow */
} pb_encoder_t;

/* ===========================================================================
 * Decoder API
 * ===========================================================================
 */

/* Decode a protobuf message from raw bytes */
int pb_decode(const uint8_t *data, int data_len, pb_message_t *msg);

/* Find a field by number in a decoded message (returns NULL if not found) */
const pb_field_t *pb_find_field(const pb_message_t *msg, uint32_t field_number);

/* Get a varint field value (returns default_val if not found) */
uint64_t pb_get_uint64(const pb_message_t *msg, uint32_t field_number,
                       uint64_t default_val);

/* Get a sint32/sint64 field value (zigzag-decoded) */
int64_t pb_get_int64(const pb_message_t *msg, uint32_t field_number,
                     int64_t default_val);

/* Get a bool field value */
int pb_get_bool(const pb_message_t *msg, uint32_t field_number,
                int default_val);

/* Get a string field value (returns pointer into original data, NOT copied) */
const char *pb_get_string(const pb_message_t *msg, uint32_t field_number,
                          int *out_len);

/* Get a bytes field value */
const uint8_t *pb_get_bytes(const pb_message_t *msg, uint32_t field_number,
                            int *out_len);

/* Get a fixed32 field value */
uint32_t pb_get_fixed32(const pb_message_t *msg, uint32_t field_number,
                        uint32_t default_val);

/* Get a fixed64 field value */
uint64_t pb_get_fixed64(const pb_message_t *msg, uint32_t field_number,
                        uint64_t default_val);

/* Decode an embedded message field */
int pb_decode_submessage(const pb_message_t *msg, uint32_t field_number,
                         pb_message_t *submsg);

/* ===========================================================================
 * Encoder API
 * ===========================================================================
 */

/* Initialize an encoder with a pre-allocated buffer */
void pb_encoder_init(pb_encoder_t *enc, uint8_t *buf, int capacity);

/* Initialize an encoder that allocates its own buffer */
int pb_encoder_init_alloc(pb_encoder_t *enc, int initial_capacity);

/* Free an encoder (only needed for alloc-based encoders) */
void pb_encoder_free(pb_encoder_t *enc);

/* Encode a varint field */
void pb_encode_varint(pb_encoder_t *enc, uint32_t field_number,
                      uint64_t value);

/* Encode a bool field */
void pb_encode_bool(pb_encoder_t *enc, uint32_t field_number, int value);

/* Encode a sint32/sint64 field (zigzag-encoded) */
void pb_encode_sint64(pb_encoder_t *enc, uint32_t field_number,
                      int64_t value);

/* Encode a string field */
void pb_encode_string(pb_encoder_t *enc, uint32_t field_number,
                      const char *value);

/* Encode a bytes field */
void pb_encode_bytes(pb_encoder_t *enc, uint32_t field_number,
                     const uint8_t *data, int data_len);

/* Encode a fixed32 field */
void pb_encode_fixed32(pb_encoder_t *enc, uint32_t field_number,
                       uint32_t value);

/* Encode a fixed64 field */
void pb_encode_fixed64(pb_encoder_t *enc, uint32_t field_number,
                       uint64_t value);

/* Encode an embedded message (provide pre-encoded bytes) */
void pb_encode_submessage(pb_encoder_t *enc, uint32_t field_number,
                          const uint8_t *data, int data_len);

/* Get the encoded data pointer and length */
const uint8_t *pb_encoder_data(const pb_encoder_t *enc);
int pb_encoder_len(const pb_encoder_t *enc);

/* Check if encoding encountered an error */
int pb_encoder_error(const pb_encoder_t *enc);

#endif /* QUANTAVIRT_MANAGEMENT_API_PROTOBUF_CODEC_H */
