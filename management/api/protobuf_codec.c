/* ===========================================================================
 * QuantaVirt Hypervisor - Protobuf Wire Format Codec
 * File: management/api/protobuf_codec.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Minimal protobuf wire-format encoder/decoder. No code generation or .proto
 * files required — works directly with field numbers and wire types.
 */

#include "protobuf_codec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* ===========================================================================
 * Varint Helpers
 * ===========================================================================
 */

static int decode_varint(const uint8_t *buf, int buf_len, uint64_t *value)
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

static int encode_varint(uint8_t *buf, int buf_cap, uint64_t value)
{
    int i = 0;

    do {
        if (i >= buf_cap) {
            return -ENOMEM;
        }
        buf[i] = (uint8_t)(value & 0x7F);
        value >>= 7;
        if (value > 0) {
            buf[i] |= 0x80;
        }
        i++;
    } while (value > 0);

    return i;
}

/* Zigzag encoding for signed integers */
static uint64_t zigzag_encode(int64_t n)
{
    return ((uint64_t)n << 1) ^ (uint64_t)(n >> 63);
}

static int64_t zigzag_decode(uint64_t n)
{
    return (int64_t)((n >> 1) ^ -(n & 1));
}

/* ===========================================================================
 * Decoder
 * ===========================================================================
 */

int pb_decode(const uint8_t *data, int data_len, pb_message_t *msg)
{
    int pos = 0;

    memset(msg, 0, sizeof(pb_message_t));

    while (pos < data_len) {
        uint64_t tag;
        int consumed;
        uint32_t field_number;
        uint32_t wire_type;
        pb_field_t *field;

        consumed = decode_varint(data + pos, data_len - pos, &tag);
        if (consumed < 0) {
            return consumed;
        }
        pos += consumed;

        field_number = (uint32_t)(tag >> 3);
        wire_type = (uint32_t)(tag & 0x07);

        if (msg->field_count >= PB_MAX_FIELDS) {
            /* Skip remaining fields */
            break;
        }

        field = &msg->fields[msg->field_count];
        field->field_number = field_number;
        field->wire_type = wire_type;

        switch (wire_type) {
        case PB_WIRE_VARINT: {
            consumed = decode_varint(data + pos, data_len - pos,
                                    &field->value.varint);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;
            break;
        }

        case PB_WIRE_FIXED64: {
            if (pos + 8 > data_len) {
                return -EINVAL;
            }
            memcpy(&field->value.fixed64, data + pos, 8);
            pos += 8;
            break;
        }

        case PB_WIRE_LENGTH_DELIM: {
            uint64_t length;
            consumed = decode_varint(data + pos, data_len - pos, &length);
            if (consumed < 0) {
                return consumed;
            }
            pos += consumed;

            if (pos + (int)length > data_len) {
                return -EINVAL;
            }
            field->value.bytes.data = data + pos;
            field->value.bytes.length = (uint32_t)length;
            pos += (int)length;
            break;
        }

        case PB_WIRE_FIXED32: {
            if (pos + 4 > data_len) {
                return -EINVAL;
            }
            memcpy(&field->value.fixed32, data + pos, 4);
            pos += 4;
            break;
        }

        default:
            /* Unknown wire type — cannot determine field length */
            return -EINVAL;
        }

        msg->field_count++;
    }

    return msg->field_count;
}

const pb_field_t *pb_find_field(const pb_message_t *msg, uint32_t field_number)
{
    int i;

    for (i = 0; i < msg->field_count; i++) {
        if (msg->fields[i].field_number == field_number) {
            return &msg->fields[i];
        }
    }
    return NULL;
}

uint64_t pb_get_uint64(const pb_message_t *msg, uint32_t field_number,
                       uint64_t default_val)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_VARINT) {
        return default_val;
    }
    return f->value.varint;
}

int64_t pb_get_int64(const pb_message_t *msg, uint32_t field_number,
                     int64_t default_val)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_VARINT) {
        return default_val;
    }
    return zigzag_decode(f->value.varint);
}

int pb_get_bool(const pb_message_t *msg, uint32_t field_number,
                int default_val)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_VARINT) {
        return default_val;
    }
    return f->value.varint != 0;
}

const char *pb_get_string(const pb_message_t *msg, uint32_t field_number,
                          int *out_len)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_LENGTH_DELIM) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    if (out_len) *out_len = (int)f->value.bytes.length;
    return (const char *)f->value.bytes.data;
}

const uint8_t *pb_get_bytes(const pb_message_t *msg, uint32_t field_number,
                            int *out_len)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_LENGTH_DELIM) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    if (out_len) *out_len = (int)f->value.bytes.length;
    return f->value.bytes.data;
}

uint32_t pb_get_fixed32(const pb_message_t *msg, uint32_t field_number,
                        uint32_t default_val)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_FIXED32) {
        return default_val;
    }
    return f->value.fixed32;
}

uint64_t pb_get_fixed64(const pb_message_t *msg, uint32_t field_number,
                        uint64_t default_val)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_FIXED64) {
        return default_val;
    }
    return f->value.fixed64;
}

int pb_decode_submessage(const pb_message_t *msg, uint32_t field_number,
                         pb_message_t *submsg)
{
    const pb_field_t *f = pb_find_field(msg, field_number);
    if (!f || f->wire_type != PB_WIRE_LENGTH_DELIM) {
        return -ENOENT;
    }
    return pb_decode(f->value.bytes.data, (int)f->value.bytes.length, submsg);
}

/* ===========================================================================
 * Encoder
 * ===========================================================================
 */

static void encoder_ensure_capacity(pb_encoder_t *enc, int needed)
{
    if (enc->error) {
        return;
    }

    if (enc->len + needed <= enc->capacity) {
        return;
    }

    /* Only works for alloc-based encoders */
    int new_cap = enc->capacity * 2;
    while (new_cap < enc->len + needed) {
        new_cap *= 2;
    }

    uint8_t *new_buf = realloc(enc->buf, new_cap);
    if (!new_buf) {
        enc->error = -ENOMEM;
        return;
    }
    enc->buf = new_buf;
    enc->capacity = new_cap;
}

static void encoder_write_tag(pb_encoder_t *enc, uint32_t field_number,
                              uint32_t wire_type)
{
    uint64_t tag = ((uint64_t)field_number << 3) | wire_type;
    uint8_t tmp[10];
    int n;

    n = encode_varint(tmp, sizeof(tmp), tag);
    if (n < 0) {
        enc->error = n;
        return;
    }

    encoder_ensure_capacity(enc, n);
    if (enc->error) return;
    memcpy(enc->buf + enc->len, tmp, n);
    enc->len += n;
}

static void encoder_write_varint_raw(pb_encoder_t *enc, uint64_t value)
{
    uint8_t tmp[10];
    int n;

    n = encode_varint(tmp, sizeof(tmp), value);
    if (n < 0) {
        enc->error = n;
        return;
    }

    encoder_ensure_capacity(enc, n);
    if (enc->error) return;
    memcpy(enc->buf + enc->len, tmp, n);
    enc->len += n;
}

static void encoder_write_raw(pb_encoder_t *enc, const uint8_t *data, int len)
{
    encoder_ensure_capacity(enc, len);
    if (enc->error) return;
    memcpy(enc->buf + enc->len, data, len);
    enc->len += len;
}

void pb_encoder_init(pb_encoder_t *enc, uint8_t *buf, int capacity)
{
    enc->buf = buf;
    enc->len = 0;
    enc->capacity = capacity;
    enc->error = 0;
}

int pb_encoder_init_alloc(pb_encoder_t *enc, int initial_capacity)
{
    enc->buf = calloc(1, initial_capacity);
    if (!enc->buf) {
        return -ENOMEM;
    }
    enc->len = 0;
    enc->capacity = initial_capacity;
    enc->error = 0;
    return 0;
}

void pb_encoder_free(pb_encoder_t *enc)
{
    free(enc->buf);
    memset(enc, 0, sizeof(pb_encoder_t));
}

void pb_encode_varint(pb_encoder_t *enc, uint32_t field_number,
                      uint64_t value)
{
    encoder_write_tag(enc, field_number, PB_WIRE_VARINT);
    encoder_write_varint_raw(enc, value);
}

void pb_encode_bool(pb_encoder_t *enc, uint32_t field_number, int value)
{
    pb_encode_varint(enc, field_number, value ? 1 : 0);
}

void pb_encode_sint64(pb_encoder_t *enc, uint32_t field_number, int64_t value)
{
    pb_encode_varint(enc, field_number, zigzag_encode(value));
}

void pb_encode_string(pb_encoder_t *enc, uint32_t field_number,
                      const char *value)
{
    int len = value ? (int)strlen(value) : 0;
    encoder_write_tag(enc, field_number, PB_WIRE_LENGTH_DELIM);
    encoder_write_varint_raw(enc, (uint64_t)len);
    if (len > 0) {
        encoder_write_raw(enc, (const uint8_t *)value, len);
    }
}

void pb_encode_bytes(pb_encoder_t *enc, uint32_t field_number,
                     const uint8_t *data, int data_len)
{
    encoder_write_tag(enc, field_number, PB_WIRE_LENGTH_DELIM);
    encoder_write_varint_raw(enc, (uint64_t)data_len);
    if (data_len > 0) {
        encoder_write_raw(enc, data, data_len);
    }
}

void pb_encode_fixed32(pb_encoder_t *enc, uint32_t field_number,
                       uint32_t value)
{
    encoder_write_tag(enc, field_number, PB_WIRE_FIXED32);
    encoder_ensure_capacity(enc, 4);
    if (enc->error) return;
    memcpy(enc->buf + enc->len, &value, 4);
    enc->len += 4;
}

void pb_encode_fixed64(pb_encoder_t *enc, uint32_t field_number,
                       uint64_t value)
{
    encoder_write_tag(enc, field_number, PB_WIRE_FIXED64);
    encoder_ensure_capacity(enc, 8);
    if (enc->error) return;
    memcpy(enc->buf + enc->len, &value, 8);
    enc->len += 8;
}

void pb_encode_submessage(pb_encoder_t *enc, uint32_t field_number,
                          const uint8_t *data, int data_len)
{
    pb_encode_bytes(enc, field_number, data, data_len);
}

const uint8_t *pb_encoder_data(const pb_encoder_t *enc)
{
    return enc->buf;
}

int pb_encoder_len(const pb_encoder_t *enc)
{
    return enc->len;
}

int pb_encoder_error(const pb_encoder_t *enc)
{
    return enc->error;
}
