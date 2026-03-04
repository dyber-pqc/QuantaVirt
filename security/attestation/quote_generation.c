/* ===========================================================================
 * QuantaVirt Hypervisor - Attestation Quote Generation
 * File: security/attestation/quote_generation.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Packages attestation quotes combining platform identity, PCR values,
 * and measurement digests. Signs with ML-DSA and serializes to wire format.
 *
 * Reference: TCG TPM 2.0 Attestation Structures
 * Reference: FIPS 204 - ML-DSA
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mldsa.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define QUOTE_MAGIC             0x51555445  /* "QUTE" */
#define QUOTE_VERSION           2
#define QUOTE_MAX_PCRS          24
#define QUOTE_DIGEST_SIZE       SHA3_256_DIGEST_SIZE
#define QUOTE_NONCE_SIZE        32
#define QUOTE_MAX_EXTRA_DATA    512
#define QUOTE_MAX_CERT_CHAIN    4096
#define QUOTE_MAX_SIZE          16384

/* Wire format field IDs (TLV encoding) */
#define QUOTE_FIELD_HEADER      0x0001
#define QUOTE_FIELD_IDENTITY    0x0002
#define QUOTE_FIELD_PCRS        0x0003
#define QUOTE_FIELD_DIGEST      0x0004
#define QUOTE_FIELD_EXTRA       0x0005
#define QUOTE_FIELD_SIGNATURE   0x0006
#define QUOTE_FIELD_CERT_CHAIN  0x0007

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Platform identity for quote
 */
typedef struct {
    uint8_t     platform_id[QUOTE_DIGEST_SIZE];
    uint8_t     firmware_hash[QUOTE_DIGEST_SIZE];
    uint32_t    security_version;
    uint32_t    platform_flags;
} quote_platform_id_t;

/**
 * PCR selection and values
 */
typedef struct {
    uint32_t    pcr_select;
    uint32_t    pcr_count;
    uint8_t     pcr_values[QUOTE_MAX_PCRS][QUOTE_DIGEST_SIZE];
    uint8_t     composite_digest[QUOTE_DIGEST_SIZE];
} quote_pcr_data_t;

/**
 * Quote header (fixed fields)
 */
typedef struct {
    uint32_t    magic;
    uint32_t    version;
    uint32_t    total_size;
    uint32_t    sig_algorithm;
    uint64_t    timestamp;
    uint8_t     nonce[QUOTE_NONCE_SIZE];
} quote_header_t;

/**
 * Quote structure (in-memory before serialization)
 */
typedef struct {
    quote_header_t      header;
    quote_platform_id_t identity;
    quote_pcr_data_t    pcr_data;
    uint8_t             measurement_digest[QUOTE_DIGEST_SIZE];
    uint8_t             *extra_data;
    size_t              extra_data_len;
    uint8_t             signature[MLDSA_MAX_SIGNATUREBYTES];
    size_t              signature_len;
    bool                signed_flag;
} quote_t;

/**
 * TLV (Type-Length-Value) wire format entry
 */
typedef struct {
    uint16_t    type;
    uint32_t    length;
} quote_tlv_header_t;

/**
 * Quote generation context
 */
typedef struct {
    bool        initialized;
    uint64_t    quotes_created;
    uint64_t    quotes_signed;
    uint64_t    quotes_verified;
    uint64_t    quotes_serialized;
} quote_gen_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static quote_gen_ctx_t *g_quote_gen_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

/**
 * Get current timestamp
 */
static uint64_t quote_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Write a 16-bit value to buffer in big-endian
 */
static void quote_write_u16(uint8_t *buf, uint16_t val)
{
    buf[0] = (uint8_t)(val >> 8);
    buf[1] = (uint8_t)(val & 0xFF);
}

/**
 * Write a 32-bit value to buffer in big-endian
 */
static void quote_write_u32(uint8_t *buf, uint32_t val)
{
    buf[0] = (uint8_t)(val >> 24);
    buf[1] = (uint8_t)((val >> 16) & 0xFF);
    buf[2] = (uint8_t)((val >> 8) & 0xFF);
    buf[3] = (uint8_t)(val & 0xFF);
}

/**
 * Read a 16-bit value from buffer in big-endian
 */
static uint16_t quote_read_u16(const uint8_t *buf)
{
    return ((uint16_t)buf[0] << 8) | (uint16_t)buf[1];
}

/**
 * Read a 32-bit value from buffer in big-endian
 */
static uint32_t quote_read_u32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
}

/**
 * Read a 64-bit value from buffer in big-endian
 */
static uint64_t quote_read_u64(const uint8_t *buf)
{
    return ((uint64_t)quote_read_u32(buf) << 32) |
           (uint64_t)quote_read_u32(buf + 4);
}

/**
 * Write a 64-bit value to buffer in big-endian
 */
static void quote_write_u64(uint8_t *buf, uint64_t val)
{
    quote_write_u32(buf, (uint32_t)(val >> 32));
    quote_write_u32(buf + 4, (uint32_t)(val & 0xFFFFFFFF));
}

/**
 * Compute hash of the quote body for signing
 */
static int quote_compute_body_hash(const quote_t *quote,
                                    uint8_t hash[QUOTE_DIGEST_SIZE])
{
    sha3_ctx_t ctx;

    if (!quote || !hash)
        return -EINVAL;

    sha3_256_init(&ctx);

    /* Hash header fields */
    sha3_update(&ctx, (const uint8_t *)&quote->header.magic, 4);
    sha3_update(&ctx, (const uint8_t *)&quote->header.version, 4);
    sha3_update(&ctx, (const uint8_t *)&quote->header.sig_algorithm, 4);
    sha3_update(&ctx, (const uint8_t *)&quote->header.timestamp, 8);
    sha3_update(&ctx, quote->header.nonce, QUOTE_NONCE_SIZE);

    /* Hash identity */
    sha3_update(&ctx, (const uint8_t *)&quote->identity,
                sizeof(quote_platform_id_t));

    /* Hash PCR composite digest */
    sha3_update(&ctx, quote->pcr_data.composite_digest, QUOTE_DIGEST_SIZE);

    /* Hash measurement digest */
    sha3_update(&ctx, quote->measurement_digest, QUOTE_DIGEST_SIZE);

    /* Hash extra data if present */
    if (quote->extra_data && quote->extra_data_len > 0)
        sha3_update(&ctx, quote->extra_data, quote->extra_data_len);

    sha3_final(&ctx, hash);
    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize quote generation subsystem
 *
 * @return 0 on success, negative on error
 */
int quote_gen_init(void)
{
    if (g_quote_gen_ctx) {
        pr_warn("quote_gen: already initialized\n");
        return -EALREADY;
    }

    g_quote_gen_ctx = kzalloc(sizeof(quote_gen_ctx_t), 0);
    if (!g_quote_gen_ctx) {
        pr_err("quote_gen: failed to allocate context\n");
        return -ENOMEM;
    }

    g_quote_gen_ctx->initialized = true;
    pr_info("quote_gen: initialized successfully\n");
    return 0;
}

/**
 * Shutdown quote generation subsystem
 */
void quote_gen_shutdown(void)
{
    if (!g_quote_gen_ctx)
        return;

    kfree(g_quote_gen_ctx);
    g_quote_gen_ctx = NULL;
    pr_info("quote_gen: shutdown complete\n");
}

/* ===========================================================================
 * Quote Creation
 * ===========================================================================
 */

/**
 * Create an attestation quote
 *
 * @param identity      Platform identity
 * @param pcr_data      PCR selection and values
 * @param nonce         Challenge nonce
 * @param extra_data    Optional extra data
 * @param extra_len     Extra data length
 * @param quote         Output: populated quote structure
 * @return              0 on success, negative on error
 */
int quote_create(const quote_platform_id_t *identity,
                  const quote_pcr_data_t *pcr_data,
                  const uint8_t nonce[QUOTE_NONCE_SIZE],
                  const uint8_t *extra_data, size_t extra_len,
                  quote_t *quote)
{
    sha3_ctx_t ctx;
    uint32_t i;

    if (!identity || !pcr_data || !nonce || !quote)
        return -EINVAL;

    if (extra_len > QUOTE_MAX_EXTRA_DATA)
        return -EINVAL;

    crypto_secure_zero(quote, sizeof(quote_t));

    /* Fill header */
    quote->header.magic = QUOTE_MAGIC;
    quote->header.version = QUOTE_VERSION;
    quote->header.timestamp = quote_get_timestamp();
    memcpy(quote->header.nonce, nonce, QUOTE_NONCE_SIZE);

    /* Copy identity */
    memcpy(&quote->identity, identity, sizeof(quote_platform_id_t));

    /* Copy PCR data */
    memcpy(&quote->pcr_data, pcr_data, sizeof(quote_pcr_data_t));

    /* Compute composite PCR digest if not already done */
    sha3_256_init(&ctx);
    for (i = 0; i < QUOTE_MAX_PCRS; i++) {
        if (pcr_data->pcr_select & (1u << i))
            sha3_update(&ctx, pcr_data->pcr_values[i], QUOTE_DIGEST_SIZE);
    }
    sha3_final(&ctx, quote->pcr_data.composite_digest);

    /* Compute measurement digest (composite of all quote data) */
    sha3_256_init(&ctx);
    sha3_update(&ctx, quote->pcr_data.composite_digest, QUOTE_DIGEST_SIZE);
    sha3_update(&ctx, identity->platform_id, QUOTE_DIGEST_SIZE);
    sha3_update(&ctx, nonce, QUOTE_NONCE_SIZE);
    if (extra_data && extra_len > 0)
        sha3_update(&ctx, extra_data, extra_len);
    sha3_final(&ctx, quote->measurement_digest);

    /* Store extra data */
    if (extra_data && extra_len > 0) {
        quote->extra_data = kzalloc(extra_len, 0);
        if (!quote->extra_data)
            return -ENOMEM;
        memcpy(quote->extra_data, extra_data, extra_len);
        quote->extra_data_len = extra_len;
    }

    quote->signed_flag = false;

    if (g_quote_gen_ctx)
        g_quote_gen_ctx->quotes_created++;

    pr_debug("quote_gen: quote created\n");
    return 0;
}

/**
 * Sign an attestation quote with ML-DSA
 *
 * @param quote     Quote to sign
 * @param variant   ML-DSA variant
 * @param sk        ML-DSA secret key
 * @param sk_len    Secret key length
 * @return          0 on success, negative on error
 */
int quote_sign(quote_t *quote, mldsa_variant_t variant,
                const uint8_t *sk, size_t sk_len)
{
    uint8_t body_hash[QUOTE_DIGEST_SIZE];
    int ret;

    if (!quote || !sk)
        return -EINVAL;

    if (sk_len != mldsa_sk_bytes(variant))
        return -EINVAL;

    quote->header.sig_algorithm = (uint32_t)variant;

    /* Compute body hash */
    ret = quote_compute_body_hash(quote, body_hash);
    if (ret != 0)
        return ret;

    /* Sign with ML-DSA */
    quote->signature_len = mldsa_sig_bytes(variant);
    ret = mldsa_sign(variant, quote->signature, &quote->signature_len,
                     body_hash, QUOTE_DIGEST_SIZE, sk);
    if (ret != 0) {
        pr_err("quote_gen: ML-DSA sign failed: %d\n", ret);
        crypto_secure_zero(quote->signature, sizeof(quote->signature));
        return -EIO;
    }

    quote->signed_flag = true;

    if (g_quote_gen_ctx)
        g_quote_gen_ctx->quotes_signed++;

    pr_debug("quote_gen: quote signed with ML-DSA-%s\n",
             variant == MLDSA_VARIANT_44 ? "44" :
             variant == MLDSA_VARIANT_65 ? "65" : "87");
    return 0;
}

/**
 * Verify an attestation quote signature
 *
 * @param quote     Quote to verify
 * @param pk        ML-DSA public key
 * @param pk_len    Public key length
 * @return          0 if valid, negative on error
 */
int quote_verify(const quote_t *quote, const uint8_t *pk, size_t pk_len)
{
    uint8_t body_hash[QUOTE_DIGEST_SIZE];
    mldsa_variant_t variant;
    int ret;

    if (!quote || !pk)
        return -EINVAL;

    if (!quote->signed_flag)
        return -EINVAL;

    variant = (mldsa_variant_t)quote->header.sig_algorithm;

    if (pk_len != mldsa_pk_bytes(variant))
        return -EINVAL;

    /* Recompute body hash */
    ret = quote_compute_body_hash(quote, body_hash);
    if (ret != 0)
        return ret;

    /* Verify ML-DSA signature */
    ret = mldsa_verify(variant, body_hash, QUOTE_DIGEST_SIZE,
                       quote->signature, quote->signature_len, pk);
    if (ret != 0) {
        pr_err("quote_gen: signature verification failed\n");
        return -EACCES;
    }

    if (g_quote_gen_ctx)
        g_quote_gen_ctx->quotes_verified++;

    pr_debug("quote_gen: quote signature verified\n");
    return 0;
}

/* ===========================================================================
 * Serialization
 * ===========================================================================
 */

/**
 * Write a TLV field to buffer
 *
 * @return Number of bytes written, or negative on error
 */
static int quote_write_tlv(uint8_t *buf, size_t buf_len,
                            uint16_t type, const uint8_t *data, uint32_t data_len)
{
    size_t total = sizeof(quote_tlv_header_t) + data_len;

    if (buf_len < total)
        return -ENOSPC;

    quote_write_u16(buf, type);
    quote_write_u32(buf + 2, data_len);
    if (data && data_len > 0)
        memcpy(buf + 6, data, data_len);

    return (int)total;
}

/**
 * Serialize a quote to wire format (TLV encoded)
 *
 * @param quote     Quote to serialize
 * @param buf       Output buffer
 * @param buf_len   Input: buffer size, Output: actual size
 * @return          0 on success, negative on error
 */
int quote_serialize(const quote_t *quote, uint8_t *buf, size_t *buf_len)
{
    uint8_t temp[1024];
    size_t offset = 0;
    size_t remaining;
    int written;
    uint32_t i;

    if (!quote || !buf || !buf_len)
        return -EINVAL;

    if (!quote->signed_flag)
        return -EINVAL;

    remaining = *buf_len;

    /* Field 1: Header */
    crypto_secure_zero(temp, sizeof(temp));
    quote_write_u32(temp, quote->header.magic);
    quote_write_u32(temp + 4, quote->header.version);
    quote_write_u32(temp + 8, quote->header.sig_algorithm);
    quote_write_u64(temp + 12, quote->header.timestamp);
    memcpy(temp + 20, quote->header.nonce, QUOTE_NONCE_SIZE);

    written = quote_write_tlv(buf + offset, remaining,
                               QUOTE_FIELD_HEADER, temp, 20 + QUOTE_NONCE_SIZE);
    if (written < 0)
        return written;
    offset += written;
    remaining -= written;

    /* Field 2: Platform identity */
    written = quote_write_tlv(buf + offset, remaining,
                               QUOTE_FIELD_IDENTITY,
                               (const uint8_t *)&quote->identity,
                               sizeof(quote_platform_id_t));
    if (written < 0)
        return written;
    offset += written;
    remaining -= written;

    /* Field 3: PCR values */
    crypto_secure_zero(temp, sizeof(temp));
    quote_write_u32(temp, quote->pcr_data.pcr_select);
    quote_write_u32(temp + 4, quote->pcr_data.pcr_count);
    size_t pcr_offset = 8;
    for (i = 0; i < QUOTE_MAX_PCRS; i++) {
        if (quote->pcr_data.pcr_select & (1u << i)) {
            memcpy(temp + pcr_offset, quote->pcr_data.pcr_values[i],
                   QUOTE_DIGEST_SIZE);
            pcr_offset += QUOTE_DIGEST_SIZE;
        }
    }
    memcpy(temp + pcr_offset, quote->pcr_data.composite_digest,
           QUOTE_DIGEST_SIZE);
    pcr_offset += QUOTE_DIGEST_SIZE;

    written = quote_write_tlv(buf + offset, remaining,
                               QUOTE_FIELD_PCRS, temp, (uint32_t)pcr_offset);
    if (written < 0)
        return written;
    offset += written;
    remaining -= written;

    /* Field 4: Measurement digest */
    written = quote_write_tlv(buf + offset, remaining,
                               QUOTE_FIELD_DIGEST,
                               quote->measurement_digest, QUOTE_DIGEST_SIZE);
    if (written < 0)
        return written;
    offset += written;
    remaining -= written;

    /* Field 5: Extra data (optional) */
    if (quote->extra_data && quote->extra_data_len > 0) {
        written = quote_write_tlv(buf + offset, remaining,
                                   QUOTE_FIELD_EXTRA,
                                   quote->extra_data,
                                   (uint32_t)quote->extra_data_len);
        if (written < 0)
            return written;
        offset += written;
        remaining -= written;
    }

    /* Field 6: Signature */
    written = quote_write_tlv(buf + offset, remaining,
                               QUOTE_FIELD_SIGNATURE,
                               quote->signature,
                               (uint32_t)quote->signature_len);
    if (written < 0)
        return written;
    offset += written;

    *buf_len = offset;

    if (g_quote_gen_ctx)
        g_quote_gen_ctx->quotes_serialized++;

    pr_debug("quote_gen: serialized quote, size=%zu\n", offset);
    return 0;
}

/**
 * Deserialize a quote from wire format
 *
 * @param buf       Serialized quote buffer
 * @param buf_len   Buffer length
 * @param quote     Output: deserialized quote
 * @return          0 on success, negative on error
 */
int quote_deserialize(const uint8_t *buf, size_t buf_len, quote_t *quote)
{
    size_t offset = 0;
    uint16_t field_type;
    uint32_t field_len;
    uint32_t i, pcr_off;

    if (!buf || !quote || buf_len < sizeof(quote_tlv_header_t))
        return -EINVAL;

    crypto_secure_zero(quote, sizeof(quote_t));

    while (offset + 6 <= buf_len) {
        field_type = quote_read_u16(buf + offset);
        field_len = quote_read_u32(buf + offset + 2);
        offset += 6;

        if (offset + field_len > buf_len)
            return -EINVAL;

        switch (field_type) {
        case QUOTE_FIELD_HEADER:
            if (field_len < 20 + QUOTE_NONCE_SIZE)
                return -EINVAL;
            quote->header.magic = quote_read_u32(buf + offset);
            quote->header.version = quote_read_u32(buf + offset + 4);
            quote->header.sig_algorithm = quote_read_u32(buf + offset + 8);
            quote->header.timestamp = quote_read_u64(buf + offset + 12);
            memcpy(quote->header.nonce, buf + offset + 20, QUOTE_NONCE_SIZE);

            if (quote->header.magic != QUOTE_MAGIC)
                return -EINVAL;
            break;

        case QUOTE_FIELD_IDENTITY:
            if (field_len < sizeof(quote_platform_id_t))
                return -EINVAL;
            memcpy(&quote->identity, buf + offset,
                   sizeof(quote_platform_id_t));
            break;

        case QUOTE_FIELD_PCRS:
            if (field_len < 8)
                return -EINVAL;
            quote->pcr_data.pcr_select = quote_read_u32(buf + offset);
            quote->pcr_data.pcr_count = quote_read_u32(buf + offset + 4);
            pcr_off = 8;
            for (i = 0; i < QUOTE_MAX_PCRS && pcr_off + QUOTE_DIGEST_SIZE <= field_len; i++) {
                if (quote->pcr_data.pcr_select & (1u << i)) {
                    memcpy(quote->pcr_data.pcr_values[i],
                           buf + offset + pcr_off, QUOTE_DIGEST_SIZE);
                    pcr_off += QUOTE_DIGEST_SIZE;
                }
            }
            if (pcr_off + QUOTE_DIGEST_SIZE <= field_len) {
                memcpy(quote->pcr_data.composite_digest,
                       buf + offset + pcr_off, QUOTE_DIGEST_SIZE);
            }
            break;

        case QUOTE_FIELD_DIGEST:
            if (field_len < QUOTE_DIGEST_SIZE)
                return -EINVAL;
            memcpy(quote->measurement_digest, buf + offset,
                   QUOTE_DIGEST_SIZE);
            break;

        case QUOTE_FIELD_EXTRA:
            quote->extra_data = kzalloc(field_len, 0);
            if (!quote->extra_data)
                return -ENOMEM;
            memcpy(quote->extra_data, buf + offset, field_len);
            quote->extra_data_len = field_len;
            break;

        case QUOTE_FIELD_SIGNATURE:
            if (field_len > MLDSA_MAX_SIGNATUREBYTES)
                return -EINVAL;
            memcpy(quote->signature, buf + offset, field_len);
            quote->signature_len = field_len;
            quote->signed_flag = true;
            break;

        default:
            /* Unknown field, skip */
            pr_warn("quote_gen: unknown field type 0x%04x\n", field_type);
            break;
        }

        offset += field_len;
    }

    pr_debug("quote_gen: deserialized quote\n");
    return 0;
}

/**
 * Free resources associated with a quote
 *
 * @param quote     Quote to free
 */
void quote_free(quote_t *quote)
{
    if (!quote)
        return;

    if (quote->extra_data) {
        crypto_secure_zero(quote->extra_data, quote->extra_data_len);
        kfree(quote->extra_data);
        quote->extra_data = NULL;
    }

    crypto_secure_zero(quote->signature, sizeof(quote->signature));
    crypto_secure_zero(quote, sizeof(quote_t));
}
