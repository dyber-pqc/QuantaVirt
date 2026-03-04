/* ===========================================================================
 * QuantaVirt Hypervisor - SHA-3 / SHAKE Hash Functions
 * File: pqc/include/pqc/sha3.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SHA-3 (Keccak) hash function API for use across QuantaVirt modules.
 * Provides SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_SHA3_H
#define QUANTAVIRT_PQC_SHA3_H

/*
 * Use project types if already included, otherwise fall back to system headers.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <stdint.h>
#include <stddef.h>
#endif

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define SHA3_256_DIGEST_SIZE    32
#define SHA3_512_DIGEST_SIZE    64
#define SHA3_384_DIGEST_SIZE    48

/* Convenience aliases */
#define SHA3_256_SIZE           SHA3_256_DIGEST_SIZE
#define SHA3_512_SIZE           SHA3_512_DIGEST_SIZE
#define SHA3_384_SIZE           SHA3_384_DIGEST_SIZE
#define SHAKE128_RATE           168
#define SHAKE256_RATE           136
#define SHA3_256_RATE           136
#define SHA3_512_RATE           72
#define SHA3_384_RATE           104

/* Keccak state size: 25 x 64-bit words = 200 bytes */
#define KECCAK_STATE_SIZE       25

/* ===========================================================================
 * Types
 * ===========================================================================
 */

/**
 * SHA-3 / SHAKE context structure
 */
typedef struct sha3_ctx {
    uint64_t    state[KECCAK_STATE_SIZE];    /* Keccak-f[1600] state */
    uint8_t     buffer[SHA3_256_RATE];       /* Input buffer */
    size_t      buffer_len;                  /* Bytes in buffer */
    size_t      rate;                        /* Rate in bytes */
    size_t      digest_len;                  /* Output digest length */
    int         finalized;                   /* Whether finalized */
} sha3_ctx_t;

/* ===========================================================================
 * One-shot Functions
 * ===========================================================================
 */

/**
 * Compute SHA3-256 hash in one shot.
 * @param input     Input data
 * @param len       Length of input data in bytes
 * @param output    Output buffer (must be >= SHA3_256_DIGEST_SIZE bytes)
 */
void sha3_256(const uint8_t *input, size_t len, uint8_t *output);

/**
 * Compute SHA3-512 hash in one shot.
 * @param input     Input data
 * @param len       Length of input data in bytes
 * @param output    Output buffer (must be >= SHA3_512_DIGEST_SIZE bytes)
 */
void sha3_512(const uint8_t *input, size_t len, uint8_t *output);

/**
 * Compute SHA3-256 hash (alternate name for crypto_ prefix usage).
 */
void crypto_sha3_256(const uint8_t *input, size_t len, uint8_t *output);

/**
 * Compute SHA3-512 hash (alternate name for crypto_ prefix usage).
 */
void crypto_sha3_512(const uint8_t *input, size_t len, uint8_t *output);

/**
 * Compute SHA3-384 hash in one shot.
 * @param input     Input data
 * @param len       Length of input data in bytes
 * @param output    Output buffer (must be >= SHA3_384_DIGEST_SIZE bytes)
 */
void sha3_384(const uint8_t *input, size_t len, uint8_t *output);

/**
 * Compute SHA3-384 hash (alternate name for crypto_ prefix usage).
 */
void crypto_sha3_384(const uint8_t *input, size_t len, uint8_t *output);

/* ===========================================================================
 * Incremental (Init/Update/Final) API
 * ===========================================================================
 */

/**
 * Initialize SHA3-256 context.
 * @param ctx   SHA-3 context to initialize
 */
void sha3_256_init(sha3_ctx_t *ctx);

/**
 * Initialize SHA3-512 context.
 * @param ctx   SHA-3 context to initialize
 */
void sha3_512_init(sha3_ctx_t *ctx);

/**
 * Initialize SHA3-384 context.
 * @param ctx   SHA-3 context to initialize
 */
void sha3_384_init(sha3_ctx_t *ctx);

/**
 * Feed data into SHA-3 context.
 * @param ctx       SHA-3 context
 * @param data      Input data
 * @param len       Length of data in bytes
 */
void sha3_update(sha3_ctx_t *ctx, const uint8_t *data, size_t len);

/**
 * Finalize hash and produce digest.
 * @param ctx       SHA-3 context
 * @param digest    Output buffer for digest
 */
void sha3_final(sha3_ctx_t *ctx, uint8_t *digest);

/* ===========================================================================
 * SHAKE Extendable-Output Functions (XOF)
 * ===========================================================================
 */

/**
 * Initialize SHAKE128 context.
 * @param ctx   Context to initialize
 */
void shake128_init(sha3_ctx_t *ctx);

/**
 * Initialize SHAKE256 context.
 * @param ctx   Context to initialize
 */
void shake256_init(sha3_ctx_t *ctx);

/**
 * Absorb data into SHAKE context.
 * @param ctx       SHAKE context
 * @param data      Input data
 * @param len       Length of data in bytes
 */
void shake_absorb(sha3_ctx_t *ctx, const uint8_t *data, size_t len);

/**
 * Squeeze output from SHAKE context.
 * @param ctx       SHAKE context
 * @param output    Output buffer
 * @param out_len   Number of bytes to squeeze
 */
void shake_squeeze(sha3_ctx_t *ctx, uint8_t *output, size_t out_len);

/**
 * Compute SHAKE128 in one shot.
 * @param input     Input data
 * @param in_len    Input length
 * @param output    Output buffer
 * @param out_len   Desired output length
 */
void shake128(const uint8_t *input, size_t in_len,
              uint8_t *output, size_t out_len);

/**
 * Compute SHAKE256 in one shot.
 * @param input     Input data
 * @param in_len    Input length
 * @param output    Output buffer
 * @param out_len   Desired output length
 */
void shake256(const uint8_t *input, size_t in_len,
              uint8_t *output, size_t out_len);

/* ===========================================================================
 * Utility
 * ===========================================================================
 */

/**
 * Compare two digests in constant time.
 * @param a     First digest
 * @param b     Second digest
 * @param len   Digest length
 * @return      0 if equal, non-zero if different
 */
int sha3_digest_compare(const uint8_t *a, const uint8_t *b, size_t len);

#endif /* QUANTAVIRT_PQC_SHA3_H */
