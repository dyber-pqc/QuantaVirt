/* ===========================================================================
 * QuantaVirt Hypervisor - SHA3/SHAKE Cryptographic Hash Functions
 * File: pqc/crypto/sha3.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SHA3 (Secure Hash Algorithm 3) and SHAKE (eXtendable Output Functions)
 * implementation based on the Keccak sponge construction.
 *
 * Implements:
 * - SHA3-224, SHA3-256, SHA3-384, SHA3-512 (FIPS 202)
 * - SHAKE128, SHAKE256 (FIPS 202)
 * - cSHAKE128, cSHAKE256 (NIST SP 800-185)
 *
 * These are the foundation for ML-KEM and ML-DSA which use SHAKE extensively.
 *
 * Reference: FIPS 202 - SHA-3 Standard
 * Reference: NIST SP 800-185 - SHA-3 Derived Functions
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_SHA3_H
#define QUANTAVIRT_PQC_SHA3_H

#include <boot/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Keccak state size: 1600 bits = 200 bytes = 25 64-bit words */
#define KECCAK_STATE_SIZE       200
#define KECCAK_STATE_WORDS      25
#define KECCAK_ROUNDS           24

/* SHA3 output sizes in bytes */
#define SHA3_224_DIGEST_SIZE    28
#define SHA3_256_DIGEST_SIZE    32
#define SHA3_384_DIGEST_SIZE    48
#define SHA3_512_DIGEST_SIZE    64

/* SHA3 rate (r) in bytes: r = 1600 - 2*capacity */
#define SHA3_224_RATE           144     /* 1600 - 2*448 = 1152 bits */
#define SHA3_256_RATE           136     /* 1600 - 2*512 = 1088 bits */
#define SHA3_384_RATE           104     /* 1600 - 2*768 = 832 bits */
#define SHA3_512_RATE           72      /* 1600 - 2*1024 = 576 bits */

/* SHAKE rate in bytes */
#define SHAKE128_RATE           168     /* 1600 - 2*128 = 1344 bits */
#define SHAKE256_RATE           136     /* 1600 - 2*256 = 1088 bits */

/* Domain separation bytes */
#define SHA3_DOMAIN_SUFFIX      0x06    /* SHA3: 01 || 10*1 */
#define SHAKE_DOMAIN_SUFFIX     0x1F    /* SHAKE: 1111 || 10*1 */
#define CSHAKE_DOMAIN_SUFFIX    0x04    /* cSHAKE: 00 || 10*1 */

/* Maximum rate (SHAKE128) */
#define KECCAK_MAX_RATE         168

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Keccak state structure
 * Used for all SHA3/SHAKE operations
 */
typedef struct {
    union {
        uint64_t words[KECCAK_STATE_WORDS];  /* State as 64-bit words */
        uint8_t  bytes[KECCAK_STATE_SIZE];   /* State as bytes */
    } state;
    
    uint32_t rate;              /* Rate in bytes (depends on variant) */
    uint32_t capacity;          /* Capacity in bytes */
    uint32_t absorbed;          /* Bytes absorbed in current block */
    uint8_t  domain_suffix;     /* Domain separation byte */
    bool     squeezed;          /* True if we've started squeezing */
} keccak_ctx_t;

/**
 * SHA3 context (wrapper for specific digest sizes)
 */
typedef keccak_ctx_t sha3_ctx_t;

/**
 * SHAKE context (wrapper for XOF operations)
 */
typedef keccak_ctx_t shake_ctx_t;

/* Compatibility aliases for variant-specific context types */
typedef shake_ctx_t shake128_context_t;
typedef shake_ctx_t shake256_context_t;

/* ===========================================================================
 * Keccak Core Functions
 * ===========================================================================
 */

/**
 * Initialize Keccak state with specified rate and domain suffix
 *
 * @param ctx           Keccak context to initialize
 * @param rate          Rate in bytes
 * @param domain_suffix Domain separation byte
 */
void keccak_init(keccak_ctx_t *ctx, uint32_t rate, uint8_t domain_suffix);

/**
 * Absorb data into the Keccak sponge
 *
 * @param ctx   Keccak context
 * @param data  Data to absorb
 * @param len   Length of data in bytes
 */
void keccak_absorb(keccak_ctx_t *ctx, const uint8_t *data, size_t len);

/**
 * Finalize absorption and prepare for squeezing
 *
 * @param ctx   Keccak context
 */
void keccak_finalize(keccak_ctx_t *ctx);

/**
 * Squeeze output from the Keccak sponge
 *
 * @param ctx   Keccak context
 * @param out   Output buffer
 * @param len   Number of bytes to squeeze
 */
void keccak_squeeze(keccak_ctx_t *ctx, uint8_t *out, size_t len);

/**
 * Perform the Keccak-f[1600] permutation
 *
 * @param state State array (25 x 64-bit words)
 */
void keccak_f1600(uint64_t state[KECCAK_STATE_WORDS]);

/* ===========================================================================
 * SHA3 Functions (Fixed Output)
 * ===========================================================================
 */

/**
 * Initialize SHA3-224 context
 */
void sha3_224_init(sha3_ctx_t *ctx);

/**
 * Initialize SHA3-256 context
 */
void sha3_256_init(sha3_ctx_t *ctx);

/**
 * Initialize SHA3-384 context
 */
void sha3_384_init(sha3_ctx_t *ctx);

/**
 * Initialize SHA3-512 context
 */
void sha3_512_init(sha3_ctx_t *ctx);

/**
 * Update SHA3 hash with data (works for all SHA3 variants)
 *
 * @param ctx   SHA3 context
 * @param data  Data to hash
 * @param len   Length of data
 */
void sha3_update(sha3_ctx_t *ctx, const uint8_t *data, size_t len);

/**
 * Finalize SHA3 hash and produce digest
 *
 * @param ctx       SHA3 context
 * @param digest    Output buffer (must be appropriate size for variant)
 */
void sha3_final(sha3_ctx_t *ctx, uint8_t *digest);

/**
 * One-shot SHA3-224
 *
 * @param data      Input data
 * @param len       Length of input
 * @param digest    Output buffer (28 bytes)
 */
void sha3_224(const uint8_t *data, size_t len, uint8_t digest[SHA3_224_DIGEST_SIZE]);

/**
 * One-shot SHA3-256
 *
 * @param data      Input data
 * @param len       Length of input
 * @param digest    Output buffer (32 bytes)
 */
void sha3_256(const uint8_t *data, size_t len, uint8_t digest[SHA3_256_DIGEST_SIZE]);

/**
 * One-shot SHA3-384
 *
 * @param data      Input data
 * @param len       Length of input
 * @param digest    Output buffer (48 bytes)
 */
void sha3_384(const uint8_t *data, size_t len, uint8_t digest[SHA3_384_DIGEST_SIZE]);

/**
 * One-shot SHA3-512
 *
 * @param data      Input data
 * @param len       Length of input
 * @param digest    Output buffer (64 bytes)
 */
void sha3_512(const uint8_t *data, size_t len, uint8_t digest[SHA3_512_DIGEST_SIZE]);

/* ===========================================================================
 * SHAKE Functions (Extendable Output)
 * ===========================================================================
 */

/**
 * Initialize SHAKE128 context
 */
void shake128_init(shake_ctx_t *ctx);

/**
 * Initialize SHAKE256 context
 */
void shake256_init(shake_ctx_t *ctx);

/**
 * Absorb data into SHAKE (works for both SHAKE128 and SHAKE256)
 *
 * @param ctx   SHAKE context
 * @param data  Data to absorb
 * @param len   Length of data
 */
void shake_absorb(shake_ctx_t *ctx, const uint8_t *data, size_t len);

/**
 * Finalize SHAKE absorption
 *
 * @param ctx   SHAKE context
 */
void shake_finalize(shake_ctx_t *ctx);

/**
 * Squeeze bytes from SHAKE (can be called multiple times)
 *
 * @param ctx   SHAKE context
 * @param out   Output buffer
 * @param len   Number of bytes to squeeze
 */
void shake_squeeze(shake_ctx_t *ctx, uint8_t *out, size_t len);

/* Compatibility aliases for variant-specific absorb/finalize/squeeze */
#define shake128_absorb     keccak_absorb
#define shake128_finalize   keccak_finalize
#define shake128_squeeze    keccak_squeeze
#define shake256_absorb     keccak_absorb
#define shake256_finalize   keccak_finalize
#define shake256_squeeze    keccak_squeeze

/**
 * One-shot SHAKE128
 *
 * @param data      Input data
 * @param data_len  Length of input
 * @param out       Output buffer
 * @param out_len   Desired output length
 */
void shake128(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len);

/**
 * One-shot SHAKE256
 *
 * @param data      Input data
 * @param data_len  Length of input
 * @param out       Output buffer
 * @param out_len   Desired output length
 */
void shake256(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len);

/* ===========================================================================
 * cSHAKE Functions (Customizable SHAKE)
 * Used by ML-KEM and ML-DSA for domain separation
 * ===========================================================================
 */

/**
 * Initialize cSHAKE128 with customization string
 *
 * @param ctx   SHAKE context
 * @param name  Function name (N) - can be NULL
 * @param nlen  Length of name
 * @param custom Customization string (S) - can be NULL  
 * @param clen  Length of customization string
 */
void cshake128_init(shake_ctx_t *ctx, 
                    const uint8_t *name, size_t nlen,
                    const uint8_t *custom, size_t clen);

/**
 * Initialize cSHAKE256 with customization string
 *
 * @param ctx   SHAKE context
 * @param name  Function name (N) - can be NULL
 * @param nlen  Length of name
 * @param custom Customization string (S) - can be NULL
 * @param clen  Length of customization string
 */
void cshake256_init(shake_ctx_t *ctx,
                    const uint8_t *name, size_t nlen,
                    const uint8_t *custom, size_t clen);

/**
 * One-shot cSHAKE128
 *
 * @param name      Function name (N)
 * @param nlen      Length of name
 * @param custom    Customization string (S)
 * @param clen      Length of customization
 * @param data      Input data
 * @param data_len  Length of input
 * @param out       Output buffer
 * @param out_len   Desired output length
 */
void cshake128(const uint8_t *name, size_t nlen,
               const uint8_t *custom, size_t clen,
               const uint8_t *data, size_t data_len,
               uint8_t *out, size_t out_len);

/**
 * One-shot cSHAKE256
 *
 * @param name      Function name (N)
 * @param nlen      Length of name
 * @param custom    Customization string (S)
 * @param clen      Length of customization
 * @param data      Input data
 * @param data_len  Length of input
 * @param out       Output buffer
 * @param out_len   Desired output length
 */
void cshake256(const uint8_t *name, size_t nlen,
               const uint8_t *custom, size_t clen,
               const uint8_t *data, size_t data_len,
               uint8_t *out, size_t out_len);

/* ===========================================================================
 * Utility Functions for ML-KEM/ML-DSA
 * ===========================================================================
 */

/**
 * PRF (Pseudo-Random Function) using SHAKE256
 * Used in ML-KEM for generating polynomial coefficients
 *
 * @param key       Key (seed)
 * @param key_len   Key length
 * @param nonce     Nonce byte
 * @param out       Output buffer
 * @param out_len   Output length
 */
void prf_shake256(const uint8_t *key, size_t key_len,
                  uint8_t nonce,
                  uint8_t *out, size_t out_len);

/**
 * XOF (eXtendable Output Function) using SHAKE128
 * Used in ML-KEM for matrix expansion
 *
 * @param seed      Seed (rho)
 * @param seed_len  Seed length
 * @param i         Row index
 * @param j         Column index
 * @param out       Output buffer
 * @param out_len   Output length
 */
void xof_shake128(const uint8_t *seed, size_t seed_len,
                  uint8_t i, uint8_t j,
                  uint8_t *out, size_t out_len);

/**
 * Hash function H using SHA3-256
 * Used in ML-KEM for various hashing operations
 *
 * @param data      Input data
 * @param len       Input length
 * @param out       Output buffer (32 bytes)
 */
void hash_h(const uint8_t *data, size_t len, uint8_t out[32]);

/**
 * Hash function G using SHA3-512
 * Used in ML-KEM for key generation
 *
 * @param data      Input data
 * @param len       Input length
 * @param out       Output buffer (64 bytes)
 */
void hash_g(const uint8_t *data, size_t len, uint8_t out[64]);

/**
 * Hash function J using SHAKE256
 * Used in ML-KEM for implicit rejection
 *
 * @param data      Input data
 * @param len       Input length
 * @param out       Output buffer
 * @param out_len   Output length
 */
void hash_j(const uint8_t *data, size_t len, uint8_t *out, size_t out_len);

/* ===========================================================================
 * Secure Memory Operations
 * ===========================================================================
 */

/**
 * Securely zero memory (not optimized away by compiler)
 *
 * @param ptr   Memory to zero
 * @param len   Length in bytes
 */
void secure_zero(void *ptr, size_t len);

/**
 * Constant-time memory comparison
 *
 * @param a     First buffer
 * @param b     Second buffer
 * @param len   Length to compare
 * @return      0 if equal, non-zero otherwise
 */
int secure_compare(const void *a, const void *b, size_t len);

#endif /* QUANTAVIRT_PQC_SHA3_H */
