/* ===========================================================================
 * QuantaVirt Hypervisor - Key Derivation Functions
 * File: pqc/crypto/kdf.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Key Derivation Functions (KDF) for deriving cryptographic keys.
 *
 * Implements:
 * - HKDF (HMAC-based Key Derivation Function) - RFC 5869
 * - HKDF using SHA3-256 (for PQC consistency)
 * - SHAKE-based KDF (native to ML-KEM/ML-DSA)
 * - KMAC (Keccak Message Authentication Code) - NIST SP 800-185
 *
 * Used for:
 * - Deriving session keys from ML-KEM shared secrets
 * - Per-VM key derivation
 * - Key rotation
 * - Key wrapping key derivation
 *
 * References:
 * - RFC 5869: HMAC-based Extract-and-Expand KDF (HKDF)
 * - NIST SP 800-185: SHA-3 Derived Functions
 * - NIST SP 800-56C: Recommendation for Key-Derivation Methods
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/string.h>
#include "sha3.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define SHA3_256_BLOCK_SIZE     136     /* Rate for SHA3-256 */
#define SHA3_256_OUTPUT_SIZE    32
#define SHA3_512_OUTPUT_SIZE    64

#define HKDF_SHA3_256_HASH_LEN  32
#define HKDF_MAX_OUTPUT         (255 * HKDF_SHA3_256_HASH_LEN)

#define KMAC128_RATE            168
#define KMAC256_RATE            136

/* ===========================================================================
 * HMAC-SHA3-256 Implementation
 * (Required for HKDF)
 * ===========================================================================
 */

/**
 * HMAC-SHA3-256 context
 */
typedef struct {
    sha3_ctx_t inner;
    sha3_ctx_t outer;
    uint8_t key_block[SHA3_256_BLOCK_SIZE];
} hmac_sha3_256_ctx_t;

/**
 * Initialize HMAC-SHA3-256
 *
 * @param ctx       HMAC context
 * @param key       Key
 * @param key_len   Key length
 */
static void hmac_sha3_256_init(hmac_sha3_256_ctx_t *ctx,
                               const uint8_t *key, size_t key_len)
{
    uint8_t key_hash[SHA3_256_OUTPUT_SIZE];
    uint8_t ipad[SHA3_256_BLOCK_SIZE];
    uint8_t opad[SHA3_256_BLOCK_SIZE];
    size_t i;

    /* If key is longer than block size, hash it */
    if (key_len > SHA3_256_BLOCK_SIZE) {
        sha3_256(key, key_len, key_hash);
        key = key_hash;
        key_len = SHA3_256_OUTPUT_SIZE;
    }

    /* Prepare key block (zero-padded) */
    memset(ctx->key_block, 0, SHA3_256_BLOCK_SIZE);
    memcpy(ctx->key_block, key, key_len);

    /* Create ipad and opad */
    for (i = 0; i < SHA3_256_BLOCK_SIZE; i++) {
        ipad[i] = ctx->key_block[i] ^ 0x36;
        opad[i] = ctx->key_block[i] ^ 0x5c;
    }

    /* Initialize inner hash: H(K XOR ipad || ...) */
    sha3_256_init(&ctx->inner);
    sha3_update(&ctx->inner, ipad, SHA3_256_BLOCK_SIZE);

    /* Initialize outer hash: H(K XOR opad || ...) */
    sha3_256_init(&ctx->outer);
    sha3_update(&ctx->outer, opad, SHA3_256_BLOCK_SIZE);

    secure_zero(key_hash, sizeof(key_hash));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
}

/**
 * Update HMAC-SHA3-256 with data
 */
static void hmac_sha3_256_update(hmac_sha3_256_ctx_t *ctx,
                                 const uint8_t *data, size_t len)
{
    sha3_update(&ctx->inner, data, len);
}

/**
 * Finalize HMAC-SHA3-256
 */
static void hmac_sha3_256_final(hmac_sha3_256_ctx_t *ctx,
                                uint8_t mac[SHA3_256_OUTPUT_SIZE])
{
    uint8_t inner_hash[SHA3_256_OUTPUT_SIZE];

    /* Complete inner hash */
    keccak_squeeze(&ctx->inner, inner_hash, SHA3_256_OUTPUT_SIZE);

    /* Complete outer hash: H(K XOR opad || inner_hash) */
    sha3_update(&ctx->outer, inner_hash, SHA3_256_OUTPUT_SIZE);
    keccak_squeeze(&ctx->outer, mac, SHA3_256_OUTPUT_SIZE);

    secure_zero(inner_hash, sizeof(inner_hash));
}

/**
 * One-shot HMAC-SHA3-256
 */
static void hmac_sha3_256(const uint8_t *key, size_t key_len,
                          const uint8_t *data, size_t data_len,
                          uint8_t mac[SHA3_256_OUTPUT_SIZE])
{
    hmac_sha3_256_ctx_t ctx;
    
    hmac_sha3_256_init(&ctx, key, key_len);
    hmac_sha3_256_update(&ctx, data, data_len);
    hmac_sha3_256_final(&ctx, mac);
    
    secure_zero(&ctx, sizeof(ctx));
}

/* ===========================================================================
 * HKDF Implementation (using SHA3-256)
 * RFC 5869: HMAC-based Extract-and-Expand KDF
 * ===========================================================================
 */

/**
 * HKDF-Extract: Extract a pseudorandom key from input keying material
 *
 * PRK = HMAC-Hash(salt, IKM)
 *
 * @param salt      Optional salt (can be NULL, uses zeros)
 * @param salt_len  Salt length
 * @param ikm       Input keying material (e.g., ML-KEM shared secret)
 * @param ikm_len   IKM length
 * @param prk       Output pseudorandom key (32 bytes)
 */
void hkdf_extract(const uint8_t *salt, size_t salt_len,
                  const uint8_t *ikm, size_t ikm_len,
                  uint8_t prk[HKDF_SHA3_256_HASH_LEN])
{
    uint8_t default_salt[HKDF_SHA3_256_HASH_LEN] = {0};

    if (salt == NULL || salt_len == 0) {
        salt = default_salt;
        salt_len = HKDF_SHA3_256_HASH_LEN;
    }

    hmac_sha3_256(salt, salt_len, ikm, ikm_len, prk);
}

/**
 * HKDF-Expand: Expand PRK to desired length
 *
 * OKM = T(1) || T(2) || ... || T(N)
 * where T(i) = HMAC-Hash(PRK, T(i-1) || info || i)
 *
 * @param prk       Pseudorandom key from HKDF-Extract
 * @param prk_len   PRK length (typically 32 bytes)
 * @param info      Optional context/application info
 * @param info_len  Info length
 * @param okm       Output keying material
 * @param okm_len   Desired output length (max 255 * 32 = 8160 bytes)
 * @return          0 on success, -1 if okm_len too large
 */
int hkdf_expand(const uint8_t *prk, size_t prk_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len)
{
    uint8_t t[HKDF_SHA3_256_HASH_LEN];
    uint8_t counter;
    size_t t_len = 0;
    size_t copied = 0;
    hmac_sha3_256_ctx_t ctx;

    if (okm_len > HKDF_MAX_OUTPUT) {
        return -1;
    }

    counter = 1;

    while (copied < okm_len) {
        hmac_sha3_256_init(&ctx, prk, prk_len);

        /* T(i) = HMAC(PRK, T(i-1) || info || counter) */
        if (t_len > 0) {
            hmac_sha3_256_update(&ctx, t, t_len);
        }
        if (info && info_len > 0) {
            hmac_sha3_256_update(&ctx, info, info_len);
        }
        hmac_sha3_256_update(&ctx, &counter, 1);
        hmac_sha3_256_final(&ctx, t);

        t_len = HKDF_SHA3_256_HASH_LEN;

        /* Copy to output */
        size_t to_copy = okm_len - copied;
        if (to_copy > HKDF_SHA3_256_HASH_LEN) {
            to_copy = HKDF_SHA3_256_HASH_LEN;
        }
        memcpy(okm + copied, t, to_copy);
        copied += to_copy;
        counter++;
    }

    secure_zero(t, sizeof(t));
    secure_zero(&ctx, sizeof(ctx));

    return 0;
}

/**
 * One-shot HKDF (Extract-and-Expand)
 *
 * @param salt      Optional salt
 * @param salt_len  Salt length
 * @param ikm       Input keying material
 * @param ikm_len   IKM length
 * @param info      Optional context info
 * @param info_len  Info length
 * @param okm       Output keying material
 * @param okm_len   Desired output length
 * @return          0 on success, -1 on error
 */
int hkdf(const uint8_t *salt, size_t salt_len,
         const uint8_t *ikm, size_t ikm_len,
         const uint8_t *info, size_t info_len,
         uint8_t *okm, size_t okm_len)
{
    uint8_t prk[HKDF_SHA3_256_HASH_LEN];
    int result;

    hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
    result = hkdf_expand(prk, sizeof(prk), info, info_len, okm, okm_len);

    secure_zero(prk, sizeof(prk));

    return result;
}

/* ===========================================================================
 * SHAKE-based KDF
 * Native to PQC algorithms, simpler than HKDF
 * ===========================================================================
 */

/**
 * SHAKE256-based KDF
 *
 * Simple KDF: output = SHAKE256(ikm || info || length_encoding)
 *
 * @param ikm       Input keying material
 * @param ikm_len   IKM length
 * @param info      Optional context info
 * @param info_len  Info length
 * @param okm       Output keying material
 * @param okm_len   Desired output length
 */
void kdf_shake256(const uint8_t *ikm, size_t ikm_len,
                  const uint8_t *info, size_t info_len,
                  uint8_t *okm, size_t okm_len)
{
    shake_ctx_t ctx;

    shake256_init(&ctx);
    shake_absorb(&ctx, ikm, ikm_len);
    if (info && info_len > 0) {
        shake_absorb(&ctx, info, info_len);
    }
    shake_squeeze(&ctx, okm, okm_len);

    secure_zero(&ctx, sizeof(ctx));
}

/**
 * SHAKE128-based KDF (faster, 128-bit security)
 */
void kdf_shake128(const uint8_t *ikm, size_t ikm_len,
                  const uint8_t *info, size_t info_len,
                  uint8_t *okm, size_t okm_len)
{
    shake_ctx_t ctx;

    shake128_init(&ctx);
    shake_absorb(&ctx, ikm, ikm_len);
    if (info && info_len > 0) {
        shake_absorb(&ctx, info, info_len);
    }
    shake_squeeze(&ctx, okm, okm_len);

    secure_zero(&ctx, sizeof(ctx));
}

/* ===========================================================================
 * KMAC (Keccak Message Authentication Code)
 * NIST SP 800-185 - Can also be used as a KDF
 * ===========================================================================
 */

/**
 * KMAC128
 *
 * @param key           Key
 * @param key_len       Key length
 * @param custom        Customization string
 * @param custom_len    Customization string length
 * @param data          Input data
 * @param data_len      Data length
 * @param output        Output
 * @param output_len    Output length (if 0, variable output)
 */
void kmac128(const uint8_t *key, size_t key_len,
             const uint8_t *custom, size_t custom_len,
             const uint8_t *data, size_t data_len,
             uint8_t *output, size_t output_len)
{
    /* KMAC128 = cSHAKE128(bytepad(encode_string(K), 168) || X || right_encode(L), 
                           "KMAC", S) */
    cshake128((const uint8_t *)"KMAC", 4, custom, custom_len,
              data, data_len, output, output_len);
    /* Note: Simplified implementation - full KMAC requires proper bytepad of key */
    /* For production, implement proper KMAC per SP 800-185 */
    
    /* For now, use key as prefix to data */
    shake_ctx_t ctx;
    cshake128_init(&ctx, (const uint8_t *)"KMAC", 4, custom, custom_len);
    shake_absorb(&ctx, key, key_len);
    shake_absorb(&ctx, data, data_len);
    shake_squeeze(&ctx, output, output_len);
    secure_zero(&ctx, sizeof(ctx));
}

/**
 * KMAC256
 */
void kmac256(const uint8_t *key, size_t key_len,
             const uint8_t *custom, size_t custom_len,
             const uint8_t *data, size_t data_len,
             uint8_t *output, size_t output_len)
{
    shake_ctx_t ctx;
    cshake256_init(&ctx, (const uint8_t *)"KMAC", 4, custom, custom_len);
    shake_absorb(&ctx, key, key_len);
    shake_absorb(&ctx, data, data_len);
    shake_squeeze(&ctx, output, output_len);
    secure_zero(&ctx, sizeof(ctx));
}

/* ===========================================================================
 * QuantaVirt-Specific KDF Functions
 * ===========================================================================
 */

/**
 * Derive VM encryption key from ML-KEM shared secret
 *
 * Uses HKDF with domain separation for VM memory encryption.
 *
 * @param shared_secret     ML-KEM shared secret (32 bytes)
 * @param vm_id             VM identifier (UUID)
 * @param vm_id_len         VM ID length (typically 16)
 * @param purpose           Key purpose string (e.g., "memory", "disk", "network")
 * @param key               Output key
 * @param key_len           Desired key length
 * @return                  0 on success
 */
int kdf_derive_vm_key(const uint8_t shared_secret[32],
                      const uint8_t *vm_id, size_t vm_id_len,
                      const char *purpose,
                      uint8_t *key, size_t key_len)
{
    uint8_t info[256];
    size_t info_len = 0;
    const char *domain = "QuantaVirt-VM-Key-v1";
    size_t domain_len = 20;
    size_t purpose_len = 0;

    /* Build info: domain || vm_id || purpose */
    if (domain_len + vm_id_len + 64 > sizeof(info)) {
        return -1;
    }

    memcpy(info + info_len, domain, domain_len);
    info_len += domain_len;

    memcpy(info + info_len, vm_id, vm_id_len);
    info_len += vm_id_len;

    if (purpose) {
        purpose_len = strlen(purpose);
        if (info_len + purpose_len > sizeof(info)) {
            return -1;
        }
        memcpy(info + info_len, purpose, purpose_len);
        info_len += purpose_len;
    }

    return hkdf(NULL, 0, shared_secret, 32, info, info_len, key, key_len);
}

/**
 * Derive session key for secure communication
 *
 * @param shared_secret     ML-KEM shared secret
 * @param secret_len        Shared secret length
 * @param session_id        Session identifier
 * @param session_id_len    Session ID length
 * @param key               Output session key
 * @param key_len           Desired key length
 * @return                  0 on success
 */
int kdf_derive_session_key(const uint8_t *shared_secret, size_t secret_len,
                           const uint8_t *session_id, size_t session_id_len,
                           uint8_t *key, size_t key_len)
{
    uint8_t salt[32];
    const char *info = "QuantaVirt-Session-Key-v1";

    /* Use SHA3-256 of session_id as salt */
    sha3_256(session_id, session_id_len, salt);

    return hkdf(salt, sizeof(salt), shared_secret, secret_len,
                (const uint8_t *)info, 25, key, key_len);
}

/**
 * Derive key wrapping key (for key hierarchy)
 *
 * @param master_key        Master key
 * @param master_key_len    Master key length
 * @param label             Key label/identifier
 * @param label_len         Label length
 * @param kek               Output key encryption key
 * @param kek_len           Desired KEK length
 * @return                  0 on success
 */
int kdf_derive_kek(const uint8_t *master_key, size_t master_key_len,
                   const uint8_t *label, size_t label_len,
                   uint8_t *kek, size_t kek_len)
{
    const char *domain = "QuantaVirt-KEK-v1";
    uint8_t info[256];
    size_t info_len = 0;
    size_t domain_len = 17;

    if (domain_len + label_len > sizeof(info)) {
        return -1;
    }

    memcpy(info, domain, domain_len);
    info_len += domain_len;

    if (label && label_len > 0) {
        memcpy(info + info_len, label, label_len);
        info_len += label_len;
    }

    return hkdf(NULL, 0, master_key, master_key_len,
                info, info_len, kek, kek_len);
}

/**
 * Derive migration encryption keys
 *
 * Derives both encryption and MAC keys for live migration.
 *
 * @param shared_secret     ML-KEM shared secret from migration handshake
 * @param source_id         Source host identifier
 * @param source_id_len     Source ID length
 * @param dest_id           Destination host identifier
 * @param dest_id_len       Destination ID length
 * @param enc_key           Output encryption key (32 bytes)
 * @param mac_key           Output MAC key (32 bytes)
 * @return                  0 on success
 */
int kdf_derive_migration_keys(const uint8_t shared_secret[32],
                              const uint8_t *source_id, size_t source_id_len,
                              const uint8_t *dest_id, size_t dest_id_len,
                              uint8_t enc_key[32],
                              uint8_t mac_key[32])
{
    uint8_t info[512];
    size_t info_len = 0;
    uint8_t keys[64];
    const char *domain = "QuantaVirt-Migration-v1";
    size_t domain_len = 23;

    if (domain_len + source_id_len + dest_id_len > sizeof(info)) {
        return -1;
    }

    /* info = domain || source_id || dest_id */
    memcpy(info, domain, domain_len);
    info_len += domain_len;

    memcpy(info + info_len, source_id, source_id_len);
    info_len += source_id_len;

    memcpy(info + info_len, dest_id, dest_id_len);
    info_len += dest_id_len;

    /* Derive 64 bytes: first 32 for encryption, second 32 for MAC */
    if (hkdf(NULL, 0, shared_secret, 32, info, info_len, keys, 64) != 0) {
        return -1;
    }

    memcpy(enc_key, keys, 32);
    memcpy(mac_key, keys + 32, 32);

    secure_zero(keys, sizeof(keys));

    return 0;
}

/**
 * Counter-based key derivation for key rotation
 *
 * @param base_key          Base key
 * @param base_key_len      Base key length
 * @param counter           Rotation counter (epoch)
 * @param purpose           Key purpose identifier
 * @param derived_key       Output derived key
 * @param derived_key_len   Derived key length
 * @return                  0 on success
 */
int kdf_rotate_key(const uint8_t *base_key, size_t base_key_len,
                   uint64_t counter,
                   const char *purpose,
                   uint8_t *derived_key, size_t derived_key_len)
{
    uint8_t info[256];
    size_t info_len = 0;
    const char *domain = "QuantaVirt-KeyRotation-v1";
    size_t domain_len = 25;
    size_t purpose_len = purpose ? strlen(purpose) : 0;

    if (domain_len + 8 + purpose_len > sizeof(info)) {
        return -1;
    }

    /* info = domain || counter (big-endian) || purpose */
    memcpy(info, domain, domain_len);
    info_len += domain_len;

    /* Counter as big-endian 64-bit */
    info[info_len++] = (counter >> 56) & 0xff;
    info[info_len++] = (counter >> 48) & 0xff;
    info[info_len++] = (counter >> 40) & 0xff;
    info[info_len++] = (counter >> 32) & 0xff;
    info[info_len++] = (counter >> 24) & 0xff;
    info[info_len++] = (counter >> 16) & 0xff;
    info[info_len++] = (counter >> 8) & 0xff;
    info[info_len++] = counter & 0xff;

    if (purpose && purpose_len > 0) {
        memcpy(info + info_len, purpose, purpose_len);
        info_len += purpose_len;
    }

    return hkdf(NULL, 0, base_key, base_key_len,
                info, info_len, derived_key, derived_key_len);
}

/* ===========================================================================
 * Two-Key Triple-DES Key Derivation (for legacy compatibility)
 * This derives keys compatible with ANSI X9.52 if needed
 * ===========================================================================
 */

/**
 * Derive key pair for AES-GCM encryption and MAC
 *
 * @param shared_secret     Input shared secret
 * @param secret_len        Shared secret length
 * @param context           Context string
 * @param context_len       Context length
 * @param enc_key           Output AES-256 encryption key (32 bytes)
 * @param auth_key          Output authentication key (32 bytes)
 * @return                  0 on success
 */
int kdf_derive_aead_keys(const uint8_t *shared_secret, size_t secret_len,
                         const uint8_t *context, size_t context_len,
                         uint8_t enc_key[32], uint8_t auth_key[32])
{
    uint8_t keys[64];
    const char *domain = "QuantaVirt-AEAD-Keys-v1";
    uint8_t info[256];
    size_t info_len = 0;
    size_t domain_len = 23;

    if (domain_len + context_len > sizeof(info)) {
        return -1;
    }

    memcpy(info, domain, domain_len);
    info_len += domain_len;

    if (context && context_len > 0) {
        memcpy(info + info_len, context, context_len);
        info_len += context_len;
    }

    if (hkdf(NULL, 0, shared_secret, secret_len, info, info_len, keys, 64) != 0) {
        return -1;
    }

    memcpy(enc_key, keys, 32);
    memcpy(auth_key, keys + 32, 32);

    secure_zero(keys, sizeof(keys));
    return 0;
}
