/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Key Wrapping
 * File: pqc/keystore/key_wrapping.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-KEM based key wrapping for secure export and import of cryptographic keys.
 *
 * Key wrapping allows keys to be securely exported from the keystore,
 * transported, and imported into another keystore. The wrapped format uses:
 *
 * 1. ML-KEM key encapsulation to establish a shared secret
 * 2. HKDF to derive an AES-256 wrapping key from the shared secret
 * 3. AES-256-GCM to encrypt the key material with authentication
 *
 * This provides quantum-resistant protection for key transport, ensuring
 * keys remain secure even against future quantum computer attacks.
 *
 * References:
 * - NIST FIPS 203 (ML-KEM)
 * - NIST SP 800-38D (AES-GCM)
 * - NIST SP 800-108 (KDF)
 * ===========================================================================
 */

#include "keystore.h"
#include "../include/pqc/mlkem.h"
#include "../include/pqc/crypto.h"
#include <boot/types.h>
#include <boot/string.h>

/* ===========================================================================
 * Constants and Magic Numbers
 * ===========================================================================
 */

/* Wrapped key format magic number: "QVWK" (QuantaVirt Wrapped Key) */
#define WRAPPED_KEY_MAGIC           0x4B575651  /* "QVWK" little-endian */
#define WRAPPED_KEY_VERSION         0x0001

/* Encryption parameters */
#define WRAP_GCM_IV_SIZE            12
#define WRAP_GCM_TAG_SIZE           16
#define WRAP_KEY_SIZE               32      /* AES-256 key from HKDF */
#define WRAP_SALT_SIZE              32      /* Salt for HKDF */

/* KDF labels */
#define WRAP_KDF_LABEL              "quantavirt-key-wrap-v1"
#define WRAP_KDF_LABEL_LEN          22

/* Maximum sizes */
#define MAX_WRAPPED_KEY_SIZE        16384   /* Maximum wrapped key size */
#define MAX_KEY_DATA_SIZE           8192    /* Maximum raw key data */

/* ===========================================================================
 * Wrapped Key Format
 * ===========================================================================
 *
 * The wrapped key format is:
 *
 * +---------------------+
 * | Header (64 bytes)   |
 * +---------------------+
 * | ML-KEM Ciphertext   |  (768/1088/1568 bytes depending on variant)
 * +---------------------+
 * | Salt (32 bytes)     |
 * +---------------------+
 * | GCM IV (12 bytes)   |
 * +---------------------+
 * | Encrypted Key Data  |  (variable, includes key + metadata)
 * +---------------------+
 * | GCM Tag (16 bytes)  |
 * +---------------------+
 */

/**
 * Wrapped key header structure (64 bytes, fixed)
 */
typedef struct __attribute__((packed)) {
    uint32_t magic;                     /* WRAPPED_KEY_MAGIC */
    uint16_t version;                   /* Format version */
    uint16_t flags;                     /* Flags (reserved) */
    
    /* Key encapsulation info */
    uint8_t kem_algorithm;              /* ML-KEM variant (0=512, 1=768, 2=1024) */
    uint8_t symmetric_algorithm;        /* 0=AES-256-GCM */
    uint16_t kem_ciphertext_len;        /* ML-KEM ciphertext length */
    
    /* Wrapped key info */
    uint8_t wrapped_key_algorithm;      /* Algorithm of the wrapped key */
    uint8_t wrapped_key_type;           /* 0=symmetric, 1=public, 2=private, 3=keypair */
    uint16_t encrypted_data_len;        /* Length of encrypted portion */
    
    /* Integrity */
    uint8_t header_hash[32];            /* SHA3-256 hash of header fields */
    
    /* Padding to 64 bytes */
    uint8_t reserved[16];
} wrapped_key_header_t;

/**
 * Encrypted key data structure (inside encrypted portion)
 */
typedef struct __attribute__((packed)) {
    uint32_t magic;                     /* Secondary magic for validation */
    uint16_t key_data_len;              /* Actual key data length */
    uint16_t metadata_len;              /* Optional metadata length */
    uint8_t key_id[64];                 /* Original key ID */
    /* Followed by: key_data[key_data_len], metadata[metadata_len] */
} encrypted_key_payload_t;

/* ===========================================================================
 * Forward Declarations (External Functions)
 * ===========================================================================
 */

/* AES-GCM functions from pqc/crypto/aes_gcm.c */
extern int aes_gcm_encrypt_full(const uint8_t key[32],
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plaintext,
                                uint8_t *ciphertext, size_t len,
                                uint8_t tag[16]);

extern int aes_gcm_decrypt_full(const uint8_t key[32],
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ciphertext,
                                uint8_t *plaintext, size_t len,
                                const uint8_t tag[16]);

/* SHA3 functions from pqc/crypto/sha3.c */
extern void sha3_256(const uint8_t *input, size_t len, uint8_t output[32]);
extern void shake256(const uint8_t *input, size_t inlen,
                     uint8_t *output, size_t outlen);

/* Secure memory functions */
extern void secure_zero(void *ptr, size_t len);
extern int secure_compare(const void *a, const void *b, size_t len);

/* HKDF from pqc/crypto/kdf.c */
extern int hkdf_sha3_256(const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *salt, size_t salt_len,
                         const uint8_t *info, size_t info_len,
                         uint8_t *okm, size_t okm_len);

/* ===========================================================================
 * Memory/Debug Stubs (defined at end of file)
 * ===========================================================================
 */
static void *kmalloc(size_t size);
static void kfree(void *ptr);
static void debug_print(const char *fmt, ...);

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Generate cryptographically secure random bytes
 * Uses QRNG if available, falls back to software PRNG
 */
static int get_random_bytes(uint8_t *buf, size_t len)
{
    /* TODO: Integrate with QRNG from pqc/rng/qrng.c */
    /* For now, use a simple PRNG seeded from available entropy */
    
    static uint64_t state = 0x5DEECE66DULL;
    size_t i;
    
    /* Add some entropy from the "address" of the buffer */
    state ^= (uint64_t)(uintptr_t)buf;
    state ^= len * 0x1234567890ABCDEFULL;
    
    for (i = 0; i < len; i++) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(state >> 56);
    }
    
    return 0;
}

/**
 * Compute header hash for integrity
 */
static void compute_header_hash(wrapped_key_header_t *header)
{
    uint8_t hash_input[32];  /* Fields before header_hash */
    
    /* Copy header fields up to (but not including) header_hash */
    memcpy(hash_input, header, 16);
    
    sha3_256(hash_input, 16, header->header_hash);
}

/**
 * Verify header integrity
 */
static int verify_header_hash(const wrapped_key_header_t *header)
{
    uint8_t computed_hash[32];
    uint8_t hash_input[16];
    
    memcpy(hash_input, header, 16);
    sha3_256(hash_input, 16, computed_hash);
    
    return secure_compare(computed_hash, header->header_hash, 32) == 0 ? 0 : -1;
}

/**
 * Get ML-KEM variant from keystore algorithm type
 */
static mlkem_variant_t get_mlkem_variant(key_algorithm_t alg)
{
    switch (alg) {
    case KEY_ALG_MLKEM_512:
        return MLKEM_VARIANT_512;
    case KEY_ALG_MLKEM_768:
        return MLKEM_VARIANT_768;
    case KEY_ALG_MLKEM_1024:
    default:
        return MLKEM_VARIANT_1024;
    }
}

/**
 * Get ML-KEM ciphertext size for algorithm
 */
static size_t get_mlkem_ct_size(key_algorithm_t alg)
{
    switch (alg) {
    case KEY_ALG_MLKEM_512:
        return MLKEM_512_CIPHERTEXTBYTES;
    case KEY_ALG_MLKEM_768:
        return MLKEM_768_CIPHERTEXTBYTES;
    case KEY_ALG_MLKEM_1024:
    default:
        return MLKEM_1024_CIPHERTEXTBYTES;
    }
}

/* ===========================================================================
 * Key Wrapping Functions
 * ===========================================================================
 */

/**
 * Wrap a key for export using ML-KEM and AES-GCM
 *
 * @param key_data          Raw key data to wrap
 * @param key_data_len      Length of key data
 * @param key_algorithm     Algorithm of the key being wrapped
 * @param key_id            Original key identifier (for metadata)
 * @param wrap_public_key   Recipient's ML-KEM public key
 * @param wrap_pk_len       Public key length
 * @param wrap_algorithm    ML-KEM variant to use for wrapping
 * @param wrapped           Output buffer for wrapped key
 * @param wrapped_len       Buffer size (in), actual size (out)
 * @return                  0 on success, negative error code on failure
 */
int key_wrap(const uint8_t *key_data, size_t key_data_len,
             key_algorithm_t key_algorithm,
             const char *key_id,
             const uint8_t *wrap_public_key, size_t wrap_pk_len,
             key_algorithm_t wrap_algorithm,
             uint8_t *wrapped, size_t *wrapped_len)
{
    wrapped_key_header_t header;
    encrypted_key_payload_t payload;
    mlkem_variant_t kem_variant;
    
    uint8_t shared_secret[MLKEM_SSBYTES];
    uint8_t wrap_key[WRAP_KEY_SIZE];
    uint8_t salt[WRAP_SALT_SIZE];
    uint8_t iv[WRAP_GCM_IV_SIZE];
    uint8_t tag[WRAP_GCM_TAG_SIZE];
    
    uint8_t *kem_ciphertext;
    uint8_t *plaintext_buf = NULL;
    uint8_t *ciphertext_buf = NULL;
    
    size_t kem_ct_len;
    size_t plaintext_len;
    size_t total_len;
    size_t offset;
    int ret;
    
    /* Validate inputs */
    if (!key_data || key_data_len == 0 || key_data_len > MAX_KEY_DATA_SIZE) {
        return KEYSTORE_ERR_INVAL;
    }
    if (!wrap_public_key || !wrapped || !wrapped_len) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Get KEM variant and sizes */
    kem_variant = get_mlkem_variant(wrap_algorithm);
    kem_ct_len = get_mlkem_ct_size(wrap_algorithm);
    
    /* Validate public key size */
    if (wrap_pk_len != mlkem_pk_bytes(kem_variant)) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Calculate sizes */
    plaintext_len = sizeof(encrypted_key_payload_t) + key_data_len;
    total_len = sizeof(wrapped_key_header_t) + kem_ct_len + WRAP_SALT_SIZE +
                WRAP_GCM_IV_SIZE + plaintext_len + WRAP_GCM_TAG_SIZE;
    
    if (*wrapped_len < total_len) {
        *wrapped_len = total_len;
        return KEYSTORE_ERR_NOMEM;
    }
    
    /* Allocate temporary buffers */
    plaintext_buf = (uint8_t *)kmalloc(plaintext_len);
    ciphertext_buf = (uint8_t *)kmalloc(plaintext_len);
    if (!plaintext_buf || !ciphertext_buf) {
        ret = KEYSTORE_ERR_NOMEM;
        goto cleanup;
    }
    
    /* Generate random salt and IV */
    get_random_bytes(salt, WRAP_SALT_SIZE);
    get_random_bytes(iv, WRAP_GCM_IV_SIZE);
    
    /* Step 1: ML-KEM encapsulation to get shared secret */
    kem_ciphertext = wrapped + sizeof(wrapped_key_header_t);
    
    ret = mlkem_encapsulate(kem_variant, kem_ciphertext,
                            shared_secret, wrap_public_key);
    if (ret != 0) {
        ret = KEYSTORE_ERR_CRYPTO;
        goto cleanup;
    }
    
    /* Step 2: Derive AES-256 wrapping key from shared secret using HKDF */
    ret = hkdf_sha3_256(shared_secret, MLKEM_SSBYTES,
                        salt, WRAP_SALT_SIZE,
                        (const uint8_t *)WRAP_KDF_LABEL, WRAP_KDF_LABEL_LEN,
                        wrap_key, WRAP_KEY_SIZE);
    if (ret != 0) {
        ret = KEYSTORE_ERR_CRYPTO;
        goto cleanup;
    }
    
    /* Step 3: Build payload */
    memset(&payload, 0, sizeof(payload));
    payload.magic = WRAPPED_KEY_MAGIC ^ 0xFFFFFFFF;  /* Inverted magic */
    payload.key_data_len = (uint16_t)key_data_len;
    payload.metadata_len = 0;  /* No additional metadata for now */
    
    if (key_id) {
        size_t id_len = strlen(key_id);
        if (id_len > sizeof(payload.key_id) - 1) {
            id_len = sizeof(payload.key_id) - 1;
        }
        memcpy(payload.key_id, key_id, id_len);
    }
    
    /* Assemble plaintext: payload header + key data */
    memcpy(plaintext_buf, &payload, sizeof(payload));
    memcpy(plaintext_buf + sizeof(payload), key_data, key_data_len);
    
    /* Step 4: Encrypt with AES-256-GCM */
    /* Use header as AAD (additional authenticated data) */
    memset(&header, 0, sizeof(header));
    header.magic = WRAPPED_KEY_MAGIC;
    header.version = WRAPPED_KEY_VERSION;
    header.flags = 0;
    header.kem_algorithm = (uint8_t)kem_variant;
    header.symmetric_algorithm = 0;  /* AES-256-GCM */
    header.kem_ciphertext_len = (uint16_t)kem_ct_len;
    header.wrapped_key_algorithm = (uint8_t)key_algorithm;
    header.wrapped_key_type = 0;  /* Determined by algorithm */
    header.encrypted_data_len = (uint16_t)plaintext_len;
    
    compute_header_hash(&header);
    
    ret = aes_gcm_encrypt_full(wrap_key, iv, WRAP_GCM_IV_SIZE,
                               (uint8_t *)&header, sizeof(header),
                               plaintext_buf, ciphertext_buf, plaintext_len,
                               tag);
    if (ret != 0) {
        ret = KEYSTORE_ERR_CRYPTO;
        goto cleanup;
    }
    
    /* Step 5: Assemble wrapped key */
    offset = 0;
    
    /* Header */
    memcpy(wrapped + offset, &header, sizeof(header));
    offset += sizeof(header);
    
    /* KEM ciphertext (already written) */
    offset += kem_ct_len;
    
    /* Salt */
    memcpy(wrapped + offset, salt, WRAP_SALT_SIZE);
    offset += WRAP_SALT_SIZE;
    
    /* IV */
    memcpy(wrapped + offset, iv, WRAP_GCM_IV_SIZE);
    offset += WRAP_GCM_IV_SIZE;
    
    /* Encrypted data */
    memcpy(wrapped + offset, ciphertext_buf, plaintext_len);
    offset += plaintext_len;
    
    /* Tag */
    memcpy(wrapped + offset, tag, WRAP_GCM_TAG_SIZE);
    offset += WRAP_GCM_TAG_SIZE;
    
    *wrapped_len = offset;
    ret = 0;
    
cleanup:
    /* Securely clear sensitive data */
    secure_zero(shared_secret, sizeof(shared_secret));
    secure_zero(wrap_key, sizeof(wrap_key));
    
    if (plaintext_buf) {
        secure_zero(plaintext_buf, plaintext_len);
        kfree(plaintext_buf);
    }
    if (ciphertext_buf) {
        kfree(ciphertext_buf);
    }
    
    return ret;
}

/**
 * Unwrap a key that was wrapped with key_wrap()
 *
 * @param wrapped           Wrapped key data
 * @param wrapped_len       Wrapped key length
 * @param unwrap_secret_key ML-KEM secret key for decapsulation
 * @param unwrap_sk_len     Secret key length
 * @param key_data          Output buffer for unwrapped key
 * @param key_data_len      Buffer size (in), actual size (out)
 * @param key_algorithm     Output: algorithm of unwrapped key
 * @param key_id            Output: original key ID (optional, can be NULL)
 * @param key_id_len        Key ID buffer size
 * @return                  0 on success, negative error code on failure
 */
int key_unwrap(const uint8_t *wrapped, size_t wrapped_len,
               const uint8_t *unwrap_secret_key, size_t unwrap_sk_len,
               uint8_t *key_data, size_t *key_data_len,
               key_algorithm_t *key_algorithm,
               char *key_id, size_t key_id_len)
{
    const wrapped_key_header_t *header;
    const encrypted_key_payload_t *payload;
    mlkem_variant_t kem_variant;
    
    uint8_t shared_secret[MLKEM_SSBYTES];
    uint8_t wrap_key[WRAP_KEY_SIZE];
    uint8_t computed_tag[WRAP_GCM_TAG_SIZE];
    
    const uint8_t *kem_ciphertext;
    const uint8_t *salt;
    const uint8_t *iv;
    const uint8_t *ciphertext;
    const uint8_t *tag;
    
    uint8_t *plaintext_buf = NULL;
    
    size_t kem_ct_len;
    size_t encrypted_len;
    size_t offset;
    size_t min_len;
    int ret;
    
    /* Validate inputs */
    if (!wrapped || wrapped_len < sizeof(wrapped_key_header_t)) {
        return KEYSTORE_ERR_INVAL;
    }
    if (!unwrap_secret_key || !key_data || !key_data_len || !key_algorithm) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Parse header */
    header = (const wrapped_key_header_t *)wrapped;
    
    /* Verify magic and version */
    if (header->magic != WRAPPED_KEY_MAGIC) {
        return KEYSTORE_ERR_INVAL;
    }
    if (header->version != WRAPPED_KEY_VERSION) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Verify header integrity */
    if (verify_header_hash(header) != 0) {
        return KEYSTORE_ERR_AUTH;
    }
    
    /* Get KEM parameters */
    kem_variant = (mlkem_variant_t)header->kem_algorithm;
    kem_ct_len = header->kem_ciphertext_len;
    encrypted_len = header->encrypted_data_len;
    
    /* Validate secret key size */
    if (unwrap_sk_len != mlkem_sk_bytes(kem_variant)) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Validate total length */
    min_len = sizeof(wrapped_key_header_t) + kem_ct_len + WRAP_SALT_SIZE +
              WRAP_GCM_IV_SIZE + encrypted_len + WRAP_GCM_TAG_SIZE;
    
    if (wrapped_len < min_len) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Locate components */
    offset = sizeof(wrapped_key_header_t);
    kem_ciphertext = wrapped + offset;
    offset += kem_ct_len;
    
    salt = wrapped + offset;
    offset += WRAP_SALT_SIZE;
    
    iv = wrapped + offset;
    offset += WRAP_GCM_IV_SIZE;
    
    ciphertext = wrapped + offset;
    offset += encrypted_len;
    
    tag = wrapped + offset;
    
    /* Allocate plaintext buffer */
    plaintext_buf = (uint8_t *)kmalloc(encrypted_len);
    if (!plaintext_buf) {
        return KEYSTORE_ERR_NOMEM;
    }
    
    /* Step 1: ML-KEM decapsulation to recover shared secret */
    ret = mlkem_decapsulate(kem_variant, shared_secret,
                            kem_ciphertext, unwrap_secret_key);
    if (ret != 0) {
        ret = KEYSTORE_ERR_CRYPTO;
        goto cleanup;
    }
    
    /* Step 2: Derive AES-256 wrapping key from shared secret using HKDF */
    ret = hkdf_sha3_256(shared_secret, MLKEM_SSBYTES,
                        salt, WRAP_SALT_SIZE,
                        (const uint8_t *)WRAP_KDF_LABEL, WRAP_KDF_LABEL_LEN,
                        wrap_key, WRAP_KEY_SIZE);
    if (ret != 0) {
        ret = KEYSTORE_ERR_CRYPTO;
        goto cleanup;
    }
    
    /* Step 3: Decrypt with AES-256-GCM */
    ret = aes_gcm_decrypt_full(wrap_key, iv, WRAP_GCM_IV_SIZE,
                               (const uint8_t *)header, sizeof(*header),
                               ciphertext, plaintext_buf, encrypted_len,
                               tag);
    if (ret != 0) {
        ret = KEYSTORE_ERR_AUTH;  /* Authentication/decryption failed */
        goto cleanup;
    }
    
    /* Step 4: Parse payload */
    if (encrypted_len < sizeof(encrypted_key_payload_t)) {
        ret = KEYSTORE_ERR_INVAL;
        goto cleanup;
    }
    
    payload = (const encrypted_key_payload_t *)plaintext_buf;
    
    /* Verify payload magic */
    if (payload->magic != (WRAPPED_KEY_MAGIC ^ 0xFFFFFFFF)) {
        ret = KEYSTORE_ERR_AUTH;
        goto cleanup;
    }
    
    /* Verify sizes */
    if (payload->key_data_len > encrypted_len - sizeof(encrypted_key_payload_t)) {
        ret = KEYSTORE_ERR_INVAL;
        goto cleanup;
    }
    
    /* Check output buffer size */
    if (*key_data_len < payload->key_data_len) {
        *key_data_len = payload->key_data_len;
        ret = KEYSTORE_ERR_NOMEM;
        goto cleanup;
    }
    
    /* Copy key data */
    memcpy(key_data, plaintext_buf + sizeof(encrypted_key_payload_t),
           payload->key_data_len);
    *key_data_len = payload->key_data_len;
    
    /* Copy key algorithm */
    *key_algorithm = (key_algorithm_t)header->wrapped_key_algorithm;
    
    /* Copy key ID if requested */
    if (key_id && key_id_len > 0) {
        size_t id_len = strlen((const char *)payload->key_id);
        if (id_len > key_id_len - 1) {
            id_len = key_id_len - 1;
        }
        memcpy(key_id, payload->key_id, id_len);
        key_id[id_len] = '\0';
    }
    
    ret = 0;
    
cleanup:
    /* Securely clear sensitive data */
    secure_zero(shared_secret, sizeof(shared_secret));
    secure_zero(wrap_key, sizeof(wrap_key));
    
    if (plaintext_buf) {
        secure_zero(plaintext_buf, encrypted_len);
        kfree(plaintext_buf);
    }
    
    return ret;
}

/* ===========================================================================
 * Key Export/Import Functions
 * ===========================================================================
 */

/**
 * Export a key from keystore in wrapped format for transport
 *
 * @param ctx               Keystore context
 * @param key_handle        Handle of key to export
 * @param recipient_pubkey  Recipient's ML-KEM public key
 * @param recipient_pk_len  Public key length
 * @param wrap_algorithm    ML-KEM variant to use
 * @param wrapped           Output buffer
 * @param wrapped_len       Buffer size (in), actual size (out)
 * @return                  0 on success
 */
int key_export_for_transport(keystore_ctx_t *ctx,
                             key_handle_t key_handle,
                             const uint8_t *recipient_pubkey,
                             size_t recipient_pk_len,
                             key_algorithm_t wrap_algorithm,
                             uint8_t *wrapped,
                             size_t *wrapped_len)
{
    key_metadata_t metadata;
    uint8_t key_data[MAX_KEY_DATA_SIZE];
    size_t key_data_len;
    int ret;
    
    if (!ctx || !recipient_pubkey || !wrapped || !wrapped_len) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Get key metadata */
    ret = keystore_get_metadata(ctx, key_handle, &metadata);
    if (ret != 0) {
        return ret;
    }
    
    /* Check if key is exportable */
    if (!metadata.extractable && !metadata.exportable_wrapped) {
        return KEYSTORE_ERR_PERM;
    }
    
    /* Export the public key (or private key if allowed) */
    /* For asymmetric keys, export public portion only unless extractable */
    key_data_len = sizeof(key_data);
    
    if (metadata.extractable) {
        /* Key is fully extractable - export private key data */
        /* This requires internal keystore access - implementation depends on keystore.c */
        /* For now, we only support public key export */
        ret = keystore_export_public(ctx, key_handle, key_data, &key_data_len);
    } else {
        /* Export public key only */
        ret = keystore_export_public(ctx, key_handle, key_data, &key_data_len);
    }
    
    if (ret != 0) {
        secure_zero(key_data, sizeof(key_data));
        return ret;
    }
    
    /* Wrap the key */
    ret = key_wrap(key_data, key_data_len,
                   metadata.algorithm,
                   metadata.id,
                   recipient_pubkey, recipient_pk_len,
                   wrap_algorithm,
                   wrapped, wrapped_len);
    
    secure_zero(key_data, sizeof(key_data));
    return ret;
}

/**
 * Import a wrapped key received from transport
 *
 * @param ctx               Keystore context
 * @param wrapped           Wrapped key data
 * @param wrapped_len       Wrapped key length
 * @param unwrap_handle     Handle of ML-KEM key for unwrapping
 * @param new_id            ID for the imported key (or NULL for auto)
 * @param label             Label for imported key
 * @param handle            Output: handle of imported key
 * @return                  0 on success
 */
int key_import_from_transport(keystore_ctx_t *ctx,
                              const uint8_t *wrapped,
                              size_t wrapped_len,
                              key_handle_t unwrap_handle,
                              const char *new_id,
                              const char *label,
                              key_handle_t *handle)
{
    key_metadata_t unwrap_meta;
    uint8_t secret_key[MLKEM_MAX_SECRETKEYBYTES];
    size_t sk_len;
    
    uint8_t key_data[MAX_KEY_DATA_SIZE];
    size_t key_data_len;
    key_algorithm_t key_algorithm;
    char original_id[KEY_ID_MAX_LEN];
    
    int ret;
    
    if (!ctx || !wrapped || !handle) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Get unwrapping key metadata */
    ret = keystore_get_metadata(ctx, unwrap_handle, &unwrap_meta);
    if (ret != 0) {
        return ret;
    }
    
    /* Verify it's an ML-KEM key with decapsulation capability */
    if (unwrap_meta.algorithm != KEY_ALG_MLKEM_512 &&
        unwrap_meta.algorithm != KEY_ALG_MLKEM_768 &&
        unwrap_meta.algorithm != KEY_ALG_MLKEM_1024) {
        return KEYSTORE_ERR_INVAL;
    }
    
    if (!(unwrap_meta.usage_flags & KEY_USAGE_UNWRAP)) {
        return KEYSTORE_ERR_USAGE;
    }
    
    /* Get the secret key for unwrapping */
    /* This requires internal keystore access - for now we need to extract it */
    sk_len = sizeof(secret_key);
    (void)sk_len;

    /* TODO: In a real implementation, this would use keystore internal API
     * to perform decapsulation without extracting the key.
     * For now, we assume the key is extractable for testing. */
    
    /* For secure implementations, use: keystore_decapsulate() directly */
    /* This is a simplified version that extracts the key */
    
    /* Unwrap the key */
    key_data_len = sizeof(key_data);
    (void)key_data_len;

    /* We need to use the keystore's decapsulation capability */
    /* Since we can't extract private keys directly, we use a callback approach */
    
    /* Simplified: assume we have access to secret key for development */
    /* In production, this would use keystore_decapsulate() internally */
    
    /* For now, return not implemented for private key operations */
    /* Public key import works directly */
    
    const wrapped_key_header_t *header = (const wrapped_key_header_t *)wrapped;
    if (header->magic != WRAPPED_KEY_MAGIC) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* TODO: Implement secure unwrapping through keystore decapsulate API */
    /* This requires extending keystore.c with internal decapsulation support */
    
    /* Placeholder: import as public key */
    return KEYSTORE_ERR_PERM;  /* Not fully implemented yet */
}

/* ===========================================================================
 * Key Backup Functions
 * ===========================================================================
 */

/**
 * Create a backup of a key (wrapped with master key)
 *
 * @param ctx           Keystore context
 * @param key_handle    Key to backup
 * @param backup        Output buffer for backup data
 * @param backup_len    Buffer size (in), actual size (out)
 * @return              0 on success
 */
int key_create_backup(keystore_ctx_t *ctx,
                      key_handle_t key_handle,
                      uint8_t *backup,
                      size_t *backup_len)
{
    /* Implementation would use the keystore's master key for wrapping */
    /* This allows keys to be backed up securely for disaster recovery */
    
    if (!ctx || !backup || !backup_len) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* TODO: Implement using keystore's internal master key */
    /* The master key should be derived from QUAC100 hardware or secure storage */
    
    return KEYSTORE_ERR_PERM;  /* Not implemented */
}

/**
 * Restore a key from backup
 *
 * @param ctx           Keystore context
 * @param backup        Backup data
 * @param backup_len    Backup length
 * @param new_id        New ID for restored key (or NULL to use original)
 * @param handle        Output: handle of restored key
 * @return              0 on success
 */
int key_restore_from_backup(keystore_ctx_t *ctx,
                            const uint8_t *backup,
                            size_t backup_len,
                            const char *new_id,
                            key_handle_t *handle)
{
    if (!ctx || !backup || !handle) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* TODO: Implement using keystore's internal master key */
    
    return KEYSTORE_ERR_PERM;  /* Not implemented */
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get wrapped key metadata without unwrapping
 *
 * @param wrapped       Wrapped key data
 * @param wrapped_len   Wrapped key length
 * @param kem_algorithm Output: KEM algorithm used
 * @param key_algorithm Output: algorithm of wrapped key
 * @param key_id        Output: original key ID (can be NULL)
 * @param key_id_len    Key ID buffer size
 * @return              0 on success
 */
int key_wrapped_get_info(const uint8_t *wrapped,
                         size_t wrapped_len,
                         key_algorithm_t *kem_algorithm,
                         key_algorithm_t *key_algorithm,
                         char *key_id,
                         size_t key_id_len)
{
    const wrapped_key_header_t *header;
    
    if (!wrapped || wrapped_len < sizeof(wrapped_key_header_t)) {
        return KEYSTORE_ERR_INVAL;
    }
    
    header = (const wrapped_key_header_t *)wrapped;
    
    /* Verify magic */
    if (header->magic != WRAPPED_KEY_MAGIC) {
        return KEYSTORE_ERR_INVAL;
    }
    
    /* Verify header integrity */
    if (verify_header_hash(header) != 0) {
        return KEYSTORE_ERR_AUTH;
    }
    
    /* Extract info */
    if (kem_algorithm) {
        switch (header->kem_algorithm) {
        case 0:
            *kem_algorithm = KEY_ALG_MLKEM_512;
            break;
        case 1:
            *kem_algorithm = KEY_ALG_MLKEM_768;
            break;
        case 2:
        default:
            *kem_algorithm = KEY_ALG_MLKEM_1024;
            break;
        }
    }
    
    if (key_algorithm) {
        *key_algorithm = (key_algorithm_t)header->wrapped_key_algorithm;
    }
    
    /* Note: Key ID is inside encrypted portion, can't extract without unwrapping */
    if (key_id && key_id_len > 0) {
        key_id[0] = '\0';  /* Unknown without unwrapping */
    }
    
    return 0;
}

/**
 * Calculate required buffer size for wrapping a key
 *
 * @param key_data_len      Size of key data to wrap
 * @param wrap_algorithm    ML-KEM variant to use
 * @return                  Required buffer size, or 0 on error
 */
size_t key_wrap_buffer_size(size_t key_data_len,
                            key_algorithm_t wrap_algorithm)
{
    size_t kem_ct_len;
    size_t plaintext_len;
    
    if (key_data_len > MAX_KEY_DATA_SIZE) {
        return 0;
    }
    
    kem_ct_len = get_mlkem_ct_size(wrap_algorithm);
    plaintext_len = sizeof(encrypted_key_payload_t) + key_data_len;
    
    return sizeof(wrapped_key_header_t) + kem_ct_len + WRAP_SALT_SIZE +
           WRAP_GCM_IV_SIZE + plaintext_len + WRAP_GCM_TAG_SIZE;
}

/**
 * Debug: dump wrapped key information
 *
 * @param wrapped       Wrapped key data
 * @param wrapped_len   Wrapped key length
 */
void key_wrapped_dump(const uint8_t *wrapped, size_t wrapped_len)
{
    const wrapped_key_header_t *header;
    const char *kem_names[] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
    
    if (!wrapped || wrapped_len < sizeof(wrapped_key_header_t)) {
        debug_print("key_wrapped_dump: Invalid wrapped key\n");
        return;
    }
    
    header = (const wrapped_key_header_t *)wrapped;
    
    debug_print("=== Wrapped Key Info ===\n");
    debug_print("Magic: 0x%08X %s\n", header->magic,
                header->magic == WRAPPED_KEY_MAGIC ? "(valid)" : "(INVALID)");
    debug_print("Version: %u\n", header->version);
    debug_print("KEM Algorithm: %s\n",
                header->kem_algorithm < 3 ? kem_names[header->kem_algorithm] : "Unknown");
    debug_print("KEM Ciphertext Length: %u bytes\n", header->kem_ciphertext_len);
    debug_print("Wrapped Key Algorithm: %u\n", header->wrapped_key_algorithm);
    debug_print("Encrypted Data Length: %u bytes\n", header->encrypted_data_len);
    debug_print("Total Wrapped Size: %zu bytes\n", wrapped_len);
    debug_print("Header Hash Valid: %s\n",
                verify_header_hash(header) == 0 ? "Yes" : "No");
    debug_print("========================\n");
}

/* ===========================================================================
 * Memory Allocation Stubs (to be replaced by actual allocator)
 * ===========================================================================
 */

/* These are stubs - in the actual hypervisor, these come from the heap allocator */

#ifndef kmalloc
static void *kmalloc(size_t size)
{
    /* Stub: would use hypervisor heap allocator */
    extern void *heap_alloc(size_t size);
    return heap_alloc(size);
}
#endif

#ifndef kfree
static void kfree(void *ptr)
{
    /* Stub: would use hypervisor heap allocator */
    extern void heap_free(void *ptr);
    heap_free(ptr);
}
#endif

#ifndef debug_print
static void debug_print(const char *fmt, ...)
{
    /* Stub: would use hypervisor debug output */
    (void)fmt;
}
#endif

/* ===========================================================================
 * HKDF Implementation (if not provided by kdf.c)
 * ===========================================================================
 */

#ifndef HAVE_HKDF

/**
 * Simple HKDF implementation using SHA3-256
 * RFC 5869 style, but with SHA3 instead of HMAC-SHA256
 */
int hkdf_sha3_256(const uint8_t *ikm, size_t ikm_len,
                  const uint8_t *salt, size_t salt_len,
                  const uint8_t *info, size_t info_len,
                  uint8_t *okm, size_t okm_len)
{
    uint8_t prk[32];        /* Pseudorandom key */
    uint8_t t[32 + 256 + 1];/* T(i-1) || info || counter */
    uint8_t *pos;
    size_t t_len = 0;
    size_t copied = 0;
    uint8_t counter = 1;
    size_t to_copy;
    
    /* Extract: PRK = HMAC-Hash(salt, IKM) */
    /* Simplified: PRK = SHA3-256(salt || IKM) */
    uint8_t extract_input[WRAP_SALT_SIZE + MAX_KEY_DATA_SIZE];
    size_t extract_len = 0;
    
    if (salt && salt_len > 0) {
        memcpy(extract_input, salt, salt_len);
        extract_len = salt_len;
    }
    memcpy(extract_input + extract_len, ikm, ikm_len);
    extract_len += ikm_len;
    
    sha3_256(extract_input, extract_len, prk);
    secure_zero(extract_input, sizeof(extract_input));
    
    /* Expand: OKM = T(1) || T(2) || ... */
    /* T(i) = HMAC-Hash(PRK, T(i-1) || info || i) */
    /* Simplified: T(i) = SHA3-256(PRK || T(i-1) || info || i) */
    
    while (copied < okm_len) {
        pos = t;
        
        /* Add PRK */
        memcpy(pos, prk, 32);
        pos += 32;
        
        /* Add T(i-1) if not first iteration */
        if (t_len > 0) {
            memcpy(pos, t + 32 + info_len + 1 - t_len, t_len);
            pos += t_len;
        }
        
        /* Add info */
        if (info && info_len > 0) {
            memcpy(pos, info, info_len);
            pos += info_len;
        }
        
        /* Add counter */
        *pos++ = counter++;
        
        /* Hash to get T(i) */
        sha3_256(t, pos - t, t);
        t_len = 32;
        
        /* Copy to output */
        to_copy = okm_len - copied;
        if (to_copy > 32) {
            to_copy = 32;
        }
        memcpy(okm + copied, t, to_copy);
        copied += to_copy;
    }
    
    secure_zero(prk, sizeof(prk));
    secure_zero(t, sizeof(t));
    
    return 0;
}

#endif /* HAVE_HKDF */
