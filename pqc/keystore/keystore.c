/*
 * QuantaVirt Hypervisor - PQC Key Storage Implementation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Secure key storage and management for post-quantum cryptographic keys.
 */

#include "keystore.h"
#include "../include/pqc/mlkem.h"
#include "../include/pqc/mldsa.h"
#include "../include/pqc/slhdsa.h"
#include "../include/pqc/crypto.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

/*============================================================================
 * Internal Structures
 *============================================================================*/

/* Key entry in the keystore */
typedef struct key_entry {
    key_handle_t        handle;
    key_metadata_t      metadata;
    
    /* Key material (encrypted in software storage) */
    uint8_t            *public_key;
    size_t              public_key_len;
    uint8_t            *private_key;     /* Encrypted if software storage */
    size_t              private_key_len;
    
    /* For hardware-backed keys */
    uint32_t            hw_slot;
    
    /* Internal state */
    uint64_t            use_count;
    
    /* Linked list */
    struct key_entry   *next;
    struct key_entry   *prev;
} key_entry_t;

/* Keystore context */
struct keystore_ctx {
    keystore_config_t   config;
    
    /* Key storage */
    key_entry_t        *keys_head;
    key_entry_t        *keys_tail;
    uint64_t            key_count;
    uint64_t            next_handle;
    
    /* Statistics */
    keystore_stats_t    stats;
    
    /* Master encryption key for software storage */
    uint8_t             storage_key[32];
    uint8_t             storage_nonce_counter[8];
    
    /* Lock for thread safety (placeholder) */
    int                 lock;
};

/*============================================================================
 * Forward Declarations
 *============================================================================*/

static key_entry_t *find_entry_by_handle(keystore_ctx_t *ctx, key_handle_t handle);
static key_entry_t *find_entry_by_id(keystore_ctx_t *ctx, const char *id);
static void free_entry(key_entry_t *entry);
static int encrypt_private_key(keystore_ctx_t *ctx, key_entry_t *entry);
static int decrypt_private_key(keystore_ctx_t *ctx, key_entry_t *entry,
                               uint8_t *plaintext, size_t *len);
static void generate_key_id(char *id, size_t len);
static uint64_t get_current_time(void);
static size_t get_algorithm_public_key_size(key_algorithm_t alg);
static size_t get_algorithm_private_key_size(key_algorithm_t alg);
static uint32_t get_algorithm_security_level(key_algorithm_t alg);
static int keystore_mlkem_variant(key_algorithm_t alg, mlkem_variant_t *variant);
static int keystore_mldsa_variant(key_algorithm_t alg, mldsa_variant_t *variant);
static int keystore_slhdsa_variant(key_algorithm_t alg, slhdsa_variant_t *variant);
static int keystore_aead_cipher(key_algorithm_t alg, int *cipher);

/*============================================================================
 * Error Strings
 *============================================================================*/

static const char *error_strings[] = {
    [0]  = "Success",
    [1]  = "Out of memory",
    [2]  = "Invalid argument",
    [3]  = "Key not found",
    [4]  = "Key already exists",
    [5]  = "Permission denied",
    [6]  = "Invalid key state",
    [7]  = "Key expired",
    [8]  = "Keystore full",
    [9]  = "Cryptographic error",
    [10] = "Authentication failed",
    [11] = "Hardware error",
    [12] = "Wrapped key error",
    [13] = "Usage not permitted"
};

const char *keystore_strerror(int error)
{
    if (error >= 0)
        return error_strings[0];
    
    int idx = -error;
    if (idx >= (int)(sizeof(error_strings) / sizeof(error_strings[0])))
        return "Unknown error";
    
    return error_strings[idx];
}

/*============================================================================
 * Keystore Lifecycle
 *============================================================================*/

void keystore_default_config(keystore_config_t *config)
{
    if (!config)
        return;
    
    memset(config, 0, sizeof(*config));
    
    config->default_storage = KEY_STORAGE_SOFTWARE;
    config->allow_software_keys = true;
    config->require_hardware_rng = false;
    
    config->master_key_algorithm = KEY_ALG_AES_256;
    /* Master key should be set by caller */
    
    config->quac100_enabled = false;
    config->quac100_key_slots = 0;
    
    config->max_keys = 1024;
    config->max_keys_per_vm = 64;
    
    config->default_key_lifetime = 0;  /* No expiration by default */
    config->auto_rotate_enabled = false;
    config->rotation_interval = 86400 * 30;  /* 30 days */
    
    config->audit_enabled = false;
    config->audit_callback = NULL;
}

keystore_ctx_t *keystore_init(const keystore_config_t *config)
{
    keystore_ctx_t *ctx;
    
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return NULL;
    
    if (config) {
        memcpy(&ctx->config, config, sizeof(*config));
    } else {
        keystore_default_config(&ctx->config);
    }
    
    ctx->keys_head = NULL;
    ctx->keys_tail = NULL;
    ctx->key_count = 0;
    ctx->next_handle = 1;
    
    memset(&ctx->stats, 0, sizeof(ctx->stats));
    
    /* Derive storage key from master key */
    if (ctx->config.master_key_len > 0) {
        /* Derive a 256-bit storage key from the master key via HKDF-SHA3. */
        static const uint8_t storage_info[] = "quantavirt-keystore-storage-key";
        if (crypto_hkdf(NULL, 0,
                        ctx->config.master_key, ctx->config.master_key_len,
                        storage_info, sizeof(storage_info) - 1,
                        ctx->storage_key, sizeof(ctx->storage_key)) != 0) {
            /* Fallback to a truncated copy only if HKDF is unavailable. */
            size_t copy_len = ctx->config.master_key_len;
            if (copy_len > sizeof(ctx->storage_key))
                copy_len = sizeof(ctx->storage_key);
            memcpy(ctx->storage_key, ctx->config.master_key, copy_len);
        }
    } else {
        /* No master key: generate a random storage key from the secure RNG.
         * Fail closed if the secure RNG is unavailable — never protect stored
         * key material with a key from a non-crypto PRNG. */
        if (crypto_random_bytes(ctx->storage_key, sizeof(ctx->storage_key)) != 0) {
            printf("[KEYSTORE] ERROR: secure RNG unavailable; refusing to "
                   "initialize with a weak storage key\n");
            free(ctx);
            return NULL;
        }
    }
    
    memset(ctx->storage_nonce_counter, 0, sizeof(ctx->storage_nonce_counter));
    
    printf("[KEYSTORE] Initialized with max_keys=%u, storage=%d\n",
           ctx->config.max_keys, ctx->config.default_storage);
    
    return ctx;
}

void keystore_shutdown(keystore_ctx_t *ctx)
{
    if (!ctx)
        return;
    
    printf("[KEYSTORE] Shutting down, destroying %lu keys\n", ctx->key_count);
    
    /* Destroy all keys */
    key_entry_t *entry = ctx->keys_head;
    while (entry) {
        key_entry_t *next = entry->next;
        free_entry(entry);
        entry = next;
    }
    
    /* Clear sensitive data */
    memset(ctx->storage_key, 0, sizeof(ctx->storage_key));
    memset(&ctx->config.master_key, 0, sizeof(ctx->config.master_key));
    
    free(ctx);
}

/*============================================================================
 * Key Generation
 *============================================================================*/

int keystore_generate(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    const char *id,
    const char *label,
    uint32_t usage,
    key_storage_t storage,
    key_handle_t *handle)
{
    key_entry_t *entry;
    int ret = 0;
    
    if (!ctx || !handle)
        return KEYSTORE_ERR_INVAL;
    
    if (ctx->key_count >= ctx->config.max_keys)
        return KEYSTORE_ERR_FULL;
    
    /* Check for duplicate ID */
    if (id && find_entry_by_id(ctx, id))
        return KEYSTORE_ERR_EXIST;
    
    /* Allocate entry */
    entry = calloc(1, sizeof(*entry));
    if (!entry)
        return KEYSTORE_ERR_NOMEM;
    
    /* Set up metadata */
    entry->handle = ctx->next_handle++;
    
    if (id) {
        strncpy(entry->metadata.id, id, KEY_ID_MAX_LEN - 1);
    } else {
        generate_key_id(entry->metadata.id, KEY_ID_MAX_LEN);
    }
    
    if (label) {
        strncpy(entry->metadata.label, label, KEY_LABEL_MAX_LEN - 1);
    }
    
    entry->metadata.algorithm = algorithm;
    entry->metadata.usage_flags = usage;
    entry->metadata.state = KEY_STATE_ACTIVE;
    entry->metadata.storage = storage;
    entry->metadata.created_at = get_current_time();
    entry->metadata.activated_at = entry->metadata.created_at;
    entry->metadata.expires_at = ctx->config.default_key_lifetime ?
        entry->metadata.created_at + ctx->config.default_key_lifetime : 0;
    entry->metadata.generation = 1;
    entry->metadata.extractable = false;
    entry->metadata.exportable_wrapped = true;
    entry->metadata.security_level = get_algorithm_security_level(algorithm);
    
    /* Allocate key material buffers */
    entry->public_key_len = get_algorithm_public_key_size(algorithm);
    entry->private_key_len = get_algorithm_private_key_size(algorithm);
    
    if (entry->public_key_len > 0) {
        entry->public_key = calloc(1, entry->public_key_len);
        if (!entry->public_key) {
            ret = KEYSTORE_ERR_NOMEM;
            goto error;
        }
    }
    
    if (entry->private_key_len > 0) {
        /* Allocate extra space for encryption overhead */
        entry->private_key = calloc(1, entry->private_key_len + 32);
        if (!entry->private_key) {
            ret = KEYSTORE_ERR_NOMEM;
            goto error;
        }
    }
    
    /* Generate the key pair (FIPS 203/204/205, pqc/algorithms) */
    switch (algorithm) {
    case KEY_ALG_MLKEM_512:
    case KEY_ALG_MLKEM_768:
    case KEY_ALG_MLKEM_1024: {
        mlkem_variant_t v;
        if (keystore_mlkem_variant(algorithm, &v) != 0 ||
            mlkem_keypair_generate(v, entry->public_key,
                                   entry->private_key) != 0) {
            ret = KEYSTORE_ERR_CRYPTO;
            goto error;
        }
        break;
    }

    case KEY_ALG_MLDSA_44:
    case KEY_ALG_MLDSA_65:
    case KEY_ALG_MLDSA_87: {
        mldsa_variant_t v;
        if (keystore_mldsa_variant(algorithm, &v) != 0 ||
            mldsa_keypair_generate(v, entry->public_key,
                                   entry->private_key) != 0) {
            ret = KEYSTORE_ERR_CRYPTO;
            goto error;
        }
        break;
    }

    case KEY_ALG_SLHDSA_128F:
    case KEY_ALG_SLHDSA_128S:
    case KEY_ALG_SLHDSA_192F:
    case KEY_ALG_SLHDSA_192S:
    case KEY_ALG_SLHDSA_256F:
    case KEY_ALG_SLHDSA_256S: {
        slhdsa_variant_t v;
        if (keystore_slhdsa_variant(algorithm, &v) != 0 ||
            slhdsa_keygen(v, entry->public_key, entry->private_key) != 0) {
            ret = KEYSTORE_ERR_CRYPTO;
            goto error;
        }
        break;
    }

    default:
        ret = KEYSTORE_ERR_INVAL;
        goto error;
    }
    
    entry->metadata.public_key_size = entry->public_key_len;
    entry->metadata.private_key_size = entry->private_key_len;
    
    /* Encrypt private key for software storage */
    if (storage == KEY_STORAGE_SOFTWARE) {
        ret = encrypt_private_key(ctx, entry);
        if (ret < 0)
            goto error;
    }
    
    /* Add to list */
    entry->prev = ctx->keys_tail;
    entry->next = NULL;
    if (ctx->keys_tail) {
        ctx->keys_tail->next = entry;
    } else {
        ctx->keys_head = entry;
    }
    ctx->keys_tail = entry;
    ctx->key_count++;
    
    /* Update statistics */
    ctx->stats.total_keys++;
    ctx->stats.active_keys++;
    if (storage == KEY_STORAGE_SOFTWARE) {
        ctx->stats.software_keys++;
    } else {
        ctx->stats.hardware_keys++;
    }
    ctx->stats.keys_by_algorithm[algorithm]++;
    
    /* Audit */
    if (ctx->config.audit_enabled && ctx->config.audit_callback) {
        ctx->config.audit_callback("KEY_GENERATED", &entry->metadata);
    }
    
    *handle = entry->handle;
    
    printf("[KEYSTORE] Generated key id=%s handle=%lu alg=%d\n",
           entry->metadata.id, entry->handle, algorithm);
    
    return KEYSTORE_SUCCESS;
    
error:
    free_entry(entry);
    return ret;
}

int keystore_generate_symmetric(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    const char *id,
    const char *label,
    key_handle_t *handle)
{
    key_entry_t *entry;
    int ret = 0;
    size_t key_size;
    
    if (!ctx || !handle)
        return KEYSTORE_ERR_INVAL;
    
    /* Determine key size */
    switch (algorithm) {
    case KEY_ALG_AES_128:
        key_size = 16;
        break;
    case KEY_ALG_AES_256:
    case KEY_ALG_CHACHA20:
        key_size = 32;
        break;
    default:
        return KEYSTORE_ERR_INVAL;
    }
    
    if (ctx->key_count >= ctx->config.max_keys)
        return KEYSTORE_ERR_FULL;
    
    if (id && find_entry_by_id(ctx, id))
        return KEYSTORE_ERR_EXIST;
    
    entry = calloc(1, sizeof(*entry));
    if (!entry)
        return KEYSTORE_ERR_NOMEM;
    
    entry->handle = ctx->next_handle++;
    
    if (id) {
        strncpy(entry->metadata.id, id, KEY_ID_MAX_LEN - 1);
    } else {
        generate_key_id(entry->metadata.id, KEY_ID_MAX_LEN);
    }
    
    if (label) {
        strncpy(entry->metadata.label, label, KEY_LABEL_MAX_LEN - 1);
    }
    
    entry->metadata.algorithm = algorithm;
    entry->metadata.usage_flags = KEY_USAGE_ENCRYPT_DECRYPT;
    entry->metadata.state = KEY_STATE_ACTIVE;
    entry->metadata.storage = ctx->config.default_storage;
    entry->metadata.created_at = get_current_time();
    entry->metadata.activated_at = entry->metadata.created_at;
    entry->metadata.generation = 1;
    entry->metadata.security_level = (algorithm == KEY_ALG_AES_128) ? 1 : 3;
    
    /* Allocate and generate symmetric key */
    entry->private_key = calloc(1, key_size + 32);  /* Extra for encryption overhead */
    if (!entry->private_key) {
        ret = KEYSTORE_ERR_NOMEM;
        goto error;
    }
    entry->private_key_len = key_size;
    entry->public_key = NULL;
    entry->public_key_len = 0;
    
    /*
     * Generate the private key from the cryptographically secure RNG. Fail
     * closed if it is unavailable — never derive key material from a
     * non-crypto PRNG (rand() is predictable and often unseeded).
     */
    if (crypto_random_bytes(entry->private_key, key_size) != 0) {
        printf("[KEYSTORE] ERROR: secure RNG unavailable; refusing to "
               "generate private key\n");
        ret = KEYSTORE_ERR_CRYPTO;
        goto error;
    }
    
    entry->metadata.private_key_size = key_size;
    
    /* Encrypt for storage */
    if (entry->metadata.storage == KEY_STORAGE_SOFTWARE) {
        ret = encrypt_private_key(ctx, entry);
        if (ret < 0)
            goto error;
    }
    
    /* Add to list */
    entry->prev = ctx->keys_tail;
    entry->next = NULL;
    if (ctx->keys_tail) {
        ctx->keys_tail->next = entry;
    } else {
        ctx->keys_head = entry;
    }
    ctx->keys_tail = entry;
    ctx->key_count++;
    
    ctx->stats.total_keys++;
    ctx->stats.active_keys++;
    ctx->stats.software_keys++;
    ctx->stats.keys_by_algorithm[algorithm]++;
    
    *handle = entry->handle;
    
    printf("[KEYSTORE] Generated symmetric key id=%s handle=%lu alg=%d size=%zu\n",
           entry->metadata.id, entry->handle, algorithm, key_size);
    
    return KEYSTORE_SUCCESS;
    
error:
    free_entry(entry);
    return ret;
}

int keystore_import(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    const uint8_t *public_key,
    size_t public_len,
    const uint8_t *private_key,
    size_t private_len,
    bool is_wrapped,
    const char *id,
    const char *label,
    uint32_t usage,
    key_handle_t *handle)
{
    key_entry_t *entry;
    int ret;
    
    if (!ctx || !handle)
        return KEYSTORE_ERR_INVAL;
    
    if (!private_key || private_len == 0)
        return KEYSTORE_ERR_INVAL;
    
    if (ctx->key_count >= ctx->config.max_keys)
        return KEYSTORE_ERR_FULL;
    
    if (id && find_entry_by_id(ctx, id))
        return KEYSTORE_ERR_EXIST;
    
    /* TODO: Handle wrapped keys properly */
    if (is_wrapped) {
        printf("[KEYSTORE] Wrapped key import not yet implemented\n");
        return KEYSTORE_ERR_WRAPPED;
    }
    
    entry = calloc(1, sizeof(*entry));
    if (!entry)
        return KEYSTORE_ERR_NOMEM;
    
    entry->handle = ctx->next_handle++;
    
    if (id) {
        strncpy(entry->metadata.id, id, KEY_ID_MAX_LEN - 1);
    } else {
        generate_key_id(entry->metadata.id, KEY_ID_MAX_LEN);
    }
    
    if (label) {
        strncpy(entry->metadata.label, label, KEY_LABEL_MAX_LEN - 1);
    }
    
    entry->metadata.algorithm = algorithm;
    entry->metadata.usage_flags = usage;
    entry->metadata.state = KEY_STATE_ACTIVE;
    entry->metadata.storage = ctx->config.default_storage;
    entry->metadata.created_at = get_current_time();
    entry->metadata.activated_at = entry->metadata.created_at;
    entry->metadata.generation = 1;
    entry->metadata.security_level = get_algorithm_security_level(algorithm);
    
    /* Copy public key if provided */
    if (public_key && public_len > 0) {
        entry->public_key = malloc(public_len);
        if (!entry->public_key) {
            ret = KEYSTORE_ERR_NOMEM;
            goto error;
        }
        memcpy(entry->public_key, public_key, public_len);
        entry->public_key_len = public_len;
        entry->metadata.public_key_size = public_len;
    }
    
    /* Copy private key */
    entry->private_key = malloc(private_len + 32);  /* Extra for encryption */
    if (!entry->private_key) {
        ret = KEYSTORE_ERR_NOMEM;
        goto error;
    }
    memcpy(entry->private_key, private_key, private_len);
    entry->private_key_len = private_len;
    entry->metadata.private_key_size = private_len;
    
    /* Encrypt for storage */
    if (entry->metadata.storage == KEY_STORAGE_SOFTWARE) {
        ret = encrypt_private_key(ctx, entry);
        if (ret < 0)
            goto error;
    }
    
    /* Add to list */
    entry->prev = ctx->keys_tail;
    entry->next = NULL;
    if (ctx->keys_tail) {
        ctx->keys_tail->next = entry;
    } else {
        ctx->keys_head = entry;
    }
    ctx->keys_tail = entry;
    ctx->key_count++;
    
    ctx->stats.total_keys++;
    ctx->stats.active_keys++;
    ctx->stats.software_keys++;
    ctx->stats.keys_by_algorithm[algorithm]++;
    
    if (ctx->config.audit_enabled && ctx->config.audit_callback) {
        ctx->config.audit_callback("KEY_IMPORTED", &entry->metadata);
    }
    
    *handle = entry->handle;
    
    printf("[KEYSTORE] Imported key id=%s handle=%lu alg=%d\n",
           entry->metadata.id, entry->handle, algorithm);
    
    return KEYSTORE_SUCCESS;
    
error:
    free_entry(entry);
    return ret;
}

/*============================================================================
 * Key Retrieval
 *============================================================================*/

int keystore_find(
    keystore_ctx_t *ctx,
    const char *id,
    key_handle_t *handle)
{
    key_entry_t *entry;
    
    if (!ctx || !id || !handle)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_id(ctx, id);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    *handle = entry->handle;
    return KEYSTORE_SUCCESS;
}

int keystore_get_metadata(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    key_metadata_t *metadata)
{
    key_entry_t *entry;
    
    if (!ctx || !metadata)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    memcpy(metadata, &entry->metadata, sizeof(*metadata));
    return KEYSTORE_SUCCESS;
}

int keystore_get_public_key(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint8_t *pubkey,
    size_t *len)
{
    key_entry_t *entry;
    
    if (!ctx || !pubkey || !len)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    if (!entry->public_key || entry->public_key_len == 0)
        return KEYSTORE_ERR_INVAL;
    
    if (*len < entry->public_key_len) {
        *len = entry->public_key_len;
        return KEYSTORE_ERR_INVAL;
    }
    
    memcpy(pubkey, entry->public_key, entry->public_key_len);
    *len = entry->public_key_len;
    
    return KEYSTORE_SUCCESS;
}

int keystore_list(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    uint64_t vm_id,
    key_handle_t *handles,
    size_t max,
    size_t *count)
{
    key_entry_t *entry;
    size_t n = 0;
    
    if (!ctx || !handles || !count)
        return KEYSTORE_ERR_INVAL;
    
    for (entry = ctx->keys_head; entry && n < max; entry = entry->next) {
        /* Filter by algorithm */
        if (algorithm != KEY_ALG_NONE && entry->metadata.algorithm != algorithm)
            continue;
        
        /* Filter by VM ID */
        if (vm_id != 0 && entry->metadata.vm_id != vm_id)
            continue;
        
        handles[n++] = entry->handle;
    }
    
    *count = n;
    return KEYSTORE_SUCCESS;
}

/*============================================================================
 * Cryptographic Operations
 *============================================================================*/

int keystore_kem_encapsulate(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint8_t *ciphertext,
    size_t *ct_len,
    uint8_t *shared_secret,
    size_t *ss_len)
{
    key_entry_t *entry;
    
    if (!ctx || !ciphertext || !ct_len || !shared_secret || !ss_len)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    /* Check algorithm is ML-KEM */
    if (entry->metadata.algorithm < KEY_ALG_MLKEM_512 ||
        entry->metadata.algorithm > KEY_ALG_MLKEM_1024)
        return KEYSTORE_ERR_INVAL;
    
    /* Check usage */
    if (!(entry->metadata.usage_flags & KEY_USAGE_ENCAPSULATE))
        return KEYSTORE_ERR_USAGE;
    
    /* Check state */
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    /* Check expiration */
    if (entry->metadata.expires_at && get_current_time() > entry->metadata.expires_at)
        return KEYSTORE_ERR_EXPIRED;
    
    mlkem_variant_t variant;
    if (keystore_mlkem_variant(entry->metadata.algorithm, &variant) != 0)
        return KEYSTORE_ERR_INVAL;

    size_t ct_size = mlkem_ct_bytes(variant);
    if (*ct_len < ct_size || *ss_len < MLKEM_SSBYTES)
        return KEYSTORE_ERR_INVAL;

    /* Encapsulation requires only the public key material. */
    if (mlkem_encapsulate(variant, ciphertext, shared_secret,
                          entry->public_key) != 0)
        return KEYSTORE_ERR_CRYPTO;

    *ct_len = ct_size;
    *ss_len = MLKEM_SSBYTES;

    entry->metadata.last_used_at = get_current_time();
    entry->use_count++;
    ctx->stats.kem_operations++;
    
    return KEYSTORE_SUCCESS;
}

int keystore_kem_decapsulate(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *ciphertext,
    size_t ct_len,
    uint8_t *shared_secret,
    size_t *ss_len)
{
    key_entry_t *entry;
    
    if (!ctx || !ciphertext || !shared_secret || !ss_len)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    if (entry->metadata.algorithm < KEY_ALG_MLKEM_512 ||
        entry->metadata.algorithm > KEY_ALG_MLKEM_1024)
        return KEYSTORE_ERR_INVAL;
    
    if (!(entry->metadata.usage_flags & KEY_USAGE_DECAPSULATE))
        return KEYSTORE_ERR_USAGE;
    
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    if (entry->metadata.expires_at && get_current_time() > entry->metadata.expires_at)
        return KEYSTORE_ERR_EXPIRED;
    
    mlkem_variant_t variant;
    if (keystore_mlkem_variant(entry->metadata.algorithm, &variant) != 0)
        return KEYSTORE_ERR_INVAL;

    if (*ss_len < MLKEM_SSBYTES)
        return KEYSTORE_ERR_INVAL;
    if (ct_len != mlkem_ct_bytes(variant))
        return KEYSTORE_ERR_INVAL;

    /* Recover the secret key from encrypted-at-rest storage. */
    uint8_t sk[MLKEM_MAX_SECRETKEYBYTES];
    size_t sk_len = sizeof(sk);
    int drc = decrypt_private_key(ctx, entry, sk, &sk_len);
    if (drc != KEYSTORE_SUCCESS)
        return drc;

    int crc = mlkem_decapsulate(variant, shared_secret, ciphertext, sk);
    crypto_secure_zero(sk, sizeof(sk));
    if (crc != 0)
        return KEYSTORE_ERR_CRYPTO;

    *ss_len = MLKEM_SSBYTES;

    entry->metadata.last_used_at = get_current_time();
    entry->use_count++;
    ctx->stats.kem_operations++;
    
    return KEYSTORE_SUCCESS;
}

int keystore_sign(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *message,
    size_t msg_len,
    uint8_t *signature,
    size_t *sig_len)
{
    key_entry_t *entry;
    
    if (!ctx || !message || !signature || !sig_len)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    /* Check algorithm is signing capable */
    bool is_mldsa = (entry->metadata.algorithm >= KEY_ALG_MLDSA_44 &&
                     entry->metadata.algorithm <= KEY_ALG_MLDSA_87);
    bool is_slhdsa = (entry->metadata.algorithm >= KEY_ALG_SLHDSA_128F &&
                      entry->metadata.algorithm <= KEY_ALG_SLHDSA_256S);
    
    if (!is_mldsa && !is_slhdsa)
        return KEYSTORE_ERR_INVAL;
    
    if (!(entry->metadata.usage_flags & KEY_USAGE_SIGN))
        return KEYSTORE_ERR_USAGE;
    
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    if (entry->metadata.expires_at && get_current_time() > entry->metadata.expires_at)
        return KEYSTORE_ERR_EXPIRED;
    
    if (is_slhdsa) {
        slhdsa_variant_t sv;
        if (keystore_slhdsa_variant(entry->metadata.algorithm, &sv) != 0)
            return KEYSTORE_ERR_INVAL;
        if (*sig_len < slhdsa_signature_size(sv))
            return KEYSTORE_ERR_INVAL;

        uint8_t ssk[SLHDSA_MAX_SK_SIZE];
        size_t ssk_len = sizeof(ssk);
        int sdrc = decrypt_private_key(ctx, entry, ssk, &ssk_len);
        if (sdrc != KEYSTORE_SUCCESS)
            return sdrc;

        size_t sout = *sig_len;
        int src = slhdsa_sign(sv, ssk, message, msg_len, signature, &sout);
        crypto_secure_zero(ssk, sizeof(ssk));
        if (src != 0)
            return KEYSTORE_ERR_CRYPTO;
        *sig_len = sout;

        entry->metadata.last_used_at = get_current_time();
        entry->use_count++;
        ctx->stats.sign_operations++;
        return KEYSTORE_SUCCESS;
    }

    mldsa_variant_t variant;
    if (keystore_mldsa_variant(entry->metadata.algorithm, &variant) != 0)
        return KEYSTORE_ERR_INVAL;

    if (*sig_len < mldsa_sig_bytes(variant))
        return KEYSTORE_ERR_INVAL;

    /* Recover the secret key from encrypted-at-rest storage. */
    uint8_t sk[MLDSA_MAX_SECRETKEYBYTES];
    size_t sk_len = sizeof(sk);
    int drc = decrypt_private_key(ctx, entry, sk, &sk_len);
    if (drc != KEYSTORE_SUCCESS)
        return drc;

    size_t out_len = *sig_len;
    int crc = mldsa_sign(variant, signature, &out_len, message, msg_len, sk);
    crypto_secure_zero(sk, sizeof(sk));
    if (crc != 0)
        return KEYSTORE_ERR_CRYPTO;

    *sig_len = out_len;

    entry->metadata.last_used_at = get_current_time();
    entry->use_count++;
    ctx->stats.sign_operations++;
    
    return KEYSTORE_SUCCESS;
}

int keystore_verify(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *message,
    size_t msg_len,
    const uint8_t *signature,
    size_t sig_len)
{
    key_entry_t *entry;
    
    if (!ctx || !message || !signature)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    bool is_mldsa = (entry->metadata.algorithm >= KEY_ALG_MLDSA_44 &&
                     entry->metadata.algorithm <= KEY_ALG_MLDSA_87);
    bool is_slhdsa = (entry->metadata.algorithm >= KEY_ALG_SLHDSA_128F &&
                      entry->metadata.algorithm <= KEY_ALG_SLHDSA_256S);
    
    if (!is_mldsa && !is_slhdsa)
        return KEYSTORE_ERR_INVAL;
    
    if (!(entry->metadata.usage_flags & KEY_USAGE_VERIFY))
        return KEYSTORE_ERR_USAGE;
    
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    printf("[KEYSTORE] Verify with key %s (msg_len=%zu, sig_len=%zu)\n",
           entry->metadata.id, msg_len, sig_len);
    
    int vrc;
    if (is_slhdsa) {
        slhdsa_variant_t sv;
        if (keystore_slhdsa_variant(entry->metadata.algorithm, &sv) != 0)
            return KEYSTORE_ERR_INVAL;
        vrc = slhdsa_verify(sv, entry->public_key, message, msg_len,
                            signature, sig_len);
    } else {
        mldsa_variant_t variant;
        if (keystore_mldsa_variant(entry->metadata.algorithm, &variant) != 0)
            return KEYSTORE_ERR_INVAL;
        /* Verification needs only the public key. */
        vrc = mldsa_verify(variant, message, msg_len, signature, sig_len,
                           entry->public_key);
    }

    entry->metadata.last_used_at = get_current_time();
    entry->use_count++;
    ctx->stats.verify_operations++;

    /* mldsa_verify returns 0 for a valid signature, negative otherwise. */
    return (vrc == 0) ? KEYSTORE_SUCCESS : KEYSTORE_ERR_AUTH;
}

int keystore_encrypt(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *plaintext,
    size_t pt_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *nonce,
    size_t nonce_len,
    uint8_t *ciphertext,
    size_t *ct_len)
{
    key_entry_t *entry;
    
    if (!ctx || !plaintext || !nonce || !ciphertext || !ct_len)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    /* Check symmetric key */
    if (entry->metadata.algorithm != KEY_ALG_AES_128 &&
        entry->metadata.algorithm != KEY_ALG_AES_256 &&
        entry->metadata.algorithm != KEY_ALG_CHACHA20)
        return KEYSTORE_ERR_INVAL;
    
    if (!(entry->metadata.usage_flags & KEY_USAGE_ENCRYPT))
        return KEYSTORE_ERR_USAGE;
    
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    /* Output size: plaintext + auth tag (16 bytes) */
    size_t required = pt_len + 16;
    if (*ct_len < required)
        return KEYSTORE_ERR_INVAL;
    
    int cipher;
    if (keystore_aead_cipher(entry->metadata.algorithm, &cipher) != 0)
        return KEYSTORE_ERR_INVAL;

    /* Recover the symmetric key from encrypted-at-rest storage. */
    uint8_t key[32];
    size_t key_len = sizeof(key);
    int drc = decrypt_private_key(ctx, entry, key, &key_len);
    if (drc != KEYSTORE_SUCCESS)
        return drc;

    /* Output layout: [ciphertext (pt_len)][tag (16)]. */
    int crc = crypto_aead_encrypt(cipher, key, nonce, aad, aad_len,
                                  plaintext, pt_len,
                                  ciphertext, ciphertext + pt_len);
    crypto_secure_zero(key, sizeof(key));
    if (crc != 0)
        return KEYSTORE_ERR_CRYPTO;

    *ct_len = required;

    entry->metadata.last_used_at = get_current_time();
    entry->use_count++;
    ctx->stats.encrypt_operations++;

    (void)nonce_len;

    return KEYSTORE_SUCCESS;
}

int keystore_decrypt(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *ciphertext,
    size_t ct_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *nonce,
    size_t nonce_len,
    uint8_t *plaintext,
    size_t *pt_len)
{
    key_entry_t *entry;
    
    if (!ctx || !ciphertext || !nonce || !plaintext || !pt_len)
        return KEYSTORE_ERR_INVAL;
    
    if (ct_len < 16)  /* At least auth tag */
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    if (entry->metadata.algorithm != KEY_ALG_AES_128 &&
        entry->metadata.algorithm != KEY_ALG_AES_256 &&
        entry->metadata.algorithm != KEY_ALG_CHACHA20)
        return KEYSTORE_ERR_INVAL;
    
    if (!(entry->metadata.usage_flags & KEY_USAGE_DECRYPT))
        return KEYSTORE_ERR_USAGE;
    
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    size_t required = ct_len - 16;  /* Ciphertext minus auth tag */
    if (*pt_len < required)
        return KEYSTORE_ERR_INVAL;
    
    int cipher;
    if (keystore_aead_cipher(entry->metadata.algorithm, &cipher) != 0)
        return KEYSTORE_ERR_INVAL;

    /* Recover the symmetric key from encrypted-at-rest storage. */
    uint8_t key[32];
    size_t key_len = sizeof(key);
    int drc = decrypt_private_key(ctx, entry, key, &key_len);
    if (drc != KEYSTORE_SUCCESS)
        return drc;

    /* Input layout: [ciphertext (required)][tag (16)]. */
    int crc = crypto_aead_decrypt(cipher, key, nonce, aad, aad_len,
                                  ciphertext, required,
                                  ciphertext + required, plaintext);
    crypto_secure_zero(key, sizeof(key));
    if (crc != 0)
        return KEYSTORE_ERR_AUTH;   /* Authentication failed or corrupt data. */

    *pt_len = required;

    entry->metadata.last_used_at = get_current_time();
    entry->use_count++;
    ctx->stats.decrypt_operations++;

    (void)nonce_len;

    return KEYSTORE_SUCCESS;
}

/*============================================================================
 * Key Lifecycle Management
 *============================================================================*/

int keystore_activate(keystore_ctx_t *ctx, key_handle_t handle)
{
    key_entry_t *entry;
    
    if (!ctx)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    if (entry->metadata.state == KEY_STATE_DESTROYED ||
        entry->metadata.state == KEY_STATE_COMPROMISED)
        return KEYSTORE_ERR_STATE;
    
    entry->metadata.state = KEY_STATE_ACTIVE;
    entry->metadata.activated_at = get_current_time();
    
    if (ctx->config.audit_enabled && ctx->config.audit_callback) {
        ctx->config.audit_callback("KEY_ACTIVATED", &entry->metadata);
    }
    
    return KEYSTORE_SUCCESS;
}

int keystore_suspend(keystore_ctx_t *ctx, key_handle_t handle)
{
    key_entry_t *entry;
    
    if (!ctx)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    if (entry->metadata.state != KEY_STATE_ACTIVE)
        return KEYSTORE_ERR_STATE;
    
    entry->metadata.state = KEY_STATE_SUSPENDED;
    ctx->stats.active_keys--;
    ctx->stats.suspended_keys++;
    
    if (ctx->config.audit_enabled && ctx->config.audit_callback) {
        ctx->config.audit_callback("KEY_SUSPENDED", &entry->metadata);
    }
    
    return KEYSTORE_SUCCESS;
}

int keystore_compromise(keystore_ctx_t *ctx, key_handle_t handle)
{
    key_entry_t *entry;
    
    if (!ctx)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    entry->metadata.state = KEY_STATE_COMPROMISED;
    
    if (ctx->config.audit_enabled && ctx->config.audit_callback) {
        ctx->config.audit_callback("KEY_COMPROMISED", &entry->metadata);
    }
    
    printf("[KEYSTORE] WARNING: Key %s marked as COMPROMISED\n", entry->metadata.id);
    
    return KEYSTORE_SUCCESS;
}

int keystore_destroy(keystore_ctx_t *ctx, key_handle_t handle)
{
    key_entry_t *entry;
    
    if (!ctx)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    if (ctx->config.audit_enabled && ctx->config.audit_callback) {
        ctx->config.audit_callback("KEY_DESTROYED", &entry->metadata);
    }
    
    printf("[KEYSTORE] Destroying key %s\n", entry->metadata.id);
    
    /* Update statistics */
    if (entry->metadata.state == KEY_STATE_ACTIVE)
        ctx->stats.active_keys--;
    else if (entry->metadata.state == KEY_STATE_SUSPENDED)
        ctx->stats.suspended_keys--;
    
    ctx->stats.destroyed_keys++;
    
    if (entry->metadata.storage == KEY_STORAGE_SOFTWARE)
        ctx->stats.software_keys--;
    else
        ctx->stats.hardware_keys--;
    
    ctx->stats.keys_by_algorithm[entry->metadata.algorithm]--;
    
    /* Remove from list */
    if (entry->prev)
        entry->prev->next = entry->next;
    else
        ctx->keys_head = entry->next;
    
    if (entry->next)
        entry->next->prev = entry->prev;
    else
        ctx->keys_tail = entry->prev;
    
    ctx->key_count--;
    
    /* Securely destroy key material */
    free_entry(entry);
    
    return KEYSTORE_SUCCESS;
}

int keystore_set_expiration(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint64_t expires)
{
    key_entry_t *entry;
    
    if (!ctx)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    entry->metadata.expires_at = expires;
    return KEYSTORE_SUCCESS;
}

int keystore_associate_vm(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint64_t vm_id)
{
    key_entry_t *entry;
    
    if (!ctx)
        return KEYSTORE_ERR_INVAL;
    
    entry = find_entry_by_handle(ctx, handle);
    if (!entry)
        return KEYSTORE_ERR_NOENT;
    
    entry->metadata.vm_id = vm_id;
    return KEYSTORE_SUCCESS;
}

/*============================================================================
 * Export/Import (Wrapped)
 *============================================================================*/

int keystore_export_wrapped(
    keystore_ctx_t *ctx,
    key_handle_t key_handle,
    key_handle_t wrap_handle,
    uint8_t *wrapped,
    size_t *wrapped_len)
{
    key_entry_t *key_entry, *wrap_entry;
    
    if (!ctx || !wrapped || !wrapped_len)
        return KEYSTORE_ERR_INVAL;
    
    key_entry = find_entry_by_handle(ctx, key_handle);
    if (!key_entry)
        return KEYSTORE_ERR_NOENT;
    
    wrap_entry = find_entry_by_handle(ctx, wrap_handle);
    if (!wrap_entry)
        return KEYSTORE_ERR_NOENT;
    
    if (!key_entry->metadata.exportable_wrapped)
        return KEYSTORE_ERR_PERM;
    
    if (!(wrap_entry->metadata.usage_flags & KEY_USAGE_WRAP))
        return KEYSTORE_ERR_USAGE;
    
    /* TODO: Implement proper key wrapping */
    printf("[KEYSTORE] Export wrapped not yet implemented\n");
    
    return KEYSTORE_ERR_WRAPPED;
}

int keystore_import_wrapped(
    keystore_ctx_t *ctx,
    const uint8_t *wrapped,
    size_t wrapped_len,
    key_handle_t unwrap_handle,
    const char *id,
    const char *label,
    key_handle_t *handle)
{
    if (!ctx || !wrapped || !handle)
        return KEYSTORE_ERR_INVAL;
    
    key_entry_t *unwrap_entry = find_entry_by_handle(ctx, unwrap_handle);
    if (!unwrap_entry)
        return KEYSTORE_ERR_NOENT;
    
    if (!(unwrap_entry->metadata.usage_flags & KEY_USAGE_UNWRAP))
        return KEYSTORE_ERR_USAGE;
    
    /* TODO: Implement proper key unwrapping */
    printf("[KEYSTORE] Import wrapped not yet implemented\n");
    
    (void)wrapped_len;
    (void)id;
    (void)label;
    
    return KEYSTORE_ERR_WRAPPED;
}

/*============================================================================
 * Statistics and Debugging
 *============================================================================*/

int keystore_get_stats(keystore_ctx_t *ctx, keystore_stats_t *stats)
{
    if (!ctx || !stats)
        return KEYSTORE_ERR_INVAL;
    
    memcpy(stats, &ctx->stats, sizeof(*stats));
    return KEYSTORE_SUCCESS;
}

void keystore_dump(keystore_ctx_t *ctx)
{
    if (!ctx) {
        printf("[KEYSTORE] NULL context\n");
        return;
    }
    
    printf("\n=== Keystore Dump ===\n");
    printf("Total keys: %lu\n", ctx->key_count);
    printf("Active: %lu, Suspended: %lu, Destroyed: %lu\n",
           ctx->stats.active_keys, ctx->stats.suspended_keys, ctx->stats.destroyed_keys);
    printf("Software: %lu, Hardware: %lu\n",
           ctx->stats.software_keys, ctx->stats.hardware_keys);
    printf("Operations: KEM=%lu Sign=%lu Verify=%lu Encrypt=%lu Decrypt=%lu\n",
           ctx->stats.kem_operations, ctx->stats.sign_operations,
           ctx->stats.verify_operations, ctx->stats.encrypt_operations,
           ctx->stats.decrypt_operations);
    
    printf("\nKeys:\n");
    for (key_entry_t *entry = ctx->keys_head; entry; entry = entry->next) {
        printf("  [%lu] %s (%s) alg=%d state=%d pub=%zu priv=%zu\n",
               entry->handle, entry->metadata.id, entry->metadata.label,
               entry->metadata.algorithm, entry->metadata.state,
               entry->public_key_len, entry->private_key_len);
    }
    printf("=== End Dump ===\n\n");
}

/*============================================================================
 * Internal Helper Functions
 *============================================================================*/

static key_entry_t *find_entry_by_handle(keystore_ctx_t *ctx, key_handle_t handle)
{
    for (key_entry_t *entry = ctx->keys_head; entry; entry = entry->next) {
        if (entry->handle == handle)
            return entry;
    }
    return NULL;
}

static key_entry_t *find_entry_by_id(keystore_ctx_t *ctx, const char *id)
{
    for (key_entry_t *entry = ctx->keys_head; entry; entry = entry->next) {
        if (strcmp(entry->metadata.id, id) == 0)
            return entry;
    }
    return NULL;
}

static void free_entry(key_entry_t *entry)
{
    if (!entry)
        return;
    
    /* Securely zero key material */
    if (entry->public_key) {
        memset(entry->public_key, 0, entry->public_key_len);
        free(entry->public_key);
    }
    if (entry->private_key) {
        memset(entry->private_key, 0, entry->private_key_len + 32);
        free(entry->private_key);
    }
    
    memset(entry, 0, sizeof(*entry));
    free(entry);
}

/*
 * Encrypt a key entry's private key in place with AES-256-GCM under the
 * keystore storage key. The private_key buffer is allocated with 32 bytes of
 * headroom past private_key_len; we use it to store the 12-byte nonce followed
 * by the 16-byte authentication tag:
 *
 *   [ ciphertext (private_key_len) ][ nonce (12) ][ tag (16) ]
 */
static int encrypt_private_key(keystore_ctx_t *ctx, key_entry_t *entry)
{
    if (!entry->private_key || entry->private_key_len == 0)
        return KEYSTORE_SUCCESS;

    size_t len = entry->private_key_len;
    uint8_t *nonce = entry->private_key + len;        /* 12 bytes of headroom */
    uint8_t *tag   = entry->private_key + len + 12;   /* 16 bytes of headroom */

    uint8_t *ct = malloc(len);
    if (!ct)
        return KEYSTORE_ERR_NOMEM;

    if (crypto_random_bytes(nonce, 12) != 0) {
        free(ct);
        return KEYSTORE_ERR_CRYPTO;
    }

    if (crypto_aead_encrypt(CIPHER_AES_256_GCM, ctx->storage_key, nonce,
                            NULL, 0, entry->private_key, len, ct, tag) != 0) {
        crypto_secure_zero(ct, len);
        free(ct);
        return KEYSTORE_ERR_CRYPTO;
    }

    memcpy(entry->private_key, ct, len);
    crypto_secure_zero(ct, len);
    free(ct);
    return KEYSTORE_SUCCESS;
}

static int decrypt_private_key(keystore_ctx_t *ctx, key_entry_t *entry,
                               uint8_t *plaintext, size_t *len)
{
    if (*len < entry->private_key_len)
        return KEYSTORE_ERR_INVAL;

    size_t klen = entry->private_key_len;
    const uint8_t *nonce = entry->private_key + klen;
    const uint8_t *tag   = entry->private_key + klen + 12;

    /* Authenticated decryption: fails if the stored key was tampered with. */
    if (crypto_aead_decrypt(CIPHER_AES_256_GCM, ctx->storage_key, nonce,
                            NULL, 0, entry->private_key, klen, tag,
                            plaintext) != 0)
        return KEYSTORE_ERR_AUTH;

    *len = klen;
    return KEYSTORE_SUCCESS;
}

static void generate_key_id(char *id, size_t len)
{
    static uint64_t counter = 0;
    snprintf(id, len, "key-%016lx-%08x", get_current_time(), (uint32_t)++counter);
}

static uint64_t get_current_time(void)
{
    /* In production, use actual time source */
    return (uint64_t)time(NULL);
}

/* Map a keystore algorithm id to an ML-KEM variant. Returns 0 on success. */
static int keystore_mlkem_variant(key_algorithm_t alg, mlkem_variant_t *variant)
{
    switch (alg) {
    case KEY_ALG_MLKEM_512:  *variant = MLKEM_VARIANT_512;  return 0;
    case KEY_ALG_MLKEM_768:  *variant = MLKEM_VARIANT_768;  return 0;
    case KEY_ALG_MLKEM_1024: *variant = MLKEM_VARIANT_1024; return 0;
    default: return -1;
    }
}

/* Map a keystore algorithm id to an ML-DSA variant. Returns 0 on success. */
static int keystore_mldsa_variant(key_algorithm_t alg, mldsa_variant_t *variant)
{
    switch (alg) {
    case KEY_ALG_MLDSA_44: *variant = MLDSA_VARIANT_44; return 0;
    case KEY_ALG_MLDSA_65: *variant = MLDSA_VARIANT_65; return 0;
    case KEY_ALG_MLDSA_87: *variant = MLDSA_VARIANT_87; return 0;
    default: return -1;
    }
}

/* Map a keystore algorithm id to an SLH-DSA parameter set. The keystore ids
 * name only the security level and s/f trade-off; they use the SHAKE sets,
 * matching the SHA-3 used elsewhere in QuantaVirt. Returns 0 on success. */
static int keystore_slhdsa_variant(key_algorithm_t alg, slhdsa_variant_t *variant)
{
    switch (alg) {
    case KEY_ALG_SLHDSA_128F: *variant = SLHDSA_SHAKE_128F; return 0;
    case KEY_ALG_SLHDSA_128S: *variant = SLHDSA_SHAKE_128S; return 0;
    case KEY_ALG_SLHDSA_192F: *variant = SLHDSA_SHAKE_192F; return 0;
    case KEY_ALG_SLHDSA_192S: *variant = SLHDSA_SHAKE_192S; return 0;
    case KEY_ALG_SLHDSA_256F: *variant = SLHDSA_SHAKE_256F; return 0;
    case KEY_ALG_SLHDSA_256S: *variant = SLHDSA_SHAKE_256S; return 0;
    default: return -1;
    }
}

/* Map a keystore symmetric algorithm id to an AEAD cipher id. Returns 0 on
 * success. AES-128 is intentionally unsupported: the AEAD backend is 256-bit. */
static int keystore_aead_cipher(key_algorithm_t alg, int *cipher)
{
    switch (alg) {
    case KEY_ALG_AES_256:  *cipher = CIPHER_AES_256_GCM;   return 0;
    case KEY_ALG_CHACHA20: *cipher = CIPHER_CHACHA20_POLY; return 0;
    default: return -1;
    }
}

static size_t get_algorithm_public_key_size(key_algorithm_t alg)
{
    switch (alg) {
    case KEY_ALG_MLKEM_512:   return 800;
    case KEY_ALG_MLKEM_768:   return 1184;
    case KEY_ALG_MLKEM_1024:  return 1568;
    case KEY_ALG_MLDSA_44:    return 1312;
    case KEY_ALG_MLDSA_65:    return 1952;
    case KEY_ALG_MLDSA_87:    return 2592;
    case KEY_ALG_SLHDSA_128F: return 32;
    case KEY_ALG_SLHDSA_128S: return 32;
    case KEY_ALG_SLHDSA_192F: return 48;
    case KEY_ALG_SLHDSA_192S: return 48;
    case KEY_ALG_SLHDSA_256F: return 64;
    case KEY_ALG_SLHDSA_256S: return 64;
    default: return 0;
    }
}

static size_t get_algorithm_private_key_size(key_algorithm_t alg)
{
    switch (alg) {
    case KEY_ALG_MLKEM_512:   return 1632;
    case KEY_ALG_MLKEM_768:   return 2400;
    case KEY_ALG_MLKEM_1024:  return 3168;
    case KEY_ALG_MLDSA_44:    return 2560;   /* FIPS 204 */
    case KEY_ALG_MLDSA_65:    return 4032;
    case KEY_ALG_MLDSA_87:    return 4896;
    case KEY_ALG_SLHDSA_128F: return 64;
    case KEY_ALG_SLHDSA_128S: return 64;
    case KEY_ALG_SLHDSA_192F: return 96;
    case KEY_ALG_SLHDSA_192S: return 96;
    case KEY_ALG_SLHDSA_256F: return 128;
    case KEY_ALG_SLHDSA_256S: return 128;
    case KEY_ALG_AES_128:     return 16;
    case KEY_ALG_AES_256:     return 32;
    case KEY_ALG_CHACHA20:    return 32;
    default: return 0;
    }
}

static uint32_t get_algorithm_security_level(key_algorithm_t alg)
{
    switch (alg) {
    case KEY_ALG_MLKEM_512:
    case KEY_ALG_MLDSA_44:
    case KEY_ALG_SLHDSA_128F:
    case KEY_ALG_SLHDSA_128S:
    case KEY_ALG_AES_128:
        return 1;  /* NIST Level 1 */
    
    case KEY_ALG_MLKEM_768:
    case KEY_ALG_MLDSA_65:
    case KEY_ALG_SLHDSA_192F:
    case KEY_ALG_SLHDSA_192S:
        return 3;  /* NIST Level 3 */
    
    case KEY_ALG_MLKEM_1024:
    case KEY_ALG_MLDSA_87:
    case KEY_ALG_SLHDSA_256F:
    case KEY_ALG_SLHDSA_256S:
    case KEY_ALG_AES_256:
    case KEY_ALG_CHACHA20:
        return 5;  /* NIST Level 5 */
    
    default:
        return 0;
    }
}
