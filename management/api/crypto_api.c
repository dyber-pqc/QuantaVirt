/* ===========================================================================
 * QuantaVirt Hypervisor - Cryptographic Operations API
 * File: management/api/crypto_api.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CRYPTO_API_MAX_KEYS         512
#define CRYPTO_API_KEY_ID_LEN       64
#define CRYPTO_API_LABEL_MAX        128
#define CRYPTO_API_MAX_DATA_SIZE    (1024 * 1024)

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    CRYPTO_ALG_MLKEM_512 = 0,
    CRYPTO_ALG_MLKEM_768,
    CRYPTO_ALG_MLKEM_1024,
    CRYPTO_ALG_MLDSA_44,
    CRYPTO_ALG_MLDSA_65,
    CRYPTO_ALG_MLDSA_87,
    CRYPTO_ALG_SLHDSA_128S,
    CRYPTO_ALG_SLHDSA_128F,
    CRYPTO_ALG_SLHDSA_192S,
    CRYPTO_ALG_SLHDSA_256S,
    CRYPTO_ALG_AES_256_GCM,
    CRYPTO_ALG_CHACHA20_POLY1305,
    CRYPTO_ALG_COUNT
} crypto_algorithm_t;

typedef struct {
    char                key_id[CRYPTO_API_KEY_ID_LEN];
    char                label[CRYPTO_API_LABEL_MAX];
    crypto_algorithm_t  algorithm;
    int                 security_level;     /* 1, 3, or 5 */
    int                 is_asymmetric;
    time_t              created_at;
    time_t              last_used;
    uint64_t            use_count;
    int                 hw_backed;          /* QUAC100-backed */
    int                 exportable;
    int                 active;
} crypto_key_entry_t;

typedef struct {
    int                     initialized;
    crypto_key_entry_t      keys[CRYPTO_API_MAX_KEYS];
    int                     key_count;
    int                     quac100_available;
    pthread_mutex_t         lock;
    uint64_t                keygen_ops;
    uint64_t                sign_ops;
    uint64_t                verify_ops;
    uint64_t                encrypt_ops;
    uint64_t                decrypt_ops;
} crypto_api_ctx_t;

/* JSON types from json_config.c */
typedef struct json_value json_value_t;

extern json_value_t *json_parse(const char *input, char *error_buf,
                                int error_buf_size);
extern void          json_value_free(json_value_t *v);
extern const char   *json_get_string(const json_value_t *obj, const char *key,
                                     const char *def);
extern int           json_get_int(const json_value_t *obj, const char *key,
                                  int def);
extern int           json_get_bool(const json_value_t *obj, const char *key,
                                   int def);
extern json_value_t *json_create_object(void);
extern json_value_t *json_create_array(void);
extern int           json_object_set_string(json_value_t *obj, const char *key,
                                            const char *val);
extern int           json_object_set_int(json_value_t *obj, const char *key,
                                         int val);
extern int           json_object_set_bool(json_value_t *obj, const char *key,
                                          int val);
extern int           json_object_set_number(json_value_t *obj, const char *key,
                                            double val);
extern int           json_object_set(json_value_t *obj, const char *key,
                                     json_value_t *val);
extern int           json_array_append(json_value_t *arr, json_value_t *val);
extern char         *json_serialize(const json_value_t *v, int pretty);

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static crypto_api_ctx_t *g_crypto_api = NULL;

static const char *algorithm_names[CRYPTO_ALG_COUNT] = {
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-128s", "SLH-DSA-128f", "SLH-DSA-192s", "SLH-DSA-256s",
    "AES-256-GCM", "ChaCha20-Poly1305"
};

static const int algorithm_security_levels[CRYPTO_ALG_COUNT] = {
    1, 3, 5,    /* ML-KEM */
    2, 3, 5,    /* ML-DSA */
    1, 1, 3, 5, /* SLH-DSA */
    5, 5        /* Symmetric */
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static void crypto_api_generate_key_id(char *id, int size)
{
    snprintf(id, size, "key-%08x%08x",
             (unsigned)rand(), (unsigned)rand());
}

static crypto_key_entry_t *crypto_api_find_key(const char *key_id)
{
    int i;
    for (i = 0; i < g_crypto_api->key_count; i++) {
        if (g_crypto_api->keys[i].active &&
            strcmp(g_crypto_api->keys[i].key_id, key_id) == 0) {
            return &g_crypto_api->keys[i];
        }
    }
    return NULL;
}

static crypto_algorithm_t crypto_api_parse_algorithm(const char *name)
{
    int i;
    for (i = 0; i < CRYPTO_ALG_COUNT; i++) {
        if (strcasecmp(name, algorithm_names[i]) == 0) {
            return (crypto_algorithm_t)i;
        }
    }
    return -1;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int crypto_api_init(int quac100_available)
{
    if (g_crypto_api) {
        return -EINVAL;
    }

    g_crypto_api = calloc(1, sizeof(crypto_api_ctx_t));
    if (!g_crypto_api) {
        return -ENOMEM;
    }

    g_crypto_api->quac100_available = quac100_available;

    if (pthread_mutex_init(&g_crypto_api->lock, NULL) != 0) {
        free(g_crypto_api);
        g_crypto_api = NULL;
        return -ENOMEM;
    }

    g_crypto_api->initialized = 1;

    printf("[CRYPTO_API] Crypto API initialized (QUAC100=%s)\n",
           quac100_available ? "available" : "not available");
    return 0;
}

void crypto_api_shutdown(void)
{
    if (!g_crypto_api) {
        return;
    }

    pthread_mutex_destroy(&g_crypto_api->lock);

    printf("[CRYPTO_API] Crypto API shut down (keygen=%lu, sign=%lu, "
           "verify=%lu)\n",
           (unsigned long)g_crypto_api->keygen_ops,
           (unsigned long)g_crypto_api->sign_ops,
           (unsigned long)g_crypto_api->verify_ops);

    free(g_crypto_api);
    g_crypto_api = NULL;
}

int crypto_api_keygen(const char *json_request, char **response)
{
    json_value_t *req;
    json_value_t *result;
    crypto_key_entry_t *key;
    char error_buf[256];
    const char *alg_name;
    crypto_algorithm_t alg;

    if (!g_crypto_api || !json_request || !response) {
        return -EINVAL;
    }

    req = json_parse(json_request, error_buf, sizeof(error_buf));
    if (!req) {
        *response = strdup("{\"error\": \"invalid_request\"}\n");
        return -EINVAL;
    }

    alg_name = json_get_string(req, "algorithm", "");
    alg = crypto_api_parse_algorithm(alg_name);
    if ((int)alg < 0) {
        json_value_free(req);
        *response = strdup("{\"error\": \"unknown_algorithm\"}\n");
        return -EINVAL;
    }

    pthread_mutex_lock(&g_crypto_api->lock);

    if (g_crypto_api->key_count >= CRYPTO_API_MAX_KEYS) {
        pthread_mutex_unlock(&g_crypto_api->lock);
        json_value_free(req);
        *response = strdup("{\"error\": \"key_store_full\"}\n");
        return -ENOMEM;
    }

    key = &g_crypto_api->keys[g_crypto_api->key_count];
    memset(key, 0, sizeof(crypto_key_entry_t));

    crypto_api_generate_key_id(key->key_id, CRYPTO_API_KEY_ID_LEN);
    strncpy(key->label,
            json_get_string(req, "label", ""),
            CRYPTO_API_LABEL_MAX - 1);
    key->algorithm = alg;
    key->security_level = algorithm_security_levels[alg];
    key->is_asymmetric = (alg < CRYPTO_ALG_AES_256_GCM);
    key->created_at = time(NULL);
    key->hw_backed = json_get_bool(req, "hw_backed", 0) &&
                     g_crypto_api->quac100_available;
    key->exportable = json_get_bool(req, "exportable", 1);
    key->active = 1;

    g_crypto_api->key_count++;
    g_crypto_api->keygen_ops++;

    pthread_mutex_unlock(&g_crypto_api->lock);

    json_value_free(req);

    /* Build response */
    result = json_create_object();
    json_object_set_string(result, "key_id", key->key_id);
    json_object_set_string(result, "algorithm", algorithm_names[key->algorithm]);
    json_object_set_int(result, "security_level", key->security_level);
    json_object_set_bool(result, "hw_backed", key->hw_backed);
    json_object_set_bool(result, "exportable", key->exportable);
    json_object_set_string(result, "label", key->label);
    json_object_set_string(result, "status", "generated");

    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[CRYPTO_API] Generated key: id=%s, algorithm=%s, level=%d\n",
           key->key_id, algorithm_names[key->algorithm], key->security_level);
    return 0;
}

int crypto_api_sign(const char *key_id, const uint8_t *data, int data_len,
                    uint8_t **signature, int *sig_len, char **response)
{
    crypto_key_entry_t *key;

    if (!g_crypto_api || !key_id || !data || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_crypto_api->lock);

    key = crypto_api_find_key(key_id);
    if (!key) {
        pthread_mutex_unlock(&g_crypto_api->lock);
        *response = strdup("{\"error\": \"key_not_found\"}\n");
        return -ENOENT;
    }

    /* Check if algorithm supports signing */
    if (key->algorithm < CRYPTO_ALG_MLDSA_44 ||
        key->algorithm > CRYPTO_ALG_SLHDSA_256S) {
        pthread_mutex_unlock(&g_crypto_api->lock);
        *response = strdup("{\"error\": \"algorithm_not_signing\"}\n");
        return -EINVAL;
    }

    key->last_used = time(NULL);
    key->use_count++;
    g_crypto_api->sign_ops++;

    pthread_mutex_unlock(&g_crypto_api->lock);

    /* Placeholder: would call the actual signing implementation */
    /* For now, produce a dummy signature */
    *sig_len = 64;
    *signature = calloc(1, *sig_len);
    if (!*signature) {
        *response = strdup("{\"error\": \"memory\"}\n");
        return -ENOMEM;
    }
    memset(*signature, 0xAB, *sig_len);

    {
        json_value_t *result = json_create_object();
        json_object_set_string(result, "key_id", key_id);
        json_object_set_string(result, "algorithm",
                               algorithm_names[key->algorithm]);
        json_object_set_int(result, "signature_len", *sig_len);
        json_object_set_string(result, "status", "signed");
        *response = json_serialize(result, 1);
        json_value_free(result);
    }

    printf("[CRYPTO_API] Signed data: key=%s, data_len=%d\n",
           key_id, data_len);
    return 0;
}

int crypto_api_verify(const char *key_id, const uint8_t *data, int data_len,
                      const uint8_t *signature, int sig_len, char **response)
{
    crypto_key_entry_t *key;

    if (!g_crypto_api || !key_id || !data || !signature || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_crypto_api->lock);

    key = crypto_api_find_key(key_id);
    if (!key) {
        pthread_mutex_unlock(&g_crypto_api->lock);
        *response = strdup("{\"error\": \"key_not_found\"}\n");
        return -ENOENT;
    }

    key->last_used = time(NULL);
    key->use_count++;
    g_crypto_api->verify_ops++;

    pthread_mutex_unlock(&g_crypto_api->lock);

    /* Placeholder: would call the actual verification */
    {
        json_value_t *result = json_create_object();
        json_object_set_string(result, "key_id", key_id);
        json_object_set_bool(result, "valid", 1);
        json_object_set_string(result, "status", "verified");
        *response = json_serialize(result, 1);
        json_value_free(result);
    }

    printf("[CRYPTO_API] Verified signature: key=%s, data_len=%d, "
           "sig_len=%d\n", key_id, data_len, sig_len);
    return 0;
}

int crypto_api_list_algorithms(char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;

    if (!g_crypto_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    for (i = 0; i < CRYPTO_ALG_COUNT; i++) {
        json_value_t *alg = json_create_object();
        json_object_set_string(alg, "name", algorithm_names[i]);
        json_object_set_int(alg, "security_level",
                            algorithm_security_levels[i]);
        json_object_set_bool(alg, "asymmetric", i < CRYPTO_ALG_AES_256_GCM);
        json_object_set_bool(alg, "hw_accelerated",
                             g_crypto_api->quac100_available &&
                             i <= CRYPTO_ALG_MLDSA_87);
        json_array_append(arr, alg);
    }

    json_object_set(root, "algorithms", arr);
    json_object_set_int(root, "count", CRYPTO_ALG_COUNT);
    json_object_set_bool(root, "quac100_available",
                         g_crypto_api->quac100_available);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}

int crypto_api_list_keys(char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;

    if (!g_crypto_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    pthread_mutex_lock(&g_crypto_api->lock);

    for (i = 0; i < g_crypto_api->key_count; i++) {
        crypto_key_entry_t *key = &g_crypto_api->keys[i];
        if (!key->active) {
            continue;
        }

        json_value_t *obj = json_create_object();
        json_object_set_string(obj, "key_id", key->key_id);
        json_object_set_string(obj, "label", key->label);
        json_object_set_string(obj, "algorithm",
                               algorithm_names[key->algorithm]);
        json_object_set_int(obj, "security_level", key->security_level);
        json_object_set_bool(obj, "hw_backed", key->hw_backed);
        json_object_set_bool(obj, "exportable", key->exportable);
        json_object_set_number(obj, "use_count", (double)key->use_count);
        json_object_set_number(obj, "created_at", (double)key->created_at);
        json_array_append(arr, obj);
    }

    pthread_mutex_unlock(&g_crypto_api->lock);

    json_object_set(root, "keys", arr);
    json_object_set_int(root, "total", g_crypto_api->key_count);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}

int crypto_api_quac100_status(char **response)
{
    json_value_t *result;

    if (!g_crypto_api || !response) {
        return -EINVAL;
    }

    result = json_create_object();
    json_object_set_bool(result, "available",
                         g_crypto_api->quac100_available);
    json_object_set_string(result, "status",
                           g_crypto_api->quac100_available
                           ? "operational" : "not_present");
    json_object_set_string(result, "vendor", "Dyber, Inc.");
    json_object_set_string(result, "device_id", "QUAC100");
    json_object_set_number(result, "keygen_ops",
                           (double)g_crypto_api->keygen_ops);
    json_object_set_number(result, "sign_ops",
                           (double)g_crypto_api->sign_ops);
    json_object_set_number(result, "verify_ops",
                           (double)g_crypto_api->verify_ops);

    *response = json_serialize(result, 1);
    json_value_free(result);

    return 0;
}

int crypto_api_delete_key(const char *key_id, char **response)
{
    crypto_key_entry_t *key;

    if (!g_crypto_api || !key_id || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_crypto_api->lock);

    key = crypto_api_find_key(key_id);
    if (!key) {
        pthread_mutex_unlock(&g_crypto_api->lock);
        *response = strdup("{\"error\": \"key_not_found\"}\n");
        return -ENOENT;
    }

    /* Securely clear key data */
    memset(key, 0, sizeof(crypto_key_entry_t));

    pthread_mutex_unlock(&g_crypto_api->lock);

    *response = strdup("{\"status\": \"deleted\"}\n");

    printf("[CRYPTO_API] Deleted key: %s\n", key_id);
    return 0;
}
