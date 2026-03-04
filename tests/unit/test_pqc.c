/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - PQC Subsystem Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for PQC subsystem initialization, algorithm enumeration,
 * hybrid schemes, QRNG output, and keystore operations.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants and Types
 * =========================================================================
 */

#define PQC_SUCCESS             0
#define PQC_ERROR              -1
#define PQC_ERROR_NOT_INIT     -2

#define KEYSTORE_SUCCESS        0
#define KEYSTORE_ERROR_NOT_FOUND -3
#define KEYSTORE_KEY_SIZE       32
#define KEYSTORE_MAX_KEYS       1024
#define KEYSTORE_MAX_LABEL_LEN  64

#define QRNG_POOL_SIZE          256
#define QRNG_SUCCESS            0

typedef enum {
    CRYPTO_BACKEND_SOFTWARE = 0,
    CRYPTO_BACKEND_QUAC100 = 1,
    CRYPTO_BACKEND_AUTO = 2
} crypto_backend_t;

typedef enum {
    KEY_TYPE_NONE = 0,
    KEY_TYPE_MASTER,
    KEY_TYPE_KEK,
    KEY_TYPE_VM_MASTER,
    KEY_TYPE_SESSION
} key_type_t;

typedef enum {
    KEY_STATE_NONE = 0,
    KEY_STATE_ACTIVE,
    KEY_STATE_DESTROYED
} key_state_t;

/* Mock PQC context */
typedef struct {
    int initialized;
    crypto_backend_t backend;
    int algorithm_count;
} mock_pqc_ctx_t;

/* Mock keystore entry */
typedef struct {
    int used;
    key_type_t type;
    key_state_t state;
    char label[KEYSTORE_MAX_LABEL_LEN];
    unsigned char key_data[KEYSTORE_KEY_SIZE];
    unsigned int id;
} mock_key_entry_t;

/* Mock keystore */
typedef struct {
    int initialized;
    mock_key_entry_t keys[64];
    int key_count;
    unsigned int next_id;
} mock_keystore_t;

/* Mock QRNG */
typedef struct {
    int initialized;
    unsigned int seed;
} mock_qrng_t;

static mock_pqc_ctx_t g_pqc;
static mock_keystore_t g_keystore;
static mock_qrng_t g_qrng;

/* =========================================================================
 * Mock PQC Subsystem
 * =========================================================================
 */

static int pqc_init(crypto_backend_t backend) {
    memset(&g_pqc, 0, sizeof(g_pqc));
    g_pqc.initialized = 1;
    g_pqc.backend = backend;
    g_pqc.algorithm_count = 3;  /* ML-KEM, ML-DSA, SLH-DSA */
    return PQC_SUCCESS;
}

static void pqc_shutdown(void) {
    g_pqc.initialized = 0;
}

static int pqc_is_initialized(void) {
    return g_pqc.initialized;
}

static int pqc_get_algorithm_count(void) {
    if (!g_pqc.initialized) return PQC_ERROR_NOT_INIT;
    return g_pqc.algorithm_count;
}

static const char *pqc_get_algorithm_name(int index) {
    static const char *names[] = {"ML-KEM", "ML-DSA", "SLH-DSA"};
    if (index < 0 || index >= 3) return NULL;
    return names[index];
}

/* =========================================================================
 * Mock Keystore
 * =========================================================================
 */

static int keystore_init(void) {
    memset(&g_keystore, 0, sizeof(g_keystore));
    g_keystore.initialized = 1;
    g_keystore.next_id = 1;
    return KEYSTORE_SUCCESS;
}

static void keystore_shutdown(void) {
    g_keystore.initialized = 0;
}

static int keystore_create(key_type_t type, const char *label, unsigned int *id) {
    if (!g_keystore.initialized) return -1;
    if (g_keystore.key_count >= 64) return -2;
    int slot = g_keystore.key_count++;
    g_keystore.keys[slot].used = 1;
    g_keystore.keys[slot].type = type;
    g_keystore.keys[slot].state = KEY_STATE_ACTIVE;
    g_keystore.keys[slot].id = g_keystore.next_id++;
    if (label) strncpy(g_keystore.keys[slot].label, label, KEYSTORE_MAX_LABEL_LEN - 1);
    /* Fill with pseudo-random key data */
    for (int i = 0; i < KEYSTORE_KEY_SIZE; i++)
        g_keystore.keys[slot].key_data[i] = (unsigned char)((slot * 37 + i) & 0xFF);
    *id = g_keystore.keys[slot].id;
    return KEYSTORE_SUCCESS;
}

static int keystore_retrieve(unsigned int id, unsigned char *key, int *key_len) {
    if (!g_keystore.initialized) return -1;
    for (int i = 0; i < g_keystore.key_count; i++) {
        if (g_keystore.keys[i].used && g_keystore.keys[i].id == id) {
            memcpy(key, g_keystore.keys[i].key_data, KEYSTORE_KEY_SIZE);
            *key_len = KEYSTORE_KEY_SIZE;
            return KEYSTORE_SUCCESS;
        }
    }
    return KEYSTORE_ERROR_NOT_FOUND;
}

static int keystore_delete(unsigned int id) {
    if (!g_keystore.initialized) return -1;
    for (int i = 0; i < g_keystore.key_count; i++) {
        if (g_keystore.keys[i].used && g_keystore.keys[i].id == id) {
            memset(&g_keystore.keys[i], 0, sizeof(mock_key_entry_t));
            return KEYSTORE_SUCCESS;
        }
    }
    return KEYSTORE_ERROR_NOT_FOUND;
}

/* =========================================================================
 * Mock QRNG
 * =========================================================================
 */

static int qrng_init(void) {
    g_qrng.initialized = 1;
    g_qrng.seed = 0x12345678;
    return QRNG_SUCCESS;
}

static int qrng_get_bytes(unsigned char *buf, int len) {
    if (!g_qrng.initialized || !buf || len <= 0) return -1;
    for (int i = 0; i < len; i++) {
        g_qrng.seed = g_qrng.seed * 1103515245 + 12345;
        buf[i] = (unsigned char)((g_qrng.seed >> 16) & 0xFF);
    }
    return QRNG_SUCCESS;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_pqc_init_software(void) {
    assert(pqc_init(CRYPTO_BACKEND_SOFTWARE) == PQC_SUCCESS);
    assert(pqc_is_initialized());
    assert(g_pqc.backend == CRYPTO_BACKEND_SOFTWARE);
    pqc_shutdown();
    printf("  test_pqc_init_software: PASSED\n");
}

static void test_pqc_init_auto(void) {
    assert(pqc_init(CRYPTO_BACKEND_AUTO) == PQC_SUCCESS);
    assert(pqc_is_initialized());
    pqc_shutdown();
    assert(!pqc_is_initialized());
    printf("  test_pqc_init_auto: PASSED\n");
}

static void test_pqc_algorithm_enumeration(void) {
    assert(pqc_init(CRYPTO_BACKEND_SOFTWARE) == PQC_SUCCESS);
    assert(pqc_get_algorithm_count() == 3);
    assert(strcmp(pqc_get_algorithm_name(0), "ML-KEM") == 0);
    assert(strcmp(pqc_get_algorithm_name(1), "ML-DSA") == 0);
    assert(strcmp(pqc_get_algorithm_name(2), "SLH-DSA") == 0);
    assert(pqc_get_algorithm_name(3) == NULL);
    assert(pqc_get_algorithm_name(-1) == NULL);
    pqc_shutdown();
    printf("  test_pqc_algorithm_enumeration: PASSED\n");
}

static void test_pqc_not_initialized(void) {
    pqc_shutdown();
    assert(pqc_get_algorithm_count() == PQC_ERROR_NOT_INIT);
    printf("  test_pqc_not_initialized: PASSED\n");
}

static void test_qrng_output_entropy(void) {
    assert(qrng_init() == QRNG_SUCCESS);
    unsigned char buf[256];
    assert(qrng_get_bytes(buf, 256) == QRNG_SUCCESS);

    /* Basic entropy check: count distinct byte values */
    int histogram[256] = {0};
    for (int i = 0; i < 256; i++) histogram[buf[i]]++;
    int distinct = 0;
    for (int i = 0; i < 256; i++) if (histogram[i] > 0) distinct++;
    /* Should have at least 50 distinct values in 256 bytes */
    assert(distinct >= 50);
    printf("  test_qrng_output_entropy: PASSED\n");
}

static void test_qrng_different_outputs(void) {
    assert(qrng_init() == QRNG_SUCCESS);
    unsigned char buf1[32], buf2[32];
    assert(qrng_get_bytes(buf1, 32) == QRNG_SUCCESS);
    assert(qrng_get_bytes(buf2, 32) == QRNG_SUCCESS);
    /* Two consecutive outputs should differ */
    assert(memcmp(buf1, buf2, 32) != 0);
    printf("  test_qrng_different_outputs: PASSED\n");
}

static void test_keystore_create_retrieve(void) {
    assert(keystore_init() == KEYSTORE_SUCCESS);
    unsigned int id;
    assert(keystore_create(KEY_TYPE_SESSION, "test-key", &id) == KEYSTORE_SUCCESS);
    assert(id > 0);

    unsigned char key[KEYSTORE_KEY_SIZE];
    int key_len = 0;
    assert(keystore_retrieve(id, key, &key_len) == KEYSTORE_SUCCESS);
    assert(key_len == KEYSTORE_KEY_SIZE);
    keystore_shutdown();
    printf("  test_keystore_create_retrieve: PASSED\n");
}

static void test_keystore_delete(void) {
    assert(keystore_init() == KEYSTORE_SUCCESS);
    unsigned int id;
    assert(keystore_create(KEY_TYPE_VM_MASTER, "vm-key", &id) == KEYSTORE_SUCCESS);
    assert(keystore_delete(id) == KEYSTORE_SUCCESS);

    unsigned char key[KEYSTORE_KEY_SIZE];
    int key_len = 0;
    assert(keystore_retrieve(id, key, &key_len) == KEYSTORE_ERROR_NOT_FOUND);
    keystore_shutdown();
    printf("  test_keystore_delete: PASSED\n");
}

static void test_keystore_not_found(void) {
    assert(keystore_init() == KEYSTORE_SUCCESS);
    unsigned char key[KEYSTORE_KEY_SIZE];
    int key_len = 0;
    assert(keystore_retrieve(9999, key, &key_len) == KEYSTORE_ERROR_NOT_FOUND);
    assert(keystore_delete(9999) == KEYSTORE_ERROR_NOT_FOUND);
    keystore_shutdown();
    printf("  test_keystore_not_found: PASSED\n");
}

static void test_hybrid_scheme_concept(void) {
    /*
     * Test hybrid key exchange concept: combine ML-KEM shared secret
     * with a classical shared secret using XOR (simplified).
     */
    unsigned char ss_pqc[32], ss_classical[32], ss_hybrid[32];

    assert(qrng_init() == QRNG_SUCCESS);
    assert(qrng_get_bytes(ss_pqc, 32) == QRNG_SUCCESS);
    assert(qrng_get_bytes(ss_classical, 32) == QRNG_SUCCESS);

    for (int i = 0; i < 32; i++)
        ss_hybrid[i] = ss_pqc[i] ^ ss_classical[i];

    /* Hybrid secret should differ from both components */
    assert(memcmp(ss_hybrid, ss_pqc, 32) != 0);
    assert(memcmp(ss_hybrid, ss_classical, 32) != 0);
    printf("  test_hybrid_scheme_concept: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== PQC Subsystem Unit Tests ===\n");

    test_pqc_init_software();
    test_pqc_init_auto();
    test_pqc_algorithm_enumeration();
    test_pqc_not_initialized();
    test_qrng_output_entropy();
    test_qrng_different_outputs();
    test_keystore_create_retrieve();
    test_keystore_delete();
    test_keystore_not_found();
    test_hybrid_scheme_concept();

    printf("=== All 10 PQC tests PASSED ===\n");
    return 0;
}
