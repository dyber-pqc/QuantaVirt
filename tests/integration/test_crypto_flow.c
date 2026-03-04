/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Cryptographic Flow Integration Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for end-to-end cryptographic flows: AEAD encrypt/decrypt,
 * ML-KEM key exchange, ML-DSA sign/verify, keystore round-trip,
 * and combined KEM+encrypt pipelines.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define MLKEM_PK_SIZE       1184
#define MLKEM_SK_SIZE       2400
#define MLKEM_CT_SIZE       1088
#define MLKEM_SS_SIZE       32

#define MLDSA_PK_SIZE       1952
#define MLDSA_SK_SIZE       4032
#define MLDSA_SIG_SIZE      3309

#define AEAD_KEY_SIZE       32
#define AEAD_NONCE_SIZE     12
#define AEAD_TAG_SIZE       16
#define MAX_MSG_SIZE        256

#define KEYSTORE_MAX_KEYS   16
#define KEY_LABEL_LEN       32

/* =========================================================================
 * Mock AEAD
 * =========================================================================
 */

static int aead_encrypt(const unsigned char *key, const unsigned char *nonce,
                        const unsigned char *plaintext, int pt_len,
                        unsigned char *ciphertext, unsigned char *tag) {
    if (!key || !nonce || !plaintext || !ciphertext || !tag) return -1;
    /* Mock: XOR plaintext with key[0] */
    for (int i = 0; i < pt_len; i++)
        ciphertext[i] = plaintext[i] ^ key[0];
    /* Mock tag: hash of ciphertext */
    memset(tag, 0, AEAD_TAG_SIZE);
    for (int i = 0; i < pt_len; i++)
        tag[i % AEAD_TAG_SIZE] ^= ciphertext[i];
    tag[0] ^= nonce[0];
    return 0;
}

static int aead_decrypt(const unsigned char *key, const unsigned char *nonce,
                        const unsigned char *ciphertext, int ct_len,
                        const unsigned char *tag, unsigned char *plaintext) {
    if (!key || !nonce || !ciphertext || !tag || !plaintext) return -1;
    /* Verify tag */
    unsigned char expected_tag[AEAD_TAG_SIZE];
    memset(expected_tag, 0, AEAD_TAG_SIZE);
    for (int i = 0; i < ct_len; i++)
        expected_tag[i % AEAD_TAG_SIZE] ^= ciphertext[i];
    expected_tag[0] ^= nonce[0];
    if (memcmp(tag, expected_tag, AEAD_TAG_SIZE) != 0) return -1;
    /* Decrypt: XOR with key[0] */
    for (int i = 0; i < ct_len; i++)
        plaintext[i] = ciphertext[i] ^ key[0];
    return 0;
}

/* =========================================================================
 * Mock ML-KEM
 * =========================================================================
 */

static int mlkem_keygen(unsigned char *pk, unsigned char *sk) {
    if (!pk || !sk) return -1;
    memset(pk, 0xAA, MLKEM_PK_SIZE);
    memset(sk, 0xBB, MLKEM_SK_SIZE);
    /* Embed pk hash in sk for decaps verification */
    for (int i = 0; i < 32; i++)
        sk[MLKEM_SK_SIZE - 32 + i] = pk[i];
    return 0;
}

static int mlkem_encaps(const unsigned char *pk, unsigned char *ct,
                        unsigned char *shared_secret) {
    if (!pk || !ct || !shared_secret) return -1;
    memset(ct, 0xCC, MLKEM_CT_SIZE);
    /* Embed pk marker in ct */
    for (int i = 0; i < 32; i++)
        ct[i] = pk[i] ^ 0x55;
    /* Derive shared secret from pk */
    for (int i = 0; i < MLKEM_SS_SIZE; i++)
        shared_secret[i] = pk[i % MLKEM_PK_SIZE] ^ 0x77;
    return 0;
}

static int mlkem_decaps(const unsigned char *sk, const unsigned char *ct,
                        unsigned char *shared_secret) {
    if (!sk || !ct || !shared_secret) return -1;
    /* Verify ct was made with matching pk */
    unsigned char expected_ct_prefix[32];
    for (int i = 0; i < 32; i++)
        expected_ct_prefix[i] = sk[MLKEM_SK_SIZE - 32 + i] ^ 0x55;
    if (memcmp(ct, expected_ct_prefix, 32) != 0) {
        /* Implicit rejection: return random-looking bytes */
        for (int i = 0; i < MLKEM_SS_SIZE; i++)
            shared_secret[i] = (unsigned char)(ct[i] ^ 0xDE);
        return 0;
    }
    /* Derive same shared secret */
    for (int i = 0; i < MLKEM_SS_SIZE; i++)
        shared_secret[i] = sk[MLKEM_SK_SIZE - 32 + (i % 32)] ^ 0x77;
    return 0;
}

/* =========================================================================
 * Mock ML-DSA
 * =========================================================================
 */

static int mldsa_keygen(unsigned char *pk, unsigned char *sk) {
    if (!pk || !sk) return -1;
    memset(pk, 0xDD, MLDSA_PK_SIZE);
    memset(sk, 0xEE, MLDSA_SK_SIZE);
    /* Store pk hash in sk for signing */
    for (int i = 0; i < 64; i++)
        sk[i] = pk[i % MLDSA_PK_SIZE];
    return 0;
}

static int mldsa_sign(const unsigned char *sk, const unsigned char *msg,
                      int msg_len, unsigned char *sig) {
    if (!sk || !msg || !sig) return -1;
    memset(sig, 0, MLDSA_SIG_SIZE);
    /* Mock signature: XOR of sk prefix and message hash */
    for (int i = 0; i < msg_len && i < MLDSA_SIG_SIZE; i++)
        sig[i] = sk[i % 64] ^ msg[i];
    sig[MLDSA_SIG_SIZE - 1] = 0x01; /* validity marker */
    return 0;
}

static int mldsa_verify(const unsigned char *pk, const unsigned char *msg,
                        int msg_len, const unsigned char *sig) {
    if (!pk || !msg || !sig) return -1;
    /* Recompute expected signature */
    unsigned char expected[MLDSA_SIG_SIZE];
    memset(expected, 0, MLDSA_SIG_SIZE);
    for (int i = 0; i < msg_len && i < MLDSA_SIG_SIZE; i++)
        expected[i] = pk[i % MLDSA_PK_SIZE] ^ msg[i];
    expected[MLDSA_SIG_SIZE - 1] = 0x01;
    return memcmp(sig, expected, MLDSA_SIG_SIZE) == 0 ? 0 : -1;
}

/* =========================================================================
 * Mock Keystore
 * =========================================================================
 */

typedef enum {
    KEY_TYPE_KEM = 0,
    KEY_TYPE_DSA,
    KEY_TYPE_SYMMETRIC
} key_type_t;

typedef struct {
    int used;
    key_type_t type;
    char label[KEY_LABEL_LEN];
    unsigned char data[256];
    int data_len;
} mock_key_entry_t;

static mock_key_entry_t g_keystore[KEYSTORE_MAX_KEYS];

static void keystore_reset(void) {
    memset(g_keystore, 0, sizeof(g_keystore));
}

static int keystore_store(const char *label, key_type_t type,
                          const unsigned char *data, int data_len) {
    for (int i = 0; i < KEYSTORE_MAX_KEYS; i++) {
        if (!g_keystore[i].used) {
            g_keystore[i].used = 1;
            g_keystore[i].type = type;
            strncpy(g_keystore[i].label, label, KEY_LABEL_LEN - 1);
            int copy_len = data_len > 256 ? 256 : data_len;
            memcpy(g_keystore[i].data, data, (size_t)copy_len);
            g_keystore[i].data_len = copy_len;
            return i;
        }
    }
    return -1;
}

static int keystore_retrieve(int handle, unsigned char *data, int *data_len) {
    if (handle < 0 || handle >= KEYSTORE_MAX_KEYS) return -1;
    if (!g_keystore[handle].used) return -1;
    int len = g_keystore[handle].data_len;
    memcpy(data, g_keystore[handle].data, (size_t)len);
    *data_len = len;
    return 0;
}

static int keystore_delete(int handle) {
    if (handle < 0 || handle >= KEYSTORE_MAX_KEYS) return -1;
    if (!g_keystore[handle].used) return -1;
    memset(&g_keystore[handle], 0, sizeof(mock_key_entry_t));
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_aead_encrypt_decrypt(void) {
    unsigned char key[AEAD_KEY_SIZE];
    unsigned char nonce[AEAD_NONCE_SIZE];
    memset(key, 0x42, AEAD_KEY_SIZE);
    memset(nonce, 0x01, AEAD_NONCE_SIZE);

    const char *msg = "Hello QuantaVirt!";
    int msg_len = (int)strlen(msg);
    unsigned char ct[MAX_MSG_SIZE];
    unsigned char tag[AEAD_TAG_SIZE];
    unsigned char pt[MAX_MSG_SIZE];

    assert(aead_encrypt(key, nonce, (const unsigned char *)msg, msg_len, ct, tag) == 0);
    assert(aead_decrypt(key, nonce, ct, msg_len, tag, pt) == 0);
    assert(memcmp(pt, msg, (size_t)msg_len) == 0);
    printf("  test_aead_encrypt_decrypt: PASSED\n");
}

static void test_aead_tampered_tag(void) {
    unsigned char key[AEAD_KEY_SIZE];
    unsigned char nonce[AEAD_NONCE_SIZE];
    memset(key, 0x42, AEAD_KEY_SIZE);
    memset(nonce, 0x01, AEAD_NONCE_SIZE);

    const char *msg = "Sensitive data";
    int msg_len = (int)strlen(msg);
    unsigned char ct[MAX_MSG_SIZE];
    unsigned char tag[AEAD_TAG_SIZE];
    unsigned char pt[MAX_MSG_SIZE];

    assert(aead_encrypt(key, nonce, (const unsigned char *)msg, msg_len, ct, tag) == 0);
    tag[0] ^= 0xFF; /* Tamper */
    assert(aead_decrypt(key, nonce, ct, msg_len, tag, pt) == -1);
    printf("  test_aead_tampered_tag: PASSED\n");
}

static void test_mlkem_key_exchange(void) {
    unsigned char pk[MLKEM_PK_SIZE], sk[MLKEM_SK_SIZE];
    unsigned char ct[MLKEM_CT_SIZE];
    unsigned char ss_enc[MLKEM_SS_SIZE], ss_dec[MLKEM_SS_SIZE];

    assert(mlkem_keygen(pk, sk) == 0);
    assert(mlkem_encaps(pk, ct, ss_enc) == 0);
    assert(mlkem_decaps(sk, ct, ss_dec) == 0);
    assert(memcmp(ss_enc, ss_dec, MLKEM_SS_SIZE) == 0);
    printf("  test_mlkem_key_exchange: PASSED\n");
}

static void test_mldsa_sign_verify(void) {
    unsigned char pk[MLDSA_PK_SIZE], sk[MLDSA_SK_SIZE];
    unsigned char sig[MLDSA_SIG_SIZE];
    const char *msg = "Attestation payload";
    int msg_len = (int)strlen(msg);

    assert(mldsa_keygen(pk, sk) == 0);
    assert(mldsa_sign(sk, (const unsigned char *)msg, msg_len, sig) == 0);
    assert(mldsa_verify(pk, (const unsigned char *)msg, msg_len, sig) == 0);
    printf("  test_mldsa_sign_verify: PASSED\n");
}

static void test_mldsa_wrong_message_fails(void) {
    unsigned char pk[MLDSA_PK_SIZE], sk[MLDSA_SK_SIZE];
    unsigned char sig[MLDSA_SIG_SIZE];
    const char *msg1 = "Original message";
    const char *msg2 = "Tampered message";

    assert(mldsa_keygen(pk, sk) == 0);
    assert(mldsa_sign(sk, (const unsigned char *)msg1, (int)strlen(msg1), sig) == 0);
    assert(mldsa_verify(pk, (const unsigned char *)msg2, (int)strlen(msg2), sig) == -1);
    printf("  test_mldsa_wrong_message_fails: PASSED\n");
}

static void test_keystore_round_trip(void) {
    keystore_reset();
    unsigned char key_data[32];
    memset(key_data, 0xAB, 32);

    int handle = keystore_store("aes-key", KEY_TYPE_SYMMETRIC, key_data, 32);
    assert(handle >= 0);

    unsigned char retrieved[256];
    int retrieved_len = 0;
    assert(keystore_retrieve(handle, retrieved, &retrieved_len) == 0);
    assert(retrieved_len == 32);
    assert(memcmp(retrieved, key_data, 32) == 0);

    assert(keystore_delete(handle) == 0);
    assert(keystore_retrieve(handle, retrieved, &retrieved_len) == -1);
    printf("  test_keystore_round_trip: PASSED\n");
}

static void test_kem_then_encrypt_flow(void) {
    /* Full pipeline: KEM key exchange -> derive AEAD key -> encrypt */
    unsigned char pk[MLKEM_PK_SIZE], sk[MLKEM_SK_SIZE];
    unsigned char ct_kem[MLKEM_CT_SIZE];
    unsigned char ss_enc[MLKEM_SS_SIZE], ss_dec[MLKEM_SS_SIZE];

    assert(mlkem_keygen(pk, sk) == 0);
    assert(mlkem_encaps(pk, ct_kem, ss_enc) == 0);
    assert(mlkem_decaps(sk, ct_kem, ss_dec) == 0);
    assert(memcmp(ss_enc, ss_dec, MLKEM_SS_SIZE) == 0);

    /* Use shared secret as AEAD key */
    unsigned char nonce[AEAD_NONCE_SIZE];
    memset(nonce, 0x01, AEAD_NONCE_SIZE);
    const char *msg = "Encrypted with KEM-derived key";
    int msg_len = (int)strlen(msg);
    unsigned char ct_aead[MAX_MSG_SIZE], tag[AEAD_TAG_SIZE], pt[MAX_MSG_SIZE];

    assert(aead_encrypt(ss_enc, nonce, (const unsigned char *)msg, msg_len,
                        ct_aead, tag) == 0);
    assert(aead_decrypt(ss_dec, nonce, ct_aead, msg_len, tag, pt) == 0);
    assert(memcmp(pt, msg, (size_t)msg_len) == 0);
    printf("  test_kem_then_encrypt_flow: PASSED\n");
}

static void test_sign_then_verify_attestation(void) {
    /* Sign attestation data, then verify */
    unsigned char pk[MLDSA_PK_SIZE], sk[MLDSA_SK_SIZE];
    unsigned char sig[MLDSA_SIG_SIZE];

    /* Build attestation blob */
    unsigned char attestation[64];
    memset(attestation, 0, 64);
    memcpy(attestation, "QV-ATTEST-v1", 12);
    attestation[12] = 0x01; /* version */
    attestation[13] = 0x00; /* flags */

    assert(mldsa_keygen(pk, sk) == 0);
    assert(mldsa_sign(sk, attestation, 64, sig) == 0);
    assert(mldsa_verify(pk, attestation, 64, sig) == 0);
    printf("  test_sign_then_verify_attestation: PASSED\n");
}

static void test_multiple_keys_in_keystore(void) {
    keystore_reset();
    unsigned char k1[32], k2[32], k3[32];
    memset(k1, 0x11, 32);
    memset(k2, 0x22, 32);
    memset(k3, 0x33, 32);

    int h1 = keystore_store("kem-key", KEY_TYPE_KEM, k1, 32);
    int h2 = keystore_store("dsa-key", KEY_TYPE_DSA, k2, 32);
    int h3 = keystore_store("sym-key", KEY_TYPE_SYMMETRIC, k3, 32);
    assert(h1 >= 0 && h2 >= 0 && h3 >= 0);
    assert(h1 != h2 && h2 != h3);

    unsigned char buf[256];
    int buf_len;
    assert(keystore_retrieve(h1, buf, &buf_len) == 0);
    assert(buf[0] == 0x11);
    assert(keystore_retrieve(h2, buf, &buf_len) == 0);
    assert(buf[0] == 0x22);
    assert(keystore_retrieve(h3, buf, &buf_len) == 0);
    assert(buf[0] == 0x33);
    printf("  test_multiple_keys_in_keystore: PASSED\n");
}

static void test_invalid_kem_ciphertext(void) {
    unsigned char pk[MLKEM_PK_SIZE], sk[MLKEM_SK_SIZE];
    unsigned char ct[MLKEM_CT_SIZE];
    unsigned char ss_enc[MLKEM_SS_SIZE], ss_dec[MLKEM_SS_SIZE];

    assert(mlkem_keygen(pk, sk) == 0);
    assert(mlkem_encaps(pk, ct, ss_enc) == 0);

    /* Tamper with ciphertext */
    ct[0] ^= 0xFF;
    ct[1] ^= 0xFF;
    assert(mlkem_decaps(sk, ct, ss_dec) == 0); /* Implicit rejection */
    /* Shared secrets should differ */
    assert(memcmp(ss_enc, ss_dec, MLKEM_SS_SIZE) != 0);
    printf("  test_invalid_kem_ciphertext: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Crypto Flow Integration Tests ===\n");

    test_aead_encrypt_decrypt();
    test_aead_tampered_tag();
    test_mlkem_key_exchange();
    test_mldsa_sign_verify();
    test_mldsa_wrong_message_fails();
    test_keystore_round_trip();
    test_kem_then_encrypt_flow();
    test_sign_then_verify_attestation();
    test_multiple_keys_in_keystore();
    test_invalid_kem_ciphertext();

    printf("=== All 10 Crypto Flow tests PASSED ===\n");
    return 0;
}
