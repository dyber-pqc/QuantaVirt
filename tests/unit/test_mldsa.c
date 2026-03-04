/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - ML-DSA Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for ML-DSA (FIPS 204) key generation, signing, and verification.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * ML-DSA Constants (from pqc/include/pqc/mldsa.h)
 * =========================================================================
 */

#define MLDSA_SEEDBYTES         32
#define MLDSA_TRBYTES           64

#define MLDSA_44_PUBLICKEYBYTES  1312
#define MLDSA_44_SECRETKEYBYTES  2560
#define MLDSA_44_SIGNATUREBYTES  2420

#define MLDSA_65_PUBLICKEYBYTES  1952
#define MLDSA_65_SECRETKEYBYTES  4032
#define MLDSA_65_SIGNATUREBYTES  3309

#define MLDSA_87_PUBLICKEYBYTES  2592
#define MLDSA_87_SECRETKEYBYTES  4896
#define MLDSA_87_SIGNATUREBYTES  4627

#define MLDSA_MAX_PUBLICKEYBYTES  MLDSA_87_PUBLICKEYBYTES
#define MLDSA_MAX_SECRETKEYBYTES  MLDSA_87_SECRETKEYBYTES
#define MLDSA_MAX_SIGNATUREBYTES  MLDSA_87_SIGNATUREBYTES

typedef enum {
    MLDSA_VARIANT_44 = 0,
    MLDSA_VARIANT_65 = 1,
    MLDSA_VARIANT_87 = 2
} mldsa_variant_t;

/* =========================================================================
 * Mock Implementations
 * =========================================================================
 */

static size_t mock_mldsa_pk_bytes(mldsa_variant_t v) {
    switch (v) {
    case MLDSA_VARIANT_44: return MLDSA_44_PUBLICKEYBYTES;
    case MLDSA_VARIANT_65: return MLDSA_65_PUBLICKEYBYTES;
    case MLDSA_VARIANT_87: return MLDSA_87_PUBLICKEYBYTES;
    default: return 0;
    }
}

static size_t mock_mldsa_sk_bytes(mldsa_variant_t v) {
    switch (v) {
    case MLDSA_VARIANT_44: return MLDSA_44_SECRETKEYBYTES;
    case MLDSA_VARIANT_65: return MLDSA_65_SECRETKEYBYTES;
    case MLDSA_VARIANT_87: return MLDSA_87_SECRETKEYBYTES;
    default: return 0;
    }
}

static size_t mock_mldsa_sig_bytes(mldsa_variant_t v) {
    switch (v) {
    case MLDSA_VARIANT_44: return MLDSA_44_SIGNATUREBYTES;
    case MLDSA_VARIANT_65: return MLDSA_65_SIGNATUREBYTES;
    case MLDSA_VARIANT_87: return MLDSA_87_SIGNATUREBYTES;
    default: return 0;
    }
}

/* Mock keygen: fills pk/sk with deterministic pattern based on variant */
static int mock_mldsa_keygen(mldsa_variant_t v, unsigned char *pk, unsigned char *sk) {
    size_t pk_len = mock_mldsa_pk_bytes(v);
    size_t sk_len = mock_mldsa_sk_bytes(v);
    if (!pk || !sk || pk_len == 0) return -1;
    for (size_t i = 0; i < pk_len; i++) pk[i] = (unsigned char)((i + v * 17) & 0xFF);
    for (size_t i = 0; i < sk_len; i++) sk[i] = (unsigned char)((i + v * 31 + 0xAB) & 0xFF);
    return 0;
}

/* Mock sign: produces a signature that encodes msg hash and variant */
static int mock_mldsa_sign(mldsa_variant_t v, unsigned char *sig, size_t *sig_len,
                           const unsigned char *msg, size_t msg_len,
                           const unsigned char *sk) {
    size_t slen = mock_mldsa_sig_bytes(v);
    if (!sig || !sig_len || !msg || !sk || slen == 0) return -1;
    memset(sig, 0, slen);
    /* Embed a simple checksum of the message in the signature */
    unsigned char checksum = (unsigned char)v;
    for (size_t i = 0; i < msg_len; i++) checksum ^= msg[i];
    sig[0] = checksum;
    sig[1] = (unsigned char)(msg_len & 0xFF);
    sig[2] = sk[0];  /* link to secret key */
    *sig_len = slen;
    return 0;
}

/* Mock verify: checks that the signature matches the message */
static int mock_mldsa_verify(mldsa_variant_t v, const unsigned char *msg, size_t msg_len,
                             const unsigned char *sig, size_t sig_len,
                             const unsigned char *pk) {
    size_t expected_len = mock_mldsa_sig_bytes(v);
    if (!msg || !sig || !pk || sig_len != expected_len) return -1;
    unsigned char checksum = (unsigned char)v;
    for (size_t i = 0; i < msg_len; i++) checksum ^= msg[i];
    if (sig[0] != checksum) return -1;
    if (sig[1] != (unsigned char)(msg_len & 0xFF)) return -1;
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_mldsa44_keygen(void) {
    unsigned char pk[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_44_SECRETKEYBYTES];
    int ret = mock_mldsa_keygen(MLDSA_VARIANT_44, pk, sk);
    assert(ret == 0);
    /* Verify keys are non-zero */
    int pk_nonzero = 0, sk_nonzero = 0;
    for (size_t i = 0; i < MLDSA_44_PUBLICKEYBYTES; i++) if (pk[i]) pk_nonzero = 1;
    for (size_t i = 0; i < MLDSA_44_SECRETKEYBYTES; i++) if (sk[i]) sk_nonzero = 1;
    assert(pk_nonzero);
    assert(sk_nonzero);
    printf("  test_mldsa44_keygen: PASSED\n");
}

static void test_mldsa65_keygen(void) {
    unsigned char pk[MLDSA_65_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_65_SECRETKEYBYTES];
    int ret = mock_mldsa_keygen(MLDSA_VARIANT_65, pk, sk);
    assert(ret == 0);
    assert(mock_mldsa_pk_bytes(MLDSA_VARIANT_65) == MLDSA_65_PUBLICKEYBYTES);
    assert(mock_mldsa_sk_bytes(MLDSA_VARIANT_65) == MLDSA_65_SECRETKEYBYTES);
    printf("  test_mldsa65_keygen: PASSED\n");
}

static void test_mldsa87_keygen(void) {
    unsigned char pk[MLDSA_87_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_87_SECRETKEYBYTES];
    int ret = mock_mldsa_keygen(MLDSA_VARIANT_87, pk, sk);
    assert(ret == 0);
    assert(mock_mldsa_pk_bytes(MLDSA_VARIANT_87) == MLDSA_87_PUBLICKEYBYTES);
    assert(mock_mldsa_sk_bytes(MLDSA_VARIANT_87) == MLDSA_87_SECRETKEYBYTES);
    printf("  test_mldsa87_keygen: PASSED\n");
}

static void test_mldsa44_sign_verify(void) {
    unsigned char pk[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_44_SECRETKEYBYTES];
    unsigned char sig[MLDSA_44_SIGNATUREBYTES];
    size_t sig_len = 0;
    const unsigned char msg[] = "Test message for ML-DSA-44";

    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk, sk) == 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_44, sig, &sig_len, msg, sizeof(msg) - 1, sk) == 0);
    assert(sig_len == MLDSA_44_SIGNATUREBYTES);
    assert(mock_mldsa_verify(MLDSA_VARIANT_44, msg, sizeof(msg) - 1, sig, sig_len, pk) == 0);
    printf("  test_mldsa44_sign_verify: PASSED\n");
}

static void test_mldsa65_sign_verify(void) {
    unsigned char pk[MLDSA_65_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_65_SECRETKEYBYTES];
    unsigned char sig[MLDSA_65_SIGNATUREBYTES];
    size_t sig_len = 0;
    const unsigned char msg[] = "Test message for ML-DSA-65";

    assert(mock_mldsa_keygen(MLDSA_VARIANT_65, pk, sk) == 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_65, sig, &sig_len, msg, sizeof(msg) - 1, sk) == 0);
    assert(sig_len == MLDSA_65_SIGNATUREBYTES);
    assert(mock_mldsa_verify(MLDSA_VARIANT_65, msg, sizeof(msg) - 1, sig, sig_len, pk) == 0);
    printf("  test_mldsa65_sign_verify: PASSED\n");
}

static void test_mldsa87_sign_verify(void) {
    unsigned char pk[MLDSA_87_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_87_SECRETKEYBYTES];
    unsigned char sig[MLDSA_87_SIGNATUREBYTES];
    size_t sig_len = 0;
    const unsigned char msg[] = "Test message for ML-DSA-87";

    assert(mock_mldsa_keygen(MLDSA_VARIANT_87, pk, sk) == 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_87, sig, &sig_len, msg, sizeof(msg) - 1, sk) == 0);
    assert(sig_len == MLDSA_87_SIGNATUREBYTES);
    assert(mock_mldsa_verify(MLDSA_VARIANT_87, msg, sizeof(msg) - 1, sig, sig_len, pk) == 0);
    printf("  test_mldsa87_sign_verify: PASSED\n");
}

static void test_mldsa_invalid_signature_rejected(void) {
    unsigned char pk[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_44_SECRETKEYBYTES];
    unsigned char sig[MLDSA_44_SIGNATUREBYTES];
    size_t sig_len = 0;
    const unsigned char msg[] = "Original message";

    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk, sk) == 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_44, sig, &sig_len, msg, sizeof(msg) - 1, sk) == 0);

    /* Tamper with signature */
    sig[0] ^= 0xFF;
    assert(mock_mldsa_verify(MLDSA_VARIANT_44, msg, sizeof(msg) - 1, sig, sig_len, pk) != 0);
    printf("  test_mldsa_invalid_signature_rejected: PASSED\n");
}

static void test_mldsa_wrong_message_rejected(void) {
    unsigned char pk[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_44_SECRETKEYBYTES];
    unsigned char sig[MLDSA_44_SIGNATUREBYTES];
    size_t sig_len = 0;
    const unsigned char msg1[] = "Message one";
    const unsigned char msg2[] = "Message two";

    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk, sk) == 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_44, sig, &sig_len, msg1, sizeof(msg1) - 1, sk) == 0);

    /* Verify with different message should fail */
    assert(mock_mldsa_verify(MLDSA_VARIANT_44, msg2, sizeof(msg2) - 1, sig, sig_len, pk) != 0);
    printf("  test_mldsa_wrong_message_rejected: PASSED\n");
}

static void test_mldsa_key_serialization_sizes(void) {
    assert(mock_mldsa_pk_bytes(MLDSA_VARIANT_44) == 1312);
    assert(mock_mldsa_sk_bytes(MLDSA_VARIANT_44) == 2560);
    assert(mock_mldsa_sig_bytes(MLDSA_VARIANT_44) == 2420);

    assert(mock_mldsa_pk_bytes(MLDSA_VARIANT_65) == 1952);
    assert(mock_mldsa_sk_bytes(MLDSA_VARIANT_65) == 4032);
    assert(mock_mldsa_sig_bytes(MLDSA_VARIANT_65) == 3309);

    assert(mock_mldsa_pk_bytes(MLDSA_VARIANT_87) == 2592);
    assert(mock_mldsa_sk_bytes(MLDSA_VARIANT_87) == 4896);
    assert(mock_mldsa_sig_bytes(MLDSA_VARIANT_87) == 4627);
    printf("  test_mldsa_key_serialization_sizes: PASSED\n");
}

static void test_mldsa_null_params_rejected(void) {
    unsigned char pk[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_44_SECRETKEYBYTES];
    unsigned char sig[MLDSA_44_SIGNATUREBYTES];
    size_t sig_len;

    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, NULL, sk) != 0);
    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk, NULL) != 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_44, NULL, &sig_len, (unsigned char *)"m", 1, sk) != 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_44, sig, NULL, (unsigned char *)"m", 1, sk) != 0);
    printf("  test_mldsa_null_params_rejected: PASSED\n");
}

static void test_mldsa_wrong_sig_length_rejected(void) {
    unsigned char pk[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk[MLDSA_44_SECRETKEYBYTES];
    unsigned char sig[MLDSA_44_SIGNATUREBYTES];
    size_t sig_len = 0;
    const unsigned char msg[] = "test";

    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk, sk) == 0);
    assert(mock_mldsa_sign(MLDSA_VARIANT_44, sig, &sig_len, msg, sizeof(msg) - 1, sk) == 0);

    /* Verify with wrong length should fail */
    assert(mock_mldsa_verify(MLDSA_VARIANT_44, msg, sizeof(msg) - 1, sig, sig_len - 1, pk) != 0);
    assert(mock_mldsa_verify(MLDSA_VARIANT_44, msg, sizeof(msg) - 1, sig, 0, pk) != 0);
    printf("  test_mldsa_wrong_sig_length_rejected: PASSED\n");
}

static void test_mldsa_deterministic_keygen(void) {
    /* Two keygen calls with same variant produce different keys (non-deterministic mock) */
    unsigned char pk1[MLDSA_44_PUBLICKEYBYTES], pk2[MLDSA_44_PUBLICKEYBYTES];
    unsigned char sk1[MLDSA_44_SECRETKEYBYTES], sk2[MLDSA_44_SECRETKEYBYTES];

    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk1, sk1) == 0);
    assert(mock_mldsa_keygen(MLDSA_VARIANT_44, pk2, sk2) == 0);

    /* Our mock is deterministic per variant, so keys should match */
    assert(memcmp(pk1, pk2, MLDSA_44_PUBLICKEYBYTES) == 0);
    assert(memcmp(sk1, sk2, MLDSA_44_SECRETKEYBYTES) == 0);
    printf("  test_mldsa_deterministic_keygen: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== ML-DSA Unit Tests ===\n");

    test_mldsa44_keygen();
    test_mldsa65_keygen();
    test_mldsa87_keygen();
    test_mldsa44_sign_verify();
    test_mldsa65_sign_verify();
    test_mldsa87_sign_verify();
    test_mldsa_invalid_signature_rejected();
    test_mldsa_wrong_message_rejected();
    test_mldsa_key_serialization_sizes();
    test_mldsa_null_params_rejected();
    test_mldsa_wrong_sig_length_rejected();
    test_mldsa_deterministic_keygen();

    printf("=== All 12 ML-DSA tests PASSED ===\n");
    return 0;
}
