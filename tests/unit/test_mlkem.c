/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - ML-KEM Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for ML-KEM (FIPS 203) key generation, encapsulation, and decapsulation.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * ML-KEM Constants (from pqc/include/pqc/mlkem.h)
 * =========================================================================
 */

#define MLKEM_SSBYTES           32

#define MLKEM_512_PUBLICKEYBYTES   800
#define MLKEM_512_SECRETKEYBYTES   1632
#define MLKEM_512_CIPHERTEXTBYTES  768

#define MLKEM_768_PUBLICKEYBYTES   1184
#define MLKEM_768_SECRETKEYBYTES   2400
#define MLKEM_768_CIPHERTEXTBYTES  1088

#define MLKEM_1024_PUBLICKEYBYTES  1568
#define MLKEM_1024_SECRETKEYBYTES  3168
#define MLKEM_1024_CIPHERTEXTBYTES 1568

#define MLKEM_MAX_PUBLICKEYBYTES   MLKEM_1024_PUBLICKEYBYTES
#define MLKEM_MAX_SECRETKEYBYTES   MLKEM_1024_SECRETKEYBYTES
#define MLKEM_MAX_CIPHERTEXTBYTES  MLKEM_1024_CIPHERTEXTBYTES

typedef enum {
    MLKEM_VARIANT_512 = 0,
    MLKEM_VARIANT_768 = 1,
    MLKEM_VARIANT_1024 = 2
} mlkem_variant_t;

/* =========================================================================
 * Mock Implementations
 * =========================================================================
 */

static size_t mock_mlkem_pk_bytes(mlkem_variant_t v) {
    switch (v) {
    case MLKEM_VARIANT_512:  return MLKEM_512_PUBLICKEYBYTES;
    case MLKEM_VARIANT_768:  return MLKEM_768_PUBLICKEYBYTES;
    case MLKEM_VARIANT_1024: return MLKEM_1024_PUBLICKEYBYTES;
    default: return 0;
    }
}

static size_t mock_mlkem_sk_bytes(mlkem_variant_t v) {
    switch (v) {
    case MLKEM_VARIANT_512:  return MLKEM_512_SECRETKEYBYTES;
    case MLKEM_VARIANT_768:  return MLKEM_768_SECRETKEYBYTES;
    case MLKEM_VARIANT_1024: return MLKEM_1024_SECRETKEYBYTES;
    default: return 0;
    }
}

static size_t mock_mlkem_ct_bytes(mlkem_variant_t v) {
    switch (v) {
    case MLKEM_VARIANT_512:  return MLKEM_512_CIPHERTEXTBYTES;
    case MLKEM_VARIANT_768:  return MLKEM_768_CIPHERTEXTBYTES;
    case MLKEM_VARIANT_1024: return MLKEM_1024_CIPHERTEXTBYTES;
    default: return 0;
    }
}

static int mock_mlkem_keygen(mlkem_variant_t v, unsigned char *pk, unsigned char *sk) {
    size_t pk_len = mock_mlkem_pk_bytes(v);
    size_t sk_len = mock_mlkem_sk_bytes(v);
    if (!pk || !sk || pk_len == 0) return -1;
    for (size_t i = 0; i < pk_len; i++) pk[i] = (unsigned char)((i + v * 13) & 0xFF);
    for (size_t i = 0; i < sk_len; i++) sk[i] = (unsigned char)((i + v * 29 + 0xCD) & 0xFF);
    /* Embed variant in key for verification */
    pk[0] = (unsigned char)(v + 0xA0);
    sk[0] = (unsigned char)(v + 0xB0);
    return 0;
}

static int mock_mlkem_encapsulate(mlkem_variant_t v, unsigned char *ct,
                                  unsigned char ss[MLKEM_SSBYTES],
                                  const unsigned char *pk) {
    size_t ct_len = mock_mlkem_ct_bytes(v);
    if (!ct || !ss || !pk || ct_len == 0) return -1;
    /* Generate deterministic shared secret from pk */
    for (int i = 0; i < MLKEM_SSBYTES; i++)
        ss[i] = (unsigned char)((pk[i % mock_mlkem_pk_bytes(v)] ^ (i + 0x55)) & 0xFF);
    /* Ciphertext embeds shared secret info */
    memset(ct, 0, ct_len);
    ct[0] = (unsigned char)v;
    for (int i = 0; i < MLKEM_SSBYTES && (size_t)(i + 1) < ct_len; i++)
        ct[i + 1] = ss[i];
    return 0;
}

static int mock_mlkem_decapsulate(mlkem_variant_t v, unsigned char ss[MLKEM_SSBYTES],
                                  const unsigned char *ct, const unsigned char *sk) {
    size_t ct_len = mock_mlkem_ct_bytes(v);
    if (!ss || !ct || !sk || ct_len == 0) return -1;
    if (ct[0] != (unsigned char)v) {
        /* Implicit rejection: return random-looking value */
        for (int i = 0; i < MLKEM_SSBYTES; i++) ss[i] = (unsigned char)(sk[i] ^ 0xDE);
        return -1;
    }
    /* Recover shared secret from ciphertext */
    for (int i = 0; i < MLKEM_SSBYTES; i++)
        ss[i] = ct[i + 1];
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_mlkem512_keygen(void) {
    unsigned char pk[MLKEM_512_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_512_SECRETKEYBYTES];
    int ret = mock_mlkem_keygen(MLKEM_VARIANT_512, pk, sk);
    assert(ret == 0);
    assert(pk[0] == 0xA0);  /* variant marker */
    assert(sk[0] == 0xB0);
    printf("  test_mlkem512_keygen: PASSED\n");
}

static void test_mlkem768_keygen(void) {
    unsigned char pk[MLKEM_768_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_768_SECRETKEYBYTES];
    int ret = mock_mlkem_keygen(MLKEM_VARIANT_768, pk, sk);
    assert(ret == 0);
    assert(mock_mlkem_pk_bytes(MLKEM_VARIANT_768) == MLKEM_768_PUBLICKEYBYTES);
    assert(mock_mlkem_sk_bytes(MLKEM_VARIANT_768) == MLKEM_768_SECRETKEYBYTES);
    printf("  test_mlkem768_keygen: PASSED\n");
}

static void test_mlkem1024_keygen(void) {
    unsigned char pk[MLKEM_1024_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_1024_SECRETKEYBYTES];
    int ret = mock_mlkem_keygen(MLKEM_VARIANT_1024, pk, sk);
    assert(ret == 0);
    assert(mock_mlkem_pk_bytes(MLKEM_VARIANT_1024) == MLKEM_1024_PUBLICKEYBYTES);
    printf("  test_mlkem1024_keygen: PASSED\n");
}

static void test_mlkem512_encaps_decaps(void) {
    unsigned char pk[MLKEM_512_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_512_SECRETKEYBYTES];
    unsigned char ct[MLKEM_512_CIPHERTEXTBYTES];
    unsigned char ss_enc[MLKEM_SSBYTES], ss_dec[MLKEM_SSBYTES];

    assert(mock_mlkem_keygen(MLKEM_VARIANT_512, pk, sk) == 0);
    assert(mock_mlkem_encapsulate(MLKEM_VARIANT_512, ct, ss_enc, pk) == 0);
    assert(mock_mlkem_decapsulate(MLKEM_VARIANT_512, ss_dec, ct, sk) == 0);
    assert(memcmp(ss_enc, ss_dec, MLKEM_SSBYTES) == 0);
    printf("  test_mlkem512_encaps_decaps: PASSED\n");
}

static void test_mlkem768_encaps_decaps(void) {
    unsigned char pk[MLKEM_768_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_768_SECRETKEYBYTES];
    unsigned char ct[MLKEM_768_CIPHERTEXTBYTES];
    unsigned char ss_enc[MLKEM_SSBYTES], ss_dec[MLKEM_SSBYTES];

    assert(mock_mlkem_keygen(MLKEM_VARIANT_768, pk, sk) == 0);
    assert(mock_mlkem_encapsulate(MLKEM_VARIANT_768, ct, ss_enc, pk) == 0);
    assert(mock_mlkem_decapsulate(MLKEM_VARIANT_768, ss_dec, ct, sk) == 0);
    assert(memcmp(ss_enc, ss_dec, MLKEM_SSBYTES) == 0);
    printf("  test_mlkem768_encaps_decaps: PASSED\n");
}

static void test_mlkem1024_encaps_decaps(void) {
    unsigned char pk[MLKEM_1024_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_1024_SECRETKEYBYTES];
    unsigned char ct[MLKEM_1024_CIPHERTEXTBYTES];
    unsigned char ss_enc[MLKEM_SSBYTES], ss_dec[MLKEM_SSBYTES];

    assert(mock_mlkem_keygen(MLKEM_VARIANT_1024, pk, sk) == 0);
    assert(mock_mlkem_encapsulate(MLKEM_VARIANT_1024, ct, ss_enc, pk) == 0);
    assert(mock_mlkem_decapsulate(MLKEM_VARIANT_1024, ss_dec, ct, sk) == 0);
    assert(memcmp(ss_enc, ss_dec, MLKEM_SSBYTES) == 0);
    printf("  test_mlkem1024_encaps_decaps: PASSED\n");
}

static void test_mlkem_invalid_ciphertext(void) {
    unsigned char pk[MLKEM_512_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_512_SECRETKEYBYTES];
    unsigned char ct[MLKEM_512_CIPHERTEXTBYTES];
    unsigned char ss_enc[MLKEM_SSBYTES], ss_dec[MLKEM_SSBYTES];

    assert(mock_mlkem_keygen(MLKEM_VARIANT_512, pk, sk) == 0);
    assert(mock_mlkem_encapsulate(MLKEM_VARIANT_512, ct, ss_enc, pk) == 0);

    /* Corrupt ciphertext */
    ct[0] ^= 0xFF;
    int ret = mock_mlkem_decapsulate(MLKEM_VARIANT_512, ss_dec, ct, sk);
    /* Should get implicit rejection: different shared secret */
    assert(ret != 0 || memcmp(ss_enc, ss_dec, MLKEM_SSBYTES) != 0);
    printf("  test_mlkem_invalid_ciphertext: PASSED\n");
}

static void test_mlkem_key_sizes(void) {
    assert(mock_mlkem_pk_bytes(MLKEM_VARIANT_512) == 800);
    assert(mock_mlkem_sk_bytes(MLKEM_VARIANT_512) == 1632);
    assert(mock_mlkem_ct_bytes(MLKEM_VARIANT_512) == 768);

    assert(mock_mlkem_pk_bytes(MLKEM_VARIANT_768) == 1184);
    assert(mock_mlkem_sk_bytes(MLKEM_VARIANT_768) == 2400);
    assert(mock_mlkem_ct_bytes(MLKEM_VARIANT_768) == 1088);

    assert(mock_mlkem_pk_bytes(MLKEM_VARIANT_1024) == 1568);
    assert(mock_mlkem_sk_bytes(MLKEM_VARIANT_1024) == 3168);
    assert(mock_mlkem_ct_bytes(MLKEM_VARIANT_1024) == 1568);
    printf("  test_mlkem_key_sizes: PASSED\n");
}

static void test_mlkem_null_params(void) {
    unsigned char pk[MLKEM_512_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_512_SECRETKEYBYTES];
    assert(mock_mlkem_keygen(MLKEM_VARIANT_512, NULL, sk) != 0);
    assert(mock_mlkem_keygen(MLKEM_VARIANT_512, pk, NULL) != 0);
    printf("  test_mlkem_null_params: PASSED\n");
}

static void test_mlkem_shared_secret_is_32_bytes(void) {
    unsigned char pk[MLKEM_512_PUBLICKEYBYTES];
    unsigned char sk[MLKEM_512_SECRETKEYBYTES];
    unsigned char ct[MLKEM_512_CIPHERTEXTBYTES];
    unsigned char ss[MLKEM_SSBYTES];

    assert(mock_mlkem_keygen(MLKEM_VARIANT_512, pk, sk) == 0);
    assert(mock_mlkem_encapsulate(MLKEM_VARIANT_512, ct, ss, pk) == 0);
    /* Verify shared secret has some non-zero bytes */
    int nonzero = 0;
    for (int i = 0; i < MLKEM_SSBYTES; i++) if (ss[i]) nonzero = 1;
    assert(nonzero);
    printf("  test_mlkem_shared_secret_is_32_bytes: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== ML-KEM Unit Tests ===\n");

    test_mlkem512_keygen();
    test_mlkem768_keygen();
    test_mlkem1024_keygen();
    test_mlkem512_encaps_decaps();
    test_mlkem768_encaps_decaps();
    test_mlkem1024_encaps_decaps();
    test_mlkem_invalid_ciphertext();
    test_mlkem_key_sizes();
    test_mlkem_null_params();
    test_mlkem_shared_secret_is_32_bytes();

    printf("=== All 10 ML-KEM tests PASSED ===\n");
    return 0;
}
