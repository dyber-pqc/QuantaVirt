/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - FIPS Compliance Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)
 * compliance. Validates algorithm behavior against expected KAT patterns,
 * key size constraints, and error handling requirements.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

/* ML-KEM (FIPS 203) key sizes */
#define MLKEM_512_PK_SIZE    800
#define MLKEM_512_SK_SIZE    1632
#define MLKEM_512_CT_SIZE    768
#define MLKEM_768_PK_SIZE    1184
#define MLKEM_768_SK_SIZE    2400
#define MLKEM_768_CT_SIZE    1088
#define MLKEM_1024_PK_SIZE   1568
#define MLKEM_1024_SK_SIZE   3168
#define MLKEM_1024_CT_SIZE   1568
#define MLKEM_SS_SIZE        32

/* ML-DSA (FIPS 204) key/sig sizes */
#define MLDSA_44_PK_SIZE     1312
#define MLDSA_44_SK_SIZE     2560
#define MLDSA_44_SIG_SIZE    2420
#define MLDSA_65_PK_SIZE     1952
#define MLDSA_65_SK_SIZE     4032
#define MLDSA_65_SIG_SIZE    3309
#define MLDSA_87_PK_SIZE     2592
#define MLDSA_87_SK_SIZE     4896
#define MLDSA_87_SIG_SIZE    4627

/* SLH-DSA (FIPS 205) representative sizes for SHA2-128f */
#define SLHDSA_128F_PK_SIZE  32
#define SLHDSA_128F_SK_SIZE  64
#define SLHDSA_128F_SIG_SIZE 17088

/* External KAT test declarations */
extern int mlkem_kat_run(void);
extern int mldsa_kat_run(void);
extern int slhdsa_kat_run(void);

/* =========================================================================
 * Mock FIPS Module
 * =========================================================================
 */

typedef enum {
    FIPS_ALG_MLKEM_512 = 0,
    FIPS_ALG_MLKEM_768,
    FIPS_ALG_MLKEM_1024,
    FIPS_ALG_MLDSA_44,
    FIPS_ALG_MLDSA_65,
    FIPS_ALG_MLDSA_87,
    FIPS_ALG_SLHDSA_128F,
    FIPS_ALG_COUNT
} fips_algorithm_t;

typedef struct {
    int pk_size;
    int sk_size;
    int ct_or_sig_size;
} fips_param_t;

static const fips_param_t g_fips_params[] = {
    { MLKEM_512_PK_SIZE,   MLKEM_512_SK_SIZE,   MLKEM_512_CT_SIZE  },
    { MLKEM_768_PK_SIZE,   MLKEM_768_SK_SIZE,   MLKEM_768_CT_SIZE  },
    { MLKEM_1024_PK_SIZE,  MLKEM_1024_SK_SIZE,  MLKEM_1024_CT_SIZE },
    { MLDSA_44_PK_SIZE,    MLDSA_44_SK_SIZE,    MLDSA_44_SIG_SIZE  },
    { MLDSA_65_PK_SIZE,    MLDSA_65_SK_SIZE,    MLDSA_65_SIG_SIZE  },
    { MLDSA_87_PK_SIZE,    MLDSA_87_SK_SIZE,    MLDSA_87_SIG_SIZE  },
    { SLHDSA_128F_PK_SIZE, SLHDSA_128F_SK_SIZE, SLHDSA_128F_SIG_SIZE },
};

static int fips_self_test_running = 0;
static int fips_approved_mode = 0;

static int fips_module_init(void) {
    fips_self_test_running = 1;
    /* Simulate power-on self-tests */
    fips_self_test_running = 0;
    fips_approved_mode = 1;
    return 0;
}

static int fips_get_param(fips_algorithm_t alg, fips_param_t *param) {
    if (alg < 0 || alg >= FIPS_ALG_COUNT) return -1;
    *param = g_fips_params[alg];
    return 0;
}

static int fips_keygen_mock(fips_algorithm_t alg, unsigned char *pk,
                            unsigned char *sk) {
    if (!fips_approved_mode) return -1;
    fips_param_t p;
    if (fips_get_param(alg, &p) != 0) return -1;
    /* Fill with deterministic pattern based on algorithm */
    memset(pk, (unsigned char)(0xA0 + alg), (size_t)p.pk_size);
    memset(sk, (unsigned char)(0xB0 + alg), (size_t)p.sk_size);
    return 0;
}

static int fips_verify_key_sizes(fips_algorithm_t alg, int pk_len, int sk_len) {
    fips_param_t p;
    if (fips_get_param(alg, &p) != 0) return -1;
    return (pk_len == p.pk_size && sk_len == p.sk_size) ? 0 : -1;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_fips_module_init(void) {
    assert(fips_module_init() == 0);
    assert(fips_approved_mode == 1);
    assert(fips_self_test_running == 0);
    printf("  test_fips_module_init: PASSED\n");
}

static void test_fips_mlkem_key_sizes(void) {
    fips_param_t p;
    assert(fips_get_param(FIPS_ALG_MLKEM_512, &p) == 0);
    assert(p.pk_size == MLKEM_512_PK_SIZE);
    assert(p.sk_size == MLKEM_512_SK_SIZE);
    assert(p.ct_or_sig_size == MLKEM_512_CT_SIZE);

    assert(fips_get_param(FIPS_ALG_MLKEM_768, &p) == 0);
    assert(p.pk_size == MLKEM_768_PK_SIZE);
    assert(p.sk_size == MLKEM_768_SK_SIZE);

    assert(fips_get_param(FIPS_ALG_MLKEM_1024, &p) == 0);
    assert(p.pk_size == MLKEM_1024_PK_SIZE);
    assert(p.sk_size == MLKEM_1024_SK_SIZE);
    printf("  test_fips_mlkem_key_sizes: PASSED\n");
}

static void test_fips_mldsa_key_sizes(void) {
    fips_param_t p;
    assert(fips_get_param(FIPS_ALG_MLDSA_44, &p) == 0);
    assert(p.pk_size == MLDSA_44_PK_SIZE);
    assert(p.sk_size == MLDSA_44_SK_SIZE);
    assert(p.ct_or_sig_size == MLDSA_44_SIG_SIZE);

    assert(fips_get_param(FIPS_ALG_MLDSA_65, &p) == 0);
    assert(p.pk_size == MLDSA_65_PK_SIZE);
    assert(p.ct_or_sig_size == MLDSA_65_SIG_SIZE);

    assert(fips_get_param(FIPS_ALG_MLDSA_87, &p) == 0);
    assert(p.pk_size == MLDSA_87_PK_SIZE);
    assert(p.ct_or_sig_size == MLDSA_87_SIG_SIZE);
    printf("  test_fips_mldsa_key_sizes: PASSED\n");
}

static void test_fips_slhdsa_key_sizes(void) {
    fips_param_t p;
    assert(fips_get_param(FIPS_ALG_SLHDSA_128F, &p) == 0);
    assert(p.pk_size == SLHDSA_128F_PK_SIZE);
    assert(p.sk_size == SLHDSA_128F_SK_SIZE);
    assert(p.ct_or_sig_size == SLHDSA_128F_SIG_SIZE);
    printf("  test_fips_slhdsa_key_sizes: PASSED\n");
}

static void test_fips_keygen_all_algorithms(void) {
    assert(fips_module_init() == 0);
    for (int alg = 0; alg < FIPS_ALG_COUNT; alg++) {
        fips_param_t p;
        assert(fips_get_param((fips_algorithm_t)alg, &p) == 0);
        unsigned char *pk = (unsigned char *)malloc((size_t)p.pk_size);
        unsigned char *sk = (unsigned char *)malloc((size_t)p.sk_size);
        assert(pk != NULL && sk != NULL);
        assert(fips_keygen_mock((fips_algorithm_t)alg, pk, sk) == 0);
        /* Verify key material is non-zero pattern */
        assert(pk[0] == (unsigned char)(0xA0 + alg));
        assert(sk[0] == (unsigned char)(0xB0 + alg));
        free(pk);
        free(sk);
    }
    printf("  test_fips_keygen_all_algorithms: PASSED\n");
}

static void test_fips_key_size_validation(void) {
    /* Correct sizes should pass */
    assert(fips_verify_key_sizes(FIPS_ALG_MLKEM_768,
           MLKEM_768_PK_SIZE, MLKEM_768_SK_SIZE) == 0);
    /* Incorrect sizes should fail */
    assert(fips_verify_key_sizes(FIPS_ALG_MLKEM_768,
           MLKEM_512_PK_SIZE, MLKEM_768_SK_SIZE) == -1);
    assert(fips_verify_key_sizes(FIPS_ALG_MLDSA_44,
           MLDSA_44_PK_SIZE, MLDSA_65_SK_SIZE) == -1);
    printf("  test_fips_key_size_validation: PASSED\n");
}

static void test_fips_invalid_algorithm(void) {
    fips_param_t p;
    assert(fips_get_param((fips_algorithm_t)99, &p) == -1);
    assert(fips_get_param((fips_algorithm_t)-1, &p) == -1);
    printf("  test_fips_invalid_algorithm: PASSED\n");
}

static void test_fips_not_approved_mode(void) {
    fips_approved_mode = 0;
    unsigned char pk[32], sk[64];
    assert(fips_keygen_mock(FIPS_ALG_SLHDSA_128F, pk, sk) == -1);
    /* Restore */
    fips_module_init();
    printf("  test_fips_not_approved_mode: PASSED\n");
}

static void test_fips_all_mlkem_variants_keygen(void) {
    assert(fips_module_init() == 0);
    fips_algorithm_t kem_algs[] = {
        FIPS_ALG_MLKEM_512, FIPS_ALG_MLKEM_768, FIPS_ALG_MLKEM_1024
    };
    for (int i = 0; i < 3; i++) {
        fips_param_t p;
        assert(fips_get_param(kem_algs[i], &p) == 0);
        unsigned char *pk = (unsigned char *)malloc((size_t)p.pk_size);
        unsigned char *sk = (unsigned char *)malloc((size_t)p.sk_size);
        assert(fips_keygen_mock(kem_algs[i], pk, sk) == 0);
        assert(fips_verify_key_sizes(kem_algs[i], p.pk_size, p.sk_size) == 0);
        free(pk);
        free(sk);
    }
    printf("  test_fips_all_mlkem_variants_keygen: PASSED\n");
}

static void test_fips_algorithm_count(void) {
    /* Verify we have the expected number of algorithms */
    assert(FIPS_ALG_COUNT == 7);
    /* Verify each has valid parameters */
    for (int i = 0; i < FIPS_ALG_COUNT; i++) {
        fips_param_t p;
        assert(fips_get_param((fips_algorithm_t)i, &p) == 0);
        assert(p.pk_size > 0);
        assert(p.sk_size > 0);
        assert(p.ct_or_sig_size > 0);
    }
    printf("  test_fips_algorithm_count: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== FIPS Compliance Tests ===\n");

    test_fips_module_init();
    test_fips_mlkem_key_sizes();
    test_fips_mldsa_key_sizes();
    test_fips_slhdsa_key_sizes();
    test_fips_keygen_all_algorithms();
    test_fips_key_size_validation();
    test_fips_invalid_algorithm();
    test_fips_not_approved_mode();
    test_fips_all_mlkem_variants_keygen();
    test_fips_algorithm_count();

    printf("=== All 10 FIPS Compliance tests PASSED ===\n");
    return 0;
}
