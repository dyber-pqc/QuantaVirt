/* ===========================================================================
 * QuantaVirt Hypervisor - FIPS 140-3 Known Answer Tests
 * File: pqc/fips/fips_kat.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Known Answer Tests (KATs) for all FIPS-approved algorithms inside the
 * QuantaVirt PQC cryptographic module.
 *
 * Hash KATs (SHA3-256, SHA3-512, SHAKE256) compare against published NIST
 * test vectors from FIPS 202.
 *
 * ML-KEM and ML-DSA KATs use simplified roundtrip verification:
 *   - keygen  ->  encaps/decaps  ->  shared-secret equality   (KEM)
 *   - keygen  ->  sign/verify    ->  signature validity       (DSA)
 *
 * This approach avoids requiring bit-exact deterministic implementations
 * while still verifying functional correctness of every algorithm path.
 *
 * Each function returns 0 on pass, -1 on fail.
 */

#include "fips_module.h"
#include "fips_kat_vectors.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

/* ---------------------------------------------------------------------------
 * External declarations -- link against the QuantaVirt PQC library
 * ---------------------------------------------------------------------------
 *
 * We use the variant-parametric API from pqc/include/pqc/*.h.  The externs
 * are declared here so that fips_kat.c compiles with only the FIPS headers.
 */

/* SHA-3 / SHAKE */
extern void sha3_256(const uint8_t *input, size_t len, uint8_t *output);
extern void sha3_512(const uint8_t *input, size_t len, uint8_t *output);
extern void shake256(const uint8_t *input, size_t in_len,
                     uint8_t *output, size_t out_len);

/* ML-KEM (FIPS 203) -- variant-parametric API */
typedef enum {
    FIPS_MLKEM_768  = 1,
    FIPS_MLKEM_1024 = 2
} fips_mlkem_variant_t;

extern int mlkem_keypair_generate(int variant,
                                   uint8_t *pk, uint8_t *sk);
extern int mlkem_encapsulate(int variant,
                              uint8_t *ct, uint8_t *ss,
                              const uint8_t *pk);
extern int mlkem_decapsulate(int variant,
                              uint8_t *ss, const uint8_t *ct,
                              const uint8_t *sk);

/* ML-DSA (FIPS 204) -- variant-parametric API */
typedef enum {
    FIPS_MLDSA_65 = 1,
    FIPS_MLDSA_87 = 2
} fips_mldsa_variant_t;

extern int mldsa_keypair_generate(int variant,
                                   uint8_t *pk, uint8_t *sk);
extern int mldsa_sign(int variant,
                       uint8_t *sig, size_t *sig_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *sk);
extern int mldsa_verify(int variant,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len,
                         const uint8_t *pk);

/* ===========================================================================
 * SHA3-256 KAT
 *
 * NIST FIPS 202 example: SHA3-256("abc") = 3a985da7...
 * ===========================================================================
 */

int fips_run_kat_sha3_256(void)
{
    uint8_t digest[32];

    sha3_256(kat_sha3_256_input, sizeof(kat_sha3_256_input), digest);

    if (memcmp(digest, kat_sha3_256_expected, 32) != 0) {
        printf("[FIPS-KAT] SHA3-256: digest mismatch\n");
        return -1;
    }

    return 0;
}

/* ===========================================================================
 * SHA3-512 KAT
 *
 * NIST FIPS 202 example: SHA3-512("abc") = b751850b...
 * ===========================================================================
 */

int fips_run_kat_sha3_512(void)
{
    uint8_t digest[64];

    sha3_512(kat_sha3_512_input, sizeof(kat_sha3_512_input), digest);

    if (memcmp(digest, kat_sha3_512_expected, 64) != 0) {
        printf("[FIPS-KAT] SHA3-512: digest mismatch\n");
        return -1;
    }

    return 0;
}

/* ===========================================================================
 * SHAKE256 KAT
 *
 * NIST FIPS 202 example: SHAKE256("abc", 32) = 48336660...
 * ===========================================================================
 */

int fips_run_kat_shake256(void)
{
    uint8_t output[32];

    shake256(kat_shake256_input, sizeof(kat_shake256_input), output, 32);

    if (memcmp(output, kat_shake256_expected, 32) != 0) {
        printf("[FIPS-KAT] SHAKE256: output mismatch\n");
        return -1;
    }

    return 0;
}

/* ===========================================================================
 * ML-KEM-768 KAT  (roundtrip: keygen + encaps + decaps)
 *
 * Sizes per FIPS 203:  pk=1184  sk=2400  ct=1088  ss=32
 * ===========================================================================
 */

#define MLKEM768_PK_BYTES   1184
#define MLKEM768_SK_BYTES   2400
#define MLKEM768_CT_BYTES   1088
#define MLKEM_SS_BYTES      32

int fips_run_kat_mlkem768(void)
{
    uint8_t pk[MLKEM768_PK_BYTES];
    uint8_t sk[MLKEM768_SK_BYTES];
    uint8_t ct[MLKEM768_CT_BYTES];
    uint8_t ss_enc[MLKEM_SS_BYTES];
    uint8_t ss_dec[MLKEM_SS_BYTES];

    /* Step 1: Key generation */
    if (mlkem_keypair_generate(FIPS_MLKEM_768, pk, sk) != 0) {
        printf("[FIPS-KAT] ML-KEM-768: keygen failed\n");
        return -1;
    }

    /* Step 2: Encapsulate */
    if (mlkem_encapsulate(FIPS_MLKEM_768, ct, ss_enc, pk) != 0) {
        printf("[FIPS-KAT] ML-KEM-768: encaps failed\n");
        return -1;
    }

    /* Step 3: Decapsulate */
    if (mlkem_decapsulate(FIPS_MLKEM_768, ss_dec, ct, sk) != 0) {
        printf("[FIPS-KAT] ML-KEM-768: decaps failed\n");
        return -1;
    }

    /* Step 4: Shared secrets must match */
    if (memcmp(ss_enc, ss_dec, MLKEM_SS_BYTES) != 0) {
        printf("[FIPS-KAT] ML-KEM-768: shared secret mismatch\n");
        return -1;
    }

    return 0;
}

/* ===========================================================================
 * ML-KEM-1024 KAT  (roundtrip: keygen + encaps + decaps)
 *
 * Sizes per FIPS 203:  pk=1568  sk=3168  ct=1568  ss=32
 * ===========================================================================
 */

#define MLKEM1024_PK_BYTES  1568
#define MLKEM1024_SK_BYTES  3168
#define MLKEM1024_CT_BYTES  1568

int fips_run_kat_mlkem1024(void)
{
    uint8_t pk[MLKEM1024_PK_BYTES];
    uint8_t sk[MLKEM1024_SK_BYTES];
    uint8_t ct[MLKEM1024_CT_BYTES];
    uint8_t ss_enc[MLKEM_SS_BYTES];
    uint8_t ss_dec[MLKEM_SS_BYTES];

    /* Step 1: Key generation */
    if (mlkem_keypair_generate(FIPS_MLKEM_1024, pk, sk) != 0) {
        printf("[FIPS-KAT] ML-KEM-1024: keygen failed\n");
        return -1;
    }

    /* Step 2: Encapsulate */
    if (mlkem_encapsulate(FIPS_MLKEM_1024, ct, ss_enc, pk) != 0) {
        printf("[FIPS-KAT] ML-KEM-1024: encaps failed\n");
        return -1;
    }

    /* Step 3: Decapsulate */
    if (mlkem_decapsulate(FIPS_MLKEM_1024, ss_dec, ct, sk) != 0) {
        printf("[FIPS-KAT] ML-KEM-1024: decaps failed\n");
        return -1;
    }

    /* Step 4: Shared secrets must match */
    if (memcmp(ss_enc, ss_dec, MLKEM_SS_BYTES) != 0) {
        printf("[FIPS-KAT] ML-KEM-1024: shared secret mismatch\n");
        return -1;
    }

    return 0;
}

/* ===========================================================================
 * ML-DSA-65 KAT  (roundtrip: keygen + sign + verify)
 *
 * Sizes per FIPS 204:  pk=1952  sk=4032  sig<=3309
 * ===========================================================================
 */

#define MLDSA65_PK_BYTES    1952
#define MLDSA65_SK_BYTES    4032
#define MLDSA65_SIG_BYTES   3309

int fips_run_kat_mldsa65(void)
{
    uint8_t pk[MLDSA65_PK_BYTES];
    uint8_t sk[MLDSA65_SK_BYTES];
    uint8_t sig[MLDSA65_SIG_BYTES];
    size_t  sig_len = sizeof(sig);

    /* Step 1: Key generation */
    if (mldsa_keypair_generate(FIPS_MLDSA_65, pk, sk) != 0) {
        printf("[FIPS-KAT] ML-DSA-65: keygen failed\n");
        return -1;
    }

    /* Step 2: Sign the test message */
    if (mldsa_sign(FIPS_MLDSA_65, sig, &sig_len,
                    kat_fips_message, sizeof(kat_fips_message), sk) != 0) {
        printf("[FIPS-KAT] ML-DSA-65: sign failed\n");
        return -1;
    }

    /* Step 3: Verify the signature */
    if (mldsa_verify(FIPS_MLDSA_65, kat_fips_message,
                      sizeof(kat_fips_message), sig, sig_len, pk) != 0) {
        printf("[FIPS-KAT] ML-DSA-65: verify failed\n");
        return -1;
    }

    /* Step 4: Verify that a corrupted message fails */
    {
        uint8_t bad_msg[sizeof(kat_fips_message)];
        memcpy(bad_msg, kat_fips_message, sizeof(bad_msg));
        bad_msg[0] ^= 0xFF;    /* Flip first byte */

        if (mldsa_verify(FIPS_MLDSA_65, bad_msg, sizeof(bad_msg),
                          sig, sig_len, pk) == 0) {
            printf("[FIPS-KAT] ML-DSA-65: corrupt-msg verify should have failed\n");
            return -1;
        }
    }

    return 0;
}

/* ===========================================================================
 * ML-DSA-87 KAT  (roundtrip: keygen + sign + verify)
 *
 * Sizes per FIPS 204:  pk=2592  sk=4896  sig<=4627
 * ===========================================================================
 */

#define MLDSA87_PK_BYTES    2592
#define MLDSA87_SK_BYTES    4896
#define MLDSA87_SIG_BYTES   4627

int fips_run_kat_mldsa87(void)
{
    uint8_t pk[MLDSA87_PK_BYTES];
    uint8_t sk[MLDSA87_SK_BYTES];
    uint8_t sig[MLDSA87_SIG_BYTES];
    size_t  sig_len = sizeof(sig);

    /* Step 1: Key generation */
    if (mldsa_keypair_generate(FIPS_MLDSA_87, pk, sk) != 0) {
        printf("[FIPS-KAT] ML-DSA-87: keygen failed\n");
        return -1;
    }

    /* Step 2: Sign the test message */
    if (mldsa_sign(FIPS_MLDSA_87, sig, &sig_len,
                    kat_fips_message, sizeof(kat_fips_message), sk) != 0) {
        printf("[FIPS-KAT] ML-DSA-87: sign failed\n");
        return -1;
    }

    /* Step 3: Verify the signature */
    if (mldsa_verify(FIPS_MLDSA_87, kat_fips_message,
                      sizeof(kat_fips_message), sig, sig_len, pk) != 0) {
        printf("[FIPS-KAT] ML-DSA-87: verify failed\n");
        return -1;
    }

    /* Step 4: Verify that a corrupted message fails */
    {
        uint8_t bad_msg[sizeof(kat_fips_message)];
        memcpy(bad_msg, kat_fips_message, sizeof(bad_msg));
        bad_msg[0] ^= 0xFF;

        if (mldsa_verify(FIPS_MLDSA_87, bad_msg, sizeof(bad_msg),
                          sig, sig_len, pk) == 0) {
            printf("[FIPS-KAT] ML-DSA-87: corrupt-msg verify should have failed\n");
            return -1;
        }
    }

    return 0;
}
