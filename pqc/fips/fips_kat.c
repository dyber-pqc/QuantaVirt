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
 * ML-KEM and ML-DSA are known-answer tests on fixed seeds through the
 * deterministic entry points, compared against digests of the expected
 * outputs (see the CAST section below).
 *
 * Each function returns 0 on pass, -1 on fail.
 */

#include "fips_module.h"
#include "fips_kat_vectors.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

/* ML-KEM (FIPS 203), ML-DSA (FIPS 204): pqc/algorithms over third_party/pqca */
#include <pqc/mlkem.h>
#include <pqc/mldsa.h>

/* ---------------------------------------------------------------------------
 * External declarations -- link against the QuantaVirt PQC library
 * ---------------------------------------------------------------------------
 *
 * The SHA-3 one-shot functions of pqc/crypto/sha3.c.
 */

/* SHA-3 / SHAKE */
extern void sha3_256(const uint8_t *input, size_t len, uint8_t *output);
extern void sha3_512(const uint8_t *input, size_t len, uint8_t *output);
extern void shake256(const uint8_t *input, size_t in_len,
                     uint8_t *output, size_t out_len);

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
 * ML-KEM / ML-DSA cryptographic algorithm self-tests (CASTs)
 *
 * Each test runs the algorithm on fixed inputs through its deterministic
 * entry points (FIPS 203 ML-KEM.KeyGen_internal / Encaps_internal, FIPS 204
 * ML-DSA.KeyGen_internal / deterministic Sign) and compares SHA3-256 of
 * every output against a known answer. The known answers were produced by
 * the same implementation, which passes the NIST ACVP vectors in
 * tests/compliance/acvp; regenerate them only together with that test.
 *
 *   ML-KEM:  d||z = 00 01 .. 3f, m = 80 81 .. 9f
 *            digest = SHA3-256(pk || sk || ct || K || K_reject)
 *            where K_reject is decapsulation of ct with its first byte
 *            flipped (implicit rejection, FIPS 203 Algorithm 18).
 *   ML-DSA:  xi = 00 01 .. 1f, rnd = 0 (deterministic), M = kat_fips_message
 *            digest = SHA3-256(pk || sk || sigma); then sigma must verify
 *            and fail on a modified message.
 * ===========================================================================
 */

static const uint8_t cast_mlkem768_digest[32] = {
    0xc3, 0xe0, 0xb3, 0xae, 0x8a, 0x3b, 0x82, 0xd6,
    0x66, 0x9c, 0x08, 0x34, 0x0e, 0x16, 0xe2, 0x1b,
    0x51, 0x0a, 0x06, 0x49, 0x9f, 0x56, 0x93, 0x32,
    0x77, 0xbd, 0xaa, 0x0e, 0x2f, 0xb7, 0x53, 0xda
};
static const uint8_t cast_mlkem1024_digest[32] = {
    0x07, 0xcd, 0x93, 0xab, 0xb0, 0x5a, 0x82, 0x5c,
    0x5b, 0xa8, 0xcb, 0x9b, 0x89, 0x17, 0x27, 0xf9,
    0x7f, 0xd6, 0x4c, 0x3a, 0x8c, 0x8c, 0x4f, 0xfb,
    0xa6, 0xe1, 0xe6, 0x6b, 0x15, 0xce, 0x1c, 0x7d
};
static const uint8_t cast_mldsa65_digest[32] = {
    0x49, 0xb0, 0xe2, 0xe7, 0x91, 0xb0, 0x8b, 0x9a,
    0xb2, 0x82, 0x11, 0x1e, 0xa6, 0x4f, 0x06, 0xb9,
    0x72, 0xd0, 0x04, 0xaa, 0xe3, 0xb2, 0x00, 0x4f,
    0x81, 0xc7, 0xbb, 0x45, 0x4c, 0xdc, 0xfb, 0xfa
};
static const uint8_t cast_mldsa87_digest[32] = {
    0xee, 0x4f, 0xc4, 0x77, 0xa6, 0x68, 0x2d, 0x95,
    0xc6, 0x13, 0xad, 0xbf, 0x1f, 0x96, 0x45, 0x36,
    0x9a, 0x90, 0x1c, 0x1d, 0x89, 0xa5, 0xf2, 0x15,
    0x50, 0xd1, 0xe2, 0x4f, 0x2f, 0x4d, 0xc3, 0xcf
};

/* Largest sizes used below: ML-KEM-1024 and ML-DSA-87. */
static uint8_t cast_pk[MLDSA_87_PUBLICKEYBYTES > MLKEM_1024_PUBLICKEYBYTES ?
                       MLDSA_87_PUBLICKEYBYTES : MLKEM_1024_PUBLICKEYBYTES];
static uint8_t cast_sk[MLDSA_87_SECRETKEYBYTES];
static uint8_t cast_out[MLDSA_87_SIGNATUREBYTES];
static uint8_t cast_buf[MLDSA_87_PUBLICKEYBYTES + MLDSA_87_SECRETKEYBYTES +
                        MLDSA_87_SIGNATUREBYTES];

static int fips_cast_mlkem(mlkem_variant_t v, const char *name,
                           const uint8_t expected[32])
{
    uint8_t seed[64], coins[32], ss[32], ss_dec[32], ss_rej[32], d[32];
    size_t pkl = mlkem_public_key_size(v), skl = mlkem_secret_key_size(v);
    size_t ctl = mlkem_ciphertext_size(v), o = 0;
    int ok = 0;

    for (int i = 0; i < 64; i++)
        seed[i] = (uint8_t)i;
    for (int i = 0; i < 32; i++)
        coins[i] = (uint8_t)(0x80 + i);

    if (mlkem_keypair_generate_deterministic(v, cast_pk, cast_sk, seed) != 0 ||
        mlkem_encapsulate_deterministic(v, cast_out, ss, cast_pk, coins) != 0 ||
        mlkem_decapsulate(v, ss_dec, cast_out, cast_sk) != 0) {
        printf("[FIPS-KAT] %s: operation failed\n", name);
        goto out;
    }
    if (memcmp(ss, ss_dec, 32) != 0) {
        printf("[FIPS-KAT] %s: shared secret mismatch\n", name);
        goto out;
    }
    cast_out[0] ^= 0x01;
    if (mlkem_decapsulate(v, ss_rej, cast_out, cast_sk) != 0) {
        printf("[FIPS-KAT] %s: decaps of modified ciphertext failed\n", name);
        goto out;
    }
    cast_out[0] ^= 0x01;

    memcpy(cast_buf + o, cast_pk, pkl); o += pkl;
    memcpy(cast_buf + o, cast_sk, skl); o += skl;
    memcpy(cast_buf + o, cast_out, ctl); o += ctl;
    memcpy(cast_buf + o, ss, 32); o += 32;
    memcpy(cast_buf + o, ss_rej, 32); o += 32;
    sha3_256(cast_buf, o, d);
    if (memcmp(d, expected, 32) != 0) {
        printf("[FIPS-KAT] %s: known-answer mismatch\n", name);
        goto out;
    }
    ok = 1;
out:
    memset(cast_sk, 0, sizeof(cast_sk));
    memset(cast_buf, 0, sizeof(cast_buf));
    memset(ss, 0, sizeof(ss));
    memset(ss_dec, 0, sizeof(ss_dec));
    memset(ss_rej, 0, sizeof(ss_rej));
    return ok ? 0 : -1;
}

static int fips_cast_mldsa(mldsa_variant_t v, const char *name,
                           const uint8_t expected[32])
{
    uint8_t seed[32], rnd[32], d[32], bad_msg[sizeof(kat_fips_message)];
    size_t pkl = mldsa_public_key_size(v), skl = mldsa_secret_key_size(v);
    size_t sig_len = sizeof(cast_out), o = 0;
    int ok = 0;

    for (int i = 0; i < 32; i++)
        seed[i] = (uint8_t)i;
    memset(rnd, 0, sizeof(rnd));

    if (mldsa_keypair_generate_deterministic(v, cast_pk, cast_sk, seed) != 0 ||
        mldsa_sign_deterministic(v, cast_out, &sig_len, kat_fips_message,
                                 sizeof(kat_fips_message), cast_sk, rnd) != 0) {
        printf("[FIPS-KAT] %s: operation failed\n", name);
        goto out;
    }

    memcpy(cast_buf + o, cast_pk, pkl); o += pkl;
    memcpy(cast_buf + o, cast_sk, skl); o += skl;
    memcpy(cast_buf + o, cast_out, sig_len); o += sig_len;
    sha3_256(cast_buf, o, d);
    if (memcmp(d, expected, 32) != 0) {
        printf("[FIPS-KAT] %s: known-answer mismatch\n", name);
        goto out;
    }

    if (mldsa_verify(v, kat_fips_message, sizeof(kat_fips_message),
                     cast_out, sig_len, cast_pk) != 0) {
        printf("[FIPS-KAT] %s: valid signature rejected\n", name);
        goto out;
    }
    memcpy(bad_msg, kat_fips_message, sizeof(bad_msg));
    bad_msg[0] ^= 0xFF;
    if (mldsa_verify(v, bad_msg, sizeof(bad_msg), cast_out, sig_len,
                     cast_pk) == 0) {
        printf("[FIPS-KAT] %s: signature on modified message accepted\n", name);
        goto out;
    }
    ok = 1;
out:
    memset(cast_sk, 0, sizeof(cast_sk));
    memset(cast_buf, 0, sizeof(cast_buf));
    return ok ? 0 : -1;
}

int fips_run_kat_mlkem768(void)
{
    return fips_cast_mlkem(MLKEM_VARIANT_768, "ML-KEM-768", cast_mlkem768_digest);
}

int fips_run_kat_mlkem1024(void)
{
    return fips_cast_mlkem(MLKEM_VARIANT_1024, "ML-KEM-1024", cast_mlkem1024_digest);
}

int fips_run_kat_mldsa65(void)
{
    return fips_cast_mldsa(MLDSA_VARIANT_65, "ML-DSA-65", cast_mldsa65_digest);
}

int fips_run_kat_mldsa87(void)
{
    return fips_cast_mldsa(MLDSA_VARIANT_87, "ML-DSA-87", cast_mldsa87_digest);
}
