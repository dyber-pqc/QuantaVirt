/*
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * QuantaVirt ML-KEM API (pqc/include/pqc/mlkem.h) on top of the vendored
 * mlkem-native (FIPS 203), built by mlkem_pqca.c.
 *
 * All functions return 0 on success and a negative value on failure; on
 * failure, outputs are zeroized by the library.
 */

#include <pqc/mlkem.h>
#include "qv_mlkem_glue.h"

/* ---------------------------------------------------------------------------
 * Per-parameter-set functions (existing QuantaVirt names)
 * ------------------------------------------------------------------------- */

#define QV_MLKEM_LEVEL(L, PKB, SKB, CTB)                                       \
    int mlkem_##L##_keypair(uint8_t *pk, uint8_t *sk,                          \
                            const uint8_t entropy[64])                         \
    {                                                                          \
        if (!pk || !sk || !entropy)                                            \
            return -1;                                                         \
        return qv_mlkem##L##_keypair_derand(pk, sk, entropy);                  \
    }                                                                          \
    int mlkem_##L##_keypair_random(uint8_t *pk, uint8_t *sk)                   \
    {                                                                          \
        if (!pk || !sk)                                                        \
            return -1;                                                         \
        return qv_mlkem##L##_keypair(pk, sk);                                  \
    }                                                                          \
    int mlkem_##L##_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk,        \
                           const uint8_t entropy[32])                          \
    {                                                                          \
        if (!ct || !ss || !pk || !entropy)                                     \
            return -1;                                                         \
        return qv_mlkem##L##_enc_derand(ct, ss, pk, entropy);                  \
    }                                                                          \
    int mlkem_##L##_encaps_random(uint8_t *ct, uint8_t *ss, const uint8_t *pk) \
    {                                                                          \
        if (!ct || !ss || !pk)                                                 \
            return -1;                                                         \
        return qv_mlkem##L##_enc(ct, ss, pk);                                  \
    }                                                                          \
    int mlkem_##L##_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)  \
    {                                                                          \
        if (!ss || !ct || !sk)                                                 \
            return -1;                                                         \
        return qv_mlkem##L##_dec(ss, ct, sk);                                  \
    }                                                                          \
    size_t mlkem_##L##_publickeybytes(void) { return PKB; }                    \
    size_t mlkem_##L##_secretkeybytes(void) { return SKB; }                    \
    size_t mlkem_##L##_ciphertextbytes(void) { return CTB; }                   \
    size_t mlkem_##L##_sharedsecretbytes(void) { return MLKEM_SSBYTES; }

QV_MLKEM_LEVEL(512, MLKEM_512_PUBLICKEYBYTES, MLKEM_512_SECRETKEYBYTES,
               MLKEM_512_CIPHERTEXTBYTES)
QV_MLKEM_LEVEL(768, MLKEM_768_PUBLICKEYBYTES, MLKEM_768_SECRETKEYBYTES,
               MLKEM_768_CIPHERTEXTBYTES)
QV_MLKEM_LEVEL(1024, MLKEM_1024_PUBLICKEYBYTES, MLKEM_1024_SECRETKEYBYTES,
               MLKEM_1024_CIPHERTEXTBYTES)

/* ---------------------------------------------------------------------------
 * Variant-dispatching API
 * ------------------------------------------------------------------------- */

int mlkem_keypair_generate(mlkem_variant_t variant, uint8_t *pk, uint8_t *sk)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return mlkem_512_keypair_random(pk, sk);
    case MLKEM_VARIANT_768:  return mlkem_768_keypair_random(pk, sk);
    case MLKEM_VARIANT_1024: return mlkem_1024_keypair_random(pk, sk);
    default: return -1;
    }
}

int mlkem_keypair_generate_deterministic(mlkem_variant_t variant,
                                         uint8_t *pk, uint8_t *sk,
                                         const uint8_t seed[64])
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return mlkem_512_keypair(pk, sk, seed);
    case MLKEM_VARIANT_768:  return mlkem_768_keypair(pk, sk, seed);
    case MLKEM_VARIANT_1024: return mlkem_1024_keypair(pk, sk, seed);
    default: return -1;
    }
}

int mlkem_encapsulate(mlkem_variant_t variant, uint8_t *ct,
                      uint8_t ss[MLKEM_SSBYTES], const uint8_t *pk)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return mlkem_512_encaps_random(ct, ss, pk);
    case MLKEM_VARIANT_768:  return mlkem_768_encaps_random(ct, ss, pk);
    case MLKEM_VARIANT_1024: return mlkem_1024_encaps_random(ct, ss, pk);
    default: return -1;
    }
}

int mlkem_encapsulate_deterministic(mlkem_variant_t variant, uint8_t *ct,
                                    uint8_t ss[MLKEM_SSBYTES],
                                    const uint8_t *pk,
                                    const uint8_t coins[MLKEM_SYMBYTES])
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return mlkem_512_encaps(ct, ss, pk, coins);
    case MLKEM_VARIANT_768:  return mlkem_768_encaps(ct, ss, pk, coins);
    case MLKEM_VARIANT_1024: return mlkem_1024_encaps(ct, ss, pk, coins);
    default: return -1;
    }
}

int mlkem_decapsulate(mlkem_variant_t variant, uint8_t ss[MLKEM_SSBYTES],
                      const uint8_t *ct, const uint8_t *sk)
{
    switch (variant) {
    case MLKEM_VARIANT_512:  return mlkem_512_decaps(ss, ct, sk);
    case MLKEM_VARIANT_768:  return mlkem_768_decaps(ss, ct, sk);
    case MLKEM_VARIANT_1024: return mlkem_1024_decaps(ss, ct, sk);
    default: return -1;
    }
}

size_t mlkem_public_key_size(mlkem_variant_t variant)
{
    return mlkem_pk_bytes(variant);
}

size_t mlkem_secret_key_size(mlkem_variant_t variant)
{
    return mlkem_sk_bytes(variant);
}

size_t mlkem_ciphertext_size(mlkem_variant_t variant)
{
    return mlkem_ct_bytes(variant);
}
