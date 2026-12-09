/*
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * Prototypes of the functions mlkem_pqca.c exports (mlkem-native's API with
 * MLK_CONFIG_NAMESPACE_PREFIX qv_mlkem in a multilevel build), and of the
 * per-parameter-set QuantaVirt functions built on them. Declared here with
 * plain types so that QuantaVirt code need not include mlkem-native's
 * headers, whose macro names (MLKEM_SYMBYTES, ...) overlap with
 * pqc/include/pqc/mlkem.h.
 */
#ifndef QV_MLKEM_GLUE_H
#define QV_MLKEM_GLUE_H

#include <stddef.h>
#include <stdint.h>

#define QV_MLKEM_DECLARE(L)                                                    \
    int qv_mlkem##L##_keypair_derand(uint8_t *pk, uint8_t *sk,                 \
                                     const uint8_t coins[64]);                 \
    int qv_mlkem##L##_keypair(uint8_t *pk, uint8_t *sk);                       \
    int qv_mlkem##L##_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,  \
                                 const uint8_t coins[32]);                     \
    int qv_mlkem##L##_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);        \
    int qv_mlkem##L##_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);  \
    int qv_mlkem##L##_check_pk(const uint8_t *pk);                             \
    int qv_mlkem##L##_check_sk(const uint8_t *sk);                             \
                                                                               \
    /* QuantaVirt names; entropy is d||z (64 bytes) / m (32 bytes). */          \
    int mlkem_##L##_keypair(uint8_t *pk, uint8_t *sk,                          \
                            const uint8_t entropy[64]);                        \
    int mlkem_##L##_keypair_random(uint8_t *pk, uint8_t *sk);                  \
    int mlkem_##L##_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk,        \
                           const uint8_t entropy[32]);                         \
    int mlkem_##L##_encaps_random(uint8_t *ct, uint8_t *ss,                    \
                                  const uint8_t *pk);                          \
    int mlkem_##L##_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk); \
    size_t mlkem_##L##_publickeybytes(void);                                   \
    size_t mlkem_##L##_secretkeybytes(void);                                   \
    size_t mlkem_##L##_ciphertextbytes(void);                                  \
    size_t mlkem_##L##_sharedsecretbytes(void);

QV_MLKEM_DECLARE(512)
QV_MLKEM_DECLARE(768)
QV_MLKEM_DECLARE(1024)

#endif /* QV_MLKEM_GLUE_H */
