/*
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * Prototypes of the functions mldsa_pqca.c exports (mldsa-native's API with
 * MLD_CONFIG_NAMESPACE_PREFIX qv_mldsa in a multilevel build), and of the
 * per-parameter-set QuantaVirt functions built on them. Declared with plain
 * types so QuantaVirt code need not include mldsa-native's headers.
 */
#ifndef QV_MLDSA_GLUE_H
#define QV_MLDSA_GLUE_H

#include <stddef.h>
#include <stdint.h>

#define QV_MLDSA_DECLARE(L)                                                    \
    int qv_mldsa##L##_keypair_internal(uint8_t *pk, uint8_t *sk,               \
                                       const uint8_t seed[32]);                \
    int qv_mldsa##L##_keypair(uint8_t *pk, uint8_t *sk);                       \
    int qv_mldsa##L##_signature_internal(uint8_t *sig, const uint8_t *m,       \
                                         size_t mlen, const uint8_t *pre,      \
                                         size_t prelen, const uint8_t rnd[32], \
                                         const uint8_t *sk, int externalmu);   \
    int qv_mldsa##L##_signature(uint8_t *sig, const uint8_t *m, size_t mlen,   \
                                const uint8_t *ctx, size_t ctxlen,             \
                                const uint8_t *sk);                            \
    int qv_mldsa##L##_verify_internal(const uint8_t *sig, const uint8_t *m,    \
                                      size_t mlen, const uint8_t *pre,         \
                                      size_t prelen, const uint8_t *pk,        \
                                      int externalmu);                         \
    int qv_mldsa##L##_verify(const uint8_t *sig, const uint8_t *m,             \
                             size_t mlen, const uint8_t *ctx, size_t ctxlen,   \
                             const uint8_t *pk);                               \
    int qv_mldsa##L##_pk_from_sk(uint8_t *pk, const uint8_t *sk);              \
                                                                               \
    /* QuantaVirt names */                                                     \
    int mldsa_##L##_keypair(uint8_t *pk, uint8_t *sk, const uint8_t seed[32]); \
    int mldsa_##L##_keypair_random(uint8_t *pk, uint8_t *sk);                  \
    int mldsa_##L##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m,       \
                         size_t mlen, const uint8_t *sk);                      \
    int mldsa_##L##_verify(const uint8_t *sig, size_t siglen,                  \
                           const uint8_t *m, size_t mlen, const uint8_t *pk);  \
    size_t mldsa_##L##_publickeybytes(void);                                   \
    size_t mldsa_##L##_secretkeybytes(void);                                   \
    size_t mldsa_##L##_signaturebytes(void);

QV_MLDSA_DECLARE(44)
QV_MLDSA_DECLARE(65)
QV_MLDSA_DECLARE(87)

#endif /* QV_MLDSA_GLUE_H */
