/*
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * QuantaVirt ML-DSA API (pqc/include/pqc/mldsa.h) on top of the vendored
 * mldsa-native (FIPS 204), built by mldsa_pqca.c.
 *
 * Signing is hedged (fresh randomness per signature, FIPS 204 Algorithm 2)
 * unless a function takes rnd explicitly. Signatures have a fixed length per
 * parameter set; verification rejects any other length. All functions
 * return 0 on success (for verification: the signature is valid) and a
 * negative value otherwise.
 */

#include <pqc/mldsa.h>
#include "qv_mldsa_glue.h"

/* Pure ML-DSA domain separation: M' = 0x00 || |ctx| || ctx || M. */
#define QV_MLDSA_MAX_CTX 255

static size_t qv_mldsa_prefix(uint8_t pre[2 + QV_MLDSA_MAX_CTX],
                              const uint8_t *ctx, size_t ctx_len)
{
    size_t i;
    if (ctx_len > QV_MLDSA_MAX_CTX || (ctx_len && !ctx))
        return 0;
    pre[0] = 0;
    pre[1] = (uint8_t)ctx_len;
    for (i = 0; i < ctx_len; i++)
        pre[2 + i] = ctx[i];
    return 2 + ctx_len;
}

/* ---------------------------------------------------------------------------
 * Per-parameter-set functions (existing QuantaVirt names)
 * ------------------------------------------------------------------------- */

#define QV_MLDSA_LEVEL(L, PKB, SKB, SIGB)                                      \
    int mldsa_##L##_keypair(uint8_t *pk, uint8_t *sk,                          \
                            const uint8_t seed[MLDSA_SEEDBYTES])               \
    {                                                                          \
        if (!pk || !sk || !seed)                                               \
            return -1;                                                         \
        return qv_mldsa##L##_keypair_internal(pk, sk, seed);                   \
    }                                                                          \
    int mldsa_##L##_keypair_random(uint8_t *pk, uint8_t *sk)                   \
    {                                                                          \
        if (!pk || !sk)                                                        \
            return -1;                                                         \
        return qv_mldsa##L##_keypair(pk, sk);                                  \
    }                                                                          \
    static int qv_mldsa##L##_sign_ctx(uint8_t *sig, size_t *siglen,            \
                                      const uint8_t *m, size_t mlen,           \
                                      const uint8_t *ctx, size_t ctxlen,       \
                                      const uint8_t *rnd, const uint8_t *sk)   \
    {                                                                          \
        int ret;                                                               \
        if (!sig || !siglen || (!m && mlen) || !sk)                            \
            return -1;                                                         \
        if (rnd) {                                                             \
            uint8_t pre[2 + QV_MLDSA_MAX_CTX];                                 \
            size_t prelen = qv_mldsa_prefix(pre, ctx, ctxlen);                 \
            if (!prelen)                                                       \
                return -1;                                                     \
            ret = qv_mldsa##L##_signature_internal(sig, m, mlen, pre, prelen,  \
                                                   rnd, sk, 0);                \
        } else {                                                               \
            ret = qv_mldsa##L##_signature(sig, m, mlen, ctx, ctxlen, sk);      \
        }                                                                      \
        *siglen = ret == 0 ? (size_t)(SIGB) : 0;                               \
        return ret;                                                            \
    }                                                                          \
    int mldsa_##L##_sign(uint8_t *sig, size_t *siglen, const uint8_t *m,       \
                         size_t mlen, const uint8_t *sk)                       \
    {                                                                          \
        return qv_mldsa##L##_sign_ctx(sig, siglen, m, mlen, NULL, 0, NULL,     \
                                      sk);                                     \
    }                                                                          \
    static int qv_mldsa##L##_verify_ctx(const uint8_t *sig, size_t siglen,     \
                                        const uint8_t *m, size_t mlen,         \
                                        const uint8_t *ctx, size_t ctxlen,     \
                                        const uint8_t *pk)                     \
    {                                                                          \
        if (!sig || (!m && mlen) || !pk || siglen != (size_t)(SIGB))           \
            return -1;                                                         \
        return qv_mldsa##L##_verify(sig, m, mlen, ctx, ctxlen, pk);            \
    }                                                                          \
    int mldsa_##L##_verify(const uint8_t *sig, size_t siglen,                  \
                           const uint8_t *m, size_t mlen, const uint8_t *pk)   \
    {                                                                          \
        return qv_mldsa##L##_verify_ctx(sig, siglen, m, mlen, NULL, 0, pk);    \
    }                                                                          \
    size_t mldsa_##L##_publickeybytes(void) { return PKB; }                    \
    size_t mldsa_##L##_secretkeybytes(void) { return SKB; }                    \
    size_t mldsa_##L##_signaturebytes(void) { return SIGB; }

QV_MLDSA_LEVEL(44, MLDSA_44_PUBLICKEYBYTES, MLDSA_44_SECRETKEYBYTES,
               MLDSA_44_SIGNATUREBYTES)
QV_MLDSA_LEVEL(65, MLDSA_65_PUBLICKEYBYTES, MLDSA_65_SECRETKEYBYTES,
               MLDSA_65_SIGNATUREBYTES)
QV_MLDSA_LEVEL(87, MLDSA_87_PUBLICKEYBYTES, MLDSA_87_SECRETKEYBYTES,
               MLDSA_87_SIGNATUREBYTES)

/* ---------------------------------------------------------------------------
 * Variant-dispatching API
 * ------------------------------------------------------------------------- */

#define QV_MLDSA_DISPATCH(variant, call44, call65, call87)                     \
    switch (variant) {                                                         \
    case MLDSA_VARIANT_44: return call44;                                      \
    case MLDSA_VARIANT_65: return call65;                                      \
    case MLDSA_VARIANT_87: return call87;                                      \
    default: return -1;                                                        \
    }

int mldsa_keypair_generate(mldsa_variant_t variant, uint8_t *pk, uint8_t *sk)
{
    QV_MLDSA_DISPATCH(variant, mldsa_44_keypair_random(pk, sk),
                      mldsa_65_keypair_random(pk, sk),
                      mldsa_87_keypair_random(pk, sk))
}

int mldsa_keypair_generate_deterministic(mldsa_variant_t variant,
                                         uint8_t *pk, uint8_t *sk,
                                         const uint8_t seed[MLDSA_SEEDBYTES])
{
    QV_MLDSA_DISPATCH(variant, mldsa_44_keypair(pk, sk, seed),
                      mldsa_65_keypair(pk, sk, seed),
                      mldsa_87_keypair(pk, sk, seed))
}

int mldsa_sign_ctx_rnd(mldsa_variant_t variant, uint8_t *sig, size_t *sig_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx, size_t ctx_len,
                       const uint8_t rnd[MLDSA_SEEDBYTES], const uint8_t *sk)
{
    if (!rnd)
        return -1;
    QV_MLDSA_DISPATCH(variant,
        qv_mldsa44_sign_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, rnd, sk),
        qv_mldsa65_sign_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, rnd, sk),
        qv_mldsa87_sign_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, rnd, sk))
}

int mldsa_sign_ctx(mldsa_variant_t variant, uint8_t *sig, size_t *sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk)
{
    QV_MLDSA_DISPATCH(variant,
        qv_mldsa44_sign_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, NULL, sk),
        qv_mldsa65_sign_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, NULL, sk),
        qv_mldsa87_sign_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, NULL, sk))
}

int mldsa_sign(mldsa_variant_t variant, uint8_t *sig, size_t *sig_len,
               const uint8_t *msg, size_t msg_len, const uint8_t *sk)
{
    return mldsa_sign_ctx(variant, sig, sig_len, msg, msg_len, NULL, 0, sk);
}

int mldsa_sign_deterministic(mldsa_variant_t variant, uint8_t *sig,
                             size_t *sig_len, const uint8_t *msg,
                             size_t msg_len, const uint8_t *sk,
                             const uint8_t rnd[MLDSA_SEEDBYTES])
{
    return mldsa_sign_ctx_rnd(variant, sig, sig_len, msg, msg_len, NULL, 0,
                              rnd, sk);
}

int mldsa_verify_ctx(mldsa_variant_t variant, const uint8_t *msg,
                     size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len, const uint8_t *pk)
{
    QV_MLDSA_DISPATCH(variant,
        qv_mldsa44_verify_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, pk),
        qv_mldsa65_verify_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, pk),
        qv_mldsa87_verify_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, pk))
}

int mldsa_verify(mldsa_variant_t variant, const uint8_t *msg, size_t msg_len,
                 const uint8_t *sig, size_t sig_len, const uint8_t *pk)
{
    return mldsa_verify_ctx(variant, msg, msg_len, NULL, 0, sig, sig_len, pk);
}

int mldsa_sign_internal(mldsa_variant_t variant, uint8_t *sig,
                        size_t *sig_len, const uint8_t *msg, size_t msg_len,
                        const uint8_t rnd[MLDSA_SEEDBYTES], const uint8_t *sk)
{
    int ret;
    size_t len = mldsa_sig_bytes(variant);
    if (!sig || !sig_len || (!msg && msg_len) || !rnd || !sk || !len)
        return -1;
    switch (variant) {
    case MLDSA_VARIANT_44:
        ret = qv_mldsa44_signature_internal(sig, msg, msg_len, NULL, 0, rnd,
                                            sk, 0);
        break;
    case MLDSA_VARIANT_65:
        ret = qv_mldsa65_signature_internal(sig, msg, msg_len, NULL, 0, rnd,
                                            sk, 0);
        break;
    default:
        ret = qv_mldsa87_signature_internal(sig, msg, msg_len, NULL, 0, rnd,
                                            sk, 0);
        break;
    }
    *sig_len = ret == 0 ? len : 0;
    return ret;
}

int mldsa_verify_internal(mldsa_variant_t variant, const uint8_t *msg,
                          size_t msg_len, const uint8_t *sig, size_t sig_len,
                          const uint8_t *pk)
{
    if (!sig || (!msg && msg_len) || !pk || !mldsa_sig_bytes(variant) ||
        sig_len != mldsa_sig_bytes(variant))
        return -1;
    QV_MLDSA_DISPATCH(variant,
        qv_mldsa44_verify_internal(sig, msg, msg_len, NULL, 0, pk, 0),
        qv_mldsa65_verify_internal(sig, msg, msg_len, NULL, 0, pk, 0),
        qv_mldsa87_verify_internal(sig, msg, msg_len, NULL, 0, pk, 0))
}

size_t mldsa_public_key_size(mldsa_variant_t variant)
{
    return mldsa_pk_bytes(variant);
}

size_t mldsa_secret_key_size(mldsa_variant_t variant)
{
    return mldsa_sk_bytes(variant);
}

size_t mldsa_signature_size(mldsa_variant_t variant)
{
    return mldsa_sig_bytes(variant);
}
