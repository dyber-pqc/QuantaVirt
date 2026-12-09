/*
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * QuantaVirt SLH-DSA API (pqc/include/pqc/slhdsa.h) on top of the vendored
 * slhdsa-c (FIPS 205). Built, like the slhdsa-c sources, with
 * -include qv_slhdsa_namespace.h and -I third_party/pqca/slhdsa-c.
 */

#include <pqc/slhdsa.h>
#include "slh_dsa.h"

int qv_pqc_randombytes(uint8_t *out, size_t outlen);

static const slh_param_t *const qv_slh_params[SLHDSA_VARIANT_COUNT] = {
    [SLHDSA_SHA2_128S] = &slh_dsa_sha2_128s,
    [SLHDSA_SHA2_128F] = &slh_dsa_sha2_128f,
    [SLHDSA_SHA2_192S] = &slh_dsa_sha2_192s,
    [SLHDSA_SHA2_192F] = &slh_dsa_sha2_192f,
    [SLHDSA_SHA2_256S] = &slh_dsa_sha2_256s,
    [SLHDSA_SHA2_256F] = &slh_dsa_sha2_256f,
    [SLHDSA_SHAKE_128S] = &slh_dsa_shake_128s,
    [SLHDSA_SHAKE_128F] = &slh_dsa_shake_128f,
    [SLHDSA_SHAKE_192S] = &slh_dsa_shake_192s,
    [SLHDSA_SHAKE_192F] = &slh_dsa_shake_192f,
    [SLHDSA_SHAKE_256S] = &slh_dsa_shake_256s,
    [SLHDSA_SHAKE_256F] = &slh_dsa_shake_256f,
};

static const slh_param_t *qv_slh_prm(slhdsa_variant_t variant)
{
    if ((unsigned)variant >= SLHDSA_VARIANT_COUNT)
        return NULL;
    return qv_slh_params[variant];
}

size_t slhdsa_public_key_size(slhdsa_variant_t variant)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    return prm ? slh_pk_sz(prm) : 0;
}

size_t slhdsa_secret_key_size(slhdsa_variant_t variant)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    return prm ? slh_sk_sz(prm) : 0;
}

size_t slhdsa_signature_size(slhdsa_variant_t variant)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    return prm ? slh_sig_sz(prm) : 0;
}

const char *slhdsa_variant_name(slhdsa_variant_t variant)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    return prm ? slh_alg_id(prm) : NULL;
}

int slhdsa_keygen(slhdsa_variant_t variant, uint8_t *pk, uint8_t *sk)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    if (!prm || !pk || !sk)
        return -1;
    return slh_keygen(sk, pk, qv_pqc_randombytes, prm) == 0 ? 0 : -1;
}

int slhdsa_keygen_seed(slhdsa_variant_t variant, const uint8_t *seed,
                       uint8_t *pk, uint8_t *sk)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    size_t n;
    if (!prm || !seed || !pk || !sk)
        return -1;
    n = slh_pk_sz(prm) / 2;
    return slh_keygen_internal(sk, pk, seed, seed + n, seed + 2 * n, prm) == 0
               ? 0
               : -1;
}

int slhdsa_sign_ctx_rnd(slhdsa_variant_t variant, const uint8_t *sk,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        const uint8_t *addrnd, uint8_t *sig, size_t *sig_len)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    size_t len;
    if (!prm || !sk || (!msg && msg_len) || (!ctx && ctx_len) ||
        ctx_len > SLHDSA_MAX_CTX_SIZE || !sig || !sig_len)
        return -1;
    len = slh_sign(sig, msg, msg_len, ctx, ctx_len, sk, addrnd, prm);
    *sig_len = len;
    return len == slh_sig_sz(prm) ? 0 : -1;
}

int slhdsa_sign_ctx(slhdsa_variant_t variant, const uint8_t *sk,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    uint8_t *sig, size_t *sig_len)
{
    uint8_t addrnd[SLHDSA_MAX_PK_SIZE / 2];
    size_t n = slhdsa_public_key_size(variant) / 2;
    size_t i;
    int ret;
    if (!n || qv_pqc_randombytes(addrnd, n) != 0)
        return -1;
    ret = slhdsa_sign_ctx_rnd(variant, sk, msg, msg_len, ctx, ctx_len, addrnd,
                              sig, sig_len);
    for (i = 0; i < sizeof(addrnd); i++)
        ((volatile uint8_t *)addrnd)[i] = 0;
    return ret;
}

int slhdsa_sign(slhdsa_variant_t variant, const uint8_t *sk,
                const uint8_t *msg, size_t msg_len,
                uint8_t *sig, size_t *sig_len)
{
    return slhdsa_sign_ctx(variant, sk, msg, msg_len, NULL, 0, sig, sig_len);
}

int slhdsa_sign_internal(slhdsa_variant_t variant, const uint8_t *sk,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *addrnd, uint8_t *sig, size_t *sig_len)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    size_t len;
    if (!prm || !sk || (!msg && msg_len) || !sig || !sig_len)
        return -1;
    len = slh_sign_internal(sig, msg, msg_len, sk, addrnd, prm);
    *sig_len = len;
    return len == slh_sig_sz(prm) ? 0 : -1;
}

int slhdsa_verify_ctx(slhdsa_variant_t variant, const uint8_t *pk,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *sig, size_t sig_len)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    if (!prm || !pk || (!msg && msg_len) || (!ctx && ctx_len) ||
        ctx_len > SLHDSA_MAX_CTX_SIZE || !sig || sig_len != slh_sig_sz(prm))
        return -1;
    return slh_verify(msg, msg_len, sig, sig_len, ctx, ctx_len, pk, prm) == 1
               ? 0
               : -1;
}

int slhdsa_verify(slhdsa_variant_t variant, const uint8_t *pk,
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig, size_t sig_len)
{
    return slhdsa_verify_ctx(variant, pk, msg, msg_len, NULL, 0, sig, sig_len);
}

int slhdsa_verify_internal(slhdsa_variant_t variant, const uint8_t *pk,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len)
{
    const slh_param_t *prm = qv_slh_prm(variant);
    if (!prm || !pk || (!msg && msg_len) || !sig ||
        sig_len != slh_sig_sz(prm))
        return -1;
    return slh_verify_internal(msg, msg_len, sig, sig_len, pk, prm) == 1 ? 0
                                                                         : -1;
}
