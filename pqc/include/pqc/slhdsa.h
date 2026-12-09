/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA (Stateless Hash-Based Digital Signature)
 * File: pqc/include/pqc/slhdsa.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SLH-DSA (FIPS 205). The implementation is the vendored slhdsa-c
 * (third_party/pqca/slhdsa-c, see third_party/pqca/VENDOR.md) behind the
 * API below (pqc/algorithms/slhdsa/slhdsa_api.c).
 *
 * Parameter sets: SHA2 or SHAKE; 128/192/256-bit security; "s" (small
 * signatures, slow signing) or "f" (fast signing, larger signatures).
 *
 * All functions return 0 on success (for verification: the signature is
 * valid) and a negative value otherwise.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_SLHDSA_H
#define QUANTAVIRT_PQC_SLHDSA_H

#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif

typedef enum {
    SLHDSA_SHA2_128S = 0,
    SLHDSA_SHA2_128F = 1,
    SLHDSA_SHA2_192S = 2,
    SLHDSA_SHA2_192F = 3,
    SLHDSA_SHA2_256S = 4,
    SLHDSA_SHA2_256F = 5,
    SLHDSA_SHAKE_128S = 6,
    SLHDSA_SHAKE_128F = 7,
    SLHDSA_SHAKE_192S = 8,
    SLHDSA_SHAKE_192F = 9,
    SLHDSA_SHAKE_256S = 10,
    SLHDSA_SHAKE_256F = 11,
} slhdsa_variant_t;

#define SLHDSA_VARIANT_COUNT    12

/* Sizes (FIPS 205 Table 2): n = 16/24/32; pk = 2n, sk = 4n. */
#define SLHDSA_128_PK_SIZE      32
#define SLHDSA_128_SK_SIZE      64
#define SLHDSA_192_PK_SIZE      48
#define SLHDSA_192_SK_SIZE      96
#define SLHDSA_256_PK_SIZE      64
#define SLHDSA_256_SK_SIZE      128

#define SLHDSA_128S_SIG_SIZE    7856
#define SLHDSA_128F_SIG_SIZE    17088
#define SLHDSA_192S_SIG_SIZE    16224
#define SLHDSA_192F_SIG_SIZE    35664
#define SLHDSA_256S_SIG_SIZE    29792
#define SLHDSA_256F_SIG_SIZE    49856

#define SLHDSA_MAX_PK_SIZE      SLHDSA_256_PK_SIZE
#define SLHDSA_MAX_SK_SIZE      SLHDSA_256_SK_SIZE
#define SLHDSA_MAX_SIG_SIZE     SLHDSA_256F_SIG_SIZE
#define SLHDSA_MAX_CTX_SIZE     255

/* Size queries; 0 for an unknown variant. */
size_t slhdsa_public_key_size(slhdsa_variant_t variant);
size_t slhdsa_secret_key_size(slhdsa_variant_t variant);
size_t slhdsa_signature_size(slhdsa_variant_t variant);

/* FIPS 205 name, e.g. "SLH-DSA-SHAKE-128f"; NULL for an unknown variant. */
const char *slhdsa_variant_name(slhdsa_variant_t variant);

/* SLH-DSA.KeyGen (FIPS 205 Algorithm 21), randomness from the system RNG. */
int slhdsa_keygen(slhdsa_variant_t variant, uint8_t *pk, uint8_t *sk);

/*
 * slh_keygen_internal (FIPS 205 Algorithm 18). seed is
 * SK.seed || SK.prf || PK.seed, 3n bytes.
 */
int slhdsa_keygen_seed(slhdsa_variant_t variant, const uint8_t *seed,
                       uint8_t *pk, uint8_t *sk);

/*
 * SLH-DSA.Sign (FIPS 205 Algorithm 22), hedged (fresh addrnd), empty context.
 * *sig_len is set to slhdsa_signature_size(variant).
 */
int slhdsa_sign(slhdsa_variant_t variant, const uint8_t *sk,
                const uint8_t *msg, size_t msg_len,
                uint8_t *sig, size_t *sig_len);

/* As slhdsa_sign, with a context string of at most 255 bytes. */
int slhdsa_sign_ctx(slhdsa_variant_t variant, const uint8_t *sk,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    uint8_t *sig, size_t *sig_len);

/*
 * As slhdsa_sign_ctx with explicit addrnd (n bytes); addrnd == NULL is the
 * deterministic variant (PK.seed is used).
 */
int slhdsa_sign_ctx_rnd(slhdsa_variant_t variant, const uint8_t *sk,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        const uint8_t *addrnd,
                        uint8_t *sig, size_t *sig_len);

/* slh_sign_internal (FIPS 205 Algorithm 19): msg is M' as given. */
int slhdsa_sign_internal(slhdsa_variant_t variant, const uint8_t *sk,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *addrnd,
                         uint8_t *sig, size_t *sig_len);

/* SLH-DSA.Verify (FIPS 205 Algorithm 24), empty context. */
int slhdsa_verify(slhdsa_variant_t variant, const uint8_t *pk,
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig, size_t sig_len);

int slhdsa_verify_ctx(slhdsa_variant_t variant, const uint8_t *pk,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *sig, size_t sig_len);

/* slh_verify_internal (FIPS 205 Algorithm 20). */
int slhdsa_verify_internal(slhdsa_variant_t variant, const uint8_t *pk,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len);

#endif /* QUANTAVIRT_PQC_SLHDSA_H */
