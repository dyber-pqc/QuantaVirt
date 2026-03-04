/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA Signing Functions
 * File: pqc/algorithms/mldsa/sign.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA digital signature generation.
 *
 * Key Generation Algorithm:
 * 1. Sample seed rho, rho', K
 * 2. Expand A from rho
 * 3. Sample s1, s2 from CBD(eta)
 * 4. Compute t = A*s1 + s2
 * 5. (t1, t0) = Power2Round(t)
 * 6. tr = H(rho || t1)
 * 7. pk = (rho, t1), sk = (rho, K, tr, s1, s2, t0)
 *
 * Signing Algorithm:
 * 1. Compute mu = H(tr || M)
 * 2. Sample y from CBD(gamma1)
 * 3. w = A * y
 * 4. (w1, w0) = HighBits/LowBits decomposition
 * 5. c_tilde = H(mu || w1)
 * 6. c = SampleInBall(c_tilde)
 * 7. z = y + c*s1
 * 8. Check ||z||_inf < gamma1 - beta
 * 9. Check ||LowBits(w - c*s2)||_inf < gamma2 - beta
 * 10. Compute hints h
 * 11. Return sig = (c_tilde, z, h)
 *
 * Reference: FIPS 204 (Module-Lattice-Based Digital Signature Standard)
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* External packing functions */
extern void mldsa_pack_pk(uint8_t *pk, const uint8_t rho[MLDSA_SEEDBYTES],
                          const mldsa_polyveck_t *t1, int k);
extern void mldsa_pack_sk(uint8_t *sk, const uint8_t rho[MLDSA_SEEDBYTES],
                          const uint8_t tr[MLDSA_TRBYTES],
                          const uint8_t key[MLDSA_SEEDBYTES],
                          const mldsa_polyveck_t *t0,
                          const mldsa_polyvecl_t *s1,
                          const mldsa_polyveck_t *s2,
                          int k, int l, int eta);
extern void mldsa_unpack_sk(uint8_t rho[MLDSA_SEEDBYTES],
                            uint8_t tr[MLDSA_TRBYTES],
                            uint8_t key[MLDSA_SEEDBYTES],
                            mldsa_polyveck_t *t0,
                            mldsa_polyvecl_t *s1,
                            mldsa_polyveck_t *s2,
                            const uint8_t *sk,
                            int k, int l, int eta);
extern void mldsa_polyvecl_pack_z(uint8_t *r, const mldsa_polyvecl_t *z, 
                                   int l, int32_t gamma1);
extern void mldsa_polyveck_pack_w1(uint8_t *r, const mldsa_polyveck_t *w1,
                                    int k, int32_t gamma2);
extern void mldsa_polyveck_pack_t1(uint8_t *r, const mldsa_polyveck_t *t1, int k);

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

/**
 * Secure memory zeroization
 */
static void secure_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/**
 * Get parameter sizes for signature
 */
static void get_sig_params(int k, int l, int32_t gamma1, int omega,
                           size_t *z_bytes, size_t *h_bytes)
{
    *z_bytes = (gamma1 == (1 << 17)) ? l * MLDSA_POLYZ_PACKEDBYTES_17 
                                     : l * MLDSA_POLYZ_PACKEDBYTES_19;
    *h_bytes = omega + k;
}

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * ML-DSA Key Generation (internal)
 *
 * @param pk        Output public key
 * @param sk        Output secret key
 * @param seed      32-byte seed for deterministic generation
 * @param k         Number of rows in A
 * @param l         Number of columns in A
 * @param eta       Range for secret vectors [-eta, eta]
 * @return          0 on success
 */
int mldsa_keypair_internal(uint8_t *pk, uint8_t *sk,
                           const uint8_t seed[MLDSA_SEEDBYTES],
                           int k, int l, int eta)
{
    uint8_t seedbuf[2 * MLDSA_SEEDBYTES + MLDSA_CRHBYTES];
    uint8_t *rho = seedbuf;
    uint8_t *rhoprime = seedbuf + MLDSA_SEEDBYTES;
    uint8_t *key = seedbuf + 2 * MLDSA_SEEDBYTES;
    uint8_t tr[MLDSA_TRBYTES];
    mldsa_polyvecl_t mat[MLDSA_K_MAX];
    mldsa_polyvecl_t s1, s1hat;
    mldsa_polyveck_t s2, t, t1, t0;
    uint16_t nonce = 0;
    int i;
    
    /* Expand seed to (rho, rhoprime, K) */
    shake256(seed, MLDSA_SEEDBYTES, seedbuf, sizeof(seedbuf));
    
    /* Expand matrix A from rho */
    mldsa_expand_matrix(mat, rho, k, l);
    
    /* Sample secret vectors s1, s2 */
    for (i = 0; i < l; i++) {
        mldsa_poly_uniform_eta(&s1.vec[i], rhoprime, nonce++, eta);
    }
    for (i = 0; i < k; i++) {
        mldsa_poly_uniform_eta(&s2.vec[i], rhoprime, nonce++, eta);
    }
    
    /* Compute t = A * s1 + s2 */
    /* First copy s1 to s1hat for NTT */
    for (i = 0; i < l; i++) {
        for (int j = 0; j < MLDSA_N; j++) {
            s1hat.vec[i].coeffs[j] = s1.vec[i].coeffs[j];
        }
    }
    
    mldsa_polyvecl_ntt(&s1hat, l);
    mldsa_polyvec_matrix_pointwise_montgomery(&t, mat, &s1hat, k, l);
    mldsa_polyveck_reduce(&t, k);
    mldsa_polyveck_invntt(&t, k);
    
    /* t = A*s1 + s2 */
    mldsa_polyveck_add(&t, &t, &s2, k);
    mldsa_polyveck_caddq(&t, k);
    
    /* (t1, t0) = Power2Round(t) */
    mldsa_polyveck_power2round(&t1, &t0, &t, k);
    
    /* Pack public key */
    mldsa_pack_pk(pk, rho, &t1, k);
    
    /* Compute tr = H(pk) */
    size_t pk_bytes = MLDSA_SEEDBYTES + k * MLDSA_POLYT1_PACKEDBYTES;
    shake256(pk, pk_bytes, tr, MLDSA_TRBYTES);
    
    /* Pack secret key */
    mldsa_pack_sk(sk, rho, tr, key, &t0, &s1, &s2, k, l, eta);
    
    /* Cleanup */
    secure_zeroize(seedbuf, sizeof(seedbuf));
    secure_zeroize(&s1, sizeof(s1));
    secure_zeroize(&s1hat, sizeof(s1hat));
    secure_zeroize(&s2, sizeof(s2));
    
    return 0;
}

/* ===========================================================================
 * Signing
 * ===========================================================================
 */

/**
 * ML-DSA Signature Generation (internal)
 *
 * @param sig       Output signature
 * @param siglen    Output signature length
 * @param m         Message to sign
 * @param mlen      Message length
 * @param sk        Secret key
 * @param k         Matrix rows
 * @param l         Matrix columns
 * @param eta       Secret range
 * @param tau       Challenge weight
 * @param beta      Rejection bound (tau * eta)
 * @param gamma1    Masking range
 * @param gamma2    Decomposition parameter
 * @param omega     Max hint weight
 * @return          0 on success
 */
int mldsa_sign_internal(uint8_t *sig, size_t *siglen,
                        const uint8_t *m, size_t mlen,
                        const uint8_t *sk,
                        int k, int l, int eta, int tau,
                        int32_t beta, int32_t gamma1, int32_t gamma2, int omega)
{
    uint8_t seedbuf[2 * MLDSA_SEEDBYTES + MLDSA_TRBYTES + 2 * MLDSA_CRHBYTES];
    uint8_t *rho = seedbuf;
    uint8_t *tr = seedbuf + MLDSA_SEEDBYTES;
    uint8_t *key = seedbuf + MLDSA_SEEDBYTES + MLDSA_TRBYTES;
    uint8_t *mu = seedbuf + 2 * MLDSA_SEEDBYTES + MLDSA_TRBYTES;
    uint8_t *rhoprime = seedbuf + 2 * MLDSA_SEEDBYTES + MLDSA_TRBYTES + MLDSA_CRHBYTES;
    uint8_t c_tilde[MLDSA_SEEDBYTES];
    
    mldsa_polyvecl_t mat[MLDSA_K_MAX];
    mldsa_polyvecl_t s1, y, yhat, z;
    mldsa_polyveck_t s2, t0, w, w1, w0, h;
    mldsa_polyveck_t cs2, ct0;
    mldsa_poly_t cp;
    
    uint16_t nonce = 0;
    unsigned int hint_count;
    int reject;
    size_t z_bytes, h_bytes;
    
    get_sig_params(k, l, gamma1, omega, &z_bytes, &h_bytes);
    
    /* Unpack secret key */
    mldsa_unpack_sk(rho, tr, key, &t0, &s1, &s2, sk, k, l, eta);
    
    /* Expand matrix A */
    mldsa_expand_matrix(mat, rho, k, l);
    
    /* Convert s1, s2, t0 to NTT domain */
    mldsa_polyvecl_ntt(&s1, l);
    mldsa_polyveck_ntt(&s2, k);
    mldsa_polyveck_ntt(&t0, k);
    
    /* Compute mu = H(tr || M) */
    {
        shake256_context_t state;
        shake256_init(&state);
        shake256_absorb(&state, tr, MLDSA_TRBYTES);
        shake256_absorb(&state, m, mlen);
        shake256_finalize(&state);
        shake256_squeeze(&state, mu, MLDSA_CRHBYTES);
    }
    
    /* Compute rhoprime = H(key || rnd || mu) for deterministic signing */
    /* For simplicity, use key || mu (no randomization in basic version) */
    {
        shake256_context_t state;
        shake256_init(&state);
        shake256_absorb(&state, key, MLDSA_SEEDBYTES);
        shake256_absorb(&state, mu, MLDSA_CRHBYTES);
        shake256_finalize(&state);
        shake256_squeeze(&state, rhoprime, MLDSA_CRHBYTES);
    }
    
    /* Rejection sampling loop */
    do {
        reject = 0;
        
        /* Sample y uniformly */
        for (int i = 0; i < l; i++) {
            mldsa_poly_uniform_gamma1(&y.vec[i], rhoprime, nonce++, gamma1);
        }
        
        /* w = A * y */
        for (int i = 0; i < l; i++) {
            for (int j = 0; j < MLDSA_N; j++) {
                yhat.vec[i].coeffs[j] = y.vec[i].coeffs[j];
            }
        }
        mldsa_polyvecl_ntt(&yhat, l);
        mldsa_polyvec_matrix_pointwise_montgomery(&w, mat, &yhat, k, l);
        mldsa_polyveck_reduce(&w, k);
        mldsa_polyveck_invntt(&w, k);
        mldsa_polyveck_caddq(&w, k);
        
        /* (w1, w0) = HighBits(w) */
        mldsa_polyveck_decompose(&w1, &w0, &w, gamma2, k);
        
        /* c_tilde = H(mu || w1) */
        {
            shake256_context_t state;
            uint8_t w1_packed[MLDSA_K_MAX * MLDSA_POLYW1_PACKEDBYTES];
            size_t w1_bytes = (gamma2 == (MLDSA_Q - 1) / 88) ? 
                             k * MLDSA_POLYW1_PACKEDBYTES : k * 128;
            
            mldsa_polyveck_pack_w1(w1_packed, &w1, k, gamma2);
            
            shake256_init(&state);
            shake256_absorb(&state, mu, MLDSA_CRHBYTES);
            shake256_absorb(&state, w1_packed, w1_bytes);
            shake256_finalize(&state);
            shake256_squeeze(&state, c_tilde, MLDSA_SEEDBYTES);
        }
        
        /* c = SampleInBall(c_tilde) */
        mldsa_poly_challenge(&cp, c_tilde, tau);
        mldsa_ntt(&cp);
        
        /* z = y + c * s1 */
        for (int i = 0; i < l; i++) {
            mldsa_poly_pointwise_montgomery(&z.vec[i], &cp, &s1.vec[i]);
            mldsa_invntt(&z.vec[i]);
            mldsa_poly_add(&z.vec[i], &z.vec[i], &y.vec[i]);
            mldsa_poly_reduce(&z.vec[i]);
        }
        
        /* Check ||z||_inf < gamma1 - beta */
        if (mldsa_polyvecl_chknorm(&z, gamma1 - beta, l)) {
            reject = 1;
            continue;
        }
        
        /* cs2 = c * s2 */
        for (int i = 0; i < k; i++) {
            mldsa_poly_pointwise_montgomery(&cs2.vec[i], &cp, &s2.vec[i]);
            mldsa_invntt(&cs2.vec[i]);
        }
        
        /* w0 = w0 - cs2 */
        mldsa_polyveck_sub(&w0, &w0, &cs2, k);
        mldsa_polyveck_reduce(&w0, k);
        
        /* Check ||LowBits(w - cs2)||_inf < gamma2 - beta */
        if (mldsa_polyveck_chknorm(&w0, gamma2 - beta, k)) {
            reject = 1;
            continue;
        }
        
        /* ct0 = c * t0 */
        for (int i = 0; i < k; i++) {
            mldsa_poly_pointwise_montgomery(&ct0.vec[i], &cp, &t0.vec[i]);
            mldsa_invntt(&ct0.vec[i]);
        }
        mldsa_polyveck_reduce(&ct0, k);
        
        /* Check ||ct0||_inf < gamma2 */
        if (mldsa_polyveck_chknorm(&ct0, gamma2, k)) {
            reject = 1;
            continue;
        }
        
        /* w0 = w0 + ct0 */
        mldsa_polyveck_add(&w0, &w0, &ct0, k);
        
        /* Make hint h = MakeHint(-ct0, w0 + ct0) */
        mldsa_polyveck_sub(&ct0, &w, &cs2, k);  /* Recompute for hint */
        for (int i = 0; i < k; i++) {
            mldsa_poly_pointwise_montgomery(&h.vec[i], &cp, &t0.vec[i]);
            mldsa_invntt(&h.vec[i]);
        }
        mldsa_polyveck_sub(&ct0, &ct0, &h, k);
        mldsa_polyveck_reduce(&ct0, k);
        mldsa_polyveck_caddq(&ct0, k);
        
        hint_count = mldsa_polyveck_make_hint(&h, &ct0, &w1, gamma2, k);
        
        if (hint_count > (unsigned int)omega) {
            reject = 1;
            continue;
        }
        
    } while (reject);
    
    /* Pack signature: sig = c_tilde || z || h */
    memcpy(sig, c_tilde, MLDSA_SEEDBYTES);
    mldsa_polyvecl_pack_z(sig + MLDSA_SEEDBYTES, &z, l, gamma1);
    mldsa_pack_hint(sig + MLDSA_SEEDBYTES + z_bytes, &h, k, omega);
    
    *siglen = MLDSA_SEEDBYTES + z_bytes + h_bytes;
    
    /* Cleanup */
    secure_zeroize(seedbuf, sizeof(seedbuf));
    secure_zeroize(&s1, sizeof(s1));
    secure_zeroize(&s2, sizeof(s2));
    secure_zeroize(&t0, sizeof(t0));
    secure_zeroize(&y, sizeof(y));
    
    return 0;
}

/**
 * ML-DSA Signature Generation with optional context
 *
 * @param sig       Output signature
 * @param siglen    Output signature length
 * @param m         Message to sign
 * @param mlen      Message length
 * @param ctx       Context string (optional, can be NULL)
 * @param ctxlen    Context length (0-255)
 * @param sk        Secret key
 * @param params    ML-DSA parameters
 * @return          0 on success
 */
int mldsa_sign_ctx_internal(uint8_t *sig, size_t *siglen,
                            const uint8_t *m, size_t mlen,
                            const uint8_t *ctx, size_t ctxlen,
                            const uint8_t *sk,
                            int k, int l, int eta, int tau,
                            int32_t beta, int32_t gamma1, int32_t gamma2, int omega)
{
    uint8_t mprime[2 + 255 + 65536];  /* Domain separator + ctx + message */
    size_t mprime_len;
    
    if (ctxlen > 255) {
        return -1;
    }
    
    /* M' = 0x00 || len(ctx) || ctx || M */
    mprime[0] = 0x00;  /* Domain separator for pure ML-DSA */
    mprime[1] = (uint8_t)ctxlen;
    if (ctxlen > 0) {
        memcpy(mprime + 2, ctx, ctxlen);
    }
    
    /* For large messages, we'd need streaming, but simplify here */
    if (mlen > sizeof(mprime) - 2 - ctxlen) {
        /* Fall back to signing without context embedding */
        return mldsa_sign_internal(sig, siglen, m, mlen, sk,
                                   k, l, eta, tau, beta, gamma1, gamma2, omega);
    }
    
    memcpy(mprime + 2 + ctxlen, m, mlen);
    mprime_len = 2 + ctxlen + mlen;
    
    return mldsa_sign_internal(sig, siglen, mprime, mprime_len, sk,
                               k, l, eta, tau, beta, gamma1, gamma2, omega);
}
