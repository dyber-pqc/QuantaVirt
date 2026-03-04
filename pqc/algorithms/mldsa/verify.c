/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA Verification Functions
 * File: pqc/algorithms/mldsa/verify.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA digital signature verification.
 *
 * Verification Algorithm:
 * 1. Parse sig = (c_tilde, z, h)
 * 2. Parse pk = (rho, t1)
 * 3. Check ||z||_inf < gamma1 - beta
 * 4. Expand A from rho
 * 5. Compute tr = H(pk)
 * 6. Compute mu = H(tr || M)
 * 7. c = SampleInBall(c_tilde)
 * 8. w' = A * z - c * t1 * 2^d
 * 9. w1' = UseHint(h, w')
 * 10. Recompute c_tilde' = H(mu || w1')
 * 11. Accept if c_tilde == c_tilde'
 *
 * Reference: FIPS 204 (Module-Lattice-Based Digital Signature Standard)
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* External packing functions */
extern void mldsa_unpack_pk(uint8_t rho[MLDSA_SEEDBYTES],
                            mldsa_polyveck_t *t1,
                            const uint8_t *pk, int k);
extern void mldsa_polyvecl_unpack_z(mldsa_polyvecl_t *z, const uint8_t *r, 
                                     int l, int32_t gamma1);
extern int mldsa_unpack_hint(mldsa_polyveck_t *h, const uint8_t *r, int k, int omega);
extern void mldsa_polyveck_pack_w1(uint8_t *r, const mldsa_polyveck_t *w1, 
                                    int k, int32_t gamma2);

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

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

/**
 * Constant-time comparison of two byte arrays
 * Returns 0 if equal, non-zero otherwise
 */
static int verify_cmp(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    
    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    
    return (int)diff;
}

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * ML-DSA Signature Verification (internal)
 *
 * @param sig       Signature
 * @param siglen    Signature length
 * @param m         Message
 * @param mlen      Message length
 * @param pk        Public key
 * @param k         Matrix rows
 * @param l         Matrix columns
 * @param tau       Challenge weight
 * @param beta      Rejection bound (tau * eta)
 * @param gamma1    Masking range
 * @param gamma2    Decomposition parameter
 * @param omega     Max hint weight
 * @return          0 on valid signature, -1 on invalid
 */
int mldsa_verify_internal(const uint8_t *sig, size_t siglen,
                          const uint8_t *m, size_t mlen,
                          const uint8_t *pk,
                          int k, int l, int tau,
                          int32_t beta, int32_t gamma1, int32_t gamma2, int omega)
{
    uint8_t rho[MLDSA_SEEDBYTES];
    uint8_t tr[MLDSA_TRBYTES];
    uint8_t mu[MLDSA_CRHBYTES];
    uint8_t c_tilde[MLDSA_SEEDBYTES];
    uint8_t c_tilde2[MLDSA_SEEDBYTES];
    
    mldsa_polyvecl_t mat[MLDSA_K_MAX];
    mldsa_polyvecl_t z;
    mldsa_polyveck_t t1, w, h;
    mldsa_poly_t cp;
    
    size_t z_bytes, h_bytes;
    size_t pk_bytes;
    
    get_sig_params(k, l, gamma1, omega, &z_bytes, &h_bytes);
    pk_bytes = MLDSA_SEEDBYTES + k * MLDSA_POLYT1_PACKEDBYTES;
    
    /* Check signature length */
    if (siglen != MLDSA_SEEDBYTES + z_bytes + h_bytes) {
        return -1;
    }
    
    /* Unpack public key */
    mldsa_unpack_pk(rho, &t1, pk, k);
    
    /* Unpack signature: c_tilde || z || h */
    memcpy(c_tilde, sig, MLDSA_SEEDBYTES);
    mldsa_polyvecl_unpack_z(&z, sig + MLDSA_SEEDBYTES, l, gamma1);
    
    if (mldsa_unpack_hint(&h, sig + MLDSA_SEEDBYTES + z_bytes, k, omega) != 0) {
        return -1;
    }
    
    /* Check ||z||_inf < gamma1 - beta */
    if (mldsa_polyvecl_chknorm(&z, gamma1 - beta, l)) {
        return -1;
    }
    
    /* Expand matrix A */
    mldsa_expand_matrix(mat, rho, k, l);
    
    /* Compute tr = H(pk) */
    shake256(pk, pk_bytes, tr, MLDSA_TRBYTES);
    
    /* Compute mu = H(tr || M) */
    {
        shake256_context_t state;
        shake256_init(&state);
        shake256_absorb(&state, tr, MLDSA_TRBYTES);
        shake256_absorb(&state, m, mlen);
        shake256_finalize(&state);
        shake256_squeeze(&state, mu, MLDSA_CRHBYTES);
    }
    
    /* c = SampleInBall(c_tilde) */
    mldsa_poly_challenge(&cp, c_tilde, tau);
    mldsa_ntt(&cp);
    
    /* w = A * z - c * t1 * 2^d */
    /* First: w = A * NTT(z) */
    mldsa_polyvecl_ntt(&z, l);
    mldsa_polyvec_matrix_pointwise_montgomery(&w, mat, &z, k, l);
    
    /* Then: w = w - c * NTT(t1 * 2^d) */
    /* t1 is stored as-is, we need to shift and multiply by c */
    for (int i = 0; i < k; i++) {
        mldsa_poly_t tmp;
        
        /* t1 * 2^d in NTT domain */
        mldsa_poly_shiftl(&t1.vec[i]);
        mldsa_ntt(&t1.vec[i]);
        
        /* c * t1 * 2^d */
        mldsa_poly_pointwise_montgomery(&tmp, &cp, &t1.vec[i]);
        
        /* w[i] = w[i] - c * t1[i] * 2^d */
        mldsa_poly_sub(&w.vec[i], &w.vec[i], &tmp);
    }
    
    mldsa_polyveck_reduce(&w, k);
    mldsa_polyveck_invntt(&w, k);
    mldsa_polyveck_caddq(&w, k);
    
    /* w1 = UseHint(h, w) */
    mldsa_polyveck_use_hint(&w, &w, &h, gamma2, k);
    
    /* Recompute c_tilde' = H(mu || w1) */
    {
        shake256_context_t state;
        uint8_t w1_packed[MLDSA_K_MAX * MLDSA_POLYW1_PACKEDBYTES];
        size_t w1_bytes = (gamma2 == (MLDSA_Q - 1) / 88) ? 
                         k * MLDSA_POLYW1_PACKEDBYTES : k * 128;
        
        mldsa_polyveck_pack_w1(w1_packed, &w, k, gamma2);
        
        shake256_init(&state);
        shake256_absorb(&state, mu, MLDSA_CRHBYTES);
        shake256_absorb(&state, w1_packed, w1_bytes);
        shake256_finalize(&state);
        shake256_squeeze(&state, c_tilde2, MLDSA_SEEDBYTES);
    }
    
    /* Compare c_tilde and c_tilde' */
    if (verify_cmp(c_tilde, c_tilde2, MLDSA_SEEDBYTES) != 0) {
        return -1;
    }
    
    return 0;
}

/**
 * ML-DSA Signature Verification with optional context
 *
 * @param sig       Signature
 * @param siglen    Signature length
 * @param m         Message
 * @param mlen      Message length
 * @param ctx       Context string (optional, can be NULL)
 * @param ctxlen    Context length (0-255)
 * @param pk        Public key
 * @param params    ML-DSA parameters
 * @return          0 on valid signature, -1 on invalid
 */
int mldsa_verify_ctx_internal(const uint8_t *sig, size_t siglen,
                              const uint8_t *m, size_t mlen,
                              const uint8_t *ctx, size_t ctxlen,
                              const uint8_t *pk,
                              int k, int l, int tau,
                              int32_t beta, int32_t gamma1, int32_t gamma2, int omega)
{
    uint8_t mprime[2 + 255 + 65536];
    size_t mprime_len;
    
    if (ctxlen > 255) {
        return -1;
    }
    
    /* M' = 0x00 || len(ctx) || ctx || M */
    mprime[0] = 0x00;
    mprime[1] = (uint8_t)ctxlen;
    if (ctxlen > 0) {
        memcpy(mprime + 2, ctx, ctxlen);
    }
    
    if (mlen > sizeof(mprime) - 2 - ctxlen) {
        return mldsa_verify_internal(sig, siglen, m, mlen, pk,
                                     k, l, tau, beta, gamma1, gamma2, omega);
    }
    
    memcpy(mprime + 2 + ctxlen, m, mlen);
    mprime_len = 2 + ctxlen + mlen;
    
    return mldsa_verify_internal(sig, siglen, mprime, mprime_len, pk,
                                 k, l, tau, beta, gamma1, gamma2, omega);
}

/**
 * Open a signature (verify and return message)
 * This is a convenience function that first verifies, then returns the message.
 *
 * @param m         Output message buffer
 * @param mlen      Output message length
 * @param sig       Signature
 * @param siglen    Signature length
 * @param pk        Public key
 * @param params    ML-DSA parameters
 * @return          0 on success, -1 on invalid signature
 */
int mldsa_open_internal(uint8_t *m, size_t *mlen,
                        const uint8_t *sm, size_t smlen,
                        const uint8_t *pk,
                        int k, int l, int tau,
                        int32_t beta, int32_t gamma1, int32_t gamma2, int omega)
{
    size_t z_bytes, h_bytes, siglen;
    
    get_sig_params(k, l, gamma1, omega, &z_bytes, &h_bytes);
    siglen = MLDSA_SEEDBYTES + z_bytes + h_bytes;
    
    if (smlen < siglen) {
        return -1;
    }
    
    *mlen = smlen - siglen;
    
    /* Verify signature */
    if (mldsa_verify_internal(sm, siglen, sm + siglen, *mlen, pk,
                              k, l, tau, beta, gamma1, gamma2, omega) != 0) {
        return -1;
    }
    
    /* Copy message to output */
    if (m != sm + siglen) {
        memmove(m, sm + siglen, *mlen);
    }
    
    return 0;
}
