/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM Core Implementation
 * File: pqc/algorithms/mlkem/mlkem.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Module-Lattice-based Key Encapsulation Mechanism (ML-KEM) implementation.
 * 
 * ML-KEM (formerly CRYSTALS-Kyber) is a NIST FIPS 203 standardized
 * post-quantum key encapsulation mechanism based on the hardness of
 * the Module Learning With Errors (MLWE) problem.
 *
 * This file contains:
 * - IND-CPA secure public-key encryption (PKE)
 * - IND-CCA2 secure key encapsulation (KEM) via Fujisaki-Okamoto transform
 *
 * Security levels:
 * - ML-KEM-512:  ~128-bit security (NIST Level 1)
 * - ML-KEM-768:  ~192-bit security (NIST Level 3)  
 * - ML-KEM-1024: ~256-bit security (NIST Level 5)
 *
 * Reference: FIPS 203 (Module-Lattice-Based Key-Encapsulation Mechanism)
 * ===========================================================================
 */

#include "mlkem.h"
#include "../../include/pqc/mlkem.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Hash function output sizes */
#define MLKEM_SYMBYTES      32      /* Size of hashes, seeds, shared secrets */

/* ===========================================================================
 * Internal Helper Functions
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
 * Pack public key: pk = (encode(t) || rho)
 */
static void pack_pk(uint8_t *pk, const polyvec_t *t, 
                    const uint8_t rho[MLKEM_SYMBYTES], int k)
{
    polyvec_tobytes(pk, t, k);
    memcpy(pk + k * MLKEM_POLYBYTES, rho, MLKEM_SYMBYTES);
}

/**
 * Unpack public key
 */
static void unpack_pk(polyvec_t *t, uint8_t rho[MLKEM_SYMBYTES],
                      const uint8_t *pk, int k)
{
    polyvec_frombytes(t, pk, k);
    memcpy(rho, pk + k * MLKEM_POLYBYTES, MLKEM_SYMBYTES);
}

/**
 * Pack secret key: sk = encode(s)
 */
static void pack_sk(uint8_t *sk, const polyvec_t *s, int k)
{
    polyvec_tobytes(sk, s, k);
}

/**
 * Unpack secret key
 */
static void unpack_sk(polyvec_t *s, const uint8_t *sk, int k)
{
    polyvec_frombytes(s, sk, k);
}

/**
 * Pack ciphertext: ct = (compress(u) || compress(v))
 */
static void pack_ct(uint8_t *ct, const polyvec_t *u, const poly_t *v,
                    int k, int du, int dv)
{
    size_t u_bytes;
    
    /* Determine compressed size for u */
    if (du == 10) {
        u_bytes = k * 320;  /* 10 * 256 / 8 = 320 per polynomial */
    } else {
        u_bytes = k * 352;  /* 11 * 256 / 8 = 352 per polynomial */
    }
    
    polyvec_compress(ct, u, k, du);
    poly_compress(ct + u_bytes, v, dv);
}

/**
 * Unpack ciphertext
 */
static void unpack_ct(polyvec_t *u, poly_t *v, const uint8_t *ct,
                      int k, int du, int dv)
{
    size_t u_bytes;
    
    if (du == 10) {
        u_bytes = k * 320;
    } else {
        u_bytes = k * 352;
    }
    
    polyvec_decompress(u, ct, k, du);
    poly_decompress(v, ct + u_bytes, dv);
}

/* ===========================================================================
 * IND-CPA Public Key Encryption
 * ===========================================================================
 * 
 * The underlying encryption scheme before applying the FO transform.
 * This provides IND-CPA security (chosen plaintext attack security).
 */

/**
 * IND-CPA Key Generation
 *
 * Generates a public/private key pair for the base PKE scheme.
 *
 * Algorithm:
 * 1. Sample seed d uniformly at random
 * 2. (rho, sigma) = G(d) where G is a hash function
 * 3. Generate matrix A from rho
 * 4. Sample secret vector s from CBD(eta1)
 * 5. Sample error vector e from CBD(eta1)
 * 6. t = A*s + e
 * 7. pk = (t, rho), sk = s
 *
 * @param pk        Output public key
 * @param sk        Output secret key  
 * @param coins     32-byte randomness (d in the spec)
 * @param k         Dimension (2, 3, or 4)
 * @param eta1      CBD parameter for secret/error
 */
void mlkem_indcpa_keygen(uint8_t *pk, uint8_t *sk,
                         const uint8_t coins[MLKEM_SYMBYTES],
                         int k, int eta1)
{
    uint8_t buf[2 * MLKEM_SYMBYTES];
    uint8_t *rho = buf;
    uint8_t *sigma = buf + MLKEM_SYMBYTES;
    polyvec_t a[MLKEM_K_MAX];  /* Matrix A (k x k) */
    polyvec_t s, e, t;
    int i;
    uint8_t nonce = 0;
    
    /* G(d) = SHA3-512(d) -> (rho, sigma) */
    sha3_512(coins, MLKEM_SYMBYTES, buf);
    
    /* Generate matrix A from rho (in NTT domain) */
    mlkem_gen_matrix(a, rho, k, false);
    
    /* Sample secret vector s from CBD(eta1) */
    for (i = 0; i < k; i++) {
        poly_cbd(&s.vec[i], sigma, nonce++, eta1);
    }
    
    /* Sample error vector e from CBD(eta1) */
    for (i = 0; i < k; i++) {
        poly_cbd(&e.vec[i], sigma, nonce++, eta1);
    }
    
    /* Convert s to NTT domain */
    polyvec_ntt(&s, k);
    
    /* t = A*s + e */
    for (i = 0; i < k; i++) {
        polyvec_basemul_acc_montgomery(&t.vec[i], &a[i], &s, k);
        poly_invntt(&t.vec[i]);
    }
    polyvec_add(&t, &t, &e, k);
    polyvec_reduce(&t, k);
    
    /* Pack keys — reduce s to [0,q) before encoding (NTT coefficients
     * can exceed 12-bit range after 7 butterfly levels of accumulation) */
    polyvec_reduce(&s, k);
    pack_pk(pk, &t, rho, k);
    pack_sk(sk, &s, k);
    
    /* Cleanup */
    secure_zeroize(buf, sizeof(buf));
    secure_zeroize(&s, sizeof(s));
}

/**
 * IND-CPA Encryption
 *
 * Encrypts a 32-byte message under the public key.
 *
 * Algorithm:
 * 1. (rho, t) = unpack(pk)
 * 2. Generate A^T from rho
 * 3. Sample r from CBD(eta1)
 * 4. Sample e1 from CBD(eta2)
 * 5. Sample e2 from CBD(eta2)
 * 6. u = A^T * r + e1
 * 7. v = t^T * r + e2 + encode(m)
 * 8. ct = (compress(u), compress(v))
 *
 * @param ct        Output ciphertext
 * @param msg       32-byte message to encrypt
 * @param pk        Public key
 * @param coins     32-byte randomness
 * @param k         Dimension
 * @param eta1      CBD parameter for r
 * @param eta2      CBD parameter for e1, e2
 * @param du        Compression bits for u
 * @param dv        Compression bits for v
 */
void mlkem_indcpa_enc(uint8_t *ct, const uint8_t msg[MLKEM_SYMBYTES],
                      const uint8_t *pk, const uint8_t coins[MLKEM_SYMBYTES],
                      int k, int eta1, int eta2, int du, int dv)
{
    uint8_t rho[MLKEM_SYMBYTES];
    polyvec_t at[MLKEM_K_MAX];  /* Matrix A^T */
    polyvec_t t, r, e1, u;
    poly_t e2, v, mp;
    int i;
    uint8_t nonce = 0;

    /* Unpack public key */
    unpack_pk(&t, rho, pk, k);

    /* Generate A^T from rho */
    mlkem_gen_matrix(at, rho, k, true);  /* transposed = true */

    /* Sample r from CBD(eta1) */
    for (i = 0; i < k; i++) {
        poly_cbd(&r.vec[i], coins, nonce++, eta1);
    }

    /* Sample e1 from CBD(eta2) */
    for (i = 0; i < k; i++) {
        poly_cbd(&e1.vec[i], coins, nonce++, eta2);
    }

    /* Sample e2 from CBD(eta2) */
    poly_cbd(&e2, coins, nonce++, eta2);

    /* Convert r to NTT domain */
    polyvec_ntt(&r, k);

    /* u = A^T * r + e1 */
    for (i = 0; i < k; i++) {
        polyvec_basemul_acc_montgomery(&u.vec[i], &at[i], &r, k);
        poly_invntt(&u.vec[i]);
    }
    polyvec_add(&u, &u, &e1, k);
    polyvec_reduce(&u, k);

    /* v = t^T * r + e2 + encode(msg) */
    polyvec_ntt(&t, k);
    polyvec_basemul_acc_montgomery(&v, &t, &r, k);
    poly_invntt(&v);

    poly_frommsg(&mp, msg);
    poly_add(&v, &v, &e2);
    poly_add(&v, &v, &mp);
    poly_reduce(&v);

    /* Pack ciphertext */
    pack_ct(ct, &u, &v, k, du, dv);
    
    /* Cleanup */
    secure_zeroize(&r, sizeof(r));
}

/**
 * IND-CPA Decryption
 *
 * Decrypts a ciphertext to recover the 32-byte message.
 *
 * Algorithm:
 * 1. (u, v) = unpack(ct)
 * 2. s = unpack(sk)
 * 3. m = decode(v - s^T * u)
 *
 * @param msg       Output 32-byte message
 * @param ct        Ciphertext
 * @param sk        Secret key
 * @param k         Dimension
 * @param du        Compression bits for u
 * @param dv        Compression bits for v
 */
void mlkem_indcpa_dec(uint8_t msg[MLKEM_SYMBYTES],
                      const uint8_t *ct, const uint8_t *sk,
                      int k, int du, int dv)
{
    polyvec_t u, s;
    poly_t v, mp;
    
    /* Unpack ciphertext and secret key */
    unpack_ct(&u, &v, ct, k, du, dv);
    unpack_sk(&s, sk, k);
    
    /* mp = v - s^T * u */
    polyvec_ntt(&u, k);
    polyvec_basemul_acc_montgomery(&mp, &s, &u, k);
    poly_invntt(&mp);
    
    poly_sub(&mp, &v, &mp);
    poly_reduce(&mp);
    
    /* Decode message from polynomial */
    poly_tomsg(msg, &mp);
}

/* ===========================================================================
 * IND-CCA2 Key Encapsulation (Fujisaki-Okamoto Transform)
 * ===========================================================================
 *
 * The FO transform converts IND-CPA encryption into IND-CCA2 KEM.
 * This provides security against adaptive chosen ciphertext attacks.
 *
 * Key differences from IND-CPA:
 * - sk includes pk, H(pk), and random value z
 * - Encapsulation re-encrypts to verify
 * - Decapsulation checks for implicit rejection
 */

/**
 * Calculate sizes for a given ML-KEM variant
 */
static void get_sizes(int k, int du, int dv,
                      size_t *pk_size, size_t *sk_size, size_t *ct_size)
{
    size_t u_bytes = (du == 10) ? k * 320 : k * 352;
    size_t v_bytes = (dv == 4) ? 128 : 160;
    
    *pk_size = k * MLKEM_POLYBYTES + MLKEM_SYMBYTES;
    *ct_size = u_bytes + v_bytes;
    *sk_size = k * MLKEM_POLYBYTES +         /* IND-CPA secret key */
               *pk_size +                     /* Public key copy */
               MLKEM_SYMBYTES +               /* H(pk) */
               MLKEM_SYMBYTES;                /* Implicit rejection value z */
}

/**
 * ML-KEM Key Generation (IND-CCA2)
 *
 * @param pk        Output public key
 * @param sk        Output secret key (includes pk, H(pk), z)
 * @param k         Dimension
 * @param eta1      CBD parameter
 * @param du        Compression bits for u
 * @param dv        Compression bits for v
 * @return          0 on success
 */
int mlkem_keypair_internal(uint8_t *pk, uint8_t *sk,
                           int k, int eta1, int du, int dv,
                           const uint8_t *random_coins)
{
    size_t pk_size, sk_size_cpa, ct_size;
    
    get_sizes(k, du, dv, &pk_size, &sk_size_cpa, &ct_size);
    sk_size_cpa = k * MLKEM_POLYBYTES;
    
    /* Generate IND-CPA keypair */
    mlkem_indcpa_keygen(pk, sk, random_coins, k, eta1);
    
    /* sk = (sk_cpa || pk || H(pk) || z) */
    /* sk_cpa is already at sk[0] */
    memcpy(sk + sk_size_cpa, pk, pk_size);
    sha3_256(pk, pk_size, sk + sk_size_cpa + pk_size);
    memcpy(sk + sk_size_cpa + pk_size + MLKEM_SYMBYTES,
           random_coins + MLKEM_SYMBYTES, MLKEM_SYMBYTES);
    
    return 0;
}

/**
 * ML-KEM Encapsulation (IND-CCA2)
 *
 * Generates a shared secret and ciphertext.
 *
 * Algorithm:
 * 1. m = random 32 bytes
 * 2. (K_bar, r) = G(m || H(pk))
 * 3. ct = IND-CPA-Enc(pk, m, r)
 * 4. K = KDF(K_bar || H(ct))
 *
 * @param ct        Output ciphertext
 * @param ss        Output 32-byte shared secret
 * @param pk        Public key
 * @param k         Dimension
 * @param eta1      CBD parameter for encryption
 * @param eta2      CBD parameter for encryption
 * @param du        Compression bits for u
 * @param dv        Compression bits for v
 * @return          0 on success
 */
int mlkem_encaps_internal(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                          int k, int eta1, int eta2, int du, int dv,
                          const uint8_t *random_m)
{
    uint8_t buf[2 * MLKEM_SYMBYTES];
    uint8_t kr[2 * MLKEM_SYMBYTES];  /* (K_bar || r) */
    size_t pk_size, sk_size, ct_size;
    
    get_sizes(k, du, dv, &pk_size, &sk_size, &ct_size);
    
    /* buf = m || H(pk) */
    memcpy(buf, random_m, MLKEM_SYMBYTES);
    sha3_256(pk, pk_size, buf + MLKEM_SYMBYTES);
    
    /* (K_bar, r) = G(m || H(pk)) */
    sha3_512(buf, 2 * MLKEM_SYMBYTES, kr);
    
    /* ct = IND-CPA-Enc(pk, m, r) */
    mlkem_indcpa_enc(ct, random_m, pk, kr + MLKEM_SYMBYTES, 
                     k, eta1, eta2, du, dv);
    
    /* K = KDF(K_bar || H(ct)) */
    sha3_256(ct, ct_size, buf);  /* H(ct) -> buf[0:32] */
    memcpy(buf + MLKEM_SYMBYTES, kr, MLKEM_SYMBYTES);  /* K_bar || H(ct) -> wrong order! */
    
    /* Actually: K = SHAKE256(K_bar || H(ct)) */
    memcpy(buf, kr, MLKEM_SYMBYTES);  /* K_bar */
    sha3_256(ct, ct_size, buf + MLKEM_SYMBYTES);  /* H(ct) */
    shake256(buf, 2 * MLKEM_SYMBYTES, ss, MLKEM_SYMBYTES);
    
    /* Cleanup */
    secure_zeroize(buf, sizeof(buf));
    secure_zeroize(kr, sizeof(kr));
    
    return 0;
}

/**
 * ML-KEM Decapsulation (IND-CCA2)
 *
 * Recovers the shared secret from a ciphertext.
 *
 * Algorithm:
 * 1. m' = IND-CPA-Dec(sk_cpa, ct)
 * 2. (K_bar', r') = G(m' || H(pk))
 * 3. ct' = IND-CPA-Enc(pk, m', r')
 * 4. if ct == ct':
 *       K = KDF(K_bar' || H(ct))
 *    else:
 *       K = KDF(z || H(ct))  // implicit rejection
 *
 * @param ss        Output 32-byte shared secret
 * @param ct        Ciphertext
 * @param sk        Secret key
 * @param k         Dimension
 * @param eta1      CBD parameter
 * @param eta2      CBD parameter
 * @param du        Compression bits for u
 * @param dv        Compression bits for v
 * @return          0 on success
 */
int mlkem_decaps_internal(uint8_t *ss, const uint8_t *ct, const uint8_t *sk,
                          int k, int eta1, int eta2, int du, int dv)
{
    uint8_t buf[2 * MLKEM_SYMBYTES];
    uint8_t kr[2 * MLKEM_SYMBYTES];
    uint8_t ct_cmp[1568];  /* Max ciphertext size (ML-KEM-1024) */
    const uint8_t *pk;
    const uint8_t *h_pk;
    const uint8_t *z;
    size_t pk_size, sk_size, ct_size;
    size_t sk_cpa_size;
    int fail;
    
    get_sizes(k, du, dv, &pk_size, &sk_size, &ct_size);
    sk_cpa_size = k * MLKEM_POLYBYTES;
    
    /* Parse secret key: sk = (sk_cpa || pk || H(pk) || z) */
    pk = sk + sk_cpa_size;
    h_pk = pk + pk_size;
    z = h_pk + MLKEM_SYMBYTES;
    
    /* m' = IND-CPA-Dec(sk_cpa, ct) */
    mlkem_indcpa_dec(buf, ct, sk, k, du, dv);
    
    /* (K_bar', r') = G(m' || H(pk)) */
    memcpy(buf + MLKEM_SYMBYTES, h_pk, MLKEM_SYMBYTES);
    sha3_512(buf, 2 * MLKEM_SYMBYTES, kr);
    
    /* ct' = IND-CPA-Enc(pk, m', r') */
    mlkem_indcpa_enc(ct_cmp, buf, pk, kr + MLKEM_SYMBYTES,
                     k, eta1, eta2, du, dv);
    
    /* Compare ct and ct' in constant time */
    fail = mlkem_verify(ct, ct_cmp, ct_size);
    
    /* If fail, use z instead of K_bar' */
    mlkem_cmov(kr, z, MLKEM_SYMBYTES, (uint8_t)fail);
    
    /* K = KDF(K_bar' || H(ct)) or K = KDF(z || H(ct)) */
    sha3_256(ct, ct_size, buf + MLKEM_SYMBYTES);
    memcpy(buf, kr, MLKEM_SYMBYTES);
    shake256(buf, 2 * MLKEM_SYMBYTES, ss, MLKEM_SYMBYTES);
    
    /* Cleanup */
    secure_zeroize(buf, sizeof(buf));
    secure_zeroize(kr, sizeof(kr));
    secure_zeroize(ct_cmp, sizeof(ct_cmp));
    
    return 0;
}

/* ===========================================================================
 * Public API (Variant-Independent)
 * ===========================================================================
 */

/**
 * Get ML-KEM parameters for a given variant
 */
int mlkem_get_params(mlkem_variant_t variant,
                     int *k, int *eta1, int *eta2, int *du, int *dv)
{
    switch (variant) {
    case MLKEM_512:
        *k = 2; *eta1 = 3; *eta2 = 2; *du = 10; *dv = 4;
        return 0;
    case MLKEM_768:
        *k = 3; *eta1 = 2; *eta2 = 2; *du = 10; *dv = 4;
        return 0;
    case MLKEM_1024:
        *k = 4; *eta1 = 2; *eta2 = 2; *du = 11; *dv = 5;
        return 0;
    default:
        return -1;
    }
}

/**
 * Get key/ciphertext sizes for a variant
 */
int mlkem_get_sizes(mlkem_variant_t variant,
                    size_t *pk_size, size_t *sk_size, size_t *ct_size)
{
    int k, eta1, eta2, du, dv;
    
    if (mlkem_get_params(variant, &k, &eta1, &eta2, &du, &dv) != 0) {
        return -1;
    }
    
    get_sizes(k, du, dv, pk_size, sk_size, ct_size);
    
    /* Adjust sk_size to include all components */
    *sk_size = k * MLKEM_POLYBYTES + *pk_size + 2 * MLKEM_SYMBYTES;
    
    return 0;
}
