/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA-44 Implementation
 * File: pqc/algorithms/mldsa/mldsa_44.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA-44 (NIST Security Level 2, ~128-bit classical security)
 *
 * Parameters:
 * - k = 4 (rows in matrix A)
 * - l = 4 (columns in matrix A)
 * - eta = 2 (coefficient range for s1, s2)
 * - tau = 39 (challenge weight)
 * - beta = 78 (tau * eta)
 * - gamma1 = 2^17 (y coefficient range)
 * - gamma2 = (q-1)/88 (decomposition parameter)
 * - omega = 80 (max hint ones)
 *
 * Sizes:
 * - Public key:  1312 bytes
 * - Secret key:  2560 bytes
 * - Signature:   2420 bytes
 *
 * Reference: FIPS 204 Table 1
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../include/pqc/mldsa.h"
#include <boot/string.h>

/* ===========================================================================
 * ML-DSA-44 Parameters
 * ===========================================================================
 */

#define MLDSA_44_K          4
#define MLDSA_44_L          4
#define MLDSA_44_ETA        2
#define MLDSA_44_TAU        39
#define MLDSA_44_BETA       78
#define MLDSA_44_GAMMA1     (1 << 17)
#define MLDSA_44_GAMMA2     ((MLDSA_Q - 1) / 88)
#define MLDSA_44_OMEGA      80

/* Computed sizes */
#define MLDSA_44_PUBLICKEYBYTES     1312
#define MLDSA_44_SECRETKEYBYTES     2560
#define MLDSA_44_SIGNATUREBYTES     2420

/* ===========================================================================
 * External Internal Functions
 * ===========================================================================
 */

extern int mldsa_keypair_internal(uint8_t *pk, uint8_t *sk,
                                  const uint8_t seed[MLDSA_SEEDBYTES],
                                  int k, int l, int eta);

extern int mldsa_sign_internal(uint8_t *sig, size_t *siglen,
                               const uint8_t *m, size_t mlen,
                               const uint8_t *sk,
                               int k, int l, int eta, int tau,
                               int32_t beta, int32_t gamma1, int32_t gamma2, int omega);

extern int mldsa_verify_internal(const uint8_t *sig, size_t siglen,
                                 const uint8_t *m, size_t mlen,
                                 const uint8_t *pk,
                                 int k, int l, int tau,
                                 int32_t beta, int32_t gamma1, int32_t gamma2, int omega);

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate ML-DSA-44 key pair
 *
 * @param pk        Output public key (1312 bytes)
 * @param sk        Output secret key (2560 bytes)
 * @param seed      32-byte seed for deterministic generation
 * @return          0 on success, negative on error
 */
int mldsa_44_keypair(uint8_t pk[MLDSA_44_PUBLICKEYBYTES],
                     uint8_t sk[MLDSA_44_SECRETKEYBYTES],
                     const uint8_t seed[MLDSA_SEEDBYTES])
{
    if (!pk || !sk || !seed) {
        return -1;
    }
    
    return mldsa_keypair_internal(pk, sk, seed,
                                  MLDSA_44_K, MLDSA_44_L, MLDSA_44_ETA);
}

/**
 * Generate ML-DSA-44 key pair using system RNG
 *
 * @param pk        Output public key (1312 bytes)
 * @param sk        Output secret key (2560 bytes)
 * @return          0 on success, negative on error
 */
int mldsa_44_keypair_random(uint8_t pk[MLDSA_44_PUBLICKEYBYTES],
                            uint8_t sk[MLDSA_44_SECRETKEYBYTES])
{
    uint8_t seed[MLDSA_SEEDBYTES];
    int ret;
    
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(seed, MLDSA_SEEDBYTES);
    if (ret != 0) {
        return ret;
    }
    
    ret = mldsa_44_keypair(pk, sk, seed);
    
    /* Secure cleanup */
    volatile uint8_t *p = seed;
    for (int i = 0; i < MLDSA_SEEDBYTES; i++) {
        p[i] = 0;
    }
    
    return ret;
}

/* ===========================================================================
 * Signing
 * ===========================================================================
 */

/**
 * ML-DSA-44 signature generation
 *
 * @param sig       Output signature (max 2420 bytes)
 * @param siglen    Output actual signature length
 * @param m         Message to sign
 * @param mlen      Message length
 * @param sk        Secret key (2560 bytes)
 * @return          0 on success, negative on error
 */
int mldsa_44_sign(uint8_t *sig, size_t *siglen,
                  const uint8_t *m, size_t mlen,
                  const uint8_t sk[MLDSA_44_SECRETKEYBYTES])
{
    if (!sig || !siglen || !m || !sk) {
        return -1;
    }
    
    return mldsa_sign_internal(sig, siglen, m, mlen, sk,
                               MLDSA_44_K, MLDSA_44_L, MLDSA_44_ETA,
                               MLDSA_44_TAU, MLDSA_44_BETA,
                               MLDSA_44_GAMMA1, MLDSA_44_GAMMA2, MLDSA_44_OMEGA);
}

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * ML-DSA-44 signature verification
 *
 * @param sig       Signature
 * @param siglen    Signature length
 * @param m         Message
 * @param mlen      Message length
 * @param pk        Public key (1312 bytes)
 * @return          0 on valid signature, negative on invalid
 */
int mldsa_44_verify(const uint8_t *sig, size_t siglen,
                    const uint8_t *m, size_t mlen,
                    const uint8_t pk[MLDSA_44_PUBLICKEYBYTES])
{
    if (!sig || !m || !pk) {
        return -1;
    }
    
    return mldsa_verify_internal(sig, siglen, m, mlen, pk,
                                 MLDSA_44_K, MLDSA_44_L, MLDSA_44_TAU,
                                 MLDSA_44_BETA, MLDSA_44_GAMMA1,
                                 MLDSA_44_GAMMA2, MLDSA_44_OMEGA);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get ML-DSA-44 public key size
 */
size_t mldsa_44_publickeybytes(void)
{
    return MLDSA_44_PUBLICKEYBYTES;
}

/**
 * Get ML-DSA-44 secret key size
 */
size_t mldsa_44_secretkeybytes(void)
{
    return MLDSA_44_SECRETKEYBYTES;
}

/**
 * Get ML-DSA-44 signature size
 */
size_t mldsa_44_signaturebytes(void)
{
    return MLDSA_44_SIGNATUREBYTES;
}
