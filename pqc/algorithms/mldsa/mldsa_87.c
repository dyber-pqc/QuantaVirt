/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA-87 Implementation
 * File: pqc/algorithms/mldsa/mldsa_87.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA-87 (NIST Security Level 5, ~256-bit classical security)
 *
 * This is the highest security variant, recommended for long-term
 * protection of highly sensitive data and government/military applications.
 *
 * Parameters:
 * - k = 8 (rows in matrix A)
 * - l = 7 (columns in matrix A)
 * - eta = 2 (coefficient range for s1, s2)
 * - tau = 60 (challenge weight)
 * - beta = 120 (tau * eta)
 * - gamma1 = 2^19 (y coefficient range)
 * - gamma2 = (q-1)/32 (decomposition parameter)
 * - omega = 75 (max hint ones)
 *
 * Sizes:
 * - Public key:  2592 bytes
 * - Secret key:  4896 bytes
 * - Signature:   4627 bytes
 *
 * Reference: FIPS 204 Table 1
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../include/pqc/mldsa.h"
#include <boot/string.h>

/* ===========================================================================
 * ML-DSA-87 Parameters
 * ===========================================================================
 */

#define MLDSA_87_K          8
#define MLDSA_87_L          7
#define MLDSA_87_ETA        2
#define MLDSA_87_TAU        60
#define MLDSA_87_BETA       120
#define MLDSA_87_GAMMA1     (1 << 19)
#define MLDSA_87_GAMMA2     ((MLDSA_Q - 1) / 32)
#define MLDSA_87_OMEGA      75

/* Computed sizes */
#define MLDSA_87_PUBLICKEYBYTES     2592
#define MLDSA_87_SECRETKEYBYTES     4896
#define MLDSA_87_SIGNATUREBYTES     4627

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
 * Generate ML-DSA-87 key pair
 *
 * @param pk        Output public key (2592 bytes)
 * @param sk        Output secret key (4896 bytes)
 * @param seed      32-byte seed for deterministic generation
 * @return          0 on success, negative on error
 */
int mldsa_87_keypair(uint8_t pk[MLDSA_87_PUBLICKEYBYTES],
                     uint8_t sk[MLDSA_87_SECRETKEYBYTES],
                     const uint8_t seed[MLDSA_SEEDBYTES])
{
    if (!pk || !sk || !seed) {
        return -1;
    }
    
    return mldsa_keypair_internal(pk, sk, seed,
                                  MLDSA_87_K, MLDSA_87_L, MLDSA_87_ETA);
}

/**
 * Generate ML-DSA-87 key pair using system RNG
 *
 * @param pk        Output public key (2592 bytes)
 * @param sk        Output secret key (4896 bytes)
 * @return          0 on success, negative on error
 */
int mldsa_87_keypair_random(uint8_t pk[MLDSA_87_PUBLICKEYBYTES],
                            uint8_t sk[MLDSA_87_SECRETKEYBYTES])
{
    uint8_t seed[MLDSA_SEEDBYTES];
    int ret;
    
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(seed, MLDSA_SEEDBYTES);
    if (ret != 0) {
        return ret;
    }
    
    ret = mldsa_87_keypair(pk, sk, seed);
    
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
 * ML-DSA-87 signature generation
 *
 * @param sig       Output signature (max 4627 bytes)
 * @param siglen    Output actual signature length
 * @param m         Message to sign
 * @param mlen      Message length
 * @param sk        Secret key (4896 bytes)
 * @return          0 on success, negative on error
 */
int mldsa_87_sign(uint8_t *sig, size_t *siglen,
                  const uint8_t *m, size_t mlen,
                  const uint8_t sk[MLDSA_87_SECRETKEYBYTES])
{
    if (!sig || !siglen || !m || !sk) {
        return -1;
    }
    
    return mldsa_sign_internal(sig, siglen, m, mlen, sk,
                               MLDSA_87_K, MLDSA_87_L, MLDSA_87_ETA,
                               MLDSA_87_TAU, MLDSA_87_BETA,
                               MLDSA_87_GAMMA1, MLDSA_87_GAMMA2, MLDSA_87_OMEGA);
}

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * ML-DSA-87 signature verification
 *
 * @param sig       Signature
 * @param siglen    Signature length
 * @param m         Message
 * @param mlen      Message length
 * @param pk        Public key (2592 bytes)
 * @return          0 on valid signature, negative on invalid
 */
int mldsa_87_verify(const uint8_t *sig, size_t siglen,
                    const uint8_t *m, size_t mlen,
                    const uint8_t pk[MLDSA_87_PUBLICKEYBYTES])
{
    if (!sig || !m || !pk) {
        return -1;
    }
    
    return mldsa_verify_internal(sig, siglen, m, mlen, pk,
                                 MLDSA_87_K, MLDSA_87_L, MLDSA_87_TAU,
                                 MLDSA_87_BETA, MLDSA_87_GAMMA1,
                                 MLDSA_87_GAMMA2, MLDSA_87_OMEGA);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get ML-DSA-87 public key size
 */
size_t mldsa_87_publickeybytes(void)
{
    return MLDSA_87_PUBLICKEYBYTES;
}

/**
 * Get ML-DSA-87 secret key size
 */
size_t mldsa_87_secretkeybytes(void)
{
    return MLDSA_87_SECRETKEYBYTES;
}

/**
 * Get ML-DSA-87 signature size
 */
size_t mldsa_87_signaturebytes(void)
{
    return MLDSA_87_SIGNATUREBYTES;
}
