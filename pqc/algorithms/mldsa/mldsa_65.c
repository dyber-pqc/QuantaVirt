/* ===========================================================================
 * QuantaVirt Hypervisor - ML-DSA-65 Implementation
 * File: pqc/algorithms/mldsa/mldsa_65.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA-65 (NIST Security Level 3, ~192-bit classical security)
 *
 * This is the RECOMMENDED variant for most applications, providing
 * an excellent balance of security and performance.
 *
 * Parameters:
 * - k = 6 (rows in matrix A)
 * - l = 5 (columns in matrix A)
 * - eta = 4 (coefficient range for s1, s2)
 * - tau = 49 (challenge weight)
 * - beta = 196 (tau * eta)
 * - gamma1 = 2^19 (y coefficient range)
 * - gamma2 = (q-1)/32 (decomposition parameter)
 * - omega = 55 (max hint ones)
 *
 * Sizes:
 * - Public key:  1952 bytes
 * - Secret key:  4032 bytes
 * - Signature:   3309 bytes
 *
 * Reference: FIPS 204 Table 1
 * ===========================================================================
 */

#include "mldsa.h"
#include "../../include/pqc/mldsa.h"
#include <boot/string.h>

/* ===========================================================================
 * ML-DSA-65 Parameters
 * ===========================================================================
 */

#define MLDSA_65_K          6
#define MLDSA_65_L          5
#define MLDSA_65_ETA        4
#define MLDSA_65_TAU        49
#define MLDSA_65_BETA       196
#define MLDSA_65_GAMMA1     (1 << 19)
#define MLDSA_65_GAMMA2     ((MLDSA_Q - 1) / 32)
#define MLDSA_65_OMEGA      55

/* Computed sizes */
#define MLDSA_65_PUBLICKEYBYTES     1952
#define MLDSA_65_SECRETKEYBYTES     4032
#define MLDSA_65_SIGNATUREBYTES     3309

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
 * Generate ML-DSA-65 key pair
 *
 * @param pk        Output public key (1952 bytes)
 * @param sk        Output secret key (4032 bytes)
 * @param seed      32-byte seed for deterministic generation
 * @return          0 on success, negative on error
 */
int mldsa_65_keypair(uint8_t pk[MLDSA_65_PUBLICKEYBYTES],
                     uint8_t sk[MLDSA_65_SECRETKEYBYTES],
                     const uint8_t seed[MLDSA_SEEDBYTES])
{
    if (!pk || !sk || !seed) {
        return -1;
    }
    
    return mldsa_keypair_internal(pk, sk, seed,
                                  MLDSA_65_K, MLDSA_65_L, MLDSA_65_ETA);
}

/**
 * Generate ML-DSA-65 key pair using system RNG
 *
 * @param pk        Output public key (1952 bytes)
 * @param sk        Output secret key (4032 bytes)
 * @return          0 on success, negative on error
 */
int mldsa_65_keypair_random(uint8_t pk[MLDSA_65_PUBLICKEYBYTES],
                            uint8_t sk[MLDSA_65_SECRETKEYBYTES])
{
    uint8_t seed[MLDSA_SEEDBYTES];
    int ret;
    
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(seed, MLDSA_SEEDBYTES);
    if (ret != 0) {
        return ret;
    }
    
    ret = mldsa_65_keypair(pk, sk, seed);
    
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
 * ML-DSA-65 signature generation
 *
 * @param sig       Output signature (max 3309 bytes)
 * @param siglen    Output actual signature length
 * @param m         Message to sign
 * @param mlen      Message length
 * @param sk        Secret key (4032 bytes)
 * @return          0 on success, negative on error
 */
int mldsa_65_sign(uint8_t *sig, size_t *siglen,
                  const uint8_t *m, size_t mlen,
                  const uint8_t sk[MLDSA_65_SECRETKEYBYTES])
{
    if (!sig || !siglen || !m || !sk) {
        return -1;
    }
    
    return mldsa_sign_internal(sig, siglen, m, mlen, sk,
                               MLDSA_65_K, MLDSA_65_L, MLDSA_65_ETA,
                               MLDSA_65_TAU, MLDSA_65_BETA,
                               MLDSA_65_GAMMA1, MLDSA_65_GAMMA2, MLDSA_65_OMEGA);
}

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * ML-DSA-65 signature verification
 *
 * @param sig       Signature
 * @param siglen    Signature length
 * @param m         Message
 * @param mlen      Message length
 * @param pk        Public key (1952 bytes)
 * @return          0 on valid signature, negative on invalid
 */
int mldsa_65_verify(const uint8_t *sig, size_t siglen,
                    const uint8_t *m, size_t mlen,
                    const uint8_t pk[MLDSA_65_PUBLICKEYBYTES])
{
    if (!sig || !m || !pk) {
        return -1;
    }
    
    return mldsa_verify_internal(sig, siglen, m, mlen, pk,
                                 MLDSA_65_K, MLDSA_65_L, MLDSA_65_TAU,
                                 MLDSA_65_BETA, MLDSA_65_GAMMA1,
                                 MLDSA_65_GAMMA2, MLDSA_65_OMEGA);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get ML-DSA-65 public key size
 */
size_t mldsa_65_publickeybytes(void)
{
    return MLDSA_65_PUBLICKEYBYTES;
}

/**
 * Get ML-DSA-65 secret key size
 */
size_t mldsa_65_secretkeybytes(void)
{
    return MLDSA_65_SECRETKEYBYTES;
}

/**
 * Get ML-DSA-65 signature size
 */
size_t mldsa_65_signaturebytes(void)
{
    return MLDSA_65_SIGNATUREBYTES;
}
