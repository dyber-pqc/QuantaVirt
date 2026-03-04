/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM-768 Implementation
 * File: pqc/algorithms/mlkem/mlkem_768.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-KEM-768 (NIST Security Level 3, ~192-bit classical security)
 *
 * This is the RECOMMENDED variant for most applications, providing
 * an excellent balance of security and performance.
 *
 * Parameters:
 * - k = 3 (dimension of module)
 * - eta1 = 2 (CBD parameter for secret/error in keygen)
 * - eta2 = 2 (CBD parameter for encryption errors)
 * - du = 10 (compression bits for ciphertext u)
 * - dv = 4 (compression bits for ciphertext v)
 *
 * Sizes:
 * - Public key:  1184 bytes
 * - Secret key:  2400 bytes
 * - Ciphertext:  1088 bytes
 * - Shared secret: 32 bytes
 *
 * Reference: FIPS 203 Table 1
 * ===========================================================================
 */

#include "mlkem.h"
#include "../../include/pqc/mlkem.h"
#include "../../crypto/sha3.h"
#include <boot/string.h>

/* ===========================================================================
 * ML-KEM-768 Constants
 * ===========================================================================
 */

#define MLKEM_768_K         3
#define MLKEM_768_ETA1      2
#define MLKEM_768_ETA2      2
#define MLKEM_768_DU        10
#define MLKEM_768_DV        4

/* Key and ciphertext sizes */
#define MLKEM_768_PUBLICKEYBYTES    1184
#define MLKEM_768_SECRETKEYBYTES    2400
#define MLKEM_768_CIPHERTEXTBYTES   1088

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate ML-KEM-768 key pair
 *
 * @param pk        Output public key (1184 bytes)
 * @param sk        Output secret key (2400 bytes)
 * @param entropy   64 bytes of entropy (32 for keygen, 32 for z)
 * @return          0 on success, negative on error
 */
int mlkem_768_keypair(uint8_t pk[MLKEM_768_PUBLICKEYBYTES],
                      uint8_t sk[MLKEM_768_SECRETKEYBYTES],
                      const uint8_t entropy[64])
{
    if (!pk || !sk || !entropy) {
        return -1;
    }
    
    return mlkem_keypair_internal(pk, sk,
                                  MLKEM_768_K, MLKEM_768_ETA1,
                                  MLKEM_768_DU, MLKEM_768_DV,
                                  entropy);
}

/**
 * Generate ML-KEM-768 key pair (uses system RNG)
 *
 * @param pk        Output public key (1184 bytes)
 * @param sk        Output secret key (2400 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_768_keypair_random(uint8_t pk[MLKEM_768_PUBLICKEYBYTES],
                             uint8_t sk[MLKEM_768_SECRETKEYBYTES])
{
    uint8_t entropy[64];
    int ret;
    
    /* Get entropy from system RNG */
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(entropy, 64);
    if (ret != 0) {
        return ret;
    }
    
    ret = mlkem_768_keypair(pk, sk, entropy);
    
    /* Secure cleanup */
    volatile uint8_t *p = entropy;
    for (int i = 0; i < 64; i++) {
        p[i] = 0;
    }
    
    return ret;
}

/* ===========================================================================
 * Encapsulation
 * ===========================================================================
 */

/**
 * ML-KEM-768 encapsulation
 *
 * @param ct        Output ciphertext (1088 bytes)
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Public key (1184 bytes)
 * @param entropy   32 bytes of entropy
 * @return          0 on success, negative on error
 */
int mlkem_768_encaps(uint8_t ct[MLKEM_768_CIPHERTEXTBYTES],
                     uint8_t ss[MLKEM_SYMBYTES],
                     const uint8_t pk[MLKEM_768_PUBLICKEYBYTES],
                     const uint8_t entropy[32])
{
    if (!ct || !ss || !pk || !entropy) {
        return -1;
    }
    
    return mlkem_encaps_internal(ct, ss, pk,
                                 MLKEM_768_K, MLKEM_768_ETA1, MLKEM_768_ETA2,
                                 MLKEM_768_DU, MLKEM_768_DV,
                                 entropy);
}

/**
 * ML-KEM-768 encapsulation (uses system RNG)
 *
 * @param ct        Output ciphertext (1088 bytes)
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Public key (1184 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_768_encaps_random(uint8_t ct[MLKEM_768_CIPHERTEXTBYTES],
                            uint8_t ss[MLKEM_SYMBYTES],
                            const uint8_t pk[MLKEM_768_PUBLICKEYBYTES])
{
    uint8_t entropy[32];
    int ret;
    
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(entropy, 32);
    if (ret != 0) {
        return ret;
    }
    
    ret = mlkem_768_encaps(ct, ss, pk, entropy);
    
    volatile uint8_t *p = entropy;
    for (int i = 0; i < 32; i++) {
        p[i] = 0;
    }
    
    return ret;
}

/* ===========================================================================
 * Decapsulation
 * ===========================================================================
 */

/**
 * ML-KEM-768 decapsulation
 *
 * @param ss        Output shared secret (32 bytes)
 * @param ct        Ciphertext (1088 bytes)
 * @param sk        Secret key (2400 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_768_decaps(uint8_t ss[MLKEM_SYMBYTES],
                     const uint8_t ct[MLKEM_768_CIPHERTEXTBYTES],
                     const uint8_t sk[MLKEM_768_SECRETKEYBYTES])
{
    if (!ss || !ct || !sk) {
        return -1;
    }
    
    return mlkem_decaps_internal(ss, ct, sk,
                                 MLKEM_768_K, MLKEM_768_ETA1, MLKEM_768_ETA2,
                                 MLKEM_768_DU, MLKEM_768_DV);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get ML-KEM-768 public key size
 */
size_t mlkem_768_publickeybytes(void)
{
    return MLKEM_768_PUBLICKEYBYTES;
}

/**
 * Get ML-KEM-768 secret key size
 */
size_t mlkem_768_secretkeybytes(void)
{
    return MLKEM_768_SECRETKEYBYTES;
}

/**
 * Get ML-KEM-768 ciphertext size
 */
size_t mlkem_768_ciphertextbytes(void)
{
    return MLKEM_768_CIPHERTEXTBYTES;
}

/**
 * Get ML-KEM-768 shared secret size
 */
size_t mlkem_768_sharedsecretbytes(void)
{
    return MLKEM_SYMBYTES;
}
