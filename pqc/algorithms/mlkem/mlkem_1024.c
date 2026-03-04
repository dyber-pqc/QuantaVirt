/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM-1024 Implementation
 * File: pqc/algorithms/mlkem/mlkem_1024.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-KEM-1024 (NIST Security Level 5, ~256-bit classical security)
 *
 * This is the highest security variant, recommended for long-term
 * protection of highly sensitive data and government/military applications.
 *
 * Parameters:
 * - k = 4 (dimension of module)
 * - eta1 = 2 (CBD parameter for secret/error in keygen)
 * - eta2 = 2 (CBD parameter for encryption errors)
 * - du = 11 (compression bits for ciphertext u)
 * - dv = 5 (compression bits for ciphertext v)
 *
 * Sizes:
 * - Public key:  1568 bytes
 * - Secret key:  3168 bytes
 * - Ciphertext:  1568 bytes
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
 * ML-KEM-1024 Constants
 * ===========================================================================
 */

#define MLKEM_1024_K        4
#define MLKEM_1024_ETA1     2
#define MLKEM_1024_ETA2     2
#define MLKEM_1024_DU       11
#define MLKEM_1024_DV       5

/* Key and ciphertext sizes */
#define MLKEM_1024_PUBLICKEYBYTES   1568
#define MLKEM_1024_SECRETKEYBYTES   3168
#define MLKEM_1024_CIPHERTEXTBYTES  1568

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate ML-KEM-1024 key pair
 *
 * @param pk        Output public key (1568 bytes)
 * @param sk        Output secret key (3168 bytes)
 * @param entropy   64 bytes of entropy (32 for keygen, 32 for z)
 * @return          0 on success, negative on error
 */
int mlkem_1024_keypair(uint8_t pk[MLKEM_1024_PUBLICKEYBYTES],
                       uint8_t sk[MLKEM_1024_SECRETKEYBYTES],
                       const uint8_t entropy[64])
{
    if (!pk || !sk || !entropy) {
        return -1;
    }
    
    return mlkem_keypair_internal(pk, sk,
                                  MLKEM_1024_K, MLKEM_1024_ETA1,
                                  MLKEM_1024_DU, MLKEM_1024_DV,
                                  entropy);
}

/**
 * Generate ML-KEM-1024 key pair (uses system RNG)
 *
 * @param pk        Output public key (1568 bytes)
 * @param sk        Output secret key (3168 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_1024_keypair_random(uint8_t pk[MLKEM_1024_PUBLICKEYBYTES],
                              uint8_t sk[MLKEM_1024_SECRETKEYBYTES])
{
    uint8_t entropy[64];
    int ret;
    
    /* Get entropy from system RNG */
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(entropy, 64);
    if (ret != 0) {
        return ret;
    }
    
    ret = mlkem_1024_keypair(pk, sk, entropy);
    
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
 * ML-KEM-1024 encapsulation
 *
 * @param ct        Output ciphertext (1568 bytes)
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Public key (1568 bytes)
 * @param entropy   32 bytes of entropy
 * @return          0 on success, negative on error
 */
int mlkem_1024_encaps(uint8_t ct[MLKEM_1024_CIPHERTEXTBYTES],
                      uint8_t ss[MLKEM_SYMBYTES],
                      const uint8_t pk[MLKEM_1024_PUBLICKEYBYTES],
                      const uint8_t entropy[32])
{
    if (!ct || !ss || !pk || !entropy) {
        return -1;
    }
    
    return mlkem_encaps_internal(ct, ss, pk,
                                 MLKEM_1024_K, MLKEM_1024_ETA1, MLKEM_1024_ETA2,
                                 MLKEM_1024_DU, MLKEM_1024_DV,
                                 entropy);
}

/**
 * ML-KEM-1024 encapsulation (uses system RNG)
 *
 * @param ct        Output ciphertext (1568 bytes)
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Public key (1568 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_1024_encaps_random(uint8_t ct[MLKEM_1024_CIPHERTEXTBYTES],
                             uint8_t ss[MLKEM_SYMBYTES],
                             const uint8_t pk[MLKEM_1024_PUBLICKEYBYTES])
{
    uint8_t entropy[32];
    int ret;
    
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(entropy, 32);
    if (ret != 0) {
        return ret;
    }
    
    ret = mlkem_1024_encaps(ct, ss, pk, entropy);
    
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
 * ML-KEM-1024 decapsulation
 *
 * @param ss        Output shared secret (32 bytes)
 * @param ct        Ciphertext (1568 bytes)
 * @param sk        Secret key (3168 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_1024_decaps(uint8_t ss[MLKEM_SYMBYTES],
                      const uint8_t ct[MLKEM_1024_CIPHERTEXTBYTES],
                      const uint8_t sk[MLKEM_1024_SECRETKEYBYTES])
{
    if (!ss || !ct || !sk) {
        return -1;
    }
    
    return mlkem_decaps_internal(ss, ct, sk,
                                 MLKEM_1024_K, MLKEM_1024_ETA1, MLKEM_1024_ETA2,
                                 MLKEM_1024_DU, MLKEM_1024_DV);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get ML-KEM-1024 public key size
 */
size_t mlkem_1024_publickeybytes(void)
{
    return MLKEM_1024_PUBLICKEYBYTES;
}

/**
 * Get ML-KEM-1024 secret key size
 */
size_t mlkem_1024_secretkeybytes(void)
{
    return MLKEM_1024_SECRETKEYBYTES;
}

/**
 * Get ML-KEM-1024 ciphertext size
 */
size_t mlkem_1024_ciphertextbytes(void)
{
    return MLKEM_1024_CIPHERTEXTBYTES;
}

/**
 * Get ML-KEM-1024 shared secret size
 */
size_t mlkem_1024_sharedsecretbytes(void)
{
    return MLKEM_SYMBYTES;
}
