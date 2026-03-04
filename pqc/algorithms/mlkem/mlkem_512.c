/* ===========================================================================
 * QuantaVirt Hypervisor - ML-KEM-512 Implementation
 * File: pqc/algorithms/mlkem/mlkem_512.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-KEM-512 (NIST Security Level 1, ~128-bit classical security)
 *
 * Parameters:
 * - k = 2 (dimension of module)
 * - eta1 = 3 (CBD parameter for secret/error in keygen)
 * - eta2 = 2 (CBD parameter for encryption errors)
 * - du = 10 (compression bits for ciphertext u)
 * - dv = 4 (compression bits for ciphertext v)
 *
 * Sizes:
 * - Public key:  800 bytes
 * - Secret key:  1632 bytes
 * - Ciphertext:  768 bytes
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
 * ML-KEM-512 Constants
 * ===========================================================================
 */

#define MLKEM_512_K         2
#define MLKEM_512_ETA1      3
#define MLKEM_512_ETA2      2
#define MLKEM_512_DU        10
#define MLKEM_512_DV        4

/* Key and ciphertext sizes */
#define MLKEM_512_PUBLICKEYBYTES    800
#define MLKEM_512_SECRETKEYBYTES    1632
#define MLKEM_512_CIPHERTEXTBYTES   768

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate ML-KEM-512 key pair
 *
 * @param pk        Output public key (800 bytes)
 * @param sk        Output secret key (1632 bytes)
 * @param entropy   64 bytes of entropy (32 for keygen, 32 for z)
 * @return          0 on success, negative on error
 */
int mlkem_512_keypair(uint8_t pk[MLKEM_512_PUBLICKEYBYTES],
                      uint8_t sk[MLKEM_512_SECRETKEYBYTES],
                      const uint8_t entropy[64])
{
    if (!pk || !sk || !entropy) {
        return -1;
    }
    
    return mlkem_keypair_internal(pk, sk,
                                  MLKEM_512_K, MLKEM_512_ETA1,
                                  MLKEM_512_DU, MLKEM_512_DV,
                                  entropy);
}

/**
 * Generate ML-KEM-512 key pair (uses system RNG)
 *
 * @param pk        Output public key (800 bytes)
 * @param sk        Output secret key (1632 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_512_keypair_random(uint8_t pk[MLKEM_512_PUBLICKEYBYTES],
                             uint8_t sk[MLKEM_512_SECRETKEYBYTES])
{
    uint8_t entropy[64];
    int ret;
    
    /* Get entropy from system RNG */
    /* TODO: Use QRNG or system entropy source */
    /* For now, this is a placeholder - in production, use proper RNG */
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(entropy, 64);
    if (ret != 0) {
        return ret;
    }
    
    ret = mlkem_512_keypair(pk, sk, entropy);
    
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
 * ML-KEM-512 encapsulation
 *
 * @param ct        Output ciphertext (768 bytes)
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Public key (800 bytes)
 * @param entropy   32 bytes of entropy
 * @return          0 on success, negative on error
 */
int mlkem_512_encaps(uint8_t ct[MLKEM_512_CIPHERTEXTBYTES],
                     uint8_t ss[MLKEM_SYMBYTES],
                     const uint8_t pk[MLKEM_512_PUBLICKEYBYTES],
                     const uint8_t entropy[32])
{
    if (!ct || !ss || !pk || !entropy) {
        return -1;
    }
    
    return mlkem_encaps_internal(ct, ss, pk,
                                 MLKEM_512_K, MLKEM_512_ETA1, MLKEM_512_ETA2,
                                 MLKEM_512_DU, MLKEM_512_DV,
                                 entropy);
}

/**
 * ML-KEM-512 encapsulation (uses system RNG)
 *
 * @param ct        Output ciphertext (768 bytes)
 * @param ss        Output shared secret (32 bytes)
 * @param pk        Public key (800 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_512_encaps_random(uint8_t ct[MLKEM_512_CIPHERTEXTBYTES],
                            uint8_t ss[MLKEM_SYMBYTES],
                            const uint8_t pk[MLKEM_512_PUBLICKEYBYTES])
{
    uint8_t entropy[32];
    int ret;
    
    extern int qrng_get_bytes(uint8_t *buf, size_t len);
    ret = qrng_get_bytes(entropy, 32);
    if (ret != 0) {
        return ret;
    }
    
    ret = mlkem_512_encaps(ct, ss, pk, entropy);
    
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
 * ML-KEM-512 decapsulation
 *
 * @param ss        Output shared secret (32 bytes)
 * @param ct        Ciphertext (768 bytes)
 * @param sk        Secret key (1632 bytes)
 * @return          0 on success, negative on error
 */
int mlkem_512_decaps(uint8_t ss[MLKEM_SYMBYTES],
                     const uint8_t ct[MLKEM_512_CIPHERTEXTBYTES],
                     const uint8_t sk[MLKEM_512_SECRETKEYBYTES])
{
    if (!ss || !ct || !sk) {
        return -1;
    }
    
    return mlkem_decaps_internal(ss, ct, sk,
                                 MLKEM_512_K, MLKEM_512_ETA1, MLKEM_512_ETA2,
                                 MLKEM_512_DU, MLKEM_512_DV);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get ML-KEM-512 public key size
 */
size_t mlkem_512_publickeybytes(void)
{
    return MLKEM_512_PUBLICKEYBYTES;
}

/**
 * Get ML-KEM-512 secret key size
 */
size_t mlkem_512_secretkeybytes(void)
{
    return MLKEM_512_SECRETKEYBYTES;
}

/**
 * Get ML-KEM-512 ciphertext size
 */
size_t mlkem_512_ciphertextbytes(void)
{
    return MLKEM_512_CIPHERTEXTBYTES;
}

/**
 * Get ML-KEM-512 shared secret size
 */
size_t mlkem_512_sharedsecretbytes(void)
{
    return MLKEM_SYMBYTES;
}
