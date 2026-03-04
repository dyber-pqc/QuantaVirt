/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Crypto API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for post-quantum cryptographic operations.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_CRYPTO_H
#define QUANTAVIRT_PQC_CRYPTO_H

/*
 * Use project types if already included, otherwise fall back to system headers.
 * This avoids conflicting type definitions between our freestanding types.h
 * and the system <stdint.h>.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided by quantavirt/types.h or boot/types.h */
#else
#include <stdint.h>
#include <stddef.h>
#endif

/* Algorithm identifiers */
#define PQC_ALG_ML_KEM_512      0x0001
#define PQC_ALG_ML_KEM_768      0x0002
#define PQC_ALG_ML_KEM_1024     0x0003
#define PQC_ALG_ML_DSA_44       0x0101
#define PQC_ALG_ML_DSA_65       0x0102
#define PQC_ALG_ML_DSA_87       0x0103
#define PQC_ALG_SLH_DSA_128S    0x0201
#define PQC_ALG_SLH_DSA_128F    0x0202
#define PQC_ALG_SLH_DSA_192S    0x0203
#define PQC_ALG_SLH_DSA_192F    0x0204
#define PQC_ALG_SLH_DSA_256S    0x0205
#define PQC_ALG_SLH_DSA_256F    0x0206
#define PQC_ALG_AES_256_GCM     0x0301
#define PQC_ALG_CHACHA20_POLY   0x0302

/* Key sizes (ML-KEM-768 defaults) */
#define PQC_KEM_PUBLIC_KEY_SIZE   1184
#define PQC_KEM_SECRET_KEY_SIZE   2400
#define PQC_KEM_CIPHERTEXT_SIZE   1088
#define PQC_KEM_SHARED_SECRET_SIZE  32

/* Signature sizes (ML-DSA-65 defaults) */
#define PQC_SIG_PUBLIC_KEY_SIZE   1952
#define PQC_SIG_SECRET_KEY_SIZE   4032
#define PQC_SIG_SIGNATURE_SIZE    3309

/* Hash sizes */
#define PQC_HASH_SHA3_256_SIZE    32
#define PQC_HASH_SHA3_512_SIZE    64
#define PQC_HASH_SHAKE128_SIZE    32
#define PQC_HASH_SHAKE256_SIZE    64

/* Error codes */
#define PQC_SUCCESS               0
#define PQC_ERR_INVALID_PARAM    -1
#define PQC_ERR_KEYGEN_FAIL      -2
#define PQC_ERR_ENCRYPT_FAIL     -3
#define PQC_ERR_DECRYPT_FAIL     -4
#define PQC_ERR_SIGN_FAIL        -5
#define PQC_ERR_VERIFY_FAIL      -6
#define PQC_ERR_NO_MEMORY        -7
#define PQC_ERR_NOT_INITIALIZED  -8
#define PQC_ERR_BUFFER_TOO_SMALL -9
#define PQC_ERR_INVALID_KEY      -10
#define PQC_ERR_HW_UNAVAILABLE   -11

/* Key types */
typedef struct pqc_keypair {
    uint8_t  *public_key;
    size_t    public_key_len;
    uint8_t  *secret_key;
    size_t    secret_key_len;
    uint32_t  algorithm;
} pqc_keypair_t;

/* Context for crypto operations */
typedef struct pqc_context {
    uint32_t  algorithm;
    int       use_hardware;   /* Use QUAC100 if available */
    void     *hw_context;     /* QUAC100 hardware context */
    void     *private_data;
} pqc_context_t;

/* Initialization */
int pqc_init(void);
void pqc_shutdown(void);
int pqc_is_initialized(void);

/* Context management */
pqc_context_t *pqc_context_create(uint32_t algorithm);
void pqc_context_destroy(pqc_context_t *ctx);

/* Key generation */
int pqc_keygen(pqc_context_t *ctx, pqc_keypair_t *keypair);
void pqc_keypair_free(pqc_keypair_t *keypair);

/* KEM operations */
int pqc_kem_encapsulate(pqc_context_t *ctx,
                        const uint8_t *public_key, size_t pk_len,
                        uint8_t *ciphertext, size_t *ct_len,
                        uint8_t *shared_secret, size_t *ss_len);

int pqc_kem_decapsulate(pqc_context_t *ctx,
                        const uint8_t *secret_key, size_t sk_len,
                        const uint8_t *ciphertext, size_t ct_len,
                        uint8_t *shared_secret, size_t *ss_len);

/* Signature operations */
int pqc_sign(pqc_context_t *ctx,
             const uint8_t *secret_key, size_t sk_len,
             const uint8_t *message, size_t msg_len,
             uint8_t *signature, size_t *sig_len);

int pqc_verify(pqc_context_t *ctx,
               const uint8_t *public_key, size_t pk_len,
               const uint8_t *message, size_t msg_len,
               const uint8_t *signature, size_t sig_len);

/* Hash operations */
int pqc_hash_sha3_256(const uint8_t *input, size_t len, uint8_t *output);
int pqc_hash_sha3_512(const uint8_t *input, size_t len, uint8_t *output);
int pqc_hash_shake128(const uint8_t *input, size_t len, uint8_t *output, size_t out_len);
int pqc_hash_shake256(const uint8_t *input, size_t len, uint8_t *output, size_t out_len);

/* Random number generation */
int pqc_random_bytes(uint8_t *buf, size_t len);

/* Algorithm info */
const char *pqc_algorithm_name(uint32_t algorithm);
int pqc_algorithm_key_sizes(uint32_t algorithm,
                            size_t *pk_size, size_t *sk_size);

/* AEAD cipher identifiers */
#define CIPHER_AES_256_GCM      1
#define CIPHER_CHACHA20_POLY    2

/* AEAD encrypt/decrypt */
int crypto_aead_encrypt(int cipher, const uint8_t *key,
                        const uint8_t *nonce,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *plaintext, size_t pt_len,
                        uint8_t *ciphertext, uint8_t *tag);
int crypto_aead_decrypt(int cipher, const uint8_t *key,
                        const uint8_t *nonce,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t ct_len,
                        const uint8_t *tag, uint8_t *plaintext);

/* ===========================================================================
 * Cryptographic Utility Functions
 * ===========================================================================
 */

/**
 * Securely zero memory (not optimized away by compiler).
 * @param ptr   Memory to zero
 * @param len   Number of bytes to zero
 */
void crypto_secure_zero(void *ptr, size_t len);

/**
 * Constant-time memory comparison (safe against timing attacks).
 * @param a     First buffer
 * @param b     Second buffer
 * @param len   Number of bytes to compare
 * @return      0 if equal, non-zero if different
 */
int crypto_secure_compare(const void *a, const void *b, size_t len);

/**
 * HKDF key derivation (using SHA3-256).
 * @param salt      Optional salt (can be NULL)
 * @param salt_len  Salt length
 * @param ikm       Input keying material
 * @param ikm_len   IKM length
 * @param info      Optional context info (can be NULL)
 * @param info_len  Info length
 * @param okm       Output keying material
 * @param okm_len   Desired output length
 * @return          0 on success, negative on error
 */
int crypto_hkdf(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len);

/**
 * Generate cryptographically secure random bytes.
 * @param buf   Output buffer
 * @param len   Number of bytes to generate
 * @return      0 on success, negative on error
 */
int crypto_random_bytes(uint8_t *buf, size_t len);

/**
 * Compute SHAKE-256 extendable output.
 * @param input     Input data
 * @param in_len    Input length
 * @param output    Output buffer
 * @param out_len   Desired output length
 * @return          0 on success, negative on error
 */
int crypto_shake256(const uint8_t *input, size_t in_len,
                    uint8_t *output, size_t out_len);

#endif /* QUANTAVIRT_PQC_CRYPTO_H */
