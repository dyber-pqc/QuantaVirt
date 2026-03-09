/* ===========================================================================
 * QuantaVirt Hypervisor - Crypto Public API Bridge
 * File: boot/common/crypto_api.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Maps the public crypto_* API (declared in pqc/include/pqc/crypto.h)
 * to the actual implementations in pqc/crypto/ (aes_gcm.c, kdf.c, sha3.c).
 *
 * These bridge functions are needed because the production code in
 * migration/transport/pqc_tunnel.c and migration/pqc_migration.c uses
 * the generic crypto_* API names, but the implementations exist under
 * different function names in the pqc/crypto/ library.
 * ===========================================================================
 */

#include <pqc/crypto.h>
#include <boot/types.h>

/* ===========================================================================
 * External declarations for actual implementations
 * ===========================================================================
 */

/* pqc/crypto/sha3.c */
extern void secure_zero(void *ptr, size_t len);

/* pqc/crypto/kdf.c */
extern int hkdf(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len);

/* pqc/crypto/aes_gcm.c */
extern int aes_gcm_encrypt_full(const uint8_t key[32],
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plaintext,
                                uint8_t *ciphertext, size_t len,
                                uint8_t tag[16]);

extern int aes_gcm_decrypt_full(const uint8_t key[32],
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ciphertext,
                                uint8_t *plaintext, size_t len,
                                const uint8_t tag[16]);

/* ===========================================================================
 * crypto_secure_zero
 * ===========================================================================
 */

void crypto_secure_zero(void *ptr, size_t len)
{
    secure_zero(ptr, len);
}

/* ===========================================================================
 * crypto_hkdf
 * ===========================================================================
 */

int crypto_hkdf(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len)
{
    return hkdf(salt, salt_len, ikm, ikm_len,
                info, info_len, okm, okm_len);
}

/* ===========================================================================
 * crypto_aead_encrypt
 *
 * Public API: (cipher, key, nonce, aad, aad_len, plaintext, pt_len,
 *              ciphertext, tag)
 * AES-GCM:    (key, iv, iv_len, aad, aad_len, plaintext, ciphertext,
 *              len, tag)
 * ===========================================================================
 */

int crypto_aead_encrypt(int cipher, const uint8_t *key,
                        const uint8_t *nonce,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *plaintext, size_t pt_len,
                        uint8_t *ciphertext, uint8_t *tag)
{
    (void)cipher;  /* Only AES-256-GCM supported in boot environment */

    return aes_gcm_encrypt_full(key, nonce, 12,  /* GCM uses 12-byte IV */
                                aad, aad_len,
                                plaintext, ciphertext, pt_len,
                                tag);
}

/* ===========================================================================
 * crypto_aead_decrypt
 *
 * Public API: (cipher, key, nonce, aad, aad_len, ciphertext, ct_len,
 *              tag, plaintext)
 * AES-GCM:    (key, iv, iv_len, aad, aad_len, ciphertext, plaintext,
 *              len, tag)
 * ===========================================================================
 */

int crypto_aead_decrypt(int cipher, const uint8_t *key,
                        const uint8_t *nonce,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t ct_len,
                        const uint8_t *tag, uint8_t *plaintext)
{
    (void)cipher;  /* Only AES-256-GCM supported in boot environment */

    return aes_gcm_decrypt_full(key, nonce, 12,
                                aad, aad_len,
                                ciphertext, plaintext, ct_len,
                                tag);
}

/* ===========================================================================
 * crypto_secure_compare
 * ===========================================================================
 */

int crypto_secure_compare(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= pa[i] ^ pb[i];
    }

    return (int)diff;
}
