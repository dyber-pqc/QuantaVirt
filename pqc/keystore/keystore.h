/*
 * QuantaVirt Hypervisor - PQC Key Storage Interface
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Secure key storage and management for post-quantum cryptographic keys.
 * Supports ML-KEM, ML-DSA, and SLH-DSA key types with optional QUAC100
 * hardware-backed storage.
 */

#ifndef QUANTAVIRT_PQC_KEYSTORE_H
#define QUANTAVIRT_PQC_KEYSTORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*============================================================================
 * Key Types and Algorithms
 *============================================================================*/

/**
 * Key algorithm types supported by the keystore
 */
typedef enum {
    KEY_ALG_NONE = 0,
    
    /* ML-KEM (Key Encapsulation) */
    KEY_ALG_MLKEM_512,
    KEY_ALG_MLKEM_768,
    KEY_ALG_MLKEM_1024,
    
    /* ML-DSA (Digital Signatures) */
    KEY_ALG_MLDSA_44,
    KEY_ALG_MLDSA_65,
    KEY_ALG_MLDSA_87,
    
    /* SLH-DSA (Stateless Hash-Based Signatures) */
    KEY_ALG_SLHDSA_128F,
    KEY_ALG_SLHDSA_128S,
    KEY_ALG_SLHDSA_192F,
    KEY_ALG_SLHDSA_192S,
    KEY_ALG_SLHDSA_256F,
    KEY_ALG_SLHDSA_256S,
    
    /* Symmetric keys */
    KEY_ALG_AES_128,
    KEY_ALG_AES_256,
    KEY_ALG_CHACHA20,
    
    /* Hybrid keys (PQC + classical) */
    KEY_ALG_HYBRID_MLKEM_X25519,
    KEY_ALG_HYBRID_MLDSA_ED25519,
    
    KEY_ALG_MAX
} key_algorithm_t;

/**
 * Key usage flags
 */
typedef enum {
    KEY_USAGE_ENCRYPT       = (1 << 0),  /* Can encrypt data */
    KEY_USAGE_DECRYPT       = (1 << 1),  /* Can decrypt data */
    KEY_USAGE_SIGN          = (1 << 2),  /* Can sign data */
    KEY_USAGE_VERIFY        = (1 << 3),  /* Can verify signatures */
    KEY_USAGE_WRAP          = (1 << 4),  /* Can wrap other keys */
    KEY_USAGE_UNWRAP        = (1 << 5),  /* Can unwrap other keys */
    KEY_USAGE_DERIVE        = (1 << 6),  /* Can derive other keys */
    KEY_USAGE_ENCAPSULATE   = (1 << 7),  /* Can encapsulate (KEM) */
    KEY_USAGE_DECAPSULATE   = (1 << 8),  /* Can decapsulate (KEM) */
    
    /* Convenience combinations */
    KEY_USAGE_ENCRYPT_DECRYPT = KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    KEY_USAGE_SIGN_VERIFY     = KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
    KEY_USAGE_WRAP_UNWRAP     = KEY_USAGE_WRAP | KEY_USAGE_UNWRAP,
    KEY_USAGE_KEM             = KEY_USAGE_ENCAPSULATE | KEY_USAGE_DECAPSULATE,
    KEY_USAGE_ALL             = 0xFFFFFFFF
} key_usage_t;

/**
 * Key state
 */
typedef enum {
    KEY_STATE_UNINITIALIZED = 0,
    KEY_STATE_ACTIVE,           /* Key is active and can be used */
    KEY_STATE_SUSPENDED,        /* Key temporarily disabled */
    KEY_STATE_COMPROMISED,      /* Key may be compromised, do not use */
    KEY_STATE_DESTROYED,        /* Key has been securely destroyed */
    KEY_STATE_ARCHIVED          /* Key archived, read-only */
} key_state_t;

/**
 * Key storage location
 */
typedef enum {
    KEY_STORAGE_SOFTWARE = 0,   /* Software-only storage (encrypted in RAM) */
    KEY_STORAGE_QUAC100,        /* QUAC100 hardware-protected storage */
    KEY_STORAGE_TPM,            /* TPM-based storage */
    KEY_STORAGE_EXTERNAL        /* External HSM or key server */
} key_storage_t;

/*============================================================================
 * Key Handle and Metadata
 *============================================================================*/

/* Opaque key handle */
typedef uint64_t key_handle_t;

#define KEY_HANDLE_INVALID  ((key_handle_t)0)

/* Maximum sizes */
#define KEY_ID_MAX_LEN      64
#define KEY_LABEL_MAX_LEN   256
#define KEY_MAX_SIZE        8192    /* Largest PQC key (SLH-DSA-256s) */

/**
 * Key metadata structure
 */
typedef struct {
    /* Identity */
    char                id[KEY_ID_MAX_LEN];     /* Unique key identifier */
    char                label[KEY_LABEL_MAX_LEN]; /* Human-readable label */
    
    /* Algorithm and usage */
    key_algorithm_t     algorithm;
    uint32_t            usage_flags;            /* key_usage_t flags */
    
    /* State and storage */
    key_state_t         state;
    key_storage_t       storage;
    
    /* Timestamps (Unix epoch) */
    uint64_t            created_at;
    uint64_t            activated_at;
    uint64_t            expires_at;             /* 0 = never expires */
    uint64_t            last_used_at;
    
    /* Rotation tracking */
    uint32_t            generation;             /* Key generation/version */
    char                parent_id[KEY_ID_MAX_LEN]; /* Parent key for derived keys */
    
    /* Size information */
    size_t              public_key_size;
    size_t              private_key_size;
    
    /* Security properties */
    bool                extractable;            /* Can be exported */
    bool                exportable_wrapped;     /* Can be exported wrapped */
    uint32_t            security_level;         /* NIST security level (1-5) */
    
    /* Association */
    uint64_t            vm_id;                  /* Associated VM (0 = global) */
    uint64_t            owner_id;               /* Owner entity ID */
} key_metadata_t;

/*============================================================================
 * Keystore Configuration
 *============================================================================*/

/**
 * Keystore configuration options
 */
typedef struct {
    /* Storage backend */
    key_storage_t       default_storage;
    bool                allow_software_keys;
    bool                require_hardware_rng;
    
    /* Encryption for software keys */
    key_algorithm_t     master_key_algorithm;
    uint8_t             master_key[64];         /* KEK for software storage */
    size_t              master_key_len;
    
    /* QUAC100 configuration (if available) */
    bool                quac100_enabled;
    uint32_t            quac100_key_slots;
    
    /* Limits */
    uint32_t            max_keys;
    uint32_t            max_keys_per_vm;
    
    /* Policy */
    uint64_t            default_key_lifetime;   /* Seconds, 0 = infinite */
    bool                auto_rotate_enabled;
    uint64_t            rotation_interval;      /* Seconds */
    
    /* Audit */
    bool                audit_enabled;
    void               (*audit_callback)(const char *event, const key_metadata_t *meta);
} keystore_config_t;

/*============================================================================
 * Keystore Context
 *============================================================================*/

/* Opaque keystore context */
struct keystore_ctx;
typedef struct keystore_ctx keystore_ctx_t;

/*============================================================================
 * Keystore Lifecycle Functions
 *============================================================================*/

/**
 * Initialize the keystore subsystem
 * 
 * @param config    Keystore configuration
 * @return          Keystore context or NULL on failure
 */
keystore_ctx_t *keystore_init(const keystore_config_t *config);

/**
 * Shutdown the keystore and securely destroy all keys
 * 
 * @param ctx       Keystore context
 */
void keystore_shutdown(keystore_ctx_t *ctx);

/**
 * Get default configuration
 * 
 * @param config    Configuration structure to fill
 */
void keystore_default_config(keystore_config_t *config);

/*============================================================================
 * Key Generation Functions
 *============================================================================*/

/**
 * Generate a new key pair
 * 
 * @param ctx       Keystore context
 * @param algorithm Key algorithm
 * @param id        Key identifier (or NULL for auto-generated)
 * @param label     Human-readable label (or NULL)
 * @param usage     Usage flags
 * @param storage   Storage location
 * @param handle    Output key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_generate(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    const char *id,
    const char *label,
    uint32_t usage,
    key_storage_t storage,
    key_handle_t *handle
);

/**
 * Generate a symmetric key
 * 
 * @param ctx       Keystore context
 * @param algorithm Symmetric algorithm (AES, ChaCha20)
 * @param id        Key identifier
 * @param label     Human-readable label
 * @param handle    Output key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_generate_symmetric(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    const char *id,
    const char *label,
    key_handle_t *handle
);

/**
 * Import a public key (for verification or encapsulation)
 * 
 * @param ctx       Keystore context
 * @param algorithm Key algorithm
 * @param public_key Public key data
 * @param pk_len    Public key length
 * @param id        Key identifier
 * @param label     Human-readable label
 * @param handle    Output key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_import_public(
    keystore_ctx_t *ctx,
    key_algorithm_t algorithm,
    const uint8_t *public_key,
    size_t pk_len,
    const char *id,
    const char *label,
    key_handle_t *handle
);

/*============================================================================
 * Key Lookup Functions
 *============================================================================*/

/**
 * Find a key by its identifier
 * 
 * @param ctx       Keystore context
 * @param id        Key identifier
 * @param handle    Output key handle
 * @return          0 on success, -ENOENT if not found
 */
int keystore_find_by_id(
    keystore_ctx_t *ctx,
    const char *id,
    key_handle_t *handle
);

/**
 * Find keys by VM association
 * 
 * @param ctx       Keystore context
 * @param vm_id     VM identifier
 * @param handles   Output array of key handles
 * @param max_keys  Maximum number of handles to return
 * @param count     Output actual number of keys found
 * @return          0 on success, negative error code on failure
 */
int keystore_find_by_vm(
    keystore_ctx_t *ctx,
    uint64_t vm_id,
    key_handle_t *handles,
    size_t max_keys,
    size_t *count
);

/**
 * Get key metadata
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @param metadata  Output metadata structure
 * @return          0 on success, negative error code on failure
 */
int keystore_get_metadata(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    key_metadata_t *metadata
);

/**
 * Export public key data
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @param public_key Output buffer for public key
 * @param pk_len    Buffer size (in), actual size (out)
 * @return          0 on success, negative error code on failure
 */
int keystore_export_public(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint8_t *public_key,
    size_t *pk_len
);

/*============================================================================
 * Cryptographic Operations
 *============================================================================*/

/**
 * Use key for ML-KEM encapsulation
 * 
 * @param ctx           Keystore context
 * @param handle        Key handle (must be ML-KEM public key)
 * @param ciphertext    Output ciphertext
 * @param ct_len        Ciphertext buffer size (in), actual size (out)
 * @param shared_secret Output shared secret
 * @param ss_len        Shared secret buffer size (in), actual size (out)
 * @return              0 on success, negative error code on failure
 */
int keystore_encapsulate(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint8_t *ciphertext,
    size_t *ct_len,
    uint8_t *shared_secret,
    size_t *ss_len
);

/**
 * Use key for ML-KEM decapsulation
 * 
 * @param ctx           Keystore context
 * @param handle        Key handle (must be ML-KEM private key)
 * @param ciphertext    Input ciphertext
 * @param ct_len        Ciphertext length
 * @param shared_secret Output shared secret
 * @param ss_len        Shared secret buffer size (in), actual size (out)
 * @return              0 on success, negative error code on failure
 */
int keystore_decapsulate(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *ciphertext,
    size_t ct_len,
    uint8_t *shared_secret,
    size_t *ss_len
);

/**
 * Use key for ML-DSA/SLH-DSA signing
 * 
 * @param ctx           Keystore context
 * @param handle        Key handle (must be signing private key)
 * @param message       Message to sign
 * @param msg_len       Message length
 * @param signature     Output signature
 * @param sig_len       Signature buffer size (in), actual size (out)
 * @return              0 on success, negative error code on failure
 */
int keystore_sign(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *message,
    size_t msg_len,
    uint8_t *signature,
    size_t *sig_len
);

/**
 * Use key for ML-DSA/SLH-DSA verification
 * 
 * @param ctx           Keystore context
 * @param handle        Key handle (must be signing public key)
 * @param message       Message that was signed
 * @param msg_len       Message length
 * @param signature     Signature to verify
 * @param sig_len       Signature length
 * @return              0 if valid, -EINVAL if invalid, other negative on error
 */
int keystore_verify(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *message,
    size_t msg_len,
    const uint8_t *signature,
    size_t sig_len
);

/**
 * Use symmetric key for encryption
 * 
 * @param ctx           Keystore context
 * @param handle        Key handle (must be symmetric encryption key)
 * @param plaintext     Input plaintext
 * @param pt_len        Plaintext length
 * @param aad           Additional authenticated data (or NULL)
 * @param aad_len       AAD length
 * @param nonce         Nonce/IV (must be unique per encryption)
 * @param nonce_len     Nonce length
 * @param ciphertext    Output ciphertext (includes auth tag)
 * @param ct_len        Ciphertext buffer size (in), actual size (out)
 * @return              0 on success, negative error code on failure
 */
int keystore_encrypt(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *plaintext,
    size_t pt_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *nonce,
    size_t nonce_len,
    uint8_t *ciphertext,
    size_t *ct_len
);

/**
 * Use symmetric key for decryption
 * 
 * @param ctx           Keystore context
 * @param handle        Key handle (must be symmetric decryption key)
 * @param ciphertext    Input ciphertext (includes auth tag)
 * @param ct_len        Ciphertext length
 * @param aad           Additional authenticated data (or NULL)
 * @param aad_len       AAD length
 * @param nonce         Nonce/IV used during encryption
 * @param nonce_len     Nonce length
 * @param plaintext     Output plaintext
 * @param pt_len        Plaintext buffer size (in), actual size (out)
 * @return              0 on success, -EAUTH if auth failed, other negative on error
 */
int keystore_decrypt(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    const uint8_t *ciphertext,
    size_t ct_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *nonce,
    size_t nonce_len,
    uint8_t *plaintext,
    size_t *pt_len
);

/*============================================================================
 * Key Lifecycle Management
 *============================================================================*/

/**
 * Activate a key (change state to ACTIVE)
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_activate(keystore_ctx_t *ctx, key_handle_t handle);

/**
 * Suspend a key (temporarily disable)
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_suspend(keystore_ctx_t *ctx, key_handle_t handle);

/**
 * Mark a key as compromised
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_compromise(keystore_ctx_t *ctx, key_handle_t handle);

/**
 * Securely destroy a key
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @return          0 on success, negative error code on failure
 */
int keystore_destroy(keystore_ctx_t *ctx, key_handle_t handle);

/**
 * Set key expiration time
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @param expires   Expiration timestamp (Unix epoch), 0 = never
 * @return          0 on success, negative error code on failure
 */
int keystore_set_expiration(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint64_t expires
);

/**
 * Associate key with a VM
 * 
 * @param ctx       Keystore context
 * @param handle    Key handle
 * @param vm_id     VM identifier
 * @return          0 on success, negative error code on failure
 */
int keystore_associate_vm(
    keystore_ctx_t *ctx,
    key_handle_t handle,
    uint64_t vm_id
);

/*============================================================================
 * Key Export/Import (Wrapped)
 *============================================================================*/

/**
 * Export a key wrapped with another key
 * 
 * @param ctx           Keystore context
 * @param key_handle    Key to export
 * @param wrap_handle   Wrapping key handle
 * @param wrapped       Output wrapped key data
 * @param wrapped_len   Buffer size (in), actual size (out)
 * @return              0 on success, negative error code on failure
 */
int keystore_export_wrapped(
    keystore_ctx_t *ctx,
    key_handle_t key_handle,
    key_handle_t wrap_handle,
    uint8_t *wrapped,
    size_t *wrapped_len
);

/**
 * Import a wrapped key
 * 
 * @param ctx           Keystore context
 * @param wrapped       Wrapped key data
 * @param wrapped_len   Wrapped key length
 * @param unwrap_handle Unwrapping key handle
 * @param id            Key identifier for imported key
 * @param label         Human-readable label
 * @param handle        Output key handle
 * @return              0 on success, negative error code on failure
 */
int keystore_import_wrapped(
    keystore_ctx_t *ctx,
    const uint8_t *wrapped,
    size_t wrapped_len,
    key_handle_t unwrap_handle,
    const char *id,
    const char *label,
    key_handle_t *handle
);

/*============================================================================
 * Statistics and Debugging
 *============================================================================*/

/**
 * Keystore statistics
 */
typedef struct {
    uint64_t    total_keys;
    uint64_t    active_keys;
    uint64_t    suspended_keys;
    uint64_t    destroyed_keys;
    
    uint64_t    software_keys;
    uint64_t    hardware_keys;
    
    uint64_t    kem_operations;
    uint64_t    sign_operations;
    uint64_t    verify_operations;
    uint64_t    encrypt_operations;
    uint64_t    decrypt_operations;
    
    uint64_t    keys_by_algorithm[KEY_ALG_MAX];
} keystore_stats_t;

/**
 * Get keystore statistics
 * 
 * @param ctx       Keystore context
 * @param stats     Output statistics structure
 * @return          0 on success, negative error code on failure
 */
int keystore_get_stats(keystore_ctx_t *ctx, keystore_stats_t *stats);

/**
 * Dump keystore state for debugging
 * 
 * @param ctx       Keystore context
 */
void keystore_dump(keystore_ctx_t *ctx);

/*============================================================================
 * Error Codes
 *============================================================================*/

#define KEYSTORE_SUCCESS        0
#define KEYSTORE_ERR_NOMEM     -1
#define KEYSTORE_ERR_INVAL     -2
#define KEYSTORE_ERR_NOENT     -3
#define KEYSTORE_ERR_EXIST     -4
#define KEYSTORE_ERR_PERM      -5
#define KEYSTORE_ERR_STATE     -6
#define KEYSTORE_ERR_EXPIRED   -7
#define KEYSTORE_ERR_FULL      -8
#define KEYSTORE_ERR_CRYPTO    -9
#define KEYSTORE_ERR_AUTH      -10
#define KEYSTORE_ERR_HARDWARE  -11
#define KEYSTORE_ERR_WRAPPED   -12
#define KEYSTORE_ERR_USAGE     -13

/**
 * Get error string for keystore error code
 * 
 * @param error     Error code
 * @return          Human-readable error string
 */
const char *keystore_strerror(int error);

#endif /* QUANTAVIRT_PQC_KEYSTORE_H */
