/* ===========================================================================
 * QuantaVirt Hypervisor - Secure Key Storage Interface
 * File: pqc/include/pqc/keystore.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Secure key storage and management for the hypervisor.
 *
 * The keystore provides:
 * - Secure storage of cryptographic keys
 * - Key derivation for VMs, storage, network
 * - Key rotation and lifecycle management
 * - Integration with QUAC100 hardware keystore
 * - Key wrapping and export/import
 *
 * Key Hierarchy:
 *   Master Key (QUAC100 hardware or derived from platform)
 *   └── Platform Key (KEK - Key Encryption Key)
 *       ├── VM Master Keys (per VM)
 *       │   ├── VM Memory Key
 *       │   ├── VM Storage Key
 *       │   └── VM Network Key
 *       ├── Migration Keys (ephemeral)
 *       └── Attestation Keys
 *
 * Reference: NIST SP 800-57 - Key Management
 * Reference: NIST SP 800-108 - Key Derivation Using Pseudorandom Functions
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_KEYSTORE_H
#define QUANTAVIRT_PQC_KEYSTORE_H

/*
 * Use project types if already included, otherwise pull in boot/types.h.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif
#include "crypto.h"
#include "mlkem.h"
#include "mldsa.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Key sizes */
#define KEYSTORE_KEY_SIZE           32      /* AES-256 key size */
#define KEYSTORE_KEY_ID_SIZE        32      /* Key identifier (SHA3-256) */
#define KEYSTORE_SALT_SIZE          32      /* Salt for key derivation */
#define KEYSTORE_NONCE_SIZE         12      /* Nonce for key wrapping */
#define KEYSTORE_TAG_SIZE           16      /* Auth tag for wrapped keys */

/* Key store limits */
#define KEYSTORE_MAX_KEYS           1024    /* Maximum keys in store */
#define KEYSTORE_MAX_VM_KEYS        256     /* Max keys per VM */
#define KEYSTORE_MAX_LABEL_LEN      64      /* Max key label length */

/* Key derivation contexts */
#define KEYSTORE_DERIVE_VM_MEMORY   "quantavirt-vm-memory-v1"
#define KEYSTORE_DERIVE_VM_STORAGE  "quantavirt-vm-storage-v1"
#define KEYSTORE_DERIVE_VM_NETWORK  "quantavirt-vm-network-v1"
#define KEYSTORE_DERIVE_MIGRATION   "quantavirt-migration-v1"
#define KEYSTORE_DERIVE_ATTESTATION "quantavirt-attestation-v1"

/* ===========================================================================
 * Error Codes
 * ===========================================================================
 */

#define KEYSTORE_SUCCESS            0
#define KEYSTORE_ERROR              -1
#define KEYSTORE_ERROR_NOT_INIT     -2
#define KEYSTORE_ERROR_NOT_FOUND    -3
#define KEYSTORE_ERROR_EXISTS       -4
#define KEYSTORE_ERROR_FULL         -5
#define KEYSTORE_ERROR_LOCKED       -6
#define KEYSTORE_ERROR_PERMISSION   -7
#define KEYSTORE_ERROR_INVALID_KEY  -8
#define KEYSTORE_ERROR_WRAP_FAIL    -9
#define KEYSTORE_ERROR_UNWRAP_FAIL  -10
#define KEYSTORE_ERROR_DERIVE_FAIL  -11
#define KEYSTORE_ERROR_HW_FAIL      -12
#define KEYSTORE_ERROR_MEMORY       -13

/* ===========================================================================
 * Key Types and Flags
 * ===========================================================================
 */

/**
 * Key types
 */
typedef enum {
    KEY_TYPE_NONE           = 0,
    KEY_TYPE_MASTER         = 1,    /* Master key (root of hierarchy) */
    KEY_TYPE_KEK            = 2,    /* Key encryption key */
    KEY_TYPE_VM_MASTER      = 3,    /* VM master key */
    KEY_TYPE_VM_MEMORY      = 4,    /* VM memory encryption key */
    KEY_TYPE_VM_STORAGE     = 5,    /* VM storage encryption key */
    KEY_TYPE_VM_NETWORK     = 6,    /* VM network tunnel key */
    KEY_TYPE_MIGRATION      = 7,    /* Migration session key */
    KEY_TYPE_ATTESTATION    = 8,    /* Attestation signing key */
    KEY_TYPE_MLKEM_SK       = 9,    /* ML-KEM secret key */
    KEY_TYPE_MLKEM_PK       = 10,   /* ML-KEM public key */
    KEY_TYPE_MLDSA_SK       = 11,   /* ML-DSA secret key */
    KEY_TYPE_MLDSA_PK       = 12,   /* ML-DSA public key */
    KEY_TYPE_SESSION        = 13,   /* Ephemeral session key */
    KEY_TYPE_DERIVED        = 14,   /* Derived key */
} key_type_t;

/**
 * Key usage flags
 */
#define KEY_FLAG_ENCRYPT        (1 << 0)    /* Can encrypt */
#define KEY_FLAG_DECRYPT        (1 << 1)    /* Can decrypt */
#define KEY_FLAG_SIGN           (1 << 2)    /* Can sign */
#define KEY_FLAG_VERIFY         (1 << 3)    /* Can verify */
#define KEY_FLAG_DERIVE         (1 << 4)    /* Can derive child keys */
#define KEY_FLAG_WRAP           (1 << 5)    /* Can wrap other keys */
#define KEY_FLAG_UNWRAP         (1 << 6)    /* Can unwrap other keys */
#define KEY_FLAG_EXPORTABLE     (1 << 7)    /* Can be exported (wrapped) */
#define KEY_FLAG_PERSISTENT     (1 << 8)    /* Survives reboot */
#define KEY_FLAG_HW_BOUND       (1 << 9)    /* Bound to QUAC100 */

/* Common usage combinations */
#define KEY_USAGE_ENCRYPT_DECRYPT   (KEY_FLAG_ENCRYPT | KEY_FLAG_DECRYPT)
#define KEY_USAGE_SIGN_VERIFY       (KEY_FLAG_SIGN | KEY_FLAG_VERIFY)
#define KEY_USAGE_KEK               (KEY_FLAG_WRAP | KEY_FLAG_UNWRAP | KEY_FLAG_DERIVE)

/**
 * Key state
 */
typedef enum {
    KEY_STATE_NONE          = 0,
    KEY_STATE_ACTIVE        = 1,    /* Key is active and usable */
    KEY_STATE_SUSPENDED     = 2,    /* Temporarily suspended */
    KEY_STATE_DEACTIVATED   = 3,    /* Permanently deactivated */
    KEY_STATE_COMPROMISED   = 4,    /* Marked as compromised */
    KEY_STATE_DESTROYED     = 5,    /* Securely destroyed */
} key_state_t;

/* ===========================================================================
 * Key Structures
 * ===========================================================================
 */

/**
 * Key identifier
 */
typedef struct {
    uint8_t id[KEYSTORE_KEY_ID_SIZE];
} key_id_t;

/**
 * Key metadata
 */
typedef struct {
    key_id_t id;                    /* Unique key identifier */
    key_type_t type;                /* Key type */
    key_state_t state;              /* Current state */
    uint32_t flags;                 /* Usage flags */
    uint32_t algorithm;             /* Algorithm (for asymmetric keys) */
    uint32_t size;                  /* Key size in bytes */
    
    char label[KEYSTORE_MAX_LABEL_LEN]; /* Human-readable label */
    
    uint64_t created;               /* Creation timestamp */
    uint64_t expires;               /* Expiration timestamp (0 = never) */
    uint64_t last_used;             /* Last use timestamp */
    uint32_t use_count;             /* Number of uses */
    
    key_id_t parent_id;             /* Parent key (for derived keys) */
    uint32_t vm_id;                 /* Associated VM (0 = none) */
    
    int32_t hw_slot;                /* QUAC100 slot (-1 = software only) */
} key_metadata_t;

/**
 * Key handle (opaque reference to key in store)
 */
typedef struct {
    key_id_t id;
    uint32_t handle;                /* Internal handle */
    bool valid;
} key_handle_t;

/**
 * Wrapped (encrypted) key for export/import
 */
typedef struct {
    key_id_t wrapped_key_id;        /* ID of wrapped key */
    key_id_t wrapping_key_id;       /* ID of wrapping key */
    uint32_t algorithm;             /* Wrapping algorithm */
    uint8_t nonce[KEYSTORE_NONCE_SIZE];
    uint8_t tag[KEYSTORE_TAG_SIZE];
    uint8_t *ciphertext;            /* Encrypted key material */
    size_t ciphertext_len;
} wrapped_key_t;

/* ===========================================================================
 * Key Derivation Parameters
 * ===========================================================================
 */

/**
 * Key derivation parameters
 */
typedef struct {
    const char *context;            /* Derivation context string */
    const uint8_t *salt;            /* Optional salt */
    size_t salt_len;
    const uint8_t *info;            /* Additional info */
    size_t info_len;
    uint32_t vm_id;                 /* VM ID (if VM-specific) */
    key_type_t derived_type;        /* Type of derived key */
    uint32_t derived_flags;         /* Flags for derived key */
} key_derive_params_t;

/* ===========================================================================
 * Keystore Context
 * ===========================================================================
 */

/**
 * Keystore context
 */
typedef struct {
    bool initialized;
    bool locked;
    
    /* Master key (either from QUAC100 or derived) */
    uint8_t master_key[KEYSTORE_KEY_SIZE];
    bool master_key_loaded;
    bool master_key_hw;             /* True if in QUAC100 */
    
    /* Platform KEK */
    uint8_t platform_kek[KEYSTORE_KEY_SIZE];
    key_id_t platform_kek_id;
    
    /* Key storage */
    uint32_t key_count;
    /* Internal key table would be here */
    
    /* QUAC100 integration */
    void *quac100_dev;
    bool quac100_available;
    
    /* Statistics */
    uint64_t keys_created;
    uint64_t keys_destroyed;
    uint64_t derivations;
    uint64_t wraps;
    uint64_t unwraps;
} keystore_ctx_t;

/* Global keystore context */
extern keystore_ctx_t *g_keystore_ctx;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the keystore
 *
 * @param quac100_dev   QUAC100 device (NULL if not available)
 * @return              0 on success
 */
int keystore_init(void *quac100_dev);

/**
 * Shutdown the keystore
 *
 * Securely destroys all keys and zeroizes memory.
 */
void keystore_shutdown(void);

/**
 * Lock the keystore (prevent key operations)
 *
 * @return  0 on success
 */
int keystore_lock(void);

/**
 * Unlock the keystore
 *
 * @param auth_data     Authentication data
 * @param auth_len      Length of auth data
 * @return              0 on success
 */
int keystore_unlock(const uint8_t *auth_data, size_t auth_len);

/**
 * Check if keystore is initialized and unlocked
 *
 * @return  true if ready
 */
bool keystore_is_ready(void);

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate a new symmetric key
 *
 * @param type      Key type
 * @param flags     Key usage flags
 * @param label     Human-readable label (can be NULL)
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_generate_key(key_type_t type, uint32_t flags,
                          const char *label,
                          key_handle_t *handle);

/**
 * Generate ML-KEM keypair
 *
 * @param variant   ML-KEM variant
 * @param flags     Key flags
 * @param label     Key label
 * @param sk_handle Output secret key handle
 * @param pk_handle Output public key handle
 * @return          0 on success
 */
int keystore_generate_mlkem(mlkem_variant_t variant, uint32_t flags,
                            const char *label,
                            key_handle_t *sk_handle,
                            key_handle_t *pk_handle);

/**
 * Generate ML-DSA keypair
 *
 * @param variant   ML-DSA variant
 * @param flags     Key flags
 * @param label     Key label
 * @param sk_handle Output secret key handle
 * @param pk_handle Output public key handle
 * @return          0 on success
 */
int keystore_generate_mldsa(mldsa_variant_t variant, uint32_t flags,
                            const char *label,
                            key_handle_t *sk_handle,
                            key_handle_t *pk_handle);

/* ===========================================================================
 * Key Derivation
 * ===========================================================================
 */

/**
 * Derive a new key from a parent key
 *
 * @param parent    Parent key handle
 * @param params    Derivation parameters
 * @param child     Output child key handle
 * @return          0 on success
 */
int keystore_derive_key(const key_handle_t *parent,
                        const key_derive_params_t *params,
                        key_handle_t *child);

/**
 * Derive VM master key
 *
 * @param vm_id     VM identifier
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_derive_vm_master(uint32_t vm_id, key_handle_t *handle);

/**
 * Derive VM memory encryption key
 *
 * @param vm_master VM master key handle
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_derive_vm_memory_key(const key_handle_t *vm_master,
                                   key_handle_t *handle);

/**
 * Derive VM storage encryption key
 *
 * @param vm_master VM master key handle
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_derive_vm_storage_key(const key_handle_t *vm_master,
                                    key_handle_t *handle);

/**
 * Derive VM network tunnel key
 *
 * @param vm_master VM master key handle
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_derive_vm_network_key(const key_handle_t *vm_master,
                                    key_handle_t *handle);

/* ===========================================================================
 * Key Operations
 * ===========================================================================
 */

/**
 * Get key metadata
 *
 * @param handle    Key handle
 * @param metadata  Output metadata
 * @return          0 on success
 */
int keystore_get_metadata(const key_handle_t *handle,
                          key_metadata_t *metadata);

/**
 * Get raw key material (if allowed by flags)
 *
 * @param handle    Key handle
 * @param key       Output key buffer
 * @param key_len   Buffer size / actual length
 * @return          0 on success
 */
int keystore_get_key(const key_handle_t *handle,
                     uint8_t *key, size_t *key_len);

/**
 * Import key material
 *
 * @param key       Key material
 * @param key_len   Key length
 * @param type      Key type
 * @param flags     Key flags
 * @param label     Key label
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_import_key(const uint8_t *key, size_t key_len,
                        key_type_t type, uint32_t flags,
                        const char *label,
                        key_handle_t *handle);

/**
 * Find key by label
 *
 * @param label     Key label to find
 * @param handle    Output key handle
 * @return          0 on success, KEYSTORE_ERROR_NOT_FOUND if not found
 */
int keystore_find_by_label(const char *label, key_handle_t *handle);

/**
 * Find key by ID
 *
 * @param id        Key ID
 * @param handle    Output key handle
 * @return          0 on success
 */
int keystore_find_by_id(const key_id_t *id, key_handle_t *handle);

/**
 * Destroy a key
 *
 * Securely zeroizes key material.
 *
 * @param handle    Key handle
 * @return          0 on success
 */
int keystore_destroy_key(key_handle_t *handle);

/**
 * Destroy all keys for a VM
 *
 * @param vm_id     VM identifier
 * @return          Number of keys destroyed
 */
int keystore_destroy_vm_keys(uint32_t vm_id);

/* ===========================================================================
 * Key Wrapping (Export/Import)
 * ===========================================================================
 */

/**
 * Wrap (encrypt) a key for export
 *
 * @param key_handle        Key to wrap
 * @param wrapping_handle   Key to use for wrapping
 * @param wrapped           Output wrapped key structure
 * @return                  0 on success
 */
int keystore_wrap_key(const key_handle_t *key_handle,
                      const key_handle_t *wrapping_handle,
                      wrapped_key_t *wrapped);

/**
 * Unwrap (decrypt) and import a key
 *
 * @param wrapped           Wrapped key structure
 * @param unwrapping_handle Key to use for unwrapping
 * @param handle            Output key handle
 * @return                  0 on success
 */
int keystore_unwrap_key(const wrapped_key_t *wrapped,
                        const key_handle_t *unwrapping_handle,
                        key_handle_t *handle);

/**
 * Free wrapped key structure
 *
 * @param wrapped   Wrapped key to free
 */
void keystore_free_wrapped(wrapped_key_t *wrapped);

/* ===========================================================================
 * Key Rotation
 * ===========================================================================
 */

/**
 * Rotate a key (generate new, mark old as deactivated)
 *
 * @param old_handle    Current key handle
 * @param new_handle    Output new key handle
 * @return              0 on success
 */
int keystore_rotate_key(const key_handle_t *old_handle,
                        key_handle_t *new_handle);

/**
 * Get key expiration time
 *
 * @param handle    Key handle
 * @return          Expiration timestamp (0 = never)
 */
uint64_t keystore_get_expiration(const key_handle_t *handle);

/**
 * Set key expiration time
 *
 * @param handle    Key handle
 * @param expires   Expiration timestamp
 * @return          0 on success
 */
int keystore_set_expiration(key_handle_t *handle, uint64_t expires);

/* ===========================================================================
 * Cryptographic Operations Using Stored Keys
 * ===========================================================================
 */

/**
 * Encrypt data using a stored key
 *
 * @param key_handle    Key handle
 * @param nonce         Nonce/IV
 * @param aad           Additional authenticated data (can be NULL)
 * @param aad_len       AAD length
 * @param plaintext     Input plaintext
 * @param len           Data length
 * @param ciphertext    Output ciphertext
 * @param tag           Output authentication tag
 * @return              0 on success
 */
int keystore_encrypt(const key_handle_t *key_handle,
                     const uint8_t nonce[KEYSTORE_NONCE_SIZE],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *plaintext, size_t len,
                     uint8_t *ciphertext, uint8_t tag[KEYSTORE_TAG_SIZE]);

/**
 * Decrypt data using a stored key
 *
 * @param key_handle    Key handle
 * @param nonce         Nonce/IV
 * @param aad           Additional authenticated data (can be NULL)
 * @param aad_len       AAD length
 * @param ciphertext    Input ciphertext
 * @param len           Data length
 * @param tag           Authentication tag to verify
 * @param plaintext     Output plaintext
 * @return              0 on success, error if tag invalid
 */
int keystore_decrypt(const key_handle_t *key_handle,
                     const uint8_t nonce[KEYSTORE_NONCE_SIZE],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *ciphertext, size_t len,
                     const uint8_t tag[KEYSTORE_TAG_SIZE],
                     uint8_t *plaintext);

/**
 * ML-KEM encapsulation using stored key
 */
int keystore_mlkem_encaps(const key_handle_t *pk_handle,
                          uint8_t *ciphertext,
                          uint8_t shared_secret[MLKEM_SHARED_SECRET_SIZE]);

/**
 * ML-KEM decapsulation using stored key
 */
int keystore_mlkem_decaps(const key_handle_t *sk_handle,
                          const uint8_t *ciphertext,
                          uint8_t shared_secret[MLKEM_SHARED_SECRET_SIZE]);

/**
 * ML-DSA sign using stored key
 */
int keystore_mldsa_sign(const key_handle_t *sk_handle,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t *signature, size_t *sig_len);

/**
 * ML-DSA verify using stored key
 */
int keystore_mldsa_verify(const key_handle_t *pk_handle,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *signature, size_t sig_len);

/* ===========================================================================
 * Statistics and Debugging
 * ===========================================================================
 */

/**
 * Keystore statistics
 */
typedef struct {
    uint32_t total_keys;
    uint32_t symmetric_keys;
    uint32_t mlkem_keys;
    uint32_t mldsa_keys;
    uint32_t hw_bound_keys;
    uint64_t keys_created;
    uint64_t keys_destroyed;
    uint64_t derivations;
    uint64_t encryptions;
    uint64_t decryptions;
    uint64_t signatures;
    uint64_t verifications;
} keystore_stats_t;

/**
 * Get keystore statistics
 */
void keystore_get_stats(keystore_stats_t *stats);

/**
 * List all keys (for debugging/management)
 *
 * @param metadata  Array to fill
 * @param max_keys  Maximum keys to return
 * @return          Number of keys returned
 */
int keystore_list_keys(key_metadata_t *metadata, size_t max_keys);

/**
 * Dump keystore state for debugging
 */
void keystore_dump_state(void);

#endif /* QUANTAVIRT_PQC_KEYSTORE_H */
