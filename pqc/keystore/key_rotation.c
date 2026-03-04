/*
 * QuantaVirt Hypervisor - PQC Key Rotation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Automatic key rotation and rekeying support for post-quantum keys.
 * Ensures cryptographic agility and limits exposure from potential
 * key compromise.
 */

#include "keystore.h"
#include "../include/pqc/crypto.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

/*============================================================================
 * Key Rotation Configuration
 *============================================================================*/

/**
 * Key rotation policy
 */
typedef struct {
    /* Time-based rotation */
    uint64_t    max_age_seconds;        /* Maximum key age before rotation */
    
    /* Usage-based rotation */
    uint64_t    max_operations;         /* Maximum operations before rotation */
    uint64_t    max_bytes_encrypted;    /* Maximum data encrypted (bytes) */
    
    /* Security-triggered rotation */
    bool        rotate_on_suspend;      /* Rotate when VM suspends */
    bool        rotate_on_migration;    /* Rotate after live migration */
    
    /* Algorithm upgrade */
    key_algorithm_t upgrade_algorithm;  /* Target algorithm for upgrades */
    
    /* Callbacks */
    void       (*pre_rotate_callback)(key_handle_t old_key, void *ctx);
    void       (*post_rotate_callback)(key_handle_t new_key, void *ctx);
    void       *callback_ctx;
} key_rotation_policy_t;

/**
 * Key rotation state
 */
typedef struct {
    key_handle_t    current_key;
    key_handle_t    previous_key;       /* For transition period */
    uint32_t        generation;
    uint64_t        last_rotation;
    uint64_t        operations_count;
    uint64_t        bytes_encrypted;
    bool            rotation_pending;
} key_rotation_state_t;

/**
 * Rotation scheduler entry
 */
typedef struct rotation_entry {
    key_handle_t            key_handle;
    key_rotation_policy_t   policy;
    key_rotation_state_t    state;
    uint64_t                next_check;
    struct rotation_entry  *next;
} rotation_entry_t;

/**
 * Key rotation manager context
 */
typedef struct {
    keystore_ctx_t     *keystore;
    rotation_entry_t   *entries;
    uint64_t            check_interval;     /* Seconds between checks */
    bool                auto_rotate;
    uint64_t            last_check;
} rotation_manager_t;

/*============================================================================
 * Rotation Manager Lifecycle
 *============================================================================*/

/**
 * Create a new rotation manager
 * 
 * @param keystore          Associated keystore
 * @param check_interval    How often to check for rotation (seconds)
 * @return                  Rotation manager or NULL on failure
 */
rotation_manager_t *rotation_manager_create(
    keystore_ctx_t *keystore,
    uint64_t check_interval)
{
    if (!keystore)
        return NULL;
    
    rotation_manager_t *mgr = calloc(1, sizeof(*mgr));
    if (!mgr)
        return NULL;
    
    mgr->keystore = keystore;
    mgr->entries = NULL;
    mgr->check_interval = check_interval > 0 ? check_interval : 60;
    mgr->auto_rotate = true;
    mgr->last_check = (uint64_t)time(NULL);
    
    printf("[KEY_ROTATION] Manager created, check_interval=%lu seconds\n",
           mgr->check_interval);
    
    return mgr;
}

/**
 * Destroy rotation manager
 * 
 * @param mgr   Rotation manager
 */
void rotation_manager_destroy(rotation_manager_t *mgr)
{
    if (!mgr)
        return;
    
    /* Free all entries */
    rotation_entry_t *entry = mgr->entries;
    while (entry) {
        rotation_entry_t *next = entry->next;
        free(entry);
        entry = next;
    }
    
    free(mgr);
}

/*============================================================================
 * Policy Management
 *============================================================================*/

/**
 * Initialize default rotation policy
 * 
 * @param policy    Policy structure to initialize
 */
void rotation_policy_default(key_rotation_policy_t *policy)
{
    if (!policy)
        return;
    
    memset(policy, 0, sizeof(*policy));
    
    /* Default: rotate every 24 hours */
    policy->max_age_seconds = 86400;
    
    /* Or after 1 million operations */
    policy->max_operations = 1000000;
    
    /* Or after 1 TB of data encrypted */
    policy->max_bytes_encrypted = 1ULL << 40;
    
    /* Don't rotate on suspend/migration by default */
    policy->rotate_on_suspend = false;
    policy->rotate_on_migration = false;
    
    /* No algorithm upgrade by default */
    policy->upgrade_algorithm = KEY_ALG_NONE;
}

/**
 * Create aggressive policy for high-security environments
 * 
 * @param policy    Policy structure to initialize
 */
void rotation_policy_high_security(key_rotation_policy_t *policy)
{
    if (!policy)
        return;
    
    memset(policy, 0, sizeof(*policy));
    
    /* Rotate every hour */
    policy->max_age_seconds = 3600;
    
    /* Or after 10,000 operations */
    policy->max_operations = 10000;
    
    /* Or after 10 GB of data */
    policy->max_bytes_encrypted = 10ULL << 30;
    
    /* Rotate on all state changes */
    policy->rotate_on_suspend = true;
    policy->rotate_on_migration = true;
}

/**
 * Register a key for automatic rotation
 * 
 * @param mgr       Rotation manager
 * @param handle    Key handle to manage
 * @param policy    Rotation policy
 * @return          0 on success
 */
int rotation_register_key(
    rotation_manager_t *mgr,
    key_handle_t handle,
    const key_rotation_policy_t *policy)
{
    if (!mgr || handle == KEY_HANDLE_INVALID || !policy)
        return -1;
    
    /* Check key exists */
    key_metadata_t meta;
    if (keystore_get_metadata(mgr->keystore, handle, &meta) != 0)
        return -2;
    
    /* Allocate entry */
    rotation_entry_t *entry = calloc(1, sizeof(*entry));
    if (!entry)
        return -3;
    
    entry->key_handle = handle;
    memcpy(&entry->policy, policy, sizeof(*policy));
    
    entry->state.current_key = handle;
    entry->state.previous_key = KEY_HANDLE_INVALID;
    entry->state.generation = meta.generation;
    entry->state.last_rotation = (uint64_t)time(NULL);
    entry->state.operations_count = 0;
    entry->state.bytes_encrypted = 0;
    entry->state.rotation_pending = false;
    
    entry->next_check = entry->state.last_rotation + mgr->check_interval;
    
    /* Add to list */
    entry->next = mgr->entries;
    mgr->entries = entry;
    
    printf("[KEY_ROTATION] Registered key %lu for rotation (max_age=%lu)\n",
           handle, policy->max_age_seconds);
    
    return 0;
}

/**
 * Unregister a key from automatic rotation
 * 
 * @param mgr       Rotation manager
 * @param handle    Key handle
 * @return          0 on success
 */
int rotation_unregister_key(rotation_manager_t *mgr, key_handle_t handle)
{
    if (!mgr)
        return -1;
    
    rotation_entry_t **pp = &mgr->entries;
    while (*pp) {
        if ((*pp)->key_handle == handle) {
            rotation_entry_t *entry = *pp;
            *pp = entry->next;
            free(entry);
            printf("[KEY_ROTATION] Unregistered key %lu\n", handle);
            return 0;
        }
        pp = &(*pp)->next;
    }
    
    return -2;  /* Not found */
}

/*============================================================================
 * Rotation Execution
 *============================================================================*/

/**
 * Check if a key needs rotation
 * 
 * @param mgr       Rotation manager
 * @param entry     Rotation entry
 * @return          true if rotation needed
 */
static bool needs_rotation(rotation_manager_t *mgr, rotation_entry_t *entry)
{
    uint64_t now = (uint64_t)time(NULL);
    
    /* Check age */
    if (entry->policy.max_age_seconds > 0) {
        uint64_t age = now - entry->state.last_rotation;
        if (age >= entry->policy.max_age_seconds) {
            printf("[KEY_ROTATION] Key %lu: age %lu >= max %lu\n",
                   entry->key_handle, age, entry->policy.max_age_seconds);
            return true;
        }
    }
    
    /* Check operation count */
    if (entry->policy.max_operations > 0) {
        if (entry->state.operations_count >= entry->policy.max_operations) {
            printf("[KEY_ROTATION] Key %lu: ops %lu >= max %lu\n",
                   entry->key_handle, entry->state.operations_count,
                   entry->policy.max_operations);
            return true;
        }
    }
    
    /* Check bytes encrypted */
    if (entry->policy.max_bytes_encrypted > 0) {
        if (entry->state.bytes_encrypted >= entry->policy.max_bytes_encrypted) {
            printf("[KEY_ROTATION] Key %lu: bytes %lu >= max %lu\n",
                   entry->key_handle, entry->state.bytes_encrypted,
                   entry->policy.max_bytes_encrypted);
            return true;
        }
    }
    
    (void)mgr;
    return false;
}

/**
 * Perform key rotation for a single key
 * 
 * @param mgr       Rotation manager
 * @param entry     Rotation entry
 * @return          0 on success, new key handle in entry->state.current_key
 */
static int rotate_key(rotation_manager_t *mgr, rotation_entry_t *entry)
{
    key_metadata_t old_meta;
    key_handle_t new_handle;
    int ret;
    
    printf("[KEY_ROTATION] Rotating key %lu (generation %u)\n",
           entry->key_handle, entry->state.generation);
    
    /* Get old key metadata */
    ret = keystore_get_metadata(mgr->keystore, entry->key_handle, &old_meta);
    if (ret != 0) {
        printf("[KEY_ROTATION] Failed to get key metadata: %d\n", ret);
        return ret;
    }
    
    /* Pre-rotation callback */
    if (entry->policy.pre_rotate_callback) {
        entry->policy.pre_rotate_callback(
            entry->key_handle,
            entry->policy.callback_ctx
        );
    }
    
    /* Determine new algorithm (may be upgrade) */
    key_algorithm_t new_alg = old_meta.algorithm;
    if (entry->policy.upgrade_algorithm != KEY_ALG_NONE) {
        new_alg = entry->policy.upgrade_algorithm;
        printf("[KEY_ROTATION] Upgrading algorithm %d -> %d\n",
               old_meta.algorithm, new_alg);
    }
    
    /* Generate new key with same label but updated ID */
    char new_id[KEY_ID_MAX_LEN];
    snprintf(new_id, sizeof(new_id), "%.48s-gen%u",
             old_meta.id, entry->state.generation + 1);
    
    ret = keystore_generate(
        mgr->keystore,
        new_alg,
        new_id,
        old_meta.label,
        old_meta.usage_flags,
        old_meta.storage,
        &new_handle
    );
    
    if (ret != 0) {
        printf("[KEY_ROTATION] Failed to generate new key: %d\n", ret);
        return ret;
    }
    
    /* Associate with same VM */
    if (old_meta.vm_id != 0) {
        keystore_associate_vm(mgr->keystore, new_handle, old_meta.vm_id);
    }
    
    /* Update entry state */
    entry->state.previous_key = entry->state.current_key;
    entry->state.current_key = new_handle;
    entry->state.generation++;
    entry->state.last_rotation = (uint64_t)time(NULL);
    entry->state.operations_count = 0;
    entry->state.bytes_encrypted = 0;
    entry->state.rotation_pending = false;
    entry->key_handle = new_handle;
    
    /* Suspend old key (don't destroy yet for decryption of existing data) */
    keystore_suspend(mgr->keystore, entry->state.previous_key);
    
    /* Post-rotation callback */
    if (entry->policy.post_rotate_callback) {
        entry->policy.post_rotate_callback(
            new_handle,
            entry->policy.callback_ctx
        );
    }
    
    printf("[KEY_ROTATION] Rotated: old=%lu new=%lu generation=%u\n",
           entry->state.previous_key, new_handle, entry->state.generation);
    
    return 0;
}

/**
 * Check all registered keys and rotate if needed
 * 
 * @param mgr   Rotation manager
 * @return      Number of keys rotated
 */
int rotation_check_all(rotation_manager_t *mgr)
{
    if (!mgr)
        return -1;
    
    uint64_t now = (uint64_t)time(NULL);
    int rotated = 0;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (now >= entry->next_check) {
            if (needs_rotation(mgr, entry)) {
                if (rotate_key(mgr, entry) == 0) {
                    rotated++;
                }
            }
            entry->next_check = now + mgr->check_interval;
        }
    }
    
    mgr->last_check = now;
    return rotated;
}

/**
 * Force immediate rotation of a key
 * 
 * @param mgr       Rotation manager
 * @param handle    Key handle
 * @return          0 on success, new key handle returned
 */
int rotation_force_rotate(
    rotation_manager_t *mgr,
    key_handle_t handle,
    key_handle_t *new_handle)
{
    if (!mgr)
        return -1;
    
    /* Find entry */
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (entry->key_handle == handle || entry->state.current_key == handle) {
            int ret = rotate_key(mgr, entry);
            if (ret == 0 && new_handle) {
                *new_handle = entry->state.current_key;
            }
            return ret;
        }
    }
    
    return -2;  /* Not found */
}

/*============================================================================
 * Usage Tracking
 *============================================================================*/

/**
 * Record a cryptographic operation for rotation tracking
 * 
 * @param mgr       Rotation manager
 * @param handle    Key handle used
 * @param bytes     Number of bytes processed
 */
void rotation_record_operation(
    rotation_manager_t *mgr,
    key_handle_t handle,
    uint64_t bytes)
{
    if (!mgr)
        return;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (entry->state.current_key == handle) {
            entry->state.operations_count++;
            entry->state.bytes_encrypted += bytes;
            return;
        }
    }
}

/**
 * Get rotation state for a key
 * 
 * @param mgr       Rotation manager
 * @param handle    Key handle
 * @param state     Output state
 * @return          0 on success
 */
int rotation_get_state(
    rotation_manager_t *mgr,
    key_handle_t handle,
    key_rotation_state_t *state)
{
    if (!mgr || !state)
        return -1;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (entry->state.current_key == handle) {
            memcpy(state, &entry->state, sizeof(*state));
            return 0;
        }
    }
    
    return -2;
}

/*============================================================================
 * Triggered Rotation
 *============================================================================*/

/**
 * Trigger rotation due to VM suspend
 * 
 * @param mgr       Rotation manager
 * @param vm_id     VM identifier
 * @return          Number of keys rotated
 */
int rotation_on_vm_suspend(rotation_manager_t *mgr, uint64_t vm_id)
{
    if (!mgr)
        return -1;
    
    int rotated = 0;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (!entry->policy.rotate_on_suspend)
            continue;
        
        /* Check if key belongs to this VM */
        key_metadata_t meta;
        if (keystore_get_metadata(mgr->keystore, entry->state.current_key, &meta) != 0)
            continue;
        
        if (meta.vm_id == vm_id) {
            printf("[KEY_ROTATION] Rotating key %lu due to VM %lu suspend\n",
                   entry->state.current_key, vm_id);
            if (rotate_key(mgr, entry) == 0) {
                rotated++;
            }
        }
    }
    
    return rotated;
}

/**
 * Trigger rotation due to VM migration completion
 * 
 * @param mgr       Rotation manager
 * @param vm_id     VM identifier
 * @return          Number of keys rotated
 */
int rotation_on_vm_migration(rotation_manager_t *mgr, uint64_t vm_id)
{
    if (!mgr)
        return -1;
    
    int rotated = 0;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (!entry->policy.rotate_on_migration)
            continue;
        
        key_metadata_t meta;
        if (keystore_get_metadata(mgr->keystore, entry->state.current_key, &meta) != 0)
            continue;
        
        if (meta.vm_id == vm_id) {
            printf("[KEY_ROTATION] Rotating key %lu due to VM %lu migration\n",
                   entry->state.current_key, vm_id);
            if (rotate_key(mgr, entry) == 0) {
                rotated++;
            }
        }
    }
    
    return rotated;
}

/*============================================================================
 * Cleanup of Old Keys
 *============================================================================*/

/**
 * Destroy previous generation keys that are no longer needed
 * 
 * This should be called after re-encryption with new keys is complete.
 * 
 * @param mgr       Rotation manager
 * @param handle    Current key handle
 * @return          0 on success
 */
int rotation_destroy_previous(rotation_manager_t *mgr, key_handle_t handle)
{
    if (!mgr)
        return -1;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (entry->state.current_key == handle) {
            if (entry->state.previous_key != KEY_HANDLE_INVALID) {
                printf("[KEY_ROTATION] Destroying previous key %lu\n",
                       entry->state.previous_key);
                keystore_destroy(mgr->keystore, entry->state.previous_key);
                entry->state.previous_key = KEY_HANDLE_INVALID;
            }
            return 0;
        }
    }
    
    return -2;
}

/**
 * Get the previous key handle for transition period
 * 
 * During key rotation, old data may still need to be decrypted with
 * the previous key while new data uses the current key.
 * 
 * @param mgr           Rotation manager
 * @param current       Current key handle
 * @param previous      Output previous key handle
 * @return              0 on success, -2 if no previous key
 */
int rotation_get_previous_key(
    rotation_manager_t *mgr,
    key_handle_t current,
    key_handle_t *previous)
{
    if (!mgr || !previous)
        return -1;
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        if (entry->state.current_key == current) {
            if (entry->state.previous_key != KEY_HANDLE_INVALID) {
                *previous = entry->state.previous_key;
                return 0;
            }
            return -2;  /* No previous key */
        }
    }
    
    return -1;
}

/*============================================================================
 * Rotation Manager Status
 *============================================================================*/

/**
 * Rotation manager statistics
 */
typedef struct {
    uint64_t    registered_keys;
    uint64_t    total_rotations;
    uint64_t    pending_rotations;
    uint64_t    oldest_key_age;
    uint64_t    most_used_key_ops;
} rotation_stats_t;

/**
 * Get rotation manager statistics
 * 
 * @param mgr       Rotation manager
 * @param stats     Output statistics
 */
void rotation_get_stats(rotation_manager_t *mgr, rotation_stats_t *stats)
{
    if (!mgr || !stats)
        return;
    
    memset(stats, 0, sizeof(*stats));
    
    uint64_t now = (uint64_t)time(NULL);
    
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        stats->registered_keys++;
        
        uint64_t age = now - entry->state.last_rotation;
        if (age > stats->oldest_key_age) {
            stats->oldest_key_age = age;
        }
        
        if (entry->state.operations_count > stats->most_used_key_ops) {
            stats->most_used_key_ops = entry->state.operations_count;
        }
        
        if (needs_rotation(mgr, entry)) {
            stats->pending_rotations++;
        }
    }
}

/**
 * Dump rotation manager state for debugging
 * 
 * @param mgr   Rotation manager
 */
void rotation_dump(rotation_manager_t *mgr)
{
    if (!mgr) {
        printf("[KEY_ROTATION] NULL manager\n");
        return;
    }
    
    printf("\n=== Key Rotation Manager Dump ===\n");
    printf("Auto-rotate: %s\n", mgr->auto_rotate ? "enabled" : "disabled");
    printf("Check interval: %lu seconds\n", mgr->check_interval);
    printf("Last check: %lu\n", mgr->last_check);
    
    printf("\nRegistered keys:\n");
    for (rotation_entry_t *entry = mgr->entries; entry; entry = entry->next) {
        uint64_t age = (uint64_t)time(NULL) - entry->state.last_rotation;
        printf("  Key %lu (gen %u):\n",
               entry->state.current_key, entry->state.generation);
        printf("    Age: %lu seconds, Max: %lu\n",
               age, entry->policy.max_age_seconds);
        printf("    Ops: %lu / %lu\n",
               entry->state.operations_count, entry->policy.max_operations);
        printf("    Bytes: %lu / %lu\n",
               entry->state.bytes_encrypted, entry->policy.max_bytes_encrypted);
        printf("    Previous: %lu\n", entry->state.previous_key);
    }
    printf("=== End Dump ===\n\n");
}
