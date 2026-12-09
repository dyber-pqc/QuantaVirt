/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VM Cryptography Integration
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * PQC-based VM memory encryption and secure key management using QUAC100.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/vm.h>
#include <quantavirt/log.h>
#include <pqc/quac100.h>
#include <pqc/mlkem.h>
#include <pqc/crypto.h>

/* VM crypto context structure */
struct vm_crypto_context {
    /* VM identification */
    uint32_t vm_id;
    
    /* ML-KEM keys for key encapsulation */
    struct mlkem_keypair master_keys;
    
    /* Derived encryption keys */
    uint8_t memory_key[32];         /* For memory encryption */
    uint8_t storage_key[32];        /* For disk encryption */
    uint8_t network_key[32];        /* For network tunnels */
    uint8_t migration_key[32];      /* For live migration */
    
    /* Key epoch for rotation */
    uint64_t key_epoch;
    uint64_t last_rotation;
    
    /* Hardware keystore ID */
    uint32_t keystore_id;
    
    /* Statistics */
    atomic64_t encrypt_ops;
    atomic64_t decrypt_ops;
    atomic64_t key_rotations;
};

/* Derive purpose-specific key from master secret */
static int derive_purpose_key(struct quac100_device *dev,
                               const uint8_t *master_secret,
                               const char *purpose,
                               uint8_t *derived_key, size_t key_len)
{
    return quac100_kdf_derive(dev, master_secret, MLKEM_SHARED_SECRET_SIZE,
                              purpose, derived_key, key_len);
}

/* Initialize VM crypto context */
int vm_crypto_init(struct vm *vm)
{
    struct quac100_device *dev;
    struct vm_crypto_context *ctx;
    uint8_t master_secret[MLKEM_SHARED_SECRET_SIZE];
    uint8_t entropy[64];
    int ret;
    
    if (!vm)
        return -EINVAL;
    
    /* Get QUAC100 device */
    dev = quac100_get_device();
    if (!dev) {
        pr_err("VM%u: QUAC100 not available for crypto init\n", vm->vmid);
        return -ENODEV;
    }
    
    /* Allocate crypto context */
    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx)
        return -ENOMEM;
    
    ctx->vm_id = vm->vmid;
    ctx->key_epoch = 0;
    ctx->last_rotation = get_jiffies_64();
    
    /* Get quantum random entropy */
    ret = quac100_qrng_read(dev, entropy, sizeof(entropy));
    if (ret) {
        pr_err("VM%u: Failed to get QRNG entropy: %d\n", vm->vmid, ret);
        goto err_free;
    }
    
    /* Generate ML-KEM-1024 keypair for master keys */
    ret = quac100_mlkem_keygen(dev, MLKEM_1024, &ctx->master_keys);
    if (ret) {
        pr_err("VM%u: Failed to generate master keys: %d\n", vm->vmid, ret);
        goto err_free;
    }
    
    /* Encapsulate to derive master secret */
    {
        uint8_t ciphertext[MLKEM1024_CIPHERTEXT_SIZE];
        ret = quac100_mlkem_encaps(dev, MLKEM_1024,
                                   ctx->master_keys.public_key,
                                   master_secret, ciphertext);
        if (ret) {
            pr_err("VM%u: Failed to derive master secret: %d\n", vm->vmid, ret);
            goto err_free;
        }
        
        /* Securely erase ciphertext (not needed) */
        memset(ciphertext, 0, sizeof(ciphertext));
    }
    
    /* Derive purpose-specific keys */
    ret = derive_purpose_key(dev, master_secret, "vm-memory-encryption",
                             ctx->memory_key, sizeof(ctx->memory_key));
    if (ret)
        goto err_free;
    
    ret = derive_purpose_key(dev, master_secret, "vm-storage-encryption",
                             ctx->storage_key, sizeof(ctx->storage_key));
    if (ret)
        goto err_free;
    
    ret = derive_purpose_key(dev, master_secret, "vm-network-encryption",
                             ctx->network_key, sizeof(ctx->network_key));
    if (ret)
        goto err_free;
    
    ret = derive_purpose_key(dev, master_secret, "vm-migration-encryption",
                             ctx->migration_key, sizeof(ctx->migration_key));
    if (ret)
        goto err_free;
    
    /* Store master secret in hardware keystore */
    ret = quac100_keystore_add(dev, ctx->vm_id, master_secret,
                               sizeof(master_secret));
    if (ret) {
        pr_warn("VM%u: Failed to store key in hardware: %d\n", vm->vmid, ret);
        /* Non-fatal - continue with software keys */
    } else {
        ctx->keystore_id = ctx->vm_id;
    }
    
    /* Securely erase master secret from memory */
    memset(master_secret, 0, sizeof(master_secret));
    memset(entropy, 0, sizeof(entropy));
    
    vm->crypto_ctx = ctx;
    
    pr_info("VM%u: Crypto context initialized with ML-KEM-1024\n", vm->vmid);
    
    return 0;
    
err_free:
    memset(master_secret, 0, sizeof(master_secret));
    memset(entropy, 0, sizeof(entropy));
    kfree(ctx);
    return ret;
}

/* Cleanup VM crypto context */
void vm_crypto_cleanup(struct vm *vm)
{
    struct vm_crypto_context *ctx;
    struct quac100_device *dev;
    
    if (!vm || !vm->crypto_ctx)
        return;
    
    ctx = vm->crypto_ctx;
    
    /* Remove key from hardware keystore */
    dev = quac100_get_device();
    if (dev && ctx->keystore_id != 0) {
        quac100_keystore_remove(dev, ctx->keystore_id);
    }
    
    /* Securely erase all keys */
    memset(&ctx->master_keys, 0, sizeof(ctx->master_keys));
    memset(ctx->memory_key, 0, sizeof(ctx->memory_key));
    memset(ctx->storage_key, 0, sizeof(ctx->storage_key));
    memset(ctx->network_key, 0, sizeof(ctx->network_key));
    memset(ctx->migration_key, 0, sizeof(ctx->migration_key));
    
    pr_info("VM%u: Crypto context cleaned up (rotations=%lu)\n",
            vm->vmid, atomic64_read(&ctx->key_rotations));
    
    kfree(ctx);
    vm->crypto_ctx = NULL;
}

/* Get VM memory encryption key */
int vm_crypto_get_memory_key(struct vm *vm, uint8_t *key, size_t key_len)
{
    struct vm_crypto_context *ctx;
    
    if (!vm || !vm->crypto_ctx || !key)
        return -EINVAL;
    
    ctx = vm->crypto_ctx;
    
    if (key_len > sizeof(ctx->memory_key))
        key_len = sizeof(ctx->memory_key);
    
    memcpy(key, ctx->memory_key, key_len);
    
    return 0;
}

/* Rotate VM encryption keys */
int vm_crypto_rotate_keys(struct vm *vm)
{
    struct quac100_device *dev;
    struct vm_crypto_context *ctx;
    uint8_t new_master_secret[MLKEM_SHARED_SECRET_SIZE];
    uint8_t ciphertext[MLKEM1024_CIPHERTEXT_SIZE];
    int ret;
    
    if (!vm || !vm->crypto_ctx)
        return -EINVAL;
    
    ctx = vm->crypto_ctx;
    dev = quac100_get_device();
    if (!dev)
        return -ENODEV;
    
    pr_info("VM%u: Rotating encryption keys (epoch %lu -> %lu)\n",
            vm->vmid, ctx->key_epoch, ctx->key_epoch + 1);
    
    /* Generate new master secret */
    ret = quac100_mlkem_encaps(dev, MLKEM_1024,
                               ctx->master_keys.public_key,
                               new_master_secret, ciphertext);
    if (ret) {
        pr_err("VM%u: Failed to generate new master secret: %d\n",
               vm->vmid, ret);
        return ret;
    }
    
    /* Derive new purpose-specific keys */
    ret = derive_purpose_key(dev, new_master_secret, "vm-memory-encryption",
                             ctx->memory_key, sizeof(ctx->memory_key));
    if (ret)
        goto out;
    
    ret = derive_purpose_key(dev, new_master_secret, "vm-storage-encryption",
                             ctx->storage_key, sizeof(ctx->storage_key));
    if (ret)
        goto out;
    
    ret = derive_purpose_key(dev, new_master_secret, "vm-network-encryption",
                             ctx->network_key, sizeof(ctx->network_key));
    if (ret)
        goto out;
    
    ret = derive_purpose_key(dev, new_master_secret, "vm-migration-encryption",
                             ctx->migration_key, sizeof(ctx->migration_key));
    if (ret)
        goto out;
    
    /* Update epoch */
    ctx->key_epoch++;
    ctx->last_rotation = get_jiffies_64();
    atomic64_inc(&ctx->key_rotations);
    
    pr_info("VM%u: Key rotation complete (epoch=%lu)\n",
            vm->vmid, ctx->key_epoch);
    
out:
    memset(new_master_secret, 0, sizeof(new_master_secret));
    memset(ciphertext, 0, sizeof(ciphertext));
    return ret;
}

/* Check if key rotation is needed (based on time) */
bool vm_crypto_needs_rotation(struct vm *vm, uint64_t max_age_hours)
{
    struct vm_crypto_context *ctx;
    uint64_t age_jiffies;
    
    if (!vm || !vm->crypto_ctx)
        return false;
    
    ctx = vm->crypto_ctx;
    age_jiffies = get_jiffies_64() - ctx->last_rotation;
    
    /* Convert hours to jiffies */
    return age_jiffies > (max_age_hours * 3600 * HZ);
}

/* Encrypt memory page */
int vm_crypto_encrypt_page(struct vm *vm, void *page, size_t size)
{
    struct vm_crypto_context *ctx;
    
    if (!vm || !vm->crypto_ctx || !page)
        return -EINVAL;
    
    ctx = vm->crypto_ctx;
    
    /* Page encryption is not implemented. Fail closed: returning success
     * here would leave guest memory in plaintext while callers believe it
     * is protected. (This file is not part of the build.) */
    (void)ctx;
    (void)size;
    return -EOPNOTSUPP;
}

/* Decrypt memory page */
int vm_crypto_decrypt_page(struct vm *vm, void *page, size_t size)
{
    struct vm_crypto_context *ctx;
    
    if (!vm || !vm->crypto_ctx || !page)
        return -EINVAL;
    
    ctx = vm->crypto_ctx;
    
    /* Page decryption is not implemented. Fail closed: returning success
     * here would leave guest memory in plaintext while callers believe it
     * is protected. (This file is not part of the build.) */
    (void)ctx;
    (void)size;
    return -EOPNOTSUPP;
}

/* Get crypto statistics */
void vm_crypto_get_stats(struct vm *vm, struct vm_crypto_stats *stats)
{
    struct vm_crypto_context *ctx;
    
    if (!vm || !vm->crypto_ctx || !stats)
        return;
    
    ctx = vm->crypto_ctx;
    
    memset(stats, 0, sizeof(*stats));
    stats->encrypt_ops = atomic64_read(&ctx->encrypt_ops);
    stats->decrypt_ops = atomic64_read(&ctx->decrypt_ops);
    stats->key_rotations = atomic64_read(&ctx->key_rotations);
    stats->key_epoch = ctx->key_epoch;
    stats->last_rotation_jiffies = ctx->last_rotation;
}
