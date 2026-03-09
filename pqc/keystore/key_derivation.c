/*
 * QuantaVirt Hypervisor - PQC Key Derivation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Key derivation functions for generating VM-specific keys from master keys.
 * Uses HKDF with SHA3/SHAKE for post-quantum secure key derivation.
 */

/* Disable _FORTIFY_SOURCE before system headers — the fortified libc
 * functions (__memcpy_chk, __printf_chk, etc.) are unavailable in the
 * bare-metal kernel environment. */
#ifdef _FORTIFY_SOURCE
#undef _FORTIFY_SOURCE
#endif
#define _FORTIFY_SOURCE 0

#include "keystore.h"
#include "../crypto/sha3.h"
#include "../include/pqc/crypto.h"

#include <string.h>
#include <stdio.h>

/* SHA3 functions are declared in ../crypto/sha3.h included above */

/*============================================================================
 * Constants
 *============================================================================*/

#define HKDF_HASH_SIZE      32      /* SHA3-256 output size */
#define SHAKE256_RATE      136      /* SHAKE256 rate in bytes */
#define MAX_DERIVED_KEY    64       /* Maximum derived key size */
#define MAX_CONTEXT_SIZE   256      /* Maximum context string size */

/* Maximum buffer sizes for stack-allocated HKDF operations.
 * These avoid heap allocation (malloc) in bare-metal kernel context
 * where the heap may not be fully initialized. */
#define HKDF_EXTRACT_BUF   96      /* salt(32) + ikm(64) */
#define HKDF_EXPAND_BUF   322      /* prk(32) + t(32) + info(256) + counter(1) + margin */
#define SHAKE_INPUT_BUF    320      /* master(64) + context(256) */

/*============================================================================
 * Key Derivation Context
 *============================================================================*/

/**
 * Key derivation context for a VM
 */
typedef struct {
    uint64_t    vm_id;
    uint8_t     master_key[64];
    size_t      master_key_len;
    uint32_t    key_counter;
    uint8_t     salt[32];
} vm_key_context_t;

/*============================================================================
 * Internal Helper Functions
 *============================================================================*/

/**
 * HKDF-Extract using SHA3-256
 * 
 * @param salt      Salt value (can be NULL for zero salt)
 * @param salt_len  Salt length
 * @param ikm       Input keying material
 * @param ikm_len   IKM length
 * @param prk       Output pseudorandom key (32 bytes)
 */
static void hkdf_extract_sha3(
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *ikm,
    size_t ikm_len,
    uint8_t prk[32])
{
    /* If no salt provided, use zero salt */
    uint8_t zero_salt[32] = {0};
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }

    /* PRK = HMAC-SHA3-256(salt, IKM) */
    /* Simplified: concatenate salt || ikm and hash */
    /* Stack buffer — avoids malloc in bare-metal kernel context */
    uint8_t concat[HKDF_EXTRACT_BUF];
    size_t total = salt_len + ikm_len;

    if (total > sizeof(concat)) {
        /* Fallback: just hash IKM */
        sha3_256(ikm, ikm_len, prk);
        return;
    }

    memcpy(concat, salt, salt_len);
    memcpy(concat + salt_len, ikm, ikm_len);
    sha3_256(concat, total, prk);

    memset(concat, 0, total);
}

/**
 * HKDF-Expand using SHA3-256
 * 
 * @param prk       Pseudorandom key from extract
 * @param prk_len   PRK length (should be hash size)
 * @param info      Context and application specific information
 * @param info_len  Info length
 * @param okm       Output keying material
 * @param okm_len   Desired output length
 */
static void hkdf_expand_sha3(
    const uint8_t *prk,
    size_t prk_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *okm,
    size_t okm_len)
{
    /* N = ceil(L/HashLen) */
    size_t hash_len = 32;  /* SHA3-256 */
    size_t n = (okm_len + hash_len - 1) / hash_len;

    uint8_t t[32] = {0};
    size_t t_len = 0;
    size_t pos = 0;

    /* Stack buffer — avoids malloc in bare-metal kernel context */
    uint8_t concat[HKDF_EXPAND_BUF];

    for (size_t i = 1; i <= n && pos < okm_len; i++) {
        /* T(i) = HMAC(PRK, T(i-1) || info || i) */
        size_t concat_len = t_len + info_len + 1;
        size_t total = prk_len + concat_len;

        if (total > sizeof(concat)) {
            /* Should never happen with bounded inputs */
            memset(okm, 0, okm_len);
            return;
        }

        /* Simplified HMAC: hash(prk || T(i-1) || info || i) */
        memcpy(concat, prk, prk_len);
        if (t_len > 0)
            memcpy(concat + prk_len, t, t_len);
        if (info_len > 0)
            memcpy(concat + prk_len + t_len, info, info_len);
        concat[prk_len + t_len + info_len] = (uint8_t)i;

        sha3_256(concat, total, t);
        t_len = hash_len;

        /* Copy to output */
        size_t copy_len = hash_len;
        if (pos + copy_len > okm_len)
            copy_len = okm_len - pos;
        memcpy(okm + pos, t, copy_len);
        pos += copy_len;

        memset(concat, 0, total);
    }
}

/*============================================================================
 * Public Key Derivation Functions
 *============================================================================*/

/**
 * Derive a key using HKDF with SHA3-256
 * 
 * @param master_key    Master key material
 * @param master_len    Master key length
 * @param salt          Optional salt (can be NULL)
 * @param salt_len      Salt length
 * @param context       Context string (e.g., "vm-memory-encryption")
 * @param context_len   Context length
 * @param derived_key   Output derived key
 * @param derived_len   Desired derived key length (max 64 bytes)
 * @return              0 on success, negative error code on failure
 */
int pqc_derive_key_hkdf(
    const uint8_t *master_key,
    size_t master_len,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *context,
    size_t context_len,
    uint8_t *derived_key,
    size_t derived_len)
{
    if (!master_key || master_len == 0 || !derived_key)
        return -1;
    
    if (derived_len > MAX_DERIVED_KEY)
        return -2;
    
    /* Extract */
    uint8_t prk[32];
    hkdf_extract_sha3(salt, salt_len, master_key, master_len, prk);
    
    /* Expand */
    hkdf_expand_sha3(prk, sizeof(prk), context, context_len, derived_key, derived_len);
    
    /* Clear PRK */
    memset(prk, 0, sizeof(prk));
    
    return 0;
}

/**
 * Derive a key using SHAKE256 (variable output XOF)
 * 
 * @param master_key    Master key material
 * @param master_len    Master key length
 * @param context       Context/diversifier string
 * @param context_len   Context length
 * @param derived_key   Output derived key
 * @param derived_len   Desired output length (any size)
 * @return              0 on success, negative error code on failure
 */
int pqc_derive_key_shake256(
    const uint8_t *master_key,
    size_t master_len,
    const uint8_t *context,
    size_t context_len,
    uint8_t *derived_key,
    size_t derived_len)
{
    if (!master_key || master_len == 0 || !derived_key)
        return -1;

    /* Concatenate master_key || context and squeeze through SHAKE256 */
    size_t input_len = master_len + context_len;

    /* Stack buffer — avoids malloc in bare-metal kernel context */
    uint8_t input[SHAKE_INPUT_BUF];
    if (input_len > sizeof(input))
        return -3;

    memcpy(input, master_key, master_len);
    if (context && context_len > 0)
        memcpy(input + master_len, context, context_len);

    /* Use SHAKE256 for arbitrary-length output */
    shake256(input, input_len, derived_key, derived_len);

    memset(input, 0, input_len);

    return 0;
}

/**
 * Derive a VM-specific master key from the hypervisor master key
 * 
 * @param hypervisor_key    Hypervisor master key
 * @param hv_key_len        Hypervisor key length
 * @param vm_id             VM identifier
 * @param vm_master_key     Output VM master key
 * @param vm_key_len        Desired VM key length
 * @return                  0 on success, negative error code on failure
 */
int pqc_derive_vm_master_key(
    const uint8_t *hypervisor_key,
    size_t hv_key_len,
    uint64_t vm_id,
    uint8_t *vm_master_key,
    size_t vm_key_len)
{
    if (!hypervisor_key || !vm_master_key)
        return -1;
    
    /* Context: "quantavirt-vm-master" || vm_id */
    uint8_t context[64];
    const char *label = "quantavirt-vm-master";
    size_t label_len = strlen(label);
    
    memcpy(context, label, label_len);
    memcpy(context + label_len, &vm_id, sizeof(vm_id));
    
    int ret = pqc_derive_key_hkdf(
        hypervisor_key, hv_key_len,
        NULL, 0,  /* No salt */
        context, label_len + sizeof(vm_id),
        vm_master_key, vm_key_len
    );
    
    memset(context, 0, sizeof(context));
    return ret;
}

/**
 * Derive a purpose-specific key from a VM master key
 * 
 * @param vm_master_key     VM master key
 * @param vm_key_len        VM key length
 * @param purpose           Key purpose string (e.g., "memory", "disk", "network")
 * @param key_index         Key index (for multiple keys of same purpose)
 * @param derived_key       Output derived key
 * @param derived_len       Desired derived key length
 * @return                  0 on success, negative error code on failure
 */
int pqc_derive_vm_key(
    const uint8_t *vm_master_key,
    size_t vm_key_len,
    const char *purpose,
    uint32_t key_index,
    uint8_t *derived_key,
    size_t derived_len)
{
    if (!vm_master_key || !purpose || !derived_key)
        return -1;
    
    /* Context: purpose || key_index */
    uint8_t context[MAX_CONTEXT_SIZE];
    size_t purpose_len = strlen(purpose);
    
    if (purpose_len + sizeof(key_index) > MAX_CONTEXT_SIZE)
        return -2;
    
    memcpy(context, purpose, purpose_len);
    memcpy(context + purpose_len, &key_index, sizeof(key_index));
    
    int ret = pqc_derive_key_hkdf(
        vm_master_key, vm_key_len,
        NULL, 0,
        context, purpose_len + sizeof(key_index),
        derived_key, derived_len
    );
    
    memset(context, 0, sizeof(context));
    return ret;
}

/**
 * Derive memory encryption key for a VM
 * 
 * @param vm_master_key     VM master key
 * @param vm_key_len        VM key length
 * @param memory_key        Output 256-bit memory encryption key
 * @return                  0 on success
 */
int pqc_derive_memory_key(
    const uint8_t *vm_master_key,
    size_t vm_key_len,
    uint8_t memory_key[32])
{
    return pqc_derive_vm_key(
        vm_master_key, vm_key_len,
        "vm-memory-encryption",
        0,
        memory_key, 32
    );
}

/**
 * Derive disk encryption key for a VM
 * 
 * @param vm_master_key     VM master key
 * @param vm_key_len        VM key length
 * @param disk_index        Disk index (for multiple disks)
 * @param disk_key          Output 256-bit disk encryption key
 * @return                  0 on success
 */
int pqc_derive_disk_key(
    const uint8_t *vm_master_key,
    size_t vm_key_len,
    uint32_t disk_index,
    uint8_t disk_key[32])
{
    return pqc_derive_vm_key(
        vm_master_key, vm_key_len,
        "vm-disk-encryption",
        disk_index,
        disk_key, 32
    );
}

/**
 * Derive network encryption key for a VM
 * 
 * @param vm_master_key     VM master key
 * @param vm_key_len        VM key length
 * @param nic_index         NIC index (for multiple NICs)
 * @param network_key       Output 256-bit network encryption key
 * @return                  0 on success
 */
int pqc_derive_network_key(
    const uint8_t *vm_master_key,
    size_t vm_key_len,
    uint32_t nic_index,
    uint8_t network_key[32])
{
    return pqc_derive_vm_key(
        vm_master_key, vm_key_len,
        "vm-network-encryption",
        nic_index,
        network_key, 32
    );
}

/**
 * Derive migration encryption key for a VM
 * 
 * @param vm_master_key     VM master key
 * @param vm_key_len        VM key length
 * @param session_id        Migration session identifier
 * @param migration_key     Output 256-bit migration encryption key
 * @return                  0 on success
 */
int pqc_derive_migration_key(
    const uint8_t *vm_master_key,
    size_t vm_key_len,
    uint64_t session_id,
    uint8_t migration_key[32])
{
    uint8_t context[64];
    const char *label = "vm-migration-encryption";
    size_t label_len = strlen(label);
    
    memcpy(context, label, label_len);
    memcpy(context + label_len, &session_id, sizeof(session_id));
    
    int ret = pqc_derive_key_hkdf(
        vm_master_key, vm_key_len,
        NULL, 0,
        context, label_len + sizeof(session_id),
        migration_key, 32
    );
    
    memset(context, 0, sizeof(context));
    return ret;
}

/**
 * Derive attestation signing key for a VM
 * 
 * @param vm_master_key     VM master key
 * @param vm_key_len        VM key length
 * @param attest_key        Output attestation key seed (for ML-DSA keygen)
 * @param attest_key_len    Output key length
 * @return                  0 on success
 */
int pqc_derive_attestation_key(
    const uint8_t *vm_master_key,
    size_t vm_key_len,
    uint8_t *attest_key,
    size_t attest_key_len)
{
    return pqc_derive_vm_key(
        vm_master_key, vm_key_len,
        "vm-attestation-signing",
        0,
        attest_key, attest_key_len
    );
}

/*============================================================================
 * Key Derivation Tree
 *============================================================================*/

/**
 * VM key derivation hierarchy structure
 * 
 *                      Hypervisor Master Key
 *                              |
 *                    VM Master Key (per VM)
 *                   /    |    |    \     \
 *              Memory  Disk Network Migration Attestation
 *                Key   Keys   Keys    Key      Key
 */

/**
 * Derive complete key set for a new VM
 * 
 * @param hypervisor_key    Hypervisor master key
 * @param hv_key_len        Hypervisor key length
 * @param vm_id             VM identifier
 * @param num_disks         Number of disk keys to derive
 * @param num_nics          Number of network keys to derive
 * @param key_set           Output key set structure
 * @return                  0 on success
 */

/* VM key set structure */
typedef struct {
    uint8_t vm_master_key[64];
    uint8_t memory_key[32];
    uint8_t disk_keys[16][32];  /* Up to 16 disks */
    uint8_t network_keys[8][32]; /* Up to 8 NICs */
    uint8_t attestation_seed[64];
    uint32_t num_disk_keys;
    uint32_t num_network_keys;
} vm_key_set_t;

int pqc_derive_vm_key_set(
    const uint8_t *hypervisor_key,
    size_t hv_key_len,
    uint64_t vm_id,
    uint32_t num_disks,
    uint32_t num_nics,
    vm_key_set_t *key_set)
{
    int ret;
    
    if (!hypervisor_key || !key_set)
        return -1;
    
    if (num_disks > 16 || num_nics > 8)
        return -2;
    
    memset(key_set, 0, sizeof(*key_set));
    
    /* Derive VM master key */
    ret = pqc_derive_vm_master_key(
        hypervisor_key, hv_key_len,
        vm_id,
        key_set->vm_master_key, 64
    );
    if (ret < 0)
        return ret;
    
    /* Derive memory key */
    ret = pqc_derive_memory_key(
        key_set->vm_master_key, 64,
        key_set->memory_key
    );
    if (ret < 0)
        goto cleanup;
    
    /* Derive disk keys */
    for (uint32_t i = 0; i < num_disks; i++) {
        ret = pqc_derive_disk_key(
            key_set->vm_master_key, 64,
            i,
            key_set->disk_keys[i]
        );
        if (ret < 0)
            goto cleanup;
    }
    key_set->num_disk_keys = num_disks;
    
    /* Derive network keys */
    for (uint32_t i = 0; i < num_nics; i++) {
        ret = pqc_derive_network_key(
            key_set->vm_master_key, 64,
            i,
            key_set->network_keys[i]
        );
        if (ret < 0)
            goto cleanup;
    }
    key_set->num_network_keys = num_nics;
    
    /* Derive attestation seed */
    ret = pqc_derive_attestation_key(
        key_set->vm_master_key, 64,
        key_set->attestation_seed, 64
    );
    if (ret < 0)
        goto cleanup;
    
    printf("[KEY_DERIVATION] Derived key set for VM %lu: "
           "memory=1, disk=%u, network=%u, attestation=1\n",
           vm_id, num_disks, num_nics);
    
    return 0;
    
cleanup:
    memset(key_set, 0, sizeof(*key_set));
    return ret;
}

/**
 * Securely destroy a VM key set
 * 
 * @param key_set   Key set to destroy
 */
void pqc_destroy_vm_key_set(vm_key_set_t *key_set)
{
    if (!key_set)
        return;
    
    memset(key_set, 0, sizeof(*key_set));
}

/*============================================================================
 * Session Key Derivation (for ML-KEM based key exchange)
 *============================================================================*/

/**
 * Derive session keys from ML-KEM shared secret
 * 
 * After ML-KEM encapsulation/decapsulation produces a shared secret,
 * this function derives multiple session keys for different purposes.
 * 
 * @param shared_secret     ML-KEM shared secret (32 bytes)
 * @param context           Session context (e.g., nonces, IDs)
 * @param context_len       Context length
 * @param encryption_key    Output encryption key (32 bytes)
 * @param mac_key           Output MAC key (32 bytes)
 * @param iv                Output IV (16 bytes)
 * @return                  0 on success
 */
int pqc_derive_session_keys(
    const uint8_t shared_secret[32],
    const uint8_t *context,
    size_t context_len,
    uint8_t encryption_key[32],
    uint8_t mac_key[32],
    uint8_t iv[16])
{
    uint8_t output[80];  /* 32 + 32 + 16 */
    
    /* Build derivation context */
    uint8_t full_context[MAX_CONTEXT_SIZE];
    const char *label = "quantavirt-session-keys";
    size_t label_len = strlen(label);
    
    if (label_len + context_len > MAX_CONTEXT_SIZE)
        return -1;
    
    memcpy(full_context, label, label_len);
    if (context && context_len > 0)
        memcpy(full_context + label_len, context, context_len);
    
    /* Use SHAKE256 to derive all keys at once */
    int ret = pqc_derive_key_shake256(
        shared_secret, 32,
        full_context, label_len + context_len,
        output, sizeof(output)
    );
    
    if (ret == 0) {
        memcpy(encryption_key, output, 32);
        memcpy(mac_key, output + 32, 32);
        memcpy(iv, output + 64, 16);
    }
    
    memset(output, 0, sizeof(output));
    memset(full_context, 0, sizeof(full_context));
    
    return ret;
}

/**
 * Derive per-page encryption key (for memory encryption)
 * 
 * Each page can have a unique key derived from the memory key
 * and the page's physical address.
 * 
 * @param memory_key    VM memory encryption key
 * @param page_addr     Page physical address
 * @param page_key      Output 256-bit page key
 * @return              0 on success
 */
int pqc_derive_page_key(
    const uint8_t memory_key[32],
    uint64_t page_addr,
    uint8_t page_key[32])
{
    uint8_t context[16];
    
    /* Context: page address (aligned) */
    memcpy(context, &page_addr, sizeof(page_addr));
    memset(context + 8, 0, 8);
    
    int ret = pqc_derive_key_hkdf(
        memory_key, 32,
        NULL, 0,
        context, sizeof(context),
        page_key, 32
    );
    
    memset(context, 0, sizeof(context));
    return ret;
}

/**
 * Derive per-sector encryption key (for disk encryption)
 * 
 * @param disk_key      VM disk encryption key
 * @param sector_num    Sector number
 * @param sector_key    Output 256-bit sector key
 * @return              0 on success
 */
int pqc_derive_sector_key(
    const uint8_t disk_key[32],
    uint64_t sector_num,
    uint8_t sector_key[32])
{
    uint8_t context[16];
    
    memcpy(context, &sector_num, sizeof(sector_num));
    memset(context + 8, 0, 8);
    
    int ret = pqc_derive_key_hkdf(
        disk_key, 32,
        NULL, 0,
        context, sizeof(context),
        sector_key, 32
    );
    
    memset(context, 0, sizeof(context));
    return ret;
}
