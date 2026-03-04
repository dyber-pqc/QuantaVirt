/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VM Attestation
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Post-quantum cryptographic attestation for VMs using ML-DSA signatures.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/vm.h>
#include <quantavirt/log.h>
#include <pqc/quac100.h>
#include <pqc/mldsa.h>
#include <pqc/crypto.h>

/* VM attestation context */
struct vm_attestation_context {
    /* VM identification */
    uint32_t vm_id;
    
    /* ML-DSA signing keys */
    struct mldsa_keypair signing_keys;
    enum mldsa_variant variant;
    
    /* Measurements */
    uint8_t measurements[64];       /* SHA3-512 hash of VM state */
    bool measurements_valid;
    
    /* Attestation quote */
    uint8_t quote[MLDSA87_SIGNATURE_SIZE];
    size_t quote_len;
    uint64_t quote_timestamp;
    uint8_t quote_nonce[32];
    
    /* Statistics */
    atomic64_t quotes_generated;
    atomic64_t verifications;
};

/* External QUAC100 operations */
extern int quac100_mldsa_keygen(struct quac100_device *dev,
                                enum mldsa_variant variant,
                                struct mldsa_keypair *keypair);
extern int quac100_mldsa_sign(struct quac100_device *dev,
                              enum mldsa_variant variant,
                              const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                              uint8_t *sig, size_t *sig_len);
extern int quac100_mldsa_verify(struct quac100_device *dev,
                                enum mldsa_variant variant,
                                const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len);

/* Initialize VM attestation */
int vm_attestation_init(struct vm *vm, enum mldsa_variant variant)
{
    struct quac100_device *dev;
    struct vm_attestation_context *ctx;
    int ret;
    
    if (!vm)
        return -EINVAL;
    
    /* Get QUAC100 device */
    dev = quac100_get_device();
    if (!dev) {
        pr_err("VM%u: QUAC100 not available for attestation\n", vm->vmid);
        return -ENODEV;
    }
    
    /* Allocate attestation context */
    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx)
        return -ENOMEM;
    
    ctx->vm_id = vm->vmid;
    ctx->variant = variant;
    
    /* Generate ML-DSA keypair */
    ret = quac100_mldsa_keygen(dev, variant, &ctx->signing_keys);
    if (ret) {
        pr_err("VM%u: Failed to generate attestation keys: %d\n",
               vm->vmid, ret);
        kfree(ctx);
        return ret;
    }
    
    vm->attestation_ctx = ctx;
    
    pr_info("VM%u: Attestation initialized with ML-DSA-%d\n",
            vm->vmid, variant);
    
    return 0;
}

/* Cleanup VM attestation */
void vm_attestation_cleanup(struct vm *vm)
{
    struct vm_attestation_context *ctx;
    
    if (!vm || !vm->attestation_ctx)
        return;
    
    ctx = vm->attestation_ctx;
    
    /* Securely erase signing keys */
    memset(&ctx->signing_keys, 0, sizeof(ctx->signing_keys));
    memset(ctx->measurements, 0, sizeof(ctx->measurements));
    memset(ctx->quote, 0, sizeof(ctx->quote));
    
    pr_info("VM%u: Attestation cleaned up (quotes=%llu)\n",
            vm->vmid, atomic64_read(&ctx->quotes_generated));
    
    kfree(ctx);
    vm->attestation_ctx = NULL;
}

/* Measure VM state */
static int measure_vm_state(struct vm *vm, uint8_t *measurements)
{
    struct quac100_device *dev;
    uint8_t *msg_buf;
    size_t msg_len;
    int ret;
    
    /* Get QUAC100 for SHA3-512 */
    dev = quac100_get_device();
    if (!dev)
        return -ENODEV;
    
    /* Build measurement message */
    msg_len = 4096;  /* Arbitrary size for VM state */
    msg_buf = kmalloc(msg_len, GFP_KERNEL);
    if (!msg_buf)
        return -ENOMEM;
    
    /* Include VM configuration */
    memcpy(msg_buf, &vm->config, sizeof(vm->config));
    
    /* Include memory layout */
    /* TODO: Add memory region measurements */
    
    /* Include device configuration */
    /* TODO: Add device measurements */
    
    /* Compute SHA3-512 hash using QUAC100 */
    ret = quac100_sha3_hash(dev, msg_buf, msg_len, measurements, 64);
    
    kfree(msg_buf);
    
    return ret;
}

/* Generate attestation quote */
int vm_attestation_generate_quote(struct vm *vm, const uint8_t *nonce,
                                   size_t nonce_len, uint8_t *quote,
                                   size_t *quote_len)
{
    struct quac100_device *dev;
    struct vm_attestation_context *ctx;
    uint8_t msg[128];  /* measurements + nonce + timestamp */
    size_t msg_len;
    uint64_t timestamp;
    int ret;
    
    if (!vm || !vm->attestation_ctx || !quote || !quote_len)
        return -EINVAL;
    
    ctx = vm->attestation_ctx;
    dev = quac100_get_device();
    if (!dev)
        return -ENODEV;
    
    /* Measure VM state */
    ret = measure_vm_state(vm, ctx->measurements);
    if (ret) {
        pr_err("VM%u: Failed to measure VM state: %d\n", vm->vmid, ret);
        return ret;
    }
    
    ctx->measurements_valid = true;
    
    /* Build message to sign: measurements || nonce || timestamp */
    msg_len = 0;
    memcpy(msg + msg_len, ctx->measurements, sizeof(ctx->measurements));
    msg_len += sizeof(ctx->measurements);
    
    if (nonce && nonce_len > 0) {
        if (nonce_len > sizeof(ctx->quote_nonce))
            nonce_len = sizeof(ctx->quote_nonce);
        memcpy(msg + msg_len, nonce, nonce_len);
        memcpy(ctx->quote_nonce, nonce, nonce_len);
        msg_len += nonce_len;
    }
    
    timestamp = get_jiffies_64();
    memcpy(msg + msg_len, &timestamp, sizeof(timestamp));
    msg_len += sizeof(timestamp);
    ctx->quote_timestamp = timestamp;
    
    /* Sign with ML-DSA */
    ret = quac100_mldsa_sign(dev, ctx->variant,
                             ctx->signing_keys.secret_key,
                             msg, msg_len,
                             ctx->quote, &ctx->quote_len);
    if (ret) {
        pr_err("VM%u: Failed to sign attestation quote: %d\n",
               vm->vmid, ret);
        return ret;
    }
    
    /* Copy quote to output */
    if (*quote_len < ctx->quote_len) {
        pr_err("VM%u: Quote buffer too small (%zu < %zu)\n",
               vm->vmid, *quote_len, ctx->quote_len);
        return -ENOSPC;
    }
    
    memcpy(quote, ctx->quote, ctx->quote_len);
    *quote_len = ctx->quote_len;
    
    atomic64_inc(&ctx->quotes_generated);
    
    pr_info("VM%u: Attestation quote generated (sig_len=%zu)\n",
            vm->vmid, ctx->quote_len);
    
    return 0;
}

/* Verify attestation quote */
int vm_attestation_verify_quote(struct vm *vm, const uint8_t *quote,
                                 size_t quote_len, const uint8_t *nonce,
                                 size_t nonce_len, bool *valid)
{
    struct quac100_device *dev;
    struct vm_attestation_context *ctx;
    uint8_t msg[128];
    size_t msg_len;
    int ret;
    
    if (!vm || !vm->attestation_ctx || !quote || !valid)
        return -EINVAL;
    
    ctx = vm->attestation_ctx;
    dev = quac100_get_device();
    if (!dev)
        return -ENODEV;
    
    /* Rebuild message */
    msg_len = 0;
    memcpy(msg + msg_len, ctx->measurements, sizeof(ctx->measurements));
    msg_len += sizeof(ctx->measurements);
    
    if (nonce && nonce_len > 0) {
        memcpy(msg + msg_len, nonce, nonce_len);
        msg_len += nonce_len;
    }
    
    memcpy(msg + msg_len, &ctx->quote_timestamp, sizeof(ctx->quote_timestamp));
    msg_len += sizeof(ctx->quote_timestamp);
    
    /* Verify signature */
    ret = quac100_mldsa_verify(dev, ctx->variant,
                               ctx->signing_keys.public_key,
                               msg, msg_len,
                               quote, quote_len);
    
    *valid = (ret == 0);
    
    if (*valid) {
        atomic64_inc(&ctx->verifications);
        pr_debug("VM%u: Attestation quote verified successfully\n", vm->vmid);
    } else {
        pr_warn("VM%u: Attestation quote verification failed: %d\n",
                vm->vmid, ret);
    }
    
    return 0;
}

/* Get attestation public key */
int vm_attestation_get_public_key(struct vm *vm, uint8_t *pk, size_t *pk_len)
{
    struct vm_attestation_context *ctx;
    size_t required_len;
    
    if (!vm || !vm->attestation_ctx || !pk || !pk_len)
        return -EINVAL;
    
    ctx = vm->attestation_ctx;
    
    /* Determine required length based on variant */
    switch (ctx->variant) {
    case MLDSA_44:
        required_len = MLDSA44_PUBLIC_KEY_SIZE;
        break;
    case MLDSA_65:
        required_len = MLDSA65_PUBLIC_KEY_SIZE;
        break;
    case MLDSA_87:
        required_len = MLDSA87_PUBLIC_KEY_SIZE;
        break;
    default:
        return -EINVAL;
    }
    
    if (*pk_len < required_len) {
        *pk_len = required_len;
        return -ENOSPC;
    }
    
    memcpy(pk, ctx->signing_keys.public_key, required_len);
    *pk_len = required_len;
    
    return 0;
}

/* Get measurements */
int vm_attestation_get_measurements(struct vm *vm, uint8_t *measurements,
                                     size_t *measurements_len)
{
    struct vm_attestation_context *ctx;
    
    if (!vm || !vm->attestation_ctx || !measurements || !measurements_len)
        return -EINVAL;
    
    ctx = vm->attestation_ctx;
    
    if (!ctx->measurements_valid)
        return -EINVAL;
    
    if (*measurements_len < sizeof(ctx->measurements)) {
        *measurements_len = sizeof(ctx->measurements);
        return -ENOSPC;
    }
    
    memcpy(measurements, ctx->measurements, sizeof(ctx->measurements));
    *measurements_len = sizeof(ctx->measurements);
    
    return 0;
}

/* Check if attestation is enabled */
bool vm_attestation_enabled(struct vm *vm)
{
    return vm && vm->attestation_ctx && vm->attestation_ctx->measurements_valid;
}

/* Get attestation statistics */
void vm_attestation_get_stats(struct vm *vm, struct vm_attestation_stats *stats)
{
    struct vm_attestation_context *ctx;
    
    if (!vm || !vm->attestation_ctx || !stats)
        return;
    
    ctx = vm->attestation_ctx;
    
    memset(stats, 0, sizeof(*stats));
    stats->quotes_generated = atomic64_read(&ctx->quotes_generated);
    stats->verifications = atomic64_read(&ctx->verifications);
    stats->variant = ctx->variant;
    stats->measurements_valid = ctx->measurements_valid;
    stats->last_quote_timestamp = ctx->quote_timestamp;
}
