/* ===========================================================================
 * QuantaVirt Hypervisor - VM Measurement Chain
 * File: security/attestation/vm_measurement.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VM measurement chain using SHA-3 hashing. Measures boot images, kernel,
 * and initrd. Provides TPM PCR extend operations and maintains a structured
 * measurement event log.
 *
 * Reference: TCG PC Client Platform Firmware Profile Specification
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VM_MEASURE_MAX_PCRS         24
#define VM_MEASURE_DIGEST_SIZE      SHA3_256_DIGEST_SIZE
#define VM_MEASURE_MAX_EVENTS       256
#define VM_MEASURE_MAX_DESC_LEN     128
#define VM_MEASURE_MAGIC            0x564D4D53  /* "VMMS" */
#define VM_MEASURE_VERSION          1
#define VM_MEASURE_MAX_VMS          64

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Measurement component types
 */
typedef enum {
    VM_COMP_BIOS            = 0,
    VM_COMP_BOOTLOADER      = 1,
    VM_COMP_KERNEL          = 2,
    VM_COMP_INITRD          = 3,
    VM_COMP_CMDLINE         = 4,
    VM_COMP_DTB             = 5,
    VM_COMP_FIRMWARE        = 6,
    VM_COMP_MODULE          = 7,
    VM_COMP_CONFIG          = 8,
    VM_COMP_RUNTIME         = 9,
    VM_COMP_CUSTOM          = 10,
} vm_component_type_t;

/**
 * Measurement event log entry
 */
typedef struct {
    uint32_t                event_id;
    uint32_t                pcr_index;
    vm_component_type_t     component;
    uint8_t                 digest[VM_MEASURE_DIGEST_SIZE];
    uint8_t                 extend_value[VM_MEASURE_DIGEST_SIZE];
    uint64_t                timestamp;
    uint64_t                data_size;
    char                    description[VM_MEASURE_MAX_DESC_LEN];
} vm_measure_event_t;

/**
 * PCR bank (set of PCR values)
 */
typedef struct {
    uint8_t     value[VM_MEASURE_DIGEST_SIZE];
    uint32_t    extend_count;
    bool        locked;
} vm_pcr_t;

/**
 * Per-VM measurement context
 */
typedef struct {
    uint32_t                vm_id;
    bool                    active;
    bool                    finalized;
    vm_pcr_t                pcrs[VM_MEASURE_MAX_PCRS];
    vm_measure_event_t      events[VM_MEASURE_MAX_EVENTS];
    uint32_t                event_count;
    uint32_t                next_event_id;
    uint8_t                 chain_hash[VM_MEASURE_DIGEST_SIZE];
    uint64_t                created;
    uint64_t                last_measurement;
} vm_measure_vm_ctx_t;

/**
 * Global measurement context
 */
typedef struct {
    bool                    initialized;
    vm_measure_vm_ctx_t     vms[VM_MEASURE_MAX_VMS];
    uint32_t                vm_count;
    uint64_t                total_measurements;
    uint64_t                total_extends;
} vm_measure_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static vm_measure_ctx_t *g_vm_measure_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

/**
 * Find VM measurement context by VM ID
 */
static vm_measure_vm_ctx_t *vm_measure_find_vm(uint32_t vm_id)
{
    uint32_t i;

    if (!g_vm_measure_ctx)
        return NULL;

    for (i = 0; i < g_vm_measure_ctx->vm_count; i++) {
        if (g_vm_measure_ctx->vms[i].vm_id == vm_id &&
            g_vm_measure_ctx->vms[i].active)
            return &g_vm_measure_ctx->vms[i];
    }

    return NULL;
}

/**
 * Get current timestamp
 */
static uint64_t vm_measure_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * PCR extend operation: PCR[i] = SHA3-256(PCR[i] || digest)
 */
static int vm_measure_pcr_extend_internal(vm_pcr_t *pcr,
                                           const uint8_t digest[VM_MEASURE_DIGEST_SIZE])
{
    sha3_ctx_t ctx;

    if (!pcr || !digest)
        return -EINVAL;

    if (pcr->locked)
        return -EPERM;

    sha3_256_init(&ctx);
    sha3_update(&ctx, pcr->value, VM_MEASURE_DIGEST_SIZE);
    sha3_update(&ctx, digest, VM_MEASURE_DIGEST_SIZE);
    sha3_final(&ctx, pcr->value);

    pcr->extend_count++;
    return 0;
}

/**
 * Update the measurement chain hash
 */
static void vm_measure_update_chain(vm_measure_vm_ctx_t *vm_ctx,
                                     const uint8_t digest[VM_MEASURE_DIGEST_SIZE])
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, vm_ctx->chain_hash, VM_MEASURE_DIGEST_SIZE);
    sha3_update(&ctx, digest, VM_MEASURE_DIGEST_SIZE);
    sha3_final(&ctx, vm_ctx->chain_hash);
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the VM measurement subsystem
 *
 * @return 0 on success, negative on error
 */
int vm_measure_init(void)
{
    if (g_vm_measure_ctx) {
        pr_warn("vm_measure: already initialized\n");
        return -EALREADY;
    }

    g_vm_measure_ctx = kzalloc(sizeof(vm_measure_ctx_t), 0);
    if (!g_vm_measure_ctx) {
        pr_err("vm_measure: failed to allocate context\n");
        return -ENOMEM;
    }

    g_vm_measure_ctx->initialized = true;
    pr_info("vm_measure: initialized with %d PCRs per VM\n",
            VM_MEASURE_MAX_PCRS);
    return 0;
}

/**
 * Shutdown the VM measurement subsystem
 */
void vm_measure_shutdown(void)
{
    if (!g_vm_measure_ctx)
        return;

    crypto_secure_zero(g_vm_measure_ctx, sizeof(vm_measure_ctx_t));
    kfree(g_vm_measure_ctx);
    g_vm_measure_ctx = NULL;

    pr_info("vm_measure: shutdown complete\n");
}

/**
 * Initialize measurement context for a VM
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int vm_measure_vm_init(uint32_t vm_id)
{
    vm_measure_vm_ctx_t *vm_ctx;
    uint32_t i;

    if (!g_vm_measure_ctx || !g_vm_measure_ctx->initialized)
        return -EINVAL;

    if (vm_measure_find_vm(vm_id)) {
        pr_warn("vm_measure: VM %u already initialized\n", vm_id);
        return -EALREADY;
    }

    if (g_vm_measure_ctx->vm_count >= VM_MEASURE_MAX_VMS) {
        pr_err("vm_measure: maximum VMs reached\n");
        return -ENOSPC;
    }

    vm_ctx = &g_vm_measure_ctx->vms[g_vm_measure_ctx->vm_count];
    crypto_secure_zero(vm_ctx, sizeof(vm_measure_vm_ctx_t));

    vm_ctx->vm_id = vm_id;
    vm_ctx->active = true;
    vm_ctx->next_event_id = 1;
    vm_ctx->created = vm_measure_get_timestamp();

    /* Initialize all PCRs to zero (standard initial value) */
    for (i = 0; i < VM_MEASURE_MAX_PCRS; i++) {
        crypto_secure_zero(vm_ctx->pcrs[i].value, VM_MEASURE_DIGEST_SIZE);
        vm_ctx->pcrs[i].extend_count = 0;
        vm_ctx->pcrs[i].locked = false;
    }

    g_vm_measure_ctx->vm_count++;
    pr_info("vm_measure: initialized measurement for VM %u\n", vm_id);
    return 0;
}

/**
 * Destroy measurement context for a VM
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int vm_measure_vm_destroy(uint32_t vm_id)
{
    vm_measure_vm_ctx_t *vm_ctx;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    crypto_secure_zero(vm_ctx, sizeof(vm_measure_vm_ctx_t));
    pr_info("vm_measure: destroyed measurement context for VM %u\n", vm_id);
    return 0;
}

/* ===========================================================================
 * Component Measurement
 * ===========================================================================
 */

/**
 * Measure a VM component (boot image, kernel, initrd, etc.)
 *
 * Computes SHA3-256 hash of the component data and records it in
 * the measurement event log.
 *
 * @param vm_id         VM identifier
 * @param component     Component type
 * @param data          Component data to measure
 * @param data_len      Length of data
 * @param pcr_index     PCR index to extend with measurement
 * @param description   Human-readable description
 * @return              0 on success, negative on error
 */
int vm_measure_component(uint32_t vm_id, vm_component_type_t component,
                          const uint8_t *data, size_t data_len,
                          uint32_t pcr_index, const char *description)
{
    vm_measure_vm_ctx_t *vm_ctx;
    vm_measure_event_t *event;
    uint8_t digest[VM_MEASURE_DIGEST_SIZE];
    int ret;

    if (!g_vm_measure_ctx || !g_vm_measure_ctx->initialized)
        return -EINVAL;

    if (!data || data_len == 0)
        return -EINVAL;

    if (pcr_index >= VM_MEASURE_MAX_PCRS)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx) {
        pr_err("vm_measure: VM %u not found\n", vm_id);
        return -ENOENT;
    }

    if (vm_ctx->finalized) {
        pr_err("vm_measure: VM %u measurements finalized\n", vm_id);
        return -EPERM;
    }

    if (vm_ctx->event_count >= VM_MEASURE_MAX_EVENTS) {
        pr_err("vm_measure: event log full for VM %u\n", vm_id);
        return -ENOSPC;
    }

    /* Compute SHA3-256 hash of the component */
    sha3_256(data, data_len, digest);

    /* Extend the PCR */
    ret = vm_measure_pcr_extend_internal(&vm_ctx->pcrs[pcr_index], digest);
    if (ret != 0) {
        pr_err("vm_measure: PCR extend failed for VM %u PCR %u\n",
               vm_id, pcr_index);
        return ret;
    }

    /* Record event */
    event = &vm_ctx->events[vm_ctx->event_count];
    crypto_secure_zero(event, sizeof(vm_measure_event_t));

    event->event_id = vm_ctx->next_event_id++;
    event->pcr_index = pcr_index;
    event->component = component;
    event->timestamp = vm_measure_get_timestamp();
    event->data_size = data_len;
    memcpy(event->digest, digest, VM_MEASURE_DIGEST_SIZE);
    memcpy(event->extend_value, vm_ctx->pcrs[pcr_index].value,
           VM_MEASURE_DIGEST_SIZE);

    if (description) {
        size_t desc_len = strlen(description);
        if (desc_len >= VM_MEASURE_MAX_DESC_LEN)
            desc_len = VM_MEASURE_MAX_DESC_LEN - 1;
        memcpy(event->description, description, desc_len);
        event->description[desc_len] = '\0';
    }

    vm_ctx->event_count++;
    vm_ctx->last_measurement = event->timestamp;

    /* Update chain hash */
    vm_measure_update_chain(vm_ctx, digest);

    g_vm_measure_ctx->total_measurements++;

    pr_debug("vm_measure: VM %u measured component type=%d pcr=%u size=%zu\n",
             vm_id, component, pcr_index, data_len);
    return 0;
}

/**
 * Extend a PCR with a pre-computed digest
 *
 * @param vm_id         VM identifier
 * @param pcr_index     PCR index to extend
 * @param digest        SHA3-256 digest to extend with
 * @param description   Description for event log
 * @return              0 on success, negative on error
 */
int vm_measure_extend_pcr(uint32_t vm_id, uint32_t pcr_index,
                           const uint8_t digest[VM_MEASURE_DIGEST_SIZE],
                           const char *description)
{
    vm_measure_vm_ctx_t *vm_ctx;
    vm_measure_event_t *event;
    int ret;

    if (!g_vm_measure_ctx || !g_vm_measure_ctx->initialized)
        return -EINVAL;

    if (!digest)
        return -EINVAL;

    if (pcr_index >= VM_MEASURE_MAX_PCRS)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    if (vm_ctx->finalized)
        return -EPERM;

    /* Extend the PCR */
    ret = vm_measure_pcr_extend_internal(&vm_ctx->pcrs[pcr_index], digest);
    if (ret != 0)
        return ret;

    /* Record event if space available */
    if (vm_ctx->event_count < VM_MEASURE_MAX_EVENTS) {
        event = &vm_ctx->events[vm_ctx->event_count];
        crypto_secure_zero(event, sizeof(vm_measure_event_t));

        event->event_id = vm_ctx->next_event_id++;
        event->pcr_index = pcr_index;
        event->component = VM_COMP_CUSTOM;
        event->timestamp = vm_measure_get_timestamp();
        memcpy(event->digest, digest, VM_MEASURE_DIGEST_SIZE);
        memcpy(event->extend_value, vm_ctx->pcrs[pcr_index].value,
               VM_MEASURE_DIGEST_SIZE);

        if (description) {
            size_t desc_len = strlen(description);
            if (desc_len >= VM_MEASURE_MAX_DESC_LEN)
                desc_len = VM_MEASURE_MAX_DESC_LEN - 1;
            memcpy(event->description, description, desc_len);
        }

        vm_ctx->event_count++;
    }

    vm_measure_update_chain(vm_ctx, digest);
    g_vm_measure_ctx->total_extends++;

    pr_debug("vm_measure: VM %u extended PCR %u\n", vm_id, pcr_index);
    return 0;
}

/* ===========================================================================
 * PCR Operations
 * ===========================================================================
 */

/**
 * Read a PCR value
 *
 * @param vm_id         VM identifier
 * @param pcr_index     PCR index to read
 * @param value         Output: PCR value
 * @return              0 on success, negative on error
 */
int vm_measure_read_pcr(uint32_t vm_id, uint32_t pcr_index,
                         uint8_t value[VM_MEASURE_DIGEST_SIZE])
{
    vm_measure_vm_ctx_t *vm_ctx;

    if (!g_vm_measure_ctx || !g_vm_measure_ctx->initialized)
        return -EINVAL;

    if (!value || pcr_index >= VM_MEASURE_MAX_PCRS)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    memcpy(value, vm_ctx->pcrs[pcr_index].value, VM_MEASURE_DIGEST_SIZE);
    return 0;
}

/**
 * Lock a PCR to prevent further extends
 *
 * @param vm_id         VM identifier
 * @param pcr_index     PCR index to lock
 * @return              0 on success, negative on error
 */
int vm_measure_lock_pcr(uint32_t vm_id, uint32_t pcr_index)
{
    vm_measure_vm_ctx_t *vm_ctx;

    if (!g_vm_measure_ctx || !g_vm_measure_ctx->initialized)
        return -EINVAL;

    if (pcr_index >= VM_MEASURE_MAX_PCRS)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    vm_ctx->pcrs[pcr_index].locked = true;
    pr_debug("vm_measure: VM %u locked PCR %u\n", vm_id, pcr_index);
    return 0;
}

/**
 * Finalize measurements (no more extends allowed)
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int vm_measure_finalize(uint32_t vm_id)
{
    vm_measure_vm_ctx_t *vm_ctx;
    uint32_t i;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    /* Lock all PCRs */
    for (i = 0; i < VM_MEASURE_MAX_PCRS; i++)
        vm_ctx->pcrs[i].locked = true;

    vm_ctx->finalized = true;
    pr_info("vm_measure: finalized measurements for VM %u (%u events)\n",
            vm_id, vm_ctx->event_count);
    return 0;
}

/* ===========================================================================
 * Event Log
 * ===========================================================================
 */

/**
 * Get the measurement event log for a VM
 *
 * @param vm_id         VM identifier
 * @param events        Output: event array
 * @param max_events    Maximum events to return
 * @param count         Output: actual number of events
 * @return              0 on success, negative on error
 */
int vm_measure_get_log(uint32_t vm_id, vm_measure_event_t *events,
                        uint32_t max_events, uint32_t *count)
{
    vm_measure_vm_ctx_t *vm_ctx;
    uint32_t copy_count;

    if (!g_vm_measure_ctx || !g_vm_measure_ctx->initialized)
        return -EINVAL;

    if (!events || !count)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    copy_count = vm_ctx->event_count;
    if (copy_count > max_events)
        copy_count = max_events;

    memcpy(events, vm_ctx->events, copy_count * sizeof(vm_measure_event_t));
    *count = copy_count;

    return 0;
}

/**
 * Get the overall measurement chain hash for a VM
 *
 * @param vm_id     VM identifier
 * @param hash      Output: chain hash
 * @return          0 on success, negative on error
 */
int vm_measure_get_chain_hash(uint32_t vm_id,
                               uint8_t hash[VM_MEASURE_DIGEST_SIZE])
{
    vm_measure_vm_ctx_t *vm_ctx;

    if (!hash)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    memcpy(hash, vm_ctx->chain_hash, VM_MEASURE_DIGEST_SIZE);
    return 0;
}

/**
 * Compute composite digest of all PCRs for a VM
 *
 * @param vm_id             VM identifier
 * @param pcr_select        Bitmask of PCRs to include
 * @param composite_digest  Output: composite digest
 * @return                  0 on success, negative on error
 */
int vm_measure_composite_digest(uint32_t vm_id, uint32_t pcr_select,
                                 uint8_t composite_digest[VM_MEASURE_DIGEST_SIZE])
{
    vm_measure_vm_ctx_t *vm_ctx;
    sha3_ctx_t ctx;
    uint32_t i;

    if (!composite_digest)
        return -EINVAL;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    sha3_256_init(&ctx);

    for (i = 0; i < VM_MEASURE_MAX_PCRS; i++) {
        if (pcr_select & (1u << i))
            sha3_update(&ctx, vm_ctx->pcrs[i].value, VM_MEASURE_DIGEST_SIZE);
    }

    sha3_final(&ctx, composite_digest);
    return 0;
}

/**
 * Replay event log and verify against current PCR values
 *
 * @param vm_id     VM identifier
 * @return          0 if consistent, negative on error or mismatch
 */
int vm_measure_verify_log(uint32_t vm_id)
{
    vm_measure_vm_ctx_t *vm_ctx;
    vm_pcr_t replay_pcrs[VM_MEASURE_MAX_PCRS];
    uint32_t i;
    int ret;

    vm_ctx = vm_measure_find_vm(vm_id);
    if (!vm_ctx)
        return -ENOENT;

    /* Initialize replay PCRs to zero */
    crypto_secure_zero(replay_pcrs, sizeof(replay_pcrs));

    /* Replay all events */
    for (i = 0; i < vm_ctx->event_count; i++) {
        vm_measure_event_t *evt = &vm_ctx->events[i];

        if (evt->pcr_index >= VM_MEASURE_MAX_PCRS) {
            pr_err("vm_measure: invalid PCR index in event %u\n", i);
            return -EINVAL;
        }

        ret = vm_measure_pcr_extend_internal(&replay_pcrs[evt->pcr_index],
                                              evt->digest);
        if (ret != 0)
            return ret;
    }

    /* Compare replayed values with actual PCR values */
    for (i = 0; i < VM_MEASURE_MAX_PCRS; i++) {
        if (crypto_secure_compare(replay_pcrs[i].value,
                                  vm_ctx->pcrs[i].value,
                                  VM_MEASURE_DIGEST_SIZE) != 0) {
            pr_err("vm_measure: PCR %u mismatch after replay for VM %u\n",
                   i, vm_id);
            return -EINVAL;
        }
    }

    pr_debug("vm_measure: event log verification passed for VM %u\n", vm_id);
    return 0;
}
