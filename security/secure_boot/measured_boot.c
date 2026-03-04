/* ===========================================================================
 * QuantaVirt Hypervisor - Measured Boot Process
 * File: security/secure_boot/measured_boot.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements the measured boot process for the hypervisor platform. Records
 * measurements of each boot stage into a tamper-evident log with PCR extend
 * operations. Supports platform measurement of firmware, bootloader,
 * hypervisor core, and loaded modules.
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

#define MBOOT_MAX_PCRS          16
#define MBOOT_MAX_EVENTS        256
#define MBOOT_MAX_NAME_LEN      64
#define MBOOT_DIGEST_SIZE       SHA3_256_DIGEST_SIZE

/* Boot stage PCR assignments */
#define MBOOT_PCR_FIRMWARE      0       /* Platform firmware */
#define MBOOT_PCR_FIRMWARE_CFG  1       /* Firmware configuration */
#define MBOOT_PCR_BOOTLOADER    2       /* Bootloader code */
#define MBOOT_PCR_BOOTLOADER_CFG 3      /* Bootloader configuration */
#define MBOOT_PCR_HYPERVISOR    4       /* Hypervisor code */
#define MBOOT_PCR_HV_CONFIG     5       /* Hypervisor configuration */
#define MBOOT_PCR_MODULES       6       /* Loaded modules */
#define MBOOT_PCR_POLICY        7       /* Security policies */
#define MBOOT_PCR_RUNTIME       8       /* Runtime measurements */
#define MBOOT_PCR_PLATFORM      9       /* Platform identity */

/* Event types */
#define MBOOT_EVT_CODE_LOAD     0x01    /* Code image loaded */
#define MBOOT_EVT_CONFIG        0x02    /* Configuration applied */
#define MBOOT_EVT_AUTHORITY     0x03    /* Authority/certificate */
#define MBOOT_EVT_SEPARATOR     0x04    /* Stage boundary */
#define MBOOT_EVT_PLATFORM_ID   0x05    /* Platform identity */
#define MBOOT_EVT_POLICY        0x06    /* Security policy */
#define MBOOT_EVT_TABLE         0x07    /* ACPI/SMBIOS table */
#define MBOOT_EVT_MODULE        0x08    /* Runtime module */

/* Boot states */
#define MBOOT_STATE_INIT        0x00
#define MBOOT_STATE_FIRMWARE    0x01
#define MBOOT_STATE_BOOTLOADER  0x02
#define MBOOT_STATE_HYPERVISOR  0x03
#define MBOOT_STATE_RUNTIME     0x04
#define MBOOT_STATE_SEALED      0x05

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Platform Configuration Register (PCR)
 */
typedef struct {
    uint8_t     value[MBOOT_DIGEST_SIZE];
    uint32_t    extend_count;
    bool        locked;
} mboot_pcr_t;

/**
 * Measured boot event
 */
typedef struct {
    uint32_t    event_id;
    uint32_t    pcr_index;
    uint32_t    event_type;
    char        description[MBOOT_MAX_NAME_LEN];
    uint8_t     digest[MBOOT_DIGEST_SIZE];
    uint64_t    timestamp;
    uint32_t    boot_stage;
} mboot_event_t;

/**
 * Measured boot context
 */
typedef struct {
    bool            initialized;
    uint32_t        boot_state;
    mboot_pcr_t     pcrs[MBOOT_MAX_PCRS];
    mboot_event_t   events[MBOOT_MAX_EVENTS];
    uint32_t        event_count;
    uint32_t        next_event_id;
    uint8_t         log_digest[MBOOT_DIGEST_SIZE];
    bool            sealed;
    uint64_t        total_extends;
    uint64_t        total_events;
} mboot_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static mboot_ctx_t *g_mboot_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t mboot_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Extend a PCR: PCR[i] = SHA3-256(PCR[i] || digest)
 */
static int mboot_pcr_extend(uint32_t pcr_index, const uint8_t *digest)
{
    sha3_ctx_t ctx;
    mboot_pcr_t *pcr;

    if (pcr_index >= MBOOT_MAX_PCRS)
        return -EINVAL;

    pcr = &g_mboot_ctx->pcrs[pcr_index];

    if (pcr->locked) {
        pr_warn("measured_boot: PCR %u is locked\n", pcr_index);
        return -EPERM;
    }

    sha3_256_init(&ctx);
    sha3_update(&ctx, pcr->value, MBOOT_DIGEST_SIZE);
    sha3_update(&ctx, digest, MBOOT_DIGEST_SIZE);
    sha3_final(&ctx, pcr->value);

    pcr->extend_count++;
    g_mboot_ctx->total_extends++;

    return 0;
}

/**
 * Compute digest of data
 */
static int mboot_compute_digest(const uint8_t *data, size_t len,
                                 uint8_t *digest)
{
    crypto_sha3_256(data, len, digest);
    return 0;
}

/**
 * Update the running log digest
 */
static int mboot_update_log_digest(const mboot_event_t *event)
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, g_mboot_ctx->log_digest, MBOOT_DIGEST_SIZE);
    sha3_update(&ctx, event->digest, MBOOT_DIGEST_SIZE);
    sha3_update(&ctx, (const uint8_t *)&event->event_type,
                      sizeof(event->event_type));
    sha3_update(&ctx, (const uint8_t *)&event->pcr_index,
                      sizeof(event->pcr_index));
    sha3_final(&ctx, g_mboot_ctx->log_digest);

    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the measured boot subsystem
 *
 * @return  0 on success, negative on error
 */
int mboot_init(void)
{
    if (g_mboot_ctx) {
        pr_warn("measured_boot: already initialized\n");
        return -EALREADY;
    }

    g_mboot_ctx = kzalloc(sizeof(mboot_ctx_t), 0);
    if (!g_mboot_ctx) {
        pr_err("measured_boot: failed to allocate context\n");
        return -ENOMEM;
    }

    g_mboot_ctx->next_event_id = 1;
    g_mboot_ctx->boot_state = MBOOT_STATE_INIT;
    g_mboot_ctx->initialized = true;

    /* PCR values start at all zeros (already via kzalloc) */

    pr_info("measured_boot: initialized with %u PCRs\n", MBOOT_MAX_PCRS);
    return 0;
}

/**
 * Shutdown the measured boot subsystem
 */
void mboot_shutdown(void)
{
    if (!g_mboot_ctx)
        return;

    kfree(g_mboot_ctx);
    g_mboot_ctx = NULL;

    pr_info("measured_boot: shutdown complete\n");
}

/* ===========================================================================
 * Measurement Operations
 * ===========================================================================
 */

/**
 * Record a measurement for a boot component
 *
 * Computes the digest of the data, extends the designated PCR,
 * and records an event in the measurement log.
 *
 * @param pcr_index     PCR to extend
 * @param event_type    Type of event
 * @param description   Human-readable description
 * @param data          Component data to measure
 * @param data_len      Length of data
 * @return              0 on success, negative on error
 */
int mboot_measure(uint32_t pcr_index, uint32_t event_type,
                   const char *description,
                   const uint8_t *data, size_t data_len)
{
    mboot_event_t *event;
    uint8_t digest[MBOOT_DIGEST_SIZE];
    int ret;

    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (!data || !description)
        return -EINVAL;

    if (pcr_index >= MBOOT_MAX_PCRS)
        return -EINVAL;

    if (g_mboot_ctx->sealed) {
        pr_warn("measured_boot: boot log is sealed\n");
        return -EPERM;
    }

    if (g_mboot_ctx->event_count >= MBOOT_MAX_EVENTS)
        return -ENOSPC;

    /* Compute digest of data */
    ret = mboot_compute_digest(data, data_len, digest);
    if (ret != 0)
        return ret;

    /* Extend PCR */
    ret = mboot_pcr_extend(pcr_index, digest);
    if (ret != 0)
        return ret;

    /* Record event */
    event = &g_mboot_ctx->events[g_mboot_ctx->event_count];
    crypto_secure_zero(event, sizeof(mboot_event_t));

    event->event_id = g_mboot_ctx->next_event_id++;
    event->pcr_index = pcr_index;
    event->event_type = event_type;
    event->boot_stage = g_mboot_ctx->boot_state;
    event->timestamp = mboot_get_timestamp();
    memcpy(event->digest, digest, MBOOT_DIGEST_SIZE);

    size_t desc_len = strlen(description);
    if (desc_len >= MBOOT_MAX_NAME_LEN)
        desc_len = MBOOT_MAX_NAME_LEN - 1;
    memcpy(event->description, description, desc_len);

    /* Update log digest */
    ret = mboot_update_log_digest(event);
    if (ret != 0)
        return ret;

    g_mboot_ctx->event_count++;
    g_mboot_ctx->total_events++;

    pr_debug("measured_boot: measured '%s' -> PCR[%u] (events=%u)\n",
             description, pcr_index, g_mboot_ctx->event_count);
    return 0;
}

/**
 * Record a separator event (marks end of a boot stage)
 *
 * @param pcr_index     PCR to extend with separator
 * @return              0 on success, negative on error
 */
int mboot_measure_separator(uint32_t pcr_index)
{
    uint8_t sep_data[4] = {0x00, 0x00, 0x00, 0x00};

    return mboot_measure(pcr_index, MBOOT_EVT_SEPARATOR,
                          "stage separator", sep_data, sizeof(sep_data));
}

/**
 * Transition to the next boot stage
 *
 * @param new_state     New boot state
 * @return              0 on success, negative on error
 */
int mboot_transition_stage(uint32_t new_state)
{
    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (new_state <= g_mboot_ctx->boot_state) {
        pr_err("measured_boot: invalid state transition %u -> %u\n",
               g_mboot_ctx->boot_state, new_state);
        return -EINVAL;
    }

    pr_info("measured_boot: stage transition %u -> %u\n",
            g_mboot_ctx->boot_state, new_state);

    g_mboot_ctx->boot_state = new_state;
    return 0;
}

/**
 * Measure firmware stage
 *
 * @param fw_data       Firmware image data
 * @param fw_len        Firmware image length
 * @param fw_cfg        Firmware configuration data
 * @param cfg_len       Configuration length
 * @return              0 on success, negative on error
 */
int mboot_measure_firmware(const uint8_t *fw_data, size_t fw_len,
                            const uint8_t *fw_cfg, size_t cfg_len)
{
    int ret;

    ret = mboot_transition_stage(MBOOT_STATE_FIRMWARE);
    if (ret != 0)
        return ret;

    if (fw_data && fw_len > 0) {
        ret = mboot_measure(MBOOT_PCR_FIRMWARE, MBOOT_EVT_CODE_LOAD,
                             "platform firmware", fw_data, fw_len);
        if (ret != 0)
            return ret;
    }

    if (fw_cfg && cfg_len > 0) {
        ret = mboot_measure(MBOOT_PCR_FIRMWARE_CFG, MBOOT_EVT_CONFIG,
                             "firmware configuration", fw_cfg, cfg_len);
        if (ret != 0)
            return ret;
    }

    /* Separator marks end of firmware stage */
    ret = mboot_measure_separator(MBOOT_PCR_FIRMWARE);
    if (ret != 0)
        return ret;

    return 0;
}

/**
 * Measure bootloader stage
 *
 * @param bl_data       Bootloader image data
 * @param bl_len        Bootloader image length
 * @param bl_cfg        Bootloader configuration data
 * @param cfg_len       Configuration length
 * @return              0 on success, negative on error
 */
int mboot_measure_bootloader(const uint8_t *bl_data, size_t bl_len,
                              const uint8_t *bl_cfg, size_t cfg_len)
{
    int ret;

    ret = mboot_transition_stage(MBOOT_STATE_BOOTLOADER);
    if (ret != 0)
        return ret;

    if (bl_data && bl_len > 0) {
        ret = mboot_measure(MBOOT_PCR_BOOTLOADER, MBOOT_EVT_CODE_LOAD,
                             "bootloader", bl_data, bl_len);
        if (ret != 0)
            return ret;
    }

    if (bl_cfg && cfg_len > 0) {
        ret = mboot_measure(MBOOT_PCR_BOOTLOADER_CFG, MBOOT_EVT_CONFIG,
                             "bootloader configuration", bl_cfg, cfg_len);
        if (ret != 0)
            return ret;
    }

    ret = mboot_measure_separator(MBOOT_PCR_BOOTLOADER);
    if (ret != 0)
        return ret;

    return 0;
}

/**
 * Measure hypervisor stage
 *
 * @param hv_data       Hypervisor image data
 * @param hv_len        Hypervisor image length
 * @param hv_cfg        Hypervisor configuration data
 * @param cfg_len       Configuration length
 * @return              0 on success, negative on error
 */
int mboot_measure_hypervisor(const uint8_t *hv_data, size_t hv_len,
                              const uint8_t *hv_cfg, size_t cfg_len)
{
    int ret;

    ret = mboot_transition_stage(MBOOT_STATE_HYPERVISOR);
    if (ret != 0)
        return ret;

    if (hv_data && hv_len > 0) {
        ret = mboot_measure(MBOOT_PCR_HYPERVISOR, MBOOT_EVT_CODE_LOAD,
                             "hypervisor core", hv_data, hv_len);
        if (ret != 0)
            return ret;
    }

    if (hv_cfg && cfg_len > 0) {
        ret = mboot_measure(MBOOT_PCR_HV_CONFIG, MBOOT_EVT_CONFIG,
                             "hypervisor configuration", hv_cfg, cfg_len);
        if (ret != 0)
            return ret;
    }

    ret = mboot_measure_separator(MBOOT_PCR_HYPERVISOR);
    if (ret != 0)
        return ret;

    return 0;
}

/**
 * Measure a loaded module
 *
 * @param name          Module name
 * @param mod_data      Module image data
 * @param mod_len       Module image length
 * @return              0 on success, negative on error
 */
int mboot_measure_module(const char *name,
                          const uint8_t *mod_data, size_t mod_len)
{
    if (!name || !mod_data)
        return -EINVAL;

    return mboot_measure(MBOOT_PCR_MODULES, MBOOT_EVT_MODULE,
                          name, mod_data, mod_len);
}

/**
 * Measure a security policy
 *
 * @param name          Policy name
 * @param policy_data   Policy data
 * @param policy_len    Policy data length
 * @return              0 on success, negative on error
 */
int mboot_measure_policy(const char *name,
                          const uint8_t *policy_data, size_t policy_len)
{
    if (!name || !policy_data)
        return -EINVAL;

    return mboot_measure(MBOOT_PCR_POLICY, MBOOT_EVT_POLICY,
                          name, policy_data, policy_len);
}

/* ===========================================================================
 * Seal and Query
 * ===========================================================================
 */

/**
 * Seal the boot log (no more measurements allowed)
 *
 * @return  0 on success, negative on error
 */
int mboot_seal(void)
{
    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (g_mboot_ctx->sealed) {
        pr_warn("measured_boot: already sealed\n");
        return -EALREADY;
    }

    g_mboot_ctx->sealed = true;
    g_mboot_ctx->boot_state = MBOOT_STATE_SEALED;

    pr_info("measured_boot: boot log sealed (%u events, %u extends)\n",
            g_mboot_ctx->event_count,
            (uint32_t)g_mboot_ctx->total_extends);
    return 0;
}

/**
 * Lock a specific PCR (prevent further extends)
 *
 * @param pcr_index     PCR to lock
 * @return              0 on success, negative on error
 */
int mboot_lock_pcr(uint32_t pcr_index)
{
    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (pcr_index >= MBOOT_MAX_PCRS)
        return -EINVAL;

    g_mboot_ctx->pcrs[pcr_index].locked = true;
    pr_info("measured_boot: PCR[%u] locked\n", pcr_index);
    return 0;
}

/**
 * Read a PCR value
 *
 * @param pcr_index     PCR index
 * @param value         Output: PCR value (caller-allocated, MBOOT_DIGEST_SIZE)
 * @return              0 on success, negative on error
 */
int mboot_read_pcr(uint32_t pcr_index, uint8_t *value)
{
    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (pcr_index >= MBOOT_MAX_PCRS || !value)
        return -EINVAL;

    memcpy(value, g_mboot_ctx->pcrs[pcr_index].value, MBOOT_DIGEST_SIZE);
    return 0;
}

/**
 * Get the measurement log digest
 *
 * @param digest    Output: log digest (caller-allocated, MBOOT_DIGEST_SIZE)
 * @return          0 on success, negative on error
 */
int mboot_get_log_digest(uint8_t *digest)
{
    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (!digest)
        return -EINVAL;

    memcpy(digest, g_mboot_ctx->log_digest, MBOOT_DIGEST_SIZE);
    return 0;
}

/**
 * Get event log entry
 *
 * @param index         Event index
 * @param event_type    Output: event type
 * @param pcr_index     Output: PCR index
 * @param description   Output: description (caller-allocated, MBOOT_MAX_NAME_LEN)
 * @param digest        Output: event digest (caller-allocated, MBOOT_DIGEST_SIZE)
 * @return              0 on success, negative on error
 */
int mboot_get_event(uint32_t index, uint32_t *event_type,
                     uint32_t *pcr_index, char *description,
                     uint8_t *digest)
{
    mboot_event_t *event;

    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    if (index >= g_mboot_ctx->event_count)
        return -ENOENT;

    event = &g_mboot_ctx->events[index];

    if (event_type)   *event_type = event->event_type;
    if (pcr_index)    *pcr_index = event->pcr_index;
    if (description)  memcpy(description, event->description,
                             MBOOT_MAX_NAME_LEN);
    if (digest)       memcpy(digest, event->digest, MBOOT_DIGEST_SIZE);

    return 0;
}

/**
 * Verify the measurement log by replaying events
 *
 * Replays all events and verifies that the resulting PCR values
 * match the stored PCR values.
 *
 * @return  0 if log is valid, -EINVAL if verification fails
 */
int mboot_verify_log(void)
{
    uint8_t replay_pcrs[MBOOT_MAX_PCRS][MBOOT_DIGEST_SIZE];
    sha3_ctx_t ctx;
    uint32_t i;

    if (!g_mboot_ctx || !g_mboot_ctx->initialized)
        return -EINVAL;

    /* Initialize replay PCRs to zero */
    crypto_secure_zero(replay_pcrs, sizeof(replay_pcrs));

    /* Replay all events */
    for (i = 0; i < g_mboot_ctx->event_count; i++) {
        mboot_event_t *event = &g_mboot_ctx->events[i];
        uint32_t idx = event->pcr_index;

        if (idx >= MBOOT_MAX_PCRS)
            return -EINVAL;

        /* replay_pcrs[idx] = SHA3-256(replay_pcrs[idx] || event->digest) */
        sha3_256_init(&ctx);
        sha3_update(&ctx, replay_pcrs[idx], MBOOT_DIGEST_SIZE);
        sha3_update(&ctx, event->digest, MBOOT_DIGEST_SIZE);
        sha3_final(&ctx, replay_pcrs[idx]);
    }

    /* Compare replayed PCRs with stored PCRs */
    for (i = 0; i < MBOOT_MAX_PCRS; i++) {
        if (crypto_secure_compare(replay_pcrs[i],
                                   g_mboot_ctx->pcrs[i].value,
                                   MBOOT_DIGEST_SIZE) != 0) {
            pr_err("measured_boot: PCR[%u] mismatch during verification\n",
                   i);
            return -EINVAL;
        }
    }

    pr_info("measured_boot: log verification passed (%u events)\n",
            g_mboot_ctx->event_count);
    return 0;
}

/**
 * Get measured boot statistics
 */
void mboot_get_stats(uint32_t *event_count, uint64_t *total_extends,
                      uint32_t *boot_state, bool *sealed)
{
    if (!g_mboot_ctx)
        return;

    if (event_count)    *event_count = g_mboot_ctx->event_count;
    if (total_extends)  *total_extends = g_mboot_ctx->total_extends;
    if (boot_state)     *boot_state = g_mboot_ctx->boot_state;
    if (sealed)         *sealed = g_mboot_ctx->sealed;
}
