/* ===========================================================================
 * QuantaVirt Hypervisor - Security Audit Logging
 * File: security/access_control/audit.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Security audit logging with structured events, ring buffer storage,
 * persistent flush, and tamper-evident log chain using SHA-3 hashes.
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

#define AUDIT_RING_SIZE         4096
#define AUDIT_MAX_DESC_LEN      256
#define AUDIT_MAX_SUBJECT_LEN   64
#define AUDIT_DIGEST_SIZE       SHA3_256_DIGEST_SIZE
#define AUDIT_FLUSH_THRESHOLD   (AUDIT_RING_SIZE * 3 / 4)

/* Audit event types */
#define AUDIT_EVENT_AUTH        0x0001
#define AUDIT_EVENT_ACCESS      0x0002
#define AUDIT_EVENT_VM_LIFECYCLE 0x0003
#define AUDIT_EVENT_CONFIG      0x0004
#define AUDIT_EVENT_SECURITY    0x0005
#define AUDIT_EVENT_NETWORK     0x0006
#define AUDIT_EVENT_STORAGE     0x0007
#define AUDIT_EVENT_KEY_MGMT    0x0008
#define AUDIT_EVENT_ATTESTATION 0x0009
#define AUDIT_EVENT_POLICY      0x000A
#define AUDIT_EVENT_SYSTEM      0x000B

/* Audit severity levels */
#define AUDIT_SEVERITY_INFO     0
#define AUDIT_SEVERITY_NOTICE   1
#define AUDIT_SEVERITY_WARNING  2
#define AUDIT_SEVERITY_ERROR    3
#define AUDIT_SEVERITY_CRITICAL 4

/* Audit result codes */
#define AUDIT_RESULT_SUCCESS    0
#define AUDIT_RESULT_DENIED     1
#define AUDIT_RESULT_FAILED     2
#define AUDIT_RESULT_ERROR      3

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Audit event record
 */
typedef struct {
    uint64_t    event_id;
    uint64_t    timestamp;
    uint16_t    event_type;
    uint8_t     severity;
    uint8_t     result;
    uint32_t    subject_id;
    uint32_t    object_id;
    uint32_t    action;
    char        subject_name[AUDIT_MAX_SUBJECT_LEN];
    char        description[AUDIT_MAX_DESC_LEN];
    uint8_t     event_hash[AUDIT_DIGEST_SIZE];
    uint8_t     chain_hash[AUDIT_DIGEST_SIZE];
} audit_event_t;

/**
 * Flush callback type
 */
typedef int (*audit_flush_callback_t)(const audit_event_t *events,
                                       uint32_t count, void *ctx);

/**
 * Audit context
 */
typedef struct {
    bool                    initialized;
    audit_event_t           ring[AUDIT_RING_SIZE];
    uint32_t                head;
    uint32_t                tail;
    uint32_t                count;
    uint64_t                next_event_id;
    uint8_t                 chain_hash[AUDIT_DIGEST_SIZE];
    uint64_t                total_events;
    uint64_t                events_flushed;
    uint64_t                flush_count;
    uint32_t                dropped_events;
    audit_flush_callback_t  flush_callback;
    void                    *flush_ctx;
    bool                    auto_flush;
} audit_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static audit_ctx_t *g_audit_ctx = NULL;

/* Forward declarations */
int audit_flush(void);

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t audit_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Compute event hash: SHA3-256(event fields)
 */
static void audit_compute_event_hash(audit_event_t *event)
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)&event->event_id, sizeof(uint64_t));
    sha3_update(&ctx, (const uint8_t *)&event->timestamp, sizeof(uint64_t));
    sha3_update(&ctx, (const uint8_t *)&event->event_type, sizeof(uint16_t));
    sha3_update(&ctx, &event->severity, sizeof(uint8_t));
    sha3_update(&ctx, &event->result, sizeof(uint8_t));
    sha3_update(&ctx, (const uint8_t *)&event->subject_id, sizeof(uint32_t));
    sha3_update(&ctx, (const uint8_t *)&event->object_id, sizeof(uint32_t));
    sha3_update(&ctx, (const uint8_t *)&event->action, sizeof(uint32_t));
    sha3_update(&ctx, (const uint8_t *)event->subject_name,
                AUDIT_MAX_SUBJECT_LEN);
    sha3_update(&ctx, (const uint8_t *)event->description,
                AUDIT_MAX_DESC_LEN);
    sha3_final(&ctx, event->event_hash);
}

/**
 * Update chain hash: chain_hash = SHA3-256(prev_chain || event_hash)
 */
static void audit_update_chain(audit_event_t *event)
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, g_audit_ctx->chain_hash, AUDIT_DIGEST_SIZE);
    sha3_update(&ctx, event->event_hash, AUDIT_DIGEST_SIZE);
    sha3_final(&ctx, g_audit_ctx->chain_hash);

    memcpy(event->chain_hash, g_audit_ctx->chain_hash, AUDIT_DIGEST_SIZE);
}

/**
 * Add event to ring buffer
 */
static int audit_ring_push(const audit_event_t *event)
{
    if (g_audit_ctx->count >= AUDIT_RING_SIZE) {
        /* Ring full - try to flush */
        if (g_audit_ctx->auto_flush && g_audit_ctx->flush_callback) {
            audit_flush();
        }

        if (g_audit_ctx->count >= AUDIT_RING_SIZE) {
            /* Still full, drop oldest */
            g_audit_ctx->tail = (g_audit_ctx->tail + 1) % AUDIT_RING_SIZE;
            g_audit_ctx->count--;
            g_audit_ctx->dropped_events++;
        }
    }

    memcpy(&g_audit_ctx->ring[g_audit_ctx->head], event,
           sizeof(audit_event_t));
    g_audit_ctx->head = (g_audit_ctx->head + 1) % AUDIT_RING_SIZE;
    g_audit_ctx->count++;

    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the audit subsystem
 *
 * @return 0 on success, negative on error
 */
int audit_init(void)
{
    if (g_audit_ctx) {
        pr_warn("audit: already initialized\n");
        return -EALREADY;
    }

    g_audit_ctx = kzalloc(sizeof(audit_ctx_t), 0);
    if (!g_audit_ctx) {
        pr_err("audit: failed to allocate context\n");
        return -ENOMEM;
    }

    g_audit_ctx->next_event_id = 1;
    g_audit_ctx->auto_flush = true;

    /* Initialize chain hash with a seed */
    sha3_256((const uint8_t *)"quantavirt-audit-chain-v1", 25,
             g_audit_ctx->chain_hash);

    g_audit_ctx->initialized = true;
    pr_info("audit: initialized with ring size %u\n", AUDIT_RING_SIZE);
    return 0;
}

/**
 * Shutdown the audit subsystem
 */
void audit_shutdown(void)
{
    if (!g_audit_ctx)
        return;

    /* Flush remaining events */
    if (g_audit_ctx->count > 0 && g_audit_ctx->flush_callback)
        audit_flush();

    kfree(g_audit_ctx);
    g_audit_ctx = NULL;

    pr_info("audit: shutdown complete\n");
}

/**
 * Register a flush callback for persistent storage
 *
 * @param callback  Function to call with events to persist
 * @param ctx       Opaque context for callback
 * @return          0 on success
 */
int audit_register_flush_callback(audit_flush_callback_t callback, void *ctx)
{
    if (!g_audit_ctx || !g_audit_ctx->initialized)
        return -EINVAL;

    g_audit_ctx->flush_callback = callback;
    g_audit_ctx->flush_ctx = ctx;

    return 0;
}

/* ===========================================================================
 * Event Logging
 * ===========================================================================
 */

/**
 * Log an audit event
 *
 * @param event_type    Event type
 * @param severity      Severity level
 * @param result        Operation result
 * @param subject_id    Subject (user/process) ID
 * @param subject_name  Subject name
 * @param object_id     Object (VM/resource) ID
 * @param action        Action performed
 * @param description   Human-readable description
 * @return              Event ID on success, negative on error
 */
int64_t audit_log_event(uint16_t event_type, uint8_t severity,
                         uint8_t result, uint32_t subject_id,
                         const char *subject_name, uint32_t object_id,
                         uint32_t action, const char *description)
{
    audit_event_t event;
    int ret;

    if (!g_audit_ctx || !g_audit_ctx->initialized)
        return -EINVAL;

    crypto_secure_zero(&event, sizeof(audit_event_t));

    event.event_id = g_audit_ctx->next_event_id++;
    event.timestamp = audit_get_timestamp();
    event.event_type = event_type;
    event.severity = severity;
    event.result = result;
    event.subject_id = subject_id;
    event.object_id = object_id;
    event.action = action;

    if (subject_name) {
        size_t len = strlen(subject_name);
        if (len >= AUDIT_MAX_SUBJECT_LEN) len = AUDIT_MAX_SUBJECT_LEN - 1;
        memcpy(event.subject_name, subject_name, len);
    }

    if (description) {
        size_t len = strlen(description);
        if (len >= AUDIT_MAX_DESC_LEN) len = AUDIT_MAX_DESC_LEN - 1;
        memcpy(event.description, description, len);
    }

    /* Compute event hash and update chain */
    audit_compute_event_hash(&event);
    audit_update_chain(&event);

    /* Push to ring buffer */
    ret = audit_ring_push(&event);
    if (ret != 0)
        return ret;

    g_audit_ctx->total_events++;

    /* Auto-flush if threshold reached */
    if (g_audit_ctx->auto_flush &&
        g_audit_ctx->count >= AUDIT_FLUSH_THRESHOLD &&
        g_audit_ctx->flush_callback) {
        audit_flush();
    }

    return (int64_t)event.event_id;
}

/**
 * Log a VM lifecycle event
 */
int64_t audit_log_vm_event(uint32_t user_id, const char *user_name,
                            uint32_t vm_id, uint32_t action,
                            uint8_t result, const char *description)
{
    return audit_log_event(AUDIT_EVENT_VM_LIFECYCLE,
                           AUDIT_SEVERITY_INFO, result,
                           user_id, user_name, vm_id,
                           action, description);
}

/**
 * Log a security event
 */
int64_t audit_log_security_event(uint32_t subject_id, const char *subject_name,
                                  uint32_t object_id, uint8_t severity,
                                  uint8_t result, const char *description)
{
    return audit_log_event(AUDIT_EVENT_SECURITY,
                           severity, result,
                           subject_id, subject_name, object_id,
                           0, description);
}

/**
 * Log an access control event
 */
int64_t audit_log_access_event(uint32_t user_id, const char *user_name,
                                uint32_t resource_id, uint32_t action,
                                uint8_t result)
{
    return audit_log_event(AUDIT_EVENT_ACCESS,
                           result == AUDIT_RESULT_DENIED ?
                             AUDIT_SEVERITY_WARNING : AUDIT_SEVERITY_INFO,
                           result, user_id, user_name,
                           resource_id, action, NULL);
}

/* ===========================================================================
 * Event Retrieval
 * ===========================================================================
 */

/**
 * Read audit events from the ring buffer
 *
 * @param events        Output: event array
 * @param max_events    Maximum events to return
 * @param count         Output: actual count
 * @return              0 on success, negative on error
 */
int audit_read_events(audit_event_t *events, uint32_t max_events,
                       uint32_t *count)
{
    uint32_t to_read, i, idx;

    if (!g_audit_ctx || !g_audit_ctx->initialized)
        return -EINVAL;

    if (!events || !count)
        return -EINVAL;

    to_read = g_audit_ctx->count;
    if (to_read > max_events)
        to_read = max_events;

    for (i = 0; i < to_read; i++) {
        idx = (g_audit_ctx->tail + i) % AUDIT_RING_SIZE;
        memcpy(&events[i], &g_audit_ctx->ring[idx], sizeof(audit_event_t));
    }

    *count = to_read;
    return 0;
}

/**
 * Search audit events by type and time range
 *
 * @param event_type    Event type filter (0 for all)
 * @param start_time    Start timestamp (0 for earliest)
 * @param end_time      End timestamp (0 for latest)
 * @param events        Output: matching events
 * @param max_events    Maximum events to return
 * @param count         Output: actual count
 * @return              0 on success, negative on error
 */
int audit_search_events(uint16_t event_type, uint64_t start_time,
                         uint64_t end_time, audit_event_t *events,
                         uint32_t max_events, uint32_t *count)
{
    uint32_t i, idx, found = 0;
    audit_event_t *evt;

    if (!g_audit_ctx || !g_audit_ctx->initialized)
        return -EINVAL;

    if (!events || !count)
        return -EINVAL;

    for (i = 0; i < g_audit_ctx->count && found < max_events; i++) {
        idx = (g_audit_ctx->tail + i) % AUDIT_RING_SIZE;
        evt = &g_audit_ctx->ring[idx];

        if (event_type != 0 && evt->event_type != event_type)
            continue;

        if (start_time != 0 && evt->timestamp < start_time)
            continue;

        if (end_time != 0 && evt->timestamp > end_time)
            continue;

        memcpy(&events[found], evt, sizeof(audit_event_t));
        found++;
    }

    *count = found;
    return 0;
}

/* ===========================================================================
 * Flush and Persistence
 * ===========================================================================
 */

/**
 * Flush audit events to persistent storage
 *
 * @return Number of events flushed, or negative on error
 */
int audit_flush(void)
{
    uint32_t to_flush;
    int ret;

    if (!g_audit_ctx || !g_audit_ctx->initialized)
        return -EINVAL;

    if (!g_audit_ctx->flush_callback)
        return -EINVAL;

    if (g_audit_ctx->count == 0)
        return 0;

    to_flush = g_audit_ctx->count;

    /*
     * Call flush callback with events from tail to head.
     * For simplicity, flush in a single batch when contiguous.
     */
    if (g_audit_ctx->tail + to_flush <= AUDIT_RING_SIZE) {
        ret = g_audit_ctx->flush_callback(
            &g_audit_ctx->ring[g_audit_ctx->tail],
            to_flush, g_audit_ctx->flush_ctx);
    } else {
        /* Wrap-around: flush tail-to-end, then 0-to-head */
        uint32_t first_part = AUDIT_RING_SIZE - g_audit_ctx->tail;
        ret = g_audit_ctx->flush_callback(
            &g_audit_ctx->ring[g_audit_ctx->tail],
            first_part, g_audit_ctx->flush_ctx);
        if (ret == 0) {
            uint32_t second_part = to_flush - first_part;
            ret = g_audit_ctx->flush_callback(
                &g_audit_ctx->ring[0],
                second_part, g_audit_ctx->flush_ctx);
        }
    }

    if (ret == 0) {
        g_audit_ctx->tail = g_audit_ctx->head;
        g_audit_ctx->events_flushed += to_flush;
        g_audit_ctx->count = 0;
        g_audit_ctx->flush_count++;
    }

    return ret == 0 ? (int)to_flush : ret;
}

/* ===========================================================================
 * Integrity Verification
 * ===========================================================================
 */

/**
 * Verify the integrity of the audit log chain
 *
 * Replays event hashes to verify the chain hash has not been tampered with.
 *
 * @return 0 if integrity check passes, negative on error
 */
int audit_verify_chain(void)
{
    sha3_ctx_t ctx;
    uint8_t computed_chain[AUDIT_DIGEST_SIZE];
    uint32_t i, idx;

    if (!g_audit_ctx || !g_audit_ctx->initialized)
        return -EINVAL;

    if (g_audit_ctx->count == 0)
        return 0;

    /* Start with the initial chain seed */
    sha3_256((const uint8_t *)"quantavirt-audit-chain-v1", 25,
             computed_chain);

    for (i = 0; i < g_audit_ctx->count; i++) {
        idx = (g_audit_ctx->tail + i) % AUDIT_RING_SIZE;
        audit_event_t *evt = &g_audit_ctx->ring[idx];

        /* Verify event hash */
        uint8_t expected_hash[AUDIT_DIGEST_SIZE];
        audit_event_t temp;
        memcpy(&temp, evt, sizeof(audit_event_t));
        audit_compute_event_hash(&temp);

        if (crypto_secure_compare(temp.event_hash, evt->event_hash,
                                  AUDIT_DIGEST_SIZE) != 0) {
            pr_err("audit: event %llu hash mismatch (tampered)\n",
                   (unsigned long long)evt->event_id);
            return -EINVAL;
        }

        /* Update computed chain */
        sha3_256_init(&ctx);
        sha3_update(&ctx, computed_chain, AUDIT_DIGEST_SIZE);
        sha3_update(&ctx, evt->event_hash, AUDIT_DIGEST_SIZE);
        sha3_final(&ctx, computed_chain);

        if (crypto_secure_compare(computed_chain, evt->chain_hash,
                                  AUDIT_DIGEST_SIZE) != 0) {
            pr_err("audit: chain hash mismatch at event %llu (tampered)\n",
                   (unsigned long long)evt->event_id);
            return -EINVAL;
        }
    }

    pr_debug("audit: chain integrity verified (%u events)\n",
             g_audit_ctx->count);
    return 0;
}

/**
 * Get current chain hash
 *
 * @param hash  Output: current chain hash
 * @return      0 on success
 */
int audit_get_chain_hash(uint8_t hash[AUDIT_DIGEST_SIZE])
{
    if (!g_audit_ctx || !hash)
        return -EINVAL;

    memcpy(hash, g_audit_ctx->chain_hash, AUDIT_DIGEST_SIZE);
    return 0;
}

/**
 * Get audit statistics
 */
void audit_get_stats(uint64_t *total, uint64_t *flushed, uint32_t *pending,
                      uint32_t *dropped, uint64_t *flush_count)
{
    if (!g_audit_ctx)
        return;

    if (total)       *total = g_audit_ctx->total_events;
    if (flushed)     *flushed = g_audit_ctx->events_flushed;
    if (pending)     *pending = g_audit_ctx->count;
    if (dropped)     *dropped = g_audit_ctx->dropped_events;
    if (flush_count) *flush_count = g_audit_ctx->flush_count;
}
