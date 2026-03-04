/* ===========================================================================
 * QuantaVirt Hypervisor - VM Anomaly Detection Engine
 * File: security/introspection/anomaly_detection.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Runtime anomaly detection engine for virtual machines. Maintains a
 * registry of detection callbacks that analyze guest behavior and flag
 * anomalies such as unusual syscall patterns, memory access anomalies,
 * and CPU usage spikes. Anomaly reports are stored in a ring buffer
 * with severity, type, timestamp, and human-readable descriptions.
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

#define ANOMALY_MAX_DETECTORS       32
#define ANOMALY_RING_SIZE           1024
#define ANOMALY_MAX_DESC_LEN        256
#define ANOMALY_MAX_NAME_LEN        64
#define ANOMALY_DIGEST_SIZE         SHA3_256_DIGEST_SIZE

/* Anomaly severity levels */
#define ANOMALY_SEVERITY_INFO       0
#define ANOMALY_SEVERITY_LOW        1
#define ANOMALY_SEVERITY_MEDIUM     2
#define ANOMALY_SEVERITY_HIGH       3
#define ANOMALY_SEVERITY_CRITICAL   4

/* Anomaly types */
#define ANOMALY_TYPE_SYSCALL        0x0001  /* Unusual syscall pattern */
#define ANOMALY_TYPE_MEMORY         0x0002  /* Memory access anomaly */
#define ANOMALY_TYPE_CPU_SPIKE      0x0004  /* CPU usage spike */
#define ANOMALY_TYPE_IO_PATTERN     0x0008  /* Unusual I/O patterns */
#define ANOMALY_TYPE_EXEC_FLOW      0x0010  /* Execution flow anomaly */
#define ANOMALY_TYPE_PRIVILEGE      0x0020  /* Privilege escalation attempt */
#define ANOMALY_TYPE_NETWORK        0x0040  /* Network behavior anomaly */
#define ANOMALY_TYPE_CUSTOM         0x8000  /* User-defined detector */

/* Detector states */
#define DETECTOR_STATE_INACTIVE     0
#define DETECTOR_STATE_ACTIVE       1
#define DETECTOR_STATE_SUSPENDED    2

/* VM check flags */
#define ANOMALY_CHECK_SYSCALLS      0x01
#define ANOMALY_CHECK_MEMORY        0x02
#define ANOMALY_CHECK_CPU           0x04
#define ANOMALY_CHECK_ALL           0xFF

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * VM state snapshot passed to detectors
 */
typedef struct {
    uint32_t        vm_id;
    uint64_t        syscall_count;
    uint64_t        syscall_rate;           /* Syscalls per second */
    uint64_t        unique_syscalls;        /* Distinct syscall numbers */
    uint64_t        mem_fault_count;
    uint64_t        mem_write_rate;         /* Page writes per second */
    uint64_t        mem_exec_faults;        /* NX violations */
    uint64_t        cpu_usage_pct;          /* 0-100 */
    uint64_t        cpu_usage_avg;          /* Rolling average */
    uint64_t        vmexit_rate;            /* VM exits per second */
    uint64_t        io_ops_rate;            /* I/O operations per second */
    uint64_t        privilege_transitions;  /* Ring transitions */
    uint64_t        timestamp;
} anomaly_vm_state_t;

/**
 * Anomaly report
 */
typedef struct {
    uint64_t        report_id;
    uint64_t        timestamp;
    uint32_t        vm_id;
    uint32_t        detector_id;
    uint16_t        anomaly_type;
    uint8_t         severity;
    uint8_t         _reserved;
    uint64_t        metric_value;           /* Observed value */
    uint64_t        threshold_value;        /* Expected threshold */
    char            description[ANOMALY_MAX_DESC_LEN];
    uint8_t         report_hash[ANOMALY_DIGEST_SIZE];
} anomaly_report_t;

/**
 * Detector callback: returns 0 if no anomaly, >0 number of anomalies found
 */
typedef int (*anomaly_detector_fn_t)(const anomaly_vm_state_t *state,
                                      anomaly_report_t *reports,
                                      uint32_t max_reports);

/**
 * Registered detector
 */
typedef struct {
    uint32_t                detector_id;
    uint32_t                state;
    uint16_t                anomaly_type;
    uint8_t                 min_severity;
    uint8_t                 _reserved;
    char                    name[ANOMALY_MAX_NAME_LEN];
    anomaly_detector_fn_t   callback;
    uint64_t                invocation_count;
    uint64_t                anomaly_count;
    uint64_t                last_run_ts;
} anomaly_detector_t;

/**
 * Anomaly detection context
 */
typedef struct {
    bool                initialized;
    anomaly_detector_t  detectors[ANOMALY_MAX_DETECTORS];
    uint32_t            detector_count;
    uint32_t            next_detector_id;
    anomaly_report_t    ring[ANOMALY_RING_SIZE];
    uint32_t            ring_head;
    uint32_t            ring_tail;
    uint32_t            ring_count;
    uint64_t            next_report_id;
    uint64_t            total_checks;
    uint64_t            total_anomalies;
    uint64_t            dropped_reports;
} anomaly_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static anomaly_ctx_t *g_anomaly_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t anomaly_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Compute SHA3-256 hash of a report for integrity
 */
static void anomaly_hash_report(anomaly_report_t *report)
{
    sha3_ctx_t ctx;

    sha3_256_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)&report->report_id, sizeof(uint64_t));
    sha3_update(&ctx, (const uint8_t *)&report->timestamp, sizeof(uint64_t));
    sha3_update(&ctx, (const uint8_t *)&report->vm_id, sizeof(uint32_t));
    sha3_update(&ctx, (const uint8_t *)&report->detector_id, sizeof(uint32_t));
    sha3_update(&ctx, (const uint8_t *)&report->anomaly_type, sizeof(uint16_t));
    sha3_update(&ctx, &report->severity, sizeof(uint8_t));
    sha3_update(&ctx, (const uint8_t *)&report->metric_value, sizeof(uint64_t));
    sha3_update(&ctx, (const uint8_t *)&report->threshold_value, sizeof(uint64_t));
    sha3_update(&ctx, (const uint8_t *)report->description,
                ANOMALY_MAX_DESC_LEN);
    sha3_final(&ctx, report->report_hash);
}

/**
 * Push a report into the ring buffer
 */
static int anomaly_ring_push(const anomaly_report_t *report)
{
    if (!g_anomaly_ctx)
        return -EINVAL;

    if (g_anomaly_ctx->ring_count >= ANOMALY_RING_SIZE) {
        /* Ring full - overwrite oldest entry */
        g_anomaly_ctx->ring_tail =
            (g_anomaly_ctx->ring_tail + 1) % ANOMALY_RING_SIZE;
        g_anomaly_ctx->ring_count--;
        g_anomaly_ctx->dropped_reports++;
    }

    memcpy(&g_anomaly_ctx->ring[g_anomaly_ctx->ring_head], report,
           sizeof(anomaly_report_t));
    g_anomaly_ctx->ring_head =
        (g_anomaly_ctx->ring_head + 1) % ANOMALY_RING_SIZE;
    g_anomaly_ctx->ring_count++;

    return 0;
}

/**
 * Find a detector by ID
 */
static anomaly_detector_t *anomaly_find_detector(uint32_t detector_id)
{
    uint32_t i;

    if (!g_anomaly_ctx)
        return NULL;

    for (i = 0; i < g_anomaly_ctx->detector_count; i++) {
        if (g_anomaly_ctx->detectors[i].detector_id == detector_id)
            return &g_anomaly_ctx->detectors[i];
    }

    return NULL;
}

static const char *anomaly_severity_str(uint8_t severity)
{
    switch (severity) {
    case ANOMALY_SEVERITY_INFO:     return "INFO";
    case ANOMALY_SEVERITY_LOW:      return "LOW";
    case ANOMALY_SEVERITY_MEDIUM:   return "MEDIUM";
    case ANOMALY_SEVERITY_HIGH:     return "HIGH";
    case ANOMALY_SEVERITY_CRITICAL: return "CRITICAL";
    default:                        return "UNKNOWN";
    }
}

/* ===========================================================================
 * Built-in Detectors
 * ===========================================================================
 */

/**
 * Detect unusual syscall patterns: high rate or unusual diversity
 */
static int anomaly_detect_syscall_pattern(const anomaly_vm_state_t *state,
                                           anomaly_report_t *reports,
                                           uint32_t max_reports)
{
    uint32_t count = 0;

    /* High syscall rate detector */
    if (state->syscall_rate > 50000 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_SYSCALL;
        r->severity = (state->syscall_rate > 100000) ?
            ANOMALY_SEVERITY_HIGH : ANOMALY_SEVERITY_MEDIUM;
        r->metric_value = state->syscall_rate;
        r->threshold_value = 50000;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: syscall rate %llu/s exceeds threshold 50000/s",
                 state->vm_id, (unsigned long long)state->syscall_rate);
        count++;
    }

    /* Unusual syscall diversity: too many unique syscalls in short window */
    if (state->unique_syscalls > 200 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_SYSCALL;
        r->severity = ANOMALY_SEVERITY_LOW;
        r->metric_value = state->unique_syscalls;
        r->threshold_value = 200;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: %llu unique syscalls in window (threshold 200)",
                 state->vm_id, (unsigned long long)state->unique_syscalls);
        count++;
    }

    return count;
}

/**
 * Detect memory access anomalies: high fault rate or NX violations
 */
static int anomaly_detect_memory_anomaly(const anomaly_vm_state_t *state,
                                          anomaly_report_t *reports,
                                          uint32_t max_reports)
{
    uint32_t count = 0;

    /* NX execution violations - potential code injection */
    if (state->mem_exec_faults > 0 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_MEMORY;
        r->severity = ANOMALY_SEVERITY_HIGH;
        r->metric_value = state->mem_exec_faults;
        r->threshold_value = 0;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: %llu NX execution faults detected",
                 state->vm_id, (unsigned long long)state->mem_exec_faults);
        count++;
    }

    /* High page write rate - possible memory spray */
    if (state->mem_write_rate > 10000 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_MEMORY;
        r->severity = ANOMALY_SEVERITY_MEDIUM;
        r->metric_value = state->mem_write_rate;
        r->threshold_value = 10000;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: page write rate %llu/s exceeds threshold 10000/s",
                 state->vm_id, (unsigned long long)state->mem_write_rate);
        count++;
    }

    /* High page fault count - possible thrashing or attack */
    if (state->mem_fault_count > 100000 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_MEMORY;
        r->severity = ANOMALY_SEVERITY_LOW;
        r->metric_value = state->mem_fault_count;
        r->threshold_value = 100000;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: %llu page faults (threshold 100000)",
                 state->vm_id, (unsigned long long)state->mem_fault_count);
        count++;
    }

    return count;
}

/**
 * Detect CPU usage spikes
 */
static int anomaly_detect_cpu_spike(const anomaly_vm_state_t *state,
                                     anomaly_report_t *reports,
                                     uint32_t max_reports)
{
    uint32_t count = 0;
    uint64_t deviation;

    /* Absolute CPU spike */
    if (state->cpu_usage_pct > 95 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_CPU_SPIKE;
        r->severity = ANOMALY_SEVERITY_MEDIUM;
        r->metric_value = state->cpu_usage_pct;
        r->threshold_value = 95;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: CPU usage %llu%% exceeds 95%% threshold",
                 state->vm_id, (unsigned long long)state->cpu_usage_pct);
        count++;
    }

    /* Spike relative to rolling average */
    if (state->cpu_usage_avg > 0) {
        deviation = (state->cpu_usage_pct > state->cpu_usage_avg) ?
            state->cpu_usage_pct - state->cpu_usage_avg : 0;

        if (deviation > 40 && count < max_reports) {
            anomaly_report_t *r = &reports[count];
            crypto_secure_zero(r, sizeof(anomaly_report_t));
            r->vm_id = state->vm_id;
            r->anomaly_type = ANOMALY_TYPE_CPU_SPIKE;
            r->severity = ANOMALY_SEVERITY_HIGH;
            r->metric_value = state->cpu_usage_pct;
            r->threshold_value = state->cpu_usage_avg + 40;
            snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                     "VM %u: CPU spike %llu%% vs avg %llu%% (deviation %llu%%)",
                     state->vm_id,
                     (unsigned long long)state->cpu_usage_pct,
                     (unsigned long long)state->cpu_usage_avg,
                     (unsigned long long)deviation);
            count++;
        }
    }

    /* Excessive VM exit rate - can indicate VM-based side channel */
    if (state->vmexit_rate > 100000 && count < max_reports) {
        anomaly_report_t *r = &reports[count];
        crypto_secure_zero(r, sizeof(anomaly_report_t));
        r->vm_id = state->vm_id;
        r->anomaly_type = ANOMALY_TYPE_CPU_SPIKE;
        r->severity = ANOMALY_SEVERITY_HIGH;
        r->metric_value = state->vmexit_rate;
        r->threshold_value = 100000;
        snprintf(r->description, ANOMALY_MAX_DESC_LEN,
                 "VM %u: VM exit rate %llu/s (threshold 100000/s)",
                 state->vm_id, (unsigned long long)state->vmexit_rate);
        count++;
    }

    return count;
}

/* ===========================================================================
 * Public API - Initialization
 * ===========================================================================
 */

/* Forward declarations */
int anomaly_register_detector(const char *name, uint16_t anomaly_type,
                               uint8_t min_severity,
                               anomaly_detector_fn_t callback,
                               uint32_t *detector_id);

/**
 * Initialize the anomaly detection engine
 *
 * @return  0 on success, negative errno on error
 */
int anomaly_detection_init(void)
{
    if (g_anomaly_ctx) {
        pr_warn("anomaly_detection: already initialized\n");
        return -EALREADY;
    }

    g_anomaly_ctx = kzalloc(sizeof(anomaly_ctx_t), 0);
    if (!g_anomaly_ctx) {
        pr_err("anomaly_detection: failed to allocate context\n");
        return -ENOMEM;
    }

    g_anomaly_ctx->next_detector_id = 1;
    g_anomaly_ctx->next_report_id = 1;
    g_anomaly_ctx->initialized = true;

    /* Register built-in detectors */
    anomaly_register_detector("syscall_pattern", ANOMALY_TYPE_SYSCALL,
                               ANOMALY_SEVERITY_LOW,
                               anomaly_detect_syscall_pattern, NULL);
    anomaly_register_detector("memory_anomaly", ANOMALY_TYPE_MEMORY,
                               ANOMALY_SEVERITY_LOW,
                               anomaly_detect_memory_anomaly, NULL);
    anomaly_register_detector("cpu_spike", ANOMALY_TYPE_CPU_SPIKE,
                               ANOMALY_SEVERITY_MEDIUM,
                               anomaly_detect_cpu_spike, NULL);

    pr_info("anomaly_detection: initialized with %u built-in detectors\n",
            g_anomaly_ctx->detector_count);
    return 0;
}

/**
 * Shutdown the anomaly detection engine
 */
void anomaly_detection_cleanup(void)
{
    if (!g_anomaly_ctx)
        return;

    pr_info("anomaly_detection: shutdown (checks=%llu anomalies=%llu "
            "dropped=%llu)\n",
            (unsigned long long)g_anomaly_ctx->total_checks,
            (unsigned long long)g_anomaly_ctx->total_anomalies,
            (unsigned long long)g_anomaly_ctx->dropped_reports);

    kfree(g_anomaly_ctx);
    g_anomaly_ctx = NULL;
}

/* ===========================================================================
 * Public API - Detector Registration
 * ===========================================================================
 */

/**
 * Register an anomaly detector
 *
 * @param name          Human-readable detector name
 * @param anomaly_type  Bitmask of anomaly types this detector handles
 * @param min_severity  Minimum severity level to report
 * @param callback      Detection callback function
 * @param detector_id   Output: assigned detector ID (may be NULL)
 * @return              0 on success, negative errno on error
 */
int anomaly_register_detector(const char *name,
                               uint16_t anomaly_type,
                               uint8_t min_severity,
                               anomaly_detector_fn_t callback,
                               uint32_t *detector_id)
{
    anomaly_detector_t *det;

    if (!g_anomaly_ctx || !g_anomaly_ctx->initialized)
        return -EINVAL;

    if (!name || !callback)
        return -EINVAL;

    if (g_anomaly_ctx->detector_count >= ANOMALY_MAX_DETECTORS) {
        pr_err("anomaly_detection: detector limit reached (%u)\n",
               ANOMALY_MAX_DETECTORS);
        return -ENOSPC;
    }

    det = &g_anomaly_ctx->detectors[g_anomaly_ctx->detector_count];
    crypto_secure_zero(det, sizeof(anomaly_detector_t));

    det->detector_id = g_anomaly_ctx->next_detector_id++;
    det->state = DETECTOR_STATE_ACTIVE;
    det->anomaly_type = anomaly_type;
    det->min_severity = min_severity;
    det->callback = callback;
    strncpy(det->name, name, ANOMALY_MAX_NAME_LEN - 1);

    if (detector_id)
        *detector_id = det->detector_id;

    g_anomaly_ctx->detector_count++;

    pr_debug("anomaly_detection: registered detector '%s' (id=%u type=0x%04x)\n",
             name, det->detector_id, anomaly_type);
    return 0;
}

/**
 * Unregister a detector by ID
 *
 * @param detector_id   Detector ID to remove
 * @return              0 on success, negative errno on error
 */
int anomaly_unregister_detector(uint32_t detector_id)
{
    anomaly_detector_t *det;

    det = anomaly_find_detector(detector_id);
    if (!det)
        return -ENOENT;

    pr_debug("anomaly_detection: unregistered detector '%s' (id=%u "
             "invocations=%llu anomalies=%llu)\n",
             det->name, det->detector_id,
             (unsigned long long)det->invocation_count,
             (unsigned long long)det->anomaly_count);

    det->state = DETECTOR_STATE_INACTIVE;
    det->callback = NULL;

    return 0;
}

/**
 * Suspend a detector (temporarily disable without unregistering)
 *
 * @param detector_id   Detector ID to suspend
 * @return              0 on success, negative errno on error
 */
int anomaly_suspend_detector(uint32_t detector_id)
{
    anomaly_detector_t *det;

    det = anomaly_find_detector(detector_id);
    if (!det)
        return -ENOENT;

    if (det->state != DETECTOR_STATE_ACTIVE)
        return -EINVAL;

    det->state = DETECTOR_STATE_SUSPENDED;
    return 0;
}

/**
 * Resume a suspended detector
 *
 * @param detector_id   Detector ID to resume
 * @return              0 on success, negative errno on error
 */
int anomaly_resume_detector(uint32_t detector_id)
{
    anomaly_detector_t *det;

    det = anomaly_find_detector(detector_id);
    if (!det)
        return -ENOENT;

    if (det->state != DETECTOR_STATE_SUSPENDED)
        return -EINVAL;

    det->state = DETECTOR_STATE_ACTIVE;
    return 0;
}

/* ===========================================================================
 * Public API - VM Checking
 * ===========================================================================
 */

/**
 * Run all active detectors against a VM's current state
 *
 * @param state         VM state snapshot
 * @param check_flags   Bitmask of ANOMALY_CHECK_* flags
 * @return              Number of anomalies detected, or negative errno
 */
int anomaly_check_vm(const anomaly_vm_state_t *state, uint32_t check_flags)
{
    uint32_t i;
    int total_anomalies = 0;
    anomaly_report_t temp_reports[8];

    if (!g_anomaly_ctx || !g_anomaly_ctx->initialized)
        return -EINVAL;

    if (!state)
        return -EINVAL;

    g_anomaly_ctx->total_checks++;

    for (i = 0; i < g_anomaly_ctx->detector_count; i++) {
        anomaly_detector_t *det = &g_anomaly_ctx->detectors[i];
        int result;
        int j;

        if (det->state != DETECTOR_STATE_ACTIVE)
            continue;

        if (!det->callback)
            continue;

        /* Filter by check flags */
        if ((det->anomaly_type & ANOMALY_TYPE_SYSCALL) &&
            !(check_flags & ANOMALY_CHECK_SYSCALLS))
            continue;
        if ((det->anomaly_type & ANOMALY_TYPE_MEMORY) &&
            !(check_flags & ANOMALY_CHECK_MEMORY))
            continue;
        if ((det->anomaly_type & ANOMALY_TYPE_CPU_SPIKE) &&
            !(check_flags & ANOMALY_CHECK_CPU))
            continue;

        crypto_secure_zero(temp_reports, sizeof(temp_reports));
        result = det->callback(state, temp_reports, 8);
        det->invocation_count++;
        det->last_run_ts = anomaly_get_timestamp();

        if (result < 0)
            continue;

        for (j = 0; j < result; j++) {
            anomaly_report_t *r = &temp_reports[j];

            if (r->severity < det->min_severity)
                continue;

            r->report_id = g_anomaly_ctx->next_report_id++;
            r->timestamp = anomaly_get_timestamp();
            r->detector_id = det->detector_id;
            anomaly_hash_report(r);

            anomaly_ring_push(r);
            total_anomalies++;
            det->anomaly_count++;

            pr_debug("anomaly_detection: [%s] VM %u: %s (severity=%s)\n",
                     det->name, state->vm_id, r->description,
                     anomaly_severity_str(r->severity));
        }
    }

    g_anomaly_ctx->total_anomalies += total_anomalies;

    return total_anomalies;
}

/* ===========================================================================
 * Public API - Report Retrieval
 * ===========================================================================
 */

/**
 * Retrieve the most recent anomaly reports from the ring buffer
 *
 * @param reports       Output array for reports
 * @param max_reports   Maximum number of reports to retrieve
 * @param vm_id_filter  Filter by VM ID (0 = all VMs)
 * @return              Number of reports retrieved, or negative errno
 */
int anomaly_get_reports(anomaly_report_t *reports, uint32_t max_reports,
                         uint32_t vm_id_filter)
{
    uint32_t idx;
    uint32_t count = 0;
    uint32_t i;

    if (!g_anomaly_ctx || !reports || max_reports == 0)
        return -EINVAL;

    /* Walk the ring buffer from tail (oldest) to head (newest) */
    idx = g_anomaly_ctx->ring_tail;
    for (i = 0; i < g_anomaly_ctx->ring_count && count < max_reports; i++) {
        anomaly_report_t *r = &g_anomaly_ctx->ring[idx];

        if (vm_id_filter == 0 || r->vm_id == vm_id_filter) {
            memcpy(&reports[count], r, sizeof(anomaly_report_t));
            count++;
        }

        idx = (idx + 1) % ANOMALY_RING_SIZE;
    }

    return (int)count;
}

/**
 * Clear all reports from the ring buffer
 *
 * @return  Number of reports cleared
 */
int anomaly_clear_reports(void)
{
    uint32_t cleared;

    if (!g_anomaly_ctx)
        return -EINVAL;

    cleared = g_anomaly_ctx->ring_count;
    g_anomaly_ctx->ring_head = 0;
    g_anomaly_ctx->ring_tail = 0;
    g_anomaly_ctx->ring_count = 0;

    return (int)cleared;
}

/**
 * Get the number of reports currently in the ring buffer
 *
 * @return  Report count, or negative errno
 */
int anomaly_get_report_count(void)
{
    if (!g_anomaly_ctx)
        return -EINVAL;

    return (int)g_anomaly_ctx->ring_count;
}

/* ===========================================================================
 * Public API - Statistics
 * ===========================================================================
 */

/**
 * Get anomaly detection statistics
 */
void anomaly_get_stats(uint64_t *total_checks, uint64_t *total_anomalies,
                        uint32_t *detector_count, uint64_t *dropped_reports,
                        uint32_t *ring_count)
{
    if (!g_anomaly_ctx)
        return;

    if (total_checks)       *total_checks = g_anomaly_ctx->total_checks;
    if (total_anomalies)    *total_anomalies = g_anomaly_ctx->total_anomalies;
    if (detector_count)     *detector_count = g_anomaly_ctx->detector_count;
    if (dropped_reports)    *dropped_reports = g_anomaly_ctx->dropped_reports;
    if (ring_count)         *ring_count = g_anomaly_ctx->ring_count;
}

/**
 * Get statistics for a specific detector
 *
 * @param detector_id       Detector ID
 * @param invocation_count  Output: number of times invoked
 * @param anomaly_count     Output: number of anomalies found
 * @param last_run_ts       Output: timestamp of last run
 * @return                  0 on success, negative errno on error
 */
int anomaly_get_detector_stats(uint32_t detector_id,
                                uint64_t *invocation_count,
                                uint64_t *anomaly_count,
                                uint64_t *last_run_ts)
{
    anomaly_detector_t *det;

    det = anomaly_find_detector(detector_id);
    if (!det)
        return -ENOENT;

    if (invocation_count)   *invocation_count = det->invocation_count;
    if (anomaly_count)      *anomaly_count = det->anomaly_count;
    if (last_run_ts)        *last_run_ts = det->last_run_ts;

    return 0;
}
