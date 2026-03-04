/* ===========================================================================
 * QuantaVirt Hypervisor - Memory Monitor
 * File: security/introspection/memory_monitor.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Guest memory scanning and monitoring for anomaly detection. Performs
 * periodic and on-demand scans of guest memory regions to detect
 * unauthorized modifications, rootkit signatures, code injection, and
 * other memory-based attacks. Uses EPT/NPT write-protect monitoring
 * for real-time detection.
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

#define MMON_MAX_VMS            64
#define MMON_MAX_WATCHES        256
#define MMON_MAX_PATTERNS       64
#define MMON_MAX_FINDINGS       1024
#define MMON_MAX_NAME_LEN       64
#define MMON_DIGEST_SIZE        SHA3_256_DIGEST_SIZE
#define MMON_MAX_PATTERN_LEN    128

/* Watch types */
#define MMON_WATCH_INTEGRITY    0x01    /* Digest-based integrity check */
#define MMON_WATCH_WRITE        0x02    /* Write-protect monitoring */
#define MMON_WATCH_EXEC         0x03    /* Execute-from-data monitoring */
#define MMON_WATCH_PATTERN      0x04    /* Pattern/signature scanning */

/* Watch states */
#define MMON_WATCH_ACTIVE       0x01
#define MMON_WATCH_INACTIVE     0x02
#define MMON_WATCH_TRIGGERED    0x03

/* Finding severity */
#define MMON_FIND_INFO          0x01
#define MMON_FIND_WARNING       0x02
#define MMON_FIND_CRITICAL      0x03

/* Finding types */
#define MMON_FIND_INTEGRITY_FAIL    0x01    /* Integrity check failed */
#define MMON_FIND_WRITE_DETECT      0x02    /* Write to protected region */
#define MMON_FIND_EXEC_DATA         0x03    /* Execution from data region */
#define MMON_FIND_PATTERN_MATCH     0x04    /* Suspicious pattern found */
#define MMON_FIND_HOOK_DETECT       0x05    /* Function hook detected */
#define MMON_FIND_SHELLCODE         0x06    /* Potential shellcode */

/* Scan modes */
#define MMON_SCAN_FULL          0x01    /* Full scan of all watches */
#define MMON_SCAN_QUICK         0x02    /* Critical watches only */
#define MMON_SCAN_PATTERN       0x03    /* Pattern scan only */

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Memory watch point
 */
typedef struct {
    uint32_t        watch_id;
    uint32_t        state;
    uint32_t        vm_id;
    uint32_t        watch_type;
    char            name[MMON_MAX_NAME_LEN];
    uint64_t        gpa;                /* Guest physical address */
    uint64_t        size;               /* Size of watched region */
    uint8_t         baseline_digest[MMON_DIGEST_SIZE];
    bool            has_baseline;
    uint64_t        last_checked;
    uint64_t        trigger_count;
    bool            critical;           /* High-priority watch */
} mmon_watch_t;

/**
 * Scan pattern (signature)
 */
typedef struct {
    uint32_t        pattern_id;
    bool            active;
    char            name[MMON_MAX_NAME_LEN];
    uint8_t         pattern[MMON_MAX_PATTERN_LEN];
    uint32_t        pattern_len;
    uint8_t         mask[MMON_MAX_PATTERN_LEN];     /* Wildcard mask */
    bool            has_mask;
    uint32_t        severity;
    uint32_t        finding_type;
    uint64_t        match_count;
} mmon_pattern_t;

/**
 * Scan finding
 */
typedef struct {
    uint32_t        finding_id;
    uint32_t        vm_id;
    uint32_t        finding_type;
    uint32_t        severity;
    uint32_t        watch_id;
    uint32_t        pattern_id;
    uint64_t        gpa;
    char            description[MMON_MAX_NAME_LEN];
    uint64_t        timestamp;
} mmon_finding_t;

/**
 * Per-VM monitoring state
 */
typedef struct {
    uint32_t        vm_id;
    bool            active;
    uint32_t        watch_count;
    uint64_t        total_scans;
    uint64_t        total_findings;
    uint64_t        last_scan_time;
} mmon_vm_state_t;

/**
 * Memory monitor context
 */
typedef struct {
    bool                initialized;
    mmon_watch_t        watches[MMON_MAX_WATCHES];
    uint32_t            watch_count;
    uint32_t            next_watch_id;
    mmon_pattern_t      patterns[MMON_MAX_PATTERNS];
    uint32_t            pattern_count;
    uint32_t            next_pattern_id;
    mmon_finding_t      findings[MMON_MAX_FINDINGS];
    uint32_t            finding_count;
    uint32_t            finding_head;       /* Ring buffer head */
    uint32_t            next_finding_id;
    mmon_vm_state_t     vms[MMON_MAX_VMS];
    uint32_t            vm_count;
    uint64_t            total_scans;
    uint64_t            total_findings;
    uint64_t            total_integrity_checks;
    uint64_t            total_pattern_scans;
} mmon_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static mmon_ctx_t *g_mmon_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t mmon_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static mmon_watch_t *mmon_find_watch(uint32_t watch_id)
{
    uint32_t i;

    if (!g_mmon_ctx)
        return NULL;

    for (i = 0; i < g_mmon_ctx->watch_count; i++) {
        if (g_mmon_ctx->watches[i].watch_id == watch_id &&
            g_mmon_ctx->watches[i].state != MMON_WATCH_INACTIVE)
            return &g_mmon_ctx->watches[i];
    }

    return NULL;
}

static mmon_vm_state_t *mmon_find_vm(uint32_t vm_id)
{
    uint32_t i;

    if (!g_mmon_ctx)
        return NULL;

    for (i = 0; i < g_mmon_ctx->vm_count; i++) {
        if (g_mmon_ctx->vms[i].vm_id == vm_id &&
            g_mmon_ctx->vms[i].active)
            return &g_mmon_ctx->vms[i];
    }

    return NULL;
}

/**
 * Record a finding
 */
static void mmon_record_finding(uint32_t vm_id, uint32_t finding_type,
                                 uint32_t severity, uint32_t watch_id,
                                 uint32_t pattern_id, uint64_t gpa,
                                 const char *description)
{
    mmon_finding_t *finding;
    mmon_vm_state_t *vm;
    uint32_t idx;

    idx = g_mmon_ctx->finding_head % MMON_MAX_FINDINGS;
    finding = &g_mmon_ctx->findings[idx];

    crypto_secure_zero(finding, sizeof(mmon_finding_t));
    finding->finding_id = g_mmon_ctx->next_finding_id++;
    finding->vm_id = vm_id;
    finding->finding_type = finding_type;
    finding->severity = severity;
    finding->watch_id = watch_id;
    finding->pattern_id = pattern_id;
    finding->gpa = gpa;
    finding->timestamp = mmon_get_timestamp();

    if (description) {
        size_t len = strlen(description);
        if (len >= MMON_MAX_NAME_LEN) len = MMON_MAX_NAME_LEN - 1;
        memcpy(finding->description, description, len);
    }

    g_mmon_ctx->finding_head++;
    if (g_mmon_ctx->finding_count < MMON_MAX_FINDINGS)
        g_mmon_ctx->finding_count++;

    g_mmon_ctx->total_findings++;

    vm = mmon_find_vm(vm_id);
    if (vm)
        vm->total_findings++;

    pr_warn("memory_monitor: finding vm=%u type=%u sev=%u gpa=0x%llx: %s\n",
            vm_id, finding_type, severity,
            (unsigned long long)gpa,
            description ? description : "");
}

/**
 * Simple pattern matching with optional wildcard mask
 */
static bool mmon_pattern_match(const uint8_t *data, size_t data_len,
                                const mmon_pattern_t *pat)
{
    size_t i, j;

    if (pat->pattern_len > data_len)
        return false;

    for (i = 0; i <= data_len - pat->pattern_len; i++) {
        bool match = true;

        for (j = 0; j < pat->pattern_len; j++) {
            uint8_t d = data[i + j];
            uint8_t p = pat->pattern[j];

            if (pat->has_mask) {
                d &= pat->mask[j];
                p &= pat->mask[j];
            }

            if (d != p) {
                match = false;
                break;
            }
        }

        if (match)
            return true;
    }

    return false;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the memory monitor
 *
 * @return  0 on success, negative on error
 */
int mmon_init(void)
{
    if (g_mmon_ctx) {
        pr_warn("memory_monitor: already initialized\n");
        return -EALREADY;
    }

    g_mmon_ctx = kzalloc(sizeof(mmon_ctx_t), 0);
    if (!g_mmon_ctx) {
        pr_err("memory_monitor: failed to allocate context\n");
        return -ENOMEM;
    }

    g_mmon_ctx->next_watch_id = 1;
    g_mmon_ctx->next_pattern_id = 1;
    g_mmon_ctx->next_finding_id = 1;
    g_mmon_ctx->initialized = true;

    pr_info("memory_monitor: initialized\n");
    return 0;
}

/**
 * Shutdown the memory monitor
 */
void mmon_shutdown(void)
{
    if (!g_mmon_ctx)
        return;

    kfree(g_mmon_ctx);
    g_mmon_ctx = NULL;

    pr_info("memory_monitor: shutdown complete\n");
}

/* ===========================================================================
 * VM Registration
 * ===========================================================================
 */

/**
 * Register a VM for memory monitoring
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int mmon_register_vm(uint32_t vm_id)
{
    mmon_vm_state_t *vm;

    if (!g_mmon_ctx || !g_mmon_ctx->initialized)
        return -EINVAL;

    if (mmon_find_vm(vm_id))
        return -EEXIST;

    if (g_mmon_ctx->vm_count >= MMON_MAX_VMS)
        return -ENOSPC;

    vm = &g_mmon_ctx->vms[g_mmon_ctx->vm_count];
    crypto_secure_zero(vm, sizeof(mmon_vm_state_t));

    vm->vm_id = vm_id;
    vm->active = true;

    g_mmon_ctx->vm_count++;

    pr_info("memory_monitor: registered VM %u\n", vm_id);
    return 0;
}

/**
 * Unregister a VM
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int mmon_unregister_vm(uint32_t vm_id)
{
    mmon_vm_state_t *vm;
    uint32_t i;

    vm = mmon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    /* Deactivate all watches for this VM */
    for (i = 0; i < g_mmon_ctx->watch_count; i++) {
        if (g_mmon_ctx->watches[i].vm_id == vm_id)
            g_mmon_ctx->watches[i].state = MMON_WATCH_INACTIVE;
    }

    vm->active = false;
    pr_info("memory_monitor: unregistered VM %u\n", vm_id);
    return 0;
}

/* ===========================================================================
 * Watch Management
 * ===========================================================================
 */

/**
 * Add a memory watch point
 *
 * @param vm_id         VM identifier
 * @param name          Watch name
 * @param watch_type    Type of watch
 * @param gpa           Guest physical address
 * @param size          Size of region to watch
 * @param critical      Whether this is a high-priority watch
 * @param watch_id      Output: assigned watch ID
 * @return              0 on success, negative on error
 */
int mmon_add_watch(uint32_t vm_id, const char *name,
                    uint32_t watch_type,
                    uint64_t gpa, uint64_t size,
                    bool critical, uint32_t *watch_id)
{
    mmon_watch_t *watch;
    mmon_vm_state_t *vm;

    if (!g_mmon_ctx || !g_mmon_ctx->initialized)
        return -EINVAL;

    if (!name || !watch_id || size == 0)
        return -EINVAL;

    vm = mmon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    if (g_mmon_ctx->watch_count >= MMON_MAX_WATCHES)
        return -ENOSPC;

    watch = &g_mmon_ctx->watches[g_mmon_ctx->watch_count];
    crypto_secure_zero(watch, sizeof(mmon_watch_t));

    watch->watch_id = g_mmon_ctx->next_watch_id++;
    watch->state = MMON_WATCH_ACTIVE;
    watch->vm_id = vm_id;
    watch->watch_type = watch_type;
    watch->gpa = gpa;
    watch->size = size;
    watch->critical = critical;

    size_t name_len = strlen(name);
    if (name_len >= MMON_MAX_NAME_LEN)
        name_len = MMON_MAX_NAME_LEN - 1;
    memcpy(watch->name, name, name_len);

    *watch_id = watch->watch_id;
    g_mmon_ctx->watch_count++;
    vm->watch_count++;

    pr_debug("memory_monitor: added watch '%s' id=%u vm=%u "
             "gpa=0x%llx size=0x%llx\n",
             name, watch->watch_id, vm_id,
             (unsigned long long)gpa,
             (unsigned long long)size);
    return 0;
}

/**
 * Remove a watch point
 *
 * @param watch_id  Watch ID to remove
 * @return          0 on success, negative on error
 */
int mmon_remove_watch(uint32_t watch_id)
{
    mmon_watch_t *watch;

    watch = mmon_find_watch(watch_id);
    if (!watch)
        return -ENOENT;

    watch->state = MMON_WATCH_INACTIVE;
    return 0;
}

/**
 * Set the integrity baseline for a watch
 *
 * @param watch_id  Watch ID
 * @param data      Current memory contents
 * @param data_len  Data length
 * @return          0 on success, negative on error
 */
int mmon_set_baseline(uint32_t watch_id, const uint8_t *data,
                       size_t data_len)
{
    mmon_watch_t *watch;
    int ret;

    if (!data)
        return -EINVAL;

    watch = mmon_find_watch(watch_id);
    if (!watch)
        return -ENOENT;

    crypto_sha3_256(data, data_len, watch->baseline_digest);

    watch->has_baseline = true;
    watch->last_checked = mmon_get_timestamp();

    return 0;
}

/* ===========================================================================
 * Pattern Management
 * ===========================================================================
 */

/**
 * Add a scan pattern (signature)
 *
 * @param name          Pattern name
 * @param pattern       Byte pattern to search for
 * @param pattern_len   Pattern length
 * @param mask          Wildcard mask (NULL for exact match)
 * @param severity      Finding severity when matched
 * @param finding_type  Finding type when matched
 * @param pattern_id    Output: assigned pattern ID
 * @return              0 on success, negative on error
 */
int mmon_add_pattern(const char *name,
                      const uint8_t *pattern, uint32_t pattern_len,
                      const uint8_t *mask,
                      uint32_t severity, uint32_t finding_type,
                      uint32_t *pattern_id)
{
    mmon_pattern_t *pat;

    if (!g_mmon_ctx || !g_mmon_ctx->initialized)
        return -EINVAL;

    if (!name || !pattern || !pattern_id)
        return -EINVAL;

    if (pattern_len == 0 || pattern_len > MMON_MAX_PATTERN_LEN)
        return -EINVAL;

    if (g_mmon_ctx->pattern_count >= MMON_MAX_PATTERNS)
        return -ENOSPC;

    pat = &g_mmon_ctx->patterns[g_mmon_ctx->pattern_count];
    crypto_secure_zero(pat, sizeof(mmon_pattern_t));

    pat->pattern_id = g_mmon_ctx->next_pattern_id++;
    pat->active = true;
    pat->pattern_len = pattern_len;
    pat->severity = severity;
    pat->finding_type = finding_type;

    memcpy(pat->pattern, pattern, pattern_len);

    if (mask) {
        memcpy(pat->mask, mask, pattern_len);
        pat->has_mask = true;
    }

    size_t name_len = strlen(name);
    if (name_len >= MMON_MAX_NAME_LEN)
        name_len = MMON_MAX_NAME_LEN - 1;
    memcpy(pat->name, name, name_len);

    *pattern_id = pat->pattern_id;
    g_mmon_ctx->pattern_count++;

    pr_info("memory_monitor: added pattern '%s' id=%u len=%u\n",
            name, pat->pattern_id, pattern_len);
    return 0;
}

/* ===========================================================================
 * Scanning Operations
 * ===========================================================================
 */

/**
 * Check integrity of a watched region
 *
 * @param watch_id  Watch ID
 * @param data      Current memory contents
 * @param data_len  Data length
 * @return          0 if integrity OK, 1 if modified, negative on error
 */
int mmon_check_integrity(uint32_t watch_id,
                          const uint8_t *data, size_t data_len)
{
    mmon_watch_t *watch;
    uint8_t current_digest[MMON_DIGEST_SIZE];
    int ret;

    if (!data)
        return -EINVAL;

    watch = mmon_find_watch(watch_id);
    if (!watch)
        return -ENOENT;

    if (!watch->has_baseline) {
        pr_warn("memory_monitor: watch %u has no baseline\n", watch_id);
        return -EINVAL;
    }

    crypto_sha3_256(data, data_len, current_digest);

    g_mmon_ctx->total_integrity_checks++;
    watch->last_checked = mmon_get_timestamp();

    if (crypto_secure_compare(current_digest, watch->baseline_digest,
                               MMON_DIGEST_SIZE) != 0) {
        watch->state = MMON_WATCH_TRIGGERED;
        watch->trigger_count++;

        mmon_record_finding(watch->vm_id, MMON_FIND_INTEGRITY_FAIL,
                            watch->critical ? MMON_FIND_CRITICAL :
                            MMON_FIND_WARNING,
                            watch_id, 0, watch->gpa, watch->name);
        return 1;
    }

    return 0;
}

/**
 * Scan a memory region for patterns
 *
 * @param vm_id     VM identifier
 * @param gpa       Guest physical address
 * @param data      Memory contents
 * @param data_len  Data length
 * @return          Number of matches found, negative on error
 */
int mmon_scan_patterns(uint32_t vm_id, uint64_t gpa,
                        const uint8_t *data, size_t data_len)
{
    uint32_t matches = 0;
    uint32_t i;

    if (!g_mmon_ctx || !g_mmon_ctx->initialized)
        return -EINVAL;

    if (!data || data_len == 0)
        return -EINVAL;

    g_mmon_ctx->total_pattern_scans++;

    for (i = 0; i < g_mmon_ctx->pattern_count; i++) {
        mmon_pattern_t *pat = &g_mmon_ctx->patterns[i];

        if (!pat->active)
            continue;

        if (mmon_pattern_match(data, data_len, pat)) {
            pat->match_count++;
            matches++;

            mmon_record_finding(vm_id, pat->finding_type,
                                pat->severity, 0, pat->pattern_id,
                                gpa, pat->name);
        }
    }

    return (int)matches;
}

/**
 * Run a full scan on all watches for a VM
 *
 * @param vm_id         VM identifier
 * @param read_cb       Callback to read guest memory:
 *                      read_cb(vm_id, gpa, buffer, size, user_data)
 * @param user_data     Opaque data passed to callback
 * @param findings_out  Output: number of findings
 * @return              0 on success, negative on error
 */
int mmon_scan_vm(uint32_t vm_id,
                  int (*read_cb)(uint32_t vm_id, uint64_t gpa,
                                 uint8_t *buffer, size_t size,
                                 void *user_data),
                  void *user_data, uint32_t *findings_out)
{
    mmon_vm_state_t *vm;
    uint32_t findings = 0;
    uint32_t i;

    if (!g_mmon_ctx || !g_mmon_ctx->initialized)
        return -EINVAL;

    if (!read_cb)
        return -EINVAL;

    vm = mmon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    g_mmon_ctx->total_scans++;
    vm->total_scans++;
    vm->last_scan_time = mmon_get_timestamp();

    for (i = 0; i < g_mmon_ctx->watch_count; i++) {
        mmon_watch_t *watch = &g_mmon_ctx->watches[i];
        uint8_t *buffer;
        int ret;

        if (watch->state == MMON_WATCH_INACTIVE)
            continue;

        if (watch->vm_id != vm_id)
            continue;

        /* Allocate buffer for region */
        buffer = kzalloc(watch->size, 0);
        if (!buffer)
            continue;

        /* Read guest memory */
        ret = read_cb(vm_id, watch->gpa, buffer, watch->size, user_data);
        if (ret != 0) {
            kfree(buffer);
            continue;
        }

        /* Integrity check */
        if (watch->watch_type == MMON_WATCH_INTEGRITY &&
            watch->has_baseline) {
            ret = mmon_check_integrity(watch->watch_id,
                                        buffer, watch->size);
            if (ret > 0)
                findings++;
        }

        /* Pattern scan */
        if (watch->watch_type == MMON_WATCH_PATTERN) {
            ret = mmon_scan_patterns(vm_id, watch->gpa,
                                     buffer, watch->size);
            if (ret > 0)
                findings += ret;
        }

        kfree(buffer);
    }

    if (findings_out)
        *findings_out = findings;

    pr_info("memory_monitor: scan complete vm=%u findings=%u\n",
            vm_id, findings);
    return 0;
}

/**
 * Handle a write-protect EPT violation
 *
 * Called by the VMM when a write-protected page is accessed.
 *
 * @param vm_id     VM identifier
 * @param gpa       Faulting guest physical address
 * @return          0 on success, negative on error
 */
int mmon_handle_write_violation(uint32_t vm_id, uint64_t gpa)
{
    uint32_t i;

    if (!g_mmon_ctx || !g_mmon_ctx->initialized)
        return -EINVAL;

    for (i = 0; i < g_mmon_ctx->watch_count; i++) {
        mmon_watch_t *watch = &g_mmon_ctx->watches[i];

        if (watch->state == MMON_WATCH_INACTIVE)
            continue;

        if (watch->vm_id != vm_id)
            continue;

        if (watch->watch_type != MMON_WATCH_WRITE)
            continue;

        if (gpa >= watch->gpa && gpa < watch->gpa + watch->size) {
            watch->state = MMON_WATCH_TRIGGERED;
            watch->trigger_count++;

            mmon_record_finding(vm_id, MMON_FIND_WRITE_DETECT,
                                watch->critical ? MMON_FIND_CRITICAL :
                                MMON_FIND_WARNING,
                                watch->watch_id, 0, gpa, watch->name);
            return 0;
        }
    }

    return 0;
}

/**
 * Get recent findings
 *
 * @param offset        Offset from most recent
 * @param finding_id    Output: finding ID
 * @param vm_id         Output: VM ID
 * @param finding_type  Output: finding type
 * @param severity      Output: severity
 * @param gpa           Output: GPA
 * @return              0 on success, -ENOENT if no more findings
 */
int mmon_get_finding(uint32_t offset, uint32_t *finding_id,
                      uint32_t *vm_id, uint32_t *finding_type,
                      uint32_t *severity, uint64_t *gpa)
{
    mmon_finding_t *finding;
    uint32_t idx;

    if (!g_mmon_ctx || g_mmon_ctx->finding_count == 0)
        return -ENOENT;

    if (offset >= g_mmon_ctx->finding_count)
        return -ENOENT;

    idx = (g_mmon_ctx->finding_head - 1 - offset) % MMON_MAX_FINDINGS;
    finding = &g_mmon_ctx->findings[idx];

    if (finding_id)     *finding_id = finding->finding_id;
    if (vm_id)          *vm_id = finding->vm_id;
    if (finding_type)   *finding_type = finding->finding_type;
    if (severity)       *severity = finding->severity;
    if (gpa)            *gpa = finding->gpa;

    return 0;
}

/**
 * Get memory monitor statistics
 */
void mmon_get_stats(uint64_t *total_scans, uint64_t *total_findings,
                     uint64_t *integrity_checks, uint64_t *pattern_scans,
                     uint32_t *num_watches, uint32_t *num_patterns)
{
    if (!g_mmon_ctx)
        return;

    if (total_scans)        *total_scans = g_mmon_ctx->total_scans;
    if (total_findings)     *total_findings = g_mmon_ctx->total_findings;
    if (integrity_checks)   *integrity_checks = g_mmon_ctx->total_integrity_checks;
    if (pattern_scans)      *pattern_scans = g_mmon_ctx->total_pattern_scans;
    if (num_watches)        *num_watches = g_mmon_ctx->watch_count;
    if (num_patterns)       *num_patterns = g_mmon_ctx->pattern_count;
}
