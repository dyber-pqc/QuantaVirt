/* ===========================================================================
 * QuantaVirt Hypervisor - Syscall Monitor
 * File: security/introspection/syscall_monitor.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Guest VM syscall monitoring via VMM introspection. Intercepts and
 * inspects guest system calls without guest cooperation. Supports
 * configurable monitoring policies, per-VM syscall filtering, and
 * integration with the anomaly detection subsystem.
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

#define SMON_MAX_VMS            64
#define SMON_MAX_RULES          128
#define SMON_MAX_EVENTS         4096
#define SMON_MAX_NAME_LEN       64
#define SMON_MAX_SYSCALLS       512

/* Monitoring modes */
#define SMON_MODE_DISABLED      0x00
#define SMON_MODE_PASSIVE       0x01    /* Log only */
#define SMON_MODE_ACTIVE        0x02    /* Can block syscalls */

/* Syscall categories */
#define SMON_CAT_PROCESS        0x01    /* Process management */
#define SMON_CAT_FILE           0x02    /* File operations */
#define SMON_CAT_NETWORK        0x03    /* Network operations */
#define SMON_CAT_MEMORY         0x04    /* Memory management */
#define SMON_CAT_IPC            0x05    /* Inter-process communication */
#define SMON_CAT_DEVICE         0x06    /* Device I/O */
#define SMON_CAT_PRIVILEGE      0x07    /* Privilege changes */
#define SMON_CAT_MODULE         0x08    /* Kernel module operations */

/* Rule actions */
#define SMON_ACTION_ALLOW       0x01
#define SMON_ACTION_LOG         0x02
#define SMON_ACTION_ALERT       0x03
#define SMON_ACTION_BLOCK       0x04

/* Alert severity levels */
#define SMON_SEV_INFO           0x01
#define SMON_SEV_WARNING        0x02
#define SMON_SEV_CRITICAL       0x03

/* Common syscall numbers (Linux x86-64 ABI) */
#define SMON_SYS_READ           0
#define SMON_SYS_WRITE          1
#define SMON_SYS_OPEN           2
#define SMON_SYS_CLOSE          3
#define SMON_SYS_MMAP           9
#define SMON_SYS_MPROTECT       10
#define SMON_SYS_EXECVE         59
#define SMON_SYS_FORK           57
#define SMON_SYS_CLONE          56
#define SMON_SYS_KILL           62
#define SMON_SYS_SOCKET         41
#define SMON_SYS_CONNECT        42
#define SMON_SYS_ACCEPT         43
#define SMON_SYS_PTRACE         101
#define SMON_SYS_INIT_MODULE    175
#define SMON_SYS_DELETE_MODULE  176
#define SMON_SYS_MOUNT          165
#define SMON_SYS_SETUID         105

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Syscall monitoring rule
 */
typedef struct {
    uint32_t        rule_id;
    bool            active;
    uint32_t        vm_id;          /* 0 = applies to all VMs */
    uint32_t        syscall_nr;     /* Specific syscall number */
    uint32_t        category;       /* Or match by category */
    bool            match_by_cat;   /* Match by category vs syscall nr */
    uint32_t        action;
    uint32_t        severity;
    char            description[SMON_MAX_NAME_LEN];
    uint64_t        hit_count;
} smon_rule_t;

/**
 * Syscall event record
 */
typedef struct {
    uint32_t        event_id;
    uint32_t        vm_id;
    uint32_t        vcpu_id;
    uint32_t        syscall_nr;
    uint64_t        args[6];        /* Syscall arguments */
    uint64_t        return_value;
    uint32_t        pid;            /* Guest process ID */
    uint32_t        uid;            /* Guest user ID */
    uint32_t        matched_rule_id;
    uint32_t        action_taken;
    uint64_t        timestamp;
} smon_event_t;

/**
 * Per-VM monitoring state
 */
typedef struct {
    uint32_t        vm_id;
    bool            active;
    uint32_t        mode;
    uint64_t        total_syscalls;
    uint64_t        blocked_syscalls;
    uint64_t        logged_syscalls;
    uint64_t        alerted_syscalls;
    bool            per_syscall_count_enabled;
    uint64_t        syscall_counts[SMON_MAX_SYSCALLS];
} smon_vm_state_t;

/**
 * Syscall monitor context
 */
typedef struct {
    bool                initialized;
    smon_rule_t         rules[SMON_MAX_RULES];
    uint32_t            rule_count;
    uint32_t            next_rule_id;
    smon_vm_state_t     vms[SMON_MAX_VMS];
    uint32_t            vm_count;
    smon_event_t        events[SMON_MAX_EVENTS];
    uint32_t            event_count;
    uint32_t            event_head;     /* Ring buffer head */
    uint32_t            next_event_id;
    uint64_t            total_intercepted;
    uint64_t            total_blocked;
    uint64_t            total_alerts;
} smon_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static smon_ctx_t *g_smon_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t smon_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static smon_vm_state_t *smon_find_vm(uint32_t vm_id)
{
    uint32_t i;

    if (!g_smon_ctx)
        return NULL;

    for (i = 0; i < g_smon_ctx->vm_count; i++) {
        if (g_smon_ctx->vms[i].vm_id == vm_id &&
            g_smon_ctx->vms[i].active)
            return &g_smon_ctx->vms[i];
    }

    return NULL;
}

/**
 * Get the syscall category
 */
static uint32_t smon_get_syscall_category(uint32_t syscall_nr)
{
    switch (syscall_nr) {
    case SMON_SYS_FORK:
    case SMON_SYS_CLONE:
    case SMON_SYS_EXECVE:
    case SMON_SYS_KILL:
        return SMON_CAT_PROCESS;

    case SMON_SYS_READ:
    case SMON_SYS_WRITE:
    case SMON_SYS_OPEN:
    case SMON_SYS_CLOSE:
    case SMON_SYS_MOUNT:
        return SMON_CAT_FILE;

    case SMON_SYS_SOCKET:
    case SMON_SYS_CONNECT:
    case SMON_SYS_ACCEPT:
        return SMON_CAT_NETWORK;

    case SMON_SYS_MMAP:
    case SMON_SYS_MPROTECT:
        return SMON_CAT_MEMORY;

    case SMON_SYS_PTRACE:
        return SMON_CAT_IPC;

    case SMON_SYS_INIT_MODULE:
    case SMON_SYS_DELETE_MODULE:
        return SMON_CAT_MODULE;

    case SMON_SYS_SETUID:
        return SMON_CAT_PRIVILEGE;

    default:
        return 0;
    }
}

/**
 * Find the first matching rule for a syscall
 */
static smon_rule_t *smon_match_rule(uint32_t vm_id, uint32_t syscall_nr)
{
    uint32_t category;
    uint32_t i;

    category = smon_get_syscall_category(syscall_nr);

    for (i = 0; i < g_smon_ctx->rule_count; i++) {
        smon_rule_t *rule = &g_smon_ctx->rules[i];

        if (!rule->active)
            continue;

        /* Check VM scope */
        if (rule->vm_id != 0 && rule->vm_id != vm_id)
            continue;

        /* Match by category or syscall number */
        if (rule->match_by_cat) {
            if (rule->category == category)
                return rule;
        } else {
            if (rule->syscall_nr == syscall_nr)
                return rule;
        }
    }

    return NULL;
}

/**
 * Record a syscall event
 */
static void smon_record_event(uint32_t vm_id, uint32_t vcpu_id,
                               uint32_t syscall_nr, const uint64_t *args,
                               uint32_t pid, uint32_t uid,
                               uint32_t rule_id, uint32_t action)
{
    smon_event_t *event;
    uint32_t idx;

    idx = g_smon_ctx->event_head % SMON_MAX_EVENTS;
    event = &g_smon_ctx->events[idx];

    crypto_secure_zero(event, sizeof(smon_event_t));
    event->event_id = g_smon_ctx->next_event_id++;
    event->vm_id = vm_id;
    event->vcpu_id = vcpu_id;
    event->syscall_nr = syscall_nr;
    event->pid = pid;
    event->uid = uid;
    event->matched_rule_id = rule_id;
    event->action_taken = action;
    event->timestamp = smon_get_timestamp();

    if (args)
        memcpy(event->args, args, sizeof(event->args));

    g_smon_ctx->event_head++;
    if (g_smon_ctx->event_count < SMON_MAX_EVENTS)
        g_smon_ctx->event_count++;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the syscall monitor
 *
 * @return  0 on success, negative on error
 */
int smon_init(void)
{
    if (g_smon_ctx) {
        pr_warn("syscall_monitor: already initialized\n");
        return -EALREADY;
    }

    g_smon_ctx = kzalloc(sizeof(smon_ctx_t), 0);
    if (!g_smon_ctx) {
        pr_err("syscall_monitor: failed to allocate context\n");
        return -ENOMEM;
    }

    g_smon_ctx->next_rule_id = 1;
    g_smon_ctx->next_event_id = 1;
    g_smon_ctx->initialized = true;

    pr_info("syscall_monitor: initialized\n");
    return 0;
}

/**
 * Shutdown the syscall monitor
 */
void smon_shutdown(void)
{
    if (!g_smon_ctx)
        return;

    kfree(g_smon_ctx);
    g_smon_ctx = NULL;

    pr_info("syscall_monitor: shutdown complete\n");
}

/* ===========================================================================
 * VM Registration
 * ===========================================================================
 */

/**
 * Register a VM for syscall monitoring
 *
 * @param vm_id     VM identifier
 * @param mode      Monitoring mode (PASSIVE/ACTIVE)
 * @return          0 on success, negative on error
 */
int smon_register_vm(uint32_t vm_id, uint32_t mode)
{
    smon_vm_state_t *vm;

    if (!g_smon_ctx || !g_smon_ctx->initialized)
        return -EINVAL;

    if (smon_find_vm(vm_id))
        return -EEXIST;

    if (g_smon_ctx->vm_count >= SMON_MAX_VMS)
        return -ENOSPC;

    vm = &g_smon_ctx->vms[g_smon_ctx->vm_count];
    crypto_secure_zero(vm, sizeof(smon_vm_state_t));

    vm->vm_id = vm_id;
    vm->active = true;
    vm->mode = mode;

    g_smon_ctx->vm_count++;

    pr_info("syscall_monitor: registered VM %u (mode=%s)\n",
            vm_id, mode == SMON_MODE_ACTIVE ? "active" : "passive");
    return 0;
}

/**
 * Unregister a VM
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int smon_unregister_vm(uint32_t vm_id)
{
    smon_vm_state_t *vm;

    vm = smon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    vm->active = false;
    pr_info("syscall_monitor: unregistered VM %u\n", vm_id);
    return 0;
}

/**
 * Enable per-syscall counting for a VM
 *
 * @param vm_id     VM identifier
 * @param enable    Whether to enable counting
 * @return          0 on success, negative on error
 */
int smon_enable_counting(uint32_t vm_id, bool enable)
{
    smon_vm_state_t *vm;

    vm = smon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    vm->per_syscall_count_enabled = enable;
    return 0;
}

/* ===========================================================================
 * Rule Management
 * ===========================================================================
 */

/**
 * Add a monitoring rule for a specific syscall
 *
 * @param vm_id         VM ID (0 for all VMs)
 * @param syscall_nr    Syscall number to monitor
 * @param action        Action to take (ALLOW/LOG/ALERT/BLOCK)
 * @param severity      Alert severity
 * @param description   Rule description
 * @param rule_id       Output: assigned rule ID
 * @return              0 on success, negative on error
 */
int smon_add_syscall_rule(uint32_t vm_id, uint32_t syscall_nr,
                           uint32_t action, uint32_t severity,
                           const char *description, uint32_t *rule_id)
{
    smon_rule_t *rule;

    if (!g_smon_ctx || !g_smon_ctx->initialized)
        return -EINVAL;

    if (!description || !rule_id)
        return -EINVAL;

    if (g_smon_ctx->rule_count >= SMON_MAX_RULES)
        return -ENOSPC;

    rule = &g_smon_ctx->rules[g_smon_ctx->rule_count];
    crypto_secure_zero(rule, sizeof(smon_rule_t));

    rule->rule_id = g_smon_ctx->next_rule_id++;
    rule->active = true;
    rule->vm_id = vm_id;
    rule->syscall_nr = syscall_nr;
    rule->match_by_cat = false;
    rule->action = action;
    rule->severity = severity;

    size_t desc_len = strlen(description);
    if (desc_len >= SMON_MAX_NAME_LEN)
        desc_len = SMON_MAX_NAME_LEN - 1;
    memcpy(rule->description, description, desc_len);

    *rule_id = rule->rule_id;
    g_smon_ctx->rule_count++;

    pr_info("syscall_monitor: added rule %u: syscall %u -> %s\n",
            rule->rule_id, syscall_nr,
            action == SMON_ACTION_BLOCK ? "block" :
            action == SMON_ACTION_ALERT ? "alert" :
            action == SMON_ACTION_LOG ? "log" : "allow");
    return 0;
}

/**
 * Add a monitoring rule for a syscall category
 *
 * @param vm_id         VM ID (0 for all VMs)
 * @param category      Syscall category
 * @param action        Action to take
 * @param severity      Alert severity
 * @param description   Rule description
 * @param rule_id       Output: assigned rule ID
 * @return              0 on success, negative on error
 */
int smon_add_category_rule(uint32_t vm_id, uint32_t category,
                            uint32_t action, uint32_t severity,
                            const char *description, uint32_t *rule_id)
{
    smon_rule_t *rule;

    if (!g_smon_ctx || !g_smon_ctx->initialized)
        return -EINVAL;

    if (!description || !rule_id)
        return -EINVAL;

    if (g_smon_ctx->rule_count >= SMON_MAX_RULES)
        return -ENOSPC;

    rule = &g_smon_ctx->rules[g_smon_ctx->rule_count];
    crypto_secure_zero(rule, sizeof(smon_rule_t));

    rule->rule_id = g_smon_ctx->next_rule_id++;
    rule->active = true;
    rule->vm_id = vm_id;
    rule->category = category;
    rule->match_by_cat = true;
    rule->action = action;
    rule->severity = severity;

    size_t desc_len = strlen(description);
    if (desc_len >= SMON_MAX_NAME_LEN)
        desc_len = SMON_MAX_NAME_LEN - 1;
    memcpy(rule->description, description, desc_len);

    *rule_id = rule->rule_id;
    g_smon_ctx->rule_count++;

    return 0;
}

/**
 * Remove a monitoring rule
 *
 * @param rule_id   Rule ID to remove
 * @return          0 on success, negative on error
 */
int smon_remove_rule(uint32_t rule_id)
{
    uint32_t i;

    if (!g_smon_ctx)
        return -EINVAL;

    for (i = 0; i < g_smon_ctx->rule_count; i++) {
        if (g_smon_ctx->rules[i].rule_id == rule_id) {
            g_smon_ctx->rules[i].active = false;
            return 0;
        }
    }

    return -ENOENT;
}

/* ===========================================================================
 * Syscall Interception
 * ===========================================================================
 */

/**
 * Process an intercepted syscall
 *
 * Called by the VMM when a guest syscall is intercepted.
 *
 * @param vm_id         VM identifier
 * @param vcpu_id       Virtual CPU identifier
 * @param syscall_nr    Syscall number
 * @param args          Syscall arguments (6 args)
 * @param pid           Guest process ID (from guest OS state)
 * @param uid           Guest user ID
 * @param blocked       Output: whether the syscall should be blocked
 * @return              0 on success, negative on error
 */
int smon_intercept(uint32_t vm_id, uint32_t vcpu_id,
                    uint32_t syscall_nr, const uint64_t *args,
                    uint32_t pid, uint32_t uid, bool *blocked)
{
    smon_vm_state_t *vm;
    smon_rule_t *rule;
    uint32_t action;

    if (!g_smon_ctx || !g_smon_ctx->initialized)
        return -EINVAL;

    if (blocked)
        *blocked = false;

    vm = smon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    if (vm->mode == SMON_MODE_DISABLED)
        return 0;

    g_smon_ctx->total_intercepted++;
    vm->total_syscalls++;

    /* Update per-syscall count */
    if (vm->per_syscall_count_enabled && syscall_nr < SMON_MAX_SYSCALLS)
        vm->syscall_counts[syscall_nr]++;

    /* Find matching rule */
    rule = smon_match_rule(vm_id, syscall_nr);
    if (!rule) {
        /* No matching rule - default allow */
        return 0;
    }

    action = rule->action;
    rule->hit_count++;

    /* Cannot block in passive mode */
    if (vm->mode == SMON_MODE_PASSIVE && action == SMON_ACTION_BLOCK)
        action = SMON_ACTION_ALERT;

    switch (action) {
    case SMON_ACTION_LOG:
        vm->logged_syscalls++;
        smon_record_event(vm_id, vcpu_id, syscall_nr, args,
                          pid, uid, rule->rule_id, action);
        break;

    case SMON_ACTION_ALERT:
        vm->alerted_syscalls++;
        g_smon_ctx->total_alerts++;
        smon_record_event(vm_id, vcpu_id, syscall_nr, args,
                          pid, uid, rule->rule_id, action);
        pr_warn("syscall_monitor: ALERT vm=%u pid=%u syscall=%u: %s\n",
                vm_id, pid, syscall_nr, rule->description);
        break;

    case SMON_ACTION_BLOCK:
        vm->blocked_syscalls++;
        g_smon_ctx->total_blocked++;
        smon_record_event(vm_id, vcpu_id, syscall_nr, args,
                          pid, uid, rule->rule_id, action);
        if (blocked)
            *blocked = true;
        pr_warn("syscall_monitor: BLOCKED vm=%u pid=%u syscall=%u: %s\n",
                vm_id, pid, syscall_nr, rule->description);
        break;

    case SMON_ACTION_ALLOW:
    default:
        break;
    }

    return 0;
}

/**
 * Get recent events for a VM
 *
 * @param vm_id         VM ID (0 for all)
 * @param offset        Offset from most recent
 * @param event_id      Output: event ID
 * @param syscall_nr    Output: syscall number
 * @param action_taken  Output: action taken
 * @param pid           Output: guest PID
 * @return              0 on success, -ENOENT if no more events
 */
int smon_get_event(uint32_t vm_id, uint32_t offset,
                    uint32_t *event_id, uint32_t *syscall_nr,
                    uint32_t *action_taken, uint32_t *pid)
{
    smon_event_t *event;
    uint32_t idx;
    uint32_t checked = 0;
    uint32_t found = 0;

    if (!g_smon_ctx || g_smon_ctx->event_count == 0)
        return -ENOENT;

    /* Search backwards from head */
    for (checked = 0; checked < g_smon_ctx->event_count; checked++) {
        idx = (g_smon_ctx->event_head - 1 - checked) % SMON_MAX_EVENTS;
        event = &g_smon_ctx->events[idx];

        if (vm_id != 0 && event->vm_id != vm_id)
            continue;

        if (found == offset) {
            if (event_id)       *event_id = event->event_id;
            if (syscall_nr)     *syscall_nr = event->syscall_nr;
            if (action_taken)   *action_taken = event->action_taken;
            if (pid)            *pid = event->pid;
            return 0;
        }
        found++;
    }

    return -ENOENT;
}

/**
 * Get syscall count for a specific syscall on a VM
 *
 * @param vm_id         VM identifier
 * @param syscall_nr    Syscall number
 * @param count         Output: call count
 * @return              0 on success, negative on error
 */
int smon_get_syscall_count(uint32_t vm_id, uint32_t syscall_nr,
                            uint64_t *count)
{
    smon_vm_state_t *vm;

    if (!count)
        return -EINVAL;

    vm = smon_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    if (!vm->per_syscall_count_enabled)
        return -ENOTSUP;

    if (syscall_nr >= SMON_MAX_SYSCALLS) {
        *count = 0;
        return 0;
    }

    *count = vm->syscall_counts[syscall_nr];
    return 0;
}

/**
 * Get syscall monitor statistics
 */
void smon_get_stats(uint64_t *total_intercepted, uint64_t *total_blocked,
                     uint64_t *total_alerts, uint32_t *num_rules,
                     uint32_t *num_vms)
{
    if (!g_smon_ctx)
        return;

    if (total_intercepted)  *total_intercepted = g_smon_ctx->total_intercepted;
    if (total_blocked)      *total_blocked = g_smon_ctx->total_blocked;
    if (total_alerts)       *total_alerts = g_smon_ctx->total_alerts;
    if (num_rules)          *num_rules = g_smon_ctx->rule_count;
    if (num_vms)            *num_vms = g_smon_ctx->vm_count;
}
