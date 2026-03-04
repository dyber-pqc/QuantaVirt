/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Signal/Notification Framework
 *
 * Lightweight one-to-many signal delivery for hypervisor-internal
 * notifications. Supports registering handlers for named signals
 * and broadcasting to all registered listeners.
 *
 * Signals are pre-defined with well-known IDs (e.g., SIGNAL_VM_CREATED)
 * so that subsystems can register interest before the signal source
 * is fully initialized. Per-signal masking is supported for deferred
 * notification delivery.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define SIGNAL_MAX          64
#define SIGNAL_MAX_HANDLERS 16
#define SIGNAL_NAME_LEN     32

/* Signal priority levels for handler ordering */
#define SIGNAL_PRI_LOW      0
#define SIGNAL_PRI_NORMAL   1
#define SIGNAL_PRI_HIGH     2

typedef void (*signal_handler_t)(uint32_t signal_id, void *data);

typedef struct signal_handler_entry {
    signal_handler_t handler;
    void *data;
    uint32_t priority;      /* SIGNAL_PRI_* for invocation ordering */
    bool active;
} signal_handler_entry_t;

typedef struct signal_def {
    char name[SIGNAL_NAME_LEN];
    signal_handler_entry_t handlers[SIGNAL_MAX_HANDLERS];
    uint32_t handler_count;
    uint64_t fire_count;
    uint64_t last_fire_tsc;     /* TSC timestamp of last fire */
    bool defined;
    bool masked;                /* Deferred delivery when masked */
    bool deferred_pending;      /* A signal was deferred while masked */
    void *deferred_data;        /* Data for deferred signal */
} signal_def_t;

typedef struct signal_state {
    signal_def_t signals[SIGNAL_MAX];
    uint32_t count;
    volatile uint32_t lock;
    bool initialized;
} signal_state_t;

static signal_state_t g_signals;

extern size_t qv_strlcpy(char *, const char *, size_t);
extern int qv_strcmp(const char *, const char *);

/* Forward declaration for signal_register_priority (defined later in this file) */
int signal_register_priority(uint32_t signal_id, signal_handler_t handler,
                             void *data, uint32_t priority);

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void sig_lock(void)
{
    while (__sync_lock_test_and_set(&g_signals.lock, 1))
        cpu_relax();
}

static inline void sig_unlock(void)
{
    __sync_lock_release(&g_signals.lock);
}

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* Well-known signal IDs */
#define SIGNAL_VM_CREATED       1
#define SIGNAL_VM_DESTROYED     2
#define SIGNAL_VM_STARTED       3
#define SIGNAL_VM_STOPPED       4
#define SIGNAL_VM_PAUSED        5
#define SIGNAL_VM_RESUMED       6
#define SIGNAL_CPU_ONLINE       7
#define SIGNAL_CPU_OFFLINE      8
#define SIGNAL_SHUTDOWN         9
#define SIGNAL_PANIC            10
#define SIGNAL_MEMORY_LOW       11
#define SIGNAL_DEVICE_ADDED     12
#define SIGNAL_DEVICE_REMOVED   13

/**
 * signal_init - Initialize the signal framework.
 *
 * Clears all signal definitions and handler registrations.
 * Returns 0 on success.
 */
int signal_init(void)
{
    uint32_t i, j;

    for (i = 0; i < SIGNAL_MAX; i++) {
        g_signals.signals[i].name[0] = '\0';
        g_signals.signals[i].handler_count = 0;
        g_signals.signals[i].fire_count = 0;
        g_signals.signals[i].last_fire_tsc = 0;
        g_signals.signals[i].defined = false;
        g_signals.signals[i].masked = false;
        g_signals.signals[i].deferred_pending = false;
        g_signals.signals[i].deferred_data = NULL;

        for (j = 0; j < SIGNAL_MAX_HANDLERS; j++) {
            g_signals.signals[i].handlers[j].active = false;
            g_signals.signals[i].handlers[j].priority = SIGNAL_PRI_NORMAL;
        }
    }

    g_signals.count = 0;
    g_signals.lock = 0;
    g_signals.initialized = true;

    pr_info("signal: framework initialized (%u signals, %u handlers/signal)",
            SIGNAL_MAX, SIGNAL_MAX_HANDLERS);
    return 0;
}

/**
 * signal_shutdown - Shut down the signal framework.
 */
void signal_shutdown(void)
{
    uint32_t i, j;

    sig_lock();

    for (i = 0; i < SIGNAL_MAX; i++) {
        for (j = 0; j < SIGNAL_MAX_HANDLERS; j++)
            g_signals.signals[i].handlers[j].active = false;
        g_signals.signals[i].defined = false;
        g_signals.signals[i].handler_count = 0;
    }

    g_signals.count = 0;
    g_signals.initialized = false;

    sig_unlock();

    pr_info("signal: shut down");
}

/**
 * signal_define - Define a new signal type.
 * @signal_id: Signal ID (0 to SIGNAL_MAX-1)
 * @name: Human-readable signal name
 *
 * Returns 0 on success, -EEXIST if already defined, -EINVAL if bad ID.
 */
int signal_define(uint32_t signal_id, const char *name)
{
    if (signal_id >= SIGNAL_MAX || !name)
        return -22; /* -EINVAL */

    sig_lock();

    if (g_signals.signals[signal_id].defined) {
        sig_unlock();
        return -17; /* -EEXIST */
    }

    qv_strlcpy(g_signals.signals[signal_id].name, name, SIGNAL_NAME_LEN);
    g_signals.signals[signal_id].defined = true;
    g_signals.signals[signal_id].masked = false;
    g_signals.signals[signal_id].deferred_pending = false;
    g_signals.count++;

    sig_unlock();

    pr_debug("signal: defined signal %u '%s'", signal_id, name);
    return 0;
}

/**
 * signal_register - Register a handler for a signal.
 * @signal_id: Signal ID
 * @handler: Callback function
 * @data: Opaque data passed to handler
 *
 * Returns 0 on success, negative errno on failure.
 */
int signal_register(uint32_t signal_id, signal_handler_t handler, void *data)
{
    return signal_register_priority(signal_id, handler, data,
                                    SIGNAL_PRI_NORMAL);
}

/**
 * signal_register_priority - Register a handler with priority.
 * @signal_id: Signal ID
 * @handler: Callback function
 * @data: Opaque data passed to handler
 * @priority: SIGNAL_PRI_LOW, SIGNAL_PRI_NORMAL, or SIGNAL_PRI_HIGH
 *
 * Higher-priority handlers are invoked first during signal delivery.
 * Returns 0 on success, negative errno on failure.
 */
int signal_register_priority(uint32_t signal_id, signal_handler_t handler,
                             void *data, uint32_t priority)
{
    signal_def_t *sig;
    uint32_t i;

    if (signal_id >= SIGNAL_MAX || !handler)
        return -22;

    sig_lock();

    sig = &g_signals.signals[signal_id];
    if (!sig->defined) {
        sig_unlock();
        return -2; /* -ENOENT */
    }

    for (i = 0; i < SIGNAL_MAX_HANDLERS; i++) {
        if (!sig->handlers[i].active) {
            sig->handlers[i].handler = handler;
            sig->handlers[i].data = data;
            sig->handlers[i].priority = priority;
            sig->handlers[i].active = true;
            sig->handler_count++;
            sig_unlock();
            return 0;
        }
    }

    sig_unlock();
    return -12; /* -ENOMEM */
}

/**
 * signal_unregister - Remove a handler from a signal.
 * @signal_id: Signal ID
 * @handler: Handler function to remove
 *
 * Returns 0 on success, -ENOENT if not found.
 */
int signal_unregister(uint32_t signal_id, signal_handler_t handler)
{
    signal_def_t *sig;
    uint32_t i;

    if (signal_id >= SIGNAL_MAX)
        return -22;

    sig_lock();

    sig = &g_signals.signals[signal_id];

    for (i = 0; i < SIGNAL_MAX_HANDLERS; i++) {
        if (sig->handlers[i].active && sig->handlers[i].handler == handler) {
            sig->handlers[i].active = false;
            sig->handler_count--;
            sig_unlock();
            return 0;
        }
    }

    sig_unlock();
    return -2; /* -ENOENT */
}

/**
 * signal_fire - Broadcast a signal to all registered handlers.
 * @signal_id: Signal ID
 * @data: Data passed to handlers (overrides per-handler data if non-NULL)
 *
 * Invokes handlers in priority order: HIGH first, then NORMAL, then LOW.
 * If the signal is masked, the signal is deferred until unmasked.
 *
 * Returns 0 on success, negative errno on failure.
 */
int signal_fire(uint32_t signal_id, void *data)
{
    signal_def_t *sig;
    uint32_t i, pri;

    if (signal_id >= SIGNAL_MAX)
        return -22;

    sig = &g_signals.signals[signal_id];
    if (!sig->defined)
        return -2;

    /* If masked, defer delivery */
    if (sig->masked) {
        sig->deferred_pending = true;
        sig->deferred_data = data;
        return 0;
    }

    sig->fire_count++;
    sig->last_fire_tsc = rdtsc();

    /* Invoke handlers in priority order: HIGH -> NORMAL -> LOW */
    for (pri = SIGNAL_PRI_HIGH; pri != UINT32_MAX; pri--) {
        for (i = 0; i < SIGNAL_MAX_HANDLERS; i++) {
            if (sig->handlers[i].active &&
                sig->handlers[i].priority == pri) {
                sig->handlers[i].handler(signal_id,
                    data ? data : sig->handlers[i].data);
            }
        }
        if (pri == 0)
            break;
    }

    return 0;
}

/**
 * signal_mask - Mask a signal, deferring delivery.
 * @signal_id: Signal ID
 *
 * While masked, signal_fire() records the pending signal but does
 * not invoke handlers. Call signal_unmask() to deliver deferred signals.
 */
int signal_mask(uint32_t signal_id)
{
    if (signal_id >= SIGNAL_MAX)
        return -22;

    g_signals.signals[signal_id].masked = true;
    return 0;
}

/**
 * signal_unmask - Unmask a signal, delivering any deferred signal.
 * @signal_id: Signal ID
 *
 * If a signal was fired while masked, it is delivered now.
 */
int signal_unmask(uint32_t signal_id)
{
    signal_def_t *sig;

    if (signal_id >= SIGNAL_MAX)
        return -22;

    sig = &g_signals.signals[signal_id];
    sig->masked = false;

    /* Deliver deferred signal if pending */
    if (sig->deferred_pending) {
        sig->deferred_pending = false;
        signal_fire(signal_id, sig->deferred_data);
        sig->deferred_data = NULL;
    }

    return 0;
}

/**
 * signal_find_by_name - Look up a signal ID by its name.
 * @name: Signal name to find
 *
 * Returns signal ID, or UINT32_MAX if not found.
 */
uint32_t signal_find_by_name(const char *name)
{
    uint32_t i;

    if (!name)
        return UINT32_MAX;

    for (i = 0; i < SIGNAL_MAX; i++) {
        if (g_signals.signals[i].defined &&
            qv_strcmp(g_signals.signals[i].name, name) == 0)
            return i;
    }

    return UINT32_MAX;
}

/**
 * signal_get_fire_count - Get the number of times a signal has been fired.
 * @signal_id: Signal ID
 */
uint64_t signal_get_fire_count(uint32_t signal_id)
{
    if (signal_id >= SIGNAL_MAX)
        return 0;
    return g_signals.signals[signal_id].fire_count;
}

/**
 * signal_get_name - Get the name of a defined signal.
 * @signal_id: Signal ID
 *
 * Returns the name string, or NULL if signal is not defined.
 */
const char *signal_get_name(uint32_t signal_id)
{
    if (signal_id >= SIGNAL_MAX || !g_signals.signals[signal_id].defined)
        return NULL;
    return g_signals.signals[signal_id].name;
}

/**
 * signal_get_handler_count - Get number of registered handlers.
 * @signal_id: Signal ID
 */
uint32_t signal_get_handler_count(uint32_t signal_id)
{
    if (signal_id >= SIGNAL_MAX)
        return 0;
    return g_signals.signals[signal_id].handler_count;
}

/**
 * signal_is_defined - Check whether a signal ID is defined.
 * @signal_id: Signal ID
 */
bool signal_is_defined(uint32_t signal_id)
{
    if (signal_id >= SIGNAL_MAX)
        return false;
    return g_signals.signals[signal_id].defined;
}

/**
 * signal_dump - Dump all defined signals and their state.
 */
void signal_dump(void)
{
    uint32_t i;

    pr_info("signal: %u defined signals:", g_signals.count);

    for (i = 0; i < SIGNAL_MAX; i++) {
        signal_def_t *sig = &g_signals.signals[i];
        if (!sig->defined)
            continue;

        pr_info("  [%2u] '%s' handlers=%u fired=%lu %s%s",
                i, sig->name, sig->handler_count, sig->fire_count,
                sig->masked ? "masked " : "",
                sig->deferred_pending ? "[deferred]" : "");
    }
}
