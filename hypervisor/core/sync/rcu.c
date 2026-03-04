/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Read-Copy-Update (RCU) Implementation
 *
 * Lightweight RCU for read-mostly data structures. Readers access
 * shared data without locks; writers defer freeing old versions
 * until all readers from the previous epoch have finished.
 *
 * This is a simplified epoch-based RCU suitable for the hypervisor's
 * needs (CPU topology, VM lists, device registries).
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * RCU Configuration
 * =========================================================================== */

#define RCU_MAX_CPUS        256
#define RCU_CALLBACK_BATCH  64

#define barrier()       __asm__ volatile("" ::: "memory")
#define cpu_relax()     __asm__ volatile("pause" ::: "memory")
#define smp_mb()        __asm__ volatile("mfence" ::: "memory")

/* ===========================================================================
 * RCU Types
 * =========================================================================== */

typedef void (*rcu_callback_t)(void *data);

typedef struct rcu_callback_entry {
    rcu_callback_t func;
    void *data;
    uint64_t epoch;
    struct rcu_callback_entry *next;
} rcu_callback_entry_t;

typedef struct rcu_percpu {
    volatile uint64_t epoch;        /* This CPU's observed epoch */
    volatile bool in_read_section;  /* Inside rcu_read_lock/unlock */
    uint32_t nesting;               /* Nesting depth of read sections */
} rcu_percpu_t;

typedef struct rcu_state {
    volatile uint64_t global_epoch; /* Current global epoch */
    rcu_percpu_t percpu[RCU_MAX_CPUS];
    rcu_callback_entry_t *callbacks_head;
    rcu_callback_entry_t *callbacks_tail;
    uint32_t callback_count;
    volatile uint32_t guard;        /* Protects callback list */
    uint32_t nr_cpus;               /* Number of active CPUs */
    bool initialized;
} rcu_state_t;

/* Global RCU state */
static rcu_state_t g_rcu;

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

static inline void rcu_guard_lock(void)
{
    while (__sync_lock_test_and_set(&g_rcu.guard, 1))
        cpu_relax();
}

static inline void rcu_guard_unlock(void)
{
    __sync_lock_release(&g_rcu.guard);
}

static inline uint16_t rcu_get_cpu(void)
{
    uint32_t ecx;
    __asm__ volatile("rdtscp" : "=c"(ecx) :: "eax", "edx");
    return (uint16_t)(ecx & 0xFFF);
}

/* ===========================================================================
 * RCU Initialization
 * =========================================================================== */

/**
 * rcu_init - Initialize the RCU subsystem
 * @nr_cpus: Number of CPUs in the system
 *
 * Must be called once during hypervisor initialization.
 */
int rcu_init(uint32_t nr_cpus)
{
    uint32_t i;

    if (nr_cpus > RCU_MAX_CPUS)
        return -22; /* -EINVAL */

    g_rcu.global_epoch = 1;
    g_rcu.callbacks_head = NULL;
    g_rcu.callbacks_tail = NULL;
    g_rcu.callback_count = 0;
    g_rcu.guard = 0;
    g_rcu.nr_cpus = nr_cpus;

    for (i = 0; i < nr_cpus; i++) {
        g_rcu.percpu[i].epoch = 0;
        g_rcu.percpu[i].in_read_section = false;
        g_rcu.percpu[i].nesting = 0;
    }

    smp_mb();
    g_rcu.initialized = true;

    return 0;
}

/* ===========================================================================
 * RCU Read-Side Operations
 * =========================================================================== */

/**
 * rcu_read_lock - Enter an RCU read-side critical section
 *
 * Marks the current CPU as being in a read section, preventing
 * grace periods from completing. Supports nesting.
 */
void rcu_read_lock(void)
{
    uint16_t cpu = rcu_get_cpu();
    rcu_percpu_t *pcpu;

    if (cpu >= g_rcu.nr_cpus)
        return;

    pcpu = &g_rcu.percpu[cpu];

    pcpu->nesting++;
    if (pcpu->nesting == 1) {
        pcpu->epoch = g_rcu.global_epoch;
        pcpu->in_read_section = true;
        barrier();
    }
}

/**
 * rcu_read_unlock - Exit an RCU read-side critical section
 *
 * Marks the CPU as having passed through a quiescent state
 * when the outermost nesting level is released.
 */
void rcu_read_unlock(void)
{
    uint16_t cpu = rcu_get_cpu();
    rcu_percpu_t *pcpu;

    if (cpu >= g_rcu.nr_cpus)
        return;

    pcpu = &g_rcu.percpu[cpu];

    if (pcpu->nesting > 0) {
        pcpu->nesting--;
        if (pcpu->nesting == 0) {
            barrier();
            pcpu->in_read_section = false;
        }
    }
}

/**
 * rcu_dereference - Load an RCU-protected pointer
 * @pp: Pointer to the RCU-protected pointer
 *
 * Must be called within rcu_read_lock/rcu_read_unlock.
 * Returns the current value of the pointer with appropriate barriers.
 */
void *rcu_dereference(void *volatile *pp)
{
    void *p;

    barrier();
    p = *pp;
    barrier();

    return p;
}

/* ===========================================================================
 * RCU Write-Side Operations
 * =========================================================================== */

/**
 * rcu_assign_pointer - Publish a new RCU-protected pointer
 * @pp: Pointer to the RCU-protected pointer
 * @value: New value to publish
 *
 * Ensures all prior stores are visible before the pointer update.
 */
void rcu_assign_pointer(void *volatile *pp, void *value)
{
    smp_mb();
    *pp = value;
}

/**
 * rcu_check_quiescent - Check if all CPUs passed a quiescent state
 * @epoch: The epoch to check against
 *
 * Returns true if all CPUs have either exited their read sections
 * or entered a read section with a newer epoch.
 */
static bool rcu_check_quiescent(uint64_t epoch)
{
    uint32_t i;

    for (i = 0; i < g_rcu.nr_cpus; i++) {
        rcu_percpu_t *pcpu = &g_rcu.percpu[i];

        if (pcpu->in_read_section && pcpu->epoch <= epoch)
            return false;
    }

    return true;
}

/**
 * rcu_synchronize - Wait for a full grace period
 *
 * Blocks until all pre-existing RCU read-side critical sections
 * have completed. After this returns, it is safe to free old data.
 */
void rcu_synchronize(void)
{
    uint64_t epoch;

    if (!g_rcu.initialized)
        return;

    /* Advance the global epoch */
    smp_mb();
    epoch = __sync_fetch_and_add(&g_rcu.global_epoch, 1);

    /* Wait for all CPUs to pass through a quiescent state */
    while (!rcu_check_quiescent(epoch))
        cpu_relax();

    smp_mb();
}

/* ===========================================================================
 * Deferred Callbacks
 * =========================================================================== */

/* External memory allocator */
extern void *_kzalloc(size_t size);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *ptr);
#define GFP_KERNEL 0

/**
 * rcu_call - Schedule a callback after the next grace period
 * @func: Callback function
 * @data: Data pointer passed to callback
 *
 * The callback will be invoked after all current readers have
 * finished their critical sections.
 */
int rcu_call(rcu_callback_t func, void *data)
{
    rcu_callback_entry_t *entry;

    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry)
        return -12; /* -ENOMEM */

    entry->func = func;
    entry->data = data;
    entry->epoch = g_rcu.global_epoch;
    entry->next = NULL;

    rcu_guard_lock();

    if (g_rcu.callbacks_tail)
        g_rcu.callbacks_tail->next = entry;
    else
        g_rcu.callbacks_head = entry;

    g_rcu.callbacks_tail = entry;
    g_rcu.callback_count++;

    rcu_guard_unlock();

    return 0;
}

/**
 * rcu_call_kfree - Convenience: free memory after grace period
 * @ptr: Pointer to free
 */
static void rcu_kfree_callback(void *data)
{
    kfree(data);
}

int rcu_call_kfree(void *ptr)
{
    return rcu_call(rcu_kfree_callback, ptr);
}

/**
 * rcu_process_callbacks - Process pending RCU callbacks
 *
 * Should be called periodically (e.g., from timer interrupt or
 * idle loop) to execute deferred callbacks whose grace periods
 * have completed.
 *
 * Returns the number of callbacks executed.
 */
int rcu_process_callbacks(void)
{
    rcu_callback_entry_t *entry, *next;
    rcu_callback_entry_t *ready_head = NULL;
    rcu_callback_entry_t *ready_tail = NULL;
    int processed = 0;
    uint64_t current_epoch;

    if (!g_rcu.initialized)
        return 0;

    current_epoch = g_rcu.global_epoch;
    (void)current_epoch;

    rcu_guard_lock();

    /* Collect callbacks whose grace period has passed */
    entry = g_rcu.callbacks_head;
    g_rcu.callbacks_head = NULL;
    g_rcu.callbacks_tail = NULL;

    while (entry) {
        next = entry->next;

        if (rcu_check_quiescent(entry->epoch)) {
            /* Grace period passed: add to ready list */
            entry->next = NULL;
            if (ready_tail)
                ready_tail->next = entry;
            else
                ready_head = entry;
            ready_tail = entry;
            g_rcu.callback_count--;
        } else {
            /* Not ready: put back on pending list */
            entry->next = NULL;
            if (g_rcu.callbacks_tail)
                g_rcu.callbacks_tail->next = entry;
            else
                g_rcu.callbacks_head = entry;
            g_rcu.callbacks_tail = entry;
        }

        entry = next;
    }

    rcu_guard_unlock();

    /* Execute ready callbacks outside the lock */
    entry = ready_head;
    while (entry) {
        next = entry->next;
        entry->func(entry->data);
        kfree(entry);
        processed++;
        entry = next;
    }

    return processed;
}

/**
 * rcu_barrier - Wait for all pending callbacks to complete
 *
 * Synchronizes and then processes all pending callbacks.
 */
void rcu_barrier(void)
{
    rcu_synchronize();

    while (g_rcu.callback_count > 0) {
        rcu_process_callbacks();
        rcu_synchronize();
    }
}
