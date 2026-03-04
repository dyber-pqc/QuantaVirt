/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Scheduler Dispatch Framework
 *
 * Main scheduler that dispatches to pluggable scheduling policies
 * (credit, credit2, real-time). Handles vCPU yield, block, wake,
 * and periodic scheduling decisions via timer ticks.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Scheduler Types
 * =========================================================================== */

#define SCHED_MAX_POLICIES      4
#define SCHED_NAME_LEN          32
#define SCHED_DEFAULT_SLICE_MS  10
#define SCHED_MAX_VCPUS         4096

typedef struct sched_vcpu {
    void *vcpu;                 /* Generic vCPU pointer */
    uint32_t vcpu_id;
    uint32_t vm_id;
    uint32_t pcpu;              /* Assigned physical CPU */
    int32_t priority;           /* Scheduling priority */
    uint64_t runtime_ns;        /* Total CPU time consumed */
    uint64_t last_run_ns;       /* Last time this vCPU ran */
    uint64_t slice_ns;          /* Time slice in nanoseconds */
    uint64_t remaining_ns;      /* Remaining time in current slice */
    bool runnable;              /* Is vCPU runnable? */
    bool running;               /* Currently executing? */
    bool blocked;               /* Waiting for event? */
    void *policy_data;          /* Per-policy scheduler data */
} sched_vcpu_t;

typedef struct sched_policy {
    char name[SCHED_NAME_LEN];
    int (*init)(void);
    void (*shutdown)(void);
    int (*insert_vcpu)(sched_vcpu_t *sv);
    void (*remove_vcpu)(sched_vcpu_t *sv);
    sched_vcpu_t *(*pick_next)(uint32_t pcpu);
    void (*yield)(sched_vcpu_t *sv);
    void (*block)(sched_vcpu_t *sv);
    void (*wake)(sched_vcpu_t *sv);
    void (*tick)(uint32_t pcpu);
    void (*adjust_priority)(sched_vcpu_t *sv, int32_t new_prio);
} sched_policy_t;

typedef struct scheduler {
    sched_policy_t *policies[SCHED_MAX_POLICIES];
    uint32_t policy_count;
    uint32_t active_policy;
    sched_vcpu_t vcpus[SCHED_MAX_VCPUS];
    uint32_t vcpu_count;
    uint64_t tick_interval_ns;
    volatile uint32_t lock;
    bool initialized;
} scheduler_t;

static scheduler_t g_sched;

extern uint64_t clocksource_read_ns(void);
extern size_t qv_strlcpy(char *, const char *, size_t);

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void sched_lock(void)
{
    while (__sync_lock_test_and_set(&g_sched.lock, 1))
        cpu_relax();
}

static inline void sched_unlock(void)
{
    __sync_lock_release(&g_sched.lock);
}

/* ===========================================================================
 * Scheduler Core
 * =========================================================================== */

/**
 * scheduler_init - Initialize the scheduler framework
 */
int scheduler_init(void)
{
    uint32_t i;

    g_sched.policy_count = 0;
    g_sched.active_policy = 0;
    g_sched.vcpu_count = 0;
    g_sched.tick_interval_ns = SCHED_DEFAULT_SLICE_MS * 1000000ULL;
    g_sched.lock = 0;

    for (i = 0; i < SCHED_MAX_POLICIES; i++)
        g_sched.policies[i] = NULL;

    for (i = 0; i < SCHED_MAX_VCPUS; i++) {
        g_sched.vcpus[i].vcpu = NULL;
        g_sched.vcpus[i].runnable = false;
        g_sched.vcpus[i].running = false;
        g_sched.vcpus[i].blocked = false;
    }

    g_sched.initialized = true;
    pr_info("scheduler: framework initialized (tick=%llu ms)",
            SCHED_DEFAULT_SLICE_MS);
    return 0;
}

/**
 * scheduler_register_policy - Register a scheduling policy
 * @policy: Policy operations structure
 */
int scheduler_register_policy(sched_policy_t *policy)
{
    if (!policy)
        return -22;

    if (g_sched.policy_count >= SCHED_MAX_POLICIES)
        return -12; /* -ENOMEM */

    g_sched.policies[g_sched.policy_count] = policy;

    if (policy->init) {
        int ret = policy->init();
        if (ret < 0)
            return ret;
    }

    pr_info("scheduler: registered policy '%s'", policy->name);
    g_sched.policy_count++;

    return 0;
}

/**
 * scheduler_set_policy - Switch the active scheduling policy
 * @index: Policy index
 */
int scheduler_set_policy(uint32_t index)
{
    if (index >= g_sched.policy_count)
        return -22;

    g_sched.active_policy = index;
    pr_info("scheduler: active policy set to '%s'",
            g_sched.policies[index]->name);
    return 0;
}

static inline sched_policy_t *sched_active_policy(void)
{
    return g_sched.policies[g_sched.active_policy];
}

/**
 * scheduler_insert_vcpu - Add a vCPU to the scheduler
 * @vcpu: vCPU pointer
 * @vcpu_id: vCPU ID
 * @vm_id: VM ID
 * @pcpu: Initial physical CPU assignment
 */
int scheduler_insert_vcpu(void *vcpu, uint32_t vcpu_id, uint32_t vm_id,
                          uint32_t pcpu)
{
    sched_vcpu_t *sv;
    sched_policy_t *policy;

    sched_lock();

    if (g_sched.vcpu_count >= SCHED_MAX_VCPUS) {
        sched_unlock();
        return -12;
    }

    sv = &g_sched.vcpus[g_sched.vcpu_count];
    sv->vcpu = vcpu;
    sv->vcpu_id = vcpu_id;
    sv->vm_id = vm_id;
    sv->pcpu = pcpu;
    sv->priority = 0;
    sv->runtime_ns = 0;
    sv->last_run_ns = 0;
    sv->slice_ns = g_sched.tick_interval_ns;
    sv->remaining_ns = sv->slice_ns;
    sv->runnable = true;
    sv->running = false;
    sv->blocked = false;
    sv->policy_data = NULL;

    g_sched.vcpu_count++;

    policy = sched_active_policy();
    if (policy && policy->insert_vcpu)
        policy->insert_vcpu(sv);

    sched_unlock();
    return 0;
}

/**
 * scheduler_remove_vcpu - Remove a vCPU from the scheduler
 * @vcpu_id: vCPU ID
 * @vm_id: VM ID
 */
int scheduler_remove_vcpu(uint32_t vcpu_id, uint32_t vm_id)
{
    uint32_t i;
    sched_policy_t *policy;

    sched_lock();

    for (i = 0; i < g_sched.vcpu_count; i++) {
        if (g_sched.vcpus[i].vcpu_id == vcpu_id &&
            g_sched.vcpus[i].vm_id == vm_id) {

            policy = sched_active_policy();
            if (policy && policy->remove_vcpu)
                policy->remove_vcpu(&g_sched.vcpus[i]);

            /* Move last entry into this slot */
            if (i < g_sched.vcpu_count - 1) {
                g_sched.vcpus[i] = g_sched.vcpus[g_sched.vcpu_count - 1];
            }
            g_sched.vcpu_count--;

            sched_unlock();
            return 0;
        }
    }

    sched_unlock();
    return -2; /* -ENOENT */
}

/**
 * scheduler_pick_next - Select the next vCPU to run on a CPU
 * @pcpu: Physical CPU
 *
 * Returns the selected scheduler vCPU, or NULL if idle.
 */
sched_vcpu_t *scheduler_pick_next(uint32_t pcpu)
{
    sched_policy_t *policy = sched_active_policy();
    sched_vcpu_t *sv = NULL;

    if (policy && policy->pick_next)
        sv = policy->pick_next(pcpu);

    if (sv) {
        sv->running = true;
        sv->last_run_ns = clocksource_read_ns();
    }

    return sv;
}

/**
 * scheduler_yield - Voluntarily yield the current vCPU's time slice
 * @sv: Currently running scheduler vCPU
 */
void scheduler_yield(sched_vcpu_t *sv)
{
    sched_policy_t *policy;

    if (!sv)
        return;

    sv->running = false;
    sv->remaining_ns = 0;

    policy = sched_active_policy();
    if (policy && policy->yield)
        policy->yield(sv);
}

/**
 * scheduler_block - Block the current vCPU (waiting for I/O, etc.)
 * @sv: vCPU to block
 */
void scheduler_block(sched_vcpu_t *sv)
{
    sched_policy_t *policy;

    if (!sv)
        return;

    sv->running = false;
    sv->runnable = false;
    sv->blocked = true;

    policy = sched_active_policy();
    if (policy && policy->block)
        policy->block(sv);
}

/**
 * scheduler_wake - Wake a blocked vCPU
 * @sv: vCPU to wake
 */
void scheduler_wake(sched_vcpu_t *sv)
{
    sched_policy_t *policy;

    if (!sv)
        return;

    sv->blocked = false;
    sv->runnable = true;
    sv->remaining_ns = sv->slice_ns;

    policy = sched_active_policy();
    if (policy && policy->wake)
        policy->wake(sv);
}

/**
 * scheduler_tick - Timer tick handler
 * @pcpu: Physical CPU that received the tick
 *
 * Called from the timer interrupt to update accounting and
 * potentially trigger rescheduling.
 */
void scheduler_tick(uint32_t pcpu)
{
    sched_policy_t *policy;
    uint64_t now = clocksource_read_ns();
    uint32_t i;

    /* Update runtime accounting for running vCPUs */
    for (i = 0; i < g_sched.vcpu_count; i++) {
        sched_vcpu_t *sv = &g_sched.vcpus[i];
        if (sv->running && sv->pcpu == pcpu && sv->last_run_ns > 0) {
            uint64_t delta = now - sv->last_run_ns;
            sv->runtime_ns += delta;
            sv->last_run_ns = now;

            if (sv->remaining_ns > delta)
                sv->remaining_ns -= delta;
            else
                sv->remaining_ns = 0;
        }
    }

    policy = sched_active_policy();
    if (policy && policy->tick)
        policy->tick(pcpu);
}

/**
 * scheduler_get_vcpu_count - Get total number of scheduled vCPUs
 */
uint32_t scheduler_get_vcpu_count(void)
{
    return g_sched.vcpu_count;
}

/**
 * scheduler_set_tick_interval - Set the scheduler tick interval
 * @interval_ms: Tick interval in milliseconds
 */
void scheduler_set_tick_interval(uint32_t interval_ms)
{
    g_sched.tick_interval_ns = (uint64_t)interval_ms * 1000000ULL;
}
