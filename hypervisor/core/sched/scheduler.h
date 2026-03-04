/* ===========================================================================
 * QuantaVirt Hypervisor - Internal Scheduler Types and API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal scheduler dispatch framework with pluggable scheduling policies.
 * Supports credit, credit2, real-time, and ARINC 653 policies.
 * For the public scheduler API, use <quantavirt/sched.h>.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_SCHED_SCHEDULER_H
#define QUANTAVIRT_CORE_SCHED_SCHEDULER_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Scheduler Constants
 * ===========================================================================
 */

#define SCHED_MAX_POLICIES      4
#define SCHED_NAME_LEN          32
#define SCHED_DEFAULT_SLICE_MS  10
#define SCHED_MAX_VCPUS         4096

/* ===========================================================================
 * Scheduler vCPU Descriptor
 * ===========================================================================
 */

/**
 * Per-vCPU scheduler metadata.
 * Tracks scheduling state, runtime accounting, and policy-specific data.
 */
typedef struct sched_vcpu {
    void        *vcpu;              /* Generic vCPU pointer */
    uint32_t    vcpu_id;
    uint32_t    vm_id;
    uint32_t    pcpu;               /* Assigned physical CPU */
    int32_t     priority;           /* Scheduling priority */
    uint64_t    runtime_ns;         /* Total CPU time consumed */
    uint64_t    last_run_ns;        /* Last time this vCPU ran */
    uint64_t    slice_ns;           /* Time slice in nanoseconds */
    uint64_t    remaining_ns;       /* Remaining time in current slice */
    bool        runnable;           /* Is vCPU runnable? */
    bool        running;            /* Currently executing? */
    bool        blocked;            /* Waiting for event? */
    void        *policy_data;       /* Per-policy scheduler data */
} sched_vcpu_t;

/* ===========================================================================
 * Scheduling Policy Interface
 * ===========================================================================
 */

/**
 * Pluggable scheduling policy operations.
 * Each policy implements this vtable to provide its scheduling algorithm.
 */
typedef struct sched_policy {
    char name[SCHED_NAME_LEN];

    /* Lifecycle */
    int  (*init)(void);
    void (*shutdown)(void);

    /* vCPU management */
    int  (*insert_vcpu)(sched_vcpu_t *sv);
    void (*remove_vcpu)(sched_vcpu_t *sv);

    /* Scheduling decisions */
    sched_vcpu_t *(*pick_next)(uint32_t pcpu);
    void (*yield)(sched_vcpu_t *sv);
    void (*block)(sched_vcpu_t *sv);
    void (*wake)(sched_vcpu_t *sv);
    void (*tick)(uint32_t pcpu);

    /* Priority adjustment */
    void (*adjust_priority)(sched_vcpu_t *sv, int32_t new_prio);
} sched_policy_t;

/* ===========================================================================
 * Scheduler Core State
 * ===========================================================================
 */

typedef struct scheduler {
    sched_policy_t  *policies[SCHED_MAX_POLICIES];
    uint32_t        policy_count;
    uint32_t        active_policy;
    sched_vcpu_t    vcpus[SCHED_MAX_VCPUS];
    uint32_t        vcpu_count;
    uint64_t        tick_interval_ns;
    volatile uint32_t lock;
    bool            initialized;
} scheduler_t;

/* ===========================================================================
 * Scheduler Core API
 * ===========================================================================
 */

/**
 * Initialize the scheduler framework.
 * @return 0 on success
 */
int scheduler_init(void);

/**
 * Register a scheduling policy.
 * @param policy    Policy operations structure
 * @return          0 on success, negative errno on failure
 */
int scheduler_register_policy(sched_policy_t *policy);

/**
 * Switch the active scheduling policy.
 * @param index     Policy index (order of registration)
 * @return          0 on success, -EINVAL if index out of range
 */
int scheduler_set_policy(uint32_t index);

/**
 * Add a vCPU to the scheduler.
 * @param vcpu      vCPU pointer
 * @param vcpu_id   vCPU identifier
 * @param vm_id     VM identifier
 * @param pcpu      Initial physical CPU assignment
 * @return          0 on success
 */
int scheduler_insert_vcpu(void *vcpu, uint32_t vcpu_id, uint32_t vm_id,
                          uint32_t pcpu);

/**
 * Remove a vCPU from the scheduler.
 * @param vcpu_id   vCPU identifier
 * @param vm_id     VM identifier
 * @return          0 on success, -ENOENT if not found
 */
int scheduler_remove_vcpu(uint32_t vcpu_id, uint32_t vm_id);

/**
 * Select the next vCPU to run on a physical CPU.
 * @param pcpu      Physical CPU number
 * @return          Selected scheduler vCPU, or NULL if idle
 */
sched_vcpu_t *scheduler_pick_next(uint32_t pcpu);

/**
 * Voluntarily yield the current vCPU's time slice.
 * @param sv    Currently running scheduler vCPU
 */
void scheduler_yield(sched_vcpu_t *sv);

/**
 * Block the current vCPU (waiting for I/O, etc.).
 * @param sv    vCPU to block
 */
void scheduler_block(sched_vcpu_t *sv);

/**
 * Wake a blocked vCPU.
 * @param sv    vCPU to wake
 */
void scheduler_wake(sched_vcpu_t *sv);

/**
 * Timer tick handler - update accounting and trigger rescheduling.
 * @param pcpu  Physical CPU that received the tick
 */
void scheduler_tick(uint32_t pcpu);

/**
 * Get total number of scheduled vCPUs.
 */
uint32_t scheduler_get_vcpu_count(void);

/**
 * Set the scheduler tick interval.
 * @param interval_ms   Tick interval in milliseconds
 */
void scheduler_set_tick_interval(uint32_t interval_ms);

/* ===========================================================================
 * External Dependencies
 * ===========================================================================
 */

/**
 * Monotonic clock read (provided by timer subsystem).
 */
extern uint64_t clocksource_read_ns(void);

#endif /* QUANTAVIRT_CORE_SCHED_SCHEDULER_H */
