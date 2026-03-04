/* ===========================================================================
 * QuantaVirt Hypervisor - Scheduler API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for vCPU scheduling across physical CPUs.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SCHED_H
#define QUANTAVIRT_SCHED_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

struct vcpu;

/* ===========================================================================
 * Scheduler Policy
 * ===========================================================================
 */

typedef enum {
    SCHED_POLICY_CREDIT  = 0,   /* Credit-based fair share */
    SCHED_POLICY_CREDIT2,       /* Credit2 scheduler */
    SCHED_POLICY_RT,            /* Real-time scheduler */
    SCHED_POLICY_ARINC653,      /* ARINC 653 partitioned */
    SCHED_POLICY_MAX
} sched_policy_t;

/* ===========================================================================
 * Scheduler Parameters
 * ===========================================================================
 */

typedef struct {
    sched_policy_t  policy;
    uint32_t        weight;         /* Proportional share weight */
    uint32_t        cap;            /* Maximum CPU cap (0 = unlimited) */
    int32_t         priority;       /* RT priority (higher = more urgent) */
    uint32_t        pcpu_affinity;  /* Bitmask of allowed pCPUs (0 = any) */
    uint64_t        timeslice_ns;   /* Time slice in nanoseconds */
} sched_params_t;

/* ===========================================================================
 * Scheduler Lifecycle
 * ===========================================================================
 */

/**
 * Initialize the scheduler subsystem.
 * @param policy    Default scheduling policy
 * @param num_cpus  Number of physical CPUs available
 * @return          0 on success, negative on error
 */
int sched_init(sched_policy_t policy, uint32_t num_cpus);

/**
 * Start the scheduler (begins dispatching vCPUs).
 * @return  0 on success
 */
int sched_start(void);

/**
 * Stop the scheduler.
 */
void sched_stop(void);

/**
 * Shut down and release all scheduler resources.
 */
void sched_shutdown(void);

/* ===========================================================================
 * vCPU Management
 * ===========================================================================
 */

/**
 * Add a vCPU to the scheduler.
 * @param vcpu    vCPU to schedule
 * @param params  Scheduling parameters (NULL for defaults)
 * @return        0 on success
 */
int sched_add_vcpu(struct vcpu *vcpu, const sched_params_t *params);

/**
 * Remove a vCPU from the scheduler.
 * @param vcpu  vCPU to remove
 * @return      0 on success
 */
int sched_remove_vcpu(struct vcpu *vcpu);

/**
 * Voluntarily yield the current time slice.
 */
void sched_yield(void);

/**
 * Wake a vCPU that is blocked/halted.
 * @param vcpu  vCPU to wake
 */
void sched_wake(struct vcpu *vcpu);

/**
 * Block the currently running vCPU.
 */
void sched_block(void);

/* ===========================================================================
 * Scheduler Tick
 * ===========================================================================
 */

/**
 * Called on each timer tick to update accounting and preempt if needed.
 * @param pcpu_id  Physical CPU that received the tick
 */
void sched_tick(uint32_t pcpu_id);

/* ===========================================================================
 * Query
 * ===========================================================================
 */

/**
 * Get the currently running vCPU on this pCPU.
 */
struct vcpu *sched_current_vcpu(void);

/**
 * Get scheduler statistics for a pCPU.
 */
uint64_t sched_get_idle_time(uint32_t pcpu_id);

#endif /* QUANTAVIRT_SCHED_H */
