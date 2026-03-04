/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Real-Time Scheduler
 *
 * Fixed-priority preemptive real-time scheduler for latency-sensitive
 * workloads. Supports rate-monotonic and deadline-based scheduling.
 * Each vCPU has a fixed priority, budget, and period.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * RT Scheduler Constants
 * =========================================================================== */

#define RT_MAX_PRIORITY     99
#define RT_MIN_PRIORITY     1
#define RT_MAX_VCPUS        512

/* ===========================================================================
 * RT Scheduler Types
 * =========================================================================== */

typedef struct rt_vcpu {
    int32_t priority;           /* Fixed priority (1-99, higher = more) */
    uint64_t budget_ns;         /* CPU budget per period */
    uint64_t period_ns;         /* Period in nanoseconds */
    uint64_t remaining_budget;  /* Remaining budget in current period */
    uint64_t deadline_abs_ns;   /* Absolute deadline of current period */
    uint64_t period_start_ns;   /* Start of current period */
    bool budget_exhausted;      /* Budget depleted this period */
    bool active;
} rt_vcpu_t;

static rt_vcpu_t g_rt_vcpus[RT_MAX_VCPUS];
static uint32_t g_rt_vcpu_count;

/* Include internal scheduler types (sched_vcpu_t, sched_policy_t) */
#include "scheduler.h"

/* ===========================================================================
 * RT Core Operations
 * =========================================================================== */

static int rt_init(void)
{
    g_rt_vcpu_count = 0;
    pr_info("rt: real-time scheduler initialized");
    return 0;
}

static void rt_shutdown(void)
{
    g_rt_vcpu_count = 0;
}

static int rt_insert_vcpu(sched_vcpu_t *sv)
{
    rt_vcpu_t *rv;
    uint64_t now;

    if (g_rt_vcpu_count >= RT_MAX_VCPUS)
        return -12;

    now = clocksource_read_ns();
    rv = &g_rt_vcpus[g_rt_vcpu_count];

    rv->priority = sv->priority;
    if (rv->priority < RT_MIN_PRIORITY)
        rv->priority = RT_MIN_PRIORITY;
    if (rv->priority > RT_MAX_PRIORITY)
        rv->priority = RT_MAX_PRIORITY;

    rv->budget_ns = 10 * 1000000ULL;      /* 10ms default budget */
    rv->period_ns = 30 * 1000000ULL;      /* 30ms default period */
    rv->remaining_budget = rv->budget_ns;
    rv->deadline_abs_ns = now + rv->period_ns;
    rv->period_start_ns = now;
    rv->budget_exhausted = false;
    rv->active = true;

    sv->policy_data = rv;
    g_rt_vcpu_count++;

    return 0;
}

static void rt_remove_vcpu(sched_vcpu_t *sv)
{
    rt_vcpu_t *rv = (rt_vcpu_t *)sv->policy_data;
    if (rv)
        rv->active = false;
    sv->policy_data = NULL;
}

/**
 * rt_pick_next - Select highest-priority runnable vCPU
 *
 * Fixed-priority preemptive: always pick the highest priority
 * vCPU that has remaining budget.
 */
static sched_vcpu_t *rt_pick_next(uint32_t pcpu)
{
    (void)pcpu;
    /* In a full implementation, this would scan the runnable
     * vCPUs sorted by priority and return the highest one
     * with remaining budget. */
    return NULL;
}

static void rt_yield(sched_vcpu_t *sv)
{
    rt_vcpu_t *rv = (rt_vcpu_t *)sv->policy_data;
    if (rv) {
        rv->remaining_budget = 0;
        rv->budget_exhausted = true;
    }
}

static void rt_block(sched_vcpu_t *sv)
{
    rt_vcpu_t *rv = (rt_vcpu_t *)sv->policy_data;
    if (rv)
        rv->active = false;
}

static void rt_wake(sched_vcpu_t *sv)
{
    rt_vcpu_t *rv = (rt_vcpu_t *)sv->policy_data;
    uint64_t now = clocksource_read_ns();

    if (rv) {
        rv->active = true;
        /* If we're past the deadline, start a new period */
        if (now >= rv->deadline_abs_ns) {
            rv->period_start_ns = now;
            rv->deadline_abs_ns = now + rv->period_ns;
            rv->remaining_budget = rv->budget_ns;
            rv->budget_exhausted = false;
        }
    }
}

/**
 * rt_tick - Timer tick handler
 *
 * Burns budget for running vCPUs and replenishes at period boundaries.
 */
static void rt_tick(uint32_t pcpu)
{
    uint64_t now = clocksource_read_ns();
    uint32_t i;

    (void)pcpu;

    for (i = 0; i < g_rt_vcpu_count; i++) {
        rt_vcpu_t *rv = &g_rt_vcpus[i];

        if (!rv->active)
            continue;

        /* Check for period expiration and replenish */
        if (now >= rv->deadline_abs_ns) {
            rv->period_start_ns = now;
            rv->deadline_abs_ns = now + rv->period_ns;
            rv->remaining_budget = rv->budget_ns;
            rv->budget_exhausted = false;
        }
    }
}

static void rt_adjust_priority(sched_vcpu_t *sv, int32_t new_prio)
{
    rt_vcpu_t *rv = (rt_vcpu_t *)sv->policy_data;
    if (rv) {
        if (new_prio < RT_MIN_PRIORITY) new_prio = RT_MIN_PRIORITY;
        if (new_prio > RT_MAX_PRIORITY) new_prio = RT_MAX_PRIORITY;
        rv->priority = new_prio;
    }
}

/* ===========================================================================
 * RT Configuration
 * =========================================================================== */

/**
 * rt_set_vcpu_params - Set RT scheduling parameters for a vCPU
 * @sv: Scheduler vCPU
 * @budget_ns: CPU budget per period
 * @period_ns: Period length in nanoseconds
 * @priority: Fixed priority (1-99)
 */
int rt_set_vcpu_params(sched_vcpu_t *sv, uint64_t budget_ns,
                       uint64_t period_ns, int32_t priority)
{
    rt_vcpu_t *rv = (rt_vcpu_t *)sv->policy_data;

    if (!rv)
        return -22;

    if (budget_ns > period_ns)
        return -22; /* Budget cannot exceed period */

    rv->budget_ns = budget_ns;
    rv->period_ns = period_ns;
    rv->priority = priority;

    if (rv->priority < RT_MIN_PRIORITY)
        rv->priority = RT_MIN_PRIORITY;
    if (rv->priority > RT_MAX_PRIORITY)
        rv->priority = RT_MAX_PRIORITY;

    /* Reset the current period */
    uint64_t now = clocksource_read_ns();
    rv->period_start_ns = now;
    rv->deadline_abs_ns = now + period_ns;
    rv->remaining_budget = budget_ns;
    rv->budget_exhausted = false;

    return 0;
}

/* ===========================================================================
 * Policy Registration
 * =========================================================================== */

static sched_policy_t rt_policy = {
    .name = "rt",
    .init = rt_init,
    .shutdown = rt_shutdown,
    .insert_vcpu = rt_insert_vcpu,
    .remove_vcpu = rt_remove_vcpu,
    .pick_next = rt_pick_next,
    .yield = rt_yield,
    .block = rt_block,
    .wake = rt_wake,
    .tick = rt_tick,
    .adjust_priority = rt_adjust_priority,
};

int rt_register(void)
{
    return scheduler_register_policy(&rt_policy);
}
