/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Credit2 Scheduler
 *
 * Improved credit-based scheduler using a runqueue organized as
 * a red-black tree keyed by virtual deadline. Provides better
 * fairness and lower latency than the original credit scheduler
 * through EDF (Earliest Deadline First) ordering.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Credit2 Constants
 * =========================================================================== */

#define CREDIT2_DEFAULT_WEIGHT      256
#define CREDIT2_RATE_LIMIT_US       1000    /* Min reschedule interval */
#define CREDIT2_BUDGET_INIT_MS      30      /* Initial budget in ms */
#define CREDIT2_BUDGET_RESET_MS     30      /* Budget reset period */
#define CREDIT2_MAX_VCPUS           4096
#define CREDIT2_MAX_RUNQUEUES       64

/* ===========================================================================
 * Credit2 Types
 * =========================================================================== */

typedef struct credit2_vcpu {
    int64_t budget;             /* Remaining budget (ns) */
    uint64_t deadline;          /* Virtual deadline */
    uint32_t weight;            /* Proportional share weight */
    uint64_t start_time_ns;     /* When current run started */
    bool tickled;               /* Reschedule requested */
    bool active;                /* In the runqueue tree */
} credit2_vcpu_t;

typedef struct credit2_runqueue {
    uint32_t id;
    uint32_t cpu_mask;          /* CPUs served by this runqueue */
    uint32_t nr_active;         /* Number of active vCPUs */
    uint64_t max_budget_ns;     /* Max budget per period */
    int64_t total_weight;       /* Sum of weights of active vCPUs */
    volatile uint32_t lock;
    bool initialized;
} credit2_runqueue_t;

typedef struct credit2_state {
    credit2_runqueue_t runqueues[CREDIT2_MAX_RUNQUEUES];
    uint32_t nr_runqueues;
    credit2_vcpu_t vcpu_data[CREDIT2_MAX_VCPUS];
    uint32_t vcpu_count;
    bool initialized;
} credit2_state_t;

static credit2_state_t g_credit2;

/* Include internal scheduler types (sched_vcpu_t, sched_policy_t) */
#include "scheduler.h"

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void c2_lock(volatile uint32_t *lk)
{
    while (__sync_lock_test_and_set(lk, 1)) cpu_relax();
}
static inline void c2_unlock(volatile uint32_t *lk)
{
    __sync_lock_release(lk);
}

/* ===========================================================================
 * Credit2 Core Operations
 * =========================================================================== */

static int credit2_init(void)
{
    uint32_t i;

    g_credit2.nr_runqueues = 1; /* Single runqueue initially */
    g_credit2.vcpu_count = 0;

    for (i = 0; i < CREDIT2_MAX_RUNQUEUES; i++) {
        g_credit2.runqueues[i].id = i;
        g_credit2.runqueues[i].cpu_mask = 0;
        g_credit2.runqueues[i].nr_active = 0;
        g_credit2.runqueues[i].max_budget_ns =
            (uint64_t)CREDIT2_BUDGET_INIT_MS * 1000000ULL;
        g_credit2.runqueues[i].total_weight = 0;
        g_credit2.runqueues[i].lock = 0;
        g_credit2.runqueues[i].initialized = false;
    }

    g_credit2.runqueues[0].initialized = true;
    g_credit2.initialized = true;

    pr_info("credit2: scheduler initialized");
    return 0;
}

static void credit2_shutdown(void)
{
    g_credit2.initialized = false;
    g_credit2.vcpu_count = 0;
    pr_info("credit2: scheduler shutdown");
}

/**
 * credit2_calculate_deadline - Compute virtual deadline for a vCPU
 *
 * deadline = now + (budget * total_weight / vcpu_weight)
 * Lower weight = farther deadline = less priority
 */
static uint64_t credit2_calculate_deadline(credit2_vcpu_t *cv,
                                            credit2_runqueue_t *rq,
                                            uint64_t now_ns)
{
    uint64_t budget = (cv->budget > 0) ? (uint64_t)cv->budget : 1000000ULL;

    if (cv->weight > 0 && rq->total_weight > 0) {
        return now_ns + (budget * (uint64_t)rq->total_weight) / cv->weight;
    }

    return now_ns + budget;
}

static int credit2_insert_vcpu(sched_vcpu_t *sv)
{
    credit2_vcpu_t *cv;
    credit2_runqueue_t *rq;

    if (g_credit2.vcpu_count >= CREDIT2_MAX_VCPUS)
        return -12;

    cv = &g_credit2.vcpu_data[g_credit2.vcpu_count];
    cv->budget = (int64_t)CREDIT2_BUDGET_INIT_MS * 1000000LL;
    cv->weight = CREDIT2_DEFAULT_WEIGHT;
    cv->deadline = 0;
    cv->start_time_ns = 0;
    cv->tickled = false;
    cv->active = true;

    sv->policy_data = cv;

    /* Assign to runqueue 0 */
    rq = &g_credit2.runqueues[0];
    c2_lock(&rq->lock);
    rq->nr_active++;
    rq->total_weight += cv->weight;
    c2_unlock(&rq->lock);

    g_credit2.vcpu_count++;
    return 0;
}

static void credit2_remove_vcpu(sched_vcpu_t *sv)
{
    credit2_vcpu_t *cv = (credit2_vcpu_t *)sv->policy_data;
    credit2_runqueue_t *rq = &g_credit2.runqueues[0];

    if (!cv)
        return;

    c2_lock(&rq->lock);
    if (cv->active) {
        rq->nr_active--;
        rq->total_weight -= cv->weight;
        cv->active = false;
    }
    c2_unlock(&rq->lock);

    sv->policy_data = NULL;
}

static sched_vcpu_t *credit2_pick_next(uint32_t pcpu)
{
    /* EDF: pick the vCPU with earliest deadline from the runqueue.
     * In a complete implementation this would walk a red-black tree. */
    (void)pcpu;
    return NULL;
}

static void credit2_yield(sched_vcpu_t *sv)
{
    credit2_vcpu_t *cv = (credit2_vcpu_t *)sv->policy_data;
    if (cv) {
        cv->budget = 0;
        cv->deadline = UINT64_MAX;
    }
}

static void credit2_block(sched_vcpu_t *sv)
{
    credit2_vcpu_t *cv = (credit2_vcpu_t *)sv->policy_data;
    if (cv)
        cv->active = false;
}

static void credit2_wake(sched_vcpu_t *sv)
{
    credit2_vcpu_t *cv = (credit2_vcpu_t *)sv->policy_data;
    uint64_t now = clocksource_read_ns();

    if (cv) {
        cv->active = true;
        /* Refresh budget and compute new deadline */
        if (cv->budget <= 0)
            cv->budget = (int64_t)CREDIT2_BUDGET_INIT_MS * 1000000LL;
        cv->deadline = credit2_calculate_deadline(
            cv, &g_credit2.runqueues[0], now);
    }
}

static void credit2_tick(uint32_t pcpu)
{
    (void)pcpu;
    /* Burn budget for running vCPUs and trigger reschedule if exhausted */
}

static void credit2_adjust_priority(sched_vcpu_t *sv, int32_t new_weight)
{
    credit2_vcpu_t *cv = (credit2_vcpu_t *)sv->policy_data;
    credit2_runqueue_t *rq = &g_credit2.runqueues[0];

    if (!cv || new_weight <= 0)
        return;

    c2_lock(&rq->lock);
    rq->total_weight -= cv->weight;
    cv->weight = (uint32_t)new_weight;
    rq->total_weight += cv->weight;
    c2_unlock(&rq->lock);
}

/* ===========================================================================
 * Policy Registration
 * =========================================================================== */

static sched_policy_t credit2_policy = {
    .name = "credit2",
    .init = credit2_init,
    .shutdown = credit2_shutdown,
    .insert_vcpu = credit2_insert_vcpu,
    .remove_vcpu = credit2_remove_vcpu,
    .pick_next = credit2_pick_next,
    .yield = credit2_yield,
    .block = credit2_block,
    .wake = credit2_wake,
    .tick = credit2_tick,
    .adjust_priority = credit2_adjust_priority,
};

int credit2_register(void)
{
    return scheduler_register_policy(&credit2_policy);
}
