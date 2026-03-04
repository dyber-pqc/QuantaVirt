/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Credit Scheduler
 *
 * Proportional fair-share scheduler based on Xen's Credit scheduler.
 * Each vCPU receives credits proportional to its weight. When a vCPU
 * consumes its credits, it is moved to a lower priority class until
 * credits are replenished.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Credit Scheduler Constants
 * =========================================================================== */

#define CREDIT_DEFAULT_WEIGHT   256
#define CREDIT_DEFAULT_CAP      0       /* 0 = no cap */
#define CREDIT_INIT_CREDITS     1000
#define CREDIT_REPLENISH_MS     30      /* Replenish interval */
#define CREDIT_SLICE_MS         10      /* Default time slice */

/* Priority classes */
#define CREDIT_PRIO_BOOST       0       /* Boosted (I/O wake) */
#define CREDIT_PRIO_UNDER       1       /* Under: has credits remaining */
#define CREDIT_PRIO_OVER        2       /* Over: credits exhausted */
#define CREDIT_PRIO_IDLE        3       /* Idle vCPU */
#define CREDIT_NUM_PRIOS        4

/* ===========================================================================
 * Credit Scheduler Types
 * =========================================================================== */

typedef struct credit_vcpu_data {
    int32_t credits;            /* Current credit balance */
    uint32_t weight;            /* Proportional weight */
    uint32_t cap;               /* CPU cap (0-100, 0=uncapped) */
    uint32_t prio_class;        /* Current priority class */
    uint64_t last_credit_ns;    /* Last credit update time */
    bool boosted;               /* Recently woken from I/O */
} credit_vcpu_data_t;

typedef struct credit_pcpu_data {
    uint32_t nr_under;          /* Count of UNDER vCPUs */
    uint32_t nr_over;           /* Count of OVER vCPUs */
    uint64_t last_replenish_ns; /* Last global replenish time */
} credit_pcpu_data_t;

/* Include internal scheduler types (sched_vcpu_t, sched_policy_t) */
#include "scheduler.h"

static credit_pcpu_data_t g_credit_pcpu[256];
static credit_vcpu_data_t g_credit_vcpu_data[4096];
static uint32_t g_credit_vcpu_count = 0;

extern uint64_t clocksource_read_ns(void);
extern void *_kzalloc(size_t);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *);
#define GFP_KERNEL 0

/* ===========================================================================
 * Credit Operations
 * =========================================================================== */

/**
 * credit_init - Initialize the credit scheduler
 */
static int credit_init(void)
{
    uint32_t i;

    for (i = 0; i < 256; i++) {
        g_credit_pcpu[i].nr_under = 0;
        g_credit_pcpu[i].nr_over = 0;
        g_credit_pcpu[i].last_replenish_ns = 0;
    }

    g_credit_vcpu_count = 0;
    pr_info("credit: scheduler initialized");
    return 0;
}

static void credit_shutdown(void)
{
    g_credit_vcpu_count = 0;
    pr_info("credit: scheduler shutdown");
}

/**
 * credit_insert_vcpu - Add a vCPU to the credit scheduler
 */
static int credit_insert_vcpu(sched_vcpu_t *sv)
{
    credit_vcpu_data_t *cd;

    if (g_credit_vcpu_count >= 4096)
        return -12;

    cd = &g_credit_vcpu_data[g_credit_vcpu_count];
    cd->credits = CREDIT_INIT_CREDITS;
    cd->weight = CREDIT_DEFAULT_WEIGHT;
    cd->cap = CREDIT_DEFAULT_CAP;
    cd->prio_class = CREDIT_PRIO_UNDER;
    cd->last_credit_ns = clocksource_read_ns();
    cd->boosted = false;

    sv->policy_data = cd;
    g_credit_vcpu_count++;

    return 0;
}

static void credit_remove_vcpu(sched_vcpu_t *sv)
{
    sv->policy_data = NULL;
}

/**
 * credit_burn - Burn credits for time consumed
 */
static void credit_burn(sched_vcpu_t *sv, uint64_t now_ns)
{
    credit_vcpu_data_t *cd = (credit_vcpu_data_t *)sv->policy_data;
    uint64_t delta_ns;
    int32_t burned;

    if (!cd || cd->last_credit_ns == 0)
        return;

    delta_ns = now_ns - cd->last_credit_ns;
    burned = (int32_t)(delta_ns / 1000000ULL); /* 1 credit per ms */

    cd->credits -= burned;
    cd->last_credit_ns = now_ns;

    /* Update priority class */
    if (cd->boosted) {
        cd->prio_class = CREDIT_PRIO_BOOST;
        cd->boosted = false;
    } else if (cd->credits > 0) {
        cd->prio_class = CREDIT_PRIO_UNDER;
    } else {
        cd->prio_class = CREDIT_PRIO_OVER;
    }
}

/**
 * credit_replenish - Replenish credits for all vCPUs on a CPU
 */
static void credit_replenish(uint32_t pcpu, uint64_t now_ns)
{
    credit_pcpu_data_t *pcdata = &g_credit_pcpu[pcpu];
    uint64_t delta;

    delta = now_ns - pcdata->last_replenish_ns;
    if (delta < (uint64_t)CREDIT_REPLENISH_MS * 1000000ULL)
        return;

    pcdata->last_replenish_ns = now_ns;
    pcdata->nr_under = 0;
    pcdata->nr_over = 0;

    /* Replenish is done globally; each vCPU gets credits based on weight */
    /* In a real system this iterates the vCPU list for this pcpu */
}

/**
 * credit_pick_next - Select the next vCPU to run
 */
static sched_vcpu_t *credit_pick_next(uint32_t pcpu)
{
    /* This would normally iterate the run queue for the pcpu.
     * For now, delegate to the runqueue infrastructure. */
    (void)pcpu;
    return NULL; /* Scheduler framework handles fallback */
}

/**
 * credit_yield - Handle voluntary yield
 */
static void credit_yield(sched_vcpu_t *sv)
{
    credit_vcpu_data_t *cd = (credit_vcpu_data_t *)sv->policy_data;
    if (cd) {
        /* Penalize by consuming remaining credits */
        cd->credits = 0;
        cd->prio_class = CREDIT_PRIO_OVER;
    }
}

/**
 * credit_block - Handle vCPU blocking
 */
static void credit_block(sched_vcpu_t *sv)
{
    (void)sv;
}

/**
 * credit_wake - Handle vCPU wakeup (boost priority)
 */
static void credit_wake(sched_vcpu_t *sv)
{
    credit_vcpu_data_t *cd = (credit_vcpu_data_t *)sv->policy_data;
    if (cd) {
        cd->boosted = true;
        cd->prio_class = CREDIT_PRIO_BOOST;
        /* Give a small credit boost for I/O responsiveness */
        if (cd->credits < CREDIT_INIT_CREDITS / 2)
            cd->credits = CREDIT_INIT_CREDITS / 2;
    }
}

/**
 * credit_tick - Timer tick handler
 */
static void credit_tick(uint32_t pcpu)
{
    uint64_t now = clocksource_read_ns();
    credit_replenish(pcpu, now);
}

/**
 * credit_adjust_priority - Adjust vCPU weight
 */
static void credit_adjust_priority(sched_vcpu_t *sv, int32_t new_weight)
{
    credit_vcpu_data_t *cd = (credit_vcpu_data_t *)sv->policy_data;
    if (cd && new_weight > 0)
        cd->weight = (uint32_t)new_weight;
}

/* ===========================================================================
 * Policy Registration
 * =========================================================================== */

/* Exported policy structure (referenced by scheduler.c) */
static sched_policy_t credit_policy = {
    .name = "credit",
    .init = credit_init,
    .shutdown = credit_shutdown,
    .insert_vcpu = credit_insert_vcpu,
    .remove_vcpu = credit_remove_vcpu,
    .pick_next = credit_pick_next,
    .yield = credit_yield,
    .block = credit_block,
    .wake = credit_wake,
    .tick = credit_tick,
    .adjust_priority = credit_adjust_priority,
};

/**
 * credit_register - Register the credit scheduler policy
 */
int credit_register(void)
{
    return scheduler_register_policy(&credit_policy);
}
