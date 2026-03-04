/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Late Initialization
 *
 * Second-stage initialization after the heap and memory management
 * are available. Initializes scheduler, IOMMU, interrupt routing,
 * and brings up secondary CPUs.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * External Subsystem Init Declarations
 * =========================================================================== */

extern int scheduler_init(void);
extern int runqueue_init(uint32_t nr_cpus);
extern int timer_init(void);
extern int rcu_init(uint32_t nr_cpus);
extern int numa_init(uint32_t nr_cpus);
extern int load_balance_init(uint32_t nr_cpus);
extern int irq_core_init(void);
extern int iommu_init(void);
extern int event_init(void);

/* Architecture-specific */
extern int smp_init(void);
extern uint32_t topology_get_nr_cpus(void);

/* ===========================================================================
 * Late Init State
 * =========================================================================== */

typedef struct late_init_state {
    bool scheduler_ready;
    bool iommu_ready;
    bool irq_ready;
    bool smp_ready;
    bool event_ready;
    uint32_t nr_cpus;
    bool initialized;
} late_init_state_t;

static late_init_state_t g_late;

/* ===========================================================================
 * Initialization Stages
 * =========================================================================== */

/**
 * late_init_core - Initialize core subsystems
 */
static int late_init_core(void)
{
    int ret;

    /* Get CPU count from topology */
    g_late.nr_cpus = topology_get_nr_cpus();
    if (g_late.nr_cpus == 0)
        g_late.nr_cpus = 1;

    pr_info("late_init: detected %u CPUs", g_late.nr_cpus);

    /* Timer framework */
    ret = timer_init();
    if (ret < 0) {
        pr_err("late_init: timer_init failed: %d", ret);
        return ret;
    }

    /* RCU */
    ret = rcu_init(g_late.nr_cpus);
    if (ret < 0) {
        pr_err("late_init: rcu_init failed: %d", ret);
        return ret;
    }

    /* NUMA topology */
    ret = numa_init(g_late.nr_cpus);
    if (ret < 0) {
        pr_warn("late_init: numa_init failed: %d (continuing)", ret);
        /* Non-fatal: can run without NUMA awareness */
    }

    return 0;
}

/**
 * late_init_scheduler - Initialize scheduler subsystem
 */
static int late_init_scheduler(void)
{
    int ret;

    /* Run queues */
    ret = runqueue_init(g_late.nr_cpus);
    if (ret < 0) {
        pr_err("late_init: runqueue_init failed: %d", ret);
        return ret;
    }

    /* Main scheduler */
    ret = scheduler_init();
    if (ret < 0) {
        pr_err("late_init: scheduler_init failed: %d", ret);
        return ret;
    }

    /* Load balancer */
    ret = load_balance_init(g_late.nr_cpus);
    if (ret < 0) {
        pr_warn("late_init: load_balance_init failed: %d (continuing)", ret);
    }

    /* Register scheduler policies */
    extern int credit_register(void);
    extern int credit2_register(void);
    extern int rt_register(void);

    credit_register();
    credit2_register();
    rt_register();

    g_late.scheduler_ready = true;
    pr_info("late_init: scheduler ready");
    return 0;
}

/**
 * late_init_interrupts - Initialize interrupt subsystem
 */
static int late_init_interrupts(void)
{
    int ret;

    ret = irq_core_init();
    if (ret < 0) {
        pr_err("late_init: irq_core_init failed: %d", ret);
        return ret;
    }

    g_late.irq_ready = true;
    pr_info("late_init: interrupt routing ready");
    return 0;
}

/**
 * late_init_iommu - Initialize IOMMU subsystem
 */
static int late_init_iommu(void)
{
    int ret;

    ret = iommu_init();
    if (ret < 0) {
        pr_warn("late_init: iommu_init failed: %d (continuing without IOMMU)", ret);
        return 0; /* Non-fatal: IOMMU is optional */
    }

    g_late.iommu_ready = true;
    pr_info("late_init: IOMMU ready");
    return 0;
}

/**
 * late_init_events - Initialize event subsystem
 */
static int late_init_events(void)
{
    int ret;

    ret = event_init();
    if (ret < 0) {
        pr_err("late_init: event_init failed: %d", ret);
        return ret;
    }

    g_late.event_ready = true;
    pr_info("late_init: event subsystem ready");
    return 0;
}

/**
 * late_init_smp - Bring up secondary CPUs
 */
static int late_init_smp(void)
{
    int ret;

    if (g_late.nr_cpus <= 1) {
        pr_info("late_init: single CPU, skipping SMP init");
        g_late.smp_ready = true;
        return 0;
    }

    ret = smp_init();
    if (ret < 0) {
        pr_err("late_init: smp_init failed: %d", ret);
        return ret;
    }

    g_late.smp_ready = true;
    pr_info("late_init: SMP initialized, %u CPUs online", g_late.nr_cpus);
    return 0;
}

/* ===========================================================================
 * Late Initialization Entry Point
 * =========================================================================== */

/**
 * late_init - Second-stage hypervisor initialization
 *
 * Called from main() after the heap and basic memory management
 * are available. Initializes all remaining subsystems.
 *
 * Returns 0 on success, negative on fatal error.
 */
int late_init(void)
{
    int ret;

    pr_info("late_init: starting second-stage initialization");

    g_late.scheduler_ready = false;
    g_late.iommu_ready = false;
    g_late.irq_ready = false;
    g_late.smp_ready = false;
    g_late.event_ready = false;

    /* Phase 1: Core infrastructure */
    ret = late_init_core();
    if (ret < 0)
        return ret;

    /* Phase 2: Interrupt routing */
    ret = late_init_interrupts();
    if (ret < 0)
        return ret;

    /* Phase 3: Scheduler */
    ret = late_init_scheduler();
    if (ret < 0)
        return ret;

    /* Phase 4: IOMMU (optional) */
    late_init_iommu();

    /* Phase 5: Event subsystem */
    ret = late_init_events();
    if (ret < 0)
        return ret;

    /* Phase 6: SMP bringup */
    ret = late_init_smp();
    if (ret < 0)
        return ret;

    g_late.initialized = true;
    pr_info("late_init: all subsystems initialized successfully");
    return 0;
}

/**
 * late_init_is_complete - Check if late init has finished
 */
bool late_init_is_complete(void)
{
    return g_late.initialized;
}
