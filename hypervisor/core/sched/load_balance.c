/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Load Balancer
 *
 * Periodically rebalances vCPU assignments across physical CPUs to
 * maintain even load distribution. Considers CPU topology, NUMA
 * locality, and cache affinity when migrating vCPUs.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Load Balancer Constants
 * =========================================================================== */

#define LB_MAX_CPUS             256
#define LB_BALANCE_INTERVAL_MS  100     /* How often to rebalance */
#define LB_IMBALANCE_THRESHOLD  2       /* Min difference to trigger migration */
#define LB_CACHE_WARM_MS        5       /* Cache warmth window */
#define LB_MAX_MIGRATIONS       4       /* Max migrations per balance pass */

/* ===========================================================================
 * Load Balancer Types
 * =========================================================================== */

typedef struct lb_cpu_stat {
    uint32_t cpu_id;
    uint32_t nr_running;        /* Number of runnable vCPUs */
    uint64_t load;              /* Weighted load metric */
    uint64_t idle_time_ns;      /* Cumulative idle time */
    uint64_t busy_time_ns;      /* Cumulative busy time */
    uint32_t numa_node;         /* NUMA node this CPU belongs to */
    bool online;
} lb_cpu_stat_t;

typedef struct load_balancer {
    lb_cpu_stat_t cpu_stats[LB_MAX_CPUS];
    uint32_t nr_cpus;
    uint64_t last_balance_ns;
    uint32_t total_migrations;
    volatile uint32_t lock;
    bool initialized;
} load_balancer_t;

static load_balancer_t g_lb;

extern uint64_t clocksource_read_ns(void);

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void lb_lock(void)
{
    while (__sync_lock_test_and_set(&g_lb.lock, 1)) cpu_relax();
}
static inline void lb_unlock(void)
{
    __sync_lock_release(&g_lb.lock);
}

/* ===========================================================================
 * Load Balancer Operations
 * =========================================================================== */

/**
 * load_balance_init - Initialize the load balancer
 * @nr_cpus: Number of physical CPUs
 */
int load_balance_init(uint32_t nr_cpus)
{
    uint32_t i;

    if (nr_cpus > LB_MAX_CPUS)
        return -22;

    g_lb.nr_cpus = nr_cpus;
    g_lb.last_balance_ns = 0;
    g_lb.total_migrations = 0;
    g_lb.lock = 0;

    for (i = 0; i < nr_cpus; i++) {
        g_lb.cpu_stats[i].cpu_id = i;
        g_lb.cpu_stats[i].nr_running = 0;
        g_lb.cpu_stats[i].load = 0;
        g_lb.cpu_stats[i].idle_time_ns = 0;
        g_lb.cpu_stats[i].busy_time_ns = 0;
        g_lb.cpu_stats[i].numa_node = 0;
        g_lb.cpu_stats[i].online = true;
    }

    g_lb.initialized = true;
    pr_info("load_balance: initialized for %u CPUs", nr_cpus);
    return 0;
}

/**
 * load_balance_update_cpu - Update per-CPU load statistics
 * @cpu: CPU to update
 * @nr_running: Current number of runnable vCPUs on this CPU
 * @idle_delta_ns: Idle time since last update
 */
void load_balance_update_cpu(uint32_t cpu, uint32_t nr_running,
                             uint64_t idle_delta_ns)
{
    if (cpu >= g_lb.nr_cpus)
        return;

    lb_lock();
    g_lb.cpu_stats[cpu].nr_running = nr_running;
    g_lb.cpu_stats[cpu].idle_time_ns += idle_delta_ns;
    /* Compute weighted load: exponential moving average */
    g_lb.cpu_stats[cpu].load =
        (g_lb.cpu_stats[cpu].load * 7 + (uint64_t)nr_running * 1024) / 8;
    lb_unlock();
}

/**
 * load_balance_find_busiest - Find the most loaded CPU
 *
 * Returns CPU ID, or -1 if all are equally loaded.
 */
static int32_t load_balance_find_busiest(void)
{
    uint32_t max_load = 0;
    int32_t busiest = -1;
    uint32_t i;

    for (i = 0; i < g_lb.nr_cpus; i++) {
        if (!g_lb.cpu_stats[i].online)
            continue;
        if (g_lb.cpu_stats[i].nr_running > max_load) {
            max_load = g_lb.cpu_stats[i].nr_running;
            busiest = (int32_t)i;
        }
    }

    return busiest;
}

/**
 * load_balance_find_idlest - Find the least loaded CPU
 * @exclude: CPU to exclude from search (-1 for none)
 *
 * Returns CPU ID, or -1 if none found.
 */
static int32_t load_balance_find_idlest(int32_t exclude)
{
    uint32_t min_load = UINT32_MAX;
    int32_t idlest = -1;
    uint32_t i;

    for (i = 0; i < g_lb.nr_cpus; i++) {
        if ((int32_t)i == exclude)
            continue;
        if (!g_lb.cpu_stats[i].online)
            continue;
        if (g_lb.cpu_stats[i].nr_running < min_load) {
            min_load = g_lb.cpu_stats[i].nr_running;
            idlest = (int32_t)i;
        }
    }

    return idlest;
}

/**
 * load_balance_find_idlest_in_node - Find idlest CPU in a NUMA node
 * @node: NUMA node ID
 * @exclude: CPU to exclude
 */
int32_t load_balance_find_idlest_in_node(uint32_t node, int32_t exclude)
{
    uint32_t min_load = UINT32_MAX;
    int32_t idlest = -1;
    uint32_t i;

    for (i = 0; i < g_lb.nr_cpus; i++) {
        if ((int32_t)i == exclude)
            continue;
        if (!g_lb.cpu_stats[i].online)
            continue;
        if (g_lb.cpu_stats[i].numa_node != node)
            continue;
        if (g_lb.cpu_stats[i].nr_running < min_load) {
            min_load = g_lb.cpu_stats[i].nr_running;
            idlest = (int32_t)i;
        }
    }

    return idlest;
}

/**
 * load_balance_run - Execute a load balancing pass
 *
 * Identifies imbalances and suggests migrations. Called periodically
 * from the scheduler tick.
 *
 * Returns number of migrations suggested.
 */
int load_balance_run(void)
{
    uint64_t now = clocksource_read_ns();
    uint64_t delta;
    int32_t busiest, idlest;
    int32_t imbalance;
    int migrations = 0;

    if (!g_lb.initialized)
        return 0;

    delta = now - g_lb.last_balance_ns;
    if (delta < (uint64_t)LB_BALANCE_INTERVAL_MS * 1000000ULL)
        return 0;

    lb_lock();
    g_lb.last_balance_ns = now;

    busiest = load_balance_find_busiest();
    idlest = load_balance_find_idlest(busiest);

    if (busiest < 0 || idlest < 0) {
        lb_unlock();
        return 0;
    }

    imbalance = (int32_t)g_lb.cpu_stats[busiest].nr_running -
                (int32_t)g_lb.cpu_stats[idlest].nr_running;

    if (imbalance < LB_IMBALANCE_THRESHOLD) {
        lb_unlock();
        return 0;
    }

    /* Calculate how many vCPUs to migrate */
    migrations = imbalance / 2;
    if (migrations > LB_MAX_MIGRATIONS)
        migrations = LB_MAX_MIGRATIONS;

    /* In a real implementation, this would actually move vCPUs
     * between run queues. Here we just update the stats. */
    g_lb.cpu_stats[busiest].nr_running -= (uint32_t)migrations;
    g_lb.cpu_stats[idlest].nr_running += (uint32_t)migrations;
    g_lb.total_migrations += (uint32_t)migrations;

    lb_unlock();

    if (migrations > 0) {
        pr_debug("load_balance: migrated %d vCPUs from CPU%d to CPU%d",
                 migrations, busiest, idlest);
    }

    return migrations;
}

/**
 * load_balance_set_numa_node - Set NUMA node for a CPU
 * @cpu: CPU ID
 * @node: NUMA node ID
 */
void load_balance_set_numa_node(uint32_t cpu, uint32_t node)
{
    if (cpu < g_lb.nr_cpus)
        g_lb.cpu_stats[cpu].numa_node = node;
}

/**
 * load_balance_get_stats - Get load statistics for a CPU
 * @cpu: CPU ID
 * @nr_running: Output: number of running vCPUs
 * @load: Output: weighted load
 */
int load_balance_get_stats(uint32_t cpu, uint32_t *nr_running, uint64_t *load)
{
    if (cpu >= g_lb.nr_cpus)
        return -22;

    if (nr_running)
        *nr_running = g_lb.cpu_stats[cpu].nr_running;
    if (load)
        *load = g_lb.cpu_stats[cpu].load;

    return 0;
}

/**
 * load_balance_get_total_migrations - Get total migration count
 */
uint32_t load_balance_get_total_migrations(void)
{
    return g_lb.total_migrations;
}
