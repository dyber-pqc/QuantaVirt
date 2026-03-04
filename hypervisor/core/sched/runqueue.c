/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Run Queue Implementation
 *
 * Per-CPU run queues that hold runnable vCPUs. Each physical CPU
 * has its own run queue, reducing lock contention. Supports priority
 * levels and O(1) enqueue/dequeue operations.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Run Queue Constants
 * =========================================================================== */

#define RUNQUEUE_MAX_CPUS       256
#define RUNQUEUE_PRIORITY_LEVELS 16

/* ===========================================================================
 * Run Queue Types
 * =========================================================================== */

typedef struct rq_entry {
    void *vcpu;                 /* vCPU pointer */
    uint32_t vcpu_id;
    uint32_t vm_id;
    int32_t priority;           /* Higher = more important */
    uint64_t enqueue_time_ns;   /* When added to queue */
    uint64_t runtime_ns;        /* Accumulated runtime */
    struct rq_entry *next;
    struct rq_entry *prev;
} rq_entry_t;

typedef struct rq_level {
    rq_entry_t *head;
    rq_entry_t *tail;
    uint32_t count;
} rq_level_t;

typedef struct runqueue {
    uint32_t cpu_id;
    rq_level_t levels[RUNQUEUE_PRIORITY_LEVELS];
    uint32_t total_count;       /* Total entries across all levels */
    uint16_t active_bitmap;     /* Bitmap of non-empty priority levels */
    rq_entry_t *current;        /* Currently running entry */
    uint64_t last_schedule_ns;  /* Time of last scheduling decision */
    volatile uint32_t lock;     /* Spinlock */
    bool initialized;
} runqueue_t;

static runqueue_t g_runqueues[RUNQUEUE_MAX_CPUS];
static uint32_t g_nr_cpus;

#ifndef barrier
#define barrier()   __asm__ volatile("" ::: "memory")
#endif
#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void rq_lock(runqueue_t *rq)
{
    while (__sync_lock_test_and_set(&rq->lock, 1))
        cpu_relax();
}

static inline void rq_unlock(runqueue_t *rq)
{
    __sync_lock_release(&rq->lock);
}

/* ===========================================================================
 * Run Queue Operations
 * =========================================================================== */

/**
 * runqueue_init - Initialize all run queues
 * @nr_cpus: Number of CPUs
 */
int runqueue_init(uint32_t nr_cpus)
{
    uint32_t i, j;

    if (nr_cpus > RUNQUEUE_MAX_CPUS)
        return -22; /* -EINVAL */

    g_nr_cpus = nr_cpus;

    for (i = 0; i < nr_cpus; i++) {
        runqueue_t *rq = &g_runqueues[i];

        rq->cpu_id = i;
        rq->total_count = 0;
        rq->active_bitmap = 0;
        rq->current = NULL;
        rq->last_schedule_ns = 0;
        rq->lock = 0;

        for (j = 0; j < RUNQUEUE_PRIORITY_LEVELS; j++) {
            rq->levels[j].head = NULL;
            rq->levels[j].tail = NULL;
            rq->levels[j].count = 0;
        }

        rq->initialized = true;
    }

    pr_info("runqueue: initialized %u per-CPU run queues", nr_cpus);
    return 0;
}

/**
 * runqueue_enqueue - Add a vCPU entry to a run queue
 * @cpu: Target CPU run queue
 * @entry: Entry to add
 * @priority: Priority level (0 = lowest, 15 = highest)
 */
int runqueue_enqueue(uint32_t cpu, rq_entry_t *entry, int32_t priority)
{
    runqueue_t *rq;
    rq_level_t *level;

    if (cpu >= g_nr_cpus || !entry)
        return -22;

    if (priority < 0) priority = 0;
    if (priority >= RUNQUEUE_PRIORITY_LEVELS)
        priority = RUNQUEUE_PRIORITY_LEVELS - 1;

    rq = &g_runqueues[cpu];
    rq_lock(rq);

    entry->priority = priority;
    level = &rq->levels[priority];

    /* Add to tail of the priority level (FIFO within same priority) */
    entry->next = NULL;
    entry->prev = level->tail;

    if (level->tail)
        level->tail->next = entry;
    else
        level->head = entry;

    level->tail = entry;
    level->count++;
    rq->total_count++;
    rq->active_bitmap |= (1 << priority);

    rq_unlock(rq);
    return 0;
}

/**
 * runqueue_dequeue - Remove the highest-priority entry
 * @cpu: CPU run queue to dequeue from
 *
 * Returns the highest-priority entry, or NULL if queue is empty.
 */
rq_entry_t *runqueue_dequeue(uint32_t cpu)
{
    runqueue_t *rq;
    rq_entry_t *entry;
    int level_idx;
    rq_level_t *level;

    if (cpu >= g_nr_cpus)
        return NULL;

    rq = &g_runqueues[cpu];
    rq_lock(rq);

    if (rq->active_bitmap == 0) {
        rq_unlock(rq);
        return NULL;
    }

    /* Find highest priority non-empty level */
    for (level_idx = RUNQUEUE_PRIORITY_LEVELS - 1; level_idx >= 0; level_idx--) {
        if (rq->active_bitmap & (1 << level_idx))
            break;
    }

    if (level_idx < 0) {
        rq_unlock(rq);
        return NULL;
    }

    level = &rq->levels[level_idx];
    entry = level->head;

    /* Remove from head */
    level->head = entry->next;
    if (level->head)
        level->head->prev = NULL;
    else
        level->tail = NULL;

    level->count--;
    rq->total_count--;

    if (level->count == 0)
        rq->active_bitmap &= ~(1 << level_idx);

    entry->next = NULL;
    entry->prev = NULL;

    rq_unlock(rq);
    return entry;
}

/**
 * runqueue_remove - Remove a specific entry from its run queue
 * @cpu: CPU run queue
 * @entry: Entry to remove
 */
int runqueue_remove(uint32_t cpu, rq_entry_t *entry)
{
    runqueue_t *rq;
    rq_level_t *level;

    if (cpu >= g_nr_cpus || !entry)
        return -22;

    rq = &g_runqueues[cpu];
    rq_lock(rq);

    level = &rq->levels[entry->priority];

    if (entry->prev)
        entry->prev->next = entry->next;
    else
        level->head = entry->next;

    if (entry->next)
        entry->next->prev = entry->prev;
    else
        level->tail = entry->prev;

    level->count--;
    rq->total_count--;

    if (level->count == 0)
        rq->active_bitmap &= ~(1 << entry->priority);

    entry->next = NULL;
    entry->prev = NULL;

    rq_unlock(rq);
    return 0;
}

/**
 * runqueue_peek - Look at the highest-priority entry without removing
 * @cpu: CPU run queue
 */
rq_entry_t *runqueue_peek(uint32_t cpu)
{
    runqueue_t *rq;
    rq_entry_t *entry = NULL;
    int level_idx;

    if (cpu >= g_nr_cpus)
        return NULL;

    rq = &g_runqueues[cpu];
    rq_lock(rq);

    for (level_idx = RUNQUEUE_PRIORITY_LEVELS - 1; level_idx >= 0; level_idx--) {
        if (rq->active_bitmap & (1 << level_idx)) {
            entry = rq->levels[level_idx].head;
            break;
        }
    }

    rq_unlock(rq);
    return entry;
}

/**
 * runqueue_get_count - Get total number of entries in a run queue
 * @cpu: CPU run queue
 */
uint32_t runqueue_get_count(uint32_t cpu)
{
    if (cpu >= g_nr_cpus)
        return 0;
    return g_runqueues[cpu].total_count;
}

/**
 * runqueue_is_empty - Check if a run queue is empty
 * @cpu: CPU run queue
 */
bool runqueue_is_empty(uint32_t cpu)
{
    if (cpu >= g_nr_cpus)
        return true;
    return g_runqueues[cpu].total_count == 0;
}

/**
 * runqueue_set_current - Set the currently running entry
 * @cpu: CPU run queue
 * @entry: Entry that is now running
 */
void runqueue_set_current(uint32_t cpu, rq_entry_t *entry)
{
    if (cpu < g_nr_cpus)
        g_runqueues[cpu].current = entry;
}

/**
 * runqueue_get_current - Get the currently running entry
 * @cpu: CPU run queue
 */
rq_entry_t *runqueue_get_current(uint32_t cpu)
{
    if (cpu >= g_nr_cpus)
        return NULL;
    return g_runqueues[cpu].current;
}

/**
 * runqueue_rebalance_count - Get load difference between two CPUs
 * @cpu_a: First CPU
 * @cpu_b: Second CPU
 *
 * Returns positive if cpu_a has more, negative if cpu_b has more.
 */
int32_t runqueue_rebalance_count(uint32_t cpu_a, uint32_t cpu_b)
{
    if (cpu_a >= g_nr_cpus || cpu_b >= g_nr_cpus)
        return 0;

    return (int32_t)g_runqueues[cpu_a].total_count -
           (int32_t)g_runqueues[cpu_b].total_count;
}
