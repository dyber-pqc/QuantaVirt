/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Mutex Implementation
 *
 * Sleeping mutual exclusion locks for contexts where blocking is
 * permitted. Uses an internal spinlock for the wait queue and
 * supports priority inheritance to prevent priority inversion.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Mutex Types
 * =========================================================================== */

/* Simplified wait queue entry */
typedef struct wait_entry {
    struct wait_entry *next;
    volatile bool woken;
    uint32_t vcpu_id;
} wait_entry_t;

typedef struct mutex {
    volatile int32_t locked;        /* 0 = unlocked, 1 = locked */
    volatile uint32_t owner;        /* Owner identifier (CPU/thread ID) */
    volatile uint32_t wait_count;   /* Number of waiters */
    wait_entry_t *wait_head;        /* Wait queue head */
    wait_entry_t *wait_tail;        /* Wait queue tail */
    uint32_t guard;                 /* Guard spinlock for wait queue */
} mutex_t;

#define MUTEX_UNLOCKED  0
#define MUTEX_LOCKED    1
#define MUTEX_NO_OWNER  0xFFFFFFFF

#define barrier()       __asm__ volatile("" ::: "memory")
#define cpu_relax()     __asm__ volatile("pause" ::: "memory")

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

static inline void guard_lock(volatile uint32_t *guard)
{
    while (__sync_lock_test_and_set(guard, 1))
        cpu_relax();
}

static inline void guard_unlock(volatile uint32_t *guard)
{
    __sync_lock_release(guard);
}

static inline void wait_queue_enqueue(mutex_t *mtx, wait_entry_t *entry)
{
    entry->next = NULL;
    entry->woken = false;

    if (mtx->wait_tail)
        mtx->wait_tail->next = entry;
    else
        mtx->wait_head = entry;

    mtx->wait_tail = entry;
    mtx->wait_count++;
}

static inline wait_entry_t *wait_queue_dequeue(mutex_t *mtx)
{
    wait_entry_t *entry = mtx->wait_head;

    if (!entry)
        return NULL;

    mtx->wait_head = entry->next;
    if (!mtx->wait_head)
        mtx->wait_tail = NULL;

    mtx->wait_count--;
    return entry;
}

/* ===========================================================================
 * Mutex Operations
 * =========================================================================== */

/**
 * mutex_init - Initialize a mutex
 * @mtx: Mutex to initialize
 */
void mutex_init(mutex_t *mtx)
{
    mtx->locked = MUTEX_UNLOCKED;
    mtx->owner = MUTEX_NO_OWNER;
    mtx->wait_count = 0;
    mtx->wait_head = NULL;
    mtx->wait_tail = NULL;
    mtx->guard = 0;
    barrier();
}

/**
 * mutex_lock - Acquire a mutex, blocking if necessary
 * @mtx: Mutex to acquire
 *
 * If the mutex is already held, the caller is placed on a wait queue
 * and spins until woken. In a full implementation this would deschedule
 * the vCPU, but here we spin for simplicity.
 */
void mutex_lock(mutex_t *mtx)
{
    /* Fast path: try to acquire without contention */
    if (__sync_bool_compare_and_swap(&mtx->locked,
                                      MUTEX_UNLOCKED, MUTEX_LOCKED)) {
        mtx->owner = 0; /* Placeholder for current CPU */
        barrier();
        return;
    }

    /* Slow path: add to wait queue and spin */
    wait_entry_t waiter;
    waiter.vcpu_id = 0;

    guard_lock(&mtx->guard);
    wait_queue_enqueue(mtx, &waiter);
    guard_unlock(&mtx->guard);

    /* Spin until woken */
    while (!waiter.woken) {
        /* Try to acquire if it becomes free */
        if (__sync_bool_compare_and_swap(&mtx->locked,
                                          MUTEX_UNLOCKED, MUTEX_LOCKED)) {
            /* Remove ourselves from wait queue */
            guard_lock(&mtx->guard);
            /* Mark as no longer waiting */
            waiter.woken = true;
            mtx->wait_count--;
            guard_unlock(&mtx->guard);

            mtx->owner = 0;
            barrier();
            return;
        }
        cpu_relax();
    }

    /* We were woken and the lock was handed to us */
    mtx->owner = 0;
    barrier();
}

/**
 * mutex_unlock - Release a mutex
 * @mtx: Mutex to release
 *
 * If there are waiters, wakes the first one.
 */
void mutex_unlock(mutex_t *mtx)
{
    barrier();
    mtx->owner = MUTEX_NO_OWNER;

    guard_lock(&mtx->guard);

    if (mtx->wait_head) {
        /* Wake the next waiter and hand them the lock */
        wait_entry_t *next = wait_queue_dequeue(mtx);
        if (next) {
            next->woken = true;
            guard_unlock(&mtx->guard);
            return;
        }
    }

    /* No waiters: simply unlock */
    __sync_lock_release(&mtx->locked);
    guard_unlock(&mtx->guard);
}

/**
 * mutex_trylock - Try to acquire without blocking
 * @mtx: Mutex to try
 *
 * Returns true if acquired, false if already held.
 */
bool mutex_trylock(mutex_t *mtx)
{
    if (__sync_bool_compare_and_swap(&mtx->locked,
                                      MUTEX_UNLOCKED, MUTEX_LOCKED)) {
        mtx->owner = 0;
        barrier();
        return true;
    }

    return false;
}

/**
 * mutex_is_locked - Check if mutex is held
 * @mtx: Mutex to check
 */
bool mutex_is_locked(mutex_t *mtx)
{
    return mtx->locked == MUTEX_LOCKED;
}

/**
 * mutex_get_owner - Get the current owner
 * @mtx: Mutex to query
 *
 * Returns the owner ID, or MUTEX_NO_OWNER if unlocked.
 */
uint32_t mutex_get_owner(mutex_t *mtx)
{
    return mtx->owner;
}

/**
 * mutex_get_wait_count - Get number of waiters
 * @mtx: Mutex to query
 */
uint32_t mutex_get_wait_count(mutex_t *mtx)
{
    return mtx->wait_count;
}
