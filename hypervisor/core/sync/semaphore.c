/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Counting Semaphore Implementation
 *
 * Counting semaphores for resource limiting and producer-consumer
 * synchronization. Supports both binary (mutex-like) and counting modes.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Semaphore Types
 * =========================================================================== */

typedef struct semaphore {
    volatile int32_t count;       /* Current count (>= 0) */
    int32_t max_count;            /* Maximum count (capacity) */
    volatile uint32_t wait_count; /* Number of blocked waiters */
    volatile uint32_t guard;      /* Internal spinlock */
} semaphore_t;

#define barrier()       __asm__ volatile("" ::: "memory")
#define cpu_relax()     __asm__ volatile("pause" ::: "memory")

/* ===========================================================================
 * Internal Guard
 * =========================================================================== */

static inline void sem_guard_lock(volatile uint32_t *guard)
{
    while (__sync_lock_test_and_set(guard, 1))
        cpu_relax();
}

static inline void sem_guard_unlock(volatile uint32_t *guard)
{
    __sync_lock_release(guard);
}

/* ===========================================================================
 * Semaphore Operations
 * =========================================================================== */

/**
 * semaphore_init - Initialize a counting semaphore
 * @sem: Semaphore to initialize
 * @initial_count: Initial count value
 * @max_count: Maximum count value (0 for unlimited)
 */
void semaphore_init(semaphore_t *sem, int32_t initial_count,
                    int32_t max_count)
{
    sem->count = initial_count;
    sem->max_count = (max_count > 0) ? max_count : INT32_MAX;
    sem->wait_count = 0;
    sem->guard = 0;
    barrier();
}

/**
 * semaphore_init_binary - Initialize a binary semaphore (like a mutex)
 * @sem: Semaphore to initialize
 * @locked: If true, starts in locked state (count=0)
 */
void semaphore_init_binary(semaphore_t *sem, bool locked)
{
    semaphore_init(sem, locked ? 0 : 1, 1);
}

/**
 * semaphore_down - Decrement (wait/acquire) the semaphore
 * @sem: Semaphore to acquire
 *
 * Blocks if the count is zero until another task calls semaphore_up.
 */
void semaphore_down(semaphore_t *sem)
{
    for (;;) {
        sem_guard_lock(&sem->guard);

        if (sem->count > 0) {
            sem->count--;
            sem_guard_unlock(&sem->guard);
            barrier();
            return;
        }

        sem->wait_count++;
        sem_guard_unlock(&sem->guard);

        /* Spin until count becomes positive */
        while (sem->count <= 0)
            cpu_relax();

        sem_guard_lock(&sem->guard);
        sem->wait_count--;
        sem_guard_unlock(&sem->guard);
    }
}

/**
 * semaphore_down_trylock - Try to decrement without blocking
 * @sem: Semaphore to try
 *
 * Returns 0 on success (acquired), -1 if would block.
 */
int semaphore_down_trylock(semaphore_t *sem)
{
    sem_guard_lock(&sem->guard);

    if (sem->count > 0) {
        sem->count--;
        sem_guard_unlock(&sem->guard);
        barrier();
        return 0;
    }

    sem_guard_unlock(&sem->guard);
    return -1;
}

/**
 * semaphore_down_timeout - Try to decrement with a spin timeout
 * @sem: Semaphore to acquire
 * @max_spins: Maximum number of spin iterations before giving up
 *
 * Returns 0 on success, -1 on timeout.
 */
int semaphore_down_timeout(semaphore_t *sem, uint64_t max_spins)
{
    uint64_t spins = 0;

    for (;;) {
        sem_guard_lock(&sem->guard);

        if (sem->count > 0) {
            sem->count--;
            sem_guard_unlock(&sem->guard);
            barrier();
            return 0;
        }

        sem_guard_unlock(&sem->guard);

        if (++spins >= max_spins)
            return -1; /* Timeout */

        cpu_relax();
    }
}

/**
 * semaphore_up - Increment (signal/release) the semaphore
 * @sem: Semaphore to release
 *
 * Increments the count, potentially waking a blocked waiter.
 * Returns 0 on success, -1 if count would exceed max.
 */
int semaphore_up(semaphore_t *sem)
{
    sem_guard_lock(&sem->guard);

    if (sem->count >= sem->max_count) {
        sem_guard_unlock(&sem->guard);
        return -1; /* Would exceed maximum */
    }

    sem->count++;
    sem_guard_unlock(&sem->guard);
    barrier();

    return 0;
}

/**
 * semaphore_get_count - Get current count
 * @sem: Semaphore to query
 */
int32_t semaphore_get_count(semaphore_t *sem)
{
    return sem->count;
}

/**
 * semaphore_get_waiters - Get number of blocked waiters
 * @sem: Semaphore to query
 */
uint32_t semaphore_get_waiters(semaphore_t *sem)
{
    return sem->wait_count;
}

/**
 * semaphore_reset - Reset semaphore to initial state
 * @sem: Semaphore to reset
 * @count: New count value
 *
 * WARNING: Only safe when no threads are waiting.
 */
void semaphore_reset(semaphore_t *sem, int32_t count)
{
    sem_guard_lock(&sem->guard);
    sem->count = count;
    sem->wait_count = 0;
    sem_guard_unlock(&sem->guard);
    barrier();
}
