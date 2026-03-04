/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Read-Write Lock Implementation
 *
 * Reader-writer locks allowing multiple concurrent readers or a single
 * exclusive writer. Uses a counter-based approach where positive values
 * indicate readers and -1 indicates a writer holds the lock.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Read-Write Lock Types
 * =========================================================================== */

typedef struct rwlock {
    volatile int32_t state;       /* >0 = reader count, -1 = writer, 0 = free */
    volatile uint32_t writer_pending;  /* Writer waiting flag */
    volatile uint32_t guard;      /* Internal spinlock */
} rwlock_t;

#define RWLOCK_FREE     0
#define RWLOCK_WRITE    (-1)

#define barrier()       __asm__ volatile("" ::: "memory")
#define cpu_relax()     __asm__ volatile("pause" ::: "memory")

/* ===========================================================================
 * Internal Guard Lock
 * =========================================================================== */

static inline void rw_guard_lock(volatile uint32_t *guard)
{
    while (__sync_lock_test_and_set(guard, 1))
        cpu_relax();
}

static inline void rw_guard_unlock(volatile uint32_t *guard)
{
    __sync_lock_release(guard);
}

/* ===========================================================================
 * Read-Write Lock Operations
 * =========================================================================== */

/**
 * rwlock_init - Initialize a read-write lock
 * @rw: Lock to initialize
 */
void rwlock_init(rwlock_t *rw)
{
    rw->state = RWLOCK_FREE;
    rw->writer_pending = 0;
    rw->guard = 0;
    barrier();
}

/**
 * rwlock_read_lock - Acquire read lock (shared)
 * @rw: Lock to acquire for reading
 *
 * Multiple readers can hold the lock simultaneously. Blocks if a
 * writer holds the lock or is pending (writer preference to prevent
 * writer starvation).
 */
void rwlock_read_lock(rwlock_t *rw)
{
    for (;;) {
        rw_guard_lock(&rw->guard);

        /* Allow read if no writer holds or is pending */
        if (rw->state >= 0 && !rw->writer_pending) {
            rw->state++;
            rw_guard_unlock(&rw->guard);
            barrier();
            return;
        }

        rw_guard_unlock(&rw->guard);
        cpu_relax();
    }
}

/**
 * rwlock_read_unlock - Release read lock
 * @rw: Lock to release
 */
void rwlock_read_unlock(rwlock_t *rw)
{
    barrier();
    rw_guard_lock(&rw->guard);
    rw->state--;
    rw_guard_unlock(&rw->guard);
}

/**
 * rwlock_read_trylock - Try to acquire read lock without blocking
 * @rw: Lock to try
 *
 * Returns true if acquired, false otherwise.
 */
bool rwlock_read_trylock(rwlock_t *rw)
{
    rw_guard_lock(&rw->guard);

    if (rw->state >= 0 && !rw->writer_pending) {
        rw->state++;
        rw_guard_unlock(&rw->guard);
        barrier();
        return true;
    }

    rw_guard_unlock(&rw->guard);
    return false;
}

/**
 * rwlock_write_lock - Acquire write lock (exclusive)
 * @rw: Lock to acquire for writing
 *
 * Only one writer can hold the lock at a time. Blocks until all
 * readers and any other writer have released.
 */
void rwlock_write_lock(rwlock_t *rw)
{
    /* Signal that a writer is waiting */
    rw_guard_lock(&rw->guard);
    rw->writer_pending++;
    rw_guard_unlock(&rw->guard);

    for (;;) {
        rw_guard_lock(&rw->guard);

        if (rw->state == RWLOCK_FREE) {
            rw->state = RWLOCK_WRITE;
            rw->writer_pending--;
            rw_guard_unlock(&rw->guard);
            barrier();
            return;
        }

        rw_guard_unlock(&rw->guard);
        cpu_relax();
    }
}

/**
 * rwlock_write_unlock - Release write lock
 * @rw: Lock to release
 */
void rwlock_write_unlock(rwlock_t *rw)
{
    barrier();
    rw_guard_lock(&rw->guard);
    rw->state = RWLOCK_FREE;
    rw_guard_unlock(&rw->guard);
}

/**
 * rwlock_write_trylock - Try to acquire write lock without blocking
 * @rw: Lock to try
 *
 * Returns true if acquired, false otherwise.
 */
bool rwlock_write_trylock(rwlock_t *rw)
{
    rw_guard_lock(&rw->guard);

    if (rw->state == RWLOCK_FREE) {
        rw->state = RWLOCK_WRITE;
        rw_guard_unlock(&rw->guard);
        barrier();
        return true;
    }

    rw_guard_unlock(&rw->guard);
    return false;
}

/**
 * rwlock_upgrade - Upgrade read lock to write lock
 * @rw: Lock to upgrade
 *
 * Caller must hold a read lock. Releases the read lock and acquires
 * a write lock. This is NOT atomic - another writer may intervene.
 *
 * Returns 0 on success, -1 if upgrade failed.
 */
int rwlock_upgrade(rwlock_t *rw)
{
    rw_guard_lock(&rw->guard);

    /* We are the only reader: upgrade directly */
    if (rw->state == 1) {
        rw->state = RWLOCK_WRITE;
        rw_guard_unlock(&rw->guard);
        barrier();
        return 0;
    }

    rw_guard_unlock(&rw->guard);

    /* Must release read lock and acquire write lock */
    rwlock_read_unlock(rw);
    rwlock_write_lock(rw);
    return 0;
}

/**
 * rwlock_downgrade - Downgrade write lock to read lock
 * @rw: Lock to downgrade
 *
 * Atomically converts a write lock into a read lock, allowing
 * other readers to proceed.
 */
void rwlock_downgrade(rwlock_t *rw)
{
    barrier();
    rw_guard_lock(&rw->guard);
    rw->state = 1; /* One reader (us) */
    rw_guard_unlock(&rw->guard);
}

/**
 * rwlock_get_reader_count - Get number of active readers
 * @rw: Lock to query
 *
 * Returns the reader count, or 0 if a writer holds the lock.
 */
int32_t rwlock_get_reader_count(rwlock_t *rw)
{
    int32_t state = rw->state;
    return (state > 0) ? state : 0;
}

/**
 * rwlock_is_write_locked - Check if write lock is held
 * @rw: Lock to query
 */
bool rwlock_is_write_locked(rwlock_t *rw)
{
    return rw->state == RWLOCK_WRITE;
}

/**
 * rwlock_is_read_locked - Check if any readers hold the lock
 * @rw: Lock to query
 */
bool rwlock_is_read_locked(rwlock_t *rw)
{
    return rw->state > 0;
}
