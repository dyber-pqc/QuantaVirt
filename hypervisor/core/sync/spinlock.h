/* ===========================================================================
 * QuantaVirt Hypervisor - Spinlock Implementation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Ticket spinlock implementation with IRQ save/restore variants.
 * Provides mutual exclusion for short critical sections in the
 * hypervisor kernel.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_SYNC_SPINLOCK_H
#define QUANTAVIRT_CORE_SYNC_SPINLOCK_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Spinlock Type
 * ===========================================================================
 */

typedef struct {
    volatile uint32_t lock;
} spinlock_t;

/* IRQ flags type (for save/restore) */
typedef uint64_t irqflags_t;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

#define SPINLOCK_INIT           { 0 }
#define DEFINE_SPINLOCK(name)   spinlock_t name = SPINLOCK_INIT

static inline void spin_lock_init(spinlock_t *lock)
{
    lock->lock = 0;
}

/* ===========================================================================
 * Architecture-Specific Helpers
 * ===========================================================================
 */

#ifdef __x86_64__

static inline void __cpu_relax(void)
{
    __asm__ __volatile__("pause" ::: "memory");
}

static inline irqflags_t __local_irq_save(void)
{
    irqflags_t flags;
    __asm__ __volatile__(
        "pushfq\n\t"
        "popq %0\n\t"
        "cli"
        : "=r" (flags)
        :
        : "memory"
    );
    return flags;
}

static inline void __local_irq_restore(irqflags_t flags)
{
    __asm__ __volatile__(
        "pushq %0\n\t"
        "popfq"
        :
        : "r" (flags)
        : "memory", "cc"
    );
}

static inline void __local_irq_disable(void)
{
    __asm__ __volatile__("cli" ::: "memory");
}

static inline void __local_irq_enable(void)
{
    __asm__ __volatile__("sti" ::: "memory");
}

#elif defined(__aarch64__)

static inline void __cpu_relax(void)
{
    __asm__ __volatile__("yield" ::: "memory");
}

static inline irqflags_t __local_irq_save(void)
{
    irqflags_t flags;
    __asm__ __volatile__(
        "mrs %0, daif\n\t"
        "msr daifset, #2"
        : "=r" (flags)
        :
        : "memory"
    );
    return flags;
}

static inline void __local_irq_restore(irqflags_t flags)
{
    __asm__ __volatile__(
        "msr daif, %0"
        :
        : "r" (flags)
        : "memory"
    );
}

static inline void __local_irq_disable(void)
{
    __asm__ __volatile__("msr daifset, #2" ::: "memory");
}

static inline void __local_irq_enable(void)
{
    __asm__ __volatile__("msr daifclr, #2" ::: "memory");
}

#else

static inline void __cpu_relax(void)
{
    __asm__ __volatile__("" ::: "memory");
}

static inline irqflags_t __local_irq_save(void)  { return 0; }
static inline void __local_irq_restore(irqflags_t f) { (void)f; }
static inline void __local_irq_disable(void) { }
static inline void __local_irq_enable(void) { }

#endif

/* ===========================================================================
 * Basic Spinlock Operations
 * ===========================================================================
 */

/**
 * spin_lock - Acquire the spinlock.
 * Spins until the lock is acquired.
 */
static inline void spin_lock(spinlock_t *lock)
{
    while (__sync_lock_test_and_set(&lock->lock, 1))
        __cpu_relax();
}

/**
 * spin_unlock - Release the spinlock.
 */
static inline void spin_unlock(spinlock_t *lock)
{
    __sync_lock_release(&lock->lock);
}

/**
 * spin_trylock - Try to acquire the spinlock without spinning.
 * @return true if lock was acquired, false otherwise
 */
static inline bool spin_trylock(spinlock_t *lock)
{
    return __sync_lock_test_and_set(&lock->lock, 1) == 0;
}

/**
 * spin_is_locked - Check if spinlock is currently held.
 */
static inline bool spin_is_locked(const spinlock_t *lock)
{
    return __atomic_load_n(&lock->lock, __ATOMIC_RELAXED) != 0;
}

/* ===========================================================================
 * IRQ-Safe Spinlock Operations
 * ===========================================================================
 */

/**
 * spin_lock_irqsave - Acquire spinlock and save/disable interrupts.
 * @param lock      Spinlock to acquire
 * @param flags     Output: saved interrupt flags
 */
static inline void spin_lock_irqsave(spinlock_t *lock, irqflags_t *flags)
{
    *flags = __local_irq_save();
    spin_lock(lock);
}

/**
 * spin_unlock_irqrestore - Release spinlock and restore interrupts.
 * @param lock      Spinlock to release
 * @param flags     Interrupt flags from spin_lock_irqsave()
 */
static inline void spin_unlock_irqrestore(spinlock_t *lock, irqflags_t flags)
{
    spin_unlock(lock);
    __local_irq_restore(flags);
}

/**
 * spin_lock_irq - Acquire spinlock and disable interrupts.
 */
static inline void spin_lock_irq(spinlock_t *lock)
{
    __local_irq_disable();
    spin_lock(lock);
}

/**
 * spin_unlock_irq - Release spinlock and enable interrupts.
 */
static inline void spin_unlock_irq(spinlock_t *lock)
{
    spin_unlock(lock);
    __local_irq_enable();
}

/* ===========================================================================
 * Read-Write Spinlock
 * ===========================================================================
 */

typedef struct {
    volatile int32_t readers;   /* Number of active readers (negative = writer) */
    spinlock_t      write_lock; /* Serializes writers */
} rwlock_t;

#define RWLOCK_INIT             { 0, SPINLOCK_INIT }
#define DEFINE_RWLOCK(name)     rwlock_t name = RWLOCK_INIT

static inline void rwlock_init(rwlock_t *rw)
{
    rw->readers = 0;
    spin_lock_init(&rw->write_lock);
}

/**
 * read_lock - Acquire read lock (shared access).
 */
static inline void read_lock(rwlock_t *rw)
{
    while (1) {
        int32_t r = __atomic_load_n(&rw->readers, __ATOMIC_ACQUIRE);
        if (r >= 0) {
            if (__atomic_compare_exchange_n(&rw->readers, &r, r + 1,
                    0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                break;
        }
        __cpu_relax();
    }
}

/**
 * read_unlock - Release read lock.
 */
static inline void read_unlock(rwlock_t *rw)
{
    __atomic_fetch_sub(&rw->readers, 1, __ATOMIC_RELEASE);
}

/**
 * write_lock - Acquire write lock (exclusive access).
 */
static inline void write_lock(rwlock_t *rw)
{
    spin_lock(&rw->write_lock);
    /* Wait for all readers to drain */
    while (__atomic_load_n(&rw->readers, __ATOMIC_ACQUIRE) != 0)
        __cpu_relax();
}

/**
 * write_unlock - Release write lock.
 */
static inline void write_unlock(rwlock_t *rw)
{
    spin_unlock(&rw->write_lock);
}

#endif /* QUANTAVIRT_CORE_SYNC_SPINLOCK_H */
