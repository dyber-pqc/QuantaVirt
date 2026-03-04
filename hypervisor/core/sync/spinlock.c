/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Spinlock Implementation
 *
 * Ticket spinlocks providing fair FIFO ordering. Includes both
 * regular spinlocks and IRQ-safe variants that disable interrupts
 * while held.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Spinlock Types
 * =========================================================================== */

typedef struct spinlock {
    volatile uint32_t owner;    /* Currently serving ticket */
    volatile uint32_t next;     /* Next ticket to issue */
    uint16_t flags;             /* Lock state flags */
    uint16_t cpu;               /* CPU that holds the lock (debug) */
} spinlock_t;

#define SPINLOCK_INITIALIZER { .owner = 0, .next = 0, .flags = 0, .cpu = 0xFFFF }

/* Compiler barriers */
#define barrier()           __asm__ volatile("" ::: "memory")
#define cpu_relax()         __asm__ volatile("pause" ::: "memory")

/* Atomic fetch-and-add */
static inline uint32_t atomic_fetch_add(volatile uint32_t *ptr, uint32_t val)
{
    return __sync_fetch_and_add(ptr, val);
}

/* ===========================================================================
 * Spinlock Core Operations
 * =========================================================================== */

/**
 * spinlock_init - Initialize a spinlock
 * @lock: Spinlock to initialize
 */
void spinlock_init(spinlock_t *lock)
{
    lock->owner = 0;
    lock->next = 0;
    lock->flags = 0;
    lock->cpu = 0xFFFF;
    barrier();
}

/**
 * spinlock_lock - Acquire a spinlock
 * @lock: Spinlock to acquire
 *
 * Spins until the lock is acquired. Uses ticket-based fairness
 * to prevent starvation.
 */
void spinlock_lock(spinlock_t *lock)
{
    uint32_t ticket = atomic_fetch_add(&lock->next, 1);

    while (lock->owner != ticket)
        cpu_relax();

    barrier();
}

/**
 * spinlock_unlock - Release a spinlock
 * @lock: Spinlock to release
 */
void spinlock_unlock(spinlock_t *lock)
{
    barrier();
    lock->owner++;
}

/**
 * spinlock_trylock - Try to acquire without blocking
 * @lock: Spinlock to try
 *
 * Returns true if the lock was acquired, false otherwise.
 */
bool spinlock_trylock(spinlock_t *lock)
{
    uint32_t owner = lock->owner;
    uint32_t next = lock->next;

    if (owner != next)
        return false;

    /* Try to take the next ticket atomically */
    if (__sync_bool_compare_and_swap(&lock->next, next, next + 1)) {
        barrier();
        return true;
    }

    return false;
}

/**
 * spinlock_is_locked - Check if spinlock is held
 * @lock: Spinlock to check
 */
bool spinlock_is_locked(spinlock_t *lock)
{
    return lock->owner != lock->next;
}

/* ===========================================================================
 * IRQ-Safe Spinlock Operations
 * =========================================================================== */

/**
 * Read x86 RFLAGS register
 */
static inline uint64_t read_flags(void)
{
    uint64_t flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    return flags;
}

static inline void cli(void)
{
    __asm__ volatile("cli" ::: "memory");
}

static inline void restore_flags(uint64_t flags)
{
    __asm__ volatile("pushq %0; popfq" :: "r"(flags) : "memory", "cc");
}

/**
 * spinlock_lock_irqsave - Acquire spinlock and disable interrupts
 * @lock: Spinlock to acquire
 *
 * Returns the saved interrupt flags for later restoration.
 */
uint64_t spinlock_lock_irqsave(spinlock_t *lock)
{
    uint64_t flags = read_flags();

    cli();
    spinlock_lock(lock);

    return flags;
}

/**
 * spinlock_unlock_irqrestore - Release spinlock and restore interrupts
 * @lock: Spinlock to release
 * @flags: Saved interrupt flags from spinlock_lock_irqsave
 */
void spinlock_unlock_irqrestore(spinlock_t *lock, uint64_t flags)
{
    spinlock_unlock(lock);
    restore_flags(flags);
}

/**
 * spinlock_lock_irq - Acquire spinlock and disable interrupts (no save)
 * @lock: Spinlock to acquire
 *
 * Use when caller knows interrupts were enabled before.
 */
void spinlock_lock_irq(spinlock_t *lock)
{
    cli();
    spinlock_lock(lock);
}

/**
 * spinlock_unlock_irq - Release spinlock and enable interrupts
 * @lock: Spinlock to release
 */
void spinlock_unlock_irq(spinlock_t *lock)
{
    spinlock_unlock(lock);
    __asm__ volatile("sti" ::: "memory");
}

/* ===========================================================================
 * Recursive Spinlock
 * =========================================================================== */

typedef struct recursive_spinlock {
    spinlock_t lock;
    volatile int32_t depth;
    volatile uint16_t owner_cpu;
} recursive_spinlock_t;

static inline uint16_t get_current_cpu(void)
{
    uint32_t ecx;
    __asm__ volatile("rdtscp" : "=c"(ecx) :: "eax", "edx");
    return (uint16_t)(ecx & 0xFFF);
}

/**
 * recursive_spinlock_init - Initialize a recursive spinlock
 */
void recursive_spinlock_init(recursive_spinlock_t *lock)
{
    spinlock_init(&lock->lock);
    lock->depth = 0;
    lock->owner_cpu = 0xFFFF;
}

/**
 * recursive_spinlock_lock - Acquire a recursive spinlock
 * @lock: Lock to acquire
 *
 * Same CPU can acquire the lock multiple times without deadlock.
 */
void recursive_spinlock_lock(recursive_spinlock_t *lock)
{
    uint16_t cpu = get_current_cpu();

    if (lock->owner_cpu == cpu) {
        lock->depth++;
        return;
    }

    spinlock_lock(&lock->lock);
    lock->owner_cpu = cpu;
    lock->depth = 1;
}

/**
 * recursive_spinlock_unlock - Release a recursive spinlock
 * @lock: Lock to release
 */
void recursive_spinlock_unlock(recursive_spinlock_t *lock)
{
    if (--lock->depth == 0) {
        lock->owner_cpu = 0xFFFF;
        spinlock_unlock(&lock->lock);
    }
}
