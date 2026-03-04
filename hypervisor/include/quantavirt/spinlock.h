/* ===========================================================================
 * QuantaVirt Hypervisor - Spinlock Public Header
 * File: hypervisor/include/quantavirt/spinlock.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public spinlock type definitions and function declarations.
 * Provides spinlock_t and IRQ-safe locking macros compatible with the
 * ticket spinlock implementation in hypervisor/core/sync/spinlock.c.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SPINLOCK_H
#define QUANTAVIRT_SPINLOCK_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Spinlock Type
 * ===========================================================================
 * Matches the ticket spinlock struct in spinlock.c.
 */

#ifndef QUANTAVIRT_CORE_SYNC_SPINLOCK_H
typedef struct {
    volatile uint32_t lock;
} spinlock_t;
#endif

/* ===========================================================================
 * Function Declarations (implemented in spinlock.c)
 * ===========================================================================
 */

extern void spinlock_init(spinlock_t *lock);
extern void spinlock_lock(spinlock_t *lock);
extern void spinlock_unlock(spinlock_t *lock);
extern bool spinlock_trylock(spinlock_t *lock);
extern bool spinlock_is_locked(spinlock_t *lock);

/* IRQ-safe variants */
extern uint64_t spinlock_lock_irqsave(spinlock_t *lock);
extern void spinlock_unlock_irqrestore(spinlock_t *lock, uint64_t flags);
extern void spinlock_lock_irq(spinlock_t *lock);
extern void spinlock_unlock_irq(spinlock_t *lock);

/* ===========================================================================
 * Linux Kernel-Style Spinlock Macros
 * ===========================================================================
 * These macros provide the familiar spin_lock_irqsave(lock, flags) calling
 * convention where flags is assigned by the lock operation.
 */

#ifndef spin_lock_init
#define spin_lock_init(lock)    spinlock_init(lock)
#endif

#ifndef spin_lock_irqsave
#define spin_lock_irqsave(lock, flags) \
    do { (flags) = (unsigned long)spinlock_lock_irqsave(lock); } while (0)
#endif

#ifndef spin_unlock_irqrestore
#define spin_unlock_irqrestore(lock, flags) \
    spinlock_unlock_irqrestore(lock, (uint64_t)(flags))
#endif

/* Static initializer for spinlocks */
#ifndef DEFINE_SPINLOCK
#define DEFINE_SPINLOCK(name)   spinlock_t name = { .lock = 0 }
#endif

/* ===========================================================================
 * Bitops (used by vpid.c and other VMX code)
 * ===========================================================================
 */

#ifndef BITS_PER_LONG
#define BITS_PER_LONG   64
#endif

static inline void set_bit(unsigned int nr, unsigned long *addr)
{
    addr[nr / BITS_PER_LONG] |= (1UL << (nr % BITS_PER_LONG));
}

static inline void clear_bit(unsigned int nr, unsigned long *addr)
{
    addr[nr / BITS_PER_LONG] &= ~(1UL << (nr % BITS_PER_LONG));
}

static inline int test_and_set_bit(unsigned int nr, unsigned long *addr)
{
    unsigned long mask = 1UL << (nr % BITS_PER_LONG);
    unsigned long *p = addr + nr / BITS_PER_LONG;
    unsigned long old = *p;
    *p |= mask;
    return !!(old & mask);
}

static inline int test_bit(unsigned int nr, const unsigned long *addr)
{
    return !!(addr[nr / BITS_PER_LONG] & (1UL << (nr % BITS_PER_LONG)));
}

#endif /* QUANTAVIRT_SPINLOCK_H */
