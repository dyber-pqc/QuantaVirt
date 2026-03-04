/* ===========================================================================
 * QuantaVirt Hypervisor - Atomic Operations
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Atomic integer operations using GCC/Clang built-in atomics.
 * Provides 32-bit and 64-bit atomic types with sequentially-consistent
 * ordering by default.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_SYNC_ATOMIC_H
#define QUANTAVIRT_CORE_SYNC_ATOMIC_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Atomic Types
 * ===========================================================================
 */

typedef struct {
    volatile int32_t counter;
} atomic_t;

typedef struct {
    volatile int64_t counter;
} atomic64_t;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

#define ATOMIC_INIT(i)      { (i) }
#define ATOMIC64_INIT(i)    { (i) }

/* ===========================================================================
 * 32-bit Atomic Operations
 * ===========================================================================
 */

/**
 * atomic_read - Read atomic value.
 */
static inline int32_t atomic_read(const atomic_t *v)
{
    return __atomic_load_n(&v->counter, __ATOMIC_SEQ_CST);
}

/**
 * atomic_set - Set atomic value.
 */
static inline void atomic_set(atomic_t *v, int32_t i)
{
    __atomic_store_n(&v->counter, i, __ATOMIC_SEQ_CST);
}

/**
 * atomic_add - Add to atomic value.
 */
static inline void atomic_add(atomic_t *v, int32_t i)
{
    __atomic_fetch_add(&v->counter, i, __ATOMIC_SEQ_CST);
}

/**
 * atomic_sub - Subtract from atomic value.
 */
static inline void atomic_sub(atomic_t *v, int32_t i)
{
    __atomic_fetch_sub(&v->counter, i, __ATOMIC_SEQ_CST);
}

/**
 * atomic_inc - Increment atomic value.
 */
static inline void atomic_inc(atomic_t *v)
{
    atomic_add(v, 1);
}

/**
 * atomic_dec - Decrement atomic value.
 */
static inline void atomic_dec(atomic_t *v)
{
    atomic_sub(v, 1);
}

/**
 * atomic_add_return - Add and return new value.
 */
static inline int32_t atomic_add_return(atomic_t *v, int32_t i)
{
    return __atomic_add_fetch(&v->counter, i, __ATOMIC_SEQ_CST);
}

/**
 * atomic_sub_return - Subtract and return new value.
 */
static inline int32_t atomic_sub_return(atomic_t *v, int32_t i)
{
    return __atomic_sub_fetch(&v->counter, i, __ATOMIC_SEQ_CST);
}

/**
 * atomic_inc_return - Increment and return new value.
 */
static inline int32_t atomic_inc_return(atomic_t *v)
{
    return atomic_add_return(v, 1);
}

/**
 * atomic_dec_return - Decrement and return new value.
 */
static inline int32_t atomic_dec_return(atomic_t *v)
{
    return atomic_sub_return(v, 1);
}

/**
 * atomic_dec_and_test - Decrement and test if zero.
 * @return true if result is zero
 */
static inline bool atomic_dec_and_test(atomic_t *v)
{
    return atomic_dec_return(v) == 0;
}

/**
 * atomic_cmpxchg - Compare and exchange.
 * @param v         Atomic variable
 * @param expected  Expected old value
 * @param desired   Desired new value
 * @return          Old value (compare with expected to check success)
 */
static inline int32_t atomic_cmpxchg(atomic_t *v, int32_t expected,
                                     int32_t desired)
{
    __atomic_compare_exchange_n(&v->counter, &expected, desired,
                                0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

/**
 * atomic_xchg - Exchange atomic value.
 * @return Old value
 */
static inline int32_t atomic_xchg(atomic_t *v, int32_t new_val)
{
    return __atomic_exchange_n(&v->counter, new_val, __ATOMIC_SEQ_CST);
}

/* ===========================================================================
 * 64-bit Atomic Operations
 * ===========================================================================
 */

static inline int64_t atomic64_read(const atomic64_t *v)
{
    return __atomic_load_n(&v->counter, __ATOMIC_SEQ_CST);
}

static inline void atomic64_set(atomic64_t *v, int64_t i)
{
    __atomic_store_n(&v->counter, i, __ATOMIC_SEQ_CST);
}

static inline void atomic64_add(atomic64_t *v, int64_t i)
{
    __atomic_fetch_add(&v->counter, i, __ATOMIC_SEQ_CST);
}

static inline void atomic64_sub(atomic64_t *v, int64_t i)
{
    __atomic_fetch_sub(&v->counter, i, __ATOMIC_SEQ_CST);
}

static inline void atomic64_inc(atomic64_t *v)
{
    atomic64_add(v, 1);
}

static inline void atomic64_dec(atomic64_t *v)
{
    atomic64_sub(v, 1);
}

static inline int64_t atomic64_add_return(atomic64_t *v, int64_t i)
{
    return __atomic_add_fetch(&v->counter, i, __ATOMIC_SEQ_CST);
}

static inline int64_t atomic64_cmpxchg(atomic64_t *v, int64_t expected,
                                        int64_t desired)
{
    __atomic_compare_exchange_n(&v->counter, &expected, desired,
                                0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

static inline int64_t atomic64_xchg(atomic64_t *v, int64_t new_val)
{
    return __atomic_exchange_n(&v->counter, new_val, __ATOMIC_SEQ_CST);
}

/* ===========================================================================
 * Atomic Bit Operations
 * ===========================================================================
 */

/**
 * atomic_test_and_set_bit - Atomically test and set a bit.
 * @param nr    Bit number
 * @param addr  Address of the integer
 * @return      Old value of the bit (0 or 1)
 */
static inline bool atomic_test_and_set_bit(int nr, volatile uint64_t *addr)
{
    uint64_t mask = 1ULL << nr;
    return (__atomic_fetch_or(addr, mask, __ATOMIC_SEQ_CST) & mask) != 0;
}

/**
 * atomic_test_and_clear_bit - Atomically test and clear a bit.
 */
static inline bool atomic_test_and_clear_bit(int nr, volatile uint64_t *addr)
{
    uint64_t mask = 1ULL << nr;
    return (__atomic_fetch_and(addr, ~mask, __ATOMIC_SEQ_CST) & mask) != 0;
}

/**
 * atomic_set_bit - Atomically set a bit.
 */
static inline void atomic_set_bit(int nr, volatile uint64_t *addr)
{
    __atomic_fetch_or(addr, 1ULL << nr, __ATOMIC_SEQ_CST);
}

/**
 * atomic_clear_bit - Atomically clear a bit.
 */
static inline void atomic_clear_bit(int nr, volatile uint64_t *addr)
{
    __atomic_fetch_and(addr, ~(1ULL << nr), __ATOMIC_SEQ_CST);
}

#endif /* QUANTAVIRT_CORE_SYNC_ATOMIC_H */
