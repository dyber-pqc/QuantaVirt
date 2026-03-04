/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Timer Management
 *
 * Generic timer framework using a sorted list of pending timers.
 * Supports one-shot and periodic timers with nanosecond resolution.
 * Timers are dispatched from the timer interrupt handler.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Timer Types
 * =========================================================================== */

#define TIMER_MAX_PENDING   1024
#define TIMER_NAME_LEN      32

typedef void (*timer_callback_t)(void *data);

typedef enum {
    TIMER_ONESHOT  = 0,
    TIMER_PERIODIC = 1,
} timer_mode_t;

typedef enum {
    TIMER_STATE_INACTIVE = 0,
    TIMER_STATE_PENDING  = 1,
    TIMER_STATE_RUNNING  = 2,
} timer_state_t;

typedef struct timer {
    uint64_t expires_ns;        /* Absolute expiration time in ns */
    uint64_t period_ns;         /* Period for periodic timers */
    timer_callback_t callback;
    void *data;
    timer_mode_t mode;
    timer_state_t state;
    uint32_t id;
    struct timer *next;         /* Linked list (sorted by expiry) */
} timer_t;

typedef struct timer_mgr {
    timer_t *pending_head;      /* Sorted list of pending timers */
    uint32_t pending_count;
    uint32_t next_id;
    uint64_t last_tick_ns;      /* Timestamp of last tick processing */
    volatile uint32_t guard;    /* Internal spinlock */
    bool initialized;
} timer_mgr_t;

static timer_mgr_t g_timer_mgr;

#ifndef barrier
#define barrier()       __asm__ volatile("" ::: "memory")
#endif
#define cpu_relax()     __asm__ volatile("pause" ::: "memory")

/* External time source */
extern uint64_t clocksource_read_ns(void);

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

static inline void timer_guard_lock(void)
{
    while (__sync_lock_test_and_set(&g_timer_mgr.guard, 1))
        cpu_relax();
}

static inline void timer_guard_unlock(void)
{
    __sync_lock_release(&g_timer_mgr.guard);
}

/**
 * timer_insert_sorted - Insert a timer into the sorted pending list
 * @tmr: Timer to insert
 *
 * Timers are sorted by expiration time (earliest first).
 */
static void timer_insert_sorted(timer_t *tmr)
{
    timer_t **pp = &g_timer_mgr.pending_head;

    while (*pp && (*pp)->expires_ns <= tmr->expires_ns)
        pp = &(*pp)->next;

    tmr->next = *pp;
    *pp = tmr;
    tmr->state = TIMER_STATE_PENDING;
    g_timer_mgr.pending_count++;
}

/**
 * timer_remove_from_list - Remove a timer from the pending list
 */
static bool timer_remove_from_list(timer_t *tmr)
{
    timer_t **pp = &g_timer_mgr.pending_head;

    while (*pp) {
        if (*pp == tmr) {
            *pp = tmr->next;
            tmr->next = NULL;
            tmr->state = TIMER_STATE_INACTIVE;
            g_timer_mgr.pending_count--;
            return true;
        }
        pp = &(*pp)->next;
    }

    return false;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * timer_init - Initialize the timer management framework
 */
int timer_init(void)
{
    g_timer_mgr.pending_head = NULL;
    g_timer_mgr.pending_count = 0;
    g_timer_mgr.next_id = 1;
    g_timer_mgr.last_tick_ns = 0;
    g_timer_mgr.guard = 0;
    g_timer_mgr.initialized = true;

    pr_info("timer: framework initialized");
    return 0;
}

/**
 * timer_create_oneshot - Create a one-shot timer
 * @tmr: Timer structure (caller-allocated)
 * @delay_ns: Delay in nanoseconds from now
 * @callback: Function called when timer expires
 * @data: User data passed to callback
 */
int timer_create_oneshot(timer_t *tmr, uint64_t delay_ns,
                         timer_callback_t callback, void *data)
{
    if (!tmr || !callback)
        return -22; /* -EINVAL */

    tmr->expires_ns = clocksource_read_ns() + delay_ns;
    tmr->period_ns = 0;
    tmr->callback = callback;
    tmr->data = data;
    tmr->mode = TIMER_ONESHOT;
    tmr->state = TIMER_STATE_INACTIVE;
    tmr->next = NULL;

    timer_guard_lock();
    tmr->id = g_timer_mgr.next_id++;
    timer_insert_sorted(tmr);
    timer_guard_unlock();

    return 0;
}

/**
 * timer_create_periodic - Create a periodic timer
 * @tmr: Timer structure
 * @period_ns: Period in nanoseconds
 * @callback: Function called on each expiry
 * @data: User data passed to callback
 */
int timer_create_periodic(timer_t *tmr, uint64_t period_ns,
                          timer_callback_t callback, void *data)
{
    if (!tmr || !callback || period_ns == 0)
        return -22; /* -EINVAL */

    tmr->expires_ns = clocksource_read_ns() + period_ns;
    tmr->period_ns = period_ns;
    tmr->callback = callback;
    tmr->data = data;
    tmr->mode = TIMER_PERIODIC;
    tmr->state = TIMER_STATE_INACTIVE;
    tmr->next = NULL;

    timer_guard_lock();
    tmr->id = g_timer_mgr.next_id++;
    timer_insert_sorted(tmr);
    timer_guard_unlock();

    return 0;
}

/**
 * timer_cancel - Cancel a pending timer
 * @tmr: Timer to cancel
 *
 * Returns 0 if timer was cancelled, -ENOENT if not pending.
 */
int timer_cancel(timer_t *tmr)
{
    bool removed;

    if (!tmr)
        return -22; /* -EINVAL */

    timer_guard_lock();
    removed = timer_remove_from_list(tmr);
    timer_guard_unlock();

    return removed ? 0 : -2; /* -ENOENT */
}

/**
 * timer_modify - Modify a pending timer's expiration
 * @tmr: Timer to modify
 * @new_delay_ns: New delay from now in nanoseconds
 *
 * Returns 0 on success.
 */
int timer_modify(timer_t *tmr, uint64_t new_delay_ns)
{
    if (!tmr)
        return -22; /* -EINVAL */

    timer_guard_lock();
    timer_remove_from_list(tmr);
    tmr->expires_ns = clocksource_read_ns() + new_delay_ns;
    timer_insert_sorted(tmr);
    timer_guard_unlock();

    return 0;
}

/**
 * timer_process_expired - Process all expired timers
 *
 * Should be called from the timer interrupt handler or main loop.
 * Returns the number of timers that fired.
 */
int timer_process_expired(void)
{
    uint64_t now = clocksource_read_ns();
    timer_t *tmr;
    int fired = 0;

    timer_guard_lock();

    while (g_timer_mgr.pending_head &&
           g_timer_mgr.pending_head->expires_ns <= now) {
        tmr = g_timer_mgr.pending_head;
        g_timer_mgr.pending_head = tmr->next;
        g_timer_mgr.pending_count--;
        tmr->next = NULL;

        tmr->state = TIMER_STATE_RUNNING;
        timer_guard_unlock();

        /* Execute callback outside the lock */
        tmr->callback(tmr->data);
        fired++;

        timer_guard_lock();

        /* Re-arm periodic timers */
        if (tmr->mode == TIMER_PERIODIC) {
            tmr->expires_ns = now + tmr->period_ns;
            timer_insert_sorted(tmr);
        } else {
            tmr->state = TIMER_STATE_INACTIVE;
        }
    }

    g_timer_mgr.last_tick_ns = now;
    timer_guard_unlock();

    return fired;
}

/**
 * timer_next_expiry_ns - Get time until next timer expiry
 *
 * Returns nanoseconds until the next timer fires, or UINT64_MAX
 * if no timers are pending.
 */
uint64_t timer_next_expiry_ns(void)
{
    uint64_t now, next;

    if (!g_timer_mgr.pending_head)
        return UINT64_MAX;

    now = clocksource_read_ns();
    next = g_timer_mgr.pending_head->expires_ns;

    return (next > now) ? (next - now) : 0;
}

/**
 * timer_pending_count - Get number of pending timers
 */
uint32_t timer_pending_count(void)
{
    return g_timer_mgr.pending_count;
}

/**
 * timer_is_pending - Check if a timer is pending
 * @tmr: Timer to check
 */
bool timer_is_pending(timer_t *tmr)
{
    return tmr && tmr->state == TIMER_STATE_PENDING;
}
