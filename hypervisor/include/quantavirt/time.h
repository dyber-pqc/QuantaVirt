/* ===========================================================================
 * QuantaVirt Hypervisor - Timer and Time API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for timekeeping, timers, and clock sources.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_TIME_H
#define QUANTAVIRT_TIME_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Time Constants
 * ===========================================================================
 */

#define NSEC_PER_SEC        1000000000ULL
#define USEC_PER_SEC        1000000ULL
#define MSEC_PER_SEC        1000ULL
#define NSEC_PER_MSEC       1000000ULL
#define NSEC_PER_USEC       1000ULL

/* ===========================================================================
 * Timer Callback
 * ===========================================================================
 */

struct qv_timer;

/**
 * Timer expiry callback.
 * @param timer  Timer that expired
 * @param data   User-supplied data
 */
typedef void (*timer_callback_t)(struct qv_timer *timer, void *data);

/* ===========================================================================
 * Timer Modes
 * ===========================================================================
 */

typedef enum {
    TIMER_MODE_ONESHOT  = 0,    /* Fire once */
    TIMER_MODE_PERIODIC = 1     /* Fire repeatedly at interval */
} timer_mode_t;

/* ===========================================================================
 * Timer Structure
 * ===========================================================================
 */

typedef struct qv_timer {
    uint64_t            expires_ns;     /* Absolute expiry (nanoseconds) */
    uint64_t            interval_ns;    /* Interval for periodic timers */
    timer_mode_t        mode;
    timer_callback_t    callback;
    void                *data;
    bool                active;
    bool                pending;
} qv_timer_t;

/* ===========================================================================
 * Timer Subsystem Lifecycle
 * ===========================================================================
 */

/**
 * Initialize the timer subsystem.
 * @return  0 on success
 */
int timer_init(void);

/**
 * Shut down the timer subsystem.
 */
void timer_shutdown(void);

/* ===========================================================================
 * Timer Operations
 * ===========================================================================
 */

/**
 * Create a new timer.
 * @param callback  Function called on expiry
 * @param data      Opaque data for callback
 * @return          Timer handle, or NULL on failure
 */
qv_timer_t *timer_create(timer_callback_t callback, void *data);

/**
 * Destroy a timer.
 */
void timer_destroy(qv_timer_t *timer);

/**
 * Start (arm) a timer.
 * @param timer       Timer to start
 * @param expires_ns  Absolute expiry time in nanoseconds
 * @param mode        TIMER_MODE_ONESHOT or TIMER_MODE_PERIODIC
 * @return            0 on success
 */
int timer_start(qv_timer_t *timer, uint64_t expires_ns, timer_mode_t mode);

/**
 * Stop (disarm) a timer.
 * @return  0 on success
 */
int timer_stop(qv_timer_t *timer);

/**
 * Modify a running timer's expiry.
 */
int timer_modify(qv_timer_t *timer, uint64_t new_expires_ns);

/* ===========================================================================
 * Clock Queries
 * ===========================================================================
 */

/**
 * Get the current tick count (architecture-specific unit).
 */
uint64_t get_ticks(void);

/**
 * Get the current time in nanoseconds since boot.
 */
uint64_t get_time_ns(void);

/**
 * Convert nanoseconds to ticks.
 */
uint64_t ns_to_ticks(uint64_t ns);

/**
 * Convert ticks to nanoseconds.
 */
uint64_t ticks_to_ns(uint64_t ticks);

/**
 * Busy-wait delay in microseconds.
 */
void udelay(uint64_t usec);

/**
 * Busy-wait delay in milliseconds.
 */
void mdelay(uint64_t msec);

#endif /* QUANTAVIRT_TIME_H */
