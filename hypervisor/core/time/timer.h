/* ===========================================================================
 * QuantaVirt Hypervisor - Internal Timer Subsystem
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal timer and clocksource management.
 * Provides monotonic timekeeping, one-shot and periodic timers,
 * and platform-specific clocksource abstraction.
 * For the public timer API, use <quantavirt/time.h>.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_TIME_TIMER_H
#define QUANTAVIRT_CORE_TIME_TIMER_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Clocksource
 * ===========================================================================
 */

#define CLOCKSOURCE_NAME_LEN    32

typedef struct clocksource {
    char        name[CLOCKSOURCE_NAME_LEN];
    uint32_t    rating;             /* Quality rating (higher = better) */
    uint64_t    freq_hz;            /* Frequency in Hz */
    uint64_t    mask;               /* Bitmask for counter wrap */
    uint64_t    mult;               /* Multiplier for ns conversion */
    uint32_t    shift;              /* Shift for ns conversion */
    uint64_t    (*read)(void);      /* Read raw counter value */
    int         (*enable)(void);    /* Enable clocksource */
    void        (*disable)(void);   /* Disable clocksource */
    bool        active;
} clocksource_t;

/* ===========================================================================
 * Clock Event Device (for scheduling timer interrupts)
 * ===========================================================================
 */

typedef enum {
    CLOCK_EVT_MODE_UNUSED   = 0,
    CLOCK_EVT_MODE_ONESHOT  = 1,
    CLOCK_EVT_MODE_PERIODIC = 2
} clock_evt_mode_t;

typedef void (*clock_evt_handler_t)(void *data);

typedef struct clock_event_device {
    char                name[CLOCKSOURCE_NAME_LEN];
    uint64_t            freq_hz;
    uint64_t            min_delta_ns;       /* Minimum programmable delta */
    uint64_t            max_delta_ns;       /* Maximum programmable delta */
    clock_evt_mode_t    mode;
    clock_evt_handler_t handler;
    void                *handler_data;
    int  (*set_next_event)(uint64_t delta_ns, struct clock_event_device *dev);
    int  (*set_mode)(clock_evt_mode_t mode, struct clock_event_device *dev);
    bool active;
} clock_event_device_t;

/* ===========================================================================
 * Software Timer
 * ===========================================================================
 */

typedef enum {
    TIMER_STATE_INACTIVE    = 0,
    TIMER_STATE_PENDING     = 1,
    TIMER_STATE_RUNNING     = 2,
    TIMER_STATE_EXPIRED     = 3
} timer_state_t;

typedef void (*timer_fn_t)(void *data);

typedef struct sw_timer {
    uint64_t            expires_ns;     /* Absolute expiry time */
    uint64_t            interval_ns;    /* Interval for periodic timers (0 = oneshot) */
    timer_fn_t          function;       /* Callback function */
    void                *data;          /* Callback data */
    timer_state_t       state;
    uint32_t            id;
    bool                periodic;
    struct sw_timer     *next;          /* Timer wheel linked list */
} sw_timer_t;

/* ===========================================================================
 * Timer Wheel
 * ===========================================================================
 */

#define TIMER_WHEEL_SIZE        256     /* Slots in the timer wheel */
#define TIMER_WHEEL_SHIFT       20      /* ~1ms per slot at 1GHz */
#define TIMER_MAX_PENDING       1024    /* Max pending timers */

typedef struct timer_wheel {
    sw_timer_t  *slots[TIMER_WHEEL_SIZE];   /* Hash buckets */
    uint64_t    current_tick;               /* Current wheel tick */
    uint64_t    resolution_ns;              /* Nanoseconds per tick */
    uint32_t    pending_count;
    bool        initialized;
} timer_wheel_t;

/* ===========================================================================
 * Internal Timer API
 * ===========================================================================
 */

/**
 * Register a clocksource with the timer subsystem.
 * @param cs    Clocksource to register
 * @return      0 on success
 */
int clocksource_register(clocksource_t *cs);

/**
 * Unregister a clocksource.
 */
void clocksource_unregister(clocksource_t *cs);

/**
 * Get the current best clocksource.
 */
const clocksource_t *clocksource_get_current(void);

/**
 * Read current monotonic time in nanoseconds.
 * This is the primary timekeeping function.
 */
uint64_t clocksource_read_ns(void);

/**
 * Register a clock event device.
 * @param dev   Clock event device to register
 * @return      0 on success
 */
int clockevents_register(clock_event_device_t *dev);

/**
 * Program the next clock event.
 * @param delta_ns  Time until next event (nanoseconds)
 */
int clockevents_program_next(uint64_t delta_ns);

/* ===========================================================================
 * Software Timer Management
 * ===========================================================================
 */

/**
 * Initialize a software timer.
 * @param timer     Timer to initialize
 * @param fn        Callback function
 * @param data      Callback data
 */
void timer_setup(sw_timer_t *timer, timer_fn_t fn, void *data);

/**
 * Start a one-shot timer.
 * @param timer     Timer to start
 * @param expires_ns Absolute expiry time in nanoseconds
 * @return          0 on success
 */
int timer_start(sw_timer_t *timer, uint64_t expires_ns);

/**
 * Start a periodic timer.
 * @param timer         Timer to start
 * @param interval_ns   Interval in nanoseconds
 * @return              0 on success
 */
int timer_start_periodic(sw_timer_t *timer, uint64_t interval_ns);

/**
 * Cancel a pending timer.
 * @param timer     Timer to cancel
 * @return          0 on success, -ENOENT if not pending
 */
int timer_cancel(sw_timer_t *timer);

/**
 * Modify a running timer's expiry.
 * @param timer         Timer to modify
 * @param new_expires   New absolute expiry time
 * @return              0 on success
 */
int timer_modify(sw_timer_t *timer, uint64_t new_expires);

/**
 * Check if a timer is currently pending.
 */
static inline bool timer_pending(const sw_timer_t *timer)
{
    return timer->state == TIMER_STATE_PENDING;
}

/**
 * Process expired timers (called from timer interrupt).
 * @param now_ns    Current time in nanoseconds
 */
void timer_process_expired(uint64_t now_ns);

/**
 * Initialize the timer wheel.
 * @param resolution_ns     Tick resolution in nanoseconds
 * @return                  0 on success
 */
int timer_wheel_init(uint64_t resolution_ns);

#endif /* QUANTAVIRT_CORE_TIME_TIMER_H */
