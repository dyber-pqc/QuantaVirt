/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Virtual Timer for Guest VMs
 *
 * Provides per-vCPU virtual timers that track guest-visible time.
 * Handles TSC offsetting, timer interrupt injection, and time-of-day
 * virtualization for guest operating systems.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Virtual Timer Types
 * =========================================================================== */

#define VTIMER_MAX_PER_VCPU     4

typedef void (*vtimer_inject_fn)(void *vcpu, uint8_t vector);

typedef enum {
    VTIMER_TYPE_LAPIC  = 0,     /* Local APIC timer */
    VTIMER_TYPE_TSC_DEADLINE,   /* TSC deadline timer */
    VTIMER_TYPE_PIT,            /* Virtual PIT */
    VTIMER_TYPE_HPET,           /* Virtual HPET */
} vtimer_type_t;

typedef enum {
    VTIMER_MODE_ONESHOT  = 0,
    VTIMER_MODE_PERIODIC = 1,
    VTIMER_MODE_DEADLINE = 2,
} vtimer_mode_t;

typedef struct virtual_timer {
    vtimer_type_t type;
    vtimer_mode_t mode;
    bool enabled;
    bool pending;               /* Interrupt pending delivery */

    uint64_t period_ns;         /* Period for periodic mode */
    uint64_t deadline_ns;       /* Next fire time (host ns) */
    uint64_t tsc_offset;        /* Guest TSC = host TSC + offset */

    uint8_t vector;             /* Interrupt vector to inject */
    uint32_t divisor;           /* APIC timer divisor */
    uint32_t initial_count;     /* APIC timer initial count */
    uint32_t current_count;     /* APIC timer current count */

    void *vcpu;                 /* Parent vCPU */
    vtimer_inject_fn inject;    /* Interrupt injection function */
} virtual_timer_t;

typedef struct vtimer_vcpu_state {
    virtual_timer_t timers[VTIMER_MAX_PER_VCPU];
    uint32_t active_count;
    uint64_t guest_tsc_offset;  /* Global TSC offset for this vCPU */
    uint64_t guest_tsc_scaling; /* TSC scaling factor (fixed-point) */
    bool tsc_scaling_enabled;
} vtimer_vcpu_state_t;

/* External time functions */
extern uint64_t clocksource_read_ns(void);
extern uint64_t tsc_read(void);

/* ===========================================================================
 * Virtual Timer Operations
 * =========================================================================== */

/**
 * vtimer_init_vcpu - Initialize virtual timer state for a vCPU
 * @state: Per-vCPU timer state
 * @vcpu: Parent vCPU pointer
 * @inject: Interrupt injection callback
 */
int vtimer_init_vcpu(vtimer_vcpu_state_t *state, void *vcpu,
                     vtimer_inject_fn inject)
{
    int i;

    if (!state || !vcpu || !inject)
        return -22; /* -EINVAL */

    for (i = 0; i < VTIMER_MAX_PER_VCPU; i++) {
        state->timers[i].type = (vtimer_type_t)i;
        state->timers[i].mode = VTIMER_MODE_ONESHOT;
        state->timers[i].enabled = false;
        state->timers[i].pending = false;
        state->timers[i].period_ns = 0;
        state->timers[i].deadline_ns = 0;
        state->timers[i].tsc_offset = 0;
        state->timers[i].vector = 0;
        state->timers[i].divisor = 1;
        state->timers[i].initial_count = 0;
        state->timers[i].current_count = 0;
        state->timers[i].vcpu = vcpu;
        state->timers[i].inject = inject;
    }

    state->active_count = 0;
    state->guest_tsc_offset = 0;
    state->guest_tsc_scaling = 1ULL << 48; /* 1.0 in fixed-point */
    state->tsc_scaling_enabled = false;

    return 0;
}

/**
 * vtimer_set_lapic_timer - Configure the virtual LAPIC timer
 * @state: Per-vCPU timer state
 * @initial_count: Timer initial count register value
 * @divisor: Timer divide configuration register value
 * @periodic: True for periodic mode
 * @vector: LVTT interrupt vector
 */
int vtimer_set_lapic_timer(vtimer_vcpu_state_t *state,
                           uint32_t initial_count, uint32_t divisor,
                           bool periodic, uint8_t vector)
{
    virtual_timer_t *tmr;
    uint64_t now_ns;
    uint64_t period_ns;

    if (!state)
        return -22;

    tmr = &state->timers[VTIMER_TYPE_LAPIC];
    now_ns = clocksource_read_ns();

    /* Map divisor register to actual divisor */
    static const uint32_t div_map[] = {2, 4, 8, 16, 32, 64, 128, 1};
    uint32_t actual_div = div_map[divisor & 0x07];

    /* Calculate period: count * divisor * bus_period */
    /* Approximate bus period as ~1ns for simplicity */
    period_ns = (uint64_t)initial_count * actual_div;

    tmr->initial_count = initial_count;
    tmr->current_count = initial_count;
    tmr->divisor = actual_div;
    tmr->vector = vector;
    tmr->mode = periodic ? VTIMER_MODE_PERIODIC : VTIMER_MODE_ONESHOT;
    tmr->period_ns = period_ns;

    if (initial_count > 0) {
        tmr->deadline_ns = now_ns + period_ns;
        tmr->enabled = true;
        tmr->pending = false;
        state->active_count++;
    } else {
        tmr->enabled = false;
    }

    return 0;
}

/**
 * vtimer_set_tsc_deadline - Set TSC deadline timer
 * @state: Per-vCPU timer state
 * @deadline_tsc: Guest TSC value at which to fire
 * @vector: Interrupt vector
 */
int vtimer_set_tsc_deadline(vtimer_vcpu_state_t *state,
                            uint64_t deadline_tsc, uint8_t vector)
{
    virtual_timer_t *tmr;
    extern uint64_t tsc_to_ns(uint64_t ticks);
    uint64_t host_tsc;

    if (!state)
        return -22;

    tmr = &state->timers[VTIMER_TYPE_TSC_DEADLINE];
    host_tsc = tsc_read();

    /* Convert guest TSC to host deadline */
    uint64_t host_deadline_tsc = deadline_tsc - state->guest_tsc_offset;

    if (host_deadline_tsc <= host_tsc) {
        /* Already expired */
        tmr->pending = true;
        tmr->enabled = false;
    } else {
        uint64_t delta_tsc = host_deadline_tsc - host_tsc;
        tmr->deadline_ns = clocksource_read_ns() + tsc_to_ns(delta_tsc);
        tmr->enabled = true;
        tmr->pending = false;
    }

    tmr->vector = vector;
    tmr->mode = VTIMER_MODE_DEADLINE;

    return 0;
}

/**
 * vtimer_check_expired - Check and fire expired timers
 * @state: Per-vCPU timer state
 *
 * Should be called before entering guest mode and on timer interrupts.
 * Returns the number of timers that fired.
 */
int vtimer_check_expired(vtimer_vcpu_state_t *state)
{
    uint64_t now_ns = clocksource_read_ns();
    int fired = 0;
    int i;

    for (i = 0; i < VTIMER_MAX_PER_VCPU; i++) {
        virtual_timer_t *tmr = &state->timers[i];

        if (!tmr->enabled && !tmr->pending)
            continue;

        /* Check if pending or newly expired */
        if (tmr->pending || (tmr->enabled && tmr->deadline_ns <= now_ns)) {
            /* Inject the interrupt */
            if (tmr->inject && tmr->vector > 0)
                tmr->inject(tmr->vcpu, tmr->vector);

            tmr->pending = false;
            fired++;

            /* Handle periodic re-arm */
            if (tmr->mode == VTIMER_MODE_PERIODIC && tmr->period_ns > 0) {
                tmr->deadline_ns = now_ns + tmr->period_ns;
                tmr->current_count = tmr->initial_count;
            } else {
                tmr->enabled = false;
                if (state->active_count > 0)
                    state->active_count--;
            }
        }
    }

    return fired;
}

/**
 * vtimer_cancel - Cancel a specific virtual timer
 * @state: Per-vCPU timer state
 * @type: Timer type to cancel
 */
int vtimer_cancel(vtimer_vcpu_state_t *state, vtimer_type_t type)
{
    virtual_timer_t *tmr;

    if (!state || type >= VTIMER_MAX_PER_VCPU)
        return -22;

    tmr = &state->timers[type];

    if (tmr->enabled) {
        tmr->enabled = false;
        tmr->pending = false;
        if (state->active_count > 0)
            state->active_count--;
    }

    return 0;
}

/**
 * vtimer_set_tsc_offset - Set the guest TSC offset
 * @state: Per-vCPU timer state
 * @offset: TSC offset (guest_tsc = host_tsc + offset)
 */
void vtimer_set_tsc_offset(vtimer_vcpu_state_t *state, int64_t offset)
{
    if (state)
        state->guest_tsc_offset = (uint64_t)offset;
}

/**
 * vtimer_get_tsc_offset - Get the current guest TSC offset
 */
int64_t vtimer_get_tsc_offset(vtimer_vcpu_state_t *state)
{
    return state ? (int64_t)state->guest_tsc_offset : 0;
}

/**
 * vtimer_get_guest_tsc - Get the current guest-visible TSC value
 */
uint64_t vtimer_get_guest_tsc(vtimer_vcpu_state_t *state)
{
    uint64_t host_tsc = tsc_read();
    return host_tsc + state->guest_tsc_offset;
}

/**
 * vtimer_next_deadline_ns - Get time until next virtual timer expiry
 * @state: Per-vCPU timer state
 *
 * Returns nanoseconds until next expiry, or UINT64_MAX if none pending.
 */
uint64_t vtimer_next_deadline_ns(vtimer_vcpu_state_t *state)
{
    uint64_t now_ns = clocksource_read_ns();
    uint64_t earliest = UINT64_MAX;
    int i;

    for (i = 0; i < VTIMER_MAX_PER_VCPU; i++) {
        virtual_timer_t *tmr = &state->timers[i];

        if (tmr->pending)
            return 0;

        if (tmr->enabled && tmr->deadline_ns < earliest)
            earliest = tmr->deadline_ns;
    }

    if (earliest == UINT64_MAX)
        return UINT64_MAX;

    return (earliest > now_ns) ? (earliest - now_ns) : 0;
}

/**
 * vtimer_save_state - Save virtual timer state for migration
 * @state: Per-vCPU timer state
 * @buf: Output buffer
 * @buf_size: Buffer size
 *
 * Returns number of bytes written, or negative on error.
 */
int vtimer_save_state(vtimer_vcpu_state_t *state, void *buf, size_t buf_size)
{
    if (!state || !buf)
        return -22;

    if (buf_size < sizeof(vtimer_vcpu_state_t))
        return -28; /* -ENOSPC */

    extern void *qv_memcpy(void *, const void *, size_t);
    qv_memcpy(buf, state, sizeof(vtimer_vcpu_state_t));

    return (int)sizeof(vtimer_vcpu_state_t);
}

/**
 * vtimer_restore_state - Restore virtual timer state from migration
 * @state: Per-vCPU timer state to restore into
 * @buf: Input buffer
 * @buf_size: Buffer size
 */
int vtimer_restore_state(vtimer_vcpu_state_t *state, const void *buf,
                         size_t buf_size)
{
    if (!state || !buf)
        return -22;

    if (buf_size < sizeof(vtimer_vcpu_state_t))
        return -22;

    extern void *qv_memcpy(void *, const void *, size_t);
    qv_memcpy(state, buf, sizeof(vtimer_vcpu_state_t));

    return 0;
}
