/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Clocksource Framework
 *
 * Abstraction layer for different hardware timers (TSC, HPET, PIT).
 * The clocksource with the highest rating is selected as the system
 * time reference. Provides monotonic nanosecond timestamps.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Clocksource Types
 * =========================================================================== */

#define CLOCKSOURCE_MAX     8
#define CLOCKSOURCE_NAME_LEN 32

typedef uint64_t (*clocksource_read_fn)(void);

typedef struct clocksource {
    char name[CLOCKSOURCE_NAME_LEN];
    uint32_t rating;            /* Higher = better (0-400) */
    uint64_t frequency;         /* Counter frequency in Hz */
    uint64_t mask;              /* Counter bitmask */
    uint32_t mult;              /* Multiplier for ns conversion */
    uint32_t shift;             /* Shift for ns conversion */
    clocksource_read_fn read;   /* Read counter value */
    bool enabled;
} clocksource_t;

typedef struct clocksource_mgr {
    clocksource_t sources[CLOCKSOURCE_MAX];
    uint32_t count;
    uint32_t active_idx;        /* Index of active clocksource */
    uint64_t last_read;         /* Last counter value read */
    uint64_t base_ns;           /* Accumulated nanoseconds */
    bool initialized;
} clocksource_mgr_t;

static clocksource_mgr_t g_cs;

/* External string function */
extern size_t qv_strlcpy(char *dest, const char *src, size_t size);

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * cs_compute_mult_shift - Compute multiplication factor for ns conversion
 * @freq: Counter frequency in Hz
 * @mult: Output multiplier
 * @shift: Output shift
 *
 * Computes values such that: ns = (cycles * mult) >> shift
 */
static void cs_compute_mult_shift(uint64_t freq, uint32_t *mult,
                                   uint32_t *shift)
{
    uint64_t ns_per_sec = 1000000000ULL;
    uint32_t s;

    for (s = 32; s > 0; s--) {
        uint64_t m = (ns_per_sec << s) / freq;
        if (m <= UINT32_MAX) {
            *mult = (uint32_t)m;
            *shift = s;
            return;
        }
    }

    *mult = (uint32_t)(ns_per_sec / freq);
    *shift = 0;
}

/**
 * cs_cycles_to_ns - Convert counter cycles to nanoseconds
 */
static inline uint64_t cs_cycles_to_ns(clocksource_t *cs, uint64_t cycles)
{
    return ((unsigned __int128)cycles * cs->mult) >> cs->shift;
}

/* ===========================================================================
 * Clocksource Registration
 * =========================================================================== */

/**
 * clocksource_register - Register a new clocksource
 * @name: Clocksource name
 * @rating: Quality rating (0-400)
 * @frequency: Counter frequency in Hz
 * @mask: Counter value bitmask (e.g., 0xFFFFFFFF for 32-bit)
 * @read_fn: Function to read counter value
 *
 * Returns 0 on success, -ENOMEM if registry is full.
 */
int clocksource_register(const char *name, uint32_t rating,
                          uint64_t frequency, uint64_t mask,
                          clocksource_read_fn read_fn)
{
    clocksource_t *cs;

    if (g_cs.count >= CLOCKSOURCE_MAX)
        return -12; /* -ENOMEM */

    if (!read_fn || !name || frequency == 0)
        return -22; /* -EINVAL */

    cs = &g_cs.sources[g_cs.count];
    qv_strlcpy(cs->name, name, CLOCKSOURCE_NAME_LEN);
    cs->rating = rating;
    cs->frequency = frequency;
    cs->mask = mask;
    cs->read = read_fn;
    cs->enabled = true;

    cs_compute_mult_shift(frequency, &cs->mult, &cs->shift);

    g_cs.count++;

    pr_info("clocksource: registered '%s' (rating=%u, freq=%llu Hz)",
            name, rating, frequency);

    /* Auto-select best clocksource */
    if (!g_cs.initialized || rating > g_cs.sources[g_cs.active_idx].rating) {
        g_cs.active_idx = g_cs.count - 1;
        g_cs.last_read = cs->read();
        g_cs.base_ns = 0;
        pr_info("clocksource: selected '%s' as active", name);
    }

    g_cs.initialized = true;
    return 0;
}

/**
 * clocksource_unregister - Unregister a clocksource by name
 * @name: Name of the clocksource to remove
 *
 * Returns 0 on success, -ENOENT if not found.
 */
int clocksource_unregister(const char *name)
{
    uint32_t i;
    extern int qv_strcmp(const char *, const char *);

    for (i = 0; i < g_cs.count; i++) {
        if (qv_strcmp(g_cs.sources[i].name, name) == 0) {
            g_cs.sources[i].enabled = false;

            /* If this was active, reselect */
            if (i == g_cs.active_idx) {
                uint32_t best = 0;
                uint32_t best_rating = 0;
                uint32_t j;

                for (j = 0; j < g_cs.count; j++) {
                    if (g_cs.sources[j].enabled &&
                        g_cs.sources[j].rating > best_rating) {
                        best = j;
                        best_rating = g_cs.sources[j].rating;
                    }
                }

                g_cs.active_idx = best;
                pr_info("clocksource: switched to '%s'",
                        g_cs.sources[best].name);
            }

            return 0;
        }
    }

    return -2; /* -ENOENT */
}

/* ===========================================================================
 * Time Reading
 * =========================================================================== */

/**
 * clocksource_read_ns - Read current time in nanoseconds
 *
 * Returns a monotonically increasing nanosecond timestamp from
 * the active clocksource. Handles counter wrapping.
 */
uint64_t clocksource_read_ns(void)
{
    clocksource_t *cs;
    uint64_t current, delta;

    if (!g_cs.initialized)
        return 0;

    cs = &g_cs.sources[g_cs.active_idx];
    current = cs->read();

    /* Calculate delta handling wrap-around */
    delta = (current - g_cs.last_read) & cs->mask;
    g_cs.last_read = current;
    g_cs.base_ns += cs_cycles_to_ns(cs, delta);

    return g_cs.base_ns;
}

/**
 * clocksource_read_cycles - Read raw cycle count from active source
 */
uint64_t clocksource_read_cycles(void)
{
    if (!g_cs.initialized)
        return 0;

    return g_cs.sources[g_cs.active_idx].read();
}

/**
 * clocksource_get_frequency - Get frequency of active clocksource
 */
uint64_t clocksource_get_frequency(void)
{
    if (!g_cs.initialized)
        return 0;

    return g_cs.sources[g_cs.active_idx].frequency;
}

/**
 * clocksource_get_active_name - Get name of the active clocksource
 */
const char *clocksource_get_active_name(void)
{
    if (!g_cs.initialized)
        return "none";

    return g_cs.sources[g_cs.active_idx].name;
}

/* ===========================================================================
 * Initialization
 * =========================================================================== */

/**
 * clocksource_init - Initialize the clocksource framework
 *
 * Must be called before any clocksource registration.
 */
int clocksource_init(void)
{
    uint32_t i;

    g_cs.count = 0;
    g_cs.active_idx = 0;
    g_cs.last_read = 0;
    g_cs.base_ns = 0;
    g_cs.initialized = false;

    for (i = 0; i < CLOCKSOURCE_MAX; i++)
        g_cs.sources[i].enabled = false;

    pr_info("clocksource: framework initialized");
    return 0;
}
