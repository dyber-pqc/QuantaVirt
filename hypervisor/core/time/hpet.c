/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - HPET (High Precision Event Timer) Driver
 *
 * Manages the HPET hardware timer for precise timekeeping. HPET provides
 * a main counter and up to 32 comparator timers. Used as a clocksource
 * fallback when TSC is unreliable, and for deadline-based timer events.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * HPET Register Offsets
 * =========================================================================== */

#define HPET_CAP_ID         0x000   /* General Capabilities and ID */
#define HPET_CONFIG         0x010   /* General Configuration */
#define HPET_INT_STATUS     0x020   /* General Interrupt Status */
#define HPET_COUNTER        0x0F0   /* Main Counter Value */

/* Timer N registers: base = 0x100 + 0x20 * N */
#define HPET_TIMER_CONFIG(n)  (0x100 + 0x20 * (n))
#define HPET_TIMER_COMPARE(n) (0x108 + 0x20 * (n))

/* Capability register fields */
#define HPET_CAP_NUM_TIMERS_MASK    0x1F00
#define HPET_CAP_NUM_TIMERS_SHIFT   8
#define HPET_CAP_COUNTER_SIZE       (1ULL << 13)  /* 64-bit counter */
#define HPET_CAP_LEG_ROUTE         (1ULL << 15)  /* Legacy routing */

/* Configuration register fields */
#define HPET_CFG_ENABLE             (1ULL << 0)
#define HPET_CFG_LEGACY             (1ULL << 1)

/* Timer config fields */
#define HPET_TIMER_INT_ENABLE       (1ULL << 2)
#define HPET_TIMER_PERIODIC         (1ULL << 3)
#define HPET_TIMER_PERIODIC_CAP     (1ULL << 4)
#define HPET_TIMER_SIZE_CAP         (1ULL << 5)  /* 64-bit capable */
#define HPET_TIMER_SET_ACCUM        (1ULL << 6)
#define HPET_TIMER_FSB_ENABLE       (1ULL << 14)
#define HPET_TIMER_FSB_CAP          (1ULL << 15)

#define HPET_MAX_TIMERS     32

/* ===========================================================================
 * HPET State
 * =========================================================================== */

typedef struct hpet_timer {
    bool available;
    bool periodic_capable;
    bool size_64bit;
    bool fsb_capable;
    uint32_t irq_routing;
} hpet_timer_t;

typedef struct hpet_state {
    volatile uint8_t *base;     /* MMIO base address */
    uint64_t phys_base;         /* Physical address */
    uint32_t period_fs;         /* Counter period in femtoseconds */
    uint64_t frequency;         /* Counter frequency in Hz */
    uint32_t num_timers;        /* Number of timer comparators */
    bool counter_64bit;         /* 64-bit main counter */
    bool legacy_capable;        /* Legacy routing support */
    bool enabled;
    hpet_timer_t timers[HPET_MAX_TIMERS];
} hpet_state_t;

static hpet_state_t g_hpet;

/* ===========================================================================
 * MMIO Access
 * =========================================================================== */

static inline uint64_t hpet_read64(uint32_t offset)
{
    return *(volatile uint64_t *)(g_hpet.base + offset);
}

static inline void hpet_write64(uint32_t offset, uint64_t value)
{
    *(volatile uint64_t *)(g_hpet.base + offset) = value;
}

static inline uint32_t hpet_read32(uint32_t offset)
{
    return *(volatile uint32_t *)(g_hpet.base + offset);
}

static inline void hpet_write32(uint32_t offset, uint32_t value)
{
    *(volatile uint32_t *)(g_hpet.base + offset) = value;
}

/* ===========================================================================
 * HPET Initialization
 * =========================================================================== */

/**
 * hpet_init - Initialize the HPET hardware
 * @base_phys: Physical address of HPET MMIO registers
 * @base_virt: Virtual address mapping of HPET registers
 *
 * Reads capabilities, stops the counter, and configures timers.
 * Returns 0 on success, negative on error.
 */
int hpet_init(uint64_t base_phys, void *base_virt)
{
    uint64_t cap;
    uint32_t i;

    if (!base_virt)
        return -22; /* -EINVAL */

    g_hpet.phys_base = base_phys;
    g_hpet.base = (volatile uint8_t *)base_virt;

    /* Read capabilities */
    cap = hpet_read64(HPET_CAP_ID);

    g_hpet.period_fs = (uint32_t)(cap >> 32);
    if (g_hpet.period_fs == 0 || g_hpet.period_fs > 100000000) {
        pr_err("hpet: invalid period: %u fs", g_hpet.period_fs);
        return -19; /* -ENODEV */
    }

    /* Calculate frequency: 10^15 fs/s / period_fs */
    g_hpet.frequency = 1000000000000000ULL / g_hpet.period_fs;

    g_hpet.num_timers = ((cap & HPET_CAP_NUM_TIMERS_MASK)
                          >> HPET_CAP_NUM_TIMERS_SHIFT) + 1;
    if (g_hpet.num_timers > HPET_MAX_TIMERS)
        g_hpet.num_timers = HPET_MAX_TIMERS;

    g_hpet.counter_64bit = (cap & HPET_CAP_COUNTER_SIZE) != 0;
    g_hpet.legacy_capable = (cap & HPET_CAP_LEG_ROUTE) != 0;

    /* Stop the counter */
    hpet_write64(HPET_CONFIG, 0);

    /* Reset main counter */
    hpet_write64(HPET_COUNTER, 0);

    /* Enumerate timers */
    for (i = 0; i < g_hpet.num_timers; i++) {
        uint64_t tcfg = hpet_read64(HPET_TIMER_CONFIG(i));

        g_hpet.timers[i].available = true;
        g_hpet.timers[i].periodic_capable = (tcfg & HPET_TIMER_PERIODIC_CAP) != 0;
        g_hpet.timers[i].size_64bit = (tcfg & HPET_TIMER_SIZE_CAP) != 0;
        g_hpet.timers[i].fsb_capable = (tcfg & HPET_TIMER_FSB_CAP) != 0;
        g_hpet.timers[i].irq_routing = (uint32_t)(tcfg >> 32);

        /* Disable timer interrupts initially */
        hpet_write64(HPET_TIMER_CONFIG(i),
                     tcfg & ~(HPET_TIMER_INT_ENABLE | HPET_TIMER_PERIODIC));
    }

    pr_info("hpet: %u timers, freq=%llu Hz, %s counter",
            g_hpet.num_timers, g_hpet.frequency,
            g_hpet.counter_64bit ? "64-bit" : "32-bit");

    return 0;
}

/**
 * hpet_enable - Start the HPET main counter
 */
void hpet_enable(void)
{
    uint64_t cfg = hpet_read64(HPET_CONFIG);
    hpet_write64(HPET_CONFIG, cfg | HPET_CFG_ENABLE);
    g_hpet.enabled = true;
}

/**
 * hpet_disable - Stop the HPET main counter
 */
void hpet_disable(void)
{
    uint64_t cfg = hpet_read64(HPET_CONFIG);
    hpet_write64(HPET_CONFIG, cfg & ~HPET_CFG_ENABLE);
    g_hpet.enabled = false;
}

/* ===========================================================================
 * Counter Operations
 * =========================================================================== */

/**
 * hpet_read_counter - Read the main counter value
 */
uint64_t hpet_read_counter(void)
{
    if (g_hpet.counter_64bit)
        return hpet_read64(HPET_COUNTER);

    /* 32-bit counter: read low word only */
    return (uint64_t)hpet_read32(HPET_COUNTER);
}

/**
 * hpet_counter_to_ns - Convert HPET counter ticks to nanoseconds
 * @ticks: HPET counter ticks
 */
uint64_t hpet_counter_to_ns(uint64_t ticks)
{
    /* ns = ticks * period_fs / 10^6 */
    return (ticks * g_hpet.period_fs) / 1000000ULL;
}

/**
 * hpet_get_frequency - Get HPET counter frequency
 */
uint64_t hpet_get_frequency(void)
{
    return g_hpet.frequency;
}

/* ===========================================================================
 * Timer Comparator Operations
 * =========================================================================== */

/**
 * hpet_timer_set_oneshot - Configure a timer for one-shot operation
 * @timer_idx: Timer index (0 to num_timers-1)
 * @compare_value: Counter value at which to fire
 */
int hpet_timer_set_oneshot(uint32_t timer_idx, uint64_t compare_value)
{
    uint64_t cfg;

    if (timer_idx >= g_hpet.num_timers)
        return -22; /* -EINVAL */

    cfg = hpet_read64(HPET_TIMER_CONFIG(timer_idx));
    cfg &= ~HPET_TIMER_PERIODIC;
    cfg |= HPET_TIMER_INT_ENABLE;
    hpet_write64(HPET_TIMER_CONFIG(timer_idx), cfg);
    hpet_write64(HPET_TIMER_COMPARE(timer_idx), compare_value);

    return 0;
}

/**
 * hpet_timer_set_periodic - Configure a timer for periodic operation
 * @timer_idx: Timer index
 * @period_ticks: Period in HPET counter ticks
 */
int hpet_timer_set_periodic(uint32_t timer_idx, uint64_t period_ticks)
{
    uint64_t cfg;

    if (timer_idx >= g_hpet.num_timers)
        return -22; /* -EINVAL */

    if (!g_hpet.timers[timer_idx].periodic_capable)
        return -95; /* -EOPNOTSUPP */

    cfg = hpet_read64(HPET_TIMER_CONFIG(timer_idx));
    cfg |= HPET_TIMER_PERIODIC | HPET_TIMER_INT_ENABLE | HPET_TIMER_SET_ACCUM;
    hpet_write64(HPET_TIMER_CONFIG(timer_idx), cfg);
    hpet_write64(HPET_TIMER_COMPARE(timer_idx),
                 hpet_read_counter() + period_ticks);
    hpet_write64(HPET_TIMER_COMPARE(timer_idx), period_ticks);

    return 0;
}

/**
 * hpet_timer_disable - Disable a timer comparator
 * @timer_idx: Timer index
 */
int hpet_timer_disable(uint32_t timer_idx)
{
    uint64_t cfg;

    if (timer_idx >= g_hpet.num_timers)
        return -22;

    cfg = hpet_read64(HPET_TIMER_CONFIG(timer_idx));
    cfg &= ~(HPET_TIMER_INT_ENABLE | HPET_TIMER_PERIODIC);
    hpet_write64(HPET_TIMER_CONFIG(timer_idx), cfg);

    return 0;
}

/**
 * hpet_get_num_timers - Get number of available timer comparators
 */
uint32_t hpet_get_num_timers(void)
{
    return g_hpet.num_timers;
}
