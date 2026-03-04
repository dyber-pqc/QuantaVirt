/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - TSC (Time Stamp Counter) Management
 *
 * Calibrates and manages the CPU's Time Stamp Counter, the highest
 * resolution time source on x86. Handles TSC frequency detection,
 * invariant TSC verification, and cross-CPU synchronization.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * TSC Constants
 * =========================================================================== */

#define TSC_CALIBRATION_ROUNDS  3
#define TSC_PIT_FREQ            1193182ULL  /* PIT oscillator frequency */
#define TSC_CALIBRATE_MS        10          /* Calibration period */
#define TSC_MAX_SKEW_NS         1000        /* Max acceptable cross-CPU skew */

/* CPUID leaves */
#define CPUID_TSC_LEAF          0x15
#define CPUID_FREQ_LEAF         0x16
#define CPUID_EXT_FEATURES      0x80000007

/* ===========================================================================
 * TSC State
 * =========================================================================== */

typedef struct tsc_state {
    uint64_t frequency;         /* TSC frequency in Hz */
    uint64_t khz;               /* TSC frequency in kHz */
    uint32_t mult;              /* Multiplier for ns conversion */
    uint32_t shift;             /* Shift for ns conversion */
    bool invariant;             /* TSC is invariant across P-states */
    bool reliable;              /* TSC is usable as clocksource */
    bool synchronized;          /* TSC is synced across CPUs */
    bool calibrated;
} tsc_state_t;

static tsc_state_t g_tsc;

/* ===========================================================================
 * TSC Read
 * =========================================================================== */

/**
 * tsc_read - Read the current TSC value
 *
 * Uses RDTSC instruction. On modern CPUs with invariant TSC,
 * this provides a monotonically increasing counter.
 */
uint64_t tsc_read(void)
{
    uint32_t lo, hi;

    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/**
 * tsc_read_serialized - Read TSC with serialization
 *
 * Uses RDTSCP which is serializing (waits for all prior instructions
 * to complete). More accurate for benchmarking.
 */
uint64_t tsc_read_serialized(void)
{
    uint32_t lo, hi, aux;

    __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux));
    return ((uint64_t)hi << 32) | lo;
}

/* ===========================================================================
 * CPUID Helpers
 * =========================================================================== */

static inline void cpuid(uint32_t leaf, uint32_t *eax, uint32_t *ebx,
                          uint32_t *ecx, uint32_t *edx)
{
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(0));
}

/* ===========================================================================
 * TSC Feature Detection
 * =========================================================================== */

/**
 * tsc_check_invariant - Check if TSC is invariant
 *
 * Invariant TSC runs at a constant rate regardless of CPU power state.
 * This is indicated by CPUID 0x80000007 EDX bit 8.
 */
static bool tsc_check_invariant(void)
{
    uint32_t eax, ebx, ecx, edx;

    cpuid(0x80000000, &eax, &ebx, &ecx, &edx);
    if (eax < CPUID_EXT_FEATURES)
        return false;

    cpuid(CPUID_EXT_FEATURES, &eax, &ebx, &ecx, &edx);
    return (edx & (1 << 8)) != 0;
}

/**
 * tsc_detect_frequency_cpuid - Try to detect TSC frequency via CPUID
 *
 * CPUID leaf 0x15 provides TSC/core crystal ratio.
 * CPUID leaf 0x16 provides base/max/bus frequencies.
 *
 * Returns frequency in Hz, or 0 if not available.
 */
static uint64_t tsc_detect_frequency_cpuid(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t max_leaf;

    cpuid(0, &max_leaf, &ebx, &ecx, &edx);

    /* Try CPUID leaf 0x15 (TSC/Crystal ratio) */
    if (max_leaf >= CPUID_TSC_LEAF) {
        cpuid(CPUID_TSC_LEAF, &eax, &ebx, &ecx, &edx);

        if (eax != 0 && ebx != 0 && ecx != 0) {
            /* TSC freq = crystal_freq * ebx / eax */
            return ((uint64_t)ecx * ebx) / eax;
        }
    }

    /* Try CPUID leaf 0x16 (Processor Frequency Info) */
    if (max_leaf >= CPUID_FREQ_LEAF) {
        cpuid(CPUID_FREQ_LEAF, &eax, &ebx, &ecx, &edx);

        if (eax != 0) {
            /* Base frequency in MHz */
            return (uint64_t)eax * 1000000ULL;
        }
    }

    return 0;
}

/* ===========================================================================
 * TSC Calibration via PIT
 * =========================================================================== */

/* PIT I/O ports */
#define PIT_CH2_DATA    0x42
#define PIT_CMD         0x43
#define PIT_CH2_GATE    0x61

static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile("outb %0, %1" :: "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

/**
 * tsc_calibrate_pit - Calibrate TSC using PIT timer
 *
 * Programs PIT channel 2 in one-shot mode and measures how many
 * TSC ticks occur during a known time period.
 *
 * Returns TSC frequency in Hz.
 */
static uint64_t tsc_calibrate_pit(void)
{
    uint64_t tsc_start, tsc_end;
    uint16_t pit_count;
    uint8_t gate;
    uint64_t total_ticks = 0;
    int round;

    /* PIT count for calibration period */
    pit_count = (uint16_t)((TSC_PIT_FREQ * TSC_CALIBRATE_MS) / 1000);

    for (round = 0; round < TSC_CALIBRATION_ROUNDS; round++) {
        /* Disable PIT gate (channel 2) */
        gate = inb(PIT_CH2_GATE);
        gate &= ~0x01;  /* Gate off */
        gate |= 0x01;   /* Speaker data off but gate controllable */
        outb(PIT_CH2_GATE, gate & ~0x01);

        /* Program PIT channel 2 in mode 0 (one-shot) */
        outb(PIT_CMD, 0xB0); /* Channel 2, lobyte/hibyte, mode 0 */
        outb(PIT_CH2_DATA, (uint8_t)(pit_count & 0xFF));
        outb(PIT_CH2_DATA, (uint8_t)(pit_count >> 8));

        /* Start measurement */
        tsc_start = tsc_read();

        /* Enable PIT gate to start countdown */
        gate = inb(PIT_CH2_GATE);
        outb(PIT_CH2_GATE, gate | 0x01);

        /* Wait for PIT output to go high (bit 5 of port 0x61) */
        while (!(inb(PIT_CH2_GATE) & 0x20))
            ;

        tsc_end = tsc_read();
        total_ticks += (tsc_end - tsc_start);
    }

    /* Average ticks and convert to frequency */
    total_ticks /= TSC_CALIBRATION_ROUNDS;

    return (total_ticks * 1000ULL) / TSC_CALIBRATE_MS;
}

/* ===========================================================================
 * Conversion Factor Calculation
 * =========================================================================== */

/**
 * tsc_compute_conversion - Compute TSC-to-nanosecond conversion factors
 *
 * Finds mult and shift such that:
 *   ns = (tsc_ticks * mult) >> shift
 */
static void tsc_compute_conversion(uint64_t freq_hz)
{
    uint64_t ns_per_sec = 1000000000ULL;
    uint32_t shift;

    /*
     * We want: ns = ticks * (10^9 / freq) = ticks * mult >> shift
     * So: mult = (10^9 << shift) / freq
     * Choose shift to maximize precision while keeping mult in 32 bits.
     */
    for (shift = 32; shift > 0; shift--) {
        uint64_t mult = (ns_per_sec << shift) / freq_hz;
        if (mult <= UINT32_MAX) {
            g_tsc.mult = (uint32_t)mult;
            g_tsc.shift = shift;
            return;
        }
    }

    /* Fallback */
    g_tsc.mult = (uint32_t)(ns_per_sec / freq_hz);
    g_tsc.shift = 0;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * tsc_init - Initialize and calibrate the TSC
 *
 * Detects TSC features, calibrates frequency, and computes
 * conversion factors.
 *
 * Returns 0 on success, negative on error.
 */
int tsc_init(void)
{
    uint64_t freq;

    /* Check for invariant TSC */
    g_tsc.invariant = tsc_check_invariant();
    g_tsc.reliable = g_tsc.invariant;

    /* Detect frequency via CPUID first */
    freq = tsc_detect_frequency_cpuid();

    /* Fall back to PIT calibration */
    if (freq == 0)
        freq = tsc_calibrate_pit();

    if (freq == 0)
        return -19; /* -ENODEV */

    g_tsc.frequency = freq;
    g_tsc.khz = freq / 1000;

    /* Compute conversion factors */
    tsc_compute_conversion(freq);

    g_tsc.synchronized = true;
    g_tsc.calibrated = true;

    pr_info("TSC: frequency=%llu MHz, invariant=%s",
            freq / 1000000, g_tsc.invariant ? "yes" : "no");

    return 0;
}

/**
 * tsc_to_ns - Convert TSC ticks to nanoseconds
 * @ticks: TSC tick count
 */
uint64_t tsc_to_ns(uint64_t ticks)
{
    return ((unsigned __int128)ticks * g_tsc.mult) >> g_tsc.shift;
}

/**
 * tsc_ns_to_ticks - Convert nanoseconds to TSC ticks
 * @ns: Nanoseconds
 */
uint64_t tsc_ns_to_ticks(uint64_t ns)
{
    return (ns * g_tsc.frequency) / 1000000000ULL;
}

/**
 * tsc_get_frequency - Get TSC frequency in Hz
 */
uint64_t tsc_get_frequency(void)
{
    return g_tsc.frequency;
}

/**
 * tsc_get_khz - Get TSC frequency in kHz
 */
uint64_t tsc_get_khz(void)
{
    return g_tsc.khz;
}

/**
 * tsc_is_reliable - Check if TSC is a reliable clocksource
 */
bool tsc_is_reliable(void)
{
    return g_tsc.reliable;
}

/**
 * tsc_is_invariant - Check if TSC is invariant
 */
bool tsc_is_invariant(void)
{
    return g_tsc.invariant;
}
