/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - PIT (Programmable Interval Timer) Driver
 *
 * i8254 PIT emulation and hardware management. The PIT is the legacy
 * timer used for early calibration and as a fallback timer source.
 * Channel 0 is used for periodic interrupts, Channel 2 for calibration.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * PIT Constants
 * =========================================================================== */

#define PIT_FREQUENCY       1193182ULL  /* Base oscillator frequency (Hz) */
#define PIT_CH0_DATA        0x40        /* Channel 0 data port */
#define PIT_CH1_DATA        0x41        /* Channel 1 data port */
#define PIT_CH2_DATA        0x42        /* Channel 2 data port */
#define PIT_CMD             0x43        /* Mode/Command register */
#define PIT_CH2_GATE        0x61        /* Channel 2 gate control */

/* Command register fields */
#define PIT_CMD_CH(n)       ((n) << 6)
#define PIT_CMD_LATCH       (0x00 << 4)
#define PIT_CMD_LOBYTE      (0x01 << 4)
#define PIT_CMD_HIBYTE      (0x02 << 4)
#define PIT_CMD_LOHI        (0x03 << 4)
#define PIT_CMD_MODE0       (0x00 << 1)  /* Interrupt on terminal count */
#define PIT_CMD_MODE2       (0x02 << 1)  /* Rate generator */
#define PIT_CMD_MODE3       (0x03 << 1)  /* Square wave generator */
#define PIT_CMD_BCD         0x01

/* ===========================================================================
 * PIT State
 * =========================================================================== */

typedef struct pit_channel {
    uint16_t reload_value;      /* Reload/counter value */
    uint16_t count;             /* Current count */
    uint8_t mode;               /* Operating mode */
    bool gate;                  /* Gate input state */
    bool output;                /* Output state */
    bool enabled;
} pit_channel_t;

typedef struct pit_state {
    pit_channel_t channels[3];
    uint64_t tick_ns;           /* Nanoseconds per tick at current rate */
    bool initialized;
} pit_state_t;

static pit_state_t g_pit;

/* ===========================================================================
 * I/O Port Access
 * =========================================================================== */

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

/* ===========================================================================
 * PIT Operations
 * =========================================================================== */

/**
 * pit_init - Initialize the PIT
 *
 * Configures Channel 0 for the default periodic tick rate.
 * Returns 0 on success.
 */
int pit_init(void)
{
    int i;

    for (i = 0; i < 3; i++) {
        g_pit.channels[i].reload_value = 0;
        g_pit.channels[i].count = 0;
        g_pit.channels[i].mode = 0;
        g_pit.channels[i].gate = (i != 2); /* CH2 gate off by default */
        g_pit.channels[i].output = false;
        g_pit.channels[i].enabled = false;
    }

    g_pit.initialized = true;

    pr_info("pit: initialized (base freq=%llu Hz)", PIT_FREQUENCY);
    return 0;
}

/**
 * pit_set_frequency - Set PIT Channel 0 periodic frequency
 * @freq_hz: Desired frequency in Hz
 *
 * Programs Channel 0 in rate generator mode (mode 2) for periodic
 * interrupts at the requested frequency.
 *
 * Returns the actual frequency set (may differ due to divisor rounding).
 */
uint32_t pit_set_frequency(uint32_t freq_hz)
{
    uint16_t divisor;
    uint32_t actual_freq;

    if (freq_hz == 0)
        freq_hz = 1;

    /* Calculate divisor: PIT_FREQUENCY / desired_freq */
    divisor = (uint16_t)(PIT_FREQUENCY / freq_hz);
    if (divisor == 0)
        divisor = 1;

    actual_freq = (uint32_t)(PIT_FREQUENCY / divisor);

    /* Program Channel 0: lobyte/hibyte access, mode 2 (rate generator) */
    outb(PIT_CMD, PIT_CMD_CH(0) | PIT_CMD_LOHI | PIT_CMD_MODE2);
    outb(PIT_CH0_DATA, (uint8_t)(divisor & 0xFF));
    outb(PIT_CH0_DATA, (uint8_t)(divisor >> 8));

    g_pit.channels[0].reload_value = divisor;
    g_pit.channels[0].mode = 2;
    g_pit.channels[0].enabled = true;
    g_pit.tick_ns = 1000000000ULL / actual_freq;

    pr_info("pit: channel 0 set to %u Hz (divisor=%u)", actual_freq, divisor);
    return actual_freq;
}

/**
 * pit_set_oneshot - Set PIT Channel 0 for one-shot operation
 * @count: Count value (timer fires when count reaches 0)
 */
void pit_set_oneshot(uint16_t count)
{
    /* Mode 0: interrupt on terminal count */
    outb(PIT_CMD, PIT_CMD_CH(0) | PIT_CMD_LOHI | PIT_CMD_MODE0);
    outb(PIT_CH0_DATA, (uint8_t)(count & 0xFF));
    outb(PIT_CH0_DATA, (uint8_t)(count >> 8));

    g_pit.channels[0].reload_value = count;
    g_pit.channels[0].mode = 0;
    g_pit.channels[0].enabled = true;
}

/**
 * pit_disable - Disable PIT Channel 0
 */
void pit_disable(void)
{
    /* Set to mode 0 with count 0 (will not fire) */
    outb(PIT_CMD, PIT_CMD_CH(0) | PIT_CMD_LOHI | PIT_CMD_MODE0);
    outb(PIT_CH0_DATA, 0);
    outb(PIT_CH0_DATA, 0);

    g_pit.channels[0].enabled = false;
}

/**
 * pit_read_count - Read the current count from Channel 0
 *
 * Latches the counter and reads the current value.
 */
uint16_t pit_read_count(void)
{
    uint8_t lo, hi;

    /* Latch counter 0 */
    outb(PIT_CMD, PIT_CMD_CH(0) | PIT_CMD_LATCH);
    lo = inb(PIT_CH0_DATA);
    hi = inb(PIT_CH0_DATA);

    return ((uint16_t)hi << 8) | lo;
}

/**
 * pit_delay_us - Busy-wait for a given number of microseconds
 * @us: Microseconds to wait
 *
 * Uses PIT Channel 2 for the delay. Useful during early boot
 * when no other timer is available.
 */
void pit_delay_us(uint32_t us)
{
    uint16_t count;
    uint8_t gate;

    if (us == 0)
        return;

    /* Calculate PIT ticks for the delay */
    count = (uint16_t)((PIT_FREQUENCY * us) / 1000000ULL);
    if (count == 0)
        count = 1;

    /* Disable Channel 2 gate */
    gate = inb(PIT_CH2_GATE);
    outb(PIT_CH2_GATE, gate & ~0x01);

    /* Program Channel 2 in mode 0 (one-shot) */
    outb(PIT_CMD, PIT_CMD_CH(2) | PIT_CMD_LOHI | PIT_CMD_MODE0);
    outb(PIT_CH2_DATA, (uint8_t)(count & 0xFF));
    outb(PIT_CH2_DATA, (uint8_t)(count >> 8));

    /* Enable gate to start countdown */
    gate = inb(PIT_CH2_GATE);
    outb(PIT_CH2_GATE, gate | 0x01);

    /* Wait for output to go high (bit 5 of port 0x61) */
    while (!(inb(PIT_CH2_GATE) & 0x20))
        ;
}

/**
 * pit_delay_ms - Busy-wait for a given number of milliseconds
 * @ms: Milliseconds to wait
 */
void pit_delay_ms(uint32_t ms)
{
    while (ms > 0) {
        pit_delay_us(1000);
        ms--;
    }
}

/**
 * pit_get_tick_ns - Get nanoseconds per PIT tick at current rate
 */
uint64_t pit_get_tick_ns(void)
{
    return g_pit.tick_ns;
}

/**
 * pit_get_frequency - Get PIT base oscillator frequency
 */
uint64_t pit_get_frequency(void)
{
    return PIT_FREQUENCY;
}
