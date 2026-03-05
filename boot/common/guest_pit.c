/* ===========================================================================
 * QuantaVirt Hypervisor - Guest 8254 PIT Emulation
 * File: boot/common/guest_pit.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Emulates the Intel 8254 Programmable Interval Timer.
 *   Port 0x40: Channel 0 data (IRQ 0 timer)
 *   Port 0x41: Channel 1 data (DRAM refresh, usually unused)
 *   Port 0x42: Channel 2 data (PC speaker)
 *   Port 0x43: Mode/Command register
 *
 * Only channel 0 is properly emulated since it's the one Linux uses
 * for calibrate_delay() and the initial timer interrupt.
 *
 * The PIT oscillator frequency is 1.193182 MHz.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>

/* PIT base frequency */
#define PIT_FREQ            1193182ULL

/* TSC helper */
static inline uint64_t pit_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* ===========================================================================
 * PIT Channel State
 * ===========================================================================
 */

typedef struct {
    uint16_t reload;        /* Reload value */
    uint16_t count;         /* Current counter */
    uint8_t  mode;          /* Operating mode (0-5) */
    uint8_t  rw_mode;       /* Read/write mode (0=latch, 1=lo, 2=hi, 3=lo/hi) */
    bool     latch_pending; /* Counter latch pending */
    uint16_t latched_count; /* Latched counter value */
    bool     write_lsb;     /* Next write is LSB (for lo/hi mode) */
    bool     read_lsb;      /* Next read is LSB (for lo/hi mode) */
    uint64_t last_tsc;      /* TSC at last tick check */
    bool     gate;          /* Gate input (always true for ch0) */
    bool     output;        /* Output state */
} pit_channel_t;

typedef struct {
    pit_channel_t ch[3];
    uint64_t tsc_per_pit_tick;  /* TSC ticks per PIT tick */
    uint64_t last_irq_tsc;     /* TSC at last IRQ0 */
    bool     initialized;
} guest_pit_state_t;

static guest_pit_state_t g_pit = {0};

/* Guest PIC interface */
extern void guest_pic_raise_irq(int irq);

/* ===========================================================================
 * Internal: TSC Frequency Estimation
 * ===========================================================================
 */

/* Use a conservative estimate; will be refined by Linux's calibration */
#define ASSUMED_TSC_FREQ    2000000000ULL  /* 2 GHz fallback */
static uint64_t g_tsc_freq = ASSUMED_TSC_FREQ;

static void pit_init_tsc(void)
{
    if (g_pit.tsc_per_pit_tick == 0) {
        /* Estimate: TSC_freq / PIT_freq = TSC ticks per PIT tick */
        g_pit.tsc_per_pit_tick = g_tsc_freq / PIT_FREQ;
        if (g_pit.tsc_per_pit_tick == 0)
            g_pit.tsc_per_pit_tick = 1;
    }
}

/* ===========================================================================
 * PIO Read/Write Handlers
 * ===========================================================================
 */

uint32_t guest_pit_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque;
    (void)size;

    if (offset == 3) {
        /* Command register is write-only */
        return 0xFF;
    }

    if (offset > 2)
        return 0;

    pit_channel_t *ch = &g_pit.ch[offset];

    /* If latch is pending, return latched value */
    uint16_t val;
    if (ch->latch_pending) {
        val = ch->latched_count;
    } else {
        /* Compute current count from TSC */
        pit_init_tsc();
        uint64_t now = pit_rdtsc();
        uint64_t elapsed_tsc = now - ch->last_tsc;
        uint64_t elapsed_ticks = elapsed_tsc / g_pit.tsc_per_pit_tick;

        if (ch->reload > 0) {
            val = ch->reload - (uint16_t)(elapsed_ticks % ch->reload);
        } else {
            val = (uint16_t)(0x10000 - (elapsed_ticks % 0x10000));
        }
    }

    switch (ch->rw_mode) {
    case 1: /* LSB only */
        ch->latch_pending = false;
        return val & 0xFF;
    case 2: /* MSB only */
        ch->latch_pending = false;
        return (val >> 8) & 0xFF;
    case 3: /* LSB then MSB */
        if (ch->read_lsb) {
            ch->read_lsb = false;
            return val & 0xFF;
        } else {
            ch->read_lsb = true;
            ch->latch_pending = false;
            return (val >> 8) & 0xFF;
        }
    default:
        return 0;
    }
}

void guest_pit_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque;
    (void)size;

    uint8_t v = (uint8_t)(val & 0xFF);

    if (offset == 3) {
        /* Mode/Command register */
        uint8_t channel = (v >> 6) & 0x03;
        uint8_t rw = (v >> 4) & 0x03;
        uint8_t mode = (v >> 1) & 0x07;

        if (channel == 3) {
            /* Read-back command — not commonly used in early boot */
            return;
        }

        if (rw == 0) {
            /* Counter latch command */
            pit_channel_t *ch = &g_pit.ch[channel];
            pit_init_tsc();
            uint64_t now = pit_rdtsc();
            uint64_t elapsed = (now - ch->last_tsc) / g_pit.tsc_per_pit_tick;
            if (ch->reload > 0)
                ch->latched_count = ch->reload - (uint16_t)(elapsed % ch->reload);
            else
                ch->latched_count = (uint16_t)(0x10000 - (elapsed % 0x10000));
            ch->latch_pending = true;
            ch->read_lsb = true;
            return;
        }

        pit_channel_t *ch = &g_pit.ch[channel];
        ch->rw_mode = rw;
        ch->mode = mode;
        ch->write_lsb = true;
        ch->read_lsb = true;
        ch->gate = true;
        ch->last_tsc = pit_rdtsc();
        return;
    }

    if (offset > 2)
        return;

    /* Data port write */
    pit_channel_t *ch = &g_pit.ch[offset];

    switch (ch->rw_mode) {
    case 1: /* LSB only */
        ch->reload = (ch->reload & 0xFF00) | v;
        ch->last_tsc = pit_rdtsc();
        break;
    case 2: /* MSB only */
        ch->reload = (ch->reload & 0x00FF) | ((uint16_t)v << 8);
        ch->last_tsc = pit_rdtsc();
        break;
    case 3: /* LSB then MSB */
        if (ch->write_lsb) {
            ch->reload = (ch->reload & 0xFF00) | v;
            ch->write_lsb = false;
        } else {
            ch->reload = (ch->reload & 0x00FF) | ((uint16_t)v << 8);
            ch->write_lsb = true;
            ch->last_tsc = pit_rdtsc();

            /* Channel 0 programmed: set up IRQ generation */
            if (offset == 0 && ch->reload > 0) {
                g_pit.last_irq_tsc = ch->last_tsc;
            }
        }
        break;
    }
}

/* ===========================================================================
 * Timer Tick Check (called from VM exit handler)
 * ===========================================================================
 */

/**
 * Check if the PIT channel 0 timer has fired since last check.
 * If so, raise IRQ 0 via the guest PIC.
 * Should be called on every VM exit.
 */
void guest_pit_check_timer(void)
{
    pit_channel_t *ch = &g_pit.ch[0];

    if (ch->reload == 0 || !ch->gate)
        return;

    pit_init_tsc();

    uint64_t now = pit_rdtsc();
    uint64_t ticks_per_irq = (uint64_t)ch->reload * g_pit.tsc_per_pit_tick;

    if (ticks_per_irq == 0)
        return;

    if (now - g_pit.last_irq_tsc >= ticks_per_irq) {
        /* Timer fired — raise IRQ 0 */
        guest_pic_raise_irq(0);
        g_pit.last_irq_tsc = now;
    }
}

void guest_pit_set_tsc_freq(uint64_t freq)
{
    g_tsc_freq = freq;
    g_pit.tsc_per_pit_tick = freq / PIT_FREQ;
    if (g_pit.tsc_per_pit_tick == 0)
        g_pit.tsc_per_pit_tick = 1;
}

uint16_t guest_pit_get_reload(void)
{
    return g_pit.ch[0].reload;
}

void guest_pit_reset(void)
{
    memset(&g_pit, 0, sizeof(g_pit));
}
