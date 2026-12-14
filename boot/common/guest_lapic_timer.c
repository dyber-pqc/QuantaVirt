/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest LAPIC timer model
 * Copyright (c) 2024 Dyber, Inc.
 *
 * See boot/include/boot/guest_lapic_timer.h. No kernel dependencies: the
 * host unit tests include this file.
 */

#include <boot/guest_lapic_timer.h>

uint32_t glt_divisor(uint32_t divide)
{
    /* Bits 3, 1:0: 000 /2, 001 /4, 010 /8, 011 /16, 100 /32, 101 /64,
     * 110 /128, 111 /1 */
    uint32_t d = ((divide & 0x8) >> 1) | (divide & 0x3);
    return d == 7 ? 1 : 2u << d;
}

static uint32_t glt_mode(const glt_t *t)
{
    return (t->lvt >> GLT_LVT_MODE_SHIFT) & 3;
}

/* TSC ticks for @count timer ticks at the current divisor (at least 1) */
static uint64_t glt_ticks(const glt_t *t, uint32_t count)
{
    uint64_t p = (uint64_t)count * glt_divisor(t->divide) * t->tsc_num / t->tsc_den;
    return p ? p : 1;
}

/* Start a count of @count ticks at @now (0: stop) */
static void glt_start(glt_t *t, uint32_t count, uint64_t now)
{
    t->armed = count != 0;
    t->start = now;
    t->period = t->armed ? glt_ticks(t, count) : 0;
}

void glt_init(glt_t *t, uint32_t tsc_num, uint32_t tsc_den)
{
    t->lvt = GLT_LVT_MASKED;
    t->initial = 0;
    t->divide = 0;
    t->start = 0;
    t->period = 0;
    t->tsc_num = tsc_num ? tsc_num : 1;
    t->tsc_den = tsc_den ? tsc_den : 1;
    t->armed = false;
    t->pending = false;
}

/* Account for the expiries up to @now. */
static void glt_advance(glt_t *t, uint64_t now)
{
    if (!t->armed || now - t->start < t->period)
        return;
    /* A masked expiry raises no interrupt; the count goes on. */
    if (!(t->lvt & GLT_LVT_MASKED))
        t->pending = true;
    if (glt_mode(t) == GLT_MODE_PERIODIC) {
        /* Reload; keep the phase. More than one expiry since the last
         * look is still one interrupt (one IRR bit). */
        t->start += t->period;
        /* After a count cut short by a divide change, full counts. */
        t->period = glt_ticks(t, t->initial);
        if (now - t->start >= t->period)
            t->start += (now - t->start) / t->period * t->period;
    } else {
        t->armed = false;
    }
}

void glt_write_lvt(glt_t *t, uint32_t value, uint64_t now)
{
    glt_advance(t, now);
    t->lvt = value & (0xFFu | GLT_LVT_MASKED | (3u << GLT_LVT_MODE_SHIFT));
}

void glt_write_initial(glt_t *t, uint32_t value, uint64_t now)
{
    /* A new count starts now; 0 stops the timer. An interrupt already
     * pending stays pending. */
    glt_advance(t, now);
    t->initial = value;
    glt_start(t, value, now);
}

void glt_write_divide(glt_t *t, uint32_t value, uint64_t now)
{
    uint32_t left = glt_current(t, now);
    t->divide = value & 0xB;
    if (t->armed)
        glt_start(t, left, now);        /* the rest runs at the new rate */
}

uint32_t glt_current(glt_t *t, uint64_t now)
{
    glt_advance(t, now);
    if (!t->armed)
        return 0;
    uint64_t per_tick = (uint64_t)glt_divisor(t->divide) * t->tsc_num;
    uint64_t left = (t->period - (now - t->start)) * t->tsc_den;
    uint64_t count = (left + per_tick - 1) / per_tick;
    return count > t->initial ? t->initial : (uint32_t)count;
}

int glt_poll(glt_t *t, uint64_t now)
{
    glt_advance(t, now);
    /* Pending only if the LVT was unmasked at the expiry; once in the IRR
     * it is delivered even if the guest masks the LVT afterwards. */
    if (!t->pending)
        return -1;
    return (int)(t->lvt & 0xFF);
}

void glt_ack(glt_t *t)
{
    t->pending = false;
}

uint64_t glt_deadline(const glt_t *t)
{
    if (!t->armed)
        return GLT_NO_DEADLINE;
    return t->start + t->period;
}

int glt_icr_write(glt_ipi_t *p, uint32_t icr_lo, uint32_t icr_hi,
                  uint32_t apic_id, uint32_t ldr)
{
    uint32_t vector = icr_lo & 0xFF;
    uint32_t mode = (icr_lo >> 8) & 7;          /* delivery mode */
    uint32_t shorthand = (icr_lo >> 18) & 3;
    uint32_t dest = icr_hi >> 24;
    bool mine;

    if (mode != 0 && mode != 1)                 /* fixed, lowest priority */
        return -1;
    if (vector < 16)                            /* illegal vector */
        return -1;
    switch (shorthand) {
    case 1:                                     /* self */
    case 2:                                     /* all including self */
        mine = true;
        break;
    case 3:                                     /* all excluding self */
        mine = false;
        break;
    default:
        if (icr_lo & (1u << 11))                /* logical (flat model) */
            mine = (dest & (ldr >> 24)) != 0;
        else
            mine = dest == 0xFF || dest == (apic_id & 0xFF);
        break;
    }
    if (!mine)
        return -1;
    p->irr[vector / 32] |= 1u << (vector % 32);
    return (int)vector;
}

int glt_ipi_highest(const glt_ipi_t *p)
{
    for (int i = 7; i >= 0; i--)
        if (p->irr[i])
            return i * 32 + 31 - __builtin_clz(p->irr[i]);
    return -1;
}

void glt_ipi_ack(glt_ipi_t *p, int vector)
{
    if (vector >= 0 && vector < 256)
        p->irr[vector / 32] &= ~(1u << (vector % 32));
}

void glt_isr_set(glt_isr_t *s, int vector)
{
    if (vector >= 0 && vector < 256)
        s->isr[vector / 32] |= 1u << (vector % 32);
}

int glt_isr_eoi(glt_isr_t *s)
{
    for (int i = 7; i >= 0; i--) {
        if (s->isr[i]) {
            int bit = 31 - __builtin_clz(s->isr[i]);
            s->isr[i] &= ~(1u << bit);
            return i * 32 + bit;
        }
    }
    return -1;
}

uint32_t glt_isr_reg(const glt_isr_t *s, unsigned i)
{
    return i < 8 ? s->isr[i] : 0;
}
