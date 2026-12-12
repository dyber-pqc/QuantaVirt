/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest LAPIC timer model
 * Copyright (c) 2024 Dyber, Inc.
 *
 * The local APIC timer of the Linux guest (boot/common/device_init.c), as a
 * pure model the host unit tests compile (tests/unit/test_guest_lapic_timer.c).
 * Time is the TSC the guest reads; the timer's input clock is the core
 * crystal clock the guest is told about in CPUID leaf 15H, as on Intel
 * processors (Linux sets its APIC timer period from that leaf and does not
 * calibrate it): one timer tick is EBX/EAX TSC ticks.
 *
 * An expiry sets the timer's interrupt pending (its IRR bit) until the run
 * loop delivers it (glt_ack()); it is never lost because the guest had
 * interrupts disabled when the expiry was noticed. One-shot and periodic
 * modes; TSC-deadline mode is not offered to the guest (CPUID).
 */

#ifndef QUANTAVIRT_BOOT_GUEST_LAPIC_TIMER_H
#define QUANTAVIRT_BOOT_GUEST_LAPIC_TIMER_H

#include <stdbool.h>
#include <stdint.h>

#define GLT_LVT_MASKED      (1u << 16)
#define GLT_LVT_MODE_SHIFT  17
#define GLT_MODE_ONESHOT    0u
#define GLT_MODE_PERIODIC   1u
#define GLT_NO_DEADLINE     UINT64_MAX

typedef struct {
    uint32_t lvt;               /* 320H: vector, mask, mode */
    uint32_t initial;           /* 380H */
    uint32_t divide;            /* 3E0H */
    uint64_t start;             /* TSC at which the current count started */
    uint64_t period;            /* TSC ticks of one full count */
    uint32_t tsc_num, tsc_den;  /* TSC ticks per timer tick: num/den */
    bool     armed;             /* counting (current count > 0) */
    bool     pending;           /* expired, not yet delivered (IRR) */
} glt_t;

/* Initial state (all registers 0, LVT masked) with the TSC/crystal ratio
 * of the guest's CPUID leaf 15H (EBX numerator, EAX denominator). */
void glt_init(glt_t *t, uint32_t tsc_num, uint32_t tsc_den);

void glt_write_lvt(glt_t *t, uint32_t value, uint64_t now);
void glt_write_initial(glt_t *t, uint32_t value, uint64_t now);
void glt_write_divide(glt_t *t, uint32_t value, uint64_t now);

/* 390H: the current count */
uint32_t glt_current(glt_t *t, uint64_t now);

/* Notice expiries up to @now; the vector of a pending, unmasked timer
 * interrupt, or -1. The interrupt stays pending until glt_ack(). */
int glt_poll(glt_t *t, uint64_t now);

/* The pending interrupt was delivered to the guest. */
void glt_ack(glt_t *t);

/* TSC of the next expiry, GLT_NO_DEADLINE if none. */
uint64_t glt_deadline(const glt_t *t);

/* Divide-configuration register to divisor (1, 2, ... 128). */
uint32_t glt_divisor(uint32_t divide);

#endif /* QUANTAVIRT_BOOT_GUEST_LAPIC_TIMER_H */
