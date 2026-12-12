/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest LAPIC timer model unit tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real model (boot/common/guest_lapic_timer.c) on the host.
 * The Linux guest's boot stalled under KVM because a one-shot timer
 * interrupt noticed while the guest had interrupts disabled was dropped
 * (the guest then waited in its idle loop for a tick that never came), and
 * the timer ran at 20 TSC ticks per count while Linux, taking its APIC
 * timer rate from CPUID leaf 15H, programmed it for 80. Later it stopped
 * in synchronize_srcu() because the self-IPIs it sends through the ICR
 * (irq_work) were dropped.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "../../boot/common/guest_lapic_timer.c"

static int g_checks;
#define CHECK(c) do { assert(c); g_checks++; } while (0)

#define VEC 0xEC
#define ONESHOT  (VEC)
#define PERIODIC (VEC | (GLT_MODE_PERIODIC << GLT_LVT_MODE_SHIFT))

int main(void)
{
    glt_t t;

    /* Divisors */
    CHECK(glt_divisor(0x0) == 2);
    CHECK(glt_divisor(0x1) == 4);
    CHECK(glt_divisor(0x2) == 8);
    CHECK(glt_divisor(0x3) == 16);
    CHECK(glt_divisor(0x8) == 32);
    CHECK(glt_divisor(0x9) == 64);
    CHECK(glt_divisor(0xA) == 128);
    CHECK(glt_divisor(0xB) == 1);

    /* Reset: masked, stopped */
    glt_init(&t, 80, 1);
    CHECK(glt_poll(&t, 1000000) == -1);
    CHECK(glt_deadline(&t) == GLT_NO_DEADLINE);
    CHECK(glt_current(&t, 0) == 0);

    /* The rate follows CPUID 15H: 25 MHz crystal, 2 GHz TSC (80:1).
     * Linux with HZ=1000 programs 25000 crystal ticks per jiffy as 1562
     * at divide-by-16: 1562 * 16 * 80 TSC ticks (~1 ms at 2 GHz). */
    glt_write_divide(&t, 0x3, 0);
    glt_write_lvt(&t, ONESHOT, 0);
    glt_write_initial(&t, 1562, 1000);
    CHECK(glt_deadline(&t) == 1000 + 1562ull * 16 * 80);
    CHECK(glt_current(&t, 1000) == 1562);
    CHECK(glt_current(&t, 1000 + 781ull * 16 * 80) == 781);
    CHECK(glt_poll(&t, 1000 + 1562ull * 16 * 80 - 1) == -1);

    /* One-shot expiry noticed while the guest cannot take it: the
     * interrupt stays pending across polls until delivered. */
    uint64_t exp = 1000 + 1562ull * 16 * 80;
    CHECK(glt_poll(&t, exp + 5) == VEC);
    CHECK(glt_poll(&t, exp + 500000) == VEC);       /* IF was 0: still there */
    CHECK(glt_current(&t, exp + 500000) == 0);
    CHECK(glt_deadline(&t) == GLT_NO_DEADLINE);
    glt_ack(&t);
    CHECK(glt_poll(&t, exp + 600000) == -1);        /* one shot, one interrupt */

    /* A new count while one is pending keeps the pending interrupt. */
    glt_write_initial(&t, 10, exp + 700000);
    glt_write_initial(&t, 100, exp + 700000 + 10 * 16 * 80);   /* expired first */
    CHECK(glt_poll(&t, exp + 700000 + 10 * 16 * 80 + 1) == VEC);
    glt_ack(&t);
    CHECK(glt_poll(&t, exp + 700000 + 10 * 16 * 80 + 2) == -1);

    /* Initial count 0 stops the timer */
    glt_write_initial(&t, 0, exp + 700000 + 10 * 16 * 80 + 3);
    CHECK(glt_deadline(&t) == GLT_NO_DEADLINE);
    CHECK(glt_poll(&t, exp + 900000000) == -1);

    /* Periodic: reloads on the phase; several expiries since the last
     * look are one interrupt (one IRR bit). */
    glt_init(&t, 80, 1);
    glt_write_divide(&t, 0xB, 0);                    /* /1 */
    glt_write_lvt(&t, PERIODIC, 0);
    glt_write_initial(&t, 100, 0);                   /* 8000 TSC */
    CHECK(glt_poll(&t, 7999) == -1);
    CHECK(glt_poll(&t, 8000) == VEC);
    glt_ack(&t);
    CHECK(glt_deadline(&t) == 16000);
    CHECK(glt_poll(&t, 8100) == -1);
    CHECK(glt_poll(&t, 40500) == VEC);              /* 4 periods: one IRQ */
    glt_ack(&t);
    CHECK(glt_deadline(&t) == 48000);
    CHECK(glt_current(&t, 44000) == 50);
    CHECK(glt_poll(&t, 47999) == -1);

    /* Masked at expiry: no interrupt, the count goes on */
    glt_write_lvt(&t, PERIODIC | GLT_LVT_MASKED, 47999);
    CHECK(glt_poll(&t, 48000) == -1);
    CHECK(glt_deadline(&t) == 56000);
    /* Pending before masking is still delivered */
    glt_write_lvt(&t, PERIODIC, 50000);
    CHECK(glt_poll(&t, 56000) == VEC);
    glt_write_lvt(&t, PERIODIC | GLT_LVT_MASKED, 56001);
    CHECK(glt_poll(&t, 56002) == VEC);
    glt_ack(&t);

    /* A divide change mid-count: the rest runs at the new rate */
    glt_init(&t, 80, 1);
    glt_write_lvt(&t, ONESHOT, 0);
    glt_write_divide(&t, 0xB, 0);                    /* /1 */
    glt_write_initial(&t, 100, 0);                   /* 8000 TSC */
    glt_write_divide(&t, 0x0, 4000);                 /* /2, 50 counts left */
    CHECK(glt_current(&t, 4000) == 50);
    CHECK(glt_deadline(&t) == 4000 + 50 * 2 * 80);
    CHECK(glt_poll(&t, 4000 + 50 * 2 * 80) == VEC);

    /* ... and a periodic timer then reloads its full count */
    glt_init(&t, 80, 1);
    glt_write_lvt(&t, PERIODIC, 0);
    glt_write_divide(&t, 0xB, 0);
    glt_write_initial(&t, 100, 0);                   /* 8000 TSC */
    glt_write_divide(&t, 0x0, 4000);                 /* 50 left at /2: 8000 */
    CHECK(glt_poll(&t, 11999) == -1);
    CHECK(glt_poll(&t, 12000) == VEC);
    glt_ack(&t);
    CHECK(glt_deadline(&t) == 12000 + 100 * 2 * 80);
    CHECK(glt_current(&t, 12000) == 100);

    /* Fractional ratio (CPUID 15H EAX=2, EBX=165): 82.5 TSC per tick */
    glt_init(&t, 165, 2);
    glt_write_lvt(&t, ONESHOT, 0);
    glt_write_divide(&t, 0xB, 0);
    glt_write_initial(&t, 1000, 0);
    CHECK(glt_deadline(&t) == 82500);
    CHECK(glt_current(&t, 41250) == 500);

    /* TSC wrap is modular */
    glt_init(&t, 1, 1);
    glt_write_lvt(&t, ONESHOT, 0);
    glt_write_divide(&t, 0xB, 0);
    glt_write_initial(&t, 100, ~0ull - 49);
    CHECK(glt_poll(&t, 49) == -1);
    CHECK(glt_poll(&t, 50) == VEC);

    /* ICR: Linux's irq_work self-IPI (xAPIC: shorthand self, fixed,
     * vector F6H) must become pending; SRCU waited on it forever. */
    glt_ipi_t ipi = {{0}};
    CHECK(glt_ipi_highest(&ipi) == -1);
    CHECK(glt_icr_write(&ipi, (1u << 18) | 0xF6, 0, 0, 0) == 0xF6);
    CHECK(glt_ipi_highest(&ipi) == 0xF6);
    /* physical destination: itself (ID 0) or broadcast; not another CPU */
    CHECK(glt_icr_write(&ipi, 0xFD, 0, 0, 0) == 0xFD);
    CHECK(glt_icr_write(&ipi, 0x30, 0xFFu << 24, 0, 0) == 0x30);
    CHECK(glt_icr_write(&ipi, 0x31, 1u << 24, 0, 0) == -1);
    /* flat logical: its LDR bit */
    CHECK(glt_icr_write(&ipi, (1u << 11) | 0x32, 1u << 24, 0, 1u << 24) == 0x32);
    CHECK(glt_icr_write(&ipi, (1u << 11) | 0x33, 2u << 24, 0, 1u << 24) == -1);
    /* all including self yes, all excluding self no */
    CHECK(glt_icr_write(&ipi, (2u << 18) | 0x40, 0, 0, 0) == 0x40);
    CHECK(glt_icr_write(&ipi, (3u << 18) | 0x41, 0, 0, 0) == -1);
    /* INIT, SIPI, NMI and illegal vectors are not fixed interrupts */
    CHECK(glt_icr_write(&ipi, (1u << 18) | (5u << 8), 0, 0, 0) == -1);
    CHECK(glt_icr_write(&ipi, (1u << 18) | (6u << 8) | 0x10, 0, 0, 0) == -1);
    CHECK(glt_icr_write(&ipi, (1u << 18) | (4u << 8), 0, 0, 0) == -1);
    CHECK(glt_icr_write(&ipi, (1u << 18) | 0x0F, 0, 0, 0) == -1);
    /* delivered highest first, each once */
    CHECK(glt_ipi_highest(&ipi) == 0xFD);
    glt_ipi_ack(&ipi, 0xFD);
    CHECK(glt_ipi_highest(&ipi) == 0xF6);
    glt_ipi_ack(&ipi, 0xF6);
    CHECK(glt_ipi_highest(&ipi) == 0x40);
    glt_ipi_ack(&ipi, 0x40);
    glt_ipi_ack(&ipi, 0x32);
    CHECK(glt_ipi_highest(&ipi) == 0x30);
    glt_ipi_ack(&ipi, 0x30);
    CHECK(glt_ipi_highest(&ipi) == -1);

    printf("test_guest_lapic_timer: %d checks passed\n", g_checks);
    return 0;
}
