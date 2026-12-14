/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest LAPIC EOI and the 8259 PIC: unit tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real models (boot/common/guest_pic.c and the LAPIC
 * in-service register in boot/common/guest_lapic_timer.c) on the host.
 * Every LAPIC EOI used to clear the PIC's highest in-service IRQ, so the
 * EOI of the guest's LAPIC timer interrupt or of a self-IPI ended a PIC
 * interrupt (say the PIT's IRQ 0) the guest was still handling. A LAPIC
 * EOI now ends the highest vector the LAPIC delivered; PIC interrupts
 * arrive as ExtINT, are never in the LAPIC's in-service register, and are
 * ended only at the PIC.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "../../boot/common/guest_pic.c"
#include "../../boot/common/guest_lapic_timer.c"

static int g_checks;
#define CHECK(c) do { assert(c); g_checks++; } while (0)

#define PIC_BASE   0x30
#define TIMER_VEC  0xEC
#define IPI_VEC    0xF6

static void pic_out(int slave, uint16_t off, uint8_t v)
{
    if (slave)
        guest_pic_slave_write(NULL, off, v, 1);
    else
        guest_pic_master_write(NULL, off, v, 1);
}

/* Linux's 8259 setup: ICW1-ICW4, vectors 0x30 (master) and 0x38 (slave),
 * then unmask IRQ 0, the cascade (2) and IRQ 8. */
static void pic_setup(void)
{
    guest_pic_reset();
    pic_out(0, 0, 0x11); pic_out(0, 1, PIC_BASE); pic_out(0, 1, 0x04); pic_out(0, 1, 0x01);
    pic_out(1, 0, 0x11); pic_out(1, 1, PIC_BASE + 8); pic_out(1, 1, 0x02); pic_out(1, 1, 0x01);
    pic_out(0, 1, 0xFA);
    pic_out(1, 1, 0xFE);
}

static void test_isr_model(void)
{
    glt_isr_t s = {0};

    CHECK(glt_isr_eoi(&s) == -1);               /* nothing in service */
    glt_isr_set(&s, TIMER_VEC);
    glt_isr_set(&s, 0x41);
    glt_isr_set(&s, IPI_VEC);
    CHECK(glt_isr_reg(&s, TIMER_VEC / 32) == ((1u << (TIMER_VEC % 32)) |
                                              (1u << (IPI_VEC % 32))));
    CHECK(glt_isr_reg(&s, 2) == (1u << 1));
    CHECK(glt_isr_reg(&s, 8) == 0);             /* out of range */
    CHECK(glt_isr_eoi(&s) == IPI_VEC);          /* highest first */
    CHECK(glt_isr_eoi(&s) == TIMER_VEC);
    CHECK(glt_isr_eoi(&s) == 0x41);
    CHECK(glt_isr_eoi(&s) == -1);
    for (unsigned i = 0; i < 8; i++)
        CHECK(glt_isr_reg(&s, i) == 0);
    glt_isr_set(&s, -1);                        /* ignored */
    glt_isr_set(&s, 256);
    CHECK(glt_isr_eoi(&s) == -1);
}

/* The PIT's IRQ 0 is in service at the PIC while the guest takes its LAPIC
 * timer interrupt and a self-IPI and ends both at the LAPIC: IRQ 0 stays
 * in service until the guest's EOI at the PIC. */
static void test_lapic_eoi_leaves_pic(void)
{
    glt_isr_t s = {0};

    pic_setup();
    guest_pic_raise_irq(0);
    CHECK(guest_pic_get_vector() == PIC_BASE);  /* ExtINT: not in the LAPIC ISR */
    CHECK(guest_pic_get_master_isr() == 0x01);

    glt_isr_set(&s, TIMER_VEC);
    glt_isr_set(&s, IPI_VEC);
    CHECK(glt_isr_eoi(&s) == IPI_VEC);
    CHECK(guest_pic_get_master_isr() == 0x01);
    CHECK(glt_isr_eoi(&s) == TIMER_VEC);
    CHECK(guest_pic_get_master_isr() == 0x01);
    CHECK(glt_isr_eoi(&s) == -1);               /* a stray EOI: still no effect */
    CHECK(guest_pic_get_master_isr() == 0x01);

    /* While IRQ 0 is in service a new IRQ 0 waits at the PIC */
    guest_pic_raise_irq(0);
    CHECK(!guest_pic_has_irq());

    /* Linux's specific EOI for IRQ 0 at the PIC ends it */
    pic_out(0, 0, 0x60);
    CHECK(guest_pic_get_master_isr() == 0x00);
    CHECK(guest_pic_has_irq());
    CHECK(guest_pic_get_vector() == PIC_BASE);
    pic_out(0, 0, 0x20);                        /* non-specific EOI */
    CHECK(guest_pic_get_master_isr() == 0x00);

    /* A slave IRQ (8, through the cascade) and a LAPIC EOI */
    guest_pic_raise_irq(8);
    CHECK(guest_pic_get_vector() == PIC_BASE + 8);
    CHECK(guest_pic_get_master_isr() == 0x04);
    glt_isr_set(&s, TIMER_VEC);
    CHECK(glt_isr_eoi(&s) == TIMER_VEC);
    CHECK(guest_pic_get_master_isr() == 0x04);
    pic_out(1, 0, 0x60);                        /* slave: specific EOI, IRQ 8 */
    pic_out(0, 0, 0x62);                        /* master: specific EOI, IRQ 2 */
    CHECK(guest_pic_get_master_isr() == 0x00);
}

int main(void)
{
    test_isr_model();
    test_lapic_eoi_leaves_pic();
    printf("test_guest_lapic_eoi: %d checks passed\n", g_checks);
    return 0;
}
