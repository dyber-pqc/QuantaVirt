/* ===========================================================================
 * QuantaVirt Hypervisor - Guest 8259 PIC Emulation
 * File: boot/common/guest_pic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Emulates dual 8259A Programmable Interrupt Controllers:
 *   Master PIC: I/O ports 0x20-0x21
 *   Slave PIC:  I/O ports 0xA0-0xA1
 *
 * Handles:
 *   - ICW1-ICW4 initialization sequence
 *   - OCW1 (IMR read/write)
 *   - OCW2 (EOI commands)
 *   - OCW3 (IRR/ISR read select)
 *   - IRQ request/acknowledge for guest interrupt injection
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>

/* ===========================================================================
 * PIC Constants
 * ===========================================================================
 */

/* ICW1 bits */
#define ICW1_INIT       0x10    /* Initialization command */
#define ICW1_ICW4       0x01    /* ICW4 needed */
#define ICW1_SINGLE     0x02    /* Single (vs cascade) */
#define ICW1_LEVEL      0x08    /* Level triggered */

/* OCW2 bits */
#define OCW2_EOI        0x20    /* Non-specific EOI */
#define OCW2_SPECIFIC   0x60    /* Specific EOI */
#define OCW2_ROTATE     0x80    /* Rotate priority */

/* OCW3 bits */
#define OCW3_ID         0x08    /* OCW3 identifier */
#define OCW3_READ_IRR   0x02    /* Read IRR */
#define OCW3_READ_ISR   0x03    /* Read ISR */

/* ===========================================================================
 * PIC State
 * ===========================================================================
 */

typedef struct {
    uint8_t imr;            /* Interrupt Mask Register */
    uint8_t irr;            /* Interrupt Request Register */
    uint8_t isr;            /* In-Service Register */
    uint8_t vector_offset;  /* Base interrupt vector */
    uint8_t cascade_mask;   /* ICW3: cascade identity */
    uint8_t icw4;           /* ICW4: mode */
    uint8_t ocw3_read;      /* OCW3: what to read (IRR or ISR) */
    uint8_t icw_step;       /* ICW initialization step (0=done, 1-4) */
    bool    auto_eoi;       /* Auto-EOI mode */
    bool    initialized;    /* PIC initialization complete */
} pic_chip_t;

static pic_chip_t g_pic_master = {
    .imr = 0xFF,    /* All masked initially */
};
static pic_chip_t g_pic_slave = {
    .imr = 0xFF,
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static int pic_get_highest_irq(pic_chip_t *pic)
{
    uint8_t pending = pic->irr & ~pic->imr & ~pic->isr;
    if (!pending)
        return -1;

    /* Find lowest bit set (highest priority) */
    for (int i = 0; i < 8; i++) {
        if (pending & (1 << i))
            return i;
    }
    return -1;
}

/* ===========================================================================
 * PIO Read/Write Handlers
 * ===========================================================================
 */

static uint32_t pic_read(pic_chip_t *pic, uint16_t offset)
{
    if (offset == 0) {
        /* Port 0x20 / 0xA0: Read IRR or ISR per OCW3 */
        if (pic->ocw3_read == OCW3_READ_ISR)
            return pic->isr;
        return pic->irr;
    } else {
        /* Port 0x21 / 0xA1: Read IMR */
        return pic->imr;
    }
}

static void pic_write(pic_chip_t *pic, uint16_t offset, uint8_t val)
{
    if (offset == 0) {
        /* Port 0x20 / 0xA0 */
        if (val & ICW1_INIT) {
            /* ICW1: Start initialization sequence */
            pic->icw_step = 1;
            pic->imr = 0;
            pic->isr = 0;
            pic->irr = 0;
            pic->auto_eoi = false;
            pic->ocw3_read = 0;
            return;
        }

        if (val & OCW3_ID) {
            /* OCW3: Select what to read */
            pic->ocw3_read = val & 0x03;
            return;
        }

        /* OCW2: EOI commands */
        if (val & OCW2_EOI) {
            if (val & 0x40) {
                /* Specific EOI - clear specific ISR bit */
                uint8_t irq = val & 0x07;
                pic->isr &= ~(1 << irq);
            } else {
                /* Non-specific EOI - clear highest priority ISR bit */
                for (int i = 0; i < 8; i++) {
                    if (pic->isr & (1 << i)) {
                        pic->isr &= ~(1 << i);
                        break;
                    }
                }
            }
        }
    } else {
        /* Port 0x21 / 0xA1 */
        if (pic->icw_step > 0) {
            /* Initialization sequence */
            switch (pic->icw_step) {
            case 1:
                /* ICW2: Vector offset */
                pic->vector_offset = val & 0xF8;
                pic->icw_step = 2;
                break;
            case 2:
                /* ICW3: Cascade identity */
                pic->cascade_mask = val;
                pic->icw_step = 3;
                break;
            case 3:
                /* ICW4: Mode */
                pic->icw4 = val;
                pic->auto_eoi = (val & 0x02) != 0;
                pic->icw_step = 0;
                pic->initialized = true;
                break;
            }
        } else {
            /* OCW1: Write IMR */
            pic->imr = val;
        }
    }
}

/* PIO handlers for master PIC (0x20-0x21) */
uint32_t guest_pic_master_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque;
    (void)size;
    return pic_read(&g_pic_master, offset);
}

void guest_pic_master_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque;
    (void)size;
    pic_write(&g_pic_master, offset, (uint8_t)(val & 0xFF));
}

/* PIO handlers for slave PIC (0xA0-0xA1) */
uint32_t guest_pic_slave_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque;
    (void)size;
    return pic_read(&g_pic_slave, offset);
}

void guest_pic_slave_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque;
    (void)size;
    pic_write(&g_pic_slave, offset, (uint8_t)(val & 0xFF));
}

/* ===========================================================================
 * IRQ Interface (called by PIT, etc.)
 * ===========================================================================
 */

void guest_pic_raise_irq(int irq)
{
    if (irq < 0 || irq > 15)
        return;

    if (irq < 8) {
        g_pic_master.irr |= (1 << irq);
    } else {
        g_pic_slave.irr |= (1 << (irq - 8));
        /* Cascade: raise IRQ 2 on master */
        g_pic_master.irr |= (1 << 2);
    }
}

void guest_pic_lower_irq(int irq)
{
    if (irq < 0 || irq > 15)
        return;

    if (irq < 8) {
        g_pic_master.irr &= ~(1 << irq);
    } else {
        g_pic_slave.irr &= ~(1 << (irq - 8));
    }
}

/**
 * Get the next pending interrupt vector from the PIC.
 * Returns the vector number to inject, or -1 if no interrupt pending.
 * Automatically acknowledges the interrupt (sets ISR, clears IRR).
 */
int guest_pic_get_vector(void)
{
    int irq;

    /* Check master PIC */
    irq = pic_get_highest_irq(&g_pic_master);
    if (irq < 0)
        return -1;

    if (irq == 2) {
        /* Cascade - check slave */
        int slave_irq = pic_get_highest_irq(&g_pic_slave);
        if (slave_irq < 0) {
            /* Spurious cascade */
            return -1;
        }

        /* Acknowledge on slave */
        g_pic_slave.irr &= ~(1 << slave_irq);
        if (!g_pic_slave.auto_eoi)
            g_pic_slave.isr |= (1 << slave_irq);

        /* Acknowledge cascade on master */
        g_pic_master.irr &= ~(1 << 2);
        if (!g_pic_master.auto_eoi)
            g_pic_master.isr |= (1 << 2);

        return g_pic_slave.vector_offset + slave_irq;
    }

    /* Direct master IRQ */
    g_pic_master.irr &= ~(1 << irq);
    if (!g_pic_master.auto_eoi)
        g_pic_master.isr |= (1 << irq);

    return g_pic_master.vector_offset + irq;
}

/**
 * Check if any unmasked interrupt is pending.
 */
bool guest_pic_has_irq(void)
{
    if (pic_get_highest_irq(&g_pic_master) >= 0)
        return true;
    return false;
}

uint8_t guest_pic_get_master_imr(void)  { return g_pic_master.imr; }
uint8_t guest_pic_get_master_irr(void)  { return g_pic_master.irr; }
uint8_t guest_pic_get_master_isr(void)  { return g_pic_master.isr; }
uint8_t guest_pic_get_master_offset(void) { return g_pic_master.vector_offset; }

/**
 * Process EOI from LAPIC — clear the highest-priority ISR bit on the PIC.
 * Called when guest writes EOI to LAPIC (0xFEE000B0).
 * In virtual wire mode, the LAPIC forwards external PIC interrupts.
 */
void guest_pic_lapic_eoi(void)
{
    /* Clear highest ISR on master */
    for (int i = 0; i < 8; i++) {
        if (g_pic_master.isr & (1 << i)) {
            g_pic_master.isr &= ~(1 << i);
            if (i == 2) {
                /* Cascade — also clear highest ISR on slave */
                for (int j = 0; j < 8; j++) {
                    if (g_pic_slave.isr & (1 << j)) {
                        g_pic_slave.isr &= ~(1 << j);
                        break;
                    }
                }
            }
            break;
        }
    }
}

void guest_pic_reset(void)
{
    memset(&g_pic_master, 0, sizeof(g_pic_master));
    memset(&g_pic_slave, 0, sizeof(g_pic_slave));
    g_pic_master.imr = 0xFF;
    g_pic_slave.imr = 0xFF;
}
