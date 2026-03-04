// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - Legacy 8259 PIC (Programmable Interrupt Controller)
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Manages the dual-cascaded Intel 8259A PIC chipset. In modern APIC-based
 * systems the legacy PIC is typically disabled, but this module is required
 * for:
 *   - Remapping IRQ 0-15 to vectors 32-47 (to avoid conflict with CPU
 *     exception vectors 0-31)
 *   - Masking all PIC interrupts before switching to APIC mode
 *   - Fallback interrupt handling when APIC is unavailable
 *   - Reading the ISR/IRR for diagnostic purposes
 *
 * The master PIC handles IRQ 0-7 (I/O ports 0x20-0x21).
 * The slave PIC handles IRQ 8-15 (I/O ports 0xA0-0xA1) and cascades
 * through master IRQ 2.
 *
 * Reference: Intel 8259A Datasheet
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <asm/x86_64/io.h>

/* ===========================================================================
 * PIC I/O Ports
 * =========================================================================== */

#define PIC1_COMMAND    0x20    /* Master PIC command port */
#define PIC1_DATA       0x21    /* Master PIC data port */
#define PIC2_COMMAND    0xA0    /* Slave PIC command port */
#define PIC2_DATA       0xA1    /* Slave PIC data port */

/* ===========================================================================
 * ICW (Initialization Command Words)
 * =========================================================================== */

/* ICW1: initialization, sent to command ports */
#define ICW1_INIT       0x10    /* Initialization flag */
#define ICW1_ICW4       0x01    /* ICW4 will be sent */
#define ICW1_SINGLE     0x02    /* Single PIC (no cascade) */
#define ICW1_INTERVAL4  0x04    /* Call address interval 4 */
#define ICW1_LEVEL      0x08    /* Level-triggered mode */

/* ICW4: operation mode */
#define ICW4_8086       0x01    /* 8086/8088 mode */
#define ICW4_AUTO_EOI   0x02    /* Auto EOI mode */
#define ICW4_BUF_SLAVE  0x08    /* Buffered mode (slave) */
#define ICW4_BUF_MASTER 0x0C    /* Buffered mode (master) */
#define ICW4_SFNM       0x10    /* Special fully nested mode */

/* ===========================================================================
 * OCW (Operation Command Words)
 * =========================================================================== */

/* OCW2: EOI commands */
#define OCW2_EOI        0x20    /* Non-specific EOI */
#define OCW2_SPECIFIC   0x60    /* Specific EOI (OR with IRQ #) */

/* OCW3: special functions */
#define OCW3_READ_IRR   0x0A    /* Read IRR register */
#define OCW3_READ_ISR   0x0B    /* Read ISR register */

/* ===========================================================================
 * Default Vector Offsets
 * =========================================================================== */

/* Standard PC/AT defaults (before remapping) */
#define PIC_DEFAULT_MASTER_OFFSET   0x08    /* Conflicts with exceptions! */
#define PIC_DEFAULT_SLAVE_OFFSET    0x70

/* Our remapped offsets (past CPU exceptions) */
#define PIC_REMAP_MASTER_OFFSET     0x20    /* Vector 32 */
#define PIC_REMAP_SLAVE_OFFSET      0x28    /* Vector 40 */

/* ===========================================================================
 * Module State
 * =========================================================================== */

static uint8_t pic_master_offset = PIC_DEFAULT_MASTER_OFFSET;
static uint8_t pic_slave_offset = PIC_DEFAULT_SLAVE_OFFSET;
static uint8_t pic_master_mask = 0xFF;  /* All masked initially */
static uint8_t pic_slave_mask = 0xFF;
static bool    pic_initialized;
static bool    pic_disabled;

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * pic_io_wait - Small I/O delay for PIC operations
 *
 * The 8259 requires a brief delay between successive I/O operations.
 * Writing to port 0x80 (POST diagnostic port) is the standard technique.
 */
static inline void pic_io_wait(void)
{
    io_delay();
}

/* ===========================================================================
 * Public API: PIC Remapping
 * =========================================================================== */

/**
 * pic_remap - Remap the PIC interrupt vectors
 * @master_offset: Starting vector for master PIC (IRQ 0-7)
 * @slave_offset:  Starting vector for slave PIC (IRQ 8-15)
 *
 * Reinitializes both PICs with the specified vector offsets. This is
 * critical because the default BIOS mapping places IRQ 0-7 on vectors
 * 0x08-0x0F, which conflicts with CPU exception vectors.
 *
 * The standard remapping uses master_offset=0x20 (32) and
 * slave_offset=0x28 (40), placing IRQs at vectors 32-47.
 */
void pic_remap(uint8_t master_offset, uint8_t slave_offset)
{
    uint8_t saved_master_mask;
    uint8_t saved_slave_mask;

    pr_info("PIC: remapping IRQs: master=%u (0x%02x), slave=%u (0x%02x)\n",
            master_offset, master_offset, slave_offset, slave_offset);

    /* Save current masks */
    saved_master_mask = inb(PIC1_DATA);
    saved_slave_mask = inb(PIC2_DATA);

    /* ICW1: begin initialization sequence (cascade, ICW4 needed) */
    outb(PIC1_COMMAND, ICW1_INIT | ICW1_ICW4);
    pic_io_wait();
    outb(PIC2_COMMAND, ICW1_INIT | ICW1_ICW4);
    pic_io_wait();

    /* ICW2: set vector offsets */
    outb(PIC1_DATA, master_offset);
    pic_io_wait();
    outb(PIC2_DATA, slave_offset);
    pic_io_wait();

    /* ICW3: configure cascading */
    outb(PIC1_DATA, 0x04);     /* Master: slave on IRQ2 (bit 2) */
    pic_io_wait();
    outb(PIC2_DATA, 0x02);     /* Slave: cascade identity = 2 */
    pic_io_wait();

    /* ICW4: 8086 mode, normal EOI */
    outb(PIC1_DATA, ICW4_8086);
    pic_io_wait();
    outb(PIC2_DATA, ICW4_8086);
    pic_io_wait();

    /* Restore saved masks */
    outb(PIC1_DATA, saved_master_mask);
    outb(PIC2_DATA, saved_slave_mask);

    pic_master_offset = master_offset;
    pic_slave_offset = slave_offset;

    pr_info("PIC: remapping complete\n");
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * pic_init - Initialize and remap the 8259 PICs
 *
 * Remaps IRQ 0-15 to vectors 32-47, masks all interrupts, and sets
 * the PIC to a known state. After this, IRQs can be selectively unmasked.
 *
 * Returns 0 on success.
 */
int pic_init(void)
{
    if (pic_initialized) {
        pr_warn("PIC: already initialized\n");
        return -EALREADY;
    }

    pr_info("PIC: initializing 8259 PIC (master + slave)\n");

    /* Remap to vectors 32-47 */
    pic_remap(PIC_REMAP_MASTER_OFFSET, PIC_REMAP_SLAVE_OFFSET);

    /* Mask all IRQs */
    pic_master_mask = 0xFF;
    pic_slave_mask = 0xFF;
    outb(PIC1_DATA, pic_master_mask);
    outb(PIC2_DATA, pic_slave_mask);

    pic_initialized = true;
    pic_disabled = false;

    pr_info("PIC: initialized, all IRQs masked\n");
    return 0;
}

/* ===========================================================================
 * Public API: Disable PIC
 * =========================================================================== */

/**
 * pic_disable - Mask all IRQs on both PICs
 *
 * Typically called when switching to APIC mode. After disabling, the
 * PIC will not generate any interrupt requests. This also remaps the
 * vectors to 32-47 to prevent spurious interrupts from conflicting
 * with CPU exceptions.
 */
void pic_disable(void)
{
    pr_info("PIC: disabling legacy PIC (switching to APIC mode)\n");

    /* Ensure PICs are remapped first */
    if (!pic_initialized)
        pic_remap(PIC_REMAP_MASTER_OFFSET, PIC_REMAP_SLAVE_OFFSET);

    /* Mask all IRQ lines */
    pic_master_mask = 0xFF;
    pic_slave_mask = 0xFF;
    outb(PIC1_DATA, pic_master_mask);
    outb(PIC2_DATA, pic_slave_mask);

    pic_disabled = true;
    pr_info("PIC: all IRQs masked, PIC disabled\n");
}

/* ===========================================================================
 * Public API: Mask / Unmask Individual IRQs
 * =========================================================================== */

/**
 * pic_mask - Mask (disable) a specific IRQ line
 * @irq: IRQ number (0-15)
 *
 * Returns 0 on success, -EINVAL for invalid IRQ.
 */
int pic_mask(uint8_t irq)
{
    if (irq >= 16) {
        pr_err("PIC: invalid IRQ %u (max 15)\n", irq);
        return -EINVAL;
    }

    if (irq < 8) {
        pic_master_mask |= (1 << irq);
        outb(PIC1_DATA, pic_master_mask);
    } else {
        pic_slave_mask |= (1 << (irq - 8));
        outb(PIC2_DATA, pic_slave_mask);
    }

    pr_debug("PIC: masked IRQ %u\n", irq);
    return 0;
}

/**
 * pic_unmask - Unmask (enable) a specific IRQ line
 * @irq: IRQ number (0-15)
 *
 * For slave IRQs (8-15), also unmasks the cascade line (IRQ 2) on
 * the master PIC.
 *
 * Returns 0 on success, -EINVAL for invalid IRQ.
 */
int pic_unmask(uint8_t irq)
{
    if (irq >= 16) {
        pr_err("PIC: invalid IRQ %u (max 15)\n", irq);
        return -EINVAL;
    }

    if (irq < 8) {
        pic_master_mask &= ~(1 << irq);
        outb(PIC1_DATA, pic_master_mask);
    } else {
        pic_slave_mask &= ~(1 << (irq - 8));
        outb(PIC2_DATA, pic_slave_mask);

        /* Ensure cascade IRQ2 on master is unmasked */
        pic_master_mask &= ~(1 << 2);
        outb(PIC1_DATA, pic_master_mask);
    }

    pr_debug("PIC: unmasked IRQ %u\n", irq);
    return 0;
}

/**
 * pic_set_mask - Set the complete IRQ mask for both PICs
 * @master_mask: 8-bit mask for master PIC (bit set = masked)
 * @slave_mask:  8-bit mask for slave PIC
 */
void pic_set_mask(uint8_t master_mask, uint8_t slave_mask)
{
    pic_master_mask = master_mask;
    pic_slave_mask = slave_mask;
    outb(PIC1_DATA, pic_master_mask);
    outb(PIC2_DATA, pic_slave_mask);
}

/**
 * pic_get_mask - Get the current IRQ masks
 * @master_mask: Output: master PIC mask
 * @slave_mask:  Output: slave PIC mask
 */
void pic_get_mask(uint8_t *master_mask, uint8_t *slave_mask)
{
    if (master_mask)
        *master_mask = pic_master_mask;
    if (slave_mask)
        *slave_mask = pic_slave_mask;
}

/* ===========================================================================
 * Public API: End-of-Interrupt
 * =========================================================================== */

/**
 * pic_eoi - Send End-of-Interrupt for a specific IRQ
 * @irq: IRQ number (0-15)
 *
 * For slave IRQs (8-15), EOI must be sent to both the slave and master
 * PICs (because the slave cascades through master IRQ 2).
 */
void pic_eoi(uint8_t irq)
{
    if (irq >= 8) {
        /* Slave PIC: send EOI to slave first, then master */
        outb(PIC2_COMMAND, OCW2_EOI);
    }
    /* Always send EOI to master */
    outb(PIC1_COMMAND, OCW2_EOI);
}

/**
 * pic_specific_eoi - Send a specific EOI for a given IRQ
 * @irq: IRQ number (0-15)
 *
 * Unlike non-specific EOI, this resets only the specified IRQ's
 * In-Service bit.
 */
void pic_specific_eoi(uint8_t irq)
{
    if (irq >= 8) {
        outb(PIC2_COMMAND, OCW2_SPECIFIC | (irq - 8));
        outb(PIC1_COMMAND, OCW2_SPECIFIC | 2);  /* Cascade IRQ */
    } else {
        outb(PIC1_COMMAND, OCW2_SPECIFIC | irq);
    }
}

/* ===========================================================================
 * Public API: ISR / IRR Register Access
 * =========================================================================== */

/**
 * pic_get_isr - Read the In-Service Register
 *
 * Returns a 16-bit value where bits 0-7 are master ISR and bits 8-15
 * are slave ISR. A set bit indicates the corresponding IRQ is currently
 * being serviced.
 */
uint16_t pic_get_isr(void)
{
    uint16_t isr;

    outb(PIC1_COMMAND, OCW3_READ_ISR);
    outb(PIC2_COMMAND, OCW3_READ_ISR);

    isr = (uint16_t)inb(PIC1_COMMAND);
    isr |= (uint16_t)inb(PIC2_COMMAND) << 8;

    return isr;
}

/**
 * pic_get_irr - Read the Interrupt Request Register
 *
 * Returns a 16-bit value where bits 0-7 are master IRR and bits 8-15
 * are slave IRR. A set bit indicates a pending interrupt request.
 */
uint16_t pic_get_irr(void)
{
    uint16_t irr;

    outb(PIC1_COMMAND, OCW3_READ_IRR);
    outb(PIC2_COMMAND, OCW3_READ_IRR);

    irr = (uint16_t)inb(PIC1_COMMAND);
    irr |= (uint16_t)inb(PIC2_COMMAND) << 8;

    return irr;
}

/* ===========================================================================
 * Spurious IRQ Detection
 * =========================================================================== */

/**
 * pic_is_spurious - Check if a PIC IRQ is spurious
 * @irq: IRQ number (0-15)
 *
 * Spurious IRQs occur on IRQ 7 (master) or IRQ 15 (slave) when the
 * PIC de-asserts the interrupt request before the CPU acknowledges it.
 * We detect this by checking the ISR bit for the reported IRQ.
 *
 * Returns true if the IRQ is spurious (should not be serviced).
 */
bool pic_is_spurious(uint8_t irq)
{
    uint16_t isr;

    if (irq != 7 && irq != 15)
        return false;

    isr = pic_get_isr();

    if (irq == 7) {
        /* Master spurious: ISR bit 7 not set */
        if (!(isr & (1 << 7)))
            return true;
    } else {
        /* Slave spurious: ISR bit 15 not set */
        if (!(isr & (1 << 15))) {
            /* Still need to send EOI to master for cascade */
            outb(PIC1_COMMAND, OCW2_EOI);
            return true;
        }
    }

    return false;
}

/* ===========================================================================
 * Diagnostic Helpers
 * =========================================================================== */

/**
 * pic_dump - Print PIC state for debugging
 */
void pic_dump(void)
{
    uint16_t isr = pic_get_isr();
    uint16_t irr = pic_get_irr();

    pr_info("PIC: state dump\n");
    pr_info("  Initialized : %s\n", pic_initialized ? "yes" : "no");
    pr_info("  Disabled    : %s\n", pic_disabled ? "yes" : "no");
    pr_info("  Master mask : 0x%02x  Slave mask : 0x%02x\n",
            pic_master_mask, pic_slave_mask);
    pr_info("  Master offset: 0x%02x  Slave offset: 0x%02x\n",
            pic_master_offset, pic_slave_offset);
    pr_info("  ISR         : 0x%04x\n", isr);
    pr_info("  IRR         : 0x%04x\n", irr);

    /* Print individual IRQ states */
    for (uint8_t i = 0; i < 16; i++) {
        bool masked = (i < 8) ? !!(pic_master_mask & (1 << i))
                               : !!(pic_slave_mask & (1 << (i - 8)));
        bool in_service = !!(isr & (1 << i));
        bool requested = !!(irr & (1 << i));

        if (in_service || requested || !masked) {
            pr_info("  IRQ %2u: %s %s %s\n", i,
                    masked ? "masked" : "enabled",
                    in_service ? "ISR" : "---",
                    requested ? "IRR" : "---");
        }
    }
}

/**
 * pic_is_initialized - Check if the PIC has been initialized
 */
bool pic_is_initialized(void)
{
    return pic_initialized;
}

/**
 * pic_is_disabled - Check if the PIC has been disabled (APIC mode)
 */
bool pic_is_disabled(void)
{
    return pic_disabled;
}

/**
 * pic_get_vector_offset - Get the current vector offset for a PIC IRQ
 * @irq: IRQ number (0-15)
 *
 * Returns the IDT vector number that corresponds to this PIC IRQ.
 */
uint8_t pic_get_vector_offset(uint8_t irq)
{
    if (irq < 8)
        return pic_master_offset + irq;
    else
        return pic_slave_offset + (irq - 8);
}
