// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - I/O APIC Management
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Manages one or more I/O APICs discovered via the ACPI MADT table.
 * Each I/O APIC provides a Redirection Table that routes external hardware
 * interrupts to Local APIC(s) on one or more CPUs. This module handles
 * MMIO register access, redirection entry programming, and IRQ masking.
 *
 * Reference: Intel 82093AA I/O APIC Datasheet
 *            ACPI Specification, Section 5.2.12 (MADT)
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/io.h>

/* ===========================================================================
 * I/O APIC Register Offsets (indirect access via IOREGSEL / IOWIN)
 * =========================================================================== */

#define IOAPIC_REGSEL           0x00    /* Register Select (index) */
#define IOAPIC_IOWIN            0x10    /* I/O Window (data) */

/* Indirect register indices */
#define IOAPIC_REG_ID           0x00    /* I/O APIC ID */
#define IOAPIC_REG_VER          0x01    /* Version + max redir entries */
#define IOAPIC_REG_ARB          0x02    /* Arbitration ID */
#define IOAPIC_REG_REDTBL_BASE  0x10    /* Redirection Table base */

/* Redirection entry fields (64-bit, split across two 32-bit registers) */
#define IOAPIC_REDIR_VECTOR_MASK    0x000000FF
#define IOAPIC_REDIR_DELMOD_SHIFT   8
#define IOAPIC_REDIR_DELMOD_FIXED   (0ULL << IOAPIC_REDIR_DELMOD_SHIFT)
#define IOAPIC_REDIR_DELMOD_LOWPRI  (1ULL << IOAPIC_REDIR_DELMOD_SHIFT)
#define IOAPIC_REDIR_DELMOD_SMI     (2ULL << IOAPIC_REDIR_DELMOD_SHIFT)
#define IOAPIC_REDIR_DELMOD_NMI     (4ULL << IOAPIC_REDIR_DELMOD_SHIFT)
#define IOAPIC_REDIR_DELMOD_INIT    (5ULL << IOAPIC_REDIR_DELMOD_SHIFT)
#define IOAPIC_REDIR_DELMOD_EXTINT  (7ULL << IOAPIC_REDIR_DELMOD_SHIFT)

#define IOAPIC_REDIR_DESTMOD_PHYS   (0ULL << 11)
#define IOAPIC_REDIR_DESTMOD_LOGIC  (1ULL << 11)

#define IOAPIC_REDIR_PENDING        (1ULL << 12)  /* Read-only: delivery pending */
#define IOAPIC_REDIR_POLARITY_HIGH  (0ULL << 13)
#define IOAPIC_REDIR_POLARITY_LOW   (1ULL << 13)
#define IOAPIC_REDIR_IRR            (1ULL << 14)  /* Read-only: remote IRR */
#define IOAPIC_REDIR_TRIGGER_EDGE   (0ULL << 15)
#define IOAPIC_REDIR_TRIGGER_LEVEL  (1ULL << 15)
#define IOAPIC_REDIR_MASKED         (1ULL << 16)

/* Destination field is in bits [63:56] for physical mode */
#define IOAPIC_REDIR_DEST_SHIFT     56

/* ===========================================================================
 * I/O APIC Descriptor
 * =========================================================================== */

#define IOAPIC_MAX_INSTANCES    8

typedef struct {
    uint8_t     id;             /* I/O APIC ID from MADT */
    uint32_t    gsi_base;       /* First GSI routed through this IOAPIC */
    uint32_t    max_entries;    /* Number of redirection entries (0-based max) */
    volatile uint32_t *base;    /* MMIO virtual base address */
    phys_addr_t phys_base;      /* MMIO physical address */
    bool        initialized;
} ioapic_t;

/* Global I/O APIC table */
static ioapic_t ioapic_table[IOAPIC_MAX_INSTANCES];
static uint32_t ioapic_count;

/* ===========================================================================
 * Low-Level Register Access
 * =========================================================================== */

/**
 * ioapic_read - Read an I/O APIC register via MMIO indirect access
 * @apic: I/O APIC instance
 * @reg:  Register index
 */
static uint32_t ioapic_read(const ioapic_t *apic, uint32_t reg)
{
    mmio_write32((volatile void *)&apic->base[IOAPIC_REGSEL / 4], reg);
    return mmio_read32((volatile void *)&apic->base[IOAPIC_IOWIN / 4]);
}

/**
 * ioapic_write - Write an I/O APIC register via MMIO indirect access
 * @apic: I/O APIC instance
 * @reg:  Register index
 * @val:  Value to write
 */
static void ioapic_write(const ioapic_t *apic, uint32_t reg, uint32_t val)
{
    mmio_write32((volatile void *)&apic->base[IOAPIC_REGSEL / 4], reg);
    mmio_write32((volatile void *)&apic->base[IOAPIC_IOWIN / 4], val);
}

/* ===========================================================================
 * Redirection Entry Access
 * =========================================================================== */

/**
 * ioapic_read_redir - Read a 64-bit redirection table entry
 * @apic:  I/O APIC instance
 * @index: Entry index (0 to max_entries)
 */
static uint64_t ioapic_read_redir(const ioapic_t *apic, uint32_t index)
{
    uint32_t reg = IOAPIC_REG_REDTBL_BASE + (index * 2);
    uint64_t lo, hi;

    lo = ioapic_read(apic, reg);
    hi = ioapic_read(apic, reg + 1);
    return lo | (hi << 32);
}

/**
 * ioapic_write_redir - Write a 64-bit redirection table entry
 * @apic:  I/O APIC instance
 * @index: Entry index
 * @entry: 64-bit redirection entry value
 */
static void ioapic_write_redir(const ioapic_t *apic, uint32_t index,
                                uint64_t entry)
{
    uint32_t reg = IOAPIC_REG_REDTBL_BASE + (index * 2);

    ioapic_write(apic, reg, (uint32_t)(entry & 0xFFFFFFFF));
    ioapic_write(apic, reg + 1, (uint32_t)(entry >> 32));
}

/* ===========================================================================
 * IOAPIC Lookup
 * =========================================================================== */

/**
 * ioapic_find_for_gsi - Find the I/O APIC that handles a given GSI
 * @gsi:   Global System Interrupt number
 * @index: Output: local pin index within the I/O APIC
 *
 * Returns pointer to the ioapic_t, or NULL if no matching IOAPIC found.
 */
static ioapic_t *ioapic_find_for_gsi(uint32_t gsi, uint32_t *index)
{
    uint32_t i;

    for (i = 0; i < ioapic_count; i++) {
        ioapic_t *apic = &ioapic_table[i];

        if (!apic->initialized)
            continue;

        if (gsi >= apic->gsi_base &&
            gsi < apic->gsi_base + apic->max_entries + 1) {
            if (index)
                *index = gsi - apic->gsi_base;
            return apic;
        }
    }

    return NULL;
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * ioapic_init - Register and initialize a single I/O APIC
 * @id:        I/O APIC ID (from ACPI MADT)
 * @phys_addr: MMIO base physical address
 * @gsi_base:  First GSI number routed through this I/O APIC
 *
 * Maps the MMIO registers, reads the version/max redirection entries,
 * and masks all interrupt lines.
 *
 * Returns 0 on success, negative errno on failure.
 */
int ioapic_init(uint8_t id, phys_addr_t phys_addr, uint32_t gsi_base)
{
    ioapic_t *apic;
    uint32_t ver;

    if (ioapic_count >= IOAPIC_MAX_INSTANCES) {
        pr_err("IOAPIC: too many I/O APICs (max %u)\n", IOAPIC_MAX_INSTANCES);
        return -ENOSPC;
    }

    apic = &ioapic_table[ioapic_count];

    /* Map the MMIO region (a single page is sufficient) */
    apic->base = (volatile uint32_t *)phys_addr;  /* identity mapped at boot */
    apic->phys_base = phys_addr;
    apic->id = id;
    apic->gsi_base = gsi_base;

    /* Read version register to determine max redirection entries */
    ver = ioapic_read(apic, IOAPIC_REG_VER);
    apic->max_entries = (ver >> 16) & 0xFF;

    pr_info("IOAPIC: id=%u base=0x%016llx gsi_base=%u max_entries=%u ver=0x%02x\n",
            id, (uint64_t)phys_addr, gsi_base, apic->max_entries + 1,
            ver & 0xFF);

    /* Mask all redirection entries to safe defaults */
    for (uint32_t i = 0; i <= apic->max_entries; i++) {
        uint64_t redir = IOAPIC_REDIR_MASKED |
                         IOAPIC_REDIR_TRIGGER_EDGE |
                         IOAPIC_REDIR_POLARITY_HIGH |
                         IOAPIC_REDIR_DESTMOD_PHYS |
                         IOAPIC_REDIR_DELMOD_FIXED;
        /* Set vector to gsi_base + i + 32 (offset past exceptions) */
        redir |= (uint64_t)((gsi_base + i + 32) & 0xFF);
        ioapic_write_redir(apic, i, redir);
    }

    apic->initialized = true;
    ioapic_count++;

    return 0;
}

/**
 * ioapic_init_all - Called after ACPI MADT parsing to finalize I/O APIC setup
 *
 * Returns 0 on success.
 */
int ioapic_init_all(void)
{
    if (ioapic_count == 0) {
        pr_warn("IOAPIC: no I/O APICs registered\n");
        return -ENODEV;
    }

    pr_info("IOAPIC: %u I/O APIC(s) initialized\n", ioapic_count);
    return 0;
}

/* ===========================================================================
 * Public API: IRQ Configuration
 * =========================================================================== */

/**
 * ioapic_set_irq - Configure a redirection table entry for a specific GSI
 * @gsi:          Global System Interrupt number
 * @vector:       CPU interrupt vector to deliver
 * @dest_apic_id: Destination Local APIC ID
 * @trigger:      0 = edge, 1 = level
 * @polarity:     0 = active-high, 1 = active-low
 *
 * Returns 0 on success, negative errno on failure.
 */
int ioapic_set_irq(uint32_t gsi, uint8_t vector, uint8_t dest_apic_id,
                    int trigger, int polarity)
{
    ioapic_t *apic;
    uint32_t pin;
    uint64_t redir;

    apic = ioapic_find_for_gsi(gsi, &pin);
    if (!apic) {
        pr_err("IOAPIC: no I/O APIC for GSI %u\n", gsi);
        return -ENODEV;
    }

    /* Build redirection entry */
    redir = (uint64_t)vector & IOAPIC_REDIR_VECTOR_MASK;
    redir |= IOAPIC_REDIR_DELMOD_FIXED;
    redir |= IOAPIC_REDIR_DESTMOD_PHYS;

    if (trigger)
        redir |= IOAPIC_REDIR_TRIGGER_LEVEL;
    else
        redir |= IOAPIC_REDIR_TRIGGER_EDGE;

    if (polarity)
        redir |= IOAPIC_REDIR_POLARITY_LOW;
    else
        redir |= IOAPIC_REDIR_POLARITY_HIGH;

    /* Destination APIC ID in bits [63:56] */
    redir |= ((uint64_t)dest_apic_id << IOAPIC_REDIR_DEST_SHIFT);

    /* Leave unmasked so the IRQ is active */
    ioapic_write_redir(apic, pin, redir);

    pr_debug("IOAPIC: GSI %u -> vector %u, dest=%u, %s, %s\n",
             gsi, vector, dest_apic_id,
             trigger ? "level" : "edge",
             polarity ? "active-low" : "active-high");

    return 0;
}

/**
 * ioapic_set_irq_lowpri - Route a GSI using lowest-priority delivery
 * @gsi:    Global System Interrupt
 * @vector: Interrupt vector
 *
 * Delivers the interrupt to the processor with the lowest priority.
 * Useful for balancing interrupt load across CPUs.
 */
int ioapic_set_irq_lowpri(uint32_t gsi, uint8_t vector)
{
    ioapic_t *apic;
    uint32_t pin;
    uint64_t redir;

    apic = ioapic_find_for_gsi(gsi, &pin);
    if (!apic)
        return -ENODEV;

    redir = (uint64_t)vector & IOAPIC_REDIR_VECTOR_MASK;
    redir |= IOAPIC_REDIR_DELMOD_LOWPRI;
    redir |= IOAPIC_REDIR_DESTMOD_LOGIC;
    redir |= IOAPIC_REDIR_TRIGGER_EDGE;
    redir |= IOAPIC_REDIR_POLARITY_HIGH;
    /* Logical destination: all CPUs (0xFF) */
    redir |= (0xFFULL << IOAPIC_REDIR_DEST_SHIFT);

    ioapic_write_redir(apic, pin, redir);
    return 0;
}

/* ===========================================================================
 * Public API: Mask / Unmask
 * =========================================================================== */

/**
 * ioapic_mask - Mask (disable) an IRQ line
 * @gsi: Global System Interrupt to mask
 */
int ioapic_mask(uint32_t gsi)
{
    ioapic_t *apic;
    uint32_t pin;
    uint64_t redir;

    apic = ioapic_find_for_gsi(gsi, &pin);
    if (!apic)
        return -ENODEV;

    redir = ioapic_read_redir(apic, pin);
    redir |= IOAPIC_REDIR_MASKED;
    ioapic_write_redir(apic, pin, redir);

    return 0;
}

/**
 * ioapic_unmask - Unmask (enable) an IRQ line
 * @gsi: Global System Interrupt to unmask
 */
int ioapic_unmask(uint32_t gsi)
{
    ioapic_t *apic;
    uint32_t pin;
    uint64_t redir;

    apic = ioapic_find_for_gsi(gsi, &pin);
    if (!apic)
        return -ENODEV;

    redir = ioapic_read_redir(apic, pin);
    redir &= ~IOAPIC_REDIR_MASKED;
    ioapic_write_redir(apic, pin, redir);

    return 0;
}

/* ===========================================================================
 * Public API: End-of-Interrupt
 * =========================================================================== */

/**
 * ioapic_eoi - Signal end-of-interrupt for a level-triggered GSI
 * @gsi: Global System Interrupt
 *
 * For level-triggered interrupts using the I/O APIC's EOI register
 * (available in I/O APIC version >= 0x20). Otherwise EOI is handled
 * entirely by the Local APIC.
 */
int ioapic_eoi(uint32_t gsi)
{
    ioapic_t *apic;
    uint32_t pin;
    uint64_t redir;
    uint32_t ver;

    apic = ioapic_find_for_gsi(gsi, &pin);
    if (!apic)
        return -ENODEV;

    /*
     * Only I/O APIC version >= 0x20 has a direct EOI register (offset 0x40).
     * For older versions, we clear and re-set the masking bit to reset
     * the remote IRR.
     */
    ver = ioapic_read(apic, IOAPIC_REG_VER) & 0xFF;
    if (ver >= 0x20) {
        /* Direct EOI register at offset 0x40 */
        redir = ioapic_read_redir(apic, pin);
        mmio_write32((volatile void *)((uint8_t *)apic->base + 0x40),
                     (uint32_t)(redir & IOAPIC_REDIR_VECTOR_MASK));
    } else {
        /* Legacy: mask-then-unmask technique */
        redir = ioapic_read_redir(apic, pin);
        ioapic_write_redir(apic, pin, redir | IOAPIC_REDIR_MASKED);
        ioapic_write_redir(apic, pin, redir);
    }

    return 0;
}

/* ===========================================================================
 * Diagnostic Helpers
 * =========================================================================== */

/**
 * ioapic_dump - Print all redirection entries for all I/O APICs
 */
void ioapic_dump(void)
{
    uint32_t i, j;

    for (i = 0; i < ioapic_count; i++) {
        const ioapic_t *apic = &ioapic_table[i];

        pr_debug("IOAPIC %u (id=%u, base=0x%016llx, GSI %u-%u):\n",
                 i, apic->id, (uint64_t)apic->phys_base,
                 apic->gsi_base, apic->gsi_base + apic->max_entries);

        for (j = 0; j <= apic->max_entries; j++) {
            uint64_t redir = ioapic_read_redir(apic, j);
            uint8_t  vec   = (uint8_t)(redir & IOAPIC_REDIR_VECTOR_MASK);
            uint8_t  dest  = (uint8_t)(redir >> IOAPIC_REDIR_DEST_SHIFT);
            bool     masked = !!(redir & IOAPIC_REDIR_MASKED);
            bool     level  = !!(redir & IOAPIC_REDIR_TRIGGER_LEVEL);
            bool     low    = !!(redir & IOAPIC_REDIR_POLARITY_LOW);

            pr_debug("  [%2u] GSI %3u -> vec 0x%02x dest=%u %s %s %s\n",
                     j, apic->gsi_base + j, vec, dest,
                     level ? "level" : "edge",
                     low ? "low" : "high",
                     masked ? "(masked)" : "(active)");
        }
    }
}

/**
 * ioapic_get_count - Return the number of registered I/O APICs
 */
uint32_t ioapic_get_count(void)
{
    return ioapic_count;
}

/**
 * ioapic_get_max_gsi - Return the highest GSI covered by all I/O APICs
 */
uint32_t ioapic_get_max_gsi(void)
{
    uint32_t max_gsi = 0;
    uint32_t i;

    for (i = 0; i < ioapic_count; i++) {
        const ioapic_t *apic = &ioapic_table[i];
        uint32_t last = apic->gsi_base + apic->max_entries;

        if (last > max_gsi)
            max_gsi = last;
    }

    return max_gsi;
}

/**
 * ioapic_get_gsi_info - Get information about a specific GSI
 * @gsi:      Global System Interrupt
 * @vector:   Output: currently programmed vector
 * @masked:   Output: whether the line is masked
 *
 * Returns 0 on success, -ENODEV if no IOAPIC handles this GSI.
 */
int ioapic_get_gsi_info(uint32_t gsi, uint8_t *vector, bool *masked)
{
    ioapic_t *apic;
    uint32_t pin;
    uint64_t redir;

    apic = ioapic_find_for_gsi(gsi, &pin);
    if (!apic)
        return -ENODEV;

    redir = ioapic_read_redir(apic, pin);

    if (vector)
        *vector = (uint8_t)(redir & IOAPIC_REDIR_VECTOR_MASK);
    if (masked)
        *masked = !!(redir & IOAPIC_REDIR_MASKED);

    return 0;
}
