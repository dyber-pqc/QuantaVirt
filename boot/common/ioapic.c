/* ===========================================================================
 * QuantaVirt Hypervisor - Boot-Layer I/O APIC Driver
 * File: boot/common/ioapic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages I/O APIC hardware for routing external interrupts to Local APICs.
 * Uses boot_ioapic_* prefix to avoid linker conflicts with the hypervisor
 * layer's ioapic_* functions (linked via --allow-multiple-definition).
 *
 * Reference: Intel 82093AA I/O APIC Datasheet
 *            ACPI Specification, Section 5.2.12 (MADT)
 * ===========================================================================
 */

#include <boot/ioapic.h>
#include <boot/print.h>

/* ===========================================================================
 * I/O APIC Register Definitions
 * ===========================================================================
 */

/* Indirect register access offsets */
#define IOAPIC_REGSEL           0x00    /* Register Select (index) */
#define IOAPIC_IOWIN            0x10    /* I/O Window (data) */

/* Register indices (via REGSEL) */
#define IOAPIC_REG_ID           0x00    /* I/O APIC ID */
#define IOAPIC_REG_VER          0x01    /* Version + max redir entries */
#define IOAPIC_REG_ARB          0x02    /* Arbitration ID */
#define IOAPIC_REG_REDTBL_BASE  0x10    /* Redirection Table base */

/* Redirection entry bits (64-bit entry, split across two 32-bit regs) */
#define REDIR_DELMOD_FIXED      (0ULL << 8)
#define REDIR_DELMOD_LOWPRI     (1ULL << 8)
#define REDIR_DELMOD_NMI        (4ULL << 8)
#define REDIR_DELMOD_EXTINT     (7ULL << 8)
#define REDIR_DESTMOD_PHYS      (0ULL << 11)
#define REDIR_DESTMOD_LOGIC     (1ULL << 11)
#define REDIR_POLARITY_HIGH     (0ULL << 13)
#define REDIR_POLARITY_LOW      (1ULL << 13)
#define REDIR_TRIGGER_EDGE      (0ULL << 15)
#define REDIR_TRIGGER_LEVEL     (1ULL << 15)
#define REDIR_MASKED            (1ULL << 16)
#define REDIR_DEST_SHIFT        56

/* ===========================================================================
 * I/O APIC Instance Data
 * ===========================================================================
 */

typedef struct {
    uint8_t     id;
    uint32_t    gsi_base;
    uint32_t    max_entries;    /* max redirection entry index (0-based) */
    volatile uint32_t *base;
    bool        initialized;
} boot_ioapic_t;

static boot_ioapic_t g_ioapics[BOOT_IOAPIC_MAX_INSTANCES];
static uint32_t g_ioapic_count;

/* ===========================================================================
 * Low-Level Register Access
 * ===========================================================================
 */

static uint32_t ioapic_reg_read(const boot_ioapic_t *apic, uint32_t reg)
{
    apic->base[IOAPIC_REGSEL / 4] = reg;
    return apic->base[IOAPIC_IOWIN / 4];
}

static void ioapic_reg_write(const boot_ioapic_t *apic, uint32_t reg,
                              uint32_t val)
{
    apic->base[IOAPIC_REGSEL / 4] = reg;
    apic->base[IOAPIC_IOWIN / 4] = val;
}

/* ===========================================================================
 * Redirection Table Access
 * ===========================================================================
 */

static uint64_t ioapic_read_redir(const boot_ioapic_t *apic, uint32_t index)
{
    uint32_t reg = IOAPIC_REG_REDTBL_BASE + (index * 2);
    uint64_t lo = ioapic_reg_read(apic, reg);
    uint64_t hi = ioapic_reg_read(apic, reg + 1);
    return lo | (hi << 32);
}

static void ioapic_write_redir(const boot_ioapic_t *apic, uint32_t index,
                                uint64_t entry)
{
    uint32_t reg = IOAPIC_REG_REDTBL_BASE + (index * 2);
    ioapic_reg_write(apic, reg, (uint32_t)(entry & 0xFFFFFFFF));
    ioapic_reg_write(apic, reg + 1, (uint32_t)(entry >> 32));
}

/* ===========================================================================
 * GSI Lookup
 * ===========================================================================
 */

static boot_ioapic_t *find_ioapic_for_gsi(uint32_t gsi, uint32_t *pin_out)
{
    for (uint32_t i = 0; i < g_ioapic_count; i++) {
        boot_ioapic_t *apic = &g_ioapics[i];
        if (!apic->initialized)
            continue;
        if (gsi >= apic->gsi_base &&
            gsi < apic->gsi_base + apic->max_entries + 1) {
            if (pin_out)
                *pin_out = gsi - apic->gsi_base;
            return apic;
        }
    }
    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int boot_ioapic_init(uint8_t id, uint64_t phys_addr, uint32_t gsi_base)
{
    boot_ioapic_t *apic;
    uint32_t ver;

    if (g_ioapic_count >= BOOT_IOAPIC_MAX_INSTANCES) {
        kprintf("[IOAPIC] ERROR: too many I/O APICs (max %u)\n",
                BOOT_IOAPIC_MAX_INSTANCES);
        return -EINVAL;
    }

    apic = &g_ioapics[g_ioapic_count];

    /* Identity mapped: virtual == physical */
    apic->base = (volatile uint32_t *)(uintptr_t)phys_addr;
    apic->id = id;
    apic->gsi_base = gsi_base;

    /* Read version to get max redirection entries */
    ver = ioapic_reg_read(apic, IOAPIC_REG_VER);
    apic->max_entries = (ver >> 16) & 0xFF;

    kprintf("[IOAPIC] id=%u base=0x%lx gsi_base=%u entries=%u ver=0x%02x\n",
            id, phys_addr, gsi_base, apic->max_entries + 1, ver & 0xFF);

    /* Mask all redirection entries with safe defaults */
    for (uint32_t i = 0; i <= apic->max_entries; i++) {
        uint64_t redir = REDIR_MASKED | REDIR_TRIGGER_EDGE |
                         REDIR_POLARITY_HIGH | REDIR_DESTMOD_PHYS |
                         REDIR_DELMOD_FIXED;
        redir |= (uint64_t)((gsi_base + i + 32) & 0xFF);
        ioapic_write_redir(apic, i, redir);
    }

    apic->initialized = true;
    g_ioapic_count++;

    return 0;
}

int boot_ioapic_set_irq(uint32_t gsi, uint8_t vector, uint8_t dest_apic_id,
                         bool level_trigger, bool active_low)
{
    uint32_t pin;
    boot_ioapic_t *apic = find_ioapic_for_gsi(gsi, &pin);

    if (!apic) {
        kprintf("[IOAPIC] ERROR: no I/O APIC for GSI %u\n", gsi);
        return -ENODEV;
    }

    uint64_t redir = (uint64_t)vector;
    redir |= REDIR_DELMOD_FIXED;
    redir |= REDIR_DESTMOD_PHYS;
    redir |= level_trigger ? REDIR_TRIGGER_LEVEL : REDIR_TRIGGER_EDGE;
    redir |= active_low ? REDIR_POLARITY_LOW : REDIR_POLARITY_HIGH;
    redir |= (uint64_t)dest_apic_id << REDIR_DEST_SHIFT;
    /* Not masked — IRQ is enabled */

    ioapic_write_redir(apic, pin, redir);

    kprintf("[IOAPIC] GSI %u -> vector %u (dest=%u, %s, %s)\n",
            gsi, vector, dest_apic_id,
            level_trigger ? "level" : "edge",
            active_low ? "low" : "high");

    return 0;
}

int boot_ioapic_mask(uint32_t gsi)
{
    uint32_t pin;
    boot_ioapic_t *apic = find_ioapic_for_gsi(gsi, &pin);

    if (!apic)
        return -ENODEV;

    uint64_t redir = ioapic_read_redir(apic, pin);
    redir |= REDIR_MASKED;
    ioapic_write_redir(apic, pin, redir);

    return 0;
}

int boot_ioapic_unmask(uint32_t gsi)
{
    uint32_t pin;
    boot_ioapic_t *apic = find_ioapic_for_gsi(gsi, &pin);

    if (!apic)
        return -ENODEV;

    uint64_t redir = ioapic_read_redir(apic, pin);
    redir &= ~REDIR_MASKED;
    ioapic_write_redir(apic, pin, redir);

    return 0;
}

uint32_t boot_ioapic_get_count(void)
{
    return g_ioapic_count;
}
