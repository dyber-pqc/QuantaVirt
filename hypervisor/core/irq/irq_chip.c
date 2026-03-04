/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - IRQ Chip Abstraction
 *
 * Provides a hardware-agnostic interface for interrupt controllers.
 * Each IRQ chip (PIC, IOAPIC, MSI) registers callbacks for ack,
 * mask, unmask, set_affinity, and EOI. The core IRQ framework
 * dispatches through these callbacks without knowing the underlying
 * hardware.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define IRQ_CHIP_MAX        16
#define IRQ_CHIP_NAME_MAX   32

/* IRQ chip operations */
typedef struct irq_chip_ops {
    int  (*startup)(uint32_t irq);
    void (*shutdown)(uint32_t irq);
    void (*enable)(uint32_t irq);
    void (*disable)(uint32_t irq);
    void (*ack)(uint32_t irq);
    void (*mask)(uint32_t irq);
    void (*unmask)(uint32_t irq);
    void (*eoi)(uint32_t irq);
    int  (*set_affinity)(uint32_t irq, uint64_t affinity_mask);
    int  (*set_type)(uint32_t irq, uint32_t type);
} irq_chip_ops_t;

/* IRQ trigger types */
#define IRQ_TYPE_NONE       0
#define IRQ_TYPE_EDGE_RISE  1
#define IRQ_TYPE_EDGE_FALL  2
#define IRQ_TYPE_LEVEL_HIGH 4
#define IRQ_TYPE_LEVEL_LOW  8

typedef struct irq_chip {
    char            name[IRQ_CHIP_NAME_MAX];
    irq_chip_ops_t  ops;
    uint32_t        irq_base;       /* First IRQ handled by this chip */
    uint32_t        irq_count;      /* Number of IRQs handled */
    uint32_t        flags;
    bool            active;
} irq_chip_t;

#define CHIP_FLAG_CASCADE   (1U << 0)  /* Chip is cascaded (e.g., slave PIC) */
#define CHIP_FLAG_MSI       (1U << 1)  /* MSI-capable chip */
#define CHIP_FLAG_IOAPIC    (1U << 2)  /* I/O APIC chip */

typedef struct irq_chip_state {
    irq_chip_t  chips[IRQ_CHIP_MAX];
    uint32_t    count;
    bool        initialized;
} irq_chip_state_t;

static irq_chip_state_t g_irq_chips;

/* Per-IRQ chip assignment */
#define IRQ_MAX_LINES   256
static irq_chip_t *irq_to_chip[IRQ_MAX_LINES];

/**
 * irq_chip_init - Initialize the IRQ chip framework.
 */
int irq_chip_init(void)
{
    uint32_t i;

    for (i = 0; i < IRQ_CHIP_MAX; i++)
        g_irq_chips.chips[i].active = false;

    for (i = 0; i < IRQ_MAX_LINES; i++)
        irq_to_chip[i] = NULL;

    g_irq_chips.count = 0;
    g_irq_chips.initialized = true;

    pr_info("irq_chip: framework initialized");
    return 0;
}

/**
 * irq_chip_register - Register a new IRQ chip.
 * @name: Human-readable chip name
 * @ops: Chip operation callbacks
 * @irq_base: First IRQ number handled
 * @irq_count: Number of IRQ lines
 * @flags: CHIP_FLAG_* flags
 *
 * Returns chip index on success, negative errno on failure.
 */
int irq_chip_register(const char *name, const irq_chip_ops_t *ops,
                      uint32_t irq_base, uint32_t irq_count, uint32_t flags)
{
    irq_chip_t *chip;
    uint32_t i, len;

    if (!g_irq_chips.initialized)
        return -19;

    if (!name || !ops || irq_count == 0)
        return -22;

    if (g_irq_chips.count >= IRQ_CHIP_MAX)
        return -12;

    chip = &g_irq_chips.chips[g_irq_chips.count];

    /* Copy name safely */
    len = 0;
    while (name[len] && len < IRQ_CHIP_NAME_MAX - 1)
        len++;
    for (i = 0; i < len; i++)
        chip->name[i] = name[i];
    chip->name[len] = '\0';

    chip->ops = *ops;
    chip->irq_base = irq_base;
    chip->irq_count = irq_count;
    chip->flags = flags;
    chip->active = true;

    /* Map IRQ lines to this chip */
    for (i = 0; i < irq_count; i++) {
        uint32_t irq = irq_base + i;
        if (irq < IRQ_MAX_LINES)
            irq_to_chip[irq] = chip;
    }

    g_irq_chips.count++;

    pr_info("irq_chip: registered '%s' (IRQs %u-%u, flags=0x%x)",
            chip->name, irq_base, irq_base + irq_count - 1, flags);
    return (int)(g_irq_chips.count - 1);
}

/**
 * irq_chip_unregister - Unregister an IRQ chip by name.
 */
int irq_chip_unregister(const char *name)
{
    uint32_t i, j;

    for (i = 0; i < g_irq_chips.count; i++) {
        irq_chip_t *chip = &g_irq_chips.chips[i];
        if (!chip->active)
            continue;

        /* Compare names */
        bool match = true;
        for (j = 0; j < IRQ_CHIP_NAME_MAX; j++) {
            if (chip->name[j] != name[j]) {
                match = false;
                break;
            }
            if (chip->name[j] == '\0')
                break;
        }

        if (match) {
            /* Remove chip mappings */
            for (j = 0; j < chip->irq_count; j++) {
                uint32_t irq = chip->irq_base + j;
                if (irq < IRQ_MAX_LINES)
                    irq_to_chip[irq] = NULL;
            }
            chip->active = false;
            pr_info("irq_chip: unregistered '%s'", name);
            return 0;
        }
    }

    return -2;
}

/**
 * irq_chip_get - Get the chip assigned to a specific IRQ.
 */
static irq_chip_t *irq_chip_get(uint32_t irq)
{
    if (irq >= IRQ_MAX_LINES)
        return NULL;
    return irq_to_chip[irq];
}

/**
 * irq_chip_ack - Acknowledge an interrupt through the chip.
 */
void irq_chip_ack(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (chip && chip->ops.ack)
        chip->ops.ack(irq);
}

/**
 * irq_chip_mask - Mask an interrupt through the chip.
 */
void irq_chip_mask(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (chip && chip->ops.mask)
        chip->ops.mask(irq);
}

/**
 * irq_chip_unmask - Unmask an interrupt through the chip.
 */
void irq_chip_unmask(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (chip && chip->ops.unmask)
        chip->ops.unmask(irq);
}

/**
 * irq_chip_eoi - Send end-of-interrupt through the chip.
 */
void irq_chip_eoi(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (chip && chip->ops.eoi)
        chip->ops.eoi(irq);
}

/**
 * irq_chip_enable - Enable an interrupt line through the chip.
 */
int irq_chip_enable(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return -19;
    if (chip->ops.enable)
        chip->ops.enable(irq);
    return 0;
}

/**
 * irq_chip_disable - Disable an interrupt line through the chip.
 */
int irq_chip_disable(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return -19;
    if (chip->ops.disable)
        chip->ops.disable(irq);
    return 0;
}

/**
 * irq_chip_set_affinity - Set CPU affinity for an interrupt.
 */
int irq_chip_set_affinity(uint32_t irq, uint64_t affinity_mask)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return -19;
    if (!chip->ops.set_affinity)
        return -38; /* -ENOSYS */
    return chip->ops.set_affinity(irq, affinity_mask);
}

/**
 * irq_chip_set_type - Set trigger type for an interrupt.
 */
int irq_chip_set_type(uint32_t irq, uint32_t type)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return -19;
    if (!chip->ops.set_type)
        return -38;
    return chip->ops.set_type(irq, type);
}

/**
 * irq_chip_startup - Start up an interrupt line.
 */
int irq_chip_startup(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return -19;
    if (chip->ops.startup)
        return chip->ops.startup(irq);
    /* Default startup: unmask */
    if (chip->ops.unmask)
        chip->ops.unmask(irq);
    return 0;
}

/**
 * irq_chip_shutdown - Shut down an interrupt line.
 */
void irq_chip_shutdown(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return;
    if (chip->ops.shutdown)
        chip->ops.shutdown(irq);
    else if (chip->ops.mask)
        chip->ops.mask(irq);
}

/**
 * irq_chip_get_name - Get the name of the chip handling an IRQ.
 */
const char *irq_chip_get_name(uint32_t irq)
{
    irq_chip_t *chip = irq_chip_get(irq);
    if (!chip)
        return "none";
    return chip->name;
}

/**
 * irq_chip_dump - Dump all registered IRQ chips.
 */
void irq_chip_dump(void)
{
    uint32_t i;

    pr_info("irq_chip: %u chips registered:", g_irq_chips.count);
    for (i = 0; i < g_irq_chips.count; i++) {
        irq_chip_t *chip = &g_irq_chips.chips[i];
        if (!chip->active)
            continue;
        pr_info("  [%u] '%s': IRQs %u-%u flags=0x%x",
                i, chip->name, chip->irq_base,
                chip->irq_base + chip->irq_count - 1, chip->flags);
    }
}

uint32_t irq_chip_get_count(void)
{
    return g_irq_chips.count;
}
