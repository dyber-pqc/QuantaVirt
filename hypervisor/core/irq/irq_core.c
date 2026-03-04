/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Core IRQ Management
 *
 * Manages hardware interrupt descriptors, handler registration, and
 * per-IRQ enable/disable/masking. Provides a unified interface over
 * platform-specific interrupt controllers (LAPIC, IOAPIC, MSI).
 *
 * Supports dynamic IRQ allocation for >256 IRQs to accommodate
 * MSI-X vectors and virtual interrupt sources.
 *
 * Thread Safety:
 *   Each IRQ descriptor has its own spinlock. The global descriptor
 *   table is protected by a separate allocation lock.
 */

#include <quantavirt/types.h>
#include <quantavirt/spinlock.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * IRQ Constants
 * =========================================================================== */

#define IRQ_MAX                 1024    /* Maximum IRQ numbers */
#define IRQ_DYNAMIC_BASE        256     /* Dynamic allocation starts here */
#define IRQ_NAME_MAX            32
#define IRQ_MAX_ACTIONS         8       /* Max chained handlers per IRQ */

/* IRQ descriptor flags */
#define IRQF_SHARED             BIT(0)  /* IRQ is shared between devices */
#define IRQF_TRIGGER_EDGE       BIT(1)  /* Edge-triggered */
#define IRQF_TRIGGER_LEVEL      BIT(2)  /* Level-triggered */
#define IRQF_MASKED             BIT(3)  /* Currently masked */
#define IRQF_DISABLED           BIT(4)  /* Disabled by software */
#define IRQF_IN_PROGRESS        BIT(5)  /* Handler currently executing */
#define IRQF_ALLOCATED          BIT(6)  /* Slot is allocated */
#define IRQF_PER_CPU            BIT(7)  /* Per-CPU IRQ (e.g., LAPIC timer) */

/* IRQ return values from handlers */
#define IRQ_NONE                0       /* Not handled */
#define IRQ_HANDLED             1       /* Handled successfully */
#define IRQ_WAKE_THREAD         2       /* Handled, wake threaded handler */

/* Errno values */
#define EINVAL                  22
#define ENOMEM                  12
#define ENOSPC                  28
#define ENOENT                  2
#define EBUSY                   16
#define EEXIST                  17

#define GFP_KERNEL              0

/* ===========================================================================
 * IRQ Types
 * =========================================================================== */

/* IRQ handler callback: returns IRQ_NONE, IRQ_HANDLED, or IRQ_WAKE_THREAD */
typedef int (*irq_handler_t)(uint32_t irq, void *dev_id);

/* IRQ chip forward declaration */
typedef struct irq_chip {
    const char *name;
    void (*mask)(uint32_t irq, void *chip_data);
    void (*unmask)(uint32_t irq, void *chip_data);
    void (*ack)(uint32_t irq, void *chip_data);
    void (*eoi)(uint32_t irq, void *chip_data);
    void (*set_affinity)(uint32_t irq, uint32_t cpu_mask, void *chip_data);
} irq_chip_t;

/* Individual action (handler) chained on an IRQ line */
typedef struct irq_action {
    irq_handler_t       handler;
    void                *dev_id;
    char                name[IRQ_NAME_MAX];
    uint32_t            flags;
    bool                active;
} irq_action_t;

/* spinlock_t is provided by <quantavirt/spinlock.h> */

/* Per-IRQ descriptor */
typedef struct irq_desc {
    uint32_t            irq;            /* IRQ number */
    char                name[IRQ_NAME_MAX];
    uint32_t            flags;          /* IRQF_* flags */
    irq_action_t        actions[IRQ_MAX_ACTIONS];
    uint32_t            action_count;
    irq_chip_t          *chip;          /* Associated IRQ chip */
    void                *chip_data;     /* Chip-private data */
    uint32_t            depth;          /* Disable depth (nesting counter) */
    uint64_t            count;          /* Total times fired */
    uint64_t            unhandled;      /* Times no handler claimed it */
    uint32_t            affinity;       /* CPU affinity mask */
    spinlock_t          lock;
} irq_desc_t;

/* Global IRQ subsystem state */
typedef struct irq_core_state {
    irq_desc_t          descs[IRQ_MAX];
    uint32_t            nr_allocated;
    uint32_t            next_dynamic;   /* Next free dynamic IRQ */
    spinlock_t          alloc_lock;     /* Protects allocation */
    bool                initialized;
} irq_core_state_t;

static irq_core_state_t g_irq;

/* ===========================================================================
 * External Dependencies
 * =========================================================================== */

extern void *_kzalloc(size_t size);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *ptr);
/* spinlock functions declared in <quantavirt/spinlock.h> */
extern size_t qv_strlcpy(char *dst, const char *src, size_t size);
extern void *qv_memset(void *s, int c, size_t n);

/* ===========================================================================
 * Initialization
 * =========================================================================== */

/**
 * irq_core_init - Initialize the IRQ management subsystem
 *
 * Allocates and zeroes all IRQ descriptors. Must be called once
 * during hypervisor startup, before any IRQ registration.
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_core_init(void)
{
    uint32_t i, j;

    if (g_irq.initialized)
        return -EEXIST;

    qv_memset(&g_irq, 0, sizeof(g_irq));

    for (i = 0; i < IRQ_MAX; i++) {
        irq_desc_t *desc = &g_irq.descs[i];

        desc->irq = i;
        desc->flags = 0;
        desc->action_count = 0;
        desc->chip = NULL;
        desc->chip_data = NULL;
        desc->depth = 1; /* Start disabled (depth=1 means disabled) */
        desc->count = 0;
        desc->unhandled = 0;
        desc->affinity = 0xFFFFFFFF; /* All CPUs */
        spinlock_init(&desc->lock);

        for (j = 0; j < IRQ_MAX_ACTIONS; j++)
            desc->actions[j].active = false;
    }

    g_irq.next_dynamic = IRQ_DYNAMIC_BASE;
    g_irq.nr_allocated = 0;
    spinlock_init(&g_irq.alloc_lock);
    g_irq.initialized = true;

    pr_info("irq: core initialized (%u IRQs, dynamic base %u)",
            IRQ_MAX, IRQ_DYNAMIC_BASE);
    return 0;
}

/* ===========================================================================
 * IRQ Allocation
 * =========================================================================== */

/**
 * irq_alloc - Dynamically allocate an IRQ number
 *
 * Finds the next available IRQ in the dynamic range (>= 256).
 * Used for MSI/MSI-X vectors and virtual interrupt sources.
 *
 * Returns the allocated IRQ number (>= 0), or negative errno.
 */
int irq_alloc(void)
{
    uint32_t irq;

    if (!g_irq.initialized)
        return -EINVAL;

    spinlock_lock(&g_irq.alloc_lock);

    irq = g_irq.next_dynamic;
    while (irq < IRQ_MAX && (g_irq.descs[irq].flags & IRQF_ALLOCATED))
        irq++;

    if (irq >= IRQ_MAX) {
        spinlock_unlock(&g_irq.alloc_lock);
        return -ENOSPC;
    }

    g_irq.descs[irq].flags |= IRQF_ALLOCATED;
    g_irq.descs[irq].depth = 1; /* Disabled by default */
    g_irq.nr_allocated++;
    g_irq.next_dynamic = irq + 1;

    spinlock_unlock(&g_irq.alloc_lock);

    return (int)irq;
}

/**
 * irq_alloc_range - Allocate a contiguous range of IRQ numbers
 * @count: Number of IRQs to allocate
 *
 * Returns the first IRQ number in the range, or negative errno.
 */
int irq_alloc_range(uint32_t count)
{
    uint32_t start, i;
    bool found;

    if (!g_irq.initialized || count == 0)
        return -EINVAL;

    spinlock_lock(&g_irq.alloc_lock);

    /* Scan for a contiguous free range */
    for (start = IRQ_DYNAMIC_BASE; start + count <= IRQ_MAX; start++) {
        found = true;
        for (i = 0; i < count; i++) {
            if (g_irq.descs[start + i].flags & IRQF_ALLOCATED) {
                found = false;
                start = start + i; /* Skip ahead */
                break;
            }
        }

        if (found) {
            /* Allocate the range */
            for (i = 0; i < count; i++) {
                g_irq.descs[start + i].flags |= IRQF_ALLOCATED;
                g_irq.descs[start + i].depth = 1;
            }
            g_irq.nr_allocated += count;
            spinlock_unlock(&g_irq.alloc_lock);
            return (int)start;
        }
    }

    spinlock_unlock(&g_irq.alloc_lock);
    return -ENOSPC;
}

/**
 * irq_free - Release a dynamically allocated IRQ number
 * @irq: IRQ number to free
 *
 * Removes all handlers and releases the IRQ number.
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_free(uint32_t irq)
{
    irq_desc_t *desc;
    uint32_t j;

    if (irq >= IRQ_MAX)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&g_irq.alloc_lock);
    spinlock_lock(&desc->lock);

    if (!(desc->flags & IRQF_ALLOCATED)) {
        spinlock_unlock(&desc->lock);
        spinlock_unlock(&g_irq.alloc_lock);
        return -ENOENT;
    }

    /* Remove all handlers */
    for (j = 0; j < IRQ_MAX_ACTIONS; j++)
        desc->actions[j].active = false;
    desc->action_count = 0;

    desc->flags = 0;
    desc->depth = 1;
    desc->chip = NULL;
    desc->chip_data = NULL;
    desc->name[0] = '\0';
    g_irq.nr_allocated--;

    /* Update next_dynamic for faster future allocations */
    if (irq < g_irq.next_dynamic)
        g_irq.next_dynamic = irq;

    spinlock_unlock(&desc->lock);
    spinlock_unlock(&g_irq.alloc_lock);

    return 0;
}

/* ===========================================================================
 * Handler Registration
 * =========================================================================== */

/**
 * irq_set_handler - Install an interrupt handler on an IRQ line
 * @irq: IRQ number
 * @handler: Handler function
 * @flags: IRQF_* flags (IRQF_SHARED for shared lines)
 * @name: Human-readable name (for debugging)
 * @dev_id: Device-specific identifier (required for shared IRQs)
 *
 * Multiple handlers can be chained on a shared IRQ line.
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_set_handler(uint32_t irq, irq_handler_t handler, uint32_t flags,
                    const char *name, void *dev_id)
{
    irq_desc_t *desc;
    irq_action_t *action;
    uint32_t i;

    if (irq >= IRQ_MAX || !handler)
        return -EINVAL;

    /* Shared IRQs require a dev_id for identification */
    if ((flags & IRQF_SHARED) && !dev_id)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&desc->lock);

    /* Check for sharing conflicts */
    if (desc->action_count > 0 && !(flags & IRQF_SHARED)) {
        spinlock_unlock(&desc->lock);
        return -EBUSY;
    }

    if (desc->action_count > 0 && !(desc->flags & IRQF_SHARED)) {
        spinlock_unlock(&desc->lock);
        return -EBUSY;
    }

    /* Find a free action slot */
    action = NULL;
    for (i = 0; i < IRQ_MAX_ACTIONS; i++) {
        if (!desc->actions[i].active) {
            action = &desc->actions[i];
            break;
        }
    }

    if (!action) {
        spinlock_unlock(&desc->lock);
        return -ENOSPC;
    }

    action->handler = handler;
    action->dev_id = dev_id;
    action->flags = flags;
    action->active = true;
    if (name)
        qv_strlcpy(action->name, name, IRQ_NAME_MAX);
    else
        action->name[0] = '\0';

    desc->action_count++;
    desc->flags |= IRQF_ALLOCATED;
    if (flags & IRQF_SHARED)
        desc->flags |= IRQF_SHARED;

    /* Copy the first handler's name to the descriptor */
    if (desc->action_count == 1 && name)
        qv_strlcpy(desc->name, name, IRQ_NAME_MAX);

    spinlock_unlock(&desc->lock);
    return 0;
}

/**
 * irq_remove_handler - Remove a specific handler from an IRQ line
 * @irq: IRQ number
 * @dev_id: Device identifier used during registration
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_remove_handler(uint32_t irq, void *dev_id)
{
    irq_desc_t *desc;
    uint32_t i;

    if (irq >= IRQ_MAX)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&desc->lock);

    for (i = 0; i < IRQ_MAX_ACTIONS; i++) {
        if (desc->actions[i].active && desc->actions[i].dev_id == dev_id) {
            desc->actions[i].active = false;
            desc->action_count--;

            /* If no more handlers, clear shared flag */
            if (desc->action_count == 0)
                desc->flags &= ~IRQF_SHARED;

            spinlock_unlock(&desc->lock);
            return 0;
        }
    }

    spinlock_unlock(&desc->lock);
    return -ENOENT;
}

/* ===========================================================================
 * IRQ Enable / Disable
 * =========================================================================== */

/**
 * irq_enable - Enable an IRQ line
 * @irq: IRQ number
 *
 * Decrements the disable depth. When it reaches 0, the IRQ is
 * unmasked via the chip's unmask operation.
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_enable(uint32_t irq)
{
    irq_desc_t *desc;

    if (irq >= IRQ_MAX)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&desc->lock);

    if (desc->depth == 0) {
        spinlock_unlock(&desc->lock);
        return 0; /* Already enabled */
    }

    desc->depth--;

    if (desc->depth == 0) {
        desc->flags &= ~IRQF_DISABLED;

        /* Unmask via chip if available */
        if (desc->chip && desc->chip->unmask)
            desc->chip->unmask(irq, desc->chip_data);
    }

    spinlock_unlock(&desc->lock);
    return 0;
}

/**
 * irq_disable - Disable an IRQ line
 * @irq: IRQ number
 *
 * Increments the disable depth. On first disable, masks the IRQ
 * via the chip's mask operation.
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_disable(uint32_t irq)
{
    irq_desc_t *desc;

    if (irq >= IRQ_MAX)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&desc->lock);

    if (desc->depth == 0) {
        desc->flags |= IRQF_DISABLED;

        /* Mask via chip if available */
        if (desc->chip && desc->chip->mask)
            desc->chip->mask(irq, desc->chip_data);
    }

    desc->depth++;

    spinlock_unlock(&desc->lock);
    return 0;
}

/**
 * irq_set_chip - Associate an IRQ chip with an IRQ line
 * @irq: IRQ number
 * @chip: IRQ chip to associate
 * @chip_data: Chip-specific data (e.g., IOAPIC pin number)
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_set_chip(uint32_t irq, irq_chip_t *chip, void *chip_data)
{
    irq_desc_t *desc;

    if (irq >= IRQ_MAX)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&desc->lock);
    desc->chip = chip;
    desc->chip_data = chip_data;
    spinlock_unlock(&desc->lock);

    return 0;
}

/**
 * irq_set_affinity - Set CPU affinity for an IRQ
 * @irq: IRQ number
 * @cpu_mask: Bitmask of target CPUs
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_set_affinity(uint32_t irq, uint32_t cpu_mask)
{
    irq_desc_t *desc;

    if (irq >= IRQ_MAX || cpu_mask == 0)
        return -EINVAL;

    desc = &g_irq.descs[irq];

    spinlock_lock(&desc->lock);

    desc->affinity = cpu_mask;

    /* Notify chip for hardware reprogramming */
    if (desc->chip && desc->chip->set_affinity)
        desc->chip->set_affinity(irq, cpu_mask, desc->chip_data);

    spinlock_unlock(&desc->lock);
    return 0;
}

/* ===========================================================================
 * IRQ Dispatch
 * =========================================================================== */

/**
 * irq_handle - Main IRQ dispatch entry point
 * @irq: IRQ number that fired
 *
 * Called from the low-level interrupt vector handler. Invokes all
 * registered handlers, sends EOI via the chip, and tracks statistics.
 *
 * Returns IRQ_HANDLED if at least one handler claimed the interrupt,
 * IRQ_NONE otherwise.
 */
int irq_handle(uint32_t irq)
{
    irq_desc_t *desc;
    int result = IRQ_NONE;
    int ret;
    uint32_t i;

    if (irq >= IRQ_MAX)
        return IRQ_NONE;

    desc = &g_irq.descs[irq];

    /* Quick check: if disabled, just acknowledge and return */
    if (desc->flags & IRQF_DISABLED) {
        if (desc->chip && desc->chip->ack)
            desc->chip->ack(irq, desc->chip_data);
        return IRQ_NONE;
    }

    /* Acknowledge the interrupt at chip level */
    if (desc->chip && desc->chip->ack)
        desc->chip->ack(irq, desc->chip_data);

    desc->flags |= IRQF_IN_PROGRESS;
    desc->count++;

    /* Invoke all active handlers */
    for (i = 0; i < IRQ_MAX_ACTIONS; i++) {
        irq_action_t *action = &desc->actions[i];
        if (!action->active)
            continue;

        ret = action->handler(irq, action->dev_id);
        if (ret == IRQ_HANDLED || ret == IRQ_WAKE_THREAD)
            result = IRQ_HANDLED;
    }

    desc->flags &= ~IRQF_IN_PROGRESS;

    /* Send end-of-interrupt */
    if (desc->chip && desc->chip->eoi)
        desc->chip->eoi(irq, desc->chip_data);

    /* Track unhandled interrupts for debugging */
    if (result == IRQ_NONE)
        desc->unhandled++;

    return result;
}

/* ===========================================================================
 * Query and Statistics
 * =========================================================================== */

/**
 * irq_get_count - Get the total number of times an IRQ has fired
 * @irq: IRQ number
 */
uint64_t irq_get_count(uint32_t irq)
{
    if (irq >= IRQ_MAX)
        return 0;
    return g_irq.descs[irq].count;
}

/**
 * irq_get_unhandled - Get number of unhandled interrupts for an IRQ
 * @irq: IRQ number
 */
uint64_t irq_get_unhandled(uint32_t irq)
{
    if (irq >= IRQ_MAX)
        return 0;
    return g_irq.descs[irq].unhandled;
}

/**
 * irq_is_enabled - Check if an IRQ is currently enabled
 * @irq: IRQ number
 */
bool irq_is_enabled(uint32_t irq)
{
    if (irq >= IRQ_MAX)
        return false;
    return g_irq.descs[irq].depth == 0;
}

/**
 * irq_get_desc - Get a pointer to an IRQ descriptor (read-only access)
 * @irq: IRQ number
 *
 * Returns pointer to descriptor, or NULL if invalid.
 */
const irq_desc_t *irq_get_desc(uint32_t irq)
{
    if (irq >= IRQ_MAX)
        return NULL;
    return &g_irq.descs[irq];
}

/**
 * irq_get_allocated_count - Get number of allocated IRQs
 */
uint32_t irq_get_allocated_count(void)
{
    return g_irq.nr_allocated;
}

/**
 * irq_dump_stats - Log statistics for all active IRQs
 *
 * Useful for debugging interrupt storms or misrouted interrupts.
 */
void irq_dump_stats(void)
{
    uint32_t i;

    pr_info("irq: --- IRQ Statistics ---");
    for (i = 0; i < IRQ_MAX; i++) {
        irq_desc_t *desc = &g_irq.descs[i];
        if (desc->count == 0 && desc->action_count == 0)
            continue;

        pr_info("irq: IRQ %3u: count=%llu unhandled=%llu handlers=%u %s%s",
                i, desc->count, desc->unhandled, desc->action_count,
                desc->name[0] ? desc->name : "(unnamed)",
                (desc->flags & IRQF_DISABLED) ? " [disabled]" : "");
    }
}
