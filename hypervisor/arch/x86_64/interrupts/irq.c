// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - IRQ Management Framework
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Central interrupt request management for the hypervisor. Provides a
 * registration/dispatch framework that sits between the low-level IDT
 * stubs and the device-specific interrupt handlers. Supports shared
 * IRQ lines, per-IRQ statistics, and IRQ enable/disable control.
 *
 * Reference: Intel SDM Volume 3A, Chapter 10 - APIC
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <quantavirt/irq.h>
#include <asm/x86_64/cpu.h>
#include "idt.h"

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define IRQ_NAME_MAX            32
#define IRQ_SHARED_MAX          8   /* Max handlers per shared IRQ */

#define IRQ_FLAG_SHARED         (1U << 0)
#define IRQ_FLAG_EDGE           (1U << 1)
#define IRQ_FLAG_LEVEL          (1U << 2)
#define IRQ_FLAG_DISABLED       (1U << 3)

/* Local APIC EOI register (memory-mapped) */
#define LAPIC_EOI_ADDR          0xFEE000B0ULL

/* ===========================================================================
 * IRQ Handler Descriptor
 * =========================================================================== */

typedef struct irq_action {
    irq_handler_t       handler;    /* Handler callback */
    void               *dev_id;     /* Opaque device identifier */
    char                name[IRQ_NAME_MAX];
    uint32_t            flags;
    struct irq_action  *next;       /* For shared IRQ chains */
} irq_action_t;

/* ===========================================================================
 * Per-IRQ Descriptor
 * =========================================================================== */

typedef struct {
    irq_action_t   *action_list;    /* Head of handler chain */
    uint64_t        count;          /* Total interrupt count */
    uint64_t        last_tsc;       /* TSC of last trigger */
    uint32_t        flags;          /* IRQ_FLAG_* */
    uint8_t         vector;         /* IDT vector for this IRQ */
    uint8_t         active;         /* Currently being serviced */
    uint8_t         handler_count;  /* Number of registered handlers */
} irq_desc_t;

/* ===========================================================================
 * Global IRQ Table
 * =========================================================================== */

static irq_desc_t irq_descs[IRQ_MAX_VECTORS];
static bool irq_subsystem_initialized;

/* IRQ statistics */
static uint64_t irq_total_count;
static uint64_t irq_spurious_count;

/* ===========================================================================
 * Local APIC EOI
 * =========================================================================== */

/**
 * lapic_send_eoi - Send End-of-Interrupt to the Local APIC
 *
 * Must be called at the end of every interrupt handler for APIC-routed
 * interrupts. Writing any value to the EOI register signals completion.
 */
static inline void lapic_send_eoi(void)
{
    mmio_write32((volatile void *)LAPIC_EOI_ADDR, 0);
}

/* ===========================================================================
 * IRQ Dispatch (called from IDT handler registration)
 * =========================================================================== */

/**
 * irq_dispatch_handler - Dispatch an IRQ to all registered handlers
 * @vector: IDT vector number
 * @error_code: Error code (unused for IRQs, always 0)
 * @frame: Interrupt frame pointer
 *
 * This is registered as the IDT handler for hardware IRQ vectors.
 * It walks the action chain for the IRQ and calls each handler.
 */
static void irq_dispatch_handler(uint8_t vector, uint64_t error_code,
                                  void *frame)
{
    irq_desc_t *desc;
    irq_action_t *action;
    int handled = 0;

    (void)error_code;
    (void)frame;

    if (vector >= IRQ_MAX_VECTORS) {
        irq_spurious_count++;
        lapic_send_eoi();
        return;
    }

    desc = &irq_descs[vector];
    desc->count++;
    desc->last_tsc = rdtsc();
    desc->active = 1;
    irq_total_count++;

    /* Walk the handler chain */
    action = desc->action_list;
    while (action) {
        if (action->handler) {
            int ret = action->handler(vector, action->dev_id);
            if (ret == 0)
                handled++;
        }
        action = action->next;
    }

    desc->active = 0;

    if (!handled) {
        irq_spurious_count++;
        pr_debug("IRQ: spurious interrupt on vector %u\n", vector);
    }

    /* Send EOI to Local APIC */
    lapic_send_eoi();
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * irq_init - Initialize the IRQ management subsystem
 *
 * Clears all IRQ descriptors and registers the dispatch handler for
 * hardware IRQ vectors (32-47) and hypervisor vectors.
 *
 * Returns 0 on success.
 */
int irq_init(void)
{
    uint32_t i;

    if (irq_subsystem_initialized) {
        pr_warn("IRQ: subsystem already initialized\n");
        return -EALREADY;
    }

    pr_info("IRQ: initializing IRQ management subsystem\n");

    /* Zero all descriptors */
    memset(irq_descs, 0, sizeof(irq_descs));
    irq_total_count = 0;
    irq_spurious_count = 0;

    /* Set up vector mapping for hardware IRQs 32-47 */
    for (i = 32; i <= 47; i++) {
        irq_descs[i].vector = (uint8_t)i;
        irq_descs[i].flags = IRQ_FLAG_EDGE;
    }

    /* Register our dispatch handler for all IRQ vectors */
    for (i = 32; i <= 47; i++) {
        int ret = idt_register_handler((uint8_t)i, irq_dispatch_handler);
        if (ret != 0 && ret != -EBUSY) {
            pr_err("IRQ: failed to register dispatch for vector %u: %d\n",
                   i, ret);
        }
    }

    irq_subsystem_initialized = true;
    pr_info("IRQ: subsystem initialized, vectors 32-47 active\n");

    return 0;
}

/**
 * irq_shutdown - Tear down the IRQ subsystem
 *
 * Unregisters all handlers and resets state.
 */
void irq_shutdown(void)
{
    uint32_t i;

    pr_info("IRQ: shutting down IRQ subsystem\n");

    /* Unregister all IDT handlers */
    for (i = 32; i <= 47; i++)
        idt_unregister_handler((uint8_t)i);

    /* Free all action chains */
    for (i = 0; i < IRQ_MAX_VECTORS; i++) {
        irq_action_t *action = irq_descs[i].action_list;
        while (action) {
            irq_action_t *next = action->next;
            kfree(action);
            action = next;
        }
        irq_descs[i].action_list = NULL;
    }

    irq_subsystem_initialized = false;
}

/* ===========================================================================
 * Public API: Handler Registration
 * =========================================================================== */

/**
 * irq_request - Register an IRQ handler
 * @irq:     IRQ number (vector)
 * @handler: Handler callback
 * @data:    Opaque device data
 * @name:    Descriptive name for this handler
 *
 * If another handler is already registered for this IRQ, the new handler
 * is chained (shared IRQ). Both the existing and new handlers must have
 * been registered with the same vector.
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_request(uint32_t irq, irq_handler_t handler, void *data,
                const char *name)
{
    irq_desc_t *desc;
    irq_action_t *action;
    irq_action_t *tail;
    unsigned long flags;

    if (!handler)
        return -EINVAL;

    if (irq >= IRQ_MAX_VECTORS)
        return -EINVAL;

    if (!irq_subsystem_initialized)
        return -EAGAIN;

    desc = &irq_descs[irq];

    /* Check shared IRQ limit */
    if (desc->handler_count >= IRQ_SHARED_MAX) {
        pr_err("IRQ: vector %u has too many shared handlers (max %u)\n",
               irq, IRQ_SHARED_MAX);
        return -ENOSPC;
    }

    /* Allocate action descriptor */
    action = kzalloc(sizeof(*action));
    if (!action)
        return -ENOMEM;

    action->handler = handler;
    action->dev_id = data;
    action->next = NULL;
    action->flags = 0;

    /* Copy name */
    if (name) {
        size_t len = 0;
        while (name[len] && len < IRQ_NAME_MAX - 1)
            len++;
        memcpy(action->name, name, len);
        action->name[len] = '\0';
    }

    /* Insert into action chain (append to tail for ordering) */
    flags = irq_save();

    if (desc->action_list == NULL) {
        desc->action_list = action;
    } else {
        tail = desc->action_list;
        while (tail->next)
            tail = tail->next;
        tail->next = action;
        desc->flags |= IRQ_FLAG_SHARED;
    }

    desc->handler_count++;
    desc->vector = (uint8_t)irq;

    irq_restore(flags);

    pr_info("IRQ: registered handler '%s' for vector %u (total: %u)\n",
            action->name, irq, desc->handler_count);

    return 0;
}

/**
 * irq_free - Unregister an IRQ handler
 * @irq:  IRQ number (vector)
 * @data: Device data used during registration (for matching)
 *
 * Removes the handler matching the given dev_id from the chain.
 */
void irq_free(uint32_t irq, void *data)
{
    irq_desc_t *desc;
    irq_action_t *action, *prev;
    unsigned long flags;

    if (irq >= IRQ_MAX_VECTORS)
        return;

    desc = &irq_descs[irq];

    flags = irq_save();

    prev = NULL;
    action = desc->action_list;

    while (action) {
        if (action->dev_id == data) {
            /* Unlink from chain */
            if (prev)
                prev->next = action->next;
            else
                desc->action_list = action->next;

            desc->handler_count--;

            if (desc->handler_count <= 1)
                desc->flags &= ~IRQ_FLAG_SHARED;

            irq_restore(flags);

            pr_info("IRQ: unregistered handler '%s' from vector %u\n",
                    action->name, irq);
            kfree(action);
            return;
        }

        prev = action;
        action = action->next;
    }

    irq_restore(flags);
    pr_warn("IRQ: handler with dev_id %p not found on vector %u\n", data, irq);
}

/* ===========================================================================
 * Public API: Enable / Disable
 * =========================================================================== */

/**
 * irq_enable - Enable a specific IRQ vector
 * @irq: IRQ vector
 */
void irq_enable(uint32_t irq)
{
    if (irq >= IRQ_MAX_VECTORS)
        return;

    irq_descs[irq].flags &= ~IRQ_FLAG_DISABLED;
    pr_debug("IRQ: enabled vector %u\n", irq);
}

/**
 * irq_disable - Disable a specific IRQ vector
 * @irq: IRQ vector
 */
void irq_disable(uint32_t irq)
{
    if (irq >= IRQ_MAX_VECTORS)
        return;

    irq_descs[irq].flags |= IRQ_FLAG_DISABLED;
    pr_debug("IRQ: disabled vector %u\n", irq);
}

/**
 * irq_save - Disable local interrupts and return previous RFLAGS
 *
 * Returns the previous RFLAGS value for restoration via irq_restore().
 */
unsigned long irq_save(void)
{
    unsigned long flags = read_rflags();
    cpu_disable_interrupts();
    return flags;
}

/**
 * irq_restore - Restore interrupt state from irq_save()
 * @flags: Value returned by irq_save()
 */
void irq_restore(unsigned long flags)
{
    if (flags & (1UL << 9))     /* IF bit in RFLAGS */
        cpu_enable_interrupts();
}

/* ===========================================================================
 * Statistics
 * =========================================================================== */

/**
 * irq_get_stats - Get statistics for a specific IRQ
 * @irq:   IRQ vector
 * @count: Output: total interrupt count
 * @name:  Output: name of first handler (may be NULL)
 *
 * Returns 0 on success, -EINVAL for bad vector.
 */
int irq_get_stats(uint32_t irq, uint64_t *count, const char **name)
{
    const irq_desc_t *desc;

    if (irq >= IRQ_MAX_VECTORS)
        return -EINVAL;

    desc = &irq_descs[irq];

    if (count)
        *count = desc->count;

    if (name) {
        if (desc->action_list)
            *name = desc->action_list->name;
        else
            *name = "(none)";
    }

    return 0;
}

/**
 * irq_dump_stats - Print IRQ statistics for all active vectors
 */
void irq_dump_stats(void)
{
    uint32_t i;

    pr_info("IRQ: interrupt statistics (total=%llu, spurious=%llu)\n",
            irq_total_count, irq_spurious_count);
    pr_info("IRQ: %-6s %-12s %-8s %-32s\n",
            "Vector", "Count", "Shared", "Name");

    for (i = 0; i < IRQ_MAX_VECTORS; i++) {
        const irq_desc_t *desc = &irq_descs[i];

        if (desc->count == 0 && desc->action_list == NULL)
            continue;

        pr_info("IRQ: %-6u %-12llu %-8s ",
                i, desc->count,
                (desc->flags & IRQ_FLAG_SHARED) ? "yes" : "no");

        /* Print all handler names in the chain */
        if (desc->action_list) {
            const irq_action_t *a = desc->action_list;
            while (a) {
                pr_info("%s%s", a->name, a->next ? ", " : "");
                a = a->next;
            }
        } else {
            pr_info("(no handler)");
        }
        pr_info("\n");
    }
}

/**
 * irq_get_total_count - Return total number of interrupts serviced
 */
uint64_t irq_get_total_count(void)
{
    return irq_total_count;
}

/**
 * irq_get_spurious_count - Return number of spurious interrupts
 */
uint64_t irq_get_spurious_count(void)
{
    return irq_spurious_count;
}

/**
 * irq_is_pending - Check if an IRQ is currently being serviced
 * @irq: IRQ vector
 */
bool irq_is_pending(uint32_t irq)
{
    if (irq >= IRQ_MAX_VECTORS)
        return false;
    return irq_descs[irq].active != 0;
}
