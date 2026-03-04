/* ===========================================================================
 * QuantaVirt Hypervisor - IRQ Management API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for interrupt request management, routing, and injection.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_IRQ_H
#define QUANTAVIRT_IRQ_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define IRQ_MAX_VECTORS     256
#define IRQ_MAX_GSIS        1024

/* IRQ types */
typedef enum {
    IRQ_TYPE_NONE       = 0,
    IRQ_TYPE_EDGE       = 1,    /* Edge-triggered */
    IRQ_TYPE_LEVEL      = 2,    /* Level-triggered */
    IRQ_TYPE_MSI        = 3,    /* Message Signaled Interrupt */
    IRQ_TYPE_MSI_X      = 4     /* MSI-X */
} irq_type_t;

/* ===========================================================================
 * IRQ Handler
 * ===========================================================================
 */

/**
 * IRQ handler callback.
 * @param irq   IRQ number
 * @param data  Opaque data passed at registration
 * @return      0 if handled, negative if not
 */
typedef int (*irq_handler_t)(uint32_t irq, void *data);

/* ===========================================================================
 * IRQ Subsystem Lifecycle
 * ===========================================================================
 */

/**
 * Initialize the IRQ subsystem.
 * @return  0 on success
 */
int irq_init(void);

/**
 * Shut down the IRQ subsystem.
 */
void irq_shutdown(void);

/* ===========================================================================
 * I/O APIC Setup
 * ===========================================================================
 */

/**
 * Initialize an I/O APIC.
 * @param id        I/O APIC ID
 * @param base_addr MMIO base address
 * @param gsi_base  First GSI routed through this I/O APIC
 * @return          0 on success
 */
int irq_setup_ioapic(uint8_t id, phys_addr_t base_addr, uint32_t gsi_base);

/* ===========================================================================
 * IRQ Registration
 * ===========================================================================
 */

/**
 * Register an IRQ handler.
 * @param irq      IRQ number
 * @param handler  Handler function
 * @param data     Opaque data for the handler
 * @param name     Descriptive name
 * @return         0 on success
 */
int irq_request(uint32_t irq, irq_handler_t handler, void *data,
                const char *name);

/**
 * Unregister an IRQ handler.
 * @param irq   IRQ number
 * @param data  Data pointer used during registration (for disambiguation)
 */
void irq_free(uint32_t irq, void *data);

/* ===========================================================================
 * IRQ Enable / Disable
 * ===========================================================================
 */

/**
 * Enable a specific IRQ line.
 */
void irq_enable(uint32_t irq);

/**
 * Disable a specific IRQ line.
 */
void irq_disable(uint32_t irq);

/**
 * Disable all interrupts on the local CPU, returning previous state.
 * @return  Flags value to pass to irq_restore()
 */
unsigned long irq_save(void);

/**
 * Restore interrupt state from irq_save().
 * @param flags  Value returned by irq_save()
 */
void irq_restore(unsigned long flags);

/* ===========================================================================
 * IRQ Routing (for virtual machines)
 * ===========================================================================
 */

/**
 * Route a GSI to a specific vCPU and vector.
 * @param vm_id   VM identifier
 * @param gsi     Guest GSI number
 * @param vcpu_id Target vCPU
 * @param vector  Target vector
 * @return        0 on success
 */
int irq_set_route(uint32_t vm_id, uint32_t gsi,
                  uint32_t vcpu_id, uint8_t vector);

/**
 * Signal an IRQ into a virtual machine.
 * @param vm_id  VM identifier
 * @param irq    IRQ number
 * @param level  1 = assert, 0 = deassert
 * @return       0 on success
 */
int irq_signal(uint32_t vm_id, uint32_t irq, int level);

#endif /* QUANTAVIRT_IRQ_H */
