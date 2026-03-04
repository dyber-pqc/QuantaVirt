/* ===========================================================================
 * QuantaVirt Hypervisor - I/O APIC Header
 * File: boot/include/boot/ioapic.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-layer I/O APIC driver for external interrupt routing.
 * Uses boot_ioapic_* prefix to avoid conflicts with the hypervisor layer.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_IOAPIC_H
#define QUANTAVIRT_BOOT_IOAPIC_H

#include <boot/types.h>

/* Maximum I/O APIC instances supported */
#define BOOT_IOAPIC_MAX_INSTANCES   8

/* ===========================================================================
 * Public Functions
 * ===========================================================================
 */

/**
 * Initialize a single I/O APIC.
 * Reads version/max entries, masks all redirection entries.
 *
 * @param id         I/O APIC ID (from ACPI MADT)
 * @param phys_addr  MMIO base physical address
 * @param gsi_base   First GSI routed through this I/O APIC
 * @return 0 on success, negative on error
 */
int boot_ioapic_init(uint8_t id, uint64_t phys_addr, uint32_t gsi_base);

/**
 * Route a GSI to a specific interrupt vector on a target APIC.
 *
 * @param gsi            Global System Interrupt number
 * @param vector         IDT vector number
 * @param dest_apic_id   Target Local APIC ID
 * @param level_trigger  true for level-triggered, false for edge-triggered
 * @param active_low     true for active-low polarity, false for active-high
 * @return 0 on success, negative on error
 */
int boot_ioapic_set_irq(uint32_t gsi, uint8_t vector, uint8_t dest_apic_id,
                         bool level_trigger, bool active_low);

/**
 * Mask (disable) a GSI.
 * @param gsi  Global System Interrupt number
 * @return 0 on success, negative on error
 */
int boot_ioapic_mask(uint32_t gsi);

/**
 * Unmask (enable) a GSI.
 * @param gsi  Global System Interrupt number
 * @return 0 on success, negative on error
 */
int boot_ioapic_unmask(uint32_t gsi);

/**
 * Get the number of initialized I/O APICs.
 * @return Count of initialized I/O APIC instances
 */
uint32_t boot_ioapic_get_count(void);

#endif /* QUANTAVIRT_BOOT_IOAPIC_H */
