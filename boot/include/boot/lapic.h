/* ===========================================================================
 * QuantaVirt Hypervisor - Local APIC Header
 * File: boot/include/boot/lapic.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-layer Local APIC driver for interrupt routing and IPI support.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_LAPIC_H
#define QUANTAVIRT_BOOT_LAPIC_H

#include <boot/types.h>

/* ===========================================================================
 * Local APIC Register Offsets (memory-mapped)
 * ===========================================================================
 */

#define LAPIC_REG_ID            0x020   /* Local APIC ID */
#define LAPIC_REG_VERSION       0x030   /* Local APIC Version */
#define LAPIC_REG_TPR           0x080   /* Task Priority Register */
#define LAPIC_REG_APR           0x090   /* Arbitration Priority Register */
#define LAPIC_REG_PPR           0x0A0   /* Processor Priority Register */
#define LAPIC_REG_EOI           0x0B0   /* End of Interrupt */
#define LAPIC_REG_RRD           0x0C0   /* Remote Read Register */
#define LAPIC_REG_LDR           0x0D0   /* Logical Destination Register */
#define LAPIC_REG_DFR           0x0E0   /* Destination Format Register */
#define LAPIC_REG_SVR           0x0F0   /* Spurious Interrupt Vector Register */
#define LAPIC_REG_ISR_BASE      0x100   /* In-Service Register (8 x 32-bit) */
#define LAPIC_REG_TMR_BASE      0x180   /* Trigger Mode Register */
#define LAPIC_REG_IRR_BASE      0x200   /* Interrupt Request Register */
#define LAPIC_REG_ESR           0x280   /* Error Status Register */
#define LAPIC_REG_ICR_LOW       0x300   /* Interrupt Command Register [31:0] */
#define LAPIC_REG_ICR_HIGH      0x310   /* Interrupt Command Register [63:32] */
#define LAPIC_REG_LVT_TIMER     0x320   /* LVT Timer Register */
#define LAPIC_REG_LVT_THERMAL   0x330   /* LVT Thermal Sensor Register */
#define LAPIC_REG_LVT_PERF      0x340   /* LVT Performance Counter Register */
#define LAPIC_REG_LVT_LINT0     0x350   /* LVT LINT0 Register */
#define LAPIC_REG_LVT_LINT1     0x360   /* LVT LINT1 Register */
#define LAPIC_REG_LVT_ERROR     0x370   /* LVT Error Register */
#define LAPIC_REG_TIMER_INIT    0x380   /* Timer Initial Count Register */
#define LAPIC_REG_TIMER_CURRENT 0x390   /* Timer Current Count Register */
#define LAPIC_REG_TIMER_DIVIDE  0x3E0   /* Timer Divide Configuration */

/* SVR bits */
#define LAPIC_SVR_ENABLE        (1 << 8)    /* APIC Software Enable */

/* ICR delivery modes */
#define LAPIC_ICR_FIXED         (0 << 8)
#define LAPIC_ICR_LOWEST        (1 << 8)
#define LAPIC_ICR_SMI           (2 << 8)
#define LAPIC_ICR_NMI           (4 << 8)
#define LAPIC_ICR_INIT          (5 << 8)
#define LAPIC_ICR_STARTUP       (6 << 8)

/* ICR destination modes */
#define LAPIC_ICR_DEST_PHYS     (0 << 11)
#define LAPIC_ICR_DEST_LOGIC    (1 << 11)

/* ICR levels */
#define LAPIC_ICR_DEASSERT      (0 << 14)
#define LAPIC_ICR_ASSERT        (1 << 14)

/* ICR trigger */
#define LAPIC_ICR_EDGE          (0 << 15)
#define LAPIC_ICR_LEVEL         (1 << 15)

/* ICR shorthand */
#define LAPIC_ICR_NO_SHORTHAND  (0 << 18)
#define LAPIC_ICR_SELF          (1 << 18)
#define LAPIC_ICR_ALL_INC_SELF  (2 << 18)
#define LAPIC_ICR_ALL_EXC_SELF  (3 << 18)

/* ICR status */
#define LAPIC_ICR_PENDING       (1 << 12)

/* LVT mask bit */
#define LAPIC_LVT_MASKED        (1 << 16)

/* Timer modes */
#define LAPIC_TIMER_ONESHOT     (0 << 17)
#define LAPIC_TIMER_PERIODIC    (1 << 17)
#define LAPIC_TIMER_TSC_DEADLINE (2 << 17)

/* Timer divider values */
#define LAPIC_TIMER_DIV_1       0x0B
#define LAPIC_TIMER_DIV_2       0x00
#define LAPIC_TIMER_DIV_4       0x01
#define LAPIC_TIMER_DIV_8       0x02
#define LAPIC_TIMER_DIV_16      0x03
#define LAPIC_TIMER_DIV_32      0x08
#define LAPIC_TIMER_DIV_64      0x09
#define LAPIC_TIMER_DIV_128     0x0A

/* ===========================================================================
 * Public Functions
 * ===========================================================================
 */

/**
 * Initialize the Local APIC on the BSP.
 * Enables the APIC, sets spurious vector, clears LVT entries.
 *
 * @param base_addr  Physical address of Local APIC (from ACPI MADT)
 * @return 0 on success, negative on error
 */
int lapic_init(uint64_t base_addr);

/**
 * Send End of Interrupt to the Local APIC.
 * Must be called at the end of every interrupt handler when using APIC.
 */
void lapic_eoi(void);

/**
 * Get the Local APIC ID of the current CPU.
 * @return APIC ID (bits [31:24] of the ID register)
 */
uint32_t lapic_get_id(void);

/**
 * Send an Inter-Processor Interrupt (IPI).
 *
 * @param target_apic_id  Destination APIC ID
 * @param vector          Interrupt vector
 */
void lapic_send_ipi(uint32_t target_apic_id, uint8_t vector);

/**
 * Send an INIT IPI to a target CPU.
 * @param target_apic_id  Destination APIC ID
 */
void lapic_send_init(uint32_t target_apic_id);

/**
 * Send a Startup IPI (SIPI) to a target CPU.
 * @param target_apic_id  Destination APIC ID
 * @param vector_page     Page-aligned start address / 4096 (8-bit)
 */
void lapic_send_sipi(uint32_t target_apic_id, uint8_t vector_page);

/**
 * Read a Local APIC register.
 * @param offset  Register offset (e.g., LAPIC_REG_ID)
 * @return Register value
 */
uint32_t lapic_read(uint32_t offset);

/**
 * Write a Local APIC register.
 * @param offset  Register offset
 * @param value   Value to write
 */
void lapic_write(uint32_t offset, uint32_t value);

/**
 * Check if the Local APIC has been initialized.
 * @return true if initialized
 */
bool lapic_is_initialized(void);

#endif /* QUANTAVIRT_BOOT_LAPIC_H */
