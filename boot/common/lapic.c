/* ===========================================================================
 * QuantaVirt Hypervisor - Boot-Layer Local APIC Driver
 * File: boot/common/lapic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Initializes the Local APIC on the BSP, provides EOI and IPI functions.
 * This is the boot-layer implementation; the hypervisor layer has its own.
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3A, Chapter 10: Advanced Programmable Interrupt Controller
 * ===========================================================================
 */

#include <boot/lapic.h>
#include <boot/print.h>
#include <boot/idt.h>

/* ===========================================================================
 * Local APIC MMIO Base
 * ===========================================================================
 */

static volatile uint32_t *g_lapic_base;
static bool g_lapic_initialized;

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

uint32_t lapic_read(uint32_t offset)
{
    return g_lapic_base[offset / 4];
}

void lapic_write(uint32_t offset, uint32_t value)
{
    g_lapic_base[offset / 4] = value;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

int lapic_init(uint64_t base_addr)
{
    uint32_t version, id, max_lvt;

    if (base_addr == 0) {
        kprintf("[LAPIC] ERROR: invalid base address 0\n");
        return -EINVAL;
    }

    /* Identity-mapped: virtual == physical (3-4GB mapped in entry.asm) */
    g_lapic_base = (volatile uint32_t *)(uintptr_t)base_addr;

    /* Read APIC ID and version */
    id = lapic_read(LAPIC_REG_ID) >> 24;
    version = lapic_read(LAPIC_REG_VERSION);
    max_lvt = ((version >> 16) & 0xFF) + 1;

    kprintf("[LAPIC] Base: 0x%lx, ID: %u, Version: 0x%x, Max LVT: %u\n",
            base_addr, id, version & 0xFF, max_lvt);

    /* Enable the APIC via Spurious Interrupt Vector Register:
     * - Set spurious vector to 0xFF
     * - Set bit 8 (APIC Software Enable) */
    lapic_write(LAPIC_REG_SVR,
                LAPIC_SVR_ENABLE | VECTOR_APIC_SPURIOUS);

    /* Clear the Task Priority Register to accept all interrupts */
    lapic_write(LAPIC_REG_TPR, 0);

    /* Mask all LVT entries */
    lapic_write(LAPIC_REG_LVT_TIMER, LAPIC_LVT_MASKED);
    if (max_lvt >= 4)
        lapic_write(LAPIC_REG_LVT_THERMAL, LAPIC_LVT_MASKED);
    if (max_lvt >= 5)
        lapic_write(LAPIC_REG_LVT_PERF, LAPIC_LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_LINT0, LAPIC_LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_LINT1, LAPIC_LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_ERROR, VECTOR_APIC_ERROR);

    /* Clear any pending errors by writing (then reading) ESR */
    lapic_write(LAPIC_REG_ESR, 0);
    lapic_read(LAPIC_REG_ESR);

    /* Send an initial EOI to clear any stale interrupts */
    lapic_write(LAPIC_REG_EOI, 0);

    g_lapic_initialized = true;

    kprintf("[LAPIC] Local APIC initialized, ID: %u\n", id);
    return 0;
}

/* ===========================================================================
 * EOI
 * ===========================================================================
 */

void lapic_eoi(void)
{
    if (g_lapic_base)
        lapic_write(LAPIC_REG_EOI, 0);
}

/* ===========================================================================
 * Queries
 * ===========================================================================
 */

uint32_t lapic_get_id(void)
{
    if (!g_lapic_base)
        return 0;
    return lapic_read(LAPIC_REG_ID) >> 24;
}

bool lapic_is_initialized(void)
{
    return g_lapic_initialized;
}

/* ===========================================================================
 * IPI Functions
 * ===========================================================================
 */

/**
 * Wait until the ICR delivery status bit is clear.
 */
static void lapic_icr_wait(void)
{
    while (lapic_read(LAPIC_REG_ICR_LOW) & LAPIC_ICR_PENDING)
        ;
}

void lapic_send_ipi(uint32_t target_apic_id, uint8_t vector)
{
    lapic_icr_wait();

    /* Set destination in ICR high */
    lapic_write(LAPIC_REG_ICR_HIGH, target_apic_id << 24);

    /* Trigger: fixed delivery, edge, assert, physical destination */
    lapic_write(LAPIC_REG_ICR_LOW,
                vector | LAPIC_ICR_FIXED | LAPIC_ICR_ASSERT |
                LAPIC_ICR_EDGE | LAPIC_ICR_DEST_PHYS |
                LAPIC_ICR_NO_SHORTHAND);
}

void lapic_send_init(uint32_t target_apic_id)
{
    lapic_icr_wait();

    lapic_write(LAPIC_REG_ICR_HIGH, target_apic_id << 24);
    lapic_write(LAPIC_REG_ICR_LOW,
                LAPIC_ICR_INIT | LAPIC_ICR_ASSERT |
                LAPIC_ICR_LEVEL | LAPIC_ICR_DEST_PHYS |
                LAPIC_ICR_NO_SHORTHAND);

    lapic_icr_wait();

    /* De-assert INIT */
    lapic_write(LAPIC_REG_ICR_HIGH, target_apic_id << 24);
    lapic_write(LAPIC_REG_ICR_LOW,
                LAPIC_ICR_INIT | LAPIC_ICR_DEASSERT |
                LAPIC_ICR_LEVEL | LAPIC_ICR_DEST_PHYS |
                LAPIC_ICR_NO_SHORTHAND);

    lapic_icr_wait();
}

void lapic_send_sipi(uint32_t target_apic_id, uint8_t vector_page)
{
    lapic_icr_wait();

    lapic_write(LAPIC_REG_ICR_HIGH, target_apic_id << 24);
    lapic_write(LAPIC_REG_ICR_LOW,
                vector_page | LAPIC_ICR_STARTUP |
                LAPIC_ICR_ASSERT | LAPIC_ICR_EDGE |
                LAPIC_ICR_DEST_PHYS | LAPIC_ICR_NO_SHORTHAND);

    lapic_icr_wait();
}
