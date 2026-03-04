/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - IRQ Routing for VMs
 *
 * Maps virtual IRQ numbers used by guest VMs to physical IRQ
 * lines or MSI vectors. Supports per-VM routing tables that
 * translate guest GSIs (Global System Interrupts) to host IRQ
 * delivery mechanisms.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define ROUTE_MAX_VMS       64
#define ROUTE_MAX_ENTRIES   256
#define ROUTE_NAME_LEN      32

/* Routing entry types */
#define ROUTE_TYPE_NONE     0
#define ROUTE_TYPE_IOAPIC   1
#define ROUTE_TYPE_MSI      2
#define ROUTE_TYPE_DIRECT   3

/* Routing entry flags */
#define ROUTE_FLAG_ACTIVE   (1U << 0)
#define ROUTE_FLAG_MASKED   (1U << 1)
#define ROUTE_FLAG_LEVEL    (1U << 2)

typedef struct irq_route_entry {
    uint32_t    guest_gsi;          /* Guest-visible GSI */
    uint32_t    host_irq;           /* Host IRQ or vector */
    uint32_t    type;               /* ROUTE_TYPE_* */
    uint32_t    flags;
    uint32_t    dest_apic_id;       /* Destination APIC ID */
    uint8_t     dest_vector;        /* Delivery vector */
    uint8_t     delivery_mode;      /* 0=fixed, 1=lowpri, etc. */
    uint8_t     trigger;            /* 0=edge, 1=level */
    uint8_t     polarity;           /* 0=active-high, 1=active-low */
    /* MSI-specific fields */
    uint64_t    msi_addr;           /* MSI address register value */
    uint32_t    msi_data;           /* MSI data register value */
} irq_route_entry_t;

typedef struct irq_routing_table {
    uint32_t            vm_id;
    irq_route_entry_t   entries[ROUTE_MAX_ENTRIES];
    uint32_t            count;
    bool                active;
    volatile uint32_t   lock;
} irq_routing_table_t;

typedef struct irq_routing_state {
    irq_routing_table_t tables[ROUTE_MAX_VMS];
    uint32_t            active_count;
    bool                initialized;
} irq_routing_state_t;

static irq_routing_state_t g_routing;

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void route_lock(irq_routing_table_t *t)
{
    while (__sync_lock_test_and_set(&t->lock, 1))
        cpu_relax();
}

static inline void route_unlock(irq_routing_table_t *t)
{
    __sync_lock_release(&t->lock);
}

/**
 * irq_routing_init - Initialize the IRQ routing subsystem.
 */
int irq_routing_init(void)
{
    uint32_t i, j;

    for (i = 0; i < ROUTE_MAX_VMS; i++) {
        g_routing.tables[i].vm_id = 0;
        g_routing.tables[i].count = 0;
        g_routing.tables[i].active = false;
        g_routing.tables[i].lock = 0;
        for (j = 0; j < ROUTE_MAX_ENTRIES; j++)
            g_routing.tables[i].entries[j].type = ROUTE_TYPE_NONE;
    }

    g_routing.active_count = 0;
    g_routing.initialized = true;

    pr_info("irq_routing: initialized (max %u VMs, %u entries/VM)",
            ROUTE_MAX_VMS, ROUTE_MAX_ENTRIES);
    return 0;
}

/**
 * irq_routing_shutdown - Shut down the IRQ routing subsystem.
 */
void irq_routing_shutdown(void)
{
    uint32_t i;

    for (i = 0; i < ROUTE_MAX_VMS; i++)
        g_routing.tables[i].active = false;

    g_routing.active_count = 0;
    g_routing.initialized = false;
    pr_info("irq_routing: shut down");
}

static irq_routing_table_t *routing_find_vm(uint32_t vm_id)
{
    uint32_t i;
    for (i = 0; i < ROUTE_MAX_VMS; i++) {
        if (g_routing.tables[i].active && g_routing.tables[i].vm_id == vm_id)
            return &g_routing.tables[i];
    }
    return NULL;
}

static irq_routing_table_t *routing_alloc_table(void)
{
    uint32_t i;
    for (i = 0; i < ROUTE_MAX_VMS; i++) {
        if (!g_routing.tables[i].active)
            return &g_routing.tables[i];
    }
    return NULL;
}

/**
 * irq_routing_create - Create a routing table for a VM.
 * @vm_id: VM identifier
 *
 * Returns 0 on success, negative errno on failure.
 */
int irq_routing_create(uint32_t vm_id)
{
    irq_routing_table_t *table;
    uint32_t i;

    if (!g_routing.initialized)
        return -19;

    if (routing_find_vm(vm_id))
        return -17; /* -EEXIST */

    table = routing_alloc_table();
    if (!table)
        return -12;

    table->vm_id = vm_id;
    table->count = 0;
    table->lock = 0;

    for (i = 0; i < ROUTE_MAX_ENTRIES; i++)
        table->entries[i].type = ROUTE_TYPE_NONE;

    table->active = true;
    g_routing.active_count++;

    pr_info("irq_routing: created table for VM %u", vm_id);
    return 0;
}

/**
 * irq_routing_destroy - Destroy a VM's routing table.
 * @vm_id: VM identifier
 */
int irq_routing_destroy(uint32_t vm_id)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    if (!table)
        return -2;

    route_lock(table);
    table->active = false;
    table->count = 0;
    route_unlock(table);

    g_routing.active_count--;
    pr_info("irq_routing: destroyed table for VM %u", vm_id);
    return 0;
}

/**
 * irq_routing_add_ioapic - Add an IOAPIC routing entry.
 * @vm_id: VM identifier
 * @guest_gsi: Guest GSI number
 * @host_irq: Host IRQ number
 * @dest_apic_id: Destination APIC ID
 * @vector: Delivery vector
 * @trigger: 0=edge, 1=level
 * @polarity: 0=active-high, 1=active-low
 */
int irq_routing_add_ioapic(uint32_t vm_id, uint32_t guest_gsi,
                            uint32_t host_irq, uint32_t dest_apic_id,
                            uint8_t vector, uint8_t trigger, uint8_t polarity)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    irq_route_entry_t *entry;

    if (!table)
        return -2;

    if (guest_gsi >= ROUTE_MAX_ENTRIES)
        return -22;

    route_lock(table);

    entry = &table->entries[guest_gsi];
    entry->guest_gsi = guest_gsi;
    entry->host_irq = host_irq;
    entry->type = ROUTE_TYPE_IOAPIC;
    entry->flags = ROUTE_FLAG_ACTIVE;
    entry->dest_apic_id = dest_apic_id;
    entry->dest_vector = vector;
    entry->delivery_mode = 0; /* Fixed */
    entry->trigger = trigger;
    entry->polarity = polarity;
    entry->msi_addr = 0;
    entry->msi_data = 0;

    if (trigger)
        entry->flags |= ROUTE_FLAG_LEVEL;

    if (entry->type == ROUTE_TYPE_NONE)
        table->count++;

    route_unlock(table);

    pr_debug("irq_routing: VM %u GSI %u -> host IRQ %u (IOAPIC, vec %u)",
             vm_id, guest_gsi, host_irq, vector);
    return 0;
}

/**
 * irq_routing_add_msi - Add an MSI routing entry.
 * @vm_id: VM identifier
 * @guest_gsi: Guest GSI number
 * @msi_addr: MSI address value
 * @msi_data: MSI data value
 */
int irq_routing_add_msi(uint32_t vm_id, uint32_t guest_gsi,
                         uint64_t msi_addr, uint32_t msi_data)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    irq_route_entry_t *entry;

    if (!table)
        return -2;

    if (guest_gsi >= ROUTE_MAX_ENTRIES)
        return -22;

    route_lock(table);

    entry = &table->entries[guest_gsi];
    entry->guest_gsi = guest_gsi;
    entry->host_irq = 0;
    entry->type = ROUTE_TYPE_MSI;
    entry->flags = ROUTE_FLAG_ACTIVE;
    entry->msi_addr = msi_addr;
    entry->msi_data = msi_data;

    /* Decode MSI address/data for APIC routing */
    entry->dest_apic_id = (uint32_t)((msi_addr >> 12) & 0xFF);
    entry->dest_vector = (uint8_t)(msi_data & 0xFF);
    entry->delivery_mode = (uint8_t)((msi_data >> 8) & 0x7);
    entry->trigger = (uint8_t)((msi_data >> 15) & 0x1);
    entry->polarity = 0;

    if (entry->type == ROUTE_TYPE_NONE)
        table->count++;

    route_unlock(table);

    pr_debug("irq_routing: VM %u GSI %u -> MSI addr=0x%llx data=0x%x",
             vm_id, guest_gsi, msi_addr, msi_data);
    return 0;
}

/**
 * irq_routing_remove - Remove a routing entry.
 * @vm_id: VM identifier
 * @guest_gsi: Guest GSI to remove
 */
int irq_routing_remove(uint32_t vm_id, uint32_t guest_gsi)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    irq_route_entry_t *entry;

    if (!table)
        return -2;

    if (guest_gsi >= ROUTE_MAX_ENTRIES)
        return -22;

    route_lock(table);

    entry = &table->entries[guest_gsi];
    if (entry->type == ROUTE_TYPE_NONE) {
        route_unlock(table);
        return -2;
    }

    entry->type = ROUTE_TYPE_NONE;
    entry->flags = 0;
    table->count--;

    route_unlock(table);
    return 0;
}

/**
 * irq_routing_lookup - Look up the routing for a guest GSI.
 * @vm_id: VM identifier
 * @guest_gsi: Guest GSI number
 * @out: Output routing entry (copied)
 *
 * Returns 0 on success, negative errno if not found.
 */
int irq_routing_lookup(uint32_t vm_id, uint32_t guest_gsi,
                        irq_route_entry_t *out)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    irq_route_entry_t *entry;

    if (!table || !out)
        return -22;

    if (guest_gsi >= ROUTE_MAX_ENTRIES)
        return -22;

    entry = &table->entries[guest_gsi];
    if (entry->type == ROUTE_TYPE_NONE)
        return -2;

    *out = *entry;
    return 0;
}

/**
 * irq_routing_mask - Mask a guest GSI.
 */
int irq_routing_mask(uint32_t vm_id, uint32_t guest_gsi)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);

    if (!table || guest_gsi >= ROUTE_MAX_ENTRIES)
        return -22;

    route_lock(table);
    table->entries[guest_gsi].flags |= ROUTE_FLAG_MASKED;
    route_unlock(table);
    return 0;
}

/**
 * irq_routing_unmask - Unmask a guest GSI.
 */
int irq_routing_unmask(uint32_t vm_id, uint32_t guest_gsi)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);

    if (!table || guest_gsi >= ROUTE_MAX_ENTRIES)
        return -22;

    route_lock(table);
    table->entries[guest_gsi].flags &= ~ROUTE_FLAG_MASKED;
    route_unlock(table);
    return 0;
}

/**
 * irq_routing_get_count - Get number of routing entries for a VM.
 */
uint32_t irq_routing_get_count(uint32_t vm_id)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    if (!table)
        return 0;
    return table->count;
}

/**
 * irq_routing_dump - Dump routing table for a VM.
 */
void irq_routing_dump(uint32_t vm_id)
{
    irq_routing_table_t *table = routing_find_vm(vm_id);
    uint32_t i;

    if (!table) {
        pr_info("irq_routing: no table for VM %u", vm_id);
        return;
    }

    pr_info("irq_routing: VM %u routing table (%u entries):",
            vm_id, table->count);

    for (i = 0; i < ROUTE_MAX_ENTRIES; i++) {
        irq_route_entry_t *e = &table->entries[i];
        if (e->type == ROUTE_TYPE_NONE)
            continue;

        const char *type_str = "unknown";
        if (e->type == ROUTE_TYPE_IOAPIC) type_str = "IOAPIC";
        else if (e->type == ROUTE_TYPE_MSI) type_str = "MSI";
        else if (e->type == ROUTE_TYPE_DIRECT) type_str = "direct";

        pr_info("  GSI %3u -> %s host_irq=%u dest=%u vec=%u %s %s",
                e->guest_gsi, type_str, e->host_irq,
                e->dest_apic_id, e->dest_vector,
                (e->flags & ROUTE_FLAG_MASKED) ? "masked" : "active",
                (e->flags & ROUTE_FLAG_LEVEL) ? "level" : "edge");
    }
}
