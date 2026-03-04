/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - MSI/MSI-X Interrupt Support
 *
 * Message Signaled Interrupts for PCI/PCIe device passthrough.
 * Programs MSI address and data registers for direct interrupt
 * delivery to guest VMs via the IOMMU interrupt remapping table.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define MSI_MAX_ENTRIES     1024
#define MSI_MAX_VECTORS     32      /* Max MSI-X vectors per device */

/* MSI address register layout (x86) */
#define MSI_ADDR_BASE       0xFEE00000ULL
#define MSI_ADDR_DEST_SHIFT 12
#define MSI_ADDR_DEST_MASK  0xFF
#define MSI_ADDR_RH         (1ULL << 3)  /* Redirection hint */
#define MSI_ADDR_DM_PHYS    (0ULL << 2)  /* Physical destination mode */
#define MSI_ADDR_DM_LOG     (1ULL << 2)  /* Logical destination mode */

/* MSI data register layout */
#define MSI_DATA_VECTOR_MASK    0xFF
#define MSI_DATA_DM_FIXED       (0U << 8)
#define MSI_DATA_DM_LOWPRI      (1U << 8)
#define MSI_DATA_DM_SMI         (2U << 8)
#define MSI_DATA_DM_NMI         (4U << 8)
#define MSI_DATA_DM_INIT        (5U << 8)
#define MSI_DATA_DM_EXTINT      (7U << 8)
#define MSI_DATA_TRIGGER_EDGE   (0U << 15)
#define MSI_DATA_TRIGGER_LEVEL  (1U << 15)
#define MSI_DATA_LEVEL_ASSERT   (1U << 14)

/* MSI entry state */
#define MSI_STATE_FREE      0
#define MSI_STATE_ALLOCATED 1
#define MSI_STATE_ENABLED   2
#define MSI_STATE_MASKED    3

typedef struct msi_entry {
    uint32_t    state;
    uint32_t    device_bdf;     /* Bus/Device/Function */
    uint32_t    vm_id;
    uint32_t    host_irq;       /* Allocated host IRQ number */
    uint32_t    ir_index;       /* Interrupt remapping table index */
    uint64_t    msi_addr;       /* Programmed MSI address */
    uint32_t    msi_data;       /* Programmed MSI data */
    uint8_t     dest_apic_id;
    uint8_t     vector;
    uint8_t     delivery_mode;
    uint8_t     trigger;
    bool        is_msix;        /* true if MSI-X, false if MSI */
    uint32_t    msix_index;     /* MSI-X table index */
} msi_entry_t;

typedef struct msi_state {
    msi_entry_t entries[MSI_MAX_ENTRIES];
    uint32_t    count;
    uint32_t    next_index;
    bool        initialized;
} msi_state_t;

static msi_state_t g_msi;

/* External interfaces */
extern int interrupt_remap_alloc(uint32_t dest_apic_id, uint8_t vector,
                                  uint8_t delivery_mode, bool trigger,
                                  uint16_t source_id);
extern int interrupt_remap_free(uint32_t index);
extern int interrupt_remap_update(uint32_t index, uint32_t dest_apic_id,
                                   uint8_t vector);

/**
 * msi_init - Initialize the MSI subsystem.
 */
int msi_init(void)
{
    uint32_t i;

    for (i = 0; i < MSI_MAX_ENTRIES; i++) {
        g_msi.entries[i].state = MSI_STATE_FREE;
        g_msi.entries[i].host_irq = 0;
        g_msi.entries[i].ir_index = 0;
    }

    g_msi.count = 0;
    g_msi.next_index = 0;
    g_msi.initialized = true;

    pr_info("msi: initialized (max %u entries)", MSI_MAX_ENTRIES);
    return 0;
}

/**
 * msi_shutdown - Shut down the MSI subsystem.
 */
void msi_shutdown(void)
{
    uint32_t i;

    for (i = 0; i < MSI_MAX_ENTRIES; i++) {
        if (g_msi.entries[i].state != MSI_STATE_FREE) {
            if (g_msi.entries[i].ir_index > 0)
                interrupt_remap_free(g_msi.entries[i].ir_index);
            g_msi.entries[i].state = MSI_STATE_FREE;
        }
    }

    g_msi.count = 0;
    g_msi.initialized = false;
    pr_info("msi: shut down");
}

static msi_entry_t *msi_find_free(void)
{
    uint32_t idx = g_msi.next_index;
    uint32_t checked = 0;

    while (checked < MSI_MAX_ENTRIES) {
        if (g_msi.entries[idx].state == MSI_STATE_FREE)
            return &g_msi.entries[idx];
        idx = (idx + 1) % MSI_MAX_ENTRIES;
        checked++;
    }
    return NULL;
}

/**
 * msi_compose_msg - Compose MSI address and data register values.
 * @dest_apic_id: Destination APIC ID
 * @vector: Interrupt vector
 * @delivery_mode: Delivery mode (0=fixed)
 * @trigger: 0=edge, 1=level
 * @addr: Output MSI address
 * @data: Output MSI data
 */
static void msi_compose_msg(uint8_t dest_apic_id, uint8_t vector,
                             uint8_t delivery_mode, uint8_t trigger,
                             uint64_t *addr, uint32_t *data)
{
    *addr = MSI_ADDR_BASE;
    *addr |= ((uint64_t)dest_apic_id & MSI_ADDR_DEST_MASK) << MSI_ADDR_DEST_SHIFT;
    *addr |= MSI_ADDR_DM_PHYS;

    *data = (uint32_t)vector & MSI_DATA_VECTOR_MASK;

    switch (delivery_mode) {
    case 1:  *data |= MSI_DATA_DM_LOWPRI; break;
    default: *data |= MSI_DATA_DM_FIXED; break;
    }

    if (trigger)
        *data |= MSI_DATA_TRIGGER_LEVEL | MSI_DATA_LEVEL_ASSERT;
    else
        *data |= MSI_DATA_TRIGGER_EDGE;
}

/**
 * msi_alloc - Allocate an MSI interrupt for a device.
 * @device_bdf: PCI Bus/Device/Function
 * @vm_id: Owning VM identifier
 * @dest_apic_id: Destination APIC ID
 * @vector: Interrupt vector
 * @is_msix: true for MSI-X, false for MSI
 *
 * Returns MSI entry index on success, negative errno on failure.
 */
int msi_alloc(uint32_t device_bdf, uint32_t vm_id, uint8_t dest_apic_id,
              uint8_t vector, bool is_msix)
{
    msi_entry_t *entry;
    int ir_idx;
    uint32_t idx;

    if (!g_msi.initialized)
        return -19;

    entry = msi_find_free();
    if (!entry)
        return -12;

    idx = (uint32_t)(entry - g_msi.entries);

    /* Allocate interrupt remapping entry */
    ir_idx = interrupt_remap_alloc(dest_apic_id, vector, 0, false,
                                   (uint16_t)(device_bdf & 0xFFFF));
    if (ir_idx < 0) {
        pr_err("msi: failed to allocate IR entry for BDF %04x", device_bdf);
        return ir_idx;
    }

    /* Compose MSI message */
    msi_compose_msg(dest_apic_id, vector, 0, 0,
                    &entry->msi_addr, &entry->msi_data);

    entry->device_bdf = device_bdf;
    entry->vm_id = vm_id;
    entry->dest_apic_id = dest_apic_id;
    entry->vector = vector;
    entry->delivery_mode = 0;
    entry->trigger = 0;
    entry->is_msix = is_msix;
    entry->msix_index = 0;
    entry->ir_index = (uint32_t)ir_idx;
    entry->host_irq = 0;
    entry->state = MSI_STATE_ALLOCATED;

    g_msi.count++;
    g_msi.next_index = (idx + 1) % MSI_MAX_ENTRIES;

    pr_info("msi: allocated entry %u for BDF %04x (vec %u, dest %u, %s)",
            idx, device_bdf, vector, dest_apic_id,
            is_msix ? "MSI-X" : "MSI");
    return (int)idx;
}

/**
 * msi_free - Free an MSI interrupt entry.
 * @index: MSI entry index returned by msi_alloc
 */
int msi_free(uint32_t index)
{
    msi_entry_t *entry;

    if (index >= MSI_MAX_ENTRIES)
        return -22;

    entry = &g_msi.entries[index];
    if (entry->state == MSI_STATE_FREE)
        return -2;

    /* Free interrupt remapping entry */
    if (entry->ir_index > 0)
        interrupt_remap_free(entry->ir_index);

    entry->state = MSI_STATE_FREE;
    g_msi.count--;

    if (index < g_msi.next_index)
        g_msi.next_index = index;

    pr_info("msi: freed entry %u (BDF %04x)", index, entry->device_bdf);
    return 0;
}

/**
 * msi_enable - Enable an MSI entry for interrupt delivery.
 */
int msi_enable(uint32_t index)
{
    if (index >= MSI_MAX_ENTRIES)
        return -22;

    msi_entry_t *entry = &g_msi.entries[index];
    if (entry->state == MSI_STATE_FREE)
        return -2;

    entry->state = MSI_STATE_ENABLED;
    return 0;
}

/**
 * msi_disable - Disable an MSI entry.
 */
int msi_disable(uint32_t index)
{
    if (index >= MSI_MAX_ENTRIES)
        return -22;

    msi_entry_t *entry = &g_msi.entries[index];
    if (entry->state == MSI_STATE_FREE)
        return -2;

    entry->state = MSI_STATE_MASKED;
    return 0;
}

/**
 * msi_update - Update the destination and vector of an MSI entry.
 * @index: MSI entry index
 * @dest_apic_id: New destination APIC ID
 * @vector: New interrupt vector
 */
int msi_update(uint32_t index, uint8_t dest_apic_id, uint8_t vector)
{
    msi_entry_t *entry;
    int ret;

    if (index >= MSI_MAX_ENTRIES)
        return -22;

    entry = &g_msi.entries[index];
    if (entry->state == MSI_STATE_FREE)
        return -2;

    /* Update interrupt remapping entry */
    ret = interrupt_remap_update(entry->ir_index, dest_apic_id, vector);
    if (ret < 0)
        return ret;

    /* Recompose MSI message */
    msi_compose_msg(dest_apic_id, vector, entry->delivery_mode,
                    entry->trigger, &entry->msi_addr, &entry->msi_data);

    entry->dest_apic_id = dest_apic_id;
    entry->vector = vector;

    return 0;
}

/**
 * msi_get_msg - Get the MSI address and data for programming.
 * @index: MSI entry index
 * @addr: Output MSI address
 * @data: Output MSI data
 */
int msi_get_msg(uint32_t index, uint64_t *addr, uint32_t *data)
{
    msi_entry_t *entry;

    if (index >= MSI_MAX_ENTRIES || !addr || !data)
        return -22;

    entry = &g_msi.entries[index];
    if (entry->state == MSI_STATE_FREE)
        return -2;

    *addr = entry->msi_addr;
    *data = entry->msi_data;
    return 0;
}

/**
 * msi_get_irq_info - Get MSI entry details.
 */
int msi_get_irq_info(uint32_t index, uint32_t *device_bdf,
                      uint32_t *vm_id, uint8_t *vector)
{
    msi_entry_t *entry;

    if (index >= MSI_MAX_ENTRIES)
        return -22;

    entry = &g_msi.entries[index];
    if (entry->state == MSI_STATE_FREE)
        return -2;

    if (device_bdf) *device_bdf = entry->device_bdf;
    if (vm_id) *vm_id = entry->vm_id;
    if (vector) *vector = entry->vector;
    return 0;
}

/**
 * msi_find_by_device - Find MSI entries for a specific device.
 * @device_bdf: PCI Bus/Device/Function
 * @out_indices: Output array of entry indices
 * @max_out: Maximum entries to return
 *
 * Returns number of entries found.
 */
uint32_t msi_find_by_device(uint32_t device_bdf, uint32_t *out_indices,
                             uint32_t max_out)
{
    uint32_t i, found = 0;

    for (i = 0; i < MSI_MAX_ENTRIES && found < max_out; i++) {
        if (g_msi.entries[i].state != MSI_STATE_FREE &&
            g_msi.entries[i].device_bdf == device_bdf) {
            out_indices[found++] = i;
        }
    }
    return found;
}

/**
 * msi_free_all_for_device - Free all MSI entries for a device.
 * @device_bdf: PCI Bus/Device/Function
 *
 * Returns number of entries freed.
 */
uint32_t msi_free_all_for_device(uint32_t device_bdf)
{
    uint32_t i, freed = 0;

    for (i = 0; i < MSI_MAX_ENTRIES; i++) {
        if (g_msi.entries[i].state != MSI_STATE_FREE &&
            g_msi.entries[i].device_bdf == device_bdf) {
            msi_free(i);
            freed++;
        }
    }
    return freed;
}

/**
 * msi_free_all_for_vm - Free all MSI entries for a VM.
 * @vm_id: VM identifier
 *
 * Returns number of entries freed.
 */
uint32_t msi_free_all_for_vm(uint32_t vm_id)
{
    uint32_t i, freed = 0;

    for (i = 0; i < MSI_MAX_ENTRIES; i++) {
        if (g_msi.entries[i].state != MSI_STATE_FREE &&
            g_msi.entries[i].vm_id == vm_id) {
            msi_free(i);
            freed++;
        }
    }

    pr_info("msi: freed %u entries for VM %u", freed, vm_id);
    return freed;
}

uint32_t msi_get_count(void)
{
    return g_msi.count;
}

/**
 * msi_dump - Dump all active MSI entries.
 */
void msi_dump(void)
{
    uint32_t i;

    pr_info("msi: %u active entries:", g_msi.count);
    for (i = 0; i < MSI_MAX_ENTRIES; i++) {
        msi_entry_t *e = &g_msi.entries[i];
        if (e->state == MSI_STATE_FREE)
            continue;

        const char *state_str = "alloc";
        if (e->state == MSI_STATE_ENABLED) state_str = "enabled";
        else if (e->state == MSI_STATE_MASKED) state_str = "masked";

        pr_info("  [%3u] BDF=%04x VM=%u vec=%u dest=%u %s %s ir=%u",
                i, e->device_bdf, e->vm_id, e->vector,
                e->dest_apic_id, e->is_msix ? "MSI-X" : "MSI",
                state_str, e->ir_index);
    }
}
