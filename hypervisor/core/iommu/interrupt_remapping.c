/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Interrupt Remapping
 *
 * IOMMU-based interrupt remapping for secure interrupt delivery to VMs.
 * Prevents malicious devices from injecting arbitrary interrupts by
 * validating and translating interrupt requests through the IOMMU.
 *
 * Supports both Intel VT-d and AMD-Vi interrupt remapping entry formats.
 * Each entry is 128-bits wide and contains destination APIC ID, vector,
 * delivery mode, trigger mode, and source device validation fields.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define IR_MAX_ENTRIES      256
#define IR_TABLE_SIZE       (IR_MAX_ENTRIES * 16) /* 128-bit entries */

/* Posted interrupt support */
#define IR_POSTED_MAX       64      /* Max posted interrupt descriptors */

typedef struct ir_entry {
    uint64_t low;       /* Destination APIC ID, vector, delivery mode */
    uint64_t high;      /* Source validation, SID, SQ */
} ir_entry_t;

/* Posted interrupt descriptor - 64 bytes, cache-line aligned */
typedef struct ir_posted_desc {
    uint64_t pir[4];            /* Posted interrupt request bitmap (256 bits) */
    uint32_t notification_vec;  /* Notification vector */
    uint32_t notification_dest; /* Notification destination APIC ID */
    uint64_t suppress;          /* Notification suppression flag */
    uint64_t reserved[2];
} ir_posted_desc_t;

typedef struct ir_table {
    ir_entry_t entries[IR_MAX_ENTRIES];
    ir_posted_desc_t posted[IR_POSTED_MAX];
    uint32_t count;
    uint32_t next_index;
    uint32_t posted_count;
    bool enabled;
    bool posted_enabled;
    volatile uint32_t lock;
} ir_table_t;

static ir_table_t g_ir;

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void ir_lock(void)
{
    while (__sync_lock_test_and_set(&g_ir.lock, 1))
        cpu_relax();
}

static inline void ir_unlock(void)
{
    __sync_lock_release(&g_ir.lock);
}

/* Interrupt remapping entry fields - low qword */
#define IR_ENTRY_PRESENT    (1ULL << 0)
#define IR_ENTRY_FPD        (1ULL << 1)  /* Fault processing disable */
#define IR_ENTRY_DM_PHYS    (0ULL << 2)  /* Physical destination mode */
#define IR_ENTRY_DM_LOG     (1ULL << 2)  /* Logical destination mode */
#define IR_ENTRY_RH_PHYS    (0ULL << 3)  /* Redirection hint: physical */
#define IR_ENTRY_RH_LOG     (1ULL << 3)  /* Redirection hint: logical */
#define IR_ENTRY_TM_EDGE    (0ULL << 4)  /* Trigger mode: edge */
#define IR_ENTRY_TM_LEVEL   (1ULL << 4)  /* Trigger mode: level */
#define IR_ENTRY_DLM_SHIFT  5            /* Delivery mode shift */
#define IR_ENTRY_AVAIL      (1ULL << 4)
#define IR_ENTRY_VEC_SHIFT  8            /* Vector field shift */
#define IR_ENTRY_DST_SHIFT  32           /* Destination ID shift */

/* Interrupt remapping entry fields - high qword */
#define IR_ENTRY_SVT_NONE   (0ULL << 18) /* No source validation */
#define IR_ENTRY_SVT_SID    (1ULL << 18) /* Validate source ID */
#define IR_ENTRY_SVT_BUS    (2ULL << 18) /* Validate source bus range */
#define IR_ENTRY_SQ_ALL     (0ULL << 16) /* Match all bits of SID */
#define IR_ENTRY_SQ_IGN1    (1ULL << 16) /* Ignore bit 0 of SID */
#define IR_ENTRY_SQ_IGN2    (2ULL << 16) /* Ignore bits 1:0 of SID */
#define IR_ENTRY_SQ_IGN3    (3ULL << 16) /* Ignore bits 2:0 of SID */
#define IR_ENTRY_SID_SHIFT  32           /* Source ID shift in high qword */

/* Posted interrupt entry fields */
#define IR_ENTRY_POSTED     (1ULL << 7)  /* Posted interrupt mode */
#define IR_ENTRY_URG        (1ULL << 15) /* Urgent notification */

/**
 * interrupt_remap_init - Initialize the interrupt remapping table.
 *
 * Clears all entries and resets the allocation state.
 * Returns 0 on success.
 */
int interrupt_remap_init(void)
{
    uint32_t i;

    for (i = 0; i < IR_MAX_ENTRIES; i++) {
        g_ir.entries[i].low = 0;
        g_ir.entries[i].high = 0;
    }

    for (i = 0; i < IR_POSTED_MAX; i++) {
        g_ir.posted[i].pir[0] = 0;
        g_ir.posted[i].pir[1] = 0;
        g_ir.posted[i].pir[2] = 0;
        g_ir.posted[i].pir[3] = 0;
        g_ir.posted[i].notification_vec = 0;
        g_ir.posted[i].notification_dest = 0;
        g_ir.posted[i].suppress = 0;
    }

    g_ir.count = 0;
    g_ir.next_index = 0;
    g_ir.posted_count = 0;
    g_ir.enabled = false;
    g_ir.posted_enabled = false;
    g_ir.lock = 0;

    pr_info("interrupt_remap: initialized (%u entries, %u posted descriptors)",
            IR_MAX_ENTRIES, IR_POSTED_MAX);
    return 0;
}

/**
 * interrupt_remap_enable - Enable interrupt remapping.
 *
 * Should be called after IOMMU hardware has been programmed with
 * the base address of the interrupt remapping table.
 */
int interrupt_remap_enable(void)
{
    g_ir.enabled = true;
    pr_info("interrupt_remap: enabled");
    return 0;
}

/**
 * interrupt_remap_disable - Disable interrupt remapping.
 */
void interrupt_remap_disable(void)
{
    g_ir.enabled = false;
    pr_info("interrupt_remap: disabled");
}

/**
 * interrupt_remap_alloc - Allocate an interrupt remapping entry.
 * @dest_apic_id: Destination APIC ID
 * @vector: Interrupt vector
 * @delivery_mode: Delivery mode (0=fixed, 1=lowest, etc.)
 * @trigger: Trigger mode (0=edge, 1=level)
 * @source_id: Source device BDF for validation
 *
 * Builds a 128-bit IRT entry with source validation enabled.
 * Returns the index of the allocated entry, or negative on error.
 */
int interrupt_remap_alloc(uint32_t dest_apic_id, uint8_t vector,
                          uint8_t delivery_mode, bool trigger,
                          uint16_t source_id)
{
    uint32_t idx;
    ir_entry_t *entry;

    ir_lock();

    if (g_ir.count >= IR_MAX_ENTRIES) {
        ir_unlock();
        return -12; /* -ENOMEM */
    }

    /* Search for a free entry starting from next_index */
    idx = g_ir.next_index;
    while (idx < IR_MAX_ENTRIES && (g_ir.entries[idx].low & IR_ENTRY_PRESENT))
        idx++;

    /* Wrap around if needed */
    if (idx >= IR_MAX_ENTRIES) {
        idx = 0;
        while (idx < g_ir.next_index &&
               (g_ir.entries[idx].low & IR_ENTRY_PRESENT))
            idx++;
        if (idx >= g_ir.next_index) {
            ir_unlock();
            return -12;
        }
    }

    entry = &g_ir.entries[idx];

    /* Build low qword: present, dest mode, delivery, trigger, vector, dest */
    entry->low = IR_ENTRY_PRESENT;
    entry->low |= ((uint64_t)(delivery_mode & 0x7) << IR_ENTRY_DLM_SHIFT);
    entry->low |= ((uint64_t)vector << IR_ENTRY_VEC_SHIFT);
    entry->low |= ((uint64_t)dest_apic_id << IR_ENTRY_DST_SHIFT);

    if (trigger)
        entry->low |= IR_ENTRY_TM_LEVEL;

    /* Build high qword: source validation using full SID match */
    entry->high = IR_ENTRY_SVT_SID | IR_ENTRY_SQ_ALL;
    entry->high |= ((uint64_t)source_id << IR_ENTRY_SID_SHIFT);

    g_ir.count++;
    g_ir.next_index = (idx + 1) % IR_MAX_ENTRIES;

    ir_unlock();

    pr_debug("interrupt_remap: alloc entry %u (vec=%u dest=%u src=%04x)",
             idx, vector, dest_apic_id, source_id);
    return (int)idx;
}

/**
 * interrupt_remap_free - Free an interrupt remapping entry.
 * @index: Entry index to free
 *
 * Clears the entry and marks it available for reuse.
 * Returns 0 on success, negative errno on failure.
 */
int interrupt_remap_free(uint32_t index)
{
    if (index >= IR_MAX_ENTRIES)
        return -22; /* -EINVAL */

    ir_lock();

    if (!(g_ir.entries[index].low & IR_ENTRY_PRESENT)) {
        ir_unlock();
        return -2; /* -ENOENT */
    }

    g_ir.entries[index].low = 0;
    g_ir.entries[index].high = 0;
    g_ir.count--;

    if (index < g_ir.next_index)
        g_ir.next_index = index;

    ir_unlock();
    return 0;
}

/**
 * interrupt_remap_update - Update an existing remapping entry.
 * @index: Entry index
 * @dest_apic_id: New destination APIC ID
 * @vector: New interrupt vector
 *
 * Updates destination and vector while preserving delivery mode,
 * trigger mode, and source validation fields.
 * Returns 0 on success, negative errno on failure.
 */
int interrupt_remap_update(uint32_t index, uint32_t dest_apic_id,
                           uint8_t vector)
{
    ir_entry_t *entry;

    if (index >= IR_MAX_ENTRIES)
        return -22;

    ir_lock();

    entry = &g_ir.entries[index];
    if (!(entry->low & IR_ENTRY_PRESENT)) {
        ir_unlock();
        return -2;
    }

    /* Preserve present, FPD, dest mode, delivery mode, trigger mode */
    entry->low = (entry->low & 0x00000000000000FFULL) |
                 ((uint64_t)vector << IR_ENTRY_VEC_SHIFT) |
                 ((uint64_t)dest_apic_id << IR_ENTRY_DST_SHIFT);

    ir_unlock();
    return 0;
}

/**
 * interrupt_remap_lookup - Look up remapping for a given index.
 * @index: Entry index
 * @dest_apic_id: Output destination APIC ID
 * @vector: Output interrupt vector
 *
 * Returns 0 on success, negative errno if entry not present.
 */
int interrupt_remap_lookup(uint32_t index, uint32_t *dest_apic_id,
                           uint8_t *vector)
{
    ir_entry_t *entry;

    if (index >= IR_MAX_ENTRIES)
        return -22;

    entry = &g_ir.entries[index];
    if (!(entry->low & IR_ENTRY_PRESENT))
        return -2;

    if (dest_apic_id)
        *dest_apic_id = (uint32_t)(entry->low >> IR_ENTRY_DST_SHIFT);
    if (vector)
        *vector = (uint8_t)((entry->low >> IR_ENTRY_VEC_SHIFT) & 0xFF);

    return 0;
}

/**
 * interrupt_remap_set_posted - Configure an entry for posted interrupts.
 * @index: Entry index
 * @posted_idx: Posted interrupt descriptor index
 * @urgent: Whether to use urgent notification
 *
 * Converts a standard remapping entry to use posted interrupt mode,
 * where the interrupt is recorded in a bitmap rather than being
 * delivered immediately. Used for vCPU interrupt injection.
 *
 * Returns 0 on success, negative errno on failure.
 */
int interrupt_remap_set_posted(uint32_t index, uint32_t posted_idx,
                               bool urgent)
{
    ir_entry_t *entry;

    if (index >= IR_MAX_ENTRIES || posted_idx >= IR_POSTED_MAX)
        return -22;

    ir_lock();

    entry = &g_ir.entries[index];
    if (!(entry->low & IR_ENTRY_PRESENT)) {
        ir_unlock();
        return -2;
    }

    /* Set posted interrupt mode flag */
    entry->low |= IR_ENTRY_POSTED;
    if (urgent)
        entry->low |= IR_ENTRY_URG;

    /* Store posted descriptor index in high qword bits [5:0] */
    entry->high = (entry->high & ~0x3FULL) | ((uint64_t)posted_idx & 0x3F);

    ir_unlock();
    return 0;
}

/**
 * interrupt_remap_posted_alloc - Allocate a posted interrupt descriptor.
 * @notification_vec: Vector for outstanding notification
 * @notification_dest: APIC ID for notification delivery
 *
 * Returns posted descriptor index on success, negative errno on failure.
 */
int interrupt_remap_posted_alloc(uint32_t notification_vec,
                                 uint32_t notification_dest)
{
    uint32_t i;

    ir_lock();

    for (i = 0; i < IR_POSTED_MAX; i++) {
        if (g_ir.posted[i].notification_vec == 0 &&
            g_ir.posted[i].notification_dest == 0) {
            g_ir.posted[i].notification_vec = notification_vec;
            g_ir.posted[i].notification_dest = notification_dest;
            g_ir.posted[i].suppress = 0;
            g_ir.posted_count++;
            ir_unlock();
            return (int)i;
        }
    }

    ir_unlock();
    return -12;
}

/**
 * interrupt_remap_posted_free - Free a posted interrupt descriptor.
 * @posted_idx: Descriptor index to free
 */
int interrupt_remap_posted_free(uint32_t posted_idx)
{
    if (posted_idx >= IR_POSTED_MAX)
        return -22;

    ir_lock();

    g_ir.posted[posted_idx].pir[0] = 0;
    g_ir.posted[posted_idx].pir[1] = 0;
    g_ir.posted[posted_idx].pir[2] = 0;
    g_ir.posted[posted_idx].pir[3] = 0;
    g_ir.posted[posted_idx].notification_vec = 0;
    g_ir.posted[posted_idx].notification_dest = 0;
    g_ir.posted[posted_idx].suppress = 0;
    g_ir.posted_count--;

    ir_unlock();
    return 0;
}

/**
 * interrupt_remap_posted_test_and_clear - Check and clear a posted vector.
 * @posted_idx: Posted interrupt descriptor index
 * @vector: Vector number to test (0-255)
 *
 * Atomically tests whether the given vector is pending in the posted
 * interrupt bitmap and clears it. Used by vCPU entry code to inject
 * posted interrupts into the guest.
 *
 * Returns true if the vector was pending, false otherwise.
 */
bool interrupt_remap_posted_test_and_clear(uint32_t posted_idx,
                                           uint8_t vector)
{
    ir_posted_desc_t *pd;
    uint32_t word;
    uint64_t bit;

    if (posted_idx >= IR_POSTED_MAX)
        return false;

    pd = &g_ir.posted[posted_idx];
    word = vector / 64;
    bit = 1ULL << (vector % 64);

    if (word >= 4)
        return false;

    /* Atomic test-and-clear */
    if (pd->pir[word] & bit) {
        __sync_fetch_and_and(&pd->pir[word], ~bit);
        return true;
    }
    return false;
}

bool interrupt_remap_is_enabled(void)
{
    return g_ir.enabled;
}

uint32_t interrupt_remap_get_count(void)
{
    return g_ir.count;
}

/**
 * interrupt_remap_dump - Dump all active interrupt remapping entries.
 *
 * Logs the contents of all present entries for debug purposes.
 */
void interrupt_remap_dump(void)
{
    uint32_t i;

    pr_info("interrupt_remap: %u active entries (enabled=%s, posted=%s):",
            g_ir.count,
            g_ir.enabled ? "yes" : "no",
            g_ir.posted_enabled ? "yes" : "no");

    for (i = 0; i < IR_MAX_ENTRIES; i++) {
        ir_entry_t *e = &g_ir.entries[i];
        if (!(e->low & IR_ENTRY_PRESENT))
            continue;

        uint32_t dst = (uint32_t)(e->low >> IR_ENTRY_DST_SHIFT);
        uint8_t vec = (uint8_t)((e->low >> IR_ENTRY_VEC_SHIFT) & 0xFF);
        uint8_t dlm = (uint8_t)((e->low >> IR_ENTRY_DLM_SHIFT) & 0x7);
        bool posted = (e->low & IR_ENTRY_POSTED) != 0;
        uint16_t sid = (uint16_t)(e->high >> IR_ENTRY_SID_SHIFT);

        pr_info("  [%3u] dst=%u vec=%u dlm=%u sid=%04x%s",
                i, dst, vec, dlm, sid,
                posted ? " [posted]" : "");
    }
}
