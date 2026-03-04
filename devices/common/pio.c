/* ===========================================================================
 * QuantaVirt Hypervisor - Port I/O Infrastructure
 * File: devices/common/pio.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Port I/O (PIO) dispatch infrastructure for x86 I/O port emulation.
 *
 * x86 I/O Port Space:
 *   - 64KB port address space (0x0000-0xFFFF)
 *   - Access via IN/OUT instructions (1, 2, or 4 bytes)
 *   - Legacy ISA devices use fixed port ranges
 *   - PCI devices may claim I/O BAR regions
 *
 * Dispatch Architecture:
 *   - Flat array for O(1) lookup by port number
 *   - Region-based registration for contiguous ranges
 *   - Support for overlapping regions (priority-based)
 *   - Statistics tracking for debugging
 *
 * Common Port Ranges:
 *   0x0000-0x001F: DMA controller 1
 *   0x0020-0x0021: PIC master (8259)
 *   0x0040-0x0043: PIT (8254)
 *   0x0060-0x0064: PS/2 controller
 *   0x0070-0x0071: RTC/CMOS
 *   0x0080-0x008F: DMA page registers
 *   0x00A0-0x00A1: PIC slave (8259)
 *   0x00C0-0x00DF: DMA controller 2
 *   0x01F0-0x01F7: IDE primary
 *   0x02F8-0x02FF: COM2
 *   0x03C0-0x03DF: VGA
 *   0x03F8-0x03FF: COM1
 *   0x0CF8-0x0CFF: PCI config
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/spinlock.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PIO_PORT_COUNT          65536   /* Full 16-bit port space */
#define PIO_MAX_REGIONS         256     /* Maximum registered regions */

/* Region flags */
#define PIO_REGION_ACTIVE       (1 << 0)
#define PIO_REGION_COALESCE     (1 << 1)    /* Coalesce adjacent writes */
#define PIO_REGION_EVENTFD      (1 << 2)    /* ioeventfd enabled */

/* ===========================================================================
 * PIO Region
 * ===========================================================================
 */

typedef struct pio_region {
    uint16_t            base;
    uint16_t            size;
    uint32_t            flags;
    int                 priority;
    
    /* Callbacks */
    uint32_t (*read)(void *opaque, uint16_t offset, int size);
    void (*write)(void *opaque, uint16_t offset, uint32_t val, int size);
    void                *opaque;
    
    /* Debug info */
    const char          *name;
    
    /* Statistics */
    uint64_t            read_count;
    uint64_t            write_count;
    
} pio_region_t;

/* ===========================================================================
 * PIO Dispatch Table
 * ===========================================================================
 */

typedef struct pio_dispatch {
    /* Region registry */
    pio_region_t        regions[PIO_MAX_REGIONS];
    int                 region_count;
    
    /* Fast lookup table: maps port -> region index (-1 if none) */
    int16_t             port_map[PIO_PORT_COUNT];
    
    /* Default handlers for unassigned ports */
    uint32_t (*default_read)(void *opaque, uint16_t port, int size);
    void (*default_write)(void *opaque, uint16_t port, uint32_t val, int size);
    void                *default_opaque;
    
    /* Global statistics */
    uint64_t            total_reads;
    uint64_t            total_writes;
    uint64_t            unhandled_reads;
    uint64_t            unhandled_writes;
    
    /* Lock for thread safety */
    spinlock_t          lock;
    
} pio_dispatch_t;

/* ===========================================================================
 * Global Instance
 * ===========================================================================
 */

static pio_dispatch_t *g_pio_dispatch = NULL;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Create PIO dispatch table
 */
pio_dispatch_t *pio_dispatch_create(void)
{
    pio_dispatch_t *pio;
    int i;
    
    pio = kzalloc(sizeof(pio_dispatch_t), GFP_KERNEL);
    if (!pio) {
        return NULL;
    }
    
    /* Initialize port map to no region */
    for (i = 0; i < PIO_PORT_COUNT; i++) {
        pio->port_map[i] = -1;
    }
    
    spinlock_init(&pio->lock);
    
    pr_info("pio: Created dispatch table\n");
    
    return pio;
}

/**
 * Destroy PIO dispatch table
 */
void pio_dispatch_destroy(pio_dispatch_t *pio)
{
    if (!pio) {
        return;
    }
    
    pr_info("pio: Destroyed (reads=%llu writes=%llu unhandled_r=%llu unhandled_w=%llu)\n",
            pio->total_reads, pio->total_writes,
            pio->unhandled_reads, pio->unhandled_writes);
    
    kfree(pio);
}

/**
 * Initialize global PIO dispatch
 */
int pio_init(void)
{
    if (g_pio_dispatch) {
        return 0;  /* Already initialized */
    }
    
    g_pio_dispatch = pio_dispatch_create();
    if (!g_pio_dispatch) {
        return -ENOMEM;
    }
    
    return 0;
}

/**
 * Shutdown global PIO dispatch
 */
void pio_shutdown(void)
{
    if (g_pio_dispatch) {
        pio_dispatch_destroy(g_pio_dispatch);
        g_pio_dispatch = NULL;
    }
}

/* ===========================================================================
 * Region Registration
 * ===========================================================================
 */

/**
 * Register PIO region
 */
int pio_register_region(pio_dispatch_t *pio, uint16_t base, uint16_t size,
                        uint32_t (*read)(void *opaque, uint16_t offset, int size),
                        void (*write)(void *opaque, uint16_t offset, uint32_t val, int size),
                        void *opaque, const char *name, int priority)
{
    pio_region_t *region;
    unsigned long flags;
    int idx, i;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio || size == 0) {
        return -EINVAL;
    }
    
    /* Check for overflow */
    if ((uint32_t)base + size > PIO_PORT_COUNT) {
        return -EINVAL;
    }
    
    spin_lock_irqsave(&pio->lock, flags);
    
    /* Find free region slot */
    idx = -1;
    for (i = 0; i < PIO_MAX_REGIONS; i++) {
        if (!(pio->regions[i].flags & PIO_REGION_ACTIVE)) {
            idx = i;
            break;
        }
    }
    
    if (idx < 0) {
        spin_unlock_irqrestore(&pio->lock, flags);
        return -ENOMEM;
    }
    
    /* Check for conflicts with higher priority regions */
    for (i = 0; i < pio->region_count; i++) {
        pio_region_t *other = &pio->regions[i];
        if (!(other->flags & PIO_REGION_ACTIVE)) {
            continue;
        }
        
        /* Check overlap */
        if (base < other->base + other->size && base + size > other->base) {
            if (other->priority >= priority) {
                spin_unlock_irqrestore(&pio->lock, flags);
                pr_err("pio: Region 0x%04x-0x%04x conflicts with '%s'\n",
                       base, base + size - 1, other->name);
                return -EEXIST;
            }
        }
    }
    
    /* Setup region */
    region = &pio->regions[idx];
    region->base = base;
    region->size = size;
    region->flags = PIO_REGION_ACTIVE;
    region->priority = priority;
    region->read = read;
    region->write = write;
    region->opaque = opaque;
    region->name = name;
    region->read_count = 0;
    region->write_count = 0;
    
    /* Update port map */
    for (i = 0; i < size; i++) {
        uint16_t port = base + i;
        int existing = pio->port_map[port];
        
        /* Only override if we have higher priority */
        if (existing < 0 || pio->regions[existing].priority < priority) {
            pio->port_map[port] = idx;
        }
    }
    
    if (idx >= pio->region_count) {
        pio->region_count = idx + 1;
    }
    
    spin_unlock_irqrestore(&pio->lock, flags);
    
    pr_debug("pio: Registered '%s' at 0x%04x-0x%04x (priority %d)\n",
             name ? name : "unnamed", base, base + size - 1, priority);
    
    return idx;
}

/**
 * Unregister PIO region
 */
void pio_unregister_region(pio_dispatch_t *pio, int region_id)
{
    pio_region_t *region;
    unsigned long flags;
    int i;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio || region_id < 0 || region_id >= PIO_MAX_REGIONS) {
        return;
    }
    
    spin_lock_irqsave(&pio->lock, flags);
    
    region = &pio->regions[region_id];
    if (!(region->flags & PIO_REGION_ACTIVE)) {
        spin_unlock_irqrestore(&pio->lock, flags);
        return;
    }
    
    /* Clear port map entries */
    for (i = 0; i < region->size; i++) {
        uint16_t port = region->base + i;
        if (pio->port_map[port] == region_id) {
            pio->port_map[port] = -1;
            
            /* Find next highest priority region covering this port */
            for (int j = 0; j < pio->region_count; j++) {
                if (j == region_id) continue;
                pio_region_t *other = &pio->regions[j];
                if (!(other->flags & PIO_REGION_ACTIVE)) continue;
                if (port >= other->base && port < other->base + other->size) {
                    if (pio->port_map[port] < 0 ||
                        pio->regions[pio->port_map[port]].priority < other->priority) {
                        pio->port_map[port] = j;
                    }
                }
            }
        }
    }
    
    pr_debug("pio: Unregistered '%s' from 0x%04x-0x%04x\n",
             region->name ? region->name : "unnamed",
             region->base, region->base + region->size - 1);
    
    region->flags = 0;
    
    spin_unlock_irqrestore(&pio->lock, flags);
}

/**
 * Unregister PIO region by base address
 */
void pio_unregister_region_by_addr(pio_dispatch_t *pio, uint16_t base)
{
    int i;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio) {
        return;
    }
    
    for (i = 0; i < pio->region_count; i++) {
        if ((pio->regions[i].flags & PIO_REGION_ACTIVE) &&
            pio->regions[i].base == base) {
            pio_unregister_region(pio, i);
            return;
        }
    }
}

/* ===========================================================================
 * I/O Dispatch
 * ===========================================================================
 */

/**
 * Handle PIO read
 */
uint32_t pio_read(pio_dispatch_t *pio, uint16_t port, int size)
{
    pio_region_t *region;
    int idx;
    uint32_t val;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio) {
        return 0xFFFFFFFF;
    }
    
    pio->total_reads++;
    
    idx = pio->port_map[port];
    if (idx >= 0) {
        region = &pio->regions[idx];
        region->read_count++;
        
        if (region->read) {
            val = region->read(region->opaque, port - region->base, size);
        } else {
            val = 0xFFFFFFFF;
        }
        
        return val;
    }
    
    /* No region registered */
    pio->unhandled_reads++;
    
    if (pio->default_read) {
        return pio->default_read(pio->default_opaque, port, size);
    }
    
    /* Return all 1s for unhandled reads */
    return 0xFFFFFFFF;
}

/**
 * Handle PIO write
 */
void pio_write(pio_dispatch_t *pio, uint16_t port, uint32_t val, int size)
{
    pio_region_t *region;
    int idx;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio) {
        return;
    }
    
    pio->total_writes++;
    
    idx = pio->port_map[port];
    if (idx >= 0) {
        region = &pio->regions[idx];
        region->write_count++;
        
        if (region->write) {
            region->write(region->opaque, port - region->base, val, size);
        }
        
        return;
    }
    
    /* No region registered */
    pio->unhandled_writes++;
    
    if (pio->default_write) {
        pio->default_write(pio->default_opaque, port, val, size);
    }
}

/* ===========================================================================
 * Convenience Wrappers
 * ===========================================================================
 */

/**
 * Read byte from port
 */
uint8_t pio_read8(uint16_t port)
{
    return (uint8_t)pio_read(NULL, port, 1);
}

/**
 * Read word from port
 */
uint16_t pio_read16(uint16_t port)
{
    return (uint16_t)pio_read(NULL, port, 2);
}

/**
 * Read dword from port
 */
uint32_t pio_read32(uint16_t port)
{
    return pio_read(NULL, port, 4);
}

/**
 * Write byte to port
 */
void pio_write8(uint16_t port, uint8_t val)
{
    pio_write(NULL, port, val, 1);
}

/**
 * Write word to port
 */
void pio_write16(uint16_t port, uint16_t val)
{
    pio_write(NULL, port, val, 2);
}

/**
 * Write dword to port
 */
void pio_write32(uint16_t port, uint32_t val)
{
    pio_write(NULL, port, val, 4);
}

/* ===========================================================================
 * String I/O (REP INS/OUTS)
 * ===========================================================================
 */

/**
 * Read string from port (REP INSB/W/D)
 */
void pio_read_string(uint16_t port, void *buf, int size, int count)
{
    uint8_t *ptr = buf;
    int i;
    
    for (i = 0; i < count; i++) {
        uint32_t val = pio_read(NULL, port, size);
        
        switch (size) {
        case 1:
            *ptr++ = val;
            break;
        case 2:
            *(uint16_t *)ptr = val;
            ptr += 2;
            break;
        case 4:
            *(uint32_t *)ptr = val;
            ptr += 4;
            break;
        }
    }
}

/**
 * Write string to port (REP OUTSB/W/D)
 */
void pio_write_string(uint16_t port, const void *buf, int size, int count)
{
    const uint8_t *ptr = buf;
    int i;
    
    for (i = 0; i < count; i++) {
        uint32_t val;
        
        switch (size) {
        case 1:
            val = *ptr++;
            break;
        case 2:
            val = *(const uint16_t *)ptr;
            ptr += 2;
            break;
        case 4:
            val = *(const uint32_t *)ptr;
            ptr += 4;
            break;
        default:
            return;
        }
        
        pio_write(NULL, port, val, size);
    }
}

/* ===========================================================================
 * Default Handler
 * ===========================================================================
 */

/**
 * Set default handler for unassigned ports
 */
void pio_set_default_handler(pio_dispatch_t *pio,
                             uint32_t (*read)(void *opaque, uint16_t port, int size),
                             void (*write)(void *opaque, uint16_t port, uint32_t val, int size),
                             void *opaque)
{
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio) {
        return;
    }
    
    pio->default_read = read;
    pio->default_write = write;
    pio->default_opaque = opaque;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump PIO dispatch state
 */
void pio_dump(pio_dispatch_t *pio)
{
    int i;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio) {
        return;
    }
    
    pr_info("PIO Dispatch State:\n");
    pr_info("  Total reads:     %llu\n", pio->total_reads);
    pr_info("  Total writes:    %llu\n", pio->total_writes);
    pr_info("  Unhandled reads: %llu\n", pio->unhandled_reads);
    pr_info("  Unhandled writes:%llu\n", pio->unhandled_writes);
    pr_info("  Regions (%d):\n", pio->region_count);
    
    for (i = 0; i < pio->region_count; i++) {
        pio_region_t *r = &pio->regions[i];
        if (r->flags & PIO_REGION_ACTIVE) {
            pr_info("    [%d] 0x%04x-0x%04x '%s' pri=%d r=%llu w=%llu\n",
                    i, r->base, r->base + r->size - 1,
                    r->name ? r->name : "unnamed",
                    r->priority, r->read_count, r->write_count);
        }
    }
}

/**
 * Find region by port
 */
const char *pio_get_region_name(pio_dispatch_t *pio, uint16_t port)
{
    int idx;
    
    if (!pio) {
        pio = g_pio_dispatch;
    }
    if (!pio) {
        return NULL;
    }
    
    idx = pio->port_map[port];
    if (idx >= 0) {
        return pio->regions[idx].name;
    }
    
    return NULL;
}
