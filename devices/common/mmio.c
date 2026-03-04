/* ===========================================================================
 * QuantaVirt Hypervisor - Memory-Mapped I/O Infrastructure
 * File: devices/common/mmio.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Memory-Mapped I/O (MMIO) dispatch infrastructure for device emulation.
 *
 * MMIO Overview:
 *   - Devices mapped into physical address space
 *   - Access via normal memory load/store instructions
 *   - EPT/NPT violations trigger VM exits for emulation
 *   - Supports 1, 2, 4, 8 byte accesses
 *
 * Dispatch Architecture:
 *   - Region-based registration with base address and size
 *   - Interval tree for efficient O(log n) lookup
 *   - Support for overlapping regions (priority-based)
 *   - ROM regions (read-only)
 *   - Coalesced writes for performance
 *
 * Common MMIO Regions:
 *   0x000A0000-0x000BFFFF: VGA framebuffer (128KB)
 *   0x000C0000-0x000FFFFF: ROM area (256KB)
 *   0xFEC00000-0xFEC003FF: I/O APIC
 *   0xFED00000-0xFED003FF: HPET
 *   0xFEE00000-0xFEEFFFFF: Local APIC
 *   0xE0000000-0xEFFFFFFF: PCI MMIO (256MB typical)
 *   0xB0000000-0xBFFFFFFF: PCIe ECAM (256MB)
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

#define MMIO_MAX_REGIONS        512     /* Maximum registered regions */

/* Region flags */
#define MMIO_REGION_ACTIVE      (1 << 0)
#define MMIO_REGION_ROM         (1 << 1)    /* Read-only */
#define MMIO_REGION_COALESCE    (1 << 2)    /* Coalesce writes */
#define MMIO_REGION_EVENTFD     (1 << 3)    /* ioeventfd enabled */
#define MMIO_REGION_POSTED      (1 << 4)    /* Posted writes (no sync) */
#define MMIO_REGION_ROMD        (1 << 5)    /* ROM + direct mapping */

/* Access flags for callbacks */
#define MMIO_ACCESS_READ        0
#define MMIO_ACCESS_WRITE       1

/* ===========================================================================
 * MMIO Region
 * ===========================================================================
 */

typedef struct mmio_region {
    uint64_t            base;
    uint64_t            size;
    uint32_t            flags;
    int                 priority;
    
    /* Callbacks */
    uint64_t (*read)(void *opaque, uint64_t offset, int size);
    void (*write)(void *opaque, uint64_t offset, uint64_t val, int size);
    void                *opaque;
    
    /* Debug info */
    const char          *name;
    
    /* Direct memory backing (for ROM/RAM regions) */
    void                *memory;
    
    /* Statistics */
    uint64_t            read_count;
    uint64_t            write_count;
    uint64_t            read_bytes;
    uint64_t            write_bytes;
    
    /* Interval tree linkage */
    struct mmio_region  *left;
    struct mmio_region  *right;
    struct mmio_region  *parent;
    uint64_t            max_end;        /* Max end address in subtree */
    
} mmio_region_t;

/* ===========================================================================
 * MMIO Dispatch Table
 * ===========================================================================
 */

typedef struct mmio_dispatch {
    /* Region registry */
    mmio_region_t       regions[MMIO_MAX_REGIONS];
    int                 region_count;
    
    /* Interval tree root */
    mmio_region_t       *tree_root;
    
    /* Default handlers for unassigned addresses */
    uint64_t (*default_read)(void *opaque, uint64_t addr, int size);
    void (*default_write)(void *opaque, uint64_t addr, uint64_t val, int size);
    void                *default_opaque;
    
    /* Global statistics */
    uint64_t            total_reads;
    uint64_t            total_writes;
    uint64_t            unhandled_reads;
    uint64_t            unhandled_writes;
    
    /* Write coalescing buffer */
    struct {
        uint64_t        addr;
        uint64_t        val;
        int             size;
        mmio_region_t   *region;
        bool            pending;
    } coalesce;
    
    /* Lock for thread safety */
    spinlock_t          lock;
    
} mmio_dispatch_t;

/* ===========================================================================
 * Global Instance
 * ===========================================================================
 */

static mmio_dispatch_t *g_mmio_dispatch = NULL;

/* ===========================================================================
 * Interval Tree Operations
 * ===========================================================================
 */

/**
 * Update max_end for a node and ancestors
 */
static void mmio_tree_update_max(mmio_region_t *node)
{
    while (node) {
        uint64_t max = node->base + node->size;
        
        if (node->left && node->left->max_end > max) {
            max = node->left->max_end;
        }
        if (node->right && node->right->max_end > max) {
            max = node->right->max_end;
        }
        
        if (node->max_end == max) {
            break;  /* No change, stop propagation */
        }
        
        node->max_end = max;
        node = node->parent;
    }
}

/**
 * Insert region into interval tree
 */
static void mmio_tree_insert(mmio_dispatch_t *mmio, mmio_region_t *region)
{
    mmio_region_t **link = &mmio->tree_root;
    mmio_region_t *parent = NULL;
    
    region->left = NULL;
    region->right = NULL;
    region->max_end = region->base + region->size;
    
    while (*link) {
        parent = *link;
        
        if (region->base < parent->base) {
            link = &parent->left;
        } else {
            link = &parent->right;
        }
    }
    
    *link = region;
    region->parent = parent;
    
    mmio_tree_update_max(region);
}

/**
 * Remove region from interval tree
 */
static void mmio_tree_remove(mmio_dispatch_t *mmio, mmio_region_t *region)
{
    mmio_region_t *replacement = NULL;
    mmio_region_t *child;
    mmio_region_t **parent_link;
    
    /* Find parent link */
    if (region->parent) {
        if (region->parent->left == region) {
            parent_link = &region->parent->left;
        } else {
            parent_link = &region->parent->right;
        }
    } else {
        parent_link = &mmio->tree_root;
    }
    
    if (!region->left) {
        child = region->right;
    } else if (!region->right) {
        child = region->left;
    } else {
        /* Find in-order successor */
        replacement = region->right;
        while (replacement->left) {
            replacement = replacement->left;
        }
        
        /* Remove successor from its position */
        if (replacement->parent != region) {
            replacement->parent->left = replacement->right;
            if (replacement->right) {
                replacement->right->parent = replacement->parent;
            }
            mmio_tree_update_max(replacement->parent);
            
            replacement->right = region->right;
            region->right->parent = replacement;
        }
        
        replacement->left = region->left;
        region->left->parent = replacement;
        
        child = replacement;
    }
    
    *parent_link = child;
    if (child) {
        child->parent = region->parent;
    }
    
    if (region->parent) {
        mmio_tree_update_max(region->parent);
    }
    
    region->left = NULL;
    region->right = NULL;
    region->parent = NULL;
}

/**
 * Find region containing address
 */
static mmio_region_t *mmio_tree_find(mmio_dispatch_t *mmio, uint64_t addr)
{
    mmio_region_t *node = mmio->tree_root;
    mmio_region_t *best = NULL;
    
    while (node) {
        if (addr >= node->base && addr < node->base + node->size) {
            /* This region contains the address */
            if (!best || node->priority > best->priority) {
                best = node;
            }
        }
        
        /* Traverse based on interval tree properties */
        if (node->left && addr < node->left->max_end) {
            node = node->left;
        } else if (addr >= node->base) {
            node = node->right;
        } else {
            break;
        }
    }
    
    return best;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Create MMIO dispatch table
 */
mmio_dispatch_t *mmio_dispatch_create(void)
{
    mmio_dispatch_t *mmio;
    
    mmio = kzalloc(sizeof(mmio_dispatch_t), GFP_KERNEL);
    if (!mmio) {
        return NULL;
    }
    
    spinlock_init(&mmio->lock);
    
    pr_info("mmio: Created dispatch table\n");
    
    return mmio;
}

/**
 * Destroy MMIO dispatch table
 */
void mmio_dispatch_destroy(mmio_dispatch_t *mmio)
{
    if (!mmio) {
        return;
    }
    
    pr_info("mmio: Destroyed (reads=%llu writes=%llu unhandled_r=%llu unhandled_w=%llu)\n",
            mmio->total_reads, mmio->total_writes,
            mmio->unhandled_reads, mmio->unhandled_writes);
    
    kfree(mmio);
}

/**
 * Initialize global MMIO dispatch
 */
int mmio_init(void)
{
    if (g_mmio_dispatch) {
        return 0;
    }
    
    g_mmio_dispatch = mmio_dispatch_create();
    if (!g_mmio_dispatch) {
        return -ENOMEM;
    }
    
    return 0;
}

/**
 * Shutdown global MMIO dispatch
 */
void mmio_shutdown(void)
{
    if (g_mmio_dispatch) {
        mmio_dispatch_destroy(g_mmio_dispatch);
        g_mmio_dispatch = NULL;
    }
}

/* ===========================================================================
 * Region Registration
 * ===========================================================================
 */

/**
 * Register MMIO region
 */
int mmio_register_region(mmio_dispatch_t *mmio, uint64_t base, uint64_t size,
                         uint64_t (*read)(void *opaque, uint64_t offset, int size),
                         void (*write)(void *opaque, uint64_t offset, uint64_t val, int size),
                         void *opaque, const char *name, uint32_t flags, int priority)
{
    mmio_region_t *region;
    unsigned long lock_flags;
    int idx;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio || size == 0) {
        return -EINVAL;
    }
    
    spin_lock_irqsave(&mmio->lock, lock_flags);
    
    /* Find free region slot */
    idx = -1;
    for (int i = 0; i < MMIO_MAX_REGIONS; i++) {
        if (!(mmio->regions[i].flags & MMIO_REGION_ACTIVE)) {
            idx = i;
            break;
        }
    }
    
    if (idx < 0) {
        spin_unlock_irqrestore(&mmio->lock, lock_flags);
        return -ENOMEM;
    }
    
    /* Setup region */
    region = &mmio->regions[idx];
    region->base = base;
    region->size = size;
    region->flags = flags | MMIO_REGION_ACTIVE;
    region->priority = priority;
    region->read = read;
    region->write = write;
    region->opaque = opaque;
    region->name = name;
    region->memory = NULL;
    region->read_count = 0;
    region->write_count = 0;
    region->read_bytes = 0;
    region->write_bytes = 0;
    
    /* Insert into interval tree */
    mmio_tree_insert(mmio, region);
    
    if (idx >= mmio->region_count) {
        mmio->region_count = idx + 1;
    }
    
    spin_unlock_irqrestore(&mmio->lock, lock_flags);
    
    pr_debug("mmio: Registered '%s' at 0x%llx-0x%llx (priority %d, flags 0x%x)\n",
             name ? name : "unnamed", base, base + size - 1, priority, flags);
    
    return idx;
}

/**
 * Register ROM region with memory backing
 */
int mmio_register_rom(mmio_dispatch_t *mmio, uint64_t base, uint64_t size,
                      void *memory, const char *name, int priority)
{
    mmio_region_t *region;
    int idx;
    
    idx = mmio_register_region(mmio, base, size, NULL, NULL, NULL, name,
                               MMIO_REGION_ROM, priority);
    if (idx < 0) {
        return idx;
    }
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    
    region = &mmio->regions[idx];
    region->memory = memory;
    
    return idx;
}

/**
 * Unregister MMIO region
 */
void mmio_unregister_region(mmio_dispatch_t *mmio, int region_id)
{
    mmio_region_t *region;
    unsigned long flags;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio || region_id < 0 || region_id >= MMIO_MAX_REGIONS) {
        return;
    }
    
    spin_lock_irqsave(&mmio->lock, flags);
    
    region = &mmio->regions[region_id];
    if (!(region->flags & MMIO_REGION_ACTIVE)) {
        spin_unlock_irqrestore(&mmio->lock, flags);
        return;
    }
    
    /* Flush coalesced write if pending for this region */
    if (mmio->coalesce.pending && mmio->coalesce.region == region) {
        mmio->coalesce.pending = false;
    }
    
    /* Remove from interval tree */
    mmio_tree_remove(mmio, region);
    
    pr_debug("mmio: Unregistered '%s' from 0x%llx-0x%llx\n",
             region->name ? region->name : "unnamed",
             region->base, region->base + region->size - 1);
    
    region->flags = 0;
    
    spin_unlock_irqrestore(&mmio->lock, flags);
}

/**
 * Unregister MMIO region by base address
 */
void mmio_unregister_region_by_addr(mmio_dispatch_t *mmio, uint64_t base)
{
    int i;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio) {
        return;
    }
    
    for (i = 0; i < mmio->region_count; i++) {
        if ((mmio->regions[i].flags & MMIO_REGION_ACTIVE) &&
            mmio->regions[i].base == base) {
            mmio_unregister_region(mmio, i);
            return;
        }
    }
}

/* ===========================================================================
 * MMIO Dispatch
 * ===========================================================================
 */

/**
 * Flush coalesced write
 */
static void mmio_flush_coalesce(mmio_dispatch_t *mmio)
{
    if (!mmio->coalesce.pending) {
        return;
    }
    
    mmio_region_t *region = mmio->coalesce.region;
    if (region && region->write) {
        region->write(region->opaque,
                      mmio->coalesce.addr - region->base,
                      mmio->coalesce.val,
                      mmio->coalesce.size);
    }
    
    mmio->coalesce.pending = false;
}

/**
 * Handle MMIO read
 */
uint64_t mmio_read(mmio_dispatch_t *mmio, uint64_t addr, int size)
{
    mmio_region_t *region;
    uint64_t val;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio) {
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    
    mmio->total_reads++;
    
    /* Flush any pending coalesced write */
    mmio_flush_coalesce(mmio);
    
    region = mmio_tree_find(mmio, addr);
    if (region) {
        region->read_count++;
        region->read_bytes += size;
        
        /* Check for direct memory backing */
        if (region->memory) {
            uint64_t offset = addr - region->base;
            switch (size) {
            case 1:
                val = *(uint8_t *)((uintptr_t)region->memory + offset);
                break;
            case 2:
                val = *(uint16_t *)((uintptr_t)region->memory + offset);
                break;
            case 4:
                val = *(uint32_t *)((uintptr_t)region->memory + offset);
                break;
            case 8:
                val = *(uint64_t *)((uintptr_t)region->memory + offset);
                break;
            default:
                val = 0xFFFFFFFFFFFFFFFFULL;
            }
            return val;
        }
        
        if (region->read) {
            return region->read(region->opaque, addr - region->base, size);
        }
        
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    
    /* No region registered */
    mmio->unhandled_reads++;
    
    if (mmio->default_read) {
        return mmio->default_read(mmio->default_opaque, addr, size);
    }
    
    return 0xFFFFFFFFFFFFFFFFULL;
}

/**
 * Handle MMIO write
 */
void mmio_write(mmio_dispatch_t *mmio, uint64_t addr, uint64_t val, int size)
{
    mmio_region_t *region;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio) {
        return;
    }
    
    mmio->total_writes++;
    
    region = mmio_tree_find(mmio, addr);
    if (region) {
        /* ROM regions are read-only */
        if (region->flags & MMIO_REGION_ROM) {
            return;
        }
        
        region->write_count++;
        region->write_bytes += size;
        
        /* Handle write coalescing */
        if (region->flags & MMIO_REGION_COALESCE) {
            if (mmio->coalesce.pending && 
                mmio->coalesce.region == region &&
                mmio->coalesce.addr + mmio->coalesce.size == addr &&
                mmio->coalesce.size + size <= 8) {
                /* Coalesce with pending write */
                mmio->coalesce.val |= (val << (mmio->coalesce.size * 8));
                mmio->coalesce.size += size;
                return;
            }
            
            /* Flush any pending write */
            mmio_flush_coalesce(mmio);
            
            /* Start new coalesced write */
            mmio->coalesce.addr = addr;
            mmio->coalesce.val = val;
            mmio->coalesce.size = size;
            mmio->coalesce.region = region;
            mmio->coalesce.pending = true;
            return;
        }
        
        /* Flush any pending coalesced write from different region */
        if (mmio->coalesce.pending && mmio->coalesce.region != region) {
            mmio_flush_coalesce(mmio);
        }
        
        if (region->write) {
            region->write(region->opaque, addr - region->base, val, size);
        }
        
        return;
    }
    
    /* No region registered */
    mmio->unhandled_writes++;
    
    if (mmio->default_write) {
        mmio->default_write(mmio->default_opaque, addr, val, size);
    }
}

/* ===========================================================================
 * Convenience Wrappers
 * ===========================================================================
 */

uint8_t mmio_read8(uint64_t addr)
{
    return (uint8_t)mmio_read(NULL, addr, 1);
}

uint16_t mmio_read16(uint64_t addr)
{
    return (uint16_t)mmio_read(NULL, addr, 2);
}

uint32_t mmio_read32(uint64_t addr)
{
    return (uint32_t)mmio_read(NULL, addr, 4);
}

uint64_t mmio_read64(uint64_t addr)
{
    return mmio_read(NULL, addr, 8);
}

void mmio_write8(uint64_t addr, uint8_t val)
{
    mmio_write(NULL, addr, val, 1);
}

void mmio_write16(uint64_t addr, uint16_t val)
{
    mmio_write(NULL, addr, val, 2);
}

void mmio_write32(uint64_t addr, uint32_t val)
{
    mmio_write(NULL, addr, val, 4);
}

void mmio_write64(uint64_t addr, uint64_t val)
{
    mmio_write(NULL, addr, val, 8);
}

/* ===========================================================================
 * Bulk Operations
 * ===========================================================================
 */

/**
 * Read block of data from MMIO
 */
void mmio_read_block(uint64_t addr, void *buf, size_t len)
{
    uint8_t *ptr = buf;
    
    while (len >= 8) {
        *(uint64_t *)ptr = mmio_read64(addr);
        ptr += 8;
        addr += 8;
        len -= 8;
    }
    
    while (len >= 4) {
        *(uint32_t *)ptr = mmio_read32(addr);
        ptr += 4;
        addr += 4;
        len -= 4;
    }
    
    while (len > 0) {
        *ptr = mmio_read8(addr);
        ptr++;
        addr++;
        len--;
    }
}

/**
 * Write block of data to MMIO
 */
void mmio_write_block(uint64_t addr, const void *buf, size_t len)
{
    const uint8_t *ptr = buf;
    
    while (len >= 8) {
        mmio_write64(addr, *(const uint64_t *)ptr);
        ptr += 8;
        addr += 8;
        len -= 8;
    }
    
    while (len >= 4) {
        mmio_write32(addr, *(const uint32_t *)ptr);
        ptr += 4;
        addr += 4;
        len -= 4;
    }
    
    while (len > 0) {
        mmio_write8(addr, *ptr);
        ptr++;
        addr++;
        len--;
    }
}

/* ===========================================================================
 * Default Handler
 * ===========================================================================
 */

/**
 * Set default handler for unassigned addresses
 */
void mmio_set_default_handler(mmio_dispatch_t *mmio,
                              uint64_t (*read)(void *opaque, uint64_t addr, int size),
                              void (*write)(void *opaque, uint64_t addr, uint64_t val, int size),
                              void *opaque)
{
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio) {
        return;
    }
    
    mmio->default_read = read;
    mmio->default_write = write;
    mmio->default_opaque = opaque;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump MMIO dispatch state
 */
void mmio_dump(mmio_dispatch_t *mmio)
{
    int i;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio) {
        return;
    }
    
    pr_info("MMIO Dispatch State:\n");
    pr_info("  Total reads:      %llu\n", mmio->total_reads);
    pr_info("  Total writes:     %llu\n", mmio->total_writes);
    pr_info("  Unhandled reads:  %llu\n", mmio->unhandled_reads);
    pr_info("  Unhandled writes: %llu\n", mmio->unhandled_writes);
    pr_info("  Regions (%d):\n", mmio->region_count);
    
    for (i = 0; i < mmio->region_count; i++) {
        mmio_region_t *r = &mmio->regions[i];
        if (r->flags & MMIO_REGION_ACTIVE) {
            pr_info("    [%d] 0x%llx-0x%llx '%s' pri=%d flags=0x%x\n",
                    i, r->base, r->base + r->size - 1,
                    r->name ? r->name : "unnamed",
                    r->priority, r->flags);
            pr_info("        reads=%llu (%llu bytes) writes=%llu (%llu bytes)\n",
                    r->read_count, r->read_bytes,
                    r->write_count, r->write_bytes);
        }
    }
}

/**
 * Find region by address
 */
const char *mmio_get_region_name(mmio_dispatch_t *mmio, uint64_t addr)
{
    mmio_region_t *region;
    
    if (!mmio) {
        mmio = g_mmio_dispatch;
    }
    if (!mmio) {
        return NULL;
    }
    
    region = mmio_tree_find(mmio, addr);
    if (region) {
        return region->name;
    }
    
    return NULL;
}
