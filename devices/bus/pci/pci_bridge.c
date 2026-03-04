/* ===========================================================================
 * QuantaVirt Hypervisor - PCI Bridge Emulation
 * File: devices/bus/pci/pci_bridge.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PCI-to-PCI bridge emulation for multi-bus topologies.
 *
 * A PCI bridge connects two PCI buses:
 *   - Primary bus: The bus the bridge is attached to
 *   - Secondary bus: The bus behind the bridge
 *
 * Bridges have a Type 1 configuration header with additional registers:
 *   - Bus numbers (primary, secondary, subordinate)
 *   - I/O window (base/limit)
 *   - Memory window (base/limit)
 *   - Prefetchable memory window (base/limit, 64-bit capable)
 *   - Bridge control register
 *
 * Windows define the address ranges that are forwarded across the bridge:
 *   - Addresses within the window are forwarded to the secondary bus
 *   - Addresses outside the window are forwarded to the primary bus
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

void pci_bridge_update_io_window(pci_device_t *dev);
void pci_bridge_update_mem_window(pci_device_t *dev);
void pci_bridge_update_pref_window(pci_device_t *dev);

/* ===========================================================================
 * Bridge Configuration Space Registers (Type 1 Header)
 * ===========================================================================
 */

/* Standard header fields (same as Type 0) */
#define PCI_BRIDGE_VENDOR_ID        0x00
#define PCI_BRIDGE_DEVICE_ID        0x02
#define PCI_BRIDGE_COMMAND          0x04
#define PCI_BRIDGE_STATUS           0x06
#define PCI_BRIDGE_REVISION         0x08
#define PCI_BRIDGE_CLASS            0x09
#define PCI_BRIDGE_CACHE_LINE       0x0C
#define PCI_BRIDGE_LATENCY          0x0D
#define PCI_BRIDGE_HEADER_TYPE      0x0E
#define PCI_BRIDGE_BIST             0x0F

/* BARs (only 2 for bridges) */
#define PCI_BRIDGE_BAR0             0x10
#define PCI_BRIDGE_BAR1             0x14

/* Bus numbers */
#define PCI_BRIDGE_PRIMARY_BUS      0x18
#define PCI_BRIDGE_SECONDARY_BUS    0x19
#define PCI_BRIDGE_SUBORDINATE_BUS  0x1A
#define PCI_BRIDGE_SEC_LATENCY      0x1B

/* I/O window */
#define PCI_BRIDGE_IO_BASE          0x1C
#define PCI_BRIDGE_IO_LIMIT         0x1D
#define PCI_BRIDGE_SEC_STATUS       0x1E

/* Memory window */
#define PCI_BRIDGE_MEMORY_BASE      0x20
#define PCI_BRIDGE_MEMORY_LIMIT     0x22

/* Prefetchable memory window */
#define PCI_BRIDGE_PREF_BASE        0x24
#define PCI_BRIDGE_PREF_LIMIT       0x26
#define PCI_BRIDGE_PREF_BASE_UPPER  0x28
#define PCI_BRIDGE_PREF_LIMIT_UPPER 0x2C

/* I/O window (upper 16 bits for 32-bit I/O) */
#define PCI_BRIDGE_IO_BASE_UPPER    0x30
#define PCI_BRIDGE_IO_LIMIT_UPPER   0x32

/* Other */
#define PCI_BRIDGE_CAP_PTR          0x34
#define PCI_BRIDGE_ROM_ADDRESS      0x38
#define PCI_BRIDGE_INT_LINE         0x3C
#define PCI_BRIDGE_INT_PIN          0x3D
#define PCI_BRIDGE_CONTROL          0x3E

/* Bridge control register bits */
#define PCI_BRIDGE_CTL_PARITY       0x0001  /* Parity error response */
#define PCI_BRIDGE_CTL_SERR         0x0002  /* SERR enable */
#define PCI_BRIDGE_CTL_ISA          0x0004  /* ISA mode */
#define PCI_BRIDGE_CTL_VGA          0x0008  /* VGA enable */
#define PCI_BRIDGE_CTL_VGA16        0x0010  /* VGA 16-bit decode */
#define PCI_BRIDGE_CTL_MASTER_ABORT 0x0020  /* Master abort mode */
#define PCI_BRIDGE_CTL_BUS_RESET    0x0040  /* Secondary bus reset */
#define PCI_BRIDGE_CTL_FAST_B2B     0x0080  /* Fast back-to-back */
#define PCI_BRIDGE_CTL_DISCARD_TIMER 0x0100 /* Primary discard timer */
#define PCI_BRIDGE_CTL_SEC_DISCARD  0x0200  /* Secondary discard timer */
#define PCI_BRIDGE_CTL_DISCARD_STATUS 0x0400 /* Discard timer status */
#define PCI_BRIDGE_CTL_DISCARD_SERR 0x0800  /* Discard timer SERR */

/* ===========================================================================
 * Bridge State
 * ===========================================================================
 */

typedef struct pci_bridge_state {
    /* Bus numbers */
    uint8_t         primary_bus;
    uint8_t         secondary_bus;
    uint8_t         subordinate_bus;
    
    /* I/O window (12-bit granularity, 4KB aligned) */
    uint32_t        io_base;
    uint32_t        io_limit;
    bool            io_enabled;
    
    /* Memory window (20-bit granularity, 1MB aligned) */
    uint32_t        mem_base;
    uint32_t        mem_limit;
    bool            mem_enabled;
    
    /* Prefetchable memory window (20-bit, 64-bit capable) */
    uint64_t        pref_base;
    uint64_t        pref_limit;
    bool            pref_enabled;
    bool            pref_64bit;
    
    /* Control flags */
    uint16_t        bridge_control;
    bool            vga_enabled;
    bool            isa_enabled;
    
    /* Secondary bus reference */
    pci_bus_t       *secondary;
    
} pci_bridge_state_t;

/* ===========================================================================
 * Bridge Operations
 * ===========================================================================
 */

/**
 * Handle bridge configuration space read
 */
static uint32_t pci_bridge_config_read(pci_device_t *dev, uint32_t offset, int size)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    uint32_t val = 0;
    
    /* Read from config space buffer by default */
    switch (size) {
    case 1:
        val = dev->config[offset];
        break;
    case 2:
        val = *(uint16_t *)&dev->config[offset];
        break;
    case 4:
        val = *(uint32_t *)&dev->config[offset];
        break;
    }
    
    return val;
}

/**
 * Handle bridge configuration space write
 */
static void pci_bridge_config_write(pci_device_t *dev, uint32_t offset,
                                    uint32_t val, int size)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    uint32_t old_val, new_val;
    
    /* Apply write mask */
    switch (size) {
    case 1:
        old_val = dev->config[offset];
        new_val = (old_val & ~dev->wmask[offset]) | (val & dev->wmask[offset]);
        new_val &= ~(val & dev->w1cmask[offset]);
        dev->config[offset] = new_val;
        break;
    case 2:
        old_val = *(uint16_t *)&dev->config[offset];
        new_val = (old_val & ~*(uint16_t *)&dev->wmask[offset]) |
                  (val & *(uint16_t *)&dev->wmask[offset]);
        new_val &= ~(val & *(uint16_t *)&dev->w1cmask[offset]);
        *(uint16_t *)&dev->config[offset] = new_val;
        break;
    case 4:
        old_val = *(uint32_t *)&dev->config[offset];
        new_val = (old_val & ~*(uint32_t *)&dev->wmask[offset]) |
                  (val & *(uint32_t *)&dev->wmask[offset]);
        new_val &= ~(val & *(uint32_t *)&dev->w1cmask[offset]);
        *(uint32_t *)&dev->config[offset] = new_val;
        break;
    }
    
    /* Handle special registers */
    switch (offset) {
    case PCI_BRIDGE_COMMAND:
        dev->command = *(uint16_t *)&dev->config[PCI_BRIDGE_COMMAND];
        break;
        
    case PCI_BRIDGE_PRIMARY_BUS:
    case PCI_BRIDGE_SECONDARY_BUS:
    case PCI_BRIDGE_SUBORDINATE_BUS:
        br->primary_bus = dev->config[PCI_BRIDGE_PRIMARY_BUS];
        br->secondary_bus = dev->config[PCI_BRIDGE_SECONDARY_BUS];
        br->subordinate_bus = dev->config[PCI_BRIDGE_SUBORDINATE_BUS];
        
        if (br->secondary) {
            br->secondary->bus_num = br->secondary_bus;
            br->secondary->secondary = br->secondary_bus;
            br->secondary->subordinate = br->subordinate_bus;
        }
        
        pr_debug("pci-bridge: Bus numbers: pri=%u sec=%u sub=%u\n",
                 br->primary_bus, br->secondary_bus, br->subordinate_bus);
        break;
        
    case PCI_BRIDGE_IO_BASE:
    case PCI_BRIDGE_IO_LIMIT:
    case PCI_BRIDGE_IO_BASE_UPPER:
    case PCI_BRIDGE_IO_LIMIT_UPPER:
        pci_bridge_update_io_window(dev);
        break;
        
    case PCI_BRIDGE_MEMORY_BASE:
    case PCI_BRIDGE_MEMORY_LIMIT:
        pci_bridge_update_mem_window(dev);
        break;
        
    case PCI_BRIDGE_PREF_BASE:
    case PCI_BRIDGE_PREF_LIMIT:
    case PCI_BRIDGE_PREF_BASE_UPPER:
    case PCI_BRIDGE_PREF_LIMIT_UPPER:
        pci_bridge_update_pref_window(dev);
        break;
        
    case PCI_BRIDGE_CONTROL:
        br->bridge_control = *(uint16_t *)&dev->config[PCI_BRIDGE_CONTROL];
        br->vga_enabled = (br->bridge_control & PCI_BRIDGE_CTL_VGA) != 0;
        br->isa_enabled = (br->bridge_control & PCI_BRIDGE_CTL_ISA) != 0;
        
        /* Handle secondary bus reset */
        if (br->bridge_control & PCI_BRIDGE_CTL_BUS_RESET) {
            if (br->secondary) {
                pr_info("pci-bridge: Secondary bus reset\n");
                pci_bus_reset(br->secondary);
            }
        }
        break;
    }
}

/**
 * Update I/O window configuration
 */
void pci_bridge_update_io_window(pci_device_t *dev)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    uint8_t io_base, io_limit;
    uint16_t io_base_upper, io_limit_upper;
    
    io_base = dev->config[PCI_BRIDGE_IO_BASE];
    io_limit = dev->config[PCI_BRIDGE_IO_LIMIT];
    io_base_upper = *(uint16_t *)&dev->config[PCI_BRIDGE_IO_BASE_UPPER];
    io_limit_upper = *(uint16_t *)&dev->config[PCI_BRIDGE_IO_LIMIT_UPPER];
    
    /* Check if 32-bit I/O is supported (type field in low 4 bits) */
    if ((io_base & 0x0F) == 0x01) {
        /* 32-bit I/O */
        br->io_base = ((uint32_t)(io_base & 0xF0) << 8) |
                      ((uint32_t)io_base_upper << 16);
        br->io_limit = ((uint32_t)(io_limit & 0xF0) << 8) |
                       ((uint32_t)io_limit_upper << 16) | 0xFFF;
    } else {
        /* 16-bit I/O */
        br->io_base = (uint32_t)(io_base & 0xF0) << 8;
        br->io_limit = ((uint32_t)(io_limit & 0xF0) << 8) | 0xFFF;
    }
    
    br->io_enabled = (br->io_base <= br->io_limit) &&
                     (dev->command & PCI_CMD_IO_SPACE);
    
    if (br->io_enabled) {
        pr_debug("pci-bridge: I/O window: 0x%04x-0x%04x\n",
                 br->io_base, br->io_limit);
    }
}

/**
 * Update memory window configuration
 */
void pci_bridge_update_mem_window(pci_device_t *dev)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    uint16_t mem_base, mem_limit;
    
    mem_base = *(uint16_t *)&dev->config[PCI_BRIDGE_MEMORY_BASE];
    mem_limit = *(uint16_t *)&dev->config[PCI_BRIDGE_MEMORY_LIMIT];
    
    /* Memory addresses are 1MB aligned, bits 19:4 */
    br->mem_base = ((uint32_t)(mem_base & 0xFFF0) << 16);
    br->mem_limit = ((uint32_t)(mem_limit & 0xFFF0) << 16) | 0xFFFFF;
    
    br->mem_enabled = (br->mem_base <= br->mem_limit) &&
                      (dev->command & PCI_CMD_MEM_SPACE);
    
    if (br->mem_enabled) {
        pr_debug("pci-bridge: Memory window: 0x%08x-0x%08x\n",
                 br->mem_base, br->mem_limit);
    }
}

/**
 * Update prefetchable memory window configuration
 */
void pci_bridge_update_pref_window(pci_device_t *dev)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    uint16_t pref_base, pref_limit;
    uint32_t pref_base_upper, pref_limit_upper;
    
    pref_base = *(uint16_t *)&dev->config[PCI_BRIDGE_PREF_BASE];
    pref_limit = *(uint16_t *)&dev->config[PCI_BRIDGE_PREF_LIMIT];
    pref_base_upper = *(uint32_t *)&dev->config[PCI_BRIDGE_PREF_BASE_UPPER];
    pref_limit_upper = *(uint32_t *)&dev->config[PCI_BRIDGE_PREF_LIMIT_UPPER];
    
    /* Check for 64-bit support */
    br->pref_64bit = ((pref_base & 0x0F) == 0x01);
    
    if (br->pref_64bit) {
        br->pref_base = ((uint64_t)(pref_base & 0xFFF0) << 16) |
                        ((uint64_t)pref_base_upper << 32);
        br->pref_limit = ((uint64_t)(pref_limit & 0xFFF0) << 16) |
                         ((uint64_t)pref_limit_upper << 32) | 0xFFFFF;
    } else {
        br->pref_base = ((uint64_t)(pref_base & 0xFFF0) << 16);
        br->pref_limit = ((uint64_t)(pref_limit & 0xFFF0) << 16) | 0xFFFFF;
    }
    
    br->pref_enabled = (br->pref_base <= br->pref_limit) &&
                       (dev->command & PCI_CMD_MEM_SPACE);
    
    if (br->pref_enabled) {
        pr_debug("pci-bridge: Prefetch window: 0x%llx-0x%llx%s\n",
                 br->pref_base, br->pref_limit,
                 br->pref_64bit ? " (64-bit)" : "");
    }
}

/* ===========================================================================
 * Address Routing
 * ===========================================================================
 */

/**
 * Check if an I/O address should be forwarded to secondary bus
 */
bool pci_bridge_route_io(pci_device_t *dev, uint32_t address)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    
    if (!br->io_enabled) {
        return false;
    }
    
    /* ISA mode: only forward 0x100-0x3FF range on each 1KB boundary */
    if (br->isa_enabled) {
        uint32_t offset = address & 0x3FF;
        if (offset < 0x100) {
            return false;  /* ISA alias range, don't forward */
        }
    }
    
    return (address >= br->io_base && address <= br->io_limit);
}

/**
 * Check if a memory address should be forwarded to secondary bus
 */
bool pci_bridge_route_mem(pci_device_t *dev, uint64_t address)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    
    /* Check non-prefetchable window */
    if (br->mem_enabled) {
        if (address >= br->mem_base && address <= br->mem_limit) {
            return true;
        }
    }
    
    /* Check prefetchable window */
    if (br->pref_enabled) {
        if (address >= br->pref_base && address <= br->pref_limit) {
            return true;
        }
    }
    
    /* Check VGA memory (0xA0000-0xBFFFF) */
    if (br->vga_enabled) {
        if (address >= 0xA0000 && address < 0xC0000) {
            return true;
        }
    }
    
    return false;
}

/**
 * Check if a bus number is downstream of this bridge
 */
bool pci_bridge_route_config(pci_device_t *dev, uint8_t bus)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    
    return (bus >= br->secondary_bus && bus <= br->subordinate_bus);
}

/* ===========================================================================
 * Bridge Device Operations
 * ===========================================================================
 */

static int pci_bridge_init(pci_device_t *dev)
{
    pci_bridge_state_t *br;
    
    br = kzalloc(sizeof(pci_bridge_state_t), GFP_KERNEL);
    if (!br) {
        return -ENOMEM;
    }
    
    dev->priv = br;
    
    return 0;
}

static void pci_bridge_reset(pci_device_t *dev)
{
    pci_bridge_state_t *br = (pci_bridge_state_t *)dev->priv;
    
    if (!br) {
        return;
    }
    
    /* Reset windows */
    br->io_base = 0xFFFF;
    br->io_limit = 0;
    br->io_enabled = false;
    
    br->mem_base = 0xFFFFFFFF;
    br->mem_limit = 0;
    br->mem_enabled = false;
    
    br->pref_base = 0xFFFFFFFFFFFFFFFFULL;
    br->pref_limit = 0;
    br->pref_enabled = false;
    
    br->bridge_control = 0;
    br->vga_enabled = false;
    br->isa_enabled = false;
}

static void pci_bridge_destroy(pci_device_t *dev)
{
    if (dev->priv) {
        kfree(dev->priv);
        dev->priv = NULL;
    }
}

static const pci_device_ops_t pci_bridge_ops = {
    .config_read = pci_bridge_config_read,
    .config_write = pci_bridge_config_write,
    .init = pci_bridge_init,
    .reset = pci_bridge_reset,
    .destroy = pci_bridge_destroy,
};

/* ===========================================================================
 * Bridge Creation
 * ===========================================================================
 */

/**
 * Create a PCI-to-PCI bridge device
 *
 * @param name          Bridge name
 * @param vendor_id     Vendor ID (0x8086 for Intel, etc.)
 * @param device_id     Device ID
 * @return              Bridge device or NULL on error
 */
pci_device_t *pci_bridge_create(const char *name, uint16_t vendor_id,
                                uint16_t device_id)
{
    pci_device_t *dev;
    
    dev = pci_device_alloc(name, vendor_id, device_id, 
                           0x06, 0x04,  /* Bridge - PCI-to-PCI */
                           &pci_bridge_ops);
    if (!dev) {
        return NULL;
    }
    
    dev->header_type = PCI_HEADER_TYPE_BRIDGE;
    
    /* Initialize Type 1 configuration space */
    pci_bridge_init_config(dev);
    
    return dev;
}

/**
 * Initialize Type 1 (bridge) configuration space
 */
void pci_bridge_init_config(pci_device_t *dev)
{
    /* Set header type */
    dev->config[PCI_BRIDGE_HEADER_TYPE] = PCI_HEADER_TYPE_BRIDGE;
    
    /* Initialize windows as disabled */
    dev->config[PCI_BRIDGE_IO_BASE] = 0xFF;
    dev->config[PCI_BRIDGE_IO_LIMIT] = 0x00;
    *(uint16_t *)&dev->config[PCI_BRIDGE_MEMORY_BASE] = 0xFFFF;
    *(uint16_t *)&dev->config[PCI_BRIDGE_MEMORY_LIMIT] = 0x0000;
    *(uint16_t *)&dev->config[PCI_BRIDGE_PREF_BASE] = 0xFFFF;
    *(uint16_t *)&dev->config[PCI_BRIDGE_PREF_LIMIT] = 0x0000;
    
    /* Set write masks */
    /* Command register */
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_COMMAND] = 
        PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER |
        PCI_CMD_SPECIAL_CYCLES | PCI_CMD_MWI_ENABLE | PCI_CMD_VGA_PALETTE |
        PCI_CMD_PARITY_ERROR | PCI_CMD_SERR_ENABLE | PCI_CMD_FAST_B2B |
        PCI_CMD_INT_DISABLE;
    
    /* Status register - write-1-to-clear bits */
    *(uint16_t *)&dev->w1cmask[PCI_BRIDGE_STATUS] = 0xF900;
    
    /* Bus numbers are writable */
    dev->wmask[PCI_BRIDGE_PRIMARY_BUS] = 0xFF;
    dev->wmask[PCI_BRIDGE_SECONDARY_BUS] = 0xFF;
    dev->wmask[PCI_BRIDGE_SUBORDINATE_BUS] = 0xFF;
    dev->wmask[PCI_BRIDGE_SEC_LATENCY] = 0xFF;
    
    /* I/O window */
    dev->wmask[PCI_BRIDGE_IO_BASE] = 0xF0;
    dev->wmask[PCI_BRIDGE_IO_LIMIT] = 0xF0;
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_IO_BASE_UPPER] = 0xFFFF;
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_IO_LIMIT_UPPER] = 0xFFFF;
    
    /* Memory window */
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_MEMORY_BASE] = 0xFFF0;
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_MEMORY_LIMIT] = 0xFFF0;
    
    /* Prefetchable window */
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_PREF_BASE] = 0xFFF0;
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_PREF_LIMIT] = 0xFFF0;
    *(uint32_t *)&dev->wmask[PCI_BRIDGE_PREF_BASE_UPPER] = 0xFFFFFFFF;
    *(uint32_t *)&dev->wmask[PCI_BRIDGE_PREF_LIMIT_UPPER] = 0xFFFFFFFF;
    
    /* Bridge control */
    *(uint16_t *)&dev->wmask[PCI_BRIDGE_CONTROL] = 0x0FFF;
    
    /* Secondary status - write-1-to-clear */
    *(uint16_t *)&dev->w1cmask[PCI_BRIDGE_SEC_STATUS] = 0xF900;
    
    /* Interrupt line is writable */
    dev->wmask[PCI_BRIDGE_INT_LINE] = 0xFF;
}

/**
 * Connect secondary bus to bridge
 */
void pci_bridge_set_secondary(pci_device_t *dev, pci_bus_t *secondary)
{
    pci_bridge_state_t *br;
    
    if (!dev || !dev->priv) {
        return;
    }
    
    br = (pci_bridge_state_t *)dev->priv;
    br->secondary = secondary;
    
    if (secondary) {
        secondary->parent = dev->bus;
    }
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump bridge state
 */
void pci_bridge_dump(pci_device_t *dev)
{
    pci_bridge_state_t *br;
    
    if (!dev || !dev->priv) {
        return;
    }
    
    br = (pci_bridge_state_t *)dev->priv;
    
    pr_info("PCI Bridge: %s\n", dev->name);
    pr_info("  Buses: pri=%u sec=%u sub=%u\n",
            br->primary_bus, br->secondary_bus, br->subordinate_bus);
    
    if (br->io_enabled) {
        pr_info("  I/O:   0x%04x-0x%04x\n", br->io_base, br->io_limit);
    } else {
        pr_info("  I/O:   disabled\n");
    }
    
    if (br->mem_enabled) {
        pr_info("  Mem:   0x%08x-0x%08x\n", br->mem_base, br->mem_limit);
    } else {
        pr_info("  Mem:   disabled\n");
    }
    
    if (br->pref_enabled) {
        pr_info("  Pref:  0x%llx-0x%llx%s\n",
                br->pref_base, br->pref_limit,
                br->pref_64bit ? " (64-bit)" : "");
    } else {
        pr_info("  Pref:  disabled\n");
    }
    
    pr_info("  Flags: %s%s\n",
            br->vga_enabled ? "VGA " : "",
            br->isa_enabled ? "ISA " : "");
}
