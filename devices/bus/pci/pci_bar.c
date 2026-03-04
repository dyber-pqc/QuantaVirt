/* ===========================================================================
 * QuantaVirt Hypervisor - PCI BAR (Base Address Register) Management
 * File: devices/bus/pci/pci_bar.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages PCI Base Address Registers (BARs) for resource allocation.
 *
 * BAR Types:
 *   - I/O BAR: Maps device registers to I/O port space
 *   - Memory BAR: Maps device registers/memory to physical address space
 *     - 32-bit: Limited to below 4GB
 *     - 64-bit: Can be placed anywhere (uses two consecutive BARs)
 *     - Prefetchable: Can be cached/prefetched by CPU
 *
 * BAR Format (32-bit):
 *   Bit 0:     Type (0=Memory, 1=I/O)
 *   Memory BAR:
 *     Bits 2:1: Type (00=32-bit, 10=64-bit)
 *     Bit 3:    Prefetchable
 *     Bits 31:4: Base address (16-byte aligned minimum)
 *   I/O BAR:
 *     Bit 1:    Reserved
 *     Bits 31:2: Base address (4-byte aligned)
 *
 * Size Detection:
 *   1. Write 0xFFFFFFFF to BAR
 *   2. Read back value
 *   3. Mask type bits and invert
 *   4. Add 1 to get size
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>

/* ===========================================================================
 * BAR Constants
 * ===========================================================================
 */

/* BAR type bits (guarded to avoid conflicts with pci.h) */
#ifndef PCI_BAR_TYPE_MASK
#define PCI_BAR_TYPE_MASK       0x00000001
#endif
#ifndef PCI_BAR_TYPE_MEM
#define PCI_BAR_TYPE_MEM        0x00000000
#endif
#ifndef PCI_BAR_TYPE_IO
#define PCI_BAR_TYPE_IO         0x00000001
#endif

/* Memory BAR bits (guarded to avoid conflicts with pci.h) */
#ifndef PCI_BAR_MEM_TYPE_MASK
#define PCI_BAR_MEM_TYPE_MASK   0x00000006
#endif
#ifndef PCI_BAR_MEM_TYPE_32
#define PCI_BAR_MEM_TYPE_32     0x00000000
#endif
#ifndef PCI_BAR_MEM_TYPE_1M
#define PCI_BAR_MEM_TYPE_1M     0x00000002  /* Below 1MB (obsolete) */
#endif
#ifndef PCI_BAR_MEM_TYPE_64
#define PCI_BAR_MEM_TYPE_64     0x00000004
#endif
#ifndef PCI_BAR_MEM_PREFETCH
#define PCI_BAR_MEM_PREFETCH    0x00000008
#endif

/* Address masks (guarded to avoid conflicts with pci.h) */
#ifndef PCI_BAR_MEM_ADDR_MASK
#define PCI_BAR_MEM_ADDR_MASK   0xFFFFFFF0
#endif
#ifndef PCI_BAR_IO_ADDR_MASK
#define PCI_BAR_IO_ADDR_MASK    0xFFFFFFFC
#endif

/* Minimum BAR sizes */
#define PCI_BAR_MEM_MIN_SIZE    16      /* 16 bytes minimum for memory */
#define PCI_BAR_IO_MIN_SIZE     4       /* 4 bytes minimum for I/O */

/* Maximum BAR sizes */
#define PCI_BAR_MEM32_MAX_SIZE  0x80000000ULL   /* 2GB for 32-bit */
#define PCI_BAR_MEM64_MAX_SIZE  0x100000000ULL  /* Much larger for 64-bit */
#define PCI_BAR_IO_MAX_SIZE     256             /* 256 bytes typical max */

/* ===========================================================================
 * BAR Setup
 * ===========================================================================
 */

/**
 * Configure a memory BAR
 *
 * @param dev           PCI device
 * @param bar           BAR number (0-5)
 * @param size          Size in bytes (must be power of 2)
 * @param is_64bit      true for 64-bit BAR
 * @param prefetchable  true if region can be prefetched
 * @return              0 on success, negative on error
 */
int pci_bar_setup_mem(pci_device_t *dev, int bar, uint64_t size,
                      bool is_64bit, bool prefetchable)
{
    uint32_t type;
    uint32_t bar_offset;
    uint64_t mask;
    
    if (!dev) {
        return -EINVAL;
    }
    
    if (bar < 0 || bar > 5) {
        return -EINVAL;
    }
    
    /* 64-bit BAR uses two consecutive BARs */
    if (is_64bit && bar > 4) {
        return -EINVAL;
    }
    
    /* Size must be power of 2 and at least 16 bytes */
    if (size < PCI_BAR_MEM_MIN_SIZE || (size & (size - 1)) != 0) {
        return -EINVAL;
    }
    
    bar_offset = PCI_BAR0 + (bar * 4);
    
    /* Build type field */
    type = PCI_BAR_TYPE_MEM;
    if (is_64bit) {
        type |= PCI_BAR_MEM_TYPE_64;
    }
    if (prefetchable) {
        type |= PCI_BAR_MEM_PREFETCH;
    }
    
    /* Store BAR info */
    dev->bars[bar].size = size;
    dev->bars[bar].type = type;
    dev->bars[bar].is_64bit = is_64bit;
    dev->bars[bar].base = 0;
    dev->bars[bar].enabled = false;
    
    /* Set config space */
    /* Initially show size by setting address bits to indicate size */
    *(uint32_t *)&dev->config[bar_offset] = type;
    
    /* Set write mask for address bits */
    mask = ~(size - 1);
    *(uint32_t *)&dev->wmask[bar_offset] = mask & PCI_BAR_MEM_ADDR_MASK;
    
    if (is_64bit) {
        /* Mark next BAR as part of 64-bit pair */
        dev->bars[bar + 1].size = 0;
        dev->bars[bar + 1].is_64bit = true;  /* Part of pair */
        
        /* Upper 32 bits */
        *(uint32_t *)&dev->config[bar_offset + 4] = 0;
        *(uint32_t *)&dev->wmask[bar_offset + 4] = (mask >> 32) & 0xFFFFFFFF;
    }
    
    pr_debug("pci: BAR%d: memory %s%s size=0x%llx\n",
             bar,
             is_64bit ? "64-bit " : "",
             prefetchable ? "prefetchable " : "",
             size);
    
    return 0;
}

/**
 * Configure an I/O BAR
 *
 * @param dev   PCI device
 * @param bar   BAR number (0-5)
 * @param size  Size in bytes (must be power of 2)
 * @return      0 on success, negative on error
 */
int pci_bar_setup_io(pci_device_t *dev, int bar, uint32_t size)
{
    uint32_t bar_offset;
    uint32_t mask;
    
    if (!dev) {
        return -EINVAL;
    }
    
    if (bar < 0 || bar > 5) {
        return -EINVAL;
    }
    
    /* Size must be power of 2 and at least 4 bytes */
    if (size < PCI_BAR_IO_MIN_SIZE || (size & (size - 1)) != 0) {
        return -EINVAL;
    }
    
    bar_offset = PCI_BAR0 + (bar * 4);
    
    /* Store BAR info */
    dev->bars[bar].size = size;
    dev->bars[bar].type = PCI_BAR_TYPE_IO;
    dev->bars[bar].is_64bit = false;
    dev->bars[bar].base = 0;
    dev->bars[bar].enabled = false;
    
    /* Set config space */
    *(uint32_t *)&dev->config[bar_offset] = PCI_BAR_TYPE_IO;
    
    /* Set write mask */
    mask = ~(size - 1);
    *(uint32_t *)&dev->wmask[bar_offset] = mask & PCI_BAR_IO_ADDR_MASK;
    
    pr_debug("pci: BAR%d: I/O size=0x%x\n", bar, size);
    
    return 0;
}

/**
 * Configure expansion ROM BAR
 *
 * @param dev   PCI device
 * @param size  ROM size in bytes (must be power of 2, min 2KB)
 * @return      0 on success, negative on error
 */
int pci_bar_setup_rom(pci_device_t *dev, uint32_t size)
{
    uint32_t mask;
    
    if (!dev) {
        return -EINVAL;
    }
    
    /* ROM must be at least 2KB and power of 2 */
    if (size < 2048 || (size & (size - 1)) != 0) {
        return -EINVAL;
    }
    
    dev->rom_size = size;
    
    /* ROM BAR at offset 0x30 */
    /* Bit 0 is enable bit, bits 31:11 are address */
    *(uint32_t *)&dev->config[PCI_ROM_ADDRESS] = 0;
    
    mask = ~(size - 1);
    *(uint32_t *)&dev->wmask[PCI_ROM_ADDRESS] = (mask & 0xFFFFF800) | 0x01;
    
    pr_debug("pci: ROM BAR: size=0x%x\n", size);
    
    return 0;
}

/* ===========================================================================
 * BAR Address Management
 * ===========================================================================
 */

/**
 * Update BAR state after config write
 *
 * Called when guest writes to a BAR register
 *
 * @param dev   PCI device
 * @param bar   BAR number that was written
 */
void pci_bar_update(pci_device_t *dev, int bar)
{
    uint32_t bar_offset;
    uint32_t val;
    uint64_t base;
    bool enabled;
    
    if (!dev || bar < 0 || bar > 5) {
        return;
    }
    
    /* Skip if this BAR is the upper half of a 64-bit BAR */
    if (bar > 0 && dev->bars[bar - 1].is_64bit && dev->bars[bar].size == 0) {
        /* This is the upper half - update the lower half instead */
        pci_bar_update(dev, bar - 1);
        return;
    }
    
    if (dev->bars[bar].size == 0) {
        return;  /* BAR not configured */
    }
    
    bar_offset = PCI_BAR0 + (bar * 4);
    val = *(uint32_t *)&dev->config[bar_offset];
    
    if (dev->bars[bar].type & PCI_BAR_TYPE_IO) {
        /* I/O BAR */
        base = val & PCI_BAR_IO_ADDR_MASK;
        enabled = (dev->command & PCI_CMD_IO_SPACE) != 0;
    } else {
        /* Memory BAR */
        base = val & PCI_BAR_MEM_ADDR_MASK;
        
        if (dev->bars[bar].is_64bit) {
            uint32_t upper = *(uint32_t *)&dev->config[bar_offset + 4];
            base |= ((uint64_t)upper << 32);
        }
        
        enabled = (dev->command & PCI_CMD_MEM_SPACE) != 0;
    }
    
    /* Check if anything changed */
    if (base != dev->bars[bar].base || enabled != dev->bars[bar].enabled) {
        uint64_t old_base = dev->bars[bar].base;
        bool was_enabled = dev->bars[bar].enabled;
        
        dev->bars[bar].base = base;
        dev->bars[bar].enabled = enabled && (base != 0);
        
        /* Log mapping changes */
        if (was_enabled && !dev->bars[bar].enabled) {
            pr_debug("pci: %s BAR%d unmapped from 0x%llx\n",
                     dev->name, bar, old_base);
        } else if (!was_enabled && dev->bars[bar].enabled) {
            pr_debug("pci: %s BAR%d mapped at 0x%llx (size=0x%llx)\n",
                     dev->name, bar, base, dev->bars[bar].size);
        } else if (was_enabled && old_base != base) {
            pr_debug("pci: %s BAR%d remapped from 0x%llx to 0x%llx\n",
                     dev->name, bar, old_base, base);
        }
        
        /* TODO: Update memory/IO mappings in VM */
        /* This would call into the memory subsystem to map/unmap regions */
    }
}

/**
 * Get BAR base address
 *
 * @param dev   PCI device
 * @param bar   BAR number
 * @return      Base address or 0 if not mapped
 */
uint64_t pci_bar_get_base(pci_device_t *dev, int bar)
{
    if (!dev || bar < 0 || bar > 5) {
        return 0;
    }
    
    if (!dev->bars[bar].enabled) {
        return 0;
    }
    
    return dev->bars[bar].base;
}

/**
 * Get BAR size
 *
 * @param dev   PCI device
 * @param bar   BAR number
 * @return      Size in bytes or 0 if not configured
 */
uint64_t pci_bar_get_size(pci_device_t *dev, int bar)
{
    if (!dev || bar < 0 || bar > 5) {
        return 0;
    }
    
    return dev->bars[bar].size;
}

/**
 * Check if BAR is enabled
 *
 * @param dev   PCI device
 * @param bar   BAR number
 * @return      true if BAR is mapped and command bit is set
 */
bool pci_bar_is_enabled(pci_device_t *dev, int bar)
{
    if (!dev || bar < 0 || bar > 5) {
        return false;
    }
    
    return dev->bars[bar].enabled;
}

/**
 * Check if BAR is I/O type
 *
 * @param dev   PCI device
 * @param bar   BAR number
 * @return      true if I/O BAR, false if memory BAR
 */
bool pci_bar_is_io(pci_device_t *dev, int bar)
{
    if (!dev || bar < 0 || bar > 5) {
        return false;
    }
    
    return (dev->bars[bar].type & PCI_BAR_TYPE_IO) != 0;
}

/**
 * Check if BAR is 64-bit
 *
 * @param dev   PCI device
 * @param bar   BAR number
 * @return      true if 64-bit memory BAR
 */
bool pci_bar_is_64bit(pci_device_t *dev, int bar)
{
    if (!dev || bar < 0 || bar > 5) {
        return false;
    }
    
    return dev->bars[bar].is_64bit && dev->bars[bar].size > 0;
}

/**
 * Check if address is within a BAR region
 *
 * @param dev       PCI device
 * @param bar       BAR number
 * @param address   Address to check
 * @return          true if address is within the BAR region
 */
bool pci_bar_contains(pci_device_t *dev, int bar, uint64_t address)
{
    uint64_t base, size;
    
    if (!dev || bar < 0 || bar > 5) {
        return false;
    }
    
    if (!dev->bars[bar].enabled) {
        return false;
    }
    
    base = dev->bars[bar].base;
    size = dev->bars[bar].size;
    
    return (address >= base && address < base + size);
}

/**
 * Convert address to BAR offset
 *
 * @param dev       PCI device
 * @param bar       BAR number
 * @param address   Address to convert
 * @return          Offset within BAR or -1 if not in BAR
 */
int64_t pci_bar_offset(pci_device_t *dev, int bar, uint64_t address)
{
    if (!pci_bar_contains(dev, bar, address)) {
        return -1;
    }
    
    return address - dev->bars[bar].base;
}

/* ===========================================================================
 * BAR Probing (Size Detection)
 * ===========================================================================
 */

/**
 * Get BAR size mask for probing
 *
 * When software writes 0xFFFFFFFF to a BAR and reads it back,
 * this function returns what should be read.
 *
 * @param dev   PCI device
 * @param bar   BAR number
 * @return      Value to return for size probe
 */
uint32_t pci_bar_size_mask(pci_device_t *dev, int bar)
{
    uint64_t size;
    uint32_t mask;
    
    if (!dev || bar < 0 || bar > 5) {
        return 0;
    }
    
    size = dev->bars[bar].size;
    if (size == 0) {
        return 0;
    }
    
    /* Mask = ~(size - 1) with type bits */
    mask = ~(size - 1);
    
    if (dev->bars[bar].type & PCI_BAR_TYPE_IO) {
        mask = (mask & PCI_BAR_IO_ADDR_MASK) | PCI_BAR_TYPE_IO;
    } else {
        mask = (mask & PCI_BAR_MEM_ADDR_MASK) | (dev->bars[bar].type & 0x0F);
    }
    
    return mask;
}

/* ===========================================================================
 * ROM BAR Management
 * ===========================================================================
 */

/**
 * Update ROM BAR state after config write
 */
void pci_rom_bar_update(pci_device_t *dev)
{
    uint32_t val;
    uint64_t base;
    bool enabled;
    
    if (!dev || dev->rom_size == 0) {
        return;
    }
    
    val = *(uint32_t *)&dev->config[PCI_ROM_ADDRESS];
    base = val & 0xFFFFF800;
    enabled = (val & 0x01) && (dev->command & PCI_CMD_MEM_SPACE);
    
    if (enabled && base != 0) {
        pr_debug("pci: %s ROM mapped at 0x%llx (size=0x%x)\n",
                 dev->name, base, dev->rom_size);
    }
    
    dev->rom_address = base;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump all BARs for a device
 */
void pci_bar_dump(pci_device_t *dev)
{
    int i;
    
    if (!dev) {
        return;
    }
    
    pr_info("BARs for %s:\n", dev->name);
    
    for (i = 0; i < 6; i++) {
        if (dev->bars[i].size == 0) {
            continue;
        }
        
        /* Skip upper half of 64-bit BARs */
        if (i > 0 && dev->bars[i - 1].is_64bit && dev->bars[i].size == 0) {
            continue;
        }
        
        pr_info("  BAR%d: ", i);
        
        if (dev->bars[i].type & PCI_BAR_TYPE_IO) {
            pr_info("I/O  ");
        } else {
            pr_info("MEM  ");
            if (dev->bars[i].is_64bit) {
                pr_info("64-bit ");
            } else {
                pr_info("32-bit ");
            }
            if (dev->bars[i].type & PCI_BAR_MEM_PREFETCH) {
                pr_info("prefetch ");
            }
        }
        
        pr_info("base=0x%016llx size=0x%llx %s\n",
                dev->bars[i].base, dev->bars[i].size,
                dev->bars[i].enabled ? "[enabled]" : "[disabled]");
    }
    
    if (dev->rom_size > 0) {
        pr_info("  ROM:  base=0x%08x size=0x%x\n",
                dev->rom_address, dev->rom_size);
    }
}
