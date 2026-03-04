/* ===========================================================================
 * QuantaVirt Hypervisor - PCI Bus Core
 * File: devices/bus/pci/pci_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PCI (Peripheral Component Interconnect) bus emulation core.
 *
 * Provides:
 *   - PCI configuration space access (I/O ports 0xCF8/0xCFC)
 *   - PCI device registration and management
 *   - BAR (Base Address Register) allocation
 *   - Interrupt routing (legacy INTx and MSI/MSI-X)
 *   - Bus enumeration and device discovery
 *
 * PCI Configuration Space Access:
 *   Port 0xCF8 (CONFIG_ADDRESS): Address register
 *     Bits 31:    Enable bit
 *     Bits 23:16: Bus number
 *     Bits 15:11: Device number
 *     Bits 10:8:  Function number
 *     Bits 7:2:   Register number (DWORD aligned)
 *     Bits 1:0:   Always 0
 *
 *   Port 0xCFC (CONFIG_DATA): Data register
 *     Read/write 1/2/4 bytes of configuration data
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/vm.h>
#include <quantavirt/pci.h>

/* ===========================================================================
 * PCI Constants
 * ===========================================================================
 */

/* Configuration space I/O ports */
#define PCI_CONFIG_ADDRESS      0x0CF8
#define PCI_CONFIG_DATA         0x0CFC

/* Configuration address register bits */
#define PCI_CONF_ENABLE         (1U << 31)
#define PCI_CONF_BUS_SHIFT      16
#define PCI_CONF_BUS_MASK       0xFF
#define PCI_CONF_DEV_SHIFT      11
#define PCI_CONF_DEV_MASK       0x1F
#define PCI_CONF_FUNC_SHIFT     8
#define PCI_CONF_FUNC_MASK      0x07
#define PCI_CONF_REG_SHIFT      2
#define PCI_CONF_REG_MASK       0x3F

/* All PCI register definitions, type definitions, and struct definitions
 * are provided by <quantavirt/pci.h> which is included above. Only
 * pci_core.c-local constants follow below.
 */

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Common PCI class codes */
static const char *pci_class_names[] = {
    [0x00] = "Unclassified",
    [0x01] = "Mass Storage",
    [0x02] = "Network",
    [0x03] = "Display",
    [0x04] = "Multimedia",
    [0x05] = "Memory",
    [0x06] = "Bridge",
    [0x07] = "Communication",
    [0x08] = "System Peripheral",
    [0x09] = "Input Device",
    [0x0A] = "Docking Station",
    [0x0B] = "Processor",
    [0x0C] = "Serial Bus",
    [0x0D] = "Wireless",
    [0x0E] = "Intelligent I/O",
    [0x0F] = "Satellite",
    [0x10] = "Encryption",
    [0x11] = "Signal Processing",
    [0x12] = "Processing Accelerator",
    [0x13] = "Non-Essential",
    [0xFF] = "Unassigned",
};

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static inline uint8_t pci_get_bus(uint32_t addr)
{
    return (addr >> PCI_CONF_BUS_SHIFT) & PCI_CONF_BUS_MASK;
}

static inline uint8_t pci_get_dev(uint32_t addr)
{
    return (addr >> PCI_CONF_DEV_SHIFT) & PCI_CONF_DEV_MASK;
}

static inline uint8_t pci_get_func(uint32_t addr)
{
    return (addr >> PCI_CONF_FUNC_SHIFT) & PCI_CONF_FUNC_MASK;
}

static inline uint8_t pci_get_reg(uint32_t addr)
{
    return (addr >> PCI_CONF_REG_SHIFT) & PCI_CONF_REG_MASK;
}

static inline uint8_t pci_devfn(uint8_t dev, uint8_t func)
{
    return (dev << 3) | (func & 0x07);
}

static inline uint8_t pci_dev_from_devfn(uint8_t devfn)
{
    return devfn >> 3;
}

static inline uint8_t pci_func_from_devfn(uint8_t devfn)
{
    return devfn & 0x07;
}

/* ===========================================================================
 * Configuration Space Access (Internal)
 * ===========================================================================
 */

/**
 * Read from device configuration space
 */
uint32_t pci_config_read_internal(pci_device_t *dev, uint32_t offset, int size)
{
    uint32_t val = 0;
    
    if (!dev || offset + size > PCIE_CONFIG_SPACE_SIZE) {
        return 0xFFFFFFFF;
    }
    
    /* Call device-specific handler if present */
    if (dev->ops && dev->ops->config_read) {
        return dev->ops->config_read(dev, offset, size);
    }
    
    /* Default: read from config space buffer */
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
 * Write to device configuration space
 */
void pci_config_write_internal(pci_device_t *dev, uint32_t offset,
                                      uint32_t val, int size)
{
    uint32_t old_val, new_val, wmask, w1cmask;
    
    if (!dev || offset + size > PCIE_CONFIG_SPACE_SIZE) {
        return;
    }
    
    /* Call device-specific handler if present */
    if (dev->ops && dev->ops->config_write) {
        dev->ops->config_write(dev, offset, val, size);
        return;
    }
    
    /* Apply write mask and write-1-to-clear mask */
    switch (size) {
    case 1:
        old_val = dev->config[offset];
        wmask = dev->wmask[offset];
        w1cmask = dev->w1cmask[offset];
        new_val = (old_val & ~wmask) | (val & wmask);
        new_val &= ~(val & w1cmask);
        dev->config[offset] = new_val;
        break;
    case 2:
        old_val = *(uint16_t *)&dev->config[offset];
        wmask = *(uint16_t *)&dev->wmask[offset];
        w1cmask = *(uint16_t *)&dev->w1cmask[offset];
        new_val = (old_val & ~wmask) | (val & wmask);
        new_val &= ~(val & w1cmask);
        *(uint16_t *)&dev->config[offset] = new_val;
        break;
    case 4:
        old_val = *(uint32_t *)&dev->config[offset];
        wmask = *(uint32_t *)&dev->wmask[offset];
        w1cmask = *(uint32_t *)&dev->w1cmask[offset];
        new_val = (old_val & ~wmask) | (val & wmask);
        new_val &= ~(val & w1cmask);
        *(uint32_t *)&dev->config[offset] = new_val;
        break;
    }
    
    /* Handle special registers */
    if (offset <= PCI_COMMAND && offset + size > PCI_COMMAND) {
        dev->command = *(uint16_t *)&dev->config[PCI_COMMAND];
    }
    
    /* Handle BAR writes */
    if (offset >= PCI_BAR0 && offset < PCI_BAR0 + 24) {
        int bar = (offset - PCI_BAR0) / 4;
        pci_bar_update(dev, bar);
    }
}

/* ===========================================================================
 * PCI Host Bridge Creation
 * ===========================================================================
 */

/**
 * Create PCI host bridge for a VM
 */
pci_host_t *pci_host_create(struct vm *vm)
{
    pci_host_t *host;
    pci_bus_t *root;
    
    if (!vm) {
        return NULL;
    }
    
    host = kzalloc(sizeof(pci_host_t), GFP_KERNEL);
    if (!host) {
        return NULL;
    }
    
    root = kzalloc(sizeof(pci_bus_t), GFP_KERNEL);
    if (!root) {
        kfree(host);
        return NULL;
    }
    
    host->vm = vm;
    host->root_bus = root;
    
    root->vm = vm;
    root->bus_num = 0;
    
    /* Default resource allocation (typical PC layout) */
    host->io_base = 0x0000;
    host->io_size = 0x10000;        /* 64KB I/O space */
    host->mem32_base = 0xE0000000;  /* Below 4GB */
    host->mem32_size = 0x10000000;  /* 256MB */
    host->mem64_base = 0x100000000ULL; /* Above 4GB */
    host->mem64_size = 0x100000000ULL; /* 4GB */
    
    /* ECAM for PCIe (disabled by default) */
    host->ecam_base = 0xB0000000;
    host->ecam_size = 0x10000000;   /* 256MB for 256 buses */
    host->ecam_enabled = false;
    
    pr_info("pci: Created PCI host bridge for VM\n");
    
    return host;
}

/**
 * Destroy PCI host bridge
 */
void pci_host_destroy(pci_host_t *host)
{
    if (!host) {
        return;
    }
    
    /* Destroy all devices on all buses */
    if (host->root_bus) {
        pci_bus_destroy(host->root_bus);
    }
    
    kfree(host);
    
    pr_info("pci: Destroyed PCI host bridge\n");
}

/**
 * Reset PCI host and all devices
 */
void pci_host_reset(pci_host_t *host)
{
    if (!host || !host->root_bus) {
        return;
    }
    
    pr_info("pci: Resetting PCI bus\n");
    pci_bus_reset(host->root_bus);
}

/* ===========================================================================
 * PCI Bus Management
 * ===========================================================================
 */

/**
 * Create a PCI bus
 */
pci_bus_t *pci_bus_create(pci_host_t *host, pci_bus_t *parent, uint8_t bus_num)
{
    pci_bus_t *bus;
    
    bus = kzalloc(sizeof(pci_bus_t), GFP_KERNEL);
    if (!bus) {
        return NULL;
    }
    
    bus->vm = host->vm;
    bus->parent = parent;
    bus->bus_num = bus_num;
    
    if (parent) {
        bus->next_sibling = parent->children;
        parent->children = bus;
    }
    
    return bus;
}

/**
 * Destroy a PCI bus and all devices
 */
void pci_bus_destroy(pci_bus_t *bus)
{
    int i;
    pci_bus_t *child, *next_child;
    
    if (!bus) {
        return;
    }
    
    /* Destroy child buses first */
    child = bus->children;
    while (child) {
        next_child = child->next_sibling;
        pci_bus_destroy(child);
        child = next_child;
    }
    
    /* Destroy all devices on this bus */
    for (i = 0; i < PCI_MAX_DEVICES * PCI_MAX_FUNCTIONS; i++) {
        if (bus->devices[i]) {
            pci_device_destroy(bus->devices[i]);
        }
    }
    
    kfree(bus);
}

/**
 * Reset all devices on a bus
 */
void pci_bus_reset(pci_bus_t *bus)
{
    int i;
    pci_bus_t *child;
    
    if (!bus) {
        return;
    }
    
    /* Reset all devices */
    for (i = 0; i < PCI_MAX_DEVICES * PCI_MAX_FUNCTIONS; i++) {
        if (bus->devices[i]) {
            pci_device_reset(bus->devices[i]);
        }
    }
    
    /* Reset child buses */
    for (child = bus->children; child; child = child->next_sibling) {
        pci_bus_reset(child);
    }
}

/**
 * Find device on bus
 */
pci_device_t *pci_bus_find_device(pci_bus_t *bus, uint8_t devfn)
{
    if (!bus || devfn >= PCI_MAX_DEVICES * PCI_MAX_FUNCTIONS) {
        return NULL;
    }
    return bus->devices[devfn];
}

/* ===========================================================================
 * PCI Device Management
 * ===========================================================================
 */

/**
 * Allocate a PCI device
 */
pci_device_t *pci_device_alloc(const char *name, uint16_t vendor_id, 
                               uint16_t device_id, uint8_t class_code,
                               uint8_t subclass, const pci_device_ops_t *ops)
{
    pci_device_t *dev;
    
    dev = kzalloc(sizeof(pci_device_t), GFP_KERNEL);
    if (!dev) {
        return NULL;
    }
    
    dev->name = name;
    dev->vendor_id = vendor_id;
    dev->device_id = device_id;
    dev->class_code = class_code;
    dev->subclass = subclass;
    dev->header_type = PCI_HEADER_TYPE_NORMAL;
    dev->ops = ops;
    dev->cap_offset = 0x40;  /* First capability at 0x40 */
    
    /* Initialize configuration space */
    pci_device_init_config(dev);
    
    return dev;
}

/**
 * Initialize device configuration space
 */
void pci_device_init_config(pci_device_t *dev)
{
    if (!dev) {
        return;
    }
    
    memset(dev->config, 0, sizeof(dev->config));
    memset(dev->wmask, 0, sizeof(dev->wmask));
    memset(dev->w1cmask, 0, sizeof(dev->w1cmask));
    
    /* Set identification */
    *(uint16_t *)&dev->config[PCI_VENDOR_ID] = dev->vendor_id;
    *(uint16_t *)&dev->config[PCI_DEVICE_ID] = dev->device_id;
    
    /* Command: I/O, Memory, Bus Master writable */
    *(uint16_t *)&dev->wmask[PCI_COMMAND] = PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE |
                                            PCI_CMD_BUS_MASTER | PCI_CMD_INT_DISABLE;
    
    /* Status: write-1-to-clear bits */
    *(uint16_t *)&dev->w1cmask[PCI_STATUS] = PCI_STATUS_PARITY_ERROR |
                                             PCI_STATUS_SIG_TARGET |
                                             PCI_STATUS_RCV_TARGET |
                                             PCI_STATUS_RCV_MASTER |
                                             PCI_STATUS_SIG_SYSTEM |
                                             PCI_STATUS_PARITY_DETECT;
    
    /* Set class code */
    dev->config[PCI_REVISION_ID] = dev->revision;
    dev->config[PCI_PROG_IF] = dev->prog_if;
    dev->config[PCI_SUBCLASS] = dev->subclass;
    dev->config[PCI_CLASS] = dev->class_code;
    
    /* Header type */
    dev->config[PCI_HEADER_TYPE] = dev->header_type;
    
    /* Subsystem IDs */
    *(uint16_t *)&dev->config[PCI_SUBSYSTEM_VENDOR_ID] = dev->subsys_vendor;
    *(uint16_t *)&dev->config[PCI_SUBSYSTEM_ID] = dev->subsys_id;
    
    /* Interrupt pin */
    dev->config[PCI_INTERRUPT_PIN] = dev->irq_pin;
    dev->wmask[PCI_INTERRUPT_LINE] = 0xFF;
    
    /* BARs are set up separately */
}

/**
 * Register device on a bus
 */
int pci_device_register(pci_bus_t *bus, pci_device_t *dev, int slot, int func)
{
    uint8_t devfn;
    
    if (!bus || !dev) {
        return -EINVAL;
    }
    
    if (slot < 0 || slot >= PCI_MAX_DEVICES) {
        return -EINVAL;
    }
    
    if (func < 0 || func >= PCI_MAX_FUNCTIONS) {
        return -EINVAL;
    }
    
    devfn = pci_devfn(slot, func);
    
    if (bus->devices[devfn]) {
        pr_err("pci: Slot %d:%d:%d already occupied\n", 
               bus->bus_num, slot, func);
        return -EBUSY;
    }
    
    dev->bus = bus;
    dev->devfn = devfn;
    bus->devices[devfn] = dev;
    bus->device_count++;
    
    /* Call device init */
    if (dev->ops && dev->ops->init) {
        int ret = dev->ops->init(dev);
        if (ret < 0) {
            bus->devices[devfn] = NULL;
            bus->device_count--;
            return ret;
        }
    }
    
    dev->enabled = true;
    
    pr_info("pci: Registered %04x:%04x at %02x:%02x.%x (%s)\n",
            dev->vendor_id, dev->device_id,
            bus->bus_num, slot, func, dev->name);
    
    return 0;
}

/**
 * Unregister device from bus
 */
void pci_device_unregister(pci_device_t *dev)
{
    pci_bus_t *bus;
    
    if (!dev || !dev->bus) {
        return;
    }
    
    bus = dev->bus;
    
    pr_info("pci: Unregistering %04x:%04x from %02x:%02x.%x\n",
            dev->vendor_id, dev->device_id,
            bus->bus_num, pci_dev_from_devfn(dev->devfn),
            pci_func_from_devfn(dev->devfn));
    
    bus->devices[dev->devfn] = NULL;
    bus->device_count--;
    dev->bus = NULL;
}

/**
 * Reset a device
 */
void pci_device_reset(pci_device_t *dev)
{
    if (!dev) {
        return;
    }
    
    /* Re-initialize config space */
    pci_device_init_config(dev);
    
    /* Call device-specific reset */
    if (dev->ops && dev->ops->reset) {
        dev->ops->reset(dev);
    }
    
    /* Lower any active interrupt */
    dev->irq_active = false;
}

/**
 * Destroy a device
 */
void pci_device_destroy(pci_device_t *dev)
{
    pci_capability_t *cap, *next_cap;
    
    if (!dev) {
        return;
    }
    
    /* Unregister from bus */
    if (dev->bus) {
        pci_device_unregister(dev);
    }
    
    /* Call device-specific destroy */
    if (dev->ops && dev->ops->destroy) {
        dev->ops->destroy(dev);
    }
    
    /* Free capabilities */
    cap = dev->capabilities;
    while (cap) {
        next_cap = cap->next;
        kfree(cap->data);
        kfree(cap);
        cap = next_cap;
    }
    
    /* Free MSI/MSI-X */
    if (dev->msi) {
        kfree(dev->msi);
    }
    if (dev->msix) {
        kfree(dev->msix->table);
        kfree(dev->msix->pba);
        kfree(dev->msix);
    }
    
    kfree(dev);
}

/* ===========================================================================
 * Configuration Space I/O Port Handlers
 * ===========================================================================
 */

/**
 * Handle read from CONFIG_ADDRESS port (0xCF8)
 */
uint32_t pci_config_address_read(pci_host_t *host)
{
    if (!host || !host->root_bus) {
        return 0;
    }
    return host->root_bus->config_address;
}

/**
 * Handle write to CONFIG_ADDRESS port (0xCF8)
 */
void pci_config_address_write(pci_host_t *host, uint32_t val)
{
    if (!host || !host->root_bus) {
        return;
    }
    host->root_bus->config_address = val;
}

/**
 * Handle read from CONFIG_DATA port (0xCFC)
 */
uint32_t pci_config_data_read(pci_host_t *host, int offset, int size)
{
    pci_bus_t *bus;
    pci_device_t *dev;
    uint32_t addr, reg;
    uint8_t bus_num, devfn;
    
    if (!host || !host->root_bus) {
        return 0xFFFFFFFF;
    }
    
    bus = host->root_bus;
    addr = bus->config_address;
    
    /* Check enable bit */
    if (!(addr & PCI_CONF_ENABLE)) {
        return 0xFFFFFFFF;
    }
    
    bus_num = pci_get_bus(addr);
    devfn = pci_devfn(pci_get_dev(addr), pci_get_func(addr));
    reg = (pci_get_reg(addr) << 2) | offset;
    
    /* Find target bus */
    /* TODO: Support multiple buses via bridges */
    if (bus_num != 0) {
        return 0xFFFFFFFF;
    }
    
    dev = bus->devices[devfn];
    if (!dev) {
        return 0xFFFFFFFF;
    }
    
    bus->config_reads++;
    
    return pci_config_read_internal(dev, reg, size);
}

/**
 * Handle write to CONFIG_DATA port (0xCFC)
 */
void pci_config_data_write(pci_host_t *host, int offset, uint32_t val, int size)
{
    pci_bus_t *bus;
    pci_device_t *dev;
    uint32_t addr, reg;
    uint8_t bus_num, devfn;
    
    if (!host || !host->root_bus) {
        return;
    }
    
    bus = host->root_bus;
    addr = bus->config_address;
    
    /* Check enable bit */
    if (!(addr & PCI_CONF_ENABLE)) {
        return;
    }
    
    bus_num = pci_get_bus(addr);
    devfn = pci_devfn(pci_get_dev(addr), pci_get_func(addr));
    reg = (pci_get_reg(addr) << 2) | offset;
    
    /* Find target bus */
    if (bus_num != 0) {
        return;
    }
    
    dev = bus->devices[devfn];
    if (!dev) {
        return;
    }
    
    bus->config_writes++;
    
    pci_config_write_internal(dev, reg, val, size);
}

/* ===========================================================================
 * Port I/O Handler Integration
 * ===========================================================================
 */

/**
 * PCI port I/O read handler
 */
uint32_t pci_pio_read(pci_host_t *host, uint16_t port, int size)
{
    if (port == PCI_CONFIG_ADDRESS && size == 4) {
        return pci_config_address_read(host);
    }
    
    if (port >= PCI_CONFIG_DATA && port < PCI_CONFIG_DATA + 4) {
        return pci_config_data_read(host, port - PCI_CONFIG_DATA, size);
    }
    
    return 0xFFFFFFFF;
}

/**
 * PCI port I/O write handler
 */
void pci_pio_write(pci_host_t *host, uint16_t port, uint32_t val, int size)
{
    if (port == PCI_CONFIG_ADDRESS && size == 4) {
        pci_config_address_write(host, val);
        return;
    }
    
    if (port >= PCI_CONFIG_DATA && port < PCI_CONFIG_DATA + 4) {
        pci_config_data_write(host, port - PCI_CONFIG_DATA, val, size);
        return;
    }
}

/* ===========================================================================
 * Interrupt Management
 * ===========================================================================
 */

/**
 * Assert INTx interrupt
 */
void pci_irq_assert(pci_device_t *dev)
{
    pci_host_t *host;
    int irq;
    
    if (!dev || !dev->bus || dev->irq_pin == 0) {
        return;
    }
    
    if (dev->irq_active) {
        return;  /* Already asserted */
    }
    
    /* Check if interrupts are disabled */
    if (dev->command & PCI_CMD_INT_DISABLE) {
        return;
    }
    
    dev->irq_active = true;
    
    /* Route interrupt */
    /* TODO: Get host from bus chain */
    /* For now, just set status bit */
    *(uint16_t *)&dev->config[PCI_STATUS] |= PCI_STATUS_INT_STATUS;
}

/**
 * Deassert INTx interrupt
 */
void pci_irq_deassert(pci_device_t *dev)
{
    if (!dev || !dev->irq_active) {
        return;
    }
    
    dev->irq_active = false;
    *(uint16_t *)&dev->config[PCI_STATUS] &= ~PCI_STATUS_INT_STATUS;
}

/**
 * Deliver MSI interrupt
 */
int pci_msi_deliver(pci_device_t *dev, int vector)
{
    pci_msi_t *msi;
    uint64_t address;
    uint32_t data;
    
    if (!dev || !dev->msi || !dev->msi->enabled) {
        return -EINVAL;
    }
    
    msi = dev->msi;
    
    if (vector >= msi->num_vectors) {
        return -EINVAL;
    }
    
    /* Check mask */
    if (msi->per_vector_mask && (msi->mask & (1 << vector))) {
        msi->pending |= (1 << vector);
        return 0;
    }
    
    address = msi->address;
    data = (msi->data & ~(msi->num_vectors - 1)) | vector;
    
    /* TODO: Deliver via host bridge */
    pr_debug("pci: MSI delivery addr=0x%llx data=0x%x\n", address, data);
    
    return 0;
}

/**
 * Deliver MSI-X interrupt
 */
int pci_msix_deliver(pci_device_t *dev, int vector)
{
    pci_msix_t *msix;
    uint64_t address;
    uint32_t data;
    
    if (!dev || !dev->msix || !dev->msix->enabled) {
        return -EINVAL;
    }
    
    msix = dev->msix;
    
    if (vector >= msix->table_size) {
        return -EINVAL;
    }
    
    /* Check function mask */
    if (msix->function_mask) {
        return 0;
    }
    
    /* Check per-vector mask */
    if (msix->table[vector].control & 1) {
        /* Set pending bit */
        msix->pba[vector / 64] |= (1ULL << (vector % 64));
        return 0;
    }
    
    address = msix->table[vector].address;
    data = msix->table[vector].data;
    
    /* TODO: Deliver via host bridge */
    pr_debug("pci: MSI-X delivery addr=0x%llx data=0x%x\n", address, data);
    
    return 0;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Get class name
 */
const char *pci_class_name(uint8_t class_code)
{
    if (class_code < sizeof(pci_class_names) / sizeof(pci_class_names[0]) &&
        pci_class_names[class_code]) {
        return pci_class_names[class_code];
    }
    return "Unknown";
}

/**
 * Dump PCI device
 */
void pci_device_dump(pci_device_t *dev)
{
    int i;
    
    if (!dev) {
        return;
    }
    
    pr_info("PCI Device: %s\n", dev->name);
    pr_info("  Location: %02x:%02x.%x\n",
            dev->bus ? dev->bus->bus_num : 0,
            pci_dev_from_devfn(dev->devfn),
            pci_func_from_devfn(dev->devfn));
    pr_info("  Vendor: %04x  Device: %04x\n", dev->vendor_id, dev->device_id);
    pr_info("  Class: %02x:%02x (%s)\n", 
            dev->class_code, dev->subclass, pci_class_name(dev->class_code));
    pr_info("  Command: %04x  Status: %04x\n",
            *(uint16_t *)&dev->config[PCI_COMMAND],
            *(uint16_t *)&dev->config[PCI_STATUS]);
    
    /* Dump BARs */
    for (i = 0; i < PCI_MAX_BARS; i++) {
        if (dev->bars[i].size > 0) {
            pr_info("  BAR%d: %016llx size=%llx %s%s\n",
                    i, dev->bars[i].base, dev->bars[i].size,
                    (dev->bars[i].type & PCI_BAR_TYPE_IO) ? "I/O" : "MEM",
                    dev->bars[i].is_64bit ? " 64-bit" : "");
        }
    }
    
    if (dev->irq_pin) {
        pr_info("  IRQ: pin=%c line=%d\n",
                'A' + dev->irq_pin - 1, dev->irq_line);
    }
}

/**
 * Dump PCI bus
 */
void pci_bus_dump(pci_bus_t *bus)
{
    int i;
    pci_bus_t *child;
    
    if (!bus) {
        return;
    }
    
    pr_info("PCI Bus %02x: %u devices\n", bus->bus_num, bus->device_count);
    pr_info("  Config reads: %llu  writes: %llu\n",
            bus->config_reads, bus->config_writes);
    
    for (i = 0; i < PCI_MAX_DEVICES * PCI_MAX_FUNCTIONS; i++) {
        if (bus->devices[i]) {
            pci_device_dump(bus->devices[i]);
        }
    }
    
    for (child = bus->children; child; child = child->next_sibling) {
        pci_bus_dump(child);
    }
}
