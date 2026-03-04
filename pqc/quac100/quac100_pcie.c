/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 PCIe Device Enumeration and BAR Setup
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * PCIe bus scanning, device enumeration, BAR mapping, and DMA mask
 * configuration for the QUAC100 PQC accelerator card.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>

/* Forward declarations for PCI helper functions */
extern int pci_enable_device(pci_device_t *dev);
extern void pci_disable_device(pci_device_t *dev);
extern void *pci_map_bar(pci_device_t *dev, int bar, size_t size);
extern void pci_unmap_bar(pci_device_t *dev, int bar);
extern uint16_t pci_read_config16(pci_device_t *dev, uint32_t offset);
extern void pci_write_config16(pci_device_t *dev, uint32_t offset, uint16_t val);
extern uint32_t pci_read_config32(pci_device_t *dev, uint32_t offset);
extern void pci_write_config32(pci_device_t *dev, uint32_t offset, uint32_t val);

/* Forward declarations for x86 port I/O */
extern void outl(uint32_t val, uint16_t port);
extern uint32_t inl(uint16_t port);

/* PCIe configuration space offsets */
#define PCI_CFG_VENDOR_ID       0x00
#define PCI_CFG_DEVICE_ID       0x02
#define PCI_CFG_COMMAND         0x04
#define PCI_CFG_STATUS          0x06
#define PCI_CFG_REVISION        0x08
#define PCI_CFG_CLASS_CODE      0x09
#define PCI_CFG_CACHE_LINE      0x0C
#define PCI_CFG_LATENCY         0x0D
#define PCI_CFG_HEADER_TYPE     0x0E
#define PCI_CFG_BAR0            0x10
#define PCI_CFG_BAR1            0x14
#define PCI_CFG_BAR2            0x18
#define PCI_CFG_BAR3            0x1C
#define PCI_CFG_BAR4            0x20
#define PCI_CFG_BAR5            0x24
#define PCI_CFG_SUBSYS_VENDOR   0x2C
#define PCI_CFG_SUBSYS_ID       0x2E
#define PCI_CFG_CAP_PTR         0x34
#define PCI_CFG_IRQ_LINE        0x3C
#define PCI_CFG_IRQ_PIN         0x3D

/* PCI command register bits */
#define PCI_CMD_IO_ENABLE       (1 << 0)
#define PCI_CMD_MEM_ENABLE      (1 << 1)
#define PCI_CMD_BUS_MASTER      (1 << 2)
#define PCI_CMD_INTX_DISABLE    (1 << 10)

/* PCI capability IDs */
#define PCI_CAP_MSI             0x05
#define PCI_CAP_MSIX            0x11
#define PCI_CAP_PCIE            0x10
#define PCI_CAP_PM              0x01

/* BAR type masks */
#ifndef PCI_BAR_TYPE_MASK
#define PCI_BAR_TYPE_MASK       0x06
#endif
#define PCI_BAR_TYPE_32BIT      0x00
#define PCI_BAR_TYPE_64BIT      0x04
#define PCI_BAR_IO_MASK         0x01
#define PCI_BAR_PREFETCH_MASK   0x08

/* Maximum PCIe buses/devices/functions to scan */
#define PCI_MAX_BUS             256
#define PCI_MAX_DEVICE          32
#define PCI_MAX_FUNCTION        8

/* PCIe scan result */
typedef struct {
    uint8_t bus;
    uint8_t device;
    uint8_t function;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t revision;
    bool found;
} pcie_scan_result_t;

/* Forward declarations */
static int quac100_pcie_map_bars(struct quac100_device *dev);
static void quac100_pcie_unmap_bars(struct quac100_device *dev);
static int quac100_pcie_enable_bus_master(struct quac100_device *dev);
static int quac100_pcie_find_capability(pci_device_t *pdev, uint8_t cap_id);

/*
 * Read a 32-bit value from PCI configuration space
 */
static uint32_t pcie_config_read32(uint8_t bus, uint8_t device,
                                    uint8_t function, uint8_t offset)
{
    uint32_t address;

    address = (uint32_t)((1U << 31) |
              ((uint32_t)bus << 16) |
              ((uint32_t)(device & 0x1F) << 11) |
              ((uint32_t)(function & 0x07) << 8) |
              (offset & 0xFC));

    outl(0xCF8, address);
    return inl(0xCFC);
}

/*
 * Write a 32-bit value to PCI configuration space
 */
static void pcie_config_write32(uint8_t bus, uint8_t device,
                                 uint8_t function, uint8_t offset,
                                 uint32_t value)
{
    uint32_t address;

    address = (uint32_t)((1U << 31) |
              ((uint32_t)bus << 16) |
              ((uint32_t)(device & 0x1F) << 11) |
              ((uint32_t)(function & 0x07) << 8) |
              (offset & 0xFC));

    outl(0xCF8, address);
    outl(0xCFC, value);
}

/*
 * Read a 16-bit value from PCI configuration space
 */
static uint16_t pcie_config_read16(uint8_t bus, uint8_t device,
                                    uint8_t function, uint8_t offset)
{
    uint32_t val = pcie_config_read32(bus, device, function, offset & ~0x03);
    return (uint16_t)(val >> ((offset & 0x02) * 8));
}

/*
 * Write a 16-bit value to PCI configuration space
 */
static void pcie_config_write16(uint8_t bus, uint8_t device,
                                 uint8_t function, uint8_t offset,
                                 uint16_t value)
{
    uint32_t val = pcie_config_read32(bus, device, function, offset & ~0x03);
    int shift = (offset & 0x02) * 8;

    val &= ~(0xFFFF << shift);
    val |= ((uint32_t)value << shift);
    pcie_config_write32(bus, device, function, offset & ~0x03, val);
}

/*
 * Scan PCIe bus for QUAC100 device
 *
 * Iterates over all buses, devices, and functions to locate a QUAC100
 * accelerator by matching vendor and device IDs.
 */
int quac100_pcie_scan(pcie_scan_result_t *result)
{
    uint16_t bus, device, function;
    uint32_t id_reg;
    uint16_t vendor_id, device_id;

    if (!result)
        return -EINVAL;

    result->found = false;

    printf("QUAC100: Scanning PCIe bus for device %04x:%04x\n",
            QUAC100_VENDOR_ID, QUAC100_DEVICE_ID);

    for (bus = 0; bus < PCI_MAX_BUS; bus++) {
        for (device = 0; device < PCI_MAX_DEVICE; device++) {
            for (function = 0; function < PCI_MAX_FUNCTION; function++) {
                id_reg = pcie_config_read32(bus, device, function,
                                            PCI_CFG_VENDOR_ID);
                vendor_id = (uint16_t)(id_reg & 0xFFFF);
                device_id = (uint16_t)(id_reg >> 16);

                /* Skip empty slots */
                if (vendor_id == 0xFFFF)
                    continue;

                if (vendor_id == QUAC100_VENDOR_ID &&
                    device_id == QUAC100_DEVICE_ID) {
                    result->bus = (uint8_t)bus;
                    result->device = (uint8_t)device;
                    result->function = (uint8_t)function;
                    result->vendor_id = vendor_id;
                    result->device_id = device_id;
                    result->revision = (uint8_t)(pcie_config_read32(
                        bus, device, function, PCI_CFG_REVISION) & 0xFF);
                    result->found = true;

                    printf("QUAC100: Found device at %02x:%02x.%x rev=%02x\n",
                            bus, device, function, result->revision);
                    return 0;
                }

                /* Only check function 0 if not multi-function */
                if (function == 0) {
                    uint8_t header = (uint8_t)(pcie_config_read32(
                        bus, device, 0, PCI_CFG_HEADER_TYPE) >> 16);
                    if (!(header & 0x80))
                        break;
                }
            }
        }
    }

    printf("QUAC100: Device not found on PCIe bus\n");
    return -ENODEV;
}

/*
 * Determine BAR size by writing all 1s and reading back
 */
static uint64_t quac100_pcie_bar_size(pci_device_t *pdev, int bar_index)
{
    uint32_t bar_offset = PCI_CFG_BAR0 + (bar_index * 4);
    uint32_t orig_lo, size_lo;
    uint32_t orig_hi = 0, size_hi = 0;
    uint64_t size;
    bool is_64bit;

    /* Save original BAR value */
    orig_lo = pci_read_config32(pdev, bar_offset);
    is_64bit = ((orig_lo & PCI_BAR_TYPE_MASK) == PCI_BAR_TYPE_64BIT);

    if (is_64bit)
        orig_hi = pci_read_config32(pdev, bar_offset + 4);

    /* Write all 1s to determine size */
    pci_write_config32(pdev, bar_offset, 0xFFFFFFFF);
    size_lo = pci_read_config32(pdev, bar_offset);

    if (is_64bit) {
        pci_write_config32(pdev, bar_offset + 4, 0xFFFFFFFF);
        size_hi = pci_read_config32(pdev, bar_offset + 4);
    }

    /* Restore original values */
    pci_write_config32(pdev, bar_offset, orig_lo);
    if (is_64bit)
        pci_write_config32(pdev, bar_offset + 4, orig_hi);

    /* Calculate size from mask */
    size_lo &= ~0x0F;  /* Clear type bits */
    if (is_64bit) {
        size = ((uint64_t)size_hi << 32) | size_lo;
        size = ~size + 1;
    } else {
        size = (uint32_t)(~size_lo + 1);
    }

    return size;
}

/*
 * Map QUAC100 BAR0 (MMIO registers) and BAR2 (DMA region)
 */
static int quac100_pcie_map_bars(struct quac100_device *dev)
{
    uint64_t bar0_size;

    if (!dev || !dev->pdev)
        return -EINVAL;

    /* Map BAR0 - Control/Status MMIO registers */
    bar0_size = quac100_pcie_bar_size(dev->pdev, 0);

    if (bar0_size < QUAC100_BAR_SIZE) {
        printf("[QUAC100] BAR0 too small (%llu < %u)\n",
               (unsigned long long)bar0_size, QUAC100_BAR_SIZE);
        return -ENOMEM;
    }

    dev->mmio = pci_map_bar(dev->pdev, 0, QUAC100_BAR_SIZE);
    if (!dev->mmio) {
        printf("[QUAC100] Failed to map BAR0\n");
        return -ENOMEM;
    }

    printf("[QUAC100] BAR0 mapped (size=%llu) -> %p\n",
           (unsigned long long)bar0_size, dev->mmio);

    return 0;
}

/*
 * Unmap previously mapped BAR regions
 */
static void quac100_pcie_unmap_bars(struct quac100_device *dev)
{
    if (!dev)
        return;

    if (dev->mmio) {
        pci_unmap_bar(dev->pdev, 0);
        dev->mmio = NULL;
        printf("[QUAC100] BAR0 unmapped\n");
    }
}

/*
 * Enable bus mastering for DMA operations
 */
static int quac100_pcie_enable_bus_master(struct quac100_device *dev)
{
    uint16_t cmd;

    if (!dev || !dev->pdev)
        return -EINVAL;

    cmd = pci_read_config16(dev->pdev, PCI_CFG_COMMAND);
    cmd |= PCI_CMD_MEM_ENABLE | PCI_CMD_BUS_MASTER;
    pci_write_config16(dev->pdev, PCI_CFG_COMMAND, cmd);

    /* Verify bus mastering is enabled */
    cmd = pci_read_config16(dev->pdev, PCI_CFG_COMMAND);
    if (!(cmd & PCI_CMD_BUS_MASTER)) {
        printf("QUAC100: Failed to enable bus mastering\n");
        return -EIO;
    }

    printf("QUAC100: Bus mastering enabled (cmd=0x%04x)\n", cmd);
    return 0;
}

/*
 * Find a PCI capability in the capability linked list
 */
static int quac100_pcie_find_capability(pci_device_t *pdev, uint8_t cap_id)
{
    uint16_t status;
    uint8_t cap_ptr;
    uint8_t id;
    int max_caps = 48;  /* Prevent infinite loops */

    if (!pdev)
        return -EINVAL;

    /* Check if capabilities list is present */
    status = pci_read_config16(pdev, PCI_CFG_STATUS);
    if (!(status & (1 << 4)))
        return -ENOENT;

    /* Read capabilities pointer */
    cap_ptr = (uint8_t)(pci_read_config32(pdev, PCI_CFG_CAP_PTR) & 0xFF);
    cap_ptr &= ~0x03;  /* Align to 4 bytes */

    while (cap_ptr != 0 && max_caps-- > 0) {
        uint32_t cap_reg = pci_read_config32(pdev, cap_ptr);
        id = (uint8_t)(cap_reg & 0xFF);

        if (id == cap_id)
            return cap_ptr;

        cap_ptr = (uint8_t)((cap_reg >> 8) & 0xFF);
        cap_ptr &= ~0x03;
    }

    return -ENOENT;
}

/*
 * Configure DMA address mask
 *
 * In QuantaVirt, DMA uses physical addresses directly.
 * This is a compatibility stub.
 */
static int quac100_pcie_set_dma_mask(struct quac100_device *dev)
{
    if (!dev || !dev->pdev)
        return -EINVAL;

    /* QuantaVirt supports 64-bit physical addressing */
    printf("[QUAC100] Using 64-bit DMA addressing\n");
    return 0;
}

/*
 * Full PCIe device initialization sequence
 *
 * Performs the complete setup: enable device, set DMA mask, map BARs,
 * enable bus mastering, and read initial device identification registers.
 */
int quac100_pcie_init(struct quac100_device *dev)
{
    uint32_t version;
    int ret;

    if (!dev || !dev->pdev)
        return -EINVAL;

    printf("QUAC100: Initializing PCIe device\n");

    /* Step 1: Enable the PCI device */
    ret = pci_enable_device(dev->pdev);
    if (ret) {
        printf("QUAC100: Failed to enable PCI device: %d\n", ret);
        return ret;
    }

    /* Step 2: Set DMA addressing capability */
    ret = quac100_pcie_set_dma_mask(dev);
    if (ret)
        goto err_disable;

    /* Step 3: Map BAR regions */
    ret = quac100_pcie_map_bars(dev);
    if (ret)
        goto err_disable;

    /* Step 4: Enable bus mastering for DMA */
    ret = quac100_pcie_enable_bus_master(dev);
    if (ret)
        goto err_unmap;

    /* Step 5: Read and verify device version */
    version = quac100_read32(dev, QUAC100_REG_VERSION);
    dev->version = version;

    printf("QUAC100: Hardware version 0x%08x\n", version);
    printf("QUAC100: PCIe initialization complete\n");

    return 0;

err_unmap:
    quac100_pcie_unmap_bars(dev);
err_disable:
    pci_disable_device(dev->pdev);
    return ret;
}

/*
 * PCIe device cleanup
 *
 * Reverses the initialization sequence: unmap BARs, release regions,
 * disable bus mastering, and disable the PCI device.
 */
void quac100_pcie_cleanup(struct quac100_device *dev)
{
    uint16_t cmd;

    if (!dev || !dev->pdev)
        return;

    printf("QUAC100: Cleaning up PCIe device\n");

    /* Disable bus mastering */
    cmd = pci_read_config16(dev->pdev, PCI_CFG_COMMAND);
    cmd &= ~PCI_CMD_BUS_MASTER;
    pci_write_config16(dev->pdev, PCI_CFG_COMMAND, cmd);

    /* Unmap BAR regions */
    quac100_pcie_unmap_bars(dev);

    /* Disable PCI device */
    pci_disable_device(dev->pdev);

    printf("QUAC100: PCIe cleanup complete\n");
}

/*
 * Check PCIe link status and report speed/width
 */
int quac100_pcie_check_link(struct quac100_device *dev)
{
    int pcie_cap;
    uint16_t link_status;
    uint8_t speed, width;

    if (!dev || !dev->pdev)
        return -EINVAL;

    /* Find PCIe capability */
    pcie_cap = quac100_pcie_find_capability(dev->pdev, PCI_CAP_PCIE);
    if (pcie_cap < 0) {
        printf("QUAC100: PCIe capability not found\n");
        return -ENOENT;
    }

    /* Read link status register (offset 0x12 from PCIe cap) */
    link_status = pci_read_config16(dev->pdev, pcie_cap + 0x12);
    speed = link_status & 0x0F;
    width = (link_status >> 4) & 0x3F;

    printf("QUAC100: PCIe link speed Gen%u x%u\n", speed, width);

    /* Warn if running at reduced link speed */
    if (speed < 3) {
        printf("QUAC100: Device running at Gen%u, Gen3+ recommended\n",
                speed);
    }

    if (width < 4) {
        printf("QUAC100: Device running at x%u, x4+ recommended\n",
                width);
    }

    return 0;
}

/*
 * Check if MSI-X capability is available
 */
bool quac100_pcie_has_msix(struct quac100_device *dev)
{
    if (!dev || !dev->pdev)
        return false;

    return quac100_pcie_find_capability(dev->pdev, PCI_CAP_MSIX) >= 0;
}

/*
 * Check if MSI capability is available
 */
bool quac100_pcie_has_msi(struct quac100_device *dev)
{
    if (!dev || !dev->pdev)
        return false;

    return quac100_pcie_find_capability(dev->pdev, PCI_CAP_MSI) >= 0;
}

/*
 * Read PCIe device power management capability
 */
int quac100_pcie_get_pm_cap(struct quac100_device *dev)
{
    return quac100_pcie_find_capability(dev->pdev, PCI_CAP_PM);
}
