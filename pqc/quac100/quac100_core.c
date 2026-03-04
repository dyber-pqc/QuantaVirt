/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 PQC Accelerator Core Driver
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Main driver for the QUAC100 Post-Quantum Cryptographic accelerator.
 * Provides hardware-accelerated ML-KEM, ML-DSA, and QRNG operations.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>
#include <stdlib.h>

/* Forward declarations for PCI helper functions used by QUAC100 driver */
extern int pci_enable_device(pci_device_t *dev);
extern void pci_disable_device(pci_device_t *dev);
extern void *pci_map_bar(pci_device_t *dev, int bar, size_t size);
extern void pci_unmap_bar(pci_device_t *dev, int bar);
extern pci_device_t *pci_find_device(uint16_t vendor, uint16_t device);

/* Forward declarations for spinlock functions */
extern void spin_lock(spinlock_t *lock);
extern void spin_unlock(spinlock_t *lock);

/*
 * All PCI IDs, register offsets, control/status bits, capability bits,
 * ring sizes, and struct definitions are provided by quac100_core.h.
 */

/* QUAC100_REG_DEVICE_ID is at offset 0 in the core.c-local register map.
 * We use the version register from quac100_core.h instead.
 */
#define QUAC100_REG_DEVICE_ID       QUAC100_REG_VERSION

/* Additional register offsets used only in this file */
#define QUAC100_REG_CAPABILITIES    QUAC100_REG_CAPS
#define QUAC100_REG_CMD_RING_BASE   QUAC100_REG_CMD_BASE_LO
#define QUAC100_REG_RESP_RING_BASE  QUAC100_REG_RESP_BASE_LO

/* IRQ control bit alias */
#define QUAC100_CTRL_IRQ_ENABLE     QUAC100_CTRL_INT_ENABLE

/* Ring register aliases used in this file */
#define QUAC100_REG_CMD_RING_SIZE   QUAC100_REG_CMD_SIZE
#define QUAC100_REG_CMD_RING_HEAD   QUAC100_REG_CMD_HEAD
#define QUAC100_REG_CMD_RING_TAIL   QUAC100_REG_CMD_TAIL
#define QUAC100_REG_RESP_RING_SIZE  QUAC100_REG_RESP_SIZE
#define QUAC100_REG_RESP_RING_HEAD  QUAC100_REG_RESP_HEAD
#define QUAC100_REG_RESP_RING_TAIL  QUAC100_REG_RESP_TAIL

/* Local ring sizes (driver-internal) */
#define QUAC100_LOCAL_CMD_RING_SIZE     256
#define QUAC100_LOCAL_RESP_RING_SIZE    256

/* Forward declarations */
static int quac100_keystore_init(struct quac100_device *dev);
static void quac100_keystore_cleanup(struct quac100_device *dev);

/* Global QUAC100 device */
static struct quac100_device *quac100_dev = NULL;
static spinlock_t quac100_lock;

/*
 * Register I/O helpers -- use the inline functions from quac100_core.h.
 * Define local aliases for the slightly different naming used in this file.
 */
#define quac100_reg_read32   quac100_read32
#define quac100_reg_write32  quac100_write32
#define quac100_reg_read64   quac100_read64
#define quac100_reg_write64  quac100_write64

/* Reset QUAC100 device */
static int quac100_do_reset(struct quac100_device *dev)
{
    uint32_t status;
    int timeout = 1000;

    printf("[QUAC100] Resetting device\n");

    /* Issue reset */
    quac100_reg_write32(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_RESET);

    /* Wait for ready */
    while (timeout-- > 0) {
        status = quac100_reg_read32(dev, QUAC100_REG_STATUS);
        if (status & QUAC100_STATUS_READY)
            break;
        /* Small delay */
        for (volatile int i = 0; i < 1000; i++) {}
    }

    if (timeout <= 0) {
        printf("[QUAC100] Reset timeout\n");
        return -ETIMEDOUT;
    }

    printf("[QUAC100] Reset complete\n");
    return 0;
}

/* Initialize command/response rings */
static int quac100_init_rings(struct quac100_device *dev)
{
    void *cmd_ring_buf, *resp_ring_buf;

    /* Allocate command ring */
    cmd_ring_buf = calloc(QUAC100_LOCAL_CMD_RING_SIZE, sizeof(struct quac100_cmd));
    if (!cmd_ring_buf)
        return -ENOMEM;

    /* Allocate response ring */
    resp_ring_buf = calloc(QUAC100_LOCAL_RESP_RING_SIZE, sizeof(struct quac100_resp));
    if (!resp_ring_buf) {
        free(cmd_ring_buf);
        return -ENOMEM;
    }

    dev->cmd_ring.base = cmd_ring_buf;
    dev->cmd_ring.dma_addr = (dma_addr_t)(uintptr_t)cmd_ring_buf;
    dev->cmd_ring.size = QUAC100_LOCAL_CMD_RING_SIZE;
    dev->cmd_ring.head = 0;
    dev->cmd_ring.tail = 0;

    dev->resp_ring.base = resp_ring_buf;
    dev->resp_ring.dma_addr = (dma_addr_t)(uintptr_t)resp_ring_buf;
    dev->resp_ring.size = QUAC100_LOCAL_RESP_RING_SIZE;
    dev->resp_ring.head = 0;
    dev->resp_ring.tail = 0;

    /* Configure hardware rings */
    quac100_reg_write64(dev, QUAC100_REG_CMD_RING_BASE, dev->cmd_ring.dma_addr);
    quac100_reg_write32(dev, QUAC100_REG_CMD_RING_SIZE, QUAC100_LOCAL_CMD_RING_SIZE);
    quac100_reg_write32(dev, QUAC100_REG_CMD_RING_HEAD, 0);
    quac100_reg_write32(dev, QUAC100_REG_CMD_RING_TAIL, 0);

    quac100_reg_write64(dev, QUAC100_REG_RESP_RING_BASE, dev->resp_ring.dma_addr);
    quac100_reg_write32(dev, QUAC100_REG_RESP_RING_SIZE, QUAC100_LOCAL_RESP_RING_SIZE);
    quac100_reg_write32(dev, QUAC100_REG_RESP_RING_HEAD, 0);
    quac100_reg_write32(dev, QUAC100_REG_RESP_RING_TAIL, 0);

    printf("[QUAC100] Command/response rings initialized\n");

    return 0;
}

/* Cleanup rings */
static void quac100_cleanup_rings(struct quac100_device *dev)
{
    if (dev->cmd_ring.base) {
        free(dev->cmd_ring.base);
        dev->cmd_ring.base = NULL;
    }

    if (dev->resp_ring.base) {
        free(dev->resp_ring.base);
        dev->resp_ring.base = NULL;
    }
}

/* Enable QUAC100 device */
static int quac100_do_enable(struct quac100_device *dev)
{
    uint32_t ctrl;

    ctrl = QUAC100_CTRL_ENABLE | QUAC100_CTRL_DMA_ENABLE;

    if (dev->irq > 0)
        ctrl |= QUAC100_CTRL_IRQ_ENABLE;

    quac100_reg_write32(dev, QUAC100_REG_CONTROL, ctrl);

    printf("[QUAC100] Device enabled\n");

    return 0;
}

/* Probe QUAC100 device */
int quac100_probe(pci_device_t *pdev, uint32_t device_id_param)
{
    struct quac100_device *dev;
    uint32_t devid_reg, version, capabilities;
    int ret;

    printf("[QUAC100] Probing device %04x:%04x\n",
           pdev->vendor_id, pdev->device_id);

    /* Allocate device structure */
    dev = calloc(1, sizeof(*dev));
    if (!dev)
        return -ENOMEM;

    dev->pdev = pdev;

    /* Enable PCI device */
    ret = pci_enable_device(pdev);
    if (ret) {
        printf("[QUAC100] Failed to enable PCI device: %d\n", ret);
        goto err_free;
    }

    /* Map MMIO (BAR0) */
    dev->mmio = pci_map_bar(pdev, 0, QUAC100_BAR_SIZE);
    if (!dev->mmio) {
        printf("[QUAC100] Failed to map MMIO\n");
        ret = -ENOMEM;
        goto err_disable;
    }

    /* Read device information */
    devid_reg = quac100_reg_read32(dev, QUAC100_REG_DEVICE_ID);
    version = quac100_reg_read32(dev, QUAC100_REG_VERSION);
    capabilities = quac100_reg_read32(dev, QUAC100_REG_CAPABILITIES);

    printf("[QUAC100] Device ID=0x%08x Version=0x%08x Caps=0x%08x\n",
           devid_reg, version, capabilities);

    dev->capabilities = capabilities;
    dev->version = version;

    /* Reset device */
    ret = quac100_do_reset(dev);
    if (ret)
        goto err_unmap;

    /* Initialize command/response rings */
    ret = quac100_init_rings(dev);
    if (ret)
        goto err_unmap;

    /* Enable device */
    ret = quac100_do_enable(dev);
    if (ret)
        goto err_rings;

    /* Initialize keystore */
    ret = quac100_keystore_init(dev);
    if (ret)
        goto err_rings;

    /* Set global device */
    spin_lock(&quac100_lock);
    quac100_dev = dev;
    spin_unlock(&quac100_lock);

    printf("[QUAC100] Initialization complete\n");

    return 0;

err_rings:
    quac100_cleanup_rings(dev);
err_unmap:
    pci_unmap_bar(pdev, 0);
err_disable:
    pci_disable_device(pdev);
err_free:
    free(dev);
    return ret;
}

/* Remove QUAC100 device */
void quac100_remove(pci_device_t *pdev)
{
    struct quac100_device *dev = quac100_dev;

    if (!dev)
        return;

    printf("[QUAC100] Removing device\n");

    /* Clear global device */
    spin_lock(&quac100_lock);
    if (quac100_dev == dev)
        quac100_dev = NULL;
    spin_unlock(&quac100_lock);

    /* Cleanup keystore */
    quac100_keystore_cleanup(dev);

    /* Disable device */
    quac100_reg_write32(dev, QUAC100_REG_CONTROL, 0);

    /* Cleanup resources */
    quac100_cleanup_rings(dev);
    if (dev->mmio)
        pci_unmap_bar(pdev, 0);
    pci_disable_device(pdev);

    free(dev);

    printf("[QUAC100] Device removed\n");
}

/* Get global QUAC100 device */
struct quac100_device *quac100_get_device(void)
{
    struct quac100_device *dev;
    
    spin_lock(&quac100_lock);
    dev = quac100_dev;
    spin_unlock(&quac100_lock);
    
    return dev;
}

/* Check if QUAC100 is available */
bool quac100_available(void)
{
    return quac100_get_device() != NULL;
}

/* Get device capabilities */
uint32_t quac100_get_capabilities(struct quac100_device *dev)
{
    return dev->capabilities;
}

/* Initialize QUAC100 driver */
int quac100_init(void)
{
    pci_device_t *pdev;

    printf("[QUAC100] Initializing driver\n");

    spin_lock_init(&quac100_lock);

    /* Scan PCI bus for QUAC100 device */
    pdev = pci_find_device(QUAC100_VENDOR_ID, QUAC100_DEVICE_ID);
    if (!pdev) {
        printf("[QUAC100] Device not found on PCI bus\n");
        return -ENODEV;
    }

    return quac100_probe(pdev, QUAC100_DEVICE_ID);
}

/* Cleanup QUAC100 driver */
void quac100_exit(void)
{
    printf("[QUAC100] Unloading driver\n");

    if (quac100_dev && quac100_dev->pdev)
        quac100_remove(quac100_dev->pdev);
}

/* Keystore stub implementations */
static int quac100_keystore_init(struct quac100_device *dev)
{
    dev->keystore = NULL;
    return 0;
}

static void quac100_keystore_cleanup(struct quac100_device *dev)
{
    dev->keystore = NULL;
}
