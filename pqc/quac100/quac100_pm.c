/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 Power Management (Suspend/Resume)
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Power management support for the QUAC100 PQC accelerator, including
 * PCIe power states (D0-D3), suspend/resume handling, and runtime
 * power management for reduced power consumption during idle periods.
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

/* Power management states */
typedef enum {
    QUAC100_PM_D0 = 0,     /* Fully operational */
    QUAC100_PM_D1 = 1,     /* Light sleep (QRNG off) */
    QUAC100_PM_D2 = 2,     /* Deep sleep (crypto engines off) */
    QUAC100_PM_D3 = 3      /* Power off (requires re-init) */
} quac100_pm_state_t;

/* Power management register offsets (within control block) */
#define QUAC100_REG_PM_CTRL         0x60    /* PM control register */
#define QUAC100_REG_PM_STATUS       0x64    /* PM status register */
#define QUAC100_REG_PM_WAKE_MASK    0x68    /* Wakeup event mask */

/* PM control bits */
#define QUAC100_PM_CTRL_STATE_MASK  0x03    /* Power state bits */
#define QUAC100_PM_CTRL_WAKE_EN     (1 << 2)    /* Enable wakeup */
#define QUAC100_PM_CTRL_CLK_GATE    (1 << 3)    /* Clock gating enable */
#define QUAC100_PM_CTRL_QRNG_OFF    (1 << 4)    /* Disable QRNG in sleep */

/* PM status bits */
#define QUAC100_PM_STATUS_ACTIVE    (1 << 0)    /* Device is active */
#define QUAC100_PM_STATUS_TRANS     (1 << 1)    /* State transition */
#define QUAC100_PM_STATUS_WAKE      (1 << 2)    /* Wake event pending */

/* Saved device state for resume */
typedef struct {
    uint32_t control_reg;
    uint32_t intr_mask;
    uint32_t capabilities;
    uint32_t cmd_head;
    uint32_t cmd_tail;
    uint32_t resp_head;
    uint32_t resp_tail;
    bool     valid;
} quac100_pm_saved_state_t;

/* Static saved state */
static quac100_pm_saved_state_t saved_state;

/*
 * Save device state before suspend
 */
static int quac100_pm_save_state(struct quac100_device *dev)
{
    if (!dev || !dev->mmio)
        return -EINVAL;

    saved_state.control_reg = quac100_read32(dev, QUAC100_REG_CONTROL);
    saved_state.intr_mask = quac100_read32(dev, QUAC100_REG_INTR_MASK);
    saved_state.capabilities = quac100_read32(dev, QUAC100_REG_CAPS);
    saved_state.cmd_head = dev->cmd_ring.head;
    saved_state.cmd_tail = dev->cmd_ring.tail;
    saved_state.resp_head = dev->resp_ring.head;
    saved_state.resp_tail = dev->resp_ring.tail;
    saved_state.valid = true;

    printf("QUAC100: Device state saved (ctrl=0x%08x intr=0x%08x)\n",
             saved_state.control_reg, saved_state.intr_mask);

    return 0;
}

/*
 * Restore device state after resume
 */
static int quac100_pm_restore_state(struct quac100_device *dev)
{
    if (!dev || !dev->mmio)
        return -EINVAL;

    if (!saved_state.valid) {
        printf("QUAC100: No saved state to restore\n");
        return -ENOENT;
    }

    /* Restore interrupt mask */
    quac100_write32(dev, QUAC100_REG_INTR_MASK, saved_state.intr_mask);

    /* Restore ring pointers */
    dev->cmd_ring.head = saved_state.cmd_head;
    dev->cmd_ring.tail = saved_state.cmd_tail;
    dev->resp_ring.head = saved_state.resp_head;
    dev->resp_ring.tail = saved_state.resp_tail;

    quac100_write32(dev, QUAC100_REG_CMD_HEAD, saved_state.cmd_head);
    quac100_write32(dev, QUAC100_REG_RESP_TAIL, saved_state.resp_tail);

    /* Restore control register (re-enable device) */
    quac100_write32(dev, QUAC100_REG_CONTROL, saved_state.control_reg);

    saved_state.valid = false;

    printf("QUAC100: Device state restored\n");

    return 0;
}

/*
 * Wait for device to complete power state transition
 */
static int quac100_pm_wait_transition(struct quac100_device *dev,
                                       uint32_t timeout_us)
{
    uint32_t elapsed = 0;
    uint32_t status;

    while (elapsed < timeout_us) {
        status = quac100_read32(dev, QUAC100_REG_STATUS);

        if (status & QUAC100_STATUS_READY)
            return 0;

        for (volatile int _d = 0; _d < 1000; _d++) {}
        elapsed += 100;
    }

    printf("QUAC100: PM transition timeout\n");
    return -ETIMEDOUT;
}

/*
 * Drain pending operations before suspend
 *
 * Waits for all in-flight commands to complete before allowing
 * the device to enter a low-power state.
 */
static int quac100_pm_drain_pending(struct quac100_device *dev)
{
    uint32_t cmd_head, cmd_tail;
    uint32_t timeout = 5000;    /* 5 second timeout */
    unsigned long flags;

    spin_lock_irqsave(&dev->cmd_ring.lock, flags);
    cmd_head = quac100_read32(dev, QUAC100_REG_CMD_HEAD);
    cmd_tail = quac100_read32(dev, QUAC100_REG_CMD_TAIL);
    spin_unlock_irqrestore(&dev->cmd_ring.lock, flags);

    while (cmd_head != cmd_tail && timeout > 0) {
        for (volatile int _d = 0; _d < 10000; _d++) {}
        timeout--;

        spin_lock_irqsave(&dev->cmd_ring.lock, flags);
        cmd_head = quac100_read32(dev, QUAC100_REG_CMD_HEAD);
        cmd_tail = quac100_read32(dev, QUAC100_REG_CMD_TAIL);
        spin_unlock_irqrestore(&dev->cmd_ring.lock, flags);
    }

    if (cmd_head != cmd_tail) {
        printf("QUAC100: %u commands still pending at suspend\n",
                (cmd_tail - cmd_head) % dev->cmd_ring.size);
        return -EBUSY;
    }

    printf("QUAC100: All pending operations drained\n");
    return 0;
}

/*
 * Suspend QUAC100 device
 *
 * Saves device state, drains pending operations, disables interrupts,
 * and puts the device into a low-power state.
 *
 * @param dev   Device context
 * @return      0 on success
 */
int quac100_pm_suspend(struct quac100_device *dev)
{
    int ret;

    if (!dev) {
        printf("QUAC100: Cannot suspend - no device\n");
        return -EINVAL;
    }

    printf("QUAC100: Suspending device\n");

    /* Drain pending operations */
    ret = quac100_pm_drain_pending(dev);
    if (ret) {
        printf("QUAC100: Force suspend with pending operations\n");
        /* Continue anyway - data may be lost */
    }

    /* Save device state */
    ret = quac100_pm_save_state(dev);
    if (ret)
        return ret;

    /* Disable interrupts */
    quac100_write32(dev, QUAC100_REG_INTR_MASK, 0);

    /* Disable QRNG to save power */
    quac100_write32(dev, QUAC100_REG_CONTROL,
                    quac100_read32(dev, QUAC100_REG_CONTROL) &
                    ~QUAC100_CTRL_QRNG_EN);

    /* Disable the device */
    quac100_write32(dev, QUAC100_REG_CONTROL, 0);

    /* Disable PCI device for low power */
    if (dev->pdev) {
        pci_disable_device(dev->pdev);
    }

    dev->ready = false;

    printf("QUAC100: Device suspended\n");
    return 0;
}

/*
 * Resume QUAC100 device from suspend
 *
 * Restores PCI state, re-enables the device, loads firmware if needed,
 * and restores the saved operational state.
 *
 * @param dev   Device context
 * @return      0 on success
 */
int quac100_pm_resume(struct quac100_device *dev)
{
    uint32_t status;
    int ret;

    if (!dev) {
        printf("QUAC100: Cannot resume - no device\n");
        return -EINVAL;
    }

    printf("QUAC100: Resuming device\n");

    /* Restore PCI state */
    if (dev->pdev) {
        ret = pci_enable_device(dev->pdev);
        if (ret) {
            printf("[QUAC100] Failed to re-enable PCI device: %d\n", ret);
            return ret;
        }
    }

    /* Reset device to known state */
    quac100_write32(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_RESET);
    for (volatile int _d = 0; _d < 10000; _d++) {}

    /* Wait for device to become ready */
    ret = quac100_pm_wait_transition(dev, 2000000);  /* 2 second timeout */
    if (ret) {
        printf("QUAC100: Device did not become ready after resume\n");
        return ret;
    }

    /* Check if firmware needs reloading (D3 may have lost it) */
    status = quac100_read32(dev, QUAC100_REG_STATUS);
    if (!(status & QUAC100_STATUS_FW_OK) && dev->fw_loaded) {
        printf("QUAC100: Firmware lost during suspend, reload required\n");
        dev->fw_loaded = false;
        /* Caller must reload firmware */
    }

    /* Restore device state */
    ret = quac100_pm_restore_state(dev);
    if (ret) {
        printf("QUAC100: Failed to restore state: %d\n", ret);
        /* Try basic enable without full state restore */
        quac100_write32(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_ENABLE);
    }

    dev->ready = true;

    printf("QUAC100: Device resumed (status=0x%08x)\n",
            quac100_read32(dev, QUAC100_REG_STATUS));

    return 0;
}

/*
 * Enter runtime low-power state
 *
 * Used when the device is idle for extended periods. Disables
 * non-essential blocks to reduce power consumption while keeping
 * the device responsive to new requests.
 */
int quac100_pm_runtime_suspend(struct quac100_device *dev)
{
    uint32_t ctrl;

    if (!dev || !dev->mmio)
        return -EINVAL;

    printf("QUAC100: Entering runtime low-power mode\n");

    /* Enable clock gating for idle blocks */
    ctrl = quac100_read32(dev, QUAC100_REG_CONTROL);
    ctrl &= ~QUAC100_CTRL_QRNG_EN;     /* Disable QRNG */
    quac100_write32(dev, QUAC100_REG_CONTROL, ctrl);

    return 0;
}

/*
 * Exit runtime low-power state
 */
int quac100_pm_runtime_resume(struct quac100_device *dev)
{
    uint32_t ctrl;

    if (!dev || !dev->mmio)
        return -EINVAL;

    printf("QUAC100: Exiting runtime low-power mode\n");

    /* Re-enable QRNG and other blocks */
    ctrl = quac100_read32(dev, QUAC100_REG_CONTROL);
    ctrl |= QUAC100_CTRL_QRNG_EN;
    quac100_write32(dev, QUAC100_REG_CONTROL, ctrl);

    /* Wait for QRNG to stabilize */
    for (volatile int _d = 0; _d < 1000; _d++) {}

    return 0;
}

/*
 * Get current power state
 */
quac100_pm_state_t quac100_pm_get_state(struct quac100_device *dev)
{
    uint32_t ctrl;

    if (!dev || !dev->mmio)
        return QUAC100_PM_D3;

    if (!dev->ready)
        return QUAC100_PM_D3;

    ctrl = quac100_read32(dev, QUAC100_REG_CONTROL);

    if (!(ctrl & QUAC100_CTRL_ENABLE))
        return QUAC100_PM_D3;

    if (!(ctrl & QUAC100_CTRL_QRNG_EN))
        return QUAC100_PM_D1;

    return QUAC100_PM_D0;
}

/*
 * Dump power management state for debugging
 */
void quac100_pm_dump_state(struct quac100_device *dev)
{
    quac100_pm_state_t state;
    const char *state_names[] = {"D0 (Active)", "D1 (Light Sleep)",
                                  "D2 (Deep Sleep)", "D3 (Off)"};

    if (!dev)
        return;

    state = quac100_pm_get_state(dev);

    printf("QUAC100: === Power Management State ===\n");
    printf("  Current state: %s\n",
            (state <= QUAC100_PM_D3) ? state_names[state] : "Unknown");
    printf("  FW loaded    : %s\n", dev->fw_loaded ? "yes" : "no");
    printf("  Device ready : %s\n", dev->ready ? "yes" : "no");
    printf("  Saved state  : %s\n", saved_state.valid ? "yes" : "no");
    printf("QUAC100: === End PM State ===\n");
}
