/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 Interrupt Handler and MSI-X Setup
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Interrupt handling for the QUAC100 PQC accelerator, including legacy
 * INTx, MSI, and MSI-X support. Handles command completion, error
 * conditions, and QRNG data-ready notifications.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>

/* Forward declaration for PCI IRQ helper */
extern int pci_get_irq(pci_device_t *dev);

/* MSI-X vector assignments */
#define QUAC100_MSIX_VEC_CMD_COMPLETE   0   /* Command completion */
#define QUAC100_MSIX_VEC_ERROR          1   /* Error interrupt */
#define QUAC100_MSIX_VEC_QRNG           2   /* QRNG data ready */
#define QUAC100_MSIX_NUM_VECTORS        3   /* Total MSI-X vectors */

/* Interrupt coalescing defaults */
#define QUAC100_IRQ_COALESCE_COUNT      16  /* Completions before interrupt */
#define QUAC100_IRQ_COALESCE_TIMEOUT_US 100 /* Max delay before interrupt */

/* IRQ context for per-vector handlers */
typedef struct {
    struct quac100_device *dev;
    int vector_index;
    const char *name;
} quac100_irq_ctx_t;

/* Static IRQ contexts for MSI-X vectors */
static quac100_irq_ctx_t irq_contexts[QUAC100_MSIX_NUM_VECTORS];

/*
 * Process completed responses from the response ring
 *
 * Called from interrupt context. Processes all available responses
 * and signals any waiters.
 */
static int quac100_irq_process_completions(struct quac100_device *dev)
{
    uint32_t resp_tail, resp_head;
    int processed = 0;
    unsigned long flags;

    spin_lock_irqsave(&dev->resp_ring.lock, flags);

    resp_head = dev->resp_ring.head;
    resp_tail = quac100_read32(dev, QUAC100_REG_RESP_TAIL);

    while (resp_head != resp_tail) {
        /* Response is available at resp_ring[resp_head] */
        dev->stats.completions++;
        processed++;

        /* Advance head pointer */
        resp_head = (resp_head + 1) % dev->resp_ring.size;
    }

    if (processed > 0) {
        /* Update software head pointer */
        dev->resp_ring.head = resp_head;
        quac100_write32(dev, QUAC100_REG_RESP_HEAD, resp_head);

        /* Signal waiters */
        dev->wait_flag = 1;
    }

    spin_unlock_irqrestore(&dev->resp_ring.lock, flags);

    return processed;
}

/*
 * Handle error interrupt
 *
 * Reads the error status, logs the condition, and clears the error bits.
 */
static void quac100_irq_handle_error(struct quac100_device *dev)
{
    uint32_t status;

    status = quac100_read32(dev, QUAC100_REG_STATUS);

    if (status & QUAC100_STATUS_ERROR) {
        printf("[QUAC100] Device error detected (status=0x%08x)\n", status);
        dev->stats.errors++;

        /* Attempt recovery by clearing error state */
        quac100_write32(dev, QUAC100_REG_INTR_STATUS, QUAC100_INTR_ERROR);
    }
}

/*
 * Handle QRNG data-ready interrupt
 */
static void quac100_irq_handle_qrng(struct quac100_device *dev)
{
    uint32_t qrng_status;

    qrng_status = quac100_read32(dev, QUAC100_REG_QRNG_STATUS);

    if (qrng_status & QUAC100_STATUS_QRNG_RDY) {
        printf("[QUAC100] QRNG data ready\n");
        /* Signal QRNG waiters */
        dev->wait_flag = 1;
    }

    /* Clear QRNG interrupt */
    quac100_write32(dev, QUAC100_REG_INTR_STATUS, QUAC100_INTR_QRNG_RDY);
}

/*
 * Main interrupt handler (shared for legacy INTx and MSI)
 *
 * Reads the interrupt status register, dispatches to specific handlers,
 * and clears the interrupt bits.
 *
 * Returns true if the interrupt was handled, false otherwise.
 */
bool quac100_irq_handler(struct quac100_device *dev)
{
    uint32_t intr_status;
    bool handled = false;

    if (!dev || !dev->mmio)
        return false;

    /* Read interrupt status */
    intr_status = quac100_read32(dev, QUAC100_REG_INTR_STATUS);

    /* Check if this interrupt belongs to us */
    if (intr_status == 0)
        return false;

    /* Handle command completion */
    if (intr_status & QUAC100_INTR_CMD_DONE) {
        quac100_irq_process_completions(dev);
        quac100_write32(dev, QUAC100_REG_INTR_STATUS, QUAC100_INTR_CMD_DONE);
        handled = true;
    }

    /* Handle error condition */
    if (intr_status & QUAC100_INTR_ERROR) {
        quac100_irq_handle_error(dev);
        handled = true;
    }

    /* Handle QRNG data ready */
    if (intr_status & QUAC100_INTR_QRNG_RDY) {
        quac100_irq_handle_qrng(dev);
        handled = true;
    }

    dev->stats.completions++;

    return handled;
}

/*
 * Initialize interrupt handling
 *
 * Configures the device interrupt mask. In QuantaVirt, interrupt
 * registration is handled by the hypervisor's interrupt subsystem.
 */
int quac100_irq_init(struct quac100_device *dev)
{
    if (!dev || !dev->pdev)
        return -EINVAL;

    printf("[QUAC100] Setting up interrupts\n");

    /* Initialize wait flag */
    dev->wait_flag = 0;

    /* Initialize IRQ contexts */
    for (int i = 0; i < QUAC100_MSIX_NUM_VECTORS; i++) {
        irq_contexts[i].dev = dev;
        irq_contexts[i].vector_index = i;
    }

    irq_contexts[QUAC100_MSIX_VEC_CMD_COMPLETE].name = "quac100-cmd";
    irq_contexts[QUAC100_MSIX_VEC_ERROR].name = "quac100-err";
    irq_contexts[QUAC100_MSIX_VEC_QRNG].name = "quac100-qrng";

    /* Register IRQ with hypervisor interrupt subsystem */
    dev->irq = pci_get_irq(dev->pdev);
    if (dev->irq > 0) {
        dev->msi_enabled = false;
        printf("[QUAC100] IRQ %d assigned\n", dev->irq);
    } else {
        printf("[QUAC100] No IRQ assigned, using polling mode\n");
    }

    /* Enable interrupts in hardware */
    quac100_write32(dev, QUAC100_REG_INTR_MASK,
                    QUAC100_INTR_CMD_DONE |
                    QUAC100_INTR_ERROR |
                    QUAC100_INTR_QRNG_RDY);

    printf("[QUAC100] Interrupt setup complete\n");

    return 0;
}

/*
 * Cleanup interrupt handling
 *
 * Disables interrupts in hardware and releases resources.
 */
void quac100_irq_cleanup(struct quac100_device *dev)
{
    if (!dev)
        return;

    printf("[QUAC100] Cleaning up interrupts\n");

    /* Disable interrupts in hardware */
    if (dev->mmio)
        quac100_write32(dev, QUAC100_REG_INTR_MASK, 0);

    dev->irq = 0;
    dev->msi_enabled = false;

    printf("[QUAC100] Interrupt cleanup complete\n");
}

/*
 * Temporarily disable device interrupts
 */
void quac100_irq_disable(struct quac100_device *dev)
{
    if (!dev || !dev->mmio)
        return;

    quac100_write32(dev, QUAC100_REG_INTR_MASK, 0);
    /* Flush to ensure mask takes effect */
    (void)quac100_read32(dev, QUAC100_REG_INTR_MASK);
}

/*
 * Re-enable device interrupts
 */
void quac100_irq_enable(struct quac100_device *dev)
{
    if (!dev || !dev->mmio)
        return;

    quac100_write32(dev, QUAC100_REG_INTR_MASK,
                    QUAC100_INTR_CMD_DONE |
                    QUAC100_INTR_ERROR |
                    QUAC100_INTR_QRNG_RDY);
}
