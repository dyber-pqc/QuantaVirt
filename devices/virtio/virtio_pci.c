/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO PCI Transport
 * File: devices/virtio/virtio_pci.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO PCI transport implementation (modern and legacy).
 *
 * Features:
 *   - VirtIO 1.0+ PCI capabilities
 *   - MSI-X support
 *   - Legacy I/O port access
 *   - Multiple BAR configuration
 *   - Shared memory regions
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/virtio.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* PCI Vendor/Device IDs (VIRTIO_PCI_VENDOR_ID provided by quantavirt/virtio.h) */
#define VIRTIO_PCI_DEVICE_ID_BASE 0x1040     /* Modern: 0x1040 + device_type */
#define VIRTIO_PCI_LEGACY_DEVICE_BASE 0x1000 /* Legacy: 0x1000 + device_type   \
                                              */

/* PCI Subsystem IDs */
#define VIRTIO_PCI_SUBSYSTEM_VENDOR_ID 0x1AF4

/* Capability types */
#define VIRTIO_PCI_CAP_COMMON_CFG 1
#define VIRTIO_PCI_CAP_NOTIFY_CFG 2
#define VIRTIO_PCI_CAP_ISR_CFG 3
#define VIRTIO_PCI_CAP_DEVICE_CFG 4
#define VIRTIO_PCI_CAP_PCI_CFG 5
#define VIRTIO_PCI_CAP_SHARED_MEMORY 8

/* BAR indices */
#define VIRTIO_PCI_BAR_COMMON 0
#define VIRTIO_PCI_BAR_ISR 1
#define VIRTIO_PCI_BAR_NOTIFY 2
#define VIRTIO_PCI_BAR_DEVICE 3
#define VIRTIO_PCI_BAR_MSIX 4

/* Common configuration offsets */
#define VIRTIO_PCI_COMMON_DFSELECT 0x00
#define VIRTIO_PCI_COMMON_DF 0x04
#define VIRTIO_PCI_COMMON_GFSELECT 0x08
#define VIRTIO_PCI_COMMON_GF 0x0C
#define VIRTIO_PCI_COMMON_MSIX 0x10
#define VIRTIO_PCI_COMMON_NUMQ 0x12
#define VIRTIO_PCI_COMMON_STATUS 0x14
#define VIRTIO_PCI_COMMON_CFGGENERATION 0x15
#define VIRTIO_PCI_COMMON_Q_SELECT 0x16
#define VIRTIO_PCI_COMMON_Q_SIZE 0x18
#define VIRTIO_PCI_COMMON_Q_MSIX 0x1A
#define VIRTIO_PCI_COMMON_Q_ENABLE 0x1C
#define VIRTIO_PCI_COMMON_Q_NOFF 0x1E
#define VIRTIO_PCI_COMMON_Q_DESCLO 0x20
#define VIRTIO_PCI_COMMON_Q_DESCHI 0x24
#define VIRTIO_PCI_COMMON_Q_AVAILLO 0x28
#define VIRTIO_PCI_COMMON_Q_AVAILHI 0x2C
#define VIRTIO_PCI_COMMON_Q_USEDLO 0x30
#define VIRTIO_PCI_COMMON_Q_USEDHI 0x34

/* Legacy I/O port offsets */
#define VIRTIO_PCI_LEGACY_FEATURES 0x00
#define VIRTIO_PCI_LEGACY_GUEST_FEATURES 0x04
#define VIRTIO_PCI_LEGACY_QUEUE_PFN 0x08
#define VIRTIO_PCI_LEGACY_QUEUE_NUM 0x0C
#define VIRTIO_PCI_LEGACY_QUEUE_SEL 0x0E
#define VIRTIO_PCI_LEGACY_QUEUE_NOTIFY 0x10
#define VIRTIO_PCI_LEGACY_STATUS 0x12
#define VIRTIO_PCI_LEGACY_ISR 0x13
#define VIRTIO_PCI_LEGACY_MSIX_CONFIG 0x14
#define VIRTIO_PCI_LEGACY_MSIX_QUEUE 0x16
#define VIRTIO_PCI_LEGACY_CONFIG 0x18

/* ISR bits */
#define VIRTIO_PCI_ISR_QUEUE 0x01
#define VIRTIO_PCI_ISR_CONFIG 0x02

/* Queue settings */
#define VIRTIO_PCI_MAX_QUEUES 16
#define VIRTIO_PCI_DEFAULT_QUEUE_SIZE 256

/* Notify multiplier */
#define VIRTIO_PCI_NOTIFY_OFF_MULTIPLIER 4

/* BAR sizes */
#define VIRTIO_PCI_COMMON_SIZE 0x40
#define VIRTIO_PCI_ISR_SIZE 0x04
#define VIRTIO_PCI_NOTIFY_SIZE 0x1000
#define VIRTIO_PCI_DEVICE_SIZE 0x1000
#define VIRTIO_PCI_MSIX_SIZE 0x1000

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* VirtIO PCI capability */
typedef struct virtio_pci_cap {
    uint8_t cap_vndr; /* Capability vendor (PCI_CAP_ID_VNDR) */
    uint8_t cap_next; /* Link to next capability */
    uint8_t cap_len;  /* Capability length */
    uint8_t cfg_type; /* Type (common, notify, isr, device, pci) */
    uint8_t bar;      /* BAR index */
    uint8_t padding[3];
    uint32_t offset; /* Offset within BAR */
    uint32_t length; /* Length of structure */
} __attribute__((packed)) virtio_pci_cap_t;

/* Notify capability (extended) */
typedef struct virtio_pci_notify_cap {
    virtio_pci_cap_t cap;
    uint32_t notify_off_multiplier;
} __attribute__((packed)) virtio_pci_notify_cap_t;

/* Queue state */
typedef struct pci_queue_state {
    uint16_t size;
    uint16_t msix_vector;
    bool enabled;

    uint64_t desc_addr;
    uint64_t avail_addr;
    uint64_t used_addr;

    /* Legacy */
    uint32_t pfn;
} pci_queue_state_t;

/* MSI-X entry */
typedef struct msix_entry {
    uint64_t addr;
    uint32_t data;
    uint32_t ctrl;
} msix_entry_t;

/* VirtIO PCI state */
typedef struct virtio_pci {
    virtio_device_t *vdev;

    /* PCI configuration */
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t subsystem_vendor_id;
    uint16_t subsystem_id;
    uint8_t revision;
    uint8_t class_code[3];

    /* BAR addresses */
    uint64_t bar_addr[6];
    uint32_t bar_size[6];

    /* Feature selection */
    uint32_t device_feature_sel;
    uint32_t driver_feature_sel;
    uint64_t driver_features;

    /* Queue state */
    uint16_t queue_sel;
    pci_queue_state_t queues[VIRTIO_PCI_MAX_QUEUES];

    /* MSI-X */
    bool msix_enabled;
    uint16_t config_msix_vector;
    msix_entry_t msix_table[VIRTIO_PCI_MAX_QUEUES + 1];
    uint64_t msix_pba;

    /* ISR status */
    uint8_t isr_status;

    /* Legacy mode */
    bool legacy_mode;
    uint32_t guest_page_size;

    /* IRQ callback */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* MSI callback */
    void (*msi_cb)(void *opaque, uint64_t addr, uint32_t data);
    void *msi_opaque;

    /* Statistics */
    uint64_t common_reads;
    uint64_t common_writes;
    uint64_t notify_writes;
    uint64_t config_reads;
    uint64_t config_writes;

} virtio_pci_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void pci_update_irq(virtio_pci_t *pci) {
    if (pci->msix_enabled) {
        /* MSI-X mode - don't use legacy IRQ */
        if (pci->irq_cb) {
            pci->irq_cb(pci->irq_opaque, 0);
        }
    } else {
        /* Legacy IRQ */
        int level = (pci->isr_status != 0) ? 1 : 0;
        if (pci->irq_cb) {
            pci->irq_cb(pci->irq_opaque, level);
        }
    }
}

static void pci_send_msi(virtio_pci_t *pci, uint16_t vector) {
    if (!pci->msix_enabled || vector >= VIRTIO_PCI_MAX_QUEUES + 1)
        return;

    msix_entry_t *entry = &pci->msix_table[vector];

    /* Check if masked */
    if (entry->ctrl & 0x01)
        return;

    if (pci->msi_cb) {
        pci->msi_cb(pci->msi_opaque, entry->addr, entry->data);
    }

    /* Set pending bit in PBA */
    pci->msix_pba |= (1ULL << vector);
}

static pci_queue_state_t *pci_get_queue(virtio_pci_t *pci) {
    if (pci->queue_sel >= VIRTIO_PCI_MAX_QUEUES)
        return NULL;
    return &pci->queues[pci->queue_sel];
}

static void pci_sync_queue_to_device(virtio_pci_t *pci, uint16_t idx) {
    if (idx >= VIRTIO_PCI_MAX_QUEUES || !pci->vdev)
        return;

    pci_queue_state_t *pq = &pci->queues[idx];
    virtqueue_t *vq = &pci->vdev->queues[idx];

    vq->num = pq->size;
    vq->desc_addr = pq->desc_addr;
    vq->avail_addr = pq->avail_addr;
    vq->used_addr = pq->used_addr;
    vq->msix_vector = pq->msix_vector;
    vq->enabled = pq->enabled;
    vq->ready = pq->enabled;
}

/* ===========================================================================
 * Common Configuration Access
 * ===========================================================================
 */

uint32_t virtio_pci_common_read(virtio_pci_t *pci, uint32_t offset, int size) {
    uint32_t val = 0;

    pci->common_reads++;

    switch (offset) {
    case VIRTIO_PCI_COMMON_DFSELECT:
        val = pci->device_feature_sel;
        break;

    case VIRTIO_PCI_COMMON_DF:
        if (pci->vdev) {
            uint64_t features = virtio_device_get_features(pci->vdev);
            val = pci->device_feature_sel ? (uint32_t)(features >> 32)
                                          : (uint32_t)features;
        }
        break;

    case VIRTIO_PCI_COMMON_GFSELECT:
        val = pci->driver_feature_sel;
        break;

    case VIRTIO_PCI_COMMON_GF:
        val = pci->driver_feature_sel ? (uint32_t)(pci->driver_features >> 32)
                                      : (uint32_t)pci->driver_features;
        break;

    case VIRTIO_PCI_COMMON_MSIX:
        val = pci->config_msix_vector;
        break;

    case VIRTIO_PCI_COMMON_NUMQ:
        val = pci->vdev ? pci->vdev->num_queues : 0;
        break;

    case VIRTIO_PCI_COMMON_STATUS:
        val = pci->vdev ? virtio_device_get_status(pci->vdev) : 0;
        break;

    case VIRTIO_PCI_COMMON_CFGGENERATION:
        val = pci->vdev ? virtio_device_get_config_generation(pci->vdev) : 0;
        break;

    case VIRTIO_PCI_COMMON_Q_SELECT:
        val = pci->queue_sel;
        break;

    case VIRTIO_PCI_COMMON_Q_SIZE: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? q->size : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_MSIX: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? q->msix_vector : 0xFFFF;
    } break;

    case VIRTIO_PCI_COMMON_Q_ENABLE: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = (q && q->enabled) ? 1 : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_NOFF:
        val = pci->queue_sel; /* Notify offset = queue index */
        break;

    case VIRTIO_PCI_COMMON_Q_DESCLO: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? (uint32_t)q->desc_addr : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_DESCHI: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? (uint32_t)(q->desc_addr >> 32) : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_AVAILLO: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? (uint32_t)q->avail_addr : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_AVAILHI: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? (uint32_t)(q->avail_addr >> 32) : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_USEDLO: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? (uint32_t)q->used_addr : 0;
    } break;

    case VIRTIO_PCI_COMMON_Q_USEDHI: {
        pci_queue_state_t *q = pci_get_queue(pci);
        val = q ? (uint32_t)(q->used_addr >> 32) : 0;
    } break;
    }

    return val;
}

void virtio_pci_common_write(virtio_pci_t *pci, uint32_t offset, uint32_t val,
                             int size) {
    pci->common_writes++;

    switch (offset) {
    case VIRTIO_PCI_COMMON_DFSELECT:
        pci->device_feature_sel = val;
        break;

    case VIRTIO_PCI_COMMON_GFSELECT:
        pci->driver_feature_sel = val;
        break;

    case VIRTIO_PCI_COMMON_GF:
        if (pci->driver_feature_sel) {
            pci->driver_features =
                (pci->driver_features & 0xFFFFFFFF) | ((uint64_t)val << 32);
        } else {
            pci->driver_features =
                (pci->driver_features & 0xFFFFFFFF00000000ULL) | val;
        }
        break;

    case VIRTIO_PCI_COMMON_MSIX:
        pci->config_msix_vector = val & 0xFFFF;
        break;

    case VIRTIO_PCI_COMMON_STATUS:
        if (pci->vdev) {
            if (val == 0) {
                /* Reset */
                virtio_device_set_status(pci->vdev, 0);
                pci->driver_features = 0;
                pci->isr_status = 0;
                for (int i = 0; i < VIRTIO_PCI_MAX_QUEUES; i++) {
                    pci->queues[i].enabled = false;
                    pci->queues[i].desc_addr = 0;
                    pci->queues[i].avail_addr = 0;
                    pci->queues[i].used_addr = 0;
                }
            } else {
                uint8_t old_status = virtio_device_get_status(pci->vdev);
                if (!(old_status & 0x08) && (val & 0x08)) {
                    virtio_device_set_features(pci->vdev, pci->driver_features);
                }
                virtio_device_set_status(pci->vdev, val);
            }
        }
        break;

    case VIRTIO_PCI_COMMON_Q_SELECT:
        pci->queue_sel = val;
        break;

    case VIRTIO_PCI_COMMON_Q_SIZE: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q && val <= VIRTIO_PCI_DEFAULT_QUEUE_SIZE) {
            q->size = val;
        }
    } break;

    case VIRTIO_PCI_COMMON_Q_MSIX: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->msix_vector = val & 0xFFFF;
    } break;

    case VIRTIO_PCI_COMMON_Q_ENABLE: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q) {
            q->enabled = (val != 0);
            pci_sync_queue_to_device(pci, pci->queue_sel);
        }
    } break;

    case VIRTIO_PCI_COMMON_Q_DESCLO: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->desc_addr = (q->desc_addr & 0xFFFFFFFF00000000ULL) | val;
    } break;

    case VIRTIO_PCI_COMMON_Q_DESCHI: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->desc_addr = (q->desc_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
    } break;

    case VIRTIO_PCI_COMMON_Q_AVAILLO: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->avail_addr = (q->avail_addr & 0xFFFFFFFF00000000ULL) | val;
    } break;

    case VIRTIO_PCI_COMMON_Q_AVAILHI: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->avail_addr =
                (q->avail_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
    } break;

    case VIRTIO_PCI_COMMON_Q_USEDLO: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->used_addr = (q->used_addr & 0xFFFFFFFF00000000ULL) | val;
    } break;

    case VIRTIO_PCI_COMMON_Q_USEDHI: {
        pci_queue_state_t *q = pci_get_queue(pci);
        if (q)
            q->used_addr = (q->used_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
    } break;
    }
}

/* ===========================================================================
 * ISR Access
 * ===========================================================================
 */

uint8_t virtio_pci_isr_read(virtio_pci_t *pci) {
    uint8_t isr = pci->isr_status;
    pci->isr_status = 0;
    pci_update_irq(pci);
    return isr;
}

/* ===========================================================================
 * Notify Access
 * ===========================================================================
 */

void virtio_pci_notify_write(virtio_pci_t *pci, uint32_t offset, uint32_t val) {
    pci->notify_writes++;

    uint16_t queue_idx = offset / VIRTIO_PCI_NOTIFY_OFF_MULTIPLIER;

    if (pci->vdev && queue_idx < VIRTIO_PCI_MAX_QUEUES) {
        virtio_device_queue_notify(pci->vdev, queue_idx);
    }
}

/* ===========================================================================
 * Device Configuration Access
 * ===========================================================================
 */

uint32_t virtio_pci_device_read(virtio_pci_t *pci, uint32_t offset, int size) {
    pci->config_reads++;

    if (!pci->vdev)
        return 0;

    uint32_t val = 0;
    virtio_device_read_config(pci->vdev, offset, &val, size);
    return val;
}

void virtio_pci_device_write(virtio_pci_t *pci, uint32_t offset, uint32_t val,
                             int size) {
    pci->config_writes++;

    if (pci->vdev) {
        virtio_device_write_config(pci->vdev, offset, &val, size);
    }
}

/* ===========================================================================
 * MSI-X Table Access
 * ===========================================================================
 */

uint32_t virtio_pci_msix_read(virtio_pci_t *pci, uint32_t offset, int size) {
    uint32_t entry_idx = offset / 16;
    uint32_t entry_off = offset % 16;

    if (entry_idx >= VIRTIO_PCI_MAX_QUEUES + 1)
        return 0;

    msix_entry_t *entry = &pci->msix_table[entry_idx];

    switch (entry_off) {
    case 0:
        return (uint32_t)entry->addr;
    case 4:
        return (uint32_t)(entry->addr >> 32);
    case 8:
        return entry->data;
    case 12:
        return entry->ctrl;
    default:
        return 0;
    }
}

void virtio_pci_msix_write(virtio_pci_t *pci, uint32_t offset, uint32_t val,
                           int size) {
    uint32_t entry_idx = offset / 16;
    uint32_t entry_off = offset % 16;

    if (entry_idx >= VIRTIO_PCI_MAX_QUEUES + 1)
        return;

    msix_entry_t *entry = &pci->msix_table[entry_idx];

    switch (entry_off) {
    case 0:
        entry->addr = (entry->addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 4:
        entry->addr = (entry->addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
    case 8:
        entry->data = val;
        break;
    case 12:
        entry->ctrl = val;
        break;
    }
}

/* ===========================================================================
 * Device Callbacks
 * ===========================================================================
 */

static void pci_device_irq(void *opaque, int level) {
    virtio_pci_t *pci = opaque;

    if (level) {
        pci->isr_status |= VIRTIO_PCI_ISR_QUEUE;

        if (pci->msix_enabled) {
            /* Find the queue that triggered and send its MSI */
            for (int i = 0; i < VIRTIO_PCI_MAX_QUEUES; i++) {
                if (pci->queues[i].enabled &&
                    pci->queues[i].msix_vector != 0xFFFF) {
                    pci_send_msi(pci, pci->queues[i].msix_vector);
                }
            }
        } else {
            pci_update_irq(pci);
        }
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_pci_t *virtio_pci_create(virtio_device_t *vdev) {
    virtio_pci_t *pci = kzalloc(sizeof(virtio_pci_t), GFP_KERNEL);
    if (!pci)
        return NULL;

    pci->vdev = vdev;

    /* Set PCI IDs */
    pci->vendor_id = VIRTIO_PCI_VENDOR_ID;
    pci->device_id =
        vdev ? (VIRTIO_PCI_DEVICE_ID_BASE + vdev->device_type) : 0x1040;
    pci->subsystem_vendor_id = VIRTIO_PCI_SUBSYSTEM_VENDOR_ID;
    pci->subsystem_id = vdev ? vdev->device_type : 0;
    pci->revision = 1;

    /* Class code: Other communication device */
    pci->class_code[0] = 0x00; /* Prog IF */
    pci->class_code[1] = 0x80; /* Subclass */
    pci->class_code[2] = 0x07; /* Class */

    /* Set BAR sizes */
    pci->bar_size[0] = VIRTIO_PCI_COMMON_SIZE;
    pci->bar_size[1] = VIRTIO_PCI_ISR_SIZE;
    pci->bar_size[2] = VIRTIO_PCI_NOTIFY_SIZE;
    pci->bar_size[3] = VIRTIO_PCI_DEVICE_SIZE;
    pci->bar_size[4] = VIRTIO_PCI_MSIX_SIZE;

    /* Initialize queues */
    for (int i = 0; i < VIRTIO_PCI_MAX_QUEUES; i++) {
        pci->queues[i].size = VIRTIO_PCI_DEFAULT_QUEUE_SIZE;
        pci->queues[i].msix_vector = 0xFFFF;
    }

    pci->config_msix_vector = 0xFFFF;

    /* Hook device IRQ */
    if (vdev) {
        vdev->irq_cb = pci_device_irq;
        vdev->irq_opaque = pci;
    }

    pr_info("virtio_pci: Created PCI transport device=0x%04x\n",
            pci->device_id);

    return pci;
}

void virtio_pci_destroy(virtio_pci_t *pci) {
    if (!pci)
        return;

    pr_info("virtio_pci: Destroyed (common_r=%llu common_w=%llu notify=%llu)\n",
            pci->common_reads, pci->common_writes, pci->notify_writes);

    kfree(pci);
}

void virtio_pci_set_irq_callback(virtio_pci_t *pci, void (*cb)(void *, int),
                                 void *opaque) {
    if (!pci)
        return;
    pci->irq_cb = cb;
    pci->irq_opaque = opaque;
}

void virtio_pci_set_msi_callback(virtio_pci_t *pci,
                                 void (*cb)(void *, uint64_t, uint32_t),
                                 void *opaque) {
    if (!pci)
        return;
    pci->msi_cb = cb;
    pci->msi_opaque = opaque;
}

void virtio_pci_enable_msix(virtio_pci_t *pci, bool enable) {
    if (pci) {
        pci->msix_enabled = enable;
        pci_update_irq(pci);
    }
}

uint16_t virtio_pci_get_vendor_id(virtio_pci_t *pci) {
    return pci ? pci->vendor_id : 0;
}

uint16_t virtio_pci_get_device_id(virtio_pci_t *pci) {
    return pci ? pci->device_id : 0;
}

void virtio_pci_set_bar_addr(virtio_pci_t *pci, int bar, uint64_t addr) {
    if (pci && bar >= 0 && bar < 6) {
        pci->bar_addr[bar] = addr;
    }
}

uint32_t virtio_pci_get_bar_size(virtio_pci_t *pci, int bar) {
    if (pci && bar >= 0 && bar < 6) {
        return pci->bar_size[bar];
    }
    return 0;
}

void virtio_pci_raise_config_irq(virtio_pci_t *pci) {
    if (!pci)
        return;

    pci->isr_status |= VIRTIO_PCI_ISR_CONFIG;

    if (pci->msix_enabled && pci->config_msix_vector != 0xFFFF) {
        pci_send_msi(pci, pci->config_msix_vector);
    } else {
        pci_update_irq(pci);
    }
}