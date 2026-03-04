/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Common Definitions
 * File: hypervisor/include/quantavirt/virtio.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Common VirtIO types, structures, PCI identifiers, and device status
 * constants shared across all VirtIO backend implementations.
 *
 * The canonical implementations live in devices/virtio/virtio_core.c.
 * This header exposes the type definitions and function declarations
 * so that device backends (GPU, RNG, balloon, etc.) and transports
 * (PCI, MMIO) can work with virtio_device_t and virtqueue_t.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VIRTIO_H
#define QUANTAVIRT_VIRTIO_H

#include <quantavirt/types.h>

/* ===========================================================================
 * VirtIO PCI Identifiers
 * ===========================================================================
 */

#ifndef VIRTIO_PCI_VENDOR_ID
#define VIRTIO_PCI_VENDOR_ID        0x1AF4
#endif

/* ===========================================================================
 * VirtIO Device Status Bits (virtio-v1.2 spec, section 2.1)
 * ===========================================================================
 */

#ifndef VIRTIO_STATUS_ACKNOWLEDGE
#define VIRTIO_STATUS_ACKNOWLEDGE   1       /* Guest OS has found the device */
#endif
#ifndef VIRTIO_STATUS_DRIVER
#define VIRTIO_STATUS_DRIVER        2       /* Guest OS knows how to drive it */
#endif
#ifndef VIRTIO_STATUS_DRIVER_OK
#define VIRTIO_STATUS_DRIVER_OK     4       /* Driver is ready */
#endif
#ifndef VIRTIO_STATUS_FEATURES_OK
#define VIRTIO_STATUS_FEATURES_OK   8       /* Feature negotiation complete */
#endif
#ifndef VIRTIO_STATUS_FAILED
#define VIRTIO_STATUS_FAILED        128     /* Something went wrong */
#endif

/* ===========================================================================
 * VirtIO Queue Constants
 * ===========================================================================
 */

#ifndef VIRTIO_MAX_QUEUES
#define VIRTIO_MAX_QUEUES           16
#endif

#ifndef VIRTIO_MAX_QUEUE_SIZE
#define VIRTIO_MAX_QUEUE_SIZE       32768
#endif

/* ===========================================================================
 * Virtqueue Descriptor Flags
 * ===========================================================================
 */

#ifndef VIRTQ_DESC_F_NEXT
#define VIRTQ_DESC_F_NEXT           (1 << 0)
#endif
#ifndef VIRTQ_DESC_F_WRITE
#define VIRTQ_DESC_F_WRITE          (1 << 1)
#endif
#ifndef VIRTQ_DESC_F_INDIRECT
#define VIRTQ_DESC_F_INDIRECT       (1 << 2)
#endif

/* ===========================================================================
 * Virtqueue Structures
 * ===========================================================================
 */

/**
 * Virtqueue state
 *
 * Represents a single virtqueue with its guest memory addresses,
 * shadow indices, and runtime state.
 */
typedef struct virtqueue {
    /* Queue configuration */
    uint16_t num;                   /* Queue size (power of 2) */
    uint16_t index;                 /* Queue index */

    /* Guest memory addresses */
    uint64_t desc_addr;             /* Descriptor table */
    uint64_t avail_addr;            /* Available ring */
    uint64_t used_addr;             /* Used ring */

    /* Shadow state */
    uint16_t last_avail_idx;
    uint16_t last_used_idx;
    uint16_t signalled_used;
    bool     signalled_used_valid;

    /* Event index support */
    uint16_t avail_event;
    uint16_t used_event;

    /* State */
    bool     enabled;
    bool     ready;

    /* MSI-X vector */
    uint16_t msix_vector;

    /* Notification suppression */
    bool     notification_disabled;

} virtqueue_t;

/* ===========================================================================
 * Scatter-Gather Structures
 * ===========================================================================
 */

/**
 * Scatter-gather element (one buffer region)
 */
typedef struct virtio_sg_elem {
    uint64_t addr;
    uint32_t len;
    bool     writable;
} virtio_sg_elem_t;

/**
 * Scatter-gather list
 */
typedef struct virtio_sg {
    virtio_sg_elem_t *elems;
    int      count;
    int      capacity;
    uint16_t head;                  /* Head descriptor index */
} virtio_sg_t;

/* ===========================================================================
 * VirtIO Device Operations
 * ===========================================================================
 */

/**
 * Device-specific operation callbacks
 */
typedef struct virtio_ops {
    uint64_t (*get_features)(void *opaque);
    int      (*set_features)(void *opaque, uint64_t features);
    int      (*get_config)(void *opaque, uint32_t offset, void *buf,
                           uint32_t len);
    int      (*set_config)(void *opaque, uint32_t offset, const void *buf,
                           uint32_t len);
    uint32_t (*get_config_size)(void *opaque);
    void     (*reset)(void *opaque);
    void     (*status_changed)(void *opaque, uint8_t status);
    void     (*queue_notify)(void *opaque, uint16_t queue_idx);
} virtio_ops_t;

/* ===========================================================================
 * VirtIO Device State
 * ===========================================================================
 */

/**
 * VirtIO device state
 *
 * Contains all state for a single VirtIO device including
 * identification, feature negotiation, virtqueues, and callbacks.
 */
typedef struct virtio_device {
    /* Device identification */
    uint32_t device_id;
    uint32_t vendor_id;
    uint16_t device_type;

    /* Device status */
    uint8_t  status;
    uint8_t  isr;

    /* Feature bits */
    uint64_t device_features;       /* Offered by device */
    uint64_t driver_features;       /* Selected by driver */
    uint32_t features_sel;          /* Feature select register */
    uint32_t driver_features_sel;

    /* Configuration generation */
    uint8_t  config_generation;

    /* Virtqueues */
    virtqueue_t queues[VIRTIO_MAX_QUEUES];
    uint16_t num_queues;
    uint16_t queue_sel;             /* Queue select register */

    /* Device-specific operations */
    virtio_ops_t *ops;
    void         *ops_opaque;

    /* Interrupt callback */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* Memory access callbacks */
    int  (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int  (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* Statistics */
    uint64_t notifications_sent;
    uint64_t notifications_received;

} virtio_device_t;

/* ===========================================================================
 * VirtIO Core API (implemented in devices/virtio/virtio_core.c)
 * ===========================================================================
 */

/* Device lifecycle */
virtio_device_t *virtio_device_create(uint16_t device_type,
                                      uint16_t num_queues);
void virtio_device_destroy(virtio_device_t *dev);
void virtio_device_reset(virtio_device_t *dev);

/* Device configuration */
void virtio_device_set_ops(virtio_device_t *dev, virtio_ops_t *ops,
                           void *opaque);
void virtio_device_set_irq_callback(virtio_device_t *dev,
                                    void (*cb)(void *, int), void *opaque);
void virtio_device_set_memory_callbacks(virtio_device_t *dev,
    int (*read_fn)(void *, uint64_t, void *, size_t),
    int (*write_fn)(void *, uint64_t, const void *, size_t),
    void *opaque);
void virtio_device_add_features(virtio_device_t *dev, uint64_t features);

/* Device status and features */
uint8_t  virtio_device_get_status(virtio_device_t *dev);
void     virtio_device_set_status(virtio_device_t *dev, uint8_t status);
uint64_t virtio_device_get_features(virtio_device_t *dev);
void     virtio_device_set_features(virtio_device_t *dev, uint64_t features);
uint8_t  virtio_device_get_config_generation(virtio_device_t *dev);

/* Configuration space access */
int  virtio_device_read_config(virtio_device_t *dev, uint32_t offset,
                               void *buf, uint32_t len);
int  virtio_device_write_config(virtio_device_t *dev, uint32_t offset,
                                const void *buf, uint32_t len);

/* Interrupt and notification */
uint8_t virtio_device_read_isr(virtio_device_t *dev);
void    virtio_device_queue_notify(virtio_device_t *dev, uint16_t queue_idx);

/* Virtqueue operations */
void virtqueue_init(virtqueue_t *vq, uint16_t index);
void virtqueue_reset(virtqueue_t *vq);
bool virtqueue_is_ready(virtqueue_t *vq);
int  virtqueue_set_addr(virtqueue_t *vq, uint64_t desc, uint64_t avail,
                        uint64_t used);
bool virtqueue_has_avail(virtio_device_t *dev, virtqueue_t *vq);
int  virtqueue_pop(virtio_device_t *dev, virtqueue_t *vq, virtio_sg_t *sg);
int  virtqueue_push(virtio_device_t *dev, virtqueue_t *vq, uint16_t head,
                    uint32_t len);
bool virtqueue_should_notify(virtio_device_t *dev, virtqueue_t *vq);
void virtqueue_notify(virtio_device_t *dev, virtqueue_t *vq);

/* Scatter-gather operations */
virtio_sg_t *virtio_sg_create(int capacity);
void virtio_sg_destroy(virtio_sg_t *sg);
void virtio_sg_reset(virtio_sg_t *sg);
uint32_t virtio_sg_readable_bytes(virtio_sg_t *sg);
uint32_t virtio_sg_writable_bytes(virtio_sg_t *sg);

#endif /* QUANTAVIRT_VIRTIO_H */
