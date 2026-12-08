/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Core Framework
 * File: devices/virtio/virtio_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Core VirtIO 1.0+ implementation providing shared infrastructure.
 *
 * Features:
 *   - VirtIO 1.0 modern device support
 *   - Virtqueue management
 *   - Feature negotiation
 *   - Configuration space handling
 *   - Transport-agnostic design (PCI, MMIO)
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* VirtIO Device Status */
#define VIRTIO_STATUS_RESET 0x00
#define VIRTIO_STATUS_ACKNOWLEDGE 0x01
#define VIRTIO_STATUS_DRIVER 0x02
#define VIRTIO_STATUS_DRIVER_OK 0x04
#define VIRTIO_STATUS_FEATURES_OK 0x08
#define VIRTIO_STATUS_DEVICE_NEEDS_RESET 0x40
#define VIRTIO_STATUS_FAILED 0x80

/* VirtIO Feature Bits (common) */
#define VIRTIO_F_NOTIFY_ON_EMPTY (1ULL << 24)
#define VIRTIO_F_ANY_LAYOUT (1ULL << 27)
#define VIRTIO_F_RING_INDIRECT_DESC (1ULL << 28)
#define VIRTIO_F_RING_EVENT_IDX (1ULL << 29)
#define VIRTIO_F_VERSION_1 (1ULL << 32)
#define VIRTIO_F_ACCESS_PLATFORM (1ULL << 33)
#define VIRTIO_F_RING_PACKED (1ULL << 34)
#define VIRTIO_F_IN_ORDER (1ULL << 35)
#define VIRTIO_F_ORDER_PLATFORM (1ULL << 36)
#define VIRTIO_F_SR_IOV (1ULL << 37)
#define VIRTIO_F_NOTIFICATION_DATA (1ULL << 38)

/* Virtqueue Descriptor Flags */
#define VIRTQ_DESC_F_NEXT (1 << 0)
#define VIRTQ_DESC_F_WRITE (1 << 1)
#define VIRTQ_DESC_F_INDIRECT (1 << 2)

/* Virtqueue Available Flags */
#define VIRTQ_AVAIL_F_NO_INTERRUPT (1 << 0)

/* Virtqueue Used Flags */
#define VIRTQ_USED_F_NO_NOTIFY (1 << 0)

/* Maximum virtqueues per device */
#define VIRTIO_MAX_QUEUES 16

/* Maximum queue size */
#define VIRTIO_MAX_QUEUE_SIZE 32768

/* Device Types */
#define VIRTIO_ID_NET 1
#define VIRTIO_ID_BLOCK 2
#define VIRTIO_ID_CONSOLE 3
#define VIRTIO_ID_RNG 4
#define VIRTIO_ID_BALLOON 5
#define VIRTIO_ID_IOMEM 6
#define VIRTIO_ID_RPMSG 7
#define VIRTIO_ID_SCSI 8
#define VIRTIO_ID_9P 9
#define VIRTIO_ID_MAC80211_WLAN 10
#define VIRTIO_ID_RPROC_SERIAL 11
#define VIRTIO_ID_CAIF 12
#define VIRTIO_ID_GPU 16
#define VIRTIO_ID_INPUT 18
#define VIRTIO_ID_VSOCK 19
#define VIRTIO_ID_CRYPTO 20
#define VIRTIO_ID_SIGNAL_DIST 21
#define VIRTIO_ID_PSTORE 22
#define VIRTIO_ID_IOMMU 23
#define VIRTIO_ID_MEM 24
#define VIRTIO_ID_FS 26
#define VIRTIO_ID_PMEM 27
#define VIRTIO_ID_RPMB 28
#define VIRTIO_ID_MAC80211_HWSIM 29
#define VIRTIO_ID_VIDEO_ENCODER 30
#define VIRTIO_ID_VIDEO_DECODER 31
#define VIRTIO_ID_SCMI 32
#define VIRTIO_ID_NITRO_SEC_MOD 33
#define VIRTIO_ID_I2C_ADAPTER 34
#define VIRTIO_ID_WATCHDOG 35
#define VIRTIO_ID_CAN 36
#define VIRTIO_ID_PARAM_SERV 38
#define VIRTIO_ID_AUDIO_POLICY 39
#define VIRTIO_ID_BT 40
#define VIRTIO_ID_GPIO 41

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Virtqueue Descriptor */
typedef struct virtq_desc {
    uint64_t addr;  /* Guest physical address */
    uint32_t len;   /* Length */
    uint16_t flags; /* Flags */
    uint16_t next;  /* Next descriptor index */
} __attribute__((packed)) virtq_desc_t;

/* Virtqueue Available Ring */
typedef struct virtq_avail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[]; /* Available descriptor indices */
    /* uint16_t used_event; after ring */
} __attribute__((packed)) virtq_avail_t;

/* Virtqueue Used Element */
typedef struct virtq_used_elem {
    uint32_t id;  /* Descriptor chain head index */
    uint32_t len; /* Bytes written */
} __attribute__((packed)) virtq_used_elem_t;

/* Virtqueue Used Ring */
typedef struct virtq_used {
    uint16_t flags;
    uint16_t idx;
    virtq_used_elem_t ring[]; /* Used elements */
    /* uint16_t avail_event; after ring */
} __attribute__((packed)) virtq_used_t;

/* Virtqueue State */
typedef struct virtqueue {
    /* Queue configuration */
    uint16_t num;   /* Queue size (power of 2) */
    uint16_t index; /* Queue index */

    /* Guest memory addresses */
    uint64_t desc_addr;  /* Descriptor table */
    uint64_t avail_addr; /* Available ring */
    uint64_t used_addr;  /* Used ring */

    /* Shadow state */
    uint16_t last_avail_idx;
    uint16_t last_used_idx;
    uint16_t signalled_used;
    bool signalled_used_valid;

    /* Event index support */
    uint16_t avail_event;
    uint16_t used_event;

    /* State */
    bool enabled;
    bool ready;

    /* MSI-X vector */
    uint16_t msix_vector;

    /* Notification suppression */
    bool notification_disabled;

} virtqueue_t;

/* Scatter-Gather Element */
typedef struct virtio_sg_elem {
    uint64_t addr;
    uint32_t len;
    bool writable;
} virtio_sg_elem_t;

/* Scatter-Gather List */
typedef struct virtio_sg {
    virtio_sg_elem_t *elems;
    int count;
    int capacity;
    uint16_t head; /* Head descriptor index */
} virtio_sg_t;

/* VirtIO Device Operations */
typedef struct virtio_ops {
    /* Get device-specific features */
    uint64_t (*get_features)(void *opaque);

    /* Set device-specific features (after negotiation) */
    int (*set_features)(void *opaque, uint64_t features);

    /* Get configuration space */
    int (*get_config)(void *opaque, uint32_t offset, void *buf, uint32_t len);

    /* Set configuration space */
    int (*set_config)(void *opaque, uint32_t offset, const void *buf,
                      uint32_t len);

    /* Get configuration space size */
    uint32_t (*get_config_size)(void *opaque);

    /* Reset device */
    void (*reset)(void *opaque);

    /* Status change callback */
    void (*status_changed)(void *opaque, uint8_t status);

    /* Queue notification */
    void (*queue_notify)(void *opaque, uint16_t queue_idx);

} virtio_ops_t;

/* VirtIO Device State */
typedef struct virtio_device {
    /* Device identification */
    uint32_t device_id;
    uint32_t vendor_id;
    uint16_t device_type;

    /* Device status */
    uint8_t status;
    uint8_t isr;

    /* Feature bits */
    uint64_t device_features; /* Offered by device */
    uint64_t driver_features; /* Selected by driver */
    uint32_t features_sel;    /* Feature select register */
    uint32_t driver_features_sel;

    /* Configuration generation */
    uint8_t config_generation;

    /* Virtqueues */
    virtqueue_t queues[VIRTIO_MAX_QUEUES];
    uint16_t num_queues;
    uint16_t queue_sel; /* Queue select register */

    /* Device-specific operations */
    virtio_ops_t *ops;
    void *ops_opaque;

    /* Interrupt callback */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* Memory access callbacks */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* Statistics */
    uint64_t notifications_sent;
    uint64_t notifications_received;

} virtio_device_t;

/* ===========================================================================
 * Virtqueue Operations
 * ===========================================================================
 */

void virtqueue_init(virtqueue_t *vq, uint16_t index) {
    memset(vq, 0, sizeof(*vq));
    vq->index = index;
    vq->num = 256; /* Default queue size */
    vq->msix_vector = 0xFFFF;
}

void virtqueue_reset(virtqueue_t *vq) {
    uint16_t index = vq->index;
    memset(vq, 0, sizeof(*vq));
    vq->index = index;
    vq->num = 256;
    vq->msix_vector = 0xFFFF;
}

bool virtqueue_is_ready(virtqueue_t *vq) {
    return vq->ready && vq->enabled && vq->desc_addr && vq->avail_addr &&
           vq->used_addr;
}

int virtqueue_set_addr(virtqueue_t *vq, uint64_t desc, uint64_t avail,
                       uint64_t used) {
    vq->desc_addr = desc;
    vq->avail_addr = avail;
    vq->used_addr = used;
    return 0;
}

/* Read descriptor from guest memory */
static int virtqueue_read_desc(virtio_device_t *dev, virtqueue_t *vq,
                               uint16_t idx, virtq_desc_t *desc) {
    if (!dev->mem_read)
        return -EINVAL;

    uint64_t addr = vq->desc_addr + idx * sizeof(virtq_desc_t);
    return dev->mem_read(dev->mem_opaque, addr, desc, sizeof(*desc));
}

/* Read available ring index */
static int virtqueue_read_avail_idx(virtio_device_t *dev, virtqueue_t *vq,
                                    uint16_t *idx) {
    if (!dev->mem_read)
        return -EINVAL;

    uint64_t addr = vq->avail_addr + offsetof(virtq_avail_t, idx);
    return dev->mem_read(dev->mem_opaque, addr, idx, sizeof(*idx));
}

/* Read available ring entry */
static int virtqueue_read_avail_ring(virtio_device_t *dev, virtqueue_t *vq,
                                     uint16_t idx, uint16_t *ring_entry) {
    if (!dev->mem_read)
        return -EINVAL;

    uint64_t addr = vq->avail_addr + offsetof(virtq_avail_t, ring) +
                    (idx % vq->num) * sizeof(uint16_t);
    return dev->mem_read(dev->mem_opaque, addr, ring_entry,
                         sizeof(*ring_entry));
}

/* Write used ring element */
static int virtqueue_write_used_elem(virtio_device_t *dev, virtqueue_t *vq,
                                     uint16_t idx, uint32_t id, uint32_t len) {
    if (!dev->mem_write)
        return -EINVAL;

    virtq_used_elem_t elem = {.id = id, .len = len};
    uint64_t addr = vq->used_addr + offsetof(virtq_used_t, ring) +
                    (idx % vq->num) * sizeof(virtq_used_elem_t);
    return dev->mem_write(dev->mem_opaque, addr, &elem, sizeof(elem));
}

/* Write used ring index */
static int virtqueue_write_used_idx(virtio_device_t *dev, virtqueue_t *vq,
                                    uint16_t idx) {
    if (!dev->mem_write)
        return -EINVAL;

    uint64_t addr = vq->used_addr + offsetof(virtq_used_t, idx);
    return dev->mem_write(dev->mem_opaque, addr, &idx, sizeof(idx));
}

/* Check if there are available descriptors */
bool virtqueue_has_avail(virtio_device_t *dev, virtqueue_t *vq) {
    if (!virtqueue_is_ready(vq))
        return false;

    uint16_t avail_idx;
    if (virtqueue_read_avail_idx(dev, vq, &avail_idx) < 0)
        return false;

    return avail_idx != vq->last_avail_idx;
}

/* Pop a descriptor chain from available ring */
int virtqueue_pop(virtio_device_t *dev, virtqueue_t *vq, virtio_sg_t *sg) {
    if (!virtqueue_is_ready(vq))
        return -EINVAL;

    /* Check for available descriptors */
    uint16_t avail_idx;
    if (virtqueue_read_avail_idx(dev, vq, &avail_idx) < 0)
        return -EIO;

    if (avail_idx == vq->last_avail_idx)
        return -EAGAIN;

    /* Read head descriptor index */
    uint16_t head;
    if (virtqueue_read_avail_ring(dev, vq, vq->last_avail_idx, &head) < 0)
        return -EIO;

    if (head >= vq->num)
        return -EINVAL;

    sg->head = head;
    sg->count = 0;

    /* Walk descriptor chain */
    uint16_t desc_idx = head;
    int max_chain = vq->num;

    while (max_chain-- > 0) {
        virtq_desc_t desc;
        if (virtqueue_read_desc(dev, vq, desc_idx, &desc) < 0)
            return -EIO;

        /* Handle indirect descriptors */
        if (desc.flags & VIRTQ_DESC_F_INDIRECT) {
            /* Indirect descriptors contain a table of descriptors */
            int indirect_count = desc.len / sizeof(virtq_desc_t);
            uint64_t indirect_addr = desc.addr;

            for (int i = 0; i < indirect_count && sg->count < sg->capacity;
                 i++) {
                virtq_desc_t indirect_desc;
                if (dev->mem_read(dev->mem_opaque,
                                  indirect_addr + i * sizeof(virtq_desc_t),
                                  &indirect_desc, sizeof(indirect_desc)) < 0)
                    return -EIO;

                sg->elems[sg->count].addr = indirect_desc.addr;
                sg->elems[sg->count].len = indirect_desc.len;
                sg->elems[sg->count].writable =
                    (indirect_desc.flags & VIRTQ_DESC_F_WRITE) != 0;
                sg->count++;
            }
        } else {
            if (sg->count >= sg->capacity)
                break;

            sg->elems[sg->count].addr = desc.addr;
            sg->elems[sg->count].len = desc.len;
            sg->elems[sg->count].writable =
                (desc.flags & VIRTQ_DESC_F_WRITE) != 0;
            sg->count++;
        }

        if (!(desc.flags & VIRTQ_DESC_F_NEXT))
            break;

        desc_idx = desc.next;
        if (desc_idx >= vq->num)
            return -EINVAL;
    }

    vq->last_avail_idx++;
    return 0;
}

/* Push a completed descriptor chain to used ring */
int virtqueue_push(virtio_device_t *dev, virtqueue_t *vq, uint16_t head,
                   uint32_t len) {
    if (!virtqueue_is_ready(vq))
        return -EINVAL;

    /* Write used element */
    if (virtqueue_write_used_elem(dev, vq, vq->last_used_idx, head, len) < 0)
        return -EIO;

    /* Update used index */
    vq->last_used_idx++;

    /* Memory barrier */
    __sync_synchronize();

    if (virtqueue_write_used_idx(dev, vq, vq->last_used_idx) < 0)
        return -EIO;

    return 0;
}

/* Check if notification should be sent */
bool virtqueue_should_notify(virtio_device_t *dev, virtqueue_t *vq) {
    if (!virtqueue_is_ready(vq))
        return false;
    if (vq->notification_disabled)
        return false;

    /* Check VIRTQ_USED_F_NO_NOTIFY flag in available ring */
    uint16_t avail_flags;
    uint64_t addr = vq->avail_addr + offsetof(virtq_avail_t, flags);
    if (dev->mem_read(dev->mem_opaque, addr, &avail_flags,
                      sizeof(avail_flags)) < 0)
        return true; /* Notify on error */

    if (avail_flags & VIRTQ_AVAIL_F_NO_INTERRUPT)
        return false;

    /* Event index support */
    if (dev->driver_features & VIRTIO_F_RING_EVENT_IDX) {
        /* Read used_event from end of available ring */
        uint64_t event_addr = vq->avail_addr + offsetof(virtq_avail_t, ring) +
                              vq->num * sizeof(uint16_t);
        uint16_t used_event;
        if (dev->mem_read(dev->mem_opaque, event_addr, &used_event,
                          sizeof(used_event)) < 0)
            return true;

        return (uint16_t)(vq->last_used_idx - used_event - 1) <
               (uint16_t)(vq->last_used_idx - vq->signalled_used);
    }

    return true;
}

/* Send interrupt to guest */
void virtqueue_notify(virtio_device_t *dev, virtqueue_t *vq) {
    if (!virtqueue_should_notify(dev, vq))
        return;

    vq->signalled_used = vq->last_used_idx;
    vq->signalled_used_valid = true;

    dev->isr |= 0x01;

    if (dev->irq_cb) {
        dev->irq_cb(dev->irq_opaque, 1);
    }

    dev->notifications_sent++;
}

/* ===========================================================================
 * VirtIO Device Operations
 * ===========================================================================
 */

virtio_device_t *virtio_device_create(uint16_t device_type,
                                      uint16_t num_queues) {
    virtio_device_t *dev = kzalloc(sizeof(virtio_device_t), GFP_KERNEL);
    if (!dev)
        return NULL;

    dev->device_type = device_type;
    dev->vendor_id = 0x1AF4;               /* Red Hat */
    dev->device_id = 0x1040 + device_type; /* Modern VirtIO */

    /* Set common features */
    dev->device_features = VIRTIO_F_VERSION_1 | VIRTIO_F_RING_EVENT_IDX;

    dev->num_queues =
        (num_queues > VIRTIO_MAX_QUEUES) ? VIRTIO_MAX_QUEUES : num_queues;

    for (int i = 0; i < dev->num_queues; i++) {
        virtqueue_init(&dev->queues[i], i);
    }

    pr_info("virtio: Created device type=%u queues=%u\n", device_type,
            dev->num_queues);
    return dev;
}

void virtio_device_destroy(virtio_device_t *dev) {
    if (!dev)
        return;

    pr_info("virtio: Destroyed device type=%u (notif_sent=%lu recv=%lu)\n",
            dev->device_type, dev->notifications_sent,
            dev->notifications_received);

    kfree(dev);
}

void virtio_device_reset(virtio_device_t *dev) {
    if (!dev)
        return;

    dev->status = VIRTIO_STATUS_RESET;
    dev->isr = 0;
    dev->driver_features = 0;
    dev->features_sel = 0;
    dev->driver_features_sel = 0;
    dev->queue_sel = 0;
    dev->config_generation++;

    for (int i = 0; i < dev->num_queues; i++) {
        virtqueue_reset(&dev->queues[i]);
    }

    if (dev->ops && dev->ops->reset) {
        dev->ops->reset(dev->ops_opaque);
    }
}

void virtio_device_set_ops(virtio_device_t *dev, virtio_ops_t *ops,
                           void *opaque) {
    if (!dev)
        return;
    dev->ops = ops;
    dev->ops_opaque = opaque;
}

void virtio_device_set_irq_callback(virtio_device_t *dev,
                                    void (*cb)(void *, int), void *opaque) {
    if (!dev)
        return;
    dev->irq_cb = cb;
    dev->irq_opaque = opaque;
}

void virtio_device_set_memory_callbacks(
    virtio_device_t *dev, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    if (!dev)
        return;
    dev->mem_read = read;
    dev->mem_write = write;
    dev->mem_opaque = opaque;
}

uint8_t virtio_device_get_status(virtio_device_t *dev) {
    return dev ? dev->status : 0;
}

void virtio_device_set_status(virtio_device_t *dev, uint8_t status) {
    if (!dev)
        return;

    uint8_t old_status = dev->status;

    /* Handle reset */
    if (status == VIRTIO_STATUS_RESET) {
        virtio_device_reset(dev);
        return;
    }

    dev->status = status;

    /* Notify device of status change */
    if (dev->ops && dev->ops->status_changed) {
        dev->ops->status_changed(dev->ops_opaque, status);
    }

    /* Check for DRIVER_OK transition */
    if (!(old_status & VIRTIO_STATUS_DRIVER_OK) &&
        (status & VIRTIO_STATUS_DRIVER_OK)) {
        /* Device is now fully operational */
        for (int i = 0; i < dev->num_queues; i++) {
            if (dev->queues[i].enabled) {
                dev->queues[i].ready = true;
            }
        }
    }
}

uint64_t virtio_device_get_features(virtio_device_t *dev) {
    if (!dev)
        return 0;

    uint64_t features = dev->device_features;

    if (dev->ops && dev->ops->get_features) {
        features |= dev->ops->get_features(dev->ops_opaque);
    }

    return features;
}

void virtio_device_set_features(virtio_device_t *dev, uint64_t features) {
    if (!dev)
        return;

    dev->driver_features = features & virtio_device_get_features(dev);

    if (dev->ops && dev->ops->set_features) {
        dev->ops->set_features(dev->ops_opaque, dev->driver_features);
    }
}

void virtio_device_add_features(virtio_device_t *dev, uint64_t features) {
    if (dev)
        dev->device_features |= features;
}

void virtio_device_queue_notify(virtio_device_t *dev, uint16_t queue_idx) {
    if (!dev || queue_idx >= dev->num_queues)
        return;

    dev->notifications_received++;

    if (dev->ops && dev->ops->queue_notify) {
        dev->ops->queue_notify(dev->ops_opaque, queue_idx);
    }
}

uint8_t virtio_device_read_isr(virtio_device_t *dev) {
    if (!dev)
        return 0;

    uint8_t isr = dev->isr;
    dev->isr = 0;

    /* Lower interrupt line */
    if (dev->irq_cb) {
        dev->irq_cb(dev->irq_opaque, 0);
    }

    return isr;
}

int virtio_device_read_config(virtio_device_t *dev, uint32_t offset, void *buf,
                              uint32_t len) {
    if (!dev || !buf)
        return -EINVAL;

    /* SECURITY: offset and len come straight from guest port/MMIO accesses
     * to the device-config BAR, which is larger than any device's config
     * struct. Bytes outside the config read as zero, and the device callback
     * only ever sees a range that lies inside its declared config size, so a
     * read past the end can no longer underflow a length inside a handler
     * (previously a single guest inl at BAR3+0x14 made the hypervisor memcpy
     * ~4GB onto its own stack). */
    memset(buf, 0, len);

    if (dev->ops && dev->ops->get_config) {
        if (dev->ops->get_config_size) {
            uint32_t cfg_size = dev->ops->get_config_size(dev->ops_opaque);
            if (offset >= cfg_size)
                return 0;
            if (len > cfg_size - offset)
                len = cfg_size - offset;
        }
        return dev->ops->get_config(dev->ops_opaque, offset, buf, len);
    }

    return 0;
}

int virtio_device_write_config(virtio_device_t *dev, uint32_t offset,
                               const void *buf, uint32_t len) {
    if (!dev || !buf)
        return -EINVAL;

    if (dev->ops && dev->ops->set_config) {
        /* SECURITY: same guest-controlled range as reads; ignore writes that
         * fall outside the device's declared config size. */
        if (dev->ops->get_config_size) {
            uint32_t cfg_size = dev->ops->get_config_size(dev->ops_opaque);
            if (offset >= cfg_size || len > cfg_size - offset)
                return 0;
        }
        int ret = dev->ops->set_config(dev->ops_opaque, offset, buf, len);
        if (ret == 0) {
            /* Configuration changed - set ISR bit and notify */
            dev->isr |= 0x02;
            dev->config_generation++;
            if (dev->irq_cb) {
                dev->irq_cb(dev->irq_opaque, 1);
            }
        }
        return ret;
    }

    return 0;
}

uint8_t virtio_device_get_config_generation(virtio_device_t *dev) {
    return dev ? dev->config_generation : 0;
}

/* ===========================================================================
 * Scatter-Gather List Helpers
 * ===========================================================================
 */

virtio_sg_t *virtio_sg_create(int capacity) {
    virtio_sg_t *sg = kzalloc(sizeof(virtio_sg_t), GFP_KERNEL);
    if (!sg)
        return NULL;

    sg->elems = kzalloc(capacity * sizeof(virtio_sg_elem_t), GFP_KERNEL);
    if (!sg->elems) {
        kfree(sg);
        return NULL;
    }

    sg->capacity = capacity;
    return sg;
}

void virtio_sg_destroy(virtio_sg_t *sg) {
    if (!sg)
        return;
    if (sg->elems)
        kfree(sg->elems);
    kfree(sg);
}

void virtio_sg_reset(virtio_sg_t *sg) {
    if (sg) {
        sg->count = 0;
        sg->head = 0;
    }
}

/* Calculate total readable bytes in scatter-gather list */
uint32_t virtio_sg_readable_bytes(virtio_sg_t *sg) {
    uint32_t total = 0;
    for (int i = 0; i < sg->count; i++) {
        if (!sg->elems[i].writable) {
            total += sg->elems[i].len;
        }
    }
    return total;
}

/* Calculate total writable bytes in scatter-gather list */
uint32_t virtio_sg_writable_bytes(virtio_sg_t *sg) {
    uint32_t total = 0;
    for (int i = 0; i < sg->count; i++) {
        if (sg->elems[i].writable) {
            total += sg->elems[i].len;
        }
    }
    return total;
}