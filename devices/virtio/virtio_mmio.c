/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO MMIO Transport
 * File: devices/virtio/virtio_mmio.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO Memory-Mapped I/O (MMIO) transport implementation.
 *
 * Features:
 *   - VirtIO MMIO v2 specification
 *   - Register-based device access
 *   - Interrupt support
 *   - Legacy and modern device support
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

/* MMIO Register Offsets */
#define VIRTIO_MMIO_MAGIC_VALUE 0x000
#define VIRTIO_MMIO_VERSION 0x004
#define VIRTIO_MMIO_DEVICE_ID 0x008
#define VIRTIO_MMIO_VENDOR_ID 0x00C
#define VIRTIO_MMIO_DEVICE_FEATURES 0x010
#define VIRTIO_MMIO_DEVICE_FEATURES_SEL 0x014
#define VIRTIO_MMIO_DRIVER_FEATURES 0x020
#define VIRTIO_MMIO_DRIVER_FEATURES_SEL 0x024
#define VIRTIO_MMIO_QUEUE_SEL 0x030
#define VIRTIO_MMIO_QUEUE_NUM_MAX 0x034
#define VIRTIO_MMIO_QUEUE_NUM 0x038
#define VIRTIO_MMIO_QUEUE_READY 0x044
#define VIRTIO_MMIO_QUEUE_NOTIFY 0x050
#define VIRTIO_MMIO_INTERRUPT_STATUS 0x060
#define VIRTIO_MMIO_INTERRUPT_ACK 0x064
#define VIRTIO_MMIO_STATUS 0x070
#define VIRTIO_MMIO_QUEUE_DESC_LOW 0x080
#define VIRTIO_MMIO_QUEUE_DESC_HIGH 0x084
#define VIRTIO_MMIO_QUEUE_AVAIL_LOW 0x090
#define VIRTIO_MMIO_QUEUE_AVAIL_HIGH 0x094
#define VIRTIO_MMIO_QUEUE_USED_LOW 0x0A0
#define VIRTIO_MMIO_QUEUE_USED_HIGH 0x0A4
#define VIRTIO_MMIO_SHM_SEL 0x0AC
#define VIRTIO_MMIO_SHM_LEN_LOW 0x0B0
#define VIRTIO_MMIO_SHM_LEN_HIGH 0x0B4
#define VIRTIO_MMIO_SHM_BASE_LOW 0x0B8
#define VIRTIO_MMIO_SHM_BASE_HIGH 0x0BC
#define VIRTIO_MMIO_CONFIG_GENERATION 0x0FC
#define VIRTIO_MMIO_CONFIG 0x100

/* Legacy registers (v1) */
#define VIRTIO_MMIO_GUEST_PAGE_SIZE 0x028
#define VIRTIO_MMIO_QUEUE_PFN 0x040
#define VIRTIO_MMIO_QUEUE_ALIGN 0x03C

/* Magic value */
#define VIRTIO_MMIO_MAGIC 0x74726976 /* "virt" */

/* Version */
#define VIRTIO_MMIO_VERSION_1 1 /* Legacy */
#define VIRTIO_MMIO_VERSION_2 2 /* Modern */

/* Interrupt status bits */
#define VIRTIO_MMIO_INT_VRING (1 << 0)
#define VIRTIO_MMIO_INT_CONFIG (1 << 1)

/* Default values */
#define VIRTIO_MMIO_DEFAULT_QUEUE_SIZE 256
#define VIRTIO_MMIO_REGION_SIZE 0x200
#define VIRTIO_MMIO_MAX_QUEUES 8

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Queue state for MMIO */
typedef struct mmio_queue_state {
    uint32_t num;
    uint32_t num_max;
    bool ready;

    uint64_t desc_addr;
    uint64_t avail_addr;
    uint64_t used_addr;

    /* Legacy support */
    uint32_t pfn;
    uint32_t align;
} mmio_queue_state_t;

/* Shared memory region */
typedef struct mmio_shm_region {
    uint64_t base;
    uint64_t len;
    bool valid;
} mmio_shm_region_t;

/* VirtIO MMIO state */
typedef struct virtio_mmio {
    virtio_device_t *vdev;

    /* Base address */
    uint64_t base_addr;

    /* Version */
    uint32_t version;

    /* Feature selection */
    uint32_t device_features_sel;
    uint32_t driver_features_sel;
    uint64_t driver_features;

    /* Queue selection and state */
    uint32_t queue_sel;
    mmio_queue_state_t queues[VIRTIO_MMIO_MAX_QUEUES];

    /* Legacy support */
    uint32_t guest_page_size;

    /* Shared memory regions */
    uint32_t shm_sel;
    mmio_shm_region_t shm_regions[8];

    /* Interrupt state */
    uint32_t interrupt_status;

    /* IRQ callback */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* Statistics */
    uint64_t reads;
    uint64_t writes;
    uint64_t notifications;

} virtio_mmio_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void mmio_update_irq(virtio_mmio_t *mmio) {
    int level = (mmio->interrupt_status != 0) ? 1 : 0;

    if (mmio->irq_cb) {
        mmio->irq_cb(mmio->irq_opaque, level);
    }
}

static void mmio_set_interrupt(virtio_mmio_t *mmio, uint32_t bits) {
    mmio->interrupt_status |= bits;
    mmio_update_irq(mmio);
}

static mmio_queue_state_t *mmio_get_queue(virtio_mmio_t *mmio) {
    if (mmio->queue_sel >= VIRTIO_MMIO_MAX_QUEUES) {
        return NULL;
    }
    return &mmio->queues[mmio->queue_sel];
}

static void mmio_sync_queue_to_device(virtio_mmio_t *mmio, uint32_t idx) {
    if (idx >= VIRTIO_MMIO_MAX_QUEUES || !mmio->vdev)
        return;

    mmio_queue_state_t *mq = &mmio->queues[idx];
    virtqueue_t *vq = &mmio->vdev->queues[idx];

    vq->num = mq->num;
    vq->desc_addr = mq->desc_addr;
    vq->avail_addr = mq->avail_addr;
    vq->used_addr = mq->used_addr;
    vq->enabled = mq->ready;
    vq->ready = mq->ready;
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

uint32_t virtio_mmio_read(virtio_mmio_t *mmio, uint64_t offset, int size) {
    uint32_t val = 0;

    mmio->reads++;

    switch (offset) {
    case VIRTIO_MMIO_MAGIC_VALUE:
        val = VIRTIO_MMIO_MAGIC;
        break;

    case VIRTIO_MMIO_VERSION:
        val = mmio->version;
        break;

    case VIRTIO_MMIO_DEVICE_ID:
        val = mmio->vdev ? mmio->vdev->device_type : 0;
        break;

    case VIRTIO_MMIO_VENDOR_ID:
        val = mmio->vdev ? mmio->vdev->vendor_id : 0;
        break;

    case VIRTIO_MMIO_DEVICE_FEATURES:
        if (mmio->vdev) {
            uint64_t features = virtio_device_get_features(mmio->vdev);
            if (mmio->device_features_sel) {
                val = (uint32_t)(features >> 32);
            } else {
                val = (uint32_t)features;
            }
        }
        break;

    case VIRTIO_MMIO_QUEUE_NUM_MAX: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        val = q ? q->num_max : 0;
    } break;

    case VIRTIO_MMIO_QUEUE_READY: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        val = (q && q->ready) ? 1 : 0;
    } break;

    case VIRTIO_MMIO_INTERRUPT_STATUS:
        val = mmio->interrupt_status;
        break;

    case VIRTIO_MMIO_STATUS:
        val = mmio->vdev ? virtio_device_get_status(mmio->vdev) : 0;
        break;

    case VIRTIO_MMIO_CONFIG_GENERATION:
        val = mmio->vdev ? virtio_device_get_config_generation(mmio->vdev) : 0;
        break;

    case VIRTIO_MMIO_SHM_LEN_LOW:
        if (mmio->shm_sel < 8 && mmio->shm_regions[mmio->shm_sel].valid) {
            val = (uint32_t)mmio->shm_regions[mmio->shm_sel].len;
        } else {
            val = 0xFFFFFFFF;
        }
        break;

    case VIRTIO_MMIO_SHM_LEN_HIGH:
        if (mmio->shm_sel < 8 && mmio->shm_regions[mmio->shm_sel].valid) {
            val = (uint32_t)(mmio->shm_regions[mmio->shm_sel].len >> 32);
        } else {
            val = 0xFFFFFFFF;
        }
        break;

    case VIRTIO_MMIO_SHM_BASE_LOW:
        if (mmio->shm_sel < 8 && mmio->shm_regions[mmio->shm_sel].valid) {
            val = (uint32_t)mmio->shm_regions[mmio->shm_sel].base;
        } else {
            val = 0xFFFFFFFF;
        }
        break;

    case VIRTIO_MMIO_SHM_BASE_HIGH:
        if (mmio->shm_sel < 8 && mmio->shm_regions[mmio->shm_sel].valid) {
            val = (uint32_t)(mmio->shm_regions[mmio->shm_sel].base >> 32);
        } else {
            val = 0xFFFFFFFF;
        }
        break;

    /* Legacy registers */
    case VIRTIO_MMIO_QUEUE_PFN:
        if (mmio->version == VIRTIO_MMIO_VERSION_1) {
            mmio_queue_state_t *q = mmio_get_queue(mmio);
            val = q ? q->pfn : 0;
        }
        break;

    default:
        /* Configuration space */
        if (offset >= VIRTIO_MMIO_CONFIG && mmio->vdev) {
            uint32_t config_offset = offset - VIRTIO_MMIO_CONFIG;
            virtio_device_read_config(mmio->vdev, config_offset, &val, size);
        }
        break;
    }

    return val;
}

void virtio_mmio_write(virtio_mmio_t *mmio, uint64_t offset, uint32_t val,
                       int size) {
    mmio->writes++;

    switch (offset) {
    case VIRTIO_MMIO_DEVICE_FEATURES_SEL:
        mmio->device_features_sel = val;
        break;

    case VIRTIO_MMIO_DRIVER_FEATURES:
        if (mmio->driver_features_sel) {
            mmio->driver_features =
                (mmio->driver_features & 0xFFFFFFFF) | ((uint64_t)val << 32);
        } else {
            mmio->driver_features =
                (mmio->driver_features & 0xFFFFFFFF00000000ULL) | val;
        }
        break;

    case VIRTIO_MMIO_DRIVER_FEATURES_SEL:
        mmio->driver_features_sel = val;
        break;

    case VIRTIO_MMIO_QUEUE_SEL:
        mmio->queue_sel = val;
        break;

    case VIRTIO_MMIO_QUEUE_NUM: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q && val <= q->num_max) {
            q->num = val;
        }
    } break;

    case VIRTIO_MMIO_QUEUE_READY: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->ready = (val != 0);
            mmio_sync_queue_to_device(mmio, mmio->queue_sel);
        }
    } break;

    case VIRTIO_MMIO_QUEUE_NOTIFY:
        if (mmio->vdev && val < VIRTIO_MMIO_MAX_QUEUES) {
            virtio_device_queue_notify(mmio->vdev, val);
            mmio->notifications++;
        }
        break;

    case VIRTIO_MMIO_INTERRUPT_ACK:
        mmio->interrupt_status &= ~val;
        mmio_update_irq(mmio);
        break;

    case VIRTIO_MMIO_STATUS:
        if (mmio->vdev) {
            if (val == 0) {
                /* Reset */
                virtio_device_set_status(mmio->vdev, 0);
                mmio->driver_features = 0;
                mmio->interrupt_status = 0;
                for (int i = 0; i < VIRTIO_MMIO_MAX_QUEUES; i++) {
                    mmio->queues[i].ready = false;
                    mmio->queues[i].num = mmio->queues[i].num_max;
                    mmio->queues[i].desc_addr = 0;
                    mmio->queues[i].avail_addr = 0;
                    mmio->queues[i].used_addr = 0;
                }
            } else {
                /* Check for FEATURES_OK transition */
                uint8_t old_status = virtio_device_get_status(mmio->vdev);
                if (!(old_status & 0x08) && (val & 0x08)) {
                    /* Features OK - apply features */
                    virtio_device_set_features(mmio->vdev,
                                               mmio->driver_features);
                }
                virtio_device_set_status(mmio->vdev, val);
            }
        }
        break;

    case VIRTIO_MMIO_QUEUE_DESC_LOW: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->desc_addr = (q->desc_addr & 0xFFFFFFFF00000000ULL) | val;
        }
    } break;

    case VIRTIO_MMIO_QUEUE_DESC_HIGH: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->desc_addr = (q->desc_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
        }
    } break;

    case VIRTIO_MMIO_QUEUE_AVAIL_LOW: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->avail_addr = (q->avail_addr & 0xFFFFFFFF00000000ULL) | val;
        }
    } break;

    case VIRTIO_MMIO_QUEUE_AVAIL_HIGH: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->avail_addr =
                (q->avail_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
        }
    } break;

    case VIRTIO_MMIO_QUEUE_USED_LOW: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->used_addr = (q->used_addr & 0xFFFFFFFF00000000ULL) | val;
        }
    } break;

    case VIRTIO_MMIO_QUEUE_USED_HIGH: {
        mmio_queue_state_t *q = mmio_get_queue(mmio);
        if (q) {
            q->used_addr = (q->used_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
        }
    } break;

    case VIRTIO_MMIO_SHM_SEL:
        mmio->shm_sel = val;
        break;

    /* Legacy registers */
    case VIRTIO_MMIO_GUEST_PAGE_SIZE:
        if (mmio->version == VIRTIO_MMIO_VERSION_1) {
            mmio->guest_page_size = val;
        }
        break;

    case VIRTIO_MMIO_QUEUE_ALIGN:
        if (mmio->version == VIRTIO_MMIO_VERSION_1) {
            mmio_queue_state_t *q = mmio_get_queue(mmio);
            if (q)
                q->align = val;
        }
        break;

    case VIRTIO_MMIO_QUEUE_PFN:
        if (mmio->version == VIRTIO_MMIO_VERSION_1) {
            mmio_queue_state_t *q = mmio_get_queue(mmio);
            if (q) {
                q->pfn = val;
                if (val != 0 && mmio->guest_page_size != 0) {
                    /* Calculate addresses from PFN (legacy layout) */
                    uint64_t base = (uint64_t)val * mmio->guest_page_size;
                    q->desc_addr = base;
                    q->avail_addr = base + q->num * 16;
                    uint32_t avail_size = 6 + q->num * 2;
                    uint32_t align = q->align ? q->align : 4096;
                    q->used_addr =
                        (q->avail_addr + avail_size + align - 1) & ~(align - 1);
                    q->ready = true;
                    mmio_sync_queue_to_device(mmio, mmio->queue_sel);
                } else {
                    q->ready = false;
                }
            }
        }
        break;

    default:
        /* Configuration space */
        if (offset >= VIRTIO_MMIO_CONFIG && mmio->vdev) {
            uint32_t config_offset = offset - VIRTIO_MMIO_CONFIG;
            virtio_device_write_config(mmio->vdev, config_offset, &val, size);
        }
        break;
    }
}

/* ===========================================================================
 * Device Callbacks
 * ===========================================================================
 */

static void mmio_device_irq(void *opaque, int level) {
    virtio_mmio_t *mmio = opaque;

    if (level) {
        mmio_set_interrupt(mmio, VIRTIO_MMIO_INT_VRING);
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_mmio_t *virtio_mmio_create(virtio_device_t *vdev, uint64_t base_addr) {
    virtio_mmio_t *mmio = kzalloc(sizeof(virtio_mmio_t), GFP_KERNEL);
    if (!mmio)
        return NULL;

    mmio->vdev = vdev;
    mmio->base_addr = base_addr;
    mmio->version = VIRTIO_MMIO_VERSION_2;

    /* Initialize queues */
    for (int i = 0; i < VIRTIO_MMIO_MAX_QUEUES; i++) {
        mmio->queues[i].num_max = VIRTIO_MMIO_DEFAULT_QUEUE_SIZE;
        mmio->queues[i].num = VIRTIO_MMIO_DEFAULT_QUEUE_SIZE;
        mmio->queues[i].align = 4096;
    }

    /* Hook into device IRQ */
    if (vdev) {
        vdev->irq_cb = mmio_device_irq;
        vdev->irq_opaque = mmio;
    }

    pr_info("virtio_mmio: Created MMIO transport at 0x%llx (v%u)\n", base_addr,
            mmio->version);

    return mmio;
}

void virtio_mmio_destroy(virtio_mmio_t *mmio) {
    if (!mmio)
        return;

    pr_info("virtio_mmio: Destroyed (reads=%llu writes=%llu notif=%llu)\n",
            mmio->reads, mmio->writes, mmio->notifications);

    kfree(mmio);
}

void virtio_mmio_set_irq_callback(virtio_mmio_t *mmio, void (*cb)(void *, int),
                                  void *opaque) {
    if (!mmio)
        return;
    mmio->irq_cb = cb;
    mmio->irq_opaque = opaque;
}

uint64_t virtio_mmio_get_base_addr(virtio_mmio_t *mmio) {
    return mmio ? mmio->base_addr : 0;
}

uint64_t virtio_mmio_get_size(void) { return VIRTIO_MMIO_REGION_SIZE; }

void virtio_mmio_set_version(virtio_mmio_t *mmio, uint32_t version) {
    if (mmio && (version == 1 || version == 2)) {
        mmio->version = version;
    }
}

int virtio_mmio_add_shm_region(virtio_mmio_t *mmio, uint32_t id, uint64_t base,
                               uint64_t len) {
    if (!mmio || id >= 8)
        return -EINVAL;

    mmio->shm_regions[id].base = base;
    mmio->shm_regions[id].len = len;
    mmio->shm_regions[id].valid = true;

    return 0;
}

void virtio_mmio_raise_config_irq(virtio_mmio_t *mmio) {
    if (mmio) {
        mmio_set_interrupt(mmio, VIRTIO_MMIO_INT_CONFIG);
    }
}