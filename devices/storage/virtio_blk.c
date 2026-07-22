/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Block Device
 * File: devices/storage/virtio_blk.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO block device emulation for high-performance virtual storage.
 *
 * Features:
 *   - VirtIO 1.0+ modern device
 *   - Multiple virtqueues
 *   - FLUSH and DISCARD commands
 *   - Multiqueue support
 *   - Configuration change notification
 *   - Topology information
 * ===========================================================================
 */

#include "backends/backend.h"
#include <migration/dirty_tracking.h>
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* VirtIO PCI IDs */
#define VIRTIO_PCI_VENDOR 0x1AF4
#define VIRTIO_PCI_DEVICE_BLK 0x1042        /* Modern block device */
#define VIRTIO_PCI_DEVICE_BLK_LEGACY 0x1001 /* Transitional */
#define VIRTIO_BLK_SUBSYS_ID 2              /* Block device */

/* VirtIO Status Bits */
#define VIRTIO_STATUS_ACK 0x01
#define VIRTIO_STATUS_DRIVER 0x02
#define VIRTIO_STATUS_DRIVER_OK 0x04
#define VIRTIO_STATUS_FEATURES_OK 0x08
#define VIRTIO_STATUS_NEEDS_RESET 0x40
#define VIRTIO_STATUS_FAILED 0x80

/* VirtIO Generic Feature Bits */
#define VIRTIO_F_RING_INDIRECT_DESC (1ULL << 28)
#define VIRTIO_F_RING_EVENT_IDX (1ULL << 29)
#define VIRTIO_F_VERSION_1 (1ULL << 32)
#define VIRTIO_F_ACCESS_PLATFORM (1ULL << 33)
#define VIRTIO_F_RING_PACKED (1ULL << 34)

/* VirtIO Block Feature Bits */
#define VIRTIO_BLK_F_SIZE_MAX (1ULL << 1)      /* Max segment size */
#define VIRTIO_BLK_F_SEG_MAX (1ULL << 2)       /* Max segments */
#define VIRTIO_BLK_F_GEOMETRY (1ULL << 4)      /* Legacy geometry */
#define VIRTIO_BLK_F_RO (1ULL << 5)            /* Read-only */
#define VIRTIO_BLK_F_BLK_SIZE (1ULL << 6)      /* Block size */
#define VIRTIO_BLK_F_FLUSH (1ULL << 9)         /* Flush command */
#define VIRTIO_BLK_F_TOPOLOGY (1ULL << 10)     /* Topology info */
#define VIRTIO_BLK_F_CONFIG_WCE (1ULL << 11)   /* Writeback cache */
#define VIRTIO_BLK_F_MQ (1ULL << 12)           /* Multiqueue */
#define VIRTIO_BLK_F_DISCARD (1ULL << 13)      /* Discard command */
#define VIRTIO_BLK_F_WRITE_ZEROES (1ULL << 14) /* Write zeroes */

/* Default features */
#define VIRTIO_BLK_FEATURES_DEFAULT                                            \
    (VIRTIO_BLK_F_SIZE_MAX | VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE |    \
     VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_TOPOLOGY | VIRTIO_F_VERSION_1)

/* VirtIO Block Request Types */
#define VIRTIO_BLK_T_IN 0            /* Read */
#define VIRTIO_BLK_T_OUT 1           /* Write */
#define VIRTIO_BLK_T_FLUSH 4         /* Flush */
#define VIRTIO_BLK_T_GET_ID 8        /* Get device ID */
#define VIRTIO_BLK_T_DISCARD 11      /* Discard */
#define VIRTIO_BLK_T_WRITE_ZEROES 13 /* Write zeroes */

/* VirtIO Block Status */
#define VIRTIO_BLK_S_OK 0
#define VIRTIO_BLK_S_IOERR 1
#define VIRTIO_BLK_S_UNSUPP 2

/* Virtqueue indices */
#define VIRTIO_BLK_VQ_REQ 0 /* Request queue */

/* Maximum queues for multiqueue */
#define VIRTIO_BLK_MAX_QUEUES 16

/* Sector size */
#define VIRTIO_BLK_SECTOR_SIZE 512

/* Maximum device ID length */
#define VIRTIO_BLK_ID_BYTES 20

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* VirtIO Block Request Header */
typedef struct virtio_blk_req_hdr {
    uint32_t type; /* Request type */
    uint32_t reserved;
    uint64_t sector; /* Sector number */
} __attribute__((packed)) virtio_blk_req_hdr_t;

/* VirtIO Block Discard/Write Zeroes Segment */
typedef struct virtio_blk_discard_write_zeroes {
    uint64_t sector;      /* Starting sector */
    uint32_t num_sectors; /* Number of sectors */
    uint32_t flags;       /* Flags */
} __attribute__((packed)) virtio_blk_discard_write_zeroes_t;

/* VirtIO Block Configuration */
typedef struct virtio_blk_config {
    uint64_t capacity; /* Capacity in 512-byte sectors */
    uint32_t size_max; /* Maximum segment size */
    uint32_t seg_max;  /* Maximum segments */

    /* Geometry (if GEOMETRY feature) */
    struct {
        uint16_t cylinders;
        uint8_t heads;
        uint8_t sectors;
    } geometry;

    uint32_t blk_size; /* Block size */

    /* Topology (if TOPOLOGY feature) */
    struct {
        uint8_t physical_block_exp; /* log2(physical/logical) */
        uint8_t alignment_offset;   /* Offset of first aligned block */
        uint16_t min_io_size;       /* Suggested min I/O size */
        uint32_t opt_io_size;       /* Suggested optimal I/O size */
    } topology;

    uint8_t writeback; /* Writeback mode (if CONFIG_WCE) */
    uint8_t unused0;
    uint16_t num_queues; /* Number of queues (if MQ) */

    uint32_t max_discard_sectors;
    uint32_t max_discard_seg;
    uint32_t discard_sector_alignment;

    uint32_t max_write_zeroes_sectors;
    uint32_t max_write_zeroes_seg;
    uint8_t write_zeroes_may_unmap;
    uint8_t unused1[3];
} __attribute__((packed)) virtio_blk_config_t;

/* Virtqueue Descriptor */
typedef struct virtq_desc {
    uint64_t addr;              /* Buffer address */
    uint32_t len;               /* Buffer length */
    uint16_t flags;             /* Flags */
#define VIRTQ_DESC_F_NEXT 1     /* Has next descriptor */
#define VIRTQ_DESC_F_WRITE 2    /* Device writes (vs reads) */
#define VIRTQ_DESC_F_INDIRECT 4 /* Indirect descriptors */
    uint16_t next;              /* Next descriptor index */
} __attribute__((packed)) virtq_desc_t;

/* Virtqueue Available Ring */
typedef struct virtq_avail {
    uint16_t flags;
#define VIRTQ_AVAIL_F_NO_INTERRUPT 1
    uint16_t idx;
    uint16_t ring[];
} __attribute__((packed)) virtq_avail_t;

/* Virtqueue Used Element */
typedef struct virtq_used_elem {
    uint32_t id;  /* Descriptor chain head index */
    uint32_t len; /* Total bytes written */
} __attribute__((packed)) virtq_used_elem_t;

/* Virtqueue Used Ring */
typedef struct virtq_used {
    uint16_t flags;
#define VIRTQ_USED_F_NO_NOTIFY 1
    uint16_t idx;
    virtq_used_elem_t ring[];
} __attribute__((packed)) virtq_used_t;

/* Virtqueue State */
typedef struct virtio_blk_vq {
    uint16_t num;            /* Queue size */
    uint64_t desc_addr;      /* Descriptor table address */
    uint64_t avail_addr;     /* Available ring address */
    uint64_t used_addr;      /* Used ring address */
    uint16_t last_avail_idx; /* Last seen available index */
    uint16_t last_used_idx;  /* Last used index */
    bool enabled;

    /* Notification suppression */
    uint16_t *avail_event;
    uint16_t *used_event;
} virtio_blk_vq_t;

/* VirtIO Block Device State */
typedef struct virtio_blk_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* VirtIO state */
    uint8_t status;
    uint64_t features;
    uint64_t features_acked;
    uint8_t config_generation;

    /* Configuration */
    virtio_blk_config_t config;

    /* Virtqueues */
    virtio_blk_vq_t vqs[VIRTIO_BLK_MAX_QUEUES];
    int num_queues;

    /* Backend */
    blk_backend_t *backend;

    /* Device ID */
    char device_id[VIRTIO_BLK_ID_BYTES + 1];

    /* Interrupt callback */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* Memory access callbacks */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* Statistics */
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t flush_ops;

    /* Changed Block Tracking for backup */
    block_cbt_ctx_t *cbt_ctx;

} virtio_blk_state_t;

/* ===========================================================================
 * Virtqueue Operations
 * ===========================================================================
 */

static int vq_pop_avail(virtio_blk_state_t *s, virtio_blk_vq_t *vq,
                        uint16_t *head, virtq_desc_t *desc) {
    uint16_t avail_idx;

    /* Read available index */
    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, idx),
                &avail_idx, sizeof(avail_idx));

    if (vq->last_avail_idx == avail_idx) {
        return -1; /* Queue empty */
    }

    /* Read head descriptor index from available ring */
    uint64_t ring_addr = vq->avail_addr + offsetof(virtq_avail_t, ring) +
                         (vq->last_avail_idx % vq->num) * sizeof(uint16_t);
    s->mem_read(s->mem_opaque, ring_addr, head, sizeof(*head));

    /* Read descriptor */
    s->mem_read(s->mem_opaque, vq->desc_addr + (*head) * sizeof(virtq_desc_t),
                desc, sizeof(*desc));

    vq->last_avail_idx++;
    return 0;
}

static void vq_push_used(virtio_blk_state_t *s, virtio_blk_vq_t *vq,
                         uint16_t head, uint32_t len) {
    virtq_used_elem_t elem;

    elem.id = head;
    elem.len = len;

    /* Write to used ring */
    uint64_t ring_addr =
        vq->used_addr + offsetof(virtq_used_t, ring) +
        (vq->last_used_idx % vq->num) * sizeof(virtq_used_elem_t);
    s->mem_write(s->mem_opaque, ring_addr, &elem, sizeof(elem));

    /* Memory barrier */
    __sync_synchronize();

    /* Update used index */
    vq->last_used_idx++;
    s->mem_write(s->mem_opaque, vq->used_addr + offsetof(virtq_used_t, idx),
                 &vq->last_used_idx, sizeof(vq->last_used_idx));
}

static bool vq_should_notify(virtio_blk_state_t *s, virtio_blk_vq_t *vq) {
    uint16_t flags;

    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, flags),
                &flags, sizeof(flags));

    return !(flags & VIRTQ_AVAIL_F_NO_INTERRUPT);
}

static void vq_notify(virtio_blk_state_t *s, virtio_blk_vq_t *vq) {
    if (vq_should_notify(s, vq) && s->irq_cb) {
        s->irq_cb(s->irq_opaque, 1);
    }
}

/* ===========================================================================
 * Request Processing
 * ===========================================================================
 */

/*
 * SECURITY: overflow-safe check that a guest-requested [offset, offset+len)
 * lies within the backing device. A naive `offset + len > disk_bytes` is
 * bypassable: a guest sets `sector` so `offset = sector * 512` is near 2^64 and
 * the addition wraps to a small value. This form never wraps.
 */
static inline bool virtio_blk_range_ok(uint64_t offset, uint64_t len,
                                       uint64_t disk_bytes) {
    return len <= disk_bytes && offset <= disk_bytes - len;
}

static void virtio_blk_process_request(virtio_blk_state_t *s,
                                       virtio_blk_vq_t *vq, uint16_t head,
                                       virtq_desc_t *desc) {
    virtio_blk_req_hdr_t hdr;
    uint8_t status = VIRTIO_BLK_S_OK;
    uint16_t desc_idx = head;
    virtq_desc_t cur_desc = *desc;
    uint32_t total_len = 1; /* Status byte */
    uint64_t disk_bytes = s->config.capacity * VIRTIO_BLK_SECTOR_SIZE;

    /* Read request header */
    s->mem_read(s->mem_opaque, cur_desc.addr, &hdr, sizeof(hdr));

    /* Move to data descriptor(s) */
    if (!(cur_desc.flags & VIRTQ_DESC_F_NEXT)) {
        status = VIRTIO_BLK_S_IOERR;
        goto complete;
    }
    desc_idx = cur_desc.next;
    /* SECURITY: bound the guest-controlled next index to the descriptor table. */
    if (desc_idx >= vq->num) {
        status = VIRTIO_BLK_S_IOERR;
        goto complete;
    }
    s->mem_read(s->mem_opaque, vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                &cur_desc, sizeof(cur_desc));

    switch (hdr.type) {
    case VIRTIO_BLK_T_IN: {
        /* Read request */
        uint64_t offset = hdr.sector * VIRTIO_BLK_SECTOR_SIZE;

        while (cur_desc.flags & VIRTQ_DESC_F_NEXT) {
            if (cur_desc.flags & VIRTQ_DESC_F_WRITE) {
                /* SECURITY: reject reads that fall outside the device. */
                if (!virtio_blk_range_ok(offset, cur_desc.len, disk_bytes)) {
                    status = VIRTIO_BLK_S_IOERR;
                    break;
                }
                /* Data buffer */
                uint8_t *buf = kmalloc(cur_desc.len, GFP_KERNEL);

                ssize_t ret = blk_read(s->backend, offset, buf, cur_desc.len);
                if (ret < 0) {
                    status = VIRTIO_BLK_S_IOERR;
                    kfree(buf);
                    break;
                }

                s->mem_write(s->mem_opaque, cur_desc.addr, buf, cur_desc.len);
                offset += cur_desc.len;
                total_len += cur_desc.len;

                kfree(buf);
            }

            desc_idx = cur_desc.next;
            /* SECURITY: a guest-controlled next index must stay within the
             * descriptor table, or desc_addr + idx*16 reads host memory. */
            if (desc_idx >= vq->num)
                break;
            s->mem_read(s->mem_opaque,
                        vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                        &cur_desc, sizeof(cur_desc));
        }

        s->read_ops++;
        break;
    }

    case VIRTIO_BLK_T_OUT: {
        /* Write request */
        uint64_t offset = hdr.sector * VIRTIO_BLK_SECTOR_SIZE;
        uint64_t write_start = offset;

        while (cur_desc.flags & VIRTQ_DESC_F_NEXT) {
            if (!(cur_desc.flags & VIRTQ_DESC_F_WRITE)) {
                /* SECURITY: reject writes that fall outside the device. */
                if (!virtio_blk_range_ok(offset, cur_desc.len, disk_bytes)) {
                    status = VIRTIO_BLK_S_IOERR;
                    break;
                }
                /* Data buffer */
                uint8_t *buf = kmalloc(cur_desc.len, GFP_KERNEL);

                s->mem_read(s->mem_opaque, cur_desc.addr, buf, cur_desc.len);

                ssize_t ret = blk_write(s->backend, offset, buf, cur_desc.len);
                if (ret < 0) {
                    status = VIRTIO_BLK_S_IOERR;
                    kfree(buf);
                    break;
                }

                /* CBT: mark written blocks as dirty for backup tracking */
                if (s->cbt_ctx) {
                    block_cbt_mark_block(s->cbt_ctx, offset, cur_desc.len);
                }

                offset += cur_desc.len;
                kfree(buf);
            }

            desc_idx = cur_desc.next;
            /* SECURITY: a guest-controlled next index must stay within the
             * descriptor table, or desc_addr + idx*16 reads host memory. */
            if (desc_idx >= vq->num)
                break;
            s->mem_read(s->mem_opaque,
                        vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                        &cur_desc, sizeof(cur_desc));
        }

        s->write_ops++;
        break;
    }

    case VIRTIO_BLK_T_FLUSH:
        if (s->features_acked & VIRTIO_BLK_F_FLUSH) {
            blk_flush(s->backend);
            s->flush_ops++;
        } else {
            status = VIRTIO_BLK_S_UNSUPP;
        }
        break;

    case VIRTIO_BLK_T_GET_ID: {
        /* Return device ID */
        if (cur_desc.flags & VIRTQ_DESC_F_WRITE) {
            size_t id_len = strlen(s->device_id);
            if (id_len > cur_desc.len)
                id_len = cur_desc.len;
            s->mem_write(s->mem_opaque, cur_desc.addr, s->device_id, id_len);
            total_len += id_len;
        }

        /* Skip to status descriptor */
        while (cur_desc.flags & VIRTQ_DESC_F_NEXT) {
            desc_idx = cur_desc.next;
            /* SECURITY: a guest-controlled next index must stay within the
             * descriptor table, or desc_addr + idx*16 reads host memory. */
            if (desc_idx >= vq->num)
                break;
            s->mem_read(s->mem_opaque,
                        vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                        &cur_desc, sizeof(cur_desc));
        }
        break;
    }

    case VIRTIO_BLK_T_DISCARD:
        if (s->features_acked & VIRTIO_BLK_F_DISCARD) {
            virtio_blk_discard_write_zeroes_t seg;
            s->mem_read(s->mem_opaque, cur_desc.addr, &seg, sizeof(seg));

            uint64_t offset = seg.sector * VIRTIO_BLK_SECTOR_SIZE;
            uint64_t len = (uint64_t)seg.num_sectors * VIRTIO_BLK_SECTOR_SIZE;

            if (!virtio_blk_range_ok(offset, len, disk_bytes)) {
                status = VIRTIO_BLK_S_IOERR;
            } else {
                int ret = blk_discard(s->backend, offset, len);
                if (ret < 0 && ret != -ENOTSUP) {
                    status = VIRTIO_BLK_S_IOERR;
                }
            }
        } else {
            status = VIRTIO_BLK_S_UNSUPP;
        }

        /* Skip to status */
        while (cur_desc.flags & VIRTQ_DESC_F_NEXT) {
            desc_idx = cur_desc.next;
            /* SECURITY: a guest-controlled next index must stay within the
             * descriptor table, or desc_addr + idx*16 reads host memory. */
            if (desc_idx >= vq->num)
                break;
            s->mem_read(s->mem_opaque,
                        vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                        &cur_desc, sizeof(cur_desc));
        }
        break;

    case VIRTIO_BLK_T_WRITE_ZEROES:
        if (s->features_acked & VIRTIO_BLK_F_WRITE_ZEROES) {
            virtio_blk_discard_write_zeroes_t seg;
            s->mem_read(s->mem_opaque, cur_desc.addr, &seg, sizeof(seg));

            uint64_t offset = seg.sector * VIRTIO_BLK_SECTOR_SIZE;
            uint64_t len = (uint64_t)seg.num_sectors * VIRTIO_BLK_SECTOR_SIZE;
            bool unmap = seg.flags & 1;

            if (!virtio_blk_range_ok(offset, len, disk_bytes)) {
                status = VIRTIO_BLK_S_IOERR;
            } else {
                int ret = blk_write_zeroes(s->backend, offset, len, unmap);
                if (ret < 0) {
                    status = VIRTIO_BLK_S_IOERR;
                } else if (s->cbt_ctx) {
                    block_cbt_mark_block(s->cbt_ctx, offset, len);
                }
            }
        } else {
            status = VIRTIO_BLK_S_UNSUPP;
        }

        /* Skip to status */
        while (cur_desc.flags & VIRTQ_DESC_F_NEXT) {
            desc_idx = cur_desc.next;
            /* SECURITY: a guest-controlled next index must stay within the
             * descriptor table, or desc_addr + idx*16 reads host memory. */
            if (desc_idx >= vq->num)
                break;
            s->mem_read(s->mem_opaque,
                        vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                        &cur_desc, sizeof(cur_desc));
        }
        break;

    default:
        pr_warn("virtio_blk: Unknown request type %u\n", hdr.type);
        status = VIRTIO_BLK_S_UNSUPP;

        /* Skip to status */
        while (cur_desc.flags & VIRTQ_DESC_F_NEXT) {
            desc_idx = cur_desc.next;
            /* SECURITY: a guest-controlled next index must stay within the
             * descriptor table, or desc_addr + idx*16 reads host memory. */
            if (desc_idx >= vq->num)
                break;
            s->mem_read(s->mem_opaque,
                        vq->desc_addr + desc_idx * sizeof(virtq_desc_t),
                        &cur_desc, sizeof(cur_desc));
        }
        break;
    }

complete:
    /* Write status */
    s->mem_write(s->mem_opaque, cur_desc.addr, &status, sizeof(status));

    /* Complete request */
    vq_push_used(s, vq, head, total_len);
}

static void virtio_blk_kick(virtio_blk_state_t *s, int queue_idx) {
    virtio_blk_vq_t *vq = &s->vqs[queue_idx];

    if (!vq->enabled)
        return;
    if (!(s->status & VIRTIO_STATUS_DRIVER_OK))
        return;

    uint16_t head;
    virtq_desc_t desc;

    while (vq_pop_avail(s, vq, &head, &desc) == 0) {
        virtio_blk_process_request(s, vq, head, &desc);
    }

    vq_notify(s, vq);
}

/* ===========================================================================
 * Configuration Access
 * ===========================================================================
 */

uint8_t virtio_blk_read_config(virtio_blk_state_t *s, uint32_t offset) {
    if (offset >= sizeof(s->config)) {
        return 0;
    }

    return ((uint8_t *)&s->config)[offset];
}

void virtio_blk_write_config(virtio_blk_state_t *s, uint32_t offset,
                             uint8_t val) {
    /* Only writeback is writable */
    if (offset == offsetof(virtio_blk_config_t, writeback)) {
        s->config.writeback = val;
    }
}

/* ===========================================================================
 * VirtIO Common Operations
 * ===========================================================================
 */

void virtio_blk_set_status(virtio_blk_state_t *s, uint8_t status) {
    if (status == 0) {
        /* Reset */
        s->status = 0;
        s->features_acked = 0;

        for (int i = 0; i < s->num_queues; i++) {
            s->vqs[i].enabled = false;
            s->vqs[i].last_avail_idx = 0;
            s->vqs[i].last_used_idx = 0;
        }
        return;
    }

    s->status = status;
}

uint8_t virtio_blk_get_status(virtio_blk_state_t *s) { return s->status; }

void virtio_blk_set_features(virtio_blk_state_t *s, uint64_t features) {
    s->features_acked = features & s->features;
}

uint64_t virtio_blk_get_features(virtio_blk_state_t *s) { return s->features; }

void virtio_blk_set_queue(virtio_blk_state_t *s, int queue_idx, uint16_t num,
                          uint64_t desc, uint64_t avail, uint64_t used) {
    if (queue_idx >= s->num_queues)
        return;

    virtio_blk_vq_t *vq = &s->vqs[queue_idx];
    vq->num = num;
    vq->desc_addr = desc;
    vq->avail_addr = avail;
    vq->used_addr = used;
    vq->enabled = true;
    vq->last_avail_idx = 0;
    vq->last_used_idx = 0;
}

void virtio_blk_queue_notify(virtio_blk_state_t *s, int queue_idx) {
    if (queue_idx < s->num_queues) {
        virtio_blk_kick(s, queue_idx);
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_blk_state_t *virtio_blk_create(void) {
    virtio_blk_state_t *s;

    s = kzalloc(sizeof(virtio_blk_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    /* Set default features */
    s->features = VIRTIO_BLK_FEATURES_DEFAULT;
    s->num_queues = 1;

    /* Default configuration */
    s->config.size_max = 1024 * 1024; /* 1 MB */
    s->config.seg_max = 128;
    s->config.blk_size = 512;
    s->config.num_queues = 1;

    /* Topology */
    s->config.topology.physical_block_exp = 0;
    s->config.topology.alignment_offset = 0;
    s->config.topology.min_io_size = 1;
    s->config.topology.opt_io_size = 128; /* 64KB optimal */

    /* Device ID */
    strncpy(s->device_id, "QV-VBLK-001", VIRTIO_BLK_ID_BYTES);

    pr_info("virtio_blk: Created device\n");
    return s;
}

void virtio_blk_destroy(virtio_blk_state_t *s) {
    if (!s)
        return;

    pr_info("virtio_blk: Destroyed (reads=%lu writes=%lu flushes=%lu)\n",
            s->read_ops, s->write_ops, s->flush_ops);

    kfree(s);
}

int virtio_blk_attach_backend(virtio_blk_state_t *s, blk_backend_t *backend) {
    if (!s || !backend)
        return -EINVAL;

    s->backend = backend;

    /* Update configuration */
    s->config.capacity = blk_get_size(backend) / VIRTIO_BLK_SECTOR_SIZE;

    blk_geometry_t geom;
    if (blk_get_geometry(backend, &geom) == 0) {
        s->config.geometry.cylinders = geom.cylinders;
        s->config.geometry.heads = geom.heads;
        s->config.geometry.sectors = geom.sectors;
        s->config.blk_size = geom.sector_size;
    }

    /* Check read-only */
    if (blk_is_read_only(backend)) {
        s->features |= VIRTIO_BLK_F_RO;
    }

    /* Check DISCARD support */
    if (blk_has_flag(backend, BLK_FLAG_DISCARD)) {
        s->features |= VIRTIO_BLK_F_DISCARD;
        s->config.max_discard_sectors = 2048; /* 1MB */
        s->config.max_discard_seg = 1;
        s->config.discard_sector_alignment = 8; /* 4KB */
    }

    /* Check WRITE_ZEROES support */
    if (blk_has_flag(backend, BLK_FLAG_WRITE_ZEROES)) {
        s->features |= VIRTIO_BLK_F_WRITE_ZEROES;
        s->config.max_write_zeroes_sectors = 2048;
        s->config.max_write_zeroes_seg = 1;
        s->config.write_zeroes_may_unmap = 1;
    }

    pr_info("virtio_blk: Attached backend (capacity=%lu sectors)\n",
            s->config.capacity);

    return 0;
}

void virtio_blk_set_irq_callback(virtio_blk_state_t *s, void (*cb)(void *, int),
                                 void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void virtio_blk_set_memory_callbacks(
    virtio_blk_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void virtio_blk_set_multiqueue(virtio_blk_state_t *s, int num_queues) {
    if (num_queues < 1)
        num_queues = 1;
    if (num_queues > VIRTIO_BLK_MAX_QUEUES)
        num_queues = VIRTIO_BLK_MAX_QUEUES;

    s->num_queues = num_queues;
    s->config.num_queues = num_queues;

    if (num_queues > 1) {
        s->features |= VIRTIO_BLK_F_MQ;
    } else {
        s->features &= ~VIRTIO_BLK_F_MQ;
    }
}

int virtio_blk_get_stats(virtio_blk_state_t *s, uint64_t *reads,
                         uint64_t *writes, uint64_t *flushes) {
    if (!s)
        return -EINVAL;

    if (reads)
        *reads = s->read_ops;
    if (writes)
        *writes = s->write_ops;
    if (flushes)
        *flushes = s->flush_ops;

    return 0;
}

/* ===========================================================================
 * Changed Block Tracking (CBT) for Backup
 * ===========================================================================
 */

int virtio_blk_cbt_enable(virtio_blk_state_t *s) {
    if (!s || !s->backend)
        return -EINVAL;

    if (s->cbt_ctx)
        return 0;

    uint64_t disk_size = blk_get_size(s->backend);
    s->cbt_ctx = block_cbt_init(disk_size, BLOCK_CBT_DEFAULT_BLOCK_SIZE);
    if (!s->cbt_ctx)
        return -ENOMEM;

    int ret = block_cbt_enable(s->cbt_ctx);
    if (ret < 0) {
        block_cbt_cleanup(s->cbt_ctx);
        s->cbt_ctx = NULL;
        return ret;
    }

    pr_info("virtio_blk: CBT enabled (disk=%lu bytes, block=%u)\n",
            disk_size, BLOCK_CBT_DEFAULT_BLOCK_SIZE);
    return 0;
}

int virtio_blk_cbt_disable(virtio_blk_state_t *s) {
    if (!s)
        return -EINVAL;

    if (s->cbt_ctx) {
        block_cbt_cleanup(s->cbt_ctx);
        s->cbt_ctx = NULL;
        pr_info("virtio_blk: CBT disabled\n");
    }
    return 0;
}

block_cbt_ctx_t *virtio_blk_get_cbt(virtio_blk_state_t *s) {
    return s ? s->cbt_ctx : NULL;
}