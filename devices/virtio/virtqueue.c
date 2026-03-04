/* ===========================================================================
 * QuantaVirt Hypervisor - Virtqueue Implementation
 * File: devices/virtio/virtqueue.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Detailed virtqueue implementation for VirtIO devices.
 *
 * Features:
 *   - Split virtqueue support
 *   - Packed virtqueue support (VirtIO 1.1)
 *   - Event suppression
 *   - Indirect descriptors
 *   - In-order completion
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

/* Virtqueue limits */
#define VIRTQUEUE_MAX_SIZE 32768
#define VIRTQUEUE_DEFAULT_SIZE 256
#define VIRTQUEUE_ALIGN 4096

/* Descriptor flags */
#define VRING_DESC_F_NEXT (1 << 0)
#define VRING_DESC_F_WRITE (1 << 1)
#define VRING_DESC_F_INDIRECT (1 << 2)

/* Available ring flags */
#define VRING_AVAIL_F_NO_INTERRUPT (1 << 0)

/* Used ring flags */
#define VRING_USED_F_NO_NOTIFY (1 << 0)

/* Packed virtqueue flags */
#define VRING_PACKED_DESC_F_AVAIL (1 << 7)
#define VRING_PACKED_DESC_F_USED (1 << 15)

/* Event suppression */
#define VRING_EVENT_IDX_ENABLED 1

/* ===========================================================================
 * Data Structures - Split Virtqueue
 * ===========================================================================
 */

/* Split virtqueue descriptor */
typedef struct vring_desc {
    uint64_t addr;  /* Guest physical address */
    uint32_t len;   /* Length in bytes */
    uint16_t flags; /* Descriptor flags */
    uint16_t next;  /* Next descriptor index */
} __attribute__((packed)) vring_desc_t;

/* Split virtqueue available ring */
typedef struct vring_avail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[];
    /* uint16_t used_event; -- after ring */
} __attribute__((packed)) vring_avail_t;

/* Split virtqueue used element */
typedef struct vring_used_elem {
    uint32_t id;  /* Descriptor chain head */
    uint32_t len; /* Bytes written */
} __attribute__((packed)) vring_used_elem_t;

/* Split virtqueue used ring */
typedef struct vring_used {
    uint16_t flags;
    uint16_t idx;
    vring_used_elem_t ring[];
    /* uint16_t avail_event; -- after ring */
} __attribute__((packed)) vring_used_t;

/* ===========================================================================
 * Data Structures - Packed Virtqueue (VirtIO 1.1)
 * ===========================================================================
 */

/* Packed virtqueue descriptor */
typedef struct vring_packed_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t id;
    uint16_t flags;
} __attribute__((packed)) vring_packed_desc_t;

/* Packed event suppression */
typedef struct vring_packed_event {
    uint16_t desc_event_off;
    uint16_t desc_event_wrap;
    uint16_t desc_event_flags;
} __attribute__((packed)) vring_packed_event_t;

/* ===========================================================================
 * Data Structures - Virtqueue State
 * ===========================================================================
 */

/* Memory access callbacks */
typedef struct vq_mem_ops {
    int (*read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *opaque;
} vq_mem_ops_t;

/* Scatter-gather element */
typedef struct vq_sg_elem {
    uint64_t addr;
    uint32_t len;
    bool writable;
} vq_sg_elem_t;

/* Scatter-gather list */
typedef struct vq_sg_list {
    vq_sg_elem_t *elems;
    int count;
    int capacity;
    uint16_t head_idx;
    uint32_t total_read;
    uint32_t total_write;
} vq_sg_list_t;

/* Virtqueue state */
typedef struct virtqueue_state {
    /* Configuration */
    uint16_t num;   /* Queue size (power of 2) */
    uint16_t index; /* Queue index */
    bool packed;    /* Packed queue format */

    /* Split queue addresses */
    uint64_t desc_addr;
    uint64_t avail_addr;
    uint64_t used_addr;

    /* Packed queue address */
    uint64_t packed_addr;

    /* Split queue state */
    uint16_t last_avail_idx;
    uint16_t last_used_idx;
    uint16_t signalled_used;
    bool signalled_used_valid;

    /* Packed queue state */
    uint16_t packed_avail_idx;
    uint16_t packed_used_idx;
    bool packed_avail_wrap;
    bool packed_used_wrap;

    /* Event index support */
    bool event_idx_enabled;

    /* State flags */
    bool enabled;
    bool ready;
    bool notification_disabled;

    /* MSI-X */
    uint16_t msix_vector;

    /* Memory operations */
    vq_mem_ops_t mem;

    /* IRQ callback */
    void (*irq_cb)(void *opaque, uint16_t vector);
    void *irq_opaque;

    /* Statistics */
    uint64_t avail_count;
    uint64_t used_count;
    uint64_t notify_count;
    uint64_t kick_count;

} virtqueue_state_t;

/* ===========================================================================
 * Split Virtqueue Operations
 * ===========================================================================
 */

static int vq_read_desc(virtqueue_state_t *vq, uint16_t idx,
                        vring_desc_t *desc) {
    if (!vq->mem.read)
        return -EINVAL;

    uint64_t addr = vq->desc_addr + idx * sizeof(vring_desc_t);
    return vq->mem.read(vq->mem.opaque, addr, desc, sizeof(*desc));
}

static int vq_read_avail_idx(virtqueue_state_t *vq, uint16_t *idx) {
    if (!vq->mem.read)
        return -EINVAL;

    uint64_t addr = vq->avail_addr + offsetof(vring_avail_t, idx);
    return vq->mem.read(vq->mem.opaque, addr, idx, sizeof(*idx));
}

static int vq_read_avail_flags(virtqueue_state_t *vq, uint16_t *flags) {
    if (!vq->mem.read)
        return -EINVAL;

    uint64_t addr = vq->avail_addr + offsetof(vring_avail_t, flags);
    return vq->mem.read(vq->mem.opaque, addr, flags, sizeof(*flags));
}

static int vq_read_avail_ring(virtqueue_state_t *vq, uint16_t idx,
                              uint16_t *val) {
    if (!vq->mem.read)
        return -EINVAL;

    uint64_t addr = vq->avail_addr + offsetof(vring_avail_t, ring) +
                    (idx % vq->num) * sizeof(uint16_t);
    return vq->mem.read(vq->mem.opaque, addr, val, sizeof(*val));
}

static int vq_read_used_event(virtqueue_state_t *vq, uint16_t *event) {
    if (!vq->mem.read)
        return -EINVAL;

    /* used_event is at the end of available ring */
    uint64_t addr = vq->avail_addr + offsetof(vring_avail_t, ring) +
                    vq->num * sizeof(uint16_t);
    return vq->mem.read(vq->mem.opaque, addr, event, sizeof(*event));
}

static int vq_write_used_elem(virtqueue_state_t *vq, uint16_t idx, uint32_t id,
                              uint32_t len) {
    if (!vq->mem.write)
        return -EINVAL;

    vring_used_elem_t elem = {.id = id, .len = len};
    uint64_t addr = vq->used_addr + offsetof(vring_used_t, ring) +
                    (idx % vq->num) * sizeof(vring_used_elem_t);
    return vq->mem.write(vq->mem.opaque, addr, &elem, sizeof(elem));
}

static int vq_write_used_idx(virtqueue_state_t *vq, uint16_t idx) {
    if (!vq->mem.write)
        return -EINVAL;

    uint64_t addr = vq->used_addr + offsetof(vring_used_t, idx);
    return vq->mem.write(vq->mem.opaque, addr, &idx, sizeof(idx));
}

static int vq_write_used_flags(virtqueue_state_t *vq, uint16_t flags) {
    if (!vq->mem.write)
        return -EINVAL;

    uint64_t addr = vq->used_addr + offsetof(vring_used_t, flags);
    return vq->mem.write(vq->mem.opaque, addr, &flags, sizeof(flags));
}

static int vq_write_avail_event(virtqueue_state_t *vq, uint16_t event) {
    if (!vq->mem.write)
        return -EINVAL;

    /* avail_event is at the end of used ring */
    uint64_t addr = vq->used_addr + offsetof(vring_used_t, ring) +
                    vq->num * sizeof(vring_used_elem_t);
    return vq->mem.write(vq->mem.opaque, addr, &event, sizeof(event));
}

/* ===========================================================================
 * Packed Virtqueue Operations
 * ===========================================================================
 */

static int vq_read_packed_desc(virtqueue_state_t *vq, uint16_t idx,
                               vring_packed_desc_t *desc) {
    if (!vq->mem.read)
        return -EINVAL;

    uint64_t addr = vq->packed_addr + idx * sizeof(vring_packed_desc_t);
    return vq->mem.read(vq->mem.opaque, addr, desc, sizeof(*desc));
}

static int vq_write_packed_desc_flags(virtqueue_state_t *vq, uint16_t idx,
                                      uint16_t flags) {
    if (!vq->mem.write)
        return -EINVAL;

    uint64_t addr = vq->packed_addr + idx * sizeof(vring_packed_desc_t) +
                    offsetof(vring_packed_desc_t, flags);
    return vq->mem.write(vq->mem.opaque, addr, &flags, sizeof(flags));
}

static bool vq_packed_desc_is_avail(vring_packed_desc_t *desc, bool wrap) {
    bool avail = (desc->flags & VRING_PACKED_DESC_F_AVAIL) != 0;
    bool used = (desc->flags & VRING_PACKED_DESC_F_USED) != 0;

    return avail != used && avail == wrap;
}

/* ===========================================================================
 * Descriptor Chain Walking
 * ===========================================================================
 */

static int vq_walk_desc_chain(virtqueue_state_t *vq, uint16_t head,
                              vq_sg_list_t *sg) {
    uint16_t idx = head;
    int count = 0;
    int max_chain = vq->num;

    sg->head_idx = head;
    sg->count = 0;
    sg->total_read = 0;
    sg->total_write = 0;

    while (max_chain-- > 0) {
        vring_desc_t desc;

        if (vq_read_desc(vq, idx, &desc) < 0) {
            return -EIO;
        }

        /* Handle indirect descriptors */
        if (desc.flags & VRING_DESC_F_INDIRECT) {
            int indirect_count = desc.len / sizeof(vring_desc_t);
            uint64_t indirect_addr = desc.addr;

            for (int i = 0; i < indirect_count && sg->count < sg->capacity;
                 i++) {
                vring_desc_t indirect_desc;

                if (vq->mem.read(vq->mem.opaque,
                                 indirect_addr + i * sizeof(vring_desc_t),
                                 &indirect_desc, sizeof(indirect_desc)) < 0) {
                    return -EIO;
                }

                sg->elems[sg->count].addr = indirect_desc.addr;
                sg->elems[sg->count].len = indirect_desc.len;
                sg->elems[sg->count].writable =
                    (indirect_desc.flags & VRING_DESC_F_WRITE) != 0;

                if (sg->elems[sg->count].writable) {
                    sg->total_write += indirect_desc.len;
                } else {
                    sg->total_read += indirect_desc.len;
                }

                sg->count++;
            }
        } else {
            if (sg->count >= sg->capacity) {
                return -ENOMEM;
            }

            sg->elems[sg->count].addr = desc.addr;
            sg->elems[sg->count].len = desc.len;
            sg->elems[sg->count].writable =
                (desc.flags & VRING_DESC_F_WRITE) != 0;

            if (sg->elems[sg->count].writable) {
                sg->total_write += desc.len;
            } else {
                sg->total_read += desc.len;
            }

            sg->count++;
        }

        if (!(desc.flags & VRING_DESC_F_NEXT)) {
            break;
        }

        idx = desc.next;
        if (idx >= vq->num) {
            return -EINVAL;
        }

        count++;
    }

    return 0;
}

/* ===========================================================================
 * Public API - Initialization
 * ===========================================================================
 */

virtqueue_state_t *virtqueue_create(uint16_t index, uint16_t num) {
    if (num == 0 || num > VIRTQUEUE_MAX_SIZE || (num & (num - 1)) != 0) {
        /* Must be power of 2 */
        return NULL;
    }

    virtqueue_state_t *vq = kzalloc(sizeof(virtqueue_state_t), GFP_KERNEL);
    if (!vq)
        return NULL;

    vq->index = index;
    vq->num = num;
    vq->msix_vector = 0xFFFF;
    vq->packed_avail_wrap = true;
    vq->packed_used_wrap = true;

    return vq;
}

void virtqueue_destroy(virtqueue_state_t *vq) {
    if (!vq)
        return;

    pr_debug("virtqueue[%u]: Destroyed (avail=%llu used=%llu notify=%llu "
             "kick=%llu)\n",
             vq->index, vq->avail_count, vq->used_count, vq->notify_count,
             vq->kick_count);

    kfree(vq);
}

void virtqueue_reset(virtqueue_state_t *vq) {
    if (!vq)
        return;

    uint16_t index = vq->index;
    uint16_t num = vq->num;
    vq_mem_ops_t mem = vq->mem;

    memset(vq, 0, sizeof(*vq));

    vq->index = index;
    vq->num = num;
    vq->mem = mem;
    vq->msix_vector = 0xFFFF;
    vq->packed_avail_wrap = true;
    vq->packed_used_wrap = true;
}

/* ===========================================================================
 * Public API - Configuration
 * ===========================================================================
 */

void virtqueue_set_mem_ops(virtqueue_state_t *vq, vq_mem_ops_t *ops) {
    if (vq && ops) {
        vq->mem = *ops;
    }
}

void virtqueue_set_addrs(virtqueue_state_t *vq, uint64_t desc, uint64_t avail,
                         uint64_t used) {
    if (!vq)
        return;

    vq->desc_addr = desc;
    vq->avail_addr = avail;
    vq->used_addr = used;
}

void virtqueue_set_packed_addr(virtqueue_state_t *vq, uint64_t addr) {
    if (!vq)
        return;

    vq->packed_addr = addr;
    vq->packed = true;
}

void virtqueue_set_num(virtqueue_state_t *vq, uint16_t num) {
    if (vq && num > 0 && num <= VIRTQUEUE_MAX_SIZE && (num & (num - 1)) == 0) {
        vq->num = num;
    }
}

void virtqueue_set_enabled(virtqueue_state_t *vq, bool enabled) {
    if (vq) {
        vq->enabled = enabled;
        vq->ready = enabled;
    }
}

void virtqueue_set_event_idx(virtqueue_state_t *vq, bool enabled) {
    if (vq)
        vq->event_idx_enabled = enabled;
}

void virtqueue_set_msix_vector(virtqueue_state_t *vq, uint16_t vector) {
    if (vq)
        vq->msix_vector = vector;
}

void virtqueue_set_irq_callback(virtqueue_state_t *vq,
                                void (*cb)(void *, uint16_t), void *opaque) {
    if (!vq)
        return;
    vq->irq_cb = cb;
    vq->irq_opaque = opaque;
}

/* ===========================================================================
 * Public API - Queue Operations
 * ===========================================================================
 */

bool virtqueue_is_ready(virtqueue_state_t *vq) {
    if (!vq || !vq->enabled || !vq->ready)
        return false;

    if (vq->packed) {
        return vq->packed_addr != 0;
    } else {
        return vq->desc_addr != 0 && vq->avail_addr != 0 && vq->used_addr != 0;
    }
}

bool virtqueue_has_pending(virtqueue_state_t *vq) {
    if (!virtqueue_is_ready(vq))
        return false;

    if (vq->packed) {
        vring_packed_desc_t desc;
        if (vq_read_packed_desc(vq, vq->packed_avail_idx, &desc) < 0) {
            return false;
        }
        return vq_packed_desc_is_avail(&desc, vq->packed_avail_wrap);
    } else {
        uint16_t avail_idx;
        if (vq_read_avail_idx(vq, &avail_idx) < 0)
            return false;
        return avail_idx != vq->last_avail_idx;
    }
}

int virtqueue_pop(virtqueue_state_t *vq, vq_sg_list_t *sg) {
    if (!virtqueue_is_ready(vq) || !sg)
        return -EINVAL;

    if (vq->packed) {
        /* Packed queue pop */
        vring_packed_desc_t desc;

        if (vq_read_packed_desc(vq, vq->packed_avail_idx, &desc) < 0) {
            return -EIO;
        }

        if (!vq_packed_desc_is_avail(&desc, vq->packed_avail_wrap)) {
            return -EAGAIN;
        }

        /* Build sg list from packed descriptor chain */
        sg->head_idx = vq->packed_avail_idx;
        sg->count = 0;
        sg->total_read = 0;
        sg->total_write = 0;

        uint16_t idx = vq->packed_avail_idx;
        bool wrap = vq->packed_avail_wrap;

        while (sg->count < sg->capacity) {
            if (vq_read_packed_desc(vq, idx, &desc) < 0)
                break;
            if (!vq_packed_desc_is_avail(&desc, wrap))
                break;

            sg->elems[sg->count].addr = desc.addr;
            sg->elems[sg->count].len = desc.len;
            sg->elems[sg->count].writable =
                (desc.flags & VRING_DESC_F_WRITE) != 0;

            if (sg->elems[sg->count].writable) {
                sg->total_write += desc.len;
            } else {
                sg->total_read += desc.len;
            }
            sg->count++;

            if (!(desc.flags & VRING_DESC_F_NEXT))
                break;

            idx++;
            if (idx >= vq->num) {
                idx = 0;
                wrap = !wrap;
            }
        }

        /* Advance available index */
        vq->packed_avail_idx = idx + 1;
        if (vq->packed_avail_idx >= vq->num) {
            vq->packed_avail_idx = 0;
            vq->packed_avail_wrap = !vq->packed_avail_wrap;
        }

    } else {
        /* Split queue pop */
        uint16_t avail_idx;

        if (vq_read_avail_idx(vq, &avail_idx) < 0)
            return -EIO;

        if (avail_idx == vq->last_avail_idx)
            return -EAGAIN;

        uint16_t head;
        if (vq_read_avail_ring(vq, vq->last_avail_idx, &head) < 0)
            return -EIO;

        if (head >= vq->num)
            return -EINVAL;

        int ret = vq_walk_desc_chain(vq, head, sg);
        if (ret < 0)
            return ret;

        vq->last_avail_idx++;
    }

    vq->avail_count++;
    return 0;
}

int virtqueue_push(virtqueue_state_t *vq, vq_sg_list_t *sg, uint32_t len) {
    if (!virtqueue_is_ready(vq) || !sg)
        return -EINVAL;

    if (vq->packed) {
        /* Packed queue push */
        uint16_t flags = VRING_PACKED_DESC_F_USED;
        if (vq->packed_used_wrap) {
            flags |= VRING_PACKED_DESC_F_AVAIL;
        }

        vq_write_packed_desc_flags(vq, sg->head_idx, flags);

        vq->packed_used_idx++;
        if (vq->packed_used_idx >= vq->num) {
            vq->packed_used_idx = 0;
            vq->packed_used_wrap = !vq->packed_used_wrap;
        }

    } else {
        /* Split queue push */
        if (vq_write_used_elem(vq, vq->last_used_idx, sg->head_idx, len) < 0) {
            return -EIO;
        }

        vq->last_used_idx++;

        /* Memory barrier */
        __sync_synchronize();

        if (vq_write_used_idx(vq, vq->last_used_idx) < 0) {
            return -EIO;
        }
    }

    vq->used_count++;
    return 0;
}

/* ===========================================================================
 * Public API - Notifications
 * ===========================================================================
 */

bool virtqueue_should_notify(virtqueue_state_t *vq) {
    if (!virtqueue_is_ready(vq))
        return false;
    if (vq->notification_disabled)
        return false;

    if (vq->packed) {
        /* Packed queue notification check */
        /* TODO: Implement packed event suppression */
        return true;
    } else {
        /* Check VRING_AVAIL_F_NO_INTERRUPT */
        uint16_t avail_flags;
        if (vq_read_avail_flags(vq, &avail_flags) < 0)
            return true;

        if (avail_flags & VRING_AVAIL_F_NO_INTERRUPT)
            return false;

        /* Event index check */
        if (vq->event_idx_enabled) {
            uint16_t used_event;
            if (vq_read_used_event(vq, &used_event) < 0)
                return true;

            return (uint16_t)(vq->last_used_idx - used_event - 1) <
                   (uint16_t)(vq->last_used_idx - vq->signalled_used);
        }
    }

    return true;
}

void virtqueue_notify(virtqueue_state_t *vq) {
    if (!virtqueue_should_notify(vq))
        return;

    vq->signalled_used = vq->last_used_idx;
    vq->signalled_used_valid = true;

    if (vq->irq_cb) {
        vq->irq_cb(vq->irq_opaque, vq->msix_vector);
    }

    vq->notify_count++;
}

void virtqueue_kick(virtqueue_state_t *vq) {
    /* Called when guest notifies device */
    if (vq)
        vq->kick_count++;
}

void virtqueue_disable_notify(virtqueue_state_t *vq, bool disable) {
    if (!vq)
        return;

    vq->notification_disabled = disable;

    if (!vq->packed) {
        uint16_t flags = disable ? VRING_USED_F_NO_NOTIFY : 0;
        vq_write_used_flags(vq, flags);
    }
}

void virtqueue_set_avail_event(virtqueue_state_t *vq, uint16_t event) {
    if (vq && vq->event_idx_enabled && !vq->packed) {
        vq_write_avail_event(vq, event);
    }
}

/* ===========================================================================
 * Public API - Scatter-Gather Lists
 * ===========================================================================
 */

vq_sg_list_t *vq_sg_create(int capacity) {
    vq_sg_list_t *sg = kzalloc(sizeof(vq_sg_list_t), GFP_KERNEL);
    if (!sg)
        return NULL;

    sg->elems = kzalloc(capacity * sizeof(vq_sg_elem_t), GFP_KERNEL);
    if (!sg->elems) {
        kfree(sg);
        return NULL;
    }

    sg->capacity = capacity;
    return sg;
}

void vq_sg_destroy(vq_sg_list_t *sg) {
    if (!sg)
        return;
    if (sg->elems)
        kfree(sg->elems);
    kfree(sg);
}

void vq_sg_reset(vq_sg_list_t *sg) {
    if (sg) {
        sg->count = 0;
        sg->head_idx = 0;
        sg->total_read = 0;
        sg->total_write = 0;
    }
}

/* ===========================================================================
 * Public API - Memory Access Helpers
 * ===========================================================================
 */

int vq_sg_read(virtqueue_state_t *vq, vq_sg_list_t *sg, void *buf, size_t len) {
    if (!vq || !sg || !buf)
        return -EINVAL;

    uint8_t *ptr = buf;
    size_t remaining = len;

    for (int i = 0; i < sg->count && remaining > 0; i++) {
        if (sg->elems[i].writable)
            continue;

        size_t to_read =
            (sg->elems[i].len < remaining) ? sg->elems[i].len : remaining;

        if (vq->mem.read(vq->mem.opaque, sg->elems[i].addr, ptr, to_read) < 0) {
            return -EIO;
        }

        ptr += to_read;
        remaining -= to_read;
    }

    return len - remaining;
}

int vq_sg_write(virtqueue_state_t *vq, vq_sg_list_t *sg, const void *buf,
                size_t len) {
    if (!vq || !sg || !buf)
        return -EINVAL;

    const uint8_t *ptr = buf;
    size_t remaining = len;

    for (int i = 0; i < sg->count && remaining > 0; i++) {
        if (!sg->elems[i].writable)
            continue;

        size_t to_write =
            (sg->elems[i].len < remaining) ? sg->elems[i].len : remaining;

        if (vq->mem.write(vq->mem.opaque, sg->elems[i].addr, ptr, to_write) <
            0) {
            return -EIO;
        }

        ptr += to_write;
        remaining -= to_write;
    }

    return len - remaining;
}

/* ===========================================================================
 * Public API - Statistics
 * ===========================================================================
 */

void virtqueue_get_stats(virtqueue_state_t *vq, uint64_t *avail, uint64_t *used,
                         uint64_t *notify, uint64_t *kick) {
    if (!vq)
        return;

    if (avail)
        *avail = vq->avail_count;
    if (used)
        *used = vq->used_count;
    if (notify)
        *notify = vq->notify_count;
    if (kick)
        *kick = vq->kick_count;
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/* Calculate split virtqueue memory layout sizes */
size_t virtqueue_calc_desc_size(uint16_t num) {
    return num * sizeof(vring_desc_t);
}

size_t virtqueue_calc_avail_size(uint16_t num) {
    return sizeof(uint16_t) * 2 + sizeof(uint16_t) * num + sizeof(uint16_t);
}

size_t virtqueue_calc_used_size(uint16_t num) {
    return sizeof(uint16_t) * 2 + sizeof(vring_used_elem_t) * num +
           sizeof(uint16_t);
}

size_t virtqueue_calc_total_size(uint16_t num) {
    size_t desc = virtqueue_calc_desc_size(num);
    size_t avail = virtqueue_calc_avail_size(num);
    size_t used = virtqueue_calc_used_size(num);

    /* Align used ring to page boundary */
    size_t avail_end = desc + avail;
    size_t used_start =
        (avail_end + VIRTQUEUE_ALIGN - 1) & ~(VIRTQUEUE_ALIGN - 1);

    return used_start + used;
}

/* Calculate packed virtqueue size */
size_t virtqueue_calc_packed_size(uint16_t num) {
    return num * sizeof(vring_packed_desc_t) +
           2 * sizeof(vring_packed_event_t); /* Driver and device areas */
}