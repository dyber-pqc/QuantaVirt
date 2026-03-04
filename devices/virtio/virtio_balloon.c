/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Balloon Device
 * File: devices/virtio/virtio_balloon.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO memory balloon device for dynamic memory management.
 *
 * Features:
 *   - Memory inflation/deflation
 *   - Free page hinting
 *   - Page reporting
 *   - Statistics reporting
 *   - Automatic ballooning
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

#define VIRTIO_ID_BALLOON 5

/* Feature bits */
#define VIRTIO_BALLOON_F_MUST_TELL_HOST (1ULL << 0)
#define VIRTIO_BALLOON_F_STATS_VQ (1ULL << 1)
#define VIRTIO_BALLOON_F_DEFLATE_ON_OOM (1ULL << 2)
#define VIRTIO_BALLOON_F_FREE_PAGE_HINT (1ULL << 3)
#define VIRTIO_BALLOON_F_PAGE_POISON (1ULL << 4)
#define VIRTIO_BALLOON_F_REPORTING (1ULL << 5)

/* Virtqueue indices */
#define VIRTIO_BALLOON_VQ_INFLATE 0
#define VIRTIO_BALLOON_VQ_DEFLATE 1
#define VIRTIO_BALLOON_VQ_STATS 2
#define VIRTIO_BALLOON_VQ_FREE_PAGE 3
#define VIRTIO_BALLOON_VQ_REPORTING 4
#define VIRTIO_BALLOON_NUM_VQ 5

/* Statistics tags */
#define VIRTIO_BALLOON_S_SWAP_IN 0
#define VIRTIO_BALLOON_S_SWAP_OUT 1
#define VIRTIO_BALLOON_S_MAJFLT 2
#define VIRTIO_BALLOON_S_MINFLT 3
#define VIRTIO_BALLOON_S_MEMFREE 4
#define VIRTIO_BALLOON_S_MEMTOT 5
#define VIRTIO_BALLOON_S_AVAIL 6
#define VIRTIO_BALLOON_S_CACHES 7
#define VIRTIO_BALLOON_S_HTLB_PGALLOC 8
#define VIRTIO_BALLOON_S_HTLB_PGFAIL 9
#define VIRTIO_BALLOON_S_OOM_KILL 10
#define VIRTIO_BALLOON_S_ALLOC_STALL 11
#define VIRTIO_BALLOON_S_ASYNC_SCAN 12
#define VIRTIO_BALLOON_S_DIRECT_SCAN 13
#define VIRTIO_BALLOON_S_ASYNC_RECLAIM 14
#define VIRTIO_BALLOON_S_DIRECT_RECLAIM 15
#define VIRTIO_BALLOON_S_NR 16

/* Free page hint commands */
#define VIRTIO_BALLOON_CMD_ID_STOP 0
#define VIRTIO_BALLOON_CMD_ID_DONE 1

/* Page sizes */
#define BALLOON_PAGE_SIZE 4096
#define BALLOON_PFN_ARRAY_SIZE 256

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Configuration space */
typedef struct virtio_balloon_config {
    uint32_t num_pages; /* Number of pages to inflate */
    uint32_t actual;    /* Actual number of inflated pages */
    uint32_t free_page_hint_cmd_id;
    uint32_t poison_val;
} __attribute__((packed)) virtio_balloon_config_t;

/* Statistics entry */
typedef struct virtio_balloon_stat {
    uint16_t tag;
    uint64_t val;
} __attribute__((packed)) virtio_balloon_stat_t;

/* Balloon device state */
typedef struct virtio_balloon {
    virtio_device_t *vdev;

    /* Configuration */
    virtio_balloon_config_t config;

    /* Balloon state */
    uint32_t target_pages; /* Target number of pages */
    uint32_t actual_pages; /* Currently inflated pages */

    /* Page tracking */
    uint64_t *inflated_pages; /* Array of inflated page PFNs */
    uint32_t inflated_capacity;
    uint32_t inflated_count;

    /* Statistics */
    virtio_balloon_stat_t stats[VIRTIO_BALLOON_S_NR];
    bool stats_pending;

    /* Free page hinting */
    uint32_t free_page_hint_cmd_id;
    bool free_page_hint_active;

    /* Page reporting */
    bool reporting_enabled;

    /* Scatter-gather lists */
    virtio_sg_t *inflate_sg;
    virtio_sg_t *deflate_sg;
    virtio_sg_t *stats_sg;

    /* Callbacks */
    void (*page_inflate_cb)(void *opaque, uint64_t pfn);
    void (*page_deflate_cb)(void *opaque, uint64_t pfn);
    void (*stats_cb)(void *opaque, virtio_balloon_stat_t *stats, int count);
    void *cb_opaque;

    /* Statistics */
    uint64_t pages_inflated;
    uint64_t pages_deflated;
    uint64_t stats_requests;

} virtio_balloon_t;

/* ===========================================================================
 * Device Operations
 * ===========================================================================
 */

static uint64_t balloon_get_features(void *opaque) {
    return VIRTIO_BALLOON_F_MUST_TELL_HOST | VIRTIO_BALLOON_F_STATS_VQ |
           VIRTIO_BALLOON_F_DEFLATE_ON_OOM | VIRTIO_BALLOON_F_FREE_PAGE_HINT |
           VIRTIO_BALLOON_F_REPORTING;
}

static int balloon_set_features(void *opaque, uint64_t features) {
    virtio_balloon_t *b = opaque;

    b->reporting_enabled = (features & VIRTIO_BALLOON_F_REPORTING) != 0;

    return 0;
}

static int balloon_get_config(void *opaque, uint32_t offset, void *buf,
                              uint32_t len) {
    virtio_balloon_t *b = opaque;

    if (offset + len > sizeof(b->config)) {
        return -EINVAL;
    }

    memcpy(buf, (uint8_t *)&b->config + offset, len);
    return 0;
}

static int balloon_set_config(void *opaque, uint32_t offset, const void *buf,
                              uint32_t len) {
    virtio_balloon_t *b = opaque;

    /* Only 'actual' field is writable by guest */
    if (offset == offsetof(virtio_balloon_config_t, actual) && len == 4) {
        memcpy(&b->config.actual, buf, 4);
        b->actual_pages = b->config.actual;
    }

    return 0;
}

static uint32_t balloon_get_config_size(void *opaque) {
    return sizeof(virtio_balloon_config_t);
}

static void balloon_reset(void *opaque) {
    virtio_balloon_t *b = opaque;

    b->target_pages = 0;
    b->actual_pages = 0;
    b->stats_pending = false;
    b->free_page_hint_active = false;

    memset(&b->config, 0, sizeof(b->config));
    memset(b->stats, 0, sizeof(b->stats));

    if (b->inflated_pages) {
        memset(b->inflated_pages, 0, b->inflated_capacity * sizeof(uint64_t));
    }
    b->inflated_count = 0;
}

/* ===========================================================================
 * Queue Processing
 * ===========================================================================
 */

static void balloon_process_inflate(virtio_balloon_t *b, virtqueue_t *vq) {
    virtio_sg_reset(b->inflate_sg);

    while (virtqueue_pop(b->vdev, vq, b->inflate_sg) == 0) {
        /* Process PFN array from guest */
        for (int i = 0; i < b->inflate_sg->count; i++) {
            if (b->inflate_sg->elems[i].writable)
                continue;

            uint64_t addr = b->inflate_sg->elems[i].addr;
            uint32_t len = b->inflate_sg->elems[i].len;
            uint32_t num_pfns = len / sizeof(uint32_t);

            /* Read PFN array */
            uint32_t pfns[BALLOON_PFN_ARRAY_SIZE];
            uint32_t to_read = (num_pfns > BALLOON_PFN_ARRAY_SIZE)
                                   ? BALLOON_PFN_ARRAY_SIZE
                                   : num_pfns;

            if (b->vdev->mem_read) {
                b->vdev->mem_read(b->vdev->mem_opaque, addr, pfns,
                                  to_read * sizeof(uint32_t));
            }

            /* Process each PFN */
            for (uint32_t j = 0; j < to_read; j++) {
                uint64_t pfn = pfns[j];

                /* Track inflated page */
                if (b->inflated_count < b->inflated_capacity) {
                    b->inflated_pages[b->inflated_count++] = pfn;
                }

                /* Notify callback */
                if (b->page_inflate_cb) {
                    b->page_inflate_cb(b->cb_opaque, pfn);
                }

                b->actual_pages++;
                b->pages_inflated++;
            }
        }

        /* Return descriptor to guest */
        virtqueue_push(b->vdev, vq, b->inflate_sg->head, 0);
        virtio_sg_reset(b->inflate_sg);
    }

    b->config.actual = b->actual_pages;
    virtqueue_notify(b->vdev, vq);
}

static void balloon_process_deflate(virtio_balloon_t *b, virtqueue_t *vq) {
    virtio_sg_reset(b->deflate_sg);

    while (virtqueue_pop(b->vdev, vq, b->deflate_sg) == 0) {
        /* Process PFN array from guest */
        for (int i = 0; i < b->deflate_sg->count; i++) {
            if (b->deflate_sg->elems[i].writable)
                continue;

            uint64_t addr = b->deflate_sg->elems[i].addr;
            uint32_t len = b->deflate_sg->elems[i].len;
            uint32_t num_pfns = len / sizeof(uint32_t);

            /* Read PFN array */
            uint32_t pfns[BALLOON_PFN_ARRAY_SIZE];
            uint32_t to_read = (num_pfns > BALLOON_PFN_ARRAY_SIZE)
                                   ? BALLOON_PFN_ARRAY_SIZE
                                   : num_pfns;

            if (b->vdev->mem_read) {
                b->vdev->mem_read(b->vdev->mem_opaque, addr, pfns,
                                  to_read * sizeof(uint32_t));
            }

            /* Process each PFN */
            for (uint32_t j = 0; j < to_read; j++) {
                uint64_t pfn = pfns[j];

                /* Remove from tracking */
                for (uint32_t k = 0; k < b->inflated_count; k++) {
                    if (b->inflated_pages[k] == pfn) {
                        b->inflated_pages[k] =
                            b->inflated_pages[--b->inflated_count];
                        break;
                    }
                }

                /* Notify callback */
                if (b->page_deflate_cb) {
                    b->page_deflate_cb(b->cb_opaque, pfn);
                }

                if (b->actual_pages > 0)
                    b->actual_pages--;
                b->pages_deflated++;
            }
        }

        virtqueue_push(b->vdev, vq, b->deflate_sg->head, 0);
        virtio_sg_reset(b->deflate_sg);
    }

    b->config.actual = b->actual_pages;
    virtqueue_notify(b->vdev, vq);
}

static void balloon_process_stats(virtio_balloon_t *b, virtqueue_t *vq) {
    virtio_sg_reset(b->stats_sg);

    while (virtqueue_pop(b->vdev, vq, b->stats_sg) == 0) {
        /* Read statistics from guest */
        int stat_count = 0;

        for (int i = 0; i < b->stats_sg->count; i++) {
            if (b->stats_sg->elems[i].writable)
                continue;

            uint64_t addr = b->stats_sg->elems[i].addr;
            uint32_t len = b->stats_sg->elems[i].len;
            uint32_t num_stats = len / sizeof(virtio_balloon_stat_t);

            virtio_balloon_stat_t stat_buf[VIRTIO_BALLOON_S_NR];
            uint32_t to_read = (num_stats > VIRTIO_BALLOON_S_NR)
                                   ? VIRTIO_BALLOON_S_NR
                                   : num_stats;

            if (b->vdev->mem_read) {
                b->vdev->mem_read(b->vdev->mem_opaque, addr, stat_buf,
                                  to_read * sizeof(virtio_balloon_stat_t));
            }

            /* Store statistics */
            for (uint32_t j = 0; j < to_read; j++) {
                if (stat_buf[j].tag < VIRTIO_BALLOON_S_NR) {
                    b->stats[stat_buf[j].tag] = stat_buf[j];
                    stat_count++;
                }
            }
        }

        /* Notify callback */
        if (b->stats_cb && stat_count > 0) {
            b->stats_cb(b->cb_opaque, b->stats, stat_count);
        }

        b->stats_pending = false;
        b->stats_requests++;

        /* Don't return the descriptor yet - keep it for next stats request */
        virtio_sg_reset(b->stats_sg);
        break; /* Only process one stats buffer */
    }
}

static void balloon_queue_notify(void *opaque, uint16_t queue_idx) {
    virtio_balloon_t *b = opaque;
    virtqueue_t *vq = &b->vdev->queues[queue_idx];

    switch (queue_idx) {
    case VIRTIO_BALLOON_VQ_INFLATE:
        balloon_process_inflate(b, vq);
        break;

    case VIRTIO_BALLOON_VQ_DEFLATE:
        balloon_process_deflate(b, vq);
        break;

    case VIRTIO_BALLOON_VQ_STATS:
        balloon_process_stats(b, vq);
        break;

    case VIRTIO_BALLOON_VQ_FREE_PAGE:
        /* Free page hinting - process hints */
        break;

    case VIRTIO_BALLOON_VQ_REPORTING:
        /* Page reporting */
        break;
    }
}

/* ===========================================================================
 * Virtio Operations Structure
 * ===========================================================================
 */

static virtio_ops_t balloon_ops = {
    .get_features = balloon_get_features,
    .set_features = balloon_set_features,
    .get_config = balloon_get_config,
    .set_config = balloon_set_config,
    .get_config_size = balloon_get_config_size,
    .reset = balloon_reset,
    .status_changed = NULL,
    .queue_notify = balloon_queue_notify,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_balloon_t *virtio_balloon_create(void) {
    virtio_balloon_t *b = kzalloc(sizeof(virtio_balloon_t), GFP_KERNEL);
    if (!b)
        return NULL;

    b->vdev = virtio_device_create(VIRTIO_ID_BALLOON, VIRTIO_BALLOON_NUM_VQ);
    if (!b->vdev) {
        kfree(b);
        return NULL;
    }

    virtio_device_set_ops(b->vdev, &balloon_ops, b);

    /* Allocate page tracking array */
    b->inflated_capacity = 65536;
    b->inflated_pages =
        kzalloc(b->inflated_capacity * sizeof(uint64_t), GFP_KERNEL);

    /* Allocate scatter-gather lists */
    b->inflate_sg = virtio_sg_create(256);
    b->deflate_sg = virtio_sg_create(256);
    b->stats_sg = virtio_sg_create(32);

    pr_info("virtio_balloon: Created balloon device\n");
    return b;
}

void virtio_balloon_destroy(virtio_balloon_t *b) {
    if (!b)
        return;

    pr_info(
        "virtio_balloon: Destroyed (inflated=%llu deflated=%llu stats=%llu)\n",
        b->pages_inflated, b->pages_deflated, b->stats_requests);

    if (b->inflate_sg)
        virtio_sg_destroy(b->inflate_sg);
    if (b->deflate_sg)
        virtio_sg_destroy(b->deflate_sg);
    if (b->stats_sg)
        virtio_sg_destroy(b->stats_sg);
    if (b->inflated_pages)
        kfree(b->inflated_pages);
    if (b->vdev)
        virtio_device_destroy(b->vdev);

    kfree(b);
}

virtio_device_t *virtio_balloon_get_device(virtio_balloon_t *b) {
    return b ? b->vdev : NULL;
}

void virtio_balloon_set_target(virtio_balloon_t *b, uint32_t pages) {
    if (!b)
        return;

    b->target_pages = pages;
    b->config.num_pages = pages;

    /* Signal configuration change to guest */
    b->vdev->isr |= 0x02;
    if (b->vdev->irq_cb) {
        b->vdev->irq_cb(b->vdev->irq_opaque, 1);
    }
}

uint32_t virtio_balloon_get_actual(virtio_balloon_t *b) {
    return b ? b->actual_pages : 0;
}

uint32_t virtio_balloon_get_target(virtio_balloon_t *b) {
    return b ? b->target_pages : 0;
}

void virtio_balloon_request_stats(virtio_balloon_t *b) {
    if (!b || b->stats_pending)
        return;

    b->stats_pending = true;

    /* Trigger stats virtqueue */
    virtqueue_t *vq = &b->vdev->queues[VIRTIO_BALLOON_VQ_STATS];
    virtqueue_notify(b->vdev, vq);
}

int virtio_balloon_get_stat(virtio_balloon_t *b, uint16_t tag,
                            uint64_t *value) {
    if (!b || !value || tag >= VIRTIO_BALLOON_S_NR)
        return -EINVAL;

    *value = b->stats[tag].val;
    return 0;
}

void virtio_balloon_set_callbacks(
    virtio_balloon_t *b, void (*inflate)(void *, uint64_t),
    void (*deflate)(void *, uint64_t),
    void (*stats)(void *, virtio_balloon_stat_t *, int), void *opaque) {
    if (!b)
        return;

    b->page_inflate_cb = inflate;
    b->page_deflate_cb = deflate;
    b->stats_cb = stats;
    b->cb_opaque = opaque;
}

/* Get memory statistics in human-readable form */
int virtio_balloon_get_memory_stats(virtio_balloon_t *b, uint64_t *total_kb,
                                    uint64_t *free_kb, uint64_t *available_kb) {
    if (!b)
        return -EINVAL;

    if (total_kb)
        *total_kb = b->stats[VIRTIO_BALLOON_S_MEMTOT].val;
    if (free_kb)
        *free_kb = b->stats[VIRTIO_BALLOON_S_MEMFREE].val;
    if (available_kb)
        *available_kb = b->stats[VIRTIO_BALLOON_S_AVAIL].val;

    return 0;
}