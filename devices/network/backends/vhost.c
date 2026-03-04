/* ===========================================================================
 * QuantaVirt Hypervisor - vhost-net Backend
 * File: devices/network/backends/vhost.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * vhost-net kernel acceleration backend for virtio-net devices.
 *
 * Features:
 *   - Kernel-based virtqueue processing
 *   - Zero-copy packet handling
 *   - Reduced VM exits for networking
 *   - eventfd-based notifications
 *   - Multi-queue support
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* vhost device paths */
#define VHOST_NET_DEV "/dev/vhost-net"
#define VHOST_VSOCK_DEV "/dev/vhost-vsock"

/* vhost ioctl commands */
#define VHOST_VIRTIO 0xAF

#define VHOST_GET_FEATURES _IOR(VHOST_VIRTIO, 0x00, uint64_t)
#define VHOST_SET_FEATURES _IOW(VHOST_VIRTIO, 0x00, uint64_t)
#define VHOST_SET_OWNER _IO(VHOST_VIRTIO, 0x01)
#define VHOST_RESET_OWNER _IO(VHOST_VIRTIO, 0x02)
#define VHOST_SET_MEM_TABLE _IOW(VHOST_VIRTIO, 0x03, struct vhost_memory)
#define VHOST_SET_LOG_BASE _IOW(VHOST_VIRTIO, 0x04, uint64_t)
#define VHOST_SET_LOG_FD _IOW(VHOST_VIRTIO, 0x07, int)
#define VHOST_SET_VRING_NUM _IOW(VHOST_VIRTIO, 0x10, struct vhost_vring_state)
#define VHOST_SET_VRING_ADDR _IOW(VHOST_VIRTIO, 0x11, struct vhost_vring_addr)
#define VHOST_SET_VRING_BASE _IOW(VHOST_VIRTIO, 0x12, struct vhost_vring_state)
#define VHOST_GET_VRING_BASE _IOW(VHOST_VIRTIO, 0x12, struct vhost_vring_state)
#define VHOST_SET_VRING_KICK _IOW(VHOST_VIRTIO, 0x20, struct vhost_vring_file)
#define VHOST_SET_VRING_CALL _IOW(VHOST_VIRTIO, 0x21, struct vhost_vring_file)
#define VHOST_SET_VRING_ERR _IOW(VHOST_VIRTIO, 0x22, struct vhost_vring_file)
#define VHOST_NET_SET_BACKEND _IOW(VHOST_VIRTIO, 0x30, struct vhost_vring_file)

/* vhost features */
#define VHOST_F_LOG_ALL 26
#define VHOST_NET_F_VIRTIO_NET_HDR 27

/* virtio-net features for vhost */
#define VIRTIO_NET_F_MRG_RXBUF 15
#define VIRTIO_NET_F_CTRL_VQ 17
#define VIRTIO_NET_F_MQ 22
#define VIRTIO_F_VERSION_1 32
#define VIRTIO_F_IOMMU_PLATFORM 33
#define VIRTIO_F_RING_PACKED 34

/* Maximum queues and memory regions */
#define VHOST_MAX_QUEUES 16
#define VHOST_MAX_MEM_REGIONS 64

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* vhost memory region */
struct vhost_memory_region {
    uint64_t guest_phys_addr;
    uint64_t memory_size;
    uint64_t userspace_addr;
    uint64_t flags_padding;
};

/* vhost memory table */
struct vhost_memory {
    uint32_t nregions;
    uint32_t padding;
    struct vhost_memory_region regions[VHOST_MAX_MEM_REGIONS];
};

/* vhost vring state */
struct vhost_vring_state {
    uint32_t index;
    uint32_t num;
};

/* vhost vring address */
struct vhost_vring_addr {
    uint32_t index;
    uint32_t flags;
    uint64_t desc_user_addr;
    uint64_t used_user_addr;
    uint64_t avail_user_addr;
    uint64_t log_guest_addr;
};

/* vhost vring file */
struct vhost_vring_file {
    uint32_t index;
    int fd;
};

/* Queue state */
typedef struct vhost_queue {
    int kick_fd; /* eventfd for kicks from guest */
    int call_fd; /* eventfd for interrupts to guest */
    int err_fd;  /* eventfd for errors */
    bool enabled;
    uint16_t num; /* Queue size */
    uint64_t desc_addr;
    uint64_t avail_addr;
    uint64_t used_addr;
} vhost_queue_t;

/* vhost backend state */
typedef struct vhost_backend {
    int vhost_fd;               /* /dev/vhost-net fd */
    net_backend_t *tap_backend; /* Underlying TAP device */

    /* Features */
    uint64_t features;
    uint64_t acked_features;

    /* Queues */
    vhost_queue_t queues[VHOST_MAX_QUEUES];
    int num_queues;

    /* Memory table */
    struct vhost_memory *mem_table;
    int num_mem_regions;

    /* State */
    bool started;

} vhost_backend_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static int vhost_call(int fd, unsigned long request, void *arg) {
    int ret = ioctl(fd, request, arg);
    if (ret < 0) {
        pr_debug("vhost: ioctl %lx failed: %d\n", request, errno);
        return -errno;
    }
    return 0;
}

static int vhost_create_eventfd(void) {
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) {
        pr_err("vhost: Failed to create eventfd: %d\n", errno);
        return -errno;
    }
    return fd;
}

/* ===========================================================================
 * vhost Configuration
 * ===========================================================================
 */

static int vhost_set_owner(vhost_backend_t *vhost) {
    return vhost_call(vhost->vhost_fd, VHOST_SET_OWNER, NULL);
}

static int vhost_get_features(vhost_backend_t *vhost) {
    return vhost_call(vhost->vhost_fd, VHOST_GET_FEATURES, &vhost->features);
}

static int vhost_set_features(vhost_backend_t *vhost, uint64_t features) {
    int ret = vhost_call(vhost->vhost_fd, VHOST_SET_FEATURES, &features);
    if (ret == 0) {
        vhost->acked_features = features;
    }
    return ret;
}

static int vhost_set_mem_table(vhost_backend_t *vhost) {
    if (!vhost->mem_table || vhost->mem_table->nregions == 0) {
        return -EINVAL;
    }

    size_t size =
        sizeof(struct vhost_memory) +
        vhost->mem_table->nregions * sizeof(struct vhost_memory_region);

    return vhost_call(vhost->vhost_fd, VHOST_SET_MEM_TABLE, vhost->mem_table);
}

static int vhost_set_vring_num(vhost_backend_t *vhost, int idx, uint32_t num) {
    struct vhost_vring_state state = {
        .index = idx,
        .num = num,
    };
    return vhost_call(vhost->vhost_fd, VHOST_SET_VRING_NUM, &state);
}

static int vhost_set_vring_base(vhost_backend_t *vhost, int idx,
                                uint32_t base) {
    struct vhost_vring_state state = {
        .index = idx,
        .num = base,
    };
    return vhost_call(vhost->vhost_fd, VHOST_SET_VRING_BASE, &state);
}

static int vhost_set_vring_addr(vhost_backend_t *vhost, int idx, uint64_t desc,
                                uint64_t avail, uint64_t used) {
    struct vhost_vring_addr addr = {
        .index = idx,
        .flags = 0,
        .desc_user_addr = desc,
        .avail_user_addr = avail,
        .used_user_addr = used,
        .log_guest_addr = 0,
    };
    return vhost_call(vhost->vhost_fd, VHOST_SET_VRING_ADDR, &addr);
}

static int vhost_set_vring_kick(vhost_backend_t *vhost, int idx, int fd) {
    struct vhost_vring_file file = {
        .index = idx,
        .fd = fd,
    };
    return vhost_call(vhost->vhost_fd, VHOST_SET_VRING_KICK, &file);
}

static int vhost_set_vring_call(vhost_backend_t *vhost, int idx, int fd) {
    struct vhost_vring_file file = {
        .index = idx,
        .fd = fd,
    };
    return vhost_call(vhost->vhost_fd, VHOST_SET_VRING_CALL, &file);
}

static int vhost_set_backend(vhost_backend_t *vhost, int idx, int fd) {
    struct vhost_vring_file file = {
        .index = idx,
        .fd = fd,
    };
    return vhost_call(vhost->vhost_fd, VHOST_NET_SET_BACKEND, &file);
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int vhost_init(net_backend_t *backend, net_backend_config_t *config) {
    vhost_backend_t *vhost;
    int ret;

    vhost = kzalloc(sizeof(vhost_backend_t), GFP_KERNEL);
    if (!vhost)
        return -ENOMEM;

    backend->priv = vhost;

    /* Open vhost-net device */
    vhost->vhost_fd = open(VHOST_NET_DEV, O_RDWR);
    if (vhost->vhost_fd < 0) {
        pr_err("vhost: Failed to open %s: %d\n", VHOST_NET_DEV, errno);
        ret = -errno;
        goto err_free;
    }

    /* Set owner */
    ret = vhost_set_owner(vhost);
    if (ret < 0) {
        goto err_close;
    }

    /* Get features */
    ret = vhost_get_features(vhost);
    if (ret < 0) {
        goto err_close;
    }

    pr_debug("vhost: Available features: 0x%llx\n", vhost->features);

    /* Create underlying TAP backend */
    vhost->tap_backend = net_backend_tap_create();
    if (!vhost->tap_backend) {
        ret = -ENOMEM;
        goto err_close;
    }

    /* Configure TAP with vnet header */
    net_backend_config_t tap_config = *config;
    tap_config.flags |= NET_BACKEND_F_VNET_HDR;
    tap_config.tap_fd = -1;

    ret = net_backend_init(vhost->tap_backend, &tap_config);
    if (ret < 0) {
        goto err_tap;
    }

    /* Allocate memory table */
    vhost->mem_table =
        kzalloc(sizeof(struct vhost_memory) +
                    VHOST_MAX_MEM_REGIONS * sizeof(struct vhost_memory_region),
                GFP_KERNEL);
    if (!vhost->mem_table) {
        ret = -ENOMEM;
        goto err_tap_cleanup;
    }

    /* Initialize queues */
    vhost->num_queues = config->num_queues > 0 ? config->num_queues * 2 : 2;
    if (vhost->num_queues > VHOST_MAX_QUEUES) {
        vhost->num_queues = VHOST_MAX_QUEUES;
    }

    for (int i = 0; i < vhost->num_queues; i++) {
        vhost->queues[i].kick_fd = -1;
        vhost->queues[i].call_fd = -1;
        vhost->queues[i].err_fd = -1;
        vhost->queues[i].enabled = false;
    }

    backend->link_up = true;
    backend->flags |= NET_BACKEND_F_VNET_HDR | NET_BACKEND_F_MULTIQUEUE;
    strncpy(backend->name, vhost->tap_backend->name, sizeof(backend->name));

    pr_info("vhost: Created vhost-net backend (queues=%d)\n",
            vhost->num_queues / 2);

    return 0;

err_tap_cleanup:
    net_backend_destroy(vhost->tap_backend);
err_tap:
    if (vhost->tap_backend)
        kfree(vhost->tap_backend);
err_close:
    close(vhost->vhost_fd);
err_free:
    kfree(vhost);
    return ret;
}

static void vhost_cleanup(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;

    if (!vhost)
        return;

    /* Stop vhost */
    for (int i = 0; i < vhost->num_queues; i++) {
        if (vhost->queues[i].enabled) {
            vhost_set_backend(vhost, i, -1);
        }
        if (vhost->queues[i].kick_fd >= 0)
            close(vhost->queues[i].kick_fd);
        if (vhost->queues[i].call_fd >= 0)
            close(vhost->queues[i].call_fd);
        if (vhost->queues[i].err_fd >= 0)
            close(vhost->queues[i].err_fd);
    }

    /* Destroy TAP backend */
    if (vhost->tap_backend) {
        net_backend_destroy(vhost->tap_backend);
    }

    /* Free memory table */
    if (vhost->mem_table)
        kfree(vhost->mem_table);

    /* Close vhost device */
    close(vhost->vhost_fd);

    kfree(vhost);
    backend->priv = NULL;

    pr_info("vhost: Destroyed vhost-net backend\n");
}

static int vhost_reset(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;

    /* Stop all queues */
    for (int i = 0; i < vhost->num_queues; i++) {
        if (vhost->queues[i].enabled) {
            vhost_set_backend(vhost, i, -1);
            vhost->queues[i].enabled = false;
        }
    }

    vhost->started = false;
    memset(&backend->stats, 0, sizeof(backend->stats));

    return 0;
}

static int vhost_send(net_backend_t *backend, net_packet_t *pkt) {
    vhost_backend_t *vhost = backend->priv;

    /* Direct send through TAP when not using vhost queues */
    if (!vhost->started && vhost->tap_backend) {
        return net_backend_send(vhost->tap_backend, pkt);
    }

    /* When vhost is active, packets go through virtqueues */
    return -EBUSY;
}

static int vhost_receive(net_backend_t *backend, net_packet_t *pkt) {
    vhost_backend_t *vhost = backend->priv;

    /* Direct receive from TAP when not using vhost queues */
    if (!vhost->started && vhost->tap_backend) {
        return net_backend_receive(vhost->tap_backend, pkt);
    }

    return -EAGAIN;
}

static int vhost_poll(net_backend_t *backend, int timeout_ms) {
    vhost_backend_t *vhost = backend->priv;

    if (vhost->tap_backend) {
        return net_backend_poll(vhost->tap_backend, timeout_ms);
    }

    return -ENODEV;
}

static int vhost_get_fd(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;

    if (vhost->tap_backend) {
        return net_backend_get_fd(vhost->tap_backend);
    }

    return -1;
}

static int vhost_get_stats(net_backend_t *backend, net_backend_stats_t *stats) {
    vhost_backend_t *vhost = backend->priv;

    /* Get stats from TAP */
    if (vhost->tap_backend) {
        return net_backend_get_stats(vhost->tap_backend, stats);
    }

    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void vhost_reset_stats(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;

    if (vhost->tap_backend) {
        net_backend_reset_stats(vhost->tap_backend);
    }

    memset(&backend->stats, 0, sizeof(backend->stats));
}

/* ===========================================================================
 * Backend Operations Table
 * ===========================================================================
 */

static const net_backend_ops_t vhost_ops = {
    .init = vhost_init,
    .cleanup = vhost_cleanup,
    .reset = vhost_reset,
    .send = vhost_send,
    .receive = vhost_receive,
    .poll = vhost_poll,
    .get_fd = vhost_get_fd,
    .get_stats = vhost_get_stats,
    .reset_stats = vhost_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

net_backend_t *net_backend_vhost_create(void) {
    net_backend_t *backend;

    backend = kzalloc(sizeof(net_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = NET_BACKEND_VHOST;
    backend->ops = &vhost_ops;
    backend->mtu = NET_BACKEND_MTU_DEFAULT;

    return backend;
}

/* vhost-specific API */
int net_backend_vhost_set_mem_table(net_backend_t *backend,
                                    uint64_t *guest_addrs, uint64_t *host_addrs,
                                    uint64_t *sizes, int count) {
    vhost_backend_t *vhost = backend->priv;

    if (!vhost || count > VHOST_MAX_MEM_REGIONS)
        return -EINVAL;

    vhost->mem_table->nregions = count;
    for (int i = 0; i < count; i++) {
        vhost->mem_table->regions[i].guest_phys_addr = guest_addrs[i];
        vhost->mem_table->regions[i].userspace_addr = host_addrs[i];
        vhost->mem_table->regions[i].memory_size = sizes[i];
    }

    return vhost_set_mem_table(vhost);
}

int net_backend_vhost_set_vring(net_backend_t *backend, int idx, uint16_t num,
                                uint64_t desc, uint64_t avail, uint64_t used,
                                int kick_fd, int call_fd) {
    vhost_backend_t *vhost = backend->priv;
    int ret;

    if (!vhost || idx >= vhost->num_queues)
        return -EINVAL;

    ret = vhost_set_vring_num(vhost, idx, num);
    if (ret < 0)
        return ret;

    ret = vhost_set_vring_base(vhost, idx, 0);
    if (ret < 0)
        return ret;

    ret = vhost_set_vring_addr(vhost, idx, desc, avail, used);
    if (ret < 0)
        return ret;

    ret = vhost_set_vring_kick(vhost, idx, kick_fd);
    if (ret < 0)
        return ret;

    ret = vhost_set_vring_call(vhost, idx, call_fd);
    if (ret < 0)
        return ret;

    vhost->queues[idx].num = num;
    vhost->queues[idx].desc_addr = desc;
    vhost->queues[idx].avail_addr = avail;
    vhost->queues[idx].used_addr = used;
    vhost->queues[idx].kick_fd = kick_fd;
    vhost->queues[idx].call_fd = call_fd;

    return 0;
}

int net_backend_vhost_start(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;
    int tap_fd;
    int ret;

    if (!vhost || !vhost->tap_backend)
        return -EINVAL;

    tap_fd = net_backend_get_fd(vhost->tap_backend);
    if (tap_fd < 0)
        return -ENODEV;

    /* Connect vrings to TAP backend */
    for (int i = 0; i < vhost->num_queues; i++) {
        if (vhost->queues[i].num > 0) {
            ret = vhost_set_backend(vhost, i, tap_fd);
            if (ret < 0) {
                pr_err("vhost: Failed to set backend for queue %d\n", i);
                continue;
            }
            vhost->queues[i].enabled = true;
        }
    }

    vhost->started = true;
    pr_info("vhost: Started vhost-net processing\n");

    return 0;
}

int net_backend_vhost_stop(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;

    if (!vhost)
        return -EINVAL;

    for (int i = 0; i < vhost->num_queues; i++) {
        if (vhost->queues[i].enabled) {
            vhost_set_backend(vhost, i, -1);
            vhost->queues[i].enabled = false;
        }
    }

    vhost->started = false;
    pr_info("vhost: Stopped vhost-net processing\n");

    return 0;
}

uint64_t net_backend_vhost_get_features(net_backend_t *backend) {
    vhost_backend_t *vhost = backend->priv;
    return vhost ? vhost->features : 0;
}

int net_backend_vhost_set_features(net_backend_t *backend, uint64_t features) {
    vhost_backend_t *vhost = backend->priv;

    if (!vhost)
        return -EINVAL;

    return vhost_set_features(vhost, features);
}