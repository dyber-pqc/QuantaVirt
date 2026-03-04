/* ===========================================================================
 * QuantaVirt Hypervisor - TAP Network Backend
 * File: devices/network/backends/tap.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Linux TAP device backend for VM networking.
 *
 * Features:
 *   - TAP device creation and management
 *   - virtio-net header support (vnet_hdr)
 *   - Offload support (TSO, UFO, checksum)
 *   - Multi-queue TAP (TUNSETIFF with IFF_MULTI_QUEUE)
 *   - Script execution for setup/teardown
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* TAP ioctl definitions */
#ifndef TUNSETIFF
#define TUNSETIFF 0x400454CA
#endif
#ifndef TUNSETOFFLOAD
#define TUNSETOFFLOAD 0x400454D0
#endif
#ifndef TUNSETVNETHDRSZ
#define TUNSETVNETHDRSZ 0x400454D8
#endif
#ifndef TUNSETQUEUE
#define TUNSETQUEUE 0x400454D9
#endif
#ifndef TUNGETFEATURES
#define TUNGETFEATURES 0x800454CF
#endif
#ifndef TUNSETSNDBUF
#define TUNSETSNDBUF 0x400454D4
#endif

/* TAP flags */
#define IFF_TUN 0x0001
#define IFF_TAP 0x0002
#define IFF_NO_PI 0x1000
#define IFF_ONE_QUEUE 0x2000
#define IFF_VNET_HDR 0x4000
#define IFF_MULTI_QUEUE 0x0100
#define IFF_ATTACH_QUEUE 0x0200
#define IFF_DETACH_QUEUE 0x0400

/* Offload flags */
#define TUN_F_CSUM 0x01
#define TUN_F_TSO4 0x02
#define TUN_F_TSO6 0x04
#define TUN_F_TSO_ECN 0x08
#define TUN_F_UFO 0x10

/* TAP device path */
#define TAP_DEV_PATH "/dev/net/tun"

/* Maximum queues */
#define TAP_MAX_QUEUES 16

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct tap_queue {
    int fd;
    bool enabled;
} tap_queue_t;

typedef struct tap_backend {
    char ifname[64];
    tap_queue_t queues[TAP_MAX_QUEUES];
    int num_queues;
    bool multi_queue;
    bool vnet_hdr;
    size_t vnet_hdr_sz;
    uint32_t offloads;

    /* Scripts */
    char script[256];
    char downscript[256];

    /* Receive buffer */
    uint8_t *rx_buf;
    size_t rx_buf_size;

} tap_backend_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static int tap_run_script(const char *script, const char *ifname) {
    char cmd[512];
    int ret;

    if (!script || !script[0])
        return 0;

    snprintf(cmd, sizeof(cmd), "%s %s", script, ifname);
    ret = system(cmd);

    if (ret != 0) {
        pr_warn("tap: Script '%s' returned %d\n", script, ret);
    }

    return ret;
}

static int tap_set_offload(int fd, uint32_t offloads) {
    unsigned int tun_offloads = 0;

    if (offloads & NET_BACKEND_F_CSUM)
        tun_offloads |= TUN_F_CSUM;
    if (offloads & NET_BACKEND_F_TSO)
        tun_offloads |= TUN_F_TSO4 | TUN_F_TSO6;
    if (offloads & NET_BACKEND_F_UFO)
        tun_offloads |= TUN_F_UFO;

    if (ioctl(fd, TUNSETOFFLOAD, tun_offloads) < 0) {
        pr_warn("tap: Failed to set offloads: %d\n", errno);
        return -errno;
    }

    return 0;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int tap_init(net_backend_t *backend, net_backend_config_t *config) {
    tap_backend_t *tap;
    struct ifreq ifr;
    int fd, ret;
    unsigned int features;

    tap = kzalloc(sizeof(tap_backend_t), GFP_KERNEL);
    if (!tap)
        return -ENOMEM;

    backend->priv = tap;

    /* Copy configuration */
    if (config->tap_name[0]) {
        strncpy(tap->ifname, config->tap_name, sizeof(tap->ifname) - 1);
    }
    strncpy(tap->script, config->tap_script, sizeof(tap->script) - 1);
    strncpy(tap->downscript, config->tap_downscript,
            sizeof(tap->downscript) - 1);

    tap->num_queues = config->num_queues > 0 ? config->num_queues : 1;
    if (tap->num_queues > TAP_MAX_QUEUES) {
        tap->num_queues = TAP_MAX_QUEUES;
    }

    /* Use provided fd or open new one */
    if (config->tap_fd >= 0) {
        fd = config->tap_fd;
    } else {
        fd = open(TAP_DEV_PATH, O_RDWR);
        if (fd < 0) {
            pr_err("tap: Failed to open %s: %d\n", TAP_DEV_PATH, errno);
            ret = -errno;
            goto err_free;
        }
    }

    /* Get TAP features */
    if (ioctl(fd, TUNGETFEATURES, &features) < 0) {
        features = 0;
    }

    /* Configure TAP interface */
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;

    /* Enable vnet header if supported and requested */
    if ((features & IFF_VNET_HDR) && (config->flags & NET_BACKEND_F_VNET_HDR)) {
        ifr.ifr_flags |= IFF_VNET_HDR;
        tap->vnet_hdr = true;
        tap->vnet_hdr_sz = sizeof(virtio_net_hdr_t);
    }

    /* Enable multi-queue if supported */
    if ((features & IFF_MULTI_QUEUE) && tap->num_queues > 1) {
        ifr.ifr_flags |= IFF_MULTI_QUEUE;
        tap->multi_queue = true;
    }

    if (tap->ifname[0]) {
        strncpy(ifr.ifr_name, tap->ifname, IFNAMSIZ - 1);
    }

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        pr_err("tap: TUNSETIFF failed: %d\n", errno);
        ret = -errno;
        goto err_close;
    }

    /* Save interface name */
    strncpy(tap->ifname, ifr.ifr_name, sizeof(tap->ifname) - 1);
    strncpy(backend->name, tap->ifname, sizeof(backend->name) - 1);

    /* Set vnet header size */
    if (tap->vnet_hdr) {
        if (ioctl(fd, TUNSETVNETHDRSZ, &tap->vnet_hdr_sz) < 0) {
            pr_warn("tap: Failed to set vnet header size\n");
        }
    }

    /* Store first queue fd */
    tap->queues[0].fd = fd;
    tap->queues[0].enabled = true;

    /* Create additional queues if multi-queue */
    if (tap->multi_queue && tap->num_queues > 1) {
        for (int i = 1; i < tap->num_queues; i++) {
            int qfd = open(TAP_DEV_PATH, O_RDWR);
            if (qfd < 0) {
                pr_warn("tap: Failed to open queue %d\n", i);
                continue;
            }

            memset(&ifr, 0, sizeof(ifr));
            ifr.ifr_flags = IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE;
            if (tap->vnet_hdr)
                ifr.ifr_flags |= IFF_VNET_HDR;
            strncpy(ifr.ifr_name, tap->ifname, IFNAMSIZ - 1);

            if (ioctl(qfd, TUNSETIFF, &ifr) < 0) {
                close(qfd);
                continue;
            }

            tap->queues[i].fd = qfd;
            tap->queues[i].enabled = true;
        }
    }

    /* Set offloads */
    if (config->flags &
        (NET_BACKEND_F_CSUM | NET_BACKEND_F_TSO | NET_BACKEND_F_UFO)) {
        tap_set_offload(fd, config->flags);
        tap->offloads = config->flags & (NET_BACKEND_F_CSUM |
                                         NET_BACKEND_F_TSO | NET_BACKEND_F_UFO);
    }

    /* Allocate receive buffer */
    tap->rx_buf_size = NET_BACKEND_MAX_PACKET + tap->vnet_hdr_sz;
    tap->rx_buf = kmalloc(tap->rx_buf_size, GFP_KERNEL);
    if (!tap->rx_buf) {
        ret = -ENOMEM;
        goto err_close_queues;
    }

    /* Run setup script */
    tap_run_script(tap->script, tap->ifname);

    /* Set non-blocking */
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    backend->link_up = true;
    backend->flags |= NET_BACKEND_F_POLLING;
    if (tap->vnet_hdr)
        backend->flags |= NET_BACKEND_F_VNET_HDR;

    pr_info("tap: Created interface %s (queues=%d vnet_hdr=%d)\n", tap->ifname,
            tap->num_queues, tap->vnet_hdr);

    return 0;

err_close_queues:
    for (int i = 1; i < tap->num_queues; i++) {
        if (tap->queues[i].fd >= 0)
            close(tap->queues[i].fd);
    }
err_close:
    if (config->tap_fd < 0)
        close(fd);
err_free:
    kfree(tap);
    return ret;
}

static void tap_cleanup(net_backend_t *backend) {
    tap_backend_t *tap = backend->priv;

    if (!tap)
        return;

    /* Run teardown script */
    tap_run_script(tap->downscript, tap->ifname);

    /* Close all queue fds */
    for (int i = 0; i < tap->num_queues; i++) {
        if (tap->queues[i].fd >= 0) {
            close(tap->queues[i].fd);
        }
    }

    if (tap->rx_buf)
        kfree(tap->rx_buf);

    pr_info("tap: Destroyed interface %s\n", tap->ifname);

    kfree(tap);
    backend->priv = NULL;
}

static int tap_reset(net_backend_t *backend) {
    tap_backend_t *tap = backend->priv;

    /* Reset statistics */
    memset(&backend->stats, 0, sizeof(backend->stats));

    return 0;
}

static int tap_send(net_backend_t *backend, net_packet_t *pkt) {
    tap_backend_t *tap = backend->priv;
    struct iovec iov[2];
    int iovcnt = 0;
    ssize_t ret;
    int queue_idx = pkt->queue_idx % tap->num_queues;
    int fd = tap->queues[queue_idx].fd;

    if (fd < 0)
        return -ENODEV;

    /* Add vnet header if enabled */
    virtio_net_hdr_t vhdr;
    if (tap->vnet_hdr) {
        memset(&vhdr, 0, sizeof(vhdr));

        if (pkt->flags & NET_PKT_F_CSUM) {
            vhdr.flags = 1; /* VIRTIO_NET_HDR_F_NEEDS_CSUM */
            vhdr.csum_start = pkt->csum_start;
            vhdr.csum_offset = pkt->csum_offset;
        }

        if (pkt->flags & NET_PKT_F_GSO) {
            if (pkt->flags & NET_PKT_F_TSO4) {
                vhdr.gso_type = 1; /* VIRTIO_NET_HDR_GSO_TCPV4 */
            } else if (pkt->flags & NET_PKT_F_TSO6) {
                vhdr.gso_type = 4; /* VIRTIO_NET_HDR_GSO_TCPV6 */
            } else if (pkt->flags & NET_PKT_F_UFO) {
                vhdr.gso_type = 3; /* VIRTIO_NET_HDR_GSO_UDP */
            }
            vhdr.hdr_len = pkt->hdr_len;
            vhdr.gso_size = pkt->gso_size;
            if (pkt->flags & NET_PKT_F_ECN) {
                vhdr.gso_type |= 0x80; /* VIRTIO_NET_HDR_GSO_ECN */
            }
        }

        iov[iovcnt].iov_base = &vhdr;
        iov[iovcnt].iov_len = tap->vnet_hdr_sz;
        iovcnt++;
    }

    iov[iovcnt].iov_base = pkt->data;
    iov[iovcnt].iov_len = pkt->len;
    iovcnt++;

    ret = writev(fd, iov, iovcnt);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return -EAGAIN;
        }
        backend->stats.tx_errors++;
        return -errno;
    }

    backend->stats.tx_packets++;
    backend->stats.tx_bytes += pkt->len;

    return 0;
}

static int tap_receive(net_backend_t *backend, net_packet_t *pkt) {
    tap_backend_t *tap = backend->priv;
    ssize_t ret;
    int queue_idx = pkt->queue_idx % tap->num_queues;
    int fd = tap->queues[queue_idx].fd;

    if (fd < 0)
        return -ENODEV;

    ret = read(fd, tap->rx_buf, tap->rx_buf_size);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return -EAGAIN;
        }
        backend->stats.rx_errors++;
        return -errno;
    }

    if (ret == 0)
        return -EAGAIN;

    /* Process vnet header if enabled */
    uint8_t *data = tap->rx_buf;
    size_t len = ret;

    if (tap->vnet_hdr) {
        if (len < tap->vnet_hdr_sz) {
            backend->stats.rx_errors++;
            return -EINVAL;
        }

        virtio_net_hdr_t *vhdr = (virtio_net_hdr_t *)data;

        pkt->flags = 0;
        if (vhdr->flags & 1) { /* NEEDS_CSUM */
            pkt->flags |= NET_PKT_F_CSUM;
            pkt->csum_start = vhdr->csum_start;
            pkt->csum_offset = vhdr->csum_offset;
        }

        if (vhdr->gso_type != 0) {
            pkt->flags |= NET_PKT_F_GSO;
            pkt->hdr_len = vhdr->hdr_len;
            pkt->gso_size = vhdr->gso_size;

            uint8_t gso = vhdr->gso_type & ~0x80;
            if (gso == 1)
                pkt->flags |= NET_PKT_F_TSO4;
            else if (gso == 4)
                pkt->flags |= NET_PKT_F_TSO6;
            else if (gso == 3)
                pkt->flags |= NET_PKT_F_UFO;

            if (vhdr->gso_type & 0x80)
                pkt->flags |= NET_PKT_F_ECN;
        }

        data += tap->vnet_hdr_sz;
        len -= tap->vnet_hdr_sz;
    }

    /* Copy to packet buffer */
    if (len > pkt->capacity) {
        backend->stats.rx_dropped++;
        return -ENOSPC;
    }

    memcpy(pkt->data, data, len);
    pkt->len = len;

    backend->stats.rx_packets++;
    backend->stats.rx_bytes += len;

    return len;
}

static int tap_poll(net_backend_t *backend, int timeout_ms) {
    tap_backend_t *tap = backend->priv;
    struct pollfd pfd;

    pfd.fd = tap->queues[0].fd;
    pfd.events = POLLIN;

    return poll(&pfd, 1, timeout_ms);
}

static int tap_get_fd(net_backend_t *backend) {
    tap_backend_t *tap = backend->priv;
    return tap->queues[0].fd;
}

static int tap_set_mac(net_backend_t *backend, const uint8_t *mac) {
    tap_backend_t *tap = backend->priv;
    struct ifreq ifr;
    int sock;

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0)
        return -errno;

    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, tap->ifname, IFNAMSIZ - 1);
    memcpy(ifr.ifr_hwaddr.sa_data, mac, NET_BACKEND_MAC_LEN);
    ifr.ifr_hwaddr.sa_family = 1; /* ARPHRD_ETHER */

    if (ioctl(sock, SIOCSIFHWADDR, &ifr) < 0) {
        close(sock);
        return -errno;
    }

    close(sock);
    memcpy(backend->mac, mac, NET_BACKEND_MAC_LEN);
    return 0;
}

static int tap_set_mtu(net_backend_t *backend, uint32_t mtu) {
    tap_backend_t *tap = backend->priv;
    struct ifreq ifr;
    int sock;

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0)
        return -errno;

    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, tap->ifname, IFNAMSIZ - 1);
    ifr.ifr_mtu = mtu;

    if (ioctl(sock, SIOCSIFMTU, &ifr) < 0) {
        close(sock);
        return -errno;
    }

    close(sock);
    backend->mtu = mtu;
    return 0;
}

static int tap_set_offloads(net_backend_t *backend, uint32_t offloads) {
    tap_backend_t *tap = backend->priv;

    for (int i = 0; i < tap->num_queues; i++) {
        if (tap->queues[i].fd >= 0) {
            tap_set_offload(tap->queues[i].fd, offloads);
        }
    }

    tap->offloads = offloads;
    backend->offloads = offloads;
    return 0;
}

static int tap_set_vnet_hdr(net_backend_t *backend, bool enable) {
    /* Cannot change after init */
    return -EINVAL;
}

static int tap_get_queue_fd(net_backend_t *backend, int queue) {
    tap_backend_t *tap = backend->priv;

    if (queue < 0 || queue >= tap->num_queues)
        return -EINVAL;
    return tap->queues[queue].fd;
}

static int tap_get_link_status(net_backend_t *backend) {
    return backend->link_up ? 1 : 0;
}

static int tap_set_link_status(net_backend_t *backend, bool up) {
    tap_backend_t *tap = backend->priv;
    struct ifreq ifr;
    int sock;

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0)
        return -errno;

    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, tap->ifname, IFNAMSIZ - 1);

    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
        close(sock);
        return -errno;
    }

    if (up) {
        ifr.ifr_flags |= IFF_UP;
    } else {
        ifr.ifr_flags &= ~IFF_UP;
    }

    if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) {
        close(sock);
        return -errno;
    }

    close(sock);
    backend->link_up = up;
    return 0;
}

static int tap_get_stats(net_backend_t *backend, net_backend_stats_t *stats) {
    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void tap_reset_stats(net_backend_t *backend) {
    memset(&backend->stats, 0, sizeof(backend->stats));
}

/* ===========================================================================
 * Backend Operations Table
 * ===========================================================================
 */

static const net_backend_ops_t tap_ops = {
    .init = tap_init,
    .cleanup = tap_cleanup,
    .reset = tap_reset,
    .send = tap_send,
    .receive = tap_receive,
    .poll = tap_poll,
    .get_fd = tap_get_fd,
    .set_mac = tap_set_mac,
    .set_mtu = tap_set_mtu,
    .set_offloads = tap_set_offloads,
    .set_vnet_hdr = tap_set_vnet_hdr,
    .get_queue_fd = tap_get_queue_fd,
    .get_link_status = tap_get_link_status,
    .set_link_status = tap_set_link_status,
    .get_stats = tap_get_stats,
    .reset_stats = tap_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

net_backend_t *net_backend_tap_create(void) {
    net_backend_t *backend;

    backend = kzalloc(sizeof(net_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = NET_BACKEND_TAP;
    backend->ops = &tap_ops;
    backend->mtu = NET_BACKEND_MTU_DEFAULT;

    return backend;
}