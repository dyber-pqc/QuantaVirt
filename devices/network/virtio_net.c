/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Network Device Emulation
 * File: devices/network/virtio_net.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO Network Device (virtio-net) emulation.
 *
 * Features:
 *   - VirtIO 1.0+ modern device
 *   - Multi-queue support (MQ)
 *   - Hardware offloads (checksum, TSO, UFO)
 *   - Mergeable receive buffers
 *   - Control virtqueue for configuration
 *   - VLAN filtering
 *   - MAC address filtering
 *   - RSS support
 * ===========================================================================
 */

#include "backends/backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

#include <stddef.h>
#include <string.h>

/* Forward declaration for random bytes */
extern int get_random_bytes(void *buf, size_t len);

/* ===========================================================================
 * VirtIO Constants
 * ===========================================================================
 */

/* Device ID */
#define VIRTIO_ID_NET 1

/* PCI IDs */
#define VIRTIO_PCI_VENDOR 0x1AF4
#define VIRTIO_PCI_DEVICE_NET 0x1000        /* Legacy */
#define VIRTIO_PCI_DEVICE_NET_MODERN 0x1041 /* Modern */

/* VirtIO Status */
#define VIRTIO_STATUS_ACK 0x01
#define VIRTIO_STATUS_DRIVER 0x02
#define VIRTIO_STATUS_DRIVER_OK 0x04
#define VIRTIO_STATUS_FEATURES_OK 0x08
#define VIRTIO_STATUS_FAILED 0x80

/* Generic Features */
#define VIRTIO_F_RING_INDIRECT_DESC (1ULL << 28)
#define VIRTIO_F_RING_EVENT_IDX (1ULL << 29)
#define VIRTIO_F_VERSION_1 (1ULL << 32)
#define VIRTIO_F_ACCESS_PLATFORM (1ULL << 33)
#define VIRTIO_F_RING_PACKED (1ULL << 34)

/* Network Features */
#define VIRTIO_NET_F_CSUM (1ULL << 0)
#define VIRTIO_NET_F_GUEST_CSUM (1ULL << 1)
#define VIRTIO_NET_F_CTRL_GUEST_OFFLOADS (1ULL << 2)
#define VIRTIO_NET_F_MTU (1ULL << 3)
#define VIRTIO_NET_F_MAC (1ULL << 5)
#define VIRTIO_NET_F_GSO (1ULL << 6)
#define VIRTIO_NET_F_GUEST_TSO4 (1ULL << 7)
#define VIRTIO_NET_F_GUEST_TSO6 (1ULL << 8)
#define VIRTIO_NET_F_GUEST_ECN (1ULL << 9)
#define VIRTIO_NET_F_GUEST_UFO (1ULL << 10)
#define VIRTIO_NET_F_HOST_TSO4 (1ULL << 11)
#define VIRTIO_NET_F_HOST_TSO6 (1ULL << 12)
#define VIRTIO_NET_F_HOST_ECN (1ULL << 13)
#define VIRTIO_NET_F_HOST_UFO (1ULL << 14)
#define VIRTIO_NET_F_MRG_RXBUF (1ULL << 15)
#define VIRTIO_NET_F_STATUS (1ULL << 16)
#define VIRTIO_NET_F_CTRL_VQ (1ULL << 17)
#define VIRTIO_NET_F_CTRL_RX (1ULL << 18)
#define VIRTIO_NET_F_CTRL_VLAN (1ULL << 19)
#define VIRTIO_NET_F_CTRL_RX_EXTRA (1ULL << 20)
#define VIRTIO_NET_F_GUEST_ANNOUNCE (1ULL << 21)
#define VIRTIO_NET_F_MQ (1ULL << 22)
#define VIRTIO_NET_F_CTRL_MAC_ADDR (1ULL << 23)
#define VIRTIO_NET_F_RSS (1ULL << 60)
#define VIRTIO_NET_F_HASH_REPORT (1ULL << 61)
#define VIRTIO_NET_F_GUEST_HDRLEN (1ULL << 59)

/* Default features */
#define VIRTIO_NET_FEATURES_DEFAULT                                            \
    (VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_MAC |          \
     VIRTIO_NET_F_GUEST_TSO4 | VIRTIO_NET_F_GUEST_TSO6 |                       \
     VIRTIO_NET_F_GUEST_UFO | VIRTIO_NET_F_HOST_TSO4 |                         \
     VIRTIO_NET_F_HOST_TSO6 | VIRTIO_NET_F_HOST_UFO | VIRTIO_NET_F_MRG_RXBUF | \
     VIRTIO_NET_F_STATUS | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_CTRL_RX |       \
     VIRTIO_NET_F_CTRL_VLAN | VIRTIO_NET_F_MQ | VIRTIO_NET_F_CTRL_MAC_ADDR |   \
     VIRTIO_F_VERSION_1)

/* Virtqueue indices */
#define VIRTIO_NET_RX_QUEUE 0
#define VIRTIO_NET_TX_QUEUE 1
#define VIRTIO_NET_CTRL_QUEUE 2

/* Max queues (pairs * 2 + ctrl) */
#define VIRTIO_NET_MAX_QUEUES 17
#define VIRTIO_NET_MAX_QUEUE_PAIRS 8

/* ===========================================================================
 * Virtqueue Structures
 * ===========================================================================
 */

/* Descriptor */
typedef struct virtq_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} __attribute__((packed)) virtq_desc_t;

#define VIRTQ_DESC_F_NEXT 1
#define VIRTQ_DESC_F_WRITE 2
#define VIRTQ_DESC_F_INDIRECT 4

/* Available ring */
typedef struct virtq_avail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[];
} __attribute__((packed)) virtq_avail_t;

#define VIRTQ_AVAIL_F_NO_INTERRUPT 1

/* Used ring element */
typedef struct virtq_used_elem {
    uint32_t id;
    uint32_t len;
} __attribute__((packed)) virtq_used_elem_t;

/* Used ring */
typedef struct virtq_used {
    uint16_t flags;
    uint16_t idx;
    virtq_used_elem_t ring[];
} __attribute__((packed)) virtq_used_t;

#define VIRTQ_USED_F_NO_NOTIFY 1

/* Virtqueue state */
typedef struct virtqueue {
    uint32_t num;        /* Queue size */
    uint64_t desc_addr;  /* Descriptor table GPA */
    uint64_t avail_addr; /* Available ring GPA */
    uint64_t used_addr;  /* Used ring GPA */
    uint16_t last_avail_idx;
    uint16_t last_used_idx;
    bool enabled;
    int notify_fd; /* eventfd for notifications */
} virtqueue_t;

/* ===========================================================================
 * Network Header
 * ===========================================================================
 * NOTE: virtio_net_hdr / virtio_net_hdr_t is already defined in
 * backends/backend.h.  We reuse that definition rather than redefining
 * the struct here to avoid "redefinition of 'struct virtio_net_hdr'".
 * ===========================================================================
 */

/* Header flags */
#define VIRTIO_NET_HDR_F_NEEDS_CSUM 1
#define VIRTIO_NET_HDR_F_DATA_VALID 2

/* GSO types */
#define VIRTIO_NET_HDR_GSO_NONE 0
#define VIRTIO_NET_HDR_GSO_TCPV4 1
#define VIRTIO_NET_HDR_GSO_UDP 3
#define VIRTIO_NET_HDR_GSO_TCPV6 4
#define VIRTIO_NET_HDR_GSO_ECN 0x80

/* ===========================================================================
 * Control Commands
 * ===========================================================================
 */

/* Control virtqueue classes */
#define VIRTIO_NET_CTRL_RX 0
#define VIRTIO_NET_CTRL_MAC 1
#define VIRTIO_NET_CTRL_VLAN 2
#define VIRTIO_NET_CTRL_ANNOUNCE 3
#define VIRTIO_NET_CTRL_MQ 4
#define VIRTIO_NET_CTRL_GUEST_OFFLOADS 5

/* RX mode commands */
#define VIRTIO_NET_CTRL_RX_PROMISC 0
#define VIRTIO_NET_CTRL_RX_ALLMULTI 1

/* MAC commands */
#define VIRTIO_NET_CTRL_MAC_TABLE_SET 0
#define VIRTIO_NET_CTRL_MAC_ADDR_SET 1

/* VLAN commands */
#define VIRTIO_NET_CTRL_VLAN_ADD 0
#define VIRTIO_NET_CTRL_VLAN_DEL 1

/* MQ commands */
#define VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET 0

/* Control command status */
#define VIRTIO_NET_OK 0
#define VIRTIO_NET_ERR 1

/* ===========================================================================
 * Config Space
 * ===========================================================================
 */

typedef struct virtio_net_config {
    uint8_t mac[6];
    uint16_t status;
    uint16_t max_virtqueue_pairs;
    uint16_t mtu;
    uint32_t speed;
    uint8_t duplex;
    uint8_t rss_max_key_size;
    uint16_t rss_max_indirection_table_length;
    uint32_t supported_hash_types;
} __attribute__((packed)) virtio_net_config_t;

/* Status bits */
#define VIRTIO_NET_S_LINK_UP 1
#define VIRTIO_NET_S_ANNOUNCE 2

/* ===========================================================================
 * Device State
 * ===========================================================================
 */

typedef struct virtio_net_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* VirtIO state */
    uint8_t status;
    uint64_t features;
    uint64_t features_acked;
    uint32_t generation;

    /* Config space */
    virtio_net_config_t config;

    /* Virtqueues */
    virtqueue_t vqs[VIRTIO_NET_MAX_QUEUES];
    int num_queues;
    int queue_pairs;

    /* RX mode */
    bool promisc;
    bool allmulti;

    /* MAC filtering */
    uint8_t mac[6];
    uint8_t (*mac_table)[6];
    int mac_table_count;
    int mac_table_uc_count;

    /* VLAN filtering */
    uint8_t vlan_table[512]; /* 4096 bits */

    /* Mergeable RX buffers */
    bool mrg_rxbuf;
    size_t hdr_len;

    /* Interrupts */
    void (*irq_cb)(void *opaque, int queue, int level);
    void *irq_opaque;

    /* Network backend */
    net_backend_t *backend;

    /* Guest memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* Buffers */
    uint8_t *tx_buf;
    uint8_t *rx_buf;

    /* Statistics */
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;

} virtio_net_state_t;

/* ===========================================================================
 * Virtqueue Operations
 * ===========================================================================
 */

static int vq_pop_avail(virtio_net_state_t *s, virtqueue_t *vq) {
    uint16_t avail_idx;
    uint16_t desc_idx;

    /* Read available index */
    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, idx),
                &avail_idx, sizeof(avail_idx));

    if (vq->last_avail_idx == avail_idx) {
        return -1; /* No available buffers */
    }

    /* Read descriptor index from ring */
    uint64_t ring_offset = vq->avail_addr + offsetof(virtq_avail_t, ring) +
                           (vq->last_avail_idx % vq->num) * sizeof(uint16_t);
    s->mem_read(s->mem_opaque, ring_offset, &desc_idx, sizeof(desc_idx));

    vq->last_avail_idx++;

    return desc_idx;
}

static void vq_push_used(virtio_net_state_t *s, virtqueue_t *vq,
                         uint16_t desc_idx, uint32_t len) {
    virtq_used_elem_t elem = {.id = desc_idx, .len = len};

    /* Write to used ring */
    uint64_t ring_offset =
        vq->used_addr + offsetof(virtq_used_t, ring) +
        (vq->last_used_idx % vq->num) * sizeof(virtq_used_elem_t);
    s->mem_write(s->mem_opaque, ring_offset, &elem, sizeof(elem));

    /* Memory barrier */
    __sync_synchronize();

    /* Update used index */
    vq->last_used_idx++;
    s->mem_write(s->mem_opaque, vq->used_addr + offsetof(virtq_used_t, idx),
                 &vq->last_used_idx, sizeof(vq->last_used_idx));
}

static bool vq_should_notify(virtio_net_state_t *s, virtqueue_t *vq) {
    uint16_t avail_flags;
    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, flags),
                &avail_flags, sizeof(avail_flags));
    return !(avail_flags & VIRTQ_AVAIL_F_NO_INTERRUPT);
}

static void vq_notify(virtio_net_state_t *s, virtqueue_t *vq, int queue_idx) {
    if (vq_should_notify(s, vq) && s->irq_cb) {
        s->irq_cb(s->irq_opaque, queue_idx, 1);
    }
}

/* ===========================================================================
 * Receive Path
 * ===========================================================================
 */

static bool virtio_net_rx_filter(virtio_net_state_t *s, const uint8_t *buf) {
    /* Promiscuous mode */
    if (s->promisc)
        return true;

    /* Check broadcast */
    if (buf[0] == 0xFF && buf[1] == 0xFF && buf[2] == 0xFF && buf[3] == 0xFF &&
        buf[4] == 0xFF && buf[5] == 0xFF) {
        return true;
    }

    /* Check multicast */
    if (buf[0] & 0x01) {
        return s->allmulti;
    }

    /* Check unicast against our MAC */
    if (memcmp(buf, s->mac, 6) == 0)
        return true;

    /* Check MAC table */
    for (int i = 0; i < s->mac_table_uc_count; i++) {
        if (memcmp(buf, s->mac_table[i], 6) == 0)
            return true;
    }

    return false;
}

static int virtio_net_receive(virtio_net_state_t *s, const uint8_t *buf,
                              size_t len) {
    virtqueue_t *vq = &s->vqs[VIRTIO_NET_RX_QUEUE];
    virtio_net_hdr_t hdr;
    int desc_idx;

    if (!vq->enabled)
        return 0;
    if (!(s->status & VIRTIO_STATUS_DRIVER_OK))
        return 0;
    if (!virtio_net_rx_filter(s, buf))
        return 0;

    /* Get available buffer */
    desc_idx = vq_pop_avail(s, vq);
    if (desc_idx < 0)
        return -1;

    /* Read descriptor */
    virtq_desc_t desc;
    s->mem_read(s->mem_opaque, vq->desc_addr + desc_idx * sizeof(desc), &desc,
                sizeof(desc));

    /* SECURITY: the guest RX descriptor must hold at least the virtio-net
     * header. Otherwise `desc.len - s->hdr_len` below underflows (size_t) into
     * a near-SIZE_MAX copy length — a large host OOB read into the guest. */
    if (desc.len < s->hdr_len) {
        vq_push_used(s, vq, desc_idx, 0);
        return -1;
    }

    /* Build header */
    memset(&hdr, 0, sizeof(hdr));
    hdr.num_buffers = 1;

    /* Write header */
    s->mem_write(s->mem_opaque, desc.addr, &hdr, s->hdr_len);

    /* Write packet data */
    size_t offset = s->hdr_len;
    size_t remaining = len;

    if (offset + remaining <= desc.len) {
        s->mem_write(s->mem_opaque, desc.addr + offset, buf, remaining);
    } else {
        /* Need to use multiple descriptors (mergeable buffers) */
        size_t space = desc.len - offset;
        s->mem_write(s->mem_opaque, desc.addr + offset, buf, space);
        remaining -= space;

        /* TODO: Handle descriptor chaining for large packets */
    }

    /* Push to used ring */
    vq_push_used(s, vq, desc_idx, s->hdr_len + len);

    /* Notify guest */
    vq_notify(s, vq, VIRTIO_NET_RX_QUEUE);

    s->rx_packets++;
    s->rx_bytes += len;

    return len;
}

/* ===========================================================================
 * Transmit Path
 * ===========================================================================
 */

static void virtio_net_transmit(virtio_net_state_t *s, int queue_idx) {
    virtqueue_t *vq = &s->vqs[queue_idx];
    int desc_idx;

    if (!vq->enabled)
        return;
    if (!(s->status & VIRTIO_STATUS_DRIVER_OK))
        return;

    while ((desc_idx = vq_pop_avail(s, vq)) >= 0) {
        virtq_desc_t desc;
        size_t total_len = 0;
        size_t buf_offset = 0;
        int cur_desc = desc_idx;
        uint32_t hops = 0;

        /* Gather packet from descriptor chain */
        while (1) {
            /* SECURITY: bound each index to the queue and cap the chain length
             * — a cyclic or over-long chain would otherwise loop forever (DoS)
             * or read past the descriptor table. */
            if (cur_desc < 0 || (uint32_t)cur_desc >= vq->num || hops++ >= vq->num)
                break;
            s->mem_read(s->mem_opaque, vq->desc_addr + cur_desc * sizeof(desc),
                        &desc, sizeof(desc));

            if (buf_offset + desc.len <= NET_BACKEND_MAX_PACKET) {
                s->mem_read(s->mem_opaque, desc.addr, s->tx_buf + buf_offset,
                            desc.len);
                buf_offset += desc.len;
            }

            if (!(desc.flags & VIRTQ_DESC_F_NEXT))
                break;
            cur_desc = desc.next;
        }

        total_len = buf_offset;

        /* Skip header */
        if (total_len > s->hdr_len) {
            virtio_net_hdr_t *hdr = (virtio_net_hdr_t *)s->tx_buf;
            uint8_t *pkt_data = s->tx_buf + s->hdr_len;
            size_t pkt_len = total_len - s->hdr_len;

            /* Send to backend */
            if (s->backend) {
                net_packet_t pkt = {
                    .data = pkt_data,
                    .len = pkt_len,
                    .capacity = NET_BACKEND_MAX_PACKET,
                };

                /* Set offload flags from header */
                if (hdr->flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) {
                    pkt.flags |= NET_PKT_F_CSUM;
                    pkt.csum_start = hdr->csum_start;
                    pkt.csum_offset = hdr->csum_offset;
                }

                if (hdr->gso_type != VIRTIO_NET_HDR_GSO_NONE) {
                    pkt.flags |= NET_PKT_F_GSO;
                    pkt.hdr_len = hdr->hdr_len;
                    pkt.gso_size = hdr->gso_size;

                    if (hdr->gso_type == VIRTIO_NET_HDR_GSO_TCPV4)
                        pkt.flags |= NET_PKT_F_TSO4;
                    else if (hdr->gso_type == VIRTIO_NET_HDR_GSO_TCPV6)
                        pkt.flags |= NET_PKT_F_TSO6;
                    else if (hdr->gso_type == VIRTIO_NET_HDR_GSO_UDP)
                        pkt.flags |= NET_PKT_F_UFO;
                }

                net_backend_send(s->backend, &pkt);
            }

            s->tx_packets++;
            s->tx_bytes += pkt_len;
        }

        /* Push to used ring */
        vq_push_used(s, vq, desc_idx, 0);
    }

    /* Notify guest */
    vq_notify(s, vq, queue_idx);
}

/* ===========================================================================
 * Control Virtqueue
 * ===========================================================================
 */

static void virtio_net_ctrl_rx(virtio_net_state_t *s, uint8_t cmd,
                               uint8_t *data, size_t len, uint8_t *status) {
    switch (cmd) {
    case VIRTIO_NET_CTRL_RX_PROMISC:
        if (len >= 1) {
            s->promisc = data[0] != 0;
            *status = VIRTIO_NET_OK;
        }
        break;
    case VIRTIO_NET_CTRL_RX_ALLMULTI:
        if (len >= 1) {
            s->allmulti = data[0] != 0;
            *status = VIRTIO_NET_OK;
        }
        break;
    default:
        *status = VIRTIO_NET_ERR;
        break;
    }
}

static void virtio_net_ctrl_mac(virtio_net_state_t *s, uint8_t cmd,
                                uint8_t *data, size_t len, uint8_t *status) {
    switch (cmd) {
    case VIRTIO_NET_CTRL_MAC_ADDR_SET:
        if (len >= 6) {
            memcpy(s->mac, data, 6);
            memcpy(s->config.mac, data, 6);
            *status = VIRTIO_NET_OK;
        }
        break;
    case VIRTIO_NET_CTRL_MAC_TABLE_SET:
        /* TODO: Parse MAC table */
        *status = VIRTIO_NET_OK;
        break;
    default:
        *status = VIRTIO_NET_ERR;
        break;
    }
}

static void virtio_net_ctrl_vlan(virtio_net_state_t *s, uint8_t cmd,
                                 uint8_t *data, size_t len, uint8_t *status) {
    if (len < 2) {
        *status = VIRTIO_NET_ERR;
        return;
    }

    uint16_t vid = *(uint16_t *)data;
    if (vid >= 4096) {
        *status = VIRTIO_NET_ERR;
        return;
    }

    switch (cmd) {
    case VIRTIO_NET_CTRL_VLAN_ADD:
        s->vlan_table[vid / 8] |= (1 << (vid % 8));
        *status = VIRTIO_NET_OK;
        break;
    case VIRTIO_NET_CTRL_VLAN_DEL:
        s->vlan_table[vid / 8] &= ~(1 << (vid % 8));
        *status = VIRTIO_NET_OK;
        break;
    default:
        *status = VIRTIO_NET_ERR;
        break;
    }
}

static void virtio_net_ctrl_mq(virtio_net_state_t *s, uint8_t cmd,
                               uint8_t *data, size_t len, uint8_t *status) {
    switch (cmd) {
    case VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET:
        if (len >= 2) {
            uint16_t pairs = *(uint16_t *)data;
            if (pairs > 0 && pairs <= VIRTIO_NET_MAX_QUEUE_PAIRS) {
                s->queue_pairs = pairs;
                *status = VIRTIO_NET_OK;
            } else {
                *status = VIRTIO_NET_ERR;
            }
        }
        break;
    default:
        *status = VIRTIO_NET_ERR;
        break;
    }
}

static void virtio_net_control(virtio_net_state_t *s) {
    virtqueue_t *vq = &s->vqs[VIRTIO_NET_CTRL_QUEUE];
    int desc_idx;

    if (!vq->enabled)
        return;

    while ((desc_idx = vq_pop_avail(s, vq)) >= 0) {
        virtq_desc_t desc;
        uint8_t ctrl_class, ctrl_cmd;
        uint8_t data[256];
        size_t data_len = 0;
        uint8_t status = VIRTIO_NET_ERR;
        uint64_t status_addr = 0;
        int cur_desc = desc_idx;
        uint32_t hops = 0;

        /* SECURITY: bound the head index to the queue. */
        if (cur_desc < 0 || (uint32_t)cur_desc >= vq->num) {
            vq_push_used(s, vq, desc_idx, 0);
            continue;
        }

        /* Read command header */
        s->mem_read(s->mem_opaque, vq->desc_addr + cur_desc * sizeof(desc),
                    &desc, sizeof(desc));

        if (desc.len >= 2) {
            s->mem_read(s->mem_opaque, desc.addr, &ctrl_class, 1);
            s->mem_read(s->mem_opaque, desc.addr + 1, &ctrl_cmd, 1);
        }

        /* Read data descriptors (bound the next index to the queue) */
        if ((desc.flags & VIRTQ_DESC_F_NEXT) && desc.next < vq->num) {
            cur_desc = desc.next;
            s->mem_read(s->mem_opaque, vq->desc_addr + cur_desc * sizeof(desc),
                        &desc, sizeof(desc));

            if (!(desc.flags & VIRTQ_DESC_F_WRITE) && desc.len > 0) {
                data_len = desc.len < sizeof(data) ? desc.len : sizeof(data);
                s->mem_read(s->mem_opaque, desc.addr, data, data_len);
            }
        }

        /* Find status descriptor.
         * SECURITY: bound the index and cap the chain to the queue size — a
         * cyclic chain would otherwise loop forever (guest-driven DoS). */
        while ((desc.flags & VIRTQ_DESC_F_NEXT) && desc.next < vq->num
               && hops++ < vq->num) {
            cur_desc = desc.next;
            s->mem_read(s->mem_opaque, vq->desc_addr + cur_desc * sizeof(desc),
                        &desc, sizeof(desc));
            if (desc.flags & VIRTQ_DESC_F_WRITE) {
                status_addr = desc.addr;
            }
        }

        /* Process command */
        switch (ctrl_class) {
        case VIRTIO_NET_CTRL_RX:
            virtio_net_ctrl_rx(s, ctrl_cmd, data, data_len, &status);
            break;
        case VIRTIO_NET_CTRL_MAC:
            virtio_net_ctrl_mac(s, ctrl_cmd, data, data_len, &status);
            break;
        case VIRTIO_NET_CTRL_VLAN:
            virtio_net_ctrl_vlan(s, ctrl_cmd, data, data_len, &status);
            break;
        case VIRTIO_NET_CTRL_MQ:
            virtio_net_ctrl_mq(s, ctrl_cmd, data, data_len, &status);
            break;
        default:
            status = VIRTIO_NET_ERR;
            break;
        }

        /* Write status */
        if (status_addr) {
            s->mem_write(s->mem_opaque, status_addr, &status, 1);
        }

        /* Push to used ring */
        vq_push_used(s, vq, desc_idx, 1);
    }

    vq_notify(s, vq, VIRTIO_NET_CTRL_QUEUE);
}

/* ===========================================================================
 * Queue Kick Handler
 * ===========================================================================
 */

void virtio_net_kick(virtio_net_state_t *s, int queue) {
    if (queue < 0 || queue >= s->num_queues)
        return;

    if (queue == VIRTIO_NET_CTRL_QUEUE) {
        virtio_net_control(s);
    } else if ((queue & 1) == 1) {
        /* TX queue (odd indices) */
        virtio_net_transmit(s, queue);
    }
    /* RX queues are handled by receive path */
}

/* ===========================================================================
 * Config Space Access
 * ===========================================================================
 */

uint8_t virtio_net_read_config(virtio_net_state_t *s, uint32_t offset) {
    if (offset < sizeof(virtio_net_config_t)) {
        return ((uint8_t *)&s->config)[offset];
    }
    return 0;
}

void virtio_net_write_config(virtio_net_state_t *s, uint32_t offset,
                             uint8_t val) {
    /* Config is mostly read-only */
    if (offset < 6) {
        /* Allow MAC address write */
        s->config.mac[offset] = val;
        s->mac[offset] = val;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_net_state_t *virtio_net_create(int queue_pairs) {
    virtio_net_state_t *s;

    s = kzalloc(sizeof(virtio_net_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    if (queue_pairs < 1)
        queue_pairs = 1;
    if (queue_pairs > VIRTIO_NET_MAX_QUEUE_PAIRS)
        queue_pairs = VIRTIO_NET_MAX_QUEUE_PAIRS;

    s->queue_pairs = queue_pairs;
    s->num_queues = queue_pairs * 2 + 1; /* RX + TX pairs + ctrl */

    /* Generate random MAC */
    s->mac[0] = 0x52;
    s->mac[1] = 0x54;
    s->mac[2] = 0x00;
    get_random_bytes(&s->mac[3], 3);
    memcpy(s->config.mac, s->mac, 6);

    /* Set config */
    s->config.status = VIRTIO_NET_S_LINK_UP;
    s->config.max_virtqueue_pairs = queue_pairs;
    s->config.mtu = 1500;
    s->config.speed = 10000; /* 10 Gbps */
    s->config.duplex = 1;    /* Full duplex */

    /* Set features */
    s->features = VIRTIO_NET_FEATURES_DEFAULT;
    if (queue_pairs > 1) {
        s->features |= VIRTIO_NET_F_MQ;
    }

    /* Default header length */
    s->hdr_len = sizeof(virtio_net_hdr_t);
    s->mrg_rxbuf = true;

    /* Allocate buffers */
    s->tx_buf = kmalloc(NET_BACKEND_MAX_PACKET, GFP_KERNEL);
    s->rx_buf = kmalloc(NET_BACKEND_MAX_PACKET, GFP_KERNEL);

    if (!s->tx_buf || !s->rx_buf) {
        if (s->tx_buf)
            kfree(s->tx_buf);
        if (s->rx_buf)
            kfree(s->rx_buf);
        kfree(s);
        return NULL;
    }

    pr_info(
        "virtio-net: Created (MAC=%02x:%02x:%02x:%02x:%02x:%02x queues=%d)\n",
        s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5],
        queue_pairs);

    return s;
}

void virtio_net_destroy(virtio_net_state_t *s) {
    if (!s)
        return;

    pr_info("virtio-net: Destroyed (tx=%lu rx=%lu)\n", s->tx_packets,
            s->rx_packets);

    if (s->tx_buf)
        kfree(s->tx_buf);
    if (s->rx_buf)
        kfree(s->rx_buf);
    if (s->mac_table)
        kfree(s->mac_table);
    kfree(s);
}

void virtio_net_reset(virtio_net_state_t *s) {
    if (!s)
        return;

    s->status = 0;
    s->features_acked = 0;

    for (int i = 0; i < s->num_queues; i++) {
        memset(&s->vqs[i], 0, sizeof(virtqueue_t));
    }

    s->promisc = false;
    s->allmulti = false;
    memset(s->vlan_table, 0, sizeof(s->vlan_table));
}

void virtio_net_set_backend(virtio_net_state_t *s, net_backend_t *backend) {
    s->backend = backend;
}

void virtio_net_set_irq_callback(virtio_net_state_t *s,
                                 void (*cb)(void *, int, int), void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void virtio_net_set_memory_callbacks(
    virtio_net_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void virtio_net_set_status(virtio_net_state_t *s, uint8_t status) {
    s->status = status;

    if (status & VIRTIO_STATUS_FEATURES_OK) {
        /* Check for mergeable buffers */
        s->mrg_rxbuf = (s->features_acked & VIRTIO_NET_F_MRG_RXBUF) != 0;
        s->hdr_len = s->mrg_rxbuf ? sizeof(virtio_net_hdr_t) : 10;
    }
}

void virtio_net_set_features(virtio_net_state_t *s, uint64_t features) {
    s->features_acked = features & s->features;
}

uint64_t virtio_net_get_features(virtio_net_state_t *s) { return s->features; }

void virtio_net_set_queue(virtio_net_state_t *s, int queue, uint32_t num,
                          uint64_t desc, uint64_t avail, uint64_t used) {
    if (queue < 0 || queue >= s->num_queues)
        return;

    s->vqs[queue].num = num;
    s->vqs[queue].desc_addr = desc;
    s->vqs[queue].avail_addr = avail;
    s->vqs[queue].used_addr = used;
    s->vqs[queue].enabled = true;
}

int virtio_net_can_receive(virtio_net_state_t *s) {
    virtqueue_t *vq = &s->vqs[VIRTIO_NET_RX_QUEUE];
    uint16_t avail_idx;

    if (!vq->enabled)
        return 0;
    if (!(s->status & VIRTIO_STATUS_DRIVER_OK))
        return 0;

    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, idx),
                &avail_idx, sizeof(avail_idx));

    return (vq->last_avail_idx != avail_idx) ? 1 : 0;
}

int virtio_net_rx_packet(virtio_net_state_t *s, const uint8_t *buf,
                         size_t len) {
    return virtio_net_receive(s, buf, len);
}

void virtio_net_set_link_status(virtio_net_state_t *s, bool up) {
    if (up) {
        s->config.status |= VIRTIO_NET_S_LINK_UP;
    } else {
        s->config.status &= ~VIRTIO_NET_S_LINK_UP;
    }
    s->generation++;
}

/* PCI device info */
pci_device_id_t virtio_net_pci_id = {
    .vendor_id = VIRTIO_PCI_VENDOR,
    .device_id = VIRTIO_PCI_DEVICE_NET_MODERN,
    .class_code = 0x020000,
    .subsystem_vendor = VIRTIO_PCI_VENDOR,
    .subsystem_id = VIRTIO_ID_NET,
    .revision = 0x01,
};