/* ===========================================================================
 * QuantaVirt Hypervisor - Network Backend Interface
 * File: devices/network/backends/backend.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Common interface for network backends.
 *
 * Backend Types:
 *   - TAP: Linux TAP device for bridged/routed networking
 *   - Bridge: Software bridge for connecting multiple VMs
 *   - NAT: Network Address Translation for isolated VMs
 *   - vhost: Kernel-accelerated virtio-net
 *   - PQC Tunnel: Post-quantum encrypted tunneling
 * ===========================================================================
 */

#ifndef QUANTAVIRT_NET_BACKEND_H
#define QUANTAVIRT_NET_BACKEND_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Backend types */
#define NET_BACKEND_NONE 0
#define NET_BACKEND_TAP 1
#define NET_BACKEND_BRIDGE 2
#define NET_BACKEND_NAT 3
#define NET_BACKEND_VHOST 4
#define NET_BACKEND_PQC_TUNNEL 5
#define NET_BACKEND_USER 6
#define NET_BACKEND_SOCKET 7

/* Backend flags */
#define NET_BACKEND_F_POLLING (1 << 0)    /* Backend supports polling */
#define NET_BACKEND_F_VNET_HDR (1 << 1)   /* Supports virtio-net header */
#define NET_BACKEND_F_UFO (1 << 2)        /* UDP fragmentation offload */
#define NET_BACKEND_F_TSO (1 << 3)        /* TCP segmentation offload */
#define NET_BACKEND_F_CSUM (1 << 4)       /* Checksum offload */
#define NET_BACKEND_F_GSO (1 << 5)        /* Generic segmentation offload */
#define NET_BACKEND_F_MRG_RXBUF (1 << 6)  /* Mergeable RX buffers */
#define NET_BACKEND_F_MULTIQUEUE (1 << 7) /* Multiple queues */

/* Maximum packet size */
#define NET_BACKEND_MTU_DEFAULT 1500
#define NET_BACKEND_MTU_MAX 65535
#define NET_BACKEND_MAX_PACKET 65536

/* Queue limits */
#define NET_BACKEND_MAX_QUEUES 16

/* MAC address length */
#define NET_BACKEND_MAC_LEN 6

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Forward declarations */
struct net_backend;
struct net_backend_ops;

/* Packet buffer */
typedef struct net_packet {
    uint8_t *data;
    size_t len;
    size_t capacity;

    /* Offload info */
    uint16_t flags;
    uint16_t gso_type;
    uint16_t hdr_len;
    uint16_t gso_size;
    uint16_t csum_start;
    uint16_t csum_offset;

    /* Metadata */
    uint64_t timestamp;
    int queue_idx;
    void *priv;

} net_packet_t;

/* Packet flags */
#define NET_PKT_F_CSUM (1 << 0) /* Needs checksum */
#define NET_PKT_F_GSO (1 << 1)  /* Needs GSO */
#define NET_PKT_F_TSO4 (1 << 2) /* TCP segmentation (IPv4) */
#define NET_PKT_F_TSO6 (1 << 3) /* TCP segmentation (IPv6) */
#define NET_PKT_F_UFO (1 << 4)  /* UDP fragmentation */
#define NET_PKT_F_ECN (1 << 5)  /* ECN bit set */

/* GSO types */
#define NET_GSO_NONE 0
#define NET_GSO_TCPV4 1
#define NET_GSO_TCPV6 2
#define NET_GSO_UDP 3

/* virtio-net header (for vnet_hdr support) */
typedef struct virtio_net_hdr {
    uint8_t flags;
    uint8_t gso_type;
    uint16_t hdr_len;
    uint16_t gso_size;
    uint16_t csum_start;
    uint16_t csum_offset;
    uint16_t num_buffers; /* Only with VIRTIO_NET_F_MRG_RXBUF */
} __attribute__((packed)) virtio_net_hdr_t;

/* Backend statistics */
typedef struct net_backend_stats {
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_dropped;
    uint64_t tx_dropped;
    uint64_t rx_errors;
    uint64_t tx_errors;
} net_backend_stats_t;

/* Backend configuration */
typedef struct net_backend_config {
    int type;
    char name[64];
    uint8_t mac[NET_BACKEND_MAC_LEN];
    uint32_t mtu;
    uint32_t flags;
    int num_queues;

    /* TAP specific */
    char tap_name[64];
    char tap_script[256];
    char tap_downscript[256];
    int tap_fd;

    /* Bridge specific */
    char bridge_name[64];

    /* NAT specific */
    char nat_network[32];
    uint16_t nat_port_start;
    uint16_t nat_port_end;

    /* vhost specific */
    bool vhost_enabled;
    char vhost_dev[64];

    /* PQC tunnel specific */
    char tunnel_remote[256];
    uint16_t tunnel_port;
    int tunnel_kem_alg;
    int tunnel_sig_alg;

} net_backend_config_t;

/* Receive callback */
typedef void (*net_backend_rx_cb)(void *opaque, net_packet_t *pkt);

/* Backend operations */
typedef struct net_backend_ops {
    /* Lifecycle */
    int (*init)(struct net_backend *backend, net_backend_config_t *config);
    void (*cleanup)(struct net_backend *backend);
    int (*reset)(struct net_backend *backend);

    /* Packet I/O */
    int (*send)(struct net_backend *backend, net_packet_t *pkt);
    int (*receive)(struct net_backend *backend, net_packet_t *pkt);

    /* Polling */
    int (*poll)(struct net_backend *backend, int timeout_ms);
    int (*get_fd)(struct net_backend *backend);

    /* Configuration */
    int (*set_mac)(struct net_backend *backend, const uint8_t *mac);
    int (*set_mtu)(struct net_backend *backend, uint32_t mtu);
    int (*set_offloads)(struct net_backend *backend, uint32_t offloads);
    int (*set_vnet_hdr)(struct net_backend *backend, bool enable);

    /* Multiqueue */
    int (*set_queues)(struct net_backend *backend, int num_queues);
    int (*get_queue_fd)(struct net_backend *backend, int queue);

    /* Link state */
    int (*get_link_status)(struct net_backend *backend);
    int (*set_link_status)(struct net_backend *backend, bool up);

    /* Statistics */
    int (*get_stats)(struct net_backend *backend, net_backend_stats_t *stats);
    void (*reset_stats)(struct net_backend *backend);

} net_backend_ops_t;

/* Network backend */
typedef struct net_backend {
    int type;
    char name[64];
    uint8_t mac[NET_BACKEND_MAC_LEN];
    uint32_t mtu;
    uint32_t flags;
    uint32_t offloads;
    bool vnet_hdr;
    int num_queues;
    bool link_up;

    /* Operations */
    const net_backend_ops_t *ops;

    /* Receive callback */
    net_backend_rx_cb rx_cb;
    void *rx_opaque;

    /* Statistics */
    net_backend_stats_t stats;

    /* Private data */
    void *priv;

} net_backend_t;

/* ===========================================================================
 * API Functions
 * ===========================================================================
 */

/* Backend lifecycle */
net_backend_t *net_backend_create(int type);
void net_backend_destroy(net_backend_t *backend);
int net_backend_init(net_backend_t *backend, net_backend_config_t *config);
int net_backend_reset(net_backend_t *backend);

/* Packet I/O */
int net_backend_send(net_backend_t *backend, net_packet_t *pkt);
int net_backend_receive(net_backend_t *backend, net_packet_t *pkt);

/* Callbacks */
void net_backend_set_rx_callback(net_backend_t *backend, net_backend_rx_cb cb,
                                 void *opaque);

/* Configuration */
int net_backend_set_mac(net_backend_t *backend, const uint8_t *mac);
int net_backend_get_mac(net_backend_t *backend, uint8_t *mac);
int net_backend_set_mtu(net_backend_t *backend, uint32_t mtu);
int net_backend_set_offloads(net_backend_t *backend, uint32_t offloads);
int net_backend_set_vnet_hdr(net_backend_t *backend, bool enable);

/* Polling */
int net_backend_poll(net_backend_t *backend, int timeout_ms);
int net_backend_get_fd(net_backend_t *backend);

/* Link state */
bool net_backend_link_is_up(net_backend_t *backend);
int net_backend_set_link(net_backend_t *backend, bool up);

/* Statistics */
int net_backend_get_stats(net_backend_t *backend, net_backend_stats_t *stats);
void net_backend_reset_stats(net_backend_t *backend);

/* Packet helpers */
net_packet_t *net_packet_alloc(size_t capacity);
void net_packet_free(net_packet_t *pkt);
int net_packet_resize(net_packet_t *pkt, size_t new_capacity);
void net_packet_reset(net_packet_t *pkt);

/* MAC helpers */
void net_backend_generate_mac(uint8_t *mac);
bool net_backend_mac_is_multicast(const uint8_t *mac);
bool net_backend_mac_is_broadcast(const uint8_t *mac);

/* Backend registration */
int net_backend_register(int type, const net_backend_ops_t *ops);
const net_backend_ops_t *net_backend_get_ops(int type);

/* Type-specific creation */
net_backend_t *net_backend_tap_create(void);
net_backend_t *net_backend_bridge_create(void);
net_backend_t *net_backend_nat_create(void);
net_backend_t *net_backend_vhost_create(void);
net_backend_t *net_backend_pqc_tunnel_create(void);

#endif /* QUANTAVIRT_NET_BACKEND_H */