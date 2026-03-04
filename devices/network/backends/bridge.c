/* ===========================================================================
 * QuantaVirt Hypervisor - Bridge Network Backend
 * File: devices/network/backends/bridge.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Software bridge backend for connecting multiple VMs.
 *
 * Features:
 *   - Layer 2 switching between VMs
 *   - MAC learning with aging
 *   - Broadcast/multicast handling
 *   - VLAN support (optional)
 *   - External bridge attachment
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/spinlock.h>

#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

/* Forward declarations for spinlock and time functions */
extern void spin_lock(spinlock_t *lock);
extern void spin_unlock(spinlock_t *lock);
extern uint64_t get_time_ns(void);
#include <unistd.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Bridge ioctls */
#define SIOCBRADDBR 0x89a0
#define SIOCBRDELBR 0x89a1
#define SIOCBRADDIF 0x89a2
#define SIOCBRDELIF 0x89a3

/* MAC table */
#define BRIDGE_MAC_TABLE_SIZE 1024
#define BRIDGE_MAC_AGE_TIME 300 /* 5 minutes */

/* Maximum ports */
#define BRIDGE_MAX_PORTS 64

/* VLAN */
#define BRIDGE_MAX_VLANS 4096
#define BRIDGE_VLAN_UNTAGGED 0

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* MAC table entry */
typedef struct bridge_mac_entry {
    uint8_t mac[NET_BACKEND_MAC_LEN];
    int port_idx;
    uint16_t vlan_id;
    uint64_t timestamp;
    bool is_static;
    struct bridge_mac_entry *next;
} bridge_mac_entry_t;

/* Bridge port */
typedef struct bridge_port {
    bool active;
    net_backend_t *backend; /* Underlying backend (e.g., TAP) */
    uint8_t mac[NET_BACKEND_MAC_LEN];
    uint16_t pvid; /* Port VLAN ID */
    uint64_t vlan_membership[BRIDGE_MAX_VLANS / 64];

    /* Statistics */
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;

} bridge_port_t;

/* Bridge state */
typedef struct bridge_backend {
    char name[64];
    bool created_bridge; /* True if we created the bridge */
    int sock;            /* Control socket */

    /* Ports */
    bridge_port_t ports[BRIDGE_MAX_PORTS];
    int num_ports;
    int our_port_idx; /* Our port in the bridge */

    /* MAC learning */
    bridge_mac_entry_t *mac_table[BRIDGE_MAC_TABLE_SIZE];
    spinlock_t mac_lock;

    /* VLAN */
    bool vlan_filtering;

    /* External TAP for bridge attachment */
    net_backend_t *tap_backend;

} bridge_backend_t;

/* ===========================================================================
 * MAC Table Functions
 * ===========================================================================
 */

static uint32_t bridge_mac_hash(const uint8_t *mac) {
    uint32_t hash = 0;
    for (int i = 0; i < NET_BACKEND_MAC_LEN; i++) {
        hash = hash * 31 + mac[i];
    }
    return hash % BRIDGE_MAC_TABLE_SIZE;
}

static bridge_mac_entry_t *
bridge_mac_lookup(bridge_backend_t *br, const uint8_t *mac, uint16_t vlan_id) {
    uint32_t hash = bridge_mac_hash(mac);
    bridge_mac_entry_t *entry;

    spin_lock(&br->mac_lock);

    entry = br->mac_table[hash];
    while (entry) {
        if (memcmp(entry->mac, mac, NET_BACKEND_MAC_LEN) == 0 &&
            entry->vlan_id == vlan_id) {
            spin_unlock(&br->mac_lock);
            return entry;
        }
        entry = entry->next;
    }

    spin_unlock(&br->mac_lock);
    return NULL;
}

static void bridge_mac_learn(bridge_backend_t *br, const uint8_t *mac,
                             int port_idx, uint16_t vlan_id) {
    uint32_t hash;
    bridge_mac_entry_t *entry;
    uint64_t now = get_time_ns() / 1000000000ULL;

    /* Don't learn multicast/broadcast */
    if (mac[0] & 0x01)
        return;

    spin_lock(&br->mac_lock);

    hash = bridge_mac_hash(mac);

    /* Check if entry exists */
    entry = br->mac_table[hash];
    while (entry) {
        if (memcmp(entry->mac, mac, NET_BACKEND_MAC_LEN) == 0 &&
            entry->vlan_id == vlan_id) {
            /* Update existing entry */
            entry->port_idx = port_idx;
            entry->timestamp = now;
            spin_unlock(&br->mac_lock);
            return;
        }
        entry = entry->next;
    }

    /* Create new entry */
    entry = kzalloc(sizeof(bridge_mac_entry_t), GFP_ATOMIC);
    if (!entry) {
        spin_unlock(&br->mac_lock);
        return;
    }

    memcpy(entry->mac, mac, NET_BACKEND_MAC_LEN);
    entry->port_idx = port_idx;
    entry->vlan_id = vlan_id;
    entry->timestamp = now;
    entry->is_static = false;

    entry->next = br->mac_table[hash];
    br->mac_table[hash] = entry;

    spin_unlock(&br->mac_lock);
}

static void bridge_mac_age(bridge_backend_t *br) {
    uint64_t now = get_time_ns() / 1000000000ULL;
    bridge_mac_entry_t *entry, *prev, *next;

    spin_lock(&br->mac_lock);

    for (int i = 0; i < BRIDGE_MAC_TABLE_SIZE; i++) {
        prev = NULL;
        entry = br->mac_table[i];

        while (entry) {
            next = entry->next;

            if (!entry->is_static &&
                (now - entry->timestamp) > BRIDGE_MAC_AGE_TIME) {
                /* Remove aged entry */
                if (prev) {
                    prev->next = next;
                } else {
                    br->mac_table[i] = next;
                }
                kfree(entry);
            } else {
                prev = entry;
            }

            entry = next;
        }
    }

    spin_unlock(&br->mac_lock);
}

static void bridge_mac_flush(bridge_backend_t *br) {
    bridge_mac_entry_t *entry, *next;

    spin_lock(&br->mac_lock);

    for (int i = 0; i < BRIDGE_MAC_TABLE_SIZE; i++) {
        entry = br->mac_table[i];
        while (entry) {
            next = entry->next;
            kfree(entry);
            entry = next;
        }
        br->mac_table[i] = NULL;
    }

    spin_unlock(&br->mac_lock);
}

/* ===========================================================================
 * Packet Forwarding
 * ===========================================================================
 */

static void bridge_forward_packet(bridge_backend_t *br, net_packet_t *pkt,
                                  int src_port, uint16_t vlan_id) {
    uint8_t *dst_mac = pkt->data;
    bridge_mac_entry_t *entry;

    /* Learn source MAC */
    bridge_mac_learn(br, pkt->data + NET_BACKEND_MAC_LEN, src_port, vlan_id);

    /* Broadcast/multicast - flood to all ports */
    if (dst_mac[0] & 0x01) {
        for (int i = 0; i < br->num_ports; i++) {
            if (i == src_port || !br->ports[i].active)
                continue;
            if (br->ports[i].backend) {
                net_backend_send(br->ports[i].backend, pkt);
                br->ports[i].tx_packets++;
                br->ports[i].tx_bytes += pkt->len;
            }
        }
        return;
    }

    /* Unicast - lookup destination */
    entry = bridge_mac_lookup(br, dst_mac, vlan_id);
    if (entry && entry->port_idx != src_port) {
        bridge_port_t *port = &br->ports[entry->port_idx];
        if (port->active && port->backend) {
            net_backend_send(port->backend, pkt);
            port->tx_packets++;
            port->tx_bytes += pkt->len;
        }
    } else {
        /* Unknown unicast - flood */
        for (int i = 0; i < br->num_ports; i++) {
            if (i == src_port || !br->ports[i].active)
                continue;
            if (br->ports[i].backend) {
                net_backend_send(br->ports[i].backend, pkt);
                br->ports[i].tx_packets++;
                br->ports[i].tx_bytes += pkt->len;
            }
        }
    }
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int bridge_init(net_backend_t *backend, net_backend_config_t *config) {
    bridge_backend_t *br;
    int ret;

    br = kzalloc(sizeof(bridge_backend_t), GFP_KERNEL);
    if (!br)
        return -ENOMEM;

    backend->priv = br;
    spin_lock_init(&br->mac_lock);

    /* Copy bridge name */
    if (config->bridge_name[0]) {
        strncpy(br->name, config->bridge_name, sizeof(br->name) - 1);
    } else {
        snprintf(br->name, sizeof(br->name), "qvbr%d",
                 (int)(uintptr_t)br % 1000);
    }

    strncpy(backend->name, br->name, sizeof(backend->name) - 1);

    /* Open control socket */
    br->sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (br->sock < 0) {
        ret = -errno;
        goto err_free;
    }

    /* Try to create bridge or use existing */
    if (ioctl(br->sock, SIOCBRADDBR, br->name) == 0) {
        br->created_bridge = true;
        pr_info("bridge: Created bridge %s\n", br->name);
    } else if (errno == EEXIST) {
        br->created_bridge = false;
        pr_info("bridge: Using existing bridge %s\n", br->name);
    } else {
        /* Can't create, try attaching TAP to existing bridge */
        pr_info("bridge: Will attach TAP to bridge %s\n", br->name);
    }

    /* Create TAP for our traffic */
    br->tap_backend = net_backend_tap_create();
    if (!br->tap_backend) {
        ret = -ENOMEM;
        goto err_close;
    }

    net_backend_config_t tap_config = {0};
    tap_config.num_queues = 1;
    tap_config.tap_fd = -1;
    tap_config.flags = config->flags;

    ret = net_backend_init(br->tap_backend, &tap_config);
    if (ret < 0) {
        goto err_tap;
    }

    /* Add TAP to bridge */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, br->name, IFNAMSIZ - 1);
    ifr.ifr_ifindex = if_nametoindex(br->tap_backend->name);

    if (ioctl(br->sock, SIOCBRADDIF, &ifr) < 0 && errno != EBUSY) {
        pr_warn("bridge: Failed to add TAP to bridge: %d\n", errno);
    }

    /* Register our port */
    br->our_port_idx = 0;
    br->ports[0].active = true;
    br->ports[0].backend = br->tap_backend;
    br->ports[0].pvid = BRIDGE_VLAN_UNTAGGED;
    br->num_ports = 1;

    backend->link_up = true;

    return 0;

err_tap:
    net_backend_destroy(br->tap_backend);
err_close:
    close(br->sock);
err_free:
    kfree(br);
    return ret;
}

static void bridge_cleanup(net_backend_t *backend) {
    bridge_backend_t *br = backend->priv;

    if (!br)
        return;

    /* Flush MAC table */
    bridge_mac_flush(br);

    /* Remove TAP from bridge and destroy */
    if (br->tap_backend) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, br->name, IFNAMSIZ - 1);
        ifr.ifr_ifindex = if_nametoindex(br->tap_backend->name);
        ioctl(br->sock, SIOCBRDELIF, &ifr);

        net_backend_destroy(br->tap_backend);
    }

    /* Delete bridge if we created it */
    if (br->created_bridge) {
        ioctl(br->sock, SIOCBRDELBR, br->name);
        pr_info("bridge: Deleted bridge %s\n", br->name);
    }

    close(br->sock);
    kfree(br);
    backend->priv = NULL;
}

static int bridge_reset(net_backend_t *backend) {
    bridge_backend_t *br = backend->priv;

    bridge_mac_flush(br);
    memset(&backend->stats, 0, sizeof(backend->stats));

    return 0;
}

static int bridge_send(net_backend_t *backend, net_packet_t *pkt) {
    bridge_backend_t *br = backend->priv;

    /* Send through our TAP */
    if (br->tap_backend) {
        int ret = net_backend_send(br->tap_backend, pkt);
        if (ret == 0) {
            backend->stats.tx_packets++;
            backend->stats.tx_bytes += pkt->len;
        }
        return ret;
    }

    return -ENODEV;
}

static int bridge_receive(net_backend_t *backend, net_packet_t *pkt) {
    bridge_backend_t *br = backend->priv;

    /* Receive from our TAP */
    if (br->tap_backend) {
        int ret = net_backend_receive(br->tap_backend, pkt);
        if (ret > 0) {
            backend->stats.rx_packets++;
            backend->stats.rx_bytes += ret;
        }
        return ret;
    }

    return -ENODEV;
}

static int bridge_poll(net_backend_t *backend, int timeout_ms) {
    bridge_backend_t *br = backend->priv;

    if (br->tap_backend) {
        return net_backend_poll(br->tap_backend, timeout_ms);
    }

    return -ENODEV;
}

static int bridge_get_fd(net_backend_t *backend) {
    bridge_backend_t *br = backend->priv;

    if (br->tap_backend) {
        return net_backend_get_fd(br->tap_backend);
    }

    return -1;
}

static int bridge_set_mac(net_backend_t *backend, const uint8_t *mac) {
    bridge_backend_t *br = backend->priv;

    memcpy(backend->mac, mac, NET_BACKEND_MAC_LEN);

    if (br->tap_backend) {
        return net_backend_set_mac(br->tap_backend, mac);
    }

    return 0;
}

static int bridge_get_link_status(net_backend_t *backend) {
    return backend->link_up ? 1 : 0;
}

static int bridge_set_link_status(net_backend_t *backend, bool up) {
    bridge_backend_t *br = backend->priv;

    if (br->tap_backend) {
        net_backend_set_link(br->tap_backend, up);
    }

    backend->link_up = up;
    return 0;
}

static int bridge_get_stats(net_backend_t *backend,
                            net_backend_stats_t *stats) {
    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void bridge_reset_stats(net_backend_t *backend) {
    memset(&backend->stats, 0, sizeof(backend->stats));
}

/* ===========================================================================
 * Backend Operations Table
 * ===========================================================================
 */

static const net_backend_ops_t bridge_ops = {
    .init = bridge_init,
    .cleanup = bridge_cleanup,
    .reset = bridge_reset,
    .send = bridge_send,
    .receive = bridge_receive,
    .poll = bridge_poll,
    .get_fd = bridge_get_fd,
    .set_mac = bridge_set_mac,
    .get_link_status = bridge_get_link_status,
    .set_link_status = bridge_set_link_status,
    .get_stats = bridge_get_stats,
    .reset_stats = bridge_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

net_backend_t *net_backend_bridge_create(void) {
    net_backend_t *backend;

    backend = kzalloc(sizeof(net_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = NET_BACKEND_BRIDGE;
    backend->ops = &bridge_ops;
    backend->mtu = NET_BACKEND_MTU_DEFAULT;

    return backend;
}

/* Additional bridge-specific functions */
int net_backend_bridge_add_port(net_backend_t *backend, net_backend_t *port) {
    bridge_backend_t *br = backend->priv;

    if (!br || br->num_ports >= BRIDGE_MAX_PORTS)
        return -EINVAL;

    int idx = br->num_ports++;
    br->ports[idx].active = true;
    br->ports[idx].backend = port;
    br->ports[idx].pvid = BRIDGE_VLAN_UNTAGGED;

    return idx;
}

int net_backend_bridge_del_port(net_backend_t *backend, int port_idx) {
    bridge_backend_t *br = backend->priv;

    if (!br || port_idx < 0 || port_idx >= br->num_ports)
        return -EINVAL;
    if (port_idx == br->our_port_idx)
        return -EINVAL; /* Can't remove our port */

    br->ports[port_idx].active = false;
    br->ports[port_idx].backend = NULL;

    return 0;
}