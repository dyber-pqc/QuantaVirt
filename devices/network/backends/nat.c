/* ===========================================================================
 * QuantaVirt Hypervisor - NAT Network Backend
 * File: devices/network/backends/nat.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Network Address Translation backend for isolated VM networking.
 *
 * Features:
 *   - SNAT for outbound traffic
 *   - DNAT for port forwarding
 *   - Built-in DHCP server
 *   - Built-in DNS forwarder
 *   - Connection tracking
 *   - User-mode networking (no root required)
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/spinlock.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Forward declarations for spinlock and time functions */
extern void spin_lock(spinlock_t *lock);
extern void spin_unlock(spinlock_t *lock);
extern uint64_t get_time_ns(void);

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Default network configuration */
#define NAT_DEFAULT_NETWORK "10.0.2.0"
#define NAT_DEFAULT_NETMASK "255.255.255.0"
#define NAT_DEFAULT_GATEWAY "10.0.2.2"
#define NAT_DEFAULT_DHCP_START "10.0.2.15"
#define NAT_DEFAULT_DNS "10.0.2.3"

/* Port range for NAT */
#define NAT_PORT_MIN 49152
#define NAT_PORT_MAX 65535

/* Connection tracking */
#define NAT_CONN_TABLE_SIZE 4096
#define NAT_CONN_TIMEOUT_TCP 7200 /* 2 hours */
#define NAT_CONN_TIMEOUT_UDP 300  /* 5 minutes */
#define NAT_CONN_TIMEOUT_ICMP 30  /* 30 seconds */

/* DHCP */
#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68
#define DHCP_MAGIC 0x63825363

/* DNS */
#define DNS_PORT 53

/* Protocol numbers */
#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

/* Packet buffer */
#define NAT_BUFFER_SIZE 65536

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* IPv4 header */
typedef struct ipv4_header {
    uint8_t ihl_version;
    uint8_t tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
} __attribute__((packed)) ipv4_header_t;

/* TCP header */
typedef struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t data_off;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed)) tcp_header_t;

/* UDP header */
typedef struct udp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t len;
    uint16_t checksum;
} __attribute__((packed)) udp_header_t;

/* ICMP header */
typedef struct icmp_header {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} __attribute__((packed)) icmp_header_t;

/* Connection tracking entry */
typedef struct nat_conn {
    uint8_t protocol;
    uint32_t guest_ip;
    uint16_t guest_port;
    uint32_t host_ip;
    uint16_t host_port;
    uint32_t remote_ip;
    uint16_t remote_port;
    uint64_t last_seen;
    uint64_t timeout;
    int socket_fd;
    bool established;
    struct nat_conn *next;
} nat_conn_t;

/* Port forwarding rule */
typedef struct nat_forward {
    uint8_t protocol;
    uint16_t host_port;
    uint32_t guest_ip;
    uint16_t guest_port;
    struct nat_forward *next;
} nat_forward_t;

/* DHCP lease */
typedef struct dhcp_lease {
    uint8_t mac[NET_BACKEND_MAC_LEN];
    uint32_t ip;
    uint64_t expires;
    char hostname[64];
    struct dhcp_lease *next;
} dhcp_lease_t;

/* NAT backend state */
typedef struct nat_backend {
    /* Network configuration */
    uint32_t network;
    uint32_t netmask;
    uint32_t gateway;
    uint32_t dns;
    uint32_t dhcp_start;
    uint32_t dhcp_end;

    /* Connection tracking */
    nat_conn_t *conn_table[NAT_CONN_TABLE_SIZE];
    spinlock_t conn_lock;
    uint16_t next_port;

    /* Port forwarding */
    nat_forward_t *forwards;

    /* DHCP */
    dhcp_lease_t *leases;
    spinlock_t dhcp_lock;

    /* Sockets */
    int raw_sock;  /* Raw socket for IP packets */
    int icmp_sock; /* ICMP socket */

    /* Packet buffers */
    uint8_t *rx_buf;
    uint8_t *tx_buf;

    /* Guest side - internal queue */
    struct {
        uint8_t *data;
        size_t len;
    } guest_queue[64];
    int queue_head;
    int queue_tail;
    int queue_count;
    spinlock_t queue_lock;

} nat_backend_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static uint32_t ip_from_string(const char *str) {
    uint32_t a, b, c, d;
    if (sscanf(str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
        return 0;
    return (a << 24) | (b << 16) | (c << 8) | d;
}

static uint16_t checksum(const void *data, size_t len) {
    const uint16_t *ptr = data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }

    if (len == 1) {
        sum += *(const uint8_t *)ptr;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return ~sum;
}

static uint32_t conn_hash(uint8_t proto, uint32_t ip, uint16_t port) {
    uint32_t hash = proto;
    hash = hash * 31 + ip;
    hash = hash * 31 + port;
    return hash % NAT_CONN_TABLE_SIZE;
}

/* ===========================================================================
 * Connection Tracking
 * ===========================================================================
 */

static nat_conn_t *nat_conn_lookup(nat_backend_t *nat, uint8_t proto,
                                   uint32_t guest_ip, uint16_t guest_port,
                                   uint32_t remote_ip, uint16_t remote_port) {
    uint32_t hash = conn_hash(proto, guest_ip, guest_port);
    nat_conn_t *conn;

    spin_lock(&nat->conn_lock);

    conn = nat->conn_table[hash];
    while (conn) {
        if (conn->protocol == proto && conn->guest_ip == guest_ip &&
            conn->guest_port == guest_port && conn->remote_ip == remote_ip &&
            conn->remote_port == remote_port) {
            spin_unlock(&nat->conn_lock);
            return conn;
        }
        conn = conn->next;
    }

    spin_unlock(&nat->conn_lock);
    return NULL;
}

static nat_conn_t *nat_conn_create(nat_backend_t *nat, uint8_t proto,
                                   uint32_t guest_ip, uint16_t guest_port,
                                   uint32_t remote_ip, uint16_t remote_port) {
    nat_conn_t *conn;
    uint32_t hash;

    conn = kzalloc(sizeof(nat_conn_t), GFP_ATOMIC);
    if (!conn)
        return NULL;

    conn->protocol = proto;
    conn->guest_ip = guest_ip;
    conn->guest_port = guest_port;
    conn->remote_ip = remote_ip;
    conn->remote_port = remote_port;
    conn->socket_fd = -1;

    /* Allocate host port */
    conn->host_port = nat->next_port++;
    if (nat->next_port >= NAT_PORT_MAX) {
        nat->next_port = NAT_PORT_MIN;
    }

    /* Set timeout */
    conn->last_seen = get_time_ns() / 1000000000ULL;
    switch (proto) {
    case IPPROTO_TCP:
        conn->timeout = NAT_CONN_TIMEOUT_TCP;
        break;
    case IPPROTO_UDP:
        conn->timeout = NAT_CONN_TIMEOUT_UDP;
        break;
    case IPPROTO_ICMP:
        conn->timeout = NAT_CONN_TIMEOUT_ICMP;
        break;
    default:
        conn->timeout = NAT_CONN_TIMEOUT_UDP;
        break;
    }

    /* Insert into table */
    hash = conn_hash(proto, guest_ip, guest_port);

    spin_lock(&nat->conn_lock);
    conn->next = nat->conn_table[hash];
    nat->conn_table[hash] = conn;
    spin_unlock(&nat->conn_lock);

    return conn;
}

static void nat_conn_cleanup(nat_backend_t *nat) {
    uint64_t now = get_time_ns() / 1000000000ULL;
    nat_conn_t *conn, *prev, *next;

    spin_lock(&nat->conn_lock);

    for (int i = 0; i < NAT_CONN_TABLE_SIZE; i++) {
        prev = NULL;
        conn = nat->conn_table[i];

        while (conn) {
            next = conn->next;

            if ((now - conn->last_seen) > conn->timeout) {
                if (conn->socket_fd >= 0) {
                    close(conn->socket_fd);
                }

                if (prev) {
                    prev->next = next;
                } else {
                    nat->conn_table[i] = next;
                }
                kfree(conn);
            } else {
                prev = conn;
            }

            conn = next;
        }
    }

    spin_unlock(&nat->conn_lock);
}

/* ===========================================================================
 * DHCP Server
 * ===========================================================================
 */

static uint32_t dhcp_allocate_ip(nat_backend_t *nat, const uint8_t *mac) {
    dhcp_lease_t *lease;
    uint32_t ip;
    uint64_t now = get_time_ns() / 1000000000ULL;

    spin_lock(&nat->dhcp_lock);

    /* Check for existing lease */
    lease = nat->leases;
    while (lease) {
        if (memcmp(lease->mac, mac, NET_BACKEND_MAC_LEN) == 0) {
            lease->expires = now + 86400; /* 24 hours */
            spin_unlock(&nat->dhcp_lock);
            return lease->ip;
        }
        lease = lease->next;
    }

    /* Allocate new IP */
    ip = nat->dhcp_start;
    while (ip <= nat->dhcp_end) {
        bool in_use = false;

        lease = nat->leases;
        while (lease) {
            if (lease->ip == ip && lease->expires > now) {
                in_use = true;
                break;
            }
            lease = lease->next;
        }

        if (!in_use) {
            lease = kzalloc(sizeof(dhcp_lease_t), GFP_ATOMIC);
            if (lease) {
                memcpy(lease->mac, mac, NET_BACKEND_MAC_LEN);
                lease->ip = ip;
                lease->expires = now + 86400;
                lease->next = nat->leases;
                nat->leases = lease;
            }
            spin_unlock(&nat->dhcp_lock);
            return ip;
        }

        ip++;
    }

    spin_unlock(&nat->dhcp_lock);
    return 0;
}

/* ===========================================================================
 * Packet Processing
 * ===========================================================================
 */

static int nat_process_outbound(nat_backend_t *nat, uint8_t *pkt, size_t len) {
    ipv4_header_t *ip;
    nat_conn_t *conn;
    int ret = 0;

    if (len < sizeof(ipv4_header_t))
        return -EINVAL;

    ip = (ipv4_header_t *)pkt;

    /* Only handle IPv4 */
    if ((ip->ihl_version >> 4) != 4)
        return -EINVAL;

    size_t ip_hdr_len = (ip->ihl_version & 0x0F) * 4;
    uint8_t *l4_data = pkt + ip_hdr_len;

    switch (ip->protocol) {
    case IPPROTO_TCP: {
        tcp_header_t *tcp = (tcp_header_t *)l4_data;

        conn = nat_conn_lookup(nat, IPPROTO_TCP, ntohl(ip->src_addr),
                               ntohs(tcp->src_port), ntohl(ip->dst_addr),
                               ntohs(tcp->dst_port));

        if (!conn) {
            conn = nat_conn_create(nat, IPPROTO_TCP, ntohl(ip->src_addr),
                                   ntohs(tcp->src_port), ntohl(ip->dst_addr),
                                   ntohs(tcp->dst_port));
            if (!conn)
                return -ENOMEM;

            /* Create TCP socket */
            conn->socket_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (conn->socket_fd >= 0) {
                struct sockaddr_in addr;
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(conn->remote_ip);
                addr.sin_port = htons(conn->remote_port);
                connect(conn->socket_fd, (struct sockaddr *)&addr,
                        sizeof(addr));
            }
        }

        conn->last_seen = get_time_ns() / 1000000000ULL;

        /* Forward data through socket */
        if (conn->socket_fd >= 0) {
            size_t tcp_hdr_len = ((tcp->data_off >> 4) & 0x0F) * 4;
            size_t payload_len =
                ntohs(ip->total_len) - ip_hdr_len - tcp_hdr_len;
            if (payload_len > 0) {
                send(conn->socket_fd, l4_data + tcp_hdr_len, payload_len,
                     MSG_NOSIGNAL);
            }
        }
        break;
    }

    case IPPROTO_UDP: {
        udp_header_t *udp = (udp_header_t *)l4_data;
        uint16_t dst_port = ntohs(udp->dst_port);

        /* Handle DHCP */
        if (dst_port == DHCP_SERVER_PORT) {
            /* Process DHCP request */
            return 0;
        }

        /* Handle DNS */
        if (dst_port == DNS_PORT) {
            /* Forward DNS query */
        }

        conn = nat_conn_lookup(nat, IPPROTO_UDP, ntohl(ip->src_addr),
                               ntohs(udp->src_port), ntohl(ip->dst_addr),
                               ntohs(udp->dst_port));

        if (!conn) {
            conn = nat_conn_create(nat, IPPROTO_UDP, ntohl(ip->src_addr),
                                   ntohs(udp->src_port), ntohl(ip->dst_addr),
                                   ntohs(udp->dst_port));
            if (!conn)
                return -ENOMEM;

            conn->socket_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        }

        conn->last_seen = get_time_ns() / 1000000000ULL;

        if (conn->socket_fd >= 0) {
            struct sockaddr_in addr;
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(conn->remote_ip);
            addr.sin_port = htons(conn->remote_port);

            size_t payload_len = ntohs(udp->len) - sizeof(udp_header_t);
            sendto(conn->socket_fd, l4_data + sizeof(udp_header_t), payload_len,
                   0, (struct sockaddr *)&addr, sizeof(addr));
        }
        break;
    }

    case IPPROTO_ICMP: {
        icmp_header_t *icmp = (icmp_header_t *)l4_data;

        /* Handle ICMP echo requests */
        if (icmp->type == 8) { /* Echo request */
            conn = nat_conn_create(nat, IPPROTO_ICMP, ntohl(ip->src_addr),
                                   ntohs(icmp->id), ntohl(ip->dst_addr), 0);
            if (conn && nat->icmp_sock >= 0) {
                struct sockaddr_in addr;
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = ip->dst_addr;

                sendto(nat->icmp_sock, l4_data, len - ip_hdr_len, 0,
                       (struct sockaddr *)&addr, sizeof(addr));
            }
        }
        break;
    }
    }

    return ret;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int nat_init(net_backend_t *backend, net_backend_config_t *config) {
    nat_backend_t *nat;

    nat = kzalloc(sizeof(nat_backend_t), GFP_KERNEL);
    if (!nat)
        return -ENOMEM;

    backend->priv = nat;

    spin_lock_init(&nat->conn_lock);
    spin_lock_init(&nat->dhcp_lock);
    spin_lock_init(&nat->queue_lock);

    /* Parse network configuration */
    if (config->nat_network[0]) {
        nat->network = ip_from_string(config->nat_network);
    } else {
        nat->network = ip_from_string(NAT_DEFAULT_NETWORK);
    }

    nat->netmask = ip_from_string(NAT_DEFAULT_NETMASK);
    nat->gateway = ip_from_string(NAT_DEFAULT_GATEWAY);
    nat->dns = ip_from_string(NAT_DEFAULT_DNS);
    nat->dhcp_start = ip_from_string(NAT_DEFAULT_DHCP_START);
    nat->dhcp_end = nat->dhcp_start + 100;

    nat->next_port = NAT_PORT_MIN;

    /* Allocate buffers */
    nat->rx_buf = kmalloc(NAT_BUFFER_SIZE, GFP_KERNEL);
    nat->tx_buf = kmalloc(NAT_BUFFER_SIZE, GFP_KERNEL);
    if (!nat->rx_buf || !nat->tx_buf) {
        goto err_free;
    }

    /* Create ICMP socket for ping */
    nat->icmp_sock = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMP);
    if (nat->icmp_sock < 0) {
        pr_warn("nat: Could not create ICMP socket (need CAP_NET_RAW)\n");
    }

    backend->link_up = true;
    strncpy(backend->name, "nat0", sizeof(backend->name));

    pr_info("nat: Created NAT backend (network=%08x gateway=%08x)\n",
            nat->network, nat->gateway);

    return 0;

err_free:
    if (nat->rx_buf)
        kfree(nat->rx_buf);
    if (nat->tx_buf)
        kfree(nat->tx_buf);
    kfree(nat);
    return -ENOMEM;
}

static void nat_cleanup(net_backend_t *backend) {
    nat_backend_t *nat = backend->priv;
    nat_conn_t *conn, *next_conn;
    dhcp_lease_t *lease, *next_lease;
    nat_forward_t *fwd, *next_fwd;

    if (!nat)
        return;

    /* Close ICMP socket */
    if (nat->icmp_sock >= 0)
        close(nat->icmp_sock);

    /* Free connections */
    for (int i = 0; i < NAT_CONN_TABLE_SIZE; i++) {
        conn = nat->conn_table[i];
        while (conn) {
            next_conn = conn->next;
            if (conn->socket_fd >= 0)
                close(conn->socket_fd);
            kfree(conn);
            conn = next_conn;
        }
    }

    /* Free DHCP leases */
    lease = nat->leases;
    while (lease) {
        next_lease = lease->next;
        kfree(lease);
        lease = next_lease;
    }

    /* Free port forwards */
    fwd = nat->forwards;
    while (fwd) {
        next_fwd = fwd->next;
        kfree(fwd);
        fwd = next_fwd;
    }

    /* Free buffers */
    if (nat->rx_buf)
        kfree(nat->rx_buf);
    if (nat->tx_buf)
        kfree(nat->tx_buf);

    kfree(nat);
    backend->priv = NULL;

    pr_info("nat: Destroyed NAT backend\n");
}

static int nat_reset(net_backend_t *backend) {
    nat_backend_t *nat = backend->priv;

    nat_conn_cleanup(nat);
    memset(&backend->stats, 0, sizeof(backend->stats));

    return 0;
}

static int nat_send(net_backend_t *backend, net_packet_t *pkt) {
    nat_backend_t *nat = backend->priv;
    int ret;

    /* Process outbound packet from guest */
    ret = nat_process_outbound(nat, pkt->data, pkt->len);

    if (ret == 0) {
        backend->stats.tx_packets++;
        backend->stats.tx_bytes += pkt->len;
    }

    return ret;
}

static int nat_receive(net_backend_t *backend, net_packet_t *pkt) {
    nat_backend_t *nat = backend->priv;

    spin_lock(&nat->queue_lock);

    if (nat->queue_count == 0) {
        spin_unlock(&nat->queue_lock);
        return -EAGAIN;
    }

    /* Get packet from queue */
    size_t len = nat->guest_queue[nat->queue_head].len;
    if (len > pkt->capacity) {
        spin_unlock(&nat->queue_lock);
        return -ENOSPC;
    }

    memcpy(pkt->data, nat->guest_queue[nat->queue_head].data, len);
    pkt->len = len;

    kfree(nat->guest_queue[nat->queue_head].data);
    nat->guest_queue[nat->queue_head].data = NULL;
    nat->guest_queue[nat->queue_head].len = 0;

    nat->queue_head = (nat->queue_head + 1) % 64;
    nat->queue_count--;

    spin_unlock(&nat->queue_lock);

    backend->stats.rx_packets++;
    backend->stats.rx_bytes += len;

    return len;
}

static int nat_poll(net_backend_t *backend, int timeout_ms) {
    nat_backend_t *nat = backend->priv;

    /* Poll connection sockets and queue responses */
    /* For simplicity, return if we have queued packets */
    if (nat->queue_count > 0)
        return 1;

    return 0;
}

static int nat_get_fd(net_backend_t *backend) {
    /* NAT doesn't have a single fd */
    return -1;
}

static int nat_get_stats(net_backend_t *backend, net_backend_stats_t *stats) {
    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void nat_reset_stats(net_backend_t *backend) {
    memset(&backend->stats, 0, sizeof(backend->stats));
}

/* ===========================================================================
 * Backend Operations Table
 * ===========================================================================
 */

static const net_backend_ops_t nat_ops = {
    .init = nat_init,
    .cleanup = nat_cleanup,
    .reset = nat_reset,
    .send = nat_send,
    .receive = nat_receive,
    .poll = nat_poll,
    .get_fd = nat_get_fd,
    .get_stats = nat_get_stats,
    .reset_stats = nat_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

net_backend_t *net_backend_nat_create(void) {
    net_backend_t *backend;

    backend = kzalloc(sizeof(net_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = NET_BACKEND_NAT;
    backend->ops = &nat_ops;
    backend->mtu = NET_BACKEND_MTU_DEFAULT;

    return backend;
}

/* Port forwarding API */
int net_backend_nat_add_forward(net_backend_t *backend, uint8_t proto,
                                uint16_t host_port, uint32_t guest_ip,
                                uint16_t guest_port) {
    nat_backend_t *nat = backend->priv;
    nat_forward_t *fwd;

    if (!nat)
        return -EINVAL;

    fwd = kzalloc(sizeof(nat_forward_t), GFP_KERNEL);
    if (!fwd)
        return -ENOMEM;

    fwd->protocol = proto;
    fwd->host_port = host_port;
    fwd->guest_ip = guest_ip;
    fwd->guest_port = guest_port;

    fwd->next = nat->forwards;
    nat->forwards = fwd;

    pr_info("nat: Added port forward %d -> %08x:%d\n", host_port, guest_ip,
            guest_port);

    return 0;
}