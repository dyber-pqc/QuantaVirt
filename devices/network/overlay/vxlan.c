/* ===========================================================================
 * QuantaVirt Hypervisor - VXLAN Overlay Tunnel (RFC 7348)
 * File: devices/network/overlay/vxlan.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VXLAN encapsulation/decapsulation for multi-host VM networking.
 *
 * Packet format (encapsulated):
 *   [Outer Ethernet 14B][Outer IP 20B][UDP 8B][VXLAN 8B][Inner Frame]
 *
 * Total overhead: 50 bytes (14 + 20 + 8 + 8)
 * ===========================================================================
 */

#include "vxlan.h"
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define ETH_HEADER_SIZE   14
#define IP_HEADER_SIZE    20
#define UDP_HEADER_SIZE   8
#define VXLAN_OVERHEAD    (ETH_HEADER_SIZE + IP_HEADER_SIZE + \
                           UDP_HEADER_SIZE + VXLAN_HEADER_SIZE)

#define ETH_P_IP          0x0800
#define IP_PROTO_UDP      17
#define IP_VERSION_IHL    0x45   /* IPv4, 20-byte header */
#define IP_TTL_DEFAULT    64

/* ===========================================================================
 * Internal Structures
 * ===========================================================================
 */

/* Ethernet header */
typedef struct eth_header {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t ethertype;      /* Network byte order */
} __attribute__((packed)) eth_header_t;

/* IPv4 header (no options) */
typedef struct ip_header {
    uint8_t  version_ihl;
    uint8_t  tos;
    uint16_t total_len;      /* Network byte order */
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} __attribute__((packed)) ip_header_t;

/* UDP header */
typedef struct udp_header {
    uint16_t src_port;       /* Network byte order */
    uint16_t dst_port;       /* Network byte order */
    uint16_t length;         /* Network byte order */
    uint16_t checksum;       /* 0 = no checksum (RFC 7348 permits this) */
} __attribute__((packed)) udp_header_t;

/* VXLAN tunnel state */
struct vxlan_tunnel {
    uint32_t local_ip;       /* Local VTEP IP (network byte order) */
    uint32_t remote_ip;      /* Remote VTEP IP (network byte order) */
    uint32_t vni;            /* 24-bit Virtual Network Identifier */
    uint16_t udp_port;       /* Destination UDP port (host byte order) */
    uint8_t  local_mac[6];   /* Local outer source MAC */
    uint8_t  remote_mac[6];  /* Remote outer destination MAC */
    uint16_t ip_id_counter;  /* Incrementing IP identification */

    /* Statistics */
    vxlan_stats_t stats;
};

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

static uint16_t htons_u16(uint16_t val)
{
    return (uint16_t)((val >> 8) | (val << 8));
}

static uint32_t htonl_u32(uint32_t val)
{
    return ((val & 0xFF000000U) >> 24) |
           ((val & 0x00FF0000U) >> 8)  |
           ((val & 0x0000FF00U) << 8)  |
           ((val & 0x000000FFU) << 24);
}

static uint16_t ntohs_u16(uint16_t val)
{
    return htons_u16(val);
}

/* One's complement checksum for IP header */
static uint16_t ip_checksum(const void *data, size_t len)
{
    const uint16_t *ptr = (const uint16_t *)data;
    uint32_t sum = 0;
    size_t i;

    for (i = 0; i < len / 2; i++)
        sum += ptr[i];

    if (len & 1)
        sum += ((const uint8_t *)data)[len - 1];

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t)(~sum);
}

/* Encode a 24-bit VNI into 3 bytes (network byte order) */
static void vxlan_encode_vni(uint8_t vni_bytes[3], uint32_t vni)
{
    vni_bytes[0] = (uint8_t)((vni >> 16) & 0xFF);
    vni_bytes[1] = (uint8_t)((vni >> 8) & 0xFF);
    vni_bytes[2] = (uint8_t)(vni & 0xFF);
}

/* Decode a 24-bit VNI from 3 bytes */
static uint32_t vxlan_decode_vni(const uint8_t vni_bytes[3])
{
    return ((uint32_t)vni_bytes[0] << 16) |
           ((uint32_t)vni_bytes[1] << 8)  |
           (uint32_t)vni_bytes[2];
}

/* ===========================================================================
 * API Implementation
 * ===========================================================================
 */

int vxlan_tunnel_create(uint32_t local_ip, uint32_t remote_ip,
                        uint32_t vni, uint16_t udp_port,
                        vxlan_tunnel_t **out)
{
    vxlan_tunnel_t *tunnel;

    if (!out)
        return -EINVAL;

    if (vni > VXLAN_VNI_MAX)
        return -EINVAL;

    if (udp_port == 0)
        udp_port = VXLAN_DEFAULT_PORT;

    tunnel = (vxlan_tunnel_t *)kzalloc(sizeof(vxlan_tunnel_t));
    if (!tunnel)
        return -ENOMEM;

    tunnel->local_ip  = local_ip;
    tunnel->remote_ip = remote_ip;
    tunnel->vni       = vni;
    tunnel->udp_port  = udp_port;

    /* Default MACs — caller should update via direct field access */
    memset(tunnel->local_mac, 0x02, 1);   /* Locally administered */
    memset(tunnel->remote_mac, 0xFF, 6);  /* Broadcast until ARP resolves */

    tunnel->ip_id_counter = 1;
    memset(&tunnel->stats, 0, sizeof(vxlan_stats_t));

    *out = tunnel;
    return 0;
}

void vxlan_tunnel_destroy(vxlan_tunnel_t *tunnel)
{
    if (tunnel)
        kfree(tunnel);
}

int vxlan_encap(vxlan_tunnel_t *tunnel,
                const uint8_t *frame, size_t frame_len,
                uint8_t *out_buf, size_t *out_len)
{
    size_t total_len;
    size_t udp_payload_len;
    size_t ip_total_len;
    uint8_t *ptr;
    eth_header_t  *outer_eth;
    ip_header_t   *outer_ip;
    udp_header_t  *outer_udp;
    vxlan_header_t *vxlan_hdr;

    if (!tunnel || !frame || !out_buf || !out_len)
        return -EINVAL;

    if (frame_len == 0 || frame_len > VXLAN_MAX_FRAME)
        return -EINVAL;

    total_len = VXLAN_OVERHEAD + frame_len;
    if (*out_len < total_len)
        return -ENOSPC;

    ptr = out_buf;

    /* --- Outer Ethernet header --- */
    outer_eth = (eth_header_t *)ptr;
    memcpy(outer_eth->dst, tunnel->remote_mac, 6);
    memcpy(outer_eth->src, tunnel->local_mac, 6);
    outer_eth->ethertype = htons_u16(ETH_P_IP);
    ptr += ETH_HEADER_SIZE;

    /* --- Outer IPv4 header --- */
    ip_total_len = IP_HEADER_SIZE + UDP_HEADER_SIZE +
                   VXLAN_HEADER_SIZE + frame_len;
    outer_ip = (ip_header_t *)ptr;
    outer_ip->version_ihl = IP_VERSION_IHL;
    outer_ip->tos         = 0;
    outer_ip->total_len   = htons_u16((uint16_t)ip_total_len);
    outer_ip->id          = htons_u16(tunnel->ip_id_counter++);
    outer_ip->flags_frag  = htons_u16(0x4000); /* Don't Fragment */
    outer_ip->ttl         = IP_TTL_DEFAULT;
    outer_ip->protocol    = IP_PROTO_UDP;
    outer_ip->checksum    = 0;
    outer_ip->src_ip      = tunnel->local_ip;
    outer_ip->dst_ip      = tunnel->remote_ip;
    outer_ip->checksum    = ip_checksum(outer_ip, IP_HEADER_SIZE);
    ptr += IP_HEADER_SIZE;

    /* --- UDP header --- */
    udp_payload_len = VXLAN_HEADER_SIZE + frame_len;
    outer_udp = (udp_header_t *)ptr;
    outer_udp->src_port = htons_u16((uint16_t)(49152 + (tunnel->vni & 0x3FFF)));
    outer_udp->dst_port = htons_u16(tunnel->udp_port);
    outer_udp->length   = htons_u16((uint16_t)(UDP_HEADER_SIZE + udp_payload_len));
    outer_udp->checksum = 0; /* RFC 7348: outer UDP checksum MAY be zero */
    ptr += UDP_HEADER_SIZE;

    /* --- VXLAN header --- */
    vxlan_hdr = (vxlan_header_t *)ptr;
    vxlan_hdr->flags = VXLAN_FLAGS_I;
    memset(vxlan_hdr->reserved1, 0, 3);
    vxlan_encode_vni(vxlan_hdr->vni, tunnel->vni);
    vxlan_hdr->reserved2 = 0;
    ptr += VXLAN_HEADER_SIZE;

    /* --- Inner Ethernet frame --- */
    memcpy(ptr, frame, frame_len);

    *out_len = total_len;

    /* Update statistics */
    tunnel->stats.packets_tx++;
    tunnel->stats.bytes_tx += total_len;

    return 0;
}

int vxlan_decap(const uint8_t *packet, size_t packet_len,
                uint8_t *frame_buf, size_t *frame_len,
                uint32_t *vni_out)
{
    const ip_header_t   *outer_ip;
    const udp_header_t  *outer_udp;
    const vxlan_header_t *vxlan_hdr;
    size_t inner_offset;
    size_t inner_len;

    if (!packet || !frame_buf || !frame_len || !vni_out)
        return -EINVAL;

    /* Minimum: outer Eth + IP + UDP + VXLAN + at least 14B inner Eth */
    if (packet_len < VXLAN_OVERHEAD + ETH_HEADER_SIZE)
        return -EINVAL;

    /* Skip outer Ethernet */
    outer_ip = (const ip_header_t *)(packet + ETH_HEADER_SIZE);

    /* Validate IPv4 */
    if ((outer_ip->version_ihl & 0xF0) != 0x40)
        return -EPROTO;

    if (outer_ip->protocol != IP_PROTO_UDP)
        return -EPROTO;

    /* Skip to UDP */
    outer_udp = (const udp_header_t *)(packet + ETH_HEADER_SIZE +
                                        IP_HEADER_SIZE);

    /* Skip to VXLAN header */
    vxlan_hdr = (const vxlan_header_t *)(packet + ETH_HEADER_SIZE +
                                          IP_HEADER_SIZE +
                                          UDP_HEADER_SIZE);

    /* Validate VXLAN I-bit */
    if (!(vxlan_hdr->flags & VXLAN_FLAGS_I))
        return -EPROTO;

    /* Extract VNI */
    *vni_out = vxlan_decode_vni(vxlan_hdr->vni);

    /* Inner frame starts after all outer headers */
    inner_offset = VXLAN_OVERHEAD;
    inner_len = packet_len - inner_offset;

    if (*frame_len < inner_len)
        return -ENOSPC;

    memcpy(frame_buf, packet + inner_offset, inner_len);
    *frame_len = inner_len;

    (void)outer_udp; /* Used for future port validation */

    return 0;
}

int vxlan_tunnel_get_stats(const vxlan_tunnel_t *tunnel, vxlan_stats_t *stats)
{
    if (!tunnel || !stats)
        return -EINVAL;

    memcpy(stats, &tunnel->stats, sizeof(vxlan_stats_t));
    return 0;
}

void vxlan_tunnel_reset_stats(vxlan_tunnel_t *tunnel)
{
    if (tunnel)
        memset(&tunnel->stats, 0, sizeof(vxlan_stats_t));
}
