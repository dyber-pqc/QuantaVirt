/* ===========================================================================
 * QuantaVirt Hypervisor - Geneve Overlay Tunnel (RFC 8926)
 * File: devices/network/overlay/geneve.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Geneve encapsulation/decapsulation with variable-length TLV options.
 *
 * Packet format (encapsulated):
 *   [Outer Eth 14B][Outer IP 20B][UDP 8B][Geneve 8B+opts][Inner Frame]
 *
 * The Geneve header carries a 24-bit VNI and supports extensible TLV
 * options, including the QuantaVirt PQC option class (0xDYBE) for
 * ML-KEM session IDs used in encrypted overlay tunnels.
 * ===========================================================================
 */

#include "geneve.h"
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
#define ETH_P_IP          0x0800
#define IP_PROTO_UDP      17
#define IP_VERSION_IHL    0x45
#define IP_TTL_DEFAULT    64

/* TLV option header: 4 bytes (class 2B, type+flags 1B, len 1B) */
#define GENEVE_OPT_HDR_SIZE  4

/* ===========================================================================
 * Internal Structures
 * ===========================================================================
 */

/* Ethernet header */
typedef struct eth_header {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t ethertype;
} __attribute__((packed)) eth_header_t;

/* IPv4 header */
typedef struct ip_header {
    uint8_t  version_ihl;
    uint8_t  tos;
    uint16_t total_len;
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
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed)) udp_header_t;

/* Geneve fixed header — 8 bytes */
typedef struct geneve_wire_header {
    uint8_t  ver_optlen;     /* Version (2 bits) | Opt len in 4-byte words (6 bits) */
    uint8_t  flags;          /* O | C | reserved */
    uint16_t protocol;       /* Inner protocol type (network byte order) */
    uint8_t  vni[3];         /* 24-bit VNI */
    uint8_t  reserved;
} __attribute__((packed)) geneve_wire_header_t;

/* Geneve tunnel state */
struct geneve_tunnel {
    uint32_t local_ip;
    uint32_t remote_ip;
    uint32_t vni;
    uint16_t udp_port;
    uint8_t  local_mac[6];
    uint8_t  remote_mac[6];
    uint16_t ip_id_counter;

    /* Configured TLV options */
    geneve_option_t options[GENEVE_MAX_OPTIONS];
    size_t          n_options;
    size_t          options_wire_len;  /* Total serialized options length */

    /* Statistics */
    geneve_stats_t stats;
};

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

static uint16_t htons_u16(uint16_t val)
{
    return (uint16_t)((val >> 8) | (val << 8));
}

static uint16_t ntohs_u16(uint16_t val)
{
    return htons_u16(val);
}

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

static void geneve_encode_vni(uint8_t vni_bytes[3], uint32_t vni)
{
    vni_bytes[0] = (uint8_t)((vni >> 16) & 0xFF);
    vni_bytes[1] = (uint8_t)((vni >> 8) & 0xFF);
    vni_bytes[2] = (uint8_t)(vni & 0xFF);
}

static uint32_t geneve_decode_vni(const uint8_t vni_bytes[3])
{
    return ((uint32_t)vni_bytes[0] << 16) |
           ((uint32_t)vni_bytes[1] << 8)  |
           (uint32_t)vni_bytes[2];
}

/* Round up to next multiple of 4 */
static size_t align4(size_t n)
{
    return (n + 3) & ~(size_t)3;
}

/* Recalculate total options wire length */
static void geneve_recalc_options_len(geneve_tunnel_t *tunnel)
{
    size_t total = 0;
    size_t i;

    for (i = 0; i < tunnel->n_options; i++)
        total += GENEVE_OPT_HDR_SIZE + align4(tunnel->options[i].data_len);

    tunnel->options_wire_len = total;
}

/* Serialize configured options into buffer. Returns bytes written. */
static size_t geneve_serialize_options(const geneve_tunnel_t *tunnel,
                                       uint8_t *buf)
{
    size_t offset = 0;
    size_t i;

    for (i = 0; i < tunnel->n_options; i++) {
        const geneve_option_t *opt = &tunnel->options[i];
        size_t padded_len = align4(opt->data_len);

        /* Option class (2 bytes, network order) */
        buf[offset]     = (uint8_t)(opt->opt_class >> 8);
        buf[offset + 1] = (uint8_t)(opt->opt_class & 0xFF);

        /* Type with critical bit */
        buf[offset + 2] = opt->opt_type;
        if (opt->critical)
            buf[offset + 2] |= 0x80;

        /* Length in 4-byte words (bits 4:0 of byte 3) */
        buf[offset + 3] = (uint8_t)(padded_len / 4);

        offset += GENEVE_OPT_HDR_SIZE;

        /* Option data + zero padding */
        memcpy(buf + offset, opt->data, opt->data_len);
        if (padded_len > opt->data_len)
            memset(buf + offset + opt->data_len, 0,
                   padded_len - opt->data_len);

        offset += padded_len;
    }

    return offset;
}

/* ===========================================================================
 * API Implementation
 * ===========================================================================
 */

int geneve_tunnel_create(uint32_t local_ip, uint32_t remote_ip,
                         uint32_t vni, uint16_t udp_port,
                         geneve_tunnel_t **out)
{
    geneve_tunnel_t *tunnel;

    if (!out)
        return -EINVAL;

    if (vni > GENEVE_VNI_MAX)
        return -EINVAL;

    if (udp_port == 0)
        udp_port = GENEVE_DEFAULT_PORT;

    tunnel = (geneve_tunnel_t *)kzalloc(sizeof(geneve_tunnel_t));
    if (!tunnel)
        return -ENOMEM;

    tunnel->local_ip  = local_ip;
    tunnel->remote_ip = remote_ip;
    tunnel->vni       = vni;
    tunnel->udp_port  = udp_port;
    tunnel->n_options = 0;
    tunnel->options_wire_len = 0;
    tunnel->ip_id_counter = 1;

    memset(tunnel->local_mac, 0x02, 1);
    memset(tunnel->remote_mac, 0xFF, 6);
    memset(&tunnel->stats, 0, sizeof(geneve_stats_t));

    *out = tunnel;
    return 0;
}

void geneve_tunnel_destroy(geneve_tunnel_t *tunnel)
{
    if (tunnel)
        kfree(tunnel);
}

int geneve_add_option(geneve_tunnel_t *tunnel,
                      uint16_t opt_class, uint8_t opt_type,
                      const uint8_t *data, uint8_t data_len)
{
    geneve_option_t *opt;
    size_t new_wire_len;

    if (!tunnel || !data)
        return -EINVAL;

    if (data_len > 32 || data_len == 0)
        return -EINVAL;

    if (tunnel->n_options >= GENEVE_MAX_OPTIONS)
        return -ENOSPC;

    /* Check total options length limit */
    new_wire_len = tunnel->options_wire_len +
                   GENEVE_OPT_HDR_SIZE + align4(data_len);
    if (new_wire_len > GENEVE_MAX_OPT_LEN)
        return -ENOSPC;

    opt = &tunnel->options[tunnel->n_options];
    opt->opt_class = opt_class;
    opt->opt_type  = opt_type;
    opt->critical  = 0;
    opt->data_len  = data_len;
    memcpy(opt->data, data, data_len);

    tunnel->n_options++;
    tunnel->options_wire_len = new_wire_len;

    return 0;
}

void geneve_clear_options(geneve_tunnel_t *tunnel)
{
    if (!tunnel)
        return;

    tunnel->n_options = 0;
    tunnel->options_wire_len = 0;
}

int geneve_encap(geneve_tunnel_t *tunnel,
                 const uint8_t *frame, size_t frame_len,
                 uint8_t *out_buf, size_t *out_len)
{
    size_t geneve_hdr_len;
    size_t overhead;
    size_t total_len;
    size_t ip_total_len;
    uint8_t *ptr;
    eth_header_t         *outer_eth;
    ip_header_t          *outer_ip;
    udp_header_t         *outer_udp;
    geneve_wire_header_t *gnv_hdr;
    uint8_t has_critical = 0;
    size_t i;

    if (!tunnel || !frame || !out_buf || !out_len)
        return -EINVAL;

    if (frame_len == 0 || frame_len > GENEVE_MAX_FRAME)
        return -EINVAL;

    geneve_hdr_len = GENEVE_BASE_HEADER_SIZE + tunnel->options_wire_len;
    overhead = ETH_HEADER_SIZE + IP_HEADER_SIZE + UDP_HEADER_SIZE +
               geneve_hdr_len;
    total_len = overhead + frame_len;

    if (*out_len < total_len)
        return -ENOSPC;

    ptr = out_buf;

    /* --- Outer Ethernet --- */
    outer_eth = (eth_header_t *)ptr;
    memcpy(outer_eth->dst, tunnel->remote_mac, 6);
    memcpy(outer_eth->src, tunnel->local_mac, 6);
    outer_eth->ethertype = htons_u16(ETH_P_IP);
    ptr += ETH_HEADER_SIZE;

    /* --- Outer IPv4 --- */
    ip_total_len = IP_HEADER_SIZE + UDP_HEADER_SIZE + geneve_hdr_len +
                   frame_len;
    outer_ip = (ip_header_t *)ptr;
    outer_ip->version_ihl = IP_VERSION_IHL;
    outer_ip->tos         = 0;
    outer_ip->total_len   = htons_u16((uint16_t)ip_total_len);
    outer_ip->id          = htons_u16(tunnel->ip_id_counter++);
    outer_ip->flags_frag  = htons_u16(0x4000);
    outer_ip->ttl         = IP_TTL_DEFAULT;
    outer_ip->protocol    = IP_PROTO_UDP;
    outer_ip->checksum    = 0;
    outer_ip->src_ip      = tunnel->local_ip;
    outer_ip->dst_ip      = tunnel->remote_ip;
    outer_ip->checksum    = ip_checksum(outer_ip, IP_HEADER_SIZE);
    ptr += IP_HEADER_SIZE;

    /* --- UDP --- */
    outer_udp = (udp_header_t *)ptr;
    outer_udp->src_port = htons_u16((uint16_t)(49152 + (tunnel->vni & 0x3FFF)));
    outer_udp->dst_port = htons_u16(tunnel->udp_port);
    outer_udp->length   = htons_u16((uint16_t)(UDP_HEADER_SIZE +
                           geneve_hdr_len + frame_len));
    outer_udp->checksum = 0;
    ptr += UDP_HEADER_SIZE;

    /* --- Geneve fixed header --- */
    gnv_hdr = (geneve_wire_header_t *)ptr;
    gnv_hdr->ver_optlen = (uint8_t)((GENEVE_VERSION << 6) |
                           (tunnel->options_wire_len / 4));
    /* Check if any option is critical */
    for (i = 0; i < tunnel->n_options; i++) {
        if (tunnel->options[i].critical) {
            has_critical = 1;
            break;
        }
    }
    gnv_hdr->flags = has_critical ? GENEVE_FLAG_CRITICAL : 0;
    gnv_hdr->protocol = htons_u16(GENEVE_PROTO_ETHERNET);
    geneve_encode_vni(gnv_hdr->vni, tunnel->vni);
    gnv_hdr->reserved = 0;
    ptr += GENEVE_BASE_HEADER_SIZE;

    /* --- TLV Options --- */
    if (tunnel->options_wire_len > 0)
        ptr += geneve_serialize_options(tunnel, ptr);

    /* --- Inner Ethernet frame --- */
    memcpy(ptr, frame, frame_len);

    *out_len = total_len;

    tunnel->stats.packets_tx++;
    tunnel->stats.bytes_tx += total_len;

    return 0;
}

int geneve_decap(const uint8_t *packet, size_t packet_len,
                 uint8_t *frame_buf, size_t *frame_len,
                 uint32_t *vni_out,
                 geneve_option_t *opts_out, size_t *n_opts)
{
    const ip_header_t          *outer_ip;
    const geneve_wire_header_t *gnv_hdr;
    size_t gnv_offset;
    size_t opt_total_len;
    size_t inner_offset;
    size_t inner_len;
    size_t opt_idx = 0;
    size_t max_opts;
    const uint8_t *opt_ptr;
    size_t opt_remaining;

    if (!packet || !frame_buf || !frame_len || !vni_out)
        return -EINVAL;

    /* Minimum packet: outer Eth + IP + UDP + Geneve base + inner Eth */
    if (packet_len < (ETH_HEADER_SIZE + IP_HEADER_SIZE + UDP_HEADER_SIZE +
                      GENEVE_BASE_HEADER_SIZE + ETH_HEADER_SIZE))
        return -EINVAL;

    outer_ip = (const ip_header_t *)(packet + ETH_HEADER_SIZE);
    if ((outer_ip->version_ihl & 0xF0) != 0x40)
        return -EPROTO;
    if (outer_ip->protocol != IP_PROTO_UDP)
        return -EPROTO;

    gnv_offset = ETH_HEADER_SIZE + IP_HEADER_SIZE + UDP_HEADER_SIZE;
    gnv_hdr = (const geneve_wire_header_t *)(packet + gnv_offset);

    /* Validate version */
    if ((gnv_hdr->ver_optlen >> 6) != GENEVE_VERSION)
        return -EPROTO;

    /* Options length in bytes */
    opt_total_len = (size_t)(gnv_hdr->ver_optlen & 0x3F) * 4;

    /* Validate packet has enough data */
    inner_offset = gnv_offset + GENEVE_BASE_HEADER_SIZE + opt_total_len;
    if (inner_offset > packet_len)
        return -EINVAL;

    /* Extract VNI */
    *vni_out = geneve_decode_vni(gnv_hdr->vni);

    /* Parse TLV options */
    max_opts = (n_opts && opts_out) ? *n_opts : 0;
    opt_ptr = packet + gnv_offset + GENEVE_BASE_HEADER_SIZE;
    opt_remaining = opt_total_len;

    while (opt_remaining >= GENEVE_OPT_HDR_SIZE) {
        uint16_t oclass;
        uint8_t  otype;
        uint8_t  critical_bit;
        uint8_t  opt_data_words;
        size_t   opt_data_len;

        oclass = ((uint16_t)opt_ptr[0] << 8) | opt_ptr[1];
        otype  = opt_ptr[2] & 0x7F;
        critical_bit = (opt_ptr[2] & 0x80) ? 1 : 0;
        opt_data_words = opt_ptr[3] & 0x1F;
        opt_data_len = (size_t)opt_data_words * 4;

        if (GENEVE_OPT_HDR_SIZE + opt_data_len > opt_remaining)
            break;

        /* RFC 8926: drop packet if critical option is not understood.
         * We understand our own PQC class; treat all others as unknown. */
        if (critical_bit && oclass != GENEVE_OPT_CLASS_PQC)
            return -ENOTSUP;

        if (opt_idx < max_opts) {
            opts_out[opt_idx].opt_class = oclass;
            opts_out[opt_idx].opt_type  = otype;
            opts_out[opt_idx].critical  = critical_bit;
            opts_out[opt_idx].data_len  = (uint8_t)(opt_data_len > 32 ?
                                           32 : opt_data_len);
            if (opt_data_len > 0)
                memcpy(opts_out[opt_idx].data,
                       opt_ptr + GENEVE_OPT_HDR_SIZE,
                       opts_out[opt_idx].data_len);
        }
        opt_idx++;

        opt_ptr += GENEVE_OPT_HDR_SIZE + opt_data_len;
        opt_remaining -= GENEVE_OPT_HDR_SIZE + opt_data_len;
    }

    if (n_opts)
        *n_opts = opt_idx;

    /* Copy inner frame */
    inner_len = packet_len - inner_offset;
    if (*frame_len < inner_len)
        return -ENOSPC;

    memcpy(frame_buf, packet + inner_offset, inner_len);
    *frame_len = inner_len;

    return 0;
}

int geneve_tunnel_get_stats(const geneve_tunnel_t *tunnel,
                            geneve_stats_t *stats)
{
    if (!tunnel || !stats)
        return -EINVAL;

    memcpy(stats, &tunnel->stats, sizeof(geneve_stats_t));
    return 0;
}

void geneve_tunnel_reset_stats(geneve_tunnel_t *tunnel)
{
    if (tunnel)
        memset(&tunnel->stats, 0, sizeof(geneve_stats_t));
}
