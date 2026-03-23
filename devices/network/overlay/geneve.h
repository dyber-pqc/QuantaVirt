/* ===========================================================================
 * QuantaVirt Hypervisor - Geneve Overlay Tunnel (RFC 8926)
 * File: devices/network/overlay/geneve.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Generic Network Virtualization Encapsulation with variable-length TLV
 * options. Supports QuantaVirt PQC option class (0xDYBE) for carrying
 * ML-KEM session IDs in the overlay header.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_NET_OVERLAY_GENEVE_H
#define QUANTAVIRT_NET_OVERLAY_GENEVE_H

#include <quantavirt/types.h>
#include <stddef.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define GENEVE_DEFAULT_PORT     6081
#define GENEVE_BASE_HEADER_SIZE 8      /* Fixed portion (without options) */
#define GENEVE_VERSION          0
#define GENEVE_MAX_OPT_LEN      252    /* 63 * 4 bytes */
#define GENEVE_VNI_MAX          0xFFFFFF
#define GENEVE_MAX_FRAME        9000

/* Geneve header flags */
#define GENEVE_FLAG_OAM         0x80   /* OAM packet */
#define GENEVE_FLAG_CRITICAL    0x40   /* Critical options present */

/* QuantaVirt PQC option class */
#define GENEVE_OPT_CLASS_PQC    0xDB3E  /* "DYBE" — QuantaVirt PQC namespace */

/* PQC option types within class 0xDYBE */
#define GENEVE_PQC_OPT_SESSION  0x01   /* ML-KEM session ID (4 bytes) */
#define GENEVE_PQC_OPT_SECTAG   0x02   /* Security group tag (4 bytes) */
#define GENEVE_PQC_OPT_EPOCH    0x03   /* Key rotation epoch (4 bytes) */

/* Maximum number of TLV options per tunnel */
#define GENEVE_MAX_OPTIONS      16

/* Inner protocol (EtherType in Geneve header) */
#define GENEVE_PROTO_ETHERNET   0x6558 /* Transparent Ethernet bridging */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Geneve TLV option */
typedef struct geneve_option {
    uint16_t opt_class;      /* Option class (vendor namespace) */
    uint8_t  opt_type;       /* Type within class */
    uint8_t  critical;       /* Critical bit — drop if not understood */
    uint8_t  data[32];       /* Option data (max 32 bytes per option) */
    uint8_t  data_len;       /* Actual data length (must be multiple of 4) */
} geneve_option_t;

/* Geneve tunnel statistics */
typedef struct geneve_stats {
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t errors;
    uint64_t unknown_critical;  /* Packets dropped for unknown critical opt */
} geneve_stats_t;

/* Opaque Geneve tunnel handle */
typedef struct geneve_tunnel geneve_tunnel_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Create a Geneve tunnel endpoint */
int geneve_tunnel_create(uint32_t local_ip, uint32_t remote_ip,
                         uint32_t vni, uint16_t udp_port,
                         geneve_tunnel_t **out);

/* Destroy a Geneve tunnel endpoint */
void geneve_tunnel_destroy(geneve_tunnel_t *tunnel);

/* Add a TLV option to be included in all encapsulated packets */
int geneve_add_option(geneve_tunnel_t *tunnel,
                      uint16_t opt_class, uint8_t opt_type,
                      const uint8_t *data, uint8_t data_len);

/* Clear all configured TLV options */
void geneve_clear_options(geneve_tunnel_t *tunnel);

/* Encapsulate an inner Ethernet frame into a Geneve packet */
int geneve_encap(geneve_tunnel_t *tunnel,
                 const uint8_t *frame, size_t frame_len,
                 uint8_t *out_buf, size_t *out_len);

/* Decapsulate a Geneve packet.
 * Parsed options are written to opts_out (up to *n_opts entries).
 * Returns 0 on success, -ENOTSUP if unknown critical option found. */
int geneve_decap(const uint8_t *packet, size_t packet_len,
                 uint8_t *frame_buf, size_t *frame_len,
                 uint32_t *vni_out,
                 geneve_option_t *opts_out, size_t *n_opts);

/* Retrieve tunnel statistics */
int geneve_tunnel_get_stats(const geneve_tunnel_t *tunnel,
                            geneve_stats_t *stats);

/* Reset tunnel statistics */
void geneve_tunnel_reset_stats(geneve_tunnel_t *tunnel);

#endif /* QUANTAVIRT_NET_OVERLAY_GENEVE_H */
