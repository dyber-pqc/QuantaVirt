/* ===========================================================================
 * QuantaVirt Hypervisor - VXLAN Overlay Tunnel (RFC 7348)
 * File: devices/network/overlay/vxlan.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual eXtensible LAN encapsulation for multi-host VM connectivity.
 * Wraps inner Ethernet frames in outer UDP/IP with a 24-bit VNI.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_NET_OVERLAY_VXLAN_H
#define QUANTAVIRT_NET_OVERLAY_VXLAN_H

#include <quantavirt/types.h>
#include <stddef.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VXLAN_DEFAULT_PORT   4789
#define VXLAN_HEADER_SIZE    8
#define VXLAN_FLAGS_I        0x08   /* VNI valid (I-bit) */
#define VXLAN_VNI_MAX        0xFFFFFF
#define VXLAN_MAX_FRAME      9000   /* Jumbo frame support */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* VXLAN header — 8 bytes (RFC 7348 Section 5) */
typedef struct vxlan_header {
    uint8_t  flags;          /* Flags (bit 3 = I, VNI valid) */
    uint8_t  reserved1[3];   /* Reserved */
    uint8_t  vni[3];         /* 24-bit VNI in network byte order */
    uint8_t  reserved2;      /* Reserved */
} __attribute__((packed)) vxlan_header_t;

/* VXLAN tunnel statistics */
typedef struct vxlan_stats {
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t errors;
} vxlan_stats_t;

/* Opaque VXLAN tunnel handle */
typedef struct vxlan_tunnel vxlan_tunnel_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Create a VXLAN tunnel endpoint */
int vxlan_tunnel_create(uint32_t local_ip, uint32_t remote_ip,
                        uint32_t vni, uint16_t udp_port,
                        vxlan_tunnel_t **out);

/* Destroy a VXLAN tunnel endpoint */
void vxlan_tunnel_destroy(vxlan_tunnel_t *tunnel);

/* Encapsulate an inner Ethernet frame into a VXLAN packet.
 * Writes outer Ethernet + IP + UDP + VXLAN + inner frame to out_buf.
 * Returns 0 on success, negative errno on failure. */
int vxlan_encap(vxlan_tunnel_t *tunnel,
                const uint8_t *frame, size_t frame_len,
                uint8_t *out_buf, size_t *out_len);

/* Decapsulate a VXLAN packet.
 * Strips outer headers, copies inner frame to frame_buf, sets vni_out.
 * Returns 0 on success, negative errno on failure. */
int vxlan_decap(const uint8_t *packet, size_t packet_len,
                uint8_t *frame_buf, size_t *frame_len,
                uint32_t *vni_out);

/* Retrieve tunnel statistics */
int vxlan_tunnel_get_stats(const vxlan_tunnel_t *tunnel, vxlan_stats_t *stats);

/* Reset tunnel statistics */
void vxlan_tunnel_reset_stats(vxlan_tunnel_t *tunnel);

#endif /* QUANTAVIRT_NET_OVERLAY_VXLAN_H */
