/* ===========================================================================
 * QuantaVirt Hypervisor - Overlay Tunnel Manager
 * File: devices/network/overlay/tunnel_mgr.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages VXLAN and Geneve tunnels with VNI-indexed fast lookup.
 * Supports up to 256 concurrent tunnels with mixed protocol types.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_NET_OVERLAY_TUNNEL_MGR_H
#define QUANTAVIRT_NET_OVERLAY_TUNNEL_MGR_H

#include <quantavirt/types.h>
#include <stddef.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define TUNNEL_MGR_MAX_TUNNELS  256

/* Tunnel types */
#define TUNNEL_TYPE_VXLAN   1
#define TUNNEL_TYPE_GENEVE  2

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Aggregate tunnel statistics */
typedef struct tunnel_stats {
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t errors;
} tunnel_stats_t;

/* Tunnel info returned by lookup */
typedef struct tunnel_info {
    int      tunnel_id;
    int      type;          /* TUNNEL_TYPE_VXLAN or TUNNEL_TYPE_GENEVE */
    uint32_t local_ip;
    uint32_t remote_ip;
    uint32_t vni;
    uint16_t udp_port;
} tunnel_info_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Initialize the tunnel manager (call once at startup) */
int tunnel_mgr_init(void);

/* Destroy the tunnel manager and all tunnels */
void tunnel_mgr_destroy(void);

/* Add a new tunnel. Returns a non-negative tunnel_id on success. */
int tunnel_mgr_add(int type, uint32_t local_ip, uint32_t remote_ip,
                   uint32_t vni);

/* Remove a tunnel by ID */
int tunnel_mgr_remove(int tunnel_id);

/* Look up a tunnel by VNI (for decap routing). Returns tunnel_id or -ENOENT. */
int tunnel_mgr_lookup_by_vni(uint32_t vni);

/* Get tunnel info */
int tunnel_mgr_get_info(int tunnel_id, tunnel_info_t *info);

/* Get tunnel statistics */
int tunnel_mgr_get_stats(int tunnel_id, tunnel_stats_t *stats);

/* Get the underlying VXLAN tunnel handle (NULL if not VXLAN) */
void *tunnel_mgr_get_vxlan(int tunnel_id);

/* Get the underlying Geneve tunnel handle (NULL if not Geneve) */
void *tunnel_mgr_get_geneve(int tunnel_id);

#endif /* QUANTAVIRT_NET_OVERLAY_TUNNEL_MGR_H */
