/* ===========================================================================
 * QuantaVirt Hypervisor - SDN Network Backend
 * File: devices/network/backends/sdn_backend.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Network backend that routes packets through the QuantaNet SDN agent.
 * VM traffic is forwarded to the software virtual switch which applies
 * flow rules, VXLAN encapsulation, firewall policies, and QoS.
 *
 * Packet path:
 *   TX: Guest → VirtIO-net → SDN backend → vswitch → overlay → wire
 *   RX: Wire → overlay → vswitch → SDN backend → VirtIO-net → Guest
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SDN_BACKEND_H
#define QUANTAVIRT_SDN_BACKEND_H

#include "backend.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* SDN backend type (extends NET_BACKEND_* defines) */
#define NET_BACKEND_SDN 8

/* SDN port states */
#define SDN_PORT_DOWN    0
#define SDN_PORT_UP      1
#define SDN_PORT_BLOCKED 2  /* Blocked by firewall policy */

/* VXLAN constants */
#define SDN_VXLAN_PORT       4789
#define SDN_VXLAN_HDR_SIZE   8
#define SDN_VXLAN_VNI_MAX    0xFFFFFF  /* 24-bit */

/* Overlay MTU (accounts for VXLAN + UDP + IP overhead) */
#define SDN_OVERLAY_MTU      1450

/* Security group limits */
#define SDN_MAX_SG_PER_PORT  8
#define SDN_MAX_RULES_PER_SG 128

/* Flow table limits */
#define SDN_MAX_FLOWS        65536

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* SDN port configuration (one per VM NIC) */
typedef struct sdn_port_config {
    char port_id[64];       /* SDN port UUID */
    char vm_id[64];         /* Owning VM */
    char network_id[64];    /* SDN network UUID */
    uint8_t mac[6];         /* VM NIC MAC address */
    uint32_t vni;           /* VXLAN Network Identifier */
    uint32_t mtu;           /* Effective MTU */

    /* IP assignment */
    char ip_addr[46];       /* IPv4/IPv6 address */
    char gateway[46];       /* Default gateway */
    char subnet[46];        /* CIDR subnet */

    /* Security groups */
    char sg_ids[SDN_MAX_SG_PER_PORT][64];
    int sg_count;

    /* QoS */
    uint64_t max_bps;       /* Bandwidth limit (0 = unlimited) */
    uint64_t burst_bytes;   /* Burst capacity */

} sdn_port_config_t;

/* Flow match criteria (compiled from SDN controller policies) */
typedef struct sdn_flow_match {
    uint32_t in_port;       /* Input port (0 = any) */
    uint32_t vni;           /* VNI (0 = any) */
    uint8_t src_mac[6];     /* Source MAC (all-zeros = any) */
    uint8_t dst_mac[6];     /* Destination MAC (all-zeros = any) */
    uint16_t ethertype;     /* EtherType (0 = any) */
    uint8_t ip_proto;       /* IP protocol (0 = any) */
    uint32_t src_ip;        /* Source IP (0 = any) */
    uint32_t dst_ip;        /* Destination IP (0 = any) */
    uint16_t src_port;      /* Source L4 port (0 = any) */
    uint16_t dst_port;      /* Destination L4 port (0 = any) */
} sdn_flow_match_t;

/* Flow action */
typedef enum sdn_flow_action_type {
    SDN_ACTION_OUTPUT,      /* Forward to port */
    SDN_ACTION_DROP,        /* Drop packet */
    SDN_ACTION_FLOOD,       /* Flood within VNI */
    SDN_ACTION_ENCAP,       /* VXLAN encapsulate */
    SDN_ACTION_DECAP,       /* VXLAN decapsulate */
    SDN_ACTION_CONTROLLER,  /* Send to controller */
} sdn_flow_action_type_t;

typedef struct sdn_flow_action {
    sdn_flow_action_type_t type;
    union {
        uint32_t out_port;          /* For OUTPUT */
        struct {
            uint32_t vni;           /* For ENCAP */
            uint32_t remote_vtep;   /* Remote VTEP IP */
        } encap;
        uint32_t decap_port;        /* For DECAP */
    } u;
} sdn_flow_action_t;

/* Flow table entry */
typedef struct sdn_flow_entry {
    uint16_t priority;
    sdn_flow_match_t match;
    sdn_flow_action_t action;
    uint64_t packet_count;
    uint64_t byte_count;
    int valid;
} sdn_flow_entry_t;

/* SDN backend private state */
typedef struct sdn_backend_state {
    sdn_port_config_t config;
    int port_state;         /* SDN_PORT_* */
    uint32_t local_port_id; /* vswitch port ID */

    /* Statistics */
    net_backend_stats_t stats;

    /* Flow table (local cache from controller) */
    sdn_flow_entry_t flows[SDN_MAX_FLOWS];
    int flow_count;

} sdn_backend_state_t;

/* ===========================================================================
 * API Functions
 * ===========================================================================
 */

/**
 * Initialize SDN backend subsystem.
 */
int sdn_backend_init(void);

/**
 * Create an SDN backend for a VM NIC.
 * @param config  Port configuration from SDN controller
 * @return Network backend handle, or NULL on failure
 */
net_backend_t *sdn_backend_create(const sdn_port_config_t *config);

/**
 * Destroy an SDN backend.
 * @param backend  Backend handle from sdn_backend_create()
 */
void sdn_backend_destroy(net_backend_t *backend);

/**
 * Install a flow rule into the local flow table.
 * @param backend   Backend handle
 * @param priority  Rule priority (higher = first checked)
 * @param match     Match criteria
 * @param action    Action to apply
 * @return 0 on success, -errno on failure
 */
int sdn_backend_install_flow(net_backend_t *backend, uint16_t priority,
                             const sdn_flow_match_t *match,
                             const sdn_flow_action_t *action);

/**
 * Get the backend operations table for the SDN backend.
 */
const net_backend_ops_t *sdn_backend_get_ops(void);

#endif /* QUANTAVIRT_SDN_BACKEND_H */
