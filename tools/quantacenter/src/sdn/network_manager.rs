// ===========================================================================
// QuantaNet Network Manager
// File: tools/quantacenter/src/sdn/network_manager.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use serde::{Deserialize, Serialize};

/// Virtual network metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdnNetwork {
    pub id: String,
    pub name: String,
    pub vni: i64,
    pub subnet: String,
    pub gateway: Option<String>,
    pub dhcp_start: Option<String>,
    pub dhcp_end: Option<String>,
    pub mtu: i64,
    pub pqc_encrypted: bool,
    pub state: String,
    pub created_at: String,
}

/// Security group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGroup {
    pub id: String,
    pub name: String,
    pub network_id: String,
    pub description: String,
}

/// Firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub sg_id: String,
    pub direction: String,
    pub protocol: Option<String>,
    pub port_min: Option<i64>,
    pub port_max: Option<i64>,
    pub remote_sg_id: Option<String>,
    pub remote_cidr: Option<String>,
    pub action: String,
    pub priority: i64,
}

/// SDN port (VM NIC assignment).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdnPort {
    pub id: String,
    pub network_id: String,
    pub vm_id: String,
    pub mac: String,
    pub ip: Option<String>,
    pub sg_ids: String,
    pub host_id: String,
    pub state: String,
}

/// Tunnel record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdnTunnel {
    pub src_host: String,
    pub dst_host: String,
    pub tunnel_ip: Option<String>,
    pub state: String,
    pub pqc_session_id: Option<String>,
}
