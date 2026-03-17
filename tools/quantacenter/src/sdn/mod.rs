// ===========================================================================
// QuantaCenter SDN Controller (QuantaNet)
// File: tools/quantacenter/src/sdn/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Software-Defined Networking controller. Manages virtual overlay networks
// (VXLAN/Geneve), security groups with micro-segmentation, IPAM,
// and PQC-encrypted tunnel fabric between hosts.

pub mod flow_compiler;
pub mod ipam;
pub mod network_manager;
pub mod policy_engine;

use serde::{Deserialize, Serialize};

/// SDN network states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkState {
    Active,
    Degraded,
    Offline,
}

impl NetworkState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "degraded" => Some(Self::Degraded),
            "offline" => Some(Self::Offline),
            _ => None,
        }
    }
}

/// Firewall rule direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

/// Firewall rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// SDN cluster status summary.
#[derive(Debug, Serialize)]
pub struct SdnStatus {
    pub networks_total: i64,
    pub networks_active: i64,
    pub ports_total: i64,
    pub security_groups_total: i64,
    pub tunnels_up: i64,
}

/// Default VXLAN port.
pub const VXLAN_PORT: u16 = 4789;

/// Maximum VNI value (24-bit).
pub const MAX_VNI: u32 = 16_777_215;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_state_round_trip() {
        let states = [
            NetworkState::Active,
            NetworkState::Degraded,
            NetworkState::Offline,
        ];
        for state in &states {
            let s = state.as_str();
            let parsed = NetworkState::from_str(s).unwrap();
            assert_eq!(*state, parsed);
        }
    }

    #[test]
    fn direction_strings() {
        assert_eq!(Direction::Ingress.as_str(), "ingress");
        assert_eq!(Direction::Egress.as_str(), "egress");
    }

    #[test]
    fn rule_action_strings() {
        assert_eq!(RuleAction::Allow.as_str(), "allow");
        assert_eq!(RuleAction::Deny.as_str(), "deny");
    }

    #[test]
    fn vxlan_constants() {
        assert_eq!(VXLAN_PORT, 4789);
        assert_eq!(MAX_VNI, 16_777_215);
    }
}
