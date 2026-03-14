// ===========================================================================
// QuantaNet Flow Compiler
// File: tools/quantacenter/src/sdn/flow_compiler.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Compiles high-level SDN policies (security groups, network config) into
// per-host flow table entries for the data plane agent.

use crate::sdn::network_manager::{FirewallRule, SdnPort};
use serde::{Deserialize, Serialize};

/// A compiled flow table entry for the data plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEntry {
    pub priority: i64,
    pub match_fields: FlowMatch,
    pub action: FlowAction,
}

/// Match fields for a flow entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowMatch {
    pub in_port: Option<String>,
    pub dl_type: Option<String>,
    pub dl_dst: Option<String>,
    pub nw_proto: Option<String>,
    pub tp_dst_min: Option<i64>,
    pub tp_dst_max: Option<i64>,
    pub vni: Option<i64>,
    pub remote_host: Option<String>,
}

/// Action for a flow entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowAction {
    Output { port: String },
    Flood,
    Encap { vni: i64, dst_host: String },
    Decap { out_port: String },
    Drop,
    Allow,
}

/// Compile security group rules into flow entries for a given port.
pub fn compile_sg_rules(
    port: &SdnPort,
    rules: &[FirewallRule],
    vni: i64,
) -> Vec<FlowEntry> {
    let mut flows = Vec::new();

    // Default ARP flood (high priority)
    flows.push(FlowEntry {
        priority: 1000,
        match_fields: FlowMatch {
            in_port: Some(port.vm_id.clone()),
            dl_type: Some("arp".into()),
            dl_dst: None,
            nw_proto: None,
            tp_dst_min: None,
            tp_dst_max: None,
            vni: Some(vni),
            remote_host: None,
        },
        action: FlowAction::Flood,
    });

    // Compile each firewall rule into a flow entry
    for rule in rules {
        if rule.direction == "ingress" {
            flows.push(FlowEntry {
                priority: rule.priority,
                match_fields: FlowMatch {
                    in_port: None,
                    dl_type: None,
                    dl_dst: Some(port.mac.clone()),
                    nw_proto: rule.protocol.clone(),
                    tp_dst_min: rule.port_min,
                    tp_dst_max: rule.port_max,
                    vni: Some(vni),
                    remote_host: None,
                },
                action: match rule.action.as_str() {
                    "allow" => FlowAction::Allow,
                    _ => FlowAction::Drop,
                },
            });
        }
    }

    // Default deny (lowest priority)
    flows.push(FlowEntry {
        priority: 100,
        match_fields: FlowMatch {
            in_port: None,
            dl_type: None,
            dl_dst: Some(port.mac.clone()),
            nw_proto: None,
            tp_dst_min: None,
            tp_dst_max: None,
            vni: Some(vni),
            remote_host: None,
        },
        action: FlowAction::Drop,
    });

    flows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_basic_rules() {
        let port = SdnPort {
            id: "p1".into(),
            network_id: "n1".into(),
            vm_id: "vm1".into(),
            mac: "52:54:00:12:34:56".into(),
            ip: Some("10.100.0.10".into()),
            sg_ids: "sg1".into(),
            host_id: "host-1".into(),
            state: "active".into(),
        };

        let rules = vec![FirewallRule {
            id: "r1".into(),
            sg_id: "sg1".into(),
            direction: "ingress".into(),
            protocol: Some("tcp".into()),
            port_min: Some(80),
            port_max: Some(80),
            remote_sg_id: None,
            remote_cidr: None,
            action: "allow".into(),
            priority: 600,
        }];

        let flows = compile_sg_rules(&port, &rules, 100);
        // Should have: ARP flood + 1 allow rule + default deny = 3
        assert_eq!(flows.len(), 3);
        assert_eq!(flows[0].priority, 1000); // ARP
        assert_eq!(flows[1].priority, 600); // Allow HTTP
        assert_eq!(flows[2].priority, 100); // Default deny
    }
}
