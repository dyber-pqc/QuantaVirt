// ===========================================================================
// QuantaNet Policy Engine
// File: tools/quantacenter/src/sdn/policy_engine.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Evaluates security group rules against packet metadata to determine
// allow/deny decisions. Used by the flow compiler to generate per-host
// flow tables.

use crate::sdn::network_manager::FirewallRule;
use serde::{Deserialize, Serialize};

/// Packet match criteria (used for flow table generation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketMatch {
    pub direction: String,
    pub protocol: Option<String>,
    pub port: Option<i64>,
    pub source_cidr: Option<String>,
    pub source_sg: Option<String>,
}

/// Flow action result from policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
    NoMatch,
}

/// Evaluate a packet match against a set of firewall rules.
/// Rules are checked in priority order (highest first).
pub fn evaluate_rules(rules: &[FirewallRule], packet: &PacketMatch) -> PolicyDecision {
    // Sort by priority descending
    let mut sorted: Vec<&FirewallRule> = rules.iter().collect();
    sorted.sort_by(|a, b| b.priority.cmp(&a.priority));

    for rule in sorted {
        if matches_rule(rule, packet) {
            return match rule.action.as_str() {
                "allow" => PolicyDecision::Allow,
                "deny" => PolicyDecision::Deny,
                _ => PolicyDecision::Deny,
            };
        }
    }

    PolicyDecision::NoMatch
}

/// Check if a firewall rule matches the packet criteria.
fn matches_rule(rule: &FirewallRule, packet: &PacketMatch) -> bool {
    // Direction must match
    if rule.direction != packet.direction {
        return false;
    }

    // Protocol match (None means "any")
    if let Some(ref proto) = rule.protocol {
        if proto != "any" {
            if let Some(ref pkt_proto) = packet.protocol {
                if proto != pkt_proto {
                    return false;
                }
            }
        }
    }

    // Port match
    if let (Some(port_min), Some(port_max)) = (rule.port_min, rule.port_max) {
        if let Some(pkt_port) = packet.port {
            if pkt_port < port_min || pkt_port > port_max {
                return false;
            }
        }
    }

    // Source CIDR match (simplified — exact string match for now)
    if let Some(ref remote_cidr) = rule.remote_cidr {
        if let Some(ref src_cidr) = packet.source_cidr {
            if remote_cidr != src_cidr && remote_cidr != "0.0.0.0/0" {
                return false;
            }
        }
    }

    // Source SG match
    if let Some(ref remote_sg) = rule.remote_sg_id {
        if let Some(ref src_sg) = packet.source_sg {
            if remote_sg != src_sg {
                return false;
            }
        } else {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rule(
        direction: &str,
        protocol: Option<&str>,
        port_min: Option<i64>,
        port_max: Option<i64>,
        action: &str,
        priority: i64,
    ) -> FirewallRule {
        FirewallRule {
            id: "r1".into(),
            sg_id: "sg1".into(),
            direction: direction.into(),
            protocol: protocol.map(String::from),
            port_min,
            port_max,
            remote_sg_id: None,
            remote_cidr: None,
            action: action.into(),
            priority,
        }
    }

    #[test]
    fn allow_matching_rule() {
        let rules = vec![make_rule(
            "ingress",
            Some("tcp"),
            Some(80),
            Some(80),
            "allow",
            500,
        )];
        let packet = PacketMatch {
            direction: "ingress".into(),
            protocol: Some("tcp".into()),
            port: Some(80),
            source_cidr: None,
            source_sg: None,
        };
        assert_eq!(evaluate_rules(&rules, &packet), PolicyDecision::Allow);
    }

    #[test]
    fn deny_no_matching_rule() {
        let rules = vec![make_rule(
            "ingress",
            Some("tcp"),
            Some(80),
            Some(80),
            "allow",
            500,
        )];
        let packet = PacketMatch {
            direction: "ingress".into(),
            protocol: Some("tcp".into()),
            port: Some(443),
            source_cidr: None,
            source_sg: None,
        };
        assert_eq!(evaluate_rules(&rules, &packet), PolicyDecision::NoMatch);
    }

    #[test]
    fn priority_ordering() {
        let rules = vec![
            make_rule("ingress", Some("tcp"), Some(80), Some(80), "deny", 600),
            make_rule("ingress", Some("tcp"), Some(80), Some(80), "allow", 500),
        ];
        let packet = PacketMatch {
            direction: "ingress".into(),
            protocol: Some("tcp".into()),
            port: Some(80),
            source_cidr: None,
            source_sg: None,
        };
        // Higher priority deny should win
        assert_eq!(evaluate_rules(&rules, &packet), PolicyDecision::Deny);
    }
}
