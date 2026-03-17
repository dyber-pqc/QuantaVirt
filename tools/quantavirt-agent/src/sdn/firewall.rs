// ===========================================================================
// QuantaNet Stateful Firewall
// File: tools/quantavirt-agent/src/sdn/firewall.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Stateful packet filter with connection tracking. Enforces security
// group rules from the QuantaCenter SDN Controller:
// - TCP/UDP connection tracking (5-tuple state machine)
// - Security group membership per VM port
// - Direction-aware rules (ingress/egress)
// - Default deny policy

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// Connection tracking 5-tuple key.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnTrackKey {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8, // 6=TCP, 17=UDP, 1=ICMP
}

/// Connection state (simplified TCP state machine).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnState {
    New,
    Established,
    Related,
    Closing,
    Closed,
}

/// Connection tracking entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnTrackEntry {
    pub key: ConnTrackKey,
    pub state: ConnState,
    pub packets: u64,
    pub bytes: u64,
    #[serde(skip)]
    pub last_seen: Option<Instant>,
    pub timeout_secs: u64,
}

/// Firewall rule matching criteria.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub direction: Direction,
    pub protocol: Option<u8>,
    pub port_min: Option<u16>,
    pub port_max: Option<u16>,
    pub remote_cidr: Option<String>,
    pub remote_sg_id: Option<String>,
    pub action: RuleAction,
    pub priority: u16,
}

/// Rule direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Ingress,
    Egress,
}

/// Rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Allow,
    Deny,
}

/// Firewall verdict for a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
}

/// Stateful firewall engine.
pub struct FirewallEngine {
    /// Rules indexed by security group ID
    rules: Mutex<HashMap<String, Vec<FirewallRule>>>,
    /// Connection tracking table
    conntrack: Mutex<HashMap<ConnTrackKey, ConnTrackEntry>>,
    /// Connection tracking timeout (seconds)
    timeout_secs: u64,
    /// Statistics
    stats: Mutex<FirewallStats>,
}

/// Firewall statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallStats {
    pub packets_accepted: u64,
    pub packets_dropped: u64,
    pub connections_tracked: u64,
    pub connections_expired: u64,
}

impl FirewallEngine {
    /// Create a new firewall engine.
    pub fn new() -> Self {
        Self {
            rules: Mutex::new(HashMap::new()),
            conntrack: Mutex::new(HashMap::new()),
            timeout_secs: 300, // 5 minutes default
            stats: Mutex::new(FirewallStats::default()),
        }
    }

    /// Set rules for a security group.
    pub fn set_rules(&self, sg_id: &str, rules: Vec<FirewallRule>) {
        let mut all_rules = self.rules.lock().unwrap();
        all_rules.insert(sg_id.to_string(), rules);
    }

    /// Remove all rules for a security group.
    pub fn remove_rules(&self, sg_id: &str) {
        let mut all_rules = self.rules.lock().unwrap();
        all_rules.remove(sg_id);
    }

    /// Check a packet against security group rules.
    /// First checks conntrack for established connections, then evaluates rules.
    #[allow(clippy::too_many_arguments)]
    pub fn check_packet(
        &self,
        sg_ids: &[String],
        direction: Direction,
        src_ip: &str,
        dst_ip: &str,
        src_port: u16,
        dst_port: u16,
        protocol: u8,
    ) -> Verdict {
        let key = ConnTrackKey {
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port,
            dst_port,
            protocol,
        };

        // Check conntrack first — established connections are always allowed
        {
            let mut ct = self.conntrack.lock().unwrap();
            if let Some(entry) = ct.get_mut(&key) {
                if entry.state == ConnState::Established || entry.state == ConnState::Related {
                    entry.packets += 1;
                    entry.last_seen = Some(Instant::now());
                    let mut stats = self.stats.lock().unwrap();
                    stats.packets_accepted += 1;
                    return Verdict::Accept;
                }
            }
            // Also check reverse direction (reply packets)
            let reverse_key = ConnTrackKey {
                src_ip: dst_ip.to_string(),
                dst_ip: src_ip.to_string(),
                src_port: dst_port,
                dst_port: src_port,
                protocol,
            };
            if let Some(entry) = ct.get_mut(&reverse_key) {
                if entry.state == ConnState::New || entry.state == ConnState::Established {
                    entry.state = ConnState::Established;
                    entry.packets += 1;
                    entry.last_seen = Some(Instant::now());
                    let mut stats = self.stats.lock().unwrap();
                    stats.packets_accepted += 1;
                    return Verdict::Accept;
                }
            }
        }

        // Evaluate rules
        let rules = self.rules.lock().unwrap();
        for sg_id in sg_ids {
            if let Some(sg_rules) = rules.get(sg_id) {
                let mut matching_rules: Vec<&FirewallRule> = sg_rules
                    .iter()
                    .filter(|r| r.direction == direction)
                    .filter(|r| rule_matches(r, protocol, dst_port))
                    .collect();
                matching_rules.sort_by(|a, b| b.priority.cmp(&a.priority));

                if let Some(rule) = matching_rules.first() {
                    match rule.action {
                        RuleAction::Allow => {
                            // Add to conntrack
                            drop(rules);
                            self.track_connection(key);
                            let mut stats = self.stats.lock().unwrap();
                            stats.packets_accepted += 1;
                            return Verdict::Accept;
                        }
                        RuleAction::Deny => {
                            let mut stats = self.stats.lock().unwrap();
                            stats.packets_dropped += 1;
                            return Verdict::Drop;
                        }
                    }
                }
            }
        }

        // Default deny
        let mut stats = self.stats.lock().unwrap();
        stats.packets_dropped += 1;
        Verdict::Drop
    }

    /// Add a connection to the tracking table.
    fn track_connection(&self, key: ConnTrackKey) {
        let mut ct = self.conntrack.lock().unwrap();
        let entry = ConnTrackEntry {
            key: key.clone(),
            state: ConnState::New,
            packets: 1,
            bytes: 0,
            last_seen: Some(Instant::now()),
            timeout_secs: self.timeout_secs,
        };
        ct.insert(key, entry);
        let mut stats = self.stats.lock().unwrap();
        stats.connections_tracked += 1;
    }

    /// Expire old connections from the conntrack table.
    pub fn expire_connections(&self) -> usize {
        let mut ct = self.conntrack.lock().unwrap();
        let now = Instant::now();
        let before = ct.len();
        ct.retain(|_, entry| {
            if let Some(last_seen) = entry.last_seen {
                now.duration_since(last_seen).as_secs() < entry.timeout_secs
            } else {
                true
            }
        });
        let expired = before - ct.len();
        if expired > 0 {
            let mut stats = self.stats.lock().unwrap();
            stats.connections_expired += expired as u64;
        }
        expired
    }

    /// Get conntrack table size.
    pub fn conntrack_count(&self) -> usize {
        let ct = self.conntrack.lock().unwrap();
        ct.len()
    }

    /// Get firewall statistics.
    pub fn stats(&self) -> FirewallStats {
        let stats = self.stats.lock().unwrap();
        stats.clone()
    }
}

impl Default for FirewallEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Check if a rule matches a packet's protocol and port.
fn rule_matches(rule: &FirewallRule, protocol: u8, dst_port: u16) -> bool {
    if let Some(rule_proto) = rule.protocol {
        if rule_proto != protocol {
            return false;
        }
    }
    if let (Some(min), Some(max)) = (rule.port_min, rule.port_max) {
        if dst_port < min || dst_port > max {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_deny() {
        let fw = FirewallEngine::new();
        let verdict = fw.check_packet(
            &["sg-1".to_string()],
            Direction::Ingress,
            "10.0.0.1",
            "10.0.0.2",
            12345,
            80,
            6,
        );
        assert_eq!(verdict, Verdict::Drop);
    }

    #[test]
    fn test_allow_rule() {
        let fw = FirewallEngine::new();
        fw.set_rules(
            "sg-web",
            vec![FirewallRule {
                id: "allow-http".to_string(),
                direction: Direction::Ingress,
                protocol: Some(6),
                port_min: Some(80),
                port_max: Some(80),
                remote_cidr: None,
                remote_sg_id: None,
                action: RuleAction::Allow,
                priority: 100,
            }],
        );

        // Port 80 → allowed
        let verdict = fw.check_packet(
            &["sg-web".to_string()],
            Direction::Ingress,
            "10.0.0.1",
            "10.0.0.2",
            12345,
            80,
            6,
        );
        assert_eq!(verdict, Verdict::Accept);

        // Port 443 → denied (no matching rule)
        let verdict = fw.check_packet(
            &["sg-web".to_string()],
            Direction::Ingress,
            "10.0.0.1",
            "10.0.0.2",
            12345,
            443,
            6,
        );
        assert_eq!(verdict, Verdict::Drop);
    }

    #[test]
    fn test_conntrack_return_traffic() {
        let fw = FirewallEngine::new();
        fw.set_rules(
            "sg-web",
            vec![FirewallRule {
                id: "allow-http".to_string(),
                direction: Direction::Ingress,
                protocol: Some(6),
                port_min: Some(80),
                port_max: Some(80),
                remote_cidr: None,
                remote_sg_id: None,
                action: RuleAction::Allow,
                priority: 100,
            }],
        );

        // Initial packet → allowed (creates conntrack entry)
        fw.check_packet(
            &["sg-web".to_string()],
            Direction::Ingress,
            "10.0.0.1",
            "10.0.0.2",
            12345,
            80,
            6,
        );
        assert_eq!(fw.conntrack_count(), 1);

        // Return traffic (reverse direction) → allowed by conntrack
        let verdict = fw.check_packet(
            &["sg-web".to_string()],
            Direction::Egress,
            "10.0.0.2",
            "10.0.0.1",
            80,
            12345,
            6,
        );
        assert_eq!(verdict, Verdict::Accept);
    }

    #[test]
    fn test_deny_rule() {
        let fw = FirewallEngine::new();
        fw.set_rules(
            "sg-restricted",
            vec![FirewallRule {
                id: "deny-ssh".to_string(),
                direction: Direction::Ingress,
                protocol: Some(6),
                port_min: Some(22),
                port_max: Some(22),
                remote_cidr: None,
                remote_sg_id: None,
                action: RuleAction::Deny,
                priority: 100,
            }],
        );

        let verdict = fw.check_packet(
            &["sg-restricted".to_string()],
            Direction::Ingress,
            "10.0.0.1",
            "10.0.0.2",
            12345,
            22,
            6,
        );
        assert_eq!(verdict, Verdict::Drop);
    }

    #[test]
    fn test_stats() {
        let fw = FirewallEngine::new();
        fw.check_packet(&[], Direction::Ingress, "1.1.1.1", "2.2.2.2", 1, 80, 6);
        fw.check_packet(&[], Direction::Ingress, "1.1.1.1", "2.2.2.2", 1, 443, 6);

        let stats = fw.stats();
        assert_eq!(stats.packets_dropped, 2);
    }
}
