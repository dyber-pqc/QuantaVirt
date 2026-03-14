// ===========================================================================
// QuantaNet Virtual Switch
// File: tools/quantavirt-agent/src/sdn/vswitch.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Software virtual switch implementing flow-based packet forwarding.
// Packets are matched against a flow table (priority-ordered rules),
// and the first matching rule's action is applied.
//
// The flow table is compiled by the QuantaCenter SDN Controller and
// pushed to each host's SDN agent. Local flow changes are rare
// (only for fast-path ARP learning).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// Maximum flow table entries.
pub const MAX_FLOW_TABLE_SIZE: usize = 65536;

/// Port number type.
pub type PortId = u32;

/// VXLAN Network Identifier (24-bit).
pub type Vni = u32;

/// Flow match criteria.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowMatch {
    /// Input port (0 = any)
    pub in_port: PortId,
    /// VXLAN Network Identifier (0 = any)
    pub vni: Vni,
    /// Source MAC (empty = any)
    pub src_mac: String,
    /// Destination MAC (empty = any)
    pub dst_mac: String,
    /// EtherType (0 = any): 0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6
    pub ethertype: u16,
    /// IP protocol (0 = any): 6 = TCP, 17 = UDP, 1 = ICMP
    pub ip_proto: u8,
    /// Destination port (0 = any)
    pub dst_port: u16,
    /// Source CIDR (empty = any)
    pub src_cidr: String,
    /// Destination CIDR (empty = any)
    pub dst_cidr: String,
}

impl Default for FlowMatch {
    fn default() -> Self {
        Self {
            in_port: 0,
            vni: 0,
            src_mac: String::new(),
            dst_mac: String::new(),
            ethertype: 0,
            ip_proto: 0,
            dst_port: 0,
            src_cidr: String::new(),
            dst_cidr: String::new(),
        }
    }
}

/// Flow action to apply when a rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowAction {
    /// Forward to a specific output port
    Output(PortId),
    /// Flood to all ports in the same VNI
    Flood,
    /// Drop the packet
    Drop,
    /// Encapsulate in VXLAN and send to tunnel port
    Encap { vni: Vni, remote_vtep: String },
    /// Decapsulate from VXLAN and forward locally
    Decap { out_port: PortId },
    /// Send to the controller (for ARP learning, etc.)
    Controller,
}

/// A single flow rule in the flow table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRule {
    pub id: String,
    pub priority: u16,
    pub match_criteria: FlowMatch,
    pub action: FlowAction,
    pub packet_count: u64,
    pub byte_count: u64,
}

/// A virtual port on the switch (connected to a VM NIC).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VPort {
    pub port_id: PortId,
    pub vm_id: String,
    pub mac: String,
    pub vni: Vni,
    pub state: String,
}

/// Virtual switch statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SwitchStats {
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
    pub packets_flooded: u64,
    pub packets_to_controller: u64,
    pub flow_hits: u64,
    pub flow_misses: u64,
}

/// The virtual switch managing local flow-based forwarding.
pub struct VirtualSwitch {
    max_flows: usize,
    flows: Mutex<Vec<FlowRule>>,
    ports: Mutex<HashMap<PortId, VPort>>,
    stats: Mutex<SwitchStats>,
    next_port_id: Mutex<PortId>,
}

impl VirtualSwitch {
    /// Create a new virtual switch.
    pub fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            flows: Mutex::new(Vec::new()),
            ports: Mutex::new(HashMap::new()),
            stats: Mutex::new(SwitchStats::default()),
            next_port_id: Mutex::new(1),
        }
    }

    /// Install a flow rule. Rules are kept sorted by priority (highest first).
    pub fn install_flow(&self, rule: FlowRule) -> Result<(), String> {
        let mut flows = self.flows.lock().unwrap();
        if flows.len() >= self.max_flows {
            return Err("Flow table full".to_string());
        }

        // Remove existing rule with same ID
        flows.retain(|f| f.id != rule.id);

        // Insert and sort by priority (descending)
        flows.push(rule);
        flows.sort_by(|a, b| b.priority.cmp(&a.priority));
        Ok(())
    }

    /// Remove a flow rule by ID.
    pub fn remove_flow(&self, flow_id: &str) -> Result<(), String> {
        let mut flows = self.flows.lock().unwrap();
        let before = flows.len();
        flows.retain(|f| f.id != flow_id);
        if flows.len() < before {
            Ok(())
        } else {
            Err(format!("Flow '{}' not found", flow_id))
        }
    }

    /// Replace the entire flow table (used when controller pushes updates).
    pub fn replace_flow_table(&self, new_flows: Vec<FlowRule>) -> Result<(), String> {
        if new_flows.len() > self.max_flows {
            return Err(format!(
                "Flow table too large: {} > {}",
                new_flows.len(), self.max_flows
            ));
        }
        let mut flows = self.flows.lock().unwrap();
        *flows = new_flows;
        flows.sort_by(|a, b| b.priority.cmp(&a.priority));
        Ok(())
    }

    /// Match a packet against the flow table. Returns the action for the
    /// first matching rule (highest priority).
    pub fn lookup_flow(&self, packet_match: &FlowMatch) -> Option<FlowAction> {
        let mut flows = self.flows.lock().unwrap();
        let mut stats = self.stats.lock().unwrap();

        for flow in flows.iter_mut() {
            if matches_rule(&flow.match_criteria, packet_match) {
                flow.packet_count += 1;
                stats.flow_hits += 1;
                return Some(flow.action.clone());
            }
        }
        stats.flow_misses += 1;
        None
    }

    /// Process a packet through the switch pipeline.
    /// Returns the action to apply.
    pub fn process_packet(&self, packet_match: &FlowMatch) -> FlowAction {
        let mut stats = self.stats.lock().unwrap();

        if let Some(action) = {
            drop(stats);
            self.lookup_flow(packet_match)
        } {
            let mut stats = self.stats.lock().unwrap();
            match &action {
                FlowAction::Output(_) | FlowAction::Decap { .. } => {
                    stats.packets_forwarded += 1;
                }
                FlowAction::Drop => {
                    stats.packets_dropped += 1;
                }
                FlowAction::Flood => {
                    stats.packets_flooded += 1;
                }
                FlowAction::Controller => {
                    stats.packets_to_controller += 1;
                }
                FlowAction::Encap { .. } => {
                    stats.packets_forwarded += 1;
                }
            }
            action
        } else {
            // Default: drop
            let mut stats = self.stats.lock().unwrap();
            stats.packets_dropped += 1;
            FlowAction::Drop
        }
    }

    /// Add a virtual port for a VM.
    pub fn add_port(&self, vm_id: &str, mac: &str, vni: Vni) -> PortId {
        let mut next = self.next_port_id.lock().unwrap();
        let port_id = *next;
        *next += 1;
        drop(next);

        let port = VPort {
            port_id,
            vm_id: vm_id.to_string(),
            mac: mac.to_string(),
            vni,
            state: "active".to_string(),
        };

        let mut ports = self.ports.lock().unwrap();
        ports.insert(port_id, port);
        port_id
    }

    /// Remove a virtual port.
    pub fn remove_port(&self, port_id: PortId) -> Result<(), String> {
        let mut ports = self.ports.lock().unwrap();
        ports.remove(&port_id)
            .map(|_| ())
            .ok_or_else(|| format!("Port {} not found", port_id))
    }

    /// List all ports.
    pub fn list_ports(&self) -> Vec<VPort> {
        let ports = self.ports.lock().unwrap();
        ports.values().cloned().collect()
    }

    /// Get the number of flows installed.
    pub fn flow_count(&self) -> usize {
        let flows = self.flows.lock().unwrap();
        flows.len()
    }

    /// Get the number of active ports.
    pub fn port_count(&self) -> usize {
        let ports = self.ports.lock().unwrap();
        ports.len()
    }

    /// Get switch statistics.
    pub fn stats(&self) -> SwitchStats {
        let stats = self.stats.lock().unwrap();
        stats.clone()
    }

    /// Reset statistics.
    pub fn reset_stats(&self) {
        let mut stats = self.stats.lock().unwrap();
        *stats = SwitchStats::default();
    }
}

/// Check if a packet matches a flow rule's criteria.
/// Empty/zero fields are wildcards (match anything).
fn matches_rule(rule: &FlowMatch, packet: &FlowMatch) -> bool {
    if rule.in_port != 0 && rule.in_port != packet.in_port {
        return false;
    }
    if rule.vni != 0 && rule.vni != packet.vni {
        return false;
    }
    if !rule.src_mac.is_empty() && rule.src_mac != packet.src_mac {
        return false;
    }
    if !rule.dst_mac.is_empty() && rule.dst_mac != packet.dst_mac {
        return false;
    }
    if rule.ethertype != 0 && rule.ethertype != packet.ethertype {
        return false;
    }
    if rule.ip_proto != 0 && rule.ip_proto != packet.ip_proto {
        return false;
    }
    if rule.dst_port != 0 && rule.dst_port != packet.dst_port {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_install_and_lookup_flow() {
        let sw = VirtualSwitch::new(1024);
        sw.install_flow(FlowRule {
            id: "f1".to_string(),
            priority: 100,
            match_criteria: FlowMatch {
                in_port: 1,
                ethertype: 0x0800,
                ip_proto: 6,
                dst_port: 80,
                ..Default::default()
            },
            action: FlowAction::Output(2),
            packet_count: 0,
            byte_count: 0,
        }).unwrap();

        // Matching packet
        let result = sw.lookup_flow(&FlowMatch {
            in_port: 1,
            ethertype: 0x0800,
            ip_proto: 6,
            dst_port: 80,
            ..Default::default()
        });
        assert_eq!(result, Some(FlowAction::Output(2)));

        // Non-matching packet (different port)
        let result = sw.lookup_flow(&FlowMatch {
            in_port: 1,
            ethertype: 0x0800,
            ip_proto: 6,
            dst_port: 443,
            ..Default::default()
        });
        assert_eq!(result, None);
    }

    #[test]
    fn test_priority_ordering() {
        let sw = VirtualSwitch::new(1024);

        // Low priority: drop all
        sw.install_flow(FlowRule {
            id: "default-drop".to_string(),
            priority: 1,
            match_criteria: FlowMatch::default(), // wildcard
            action: FlowAction::Drop,
            packet_count: 0,
            byte_count: 0,
        }).unwrap();

        // High priority: allow port 80
        sw.install_flow(FlowRule {
            id: "allow-http".to_string(),
            priority: 100,
            match_criteria: FlowMatch {
                dst_port: 80,
                ..Default::default()
            },
            action: FlowAction::Output(1),
            packet_count: 0,
            byte_count: 0,
        }).unwrap();

        // Port 80 → allowed (high priority)
        let result = sw.lookup_flow(&FlowMatch {
            dst_port: 80,
            ..Default::default()
        });
        assert_eq!(result, Some(FlowAction::Output(1)));

        // Port 443 → dropped (default rule)
        let result = sw.lookup_flow(&FlowMatch {
            dst_port: 443,
            ..Default::default()
        });
        assert_eq!(result, Some(FlowAction::Drop));
    }

    #[test]
    fn test_flow_table_replacement() {
        let sw = VirtualSwitch::new(1024);
        sw.install_flow(FlowRule {
            id: "old".to_string(),
            priority: 100,
            match_criteria: FlowMatch::default(),
            action: FlowAction::Drop,
            packet_count: 0,
            byte_count: 0,
        }).unwrap();

        sw.replace_flow_table(vec![
            FlowRule {
                id: "new1".to_string(),
                priority: 200,
                match_criteria: FlowMatch::default(),
                action: FlowAction::Output(1),
                packet_count: 0,
                byte_count: 0,
            },
        ]).unwrap();

        assert_eq!(sw.flow_count(), 1);
        let result = sw.lookup_flow(&FlowMatch::default());
        assert_eq!(result, Some(FlowAction::Output(1)));
    }

    #[test]
    fn test_port_management() {
        let sw = VirtualSwitch::new(1024);
        let p1 = sw.add_port("vm-01", "52:54:00:12:34:56", 100);
        let p2 = sw.add_port("vm-02", "52:54:00:12:34:57", 100);

        assert_eq!(sw.port_count(), 2);

        sw.remove_port(p1).unwrap();
        assert_eq!(sw.port_count(), 1);

        assert!(sw.remove_port(999).is_err());
        let _ = p2; // keep p2
    }

    #[test]
    fn test_process_packet_stats() {
        let sw = VirtualSwitch::new(1024);
        sw.install_flow(FlowRule {
            id: "allow".to_string(),
            priority: 100,
            match_criteria: FlowMatch { dst_port: 80, ..Default::default() },
            action: FlowAction::Output(1),
            packet_count: 0,
            byte_count: 0,
        }).unwrap();

        sw.process_packet(&FlowMatch { dst_port: 80, ..Default::default() });
        sw.process_packet(&FlowMatch { dst_port: 443, ..Default::default() });

        let stats = sw.stats();
        assert_eq!(stats.packets_forwarded, 1);
        assert_eq!(stats.packets_dropped, 1);
    }
}
