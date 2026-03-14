// ===========================================================================
// QuantaVirt Host Agent — SDN Data Plane Module
// File: tools/quantavirt-agent/src/sdn/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Software-defined networking data plane. Manages per-host virtual
// switching, VXLAN/Geneve overlay encapsulation, flow-based forwarding,
// stateful firewalling, QoS enforcement, and PQC-encrypted tunnel mesh.
// Receives flow tables from the QuantaCenter SDN Controller.

pub mod firewall;
pub mod geneve;
pub mod overlay;
pub mod pqc_fabric;
pub mod qos;
pub mod vswitch;

use serde::{Deserialize, Serialize};

/// SDN agent configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdnAgentConfig {
    /// VTEP (VXLAN Tunnel Endpoint) IP address
    pub vtep_ip: String,
    /// VXLAN UDP port (default: 4789)
    pub vxlan_port: u16,
    /// Enable PQC encryption on overlay tunnels
    pub pqc_enabled: bool,
    /// Maximum flow table entries
    pub max_flows: usize,
    /// Default MTU for overlay (accounts for encap overhead)
    pub overlay_mtu: u16,
}

impl Default for SdnAgentConfig {
    fn default() -> Self {
        Self {
            vtep_ip: "0.0.0.0".to_string(),
            vxlan_port: 4789,
            pqc_enabled: true,
            max_flows: 65536,
            overlay_mtu: 1450,
        }
    }
}

/// SDN agent status report sent to QuantaCenter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdnAgentStatus {
    pub host_id: String,
    pub vtep_ip: String,
    pub flows_installed: usize,
    pub ports_active: usize,
    pub tunnels_up: usize,
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
}

/// SDN agent managing local virtual networking.
pub struct SdnAgent {
    config: SdnAgentConfig,
    vswitch: vswitch::VirtualSwitch,
    firewall: firewall::FirewallEngine,
    qos: qos::QosEnforcer,
}

impl SdnAgent {
    /// Create a new SDN agent with the given configuration.
    pub fn new(config: SdnAgentConfig) -> Self {
        let vswitch = vswitch::VirtualSwitch::new(config.max_flows);
        let firewall = firewall::FirewallEngine::new();
        let qos = qos::QosEnforcer::new();
        Self {
            config,
            vswitch,
            firewall,
            qos,
        }
    }

    /// Get the virtual switch.
    pub fn vswitch(&self) -> &vswitch::VirtualSwitch {
        &self.vswitch
    }

    /// Get the firewall engine.
    pub fn firewall(&self) -> &firewall::FirewallEngine {
        &self.firewall
    }

    /// Get the QoS enforcer.
    pub fn qos(&self) -> &qos::QosEnforcer {
        &self.qos
    }

    /// Get the current agent status.
    pub fn status(&self, host_id: &str) -> SdnAgentStatus {
        let stats = self.vswitch.stats();
        SdnAgentStatus {
            host_id: host_id.to_string(),
            vtep_ip: self.config.vtep_ip.clone(),
            flows_installed: self.vswitch.flow_count(),
            ports_active: self.vswitch.port_count(),
            tunnels_up: 0,
            packets_forwarded: stats.packets_forwarded,
            packets_dropped: stats.packets_dropped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config() {
        let cfg = SdnAgentConfig::default();
        assert_eq!(cfg.vxlan_port, 4789);
        assert_eq!(cfg.overlay_mtu, 1450);
        assert!(cfg.pqc_enabled);
    }

    #[test]
    fn agent_creates() {
        let agent = SdnAgent::new(SdnAgentConfig::default());
        let status = agent.status("test-host");
        assert_eq!(status.host_id, "test-host");
        assert_eq!(status.flows_installed, 0);
        assert_eq!(status.ports_active, 0);
    }
}
