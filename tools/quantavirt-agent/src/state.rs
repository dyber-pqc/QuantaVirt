// ===========================================================================
// QuantaVirt Host Agent — Shared Application State
// File: tools/quantavirt-agent/src/state.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use crate::config::Config;
use crate::controller::VmController;
use crate::guest::bridge::GuestBridge;
use std::sync::Arc;
use std::time::Instant;

/// Shared state accessible by all route handlers and background tasks.
pub struct AgentState {
    /// Agent configuration.
    pub config: Config,
    /// Node name (hostname or configured).
    pub node_name: String,
    /// Self-address URL for QuantaCenter to reach back.
    pub self_address: String,
    /// Whether this host has a QUAC100 PQC accelerator.
    pub pqc_capable: bool,
    /// Monotonic timestamp of when the agent started.
    pub started_at: Instant,
    /// VM lifecycle controller.
    pub vm_controller: VmController,
    /// Guest agent bridge (manages per-VM guest agent connections).
    pub guest_bridge: Arc<GuestBridge>,
    /// Shared bearer token that QuantaCenter must present to call the API.
    /// `None` means unconfigured — the API then fails closed.
    pub token: Option<String>,
}

impl AgentState {
    pub fn new(config: Config, node_name: String, self_address: String) -> Self {
        // Local hypervisor URL — None for now, will be configurable
        let hypervisor_url = None;
        // Resolve the API auth token from config, falling back to the
        // environment. Empty strings are treated as "unset".
        let token = config
            .auth
            .token
            .clone()
            .or_else(|| std::env::var("QUANTAVIRT_AGENT_TOKEN").ok())
            .filter(|t| !t.is_empty());
        Self {
            config,
            node_name,
            self_address,
            pqc_capable: detect_pqc_hardware(),
            started_at: Instant::now(),
            vm_controller: VmController::new(hypervisor_url),
            guest_bridge: Arc::new(GuestBridge::new()),
            token,
        }
    }
}

/// Detect whether a QUAC100 PQC accelerator is present.
/// Checks for the PCIe device via sysfs. Returns false if not found.
fn detect_pqc_hardware() -> bool {
    // QUAC100 PCI vendor:device = 1DE5:0100 (Dyber, Inc.)
    let sysfs_path = "/sys/bus/pci/devices";
    if let Ok(entries) = std::fs::read_dir(sysfs_path) {
        for entry in entries.flatten() {
            let vendor_path = entry.path().join("vendor");
            let device_path = entry.path().join("device");
            if let (Ok(vendor), Ok(device)) = (
                std::fs::read_to_string(&vendor_path),
                std::fs::read_to_string(&device_path),
            ) {
                if vendor.trim() == "0x1de5" && device.trim() == "0x0100" {
                    tracing::info!("QUAC100 PQC accelerator detected at {:?}", entry.path());
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_agent_state_new() {
        let config = crate::config::Config::default_config();
        let state = AgentState::new(
            config,
            "test-node".to_string(),
            "https://localhost:8080".to_string(),
        );
        assert_eq!(state.node_name, "test-node");
        assert_eq!(state.self_address, "https://localhost:8080");
        assert!(state.started_at.elapsed().as_secs() < 1);
    }
}
