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
    /// Certificate and key this agent authenticates with to peer agents
    /// during live migration (the same pair that serves its API). `None`
    /// when no certificate could be loaded; migration is then refused.
    pub migration_identity: Option<Arc<quantavirt_tls::hybrid::Identity>>,
    /// Open backup checkpoints (disk read / CBT endpoints).
    pub backups: crate::backup::BackupManager,
    /// Cluster membership, quorum lease and self-fencing (cluster.rs).
    pub cluster: crate::cluster::Cluster,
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
        let policy = crate::vm_launcher::LauncherPolicy::from_config(&config);
        let lease_file = config.cluster.lease_file.clone();
        Self {
            config,
            node_name,
            self_address,
            pqc_capable: detect_pqc_hardware(),
            started_at: Instant::now(),
            vm_controller: VmController::new(hypervisor_url, policy),
            guest_bridge: Arc::new(GuestBridge::new()),
            token,
            migration_identity: None,
            backups: crate::backup::BackupManager::new(),
            cluster: crate::cluster::Cluster::new(None, lease_file),
        }
    }

    /// Set the agent certificate (migration and cluster identity).
    pub fn set_identity(&mut self, identity: Arc<quantavirt_tls::hybrid::Identity>) {
        self.cluster = crate::cluster::Cluster::new(
            Some(identity.clone()),
            self.config.cluster.lease_file.clone(),
        );
        self.migration_identity = Some(identity);
    }
}

/// Detect whether a QUAC100 PQC accelerator is present (PCI 1DE5:0100).
fn detect_pqc_hardware() -> bool {
    let paths = crate::hw::HostPaths::system();
    match crate::hw::pci::scan(&paths).into_iter().find(|d| {
        d.kind == crate::hw::pci::DeviceKind::Accelerator(crate::hw::pci::AcceleratorKind::Quac100)
    }) {
        Some(d) => {
            tracing::info!("QUAC100 PQC accelerator detected at {}", d.address);
            true
        }
        None => false,
    }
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
