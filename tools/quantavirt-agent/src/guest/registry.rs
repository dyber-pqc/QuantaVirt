// ===========================================================================
// QuantaVirt Host Agent — Guest Agent Registry
// File: tools/quantavirt-agent/src/guest/registry.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Tracks which VMs on this host have active guest agents and their current
// state. Thread-safe via interior mutability (Mutex).

use super::bridge::GuestInfo;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// Status of a guest agent for a single VM.
#[derive(Debug, Clone, Serialize)]
pub struct GuestAgentStatus {
    pub vm_id: String,
    pub state: String,
    pub agent_version: Option<String>,
    pub os_type: Option<String>,
    pub os_name: Option<String>,
    pub hostname: Option<String>,
    pub last_heartbeat_secs_ago: Option<u64>,
    pub capabilities: Vec<String>,
    #[serde(skip)]
    pub last_heartbeat_at: Option<Instant>,
    #[serde(skip)]
    pub last_info: Option<GuestInfo>,
}

/// Summary of all guest agents on this host.
#[derive(Debug, Clone, Serialize)]
pub struct GuestAgentSummary {
    pub total_vms: usize,
    pub agents_connected: usize,
    pub agents_disconnected: usize,
    pub agents: Vec<GuestAgentStatus>,
}

/// Thread-safe registry of guest agents on this host.
pub struct GuestAgentRegistry {
    agents: Mutex<HashMap<String, GuestAgentEntry>>,
}

/// Internal entry for a tracked guest agent.
struct GuestAgentEntry {
    vm_id: String,
    state: String,
    last_heartbeat: Option<Instant>,
    info: Option<GuestInfo>,
}

impl GuestAgentRegistry {
    /// Create a new empty registry.
    pub fn new() -> Self {
        Self {
            agents: Mutex::new(HashMap::new()),
        }
    }

    /// Update or register a guest agent with new heartbeat info.
    pub fn update_agent(&self, vm_id: &str, info: GuestInfo) {
        let mut agents = self.agents.lock().unwrap();
        let entry = agents.entry(vm_id.to_string()).or_insert_with(|| {
            tracing::info!("Guest agent connected for VM '{}'", vm_id);
            GuestAgentEntry {
                vm_id: vm_id.to_string(),
                state: "connected".to_string(),
                last_heartbeat: None,
                info: None,
            }
        });
        entry.state = "connected".to_string();
        entry.last_heartbeat = Some(Instant::now());
        entry.info = Some(info);
    }

    /// Get the status of a specific guest agent.
    pub fn get_agent(&self, vm_id: &str) -> Option<GuestAgentStatus> {
        let agents = self.agents.lock().unwrap();
        agents.get(vm_id).map(|entry| self.entry_to_status(entry))
    }

    /// List all tracked guest agents.
    pub fn list_agents(&self) -> Vec<GuestAgentStatus> {
        let agents = self.agents.lock().unwrap();
        agents
            .values()
            .map(|entry| self.entry_to_status(entry))
            .collect()
    }

    /// Get a summary of guest agent status.
    pub fn summary(&self) -> GuestAgentSummary {
        let agents = self.list_agents();
        let connected = agents.iter().filter(|a| a.state == "connected").count();
        GuestAgentSummary {
            total_vms: agents.len(),
            agents_connected: connected,
            agents_disconnected: agents.len() - connected,
            agents,
        }
    }

    /// Mark a guest agent as disconnected.
    pub fn set_disconnected(&self, vm_id: &str) {
        let mut agents = self.agents.lock().unwrap();
        if let Some(entry) = agents.get_mut(vm_id) {
            tracing::warn!("Guest agent disconnected for VM '{}'", vm_id);
            entry.state = "disconnected".to_string();
        }
    }

    /// Remove a guest agent from the registry (VM destroyed).
    pub fn remove_agent(&self, vm_id: &str) {
        let mut agents = self.agents.lock().unwrap();
        agents.remove(vm_id);
        tracing::info!("Guest agent removed for VM '{}'", vm_id);
    }

    /// Mark agents as disconnected if no heartbeat within the given timeout.
    pub fn check_timeouts(&self, timeout_secs: u64) {
        let mut agents = self.agents.lock().unwrap();
        let now = Instant::now();
        for entry in agents.values_mut() {
            if entry.state == "connected" {
                if let Some(last) = entry.last_heartbeat {
                    if now.duration_since(last).as_secs() > timeout_secs {
                        tracing::warn!(
                            "Guest agent for VM '{}' timed out (no heartbeat for {}s)",
                            entry.vm_id,
                            timeout_secs
                        );
                        entry.state = "disconnected".to_string();
                    }
                }
            }
        }
    }

    /// Convert an internal entry to the public status struct.
    fn entry_to_status(&self, entry: &GuestAgentEntry) -> GuestAgentStatus {
        let secs_ago = entry.last_heartbeat.map(|t| t.elapsed().as_secs());
        GuestAgentStatus {
            vm_id: entry.vm_id.clone(),
            state: entry.state.clone(),
            agent_version: entry.info.as_ref().map(|i| i.agent_version.clone()),
            os_type: entry.info.as_ref().map(|i| i.os_type.clone()),
            os_name: entry.info.as_ref().map(|i| i.os_name.clone()),
            hostname: entry.info.as_ref().map(|i| i.hostname.clone()),
            last_heartbeat_secs_ago: secs_ago,
            capabilities: entry
                .info
                .as_ref()
                .map(|i| i.agent_capabilities.clone())
                .unwrap_or_default(),
            last_heartbeat_at: entry.last_heartbeat,
            last_info: entry.info.clone(),
        }
    }
}

impl Default for GuestAgentRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::super::bridge::{GuestInfo, MemoryInfo};
    use super::*;

    fn sample_info(hostname: &str) -> GuestInfo {
        GuestInfo {
            agent_version: "1.0.0".to_string(),
            os_type: "linux".to_string(),
            os_name: "Ubuntu 24.04".to_string(),
            kernel: Some("6.8.0".to_string()),
            hostname: hostname.to_string(),
            uptime_secs: 3600,
            interfaces: vec![],
            memory: MemoryInfo {
                total_kb: 4194304,
                free_kb: 2097152,
                available_kb: 3145728,
                cached_kb: 524288,
            },
            disk_usage: vec![],
            agent_capabilities: vec!["shutdown".to_string()],
        }
    }

    #[test]
    fn test_registry_empty() {
        let reg = GuestAgentRegistry::new();
        assert!(reg.list_agents().is_empty());
        assert_eq!(reg.summary().total_vms, 0);
    }

    #[test]
    fn test_registry_add_agent() {
        let reg = GuestAgentRegistry::new();
        reg.update_agent("vm-01", sample_info("web-01"));

        let agents = reg.list_agents();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].vm_id, "vm-01");
        assert_eq!(agents[0].state, "connected");
        assert_eq!(agents[0].hostname.as_deref(), Some("web-01"));
    }

    #[test]
    fn test_registry_disconnect() {
        let reg = GuestAgentRegistry::new();
        reg.update_agent("vm-01", sample_info("web-01"));
        reg.set_disconnected("vm-01");

        let status = reg.get_agent("vm-01").unwrap();
        assert_eq!(status.state, "disconnected");
    }

    #[test]
    fn test_registry_remove() {
        let reg = GuestAgentRegistry::new();
        reg.update_agent("vm-01", sample_info("web-01"));
        reg.remove_agent("vm-01");

        assert!(reg.get_agent("vm-01").is_none());
        assert!(reg.list_agents().is_empty());
    }

    #[test]
    fn test_registry_summary() {
        let reg = GuestAgentRegistry::new();
        reg.update_agent("vm-01", sample_info("web-01"));
        reg.update_agent("vm-02", sample_info("db-01"));
        reg.set_disconnected("vm-02");

        let summary = reg.summary();
        assert_eq!(summary.total_vms, 2);
        assert_eq!(summary.agents_connected, 1);
        assert_eq!(summary.agents_disconnected, 1);
    }

    #[test]
    fn test_registry_update_existing() {
        let reg = GuestAgentRegistry::new();
        reg.update_agent("vm-01", sample_info("web-01"));
        reg.set_disconnected("vm-01");

        // Re-connect via heartbeat
        reg.update_agent("vm-01", sample_info("web-01-updated"));

        let status = reg.get_agent("vm-01").unwrap();
        assert_eq!(status.state, "connected");
        assert_eq!(status.hostname.as_deref(), Some("web-01-updated"));
    }
}
