// ===========================================================================
// QuantaVirt Host Agent — Guest Agent Bridge
// File: tools/quantavirt-agent/src/guest/bridge.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Per-VM guest agent connection manager. Routes messages between the host
// agent HTTP API and guest agent instances running inside VMs via VirtIO
// console ports.

use super::registry::GuestAgentRegistry;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Message types for host-to-guest communication.
/// Matches the protocol defined in quantavirt-guest-agent/src/protocol.rs.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    PingRequest = 0x0001,
    HeartbeatResponse = 0x0002,
    ShutdownRequest = 0x0010,
    ShutdownAck = 0x0011,
    TimeSyncRequest = 0x0020,
    TimeSyncResponse = 0x0021,
    GetInfoRequest = 0x0030,
    InfoResponse = 0x0031,
    FileTransferStart = 0x0040,
    FileTransferAck = 0x0041,
    ExecRequest = 0x0050,
    ExecResponse = 0x0051,
    FreezeRequest = 0x0060,
    FreezeAck = 0x0061,
    ThawRequest = 0x0062,
    ThawAck = 0x0063,
}

/// Shutdown mode for guest shutdown requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShutdownMode {
    Graceful,
    Force,
    Reboot,
}

/// Request to execute a command in a guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestExecRequest {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Timeout in seconds (default: 30)
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    30
}

/// Response from guest command execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestExecResponse {
    pub vm_id: String,
    pub command: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub status: String,
}

/// Guest info as reported by the guest agent heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInfo {
    pub agent_version: String,
    pub os_type: String,
    pub os_name: String,
    pub kernel: Option<String>,
    pub hostname: String,
    pub uptime_secs: u64,
    pub interfaces: Vec<InterfaceInfo>,
    pub memory: MemoryInfo,
    pub disk_usage: Vec<DiskUsage>,
    pub agent_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub mac: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_kb: u64,
    pub free_kb: u64,
    pub available_kb: u64,
    pub cached_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    pub total_gb: f64,
    pub used_gb: f64,
}

/// The guest agent bridge manages communication with guest agents in VMs.
///
/// In production, this would open VirtIO console ports and maintain
/// persistent connections to each VM's guest agent. For the initial
/// implementation, it manages the registry and provides message routing
/// stubs that will be connected to actual VirtIO I/O paths.
pub struct GuestBridge {
    registry: Arc<GuestAgentRegistry>,
}

impl GuestBridge {
    /// Create a new guest bridge with its own registry.
    pub fn new() -> Self {
        Self {
            registry: Arc::new(GuestAgentRegistry::new()),
        }
    }

    /// Get a reference to the guest agent registry.
    pub fn registry(&self) -> &Arc<GuestAgentRegistry> {
        &self.registry
    }

    /// Send a ping/heartbeat request to a guest agent.
    /// Returns the guest info if the agent responds.
    pub async fn ping(&self, vm_id: &str) -> Result<GuestInfo, String> {
        // Verify agent is registered
        let status = self
            .registry
            .get_agent(vm_id)
            .ok_or_else(|| format!("No guest agent registered for VM '{}'", vm_id))?;

        if status.state != "connected" {
            return Err(format!(
                "Guest agent for VM '{}' is {}",
                vm_id, status.state
            ));
        }

        // In production: send MessageType::PingRequest via VirtIO console,
        // wait for HeartbeatResponse with guest info.
        // For now, return cached info from last heartbeat.
        if let Some(info) = &status.last_info {
            Ok(info.clone())
        } else {
            Err(format!("No cached guest info for VM '{}'", vm_id))
        }
    }

    /// Request graceful shutdown of a guest VM.
    pub async fn shutdown(&self, vm_id: &str, mode: ShutdownMode) -> Result<String, String> {
        let status = self
            .registry
            .get_agent(vm_id)
            .ok_or_else(|| format!("No guest agent for VM '{}'", vm_id))?;

        if status.state != "connected" {
            return Err(format!(
                "Guest agent for VM '{}' is {}",
                vm_id, status.state
            ));
        }

        // In production: send MessageType::ShutdownRequest with mode via VirtIO console
        tracing::info!(
            "Sending {:?} shutdown to VM '{}' via guest agent",
            mode,
            vm_id
        );
        Ok(format!(
            "{:?} shutdown request sent to VM '{}'",
            mode, vm_id
        ))
    }

    /// Execute a command inside a guest VM.
    pub async fn exec(
        &self,
        vm_id: &str,
        request: &GuestExecRequest,
    ) -> Result<GuestExecResponse, String> {
        let status = self
            .registry
            .get_agent(vm_id)
            .ok_or_else(|| format!("No guest agent for VM '{}'", vm_id))?;

        if status.state != "connected" {
            return Err(format!(
                "Guest agent for VM '{}' is {}",
                vm_id, status.state
            ));
        }

        // In production: send MessageType::ExecRequest via VirtIO console,
        // wait for ExecResponse with output.
        tracing::info!(
            "Sending exec '{}' to VM '{}' via guest agent",
            request.command,
            vm_id
        );
        Ok(GuestExecResponse {
            vm_id: vm_id.to_string(),
            command: request.command.clone(),
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            status: "sent".to_string(),
        })
    }

    /// Request filesystem freeze for snapshot quiesce.
    pub async fn freeze(&self, vm_id: &str) -> Result<String, String> {
        let status = self
            .registry
            .get_agent(vm_id)
            .ok_or_else(|| format!("No guest agent for VM '{}'", vm_id))?;

        if status.state != "connected" {
            return Err(format!(
                "Guest agent for VM '{}' is {}",
                vm_id, status.state
            ));
        }

        tracing::info!("Sending freeze request to VM '{}' via guest agent", vm_id);
        Ok(format!("Freeze request sent to VM '{}'", vm_id))
    }

    /// Request filesystem thaw after snapshot.
    pub async fn thaw(&self, vm_id: &str) -> Result<String, String> {
        let status = self
            .registry
            .get_agent(vm_id)
            .ok_or_else(|| format!("No guest agent for VM '{}'", vm_id))?;

        if status.state != "connected" {
            return Err(format!(
                "Guest agent for VM '{}' is {}",
                vm_id, status.state
            ));
        }

        tracing::info!("Sending thaw request to VM '{}' via guest agent", vm_id);
        Ok(format!("Thaw request sent to VM '{}'", vm_id))
    }

    /// Process an incoming heartbeat from a guest agent.
    /// Called when the VirtIO console receives a HeartbeatResponse message.
    pub fn handle_heartbeat(&self, vm_id: &str, info: GuestInfo) {
        self.registry.update_agent(vm_id, info);
    }

    /// Mark a guest agent as disconnected (e.g., VM stopped or agent crashed).
    pub fn handle_disconnect(&self, vm_id: &str) {
        self.registry.set_disconnected(vm_id);
    }
}

impl Default for GuestBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_info() -> GuestInfo {
        GuestInfo {
            agent_version: "1.0.0".to_string(),
            os_type: "linux".to_string(),
            os_name: "Ubuntu 24.04 LTS".to_string(),
            kernel: Some("6.8.0-generic".to_string()),
            hostname: "test-vm".to_string(),
            uptime_secs: 3600,
            interfaces: vec![],
            memory: MemoryInfo {
                total_kb: 8388608,
                free_kb: 4194304,
                available_kb: 6291456,
                cached_kb: 1048576,
            },
            disk_usage: vec![],
            agent_capabilities: vec!["shutdown".to_string(), "exec".to_string()],
        }
    }

    #[tokio::test]
    async fn test_bridge_ping_no_agent() {
        let bridge = GuestBridge::new();
        let result = bridge.ping("nonexistent-vm").await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("No guest agent registered"));
    }

    #[tokio::test]
    async fn test_bridge_ping_connected() {
        let bridge = GuestBridge::new();
        let info = sample_info();
        bridge.handle_heartbeat("vm-01", info.clone());

        let result = bridge.ping("vm-01").await;
        assert!(result.is_ok());
        let guest = result.unwrap();
        assert_eq!(guest.hostname, "test-vm");
        assert_eq!(guest.os_type, "linux");
    }

    #[tokio::test]
    async fn test_bridge_shutdown_disconnected() {
        let bridge = GuestBridge::new();
        bridge.handle_heartbeat("vm-01", sample_info());
        bridge.handle_disconnect("vm-01");

        let result = bridge.shutdown("vm-01", ShutdownMode::Graceful).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("disconnected"));
    }

    #[tokio::test]
    async fn test_bridge_exec() {
        let bridge = GuestBridge::new();
        bridge.handle_heartbeat("vm-01", sample_info());

        let req = GuestExecRequest {
            command: "whoami".to_string(),
            args: vec![],
            timeout_secs: 30,
        };
        let result = bridge.exec("vm-01", &req).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status, "sent");
    }

    #[tokio::test]
    async fn test_bridge_freeze_thaw() {
        let bridge = GuestBridge::new();
        bridge.handle_heartbeat("vm-01", sample_info());

        assert!(bridge.freeze("vm-01").await.is_ok());
        assert!(bridge.thaw("vm-01").await.is_ok());
    }
}
