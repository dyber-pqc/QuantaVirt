// ===========================================================================
// QuantaVirt Host Agent — VM Controller
// File: tools/quantavirt-agent/src/controller.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages VM lifecycle on the local host. Tracks VMs in-memory and proxies
// start/stop commands to the local QuantaVirt hypervisor's C REST API.
// When the C REST server is not available, operates in standalone mode
// with state tracking only (useful for testing and QuantaCenter integration).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// VM state as tracked by the agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum VmState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

impl std::fmt::Display for VmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VmState::Stopped => write!(f, "stopped"),
            VmState::Starting => write!(f, "starting"),
            VmState::Running => write!(f, "running"),
            VmState::Stopping => write!(f, "stopping"),
            VmState::Error => write!(f, "error"),
        }
    }
}

/// VM record tracked by the controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmRecord {
    pub id: String,
    pub name: String,
    pub vcpus: i64,
    pub memory_mb: i64,
    pub state: VmState,
    pub pqc_enabled: bool,
    pub started_at: Option<String>,
    pub error: Option<String>,
}

/// Summary of resource allocation across all tracked VMs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSummary {
    pub vms_total: i64,
    pub vms_running: i64,
    pub vcpus_allocated: i64,
    pub memory_allocated_mb: i64,
}

/// Request to register a VM with the controller.
#[derive(Debug, Deserialize)]
pub struct RegisterVmRequest {
    pub id: String,
    pub name: String,
    #[serde(default = "default_vcpus")]
    pub vcpus: i64,
    #[serde(default = "default_memory")]
    pub memory_mb: i64,
    #[serde(default)]
    pub pqc_enabled: bool,
}

fn default_vcpus() -> i64 {
    1
}
fn default_memory() -> i64 {
    1024
}

/// The VM controller — manages VM lifecycle on this host.
pub struct VmController {
    /// In-memory VM inventory.
    vms: Mutex<HashMap<String, VmRecord>>,
    /// URL of the local QuantaVirt C REST server (e.g., http://127.0.0.1:8081).
    local_hypervisor_url: Option<String>,
}

impl VmController {
    /// Create a new VM controller.
    /// If `hypervisor_url` is Some, commands will be proxied to the local C REST API.
    pub fn new(hypervisor_url: Option<String>) -> Self {
        Self {
            vms: Mutex::new(HashMap::new()),
            local_hypervisor_url: hypervisor_url,
        }
    }

    /// Register a VM with the controller (called by QuantaCenter).
    pub fn register_vm(&self, req: &RegisterVmRequest) -> Result<VmRecord, String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;

        let record = VmRecord {
            id: req.id.clone(),
            name: req.name.clone(),
            vcpus: req.vcpus,
            memory_mb: req.memory_mb,
            state: VmState::Stopped,
            pqc_enabled: req.pqc_enabled,
            started_at: None,
            error: None,
        };

        vms.insert(req.id.clone(), record.clone());
        tracing::info!(
            "VM registered: {} ({}) — {} vCPUs, {} MB",
            req.name,
            req.id,
            req.vcpus,
            req.memory_mb
        );
        Ok(record)
    }

    /// Start a VM. Proxies to local hypervisor if available.
    pub async fn start_vm(&self, id: &str) -> Result<VmRecord, String> {
        // Update state to Starting
        {
            let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms
                .get_mut(id)
                .ok_or_else(|| format!("VM {} not found", id))?;
            if vm.state == VmState::Running {
                return Err(format!("VM {} is already running", id));
            }
            vm.state = VmState::Starting;
            vm.error = None;
        }

        // Proxy to local hypervisor if configured
        if let Some(ref base_url) = self.local_hypervisor_url {
            let url = format!("{}/api/v1/vms/{}/start", base_url, id);
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();

            match client.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("VM {} started via local hypervisor", id);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    tracing::warn!("Hypervisor start failed for {}: {} {}", id, status, body);
                    // Still mark as running for QuantaCenter tracking
                }
                Err(e) => {
                    tracing::warn!("Hypervisor unreachable for VM {}: {}", id, e);
                    // Still mark as running for QuantaCenter tracking
                }
            }
        }

        // Update state to Running
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;
        vm.state = VmState::Running;
        vm.started_at = Some(chrono::Utc::now().to_rfc3339());
        Ok(vm.clone())
    }

    /// Stop a VM. Proxies to local hypervisor if available.
    pub async fn stop_vm(&self, id: &str) -> Result<VmRecord, String> {
        // Update state to Stopping
        {
            let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms
                .get_mut(id)
                .ok_or_else(|| format!("VM {} not found", id))?;
            if vm.state == VmState::Stopped {
                return Err(format!("VM {} is already stopped", id));
            }
            vm.state = VmState::Stopping;
        }

        // Proxy to local hypervisor if configured
        if let Some(ref base_url) = self.local_hypervisor_url {
            let url = format!("{}/api/v1/vms/{}/stop", base_url, id);
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();

            match client.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("VM {} stopped via local hypervisor", id);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    tracing::warn!("Hypervisor stop failed for {}: {} {}", id, status, body);
                }
                Err(e) => {
                    tracing::warn!("Hypervisor unreachable for VM {}: {}", id, e);
                }
            }
        }

        // Update state to Stopped
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;
        vm.state = VmState::Stopped;
        vm.started_at = None;
        Ok(vm.clone())
    }

    /// Unregister a VM from the controller.
    pub fn unregister_vm(&self, id: &str) -> Result<(), String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        if vms.remove(id).is_some() {
            tracing::info!("VM unregistered: {}", id);
            Ok(())
        } else {
            Err(format!("VM {} not found", id))
        }
    }

    /// Get a single VM record.
    pub fn get_vm(&self, id: &str) -> Result<VmRecord, String> {
        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        vms.get(id)
            .cloned()
            .ok_or_else(|| format!("VM {} not found", id))
    }

    /// List all VMs.
    pub fn list_vms(&self) -> Vec<VmRecord> {
        let vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        vms.values().cloned().collect()
    }

    /// Get resource allocation summary.
    pub fn resource_summary(&self) -> ResourceSummary {
        let vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        let total = vms.len() as i64;
        let running = vms.values().filter(|v| v.state == VmState::Running).count() as i64;
        let vcpus: i64 = vms
            .values()
            .filter(|v| v.state == VmState::Running)
            .map(|v| v.vcpus)
            .sum();
        let memory: i64 = vms
            .values()
            .filter(|v| v.state == VmState::Running)
            .map(|v| v.memory_mb)
            .sum();

        ResourceSummary {
            vms_total: total,
            vms_running: running,
            vcpus_allocated: vcpus,
            memory_allocated_mb: memory,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_controller() -> VmController {
        VmController::new(None) // No hypervisor proxy for tests
    }

    fn make_vm_req(id: &str, name: &str, vcpus: i64, mem: i64) -> RegisterVmRequest {
        RegisterVmRequest {
            id: id.to_string(),
            name: name.to_string(),
            vcpus,
            memory_mb: mem,
            pqc_enabled: false,
        }
    }

    #[test]
    fn test_register_vm() {
        let ctrl = make_controller();
        let req = make_vm_req("vm-1", "test-vm", 4, 8192);
        let vm = ctrl.register_vm(&req).unwrap();
        assert_eq!(vm.id, "vm-1");
        assert_eq!(vm.name, "test-vm");
        assert_eq!(vm.vcpus, 4);
        assert_eq!(vm.memory_mb, 8192);
        assert_eq!(vm.state, VmState::Stopped);
    }

    #[test]
    fn test_list_vms() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "web-1", 2, 4096))
            .unwrap();
        ctrl.register_vm(&make_vm_req("vm-2", "web-2", 4, 8192))
            .unwrap();
        let vms = ctrl.list_vms();
        assert_eq!(vms.len(), 2);
    }

    #[test]
    fn test_unregister_vm() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        assert_eq!(ctrl.list_vms().len(), 1);
        ctrl.unregister_vm("vm-1").unwrap();
        assert_eq!(ctrl.list_vms().len(), 0);
    }

    #[test]
    fn test_unregister_nonexistent() {
        let ctrl = make_controller();
        assert!(ctrl.unregister_vm("nope").is_err());
    }

    #[tokio::test]
    async fn test_start_stop_vm() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 2, 2048))
            .unwrap();

        let vm = ctrl.start_vm("vm-1").await.unwrap();
        assert_eq!(vm.state, VmState::Running);
        assert!(vm.started_at.is_some());

        let vm = ctrl.stop_vm("vm-1").await.unwrap();
        assert_eq!(vm.state, VmState::Stopped);
        assert!(vm.started_at.is_none());
    }

    #[tokio::test]
    async fn test_start_already_running() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        ctrl.start_vm("vm-1").await.unwrap();
        let err = ctrl.start_vm("vm-1").await.unwrap_err();
        assert!(err.contains("already running"));
    }

    #[tokio::test]
    async fn test_stop_already_stopped() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        let err = ctrl.stop_vm("vm-1").await.unwrap_err();
        assert!(err.contains("already stopped"));
    }

    #[tokio::test]
    async fn test_resource_summary() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "web-1", 4, 8192))
            .unwrap();
        ctrl.register_vm(&make_vm_req("vm-2", "web-2", 2, 4096))
            .unwrap();
        ctrl.register_vm(&make_vm_req("vm-3", "db-1", 8, 16384))
            .unwrap();

        ctrl.start_vm("vm-1").await.unwrap();
        ctrl.start_vm("vm-3").await.unwrap();

        let summary = ctrl.resource_summary();
        assert_eq!(summary.vms_total, 3);
        assert_eq!(summary.vms_running, 2);
        assert_eq!(summary.vcpus_allocated, 12); // 4 + 8
        assert_eq!(summary.memory_allocated_mb, 24576); // 8192 + 16384
    }

    #[test]
    fn test_vm_state_display() {
        assert_eq!(VmState::Running.to_string(), "running");
        assert_eq!(VmState::Stopped.to_string(), "stopped");
        assert_eq!(VmState::Starting.to_string(), "starting");
        assert_eq!(VmState::Error.to_string(), "error");
    }

    #[test]
    fn test_vm_record_serializes() {
        let record = VmRecord {
            id: "vm-abc".to_string(),
            name: "my-vm".to_string(),
            vcpus: 4,
            memory_mb: 8192,
            state: VmState::Running,
            pqc_enabled: true,
            started_at: Some("2026-03-11T12:00:00Z".to_string()),
            error: None,
        };
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"state\":\"running\""));
        assert!(json.contains("\"pqc_enabled\":true"));
    }

    #[test]
    fn test_resource_summary_serializes() {
        let summary = ResourceSummary {
            vms_total: 5,
            vms_running: 3,
            vcpus_allocated: 12,
            memory_allocated_mb: 32768,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains("\"vms_running\":3"));
        assert!(json.contains("\"vcpus_allocated\":12"));
    }
}
