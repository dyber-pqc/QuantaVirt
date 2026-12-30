// ===========================================================================
// QuantaVirt Host Agent — VM Controller
// File: tools/quantavirt-agent/src/controller.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages VM lifecycle on the local host. Tracks VMs in-memory and spawns
// real QEMU/KVM processes via VmManager. Falls back to state-tracking-only
// mode when QEMU is not available (useful for testing and development).
//
// Everything here blocks; async code calls it through offload::blocking().

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::vm_launcher::{
    CloudInitConfig, LauncherPolicy, PortForward, StorageBackend, VmConfig, VmManager,
    VmProcessState,
};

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

/// Convert VmProcessState from the launcher to the controller's VmState.
impl From<VmProcessState> for VmState {
    fn from(ps: VmProcessState) -> Self {
        match ps {
            VmProcessState::Created => VmState::Stopped,
            VmProcessState::Running => VmState::Running,
            VmProcessState::Stopped => VmState::Stopped,
            VmProcessState::Error => VmState::Error,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vnc_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Real CPU usage percentage (from /proc or tasklist).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// Real resident memory in bytes (from /proc or tasklist).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// Stopped, and neither the guest nor QuantaCenter stopped it: its QEMU
    /// crashed, was killed or went down with the host.
    #[serde(default)]
    pub lost: bool,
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
    /// Path to qcow2/raw disk image (optional).
    #[serde(default)]
    pub disk_path: Option<String>,
    /// Path to CD-ROM ISO image (optional).
    #[serde(default)]
    pub cdrom_path: Option<String>,
    /// Disk size in GB -- if no disk_path is provided and this is > 0,
    /// a QCOW2 disk image will be auto-created in the VM runtime directory.
    #[serde(default)]
    pub disk_size_gb: Option<i64>,
    /// Firmware type: "bios" (default), "uefi", or "dyber".
    #[serde(default = "default_firmware")]
    pub firmware: String,
    /// Boot order string (e.g., "cdn").
    #[serde(default = "default_boot_order")]
    pub boot_order: String,
    /// PCI address for GPU passthrough via VFIO (e.g., "0000:01:00.0").
    #[serde(default)]
    pub gpu_passthrough: Option<String>,
    /// Further PCI devices (accelerator cards, extra GPUs) to pass through.
    #[serde(default)]
    pub pci_devices: Vec<String>,
    /// Cloud-init hostname for automatic guest provisioning.
    #[serde(default)]
    pub cloud_init_hostname: Option<String>,
    /// Cloud-init SSH public keys to inject.
    #[serde(default)]
    pub cloud_init_ssh_keys: Option<Vec<String>>,
    /// Storage backend type: "local" (default) or "ceph".
    #[serde(default)]
    pub storage_backend: Option<String>,
    /// Ceph pool name (required when storage_backend is "ceph").
    #[serde(default)]
    pub ceph_pool: Option<String>,
    /// Ceph monitor addresses, semicolon-separated (required when storage_backend is "ceph").
    #[serde(default)]
    pub ceph_monitors: Option<String>,
    /// Port forwarding rules for user-mode networking.
    #[serde(default)]
    pub port_forwards: Option<Vec<PortForwardRequest>>,
    /// Encrypt the disk: base64 of its passphrase sealed to this host's
    /// disk key (GET /api/v1/host/disk-key) with the VM id as context.
    #[serde(default)]
    pub wrapped_disk_key: Option<String>,
    /// TPM 2.0 for the VM: `{"mode":"simulator"}` for a software TPM whose
    /// state is sealed to the host key, or `{"mode":"passthrough",
    /// "device":"/dev/tpm0"}` for a host TPM. Omitted: no TPM.
    #[serde(default)]
    pub tpm: Option<crate::tpm::TpmConfig>,
}

/// A port forwarding request from the management API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PortForwardRequest {
    pub protocol: String,
    pub host_port: u16,
    pub guest_port: u16,
}

fn default_vcpus() -> i64 {
    1
}
fn default_memory() -> i64 {
    1024
}
fn default_firmware() -> String {
    "bios".to_string()
}
fn default_boot_order() -> String {
    "cdn".to_string()
}

/// The VM controller — manages VM lifecycle on this host.
/// Uses VmManager for real QEMU process spawning, with a fallback
/// to in-memory state tracking when QEMU is unavailable.
pub struct VmController {
    /// In-memory VM inventory (state tracking for QuantaCenter).
    pub(crate) vms: Mutex<HashMap<String, VmRecord>>,
    /// Real QEMU process manager.
    pub(crate) vm_manager: VmManager,
    /// VMs whose disk is being replaced by a restore: they must not start.
    pub(crate) restoring: Mutex<std::collections::HashSet<String>>,
}

/// While alive, the VM's disk is being restored and the VM cannot start.
pub struct DiskRestoreGuard<'a> {
    ctrl: &'a VmController,
    id: String,
}

impl Drop for DiskRestoreGuard<'_> {
    fn drop(&mut self) {
        self.ctrl
            .restoring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

impl VmController {
    /// Create a new VM controller with a real QEMU VmManager enforcing
    /// `policy` (allowed host paths, VNC exposure, sandbox).
    pub fn new(_hypervisor_url: Option<String>, policy: LauncherPolicy) -> Self {
        Self {
            vms: Mutex::new(HashMap::new()),
            vm_manager: VmManager::new(policy),
            restoring: Mutex::default(),
        }
    }

    /// Claim a stopped VM for a disk restore. Fails if the VM runs, is
    /// starting or stopping, or is already being restored; until the guard
    /// drops, starting the VM fails.
    pub fn begin_disk_restore(&self, id: &str) -> Result<DiskRestoreGuard<'_>, String> {
        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
        if matches!(
            vm.state,
            VmState::Starting | VmState::Running | VmState::Stopping
        ) {
            return Err(format!(
                "VM {} is {}; stop it before restoring its disk",
                id, vm.state
            ));
        }
        let status = self.vm_manager.get_vm_status(id)?;
        if status.state == VmProcessState::Running {
            return Err(format!(
                "VM {} is running; stop it before restoring its disk",
                id
            ));
        }
        let mut restoring = self.restoring.lock().unwrap_or_else(|e| e.into_inner());
        if !restoring.insert(id.to_string()) {
            return Err(format!("a restore of VM {} is already in progress", id));
        }
        Ok(DiskRestoreGuard {
            ctrl: self,
            id: id.to_string(),
        })
    }

    /// Claim a VM for a Track A restore, which stops and restarts the VM
    /// itself: only another restore of it is refused.
    fn begin_restore_any_state(&self, id: &str) -> Result<DiskRestoreGuard<'_>, String> {
        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        if !vms.contains_key(id) {
            return Err(format!("VM {} not found", id));
        }
        let mut restoring = self.restoring.lock().unwrap_or_else(|e| e.into_inner());
        if !restoring.insert(id.to_string()) {
            return Err(format!("a restore of VM {} is already in progress", id));
        }
        Ok(DiskRestoreGuard {
            ctrl: self,
            id: id.to_string(),
        })
    }

    fn check_not_restoring(&self, id: &str) -> Result<(), String> {
        if self
            .restoring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
        {
            return Err(format!(
                "VM {}'s disk is being restored; try again when it is done",
                id
            ));
        }
        Ok(())
    }

    /// A controller whose VMs live under `base_dir` (tests).
    #[cfg(test)]
    pub fn new_with_dir(base_dir: std::path::PathBuf) -> Self {
        Self {
            vms: Mutex::new(HashMap::new()),
            vm_manager: VmManager::new_with_dir(base_dir),
            restoring: Mutex::default(),
        }
    }

    /// Register a VM with the controller (called by QuantaCenter).
    /// Creates the VM in VmManager and tracks it in the local inventory.
    pub fn register_vm(&self, req: &RegisterVmRequest) -> Result<VmRecord, String> {
        // Build VmConfig for the launcher
        // Build cloud-init config if hostname is provided
        let cloud_init = req
            .cloud_init_hostname
            .as_ref()
            .map(|hostname| CloudInitConfig {
                hostname: hostname.clone(),
                ssh_authorized_keys: req.cloud_init_ssh_keys.clone().unwrap_or_default(),
                user_data: None,
            });

        // Parse storage backend from request fields
        let storage_backend = match req.storage_backend.as_deref() {
            Some("ceph") => {
                let pool = req.ceph_pool.clone().unwrap_or_else(|| "rbd".to_string());
                let monitors: Vec<String> = req
                    .ceph_monitors
                    .as_deref()
                    .unwrap_or("")
                    .split(';')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.trim().to_string())
                    .collect();
                if monitors.is_empty() {
                    return Err("Ceph storage requires at least one monitor address".to_string());
                }
                StorageBackend::Ceph { pool, monitors }
            }
            _ => StorageBackend::Local,
        };

        let config = VmConfig {
            name: req.name.clone(),
            uuid: req.id.clone(),
            vcpus: req.vcpus.max(1) as u32,
            memory_mb: req.memory_mb.max(64) as u32,
            disk_path: req.disk_path.clone(),
            cdrom_path: req.cdrom_path.clone(),
            vnc_port: 0, // Will be allocated by VmManager
            boot_order: req.boot_order.clone(),
            pqc_enabled: req.pqc_enabled,
            firmware: req.firmware.clone(),
            disk_size_gb: req.disk_size_gb.unwrap_or(0).max(0) as u32,
            gpu_passthrough: req.gpu_passthrough.clone(),
            pci_devices: req.pci_devices.clone(),
            cloud_init,
            storage_backend,
            port_forwards: req
                .port_forwards
                .as_ref()
                .map(|pfs| {
                    pfs.iter()
                        .map(|pf| PortForward {
                            protocol: pf.protocol.clone(),
                            host_port: pf.host_port,
                            guest_port: pf.guest_port,
                        })
                        .collect()
                })
                .unwrap_or_default(),
            disk_encryption: req
                .wrapped_disk_key
                .clone()
                .map(|wrapped_key| crate::vm_launcher::DiskEncryption { wrapped_key }),
            tpm: req.tpm.clone(),
        };

        // Create in VmManager (allocates VNC port, creates runtime dir)
        let vm_id = self.vm_manager.create_vm(config).map_err(|e| {
            tracing::error!("VmManager create_vm failed for {}: {}", req.id, e);
            e
        })?;

        // Get the allocated VNC port from VmManager
        let vnc_port = self
            .vm_manager
            .get_vm_status(&vm_id)
            .ok()
            .map(|s| s.vnc_port);

        let record = VmRecord {
            id: req.id.clone(),
            name: req.name.clone(),
            vcpus: req.vcpus,
            memory_mb: req.memory_mb,
            state: VmState::Stopped,
            pqc_enabled: req.pqc_enabled,
            started_at: None,
            error: None,
            vnc_port,
            pid: None,
            cpu_percent: None,
            memory_bytes: None,
            lost: false,
        };

        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        vms.insert(req.id.clone(), record.clone());
        tracing::info!(
            "VM registered: {} ({}) — {} vCPUs, {} MB, firmware={}, VNC port={:?}",
            req.name,
            req.id,
            req.vcpus,
            req.memory_mb,
            req.firmware,
            vnc_port,
        );
        Ok(record)
    }

    /// Take back the VMs an earlier agent left (see vm_launcher/adopt.rs).
    /// Call once, before the agent serves requests.
    pub fn adopt(&self) {
        let found = self.vm_manager.adopt();
        let mut vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        for s in found {
            let record = VmRecord {
                id: s.id.clone(),
                name: s.name,
                vcpus: s.vcpus.into(),
                memory_mb: s.memory_mb.into(),
                state: VmState::from(s.state),
                pqc_enabled: s.pqc_enabled,
                started_at: s.started_at,
                error: s.error,
                vnc_port: Some(s.vnc_port),
                pid: s.pid,
                cpu_percent: None,
                memory_bytes: None,
                lost: s.lost,
            };
            vms.insert(s.id, record);
        }
    }

    /// Start a VM by spawning a real QEMU process.
    pub fn start_vm(&self, id: &str) -> Result<VmRecord, String> {
        self.start_vm_inner(id, None)
    }

    /// Start a VM's QEMU paused, waiting for an incoming live migration on
    /// the agent's local tunnel endpoint `incoming_uri`.
    pub fn start_vm_incoming(&self, id: &str, incoming_uri: &str) -> Result<VmRecord, String> {
        self.start_vm_inner(id, Some(incoming_uri))
    }

    fn start_vm_inner(&self, id: &str, incoming: Option<&str>) -> Result<VmRecord, String> {
        // Update state to Starting
        {
            let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms
                .get_mut(id)
                .ok_or_else(|| format!("VM {} not found", id))?;
            if vm.state == VmState::Running {
                return Err(format!("VM {} is already running", id));
            }
            // Checked under the inventory lock, which begin_disk_restore
            // also holds while it claims the VM.
            self.check_not_restoring(id)?;
            vm.state = VmState::Starting;
            vm.error = None;
        }

        // Spawn QEMU via VmManager (blocking, but daemonize is fast)
        match self.vm_manager.start_vm_with_incoming(id, incoming) {
            Ok(()) => {
                // Get updated status from VmManager
                let status = self
                    .vm_manager
                    .get_vm_status(id)
                    .map_err(|e| format!("VM {} started but status query failed: {}", id, e))?;

                let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
                let vm = vms
                    .get_mut(id)
                    .ok_or_else(|| format!("VM {} not found", id))?;
                vm.state = VmState::from(status.state);
                vm.started_at = status.started_at;
                vm.pid = status.pid;
                vm.vnc_port = Some(status.vnc_port);
                vm.error = None;
                vm.lost = false;

                tracing::info!(
                    "VM {} started (PID {:?}, VNC :{})",
                    id,
                    vm.pid,
                    status.vnc_port.saturating_sub(5900)
                );
                Ok(vm.clone())
            }
            Err(e) => {
                let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
                if let Some(vm) = vms.get_mut(id) {
                    vm.state = VmState::Error;
                    vm.error = Some(e.clone());
                }
                Err(e)
            }
        }
    }

    /// Stop a VM — sends ACPI shutdown, then force-kills if needed.
    pub fn stop_vm(&self, id: &str) -> Result<VmRecord, String> {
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

        // Stop via VmManager (handles QMP shutdown + SIGKILL fallback)
        match self.vm_manager.stop_vm(id) {
            Ok(()) => {
                let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
                let vm = vms
                    .get_mut(id)
                    .ok_or_else(|| format!("VM {} not found", id))?;
                vm.state = VmState::Stopped;
                vm.started_at = None;
                vm.pid = None;
                Ok(vm.clone())
            }
            Err(e) => {
                let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
                if let Some(vm) = vms.get_mut(id) {
                    vm.state = VmState::Error;
                    vm.error = Some(e.clone());
                }
                Err(e)
            }
        }
    }

    /// Backup a VM — delegates to VmManager and updates controller state.
    pub fn backup_vm(&self, id: &str, backup_path: &str) -> Result<String, String> {
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if !vms.contains_key(id) {
                return Err(format!("VM {} not found", id));
            }
        }

        let meta_path = self.vm_manager.backup_vm(id, backup_path)?;

        // Refresh state after backup (VM may have been stopped/restarted)
        if let Ok(status) = self.vm_manager.get_vm_status(id) {
            let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if let Some(vm) = vms.get_mut(id) {
                vm.state = VmState::from(status.state);
                vm.pid = status.pid;
                vm.started_at = status.started_at;
                vm.error = status.error;
            }
        }

        tracing::info!(
            "Controller: backup complete for VM {} -> {}",
            id,
            backup_path
        );
        Ok(meta_path)
    }

    /// Restore a VM from a backup — delegates to VmManager and updates controller state.
    pub fn restore_vm(&self, id: &str, backup_path: &str) -> Result<VmRecord, String> {
        let _restore = self.begin_restore_any_state(id)?;

        // The disk content is about to jump back in time behind QEMU's
        // back; the dirty bitmaps cannot see that. Fail closed if CBT
        // cannot be invalidated (see backup::cbt::mark_invalid).
        crate::backup::cbt::mark_invalid(&self.vm_manager.vm_dir(id)?)?;
        self.vm_manager.restore_vm(id, backup_path)?;

        // Refresh state after restore
        if let Ok(status) = self.vm_manager.get_vm_status(id) {
            let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if let Some(vm) = vms.get_mut(id) {
                vm.state = VmState::from(status.state);
                vm.pid = status.pid;
                vm.started_at = status.started_at;
                vm.error = status.error;
            }
        }

        tracing::info!(
            "Controller: restore complete for VM {} from {}",
            id,
            backup_path
        );
        self.get_vm(id)
    }

    /// Unregister a VM from the controller. Stops it if running.
    pub fn unregister_vm(&self, id: &str) -> Result<(), String> {
        // Delete from VmManager (stops process, cleans up)
        let _ = self.vm_manager.delete_vm(id);

        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        if vms.remove(id).is_some() {
            tracing::info!("VM unregistered: {}", id);
            Ok(())
        } else {
            Err(format!("VM {} not found", id))
        }
    }

    /// Get a single VM record, refreshing process state from VmManager.
    pub fn get_vm(&self, id: &str) -> Result<VmRecord, String> {
        // Refresh from VmManager if possible
        if let Ok(status) = self.vm_manager.get_vm_status(id) {
            let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if let Some(vm) = vms.get_mut(id) {
                vm.state = VmState::from(status.state);
                vm.pid = status.pid;
                vm.started_at = status.started_at;
                vm.error = status.error;
                vm.lost = status.lost;
                // Populate real resource usage
                if let Some((cpu, mem)) = self.vm_manager.get_vm_resource_usage(id) {
                    vm.cpu_percent = Some(cpu);
                    vm.memory_bytes = Some(mem);
                } else {
                    vm.cpu_percent = None;
                    vm.memory_bytes = None;
                }
                return Ok(vm.clone());
            }
        }

        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        vms.get(id)
            .cloned()
            .ok_or_else(|| format!("VM {} not found", id))
    }

    /// List all VMs, refreshing process state from VmManager.
    pub fn list_vms(&self) -> Vec<VmRecord> {
        // Refresh all VM statuses from VmManager
        let launcher_statuses = self.vm_manager.list_vms();

        let mut vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        for status in &launcher_statuses {
            if let Some(vm) = vms.get_mut(&status.id) {
                vm.state = VmState::from(status.state.clone());
                vm.pid = status.pid;
                vm.started_at = status.started_at.clone();
                vm.error = status.error.clone();
                vm.lost = status.lost;
                // Populate real resource usage
                if let Some((cpu, mem)) = self.vm_manager.get_vm_resource_usage(&status.id) {
                    vm.cpu_percent = Some(cpu);
                    vm.memory_bytes = Some(mem);
                } else {
                    vm.cpu_percent = None;
                    vm.memory_bytes = None;
                }
            }
        }

        vms.values().cloned().collect()
    }

    /// Aggregate CPU and memory usage across all running VMs.
    /// Returns (total_cpu_percent, total_memory_bytes).
    pub fn aggregate_resource_usage(&self) -> (f64, u64) {
        let vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        let mut total_cpu: f64 = 0.0;
        let mut total_mem: u64 = 0;
        for (id, vm) in vms.iter() {
            if vm.state == VmState::Running {
                if let Some((cpu, mem)) = self.vm_manager.get_vm_resource_usage(id) {
                    total_cpu += cpu;
                    total_mem += mem;
                }
            }
        }
        (total_cpu, total_mem)
    }

    // -----------------------------------------------------------------------
    // Snapshot management (delegates to VmManager QMP commands)
    // -----------------------------------------------------------------------

    /// Create a VM snapshot via QMP savevm.
    pub fn snapshot_vm(&self, id: &str, name: &str) -> Result<(), String> {
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if !vms.contains_key(id) {
                return Err(format!("VM {} not found", id));
            }
        }
        self.vm_manager.snapshot_vm(id, name)
    }

    /// Restore a VM snapshot via QMP loadvm.
    pub fn restore_snapshot(&self, id: &str, name: &str) -> Result<(), String> {
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if !vms.contains_key(id) {
                return Err(format!("VM {} not found", id));
            }
        }
        // loadvm rolls the disk back to the internal snapshot: invalidate
        // changed-block tracking first (fail closed).
        crate::backup::cbt::mark_invalid(&self.vm_manager.vm_dir(id)?)?;
        self.vm_manager.restore_snapshot(id, name)
    }

    /// Delete a VM snapshot via QMP delvm.
    pub fn delete_snapshot(&self, id: &str, name: &str) -> Result<(), String> {
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if !vms.contains_key(id) {
                return Err(format!("VM {} not found", id));
            }
        }
        self.vm_manager.delete_snapshot(id, name)
    }

    // -----------------------------------------------------------------------
    // Live migration (delegates to VmManager QMP commands)
    // -----------------------------------------------------------------------

    /// Error unless `id` is registered with this controller.
    pub fn ensure_registered(&self, id: &str) -> Result<(), String> {
        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        if vms.contains_key(id) {
            Ok(())
        } else {
            Err(format!("VM {} not found", id))
        }
    }

    /// Disk location and QEMU access of a registered VM (backup endpoints).
    pub fn disk_info(&self, id: &str) -> Result<crate::vm_launcher::VmDiskInfo, String> {
        self.ensure_registered(id)?;
        self.vm_manager.disk_info(id)
    }

    /// Runtime directory of a registered VM.
    pub fn vm_dir(&self, id: &str) -> Result<std::path::PathBuf, String> {
        self.ensure_registered(id)?;
        self.vm_manager.vm_dir(id)
    }

    /// Tell QEMU to migrate a VM into the agent's local tunnel endpoint
    /// (`migration::start_outgoing` carries it to the destination). Remote
    /// URIs are refused by `VmManager::migrate_vm`.
    pub fn migrate_vm_local(&self, id: &str, local_uri: &str) -> Result<(), String> {
        self.ensure_registered(id)?;
        self.vm_manager.migrate_vm(id, local_uri)
    }

    /// Query migration status for a VM.
    pub fn migrate_status(&self, id: &str) -> Result<String, String> {
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            if !vms.contains_key(id) {
                return Err(format!("VM {} not found", id));
            }
        }
        self.vm_manager.migrate_status(id)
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("quantavirt-test-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::create_dir_all(&tmp);
        VmController {
            vms: Mutex::new(HashMap::new()),
            vm_manager: crate::vm_launcher::VmManager::new_with_dir(tmp),
            restoring: Mutex::default(),
        }
    }

    fn make_vm_req(id: &str, name: &str, vcpus: i64, mem: i64) -> RegisterVmRequest {
        RegisterVmRequest {
            id: id.to_string(),
            name: name.to_string(),
            vcpus,
            memory_mb: mem,
            pqc_enabled: false,
            disk_path: None,
            cdrom_path: None,
            disk_size_gb: None,
            firmware: "bios".to_string(),
            boot_order: "cdn".to_string(),
            gpu_passthrough: None,
            pci_devices: Vec::new(),
            cloud_init_hostname: None,
            cloud_init_ssh_keys: None,
            storage_backend: None,
            ceph_pool: None,
            ceph_monitors: None,
            port_forwards: None,
            wrapped_disk_key: None,
            tpm: None,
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

    #[tokio::test]
    async fn a_vm_whose_disk_is_restored_cannot_start() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        assert!(ctrl.begin_disk_restore("nope").is_err());
        let claim = ctrl.begin_disk_restore("vm-1").unwrap();
        let err = ctrl.begin_disk_restore("vm-1").err().unwrap();
        assert!(err.contains("already in progress"), "{err}");
        let err = ctrl.start_vm("vm-1").unwrap_err();
        assert!(err.contains("being restored"), "{err}");
        let err = ctrl
            .restore_vm("vm-1", "/nonexistent/backup.qcow2")
            .unwrap_err();
        assert!(err.contains("already in progress"), "{err}");
        assert_eq!(ctrl.get_vm("vm-1").unwrap().state, VmState::Stopped);
        drop(claim);
        assert!(ctrl.begin_disk_restore("vm-1").is_ok());

        // A running VM cannot be claimed.
        ctrl.vms.lock().unwrap().get_mut("vm-1").unwrap().state = VmState::Running;
        let err = ctrl.begin_disk_restore("vm-1").err().unwrap();
        assert!(err.contains("stop it"), "{err}");
    }

    #[test]
    fn test_unregister_nonexistent() {
        let ctrl = make_controller();
        assert!(ctrl.unregister_vm("nope").is_err());
    }

    #[tokio::test]
    async fn test_start_vm_no_qemu() {
        // On CI/dev machines without QEMU, start_vm should return an error
        // rather than silently succeeding as before.
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 2, 2048))
            .unwrap();
        // This will fail if QEMU is not installed — that is correct behavior
        let result = ctrl.start_vm("vm-1");
        // We just verify it doesn't panic; the result depends on QEMU availability
        if result.is_ok() {
            ctrl.vm_manager
                .force_kill("vm-1", "end of the test")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn test_start_already_running_guard() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        // Manually set state to Running to test the guard
        {
            let mut vms = ctrl.vms.lock().unwrap();
            if let Some(vm) = vms.get_mut("vm-1") {
                vm.state = VmState::Running;
            }
        }
        let err = ctrl.start_vm("vm-1").unwrap_err();
        assert!(err.contains("already running"));
    }

    #[tokio::test]
    async fn test_stop_already_stopped() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        let err = ctrl.stop_vm("vm-1").unwrap_err();
        assert!(err.contains("already stopped"));
    }

    #[tokio::test]
    async fn test_rollbacks_invalidate_cbt_first() {
        let ctrl = make_controller();
        ctrl.register_vm(&make_vm_req("vm-1", "test", 1, 1024))
            .unwrap();
        let dir = ctrl.vm_dir("vm-1").unwrap();
        let marker = crate::backup::cbt::invalid_marker(&dir);
        // The restore itself fails (no backup file), but only after CBT
        // was marked invalid: a partial restore must not keep a bitmap.
        assert!(ctrl
            .restore_vm("vm-1", "/nonexistent/backup.qcow2")
            .is_err());
        assert!(marker.exists());
        std::fs::remove_file(&marker).unwrap();
        // loadvm needs a running QEMU; the marker comes first regardless.
        assert!(ctrl.restore_snapshot("vm-1", "snap").is_err());
        assert!(marker.exists());
    }

    #[test]
    fn test_resource_summary_empty() {
        let ctrl = make_controller();
        let summary = ctrl.resource_summary();
        assert_eq!(summary.vms_total, 0);
        assert_eq!(summary.vms_running, 0);
        assert_eq!(summary.vcpus_allocated, 0);
        assert_eq!(summary.memory_allocated_mb, 0);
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
            vnc_port: Some(5901),
            pid: Some(12345),
            cpu_percent: Some(15.3),
            memory_bytes: Some(2147483648),
            lost: false,
        };
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"state\":\"running\""));
        assert!(json.contains("\"pqc_enabled\":true"));
        assert!(json.contains("\"cpu_percent\":15.3"));
        assert!(json.contains("\"memory_bytes\":2147483648"));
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
