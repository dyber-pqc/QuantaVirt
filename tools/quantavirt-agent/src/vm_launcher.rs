// ===========================================================================
// QuantaVirt Host Agent — VM Launcher (Real QEMU Process Management)
// File: tools/quantavirt-agent/src/vm_launcher.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages real QEMU/KVM virtual machine processes on the host. Spawns
// qemu-system-x86_64 with appropriate arguments, tracks child processes,
// and handles graceful shutdown via QMP monitor sockets.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// VM configuration describing how to launch a QEMU instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfig {
    /// Human-readable VM name.
    pub name: String,
    /// Unique VM identifier (UUID or short ID).
    pub uuid: String,
    /// Number of virtual CPUs.
    pub vcpus: u32,
    /// Memory in megabytes.
    pub memory_mb: u32,
    /// Path to qcow2/raw disk image (optional — VM can boot diskless).
    pub disk_path: Option<String>,
    /// Path to CD-ROM ISO image (optional).
    pub cdrom_path: Option<String>,
    /// VNC display number (port = 5900 + display).
    pub vnc_port: u16,
    /// Boot order string (e.g., "cdn" for cdrom, disk, network).
    pub boot_order: String,
    /// Whether PQC features are enabled for this VM.
    pub pqc_enabled: bool,
    /// Firmware type: "bios" (SeaBIOS default), "uefi" (OVMF), or "dyber" (Dyber BIOS).
    pub firmware: String,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            name: "unnamed".to_string(),
            uuid: uuid::Uuid::new_v4().to_string(),
            vcpus: 1,
            memory_mb: 1024,
            disk_path: None,
            cdrom_path: None,
            vnc_port: 5900,
            boot_order: "cdn".to_string(),
            pqc_enabled: false,
            firmware: "bios".to_string(),
        }
    }
}

/// Status of a running (or recently stopped) VM process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmStatus {
    pub id: String,
    pub name: String,
    pub vcpus: u32,
    pub memory_mb: u32,
    pub state: VmProcessState,
    pub pid: Option<u32>,
    pub vnc_port: u16,
    pub started_at: Option<String>,
    pub error: Option<String>,
    pub pqc_enabled: bool,
}

/// Process-level VM state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmProcessState {
    Created,
    Running,
    Stopped,
    Error,
}

/// A tracked QEMU VM process.
struct VmProcess {
    config: VmConfig,
    child: Option<Child>,
    pid: Option<u32>,
    state: VmProcessState,
    started_at: Option<String>,
    error: Option<String>,
    /// Path to the QMP monitor socket.
    monitor_socket: PathBuf,
    /// Path to the PID file.
    pid_file: PathBuf,
    /// Base directory for this VM's runtime data.
    vm_dir: PathBuf,
}

/// Manages all VM processes on this host.
pub struct VmManager {
    vms: Mutex<HashMap<String, VmProcess>>,
    /// Base directory for VM runtime data.
    base_dir: PathBuf,
    /// Whether KVM acceleration is available.
    kvm_available: bool,
    /// Path to qemu-system-x86_64 binary.
    qemu_binary: String,
}

impl VmManager {
    /// Create a new VmManager. Detects KVM availability and QEMU binary path.
    pub fn new() -> Self {
        let base_dir = Self::default_base_dir();
        let kvm_available = Self::detect_kvm();
        let qemu_binary = Self::find_qemu_binary();

        if kvm_available {
            tracing::info!("KVM acceleration: available");
        } else {
            tracing::warn!("KVM acceleration: NOT available — VMs will use software emulation");
        }

        tracing::info!("QEMU binary: {}", qemu_binary);
        tracing::info!("VM data directory: {}", base_dir.display());

        Self {
            vms: Mutex::new(HashMap::new()),
            base_dir,
            kvm_available,
            qemu_binary,
        }
    }

    /// Platform-specific default base directory for VM runtime data.
    fn default_base_dir() -> PathBuf {
        if cfg!(target_os = "windows") {
            PathBuf::from(r"C:\ProgramData\QuantaVirt\vms")
        } else {
            PathBuf::from("/var/lib/quantavirt/vms")
        }
    }

    /// Check if KVM is available on this host.
    fn detect_kvm() -> bool {
        if cfg!(target_os = "linux") {
            Path::new("/dev/kvm").exists()
        } else {
            // KVM not available on Windows/macOS natively
            false
        }
    }

    /// Find the qemu-system-x86_64 binary.
    fn find_qemu_binary() -> String {
        // Try `which` on Linux/macOS, `where` on Windows
        let cmd = if cfg!(target_os = "windows") {
            "where"
        } else {
            "which"
        };

        if let Ok(output) = Command::new(cmd).arg("qemu-system-x86_64").output() {
            if output.status.success() {
                let path = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .next()
                    .unwrap_or("qemu-system-x86_64")
                    .trim()
                    .to_string();
                return path;
            }
        }

        // Fallback — assume it is in PATH
        "qemu-system-x86_64".to_string()
    }

    /// Create a VM (register config, allocate VNC port, prepare directories).
    /// Does NOT start the VM — call `start_vm` afterwards.
    pub fn create_vm(&self, mut config: VmConfig) -> Result<String, String> {
        let id = config.uuid.clone();

        // Allocate VNC port if not explicitly set or conflicts
        config.vnc_port = self.allocate_vnc_port();

        // Create VM runtime directory
        let vm_dir = self.base_dir.join(&id);
        std::fs::create_dir_all(&vm_dir)
            .map_err(|e| format!("Failed to create VM directory {}: {}", vm_dir.display(), e))?;

        let monitor_socket = vm_dir.join("qmp.sock");
        let pid_file = vm_dir.join("qemu.pid");

        let process = VmProcess {
            config,
            child: None,
            pid: None,
            state: VmProcessState::Created,
            started_at: None,
            error: None,
            monitor_socket,
            pid_file,
            vm_dir,
        };

        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        vms.insert(id.clone(), process);

        tracing::info!("VM created: {}", id);
        Ok(id)
    }

    /// Start a VM by spawning a QEMU process.
    pub fn start_vm(&self, id: &str) -> Result<(), String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;

        if vm.state == VmProcessState::Running {
            return Err(format!("VM {} is already running", id));
        }

        // Build QEMU command line
        let mut cmd = Command::new(&self.qemu_binary);

        // Machine type and acceleration
        if self.kvm_available {
            cmd.arg("-machine").arg("q35,accel=kvm");
            cmd.arg("-cpu").arg("host");
        } else {
            cmd.arg("-machine").arg("q35");
            cmd.arg("-cpu").arg("qemu64");
        }

        // VM name
        cmd.arg("-name").arg(format!("guest={}", vm.config.name));

        // vCPUs and memory
        cmd.arg("-smp").arg(vm.config.vcpus.to_string());
        cmd.arg("-m").arg(vm.config.memory_mb.to_string());

        // Firmware
        match vm.config.firmware.as_str() {
            "uefi" => {
                // Common OVMF locations
                let ovmf_paths = [
                    "/usr/share/OVMF/OVMF_CODE.fd",
                    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
                    "/usr/share/qemu/OVMF.fd",
                ];
                let ovmf_path = ovmf_paths
                    .iter()
                    .find(|p| Path::new(p).exists())
                    .unwrap_or(&"/usr/share/OVMF/OVMF_CODE.fd");
                cmd.arg("-bios").arg(ovmf_path);
            }
            "dyber" => {
                cmd.arg("-bios").arg("firmware/dyber-bios/bios.bin");
            }
            _ => {
                // "bios" or default — use QEMU's built-in SeaBIOS
            }
        }

        // Disk drive
        if let Some(ref disk) = vm.config.disk_path {
            // Detect format from extension
            let format = if disk.ends_with(".qcow2") {
                "qcow2"
            } else {
                "raw"
            };
            cmd.arg("-drive")
                .arg(format!("file={},format={},if=virtio", disk, format));
        }

        // CD-ROM
        if let Some(ref cdrom) = vm.config.cdrom_path {
            cmd.arg("-cdrom").arg(cdrom);
        }

        // If no disk and no cdrom, boot from network or just start
        if vm.config.disk_path.is_none() && vm.config.cdrom_path.is_none() {
            cmd.arg("-boot").arg("d");
        }

        // VNC display
        let vnc_display = vm.config.vnc_port.saturating_sub(5900);
        cmd.arg("-vnc").arg(format!(":{}", vnc_display));

        // QMP monitor socket for management commands (shutdown, etc.)
        let sock_path = vm.monitor_socket.display().to_string();
        cmd.arg("-qmp")
            .arg(format!("unix:{},server,nowait", sock_path));

        // PID file
        let pid_path = vm.pid_file.display().to_string();
        cmd.arg("-pidfile").arg(&pid_path);

        // Daemonize — QEMU forks into background
        cmd.arg("-daemonize");

        // Disable default display
        cmd.arg("-display").arg("none");

        // Enable virtio-serial for guest agent communication
        cmd.arg("-device").arg("virtio-serial");

        tracing::info!(
            "Starting VM {}: {} -machine {} -smp {} -m {} (VNC :{}, firmware={})",
            id,
            self.qemu_binary,
            if self.kvm_available {
                "q35,accel=kvm"
            } else {
                "q35"
            },
            vm.config.vcpus,
            vm.config.memory_mb,
            vnc_display,
            vm.config.firmware,
        );

        // Spawn QEMU
        match cmd.spawn() {
            Ok(mut child) => {
                // With -daemonize, QEMU forks. The initial process exits quickly.
                // Wait for it to complete the fork.
                let exit_status = child
                    .wait()
                    .map_err(|e| format!("Failed to wait for QEMU daemonize fork: {}", e))?;

                if !exit_status.success() {
                    let msg = format!("QEMU exited with status {} during daemonize", exit_status);
                    vm.state = VmProcessState::Error;
                    vm.error = Some(msg.clone());
                    return Err(msg);
                }

                // Read PID from pidfile (QEMU writes it after daemonizing)
                let pid = Self::read_pid_file(&vm.pid_file);

                vm.pid = pid;
                vm.state = VmProcessState::Running;
                vm.started_at = Some(chrono::Utc::now().to_rfc3339());
                vm.error = None;

                tracing::info!(
                    "VM {} started successfully (PID: {:?}, VNC :{}, monitor: {})",
                    id,
                    vm.pid,
                    vnc_display,
                    sock_path,
                );

                Ok(())
            }
            Err(e) => {
                let msg = format!("Failed to spawn QEMU: {}", e);
                vm.state = VmProcessState::Error;
                vm.error = Some(msg.clone());
                tracing::error!("VM {} failed to start: {}", id, msg);
                Err(msg)
            }
        }
    }

    /// Read PID from a pidfile, retrying briefly since QEMU writes it async.
    fn read_pid_file(path: &Path) -> Option<u32> {
        for _ in 0..10 {
            if let Ok(contents) = std::fs::read_to_string(path) {
                if let Ok(pid) = contents.trim().parse::<u32>() {
                    return Some(pid);
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    }

    /// Stop a VM. Sends ACPI shutdown via QMP, waits up to 10 seconds,
    /// then forcefully kills the process.
    pub fn stop_vm(&self, id: &str) -> Result<(), String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;

        if vm.state != VmProcessState::Running {
            return Err(format!("VM {} is not running (state: {:?})", id, vm.state));
        }

        tracing::info!("Stopping VM {}...", id);

        // Try graceful ACPI shutdown via QMP
        let mut graceful_ok = false;
        if vm.monitor_socket.exists() {
            match Self::qmp_shutdown(&vm.monitor_socket) {
                Ok(()) => {
                    tracing::info!("ACPI shutdown sent to VM {}, waiting...", id);
                    graceful_ok = true;
                }
                Err(e) => {
                    tracing::warn!("QMP shutdown failed for VM {}: {}", id, e);
                }
            }
        }

        // Wait for process to exit (up to 10 seconds)
        if graceful_ok {
            if let Some(pid) = vm.pid {
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if !Self::is_process_alive(pid) {
                        tracing::info!("VM {} shut down gracefully (PID {})", id, pid);
                        vm.state = VmProcessState::Stopped;
                        vm.pid = None;
                        vm.started_at = None;
                        Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                tracing::warn!("VM {} did not shut down within 10s, force killing", id);
            }
        }

        // Force kill via SIGKILL (or TerminateProcess on Windows)
        if let Some(pid) = vm.pid {
            Self::kill_process(pid);
            // Brief wait to confirm
            std::thread::sleep(Duration::from_millis(500));
            if Self::is_process_alive(pid) {
                tracing::error!("VM {} (PID {}) could not be killed!", id, pid);
                vm.state = VmProcessState::Error;
                vm.error = Some("Process could not be killed".to_string());
                return Err(format!("Failed to kill VM {} (PID {})", id, pid));
            }
        }

        vm.state = VmProcessState::Stopped;
        vm.pid = None;
        vm.started_at = None;
        Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);

        tracing::info!("VM {} stopped", id);
        Ok(())
    }

    /// Delete a VM — stop it if running, then remove from tracking.
    pub fn delete_vm(&self, id: &str) -> Result<(), String> {
        // Stop if running (ignore errors — it may already be stopped)
        let _ = self.stop_vm(id);

        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .remove(id)
            .ok_or_else(|| format!("VM {} not found", id))?;

        // Clean up runtime directory
        if vm.vm_dir.exists() {
            let _ = std::fs::remove_dir_all(&vm.vm_dir);
        }

        tracing::info!("VM {} deleted", id);
        Ok(())
    }

    /// Get the status of a single VM, refreshing process liveness.
    pub fn get_vm_status(&self, id: &str) -> Result<VmStatus, String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;

        // Refresh: check if process is still alive
        Self::refresh_process_state(vm);

        Ok(Self::to_status(id, vm))
    }

    /// List all VMs with current status.
    pub fn list_vms(&self) -> Vec<VmStatus> {
        let mut vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        let mut result = Vec::new();
        for (id, vm) in vms.iter_mut() {
            Self::refresh_process_state(vm);
            result.push(Self::to_status(id, vm));
        }
        result
    }

    /// Allocate the next free VNC port starting from 5900.
    pub fn allocate_vnc_port(&self) -> u16 {
        let vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        let used_ports: Vec<u16> = vms.values().map(|v| v.config.vnc_port).collect();

        for port in 5900..6100 {
            if !used_ports.contains(&port) && Self::is_port_free(port) {
                return port;
            }
        }

        // Fallback — return 5900 and hope for the best
        tracing::warn!("Could not find free VNC port in range 5900-6099, defaulting to 5900");
        5900
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// Check if a TCP port is free by attempting to bind.
    fn is_port_free(port: u16) -> bool {
        TcpListener::bind(("127.0.0.1", port)).is_ok()
    }

    /// Send a QMP shutdown command (system_powerdown) via the monitor socket.
    /// On Linux, uses a UNIX domain socket. On Windows, QMP over UNIX sockets
    /// is not available, so we fall back to killing the process directly.
    #[cfg(unix)]
    fn qmp_shutdown(socket_path: &Path) -> Result<(), String> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let mut stream =
            UnixStream::connect(socket_path).map_err(|e| format!("QMP connect error: {}", e))?;

        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("QMP set timeout: {}", e))?;

        // Read the QMP greeting
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut greeting = String::new();
        reader
            .read_line(&mut greeting)
            .map_err(|e| format!("QMP read greeting: {}", e))?;

        // Send qmp_capabilities to enter command mode
        stream
            .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
            .map_err(|e| format!("QMP write capabilities: {}", e))?;

        // Read response
        let mut resp = String::new();
        reader
            .read_line(&mut resp)
            .map_err(|e| format!("QMP read capabilities response: {}", e))?;

        // Send system_powerdown (ACPI shutdown)
        stream
            .write_all(b"{\"execute\":\"system_powerdown\"}\n")
            .map_err(|e| format!("QMP write powerdown: {}", e))?;

        // Read response
        let mut resp2 = String::new();
        reader
            .read_line(&mut resp2)
            .map_err(|e| format!("QMP read powerdown response: {}", e))?;

        Ok(())
    }

    /// On Windows, UNIX domain sockets for QMP are not supported.
    /// We skip graceful shutdown and rely on process termination.
    #[cfg(not(unix))]
    fn qmp_shutdown(_socket_path: &Path) -> Result<(), String> {
        Err("QMP shutdown via UNIX socket not available on this platform".to_string())
    }

    /// Check if a process with the given PID is alive.
    fn is_process_alive(pid: u32) -> bool {
        if cfg!(target_os = "windows") {
            // On Windows, try to open the process
            Command::new("tasklist")
                .args(["/FI", &format!("PID eq {}", pid), "/NH"])
                .output()
                .map(|o| {
                    let out = String::from_utf8_lossy(&o.stdout);
                    out.contains(&pid.to_string())
                })
                .unwrap_or(false)
        } else {
            // On Linux/macOS, send signal 0
            Command::new("kill")
                .args(["-0", &pid.to_string()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
    }

    /// Force-kill a process by PID.
    fn kill_process(pid: u32) {
        if cfg!(target_os = "windows") {
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .output();
        } else {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
        }
    }

    /// Clean up runtime files (socket, pidfile) after VM stops.
    fn cleanup_vm_runtime(monitor_socket: &Path, pid_file: &Path) {
        let _ = std::fs::remove_file(monitor_socket);
        let _ = std::fs::remove_file(pid_file);
    }

    /// Refresh process state by checking if the QEMU process is still alive.
    fn refresh_process_state(vm: &mut VmProcess) {
        if vm.state == VmProcessState::Running {
            if let Some(pid) = vm.pid {
                if !Self::is_process_alive(pid) {
                    tracing::warn!(
                        "VM {} (PID {}) is no longer running — marking as stopped",
                        vm.config.name,
                        pid
                    );
                    vm.state = VmProcessState::Stopped;
                    vm.pid = None;
                    vm.started_at = None;
                }
            }
        }
    }

    /// Convert internal VmProcess to the public VmStatus struct.
    fn to_status(id: &str, vm: &VmProcess) -> VmStatus {
        VmStatus {
            id: id.to_string(),
            name: vm.config.name.clone(),
            vcpus: vm.config.vcpus,
            memory_mb: vm.config.memory_mb,
            state: vm.state.clone(),
            pid: vm.pid,
            vnc_port: vm.config.vnc_port,
            started_at: vm.started_at.clone(),
            error: vm.error.clone(),
            pqc_enabled: vm.config.pqc_enabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vm_config_default() {
        let config = VmConfig::default();
        assert_eq!(config.vcpus, 1);
        assert_eq!(config.memory_mb, 1024);
        assert_eq!(config.firmware, "bios");
        assert!(config.disk_path.is_none());
    }

    #[test]
    fn test_vm_process_state_serde() {
        let state = VmProcessState::Running;
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(json, "\"running\"");

        let deserialized: VmProcessState = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, VmProcessState::Running);
    }

    #[test]
    fn test_vm_status_serializes() {
        let status = VmStatus {
            id: "test-123".to_string(),
            name: "my-vm".to_string(),
            vcpus: 4,
            memory_mb: 8192,
            state: VmProcessState::Running,
            pid: Some(12345),
            vnc_port: 5901,
            started_at: Some("2026-03-23T12:00:00Z".to_string()),
            error: None,
            pqc_enabled: true,
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"state\":\"running\""));
        assert!(json.contains("\"pid\":12345"));
        assert!(json.contains("\"vnc_port\":5901"));
    }

    #[test]
    fn test_is_port_free() {
        // Port 0 lets the OS pick — but we can at least verify the function runs
        // Testing with a high ephemeral port that is likely free
        let result = VmManager::is_port_free(59999);
        // We can't assert true/false reliably, just that it doesn't panic
        let _ = result;
    }
}
