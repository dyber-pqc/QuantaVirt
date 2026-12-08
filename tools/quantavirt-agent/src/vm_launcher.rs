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

/// Storage backend for a VM's primary disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum StorageBackend {
    /// Local QCOW2 disk (default behavior).
    #[default]
    Local,
    /// Ceph RBD storage.
    Ceph {
        /// Ceph pool name (e.g., "rbd", "vms").
        pool: String,
        /// Ceph monitor addresses (e.g., ["10.0.0.1:6789", "10.0.0.2:6789"]).
        monitors: Vec<String>,
    },
}

/// Cloud-init configuration for automatic guest provisioning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudInitConfig {
    /// Hostname to assign to the guest.
    pub hostname: String,
    /// SSH public keys to inject into the default user's authorized_keys.
    pub ssh_authorized_keys: Vec<String>,
    /// Optional raw user-data (cloud-config YAML) to append.
    pub user_data: Option<String>,
}

/// A port forwarding rule for user-mode networking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortForward {
    /// Protocol: "tcp" or "udp".
    pub protocol: String,
    /// Port on the host side.
    pub host_port: u16,
    /// Port inside the guest VM.
    pub guest_port: u16,
}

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
    /// Disk size in GB for auto-created QCOW2 images.
    /// If disk_path is None and disk_size_gb > 0, a disk is created at start time.
    pub disk_size_gb: u32,
    /// PCI address for GPU passthrough via VFIO (e.g., "0000:01:00.0").
    /// Linux-only; ignored on Windows.
    pub gpu_passthrough: Option<String>,
    /// Cloud-init configuration for automatic guest provisioning.
    pub cloud_init: Option<CloudInitConfig>,
    /// Storage backend: Local (QCOW2) or Ceph (RBD).
    #[serde(default)]
    pub storage_backend: StorageBackend,
    /// Port forwarding rules for user-mode networking.
    #[serde(default)]
    pub port_forwards: Vec<PortForward>,
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------
//
// SECURITY: VmConfig fields arrive from the management API (QuantaCenter
// forwards user requests verbatim). Several of them are spliced into QEMU's
// comma-separated option strings (`-netdev user,...`, `-drive file=...`,
// `-device vfio-pci,host=...`) or into host filesystem paths. An unvalidated
// value can therefore add QEMU sub-options — e.g. a port-forward protocol of
// `tcp,guestfwd=tcp:10.0.2.100:1-cmd:<shell>` makes QEMU run a host command —
// or escape the VM runtime directory / sysfs PCI device directory.
//
// Every field that reaches QEMU or the filesystem is either checked against a
// strict allow-list here, or (for free-form paths/names) escaped with
// `qemu_opt_escape` at the point it is embedded in an option string.

const MAX_VM_ID_LEN: usize = 64;
const MAX_NAME_LEN: usize = 128;
const MAX_PATH_LEN: usize = 4096;

/// Escape a value for use inside a QEMU `key=value,key=value` option string.
/// QEMU treats `,,` as a literal comma, so doubling commas prevents a value
/// from terminating its option and starting a new one.
pub fn qemu_opt_escape(value: &str) -> String {
    value.replace(',', ",,")
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// VM ids become a directory name under the agent's runtime directory and part
/// of a Ceph image name, so they must be a single, plain path component.
pub fn validate_vm_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_VM_ID_LEN {
        return Err(format!(
            "invalid VM id: must be 1-{} characters",
            MAX_VM_ID_LEN
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid VM id: only letters, digits, '-' and '_' are allowed".to_string());
    }
    Ok(())
}

/// Port-forward protocols are a closed set. Returns the canonical lowercase form.
pub fn validate_port_forward_protocol(protocol: &str) -> Result<&'static str, String> {
    match protocol.to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp"),
        "udp" => Ok("udp"),
        _ => Err(format!(
            "invalid port-forward protocol {:?}: must be \"tcp\" or \"udp\"",
            protocol
        )),
    }
}

/// PCI addresses for VFIO must be exactly `DDDD:BB:DD.F` (hex). This also keeps
/// them from walking out of `/sys/bus/pci/devices/` in `prepare_vfio_device`.
pub fn validate_pci_address(addr: &str) -> Result<(), String> {
    let b = addr.as_bytes();
    let hex = |r: std::ops::Range<usize>| b[r].iter().all(|c| c.is_ascii_hexdigit());
    let ok = b.len() == 12
        && hex(0..4)
        && b[4] == b':'
        && hex(5..7)
        && b[7] == b':'
        && hex(8..10)
        && b[10] == b'.'
        && (b'0'..=b'7').contains(&b[11]);
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid PCI address {:?}: expected DDDD:BB:DD.F",
            addr
        ))
    }
}

/// Ceph pool names: letters, digits, '.', '_', '-'; must not start with '-'
/// (it is also passed as an argument to the `rbd` CLI).
pub fn validate_ceph_pool(pool: &str) -> Result<(), String> {
    let ok = !pool.is_empty()
        && pool.len() <= 128
        && !pool.starts_with('-')
        && pool
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(format!("invalid Ceph pool name {:?}", pool))
    }
}

/// Ceph monitor addresses: `host`, `host:port`, `[v6]` or `[v6]:port`. The
/// characters that carry meaning in QEMU's rbd filename syntax (',', '=',
/// '\\', ';', '@', '/') are rejected so a monitor cannot inject rbd options
/// such as `conf=` or `keyring=`.
pub fn validate_ceph_monitor(mon: &str) -> Result<(), String> {
    let ok = !mon.is_empty()
        && mon.len() <= 255
        && mon
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if ok {
        Ok(())
    } else {
        Err(format!("invalid Ceph monitor address {:?}", mon))
    }
}

fn validate_path_field(field: &str, path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_PATH_LEN || has_control_chars(path) {
        return Err(format!("invalid {}", field));
    }
    Ok(())
}

impl VmConfig {
    /// Reject any configuration that could inject QEMU options or escape the
    /// agent's directories. Called when a VM is created and again right before
    /// its QEMU command line is built.
    pub fn validate(&self) -> Result<(), String> {
        validate_vm_id(&self.uuid)?;

        if self.name.is_empty() || self.name.len() > MAX_NAME_LEN || has_control_chars(&self.name) {
            return Err(format!(
                "invalid VM name: must be 1-{} printable characters",
                MAX_NAME_LEN
            ));
        }

        if let Some(ref p) = self.disk_path {
            validate_path_field("disk_path", p)?;
        }
        if let Some(ref p) = self.cdrom_path {
            validate_path_field("cdrom_path", p)?;
        }

        if let Some(ref pci) = self.gpu_passthrough {
            validate_pci_address(pci)?;
        }

        if let StorageBackend::Ceph { pool, monitors } = &self.storage_backend {
            validate_ceph_pool(pool)?;
            if monitors.is_empty() {
                return Err("Ceph storage requires at least one monitor address".to_string());
            }
            for m in monitors {
                validate_ceph_monitor(m)?;
            }
        }

        for pf in &self.port_forwards {
            validate_port_forward_protocol(&pf.protocol)?;
        }

        Ok(())
    }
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
            disk_size_gb: 0,
            gpu_passthrough: None,
            cloud_init: None,
            storage_backend: StorageBackend::default(),
            port_forwards: Vec::new(),
        }
    }
}

/// Prepare a PCI device for VFIO passthrough by unbinding its current driver
/// and binding it to the vfio-pci driver. Linux-only.
pub fn prepare_vfio_device(pci_addr: &str) -> Result<(), String> {
    if cfg!(target_os = "windows") {
        return Err("VFIO GPU passthrough is not supported on Windows".to_string());
    }

    // SECURITY: pci_addr is interpolated into /sys paths below.
    validate_pci_address(pci_addr)?;

    // Unbind from current driver
    let unbind_path = format!("/sys/bus/pci/devices/{}/driver/unbind", pci_addr);
    std::fs::write(&unbind_path, pci_addr).map_err(|e| {
        format!(
            "Failed to unbind PCI device {} ({}): {}",
            pci_addr, unbind_path, e
        )
    })?;
    tracing::info!("Unbound PCI device {} from current driver", pci_addr);

    // Read vendor and device IDs
    let vendor_path = format!("/sys/bus/pci/devices/{}/vendor", pci_addr);
    let device_path = format!("/sys/bus/pci/devices/{}/device", pci_addr);
    let vendor = std::fs::read_to_string(&vendor_path)
        .map_err(|e| format!("Failed to read vendor ID for {}: {}", pci_addr, e))?
        .trim()
        .trim_start_matches("0x")
        .to_string();
    let device = std::fs::read_to_string(&device_path)
        .map_err(|e| format!("Failed to read device ID for {}: {}", pci_addr, e))?
        .trim()
        .trim_start_matches("0x")
        .to_string();

    // Bind to vfio-pci driver
    let new_id_path = "/sys/bus/pci/drivers/vfio-pci/new_id";
    let id_string = format!("{} {}", vendor, device);
    std::fs::write(new_id_path, &id_string).map_err(|e| {
        format!(
            "Failed to bind {} to vfio-pci ({}): {}",
            pci_addr, id_string, e
        )
    })?;
    tracing::info!(
        "Bound PCI device {} to vfio-pci (vendor={}, device={})",
        pci_addr,
        vendor,
        device
    );

    Ok(())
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

    /// Create a VmManager with a custom base directory (for testing).
    #[cfg(test)]
    pub fn new_with_dir(base_dir: PathBuf) -> Self {
        Self {
            vms: Mutex::new(HashMap::new()),
            base_dir,
            kvm_available: false,
            qemu_binary: "qemu-system-x86_64".to_string(),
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

        // Fallback — check common install locations
        #[cfg(windows)]
        {
            let common_paths = [
                r"C:\Program Files\qemu\qemu-system-x86_64.exe",
                r"C:\Program Files (x86)\qemu\qemu-system-x86_64.exe",
                r"C:\msys64\mingw64\bin\qemu-system-x86_64.exe",
            ];
            for path in &common_paths {
                if std::path::Path::new(path).exists() {
                    return path.to_string();
                }
            }
        }

        // Last resort — assume it is in PATH
        "qemu-system-x86_64".to_string()
    }

    /// Create a VM (register config, allocate VNC port, prepare directories).
    /// Does NOT start the VM — call `start_vm` afterwards.
    pub fn create_vm(&self, mut config: VmConfig) -> Result<String, String> {
        // SECURITY: reject injection / traversal before touching the filesystem.
        config.validate()?;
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

        // SECURITY: re-check right before building the command line (defense
        // in depth: the config is embedded in QEMU option strings below).
        vm.config.validate()?;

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
        cmd.arg("-name")
            .arg(format!("guest={}", qemu_opt_escape(&vm.config.name)));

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

        // Disk drive — Ceph RBD or local QCOW2
        match &vm.config.storage_backend {
            StorageBackend::Ceph { pool, monitors } => {
                // Create RBD image if disk_size_gb > 0
                let rbd_image = format!("{}/{}-disk0", pool, vm.config.uuid);
                if vm.config.disk_size_gb > 0 {
                    let size_arg = format!("{}G", vm.config.disk_size_gb);
                    let status = Command::new("rbd")
                        .args(["create", &rbd_image, "--size", &size_arg])
                        .output();
                    match status {
                        Ok(output) if output.status.success() => {
                            tracing::info!(
                                "Created {}GB RBD image {}",
                                vm.config.disk_size_gb,
                                rbd_image,
                            );
                        }
                        Ok(output) => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            // Ignore "already exists" — the image was created previously
                            if !stderr.contains("already exists") {
                                let msg = format!("rbd create failed: {}", stderr.trim());
                                vm.state = VmProcessState::Error;
                                vm.error = Some(msg.clone());
                                return Err(msg);
                            }
                        }
                        Err(e) => {
                            let msg = format!("Failed to run rbd: {}", e);
                            vm.state = VmProcessState::Error;
                            vm.error = Some(msg.clone());
                            return Err(msg);
                        }
                    }
                }
                let mon_host = monitors.join(";");
                cmd.arg("-drive").arg(format!(
                    "file=rbd:{rbd_image}:mon_host={mon_host},format=raw,if=virtio"
                ));
            }
            StorageBackend::Local => {
                // Auto-create QCOW2 if no disk_path but disk_size_gb > 0
                if vm.config.disk_path.is_none() && vm.config.disk_size_gb > 0 {
                    let auto_disk = vm.vm_dir.join("disk0.qcow2");
                    if !auto_disk.exists() {
                        // Derive qemu-img path from the QEMU binary path
                        let qemu_img = {
                            let qemu_dir = std::path::Path::new(&self.qemu_binary)
                                .parent()
                                .map(|p| p.to_path_buf());
                            if let Some(dir) = qemu_dir {
                                let img_path = dir.join(if cfg!(target_os = "windows") {
                                    "qemu-img.exe"
                                } else {
                                    "qemu-img"
                                });
                                if img_path.exists() {
                                    img_path.display().to_string()
                                } else {
                                    "qemu-img".to_string()
                                }
                            } else {
                                "qemu-img".to_string()
                            }
                        };
                        let size_arg = format!("{}G", vm.config.disk_size_gb);
                        let status = Command::new(qemu_img)
                            .args(["create", "-f", "qcow2"])
                            .arg(auto_disk.as_os_str())
                            .arg(&size_arg)
                            .output();
                        match status {
                            Ok(output) if output.status.success() => {
                                tracing::info!(
                                    "Auto-created {}GB QCOW2 disk at {}",
                                    vm.config.disk_size_gb,
                                    auto_disk.display()
                                );
                            }
                            Ok(output) => {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                let msg = format!("qemu-img create failed: {}", stderr.trim());
                                vm.state = VmProcessState::Error;
                                vm.error = Some(msg.clone());
                                return Err(msg);
                            }
                            Err(e) => {
                                let msg = format!("Failed to run qemu-img: {}", e);
                                vm.state = VmProcessState::Error;
                                vm.error = Some(msg.clone());
                                return Err(msg);
                            }
                        }
                    }
                    vm.config.disk_path = Some(auto_disk.display().to_string());
                }

                if let Some(ref disk) = vm.config.disk_path {
                    // Detect format from extension
                    let format = if disk.ends_with(".qcow2") {
                        "qcow2"
                    } else {
                        "raw"
                    };
                    cmd.arg("-drive").arg(format!(
                        "file={},format={},if=virtio",
                        qemu_opt_escape(disk),
                        format
                    ));
                }
            }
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

        // QMP monitor — TCP on Windows, Unix socket on Linux
        #[cfg(windows)]
        let qmp_port = 4444 + vnc_display;
        #[cfg(windows)]
        {
            cmd.arg("-qmp")
                .arg(format!("tcp:127.0.0.1:{},server,nowait", qmp_port));
        }
        #[cfg(not(windows))]
        {
            let sock_path = qemu_opt_escape(&vm.monitor_socket.display().to_string());
            cmd.arg("-qmp")
                .arg(format!("unix:{},server,nowait", sock_path));
        }

        // PID file
        let pid_path = vm.pid_file.display().to_string();
        cmd.arg("-pidfile").arg(&pid_path);

        // Daemonize on Linux only — Windows doesn't support it
        #[cfg(not(windows))]
        cmd.arg("-daemonize");

        // Disable default display
        cmd.arg("-display").arg("none");

        // Enable virtio-serial for guest agent communication
        cmd.arg("-device").arg("virtio-serial");

        // User-mode networking with port forwarding
        // Default: SSH port = 2222 + (vnc_port - 5900) to avoid collisions between VMs
        let mut netdev_arg = String::from("user,id=net0");
        if vm.config.port_forwards.is_empty() {
            // Legacy default: forward SSH only
            let ssh_port = 2222 + (vm.config.vnc_port.saturating_sub(5900)) as u32;
            netdev_arg.push_str(&format!(",hostfwd=tcp::{}-:22", ssh_port));
        } else {
            for pf in &vm.config.port_forwards {
                // Only the canonical "tcp"/"udp" literal ever reaches QEMU.
                let proto = validate_port_forward_protocol(&pf.protocol)?;
                netdev_arg.push_str(&format!(
                    ",hostfwd={}::{}-:{}",
                    proto, pf.host_port, pf.guest_port
                ));
            }
        }
        cmd.arg("-netdev").arg(&netdev_arg);
        cmd.arg("-device").arg("virtio-net-pci,netdev=net0");

        // Memory ballooning support
        cmd.arg("-device").arg("virtio-balloon-pci");

        // GPU passthrough via VFIO (Linux-only)
        if let Some(ref pci_addr) = vm.config.gpu_passthrough {
            if cfg!(target_os = "windows") {
                tracing::warn!("GPU passthrough (VFIO) is not supported on Windows — ignoring");
            } else {
                // Attempt to prepare the VFIO device (non-fatal if already bound)
                if let Err(e) = prepare_vfio_device(pci_addr) {
                    tracing::warn!(
                        "VFIO prepare for {} failed (may already be bound): {}",
                        pci_addr,
                        e
                    );
                }
                cmd.arg("-device")
                    .arg(format!("vfio-pci,host={},multifunction=on", pci_addr));
                tracing::info!("GPU passthrough enabled: VFIO device {}", pci_addr);
            }
        }

        // Cloud-init ISO generation and attachment
        if let Some(ref ci) = vm.config.cloud_init {
            let ci_dir = vm.vm_dir.join("cloud-init");
            std::fs::create_dir_all(&ci_dir).map_err(|e| {
                format!(
                    "Failed to create cloud-init dir {}: {}",
                    ci_dir.display(),
                    e
                )
            })?;

            // Write meta-data
            let meta_data = format!(
                "instance-id: {}\nlocal-hostname: {}\n",
                vm.config.uuid, ci.hostname
            );
            std::fs::write(ci_dir.join("meta-data"), &meta_data)
                .map_err(|e| format!("Failed to write cloud-init meta-data: {}", e))?;

            // Write user-data
            let mut user_data = String::from("#cloud-config\n");
            if !ci.ssh_authorized_keys.is_empty() {
                user_data.push_str("ssh_authorized_keys:\n");
                for key in &ci.ssh_authorized_keys {
                    user_data.push_str(&format!("  - {}\n", key));
                }
            }
            if let Some(ref extra) = ci.user_data {
                // Append user-provided cloud-config (strip leading #cloud-config if present)
                let extra_trimmed = extra
                    .trim_start_matches("#cloud-config")
                    .trim_start_matches('\n');
                user_data.push_str(extra_trimmed);
                if !user_data.ends_with('\n') {
                    user_data.push('\n');
                }
            }
            std::fs::write(ci_dir.join("user-data"), &user_data)
                .map_err(|e| format!("Failed to write cloud-init user-data: {}", e))?;

            tracing::info!("Cloud-init files written to {}", ci_dir.display());

            // Create ISO from cloud-init files (platform-specific)
            let ci_iso = vm.vm_dir.join("cloud-init.iso");
            if cfg!(target_os = "windows") {
                // On Windows, skip ISO creation — user can manually attach
                tracing::warn!(
                    "Cloud-init ISO creation skipped on Windows. Files at: {}",
                    ci_dir.display()
                );
            } else {
                // Try genisoimage first, then mkisofs as fallback
                let iso_result = Command::new("genisoimage")
                    .args(["-output"])
                    .arg(ci_iso.as_os_str())
                    .args(["-V", "cidata", "-r", "-J"])
                    .arg(ci_dir.join("meta-data").as_os_str())
                    .arg(ci_dir.join("user-data").as_os_str())
                    .output();

                let success = match iso_result {
                    Ok(output) if output.status.success() => true,
                    _ => {
                        // Fallback to mkisofs
                        matches!(
                            Command::new("mkisofs")
                                .args(["-output"])
                                .arg(ci_iso.as_os_str())
                                .args(["-V", "cidata", "-r", "-J"])
                                .arg(ci_dir.join("meta-data").as_os_str())
                                .arg(ci_dir.join("user-data").as_os_str())
                                .output(),
                            Ok(output) if output.status.success()
                        )
                    }
                };

                if success {
                    tracing::info!("Cloud-init ISO created: {}", ci_iso.display());
                } else {
                    tracing::warn!(
                        "Cloud-init ISO creation failed (genisoimage/mkisofs not found). Files at: {}",
                        ci_dir.display()
                    );
                }
            }

            // Attach cloud-init ISO as second CD-ROM if it exists
            if ci_iso.exists() {
                cmd.arg("-drive").arg(format!(
                    "file={},if=ide,media=cdrom,index=1",
                    qemu_opt_escape(&ci_iso.display().to_string())
                ));
            }
        }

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
            #[allow(unused_mut)]
            Ok(mut child) => {
                #[cfg(not(windows))]
                {
                    // With -daemonize on Linux, QEMU forks. The initial process exits quickly.
                    let exit_status = child
                        .wait()
                        .map_err(|e| format!("Failed to wait for QEMU daemonize fork: {}", e))?;

                    if !exit_status.success() {
                        let msg =
                            format!("QEMU exited with status {} during daemonize", exit_status);
                        vm.state = VmProcessState::Error;
                        vm.error = Some(msg.clone());
                        return Err(msg);
                    }
                }

                // On Windows, QEMU runs as a child process (no daemonize).
                // Store the child PID directly.
                #[cfg(windows)]
                {
                    vm.pid = Some(child.id());
                }

                // Read PID from pidfile (Linux after daemonizing)
                #[cfg(not(windows))]
                let pid = Self::read_pid_file(&vm.pid_file);
                #[cfg(not(windows))]
                {
                    vm.pid = pid;
                }
                vm.state = VmProcessState::Running;
                vm.started_at = Some(chrono::Utc::now().to_rfc3339());
                vm.error = None;

                let monitor_addr = {
                    #[cfg(windows)]
                    {
                        format!("tcp:127.0.0.1:{}", qmp_port)
                    }
                    #[cfg(not(windows))]
                    {
                        vm.monitor_socket.display().to_string()
                    }
                };
                tracing::info!(
                    "VM {} started successfully (PID: {:?}, VNC :{}, monitor: {})",
                    id,
                    vm.pid,
                    vnc_display,
                    monitor_addr,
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

    /// Backup a VM — stop if running, copy disk image + metadata, restart if needed.
    /// Returns the path to the backup metadata JSON file.
    pub fn backup_vm(&self, id: &str, backup_path: &str) -> Result<String, String> {
        let was_running;

        // Check current state and stop if running
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
            was_running = vm.state == VmProcessState::Running;
        }

        if was_running {
            tracing::info!("Backup: stopping running VM {} for consistent snapshot", id);
            self.stop_vm(id)?;
        }

        // Copy disk image and save metadata
        let metadata_path = {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;

            // Ensure backup parent directory exists
            let backup = Path::new(backup_path);
            if let Some(parent) = backup.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Failed to create backup directory {}: {}",
                        parent.display(),
                        e
                    )
                })?;
            }

            // Copy disk image if present
            if let Some(ref disk) = vm.config.disk_path {
                let src = Path::new(disk);
                if src.exists() {
                    tracing::info!("Backup: copying disk {} -> {}", disk, backup_path);
                    std::fs::copy(src, backup).map_err(|e| {
                        format!("Failed to copy disk image to {}: {}", backup_path, e)
                    })?;
                } else {
                    tracing::warn!("Backup: disk image {} does not exist, skipping copy", disk);
                }
            } else {
                tracing::warn!("Backup: VM {} has no disk image, only saving metadata", id);
            }

            // Save metadata as JSON alongside the backup disk image
            let meta_path = format!("{}.meta.json", backup_path);
            let metadata = serde_json::json!({
                "id": vm.config.uuid,
                "name": vm.config.name,
                "vcpus": vm.config.vcpus,
                "memory_mb": vm.config.memory_mb,
                "disk_path": vm.config.disk_path,
                "cdrom_path": vm.config.cdrom_path,
                "vnc_port": vm.config.vnc_port,
                "boot_order": vm.config.boot_order,
                "pqc_enabled": vm.config.pqc_enabled,
                "firmware": vm.config.firmware,
                "backup_timestamp": chrono::Utc::now().to_rfc3339(),
                "was_running": was_running,
            });

            std::fs::write(&meta_path, serde_json::to_string_pretty(&metadata).unwrap())
                .map_err(|e| format!("Failed to write backup metadata to {}: {}", meta_path, e))?;

            tracing::info!("Backup: metadata saved to {}", meta_path);
            meta_path
        };

        // Restart if it was running before backup
        if was_running {
            tracing::info!("Backup: restarting VM {} after backup", id);
            if let Err(e) = self.start_vm(id) {
                tracing::error!(
                    "Backup: VM {} backed up successfully but failed to restart: {}",
                    id,
                    e
                );
            }
        }

        tracing::info!("Backup complete for VM {}: {}", id, backup_path);
        Ok(metadata_path)
    }

    /// Restore a VM from a backup — stop if running, copy disk image back,
    /// load metadata, restart if previously running.
    pub fn restore_vm(&self, id: &str, backup_path: &str) -> Result<(), String> {
        let was_running;

        // Check current state and stop if running
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
            was_running = vm.state == VmProcessState::Running;
        }

        if was_running {
            tracing::info!("Restore: stopping running VM {} before restore", id);
            self.stop_vm(id)?;
        }

        // Read backup metadata
        let meta_path = format!("{}.meta.json", backup_path);
        let meta_contents = std::fs::read_to_string(&meta_path)
            .map_err(|e| format!("Failed to read backup metadata {}: {}", meta_path, e))?;
        let metadata: serde_json::Value = serde_json::from_str(&meta_contents)
            .map_err(|e| format!("Invalid backup metadata JSON: {}", e))?;

        let backup_was_running = metadata
            .get("was_running")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Restore disk image
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;

            if let Some(ref disk) = vm.config.disk_path {
                let backup_file = Path::new(backup_path);
                if !backup_file.exists() {
                    return Err(format!("Backup disk image {} not found", backup_path));
                }

                let dest = Path::new(disk);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "Failed to create disk directory {}: {}",
                            parent.display(),
                            e
                        )
                    })?;
                }

                tracing::info!("Restore: copying disk {} -> {}", backup_path, disk);
                std::fs::copy(backup_file, dest).map_err(|e| {
                    format!(
                        "Failed to restore disk image from {} to {}: {}",
                        backup_path, disk, e
                    )
                })?;
            } else {
                tracing::warn!(
                    "Restore: VM {} has no disk_path configured, skipping disk copy",
                    id
                );
            }
        }

        // Restart if the VM was running at backup time
        if backup_was_running {
            tracing::info!("Restore: restarting VM {} (was running at backup time)", id);
            if let Err(e) = self.start_vm(id) {
                tracing::error!("Restore: VM {} restored but failed to restart: {}", id, e);
            }
        }

        tracing::info!("Restore complete for VM {}", id);
        Ok(())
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

    /// Get real CPU and memory usage for a running VM by its PID.
    /// Returns (cpu_percent, memory_bytes) or None if not running / not found.
    pub fn get_vm_resource_usage(&self, id: &str) -> Option<(f64, u64)> {
        let vms = self.vms.lock().ok()?;
        let vm = vms.get(id)?;
        let pid = vm.pid?;
        if vm.state != VmProcessState::Running {
            return None;
        }
        Self::read_process_resources(pid)
    }

    /// Read CPU and memory usage for a process by PID.
    /// On Linux: reads /proc/{pid}/stat and /proc/{pid}/status.
    /// On Windows: uses tasklist to get memory.
    fn read_process_resources(pid: u32) -> Option<(f64, u64)> {
        if cfg!(target_os = "linux") {
            Self::read_process_resources_linux(pid)
        } else if cfg!(target_os = "windows") {
            Self::read_process_resources_windows(pid)
        } else {
            None
        }
    }

    /// Linux: read /proc/{pid}/stat for CPU, /proc/{pid}/status for VmRSS.
    fn read_process_resources_linux(pid: u32) -> Option<(f64, u64)> {
        // Read VmRSS from /proc/{pid}/status
        let status_path = format!("/proc/{}/status", pid);
        let status_content = std::fs::read_to_string(&status_path).ok()?;
        let mut rss_kb: u64 = 0;
        for line in status_content.lines() {
            if line.starts_with("VmRSS:") {
                rss_kb = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                break;
            }
        }
        let memory_bytes = rss_kb * 1024;

        // Read CPU time from /proc/{pid}/stat
        // Fields: pid (comm) state ... utime(13) stime(14) ...
        let stat_path = format!("/proc/{}/stat", pid);
        let stat_content = std::fs::read_to_string(&stat_path).ok()?;
        // Find the closing paren of (comm) to avoid spaces in process names
        let after_comm = stat_content.rfind(')')? + 2;
        let fields: Vec<&str> = stat_content[after_comm..].split_whitespace().collect();
        // utime is field index 11 (0-based after comm), stime is 12
        let utime: f64 = fields.get(11)?.parse().ok()?;
        let stime: f64 = fields.get(12)?.parse().ok()?;

        // Read system uptime
        let uptime_content = std::fs::read_to_string("/proc/uptime").ok()?;
        let uptime_secs: f64 = uptime_content.split_whitespace().next()?.parse().ok()?;

        // Read process start time (field 19 after comm, in clock ticks)
        let starttime: f64 = fields.get(19)?.parse().ok()?;

        // Clock ticks per second (usually 100)
        let ticks_per_sec: f64 = 100.0; // sysconf(_SC_CLK_TCK) default

        let total_time = utime + stime;
        let process_uptime = uptime_secs - (starttime / ticks_per_sec);
        let cpu_percent = if process_uptime > 0.0 {
            (total_time / ticks_per_sec / process_uptime) * 100.0
        } else {
            0.0
        };

        Some((cpu_percent, memory_bytes))
    }

    /// Windows: use tasklist to get memory usage. CPU percentage is not
    /// easily available without WMI, so we return 0.0 as a placeholder.
    fn read_process_resources_windows(pid: u32) -> Option<(f64, u64)> {
        let output = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/FO", "CSV", "/NH"])
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout.lines().next()?;
        // CSV format: "Image Name","PID","Session Name","Session#","Mem Usage"
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 5 {
            return None;
        }
        // Memory field looks like "\"123,456 K\"" — strip quotes, commas, and " K"
        let mem_str = fields[4]
            .trim_matches('"')
            .trim()
            .replace(" K", "")
            .replace(',', "");
        let mem_kb: u64 = mem_str.trim().parse().ok()?;
        let memory_bytes = mem_kb * 1024;

        // CPU percentage is not available from tasklist; return 0.0
        Some((0.0, memory_bytes))
    }

    // -----------------------------------------------------------------------
    // QMP command helpers (Snapshots + Migration)
    // -----------------------------------------------------------------------

    /// Send a QMP command to a running VM and return the parsed response.
    ///
    /// Connects to the VM's QMP monitor socket (Unix domain socket on Linux,
    /// TCP on Windows), performs the QMP handshake (`qmp_capabilities`), then
    /// sends the provided command JSON object.
    fn qmp_command(&self, id: &str, cmd: &serde_json::Value) -> Result<serde_json::Value, String> {
        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;

        if vm.state != VmProcessState::Running {
            return Err(format!("VM {} is not running", id));
        }

        let socket_path = vm.monitor_socket.clone();
        drop(vms); // release lock before I/O

        Self::qmp_send(&socket_path, cmd)
    }

    /// Low-level QMP send: connect, handshake, send command, return response.
    #[cfg(unix)]
    fn qmp_send(socket_path: &Path, cmd: &serde_json::Value) -> Result<serde_json::Value, String> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let stream = UnixStream::connect(socket_path)
            .map_err(|e| format!("QMP connect to {:?} failed: {}", socket_path, e))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| format!("QMP set timeout: {}", e))?;

        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| format!("QMP clone stream: {}", e))?,
        );
        let mut writer = stream;

        // Read QMP greeting
        let mut greeting = String::new();
        reader
            .read_line(&mut greeting)
            .map_err(|e| format!("QMP read greeting: {}", e))?;

        // Send qmp_capabilities to enter command mode
        writer
            .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
            .map_err(|e| format!("QMP write capabilities: {}", e))?;

        let mut cap_resp = String::new();
        reader
            .read_line(&mut cap_resp)
            .map_err(|e| format!("QMP read capabilities response: {}", e))?;

        // Send the actual command
        let cmd_str =
            serde_json::to_string(cmd).map_err(|e| format!("QMP serialize command: {}", e))?;
        writer
            .write_all(cmd_str.as_bytes())
            .map_err(|e| format!("QMP write command: {}", e))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("QMP write newline: {}", e))?;

        // Read command response (may include async events before the return)
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|e| format!("QMP read response: {}", e))?;
            let parsed: serde_json::Value = serde_json::from_str(line.trim())
                .map_err(|e| format!("QMP parse response: {} (line: {})", e, line.trim()))?;

            // Skip asynchronous event messages
            if parsed.get("event").is_some() {
                continue;
            }
            return Ok(parsed);
        }
    }

    /// On Windows, QMP uses TCP sockets instead of Unix domain sockets.
    /// The QEMU command line should use `-qmp tcp:127.0.0.1:PORT,server,nowait`.
    /// We parse the monitor_socket path to extract the TCP address.
    #[cfg(not(unix))]
    fn qmp_send(socket_path: &Path, cmd: &serde_json::Value) -> Result<serde_json::Value, String> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;

        // On Windows the "socket_path" encodes the TCP address, e.g. "tcp:127.0.0.1:4444"
        // or we fall back to a default QMP TCP port.
        let addr = {
            let path_str = socket_path.display().to_string();
            if path_str.starts_with("tcp:") {
                path_str.trim_start_matches("tcp:").to_string()
            } else {
                "127.0.0.1:4444".to_string()
            }
        };

        let stream = TcpStream::connect(&addr)
            .map_err(|e| format!("QMP TCP connect to {} failed: {}", addr, e))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| format!("QMP set timeout: {}", e))?;

        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| format!("QMP clone stream: {}", e))?,
        );
        let mut writer = stream;

        // Read QMP greeting
        let mut greeting = String::new();
        reader
            .read_line(&mut greeting)
            .map_err(|e| format!("QMP read greeting: {}", e))?;

        // Send qmp_capabilities to enter command mode
        writer
            .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
            .map_err(|e| format!("QMP write capabilities: {}", e))?;

        let mut cap_resp = String::new();
        reader
            .read_line(&mut cap_resp)
            .map_err(|e| format!("QMP read capabilities response: {}", e))?;

        // Send the actual command
        let cmd_str =
            serde_json::to_string(cmd).map_err(|e| format!("QMP serialize command: {}", e))?;
        writer
            .write_all(cmd_str.as_bytes())
            .map_err(|e| format!("QMP write command: {}", e))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("QMP write newline: {}", e))?;

        // Read command response (may include async events before the return)
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|e| format!("QMP read response: {}", e))?;
            let parsed: serde_json::Value = serde_json::from_str(line.trim())
                .map_err(|e| format!("QMP parse response: {} (line: {})", e, line.trim()))?;

            if parsed.get("event").is_some() {
                continue;
            }
            return Ok(parsed);
        }
    }

    /// Check a QMP response for errors.
    fn check_qmp_response(resp: &serde_json::Value) -> Result<(), String> {
        if let Some(err) = resp.get("error") {
            let class = err
                .get("class")
                .and_then(|c| c.as_str())
                .unwrap_or("unknown");
            let desc = err
                .get("desc")
                .and_then(|d| d.as_str())
                .unwrap_or("unknown error");
            return Err(format!("QMP error ({}): {}", class, desc));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Snapshot management via QMP
    // -----------------------------------------------------------------------

    /// Create a VM snapshot (savevm) via the QMP monitor.
    pub fn snapshot_vm(&self, id: &str, name: &str) -> Result<(), String> {
        tracing::info!("Creating snapshot '{}' for VM {}", name, id);
        let cmd = serde_json::json!({
            "execute": "savevm",
            "arguments": { "name": name }
        });
        let resp = self.qmp_command(id, &cmd)?;
        Self::check_qmp_response(&resp)?;
        tracing::info!("Snapshot '{}' created for VM {}", name, id);
        Ok(())
    }

    /// Restore a VM snapshot (loadvm) via the QMP monitor.
    pub fn restore_snapshot(&self, id: &str, name: &str) -> Result<(), String> {
        tracing::info!("Restoring snapshot '{}' for VM {}", name, id);
        let cmd = serde_json::json!({
            "execute": "loadvm",
            "arguments": { "name": name }
        });
        let resp = self.qmp_command(id, &cmd)?;
        Self::check_qmp_response(&resp)?;
        tracing::info!("Snapshot '{}' restored for VM {}", name, id);
        Ok(())
    }

    /// Delete a VM snapshot (delvm) via the QMP monitor.
    pub fn delete_snapshot(&self, id: &str, name: &str) -> Result<(), String> {
        tracing::info!("Deleting snapshot '{}' for VM {}", name, id);
        let cmd = serde_json::json!({
            "execute": "delvm",
            "arguments": { "name": name }
        });
        let resp = self.qmp_command(id, &cmd)?;
        Self::check_qmp_response(&resp)?;
        tracing::info!("Snapshot '{}' deleted for VM {}", name, id);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Live migration via QMP
    // -----------------------------------------------------------------------

    /// Start live migration of a VM to a destination host.
    ///
    /// The `dest_uri` should be of the form `tcp:HOST:PORT`, where the
    /// destination QEMU is listening with `-incoming tcp:0:PORT`.
    pub fn migrate_vm(&self, id: &str, dest_uri: &str) -> Result<(), String> {
        tracing::info!("Starting migration of VM {} to {}", id, dest_uri);
        let cmd = serde_json::json!({
            "execute": "migrate",
            "arguments": { "uri": dest_uri }
        });
        let resp = self.qmp_command(id, &cmd)?;
        Self::check_qmp_response(&resp)?;
        tracing::info!("Migration initiated for VM {} to {}", id, dest_uri);
        Ok(())
    }

    /// Query the migration status of a VM.
    ///
    /// Returns the status string: "active", "completed", "failed", "setup",
    /// "cancelling", "cancelled", or "none" if no migration is in progress.
    pub fn migrate_status(&self, id: &str) -> Result<String, String> {
        let cmd = serde_json::json!({
            "execute": "query-migrate"
        });
        let resp = self.qmp_command(id, &cmd)?;
        Self::check_qmp_response(&resp)?;

        // The response is {"return": {"status": "active", ...}}
        let status = resp
            .get("return")
            .and_then(|r| r.get("status"))
            .and_then(|s| s.as_str())
            .unwrap_or("none")
            .to_string();

        tracing::info!("Migration status for VM {}: {}", id, status);
        Ok(status)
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

    fn valid_config() -> VmConfig {
        VmConfig {
            name: "web, prod".to_string(),
            uuid: "3f2b8c1e-0d4a-4e6b-9a51-7c2d1e0f9b3a".to_string(),
            disk_path: Some("/var/lib/quantavirt/disk0.qcow2".to_string()),
            port_forwards: vec![PortForward {
                protocol: "TCP".to_string(),
                host_port: 8080,
                guest_port: 80,
            }],
            ..VmConfig::default()
        }
    }

    #[test]
    fn test_validate_accepts_normal_config() {
        assert!(valid_config().validate().is_ok());

        let mut ceph = valid_config();
        ceph.storage_backend = StorageBackend::Ceph {
            pool: "vms".to_string(),
            monitors: vec![
                "10.0.0.1:6789".to_string(),
                "mon-2.example.com".to_string(),
                "[2001:db8::1]:6789".to_string(),
            ],
        };
        ceph.gpu_passthrough = Some("0000:01:00.0".to_string());
        assert!(ceph.validate().is_ok());
    }

    #[test]
    fn test_port_forward_protocol_injection_rejected() {
        // The exploit: smuggle a guestfwd rule that makes QEMU run a host command.
        let mut cfg = valid_config();
        cfg.port_forwards[0].protocol =
            "tcp,guestfwd=tcp:10.0.2.100:1-cmd:/bin/sh -c id".to_string();
        assert!(cfg.validate().is_err());

        for bad in ["", "sctp", "tcp ", "tcp,", "udp:"] {
            assert!(validate_port_forward_protocol(bad).is_err(), "{bad:?}");
        }
        assert_eq!(validate_port_forward_protocol("UDP").unwrap(), "udp");
    }

    #[test]
    fn test_vm_id_traversal_rejected() {
        for bad in ["", "../../etc", "/etc", "a/b", "a\\b", "..", "id,x", "id\n"] {
            let mut cfg = valid_config();
            cfg.uuid = bad.to_string();
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
        let mut cfg = valid_config();
        cfg.uuid = "x".repeat(MAX_VM_ID_LEN + 1);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_pci_address_validation() {
        assert!(validate_pci_address("0000:01:00.0").is_ok());
        assert!(validate_pci_address("abcd:ef:1f.7").is_ok());
        for bad in [
            "",
            "01:00.0",
            "0000:01:00.8",
            "0000:01:00.0,x-vga=on",
            "../../../../../../etc/x",
            "0000:01:00.0/../../x",
        ] {
            assert!(validate_pci_address(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn test_ceph_injection_rejected() {
        for bad_pool in ["", "-rf", "vms,file.driver=x", "a/b", "a:conf=/tmp/x"] {
            assert!(validate_ceph_pool(bad_pool).is_err(), "{bad_pool:?}");
        }
        for bad_mon in [
            "",
            "10.0.0.1:6789:conf=/tmp/evil.conf",
            "10.0.0.1,file.driver=x",
            "10.0.0.1\\:6789",
            "a;b",
            "user@host",
        ] {
            assert!(validate_ceph_monitor(bad_mon).is_err(), "{bad_mon:?}");
        }
    }

    #[test]
    fn test_path_and_name_control_chars_rejected() {
        let mut cfg = valid_config();
        cfg.disk_path = Some("/tmp/a\nb".to_string());
        assert!(cfg.validate().is_err());

        let mut cfg = valid_config();
        cfg.name = "vm\0".to_string();
        assert!(cfg.validate().is_err());

        let mut cfg = valid_config();
        cfg.name = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_qemu_opt_escape() {
        assert_eq!(qemu_opt_escape("/a/b.qcow2"), "/a/b.qcow2");
        // A comma in a path can no longer start a new QEMU sub-option.
        assert_eq!(
            qemu_opt_escape("/a.img,file.locking=off"),
            "/a.img,,file.locking=off"
        );
        assert_eq!(qemu_opt_escape("web, prod"), "web,, prod");
    }

    #[test]
    fn test_create_vm_rejects_invalid_before_touching_disk() {
        let dir = std::env::temp_dir().join(format!("qv-validate-{}", std::process::id()));
        let mgr = VmManager::new_with_dir(dir.clone());
        let mut cfg = valid_config();
        cfg.uuid = "../escape".to_string();
        assert!(mgr.create_vm(cfg).is_err());
        assert!(!dir.parent().unwrap().join("escape").exists());
        let _ = std::fs::remove_dir_all(&dir);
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
