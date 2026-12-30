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

mod adopt;
mod qemu_build;
#[cfg(target_os = "linux")]
pub use adopt::is_vm_qemu;
pub use qemu_build::QemuCaps;

use crate::tpm::{self, TpmConfig, TpmMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
    /// Additional PCI devices to pass through via VFIO, e.g. accelerator
    /// cards (QUAC100, Intel QAT VFs, FPGAs, NPUs) or more GPUs. Linux-only.
    #[serde(default)]
    pub pci_devices: Vec<String>,
    /// Cloud-init configuration for automatic guest provisioning.
    pub cloud_init: Option<CloudInitConfig>,
    /// Storage backend: Local (QCOW2) or Ceph (RBD).
    #[serde(default)]
    pub storage_backend: StorageBackend,
    /// Port forwarding rules for user-mode networking.
    #[serde(default)]
    pub port_forwards: Vec<PortForward>,
    /// Encrypt the disk (LUKS inside qcow2) with a passphrase sealed to
    /// this host's ML-KEM-768 key; QEMU opens it with `secret_mlkem`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_encryption: Option<DiskEncryption>,
    /// TPM 2.0 device for the VM: a software emulator the agent runs (its
    /// state sealed to the host's ML-KEM-768 key) or a host TPM passed
    /// through. `None`: no TPM. See tpm.rs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm: Option<TpmConfig>,
}

/// A VM disk's passphrase, sealed to the host's disk key (see disk_key.rs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskEncryption {
    /// Base64 of a `QVSM` v1 wrapped secret
    /// (`quantavirt_secret_wrap::wrap`) for this host's public key, with the
    /// VM's UUID as context.
    pub wrapped_key: String,
}

impl DiskEncryption {
    /// The wrapped secret, checked for format and size (not opened).
    pub fn blob(&self) -> Result<Vec<u8>, String> {
        use base64::Engine;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(self.wrapped_key.trim())
            .map_err(|e| format!("wrapped_disk_key is not base64: {}", e))?;
        quantavirt_secret_wrap::check(&blob).map_err(|e| format!("wrapped_disk_key: {}", e))?;
        Ok(blob)
    }
}

/// QEMU object id of the host's disk key (the ML-KEM-768 seed).
pub const HOST_KEY_SECRET_ID: &str = "qv-hostkey";
/// QEMU object id of the unwrapped disk passphrase.
pub const DISK_KEY_SECRET_ID: &str = "qv-disk0-key";
/// The wrapped passphrase, in the VM directory.
pub const WRAPPED_KEY_FILE: &str = "disk0.key.qvsm";

/// The `-object` values that open an encrypted disk's passphrase: the host
/// key read from `seed_path`, and the passphrase wrapped in `wrapped_file`
/// for `context` (the VM's UUID).
pub fn disk_key_objects(seed_path: &str, wrapped_file: &Path, context: &str) -> [String; 2] {
    [
        format!(
            "secret,id={},file={}",
            HOST_KEY_SECRET_ID,
            qemu_opt_escape(seed_path)
        ),
        format!(
            "secret_mlkem,id={},key-secret={},context={},file={}",
            DISK_KEY_SECRET_ID,
            HOST_KEY_SECRET_ID,
            qemu_opt_escape(context),
            qemu_opt_escape(&wrapped_file.display().to_string())
        ),
    ]
}

/// The `-drive` value for a local disk. An encrypted disk must have LUKS
/// encryption in its qcow2 header: `encrypt.format=luks` makes QEMU refuse
/// an unencrypted image instead of running on it.
pub fn local_drive_arg(disk: &str, encrypted: bool) -> String {
    let mut arg = format!(
        "file={},format={},if=virtio",
        qemu_opt_escape(disk),
        disk_format(disk)
    );
    if encrypted {
        arg.push_str(",encrypt.format=luks,encrypt.key-secret=");
        arg.push_str(DISK_KEY_SECRET_ID);
    }
    arg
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
/// Upper bound on passthrough devices per VM.
pub const MAX_PCI_DEVICES: usize = 16;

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

/// True for the only migration URIs QEMU is given: a Unix socket, or a TCP
/// port on the IPv4 loopback address. Both are endpoints of the agent's own
/// TLS tunnel; anything else would put the stream on the network in clear.
pub fn is_local_migration_uri(uri: &str) -> bool {
    if has_control_chars(uri) || uri.len() > MAX_PATH_LEN {
        return false;
    }
    if let Some(path) = uri.strip_prefix("unix:") {
        return path.starts_with('/') || Path::new(path).is_absolute();
    }
    if let Some(port) = uri.strip_prefix("tcp:127.0.0.1:") {
        return port.parse::<u16>().is_ok_and(|p| p != 0);
    }
    false
}

fn validate_path_field(field: &str, path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_PATH_LEN || has_control_chars(path) {
        return Err(format!("invalid {}", field));
    }
    Ok(())
}

/// File name of the disk the agent creates in the VM directory when a VM is
/// registered with `disk_size_gb` and no `disk_path`.
pub const AUTO_DISK_FILE: &str = "disk0.qcow2";

/// QEMU image format of a disk path, as the VM is started with it.
pub fn disk_format(path: &str) -> &'static str {
    if path.ends_with(".qcow2") {
        "qcow2"
    } else {
        "raw"
    }
}

/// The local disk image a VM runs on: its `disk_path`, else the
/// auto-created disk in its directory when `disk_size_gb` asks for one.
/// `None` for a diskless VM. The file may not exist yet.
pub fn resolve_local_disk(config: &VmConfig, vm_dir: &Path) -> Option<PathBuf> {
    match &config.disk_path {
        Some(p) => Some(PathBuf::from(p)),
        None if config.disk_size_gb > 0 => Some(vm_dir.join(AUTO_DISK_FILE)),
        None => None,
    }
}

/// An incoming live migration needs the VM's disk to be on this host
/// already (shared storage at the same path); refuse instead of starting
/// the destination on a missing disk.
pub fn check_incoming_disk(config: &VmConfig, vm_dir: &Path) -> Result<(), String> {
    if config.storage_backend != StorageBackend::Local {
        return Ok(());
    }
    match resolve_local_disk(config, vm_dir) {
        Some(disk) if !disk.is_file() => Err(format!(
            "refusing incoming migration of VM {}: its disk {} does not exist on this host. \
             Live migration moves memory and device state only; the disk must be on shared \
             storage at the same path (an empty disk is never created for an incoming VM)",
            config.uuid,
            disk.display()
        )),
        _ => Ok(()),
    }
}

/// Where a VM's disk is and how to reach the QEMU that has it open.
#[derive(Debug, Clone)]
pub struct VmDiskInfo {
    /// Local disk image (`None`: diskless, or Ceph).
    pub path: Option<PathBuf>,
    pub ceph: bool,
    /// QMP socket of the VM's QEMU while it runs.
    pub running_qmp: Option<PathBuf>,
    pub vm_dir: PathBuf,
    pub qemu_binary: String,
    pub qemu_img: String,
    /// Run helper QEMUs (backup reads of stopped VMs) under `-sandbox`.
    pub sandbox: bool,
    /// The disk is LUKS-encrypted: how a helper QEMU or qemu-img opens it
    /// (an error when it cannot be opened on this host).
    pub encryption: Option<Result<DiskKeySource, String>>,
}

/// How a process other than the VM's own QEMU opens an encrypted disk's
/// passphrase: the same `secret` + `secret_mlkem` objects the VM starts
/// with, the host key passed through a one-shot pipe.
#[derive(Clone)]
pub struct DiskKeySource {
    wrapped_file: PathBuf,
    context: String,
    host_key: std::sync::Arc<quantavirt_secret_wrap::HostKey>,
}

impl std::fmt::Debug for DiskKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskKeySource")
            .field("wrapped_file", &self.wrapped_file)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// The objects of one [`DiskKeySource::open`]; the pipe they read lives as
/// long as this value, so keep it until the process has started.
#[cfg(target_os = "linux")]
pub struct DiskKeyArgs {
    objects: [String; 2],
    pipe: qemu_build::SecretPipe,
}

impl DiskKeySource {
    /// A key source from parts (tests of the helper processes).
    #[cfg(test)]
    pub fn for_test(
        wrapped_file: PathBuf,
        context: &str,
        host_key: quantavirt_secret_wrap::HostKey,
    ) -> Self {
        Self {
            wrapped_file,
            context: context.to_string(),
            host_key: std::sync::Arc::new(host_key),
        }
    }

    /// Fresh objects (and pipe) for one process.
    #[cfg(target_os = "linux")]
    pub fn open(&self) -> Result<DiskKeyArgs, String> {
        let pipe = qemu_build::SecretPipe::new(self.host_key.seed())?;
        let objects = disk_key_objects(&pipe.path(), &self.wrapped_file, &self.context);
        Ok(DiskKeyArgs { objects, pipe })
    }
}

#[cfg(target_os = "linux")]
impl DiskKeyArgs {
    /// Add the objects to `cmd` (`flag` is `-object` for QEMU, `--object`
    /// for qemu-img) and let it inherit the pipe. The passphrase is then
    /// the secret [`DISK_KEY_SECRET_ID`].
    pub fn apply(&self, cmd: &mut Command, flag: &str) {
        for obj in &self.objects {
            cmd.arg(flag).arg(obj);
        }
        qemu_build::inherit_fds(cmd, vec![self.pipe.raw_fd()]);
    }
}

// ---------------------------------------------------------------------------
// Host policy: which host paths requests may use, VNC exposure, sandbox
// ---------------------------------------------------------------------------

/// Where QEMU's VNC server listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VncListen {
    /// A TCP address; the port is 5900 + display.
    Tcp(IpAddr),
    /// A Unix socket in the VM's directory (`vnc.sock`). Unix hosts only.
    Unix,
}

/// File name of the VNC socket in a VM's directory (`vnc_listen = "unix"`).
pub const VNC_SOCKET_FILE: &str = "vnc.sock";

impl VncListen {
    /// Parse `[qemu] vnc_listen`: an IP address, or `"unix"`.
    pub fn parse(value: &str) -> Result<Self, String> {
        let v = value.trim();
        if v.eq_ignore_ascii_case("unix") {
            if cfg!(unix) {
                return Ok(VncListen::Unix);
            }
            return Err("vnc_listen = \"unix\" needs a Unix host".to_string());
        }
        v.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map(VncListen::Tcp)
            .map_err(|_| {
                format!(
                    "invalid vnc_listen {:?}: expected an IP address (e.g. \"127.0.0.1\") or \"unix\"",
                    value
                )
            })
    }

    /// True when only processes on this host can reach the VNC server.
    pub fn is_local(&self) -> bool {
        match self {
            VncListen::Tcp(ip) => ip.is_loopback(),
            VncListen::Unix => true,
        }
    }
}

/// Where the agent's console proxy connects to reach a VM's VNC server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VncEndpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

/// The VNC server address of a VM with the given VNC port, as the agent's
/// console proxy reaches it (an unspecified listen address is reached over
/// loopback).
pub fn vnc_endpoint_for(listen: &VncListen, vnc_port: u16, vm_dir: &Path) -> VncEndpoint {
    match listen {
        VncListen::Tcp(IpAddr::V4(ip)) if ip.is_unspecified() => {
            VncEndpoint::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), vnc_port))
        }
        VncListen::Tcp(IpAddr::V6(ip)) if ip.is_unspecified() => {
            VncEndpoint::Tcp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), vnc_port))
        }
        VncListen::Tcp(ip) => VncEndpoint::Tcp(SocketAddr::new(*ip, vnc_port)),
        VncListen::Unix => VncEndpoint::Unix(vm_dir.join(VNC_SOCKET_FILE)),
    }
}

/// The `-vnc` value for a VM with the given VNC port (display = port - 5900).
/// SECURITY: QEMU's VNC server has no password and no TLS here; it is only
/// meant to be reached through the agent's authenticated console route, so
/// it listens on loopback (or a Unix socket) unless configured otherwise.
pub fn vnc_arg(listen: &VncListen, vnc_port: u16, vm_dir: &Path) -> String {
    let display = vnc_port.saturating_sub(5900);
    match listen {
        VncListen::Tcp(IpAddr::V4(ip)) => format!("{}:{}", ip, display),
        VncListen::Tcp(IpAddr::V6(ip)) => format!("[{}]:{}", ip, display),
        VncListen::Unix => format!(
            "unix:{}",
            qemu_opt_escape(&vm_dir.join(VNC_SOCKET_FILE).display().to_string())
        ),
    }
}

/// The host firmware file for a VM's `firmware` setting: OVMF for "uefi",
/// the Dyber BIOS for "dyber", none for "bios" (QEMU's own SeaBIOS). With the
/// QuantaVirt QEMU build, "uefi" is the firmware of its package instead (see
/// `VmManager::firmware_parts`).
pub fn firmware_file(firmware: &str) -> Option<String> {
    match firmware {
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
            Some(ovmf_path.to_string())
        }
        "dyber" => Some("firmware/dyber-bios/bios.bin".to_string()),
        _ => None,
    }
}

/// QEMU's seccomp sandbox options. `spawn=deny` refuses fork/exec (so a
/// compromised QEMU cannot start programs), `elevateprivileges=deny` refuses
/// set*uid/set*gid, `resourcecontrol=deny` refuses scheduler/affinity
/// changes, `obsolete=deny` refuses obsolete system calls. Nothing the agent
/// asks QEMU to do spawns a process: user-mode networking (slirp, hostfwd)
/// runs inside QEMU, there are no tap/bridge helpers or scripts, `guestfwd`
/// commands and `exec:` migration are refused before QEMU sees them, and the
/// cloud-init ISO is built by the agent. The one exception is `-daemonize`,
/// which forks after the sandbox is installed: sandboxed VMs therefore run in
/// the foreground as children of the agent.
pub const SANDBOX_OPTS: &str =
    "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny";

/// How long a foreground (sandboxed) QEMU may take to answer on its QMP
/// socket after it was started.
const QEMU_READY_TIMEOUT: Duration = Duration::from_secs(120);

/// Host policy the launcher enforces on every VM.
#[derive(Debug, Clone)]
pub struct LauncherPolicy {
    /// Directories `disk_path` and `cdrom_path` may point into (besides the
    /// VM's own directory).
    pub image_dirs: Vec<PathBuf>,
    /// Directories backups may be written to and restored from.
    pub backup_dirs: Vec<PathBuf>,
    /// Where QEMU's VNC server listens.
    pub vnc_listen: VncListen,
    /// Run QEMU under its seccomp sandbox (Linux).
    pub sandbox: bool,
    /// `[qemu] binary`: the QEMU to run (default: the QuantaVirt build in
    /// /opt/quantavirt/qemu/bin if installed, else PATH).
    pub qemu_binary: Option<String>,
    /// `[qemu] require_quantavirt_build`: refuse to start VMs with any other
    /// QEMU.
    pub require_quantavirt_build: bool,
    /// `[storage] disk_key_file`: the host's ML-KEM-768 disk key, loaded
    /// (or created) when the VmManager starts. `None`: no disk encryption.
    pub disk_key_file: Option<PathBuf>,
}

impl LauncherPolicy {
    /// The policy from the agent configuration ([storage], [qemu]). An
    /// invalid `vnc_listen` falls back to loopback rather than exposing the
    /// console.
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        let vnc_listen = VncListen::parse(&cfg.qemu.vnc_listen).unwrap_or_else(|e| {
            tracing::error!("{}; VNC will listen on 127.0.0.1", e);
            VncListen::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST))
        });
        if !vnc_listen.is_local() {
            tracing::warn!(
                "[qemu] vnc_listen = {:?}: VM consoles are reachable WITHOUT authentication \
                 or encryption by anyone who can reach this host on ports 5900+; use the \
                 default 127.0.0.1 and the agent's authenticated console route instead",
                cfg.qemu.vnc_listen
            );
        }
        if !cfg.qemu.sandbox {
            tracing::warn!("[qemu] sandbox = false: QEMU runs without its seccomp sandbox");
        }
        LauncherPolicy {
            image_dirs: cfg.storage.image_dirs.clone(),
            backup_dirs: cfg.storage.backup_dirs.clone(),
            vnc_listen,
            sandbox: cfg.qemu.sandbox,
            qemu_binary: cfg.qemu.binary.clone(),
            require_quantavirt_build: cfg.qemu.require_quantavirt_build,
            disk_key_file: Some(cfg.storage.disk_key_file.clone()),
        }
    }

    /// Whether QEMU actually gets `-sandbox` (seccomp is Linux-only).
    pub fn sandbox_active(&self) -> bool {
        self.sandbox && cfg!(target_os = "linux")
    }

    /// Directories a VM's disk and CD-ROM paths may point into.
    pub fn media_roots(&self, vm_dir: &Path) -> Vec<PathBuf> {
        let mut roots = self.image_dirs.clone();
        roots.push(vm_dir.to_path_buf());
        roots
    }
}

/// The QEMU arguments that follow from the host policy: the VNC listener,
/// the seccomp sandbox and whether QEMU daemonizes. Returns the arguments
/// and whether QEMU runs in the foreground (as a child of the agent).
pub fn policy_args(policy: &LauncherPolicy, vnc_port: u16, vm_dir: &Path) -> (Vec<String>, bool) {
    let mut args = vec![
        "-vnc".to_string(),
        vnc_arg(&policy.vnc_listen, vnc_port, vm_dir),
    ];
    let sandbox = policy.sandbox_active();
    if sandbox {
        args.push("-sandbox".to_string());
        args.push(SANDBOX_OPTS.to_string());
    }
    // `-daemonize` forks after QEMU installs the sandbox, which spawn=deny
    // refuses; Windows QEMU cannot daemonize at all.
    let foreground = sandbox || !cfg!(unix);
    if !foreground {
        args.push("-daemonize".to_string());
    }
    (args, foreground)
}

fn path_string(p: PathBuf) -> Result<String, String> {
    p.into_os_string()
        .into_string()
        .map_err(|p| format!("path {:?} is not valid UTF-8", p))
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
        if self.pci_devices.len() > MAX_PCI_DEVICES {
            return Err(format!(
                "too many passthrough devices (max {})",
                MAX_PCI_DEVICES
            ));
        }
        for pci in &self.pci_devices {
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

        if let Some(enc) = &self.disk_encryption {
            enc.blob()?;
            if !matches!(self.storage_backend, StorageBackend::Local) {
                return Err("disk encryption is supported for local disks only".to_string());
            }
            match &self.disk_path {
                Some(p) if disk_format(p) != "qcow2" => {
                    return Err("an encrypted disk must be a qcow2 image (LUKS encryption \
                                inside qcow2)"
                        .to_string())
                }
                None if self.disk_size_gb == 0 => {
                    return Err(
                        "disk encryption needs a disk (disk_path or disk_size_gb)".to_string()
                    )
                }
                _ => {}
            }
        }

        if let Some(tpm) = &self.tpm {
            tpm.validate()?;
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
            pci_devices: Vec::new(),
            cloud_init: None,
            storage_backend: StorageBackend::default(),
            port_forwards: Vec::new(),
            disk_encryption: None,
            tpm: None,
        }
    }
}

/// Hand a PCI device (and its sibling functions, e.g. a GPU's HDMI audio) to
/// vfio-pci for passthrough, after checking that its IOMMU group can safely
/// be given to a guest. Returns the QEMU `-device` values to use. Linux-only.
pub fn prepare_vfio_device(pci_addr: &str) -> Result<Vec<String>, String> {
    if cfg!(target_os = "windows") {
        return Err("VFIO passthrough is not supported on Windows".to_string());
    }

    // SECURITY: pci_addr is interpolated into /sys paths.
    validate_pci_address(pci_addr)?;

    let paths = crate::hw::HostPaths::system();
    let assessment = crate::hw::passthrough::bind_to_vfio(&paths, pci_addr)?;
    for f in &assessment.findings {
        if f.severity >= crate::hw::passthrough::Severity::Warning {
            tracing::warn!("passthrough {}: {}", assessment.address, f.message);
        }
    }
    Ok(crate::hw::passthrough::qemu_device_args(&assessment))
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
    /// Its QEMU ended without the guest or the agent having stopped it.
    pub lost: bool,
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

/// Convergence and bandwidth settings for an outgoing live migration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MigrationTuning {
    /// Cap on the migration stream, megabits per second (QEMU
    /// `max-bandwidth`). `None` leaves QEMU's default.
    pub max_bandwidth_mbps: Option<u64>,
    /// Longest acceptable stop-and-copy pause, milliseconds (QEMU
    /// `downtime-limit`).
    pub downtime_limit_ms: Option<u64>,
    /// Throttle the guest's vCPUs when it dirties memory faster than it can
    /// be sent, so the migration converges (QEMU `auto-converge`).
    pub auto_converge: bool,
}

impl MigrationTuning {
    /// The QMP commands that apply these settings. `auto-converge` is always
    /// set (on or off) so a previous migration's setting does not linger.
    pub fn qmp_commands(&self) -> Vec<serde_json::Value> {
        let mut cmds = vec![serde_json::json!({
            "execute": "migrate-set-capabilities",
            "arguments": { "capabilities": [
                { "capability": "auto-converge", "state": self.auto_converge }
            ]}
        })];
        let mut params = serde_json::Map::new();
        if let Some(mbps) = self.max_bandwidth_mbps {
            // QEMU takes bytes per second.
            params.insert(
                "max-bandwidth".into(),
                serde_json::json!(mbps.saturating_mul(1_000_000) / 8),
            );
        }
        if let Some(ms) = self.downtime_limit_ms {
            params.insert("downtime-limit".into(), serde_json::json!(ms));
        }
        if !params.is_empty() {
            cmds.push(serde_json::json!({
                "execute": "migrate-set-parameters",
                "arguments": params,
            }));
        }
        cmds
    }
}

/// A tracked QEMU VM process.
struct VmProcess {
    config: VmConfig,
    child: Option<Child>,
    pid: Option<u32>,
    state: VmProcessState,
    started_at: Option<String>,
    error: Option<String>,
    /// Its QEMU ended without the guest or the agent having stopped it.
    lost: bool,
    /// The boot of the host in which it was last started.
    boot_id: String,
    /// Path to the QMP monitor socket.
    monitor_socket: PathBuf,
    /// Path to the PID file.
    pid_file: PathBuf,
    /// Base directory for this VM's runtime data.
    vm_dir: PathBuf,
    /// PID of the TPM emulator the agent runs for this VM (simulator mode),
    /// while it runs.
    tpm_sim_pid: Option<u32>,
}

/// Manages all VM processes on this host.
pub struct VmManager {
    vms: Mutex<HashMap<String, VmProcess>>,
    /// Base directory for VM runtime data.
    base_dir: PathBuf,
    /// Allowed host paths, VNC exposure and sandboxing.
    policy: LauncherPolicy,
    /// Whether KVM acceleration is available.
    kvm_available: bool,
    /// Path to qemu-system-x86_64 binary.
    qemu_binary: String,
    /// What that binary supports (QuantaVirt build features).
    qemu_caps: QemuCaps,
    /// The host's ML-KEM-768 disk key (`[storage] disk_key_file`).
    disk_key: Option<std::sync::Arc<quantavirt_secret_wrap::HostKey>>,
    /// The TPM emulator the agent runs for simulator-backed TPMs
    /// (`quantatpm-sim`/`swtpm`), if one is installed.
    tpm_simulator: Option<String>,
}

impl VmManager {
    /// Create a new VmManager. Detects KVM availability and QEMU binary path.
    pub fn new(policy: LauncherPolicy) -> Self {
        let base_dir = Self::default_base_dir();
        let kvm_available = Self::detect_kvm();
        let qemu_binary = qemu_build::preferred_binary(policy.qemu_binary.as_deref())
            .unwrap_or_else(Self::find_qemu_binary);
        let qemu_caps = QemuCaps::probe(&qemu_binary);

        if qemu_caps.is_quantavirt_build() {
            tracing::info!(
                "QEMU is the QuantaVirt build ({}): firmware is handed over in sealed \
                 memfds and checked with query-boot-images",
                qemu_caps.version
            );
        } else if policy.require_quantavirt_build {
            tracing::error!(
                "[qemu] require_quantavirt_build = true, but {} ({}) is not the QuantaVirt \
                 QEMU build: VMs will not start. Install it in {}",
                qemu_binary,
                if qemu_caps.version.is_empty() {
                    "cannot run"
                } else {
                    &qemu_caps.version
                },
                qemu_build::QUANTAVIRT_QEMU_BIN_DIR
            );
        } else {
            tracing::warn!(
                "QEMU {} ({}) is not the QuantaVirt build: firmware is passed by path \
                 (no sealed boot images); install the QuantaVirt QEMU package in {}",
                qemu_binary,
                qemu_caps.version,
                qemu_build::QUANTAVIRT_QEMU_BIN_DIR
            );
        }

        if kvm_available {
            tracing::info!("KVM acceleration: available");
        } else {
            tracing::warn!("KVM acceleration: NOT available — VMs will use software emulation");
        }

        tracing::info!("QEMU binary: {}", qemu_binary);
        tracing::info!("VM data directory: {}", base_dir.display());
        tracing::info!(
            "Allowed image directories: {:?}; backup directories: {:?}; VNC listen: {:?}; \
             QEMU sandbox: {}",
            policy.image_dirs,
            policy.backup_dirs,
            policy.vnc_listen,
            policy.sandbox_active()
        );

        let disk_key =
            policy
                .disk_key_file
                .as_deref()
                .and_then(|path| match crate::disk_key::load_or_create(path) {
                    Ok(key) => {
                        tracing::info!(
                            "Disk key {}: ML-KEM-768, public key sha256 {}{}",
                            path.display(),
                            key.fingerprint(),
                            if qemu_caps.secret_mlkem {
                                ""
                            } else {
                                " (this QEMU has no secret_mlkem: encrypted disks cannot start)"
                            }
                        );
                        Some(std::sync::Arc::new(key))
                    }
                    Err(e) => {
                        tracing::error!("{}: VMs with encrypted disks cannot start", e);
                        None
                    }
                });

        let tpm_simulator = tpm::find_simulator();
        match (&tpm_simulator, qemu_caps.tpm) {
            (Some(sim), true) => {
                tracing::info!("TPM 2.0: emulator {} (QEMU has tpm-crb)", sim)
            }
            (Some(sim), false) => tracing::warn!(
                "TPM 2.0 emulator {} found, but {} has no tpm-crb device (built without \
                 --enable-tpm): VMs with a TPM cannot start",
                sim,
                qemu_binary
            ),
            (None, _) => tracing::info!(
                "TPM 2.0: no emulator found (install quantatpm-sim or swtpm, or set {}); \
                 VMs with a simulator TPM cannot start",
                tpm::SIMULATOR_ENV
            ),
        }

        Self {
            vms: Mutex::new(HashMap::new()),
            base_dir,
            policy,
            kvm_available,
            qemu_binary,
            qemu_caps,
            disk_key,
            tpm_simulator,
        }
    }

    /// The host's disk key, if it is loaded.
    pub fn disk_key(&self) -> Option<&quantavirt_secret_wrap::HostKey> {
        self.disk_key.as_deref()
    }

    /// Use `key` as the host's disk key and pretend QEMU has secret_mlkem
    /// (tests).
    #[cfg(test)]
    pub fn set_disk_key(&mut self, key: quantavirt_secret_wrap::HostKey) {
        self.disk_key = Some(std::sync::Arc::new(key));
        self.qemu_caps.secret_mlkem = true;
    }

    /// Check that an encrypted disk can start here and store its wrapped
    /// passphrase in the VM directory. Returns that file.
    fn prepare_disk_key(&self, enc: &DiskEncryption, vm_dir: &Path) -> Result<PathBuf, String> {
        let blob = enc.blob()?;
        if !cfg!(target_os = "linux") {
            return Err(
                "encrypted disks need Linux (the host key is passed to QEMU \
                        through a pipe)"
                    .to_string(),
            );
        }
        if !self.qemu_caps.secret_mlkem {
            return Err(format!(
                "{} has no secret_mlkem object: encrypted disks need QuantaVirt QEMU \
                 11.1.4-2 or later (install it in {})",
                self.qemu_binary,
                qemu_build::QUANTAVIRT_QEMU_BIN_DIR
            ));
        }
        if self.disk_key.is_none() {
            return Err(
                "the host's disk key is not loaded ([storage] disk_key_file; see \
                        the agent log)"
                    .to_string(),
            );
        }
        let path = vm_dir.join(WRAPPED_KEY_FILE);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        opts.open(&path)
            .and_then(|mut f| f.write_all(&blob))
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
        Ok(path)
    }

    /// What the QEMU binary supports.
    pub fn qemu_caps(&self) -> &QemuCaps {
        &self.qemu_caps
    }

    /// The QEMU part of the system health report.
    pub fn qemu_health(&self) -> crate::health::QemuHealth {
        crate::health::QemuHealth {
            binary: self.qemu_binary.clone(),
            version: self.qemu_caps.version.clone(),
            quantavirt_build: self.qemu_caps.is_quantavirt_build(),
            pq_tls: self.qemu_caps.pq_tls,
            sealed_boot_images: self.sealed_boot_images(),
            secret_mlkem: self.qemu_caps.secret_mlkem,
            tpm: self.qemu_caps.tpm,
            disk_key_fingerprint: self.disk_key.as_ref().map(|k| k.fingerprint()),
        }
    }

    /// The files that make up the firmware image of a VM with this
    /// `firmware` setting; none for QEMU's own SeaBIOS. More than one only
    /// with sealed boot images, where the agent joins them.
    fn firmware_parts(&self, firmware: &str) -> Vec<PathBuf> {
        if firmware == "uefi" && self.sealed_boot_images() {
            if let Some(parts) = qemu_build::bundled_uefi(&self.qemu_binary) {
                return parts;
            }
        }
        firmware_file(firmware)
            .map(PathBuf::from)
            .into_iter()
            .collect()
    }

    /// Whether VMs get `sealed-boot-images=on` and their firmware in sealed
    /// memfds (QuantaVirt QEMU build, Linux).
    pub fn sealed_boot_images(&self) -> bool {
        self.qemu_caps.sealed_boot_images && cfg!(target_os = "linux")
    }

    /// Create a VmManager with a custom base directory (for testing).
    #[cfg(test)]
    pub fn new_with_dir(base_dir: PathBuf) -> Self {
        Self {
            vms: Mutex::new(HashMap::new()),
            policy: LauncherPolicy {
                image_dirs: vec![base_dir.clone()],
                backup_dirs: vec![base_dir.clone()],
                vnc_listen: VncListen::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                sandbox: true,
                qemu_binary: None,
                require_quantavirt_build: false,
                disk_key_file: None,
            },
            base_dir,
            kvm_available: false,
            qemu_binary: "qemu-system-x86_64".to_string(),
            qemu_caps: QemuCaps::default(),
            disk_key: None,
            tpm_simulator: None,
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

    /// qemu-img next to the QEMU binary, else from PATH.
    pub fn qemu_img_binary(&self) -> String {
        let name = if cfg!(target_os = "windows") {
            "qemu-img.exe"
        } else {
            "qemu-img"
        };
        Path::new(&self.qemu_binary)
            .parent()
            .map(|dir| dir.join(name))
            .filter(|p| p.exists())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "qemu-img".to_string())
    }

    /// Disk location and QEMU access for the backup endpoints.
    pub fn disk_info(&self, id: &str) -> Result<VmDiskInfo, String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;
        self.refresh_process_state(vm);
        let ceph = matches!(vm.config.storage_backend, StorageBackend::Ceph { .. });
        let path = if ceph {
            None
        } else {
            // SECURITY: re-check the disk is still inside the allowed
            // directories before its contents are served.
            match resolve_local_disk(&vm.config, &vm.vm_dir) {
                Some(p) => Some(crate::host_paths::confine(
                    "disk_path",
                    &p.display().to_string(),
                    &self.policy.media_roots(&vm.vm_dir),
                )?),
                None => None,
            }
        };
        Ok(VmDiskInfo {
            path,
            ceph,
            running_qmp: (vm.state == VmProcessState::Running).then(|| vm.monitor_socket.clone()),
            vm_dir: vm.vm_dir.clone(),
            qemu_binary: self.qemu_binary.clone(),
            qemu_img: self.qemu_img_binary(),
            sandbox: self.policy.sandbox_active(),
            encryption: vm.config.disk_encryption.as_ref().map(|enc| {
                let key = self.disk_key.clone().ok_or_else(|| {
                    "the host's disk key is not loaded ([storage] disk_key_file)".to_string()
                })?;
                Ok(DiskKeySource {
                    wrapped_file: self.prepare_disk_key(enc, &vm.vm_dir)?,
                    context: vm.config.uuid.clone(),
                    host_key: key,
                })
            }),
        })
    }

    /// Create a VM (register config, allocate VNC port, prepare directories).
    /// Does NOT start the VM — call `start_vm` afterwards.
    pub fn create_vm(&self, mut config: VmConfig) -> Result<String, String> {
        // SECURITY: reject injection / traversal before touching the filesystem.
        config.validate()?;
        let id = config.uuid.clone();

        // SECURITY: disk and CD-ROM images must be inside the allowed
        // directories (or the VM's own directory); store the resolved paths.
        let vm_dir = self.base_dir.join(&id);
        self.confine_media(&mut config, &vm_dir)?;

        // Allocate VNC port if not explicitly set or conflicts
        config.vnc_port = self.allocate_vnc_port();

        // Create VM runtime directory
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
            lost: false,
            boot_id: String::new(),
            monitor_socket,
            pid_file,
            vm_dir,
            tpm_sim_pid: None,
        };

        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        if let Some(old) = vms.get_mut(&id) {
            self.refresh_process_state(old);
            if old.state == VmProcessState::Running {
                return Err(format!("VM {} is already registered and running", id));
            }
        }
        vms.insert(id.clone(), process);

        tracing::info!("VM created: {}", id);
        Ok(id)
    }

    /// Replace a VM's disk and CD-ROM paths with their resolved form, or
    /// refuse them if they leave the allowed directories (see host_paths).
    fn confine_media(&self, config: &mut VmConfig, vm_dir: &Path) -> Result<(), String> {
        let roots = self.policy.media_roots(vm_dir);
        if let Some(p) = &config.disk_path {
            config.disk_path = Some(path_string(crate::host_paths::confine(
                "disk_path",
                p,
                &roots,
            )?)?);
        }
        if let Some(p) = &config.cdrom_path {
            config.cdrom_path = Some(path_string(crate::host_paths::confine(
                "cdrom_path",
                p,
                &roots,
            )?)?);
        }
        Ok(())
    }

    /// Pretend a VM's QEMU is running with its VNC server on `vnc_port`
    /// (console proxy tests).
    #[cfg(test)]
    pub fn mark_running_for_test(&self, id: &str, vnc_port: u16) {
        let mut vms = self.vms.lock().unwrap();
        let vm = vms.get_mut(id).unwrap();
        vm.state = VmProcessState::Running;
        vm.config.vnc_port = vnc_port;
    }

    /// Host policy this manager enforces.
    pub fn policy(&self) -> &LauncherPolicy {
        &self.policy
    }

    /// Where the console proxy reaches a running VM's VNC server.
    pub fn vnc_endpoint(&self, id: &str) -> Result<VncEndpoint, String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;
        self.refresh_process_state(vm);
        if vm.state != VmProcessState::Running {
            return Err(format!("VM {} is not running", id));
        }
        Ok(vnc_endpoint_for(
            &self.policy.vnc_listen,
            vm.config.vnc_port,
            &vm.vm_dir,
        ))
    }

    /// Start a VM by spawning a QEMU process.
    pub fn start_vm(&self, id: &str) -> Result<(), String> {
        self.start_vm_with_incoming(id, None)
    }

    /// Runtime directory of a VM (holds its QMP and migration sockets).
    pub fn vm_dir(&self, id: &str) -> Result<PathBuf, String> {
        let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        vms.get(id)
            .map(|vm| vm.vm_dir.clone())
            .ok_or_else(|| format!("VM {} not found", id))
    }

    /// Attach the VM's TPM 2.0 device to `cmd`: for a passthrough, the host
    /// device; for the simulator, unseal its state, start the emulator and
    /// wire QEMU to its control socket. Linux only. Records the emulator's
    /// PID on `vm` so [`teardown_tpm`](Self::teardown_tpm) can stop it.
    fn setup_tpm(&self, vm: &mut VmProcess, cmd: &mut Command) -> Result<(), String> {
        let Some(cfg) = vm.config.tpm.clone() else {
            return Ok(());
        };
        cfg.validate()?;
        if !self.qemu_caps.tpm {
            return Err(format!(
                "{} has no tpm-crb device: this QEMU was built without --enable-tpm; a VM \
                 cannot have a TPM",
                self.qemu_binary
            ));
        }
        if !cfg!(target_os = "linux") {
            return Err(
                "a VM TPM needs Linux (the emulator uses a Unix control socket, \
                        and passthrough a host /dev TPM)"
                    .to_string(),
            );
        }

        match cfg.mode {
            TpmMode::Passthrough => {
                let dev = cfg
                    .passthrough_device()
                    .ok_or_else(|| "TPM passthrough needs a device".to_string())?;
                for a in tpm::passthrough_qemu_args(dev) {
                    cmd.arg(a);
                }
                tracing::info!("VM {}: TPM 2.0 passthrough ({})", vm.config.uuid, dev);
                Ok(())
            }
            TpmMode::Simulator => {
                let sim = self.tpm_simulator.clone().ok_or_else(|| {
                    format!(
                        "no TPM emulator is installed (install quantatpm-sim or swtpm, or set {})",
                        tpm::SIMULATOR_ENV
                    )
                })?;
                let state = vm.vm_dir.join(tpm::STATE_DIR);
                let sock = vm.vm_dir.join(tpm::SOCKET_FILE);
                let pid_file = vm.vm_dir.join(tpm::PID_FILE);
                let sealed = vm.vm_dir.join(tpm::SEALED_FILE);
                let context = tpm::seal_context(&vm.config.uuid);

                Self::clear_leftover_emulator(vm)?;
                let key = self.disk_key.as_deref();
                if key.is_none() {
                    tracing::warn!(
                        "VM {}: no host key ([storage] disk_key_file) — its TPM state is kept \
                         UNSEALED on disk",
                        vm.config.uuid
                    );
                }
                let source = tpm::prepare_state(key, &sealed, &state, &context)?;
                if source == tpm::StateSource::Plaintext && key.is_some() {
                    tracing::warn!(
                        "VM {}: its TPM state was not sealed when it last stopped; using it as \
                         it is",
                        vm.config.uuid
                    );
                }

                let out = Command::new(&sim)
                    .args(tpm::simulator_args(&state, &sock, &pid_file))
                    .output()
                    .map_err(|e| format!("cannot run TPM emulator {}: {}", sim, e))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    // Distributions confine swtpm to libvirt's directories.
                    let hint = if stderr.contains("Permission denied") {
                        " (AppArmor or SELinux may not let it use the VM's directory; see \"VM \
                         TPMs\" in the security guide)"
                    } else {
                        ""
                    };
                    return Err(format!(
                        "TPM emulator {} failed to start: {}{}",
                        sim,
                        stderr.trim(),
                        hint
                    ));
                }
                vm.tpm_sim_pid = Self::read_pid_file(&pid_file);

                // The emulator daemonizes; wait briefly for its control
                // socket before QEMU tries to connect.
                let deadline = Instant::now() + Duration::from_secs(5);
                while !sock.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                if !sock.exists() {
                    return Err(format!(
                        "TPM emulator {} did not open its control socket {}",
                        sim,
                        sock.display()
                    ));
                }

                for a in tpm::emulator_qemu_args(&sock) {
                    cmd.arg(a);
                }
                tracing::info!(
                    "VM {}: TPM 2.0 simulator {} (PID {:?}, state: {:?})",
                    vm.config.uuid,
                    sim,
                    vm.tpm_sim_pid,
                    source
                );
                Ok(())
            }
        }
    }

    /// Stop an emulator that an earlier agent left behind for this VM (it
    /// holds the state's lock). If the VM's QEMU still runs too, the VM is
    /// in use and must not start a second time.
    fn clear_leftover_emulator(vm: &VmProcess) -> Result<(), String> {
        let read = |p: &Path| std::fs::read_to_string(p).ok()?.trim().parse::<u32>().ok();
        let Some(pid) = read(&vm.vm_dir.join(tpm::PID_FILE)) else {
            return Ok(());
        };
        if let Some(qemu) = read(&vm.pid_file) {
            let ours = std::fs::read(format!("/proc/{}/cmdline", qemu))
                .is_ok_and(|c| String::from_utf8_lossy(&c).contains(&*vm.vm_dir.to_string_lossy()));
            if ours {
                return Err(format!(
                    "VM {} already runs (PID {}), started by an earlier agent",
                    vm.config.uuid, qemu
                ));
            }
        }
        if !tpm::stop_emulator(pid, &vm.vm_dir.join(tpm::SOCKET_FILE)) {
            return Err(format!("an old TPM emulator (PID {}) does not stop", pid));
        }
        Ok(())
    }

    /// Stop a VM's TPM emulator (if the agent runs one) and reseal its state.
    /// Safe to call when the VM has no TPM or none was started. QEMU must
    /// have exited.
    fn teardown_tpm(&self, vm: &mut VmProcess) {
        let Some(cfg) = vm.config.tpm.as_ref() else {
            return;
        };
        if cfg.mode != TpmMode::Simulator {
            return;
        }
        if let Some(pid) = vm.tpm_sim_pid.take() {
            if !tpm::stop_emulator(pid, &vm.vm_dir.join(tpm::SOCKET_FILE)) {
                tracing::error!(
                    "VM {}: TPM emulator (PID {}) does not stop; its state is not sealed",
                    vm.config.uuid,
                    pid
                );
                return;
            }
        }
        let _ = std::fs::remove_file(vm.vm_dir.join(tpm::SOCKET_FILE));
        let _ = std::fs::remove_file(vm.vm_dir.join(tpm::PID_FILE));
        if let Some(key) = self.disk_key.as_deref() {
            let state = vm.vm_dir.join(tpm::STATE_DIR);
            let sealed = vm.vm_dir.join(tpm::SEALED_FILE);
            let context = tpm::seal_context(&vm.config.uuid);
            if let Err(e) = tpm::seal_state(key, &state, &sealed, &context) {
                tracing::warn!("VM {}: {}", vm.config.uuid, e);
            }
        }
    }

    /// Start a VM. With `incoming`, QEMU starts paused waiting for a
    /// migration stream on that local URI (`-incoming`); it only ever comes
    /// from this agent's migration tunnel, so it must be local (see
    /// `is_local_migration_uri`).
    pub fn start_vm_with_incoming(&self, id: &str, incoming: Option<&str>) -> Result<(), String> {
        if let Some(uri) = incoming {
            if !is_local_migration_uri(uri) {
                return Err(format!(
                    "refusing incoming migration URI {:?}: only the agent's local                      migration-tunnel socket is allowed",
                    uri
                ));
            }
        }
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
        // A TPM's state (emulator NVRAM/PCRs, or the hardware itself) stays
        // on the source host, so a VM with a TPM is not a migration target.
        if incoming.is_some() && vm.config.tpm.is_some() {
            return Err(format!(
                "VM {} has a TPM: it cannot be the target of a live migration (its TPM state \
                 does not move with the memory image)",
                id
            ));
        }
        // SECURITY: and the disk/CD-ROM must still resolve inside the allowed
        // directories (a path component may have become a symlink since).
        let vm_dir = vm.vm_dir.clone();
        self.confine_media(&mut vm.config, &vm_dir)?;

        if self.policy.require_quantavirt_build && !self.sealed_boot_images() {
            return Err(format!(
                "[qemu] require_quantavirt_build = true, but {} is not the QuantaVirt QEMU \
                 build (on Linux); install it in {}",
                self.qemu_binary,
                qemu_build::QUANTAVIRT_QEMU_BIN_DIR
            ));
        }
        let sealed = self.sealed_boot_images();

        // Encrypted disk: QEMU opens the passphrase itself (secret_mlkem)
        // with the host's key; the agent only hands both over.
        let encryption = match &vm.config.disk_encryption {
            Some(enc) => Some(self.prepare_disk_key(enc, &vm_dir)?),
            None => None,
        };

        // Build QEMU command line
        let mut cmd = Command::new(&self.qemu_binary);

        // Machine type and acceleration. With the QuantaVirt build, QEMU
        // loads boot images only from sealed memfds or its own firmware
        // directory (see vm_launcher/qemu_build.rs).
        let machine = format!(
            "q35{}{}",
            if self.kvm_available { ",accel=kvm" } else { "" },
            if sealed { ",sealed-boot-images=on" } else { "" }
        );
        cmd.arg("-machine").arg(&machine);
        cmd.arg("-cpu")
            .arg(if self.kvm_available { "host" } else { "qemu64" });

        // VM name
        cmd.arg("-name")
            .arg(format!("guest={}", qemu_opt_escape(&vm.config.name)));

        // vCPUs and memory
        cmd.arg("-smp").arg(vm.config.vcpus.to_string());
        cmd.arg("-m").arg(vm.config.memory_mb.to_string());

        // Firmware: "bios" (default) is QEMU's own SeaBIOS; the others are
        // host files. With the QuantaVirt build they are read once, sealed
        // in a memfd and passed as /dev/fdset/N; `expected_images` holds
        // the fdset name and SHA-256 QEMU must report back.
        #[cfg(target_os = "linux")]
        let mut sealed_images: Vec<qemu_build::SealedImage> = Vec::new();
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut, unused_variables))]
        let mut expected_images: Vec<(String, String)> = Vec::new();
        let firmware = self.firmware_parts(&vm.config.firmware);
        if !firmware.is_empty() {
            let fw = firmware
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" + ");
            if sealed {
                #[cfg(target_os = "linux")]
                {
                    let img = qemu_build::SealedImage::seal(&firmware)?;
                    if !img.is_sealed() {
                        return Err(format!("firmware {} could not be sealed", fw));
                    }
                    let set = 1 + sealed_images.len() as u32;
                    let (args, names) = qemu_build::add_fd_args(&[img.raw_fd()], set);
                    cmd.args(&args);
                    cmd.arg("-bios").arg(&names[0]);
                    tracing::info!(
                        "VM {}: firmware {} ({} bytes, sha256 {}) sealed as {}",
                        id,
                        fw,
                        img.size,
                        img.sha256,
                        names[0]
                    );
                    expected_images.push((names[0].clone(), img.sha256.clone()));
                    sealed_images.push(img);
                }
            } else {
                cmd.arg("-bios").arg(&fw);
            }
        }
        #[cfg(target_os = "linux")]
        if !sealed_images.is_empty() {
            qemu_build::inherit_fds(&mut cmd, sealed_images.iter().map(|i| i.raw_fd()).collect());
        }

        // The objects that open an encrypted disk's passphrase. The host
        // key reaches QEMU through a pipe it reads once.
        #[cfg(target_os = "linux")]
        let _disk_key_pipe = match (&encryption, self.disk_key.as_ref()) {
            (Some(wrapped), Some(key)) => {
                let pipe = qemu_build::SecretPipe::new(key.seed())?;
                for obj in disk_key_objects(&pipe.path(), wrapped, &vm.config.uuid) {
                    cmd.arg("-object").arg(obj);
                }
                qemu_build::inherit_fds(&mut cmd, vec![pipe.raw_fd()]);
                Some(pipe)
            }
            _ => None,
        };

        // Disk drive — Ceph RBD or local QCOW2
        match &vm.config.storage_backend {
            StorageBackend::Ceph { pool, monitors } => {
                // Create RBD image if disk_size_gb > 0 — never for an
                // incoming migration, which must use the existing image.
                let rbd_image = format!("{}/{}-disk0", pool, vm.config.uuid);
                if vm.config.disk_size_gb > 0 && incoming.is_none() {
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
            StorageBackend::Local if incoming.is_some() => {
                // SECURITY/DATA: the destination of a live migration must
                // run on the VM's existing disk (shared storage at the same
                // path). Never auto-create one here: the guest would resume
                // on an empty disk and the source copy is removed once the
                // migration completes.
                if let Err(e) = check_incoming_disk(&vm.config, &vm.vm_dir) {
                    vm.state = VmProcessState::Error;
                    vm.error = Some(e.clone());
                    return Err(e);
                }
                if let Some(disk) = resolve_local_disk(&vm.config, &vm.vm_dir) {
                    let disk = disk.display().to_string();
                    cmd.arg("-drive")
                        .arg(local_drive_arg(&disk, encryption.is_some()));
                    vm.config.disk_path = Some(disk);
                }
            }
            StorageBackend::Local => {
                // Auto-create QCOW2 if no disk_path but disk_size_gb > 0
                if vm.config.disk_path.is_none() && vm.config.disk_size_gb > 0 {
                    let auto_disk = vm.vm_dir.join(AUTO_DISK_FILE);
                    if !auto_disk.exists() {
                        let qemu_img = self.qemu_img_binary();
                        let size_arg = format!("{}G", vm.config.disk_size_gb);
                        let mut create = Command::new(qemu_img);
                        create.arg("create");
                        // An encrypted disk is created with LUKS inside
                        // qcow2, keyed by the unwrapped passphrase.
                        #[cfg(target_os = "linux")]
                        let _img_key = match (&encryption, self.disk_key.as_ref()) {
                            (Some(wrapped), Some(key)) => {
                                let pipe = qemu_build::SecretPipe::new(key.seed())?;
                                for obj in disk_key_objects(&pipe.path(), wrapped, &vm.config.uuid)
                                {
                                    create.arg("--object").arg(obj);
                                }
                                create.arg("-o").arg(format!(
                                    "encrypt.format=luks,encrypt.key-secret={}",
                                    DISK_KEY_SECRET_ID
                                ));
                                qemu_build::inherit_fds(&mut create, vec![pipe.raw_fd()]);
                                Some(pipe)
                            }
                            _ => None,
                        };
                        let status = create
                            .args(["-f", "qcow2"])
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
                    cmd.arg("-drive")
                        .arg(local_drive_arg(disk, encryption.is_some()));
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

        // VNC display (loopback or Unix socket by default), seccomp sandbox,
        // daemonize or not.
        let vnc_display = vm.config.vnc_port.saturating_sub(5900);
        let (policy_args, foreground) = policy_args(&self.policy, vm.config.vnc_port, &vm.vm_dir);
        cmd.args(&policy_args);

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

        // Incoming live migration: wait for the stream on the local tunnel
        // endpoint instead of booting.
        if let Some(uri) = incoming {
            cmd.arg("-incoming").arg(uri);
        }

        // A foreground QEMU must not read the agent's stdin; its error
        // output goes to the agent's log.
        if foreground {
            cmd.stdin(Stdio::null());
        }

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

        // GPU and accelerator passthrough via VFIO (Linux-only). A device that
        // cannot be passed through safely fails the start instead of letting
        // QEMU die later or taking a device away from the host.
        let passthrough: Vec<&String> = vm
            .config
            .gpu_passthrough
            .iter()
            .chain(vm.config.pci_devices.iter())
            .collect();
        if !passthrough.is_empty() {
            if cfg!(target_os = "windows") {
                tracing::warn!("PCI passthrough (VFIO) is not supported on Windows — ignoring");
            } else {
                let mut seen = std::collections::HashSet::new();
                for pci_addr in passthrough {
                    for dev_arg in prepare_vfio_device(pci_addr)? {
                        if seen.insert(dev_arg.clone()) {
                            cmd.arg("-device").arg(&dev_arg);
                        }
                    }
                    tracing::info!("PCI passthrough enabled: VFIO device {}", pci_addr);
                }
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

        // TPM 2.0: start the emulator (simulator) or wire the host device
        // (passthrough) and add its QEMU arguments. Done last so earlier
        // argument-building failures do not leave an emulator running.
        if let Err(e) = self.setup_tpm(vm, &mut cmd) {
            self.teardown_tpm(vm);
            vm.state = VmProcessState::Error;
            vm.error = Some(e.clone());
            tracing::error!("VM {} failed to start: {}", id, e);
            return Err(e);
        }

        tracing::info!(
            "Starting VM {}: {} -machine {} -smp {} -m {} (VNC :{}, firmware={})",
            id,
            self.qemu_binary,
            machine,
            vm.config.vcpus,
            vm.config.memory_mb,
            vnc_display,
            vm.config.firmware,
        );

        // The next agent finds the VM by this record (adopt.rs). A leftover
        // PID file would make a clean shutdown look like a crash.
        let _ = std::fs::remove_file(&vm.pid_file);
        vm.lost = false;
        vm.boot_id = adopt::boot_id();
        let mut record = adopt::RunRecord {
            config: vm.config.clone(),
            started_at: chrono::Utc::now().to_rfc3339(),
            boot_id: vm.boot_id.clone(),
            incoming: incoming.is_some(),
            pid: None,
        };
        if let Err(e) = record.save(&vm.vm_dir) {
            self.teardown_tpm(vm);
            vm.state = VmProcessState::Error;
            vm.error = Some(e.clone());
            return Err(e);
        }

        // Spawn QEMU
        match cmd.spawn() {
            Ok(mut child) => {
                if foreground {
                    record.pid = Some(child.id());
                    if let Err(e) = record.save(&vm.vm_dir) {
                        // The PID file will do.
                        tracing::warn!("VM {}: {}", id, e);
                    }
                }
                if foreground {
                    // QEMU runs as our child (sandboxed, or Windows): keep
                    // the handle so it is reaped when it exits.
                    vm.pid = Some(child.id());
                    #[cfg(unix)]
                    if let Err(e) = Self::wait_until_ready(&mut child, &vm.monitor_socket) {
                        let _ = child.kill();
                        let _ = child.wait();
                        self.teardown_tpm(vm);
                        Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);
                        let msg = if self.policy.sandbox_active() {
                            format!(
                                "{} (QEMU runs with -sandbox; if this QEMU was built \
                                 without seccomp support, set [qemu] sandbox = false)",
                                e
                            )
                        } else {
                            e
                        };
                        vm.pid = None;
                        vm.state = VmProcessState::Error;
                        vm.error = Some(msg.clone());
                        return Err(msg);
                    }
                    vm.child = Some(child);
                } else {
                    // With -daemonize, QEMU forks; the initial process exits
                    // once the VM is set up.
                    let exit_status = child
                        .wait()
                        .map_err(|e| format!("Failed to wait for QEMU daemonize fork: {}", e))?;

                    if !exit_status.success() {
                        self.teardown_tpm(vm);
                        Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);
                        let msg =
                            format!("QEMU exited with status {} during daemonize", exit_status);
                        vm.state = VmProcessState::Error;
                        vm.error = Some(msg.clone());
                        return Err(msg);
                    }
                    // Read PID from the pidfile the daemon wrote.
                    vm.pid = Self::read_pid_file(&vm.pid_file);
                    vm.child = None;
                }

                // QuantaVirt build: QEMU must have loaded exactly the bytes
                // the agent sealed, and nothing from anywhere else.
                #[cfg(target_os = "linux")]
                if sealed {
                    if let Err(e) = Self::verify_boot_images(&vm.monitor_socket, &expected_images) {
                        if let Some(mut child) = vm.child.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        } else if let Some(pid) = vm.pid {
                            Self::kill_process(pid);
                        }
                        self.teardown_tpm(vm);
                        Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);
                        let msg = format!("VM {} stopped: {}", id, e);
                        tracing::error!("{}", msg);
                        vm.pid = None;
                        vm.state = VmProcessState::Error;
                        vm.error = Some(msg.clone());
                        return Err(msg);
                    }
                }
                // The passphrase is open: QEMU no longer needs the host's
                // key, which opens every VM's disk on this host.
                #[cfg(target_os = "linux")]
                if encryption.is_some() {
                    let del = serde_json::json!({
                        "execute": "object-del",
                        "arguments": { "id": HOST_KEY_SECRET_ID }
                    });
                    match Self::qmp_send(&vm.monitor_socket, &del) {
                        Ok(r) if r.get("error").is_none() => {
                            tracing::info!("VM {}: disk passphrase opened; host key dropped", id)
                        }
                        Ok(r) => {
                            tracing::warn!("VM {}: object-del {}: {}", id, HOST_KEY_SECRET_ID, r)
                        }
                        Err(e) => {
                            tracing::warn!("VM {}: object-del {}: {}", id, HOST_KEY_SECRET_ID, e)
                        }
                    }
                }
                vm.state = VmProcessState::Running;
                vm.started_at = Some(record.started_at);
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
                self.teardown_tpm(vm);
                Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);
                let msg = format!("Failed to spawn QEMU: {}", e);
                vm.state = VmProcessState::Error;
                vm.error = Some(msg.clone());
                tracing::error!("VM {} failed to start: {}", id, msg);
                Err(msg)
            }
        }
    }

    /// Ask QEMU which boot images it loaded (`query-boot-images`) and check
    /// them against the images the agent sealed.
    #[cfg(target_os = "linux")]
    fn verify_boot_images(
        monitor_socket: &Path,
        expected: &[(String, String)],
    ) -> Result<(), String> {
        let reply = Self::qmp_send(
            monitor_socket,
            &serde_json::json!({ "execute": "query-boot-images" }),
        )?;
        for img in qemu_build::check_boot_images(&reply, expected)? {
            tracing::info!(
                "boot image {} ({} bytes) sha256 {} {}",
                img.path,
                img.size,
                img.sha256,
                if img.sealed {
                    "sealed"
                } else {
                    "from QEMU's firmware directory"
                }
            );
        }
        Ok(())
    }

    /// Wait until a foreground QEMU answers on its QMP socket (its greeting
    /// is sent once start-up is complete, like `-daemonize` returning).
    #[cfg(unix)]
    fn wait_until_ready(child: &mut Child, qmp_socket: &Path) -> Result<(), String> {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixStream;

        let deadline = Instant::now() + QEMU_READY_TIMEOUT;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!(
                    "QEMU exited with {} during start-up (its error output is in the agent log)",
                    status
                ));
            }
            if let Ok(stream) = UnixStream::connect(qmp_socket) {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(100));
                let _ = stream.set_read_timeout(Some(left));
                let mut greeting = String::new();
                if BufReader::new(stream).read_line(&mut greeting).is_ok()
                    && greeting.contains("QMP")
                {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                tracing::warn!(
                    "QEMU (PID {}) has not answered on {} after {}s; treating it as started",
                    child.id(),
                    qmp_socket.display(),
                    QEMU_READY_TIMEOUT.as_secs()
                );
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Whether a VM's QEMU process is still alive. A foreground QEMU is our
    /// child: reap it here, or it would linger as a zombie that `kill -0`
    /// still reports as alive.
    fn vm_alive(vm: &mut VmProcess) -> bool {
        if let Some(child) = vm.child.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    vm.child = None;
                    return false;
                }
                Ok(None) => return true,
                Err(_) => {}
            }
        }
        let id = &vm.config.uuid;
        vm.pid.is_some_and(|pid| Self::is_vm_process(pid, id))
    }

    /// Whether `pid` is alive and (where that can be told) still this VM's
    /// QEMU. One that is not our child can exit, and its PID be reused,
    /// without us noticing.
    fn is_vm_process(pid: u32, id: &str) -> bool {
        #[cfg(target_os = "linux")]
        return is_vm_qemu(pid, id);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = id;
            Self::is_process_alive(pid)
        }
    }

    /// Whether a process that was this VM's QEMU has yet to exit. It loses
    /// its command line first and closes its disks after that.
    fn still_exiting(pid: u32, id: &str) -> bool {
        #[cfg(target_os = "linux")]
        {
            let _ = id;
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| s.rsplit(')').next()?.trim_start().chars().next())
                .is_some_and(|state| !matches!(state, 'Z' | 'X'))
        }
        #[cfg(not(target_os = "linux"))]
        Self::is_vm_process(pid, id)
    }

    /// Wait for a killed QEMU that is not our child to be gone.
    fn wait_gone(pid: u32, id: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Self::still_exiting(pid, id) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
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
    /// then forcefully kills the process. A guest that is not running (it
    /// migrated away and sits in `postmigrate`, or is paused) cannot handle
    /// ACPI, so it is killed at once.
    ///
    /// The VM table's lock is not held while waiting: every other VM
    /// operation (heartbeats, the cluster lease's PID list, other VMs'
    /// requests) would otherwise stall for the whole wait.
    pub fn stop_vm(&self, id: &str) -> Result<(), String> {
        let (monitor_socket, pid) = {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
            if vm.state != VmProcessState::Running {
                return Err(format!("VM {} is not running (state: {:?})", id, vm.state));
            }
            (vm.monitor_socket.clone(), vm.pid)
        };

        tracing::info!("Stopping VM {}...", id);

        let run_state = if monitor_socket.exists() {
            Self::qmp_send(
                &monitor_socket,
                &serde_json::json!({ "execute": "query-status" }),
            )
            .ok()
            .and_then(|r| r.get("return")?.get("status")?.as_str().map(str::to_string))
        } else {
            None
        };

        // Try graceful ACPI shutdown via QMP
        let mut graceful_ok = false;
        match run_state.as_deref() {
            Some(status) if status != "running" => {
                tracing::info!("VM {} is {}: it cannot shut down by itself", id, status);
            }
            _ if monitor_socket.exists() => match Self::qmp_shutdown(&monitor_socket) {
                Ok(()) => {
                    tracing::info!("ACPI shutdown sent to VM {}, waiting...", id);
                    graceful_ok = true;
                }
                Err(e) => {
                    tracing::warn!("QMP shutdown failed for VM {}: {}", id, e);
                }
            },
            _ => {}
        }

        // Wait for process to exit (up to 10 seconds)
        if graceful_ok && pid.is_some() {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                {
                    let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
                    let Some(vm) = vms.get_mut(id) else {
                        return Ok(());
                    };
                    if vm.state != VmProcessState::Running || vm.pid != pid {
                        // Stopped (or killed by a self-fence) meanwhile.
                        return Ok(());
                    }
                    if !Self::vm_alive(vm) {
                        tracing::info!("VM {} shut down gracefully (PID {:?})", id, pid);
                        vm.state = VmProcessState::Stopped;
                        vm.pid = None;
                        vm.child = None;
                        vm.started_at = None;
                        self.teardown_tpm(vm);
                        Self::cleanup_vm_runtime(&vm.monitor_socket, &vm.pid_file);
                        return Ok(());
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            tracing::warn!("VM {} did not shut down within 10s, force killing", id);
        }

        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let Some(vm) = vms.get_mut(id) else {
            return Ok(());
        };
        if vm.state != VmProcessState::Running || vm.pid != pid {
            return Ok(());
        }

        // Force kill via SIGKILL (or TerminateProcess on Windows)
        if let Some(pid) = vm.pid {
            Self::kill_process(pid);
            if let Some(child) = vm.child.as_mut() {
                let _ = child.wait();
                vm.child = None;
            } else {
                Self::wait_gone(pid, id);
            }
            if Self::vm_alive(vm) {
                tracing::error!("VM {} (PID {}) could not be killed!", id, pid);
                vm.state = VmProcessState::Error;
                vm.error = Some("Process could not be killed".to_string());
                return Err(format!("Failed to kill VM {} (PID {})", id, pid));
            }
        }

        vm.state = VmProcessState::Stopped;
        vm.pid = None;
        vm.child = None;
        vm.started_at = None;
        self.teardown_tpm(vm);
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
        if let Some(pid) = vm.tpm_sim_pid {
            tpm::stop_emulator(pid, &vm.vm_dir.join(tpm::SOCKET_FILE));
        }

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
        self.refresh_process_state(vm);

        Ok(Self::to_status(id, vm))
    }

    /// List all VMs with current status.
    pub fn list_vms(&self) -> Vec<VmStatus> {
        let mut vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        let mut result = Vec::new();
        for (id, vm) in vms.iter_mut() {
            self.refresh_process_state(vm);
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

    /// Resolve a backup file path from a request: it and its `.meta.json`
    /// must be inside the configured backup directories (see host_paths).
    /// Returns (backup file, metadata file).
    fn confine_backup(&self, backup_path: &str) -> Result<(PathBuf, PathBuf), String> {
        let roots = &self.policy.backup_dirs;
        let backup = crate::host_paths::confine("backup path", backup_path, roots)?;
        let meta = format!("{}.meta.json", backup.display());
        let meta = crate::host_paths::confine("backup metadata path", &meta, roots)?;
        if backup.is_dir() {
            return Err(format!("backup path {:?} is a directory", backup_path));
        }
        Ok((backup, meta))
    }

    /// The VM's disk path, re-checked against the allowed directories.
    fn confined_disk(&self, vm: &VmProcess) -> Result<Option<PathBuf>, String> {
        match &vm.config.disk_path {
            Some(disk) => Ok(Some(crate::host_paths::confine(
                "disk_path",
                disk,
                &self.policy.media_roots(&vm.vm_dir),
            )?)),
            None => Ok(None),
        }
    }

    /// Backup a VM — stop if running, copy disk image + metadata, restart if needed.
    /// `backup_path` must be inside the configured backup directories.
    /// Returns the path to the backup metadata JSON file.
    pub fn backup_vm(&self, id: &str, backup_path: &str) -> Result<String, String> {
        let was_running;

        // SECURITY: check every path before anything is stopped or written.
        let (backup, meta_file) = self.confine_backup(backup_path)?;
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
            if self.confined_disk(vm)?.is_some_and(|disk| disk == backup) {
                return Err("backup path is the VM's own disk".to_string());
            }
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

            // Ensure backup parent directory exists (inside a backup directory:
            // checked above).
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
            if let Some(src) = self.confined_disk(vm)? {
                if src.exists() {
                    tracing::info!(
                        "Backup: copying disk {} -> {}",
                        src.display(),
                        backup.display()
                    );
                    std::fs::copy(&src, &backup).map_err(|e| {
                        format!("Failed to copy disk image to {}: {}", backup.display(), e)
                    })?;
                } else {
                    tracing::warn!(
                        "Backup: disk image {} does not exist, skipping copy",
                        src.display()
                    );
                }
            } else {
                tracing::warn!("Backup: VM {} has no disk image, only saving metadata", id);
            }

            // Save metadata as JSON alongside the backup disk image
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

            std::fs::write(&meta_file, serde_json::to_string_pretty(&metadata).unwrap()).map_err(
                |e| {
                    format!(
                        "Failed to write backup metadata to {}: {}",
                        meta_file.display(),
                        e
                    )
                },
            )?;

            tracing::info!("Backup: metadata saved to {}", meta_file.display());
            meta_file.display().to_string()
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

        tracing::info!("Backup complete for VM {}: {}", id, backup.display());
        Ok(metadata_path)
    }

    /// Restore a VM from a backup — stop if running, copy disk image back,
    /// load metadata, restart if previously running. `backup_path` must be
    /// inside the configured backup directories.
    pub fn restore_vm(&self, id: &str, backup_path: &str) -> Result<(), String> {
        let was_running;

        // SECURITY: check every path before anything is stopped or written.
        let (backup_file, meta_path) = self.confine_backup(backup_path)?;
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
            self.confined_disk(vm)?;
            was_running = vm.state == VmProcessState::Running;
        }

        if was_running {
            tracing::info!("Restore: stopping running VM {} before restore", id);
            self.stop_vm(id)?;
        }

        // Read backup metadata
        let meta_contents = std::fs::read_to_string(&meta_path).map_err(|e| {
            format!(
                "Failed to read backup metadata {}: {}",
                meta_path.display(),
                e
            )
        })?;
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

            // Re-checked right before root writes to it.
            if let Some(dest) = self.confined_disk(vm)? {
                if !backup_file.is_file() {
                    return Err(format!("Backup disk image {} not found", backup_path));
                }

                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "Failed to create disk directory {}: {}",
                            parent.display(),
                            e
                        )
                    })?;
                }

                tracing::info!(
                    "Restore: copying disk {} -> {}",
                    backup_file.display(),
                    dest.display()
                );
                std::fs::copy(&backup_file, &dest).map_err(|e| {
                    format!(
                        "Failed to restore disk image from {} to {}: {}",
                        backup_file.display(),
                        dest.display(),
                        e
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

    /// Remove what belongs to a run of a VM (its record, socket and PID
    /// file) after it was stopped on purpose.
    fn cleanup_vm_runtime(monitor_socket: &Path, pid_file: &Path) {
        if let Some(vm_dir) = pid_file.parent() {
            adopt::RunRecord::remove(vm_dir);
        }
        let _ = std::fs::remove_file(monitor_socket);
        let _ = std::fs::remove_file(pid_file);
    }

    /// Refresh process state by checking if the QEMU process is still alive.
    fn refresh_process_state(&self, vm: &mut VmProcess) {
        if vm.state == VmProcessState::Running && (vm.pid.is_some() || vm.child.is_some()) {
            let pid = vm.pid;
            if !Self::vm_alive(vm) {
                tracing::warn!(
                    "VM {} (PID {:?}) is no longer running — marking as stopped",
                    vm.config.name,
                    pid
                );
                // The guest shut itself down, or QEMU was killed.
                self.ended(vm);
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

    /// Start live migration of a VM into the agent's local migration tunnel.
    ///
    /// `dest_uri` must be the local endpoint the agent listens on
    /// (`unix:<path>`, or `tcp:127.0.0.1:<port>` on hosts without Unix
    /// sockets); the agent carries the stream to the destination over
    /// hybrid post-quantum TLS (see `migration.rs`). Remote URIs such as
    /// `tcp:HOST:PORT` would send guest memory in plaintext and are refused.
    pub fn migrate_vm(&self, id: &str, dest_uri: &str) -> Result<(), String> {
        if !is_local_migration_uri(dest_uri) {
            return Err(format!(
                "refusing migration URI {:?}: QEMU may only migrate into the agent's                  local tunnel endpoint",
                dest_uri
            ));
        }
        {
            let vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
            let vm = vms.get(id).ok_or_else(|| format!("VM {} not found", id))?;
            if vm.config.tpm.is_some() {
                return Err(format!(
                    "VM {} has a TPM: live migration is not supported (its TPM state stays on \
                     this host)",
                    id
                ));
            }
        }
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

    /// Set the convergence and bandwidth knobs of the next outgoing
    /// migration (QMP `migrate-set-capabilities` / `migrate-set-parameters`).
    /// Must be called before `migrate_vm`.
    pub fn set_migration_tuning(&self, id: &str, tuning: &MigrationTuning) -> Result<(), String> {
        for cmd in tuning.qmp_commands() {
            let resp = self.qmp_command(id, &cmd)?;
            Self::check_qmp_response(&resp)?;
        }
        Ok(())
    }

    /// Full `query-migrate` result (status, RAM transferred / remaining /
    /// total, dirty-sync iterations, throughput, CPU throttle).
    pub fn migrate_info(&self, id: &str) -> Result<serde_json::Value, String> {
        let resp = self.qmp_command(id, &serde_json::json!({ "execute": "query-migrate" }))?;
        Self::check_qmp_response(&resp)?;
        Ok(resp
            .get("return")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({})))
    }

    /// Cancel an outgoing migration (QMP `migrate_cancel`); the VM keeps
    /// running here.
    pub fn migrate_cancel(&self, id: &str) -> Result<(), String> {
        let resp = self.qmp_command(id, &serde_json::json!({ "execute": "migrate_cancel" }))?;
        Self::check_qmp_response(&resp)
    }

    /// Kill a running VM at once (SIGKILL, no ACPI shutdown) and record
    /// `reason` as its error. Used to self-fence. Returns the killed PID.
    pub fn force_kill(&self, id: &str, reason: &str) -> Result<Option<u32>, String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;
        self.refresh_process_state(vm);
        if vm.state != VmProcessState::Running {
            return Ok(None);
        }
        let pid = vm.pid;
        if let Some(pid) = pid {
            Self::kill_process(pid);
        }
        if let Some(child) = vm.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        } else if let Some(pid) = pid {
            Self::wait_gone(pid, id);
        }
        vm.state = VmProcessState::Stopped;
        vm.pid = None;
        vm.child = None;
        vm.started_at = None;
        vm.error = Some(reason.to_string());
        // Nobody asked for the VM to stop. The run record and the PID file
        // stay, so that a later agent still knows.
        vm.lost = true;
        self.teardown_tpm(vm);
        Ok(pid)
    }

    /// Record why a VM that is no longer running stopped, when its QEMU was
    /// killed by someone else (the fence watchdog, acting on the same lease
    /// deadline as the agent's own self-fence). Fails if it is running.
    pub fn note_killed(&self, id: &str, reason: &str) -> Result<(), String> {
        let mut vms = self.vms.lock().map_err(|e| format!("Lock error: {}", e))?;
        let vm = vms
            .get_mut(id)
            .ok_or_else(|| format!("VM {} not found", id))?;
        self.refresh_process_state(vm);
        if vm.state == VmProcessState::Running {
            return Err(format!("VM {} is running", id));
        }
        vm.error = Some(reason.to_string());
        Ok(())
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
            lost: vm.lost,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_tuning_qmp_commands() {
        let t = MigrationTuning {
            max_bandwidth_mbps: Some(800),
            downtime_limit_ms: Some(300),
            auto_converge: true,
        };
        let cmds = t.qmp_commands();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0]["execute"], "migrate-set-capabilities");
        assert_eq!(
            cmds[0]["arguments"]["capabilities"][0]["capability"],
            "auto-converge"
        );
        assert_eq!(cmds[0]["arguments"]["capabilities"][0]["state"], true);
        assert_eq!(cmds[1]["execute"], "migrate-set-parameters");
        // 800 Mbit/s = 100 MB/s.
        assert_eq!(cmds[1]["arguments"]["max-bandwidth"], 100_000_000u64);
        assert_eq!(cmds[1]["arguments"]["downtime-limit"], 300);

        // Defaults: auto-converge explicitly off, no parameters.
        let cmds = MigrationTuning::default().qmp_commands();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0]["arguments"]["capabilities"][0]["state"], false);
    }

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
            lost: false,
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

    fn wrapped_for(context: &str) -> String {
        use base64::Engine;
        let key = quantavirt_secret_wrap::HostKey::generate();
        let blob = quantavirt_secret_wrap::wrap(&key.public_key(), context, b"passphrase").unwrap();
        base64::engine::general_purpose::STANDARD.encode(blob)
    }

    #[test]
    fn test_validate_disk_encryption() {
        let enc = Some(DiskEncryption {
            wrapped_key: wrapped_for("vm-1"),
        });

        let mut qcow2 = valid_config();
        qcow2.disk_encryption = enc.clone();
        assert!(qcow2.validate().is_ok());
        let auto = VmConfig {
            disk_size_gb: 1,
            disk_encryption: enc.clone(),
            ..VmConfig::default()
        };
        assert!(auto.validate().is_ok());

        let diskless = VmConfig {
            disk_encryption: enc.clone(),
            ..VmConfig::default()
        };
        assert!(diskless.validate().unwrap_err().contains("needs a disk"));
        let mut raw = qcow2.clone();
        raw.disk_path = Some("/var/lib/quantavirt/disk0.img".to_string());
        assert!(raw.validate().unwrap_err().contains("qcow2"));
        let mut ceph = qcow2.clone();
        ceph.storage_backend = StorageBackend::Ceph {
            pool: "vms".to_string(),
            monitors: vec!["10.0.0.1".to_string()],
        };
        assert!(ceph.validate().unwrap_err().contains("local disks only"));

        let mut bad = qcow2.clone();
        bad.disk_encryption = Some(DiskEncryption {
            wrapped_key: "not base64!".to_string(),
        });
        assert!(bad.validate().unwrap_err().contains("base64"));
        bad.disk_encryption = Some(DiskEncryption {
            wrapped_key: "TFVLU7q+AAE=".to_string(), // "LUKS\xba\xbe\0\x01"
        });
        assert!(bad
            .validate()
            .unwrap_err()
            .contains("not a QuantaVirt wrapped secret"));
    }

    #[test]
    fn test_disk_key_arguments() {
        let objs = disk_key_objects(
            "/proc/self/fd/7",
            Path::new("/var/lib/quantavirt/vms/a,b/disk0.key.qvsm"),
            "vm-1",
        );
        assert_eq!(objs[0], "secret,id=qv-hostkey,file=/proc/self/fd/7");
        assert_eq!(
            objs[1],
            "secret_mlkem,id=qv-disk0-key,key-secret=qv-hostkey,context=vm-1,\
             file=/var/lib/quantavirt/vms/a,,b/disk0.key.qvsm"
        );
        assert_eq!(
            local_drive_arg("/d/x.qcow2", true),
            "file=/d/x.qcow2,format=qcow2,if=virtio,encrypt.format=luks,encrypt.key-secret=qv-disk0-key"
        );
        assert_eq!(
            local_drive_arg("/d/x.qcow2", false),
            "file=/d/x.qcow2,format=qcow2,if=virtio"
        );
    }

    #[test]
    fn test_encrypted_disk_needs_secret_mlkem_and_a_host_key() {
        let dir = std::env::temp_dir().join(format!("qv-enc-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mgr = VmManager::new_with_dir(dir.clone());
        let id = mgr
            .create_vm(VmConfig {
                name: "enc".to_string(),
                uuid: "enc-1".to_string(),
                disk_size_gb: 1,
                disk_encryption: Some(DiskEncryption {
                    wrapped_key: wrapped_for("enc-1"),
                }),
                ..VmConfig::default()
            })
            .unwrap();
        let err = mgr.start_vm(&id).unwrap_err();
        if cfg!(target_os = "linux") {
            assert!(err.contains("no secret_mlkem"), "{err}");
        } else {
            assert!(err.contains("need Linux"), "{err}");
        }
        // Nothing was created: no disk, no key file.
        assert!(!dir.join(&id).join(AUTO_DISK_FILE).exists());
        assert!(!dir.join(&id).join(WRAPPED_KEY_FILE).exists());

        // QEMU with secret_mlkem but no host key loaded.
        #[cfg(target_os = "linux")]
        {
            let mut mgr = VmManager::new_with_dir(dir.clone());
            mgr.qemu_caps.secret_mlkem = true;
            let id = mgr
                .create_vm(VmConfig {
                    name: "enc".to_string(),
                    uuid: "enc-2".to_string(),
                    disk_size_gb: 1,
                    disk_encryption: Some(DiskEncryption {
                        wrapped_key: wrapped_for("enc-2"),
                    }),
                    ..VmConfig::default()
                })
                .unwrap();
            let err = mgr.start_vm(&id).unwrap_err();
            assert!(err.contains("disk key is not loaded"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_validate_tpm_field() {
        let mut cfg = valid_config();
        cfg.tpm = Some(TpmConfig::simulator());
        assert!(cfg.validate().is_ok());
        cfg.tpm = Some(TpmConfig {
            mode: TpmMode::Passthrough,
            device: Some("/dev/tpm0".to_string()),
        });
        assert!(cfg.validate().is_ok());
        cfg.tpm = Some(TpmConfig {
            mode: TpmMode::Passthrough,
            device: None,
        });
        assert!(cfg
            .validate()
            .unwrap_err()
            .contains("needs a host TPM device"));
    }

    #[test]
    fn test_tpm_vm_setup_refuses_without_support() {
        let dir = std::env::temp_dir().join(format!("qv-tpm-vm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut mgr = VmManager::new_with_dir(dir.clone());
        let id = mgr
            .create_vm(VmConfig {
                name: "tpm".to_string(),
                uuid: "tpm-1".to_string(),
                tpm: Some(TpmConfig::simulator()),
                ..VmConfig::default()
            })
            .unwrap();

        // QEMU without a tpm-crb device refuses a TPM.
        let err = mgr.start_vm(&id).unwrap_err();
        assert!(err.contains("no tpm-crb device"), "{err}");

        // With tpm-crb present but no emulator installed (and off Linux).
        mgr.qemu_caps.tpm = true;
        let err = mgr.start_vm(&id).unwrap_err();
        if cfg!(target_os = "linux") {
            assert!(err.contains("no TPM emulator is installed"), "{err}");
        } else {
            assert!(err.contains("needs Linux"), "{err}");
        }
        assert_eq!(mgr.get_vm_status(&id).unwrap().state, VmProcessState::Error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tpm_vm_cannot_migrate() {
        let dir = std::env::temp_dir().join(format!("qv-tpm-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mgr = VmManager::new_with_dir(dir.clone());
        let id = mgr
            .create_vm(VmConfig {
                name: "tpm".to_string(),
                uuid: "tpm-mig".to_string(),
                tpm: Some(TpmConfig::simulator()),
                ..VmConfig::default()
            })
            .unwrap();
        let err = mgr
            .migrate_vm(&id, "unix:/run/qv/vms/tpm-mig/migrate-out.sock")
            .unwrap_err();
        assert!(err.contains("has a TPM"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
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
    fn test_only_local_migration_uris_allowed() {
        assert!(is_local_migration_uri(
            "unix:/var/lib/quantavirt/vms/a/migrate-out.sock"
        ));
        assert!(is_local_migration_uri("tcp:127.0.0.1:49152"));
        for bad in [
            "tcp:10.0.0.2:4444",
            "tcp:0:4444",
            "tcp:127.0.0.1:0",
            "tcp:127.0.0.1:4444,x",
            "tcp:localhost:4444",
            "rdma:10.0.0.2:4444",
            "exec:cat > /tmp/x",
            "fd:3",
            "unix:relative.sock",
            "unix:/tmp/a
b",
            "",
        ] {
            assert!(!is_local_migration_uri(bad), "{bad:?}");
        }
    }

    #[test]
    fn test_migrate_and_incoming_refuse_remote_uris() {
        let dir = std::env::temp_dir().join(format!("qv-miguri-{}", std::process::id()));
        let mgr = VmManager::new_with_dir(dir.clone());
        let err = mgr.migrate_vm("any", "tcp:10.0.0.2:4444").unwrap_err();
        assert!(err.contains("refusing"), "{err}");
        let err = mgr
            .start_vm_with_incoming("any", Some("tcp:0:4444"))
            .unwrap_err();
        assert!(err.contains("refusing"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_incoming_migration_never_creates_a_disk() {
        let dir = std::env::temp_dir().join(format!("qv-incoming-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mgr = VmManager::new_with_dir(dir.clone());
        let auto = VmConfig {
            name: "dst".to_string(),
            uuid: "mig-auto".to_string(),
            disk_size_gb: 1,
            ..VmConfig::default()
        };
        let id = mgr.create_vm(auto).unwrap();
        let err = mgr
            .start_vm_with_incoming(&id, Some("unix:/run/qv/migrate-in.sock"))
            .unwrap_err();
        assert!(err.contains("does not exist on this host"), "{err}");
        assert!(
            !dir.join(&id).join(AUTO_DISK_FILE).exists(),
            "no empty disk may be created for an incoming VM"
        );
        assert_eq!(mgr.get_vm_status(&id).unwrap().state, VmProcessState::Error);

        let explicit = VmConfig {
            name: "dst".to_string(),
            uuid: "mig-explicit".to_string(),
            disk_path: Some(dir.join("elsewhere.qcow2").display().to_string()),
            ..VmConfig::default()
        };
        let id = mgr.create_vm(explicit).unwrap();
        let err = mgr
            .start_vm_with_incoming(&id, Some("unix:/run/qv/migrate-in.sock"))
            .unwrap_err();
        assert!(err.contains("elsewhere.qcow2"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_check_incoming_disk_rules() {
        let dir = std::env::temp_dir().join(format!("qv-incoming-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = VmConfig::default();
        // Diskless VM: nothing to check.
        assert!(check_incoming_disk(&cfg, &dir).is_ok());
        // Auto disk present (shared storage): fine.
        cfg.disk_size_gb = 1;
        assert!(check_incoming_disk(&cfg, &dir).is_err());
        std::fs::write(dir.join(AUTO_DISK_FILE), b"x").unwrap();
        assert!(check_incoming_disk(&cfg, &dir).is_ok());
        assert_eq!(
            resolve_local_disk(&cfg, &dir),
            Some(dir.join(AUTO_DISK_FILE))
        );
        // A directory is not a disk.
        cfg.disk_path = Some(dir.display().to_string());
        assert!(check_incoming_disk(&cfg, &dir).is_err());
        // Ceph images are not local files.
        cfg.storage_backend = StorageBackend::Ceph {
            pool: "rbd".to_string(),
            monitors: vec!["10.0.0.1".to_string()],
        };
        assert!(check_incoming_disk(&cfg, &dir).is_ok());
        assert_eq!(disk_format("/a/b.qcow2"), "qcow2");
        assert_eq!(disk_format("/a/b.img"), "raw");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn policy(listen: VncListen, sandbox: bool) -> LauncherPolicy {
        LauncherPolicy {
            image_dirs: Vec::new(),
            backup_dirs: Vec::new(),
            vnc_listen: listen,
            sandbox,
            qemu_binary: None,
            require_quantavirt_build: false,
            disk_key_file: None,
        }
    }

    #[test]
    fn test_vnc_listen_parse() {
        assert_eq!(
            VncListen::parse("127.0.0.1").unwrap(),
            VncListen::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            VncListen::parse("[::1]").unwrap(),
            VncListen::Tcp(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert!(VncListen::parse("0.0.0.0").is_ok());
        for bad in [
            "",
            "localhost",
            ":0",
            "127.0.0.1:5900",
            "127.0.0.1,share=ignore",
        ] {
            assert!(VncListen::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(VncListen::parse("unix").is_ok(), cfg!(unix));
        assert!(VncListen::parse("127.0.0.1").unwrap().is_local());
        assert!(VncListen::parse("::1").unwrap().is_local());
        assert!(!VncListen::parse("0.0.0.0").unwrap().is_local());
        assert!(!VncListen::parse("10.0.0.5").unwrap().is_local());
        // A bad config value falls back to loopback, never to all interfaces.
        let mut cfg = crate::config::Config::default_config();
        cfg.qemu.vnc_listen = "everywhere".to_string();
        assert!(LauncherPolicy::from_config(&cfg).vnc_listen.is_local());
        // Default config: loopback and sandbox on.
        let p = LauncherPolicy::from_config(&crate::config::Config::default_config());
        assert_eq!(
            p.vnc_listen,
            VncListen::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(p.sandbox);
    }

    #[test]
    fn test_vnc_arg_is_loopback_by_default() {
        let dir = Path::new("/var/lib/quantavirt/vms/vm1");
        let lo = VncListen::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(vnc_arg(&lo, 5900, dir), "127.0.0.1:0");
        assert_eq!(vnc_arg(&lo, 5907, dir), "127.0.0.1:7");
        let v6 = VncListen::Tcp(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(vnc_arg(&v6, 5901, dir), "[::1]:1");
        // The old behaviour, only when configured explicitly.
        let all = VncListen::parse("0.0.0.0").unwrap();
        assert_eq!(vnc_arg(&all, 5902, dir), "0.0.0.0:2");
        // Unix socket in the VM directory, commas escaped.
        let unix = vnc_arg(&VncListen::Unix, 5900, Path::new("/srv/a,b"));
        assert!(unix.starts_with("unix:/srv/a,,b"), "{unix}");
        assert!(unix.ends_with(VNC_SOCKET_FILE), "{unix}");

        // Where the console proxy connects.
        assert_eq!(
            vnc_endpoint_for(&lo, 5903, dir),
            VncEndpoint::Tcp("127.0.0.1:5903".parse().unwrap())
        );
        assert_eq!(
            vnc_endpoint_for(&all, 5903, dir),
            VncEndpoint::Tcp("127.0.0.1:5903".parse().unwrap())
        );
        assert_eq!(
            vnc_endpoint_for(&VncListen::parse("::").unwrap(), 5903, dir),
            VncEndpoint::Tcp("[::1]:5903".parse().unwrap())
        );
        assert_eq!(
            vnc_endpoint_for(&VncListen::Unix, 5903, dir),
            VncEndpoint::Unix(dir.join(VNC_SOCKET_FILE))
        );
    }

    #[test]
    fn test_policy_args_sandbox_and_daemonize() {
        let dir = Path::new("/var/lib/quantavirt/vms/vm1");
        let lo = VncListen::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST));

        let (args, foreground) = policy_args(&policy(lo.clone(), true), 5901, dir);
        assert_eq!(&args[..2], ["-vnc", "127.0.0.1:1"]);
        // The exact sandbox the agent asks for.
        assert_eq!(
            SANDBOX_OPTS,
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
        );
        if cfg!(target_os = "linux") {
            assert_eq!(&args[2..], ["-sandbox", SANDBOX_OPTS]);
            // -daemonize would fork under spawn=deny.
            assert!(foreground);
        } else {
            // No seccomp outside Linux.
            assert!(!args.iter().any(|a| a == "-sandbox"));
        }
        assert!(!args.iter().any(|a| a == "-daemonize") || !foreground);

        let (args, foreground) = policy_args(&policy(lo, false), 5901, dir);
        assert!(!args.iter().any(|a| a == "-sandbox"));
        if cfg!(unix) {
            assert_eq!(args.last().unwrap(), "-daemonize");
            assert!(!foreground);
        } else {
            assert!(foreground);
            assert!(!args.iter().any(|a| a == "-daemonize"));
        }
    }

    /// A manager whose image and backup directories are separate from
    /// `outside` (which holds a file nothing may reach).
    fn confined_manager(tag: &str) -> (VmManager, PathBuf) {
        let base = std::env::temp_dir().join(format!("qv-confine-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for d in ["vms", "images", "backups", "outside"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        std::fs::write(base.join("images").join("os.iso"), b"iso").unwrap();
        std::fs::write(base.join("images").join("root.qcow2"), b"disk").unwrap();
        std::fs::write(base.join("outside").join("secret"), b"secret").unwrap();
        let mut mgr = VmManager::new_with_dir(base.join("vms"));
        mgr.policy.image_dirs = vec![base.join("images")];
        mgr.policy.backup_dirs = vec![base.join("backups")];
        (mgr, base)
    }

    fn vm_with(uuid: &str, disk: Option<PathBuf>, cdrom: Option<PathBuf>) -> VmConfig {
        VmConfig {
            name: uuid.to_string(),
            uuid: uuid.to_string(),
            disk_path: disk.map(|p| p.display().to_string()),
            cdrom_path: cdrom.map(|p| p.display().to_string()),
            ..VmConfig::default()
        }
    }

    #[test]
    fn test_disk_and_cdrom_paths_are_confined() {
        let (mgr, base) = confined_manager("media");
        let images = base.join("images");
        let secret = base.join("outside").join("secret");

        // Allowed: files in the image directories and the VM's own directory.
        let id = mgr
            .create_vm(vm_with(
                "ok",
                Some(images.join("root.qcow2")),
                Some(images.join("os.iso")),
            ))
            .unwrap();
        assert!(mgr
            .disk_info(&id)
            .unwrap()
            .path
            .unwrap()
            .ends_with("root.qcow2"));
        let own = base.join("vms").join("own").join("data.qcow2");
        assert!(mgr.create_vm(vm_with("own", Some(own), None)).is_ok());

        // Refused: anything else, including through '..'.
        let traversal = images.join("..").join("outside").join("secret");
        let other_vm = base.join("vms").join("ok").join("x.qcow2");
        for (disk, cdrom) in [
            (None, Some(secret.clone())),
            (Some(secret.clone()), None),
            (None, Some(traversal.clone())),
            (Some(traversal.clone()), None),
            // Another VM's directory is not this VM's.
            (Some(other_vm), None),
            (None, Some(PathBuf::from("os.iso"))),
        ] {
            let err = mgr.create_vm(vm_with("bad", disk.clone(), cdrom.clone()));
            assert!(err.is_err(), "{disk:?} {cdrom:?}");
            assert!(mgr.get_vm_status("bad").is_err(), "nothing registered");
        }
        assert!(
            !base.join("vms").join("bad").exists(),
            "no VM directory created"
        );

        #[cfg(unix)]
        {
            for sys in [
                "/etc/shadow",
                "/etc/passwd",
                "/dev/sda",
                "/root/.ssh/id_rsa",
            ] {
                assert!(mgr
                    .create_vm(vm_with("sys", None, Some(PathBuf::from(sys))))
                    .is_err());
            }
            // A symlink planted in the image directory after registration is
            // caught when the VM starts.
            std::os::unix::fs::symlink(&secret, images.join("later.iso")).unwrap();
            assert!(mgr
                .create_vm(vm_with("link", None, Some(images.join("later.iso"))))
                .is_err());
            std::fs::remove_file(images.join("os.iso")).unwrap();
            std::os::unix::fs::symlink(&secret, images.join("os.iso")).unwrap();
            let err = mgr.start_vm(&id).unwrap_err();
            assert!(err.contains("outside the allowed directories"), "{err}");
        }
        #[cfg(windows)]
        for sys in [r"C:\Windows\win.ini", r"\\.\PhysicalDrive0"] {
            assert!(mgr
                .create_vm(vm_with("sys", None, Some(PathBuf::from(sys))))
                .is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_backup_and_restore_paths_are_confined() {
        let (mgr, base) = confined_manager("backup");
        let backups = base.join("backups");
        let outside = base.join("outside");
        let id = mgr
            .create_vm(vm_with(
                "bk",
                Some(base.join("images").join("root.qcow2")),
                None,
            ))
            .unwrap();

        // Refused destinations: nothing is created or overwritten.
        for bad in [
            outside.join("new.qcow2"),
            outside.join("secret"),
            backups.join("..").join("outside").join("x.qcow2"),
            PathBuf::from("relative.qcow2"),
            // The VM's own disk is not a backup destination even if a
            // backup directory overlapped the image directories.
            base.join("images").join("root.qcow2"),
        ] {
            assert!(
                mgr.backup_vm(&id, &bad.display().to_string()).is_err(),
                "{bad:?}"
            );
        }
        assert!(!outside.join("new.qcow2").exists());
        assert!(!outside.join("x.qcow2").exists());
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"secret");

        // Allowed: inside the backup directory, also in a new subdirectory.
        let dest = backups.join("bk").join("b1.qcow2");
        let meta = mgr.backup_vm(&id, &dest.display().to_string()).unwrap();
        assert!(meta.ends_with("b1.qcow2.meta.json"), "{meta}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"disk");

        // Restore only from the backup directory.
        std::fs::write(outside.join("evil.qcow2"), b"evil").unwrap();
        std::fs::write(outside.join("evil.qcow2.meta.json"), b"{}").unwrap();
        assert!(mgr
            .restore_vm(&id, &outside.join("evil.qcow2").display().to_string())
            .is_err());
        assert_eq!(
            std::fs::read(base.join("images").join("root.qcow2")).unwrap(),
            b"disk"
        );
        std::fs::write(&dest, b"restored").unwrap();
        mgr.restore_vm(&id, &dest.display().to_string()).unwrap();
        assert_eq!(
            std::fs::read(base.join("images").join("root.qcow2")).unwrap(),
            b"restored"
        );

        #[cfg(unix)]
        {
            // Metadata symlinked out of the backup directory.
            std::fs::copy(&dest, backups.join("b2.qcow2")).unwrap();
            std::os::unix::fs::symlink(
                outside.join("evil.qcow2.meta.json"),
                backups.join("b2.qcow2.meta.json"),
            )
            .unwrap();
            assert!(mgr
                .restore_vm(&id, &backups.join("b2.qcow2").display().to_string())
                .is_err());
            // A backup subdirectory that is a symlink to elsewhere.
            std::os::unix::fs::symlink(&outside, backups.join("out")).unwrap();
            assert!(mgr
                .backup_vm(
                    &id,
                    &backups.join("out").join("b.qcow2").display().to_string()
                )
                .is_err());
            assert!(!outside.join("b.qcow2").exists());
        }
        let _ = std::fs::remove_dir_all(&base);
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
