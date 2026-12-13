// ===========================================================================
// QuantaVirt Host Agent Configuration
// File: tools/quantavirt-agent/src/config.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default = "default_server")]
    pub server: ServerConfig,
    #[serde(default = "default_tls")]
    pub tls: TlsConfig,
    #[serde(default = "default_center")]
    pub center: CenterConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub system: SystemConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub migration: MigrationConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub qemu: QemuConfig,
    #[serde(default)]
    pub cluster: ClusterConfig,
}

/// Cluster membership and quorum leases (see cluster.rs). QuantaCenter
/// pushes the member list; the agents renew leases from each other on
/// `port` over mutually authenticated TLS 1.3 with the hybrid
/// X25519MLKEM768 key exchange only, each pinning the others' certificates.
/// A host that loses its lease kills its HA-protected VMs (self-fence).
#[derive(Debug, Deserialize, Clone)]
pub struct ClusterConfig {
    /// Take part in a QuantaCenter cluster (needs the agent certificate).
    #[serde(default = "default_cluster_enabled")]
    pub enabled: bool,
    /// Address the lease listener binds.
    #[serde(default = "default_migration_host")]
    pub listen_host: String,
    /// Port of the lease listener; peers connect here.
    #[serde(default = "default_cluster_port")]
    pub port: u16,
    /// File the agent writes its lease deadline and HA VM pids to, for
    /// `quantavirt-agent --fence-watchdog` (which kills those VMs when the
    /// lease lapses, even if the agent itself has died).
    #[serde(default = "default_lease_file")]
    pub lease_file: PathBuf,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        ClusterConfig {
            enabled: default_cluster_enabled(),
            listen_host: default_migration_host(),
            port: default_cluster_port(),
            lease_file: default_lease_file(),
        }
    }
}

fn default_cluster_enabled() -> bool {
    true
}

fn default_cluster_port() -> u16 {
    49151
}

fn default_lease_file() -> PathBuf {
    data_dir().join("ha").join("lease")
}

/// Host directories that API requests may point the agent at. Every host
/// path a request carries (a VM's `disk_path` / `cdrom_path`, a backup or
/// restore `path`) is resolved (symlinks followed, `..` refused) and must
/// lie inside one of these directories; anything else is refused with 400.
#[derive(Debug, Deserialize, Clone)]
pub struct StorageConfig {
    /// Where disk images and ISOs may live (`disk_path`, `cdrom_path`). A
    /// VM's own directory under the agent's VM directory is always allowed
    /// as well (auto-created disks). QuantaCenter's image upload stores ISOs
    /// in `<data dir>/images` and its volumes in `<data dir>/disks`.
    #[serde(default = "default_image_dirs")]
    pub image_dirs: Vec<PathBuf>,
    /// Where `POST /api/v1/vms/:id/backup` may write and
    /// `POST /api/v1/vms/:id/restore` may read.
    #[serde(default = "default_backup_dirs")]
    pub backup_dirs: Vec<PathBuf>,
    /// The host's ML-KEM-768 disk-encryption key (the 64-byte seed),
    /// created on first start, mode 0600. VMs registered with a
    /// `wrapped_disk_key` get their disk passphrase sealed to it.
    #[serde(default = "default_disk_key_file")]
    pub disk_key_file: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        StorageConfig {
            image_dirs: default_image_dirs(),
            backup_dirs: default_backup_dirs(),
            disk_key_file: default_disk_key_file(),
        }
    }
}

/// The agent's data directory: `/var/lib/quantavirt`, or
/// `C:\ProgramData\QuantaVirt` on Windows.
pub fn data_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\QuantaVirt")
    } else {
        PathBuf::from("/var/lib/quantavirt")
    }
}

fn default_disk_key_file() -> PathBuf {
    data_dir().join("keys").join("disk-mlkem768.seed")
}

fn default_image_dirs() -> Vec<PathBuf> {
    vec![data_dir().join("images"), data_dir().join("disks")]
}

fn default_backup_dirs() -> Vec<PathBuf> {
    vec![data_dir().join("backups")]
}

/// How the agent runs QEMU.
#[derive(Debug, Deserialize, Clone)]
pub struct QemuConfig {
    /// Start QEMU with its seccomp sandbox
    /// (`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`).
    /// Linux only; ignored elsewhere. Turn off only for a QEMU built without
    /// seccomp support.
    #[serde(default = "default_true")]
    pub sandbox: bool,
    /// Where QEMU's VNC server listens: an IP address (default `127.0.0.1`),
    /// or `"unix"` for a socket in the VM's directory (Linux). Consoles are
    /// reached through the agent's authenticated
    /// `GET /api/v1/vms/:id/console` WebSocket; QEMU's VNC server itself has
    /// no password and no TLS, so a non-loopback address (the old behaviour
    /// was all interfaces, `"0.0.0.0"`) gives the console to anyone who can
    /// reach the port.
    #[serde(default = "default_vnc_listen")]
    pub vnc_listen: String,
    /// The `qemu-system-x86_64` to run. Default: the QuantaVirt QEMU build
    /// in `/opt/quantavirt/qemu/bin` if it is installed, else the one on
    /// PATH. `qemu-img` is taken from the same directory.
    #[serde(default)]
    pub binary: Option<String>,
    /// Refuse to start VMs unless QEMU is the QuantaVirt build (Linux), so
    /// firmware is always handed over in sealed memfds and checked with
    /// `query-boot-images`.
    #[serde(default)]
    pub require_quantavirt_build: bool,
}

impl Default for QemuConfig {
    fn default() -> Self {
        QemuConfig {
            sandbox: true,
            vnc_listen: default_vnc_listen(),
            binary: None,
            require_quantavirt_build: false,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_vnc_listen() -> String {
    "127.0.0.1".to_string()
}

/// Live migration transport. Migration streams travel between agents over
/// mutually authenticated TLS 1.3 restricted to the hybrid X25519MLKEM768
/// key exchange; there is no plaintext mode.
#[derive(Debug, Deserialize, Clone)]
pub struct MigrationConfig {
    /// Address the destination agent listens on for an incoming migration.
    #[serde(default = "default_migration_host")]
    pub listen_host: String,
    /// First port of the range incoming-migration listeners bind in (one
    /// port per in-flight incoming migration). Open these in the firewall
    /// between hosts.
    #[serde(default = "default_migration_port_min")]
    pub port_min: u16,
    /// Last port of the range (inclusive).
    #[serde(default = "default_migration_port_max")]
    pub port_max: u16,
    /// How long a prepared destination waits for the source to connect
    /// before it gives up and stops the waiting QEMU.
    #[serde(default = "default_incoming_timeout")]
    pub incoming_timeout_secs: u64,
    /// Timeout for the source's TCP connect and TLS handshake.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Optional allow-list of peer agent certificate SHA-256 fingerprints.
    /// When non-empty, a migration request naming any other peer
    /// fingerprint is refused, even if the API caller asks for it.
    #[serde(default)]
    pub trusted_peers: Vec<String>,
}

impl Default for MigrationConfig {
    fn default() -> Self {
        MigrationConfig {
            listen_host: default_migration_host(),
            port_min: default_migration_port_min(),
            port_max: default_migration_port_max(),
            incoming_timeout_secs: default_incoming_timeout(),
            connect_timeout_secs: default_connect_timeout(),
            trusted_peers: Vec::new(),
        }
    }
}

fn default_migration_host() -> String {
    "0.0.0.0".to_string()
}

// Same range libvirt uses for its migration ports.
fn default_migration_port_min() -> u16 {
    49152
}

fn default_migration_port_max() -> u16 {
    49215
}

fn default_incoming_timeout() -> u64 {
    120
}

fn default_connect_timeout() -> u64 {
    15
}

#[derive(Debug, Deserialize, Clone)]
pub struct LoggingConfig {
    /// "json" for structured output (production), "pretty" for human-readable (dev)
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            format: default_log_format(),
        }
    }
}

fn default_log_format() -> String {
    "pretty".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsConfig {
    #[serde(default = "default_tls_enabled")]
    pub enabled: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    #[serde(default = "default_auto_cert")]
    pub auto_generate: bool,
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,
    /// Key exchange on the agent API listener: "required" (default) accepts
    /// only X25519MLKEM768; "preferred" also accepts classical
    /// X25519/secp256r1 (e.g. for a health checker without ML-KEM). TLS 1.3
    /// only either way. The heartbeat client and migration links always
    /// require X25519MLKEM768.
    #[serde(default, deserialize_with = "de_pqc_mode")]
    pub pqc: quantavirt_tls::PqcMode,
}

/// Parse `"required"` / `"preferred"`.
fn de_pqc_mode<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<quantavirt_tls::PqcMode, D::Error> {
    let s = String::deserialize(d)?;
    s.parse().map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize, Clone)]
pub struct CenterConfig {
    #[serde(default = "default_center_url")]
    pub url: String,
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_secs: u64,
    pub node_name: Option<String>,
    /// SHA-256 fingerprints of QuantaCenter's TLS certificate to accept
    /// (QuantaCenter logs its fingerprint at startup). Use this for its
    /// default self-signed certificate.
    #[serde(default)]
    pub tls_pin: Vec<String>,
    /// PEM file of CA certificates to trust for QuantaCenter, in addition to
    /// the system roots.
    #[serde(default)]
    pub ca_cert: Option<std::path::PathBuf>,
    /// Skip certificate verification. Insecure: anyone on the network can
    /// impersonate QuantaCenter and receive this host's bearer token.
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

/// Authentication for the agent's own HTTP API. The token is a shared secret
/// that QuantaCenter must present as `Authorization: Bearer <token>` on every
/// request. If unset here, the agent reads QUANTAVIRT_AGENT_TOKEN from the
/// environment. If neither is set, the API fails closed (refuses all requests).
#[derive(Debug, Deserialize, Clone, Default)]
pub struct AuthConfig {
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct SystemConfig {
    #[serde(default = "default_proc_path")]
    pub proc_path: String,
    #[serde(default = "default_sys_path")]
    pub sys_path: String,
}

// --- Default functions ---

fn default_server() -> ServerConfig {
    ServerConfig {
        host: default_host(),
        port: default_port(),
    }
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    8080
}

fn default_tls() -> TlsConfig {
    TlsConfig {
        enabled: true,
        cert_path: None,
        key_path: None,
        auto_generate: true,
        cert_dir: default_cert_dir(),
        pqc: quantavirt_tls::PqcMode::Required,
    }
}

fn default_tls_enabled() -> bool {
    true
}

fn default_auto_cert() -> bool {
    true
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from("./certs")
}

fn default_center() -> CenterConfig {
    CenterConfig {
        url: default_center_url(),
        heartbeat_interval_secs: default_heartbeat_interval(),
        node_name: None,
        tls_pin: Vec::new(),
        ca_cert: None,
        insecure_skip_verify: false,
    }
}

fn default_center_url() -> String {
    "https://localhost:8443".to_string()
}

fn default_heartbeat_interval() -> u64 {
    30
}

fn default_proc_path() -> String {
    "/proc".to_string()
}

fn default_sys_path() -> String {
    "/sys".to_string()
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn default_config() -> Self {
        Config {
            server: default_server(),
            tls: default_tls(),
            center: default_center(),
            auth: AuthConfig::default(),
            system: SystemConfig::default(),
            logging: LoggingConfig::default(),
            migration: MigrationConfig::default(),
            storage: StorageConfig::default(),
            qemu: QemuConfig::default(),
            cluster: ClusterConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let cfg = Config::default_config();
        assert_eq!(cfg.server.port, 8080);
        assert_eq!(cfg.center.url, "https://localhost:8443");
        assert_eq!(cfg.center.heartbeat_interval_secs, 30);
        assert!(cfg.tls.enabled);
        assert!(cfg.tls.auto_generate);
        assert_eq!(cfg.tls.pqc, quantavirt_tls::PqcMode::Required);
    }

    #[test]
    fn tls_pqc_parses_and_rejects_unknown_values() {
        use quantavirt_tls::PqcMode;
        let cfg: TlsConfig = toml::from_str("enabled = true").unwrap();
        assert_eq!(cfg.pqc, PqcMode::Required);
        let cfg: TlsConfig = toml::from_str("pqc = \"preferred\"").unwrap();
        assert_eq!(cfg.pqc, PqcMode::Preferred);
        let err = toml::from_str::<TlsConfig>("pqc = \"classical\"").unwrap_err();
        assert!(err.to_string().contains("expected \"required\""), "{err}");
    }

    #[test]
    fn test_toml_parse() {
        let toml_str = r#"
[server]
host = "10.0.1.5"
port = 9090

[center]
url = "https://center.prod:8443"
heartbeat_interval_secs = 15
node_name = "node-03"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.server.host, "10.0.1.5");
        assert_eq!(cfg.server.port, 9090);
        assert_eq!(cfg.center.url, "https://center.prod:8443");
        assert_eq!(cfg.center.heartbeat_interval_secs, 15);
        assert_eq!(cfg.center.node_name.unwrap(), "node-03");
        assert_eq!(cfg.migration.port_min, 49152);
        assert_eq!(cfg.migration.port_max, 49215);
    }

    #[test]
    fn test_migration_toml_parse() {
        let cfg: Config = toml::from_str(
            r#"
[migration]
listen_host = "10.0.2.5"
port_min = 50000
port_max = 50010
trusted_peers = ["AB:CD"]
"#,
        )
        .unwrap();
        assert_eq!(cfg.migration.listen_host, "10.0.2.5");
        assert_eq!(cfg.migration.port_min, 50000);
        assert_eq!(cfg.migration.port_max, 50010);
        assert_eq!(cfg.migration.trusted_peers, vec!["AB:CD".to_string()]);
        assert_eq!(cfg.migration.incoming_timeout_secs, 120);
    }

    #[test]
    fn test_storage_and_qemu_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.qemu.sandbox);
        assert_eq!(cfg.qemu.vnc_listen, "127.0.0.1");
        assert_eq!(cfg.qemu.binary, None);
        assert!(!cfg.qemu.require_quantavirt_build);
        assert_eq!(
            cfg.storage.image_dirs,
            vec![data_dir().join("images"), data_dir().join("disks")]
        );
        assert_eq!(cfg.storage.backup_dirs, vec![data_dir().join("backups")]);

        let cfg: Config = toml::from_str(
            r#"
[storage]
image_dirs = ["/srv/iso"]
backup_dirs = ["/srv/backups", "/mnt/nfs/backups"]

[qemu]
sandbox = false
vnc_listen = "unix"
binary = "/opt/quantavirt/qemu/bin/qemu-system-x86_64"
require_quantavirt_build = true
"#,
        )
        .unwrap();
        assert_eq!(cfg.storage.image_dirs, vec![PathBuf::from("/srv/iso")]);
        assert_eq!(cfg.storage.backup_dirs.len(), 2);
        assert!(!cfg.qemu.sandbox);
        assert_eq!(cfg.qemu.vnc_listen, "unix");
        assert_eq!(
            cfg.qemu.binary.as_deref(),
            Some("/opt/quantavirt/qemu/bin/qemu-system-x86_64")
        );
        assert!(cfg.qemu.require_quantavirt_build);
    }
}
