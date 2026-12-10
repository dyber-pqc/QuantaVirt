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
}
