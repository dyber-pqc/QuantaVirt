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
    }
}
