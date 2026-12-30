// ===========================================================================
// QuantaVirt Host Agent — Heartbeat Sender
// File: tools/quantavirt-agent/src/heartbeat.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Periodically sends heartbeat + resource metrics to QuantaCenter.
// The heartbeat registers/updates this host in QuantaCenter's inventory
// so the HA manager (3B.1) can detect host failures.

use crate::metrics;
use crate::offload::blocking;
use crate::state::AgentState;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::watch;

/// Heartbeat payload sent to QuantaCenter.
#[derive(Debug, Serialize, Clone)]
pub struct HeartbeatPayload {
    pub node_name: String,
    pub address: String,
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_mb: i64,
    pub memory_used: i64,
    pub pqc_capable: bool,
    pub version: String,
    pub vms_running: i64,
    pub uptime_secs: u64,
}

/// Start the background heartbeat sender task.
pub fn start_heartbeat(
    state: Arc<AgentState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval_secs = state.config.center.heartbeat_interval_secs;
        let interval = tokio::time::Duration::from_secs(interval_secs);
        let mut ticker = tokio::time::interval(interval);

        // Skip the initial immediate tick — give the server time to start
        ticker.tick().await;

        let client = match center_client(&state.config.center) {
            Ok(client) => client,
            Err(e) => {
                // Fail closed: never fall back to an unverified client.
                tracing::error!("Heartbeat disabled: invalid [center] TLS settings: {e}");
                return;
            }
        };

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    send_heartbeat(&state, &client).await;
                }
                _ = shutdown.changed() => {
                    tracing::info!("Heartbeat sender shutting down");
                    break;
                }
            }
        }
    })
}

/// HTTPS client for QuantaCenter. Verifies the certificate against the
/// configured pins, else the configured CA bundle plus system roots. Always
/// TLS 1.3 with the X25519MLKEM768 hybrid key exchange required, in every
/// verification mode: the rustls config is built by quantavirt_tls::pqc and
/// handed to reqwest, whose own rustls setup would not offer ML-KEM.
pub fn center_client(cfg: &crate::config::CenterConfig) -> Result<reqwest::Client, String> {
    use quantavirt_tls::{PqcMode, ServerTrust};
    let trust = if cfg.insecure_skip_verify {
        tracing::warn!(
            "[center] insecure_skip_verify is set: QuantaCenter's certificate is NOT verified"
        );
        ServerTrust::Insecure
    } else if !cfg.tls_pin.is_empty() {
        let pins = cfg
            .tls_pin
            .iter()
            .map(|p| quantavirt_tls::parse_fingerprint(p))
            .collect::<Result<Vec<_>, _>>()?;
        ServerTrust::Pinned(pins)
    } else if let Some(path) = &cfg.ca_cert {
        let pem = std::fs::read(path)
            .map_err(|e| format!("cannot read ca_cert {}: {e}", path.display()))?;
        let extra = quantavirt_tls::pqc::certs_from_pem(&pem)
            .map_err(|e| format!("ca_cert {}: {e}", path.display()))?;
        ServerTrust::Roots {
            extra,
            public_roots: true,
        }
    } else {
        ServerTrust::Roots {
            extra: Vec::new(),
            public_roots: true,
        }
    };
    let tls = quantavirt_tls::pqc::client_config(PqcMode::Required, trust)?;
    tracing::info!("QuantaCenter client TLS: {}", PqcMode::Required.describe());
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|e| e.to_string())
}

/// Send a single heartbeat to QuantaCenter.
async fn send_heartbeat(state: &AgentState, client: &reqwest::Client) {
    let sys_info = blocking(|| {
        metrics::collect_system_info_with_vms(&state.config.system, &state.vm_controller)
    });

    let payload = HeartbeatPayload {
        node_name: state.node_name.clone(),
        address: state.self_address.clone(),
        vcpus_total: sys_info.vcpus_total,
        vcpus_used: sys_info.vcpus_used,
        memory_mb: sys_info.memory_mb,
        memory_used: sys_info.memory_used,
        pqc_capable: state.pqc_capable,
        version: env!("CARGO_PKG_VERSION").to_string(),
        vms_running: sys_info.vms_running,
        uptime_secs: state.started_at.elapsed().as_secs(),
    };

    let url = format!("{}/api/v1/hosts/heartbeat", state.config.center.url);

    let mut request = client.post(&url).json(&payload);
    if let Some(token) = &state.token {
        request = request.bearer_auth(token);
    }
    match request.send().await {
        Ok(resp) if resp.status().is_success() => {
            tracing::debug!("Heartbeat sent to QuantaCenter ({})", resp.status());
        }
        Ok(resp) => {
            tracing::warn!(
                "Heartbeat rejected by QuantaCenter: {} {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        Err(e) => {
            let detail = format!("{e:?}");
            if detail.contains("invalid peer certificate") || detail.contains("UnknownIssuer") {
                tracing::warn!(
                    "Failed to send heartbeat: QuantaCenter's TLS certificate is not trusted                      ({e:?}). Set [center] tls_pin to the fingerprint QuantaCenter logs at                      startup, or ca_cert to its CA."
                );
            } else {
                tracing::warn!("Failed to send heartbeat to QuantaCenter: {}", e);
            }
        }
    }
}

/// Build the self-address URL that QuantaCenter can use to reach this agent.
pub fn build_self_address(config: &crate::config::Config) -> String {
    let scheme = if config.tls.enabled { "https" } else { "http" };
    let host = if config.server.host == "0.0.0.0" {
        // Try to detect a routable IP; fall back to hostname
        detect_local_ip().unwrap_or_else(|| {
            std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "localhost".to_string())
        })
    } else {
        config.server.host.clone()
    };
    format!("{}://{}:{}", scheme, host, config.server.port)
}

/// Try to detect a local non-loopback IP address.
fn detect_local_ip() -> Option<String> {
    // Simple approach: try to read hostname
    // In production, would use getifaddrs() or similar
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heartbeat_payload_serializes() {
        let payload = HeartbeatPayload {
            node_name: "node-01".to_string(),
            address: "https://10.0.1.5:8080".to_string(),
            vcpus_total: 16,
            vcpus_used: 4,
            memory_mb: 65536,
            memory_used: 32000,
            pqc_capable: true,
            version: "0.1.0".to_string(),
            vms_running: 5,
            uptime_secs: 3600,
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("\"node_name\":\"node-01\""));
        assert!(json.contains("\"vcpus_total\":16"));
        assert!(json.contains("\"pqc_capable\":true"));
        assert!(json.contains("\"vms_running\":5"));
    }

    #[test]
    fn test_build_self_address_tls() {
        let config = crate::config::Config {
            server: crate::config::ServerConfig {
                host: "10.0.1.5".to_string(),
                port: 8080,
            },
            tls: crate::config::TlsConfig {
                enabled: true,
                cert_path: None,
                key_path: None,
                auto_generate: true,
                cert_dir: std::path::PathBuf::from("./certs"),
                pqc: quantavirt_tls::PqcMode::Required,
            },
            center: crate::config::CenterConfig {
                url: "https://localhost:8443".to_string(),
                heartbeat_interval_secs: 30,
                node_name: None,
                tls_pin: Vec::new(),
                ca_cert: None,
                insecure_skip_verify: false,
            },
            system: crate::config::SystemConfig::default(),
            logging: crate::config::LoggingConfig::default(),
            auth: crate::config::AuthConfig::default(),
            migration: crate::config::MigrationConfig::default(),
            storage: crate::config::StorageConfig::default(),
            qemu: crate::config::QemuConfig::default(),
            cluster: crate::config::ClusterConfig::default(),
        };
        let addr = build_self_address(&config);
        assert_eq!(addr, "https://10.0.1.5:8080");
    }

    #[test]
    fn test_build_self_address_no_tls() {
        let config = crate::config::Config {
            server: crate::config::ServerConfig {
                host: "192.168.1.10".to_string(),
                port: 9090,
            },
            tls: crate::config::TlsConfig {
                enabled: false,
                cert_path: None,
                key_path: None,
                auto_generate: false,
                cert_dir: std::path::PathBuf::from("./certs"),
                pqc: quantavirt_tls::PqcMode::Required,
            },
            center: crate::config::CenterConfig {
                url: "https://center:8443".to_string(),
                heartbeat_interval_secs: 30,
                node_name: None,
                tls_pin: Vec::new(),
                ca_cert: None,
                insecure_skip_verify: false,
            },
            system: crate::config::SystemConfig::default(),
            logging: crate::config::LoggingConfig::default(),
            auth: crate::config::AuthConfig::default(),
            migration: crate::config::MigrationConfig::default(),
            storage: crate::config::StorageConfig::default(),
            qemu: crate::config::QemuConfig::default(),
            cluster: crate::config::ClusterConfig::default(),
        };
        let addr = build_self_address(&config);
        assert_eq!(addr, "http://192.168.1.10:9090");
    }

    fn center(pins: Vec<String>, ca: Option<&str>) -> crate::config::CenterConfig {
        crate::config::CenterConfig {
            url: "https://center:8443".to_string(),
            heartbeat_interval_secs: 30,
            node_name: None,
            tls_pin: pins,
            ca_cert: ca.map(std::path::PathBuf::from),
            insecure_skip_verify: false,
        }
    }

    #[test]
    fn center_client_rejects_bad_settings() {
        assert!(center_client(&center(vec![], None)).is_ok());
        assert!(center_client(&center(vec![format!("sha256:{}", "ab".repeat(32))], None)).is_ok());
        assert!(center_client(&center(vec!["not-a-fingerprint".into()], None)).is_err());
        assert!(center_client(&center(vec![], Some("/nonexistent/ca.pem"))).is_err());
    }

    #[test]
    fn center_tls_settings_default_to_verified() {
        let cfg: crate::config::CenterConfig = toml::from_str("url = \"https://c:8443\"").unwrap();
        assert!(cfg.tls_pin.is_empty());
        assert!(cfg.ca_cert.is_none());
        assert!(!cfg.insecure_skip_verify);
    }
}
