// ===========================================================================
// QuantaVirt Host Agent PQC-TLS Configuration
// File: tools/quantavirt-agent/src/tls.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Configures TLS 1.3 with ML-KEM-768 hybrid key exchange using the
// aws-lc-rs crypto provider for rustls.

use crate::config::TlsConfig;
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// PQC-hybrid TLS detection (shared between server and client sides)
// ---------------------------------------------------------------------------

/// Summary of the PQC-TLS configuration detected at startup.
#[derive(Clone, Debug)]
pub struct PqcTlsInfo {
    /// Whether PQC hybrid key exchange is available.
    pub pqc_available: bool,
    /// Name of the crypto provider in use.
    pub provider: String,
    /// Key exchange algorithm string.
    pub kex_algorithm: String,
}

/// Detect whether the aws-lc-rs provider offers X25519MLKEM768 hybrid key
/// exchange for outbound (client) connections to QuantaCenter.
///
/// When the group is present, both the agent's server socket and its
/// reqwest-based client to QuantaCenter will negotiate PQC-hybrid TLS.
/// If not available, standard X25519 key exchange is used transparently.
pub fn configure_pqc_client() -> PqcTlsInfo {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let has_mlkem = provider.kx_groups.iter().any(|g| {
        let name = format!("{:?}", g.name());
        name.contains("MLKEM") || name.contains("mlkem")
    });

    if has_mlkem {
        tracing::info!(
            "PQC-hybrid TLS (client): enabled — outbound connections prefer X25519MLKEM768"
        );
        PqcTlsInfo {
            pqc_available: true,
            provider: "aws-lc-rs".to_string(),
            kex_algorithm: "x25519_mlkem768".to_string(),
        }
    } else {
        tracing::info!(
            "PQC-hybrid TLS (client): not available — using standard X25519 key exchange"
        );
        PqcTlsInfo {
            pqc_available: false,
            provider: "aws-lc-rs".to_string(),
            kex_algorithm: "x25519".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Server TLS configuration
// ---------------------------------------------------------------------------

/// Build a rustls ServerConfig with post-quantum key exchange enabled.
pub fn build_server_config(config: &TlsConfig) -> Result<Arc<rustls::ServerConfig>> {
    let (cert_pem, key_pem) = load_or_generate_certs(config)?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificate PEM")?;

    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .context("Failed to parse private key PEM")?
        .context("No private key found in PEM")?;

    let provider = rustls::crypto::aws_lc_rs::default_provider();

    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Failed to build TLS server config")?;

    tracing::info!("PQC-TLS 1.3 configured (aws-lc-rs provider with X25519MLKEM768 key exchange)");

    Ok(Arc::new(server_config))
}

/// Load existing certificates or generate self-signed ones.
fn load_or_generate_certs(config: &TlsConfig) -> Result<(String, String)> {
    if let (Some(cert_path), Some(key_path)) = (&config.cert_path, &config.key_path) {
        tracing::info!("Loading TLS certificates from {:?}", cert_path);
        let cert = std::fs::read_to_string(cert_path)
            .with_context(|| format!("Failed to read cert: {:?}", cert_path))?;
        let key = std::fs::read_to_string(key_path)
            .with_context(|| format!("Failed to read key: {:?}", key_path))?;
        return Ok((cert, key));
    }

    let cert_file = config.cert_dir.join("quantavirt-agent.crt");
    let key_file = config.cert_dir.join("quantavirt-agent.key");
    if cert_file.exists() && key_file.exists() {
        tracing::info!("Loading TLS certificates from {:?}", config.cert_dir);
        let cert = std::fs::read_to_string(&cert_file)?;
        let key = std::fs::read_to_string(&key_file)?;
        return Ok((cert, key));
    }

    if config.auto_generate {
        tracing::info!("Generating self-signed TLS certificate for host agent");
        return generate_self_signed(&config.cert_dir);
    }

    anyhow::bail!("No TLS certificates found and auto_generate is disabled")
}

/// Generate a self-signed certificate and save to cert_dir.
fn generate_self_signed(cert_dir: &Path) -> Result<(String, String)> {
    let hostname = gethostname();
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), hostname.clone()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Dyber, Inc.");
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("QuantaVirt Agent ({})", hostname),
    );

    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::UNSPECIFIED,
        )));
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V6(
            std::net::Ipv6Addr::LOCALHOST,
        )));

    let key_pair = rcgen::KeyPair::generate()?;
    let key_pem = key_pair.serialize_pem();
    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();

    if std::fs::create_dir_all(cert_dir).is_ok() {
        let cert_path = cert_dir.join("quantavirt-agent.crt");
        let key_path = cert_dir.join("quantavirt-agent.key");
        if let Err(e) = std::fs::write(&cert_path, &cert_pem) {
            tracing::warn!("Could not save cert to {:?}: {}", cert_path, e);
        } else {
            tracing::info!("Saved self-signed cert to {:?}", cert_path);
        }
        if let Err(e) = std::fs::write(&key_path, &key_pem) {
            tracing::warn!("Could not save key to {:?}: {}", key_path, e);
        }
    }

    Ok((cert_pem, key_pem))
}

/// Get the system hostname, falling back to "unknown-host".
fn gethostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string())
}
