// ===========================================================================
// QuantaCenter PQC-TLS Configuration
// File: tools/quantacenter/src/tls.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Configures TLS 1.3 with ML-KEM-768 hybrid key exchange using the
// aws-lc-rs crypto provider for rustls. The aws-lc-rs provider includes
// X25519MLKEM768 key exchange natively.

use crate::config::TlsConfig;
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

/// Build a rustls ServerConfig with post-quantum key exchange enabled.
/// Uses aws-lc-rs crypto provider which includes X25519MLKEM768
/// (ML-KEM-768 hybrid with X25519) for TLS 1.3.
pub fn build_server_config(config: &TlsConfig) -> Result<Arc<rustls::ServerConfig>> {
    let (cert_pem, key_pem) = load_or_generate_certs(config)?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificate PEM")?;

    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .context("Failed to parse private key PEM")?
        .context("No private key found in PEM")?;

    // The aws-lc-rs default provider includes X25519MLKEM768 key exchange,
    // providing post-quantum protection via ML-KEM-768 hybrid.
    let provider = rustls::crypto::aws_lc_rs::default_provider();

    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Failed to build TLS server config")?;

    tracing::info!(
        "PQC-TLS 1.3 configured (aws-lc-rs provider with X25519MLKEM768 key exchange)"
    );

    Ok(Arc::new(server_config))
}

/// Load existing certificates or generate self-signed ones.
fn load_or_generate_certs(config: &TlsConfig) -> Result<(String, String)> {
    // Try loading from explicit paths first
    if let (Some(cert_path), Some(key_path)) = (&config.cert_path, &config.key_path) {
        tracing::info!("Loading TLS certificates from {:?}", cert_path);
        let cert = std::fs::read_to_string(cert_path)
            .with_context(|| format!("Failed to read cert: {:?}", cert_path))?;
        let key = std::fs::read_to_string(key_path)
            .with_context(|| format!("Failed to read key: {:?}", key_path))?;
        return Ok((cert, key));
    }

    // Try loading from cert_dir
    let cert_file = config.cert_dir.join("quantacenter.crt");
    let key_file = config.cert_dir.join("quantacenter.key");
    if cert_file.exists() && key_file.exists() {
        tracing::info!("Loading TLS certificates from {:?}", config.cert_dir);
        let cert = std::fs::read_to_string(&cert_file)?;
        let key = std::fs::read_to_string(&key_file)?;
        return Ok((cert, key));
    }

    // Auto-generate self-signed certificate
    if config.auto_generate {
        tracing::info!("Generating self-signed TLS certificate");
        return generate_self_signed(&config.cert_dir);
    }

    anyhow::bail!("No TLS certificates found and auto_generate is disabled")
}

/// Generate a self-signed certificate and save to cert_dir.
fn generate_self_signed(cert_dir: &Path) -> Result<(String, String)> {
    let mut params = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "quantacenter".to_string(),
    ])?;
    params.distinguished_name.push(
        rcgen::DnType::OrganizationName,
        "Dyber, Inc.",
    );
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "QuantaCenter",
    );

    // Add SAN for IP addresses
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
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

    // Save to disk if cert_dir is writable
    if std::fs::create_dir_all(cert_dir).is_ok() {
        let cert_path = cert_dir.join("quantacenter.crt");
        let key_path = cert_dir.join("quantacenter.key");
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
