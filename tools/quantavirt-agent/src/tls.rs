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
    build_server_config_from_pem(&cert_pem, &key_pem)
}

/// Load (or, if allowed, generate) the agent's certificate and key as PEM.
/// The same pair serves the API and authenticates the agent to its peers
/// for live migration (`migration_identity`).
pub fn load_cert_and_key(config: &TlsConfig) -> Result<(String, String)> {
    load_or_generate_certs(config)
}

/// The agent's identity for agent-to-agent (migration) TLS.
pub fn migration_identity(
    cert_pem: &str,
    key_pem: &str,
) -> Result<quantavirt_tls::hybrid::Identity> {
    quantavirt_tls::hybrid::Identity::from_pem(cert_pem, key_pem).map_err(anyhow::Error::msg)
}

/// Build the API server config from an already-loaded certificate and key.
pub fn build_server_config_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<rustls::ServerConfig>> {
    if let Some(fp) = quantavirt_tls::fingerprint_pem(cert_pem) {
        // Clients pin this (--tls-pin / tls_pin) to trust a self-signed cert.
        tracing::info!(
            "TLS certificate SHA-256 fingerprint: {}",
            quantavirt_tls::format_fingerprint(&fp)
        );
    }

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
        if is_revoked_key(&key) {
            anyhow::bail!(
                "TLS key {:?} was published in the QuantaVirt git history and is revoked; \
                 configure a new key",
                key_path
            );
        }
        return Ok((cert, key));
    }

    let cert_file = config.cert_dir.join("quantavirt-agent.crt");
    let key_file = config.cert_dir.join("quantavirt-agent.key");
    if cert_file.exists() && key_file.exists() {
        tracing::info!("Loading TLS certificates from {:?}", config.cert_dir);
        let cert = std::fs::read_to_string(&cert_file)?;
        let key = std::fs::read_to_string(&key_file)?;
        if !is_revoked_key(&key) {
            return Ok((cert, key));
        }
        tracing::error!(
            "TLS key {:?} was published in the QuantaVirt git history and is revoked; \
             moving it aside",
            key_file
        );
        quarantine_revoked(&cert_file, &key_file);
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
        if let Err(e) = write_private_key(&key_path, &key_pem) {
            tracing::warn!("Could not save key to {:?}: {}", key_path, e);
        }
    }

    Ok((cert_pem, key_pem))
}

/// SHA-256 of the PKCS#8 DER of TLS private keys that were committed to the
/// public QuantaVirt repository (removed in v1.3.1, but still in the git
/// history). Anyone can read them, so they are treated as revoked: an
/// explicitly configured revoked key is refused, and a revoked key found in
/// `cert_dir` is moved aside and replaced. Matching the key, not the
/// certificate, also catches new certificates made from a leaked key.
///
/// Keep this list identical in quantacenter and quantavirt-agent.
const REVOKED_KEY_SHA256: &[&str] = &[
    // certs/quantavirt-agent.key (self-signed, CN "QuantaVirt Agent (DYBR-OFFICE-LEN)")
    "8570f6a8b097198252cec236fde2926991844729374c81efcf88da53fcc54999",
    // tools/quantacenter/certs/quantacenter.key (self-signed, CN "QuantaCenter")
    "c7ad34e4a78f10f3f20f889317e70f3426b615e23e863bfbba5fa01cb8499fe8",
];

/// SHA-256 (lowercase hex) of the DER of the first private key in `key_pem`.
fn private_key_sha256(key_pem: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes()).ok()??;
    let digest = Sha256::digest(key.secret_der());
    Some(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

fn key_in_list(key_pem: &str, list: &[&str]) -> bool {
    private_key_sha256(key_pem).is_some_and(|h| list.contains(&h.as_str()))
}

/// True if `key_pem` is one of the keys published in the git history.
fn is_revoked_key(key_pem: &str) -> bool {
    key_in_list(key_pem, REVOKED_KEY_SHA256)
}

/// Move a revoked cert/key pair aside (`*.revoked`) so it is not loaded again.
fn quarantine_revoked(cert_file: &Path, key_file: &Path) {
    for f in [cert_file, key_file] {
        let mut aside = f.as_os_str().to_owned();
        aside.push(".revoked");
        if let Err(e) = std::fs::rename(f, &aside) {
            tracing::error!("Could not move revoked file {:?} aside: {}", f, e);
        }
    }
}

/// Write a private key readable by the owner only (0600 on Unix).
fn write_private_key(path: &Path, key_pem: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        // mode() only applies when the file is created; tighten an old one too.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(key_pem.as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, key_pem)
    }
}

/// Get the system hostname, falling back to "unknown-host".
fn gethostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("qv-tls-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn revoked_list_is_well_formed() {
        for h in REVOKED_KEY_SHA256 {
            assert_eq!(h.len(), 64);
            assert!(h
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
    }

    #[test]
    fn fresh_key_is_not_revoked_but_listed_key_is() {
        let key_pem = rcgen::KeyPair::generate().unwrap().serialize_pem();
        assert!(!is_revoked_key(&key_pem));
        let h = private_key_sha256(&key_pem).expect("parse generated key");
        assert!(key_in_list(&key_pem, &[h.as_str()]));
        assert!(!key_in_list("not a key", &[h.as_str()]));
    }

    #[test]
    fn generated_key_is_owner_only_and_loads() {
        let dir = temp_dir();
        let (_cert, key) = generate_self_signed(&dir).unwrap();
        assert!(!is_revoked_key(&key));
        let key_path = dir.join("quantavirt-agent.key");
        assert!(key_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "private key must be 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_moves_files_aside() {
        let dir = temp_dir();
        let (c, k) = (dir.join("a.crt"), dir.join("a.key"));
        std::fs::write(&c, "c").unwrap();
        std::fs::write(&k, "k").unwrap();
        quarantine_revoked(&c, &k);
        assert!(!c.exists() && !k.exists());
        assert!(dir.join("a.crt.revoked").exists() && dir.join("a.key.revoked").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
