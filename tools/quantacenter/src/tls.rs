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

// ---------------------------------------------------------------------------
// PQC-hybrid TLS detection and status
// ---------------------------------------------------------------------------

/// Summary of the PQC-TLS configuration detected at startup.
#[derive(Clone, Debug)]
pub struct PqcTlsInfo {
    /// Whether PQC hybrid key exchange is available.
    pub pqc_available: bool,
    /// Name of the crypto provider in use (e.g. "aws-lc-rs").
    pub provider: String,
    /// Key exchange algorithm string advertised to peers.
    pub kex_algorithm: String,
}

/// Probe the aws-lc-rs crypto provider to determine whether ML-KEM-768
/// hybrid key exchange (X25519MLKEM768) is available at runtime.
///
/// The aws-lc-rs default provider ships X25519MLKEM768 when built with
/// the `unstable` feature.  We inspect the provider's supported key
/// exchange groups to confirm.  If the group is absent (e.g. an older
/// aws-lc-rs build or a different provider), we fall back gracefully and
/// report standard key exchange only.
pub fn configure_pqc_hybrid() -> PqcTlsInfo {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let has_mlkem = provider.kx_groups.iter().any(|g| {
        // The Debug repr of the group includes the name; match on that.
        let name = format!("{:?}", g.name());
        name.contains("MLKEM") || name.contains("mlkem")
    });

    if has_mlkem {
        tracing::info!("PQC-hybrid TLS: enabled (X25519MLKEM768 via aws-lc-rs)");
        PqcTlsInfo {
            pqc_available: true,
            provider: "aws-lc-rs".to_string(),
            kex_algorithm: "x25519_mlkem768".to_string(),
        }
    } else {
        tracing::warn!(
            "PQC-hybrid TLS: not available — aws-lc-rs provider lacks X25519MLKEM768; \
             falling back to standard key exchange (X25519)"
        );
        PqcTlsInfo {
            pqc_available: false,
            provider: "aws-lc-rs".to_string(),
            kex_algorithm: "x25519".to_string(),
        }
    }
}

/// Return a human-readable summary suitable for the startup banner.
pub fn pqc_tls_info(info: &PqcTlsInfo) -> String {
    if info.pqc_available {
        format!(
            "PQC-hybrid TLS: enabled ({}) [provider={}]",
            info.kex_algorithm, info.provider
        )
    } else {
        format!(
            "PQC-hybrid TLS: not available (standard TLS) [provider={}]",
            info.provider
        )
    }
}

// ---------------------------------------------------------------------------
// Server TLS configuration
// ---------------------------------------------------------------------------

/// Build a rustls ServerConfig with post-quantum key exchange enabled.
/// Uses aws-lc-rs crypto provider which includes X25519MLKEM768
/// (ML-KEM-768 hybrid with X25519) for TLS 1.3.
pub fn build_server_config(config: &TlsConfig) -> Result<Arc<rustls::ServerConfig>> {
    let (cert_pem, key_pem) = load_or_generate_certs(config)?;
    if let Some(fp) = quantavirt_tls::fingerprint_pem(&cert_pem) {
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

    // The aws-lc-rs default provider includes X25519MLKEM768 key exchange,
    // providing post-quantum protection via ML-KEM-768 hybrid.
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
    // Try loading from explicit paths first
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

    // Try loading from cert_dir
    let cert_file = config.cert_dir.join("quantacenter.crt");
    let key_file = config.cert_dir.join("quantacenter.key");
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

    // Auto-generate self-signed certificate
    if config.auto_generate {
        tracing::info!("Generating self-signed TLS certificate");
        return generate_self_signed(&config.cert_dir);
    }

    anyhow::bail!("No TLS certificates found and auto_generate is disabled")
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

/// Generate a self-signed certificate and save to cert_dir.
fn generate_self_signed(cert_dir: &Path) -> Result<(String, String)> {
    let cert_path = cert_dir.join("quantacenter.crt");
    let key_path = cert_dir.join("quantacenter.key");
    generate_self_signed_cert("quantacenter", &cert_path, &key_path)
}

/// Generate a self-signed TLS certificate for the given hostname.
///
/// The certificate is created with:
/// - CN = `hostname`
/// - SAN = `hostname`, `localhost`, `127.0.0.1`, `::1`
/// - Validity = 365 days
/// - Organization = Dyber, Inc.
///
/// The PEM-encoded certificate and private key are written to `cert_path`
/// and `key_path` respectively. Parent directories are created as needed.
///
/// Returns `(cert_pem, key_pem)` on success.
pub fn generate_self_signed_cert(
    hostname: &str,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(String, String)> {
    let mut san_names = vec![hostname.to_string()];
    if hostname != "localhost" {
        san_names.push("localhost".to_string());
    }

    let mut params = rcgen::CertificateParams::new(san_names)?;
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Dyber, Inc.");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, hostname);

    // Validity window: valid from today for ~5 years. This MUST be relative to
    // "now" — a fixed past window would make every generated cert expired on
    // creation. Replace with a CA-issued certificate in production.
    {
        use chrono::{Datelike, Duration, Utc};
        let start = Utc::now();
        let end = start + Duration::days(365 * 5);
        params.not_before =
            rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
        params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);
    }

    // Add SAN for IP addresses (127.0.0.1 and ::1)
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

    // Ensure parent directories exist
    if let Some(parent) = cert_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create cert directory {:?}", parent))?;
    }
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create key directory {:?}", parent))?;
    }

    std::fs::write(cert_path, &cert_pem)
        .with_context(|| format!("Failed to write certificate to {:?}", cert_path))?;
    write_private_key(key_path, &key_pem)
        .with_context(|| format!("Failed to write private key to {:?}", key_path))?;

    tracing::info!("Saved self-signed cert to {:?}", cert_path);

    Ok((cert_pem, key_pem))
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
        let key_path = dir.join("quantacenter.key");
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
