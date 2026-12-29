// ===========================================================================
// QuantaVirt — TLS certificate pinning
// File: tools/quantavirt-tls/src/lib.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QuantaCenter and the host agent generate self-signed certificates, which
// normal (CA-based) verification rejects. Clients used to work around that by
// turning verification off entirely, which lets anyone on the network
// impersonate the server. Pinning is the safe alternative for self-signed
// certificates, like an SSH host key: the client is told the SHA-256
// fingerprint of the server's certificate and accepts only that certificate.
// The TLS handshake signature is still verified, so only a holder of the
// pinned certificate's private key can complete it.

pub mod hybrid;
pub mod pqc;

pub use pqc::{PqcMode, ServerTrust};

#[cfg(test)]
pub(crate) mod testutil {
    use rustls::{ClientConnection, Error, ServerConnection};

    /// Run a handshake in memory. Returns the first error either side hits.
    pub fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), Error> {
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                s.read_tls(&mut &buf[..]).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                c.read_tls(&mut &buf[..]).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() {
                return Ok(());
            }
        }
        panic!("handshake did not finish");
    }
}

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// SHA-256 fingerprint of a DER certificate.
pub type Fingerprint = [u8; 32];

/// Fingerprint of a DER-encoded certificate.
pub fn fingerprint_der(der: &[u8]) -> Fingerprint {
    Sha256::digest(der).into()
}

/// Fingerprint of the first certificate in a PEM string.
pub fn fingerprint_pem(pem: &str) -> Option<Fingerprint> {
    let cert = rustls_pemfile::certs(&mut pem.as_bytes()).next()?.ok()?;
    Some(fingerprint_der(cert.as_ref()))
}

/// Format as colon-separated upper-case hex, as `openssl x509 -fingerprint
/// -sha256` prints it.
pub fn format_fingerprint(fp: &Fingerprint) -> String {
    fp.iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parse a fingerprint. Accepts an optional `sha256:` / `SHA256=` prefix,
/// colons or spaces between bytes, and either case.
pub fn parse_fingerprint(s: &str) -> Result<Fingerprint, String> {
    let mut t = s.trim();
    for prefix in ["sha256:", "sha256=", "SHA256:", "SHA256="] {
        if let Some(rest) = t.strip_prefix(prefix) {
            t = rest;
            break;
        }
    }
    let hex: String = t
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 certificate fingerprint {:?}: expected 64 hex digits \
             (colons allowed)",
            s
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Accepts exactly the pinned server certificates. Name and chain are not
/// checked (the pin identifies the certificate itself); the handshake
/// signature is.
#[derive(Debug)]
struct PinnedVerifier {
    pins: Vec<Fingerprint>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let fp = fingerprint_der(end_entity.as_ref());
        if self.pins.contains(&fp) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::Other(
                rustls::OtherError(Arc::new(PinMismatch(fp))),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The server presented a certificate that is not pinned.
pub struct PinMismatch(pub Fingerprint);

// rustls shows the inner error with Debug, so make Debug readable too.
impl std::fmt::Debug for PinMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "server certificate SHA-256 {} does not match the pinned fingerprint",
            format_fingerprint(&self.0)
        )
    }
}

impl std::error::Error for PinMismatch {}

/// A rustls client config that trusts only the given certificate
/// fingerprints, for QuantaVirt component links: TLS 1.3 only and the
/// hybrid X25519MLKEM768 key exchange required (see [`pqc`]). Returns an
/// error if `pins` is empty.
pub fn pinned_client_config(pins: Vec<Fingerprint>) -> Result<rustls::ClientConfig, String> {
    pqc::client_config(PqcMode::Required, ServerTrust::Pinned(pins))
}

/// True if an error's text (use `{:?}`, which includes the source chain)
/// looks like a failed certificate check.
pub fn looks_like_certificate_error(text: &str) -> bool {
    [
        "invalid peer certificate",
        "InvalidCertificate",
        "UnknownIssuer",
        "CaUsedAsEndEntity",
        "NotValidForName",
        "does not match the pinned fingerprint",
        "certificate verify failed",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// Records the server's certificate and then fails the handshake, so no
/// request is ever sent. Used to show an operator the fingerprint to compare
/// against the one the server logs at startup.
#[derive(Debug)]
struct CaptureVerifier {
    seen: Arc<Mutex<Option<Fingerprint>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(fingerprint_der(end_entity.as_ref()));
        }
        Err(Error::General(
            "certificate captured; connection closed".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client config that captures the server certificate's fingerprint into
/// `seen` and aborts the handshake. Diagnostic only (no request is ever
/// sent), so it keeps the provider's default versions and groups: it can
/// show the certificate of a server that the hybrid-only clients refuse.
pub fn capture_client_config(
    seen: Arc<Mutex<Option<Fingerprint>>>,
) -> Result<rustls::ClientConfig, String> {
    let provider = provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureVerifier { seen, provider }))
        .with_no_client_auth();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed() -> (String, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), cert.der().to_vec())
    }

    #[test]
    fn fingerprint_round_trips_through_text() {
        let (pem, der) = self_signed();
        let fp = fingerprint_der(&der);
        assert_eq!(fingerprint_pem(&pem), Some(fp));
        let text = format_fingerprint(&fp);
        assert_eq!(text.len(), 32 * 3 - 1);
        assert_eq!(parse_fingerprint(&text).unwrap(), fp);
        assert_eq!(parse_fingerprint(&text.to_lowercase()).unwrap(), fp);
        assert_eq!(
            parse_fingerprint(&format!("sha256:{}", text.replace(':', ""))).unwrap(),
            fp
        );
    }

    #[test]
    fn bad_fingerprints_are_rejected() {
        assert!(parse_fingerprint("").is_err());
        assert!(parse_fingerprint("AB:CD").is_err());
        assert!(parse_fingerprint(&"G".repeat(64)).is_err());
        assert!(fingerprint_pem("not pem").is_none());
    }

    #[test]
    fn verifier_accepts_only_pinned_certificates() {
        let (_, der_a) = self_signed();
        let (_, der_b) = self_signed();
        let v = PinnedVerifier {
            pins: vec![fingerprint_der(&der_a)],
            provider: provider(),
        };
        let name = ServerName::try_from("example.invalid").unwrap();
        let check = |der: &Vec<u8>| {
            v.verify_server_cert(
                &CertificateDer::from(der.clone()),
                &[],
                &name,
                &[],
                UnixTime::now(),
            )
        };
        assert!(check(&der_a).is_ok(), "pinned cert must be accepted");
        let err = check(&der_b).expect_err("unpinned cert must be rejected");
        assert!(err
            .to_string()
            .contains(&format_fingerprint(&fingerprint_der(&der_b))));
    }

    #[test]
    fn empty_pin_list_is_an_error() {
        assert!(pinned_client_config(vec![]).is_err());
    }

    #[test]
    fn capture_records_and_refuses() {
        let (_, der) = self_signed();
        let seen = Arc::new(Mutex::new(None));
        let v = CaptureVerifier {
            seen: seen.clone(),
            provider: provider(),
        };
        let name = ServerName::try_from("localhost").unwrap();
        assert!(v
            .verify_server_cert(
                &CertificateDer::from(der.clone()),
                &[],
                &name,
                &[],
                UnixTime::now()
            )
            .is_err());
        assert_eq!(*seen.lock().unwrap(), Some(fingerprint_der(&der)));
    }
}
