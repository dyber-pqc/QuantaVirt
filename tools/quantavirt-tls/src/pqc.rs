// ===========================================================================
// QuantaVirt — TLS protocol and key-exchange policy
// File: tools/quantavirt-tls/src/pqc.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Every QuantaVirt TLS endpoint builds its rustls config here, so the
// protocol version and key-exchange groups are decided in one place:
//
//   * TLS 1.3 only, always. TLS 1.2 is never offered or accepted.
//   * PqcMode::Required: the only key-exchange group is X25519MLKEM768
//     (hybrid ML-KEM-768 + X25519). A peer that cannot do it fails the
//     handshake. Component-to-component links always use this.
//   * PqcMode::Preferred: X25519MLKEM768 first, then classical X25519 and
//     secp256r1. Only for listeners that browsers or monitoring tools
//     without ML-KEM support must reach; an operator has to opt in.
//
// Clients must not rely on reqwest's built-in rustls setup: without a
// process-wide default provider it uses the ring provider, which has no
// ML-KEM group at all. `client_config` builds the whole rustls config
// (including CA roots or "insecure" mode) so reqwest gets it preconfigured.

use crate::{Fingerprint, PinnedVerifier};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    DigitallySignedStruct, Error, RootCertStore, SignatureScheme, SupportedProtocolVersion,
};
use std::str::FromStr;
use std::sync::Arc;

/// Name of the hybrid post-quantum group, for logs and config errors.
pub const HYBRID_GROUP_NAME: &str = "X25519MLKEM768";

/// The only protocol version QuantaVirt endpoints use.
pub static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Whether the hybrid post-quantum key exchange is mandatory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PqcMode {
    /// Only X25519MLKEM768; classical-only peers are refused.
    #[default]
    Required,
    /// X25519MLKEM768 first; classical X25519 / secp256r1 also accepted.
    Preferred,
}

impl PqcMode {
    /// The config-file spelling (`"required"` / `"preferred"`).
    pub fn as_str(self) -> &'static str {
        match self {
            PqcMode::Required => "required",
            PqcMode::Preferred => "preferred",
        }
    }

    /// Exactly what a config built with this mode enforces, for startup logs.
    pub fn describe(self) -> &'static str {
        match self {
            PqcMode::Required => "TLS 1.3 only, key exchange X25519MLKEM768 required",
            PqcMode::Preferred => {
                "TLS 1.3 only, key exchange X25519MLKEM768 preferred, classical \
                 X25519/secp256r1 accepted"
            }
        }
    }
}

impl std::fmt::Display for PqcMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PqcMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "required" => Ok(PqcMode::Required),
            "preferred" => Ok(PqcMode::Preferred),
            _ => Err(format!(
                "invalid TLS pqc mode {s:?}: expected \"required\" or \"preferred\""
            )),
        }
    }
}

/// aws-lc-rs provider whose key-exchange groups follow `mode`.
pub fn provider(mode: PqcMode) -> Arc<CryptoProvider> {
    use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match mode {
        PqcMode::Required => vec![X25519MLKEM768],
        PqcMode::Preferred => vec![X25519MLKEM768, X25519, SECP256R1],
    };
    Arc::new(provider)
}

/// Server config without client authentication: TLS 1.3 only, groups per
/// `mode`, presenting `chain` (leaf first) with `key`.
pub fn server_config(
    mode: PqcMode,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, String> {
    rustls::ServerConfig::builder_with_provider(provider(mode))
        .with_protocol_versions(TLS13_ONLY)
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("TLS certificate/key rejected: {e}"))
}

/// How a client decides whether to trust the server's certificate.
#[derive(Debug, Clone)]
pub enum ServerTrust {
    /// Accept exactly these certificate fingerprints (self-signed servers).
    Pinned(Vec<Fingerprint>),
    /// Normal CA verification (chain and name) against `extra` plus, if
    /// `public_roots`, the Mozilla root set reqwest trusts by default.
    Roots {
        extra: Vec<CertificateDer<'static>>,
        public_roots: bool,
    },
    /// No certificate verification at all. Insecure; for explicit
    /// `insecure_skip_verify` / `--insecure` settings only. The key
    /// exchange policy still applies.
    Insecure,
}

/// Client config: TLS 1.3 only, groups per `mode`, trust per `trust`.
pub fn client_config(mode: PqcMode, trust: ServerTrust) -> Result<rustls::ClientConfig, String> {
    let provider = provider(mode);
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(TLS13_ONLY)
        .map_err(|e| e.to_string())?;
    let config = match trust {
        ServerTrust::Pinned(pins) => {
            if pins.is_empty() {
                return Err("no certificate fingerprints to pin".into());
            }
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedVerifier { pins, provider }))
                .with_no_client_auth()
        }
        ServerTrust::Roots {
            extra,
            public_roots,
        } => {
            let mut roots = RootCertStore::empty();
            if public_roots {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            for cert in extra {
                roots
                    .add(cert)
                    .map_err(|e| format!("CA certificate rejected: {e}"))?;
            }
            if roots.is_empty() {
                return Err("no trusted CA certificates".into());
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        ServerTrust::Insecure => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate { provider }))
            .with_no_client_auth(),
    };
    Ok(config)
}

/// Parse every certificate in a PEM bundle (for `ServerTrust::Roots`).
pub fn certs_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("not a PEM certificate bundle: {e}"))?;
    if certs.is_empty() {
        return Err("PEM bundle contains no certificates".into());
    }
    Ok(certs)
}

/// Accepts any server certificate (no chain, name or pin check). The
/// handshake signature is still verified against the presented key.
#[derive(Debug)]
struct AcceptAnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::handshake;
    use rustls::{ClientConnection, NamedGroup, ProtocolVersion, ServerConnection};

    fn cert_and_key() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        (cert.der().clone(), key)
    }

    fn server(mode: PqcMode) -> (ServerConnection, Fingerprint) {
        let (cert, key) = cert_and_key();
        let fp = crate::fingerprint_der(cert.as_ref());
        let sc = server_config(mode, vec![cert], key).unwrap();
        (ServerConnection::new(Arc::new(sc)).unwrap(), fp)
    }

    fn client(cc: rustls::ClientConfig) -> ClientConnection {
        let name = ServerName::try_from("localhost").unwrap();
        ClientConnection::new(Arc::new(cc), name).unwrap()
    }

    /// A client that is not ours: only the given groups and versions, no
    /// certificate checks (so only the key-exchange policy can fail it).
    fn foreign_client(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> ClientConnection {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = groups;
        let p = Arc::new(p);
        let cc = rustls::ClientConfig::builder_with_provider(p.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate { provider: p }))
            .with_no_client_auth();
        client(cc)
    }

    fn group(conn: &rustls::CommonState) -> NamedGroup {
        conn.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn modes_parse_and_describe() {
        assert_eq!("required".parse::<PqcMode>(), Ok(PqcMode::Required));
        assert_eq!(" Preferred ".parse::<PqcMode>(), Ok(PqcMode::Preferred));
        assert!("optional".parse::<PqcMode>().is_err());
        assert_eq!(PqcMode::default(), PqcMode::Required);
        assert!(PqcMode::Required.describe().contains("required"));
        assert!(PqcMode::Required.describe().contains("TLS 1.3 only"));
    }

    #[test]
    fn providers_offer_the_documented_groups() {
        let names =
            |m| -> Vec<NamedGroup> { provider(m).kx_groups.iter().map(|g| g.name()).collect() };
        assert_eq!(names(PqcMode::Required), vec![NamedGroup::X25519MLKEM768]);
        assert_eq!(
            names(PqcMode::Preferred),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1
            ]
        );
    }

    #[test]
    fn required_pair_negotiates_hybrid_over_tls13() {
        let (mut s, fp) = server(PqcMode::Required);
        let cc = client_config(PqcMode::Required, ServerTrust::Pinned(vec![fp])).unwrap();
        let mut c = client(cc);
        handshake(&mut c, &mut s).unwrap();
        let conns: [&rustls::CommonState; 2] = [&c, &s];
        for conn in conns {
            assert_eq!(group(conn), NamedGroup::X25519MLKEM768);
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        }
    }

    #[test]
    fn required_server_refuses_x25519_only_client() {
        let (mut s, _) = server(PqcMode::Required);
        let mut c = foreign_client(vec![aws_lc_rs::kx_group::X25519], TLS13_ONLY);
        let err = handshake(&mut c, &mut s).expect_err("classical client accepted");
        assert!(matches!(err, Error::PeerIncompatible(_)), "{err:?}");
    }

    #[test]
    fn required_client_refuses_x25519_only_server() {
        let (cert, key) = cert_and_key();
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let sc = rustls::ServerConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(TLS13_ONLY)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let mut s = ServerConnection::new(Arc::new(sc)).unwrap();
        let mut c = client(client_config(PqcMode::Required, ServerTrust::Insecure).unwrap());
        let err = handshake(&mut c, &mut s).expect_err("classical server accepted");
        assert!(matches!(err, Error::PeerIncompatible(_)), "{err:?}");
    }

    #[test]
    fn tls12_only_clients_are_refused_in_both_modes() {
        for mode in [PqcMode::Required, PqcMode::Preferred] {
            let (mut s, _) = server(mode);
            let mut c = foreign_client(
                aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
                &[&rustls::version::TLS12],
            );
            let err = handshake(&mut c, &mut s).expect_err("TLS 1.2 client accepted");
            assert!(matches!(err, Error::PeerIncompatible(_)), "{mode}: {err:?}");
        }
    }

    #[test]
    fn preferred_server_accepts_classical_client() {
        let (mut s, _) = server(PqcMode::Preferred);
        let mut c = foreign_client(vec![aws_lc_rs::kx_group::X25519], TLS13_ONLY);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(group(&s), NamedGroup::X25519);
    }

    #[test]
    fn preferred_server_picks_hybrid_when_offered() {
        let (mut s, _) = server(PqcMode::Preferred);
        let cc = client_config(PqcMode::Required, ServerTrust::Insecure).unwrap();
        let mut c = client(cc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(group(&s), NamedGroup::X25519MLKEM768);
    }

    /// What older QuantaVirt pinned clients (and stock rustls/aws-lc-rs
    /// clients) offer: TLS 1.3 + 1.2, X25519MLKEM768 first, then classical.
    #[test]
    fn required_server_accepts_default_aws_lc_rs_client() {
        let (mut s, _) = server(PqcMode::Required);
        let mut c = foreign_client(
            aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
            rustls::DEFAULT_VERSIONS,
        );
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(group(&s), NamedGroup::X25519MLKEM768);
    }

    /// reqwest's built-in rustls setup falls back to the ring provider,
    /// which has no hybrid group (its groups are simulated here with the
    /// aws-lc-rs implementations): such a client cannot reach a Required
    /// server. This is why QuantaVirt clients pass a preconfigured config.
    #[test]
    fn ring_provider_client_is_refused() {
        let (mut s, _) = server(PqcMode::Required);
        let ring_groups = vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
        let mut c = foreign_client(ring_groups, rustls::DEFAULT_VERSIONS);
        assert!(handshake(&mut c, &mut s).is_err());
    }

    #[test]
    fn roots_trust_validates_chain_and_name() {
        let (cert, key) = cert_and_key();
        let sc = server_config(PqcMode::Required, vec![cert.clone()], key).unwrap();
        let ok = client_config(
            PqcMode::Required,
            ServerTrust::Roots {
                extra: vec![cert],
                public_roots: false,
            },
        )
        .unwrap();
        let mut s = ServerConnection::new(Arc::new(sc.clone())).unwrap();
        handshake(&mut client(ok), &mut s).unwrap();

        // Only public roots: the self-signed certificate is not trusted.
        let public = client_config(
            PqcMode::Required,
            ServerTrust::Roots {
                extra: vec![],
                public_roots: true,
            },
        )
        .unwrap();
        let mut s = ServerConnection::new(Arc::new(sc)).unwrap();
        let err = handshake(&mut client(public), &mut s).expect_err("untrusted cert accepted");
        assert!(matches!(err, Error::InvalidCertificate(_)), "{err:?}");
    }

    #[test]
    fn empty_trust_is_an_error() {
        assert!(client_config(PqcMode::Required, ServerTrust::Pinned(vec![])).is_err());
        let none = ServerTrust::Roots {
            extra: vec![],
            public_roots: false,
        };
        assert!(client_config(PqcMode::Required, none).is_err());
        assert!(certs_from_pem(b"").is_err());
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = rcgen::CertificateParams::new(vec!["x".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();
        assert_eq!(certs_from_pem(pem.as_bytes()).unwrap().len(), 1);
    }
}
