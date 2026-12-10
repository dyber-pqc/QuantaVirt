// ===========================================================================
// QuantaVirt — hybrid post-quantum mutual TLS between host agents
// File: tools/quantavirt-tls/src/hybrid.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Agent-to-agent channels (live migration) carry guest memory, so they use a
// stricter profile than the API listeners:
//
//   * TLS 1.3 only, and the only key-exchange group offered or accepted is
//     X25519MLKEM768 (hybrid ML-KEM-768 + X25519). There is no classical
//     fallback: a peer that cannot do the hybrid group fails the handshake.
//   * Both sides authenticate with their agent certificate (the same one the
//     agent serves its API with), and each side accepts only the peer
//     certificate fingerprints it was told to expect — the same pinning model
//     as `pinned_client_config`, applied in both directions.

use crate::{fingerprint_der, Fingerprint, PinMismatch, PinnedVerifier};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, CommonState, DigitallySignedStruct, DistinguishedName, Error, NamedGroup,
    SignatureScheme,
};
use std::sync::Arc;

/// The only key-exchange group agent-to-agent channels use.
pub const REQUIRED_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Name used in logs and API responses for [`REQUIRED_GROUP`].
pub const REQUIRED_GROUP_NAME: &str = "X25519MLKEM768";

/// Server name the client sends. Names are not checked (the peer is
/// identified by its pinned certificate), so this is only an SNI label.
pub const PEER_SERVER_NAME: &str = "quantavirt-agent";

/// aws-lc-rs provider restricted to the hybrid ML-KEM group.
pub fn hybrid_only_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// An agent's certificate chain and private key.
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    fingerprint: Fingerprint,
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
            fingerprint: self.fingerprint,
        }
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &crate::format_fingerprint(&self.fingerprint))
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Parse a PEM certificate chain (leaf first) and PEM private key.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let chain = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("cannot parse certificate PEM: {e}"))?;
        let leaf = chain
            .first()
            .ok_or_else(|| "certificate PEM contains no certificate".to_string())?;
        let fingerprint = fingerprint_der(leaf.as_ref());
        let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
            .map_err(|e| format!("cannot parse private key PEM: {e}"))?
            .ok_or_else(|| "private key PEM contains no private key".to_string())?;
        Ok(Self {
            chain,
            key,
            fingerprint,
        })
    }

    /// SHA-256 fingerprint of the leaf certificate: what peers pin.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }
}

/// Accepts exactly the pinned client certificates. Client authentication is
/// mandatory; the handshake signature is verified as usual.
#[derive(Debug)]
struct PinnedClientVerifier {
    pins: Vec<Fingerprint>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let fp = fingerprint_der(end_entity.as_ref());
        if self.pins.contains(&fp) {
            Ok(ClientCertVerified::assertion())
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

/// Server side of an agent-to-agent channel: presents `identity`, requires a
/// client certificate whose fingerprint is in `client_pins`, and negotiates
/// only X25519MLKEM768 over TLS 1.3.
pub fn mutual_server_config(
    identity: &Identity,
    client_pins: Vec<Fingerprint>,
) -> Result<rustls::ServerConfig, String> {
    if client_pins.is_empty() {
        return Err("no peer certificate fingerprints to pin".into());
    }
    let provider = hybrid_only_provider();
    rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(Arc::new(PinnedClientVerifier {
            pins: client_pins,
            provider,
        }))
        .with_single_cert(identity.chain.clone(), identity.key.clone_key())
        .map_err(|e| format!("agent certificate/key rejected: {e}"))
}

/// Client side of an agent-to-agent channel: presents `identity`, accepts
/// only a server certificate whose fingerprint is in `server_pins`, and
/// offers only X25519MLKEM768 over TLS 1.3.
pub fn mutual_client_config(
    identity: &Identity,
    server_pins: Vec<Fingerprint>,
) -> Result<rustls::ClientConfig, String> {
    if server_pins.is_empty() {
        return Err("no peer certificate fingerprints to pin".into());
    }
    let provider = hybrid_only_provider();
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
            pins: server_pins,
            provider,
        }))
        .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())
        .map_err(|e| format!("agent certificate/key rejected: {e}"))
}

/// The server name to pass to the client connector.
pub fn peer_server_name() -> ServerName<'static> {
    ServerName::try_from(PEER_SERVER_NAME).expect("static DNS name")
}

/// Check a completed handshake: the negotiated group must be the hybrid
/// ML-KEM group. The configs above cannot negotiate anything else; this is
/// a second, independent check so a future config change cannot silently
/// downgrade the channel. Returns the group's name for logging.
pub fn require_hybrid(conn: &CommonState) -> Result<&'static str, String> {
    match conn.negotiated_key_exchange_group().map(|g| g.name()) {
        Some(REQUIRED_GROUP) => Ok(REQUIRED_GROUP_NAME),
        Some(other) => Err(format!(
            "peer negotiated key exchange {other:?}, not the required hybrid \
             post-quantum group {REQUIRED_GROUP_NAME}; refusing the connection"
        )),
        None => Err("handshake did not complete a key exchange".into()),
    }
}

/// Fingerprint of the certificate the peer authenticated with.
pub fn peer_fingerprint(conn: &CommonState) -> Option<Fingerprint> {
    conn.peer_certificates()
        .and_then(|c| c.first())
        .map(|c| fingerprint_der(c.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};

    fn identity() -> Identity {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Identity::from_pem(&cert.pem(), &key.serialize_pem()).unwrap()
    }

    /// Run a handshake in memory. Returns the first error either side hits.
    fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), Error> {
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

    fn pair(
        client_id: &Identity,
        client_pins: Vec<Fingerprint>,
        server_id: &Identity,
        server_pins: Vec<Fingerprint>,
    ) -> (ClientConnection, ServerConnection) {
        let cc = mutual_client_config(client_id, client_pins).unwrap();
        let sc = mutual_server_config(server_id, server_pins).unwrap();
        (
            ClientConnection::new(Arc::new(cc), peer_server_name()).unwrap(),
            ServerConnection::new(Arc::new(sc)).unwrap(),
        )
    }

    #[test]
    fn provider_offers_only_the_hybrid_group() {
        let p = hybrid_only_provider();
        let names: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, vec![REQUIRED_GROUP]);
    }

    #[test]
    fn mutual_handshake_negotiates_hybrid_group() {
        let (a, b) = (identity(), identity());
        let (mut c, mut s) = pair(&a, vec![b.fingerprint()], &b, vec![a.fingerprint()]);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(require_hybrid(&c).unwrap(), REQUIRED_GROUP_NAME);
        assert_eq!(require_hybrid(&s).unwrap(), REQUIRED_GROUP_NAME);
        assert_eq!(peer_fingerprint(&s), Some(a.fingerprint()));
        assert_eq!(peer_fingerprint(&c), Some(b.fingerprint()));
    }

    #[test]
    fn server_refuses_unpinned_client() {
        let (a, b, stranger) = (identity(), identity(), identity());
        // Client trusts the server, but the server expects `a`, not `stranger`.
        let (mut c, mut s) = pair(&stranger, vec![b.fingerprint()], &b, vec![a.fingerprint()]);
        let err = handshake(&mut c, &mut s).expect_err("unpinned client accepted");
        assert!(
            err.to_string()
                .contains(&crate::format_fingerprint(&stranger.fingerprint())),
            "{err}"
        );
    }

    #[test]
    fn client_refuses_unpinned_server() {
        let (a, b, stranger) = (identity(), identity(), identity());
        let (mut c, mut s) = pair(&a, vec![b.fingerprint()], &stranger, vec![a.fingerprint()]);
        let err = handshake(&mut c, &mut s).expect_err("unpinned server accepted");
        assert!(err.to_string().contains("pinned"), "{err}");
    }

    #[test]
    fn classical_only_client_is_refused() {
        let (a, b) = (identity(), identity());
        // A client that only offers X25519 (no ML-KEM), with valid certs.
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let classical = Arc::new(classical);
        let cc = rustls::ClientConfig::builder_with_provider(classical.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                pins: vec![b.fingerprint()],
                provider: classical,
            }))
            .with_client_auth_cert(a.chain.clone(), a.key.clone_key())
            .unwrap();
        let sc = mutual_server_config(&b, vec![a.fingerprint()]).unwrap();
        let mut c = ClientConnection::new(Arc::new(cc), peer_server_name()).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc)).unwrap();
        let err = handshake(&mut c, &mut s).expect_err("classical-only client accepted");
        assert!(
            matches!(err, Error::PeerIncompatible(_)),
            "unexpected error {err:?}"
        );
    }

    #[test]
    fn empty_pins_are_rejected() {
        let a = identity();
        assert!(mutual_server_config(&a, vec![]).is_err());
        assert!(mutual_client_config(&a, vec![]).is_err());
    }

    #[test]
    fn identity_parse_errors() {
        assert!(Identity::from_pem("", "").is_err());
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["x".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(Identity::from_pem(&cert.pem(), "").is_err());
    }
}
