// ===========================================================================
// QuantaCenter — Shared Host-Agent HTTP Client
// File: tools/quantacenter/src/agent/client.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// A single, shared HTTP client for all QuantaCenter -> host-agent calls. It:
//   * attaches the shared agent bearer token (Authorization: Bearer <token>),
//     which the agent now requires on every /api/v1 request, and
//   * performs proper TLS certificate verification by default, replacing the
//     scattered `danger_accept_invalid_certs(true)` calls. Verification can be
//     pinned to a CA (agent.ca_cert) or, for bootstrap only, explicitly
//     disabled via agent.insecure_skip_verify (logged loudly), and
//   * always uses TLS 1.3 with the X25519MLKEM768 hybrid key exchange
//     required (quantavirt_tls::pqc), in every verification mode. The rustls
//     config is passed to reqwest preconfigured: reqwest's own rustls setup
//     would use the ring provider, which has no ML-KEM.

use crate::config::AgentConfig;
use quantavirt_tls::ServerTrust;
use std::time::Duration;

/// How agent certificates are checked: the configured CA (plus the public
/// roots, as before), else nothing if insecure_skip_verify, else the
/// public roots.
fn agent_trust(cfg: &AgentConfig) -> ServerTrust {
    if let Some(ca) = &cfg.ca_cert {
        let loaded = std::fs::read(ca)
            .map_err(|e| format!("unreadable: {e}"))
            .and_then(|pem| quantavirt_tls::pqc::certs_from_pem(&pem));
        match loaded {
            Ok(extra) => {
                return ServerTrust::Roots {
                    extra,
                    public_roots: true,
                }
            }
            Err(e) => tracing::error!(
                "agent CA cert {}: {}; falling back to default verification",
                ca.display(),
                e
            ),
        }
    } else if cfg.insecure_skip_verify {
        tracing::warn!(
            "host-agent TLS verification is DISABLED (agent.insecure_skip_verify=true) — \
             this is insecure and must not be used in production"
        );
        return ServerTrust::Insecure;
    }
    ServerTrust::Roots {
        extra: Vec::new(),
        public_roots: true,
    }
}

/// Shared, cheaply-cloneable client for talking to host agents.
#[derive(Clone)]
pub struct AgentHttp {
    client: reqwest::Client,
    token: Option<String>,
}

impl AgentHttp {
    /// Build the client from the agent configuration. Every connection is
    /// TLS 1.3 with the hybrid X25519MLKEM768 key exchange required,
    /// whichever certificate check is configured; agents that cannot do it
    /// fail the handshake.
    pub fn new(cfg: &AgentConfig) -> anyhow::Result<Self> {
        let trust = agent_trust(cfg);
        let tls = quantavirt_tls::pqc::client_config(quantavirt_tls::PqcMode::Required, trust)
            .map_err(|e| anyhow::anyhow!("host-agent TLS config: {e}"))?;
        tracing::info!(
            "Host-agent client TLS: {}",
            quantavirt_tls::PqcMode::Required.describe()
        );
        let builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .use_preconfigured_tls(tls);

        let token = cfg
            .token
            .clone()
            .or_else(|| std::env::var("QUANTAVIRT_AGENT_TOKEN").ok())
            .filter(|t| !t.is_empty());

        if token.is_none() {
            tracing::warn!(
                "no host-agent token configured (agent.token / QUANTAVIRT_AGENT_TOKEN); \
                 authenticated agents will reject QuantaCenter's requests with 401"
            );
        }

        // No fallback to a default client: it would not enforce the policy.
        let client = builder
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build host-agent HTTP client: {e}"))?;

        Ok(Self { client, token })
    }

    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.token {
            Some(t) => rb.bearer_auth(t),
            None => rb,
        }
    }

    pub fn get(&self, url: impl reqwest::IntoUrl) -> reqwest::RequestBuilder {
        self.auth(self.client.get(url))
    }

    pub fn post(&self, url: impl reqwest::IntoUrl) -> reqwest::RequestBuilder {
        self.auth(self.client.post(url))
    }

    pub fn put(&self, url: impl reqwest::IntoUrl) -> reqwest::RequestBuilder {
        self.auth(self.client.put(url))
    }

    pub fn delete(&self, url: impl reqwest::IntoUrl) -> reqwest::RequestBuilder {
        self.auth(self.client.delete(url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cert_and_key() -> (String, CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        (cert.pem(), cert.der().clone(), der)
    }

    /// One-route HTTPS server whose response body is the negotiated group.
    async fn tls_server(config: rustls::ServerConfig) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let group = tls
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .map(|g| format!("{:?}", g.name()))
                        .unwrap_or_default();
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        group.len(),
                        group
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        port
    }

    async fn required_server() -> (u16, String) {
        let (pem, cert, key) = cert_and_key();
        let sc =
            quantavirt_tls::pqc::server_config(quantavirt_tls::PqcMode::Required, vec![cert], key)
                .unwrap();
        (tls_server(sc).await, pem)
    }

    fn insecure() -> AgentConfig {
        AgentConfig {
            insecure_skip_verify: true,
            timeout_secs: 5,
            ..AgentConfig::default()
        }
    }

    #[tokio::test]
    async fn agent_client_negotiates_hybrid_with_required_agent() {
        let (port, _) = required_server().await;
        let http = AgentHttp::new(&insecure()).unwrap();
        let body = http
            .get(format!("https://127.0.0.1:{port}/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "X25519MLKEM768");
    }

    #[tokio::test]
    async fn agent_client_with_ca_cert_verifies_and_uses_hybrid() {
        let (port, pem) = required_server().await;
        let dir = std::env::temp_dir().join(format!("qv-agent-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, pem).unwrap();
        let cfg = AgentConfig {
            ca_cert: Some(ca),
            timeout_secs: 5,
            ..AgentConfig::default()
        };
        let http = AgentHttp::new(&cfg).unwrap();
        let body = http
            .get(format!("https://localhost:{port}/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "X25519MLKEM768");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agent_client_refuses_classical_only_agent() {
        let (_, cert, key) = cert_and_key();
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let sc = rustls::ServerConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(quantavirt_tls::pqc::TLS13_ONLY)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let port = tls_server(sc).await;
        let http = AgentHttp::new(&insecure()).unwrap();
        let res = http
            .get(format!("https://127.0.0.1:{port}/health"))
            .send()
            .await;
        assert!(res.is_err(), "classical-only agent accepted: {res:?}");
    }

    /// reqwest's own rustls setup (what QuantaCenter <= 1.5.0 used for
    /// agents) falls back to the ring provider and offers no hybrid group,
    /// so it cannot reach an agent that requires one.
    #[tokio::test]
    async fn reqwest_builtin_tls_cannot_reach_required_agent() {
        let (port, _) = required_server().await;
        let old = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let res = old
            .get(format!("https://127.0.0.1:{port}/health"))
            .send()
            .await;
        assert!(res.is_err(), "ring-provider client accepted: {res:?}");
    }
}
