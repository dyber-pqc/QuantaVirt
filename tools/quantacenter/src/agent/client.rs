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
//   * uses a host's own agent token and TLS pin (hosts.agent_token /
//     hosts.tls_pin, set with PUT /api/v1/hosts/:id/agent-credentials) for
//     requests to that host's address, chosen by the URL's origin. A host
//     with a pin is trusted by that certificate fingerprint alone; a pin
//     that does not parse makes every request to that host fail.

use crate::config::AgentConfig;
use crate::db::hosts::HostAgentCredentials;
use quantavirt_tls::ServerTrust;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// `scheme://host:port` of an agent URL, the key for per-host credentials.
pub fn agent_origin(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url.trim()).ok()?;
    let origin = u.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// Credentials for one host, as used on the wire.
#[derive(Clone)]
struct HostEntry {
    token: Option<String>,
    pin: Option<String>,
    /// Client trusting only `pin`, when there is one.
    client: Option<reqwest::Client>,
    /// A pin is set but no client for it could be built: refuse requests
    /// rather than use the unpinned client.
    blocked: bool,
}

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
    timeout: Duration,
    hosts: Arc<RwLock<HashMap<String, HostEntry>>>,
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
        // https only: every request carries an agent token.
        let builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .https_only(true)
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

        Ok(Self {
            client,
            token,
            timeout: Duration::from_secs(cfg.timeout_secs),
            hosts: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Client trusting exactly the certificate with fingerprint `pin`. A pin
    /// that does not parse gives a client that trusts nothing.
    fn pinned_client(&self, pin: &str) -> Option<reqwest::Client> {
        let fps = match quantavirt_tls::parse_fingerprint(pin) {
            Ok(fp) => vec![fp],
            Err(e) => {
                tracing::error!("host-agent TLS pin {pin:?}: {e}; requests to that host will fail");
                Vec::new()
            }
        };
        let tls = quantavirt_tls::pqc::client_config(
            quantavirt_tls::PqcMode::Required,
            ServerTrust::Pinned(fps),
        )
        .map_err(|e| tracing::error!("pinned host-agent TLS config: {e}"))
        .ok()?;
        reqwest::Client::builder()
            .timeout(self.timeout)
            .https_only(true)
            .use_preconfigured_tls(tls)
            .build()
            .map_err(|e| tracing::error!("pinned host-agent client: {e}"))
            .ok()
    }

    /// Replace the per-host credentials (from the hosts table). Clients for
    /// unchanged pins are kept.
    pub fn sync_hosts(&self, creds: &[HostAgentCredentials]) {
        let old = self.hosts.read().map(|m| m.clone()).unwrap_or_default();
        let mut next = HashMap::new();
        for c in creds {
            let Some(origin) = agent_origin(&c.address) else {
                tracing::warn!(
                    "host address {:?} is not a URL; its credentials are unused",
                    c.address
                );
                continue;
            };
            let client = match (&c.tls_pin, old.get(&origin)) {
                (None, _) => None,
                (Some(pin), Some(e)) if e.pin.as_deref() == Some(pin.as_str()) && !e.blocked => {
                    e.client.clone()
                }
                (Some(pin), _) => self.pinned_client(pin),
            };
            next.insert(
                origin,
                HostEntry {
                    token: c.agent_token.clone(),
                    pin: c.tls_pin.clone(),
                    blocked: c.tls_pin.is_some() && client.is_none(),
                    client,
                },
            );
        }
        if let Ok(mut m) = self.hosts.write() {
            *m = next;
        }
    }

    /// Load per-host credentials from the database.
    pub async fn refresh_hosts(&self, db: &crate::db::Database) {
        match db.list_host_agent_credentials().await {
            Ok(creds) => self.sync_hosts(&creds),
            Err(e) => tracing::warn!("could not load per-host agent credentials: {e:#}"),
        }
    }

    /// Client and token for a request to `url`; `None` = refuse it.
    fn route(&self, url: &str) -> Option<(reqwest::Client, Option<String>)> {
        let entry = agent_origin(url).and_then(|o| self.hosts.read().ok()?.get(&o).cloned());
        match entry {
            Some(e) if e.blocked => None,
            Some(e) => Some((
                e.client.unwrap_or_else(|| self.client.clone()),
                e.token.or_else(|| self.token.clone()),
            )),
            None => Some((self.client.clone(), self.token.clone())),
        }
    }

    fn request(&self, method: reqwest::Method, url: impl AsRef<str>) -> reqwest::RequestBuilder {
        let url = url.as_ref();
        let Some((client, token)) = self.route(url) else {
            // A URL reqwest refuses: send() fails without connecting.
            return self
                .client
                .request(method, "blocked:host-agent-tls-pin-unusable");
        };
        let rb = client.request(method, url);
        match token {
            Some(t) => rb.bearer_auth(t),
            None => rb,
        }
    }

    pub fn get(&self, url: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::GET, url)
    }

    pub fn post(&self, url: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::POST, url)
    }

    pub fn put(&self, url: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::PUT, url)
    }

    pub fn delete(&self, url: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::DELETE, url)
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

    fn creds(address: &str, token: Option<&str>, pin: Option<&str>) -> HostAgentCredentials {
        HostAgentCredentials {
            address: address.into(),
            agent_token: token.map(Into::into),
            tls_pin: pin.map(Into::into),
        }
    }

    #[tokio::test]
    async fn token_is_never_sent_over_plain_http() {
        // A listener that would see the request if one were sent.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let http = AgentHttp::new(&AgentConfig {
            token: Some("secret".into()),
            ..insecure()
        })
        .unwrap();
        let err = http
            .get(format!("http://127.0.0.1:{port}/health"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_builder(), "unexpected error: {err:?}");
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "client connected over plain http");
    }

    #[test]
    fn origin_ignores_path_and_default_port() {
        assert_eq!(
            agent_origin("https://node-1:8443/api/v1/x").as_deref(),
            Some("https://node-1:8443")
        );
        assert_eq!(
            agent_origin("https://node-1:443/").as_deref(),
            Some("https://node-1")
        );
        assert_eq!(agent_origin("not a url"), None);
    }

    #[test]
    fn per_host_token_only_for_that_host() {
        let cfg = AgentConfig {
            token: Some("shared".into()),
            ..AgentConfig::default()
        };
        let http = AgentHttp::new(&cfg).unwrap();
        http.sync_hosts(&[creds("https://node-1:8443", Some("own-token"), None)]);
        assert_eq!(
            http.route("https://node-1:8443/api/v1/vms")
                .unwrap()
                .1
                .as_deref(),
            Some("own-token")
        );
        assert_eq!(
            http.route("https://node-2:8443/api/v1/vms")
                .unwrap()
                .1
                .as_deref(),
            Some("shared")
        );
        // Cleared again: back to the shared token.
        http.sync_hosts(&[]);
        assert_eq!(
            http.route("https://node-1:8443/").unwrap().1.as_deref(),
            Some("shared")
        );
    }

    #[tokio::test]
    async fn pinned_host_is_trusted_by_fingerprint_only() {
        let (port, pem) = required_server().await;
        let fp = quantavirt_tls::fingerprint_pem(&pem).unwrap();
        let address = format!("https://127.0.0.1:{port}");
        // The default client checks CA roots, which a self-signed agent
        // certificate does not pass.
        let http = AgentHttp::new(&AgentConfig {
            timeout_secs: 5,
            ..AgentConfig::default()
        })
        .unwrap();
        assert!(http.get(format!("{address}/health")).send().await.is_err());

        // Pinned to its fingerprint: accepted.
        let pin = quantavirt_tls::format_fingerprint(&fp);
        http.sync_hosts(&[creds(&address, None, Some(&pin))]);
        let body = http
            .get(format!("{address}/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(body.contains("MLKEM"), "{body}");

        // Pinned to another certificate: refused.
        let mut other = fp;
        other[0] ^= 1;
        http.sync_hosts(&[creds(
            &address,
            None,
            Some(&quantavirt_tls::format_fingerprint(&other)),
        )]);
        assert!(http.get(format!("{address}/health")).send().await.is_err());

        // A pin that does not parse fails closed, never unpinned.
        let insecure_http = AgentHttp::new(&insecure()).unwrap();
        assert!(insecure_http
            .get(format!("{address}/health"))
            .send()
            .await
            .is_ok());
        insecure_http.sync_hosts(&[creds(&address, None, Some("not-a-pin"))]);
        assert!(insecure_http
            .get(format!("{address}/health"))
            .send()
            .await
            .is_err());
    }
}
