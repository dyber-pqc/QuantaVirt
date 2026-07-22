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
//     disabled via agent.insecure_skip_verify (logged loudly).

use crate::config::AgentConfig;
use std::time::Duration;

/// Shared, cheaply-cloneable client for talking to host agents.
#[derive(Clone)]
pub struct AgentHttp {
    client: reqwest::Client,
    token: Option<String>,
}

impl AgentHttp {
    /// Build the client from the agent configuration.
    pub fn new(cfg: &AgentConfig) -> Self {
        let mut builder =
            reqwest::Client::builder().timeout(Duration::from_secs(cfg.timeout_secs));

        if let Some(ca) = &cfg.ca_cert {
            match std::fs::read(ca) {
                Ok(pem) => match reqwest::Certificate::from_pem(&pem) {
                    Ok(cert) => {
                        builder = builder.add_root_certificate(cert);
                    }
                    Err(e) => tracing::error!(
                        "agent CA cert {} is not valid PEM: {}; falling back to default \
                         verification",
                        ca.display(),
                        e
                    ),
                },
                Err(e) => tracing::error!(
                    "agent CA cert {} unreadable: {}; falling back to default verification",
                    ca.display(),
                    e
                ),
            }
        } else if cfg.insecure_skip_verify {
            tracing::warn!(
                "host-agent TLS verification is DISABLED (agent.insecure_skip_verify=true) — \
                 this is insecure and must not be used in production"
            );
            builder = builder.danger_accept_invalid_certs(true);
        }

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

        let client = builder.build().unwrap_or_else(|e| {
            tracing::error!("failed to build host-agent HTTP client: {}", e);
            reqwest::Client::new()
        });

        Self { client, token }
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
