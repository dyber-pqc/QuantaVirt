// ===========================================================================
// QuantaCenter Host Poller
// File: tools/quantacenter/src/agent/poller.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use crate::config::PollerConfig;
use crate::db::Database;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct HostHealthResponse {
    #[serde(default)]
    vcpus_total: i64,
    #[serde(default)]
    vcpus_used: i64,
    #[serde(default)]
    memory_mb: i64,
    #[serde(default)]
    memory_used: i64,
    #[serde(default)]
    pqc_capable: bool,
    version: Option<String>,
}

/// Poll all registered hosts for health status.
pub async fn poll_all_hosts(
    db: &Database,
    _config: &PollerConfig,
    agent: &super::client::AgentHttp,
) {
    // Pick up per-host agent credentials and address changes.
    agent.refresh_hosts(db).await;
    let hosts = match db.list_hosts().await {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("Failed to list hosts for polling: {}", e);
            return;
        }
    };

    for host in &hosts {
        if host.state == "maintenance" {
            continue; // Don't poll hosts in maintenance
        }

        let url = format!("{}/api/v1/system/health", host.address);
        match agent.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(health) = resp.json::<HostHealthResponse>().await {
                    let _ = db
                        .update_host_resources(
                            &host.id,
                            health.vcpus_total,
                            health.vcpus_used,
                            health.memory_mb,
                            health.memory_used,
                            health.pqc_capable,
                            health.version.as_deref(),
                        )
                        .await;
                    tracing::debug!("Polled host {} — online", host.name);
                }
            }
            Ok(resp) => {
                // Only mark offline if host was previously reachable (has last_seen).
                // Freshly registered hosts without a successful check-in keep their state.
                if host.last_seen.is_some() {
                    tracing::warn!(
                        "Host {} returned status {}, marking offline",
                        host.name,
                        resp.status()
                    );
                    let _ = db
                        .cas_host_state(&host.id, &["online", "registering"], "offline")
                        .await;
                } else {
                    tracing::debug!(
                        "Host {} returned {} (never polled, keeping state)",
                        host.name,
                        resp.status()
                    );
                }
            }
            Err(e) => {
                if host.last_seen.is_some() {
                    tracing::warn!("Host {} unreachable: {}, marking offline", host.name, e);
                    let _ = db
                        .cas_host_state(&host.id, &["online", "registering"], "offline")
                        .await;
                } else {
                    tracing::debug!(
                        "Host {} unreachable (never polled, keeping state): {}",
                        host.name,
                        e
                    );
                }
            }
        }
    }
}
