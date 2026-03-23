// ===========================================================================
// QuantaCenter Network API (proxy to per-host)
// File: tools/quantacenter/src/api/networks.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Network management endpoints. These proxy to per-host REST APIs.
// CRUD operations forward to host agents while maintaining local SDN DB state.

use super::AppState;
use crate::api::hosts::ErrorResponse;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize)]
pub struct NetworkSummary {
    pub hosts_with_networking: i64,
    pub total_networks: i64,
    pub message: String,
}

#[derive(Deserialize)]
pub struct CreateNetworkRequest {
    pub name: String,
    pub vni: i64,
    pub subnet: String,
    pub gateway: Option<String>,
    pub dhcp_start: Option<String>,
    pub dhcp_end: Option<String>,
    /// Target host to provision the network on.
    pub host_id: Option<String>,
}

#[derive(Deserialize)]
pub struct AttachNetworkRequest {
    pub vm_id: String,
    pub host_id: String,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/summary", get(network_summary))
        .route("/", post(create_network).get(list_networks))
        .route("/:id", get(get_network).delete(delete_network))
        .route("/:id/attach", post(attach_network))
        .route("/:id/detach", post(detach_network))
}

// ---------------------------------------------------------------------------
// GET /api/v1/networks/summary — cluster-wide summary
// ---------------------------------------------------------------------------

async fn network_summary(State(state): State<Arc<AppState>>) -> Json<NetworkSummary> {
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let online = hosts.iter().filter(|h| h.state == "online").count() as i64;
    let total = state.db.list_sdn_networks().await.map_or(0, |n| n.len()) as i64;
    Json(NetworkSummary {
        hosts_with_networking: online,
        total_networks: total,
        message: "Network operations proxied to per-host REST API".into(),
    })
}

// ---------------------------------------------------------------------------
// GET /api/v1/networks — list all networks
// ---------------------------------------------------------------------------

async fn list_networks(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let networks = state.db.list_sdn_networks().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to list networks: {}", e),
            }),
        )
    })?;
    Ok(Json(serde_json::json!({
        "count": networks.len(),
        "networks": networks,
    })))
}

// ---------------------------------------------------------------------------
// GET /api/v1/networks/:id — get network details
// ---------------------------------------------------------------------------

async fn get_network(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let network = state.db.get_sdn_network(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Network '{}' not found", id),
            }),
        )
    })?;
    Ok(Json(serde_json::to_value(network).unwrap_or_default()))
}

// ---------------------------------------------------------------------------
// POST /api/v1/networks — create network + proxy to host agent
// ---------------------------------------------------------------------------

async fn create_network(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateNetworkRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let network = state
        .db
        .insert_sdn_network(
            &req.name,
            req.vni,
            &req.subnet,
            req.gateway.as_deref(),
            req.dhcp_start.as_deref(),
            req.dhcp_end.as_deref(),
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create network: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("network", &network.id, "created", Some(&req.name))
        .await;

    // Proxy network creation to host agent
    if let Some(ref host_id) = req.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();
            let url = format!("{}/api/v1/networks", host.address);
            let body = serde_json::json!({
                "id": network.id,
                "name": network.name,
                "vni": network.vni,
                "subnet": network.subnet,
                "gateway": network.gateway,
                "dhcp_start": network.dhcp_start,
                "dhcp_end": network.dhcp_end,
                "mtu": network.mtu,
                "pqc_encrypted": network.pqc_encrypted,
            });
            match client.post(&url).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("Network {} provisioned on host {}", network.id, host.name);
                }
                _ => {
                    tracing::warn!(
                        "Failed to provision network {} on host (DB record created)",
                        network.id
                    );
                }
            }
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(network).unwrap_or_default()),
    ))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/networks/:id — delete network + proxy to host agents
// ---------------------------------------------------------------------------

async fn delete_network(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    // Fetch network before deletion for host proxy
    let network = state.db.get_sdn_network(&id).await.ok();

    let deleted = state.db.delete_sdn_network(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete network: {}", e),
            }),
        )
    })?;

    if !deleted {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Network '{}' not found", id),
            }),
        ));
    }

    let _ = state.db.insert_event("network", &id, "deleted", None).await;

    // Proxy deletion to all online hosts (network may span multiple hosts)
    if network.is_some() {
        let hosts = state.db.list_hosts().await.unwrap_or_default();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        for host in hosts.iter().filter(|h| h.state == "online") {
            let url = format!("{}/api/v1/networks/{}", host.address, id);
            match client.delete(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("Network {} deleted on host {}", id, host.name);
                }
                _ => {
                    tracing::warn!(
                        "Failed to delete network {} on host {} (DB record removed)",
                        id,
                        host.name
                    );
                }
            }
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// POST /api/v1/networks/:id/attach — attach VM to network via host agent
// ---------------------------------------------------------------------------

async fn attach_network(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AttachNetworkRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // Verify network exists
    let _network = state.db.get_sdn_network(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Network '{}' not found", id),
            }),
        )
    })?;

    // Proxy attach to host agent
    if let Ok(host) = state.db.get_host(&req.host_id).await {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        let url = format!("{}/api/v1/networks/{}/attach", host.address, id);
        let body = serde_json::json!({ "vm_id": req.vm_id });
        match client.post(&url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => {
                tracing::info!(
                    "VM {} attached to network {} on host {}",
                    req.vm_id,
                    id,
                    host.name
                );
            }
            _ => {
                tracing::warn!(
                    "Failed to attach VM {} to network {} on host",
                    req.vm_id,
                    id
                );
            }
        }
    }

    let _ = state
        .db
        .insert_event(
            "network",
            &id,
            "vm_attached",
            Some(&format!("vm={}", req.vm_id)),
        )
        .await;

    Ok(Json(serde_json::json!({
        "network_id": id,
        "vm_id": req.vm_id,
        "status": "attached",
    })))
}

// ---------------------------------------------------------------------------
// POST /api/v1/networks/:id/detach — detach VM from network via host agent
// ---------------------------------------------------------------------------

async fn detach_network(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AttachNetworkRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // Verify network exists
    let _network = state.db.get_sdn_network(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Network '{}' not found", id),
            }),
        )
    })?;

    // Proxy detach to host agent
    if let Ok(host) = state.db.get_host(&req.host_id).await {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        let url = format!("{}/api/v1/networks/{}/detach", host.address, id);
        let body = serde_json::json!({ "vm_id": req.vm_id });
        match client.post(&url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => {
                tracing::info!(
                    "VM {} detached from network {} on host {}",
                    req.vm_id,
                    id,
                    host.name
                );
            }
            _ => {
                tracing::warn!(
                    "Failed to detach VM {} from network {} on host",
                    req.vm_id,
                    id
                );
            }
        }
    }

    let _ = state
        .db
        .insert_event(
            "network",
            &id,
            "vm_detached",
            Some(&format!("vm={}", req.vm_id)),
        )
        .await;

    Ok(Json(serde_json::json!({
        "network_id": id,
        "vm_id": req.vm_id,
        "status": "detached",
    })))
}
