// ===========================================================================
// QuantaCenter Host API
// File: tools/quantacenter/src/api/hosts.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::db::hosts::CreateHost;
use crate::db::pagination::PaginationParams;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", post(register_host).get(list_hosts))
        .route("/:id", get(get_host).delete(deregister_host))
        .route("/:id/maintenance", put(toggle_maintenance))
}

async fn register_host(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateHost>,
) -> Result<(StatusCode, Json<crate::db::hosts::Host>), (StatusCode, Json<ErrorResponse>)> {
    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_host_by_name(&req.name).await {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("Host '{}' already registered", req.name),
            }),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_host(&id, &req).await {
        Ok(host) => {
            let _ = state
                .db
                .insert_event("host", &id, "registered", Some(&req.address))
                .await;
            tracing::info!("Host registered: {} ({})", req.name, req.address);
            Ok((StatusCode::CREATED, Json(host)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to register host: {}", e),
            }),
        )),
    }
}

async fn list_hosts(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::hosts::Host>> {
    match state.db.list_hosts_paged(&page).await {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn get_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    match state.db.get_host(&id).await {
        Ok(host) => Ok(Json(host)),
        Err(_) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )),
    }
}

async fn deregister_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_host(&id).await {
        Ok(true) => {
            let _ = state
                .db
                .insert_event("host", &id, "deregistered", None)
                .await;
            tracing::info!("Host deregistered: {}", id);
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to deregister: {}", e),
            }),
        )),
    }
}

/// Heartbeat payload from Host Agent (POST /api/v1/hosts/heartbeat).
/// Auto-registers the host if not already known, or updates resources.
#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub node_name: String,
    pub address: String,
    #[serde(default)]
    pub vcpus_total: i64,
    #[serde(default)]
    pub vcpus_used: i64,
    #[serde(default)]
    pub memory_mb: i64,
    #[serde(default)]
    pub memory_used: i64,
    #[serde(default)]
    pub pqc_capable: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub vms_running: i64,
    #[serde(default)]
    pub uptime_secs: u64,
}

#[derive(Serialize)]
pub struct HeartbeatResponse {
    pub status: String,
    pub host_id: String,
}

/// Public heartbeat endpoint (no auth required — machine-to-machine).
pub async fn receive_heartbeat_public(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: authenticate the agent with the shared token before accepting a
    // heartbeat. Heartbeats can auto-register a host and change its stored
    // address, so an unauthenticated one is an SSRF / host-hijack vector.
    let expected = match &state.agent_token {
        Some(t) => t.as_bytes(),
        None => {
            tracing::error!("agent token not configured; rejecting heartbeat");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "server not configured for agent authentication".to_string(),
                }),
            ));
        }
    };
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.as_bytes())
        .unwrap_or(&[]);
    // Constant-time comparison.
    let authed = provided.len() == expected.len()
        && provided
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !authed {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "unauthorized".to_string(),
            }),
        ));
    }
    receive_heartbeat(state, body).await
}

async fn receive_heartbeat(
    State(state): State<Arc<AppState>>,
    Json(req): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, (StatusCode, Json<ErrorResponse>)> {
    // Check if host already exists by name
    let host_id = match state.db.get_host_by_name(&req.node_name).await {
        Ok(Some(host)) => {
            // Update existing host resources
            let _ = state
                .db
                .update_host_resources(
                    &host.id,
                    req.vcpus_total,
                    req.vcpus_used,
                    req.memory_mb,
                    req.memory_used,
                    req.pqc_capable,
                    req.version.as_deref(),
                )
                .await;
            // Also update address in case it changed
            let _ = state.db.update_host_address(&host.id, &req.address).await;
            tracing::debug!("Heartbeat from {} ({})", req.node_name, host.id);
            host.id
        }
        _ => {
            // Auto-register new host from heartbeat
            let id = uuid::Uuid::new_v4().to_string();
            let create_req = CreateHost {
                name: req.node_name.clone(),
                address: req.address.clone(),
                vcpus_total: Some(req.vcpus_total),
                memory_mb: Some(req.memory_mb),
                pqc_capable: Some(req.pqc_capable),
            };
            match state.db.insert_host(&id, &create_req).await {
                Ok(_host) => {
                    // Immediately update full resource info
                    let _ = state
                        .db
                        .update_host_resources(
                            &id,
                            req.vcpus_total,
                            req.vcpus_used,
                            req.memory_mb,
                            req.memory_used,
                            req.pqc_capable,
                            req.version.as_deref(),
                        )
                        .await;
                    let _ = state
                        .db
                        .insert_event(
                            "host",
                            &id,
                            "auto_registered",
                            Some(&format!("via heartbeat from {}", req.address)),
                        )
                        .await;
                    tracing::info!(
                        "Host auto-registered via heartbeat: {} ({})",
                        req.node_name,
                        id
                    );
                    id
                }
                Err(e) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: format!("Failed to auto-register host: {}", e),
                        }),
                    ));
                }
            }
        }
    };

    Ok(Json(HeartbeatResponse {
        status: "ok".to_string(),
        host_id,
    }))
}

#[derive(Deserialize)]
pub struct MaintenanceRequest {
    pub enable: bool,
}

async fn toggle_maintenance(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<MaintenanceRequest>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    let new_state = if req.enable { "maintenance" } else { "online" };
    match state.db.update_host_state(&id, new_state).await {
        Ok(()) => {
            let action = if req.enable {
                "entered_maintenance"
            } else {
                "exited_maintenance"
            };
            let _ = state.db.insert_event("host", &id, action, None).await;
            match state.db.get_host(&id).await {
                Ok(host) => Ok(Json(host)),
                Err(_) => Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: format!("Host '{}' not found", id),
                    }),
                )),
            }
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to update state: {}", e),
            }),
        )),
    }
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}
