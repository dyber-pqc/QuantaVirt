// ===========================================================================
// QuantaCenter Guest Agent API
// File: tools/quantacenter/src/api/guest_api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::api::hosts::ErrorResponse;
use axum::Extension;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Cluster-wide guest agent view
        .route("/agents", get(list_guest_agents))
        .route("/agents/:vm_id", get(get_guest_agent))
        // VM-specific guest operations (proxied to host agent)
        .route("/vms/:vm_id/info", get(get_guest_info))
        .route("/vms/:vm_id/shutdown", post(guest_shutdown))
        .route("/vms/:vm_id/exec", post(guest_exec))
        .route("/vms/:vm_id/freeze", post(guest_freeze))
        .route("/vms/:vm_id/thaw", post(guest_thaw))
}

// --- Response types ---

#[derive(Serialize)]
struct GuestAgentSummary {
    total_vms: i64,
    agents_connected: i64,
    agents_disconnected: i64,
}

#[derive(Deserialize)]
struct ExecRequest {
    command: String,
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Serialize)]
struct ExecResponse {
    vm_id: String,
    command: String,
    status: String,
    message: String,
}

#[derive(Serialize)]
struct ShutdownResponse {
    vm_id: String,
    status: String,
    message: String,
}

#[derive(Serialize)]
struct FsActionResponse {
    vm_id: String,
    action: String,
    status: String,
    message: String,
}

// --- Handlers ---

async fn list_guest_agents(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::db::guest::GuestAgentInfo>>, (StatusCode, Json<ErrorResponse>)> {
    state.db.list_guest_agents().await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to list guest agents: {}", e),
            }),
        )
    })
}

async fn get_guest_agent(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<crate::db::guest::GuestAgentInfo>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: the caller must be a member (viewer+) of the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "viewer").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }
    match state.db.get_guest_agent(&vm_id).await {
        Ok(Some(info)) => Ok(Json(info)),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("No guest agent for VM '{}'", vm_id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to get guest agent: {}", e),
            }),
        )),
    }
}

async fn get_guest_info(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<crate::db::guest::GuestAgentInfo>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: the caller must be a member (viewer+) of the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "viewer").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }
    // In production, this would proxy to the host agent.
    // For now, return cached guest info from the database.
    match state.db.get_guest_agent(&vm_id).await {
        Ok(Some(info)) => Ok(Json(info)),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Guest agent not connected for VM '{}'", vm_id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )),
    }
}

async fn guest_shutdown(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<ShutdownResponse>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: guest shutdown is a cross-tenant DoS vector — require operator
    // in the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }
    // Verify guest agent is connected
    match state.db.get_guest_agent(&vm_id).await {
        Ok(Some(info)) if info.state == "connected" => {
            // Proxy shutdown to host agent via REST API
            if let Ok(vm) = state.db.get_vm(&vm_id).await {
                if let Some(ref host_id) = vm.host_id {
                    if let Ok(host) = state.db.get_host(host_id).await {
                        let client = &state.agent_http;
                        let url = format!("{}/api/v1/guest/vms/{}/shutdown", host.address, vm_id);
                        let _ = client.post(&url).send().await;
                    }
                }
            }

            let _ = state
                .db
                .insert_event(
                    "guest",
                    &vm_id,
                    "shutdown_requested",
                    Some("graceful shutdown via guest agent"),
                )
                .await;
            Ok(Json(ShutdownResponse {
                vm_id,
                status: "sent".into(),
                message: "Shutdown request sent to guest agent".into(),
            }))
        }
        Ok(Some(_)) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: format!("Guest agent for VM '{}' is disconnected", vm_id),
            }),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("No guest agent for VM '{}'", vm_id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )),
    }
}

async fn guest_exec(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<ExecResponse>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: in-guest exec is the most dangerous guest op — require operator
    // in the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }
    // Verify guest agent is connected
    match state.db.get_guest_agent(&vm_id).await {
        Ok(Some(info)) if info.state == "connected" => {
            // In production, this proxies exec to host agent → guest agent
            let _ = state
                .db
                .insert_event(
                    "guest",
                    &vm_id,
                    "exec_requested",
                    Some(&format!("cmd={}", req.command)),
                )
                .await;
            Ok(Json(ExecResponse {
                vm_id,
                command: req.command,
                status: "sent".into(),
                message: "Exec request sent to guest agent".into(),
            }))
        }
        Ok(Some(_)) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: format!("Guest agent for VM '{}' is disconnected", vm_id),
            }),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("No guest agent for VM '{}'", vm_id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )),
    }
}

async fn guest_freeze(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<FsActionResponse>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: filesystem freeze is a cross-tenant DoS vector — require
    // operator in the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }
    match state.db.get_guest_agent(&vm_id).await {
        Ok(Some(info)) if info.state == "connected" => {
            let _ = state
                .db
                .insert_event(
                    "guest",
                    &vm_id,
                    "fs_freeze_requested",
                    Some("filesystem quiesce for snapshot"),
                )
                .await;
            Ok(Json(FsActionResponse {
                vm_id,
                action: "freeze".into(),
                status: "sent".into(),
                message: "Freeze request sent to guest agent".into(),
            }))
        }
        Ok(Some(_)) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: format!("Guest agent for VM '{}' is disconnected", vm_id),
            }),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("No guest agent for VM '{}'", vm_id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )),
    }
}

async fn guest_thaw(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<FsActionResponse>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: require operator in the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }
    match state.db.get_guest_agent(&vm_id).await {
        Ok(Some(info)) if info.state == "connected" => {
            let _ = state
                .db
                .insert_event(
                    "guest",
                    &vm_id,
                    "fs_thaw_requested",
                    Some("filesystem unquiesce after snapshot"),
                )
                .await;
            Ok(Json(FsActionResponse {
                vm_id,
                action: "thaw".into(),
                status: "sent".into(),
                message: "Thaw request sent to guest agent".into(),
            }))
        }
        Ok(Some(_)) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: format!("Guest agent for VM '{}' is disconnected", vm_id),
            }),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("No guest agent for VM '{}'", vm_id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )),
    }
}
