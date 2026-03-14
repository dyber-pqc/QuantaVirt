// ===========================================================================
// QuantaVirt Host Agent — Guest Agent API Endpoints
// File: tools/quantavirt-agent/src/guest/api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// HTTP endpoints for guest agent operations on this host.
// These are called by QuantaCenter (or directly) to interact with guest
// agents running inside VMs.

use super::bridge::{GuestBridge, GuestExecRequest, GuestExecResponse, GuestInfo, ShutdownMode};
use super::registry::{GuestAgentStatus, GuestAgentSummary};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Error response for guest API.
#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

/// Shutdown request body.
#[derive(Deserialize)]
struct ShutdownRequest {
    #[serde(default = "default_shutdown_mode")]
    mode: String,
}

fn default_shutdown_mode() -> String {
    "graceful".to_string()
}

/// Response for shutdown/freeze/thaw operations.
#[derive(Serialize)]
struct OperationResponse {
    vm_id: String,
    status: String,
    message: String,
}

/// Build guest agent routes.
/// These are nested under /api/v1/guest/ in the host agent router.
pub fn routes() -> Router<Arc<GuestBridge>> {
    Router::new()
        .route("/status", get(guest_summary))
        .route("/agents", get(list_agents))
        .route("/agents/:vm_id", get(get_agent))
        .route("/vms/:vm_id/info", get(get_guest_info))
        .route("/vms/:vm_id/shutdown", post(guest_shutdown))
        .route("/vms/:vm_id/exec", post(guest_exec))
        .route("/vms/:vm_id/freeze", post(guest_freeze))
        .route("/vms/:vm_id/thaw", post(guest_thaw))
}

/// GET /api/v1/guest/status — Summary of all guest agents on this host.
async fn guest_summary(
    State(bridge): State<Arc<GuestBridge>>,
) -> Json<GuestAgentSummary> {
    Json(bridge.registry().summary())
}

/// GET /api/v1/guest/agents — List all guest agents.
async fn list_agents(
    State(bridge): State<Arc<GuestBridge>>,
) -> Json<Vec<GuestAgentStatus>> {
    Json(bridge.registry().list_agents())
}

/// GET /api/v1/guest/agents/:vm_id — Get a specific guest agent's status.
async fn get_agent(
    State(bridge): State<Arc<GuestBridge>>,
    Path(vm_id): Path<String>,
) -> Result<Json<GuestAgentStatus>, (StatusCode, Json<ErrorResponse>)> {
    bridge
        .registry()
        .get_agent(&vm_id)
        .map(Json)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: format!("No guest agent for VM '{}'", vm_id),
                }),
            )
        })
}

/// GET /api/v1/guest/vms/:vm_id/info — Get guest info via the bridge.
async fn get_guest_info(
    State(bridge): State<Arc<GuestBridge>>,
    Path(vm_id): Path<String>,
) -> Result<Json<GuestInfo>, (StatusCode, Json<ErrorResponse>)> {
    bridge.ping(&vm_id).await.map(Json).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse { error: e }),
        )
    })
}

/// POST /api/v1/guest/vms/:vm_id/shutdown — Request clean shutdown.
async fn guest_shutdown(
    State(bridge): State<Arc<GuestBridge>>,
    Path(vm_id): Path<String>,
    Json(req): Json<ShutdownRequest>,
) -> Result<Json<OperationResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mode = match req.mode.as_str() {
        "force" => ShutdownMode::Force,
        "reboot" => ShutdownMode::Reboot,
        _ => ShutdownMode::Graceful,
    };

    bridge
        .shutdown(&vm_id, mode)
        .await
        .map(|msg| {
            Json(OperationResponse {
                vm_id: vm_id.clone(),
                status: "sent".to_string(),
                message: msg,
            })
        })
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error: e }),
            )
        })
}

/// POST /api/v1/guest/vms/:vm_id/exec — Execute command in guest.
async fn guest_exec(
    State(bridge): State<Arc<GuestBridge>>,
    Path(vm_id): Path<String>,
    Json(req): Json<GuestExecRequest>,
) -> Result<Json<GuestExecResponse>, (StatusCode, Json<ErrorResponse>)> {
    bridge.exec(&vm_id, &req).await.map(Json).map_err(|e| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: e }),
        )
    })
}

/// POST /api/v1/guest/vms/:vm_id/freeze — Freeze guest filesystems.
async fn guest_freeze(
    State(bridge): State<Arc<GuestBridge>>,
    Path(vm_id): Path<String>,
) -> Result<Json<OperationResponse>, (StatusCode, Json<ErrorResponse>)> {
    bridge
        .freeze(&vm_id)
        .await
        .map(|msg| {
            Json(OperationResponse {
                vm_id: vm_id.clone(),
                status: "sent".to_string(),
                message: msg,
            })
        })
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error: e }),
            )
        })
}

/// POST /api/v1/guest/vms/:vm_id/thaw — Thaw guest filesystems.
async fn guest_thaw(
    State(bridge): State<Arc<GuestBridge>>,
    Path(vm_id): Path<String>,
) -> Result<Json<OperationResponse>, (StatusCode, Json<ErrorResponse>)> {
    bridge
        .thaw(&vm_id)
        .await
        .map(|msg| {
            Json(OperationResponse {
                vm_id: vm_id.clone(),
                status: "sent".to_string(),
                message: msg,
            })
        })
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error: e }),
            )
        })
}
