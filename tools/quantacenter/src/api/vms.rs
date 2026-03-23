// ===========================================================================
// QuantaCenter VM API
// File: tools/quantacenter/src/api/vms.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::pagination::PaginationParams;
use crate::db::vms::CreateVm;
use crate::scheduler;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", post(create_vm).get(list_vms))
        .route("/:id", get(get_vm).delete(destroy_vm))
        .route("/:id/start", post(start_vm))
        .route("/:id/stop", post(stop_vm))
}

async fn create_vm(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateVm>,
) -> Result<(StatusCode, Json<crate::db::vms::Vm>), (StatusCode, Json<ErrorResponse>)> {
    // Pick a host via the scheduler
    let host_id = if let Some(ref hid) = req.host_id {
        hid.clone()
    } else {
        match scheduler::pick_host(&state.db, req.vcpus, req.memory_mb).await {
            Ok(id) => id,
            Err(e) => {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        error: format!("No suitable host: {}", e),
                    }),
                ));
            }
        }
    };

    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_vm(&id, &host_id, &req).await {
        Ok(vm) => {
            let _ = state
                .db
                .insert_event(
                    "vm",
                    &id,
                    "created",
                    Some(&format!(
                        "host={}, vcpus={}, mem={}MB",
                        host_id, req.vcpus, req.memory_mb
                    )),
                )
                .await;
            tracing::info!("VM created: {} on host {}", req.name, host_id);
            Ok((StatusCode::CREATED, Json(vm)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create VM: {}", e),
            }),
        )),
    }
}

async fn list_vms(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::vms::Vm>> {
    match state.db.list_vms_paged(&page).await {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn get_vm(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::vms::Vm>, (StatusCode, Json<ErrorResponse>)> {
    match state.db.get_vm(&id).await {
        Ok(vm) => Ok(Json(vm)),
        Err(_) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", id),
            }),
        )),
    }
}

async fn start_vm(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::vms::Vm>, (StatusCode, Json<ErrorResponse>)> {
    let vm = state.db.get_vm(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", id),
            }),
        )
    })?;

    if vm.state != "stopped" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("VM is '{}', must be 'stopped' to start", vm.state),
            }),
        ));
    }

    // Proxy start command to host agent REST API
    if let Some(ref host_id) = vm.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();
            let url = format!("{}/api/v1/vms/{}/start", host.address, id);
            match client.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("VM {} start proxied to host {}", id, host.name);
                }
                Ok(resp) => {
                    tracing::warn!(
                        "Host {} returned {} for VM start (continuing with state update)",
                        host.name,
                        resp.status()
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to reach host {} for VM start: {} (continuing with state update)",
                        host.name,
                        e
                    );
                }
            }
        }
    }

    state
        .db
        .update_vm_state(&id, "running")
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to update state: {}", e),
                }),
            )
        })?;

    let _ = state.db.insert_event("vm", &id, "started", None).await;
    let vm = state.db.get_vm(&id).await.unwrap();
    Ok(Json(vm))
}

async fn stop_vm(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::vms::Vm>, (StatusCode, Json<ErrorResponse>)> {
    let vm = state.db.get_vm(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", id),
            }),
        )
    })?;

    if vm.state != "running" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("VM is '{}', must be 'running' to stop", vm.state),
            }),
        ));
    }

    // Proxy stop command to host agent REST API
    if let Some(ref host_id) = vm.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();
            let url = format!("{}/api/v1/vms/{}/stop", host.address, id);
            match client.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("VM {} stop proxied to host {}", id, host.name);
                }
                Ok(resp) => {
                    tracing::warn!(
                        "Host {} returned {} for VM stop (continuing with state update)",
                        host.name,
                        resp.status()
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to reach host {} for VM stop: {} (continuing with state update)",
                        host.name,
                        e
                    );
                }
            }
        }
    }

    state
        .db
        .update_vm_state(&id, "stopped")
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to update state: {}", e),
                }),
            )
        })?;

    let _ = state.db.insert_event("vm", &id, "stopped", None).await;
    let vm = state.db.get_vm(&id).await.unwrap();
    Ok(Json(vm))
}

async fn destroy_vm(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_vm(&id).await {
        Ok(true) => {
            let _ = state.db.insert_event("vm", &id, "destroyed", None).await;
            tracing::info!("VM destroyed: {}", id);
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to destroy: {}", e),
            }),
        )),
    }
}
