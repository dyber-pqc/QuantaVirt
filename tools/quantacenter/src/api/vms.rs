// ===========================================================================
// QuantaCenter VM API
// File: tools/quantacenter/src/api/vms.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::api::hosts::ErrorResponse;
use axum::Extension;

/// Authorization-failure response preserving the status code (403/500).
fn vm_forbidden(status: StatusCode) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: "not authorized for this VM".to_string(),
        }),
    )
}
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
    // Pick a host via the scheduler (optional — VM can be created without one)
    let host_id: Option<String> = if let Some(ref hid) = req.host_id {
        Some(hid.clone())
    } else {
        scheduler::pick_host(&state.db, req.vcpus, req.memory_mb)
            .await
            .ok()
    };

    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_vm(&id, host_id.as_deref(), &req).await {
        Ok(vm) => {
            let host_label = host_id.as_deref().unwrap_or("none");
            let _ = state
                .db
                .insert_event(
                    "vm",
                    &id,
                    "created",
                    Some(&format!(
                        "host={}, vcpus={}, mem={}MB",
                        host_label, req.vcpus, req.memory_mb
                    )),
                )
                .await;
            tracing::info!("VM created: {} on host {}", req.name, host_label);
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
    Extension(claims): Extension<Claims>,
    Query(page): Query<PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::vms::Vm>> {
    match state.db.list_vms_paged(&page).await {
        Ok(mut result) => {
            // SECURITY: a non-admin only sees VMs in projects they belong to
            // (plus legacy/unscoped VMs), not every VM cluster-wide.
            if claims.role != "admin" {
                let allowed = crate::api::authz::caller_project_ids(&state.db, &claims).await;
                result.data.retain(|v| {
                    v.project_id
                        .as_ref()
                        .is_none_or(|pid| allowed.contains(pid))
                });
                result.total = result.data.len() as i64;
            }
            Json(result)
        }
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn get_vm(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::vms::Vm>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: the caller must be a member (viewer+) of the VM's project.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &id, "viewer").await
    {
        return Err(vm_forbidden(sc));
    }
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

/// Body for registering a VM with a host agent (`POST /api/v1/vms`), used
/// when starting a VM and when preparing a migration destination.
pub(crate) fn agent_register_body(id: &str, vm: &crate::db::vms::Vm) -> serde_json::Value {
    // Default boot order: cdrom first if ISO attached, else disk first.
    // boot_order is not persisted on the VM, so infer from iso_path.
    let boot_order_str = if vm.iso_path.is_some() { "dcn" } else { "cdn" };
    serde_json::json!({
        "id": id,
        "name": vm.name,
        "vcpus": vm.vcpus,
        "memory_mb": vm.memory_mb,
        "pqc_enabled": vm.pqc_enabled,
        "cdrom_path": vm.iso_path,
        "disk_size_gb": vm.disk_size_gb,
        "boot_order": boot_order_str,
        "gpu_passthrough": vm.gpu_device,
        "cloud_init_hostname": vm.cloud_init_hostname,
        "cloud_init_ssh_keys": vm.cloud_init_ssh_keys,
    })
}

async fn start_vm(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::vms::Vm>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: only an operator in the VM's project may change its lifecycle.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &id, "operator").await
    {
        return Err(vm_forbidden(sc));
    }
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

    // Auto-assign to a host if unassigned
    let effective_host_id = if vm.host_id.is_some() {
        vm.host_id.clone()
    } else {
        // Pick the first online host
        if let Ok(hosts_page) = state
            .db
            .list_hosts_paged(&crate::db::pagination::PaginationParams::default())
            .await
        {
            let online = hosts_page
                .data
                .iter()
                .find(|h| h.state == "online")
                .map(|h| h.id.clone());
            if let Some(ref hid) = online {
                let _ = state.db.update_vm_host(&id, hid).await;
                tracing::info!("Auto-assigned VM {} to host {}", id, hid);
            }
            online
        } else {
            None
        }
    };

    // Register VM with host agent, then start it
    if let Some(ref host_id) = effective_host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = &state.agent_http;

            // Step 1: Register the VM with the agent (so it knows about it)
            let register_url = format!("{}/api/v1/vms", host.address);
            let register_body = agent_register_body(&id, &vm);
            match client.post(&register_url).json(&register_body).send().await {
                Ok(resp) if resp.status().is_success() || resp.status() == 409 => {
                    tracing::info!("VM {} registered with host {}", id, host.name);
                }
                Ok(resp) => {
                    tracing::warn!(
                        "Host {} returned {} for VM register",
                        host.name,
                        resp.status()
                    );
                }
                Err(e) => {
                    tracing::warn!("Failed to register VM with host {}: {}", host.name, e);
                }
            }

            // Step 2: Start the VM on the agent
            let start_url = format!("{}/api/v1/vms/{}/start", host.address, id);
            match client.post(&start_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("VM {} started on host {}", id, host.name);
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
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::vms::Vm>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: only an operator in the VM's project may change its lifecycle.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &id, "operator").await
    {
        return Err(vm_forbidden(sc));
    }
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
            let client = &state.agent_http;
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
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: only an operator in the VM's project may destroy it.
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &id, "operator").await
    {
        return Err(vm_forbidden(sc));
    }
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
