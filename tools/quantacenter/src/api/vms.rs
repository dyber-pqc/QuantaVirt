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

fn vm_error(status: StatusCode, error: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: error.into(),
        }),
    )
}

async fn create_vm(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateVm>,
) -> Result<(StatusCode, Json<crate::db::vms::Vm>), (StatusCode, Json<ErrorResponse>)> {
    if req.encrypted_disk {
        if req.disk_size_gb.unwrap_or(0) <= 0 {
            return Err(vm_error(
                StatusCode::BAD_REQUEST,
                "encrypted_disk needs disk_size_gb: the host creates the encrypted disk",
            ));
        }
        if state.vault_key.is_none() {
            return Err(vm_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "encrypted_disk needs the vault, which holds the disk passphrase, and it is sealed",
            ));
        }
    }
    // TPM: the mode is a closed set, and passthrough needs a host device.
    if let Some(mode) = req.tpm_mode.as_deref() {
        match mode {
            "simulator" => {}
            "passthrough" => {
                if req
                    .tpm_device
                    .as_deref()
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                    .is_none()
                {
                    return Err(vm_error(
                        StatusCode::BAD_REQUEST,
                        "tpm_mode \"passthrough\" needs tpm_device (e.g. /dev/tpm0)",
                    ));
                }
            }
            _ => {
                return Err(vm_error(
                    StatusCode::BAD_REQUEST,
                    "tpm_mode must be \"simulator\" or \"passthrough\"",
                ));
            }
        }
    }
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
        Ok(mut vm) => {
            if req.encrypted_disk {
                match crate::api::disk_keys::create_passphrase(
                    &state.db,
                    crate::api::disk_keys::vault_key(&state),
                    &id,
                    vm.project_id.as_deref(),
                    Some(&claims.sub),
                )
                .await
                {
                    Ok(secret_id) => {
                        vm.encrypted_disk = true;
                        vm.disk_key_secret_id = Some(secret_id);
                    }
                    Err(e) => {
                        let _ = state.db.delete_vm(&id).await;
                        tracing::error!("VM {}: {}", req.name, e);
                        return Err(vm_error(StatusCode::INTERNAL_SERVER_ERROR, e));
                    }
                }
            }
            let host_label = host_id.as_deref().unwrap_or("none");
            let _ = state
                .db
                .insert_event(
                    "vm",
                    &id,
                    "created",
                    Some(&format!(
                        "host={}, vcpus={}, mem={}MB{}",
                        host_label,
                        req.vcpus,
                        req.memory_mb,
                        if req.encrypted_disk {
                            ", encrypted disk"
                        } else {
                            ""
                        }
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
/// `wrapped_disk_key`: the disk passphrase sealed to that host
/// (`disk_keys::wrap_for_host`), for a VM with an encrypted disk.
pub(crate) fn agent_register_body(
    id: &str,
    vm: &crate::db::vms::Vm,
    wrapped_disk_key: Option<&str>,
) -> serde_json::Value {
    // Default boot order: cdrom first if ISO attached, else disk first.
    // boot_order is not persisted on the VM, so infer from iso_path.
    let boot_order_str = if vm.iso_path.is_some() { "dcn" } else { "cdn" };
    // TPM: forward as the agent's nested object when the VM has one.
    let tpm = vm.tpm_mode.as_ref().map(|mode| {
        serde_json::json!({
            "mode": mode,
            "device": vm.tpm_device,
        })
    });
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
        "wrapped_disk_key": wrapped_disk_key,
        "port_forwards": vm.port_forwards,
        "tpm": tpm,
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

    // The VM starts on its host if that host is online; otherwise (no host
    // yet, or its host is down, fenced or in maintenance) on the online
    // host placement picks (capacity, HA anti-affinity).
    let current = match vm.host_id.as_deref() {
        Some(hid) => state.db.get_host(hid).await.ok(),
        None => None,
    };
    let host = match current {
        Some(h) if h.state == "online" => h,
        other => {
            if let Some(why) = vm.bound_to_host() {
                return Err(vm_error(
                    StatusCode::CONFLICT,
                    format!(
                        "the VM can only start on its host, which is {}: {}",
                        other.map_or("unknown".to_string(), |h| h.state),
                        why
                    ),
                ));
            }
            let hosts = state.db.list_hosts().await.unwrap_or_default();
            let vms = state.db.list_vms().await.unwrap_or_default();
            let policies = state.db.list_ha_policies().await.unwrap_or_default();
            let caps =
                crate::ha::recovery::capacities(&hosts, &vms, &policies, |h| h.state == "online");
            let demand = crate::ha::recovery::demand(&vm, &policies);
            let placed = crate::scheduler::placement::plan(&caps, &[demand])
                .into_iter()
                .next();
            let Some(target) = placed
                .as_ref()
                .and_then(|p| p.host_id.as_deref())
                .and_then(|hid| hosts.iter().find(|h| h.id == hid).cloned())
            else {
                let why = placed
                    .and_then(|p| p.reason)
                    .unwrap_or_else(|| "no online host".into());
                return Err(vm_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("no host can start the VM: {why}"),
                ));
            };
            let moved = match vm.host_id.as_deref() {
                Some(old) => state
                    .db
                    .cas_vm_host(&id, old, "stopped", &target.id)
                    .await
                    .unwrap_or(false),
                None => state.db.update_vm_host(&id, &target.id).await.is_ok(),
            };
            if !moved {
                return Err(vm_error(
                    StatusCode::CONFLICT,
                    "the VM changed while it was being placed; retry",
                ));
            }
            tracing::info!(
                "VM {} placed on host {} (was {})",
                id,
                target.name,
                vm.host_id.as_deref().unwrap_or("unassigned")
            );
            target
        }
    };

    // Register the VM with the host's agent and start it there. A start the
    // agent refuses (e.g. an HA VM on a host without its cluster lease) is
    // an error, not a running VM.
    let mut vm = vm;
    vm.host_id = Some(host.id.clone());
    match crate::ha::recovery::start_on_host(&state, &vm, &host).await {
        Ok(_) => tracing::info!("VM {} started on host {}", id, host.name),
        Err(e) => {
            tracing::error!("VM {} did not start on host {}: {}", id, host.name, e);
            return Err(vm_error(
                StatusCode::BAD_GATEWAY,
                format!("host {} did not start the VM: {e}", host.name),
            ));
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
    let disk_key = state
        .db
        .get_vm(&id)
        .await
        .ok()
        .and_then(|vm| vm.disk_key_secret_id);
    match state.db.delete_vm(&id).await {
        Ok(true) => {
            let _ = state.db.insert_event("vm", &id, "destroyed", None).await;
            // The disk is gone with the VM; so is its passphrase.
            if let Some(secret_id) = disk_key {
                match state.db.delete_secret(&secret_id).await {
                    Ok(_) => {
                        let _ = state
                            .db
                            .insert_event(
                                "secret",
                                &secret_id,
                                "deleted",
                                Some(&format!("name={}", crate::api::disk_keys::secret_name(&id))),
                            )
                            .await;
                    }
                    Err(e) => tracing::warn!("VM {}: disk passphrase not deleted: {}", id, e),
                }
            }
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
