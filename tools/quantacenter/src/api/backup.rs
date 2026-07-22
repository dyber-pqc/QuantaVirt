// ===========================================================================
// QuantaCenter — Track A: VADP-Compatible Backup Integration API
// File: tools/quantacenter/src/api/backup.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Provides CBT (Changed Block Tracking) endpoints that third-party backup
// tools (Veeam, Zerto, Commvault) consume to perform incremental backups.
//
// Flow:
//   1. Enable CBT on VM disks → POST /backup/vms/:id/cbt/enable
//   2. Take app-consistent snapshot → POST /backup/vms/:id/snapshot
//   3. Get dirty bitmap since last backup → GET /backup/vms/:id/cbt/bitmap
//   4. Read changed blocks → GET /backup/vms/:id/disks/:disk_id/read
//   5. Delete snapshot → DELETE /backup/vms/:id/snapshot/:snap_id

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::AppState;
use crate::api::auth::Claims;

/// Build a typed error response from an authorization failure, preserving the
/// status code (403/500) chosen by the authz layer.
fn forbidden<T: Serialize>(status: StatusCode) -> (StatusCode, Json<ApiResponse<T>>) {
    (
        status,
        Json(ApiResponse {
            success: false,
            data: None,
            error: Some("not authorized for this VM".to_string()),
        }),
    )
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct CbtStatus {
    pub vm_id: String,
    pub enabled: bool,
    pub generation: u64,
    pub dirty_blocks: u64,
    pub total_blocks: u64,
    pub block_size: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CbtBitmapResponse {
    pub generation: u64,
    pub block_size: u32,
    pub total_blocks: u64,
    pub dirty_blocks: u64,
    pub bitmap_base64: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupSnapshotResponse {
    pub snapshot_id: String,
    pub vm_id: String,
    pub quiesced: bool,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct DiskReadQuery {
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DiskMetadata {
    pub disk_id: String,
    pub vm_id: String,
    pub size_bytes: u64,
    pub format: String,
    pub block_size: u32,
    pub cbt_enabled: bool,
    pub cbt_generation: u64,
}

#[derive(Debug, Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

fn ok_response<T: Serialize>(data: T) -> Json<ApiResponse<T>> {
    Json(ApiResponse {
        success: true,
        data: Some(data),
        error: None,
    })
}

fn err_response<T: Serialize>(msg: &str) -> (StatusCode, Json<ApiResponse<T>>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ApiResponse {
            success: false,
            data: None,
            error: Some(msg.to_string()),
        }),
    )
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // CBT management
        .route("/vms/:id/cbt/enable", post(cbt_enable))
        .route("/vms/:id/cbt/disable", delete(cbt_disable))
        .route("/vms/:id/cbt/status", get(cbt_status))
        .route("/vms/:id/cbt/bitmap", get(cbt_bitmap))
        // Backup snapshots
        .route("/vms/:id/snapshot", post(create_backup_snapshot))
        .route(
            "/vms/:id/snapshot/:snap_id",
            delete(delete_backup_snapshot),
        )
        // Disk data access
        .route("/vms/:id/disks/:disk_id/read", get(disk_read))
        .route("/vms/:id/disks/:disk_id/metadata", get(disk_metadata))
}

// ---------------------------------------------------------------------------
// CBT Handlers
// ---------------------------------------------------------------------------

async fn cbt_enable(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<ApiResponse<CbtStatus>>, (StatusCode, Json<ApiResponse<CbtStatus>>)> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .post(format!("{}/api/v1/vms/{}/cbt/enable", agent_url, vm_id))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => Ok(ok_response(CbtStatus {
            vm_id,
            enabled: true,
            generation: 0,
            dirty_blocks: 0,
            total_blocks: 0,
            block_size: 65536,
        })),
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

async fn cbt_disable(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<ApiResponse<CbtStatus>>, (StatusCode, Json<ApiResponse<CbtStatus>>)> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .delete(format!("{}/api/v1/vms/{}/cbt/disable", agent_url, vm_id))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => Ok(ok_response(CbtStatus {
            vm_id,
            enabled: false,
            generation: 0,
            dirty_blocks: 0,
            total_blocks: 0,
            block_size: 65536,
        })),
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

async fn cbt_status(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<ApiResponse<CbtStatus>>, (StatusCode, Json<ApiResponse<CbtStatus>>)> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .get(format!("{}/api/v1/vms/{}/cbt/status", agent_url, vm_id))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            if let Ok(status) = r.json::<CbtStatus>().await {
                Ok(ok_response(status))
            } else {
                Err(err_response("invalid agent response"))
            }
        }
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

async fn cbt_bitmap(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<ApiResponse<CbtBitmapResponse>>, (StatusCode, Json<ApiResponse<CbtBitmapResponse>>)>
{
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .get(format!("{}/api/v1/vms/{}/cbt/bitmap", agent_url, vm_id))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            if let Ok(bitmap) = r.json::<CbtBitmapResponse>().await {
                Ok(ok_response(bitmap))
            } else {
                Err(err_response("invalid agent response"))
            }
        }
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

// ---------------------------------------------------------------------------
// Backup Snapshot Handlers
// ---------------------------------------------------------------------------

async fn create_backup_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<
    Json<ApiResponse<BackupSnapshotResponse>>,
    (StatusCode, Json<ApiResponse<BackupSnapshotResponse>>),
> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .post(format!(
            "{}/api/v1/vms/{}/backup-snapshot",
            agent_url, vm_id
        ))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            if let Ok(snap) = r.json::<BackupSnapshotResponse>().await {
                Ok(ok_response(snap))
            } else {
                Err(err_response("invalid agent response"))
            }
        }
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

async fn delete_backup_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path((vm_id, snap_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, Json<ApiResponse<()>>)> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .delete(format!(
            "{}/api/v1/vms/{}/backup-snapshot/{}",
            agent_url, vm_id, snap_id
        ))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => Ok(StatusCode::NO_CONTENT),
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

// ---------------------------------------------------------------------------
// Disk Data Access Handlers
// ---------------------------------------------------------------------------

async fn disk_read(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path((vm_id, disk_id)): Path<(String, String)>,
    Query(query): Query<DiskReadQuery>,
) -> Result<Vec<u8>, (StatusCode, Json<ApiResponse<()>>)> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let mut url = format!(
        "{}/api/v1/vms/{}/disks/{}/read",
        agent_url, vm_id, disk_id
    );
    let mut params = Vec::new();
    if let Some(offset) = query.offset {
        params.push(format!("offset={}", offset));
    }
    if let Some(length) = query.length {
        params.push(format!("length={}", length));
    }
    if !params.is_empty() {
        url = format!("{}?{}", url, params.join("&"));
    }

    let client = &state.agent_http;
    let resp = client.get(&url).send().await;

    match resp {
        Ok(r) if r.status().is_success() => {
            Ok(r.bytes().await.unwrap_or_default().to_vec())
        }
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

async fn disk_metadata(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path((vm_id, disk_id)): Path<(String, String)>,
) -> Result<Json<ApiResponse<DiskMetadata>>, (StatusCode, Json<ApiResponse<DiskMetadata>>)> {
    // SECURITY: raw disk/CBT/snapshot access is highly sensitive — require the
    // caller to be an operator in the VM's project (closes cross-tenant access
    // and the "GET == viewer" gap).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await
    {
        return Err(forbidden(sc));
    }

    let agent_url = match resolve_vm_agent(&state, &vm_id).await {
        Some(url) => url,
        None => return Err(err_response("VM not found or host agent unavailable")),
    };

    let client = &state.agent_http;
    let resp = client
        .get(format!(
            "{}/api/v1/vms/{}/disks/{}/metadata",
            agent_url, vm_id, disk_id
        ))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            if let Ok(meta) = r.json::<DiskMetadata>().await {
                Ok(ok_response(meta))
            } else {
                Err(err_response("invalid agent response"))
            }
        }
        Ok(r) => Err(err_response(&format!("agent error: {}", r.status()))),
        Err(e) => Err(err_response(&format!("agent unreachable: {}", e))),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn resolve_vm_agent(state: &AppState, vm_id: &str) -> Option<String> {
    if let Ok(vm) = state.db.get_vm(vm_id).await {
        let host_id = vm.host_id.as_deref()?;
        if let Ok(host) = state.db.get_host(host_id).await {
            return Some(format!("https://{}:8400", host.address));
        }
    }
    None
}
