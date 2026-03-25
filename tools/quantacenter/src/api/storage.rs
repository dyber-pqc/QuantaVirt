// ===========================================================================
// QuantaCenter Storage API
// File: tools/quantacenter/src/api/storage.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::pagination::PaginationParams;
use crate::db::storage::CreateDisk;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

/// A storage pool available for VM disk provisioning.
#[derive(Debug, serde::Serialize)]
pub struct StoragePool {
    pub id: String,
    pub name: String,
    /// Pool type: "local", "ceph", or "nfs".
    #[serde(rename = "type")]
    pub pool_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    /// Filesystem path (for local/NFS) or Ceph pool name.
    pub path_or_pool: String,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", post(create_disk).get(list_disks))
        .route("/pools", get(list_storage_pools))
        .route("/:id", get(get_disk).delete(delete_disk))
        .route("/:id/attach", post(attach_disk))
        .route("/:id/detach", post(detach_disk))
}

/// `GET /api/v1/storage/pools`
///
/// Returns available storage pools. Currently returns a hardcoded local pool
/// plus any Ceph pools that are discoverable via `ceph osd pool ls`.
async fn list_storage_pools() -> Json<Vec<StoragePool>> {
    let mut pools = vec![];

    // Always include the default local storage pool
    let (total, free) = local_disk_capacity();
    pools.push(StoragePool {
        id: "local-default".to_string(),
        name: "Local Storage".to_string(),
        pool_type: "local".to_string(),
        total_bytes: total,
        free_bytes: free,
        path_or_pool: "/var/lib/quantavirt/disks".to_string(),
    });

    // Discover Ceph pools if the `ceph` CLI is available
    if let Ok(output) = std::process::Command::new("ceph")
        .args(["osd", "pool", "ls"])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for pool_name in stdout.lines().filter(|l| !l.is_empty()) {
                pools.push(StoragePool {
                    id: format!("ceph-{}", pool_name),
                    name: format!("Ceph: {}", pool_name),
                    pool_type: "ceph".to_string(),
                    total_bytes: 0,
                    free_bytes: 0,
                    path_or_pool: pool_name.to_string(),
                });
            }
        }
    }

    Json(pools)
}

/// Query local filesystem capacity via `df`. Returns (total, free) in bytes.
fn local_disk_capacity() -> (u64, u64) {
    // Use `df --output=size,avail --block-size=1` to get bytes directly
    if let Ok(output) = std::process::Command::new("df")
        .args([
            "--output=size,avail",
            "--block-size=1",
            "/var/lib/quantavirt",
        ])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            // Skip header line, parse second line
            if let Some(line) = stdout.lines().nth(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let total = parts[0].parse::<u64>().unwrap_or(0);
                    let free = parts[1].parse::<u64>().unwrap_or(0);
                    return (total, free);
                }
            }
        }
    }
    // Fallback: unknown capacity
    (0, 0)
}

async fn create_disk(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDisk>,
) -> Result<(StatusCode, Json<crate::db::storage::Disk>), (StatusCode, Json<ErrorResponse>)> {
    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_disk(&id, &req).await {
        Ok(disk) => {
            let _ = state
                .db
                .insert_event("disk", &id, "created", Some(&req.name))
                .await;

            // Proxy disk creation to host agent
            if let Some(ref host_id) = disk.host_id {
                if let Ok(host) = state.db.get_host(host_id).await {
                    let client = reqwest::Client::builder()
                        .danger_accept_invalid_certs(true)
                        .timeout(std::time::Duration::from_secs(60))
                        .build()
                        .unwrap_or_default();
                    let url = format!("{}/api/v1/storage", host.address);
                    let body = serde_json::json!({
                        "id": disk.id,
                        "size_bytes": disk.size_bytes,
                        "format": disk.format,
                        "path": format!("/var/lib/quantavirt/disks/{}.qcow2", disk.id),
                    });
                    match client.post(&url).json(&body).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            tracing::info!("Disk {} provisioned on host {}", disk.id, host.name);
                        }
                        _ => {
                            tracing::warn!(
                                "Failed to provision disk {} on host (DB record created)",
                                disk.id
                            );
                        }
                    }
                }
            }

            Ok((StatusCode::CREATED, Json(disk)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create disk: {}", e),
            }),
        )),
    }
}

async fn list_disks(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::storage::Disk>> {
    match state.db.list_disks_paged(&page).await {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn get_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::storage::Disk>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_disk(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Disk '{}' not found", id),
            }),
        )
    })
}

async fn delete_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    // Fetch disk before deletion so we can proxy to host agent
    let disk = state.db.get_disk(&id).await.ok();

    match state.db.delete_disk(&id).await {
        Ok(true) => {
            let _ = state.db.insert_event("disk", &id, "deleted", None).await;

            // Proxy disk file deletion to host agent
            if let Some(disk) = disk {
                if let Some(ref host_id) = disk.host_id {
                    if let Ok(host) = state.db.get_host(host_id).await {
                        let client = reqwest::Client::builder()
                            .danger_accept_invalid_certs(true)
                            .timeout(std::time::Duration::from_secs(30))
                            .build()
                            .unwrap_or_default();
                        let url = format!("{}/api/v1/storage/{}", host.address, id);
                        match client.delete(&url).send().await {
                            Ok(resp) if resp.status().is_success() => {
                                tracing::info!("Disk {} deleted on host {}", id, host.name);
                            }
                            _ => {
                                tracing::warn!(
                                    "Failed to delete disk {} on host (DB record removed)",
                                    id
                                );
                            }
                        }
                    }
                }
            }

            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Disk '{}' not found", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete: {}", e),
            }),
        )),
    }
}

#[derive(Deserialize)]
pub struct AttachRequest {
    pub vm_id: String,
}

async fn attach_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AttachRequest>,
) -> Result<Json<crate::db::storage::Disk>, (StatusCode, Json<ErrorResponse>)> {
    // Verify disk exists
    let disk = state.db.get_disk(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Disk '{}' not found", id),
            }),
        )
    })?;
    if disk.state == "attached" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Disk already attached".into(),
            }),
        ));
    }
    state.db.attach_disk(&id, &req.vm_id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to attach: {}", e),
            }),
        )
    })?;
    let _ = state
        .db
        .insert_event("disk", &id, "attached", Some(&req.vm_id))
        .await;

    // Proxy hot-attach to host agent
    if let Some(ref host_id) = disk.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();
            let url = format!("{}/api/v1/storage/{}/attach", host.address, id);
            let body = serde_json::json!({ "vm_id": req.vm_id });
            match client.post(&url).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("Disk {} hot-attached on host {}", id, host.name);
                }
                _ => {
                    tracing::warn!("Failed to hot-attach disk {} on host (DB updated)", id);
                }
            }
        }
    }

    state.db.get_disk(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: e.to_string(),
            }),
        )
    })
}

async fn detach_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::storage::Disk>, (StatusCode, Json<ErrorResponse>)> {
    let disk = state.db.get_disk(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Disk '{}' not found", id),
            }),
        )
    })?;
    if disk.state != "attached" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Disk not attached".into(),
            }),
        ));
    }
    state.db.detach_disk(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to detach: {}", e),
            }),
        )
    })?;
    let _ = state.db.insert_event("disk", &id, "detached", None).await;

    // Proxy hot-detach to host agent
    if let Some(ref host_id) = disk.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default();
            let url = format!("{}/api/v1/storage/{}/detach", host.address, id);
            match client.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("Disk {} hot-detached on host {}", id, host.name);
                }
                _ => {
                    tracing::warn!("Failed to hot-detach disk {} on host (DB updated)", id);
                }
            }
        }
    }

    state.db.get_disk(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: e.to_string(),
            }),
        )
    })
}
