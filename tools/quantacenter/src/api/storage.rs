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

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", post(create_disk).get(list_disks))
        .route("/:id", get(get_disk).delete(delete_disk))
        .route("/:id/attach", post(attach_disk))
        .route("/:id/detach", post(detach_disk))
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
