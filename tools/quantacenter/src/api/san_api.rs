// ===========================================================================
// QuantaCenter SAN API
// File: tools/quantacenter/src/api/san_api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::pagination::PaginationParams;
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
        // Pool management
        .route("/pools", get(list_pools).post(create_pool))
        .route("/pools/:id", get(get_pool).delete(delete_pool))
        .route(
            "/pools/:id/members",
            post(add_pool_member).get(list_pool_members),
        )
        // Volume management
        .route("/volumes", get(list_volumes).post(create_volume))
        .route("/volumes/:id", get(get_volume).delete(delete_volume))
        .route("/volumes/:id/attach", post(attach_volume))
        .route("/volumes/:id/detach", post(detach_volume))
        .route("/volumes/:id/health", get(volume_health))
        // Status
        .route("/status", get(san_status))
}

// --- Request types ---

#[derive(Deserialize)]
struct CreatePoolRequest {
    name: String,
}

#[derive(Deserialize)]
struct AddPoolMemberRequest {
    host_id: String,
    disk_path: String,
    capacity_bytes: i64,
}

#[derive(Deserialize)]
struct CreateVolumeRequest {
    name: String,
    pool_id: String,
    size_bytes: i64,
    #[serde(default = "default_replicas")]
    replicas: i64,
}

fn default_replicas() -> i64 {
    3
}

#[derive(Deserialize)]
struct AttachRequest {
    vm_id: String,
}

// --- Pool handlers ---

async fn list_pools(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Result<
    Json<crate::db::pagination::PaginatedResponse<crate::san::metadata::SanPool>>,
    (StatusCode, Json<ErrorResponse>),
> {
    state
        .db
        .list_san_pools_paged(&page)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to list pools: {}", e),
                }),
            )
        })
}

async fn create_pool(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePoolRequest>,
) -> Result<(StatusCode, Json<crate::san::metadata::SanPool>), (StatusCode, Json<ErrorResponse>)> {
    let pool = state.db.insert_san_pool(&req.name).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create pool: {}", e),
            }),
        )
    })?;

    let _ = state
        .db
        .insert_event("san", &pool.id, "pool_created", Some(&req.name))
        .await;
    Ok((StatusCode::CREATED, Json(pool)))
}

async fn get_pool(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::san::metadata::SanPool>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_san_pool(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Pool not found: {}", e),
            }),
        )
    })
}

async fn delete_pool(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let deleted = state.db.delete_san_pool(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete pool: {}", e),
            }),
        )
    })?;

    if deleted {
        let _ = state
            .db
            .insert_event("san", &id, "pool_deleted", None)
            .await;
        Ok(Json(serde_json::json!({"deleted": true})))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Pool not found".into(),
            }),
        ))
    }
}

async fn add_pool_member(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AddPoolMemberRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .insert_san_pool_member(&id, &req.host_id, &req.disk_path, req.capacity_bytes)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to add member: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "san",
            &id,
            "pool_member_added",
            Some(&format!("{}:{}", req.host_id, req.disk_path)),
        )
        .await;
    Ok(StatusCode::CREATED)
}

async fn list_pool_members(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Vec<crate::san::metadata::PoolMember>>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .list_san_pool_members(&id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to list members: {}", e),
                }),
            )
        })
}

// --- Volume handlers ---

async fn list_volumes(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::san::metadata::SanVolume>>, (StatusCode, Json<ErrorResponse>)> {
    state.db.list_san_volumes().await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to list volumes: {}", e),
            }),
        )
    })
}

async fn create_volume(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateVolumeRequest>,
) -> Result<(StatusCode, Json<crate::san::metadata::SanVolume>), (StatusCode, Json<ErrorResponse>)>
{
    let vol = state
        .db
        .insert_san_volume(&req.name, &req.pool_id, req.size_bytes, req.replicas)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create volume: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("san", &vol.id, "volume_created", Some(&req.name))
        .await;
    Ok((StatusCode::CREATED, Json(vol)))
}

async fn get_volume(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::san::metadata::SanVolume>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_san_volume(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Volume not found: {}", e),
            }),
        )
    })
}

async fn delete_volume(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let deleted = state.db.delete_san_volume(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete volume: {}", e),
            }),
        )
    })?;

    if deleted {
        let _ = state
            .db
            .insert_event("san", &id, "volume_deleted", None)
            .await;
        Ok(Json(serde_json::json!({"deleted": true})))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Volume not found".into(),
            }),
        ))
    }
}

async fn attach_volume(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AttachRequest>,
) -> Result<Json<crate::san::metadata::SanVolume>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .attach_san_volume(&id, &req.vm_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to attach volume: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("san", &id, "volume_attached", Some(&req.vm_id))
        .await;
    state.db.get_san_volume(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )
    })
}

async fn detach_volume(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::san::metadata::SanVolume>, (StatusCode, Json<ErrorResponse>)> {
    state.db.detach_san_volume(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to detach volume: {}", e),
            }),
        )
    })?;

    let _ = state
        .db
        .insert_event("san", &id, "volume_detached", None)
        .await;
    state.db.get_san_volume(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("{}", e),
            }),
        )
    })
}

async fn volume_health(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::san::metadata::VolumeHealth>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .get_volume_health(&id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to get health: {}", e),
                }),
            )
        })
}

async fn san_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::san::SanStatus>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_san_status().await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to get SAN status: {}", e),
            }),
        )
    })
}
