// ===========================================================================
// QuantaCenter Image Registry API
// File: tools/quantacenter/src/api/images.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::registry::CreateImage;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_images).post(create_image))
        .route("/:id", get(get_image).delete(delete_image))
        .route("/:id/tags", axum::routing::put(update_tags))
        .route("/summary", get(summary))
}

#[derive(Deserialize)]
struct ImageFilter {
    #[serde(rename = "type")]
    image_type: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_images(
    State(state): State<Arc<AppState>>,
    Query(filter): Query<ImageFilter>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::registry::Image>> {
    let page = crate::db::pagination::PaginationParams {
        limit: filter.limit,
        offset: filter.offset,
    };
    match state
        .db
        .list_images_paged(filter.image_type.as_deref(), &page)
        .await
    {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn create_image(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateImage>,
) -> Result<(StatusCode, Json<crate::db::registry::Image>), (StatusCode, Json<ErrorResponse>)> {
    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_image(&id, &req).await {
        Ok(image) => {
            let _ = state
                .db
                .insert_event(
                    "image",
                    &id,
                    "created",
                    Some(&format!("{} ({})", req.name, req.image_type)),
                )
                .await;
            Ok((StatusCode::CREATED, Json(image)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create image: {}", e),
            }),
        )),
    }
}

async fn get_image(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::registry::Image>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_image(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Image '{}' not found", id),
            }),
        )
    })
}

async fn delete_image(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_image(&id).await {
        Ok(true) => {
            let _ = state.db.insert_event("image", &id, "deleted", None).await;
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Image '{}' not found", id),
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
struct UpdateTagsRequest {
    tags: String,
}

async fn update_tags(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateTagsRequest>,
) -> Result<Json<crate::db::registry::Image>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .update_image_tags(&id, &req.tags)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to update tags: {}", e),
                }),
            )
        })?;
    state.db.get_image(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Image '{}' not found", id),
            }),
        )
    })
}

async fn summary(State(state): State<Arc<AppState>>) -> Json<crate::registry::RegistrySummary> {
    let summary =
        crate::registry::get_summary(&state.db)
            .await
            .unwrap_or(crate::registry::RegistrySummary {
                total_images: 0,
                templates: 0,
                isos: 0,
                snapshots: 0,
                total_size_bytes: 0,
            });
    Json(summary)
}
