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
    extract::{Multipart, Path, Query, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

/// Default image storage directory (platform-specific).
fn default_image_dir() -> std::path::PathBuf {
    if cfg!(windows) {
        std::path::PathBuf::from(r"C:\ProgramData\QuantaVirt\images")
    } else {
        std::path::PathBuf::from("/var/lib/quantavirt/images")
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_images).post(create_image))
        .route("/upload", axum::routing::post(upload_iso))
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

/// POST /api/v1/images/upload — accepts multipart form data with an ISO file.
///
/// Expected fields:
///   - `name`: image display name (text)
///   - `file`: the ISO file (binary)
///
/// Saves the file to the configurable image directory and records it in the DB.
async fn upload_iso(
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<crate::db::registry::Image>), (StatusCode, Json<ErrorResponse>)> {
    let mut name: Option<String> = None;
    let mut file_data: Option<Vec<u8>> = None;
    let mut original_filename: Option<String> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or("").to_string();
        match field_name.as_str() {
            "name" => {
                name = field.text().await.ok();
            }
            "file" => {
                original_filename = field.file_name().map(|s| s.to_string());
                file_data = field.bytes().await.ok().map(|b| b.to_vec());
            }
            _ => {}
        }
    }

    let name = name.unwrap_or_else(|| {
        original_filename
            .as_deref()
            .unwrap_or("unnamed.iso")
            .to_string()
    });
    let file_data = file_data.ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Missing 'file' field in multipart upload".to_string(),
            }),
        )
    })?;

    let size_bytes = file_data.len() as i64;

    // Determine save directory and ensure it exists
    let image_dir = default_image_dir();
    tokio::fs::create_dir_all(&image_dir).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create image directory: {}", e),
            }),
        )
    })?;

    // Generate unique filename to avoid collisions
    let id = uuid::Uuid::new_v4().to_string();
    let safe_name = name.replace(['/', '\\', '.'], "_");
    let filename = format!("{}_{}.iso", safe_name, &id[..8]);
    let file_path = image_dir.join(&filename);

    // Write file to disk
    tokio::fs::write(&file_path, &file_data)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to save ISO file: {}", e),
                }),
            )
        })?;

    let path_str = file_path.to_string_lossy().to_string();

    // Record in DB
    let req = CreateImage {
        name: name.clone(),
        version: "1.0".to_string(),
        image_type: "iso".to_string(),
        format: "iso".to_string(),
        size_bytes,
        checksum: None,
        tags: "[]".to_string(),
        file_path: Some(path_str),
        description: original_filename.map(|f| format!("Uploaded ISO: {}", f)),
    };

    match state.db.insert_image(&id, &req).await {
        Ok(image) => {
            let _ = state
                .db
                .insert_event(
                    "image",
                    &id,
                    "uploaded",
                    Some(&format!("{} ({} bytes)", name, size_bytes)),
                )
                .await;
            tracing::info!("ISO uploaded: {} ({} bytes)", name, size_bytes);
            Ok((StatusCode::CREATED, Json(image)))
        }
        Err(e) => {
            // Clean up the file if DB insert fails
            let _ = tokio::fs::remove_file(&file_path).await;
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to record image: {}", e),
                }),
            ))
        }
    }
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
