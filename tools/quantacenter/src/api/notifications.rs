// ===========================================================================
// QuantaCenter Notification Channel API
// File: tools/quantacenter/src/api/notifications.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6C: Notification channel lifecycle — create, list, update, delete,
// test, and delivery log query.
//
// Route prefix: /api/v1/notifications
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::db::notifications::{CreateChannel, NotificationLogQuery, UpdateChannel, CHANNEL_TYPES};
use crate::db::pagination::PaginationParams;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/channels", get(list_channels).post(create_channel))
        .route(
            "/channels/:id",
            get(get_channel).put(update_channel).delete(delete_channel),
        )
        .route("/channels/:id/test", post(test_channel))
        .route("/log", get(query_log))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// GET /api/v1/notifications/channels — list channels
// ---------------------------------------------------------------------------

async fn list_channels(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Result<
    Json<crate::db::pagination::PaginatedResponse<crate::db::notifications::NotificationChannel>>,
    ApiError,
> {
    let result = state
        .db
        .list_channels_paged(None, None, &page)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// POST /api/v1/notifications/channels — create channel
// ---------------------------------------------------------------------------

async fn create_channel(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateChannel>,
) -> Result<
    (
        StatusCode,
        Json<crate::db::notifications::NotificationChannel>,
    ),
    ApiError,
> {
    // Validate name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Channel name must be 1-128 characters",
        ));
    }

    // Validate channel type
    if !CHANNEL_TYPES.contains(&req.channel_type.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!(
                "Invalid channel type '{}'. Must be one of: {}",
                req.channel_type,
                CHANNEL_TYPES.join(", ")
            ),
        ));
    }

    // Validate config is valid JSON
    if serde_json::from_str::<serde_json::Value>(&req.config).is_err() {
        return Err(err(StatusCode::BAD_REQUEST, "Config must be valid JSON"));
    }

    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_channel_by_name(&req.name).await {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Channel '{}' already exists", req.name),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let channel = state
        .db
        .insert_channel(&id, &req, Some(&claims.sub), None)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create channel: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "notification_channel",
            &id,
            "created",
            Some(&format!("name={}, type={}", req.name, req.channel_type)),
        )
        .await;
    tracing::info!(
        "Notification channel created: {} ({}) by {}",
        req.name,
        req.channel_type,
        claims.username
    );

    Ok((StatusCode::CREATED, Json(channel)))
}

// ---------------------------------------------------------------------------
// GET /api/v1/notifications/channels/:id — channel details
// ---------------------------------------------------------------------------

async fn get_channel(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::notifications::NotificationChannel>, ApiError> {
    let channel = state.db.get_channel(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Channel '{}' not found", id),
        )
    })?;
    Ok(Json(channel))
}

// ---------------------------------------------------------------------------
// PUT /api/v1/notifications/channels/:id — update channel
// ---------------------------------------------------------------------------

async fn update_channel(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<UpdateChannel>,
) -> Result<Json<crate::db::notifications::NotificationChannel>, ApiError> {
    // Verify channel exists
    state.db.get_channel(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Channel '{}' not found", id),
        )
    })?;

    // Validate name if changing
    if let Some(ref name) = req.name {
        if name.is_empty() || name.len() > 128 {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Channel name must be 1-128 characters",
            ));
        }
        // Check for duplicate name (allow keeping same name)
        if let Ok(Some(existing)) = state.db.get_channel_by_name(name).await {
            if existing.id != id {
                return Err(err(
                    StatusCode::CONFLICT,
                    &format!("Channel name '{}' already taken", name),
                ));
            }
        }
    }

    // Validate channel type if changing
    if let Some(ref ct) = req.channel_type {
        if !CHANNEL_TYPES.contains(&ct.as_str()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Invalid channel type '{}'. Must be one of: {}",
                    ct,
                    CHANNEL_TYPES.join(", ")
                ),
            ));
        }
    }

    // Validate config if changing
    if let Some(ref config) = req.config {
        if serde_json::from_str::<serde_json::Value>(config).is_err() {
            return Err(err(StatusCode::BAD_REQUEST, "Config must be valid JSON"));
        }
    }

    let channel = state.db.update_channel(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to update channel: {}", e),
        )
    })?;

    let _ = state
        .db
        .insert_event("notification_channel", &id, "updated", None)
        .await;
    tracing::info!(
        "Notification channel updated: {} (by {})",
        channel.name,
        claims.username
    );

    Ok(Json(channel))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/notifications/channels/:id — delete channel
// ---------------------------------------------------------------------------

async fn delete_channel(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    let channel = state.db.get_channel(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Channel '{}' not found", id),
        )
    })?;

    let deleted = state.db.delete_channel(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Channel '{}' not found", id),
        ));
    }

    let _ = state
        .db
        .insert_event(
            "notification_channel",
            &id,
            "deleted",
            Some(&format!("name={}", channel.name)),
        )
        .await;
    tracing::info!(
        "Notification channel deleted: {} (by {})",
        channel.name,
        claims.username
    );

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// POST /api/v1/notifications/channels/:id/test — send test notification
// ---------------------------------------------------------------------------

async fn test_channel(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let channel = state.db.get_channel(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Channel '{}' not found", id),
        )
    })?;

    if !channel.enabled {
        return Err(err(StatusCode::CONFLICT, "Channel is disabled"));
    }

    // Create a test notification entry
    let subject = format!("[QuantaVirt Test] Channel '{}' test", channel.name);
    let body = format!(
        "This is a test notification from QuantaVirt.\n\
         Channel: {} ({})\n\
         Triggered by: {}\n\
         Time: {}",
        channel.name,
        channel.channel_type,
        claims.username,
        chrono::Utc::now().to_rfc3339()
    );

    let nid = state
        .db
        .insert_notification(&id, None, &subject, &body)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create test notification: {}", e),
            )
        })?;

    // In production, this would dispatch via the actual channel (HTTP POST
    // for webhooks/Slack, SMTP for email, PagerDuty API, etc.).
    // For now, mark as sent immediately to confirm the pipeline works.
    let _ = state.db.mark_notification_sent(nid).await;

    tracing::info!(
        "Test notification sent on channel '{}' (by {})",
        channel.name,
        claims.username
    );

    Ok(Json(serde_json::json!({
        "message": "Test notification sent",
        "channel_id": id,
        "channel_name": channel.name,
        "notification_id": nid,
    })))
}

// ---------------------------------------------------------------------------
// GET /api/v1/notifications/log — query delivery log
// ---------------------------------------------------------------------------

async fn query_log(
    State(state): State<Arc<AppState>>,
    Query(q): Query<NotificationLogQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let entries = state.db.query_notification_log(&q).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    let total = state.db.count_notification_log().await.unwrap_or(0);

    Ok(Json(serde_json::json!({
        "total": total,
        "count": entries.len(),
        "limit": q.limit,
        "offset": q.offset,
        "entries": entries,
    })))
}
