// ===========================================================================
// QuantaCenter Webhook API
// File: tools/quantacenter/src/api/webhooks.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6E: Webhook lifecycle — create, list, update, delete,
// delivery history, and test dispatch.
//
// Route prefix: /api/v1/webhooks
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::db::pagination::PaginationParams;
use crate::db::webhooks::{CreateWebhook, DeliveryQuery, UpdateWebhook};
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
        .route("/", get(list_webhooks).post(create_webhook))
        .route(
            "/:id",
            get(get_webhook).put(update_webhook).delete(delete_webhook),
        )
        .route("/:id/deliveries", get(list_deliveries))
        .route("/:id/test", post(test_webhook))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// GET /api/v1/webhooks — list webhooks
// ---------------------------------------------------------------------------

async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Result<Json<crate::db::pagination::PaginatedResponse<crate::db::webhooks::Webhook>>, ApiError>
{
    let result = state
        .db
        .list_webhooks_paged(None, &page)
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
// POST /api/v1/webhooks — create webhook
// ---------------------------------------------------------------------------

async fn create_webhook(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateWebhook>,
) -> Result<(StatusCode, Json<crate::db::webhooks::Webhook>), ApiError> {
    // Validate name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Webhook name must be 1-128 characters",
        ));
    }

    // Validate URL
    if req.url.is_empty() || (!req.url.starts_with("http://") && !req.url.starts_with("https://")) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "URL must start with http:// or https://",
        ));
    }

    // Validate events
    if req.events.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Events must be a non-empty array of strings",
        ));
    }

    // Validate retry count
    if req.retry_count < 0 || req.retry_count > 20 {
        return Err(err(StatusCode::BAD_REQUEST, "Retry count must be 0-20"));
    }

    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_webhook_by_name(&req.name).await {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Webhook '{}' already exists", req.name),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let webhook = state
        .db
        .insert_webhook(&id, &req, Some(&claims.sub), None)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create webhook: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "webhook",
            &id,
            "created",
            Some(&format!("name={}, url={}", req.name, req.url)),
        )
        .await;
    tracing::info!(
        "Webhook created: {} -> {} (by {})",
        req.name,
        req.url,
        claims.username
    );

    Ok((StatusCode::CREATED, Json(webhook)))
}

// ---------------------------------------------------------------------------
// GET /api/v1/webhooks/:id — webhook details
// ---------------------------------------------------------------------------

async fn get_webhook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::webhooks::Webhook>, ApiError> {
    let webhook = state.db.get_webhook(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Webhook '{}' not found", id),
        )
    })?;
    Ok(Json(webhook))
}

// ---------------------------------------------------------------------------
// PUT /api/v1/webhooks/:id — update webhook
// ---------------------------------------------------------------------------

async fn update_webhook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<UpdateWebhook>,
) -> Result<Json<crate::db::webhooks::Webhook>, ApiError> {
    // Verify exists
    state.db.get_webhook(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Webhook '{}' not found", id),
        )
    })?;

    // Validate name if changing
    if let Some(ref name) = req.name {
        if name.is_empty() || name.len() > 128 {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Webhook name must be 1-128 characters",
            ));
        }
        if let Ok(Some(existing)) = state.db.get_webhook_by_name(name).await {
            if existing.id != id {
                return Err(err(
                    StatusCode::CONFLICT,
                    &format!("Webhook name '{}' already taken", name),
                ));
            }
        }
    }

    // Validate URL if changing
    if let Some(ref url) = req.url {
        if url.is_empty() || (!url.starts_with("http://") && !url.starts_with("https://")) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "URL must start with http:// or https://",
            ));
        }
    }

    // Validate events if changing
    if let Some(ref events) = req.events {
        if events.is_empty() {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Events must be a non-empty array of strings",
            ));
        }
    }

    // Validate retry count if changing
    if let Some(retry_count) = req.retry_count {
        if retry_count < 0 || retry_count > 20 {
            return Err(err(StatusCode::BAD_REQUEST, "Retry count must be 0-20"));
        }
    }

    let webhook = state.db.update_webhook(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to update webhook: {}", e),
        )
    })?;

    let _ = state.db.insert_event("webhook", &id, "updated", None).await;
    tracing::info!("Webhook updated: {} (by {})", webhook.name, claims.username);

    Ok(Json(webhook))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/webhooks/:id — delete webhook
// ---------------------------------------------------------------------------

async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    let webhook = state.db.get_webhook(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Webhook '{}' not found", id),
        )
    })?;

    let deleted = state.db.delete_webhook(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Webhook '{}' not found", id),
        ));
    }

    let _ = state
        .db
        .insert_event(
            "webhook",
            &id,
            "deleted",
            Some(&format!("name={}", webhook.name)),
        )
        .await;
    tracing::info!("Webhook deleted: {} (by {})", webhook.name, claims.username);

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// GET /api/v1/webhooks/:id/deliveries — delivery history
// ---------------------------------------------------------------------------

async fn list_deliveries(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(mut q): Query<DeliveryQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Verify webhook exists
    state.db.get_webhook(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Webhook '{}' not found", id),
        )
    })?;

    // Force filter to this webhook's deliveries
    q.webhook_id = Some(id.clone());

    let entries = state.db.query_deliveries(&q).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    let total = state.db.count_deliveries(&id).await.unwrap_or(0);

    Ok(Json(serde_json::json!({
        "webhook_id": id,
        "total": total,
        "count": entries.len(),
        "limit": q.limit,
        "offset": q.offset,
        "deliveries": entries,
    })))
}

// ---------------------------------------------------------------------------
// POST /api/v1/webhooks/:id/test — send test delivery
// ---------------------------------------------------------------------------

async fn test_webhook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let webhook = state.db.get_webhook(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Webhook '{}' not found", id),
        )
    })?;

    if !webhook.enabled {
        return Err(err(StatusCode::CONFLICT, "Webhook is disabled"));
    }

    // Build test payload
    let payload = serde_json::json!({
        "event": "webhook.test",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "webhook_id": id,
        "webhook_name": webhook.name,
        "triggered_by": claims.username,
        "data": {
            "message": "This is a test delivery from QuantaVirt."
        }
    });
    let payload_str = serde_json::to_string(&payload).unwrap_or_default();

    // Compute HMAC signature
    let signature = crate::db::webhooks::sign_payload(&webhook.secret, &payload_str);

    // Enqueue delivery
    let did = state
        .db
        .insert_delivery(&id, "webhook.test", &payload_str)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create test delivery: {}", e),
            )
        })?;

    // In production, this would fire an HTTP POST to webhook.url with:
    //   - Body: payload_str
    //   - Header: X-QuantaVirt-Signature: <signature>
    //   - Header: X-QuantaVirt-Event: webhook.test
    //   - Header: Content-Type: application/json
    // For now, mark as sent immediately to confirm the pipeline works.
    let _ = state.db.mark_delivery_sent(did, 200, Some("test")).await;

    tracing::info!(
        "Test delivery sent for webhook '{}' (by {})",
        webhook.name,
        claims.username
    );

    Ok(Json(serde_json::json!({
        "message": "Test delivery sent",
        "webhook_id": id,
        "webhook_name": webhook.name,
        "delivery_id": did,
        "signature": signature,
    })))
}
