// ===========================================================================
// QuantaCenter Metrics & Alerts API
// File: tools/quantacenter/src/api/metrics_api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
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
        .route("/query", get(query_metrics))
        .route("/hosts/:id/summary", get(host_metrics_summary))
        .route("/alerts", get(list_alerts).post(create_alert))
        .route("/alerts/firing", get(firing_alerts))
        .route("/alerts/:id", get(get_alert).delete(delete_alert))
}

#[derive(Deserialize)]
struct MetricQuery {
    host: String,
    metric: String,
    #[serde(default = "default_range")]
    range: String,
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_range() -> String {
    "1h".to_string()
}
fn default_limit() -> i64 {
    100
}

fn range_to_since(range: &str) -> String {
    let duration = match range {
        "5m" => chrono::Duration::minutes(5),
        "15m" => chrono::Duration::minutes(15),
        "1h" => chrono::Duration::hours(1),
        "6h" => chrono::Duration::hours(6),
        "24h" | "1d" => chrono::Duration::hours(24),
        "7d" => chrono::Duration::days(7),
        _ => chrono::Duration::hours(1),
    };
    (chrono::Utc::now() - duration).to_rfc3339()
}

async fn query_metrics(
    State(state): State<Arc<AppState>>,
    Query(params): Query<MetricQuery>,
) -> Json<Vec<crate::db::metrics::MetricSample>> {
    let since = range_to_since(&params.range);
    let samples = state
        .db
        .query_metrics(&params.host, &params.metric, &since, params.limit)
        .await
        .unwrap_or_default();
    Json(samples)
}

async fn host_metrics_summary(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Json<Vec<crate::db::metrics::MetricSample>> {
    let summary = state
        .db
        .get_host_metrics_summary(&id)
        .await
        .unwrap_or_default();
    Json(summary)
}

async fn list_alerts(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<crate::db::metrics::AlertRule>> {
    let rules = state.db.list_alert_rules().await.unwrap_or_default();
    Json(rules)
}

async fn create_alert(
    State(state): State<Arc<AppState>>,
    Json(req): Json<crate::db::metrics::CreateAlertRule>,
) -> Result<(StatusCode, Json<crate::db::metrics::AlertRule>), (StatusCode, Json<ErrorResponse>)> {
    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_alert_rule(&id, &req).await {
        Ok(rule) => Ok((StatusCode::CREATED, Json(rule))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create alert: {}", e),
            }),
        )),
    }
}

async fn get_alert(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::metrics::AlertRule>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_alert_rule(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Alert '{}' not found: {}", id, e),
            }),
        )
    })
}

async fn delete_alert(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_alert_rule(&id).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Alert '{}' not found", id),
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

async fn firing_alerts(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<crate::db::metrics::AlertEvent>> {
    let alerts = state.db.list_firing_alerts().await.unwrap_or_default();
    Json(alerts)
}
