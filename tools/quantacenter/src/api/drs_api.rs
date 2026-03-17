// ===========================================================================
// QuantaCenter DRS API
// File: tools/quantacenter/src/api/drs_api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(drs_status))
        .route("/config", get(get_config).post(update_config))
        .route("/recommendations", get(list_recommendations))
        .route("/approve/:id", post(approve_recommendation))
        .route("/run", post(run_drs))
}

async fn drs_status(State(state): State<Arc<AppState>>) -> Json<crate::db::drs::DrsConfig> {
    let config = state
        .db
        .get_drs_config()
        .await
        .unwrap_or(crate::db::drs::DrsConfig {
            mode: "disabled".into(),
            threshold: 1.0,
            max_migrations_per_cycle: 2,
            interval_secs: 300,
            enabled: false,
        });
    Json(config)
}

async fn get_config(State(state): State<Arc<AppState>>) -> Json<crate::db::drs::DrsConfig> {
    drs_status(State(state)).await
}

async fn update_config(
    State(state): State<Arc<AppState>>,
    Json(config): Json<crate::db::drs::DrsConfig>,
) -> Result<Json<crate::db::drs::DrsConfig>, (StatusCode, Json<ErrorResponse>)> {
    state.db.update_drs_config(&config).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to update DRS config: {}", e),
            }),
        )
    })?;
    Ok(Json(config))
}

async fn list_recommendations(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<crate::db::drs::DrsRecommendation>> {
    let recs = state
        .db
        .list_drs_recommendations()
        .await
        .unwrap_or_default();
    Json(recs)
}

async fn approve_recommendation(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.approve_drs_recommendation(&id).await {
        Ok(true) => {
            let _ = state
                .db
                .insert_event("drs", &id, "recommendation_approved", None)
                .await;
            Ok(StatusCode::OK)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Recommendation '{}' not found or already resolved", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to approve: {}", e),
            }),
        )),
    }
}

async fn run_drs(
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::drs::DrsEvaluation>, (StatusCode, Json<ErrorResponse>)> {
    let config = state.db.get_drs_config().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to read DRS config: {}", e),
            }),
        )
    })?;

    crate::drs::evaluate_cluster(&state.db, config.threshold)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("DRS evaluation failed: {}", e),
                }),
            )
        })
}
