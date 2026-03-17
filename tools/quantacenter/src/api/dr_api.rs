// ===========================================================================
// QuantaCenter Disaster Recovery API
// File: tools/quantacenter/src/api/dr_api.rs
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
use serde::Deserialize;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(dr_status))
        .route("/pairs", get(list_pairs).post(create_pair))
        .route("/pairs/:id", get(get_pair).delete(delete_pair))
        .route("/failover/:id", post(do_failover))
        .route("/failback/:id", post(do_failback))
        .route("/test/:id", post(test_failover))
}

async fn dr_status(State(state): State<Arc<AppState>>) -> Json<crate::db::dr::DrStatus> {
    let status = state
        .db
        .get_dr_status()
        .await
        .unwrap_or(crate::db::dr::DrStatus {
            pairs_total: 0,
            pairs_active: 0,
            vms_protected: 0,
        });
    Json(status)
}

async fn list_pairs(State(state): State<Arc<AppState>>) -> Json<Vec<crate::db::dr::DrPair>> {
    let pairs = state.db.list_dr_pairs().await.unwrap_or_default();
    Json(pairs)
}

#[derive(Deserialize)]
struct CreatePairRequest {
    remote_url: String,
}

async fn create_pair(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePairRequest>,
) -> Result<(StatusCode, Json<crate::db::dr::DrPair>), (StatusCode, Json<ErrorResponse>)> {
    crate::dr::create_pair(&state.db, &req.remote_url)
        .await
        .map(|pair| (StatusCode::CREATED, Json(pair)))
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create DR pair: {}", e),
                }),
            )
        })
}

async fn get_pair(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::dr::DrPair>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_dr_pair(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("DR pair '{}' not found", id),
            }),
        )
    })
}

async fn delete_pair(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_dr_pair(&id).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("DR pair '{}' not found", id),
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
struct FailoverRequest {
    #[serde(default = "default_mode")]
    mode: String,
}

fn default_mode() -> String {
    "planned".to_string()
}

async fn do_failover(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<FailoverRequest>,
) -> Result<Json<crate::dr::FailoverResult>, (StatusCode, Json<ErrorResponse>)> {
    crate::dr::failover(&state.db, &id, &req.mode)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failover failed: {}", e),
                }),
            )
        })
}

async fn do_failback(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::dr::FailoverResult>, (StatusCode, Json<ErrorResponse>)> {
    crate::dr::failback(&state.db, &id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failback failed: {}", e),
                }),
            )
        })
}

async fn test_failover(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::dr::FailoverResult>, (StatusCode, Json<ErrorResponse>)> {
    crate::dr::failover(&state.db, &id, "test")
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Test failover failed: {}", e),
                }),
            )
        })
}
