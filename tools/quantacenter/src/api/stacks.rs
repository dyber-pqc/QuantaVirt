// ===========================================================================
// QuantaCenter Automation (Stacks) API
// File: tools/quantacenter/src/api/stacks.rs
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
        .route("/", get(list_stacks))
        .route("/apply", post(apply_stack))
        .route("/:name", get(get_stack).delete(destroy_stack))
        .route("/:name/plan", post(plan_stack))
}

async fn list_stacks(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::automation::Stack>> {
    match state.db.list_stacks_paged(&page).await {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

#[derive(Deserialize)]
struct ApplyRequest {
    definition: String,
}

async fn apply_stack(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApplyRequest>,
) -> Result<Json<crate::automation::ApplyResult>, (StatusCode, Json<ErrorResponse>)> {
    let def = crate::automation::parse_stack(&req.definition).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid stack definition: {}", e),
            }),
        )
    })?;

    crate::automation::apply_stack(&state.db, &def)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to apply stack: {}", e),
                }),
            )
        })
}

async fn get_stack(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<crate::db::automation::Stack>, (StatusCode, Json<ErrorResponse>)> {
    match state.db.get_stack_by_name(&name).await {
        Ok(Some(stack)) => Ok(Json(stack)),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Stack '{}' not found", name),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to get stack: {}", e),
            }),
        )),
    }
}

async fn destroy_stack(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<Vec<String>>, (StatusCode, Json<ErrorResponse>)> {
    crate::automation::destroy_stack(&state.db, &name)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to destroy stack: {}", e),
                }),
            )
        })
}

async fn plan_stack(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApplyRequest>,
) -> Result<Json<crate::automation::ApplyResult>, (StatusCode, Json<ErrorResponse>)> {
    let def = crate::automation::parse_stack(&req.definition).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid stack definition: {}", e),
            }),
        )
    })?;

    crate::automation::plan_stack(&state.db, &def)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to plan stack: {}", e),
                }),
            )
        })
}
