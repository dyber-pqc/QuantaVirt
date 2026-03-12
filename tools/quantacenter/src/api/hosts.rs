// ===========================================================================
// QuantaCenter Host API
// File: tools/quantacenter/src/api/hosts.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::db::hosts::CreateHost;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", post(register_host).get(list_hosts))
        .route("/:id", get(get_host).delete(deregister_host))
        .route("/:id/maintenance", put(toggle_maintenance))
}

async fn register_host(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateHost>,
) -> Result<(StatusCode, Json<crate::db::hosts::Host>), (StatusCode, Json<ErrorResponse>)> {
    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_host_by_name(&req.name) {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("Host '{}' already registered", req.name),
            }),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_host(&id, &req) {
        Ok(host) => {
            let _ = state.db.insert_event("host", &id, "registered", Some(&req.address));
            tracing::info!("Host registered: {} ({})", req.name, req.address);
            Ok((StatusCode::CREATED, Json(host)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to register host: {}", e),
            }),
        )),
    }
}

async fn list_hosts(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<crate::db::hosts::Host>> {
    let hosts = state.db.list_hosts().unwrap_or_default();
    Json(hosts)
}

async fn get_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    match state.db.get_host(&id) {
        Ok(host) => Ok(Json(host)),
        Err(_) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )),
    }
}

async fn deregister_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_host(&id) {
        Ok(true) => {
            let _ = state.db.insert_event("host", &id, "deregistered", None);
            tracing::info!("Host deregistered: {}", id);
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to deregister: {}", e),
            }),
        )),
    }
}

#[derive(Deserialize)]
pub struct MaintenanceRequest {
    pub enable: bool,
}

async fn toggle_maintenance(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<MaintenanceRequest>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    let new_state = if req.enable { "maintenance" } else { "online" };
    match state.db.update_host_state(&id, new_state) {
        Ok(()) => {
            let action = if req.enable {
                "entered_maintenance"
            } else {
                "exited_maintenance"
            };
            let _ = state.db.insert_event("host", &id, action, None);
            match state.db.get_host(&id) {
                Ok(host) => Ok(Json(host)),
                Err(_) => Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: format!("Host '{}' not found", id),
                    }),
                )),
            }
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to update state: {}", e),
            }),
        )),
    }
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}
