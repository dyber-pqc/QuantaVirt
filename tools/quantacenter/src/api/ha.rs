// ===========================================================================
// QuantaCenter HA API
// File: tools/quantacenter/src/api/ha.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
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
        .route("/status", get(ha_status))
        .route("/events", get(ha_events))
        .route("/simulate/:host_id", post(simulate_failover))
        .route("/vms/:vm_id", put(set_vm_ha).get(get_vm_ha))
}

#[derive(Serialize)]
struct HaStatusResponse {
    enabled: bool,
    hosts_protected: i64,
    vms_protected: i64,
    hosts_faulted: i64,
}

async fn ha_status(State(state): State<Arc<AppState>>) -> Json<HaStatusResponse> {
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let hosts_protected = hosts.iter().filter(|h| h.state == "online").count() as i64;
    let hosts_faulted = hosts
        .iter()
        .filter(|h| h.state == "faulted" || h.state == "fencing" || h.state == "fenced")
        .count() as i64;
    let vms_protected = state.db.count_ha_vms().await.unwrap_or(0);

    Json(HaStatusResponse {
        enabled: true,
        hosts_protected,
        vms_protected,
        hosts_faulted,
    })
}

async fn ha_events(State(state): State<Arc<AppState>>) -> Json<Vec<crate::db::ha::HaEvent>> {
    let events = state.db.list_ha_events(50).await.unwrap_or_default();
    Json(events)
}

#[derive(Deserialize)]
struct SetHaRequest {
    enabled: bool,
    #[serde(default)]
    priority: i64,
}

async fn set_vm_ha(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
    Json(req): Json<SetHaRequest>,
) -> Result<Json<crate::db::ha::HaPolicy>, (StatusCode, Json<ErrorResponse>)> {
    // Verify VM exists
    state.db.get_vm(&vm_id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", vm_id),
            }),
        )
    })?;

    state
        .db
        .set_vm_ha_enabled(&vm_id, req.enabled, req.priority)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to set HA: {}", e),
                }),
            )
        })?;

    let policy = state
        .db
        .get_vm_ha_policy(&vm_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to get HA policy: {}", e),
                }),
            )
        })?
        .unwrap_or(crate::db::ha::HaPolicy {
            vm_id: vm_id.clone(),
            enabled: req.enabled,
            priority: req.priority,
            restart_order: 0,
        });

    let _ = state
        .db
        .insert_event(
            "vm",
            &vm_id,
            if req.enabled {
                "ha_enabled"
            } else {
                "ha_disabled"
            },
            Some(&format!("priority={}", req.priority)),
        )
        .await;

    Ok(Json(policy))
}

async fn get_vm_ha(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
) -> Result<Json<crate::db::ha::HaPolicy>, (StatusCode, Json<ErrorResponse>)> {
    let policy = state
        .db
        .get_vm_ha_policy(&vm_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("{}", e),
                }),
            )
        })?
        .unwrap_or(crate::db::ha::HaPolicy {
            vm_id: vm_id.clone(),
            enabled: false,
            priority: 0,
            restart_order: 0,
        });

    Ok(Json(policy))
}

async fn simulate_failover(
    State(state): State<Arc<AppState>>,
    Path(host_id): Path<String>,
) -> Result<Json<crate::ha::recovery::RecoverySummary>, (StatusCode, Json<ErrorResponse>)> {
    crate::ha::recovery::simulate_failover(&state.db, &host_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Simulation failed: {}", e),
                }),
            )
        })
        .map(Json)
}
