// ===========================================================================
// QuantaCenter Migration API
// File: tools/quantacenter/src/api/migrations.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
//   GET  /api/v1/migrations              all migrations (newest first)
//   POST /api/v1/migrations/trigger      start one (queued until slots free)
//   GET  /api/v1/migrations/:id          one, with QEMU progress
//   POST /api/v1/migrations/:id/cancel   cancel a queued or running one
//
// The orchestration (agents, PQ tunnel, limits) is in crate::migration.

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::events::MigrationRecord;
use crate::migration::MigrateOptions;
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
        .route("/", get(list_migrations))
        .route("/trigger", post(trigger_migration))
        .route("/:id", get(get_migration))
        .route("/:id/cancel", post(cancel_migration))
}

#[derive(Deserialize)]
pub struct MigrateRequest {
    pub vm_id: String,
    pub dst_host_id: String,
    #[serde(flatten)]
    pub options: MigrateOptions,
}

type ApiError = (StatusCode, Json<ErrorResponse>);

fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(ErrorResponse { error: msg.into() }))
}

/// Check that `vm_id` can move to `dst_host_id` now; returns the VM and
/// both hosts.
pub(crate) async fn check_migration(
    state: &AppState,
    vm_id: &str,
    dst_host_id: &str,
) -> Result<
    (
        crate::db::vms::Vm,
        crate::db::hosts::Host,
        crate::db::hosts::Host,
    ),
    ApiError,
> {
    let vm = state
        .db
        .get_vm(vm_id)
        .await
        .map_err(|_| api_err(StatusCode::NOT_FOUND, format!("VM '{}' not found", vm_id)))?;
    if vm.state != "running" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("VM must be running to migrate (current: {})", vm.state),
        ));
    }
    if let Some(why) = vm.bound_to_host() {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("VM '{}' cannot be migrated: {}", vm.id, why),
        ));
    }
    let src_host_id = match vm.host_id.clone() {
        Some(h) if !h.is_empty() => h,
        _ => {
            return Err(api_err(
                StatusCode::CONFLICT,
                "VM is not assigned to a host — cannot migrate",
            ))
        }
    };
    if src_host_id == dst_host_id {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Source and destination hosts are the same",
        ));
    }
    let src = state.db.get_host(&src_host_id).await.map_err(|_| {
        api_err(
            StatusCode::CONFLICT,
            format!("Source host '{}' not found", src_host_id),
        )
    })?;
    let dst = state.db.get_host(dst_host_id).await.map_err(|_| {
        api_err(
            StatusCode::NOT_FOUND,
            format!("Destination host '{}' not found", dst_host_id),
        )
    })?;
    if dst.state != "online" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("Destination host is '{}', must be online", dst.state),
        ));
    }
    if crate::migration::address_host(&dst.address).is_none() {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "Destination host address '{}' is not a URL with a host",
                dst.address
            ),
        ));
    }
    let busy = state
        .db
        .list_active_migrations()
        .await
        .unwrap_or_default()
        .into_iter()
        .any(|m| m.vm_id == vm.id);
    if busy {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("VM '{}' is already being migrated", vm.id),
        ));
    }
    Ok((vm, src, dst))
}

/// POST /api/v1/migrations/trigger: checks the request, records the
/// migration as queued and runs it in the background. Poll
/// GET /api/v1/migrations/:id for progress and the outcome.
async fn trigger_migration(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MigrateRequest>,
) -> Result<(StatusCode, Json<MigrationRecord>), ApiError> {
    req.options
        .validate()
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let (vm, src, dst) = check_migration(&state, &req.vm_id, &req.dst_host_id).await?;
    let record = state
        .migrations
        .submit(state.clone(), vm, src, dst, req.options, "manual")
        .await
        .map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to create migration: {}", e),
            )
        })?;
    Ok((StatusCode::ACCEPTED, Json(record)))
}

async fn list_migrations(State(state): State<Arc<AppState>>) -> Json<Vec<MigrationRecord>> {
    Json(state.db.list_migrations().await.unwrap_or_default())
}

async fn get_migration(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<MigrationRecord>, ApiError> {
    match state.db.get_migration(&id).await {
        Ok(Some(m)) => Ok(Json(m)),
        Ok(None) => Err(api_err(
            StatusCode::NOT_FOUND,
            format!("migration '{id}' not found"),
        )),
        Err(e) => Err(api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

/// POST /api/v1/migrations/:id/cancel: a queued migration never starts; a
/// running one is cancelled in QEMU and the VM stays on the source.
async fn cancel_migration(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<MigrationRecord>), ApiError> {
    let rec = match state.db.get_migration(&id).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            return Err(api_err(
                StatusCode::NOT_FOUND,
                format!("migration '{id}' not found"),
            ))
        }
        Err(e) => return Err(api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    };
    if crate::db::events::MIGRATION_DONE_STATES.contains(&rec.state.as_str()) {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("migration is already {}", rec.state),
        ));
    }
    if !state.migrations.cancel(&state, &id).await {
        return Err(api_err(
            StatusCode::CONFLICT,
            "migration is not running in this QuantaCenter",
        ));
    }
    let rec = state
        .db
        .get_migration(&id)
        .await
        .ok()
        .flatten()
        .unwrap_or(rec);
    Ok((StatusCode::ACCEPTED, Json(rec)))
}
