// ===========================================================================
// QuantaCenter Migration API
// File: tools/quantacenter/src/api/migrations.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::events::MigrationRecord;
use axum::{
    extract::State,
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
}

#[derive(Deserialize)]
pub struct MigrateRequest {
    pub vm_id: String,
    pub dst_host_id: String,
}

async fn trigger_migration(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MigrateRequest>,
) -> Result<(StatusCode, Json<MigrationRecord>), (StatusCode, Json<ErrorResponse>)> {
    // Verify VM exists and is running
    let vm = state.db.get_vm(&req.vm_id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", req.vm_id),
            }),
        )
    })?;

    if vm.state != "running" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("VM must be running to migrate (current: {})", vm.state),
            }),
        ));
    }

    let src_host = match vm.host_id.clone() {
        Some(h) if !h.is_empty() => h,
        _ => {
            return Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "VM is not assigned to a host — cannot migrate".into(),
                }),
            ));
        }
    };
    if src_host == req.dst_host_id {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Source and destination hosts are the same".into(),
            }),
        ));
    }

    // Verify destination host exists and is online
    let dst = state.db.get_host(&req.dst_host_id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Destination host '{}' not found", req.dst_host_id),
            }),
        )
    })?;
    if dst.state != "online" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("Destination host is '{}', must be online", dst.state),
            }),
        ));
    }

    // Create migration record
    let mig_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let record = MigrationRecord {
        id: mig_id.clone(),
        vm_id: req.vm_id.clone(),
        src_host: src_host.clone(),
        dst_host: req.dst_host_id.clone(),
        state: "in_progress".into(),
        started_at: Some(now),
        completed_at: None,
        error: None,
    };

    state.db.insert_migration(&record).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create migration: {}", e),
            }),
        )
    })?;

    // Proxy migration to source host agent
    if let Ok(host) = state.db.get_host(&src_host).await {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .unwrap_or_default();
        let url = format!("{}/api/v1/vms/{}/migrate", host.address, req.vm_id);
        let body = serde_json::json!({
            "dst_host_id": req.dst_host_id,
            "dst_address": dst.address,
        });
        match client.post(&url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => {
                tracing::info!(
                    "Migration {} proxied to host {}: VM {} → {}",
                    mig_id,
                    host.name,
                    req.vm_id,
                    req.dst_host_id
                );
            }
            Ok(resp) => {
                tracing::warn!(
                    "Host {} returned {} for migration (completing state update)",
                    host.name,
                    resp.status()
                );
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to reach host {} for migration: {} (completing state update)",
                    host.name,
                    e
                );
            }
        }
    }

    // Update VM host assignment
    let _ = state.db.update_vm_host(&req.vm_id, &req.dst_host_id).await;
    let _ = state
        .db
        .update_migration_state(&mig_id, "completed", None)
        .await;

    let _ = state
        .db
        .insert_event(
            "migration",
            &mig_id,
            "completed",
            Some(&format!(
                "vm={} {} -> {}",
                req.vm_id, src_host, req.dst_host_id
            )),
        )
        .await;

    // Return the completed record
    let final_record = MigrationRecord {
        state: "completed".into(),
        completed_at: Some(chrono::Utc::now().to_rfc3339()),
        ..record
    };

    Ok((StatusCode::CREATED, Json(final_record)))
}

async fn list_migrations(State(state): State<Arc<AppState>>) -> Json<Vec<MigrationRecord>> {
    Json(state.db.list_migrations().await.unwrap_or_default())
}
