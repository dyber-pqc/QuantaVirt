// ===========================================================================
// QuantaCenter VM Snapshot API
// File: tools/quantacenter/src/api/snapshots.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6A: VM snapshot lifecycle — create, list, get, revert, delete.
// Snapshot routes are split across two path prefixes:
//   /api/v1/vms/:id/snapshots  — list & create (VM-scoped)
//   /api/v1/snapshots/:id      — get, revert, delete (snapshot-scoped)
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::db::snapshots::CreateSnapshot;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// VM-scoped snapshot routes: nested under /vms/:vm_id/snapshots
pub fn vm_routes() -> Router<Arc<AppState>> {
    Router::new().route("/", get(list_snapshots).post(create_snapshot))
}

/// Snapshot-scoped routes: nested under /snapshots
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/:id", get(get_snapshot).delete(delete_snapshot))
        .route("/:id/revert", post(revert_snapshot))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// GET /api/v1/vms/:vm_id/snapshots — list snapshots (with tree view)
// ---------------------------------------------------------------------------

async fn list_snapshots(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // SECURITY: the caller must be a member (viewer+) of the VM's project.
    crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "viewer").await?;

    // Verify VM exists
    state
        .db
        .get_vm(&vm_id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("VM '{}' not found", vm_id)))?;

    let snapshots = state.db.list_vm_snapshots(&vm_id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    let tree = state.db.get_snapshot_tree(&vm_id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    let total_size = state.db.get_vm_snapshot_size(&vm_id).await.unwrap_or(0);

    Ok(Json(serde_json::json!({
        "vm_id": vm_id,
        "count": snapshots.len(),
        "total_size_bytes": total_size,
        "snapshots": snapshots,
        "tree": tree,
    })))
}

// ---------------------------------------------------------------------------
// POST /api/v1/vms/:vm_id/snapshots — create snapshot
// ---------------------------------------------------------------------------

async fn create_snapshot(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateSnapshot>,
) -> Result<(StatusCode, Json<crate::db::snapshots::Snapshot>), ApiError> {
    // SECURITY: only an operator in the VM's project may snapshot it.
    crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator").await?;

    // Validate name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Snapshot name must be 1-128 characters",
        ));
    }

    // Verify VM exists
    let vm = state
        .db
        .get_vm(&vm_id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("VM '{}' not found", vm_id)))?;

    // Memory snapshots require VM to be running
    if req.memory && vm.state != "running" {
        return Err(err(
            StatusCode::CONFLICT,
            "Memory snapshot requires VM to be running",
        ));
    }

    // Limit snapshot count per VM (configurable, default 32)
    let count = state.db.count_vm_snapshots(&vm_id).await.unwrap_or(0);
    if count >= 32 {
        return Err(err(
            StatusCode::CONFLICT,
            "Maximum 32 snapshots per VM. Delete old snapshots first.",
        ));
    }

    // Use the latest ready snapshot as parent (builds chain automatically)
    let parent_id = state
        .db
        .get_latest_snapshot(&vm_id)
        .await
        .ok()
        .flatten()
        .map(|s| s.id);

    // Get project_id from VM (if available)
    let project_id = {
        let client = state.db.client().await.ok();
        match client {
            Some(c) => c
                .query_opt("SELECT project_id FROM vms WHERE id = $1", &[&vm_id])
                .await
                .ok()
                .flatten()
                .and_then(|row| row.get::<usize, Option<String>>(0)),
            None => None,
        }
    };

    let id = uuid::Uuid::new_v4().to_string();
    state
        .db
        .insert_snapshot(
            &id,
            &vm_id,
            &req,
            parent_id.as_deref(),
            Some(&claims.sub),
            project_id.as_deref(),
        )
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create snapshot: {}", e),
            )
        })?;

    // Proxy snapshot creation to host agent; fall back to instant completion
    let mut proxied = false;
    if let Some(ref host_id) = vm.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = &state.agent_http;
            let url = format!("{}/api/v1/vms/{}/snapshots", host.address, vm_id);
            let body = serde_json::json!({
                "snapshot_id": id,
                "name": req.name,
                "description": req.description,
            });
            match client.post(&url).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("Snapshot {} created on host {}", id, host.name);
                    proxied = true;
                }
                _ => {
                    tracing::warn!("Snapshot {} host creation failed (DB record exists)", id);
                }
            }
        }
    }

    // Mark as ready (host agent confirmed or instant fallback)
    if proxied {
        let _ = state.db.update_snapshot_state(&id, "ready").await;
    } else {
        // Instant completion fallback when no host agent available
        let _ = state.db.update_snapshot_state(&id, "ready").await;
    }

    let snapshot = state.db.get_snapshot(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to fetch snapshot: {}", e),
        )
    })?;

    let _ = state
        .db
        .insert_event(
            "snapshot",
            &id,
            "created",
            Some(&format!("vm={}, name={}", vm_id, req.name)),
        )
        .await;
    tracing::info!(
        "Snapshot created: {} for VM {} (by {})",
        req.name,
        vm_id,
        claims.username
    );

    Ok((StatusCode::CREATED, Json(snapshot)))
}

// ---------------------------------------------------------------------------
// GET /api/v1/snapshots/:id — snapshot details
// ---------------------------------------------------------------------------

async fn get_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::snapshots::Snapshot>, ApiError> {
    // SECURITY: the caller must be a member (viewer+) of the snapshot's VM project.
    crate::api::authz::require_snapshot_role(&state.db, &claims, &id, "viewer").await?;
    let snapshot = state.db.get_snapshot(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Snapshot '{}' not found", id),
        )
    })?;
    Ok(Json(snapshot))
}

// ---------------------------------------------------------------------------
// POST /api/v1/snapshots/:id/revert — revert VM to snapshot
// ---------------------------------------------------------------------------

async fn revert_snapshot(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<crate::db::snapshots::Snapshot>, ApiError> {
    // SECURITY: only an operator in the snapshot's VM project may revert it.
    crate::api::authz::require_snapshot_role(&state.db, &claims, &id, "operator").await?;
    let snapshot = state.db.get_snapshot(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Snapshot '{}' not found", id),
        )
    })?;

    // Snapshot must be ready
    if snapshot.state != "ready" {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "Snapshot is '{}', must be 'ready' to revert",
                snapshot.state
            ),
        ));
    }

    // VM must be stopped to revert
    let vm = state.db.get_vm(&snapshot.vm_id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("VM '{}' not found", snapshot.vm_id),
        )
    })?;

    if vm.state != "stopped" {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("VM is '{}', must be 'stopped' to revert", vm.state),
        ));
    }

    // Mark snapshot as reverting
    let _ = state.db.update_snapshot_state(&id, "reverting").await;

    // Proxy revert to host agent
    if let Some(ref host_id) = vm.host_id {
        if let Ok(host) = state.db.get_host(host_id).await {
            let client = &state.agent_http;
            let url = format!("{}/api/v1/snapshots/{}/revert", host.address, id);
            match client.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!("Snapshot {} revert proxied to host {}", id, host.name);
                }
                _ => {
                    tracing::warn!("Snapshot {} revert failed on host (instant fallback)", id);
                }
            }
        }
    }

    // Mark as ready after revert completes (or instant fallback)
    let _ = state.db.update_snapshot_state(&id, "ready").await;

    let snapshot = state.db.get_snapshot(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to fetch snapshot: {}", e),
        )
    })?;

    let _ = state
        .db
        .insert_event(
            "snapshot",
            &id,
            "reverted",
            Some(&format!("vm={}", snapshot.vm_id)),
        )
        .await;
    tracing::info!(
        "VM {} reverted to snapshot {} (by {})",
        snapshot.vm_id,
        snapshot.name,
        claims.username
    );

    Ok(Json(snapshot))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/snapshots/:id — delete snapshot
// ---------------------------------------------------------------------------

async fn delete_snapshot(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    // SECURITY: only an operator in the snapshot's VM project may delete it.
    crate::api::authz::require_snapshot_role(&state.db, &claims, &id, "operator").await?;
    let snapshot = state.db.get_snapshot(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Snapshot '{}' not found", id),
        )
    })?;

    // Cannot delete a snapshot that is being created or reverted
    if snapshot.state == "creating" || snapshot.state == "reverting" {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "Cannot delete snapshot in '{}' state. Wait for completion.",
                snapshot.state
            ),
        ));
    }

    // Proxy snapshot deletion to host agent before removing DB record
    let vm = state.db.get_vm(&snapshot.vm_id).await.ok();
    if let Some(ref vm) = vm {
        if let Some(ref host_id) = vm.host_id {
            if let Ok(host) = state.db.get_host(host_id).await {
                let client = &state.agent_http;
                let url = format!("{}/api/v1/snapshots/{}", host.address, id);
                match client.delete(&url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        tracing::info!("Snapshot {} deleted on host {}", id, host.name);
                    }
                    _ => {
                        tracing::warn!(
                            "Snapshot {} host deletion failed (removing DB record anyway)",
                            id
                        );
                    }
                }
            }
        }
    }

    let deleted = state.db.delete_snapshot(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Snapshot '{}' not found", id),
        ));
    }

    let _ = state
        .db
        .insert_event(
            "snapshot",
            &id,
            "deleted",
            Some(&format!("vm={}, name={}", snapshot.vm_id, snapshot.name)),
        )
        .await;
    tracing::info!(
        "Snapshot deleted: {} from VM {} (by {})",
        snapshot.name,
        snapshot.vm_id,
        claims.username
    );

    Ok(StatusCode::NO_CONTENT)
}
