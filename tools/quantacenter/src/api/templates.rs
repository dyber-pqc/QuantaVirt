// ===========================================================================
// QuantaCenter VM Template & Clone API
// File: tools/quantacenter/src/api/templates.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6B: VM template lifecycle — create, list, deploy, delete.
// Also: VM cloning via POST /api/v1/vms/:id/clone.
//
// Route prefixes:
//   /api/v1/templates         — template CRUD & deploy
//   /api/v1/vms/:id/clone     — clone an existing VM
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::db::pagination::PaginationParams;
use crate::db::templates::{CloneVm, CreateTemplate, DeployTemplate};
use crate::scheduler;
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

/// Template routes: nested under /templates
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_templates).post(create_template))
        .route("/:id", get(get_template).delete(delete_template))
        .route("/:id/deploy", post(deploy_template))
}

/// VM clone route: nested under /vms/:vm_id/clone
pub fn clone_route() -> Router<Arc<AppState>> {
    Router::new().route("/", post(clone_vm))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// GET /api/v1/templates — list templates
// ---------------------------------------------------------------------------

async fn list_templates(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Result<
    Json<crate::db::pagination::PaginatedResponse<crate::db::templates::VmTemplate>>,
    ApiError,
> {
    let result = state
        .db
        .list_templates_paged(None, &page)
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
// POST /api/v1/templates — create template
// ---------------------------------------------------------------------------

async fn create_template(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateTemplate>,
) -> Result<(StatusCode, Json<crate::db::templates::VmTemplate>), ApiError> {
    // Validate name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Template name must be 1-128 characters",
        ));
    }

    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_template_by_name(&req.name).await {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Template '{}' already exists", req.name),
        ));
    }

    // If creating from a source VM, verify it exists
    if let Some(ref vm_id) = req.source_vm_id {
        state.db.get_vm(vm_id).await.map_err(|_| {
            err(
                StatusCode::NOT_FOUND,
                &format!("Source VM '{}' not found", vm_id),
            )
        })?;
    }

    // If referencing an image, verify it exists
    if let Some(ref img_id) = req.source_image_id {
        state.db.get_image(img_id).await.map_err(|_| {
            err(
                StatusCode::NOT_FOUND,
                &format!("Source image '{}' not found", img_id),
            )
        })?;
    }

    // Get project_id from source VM if available, otherwise None
    let project_id = if let Some(ref vm_id) = req.source_vm_id {
        let client = state.db.client().await.ok();
        match client {
            Some(c) => c
                .query_opt(
                    "SELECT project_id FROM vms WHERE id = $1",
                    &[&vm_id.as_str()],
                )
                .await
                .ok()
                .flatten()
                .and_then(|row| row.get::<usize, Option<String>>(0)),
            None => None,
        }
    } else {
        None
    };

    let id = uuid::Uuid::new_v4().to_string();
    let template = state
        .db
        .insert_template(&id, &req, Some(&claims.sub), project_id.as_deref())
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create template: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "template",
            &id,
            "created",
            Some(&format!("name={}", req.name)),
        )
        .await;
    tracing::info!("Template created: {} (by {})", req.name, claims.username);

    Ok((StatusCode::CREATED, Json(template)))
}

// ---------------------------------------------------------------------------
// GET /api/v1/templates/:id — template details
// ---------------------------------------------------------------------------

async fn get_template(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::templates::VmTemplate>, ApiError> {
    let template = state.db.get_template(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Template '{}' not found", id),
        )
    })?;
    Ok(Json(template))
}

// ---------------------------------------------------------------------------
// POST /api/v1/templates/:id/deploy — deploy VM from template
// ---------------------------------------------------------------------------

async fn deploy_template(
    State(state): State<Arc<AppState>>,
    Path(template_id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<DeployTemplate>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Validate VM name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "VM name must be 1-128 characters",
        ));
    }

    // Verify template exists
    let template = state.db.get_template(&template_id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Template '{}' not found", template_id),
        )
    })?;

    // Pick host via scheduler or explicit
    let vcpus = req.vcpus.unwrap_or(template.vcpus);
    let memory_mb = req.memory_mb.unwrap_or(template.memory_mb);

    let host_id = if let Some(ref hid) = req.host_id {
        hid.clone()
    } else {
        scheduler::pick_host(&state.db, vcpus, memory_mb)
            .await
            .map_err(|e| {
                err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &format!("No suitable host: {}", e),
                )
            })?
    };

    let new_vm_id = uuid::Uuid::new_v4().to_string();
    let (vm, boot_disk_id) = state
        .db
        .deploy_template(
            &template_id,
            &new_vm_id,
            &host_id,
            &req,
            Some(&claims.sub),
            template.project_id.as_deref(),
        )
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to deploy: {}", e),
            )
        })?;

    tracing::info!(
        "VM deployed from template '{}': {} on host {} (by {})",
        template.name,
        req.name,
        host_id,
        claims.username
    );

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "vm": vm,
            "boot_disk_id": boot_disk_id,
            "template_id": template_id,
            "template_name": template.name,
        })),
    ))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/templates/:id — delete template
// ---------------------------------------------------------------------------

async fn delete_template(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    let template = state.db.get_template(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Template '{}' not found", id),
        )
    })?;

    let deleted = state.db.delete_template(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Template '{}' not found", id),
        ));
    }

    let _ = state
        .db
        .insert_event(
            "template",
            &id,
            "deleted",
            Some(&format!("name={}", template.name)),
        )
        .await;
    tracing::info!(
        "Template deleted: {} (by {})",
        template.name,
        claims.username
    );

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// POST /api/v1/vms/:vm_id/clone — clone an existing VM
// ---------------------------------------------------------------------------

async fn clone_vm(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CloneVm>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Validate clone name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Clone name must be 1-128 characters",
        ));
    }

    // Verify source VM exists
    let source_vm = state
        .db
        .get_vm(&vm_id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("VM '{}' not found", vm_id)))?;

    // Source VM must be stopped for a consistent clone
    if source_vm.state != "stopped" {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("VM is '{}', must be 'stopped' to clone", source_vm.state),
        ));
    }

    let new_vm_id = uuid::Uuid::new_v4().to_string();
    let (vm, new_disk_ids) = state
        .db
        .clone_vm(&vm_id, &new_vm_id, &req, Some(&claims.sub))
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to clone: {}", e),
            )
        })?;

    tracing::info!(
        "VM cloned: {} → {} (by {})",
        vm_id,
        req.name,
        claims.username
    );

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "vm": vm,
            "source_vm_id": vm_id,
            "cloned_disk_ids": new_disk_ids,
        })),
    ))
}
