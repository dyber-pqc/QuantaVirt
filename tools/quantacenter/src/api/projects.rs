// ===========================================================================
// QuantaCenter Project / Multi-Tenancy API
// File: tools/quantacenter/src/api/projects.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 5A: Project CRUD and membership management.
// Admins can create/delete projects and manage all memberships.
// Project owners/admins can manage their own project members.
// All authenticated users can list their accessible projects.
// ===========================================================================

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::db::pagination::PaginationParams;
use crate::db::projects::{AddMember, CreateProject, UpdateProject, VALID_PROJECT_ROLES};
use crate::db::quotas::SetQuotas;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
    Extension, Json, Router,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_projects).post(create_project))
        .route(
            "/:id",
            get(get_project).put(update_project).delete(delete_project),
        )
        .route("/:id/members", get(list_members).post(add_member))
        .route("/:id/members/:uid", axum::routing::delete(remove_member))
        // Phase 5B: Resource quotas
        .route("/:id/quotas", get(get_quotas).put(set_quotas))
        .route(
            "/:id/quotas/recalculate",
            axum::routing::post(recalculate_quotas),
        )
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// Permission helpers
// ---------------------------------------------------------------------------

/// Check that the caller has at least `min_role` within the project,
/// OR is a global admin (bypasses project-level checks).
async fn require_project_role(
    db: &crate::db::Database,
    claims: &Claims,
    project_id: &str,
    min_role: &str,
) -> Result<(), ApiError> {
    // Global admin bypasses project-level checks
    if claims.role == "admin" {
        return Ok(());
    }

    let member_role = db
        .get_project_member_role(project_id, &claims.sub)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "DB error"))?;

    match member_role {
        Some(role) => {
            if crate::db::projects::project_role_level(&role)
                >= crate::db::projects::project_role_level(min_role)
            {
                Ok(())
            } else {
                Err(err(
                    StatusCode::FORBIDDEN,
                    &format!("Requires project role '{}' or higher", min_role),
                ))
            }
        }
        None => Err(err(StatusCode::FORBIDDEN, "Not a member of this project")),
    }
}

// ---------------------------------------------------------------------------
// GET /api/v1/projects — list accessible projects
// ---------------------------------------------------------------------------

async fn list_projects(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Query(page): Query<PaginationParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if claims.role == "admin" {
        // Admins see all projects (paginated)
        let result = state.db.list_projects_paged(&page).await.map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?;
        Ok(Json(serde_json::to_value(result).unwrap()))
    } else {
        // Non-admins see only their projects (no pagination — bounded by membership)
        let projects = state
            .db
            .list_projects_for_user(&claims.sub)
            .await
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("DB error: {}", e),
                )
            })?;
        Ok(Json(serde_json::json!({
            "data": projects,
            "total": projects.len(),
            "limit": page.limit(),
            "offset": page.offset(),
        })))
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/projects — create project (admin only)
// ---------------------------------------------------------------------------

async fn create_project(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateProject>,
) -> Result<(StatusCode, Json<crate::db::projects::Project>), ApiError> {
    require_role(&claims, "admin")?;

    // Validate name
    if req.name.is_empty() || req.name.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Project name must be 1-128 characters",
        ));
    }

    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_project_by_name(&req.name).await {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Project '{}' already exists", req.name),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let project = state
        .db
        .insert_project(&id, &req, &claims.sub)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create project: {}", e),
            )
        })?;

    // Initialize default quotas (all unlimited)
    let _ = state.db.init_project_quotas(&id).await;

    let _ = state
        .db
        .insert_event("project", &id, "created", Some(&req.name))
        .await;
    tracing::info!("Project created: {} (by {})", req.name, claims.username);

    Ok((StatusCode::CREATED, Json(project)))
}

// ---------------------------------------------------------------------------
// GET /api/v1/projects/:id — project details
// ---------------------------------------------------------------------------

async fn get_project(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<crate::db::projects::ProjectSummary>, ApiError> {
    // Must be a member or admin
    require_project_role(&state.db, &claims, &id, "viewer").await?;

    let summary = state.db.get_project_summary(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Project '{}' not found", id),
        )
    })?;
    Ok(Json(summary))
}

// ---------------------------------------------------------------------------
// PUT /api/v1/projects/:id — update project
// ---------------------------------------------------------------------------

async fn update_project(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<UpdateProject>,
) -> Result<Json<crate::db::projects::Project>, ApiError> {
    // Must be project admin/owner or global admin
    require_project_role(&state.db, &claims, &id, "admin").await?;

    // Validate name if provided
    if let Some(ref name) = req.name {
        if name.is_empty() || name.len() > 128 {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Project name must be 1-128 characters",
            ));
        }
        // Check for duplicate name (but allow keeping the same name)
        if let Ok(Some(existing)) = state.db.get_project_by_name(name).await {
            if existing.id != id {
                return Err(err(
                    StatusCode::CONFLICT,
                    &format!("Project name '{}' already taken", name),
                ));
            }
        }
    }

    // Only global admin can change enabled status
    if req.enabled.is_some() && claims.role != "admin" {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Only global admins can enable/disable projects",
        ));
    }

    let project = state.db.update_project(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to update: {}", e),
        )
    })?;

    let _ = state.db.insert_event("project", &id, "updated", None).await;
    Ok(Json(project))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/projects/:id — delete project (admin only)
// ---------------------------------------------------------------------------

async fn delete_project(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    require_role(&claims, "admin")?;

    // Prevent deleting the default project
    if id == "default" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Cannot delete the default project",
        ));
    }

    // Check for remaining resources
    let vm_count = state.db.count_project_vms(&id).await.unwrap_or(0);
    if vm_count > 0 {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "Project still has {} VM(s). Move or delete them first.",
                vm_count
            ),
        ));
    }

    let deleted = state.db.delete_project(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Project '{}' not found", id),
        ));
    }

    let _ = state.db.insert_event("project", &id, "deleted", None).await;
    tracing::info!("Project deleted: {} (by {})", id, claims.username);

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// GET /api/v1/projects/:id/members — list project members
// ---------------------------------------------------------------------------

async fn list_members(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<Vec<crate::db::projects::ProjectMember>>, ApiError> {
    require_project_role(&state.db, &claims, &id, "viewer").await?;

    let members = state.db.list_project_members(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(members))
}

// ---------------------------------------------------------------------------
// POST /api/v1/projects/:id/members — add member
// ---------------------------------------------------------------------------

async fn add_member(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<AddMember>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Must be project admin/owner or global admin
    require_project_role(&state.db, &claims, &id, "admin").await?;

    // Validate role
    if !VALID_PROJECT_ROLES.contains(&req.role.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid role. Must be: owner, admin, member, or viewer",
        ));
    }

    // Only global admins or project owners can grant owner role
    if req.role == "owner" && claims.role != "admin" {
        let caller_role = state
            .db
            .get_project_member_role(&id, &claims.sub)
            .await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "DB error"))?;
        if caller_role.as_deref() != Some("owner") {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Only project owners or global admins can grant owner role",
            ));
        }
    }

    // Verify user exists
    state.db.get_user(&req.user_id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("User '{}' not found", req.user_id),
        )
    })?;

    // Verify project exists
    state.db.get_project(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Project '{}' not found", id),
        )
    })?;

    state
        .db
        .add_project_member(&id, &req.user_id, &req.role)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to add member: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "project_member",
            &id,
            "member_added",
            Some(&format!("{}:{}", req.user_id, req.role)),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "message": "Member added",
            "project_id": id,
            "user_id": req.user_id,
            "role": req.role,
        })),
    ))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/projects/:id/members/:uid — remove member
// ---------------------------------------------------------------------------

async fn remove_member(
    State(state): State<Arc<AppState>>,
    Path((id, uid)): Path<(String, String)>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    // Must be project admin/owner or global admin
    require_project_role(&state.db, &claims, &id, "admin").await?;

    // Prevent removing the last owner
    if let Ok(Some(role)) = state.db.get_project_member_role(&id, &uid).await {
        if role == "owner" {
            // Count remaining owners
            let members = state.db.list_project_members(&id).await.unwrap_or_default();
            let owner_count = members.iter().filter(|m| m.role == "owner").count();
            if owner_count <= 1 {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "Cannot remove the last owner of a project",
                ));
            }
        }
    }

    let removed = state
        .db
        .remove_project_member(&id, &uid)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?;

    if !removed {
        return Err(err(
            StatusCode::NOT_FOUND,
            "User is not a member of this project",
        ));
    }

    let _ = state
        .db
        .insert_event("project_member", &id, "member_removed", Some(&uid))
        .await;

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// GET /api/v1/projects/:id/quotas — view project quotas
// ---------------------------------------------------------------------------

async fn get_quotas(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<crate::db::quotas::ProjectQuotas>, ApiError> {
    // Any project member can view quotas
    require_project_role(&state.db, &claims, &id, "viewer").await?;

    let quotas = state.db.get_project_quotas(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(quotas))
}

// ---------------------------------------------------------------------------
// PUT /api/v1/projects/:id/quotas — set project quotas (admin only)
// ---------------------------------------------------------------------------

async fn set_quotas(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<SetQuotas>,
) -> Result<Json<crate::db::quotas::ProjectQuotas>, ApiError> {
    // Only global admins can set quotas
    require_role(&claims, "admin")?;

    // Verify project exists
    state.db.get_project(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Project '{}' not found", id),
        )
    })?;

    // Validate limits (must be >= -1)
    for (name, value) in [
        ("vcpus", req.vcpus),
        ("memory_mb", req.memory_mb),
        ("vms", req.vms),
        ("disks", req.disks),
        ("storage_bytes", req.storage_bytes),
        ("networks", req.networks),
    ] {
        if let Some(v) = value {
            if v < -1 {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    &format!("Quota '{}' must be >= -1 (use -1 for unlimited)", name),
                ));
            }
        }
    }

    let quotas = state.db.set_project_quotas(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to set quotas: {}", e),
        )
    })?;

    let _ = state
        .db
        .insert_event("quota", &id, "quotas_updated", None)
        .await;
    tracing::info!("Quotas updated for project {} (by {})", id, claims.username);

    Ok(Json(quotas))
}

// ---------------------------------------------------------------------------
// POST /api/v1/projects/:id/quotas/recalculate — recalculate usage from DB
// ---------------------------------------------------------------------------

async fn recalculate_quotas(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<crate::db::quotas::ProjectQuotas>, ApiError> {
    require_role(&claims, "admin")?;

    // Verify project exists
    state.db.get_project(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Project '{}' not found", id),
        )
    })?;

    state.db.recalculate_quota_usage(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to recalculate: {}", e),
        )
    })?;

    let quotas = state.db.get_project_quotas(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    let _ = state
        .db
        .insert_event("quota", &id, "quotas_recalculated", None)
        .await;
    tracing::info!(
        "Quotas recalculated for project {} (by {})",
        id,
        claims.username
    );

    Ok(Json(quotas))
}
