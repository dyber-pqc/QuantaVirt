// ===========================================================================
// QuantaCenter — Per-resource (tenant/project) authorization helpers
// File: tools/quantacenter/src/api/authz.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// The RBAC middleware only enforces a *global* role (admin > operator > viewer)
// and keys reads on the HTTP method. That is not enough for multi-tenancy: a
// resource carries a `project_id`, and the caller must be a member of that
// project. These helpers let resource handlers enforce tenant isolation the way
// `projects.rs` already does for project endpoints.

use crate::api::auth::Claims;
use crate::db::Database;
use axum::http::StatusCode;
use axum::Json;
use std::collections::HashSet;

pub(crate) type AuthzError = (StatusCode, Json<serde_json::Value>);

/// The set of project ids the caller is a member of. Used to scope list
/// endpoints for non-admins (admins see everything, handled by the caller).
pub(crate) async fn caller_project_ids(db: &Database, claims: &Claims) -> HashSet<String> {
    db.list_projects_for_user(&claims.sub)
        .await
        .map(|ps| ps.into_iter().map(|p| p.id).collect())
        .unwrap_or_default()
}

fn forbidden(msg: &str) -> AuthzError {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": msg })),
    )
}

fn db_error() -> AuthzError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": "DB error" })),
    )
}

/// Require the caller to have at least `min_role` within `project_id`, or be a
/// global admin (which bypasses project-level checks).
pub(crate) async fn require_project_role(
    db: &Database,
    claims: &Claims,
    project_id: &str,
    min_role: &str,
) -> Result<(), AuthzError> {
    if claims.role == "admin" {
        return Ok(());
    }
    let member_role = db
        .get_project_member_role(project_id, &claims.sub)
        .await
        .map_err(|_| db_error())?;
    match member_role {
        Some(role)
            if crate::db::projects::project_role_level(&role)
                >= crate::db::projects::project_role_level(min_role) =>
        {
            Ok(())
        }
        Some(_) => Err(forbidden(&format!(
            "Requires project role '{}' or higher",
            min_role
        ))),
        None => Err(forbidden("Not a member of this project")),
    }
}

/// Resolve the project a VM belongs to (None if unset/legacy or the VM is gone).
pub(crate) async fn vm_project_id(db: &Database, vm_id: &str) -> Option<String> {
    let client = db.client().await.ok()?;
    client
        .query_opt("SELECT project_id FROM vms WHERE id = $1", &[&vm_id])
        .await
        .ok()
        .flatten()
        .and_then(|row| row.get::<usize, Option<String>>(0))
}

/// Require the caller to have >= `min_role` in the VM's project. A VM without a
/// project (legacy / single-tenant) is allowed: the global-role middleware has
/// already gated the request, and project scoping only tightens multi-tenant
/// deployments. A global admin always passes.
pub(crate) async fn require_vm_role(
    db: &Database,
    claims: &Claims,
    vm_id: &str,
    min_role: &str,
) -> Result<(), AuthzError> {
    if claims.role == "admin" {
        return Ok(());
    }
    match vm_project_id(db, vm_id).await {
        Some(pid) => require_project_role(db, claims, &pid, min_role).await,
        None => Ok(()),
    }
}

/// Resolve the VM a snapshot belongs to (None if unknown).
pub(crate) async fn snapshot_vm_id(db: &Database, snapshot_id: &str) -> Option<String> {
    let client = db.client().await.ok()?;
    client
        .query_opt("SELECT vm_id FROM snapshots WHERE id = $1", &[&snapshot_id])
        .await
        .ok()
        .flatten()
        .and_then(|row| row.get::<usize, Option<String>>(0))
}

/// Require the caller to have >= `min_role` in the project of the snapshot's VM.
pub(crate) async fn require_snapshot_role(
    db: &Database,
    claims: &Claims,
    snapshot_id: &str,
    min_role: &str,
) -> Result<(), AuthzError> {
    if claims.role == "admin" {
        return Ok(());
    }
    match snapshot_vm_id(db, snapshot_id).await {
        Some(vm_id) => require_vm_role(db, claims, &vm_id, min_role).await,
        None => Ok(()),
    }
}
