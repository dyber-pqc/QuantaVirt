// ===========================================================================
// QuantaCenter Policy Engine API
// File: tools/quantacenter/src/api/policies.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 8A: REST endpoints for policy CRUD, violation queries, and
// dry-run evaluation. Phase 8B: Policy versioning, compliance scans.
// Mounted under /api/v1/policies with admin write / viewer read RBAC.
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use crate::db::policies::{CreatePolicy, EvaluationResult, UpdatePolicy, ViolationQuery};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_policies).post(create_policy))
        .route("/violations", get(list_violations))
        .route("/evaluate", post(evaluate_resource))
        // Phase 8B: Compliance scans
        .route("/scans", get(list_scans).post(trigger_scan))
        .route("/scans/:id", get(get_scan))
        .route(
            "/:id",
            get(get_policy).put(update_policy).delete(delete_policy),
        )
        // Phase 8B: Policy version history
        .route("/:id/versions", get(list_versions))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// GET /api/v1/policies — list policies with optional filters.
#[derive(Deserialize)]
struct ListParams {
    policy_type: Option<String>,
    resource_type: Option<String>,
    project_id: Option<String>,
    enabled: Option<bool>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_policies(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListParams>,
) -> Result<Json<crate::db::pagination::PaginatedResponse<crate::db::policies::Policy>>, ApiError> {
    let page = crate::db::pagination::PaginationParams {
        limit: q.limit,
        offset: q.offset,
    };
    let result = state
        .db
        .list_policies_paged(
            q.policy_type.as_deref(),
            q.resource_type.as_deref(),
            q.project_id.as_deref(),
            q.enabled,
            &page,
        )
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?;
    Ok(Json(result))
}

/// POST /api/v1/policies — create a new policy.
async fn create_policy(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreatePolicy>,
) -> Result<(StatusCode, Json<crate::db::policies::Policy>), ApiError> {
    // Validate name
    if req.name.is_empty() || req.name.len() > 256 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Policy name must be 1-256 characters",
        ));
    }

    // Validate policy_type
    if !["admission", "scheduling", "compliance"].contains(&req.policy_type.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "policy_type must be admission, scheduling, or compliance",
        ));
    }

    // Validate resource_type
    if !["vm", "host", "disk", "network", "image", "stack"].contains(&req.resource_type.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "resource_type must be vm, host, disk, network, image, or stack",
        ));
    }

    // Validate enforcement
    if let Some(ref enf) = req.enforcement {
        if !["enforce", "audit", "disabled"].contains(&enf.as_str()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "enforcement must be enforce, audit, or disabled",
            ));
        }
    }

    // Validate scope
    let scope = req.scope.as_deref().unwrap_or("global");
    if !["global", "project"].contains(&scope) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "scope must be global or project",
        ));
    }
    if scope == "project" && req.project_id.is_none() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "project_id is required when scope is 'project'",
        ));
    }

    // Check duplicate name
    if let Ok(Some(_)) = state.db.get_policy_by_name(&req.name).await {
        return Err(err(
            StatusCode::CONFLICT,
            "A policy with this name already exists",
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let policy = state
        .db
        .insert_policy(&id, &req, Some(&claims.sub))
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?;

    // Record initial version (v1)
    let enforcement = req.enforcement.as_deref().unwrap_or("enforce");
    let _ = state
        .db
        .insert_policy_version(
            &id,
            &req.rules,
            enforcement,
            Some(&claims.sub),
            "Initial version",
        )
        .await;

    let _ = state
        .db
        .insert_event("policy", &id, "created", Some(&req.name))
        .await;
    tracing::info!("Policy created: {} (by {})", req.name, claims.username);

    Ok((StatusCode::CREATED, Json(policy)))
}

/// GET /api/v1/policies/:id — get a single policy.
async fn get_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::policies::Policy>, ApiError> {
    state
        .db
        .get_policy(&id)
        .await
        .map(Json)
        .map_err(|_| err(StatusCode::NOT_FOUND, "Policy not found"))
}

/// PUT /api/v1/policies/:id — update a policy.
async fn update_policy(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(req): Json<UpdatePolicy>,
) -> Result<Json<crate::db::policies::Policy>, ApiError> {
    // Verify policy exists
    let before = state
        .db
        .get_policy(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, "Policy not found"))?;

    // Validate enforcement if provided
    if let Some(ref enf) = req.enforcement {
        if !["enforce", "audit", "disabled"].contains(&enf.as_str()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "enforcement must be enforce, audit, or disabled",
            ));
        }
    }

    let policy = state.db.update_policy(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    // Record version if rules or enforcement changed
    let rules_changed = req.rules.is_some();
    let enforcement_changed = req.enforcement.is_some();
    if rules_changed || enforcement_changed {
        let mut changes: Vec<String> = Vec::new();
        if rules_changed {
            changes.push("rules".to_string());
        }
        if enforcement_changed {
            changes.push(format!(
                "enforcement: {} -> {}",
                before.enforcement, policy.enforcement
            ));
        }
        let summary = changes.join(", ");
        let _ = state
            .db
            .insert_policy_version(
                &id,
                &policy.rules,
                &policy.enforcement,
                Some(&claims.sub),
                &summary,
            )
            .await;
    }

    let _ = state
        .db
        .insert_event("policy", &id, "updated", Some(&policy.name))
        .await;
    tracing::info!("Policy updated: {} (by {})", policy.name, claims.username);

    Ok(Json(policy))
}

/// DELETE /api/v1/policies/:id — delete a policy (cascade deletes violations).
async fn delete_policy(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match state.db.delete_policy(&id).await {
        Ok(true) => {
            let _ = state.db.insert_event("policy", &id, "deleted", None).await;
            tracing::info!("Policy deleted: {} (by {})", id, claims.username);
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err(err(StatusCode::NOT_FOUND, "Policy not found")),
        Err(e) => Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )),
    }
}

/// GET /api/v1/policies/violations — list violations with optional filters.
async fn list_violations(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ViolationQuery>,
) -> Result<
    Json<crate::db::pagination::PaginatedResponse<crate::db::policies::PolicyViolation>>,
    ApiError,
> {
    let page = crate::db::pagination::PaginationParams {
        limit: q.limit,
        offset: q.offset,
    };
    let result = state
        .db
        .list_violations_paged(&q, &page)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?;
    Ok(Json(result))
}

/// POST /api/v1/policies/evaluate — dry-run evaluate a resource against all policies.
#[derive(Deserialize)]
struct EvaluateRequest {
    resource_type: String,
    resource: serde_json::Value,
    project_id: Option<String>,
}

async fn evaluate_resource(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<EvaluateRequest>,
) -> Result<Json<EvaluationResult>, ApiError> {
    if !["vm", "host", "disk", "network", "image", "stack"].contains(&req.resource_type.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "resource_type must be vm, host, disk, network, image, or stack",
        ));
    }

    let result = state
        .db
        .evaluate_policies(
            &req.resource_type,
            &req.resource,
            req.project_id.as_deref(),
            Some(&claims.sub),
            true, // dry_run
        )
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
// Phase 8B: Policy Version History
// ---------------------------------------------------------------------------

/// GET /api/v1/policies/:id/versions — list version history for a policy.
async fn list_versions(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Vec<crate::db::policies::PolicyVersion>>, ApiError> {
    // Verify policy exists
    state
        .db
        .get_policy(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, "Policy not found"))?;

    let versions = state.db.list_policy_versions(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(versions))
}

// ---------------------------------------------------------------------------
// Phase 8B: Compliance Scans
// ---------------------------------------------------------------------------

/// POST /api/v1/policies/scans — trigger a manual compliance scan.
async fn trigger_scan(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<(StatusCode, Json<crate::db::policies::ComplianceScan>), ApiError> {
    let scan = crate::compliance::run_compliance_scan(&state.db, "manual")
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Scan failed: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event("compliance", &scan.id, "scan_completed", None)
        .await;
    tracing::info!(
        "Manual compliance scan triggered by {} — {} violations found",
        claims.username,
        scan.violations_found,
    );

    Ok((StatusCode::CREATED, Json(scan)))
}

/// GET /api/v1/policies/scans — list recent compliance scans.
#[derive(Deserialize)]
struct ScanListParams {
    limit: Option<i64>,
}

async fn list_scans(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ScanListParams>,
) -> Result<Json<Vec<crate::db::policies::ComplianceScan>>, ApiError> {
    let limit = q.limit.unwrap_or(25);
    let scans = state.db.list_compliance_scans(limit).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(scans))
}

/// GET /api/v1/policies/scans/:id — get a single compliance scan.
async fn get_scan(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::policies::ComplianceScan>, ApiError> {
    state
        .db
        .get_compliance_scan(&id)
        .await
        .map(Json)
        .map_err(|_| err(StatusCode::NOT_FOUND, "Scan not found"))
}
