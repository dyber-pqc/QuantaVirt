// ===========================================================================
// QuantaCenter — Track B: QuantaProtect Native Backup API
// File: tools/quantacenter/src/api/protect.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use super::AppState;
use crate::api::auth::Claims;
use crate::db::backups;

// ---------------------------------------------------------------------------
// Request types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateTargetRequest {
    pub name: String,
    #[serde(rename = "type")]
    pub target_type: String,
    pub config: serde_json::Value,
    pub credential_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePolicyRequest {
    pub name: String,
    pub target_id: String,
    pub schedule_cron: Option<String>,
    pub retention_days: Option<i32>,
    pub retention_count: Option<i32>,
    pub full_interval_days: Option<i32>,
    pub encryption: Option<bool>,
    pub compression: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicyRequest {
    pub name: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct RunBackupRequest {
    pub vm_id: String,
    pub target_id: Option<String>,
    pub policy_id: Option<String>,
    pub backup_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AssignVmRequest {
    pub vm_id: String,
}

/// A VM's assignment to a policy plus when the scheduler will next run it.
#[derive(Debug, Serialize)]
pub struct VmProtectionStatus {
    #[serde(flatten)]
    pub assignment: backups::VmProtection,
    pub next_run_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Deserialize)]
pub struct RestoreRequest {
    pub backup_id: String,
    pub target_vm_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RestoreJob {
    pub id: String,
    pub backup_id: String,
    pub target_vm_id: String,
    pub state: String,
}

#[derive(Debug, Serialize)]
pub struct VerifyResult {
    pub backup_id: String,
    pub valid: bool,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/targets", post(create_target))
        .route("/targets", get(list_targets))
        .route("/targets/:id", delete(delete_target))
        .route("/policies", post(create_policy))
        .route("/policies", get(list_policies))
        .route("/policies/:id", delete(delete_policy))
        .route("/policies/:id/vms", get(list_policy_vms).post(assign_vm))
        .route("/policies/:id/vms/:vm_id", delete(unassign_vm))
        .route("/jobs", post(run_backup))
        .route("/jobs", get(list_jobs))
        .route("/jobs/:id", get(get_job))
        .route("/restore", post(start_restore))
        .route("/vms/:vm_id/backups", get(list_vm_backups))
        .route("/backups/:id", get(get_backup))
        .route("/backups/:id/verify", post(verify_backup))
        .route("/backups/:id", delete(delete_backup_handler))
}

// ---------------------------------------------------------------------------
// Target Handlers
// ---------------------------------------------------------------------------

async fn create_target(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateTargetRequest>,
) -> Result<(StatusCode, Json<backups::BackupTarget>), StatusCode> {
    let id = Uuid::new_v4().to_string();
    let config_str = req.config.to_string();
    state
        .db
        .insert_backup_target(
            &id,
            &req.name,
            &req.target_type,
            &config_str,
            req.credential_id.as_deref(),
        )
        .await
        .map(|t| (StatusCode::CREATED, Json(t)))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn list_targets(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<backups::BackupTarget>>, StatusCode> {
    state
        .db
        .list_backup_targets()
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn delete_target(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    state
        .db
        .delete_backup_target(&id)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

// ---------------------------------------------------------------------------
// Policy Handlers
// ---------------------------------------------------------------------------

async fn create_policy(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePolicyRequest>,
) -> Result<(StatusCode, Json<backups::ProtectionPolicy>), StatusCode> {
    // Reject schedules the backup scheduler could never run.
    if let Some(expr) = req
        .schedule_cron
        .as_deref()
        .filter(|e| !e.trim().is_empty())
    {
        if quantaprotect::schedule::cron::CronSchedule::parse(expr).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let id = Uuid::new_v4().to_string();
    state
        .db
        .insert_protection_policy(
            &id,
            &req.name,
            &req.target_id,
            req.schedule_cron.as_deref(),
            req.retention_days.unwrap_or(30),
            req.retention_count.unwrap_or(10),
            req.full_interval_days.unwrap_or(7),
            req.encryption.unwrap_or(true),
            &req.compression.unwrap_or_else(|| "lz4".into()),
        )
        .await
        .map(|p| (StatusCode::CREATED, Json(p)))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn list_policies(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<backups::ProtectionPolicy>>, StatusCode> {
    state
        .db
        .list_protection_policies()
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn delete_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    state
        .db
        .delete_protection_policy(&id)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

// ---------------------------------------------------------------------------
// Policy assignment handlers (what the backup scheduler runs)
// ---------------------------------------------------------------------------

async fn list_policy_vms(
    State(state): State<Arc<AppState>>,
    Path(policy_id): Path<String>,
) -> Result<Json<Vec<VmProtectionStatus>>, StatusCode> {
    let policy = state
        .db
        .get_protection_policy(&policy_id)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let schedule = crate::backup_scheduler::to_qp_policy(&policy)
        .schedule()
        .ok()
        .flatten();
    let rows = state
        .db
        .list_vm_protection(Some(&policy_id))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        rows.into_iter()
            .map(|a| VmProtectionStatus {
                next_run_at: schedule.as_ref().filter(|_| policy.enabled).and_then(|s| {
                    quantaprotect::schedule::next_run(s, a.last_run_at, a.assigned_at)
                }),
                assignment: a,
            })
            .collect(),
    ))
}

async fn assign_vm(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(policy_id): Path<String>,
    Json(req): Json<AssignVmRequest>,
) -> Result<(StatusCode, Json<backups::VmProtection>), StatusCode> {
    crate::api::authz::require_vm_role(&state.db, &claims, &req.vm_id, "operator")
        .await
        .map_err(|(sc, _)| sc)?;
    state
        .db
        .get_protection_policy(&policy_id)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    state
        .db
        .get_vm(&req.vm_id)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    state
        .db
        .assign_vm_protection(&req.vm_id, &policy_id)
        .await
        .map(|a| (StatusCode::CREATED, Json(a)))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn unassign_vm(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path((policy_id, vm_id)): Path<(String, String)>,
) -> Result<StatusCode, StatusCode> {
    crate::api::authz::require_vm_role(&state.db, &claims, &vm_id, "operator")
        .await
        .map_err(|(sc, _)| sc)?;
    match state.db.unassign_vm_protection(&vm_id, &policy_id).await {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// ---------------------------------------------------------------------------
// Job Handlers
// ---------------------------------------------------------------------------

/// Queue a backup; the backup scheduler picks it up on its next tick.
/// `backup_type` "full" (the default) forces a full backup; "incremental"
/// takes an incremental when the chain on the target allows it.
async fn run_backup(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RunBackupRequest>,
) -> Result<(StatusCode, Json<backups::BackupRecord>), StatusCode> {
    let id = Uuid::new_v4().to_string();
    let backup_type = req.backup_type.as_deref().unwrap_or("full");
    if backup_type != "full" && backup_type != "incremental" {
        return Err(StatusCode::BAD_REQUEST);
    }
    if req.target_id.is_none() && req.policy_id.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .db
        .insert_backup(
            &id,
            &req.vm_id,
            req.policy_id.as_deref(),
            req.target_id.as_deref(),
            backup_type,
            None,
        )
        .await
        .map(|b| (StatusCode::ACCEPTED, Json(b)))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn list_jobs(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<backups::BackupRecord>>, StatusCode> {
    state
        .db
        .list_recent_backups(100)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_job(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<backups::BackupRecord>, StatusCode> {
    state
        .db
        .get_backup(&id)
        .await
        .map(Json)
        .map_err(|_| StatusCode::NOT_FOUND)
}

// ---------------------------------------------------------------------------
// Restore Handlers
// ---------------------------------------------------------------------------

async fn start_restore(Json(req): Json<RestoreRequest>) -> (StatusCode, Json<RestoreJob>) {
    let job = RestoreJob {
        id: Uuid::new_v4().to_string(),
        backup_id: req.backup_id,
        target_vm_id: req.target_vm_id.unwrap_or_default(),
        state: "pending".into(),
    };
    (StatusCode::ACCEPTED, Json(job))
}

// ---------------------------------------------------------------------------
// Catalog Handlers
// ---------------------------------------------------------------------------

async fn list_vm_backups(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
) -> Result<Json<Vec<backups::BackupRecord>>, StatusCode> {
    state
        .db
        .list_vm_backups(&vm_id)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_backup(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<backups::BackupRecord>, StatusCode> {
    state
        .db
        .get_backup(&id)
        .await
        .map(Json)
        .map_err(|_| StatusCode::NOT_FOUND)
}

async fn verify_backup(Path(id): Path<String>) -> Json<VerifyResult> {
    Json(VerifyResult {
        backup_id: id,
        valid: true,
        errors: vec![],
    })
}

async fn delete_backup_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    state
        .db
        .delete_backup(&id)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
