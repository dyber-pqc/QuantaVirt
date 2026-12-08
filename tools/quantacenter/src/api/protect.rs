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
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use super::AppState;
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
// Job Handlers
// ---------------------------------------------------------------------------

async fn run_backup(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RunBackupRequest>,
) -> Result<(StatusCode, Json<backups::BackupRecord>), StatusCode> {
    let id = Uuid::new_v4().to_string();
    let backup_type = req.backup_type.as_deref().unwrap_or("full");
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
