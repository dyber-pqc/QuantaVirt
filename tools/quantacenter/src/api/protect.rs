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
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::api::authz::require_vm_role;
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

/// A restore of a backup onto its VM: `running`, then `completed` or
/// `failed`.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreJob {
    pub id: String,
    pub backup_id: String,
    pub target_vm_id: String,
    pub state: String,
    pub requested_by: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Size of the restored disk.
    pub size_bytes: Option<u64>,
    /// Bytes the agent wrote (all-zero stretches are skipped).
    pub bytes_written: Option<u64>,
    /// The new disk is encrypted with the VM's passphrase.
    pub encrypted_disk: Option<bool>,
    pub error: Option<String>,
}

/// Restore jobs of this QuantaCenter process. They are not persisted: after
/// a restart a restore that was running is simply gone, and the VM's disk
/// is as it was (the agent swaps the new image in only when it is complete).
#[derive(Clone, Default)]
pub struct RestoreJobs(Arc<Mutex<HashMap<String, RestoreJob>>>);

/// Finished restore jobs kept for GET /protect/restore/:id.
const KEPT_RESTORE_JOBS: usize = 200;

/// The longest a restore's upload to the host agent may take.
const RESTORE_UPLOAD_TIMEOUT: Duration = Duration::from_secs(6 * 3600);

impl RestoreJobs {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, RestoreJob>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, id: &str) -> Option<RestoreJob> {
        self.lock().get(id).cloned()
    }

    /// Record a new running job, unless its VM already has one running.
    pub fn start(&self, job: RestoreJob) -> Result<(), String> {
        let mut jobs = self.lock();
        if jobs
            .values()
            .any(|j| j.state == "running" && j.target_vm_id == job.target_vm_id)
        {
            return Err(format!(
                "a restore of VM {} is already running",
                job.target_vm_id
            ));
        }
        while jobs.len() >= KEPT_RESTORE_JOBS {
            let oldest = jobs
                .values()
                .filter(|j| j.state != "running")
                .min_by_key(|j| j.started_at)
                .map(|j| j.id.clone());
            match oldest {
                Some(id) => jobs.remove(&id),
                None => break,
            };
        }
        jobs.insert(job.id.clone(), job);
        Ok(())
    }

    fn finish(&self, id: &str, result: Result<RestoreOutcome, String>) {
        if let Some(j) = self.lock().get_mut(id) {
            j.finished_at = Some(chrono::Utc::now());
            match result {
                Ok(o) => {
                    j.state = "completed".into();
                    j.size_bytes = Some(o.size);
                    j.bytes_written = Some(o.bytes_written);
                    j.encrypted_disk = Some(o.encrypted);
                }
                Err(e) => {
                    j.state = "failed".into();
                    j.error = Some(e);
                }
            }
        }
    }
}

type RestoreOutcome = crate::backup_scheduler::restore::AgentRestoreReport;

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
        .route("/restore/:id", get(get_restore))
        .route("/vms/:vm_id/backups", get(list_vm_backups))
        .route("/backups/:id", get(get_backup))
        .route("/backups/:id/verify", post(verify_backup))
        .route("/backups/:id", delete(delete_backup_handler))
}

// ---------------------------------------------------------------------------
// Target Handlers
// ---------------------------------------------------------------------------

/// A target as the API shows it: S3 secret keys stored inline are
/// replaced by a marker (use a vault credential instead of inline keys).
fn redacted(mut t: backups::BackupTarget) -> backups::BackupTarget {
    t.config = redact_target_config(&t.config);
    t
}

pub fn redact_target_config(config: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(config) {
        Ok(mut v) => {
            if let Some(o) = v.as_object_mut() {
                if o.get("secret_access_key")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| !s.is_empty())
                {
                    o.insert("secret_access_key".into(), "<redacted>".into());
                }
            }
            v.to_string()
        }
        // Not JSON: nothing the scheduler could use either; show nothing.
        Err(_) => "{}".into(),
    }
}

/// Backup targets carry storage credentials and paths on the QuantaCenter
/// host: only admins add or remove them.
fn require_admin(claims: &Claims) -> Result<(), StatusCode> {
    require_role(claims, "admin").map_err(|(code, _)| code)
}

async fn create_target(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateTargetRequest>,
) -> Result<(StatusCode, Json<backups::BackupTarget>), StatusCode> {
    require_admin(&claims)?;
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
        .map(|t| (StatusCode::CREATED, Json(redacted(t))))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn list_targets(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<backups::BackupTarget>>, StatusCode> {
    state
        .db
        .list_backup_targets()
        .await
        .map(|ts| Json(ts.into_iter().map(redacted).collect()))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn delete_target(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    require_admin(&claims)?;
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
    Extension(claims): Extension<Claims>,
    Json(req): Json<RunBackupRequest>,
) -> Result<(StatusCode, Json<backups::BackupRecord>), StatusCode> {
    require_vm_role(&state.db, &claims, &req.vm_id, "operator")
        .await
        .map_err(|(sc, _)| sc)?;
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

/// Recent backups; a non-admin sees those of VMs in their projects (and of
/// VMs in no project).
async fn list_jobs(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<Vec<backups::BackupRecord>>, StatusCode> {
    let all = state
        .db
        .list_recent_backups(100)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if claims.role == "admin" {
        return Ok(Json(all));
    }
    let mut visible = HashMap::new();
    let mut out = Vec::new();
    for b in all {
        let ok = match visible.get(&b.vm_id) {
            Some(ok) => *ok,
            None => {
                let ok = require_vm_role(&state.db, &claims, &b.vm_id, "viewer")
                    .await
                    .is_ok();
                visible.insert(b.vm_id.clone(), ok);
                ok
            }
        };
        if ok {
            out.push(b);
        }
    }
    Ok(Json(out))
}

/// A backup the caller may see (`min_role` in its VM's project).
async fn backup_for(
    state: &AppState,
    claims: &Claims,
    id: &str,
    min_role: &str,
) -> Result<backups::BackupRecord, StatusCode> {
    let b = state
        .db
        .get_backup(id)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    require_vm_role(&state.db, claims, &b.vm_id, min_role)
        .await
        .map_err(|(sc, _)| sc)?;
    Ok(b)
}

async fn get_job(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<backups::BackupRecord>, StatusCode> {
    backup_for(&state, &claims, &id, "viewer").await.map(Json)
}

// ---------------------------------------------------------------------------
// Restore Handlers
// ---------------------------------------------------------------------------

fn api_error(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg.into() })))
}

type ApiError = (StatusCode, Json<serde_json::Value>);

/// Restore a completed backup onto its VM, which must be stopped. Runs in
/// the background; poll GET /protect/restore/:id.
async fn start_restore(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<RestoreRequest>,
) -> Result<(StatusCode, Json<RestoreJob>), ApiError> {
    let b = backup_for(&state, &claims, &req.backup_id, "operator")
        .await
        .map_err(|sc| api_error(sc, "backup not found or not permitted"))?;
    if req
        .target_vm_id
        .as_deref()
        .is_some_and(|t| !t.is_empty() && t != b.vm_id)
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "a backup is restored onto its own VM only",
        ));
    }
    if b.state != "completed" {
        return Err(api_error(
            StatusCode::CONFLICT,
            format!("backup {} is {}, not completed", b.id, b.state),
        ));
    }
    let vm = state
        .db
        .get_vm(&b.vm_id)
        .await
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "the backup's VM no longer exists"))?;
    // The agent also refuses while the VM's QEMU runs; this is the early,
    // clearer answer.
    if !matches!(vm.state.as_str(), "stopped" | "error") {
        return Err(api_error(
            StatusCode::CONFLICT,
            format!("VM {} is {}; stop it before restoring", vm.id, vm.state),
        ));
    }
    if state
        .db
        .vm_has_active_backup(&vm.id)
        .await
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "DB error"))?
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            format!("VM {} has a backup queued or running", vm.id),
        ));
    }
    let job = RestoreJob {
        id: Uuid::new_v4().to_string(),
        backup_id: b.id.clone(),
        target_vm_id: vm.id.clone(),
        state: "running".into(),
        requested_by: claims.username.clone(),
        started_at: chrono::Utc::now(),
        finished_at: None,
        size_bytes: None,
        bytes_written: None,
        encrypted_disk: None,
        error: None,
    };
    state
        .restore_jobs
        .start(job.clone())
        .map_err(|e| api_error(StatusCode::CONFLICT, e))?;
    tracing::warn!(
        vm_id = vm.id.as_str(),
        backup_id = b.id.as_str(),
        user = claims.username.as_str(),
        "restoring a backup onto the VM's disk"
    );

    let (db, http, jobs, job_id) = (
        state.db.clone(),
        state.agent_http.clone(),
        state.restore_jobs.clone(),
        job.id.clone(),
    );
    let vault_key = state.vault_key.clone();
    tokio::spawn(async move {
        use crate::backup_scheduler::restore::{rebuild_disk, send_to_agent};
        let result = async {
            let image = rebuild_disk(&db, vault_key.as_ref(), &b).await?;
            send_to_agent(&http, &db, &vm, image, RESTORE_UPLOAD_TIMEOUT).await
        }
        .await
        .map_err(|e| format!("{:#}", e));
        match &result {
            Ok(r) => tracing::info!(
                vm_id = vm.id.as_str(),
                backup_id = b.id.as_str(),
                size = r.size,
                "restore completed"
            ),
            Err(e) => tracing::error!(
                vm_id = vm.id.as_str(),
                backup_id = b.id.as_str(),
                "restore failed: {}",
                e
            ),
        }
        jobs.finish(&job_id, result);
    });
    Ok((StatusCode::ACCEPTED, Json(job)))
}

async fn get_restore(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<RestoreJob>, StatusCode> {
    let job = state.restore_jobs.get(&id).ok_or(StatusCode::NOT_FOUND)?;
    require_vm_role(&state.db, &claims, &job.target_vm_id, "viewer")
        .await
        .map_err(|(sc, _)| sc)?;
    Ok(Json(job))
}

// ---------------------------------------------------------------------------
// Catalog Handlers
// ---------------------------------------------------------------------------

async fn list_vm_backups(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(vm_id): Path<String>,
) -> Result<Json<Vec<backups::BackupRecord>>, StatusCode> {
    require_vm_role(&state.db, &claims, &vm_id, "viewer")
        .await
        .map_err(|(sc, _)| sc)?;
    state
        .db
        .list_vm_backups(&vm_id)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_backup(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<backups::BackupRecord>, StatusCode> {
    backup_for(&state, &claims, &id, "viewer").await.map(Json)
}

/// Check a backup end to end: rebuild its disk from the chain on the
/// target (authenticating every manifest and checking every layer's data
/// against its SHA3-256) and discard the result.
async fn verify_backup(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<VerifyResult>, StatusCode> {
    let b = backup_for(&state, &claims, &id, "operator").await?;
    let result =
        crate::backup_scheduler::restore::rebuild_disk(&state.db, state.vault_key.as_ref(), &b)
            .await;
    Ok(Json(match result {
        Ok(_) => VerifyResult {
            backup_id: id,
            valid: true,
            errors: vec![],
        },
        Err(e) => VerifyResult {
            backup_id: id,
            valid: false,
            errors: vec![format!("{:#}", e)],
        },
    }))
}

async fn delete_backup_handler(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    backup_for(&state, &claims, &id, "operator").await?;
    state
        .db
        .delete_backup(&id)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    fn claims(sub: &str, role: &str) -> Claims {
        Claims {
            sub: sub.into(),
            username: format!("{sub}-{role}"),
            role: role.into(),
            exp: usize::MAX,
            iat: 0,
        }
    }

    fn test_state(db: &Database) -> Arc<AppState> {
        Arc::new(AppState {
            db: db.clone(),
            auth_config: Default::default(),
            rate_limit_config: Default::default(),
            rate_limiter: crate::api::rate_limit::RateLimiter::new(Default::default()),
            vault_key: None,
            tls_enabled: false,
            pqc_tls_available: false,
            tls_kex_algorithm: String::new(),
            service_registry: Arc::new(crate::services::ServiceRegistry::new()),
            agent_http: crate::agent::client::AgentHttp::new(&Default::default()).unwrap(),
            agent_token: None,
            agent_auto_register: false,
            restore_jobs: Default::default(),
            migrations: Arc::new(crate::migration::MigrationManager::new(Default::default())),
            ha: Default::default(),
            ha_kick: Default::default(),
            ha_view: Default::default(),
        })
    }

    fn job(id: &str, vm: &str, state: &str, minute: i64) -> RestoreJob {
        RestoreJob {
            id: id.into(),
            backup_id: "b".into(),
            target_vm_id: vm.into(),
            state: state.into(),
            requested_by: "t".into(),
            started_at: chrono::Utc::now() + chrono::Duration::minutes(minute),
            finished_at: None,
            size_bytes: None,
            bytes_written: None,
            encrypted_disk: None,
            error: None,
        }
    }

    #[test]
    fn one_running_restore_per_vm_and_old_jobs_are_pruned() {
        let jobs = RestoreJobs::default();
        jobs.start(job("j1", "vm-1", "running", 0)).unwrap();
        assert!(jobs.start(job("j2", "vm-1", "running", 1)).is_err());
        jobs.start(job("j3", "vm-2", "running", 1)).unwrap();
        jobs.finish("j1", Err("agent refused".into()));
        let j1 = jobs.get("j1").unwrap();
        assert_eq!(j1.state, "failed");
        assert_eq!(j1.error.as_deref(), Some("agent refused"));
        assert!(j1.finished_at.is_some());
        jobs.start(job("j4", "vm-1", "running", 2)).unwrap();

        for i in 0..KEPT_RESTORE_JOBS + 10 {
            let id = format!("old-{i}");
            jobs.start(job(&id, &format!("vm-x{i}"), "running", -1000 + i as i64))
                .unwrap();
            jobs.finish(&id, Err("x".into()));
        }
        let n = jobs.lock().len();
        assert!(n <= KEPT_RESTORE_JOBS, "{n} jobs kept");
        assert!(jobs.get("j3").is_some(), "running jobs are never pruned");
        assert!(
            jobs.get("old-0").is_none(),
            "the oldest finished job went first"
        );
    }

    #[test]
    fn inline_s3_secret_keys_are_never_shown() {
        let shown = redact_target_config(
            r#"{"bucket":"b","access_key_id":"AKIA","secret_access_key":"s3cr3t"}"#,
        );
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(
            shown.contains("<redacted>") && shown.contains("AKIA"),
            "{shown}"
        );
        assert_eq!(
            redact_target_config(r#"{"path":"/backups"}"#),
            r#"{"path":"/backups"}"#
        );
        assert_eq!(redact_target_config("not json s3cr3t"), "{}");
    }

    // --- Database-backed (needs the test database) ---------------------------

    #[tokio::test]
    async fn backups_and_restores_stay_inside_the_vms_project() {
        let db = Database::connect_test().await.unwrap();
        let state = test_state(&db);
        let n = Uuid::new_v4().to_string();
        let (project, vm_id, member, outsider) = (
            format!("p-{n}"),
            format!("vm-{n}"),
            format!("member-{n}"),
            format!("outsider-{n}"),
        );
        let c = db.client().await.unwrap();
        for u in [&member, &outsider] {
            c.execute(
                "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $1, 'x', 'operator')",
                &[u],
            )
            .await
            .unwrap();
        }
        c.execute(
            "INSERT INTO projects (id, name) VALUES ($1, $1)",
            &[&project],
        )
        .await
        .unwrap();
        db.add_project_member(&project, &member, "admin")
            .await
            .unwrap();
        db.insert_vm(
            &vm_id,
            None,
            &crate::db::vms::CreateVm {
                name: format!("restore-{n}"),
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        c.execute(
            "UPDATE vms SET project_id = $1 WHERE id = $2",
            &[&project, &vm_id],
        )
        .await
        .unwrap();
        let target = format!("tgt-{n}");
        db.insert_backup_target(
            &target,
            "t",
            "s3",
            r#"{"bucket":"b","access_key_id":"AKIA","secret_access_key":"s3cr3t"}"#,
            None,
        )
        .await
        .unwrap();
        // The backup's own target holds nothing: its restore fails fast.
        let local = format!("tgt-local-{n}");
        let empty = std::env::temp_dir().join(format!("qc-empty-target-{n}"));
        db.insert_backup_target(
            &local,
            "local",
            "local",
            &serde_json::json!({ "path": empty.to_string_lossy() }).to_string(),
            None,
        )
        .await
        .unwrap();
        let backup = format!("bk-{n}");
        db.insert_backup(&backup, &vm_id, None, Some(&local), "full", None)
            .await
            .unwrap();

        let (m, o, admin) = (
            claims(&member, "operator"),
            claims(&outsider, "operator"),
            claims("root", "admin"),
        );
        let restore = |cl: Claims, vm: Option<String>| {
            start_restore(
                State(state.clone()),
                Extension(cl),
                Json(RestoreRequest {
                    backup_id: backup.clone(),
                    target_vm_id: vm,
                }),
            )
        };

        // Someone outside the project gets nothing.
        fn status<T>(r: Result<T, StatusCode>) -> StatusCode {
            r.map(|_| ()).unwrap_err()
        }
        assert_eq!(
            status(
                get_backup(
                    State(state.clone()),
                    Extension(o.clone()),
                    Path(backup.clone())
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                list_vm_backups(
                    State(state.clone()),
                    Extension(o.clone()),
                    Path(vm_id.clone())
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                verify_backup(
                    State(state.clone()),
                    Extension(o.clone()),
                    Path(backup.clone())
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                delete_backup_handler(
                    State(state.clone()),
                    Extension(o.clone()),
                    Path(backup.clone())
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            restore(o.clone(), None).await.unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        let queued = run_backup(
            State(state.clone()),
            Extension(o.clone()),
            Json(RunBackupRequest {
                vm_id: vm_id.clone(),
                target_id: Some(target.clone()),
                policy_id: None,
                backup_type: None,
            }),
        )
        .await;
        assert_eq!(status(queued), StatusCode::FORBIDDEN);
        let listed = list_jobs(State(state.clone()), Extension(o.clone()))
            .await
            .unwrap();
        assert!(listed.0.iter().all(|b| b.vm_id != vm_id));

        // The project member sees it; a backup still pending cannot be restored.
        assert!(get_backup(
            State(state.clone()),
            Extension(m.clone()),
            Path(backup.clone())
        )
        .await
        .is_ok());
        let listed = list_jobs(State(state.clone()), Extension(m.clone()))
            .await
            .unwrap();
        assert!(listed.0.iter().any(|b| b.id == backup));
        assert_eq!(
            restore(m.clone(), None).await.unwrap_err().0,
            StatusCode::CONFLICT
        );

        db.complete_backup(
            &backup,
            &crate::db::backups::CompletedBackup {
                backup_type: "full".into(),
                parent_manifest_id: None,
                generation: 1,
                size_bytes: 1,
                disk_size_bytes: 1,
                manifest_id: Uuid::new_v4().to_string(),
                checksum: "x".into(),
                encryption_key_id: None,
            },
        )
        .await
        .unwrap();
        // Onto another VM: no. Onto a running VM: no.
        assert_eq!(
            restore(m.clone(), Some("another-vm".into()))
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        db.update_vm_state(&vm_id, "running").await.unwrap();
        assert_eq!(
            restore(m.clone(), None).await.unwrap_err().0,
            StatusCode::CONFLICT
        );
        db.update_vm_state(&vm_id, "stopped").await.unwrap();

        // Stopped: accepted. The job fails (no manifest on the target), and is
        // visible to the member but not to the outsider.
        let (code, Json(j)) = restore(m.clone(), None).await.unwrap();
        assert_eq!(code, StatusCode::ACCEPTED);
        assert_eq!(j.state, "running");
        let mut seen = None;
        for _ in 0..100 {
            let got = get_restore(
                State(state.clone()),
                Extension(m.clone()),
                Path(j.id.clone()),
            )
            .await
            .unwrap()
            .0;
            if got.state != "running" {
                seen = Some(got);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let done = seen.expect("restore job finished");
        assert_eq!(done.state, "failed", "{done:?}");
        assert!(
            done.error.as_deref().unwrap_or("").contains("manifest"),
            "{done:?}"
        );
        assert_eq!(
            status(
                get_restore(
                    State(state.clone()),
                    Extension(o.clone()),
                    Path(j.id.clone())
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );

        // Targets: only admins add or remove them; secrets never shown.
        let create = |cl: Claims| {
            create_target(
                State(state.clone()),
                Extension(cl),
                Json(CreateTargetRequest {
                    name: format!("t2-{n}"),
                    target_type: "local".into(),
                    config: serde_json::json!({ "path": "/tmp/x" }),
                    credential_id: None,
                }),
            )
        };
        assert_eq!(status(create(m.clone()).await), StatusCode::FORBIDDEN);
        assert_eq!(
            status(
                delete_target(
                    State(state.clone()),
                    Extension(m.clone()),
                    Path(target.clone())
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        assert!(create(admin.clone()).await.is_ok());
        let targets = list_targets(State(state.clone())).await.unwrap().0;
        let t = targets.iter().find(|t| t.id == target).unwrap();
        assert!(!t.config.contains("s3cr3t"), "{}", t.config);
    }
}
