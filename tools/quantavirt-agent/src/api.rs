// ===========================================================================
// QuantaVirt Host Agent — API Router
// File: tools/quantavirt-agent/src/api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Sets up the axum router with all agent endpoints.
// The agent serves:
//   GET /health                    — liveness probe
//   GET /api/v1/system/health      — resource report (consumed by QuantaCenter poller)
//   GET /api/v1/metrics            — detailed metrics snapshot (for 3B.4 observability)

use axum::{
    extract::{Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tower_http::trace::TraceLayer;

use crate::controller::{RegisterVmRequest, ResourceSummary, VmRecord};
use crate::health;
use crate::metrics;
use crate::state::AgentState;

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

/// GET /api/v1/metrics — Detailed metrics snapshot.
async fn metrics_endpoint(State(state): State<Arc<AgentState>>) -> Json<metrics::MetricsSnapshot> {
    Json(metrics::snapshot(&state.config.system))
}

/// GET /api/v1/vms — List all VMs on this host.
async fn list_vms(State(state): State<Arc<AgentState>>) -> Json<Vec<VmRecord>> {
    Json(state.vm_controller.list_vms())
}

/// POST /api/v1/vms — Register a new VM with this host's controller.
async fn register_vm(
    State(state): State<Arc<AgentState>>,
    Json(req): Json<RegisterVmRequest>,
) -> Result<(StatusCode, Json<VmRecord>), (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.register_vm(&req) {
        Ok(vm) => Ok((StatusCode::CREATED, Json(vm))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )),
    }
}

/// GET /api/v1/vms/:id — Get a single VM's state.
async fn get_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.get_vm(&id) {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/start — Start a VM.
async fn start_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.start_vm(&id).await {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => {
            tracing::error!("Failed to start VM {}: {}", id, e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            ))
        }
    }
}

/// POST /api/v1/vms/:id/stop — Stop a VM.
async fn stop_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.stop_vm(&id).await {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// DELETE /api/v1/vms/:id — Unregister a VM.
async fn unregister_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.unregister_vm(&id) {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e }))),
    }
}

/// Request body for backup/restore endpoints.
#[derive(Deserialize)]
struct BackupRestoreRequest {
    path: String,
}

/// Response for a successful backup operation.
#[derive(Serialize)]
struct BackupResponse {
    message: String,
    metadata_path: String,
}

/// POST /api/v1/vms/:id/backup — Backup a VM's disk and metadata.
async fn backup_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<BackupRestoreRequest>,
) -> Result<Json<BackupResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.backup_vm(&id, &req.path).await {
        Ok(meta_path) => Ok(Json(BackupResponse {
            message: format!("VM {} backed up successfully", id),
            metadata_path: meta_path,
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/restore — Restore a VM from a backup.
async fn restore_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<BackupRestoreRequest>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.restore_vm(&id, &req.path).await {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

// ---------------------------------------------------------------------------
// Snapshot management (Feature 2)
// ---------------------------------------------------------------------------

/// Request body for snapshot create/restore.
#[derive(Deserialize)]
struct SnapshotRequest {
    name: String,
}

/// Response for snapshot operations.
#[derive(Serialize)]
struct SnapshotResponse {
    message: String,
}

/// POST /api/v1/vms/:id/snapshot — Create a VM snapshot.
async fn create_snapshot(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<SnapshotRequest>,
) -> Result<Json<SnapshotResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.snapshot_vm(&id, &req.name) {
        Ok(()) => Ok(Json(SnapshotResponse {
            message: format!("Snapshot '{}' created for VM {}", req.name, id),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/snapshot/restore — Restore a VM snapshot.
async fn restore_snapshot(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<SnapshotRequest>,
) -> Result<Json<SnapshotResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.restore_snapshot(&id, &req.name) {
        Ok(()) => Ok(Json(SnapshotResponse {
            message: format!("Snapshot '{}' restored for VM {}", req.name, id),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// DELETE /api/v1/vms/:id/snapshot/:name — Delete a VM snapshot.
async fn delete_snapshot(
    State(state): State<Arc<AgentState>>,
    Path((id, name)): Path<(String, String)>,
) -> Result<Json<SnapshotResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.delete_snapshot(&id, &name) {
        Ok(()) => Ok(Json(SnapshotResponse {
            message: format!("Snapshot '{}' deleted for VM {}", name, id),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

// ---------------------------------------------------------------------------
// Live migration (Feature 3)
// ---------------------------------------------------------------------------

/// Request body for live migration.
#[derive(Deserialize)]
struct MigrateRequest {
    dest_uri: String,
}

/// Response for migration operations.
#[derive(Serialize)]
struct MigrateResponse {
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
}

/// POST /api/v1/vms/:id/migrate — Start live migration.
async fn migrate_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<MigrateRequest>,
) -> Result<Json<MigrateResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.migrate_vm(&id, &req.dest_uri) {
        Ok(()) => Ok(Json(MigrateResponse {
            message: format!("Migration initiated for VM {} to {}", id, req.dest_uri),
            status: Some("active".to_string()),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// GET /api/v1/vms/:id/migrate/status — Query migration status.
async fn migrate_status(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<MigrateResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.migrate_status(&id) {
        Ok(status) => Ok(Json(MigrateResponse {
            message: format!("Migration status for VM {}", id),
            status: Some(status),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// GET /api/v1/vms/summary — Resource allocation summary.
async fn vm_summary(State(state): State<Arc<AgentState>>) -> Json<ResourceSummary> {
    Json(state.vm_controller.resource_summary())
}

/// Constant-time byte comparison, to avoid leaking the token via timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Require a valid `Authorization: Bearer <token>` on every `/api/v1` request.
/// Fails closed (500) if no token is configured, and rejects (401) otherwise.
async fn require_agent_auth(
    State(state): State<Arc<AgentState>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(expected) = state.token.as_deref() else {
        tracing::error!(
            "agent API auth token not configured (set [auth].token or \
             QUANTAVIRT_AGENT_TOKEN); refusing request"
        );
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let provided = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match provided {
        Some(tok) if ct_eq(tok.as_bytes(), expected.as_bytes()) => Ok(next.run(request).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// GET /api/v1/system/hardware — host compatibility report: CPU
/// virtualization, KVM, IOMMU, RAM, and passthrough readiness of every GPU
/// and accelerator card.
async fn hardware_report() -> Result<Json<crate::hw::compat::HostReport>, StatusCode> {
    tokio::task::spawn_blocking(|| crate::hw::compat::host_report(&crate::hw::HostPaths::system()))
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// Build the complete axum router.
pub fn router(state: Arc<AgentState>) -> Router {
    let vm_routes = Router::new()
        .route("/", get(list_vms).post(register_vm))
        .route("/summary", get(vm_summary))
        .route("/:id", get(get_vm).delete(unregister_vm))
        .route("/:id/status", get(get_vm))
        .route("/:id/start", post(start_vm))
        .route("/:id/stop", post(stop_vm))
        .route("/:id/backup", post(backup_vm))
        .route("/:id/restore", post(restore_vm))
        .route("/:id/snapshot", post(create_snapshot))
        .route("/:id/snapshot/restore", post(restore_snapshot))
        .route("/:id/snapshot/:name", delete(delete_snapshot))
        .route("/:id/migrate", post(migrate_vm))
        .route("/:id/migrate/status", get(migrate_status));

    // Guest agent routes use their own state (Arc<GuestBridge>)
    let guest_routes = crate::guest::api::routes().with_state(state.guest_bridge.clone());

    let api = Router::new()
        .route("/system/health", get(health::system_health))
        .route("/system/hardware", get(hardware_report))
        .route("/metrics", get(metrics_endpoint))
        .nest("/vms", vm_routes)
        .nest("/guest", guest_routes)
        // SECURITY: every /api/v1 route (VM control, guest exec, metrics) now
        // requires the shared agent token. The bare /health liveness probe
        // below stays public. Permissive CORS is intentionally NOT applied —
        // this is a machine-to-machine API, not a browser origin.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_agent_auth,
        ));

    Router::new()
        .route("/health", get(health::health_check))
        .nest("/api/v1", api)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn test_router_builds() {
        let config = Config::default_config();
        let state = Arc::new(AgentState::new(
            config,
            "test-node".to_string(),
            "https://localhost:8080".to_string(),
        ));
        let _router = router(state);
        // If it doesn't panic, the router is valid
    }
}
