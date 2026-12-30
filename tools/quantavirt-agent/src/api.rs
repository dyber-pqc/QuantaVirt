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
//   GET /api/v1/migration/identity — certificate fingerprint peers pin for migration
//   POST /api/v1/vms/:id/migrate/incoming, POST /api/v1/vms/:id/migrate
//                                  — live migration over hybrid PQC TLS (migration.rs)
//   GET /api/v1/vms/:id/cbt/bitmap, GET /api/v1/vms/:id/disks[/:disk/read|/:disk/cbt/bitmap]
//                                  — point-in-time disk reads and changed-block
//                                    tracking for backups (backup/mod.rs)
//   GET /api/v1/vms/:id/console    — VNC console as a WebSocket (console.rs)

use axum::{
    extract::{Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tower_http::trace::TraceLayer;

use crate::controller::{RegisterVmRequest, ResourceSummary, VmRecord};
use crate::health;
use crate::metrics;
use crate::offload::blocking;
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
    Json(blocking(|| state.vm_controller.list_vms()))
}

/// POST /api/v1/vms — Register a new VM with this host's controller.
async fn register_vm(
    State(state): State<Arc<AgentState>>,
    Json(req): Json<RegisterVmRequest>,
) -> Result<(StatusCode, Json<VmRecord>), (StatusCode, Json<ErrorResponse>)> {
    match blocking(|| state.vm_controller.register_vm(&req)) {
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
    match blocking(|| state.vm_controller.get_vm(&id)) {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/start — Start a VM.
async fn start_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    // An HA VM only starts on a host that holds its cluster quorum lease,
    // so a partitioned minority never runs a copy of it.
    if let Err(e) = state.cluster.may_start(&id) {
        tracing::warn!("Refusing to start VM {}: {}", id, e);
        return Err((StatusCode::CONFLICT, Json(ErrorResponse { error: e })));
    }
    match blocking(|| state.vm_controller.start_vm(&id)) {
        Ok(vm) => {
            // Changed-block tracking: give the disk its persistent dirty
            // bitmap if it has none (in the background; best effort).
            tokio::spawn(crate::backup::ensure_tracking(state.clone(), id.clone()));
            Ok(Json(vm))
        }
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
    match blocking(|| state.vm_controller.stop_vm(&id)) {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// DELETE /api/v1/vms/:id — Unregister a VM.
async fn unregister_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match blocking(|| state.vm_controller.unregister_vm(&id)) {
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
    match blocking(|| state.vm_controller.backup_vm(&id, &req.path)) {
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
    match blocking(|| state.vm_controller.restore_vm(&id, &req.path)) {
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
    match blocking(|| state.vm_controller.snapshot_vm(&id, &req.name)) {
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
    match blocking(|| state.vm_controller.restore_snapshot(&id, &req.name)) {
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
    match blocking(|| state.vm_controller.delete_snapshot(&id, &name)) {
        Ok(()) => Ok(Json(SnapshotResponse {
            message: format!("Snapshot '{}' deleted for VM {}", name, id),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

// ---------------------------------------------------------------------------
// Live migration (Feature 3)
// ---------------------------------------------------------------------------

/// Request body for live migration (source agent). The destination must
/// have been prepared with POST /vms/:id/migrate/incoming, which returns
/// `dest_port` and `dest_cert_sha256`.
#[derive(Deserialize)]
struct MigrateRequest {
    /// Destination agent's host name or IP address.
    #[serde(default)]
    dest_host: Option<String>,
    /// Port returned by the destination's migrate/incoming call.
    #[serde(default)]
    dest_port: Option<u16>,
    /// Destination agent's certificate SHA-256 fingerprint (pinned).
    #[serde(default)]
    dest_cert_sha256: Option<String>,
    /// Former plaintext QEMU URI (e.g. `tcp:host:port`). Refused.
    #[serde(default)]
    dest_uri: Option<String>,
    /// Cap on the migration stream, megabits per second.
    #[serde(default)]
    max_bandwidth_mbps: Option<u64>,
    /// Longest acceptable final pause, milliseconds.
    #[serde(default)]
    downtime_limit_ms: Option<u64>,
    /// Throttle the guest's vCPUs if it dirties memory faster than it can
    /// be sent (QEMU auto-converge). Default on.
    #[serde(default)]
    auto_converge: Option<bool>,
}

impl MigrateRequest {
    fn tuning(&self) -> Result<crate::vm_launcher::MigrationTuning, String> {
        if self.max_bandwidth_mbps == Some(0) {
            return Err("max_bandwidth_mbps must be positive".into());
        }
        if self
            .downtime_limit_ms
            .is_some_and(|d| d == 0 || d > 2_000_000)
        {
            return Err("downtime_limit_ms must be between 1 and 2000000".into());
        }
        Ok(crate::vm_launcher::MigrationTuning {
            max_bandwidth_mbps: self.max_bandwidth_mbps,
            downtime_limit_ms: self.downtime_limit_ms,
            auto_converge: self.auto_converge.unwrap_or(true),
        })
    }
}

/// Validate a source-side migration request: returns (host, port, pin).
fn outgoing_target(req: &MigrateRequest) -> Result<(&str, u16, &str), String> {
    if let Some(uri) = &req.dest_uri {
        return Err(format!(
            "dest_uri ({:?}) is no longer accepted: it would send guest memory over the \
             network unencrypted and unauthenticated. Prepare the destination with \
             POST /api/v1/vms/:id/migrate/incoming and pass dest_host, dest_port and \
             dest_cert_sha256; the stream then travels over hybrid post-quantum TLS",
            uri
        ));
    }
    match (&req.dest_host, req.dest_port, &req.dest_cert_sha256) {
        (Some(h), Some(p), Some(fp)) => Ok((h.as_str(), p, fp.as_str())),
        _ => Err("dest_host, dest_port and dest_cert_sha256 are required".to_string()),
    }
}

/// Response for migration operations.
#[derive(Serialize)]
struct MigrateResponse {
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    /// Key exchange of the migration channel (X25519MLKEM768).
    #[serde(skip_serializing_if = "Option::is_none")]
    kex_group: Option<String>,
    /// QEMU's `query-migrate` result: RAM transferred / remaining / total,
    /// dirty-sync iterations, throughput, CPU throttle, expected downtime.
    #[serde(skip_serializing_if = "Option::is_none")]
    progress: Option<serde_json::Value>,
}

/// POST /api/v1/vms/:id/migrate — Start live migration to a prepared
/// destination over the hybrid PQC tunnel.
async fn migrate_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<MigrateRequest>,
) -> Result<Json<MigrateResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (host, port, pin) = outgoing_target(&req)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))?;
    let tuning = req
        .tuning()
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))?;
    match crate::migration::start_outgoing(state.clone(), &id, host, port, pin, tuning).await {
        Ok(started) => Ok(Json(MigrateResponse {
            message: format!(
                "Migration initiated for VM {} to {} (TLS 1.3, {})",
                id, started.dest, started.kex_group
            ),
            status: Some("active".to_string()),
            kex_group: Some(started.kex_group.to_string()),
            progress: None,
        })),
        Err(e) => {
            tracing::error!("Migration of VM {} not started: {}", id, e);
            Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))
        }
    }
}

/// Request body for preparing an incoming migration (destination agent).
#[derive(Deserialize)]
struct IncomingMigrationRequest {
    /// Source agent's certificate SHA-256 fingerprint (from its
    /// GET /api/v1/migration/identity). Only that agent may connect.
    source_cert_sha256: String,
}

/// POST /api/v1/vms/:id/migrate/incoming — Start the (registered, stopped)
/// VM's QEMU waiting for a migration and open a one-shot hybrid PQC TLS
/// listener for the source agent.
async fn migrate_incoming(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    Json(req): Json<IncomingMigrationRequest>,
) -> Result<Json<crate::migration::IncomingPrepared>, (StatusCode, Json<ErrorResponse>)> {
    crate::migration::prepare_incoming(state.clone(), &id, &req.source_cert_sha256)
        .await
        .map(Json)
        .map_err(|e| {
            tracing::error!("Incoming migration for VM {} not prepared: {}", id, e);
            (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))
        })
}

#[derive(Serialize)]
struct MigrationIdentity {
    cert_sha256: String,
    kex_group: &'static str,
    /// Port of the cluster lease listener ([cluster] port), when enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster_port: Option<u16>,
}

/// GET /api/v1/migration/identity — this agent's certificate fingerprint,
/// which the peer agent pins for migration.
async fn migration_identity(
    State(state): State<Arc<AgentState>>,
) -> Result<Json<MigrationIdentity>, (StatusCode, Json<ErrorResponse>)> {
    crate::migration::local_fingerprint(&state)
        .map(|cert_sha256| {
            Json(MigrationIdentity {
                cert_sha256,
                kex_group: quantavirt_tls::hybrid::REQUIRED_GROUP_NAME,
                cluster_port: state
                    .config
                    .cluster
                    .enabled
                    .then_some(state.config.cluster.port),
            })
        })
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error: e }),
            )
        })
}

/// GET /api/v1/host/disk-key — The host's ML-KEM-768 disk-encryption public
/// key. A VM's disk passphrase sealed to it (with the VM id as context) is
/// what `wrapped_disk_key` carries when the VM is registered.
async fn host_disk_key(
    State(state): State<Arc<AgentState>>,
) -> Result<Json<crate::disk_key::DiskKeyInfo>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.vm_manager.disk_key() {
        Some(key) => Ok(Json(crate::disk_key::DiskKeyInfo::of(key))),
        None => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "the host's disk key is not loaded ([storage] disk_key_file); see the \
                        agent log"
                    .to_string(),
            }),
        )),
    }
}

/// GET /api/v1/vms/:id/migrate/status — Query migration status.
async fn migrate_status(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<MigrateResponse>, (StatusCode, Json<ErrorResponse>)> {
    if let Err(e) = blocking(|| state.vm_controller.ensure_registered(&id)) {
        return Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e })));
    }
    match blocking(|| state.vm_controller.vm_manager.migrate_info(&id)) {
        Ok(info) => Ok(Json(MigrateResponse {
            message: format!("Migration status for VM {}", id),
            status: Some(
                info.get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("none")
                    .to_string(),
            ),
            kex_group: None,
            progress: Some(info),
        })),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/migrate/cancel — Cancel an outgoing migration; the
/// VM keeps running on this host.
async fn migrate_cancel(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<MigrateResponse>, (StatusCode, Json<ErrorResponse>)> {
    if let Err(e) = blocking(|| state.vm_controller.ensure_registered(&id)) {
        return Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e })));
    }
    match blocking(|| state.vm_controller.vm_manager.migrate_cancel(&id)) {
        Ok(()) => {
            tracing::warn!("VM {}: outgoing migration cancelled", id);
            Ok(Json(MigrateResponse {
                message: format!("Migration of VM {} cancelled", id),
                status: Some("cancelling".to_string()),
                kex_group: None,
                progress: None,
            }))
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// PUT /api/v1/cluster/membership — QuantaCenter's member list, revoked
/// hosts and this host's HA VMs (cluster.rs).
async fn cluster_membership(
    State(state): State<Arc<AgentState>>,
    Json(req): Json<crate::cluster::MembershipRequest>,
) -> Result<Json<crate::cluster::ClusterStatus>, (StatusCode, Json<ErrorResponse>)> {
    state.cluster.set_membership(&req).map(Json).map_err(|e| {
        tracing::warn!("Refused cluster membership: {}", e);
        (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))
    })
}

/// GET /api/v1/cluster/status — lease, votes and self-fence state.
async fn cluster_status(
    State(state): State<Arc<AgentState>>,
) -> Json<crate::cluster::ClusterStatus> {
    Json(state.cluster.status())
}

/// GET /api/v1/vms/summary — Resource allocation summary.
async fn vm_summary(State(state): State<Arc<AgentState>>) -> Json<ResourceSummary> {
    Json(blocking(|| state.vm_controller.resource_summary()))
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
        .route("/:id/migrate/incoming", post(migrate_incoming))
        .route("/:id/migrate/status", get(migrate_status))
        .route("/:id/migrate/cancel", post(migrate_cancel))
        // VNC console (WebSocket); QEMU's VNC server itself is loopback-only.
        .route("/:id/console", get(crate::console::vm_console))
        // Backup data access (QuantaCenter backup scheduler / Track A).
        .route("/:id/cbt/bitmap", get(crate::backup::vm_cbt_bitmap))
        .route("/:id/disks", get(crate::backup::list_disks))
        .route("/:id/disks/:disk/read", get(crate::backup::disk_read))
        .route(
            "/:id/disks/:disk/restore",
            put(crate::backup::restore::disk_restore),
        )
        .route(
            "/:id/disks/:disk/cbt/bitmap",
            get(crate::backup::disk_cbt_bitmap),
        );

    // Guest agent routes use their own state (Arc<GuestBridge>)
    let guest_routes = crate::guest::api::routes().with_state(state.guest_bridge.clone());

    let api = Router::new()
        .route("/system/health", get(health::system_health))
        .route("/system/hardware", get(hardware_report))
        .route("/metrics", get(metrics_endpoint))
        .route("/migration/identity", get(migration_identity))
        .route("/cluster/membership", put(cluster_membership))
        .route("/cluster/status", get(cluster_status))
        .route("/host/disk-key", get(host_disk_key))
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

    fn migrate_req(json: &str) -> MigrateRequest {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn plaintext_migration_uri_is_refused() {
        for uri in [
            "tcp:10.0.0.2:4444",
            "tcp:0:4444",
            "unix:/tmp/x",
            "exec:nc h 1",
        ] {
            let req = migrate_req(&format!(r#"{{"dest_uri":"{}"}}"#, uri));
            let err = outgoing_target(&req).unwrap_err();
            assert!(err.contains("no longer accepted"), "{err}");
        }
        // Even alongside valid fields.
        let req = migrate_req(
            r#"{"dest_uri":"tcp:h:1","dest_host":"h","dest_port":1,"dest_cert_sha256":"x"}"#,
        );
        assert!(outgoing_target(&req).is_err());
    }

    #[test]
    fn migrate_request_requires_tunnel_fields() {
        assert!(outgoing_target(&migrate_req("{}")).is_err());
        assert!(outgoing_target(&migrate_req(r#"{"dest_host":"h","dest_port":1}"#)).is_err());
        let req =
            migrate_req(r#"{"dest_host":"10.0.0.2","dest_port":49152,"dest_cert_sha256":"AB:CD"}"#);
        assert_eq!(outgoing_target(&req).unwrap(), ("10.0.0.2", 49152, "AB:CD"));
    }

    #[test]
    fn migrate_request_tuning() {
        let t = migrate_req("{}").tuning().unwrap();
        assert!(t.auto_converge);
        assert_eq!(t.max_bandwidth_mbps, None);
        let t = migrate_req(
            r#"{"max_bandwidth_mbps":100,"downtime_limit_ms":500,"auto_converge":false}"#,
        )
        .tuning()
        .unwrap();
        assert!(!t.auto_converge);
        assert_eq!(t.max_bandwidth_mbps, Some(100));
        assert_eq!(t.downtime_limit_ms, Some(500));
        assert!(migrate_req(r#"{"max_bandwidth_mbps":0}"#).tuning().is_err());
        assert!(migrate_req(r#"{"downtime_limit_ms":0}"#).tuning().is_err());
    }
}
