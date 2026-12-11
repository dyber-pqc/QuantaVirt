// ===========================================================================
// QuantaCenter Migration API
// File: tools/quantacenter/src/api/migrations.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Live migration between host agents. The migration stream itself never
// passes through QuantaCenter: the agents carry it over a TLS 1.3 tunnel
// that only uses the hybrid X25519MLKEM768 key exchange, each pinning the
// other's certificate (tools/quantavirt-agent/src/migration.rs). QuantaCenter
// introduces the two agents and follows the migration:
//
//   1. GET  {src}/api/v1/migration/identity           -> source certificate
//   2. POST {dst}/api/v1/vms                          -> register the VM
//   3. POST {dst}/api/v1/vms/{id}/migrate/incoming    -> port, dst certificate
//   4. POST {src}/api/v1/vms/{id}/migrate             -> start
//   5. GET  {src}/api/v1/vms/{id}/migrate/status      -> until completed/failed
//   6. on success: move the VM to the destination, stop and unregister the
//      paused source copy.
//
// The VM's disks are not copied: they must be on shared storage (Ceph RBD,
// or the same path on shared storage). The destination agent refuses a VM
// on local storage whose disk it does not have.

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::events::MigrationRecord;
use crate::db::hosts::Host;
use crate::db::vms::Vm;
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

/// How long a migration may run before QuantaCenter gives up on it.
const MIGRATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Polls that may report no migration right after it was started.
const MAX_NONE_POLLS: u32 = 8;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_migrations))
        .route("/trigger", post(trigger_migration))
}

#[derive(Deserialize)]
pub struct MigrateRequest {
    pub vm_id: String,
    pub dst_host_id: String,
}

fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (status, Json(ErrorResponse { error: msg.into() }))
}

/// POST /api/v1/migrations/trigger: checks the request, records the
/// migration as in progress and runs it in the background. Poll
/// GET /api/v1/migrations for the outcome.
async fn trigger_migration(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MigrateRequest>,
) -> Result<(StatusCode, Json<MigrationRecord>), (StatusCode, Json<ErrorResponse>)> {
    let vm = state.db.get_vm(&req.vm_id).await.map_err(|_| {
        api_err(
            StatusCode::NOT_FOUND,
            format!("VM '{}' not found", req.vm_id),
        )
    })?;
    if vm.state != "running" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("VM must be running to migrate (current: {})", vm.state),
        ));
    }
    let src_host_id = match vm.host_id.clone() {
        Some(h) if !h.is_empty() => h,
        _ => {
            return Err(api_err(
                StatusCode::CONFLICT,
                "VM is not assigned to a host — cannot migrate",
            ))
        }
    };
    if src_host_id == req.dst_host_id {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Source and destination hosts are the same",
        ));
    }
    let src = state.db.get_host(&src_host_id).await.map_err(|_| {
        api_err(
            StatusCode::CONFLICT,
            format!("Source host '{}' not found", src_host_id),
        )
    })?;
    let dst = state.db.get_host(&req.dst_host_id).await.map_err(|_| {
        api_err(
            StatusCode::NOT_FOUND,
            format!("Destination host '{}' not found", req.dst_host_id),
        )
    })?;
    if dst.state != "online" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("Destination host is '{}', must be online", dst.state),
        ));
    }
    if address_host(&dst.address).is_none() {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "Destination host address '{}' is not a URL with a host",
                dst.address
            ),
        ));
    }

    let record = MigrationRecord {
        id: uuid::Uuid::new_v4().to_string(),
        vm_id: req.vm_id.clone(),
        src_host: src_host_id.clone(),
        dst_host: req.dst_host_id.clone(),
        state: "in_progress".into(),
        started_at: Some(chrono::Utc::now().to_rfc3339()),
        completed_at: None,
        error: None,
    };
    state.db.insert_migration(&record).await.map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to create migration: {}", e),
        )
    })?;
    let _ = state
        .db
        .insert_event(
            "migration",
            &record.id,
            "started",
            Some(&format!(
                "vm={} {} -> {}",
                req.vm_id, src_host_id, req.dst_host_id
            )),
        )
        .await;

    tokio::spawn(run_migration(
        state.clone(),
        record.id.clone(),
        vm,
        src,
        dst,
    ));
    Ok((StatusCode::ACCEPTED, Json(record)))
}

async fn run_migration(state: Arc<AppState>, mig_id: String, vm: Vm, src: Host, dst: Host) {
    let result = tokio::time::timeout(MIGRATION_TIMEOUT, migrate(&state, &vm, &src, &dst))
        .await
        .unwrap_or_else(|_| Err("migration timed out".to_string()));

    match result {
        Ok(kex) => {
            let _ = state.db.update_vm_host(&vm.id, &dst.id).await;
            let _ = state
                .db
                .update_migration_state(&mig_id, "completed", None)
                .await;
            let _ = state
                .db
                .insert_event(
                    "migration",
                    &mig_id,
                    "completed",
                    Some(&format!(
                        "vm={} {} -> {} (channel {})",
                        vm.id, src.id, dst.id, kex
                    )),
                )
                .await;
            tracing::info!(
                "Migration {}: VM {} now on host {} (channel {})",
                mig_id,
                vm.id,
                dst.name,
                kex
            );
            cleanup_source(&state, &vm.id, &src).await;
        }
        Err(e) => {
            tracing::warn!("Migration {} of VM {} failed: {}", mig_id, vm.id, e);
            let _ = state
                .db
                .update_migration_state(&mig_id, "failed", Some(&e))
                .await;
            let _ = state
                .db
                .insert_event("migration", &mig_id, "failed", Some(&e))
                .await;
            // The VM keeps running on the source (QEMU resumes it after a
            // failed migration). Stop whatever is waiting on the destination.
            let url = format!("{}/api/v1/vms/{}/stop", dst.address, vm.id);
            let _ = state.agent_http.post(&url).send().await;
        }
    }
}

#[derive(Deserialize)]
struct Identity {
    cert_sha256: String,
}

#[derive(Deserialize)]
struct Prepared {
    port: u16,
    cert_sha256: String,
    #[serde(default)]
    kex_group: Option<String>,
}

#[derive(Deserialize)]
struct StatusResponse {
    #[serde(default)]
    status: Option<String>,
}

/// Runs steps 1-5. Returns the migration channel's key exchange.
async fn migrate(state: &AppState, vm: &Vm, src: &Host, dst: &Host) -> Result<String, String> {
    let http = &state.agent_http;

    let ident: Identity = agent_json(
        http.get(format!("{}/api/v1/migration/identity", src.address)),
        "source agent identity",
    )
    .await?;

    // An encrypted disk opens on the destination with the passphrase
    // wrapped to the destination's own key.
    let wrapped = crate::api::disk_keys::wrap_for_host(state, vm, dst)
        .await
        .map_err(|e| format!("encrypted disk: {e}"))?;
    let resp = http
        .post(format!("{}/api/v1/vms", dst.address))
        .json(&crate::api::vms::agent_register_body(
            &vm.id,
            vm,
            wrapped.as_deref(),
        ))
        .send()
        .await
        .map_err(|e| format!("register VM on destination: {e}"))?;
    if !(resp.status().is_success() || resp.status() == StatusCode::CONFLICT) {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "register VM on destination: HTTP {status}: {}",
            agent_error(&body)
        ));
    }

    let prep: Prepared = agent_json(
        http.post(format!(
            "{}/api/v1/vms/{}/migrate/incoming",
            dst.address, vm.id
        ))
        .json(&serde_json::json!({ "source_cert_sha256": ident.cert_sha256 })),
        "prepare destination",
    )
    .await?;

    let dest_host = address_host(&dst.address)
        .ok_or_else(|| format!("destination address '{}' has no host", dst.address))?;
    let _: serde_json::Value = agent_json(
        http.post(format!("{}/api/v1/vms/{}/migrate", src.address, vm.id))
            .json(&serde_json::json!({
                "dest_host": dest_host,
                "dest_port": prep.port,
                "dest_cert_sha256": prep.cert_sha256,
            })),
        "start migration on source",
    )
    .await?;

    let mut none_polls = 0;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let st: StatusResponse = agent_json(
            http.get(format!(
                "{}/api/v1/vms/{}/migrate/status",
                src.address, vm.id
            )),
            "migration status",
        )
        .await?;
        match classify_status(st.status.as_deref().unwrap_or("none")) {
            Progress::Done => {
                return Ok(prep
                    .kex_group
                    .unwrap_or_else(|| "X25519MLKEM768".to_string()))
            }
            Progress::Failed(s) => return Err(format!("QEMU reported migration {s}")),
            Progress::NotStarted => {
                none_polls += 1;
                if none_polls > MAX_NONE_POLLS {
                    return Err("the source never started migrating".into());
                }
            }
            Progress::Running => none_polls = 0,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Progress {
    Running,
    NotStarted,
    Done,
    Failed(String),
}

/// QEMU `query-migrate` status, as the agent reports it.
fn classify_status(s: &str) -> Progress {
    match s {
        "completed" => Progress::Done,
        "failed" | "cancelled" | "cancelling" => Progress::Failed(s.to_string()),
        "none" | "" => Progress::NotStarted,
        _ => Progress::Running,
    }
}

/// After a successful migration the source QEMU is paused with the old copy
/// of the guest: stop it and remove the VM from the source agent.
async fn cleanup_source(state: &AppState, vm_id: &str, src: &Host) {
    let http = &state.agent_http;
    for (what, req) in [
        (
            "stop",
            http.post(format!("{}/api/v1/vms/{}/stop", src.address, vm_id)),
        ),
        (
            "unregister",
            http.delete(format!("{}/api/v1/vms/{}", src.address, vm_id)),
        ),
    ] {
        match req.send().await {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!(
                "Source host {}: {} of migrated VM {} returned {}",
                src.name,
                what,
                vm_id,
                r.status()
            ),
            Err(e) => tracing::warn!(
                "Source host {}: {} of migrated VM {} failed: {}",
                src.name,
                what,
                vm_id,
                e
            ),
        }
    }
}

async fn agent_json<T: DeserializeOwned>(
    req: reqwest::RequestBuilder,
    what: &str,
) -> Result<T, String> {
    let resp = req.send().await.map_err(|e| format!("{what}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("{what}: HTTP {status}: {}", agent_error(&body)));
    }
    resp.json::<T>()
        .await
        .map_err(|e| format!("{what}: unexpected response: {e}"))
}

/// The `error` field of an agent's JSON error body, else the start of the body.
fn agent_error(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
        .unwrap_or_else(|| body.chars().take(300).collect())
}

/// Host part of an agent address such as `https://10.0.0.5:8443`, without
/// IPv6 brackets (the agent connects with (host, port)).
fn address_host(address: &str) -> Option<String> {
    let url = reqwest::Url::parse(address).ok()?;
    let host = url.host_str()?;
    Some(
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
}

async fn list_migrations(State(state): State<Arc<AppState>>) -> Json<Vec<MigrationRecord>> {
    Json(state.db.list_migrations().await.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_host_strips_scheme_port_and_brackets() {
        assert_eq!(
            address_host("https://10.0.0.5:8443").as_deref(),
            Some("10.0.0.5")
        );
        assert_eq!(
            address_host("http://agent-2.example.com:9443/").as_deref(),
            Some("agent-2.example.com")
        );
        assert_eq!(
            address_host("https://[fd00::5]:8443").as_deref(),
            Some("fd00::5")
        );
        assert_eq!(address_host("not a url"), None);
    }

    #[test]
    fn status_classification() {
        assert_eq!(classify_status("completed"), Progress::Done);
        assert_eq!(classify_status("active"), Progress::Running);
        assert_eq!(classify_status("setup"), Progress::Running);
        assert_eq!(classify_status("device"), Progress::Running);
        assert_eq!(classify_status("none"), Progress::NotStarted);
        assert_eq!(classify_status("failed"), Progress::Failed("failed".into()));
        assert_eq!(
            classify_status("cancelled"),
            Progress::Failed("cancelled".into())
        );
    }

    #[test]
    fn agent_error_prefers_json_error_field() {
        assert_eq!(agent_error(r#"{"error":"no disk"}"#), "no disk");
        assert_eq!(agent_error("plain text"), "plain text");
    }
}
