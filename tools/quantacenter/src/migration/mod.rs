// ===========================================================================
// QuantaCenter Migration Orchestrator
// File: tools/quantacenter/src/migration/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Live migration between host agents. The migration stream never passes
// through QuantaCenter: the agents carry it over a TLS 1.3 tunnel that only
// uses the hybrid X25519MLKEM768 key exchange, each pinning the other's
// certificate (tools/quantavirt-agent/src/migration.rs). QuantaCenter
// introduces the two agents and follows the migration:
//
//   1. GET  {src}/api/v1/migration/identity           -> source certificate
//   2. POST {dst}/api/v1/vms                          -> register the VM
//   3. POST {dst}/api/v1/vms/{id}/migrate/incoming    -> port, dst certificate
//   4. POST {src}/api/v1/vms/{id}/migrate             -> start, with the
//      bandwidth cap, downtime limit and auto-converge setting
//   5. GET  {src}/api/v1/vms/{id}/migrate/status      -> progress, until
//      completed / failed / cancelled
//   6. on success: move the VM to the destination, stop and unregister the
//      paused source copy.
//
// Many migrations at once: each waits `queued` until a cluster-wide slot
// ([migration] max_concurrent) and a slot on both hosts (max_per_host) are
// free. A migration can be cancelled while queued or running
// (POST {src}/api/v1/vms/{id}/migrate/cancel); the VM keeps running on the
// source.
//
// The VM's disks are not copied: they must be on shared storage (Ceph RBD,
// or the same path on shared storage). The destination agent refuses a VM
// on local storage whose disk it does not have.

use crate::api::AppState;
use crate::config::MigrationSettings;
use crate::db::events::MigrationRecord;
use crate::db::hosts::Host;
use crate::db::vms::Vm;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Polls that may report no migration right after it was started.
const MAX_NONE_POLLS: u32 = 15;

/// Per-migration settings (API request; unset fields use [migration]).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct MigrateOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bandwidth_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downtime_limit_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_converge: Option<bool>,
}

impl MigrateOptions {
    /// Fill unset fields from the configured defaults.
    pub fn resolve(&self, s: &MigrationSettings) -> MigrateOptions {
        MigrateOptions {
            max_bandwidth_mbps: self.max_bandwidth_mbps.or(s.max_bandwidth_mbps),
            downtime_limit_ms: self.downtime_limit_ms.or(Some(s.downtime_limit_ms)),
            auto_converge: self.auto_converge.or(Some(s.auto_converge)),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_bandwidth_mbps == Some(0) {
            return Err("max_bandwidth_mbps must be positive".into());
        }
        if self
            .downtime_limit_ms
            .is_some_and(|d| d == 0 || d > 2_000_000)
        {
            return Err("downtime_limit_ms must be between 1 and 2000000".into());
        }
        Ok(())
    }
}

struct Running {
    cancel: Arc<AtomicBool>,
    wake: Arc<Notify>,
    vm_id: String,
    src: Host,
}

/// Concurrency limits and cancellation for all migrations.
pub struct MigrationManager {
    settings: MigrationSettings,
    global: Arc<Semaphore>,
    per_host: Mutex<HashMap<String, Arc<Semaphore>>>,
    running: Mutex<HashMap<String, Running>>,
}

impl MigrationManager {
    pub fn new(settings: MigrationSettings) -> Self {
        let global = Arc::new(Semaphore::new(settings.max_concurrent.max(1)));
        MigrationManager {
            settings,
            global,
            per_host: Mutex::new(HashMap::new()),
            running: Mutex::new(HashMap::new()),
        }
    }

    pub fn settings(&self) -> &MigrationSettings {
        &self.settings
    }

    fn host_slots(&self, host_id: &str) -> Arc<Semaphore> {
        let mut m = self.per_host.lock().unwrap_or_else(|e| e.into_inner());
        m.entry(host_id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.settings.max_per_host.max(1))))
            .clone()
    }

    /// Slots: cluster-wide first, then both hosts in id order (a fixed
    /// order, so two migrations in opposite directions cannot deadlock).
    async fn acquire(&self, src: &str, dst: &str) -> Vec<OwnedSemaphorePermit> {
        let mut permits = vec![self
            .global
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore never closed")];
        let mut hosts = [src, dst];
        hosts.sort();
        for h in hosts {
            permits.push(
                self.host_slots(h)
                    .acquire_owned()
                    .await
                    .expect("semaphore never closed"),
            );
        }
        permits
    }

    /// Record a migration as `queued` and run it in the background.
    pub async fn submit(
        self: &Arc<Self>,
        state: Arc<AppState>,
        vm: Vm,
        src: Host,
        dst: Host,
        options: MigrateOptions,
        reason: &str,
    ) -> anyhow::Result<MigrationRecord> {
        let options = options.resolve(&self.settings);
        let record = MigrationRecord {
            id: uuid::Uuid::new_v4().to_string(),
            vm_id: vm.id.clone(),
            src_host: src.id.clone(),
            dst_host: dst.id.clone(),
            state: "queued".into(),
            started_at: Some(chrono::Utc::now().to_rfc3339()),
            completed_at: None,
            error: None,
            options: Some(serde_json::to_value(&options)?),
            progress: None,
            reason: Some(reason.to_string()),
            updated_at: None,
        };
        state.db.insert_migration(&record).await?;
        let _ = state
            .db
            .insert_event(
                "migration",
                &record.id,
                "queued",
                Some(&format!("vm={} {} -> {} ({reason})", vm.id, src.id, dst.id)),
            )
            .await;
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                record.id.clone(),
                Running {
                    cancel: cancel.clone(),
                    wake: wake.clone(),
                    vm_id: vm.id.clone(),
                    src: src.clone(),
                },
            );
        let mgr = self.clone();
        let id = record.id.clone();
        tokio::spawn(async move {
            mgr.run(state, id.clone(), vm, src, dst, options, cancel, wake)
                .await;
            mgr.running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        });
        Ok(record)
    }

    /// Cancel a queued or running migration. Returns false if it is not
    /// (any longer) running.
    pub async fn cancel(&self, state: &AppState, id: &str) -> bool {
        let target = {
            let m = self.running.lock().unwrap_or_else(|e| e.into_inner());
            m.get(id).map(|r| {
                (
                    r.cancel.clone(),
                    r.wake.clone(),
                    r.vm_id.clone(),
                    r.src.clone(),
                )
            })
        };
        let Some((flag, wake, vm_id, src)) = target else {
            return false;
        };
        flag.store(true, Ordering::SeqCst);
        wake.notify_waiters();
        // If QEMU is already migrating, stop it; harmless otherwise.
        let url = format!("{}/api/v1/vms/{}/migrate/cancel", src.address, vm_id);
        if let Err(e) = state.agent_http.post(&url).send().await {
            tracing::warn!("Migration {id}: cancel on source {}: {e}", src.name);
        }
        let _ = state
            .db
            .insert_event("migration", id, "cancel_requested", None)
            .await;
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        &self,
        state: Arc<AppState>,
        mig_id: String,
        vm: Vm,
        src: Host,
        dst: Host,
        options: MigrateOptions,
        cancel: Arc<AtomicBool>,
        wake: Arc<Notify>,
    ) {
        // Wait for slots, unless cancelled meanwhile.
        let permits = tokio::select! {
            p = self.acquire(&src.id, &dst.id) => Some(p),
            _ = wake.notified() => None,
        };
        if permits.is_none() || cancel.load(Ordering::SeqCst) {
            finish(&state, &mig_id, "cancelled", Some("cancelled while queued")).await;
            return;
        }
        // The VM may have moved or stopped while this one was queued.
        match state.db.get_vm(&vm.id).await {
            Ok(cur)
                if cur.host_id.as_deref() == Some(src.id.as_str()) && cur.state == "running" => {}
            Ok(cur) => {
                let msg = format!(
                    "VM is now {} on {}, not running on the source",
                    cur.state,
                    cur.host_id.as_deref().unwrap_or("no host")
                );
                finish(&state, &mig_id, "failed", Some(&msg)).await;
                return;
            }
            Err(e) => {
                finish(&state, &mig_id, "failed", Some(&e.to_string())).await;
                return;
            }
        }
        let _ = state
            .db
            .update_migration_state(&mig_id, "in_progress", None)
            .await;
        let _ = state
            .db
            .insert_event(
                "migration",
                &mig_id,
                "started",
                Some(&format!("vm={} {} -> {}", vm.id, src.id, dst.id)),
            )
            .await;

        let timeout = Duration::from_secs(self.settings.timeout_secs.max(1));
        let result = tokio::time::timeout(
            timeout,
            migrate(&state, &mig_id, &vm, &src, &dst, &options, &cancel),
        )
        .await
        .unwrap_or_else(|_| Err("migration timed out".to_string()));
        drop(permits);

        match result {
            Ok(kex) => {
                let _ = state.db.update_vm_host(&vm.id, &dst.id).await;
                finish(&state, &mig_id, "completed", None).await;
                let _ = state
                    .db
                    .insert_event(
                        "vm",
                        &vm.id,
                        "migrated",
                        Some(&format!("{} -> {} (channel {kex})", src.id, dst.id)),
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
                let cancelled = cancel.load(Ordering::SeqCst);
                tracing::warn!("Migration {} of VM {}: {}", mig_id, vm.id, e);
                finish(
                    &state,
                    &mig_id,
                    if cancelled { "cancelled" } else { "failed" },
                    Some(&e),
                )
                .await;
                // The VM keeps running on the source (QEMU resumes it after a
                // failed or cancelled migration). Stop whatever is waiting on
                // the destination and forget it there.
                let http = &state.agent_http;
                let _ = http
                    .post(format!("{}/api/v1/vms/{}/stop", dst.address, vm.id))
                    .send()
                    .await;
                let _ = http
                    .delete(format!("{}/api/v1/vms/{}", dst.address, vm.id))
                    .send()
                    .await;
            }
        }
        // Membership pushes (HA VM lists) follow the VM to its host.
        state.ha_kick.notify_one();
    }
}

async fn finish(state: &AppState, id: &str, st: &str, error: Option<&str>) {
    let _ = state.db.update_migration_state(id, st, error).await;
    let _ = state.db.insert_event("migration", id, st, error).await;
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
    #[serde(default)]
    progress: Option<serde_json::Value>,
}

/// Runs steps 1-5. Returns the migration channel's key exchange.
async fn migrate(
    state: &AppState,
    mig_id: &str,
    vm: &Vm,
    src: &Host,
    dst: &Host,
    options: &MigrateOptions,
    cancel: &AtomicBool,
) -> Result<String, String> {
    let http = &state.agent_http;
    let check = || {
        if cancel.load(Ordering::SeqCst) {
            Err("cancelled".to_string())
        } else {
            Ok(())
        }
    };

    let ident: Identity = agent_json(
        http.get(format!("{}/api/v1/migration/identity", src.address)),
        "source agent identity",
    )
    .await?;
    check()?;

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
    if !(resp.status().is_success() || resp.status() == reqwest::StatusCode::CONFLICT) {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "register VM on destination: HTTP {status}: {}",
            agent_error(&body)
        ));
    }
    check()?;

    let prep: Prepared = agent_json(
        http.post(format!(
            "{}/api/v1/vms/{}/migrate/incoming",
            dst.address, vm.id
        ))
        .json(&serde_json::json!({ "source_cert_sha256": ident.cert_sha256 })),
        "prepare destination",
    )
    .await?;
    check()?;

    let dest_host = address_host(&dst.address)
        .ok_or_else(|| format!("destination address '{}' has no host", dst.address))?;
    let mut body = serde_json::json!({
        "dest_host": dest_host,
        "dest_port": prep.port,
        "dest_cert_sha256": prep.cert_sha256,
        "auto_converge": options.auto_converge.unwrap_or(true),
    });
    if let Some(bw) = options.max_bandwidth_mbps {
        body["max_bandwidth_mbps"] = serde_json::json!(bw);
    }
    if let Some(dl) = options.downtime_limit_ms {
        body["downtime_limit_ms"] = serde_json::json!(dl);
    }
    let _: serde_json::Value = agent_json(
        http.post(format!("{}/api/v1/vms/{}/migrate", src.address, vm.id))
            .json(&body),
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
        if let Some(p) = &st.progress {
            let _ = state.db.update_migration_progress(mig_id, p).await;
        }
        match classify_status(st.status.as_deref().unwrap_or("none")) {
            Progress::Done => {
                return Ok(prep
                    .kex_group
                    .unwrap_or_else(|| "X25519MLKEM768".to_string()))
            }
            Progress::Failed(s) => {
                let err = st
                    .progress
                    .as_ref()
                    .and_then(|p| p.get("error-desc"))
                    .and_then(|e| e.as_str())
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default();
                return Err(format!("QEMU reported migration {s}{err}"));
            }
            Progress::NotStarted => {
                check()?;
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
        "failed" | "cancelled" => Progress::Failed(s.to_string()),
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

pub(crate) async fn agent_json<T: DeserializeOwned>(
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
pub(crate) fn agent_error(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
        .unwrap_or_else(|| body.chars().take(300).collect())
}

/// Host part of an agent address such as `https://10.0.0.5:8443`, without
/// IPv6 brackets (the agent connects with (host, port)).
pub(crate) fn address_host(address: &str) -> Option<String> {
    let url = reqwest::Url::parse(address).ok()?;
    let host = url.host_str()?;
    Some(
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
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
        assert_eq!(classify_status("cancelling"), Progress::Running);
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

    #[test]
    fn options_resolve_and_validate() {
        let s = MigrationSettings::default();
        let o = MigrateOptions::default().resolve(&s);
        assert_eq!(o.downtime_limit_ms, Some(s.downtime_limit_ms));
        assert_eq!(o.auto_converge, Some(true));
        assert_eq!(o.max_bandwidth_mbps, None);
        let o = MigrateOptions {
            max_bandwidth_mbps: Some(10),
            downtime_limit_ms: None,
            auto_converge: Some(false),
        }
        .resolve(&s);
        assert_eq!(o.max_bandwidth_mbps, Some(10));
        assert_eq!(o.auto_converge, Some(false));
        assert!(MigrateOptions {
            max_bandwidth_mbps: Some(0),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(MigrateOptions {
            downtime_limit_ms: Some(0),
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[tokio::test]
    async fn slots_limit_concurrency_per_host_and_globally() {
        let mgr = MigrationManager::new(MigrationSettings {
            max_concurrent: 3,
            max_per_host: 1,
            ..Default::default()
        });
        // a->b holds a and b; c->d may run; a->c must wait for a.
        let p1 = mgr.acquire("a", "b").await;
        let p2 = mgr.acquire("c", "d").await;
        let waiting = tokio::time::timeout(Duration::from_millis(100), mgr.acquire("a", "c")).await;
        assert!(waiting.is_err(), "a is busy");
        drop(p1);
        drop(p2);
        let p3 = tokio::time::timeout(Duration::from_millis(100), mgr.acquire("a", "c")).await;
        assert!(p3.is_ok());
        // Global cap: three different host pairs, a fourth waits.
        let mgr = MigrationManager::new(MigrationSettings {
            max_concurrent: 2,
            max_per_host: 4,
            ..Default::default()
        });
        let _q1 = mgr.acquire("a", "b").await;
        let _q2 = mgr.acquire("c", "d").await;
        let w = tokio::time::timeout(Duration::from_millis(100), mgr.acquire("e", "f")).await;
        assert!(w.is_err(), "global cap of 2");
    }
}
