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
//      completed / failed / cancelled. If the source does not answer, the
//      destination's own status tells whether the guest arrived.
//   6. on success: move the VM to the destination, stop and unregister the
//      paused source copy.
//
// Many migrations at once: each waits `queued` until a cluster-wide slot
// ([migration] max_concurrent) and a slot on both hosts (max_per_host) are
// free. A migration can be cancelled while queued or running
// (POST {src}/api/v1/vms/{id}/migrate/cancel); the VM keeps running on the
// source.
//
// The agents finish a migration without QuantaCenter. After a restart,
// QuantaCenter takes up every unfinished one (`resume`): queued ones run, and
// for one that was under way it finds out where the guest is. Until that is
// certain the migration stays unfinished, and HA does not restart the VM
// (ha/recovery.rs): it might be running on the destination.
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
/// While neither host can tell where the guest is.
const UNSURE_INTERVAL: Duration = Duration::from_secs(5);
const DB_RETRY: Duration = Duration::from_secs(2);
const AGENT_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Where a migration task takes over.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Begin {
    /// Not begun: wait for slots and run it.
    Queued,
    /// Under way when QuantaCenter stopped. `started`: QEMU had reported
    /// progress, so the source's status is about this migration.
    InFlight { started: bool },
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
        self.spawn(
            state,
            record.id.clone(),
            vm,
            src,
            dst,
            options,
            Begin::Queued,
        );
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn(
        self: &Arc<Self>,
        state: Arc<AppState>,
        id: String,
        vm: Vm,
        src: Host,
        dst: Host,
        options: MigrateOptions,
        from: Begin,
    ) {
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                id.clone(),
                Running {
                    cancel: cancel.clone(),
                    wake: wake.clone(),
                    vm_id: vm.id.clone(),
                    src: src.clone(),
                },
            );
        let mgr = self.clone();
        tokio::spawn(async move {
            mgr.run(state, id.clone(), vm, src, dst, options, from, cancel, wake)
                .await;
            mgr.running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        });
    }

    /// Take up the migrations an earlier QuantaCenter left unfinished. Call
    /// once at startup, before the API can submit new ones.
    pub async fn resume(self: &Arc<Self>, state: Arc<AppState>) {
        let (left, vms, hosts) = loop {
            let read = async {
                anyhow::Ok((
                    state.db.list_active_migrations().await?,
                    state.db.list_vms().await?,
                    state.db.list_hosts().await?,
                ))
            };
            match read.await {
                Ok(r) => break r,
                Err(e) => tracing::error!("Unfinished migrations: {e:#}"),
            }
            tokio::time::sleep(DB_RETRY).await;
        };
        for m in left {
            let host = |id: &str| hosts.iter().find(|h| h.id == id).cloned();
            let (Some(vm), Some(src), Some(dst)) = (
                vms.iter().find(|v| v.id == m.vm_id).cloned(),
                host(&m.src_host),
                host(&m.dst_host),
            ) else {
                let why = "QuantaCenter stopped during it, and the VM or a host is gone";
                finish(&state, &m.id, "failed", Some(why)).await;
                continue;
            };
            let from = if m.state == "queued" {
                Begin::Queued
            } else {
                Begin::InFlight {
                    started: m.progress.is_some(),
                }
            };
            tracing::warn!(
                "Migration {} of VM {} ({} -> {}) was {} when QuantaCenter stopped; \
                 taking it up",
                m.id,
                m.vm_id,
                src.name,
                dst.name,
                m.state
            );
            let _ = state
                .db
                .insert_event("migration", &m.id, "resumed", Some(&m.state))
                .await;
            let options = m
                .options
                .and_then(|o| serde_json::from_value::<MigrateOptions>(o).ok())
                .unwrap_or_default()
                .resolve(&self.settings);
            self.spawn(state.clone(), m.id, vm, src, dst, options, from);
        }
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
        from: Begin,
        cancel: Arc<AtomicBool>,
        wake: Arc<Notify>,
    ) {
        let mut permits = None;
        if from == Begin::Queued {
            // Wait for slots, unless cancelled meanwhile.
            permits = tokio::select! {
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
                    if cur.host_id.as_deref() == Some(src.id.as_str())
                        && cur.state == "running" => {}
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
            // `queued` in the database means that no agent heard of it yet.
            if let Err(e) = state
                .db
                .update_migration_state(&mig_id, "in_progress", None)
                .await
            {
                finish(&state, &mig_id, "failed", Some(&e.to_string())).await;
                return;
            }
            let _ = state
                .db
                .insert_event(
                    "migration",
                    &mig_id,
                    "started",
                    Some(&format!("vm={} {} -> {}", vm.id, src.id, dst.id)),
                )
                .await;
        }

        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(self.settings.timeout_secs.max(1));
        let mut kex = "X25519MLKEM768".to_string();
        let started = match from {
            Begin::InFlight { started } => Ok(started),
            Begin::Queued => tokio::time::timeout_at(
                deadline,
                start(&state, &vm, &src, &dst, &options, &cancel, &mut kex),
            )
            .await
            .unwrap_or_else(|_| Err("migration timed out".to_string())),
        };
        let moved = match started {
            Ok(started) => {
                // The guest may already be known to have moved.
                let on_dst = state
                    .db
                    .get_vm(&vm.id)
                    .await
                    .is_ok_and(|v| v.host_id.as_deref() == Some(dst.id.as_str()));
                if on_dst {
                    Ok(())
                } else {
                    let m = Moving {
                        id: &mig_id,
                        vm: &vm,
                        src: &src,
                        dst: &dst,
                    };
                    follow(&state, m, started, &cancel, deadline, &mut permits).await
                }
            }
            Err(e) => Err(e),
        };
        drop(permits);

        match moved {
            Ok(()) => {
                if !record_move(&state, &vm.id, &src.id, &dst.id).await {
                    // HA leaves a VM alone while it migrates, so this is an
                    // admin's doing. The record decides; the copy goes.
                    let msg = "the VM was assigned to another host during the migration";
                    tracing::error!("Migration {} of VM {}: {msg}", mig_id, vm.id);
                    remove_from(&state, &vm.id, &dst, "destination").await;
                    finish(&state, &mig_id, "failed", Some(msg)).await;
                    return;
                }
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
                // The source QEMU is paused with the old copy of the guest.
                remove_from(&state, &vm.id, &src, "source").await;
            }
            Err(e) => {
                let cancelled = cancel.load(Ordering::SeqCst);
                tracing::warn!("Migration {} of VM {}: {}", mig_id, vm.id, e);
                // The VM keeps running on the source (QEMU resumes it after a
                // failed or cancelled migration). Stop whatever is waiting on
                // the destination and forget it there, before the migration
                // counts as finished.
                remove_from(&state, &vm.id, &dst, "destination").await;
                finish(
                    &state,
                    &mig_id,
                    if cancelled { "cancelled" } else { "failed" },
                    Some(&e),
                )
                .await;
            }
        }
        // Membership pushes (HA VM lists) follow the VM to its host.
        state.ha_kick.notify_one();
    }
}

/// Record the end of a migration. Tries until the database takes it: an
/// unfinished migration blocks the VM's next one and its HA restart.
async fn finish(state: &AppState, id: &str, st: &str, error: Option<&str>) {
    while let Err(e) = state.db.update_migration_state(id, st, error).await {
        tracing::error!("Migration {id}: record that it {st}: {e:#}");
        tokio::time::sleep(DB_RETRY).await;
    }
    let _ = state.db.insert_event("migration", id, st, error).await;
}

/// Assign the VM to the destination. False if it was no longer the source's.
async fn record_move(state: &AppState, vm_id: &str, src: &str, dst: &str) -> bool {
    loop {
        match state.db.move_vm(vm_id, src, dst).await {
            Ok(done) => return done,
            Err(e) => tracing::error!("VM {vm_id} runs on host {dst}, record that: {e:#}"),
        }
        tokio::time::sleep(DB_RETRY).await;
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
    #[serde(default)]
    progress: Option<serde_json::Value>,
}

/// Runs steps 1-4. Ok(true): the source started migrating; Ok(false): it was
/// told to, but did not answer.
async fn start(
    state: &AppState,
    vm: &Vm,
    src: &Host,
    dst: &Host,
    options: &MigrateOptions,
    cancel: &AtomicBool,
    kex: &mut String,
) -> Result<bool, String> {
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
    if let Some(k) = prep.kex_group {
        *kex = k;
    }
    let sent = http
        .post(format!("{}/api/v1/vms/{}/migrate", src.address, vm.id))
        .json(&body)
        .send()
        .await;
    match sent {
        Ok(r) if r.status().is_success() => Ok(true),
        Ok(r) => {
            let status = r.status();
            let body = r.text().await.unwrap_or_default();
            Err(format!(
                "start migration on source: HTTP {status}: {}",
                agent_error(&body)
            ))
        }
        Err(e) => {
            tracing::warn!("VM {}: start migration on {}: {e}", vm.id, src.name);
            Ok(false)
        }
    }
}

#[derive(Clone, Copy)]
struct Moving<'a> {
    id: &'a str,
    vm: &'a Vm,
    src: &'a Host,
    dst: &'a Host,
}

/// What one host says about the VM's migration.
#[derive(Debug, PartialEq)]
enum Side {
    /// No usable answer.
    Unreachable,
    /// The host does not run the VM.
    Gone,
    At(Progress),
}

/// Where the guest is, from what both hosts say.
#[derive(Debug, PartialEq)]
enum Verdict {
    /// It runs on the destination.
    Moved,
    /// It does not, and will not.
    NotMoved(String),
    /// The migration is under way.
    Wait,
    /// Neither, so far: not moved unless that changes soon.
    Idle(&'static str),
    /// It may run on the destination; nobody can say.
    Unsure,
}

/// `started`: the source is known to have begun this migration. QEMU reports
/// the last migration it took part in, so a source that received the VM by an
/// earlier migration says `completed` before this one has begun.
fn verdict(started: bool, src: &Side, dst: &Side) -> Verdict {
    use Progress::*;
    match (src, dst) {
        (Side::At(Running), _) => Verdict::Wait,
        (Side::At(Done), _) if started => Verdict::Moved,
        (Side::At(Failed(s)), _) => Verdict::NotMoved(format!("QEMU reported migration {s}")),
        // The source runs the guest and has not begun.
        (Side::At(NotStarted), _) => Verdict::Idle("the source never started migrating"),
        (_, Side::At(Done)) => Verdict::Moved,
        (_, Side::At(Running)) => Verdict::Wait,
        (_, Side::At(NotStarted) | Side::At(Failed(_)) | Side::Gone) => {
            Verdict::Idle("the guest never reached the destination")
        }
        (_, Side::Unreachable) => Verdict::Unsure,
    }
}

/// Ask `host` about the migration of VM `vm_id`.
async fn look(state: &AppState, host: &Host, vm_id: &str) -> (Side, Option<serde_json::Value>) {
    let get = |path: &str| {
        state
            .agent_http
            .get(format!("{}/api/v1/vms/{vm_id}{path}", host.address))
            .timeout(AGENT_TIMEOUT)
            .send()
    };
    let not_found = reqwest::StatusCode::NOT_FOUND;
    match get("/migrate/status").await {
        Ok(r) if r.status().is_success() => match r.json::<StatusResponse>().await {
            Ok(st) => (
                Side::At(classify_status(st.status.as_deref().unwrap_or("none"))),
                st.progress,
            ),
            Err(_) => (Side::Unreachable, None),
        },
        Ok(r) if r.status() == not_found => (Side::Gone, None),
        // No QEMU to ask, or it did not answer: the VM's state tells which.
        Ok(_) => match get("").await {
            Ok(r) if r.status() == not_found => (Side::Gone, None),
            Ok(r) if r.status().is_success() => match r.json::<VmState>().await {
                Ok(v) if matches!(v.state.as_str(), "stopped" | "error") => (Side::Gone, None),
                _ => (Side::Unreachable, None),
            },
            _ => (Side::Unreachable, None),
        },
        Err(_) => (Side::Unreachable, None),
    }
}

#[derive(Deserialize)]
struct VmState {
    state: String,
}

/// Step 5: follow the migration until it is certain where the guest runs.
/// Ok: on the destination; Err: it stays on the source, and why.
async fn follow(
    state: &AppState,
    m: Moving<'_>,
    mut started: bool,
    cancel: &AtomicBool,
    deadline: tokio::time::Instant,
    permits: &mut Option<Vec<OwnedSemaphorePermit>>,
) -> Result<(), String> {
    let mut idle_polls = 0;
    let mut told = false;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let (src, progress) = look(state, m.src, &m.vm.id).await;
        if src == Side::At(Progress::Running) {
            started = true;
        }
        if let Some(p) = progress.as_ref().filter(|_| started) {
            let _ = state.db.update_migration_progress(m.id, p).await;
        }
        // The source decides, if it can.
        let dst = match verdict(started, &src, &Side::Unreachable) {
            Verdict::Unsure => look(state, m.dst, &m.vm.id).await.0,
            _ => Side::Unreachable,
        };
        match verdict(started, &src, &dst) {
            Verdict::Moved => return Ok(()),
            Verdict::NotMoved(why) => {
                let detail = progress
                    .as_ref()
                    .and_then(|p| p.get("error-desc"))
                    .and_then(|e| e.as_str())
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default();
                return Err(format!("{why}{detail}"));
            }
            Verdict::Wait => {
                idle_polls = 0;
                if tokio::time::Instant::now() >= deadline {
                    return Err("migration timed out".into());
                }
            }
            Verdict::Idle(why) => {
                if cancel.load(Ordering::SeqCst) {
                    return Err("cancelled".into());
                }
                idle_polls += 1;
                if idle_polls > MAX_NONE_POLLS {
                    return Err(why.into());
                }
            }
            Verdict::Unsure => {
                // Only the destination could tell. It is out of the question
                // once it is fenced or removed.
                if let Ok(hosts) = state.db.list_hosts().await {
                    match hosts.iter().find(|h| h.id == m.dst.id) {
                        None => return Err("the destination host was removed".into()),
                        Some(h) if h.state == "fenced" => {
                            return Err("the destination host was fenced".into())
                        }
                        Some(_) => {}
                    }
                }
                if !told {
                    told = true;
                    // This can take long; let other migrations run.
                    permits.take();
                    let msg = format!(
                        "neither host {} nor host {} can say where VM {} runs; it is not \
                         restarted anywhere until one of them answers or {} is fenced",
                        m.src.name, m.dst.name, m.vm.id, m.dst.name
                    );
                    tracing::warn!("Migration {}: {msg}", m.id);
                    let _ = state
                        .db
                        .insert_event("migration", m.id, "unresolved", Some(&msg))
                        .await;
                }
                tokio::time::sleep(UNSURE_INTERVAL).await;
            }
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

/// Stop the VM's QEMU on `host` (the `which` of a migration) and remove the
/// VM from its agent.
async fn remove_from(state: &AppState, vm_id: &str, host: &Host, which: &str) {
    let http = &state.agent_http;
    let vm = format!("{}/api/v1/vms/{}", host.address, vm_id);
    for (what, req) in [
        ("stop", http.post(format!("{vm}/stop"))),
        ("unregister", http.delete(&vm)),
    ] {
        let problem = match req.timeout(AGENT_TIMEOUT).send().await {
            // 400, 404, 409: nothing there to stop or remove.
            Ok(r) if r.status().is_success() || matches!(r.status().as_u16(), 400 | 404 | 409) => {
                continue
            }
            Ok(r) => format!("returned {}", r.status()),
            Err(e) => format!("failed: {e}"),
        };
        tracing::warn!(
            "Migration of VM {vm_id}: {what} on {which} host {} {problem}",
            host.name
        );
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
    fn where_the_guest_is() {
        use Progress::*;
        use Side::*;
        let v = |started, s: &Side, d: &Side| verdict(started, s, d);
        let idle = |x| matches!(x, Verdict::Idle(_));
        let failed = || At(Failed("failed".into()));

        // The source knows, whatever the destination says.
        for d in [Unreachable, Gone, At(NotStarted), At(Running)] {
            assert_eq!(v(true, &At(Done), &d), Verdict::Moved);
            assert_eq!(v(true, &At(Running), &d), Verdict::Wait);
            assert!(matches!(v(true, &failed(), &d), Verdict::NotMoved(_)));
            assert!(idle(v(false, &At(NotStarted), &d)));
        }
        // `completed` from the migration that once brought the VM to the
        // source: taking it for this one would kill the running VM there.
        assert!(idle(v(false, &At(Done), &At(NotStarted))));
        assert!(idle(v(false, &At(Done), &Gone)));
        assert_eq!(v(false, &At(Done), &At(Running)), Verdict::Wait);
        assert_eq!(v(false, &At(Done), &At(Done)), Verdict::Moved);
        assert_eq!(v(false, &At(Done), &Unreachable), Verdict::Unsure);
        // The source is lost: the destination knows.
        for s in [Unreachable, Gone] {
            for started in [false, true] {
                assert_eq!(v(started, &s, &At(Done)), Verdict::Moved);
                assert_eq!(v(started, &s, &At(Running)), Verdict::Wait);
                assert!(idle(v(started, &s, &At(NotStarted))));
                assert!(idle(v(started, &s, &failed())));
                assert!(idle(v(started, &s, &Gone)));
                // Both lost: never a guess.
                assert_eq!(v(started, &s, &Unreachable), Verdict::Unsure);
            }
        }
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
