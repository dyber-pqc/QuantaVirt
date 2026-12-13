// ===========================================================================
// QuantaCenter — QuantaProtect Backup Scheduler
// File: tools/quantacenter/src/backup_scheduler/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Runs protection-policy schedules and queued backup jobs.
//
// Every tick (config `[backup] interval_secs`):
//   1. Enqueue: for each VM assigned to an enabled policy with a schedule,
//      compute the next run from the stored `vm_protection.last_run_at`
//      (or `assigned_at` if it never ran). If it is due and the VM has no
//      backup queued or running, insert a 'pending' backup row and record
//      the run time. Because the anchor is in the database, a restart
//      neither skips nor repeats a slot; slots missed while QuantaCenter was
//      down collapse into one run.
//   2. Dispatch: claim 'pending' rows (scheduled ones and those queued via
//      POST /protect/jobs) and run them, at most `max_concurrent` at once.
//      A VM never has two backups running: an in-process per-VM lock plus a
//      partial unique index on backups(vm_id) WHERE state = 'running'.
//
// A job opens the backup target, reads the VM's disk (and CBT bitmap) from
// its host agent, and hands both to quantaprotect, which takes an
// incremental when the chain on the target is valid and a full otherwise
// (or when the job asked for a full / the policy's full interval elapsed),
// then enforces the policy's retention on the target without ever deleting
// a backup that a kept incremental depends on. The result (or the error)
// is written to the `backups` row and to `vm_protection.last_*`; catalog
// rows of backups retention deleted are removed.
//
// On start, rows left 'running' by a previous process are marked failed.

pub mod restore;

use crate::agent::client::AgentHttp;
use crate::config::BackupSchedulerConfig;
use crate::db::backups::{
    BackupRecord, BackupTarget as TargetRow, CompletedBackup, ProtectionPolicy, VmProtection,
};
use crate::db::vms::Vm;
use crate::db::Database;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use quantaprotect::cbt::bitmap::BlockBitmap;
use quantaprotect::engine::BackupJob;
use quantaprotect::manifest::BackupType;
use quantaprotect::schedule::runner::{run_backup, DiskImage, RunOptions, RunOutcome};
use quantaprotect::schedule::ProtectionPolicy as QpPolicy;
use quantaprotect::target::TargetConfig;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Disk sources
// ---------------------------------------------------------------------------

/// A point-in-time read of a VM disk.
pub struct DiskCapture {
    pub data: Vec<u8>,
    /// Blocks changed since the previous CBT generation, when CBT is on.
    pub cbt: Option<BlockBitmap>,
}

/// Where the scheduler reads VM disks from.
pub trait DiskSource: Send + Sync + 'static {
    fn capture(&self, vm: &Vm) -> impl Future<Output = Result<DiskCapture>> + Send;
}

/// Reads disks through the host agent's Track A data-access API (the same
/// endpoints `api/backup.rs` proxies for third-party backup tools):
///
///   GET {host}/api/v1/vms/{vm}/cbt/bitmap         -> CbtBitmapResponse
///   GET {host}/api/v1/vms/{vm}/disks/{disk}/read  -> whole disk image
///
/// The bitmap is fetched before the data: a block written in between is
/// then in the data now and in the next bitmap, so it is never lost. A
/// missing or unusable bitmap just means a full backup. Only the VM's first
/// attached disk is backed up.
pub struct AgentDiskSource {
    db: Database,
    http: AgentHttp,
    read_timeout: Duration,
}

/// One entry of the agent's `GET /api/v1/vms/:id/disks`.
#[derive(serde::Deserialize)]
struct AgentDisk {
    name: String,
    #[serde(default)]
    exists: bool,
}

impl AgentDiskSource {
    pub fn new(db: Database, http: AgentHttp, read_timeout: Duration) -> Self {
        Self {
            db,
            http,
            read_timeout,
        }
    }

    async fn fetch_cbt(&self, base: &str, vm_id: &str) -> Result<BlockBitmap> {
        let url = format!("{}/api/v1/vms/{}/cbt/bitmap", base, vm_id);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .context("request CBT bitmap")?;
        if !resp.status().is_success() {
            bail!("GET {} returned {}", url, resp.status());
        }
        let r: crate::api::backup::CbtBitmapResponse =
            resp.json().await.context("parse CBT bitmap response")?;
        let bytes = base64_decode(&r.bitmap_base64).context("decode CBT bitmap")?;
        let bm = BlockBitmap::from_bytes(&bytes, r.total_blocks, r.block_size, r.generation);
        if bm.dirty_count() != r.dirty_blocks {
            bail!(
                "CBT bitmap has {} dirty blocks but the agent reported {}",
                bm.dirty_count(),
                r.dirty_blocks
            );
        }
        Ok(bm)
    }
}

impl DiskSource for AgentDiskSource {
    async fn capture(&self, vm: &Vm) -> Result<DiskCapture> {
        let host_id = vm
            .host_id
            .as_deref()
            .context("VM is not placed on a host")?;
        let host = self.db.get_host(host_id).await.context("load VM host")?;
        let base = host.address.trim_end_matches('/').to_string();

        // The agent names a VM's disks itself (`disk0`, ...); QuantaCenter's
        // `disks` table ids are not known to it.
        let list_url = format!("{}/api/v1/vms/{}/disks", base, vm.id);
        let resp = self
            .http
            .get(&list_url)
            .send()
            .await
            .with_context(|| format!("list disks on host agent at {}", base))?;
        if !resp.status().is_success() {
            bail!("GET {} returned {}", list_url, resp.status());
        }
        let disks: Vec<AgentDisk> = resp.json().await.context("parse agent disk list")?;
        let disk = disks
            .iter()
            .find(|d| d.exists)
            .context("the host agent reports no disk image for this VM")?;
        if disks.len() > 1 {
            tracing::warn!(
                vm_id = vm.id.as_str(),
                "VM has {} disks; only {} is backed up",
                disks.len(),
                disk.name
            );
        }

        // The bitmap call opens a checkpoint on the agent; the whole-disk read
        // that follows streams that same checkpoint.
        let mut cbt = match self.fetch_cbt(&base, &vm.id).await {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::info!(
                    vm_id = vm.id.as_str(),
                    "no usable CBT bitmap ({:#}); full backup",
                    e
                );
                None
            }
        };

        let url = format!("{}/api/v1/vms/{}/disks/{}/read", base, vm.id, disk.name);
        let resp = self
            .http
            .get(&url)
            .timeout(self.read_timeout)
            .send()
            .await
            .with_context(|| format!("read disk from host agent at {}", base))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            bail!(
                "host agent at {} does not serve disk reads (GET {} returned 404)",
                base,
                url
            );
        }
        if !resp.status().is_success() {
            bail!("GET {} returned {}", url, resp.status());
        }
        // Use the bitmap only if the data came from the same checkpoint (it
        // can expire between the two calls); otherwise take a full backup.
        let served_generation = resp
            .headers()
            .get("x-quantavirt-cbt-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if let Some(bm) = &cbt {
            if served_generation != Some(bm.generation) {
                tracing::info!(
                    vm_id = vm.id.as_str(),
                    "disk read was not from CBT checkpoint {} (got {:?}); full backup",
                    bm.generation,
                    served_generation
                );
                cbt = None;
            }
        }
        let data = resp.bytes().await.context("read disk data")?.to_vec();
        Ok(DiskCapture { data, cbt })
    }
}

/// Standard (RFC 4648) base64 with optional padding; whitespace ignored.
fn base64_decode(s: &str) -> Result<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let clean: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let body = clean
        .strip_suffix(b"==")
        .or_else(|| clean.strip_suffix(b"="))
        .unwrap_or(&clean);
    if body.len() % 4 == 1 {
        bail!("invalid base64 length");
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c).context("invalid base64 character")? << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure scheduling helpers
// ---------------------------------------------------------------------------

pub fn to_qp_policy(p: &ProtectionPolicy) -> QpPolicy {
    QpPolicy {
        id: p.id.clone(),
        name: p.name.clone(),
        target_id: p.target_id.clone(),
        schedule_cron: p.schedule_cron.clone(),
        retention_days: p.retention_days.max(0) as u32,
        retention_count: p.retention_count.max(0) as u32,
        full_interval_days: p.full_interval.max(0) as u32,
        encryption: p.encryption,
        compression: p.compression.clone(),
        enabled: p.enabled,
        created_at: p.created_at,
    }
}

/// Assignments whose policy is enabled, scheduled, and due at `now`.
pub fn due_assignments<'a>(
    assignments: &'a [VmProtection],
    policies: &'a HashMap<String, ProtectionPolicy>,
    now: DateTime<Utc>,
) -> Vec<(&'a VmProtection, &'a ProtectionPolicy)> {
    let mut due = Vec::new();
    for a in assignments {
        let Some(p) = policies.get(&a.policy_id) else {
            continue;
        };
        if !p.enabled {
            continue;
        }
        let schedule = match to_qp_policy(p).schedule() {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(policy_id = p.id.as_str(), "invalid schedule: {:#}", e);
                continue;
            }
        };
        if quantaprotect::schedule::is_due(&schedule, a.last_run_at, a.assigned_at, now) {
            due.push((a, p));
        }
    }
    due
}

/// Backup options for a job. `requested_type` is the `backups.type` the job
/// was queued with: "full" forces a full, "incremental" means "incremental
/// if the chain allows it". A VM with an encrypted disk is always backed up
/// encrypted, whatever its policy says: the agent serves the disk's
/// plaintext, and the backup must not be the weaker copy. (Without a backup
/// key, an encrypted backup fails rather than falling back.)
pub fn run_options(
    policy: Option<&QpPolicy>,
    requested_type: &str,
    encrypted_disk: bool,
) -> RunOptions {
    let mut opts = run_options_from(policy, requested_type);
    opts.encrypt |= encrypted_disk;
    opts
}

fn run_options_from(policy: Option<&QpPolicy>, requested_type: &str) -> RunOptions {
    let force_full = requested_type == "full";
    match policy {
        Some(p) => RunOptions {
            encrypt: p.encryption,
            compress: p.compress(),
            full_interval_days: p.full_interval_days,
            force_full,
            retention: Some(p.retention()),
        },
        None => RunOptions {
            encrypt: true,
            compress: true,
            full_interval_days: 7,
            force_full,
            retention: None,
        },
    }
}

/// Build a quantaprotect target config from a `backup_targets` row. The
/// row's `config` is the JSON object given at creation (`{"path": ...}` or
/// `{"bucket", "endpoint", "region", "access_key_id", ...}`); `creds`
/// fills in S3 keys that are not stored in it.
pub fn target_config(
    target_type: &str,
    config_json: &str,
    creds: Option<(String, String)>,
) -> Result<TargetConfig> {
    let mut v: serde_json::Value =
        serde_json::from_str(config_json).context("backup target config is not valid JSON")?;
    let obj = v
        .as_object_mut()
        .context("backup target config must be a JSON object")?;
    obj.insert("type".into(), target_type.into());
    if let Some((access, secret)) = creds {
        obj.insert("access_key_id".into(), access.into());
        obj.insert("secret_access_key".into(), secret.into());
    }
    serde_json::from_value(v).context("invalid backup target config")
}

fn has_inline_keys(config_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(config_json) else {
        return false;
    };
    let set = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .is_some_and(|s| !s.is_empty())
    };
    set("access_key_id") && set("secret_access_key")
}

// ---------------------------------------------------------------------------
// Per-VM locks
// ---------------------------------------------------------------------------

/// In-process set of VMs with a backup running.
#[derive(Clone, Default)]
pub struct VmLocks(Arc<Mutex<HashSet<String>>>);

pub struct VmLockGuard {
    locks: VmLocks,
    vm_id: String,
}

impl VmLocks {
    pub fn try_lock(&self, vm_id: &str) -> Option<VmLockGuard> {
        let mut set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        set.insert(vm_id.to_string()).then(|| VmLockGuard {
            locks: self.clone(),
            vm_id: vm_id.to_string(),
        })
    }

    pub fn is_locked(&self, vm_id: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(vm_id)
    }
}

impl Drop for VmLockGuard {
    fn drop(&mut self) {
        self.locks
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.vm_id);
    }
}

// ---------------------------------------------------------------------------
// Scheduler
// ---------------------------------------------------------------------------

pub struct BackupScheduler<D: DiskSource> {
    db: Database,
    disks: Arc<D>,
    vault_key: Option<Arc<Zeroizing<[u8; 32]>>>,
    locks: VmLocks,
    permits: Arc<Semaphore>,
}

/// Start the scheduler as a background service.
pub fn start_backup_scheduler(
    db: Database,
    agent_http: AgentHttp,
    cfg: BackupSchedulerConfig,
    vault_key: Option<Zeroizing<[u8; 32]>>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !cfg.enabled {
            tracing::info!("Backup scheduler disabled ([backup] enabled = false)");
            let _ = shutdown.changed().await;
            return;
        }
        let disks = AgentDiskSource::new(
            db.clone(),
            agent_http,
            Duration::from_secs(cfg.disk_read_timeout_secs),
        );
        let sched = Arc::new(BackupScheduler::new(
            db,
            disks,
            vault_key,
            cfg.max_concurrent,
        ));
        sched
            .run(Duration::from_secs(cfg.interval_secs.max(1)), shutdown)
            .await;
    })
}

impl<D: DiskSource> BackupScheduler<D> {
    pub fn new(
        db: Database,
        disks: D,
        vault_key: Option<Zeroizing<[u8; 32]>>,
        max_concurrent: usize,
    ) -> Self {
        Self {
            db,
            disks: Arc::new(disks),
            vault_key: vault_key.map(Arc::new),
            locks: VmLocks::default(),
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub async fn run(self: Arc<Self>, every: Duration, mut shutdown: watch::Receiver<bool>) {
        match self.db.fail_interrupted_backups().await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(
                "Backup scheduler: marked {} interrupted backup(s) failed",
                n
            ),
            Err(e) => tracing::error!("Backup scheduler: recovering interrupted backups: {:#}", e),
        }
        tracing::info!("Backup scheduler started (tick {:?})", every);
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => self.tick(Utc::now()).await,
                _ = shutdown.changed() => break,
            }
        }
    }

    pub async fn tick(self: &Arc<Self>, now: DateTime<Utc>) {
        if let Err(e) = self.enqueue_due(now).await {
            tracing::error!("Backup scheduler: enqueue failed: {:#}", e);
        }
        if let Err(e) = self.dispatch_pending().await {
            tracing::error!("Backup scheduler: dispatch failed: {:#}", e);
        }
    }

    /// Queue a backup for every due assignment. Returns the new backup ids.
    pub async fn enqueue_due(&self, now: DateTime<Utc>) -> Result<Vec<String>> {
        let assignments = self.db.list_vm_protection(None).await?;
        if assignments.is_empty() {
            return Ok(Vec::new());
        }
        let policies: HashMap<String, ProtectionPolicy> = self
            .db
            .list_protection_policies()
            .await?
            .into_iter()
            .map(|p| (p.id.clone(), p))
            .collect();

        let mut queued = Vec::new();
        for (a, p) in due_assignments(&assignments, &policies, now) {
            // One backup per VM at a time. A VM covered by two policies runs
            // them one after the other; the slot stays due until then.
            if self.locks.is_locked(&a.vm_id) || self.db.vm_has_active_backup(&a.vm_id).await? {
                tracing::debug!(
                    vm_id = a.vm_id.as_str(),
                    "backup due but one is already active"
                );
                continue;
            }
            let id = uuid::Uuid::new_v4().to_string();
            let res = async {
                self.db
                    .insert_backup(
                        &id,
                        &a.vm_id,
                        Some(&p.id),
                        Some(&p.target_id),
                        "incremental",
                        None,
                    )
                    .await?;
                self.db
                    .mark_protection_queued(&a.vm_id, &p.id, now, &id)
                    .await
            }
            .await;
            match res {
                Ok(()) => {
                    tracing::info!(
                        vm_id = a.vm_id.as_str(),
                        policy_id = p.id.as_str(),
                        backup_id = id.as_str(),
                        "scheduled backup queued"
                    );
                    queued.push(id);
                }
                Err(e) => tracing::error!(
                    vm_id = a.vm_id.as_str(),
                    policy_id = p.id.as_str(),
                    "queueing scheduled backup failed: {:#}",
                    e
                ),
            }
        }
        Ok(queued)
    }

    /// Start queued backups, within the concurrency limit. Returns the
    /// handles of the jobs started.
    pub async fn dispatch_pending(self: &Arc<Self>) -> Result<Vec<tokio::task::JoinHandle<()>>> {
        let mut started = Vec::new();
        for b in self.db.list_pending_backups(256).await? {
            let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                break;
            };
            let Some(guard) = self.locks.try_lock(&b.vm_id) else {
                continue;
            };
            match self.db.claim_backup(&b.id).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::error!(backup_id = b.id.as_str(), "claiming backup failed: {:#}", e);
                    continue;
                }
            }
            let this = Arc::clone(self);
            started.push(tokio::spawn(async move {
                let _permit = permit;
                let _guard = guard;
                this.execute(b).await;
            }));
        }
        Ok(started)
    }

    async fn execute(&self, b: BackupRecord) {
        let vm_id = b.vm_id.as_str();
        match self.run_job(&b).await {
            Ok(out) => {
                let m = &out.manifest;
                let done = CompletedBackup {
                    backup_type: match m.backup_type {
                        BackupType::Full => "full".into(),
                        BackupType::Incremental => "incremental".into(),
                    },
                    parent_manifest_id: m.parent_id.map(|p| p.to_string()),
                    generation: m.generation as i64,
                    size_bytes: m.size_bytes as i64,
                    disk_size_bytes: m.disk_size_bytes as i64,
                    manifest_id: m.backup_id.to_string(),
                    checksum: m.checksums.data.clone(),
                    encryption_key_id: m.encryption.as_ref().map(|e| e.key_id.clone()),
                };
                if let Err(e) = self.db.complete_backup(&b.id, &done).await {
                    tracing::error!(
                        backup_id = b.id.as_str(),
                        "recording completed backup: {:#}",
                        e
                    );
                }
                let mut note = None;
                match &out.retention {
                    Some(Ok(r)) => {
                        let ids: Vec<String> = r.deleted.iter().map(|u| u.to_string()).collect();
                        if let Err(e) = self.db.delete_backups_by_manifest(&ids).await {
                            tracing::error!(vm_id, "removing expired backup rows: {:#}", e);
                        }
                        if !r.failed.is_empty() {
                            note = Some(format!(
                                "retention could not delete {} backup(s): {}",
                                r.failed.len(),
                                r.failed[0].1
                            ));
                        }
                    }
                    Some(Err(e)) => note = Some(format!("retention failed: {}", e)),
                    None => {}
                }
                tracing::info!(
                    vm_id,
                    backup_id = b.id.as_str(),
                    kind = done.backup_type.as_str(),
                    reason = out.plan_reason.as_str(),
                    bytes = done.size_bytes,
                    "backup completed"
                );
                if let Some(pid) = &b.policy_id {
                    let _ = self
                        .db
                        .record_protection_result(vm_id, pid, &b.id, "completed", note.as_deref())
                        .await;
                }
            }
            Err(e) => {
                let msg = format!("{:#}", e);
                tracing::error!(vm_id, backup_id = b.id.as_str(), "backup failed: {}", msg);
                if let Err(e) = self
                    .db
                    .update_backup_state(&b.id, "failed", None, Some(&msg))
                    .await
                {
                    tracing::error!(
                        backup_id = b.id.as_str(),
                        "recording failed backup: {:#}",
                        e
                    );
                }
                if let Some(pid) = &b.policy_id {
                    let _ = self
                        .db
                        .record_protection_result(vm_id, pid, &b.id, "failed", Some(&msg))
                        .await;
                }
            }
        }
    }

    async fn run_job(&self, b: &BackupRecord) -> Result<RunOutcome> {
        let policy = match &b.policy_id {
            Some(id) => Some(
                self.db
                    .get_protection_policy(id)
                    .await
                    .context("load protection policy")?,
            ),
            None => None,
        };
        let target_id = b
            .target_id
            .clone()
            .or_else(|| policy.as_ref().map(|p| p.target_id.clone()))
            .context("backup has neither a target nor a policy")?;
        let target = open_target(&self.db, self.vault_key.as_deref(), &target_id).await?;
        let vm = self.db.get_vm(&b.vm_id).await.context("load VM")?;
        let capture = self.disks.capture(&vm).await.context("read VM disk")?;

        let qp = policy.as_ref().map(to_qp_policy);
        let opts = run_options(qp.as_ref(), &b.backup_type, vm.encrypted_disk);
        let mut job = BackupJob::new(&vm.id, &vm.name, &target_id);
        run_backup(
            target.as_ref(),
            &vm.id,
            &vm.name,
            DiskImage {
                data: &capture.data,
                cbt: capture.cbt.as_ref(),
            },
            &opts,
            &mut job,
        )
        .await
    }
}

/// Open a backup target by id: refuses a disabled one; S3 keys come from
/// the target, the vault or the environment (see resolve_credentials).
pub async fn open_target(
    db: &Database,
    vault_key: Option<&Zeroizing<[u8; 32]>>,
    target_id: &str,
) -> Result<Box<dyn quantaprotect::target::BackupTarget>> {
    let row = db
        .get_backup_target(target_id)
        .await
        .context("load backup target")?;
    if !row.enabled {
        bail!("backup target {:?} is disabled", row.name);
    }
    let creds = resolve_credentials(db, vault_key, &row).await?;
    let config = target_config(&row.target_type, &row.config, creds)?;
    quantaprotect::target::open(&config)
        .await
        .context("open backup target")
}

/// S3 keys not stored inline in the target config come from the vault
/// secret named by `credential_id` (JSON `{"access_key_id",
/// "secret_access_key"}`), else from AWS_ACCESS_KEY_ID /
/// AWS_SECRET_ACCESS_KEY in QuantaCenter's environment.
async fn resolve_credentials(
    db: &Database,
    vault_key: Option<&Zeroizing<[u8; 32]>>,
    row: &TargetRow,
) -> Result<Option<(String, String)>> {
    if row.target_type != "s3" || has_inline_keys(&row.config) {
        return Ok(None);
    }
    if let Some(secret_id) = &row.credential_id {
        let key = vault_key
            .context("backup target credentials are in the vault, but the vault is sealed")?;
        let (version, enc) = db
            .get_current_version_encrypted(secret_id)
            .await?
            .with_context(|| format!("credential secret {} not found", secret_id))?;
        let plain = crate::api::vault::decrypt_value(key, secret_id, version, &enc)
            .map_err(|_| anyhow::anyhow!("cannot decrypt credential secret {}", secret_id))?;
        #[derive(serde::Deserialize)]
        struct S3Keys {
            access_key_id: String,
            secret_access_key: String,
        }
        let k: S3Keys = serde_json::from_slice(&plain).with_context(|| {
            format!(
                "credential secret {} must be JSON {{\"access_key_id\", \"secret_access_key\"}}",
                secret_id
            )
        })?;
        return Ok(Some((k.access_key_id, k.secret_access_key)));
    }
    match (
        std::env::var("AWS_ACCESS_KEY_ID"),
        std::env::var("AWS_SECRET_ACCESS_KEY"),
    ) {
        (Ok(a), Ok(s)) if !a.is_empty() && !s.is_empty() => Ok(Some((a, s))),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, TimeZone};

    fn policy(id: &str, cron: Option<&str>, enabled: bool) -> ProtectionPolicy {
        ProtectionPolicy {
            id: id.into(),
            name: id.into(),
            target_id: "t".into(),
            schedule_cron: cron.map(Into::into),
            retention_days: 30,
            retention_count: 10,
            full_interval: 7,
            encryption: false,
            compression: "lz4".into(),
            enabled,
            created_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        }
    }

    fn assignment(vm: &str, policy: &str, last_run: Option<DateTime<Utc>>) -> VmProtection {
        VmProtection {
            vm_id: vm.into(),
            policy_id: policy.into(),
            assigned_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            last_run_at: last_run,
            last_status: None,
            last_error: None,
            last_backup_id: None,
        }
    }

    #[test]
    fn due_assignments_respects_policy_state_and_last_run() {
        let policies: HashMap<_, _> = [
            policy("daily", Some("0 2 * * *"), true),
            policy("off", Some("* * * * *"), false),
            policy("manual", None, true),
            policy("broken", Some("not cron"), true),
        ]
        .into_iter()
        .map(|p| (p.id.clone(), p))
        .collect();
        let jan = |d, h| Utc.with_ymd_and_hms(2026, 1, d, h, 0, 0).unwrap();
        let a = vec![
            assignment("vm-never", "daily", None),
            assignment("vm-ran-today", "daily", Some(jan(5, 2))),
            assignment("vm-ran-yesterday", "daily", Some(jan(4, 2))),
            assignment("vm-off", "off", None),
            assignment("vm-manual", "manual", None),
            assignment("vm-broken", "broken", None),
            assignment("vm-orphan", "deleted-policy", None),
        ];
        let now = jan(5, 12);
        let due: Vec<&str> = due_assignments(&a, &policies, now)
            .into_iter()
            .map(|(a, _)| a.vm_id.as_str())
            .collect();
        assert_eq!(due, vec!["vm-never", "vm-ran-yesterday"]);
        // A restart does not change the answer: it only depends on stored
        // times, and once a run is recorded the VM is not due again.
        let later = now + ChronoDuration::minutes(5);
        let after: Vec<&str> = due_assignments(&a[1..2], &policies, later)
            .into_iter()
            .map(|(a, _)| a.vm_id.as_str())
            .collect();
        assert!(after.is_empty());
    }

    #[test]
    fn vm_locks_are_exclusive_and_released_on_drop() {
        let locks = VmLocks::default();
        let g = locks.try_lock("vm-1").expect("first lock");
        assert!(locks.try_lock("vm-1").is_none(), "second lock must fail");
        assert!(locks.is_locked("vm-1"));
        let other = locks.try_lock("vm-2");
        assert!(other.is_some(), "different VMs are independent");
        drop(g);
        assert!(!locks.is_locked("vm-1"));
        assert!(locks.try_lock("vm-1").is_some());
    }

    #[test]
    fn run_options_follow_policy_and_request() {
        let mut p = policy("p", None, true);
        p.full_interval = 0;
        p.compression = "none".into();
        p.retention_count = 0;
        let qp = to_qp_policy(&p);
        let o = run_options(Some(&qp), "incremental", false);
        assert!(!o.force_full && !o.compress && !o.encrypt);
        // An encrypted disk overrides a policy without encryption.
        assert!(run_options(Some(&qp), "incremental", true).encrypt);
        assert_eq!(o.full_interval_days, 0);
        let r = o.retention.unwrap();
        assert_eq!((r.max_count, r.max_age_days), (None, Some(30)));
        assert!(run_options(Some(&qp), "full", false).force_full);
        let manual = run_options(None, "incremental", false);
        assert!(manual.encrypt && manual.retention.is_none() && !manual.force_full);
    }

    #[test]
    fn target_config_from_rows() {
        match target_config("local", r#"{"path":"/backups"}"#, None).unwrap() {
            TargetConfig::Local { path } => assert_eq!(path, "/backups"),
            other => panic!("{:?}", other),
        }
        let s3 = target_config(
            "s3",
            r#"{"bucket":"b","endpoint":"http://minio:9000","use_path_style":true}"#,
            Some(("AK".into(), "SK".into())),
        )
        .unwrap();
        match s3 {
            TargetConfig::S3 {
                bucket,
                endpoint,
                region,
                access_key_id,
                use_path_style,
                prefix,
                ..
            } => {
                assert_eq!(bucket, "b");
                assert_eq!(endpoint.as_deref(), Some("http://minio:9000"));
                assert_eq!(region, "us-east-1");
                assert_eq!(access_key_id, "AK");
                assert!(use_path_style);
                assert!(prefix.is_none());
            }
            other => panic!("{:?}", other),
        }
        assert!(
            target_config("s3", r#"{"bucket":"b"}"#, None).is_err(),
            "no credentials"
        );
        assert!(target_config("local", "not json", None).is_err());
        assert!(target_config("tape", r#"{"path":"x"}"#, None).is_err());
        assert!(has_inline_keys(
            r#"{"access_key_id":"a","secret_access_key":"s"}"#
        ));
        assert!(!has_inline_keys(
            r#"{"access_key_id":"a","secret_access_key":""}"#
        ));
    }

    #[test]
    fn base64_decoding() {
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(base64_decode("Zm9v\nYmE=").unwrap(), b"fooba");
        assert_eq!(base64_decode("//8A").unwrap(), vec![0xff, 0xff, 0x00]);
        assert!(base64_decode("Zm9v!").is_err());
        assert!(base64_decode("Z").is_err());
    }

    // --- Database-backed end-to-end test (needs the test database) -----------

    /// Serves a fixed disk; each capture advances the CBT generation.
    struct FakeDisks {
        state: Mutex<(Vec<u8>, u64, Vec<u64>)>,
    }

    impl FakeDisks {
        fn new(size: usize) -> Self {
            Self {
                state: Mutex::new(((0..size).map(|i| (i % 253) as u8).collect(), 0, Vec::new())),
            }
        }
        fn write_block(&self, block: u64, byte: u8) {
            let mut s = self.state.lock().unwrap();
            let off = block as usize * 4096;
            s.0[off..off + 4096].fill(byte);
            s.2.push(block);
        }
    }

    impl DiskSource for FakeDisks {
        async fn capture(&self, _vm: &Vm) -> Result<DiskCapture> {
            let mut s = self.state.lock().unwrap();
            s.1 += 1;
            let mut bm = BlockBitmap::new(s.0.len() as u64, 4096);
            bm.generation = s.1;
            for b in s.2.drain(..) {
                bm.set(b);
            }
            Ok(DiskCapture {
                data: s.0.clone(),
                cbt: Some(bm),
            })
        }
    }

    async fn wait_all(handles: Vec<tokio::task::JoinHandle<()>>) {
        for h in handles {
            h.await.unwrap();
        }
    }

    #[tokio::test]
    async fn scheduler_runs_due_backups_incrementally_and_enforces_retention() {
        let db = Database::connect_test().await.unwrap();
        let dir = std::env::temp_dir()
            .join("quantacenter-backup-scheduler-it")
            .join(uuid::Uuid::new_v4().to_string());
        let cfg = serde_json::json!({ "path": dir.to_string_lossy() }).to_string();
        db.insert_backup_target("tgt", "local", "local", &cfg, None)
            .await
            .unwrap();
        // Every minute, keep 2, unencrypted (no backup KEK in tests).
        db.insert_protection_policy(
            "pol",
            "every-minute",
            "tgt",
            Some("* * * * *"),
            0,
            2,
            7,
            false,
            "lz4",
        )
        .await
        .unwrap();
        let vm = db
            .insert_vm(
                "vm-bk",
                None,
                &crate::db::vms::CreateVm {
                    name: "backup-vm".into(),
                    vcpus: 1,
                    memory_mb: 512,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let assigned = db.assign_vm_protection(&vm.id, "pol").await.unwrap();

        let disks = FakeDisks::new(64 * 4096);
        let sched = Arc::new(BackupScheduler::new(db.clone(), disks, None, 2));

        // Not due yet in the assignment's own minute.
        assert!(sched
            .enqueue_due(assigned.assigned_at)
            .await
            .unwrap()
            .is_empty());

        let mut now = assigned.assigned_at + ChronoDuration::minutes(2);
        let mut ids: Vec<String> = Vec::new();
        for round in 0..4 {
            let queued = sched.enqueue_due(now).await.unwrap();
            assert_eq!(queued.len(), 1, "round {round}: one backup queued");
            // Already queued: not queued twice.
            assert!(sched.enqueue_due(now).await.unwrap().is_empty());
            wait_all(sched.dispatch_pending().await.unwrap()).await;
            let rec = db.get_backup(&queued[0]).await.unwrap();
            assert_eq!(rec.state, "completed", "round {round}: {:?}", rec.error);
            let expected = if round == 0 { "full" } else { "incremental" };
            assert_eq!(rec.backup_type, expected, "round {round}");
            assert!(rec.manifest_key.is_some());
            if round > 0 {
                assert_eq!(rec.parent_id.as_deref(), Some(ids.last().unwrap().as_str()));
            }
            ids.push(queued[0].clone());
            sched
                .disks
                .write_block(round as u64 + 1, 0xE0 + round as u8);
            now += ChronoDuration::minutes(1);
        }
        let a = db.list_vm_protection(Some("pol")).await.unwrap();
        assert_eq!(a[0].last_status.as_deref(), Some("completed"));
        assert_eq!(a[0].last_backup_id.as_deref(), Some(ids[3].as_str()));
        // Keep-2 retention could not delete anything: every backup is in
        // the chain of the newest incremental.
        assert_eq!(db.list_vm_backups(&vm.id).await.unwrap().len(), 4);

        // A full ("full" job) starts a new chain; one incremental later the
        // old chain is expired, deleted from the target and the catalog.
        db.insert_backup(
            "manual-full",
            &vm.id,
            Some("pol"),
            Some("tgt"),
            "full",
            None,
        )
        .await
        .unwrap();
        wait_all(sched.dispatch_pending().await.unwrap()).await;
        assert_eq!(
            db.get_backup("manual-full").await.unwrap().backup_type,
            "full"
        );
        let queued = sched.enqueue_due(now).await.unwrap();
        wait_all(sched.dispatch_pending().await.unwrap()).await;
        let last = db.get_backup(&queued[0]).await.unwrap();
        assert_eq!(last.backup_type, "incremental");
        let left: Vec<String> = db
            .list_vm_backups(&vm.id)
            .await
            .unwrap()
            .into_iter()
            .map(|b| b.id)
            .collect();
        assert_eq!(
            left.len(),
            2,
            "old chain removed from the catalog: {left:?}"
        );
        assert!(left.contains(&"manual-full".to_string()) && left.contains(&last.id));
        let target = quantaprotect::target::local::LocalTarget::new(&dir);
        let on_target = quantaprotect::schedule::runner::load_manifests(&target, &vm.id)
            .await
            .unwrap();
        assert_eq!(on_target.len(), 2, "old chain removed from the target");

        // Exclusive claim: with one running backup, another of the same VM
        // cannot be claimed even by a second scheduler.
        db.insert_backup("p1", &vm.id, None, Some("tgt"), "full", None)
            .await
            .unwrap();
        db.insert_backup("p2", &vm.id, None, Some("tgt"), "full", None)
            .await
            .unwrap();
        assert!(db.claim_backup("p1").await.unwrap());
        assert!(!db.claim_backup("p2").await.unwrap());
        // Restart recovery: the running one is marked failed, p2 can run.
        assert_eq!(db.fail_interrupted_backups().await.unwrap(), 1);
        assert_eq!(db.get_backup("p1").await.unwrap().state, "failed");
        assert!(db.claim_backup("p2").await.unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restores_rebuild_each_backup_exactly_and_refuse_tampering() {
        let db = Database::connect_test().await.unwrap();
        let n = uuid::Uuid::new_v4().to_string();
        let dir = std::env::temp_dir()
            .join("quantacenter-restore-it")
            .join(&n);
        let tgt = format!("tgt-rs-{n}");
        let cfg = serde_json::json!({ "path": dir.to_string_lossy() }).to_string();
        db.insert_backup_target(&tgt, &tgt, "local", &cfg, None)
            .await
            .unwrap();
        // Unencrypted (no backup KEK in tests), no schedule.
        let pol = format!("pol-rs-{n}");
        db.insert_protection_policy(&pol, &pol, &tgt, None, 0, 10, 7, false, "lz4")
            .await
            .unwrap();
        let vm = db
            .insert_vm(
                &format!("vm-rs-{n}"),
                None,
                &crate::db::vms::CreateVm {
                    name: format!("restore-vm-{n}"),
                    vcpus: 1,
                    memory_mb: 512,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let sched = Arc::new(BackupScheduler::new(
            db.clone(),
            FakeDisks::new(64 * 4096),
            None,
            1,
        ));

        // A full and two incrementals, the disk changing in between.
        let mut taken = Vec::new();
        for i in 0..3u8 {
            let id = format!("rs-{n}-{i}");
            let ty = if i == 0 { "full" } else { "incremental" };
            db.insert_backup(&id, &vm.id, Some(&pol), Some(&tgt), ty, None)
                .await
                .unwrap();
            let disk = sched.disks.state.lock().unwrap().0.clone();
            wait_all(sched.dispatch_pending().await.unwrap()).await;
            let rec = db.get_backup(&id).await.unwrap();
            assert_eq!(rec.state, "completed", "{:?}", rec.error);
            assert_eq!(rec.backup_type, ty);
            taken.push((rec, disk));
            sched.disks.write_block(i as u64 + 1, 0xC0 + i);
        }

        // Each backup rebuilds the disk as it was when it was taken.
        for (rec, disk) in &taken {
            let got = restore::rebuild_disk(&db, None, rec).await.unwrap();
            assert!(
                got == *disk,
                "backup {} restores its own point in time",
                rec.id
            );
        }

        // Tampered data in the middle of the chain: the full still
        // restores, the later backups are refused.
        let mid = taken[1].0.manifest_key.clone().unwrap();
        let data = dir.join(&mid).join("data.qvbk");
        let mut bytes = std::fs::read(&data).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&data, bytes).unwrap();
        assert!(restore::rebuild_disk(&db, None, &taken[0].0).await.is_ok());
        for (rec, _) in &taken[1..] {
            let err = restore::rebuild_disk(&db, None, rec).await.unwrap_err();
            assert!(format!("{err:#}").contains("checksum"), "{err:#}");
        }

        // A backup row not completed is not restored.
        let mut pending = taken[0].0.clone();
        pending.state = "running".into();
        assert!(restore::rebuild_disk(&db, None, &pending).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_backups_are_recorded() {
        let db = Database::connect_test().await.unwrap();
        db.insert_backup_target("tgt", "local", "local", r#"{"path":"unused"}"#, None)
            .await
            .unwrap();
        db.insert_protection_policy(
            "pol",
            "p",
            "tgt",
            Some("* * * * *"),
            30,
            10,
            7,
            false,
            "lz4",
        )
        .await
        .unwrap();
        // The VM is unknown to the DB, so the job fails at "load VM".
        db.insert_backup(
            "b1",
            "ghost-vm",
            Some("pol"),
            Some("tgt"),
            "incremental",
            None,
        )
        .await
        .unwrap();
        let sched = Arc::new(BackupScheduler::new(
            db.clone(),
            FakeDisks::new(4096),
            None,
            1,
        ));
        wait_all(sched.dispatch_pending().await.unwrap()).await;
        let b = db.get_backup("b1").await.unwrap();
        assert_eq!(b.state, "failed");
        assert!(b.error.unwrap().contains("load VM"));
    }
}
