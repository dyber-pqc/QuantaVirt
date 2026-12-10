// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// One protection run for one VM: look at the chain already on the target,
// take a full or incremental backup, then enforce retention on the target.
// Also: chain-aware restore of any backup on a target.

use super::retention::RetentionPolicy;
use super::{plan_backup, BackupPlan};
use crate::cbt::bitmap::BlockBitmap;
use crate::engine::full::FullBackupEngine;
use crate::engine::incremental::IncrementalBackupEngine;
use crate::engine::restore::RestoreEngine;
use crate::engine::BackupJob;
use crate::manifest::chain::BackupChain;
use crate::manifest::{BackupType, Manifest};
use crate::target::BackupTarget;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use uuid::Uuid;

/// Block size for full backups when no CBT bitmap dictates one.
pub const DEFAULT_BLOCK_SIZE: u32 = 65536;

/// A point-in-time copy of one VM disk, as handed to the runner.
pub struct DiskImage<'a> {
    pub data: &'a [u8],
    /// Changed blocks since the previous CBT generation, if CBT is on.
    /// `cbt.generation` is the generation this image was captured at.
    pub cbt: Option<&'a BlockBitmap>,
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub encrypt: bool,
    pub compress: bool,
    /// See [`super::ProtectionPolicy::full_interval_days`].
    pub full_interval_days: u32,
    pub force_full: bool,
    /// Retention to enforce after a successful backup (`None`: keep all).
    pub retention: Option<RetentionPolicy>,
}

#[derive(Debug, Clone, Default)]
pub struct RetentionOutcome {
    /// Backups deleted from the target, children before parents.
    pub deleted: Vec<Uuid>,
    /// Backups kept only because a kept incremental depends on them.
    pub kept_for_chain: Vec<Uuid>,
    /// Backups that should have been deleted but could not be.
    pub failed: Vec<(Uuid, String)>,
}

#[derive(Debug)]
pub struct RunOutcome {
    pub manifest: Manifest,
    pub plan_reason: String,
    /// `Ok` with what retention did, or the error that stopped it. A
    /// retention failure does not fail the backup.
    pub retention: Option<Result<RetentionOutcome, String>>,
}

impl RunOutcome {
    pub fn backup_type(&self) -> BackupType {
        self.manifest.backup_type
    }
}

/// Load every readable manifest of `vm_id` from `target`, oldest first.
pub async fn load_manifests(target: &dyn BackupTarget, vm_id: &str) -> Result<Vec<Manifest>> {
    let summaries = target
        .list_backups(vm_id)
        .await
        .context("list backups on target")?;
    let mut manifests = Vec::with_capacity(summaries.len());
    for s in summaries {
        match target.read_manifest(&s.backup_id).await {
            Ok(m) if m.vm_id == vm_id => manifests.push(m),
            Ok(_) => {}
            Err(e) => tracing::warn!("cannot read manifest of backup {}: {:#}", s.backup_id, e),
        }
    }
    manifests.sort_by_key(|m| (m.timestamp, m.generation));
    Ok(manifests)
}

/// Take one backup of `disk` for `vm_id`, preferring an incremental on top
/// of the existing chain, then enforce retention.
pub async fn run_backup(
    target: &dyn BackupTarget,
    vm_id: &str,
    vm_name: &str,
    disk: DiskImage<'_>,
    opts: &RunOptions,
    job: &mut BackupJob,
) -> Result<RunOutcome> {
    let existing = load_manifests(target, vm_id).await?;
    let plan = plan_backup(
        &existing,
        disk.data.len() as u64,
        disk.cbt,
        opts.full_interval_days,
        opts.force_full,
        Utc::now(),
    );
    tracing::info!(
        vm_id,
        kind = ?plan.backup_type(),
        reason = plan.reason(),
        "starting backup"
    );

    let manifest = match &plan {
        BackupPlan::Full { .. } => {
            let block_size = disk.cbt.map_or(DEFAULT_BLOCK_SIZE, |b| b.block_size);
            let generation = disk.cbt.map_or(0, |b| b.generation);
            FullBackupEngine::new(block_size, opts.encrypt, opts.compress)
                .with_generation(generation)
                .run(disk.data, vm_id, vm_name, target, job)
                .await
                .context("full backup")?
        }
        BackupPlan::Incremental { parent, .. } => {
            let bitmap = disk.cbt.context("incremental plan without a CBT bitmap")?;
            IncrementalBackupEngine::new(opts.encrypt, opts.compress)
                .run(disk.data, bitmap, parent, vm_id, vm_name, target, job)
                .await
                .context("incremental backup")?
        }
    };

    let retention = match &opts.retention {
        Some(policy) => Some(
            enforce_retention(target, vm_id, policy, Utc::now())
                .await
                .map_err(|e| format!("{:#}", e)),
        ),
        None => None,
    };

    Ok(RunOutcome {
        manifest,
        plan_reason: plan.reason().to_string(),
        retention,
    })
}

/// Apply `policy` to the backups of `vm_id` on `target` and delete what it
/// expires. Deletes children before parents; if deleting a backup fails, its
/// ancestors are left alone in this pass so nothing becomes an orphan.
pub async fn enforce_retention(
    target: &dyn BackupTarget,
    vm_id: &str,
    policy: &RetentionPolicy,
    now: DateTime<Utc>,
) -> Result<RetentionOutcome> {
    let manifests = load_manifests(target, vm_id).await?;
    let plan = policy.plan(&manifests, now);
    let mut out = RetentionOutcome {
        kept_for_chain: plan.kept_for_chain.clone(),
        ..Default::default()
    };

    // Backups whose delete failed, plus (transitively) their ancestors.
    let mut blocked: HashSet<Uuid> = HashSet::new();
    for id in &plan.delete {
        if blocked.contains(id) {
            continue;
        }
        match target.delete_backup(&id.to_string()).await {
            Ok(()) => out.deleted.push(*id),
            Err(e) => {
                tracing::warn!("retention: failed to delete backup {}: {:#}", id, e);
                out.failed.push((*id, format!("{:#}", e)));
                let mut cur = manifests.iter().find(|m| m.backup_id == *id);
                while let Some(m) = cur {
                    blocked.insert(m.backup_id);
                    cur = m
                        .parent_id
                        .and_then(|p| manifests.iter().find(|x| x.backup_id == p));
                }
            }
        }
    }
    if !out.deleted.is_empty() {
        tracing::info!(
            vm_id,
            deleted = out.deleted.len(),
            kept_for_chain = out.kept_for_chain.len(),
            "retention enforced"
        );
    }
    Ok(out)
}

/// Restore the disk image of `backup_id` (full or incremental), walking its
/// chain back to the full backup.
pub async fn restore_backup(
    target: &dyn BackupTarget,
    vm_id: &str,
    backup_id: Uuid,
) -> Result<Vec<u8>> {
    let manifests = load_manifests(target, vm_id).await?;
    if !manifests.iter().any(|m| m.backup_id == backup_id) {
        bail!("backup {} of VM {} not found on target", backup_id, vm_id);
    }
    let mut chain = BackupChain::new();
    for m in manifests {
        chain.add(m);
    }
    let links = chain.chain_for_restore(backup_id)?;
    RestoreEngine::new(true, true)
        .restore_chain(&links, target)
        .await
}
