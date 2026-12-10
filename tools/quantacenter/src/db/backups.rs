// ===========================================================================
// QuantaCenter Database — Backup & Protection Tables
// File: tools/quantacenter/src/db/backups.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_postgres::Row;

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupTarget {
    pub id: String,
    pub name: String,
    pub target_type: String,
    pub config: String,
    pub credential_id: Option<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub id: String,
    pub name: String,
    pub target_id: String,
    pub schedule_cron: Option<String>,
    pub retention_days: i32,
    pub retention_count: i32,
    pub full_interval: i32,
    pub encryption: bool,
    pub compression: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub vm_id: String,
    pub policy_id: Option<String>,
    pub target_id: Option<String>,
    pub backup_type: String,
    pub parent_id: Option<String>,
    pub generation: i64,
    pub state: String,
    pub size_bytes: Option<i64>,
    pub disk_size_bytes: Option<i64>,
    pub manifest_key: Option<String>,
    pub checksum: Option<String>,
    pub encryption_key_id: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

/// A VM's assignment to a protection policy, with the scheduler's record of
/// its most recent run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmProtection {
    pub vm_id: String,
    pub policy_id: String,
    pub assigned_at: DateTime<Utc>,
    /// When the scheduler last started (queued) a run for this assignment.
    /// The next run is computed from this, so it survives restarts.
    pub last_run_at: Option<DateTime<Utc>>,
    /// queued | completed | failed
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_backup_id: Option<String>,
}

/// What a finished backup job wrote, recorded on its `backups` row.
#[derive(Debug, Clone)]
pub struct CompletedBackup {
    pub backup_type: String,
    /// quantaprotect backup id of the parent (incrementals only).
    pub parent_manifest_id: Option<String>,
    pub generation: i64,
    pub size_bytes: i64,
    pub disk_size_bytes: i64,
    /// quantaprotect backup id (the manifest's `backup_id` on the target).
    pub manifest_id: String,
    pub checksum: String,
    pub encryption_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbtState {
    pub disk_id: String,
    pub vm_id: String,
    pub enabled: bool,
    pub generation: i64,
    pub block_size: i32,
    pub last_bitmap_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

fn map_target(row: &Row) -> BackupTarget {
    BackupTarget {
        id: row.get(0),
        name: row.get(1),
        target_type: row.get(2),
        config: row.get(3),
        credential_id: row.get(4),
        enabled: row.get(5),
        created_at: row.get(6),
    }
}

fn map_policy(row: &Row) -> ProtectionPolicy {
    ProtectionPolicy {
        id: row.get(0),
        name: row.get(1),
        target_id: row.get(2),
        schedule_cron: row.get(3),
        retention_days: row.get(4),
        retention_count: row.get(5),
        full_interval: row.get(6),
        encryption: row.get(7),
        compression: row.get(8),
        enabled: row.get(9),
        created_at: row.get(10),
    }
}

fn map_backup(row: &Row) -> BackupRecord {
    BackupRecord {
        id: row.get(0),
        vm_id: row.get(1),
        policy_id: row.get(2),
        target_id: row.get(3),
        backup_type: row.get(4),
        parent_id: row.get(5),
        generation: row.get(6),
        state: row.get(7),
        size_bytes: row.get(8),
        disk_size_bytes: row.get(9),
        manifest_key: row.get(10),
        checksum: row.get(11),
        encryption_key_id: row.get(12),
        started_at: row.get(13),
        completed_at: row.get(14),
        error: row.get(15),
    }
}

fn map_protection(row: &Row) -> VmProtection {
    VmProtection {
        vm_id: row.get(0),
        policy_id: row.get(1),
        assigned_at: row.get(2),
        last_run_at: row.get(3),
        last_status: row.get(4),
        last_error: row.get(5),
        last_backup_id: row.get(6),
    }
}

const BACKUP_COLUMNS: &str = "id, vm_id, policy_id, target_id, type, parent_id, generation, \
     state, size_bytes, disk_size_bytes, manifest_key, checksum, \
     encryption_key_id, started_at, completed_at, error";

const PROTECTION_COLUMNS: &str =
    "vm_id, policy_id, assigned_at, last_run_at, last_status, last_error, last_backup_id";

fn map_cbt(row: &Row) -> CbtState {
    CbtState {
        disk_id: row.get(0),
        vm_id: row.get(1),
        enabled: row.get(2),
        generation: row.get(3),
        block_size: row.get(4),
        last_bitmap_at: row.get(5),
    }
}

// ---------------------------------------------------------------------------
// Database methods
// ---------------------------------------------------------------------------

impl Database {
    // --- Backup Targets ---

    pub async fn insert_backup_target(
        &self,
        id: &str,
        name: &str,
        target_type: &str,
        config: &str,
        credential_id: Option<&str>,
    ) -> Result<BackupTarget> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO backup_targets (id, name, type, config, credential_id, enabled, created_at) \
                 VALUES ($1, $2, $3, $4, $5, true, NOW())",
                &[&id, &name, &target_type, &config, &credential_id as &(dyn tokio_postgres::types::ToSql + Sync)],
            )
            .await
            .context("insert backup target")?;
        self.get_backup_target(id).await
    }

    pub async fn get_backup_target(&self, id: &str) -> Result<BackupTarget> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, type, config, credential_id, enabled, created_at \
                 FROM backup_targets WHERE id = $1",
                &[&id],
            )
            .await
            .context("get backup target")?;
        Ok(map_target(&row))
    }

    pub async fn list_backup_targets(&self) -> Result<Vec<BackupTarget>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, type, config, credential_id, enabled, created_at \
                 FROM backup_targets ORDER BY created_at",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_target).collect())
    }

    pub async fn delete_backup_target(&self, id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute("DELETE FROM backup_targets WHERE id = $1", &[&id])
            .await
            .context("delete backup target")?;
        Ok(())
    }

    // --- Protection Policies ---

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_protection_policy(
        &self,
        id: &str,
        name: &str,
        target_id: &str,
        schedule_cron: Option<&str>,
        retention_days: i32,
        retention_count: i32,
        full_interval: i32,
        encryption: bool,
        compression: &str,
    ) -> Result<ProtectionPolicy> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO protection_policies \
                 (id, name, target_id, schedule_cron, retention_days, retention_count, \
                  full_interval, encryption, compression, enabled, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, NOW())",
                &[
                    &id,
                    &name,
                    &target_id,
                    &schedule_cron as &(dyn tokio_postgres::types::ToSql + Sync),
                    &retention_days,
                    &retention_count,
                    &full_interval,
                    &encryption,
                    &compression,
                ],
            )
            .await
            .context("insert protection policy")?;
        self.get_protection_policy(id).await
    }

    pub async fn get_protection_policy(&self, id: &str) -> Result<ProtectionPolicy> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, target_id, schedule_cron, retention_days, retention_count, \
                 full_interval, encryption, compression, enabled, created_at \
                 FROM protection_policies WHERE id = $1",
                &[&id],
            )
            .await
            .context("get protection policy")?;
        Ok(map_policy(&row))
    }

    pub async fn list_protection_policies(&self) -> Result<Vec<ProtectionPolicy>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, target_id, schedule_cron, retention_days, retention_count, \
                 full_interval, encryption, compression, enabled, created_at \
                 FROM protection_policies ORDER BY created_at",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_policy).collect())
    }

    pub async fn delete_protection_policy(&self, id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute("DELETE FROM protection_policies WHERE id = $1", &[&id])
            .await
            .context("delete protection policy")?;
        Ok(())
    }

    // --- Backup Records ---

    pub async fn insert_backup(
        &self,
        id: &str,
        vm_id: &str,
        policy_id: Option<&str>,
        target_id: Option<&str>,
        backup_type: &str,
        parent_id: Option<&str>,
    ) -> Result<BackupRecord> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO backups (id, vm_id, policy_id, target_id, type, parent_id, \
                 generation, state, started_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, 0, 'pending', NOW())",
                &[
                    &id,
                    &vm_id,
                    &policy_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &target_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &backup_type,
                    &parent_id as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .context("insert backup")?;
        self.get_backup(id).await
    }

    pub async fn get_backup(&self, id: &str) -> Result<BackupRecord> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, vm_id, policy_id, target_id, type, parent_id, generation, \
                 state, size_bytes, disk_size_bytes, manifest_key, checksum, \
                 encryption_key_id, started_at, completed_at, error \
                 FROM backups WHERE id = $1",
                &[&id],
            )
            .await
            .context("get backup")?;
        Ok(map_backup(&row))
    }

    pub async fn list_vm_backups(&self, vm_id: &str) -> Result<Vec<BackupRecord>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, vm_id, policy_id, target_id, type, parent_id, generation, \
                 state, size_bytes, disk_size_bytes, manifest_key, checksum, \
                 encryption_key_id, started_at, completed_at, error \
                 FROM backups WHERE vm_id = $1 ORDER BY started_at DESC",
                &[&vm_id],
            )
            .await?;
        Ok(rows.iter().map(map_backup).collect())
    }

    pub async fn list_recent_backups(&self, limit: i64) -> Result<Vec<BackupRecord>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, vm_id, policy_id, target_id, type, parent_id, generation, \
                 state, size_bytes, disk_size_bytes, manifest_key, checksum, \
                 encryption_key_id, started_at, completed_at, error \
                 FROM backups ORDER BY started_at DESC LIMIT $1",
                &[&limit],
            )
            .await?;
        Ok(rows.iter().map(map_backup).collect())
    }

    pub async fn update_backup_state(
        &self,
        id: &str,
        state: &str,
        size_bytes: Option<i64>,
        error: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE backups SET state = $2, size_bytes = COALESCE($3, size_bytes), \
                 error = $4, completed_at = CASE WHEN $2 IN ('completed', 'failed') THEN NOW() ELSE completed_at END \
                 WHERE id = $1",
                &[
                    &id,
                    &state,
                    &size_bytes as &(dyn tokio_postgres::types::ToSql + Sync),
                    &error as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .context("update backup state")?;
        Ok(())
    }

    pub async fn delete_backup(&self, id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute("DELETE FROM backups WHERE id = $1", &[&id])
            .await
            .context("delete backup")?;
        Ok(())
    }

    // --- VM protection assignments & scheduler state ---

    pub async fn assign_vm_protection(&self, vm_id: &str, policy_id: &str) -> Result<VmProtection> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO vm_protection (vm_id, policy_id, assigned_at) VALUES ($1, $2, NOW()) \
                 ON CONFLICT (vm_id, policy_id) DO NOTHING",
                &[&vm_id, &policy_id],
            )
            .await
            .context("assign VM to protection policy")?;
        let row = client
            .query_one(
                &format!(
                    "SELECT {PROTECTION_COLUMNS} FROM vm_protection WHERE vm_id = $1 AND policy_id = $2"
                ),
                &[&vm_id, &policy_id],
            )
            .await
            .context("get VM protection assignment")?;
        Ok(map_protection(&row))
    }

    pub async fn unassign_vm_protection(&self, vm_id: &str, policy_id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "DELETE FROM vm_protection WHERE vm_id = $1 AND policy_id = $2",
                &[&vm_id, &policy_id],
            )
            .await
            .context("unassign VM from protection policy")?;
        Ok(n > 0)
    }

    /// All assignments, or those of one policy.
    pub async fn list_vm_protection(&self, policy_id: Option<&str>) -> Result<Vec<VmProtection>> {
        let client = self.pool.get().await?;
        let rows = match policy_id {
            Some(p) => {
                client
                    .query(
                        &format!(
                            "SELECT {PROTECTION_COLUMNS} FROM vm_protection \
                             WHERE policy_id = $1 ORDER BY assigned_at, vm_id"
                        ),
                        &[&p],
                    )
                    .await?
            }
            None => {
                client
                    .query(
                        &format!(
                            "SELECT {PROTECTION_COLUMNS} FROM vm_protection ORDER BY assigned_at, vm_id"
                        ),
                        &[],
                    )
                    .await?
            }
        };
        Ok(rows.iter().map(map_protection).collect())
    }

    /// Record that the scheduler queued a run (sets the schedule anchor).
    pub async fn mark_protection_queued(
        &self,
        vm_id: &str,
        policy_id: &str,
        run_at: DateTime<Utc>,
        backup_id: &str,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE vm_protection SET last_run_at = $3, last_status = 'queued', \
                 last_error = NULL, last_backup_id = $4 \
                 WHERE vm_id = $1 AND policy_id = $2",
                &[&vm_id, &policy_id, &run_at, &backup_id],
            )
            .await
            .context("record queued protection run")?;
        Ok(())
    }

    /// Record how a run ended (does not move the schedule anchor).
    pub async fn record_protection_result(
        &self,
        vm_id: &str,
        policy_id: &str,
        backup_id: &str,
        status: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE vm_protection SET last_status = $4, last_error = $5, last_backup_id = $3 \
                 WHERE vm_id = $1 AND policy_id = $2",
                &[
                    &vm_id,
                    &policy_id,
                    &backup_id,
                    &status,
                    &error as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .context("record protection run result")?;
        Ok(())
    }

    /// True while the VM has a backup queued or running.
    pub async fn vm_has_active_backup(&self, vm_id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM backups WHERE vm_id = $1 \
                 AND state IN ('pending', 'running'))",
                &[&vm_id],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Queued backups, oldest first.
    pub async fn list_pending_backups(&self, limit: i64) -> Result<Vec<BackupRecord>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {BACKUP_COLUMNS} FROM backups WHERE state = 'pending' \
                     ORDER BY started_at NULLS FIRST, id LIMIT $1"
                ),
                &[&limit],
            )
            .await?;
        Ok(rows.iter().map(map_backup).collect())
    }

    /// Atomically move a queued backup to 'running'. Returns false if it was
    /// no longer pending, or if another backup of the same VM is already
    /// running (the partial unique index from migration 021 rejects it).
    pub async fn claim_backup(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        match client
            .execute(
                "UPDATE backups SET state = 'running', started_at = NOW() \
                 WHERE id = $1 AND state = 'pending'",
                &[&id],
            )
            .await
        {
            Ok(n) => Ok(n == 1),
            Err(e) if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) => {
                Ok(false)
            }
            Err(e) => Err(e).context("claim backup"),
        }
    }

    /// Mark backups left 'running' by a previous QuantaCenter process as
    /// failed. Called once when the scheduler starts.
    pub async fn fail_interrupted_backups(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE backups SET state = 'failed', completed_at = NOW(), \
                 error = COALESCE(error, 'interrupted: QuantaCenter stopped while the backup was running') \
                 WHERE state = 'running'",
                &[],
            )
            .await
            .context("fail interrupted backups")?;
        Ok(n)
    }

    pub async fn complete_backup(&self, id: &str, done: &CompletedBackup) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE backups SET state = 'completed', type = $2, \
                 parent_id = (SELECT p.id FROM backups p WHERE p.manifest_key = $3 LIMIT 1), \
                 generation = $4, size_bytes = $5, disk_size_bytes = $6, manifest_key = $7, \
                 checksum = $8, encryption_key_id = $9, error = NULL, completed_at = NOW() \
                 WHERE id = $1",
                &[
                    &id,
                    &done.backup_type,
                    &done.parent_manifest_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &done.generation,
                    &done.size_bytes,
                    &done.disk_size_bytes,
                    &done.manifest_id,
                    &done.checksum,
                    &done.encryption_key_id as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .context("record completed backup")?;
        Ok(())
    }

    /// Remove the catalog rows of backups that retention deleted from their
    /// target. `manifest_ids` are quantaprotect backup ids, children first.
    pub async fn delete_backups_by_manifest(&self, manifest_ids: &[String]) -> Result<u64> {
        if manifest_ids.is_empty() {
            return Ok(0);
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        // Retention never deletes a backup a kept one depends on, so no kept
        // row should point at these; detach defensively rather than fail.
        tx.execute(
            "UPDATE backups SET parent_id = NULL WHERE parent_id IN \
             (SELECT id FROM backups WHERE manifest_key = ANY($1))",
            &[&manifest_ids],
        )
        .await
        .context("detach deleted backups")?;
        let n = tx
            .execute(
                "DELETE FROM backups WHERE manifest_key = ANY($1)",
                &[&manifest_ids],
            )
            .await
            .context("delete expired backup rows")?;
        tx.commit().await?;
        Ok(n)
    }

    /// IDs of the disks attached to a VM, oldest first.
    pub async fn list_vm_disk_ids(&self, vm_id: &str) -> Result<Vec<String>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id FROM disks WHERE vm_id = $1 ORDER BY created_at, id",
                &[&vm_id],
            )
            .await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    // --- CBT State ---

    pub async fn upsert_cbt_state(
        &self,
        disk_id: &str,
        vm_id: &str,
        enabled: bool,
        generation: i64,
        block_size: i32,
    ) -> Result<CbtState> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO cbt_state (disk_id, vm_id, enabled, generation, block_size, last_bitmap_at) \
                 VALUES ($1, $2, $3, $4, $5, NOW()) \
                 ON CONFLICT (disk_id) DO UPDATE SET \
                 enabled = EXCLUDED.enabled, generation = EXCLUDED.generation, last_bitmap_at = NOW()",
                &[&disk_id, &vm_id, &enabled, &generation, &block_size],
            )
            .await
            .context("upsert CBT state")?;
        self.get_cbt_state(disk_id).await
    }

    pub async fn get_cbt_state(&self, disk_id: &str) -> Result<CbtState> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT disk_id, vm_id, enabled, generation, block_size, last_bitmap_at \
                 FROM cbt_state WHERE disk_id = $1",
                &[&disk_id],
            )
            .await
            .context("get CBT state")?;
        Ok(map_cbt(&row))
    }
}
