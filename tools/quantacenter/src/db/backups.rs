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
